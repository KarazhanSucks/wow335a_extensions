// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// The mouse singleton and the drag predicate, derived from the client's own
// bytes.  the design notes is the measurement and `the analysis scripts`
// is the re-derivation.
//
// mouse_api.h says what the singleton is and why upstream needs it.  This
// file is the derivation.  It begins at the one 32-bit shape that is still
// unique on x64 -- the name-plate setter's `test dword [reg+disp], 0x6000003`
// gate -- and reads the mouse class out of the call just before it:
//
//   the gate -> the five-byte `E8` that ends at it -> the leaf
//     `mov rax, [rip+cell]; ret` -> a writable singleton cell;
//   the gate's own displacement -> `control_flags_`;
//   the drag pair -> the inlined body around it -> `mouse_x_`, `mouse_y_`,
//     `mouse_press_time_`, the 8.0f threshold and the 199 click boundary.
//
// The shapes below are raw bytes rather than decoded instructions, as in
// combat_api.cpp, so a run inside an immediate can match; every scan is held to
// an exact count, so a stray match is a refusal rather than a wrong answer.
// Calls are additionally required to land inside `.text`, which removes nearly
// all of the accidental `E8` bytes an immediate can hide.

#include "client/mouse_api.h"

#include "client/image.h"
#include "log.h"

#include <cstring>
#include <string>
#include <vector>

#include <windows.h>

namespace mouseapi {
namespace {

// The click arm's `mov eax, 0xC7`: upstream's `held >= 200` is `held >
// 199`, and the compiler states 199.  Only the boundary is compared; the
// shipped constant is `kClickDelayMs`.
constexpr uint32_t kClickBoundary = kClickDelayMs - 1;

// --- small things -----------------------------------------------------------

uint8_t* Mutable(const uint8_t* p) { return const_cast<uint8_t*>(p); }

const uint8_t* Add(const uint8_t* at, int64_t delta) {
    return reinterpret_cast<const uint8_t*>(
        static_cast<intptr_t>(reinterpret_cast<uintptr_t>(at)) + delta);
}

int64_t ReadI32(const uint8_t* p) {
    const uint32_t raw = static_cast<uint32_t>(p[0]) |
                         static_cast<uint32_t>(p[1]) << 8 |
                         static_cast<uint32_t>(p[2]) << 16 |
                         static_cast<uint32_t>(p[3]) << 24;
    return static_cast<int32_t>(raw);
}

uint32_t ReadU32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) |
           static_cast<uint32_t>(p[1]) << 8 |
           static_cast<uint32_t>(p[2]) << 16 |
           static_cast<uint32_t>(p[3]) << 24;
}

bool Room(const uint8_t* p, const uint8_t* end, size_t n) {
    return p <= end && static_cast<size_t>(end - p) >= n;
}

const Region* RegionAt(const Image& image, const uint8_t* p) {
    for (size_t i = 0; i < image.dataCount; ++i) {
        const Region& r = image.data[i];
        if (p >= r.begin && p < r.end) {
            return &r;
        }
    }
    return nullptr;
}

bool WritableAt(const Image& image, const uint8_t* p) {
    const Region* const region = RegionAt(image, p);
    return region != nullptr && region->writable;
}

bool InText(const Image& image, const uint8_t* p) {
    return p >= image.text.begin && p < image.text.end;
}

bool Fail(std::string& error, const std::string& text) {
    error = text;
    return false;
}

// --- the opcode shapes ------------------------------------------------------
//
// Each decodes one instruction and reports only what the check compares.  The
// drag pair is required in its bare encoding; see the comment on DragSubShape.

// `F7 /0 [reg+disp8|disp32], imm32`: the setter's mouse-busy gate.  mod=00 is
// excluded because rm=101 there is RIP-relative, not a register.
bool MouseBusyShape(const uint8_t* p, const uint8_t* end, uint32_t imm,
                    int64_t& disp) {
    if (!Room(p, end, 2) || p[0] != 0xF7) {
        return false;
    }
    const uint8_t modrm = p[1];
    const uint8_t mod = modrm >> 6;
    const uint8_t rm = modrm & 7;
    if (((modrm >> 3) & 7) != 0 || (mod != 1 && mod != 2) ||
        rm == 4 || rm == 5) {
        return false;
    }
    const size_t size = mod == 1 ? 1 : 4;
    if (!Room(p, end, 2 + size + 4)) {
        return false;
    }
    if (ReadU32(p + 2 + size) != imm) {
        return false;
    }
    disp = mod == 1 ? static_cast<int8_t>(p[2]) : ReadI32(p + 2);
    return true;
}

// `E8 rel32`: a direct call.  The caller checks the target.
bool CallShape(const uint8_t* p, const uint8_t* end, const uint8_t*& target) {
    if (!Room(p, end, 5) || p[0] != 0xE8) {
        return false;
    }
    target = Add(p + 5, ReadI32(p + 1));
    return true;
}

// `REX.W 8B 05 disp32; C3`: `mov rax, [rip+cell]; ret`, `CGInputControl::get`.
// The ModRM is required whole (dest rax, RIP-relative) rather than only its
// mod=00, rm=101 half, because the 32-bit getter returns the pointer in eax
// and the call's answer is read from rax.
bool GetterShape(const uint8_t* p, const uint8_t* end, const uint8_t*& cell) {
    if (!Room(p, end, 8) || p[0] != 0x48 || p[1] != 0x8B || p[2] != 0x05 ||
        p[7] != 0xC3) {
        return false;
    }
    cell = Add(p + 7, ReadI32(p + 3));
    return true;
}

// `2B /r` bare, mod=01, no SIB: `sub r32, [base+disp8]`.  The bare encoding is
// part of the rule.  build-1 inlines this predicate a second time with REX
// prefixes (`44 2b 73 14; 41 8d 86 ...`) for a caller that also inspects the
// click type; that copy is not the body the constants are read off, and
// requiring the two- and three-byte forms keeps the exact-count rule from
// having to guess which duplicate is the right one.
bool DragSubShape(const uint8_t* p, const uint8_t* end, uint8_t& dest,
                  uint8_t& base, int64_t& disp) {
    if (!Room(p, end, 3) || p[0] != 0x2B) {
        return false;
    }
    const uint8_t modrm = p[1];
    if ((modrm >> 6) != 1 || (modrm & 7) == 4) {
        return false;
    }
    dest = static_cast<uint8_t>((modrm >> 3) & 7);
    base = static_cast<uint8_t>(modrm & 7);
    disp = static_cast<int8_t>(p[2]);
    return true;
}

// `8D /r` bare, mod=10, no SIB: `lea r32, [base+disp32]`.  `base` is the
// register the `sub` just wrote; `dest` is allowed to differ.
bool DragLeaShape(const uint8_t* p, const uint8_t* end, uint8_t& dest,
                  uint8_t& base, int64_t& disp) {
    if (!Room(p, end, 6) || p[0] != 0x8D) {
        return false;
    }
    const uint8_t modrm = p[1];
    if ((modrm >> 6) != 2 || (modrm & 7) == 4) {
        return false;
    }
    dest = static_cast<uint8_t>((modrm >> 3) & 7);
    base = static_cast<uint8_t>(modrm & 7);
    disp = ReadI32(p + 2);
    return true;
}

// `F3 0F 10 /r` with either `[base+disp8]` (mod=01, no SIB) or `[rip+disp32]`
// (mod=00, rm=101): the two axis loads and the threshold load.  The xmm
// destination is not compared; only where the load reads.
bool MovssLoadShape(const uint8_t* p, const uint8_t* end, uint8_t& base,
                    int64_t& disp, const uint8_t*& ripCell, bool& rip) {
    if (!Room(p, end, 5) || p[0] != 0xF3 || p[1] != 0x0F || p[2] != 0x10) {
        return false;
    }
    const uint8_t modrm = p[3];
    const uint8_t mod = modrm >> 6;
    const uint8_t rm = modrm & 7;
    if (mod == 1 && rm != 4) {
        base = rm;
        disp = static_cast<int8_t>(p[4]);
        rip = false;
        return true;
    }
    if (mod == 0 && rm == 5) {
        if (!Room(p, end, 8)) {
            return false;
        }
        base = 0;
        disp = 0;
        ripCell = Add(p + 8, ReadI32(p + 4));
        rip = true;
        return true;
    }
    return false;
}

// `B8 imm32`: `mov eax, imm32`.  The click arm's boundary.
bool MovEaxShape(const uint8_t* p, const uint8_t* end, uint32_t& imm) {
    if (!Room(p, end, 5) || p[0] != 0xB8) {
        return false;
    }
    imm = ReadU32(p + 1);
    return true;
}

// --- the bodies -------------------------------------------------------------

// The `.pdata` extent containing `at`, checked against the image's text range.
bool BodyOf(const Image& image, BodyLookup body, const uint8_t* at, Body& out) {
    if (body == nullptr || !body(at, out) || out.begin == nullptr ||
        out.begin > at || at >= out.end || out.begin < image.text.begin ||
        out.end > image.text.end) {
        return false;
    }
    return true;
}

// The drag body.  Seven of the nine releases sit inside an inlined wrapper with
// a `.pdata` extent; build-8's and build-9's standalone `IsMouseDrag` are
// leaves with none, so they are closed at the first `int3` padding, which is
// where the next function begins.  The 0x80-byte bound is the same one the
// recon walks; a body that overruns it (or reaches `.text`'s end) still
// fails the exact-count checks below rather than answering with a guess.
Body DragBody(const Image& image, BodyLookup body, const uint8_t* pair) {
    Body out;
    if (BodyOf(image, body, pair, out)) {
        return out;
    }
    const uint8_t* limit = pair + 0x80;
    if (limit > image.text.end) {
        limit = image.text.end;
    }
    out.begin = pair;
    out.end = limit;
    for (const uint8_t* p = pair + 1; p + 1 < limit; ++p) {
        if (p[0] == 0xCC && p[1] == 0xCC) {
            out.end = p;
            break;
        }
    }
    return out;
}

// --- the singleton, from the mouse-busy gate --------------------------------

struct GateMatch {
    const uint8_t* gate = nullptr;
    int64_t flags = 0;
    Body body;
    const uint8_t* call = nullptr;
    const uint8_t* get = nullptr;
    const uint8_t* cell = nullptr;
};

// The gate is unique, the `E8` ending at it is the getter call, and the
// getter's leaf names the singleton cell.
bool FindGate(const Image& image, BodyLookup body, GateMatch& out,
              std::string& error) {
    std::vector<std::pair<const uint8_t*, int64_t>> gates;
    for (const uint8_t* p = image.text.begin; p < image.text.end; ++p) {
        int64_t disp = 0;
        if (MouseBusyShape(p, image.text.end, kMouseBusyFlags, disp)) {
            gates.push_back({p, disp});
        }
    }
    if (gates.empty()) {
        return Fail(error, "no `test dword [reg+disp], 0x6000003` mouse-busy "
                           "gate in .text; the name-plate setter is not "
                           "present");
    }
    if (gates.size() != 1) {
        return Fail(error, "the image's .text holds " +
                               std::to_string(gates.size()) +
                               " mouse-busy gate(s); the name-plate setter's "
                               "is not unique");
    }

    const uint8_t* const gate = gates[0].first;
    const int64_t flags = gates[0].second;
    if (flags < 0) {
        return Fail(error, "the mouse-busy gate reads the control at a "
                           "negative displacement");
    }

    Body bodyAt;
    if (!BodyOf(image, body, gate, bodyAt)) {
        return Fail(error, "the mouse-busy gate is not inside a function the "
                           "exception table states");
    }
    if (static_cast<size_t>(gate - image.text.begin) < 5) {
        return Fail(error, "the mouse-busy gate has no room for the call "
                           "before it");
    }
    const uint8_t* const call = gate - 5;
    if (call < bodyAt.begin) {
        return Fail(error, "the call naming CGInputControl::get is not inside "
                           "the body the mouse-busy gate is in");
    }
    const uint8_t* target = nullptr;
    if (!CallShape(call, image.text.end, target)) {
        return Fail(error, "the five bytes ending at the mouse-busy gate are "
                           "not a direct call");
    }
    if (!InText(image, target)) {
        return Fail(error, "the mouse-busy gate's call leaves .text");
    }
    const uint8_t* cell = nullptr;
    if (!GetterShape(target, image.text.end, cell)) {
        return Fail(error, "the mouse-busy gate's call target is not the "
                           "`mov rax, [rip+cell]; ret` getter");
    }
    if (!WritableAt(image, cell)) {
        return Fail(error, "the getter's cell is not in a writable data "
                           "section");
    }

    GateMatch match;
    match.gate = gate;
    match.flags = flags;
    match.body = bodyAt;
    match.call = call;
    match.get = target;
    match.cell = cell;
    out = match;
    return true;
}

// --- the drag predicate ------------------------------------------------------

struct DragMatch {
    Body body;
    const uint8_t* pair = nullptr;
    const uint8_t* threshold = nullptr;
    int64_t press = 0;
    int64_t x = 0;
    int64_t y = 0;
    uint32_t delay = 0;
    uint32_t click = 0;
};

// The bare `sub`/`lea` pair whose `lea` base is the subtracted register and
// whose displacement is -800 is unique in every measured release.  The press
// offset and the axis offsets are read off the body; the delay is checked
// against the shipped constant and then read back out of the bytes.
bool FindDrag(const Image& image, BodyLookup body, DragMatch& out,
              std::string& error) {
    std::vector<std::pair<const uint8_t*, int64_t>> pairs;
    for (const uint8_t* p = image.text.begin; p < image.text.end; ++p) {
        uint8_t dest = 0;
        uint8_t base = 0;
        int64_t disp = 0;
        if (!DragSubShape(p, image.text.end, dest, base, disp)) {
            continue;
        }
        uint8_t leaDest = 0;
        uint8_t leaBase = 0;
        int64_t leaDisp = 0;
        if (!DragLeaShape(p + 3, image.text.end, leaDest, leaBase, leaDisp)) {
            continue;
        }
        // The lea reads the difference the sub just wrote, so its base is the
        // sub's destination, not the control pointer the sub read.
        if (leaBase != dest ||
            leaDisp != -static_cast<int64_t>(kDragDelayMs)) {
            continue;
        }
        pairs.push_back({p, leaDisp});
    }
    if (pairs.empty()) {
        return Fail(error, "no bare `sub r32, [reg+disp8]; lea r32, "
                           "[dest-800]` drag pair in .text; IsMouseDrag is "
                           "not present");
    }
    if (pairs.size() != 1) {
        return Fail(error, "the image's .text holds " +
                               std::to_string(pairs.size()) +
                               " bare `sub`/`lea` drag pair(s); IsMouseDrag's "
                               "is not unique");
    }

    const uint8_t* const pair = pairs[0].first;
    const int64_t leaDisp = pairs[0].second;
    uint8_t dest = 0;
    uint8_t base = 0;
    int64_t press = 0;
    DragSubShape(pair, image.text.end, dest, base, press);
    if (press < 0) {
        return Fail(error, "the drag pair subtracts a control field at a "
                           "negative displacement");
    }

    const Body span = DragBody(image, body, pair);
    std::vector<std::pair<const uint8_t*, int64_t>> loads;
    std::vector<std::pair<const uint8_t*, const uint8_t*>> rips;
    for (const uint8_t* p = span.begin; p < span.end; ++p) {
        uint8_t loadBase = 0;
        int64_t loadDisp = 0;
        const uint8_t* ripCell = nullptr;
        bool rip = false;
        if (!MovssLoadShape(p, span.end, loadBase, loadDisp, ripCell, rip)) {
            continue;
        }
        if (rip) {
            rips.push_back({p, ripCell});
        } else if (loadBase == base) {
            loads.push_back({p, loadDisp});
        }
    }
    if (loads.size() != 2) {
        return Fail(error, "the drag body loads " +
                               std::to_string(loads.size()) +
                               " axis/hit-test float(s) off the control, not "
                               "the two axes");
    }
    const uint8_t* const first = loads[0].first;
    const uint8_t* const second = loads[1].first;
    if (loads[0].second < 0 || loads[1].second < 0) {
        return Fail(error, "an axis load reads at a negative displacement");
    }
    if (loads[0].second == loads[1].second) {
        return Fail(error, "the drag body reads one control float twice; the "
                           "two axes are not distinct");
    }

    std::vector<std::pair<const uint8_t*, const uint8_t*>> between;
    for (const auto& rip : rips) {
        if (rip.first > first && rip.first < second) {
            between.push_back(rip);
        }
    }
    if (between.size() != 1) {
        return Fail(error, "the drag body holds " +
                               std::to_string(between.size()) +
                               " RIP-relative `movss` load(s) between the two "
                               "axes, not one 8.0f threshold");
    }
    const uint8_t* const threshold = between[0].second;
    const Region* const region = RegionAt(image, threshold);
    if (region == nullptr || !Room(threshold, region->end, 4)) {
        return Fail(error, "the drag threshold cell is outside every data "
                           "section");
    }
    uint32_t want = 0;
    float distance = kDragDistance;
    std::memcpy(&want, &distance, sizeof want);
    if (ReadU32(threshold) != want) {
        return Fail(error, "the drag threshold cell does not hold 8.0f");
    }

    std::vector<uint32_t> clicks;
    for (const uint8_t* p = first; Room(p, span.end, 5); ++p) {
        uint32_t imm = 0;
        if (MovEaxShape(p, span.end, imm) && imm == kClickBoundary) {
            clicks.push_back(imm);
        }
    }
    if (clicks.size() != 1) {
        return Fail(error, "the drag body's click arm holds " +
                               std::to_string(clicks.size()) +
                               " `mov eax, 0xC7` boundary value(s), not one");
    }

    DragMatch match;
    match.body = span;
    match.pair = pair;
    match.threshold = threshold;
    match.press = press;
    match.x = loads[0].second;
    match.y = loads[1].second;
    match.delay = static_cast<uint32_t>(-leaDisp);
    match.click = clicks[0] + 1;
    out = match;
    return true;
}

}  // namespace

bool CheckIn(const Image& image, BodyLookup body, Targets& out,
             std::string& error) {
    out = Targets{};
    if (image.base == nullptr || image.text.begin == nullptr ||
        image.text.end <= image.text.begin) {
        return Fail(error, "the image has no executable section");
    }
    if (image.data == nullptr || image.dataCount == 0) {
        return Fail(error, "the image has no data section");
    }

    GateMatch gate;
    if (!FindGate(image, body, gate, error)) {
        return false;
    }

    DragMatch drag;
    if (!FindDrag(image, body, drag, error)) {
        return false;
    }

    Targets t;
    t.cell = reinterpret_cast<uint8_t**>(Mutable(gate.cell));
    t.get = Mutable(gate.get);
    t.gate = Mutable(gate.gate);
    t.setter = Mutable(gate.body.begin);
    t.drag = Mutable(drag.body.begin);
    t.threshold = Mutable(drag.threshold);
    t.flagsOffset = static_cast<size_t>(gate.flags);
    t.mouseXOffset = static_cast<size_t>(drag.x);
    t.mouseYOffset = static_cast<size_t>(drag.y);
    t.pressOffset = static_cast<size_t>(drag.press);
    t.delayMs = drag.delay;
    t.clickMs = drag.click;
    out = t;
    return true;
}

namespace {

Targets g_targets;
bool g_ready = false;

bool BodyFromPdata(const uint8_t* at, Body& out) {
    image::Extent extent;
    if (!image::FunctionExtent(at, extent)) {
        return false;
    }
    out.begin = extent.begin;
    out.end = extent.end;
    return true;
}

}  // namespace

bool Resolve(std::string& error) {
    g_targets = Targets{};
    g_ready = false;

    const uint8_t* const base = image::Base();
    const IMAGE_NT_HEADERS* const nt = image::NtHeaders();
    if (base == nullptr || nt == nullptr) {
        error = "the host module is not a PE image";
        return false;
    }
    const uint8_t* const limit = base + nt->OptionalHeader.SizeOfImage;

    Image image;
    image.base = base;
    std::vector<Region> data;
    bool haveText = false;
    const IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
    for (unsigned i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++sec) {
        const uint8_t* const start = base + sec->VirtualAddress;
        if (start < base || start >= limit) {
            continue;
        }
        size_t span = sec->Misc.VirtualSize;
        if (sec->SizeOfRawData > span) {
            span = sec->SizeOfRawData;
        }
        const size_t room = static_cast<size_t>(limit - start);
        if (span > room) {
            span = room;
        }
        if (span == 0) {
            continue;
        }
        Region region;
        region.begin = start;
        region.end = start + span;
        region.writable = (sec->Characteristics & IMAGE_SCN_MEM_WRITE) != 0;
        if ((sec->Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0) {
            if (!haveText) {
                image.text = region;
                haveText = true;
            }
            continue;
        }
        data.push_back(region);
    }
    if (!haveText || data.empty()) {
        error = "the host module has no executable section or no data section";
        return false;
    }
    image.data = data.data();
    image.dataCount = data.size();

    Targets t;
    if (!CheckIn(image, BodyFromPdata, t, error)) {
        return false;
    }

    g_targets = t;
    g_ready = true;

    wslog::Info(
        "mouseapi: CGInputControl %p, get %p, gate %p, setter %p, "
        "IsMouseDrag %p, threshold %p; flags +%zu, x +%zu, y +%zu, "
        "press +%zu; delay %u ms, click %u ms",
        static_cast<void*>(t.cell), static_cast<void*>(t.get),
        static_cast<void*>(t.gate), static_cast<void*>(t.setter),
        static_cast<void*>(t.drag), static_cast<void*>(t.threshold),
        t.flagsOffset, t.mouseXOffset, t.mouseYOffset, t.pressOffset,
        t.delayMs, t.clickMs);
    return true;
}

bool Ready() { return g_ready; }

const Targets& Get() { return g_targets; }

void* ControlOn(const Targets& targets) {
    if (targets.cell == nullptr) {
        return nullptr;
    }
    void* control = nullptr;
    std::memcpy(&control, targets.cell, sizeof control);
    return control;
}

void* Control() { return ControlOn(g_targets); }

uint32_t FlagsOn(const Targets& targets, const void* control) {
    if (control == nullptr) {
        return 0;
    }
    uint32_t flags = 0;
    std::memcpy(&flags,
                static_cast<const uint8_t*>(control) + targets.flagsOffset,
                sizeof flags);
    return flags;
}

float MouseXOn(const Targets& targets, const void* control) {
    if (control == nullptr) {
        return 0.0f;
    }
    float x = 0.0f;
    std::memcpy(&x, static_cast<const uint8_t*>(control) + targets.mouseXOffset,
                sizeof x);
    return x;
}

float MouseYOn(const Targets& targets, const void* control) {
    if (control == nullptr) {
        return 0.0f;
    }
    float y = 0.0f;
    std::memcpy(&y, static_cast<const uint8_t*>(control) + targets.mouseYOffset,
                sizeof y);
    return y;
}

bool IsMouseDragOn(const Targets& targets, const void* control, int32_t held_ms) {
    if (held_ms >= static_cast<int32_t>(kDragDelayMs)) {
        return true;
    }
    return (MouseXOn(targets, control) >= kDragDistance ||
            MouseYOn(targets, control) >= kDragDistance) &&
           held_ms >= static_cast<int32_t>(kClickDelayMs);
}

bool IsMouseDrag(int32_t held_ms) {
    return IsMouseDragOn(g_targets, Control(), held_ms);
}

}  // namespace mouseapi
