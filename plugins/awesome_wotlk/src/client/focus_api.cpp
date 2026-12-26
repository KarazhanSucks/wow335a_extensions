// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// The focused name plate, derived from the client's own bytes.  the design notes
// is the measurement and `the analysis scripts` is the re-derivation.
//
// focus_api.h says what the cell is and why upstream needs it.  This file
// is the derivation.  It begins at the one 32-bit shape that is still unique on
// x64 -- the setter's `test dword [reg+disp], 0x6000003` gate -- and then
// requires three independent statements to agree:
//
//   the gate -> its chain-merged `.pdata` body -> the one writable RIP-relative
//     cell loaded once and stored once, with
//       * a `cmp` pairing the two registers between load and store,
//       * a null test of the old register before the single pre-store call,
//       * a store of the new register, a null test of it, and the single
//         post-store call;
//   the clear -> the one other body that loads the same cell once, calls the
//     pre-store target once, and stores zero to the cell after that call;
//   the getter -> the unique `mov rax, [rip+cell]; ret` in `.text`.
//
// The shapes below are raw bytes rather than decoded instructions, as in
// combat_api.cpp, so a run inside an immediate can match; every scan is held to
// an exact count, so a stray match is a refusal rather than a wrong answer.
// Calls are additionally required to land inside `.text`, which removes nearly
// all of the accidental `E8` bytes an immediate can hide.

#include "client/focus_api.h"

#include "client/image.h"
#include "log.h"

#include <cstring>
#include <map>
#include <string>
#include <vector>

#include <windows.h>

namespace focusapi {
namespace {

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
// Each decodes one instruction and reports only what the check compares.  A
// REX prefix is optional where the measured instruction has none.

const uint8_t* CallTarget(const uint8_t* p) {
    return Add(p + 5, ReadI32(p + 1));
}

// `F7 /0 [reg+disp8|disp32], imm32`: the setter's mouse-busy gate.  The
// 32-bit client has `f7 40 04 03 00 00 06` at 0x007271DB; on x64 the same
// encoding is unique in every release measured.  mod=00 is excluded because
// rm=101 there is RIP-relative, not a register.
bool MouseBusyShape(const uint8_t* p, const uint8_t* end, uint32_t imm) {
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
    const size_t disp = mod == 1 ? 1 : 4;
    if (!Room(p, end, 2 + disp + 4)) {
        return false;
    }
    return ReadU32(p + 2 + disp) == imm;
}

// `REX.W 8B /r [rip+disp32]`: a load out of a global.
bool RipLoadShape(const uint8_t* p, const uint8_t* end, uint8_t& dest,
                  const uint8_t*& target) {
    if (!Room(p, end, 7) || (p[0] & 0xF8) != 0x48 || p[1] != 0x8B ||
        (p[2] & 0xC7) != 0x05) {
        return false;
    }
    dest = static_cast<uint8_t>(((p[2] >> 3) & 7) | ((p[0] & 4) ? 8 : 0));
    target = Add(p + 7, ReadI32(p + 3));
    return true;
}

// `REX.W 89 /r [rip+disp32]`: a store into a global.
struct RipStore {
    uint8_t src = 0;
    const uint8_t* target = nullptr;
};

bool RipStoreShape(const uint8_t* p, const uint8_t* end, RipStore& out) {
    if (!Room(p, end, 7) || (p[0] & 0xF8) != 0x48 || p[1] != 0x89 ||
        (p[2] & 0xC7) != 0x05) {
        return false;
    }
    out.src = static_cast<uint8_t>(((p[2] >> 3) & 7) | ((p[0] & 4) ? 8 : 0));
    out.target = Add(p + 7, ReadI32(p + 3));
    return true;
}

// `REX.W C7 /0 [rip+disp32], imm32`: a direct store of an immediate to a
// global.  The clear body's zero is `48 c7 05 c8 88 71 00 00 00 00 00`.
bool RipImmStoreShape(const uint8_t* p, const uint8_t* end,
                      const uint8_t*& target, uint32_t& imm) {
    if (!Room(p, end, 11) || (p[0] & 0xF8) != 0x48 || p[1] != 0xC7 ||
        p[2] != 0x05) {
        return false;
    }
    target = Add(p + 11, ReadI32(p + 3));
    imm = ReadU32(p + 7);
    return true;
}

// `39 /r` or `3B /r`, mod=3: `cmp reg, reg`.  The exchange's equality test.
bool CmpRegRegShape(const uint8_t* p, const uint8_t* end, uint8_t& a,
                    uint8_t& b) {
    size_t i = 0;
    uint8_t rex = 0;
    if (Room(p, end, 1) && (p[0] & 0xF0) == 0x40) {
        rex = p[0];
        i = 1;
    }
    if (!Room(p, end, i + 2) || (p[i] != 0x39 && p[i] != 0x3B) ||
        (p[i + 1] >> 6) != 3) {
        return false;
    }
    a = static_cast<uint8_t>(((p[i + 1] >> 3) & 7) | ((rex & 4) ? 8 : 0));
    b = static_cast<uint8_t>((p[i + 1] & 7) | ((rex & 1) ? 8 : 0));
    return true;
}

// `85 /r`, mod=3, reg == rm: `test reg, reg`.  The exchange's two null tests
// and the clear's one.
bool NullTestShape(const uint8_t* p, const uint8_t* end, uint8_t& reg) {
    size_t i = 0;
    uint8_t rex = 0;
    if (Room(p, end, 1) && (p[0] & 0xF0) == 0x40) {
        rex = p[0];
        i = 1;
    }
    if (!Room(p, end, i + 2) || p[i] != 0x85 || (p[i + 1] >> 6) != 3) {
        return false;
    }
    const uint8_t r =
        static_cast<uint8_t>(((p[i + 1] >> 3) & 7) | ((rex & 4) ? 8 : 0));
    const uint8_t rm =
        static_cast<uint8_t>((p[i + 1] & 7) | ((rex & 1) ? 8 : 0));
    if (r != rm) {
        return false;
    }
    reg = r;
    return true;
}

// `33 /r` with reg == rm, optionally under a REX: a register zeroed in place.
// The alternate encoding accepted for the clear body's zero store.
bool SelfXorShape(const uint8_t* p, const uint8_t* end, uint8_t& reg) {
    size_t i = 0;
    uint8_t rex = 0;
    if (Room(p, end, 1) && (p[0] & 0xF0) == 0x40) {
        rex = p[0];
        i = 1;
    }
    if (!Room(p, end, i + 2) || p[i] != 0x33 || (p[i + 1] >> 6) != 3) {
        return false;
    }
    const uint8_t rm =
        static_cast<uint8_t>((p[i + 1] & 7) | ((rex & 1) ? 8 : 0));
    const uint8_t r =
        static_cast<uint8_t>(((p[i + 1] >> 3) & 7) | ((rex & 4) ? 8 : 0));
    if (rm != r) {
        return false;
    }
    reg = rm;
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

struct CallSite {
    const uint8_t* at = nullptr;
    const uint8_t* target = nullptr;
};

// Every direct call in a body whose target lands in `.text`.  An `E8` byte
// inside an immediate rarely survives that test, and the setter and the clear
// are the two bodies where an accidental call would change an exact count.
std::vector<CallSite> CallsIn(const Image& image, const Body& body) {
    std::vector<CallSite> out;
    for (const uint8_t* p = body.begin; Room(p, body.end, 5); ++p) {
        if (p[0] != 0xE8) {
            continue;
        }
        CallSite call;
        call.at = p;
        call.target = CallTarget(p);
        if (!InText(image, call.target)) {
            continue;
        }
        out.push_back(call);
    }
    return out;
}

// --- the cell, from the mouse-busy gate -------------------------------------

struct SetterMatch {
    Body body;
    const uint8_t* cell = nullptr;
    const uint8_t* load = nullptr;
    uint8_t oldReg = 0;
    const uint8_t* store = nullptr;
    uint8_t newReg = 0;
    const uint8_t* lose = nullptr;
    const uint8_t* gain = nullptr;
};

// The setter: the unique function containing the mouse-busy gate, and inside
// it the one writable RIP-relative cell whose load and store carry the whole
// exchange.  The ordering rules are upstream's `NamePlates.cpp` 92-97:
//
//     if (old != new) { if (old) old->onFocusLost(); focus = new;
//                       if (new) new->onFocusGained(); }
//
// `load` and `store` are the load and store of the cell; `lose` is the one call
// between them; `gain` is the one call after the store.  Each refusal is ranked
// by how far the candidate got, as in FindSimpleTopCtor, so the error names the
// most advanced body rather than whichever happened to be scanned last.
bool FindSetter(const Image& image, BodyLookup body, SetterMatch& out,
                std::string& error) {
    std::vector<const uint8_t*> gates;
    for (const uint8_t* p = image.text.begin; p < image.text.end; ++p) {
        if (MouseBusyShape(p, image.text.end, 0x6000003)) {
            gates.push_back(p);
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
                               " mouse-busy gate(s); the name-plate "
                               "setter's is not unique");
    }

    Body candidate;
    if (!BodyOf(image, body, gates[0], candidate)) {
        return Fail(error, "the mouse-busy gate is not inside a function the "
                           "exception table states");
    }

    struct Facts {
        std::vector<std::pair<const uint8_t*, uint8_t>> loads;
        std::vector<std::pair<const uint8_t*, uint8_t>> stores;
    };
    std::map<const uint8_t*, Facts> cells;
    for (const uint8_t* p = candidate.begin; p < candidate.end; ++p) {
        uint8_t dest = 0;
        const uint8_t* target = nullptr;
        if (RipLoadShape(p, candidate.end, dest, target) &&
            WritableAt(image, target)) {
            cells[target].loads.push_back({p, dest});
        }
        RipStore store;
        if (RipStoreShape(p, candidate.end, store) &&
            WritableAt(image, store.target)) {
            cells[store.target].stores.push_back({p, store.src});
        }
    }

    const std::vector<CallSite> calls = CallsIn(image, candidate);

    std::string why =
        "the setter contains no writable RIP-relative cell that is loaded "
        "once and stored once";
    int whyStage = -1;
    auto note = [&why, &whyStage](int stage, std::string text) {
        if (stage > whyStage) {
            whyStage = stage;
            why = text;
        }
    };

    std::vector<SetterMatch> matches;
    for (const auto& entry : cells) {
        const uint8_t* const cell = entry.first;
        const Facts& facts = entry.second;
        if (facts.loads.size() != 1 || facts.stores.size() != 1) {
            note(0, "a cell is loaded " + std::to_string(facts.loads.size()) +
                        " time(s) and stored " +
                        std::to_string(facts.stores.size()) +
                        " time(s) by the setter, not once each");
            continue;
        }
        const uint8_t* const load = facts.loads[0].first;
        const uint8_t oldReg = facts.loads[0].second;
        const uint8_t* const store = facts.stores[0].first;
        const uint8_t newReg = facts.stores[0].second;
        if (load >= store) {
            note(1, "a cell is stored before it is loaded");
            continue;
        }
        if (oldReg == newReg) {
            note(2, "a cell's load and store use one register; there is no "
                    "exchange");
            continue;
        }
        if (RegionAt(image, cell) == nullptr) {
            note(3, "a cell is outside every data section");
            continue;
        }

        const uint8_t* cmp = nullptr;
        for (const uint8_t* p = load + 1; p < store; ++p) {
            uint8_t a = 0;
            uint8_t b = 0;
            if (!CmpRegRegShape(p, store, a, b)) {
                continue;
            }
            if ((a == oldReg && b == newReg) ||
                (a == newReg && b == oldReg)) {
                cmp = p;
                break;
            }
        }
        if (cmp == nullptr) {
            note(4, "the setter does not compare the old and new focus "
                    "registers between the load and the store");
            continue;
        }

        std::vector<CallSite> pre;
        std::vector<CallSite> post;
        for (const CallSite& call : calls) {
            if (call.at > load && call.at < store) {
                pre.push_back(call);
            } else if (call.at > store) {
                post.push_back(call);
            }
        }
        if (pre.size() != 1) {
            note(5, "the setter makes " + std::to_string(pre.size()) +
                        " call(s) between the load and the store, not one");
            continue;
        }
        if (post.size() != 1) {
            note(6, "the setter makes " + std::to_string(post.size()) +
                        " call(s) after the store, not one");
            continue;
        }
        if (pre[0].target == post[0].target) {
            note(7, "the setter's two focus callbacks are one function");
            continue;
        }

        bool nulledOld = false;
        for (const uint8_t* p = cmp + 1; p < pre[0].at; ++p) {
            uint8_t reg = 0;
            if (NullTestShape(p, pre[0].at, reg) && reg == oldReg) {
                nulledOld = true;
                break;
            }
        }
        if (!nulledOld) {
            note(8, "the setter does not test the old focus for null before "
                    "calling its callback");
            continue;
        }

        bool nulledNew = false;
        for (const uint8_t* p = store + 1; p < post[0].at; ++p) {
            uint8_t reg = 0;
            if (NullTestShape(p, post[0].at, reg) && reg == newReg) {
                nulledNew = true;
                break;
            }
        }
        if (!nulledNew) {
            note(9, "the setter does not test the new focus for null before "
                    "calling its callback");
            continue;
        }

        SetterMatch match;
        match.body = candidate;
        match.cell = cell;
        match.load = load;
        match.oldReg = oldReg;
        match.store = store;
        match.newReg = newReg;
        match.lose = pre[0].target;
        match.gain = post[0].target;
        matches.push_back(match);
    }

    if (matches.empty()) {
        return Fail(error, "no cell in the name-plate setter carries the "
                           "focus exchange: " + why);
    }
    if (matches.size() != 1) {
        return Fail(error, "more than one cell in the name-plate setter "
                           "carries the focus exchange");
    }
    out = matches[0];
    return true;
}

// --- the cell's other two statements ----------------------------------------

struct ClearMatch {
    Body body;
    const uint8_t* load = nullptr;
    uint8_t reg = 0;
    const uint8_t* call = nullptr;
    const uint8_t* zero = nullptr;
};

// `CGUnit_C::ClearNamePlateFocus`, recognised by its whole body: one load of
// the cell, one direct call -- the setter's lose target -- with the loaded
// register null-tested in between, and a zero store to the cell after it.  The
// 32-bit client states exactly this at 0x00715C40.
bool FindClear(const Image& image, BodyLookup body, const SetterMatch& setter,
               ClearMatch& out, std::string& error) {
    const uint8_t* const cell = setter.cell;

    // The bodies containing any reference to the cell, found by the three
    // shapes a reference can take, deduplicated, and with the setter removed.
    std::vector<Body> bodies;
    for (const uint8_t* p = image.text.begin; p < image.text.end; ++p) {
        bool refs = false;
        uint8_t dest = 0;
        const uint8_t* target = nullptr;
        if (RipLoadShape(p, image.text.end, dest, target) && target == cell) {
            refs = true;
        }
        RipStore store;
        if (!refs && RipStoreShape(p, image.text.end, store) &&
            store.target == cell) {
            refs = true;
        }
        uint32_t imm = 0;
        if (!refs && RipImmStoreShape(p, image.text.end, target, imm) &&
            target == cell) {
            refs = true;
        }
        if (!refs) {
            continue;
        }
        Body candidate;
        if (!BodyOf(image, body, p, candidate) ||
            candidate.begin == setter.body.begin) {
            continue;
        }
        bool seen = false;
        for (const Body& known : bodies) {
            if (known.begin == candidate.begin) {
                seen = true;
                break;
            }
        }
        if (!seen) {
            bodies.push_back(candidate);
        }
    }

    std::vector<ClearMatch> matches;
    for (const Body& candidate : bodies) {
        std::vector<std::pair<const uint8_t*, uint8_t>> loads;
        for (const uint8_t* p = candidate.begin; p < candidate.end; ++p) {
            uint8_t reg = 0;
            const uint8_t* target = nullptr;
            if (RipLoadShape(p, candidate.end, reg, target) &&
                target == cell) {
                loads.push_back({p, reg});
            }
        }
        if (loads.size() != 1) {
            continue;
        }
        const uint8_t* const load = loads[0].first;
        const uint8_t reg = loads[0].second;

        const std::vector<CallSite> calls = CallsIn(image, candidate);
        if (calls.size() != 1 || calls[0].target != setter.lose ||
            calls[0].at <= load) {
            continue;
        }

        bool nulled = false;
        for (const uint8_t* p = load + 1; p < calls[0].at; ++p) {
            uint8_t tested = 0;
            if (NullTestShape(p, calls[0].at, tested) && tested == reg) {
                nulled = true;
                break;
            }
        }
        if (!nulled) {
            continue;
        }

        const uint8_t* zero = nullptr;
        for (const uint8_t* p = calls[0].at + 1; p < candidate.end; ++p) {
            uint32_t imm = 0;
            const uint8_t* target = nullptr;
            if (RipImmStoreShape(p, candidate.end, target, imm) &&
                target == cell && imm == 0) {
                zero = p;
                break;
            }
            RipStore store;
            if (!RipStoreShape(p, candidate.end, store) ||
                store.target != cell) {
                continue;
            }
            for (const uint8_t* q = candidate.begin; q < p; ++q) {
                uint8_t x = 0;
                if (SelfXorShape(q, p, x) && x == store.src) {
                    zero = p;
                    break;
                }
            }
            if (zero != nullptr) {
                break;
            }
        }
        if (zero == nullptr) {
            continue;
        }

        ClearMatch match;
        match.body = candidate;
        match.load = load;
        match.reg = reg;
        match.call = calls[0].at;
        match.zero = zero;
        matches.push_back(match);
    }

    if (matches.empty()) {
        return Fail(error, "no function loads the focus cell once, calls the "
                           "setter's lose target once and stores zero to the "
                           "cell after it; ClearNamePlateFocus is not present");
    }
    if (matches.size() != 1) {
        return Fail(error, "more than one function loads the focus cell once, "
                           "calls the setter's lose target and zeroes the "
                           "cell; ClearNamePlateFocus is not unique");
    }
    out = matches[0];
    return true;
}

// `CGNamePlateFrame::GetNamePlateFocus`: the unique `mov rax,[rip+cell]; ret`.
// The 32-bit client's is `a1 04 12 ca 00 c3` at 0x00715C30.
bool FindGetter(const Image& image, const uint8_t* cell, uint8_t*& out,
                std::string& error) {
    std::vector<const uint8_t*> getters;
    for (const uint8_t* p = image.text.begin; Room(p, image.text.end, 8); ++p) {
        if ((p[0] & 0xF8) != 0x48 || p[1] != 0x8B || p[2] != 0x05 ||
            Add(p + 7, ReadI32(p + 3)) != cell || p[7] != 0xC3) {
            continue;
        }
        getters.push_back(p);
    }
    if (getters.empty()) {
        return Fail(error, "no `mov rax, [rip+cell]; ret` getter for the "
                           "focus cell; GetNamePlateFocus is not present");
    }
    if (getters.size() != 1) {
        return Fail(error, "the focus cell has " +
                               std::to_string(getters.size()) +
                               " `mov rax, [rip+cell]; ret` getter(s); "
                               "GetNamePlateFocus is not unique");
    }
    out = Mutable(getters[0]);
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

    SetterMatch setter;
    if (!FindSetter(image, body, setter, error)) {
        return false;
    }

    ClearMatch clear;
    if (!FindClear(image, body, setter, clear, error)) {
        return false;
    }

    uint8_t* getter = nullptr;
    if (!FindGetter(image, setter.cell, getter, error)) {
        return false;
    }

    Targets t;
    t.cell = reinterpret_cast<uint8_t**>(Mutable(setter.cell));
    t.setter = Mutable(setter.body.begin);
    t.clear = Mutable(clear.body.begin);
    t.getter = getter;
    t.lose = Mutable(setter.lose);
    t.gain = Mutable(setter.gain);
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
        "focusapi: CGNamePlateFrame::focus %p, setter %p, clear %p, "
        "getter %p, onLoseFocus %p, onGainFocus %p",
        static_cast<void*>(t.cell), static_cast<void*>(t.setter),
        static_cast<void*>(t.clear), static_cast<void*>(t.getter),
        static_cast<void*>(t.lose), static_cast<void*>(t.gain));
    return true;
}

bool Ready() { return g_ready; }

const Targets& Get() { return g_targets; }

void* FocusOn(const Targets& targets) {
    if (targets.cell == nullptr) {
        return nullptr;
    }
    void* plate = nullptr;
    std::memcpy(&plate, targets.cell, sizeof plate);
    return plate;
}

void* Focus() { return FocusOn(g_targets); }

bool IsFocusOn(const Targets& targets, const void* plate) {
    return plate != nullptr && plate == FocusOn(targets);
}

bool IsFocus(const void* plate) { return IsFocusOn(g_targets, plate); }

namespace {

// Upstream's `onFocusLost`/`onFocusGained` are the client's
// `OnLoseFocus`/`OnGainFocus`, both `__thiscall` in the 32-bit client and both
// returning the frame (`CGNamePlateFrame.h:79-80`).  On x64 the `this` pointer
// is the first integer argument and the return is in rax; the exchange ignores
// the returns, and the typedef keeps the argument shape the client calls.
using FocusCallbackFn = void* (*)(void* frame);

}  // namespace

bool ExchangeFocusOn(const Targets& targets, const void* plate) {
    if (targets.cell == nullptr) {
        return false;
    }
    void* old = nullptr;
    std::memcpy(&old, targets.cell, sizeof old);
    void* const next = const_cast<void*>(plate);
    if (old == next) {
        return false;
    }
    if (old != nullptr && targets.lose != nullptr) {
        reinterpret_cast<FocusCallbackFn>(targets.lose)(old);
    }
    std::memcpy(targets.cell, &next, sizeof next);
    if (next != nullptr && targets.gain != nullptr) {
        reinterpret_cast<FocusCallbackFn>(targets.gain)(next);
    }
    return true;
}

bool ExchangeFocus(const void* plate) {
    return ExchangeFocusOn(g_targets, plate);
}

void ClearFocusOn(const Targets& targets) {
    if (targets.cell == nullptr) {
        return;
    }
    void* old = nullptr;
    std::memcpy(&old, targets.cell, sizeof old);
    if (old != nullptr && targets.lose != nullptr) {
        reinterpret_cast<FocusCallbackFn>(targets.lose)(old);
    }
    void* const none = nullptr;
    std::memcpy(targets.cell, &none, sizeof none);
}

void ClearFocus() { ClearFocusOn(g_targets); }

}  // namespace focusapi
