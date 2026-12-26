// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// See `validate_api.h` for what this binds and why the client needs it at all.
//
// The two halves are deliberately separate: `CheckIn` is a claim about bytes
// and never touches the running client, and `Widen` is a claim about two
// globals whose values the client itself computed.  `Resolve` is the only
// function that does both, and it is the only one that needs a Waystone image.

#include "client/validate_api.h"

#include "client/image.h"
#include "log.h"

#include <windows.h>

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <string>
#include <utility>
#include <vector>

namespace validateapi {
namespace {

Targets g_targets;
bool    g_ready = false;

// The fatal path's format string, byte for byte.  This is the whole identity of
// the function: the client says this sentence once in its own binary.
constexpr char kLiteral[] = "Invalid function pointer: %p";
constexpr size_t kLiteralLen = sizeof(kLiteral) - 1;

// A `mov r64, [rip+disp32]` whose displacement is the one the client's compiler
// emits for a global.  Register selection is not part of the identity, so the
// four REX.W prefixes are all accepted and the register field in ModRM is
// ignored.
bool IsRexW(uint8_t b) {
    return b == 0x48 || b == 0x4C || b == 0x49 || b == 0x4D;
}

// The opcodes a RIP-relative reference to the literal can carry: lea (0x8D),
// mov loads and stores (0x8B/0x89) and the two compare spellings (0x3B/0x39).
// The client uses `lea r8, [rip+...]` on every release, but the check is about
// what the instruction *does* with the address, and the other four do the same
// thing to it.
bool IsWideOp(uint8_t b) {
    return b == 0x8B || b == 0x89 || b == 0x8D || b == 0x3B || b == 0x39;
}

bool IsRipWindow(const uint8_t* p) {
    return IsRexW(p[0]) && IsWideOp(p[1]) && (p[2] & 0xC7) == 0x05;
}

// The target of the 7-byte window at `p`, as an RVA.  `insn` is the same
// instruction's RVA; the target is `insn + 7 + disp32`.
int64_t RipTarget(uint64_t insn, const uint8_t* p) {
    int32_t disp;
    std::memcpy(&disp, p + 3, sizeof(disp));
    return static_cast<int64_t>(insn) + 7 + disp;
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

std::string Hex(uint64_t v) {
    char buf[32];
    std::snprintf(buf, sizeof(buf), "%#llx", static_cast<unsigned long long>(v));
    return buf;
}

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

bool CheckIn(const Image& image, BodyLookup body, Targets& out,
             std::string& error) {
    out = Targets{};

    if (image.base == nullptr || image.text.begin == nullptr ||
        image.text.end <= image.text.begin) {
        error = "the image has no executable section";
        return false;
    }
    if (image.data == nullptr || image.dataCount == 0) {
        error = "the image has no non-executable section to hold the literal";
        return false;
    }
    if (body == nullptr) {
        error = "no .pdata reader was supplied";
        return false;
    }

    // 1 -- the literal, exactly once in non-executable data.
    const uint8_t* literal = nullptr;
    size_t literalHits = 0;
    for (size_t i = 0; i < image.dataCount; ++i) {
        const Region& r = image.data[i];
        if (r.begin == nullptr || r.end <= r.begin) {
            continue;
        }
        const size_t n = r.size();
        if (n < kLiteralLen) {
            continue;
        }
        for (size_t k = 0; k + kLiteralLen <= n; ++k) {
            if (std::memcmp(r.begin + k, kLiteral, kLiteralLen) != 0) {
                continue;
            }
            ++literalHits;
            literal = r.begin + k;
            if (literalHits > 1) {
                error = "the \"Invalid function pointer: %p\" literal occurs "
                        "more than once in the data sections";
                return false;
            }
        }
    }
    if (literalHits == 0) {
        error = "the \"Invalid function pointer: %p\" literal was not found in "
                "any non-executable section";
        return false;
    }
    const uint64_t literalRva =
        static_cast<uint64_t>(literal - image.base);

    // 2 -- upstreams, and the one function they live in.
    std::vector<const uint8_t*> refs;
    for (const uint8_t* p = image.text.begin; p + 7 <= image.text.end; ++p) {
        if (!IsRipWindow(p)) {
            continue;
        }
        if (RipTarget(static_cast<uint64_t>(p - image.base), p) ==
            static_cast<int64_t>(literalRva)) {
            refs.push_back(p);
        }
    }
    if (refs.empty()) {
        error = "no instruction in .text references the literal";
        return false;
    }

    bool   haveBody = false;
    Body   function{};
    for (const uint8_t* ref : refs) {
        Body b;
        if (!body(ref, b)) {
            error = "upstream at RVA " +
                    Hex(static_cast<uint64_t>(ref - image.base)) +
                    " is not inside any .pdata function";
            return false;
        }
        if (b.begin == nullptr || b.end <= b.begin ||
            b.begin < image.text.begin || b.end > image.text.end) {
            error = "the .pdata reader returned a body outside .text for the "
                    "reference at RVA " +
                    Hex(static_cast<uint64_t>(ref - image.base));
            return false;
        }
        if (!haveBody) {
            function = b;
            haveBody = true;
            continue;
        }
        if (b.begin != function.begin || b.end != function.end) {
            error = "the literal is referenced from more than one function "
                    "(" +
                    Hex(static_cast<uint64_t>(function.begin - image.base)) +
                    " and " +
                    Hex(static_cast<uint64_t>(b.begin - image.base)) + ")";
            return false;
        }
    }

    // 3 -- the one adjacent pair of writable qwords the function loads.
    std::vector<const uint8_t*> loads;
    for (const uint8_t* p = function.begin; p + 7 <= function.end; ++p) {
        if (!IsRexW(p[0]) || p[1] != 0x8B || (p[2] & 0xC7) != 0x05) {
            continue;
        }
        const int64_t target =
            RipTarget(static_cast<uint64_t>(p - image.base), p);
        if (target < 0) {
            continue;
        }
        const uint8_t* const q =
            image.base + static_cast<uint64_t>(target);
        const Region* const r = RegionAt(image, q);
        if (r == nullptr || !r->writable) {
            continue;
        }
        if ((static_cast<uint64_t>(target) % 8) != 0) {
            continue;
        }
        if (static_cast<size_t>(r->end - q) < 8) {
            continue;
        }
        loads.push_back(q);
    }
    std::sort(loads.begin(), loads.end());
    loads.erase(std::unique(loads.begin(), loads.end()), loads.end());

    std::vector<std::pair<const uint8_t*, const uint8_t*>> pairs;
    for (const uint8_t* q : loads) {
        if (!std::binary_search(loads.begin(), loads.end(), q + 8)) {
            continue;
        }
        // The pair is two halves of one object; a pair split across sections
        // would mean two different globals that happen to be adjacent in the
        // image, which is not what the validator reads.
        if (RegionAt(image, q) != RegionAt(image, q + 8)) {
            continue;
        }
        pairs.emplace_back(q, q + 8);
    }
    if (pairs.size() != 1) {
        error = "found " + std::to_string(pairs.size()) +
                " adjacent pair(s) of loaded writable qwords in the validator, "
                "not one:";
        for (const auto& pair : pairs) {
            error += " [" + Hex(static_cast<uint64_t>(pair.first - image.base)) +
                     ", " + Hex(static_cast<uint64_t>(pair.second - image.base)) +
                     "]";
        }
        return false;
    }

    // 4 -- the prologue.  Waystone's `push rbx/rbp/rsi/rdi; sub rsp, 0x70`
    // and WowClient64's `push rsi; sub rsp, 0x80` are the two shapes the
    // tracked builds carry; each is a frame allocation matched to the body's
    // use of `[rsp+...]` for outgoing arguments.  A different frame is a
    // different function until proven otherwise, and this file does not prove
    // it.
    const size_t bodyLen = static_cast<size_t>(function.end - function.begin);
    if (bodyLen < 6) {
        error = "the validator is shorter than its own prologue";
        return false;
    }
    const uint8_t* const pro = function.begin;
    bool pushed = false;
    for (uint8_t push : kProloguePushes) {
        pushed = pushed || pro[1] == push;
    }
    const bool narrow =
        pro[0] == kProloguePrefix && pushed &&
        std::memcmp(pro + 2, kPrologueFrame, sizeof(kPrologueFrame)) == 0;
    const bool wide =
        bodyLen >= 2 + sizeof(kPrologueFrameWide) &&
        pro[0] == kProloguePrefix && pushed &&
        std::memcmp(pro + 2, kPrologueFrameWide,
                    sizeof(kPrologueFrameWide)) == 0;
    if (!narrow && !wide) {
        char bytes[32];
        std::snprintf(bytes, sizeof(bytes), "%02x %02x %02x %02x %02x %02x",
                      pro[0], pro[1], pro[2], pro[3], pro[4], pro[5]);
        error = std::string("the validator's prologue is ") + bytes +
                ", not `40 5? 48 83 EC 70` or `40 5? 48 81 EC 80 00 00 00`";
        return false;
    }

    out.validate = const_cast<uint8_t*>(function.begin);
    out.cellA = reinterpret_cast<uint64_t*>(const_cast<uint8_t*>(pairs[0].first));
    out.cellB = reinterpret_cast<uint64_t*>(const_cast<uint8_t*>(pairs[0].second));
    return true;
}

bool Widen(uint64_t* a, uint64_t* b, uint64_t expectedStart,
           uint64_t expectedEnd, std::string& error) {
    if (a == nullptr || b == nullptr) {
        error = "the bounds cells are null";
        return false;
    }
    volatile uint64_t* const va = a;
    volatile uint64_t* const vb = b;
    const uint64_t x = *va;
    const uint64_t y = *vb;

    // Which cell is the start and which is the end is a fact about the values
    // the client computed, not about the order the image loads them in -- see
    // the header.  Both orders of both proven values are accepted, and nothing
    // else is.
    volatile uint64_t* start = nullptr;
    volatile uint64_t* end = nullptr;
    if (x == kWidenedStart && y == kWidenedEnd) {
        start = va;
        end = vb;
    } else if (y == kWidenedStart && x == kWidenedEnd) {
        start = vb;
        end = va;
    } else if (x == expectedStart && y == expectedEnd) {
        start = va;
        end = vb;
    } else if (y == expectedStart && x == expectedEnd) {
        start = vb;
        end = va;
    } else {
        error = "the cells hold " + Hex(x) + " / " + Hex(y) +
                ", not the client's .text range " + Hex(expectedStart) + ".." +
                Hex(expectedEnd);
        return false;
    }

    if (*start == kWidenedStart && *end == kWidenedEnd) {
        return true;  // already widened by an earlier load of this DLL
    }

    // The end first.  The client re-derives the pair only when either member is
    // zero, and until the last store below the start is still the client's own
    // value; a validator call landing between the two stores therefore accepts
    // everything the finished write accepts above `.text` and never recomputes.
    *end = kWidenedEnd;
    *start = kWidenedStart;

    if (*start != kWidenedStart || *end != kWidenedEnd) {
        error = "the widened bounds did not read back (" + Hex(*start) + " / " +
                Hex(*end) + ")";
        return false;
    }
    return true;
}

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

    // `OsFindTextSectionBounds` reads the in-memory `ImageBase` and the first
    // section *named* `.text`.  The Windows loader rewrites `ImageBase` to the
    // real load address (measured on kernel32, user32, ntdll and the host
    // python: all four matched), which is what makes the client's globals hold
    // a usable range at all.  A module that was mapped without that fix-up
    // would have the client compare against its preferred address and fatal on
    // its own functions; this refuses rather than calling into that.
    if (nt->OptionalHeader.ImageBase !=
        static_cast<uint64_t>(reinterpret_cast<uintptr_t>(base))) {
        error = "the host's in-memory ImageBase is not its load address; the "
                "client would compute its .text bounds from the wrong base";
        return false;
    }

    Image image;
    image.base = base;
    std::vector<Region> data;
    bool haveText = false;
    const IMAGE_SECTION_HEADER* namedText = nullptr;
    const IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
    for (unsigned i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++sec) {
        if (namedText == nullptr &&
            std::strncmp(reinterpret_cast<const char*>(sec->Name), ".text", 8) ==
                0) {
            namedText = sec;
        }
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
    if (namedText == nullptr) {
        error = "the host has no section named .text";
        return false;
    }
    if (!haveText || data.empty()) {
        error = "the host module has no executable section or no data section";
        return false;
    }
    if (image.text.begin != base + namedText->VirtualAddress) {
        error = "the first executable section is not the section named .text; "
                "the client's bounds and this module's scan would disagree";
        return false;
    }
    image.data = data.data();
    image.dataCount = data.size();

    Targets targets;
    if (!CheckIn(image, &BodyFromPdata, targets, error)) {
        return false;
    }

    const uint64_t expectedStart =
        nt->OptionalHeader.ImageBase + namedText->VirtualAddress;
    const uint64_t expectedEnd =
        expectedStart + namedText->Misc.VirtualSize;

    // Before the client has validated anything the pair is still zero.  Ask it
    // to compute the pair rather than writing a range of our own: the values
    // must be the client's, or the comparison below proves nothing.  The probe
    // is the first byte of its own `.text`, which is inside the range by
    // definition; the validator only compares it and returns.
    volatile uint64_t* const cellA = targets.cellA;
    volatile uint64_t* const cellB = targets.cellB;
    if (*cellA == 0 || *cellB == 0) {
        wslog::Info("validateapi: the client has not computed its .text bounds "
                    "yet; asking it to before widening them");
        using ValidateFn = void (*)(const void*);
        reinterpret_cast<ValidateFn>(targets.validate)(
            reinterpret_cast<const void*>(
                static_cast<uintptr_t>(expectedStart)));
    }

    std::string problem;
    if (!Widen(targets.cellA, targets.cellB, expectedStart, expectedEnd,
               problem)) {
        error = problem;
        return false;
    }

    g_targets = targets;
    g_ready = true;
    wslog::Info(
        "validateapi: OsValidateFunctionPointer %p; the client's .text bounds "
        "%#llx..%#llx are widened to %#llx..%#llx, so a C function in this DLL "
        "passes the client's own check (upstream's 0x00D415B8 hack, "
        "Entry.cpp:45)",
        static_cast<void*>(targets.validate),
        static_cast<unsigned long long>(expectedStart),
        static_cast<unsigned long long>(expectedEnd),
        static_cast<unsigned long long>(kWidenedStart),
        static_cast<unsigned long long>(kWidenedEnd));
    return true;
}

bool Ready() { return g_ready; }

const Targets& Get() { return g_targets; }

}  // namespace validateapi
