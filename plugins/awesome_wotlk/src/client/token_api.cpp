// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// The `Script_GetGUIDFromString` check.  the design notes is the measurement,
// `the analysis scripts` re-derives the signature by raw bytes and
// `the analysis scripts` reaches the same body through its caller.
// `token_api.h` states the function, the four literals and why the resolver is
// upstream's insertion point; this file is the check.
//
// The chain, and why each step is where it is:
//
//   A. The signature matches once.  It is 0xC9 bytes of the entry's own
//      instructions -- the frame setup, the cookie load, the two calls that
//      open the script context, the name-copy loop's first pass and four
//      `SStrCmpI` comparisons -- with every RIP displacement and every call
//      operand wildcarded.  A match pins the four `lea` opcodes at the offsets
//      the header tabulates, and ends exactly on the fourth one.
//   B. The match is the start of a `.pdata` function of exactly 0x4CC bytes
//      whose tail is `pop rbp; ret; call rel32; int3`.  The exception directory
//      is the client's own statement of where the function ends, and the tail
//      is the epilogue plus the cold block the compiler leaves after it --
//      measured identical in shape on all nine releases.
//   C. The four `lea rdx,[rip+d]` sites name `-target`, `-pet`, `-target-` and
//      `-pet-`, the literals `ScriptEvents.cpp:496-506` compares before it
//      breaks the name loop.  A body that matched the pattern but presented
//      four other strings at those offsets would be a different parser, and
//      this is the step that refuses it.
//
// Nothing here proves that `Script_GetGUIDFromToken` calls the entry; the
// caller is the answer key's claim and `the analysis scripts` measures
// it from the other direction.  The hook needs one address, and a second
// derived address would be a second thing that can disagree.

#include "client/token_api.h"

#include "client/image.h"
#include "log.h"
#include "pattern.h"

#include <cstring>
#include <string>
#include <vector>

#include <windows.h>

namespace tokenapi {
namespace {

Targets g_targets;
bool g_ready = false;

constexpr const char* kTool = "docs/plugins/awesome_wotlk.md";

// The whole signature, 0xC9 bytes.  Every RIP displacement and every call
// operand is wildcarded; every other byte is the measured form on all nine
// executable-bearing releases.  The last byte is the fourth `-pet-` compare's
// `lea`, and the instruction's seven bytes end exactly on it.
constexpr const char* kFromStringSig =
    "48 89 5C 24 18 48 89 74 24 20 55 57 41 55 41 56 "
    "41 57 48 8B EC 48 81 EC 80 00 00 00 48 8B 05 ?? "
    "?? ?? ?? 48 33 C4 48 89 45 F0 4C 8B FA 48 8B F9 "
    "E8 ?? ?? ?? ?? 41 B9 EA 01 00 00 4C 8D 05 ?? ?? "
    "?? ?? BA 10 00 00 00 48 8B C8 E8 ?? ?? ?? ?? 4C "
    "8B 0F 33 DB 45 32 F6 4C 8B E8 8B F3 41 38 19 0F "
    "84 9D 00 00 00 83 FE 30 0F 83 8B 00 00 00 41 80 "
    "39 2D 75 67 41 B8 FF FF FF 7F 48 8D 15 ?? ?? ?? "
    "?? 49 8B C9 E8 ?? ?? ?? ?? 85 C0 74 75 48 8B 0F "
    "48 8D 15 ?? ?? ?? ?? 41 B8 FF FF FF 7F E8 ?? ?? "
    "?? ?? 85 C0 74 5C 48 8B 0F 48 8D 15 ?? ?? ?? ?? "
    "41 B8 08 00 00 00 E8 ?? ?? ?? ?? 85 C0 74 43 48 "
    "8B 0F 48 8D 15 ?? ?? ?? ?? ";

constexpr size_t TokenCount(const char* sig) {
    size_t n = 0;
    for (const char* p = sig; *p != '\0'; ++p) {
        if (*p != ' ' && (p == sig || p[-1] == ' ')) {
            ++n;
        }
    }
    return n;
}

static_assert(TokenCount(kFromStringSig) == kSignatureSize,
              "kSignatureSize does not match the signature's text");
static_assert(kEntryExtent > kSignatureSize,
              "the function's extent has to run past the signature -- an "
              "extent that ended inside the pattern would leave the cold "
              "block unbounded");
static_assert(kTargetLeaAt + 7 <= kSignatureSize &&
                  kPetLeaAt + 7 <= kSignatureSize &&
                  kTargetDashLeaAt + 7 <= kSignatureSize &&
                  kPetDashLeaAt + 7 == kSignatureSize,
              "the four `lea` sites have to lie inside the signature, and the "
              "last one has to end exactly on its final byte");
static_assert(kTargetLeaAt < kPetLeaAt && kPetLeaAt < kTargetDashLeaAt &&
                  kTargetDashLeaAt < kPetDashLeaAt,
              "the four literals are read in the order the source states them");

// --- reading bytes ----------------------------------------------------------

std::string Hex(uint64_t v) {
    static const char kDigits[] = "0123456789abcdef";
    std::string out;
    do {
        out.insert(out.begin(), kDigits[v & 0xF]);
        v >>= 4;
    } while (v != 0);
    return "0x" + out;
}

uint64_t RvaOf(const Image& image, const uint8_t* p) {
    return static_cast<uint64_t>(reinterpret_cast<uintptr_t>(p) -
                                 reinterpret_cast<uintptr_t>(image.base));
}

int32_t ReadI32(const uint8_t* p) {
    int32_t v = 0;
    std::memcpy(&v, p, sizeof v);
    return v;
}

bool Fail(std::string& error, const std::string& message) {
    error = "tokenapi: " + message;
    return false;
}

// A literal the body compares has to be *in data*, not in the code: a
// displacement that lands in `.text` would otherwise be read as a string that
// happens to sit next to some instructions.
bool InData(const Image& image, const uint8_t* p) {
    if (p == nullptr || image.data == nullptr) {
        return false;
    }
    for (size_t i = 0; i < image.dataCount; ++i) {
        const Region& region = image.data[i];
        if (p >= region.begin && p < region.end) {
            return true;
        }
    }
    return false;
}

}  // namespace

// --- the check --------------------------------------------------------------

bool CheckIn(const Image& image, uint8_t* entry, BodyLookup body, Targets& out,
             std::string& error) {
    out = Targets{};

    if (image.base == nullptr || image.text.begin == nullptr ||
        image.text.end <= image.text.begin) {
        return Fail(error, "the image has no executable section");
    }
    if (entry == nullptr) {
        return Fail(error, "there is no entry address to check");
    }
    if (entry < image.text.begin ||
        static_cast<size_t>(image.text.end - entry) < kSignatureSize) {
        return Fail(error, "the entry at " + Hex(RvaOf(image, entry)) +
                               " leaves fewer than " + Hex(kSignatureSize) +
                               " bytes of .text, where the signature is " +
                               Hex(kSignatureSize) + " bytes long");
    }

    // --- B: the boundary ----------------------------------------------------
    Body extent;
    if (body == nullptr || !body(entry, extent)) {
        return Fail(error, "the match at " + Hex(RvaOf(image, entry)) +
                               " has no `.pdata` extent; the end of the body "
                               "is not stated and the function is not bounded");
    }
    if (extent.begin != entry) {
        return Fail(error, "the `.pdata` function containing the match begins "
                           "at " + Hex(RvaOf(image, extent.begin)) +
                               ", not at the match at " +
                               Hex(RvaOf(image, entry)) +
                               "; the signature is not the function's entry");
    }
    if (static_cast<size_t>(extent.end - entry) != kEntryExtent) {
        return Fail(error, "the function is " +
                               std::to_string(extent.end - entry) +
                               " bytes, not the measured " + Hex(kEntryExtent) +
                               "; the body's extent has changed");
    }
    if (extent.end > image.text.end) {
        return Fail(error, "the function's extent ends at " +
                               Hex(RvaOf(image, extent.end)) +
                               ", past the end of .text");
    }
    // The last eight bytes are `5D C3 E8 <disp32> CC`: the epilogue's
    // `pop rbp; ret`, then the compiler's cold six-byte block.  The shape is
    // what is checked; the displacement is the field the linker moves.
    if (extent.end[-8] != 0x5D || extent.end[-7] != 0xC3 ||
        extent.end[-6] != 0xE8 || extent.end[-1] != 0xCC) {
        return Fail(error, "the function's last eight bytes are not the "
                           "measured `5D C3 E8 ...... CC`; the extent does not "
                           "end where the body's epilogue and cold block do");
    }

    // --- C: the four literals ----------------------------------------------
    struct Literal {
        size_t at;
        const char* text;
    };
    const Literal literals[] = {
        {kTargetLeaAt, "-target"},
        {kPetLeaAt, "-pet"},
        {kTargetDashLeaAt, "-target-"},
        {kPetDashLeaAt, "-pet-"},
    };
    for (const Literal& literal : literals) {
        const uint8_t* const site = entry + literal.at;
        if (site[0] != 0x48 || site[1] != 0x8D || site[2] != 0x15) {
            return Fail(error, "the bytes at +" + Hex(literal.at) +
                                   " are not `lea rdx,[rip+d]`; the literal "
                                   "site the source states is not there");
        }
        const uint8_t* const target = site + 7 + ReadI32(site + 3);
        if (!InData(image, target)) {
            return Fail(error, "the `lea` at +" + Hex(literal.at) +
                                   " lands at " + Hex(RvaOf(image, target)) +
                                   ", which is not in a data section; a "
                                   "literal read out of code is not a string");
        }
        const size_t length = std::strlen(literal.text);
        if (std::memcmp(target, literal.text, length) != 0 ||
            target[length] != '\0') {
            return Fail(error, "the `lea` at +" + Hex(literal.at) +
                                   " names a string that is not `" +
                                   literal.text +
                                   "`; the body is not the parser the "
                                   "signature was measured on");
        }
    }

    Targets t;
    t.fromString = entry;
    t.size = static_cast<size_t>(extent.end - entry);
    out = t;
    return true;
}

// --- the host module --------------------------------------------------------

namespace {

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
        error = "tokenapi: the host module is not a PE image";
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
        error = "tokenapi: the host module has no executable section or no "
                "data section";
        return false;
    }
    image.data = data.data();
    image.dataCount = data.size();

    uint8_t* textBase = nullptr;
    size_t textSize = 0;
    if (!pattern::CodeSection(textBase, textSize)) {
        error = "tokenapi: the host module has no .text section to scan";
        return false;
    }
    uint8_t* const entry = pattern::Unique(textBase, textSize, kFromStringSig,
                                           "Script_GetGUIDFromString", kTool,
                                           error);
    if (entry == nullptr) {
        return false;
    }

    Targets t;
    if (!CheckIn(image, entry, BodyFromPdata, t, error)) {
        return false;
    }

    g_targets = t;
    g_ready = true;

    wslog::Info("tokenapi: Script_GetGUIDFromString %p (0x%zx bytes)",
                static_cast<void*>(t.fromString), t.size);
    return true;
}

bool Ready() { return g_ready; }

const Targets& Get() { return g_targets; }

}  // namespace tokenapi
