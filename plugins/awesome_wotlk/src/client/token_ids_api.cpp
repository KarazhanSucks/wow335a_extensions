// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// The `Script_GetTokenIDsFromGUID` check.  the design notes is the measurement,
// `the analysis scripts` re-derives the signature by raw bytes and reaches
// the same body through the `"%s%s%s%d"` caller.  `token_ids_api.h` states the
// function, the token table and why the reverse direction is what a cast bar
// needs; this file is the check.
//
// The chain, and why each step is where it is:
//
//   A. The signature matches once.  It is 0x82 bytes of the entry's own
//      instructions -- the frame setup, the count's zeroing, the null-GUID
//      check, the two calls that find the active player, the `lea r12` that
//      loads the token-pointer array, and the first token's count store --
//      with every RIP displacement and every call operand wildcarded.  A match
//      pins the array `lea` at +0x5A and the `"player"` `lea` at +0x6C, and
//      ends on an instruction boundary.
//   B. The match is the start of a `.pdata` function of exactly 0x319 bytes
//      whose last eight bytes are the cold block's `C4 20 41 5F 41 5E 5F C3`.
//      The exception directory is the client's own statement of where the
//      function ends; the tail is measured identical on all nine executables.
//   C. The `lea r12,[rip+d]` at +0x5A names the table `s_tokenIDs[8]`: eight
//      qwords, each pointing into a writable section at a 32-byte buffer, the
//      eight buffers contiguous in one run, and the ninth qword not continuing
//      it.  This is the fact the append relies on -- a slot past the eighth is
//      the client's own buffer past the end, not another token slot.
//   D. The `lea rdx,[rip+d]` at +0x6C names `"player"`, the literal
//      `ScriptEvents.cpp:878` copies as the first token.  A body that matched
//      the pattern but stored some other first token would not be this list.
//
// Nothing here proves that the event path calls the entry; the caller is the
// answer key's claim and `the analysis scripts` measures it from the other
// direction.  The hook needs one address, and a second derived address would be
// a second thing that can disagree.

#include "client/token_ids_api.h"

#include "client/image.h"
#include "log.h"
#include "pattern.h"

#include <cstring>
#include <string>
#include <vector>

#include <windows.h>

namespace tokenidsapi {
namespace {

Targets g_targets;
bool g_ready = false;

constexpr const char* kTool = "docs/plugins/awesome_wotlk.md";

// The whole signature, 0x82 bytes.  Every RIP displacement and every call
// operand is wildcarded; every other byte is the measured form on all nine
// executables.  The last instruction is the first token copy's count store,
// `mov dword ptr [r14], eax`, so the pattern ends on an instruction boundary.
constexpr const char* kGetTokenIdsSig =
    "48 89 74 24 20 57 41 56 41 57 48 83 EC 20 33 F6 "
    "4C 8B F2 89 32 48 8B F9 48 39 31 0F 84 ?? ?? ?? "
    "?? E8 ?? ?? ?? ?? 41 B9 67 03 00 00 4C 8D 05 ?? "
    "?? ?? ?? BA 10 00 00 00 48 8B C8 E8 ?? ?? ?? ?? "
    "4C 8B F8 48 85 C0 0F 84 ?? ?? ?? ?? 48 8B 48 10 "
    "48 89 5C 24 40 4C 89 64 24 50 4C 8D 25 ?? ?? ?? "
    "?? 48 8B 11 48 39 17 75 ?? 49 63 06 48 8D 15 ?? "
    "?? ?? ?? 41 B8 20 00 00 00 49 8B 0C C4 FF C0 41 "
    "89 06 ";

constexpr size_t TokenCount(const char* sig) {
    size_t n = 0;
    for (const char* p = sig; *p != '\0'; ++p) {
        if (*p != ' ' && (p == sig || p[-1] == ' ')) {
            ++n;
        }
    }
    return n;
}

static_assert(TokenCount(kGetTokenIdsSig) == kSignatureSize,
              "kSignatureSize does not match the signature's text");
static_assert(kEntryExtent > kSignatureSize,
              "the function's extent has to run past the signature -- an "
              "extent that ended inside the pattern would leave the cold "
              "block unbounded");
static_assert(kTokensLeaAt + 7 <= kSignatureSize &&
                  kPlayerLeaAt + 7 <= kSignatureSize,
              "both `lea` sites have to lie inside the signature");
static_assert(kTokensLeaAt < kPlayerLeaAt,
              "the array load precedes the first token store, as the source "
              "states them");
static_assert(kTokenCapacity > 0 && kTokenBufferSize >= 16,
              "a nameplate token -- `nameplate` plus up to four digits -- has "
              "to fit in one buffer");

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

uint64_t ReadU64(const uint8_t* p) {
    uint64_t v = 0;
    std::memcpy(&v, p, sizeof v);
    return v;
}

bool Fail(std::string& error, const std::string& message) {
    error = "tokenidsapi: " + message;
    return false;
}

// A literal the body compares has to be *in data*, not in the code: a
// displacement that lands in `.text` would otherwise be read as a string that
// happens to sit next to some instructions.
bool InData(const Image& image, const uint8_t* p, size_t bytes) {
    if (p == nullptr || image.data == nullptr) {
        return false;
    }
    for (size_t i = 0; i < image.dataCount; ++i) {
        const Region& region = image.data[i];
        if (p >= region.begin && bytes <= region.size() &&
            static_cast<size_t>(region.end - p) >= bytes) {
            return true;
        }
    }
    return false;
}

// The token table is written by the client, so its entries and the buffers
// they name have to be writable data of the stated size.  This is the test the
// detour's append stands on: a slot it writes is a byte the client owns.
bool InWritable(const Image& image, const uint8_t* p, size_t bytes) {
    if (p == nullptr || image.data == nullptr) {
        return false;
    }
    for (size_t i = 0; i < image.dataCount; ++i) {
        const Region& region = image.data[i];
        if (!region.writable || p < region.begin || p >= region.end ||
            bytes > region.size()) {
            continue;
        }
        if (static_cast<size_t>(region.end - p) >= bytes) {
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
    // `C4 20 41 5F 41 5E 5F C3`: the cold block's `add rsp, 0x20`, its three
    // pops and its `ret`.  Unlike the resolver's tail this one has no operand
    // the linker moves, so every byte is checked.
    static constexpr uint8_t kTail[8] = {0xC4, 0x20, 0x41, 0x5F,
                                         0x41, 0x5E, 0x5F, 0xC3};
    if (std::memcmp(extent.end - sizeof kTail, kTail, sizeof kTail) != 0) {
        return Fail(error, "the function's last eight bytes are not the "
                           "measured `C4 20 41 5F 41 5E 5F C3`; the extent "
                           "does not end where the body's cold block does");
    }

    // --- C: the token table -------------------------------------------------
    const uint8_t* const array_site = entry + kTokensLeaAt;
    if (array_site[0] != 0x4C || array_site[1] != 0x8D ||
        array_site[2] != 0x25) {
        return Fail(error, "the bytes at +" + Hex(kTokensLeaAt) +
                               " are not `lea r12,[rip+d]`; the token table "
                               "the body fills is not there");
    }
    const uint8_t* const table =
        array_site + 7 + ReadI32(array_site + 3);
    // Nine qwords: the eight slots and the one after them, which the capacity
    // check reads -- and which has to be readable in the same section for that
    // read to be safe.
    constexpr size_t kTableBytes = (kTokenCapacity + 1) * sizeof(uint64_t);
    if (!InWritable(image, table, kTableBytes)) {
        return Fail(error, "the `lea r12` at +" + Hex(kTokensLeaAt) +
                               " lands at " + Hex(RvaOf(image, table)) +
                               ", which is not a writable run of nine "
                               "pointers; the token table is not the one the "
                               "body fills");
    }

    const uint8_t* buffers[kTokenCapacity] = {};
    for (size_t i = 0; i < kTokenCapacity; ++i) {
        const uint64_t raw = ReadU64(table + sizeof(uint64_t) * i);
        const uint8_t* const buffer =
            reinterpret_cast<const uint8_t*>(static_cast<uintptr_t>(raw));
        if (!InWritable(image, buffer, kTokenBufferSize)) {
            return Fail(error, "slot " + std::to_string(i) + " of the token "
                               "table at " + Hex(RvaOf(image, table)) +
                               " names " + Hex(raw) +
                               ", which is not a writable " +
                               Hex(kTokenBufferSize) + "-byte buffer");
        }
        buffers[i] = buffer;
    }
    for (size_t i = 0; i + 1 < kTokenCapacity; ++i) {
        if (buffers[i + 1] != buffers[i] + kTokenBufferSize) {
            return Fail(error, "token slots " + std::to_string(i) + " and " +
                                   std::to_string(i + 1) +
                                   " are not adjacent " +
                                   Hex(kTokenBufferSize) +
                                   "-byte buffers; the table is not the "
                                   "contiguous run the client's static "
                                   "arrays are");
        }
    }
    const uint64_t ninth = ReadU64(table + sizeof(uint64_t) * kTokenCapacity);
    if (ninth == static_cast<uint64_t>(reinterpret_cast<uintptr_t>(
                     buffers[kTokenCapacity - 1] + kTokenBufferSize))) {
        return Fail(error, "the ninth pointer continues the buffer run; the "
                           "measured capacity is not " +
                               std::to_string(kTokenCapacity) +
                               " and the append would leave the client's own "
                               "table");
    }

    // --- D: the first token's literal --------------------------------------
    const uint8_t* const player_site = entry + kPlayerLeaAt;
    if (player_site[0] != 0x48 || player_site[1] != 0x8D ||
        player_site[2] != 0x15) {
        return Fail(error, "the bytes at +" + Hex(kPlayerLeaAt) +
                               " are not `lea rdx,[rip+d]`; the first token "
                               "store the source states is not there");
    }
    const uint8_t* const player =
        player_site + 7 + ReadI32(player_site + 3);
    if (!InData(image, player, 7)) {
        return Fail(error, "the `lea` at +" + Hex(kPlayerLeaAt) +
                               " lands at " + Hex(RvaOf(image, player)) +
                               ", which is not in a data section; a literal "
                               "read out of code is not a string");
    }
    if (std::memcmp(player, "player", 6) != 0 || player[6] != '\0') {
        return Fail(error, "the `lea` at +" + Hex(kPlayerLeaAt) +
                               " names a string that is not `player`; the "
                               "body is not the token list the signature was "
                               "measured on");
    }

    Targets t;
    t.entry = entry;
    t.tokens = const_cast<uint8_t*>(table);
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
        error = "tokenidsapi: the host module is not a PE image";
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
        error = "tokenidsapi: the host module has no executable section or no "
                "data section";
        return false;
    }
    image.data = data.data();
    image.dataCount = data.size();

    uint8_t* textBase = nullptr;
    size_t textSize = 0;
    if (!pattern::CodeSection(textBase, textSize)) {
        error = "tokenidsapi: the host module has no .text section to scan";
        return false;
    }
    uint8_t* const entry = pattern::Unique(textBase, textSize, kGetTokenIdsSig,
                                           "Script_GetTokenIDsFromGUID", kTool,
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

    wslog::Info("tokenidsapi: Script_GetTokenIDsFromGUID %p (0x%zx bytes, %zu "
                "token slots at %p)",
                static_cast<void*>(t.entry), t.size, kTokenCapacity,
                static_cast<void*>(t.tokens));
    return true;
}

bool Ready() { return g_ready; }

const Targets& Get() { return g_targets; }

}  // namespace tokenidsapi
