// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// The `FrameScript_Execute` check.  the design notes is the measurement,
// `the analysis scripts` re-derives the signature by raw bytes
// and `the analysis scripts` runs the same rules through
// Capstone.  `script_api.h` states the function and its six calls; this file is
// the check.
//
// The chain, and why each step is where it is:
//
//   A. The signature matches once.  It is 0xAC bytes of the entry's own
//      instructions -- prologue, both taint tests, the three argument-setup
//      runs, both `pcall` arms and the stack cleanup -- with every RIP
//      displacement and every call operand wildcarded.  A match pins all six
//      call opcodes at the offsets the header tabulates.
//   B. The match is the start of a `.pdata` function of exactly 0xEF bytes
//      ending on `C3`.  The signature deliberately stops at the last call; the
//      epilogue that follows is code, and the exception directory is the
//      client's own statement of where the function ends.
//   C. Six call targets.  +0x56, +0x7E, +0x91 and +0xA7 must be
//      `lua_rawgeti`, `lua_pcall` (twice) and `lua_settop` -- the three
//      functions `luaapi` already bound, passed in as `Anchors`.  This is the
//      step that refuses a function which opens a chunk, saves the stack and
//      calls a loader, but is not the frame script's executor: its known calls
//      would land somewhere else.
//   D. The two callees the body names and nothing else the plugin binds: +0x38
//      (`SStrLen`) and +0x67 (`luaL_loadbuffer`).  Each has to be a `.text`
//      function whose `.pdata` extent *begins* at the call's target, because a
//      call into the middle of a function is not a call to the function.  The
//      five distinct callees have to be five addresses -- `lua_pcall` twice is
//      the one repeat the source states -- and none may be the entry itself,
//      which would be a function that calls itself.
//
// Nothing here reproduces the taint bookkeeping.  The three globals the body
// reads and writes are not measured, and calling the client's function is the
// protocol; see the header's last paragraph.

#include "client/script_api.h"

#include "client/image.h"
#include "log.h"
#include "pattern.h"

#include <cstring>
#include <string>
#include <vector>

namespace scriptapi {
namespace {

Targets g_targets;
bool g_ready = false;

constexpr const char* kTool = "docs/plugins/awesome_wotlk.md";

// The whole signature, 0xAC bytes.  Every RIP displacement and every call
// operand is wildcarded; every other byte is the measured form on all nine
// executable-bearing releases.  The last call ends exactly on the pattern's
// last byte, which is why `kSignatureSize` is also the offset past it.
constexpr const char* kFrameScriptExecuteSig =
    "48 89 5C 24 08 48 89 6C 24 10 56 57 41 56 48 83 EC 20 "
    "83 05 ?? ?? ?? ?? 01 "
    "4C 8B F2 48 8B 35 ?? ?? ?? ?? 48 8B E9 74 10 "
    "83 3D ?? ?? ?? ?? 00 75 07 "
    "4C 89 05 ?? ?? ?? ?? "
    "E8 ?? ?? ?? ?? "
    "48 8B 3D ?? ?? ?? ?? BA F0 D8 FF FF 44 8B 05 ?? ?? ?? ?? "
    "48 8B CF 48 8B D8 "
    "E8 ?? ?? ?? ?? "
    "4D 8B CE 4C 8B C3 48 8B D5 48 8B CF "
    "E8 ?? ?? ?? ?? "
    "45 33 C0 48 8B CF 85 C0 74 13 45 33 C9 BA 01 00 00 00 "
    "E8 ?? ?? ?? ?? "
    "85 C0 75 18 EB 23 41 B9 FE FF FF FF 33 D2 "
    "E8 ?? ?? ?? ?? "
    "BA FD FF FF FF 85 C0 75 05 BA FE FF FF FF 48 8B CF "
    "E8 ?? ?? ?? ??";
constexpr size_t kSignatureLen = 0xAC;

constexpr size_t TokenCount(const char* sig) {
    size_t n = 0;
    for (const char* p = sig; *p != '\0'; ++p) {
        if (*p != ' ' && (p == sig || p[-1] == ' ')) {
            ++n;
        }
    }
    return n;
}

static_assert(TokenCount(kFrameScriptExecuteSig) == kSignatureLen,
              "kSignatureSize does not match the signature's text");
static_assert(kSignatureLen == kSignatureSize,
              "the .cpp's own copy of the pattern length and the header's "
              "statement of it have to be one number");
static_assert(kEntryExtent > kSignatureSize,
              "the function's extent has to run past the signature -- an "
              "extent that ended inside the pattern would leave the epilogue "
              "unbounded");
static_assert(kSetTopCallAt + 5 == kSignatureSize,
              "the last call has to end exactly on the signature's last byte");
static_assert(kStrLenCallAt < kRawGetICallAt &&
                  kRawGetICallAt < kLoadBufferCallAt &&
                  kLoadBufferCallAt < kPcallCallAt &&
                  kPcallCallAt < kPcallAgainAt &&
                  kPcallAgainAt < kSetTopCallAt,
              "the six call offsets are read in the order the body states them");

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
    error = "scriptapi: " + message;
    return false;
}

bool InText(const Image& image, const uint8_t* p) {
    return p != nullptr && image.text.begin != nullptr &&
           p >= image.text.begin && p < image.text.end;
}

}  // namespace

// --- the check --------------------------------------------------------------

bool CheckIn(const Image& image, uint8_t* entry, const Anchors& anchors,
             BodyLookup body, Targets& out, std::string& error) {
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
    if (anchors.rawGetI == nullptr || anchors.pcall == nullptr ||
        anchors.setTop == nullptr) {
        return Fail(error, "one of the three Lua anchors (lua_rawgeti, "
                           "lua_pcall, lua_settop) is null; a "
                           "FrameScript_Execute whose known calls cannot be "
                           "checked is not bound");
    }

    // --- B: the boundary ----------------------------------------------------
    //
    // The signature stops at the last call and the epilogue follows it, so the
    // extent is where the function's end is stated.  Requiring the exact
    // measured length rather than "at least the signature" is what makes the
    // epilogue bounded: the address the signature matched is the beginning of
    // *this* function, not a run of bytes that starts inside another one.
    Body extent;
    if (body == nullptr || !body(entry, extent)) {
        return Fail(error, "the match at " + Hex(RvaOf(image, entry)) +
                               " has no `.pdata` extent; the epilogue's end is "
                               "not stated and the function is not bounded");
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
    if (extent.end[-1] != 0xC3) {
        return Fail(error, "the function's last byte is 0x" +
                               Hex(extent.end[-1]) +
                               ", not `ret`; the extent does not end where the "
                               "body's epilogue does");
    }

    // --- C: the six calls, and the three that are known --------------------
    struct Site {
        size_t at;
        const char* what;
    };
    const Site sites[] = {
        {kStrLenCallAt, "SStrLen"},
        {kRawGetICallAt, "lua_rawgeti"},
        {kLoadBufferCallAt, "luaL_loadbuffer"},
        {kPcallCallAt, "lua_pcall"},
        {kPcallAgainAt, "lua_pcall"},
        {kSetTopCallAt, "lua_settop"},
    };
    for (const Site& site : sites) {
        if (entry[site.at] != 0xE8) {
            return Fail(error, "the byte at +" + Hex(site.at) + " is " +
                                   Hex(entry[site.at]) +
                                   ", not a call opcode; the function does not "
                                   "call " + site.what + " there");
        }
    }

    const auto target = [entry](size_t at) {
        return entry + at + 5 + ReadI32(entry + at + 1);
    };
    const uint8_t* const strLen = target(kStrLenCallAt);
    const uint8_t* const rawGetI = target(kRawGetICallAt);
    const uint8_t* const loadBuffer = target(kLoadBufferCallAt);
    const uint8_t* const pcallFirst = target(kPcallCallAt);
    const uint8_t* const pcallAgain = target(kPcallAgainAt);
    const uint8_t* const setTop = target(kSetTopCallAt);

    struct Callee {
        const char* what;
        const uint8_t* at;
    };
    const Callee callees[] = {
        {"SStrLen", strLen},
        {"lua_rawgeti", rawGetI},
        {"luaL_loadbuffer", loadBuffer},
        {"lua_pcall", pcallFirst},
        {"lua_settop", setTop},
    };
    for (const Callee& callee : callees) {
        if (!InText(image, callee.at)) {
            return Fail(error, std::string("the call the body makes to ") +
                                   callee.what +
                                   " lands outside .text; a call into data is "
                                   "not a function and is not followed");
        }
    }
    if (pcallFirst != pcallAgain) {
        return Fail(error, "the two `lua_pcall` sites name different functions "
                           "(rva " + Hex(RvaOf(image, pcallFirst)) + " and " +
                               Hex(RvaOf(image, pcallAgain)) +
                               "); the source's two arms call one function");
    }
    for (size_t i = 0; i < 5; ++i) {
        for (size_t j = i + 1; j < 5; ++j) {
            if (callees[i].at == callees[j].at) {
                return Fail(error, std::string("the calls to ") +
                                       callees[i].what + " and " +
                                       callees[j].what +
                                       " name one address, rva " +
                                       Hex(RvaOf(image, callees[i].at)) +
                                       "; the body's six calls resolve to five "
                                       "functions");
            }
        }
    }
    for (const Callee& callee : callees) {
        if (callee.at == entry) {
            return Fail(error, std::string("the call to ") + callee.what +
                                   " names the entry itself; a function that "
                                   "calls itself is not this body");
        }
    }

    // The three anchors, one at a time so that the message names which call
    // disagrees rather than that one of them does.
    const uint8_t* const wantRawGetI =
        static_cast<const uint8_t*>(anchors.rawGetI);
    const uint8_t* const wantPcall = static_cast<const uint8_t*>(anchors.pcall);
    const uint8_t* const wantSetTop = static_cast<const uint8_t*>(anchors.setTop);
    if (rawGetI != wantRawGetI) {
        return Fail(error, "the call at +" + Hex(kRawGetICallAt) + " lands on "
                           "rva " + Hex(RvaOf(image, rawGetI)) +
                               ", not luaapi's lua_rawgeti at rva " +
                               Hex(RvaOf(image, wantRawGetI)) +
                               "; the registry lookup is not the one the plugin "
                               "bound");
    }
    if (pcallFirst != wantPcall) {
        return Fail(error, "the call at +" + Hex(kPcallCallAt) + " lands on rva " +
                               Hex(RvaOf(image, pcallFirst)) +
                               ", not luaapi's lua_pcall at rva " +
                               Hex(RvaOf(image, wantPcall)) +
                               "; the load-error arm is not the one the plugin "
                               "bound");
    }
    if (pcallAgain != wantPcall) {
        return Fail(error, "the call at +" + Hex(kPcallAgainAt) +
                               " lands on rva " + Hex(RvaOf(image, pcallAgain)) +
                               ", not luaapi's lua_pcall at rva " +
                               Hex(RvaOf(image, wantPcall)) +
                               "; the success arm is not the one the plugin "
                               "bound");
    }
    if (setTop != wantSetTop) {
        return Fail(error, "the call at +" + Hex(kSetTopCallAt) +
                               " lands on rva " + Hex(RvaOf(image, setTop)) +
                               ", not luaapi's lua_settop at rva " +
                               Hex(RvaOf(image, wantSetTop)) +
                               "; the stack cleanup is not the one the plugin "
                               "bound");
    }

    // --- D: the two derived callees ----------------------------------------
    Body strLenBody;
    Body loadBufferBody;
    if (!body(strLen, strLenBody)) {
        return Fail(error, "SStrLen, called at +" + Hex(kStrLenCallAt) +
                               ", has no `.pdata` extent");
    }
    if (strLenBody.begin != strLen) {
        return Fail(error, "the call at +" + Hex(kStrLenCallAt) +
                               " lands inside the function at rva " +
                               Hex(RvaOf(image, strLenBody.begin)) +
                               ", not at its entry; the length call does not "
                               "name SStrLen");
    }
    if (!body(loadBuffer, loadBufferBody)) {
        return Fail(error, "luaL_loadbuffer, called at +" +
                               Hex(kLoadBufferCallAt) + ", has no `.pdata` "
                               "extent");
    }
    if (loadBufferBody.begin != loadBuffer) {
        return Fail(error, "the call at +" + Hex(kLoadBufferCallAt) +
                               " lands inside the function at rva " +
                               Hex(RvaOf(image, loadBufferBody.begin)) +
                               ", not at its entry; the chunk load does not "
                               "name luaL_loadbuffer");
    }

    Targets t;
    t.execute = entry;
    t.strLen = const_cast<uint8_t*>(strLen);
    t.rawGetI = const_cast<uint8_t*>(rawGetI);
    t.loadBuffer = const_cast<uint8_t*>(loadBuffer);
    t.pcall = const_cast<uint8_t*>(pcallFirst);
    t.setTop = const_cast<uint8_t*>(setTop);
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

bool Resolve(const Anchors& anchors, std::string& error) {
    g_targets = Targets{};
    g_ready = false;

    const uint8_t* const base = image::Base();
    const IMAGE_NT_HEADERS* const nt = image::NtHeaders();
    if (base == nullptr || nt == nullptr) {
        error = "scriptapi: the host module is not a PE image";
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
        error = "scriptapi: the host module has no executable section or no "
                "data section";
        return false;
    }
    image.data = data.data();
    image.dataCount = data.size();

    uint8_t* textBase = nullptr;
    size_t textSize = 0;
    if (!pattern::CodeSection(textBase, textSize)) {
        error = "scriptapi: the host module has no .text section to scan";
        return false;
    }
    uint8_t* const entry = pattern::Unique(textBase, textSize,
                                           kFrameScriptExecuteSig,
                                           "FrameScript_Execute", kTool, error);
    if (entry == nullptr) {
        return false;
    }

    Targets t;
    if (!CheckIn(image, entry, anchors, BodyFromPdata, t, error)) {
        return false;
    }

    g_targets = t;
    g_ready = true;

    wslog::Info(
        "scriptapi: FrameScript_Execute %p (0x%zx bytes); SStrLen %p, "
        "lua_rawgeti %p, luaL_loadbuffer %p, lua_pcall %p, lua_settop %p",
        static_cast<void*>(t.execute), t.size, static_cast<void*>(t.strLen),
        static_cast<void*>(t.rawGetI), static_cast<void*>(t.loadBuffer),
        static_cast<void*>(t.pcall), static_cast<void*>(t.setTop));
    return true;
}

bool Ready() { return g_ready; }

const Targets& Get() { return g_targets; }

}  // namespace scriptapi
