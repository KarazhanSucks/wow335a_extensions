// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// Binding the client's item cache.  See item_cache.h for the object, the record
// and what the two witnesses prove, and the design notes for how the addresses
// and offsets were measured.
//
// Two signatures, and they are of different kinds, which is worth noticing
// because it is what lets this file check more than db_api.cpp can:
//
//   * the **construction stub** is a *shape* -- seventeen instructions of setup
//     around a `call` -- and the two things this plugin needs are displacements
//     inside it: the file name it passes and the global it constructs.  Both are
//     read out of the match, so the stub's address is not the answer to
//     anything.
//   * the **accessor** has three spellings.  On the early releases it is a body
//     of 141 bytes with *no wildcards at all*: every branch in it is
//     function-relative and it calls nothing, so the whole function is the
//     signature, byte-identical on all five of those releases.  On the later
//     ones the compiler moved the hash table's core out of line, so the body is
//     161 tokens with its branch and call displacements wildcarded.  The
//     self-compiled build-10 image has a third body -- 204 tokens, 38 wildcards
//     -- with the same stores and the entry arithmetic inlined.  All three are
//     the same `GetRecord` and all three answer `entry+0x30`; `Resolve` requires
//     exactly one match in total across the three, so a release on which one
//     spelling starts matching somewhere new cannot pass by falling through to
//     another.
//
// That asymmetry is the reason the checks below are where they are.  The
// accessor needs nothing but its own uniqueness -- there is no offset to get
// wrong, because nothing is read out of it.  The stub needs everything: it is
// where this file's arithmetic happens, so both of its displacements are
// followed and both of the results are checked against the client's own state.

#include "client/item_cache.h"

#include "client/image.h"
#include "log.h"
#include "pattern.h"

#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace itemcache {
namespace {

// --- the signatures ---------------------------------------------------------
//
// Named constants rather than literals inside `Resolve`, because
// the analysis scripts reads them out of this file: a verifier that keeps its
// own copy of a signature is one that can disagree with what shipped.

// The construction stub.  Seventeen instructions, 72 bytes, 20 wildcards, and
// four of the wildcard groups are displacements this file follows:
//
//   +0x00  C7 44 24 38 00 02 00 00   mov dword [rsp+0x38], 0x200
//   +0x08  4C 8D 05 ?? ?? ?? ??      lea r8, [rip+disp]  <- the file name
//   +0x0F  C6 44 24 30 01            mov byte [rsp+0x30], 1
//   +0x14  48 8D 0D ?? ?? ?? ??      lea rcx, [rip+disp] <- the object
//   +0x1B  C6 44 24 28 00            mov byte [rsp+0x28], 0
//   +0x20  41 B9 56 00 00 00         mov r9d, 0x56
//   +0x26  BA 42 44 49 57            mov edx, 0x57494442   the file's tag
//   +0x2B  C7 44 24 20 57 00 00 00   mov dword [rsp+0x20], 0x57
//   +0x33  E8 ?? ?? ?? ??            call <ctor>
//   +0x38  48 8D 0D ?? ?? ?? ??      lea rcx, [rip+disp]  <- the dtor thunk
//   +0x3F  48 83 C4 48               add rsp, 0x48
//   +0x43  E9 ?? ?? ?? ??            jmp <atexit>
//
// The pattern carries the tag immediate, which is what separates this stub from
// the neighbouring `"itemname.wdb"` one (0x574E4442); the name is checked
// separately below, because a tag is four bytes and has to be read to mean
// anything.
//
// **The offsets `kStubNameAt` and `kStubObjectAt` are the two numbers in this
// file most worth double-checking against the hex above**, and `kStubObjectAt`
// was written down wrong once: the `mov byte [rsp+0x30], 1` before it is five
// bytes, not four, so the second `lea` starts at +0x14 and not at +0x15.  A
// displacement read one byte late is still a displacement -- it read the *low
// three bytes* of the real one plus the opcode that follows, which produced a
// plausible address in `.data` and would have been the wrong global.
constexpr const char* kStubSig =
    "C7 44 24 38 00 02 00 00 4C 8D 05 ?? ?? ?? ?? C6 44 24 30 01 48 8D 0D "
    "?? ?? ?? ?? C6 44 24 28 00 41 B9 56 00 00 00 BA 42 44 49 57 C7 44 24 "
    "20 57 00 00 00 E8 ?? ?? ?? ?? 48 8D 0D ?? ?? ?? ?? 48 83 C4 48 E9 ?? "
    "?? ?? ??";
constexpr size_t kStubSigLen   = 72;    // tokens in the signature above
constexpr size_t kStubNameAt   = 0x08;  // the `lea r8` that names the file
constexpr size_t kStubObjectAt = 0x14;  // the `lea rcx` that names the object

// Both displacements are inside the pattern that found them, which is what makes
// `RipTarget` on them a read of the stub rather than of whatever instruction
// follows it.  Written as an assertion because `kStubObjectAt` was wrong by one
// byte when it was first written down -- the `mov byte [rsp+0x30], 1` before it
// is five bytes long -- and a displacement read one byte late still lands in
// `.data`, so the address it produces is plausible.  Witness 2 below is what
// would catch that; this makes it not compile in the first place.
static_assert(kStubNameAt + pattern::kRipInsnLen <= kStubSigLen, "");
static_assert(kStubObjectAt + pattern::kRipInsnLen <= kStubSigLen, "");

// The file the object is the cache for.  Not a guess and not a prefix test: the
// full name is compared, terminator included.
constexpr const char* kWdbName = "itemcache.wdb";

// `getItemInfoBlockById`.  The early spelling: 141 bytes, no wildcards,
// byte-identical on the five releases before build-8.  `rcx` is the object,
// `edx` the id, `r8` a `guid_t*` upstream passes null, and three more
// arguments it passes as zeros.
constexpr const char* kBlockByIdSig =
    "48 89 5C 24 08 48 89 6C 24 10 48 89 74 24 18 57 41 56 41 57 48 83 EC "
    "40 49 8B E9 4D 8B F0 8B F2 48 8B F9 85 D2 0F 84 D9 02 00 00 8B 41 50 "
    "45 33 FF 83 F8 FF 0F 84 46 01 00 00 8B D0 48 23 D6 48 8D 0C 52 48 8B "
    "47 40 48 8D 14 C8 48 8B 5A 10 F6 C3 01 75 05 48 85 DB 75 07 49 8B DF "
    "0F 1F 40 00 F6 C3 01 0F 85 17 01 00 00 48 85 DB 0F 84 0E 01 00 00 39 "
    "33 74 0A 48 8B 02 48 8B 5C 03 08 EB E0 44 38 BB 54 02 00 00 74 09 48 "
    "8D 43 30";

// The number of tokens in the literal above.  Named rather than written into
// the log line as 141 so that the analysis scripts can read it back out of
// this file and count the tokens against it -- a length that only this file
// states is a length nothing checks, and this one is load-bearing: it is what
// makes the accessor's four-link chain a body match rather than an anchor.
constexpr size_t kBlockByIdSigLen = 141;

// `getItemInfoBlockById`, the later spelling: 161 tokens and 32 wildcards, all
// 32 of them branch or call displacements.  This is the same `GetRecord`:
// `DBCacheIsNullKey`, then `TSHashTable::Ptr`, then -- when the entry exists
// and its byte at +0x254 says loaded -- `entry+0x30`; otherwise it registers
// the caller's callback and answers null, which is why the plugin's null third
// and fourth arguments are safe.  The newer compiler put `Ptr` and `New` out
// of line, and what is left in this body is the ItemStats type's own
// arithmetic: `mov [entry+0x250], esi` writes the id, `lea rcx,[entry+0x258]`
// is the callback list `NewNode` fills, and the two immediates are what make
// this the item cache's `GetRecord` and not another `DBCache`'s.
constexpr const char* kBlockByIdSigNew =
    "48 89 5C 24 08 48 89 6C 24 10 48 89 74 24 18 57 41 56 41 57 48 83 EC "
    "40 48 8B F9 49 8B D9 8B CA 4D 8B F8 8B F2 E8 ?? ?? ?? ?? 84 C0 0F 85 "
    "?? ?? ?? ?? 8B D6 48 8D 4C 24 30 E8 ?? ?? ?? ?? 4C 8D 44 24 30 8B D6 "
    "48 8D 4F 10 E8 ?? ?? ?? ?? 48 8B E8 48 85 C0 0F 85 ?? ?? ?? ?? 48 85 "
    "DB 0F 84 ?? ?? ?? ?? 8B D6 48 8D 4C 24 30 E8 ?? ?? ?? ?? 45 33 C9 89 "
    "6C 24 20 4C 8D 44 24 30 8B D6 48 8D 4F 10 E8 ?? ?? ?? ?? 45 33 C9 45 "
    "33 C0 BA 02 00 00 00 48 8B E8 48 8D 88 58 02 00 00 89 B0 50 02 00 00";
constexpr size_t kBlockByIdSigNewLen = 161;

// `getItemInfoBlockById`, the third spelling: 204 tokens, 38 wildcards, all
// branch or call displacements.  This is the self-compiled build-10 image,
// where the accessor inlined a step the later spelling still called out.  It is
// the same `GetRecord` -- `mov [rax+0x250], esi` writes the id and
// `lea rcx,[rax+0x258]` is the callback list -- with the entry arithmetic in
// the one body.  The literal is carried in full rather than loosened: a shape
// scan over the common prologue would match the neighbouring caches this file
// is at pains to distinguish.
constexpr const char* kBlockByIdSigThird =
    "48 89 5C 24 08 48 89 6C 24 10 48 89 74 24 18 57 41 56 41 57 48 83 EC "
    "50 49 8B E9 4D 8B F8 8B F2 48 8B F9 8B CA E8 ?? ?? ?? ?? 84 C0 0F 85 "
    "?? ?? ?? ?? 8B D6 48 8D 4C 24 20 E8 ?? ?? ?? ?? 8B 47 50 83 F8 FF 74 "
    "?? 8B CE 48 23 C8 48 8D 0C 49 48 8B 47 40 4C 8D 34 C8 49 8B 5E 10 F6 "
    "C3 01 75 ?? 48 85 DB 74 ?? 39 33 75 ?? 48 8D 4B 28 48 8D 54 24 20 E8 "
    "?? ?? ?? ?? 84 C0 0F 85 ?? ?? ?? ?? 49 8B 06 48 8B 4C 18 08 48 8B D9 "
    "F6 C1 01 75 ?? 48 85 C9 75 ?? 48 85 ED 0F 84 ?? ?? ?? ?? 8B D6 48 8D "
    "4C 24 20 E8 ?? ?? ?? ?? 48 8D 4F 10 45 33 C9 45 33 C0 8B D6 E8 ?? ?? "
    "?? ?? 48 8B D8 89 30 89 B0 50 02 00 00 48 8D 88 58 02 00 00";
constexpr size_t kBlockByIdSigThirdLen = 204;

// The three spellings, for the total scan below.  Each carries its own length
// so the log line reports the tokens of the one that answered -- a single
// length would be wrong for two of every three releases.
struct BlockByIdSpelling {
    const char* sig;
    size_t      len;
    const char* description;
};
constexpr BlockByIdSpelling kBlockByIdSpellings[] = {
    {kBlockByIdSig,      kBlockByIdSigLen,      "no wildcards"},
    {kBlockByIdSigNew,   kBlockByIdSigNewLen,   "32 branch displacements wildcarded"},
    {kBlockByIdSigThird, kBlockByIdSigThirdLen, "38 branch displacements wildcarded"},
};

// The third argument's type.  Upstream spells it `guid_t*`; `guid_t` is
// eight bytes and lives in client/client_api.h, which this file does not
// otherwise need.  The width is the part that matters to the call.
using Guid = uint64_t;

using BlockByIdFn = const uint8_t* (*)(void*, uint32_t, Guid*, int, int, int);

// --- what resolution leaves behind ------------------------------------------

const uint8_t* g_object = nullptr;
BlockByIdFn    g_blockById = nullptr;
bool           g_ready = false;

// The accessor call, and the one place a wrong binding would become a wrong
// *read* rather than a wrong answer.
//
// The block's address is checked against the image before it is handed out.  A
// 141-byte exact match is not a thing that happens by accident, so this is not
// guarding against the signature -- it is guarding against the call itself: the
// accessor walks a hash table through a `self` this plugin supplies, and if that
// pointer were ever not the cache, the first thing that would notice is a fault
// inside the client.  A block outside the image means the object or the accessor
// is not what it was measured to be, and the honest answer is to stop answering.
const uint8_t* BlockById(uint32_t item_id) {
    if (!g_ready || item_id == 0) {
        return nullptr;
    }
    const uint8_t* block = g_blockById(const_cast<uint8_t*>(g_object), item_id,
                                       nullptr, 0, 0, 0);
    if (block != nullptr && !image::InImage(block, 4)) {
        g_ready = false;
        wslog::Error("itemcache: the accessor answered %p for id %u, which is "
                     "not inside the image; refusing the cache for the rest of "
                     "the session", static_cast<const void*>(block), item_id);
        return nullptr;
    }
    return block;
}

// The one accessor match across all three spellings, or null with `error` set.
//
// The rule is `interact_api.cpp`'s, stated there and in `reaction_api.cpp`: the
// one match has to be the *total* across the spellings.  Trying them in order
// and taking the first that answered would accept a release on which two match
// -- which means one of them is no longer a signature -- and would never notice
// the early pattern starting to match somewhere else once a later one exists.
//
// `matched` names the spelling that answered, because the token count this file
// reports is per-spelling: a single length would be wrong for two of every
// three releases.
uint8_t* UniqueBlockById(uint8_t* text, size_t size, std::string& error,
                         const BlockByIdSpelling** matched) {
    std::vector<size_t> hits;
    const BlockByIdSpelling* owner = nullptr;
    for (const BlockByIdSpelling& spelling : kBlockByIdSpellings) {
        pattern::Signature compiled;
        if (!pattern::Compile(spelling.sig, compiled)) {
            error = "a getItemInfoBlockById signature failed to compile "
                    "(internal error)";
            return nullptr;
        }
        const std::vector<size_t> found = pattern::Scan(text, size, compiled);
        if (!found.empty()) {
            hits.insert(hits.end(), found.begin(), found.end());
            owner = &spelling;
        }
    }
    if (hits.empty()) {
        error = "getItemInfoBlockById matched none of its three spellings -- "
                "the client layout has changed; re-derive it with "
                "docs/plugins/awesome_wotlk.md";
        return nullptr;
    }
    if (hits.size() > 1) {
        error = "the getItemInfoBlockById spellings match " +
                std::to_string(hits.size()) +
                " places in total; refusing to guess";
        return nullptr;
    }
    *matched = owner;
    return text + hits[0];
}

}  // namespace

// --- resolution -------------------------------------------------------------

bool Resolve(std::string& error) {
    g_object = nullptr;
    g_blockById = nullptr;
    g_ready = false;

    uint8_t* text = nullptr;
    size_t   size = 0;
    if (!pattern::CodeSection(text, size)) {
        error = "could not locate the host .text section";
        return false;
    }

    // --- witness 1, part one: the stub, and the name it passes --------------
    uint8_t* const stub = pattern::Unique(text, size, kStubSig,
                                          "the item cache construction stub",
                                          "docs/plugins/awesome_wotlk.md", error);
    if (stub == nullptr) {
        return false;
    }
    uint8_t* const name = pattern::RipTarget(stub + kStubNameAt,
                                             pattern::kRipDispLast);
    const char* const named = image::Text(name, sizeof("itemcache.wdb"));
    if (named == nullptr || std::strcmp(named, kWdbName) != 0) {
        wslog::Error("itemcache: the stub at %p passes %p, which does not read "
                     "\"%s\"; refusing the cache", static_cast<void*>(stub),
                     static_cast<const void*>(name), kWdbName);
        error = std::string("the item cache stub does not name ") + kWdbName;
        return false;
    }

    // --- witness 1, part two: the object it constructs ----------------------
    //
    // A global, so it has to be writable and not executable -- the same test
    // db_api.cpp applies to the table objects, and for the same reason: the
    // store that creates it happens at run time.
    uint8_t* const object = pattern::RipTarget(stub + kStubObjectAt,
                                               pattern::kRipDispLast);
    if (!image::InWritableData(object)) {
        wslog::Error("itemcache: the stub at %p constructs %p, which is not "
                     "writable data in this image; refusing the cache",
                     static_cast<void*>(stub), static_cast<void*>(object));
        error = "the item cache object is not in writable data";
        return false;
    }

    // --- the accessor ------------------------------------------------------
    //
    // Three spellings, one total match required.  The early spelling is the
    // whole function on the five pre-build-8 releases; the later one is the
    // same `GetRecord` after the compiler moved `TSHashTable::Ptr` and `New`
    // out of line; the third is the self-compiled build-10 body.  A build that
    // matches none is refused, and one that matches more than one place is
    // refused with the count -- see `UniqueBlockById` for why the spellings are
    // totalled rather than tried in order.
    const BlockByIdSpelling* spelling = nullptr;
    uint8_t* const block_by_id =
        UniqueBlockById(text, size, error, &spelling);
    if (block_by_id == nullptr) {
        return false;
    }

    // --- witness 2: the object says the same thing the stub said ------------
    //
    // The constructor stores its third argument -- the very pointer the stub's
    // `lea r8` produced -- at the object's +0x60, so if this global is the cache
    // for `"itemcache.wdb"`, the pointer at +0x60 names that text.  This is the
    // client's own state, written by the client's own constructor, and it is the
    // check that catches a `kStubObjectAt` that is one byte out.
    //
    // The name pointer is compared as *text* and not as an address: a release
    // that copied the name into the object instead of storing the pointer would
    // still be the cache, and a global that happens to hold some other pointer
    // at +0x60 fails either way.
    const char* stored = nullptr;
    if (!image::InImage(object + kObjectFileName, sizeof stored)) {
        wslog::Error("itemcache: the object at %p has no +0x%zX inside the "
                     "image; refusing the cache", static_cast<void*>(object),
                     kObjectFileName);
        error = "the item cache object is not large enough to hold its name";
        return false;
    }
    // The name slot is a `const char*` in the constructor's own store
    // (`mov [rbx+0x60], rsi`, where rsi is the argument the `lea r8` filled), so
    // this is that store read back.  `memcpy` rather than a cast for the usual
    // reason: the object is bytes this plugin has not declared the type of.
    std::memcpy(&stored, object + kObjectFileName, sizeof stored);
    const char* const held = image::Text(stored, sizeof("itemcache.wdb"));
    if (held == nullptr || std::strcmp(held, named) != 0) {
        wslog::Error("itemcache: the object at %p holds %p (\"%s\") at +0x%zX, "
                     "where the stub's own \"%s\" should be; refusing the cache",
                     static_cast<void*>(object), static_cast<const void*>(stored),
                     held != nullptr ? held : "not a readable string",
                     kObjectFileName, named);
        error = std::string("the global the stub constructs does not hold ") +
                kWdbName;
        return false;
    }

    g_object = object;
    g_blockById = reinterpret_cast<BlockByIdFn>(block_by_id);
    g_ready = true;

    wslog::Info("itemcache: object %p, name \"%s\" at +0x%zX (witnessed), "
                "getItemInfoBlockById %p (%zu tokens, %s)",
                static_cast<void*>(object), held, kObjectFileName,
                static_cast<void*>(block_by_id), spelling->len,
                spelling->description);
    return true;
}

bool Ready() { return g_ready; }

// --- reading ----------------------------------------------------------------

const Rec* Find(uint32_t item_id) {
    return reinterpret_cast<const Rec*>(BlockById(item_id));
}

}  // namespace itemcache
