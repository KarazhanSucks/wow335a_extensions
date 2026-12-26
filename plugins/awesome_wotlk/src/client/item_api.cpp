// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// Binding the three `CGItem_C` helpers.  See item_api.h for what each is and
// what its checks do and do not prove, and the design notes for the measurement.
//
// All three are found the same way the rest of this plugin finds things -- by the
// bytes that identify them, read from one named release and then required to
// match exactly once in each of the other eight -- but what is checked *after*
// the match differs, because there is a different amount of the client's own
// state to check against:
//
//   kIdToStr          29 strings, all read, copied, three of them named
//   getInvArtById     a stack-cookie global, which has to be writable data
//   getItemInfoByName the literal "item:" and a tail jump into `.text`

#include "client/item_api.h"

#include "client/image.h"
#include "log.h"
#include "pattern.h"

#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace itemapi {
namespace {

// --- the signatures ---------------------------------------------------------
//
// Named constants rather than literals inside `Resolve`, because
// the analysis scripts reads them out of this file: a verifier that keeps its
// own copy of a signature is one that can disagree with what shipped.

// `kIdToStr`, found by the instruction that indexes it:
//
//   +0x00  8B 53 5C            mov edx, [rbx+0x5C]     <- the *CGItem_C*'s
//                                                          inventory type
//   +0x03  48 8D 05 ?? ?? ?? 00 lea rax, [rip+disp]     <- the array
//   +0x0A  48 8B 14 D0         mov rdx, [rax+rdx*8]
//
// Three things about this pattern are load-bearing and none of them is
// decoration:
//
//   * it is the *use*, so the array's address is the answer to following the
//     `lea` rather than the match.  §12.9 records the earlier reading that put
//     the array one entry too high by taking the `lea`'s target as the array's
//     first element.
//   * `[rbx+0x5C]` is the cache record's inventory type addressed from its
//     node base: the record block is the node's +0x30, so this is the block's
//     +0x2C.  The later spelling below says +0x2C directly because *it* holds
//     the block rather than the node.  The two address the same field, and
//     §12.9's field table records that conversion; an earlier version of this
//     comment claimed they were different fields, which the later release's
//     registers make impossible to say.
//   * `48 8B 14 D0` is `[rax+rdx*8]` -- eight-byte entries, and the scale byte is
//     in the pattern, so an array of something narrower could not match it.
constexpr const char* kIdToStrSig =
    "8B 53 5C 48 8D 05 ?? ?? ?? 00 48 8B 14 D0";
constexpr size_t kIdToStrSigLen = 14;   // tokens in the signature above
constexpr size_t kIdToStrLeaAt = 0x03;  // the `lea rax` above

// The later spelling of the same use:
//
//   +0x00  8B 56 2C            mov edx, [rsi+0x2C]    <- the same field, block-based
//   +0x03  48 8D 05 ?? ?? ?? 00 lea rax, [rip+disp]    <- the array
//   +0x0A  48 8B CD            mov rcx, rbp           <- the append's sink
//   +0x0D  48 8B 14 D0         mov rdx, [rax+rdx*8]
//
// Seventeen tokens and three wildcards, the same sequence as the early
// spelling with one register move added and the base register and offset
// changed -- which is what makes the pair read as one fact stated twice rather
// than as two patterns that happen to find the same array.
constexpr const char* kIdToStrSigNew =
    "8B 56 2C 48 8D 05 ?? ?? ?? 00 48 8B CD 48 8B 14 D0";
constexpr size_t kIdToStrSigNewLen = 17;   // tokens in the signature above
constexpr size_t kIdToStrLeaAtNew = 0x03;  // the `lea rax` above

// The three entries this plugin names.  All 29 are read at resolve time; these
// three are compared, because they bracket the array: entries 0 and 1 fail for
// any base that slipped by an entry in either direction, and entry 28 is the
// last one, so it fails for an array that is not 29 long.
constexpr const char* kInvTypeFirst = "";              // entry 0
constexpr const char* kInvTypeHead  = "INVTYPE_HEAD";  // entry 1
constexpr const char* kInvTypeLast  = "INVTYPE_RELIC"; // entry 28

// How much of an entry to read when checking it.  Generous on purpose: the
// longest token the client has is 22 characters, and the bound exists to keep a
// wrong pointer from being read to a terminator that is not there.
constexpr size_t kInvTypeTextCap = 64;

// `getInvArtById`.  47 bytes, 3 wildcards, and all three are one displacement:
//
//   +0x00  48 89 5C 24 10         mov [rsp+0x10], rbx
//   +0x05  48 89 6C 24 18         mov [rsp+0x18], rbp
//   +0x0A  48 89 74 24 20         mov [rsp+0x20], rsi
//   +0x0F  57                     push rdi
//   +0x10  41 56                  push r14
//   +0x12  41 57                  push r15
//   +0x14  48 81 EC E0 01 00 00   sub rsp, 0x1E0
//   +0x1B  48 8B 05 ?? ?? ?? 00   mov rax, [rip+disp]   <- __security_cookie
//   +0x22  48 33 C4               xor rax, rsp
//   +0x25  48 89 84 24 D0 01 00 00 mov [rsp+0x1D0], rax
//   +0x2D  8B F9                  mov edi, ecx          <- the display id
//
// Which is to say: the body is completely determined except for the address of
// the stack cookie, so **uniqueness is most of this check**, and what the plugin
// adds is that the cookie's address is writable data -- a cookie is written by
// the CRT and read by every protected function, so a `.rdata` "cookie" would not
// be one.  §12.9's other anchor for this function is that `GetItemInfo` calls
// it; that is not checkable from here (it would need `GetItemInfo` bound too)
// and the analysis scripts is where it is checked instead.
constexpr const char* kInvArtSig =
    "48 89 5C 24 10 48 89 6C 24 18 48 89 74 24 20 57 41 56 41 57 48 81 EC E0 "
    "01 00 00 48 8B 05 ?? ?? ?? 00 48 33 C4 48 89 84 24 D0 01 00 00 8B F9";
constexpr size_t kInvArtSigLen   = 47;    // tokens in the signature above
constexpr size_t kInvArtCookieAt = 0x1B;  // the `mov rax, [rip+disp]` above

// `getInvArtById`, the later spelling.  The later compiler keeps one save slot
// instead of three and builds a larger frame, so the same four instructions
// sit at different offsets:
//
//   +0x00  48 89 5C 24 10            mov [rsp+0x10], rbx
//   +0x05  57                        push rdi
//   +0x06  48 81 EC F0 01 00 00      sub rsp, 0x1F0
//   +0x0D  48 8B 05 ?? ?? ?? 00      mov rax, [rip+disp]  <- __security_cookie
//   +0x14  48 33 C4                  xor rax, rsp
//   +0x17  48 89 84 24 E0 01 00 00   mov [rsp+0x1E0], rax
//   +0x1F  8B F9                     mov edi, ecx         <- the display id
//
// 33 tokens, 3 wildcards.  The check is the same one: the cookie has to land in
// writable data, and the body is otherwise exact so uniqueness carries the rest.
constexpr const char* kInvArtSigNew =
    "48 89 5C 24 10 57 48 81 EC F0 01 00 00 48 8B 05 ?? ?? ?? 00 48 33 C4 "
    "48 89 84 24 E0 01 00 00 8B F9";
constexpr size_t kInvArtSigNewLen   = 33;    // tokens in the signature above
constexpr size_t kInvArtCookieAtNew = 0x0D;  // the `mov rax, [rip+disp]` above

// `getInvArtById`, the third spelling, measured on the self-compiled build-10
// image.  The frame is the early one's 0x1E0 bytes and the cookie slot its
// 0x1D0, but the display id lands in `ebx` instead of `edi`:
//
//   +0x00  48 89 5C 24 10            mov [rsp+0x10], rbx
//   +0x05  48 89 6C 24 18            mov [rsp+0x18], rbp
//   +0x0A  48 89 74 24 20            mov [rsp+0x20], rsi
//   +0x0F  57                        push rdi
//   +0x10  48 81 EC E0 01 00 00      sub rsp, 0x1E0
//   +0x17  48 8B 05 ?? ?? ?? 00      mov rax, [rip+disp]  <- __security_cookie
//   +0x1E  48 33 C4                  xor rax, rsp
//   +0x21  48 89 84 24 D0 01 00 00   mov [rsp+0x1D0], rax
//   +0x29  8B D9                     mov ebx, ecx         <- the display id
//
// 43 tokens, 3 wildcards.  The check is the same one: the cookie has to land in
// writable data.
constexpr const char* kInvArtSigThird =
    "48 89 5C 24 10 48 89 6C 24 18 48 89 74 24 20 57 48 81 EC E0 01 "
    "00 00 48 8B 05 ?? ?? ?? 00 48 33 C4 48 89 84 24 D0 01 00 00 8B D9";
constexpr size_t kInvArtSigThirdLen   = 43;  // tokens in the signature above
constexpr size_t kInvArtCookieAtThird = 0x17;  // the `mov rax, [rip+disp]`

// The three spellings, each with the cookie offset that belongs to it.  They
// are totalled rather than tried in order, for the reason `UniqueBlockById` in
// item_cache.cpp states: a release on which two spellings match is a release
// where one of them is no longer a signature, and falling through to the first
// would hide that.
struct InvArtSpelling {
    const char* sig;
    size_t      len;
    size_t      cookie_at;
};
constexpr InvArtSpelling kInvArtSpellings[] = {
    {kInvArtSig,      kInvArtSigLen,      kInvArtCookieAt},
    {kInvArtSigNew,   kInvArtSigNewLen,   kInvArtCookieAtNew},
    {kInvArtSigThird, kInvArtSigThirdLen, kInvArtCookieAtThird},
};

// `getItemInfoByName`.  40 bytes, 13 wildcards:
//
//   +0x00  40 ??                        push r?              <- saved across the call
//   +0x02  48 83 EC 20                  sub rsp, 0x20
//   +0x06  48 8D 15 ?? ?? ?? 00         lea rdx, [rip+disp]  <- "item:"
//   +0x0D  48 8B ??                     mov r?, rcx          <- the text
//   +0x10  E8 ?? ?? ?? FF               call <strstr>
//   +0x15  48 85 C0                     test rax, rax
//   +0x18  74 0E                        je +0x0E
//   +0x1A  48 8D 48 05                  lea rcx, [rax+5]     <- past "item:"
//   +0x1E  48 83 C4 20                  add rsp, 0x20
//   +0x22  ??                           pop r?
//   +0x23  E9 ?? ?? ?? ??               jmp <the name lookup>
//
// The old spelling pinned `53`/`D9`/`5B` -- push rbx, `mov rbx, rcx`, pop rbx
// -- and that was true of seven of the nine images.  The self-compiled build-10
// image saves rdi instead (`57`/`F9`/`5F`), so those three bytes are wildcards
// here and the *relationship* between them is checked at run time: whatever
// register is pushed is the one rcx is stored into and the one popped, or this
// is not the wrapper the tail jump belongs to.
//
// The two other checks are the two things in that listing that are not the
// *shape* of a string-parsing wrapper: the `lea rdx` names a literal, and it has
// to be `"item:"` because that is the prefix an item link carries; and the tail
// is a `jmp` rather than a `call` followed by a `ret`, which is a thing about how
// the client was compiled and not about what the function means.
//
// The `call` in the middle is `strstr`, whose needle is the `rdx` above and whose
// haystack is the caller's string.  It is not checked, because there is nothing
// to check it against: the string check already pins which function this is.
constexpr const char* kItemByNameSig =
    "40 ?? 48 83 EC 20 48 8D 15 ?? ?? ?? 00 48 8B ?? E8 ?? ?? ?? FF "
    "48 85 C0 74 0E 48 8D 48 05 48 83 C4 20 ?? E9 ?? ?? ?? ??";

// The pattern's length and where its `lea rdx`, its saved-register bytes and
// its trailing `jmp` sit.  The length is a named constant rather than a `sizeof`
// of the string above, because the tool reads *these numbers* out of this file
// and compares them with what it counts in the signature: a length that drifted
// from the text is a class of error this project has hit before, and it costs
// one line to make it loud.
constexpr size_t kItemByNameSigLen = 40;
constexpr size_t kItemByNameLeaAt  = 0x06;
constexpr size_t kItemByNamePushAt = 0x01;  // the push opcode itself
constexpr size_t kItemByNameMovAt  = 0x0F;  // the modrm of `mov r?, rcx`
constexpr size_t kItemByNamePopAt  = 0x22;  // the pop opcode itself
constexpr size_t kItemByNameTailAt = 0x23;  // the `E9` itself

constexpr const char* kItemLinkPrefix = "item:";

// The six offsets above, against the five signatures' lengths.  Each of these
// says "the instruction this file reads a displacement out of is inside the
// pattern that found it, and is the instruction the comment above claims" --
// which is the failure this project has made most often, in both directions:
// reading a displacement from the byte before it, and reading one from past the
// end of a pattern into whatever instruction came next.
static_assert(kIdToStrLeaAt + pattern::kRipInsnLen <= kIdToStrSigLen,
              "the `lea rax` kIdToStrLeaAt names has to be inside the pattern");
static_assert(kIdToStrLeaAtNew + pattern::kRipInsnLen <= kIdToStrSigNewLen,
              "the `lea rax` kIdToStrLeaAtNew names has to be inside the "
              "pattern");
static_assert(kInvArtCookieAt + pattern::kRipInsnLen <= kInvArtSigLen,
              "the cookie load kInvArtCookieAt names has to be inside the "
              "pattern");
static_assert(kInvArtCookieAtNew + pattern::kRipInsnLen <= kInvArtSigNewLen,
              "the cookie load kInvArtCookieAtNew names has to be inside the "
              "pattern");
static_assert(kInvArtCookieAtThird + pattern::kRipInsnLen <=
                  kInvArtSigThirdLen,
              "the cookie load kInvArtCookieAtThird names has to be inside the "
              "pattern");
static_assert(kItemByNameLeaAt + pattern::kRipInsnLen <= kItemByNameSigLen,
              "the `lea rdx` kItemByNameLeaAt names has to be inside the "
              "pattern");
static_assert(kItemByNamePushAt < kItemByNameSigLen &&
                  kItemByNameMovAt < kItemByNameSigLen &&
                  kItemByNamePopAt < kItemByNameSigLen,
              "the register-chain bytes have to be inside the pattern");
static_assert(kItemByNamePushAt < kItemByNameMovAt &&
                  kItemByNameMovAt < kItemByNamePopAt,
              "the saved register is pushed before it is stored and popped "
              "after");
static_assert(kItemByNameTailAt + 5 == kItemByNameSigLen,
              "the tail `jmp rel32` has to be the pattern's last five bytes: "
              "RipTargetPastSignature reads the displacement from the "
              "pattern's end");

// --- what resolution leaves behind ------------------------------------------

// The 29 tokens, copied out of the client's array at resolve time.
//
// The copy is the fix for a defect this plugin shipped once.  The array is in
// `.data` on every release measured, and the first version of this file required
// `image::InReadOnlyData` of it -- so `GetItemInfoInstant` refused the array on a
// client that was right and could never register at all, and the require-`.rdata`
// rule was an assumption about how the client was linked dressed up as a check.
//
// It was the wrong instrument for a real worry, which is that the 29 checks are
// a statement about the moment of resolution rather than about the array.  The
// copy answers that completely, where requiring immutability only answered it
// conditionally: after the loop in `Resolve` the client's array is never read
// again, so it does not matter what the client does with it afterwards.
const char* g_inv_types[kInvTypeCount] = {};
const char* (*g_inv_art)(uint32_t) = nullptr;  // `getInvArtById`
uint32_t (*g_item_id_from_text)(const char*) = nullptr;  // `getItemInfoByName`
bool g_ready = false;

// The one `getInvArtById` match across all three spellings, or null with
// `error` set.  The rule is `interact_api.cpp`'s: the one match has to be the
// *total* across the spellings, not the first spelling that answers.  The
// cookie offset is per-spelling and comes back through `matched`.
uint8_t* UniqueInvArt(uint8_t* text, size_t size, std::string& error,
                      const InvArtSpelling** matched) {
    std::vector<size_t> hits;
    const InvArtSpelling* owner = nullptr;
    for (const InvArtSpelling& spelling : kInvArtSpellings) {
        pattern::Signature compiled;
        if (!pattern::Compile(spelling.sig, compiled)) {
            error = "a getInvArtById signature failed to compile (internal "
                    "error)";
            return nullptr;
        }
        const std::vector<size_t> found = pattern::Scan(text, size, compiled);
        if (!found.empty()) {
            hits.insert(hits.end(), found.begin(), found.end());
            owner = &spelling;
        }
    }
    if (hits.empty()) {
        error = "getInvArtById matched none of its three spellings -- the "
                "client layout has changed; re-derive it with "
                "docs/plugins/awesome_wotlk.md";
        return nullptr;
    }
    if (hits.size() > 1) {
        error = "the getInvArtById spellings match " +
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
    std::memset(g_inv_types, 0, sizeof g_inv_types);
    g_inv_art = nullptr;
    g_item_id_from_text = nullptr;
    g_ready = false;

    uint8_t* text = nullptr;
    size_t   size = 0;
    if (!pattern::CodeSection(text, size)) {
        error = "could not locate the host .text section";
        return false;
    }

    // --- kIdToStr -----------------------------------------------------------
    //
    // Two spellings of the same index, tried in order and each required to be
    // unique in the build that answers.  The early one holds the cache node and
    // reads [node+0x5C]; the later one holds the block and reads [block+0x2C].
    // The `lea` sits at +0x03 in both, but the offset is chosen from the
    // constant that belongs to the spelling that matched, not from a shared
    // number that would be right by accident.
    std::string early_error;
    uint8_t* read_site = pattern::Unique(text, size, kIdToStrSig,
                                         "the kIdToStr index",
                                         "docs/plugins/awesome_wotlk.md", early_error);
    size_t lea_at = kIdToStrLeaAt;
    if (read_site == nullptr) {
        read_site = pattern::Unique(text, size, kIdToStrSigNew,
                                    "the kIdToStr index",
                                    "docs/plugins/awesome_wotlk.md", error);
        if (read_site == nullptr) {
            error = "the kIdToStr index matched neither spelling (" +
                    early_error + " / " + error + ")";
            return false;
        }
        lea_at = kIdToStrLeaAtNew;
    }
    const char* const* const array = reinterpret_cast<const char* const*>(
        pattern::RipTarget(read_site + lea_at, pattern::kRipDispLast));

    // The one thing required of the array is that it is 29 pointers this plugin can
    // read: it is *not* required to be read-only, because the entries are copied
    // below rather than used in place.  See the note on `g_inv_types`.
    if (!image::InImage(array, kInvTypeCount * sizeof(const char*))) {
        wslog::Error("itemapi: the kIdToStr index names %p, which is not %u "
                     "pointers in this image; refusing the array",
                     static_cast<const void*>(array), kInvTypeCount);
        error = "the kIdToStr array is not inside the image";
        return false;
    }

    const char* entries[kInvTypeCount] = {};
    for (uint32_t i = 0; i < kInvTypeCount; ++i) {
        entries[i] = image::Text(array[i], kInvTypeTextCap);
        if (entries[i] == nullptr) {
            wslog::Error("itemapi: kIdToStr[%u] is %p, which is not a readable "
                         "string in this image; refusing the array", i,
                         static_cast<const void*>(array[i]));
            error = "a kIdToStr entry is not a readable string";
            return false;
        }
    }
    if (std::strcmp(entries[0], kInvTypeFirst) != 0 ||
        std::strcmp(entries[1], kInvTypeHead) != 0 ||
        std::strcmp(entries[kInvTypeCount - 1], kInvTypeLast) != 0) {
        wslog::Error("itemapi: kIdToStr reads \"%s\", \"%s\" … \"%s\", where "
                     "\"%s\", \"%s\" … \"%s\" is what the client has; refusing "
                     "the array", entries[0], entries[1],
                     entries[kInvTypeCount - 1], kInvTypeFirst, kInvTypeHead,
                     kInvTypeLast);
        error = "the kIdToStr array does not start and end where it should";
        return false;
    }

    // Every entry is a readable in-image string and the three that bracket the
    // array are where they should be, so this is the array, and this is the last
    // time the client's copy of it is read.
    std::memcpy(g_inv_types, entries, sizeof g_inv_types);

    // --- getInvArtById ------------------------------------------------------
    //
    // Three spellings, one total match required.  The later compiler dropped
    // two save slots and grew the frame; the self-compiled image kept the early
    // frame but moved the display id.  The cookie is read with the offset
    // constant that belongs to the spelling that matched.
    const InvArtSpelling* art_spelling = nullptr;
    uint8_t* const inv_art = UniqueInvArt(text, size, error, &art_spelling);
    if (inv_art == nullptr) {
        return false;
    }
    uint8_t* const cookie = pattern::RipTarget(inv_art + art_spelling->cookie_at,
                                               pattern::kRipDispLast);
    if (!image::InWritableData(cookie)) {
        wslog::Error("itemapi: getInvArtById at %p loads its stack cookie from "
                     "%p, which is not writable data; refusing the function",
                     static_cast<void*>(inv_art), static_cast<void*>(cookie));
        error = "getInvArtById's stack cookie is not in writable data";
        return false;
    }

    // --- getItemInfoByName --------------------------------------------------
    uint8_t* const by_name = pattern::Unique(text, size, kItemByNameSig,
                                             "getItemInfoByName",
                                             "docs/plugins/awesome_wotlk.md", error);
    if (by_name == nullptr) {
        return false;
    }
    // The register the wrapper saves is not fixed across the nine images --
    // seven save rbx and build-10 saves rdi -- so the three bytes that name it
    // are wildcards in the signature, and this is what puts the relationship
    // back.  `mov r?, rcx` is `48 8B` with mod=11, rm=001; its modrm is
    // therefore 0xC1 | (k << 3), the push is 0x50 | k and the pop 0x58 | k for
    // the same k.  Anything else is a different function that happens to end in
    // a `jmp` after a `strstr`-shaped call.
    const uint8_t pushed = by_name[kItemByNamePushAt];
    const uint8_t saved  = by_name[kItemByNameMovAt];
    const uint8_t popped = by_name[kItemByNamePopAt];
    if (pushed < 0x50 || pushed > 0x57 ||
        saved != static_cast<uint8_t>(0xC1 | ((pushed - 0x50) << 3)) ||
        popped != static_cast<uint8_t>(0x58 | (pushed - 0x50))) {
        wslog::Error("itemapi: getItemInfoByName at %p pushes 0x%02X, saves "
                     "rcx with modrm 0x%02X and pops 0x%02X, which is not one "
                     "register saved across the call; refusing the function",
                     static_cast<void*>(by_name), pushed, saved, popped);
        error = "getItemInfoByName's saved register is not consistent";
        return false;
    }
    const char* const prefix = image::Text(
        pattern::RipTarget(by_name + kItemByNameLeaAt, pattern::kRipDispLast),
        sizeof("item:"));
    if (prefix == nullptr || std::strcmp(prefix, kItemLinkPrefix) != 0) {
        wslog::Error("itemapi: getItemInfoByName at %p searches for \"%s\" "
                     "where \"%s\" is the link prefix; refusing the function",
                     static_cast<void*>(by_name),
                     prefix != nullptr ? prefix : "not a readable string",
                     kItemLinkPrefix);
        error = "getItemInfoByName does not look for the item link prefix";
        return false;
    }
    uint8_t* const tail = pattern::RipTargetPastSignature(by_name,
                                                          kItemByNameSigLen);
    if (tail < text || tail >= text + size) {
        wslog::Error("itemapi: getItemInfoByName's tail jump at %p lands at %p, "
                     "outside .text; refusing the function",
                     static_cast<void*>(by_name), static_cast<void*>(tail));
        error = "getItemInfoByName's tail jump leaves .text";
        return false;
    }

    g_inv_art = reinterpret_cast<decltype(g_inv_art)>(inv_art);
    g_item_id_from_text = reinterpret_cast<decltype(g_item_id_from_text)>(by_name);
    g_ready = true;

    wslog::Info("itemapi: kIdToStr %p (\"%s\" … \"%s\", %u entries checked and "
                "copied), getInvArtById %p, getItemInfoByName %p (\"%s\")",
                static_cast<const void*>(array), entries[1],
                entries[kInvTypeCount - 1], kInvTypeCount,
                static_cast<void*>(inv_art), static_cast<void*>(by_name),
                prefix);
    return true;
}

bool Ready() { return g_ready; }

// --- the three calls --------------------------------------------------------

const char* InvTypeToken(uint32_t inv_type) {
    if (!g_ready || inv_type >= kInvTypeCount) {
        return nullptr;
    }
    return g_inv_types[inv_type];
}

const char* InvArtById(uint32_t display_id) {
    return g_ready ? g_inv_art(display_id) : nullptr;
}

uint32_t ItemIdFromText(const char* text) {
    if (!g_ready || text == nullptr) {
        return 0;
    }
    return g_item_id_from_text(text);
}

}  // namespace itemapi
