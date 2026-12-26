// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// Finding the client's object layer in the image.  See client_api.h for the
// rules and the design notes for how each signature was derived.
//
// This is the load-time half of the layer: the signatures, the cross-checks
// between them, and the resolved `Api`.  The other half -- the object's name and
// the GUID text parser, both of which run at *call* time and need no image --
// lives in object_api.cpp, and the header comment there says why the two are
// separate translation units.
//
// There are six signatures now, and the interesting thing about the four that
// arrived with the interact feature is that none of them is checked by its own
// pattern.  Each is checked by *another* function that calls it or by another
// function that names the same `.data` address, so a pattern that matched the
// wrong code has to survive a disagreement with something it does not control.
// A layer of six self-identifying signatures would be six independent chances to
// be confidently wrong.
//
// The patterns below are unusually long for this plugin -- 28 to 67 bytes --
// and that is the point.  The Lua signatures in lua_api.cpp are short and lean
// on cross-references because a Lua function has few distinguishing bytes; the
// object layer has plenty, because it was *translated* rather than rewritten.
// An accessor that still performs the same TLS indirection, the same two null
// checks in the same order and the same type-mask test as the 32-bit original
// is a function whose shape is a fingerprint.
//
// What the patterns deliberately do not contain is any *address*.  The TLS
// index in `objectGet` is a `.data` slot whose address the linker fixes and the
// loader relocates, so it is a wildcard; the object manager pointer is reached
// through it, never named.  A pattern with an address in it would be a pattern
// that only matches one release.

#include "client/client_api.h"

#include "detour.h"
#include "log.h"
#include "pattern.h"

#include <windows.h>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>

namespace clientapi {
namespace {

Api g_api;

// --- the signatures --------------------------------------------------------

// `tokenToGuid`: a unit token to a GUID.
//
//   mov    [rsp+0x10], rbx      ; the usual MSVC register save
//   mov    [rsp+0x08], rcx      ; spill the token -- it comes back at [rbp+0x20]
//   push   rbp / rsi / rdi
//   mov    rbp, rsp
//   sub    rsp, 0x20
//   movzx  esi, r8b             ; the third argument, saved and never used
//   mov    rbx, rdx             ; the out pointer
//   call   <getPlayerGuid>      ; +27
//
// The pattern ends on the `call` opcode because the second call -- the one to
// `objectGet`, at +53 -- is what identifies this function rather than merely
// locating it.  A short pattern that drifts onto a neighbour cannot satisfy
// that check, so drift is a refusal with a reason.
constexpr const char* kTokenToGuidSig =
    "48 89 5C 24 10 48 89 4C 24 08 55 56 57 48 8B EC 48 83 EC 20 "
    "41 0F B6 F0 48 8B DA E8";

// `CalledFrom(tokenToGuid + 53)` must be `objectGet`.  This is the load-bearing
// cross-reference: the token parser is the object layer's most complex caller,
// and a pattern that landed on some other token-handling function would still
// have to call the object lookup from exactly here to pass.  It also pins the
// *direction* -- `GUID -> token` sits in the same region, references the same
// strings, and calls the same lookup, so the two are told apart by their
// signatures and not by their neighbourhood.
constexpr size_t kTokenToGuidObjectGetAt = 53;

// `objectGet`: a GUID and a type mask to an object pointer, or null.
//
//   push   rbx
//   sub    rsp, 0x30
//   mov    r8d, [rip + ...]     ; the TLS index -- wildcarded, it is a .data slot
//   mov    ebx, edx             ; the mask
//   mov    rax, gs:[0x58]       ; TEB->ThreadLocalStoragePointer
//   mov    r9d, 0x10
//   mov    rax, [rax + r8*8]    ; the TLS block
//   mov    r9,  [r9 + rax]      ; [block + 0x10] -- the object manager
//   test   r9, r9
//   je     <null>
//   test   rcx, rcx             ; guid == 0
//   je     <null>
//   mov    [rsp+0x20], rcx      ; a local copy of the guid
//   lea    r8, [rsp+0x20]
//   mov    edx, ecx             ; the low half, as the hash key
//   mov    rcx, r9
//   call   <hash lookup>
//
// Three of those instructions have no reason to exist in any other function:
// `gs:[0x58]` (the only TEB read in this part of the image), the two-step
// `[rax + r8*8]` then `[r9 + rax]` TLS dereference, and the `test [rcx+8], ebx`
// type-mask test the tail performs.  This is the x64 translation of the 32-bit
// `0x004D4DB0`, instruction for instruction: `fs:[0x2c]` became `gs:[0x58]`,
// the index stride went 4 to 8, and the manager moved from `[block+8]` to
// `[block+0x10]`.  Nothing else about it changed, which is exactly why it is
// findable.
//
// `sub rsp, 0x30` and the mask arriving in `edx` are in the pattern on purpose.
// If MSVC ever re-allocates this function's registers, the pattern stops
// matching and says so -- which is the outcome this plugin wants, because the
// alternative is a plausible address that is some other function.
constexpr const char* kObjectGetSig =
    "40 53 48 83 EC 30 44 8B 05 ?? ?? ?? ?? 8B DA 65 48 8B 04 25 58 00 00 00 "
    "41 B9 10 00 00 00 4A 8B 04 C0 4D 8B 0C 01 4D 85 C9 74 27 48 85 C9 74 22 "
    "48 89 4C 24 20 4C 8D 44 24 20 8B D1 49 8B C9 E8";

// `getPlayerGuid`: the local player's GUID, or zero.
//
//   mov    ecx, [rip + <slot>]     ; the TLS index -- the *same* `.data` slot
//   mov    rax, gs:[0x58]          ;   objectGet reads, which Resolve checks
//   mov    edx, 0x10
//   mov    rax, [rax + rcx*8]      ; the TLS block
//   mov    rax, [rdx + rax]        ; the object manager, or null
//   test   rax, rax
//   jne    <have one>
//   ret                            ; rcx was never clobbered: rax is already 0
//   mov    rax, [rax + 0x170]      ; the player guid
//   ret
//
// The 32-bit original at `0x004D3790` is this function: the same slot-then-TEB
// indirection, the same null test, and the same two `ret`s with the value left
// as zero on the null path.  Two things moved, and both are the reason this is
// a signature rather than a transcription -- the TEB read is `fs:[0x2c]` there
// and `gs:[0x58]` here, and the field is at `+0xC0` there and `+0x170` here,
// which is what a manager whose members are pointers looks like after a
// recompile.
//
// The pattern runs to the end of the function -- 42 bytes, one wildcard -- so it
// carries the `+0x170` field offset with it.  That is deliberate: it is the
// difference between this and `0x34E0D0`, the bare manager accessor two
// instructions' worth of code earlier, which the same slot read would otherwise
// also match.
constexpr const char* kGetPlayerGuidSig =
    "8B 0D ?? ?? ?? ?? 65 48 8B 04 25 58 00 00 00 BA 10 00 00 00 "
    "48 8B 04 C8 48 8B 04 02 48 85 C0 75 01 C3 48 8B 80 70 01 00 00 C3";

// `CalledFrom(tokenToGuid + this)` is the local-player accessor.
//
// This was `27` in the first version of this file with the note that it was
// *not* checked, because there was no second handle on it and inventing one
// would have been the pattern checking itself.  There is a second handle now,
// in `kEnterWorldSig` below, and a third in the shared TLS slot -- so the
// constant is checked twice from two directions that share no bytes with the
// signature that finds it.
constexpr size_t kTokenToGuidPlayerGuidAt = 27;

// `enumObjects`: call a function once per object in the world.
//
//   mov    [rsp+0x08], rbx / [rsp+0x10], rbp / [rsp+0x18], rsi
//   push   rdi
//   sub    rsp, 0x20
//   mov    r8d, [rip + <slot>]     ; the TLS index
//   mov    rbp, rcx                ; the callback
//   mov    rax, gs:[0x58]
//   mov    rsi, rdx                ; the user data
//   mov    ecx, 0x10
//   mov    rdi, [rax + r8*8]       ; the TLS block
//   add    rdi, rcx                ; ... + 0x10, the manager's own slot
//   mov    rbx, [rdi]              ; the manager
//   mov    rbx, [rbx + 0x148]      ; the object list's head
//   test   bl, 1                   ; bit 0 of an aligned pointer: the sentinel
//
// This is the 32-bit `0x004D4B30` translated.  Every step above has a
// counterpart there: `fs:[0x2c]` for `gs:[0x58]`, `[block+8]` for
// `[block+0x10]`, the head at `[mgr+0xAC]` for `[mgr+0x148]`, and `test al, 1`
// for `test bl, 1`.  The two offsets moved because a list node's link is 16
// bytes here and 8 there, and the head is one link inside the list's own
// structure.
//
// The pattern stops at `test bl, 1` and does not carry the loop body.  What the
// loop does is `mov rcx, [rbx + 0x50]` (the node's GUID -- the same field the
// hash lookup compares, which is what says these two walk one node type),
// `call rbp`, `test eax, eax` to stop early, and then
// `mov rcx, [mgr + 0x138]` / `mov rax, [rcx + rbx + 8]` for the next node.  It
// is left out because the compiler aligns that loop with a `nop` whose length
// is a property of the surrounding code rather than of this function, and 67
// exact bytes ending on a complete instruction already say more than a 100-byte
// pattern that a padding change can refuse.  A reader who wants the loop can
// follow the `jne` at `+0x40`: it is 35 bytes on.
constexpr const char* kEnumObjectsSig =
    "48 89 5C 24 08 48 89 6C 24 10 48 89 74 24 18 57 48 83 EC 20 "
    "44 8B 05 ?? ?? ?? ?? 48 8B E9 65 48 8B 04 25 58 00 00 00 "
    "48 8B F2 B9 10 00 00 00 4A 8B 3C C0 48 03 F9 48 8B 1F "
    "48 8B 9B 48 01 00 00 F6 C3 01";

// The later compiler keeps the whole prologue and the manager dereference and
// changes only how the list is walked: instead of loading the head inline
// (`mov rbx, [rdi]`; `mov rbx, [rbx+0x148]`; `test bl, 1`), it keeps the
// manager in `rcx`, adds 0x138 -- the list object's own address -- and calls
// the list's begin routine.  The two spellings share 0x36 bytes and part on
// the register the list object lands in: `48 8B 1F` against `48 8B 0F`, then
// `48 8B 9B` against `48 81 C1`.  `UniqueEither` below requires exactly one
// match across the pair, so a `.text` carrying both is refused rather than
// resolved by trying the earlier one first.
//
// The `call` opcode is left on for the same reason the earlier spelling leaves
// its `test` on: it is the instruction where the two walks diverge, and a
// pattern that stopped before it would be the same 0x36 bytes either way.
constexpr const char* kEnumObjectsSigNewer =
    "48 89 5C 24 08 48 89 6C 24 10 48 89 74 24 18 57 48 83 EC 20 "
    "44 8B 05 ?? ?? ?? ?? 48 8B E9 65 48 8B 04 25 58 00 00 00 "
    "48 8B F2 B9 10 00 00 00 4A 8B 3C C0 48 03 F9 48 8B 0F "
    "48 81 C1 38 01 00 00 E8";

// `enterWorld`: the function that *sets* the world flag.
//
//   mov    [rsp+0x08], rbx / [rsp+0x10], rsi / [rsp+0x18], rdi / [rsp+0x20], r14
//   push   rbp / mov rbp, rsp / sub rsp, 0x70
//   cmp    byte ptr [rip + <flag>], 0
//   jne    <already in a world>
//   mov    byte ptr [rip + <flag>], 1
//   call   <...>
//   call   <getPlayerGuid>         ; +0x35, and Resolve checks that it is
//
// The `cmp` and the `mov` naming the *same* displacement is the shape being
// searched for, and it is a strong one: a store of 1 to a global byte is
// everywhere in this image, but a store of 1 to a byte the same basic block just
// tested is not, and the 32-bit client has exactly one (`0xBD0792`, in its own
// `enterWorld`).  The two displacements are computed from two different
// instruction ends, so a byte-level slip cannot satisfy both.
//
// The trailing `E8` -- the call opcode, without its displacement, exactly as
// `kTokenToGuidSig` ends -- is what makes this more than a latch: the function
// that sets the world flag is also the function that fetches the player at the
// moment the world appears, which is a claim about *which* latch this is.
constexpr const char* kEnterWorldSig =
    "48 89 5C 24 08 48 89 74 24 10 48 89 7C 24 18 4C 89 74 24 20 "
    "55 48 8B EC 48 83 EC 70 "
    "80 3D ?? ?? ?? ?? 00 "
    "0F 85 ?? ?? ?? ?? "
    "C6 05 ?? ?? ?? ?? 01 "
    "E8 ?? ?? ?? ?? "
    "E8";

// `CalledFrom(enterWorld + this)` must be `getPlayerGuid` -- the `E8` at the
// end of the pattern above, and the second, independent handle on a binding
// that until now had only one.
constexpr size_t kEnterWorldGetPlayerGuidAt = 0x35;

// The later compiler's spelling of `enterWorld`: the same function with a
// frame pointer it no longer sets up.  The four register saves collapse to
// two, the `push rbp` / `mov rbp, rsp` pair is gone (the frame itself stays
// 0x70), and everything after the prologue moves up thirteen bytes -- so the
// flag's `cmp` and `set`, and the call that follows, sit at offsets the
// earlier spelling does not have.  What survives is the shape the signature is
// actually about: a byte tested and then set in the same basic block,
// followed by a call.
//
// This is a second spelling and not a fallback: `UniqueEither` counts one
// match across the pair, and the offsets below follow whichever matched.
constexpr const char* kEnterWorldSigNewer =
    "48 89 5C 24 08 48 89 74 24 10 57 48 83 EC 70 "
    "80 3D ?? ?? ?? ?? 00 "
    "0F 85 ?? ?? ?? ?? "
    "C6 05 ?? ?? ?? ?? 01 "
    "E8 ?? ?? ?? ?? "
    "E8";

// `leaveWorld`: the function that clears it.
//
//   sub    rsp, 0x28
//   cmp    byte ptr [rip + <flag>], 0
//   je     <nothing to leave>
//   mov    [rsp+0x38], rbx / [rsp+0x40], rsi
//   xor    esi, esi
//   cmp    dword ptr [rip + <...>], esi
//   mov    [rsp+0x20], rdi
//   mov    byte ptr [rip + <flag>], 0
//
// The second and the last instruction name the same byte as each other *and* as
// `enterWorld`'s pair, which is the cross-check `Resolve` performs: two
// functions, found by two unrelated patterns, agreeing on one `.data` byte.
// That is as close to direct evidence for a byte address as static reading
// gets, and it is the reason `isInWorld` is bound at all rather than guessed.
//
// The tail is left on because the two halves are interleaved here -- the stored
// registers and the unrelated dword test sit between the `cmp` and the `mov`,
// so a shorter pattern would have to stop at the compare, and a pattern that
// stops at a compare does not say *which* way the flag goes.
constexpr const char* kLeaveWorldSig =
    "48 83 EC 28 "
    "80 3D ?? ?? ?? ?? 00 "
    "0F 84 ?? ?? ?? ?? "
    "48 89 5C 24 38 48 89 74 24 40 33 F6 "
    "39 35 ?? ?? ?? ?? "
    "48 89 7C 24 20 "
    "C6 05 ?? ?? ?? ?? 00";

// The later spelling of `leaveWorld`: one register saved instead of three, the
// zero in `ebx` instead of `esi` (which is why the dword test reads `39 1D`
// and not `39 35`), and no `mov [rsp+0x20], rdi`.  The flag is still tested at
// +0x04, but the clear moves up to +0x1e, and the two displacements are what
// the cross-check reads -- so `Resolve` reads each by the spelling that
// matched.
constexpr const char* kLeaveWorldSigNewer =
    "48 83 EC 28 "
    "80 3D ?? ?? ?? ?? 00 "
    "0F 84 ?? ?? ?? ?? "
    "48 89 5C 24 20 33 DB "
    "39 1D ?? ?? ?? ?? "
    "C6 05 ?? ?? ?? ?? 00";

// --- the offsets the cross-checks read --------------------------------------
//
// Offsets of RIP-relative *displacements*, not of instructions, which is the
// one convention that needs no per-form rule: the four instructions below open
// with `8B 0D`, `44 8B 05` and `80 3D`/`C6 05`, and naming the displacement
// says where to read without saying how long the prefix was.  Each line names
// the instruction and the function-relative offset it starts at, so the two
// halves of the claim are visible side by side.
//
// `kEnterWorldGetPlayerGuidAt` above is the exception and points at a *call
// opcode*, because that is what `detour::RelativeTarget` takes.
constexpr size_t kObjectGetTlsSlotAt     = 0x09;  // 44 8B 05 <d>, at +0x06
constexpr size_t kGetPlayerGuidTlsSlotAt = 0x02;  // 8B 0D <d>, at +0x00
constexpr size_t kEnumObjectsTlsSlotAt   = 0x17;  // 44 8B 05 <d>, at +0x14
constexpr size_t kEnterWorldFlagCmpAt    = 0x1E;  // 80 3D <d> 00, at +0x1C
constexpr size_t kEnterWorldFlagSetAt    = 0x2B;  // C6 05 <d> 01, at +0x29
constexpr size_t kLeaveWorldFlagCmpAt    = 0x06;  // 80 3D <d> 00, at +0x04
constexpr size_t kLeaveWorldFlagClearAt  = 0x2A;  // C6 05 <d> 00, at +0x28

// The later spellings' own offsets, read from the same four instructions.
// Named separately because the spellings do not share the numbers: a release
// matched by `kEnterWorldSigNewer` has nothing at the earlier offsets but a
// neighbouring instruction, and reading through the wrong pair would still
// resolve to a `.data` address -- just not the flag.
constexpr size_t kEnterWorldNewerFlagCmpAt       = 0x11;  // 80 3D <d> 00, at +0x0f
constexpr size_t kEnterWorldNewerFlagSetAt       = 0x1E;  // C6 05 <d> 01, at +0x1c
constexpr size_t kEnterWorldNewerGetPlayerGuidAt = 0x28;  // the second E8
constexpr size_t kLeaveWorldNewerFlagCmpAt       = 0x06;  // 80 3D <d> 00, at +0x04
constexpr size_t kLeaveWorldNewerFlagClearAt     = 0x20;  // C6 05 <d> 00, at +0x1e

constexpr const char* kTool = "docs/plugins/awesome_wotlk.md";

// Where a `call rel32` whose opcode sits at `at` lands.
uint8_t* CalledFrom(uint8_t* at) {
    return detour::RelativeTarget(at);
}

// Where a RIP-relative displacement points, given the displacement's own
// address and how many bytes follow it before its instruction ends.
//
// The tail is the whole reason this is not `detour::RelativeTarget`: a
// displacement is measured from the *end* of its instruction, and while a `call`
// has nothing after its four bytes, `cmp byte ptr [rip + d], 0` has the zero.  A
// reader who treats the two alike gets an address one byte off -- which is not a
// fault, it is a different valid `.data` byte, and the check that was supposed
// to catch a moved flag would quietly agree with itself.
uint8_t* DispTarget(uint8_t* disp, size_t tail) {
    int32_t rel = 0;
    memcpy(&rel, disp, sizeof rel);
    return disp + sizeof rel + tail + rel;
}

// The rule for a function with two compiler spellings, the same one
// `interact_api.cpp` and `reaction_api.cpp` state: the one match has to be the
// total across the pair.  Falling back from the earlier spelling to the later
// would accept a release on which both match -- which means one of the two
// patterns is no longer a signature -- and would never notice the earlier
// pattern starting to match somewhere else once the later one exists.
//
// `newer`, when asked for, reports which spelling the single match came from,
// so the caller can read that spelling's offsets rather than the other one's.
uint8_t* UniqueEither(uint8_t* text, size_t size, const char* sig,
                      const char* sig_newer, const char* name,
                      std::string& error, bool* newer = nullptr) {
    pattern::Signature earlier_sig, newer_sig;
    if (!pattern::Compile(sig, earlier_sig) ||
        !pattern::Compile(sig_newer, newer_sig)) {
        error = std::string(name) + ": a signature did not compile";
        return nullptr;
    }
    std::vector<size_t> hits = pattern::Scan(text, size, earlier_sig);
    const std::vector<size_t> newer_hits = pattern::Scan(text, size, newer_sig);
    const bool matched_earlier = !hits.empty() && newer_hits.empty();
    hits.insert(hits.end(), newer_hits.begin(), newer_hits.end());
    if (hits.empty()) {
        error = std::string(name) + " signature not found in either spelling "
                "-- the client layout has changed; re-derive it with " + kTool;
        return nullptr;
    }
    if (hits.size() > 1) {
        error = "the two " + std::string(name) + " spellings match " +
                std::to_string(hits.size()) + " places in total; refusing to "
                "guess";
        return nullptr;
    }
    if (newer != nullptr) {
        *newer = !matched_earlier;
    }
    return text + hits.front();
}

// A pointer as text.  The error strings are `std::string`, so the `%p` the log
// calls take is not available in them, and an address is exactly what a reader
// of "two patterns disagree" needs in order to go and look.
std::string Hexish(const void* p) {
    char buf[24];
    std::snprintf(buf, sizeof buf, "%p", p);
    return buf;
}

}  // namespace

const Api& Get() { return g_api; }

bool Resolve(std::string& error) {
    uint8_t* text = nullptr;
    size_t size = 0;
    if (!pattern::CodeSection(text, size)) {
        error = "could not locate the host .text section";
        return false;
    }

    // --- the object lookup --------------------------------------------------
    //
    // Found first, because it is the one the other is checked against and
    // because its pattern is self-identifying: 64 bytes of exact code with no
    // cross-reference needed.  If this resolves, the shape of the object layer
    // is what it was.
    uint8_t* objectGet =
        pattern::Unique(text, size, kObjectGetSig, "objectGet", kTool, error);
    if (objectGet == nullptr) {
        return false;
    }

    // --- the token parser ---------------------------------------------------
    uint8_t* tokenToGuid =
        pattern::Unique(text, size, kTokenToGuidSig, "tokenToGuid", kTool, error);
    if (tokenToGuid == nullptr) {
        return false;
    }

    uint8_t* called = CalledFrom(tokenToGuid + kTokenToGuidObjectGetAt);
    if (called != objectGet) {
        // Worth being precise about, because this is the failure that a
        // section check waves through: the pattern can match a real function
        // entry, in `.text`, and still not be the token parser.
        error = "tokenToGuid does not call the objectGet found independently "
                "(it calls a function at a different address); the token "
                "signature matched something else -- refusing to use either";
        return false;
    }

    // --- the world flag -----------------------------------------------------
    //
    // Before `getPlayerGuid`, because the second handle on that function is the
    // call `enterWorld` makes, and the flag is what identifies `enterWorld`.
    //
    // Four displacements, two functions, one address.  `enterWorld` tests the
    // flag and then sets it; `leaveWorld` tests it and then clears it.  The four
    // are computed from four different instruction ends, so the check is not
    // one arithmetic slip agreeing with itself -- and the two functions were
    // found by patterns that share no bytes, so it is not one pattern agreeing
    // with itself either.
    bool enter_newer = false;
    uint8_t* enterWorld = UniqueEither(text, size, kEnterWorldSig,
                                       kEnterWorldSigNewer, "enterWorld",
                                       error, &enter_newer);
    if (enterWorld == nullptr) {
        return false;
    }
    bool leave_newer = false;
    uint8_t* leaveWorld = UniqueEither(text, size, kLeaveWorldSig,
                                       kLeaveWorldSigNewer, "leaveWorld",
                                       error, &leave_newer);
    if (leaveWorld == nullptr) {
        return false;
    }

    // Each spelling brings its own displacements; reading the other one's
    // would still land in `.data`, which is why the pair is selected here and
    // not guessed at the comparison below.
    const size_t enter_cmp_at =
        enter_newer ? kEnterWorldNewerFlagCmpAt : kEnterWorldFlagCmpAt;
    const size_t enter_set_at =
        enter_newer ? kEnterWorldNewerFlagSetAt : kEnterWorldFlagSetAt;
    const size_t enter_guid_at =
        enter_newer ? kEnterWorldNewerGetPlayerGuidAt : kEnterWorldGetPlayerGuidAt;
    const size_t leave_cmp_at =
        leave_newer ? kLeaveWorldNewerFlagCmpAt : kLeaveWorldFlagCmpAt;
    const size_t leave_clear_at =
        leave_newer ? kLeaveWorldNewerFlagClearAt : kLeaveWorldFlagClearAt;

    uint8_t* flagSet = DispTarget(enterWorld + enter_set_at, 1);
    const uint8_t* named[3] = {
        DispTarget(enterWorld + enter_cmp_at, 1),
        DispTarget(leaveWorld + leave_cmp_at, 1),
        DispTarget(leaveWorld + leave_clear_at, 1),
    };
    for (const uint8_t* other : named) {
        if (other != flagSet) {
            error = "enterWorld and leaveWorld do not name the same world "
                    "flag; four displacements were read and they disagree, so "
                    "one of the two patterns is not the function it claims -- "
                    "refusing to bind isInWorld at all rather than to one of "
                    "them";
            return false;
        }
    }
    // A wrong derivation here would more likely land in `.text` than anywhere
    // else, because every byte it is computed from is in `.text`.  A flag in
    // the code section is not a flag.
    if (flagSet >= text && flagSet < text + size) {
        error = "the world flag resolves inside .text, which is where the "
                "displacements it was derived from live; the derivation is "
                "wrong";
        return false;
    }

    // --- the local player ---------------------------------------------------
    uint8_t* getPlayerGuid = pattern::Unique(text, size, kGetPlayerGuidSig,
                                             "getPlayerGuid", kTool, error);
    if (getPlayerGuid == nullptr) {
        return false;
    }

    // Two callers, found independently of each other and of this function.  The
    // token parser's call is the first thing in it after the argument spill; the
    // world-entry call is the last instruction in a pattern that was matched for
    // the flag above.
    if (CalledFrom(tokenToGuid + kTokenToGuidPlayerGuidAt) != getPlayerGuid) {
        error = "tokenToGuid does not call the getPlayerGuid found "
                "independently (at +27); the player-guid signature matched "
                "something else";
        return false;
    }
    if (CalledFrom(enterWorld + enter_guid_at) != getPlayerGuid) {
        error = "enterWorld does not call the getPlayerGuid found "
                "independently; the two patterns disagree about which function "
                "answers the local player's GUID";
        return false;
    }

    // --- the object list ----------------------------------------------------
    uint8_t* enumObjects = UniqueEither(text, size, kEnumObjectsSig,
                                        kEnumObjectsSigNewer, "enumObjects",
                                        error);
    if (enumObjects == nullptr) {
        return false;
    }

    // The three functions above all reach the object manager the same way, and
    // the pattern for each *wildcards* the `.data` slot it goes through rather
    // than checking it -- which is what makes this worth asserting.  Three
    // signatures, three independent matches, one slot: an image in which these
    // resolved to three different slots is an image where at least two of them
    // are not what they claim, and no single pattern could have said so.
    uint8_t* slots[3] = {
        DispTarget(objectGet + kObjectGetTlsSlotAt, 0),
        DispTarget(getPlayerGuid + kGetPlayerGuidTlsSlotAt, 0),
        DispTarget(enumObjects + kEnumObjectsTlsSlotAt, 0),
    };
    if (slots[1] != slots[0] || slots[2] != slots[0]) {
        error = "the object layer's three functions do not read the same TLS "
                "index: objectGet names " + Hexish(slots[0]) + ", getPlayerGuid " +
                Hexish(slots[1]) + ", enumObjects " + Hexish(slots[2]);
        return false;
    }

    wslog::Info("clientapi: tokenToGuid %p (player guid at +%zu, objectGet at "
                "+%zu), objectGet %p, getPlayerGuid %p, enumObjects %p, "
                "enterWorld %p, leaveWorld %p, isInWorld %p",
                static_cast<void*>(tokenToGuid), kTokenToGuidPlayerGuidAt,
                kTokenToGuidObjectGetAt, static_cast<void*>(objectGet),
                static_cast<void*>(getPlayerGuid), static_cast<void*>(enumObjects),
                static_cast<void*>(enterWorld), static_cast<void*>(leaveWorld),
                static_cast<const void*>(flagSet));

    g_api.tokenToGuid = reinterpret_cast<decltype(g_api.tokenToGuid)>(tokenToGuid);
    g_api.objectGet = reinterpret_cast<decltype(g_api.objectGet)>(objectGet);
    g_api.getPlayerGuid =
        reinterpret_cast<decltype(g_api.getPlayerGuid)>(getPlayerGuid);
    g_api.enumObjects =
        reinterpret_cast<decltype(g_api.enumObjects)>(enumObjects);
    g_api.inWorldFlag = flagSet;
    // The two the flag was derived from.  Stored rather than dropped now that
    // something detours them; `ready()` still asks about neither, and the
    // comment there says why -- a feature that wants a world transition names
    // it, the way the interact feature does.
    g_api.enterWorld = reinterpret_cast<decltype(g_api.enterWorld)>(enterWorld);
    g_api.leaveWorld = reinterpret_cast<decltype(g_api.leaveWorld)>(leaveWorld);
    return true;
}

}  // namespace clientapi
