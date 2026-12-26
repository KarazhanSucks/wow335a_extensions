// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// `Script_GetTokenIDsFromGUID`, bound by signature -- the client's reverse
// direction, and the arm a nameplate cast bar needs.
//
// ## Why this function
//
// §59 closed the forward direction: `UnitCastingInfo("nameplate3")` now
// resolves the token to a GUID through the client's own parser.  That is only
// half of what upstream's `TokenRegistry` does, and the other half is what
// a cast bar watches.  The client's unit signals never *name* a nameplate.
//
// `Script_GetTokenIDsFromGUID(const WOWGUID& guid, int32_t* count)`
// (`ScriptEvents.cpp:864-945`, `OFFSET 0x0060BB70`) is the client's list of
// every unit token a GUID answers to.  It fills the static `char*`
// `s_tokenIDs[8]` (`line 40`) with strings written into the static
// `s_tokenBuffers[8][32]` (`line 37`): `player`, `vehicle`, `pet`, `party<N>`,
// `partypet<N>`, `raid<N>`, `raidpet<N>`, `arena<N>`, `arenapet<N>`, `boss<N>`,
// `target`, `focus` and `npc`.  Nothing else.  `Script_SendUnitSignal` and
// `Script_SendUnitSpellSignal` (`ScriptEvents.cpp:947-972`) call it and fire
// one event per entry -- `UNIT_SPELLCAST_START`, `UNIT_SPELLCAST_STOP`,
// `UNIT_SPELLCAST_CHANNEL_START`, the whole spell-signal family -- formatting
// the unit argument from the token with `"%s"` or `"%s%s%s%d"`.
//
// A nameplate GUID is usually none of those thirteen.  On upstream the
// list gains one more entry: `getTokensFromGuid_hook` calls the client's body
// and then `TokenRegistry::fillTokens` (`Extensions.cpp:128-133`), which
// appends whatever upstream registered -- `"nameplate"` with
// `getTokenGuid`/`getTokenId` at `NamePlates.cpp:373` -- into the next free
// slot, stopping at 8 and truncating at 31 characters plus a NUL
// (`Extensions.cpp:72-91`).  ElvUI's nameplate cast bar only updates when an
// event's unit argument equals its frame's `unit` (`Nameplates.lua`'s
// `NP:OnEvent`, `if self.unit ~= unit then return end`).  With `ElvUI_Extras`
// loaded that `unit` is the token the plate was announced with: its
// `NAME_PLATE_UNIT_ADDED` handler sets `plate.unit` (`ElvUI_Extras.lua:717`)
// and its raw-hooked `NP:GetUnitByName` returns it (`:793-800`, installed at
// `:2198-2201`), so `Nameplates.lua:350-353` makes that string the frame's
// `unit`.  Its replacements for `SetTargetFrame`/`SetMouseoverFrame`
// (`:732-791`) never write `"target"`/`"mouseover"`, and the originals' two
// assignments (`Nameplates.lua:722-723`, `816-817`) are gated on
// `not frame.isGroupUnit`, which line 353 sets true for those same plates.
// Every plate is therefore keyed on its nameplate token alone, and with no
// nameplate token in the client's list a plate's cast bar receives nothing and
// stays empty -- which is the build-15 defect this module closes.
//
// ## What is bound, and what the check measures
//
// The signature is 130 (`0x82`) bytes of the function's own instructions: the
// frame setup, the count's zeroing, the null-GUID check, the two calls that
// find the active player, the `lea r12,[rip+d]` that loads the token-pointer
// array, and the first token store's count increment (`mov dword ptr [r14],
// eax`).  Every RIP-relative displacement and every call operand is
// wildcarded; every other byte is the one the image shipped.  It matches
// exactly once in `.text` on all nine releases in `waystone releases/` and on
// the live client, at RVA `0x3a69a0` there.
//
// The checks `CheckIn` then makes are facts about the function, not about its
// address:
//
//   * **The `.pdata` extent begins at the match and is `0x319` bytes.**  The
//     exception directory is the client's own statement about where the body
//     ends, and `0x319` is its answer on every image measured.  The last eight
//     bytes are `C4 20 41 5F 41 5E 5F C3` -- the last two bytes of
//     `add rsp,0x20`, its three pops and its `ret` -- measured identical
//     everywhere.
//   * **The `lea r12,[rip+d]` at `+0x5A` names the token table the body
//     fills.**  The eight qwords there are the `s_tokenIDs` array, and each one
//     has to point into a writable section at a 32-byte buffer; the eight
//     buffers have to be one contiguous run of `8 * 0x20` bytes.  The ninth
//     qword has to *not* continue that run: the capacity the append relies on
//     is the client's own `s_tokenIDs[8]`, and a release whose table grew
//     secretly would be a different table.
//   * **The `lea rdx,[rip+d]` at `+0x6C` names `"player"`.**  `ScriptEvents.cpp`
//     line 878 is the first `SStrCopy(s_tokenIDs[(*count)++], "player", ...)`;
//     a body that matched the pattern but presented another first token would
//     be another list, and this is the step that refuses it.
//
// **What this does not prove.**  That the client's own event path calls this
// function.  The caller relation is `ScriptEvents.cpp`'s, and
// `the analysis scripts` measures it from the other direction: it finds the
// bodies that reference `"%s%s%s%d"` and requires their direct calls into a
// `0x319`-byte body to be the address the signature found.  The C++ check
// binds one function, because the detour needs one address and a second
// derived address would be a second thing that can disagree.
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

namespace tokenidsapi {

// What a successful resolution leaves behind.  The addresses are the client's.
struct Targets {
    // `Script_GetTokenIDsFromGUID`, the entry the signature matched.
    uint8_t* entry = nullptr;

    // The eight-`char*` table the body hands back (`s_tokenIDs`).  The detour
    // does not need it -- the client's return value names it -- but it is what
    // the check proved and what a reader of the log wants to see.
    uint8_t* tokens = nullptr;

    // Its measured extent, entry to the cold block's `ret`.
    size_t size = 0;
};

// `Script_GetTokenIDsFromGUID`'s measured length on every image in the table
// below, and the length of the signature.  The signature ends on the count
// store the first token's copy performs, so it also ends on an instruction
// boundary.
inline constexpr size_t kSignatureSize = 0x82;
inline constexpr size_t kEntryExtent = 0x319;

// The two RIP-relative sites the check reads: the token-pointer array and the
// first literal the body copies into it.
inline constexpr size_t kTokensLeaAt = 0x5A;
inline constexpr size_t kPlayerLeaAt = 0x6C;

// `s_tokenIDs[8]` and the 32-byte buffers it points at.  Upstream's
// `fillTokens` stops at eight for the same reason (`Extensions.cpp:74`).
inline constexpr size_t kTokenCapacity = 8;
inline constexpr size_t kTokenBufferSize = 0x20;

// --- the check, without an image --------------------------------------------
//
// The same split as the other client modules: every claim here is about bytes,
// and a test that needs a Waystone.exe can only be run by someone who has one.
// `Image`, `Region`, `Body` and `BodyLookup` are spelled again rather than
// included so this header stays readable on its own.
struct Region {
    const uint8_t* begin = nullptr;
    const uint8_t* end = nullptr;
    bool writable = false;

    size_t size() const { return static_cast<size_t>(end - begin); }
};

struct Image {
    const uint8_t* base = nullptr;  // the address rva 0 maps to
    Region text;                    // executable
    const Region* data = nullptr;   // every non-executable section, in order
    size_t dataCount = 0;
};

// The function containing `at`, or false when the caller cannot say.
struct Body {
    const uint8_t* begin = nullptr;
    const uint8_t* end = nullptr;
};

using BodyLookup = bool (*)(const uint8_t* at, Body& out);

// Derive everything in `Targets` for the entry at `entry`, or answer false and
// say why.
//
// `entry` is where the signature matched; it is an input rather than a scan
// here because the signature lives in `token_ids_api.cpp`, where the verifier
// reads it -- a check carrying its own copy would be a second place for the
// two to disagree.
bool CheckIn(const Image& image, uint8_t* entry, BodyLookup body, Targets& out,
             std::string& error);

// Resolve against the host module, or answer false and say why, having bound
// nothing.
bool Resolve(std::string& error);

// True when every check above passed.
bool Ready();

// What `Resolve` found.  Only meaningful once `Ready()`.
const Targets& Get();

}  // namespace tokenidsapi
