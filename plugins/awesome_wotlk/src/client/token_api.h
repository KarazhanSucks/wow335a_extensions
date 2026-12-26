// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// `Script_GetGUIDFromString`, bound by signature -- the client's own name
// resolver, and the door §25.3 left closed.
//
// ## Why this function
//
// Upstream registers its `nameplate` prefix with a `TokenRegistry` that
// the *client's* unit-token parser consults (its callsite trampoline is inside
// `getGuidFromToken`, `Extensions.cpp:128-147`).  The plugin never had that
// registry -- `plate_registry.h`'s `ResolveToken` answers the one caller that
// asked, `C_NamePlate.GetNamePlateForUnit` -- so a token like `"nameplate3"`
// resolved there and nowhere else.  §25.3 recorded the difference and what
// closing it would mean; this module is that closure.
//
// The x64 client states upstream's boundary as one call.
// `Script_GetGUIDFromToken` compares the token against its keyword table
// (`player`, `target`, `pet`, `focus`, `mouseover`, ...) and hands what no
// keyword claims to `Script_GetGUIDFromString`, the name resolver, passing
// the token's own `const char**`.  The resolver advances that pointer past
// the name it matched, and the caller then applies the `-target` / `-pet`
// suffixes from wherever it was left (`ScriptEvents.cpp:176-192`; on the live
// image the call is at the token function's `+0x452` and the trailing-token
// call at `+0x465` -- earlier releases differ, and the plugin reads neither).
// Consuming `nameplate<N>` at the resolver's entry is therefore
// the same insertion point as upstream's trampoline: the pointer is
// advanced the way a matched name would advance it, the four suffix literals
// keep working, and every token this plugin does not own reaches the original
// body untouched.
//
// The build-14 evidence is what made this a landing rather than a note.
// iTargetingFrames guards `updateUnitID` with `UnitExists(unitID)` (line
// 1209); `UnitExists` is `Script_UnitExists`, which is
// `Script_GetGUIDFromToken` plus an object lookup.  With no prefix
// registered, `"nameplate3"` reached the name resolver, was not a name, and
// the call answered false -- so the addon's `waitingFor` stayed nil and its
// border code wrote it at line 123.  Nothing in the addon was wrong: on the
// upstream client the same token resolves.
//
// ## What is bound, and what the check measures
//
// The signature is 201 (`0xC9`) bytes.  Every RIP-relative displacement and
// every call operand in it is wildcarded, because those are the fields the
// linker moves between releases; every other byte is the one the image
// shipped.  It matches exactly once in `.text` on all nine releases in
// `waystone releases/`, at RVA `0x3a5bf0` on the live image.
//
// The checks `CheckIn` then makes are facts about the function, not about its
// address:
//
//   * **The `.pdata` extent begins at the match and is `0x4CC` bytes.**  The
//     exception directory is the client's own statement about where the body
//     ends; `0x4CC` is its answer on all nine releases.  The last byte is
//     `0xCC`, the `int3` that closes the cold block the compiler emits after
//     the epilogue's `ret` -- the extent is not a "prologue plus a guess".
//   * **Four `lea rdx,[rip+d]` sites name the four literals the body compares
//     before it breaks the name loop.**  `ScriptEvents.cpp:496-506` is the
//     source: `-target`, `-pet`, `-target-` and `-pet-`.  They sit at `+0x7A`,
//     `+0x90`, `+0xA9` and `+0xC2`, with the last one's seven bytes ending
//     exactly on the signature's last byte.  A release on which the pattern
//     matched some other body would have to have four literals in that order
//     at those offsets, which is what the check refuses to assume.
//
// **What this does not prove.**  That `Script_GetGUIDFromToken` calls this
// function.  The caller relation is stated by the answer key and measured by
// `the analysis scripts` (it reaches the body through the call from the
// token parser instead of through the signature); the C++ check deliberately
// binds one function, because the hook needs one address and a second derived
// address would be a second thing that can disagree.  The hook itself is
// installed from `features/nameplate.cpp` with `InstallQuiesced`, and its
// detour delegates to the trampoline for every token it does not consume.
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

namespace tokenapi {

// What a successful resolution leaves behind.  The address is the client's.
struct Targets {
    // `Script_GetGUIDFromString`, the entry the signature matched.
    uint8_t* fromString = nullptr;

    // Its measured extent, entry to the `int3` that closes the cold block.
    size_t size = 0;
};

// `Script_GetGUIDFromString`'s measured length on every release in the table
// below, and the length of the signature.  The signature ends exactly on the
// fourth `-pet-` compare's `lea`, so `kSignatureSize` is also the offset past
// that instruction.
inline constexpr size_t kSignatureSize = 0xC9;
inline constexpr size_t kEntryExtent = 0x4CC;

// Offsets of the four `lea rdx,[rip+d]` sites from the entry, in the order the
// source compares them.
inline constexpr size_t kTargetLeaAt = 0x7A;
inline constexpr size_t kPetLeaAt = 0x90;
inline constexpr size_t kTargetDashLeaAt = 0xA9;
inline constexpr size_t kPetDashLeaAt = 0xC2;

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
// here because the signature lives in `token_api.cpp`, where the verifier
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

}  // namespace tokenapi
