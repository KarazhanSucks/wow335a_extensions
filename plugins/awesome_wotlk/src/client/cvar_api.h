// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// The client's CVar system, bound by signature.
//
// Class S needs three real client CVars -- `ttsVoice`, `ttsSpeed`,
// `ttsVolume` -- and they have to be *the client's*, not the plugin's.  The
// reason is in the addon, not in the plugin: `AwesomeCVar/Core.lua` caches the
// client's own globals (`local GetCVar = GetCVar`) and the settings page calls
// those.  A plugin-local map would leave the page reading nil and writing into
// nothing, and no amount of correct TTS code behind it would show.
//
// ## What upstream could tell us, and what it could not
//
// awesome_wotlk declares the 32-bit CVar with `include/CVar/CVar.h`, and that
// header's *field offsets* are 32-bit numbers -- `name_` at +0x08, `str_` at
// +0x2C, `handler_` at +0x48.  Every pointer-sized member doubles on x64, so
// not one of those offsets survives; the header is evidence that the *shape*
// exists, not what it is here.  The offsets below were therefore read off the
// x64 code, and each one has a named reader in cvar_api.cpp.
//
// ## The one question left open, and why it cannot hurt
//
// `CVar::reg` takes a callback.  On x64 the argument slots that carry it do
// not line up with the 32-bit declaration -- `CVar::set` calls `[this+0xC0]`
// with four arguments, and `reg` fills `+0xC0` from a stack slot that the
// upstream's parameter list does not put it in.  The discrepancy is real and
// it is not resolved here; resolving it needs a running client, not a
// disassembler.
//
// **This plugin sidesteps it rather than guessing.**  `Register` passes a null
// callback, and null is not a special case invented for this file: the
// client's own `reg` body loads the slot, tests it, and jumps over the call
// when it is zero (`0x6AD34..0x6AD43`), and `CVar::set` does the same before
// it invokes one (`0x6B3EE..0x6B3F3`).  A null callback is therefore a state
// the client already handles, and it is reached whatever the argument order
// turns out to be.
//
// The cost is stated rather than hidden: a CVar registered this way has no
// veto callback, so nothing is notified when the value changes, and every
// caller must read the value back instead of caching it.  `ValueInt` and
// `ValueFloat` below do exactly that, which is why the plugin does not need the
// callback.  (An earlier draft of this comment named a `Ref<T>` that was never
// written; the two functions are what it meant.)  See
// the design notes for the two call sites that disagree and what would settle
// them.
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

namespace cvarapi {

// `CVar::CVarFlags`, from upstream `include/CVar/CVar.h`.  A `uint16_t`
// there and a `uint32_t` here only in the sense that the flag word in the x64
// object is read as a dword; the values are the client's and did not change.
enum Flags : uint32_t {
    eCvarReadOnly         = 0x4,
    eCvarCheckTaint       = 0x8,
    eCvarHideFromUser     = 0x40,
    eCvarReadOnlyForUser  = 0x100,
};

// --- the x64 layout ---------------------------------------------------------
//
// Three offsets the plugin reads through, plus two the client's own value-setting
// core writes and this plugin does not use.  None of them is upstream
// header's, and that difference is the whole point of reading them here.
//
//   * `kValueString = 0x48` is the current value as text, a `const char*`.  It
//     is the strongest-attested number in this file, because the client uses it
//     as a string in three places that would each fail visibly otherwise:
//     `CVar::set` hands it to the handler as the previous value (`0x6B40C`) --
//     which matches upstream's own `Handler` declaration, `const char*
//     prev_val` -- and the value-setting core below compares it with `strncmp`
//     before deciding whether anything changed (`0x6A43A`), then compares a
//     second copy of it against the default (`0x6A554`).
//   * `kUserData = 0xC0` is the handler pointer, loaded and null-tested before
//     being called in both `set` (`0x6B3E7`) and `reg` (`0x6AD34`), and called
//     as a function -- four arguments, `this`, `prev`, `new`, `user_data`.
//   * `kCallbackArg = 0xC8` is that fourth argument, loaded at `0x6B402` and
//     moved into `r9`.
//
// `kValueInt = 0x54` and `kValueFloat = 0x50` are the same value pre-parsed.
// They are recorded because their evidence is unambiguous -- the value-setting
// core stores `atoi`'s result into the first (`0x6A474`) and `atof`'s into the
// second (`0x6A47C`), and the startup code that reads `EnableVoiceChat` tests
// the first with `cmp dword ptr [rax+0x54], 0` (`0x15A54`) -- but **nothing in
// this plugin reads them yet**, and they are therefore not covered by the
// cross-checks in cvar_api.cpp.  A caller that wants to use them should add
// them to that check first.
//
// This plugin reads the text instead, and does so for a reason worth stating: the
// two int slots are only written when a value arrives *already typed*, so a
// CVar that has only ever been set from `Config.wtf` has text and no int.  The
// text is what the client persists and what every other reader sees, so it is
// the one view both agree on.
constexpr size_t kValueString    = 0x48;
constexpr size_t kValueFloat     = 0x50;   // unused; see above
constexpr size_t kValueInt       = 0x54;   // unused; see above
constexpr size_t kUserData       = 0xC0;
constexpr size_t kCallbackArg    = 0xC8;

// The subset of the CVar system this plugin calls.
struct Api {
    // `const char* -> CVar*`, or null when the name is not registered.
    //
    // Also answers null for a null *name*, and the client's own wrapper
    // (`0x6A8F0`) is only a null test and a tail call -- so the test is the
    // client's, not this plugin's re-addition.
    void* (*get)(const char* name) = nullptr;

    // Register a CVar, or update one that already exists, and answer it.
    //
    // This is the function's *entry*.  The pattern that finds it starts at the
    // argument tests inside the body (the two prologue spellings differ), so
    // `cvar_api.cpp` recovers the entry from the image's exception directory
    // and refuses the match if it is not one of the two measured prologue
    // lengths before the tests.  Calling the match itself is the build-10
    // enter-world crash: it skipped the prologue's `mov r14, rcx`, and the
    // insertion path hashed a null name.
    //
    // Nine arguments in upstream's order, and **the five stack arguments
    // are all zero** -- see the header comment.  Passing them explicitly
    // rather than omitting them is deliberate: a caller that passes four
    // arguments to a nine-argument function leaves the rest as whatever the
    // previous call left on the stack, which is the failure mode where a CVar
    // silently acquires a garbage callback.
    //
    // `flags` is a `uint16_t` in upstream and widens to the dword the
    // callee reads; `init` is the value as text, which is why it is a string
    // and not a number.
    void* (*reg)(const char* name, const char* desc, uint32_t flags,
                 const char* init, void* callback, uint32_t reserved,
                 bool unk1, void* user_data, bool unk2) = nullptr;

    // Assign a value, as text.
    //
    // The five booleans are the 32-bit `set(const char*, bool, bool, bool,
    // bool)` and they are kept rather than defaulted because one of them
    // *is* load-bearing: `set` only runs the callback when its first bool is
    // set (`0x6B3E2`), and this plugin passes the same `true, false, false,
    // false, true` upstream does.
    void (*set)(void* cvar, const char* value, bool a, bool b, bool c,
                bool d) = nullptr;

    // True when nothing a CVar-backed feature needs is missing.  `set` is
    // separate from the other two because registering and reading a CVar work
    // without it, and a feature that only reads should not be held back.
    bool ready() const { return get != nullptr && reg != nullptr; }
};

// The resolved API.  Null entries until Resolve() succeeds.
const Api& Get();

// Find the three entry points and cross-check them against each other.
bool Resolve(std::string& error);

// --- the caller-facing shape ------------------------------------------------

// A registered CVar, or null.
inline void* Find(const char* name) {
    const Api& api = Get();
    return api.get != nullptr ? api.get(name) : nullptr;
}

// Register, or update, and answer the CVar.
//
// The five trailing zeros are the point of this wrapper: no call site can pass
// a callback by accident, and none can leave a stack slot unset.
inline void* Register(const char* name, const char* desc, uint32_t flags,
                      const char* init) {
    const Api& api = Get();
    if (api.reg == nullptr) {
        return nullptr;
    }
    return api.reg(name, desc, flags, init, nullptr, 0u, false, nullptr, false);
}

// Assign, in upstream's argument pattern.
inline void Set(void* cvar, const char* value) {
    const Api& api = Get();
    if (api.set != nullptr && cvar != nullptr && value != nullptr) {
        api.set(cvar, value, true, false, false, true);
    }
}

// --- reading a value back ---------------------------------------------------
//
// Upstream caches each CVar's value in its own `Entry` and refreshes the
// cache from the callback the client invokes on change.  This plugin has no
// callback (see the header comment), so it reads the value out of the client
// every time instead.
//
// That is a deviation and it is an improvement, which is worth saying plainly
// so that a later reader does not "restore" the cache for fidelity: a cache
// with no invalidation path is a stale value, and a stale text-to-speech rate
// is not something a user can diagnose.

// The value as text, or null.  Never a copy -- the pointer is the client's own
// storage and is only valid until the next assignment.
const char* ValueText(void* cvar);

// The value as an int, parsed from the text.
//
// Parsed rather than read from `kValueInt` because the two can disagree: the
// int slot is only written when a value is assigned *as a number*, so a CVar
// that has only ever been set from a config file has text and no int.  The
// text is what the client persists and what every other reader sees, so it is
// the one source both agree on.
int ValueInt(void* cvar, int fallback);

// The value as a float.  Same reasoning; `fallback` for an unset or
// unparseable value.
float ValueFloat(void* cvar, float fallback);

}  // namespace cvarapi
