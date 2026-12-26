// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// The client's function-pointer check, and the one write that lets this DLL
// past it.
//
// **The problem, from the source.**  wowdecomp's `Engine/Source/lua-5.1/src/ldo.c`
// calls `OsValidateFunctionPointer` at four sites, and two of them are the ones
// every Lua C function goes through:
//
//     /* luaD_precall */
//     f = curr_func(L)->c.f;
//     OsValidateFunctionPointer((const void *)f);
//     n = (*f)(L);
//
//     /* luaD_precall_profile, the spell this client builds */
//     f = curr_func(L)->c.f;
//     OsValidateFunctionPointer((const void *)f);
//     ...
//
// `OsValidateFunctionPointer` (`Engine/Source/Os/Win64/System.cpp:352`) is two
// loads and two compares:
//
//     if (!s_textStart || !s_textEnd)
//         OsFindTextSectionBounds();
//     if ((uintptr_t)ptr < s_textStart || (uintptr_t)ptr >= s_textEnd)
//         SErrDisplayAppFatal("Invalid function pointer: %p");
//
// and `OsFindTextSectionBounds` computes those two globals from the *host
// module* -- `StormGetInstance()` is `GetModuleHandleA(nullptr)`, the exe -- so
// they hold the address range of the client's own `.text` and nothing else.
//
// Every function this plugin registers with the client's `Register` lives in
// this DLL.  The first addon that calls one therefore reaches the validator
// with a pointer outside the client's `.text` and the client fatals:
//
//     Invalid function pointer: 00007FF90083CF40
//
// was `C_NamePlate.GetNamePlates` -> `features::Lua_GetNamePlates` in this
// DLL on the build-10 image, raised from `luaD_precall_profile` in
// `ElvUI_Extras`' `GetNamePlates`.  Lua is not the only caller: `CVar::Set`
// and `CVar::SetDefaultValue` validate `m_callback` the same way
// (`ConsoleVar.cpp:392`, `:437`, `:461`), so a CVar callback registered from a
// plugin would fatal on its first dispatch instead.
//
// **Upstream's answer.**  `AwesomeWotlkLib/Entry.cpp:44` in the pinned
// 32-bit upstream:
//
//     // invalid function pointer hack
//     *reinterpret_cast<DWORD*>(0x00D415B8) = 1;
//     *reinterpret_cast<DWORD*>(0x00D415BC) = 0x7FFFFFFF;
//
// -- write the two bounds globals so that every pointer the client will see
// compares as valid: start below anything, end above anything.  That is not a
// 32-bit limit of the client, as an earlier revision of this plugin's README
// assumed; it is what the 64-bit client needs too, and the plugin declining to
// translate it is exactly what made `build-12` crash.  This module is the
// translation, by signature rather than by address.
//
// **What is derived, and why each claim is checked.**
//
//   1. The literal `Invalid function pointer: %p` occurs exactly once in the
//      image's non-executable sections.  It is the format string the fatal
//      path passes to `SStrPrintf`, and nothing else in the client says it.
//   2. Exactly one function in `.text` references it.  References are found
//      by the 7-byte RIP-relative forms the client's compiler emits
//      (`REX.W 8D/8B/89/3B/39 modrm=...05 disp32`), and a reference is placed
//      in a function through the caller's `BodyLookup`, which in the running
//      client is `.pdata`'s merged extent (`client/image.h`).
//   3. Inside that function, exactly one adjacent pair of 8-byte-aligned
//      writable-data qwords (A, A+8) is loaded with `mov r64, [rip+...]`.
//      Those are the two bounds globals; the function also reads its security
//      cookie, which is why "the pair" is a *pair* and not any one load.
//   4. The function starts one of the two prologues the tracked builds use:
//      `40 5? 48 83 EC 70` (Waystone: `push rbx/rbp/rsi/rdi; sub rsp, 0x70`) or
//      `40 5? 48 81 EC 80 00 00 00` (all three tracked WowClient64 builds:
//      `push rsi; sub rsp, 0x80`).  A shape this file does not know is refused,
//      not read.
//
// All four hold on all nine Waystone releases and on all three tracked
// WowClient64 builds; `the analysis scripts` re-derives every one of
// them from the images that ship and refuses on the first disagreement.
//
// **Which cell is which is decided at run time, not by order.**  Being the
// lower of the two addresses does not make a cell `s_textStart`: the image
// names neither, and which is which is a fact about the values the client
// computes.  All nine releases happen to load the lower cell first, which is
// exactly the kind of coincidence a later compiler need not keep -- and a
// resolver that trusted it would silently write the bounds the wrong way
// round.  After the
// client has computed its bounds, one cell holds the address of `.text` and
// the other holds that address plus its virtual size; `Widen` requires exactly
// that pair, in either order, before it writes anything.  A pair that holds
// anything else is refused.  That comparison is the proof this module's two
// pointers are the validator's two globals and not something that merely looks
// like them.
//
// **The write.**  `s_textStart = 1`, `s_textEnd = 0x00007FFFFFFFFFFF` (the top
// of canonical user space), which is the 64-bit spelling of upstream's
// `1` / `0x7FFFFFFF`.  The end is written first: the client recomputes the pair
// only when *either* member is zero, so with the real start still in place a
// concurrent validator call sees a half-widened pair that accepts everything
// the full write does above `.text`, and never recomputes over the write.  Both
// values are read back, and a failed read-back is a refusal.
//
// **What this gives up.**  After the write the client accepts any pointer below
// the canonical boundary, including pointers that are not functions at all, so
// a bad function pointer from any source is a crash at the call rather than a
// message from the validator.  That is the trade upstream made, it is the
// only way a plugin's C functions can be callable from Lua in this client, and
// it is stated here rather than hidden: the alternative is not "the validator
// keeps protecting us", it is "every function this plugin registers crashes the
// client the first time an addon calls it."
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

namespace validateapi {

// The two canonical values the bounds globals are widened to.
inline constexpr uint64_t kWidenedStart = 1;
inline constexpr uint64_t kWidenedEnd = 0x00007FFFFFFFFFFFULL;

// The prologues the validator's body may carry: `push rbx/rbp/rsi/rdi` -- the
// same instruction, four encodings, picked by which register the compiler saves
// first -- then the frame allocation.  Waystone uses `sub rsp, 0x70`
// (`48 83 EC 70`); every tracked WowClient64 build uses `sub rsp, 0x80`
// (`48 81 EC 80 00 00 00`).  Spelled as data so that
// `the analysis scripts` reads the same bytes `CheckIn` compares
// rather than restating them.
inline constexpr uint8_t kProloguePrefix = 0x40;
inline constexpr uint8_t kProloguePushes[4] = {0x53, 0x55, 0x56, 0x57};
inline constexpr uint8_t kPrologueFrame[4] = {0x48, 0x83, 0xEC, 0x70};
inline constexpr uint8_t kPrologueFrameWide[7] = {0x48, 0x81, 0xEC, 0x80,
                                                  0x00, 0x00, 0x00};

// What `CheckIn` found.  `validate` is the validator's entry; `cellA` and
// `cellB` are the two adjacent writable qwords in the order the image states
// them (A, A+8).  Which one is the start bound is decided when the client has
// computed them -- see `Widen`.
struct Targets {
    uint8_t*  validate = nullptr;
    uint64_t* cellA    = nullptr;
    uint64_t* cellB    = nullptr;
};

// --- the running client ------------------------------------------------------

// Bind the validator and widen its two bounds globals.
//
// Answers false and fills `error` with the reason, having written nothing that
// was not first proven.  On this path `BodyFromPdata` is `image::FunctionExtent`
// and the expected `.text` range is read the way `OsFindTextSectionBounds`
// reads it: the first section *named* `.text`, its virtual address and its
// `Misc.VirtualSize`, added to the host module's in-memory `ImageBase` (which
// the Windows loader rewrites to the actual load address).
//
// A release where the client has not computed the bounds yet is handled by
// *asking* it to: the validator is called with a pointer to the start of the
// client's own `.text`, which takes its `!s_textStart` arm and fills both
// globals.  If they are still zero afterwards, the resolve refuses.
bool Resolve(std::string& error);

// True when `Resolve` bound the pair and the write verified.
bool Ready();

// What `Resolve` found, cells still in their as-linked order.  Only meaningful
// once `Ready()`.
const Targets& Get();

// --- the check, without an image ---------------------------------------------
//
// The split every client module in this plugin makes, for the same reason: every
// claim here is about bytes, and a host test can write those bytes itself.
// `BodyLookup` is the caller's `.pdata` reader (`image::FunctionExtent` in the
// running client).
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

// Derive the validator, its format string and its two cells from `image`, or
// answer false and say why.  Writes nothing to the image: `Targets` is this
// module's own state.
bool CheckIn(const Image& image, BodyLookup body, Targets& out,
             std::string& error);

// --- the write, without a client ---------------------------------------------
//
// Widen the pair once the client has computed it.  `expectedStart` and
// `expectedEnd` are the values `OsFindTextSectionBounds` should have written;
// either cell may hold either.  An already-widened pair is accepted
// (idempotent); anything else, including a nil pair, is refused with the
// values that were read.  The end is written before the start -- see the
// header -- and both are read back.
//
// Split from `Resolve` so the refusal rules and the values the write leaves
// can be tested on a pair of ordinary variables, which is what
// `the host tests` does.  The order of the two stores is not
// observable from outside a plain call -- it is a property of the code, and
// the reason for it is above.
bool Widen(uint64_t* a, uint64_t* b, uint64_t expectedStart,
           uint64_t expectedEnd, std::string& error);

}  // namespace validateapi
