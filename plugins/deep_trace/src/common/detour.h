// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// Writing a jump into the host's code, from a plugin that may be anywhere.
//
// Shared because more than one hook needs it and the interesting part is not
// the five bytes of the jump -- it is reaching them.  A second copy of that
// reasoning is a second chance to get the address space wrong, so it lives
// here as one self-contained helper.
//
// The problem, stated once:
//
// Waystone.exe sets HIGH_ENTROPY_VA, so the loader may place it and this
// plugin several gigabytes apart -- in practice it does.  A `jmp rel32` only
// encodes +/-2GB, so a jump written into the client cannot name a function in
// the plugin directly.  The fix is a thunk allocated inside the reachable
// window whose only content is `jmp qword ptr [rip+0]` followed by the real
// 64-bit address -- a RIP-relative indirect jump, which touches no register.
//
// A `mov rax, imm64; jmp rax` thunk would be shorter and is the more common
// idiom, but it destroys rax.  Every stub that uses this header has to leave
// the interrupted function's registers exactly as it found them, and a
// clobbered rax would be faithfully saved and restored as the wrong value --
// a corruption that shows up somewhere else entirely.
#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <cstddef>
#include <cstdint>

namespace detour {

// The width of `jmp rel32`.  Every call site arranges for a whole number of
// complete instructions to occupy exactly this many bytes,
// because displacing a partial instruction is not something a stub can
// honestly re-execute.
constexpr size_t kJmpLen = 5;

// Where a `call rel32` / `jmp rel32` at `at` lands.  x86-64 puts the
// displacement in the four bytes after the opcode and measures it from the
// end of the instruction, so this needs no idea of where the instruction
// started or how the bytes before it were aligned.
uint8_t* RelativeTarget(uint8_t* at);

// Reserve `size` bytes of executable memory within rel32 range of `near_to`.
// Returns null if the search fails; the caller decides whether that is fatal.
//
// Exposed separately from AllocateThunk because a trampoline needs a *block*
// to fill with its own code, not a single jump -- and the search for space
// within reach of a given address is the part that must not be written twice.
uint8_t* AllocateNear(uint8_t* near_to, size_t size);

// Reserve an executable page within rel32 range of `near_to` and fill it with
// a jump to `target`.  Returns null if the search fails; the caller decides
// whether that is fatal.
//
// This allocates unconditionally rather than only when a direct jump happens
// not to reach, deliberately: the direct path would be taken in some runs and
// not others, which makes it the path that gets tested least.  One path that
// always runs is worth more than a saved indirection.
uint8_t* AllocateThunk(uint8_t* near_to, void* target);

// Overwrite the `len` bytes at `site` with a jump to `dest`, routing through a
// thunk so the distance does not matter.  `len` is the number of bytes the
// caller has arranged to be displaceable -- normally one whole instruction
// whose length is exactly kJmpLen.
//
// Returns false and writes nothing if a thunk could not be placed or the page
// could not be made writable.  Installation is serialized across every DLL in
// the process through a named mutex (`Local\wow335_detour_install_<pid>`), so
// two modules detouring the same address at startup cannot interleave their
// prologue checks and patches.  If the site already begins with an E9 chain,
// the chain target is validated as committed executable code; a stale or
// truncated E9 is refused, and this engine does not silently clobber a valid
// foreign chain (callers that support chaining resolve the continuation
// themselves).
bool InstallJump(uint8_t* site, void* dest, size_t len);

// If `site` begins with a 5-byte E9, decodes its destination without
// dereferencing it and returns true only when that destination is committed
// executable memory.  `target`, when non-null, receives the destination.
// Added for the cross-DLL chained-hook guard; additive to the API above.
bool ChainedTargetExecutable(const uint8_t* site, uint8_t** target);

// Put `len` bytes back.  For a detour that has to be undone -- a test that
// wants to compare hooked against unhooked behaviour in one process, say.
// Takes the same cross-DLL install mutex as InstallJump.
bool RestoreBytes(uint8_t* site, const uint8_t* original, size_t len);

}  // namespace detour
