// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// crash_log.dll - verify-then-write inline detour engine.
#pragma once
#include <windows.h>
#include <cstdint>

// Installs a 5-byte E9 detour at `target`.  The jump goes through a small
// executable island allocated right next to the target; the island carries
// an absolute FF 25 jump into `hookFn`, which is required because Wow.exe
// is large-address-aware and DLL code can load beyond rel32 range.
//
// `expected`/`expectedLen` are the current prologue bytes (whole
// instructions, >= 5 bytes, no relative branches inside).  For the fixed
// client addresses the expected bytes are compile-time verified against the
// stock client; for runtime-resolved targets (kernel32) the caller reads
// the live prologue and passes it here.  On a mismatch the target is left
// untouched and false is returned (wrong client build).
//
// If the target already starts with a 5-byte relative jump (another hook,
// e.g. another plugin's hook), the detour chains through it:
// *trampolineOut points at the previous hook function and *chainedOut is
// true.  Otherwise the trampoline is the relocated prologue on the island
// (callable original).
bool InstallDetour(uintptr_t target, const uint8_t* expected, size_t expectedLen,
                   void* hookFn, void** trampolineOut, bool* chainedOut);

// Picks a whole-instruction prologue length for a Windows kernel32 entry
// point, from the head bytes (>= 12 bytes readable).  Returns the exact
// length to relocate, or 0 if the prologue does not match a known
// template.  Relocating a PARTIAL instruction is what crashes the
// trampoline - e.g. cutting an FF 25 imm32 in half - so unknown prologues
// must be skipped, never guessed at.
//
// Templates (Win11 kernel32, stable since Win8):
//   (a) 8B FF 55 8B EC 5D FF 25 <imm32>  hotpatch NOP + jmp [IAT slot]
//       (TerminateProcess, SetUnhandledExceptionFilter, ...)     12 bytes
//   (b) FF 25 <imm32>                    bare jmp [IAT slot]
//       (CreateFileA, ...)                                        6 bytes
//   (c) 55 8B EC 6A FF 68 <imm32>        real function entry
//       (ExitProcess, ...)                                       10 bytes
//   (d) 8B FF 55 8B EC                   hotpatch NOP + frame ptr   5 bytes
//   (e) E9 <rel32>                       already detoured           5 bytes
size_t DetourKernel32PrologueLen(const uint8_t* head, size_t headLen);
