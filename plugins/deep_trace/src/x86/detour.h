// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// deep_trace.dll - verify-then-write inline detour engine.
// A whole-instruction prologue engine for runtime-resolved targets
// (kernel32/kernelbase/ws2_32).
#pragma once
#include <windows.h>
#include <cstdint>

// Installs a 5-byte E9 detour at `target`.  The jump goes through a small
// executable island allocated next to the target; the island carries an
// absolute FF 25 jump into `hookFn` (DLL code can be beyond rel32 range).
//
// `expected`/`expectedLen` are whole instructions, at least 5 bytes, with no
// relative branches inside.  A live E9 head is chained regardless of
// `expected` (the caller's expected bytes are a read of the same live head,
// so a plain memcmp would always match and copy the foreign jump).
//
// If the target already starts with a 5-byte relative jump (another hook),
// the detour chains through it: *trampolineOut points at the previous hook
// function and *chainedOut is true.  Otherwise the trampoline is the
// relocated prologue on the island (callable original).
bool InstallDetour(uintptr_t target, const uint8_t* expected, size_t expectedLen,
                   void* hookFn, void** trampolineOut, bool* chainedOut);

// True if [base, base+size) overlaps an executable island allocated by this
// engine.  The executable-memory snapshot uses this to skip the tracer's own
// trampolines.
bool IsDetourIsland(uintptr_t base, size_t size);

// Picks a whole-instruction prologue length for a Windows entry point from
// its first bytes (>= 12 readable).  Returns 0 if the prologue does not match
// a known template.  Relocating a PARTIAL instruction crashes the trampoline,
// so unknown prologues must be skipped, never guessed at.
//
// The shortest whole-instruction range covering >= 5 bytes is always chosen.
// Bytes after it stay at the original entry point and execute in place after
// the trampoline jumps back, so there is no reason to copy more.
//
// Templates:
//   8B FF 55 8B EC                    hotpatch NOP + frame             5
//   FF 25 <imm32>                     bare jmp [slot]                  6
//   55 8B EC 8B FF                    frame + mov edi,edi              5
//   55 8B EC 6A FF                    frame + push -1                  5
//   55 8B EC 83 EC <imm8>             frame + sub esp, imm8            6
//   55 8B EC 81 EC <imm32>            frame + sub esp, imm32           9
//   55 8B EC <1-byte op> <1-byte op>  frame + two 1-byte ops           5
//   E9 <rel32>                        already detoured                 5
size_t DetourPrologueLen(const uint8_t* head, size_t headLen);
