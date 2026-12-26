// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// Moving a function's first instructions somewhere else, without changing what
// they do.
//
// A hook overwrites a function's entry with a jump, which means the bytes it
// displaced have to be re-executed from the trampoline before control returns
// to the function proper.  Copying them is not enough, because two kinds of
// operand are measured from the instruction's own address:
//
//   * **RIP-relative** -- `mov rax, [rip+0x1234]`, `lea rcx, [rip-0x8]`.  x64
//     uses these constantly; there is no 32-bit absolute addressing to fall
//     back on.  Move the instruction and the operand silently names a
//     different address -- no fault, no diagnostic, just the wrong global.
//   * **Relative branches** -- `call`, `jmp`, `jcc`.  Same arithmetic, and a
//     `jcc rel8` cannot be fixed by rewriting its displacement: a short branch
//     reaches 127 bytes and the trampoline is somewhere else entirely.  Those
//     have to be *widened* to their rel32 forms, which changes the
//     instruction's length and so shifts everything after it.
//
// Refusing is the third option and the one taken for the residue: a `loop` or
// `jrcxz` has no long form at all, and an instruction the decoder declines
// cannot be relocated on faith.  BuildTrampoline says so and names the reason,
// and the caller reports and skips rather than writing a broken hook.
//
// One shape is special here.  A six-byte `jmp qword ptr [rip+slot]` -- the
// form Windows uses for forwarded exports and for the ws2_32 import stubs --
// transfers control away and never falls through.  Copying it as the final
// displaced instruction is enough: the trampoline's copy jumps exactly where
// the original entry would have, and there is no "rest of the function" to
// return to.  Such a trampoline emits **no** back jump, because a back jump
// after a jump-away would be dead code at best and a wrong destination at
// worst.  `Trampoline::terminal` records which kind was built.
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

namespace hook64 {

struct Trampoline {
    uint8_t* code = nullptr;    // executable, and within rel32 reach of target
    size_t   size = 0;          // bytes actually written, including the return
    size_t   stolen = 0;        // bytes the caller may now overwrite at target

    // True when the last displaced instruction was terminal: the trampoline
    // ends in the relocated jump/ret and has no back jump.  `size` then equals
    // the relocated length, not that length plus five.
    bool terminal = false;

    // Calling this runs the displaced instructions and then continues in the
    // original function.  Cast it to a function pointer of the hooked
    // function's signature -- after which the call is the original call.
    uint8_t* Original() const { return code; }
};

// Copies whole instructions covering at least `min_bytes` from `target` into a
// fresh executable block within reach of it, fixes up every operand that
// depended on where the instruction lived, and appends a jump back to
// `target + stolen` -- unless the displaced code ends in a terminal
// instruction, in which case there is nothing to jump back to.
//
// `min_bytes` is how much room the caller needs for its own jump; the number
// of bytes actually taken is returned as `out.stolen` and is never less.
//
// Returns false with a reason in `error` -- naming the address and the
// encoding -- if the prologue cannot be relocated safely.  Writes nothing and
// leaks nothing on failure.
bool BuildTrampoline(uint8_t* target, size_t min_bytes, Trampoline& out,
                     std::string& error);

}  // namespace hook64
