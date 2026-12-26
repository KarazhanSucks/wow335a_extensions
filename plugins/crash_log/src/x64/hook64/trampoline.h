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
// Neither case is hypothetical.  Measured over real client function prologues:
//
//     43.9%   need more than one instruction displaced
//      6.81%  contain a RIP-relative operand
//      4.36%  contain a relative branch, 454 of them only 8-bit
//
// So a hook engine that copies bytes and hopes is wrong about one site in
// fifteen, and wrong in the way that is hardest to attribute to it.  This
// plugin relocates one client prologue (OpenEx, seven bytes of pushes and a
// frame allocation), one read dispatch (a six-byte prologue of pushes), and
// the kernelbase entry points it can patch inline -- all through the same walk.
//
// Refusing is the third option and the one taken for the residue: a `loop` or
// `jrcxz` has no long form at all, and an instruction the decoder declines
// cannot be relocated on faith.  BuildTrampoline says so and names the reason,
// and the caller reports and skips rather than writing a broken hook.
#pragma once
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

namespace hook64 {

struct Trampoline {
    uint8_t* code = nullptr;    // executable, and within rel32 reach of target
    size_t   size = 0;          // bytes actually written, including the return
    size_t   stolen = 0;        // bytes the caller may now overwrite at target

    // Calling this runs the displaced instructions and then continues in the
    // original function.  Cast it to a function pointer of the hooked
    // function's signature -- after which the call is the original call.
    uint8_t* Original() const { return code; }
};

// Copies whole instructions covering at least `min_bytes` from `target` into a
// fresh executable block within reach of it, fixes up every operand that
// depended on where the instruction lived, and appends a jump back to
// `target + stolen`.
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
