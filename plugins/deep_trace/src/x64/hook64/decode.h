// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// Just enough x86-64 decoding to move a function's prologue somewhere else.
//
// A hook overwrites the first bytes of a function with a jump.  Five bytes is
// the smallest jump there is (`jmp rel32`), and a function's first five bytes
// are almost never five whole instructions -- so the hook has to displace a
// *whole number* of instructions covering at least that much, and re-execute
// them somewhere else.  Knowing where those instructions end is the whole
// problem, and it is why this file exists.
//
// The alternative to decoding, and why it is not on offer:
//
//   * **Displace a fixed 5 or 6 bytes.**  Works until it does not.  Half an
//     instruction relocated is a corrupt function, and the corruption shows up
//     wherever that instruction's operand happened to point.
//   * **Search the prologue for a byte pattern.**  `48 83 EC` looks like
//     `sub rsp, imm8` until it is the middle of a displacement.
//   * **Take the length from a real disassembler.**  Capstone and Zydis are
//     correct, and both are large dependencies to link into a plugin that is
//     supposed to be one file with nothing beside it.  The decoder here is
//     bounded on purpose: it handles the instruction forms a compiler actually
//     emits in a prologue, and **returns false for everything else** rather
//     than guessing.  A hook site it cannot decode is a hook site that does
//     not get installed, which is a bug report rather than a crash.
//
// The decoder keeps the same refusal behaviour as the other hook engines in
// this repository and adds one thing a prologue-only engine does not need: a
// terminal instruction is allowed as the *last* displaced instruction, because
// several of this plugin's targets are six-byte `jmp [rip+slot]` import stubs
// that end where they begin to execute.
#pragma once

#include <cstddef>
#include <cstdint>

namespace x64 {

struct Insn {
    uint8_t length = 0;

    // A RIP-relative memory operand, and where its disp32 sits within the
    // instruction.  Moving the instruction moves the thing it points at, so
    // the displacement has to be adjusted by the distance moved -- the one
    // adjustment that cannot be skipped, because the operand silently starts
    // naming a different address.
    bool ripRelative = false;
    uint8_t ripDispOffset = 0;

    // A `call`/`jmp`/`jcc` with a rel8 or rel32 displacement, and where it
    // sits.  Same problem, different arithmetic.
    bool relative = false;
    uint8_t relOffset = 0;
    uint8_t relSize = 0;

    // A `ret`, or an indirect `jmp`/`call` through a register or memory.  A
    // prologue walk that meets one has run past the end of the function, so it
    // must stop rather than decode whatever follows -- the next function.
    bool terminal = false;
};

// Decodes one instruction at `code`.  Returns false if this decoder does not
// recognise the encoding, or if `available` runs out first.
bool Decode(const uint8_t* code, size_t available, Insn& out);

// Walks whole instructions until at least `need` bytes are covered, and
// returns how many bytes that took.  Returns 0 if it cannot be done: an
// undecodable instruction, a terminal one, or the function ending first.
//
// 0 is a refusal, not a length.  Callers must not substitute a default.
size_t WalkPrologue(const uint8_t* code, size_t available, size_t need);

}  // namespace x64
