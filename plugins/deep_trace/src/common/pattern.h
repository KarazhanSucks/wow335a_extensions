// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// Wildcard byte-pattern scanning over the host executable's code section.
//
// The 64-bit clients set DYNAMIC_BASE and HIGH_ENTROPY_VA, so the image lands
// at a different address on every launch, and each rebuild reshuffles the code
// as well.  An absolute address is therefore wrong twice over: wrong within a
// single run, and wrong again after any update.
//
// A signature scan answers both at once.  Each site is found by the bytes that
// surround it, so the address is computed from where the module actually
// loaded and the pattern is re-verified against whatever client build is on
// disk.  Sites that no longer match are reported and skipped rather than
// written to.
#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace pattern {

struct Signature {
    std::vector<uint8_t> bytes;
    std::vector<uint8_t> mask;  // 0xFF = compare, 0x00 = wildcard
};

// Compile "BA ED 01 00 00 48 8D 4D ?? E8" into bytes plus a wildcard mask.
// Returns false on odd length or a malformed token.
bool Compile(const char* hex, Signature& out);

// The host executable's .text -- the only section worth scanning.
bool CodeSection(uint8_t*& base, size_t& size);

// Every offset in [base, base + size) where the signature matches.  Offsets
// are returned rather than addresses so the caller can turn them into either,
// and so the scan itself stays independent of where the image landed.
std::vector<size_t> Scan(uint8_t* base, size_t size, const Signature& sig);

// The one address `sig` matches in [base, base + size), or null.
//
// This is where "refuse rather than guess" is actually enforced.  A signature
// that matches nothing means the client moved; one that matches twice is not a
// signature.  Both produce an error with a reason rather than a plausible
// address, because an address chosen this way is wrong *silently* -- it will be
// some other function, it will be called, and the crash will surface somewhere
// unrelated.
//
// `tool` optionally names a re-derivation helper to put in the message, so a
// failure can say what to run and not merely that something broke.
uint8_t* Unique(uint8_t* base, size_t size, const char* sig, const char* name,
                const char* tool, std::string& error);

// --- reading an operand out of code a signature found -----------------------
//
// Finding a function is half the work; the other half is the address it names
// inside itself.  The client is full of `mov rax, [rip+disp32]` and
// `lea rcx, [rip+disp32]`, and where one of those lands is the difference
// between reading the CVar registry and reading the middle of the function.
//
// The arithmetic is trivial and the *offsets* are the hazard, which is why they
// live here as named constants rather than as a `+ 3` in each caller.  Three
// RIP-relative forms appear in the code this project binds, and they do not all
// put the displacement in the same place:
//
//   kRipDispLast       REX + opcode + modrm precede the displacement, and
//                      nothing follows it.
//                        48 8B 05 disp32       mov reg, [rip+disp32]
//                        48 8D 0D disp32       lea rcx, [rip+disp32]
//
//   kRipDispBeforeImm  opcode + modrm precede it -- no REX byte -- and an
//                      immediate follows it.
//                        83 3D disp32 imm8     cmp dword [rip+disp32], 0
//
// One byte of difference, and the disassembly prints the two identically:
// `mov rax, [rip+0x1234]` and `cmp dword ptr [rip+0x1234], 0` say nothing about
// where in the instruction the four bytes sit.  A reader that assumes one
// offset for both lands four bytes' worth of wrong address away -- which is
// still *inside the image*, so it does not fault, it just reads state that is
// not the state.  Both numbers below exist because that happened: the event
// system's live flag was first computed at an address in `.text`, and only the
// section test in the caller caught it.
constexpr size_t kRipDispLast      = 3;
constexpr size_t kRipDispBeforeImm = 2;

// Every form above is seven bytes, so the target is `opcode + kRipInsnLen +
// displacement` whichever one it is.  RIP is measured from the end of the
// instruction; measuring from anywhere else is the same silent error.
constexpr size_t kRipInsnLen = 7;

// Where the RIP-relative access at `opcode` lands, given the offset of its
// displacement within the instruction -- one of the two constants above.
// `opcode` points at the first byte of the instruction, never at the operand.
inline uint8_t* RipTarget(uint8_t* opcode, size_t disp_at) {
    int32_t disp;
    memcpy(&disp, opcode + disp_at, sizeof disp);
    return opcode + kRipInsnLen + disp;
}

// The same, for a pattern that *ends* on the displacement: the target is the
// pattern's end plus the four bytes the trailing wildcards cover.  `match`
// points at the first byte of the pattern.
//
// Takes the pattern's length rather than the accessed instruction's offset
// because a signature is written with its own length visible -- the alternative
// is counting opcodes by hand, which is how every offset in this project was
// first written down wrong.
inline uint8_t* RipTargetPastSignature(uint8_t* match, size_t pattern_len) {
    int32_t disp;
    memcpy(&disp, match + pattern_len - 4, sizeof disp);
    return match + pattern_len + disp;
}

}  // namespace pattern
