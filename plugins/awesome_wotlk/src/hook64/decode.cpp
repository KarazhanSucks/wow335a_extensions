// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
#include "decode.h"

namespace x64 {
namespace {

// A byte cursor that latches failure instead of reading past the end.  Every
// read in the decoder goes through it, so a truncated buffer cannot produce a
// plausible-looking length.
struct Cursor {
    const uint8_t* p;
    size_t n;
    size_t i = 0;
    bool ok = true;

    uint8_t Peek() const { return i < n ? p[i] : 0; }
    uint8_t Take() {
        if (i >= n) { ok = false; return 0; }
        return p[i++];
    }
    void Skip(size_t k) { for (size_t j = 0; j < k; ++j) Take(); }
    bool Left(size_t k) const { return i + k <= n; }
};

// What the opcode map says about the bytes that follow the opcode.
struct Shape {
    bool modrm = false;
    // Immediate size in bytes, before the 0x66 operand-size prefix is applied.
    uint8_t imm = 0;
    // 0xF6/0xF7 carry an immediate only for /0 and /1; every other reg field is
    // a one-byte-or-none instruction.  Reading four extra bytes there would put
    // the next boundary four bytes late.
    bool immByReg = false;
    uint8_t rel = 0;        // 1 or 4 for a relative branch, else 0
    bool bad = false;       // invalid in 64-bit mode, or an encoding we decline
    bool terminal = false;  // ret, hlt, iret -- control does not fall through
};

// ModRM byte plus SIB plus displacement.
bool ReadModRM(Cursor& c, Insn& out) {
    uint8_t modrm = c.Take();
    uint8_t mod = modrm >> 6;
    uint8_t rm = modrm & 7;

    if (mod != 3) {
        bool disp32 = false;
        if (rm == 4) {
            // SIB.  `base == 101` with `mod == 0` means no base register and a
            // full disp32 -- and, unlike `rm == 5`, it is an *absolute*
            // displacement rather than a RIP-relative one, so it must not be
            // flagged for relocation.
            uint8_t sib = c.Take();
            if ((sib & 7) == 5 && mod == 0) disp32 = true;
        } else if (mod == 0 && rm == 5) {
            // disp32 with no base, which in 64-bit mode is RIP-relative.  This
            // is the one operand in the whole decoder that has to be relocated
            // when the instruction moves.
            out.ripRelative = true;
            out.ripDispOffset = (uint8_t)c.i;
            disp32 = true;
        }
        if (disp32) {
            c.Skip(4);
        } else if (mod == 1) {
            c.Skip(1);
        } else if (mod == 2) {
            c.Skip(4);
        }
    }
    return c.ok;
}

// Reads an immediate of `size` bytes.
void ReadImm(Cursor& c, uint8_t size) { c.Skip(size); }

Shape OneByte(uint8_t op, bool rexW, bool op66) {
    Shape s;
    // `op66` narrows a 32-bit immediate to 16 bits; it is rare in 64-bit code
    // but it is a two-byte difference in where the next instruction starts.
    auto imm32 = [&]() -> uint8_t { return op66 ? 2 : 4; };

    switch (op) {
        // add/or/adc/sbb/and/sub/xor/cmp, both directions, plus the segment and
        // decimal-adjust encodings interleaved through the same range.
        case 0x00: case 0x01: case 0x02: case 0x03:
        case 0x08: case 0x09: case 0x0A: case 0x0B:
        case 0x10: case 0x11: case 0x12: case 0x13:
        case 0x18: case 0x19: case 0x1A: case 0x1B:
        case 0x20: case 0x21: case 0x22: case 0x23:
        case 0x28: case 0x29: case 0x2A: case 0x2B:
        case 0x30: case 0x31: case 0x32: case 0x33:
        case 0x38: case 0x39: case 0x3A: case 0x3B:
            s.modrm = true;
            return s;
        // The eAX-immediate forms: add eAX, imm32 and friends.
        case 0x04: case 0x0C: case 0x14: case 0x1C:
        case 0x24: case 0x2C: case 0x34: case 0x3C:
            s.imm = 1;
            return s;
        case 0x05: case 0x0D: case 0x15: case 0x1D:
        case 0x25: case 0x2D: case 0x35: case 0x3D:
            s.imm = imm32();
            return s;
        // Segment overrides and the like are prefixes and are consumed before
        // dispatch; reaching here means a duplicate, which is harmless.
        case 0x06: case 0x07: case 0x0E: case 0x16: case 0x17: case 0x1E: case 0x1F:
        case 0x27: case 0x2F: case 0x37: case 0x3F:
            s.bad = true;   // invalid in 64-bit mode
            return s;
        case 0x0F: s.bad = true; return s;   // handled by the caller

        case 0x40: case 0x41: case 0x42: case 0x43: case 0x44: case 0x45:
        case 0x46: case 0x47: case 0x48: case 0x49: case 0x4A: case 0x4B:
        case 0x4C: case 0x4D: case 0x4E: case 0x4F:
            s.bad = true;   // REX, consumed before dispatch
            return s;

        case 0x50: case 0x51: case 0x52: case 0x53: case 0x54: case 0x55:
        case 0x56: case 0x57: case 0x58: case 0x59: case 0x5A: case 0x5B:
        case 0x5C: case 0x5D: case 0x5E: case 0x5F:
            return s;       // push/pop r

        case 0x60: case 0x61: s.bad = true; return s;
        case 0x62: s.bad = true; return s;   // EVEX, declined
        case 0x63: s.modrm = true; return s; // movsxd

        case 0x68: s.imm = imm32(); return s;
        case 0x69: s.modrm = true; s.imm = imm32(); return s;
        case 0x6A: s.imm = 1; return s;
        case 0x6B: s.modrm = true; s.imm = 1; return s;
        case 0x6C: case 0x6D: case 0x6E: case 0x6F: return s;

        case 0x70: case 0x71: case 0x72: case 0x73: case 0x74: case 0x75:
        case 0x76: case 0x77: case 0x78: case 0x79: case 0x7A: case 0x7B:
        case 0x7C: case 0x7D: case 0x7E: case 0x7F:
            s.rel = 1;
            return s;

        case 0x80: s.modrm = true; s.imm = 1; return s;
        case 0x81: s.modrm = true; s.imm = imm32(); return s;
        case 0x82: s.bad = true; return s;
        case 0x83: s.modrm = true; s.imm = 1; return s;

        case 0x84: case 0x85: case 0x86: case 0x87:
        case 0x88: case 0x89: case 0x8A: case 0x8B: case 0x8C: case 0x8D:
        case 0x8E: case 0x8F:
            s.modrm = true;
            return s;

        case 0x90: case 0x91: case 0x92: case 0x93: case 0x94: case 0x95:
        case 0x96: case 0x97:
        case 0x98: case 0x99:
        case 0x9B: case 0x9C: case 0x9D: case 0x9E: case 0x9F:
            return s;
        case 0x9A: s.bad = true; return s;

        // mov moffs, whose address is a full 64 bits in 64-bit mode -- eight
        // bytes, not four, which is the difference a 32-bit habit gets wrong.
        case 0xA0: case 0xA1: case 0xA2: case 0xA3:
            s.imm = 8;
            return s;

        case 0xA4: case 0xA5: case 0xA6: case 0xA7: return s;
        case 0xA8: s.imm = 1; return s;
        case 0xA9: s.imm = imm32(); return s;
        case 0xAA: case 0xAB: case 0xAC: case 0xAD: case 0xAE: case 0xAF:
            return s;

        case 0xB0: case 0xB1: case 0xB2: case 0xB3:
        case 0xB4: case 0xB5: case 0xB6: case 0xB7:
            s.imm = 1;
            return s;
        case 0xB8: case 0xB9: case 0xBA: case 0xBB:
        case 0xBC: case 0xBD: case 0xBE: case 0xBF:
            // `mov r64, imm64` only under REX.W; otherwise a 32-bit immediate,
            // or 16 with 0x66.  This is the one place REX.W changes the length.
            s.imm = rexW ? 8 : imm32();
            return s;

        case 0xC0: case 0xC1: s.modrm = true; s.imm = 1; return s;
        case 0xC2: s.imm = 2; s.terminal = true; return s;
        case 0xC3: s.terminal = true; return s;
        case 0xC4: case 0xC5: s.bad = true; return s;  // VEX, handled by the caller
        case 0xC6: s.modrm = true; s.imm = 1; return s;
        case 0xC7: s.modrm = true; s.imm = imm32(); return s;
        case 0xC8: s.imm = 3; return s;    // enter imm16, imm8
        case 0xC9: return s;
        case 0xCA: s.imm = 2; s.terminal = true; return s;
        case 0xCB: s.terminal = true; return s;
        case 0xCC: return s;
        case 0xCD: s.imm = 1; return s;
        case 0xCE: s.bad = true; return s;
        case 0xCF: s.terminal = true; return s;

        case 0xD0: case 0xD1: case 0xD2: case 0xD3: s.modrm = true; return s;
        case 0xD4: case 0xD5: case 0xD6: s.bad = true; return s;
        case 0xD7: return s;
        case 0xD8: case 0xD9: case 0xDA: case 0xDB:
        case 0xDC: case 0xDD: case 0xDE: case 0xDF:
            s.modrm = true;
            return s;

        case 0xE0: case 0xE1: case 0xE2: case 0xE3: s.rel = 1; return s;
        case 0xE4: case 0xE5: s.imm = 1; return s;
        case 0xE6: case 0xE7: s.imm = 1; return s;
        case 0xE8: s.rel = 4; return s;
        case 0xE9: s.rel = 4; return s;
        case 0xEA: s.bad = true; return s;
        case 0xEB: s.rel = 1; return s;
        case 0xEC: case 0xED: case 0xEE: case 0xEF: return s;

        case 0xF0: s.bad = true; return s;   // prefix, consumed before dispatch
        case 0xF1: return s;
        case 0xF2: case 0xF3: s.bad = true; return s;
        case 0xF4: s.terminal = true; return s;   // hlt
        case 0xF5: return s;                      // cmc, falls through
        case 0xF6: s.modrm = true; s.imm = 1; s.immByReg = true; return s;
        case 0xF7: s.modrm = true; s.imm = imm32(); s.immByReg = true; return s;
        case 0xF8: case 0xF9: case 0xFA: case 0xFB: case 0xFC: case 0xFD:
            return s;
        case 0xFE: s.modrm = true; return s;
        case 0xFF: s.modrm = true; return s;

        default: s.bad = true; return s;
    }
}

// The 0F map.  Only the immediate-carrying forms and the ones without a ModRM
// byte matter for length; everything else is ModRM and nothing else.
Shape TwoByte(uint8_t op) {
    Shape s;
    switch (op) {
        case 0x0F: s.modrm = true; s.imm = 1; return s;   // 3DNow!, declined below
        case 0x38: case 0x3A: s.bad = true; return s;     // three-byte map

        case 0x30: case 0x31: case 0x32: case 0x33: case 0x34: case 0x35:
        case 0x37: case 0xA2: case 0xAA:
            return s;                                     // wrmsr/rdtsc/cpuid/rsm
        case 0xA0: case 0xA1: case 0xA8: case 0xA9:
            return s;                                     // push/pop fs/gs
        case 0x77: return s;                              // emms, no operands
        case 0xC8: case 0xC9: case 0xCA: case 0xCB:
        case 0xCC: case 0xCD: case 0xCE: case 0xCF:
            return s;                                     // bswap

        case 0x80: case 0x81: case 0x82: case 0x83:
        case 0x84: case 0x85: case 0x86: case 0x87:
        case 0x88: case 0x89: case 0x8A: case 0x8B:
        case 0x8C: case 0x8D: case 0x8E: case 0x8F:
            s.rel = 4;
            return s;                                     // jcc rel32

        // The immediate-carrying forms.  `0F BA` is group 8 -- bt/bts/btr/btc
        // with an immediate -- and is by far the most common of these in real
        // code, because it is what a bit-test on a flags word compiles to.
        case 0x70: case 0x71: case 0x72: case 0x73:
        case 0xA4: case 0xAC: case 0xBA:
        case 0xC2: case 0xC4: case 0xC5: case 0xC6:
            s.modrm = true; s.imm = 1; return s;          // shift/pshufd/cmpps

        default:
            s.modrm = true;
            return s;
    }
}

// The 0F 38 and 0F 3A maps: always ModRM, immediate only in 3A.  Under a VEX
// prefix these are maps 2 and 3.
Shape ThreeByte(uint8_t opcodeMap) {
    Shape s;
    s.modrm = true;
    if (opcodeMap == 0x3A) s.imm = 1;
    return s;
}

// VEX.  C5 is two-byte (one more byte before the opcode), C4 is three-byte (two
// more).  Both always carry a ModRM.  Only the 0F3A map has an immediate, and
// AVX instructions are not what a function prologue starts with -- so if one
// turns up, it is decoded for length and the walk continues, which is harmless
// because the length is right.
Shape Vex(Cursor& c, uint8_t lead) {
    Shape s;
    uint8_t b1 = c.Take();
    uint8_t map = b1 & 0x1F;
    if (lead == 0xC4) c.Take();       // the third VEX byte
    uint8_t op = c.Take();
    s.modrm = true;
    if (map == 3) s.imm = 1;
    // Three older forms share map 1 and do carry an immediate; the cost of
    // missing them is a boundary four bytes late, so they are listed.
    if (map == 1) {
        switch (op) {
            case 0x70: case 0x71: case 0x72: case 0x73:
            case 0xC2: case 0xC4: case 0xC5: case 0xC6:
                s.imm = 1;
                break;
            default:
                break;
        }
    }
    return s;
}

}  // namespace

bool Decode(const uint8_t* code, size_t available, Insn& out) {
    out = Insn{};
    Cursor c{code, available};

    bool op66 = false;
    bool rexW = false;

    // Legacy prefixes.  A loop, because more than one can appear, and because
    // `66 66 66` is legal even though nothing emits it.
    for (;;) {
        uint8_t b = c.Peek();
        switch (b) {
            case 0x66: op66 = true; c.Take(); continue;
            case 0x67: case 0xF0: case 0xF2: case 0xF3:
            case 0x2E: case 0x36: case 0x3E: case 0x26:
            case 0x64: case 0x65:
                c.Take(); continue;
            default: break;
        }
        break;
    }

    // REX comes after the legacy prefixes and immediately before the opcode.
    if (c.Peek() >= 0x40 && c.Peek() <= 0x4F) {
        rexW = (c.Peek() & 0x08) != 0;
        c.Take();
    }

    uint8_t op = c.Take();
    if (!c.ok) return false;

    Shape s;
    if (op == 0x0F) {
        uint8_t op2 = c.Take();
        if (!c.ok) return false;
        if (op2 == 0x38 || op2 == 0x3A) {
            c.Take();                        // the third opcode byte
            if (!c.ok) return false;
            s = ThreeByte(op2 == 0x3A ? 0x3A : 0x38);
        } else {
            s = TwoByte(op2);
        }
        // 0F 0F (3DNow!) ends with an immediate suffix byte.  Declining it is
        // the honest move: it is an AMD-only encoding that no compiler emits,
        // and misreading its length would be silent.
        if (op2 == 0x0F) return false;
    } else if (op == 0xC4 || op == 0xC5) {
        s = Vex(c, op);
        if (!c.ok) return false;
    } else {
        s = OneByte(op, rexW, op66);
    }

    if (s.bad) return false;

    // ModRM, and the reg field for the two opcodes whose immediate depends on
    // it.  Read before the ModRM so the byte is not consumed twice.
    uint8_t reg = 0;
    if (s.modrm) {
        if (!c.Left(1)) return false;
        reg = (c.Peek() >> 3) & 7;
    }

    if (s.modrm && !ReadModRM(c, out)) return false;
    if (!c.ok) return false;

    if (s.immByReg && !(reg == 0 || reg == 1)) {
        s.imm = 0;
    }
    if (s.imm) ReadImm(c, s.imm);
    if (!c.ok) return false;

    if (s.rel) {
        out.relative = true;
        out.relOffset = (uint8_t)c.i;
        out.relSize = s.rel;
        c.Skip(s.rel);
        if (!c.ok) return false;
    }

    out.terminal = s.terminal;

    // An indirect jmp/call through a register or memory ends the function just
    // as surely as a ret does.  0xFF /2 and /3 are call and jmp; /4 and /5 are
    // direct jumps and do not.  A `call` falls through, so only /4 and /5 --
    // the jumps -- are terminal.
    if (op == 0xFF && s.modrm && (reg == 4 || reg == 5)) {
        out.terminal = true;
    }

    out.length = (uint8_t)c.i;
    return c.ok && out.length > 0;
}

size_t WalkPrologue(const uint8_t* code, size_t available, size_t need) {
    size_t total = 0;
    while (total < need) {
        Insn in;
        if (!Decode(code + total, available - total, in)) return 0;
        if (in.terminal) return 0;    // ran past the end of the function
        total += in.length;
    }
    return total;
}

}  // namespace x64
