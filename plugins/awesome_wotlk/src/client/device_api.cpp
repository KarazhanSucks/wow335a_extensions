// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// The device block, derived from the client's own bytes.  the design notes is the
// measurement, `the analysis scripts` is the re-derivation, and
// `device_api.h` states the class, the fields and the runtime the feature uses.
// This file is the check.
//
// The chain the check walks, and why it starts where it does:
//
//   A. The class name is in the data exactly once.  Its type descriptor is the
//      sixteen bytes before the name, and exactly one complete object locator
//      names that descriptor at object offset zero -- the device classes have
//      no secondary base, which is what makes `of()` a vtable comparison rather
//      than a pointer adjustment.  The vtable follows the locator's qword.
//   B. Of the two `lea` sites that name the vtable (the constructor and the
//      deleting destructor), exactly one body is the target of exactly one
//      `E9` in `.text`; that body is the constructor, the jump is its factory,
//      and the factory's single `mov ecx, imm32` is the size the allocator is
//      asked for.
//   C. Exactly one caller of the D3d factory stores `rax` through
//      `48 89 05 disp32` into a writable RIP-relative cell.  That caller is
//      `CreateGxDevice` and the cell is `g_theGxDevicePtr`.  Its three direct
//      arms are the OpenGL factory, the D3d factory and the second device
//      class's factory; the second class is whichever of `D3d9Ex`/`D3d11` the
//      image carries RTTI for and whose factory is one of the arms.  The two
//      indirect calls after the store are the virtual calls it makes on the
//      device it just built.
//   E. `IDirect3D9::CreateDevice` (slot 0x80) is called on `[this+m_d3d]` with
//      `[rsp+0x30]` holding `lea [this+m_d3dDevice]`: the two pointers are
//      eight bytes apart.
//   D. `IDirect3D9::GetDeviceCaps` (0x70) is called with `r9 = [this+m_d3dCaps]`
//      sixteen bytes after `m_d3d`.  On build-1 the compiler split the vtable
//      load and the call across a branch; the fallback names `this` from the
//      body's own `mov reg, rcx` and requires the same `m_d3d + 0x10`.
//   F. `GetRenderTarget` (0x130) with `r8 = &this->m_defColorSurface` and
//      `GetDepthStencilSurface` (0x140) with `rdx = &this->m_defDepthSurface`,
//      both on `[this+m_d3dDevice]`.  The depth cell is the colour cell plus
//      eight.
//   G. `SetViewport` (0x178) and `SetScissorRect` (0x258) are followed within
//      four instructions by a zero store to `[this+X]`: the two dirty flags.
//      The store may be an immediate zero or a register the body has already
//      zeroed, so the register is resolved backwards.
//   H. The viewport body calls a leaf whose whole body is `lea rax,[rcx+D]; ret`.
//      D is `m_curWindowRect`; `m_defWindowRect` is D - 0x10 and has a leaf of
//      its own, found by its raw bytes.
//
// **The narrow reader.**  `x64::Decode` gives one instruction's length and
// refuses what it does not know; it does not say what the instruction does.
// Every rule above is about operands -- which register receives, which memory
// field is read, whether the source register was zeroed -- so this file reads
// the operands itself.  The reader is deliberately narrow: it classifies the
// families the measured bodies contain, and anything else is marked `known =
// false`.  A value that would have to cross an unknown instruction is not
// resolved, because the reader cannot prove it survives.  The measured bodies
// contain no such instruction.  This is the same bargain the hook decoder makes
// with prologues: refuse rather than guess, and let a refusal be a bug report
// instead of a wrong offset.
//
// **What is derived and what is compared.**  Every address and every field
// offset is measured on the release being checked.  The numbers compared rather
// than measured are the SDK's six vtable byte offsets, the two `D3DCAPS9`
// limits, upstream's field relations, and WoW's rect order -- constants in
// the header.  The check then holds the measured offsets against those
// relations, so a release that moved one field can be refused even though every
// individual rule still found a plausible site.

#include "client/device_api.h"

#include "client/image.h"
#include "hook64/decode.h"
#include "log.h"

#include <algorithm>
#include <cstring>
#include <string>
#include <utility>
#include <vector>

namespace deviceapi {
namespace {

// --- small things -----------------------------------------------------------

std::string Hex(uint64_t v) {
    static const char kDigits[] = "0123456789abcdef";
    std::string out;
    do {
        out.insert(out.begin(), kDigits[v & 0xF]);
        v >>= 4;
    } while (v != 0);
    return "0x" + out;
}

uint8_t* Mutable(const uint8_t* p) { return const_cast<uint8_t*>(p); }

const uint8_t* Add(const uint8_t* at, int64_t delta) {
    return reinterpret_cast<const uint8_t*>(
        static_cast<intptr_t>(reinterpret_cast<uintptr_t>(at)) + delta);
}

uint64_t RvaOf(const Image& image, const uint8_t* p) {
    return static_cast<uint64_t>(reinterpret_cast<uintptr_t>(p) -
                                 reinterpret_cast<uintptr_t>(image.base));
}

int64_t ReadI32(const uint8_t* p) {
    const uint32_t raw = static_cast<uint32_t>(p[0]) |
                         static_cast<uint32_t>(p[1]) << 8 |
                         static_cast<uint32_t>(p[2]) << 16 |
                         static_cast<uint32_t>(p[3]) << 24;
    return static_cast<int32_t>(raw);
}

uint32_t ReadU32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | static_cast<uint32_t>(p[1]) << 8 |
           static_cast<uint32_t>(p[2]) << 16 |
           static_cast<uint32_t>(p[3]) << 24;
}

uint64_t ReadU64(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 7; i >= 0; --i) {
        v = (v << 8) | p[i];
    }
    return v;
}

void PutU32(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v);
    p[1] = static_cast<uint8_t>(v >> 8);
    p[2] = static_cast<uint8_t>(v >> 16);
    p[3] = static_cast<uint8_t>(v >> 24);
}

void PutU64(uint8_t* p, uint64_t v) {
    for (int i = 0; i < 8; ++i) {
        p[i] = static_cast<uint8_t>(v >> (8 * i));
    }
}

bool Room(const uint8_t* p, const uint8_t* end, size_t n) {
    return p <= end && static_cast<size_t>(end - p) >= n;
}

bool InText(const Image& image, const uint8_t* p, size_t n) {
    return p != nullptr && p >= image.text.begin && p <= image.text.end &&
           static_cast<size_t>(image.text.end - p) >= n;
}

const Region* RegionAt(const Image& image, const uint8_t* p) {
    for (size_t i = 0; i < image.dataCount; ++i) {
        const Region& r = image.data[i];
        if (p >= r.begin && p < r.end) {
            return &r;
        }
    }
    return nullptr;
}

std::vector<const uint8_t*> FindInData(const Image& image,
                                       const uint8_t* needle, size_t n) {
    std::vector<const uint8_t*> out;
    for (size_t i = 0; i < image.dataCount; ++i) {
        const Region& r = image.data[i];
        if (r.begin == nullptr || r.end < r.begin ||
            static_cast<size_t>(r.end - r.begin) < n) {
            continue;
        }
        const uint8_t* const last = r.end - n;
        for (const uint8_t* p = r.begin; p <= last; ++p) {
            if (std::memcmp(p, needle, n) == 0) {
                out.push_back(p);
            }
        }
    }
    return out;
}

bool Writable(const Image& image, const uint8_t* p) {
    for (size_t i = 0; i < image.dataCount; ++i) {
        const Region& region = image.data[i];
        if (p >= region.begin && p < region.end) {
            return region.writable;
        }
    }
    return false;
}

bool BodyAt(BodyLookup body, const uint8_t* at, Body& out) {
    if (body == nullptr || !body(at, out)) {
        return false;
    }
    return out.begin != nullptr && out.begin <= at && at < out.end;
}

bool BodyInText(const Image& image, const Body& body) {
    return body.begin != nullptr && body.begin >= image.text.begin &&
           body.end <= image.text.end && body.begin < body.end;
}

bool Fail(std::string& error, const std::string& message) {
    error = "deviceapi: " + message;
    return false;
}

// --- registers and operands -------------------------------------------------

constexpr uint8_t kRax = 0;
constexpr uint8_t kRcx = 1;
constexpr uint8_t kRdx = 2;
constexpr uint8_t kRsp = 4;
constexpr uint8_t kRbp = 5;
constexpr uint8_t kR8 = 8;
constexpr uint8_t kR9 = 9;

// A memory operand's base: a register number, or one of these.  RIP-relative
// and base-less operands are named but never treated as a field of `this`.
constexpr int8_t kMemNone = -1;
constexpr int8_t kMemRip = -2;

bool IsStack(uint8_t reg) { return reg == kRsp || reg == kRbp; }

// The registers a `call` is allowed to destroy under the x64 calling
// convention.  Everything else survives a call, which is why a value that was
// established before one can still be resolved after it.
bool Clobbered(uint8_t reg) {
    return reg == kRax || reg == kRcx || reg == kRdx || (reg >= 8 && reg <= 11);
}

enum OperandKind : uint8_t { kOpNone, kOpReg, kOpXmm, kOpMem, kOpImm };

struct Mem {
    int8_t base = kMemNone;
    int8_t index = kMemNone;
    int64_t disp = 0;
};

struct Operand {
    uint8_t kind = kOpNone;
    uint8_t reg = 0;    // GPR or XMM number
    uint8_t width = 0;  // bytes, when the encoding fixes one
    Mem mem;
    int64_t imm = 0;
    uint8_t immSize = 0;
};

struct Insn {
    const uint8_t* at = nullptr;
    size_t length = 0;

    bool known = false;
    bool rexW = false;
    bool p66 = false;
    bool pF2 = false;
    bool pF3 = false;

    uint8_t map = 0;     // 0 one-byte, 1 0F, 2 0F38, 3 0F3A
    uint8_t opcode = 0;

    Operand ops[3];
    int opCount = 0;

    bool isCall = false;
    bool callDirect = false;
    bool callIndirect = false;
    bool isJmp = false;
    bool jmpDirect = false;
    bool jmpIndirect = false;
    bool isJcc = false;
    bool isRet = false;
    bool isMov = false;
    bool isLea = false;
    bool isXor = false;
    bool isSub = false;
    bool isCmp = false;
    bool isTest = false;
    bool isPush = false;
    bool isPop = false;
    bool isNop = false;

    // `xor r,r` / `sub r,r`: the two forms a compiler uses to zero a register.
    bool zeroing = false;
    uint8_t zeroReg = 0;

    const uint8_t* directTarget = nullptr;
};

void SetReg(Operand& o, uint8_t reg, uint8_t width) {
    o = Operand{};
    o.kind = kOpReg;
    o.reg = reg;
    o.width = width;
}

void SetXmm(Operand& o, uint8_t reg) {
    o = Operand{};
    o.kind = kOpXmm;
    o.reg = reg;
    o.width = 16;
}

void SetMemOperand(Operand& o, const Mem& m, uint8_t width) {
    o = Operand{};
    o.kind = kOpMem;
    o.mem = m;
    o.width = width;
}

void SetImm(Operand& o, int64_t value, uint8_t size) {
    o = Operand{};
    o.kind = kOpImm;
    o.imm = value;
    o.immSize = size;
}

struct ModRm {
    uint8_t mod = 0;
    uint8_t reg = 0;  // extended by REX.R
    uint8_t rm = 0;   // extended by REX.B, when mod == 3
    bool isReg = false;
    Mem mem;
    size_t end = 0;
};

// Reads the ModRM byte and, for a memory operand, its SIB byte and
// displacement.  `pos` is where the ModRM byte starts; `end` is one past the
// last byte consumed.
bool ReadModRm(const uint8_t* at, size_t length, size_t pos, uint8_t rex,
               ModRm& out) {
    if (pos >= length) {
        return false;
    }
    out = ModRm{};
    const uint8_t byte = at[pos++];
    out.mod = byte >> 6;
    const uint8_t rmField = byte & 7;
    out.reg = static_cast<uint8_t>(((byte >> 3) & 7) | ((rex & 4) ? 8 : 0));
    if (out.mod == 3) {
        out.isReg = true;
        out.rm = static_cast<uint8_t>(rmField | ((rex & 1) ? 8 : 0));
        out.end = pos;
        return true;
    }

    int base = kMemNone;
    int index = kMemNone;
    int64_t disp = 0;
    if (rmField == 4) {
        if (pos >= length) {
            return false;
        }
        const uint8_t sib = at[pos++];
        const uint8_t indexField = (sib >> 3) & 7;
        const uint8_t baseField = sib & 7;
        if (indexField != 4 || (rex & 2) != 0) {
            index = static_cast<int>(indexField | ((rex & 2) ? 8 : 0));
        }
        if (baseField == 5 && out.mod == 0) {
            if (pos + 4 > length) {
                return false;
            }
            disp = ReadI32(at + pos);
            pos += 4;
        } else {
            base = static_cast<int>(baseField | ((rex & 1) ? 8 : 0));
        }
    } else if (rmField == 5 && out.mod == 0) {
        if (pos + 4 > length) {
            return false;
        }
        base = kMemRip;
        disp = ReadI32(at + pos);
        pos += 4;
    } else {
        base = static_cast<int>(rmField | ((rex & 1) ? 8 : 0));
    }

    if (out.mod == 1) {
        if (pos >= length) {
            return false;
        }
        disp += static_cast<int8_t>(at[pos++]);
    } else if (out.mod == 2) {
        if (pos + 4 > length) {
            return false;
        }
        disp += ReadI32(at + pos);
        pos += 4;
    }
    out.mem.base = static_cast<int8_t>(base);
    out.mem.index = static_cast<int8_t>(index);
    out.mem.disp = disp;
    out.end = pos;
    return true;
}

// The instruction's opcode families, one byte at a time.  Returns true only
// when every byte `x64::Decode` charged the instruction has been accounted for;
// anything else is `known = false` and the caller treats its effects as
// unknown.
bool Classify(const uint8_t* at, size_t length, Insn& out) {
    size_t i = 0;
    uint8_t rex = 0;
    bool rexSeen = false;
    for (;;) {
        if (i >= length) {
            return false;
        }
        const uint8_t b = at[i];
        if (b == 0x66 || b == 0xF2 || b == 0xF3 || b == 0x2E ||
            b == 0x36 || b == 0x3E || b == 0x26 || b == 0x64 ||
            b == 0x65 || b == 0xF0 || b == 0x67) {
            // A REX prefix must be the last prefix; an address-size prefix
            // is not in the measured bodies and would change what a memory
            // operand means, so it is refused rather than misread.
            if (rexSeen || b == 0x67) {
                return false;
            }
            if (b == 0x66) {
                out.p66 = true;
            } else if (b == 0xF2) {
                out.pF2 = true;
            } else if (b == 0xF3) {
                out.pF3 = true;
            }
            ++i;
            continue;
        }
        if ((b & 0xF0) == 0x40) {
            if (rexSeen) {
                return false;
            }
            rex = b;
            rexSeen = true;
            ++i;
            continue;
        }
        break;
    }
    out.rexW = (rex & 8) != 0;
    const uint8_t rexB = (rex & 1) ? 8 : 0;

    uint8_t op = at[i++];
    uint8_t map = 0;
    if (op == 0x0F) {
        if (i >= length) {
            return false;
        }
        op = at[i++];
        if (op == 0x38 || op == 0x3A) {
            map = (op == 0x38) ? 2 : 3;
            if (i >= length) {
                return false;
            }
            op = at[i++];
        } else {
            map = 1;
        }
    }
    out.map = map;
    out.opcode = op;
    if (map == 2 || map == 3) {
        return false;
    }

    auto readImm = [&](uint8_t size, int64_t& value) -> bool {
        if (i + size > length) {
            return false;
        }
        if (size == 1) {
            value = static_cast<int8_t>(at[i]);
        } else if (size == 2) {
            value = static_cast<int16_t>(at[i] | (at[i + 1] << 8));
        } else if (size == 4) {
            value = ReadI32(at + i);
        } else {
            uint64_t v = 0;
            for (int k = 0; k < 8; ++k) {
                v |= static_cast<uint64_t>(at[i + k]) << (8 * k);
            }
            value = static_cast<int64_t>(v);
        }
        i += size;
        return true;
    };
    auto readModRm = [&](ModRm& m) -> bool {
        if (!ReadModRm(at, length, i, rex, m)) {
            return false;
        }
        i = m.end;
        return true;
    };
    auto setRm = [&](Operand& o, const ModRm& m, uint8_t width) {
        if (m.isReg) {
            SetReg(o, m.rm, width);
        } else {
            SetMemOperand(o, m.mem, width);
        }
    };
    auto finish = [&]() -> bool {
        if ((out.isXor || out.isSub) && out.opCount == 2 &&
            out.ops[0].kind == kOpReg && out.ops[1].kind == kOpReg &&
            out.ops[0].reg == out.ops[1].reg) {
            out.zeroing = true;
            out.zeroReg = out.ops[0].reg;
        }
        return i == length;
    };

    if (map == 0) {
        if (op >= 0x50 && op <= 0x57) {
            SetReg(out.ops[0], static_cast<uint8_t>((op & 7) | rexB), 8);
            out.opCount = 1;
            out.isPush = true;
            return finish();
        }
        if (op >= 0x58 && op <= 0x5F) {
            SetReg(out.ops[0], static_cast<uint8_t>((op & 7) | rexB), 8);
            out.opCount = 1;
            out.isPop = true;
            return finish();
        }
        if (op == 0x68 || op == 0x6A) {
            int64_t imm = 0;
            if (!readImm(op == 0x68 ? 4 : 1, imm)) {
                return false;
            }
            SetImm(out.ops[0], imm, op == 0x68 ? 4 : 1);
            out.opCount = 1;
            out.isPush = true;
            return finish();
        }
        if (op == 0x90) {
            if (rexB != 0) {
                return false;  // `xchg rax, r8`, not a nop
            }
            out.isNop = true;
            return finish();
        }
        if (op == 0x98 || op == 0x99 || op == 0xC9) {
            return finish();
        }
        if (op == 0x9C) {
            out.isPush = true;
            return finish();
        }
        if (op == 0x9D) {
            out.isPop = true;
            return finish();
        }
        if (op == 0xA8 || op == 0xA9) {
            const uint8_t width = op == 0xA8 ? 1 : (out.rexW ? 8 : 4);
            SetReg(out.ops[0], kRax, width);
            int64_t imm = 0;
            if (!readImm(op == 0xA8 ? 1 : 4, imm)) {
                return false;
            }
            SetImm(out.ops[1], imm, op == 0xA8 ? 1 : 4);
            out.opCount = 2;
            out.isTest = true;
            return finish();
        }
        if (op >= 0xB0 && op <= 0xB7) {
            SetReg(out.ops[0], static_cast<uint8_t>((op & 7) | rexB), 1);
            int64_t imm = 0;
            if (!readImm(1, imm)) {
                return false;
            }
            SetImm(out.ops[1], imm, 1);
            out.opCount = 2;
            out.isMov = true;
            return finish();
        }
        if (op >= 0xB8 && op <= 0xBF) {
            const uint8_t width = out.rexW ? 8 : 4;
            SetReg(out.ops[0], static_cast<uint8_t>((op & 7) | rexB), width);
            int64_t imm = 0;
            if (!readImm(width, imm)) {
                return false;
            }
            SetImm(out.ops[1], imm, width);
            out.opCount = 2;
            out.isMov = true;
            return finish();
        }
        if (op == 0xC2) {
            int64_t imm = 0;
            if (!readImm(2, imm)) {
                return false;
            }
            out.isRet = true;
            return finish();
        }
        if (op == 0xC3) {
            out.isRet = true;
            return finish();
        }
        if (op == 0xC6 || op == 0xC7) {
            ModRm m;
            if (!readModRm(m)) {
                return false;
            }
            const uint8_t width = op == 0xC6 ? 1 : (out.rexW ? 8 : 4);
            setRm(out.ops[0], m, width);
            int64_t imm = 0;
            if (!readImm(op == 0xC6 ? 1 : 4, imm)) {
                return false;
            }
            SetImm(out.ops[1], imm, op == 0xC6 ? 1 : 4);
            out.opCount = 2;
            out.isMov = true;
            return finish();
        }
        if (op == 0xE8 || op == 0xE9) {
            int64_t rel = 0;
            if (!readImm(4, rel)) {
                return false;
            }
            out.directTarget = Add(at, static_cast<int64_t>(length) + rel);
            if (op == 0xE8) {
                out.isCall = true;
                out.callDirect = true;
            } else {
                out.isJmp = true;
                out.jmpDirect = true;
            }
            return finish();
        }
        if (op == 0xEB || (op >= 0x70 && op <= 0x7F) ||
            (op >= 0xE0 && op <= 0xE3)) {
            int64_t rel = 0;
            if (!readImm(1, rel)) {
                return false;
            }
            out.directTarget = Add(at, static_cast<int64_t>(length) + rel);
            if (op == 0xEB) {
                out.isJmp = true;
                out.jmpDirect = true;
            } else {
                out.isJcc = true;
            }
            return finish();
        }
        if (op == 0x80 || op == 0x81 || op == 0x83) {
            ModRm m;
            if (!readModRm(m)) {
                return false;
            }
            const uint8_t field = m.reg & 7;
            const uint8_t width = op == 0x80 ? 1 : (out.rexW ? 8 : 4);
            setRm(out.ops[0], m, width);
            int64_t imm = 0;
            if (!readImm(op == 0x81 ? 4 : 1, imm)) {
                return false;
            }
            SetImm(out.ops[1], imm, op == 0x81 ? 4 : 1);
            out.opCount = 2;
            if (field == 5) {
                out.isSub = true;
            } else if (field == 6) {
                out.isXor = true;
            } else if (field == 7) {
                out.isCmp = true;
            }
            return finish();
        }
        if (op == 0x84 || op == 0x85) {
            ModRm m;
            if (!readModRm(m)) {
                return false;
            }
            const uint8_t width = op == 0x84 ? 1 : (out.rexW ? 8 : 4);
            setRm(out.ops[0], m, width);
            SetReg(out.ops[1], m.reg, width);
            out.opCount = 2;
            out.isTest = true;
            return finish();
        }
        if (op == 0x86 || op == 0x87) {
            ModRm m;
            if (!readModRm(m)) {
                return false;
            }
            const uint8_t width = op == 0x86 ? 1 : (out.rexW ? 8 : 4);
            setRm(out.ops[0], m, width);
            SetReg(out.ops[1], m.reg, width);
            out.opCount = 2;
            return finish();
        }
        if (op == 0x88 || op == 0x89 || op == 0x8A || op == 0x8B) {
            ModRm m;
            if (!readModRm(m)) {
                return false;
            }
            const bool byte = op == 0x88 || op == 0x8A;
            const uint8_t width = byte ? 1 : (out.rexW ? 8 : 4);
            if (op == 0x88 || op == 0x89) {
                setRm(out.ops[0], m, width);
                SetReg(out.ops[1], m.reg, width);
            } else {
                SetReg(out.ops[0], m.reg, width);
                setRm(out.ops[1], m, width);
            }
            out.opCount = 2;
            out.isMov = true;
            return finish();
        }
        if (op == 0x8D) {
            ModRm m;
            if (!readModRm(m)) {
                return false;
            }
            SetReg(out.ops[0], m.reg, out.rexW ? 8 : 4);
            if (m.isReg) {
                return false;
            }
            SetMemOperand(out.ops[1], m.mem, 0);
            out.opCount = 2;
            out.isLea = true;
            return finish();
        }
        if (op == 0x8F) {
            ModRm m;
            if (!readModRm(m)) {
                return false;
            }
            if ((m.reg & 7) != 0) {
                return false;
            }
            setRm(out.ops[0], m, 8);
            out.opCount = 1;
            out.isPop = true;
            return finish();
        }
        if (op == 0x63) {
            ModRm m;
            if (!readModRm(m)) {
                return false;
            }
            SetReg(out.ops[0], m.reg, out.rexW ? 8 : 4);
            setRm(out.ops[1], m, 4);
            out.opCount = 2;
            return finish();
        }
        if (op == 0x69 || op == 0x6B) {
            ModRm m;
            if (!readModRm(m)) {
                return false;
            }
            SetReg(out.ops[0], m.reg, out.rexW ? 8 : 4);
            setRm(out.ops[1], m, out.rexW ? 8 : 4);
            int64_t imm = 0;
            if (!readImm(op == 0x69 ? 4 : 1, imm)) {
                return false;
            }
            SetImm(out.ops[2], imm, op == 0x69 ? 4 : 1);
            out.opCount = 3;
            return finish();
        }
        if (op == 0xF6 || op == 0xF7) {
            ModRm m;
            if (!readModRm(m)) {
                return false;
            }
            const uint8_t field = m.reg & 7;
            setRm(out.ops[0], m, op == 0xF6 ? 1 : (out.rexW ? 8 : 4));
            out.opCount = 1;
            if (field == 0 || field == 1) {
                int64_t imm = 0;
                if (!readImm(op == 0xF6 ? 1 : 4, imm)) {
                    return false;
                }
                SetImm(out.ops[1], imm, op == 0xF6 ? 1 : 4);
                out.opCount = 2;
                out.isTest = true;
            }
            return finish();
        }
        if (op == 0xFE || op == 0xFF) {
            ModRm m;
            if (!readModRm(m)) {
                return false;
            }
            const uint8_t field = m.reg & 7;
            if (op == 0xFE) {
                if (field != 0 && field != 1) {
                    return false;
                }
                setRm(out.ops[0], m, 1);
                out.opCount = 1;
                return finish();
            }
            if (field == 0 || field == 1) {
                setRm(out.ops[0], m, out.rexW ? 8 : 4);
                out.opCount = 1;
            } else if (field == 2) {
                setRm(out.ops[0], m, 8);
                out.opCount = 1;
                out.isCall = true;
                out.callIndirect = true;
            } else if (field == 4) {
                setRm(out.ops[0], m, 8);
                out.opCount = 1;
                out.isJmp = true;
                out.jmpIndirect = true;
            } else if (field == 6) {
                setRm(out.ops[0], m, 8);
                out.opCount = 1;
                out.isPush = true;
            } else {
                return false;
            }
            return finish();
        }
        // The eight ALU families, 0x00-0x3D: bits 5-3 choose the operation
        // and the low three bits the operand form.  The byte-oriented and
        // accumulator-immediate forms are why this is not keyed on a single
        // opcode mask; the two forms that are invalid in 64-bit mode (6 and
        // 7, the segment push/pops and DAA/DAS family) are refused.
        if (op < 0x40) {
            const uint8_t low = op & 7;
            if (low == 6 || low == 7) {
                return false;
            }
            const uint8_t family = op & 0xF8;
            if (low <= 3) {
                ModRm m;
                if (!readModRm(m)) {
                    return false;
                }
                const uint8_t width =
                    (low == 0 || low == 2) ? 1 : (out.rexW ? 8 : 4);
                if (low == 0 || low == 1) {
                    setRm(out.ops[0], m, width);
                    SetReg(out.ops[1], m.reg, width);
                } else {
                    SetReg(out.ops[0], m.reg, width);
                    setRm(out.ops[1], m, width);
                }
                out.opCount = 2;
            } else {
                const uint8_t width = low == 4 ? 1 : (out.rexW ? 8 : 4);
                SetReg(out.ops[0], kRax, width);
                int64_t imm = 0;
                if (!readImm(low == 4 ? 1 : 4, imm)) {
                    return false;
                }
                SetImm(out.ops[1], imm, low == 4 ? 1 : 4);
                out.opCount = 2;
            }
            if (family == 0x28) {
                out.isSub = true;
            } else if (family == 0x30) {
                out.isXor = true;
            } else if (family == 0x38) {
                out.isCmp = true;
            }
            return finish();
        }
        return false;
    }

    // 0F map.
    if (op == 0x05 || op == 0x07 || op == 0x0B || op == 0x30 ||
        op == 0x31) {
        return finish();
    }
    if (op == 0x18 || op == 0x1E || op == 0x1F) {
        ModRm m;
        if (!readModRm(m)) {
            return false;
        }
        if (op == 0x1F) {
            out.isNop = true;
        }
        return finish();
    }
    if (op == 0x10 || op == 0x11 || op == 0x28 || op == 0x29) {
        ModRm m;
        if (!readModRm(m)) {
            return false;
        }
        if (op == 0x10 || op == 0x28) {
            SetXmm(out.ops[0], m.reg);
            setRm(out.ops[1], m, 16);
        } else {
            setRm(out.ops[0], m, 16);
            SetXmm(out.ops[1], m.reg);
        }
        out.opCount = 2;
        return finish();
    }
    if (op == 0x2A) {
        ModRm m;
        if (!readModRm(m)) {
            return false;
        }
        SetXmm(out.ops[0], m.reg);
        setRm(out.ops[1], m, out.rexW ? 8 : 4);
        out.opCount = 2;
        return finish();
    }
    if (op == 0x2C || op == 0x2D) {
        ModRm m;
        if (!readModRm(m)) {
            return false;
        }
        SetReg(out.ops[0], m.reg, out.rexW ? 8 : 4);
        setRm(out.ops[1], m, 16);
        out.opCount = 2;
        return finish();
    }
    if (op == 0x2E || op == 0x2F) {
        ModRm m;
        if (!readModRm(m)) {
            return false;
        }
        SetXmm(out.ops[0], m.reg);
        setRm(out.ops[1], m, 16);
        out.opCount = 2;
        return finish();
    }
    if (op >= 0x40 && op <= 0x4F) {
        ModRm m;
        if (!readModRm(m)) {
            return false;
        }
        const uint8_t width = out.rexW ? 8 : 4;
        SetReg(out.ops[0], m.reg, width);
        setRm(out.ops[1], m, width);
        out.opCount = 2;
        return finish();
    }
    if (op == 0x50) {
        ModRm m;
        if (!readModRm(m)) {
            return false;
        }
        SetReg(out.ops[0], m.reg, 4);
        setRm(out.ops[1], m, 16);
        out.opCount = 2;
        return finish();
    }
    if (op >= 0x51 && op <= 0x5F) {
        ModRm m;
        if (!readModRm(m)) {
            return false;
        }
        SetXmm(out.ops[0], m.reg);
        setRm(out.ops[1], m, 16);
        out.opCount = 2;
        return finish();
    }
    if (op == 0x6E) {
        ModRm m;
        if (!readModRm(m)) {
            return false;
        }
        SetXmm(out.ops[0], m.reg);
        setRm(out.ops[1], m, out.rexW ? 8 : 4);
        out.opCount = 2;
        return finish();
    }
    if (op == 0x6F || op == 0x7F) {
        ModRm m;
        if (!readModRm(m)) {
            return false;
        }
        if (op == 0x6F) {
            SetXmm(out.ops[0], m.reg);
            setRm(out.ops[1], m, 16);
        } else {
            setRm(out.ops[0], m, 16);
            SetXmm(out.ops[1], m.reg);
        }
        out.opCount = 2;
        return finish();
    }
    if (op >= 0x70 && op <= 0x76) {
        ModRm m;
        if (!readModRm(m)) {
            return false;
        }
        SetXmm(out.ops[0], m.reg);
        setRm(out.ops[1], m, 16);
        out.opCount = 2;
        if (op <= 0x73) {
            int64_t imm = 0;
            if (!readImm(1, imm)) {
                return false;
            }
            SetImm(out.ops[2], imm, 1);
            out.opCount = 3;
        }
        return finish();
    }
    if (op == 0x7E) {
        ModRm m;
        if (!readModRm(m)) {
            return false;
        }
        if (out.pF3) {
            SetXmm(out.ops[0], m.reg);
            if (m.isReg) {
                SetXmm(out.ops[1], m.rm);
            } else {
                SetMemOperand(out.ops[1], m.mem, 8);
            }
        } else if (out.p66) {
            setRm(out.ops[0], m, out.rexW ? 8 : 4);
            SetXmm(out.ops[1], m.reg);
        } else {
            SetXmm(out.ops[0], m.reg);
            setRm(out.ops[1], m, 4);
        }
        out.opCount = 2;
        return finish();
    }
    if (op >= 0x80 && op <= 0x8F) {
        int64_t rel = 0;
        if (!readImm(4, rel)) {
            return false;
        }
        out.directTarget = Add(at, static_cast<int64_t>(length) + rel);
        out.isJcc = true;
        return finish();
    }
    if (op >= 0x90 && op <= 0x9F) {
        ModRm m;
        if (!readModRm(m)) {
            return false;
        }
        setRm(out.ops[0], m, 1);
        out.opCount = 1;
        return finish();
    }
    if (op == 0xA2) {
        return finish();
    }
    if (op == 0xA3 || op == 0xAB) {
        ModRm m;
        if (!readModRm(m)) {
            return false;
        }
        setRm(out.ops[0], m, out.rexW ? 8 : 4);
        SetReg(out.ops[1], m.reg, out.rexW ? 8 : 4);
        out.opCount = 2;
        return finish();
    }
    if (op == 0xA4 || op == 0xA5 || op == 0xAC || op == 0xAD) {
        ModRm m;
        if (!readModRm(m)) {
            return false;
        }
        setRm(out.ops[0], m, out.rexW ? 8 : 4);
        SetReg(out.ops[1], m.reg, out.rexW ? 8 : 4);
        out.opCount = 2;
        if (op == 0xA4 || op == 0xAC) {
            int64_t imm = 0;
            if (!readImm(1, imm)) {
                return false;
            }
            SetImm(out.ops[2], imm, 1);
            out.opCount = 3;
        }
        return finish();
    }
    if (op == 0xAE) {
        ModRm m;
        if (!readModRm(m)) {
            return false;
        }
        return finish();
    }
    if (op == 0xAF) {
        ModRm m;
        if (!readModRm(m)) {
            return false;
        }
        const uint8_t width = out.rexW ? 8 : 4;
        SetReg(out.ops[0], m.reg, width);
        setRm(out.ops[1], m, width);
        out.opCount = 2;
        return finish();
    }
    if (op == 0xB0 || op == 0xB1) {
        ModRm m;
        if (!readModRm(m)) {
            return false;
        }
        const uint8_t width = op == 0xB0 ? 1 : (out.rexW ? 8 : 4);
        setRm(out.ops[0], m, width);
        SetReg(out.ops[1], m.reg, width);
        out.opCount = 2;
        return finish();
    }
    if (op == 0xB6 || op == 0xB7 || op == 0xBE || op == 0xBF) {
        ModRm m;
        if (!readModRm(m)) {
            return false;
        }
        SetReg(out.ops[0], m.reg, out.rexW ? 8 : 4);
        setRm(out.ops[1], m, (op == 0xB6 || op == 0xBE) ? 1 : 2);
        out.opCount = 2;
        return finish();
    }
    if (op == 0xC0 || op == 0xC1) {
        ModRm m;
        if (!readModRm(m)) {
            return false;
        }
        const uint8_t width = op == 0xC0 ? 1 : (out.rexW ? 8 : 4);
        setRm(out.ops[0], m, width);
        SetReg(out.ops[1], m.reg, width);
        out.opCount = 2;
        return finish();
    }
    if (op == 0xC4) {
        ModRm m;
        if (!readModRm(m)) {
            return false;
        }
        SetXmm(out.ops[0], m.reg);
        setRm(out.ops[1], m, 2);
        int64_t imm = 0;
        if (!readImm(1, imm)) {
            return false;
        }
        SetImm(out.ops[2], imm, 1);
        out.opCount = 3;
        return finish();
    }
    if (op == 0xC5) {
        ModRm m;
        if (!readModRm(m)) {
            return false;
        }
        SetReg(out.ops[0], m.reg, 4);
        SetXmm(out.ops[1], m.rm);
        int64_t imm = 0;
        if (!readImm(1, imm)) {
            return false;
        }
        SetImm(out.ops[2], imm, 1);
        out.opCount = 3;
        return finish();
    }
    if (op == 0xC6) {
        ModRm m;
        if (!readModRm(m)) {
            return false;
        }
        SetXmm(out.ops[0], m.reg);
        setRm(out.ops[1], m, 16);
        int64_t imm = 0;
        if (!readImm(1, imm)) {
            return false;
        }
        SetImm(out.ops[2], imm, 1);
        out.opCount = 3;
        return finish();
    }
    if (op == 0xC7) {
        ModRm m;
        if (!readModRm(m)) {
            return false;
        }
        // Group 9: cmpxchg8b/16b through memory, or rdrand/rdseed into a GPR.
        if (m.isReg && (m.reg & 7) == 6) {
            SetReg(out.ops[0], m.rm, out.rexW ? 8 : 4);
            out.opCount = 1;
        }
        return finish();
    }
    if (op == 0xD6) {
        ModRm m;
        if (!readModRm(m)) {
            return false;
        }
        setRm(out.ops[0], m, 8);
        SetXmm(out.ops[1], m.reg);
        out.opCount = 2;
        return finish();
    }
    if (op == 0xD7) {
        ModRm m;
        if (!readModRm(m)) {
            return false;
        }
        SetReg(out.ops[0], m.reg, 4);
        SetXmm(out.ops[1], m.rm);
        out.opCount = 2;
        return finish();
    }
    if (op == 0xEF) {
        ModRm m;
        if (!readModRm(m)) {
            return false;
        }
        SetXmm(out.ops[0], m.reg);
        setRm(out.ops[1], m, 16);
        out.opCount = 2;
        return finish();
    }
    if (op == 0xF7) {
        ModRm m;
        if (!readModRm(m)) {
            return false;
        }
        return finish();
    }
    return false;
}

bool ParseInsn(const uint8_t* at, size_t length, Insn& out) {
    out = Insn{};
    out.at = at;
    out.length = length;
    if (length == 0) {
        return false;
    }
    out.known = Classify(at, length, out);
    return true;
}

// `writes` in upstream rule set: operand zero is a register and the
// instruction is not one of the forms that only reads it or writes it somewhere
// else.  A call is handled by the caller, and an unknown instruction never
// reaches here.
bool WritesGpr(const Insn& x, uint8_t reg) {
    if (!x.known) {
        return false;
    }
    if (x.isCall || x.isJmp || x.isJcc || x.isRet || x.isPush || x.isPop ||
        x.isNop || x.isCmp || x.isTest) {
        return false;
    }
    return x.opCount >= 1 && x.ops[0].kind == kOpReg && x.ops[0].reg == reg;
}

bool MemField(const Insn& x, int idx, uint8_t& base, int64_t& disp) {
    if (idx < 0 || idx >= x.opCount) {
        return false;
    }
    const Operand& o = x.ops[idx];
    if (o.kind != kOpMem || o.mem.base < 0 || o.mem.index >= 0) {
        return false;
    }
    base = static_cast<uint8_t>(o.mem.base);
    disp = o.mem.disp;
    return true;
}

const uint8_t* MemTarget(const Insn& x, const Operand& op) {
    return Add(x.at, static_cast<int64_t>(x.length) + op.mem.disp);
}

// The last instruction before `before` that writes `reg`, or -1 when the value
// is not established in this body.  A call destroys its caller-saved registers,
// so a write before one does not survive; an instruction the reader does not
// classify could write anything, so nothing is resolved across it either.
int LastWrite(const std::vector<Insn>& body, size_t before, uint8_t reg) {
    for (size_t k = before; k-- > 0;) {
        const Insn& x = body[k];
        if (x.isCall) {
            if (Clobbered(reg)) {
                return -1;
            }
            continue;
        }
        if (!x.known) {
            return -1;
        }
        if (WritesGpr(x, reg)) {
            return static_cast<int>(k);
        }
    }
    return -1;
}

struct Value {
    enum Kind { kNone, kLea, kMov, kZero } kind = kNone;
    uint8_t base = 0;
    int64_t disp = 0;
};

// Where `reg` came from, as of `before`: a `lea` or `mov` of a non-stack memory
// field, or a zero.  The rules use only these three answers, so an instruction
// that computes a value any other way is not resolved.
bool ResolveValue(const std::vector<Insn>& body, size_t before, uint8_t reg,
                  Value& out) {
    const int j = LastWrite(body, before, reg);
    if (j < 0) {
        return false;
    }
    const Insn& x = body[static_cast<size_t>(j)];
    if (x.isLea) {
        uint8_t base = 0;
        int64_t disp = 0;
        if (!MemField(x, 1, base, disp) || IsStack(base)) {
            return false;
        }
        out = Value{};
        out.kind = Value::kLea;
        out.base = base;
        out.disp = disp;
        return true;
    }
    if (x.isMov) {
        uint8_t base = 0;
        int64_t disp = 0;
        if (MemField(x, 1, base, disp) && !IsStack(base)) {
            out = Value{};
            out.kind = Value::kMov;
            out.base = base;
            out.disp = disp;
            return true;
        }
        if (x.opCount == 2 && x.ops[1].kind == kOpImm && x.ops[1].imm == 0) {
            out = Value{};
            out.kind = Value::kZero;
            return true;
        }
        return false;
    }
    if ((x.isXor || x.isSub) && x.opCount == 2 &&
        x.ops[0].kind == kOpReg && x.ops[1].kind == kOpReg &&
        x.ops[0].reg == reg && x.ops[1].reg == reg) {
        out = Value{};
        out.kind = Value::kZero;
        return true;
    }
    return false;
}

// The object field a virtual call is made on: the receiver is `[this+disp]`,
// where the call's base register was loaded from that field, or -- when the
// field load and the call were split by the compiler -- the receiver is
// whatever member `rcx` itself was loaded from.
bool ReceiverOf(const std::vector<Insn>& body, size_t i, bool regKind,
                uint8_t& base, int64_t& disp) {
    if (regKind) {
        Value v;
        if (!ResolveValue(body, i, kRcx, v) || v.kind != Value::kMov) {
            return false;
        }
        base = v.base;
        disp = v.disp;
        return true;
    }
    uint8_t cb = 0;
    int64_t cd = 0;
    if (!MemField(body[i], 0, cb, cd)) {
        return false;
    }
    const int j = LastWrite(body, i, cb);
    if (j < 0) {
        return false;
    }
    const Insn& w = body[static_cast<size_t>(j)];
    if (!w.isMov && !w.isLea) {
        return false;
    }
    uint8_t fb = 0;
    int64_t fd = 0;
    if (!MemField(w, 1, fb, fd) || IsStack(fb)) {
        return false;
    }
    if (fd != 0) {
        base = fb;
        disp = fd;
        return true;
    }
    // A field at displacement zero is a vtable pointer, not a member; chase the
    // base register one link further.  The second load must be a plain `mov`
    // and its field non-zero, which is what keeps this from walking the vtable
    // into the image.
    const int j2 = LastWrite(body, static_cast<size_t>(j), fb);
    if (j2 < 0) {
        return false;
    }
    const Insn& w2 = body[static_cast<size_t>(j2)];
    if (!w2.isMov) {
        return false;
    }
    uint8_t hb = 0;
    int64_t hd = 0;
    if (!MemField(w2, 1, hb, hd) || IsStack(hb) || hd == 0) {
        return false;
    }
    base = hb;
    disp = hd;
    return true;
}

// The register stored to `[rsp+disp]` before the call, or -1.  The first such
// store decides: a later immediate store means the argument is not that
// register, and looking further back would name something else.  Instructions
// that are not stores to that slot are skipped -- this mirrors the measured
// rule, which reads the last store to the argument slot and nothing else.
int StackStoreReg(const std::vector<Insn>& body, size_t i, int64_t disp) {
    for (size_t k = i; k-- > 0;) {
        const Insn& x = body[k];
        if (!x.known) {
            continue;
        }
        if (!x.isMov || x.opCount != 2) {
            continue;
        }
        uint8_t base = 0;
        int64_t at = 0;
        if (!MemField(x, 0, base, at) || base != kRsp || at != disp) {
            continue;
        }
        if (x.ops[1].kind == kOpReg) {
            return static_cast<int>(x.ops[1].reg);
        }
        return -1;
    }
    return -1;
}

// --- decoding ---------------------------------------------------------------

bool DecodeFrom(const Image& image, const uint8_t* begin,
                const uint8_t* windowEnd, const uint8_t* bodyEnd,
                std::vector<Insn>& out, std::string& error) {
    const uint8_t* p = begin;
    while (p < windowEnd && p < bodyEnd) {
        const size_t avail = static_cast<size_t>(bodyEnd - p);
        x64::Insn decoded;
        if (!x64::Decode(p, avail, decoded) || decoded.length == 0) {
            // A window that ends inside an instruction is not a decode failure:
            // the disassembler the recon used would simply omit it.  Only a
            // refusal with room for a whole instruction is an error.
            if (static_cast<size_t>(windowEnd - p) < 15) {
                break;
            }
            return Fail(error, "the decoder does not know the instruction at "
                               "rva " + Hex(RvaOf(image, p)));
        }
        if (static_cast<size_t>(windowEnd - p) < decoded.length) {
            break;
        }
        Insn insn;
        if (!ParseInsn(p, decoded.length, insn)) {
            return Fail(error, "the instruction at rva " + Hex(RvaOf(image, p)) +
                               " could not be read");
        }
        out.push_back(insn);
        p += decoded.length;
    }
    return true;
}

bool DecodeWindow(const Image& image, BodyLookup lookup, const uint8_t* site,
                  int64_t after, std::vector<Insn>& insns, Body& body,
                  std::string& why) {
    if (!BodyAt(lookup, site, body) || !BodyInText(image, body)) {
        return false;
    }
    const uint8_t* limit = Add(site, after);
    if (limit > body.end) {
        limit = body.end;
    }
    if (limit < body.begin) {
        return false;
    }
    return DecodeFrom(image, body.begin, limit, body.end, insns, why);
}

int IndexOf(const std::vector<Insn>& insns, const uint8_t* at) {
    for (size_t k = 0; k < insns.size(); ++k) {
        if (insns[k].at == at) {
            return static_cast<int>(k);
        }
    }
    return -1;
}

// --- raw scans --------------------------------------------------------------

// `E8`/`E9` with the given target, anywhere in `.text`.
std::vector<const uint8_t*> ScanDirect(const Image& image, uint8_t opcode,
                                       const uint8_t* target) {
    std::vector<const uint8_t*> out;
    const uint8_t* const end = image.text.end;
    for (const uint8_t* p = image.text.begin; Room(p, end, 5); ++p) {
        if (p[0] != opcode) {
            continue;
        }
        if (Add(p + 5, ReadI32(p + 1)) == target) {
            out.push_back(p);
        }
    }
    return out;
}

// `FF /2` through `[reg+disp]`, with disp equal to a vtable byte slot.  The
// caller re-checks the shape on the decoded instruction; this scan only has to
// be cheap enough to run over the whole section.
std::vector<const uint8_t*> ScanMemoryCalls(const Image& image,
                                            uint32_t slot) {
    std::vector<const uint8_t*> out;
    const uint8_t* const end = image.text.end;
    for (const uint8_t* p = image.text.begin; Room(p, end, 7); ++p) {
        if (p[0] != 0xFF) {
            continue;
        }
        const uint8_t modrm = p[1];
        const uint8_t mod = modrm >> 6;
        const uint8_t reg = (modrm >> 3) & 7;
        const uint8_t rm = modrm & 7;
        if (reg != 2 || (mod != 1 && mod != 2) || rm == 4) {
            continue;
        }
        const int64_t disp =
            mod == 1 ? static_cast<int8_t>(p[2]) : ReadI32(p + 2);
        if (disp == static_cast<int64_t>(slot)) {
            out.push_back(p);
        }
    }
    return out;
}

struct SlotLoad {
    const uint8_t* at = nullptr;
    uint8_t dest = 0;
};

// `REX.W 8B /r` from `[reg+disp]`, with disp equal to a vtable byte slot.
std::vector<SlotLoad> ScanSlotLoads(const Image& image, uint32_t slot) {
    std::vector<SlotLoad> out;
    const uint8_t* const end = image.text.end;
    for (const uint8_t* p = image.text.begin; Room(p, end, 7); ++p) {
        if ((p[0] & 0xF8) != 0x48 || p[1] != 0x8B) {
            continue;
        }
        const uint8_t modrm = p[2];
        const uint8_t mod = modrm >> 6;
        const uint8_t rm = modrm & 7;
        if ((mod != 1 && mod != 2) || rm == 4) {
            continue;
        }
        if (mod == 1 && !Room(p, end, 4)) {
            continue;
        }
        const int64_t disp =
            mod == 1 ? static_cast<int8_t>(p[3]) : ReadI32(p + 3);
        if (disp != static_cast<int64_t>(slot)) {
            continue;
        }
        SlotLoad load;
        load.at = p;
        load.dest = static_cast<uint8_t>(((modrm >> 3) & 7) |
                                         ((p[0] & 4) ? 8 : 0));
        out.push_back(load);
    }
    return out;
}

struct Site {
    const uint8_t* at = nullptr;
    bool regKind = false;  // the target was loaded into a register first
    uint8_t reg = 0;
};

// A virtual call to vtable slot `slot`: the memory form directly, and the
// register form when the slot was loaded into a register that is called before
// anything writes it.  A memory-form site is preferred when both scans find the
// same address, which is why the memory sites are emitted first.
std::vector<Site> CollectVcallSites(const Image& image, BodyLookup lookup,
                                    uint32_t slot) {
    std::vector<Site> out;
    for (const uint8_t* at : ScanMemoryCalls(image, slot)) {
        Site site;
        site.at = at;
        out.push_back(site);
    }
    for (const SlotLoad& load : ScanSlotLoads(image, slot)) {
        Body body;
        if (!BodyAt(lookup, load.at, body) || !BodyInText(image, body)) {
            continue;
        }
        std::vector<Insn> insns;
        std::string why;
        if (!DecodeFrom(image, body.begin, body.end, body.end, insns, why)) {
            continue;
        }
        const int li = IndexOf(insns, load.at);
        if (li < 0) {
            continue;
        }
        const Insn& x = insns[static_cast<size_t>(li)];
        if (!x.isMov || !x.rexW || x.opCount != 2 ||
            x.ops[0].kind != kOpReg || x.ops[0].reg != load.dest) {
            continue;
        }
        uint8_t base = 0;
        int64_t disp = 0;
        if (!MemField(x, 1, base, disp) || disp != static_cast<int64_t>(slot)) {
            continue;
        }
        const uint8_t* siteAt = nullptr;
        for (size_t k = static_cast<size_t>(li) + 1; k < insns.size(); ++k) {
            const Insn& c = insns[k];
            if (c.isCall) {
                if (c.callIndirect && c.opCount >= 1 &&
                    c.ops[0].kind == kOpReg && c.ops[0].reg == load.dest) {
                    siteAt = c.at;
                }
                break;
            }
            if (!c.known) {
                break;
            }
            if (WritesGpr(c, load.dest)) {
                break;
            }
        }
        if (siteAt == nullptr) {
            continue;
        }
        bool seen = false;
        for (const Site& known : out) {
            if (known.at == siteAt) {
                seen = true;
                break;
            }
        }
        if (seen) {
            continue;
        }
        Site site;
        site.at = siteAt;
        site.regKind = true;
        site.reg = load.dest;
        out.push_back(site);
    }
    return out;
}

// --- the class, from RTTI ---------------------------------------------------

bool ResolveRtti(const Image& image, const char* name, const uint8_t*& vtable,
                 std::string& error) {
    const std::string className = name;
    const size_t nameSize = std::strlen(name) + 1;
    const std::vector<const uint8_t*> names = FindInData(
        image, reinterpret_cast<const uint8_t*>(name), nameSize);
    if (names.size() != 1) {
        return Fail(error, "the image's data holds " +
                               std::to_string(names.size()) +
                               " occurrence(s) of \"" + className +
                               "\"; the class's name is not unique");
    }
    if (RvaOf(image, names[0]) < 0x10) {
        return Fail(error, "the name of " + className +
                               " is too near the image's start for a type "
                               "descriptor");
    }
    const uint8_t* const descriptor = names[0] - 0x10;
    if (ReadU64(descriptor + 8) != 0) {
        return Fail(error, "the type descriptor of " + className +
                               " has a non-zero spare qword");
    }
    const uint32_t descriptorRva =
        static_cast<uint32_t>(RvaOf(image, descriptor));

    uint8_t descriptorNeedle[4];
    PutU32(descriptorNeedle, descriptorRva);
    const std::vector<const uint8_t*> where =
        FindInData(image, descriptorNeedle, sizeof(descriptorNeedle));
    struct Col {
        const uint8_t* at = nullptr;
        uint32_t offset = 0;
    };
    std::vector<Col> cols;
    for (const uint8_t* hit : where) {
        const Region* const region = RegionAt(image, hit);
        if (region == nullptr ||
            static_cast<size_t>(hit - region->begin) < 0x0C) {
            continue;
        }
        const uint8_t* const col = hit - 0x0C;
        if (static_cast<size_t>(region->end - col) < 0x18) {
            continue;
        }
        if (ReadU32(col) != 1 ||
            ReadU32(col + 0x0C) != descriptorRva ||
            ReadU32(col + 0x14) != static_cast<uint32_t>(RvaOf(image, col))) {
            continue;
        }
        Col found;
        found.at = col;
        found.offset = ReadU32(col + 4);
        cols.push_back(found);
    }
    if (cols.size() != 1 || cols[0].offset != 0) {
        return Fail(error, "the type descriptor of " + className + " is named "
                           "by " + std::to_string(cols.size()) +
                           " complete object locator(s), not exactly one at "
                           "object offset 0");
    }

    uint8_t locatorNeedle[8];
    PutU64(locatorNeedle,
           static_cast<uint64_t>(reinterpret_cast<uintptr_t>(image.base)) +
               RvaOf(image, cols[0].at));
    const std::vector<const uint8_t*> locators =
        FindInData(image, locatorNeedle, sizeof(locatorNeedle));
    if (locators.size() != 1) {
        return Fail(error, "the primary locator of " + className + " is named "
                           "by " + std::to_string(locators.size()) +
                           " qword(s); the vtable's [-1] slot is not unique");
    }
    vtable = locators[0] + 8;
    if (RegionAt(image, vtable) == nullptr) {
        return Fail(error, "the primary vtable of " + className + " at rva " +
                               Hex(RvaOf(image, vtable)) +
                               " is not inside a data section");
    }
    return true;
}

// `REX.W 8D /r [rip+disp32]`: a lea of a vtable.
bool RipLeaShape(const uint8_t* p, const uint8_t* end, const uint8_t*& target) {
    if (!Room(p, end, 7) || (p[0] & 0xF8) != 0x48 || p[1] != 0x8D ||
        (p[2] & 0xC7) != 0x05) {
        return false;
    }
    target = Add(p + 7, ReadI32(p + 3));
    return true;
}

struct CtorCandidate {
    const uint8_t* lea = nullptr;
    Body body;
    const uint8_t* store = nullptr;
};

struct Chain {
    const uint8_t* vtable = nullptr;
    const uint8_t* constructor = nullptr;  // body begin
    const uint8_t* ctorLea = nullptr;
    const uint8_t* factory = nullptr;  // body begin
    size_t size = 0;
};

// The lea sites that name `vtable` and load it into a register that the same
// constructor stores to memory.  The second candidate is the deleting
// destructor, whose body never has the factory tail jump.
std::vector<CtorCandidate> FindCtorCandidates(const Image& image,
                                              BodyLookup lookup,
                                              const uint8_t* vtable) {
    std::vector<CtorCandidate> out;
    const uint8_t* const end = image.text.end;
    for (const uint8_t* p = image.text.begin; Room(p, end, 7); ++p) {
        const uint8_t* target = nullptr;
        if (!RipLeaShape(p, end, target) || target != vtable) {
            continue;
        }
        Body body;
        if (!BodyAt(lookup, p, body) || !BodyInText(image, body)) {
            continue;
        }
        const uint8_t* limit = Add(p, 0x20);
        if (limit > body.end) {
            limit = body.end;
        }
        std::vector<Insn> insns;
        std::string why;
        if (!DecodeFrom(image, p, limit, body.end, insns, why) ||
            insns.size() < 2) {
            continue;
        }
        const Insn& lea = insns[0];
        if (!lea.isLea || lea.opCount != 2 || lea.ops[0].kind != kOpReg ||
            lea.ops[1].kind != kOpMem || lea.ops[1].mem.base != kMemRip ||
            MemTarget(lea, lea.ops[1]) != vtable) {
            continue;
        }
        const uint8_t dest = lea.ops[0].reg;
        const uint8_t width = lea.ops[0].width;
        const uint8_t* store = nullptr;
        for (size_t k = 1; k < insns.size(); ++k) {
            const Insn& x = insns[k];
            if (x.isMov && x.opCount == 2 && x.ops[0].kind == kOpMem &&
                x.ops[1].kind == kOpReg && x.ops[1].reg == dest &&
                x.ops[1].width == width) {
                store = x.at;
                break;
            }
        }
        if (store == nullptr) {
            continue;
        }
        CtorCandidate candidate;
        candidate.lea = p;
        candidate.body = body;
        candidate.store = store;
        out.push_back(candidate);
    }
    return out;
}

// A class's vtable, constructor, factory and size.  The factory is the unique
// body that tail-jumps to the constructor; the size is its single `mov ecx,
// imm32`.  Both are held to exactly one, because "the first plausible" is how a
// deleting destructor becomes a constructor.
bool ClassChain(const Image& image, BodyLookup lookup, const char* name,
                Chain& out, std::string& error) {
    const uint8_t* vtable = nullptr;
    if (!ResolveRtti(image, name, vtable, error)) {
        return false;
    }
    const std::vector<CtorCandidate> candidates =
        FindCtorCandidates(image, lookup, vtable);

    const CtorCandidate* chosen = nullptr;
    std::vector<const uint8_t*> sites;
    int withSites = 0;
    for (const CtorCandidate& candidate : candidates) {
        std::vector<const uint8_t*> found =
            ScanDirect(image, 0xE9, candidate.body.begin);
        if (!found.empty()) {
            ++withSites;
            chosen = &candidate;
            sites = found;
        }
    }
    if (withSites != 1) {
        return Fail(error, std::to_string(withSites) + " constructor "
                           "candidate(s) of " + name +
                           " are the target of a factory tail jump; expected "
                           "one");
    }
    if (sites.size() != 1) {
        return Fail(error, std::to_string(sites.size()) + " factory tail "
                           "jump(s) name the constructor of " + name +
                           " at rva " + Hex(RvaOf(image, chosen->body.begin)) +
                           "; expected one");
    }
    Body factory;
    if (!BodyAt(lookup, sites[0], factory) || !BodyInText(image, factory)) {
        return Fail(error, "the factory of " + std::string(name) +
                               " has no function body in .text");
    }
    std::vector<Insn> insns;
    std::string why;
    if (!DecodeFrom(image, factory.begin, factory.end, factory.end, insns,
                    why)) {
        return Fail(error, why);
    }
    size_t count = 0;
    int64_t size = 0;
    for (const Insn& x : insns) {
        if (x.isMov && x.opCount == 2 && x.ops[0].kind == kOpReg &&
            x.ops[0].reg == kRcx && x.ops[1].kind == kOpImm &&
            x.ops[1].immSize >= 4) {
            ++count;
            size = x.ops[1].imm;
        }
    }
    if (count != 1) {
        return Fail(error, std::to_string(count) + " `mov ecx, imm32` in the "
                           "factory of " + name + "; the class size is not "
                           "unique");
    }
    if (size <= 0 || size > 0x10000000) {
        return Fail(error, "the factory of " + std::string(name) +
                               " passes " + Hex(static_cast<uint64_t>(size)) +
                               " to the allocator, which is not a class size");
    }
    out.vtable = vtable;
    out.constructor = chosen->body.begin;
    out.ctorLea = chosen->lea;
    out.factory = factory.begin;
    out.size = static_cast<size_t>(size);
    return true;
}

// The two classes that can be the second arm, tried without failing the check:
// an image carries RTTI for one of them and not the other.
bool TryClassChain(const Image& image, BodyLookup lookup, const char* name,
                   Chain& out) {
    std::string ignored;
    return ClassChain(image, lookup, name, out, ignored);
}

// --- the rules --------------------------------------------------------------

bool Contains(const std::vector<const uint8_t*>& values,
              const uint8_t* value) {
    return std::find(values.begin(), values.end(), value) != values.end();
}

bool AddUnique(std::vector<int64_t>& values, int64_t value) {
    if (std::find(values.begin(), values.end(), value) != values.end()) {
        return false;
    }
    values.push_back(value);
    return true;
}

// E.  `CreateDevice` on `[this+m_d3d]`, with the device pointer as the fifth
// argument.  Exactly one pair may exist.
bool ResolveD3dDevice(const Image& image, BodyLookup lookup,
                      const std::vector<Site>& sites, size_t& d3d,
                      size_t& device, std::string& error) {
    std::vector<std::pair<int64_t, int64_t>> pairs;
    for (const Site& site : sites) {
        std::vector<Insn> insns;
        Body body;
        std::string why;
        if (!DecodeWindow(image, lookup, site.at, 8, insns, body, why)) {
            continue;
        }
        const int i = IndexOf(insns, site.at);
        if (i < 0) {
            continue;
        }
        uint8_t base = 0;
        int64_t disp = 0;
        if (!ReceiverOf(insns, static_cast<size_t>(i), site.regKind, base,
                        disp) ||
            IsStack(base)) {
            continue;
        }
        const int reg = StackStoreReg(insns, static_cast<size_t>(i), 0x30);
        if (reg < 0) {
            continue;
        }
        Value value;
        if (!ResolveValue(insns, static_cast<size_t>(i),
                          static_cast<uint8_t>(reg), value)) {
            continue;
        }
        if (value.kind != Value::kLea || value.base != base ||
            value.disp - disp != static_cast<int64_t>(kD3dDeviceFromD3d)) {
            continue;
        }
        const std::pair<int64_t, int64_t> pair(disp, value.disp);
        if (std::find(pairs.begin(), pairs.end(), pair) == pairs.end()) {
            pairs.push_back(pair);
        }
    }
    if (pairs.size() != 1) {
        return Fail(error, std::to_string(pairs.size()) +
                               " (m_d3d, m_d3dDevice) pair(s) of a CreateDevice "
                               "call whose fifth argument is the device "
                               "pointer; expected one");
    }
    if (pairs[0].first <= 0 || pairs[0].second <= 0) {
        return Fail(error, "the CreateDevice pair is not after the object's "
                           "vptr");
    }
    d3d = static_cast<size_t>(pairs[0].first);
    device = static_cast<size_t>(pairs[0].second);
    return true;
}

// D.  `GetDeviceCaps` with `r9 = [this+m_d3dCaps]`.  The strict shape is used
// when it decides; when the compiler split the vtable load and the call across
// a branch (build-1), the fallback takes the `lea r9,[this+C]` that feeds the
// call and requires C to be the pair the strict shape measures.
bool ResolveCaps(const Image& image, BodyLookup lookup,
                 const std::vector<Site>& sites, size_t d3d, size_t& caps,
                 std::string& error) {
    std::vector<std::pair<int64_t, int64_t>> pairs;
    std::vector<int64_t> fallbacks;
    for (const Site& site : sites) {
        std::vector<Insn> insns;
        Body body;
        std::string why;
        if (!DecodeWindow(image, lookup, site.at, 8, insns, body, why)) {
            continue;
        }
        const int i = IndexOf(insns, site.at);
        if (i < 0) {
            continue;
        }
        uint8_t base = 0;
        int64_t disp = 0;
        const bool haveReceiver = ReceiverOf(
            insns, static_cast<size_t>(i), site.regKind, base, disp);
        Value value;
        const bool haveValue = ResolveValue(
            insns, static_cast<size_t>(i), kR9, value);

        if (haveReceiver && !IsStack(base)) {
            if (haveValue && value.kind == Value::kLea &&
                value.base == base &&
                value.disp - disp ==
                    static_cast<int64_t>(kCapsFromD3d)) {
                const std::pair<int64_t, int64_t> pair(disp, value.disp);
                if (std::find(pairs.begin(), pairs.end(), pair) ==
                    pairs.end()) {
                    pairs.push_back(pair);
                }
            }
            continue;
        }
        if (!haveValue || value.kind != Value::kLea) {
            continue;
        }
        bool isThis = value.base == kRcx;
        for (const Insn& x : insns) {
            if (x.isMov && x.opCount == 2 && x.ops[0].kind == kOpReg &&
                x.ops[1].kind == kOpReg && x.ops[1].reg == kRcx &&
                x.ops[0].reg == value.base) {
                isThis = true;
                break;
            }
        }
        if (!isThis) {
            continue;
        }
        bool r8one = false;
        const size_t lo = static_cast<size_t>(i) > 10
                              ? static_cast<size_t>(i) - 10
                              : 0;
        for (size_t k = lo; k <= static_cast<size_t>(i) &&
                             k < insns.size(); ++k) {
            const Insn& x = insns[k];
            if (x.isMov && x.opCount == 2 && x.ops[0].kind == kOpReg &&
                x.ops[0].reg == kR8 && x.ops[1].kind == kOpImm &&
                x.ops[1].imm == 1) {
                r8one = true;
                break;
            }
        }
        if (!r8one) {
            continue;
        }
        AddUnique(fallbacks, value.disp);
    }

    const int64_t expected = static_cast<int64_t>(d3d) + kCapsFromD3d;
    if (!pairs.empty()) {
        if (pairs.size() != 1) {
            return Fail(error, std::to_string(pairs.size()) +
                                   " GetDeviceCaps (m_d3d, m_d3dCaps) pair(s); "
                                   "expected one");
        }
        if (pairs[0].first != static_cast<int64_t>(d3d) ||
            pairs[0].second != expected) {
            return Fail(error, "the GetDeviceCaps pair at +" +
                                   Hex(static_cast<uint64_t>(pairs[0].first)) +
                                   "/+" +
                                   Hex(static_cast<uint64_t>(
                                       pairs[0].second)) +
                                   " disagrees with m_d3d at +" +
                                   Hex(d3d));
        }
        caps = static_cast<size_t>(pairs[0].second);
        return true;
    }
    if (fallbacks.size() != 1 || fallbacks[0] != expected) {
        return Fail(error, std::to_string(fallbacks.size()) +
                               " GetDeviceCaps fallback field(s); expected "
                               "m_d3d + 0x10");
    }
    caps = static_cast<size_t>(expected);
    return true;
}

// F.  `GetRenderTarget` / `GetDepthStencilSurface` on `[this+m_d3dDevice]`.
bool ResolveSurface(const Image& image, BodyLookup lookup,
                    const std::vector<Site>& sites, size_t device,
                    uint8_t outReg, size_t& cell, std::string& error,
                    const char* what) {
    std::vector<int64_t> cells;
    for (const Site& site : sites) {
        std::vector<Insn> insns;
        Body body;
        std::string why;
        if (!DecodeWindow(image, lookup, site.at, 8, insns, body, why)) {
            continue;
        }
        const int i = IndexOf(insns, site.at);
        if (i < 0) {
            continue;
        }
        uint8_t base = 0;
        int64_t disp = 0;
        if (!ReceiverOf(insns, static_cast<size_t>(i), site.regKind, base,
                        disp) ||
            disp != static_cast<int64_t>(device)) {
            continue;
        }
        Value value;
        if (!ResolveValue(insns, static_cast<size_t>(i), outReg, value)) {
            continue;
        }
        if (value.kind != Value::kLea || value.base != base) {
            continue;
        }
        AddUnique(cells, value.disp);
    }
    if (cells.size() != 1) {
        return Fail(error, std::to_string(cells.size()) + " " + what +
                               " cell(s); expected one");
    }
    if (cells[0] <= 0) {
        return Fail(error, std::string("the ") + what +
                               " cell is not after the object's vptr");
    }
    cell = static_cast<size_t>(cells[0]);
    return true;
}

// G.  `SetViewport` / `SetScissorRect`, followed within four instructions by a
// zero store to `[this+X]`.  The source may be an immediate zero or a register
// the body zeroed earlier, so the register is resolved backwards.
bool ResolveDirty(const Image& image, BodyLookup lookup,
                  const std::vector<Site>& sites, size_t device, size_t& field,
                  std::string& error, const char* what) {
    std::vector<int64_t> cells;
    for (const Site& site : sites) {
        std::vector<Insn> insns;
        Body body;
        std::string why;
        if (!DecodeWindow(image, lookup, site.at, 0x10, insns, body, why)) {
            continue;
        }
        const int i = IndexOf(insns, site.at);
        if (i < 0) {
            continue;
        }
        uint8_t base = 0;
        int64_t disp = 0;
        if (!ReceiverOf(insns, static_cast<size_t>(i), site.regKind, base,
                        disp) ||
            disp != static_cast<int64_t>(device)) {
            continue;
        }
        const uint8_t* const after =
            Add(insns[static_cast<size_t>(i)].at,
                static_cast<int64_t>(insns[static_cast<size_t>(i)].length));
        std::vector<Insn> next;
        if (!DecodeFrom(image, after, Add(after, 0x14), body.end, next, why)) {
            continue;
        }
        bool hit = false;
        int64_t value = 0;
        for (size_t k = 0; k < next.size() && k < 4; ++k) {
            const Insn& x = next[k];
            if (x.isCall || x.isJmp || x.isRet || x.isJcc) {
                break;
            }
            if (!x.isMov || x.opCount != 2) {
                continue;
            }
            uint8_t storeBase = 0;
            int64_t storeDisp = 0;
            if (!MemField(x, 0, storeBase, storeDisp) ||
                storeBase != base) {
                continue;
            }
            if (x.ops[1].kind == kOpImm && x.ops[1].imm == 0) {
                hit = true;
                value = storeDisp;
            } else if (x.ops[1].kind == kOpReg) {
                Value zero;
                if (ResolveValue(insns, static_cast<size_t>(i) + 1,
                                 x.ops[1].reg, zero) &&
                    zero.kind == Value::kZero) {
                    hit = true;
                    value = storeDisp;
                }
            }
            if (hit) {
                break;
            }
        }
        if (hit) {
            AddUnique(cells, value);
        }
    }
    if (cells.size() != 1) {
        return Fail(error, std::to_string(cells.size()) + " " + what +
                               " dirty-flag field(s); expected one");
    }
    if (cells[0] <= 0) {
        return Fail(error, std::string("the ") + what +
                               " dirty flag is not after the object's vptr");
    }
    field = static_cast<size_t>(cells[0]);
    return true;
}

// A leaf whose whole body is `lea rax,[rcx+D]; ret`, and D.
bool LeafDisp(const Image& image, const uint8_t* target, int64_t& disp) {
    if (!InText(image, target, 1)) {
        return false;
    }
    std::vector<Insn> insns;
    std::string why;
    const uint8_t* const end = Add(target, 0x10);
    if (!DecodeFrom(image, target, end, end, insns, why) ||
        insns.size() < 2) {
        return false;
    }
    if (!insns[0].isLea || !insns[1].isRet) {
        return false;
    }
    const Insn& lea = insns[0];
    uint8_t base = 0;
    int64_t d = 0;
    if (!MemField(lea, 1, base, d) || base != kRcx || d == 0) {
        return false;
    }
    if (lea.opCount != 2 || lea.ops[0].kind != kOpReg ||
        lea.ops[0].reg != kRax) {
        return false;
    }
    disp = d;
    return true;
}

// The raw shape of the leaf: `48 8d 41 d8 c3` or `48 8d 81 d32 c3`.
bool LeafHits(const Image& image, int64_t disp) {
    const uint8_t* const end = image.text.end;
    if (disp >= -0x80 && disp < 0x80) {
        const uint8_t pattern[5] = {0x48, 0x8D, 0x41,
                                    static_cast<uint8_t>(disp), 0xC3};
        for (const uint8_t* p = image.text.begin; Room(p, end, 5); ++p) {
            if (std::memcmp(p, pattern, sizeof(pattern)) == 0) {
                return true;
            }
        }
    }
    uint8_t pattern[8] = {0x48, 0x8D, 0x81, 0, 0, 0, 0, 0xC3};
    PutU32(pattern + 3, static_cast<uint32_t>(disp));
    for (const uint8_t* p = image.text.begin; Room(p, end, 8); ++p) {
        if (std::memcmp(p, pattern, sizeof(pattern)) == 0) {
            return true;
        }
    }
    return false;
}

// H.  The viewport body's `lea rax,[rcx+D]; ret` leaf names the window rect;
// the default window is sixteen bytes before it and has a leaf of its own.
bool ResolveWindow(const Image& image, BodyLookup lookup,
                   const std::vector<Site>& sites, size_t viewportDirty,
                   size_t& cur, size_t& def, std::string& error) {
    std::vector<int64_t> disps;
    for (const Site& site : sites) {
        Body body;
        if (!BodyAt(lookup, site.at, body) || !BodyInText(image, body)) {
            continue;
        }
        std::vector<Insn> insns;
        std::string why;
        if (!DecodeFrom(image, body.begin, body.end, body.end, insns, why)) {
            continue;
        }
        bool hasDirty = false;
        for (const Insn& x : insns) {
            if (x.isMov && x.opCount == 2 && x.ops[0].kind == kOpMem &&
                x.ops[0].mem.disp ==
                    static_cast<int64_t>(viewportDirty)) {
                hasDirty = true;
                break;
            }
        }
        if (!hasDirty) {
            continue;
        }
        for (const Insn& x : insns) {
            if (!x.isCall || !x.callDirect) {
                continue;
            }
            int64_t d = 0;
            if (LeafDisp(image, x.directTarget, d)) {
                AddUnique(disps, d);
            }
        }
    }
    if (disps.size() != 1) {
        return Fail(error, std::to_string(disps.size()) +
                               " window-rect leaf displacement(s) in the "
                               "viewport body; expected one");
    }
    const int64_t current = disps[0];
    const int64_t defaultRect = current - 0x10;
    if (current <= 0 || defaultRect <= 0) {
        return Fail(error, "the window rect leaf names +" +
                               Hex(static_cast<uint64_t>(current)) +
                               ", which leaves no default rect before it");
    }
    if (!LeafHits(image, defaultRect)) {
        return Fail(error, "the default window rect at +" +
                               Hex(static_cast<uint64_t>(defaultRect)) +
                               " has no `lea rax,[rcx+D]; ret` leaf");
    }
    cur = static_cast<size_t>(current);
    def = static_cast<size_t>(defaultRect);
    return true;
}

// --- C: the singleton and the switch ----------------------------------------

struct CreateHit {
    Body body;
    const uint8_t* cell = nullptr;
    const uint8_t* store = nullptr;
    std::vector<Insn> insns;
};

bool FindCreateGxDevice(const Image& image, BodyLookup lookup,
                        const uint8_t* factory,
                        std::vector<CreateHit>& found, std::string& error) {
    found.clear();
    for (const uint8_t* site : ScanDirect(image, 0xE8, factory)) {
        Body body;
        if (!BodyAt(lookup, site, body) || !BodyInText(image, body)) {
            continue;
        }
        std::vector<Insn> insns;
        std::string why;
        if (!DecodeFrom(image, body.begin, body.end, body.end, insns, why)) {
            continue;
        }
        for (const Insn& x : insns) {
            if (!x.isMov || !x.rexW || x.opCount != 2 ||
                x.length != 7 || x.ops[0].kind != kOpMem ||
                x.ops[0].mem.base != kMemRip || x.ops[0].mem.index >= 0 ||
                x.ops[0].width != 8 || x.ops[1].kind != kOpReg ||
                x.ops[1].reg != kRax || x.ops[1].width != 8) {
                continue;
            }
            const uint8_t* const cell =
                Add(x.at, static_cast<int64_t>(x.length) + x.ops[0].mem.disp);
            if (!Writable(image, cell)) {
                continue;
            }
            CreateHit hit;
            hit.body = body;
            hit.cell = cell;
            hit.store = x.at;
            hit.insns = insns;
            found.push_back(hit);
        }
    }
    (void)error;
    return !found.empty();
}

}  // namespace

bool CheckIn(const Image& image, BodyLookup body, Targets& out,
             std::string& error) {
    if (body == nullptr) {
        return Fail(error, "no function lookup was supplied; the check cannot "
                           "bound a body");
    }

    // A/B: the class, its constructor and its factory.
    Chain d3d;
    if (!ClassChain(image, body, ".?AVCGxDeviceD3d@@", d3d, error)) {
        return false;
    }

    // The image carries RTTI for one of the two second classes.
    Chain d3d9ex;
    Chain d3d11;
    const bool haveEx = TryClassChain(image, body, ".?AVCGxDeviceD3d9Ex@@",
                                      d3d9ex);
    const bool have11 = TryClassChain(image, body, ".?AVCGxDeviceD3d11@@",
                                      d3d11);
    if (!haveEx && !have11) {
        return Fail(error, "the image carries no resolvable CGxDeviceD3d9Ex "
                           "or CGxDeviceD3d11 class");
    }

    // C: the switch that stores the singleton.
    std::vector<CreateHit> hits;
    std::string unused;
    FindCreateGxDevice(image, body, d3d.factory, hits, unused);
    if (hits.size() != 1) {
        return Fail(error, std::to_string(hits.size()) +
                               " caller(s) of the D3d factory store `rax` into "
                               "a writable cell; expected one");
    }
    const CreateHit& create = hits[0];

    struct Arm {
        const uint8_t* at = nullptr;
        const uint8_t* target = nullptr;
    };
    std::vector<Arm> arms;
    for (const Insn& x : create.insns) {
        if (x.isCall && x.callDirect) {
            Arm arm;
            arm.at = x.at;
            arm.target = x.directTarget;
            arms.push_back(arm);
        }
    }
    std::vector<const uint8_t*> armTargets;
    for (const Arm& arm : arms) {
        if (!Contains(armTargets, arm.target)) {
            armTargets.push_back(arm.target);
        }
    }
    if (arms.size() != 3 || armTargets.size() != 3) {
        return Fail(error, std::to_string(arms.size()) + " direct arm(s) with " +
                               std::to_string(armTargets.size()) +
                               " distinct target(s) in CreateGxDevice; "
                               "expected three and three");
    }
    if (!Contains(armTargets, d3d.factory)) {
        return Fail(error, "CreateGxDevice does not call the D3d factory");
    }
    for (const Arm& arm : arms) {
        if (arm.at >= create.store) {
            return Fail(error, "a CreateGxDevice arm at rva " +
                                   Hex(RvaOf(image, arm.at)) +
                                   " follows the singleton store");
        }
    }

    const Chain* second = nullptr;
    bool secondIsEx = false;
    int secondMatches = 0;
    if (haveEx && Contains(armTargets, d3d9ex.factory)) {
        second = &d3d9ex;
        secondIsEx = true;
        ++secondMatches;
    }
    if (have11 && Contains(armTargets, d3d11.factory)) {
        second = &d3d11;
        secondIsEx = false;
        ++secondMatches;
    }
    if (secondMatches != 1) {
        return Fail(error, std::to_string(secondMatches) +
                               " second device class(es) are among "
                               "CreateGxDevice's arms; expected one");
    }
    if (second->factory == d3d.factory || second->vtable == d3d.vtable ||
        second->size == d3d.size) {
        return Fail(error, "the second device class is not distinct from "
                           "CGxDeviceD3d");
    }

    // The two virtual calls CreateGxDevice makes on the device it built.
    const uint8_t* call1 = nullptr;
    const uint8_t* call2 = nullptr;
    int64_t slot1 = 0;
    int64_t slot2 = 0;
    int64_t base1 = kMemNone;
    int64_t base2 = kMemNone;
    int vcalls = 0;
    for (const Insn& x : create.insns) {
        if (!x.isCall || !x.callIndirect || x.opCount < 1 ||
            x.ops[0].kind != kOpMem) {
            continue;
        }
        ++vcalls;
        if (vcalls == 1) {
            call1 = x.at;
            base1 = x.ops[0].mem.base;
            slot1 = x.ops[0].mem.disp;
        } else if (vcalls == 2) {
            call2 = x.at;
            base2 = x.ops[0].mem.base;
            slot2 = x.ops[0].mem.disp;
        }
    }
    if (vcalls != 2) {
        return Fail(error, std::to_string(vcalls) +
                               " indirect memory call(s) in CreateGxDevice; "
                               "expected two");
    }
    if (call1 <= create.store || call2 <= create.store) {
        return Fail(error, "a CreateGxDevice virtual call precedes the "
                           "singleton store");
    }
    if (base1 < 0 || base1 != base2) {
        return Fail(error, "the two CreateGxDevice virtual calls do not share "
                           "a base register");
    }
    if (slot1 - slot2 != 0x10 || slot1 <= slot2) {
        return Fail(error, "the two CreateGxDevice virtual slots are +" +
                               Hex(static_cast<uint64_t>(slot1)) + " and +" +
                               Hex(static_cast<uint64_t>(slot2)) +
                               ", not 0x10 apart with the higher first");
    }

    // E: the IDirect3D9 and IDirect3DDevice9 pointers.
    size_t d3dOffset = 0;
    size_t deviceOffset = 0;
    if (!ResolveD3dDevice(image, body,
                          CollectVcallSites(image, body, kCreateDevice),
                          d3dOffset, deviceOffset, error)) {
        return false;
    }

    // D: the D3DCAPS9 block.
    size_t capsOffset = 0;
    if (!ResolveCaps(image, body, CollectVcallSites(image, body, kGetDeviceCaps),
                     d3dOffset, capsOffset, error)) {
        return false;
    }

    // F: the two default surfaces.
    size_t colorOffset = 0;
    size_t depthOffset = 0;
    if (!ResolveSurface(image, body,
                        CollectVcallSites(image, body, kGetRenderTarget),
                        deviceOffset, kR8, colorOffset, error,
                        "render-target") ||
        !ResolveSurface(image, body,
                        CollectVcallSites(image, body,
                                          kGetDepthStencilSurface),
                        deviceOffset, kRdx, depthOffset, error,
                        "depth-stencil")) {
        return false;
    }

    // G: the two dirty flags, and the viewport body those two calls live in.
    const std::vector<Site> viewportSites =
        CollectVcallSites(image, body, kSetViewport);
    size_t viewportOffset = 0;
    size_t scissorOffset = 0;
    if (!ResolveDirty(image, body, viewportSites, deviceOffset, viewportOffset,
                      error, "viewport") ||
        !ResolveDirty(image, body,
                      CollectVcallSites(image, body, kSetScissorRect),
                      deviceOffset, scissorOffset, error, "scissor")) {
        return false;
    }

    // H: the window rect.
    size_t curOffset = 0;
    size_t defOffset = 0;
    if (!ResolveWindow(image, body, viewportSites, viewportOffset, curOffset,
                       defOffset, error)) {
        return false;
    }

    // --- the relations ------------------------------------------------------
    const int64_t offsets[9] = {
        static_cast<int64_t>(d3dOffset),    static_cast<int64_t>(deviceOffset),
        static_cast<int64_t>(capsOffset),   static_cast<int64_t>(colorOffset),
        static_cast<int64_t>(depthOffset),  static_cast<int64_t>(viewportOffset),
        static_cast<int64_t>(scissorOffset), static_cast<int64_t>(curOffset),
        static_cast<int64_t>(defOffset),
    };
    for (size_t i = 0; i < 9; ++i) {
        if (offsets[i] <= 0 ||
            static_cast<uint64_t>(offsets[i]) >=
                static_cast<uint64_t>(d3d.size)) {
            return Fail(error, "a device field at +" +
                                   Hex(static_cast<uint64_t>(offsets[i])) +
                                   " is not inside the class size 0x" +
                                   Hex(d3d.size).substr(2));
        }
        for (size_t j = i + 1; j < 9; ++j) {
            if (offsets[i] == offsets[j]) {
                return Fail(error, "two device fields share the offset +" +
                                       Hex(static_cast<uint64_t>(offsets[i])));
            }
        }
    }
    if (deviceOffset - d3dOffset != kD3dDeviceFromD3d) {
        return Fail(error, "m_d3dDevice is not m_d3d + 0x8");
    }
    if (capsOffset - d3dOffset != kCapsFromD3d) {
        return Fail(error, "m_d3dCaps is not m_d3d + 0x10");
    }
    if (depthOffset - colorOffset != kDepthFromColor) {
        return Fail(error, "the depth surface is not the colour surface + 0x8");
    }
    if (scissorOffset - viewportOffset != kScissorFromViewport) {
        return Fail(error, "the scissor dirty flag is not the viewport dirty "
                           "flag + 0x15c8");
    }
    if (curOffset - defOffset != kDefWindowFromCurWindow) {
        return Fail(error, "the default window rect is not the current window "
                           "rect - 0x10");
    }
    if (colorOffset <= capsOffset || depthOffset <= capsOffset) {
        return Fail(error, "a default surface does not follow the caps block");
    }
    if (viewportOffset >= d3dOffset || scissorOffset >= d3dOffset ||
        curOffset >= d3dOffset || defOffset >= d3dOffset) {
        return Fail(error, "an inherited CGxDevice field does not precede "
                           "m_d3d");
    }

    Targets t;
    t.cell = Mutable(create.cell);
    t.d3dVtable = Mutable(d3d.vtable);
    t.constructor = Mutable(d3d.constructor);
    t.factory = Mutable(d3d.factory);
    t.classSize = d3d.size;
    t.secondVtable = Mutable(second->vtable);
    t.secondConstructor = Mutable(second->constructor);
    t.secondFactory = Mutable(second->factory);
    t.secondClassSize = second->size;
    t.secondIsD3d9Ex = secondIsEx;
    t.createGxDevice = Mutable(create.body.begin);
    t.createCall1 = Mutable(call1);
    t.createCall2 = Mutable(call2);
    t.createSlot1 = static_cast<size_t>(slot1);
    t.createSlot2 = static_cast<size_t>(slot2);
    t.d3d = d3dOffset;
    t.d3dDevice = deviceOffset;
    t.caps = capsOffset;
    t.colorSurface = colorOffset;
    t.depthSurface = depthOffset;
    t.viewportDirty = viewportOffset;
    t.scissorDirty = scissorOffset;
    t.curWindow = curOffset;
    t.defWindow = defOffset;
    out = t;
    return true;
}

namespace {

Targets g_targets;
bool g_ready = false;

bool BodyFromPdata(const uint8_t* at, Body& out) {
    image::Extent extent;
    if (!image::FunctionExtent(at, extent)) {
        return false;
    }
    out.begin = extent.begin;
    out.end = extent.end;
    return true;
}

}  // namespace

bool Resolve(std::string& error) {
    g_targets = Targets{};
    g_ready = false;

    const uint8_t* const base = image::Base();
    const IMAGE_NT_HEADERS* const nt = image::NtHeaders();
    if (base == nullptr || nt == nullptr) {
        error = "the host module is not a PE image";
        return false;
    }
    const uint8_t* const limit = base + nt->OptionalHeader.SizeOfImage;

    Image image;
    image.base = base;
    std::vector<Region> data;
    bool haveText = false;
    const IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
    for (unsigned i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++sec) {
        const uint8_t* const start = base + sec->VirtualAddress;
        if (start < base || start >= limit) {
            continue;
        }
        size_t span = sec->Misc.VirtualSize;
        if (sec->SizeOfRawData > span) {
            span = sec->SizeOfRawData;
        }
        const size_t room = static_cast<size_t>(limit - start);
        if (span > room) {
            span = room;
        }
        if (span == 0) {
            continue;
        }
        Region region;
        region.begin = start;
        region.end = start + span;
        region.writable = (sec->Characteristics & IMAGE_SCN_MEM_WRITE) != 0;
        if ((sec->Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0) {
            if (!haveText) {
                image.text = region;
                haveText = true;
            }
            continue;
        }
        data.push_back(region);
    }
    if (!haveText || data.empty()) {
        error = "the host module has no executable section or no data section";
        return false;
    }
    image.data = data.data();
    image.dataCount = data.size();

    Targets t;
    if (!CheckIn(image, BodyFromPdata, t, error)) {
        return false;
    }

    g_targets = t;
    g_ready = true;

    wslog::Info(
        "deviceapi: d3d vtable %p (ctor %p, factory %p, size 0x%zx), second "
        "%s vtable %p (ctor %p, factory %p, size 0x%zx); CreateGxDevice %p, "
        "cell %p, slots +0x%zx/+0x%zx at %p/%p; m_d3d +0x%zx, m_d3dDevice "
        "+0x%zx, m_d3dCaps +0x%zx, colour +0x%zx, depth +0x%zx, viewport_dirty "
        "+0x%zx, scissor_dirty +0x%zx, cur_window +0x%zx, def_window +0x%zx",
        static_cast<void*>(t.d3dVtable), static_cast<void*>(t.constructor),
        static_cast<void*>(t.factory), t.classSize,
        t.secondIsD3d9Ex ? "CGxDeviceD3d9Ex" : "CGxDeviceD3d11",
        static_cast<void*>(t.secondVtable),
        static_cast<void*>(t.secondConstructor),
        static_cast<void*>(t.secondFactory), t.secondClassSize,
        static_cast<void*>(t.createGxDevice), static_cast<void*>(t.cell),
        t.createSlot1, t.createSlot2, static_cast<void*>(t.createCall1),
        static_cast<void*>(t.createCall2), t.d3d, t.d3dDevice, t.caps,
        t.colorSurface, t.depthSurface, t.viewportDirty, t.scissorDirty,
        t.curWindow, t.defWindow);
    return true;
}

bool Ready() { return g_ready; }

const Targets& Get() { return g_targets; }

}  // namespace deviceapi
