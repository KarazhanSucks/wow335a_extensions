// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// The frame geometry and the nameplate reposition pass, derived from the
// client's own bytes.  the design notes is the measurement and
// `the analysis scripts` is the re-derivation.
//
// frame_api.h says what the two halves are.  This file is the derivation, and
// the reason it starts from a string is that the reposition has no unique
// starting point of its own: nothing in its first thirty bytes distinguishes it
// from any other function that walks a list and reads a CVar.  The CVar's name
// is a unique string in the image's data, the registration block that names it
// stores the returned `CVar*` in exactly one writable cell, and exactly one
// function in `.text` loads that cell.  That is the route:
//
//   a unique `lea` of "nameplateAllowOverlap"
//     -> the first call after it, which registers the CVar
//     -> the `mov [rip+cell], rax` after that call
//     -> the unique `mov r64, [rip+cell]` in `.text`
//     -> that function's `.pdata` extent, which is the reposition
//
// The load's destination register is not part of the identity: it is rax on
// the five early releases and rcx on the two later ones, and either way the
// CVar compare that follows reads the register the load filled.
//
// Everything else is read out of that function's body: the list link, the
// position, the subobject's `lea`, the CVar's int field, the depth subtraction,
// and the three calls plus the tail jump.  The calls are *classified by their
// own prologues*, not by the order the call site makes them in and not by the
// registers it uses -- a callee that moved would still be found, and a call to
// anything else refuses.  The tail jump is the one shape a raw byte scan cannot
// take at face value: on all five early releases an `E9` byte sits inside the
// CVar load's displacement near the function's start, which is why a candidate
// is accepted only when its target is outside the body and inside `.text`, and
// the one that survives must begin with ResizePending's prologue.
//
// **The body has two spellings, and they differ in where the walk lives.**  On
// the five early releases the reposition walks the nameplate list inline:
// `mov rax, [P+next]; test al, 1`, and that walk names the plate.  The later
// compiler lifted the step into a leaf of its own --
// `mov rax, [rcx+8]; mov ecx, 0; test al, 1; cmovne rax, rcx; ret` -- and the
// reposition calls two helpers (first plate, next plate) that reach the leaf
// by tail jump.  In that spelling the walk shape count is zero, the plate is
// the base of the body's two `movsd` position loads, every call is either one
// of the three measured callees or a walker that reaches the leaf, and the
// frame-side link displacement is not spelled in the body at all -- so
// `nextOffset` stays zero there and the log says so.
//
// The geometry comes from the other end: the `CLayoutFrame` base subobject's
// vtable, which `nameplateapi` found through RTTI and whose offset it measured
// in the constructor.  Its slot 5 (setLayoutScale) and slot 6 (setLayoutDepth)
// read the field they change, slots 7 and 8 (width and height) store theirs,
// slots 10 and 11 are the two getters that read them back, and the flags dword
// is the one dword slot 7 both reads and writes -- or, in the later spelling,
// the one dword both slots clear with a single `and [rcx+disp], imm`.  The
// check requires the getters to agree with the setters and the five fields to
// be distinct, and it does not take the vtable on trust: every slot it uses
// must land in `.text`.
//
// A note on what is *not* required to have a `.pdata` entry.  The reposition
// and SetFrameLevel are found by extent and would be meaningless without one;
// the leaves -- SetPoint, SetFrameDepth, SmartScreenRectPositionFrame,
// ResizePending and the six geometry slots -- are read through short bounded
// windows when the exception directory has nothing to say, because a leaf has
// no unwind info and requiring one would refuse the client for being compiled
// rather than for being wrong.  Every window is a *check* on the first few
// instructions, and each is stated where it is used.

#include "client/frame_api.h"

#include "client/cvar_api.h"
#include "client/image.h"
#include "client/nameplate_api.h"
#include "log.h"

#include <cstring>
#include <string>
#include <vector>

#include <windows.h>

namespace frameapi {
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

// Host addresses, as integers.  The plugin never prints a VA and never compares
// one against a constant; these are for arithmetic inside one process, and the
// printed form is always an offset from the module base.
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
    return static_cast<uint64_t>(p[0]) |
           static_cast<uint64_t>(p[1]) << 8 |
           static_cast<uint64_t>(p[2]) << 16 |
           static_cast<uint64_t>(p[3]) << 24 |
           static_cast<uint64_t>(p[4]) << 32 |
           static_cast<uint64_t>(p[5]) << 40 |
           static_cast<uint64_t>(p[6]) << 48 |
           static_cast<uint64_t>(p[7]) << 56;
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

// --- the opcode shapes ------------------------------------------------------
//
// Each is a fixed run of bytes with the fields the check needs decoded out of
// it.  They are read *inside* whole functions and in short windows, so one can
// be found inside a longer instruction; the counters that use them are what
// decides whether that matters, and the two tail-jump shapes are the only ones
// that also validate their target.

// `REX.W 8D /r [rip+disp32]`: a `lea` of a host address.  The reg field is
// returned because the registration's `lea` names the CVar string in rax.
struct RipRef {
    const uint8_t* target = nullptr;
    uint8_t reg = 0;
};

bool RipShape(const uint8_t* p, const uint8_t* end, uint8_t opcode,
              RipRef& out) {
    if (!Room(p, end, 7) || (p[0] & 0xF8) != 0x48 || p[1] != opcode ||
        (p[2] & 0xC7) != 0x05) {
        return false;
    }
    out.target = Add(p + 7, ReadI32(p + 3));
    out.reg = static_cast<uint8_t>(((p[2] >> 3) & 7) | ((p[0] & 4) ? 8 : 0));
    return true;
}

// `test <low byte of reg>, 1`, the list walk's sentinel test.  Two encodings
// appear across the nine images:
//
//   A8 01                   test al, 1          the AL short form
//   F6 C0+reg 01            test al..dil, 1     mod=11, /0
//   40/41 F6 C0+rm 01       test spl..r15b, 1   a REX prefix for the byte regs
//
// The register is the one the walk's `mov` filled, so it is compared rather than
// assumed: the early and later images load the link into rax and test al, while
// the self-compiled image loads it into rsi and tests sil.
bool TestLowByteShape(const uint8_t* p, const uint8_t* end, uint8_t reg) {
    if (reg == 0) {
        return Room(p, end, 2) && p[0] == 0xA8 && p[1] == 0x01;
    }
    const uint8_t rex = reg < 4 ? 0x00 : (reg < 8 ? 0x40 : 0x41);
    if (rex == 0x00) {
        return Room(p, end, 3) && p[0] == 0xF6 &&
               (p[1] & 0xF8) == 0xC0 && (p[1] & 7) == (reg & 7) && p[2] == 0x01;
    }
    return Room(p, end, 4) && p[0] == rex && p[1] == 0xF6 &&
           (p[2] & 0xF8) == 0xC0 && (p[2] & 7) == (reg & 7) && p[3] == 0x01;
}

// `mov r64, [P+disp32]`, then a low-byte test of what it loaded: the list walk.
// The sentinel is a field of the object rather than of its pointer, which is
// why the test is on the low byte and not on the pointer itself.
//
// Two layouts are accepted.  The other seven releases inline the walk:
// `mov rax, [P+disp]; test al, 1`, the test immediately after the load.  The
// self-compiled image interleaves one `mov r64, [rip+disp32]` between them --
// the reposition's CVar read, which the caller separately identifies by the
// cell it names -- and tests `sil`, so the walk's destination register is not
// pinned to rax either.  What is checked is that the interleaved load is a
// plain RIP-relative `mov` that does not write the register being tested, and
// that the test is of the byte that load filled.  No old check is deleted: the
// rax form still has to pass the original `test al, 1`.
bool WalkShape(const uint8_t* p, const uint8_t* end, uint8_t& base,
               int64_t& disp) {
    if (!Room(p, end, 9) || (p[0] & 0xFE) != 0x48 || p[1] != 0x8B) {
        return false;
    }
    const uint8_t modrm = p[2];
    if ((modrm >> 6) != 2) {
        return false;
    }
    const uint8_t rm = modrm & 7;
    if (rm == 4) {
        return false;  // a SIB byte, not a plain [base+disp32]
    }
    const uint8_t reg = static_cast<uint8_t>((modrm >> 3) & 7);
    if (reg == 0) {
        if (p[7] != 0xA8 || p[8] != 0x01) {
            return false;
        }
    } else {
        if (!Room(p, end, 18) || p[7] != 0x48 || p[8] != 0x8B ||
            (p[9] & 0xC7) != 0x05 || ((p[9] >> 3) & 7) == reg ||
            !TestLowByteShape(p + 14, end, reg)) {
            return false;
        }
    }
    disp = ReadI32(p + 3);
    base = static_cast<uint8_t>(rm | ((p[0] & 1) ? 8 : 0));
    return true;
}

// `cmp dword ptr [base+disp], r32`: the CVar's int field against the branch's
// working copy of zero.  On x64 the compiler picks a high register for the zero
// (r14d on every release measured), so a REX.R prefix is allowed; W, X and B
// are not, because the memory operand has to be the register the CVar load
// filled -- rax on the early releases, rcx on the later ones.  Only the eight
// low registers can be a modrm base without a SIB byte, so a wide `base`
// refuses rather than matching the wrong encoding.
bool CmpShape(const uint8_t* p, const uint8_t* end, uint8_t base,
              int64_t& disp) {
    size_t i = 0;
    if (base >= 8 || !Room(p, end, 3)) {
        return false;
    }
    if ((p[0] & 0xF0) == 0x40) {
        if ((p[0] & 0x0B) != 0) {
            return false;
        }
        i = 1;
    }
    if (!Room(p + i, end, 2) || p[i] != 0x39) {
        return false;
    }
    const uint8_t modrm = p[i + 1];
    if ((modrm & 7) != base) {
        return false;
    }
    const uint8_t mod = modrm >> 6;
    if (mod == 1) {
        if (!Room(p + i, end, 3)) {
            return false;
        }
        disp = static_cast<int8_t>(p[i + 2]);
        return true;
    }
    if (mod == 2) {
        if (!Room(p + i, end, 6)) {
            return false;
        }
        disp = ReadI32(p + i + 2);
        return true;
    }
    return false;
}

// `movsd xmmN, [base+disp]`: the position's two qword loads.  `base` is
// reported rather than required, because in the later spelling the pair is
// what names the plate: the walk no longer does.
bool MovsdShape(const uint8_t* p, const uint8_t* end, uint8_t& base,
                int64_t& disp, uint8_t& xmm) {
    if (!Room(p, end, 5) || p[0] != 0xF2 || p[1] != 0x0F || p[2] != 0x10) {
        return false;
    }
    const uint8_t modrm = p[3];
    const uint8_t rm = modrm & 7;
    if (rm == 4) {
        return false;  // a SIB byte, not a plain [base+disp]
    }
    base = rm;
    const uint8_t mod = modrm >> 6;
    xmm = static_cast<uint8_t>((modrm >> 3) & 7);
    if (mod == 1) {
        disp = static_cast<int8_t>(p[4]);
        return true;
    }
    if (mod == 2) {
        if (!Room(p, end, 8)) {
            return false;
        }
        disp = ReadI32(p + 4);
        return true;
    }
    return false;
}

// `mov r32, [base+disp]`, no REX.W: a dword field read.
bool DwordLoadShape(const uint8_t* p, const uint8_t* end, uint8_t base,
                    int64_t& disp) {
    size_t i = 0;
    if (!Room(p, end, 3)) {
        return false;
    }
    if ((p[0] & 0xF0) == 0x40) {
        if ((p[0] & 0x09) != 0) {
            return false;  // W or B set
        }
        i = 1;
    }
    if (!Room(p + i, end, 2) || p[i] != 0x8B) {
        return false;
    }
    const uint8_t modrm = p[i + 1];
    if (base >= 8 || (modrm & 7) != base) {
        return false;
    }
    const uint8_t mod = modrm >> 6;
    if (mod == 1) {
        if (!Room(p + i, end, 3)) {
            return false;
        }
        disp = static_cast<int8_t>(p[i + 2]);
        return true;
    }
    if (mod == 2) {
        if (!Room(p + i, end, 6)) {
            return false;
        }
        disp = ReadI32(p + i + 2);
        return true;
    }
    return false;
}

// `mov r64, [base+disp]`, REX.W: the subobject pointer reads in
// SmartScreenRectPositionFrame.  The destination register is not part of the
// identity -- the compiler uses rax on every release, and a renamed register
// would still be the same read.
bool WideLoadShape(const uint8_t* p, const uint8_t* end, int64_t& disp) {
    if (!Room(p, end, 4) || (p[0] & 0xF8) != 0x48 || p[1] != 0x8B) {
        return false;
    }
    const uint8_t modrm = p[2];
    if ((modrm & 7) == 4) {
        return false;
    }
    const uint8_t mod = modrm >> 6;
    if (mod == 1) {
        disp = static_cast<int8_t>(p[3]);
        return true;
    }
    if (mod == 2) {
        if (!Room(p, end, 7)) {
            return false;
        }
        disp = ReadI32(p + 3);
        return true;
    }
    return false;
}

// `mov [base+disp], r32`, no REX.W: a dword field write.  `base` is reported
// because SetFrameLevel stores through a different register than the one it
// loads through, and the field is the displacement rather than the register.
bool DwordStoreShape(const uint8_t* p, const uint8_t* end, uint8_t& base,
                     int64_t& disp) {
    size_t i = 0;
    if (!Room(p, end, 3)) {
        return false;
    }
    if ((p[0] & 0xF0) == 0x40) {
        if ((p[0] & 0x09) != 0) {
            return false;  // W or B set
        }
        i = 1;
    }
    if (!Room(p + i, end, 2) || p[i] != 0x89) {
        return false;
    }
    const uint8_t modrm = p[i + 1];
    const uint8_t rm = modrm & 7;
    if (rm == 4) {
        return false;  // a SIB byte; the fields measured are plain bases
    }
    const uint8_t mod = modrm >> 6;
    base = rm;
    if (mod == 1) {
        if (!Room(p + i, end, 3)) {
            return false;
        }
        disp = static_cast<int8_t>(p[i + 2]);
        return true;
    }
    if (mod == 2) {
        if (!Room(p + i, end, 6)) {
            return false;
        }
        disp = ReadI32(p + i + 2);
        return true;
    }
    return false;
}

// `and dword [base+disp], imm`: the later compiler's spelling of the layout
// flag clear, one read-modify-write where the early one loads, `btr`s and
// stores.  The `81` (imm32) and `83` (sign-extended imm8) forms are both
// accepted; the displacement is the field either way.
bool AndDwordShape(const uint8_t* p, const uint8_t* end, uint8_t base,
                   int64_t& disp) {
    size_t i = 0;
    if (base >= 8 || !Room(p, end, 3)) {
        return false;
    }
    if ((p[0] & 0xF0) == 0x40) {
        if ((p[0] & 0x0B) != 0) {
            return false;  // W, R or B set
        }
        i = 1;
    }
    if (!Room(p + i, end, 2) || (p[i] != 0x81 && p[i] != 0x83)) {
        return false;
    }
    const size_t imm = p[i] == 0x81 ? 4 : 1;
    const uint8_t modrm = p[i + 1];
    if (((modrm >> 3) & 7) != 4 || (modrm & 7) != base) {
        return false;
    }
    const uint8_t mod = modrm >> 6;
    if (mod == 1) {
        if (!Room(p + i, end, 2 + 1 + imm)) {
            return false;
        }
        disp = static_cast<int8_t>(p[i + 2]);
        return true;
    }
    if (mod == 2) {
        if (!Room(p + i, end, 2 + 4 + imm)) {
            return false;
        }
        disp = ReadI32(p + i + 2);
        return true;
    }
    return false;
}

// `lea r64, [base+disp]`: the subobject's address, and the smart-screen call's
// two arguments.
bool LeaShape(const uint8_t* p, const uint8_t* end, uint8_t& base,
              int64_t& disp, uint8_t& reg) {
    if (!Room(p, end, 4) || (p[0] & 0xF8) != 0x48 || p[1] != 0x8D) {
        return false;
    }
    const uint8_t modrm = p[2];
    const uint8_t rm = modrm & 7;
    if (rm == 4) {
        return false;
    }
    const uint8_t mod = modrm >> 6;
    base = static_cast<uint8_t>(rm | ((p[0] & 1) ? 8 : 0));
    reg = static_cast<uint8_t>(((modrm >> 3) & 7) | ((p[0] & 4) ? 8 : 0));
    if (mod == 1) {
        disp = static_cast<int8_t>(p[3]);
        return true;
    }
    if (mod == 2) {
        if (!Room(p, end, 7)) {
            return false;
        }
        disp = ReadI32(p + 3);
        return true;
    }
    return false;
}

// `subss xmmN, [base+disp]`: the scale/depth setters and the reposition's
// depth argument.
bool SubssShape(const uint8_t* p, const uint8_t* end, uint8_t base,
                int64_t& disp) {
    if (!Room(p, end, 5) || p[0] != 0xF3 || p[1] != 0x0F || p[2] != 0x5C) {
        return false;
    }
    const uint8_t modrm = p[3];
    if (base >= 8 || (modrm & 7) != base) {
        return false;
    }
    const uint8_t mod = modrm >> 6;
    if (mod == 1) {
        disp = static_cast<int8_t>(p[4]);
        return true;
    }
    if (mod == 2) {
        if (!Room(p, end, 8)) {
            return false;
        }
        disp = ReadI32(p + 4);
        return true;
    }
    return false;
}

// `movss [base+disp], xmmN`: the store that tells the scale/depth pair which
// field it changed, and the width/height setters' one store.
bool MovssStoreShape(const uint8_t* p, const uint8_t* end, uint8_t base,
                     int64_t& disp) {
    if (!Room(p, end, 5) || p[0] != 0xF3 || p[1] != 0x0F || p[2] != 0x11) {
        return false;
    }
    const uint8_t modrm = p[3];
    if (base >= 8 || (modrm & 7) != base) {
        return false;
    }
    const uint8_t mod = modrm >> 6;
    if (mod == 1) {
        disp = static_cast<int8_t>(p[4]);
        return true;
    }
    if (mod == 2) {
        if (!Room(p, end, 8)) {
            return false;
        }
        disp = ReadI32(p + 4);
        return true;
    }
    return false;
}

// `movss xmm0, [rcx+disp]; ret`: the two geometry getters, which are nine
// bytes long with a disp8 and carry no unwind info.
bool GetterShape(const uint8_t* p, const uint8_t* end, int64_t& disp) {
    if (!Room(p, end, 6) || p[0] != 0xF3 || p[1] != 0x0F || p[2] != 0x10) {
        return false;
    }
    const uint8_t modrm = p[3];
    if ((modrm & 7) != 1 || ((modrm >> 3) & 7) != 0) {
        return false;  // [rcx] and xmm0
    }
    const uint8_t mod = modrm >> 6;
    if (mod == 1) {
        if (!Room(p, end, 6)) {
            return false;
        }
        disp = static_cast<int8_t>(p[4]);
        return p[5] == 0xC3;
    }
    if (mod == 2) {
        if (!Room(p, end, 9)) {
            return false;
        }
        disp = ReadI32(p + 4);
        return p[8] == 0xC3;
    }
    return false;
}

// `jmp qword ptr [rax+disp32]`: SetFrameDepth's UpdateDepth tail.
bool JmpMemShape(const uint8_t* p, const uint8_t* end, int64_t& disp) {
    if (!Room(p, end, 6) || p[0] != 0xFF || p[1] != 0xA0) {
        return false;  // mod=10, /4, rax
    }
    disp = ReadI32(p + 2);
    return true;
}

// `F7 /0` test dword [reg+disp], imm32, with either displacement width and an
// optional non-W REX prefix.  The hit test's wrapper begins with one; the scan
// is exact-count over the immediate, so every other test in `.text` is
// filtered out by the shape itself.
bool TestMem32Shape(const uint8_t* p, const uint8_t* end, uint8_t& base,
                    int64_t& disp, uint32_t& imm, size_t& size) {
    size_t i = 0;
    uint8_t rex = 0;
    if (!Room(p, end, 3)) {
        return false;
    }
    if ((p[0] & 0xF0) == 0x40) {
        rex = p[0];
        if (rex & 0x08) {
            return false;  // REX.W would test a qword
        }
        i = 1;
    }
    if (!Room(p + i, end, 2) || p[i] != 0xF7) {
        return false;
    }
    const uint8_t modrm = p[i + 1];
    if (((modrm >> 3) & 7) != 0) {
        return false;  // /0 is test
    }
    const uint8_t mod = modrm >> 6;
    const uint8_t rm = modrm & 7;
    if (mod == 0 || rm == 4) {
        return false;  // measured with a displacement and no SIB
    }
    const size_t dispAt = i + 2;
    const size_t dispSize = mod == 1 ? 1 : 4;
    if (!Room(p + dispAt, end, dispSize + 4)) {
        return false;
    }
    base = static_cast<uint8_t>(rm | ((rex & 1) ? 8 : 0));
    disp = dispSize == 1 ? static_cast<int8_t>(p[dispAt]) : ReadI32(p + dispAt);
    imm = ReadU32(p + dispAt + dispSize);
    size = dispAt + dispSize + 4;
    return true;
}

// `48 83 /5 imm8` (sub r64, imm) or `48 83 /0 imm8` (add r64, imm): the hit
// test's wrapper turns `this` into the rect's address with exactly one of
// these.  `added` is the signed amount the register gains.
bool RectAdjustShape(const uint8_t* p, const uint8_t* end, uint8_t& reg,
                     int64_t& added) {
    if (!Room(p, end, 4) || p[0] != 0x48 || p[1] != 0x83) {
        return false;
    }
    const uint8_t modrm = p[2];
    if ((modrm >> 6) != 3) {
        return false;
    }
    const uint8_t op = (modrm >> 3) & 7;
    if (op != 0 && op != 5) {
        return false;
    }
    const int64_t imm = static_cast<int8_t>(p[3]);
    reg = modrm & 7;
    added = op == 5 ? -imm : imm;
    return true;
}

// `0F 2F /r` comiss xmm, m32 with a plain base.  mod 0 is [base], mod 1/2 are
// the displacement forms; a register operand and a SIB are not this shape.
bool ComissMemShape(const uint8_t* p, const uint8_t* end, uint8_t& base,
                    int64_t& disp, size_t& size) {
    if (!Room(p, end, 3) || p[0] != 0x0F || p[1] != 0x2F) {
        return false;
    }
    const uint8_t modrm = p[2];
    const uint8_t mod = modrm >> 6;
    const uint8_t rm = modrm & 7;
    if (mod == 3 || rm == 4 || (mod == 0 && rm == 5)) {
        return false;
    }
    base = rm;
    if (mod == 0) {
        disp = 0;
        size = 3;
        return true;
    }
    if (mod == 1) {
        if (!Room(p, end, 4)) {
            return false;
        }
        disp = static_cast<int8_t>(p[3]);
        size = 4;
        return true;
    }
    if (!Room(p, end, 7)) {
        return false;
    }
    disp = ReadI32(p + 3);
    size = 7;
    return true;
}

// `F3 0F 10 /r` movss xmm, m32 with a plain base.  Used only by the hit
// test's leaf; the drag body has its own shape in `mouse_api.cpp`.
bool MovssLoadShape(const uint8_t* p, const uint8_t* end, uint8_t& base,
                    int64_t& disp, size_t& size) {
    if (!Room(p, end, 4) || p[0] != 0xF3 || p[1] != 0x0F || p[2] != 0x10) {
        return false;
    }
    const uint8_t modrm = p[3];
    const uint8_t mod = modrm >> 6;
    const uint8_t rm = modrm & 7;
    if (mod == 3 || rm == 4 || (mod == 0 && rm == 5)) {
        return false;
    }
    base = rm;
    if (mod == 0) {
        disp = 0;
        size = 4;
        return true;
    }
    if (mod == 1) {
        if (!Room(p, end, 5)) {
            return false;
        }
        disp = static_cast<int8_t>(p[4]);
        size = 5;
        return true;
    }
    if (!Room(p, end, 8)) {
        return false;
    }
    disp = ReadI32(p + 4);
    size = 8;
    return true;
}

// The hit test's leaf, read as the six memory operands it needs:
//
//   * two `comiss` against the rect at +0 and +4;
//   * two `movss` of the rect at +8 and +0xC;
//   * two `movss` of the point at +0 and +4, the first of which is the leaf's
//     first instruction.
//
// The bounds' branch displacements are not part of the identity; the operands
// are what fix `Rectf`'s order.  `window` is a bounded read past the entry,
// because the leaf has no `.pdata` entry on any measured release.
bool HitLeafShape(const uint8_t* p, const uint8_t* end) {
    uint8_t base = 0;
    int64_t disp = 0;
    size_t size = 0;
    if (!MovssLoadShape(p, end, base, disp, size) || base != 2 || disp != 0) {
        return false;
    }
    std::vector<int64_t> comiss;
    std::vector<int64_t> rectLoads;
    std::vector<int64_t> pointLoads;
    for (const uint8_t* q = p; q < end; ++q) {
        if (ComissMemShape(q, end, base, disp, size) && base == 1) {
            comiss.push_back(disp);
        }
        if (MovssLoadShape(q, end, base, disp, size)) {
            if (base == 1) {
                rectLoads.push_back(disp);
            } else if (base == 2) {
                pointLoads.push_back(disp);
            }
        }
    }
    const auto pair = [](const std::vector<int64_t>& found, int64_t a,
                         int64_t b) {
        return found.size() == 2 && ((found[0] == a && found[1] == b) ||
                                     (found[0] == b && found[1] == a));
    };
    return pair(comiss, 0, 4) && pair(rectLoads, 8, 0xC) &&
           pair(pointLoads, 0, 4);
}

// `call qword ptr [rax+disp]`: the vtable call in one of the leaf bodies.
// The displacement's *width* is the compiler's choice: the later builds reach
// the 0x50/0x58 slots with a sign-extended disp8 (`FF 50 50`) where the earlier
// ones spend four bytes (`FF 90 50 00 00 00`).  What identifies the call is
// the /2 opcode extension, the `rax` base and the displacement's value; a
// check that required the long spelling refused the self-compiled image at
// build-10's SmartScreenRectPositionFrame, which is the callee it was looking
// at.
bool CallMemShape(const uint8_t* p, const uint8_t* end, int64_t& disp) {
    if (!Room(p, end, 3) || p[0] != 0xFF) {
        return false;
    }
    const uint8_t modrm = p[1];
    if (((modrm >> 3) & 7) != 2 || (modrm & 7) != 0) {
        return false;  // /2, base rax
    }
    const uint8_t mod = modrm >> 6;
    if (mod == 1) {
        disp = static_cast<int8_t>(p[2]);
        return true;
    }
    if (mod == 2) {
        if (!Room(p, end, 6)) {
            return false;
        }
        disp = ReadI32(p + 2);
        return true;
    }
    return false;
}

// `movzx edx, r8b`: SetFrameDepth's no-change arm moving the force flag.
bool MovzxEdxShape(const uint8_t* p, const uint8_t* end) {
    return Room(p, end, 4) && p[0] == 0x41 && p[1] == 0x0F && p[2] == 0xB6 &&
           p[3] == 0xD0;
}

// `cmp r32, value`, in either immediate width.  The register is not part of
// the identity: ResizePending keeps its 32-iteration counter in edi on the
// early releases and in ebp on the later ones.
bool CmpImmShape(const uint8_t* p, const uint8_t* end, int64_t value) {
    if (!Room(p, end, 3) || (p[0] != 0x83 && p[0] != 0x81) ||
        (p[1] & 0xF8) != 0xF8) {
        return false;  // mod=11, /7: `cmp r/m32, imm`
    }
    if (p[0] == 0x83) {
        return static_cast<int8_t>(p[2]) == value;
    }
    return Room(p, end, 6) && ReadI32(p + 2) == value;
}

// `mov edx, value` and `mov r9d, value`: the two point ids at the call site.
bool MovEdxShape(const uint8_t* p, const uint8_t* end, int64_t value) {
    return Room(p, end, 5) && p[0] == 0xBA && ReadI32(p + 1) == value;
}

bool MovR9dShape(const uint8_t* p, const uint8_t* end, int64_t value) {
    return Room(p, end, 6) && p[0] == 0x41 && p[1] == 0xB9 &&
           ReadI32(p + 2) == value;
}

// `mov dword ptr [rsp+disp8], value`: the resize flag, which is the seventh
// argument and therefore a stack slot rather than a register.
bool MovStackShape(const uint8_t* p, const uint8_t* end, int64_t value) {
    return Room(p, end, 8) && p[0] == 0xC7 && p[1] == 0x44 && p[2] == 0x24 &&
           ReadI32(p + 4) == value;
}

// The direct calls and jumps, as byte shapes.  A caller validates the target;
// `E8` positions inside the three measured bodies are exactly the call sites,
// and `E9` positions are not exactly the jump sites -- one sits inside the
// CVar load's displacement on every release -- which is why the tail scan
// filters by target before it counts.
const uint8_t* CallTarget(const uint8_t* p) {
    return Add(p + 5, ReadI32(p + 1));
}

// --- the measured prologues -------------------------------------------------

// `CLayoutFrame::SetPoint`, 24 bytes.
constexpr uint8_t kSetPointPrologue[] = {
    0x48, 0x89, 0x5C, 0x24, 0x08, 0x48, 0x89, 0x6C, 0x24, 0x10, 0x48, 0x89,
    0x74, 0x24, 0x20, 0x57, 0x41, 0x56, 0x41, 0x57, 0x48, 0x83, 0xEC, 0x40};

// `mov rbp, [rbx+rdi*8+0x18]`: the access into `frame_points_` that names
// SetPoint's argument as a table indexed by the point id.
constexpr uint8_t kSetPointPoints[] = {0x48, 0x8B, 0x6C, 0xFB, 0x18};

// `SmartScreenRectPositionFrame`: the register save and frame establish.  The
// frame size that follows is *not* part of the identity -- the five early
// releases allocate 0xC0 bytes and the later compiler 0xB0, for the same
// function -- so it is decoded and sanity-checked instead of compared.
constexpr uint8_t kSmartPrologue[] = {
    0x48, 0x8B, 0xC4, 0x53, 0x55, 0x56, 0x57, 0x41, 0x56, 0x48, 0x81, 0xEC};
constexpr size_t kSmartFrameMax = 0x1000;

// `CLayoutFrame::ResizePending`, two spellings.  The five early releases save
// rbx and rsi and keep the 32-iteration counter in edi; the later compiler
// saves rbp, keeps the counter there, and loads the loop's global first.
constexpr uint8_t kResizePrologue[] = {
    0x48, 0x89, 0x5C, 0x24, 0x10, 0x48, 0x89, 0x74, 0x24, 0x18,
    0x57, 0x48, 0x83, 0xEC, 0x20, 0x33, 0xF6, 0x8B, 0xFE};
constexpr uint8_t kResizePrologueNew[] = {
    0x40, 0x55, 0x48, 0x83, 0xEC, 0x20, 0x48, 0x8D, 0x0D};

// `mov edx, 0x80; cmp esi, edx; cmovg esi, edx`: SetFrameLevel's cap, unique in
// every release's `.text`.  The 128 is the same cap wowdecomp's source states.
constexpr uint8_t kLevelCap[] = {0xBA, 0x80, 0x00, 0x00, 0x00, 0x3B,
                                 0xF2, 0x0F, 0x4F, 0xF2};

// The three immediates in front of the plate's own level assignment, in the
// order every measured release spells them -- the decision upstream's
// `plateLevel_site` replaces:
//
//   mov edx, 10        ; the default level
//   mov ecx, 20        ; the locked target's level
//   mov r8d, 1         ; shiftChildren
//   cmp [rdi+0x470], rax
//   cmove edx, ecx
//   mov rcx, rdi
//   call SetFrameLevel
//
// The two levels are upstream's 0xa/0x14 (`NamePlates.cpp` passes `push 1;
// push 0xa` and `push 1; push 0x14`).  They are compared as bytes because the
// block's *argument order* is the compiler's, not upstream's: on x64 the
// level is the second argument (edx) and the arm that chooses 20 is the
// `cmove` after the comparison.
constexpr uint8_t kPlateLevelTen[] = {0xBA, 0x0A, 0x00, 0x00, 0x00};
constexpr uint8_t kPlateLevelTwenty[] = {0xB9, 0x14, 0x00, 0x00, 0x00};
constexpr uint8_t kPlateLevelShift[] = {0x41, 0xB8, 0x01, 0x00, 0x00, 0x00};

// `mov rcx, rdi`, the call's `this` argument.  It sits immediately before the
// call on every measured release, which is what lets the check require the
// level decision and the receiver to be one contiguous block.
constexpr uint8_t kPlateLevelThis[] = {0x48, 0x8B, 0xCF};

// How far in front of the call the three immediates may sit.  They occupy
// bytes -45, -40 and -23 on every measured release; the window is wide enough
// for the compiler to schedule the CVar cell load between them and narrow
// enough that another function's level decision cannot be pulled in.
constexpr size_t kPlateLevelWindow = 64;

// The site's own length: `E8` and its rel32.  The whole instruction is
// overwritten, so the continuation keeps its address and the instructions
// around it keep their boundaries.
constexpr size_t kPlateLevelCallSize = 5;

template <size_t N>
bool HasPrefix(const uint8_t* p, const uint8_t* end, const uint8_t (&bytes)[N]) {
    return Room(p, end, N) && std::memcmp(p, bytes, N) == 0;
}

// The first occurrence of `bytes` in `[begin, end)`, or null.
template <size_t N>
const uint8_t* FindRun(const uint8_t* begin, const uint8_t* end,
                       const uint8_t (&bytes)[N]) {
    if (begin == nullptr || begin > end ||
        static_cast<size_t>(end - begin) < N) {
        return nullptr;
    }
    const uint8_t* const last = end - N;
    for (const uint8_t* p = begin; p <= last; ++p) {
        if (std::memcmp(p, bytes, N) == 0) {
            return p;
        }
    }
    return nullptr;
}

// --- the body windows -------------------------------------------------------

// How far past a leaf's entry a window reaches when `.pdata` has nothing to
// say.  Each is the shortest span that contains the shape being checked, with
// room for the compiler to have moved it a little; the function's own extent is
// used whenever the exception directory answers.
constexpr size_t kSetPointWindow = 0x300;
constexpr size_t kDepthWindow = 0x40;
constexpr size_t kSmartWindow = 0x60;
constexpr size_t kResizeWindow = 0x80;
constexpr size_t kSetterWindow = 0x100;
constexpr size_t kSmallSetterWindow = 0x40;
constexpr size_t kGetterWindow = 0x10;
// The hit test's leaf has no `.pdata` entry; its six operand reads live in the
// first few instructions, and the window is the one the recon read.
constexpr size_t kHitLeafWindow = 0x40;

// The body the exception directory states for `at`, when it states one and it
// is inside `.text`; otherwise `[at, at + fallback)`.
Body WindowFor(const Image& image, BodyLookup lookup, const uint8_t* at,
               size_t fallback) {
    Body body;
    if (lookup != nullptr && lookup(at, body) && body.begin != nullptr &&
        body.begin <= at && at < body.end && body.begin >= image.text.begin &&
        body.end <= image.text.end) {
        return body;
    }
    body.begin = at;
    body.end = at;
    if (at < image.text.end) {
        const size_t room = static_cast<size_t>(image.text.end - at);
        body.end = Add(at, static_cast<int64_t>(room < fallback ? room : fallback));
    }
    return body;
}

// --- the three callees ------------------------------------------------------

enum class Callee { kNone, kSetPoint, kSetFrameDepth, kSmartScreenRect };

// Classify the function at `target` by its own bytes, or answer kNone.
//
// The order matters only in that each prologue rejects the others: SetPoint
// begins with a five-register save, SetFrameDepth with `test r8b, r8b`, and
// SmartScreenRect with a frame-pointer establish.  A classification is a
// statement about a prologue *and* the body that follows it, so a function
// with the right first bytes and the wrong body is still not a callee.
Callee Classify(const Image& image, BodyLookup lookup, const uint8_t* target,
                size_t subobject, size_t& depthOffset) {
    if (!InText(image, target, 32)) {
        return Callee::kNone;
    }
    if (HasPrefix(target, image.text.end, kSetPointPrologue)) {
        const Body window = WindowFor(image, lookup, target, kSetPointWindow);
        bool movsxd = false;
        for (const uint8_t* p = window.begin; Room(p, window.end, 2); ++p) {
            if ((p[0] & 0xF8) == 0x48 && p[1] == 0x63) {
                movsxd = true;
                break;
            }
        }
        const size_t span = static_cast<size_t>(image.text.end - target);
        const size_t reach = span < kSetPointWindow ? span : kSetPointWindow;
        bool points = false;
        for (const uint8_t* p = target;
             p + sizeof(kSetPointPoints) <= target + reach; ++p) {
            if (std::memcmp(p, kSetPointPoints, sizeof(kSetPointPoints)) == 0) {
                points = true;
                break;
            }
        }
        return movsxd && points ? Callee::kSetPoint : Callee::kNone;
    }
    if (Room(target, image.text.end, 3) && target[0] == 0x45 &&
        target[1] == 0x84 && target[2] == 0xC0) {
        const Body window = WindowFor(image, lookup, target, kDepthWindow);
        std::vector<int64_t> subs;
        std::vector<int64_t> stores;
        std::vector<int64_t> tails;
        bool movzx = false;
        for (const uint8_t* p = window.begin; p < window.end; ++p) {
            int64_t d = 0;
            if (SubssShape(p, window.end, 1, d)) {
                subs.push_back(d);
            }
            if (MovssStoreShape(p, window.end, 1, d)) {
                stores.push_back(d);
            }
            if (JmpMemShape(p, window.end, d)) {
                tails.push_back(d);
            }
            if (MovzxEdxShape(p, window.end)) {
                movzx = true;
            }
        }
        if (subs.size() != 1 || tails.size() != 1 || tails[0] != 0x1B0 ||
            !movzx) {
            return Callee::kNone;
        }
        bool paired = false;
        for (const int64_t store : stores) {
            if (store == subs[0]) {
                paired = true;
                break;
            }
        }
        if (!paired) {
            return Callee::kNone;
        }
        depthOffset = static_cast<size_t>(subs[0]);
        return Callee::kSetFrameDepth;
    }
    if (HasPrefix(target, image.text.end, kSmartPrologue)) {
        // The frame size is a fact about register pressure, not about the
        // function; only its shape is checked.
        if (!Room(target, image.text.end, sizeof(kSmartPrologue) + 4)) {
            return Callee::kNone;
        }
        const uint32_t frame =
            ReadU32(target + sizeof(kSmartPrologue));
        if (frame == 0 || frame % 0x10 != 0 || frame > kSmartFrameMax) {
            return Callee::kNone;
        }
        const Body window = WindowFor(image, lookup, target, kSmartWindow);
        size_t loads = 0;
        size_t leas = 0;
        bool getWidth = false;
        bool getHeight = false;
        for (const uint8_t* p = window.begin; p < window.end; ++p) {
            int64_t disp = 0;
            if (WideLoadShape(p, window.end, disp) &&
                disp == static_cast<int64_t>(subobject)) {
                ++loads;
            }
            uint8_t base = 0;
            uint8_t reg = 0;
            if (LeaShape(p, window.end, base, disp, reg) &&
                disp == static_cast<int64_t>(subobject)) {
                ++leas;
            }
            if (CallMemShape(p, window.end, disp)) {
                if (disp == 0x50) {
                    getWidth = true;
                }
                if (disp == 0x58) {
                    getHeight = true;
                }
            }
        }
        if (loads >= 2 && leas >= 2 && getWidth && getHeight) {
            return Callee::kSmartScreenRect;
        }
        return Callee::kNone;
    }
    return Callee::kNone;
}

// The TSList step the later compiler lifted out of the reposition's body:
// `mov rax, [rcx+8]; mov ecx, 0; test al, 1`.  The link's low bit is the
// client's terminator sentinel, and the `cmovne` that follows nulls the
// answer.  The sentinel is a field of the object rather than of its pointer,
// which is why the test is on the low byte.
constexpr uint8_t kWalkLeaf[] = {
    0x48, 0x8B, 0x41, 0x08, 0xB9, 0x00, 0x00,
    0x00, 0x00, 0xA8, 0x01};

// Whether the function at `target` performs the list step the inline spelling
// spells.  The reposition calls two helpers (first plate, next plate) that
// reach the lifted leaf by tail jump, so this follows up to two direct
// jmp/call edges and reports whether the leaf's first eleven bytes are at one
// of the entries it arrives at.
bool ReachesWalkLeaf(const Image& image, BodyLookup lookup,
                     const uint8_t* target) {
    struct Edge {
        const uint8_t* at;
        int hops;
    };
    std::vector<Edge> todo;
    std::vector<const uint8_t*> seen;
    todo.push_back({target, 2});
    while (!todo.empty()) {
        const Edge edge = todo.back();
        todo.pop_back();
        bool visited = false;
        for (const uint8_t* s : seen) {
            if (s == edge.at) {
                visited = true;
                break;
            }
        }
        if (visited || edge.hops < 0 || !InText(image, edge.at, 1)) {
            continue;
        }
        seen.push_back(edge.at);
        if (HasPrefix(edge.at, image.text.end, kWalkLeaf)) {
            return true;
        }
        const Body window = WindowFor(image, lookup, edge.at, 0x40);
        for (const uint8_t* p = window.begin; Room(p, window.end, 5); ++p) {
            if (p[0] != 0xE8 && p[0] != 0xE9) {
                continue;
            }
            const uint8_t* const to = CallTarget(p);
            if (InText(image, to, 1)) {
                todo.push_back({to, edge.hops - 1});
            }
        }
    }
    return false;
}

// --- the geometry slots -----------------------------------------------------

// The `CLayoutFrame` virtuals, by the numbers both clients agree on.  Slot 5
// and 6 take a new scale/depth and read the old one to test for a change; slot
// 7 and 8 are the width and height setters; slots 10 and 11 are the getters.
constexpr size_t kSlotScale = 5;
constexpr size_t kSlotDepth = 6;
constexpr size_t kSlotWidth = 7;
constexpr size_t kSlotHeight = 8;
constexpr size_t kSlotGetWidth = 10;
constexpr size_t kSlotGetHeight = 11;
constexpr size_t kSlotCount = 12;

constexpr size_t kNoField = static_cast<size_t>(-1);

// The first `subss [rcx+disp]` whose displacement is also the destination of a
// `movss [rcx+disp]`: the field the setter changes.  A setter that subtracts
// from one field and stores to another is not this setter.
bool SubStorePair(const Body& body, size_t& disp) {
    std::vector<int64_t> stores;
    for (const uint8_t* p = body.begin; p < body.end; ++p) {
        int64_t d = 0;
        if (MovssStoreShape(p, body.end, 1, d)) {
            stores.push_back(d);
        }
    }
    for (const uint8_t* p = body.begin; p < body.end; ++p) {
        int64_t d = 0;
        if (!SubssShape(p, body.end, 1, d)) {
            continue;
        }
        for (const int64_t store : stores) {
            if (store == d) {
                disp = static_cast<size_t>(d);
                return true;
            }
        }
    }
    return false;
}

// The width setter's one `movss [rcx+disp]`, or kNoField.
size_t FirstStore(const Body& body) {
    for (const uint8_t* p = body.begin; p < body.end; ++p) {
        int64_t d = 0;
        if (MovssStoreShape(p, body.end, 1, d)) {
            return static_cast<size_t>(d);
        }
    }
    return kNoField;
}

// Every `and dword [rcx+disp], imm` in a body, as displacements.
std::vector<int64_t> AndDwordDisps(const Body& body) {
    std::vector<int64_t> out;
    for (const uint8_t* p = body.begin; p < body.end; ++p) {
        int64_t d = 0;
        if (AndDwordShape(p, body.end, 1, d)) {
            out.push_back(d);
        }
    }
    return out;
}

// The flags dword, in either spelling.  Early: slot 7 reads it and writes it,
// and it is not the width.  Later: both setters clear the same bit with one
// `and dword [rcx+disp], imm`, so the field is the one both clear and neither
// the width nor the height.
size_t FlagsField(const Body& widthBody, const Body& heightBody, size_t width,
                  size_t height) {
    std::vector<int64_t> loads;
    std::vector<int64_t> stores;
    for (const uint8_t* p = widthBody.begin; p < widthBody.end; ++p) {
        int64_t d = 0;
        if (DwordLoadShape(p, widthBody.end, 1, d)) {
            loads.push_back(d);
        }
        uint8_t base = 0;
        if (DwordStoreShape(p, widthBody.end, base, d) && base == 1) {
            stores.push_back(d);
        }
    }
    for (const int64_t load : loads) {
        if (static_cast<size_t>(load) == width) {
            continue;
        }
        for (const int64_t store : stores) {
            if (store == load) {
                return static_cast<size_t>(load);
            }
        }
    }
    for (const int64_t d : AndDwordDisps(widthBody)) {
        if (static_cast<size_t>(d) == width || static_cast<size_t>(d) == height) {
            continue;
        }
        for (const int64_t other : AndDwordDisps(heightBody)) {
            if (other == d) {
                return static_cast<size_t>(d);
            }
        }
    }
    return kNoField;
}

size_t GetterField(const Body& body) {
    int64_t d = 0;
    if (GetterShape(body.begin, body.end, d)) {
        return static_cast<size_t>(d);
    }
    return kNoField;
}

// --- the check --------------------------------------------------------------

bool Fail(std::string& error, const std::string& text) {
    error = text;
    return false;
}

}  // namespace

bool CheckIn(const Image& image, const Relations& relations, BodyLookup body,
             Targets& out, std::string& error) {
    out = Targets{};
    if (image.base == nullptr || image.text.begin == nullptr ||
        image.text.end <= image.text.begin) {
        return Fail(error, "the image has no executable section");
    }
    if (image.data == nullptr || image.dataCount == 0) {
        return Fail(error, "the image has no data section");
    }
    if (relations.subobjectVtable == nullptr) {
        return Fail(error, "the nameplate module did not name the subobject "
                           "vtable");
    }

    // --- the route from the CVar's name -------------------------------------
    const char kCvarName[] = "nameplateAllowOverlap";
    const std::vector<const uint8_t*> strings = FindInData(
        image, reinterpret_cast<const uint8_t*>(kCvarName), sizeof(kCvarName));
    if (strings.size() != 1) {
        return Fail(error, "the image's data holds " +
                               std::to_string(strings.size()) +
                               " occurrence(s) of \"" + kCvarName +
                               "\"; the route needs exactly one");
    }
    const uint8_t* const stringAt = strings[0];

    const uint8_t* leaAt = nullptr;
    for (const uint8_t* p = image.text.begin; p < image.text.end; ++p) {
        RipRef ref;
        if (RipShape(p, image.text.end, 0x8D, ref) && ref.target == stringAt) {
            if (leaAt != nullptr) {
                return Fail(error, "the image's .text holds more than one "
                                   "lea of \"" + std::string(kCvarName) +
                                   "\"; the registration block is not unique");
            }
            leaAt = p;
        }
    }
    if (leaAt == nullptr) {
        return Fail(error, "no lea of \"" + std::string(kCvarName) +
                               "\" in .text; the CVar's registration block is "
                               "not where the route expects it");
    }

    // The first direct call after the lea, which registers the CVar.  A call
    // has to land in .text -- a displacement byte that looks like E8 and names
    // nothing is not a call site.
    const uint8_t* callAt = nullptr;
    {
        const uint8_t* limit = Add(leaAt + 7, 0x40);
        if (limit > image.text.end) {
            limit = image.text.end;
        }
        for (const uint8_t* p = leaAt + 7; p + 5 <= limit; ++p) {
            if (p[0] != 0xE8) {
                continue;
            }
            const uint8_t* const target = CallTarget(p);
            if (target < image.text.begin || target >= image.text.end) {
                continue;
            }
            callAt = p;
            break;
        }
    }
    if (callAt == nullptr) {
        return Fail(error, "no direct call within 0x40 bytes after the CVar "
                           "string's lea; the registration is not where the "
                           "route expects it");
    }

    const uint8_t* cell = nullptr;
    {
        const uint8_t* limit = Add(callAt + 5, 0x40);
        if (limit > image.text.end) {
            limit = image.text.end;
        }
        for (const uint8_t* p = callAt + 5; p + 7 <= limit; ++p) {
            RipRef ref;
            if (RipShape(p, limit, 0x89, ref) && ref.reg == 0) {
                cell = ref.target;
                break;
            }
        }
    }
    if (cell == nullptr) {
        return Fail(error, "no `mov [rip+cell], rax` within 0x40 bytes after "
                           "the registration call");
    }
    const Region* const cellRegion = RegionAt(image, cell);
    if (cellRegion == nullptr || !cellRegion->writable) {
        return Fail(error, "the CVar cell at rva " + Hex(RvaOf(image, cell)) +
                               " is not in writable data; it is the client's "
                               "own pointer, not a constant");
    }

    // The unique load of that cell.  The destination register is not part of
    // the identity: the five early releases load into rax, the later compiler's
    // allocator picks rcx for the very same reader.  What makes the site the
    // reader is that it is the only `REX.W mov r64, [rip+cell]` in `.text`;
    // the register it lands in is what the CVar compare below reads.
    const uint8_t* loadAt = nullptr;
    uint8_t loadReg = 0;
    for (const uint8_t* p = image.text.begin; p < image.text.end; ++p) {
        RipRef ref;
        if (!RipShape(p, image.text.end, 0x8B, ref) ||
            ref.target != cell) {
            continue;
        }
        if (loadAt != nullptr) {
            return Fail(error, "more than one `mov r64, [rip+cell]` in .text; "
                               "the function that reads " +
                                   std::string(kCvarName) +
                                   " is not unique");
        }
        loadAt = p;
        loadReg = ref.reg;
    }
    if (loadAt == nullptr) {
        return Fail(error, "no `mov r64, [rip+cell]` in .text; the "
                           "reposition's entrance is missing");
    }

    Body span;
    if (body == nullptr || !body(loadAt, span) || span.begin == nullptr ||
        span.begin > loadAt || loadAt >= span.end ||
        span.begin < image.text.begin || span.end > image.text.end) {
        return Fail(error, "the CVar load at rva " + Hex(RvaOf(image, loadAt)) +
                               " is not inside a function the exception "
                               "directory states; the reposition has no bound");
    }
    if (span.begin >= image.text.end) {
        return Fail(error, "the reposition's extent begins past .text");
    }

    // --- the list walk ------------------------------------------------------
    //
    // `mov rax, [P+next]; test al, 1` is the inline spelling.  The later
    // compiler moved the step into a leaf, so zero is a spelling and not a
    // failure; more than one is neither.
    std::vector<std::pair<uint8_t, int64_t>> walks;
    for (const uint8_t* p = span.begin; p < span.end; ++p) {
        uint8_t base = 0;
        int64_t disp = 0;
        if (WalkShape(p, span.end, base, disp)) {
            walks.push_back({base, disp});
        }
    }
    if (walks.size() > 1) {
        return Fail(error, "the reposition has " + std::to_string(walks.size()) +
                               " list-walk shape(s); its identity wants at "
                               "most one");
    }
    const bool inlineWalk = !walks.empty();
    int64_t nextDisp = -1;
    uint8_t walkPlate = 0;
    if (inlineWalk) {
        walkPlate = walks[0].first;
        nextDisp = walks[0].second;
        if (nextDisp < 0) {
            return Fail(error, "the reposition's list link is at a negative "
                               "displacement");
        }
    }

    // --- the CVar's int field ----------------------------------------------
    int64_t cvarDisp = -1;
    bool haveCvar = false;
    {
        const uint8_t* limit = Add(loadAt + 7, 0x18);
        if (limit > span.end) {
            limit = span.end;
        }
        for (const uint8_t* p = loadAt + 7; p < limit; ++p) {
            int64_t d = 0;
            if (CmpShape(p, limit, loadReg, d)) {
                cvarDisp = d;
                haveCvar = true;
                break;
            }
        }
    }
    if (!haveCvar) {
        return Fail(error, "the CVar load at rva " + Hex(RvaOf(image, loadAt)) +
                               " is not followed by a dword compare of the "
                               "register it filled");
    }
    if (cvarDisp != static_cast<int64_t>(cvarapi::kValueInt)) {
        return Fail(error, "the reposition compares the CVar at +" +
                               Hex(static_cast<uint64_t>(cvarDisp)) +
                               ", where cvar_api.h's kValueInt is +" +
                               Hex(cvarapi::kValueInt));
    }

    // --- the position -------------------------------------------------------
    //
    // Two `movsd` loads from one base at one displacement, to xmm0 and xmm1.
    // That base is the plate: it is what the walk names in the inline spelling
    // and what names the plate in the out-of-line one, since the walk itself
    // is no longer in the body.  More than one such pair means the body is not
    // the reposition this landing measured.
    struct MovsdLoad {
        uint8_t base;
        int64_t disp;
        uint8_t xmm;
    };
    std::vector<MovsdLoad> movsdLoads;
    for (const uint8_t* p = span.begin; p < span.end; ++p) {
        MovsdLoad load{};
        if (MovsdShape(p, span.end, load.base, load.disp, load.xmm)) {
            movsdLoads.push_back(load);
        }
    }
    std::vector<MovsdLoad> pair;
    for (size_t i = 0; i < movsdLoads.size(); ++i) {
        for (size_t j = i + 1; j < movsdLoads.size(); ++j) {
            if (movsdLoads[i].base == movsdLoads[j].base &&
                movsdLoads[i].disp == movsdLoads[j].disp) {
                if (!pair.empty()) {
                    return Fail(error, "the reposition has more than one pair "
                                       "of movsd loads at one displacement; "
                                       "the position is one pair");
                }
                pair.push_back(movsdLoads[i]);
                pair.push_back(movsdLoads[j]);
            }
        }
    }
    if (pair.empty()) {
        return Fail(error, "the reposition has no pair of movsd loads at one "
                           "displacement; the position is two loads from the "
                           "plate");
    }
    const uint8_t plate = pair[0].base;
    const int64_t positionDisp = pair[0].disp;
    if (positionDisp < 0 ||
        !((pair[0].xmm == 0 && pair[1].xmm == 1) ||
          (pair[0].xmm == 1 && pair[1].xmm == 0))) {
        return Fail(error, "the position's two movsd loads do not go to xmm0 "
                           "and xmm1");
    }
    if (inlineWalk && walkPlate != plate) {
        return Fail(error, "the body's list walk is off r" +
                               std::to_string(walkPlate) +
                               " but the position loads off r" +
                               std::to_string(plate) + "; they are the same "
                               "plate");
    }
    // Counted by advancing past each matched encoding, not one byte at a time.
    // `DwordLoadShape` accepts a bare REX prefix, and the byte-wise scan then
    // matches the *same* instruction twice -- once at the 0x40 and once at the
    // 0x8B behind it -- which is exactly how the build-10 image first read as
    // three z loads instead of two (0x29AAEE's `40 8B 87 E0 04 00 00`, then
    // 0x29AAEF's `8B 87 E0 04 00 00`).  The verifier disassembles and counts
    // instructions, so a byte scan that does not skip the encoding it just
    // matched would disagree with it by construction.
    size_t zLoads = 0;
    for (const uint8_t* p = span.begin; p < span.end;) {
        int64_t d = 0;
        if (DwordLoadShape(p, span.end, plate, d) && d == positionDisp + 8) {
            ++zLoads;
            const size_t rex = (p[0] & 0xF0) == 0x40 ? 1 : 0;
            const uint8_t mod = p[rex + 1] >> 6;
            p += rex + 2 + (mod == 1 ? 1 : 4);
            continue;
        }
        ++p;
    }
    if (zLoads != 2) {
        return Fail(error, std::to_string(zLoads) +
                               " dword load(s) of the position's z; the two "
                               "branches load it once each");
    }

    // --- the subobject leas -------------------------------------------------
    std::vector<std::pair<uint8_t, uint8_t>> subLeas;  // reg, base
    for (const uint8_t* p = span.begin; p < span.end; ++p) {
        uint8_t base = 0;
        uint8_t reg = 0;
        int64_t d = 0;
        if (LeaShape(p, span.end, base, d, reg) &&
            d == static_cast<int64_t>(relations.subobjectOffset)) {
            subLeas.push_back({reg, base});
        }
    }
    if (subLeas.size() != 2) {
        return Fail(error, "the reposition has " +
                               std::to_string(subLeas.size()) +
                               " lea(s) at +" +
                               Hex(relations.subobjectOffset) +
                               "; it wants two, one off the plate and one off "
                               "the world");
    }
    if (subLeas[0].second == subLeas[1].second) {
        return Fail(error, "the reposition's two subobject leas are both off "
                           "the same register; one has to be the world frame");
    }
    const uint8_t world = subLeas[0].second == plate ? subLeas[1].second
                                                     : subLeas[0].second;

    // --- the point ids and the resize flag ---------------------------------
    size_t pointTops = 0;
    size_t pointRels = 0;
    size_t resizeStores = 0;
    for (const uint8_t* p = span.begin; p < span.end; ++p) {
        if (MovEdxShape(p, span.end, kPointTop)) {
            ++pointTops;
        }
        if (MovR9dShape(p, span.end, kPointBottomleft)) {
            ++pointRels;
        }
        if (MovStackShape(p, span.end, 1)) {
            ++resizeStores;
        }
    }
    if (pointTops != 1) {
        return Fail(error, std::to_string(pointTops) + " `mov edx, " +
                               std::to_string(kPointTop) +
                               "`; the SetPoint point id is not the single "
                               "argument the source names");
    }
    if (pointRels != 1) {
        return Fail(error, std::to_string(pointRels) + " `mov r9d, " +
                               std::to_string(kPointBottomleft) +
                               "`; the relative point id is not the single "
                               "argument the source names");
    }
    if (resizeStores == 0) {
        return Fail(error, "no dword store of 1 to the stack; the SetPoint "
                           "resize flag is gone");
    }

    // --- the depth subtraction ---------------------------------------------
    std::vector<int64_t> worldSubs;
    for (const uint8_t* p = span.begin; p < span.end; ++p) {
        int64_t d = 0;
        if (SubssShape(p, span.end, world, d)) {
            worldSubs.push_back(d);
        }
    }
    if (worldSubs.size() != 1) {
        return Fail(error, std::to_string(worldSubs.size()) +
                               " subss instruction(s) off the world frame; the "
                               "depth argument is one");
    }
    const int64_t worldDepthDisp = worldSubs[0];
    if (worldDepthDisp < 0) {
        return Fail(error, "the world's layout depth is at a negative "
                           "displacement");
    }

    // --- the calls ----------------------------------------------------------
    struct Call {
        const uint8_t* at;
        const uint8_t* target;
    };
    std::vector<Call> calls;
    for (const uint8_t* p = span.begin; p < span.end; ++p) {
        if (!Room(p, span.end, 5) || p[0] != 0xE8) {
            continue;
        }
        const uint8_t* const target = CallTarget(p);
        if (target < image.text.begin || target >= image.text.end) {
            continue;
        }
        calls.push_back({p, target});
    }

    Targets t;
    size_t depthOffset = kNoField;
    size_t walkers = 0;
    bool sawPoint = false;
    bool sawDepth = false;
    bool sawSmart = false;
    for (const Call& call : calls) {
        size_t depth = kNoField;
        const Callee kind = Classify(image, body, call.target,
                                     relations.subobjectOffset, depth);
        switch (kind) {
            case Callee::kSetPoint:
                if (sawPoint) {
                    return Fail(error, "the reposition calls SetPoint twice");
                }
                sawPoint = true;
                t.setPoint = Mutable(call.target);
                break;
            case Callee::kSetFrameDepth:
                if (sawDepth) {
                    return Fail(error, "the reposition calls SetFrameDepth "
                                       "twice");
                }
                sawDepth = true;
                t.setFrameDepth = Mutable(call.target);
                depthOffset = depth;
                break;
            case Callee::kSmartScreenRect:
                if (sawSmart) {
                    return Fail(error, "the reposition calls "
                                       "SmartScreenRectPositionFrame twice");
                }
                sawSmart = true;
                t.smartScreenRect = Mutable(call.target);
                break;
            case Callee::kNone:
                // Only the out-of-line spelling has a walker to account for:
                // the compiler moved the loop step into a callee, and that
                // callee is the one reaching the lifted leaf.  In the inline
                // spelling the walk is in the body and an unclassified call
                // is still a refusal.
                if (!inlineWalk && ReachesWalkLeaf(image, body, call.target)) {
                    ++walkers;
                    break;
                }
                return Fail(error, "the reposition calls rva " +
                                       Hex(RvaOf(image, call.target)) + " at " +
                                       Hex(RvaOf(image, call.at)) +
                                       ", which is none of the three callees "
                                       "the landing measured");
        }
    }
    if (!sawPoint || !sawDepth || !sawSmart) {
        return Fail(error, "the reposition's calls are not exactly "
                           "SetPoint/SetFrameDepth/"
                           "SmartScreenRectPositionFrame");
    }
    if (!inlineWalk && walkers != 2) {
        return Fail(error, "the out-of-line spelling calls " +
                               std::to_string(walkers) +
                               " walker(s); the loop needs the first-plate and "
                               "next-plate helpers");
    }
    if (depthOffset == kNoField) {
        return Fail(error, "SetFrameDepth's body did not yield its depth field");
    }

    // --- the tail jump ------------------------------------------------------
    //
    // The raw `E9` scan inside the body has one false positive on every release,
    // inside the CVar load's displacement.  A candidate is therefore accepted
    // only when its target is inside `.text` but outside the body; the real tail
    // is the one that survives, and its prologue is checked below.
    std::vector<const uint8_t*> tails;
    for (const uint8_t* p = span.begin; p < span.end; ++p) {
        if (!Room(p, span.end, 5) || p[0] != 0xE9) {
            continue;
        }
        const uint8_t* const target = CallTarget(p);
        if (target < image.text.begin || target >= image.text.end ||
            (target >= span.begin && target < span.end)) {
            continue;
        }
        tails.push_back(target);
    }
    if (tails.size() != 1) {
        return Fail(error, std::to_string(tails.size()) +
                               " jump(s) out of the reposition; the "
                               "ResizePending tail call is one");
    }
    const uint8_t* const resizeAt = tails[0];
    if (!HasPrefix(resizeAt, image.text.end, kResizePrologue) &&
        !HasPrefix(resizeAt, image.text.end, kResizePrologueNew)) {
        return Fail(error, "the tail jump lands at rva " +
                               Hex(RvaOf(image, resizeAt)) +
                               ", which is not ResizePending's prologue");
    }
    {
        const Body window = WindowFor(image, body, resizeAt, kResizeWindow);
        bool cap = false;
        bool slot = false;
        for (const uint8_t* p = window.begin; p < window.end; ++p) {
            if (CmpImmShape(p, window.end, 0x20)) {
                cap = true;
            }
            int64_t d = 0;
            if (CallMemShape(p, window.end, d) && d == 0x88) {
                slot = true;
            }
        }
        if (!cap) {
            return Fail(error, "ResizePending's tail target no longer has the "
                               "32-iteration cap");
        }
        if (!slot) {
            return Fail(error, "ResizePending no longer calls vtable slot 17 "
                               "(0x88)");
        }
    }
    t.resizePending = Mutable(resizeAt);

    // --- the geometry ------------------------------------------------------
    const Region* const vtableRegion = RegionAt(image, relations.subobjectVtable);
    if (vtableRegion == nullptr ||
        static_cast<size_t>(vtableRegion->end - relations.subobjectVtable) <
            kSlotCount * 8) {
        return Fail(error, "the subobject vtable at rva " +
                               Hex(RvaOf(image, relations.subobjectVtable)) +
                               " is not wholly inside one data section");
    }
    const auto slot = [&](size_t i) -> const uint8_t* {
        return reinterpret_cast<const uint8_t*>(
            ReadU64(relations.subobjectVtable + 8 * i));
    };
    const uint8_t* const slotScale = slot(kSlotScale);
    const uint8_t* const slotDepth = slot(kSlotDepth);
    const uint8_t* const slotWidth = slot(kSlotWidth);
    const uint8_t* const slotHeight = slot(kSlotHeight);
    const uint8_t* const slotGetWidth = slot(kSlotGetWidth);
    const uint8_t* const slotGetHeight = slot(kSlotGetHeight);
    for (const uint8_t* fn : {slotScale, slotDepth, slotWidth, slotHeight,
                              slotGetWidth, slotGetHeight}) {
        if (!InText(image, fn, 1)) {
            return Fail(error, "one of the geometry slots does not land in "
                               ".text");
        }
    }

    const Body scaleBody = WindowFor(image, body, slotScale, kSetterWindow);
    const Body depthBody = WindowFor(image, body, slotDepth, kSetterWindow);
    const Body widthBody =
        WindowFor(image, body, slotWidth, kSmallSetterWindow);
    const Body heightBody =
        WindowFor(image, body, slotHeight, kSmallSetterWindow);
    const Body getWidthBody =
        WindowFor(image, body, slotGetWidth, kGetterWindow);
    const Body getHeightBody =
        WindowFor(image, body, slotGetHeight, kGetterWindow);

    size_t layoutScale = 0;
    size_t layoutDepth = 0;
    if (!SubStorePair(scaleBody, layoutScale)) {
        return Fail(error, "setLayoutScale's body does not pair a subss with "
                           "the movss that stores it");
    }
    if (!SubStorePair(depthBody, layoutDepth)) {
        return Fail(error, "setLayoutDepth's body does not pair a subss with "
                           "the movss that stores it");
    }
    const size_t width = FirstStore(widthBody);
    const size_t height = FirstStore(heightBody);
    if (width == kNoField || height == kNoField) {
        return Fail(error, "one of the width/height setters has no movss "
                           "store");
    }
    const size_t flags = FlagsField(widthBody, heightBody, width, height);
    if (flags == kNoField) {
        return Fail(error, "the width setter's dword field is neither both "
                           "read and written nor a field the two setters "
                           "clear in common");
    }
    const size_t gotWidth = GetterField(getWidthBody);
    const size_t gotHeight = GetterField(getHeightBody);
    if (gotWidth != width) {
        return Fail(error, "getWidth reads +" + Hex(gotWidth) +
                               ", where the width setter writes +" +
                               Hex(width));
    }
    if (gotHeight != height) {
        return Fail(error, "getHeight reads +" + Hex(gotHeight) +
                               ", where the height setter writes +" +
                               Hex(height));
    }
    if (width == height || width == layoutScale || width == layoutDepth ||
        width == flags || height == layoutScale || height == layoutDepth ||
        height == flags || layoutScale == layoutDepth ||
        layoutScale == flags || layoutDepth == flags) {
        return Fail(error, "the five geometry offsets are not distinct: width " +
                               Hex(width) + ", height " + Hex(height) +
                               ", scale " + Hex(layoutScale) + ", depth " +
                               Hex(layoutDepth) + ", flags " + Hex(flags));
    }
    if (worldDepthDisp != static_cast<int64_t>(relations.subobjectOffset +
                                               layoutDepth)) {
        return Fail(error, "the reposition's depth subtraction reads +" +
                               Hex(static_cast<uint64_t>(worldDepthDisp)) +
                               ", where the world's subobject (+" +
                               Hex(relations.subobjectOffset) +
                               ") plus the geometry's layout depth (+" +
                               Hex(layoutDepth) + ") is " +
                               Hex(relations.subobjectOffset + layoutDepth));
    }

    // --- the hit test -------------------------------------------------------
    //
    // The wrapper is the unique `test dword [r+disp], 0x100` whose whole
    // function is `48 83 EC 28; <test>; je; 48 83 /5 adjust; call leaf;
    // 84 C0; je; mov eax, 1`.  The test's displacement names `m_layoutFlags`
    // and the adjust's amount names `rect_`, both subobject-relative; the
    // leaf's six memory operands fix `Rectf`'s order as bottom +0, left +4,
    // top +8, right +0xC.
    const uint8_t* hitWrapper = nullptr;
    const uint8_t* hitLeaf = nullptr;
    size_t hitFlags = kNoField;
    size_t hitRect = kNoField;
    for (const uint8_t* p = image.text.begin; p < image.text.end; ++p) {
        uint8_t base = 0;
        int64_t disp = 0;
        uint32_t imm = 0;
        size_t testSize = 0;
        if (!TestMem32Shape(p, image.text.end, base, disp, imm, testSize) ||
            imm != kValidRect) {
            continue;
        }
        Body span;
        if (body == nullptr || !body(p, span) || span.begin == nullptr ||
            span.begin > p || p >= span.end || span.begin < image.text.begin ||
            span.end > image.text.end) {
            continue;
        }
        if (p != span.begin + 4 ||
            std::memcmp(span.begin, "\x48\x83\xec\x28", 4) != 0) {
            continue;
        }
        const uint8_t* const testEnd = p + testSize;
        if (!Room(testEnd, span.end, 2) || testEnd[0] != 0x74) {
            continue;
        }
        const uint8_t* const adjustAt = testEnd + 2;
        uint8_t adjustReg = 0;
        int64_t rect = 0;
        if (!RectAdjustShape(adjustAt, span.end, adjustReg, rect) ||
            adjustReg != base || rect < 0) {
            continue;
        }
        const uint8_t* const callAt = adjustAt + 4;
        if (!Room(callAt, span.end, 5) || callAt[0] != 0xE8) {
            continue;
        }
        const uint8_t* const target = CallTarget(callAt);
        if (!InText(image, target, 1)) {
            continue;
        }
        const uint8_t* const after = callAt + 5;
        if (!Room(after, span.end, 9) || after[0] != 0x84 ||
            after[1] != 0xC0 || after[2] != 0x74 ||
            std::memcmp(after + 4, "\xb8\x01\x00\x00\x00", 5) != 0) {
            continue;
        }
        const size_t leafRoom = static_cast<size_t>(image.text.end - target);
        const size_t window =
            leafRoom < kHitLeafWindow ? leafRoom : kHitLeafWindow;
        if (!HitLeafShape(target, target + window)) {
            continue;
        }
        if (hitWrapper != nullptr) {
            return Fail(error, "the image's .text holds more than one hit-test "
                               "wrapper; CLayoutFrame::isAtTargetPos is not "
                               "unique");
        }
        hitWrapper = span.begin;
        hitLeaf = target;
        hitFlags = static_cast<size_t>(disp);
        hitRect = static_cast<size_t>(rect);
    }
    if (hitWrapper == nullptr) {
        return Fail(error, "no `test dword [r+disp], 0x100` inside the "
                           "hit-test wrapper shape; CLayoutFrame::"
                           "isAtTargetPos is missing");
    }
    if (hitFlags != flags) {
        return Fail(error, "the hit-test wrapper tests the layout flags at +" +
                               Hex(hitFlags) + ", where the geometry says +" +
                               Hex(flags));
    }
    if (hitRect != hitFlags + 4) {
        return Fail(error, "the hit-test wrapper's rect is at +" +
                               Hex(hitRect) + ", where the flags at +" +
                               Hex(hitFlags) + " put it at +" +
                               Hex(hitFlags + 4));
    }
    if (hitRect + 0x10 != width) {
        return Fail(error, "the hit-test wrapper's rect at +" + Hex(hitRect) +
                               " ends at +" + Hex(hitRect + 0x10) +
                               ", where the width is at +" + Hex(width));
    }

    // --- SetFrameLevel ------------------------------------------------------
    std::vector<const uint8_t*> caps;
    for (const uint8_t* p = image.text.begin;
         p + sizeof(kLevelCap) <= image.text.end; ++p) {
        if (std::memcmp(p, kLevelCap, sizeof(kLevelCap)) == 0) {
            caps.push_back(p);
        }
    }
    if (caps.size() != 1) {
        return Fail(error, std::to_string(caps.size()) +
                               " occurrence(s) of SetFrameLevel's cap "
                               "sequence; the level offsets have no unique "
                               "function");
    }
    Body levelSpan;
    if (body == nullptr || !body(caps[0], levelSpan) ||
        levelSpan.begin == nullptr || levelSpan.begin > caps[0] ||
        caps[0] >= levelSpan.end || levelSpan.begin < image.text.begin ||
        levelSpan.end > image.text.end) {
        return Fail(error, "the cap sequence at rva " +
                               Hex(RvaOf(image, caps[0])) +
                               " is not in a function the exception directory "
                               "states");
    }
    std::vector<int64_t> levelLoads;
    std::vector<int64_t> levelStores;
    bool cmovg = false;
    size_t selfCalls = 0;
    for (const uint8_t* p = levelSpan.begin; p < levelSpan.end; ++p) {
        int64_t d = 0;
        if (DwordLoadShape(p, levelSpan.end, 1, d)) {
            levelLoads.push_back(d);
        }
        uint8_t base = 0;
        if (DwordStoreShape(p, levelSpan.end, base, d)) {
            levelStores.push_back(d);
        }
        if (Room(p, levelSpan.end, 2) && p[0] == 0x0F && p[1] == 0x4F) {
            cmovg = true;
        }
        if (Room(p, levelSpan.end, 5) && p[0] == 0xE8 &&
            CallTarget(p) == levelSpan.begin) {
            ++selfCalls;
        }
    }
    std::vector<int64_t> levelFields;
    for (const int64_t load : levelLoads) {
        bool seen = false;
        for (const int64_t field : levelFields) {
            if (field == load) {
                seen = true;
                break;
            }
        }
        if (!seen) {
            levelFields.push_back(load);
        }
    }
    if (levelFields.size() != 2) {
        return Fail(error, "SetFrameLevel reads " +
                               std::to_string(levelFields.size()) +
                               " distinct dword field(s) off rcx; the landing "
                               "measured two, level and visible");
    }
    int64_t levelDisp = -1;
    int64_t visibleDisp = -1;
    for (const int64_t field : levelFields) {
        bool stored = false;
        for (const int64_t store : levelStores) {
            if (store == field) {
                stored = true;
                break;
            }
        }
        if (stored && levelDisp < 0) {
            levelDisp = field;
        } else if (!stored && visibleDisp < 0) {
            visibleDisp = field;
        }
    }
    if (levelDisp < 0 || visibleDisp < 0) {
        return Fail(error, "SetFrameLevel's two fields do not split into one "
                           "stored level and one read-only visible flag");
    }
    if (!cmovg) {
        return Fail(error, "SetFrameLevel's cap is no longer a cmovg");
    }
    if (selfCalls != 1) {
        return Fail(error, "SetFrameLevel makes " + std::to_string(selfCalls) +
                               " self-call(s), not one");
    }
    t.setFrameLevel = Mutable(levelSpan.begin);

    // --- the plate's own level assignment -----------------------------------
    //
    // `CGNamePlateFrame::OnLayerUpdate` opens by making the plate level 20 when
    // it is the locked target and 10 otherwise, shifting its children with it.
    // Upstream removes that assignment (`plateLevel_site`, whose comment
    // is "skips the engine's own frame level assignment, levels are set in
    // updateNamePlatePositions") because its replacement pass owns the levels.
    // This plugin must remove it for the same reason, and §62 is the measurement
    // of why: the pass raises a plate to `entries * 10` during the render, but
    // the client's own reset runs on the *next* frame's ascending strata walk,
    // after the walk has already passed the children it drags down -- so an
    // addon frame parented to the plate (ElvUI's cast bar) stops receiving
    // `OnUpdate` and its value freezes.
    //
    // The function is anchored on the alpha decision block `nameplateapi`
    // resolved: that block is inside the layer update, so the block's `.pdata`
    // function *is* the update.  Inside it exactly one direct call has to name
    // the `setFrameLevel` resolved above, and the block's decision has to sit
    // in front of that call in the measured order.
    const uint8_t* const alphaBlock = relations.alphaBlock;
    if (alphaBlock == nullptr) {
        return Fail(error, "the nameplate module did not hand its alpha "
                           "decision block over; the plate's level assignment "
                           "has no anchor");
    }
    if (!InText(image, alphaBlock, 1)) {
        return Fail(error, "the alpha decision block is not in .text");
    }
    Body layerSpan;
    if (body == nullptr || !body(alphaBlock, layerSpan) ||
        layerSpan.begin == nullptr || layerSpan.begin > alphaBlock ||
        alphaBlock >= layerSpan.end || layerSpan.begin < image.text.begin ||
        layerSpan.end > image.text.end) {
        return Fail(error, "the alpha decision block at rva " +
                               Hex(RvaOf(image, alphaBlock)) +
                               " is not in a function the exception directory "
                               "states; the plate's layer update is missing");
    }
    const uint8_t* levelCall = nullptr;
    size_t levelCalls = 0;
    for (const uint8_t* p = layerSpan.begin; p < layerSpan.end; ++p) {
        if (!Room(p, layerSpan.end, 5) || p[0] != 0xE8 ||
            CallTarget(p) != t.setFrameLevel) {
            continue;
        }
        ++levelCalls;
        levelCall = p;
    }
    if (levelCalls != 1) {
        return Fail(error, "the plate's layer update holds " +
                               std::to_string(levelCalls) +
                               " direct call(s) to SetFrameLevel, not one");
    }
    const size_t before = static_cast<size_t>(levelCall - layerSpan.begin);
    const uint8_t* const windowBegin =
        before < kPlateLevelWindow ? layerSpan.begin
                                   : levelCall - kPlateLevelWindow;
    const uint8_t* const ten = FindRun(windowBegin, levelCall, kPlateLevelTen);
    const uint8_t* const twenty =
        FindRun(windowBegin, levelCall, kPlateLevelTwenty);
    const uint8_t* const shift =
        FindRun(windowBegin, levelCall, kPlateLevelShift);
    if (ten == nullptr || twenty == nullptr || shift == nullptr) {
        return Fail(error, "the call to SetFrameLevel inside the plate's layer "
                           "update is not preceded by the 10/20/shiftChildren "
                           "decision");
    }
    const size_t thisLen = sizeof kPlateLevelThis;
    if (!(ten < twenty && twenty < shift) || before < thisLen ||
        std::memcmp(levelCall - thisLen, kPlateLevelThis, thisLen) != 0) {
        return Fail(error, "the plate's level decision is not in the measured "
                           "order: 10, 20, shiftChildren, `mov rcx, rdi`, "
                           "call");
    }
    t.plateLevelCall = Mutable(levelCall);
    // The `E8` and its rel32: five bytes, the whole instruction.  Nop'ing all
    // five is what keeps the surrounding schedule intact -- the call has no
    // stack effect, and every register the block set (edx, ecx, r8d, rcx) is
    // either dead after it or reloaded by the continuation.
    t.plateLevelCallSize = kPlateLevelCallSize;

    // --- everything else ---------------------------------------------------
    t.reposition = Mutable(span.begin);
    t.allowOverlapCell = Mutable(cell);
    t.subobjectOffset = relations.subobjectOffset;
    t.positionOffset = static_cast<size_t>(positionDisp);
    // The out-of-line spelling does not name the frame-side link in the body
    // at all, so there is no displacement to ship; zero says so.
    t.nextOffset = inlineWalk ? static_cast<size_t>(nextDisp) : 0;
    t.depthOffset = depthOffset;
    t.levelOffset = static_cast<size_t>(levelDisp);
    t.visibleOffset = static_cast<size_t>(visibleDisp);
    t.cvarValueOffset = static_cast<size_t>(cvarDisp);
    t.isAtTargetPos = Mutable(hitWrapper);
    t.pointInRect = Mutable(hitLeaf);
    t.geometry.layoutFlags = flags;
    t.geometry.rect = hitRect;
    t.geometry.width = width;
    t.geometry.height = height;
    t.geometry.layoutScale = layoutScale;
    t.geometry.layoutDepth = layoutDepth;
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

    if (!nameplateapi::Ready()) {
        error = "the nameplate module has not resolved, so the frame's "
                "subobject and its vtable are not known";
        return false;
    }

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

    Relations relations;
    relations.subobjectVtable = nameplateapi::Get().subobjectVtable;
    relations.subobjectOffset = nameplateapi::kSubobjectOffset;
    relations.alphaBlock = nameplateapi::Get().alphaBlock;

    Targets t;
    if (!CheckIn(image, relations, BodyFromPdata, t, error)) {
        return false;
    }

    g_targets = t;
    g_ready = true;

    // Zero means the body never spelled the link: the later compiler's
    // out-of-line walk takes it from the object in a lifted leaf instead.
    const std::string nextText =
        t.nextOffset == 0 ? std::string("(out of line)")
                          : "+" + Hex(t.nextOffset);

    wslog::Info(
        "frameapi: reposition %p (plate next %s, position +0x%zx, CVar "
        "+0x%zx, subobject +0x%zx), SetPoint %p, SetFrameDepth %p (m_depth "
        "+0x%zx), SmartScreenRectPositionFrame %p, ResizePending %p, "
        "SetFrameLevel %p (level +0x%zx, visible +0x%zx), plate level call %p "
        "(%zu bytes), allowOverlap cell %p; "
        "geometry flags +0x%zx, rect +0x%zx, width +0x%zx, height +0x%zx, "
        "scale +0x%zx, depth +0x%zx (frame-relative width +0x%zx, height "
        "+0x%zx); hit test %p (leaf %p)",
        static_cast<void*>(t.reposition), nextText.c_str(),
        t.positionOffset, t.cvarValueOffset, t.subobjectOffset,
        static_cast<void*>(t.setPoint), static_cast<void*>(t.setFrameDepth),
        t.depthOffset, static_cast<void*>(t.smartScreenRect),
        static_cast<void*>(t.resizePending),
        static_cast<void*>(t.setFrameLevel), t.levelOffset, t.visibleOffset,
        static_cast<void*>(t.plateLevelCall), t.plateLevelCallSize,
        static_cast<void*>(t.allowOverlapCell), t.geometry.layoutFlags,
        t.geometry.rect, t.geometry.width, t.geometry.height,
        t.geometry.layoutScale, t.geometry.layoutDepth,
        t.subobjectOffset + t.geometry.width,
        t.subobjectOffset + t.geometry.height,
        static_cast<void*>(t.isAtTargetPos), static_cast<void*>(t.pointInRect));
    return true;
}

bool Ready() { return g_ready; }

const Targets& Get() { return g_targets; }

bool NopPlateLevelCallAt(const Targets& targets) {
    if (targets.plateLevelCall == nullptr || targets.plateLevelCallSize == 0) {
        return false;
    }

    // The site is the client's `.text`, which is executable and read-only
    // until the loader's protection is changed.  The old protection is
    // restored on the way out; a failure to restore is not reported separately
    // because the bytes are already written and the function's answer -- "the
    // level call is gone" -- is what its caller acts on.
    DWORD previous = 0;
    if (!VirtualProtect(targets.plateLevelCall, targets.plateLevelCallSize,
                        PAGE_EXECUTE_READWRITE, &previous)) {
        return false;
    }
    std::memset(targets.plateLevelCall, 0x90, targets.plateLevelCallSize);
    FlushInstructionCache(GetCurrentProcess(), targets.plateLevelCall,
                          targets.plateLevelCallSize);
    DWORD ignored = 0;
    VirtualProtect(targets.plateLevelCall, targets.plateLevelCallSize,
                   previous, &ignored);
    return true;
}

bool NopPlateLevelCall() { return g_ready && NopPlateLevelCallAt(g_targets); }

}  // namespace frameapi
