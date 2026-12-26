// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// The visibility block and the screen function it calls, derived from the
// client's own bytes.  the design notes is the measurement and
// `the analysis scripts` is the re-derivation.
//
// visible_api.h says what the two shapes are and why upstream needs them.
// This file is the derivation.  It begins at the one byte run every release
// shares -- the `addss` of the client's 0.6666667 between the name-position
// call and the screen call -- and then reads the two shapes apart from the
// bytes on either side of the slot-8 call:
//
//   inlined      `mov rcx,<unit>` immediately before `call [rax+0x40]`, and the
//                five-byte `lea rdx,[rsp+d]` before that; the screen call is
//                followed by `test al,al; je <deny>`.
//   standalone   the unit is already in `rcx`, so no `mov rcx` is there; the
//                block is inside a `.pdata` body that starts at the function
//                and begins within 0x40 bytes of the name-position setup.
//
// Both shapes then name `getScreenCoords` through the `E8 rel32` after the
// core, and that function is identified by its own body: the camera pointer at
// `cameraOffset`, the three `subss` from `cameraPositionOffset`, the rect
// quartet and the four-bit mask tail.  The camera offsets arrive as arguments
// from `cameraapi`, so a release that moved the camera is reported as this
// module's refusal rather than as a plate placed against a stale matrix.
//
// The shapes below are raw bytes rather than a disassembly, as in
// camera_api.cpp and focus_api.cpp.  Every scan is held to an exact count, so
// a stray match is a refusal rather than a wrong answer, and every refusal
// names the step that disagreed.

#include "client/visible_api.h"

#include "client/camera_api.h"
#include "client/image.h"
#include "log.h"

#include <cstring>
#include <string>
#include <vector>

#include <windows.h>

namespace visibleapi {
namespace {

// --- small things -----------------------------------------------------------

uint8_t* Mutable(const uint8_t* p) { return const_cast<uint8_t*>(p); }

const uint8_t* Add(const uint8_t* at, int64_t delta) {
    return reinterpret_cast<const uint8_t*>(
        static_cast<intptr_t>(reinterpret_cast<uintptr_t>(at)) + delta);
}

int64_t ReadI32(const uint8_t* p) {
    const uint32_t raw = static_cast<uint32_t>(p[0]) |
                         static_cast<uint32_t>(p[1]) << 8 |
                         static_cast<uint32_t>(p[2]) << 16 |
                         static_cast<uint32_t>(p[3]) << 24;
    return static_cast<int32_t>(raw);
}

uint64_t RvaOf(const Image& image, const uint8_t* p) {
    return static_cast<uint64_t>(reinterpret_cast<uintptr_t>(p) -
                                 reinterpret_cast<uintptr_t>(image.base));
}

bool Room(const uint8_t* p, const uint8_t* end, size_t n) {
    return p <= end && static_cast<size_t>(end - p) >= n;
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

bool Fail(std::string& error, const std::string& text) {
    error = text;
    return false;
}

std::string Hex(uint64_t v) {
    static const char kDigits[] = "0123456789abcdef";
    std::string out;
    do {
        out.insert(out.begin(), kDigits[v & 0xF]);
        v >>= 4;
    } while (v != 0);
    return "0x" + out;
}

// --- instruction shapes ------------------------------------------------------
//
// A handful of decoders, each narrow enough that an immediate byte cannot be
// mistaken for the instruction it is inside.  Every one refuses a REX prefix it
// does not expect rather than guessing what the extra bits mean.

struct RegReg {
    uint8_t dst = 0;
    uint8_t src = 0;
};

// `REX.W + 8B /r` with mod=11: `mov r64, r64`.
bool DecodeMovRR(const uint8_t* p, const uint8_t* end, RegReg& out) {
    if (!Room(p, end, 3)) {
        return false;
    }
    if ((p[0] & 0xF0) != 0x40 || (p[0] & 0x08) == 0) {
        return false;
    }
    if (p[1] != 0x8B || (p[2] & 0xC0) != 0xC0) {
        return false;
    }
    out.dst = static_cast<uint8_t>(((p[2] >> 3) & 7) | ((p[0] & 0x04) ? 8 : 0));
    out.src = static_cast<uint8_t>((p[2] & 7) | ((p[0] & 0x01) ? 8 : 0));
    return true;
}

// `REX.W + 8B /r` with mod=00, no SIB and no RIP: `mov r64, [r64]`.  The
// destination is required to be `rax`, which is what the name-position call's
// vtable load uses.
bool DecodeMovRaxLoad(const uint8_t* p, const uint8_t* end, uint8_t& base) {
    if (!Room(p, end, 3)) {
        return false;
    }
    if (p[0] != 0x48 || p[1] != 0x8B) {
        return false;
    }
    const uint8_t modrm = p[2];
    if ((modrm & 0xC0) != 0x00 || ((modrm >> 3) & 7) != 0) {
        return false;
    }
    const uint8_t rm = modrm & 7;
    if (rm == 4 || rm == 5) {
        return false;
    }
    base = rm;
    return true;
}

// One SSE instruction whose second operand is memory: `F3 0F op /r` with a
// base register and no index.  Both displacement widths occur in the screen
// function's body -- the camera position is at +0x10, which encodes as a disp8,
// and the rect at +0xb8, which encodes as a disp32 -- so the decoder reports
// the instruction's length and every caller steps by it rather than assuming
// one width.  No REX prefix is accepted: every instruction this module reads
// uses xmm0-xmm7 and a base below r8.
struct SseMem {
    uint8_t len = 0;
    uint8_t reg = 0;   // the xmm register, 0-7
    uint8_t base = 0;  // the base GPR, 0-7
    int64_t disp = 0;
};

bool DecodeSseMem(const uint8_t* p, const uint8_t* end, uint8_t op2,
                  SseMem& out) {
    if (!Room(p, end, 4)) {
        return false;
    }
    if (p[0] != 0xF3 || p[1] != 0x0F || p[2] != op2) {
        return false;
    }
    const uint8_t modrm = p[3];
    const uint8_t mod = static_cast<uint8_t>(modrm >> 6);
    const uint8_t rm = modrm & 7;
    if (rm == 4) {
        return false;  // SIB: every operand this module reads is [reg+disp]
    }
    if (mod == 0 && rm == 5) {
        return false;  // RIP-relative, which has no base register
    }
    size_t len = 4;
    int64_t disp = 0;
    if (mod == 1) {
        if (!Room(p, end, 5)) {
            return false;
        }
        disp = static_cast<int8_t>(p[4]);
        len = 5;
    } else if (mod == 2) {
        if (!Room(p, end, 8)) {
            return false;
        }
        disp = ReadI32(p + 4);
        len = 8;
    }
    out.len = static_cast<uint8_t>(len);
    out.reg = static_cast<uint8_t>((modrm >> 3) & 7);
    out.base = rm;
    out.disp = disp;
    return true;
}

// The common trailer of the three `[rsp + d]` decoders below: `m` points at
// the modrm, which selects a base-only SIB (0x24 = no index, base rsp) and a
// disp8 or disp32.  What comes back is the operand's length -- modrm, SIB and
// displacement -- which the callers add to their own opcode length: the SSE
// instructions carry three opcode bytes and the `lea` two.
bool DecodeRspOperand(const uint8_t* m, const uint8_t* end, uint8_t modrm8,
                      uint8_t modrm32, uint8_t& disp, uint8_t& len) {
    if (!Room(m, end, 3) || (m[0] != modrm8 && m[0] != modrm32) ||
        m[1] != 0x24) {
        return false;
    }
    if (m[0] == modrm8) {
        disp = m[2];
        len = 3;
        return true;
    }
    if (!Room(m, end, 6)) {
        return false;
    }
    const int64_t d = ReadI32(m + 2);
    if (d < 0 || d > 0xFF) {
        return false;
    }
    disp = static_cast<uint8_t>(d);
    len = 6;
    return true;
}

// `F3 0F 10 44 24 dd`: `movss xmm0, [rsp+dd]`.
bool DecodeMovssXmm0Rsp(const uint8_t* p, const uint8_t* end, uint8_t& disp,
                        uint8_t& len) {
    if (!Room(p, end, 4) || p[0] != 0xF3 || p[1] != 0x0F || p[2] != 0x10) {
        return false;
    }
    uint8_t operand = 0;
    if (!DecodeRspOperand(p + 3, end, 0x44, 0x84, disp, operand)) {
        return false;
    }
    len = static_cast<uint8_t>(3 + operand);
    return true;
}

// `F3 0F 11 44 24 dd`: `movss [rsp+dd], xmm0`.
bool DecodeMovssRspXmm0(const uint8_t* p, const uint8_t* end, uint8_t& disp,
                        uint8_t& len) {
    if (!Room(p, end, 4) || p[0] != 0xF3 || p[1] != 0x0F || p[2] != 0x11) {
        return false;
    }
    uint8_t operand = 0;
    if (!DecodeRspOperand(p + 3, end, 0x44, 0x84, disp, operand)) {
        return false;
    }
    len = static_cast<uint8_t>(3 + operand);
    return true;
}

// `48 8D 54 24 dd`: `lea rdx, [rsp+dd]`.
bool DecodeLeaRdxRsp(const uint8_t* p, const uint8_t* end, uint8_t& disp,
                     uint8_t& len) {
    if (!Room(p, end, 3) || p[0] != 0x48 || p[1] != 0x8D) {
        return false;
    }
    uint8_t operand = 0;
    if (!DecodeRspOperand(p + 2, end, 0x54, 0x94, disp, operand)) {
        return false;
    }
    len = static_cast<uint8_t>(2 + operand);
    return true;
}

// --- the core ----------------------------------------------------------------

struct Core {
    const uint8_t* at = nullptr;     // `movss xmm0, [rsp+d+8]`
    uint8_t local = 0;               // d
    uint8_t size = 0;                // through `xor r9d, r9d`
    const uint8_t* addss = nullptr;  // the placement `addss`
};

// Every occurrence of the core in `.text`:
//
//   F3 0F 10 44 24 d+8      movss xmm0, [rsp+d+8]
//   48 8D 54 24 d           lea   rdx, [rsp+d]
//   F3 0F 58 05 <disp32>    addss xmm0, [placement]
//   45 33 C9                xor   r9d, r9d
//
// The two stack displacements are read and required to differ by eight: the
// `movss` reads the z component the `lea` points eight bytes before.  The two
// `[rsp+d]` instructions accept the disp32 form as well as the disp8 one the
// measured releases use, because the stack frame is the client's to change.
//
// The shape alone is not unique -- the client has two more name-position
// screen queries built the same way, adding 2.0 where this block adds the
// placement -- so this function answers with every structural match and
// `CheckIn` keeps the one whose literal is `kClientPlacement`.
std::vector<Core> FindCores(const Image& image) {
    std::vector<Core> out;
    const uint8_t* const end = image.text.end;
    for (const uint8_t* p = image.text.begin; Room(p, end, 6); ++p) {
        uint8_t z = 0;
        uint8_t z_len = 0;
        if (!DecodeMovssXmm0Rsp(p, end, z, z_len)) {
            continue;
        }
        uint8_t local = 0;
        uint8_t lea_len = 0;
        if (!DecodeLeaRdxRsp(p + z_len, end, local, lea_len)) {
            continue;
        }
        if (z != static_cast<uint8_t>(local + 8)) {
            continue;
        }
        const uint8_t* const addss = p + z_len + lea_len;
        if (!Room(addss, end, 11) || addss[0] != 0xF3 || addss[1] != 0x0F ||
            addss[2] != 0x58 || addss[3] != 0x05) {
            continue;
        }
        if (addss[8] != 0x45 || addss[9] != 0x33 || addss[10] != 0xC9) {
            continue;
        }
        Core core;
        core.at = p;
        core.local = local;
        core.size = static_cast<uint8_t>(z_len + lea_len + 11);
        core.addss = addss;
        out.push_back(core);
    }
    return out;
}

// The `mov r8,<out>` / `mov rcx,<world frame>` pair, in either order, then the
// store of the adjusted z back to the same stack local and the screen call.
// Returns the call's address and the callee.
bool ReadCallSetup(const Image& image, const Core& core, uint8_t& world_frame,
                   uint8_t& out_reg, const uint8_t*& call,
                   const uint8_t*& callee, std::string& error) {
    const uint8_t* p = core.at + core.size;
    const uint8_t* const end = image.text.end;

    bool have_frame = false;
    bool have_out = false;
    for (int i = 0; i < 2; ++i) {
        RegReg rr;
        if (!DecodeMovRR(p, end, rr)) {
            return Fail(error, "the visibility block does not set up r8/rcx "
                               "with two `mov r64,r64` instructions");
        }
        if (rr.dst == 8 && !have_out) {
            have_out = true;
            out_reg = rr.src;
        } else if (rr.dst == 1 && !have_frame) {
            have_frame = true;
            world_frame = rr.src;
        } else {
            return Fail(error, "the visibility block's argument setup repeats "
                               "or names a register that is neither r8 nor rcx");
        }
        p += 3;
    }
    if (!have_out || !have_frame) {
        return Fail(error, "the visibility block does not set both r8 and rcx "
                           "before the screen call");
    }

    uint8_t stored = 0;
    uint8_t store_len = 0;
    if (!DecodeMovssRspXmm0(p, end, stored, store_len) ||
        stored != static_cast<uint8_t>(core.local + 8)) {
        return Fail(error, "the visibility block does not store the adjusted z "
                           "back to the local the `movss` read");
    }
    p += store_len;

    if (!Room(p, end, 5) || p[0] != 0xE8) {
        return Fail(error, "the visibility block's screen call is not an "
                           "`E8 rel32` where the core ends");
    }
    call = p;
    const int64_t rel = ReadI32(p + 1);
    callee = Add(p + 5, rel);
    if (callee < image.text.begin || callee >= image.text.end) {
        return Fail(error, "the visibility block's screen call leaves `.text`");
    }
    return true;
}

// --- the screen function -----------------------------------------------------

// The three `subss` from the camera position.  The body subtracts
// `camera->pos_` from the world position one component at a time, and the
// three displacements have to be `p`, `p+4` and `p+8` for one `p`.
bool FindCameraTriple(const Body& body, const Relations& relations,
                      size_t& position_offset, std::string& error) {
    struct Sub {
        uint8_t base;
        int64_t disp;
    };
    std::vector<Sub> subs;
    for (const uint8_t* p = body.begin; Room(p, body.end, 4); ++p) {
        SseMem ins;
        if (DecodeSseMem(p, body.end, 0x5C, ins)) {
            subs.push_back({ins.base, ins.disp});
        }
    }

    bool found = false;
    int64_t offset = 0;
    size_t count = 0;
    for (size_t i = 0; i + 2 < subs.size(); ++i) {
        const Sub& a = subs[i];
        const Sub& b = subs[i + 1];
        const Sub& c = subs[i + 2];
        if (a.base != b.base || a.base != c.base) {
            continue;
        }
        if (b.disp != a.disp + 4 || c.disp != a.disp + 8) {
            continue;
        }
        ++count;
        found = true;
        offset = a.disp;
    }
    if (!found) {
        return Fail(error, "the screen function does not subtract the camera "
                           "position as three `subss` at +0/+4/+8");
    }
    if (count != 1) {
        return Fail(error, "the screen function has more than one candidate "
                           "camera-position triple");
    }
    if (offset != static_cast<int64_t>(relations.cameraPositionOffset)) {
        return Fail(error, "the screen function's camera position is at +" +
                               Hex(static_cast<uint64_t>(offset)) +
                               ", not cameraapi's +" +
                               Hex(relations.cameraPositionOffset));
    }
    position_offset = static_cast<size_t>(offset);
    return true;
}

// An `mov r64, [r64+disp32]` with any registers, used to find the screen
// function's camera pointer load.  The measured body loads it twice -- once
// before the projection and once after -- so the caller counts occurrences
// rather than requiring exactly one.
bool DecodeMovMemDisp32(const uint8_t* p, const uint8_t* end, RegReg& reg,
                        uint8_t& base, int64_t& disp) {
    if (!Room(p, end, 7)) {
        return false;
    }
    if ((p[0] & 0xF0) != 0x40 || (p[0] & 0x08) == 0 || p[1] != 0x8B) {
        return false;
    }
    if ((p[2] & 0xC0) != 0x80) {
        return false;
    }
    const uint8_t rm = p[2] & 7;
    if (rm == 4 || rm == 5) {
        return false;
    }
    reg.dst = static_cast<uint8_t>(((p[2] >> 3) & 7) | ((p[0] & 0x04) ? 8 : 0));
    base = static_cast<uint8_t>(rm | ((p[0] & 0x01) ? 8 : 0));
    disp = ReadI32(p + 3);
    return true;
}

// The rect quartet:
//
//   movss xmmA, [reg+right]     max_x
//   movss xmmC, [reg+top]       max_y
//   subss xmmA, [reg+left]      width
//   subss xmmC, [reg+bottom]    height
//
// with `left == bottom+4`, `top == bottom+8`, `right == bottom+0xC`.  That
// relationship is `Math/Primitives.h`'s packed Rect member order, and it is
// the whole reason the plugin can name the fields rather than four floats.
bool FindRectQuartet(const Body& body, size_t& bottom, size_t& left,
                     size_t& top, size_t& right, std::string& error) {
    bool found = false;
    size_t count = 0;
    for (const uint8_t* p = body.begin; Room(p, body.end, 16); ++p) {
        SseMem max_x;
        if (!DecodeSseMem(p, body.end, 0x10, max_x)) {
            continue;
        }
        const uint8_t* const at_y = p + max_x.len;
        SseMem max_y;
        if (!DecodeSseMem(at_y, body.end, 0x10, max_y)) {
            continue;
        }
        const uint8_t* const at_sub_x = at_y + max_y.len;
        SseMem sub_x;
        if (!DecodeSseMem(at_sub_x, body.end, 0x5C, sub_x)) {
            continue;
        }
        const uint8_t* const at_sub_y = at_sub_x + sub_x.len;
        SseMem sub_y;
        if (!DecodeSseMem(at_sub_y, body.end, 0x5C, sub_y)) {
            continue;
        }
        if (max_x.base != max_y.base || max_x.base != sub_x.base ||
            max_x.base != sub_y.base) {
            continue;
        }
        if (max_x.reg != sub_x.reg || max_y.reg != sub_y.reg) {
            continue;
        }
        if (max_x.disp != sub_x.disp + 8 || max_y.disp != sub_y.disp + 8 ||
            sub_x.disp != sub_y.disp + 4) {
            continue;
        }
        if (sub_y.disp < 0 || sub_y.disp > 0x10000) {
            continue;
        }
        ++count;
        found = true;
        bottom = static_cast<size_t>(sub_y.disp);
        left = static_cast<size_t>(sub_x.disp);
        top = static_cast<size_t>(max_y.disp);
        right = static_cast<size_t>(max_x.disp);
    }
    if (!found) {
        return Fail(error, "the screen function's rect quartet does not have "
                           "the packed `min_y, min_x, max_y, max_x` layout");
    }
    if (count != 1) {
        return Fail(error, "the screen function has more than one candidate "
                           "rect quartet");
    }
    return true;
}

// The mask tail's last statement: `cmp edx, 0xF; mov [rsi], edx; sete al`.
// The four bits are upstream's mask, and `0xF` is the whole of "fully
// visible".  The exact registers are the compiler's and are not read; what is
// required is the comparison and the store, because a mask that stopped being
// four bits would silently change every clamp mode.
bool HasMaskTail(const Body& body) {
    static const uint8_t kTail[] = {0x83, 0xFA, 0x0F, 0x89,
                                    0x16, 0x0F, 0x94, 0xC0};
    for (const uint8_t* p = body.begin; Room(p, body.end, sizeof kTail); ++p) {
        if (std::memcmp(p, kTail, sizeof kTail) == 0) {
            return true;
        }
    }
    return false;
}

// --- the two shapes ----------------------------------------------------------

// Fill the inlined half: the patch site, the two destinations and the three
// argument registers.  Called once the `mov rcx,<unit>` before the slot-8 call
// has said this is the inlined copy.
//
// `screen_call` is the `E8` after the core that `ReadCallSetup` found.  The
// two destinations hang off *that* call, not off the name-position call: the
// client tests the screen function's answer (`test al,al; je <deny>`) and the
// `je`'s fall-through is the continuation.
bool ReadInlinedShape(const Image& image, const Core& core,
                      const uint8_t* screen_call, Targets& out,
                      std::string& error) {
    const uint8_t* const end = image.text.end;
    const uint8_t* const name_call = core.at - 3;
    if (name_call < image.text.begin || name_call[0] != 0xFF ||
        name_call[1] != 0x50 || name_call[2] != 0x40) {
        return Fail(error, "the slot-8 call is not three bytes before the "
                           "visibility core");
    }

    RegReg mov_rcx;
    if (name_call - 3 < image.text.begin ||
        !DecodeMovRR(name_call - 3, end, mov_rcx) || mov_rcx.dst != 1) {
        return Fail(error, "the inlined visibility block does not set rcx "
                           "from the unit");
    }
    const uint8_t unit = mov_rcx.src;

    const uint8_t* const patch = name_call - 8;
    uint8_t lea_disp = 0;
    uint8_t lea_len = 0;
    if (patch < image.text.begin ||
        !DecodeLeaRdxRsp(patch, end, lea_disp, lea_len) || lea_len != 5) {
        return Fail(error, "the five bytes before the inlined block's "
                           "name-position call are not `lea rdx,[rsp+d]`");
    }
    if (lea_disp != core.local) {
        return Fail(error, "the inlined block's two `lea`s name different "
                           "stack locals");
    }

    uint8_t vtable_base = 0;
    if (patch - 3 < image.text.begin ||
        !DecodeMovRaxLoad(patch - 3, end, vtable_base) ||
        vtable_base != unit) {
        return Fail(error, "the inlined block does not load the unit's vtable "
                           "from the same register that is moved to rcx");
    }

    const uint8_t* const after = screen_call + 5;
    if (!Room(after, end, 8) || after[0] != 0x84 || after[1] != 0xC0 ||
        after[2] != 0x0F || after[3] != 0x84) {
        return Fail(error, "the inlined block's screen call is not followed "
                           "by `test al,al; je <deny>`");
    }
    const uint8_t* const deny = Add(after + 8, ReadI32(after + 4));
    const uint8_t* const continuation = after + 8;
    if (deny < image.text.begin || deny >= image.text.end ||
        deny == continuation) {
        return Fail(error, "the inlined block's deny branch does not land "
                           "inside `.text`");
    }

    out.patch = Mutable(patch);
    out.setup = Mutable(patch - 3);
    out.continuation = Mutable(continuation);
    out.deny = Mutable(deny);
    out.unitRegister = unit;
    return true;
}

// Fill the standalone half: the function entry the installer hooks.  Called
// when there is no `mov rcx,<unit>` before the slot-8 call -- the client's
// out-of-line copy already has its first argument in rcx.
bool ReadStandaloneShape(BodyLookup body, const Core& core, Targets& out,
                         std::string& error) {
    Body extent;
    if (body == nullptr || !body(core.at, extent) ||
        extent.begin == nullptr || extent.end <= extent.begin) {
        return Fail(error, "the standalone visibility block has no `.pdata` "
                           "extent");
    }

    // The body begins with the name-position setup: `mov rax,[rcx]` and the
    // `lea rdx,[rsp+d]` that the core repeats.  The block's setup must be
    // within the prologue's first 0x40 bytes -- on the seven releases that
    // inline the block, the containing body starts hundreds of bytes earlier,
    // and treating it as a function would hook the wrong entry.
    const uint8_t* setup = nullptr;
    for (const uint8_t* p = extent.begin; p + 3 <= core.at; ++p) {
        if (p[0] == 0x48 && p[1] == 0x8B && p[2] == 0x01) {
            setup = p;
            break;
        }
    }
    if (setup == nullptr) {
        return Fail(error, "the standalone visibility body has no "
                           "`mov rax,[rcx]` before the block");
    }
    if (static_cast<size_t>(setup - extent.begin) > 0x40) {
        return Fail(error, "the block's name-position setup is " +
                               Hex(static_cast<uint64_t>(setup - extent.begin)) +
                               " bytes into its body, too far to be the "
                               "function's own prologue");
    }

    out.function = Mutable(extent.begin);
    out.setup = Mutable(setup);
    return true;
}

// --- the screen function's identity ------------------------------------------

bool CheckScreenFunction(const Image& image, BodyLookup body,
                         const Relations& relations,
                         const uint8_t* callee, Targets& out,
                         std::string& error) {
    Body extent;
    if (body == nullptr || !body(callee, extent) ||
        extent.begin != callee || extent.end <= extent.begin) {
        return Fail(error, "the screen call does not land on a function's "
                           "`.pdata` entry");
    }

    if (relations.cameraOffset == 0) {
        return Fail(error, "cameraapi did not supply a camera offset");
    }

    size_t position_offset = 0;
    if (!FindCameraTriple(extent, relations, position_offset, error)) {
        return false;
    }

    // The camera pointer load.  Kept after the triple so a body with neither
    // reports the triple, which is the stronger statement.
    size_t camera_loads = 0;
    for (const uint8_t* p = extent.begin; Room(p, extent.end, 7); ++p) {
        RegReg reg;
        uint8_t base = 0;
        int64_t disp = 0;
        if (DecodeMovMemDisp32(p, extent.end, reg, base, disp) &&
            disp == static_cast<int64_t>(relations.cameraOffset)) {
            ++camera_loads;
        }
    }
    if (camera_loads == 0) {
        return Fail(error, "the screen function never loads the camera pointer "
                           "at cameraapi's +" + Hex(relations.cameraOffset));
    }

    size_t bottom = 0;
    size_t left = 0;
    size_t top = 0;
    size_t right = 0;
    if (!FindRectQuartet(extent, bottom, left, top, right, error)) {
        return false;
    }
    if (!HasMaskTail(extent)) {
        return Fail(error, "the screen function has no four-bit mask tail "
                           "(`cmp edx,0xF; mov [mask],edx; sete al`)");
    }

    out.getScreenCoords = Mutable(callee);
    out.rectBottom = bottom;
    out.rectLeft = left;
    out.rectTop = top;
    out.rectRight = right;
    (void)image;
    return true;
}

}  // namespace

bool CheckIn(const Image& image, BodyLookup body, const Relations& relations,
             Targets& out, std::string& error) {
    out = Targets{};
    if (image.base == nullptr || image.text.begin == nullptr ||
        image.text.end <= image.text.begin) {
        return Fail(error, "the image has no executable section");
    }
    if (image.data == nullptr || image.dataCount == 0) {
        return Fail(error, "the image has no data section");
    }

    const std::vector<Core> cores = FindCores(image);
    if (cores.empty()) {
        return Fail(error, "no `movss/lea/addss/xor r9d` visibility core in "
                           "`.text`");
    }
    // The core's shape is not unique: the client also asks for a name
    // position's screen point in two other places, and those copies add 2.0
    // where this one adds the placement.  The literal is what tells them
    // apart.  Only a core whose `addss` names read-only data holding
    // `kClientPlacement` is the block upstream replaces; the rest are
    // counted, not bound.
    const Core* chosen = nullptr;
    if (cores.size() == 1) {
        chosen = &cores[0];
    } else {
        std::vector<const Core*> matching;
        for (const Core& candidate : cores) {
            const uint8_t* at = Add(candidate.addss + 8,
                                    ReadI32(candidate.addss + 4));
            const Region* region = RegionAt(image, at);
            if (region == nullptr || region->writable) {
                continue;
            }
            float value = 0.0f;
            std::memcpy(&value, at, sizeof value);
            if (value == kClientPlacement) {
                matching.push_back(&candidate);
            }
        }
        if (matching.size() != 1) {
            return Fail(error, "`.text` has " +
                                   std::to_string(matching.empty()
                                                      ? cores.size()
                                                      : matching.size()) +
                                   " visibility cores; the client has one");
        }
        chosen = matching[0];
    }
    const Core& core = *chosen;

    uint8_t world_frame = 0;
    uint8_t out_reg = 0;
    const uint8_t* call = nullptr;
    const uint8_t* callee = nullptr;
    if (!ReadCallSetup(image, core, world_frame, out_reg, call, callee,
                       error)) {
        return false;
    }

    // The client's own placement, read out of the `addss` operand.  Read-only
    // data because it is a literal; a writable float that happened to equal it
    // is not the constant upstream replaces.
    const uint8_t* const placement = Add(core.addss + 8, ReadI32(core.addss + 4));
    const Region* placement_region = RegionAt(image, placement);
    if (placement_region == nullptr) {
        return Fail(error, "the placement constant at rva " +
                               Hex(RvaOf(image, placement)) +
                               " is not in a data section");
    }
    if (placement_region->writable) {
        return Fail(error, "the placement constant at rva " +
                               Hex(RvaOf(image, placement)) +
                               " is writable, so it is not a literal");
    }
    float placement_value = 0.0f;
    std::memcpy(&placement_value, placement, sizeof placement_value);
    if (placement_value != kClientPlacement) {
        return Fail(error, "the block adds " + std::to_string(placement_value) +
                               ", not the client's 0.6666667");
    }

    Targets t;
    t.block = Mutable(core.at);
    t.placement = Mutable(placement);
    t.worldFrameRegister = world_frame;
    t.outRegister = out_reg;

    if (!CheckScreenFunction(image, body, relations, callee, t, error)) {
        return false;
    }

    // The shape.  `mov rcx,<unit>` immediately before the slot-8 call is the
    // inlined copy's signature; without it the block is its own function and
    // the unit is already in rcx.  The slot-8 call is three bytes before the
    // core, and the `mov` is the three bytes before it.
    RegReg before_call;
    const uint8_t* const name_call = core.at - 3;
    const bool inlined =
        name_call - 3 >= image.text.begin &&
        DecodeMovRR(name_call - 3, image.text.end, before_call) &&
        before_call.dst == 1;
    if (inlined) {
        if (!ReadInlinedShape(image, core, call, t, error)) {
            return false;
        }
        // The stub stores the three argument registers before it loads its
        // own, so a client that kept an argument in rcx, rdx or r8 is still
        // safe to replace.  The three registers must be distinct all the
        // same: three different arguments cannot live in one, and a scan that
        // read one register three times would be reading a different block.
        if (t.unitRegister == t.worldFrameRegister ||
            t.unitRegister == t.outRegister ||
            t.worldFrameRegister == t.outRegister) {
            return Fail(error, "the inlined visibility block keeps two of its "
                               "three arguments in one register");
        }
    } else if (!ReadStandaloneShape(body, core, t, error)) {
        return false;
    }

    // The body's extent, for the record on both shapes.
    Body extent;
    if (body != nullptr && body(core.at, extent) &&
        extent.end > extent.begin) {
        t.body = Mutable(extent.begin);
        t.bodyBytes = static_cast<size_t>(extent.end - extent.begin);
    }
    if (t.body == nullptr) {
        t.body = t.block;
        t.bodyBytes = 0;
    }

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

    if (!cameraapi::Ready()) {
        error = "the camera offsets the screen function reads are not bound";
        return false;
    }
    const cameraapi::Targets& camera = cameraapi::Get();
    Relations relations;
    relations.cameraOffset = camera.cameraOffset;
    relations.cameraPositionOffset = camera.cameraPositionOffset;
    if (relations.cameraOffset == 0 || relations.cameraPositionOffset == 0) {
        error = "the camera binding has zero offsets";
        return false;
    }

    const uint8_t* const base = image::Base();
    const IMAGE_NT_HEADERS* const nt = image::NtHeaders();
    if (base == nullptr || nt == nullptr) {
        error = "the host module is not a PE image";
        return false;
    }
    const uint8_t* const limit = base + nt->OptionalHeader.SizeOfImage;

    Image img;
    img.base = base;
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
                img.text = region;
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
    img.data = data.data();
    img.dataCount = data.size();

    Targets t;
    if (!CheckIn(img, BodyFromPdata, relations, t, error)) {
        return false;
    }

    g_targets = t;
    g_ready = true;

    wslog::Info(
        "visibleapi: %s block %p, screen %p at +0x%zX/+0x%zX/+0x%zX/+0x%zX, "
        "placement %p%s",
        t.standalone() ? "standalone" : "inlined",
        static_cast<void*>(t.block), static_cast<void*>(t.getScreenCoords),
        t.rectBottom, t.rectLeft, t.rectTop, t.rectRight,
        static_cast<void*>(t.placement),
        t.standalone() ? "" : ", patch site");
    if (!t.standalone()) {
        wslog::Info(
            "visibleapi: inlined patch %p, continuation %p, deny %p, "
            "registers unit=%u frame=%u out=%u",
            static_cast<void*>(t.patch),
            static_cast<void*>(t.continuation), static_cast<void*>(t.deny),
            t.unitRegister, t.worldFrameRegister, t.outRegister);
    }
    return true;
}

bool Ready() { return g_ready; }

const Targets& Get() { return g_targets; }

bool GetScreenCoordsOn(const Targets& targets, void* world_frame,
                       const clientapi::Vec3f& world_pos,
                       clientapi::Vec3f* out, int* mask) {
    if (targets.getScreenCoords == nullptr || world_frame == nullptr ||
        out == nullptr || mask == nullptr) {
        return false;
    }
    using Fn = bool (*)(void*, const clientapi::Vec3f*, clientapi::Vec3f*,
                        int*);
    Fn fn = reinterpret_cast<Fn>(targets.getScreenCoords);
    return fn(world_frame, &world_pos, out, mask);
}

bool GetScreenCoords(void* world_frame, const clientapi::Vec3f& world_pos,
                     clientapi::Vec3f* out, int* mask) {
    return GetScreenCoordsOn(g_targets, world_frame, world_pos, out, mask);
}

namespace {

float FloatAt(const void* base, size_t offset) {
    float value = 0.0f;
    std::memcpy(&value, static_cast<const uint8_t*>(base) + offset,
                sizeof value);
    return value;
}

}  // namespace

void RectExtentsOn(const Targets& targets, const void* world_frame,
                   float& width, float& height) {
    width = 0.0f;
    height = 0.0f;
    if (targets.getScreenCoords == nullptr || world_frame == nullptr) {
        return;
    }
    width = FloatAt(world_frame, targets.rectRight) -
            FloatAt(world_frame, targets.rectLeft);
    height = FloatAt(world_frame, targets.rectTop) -
             FloatAt(world_frame, targets.rectBottom);
}

void RectExtents(const void* world_frame, float& width, float& height) {
    RectExtentsOn(g_targets, world_frame, width, height);
}

}  // namespace visibleapi
