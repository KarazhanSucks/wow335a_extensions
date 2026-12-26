// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
#include "trampoline.h"

#include <windows.h>

#include <cstdio>
#include <cstring>
#include <vector>

#include "decode.h"
#include "detour.h"

namespace hook64 {
namespace {

constexpr size_t kRel32Jmp = 5;

struct Step {
    x64::Insn insn;
    size_t oldOffset = 0;   // within the stolen region
    size_t newOffset = 0;   // within the trampoline
    size_t newLength = 0;   // differs from insn.length when a branch is widened
};

std::string At(uint8_t* p) {
    char buf[32];
    std::snprintf(buf, sizeof buf, "%p", static_cast<void*>(p));
    return buf;
}

const char* OpcodeName(uint8_t op) {
    switch (op) {
        case 0xE0: return "loopne";
        case 0xE1: return "loope";
        case 0xE2: return "loop";
        case 0xE3: return "jrcxz";
        default: return "short branch";
    }
}

// How many bytes may be read at `p` without risking a fault.
//
// The decoder is given a byte count and refuses to read past it, but the count
// has to be true.  Handing it a flat 15 -- the longest an x86 instruction can
// be -- is what every hook library does and is nearly always fine, because a
// function is followed by more code in the same section.  It is not fine for
// the last function in a page, where fifteen bytes can cross into an unmapped
// page, so the committed region is consulted instead of assumed.
size_t ReadableAt(const uint8_t* p) {
    MEMORY_BASIC_INFORMATION mbi;
    if (VirtualQuery(p, &mbi, sizeof(mbi)) != sizeof(mbi)) return 0;
    if (mbi.State != MEM_COMMIT) return 0;
    const uintptr_t start = reinterpret_cast<uintptr_t>(p);
    const uintptr_t end =
        reinterpret_cast<uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
    if (end <= start) return 0;
    const uintptr_t room = end - start;
    return room > 15 ? 15 : static_cast<size_t>(room);
}

}  // namespace

bool BuildTrampoline(uint8_t* target, size_t min_bytes, Trampoline& out,
                     std::string& error) {
    out = Trampoline{};
    error.clear();

    if (min_bytes < kRel32Jmp) min_bytes = kRel32Jmp;

    // --- decode the prologue -------------------------------------------------
    //
    // A terminal instruction ends the function, which is normally a refusal:
    // there is no "rest of the function" to return to.  The exception is the
    // import stub -- `jmp qword ptr [rip+slot]` -- where the terminal
    // instruction is itself the whole entry and is at least as long as the
    // jump this hook writes.  It is copied, and the back jump is omitted.
    std::vector<Step> steps;
    size_t total = 0;
    bool ends_in_terminal = false;
    while (total < min_bytes) {
        const size_t room = ReadableAt(target + total);
        if (room == 0) {
            error = "nothing readable at " + At(target + total);
            return false;
        }
        Step s;
        s.oldOffset = total;
        if (!x64::Decode(target + total, room, s.insn)) {
            error = "cannot decode the instruction at " + At(target + total) +
                    " (offset +" + std::to_string(total) + ")";
            return false;
        }
        total += s.insn.length;
        steps.push_back(s);
        if (s.insn.terminal) {
            ends_in_terminal = true;
            break;
        }
    }
    if (total < min_bytes) {
        error = "the function ends at " + At(target) +
                " before the " + std::to_string(min_bytes) +
                " bytes a jump needs";
        return false;
    }

    // --- layout --------------------------------------------------------------
    //
    // Every short branch is widened here or refused here, which is what makes
    // the emit pass below safe: by the time it runs, `relative` implies a
    // four-byte displacement and no field is ever written wider than it is.
    size_t newTotal = 0;
    for (Step& s : steps) {
        const uint8_t* bytes = target + s.oldOffset;
        s.newOffset = newTotal;
        s.newLength = s.insn.length;

        if (s.insn.relative && s.insn.relSize == 1) {
            const uint8_t op = bytes[s.insn.relOffset - 1];
            if (op == 0xEB) {
                s.newLength = 5;            // jmp rel32
            } else if (op >= 0x70 && op <= 0x7F) {
                s.newLength = 6;            // 0F 8x rel32
            } else {
                // loop / loope / loopne / jrcxz.  These have no long form at
                // all, so there is no encoding that reaches further.  Naming
                // which one turns a generic failure into a fact about the
                // target that the next person does not have to re-derive.
                error = std::string("cannot relocate a `") + OpcodeName(op) +
                        "` at " + At(target + s.oldOffset) +
                        " -- it has no long form";
                return false;
            }
        }
        newTotal += s.newLength;
    }

    // --- allocate ------------------------------------------------------------
    const size_t blockSize = newTotal + (ends_in_terminal ? 0 : kRel32Jmp);
    uint8_t* code = detour::AllocateNear(target, blockSize);
    if (!code) {
        error = "no executable memory within rel32 reach of " + At(target);
        return false;
    }

    // --- emit ----------------------------------------------------------------
    //
    // A RIP-relative operand and a relative branch are both measured from the
    // end of their instruction, so one correction covers both: the distance
    // the end moved by.  For a widened branch the end moved further than the
    // instruction grew, because the displacement field grew too -- which is
    // why this uses each instruction's own new length rather than the region's.
    for (const Step& s : steps) {
        const uint8_t* src = target + s.oldOffset;
        uint8_t* dst = code + s.newOffset;

        const int64_t oldEnd =
            reinterpret_cast<int64_t>(target + s.oldOffset + s.insn.length);
        const int64_t newEnd =
            reinterpret_cast<int64_t>(code + s.newOffset + s.newLength);
        const int64_t shift = oldEnd - newEnd;

        if (s.newLength != s.insn.length) {
            const uint8_t op = src[s.insn.relOffset - 1];
            const int32_t oldDisp = static_cast<int8_t>(src[s.insn.relOffset]);
            const int64_t branchTarget = oldEnd + oldDisp;
            const int32_t rel = static_cast<int32_t>(branchTarget - newEnd);

            if (op == 0xEB) {
                dst[0] = 0xE9;
                std::memcpy(dst + 1, &rel, sizeof(rel));
            } else {
                dst[0] = 0x0F;
                dst[1] = static_cast<uint8_t>(0x80 + (op - 0x70));
                std::memcpy(dst + 2, &rel, sizeof(rel));
            }
            continue;
        }

        std::memcpy(dst, src, s.insn.length);

        if (s.insn.ripRelative) {
            int32_t disp;
            std::memcpy(&disp, src + s.insn.ripDispOffset, sizeof(disp));
            const int32_t fixed = static_cast<int32_t>(disp + shift);
            std::memcpy(dst + s.insn.ripDispOffset, &fixed, sizeof(fixed));
        } else if (s.insn.relative) {
            // Four bytes, always: the layout pass widened every 8-bit branch
            // or refused the whole thing.
            int32_t disp;
            std::memcpy(&disp, src + s.insn.relOffset, sizeof(disp));
            const int32_t fixed = static_cast<int32_t>(disp + shift);
            std::memcpy(dst + s.insn.relOffset, &fixed, sizeof(fixed));
        }
    }

    // --- the way back --------------------------------------------------------
    if (!ends_in_terminal) {
        uint8_t* back = code + newTotal;
        const int64_t resume = reinterpret_cast<int64_t>(target + total);
        const int64_t here = reinterpret_cast<int64_t>(back) + kRel32Jmp;
        const int64_t delta = resume - here;
        if (delta < INT32_MIN || delta > INT32_MAX) {
            VirtualFree(code, 0, MEM_RELEASE);
            error = "the trampoline landed out of reach of " + At(target);
            return false;
        }
        back[0] = 0xE9;
        const int32_t rel = static_cast<int32_t>(delta);
        std::memcpy(back + 1, &rel, sizeof(rel));
    }

    FlushInstructionCache(GetCurrentProcess(), code, blockSize);

    out.code = code;
    out.size = blockSize;
    out.stolen = total;
    out.terminal = ends_in_terminal;
    return true;
}

}  // namespace hook64
