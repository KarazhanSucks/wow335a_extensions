// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// The world frame, derived from the client's own bytes.  the design notes is the
// measurement and `the analysis scripts` is the re-derivation.
//
// world_api.h says what the two halves are.  This file is the derivation.  The
// route begins at the reposition -- frame_api's measurement -- and climbs:
//
//   the only direct E8 in .text whose target is the reposition
//     -> that caller's chain-merged .pdata extent, which is the per-frame
//        world-frame update
//     -> `test byte [frame+disp], 1` in its body, the gate
//     -> `je` whose target is the end of the block
//     -> `mov rcx, frame` three bytes before the call
//     -> `and dword [frame+disp], 0xfffffffe` at call+5, the clear
//     -> a `movss [frame+disp+4]` read in the same extent, scene_time_
//
// The gate, the call and the clear are one measurement rather than three: the
// `je` has to land exactly past the clear, and the `mov rcx, frame` has to sit
// exactly where the call's first argument is set.  A release that moved any one
// of them refuses rather than binding a plausible address.
//
// The class comes from the other end, through RTTI, because nothing at the
// call site names it:
//
//   the unique ".?AVCGWorldFrame@@" string
//     -> the type descriptor sixteen bytes before it, whose spare qword is zero
//     -> exactly two complete object locators naming it, at offsets 0 and 0x38
//     -> the primary locator, named by exactly one qword: the vtable's [-1]
//     -> exactly two RIP leas of that vtable in .text
//     -> the constructor and the deleting destructor
//
// The constructor copies its `this` out of rcx exactly once and stores that one
// copied register through RIP exactly once; that store is
// `s_currentWorldFrame`.  The destructor copies `this` twice, self-xors a
// register, and stores that zeroed register through RIP three times -- the
// first of them the same cell, and all three distinct.  Both halves of that
// provenance are required: a constructor that stores some other register, a
// destructor whose first store is a different cell, or a pair with any other
// count refuses.
//
// Note on reading whole bodies by byte.  The shapes below are raw bytes, not
// decoded instructions, so a run inside an immediate can match.  That is why
// every counter is exact and why the two functions are identified by a
// *pattern of counts* rather than by the first match: the update has exactly
// one matching gate, the constructor exactly one `mov r64, rcx` and one store
// from it, and the destructor exactly three stores from one self-xored
// register.  Overlapping decodes cannot produce that combination by accident
// without also breaking one of the exact counts.

#include "client/world_api.h"

#include "client/frame_api.h"
#include "client/image.h"
#include "log.h"

#include <cstring>
#include <string>
#include <vector>

#include <windows.h>

namespace worldapi {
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
    return static_cast<uint32_t>(p[0]) |
           static_cast<uint32_t>(p[1]) << 8 |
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
// Each decodes one instruction and reports the fields the check needs.  A REX
// prefix is optional where the measured instruction has none and the base
// register could in principle be r8..r15; the ModRM helpers take the REX byte
// (zero when absent).

const uint8_t* CallTarget(const uint8_t* p) {
    return Add(p + 5, ReadI32(p + 1));
}

// `test byte ptr [base+disp32], imm8` (`F6 /0`).  Measured as
// `f6 87 f0 0c 00 00 01` (rdi, +0xcf0, 1): seven bytes.
bool TestByteShape(const uint8_t* p, const uint8_t* end, uint8_t& base,
                   int64_t& disp, uint8_t& imm, size_t& size) {
    size_t i = 0;
    uint8_t rex = 0;
    if (Room(p, end, 1) && (p[0] & 0xF0) == 0x40) {
        rex = p[0];
        i = 1;
    }
    if (!Room(p, end, i + 7) || p[i] != 0xF6 ||
        (rex & 0x0E) != 0) {  // W, R and X clear; B may extend the base
        return false;
    }
    const uint8_t modrm = p[i + 1];
    const uint8_t rm = modrm & 7;
    if ((modrm >> 6) != 2 || ((modrm >> 3) & 7) != 0 || rm == 4 || rm == 5) {
        return false;
    }
    base = static_cast<uint8_t>(rm | ((rex & 1) ? 8 : 0));
    disp = ReadI32(p + i + 2);
    imm = p[i + 6];
    size = i + 7;
    return true;
}

// `and dword ptr [base+disp32], 0xfffffffe` (`83 /4 ib` with imm8 0xfe).
// Measured as `83 a7 f0 0c 00 00 fe`: seven bytes.  The size is reported
// rather than assumed because the next landing overwrites exactly this span.
bool AndClearShape(const uint8_t* p, const uint8_t* end, uint8_t& base,
                   int64_t& disp, size_t& size) {
    size_t i = 0;
    uint8_t rex = 0;
    if (Room(p, end, 1) && (p[0] & 0xF0) == 0x40) {
        rex = p[0];
        i = 1;
    }
    if (!Room(p, end, i + 7) || p[i] != 0x83 ||
        (rex & 0x0E) != 0) {
        return false;
    }
    const uint8_t modrm = p[i + 1];
    const uint8_t rm = modrm & 7;
    if ((modrm >> 6) != 2 || ((modrm >> 3) & 7) != 4 || rm == 4 || rm == 5) {
        return false;
    }
    if (p[i + 6] != 0xFE) {
        return false;
    }
    base = static_cast<uint8_t>(rm | ((rex & 1) ? 8 : 0));
    disp = ReadI32(p + i + 2);
    size = i + 7;
    return true;
}

// `mov rcx, base`, in either encoding (`8B /r` with reg=rcx, or `89 /r` with
// rm=rcx).  Measured as `48 8b cf`: three bytes.
bool MovRcxFromShape(const uint8_t* p, const uint8_t* end, uint8_t base) {
    if (!Room(p, end, 3) || (p[0] & 0xF8) != 0x48 || (p[2] >> 6) != 3) {
        return false;
    }
    const uint8_t rm =
        static_cast<uint8_t>((p[2] & 7) | ((p[0] & 1) ? 8 : 0));
    const uint8_t reg =
        static_cast<uint8_t>(((p[2] >> 3) & 7) | ((p[0] & 4) ? 8 : 0));
    if (p[1] == 0x8B) {
        return reg == 1 && rm == base;
    }
    if (p[1] == 0x89) {
        return rm == 1 && reg == base;
    }
    return false;
}

// `mov r64, rcx`: the constructor and destructor's copy of `this`.  The
// destination is reported because the store that follows is matched to it.
bool MovFromRcxShape(const uint8_t* p, const uint8_t* end, uint8_t& dest) {
    if (!Room(p, end, 3) || (p[0] & 0xF8) != 0x48 || (p[2] >> 6) != 3) {
        return false;
    }
    const uint8_t rm =
        static_cast<uint8_t>((p[2] & 7) | ((p[0] & 1) ? 8 : 0));
    const uint8_t reg =
        static_cast<uint8_t>(((p[2] >> 3) & 7) | ((p[0] & 4) ? 8 : 0));
    if (p[1] == 0x8B && rm == 1) {
        dest = reg;
        return true;
    }
    if (p[1] == 0x89 && reg == 1) {
        dest = rm;
        return true;
    }
    return false;
}

// `mov qword ptr [rip+disp32], r64`: the writes to `s_currentWorldFrame` and
// the destructor's two neighbours.  The register is reported so the check can
// follow the constructor's copy and the destructor's zero.
bool RipStoreShape(const uint8_t* p, const uint8_t* end, const uint8_t*& target,
                   uint8_t& src) {
    if (!Room(p, end, 7) || (p[0] & 0xF8) != 0x48 || p[1] != 0x89 ||
        (p[2] & 0xC7) != 0x05) {
        return false;
    }
    target = Add(p + 7, ReadI32(p + 3));
    src = static_cast<uint8_t>(((p[2] >> 3) & 7) | ((p[0] & 4) ? 8 : 0));
    return true;
}

// `self-xor`: `33 /r` with reg == rm, optionally under a REX.  `45 33 e4`
// zeroes r12d; the W bit does not matter because either width zeroes the
// register the store later reads.
bool SelfXorShape(const uint8_t* p, const uint8_t* end, uint8_t& reg) {
    size_t i = 0;
    uint8_t rex = 0;
    if (Room(p, end, 1) && (p[0] & 0xF0) == 0x40) {
        rex = p[0];
        i = 1;
    }
    if (!Room(p, end, i + 2) || p[i] != 0x33 || (p[i + 1] >> 6) != 3) {
        return false;
    }
    const uint8_t modrm = p[i + 1];
    const uint8_t rm =
        static_cast<uint8_t>((modrm & 7) | ((rex & 1) ? 8 : 0));
    const uint8_t r =
        static_cast<uint8_t>(((modrm >> 3) & 7) | ((rex & 4) ? 8 : 0));
    if (rm != r) {
        return false;
    }
    reg = rm;
    return true;
}

// `movss xmmN, dword ptr [base+disp32]` (`F3 0F 10 /r`, mod=10): the read of
// `scene_time_`.  The base is rdi on every release measured, so a REX is not
// part of the shape.
bool MovssLoadShape(const uint8_t* p, const uint8_t* end, uint8_t& base,
                    int64_t& disp) {
    if (!Room(p, end, 8) || p[0] != 0xF3 || p[1] != 0x0F || p[2] != 0x10) {
        return false;
    }
    const uint8_t modrm = p[3];
    const uint8_t rm = modrm & 7;
    if ((modrm >> 6) != 2 || rm == 4 || rm == 5) {
        return false;
    }
    base = rm;
    disp = ReadI32(p + 4);
    return true;
}

// `REX.W 8D /r [rip+disp32]`: a lea of the vtable.
bool RipLeaShape(const uint8_t* p, const uint8_t* end, const uint8_t*& target) {
    if (!Room(p, end, 7) || (p[0] & 0xF8) != 0x48 || p[1] != 0x8D ||
        (p[2] & 0xC7) != 0x05) {
        return false;
    }
    target = Add(p + 7, ReadI32(p + 3));
    return true;
}

// --- the constructor and destructor -----------------------------------------

struct Store {
    const uint8_t* at = nullptr;
    const uint8_t* target = nullptr;
    uint8_t src = 0;
};

struct BodyFacts {
    std::vector<uint8_t> copies;  // destinations of `mov r64, rcx`
    std::vector<Store> stores;    // RIP stores, in address order
    std::vector<uint8_t> zeroed;  // registers a self-xor zeroes, with repeats
};

BodyFacts Facts(const Body& body) {
    BodyFacts facts;
    for (const uint8_t* p = body.begin; p < body.end; ++p) {
        uint8_t dest = 0;
        if (MovFromRcxShape(p, body.end, dest)) {
            facts.copies.push_back(dest);
        }
        const uint8_t* target = nullptr;
        uint8_t src = 0;
        if (RipStoreShape(p, body.end, target, src)) {
            Store store;
            store.at = p;
            store.target = target;
            store.src = src;
            facts.stores.push_back(store);
        }
        uint8_t reg = 0;
        if (SelfXorShape(p, body.end, reg)) {
            facts.zeroed.push_back(reg);
        }
    }
    return facts;
}

bool ZeroedHere(const BodyFacts& facts, uint8_t reg) {
    for (const uint8_t r : facts.zeroed) {
        if (r == reg) {
            return true;
        }
    }
    return false;
}

// The constructor's one copied-`this` store, or null and a reason.
const uint8_t* CtorCell(const Image& image, const BodyFacts& facts,
                        std::string& why) {
    if (facts.copies.size() != 1) {
        why = "it copies its this " + std::to_string(facts.copies.size()) +
              " time(s), where the constructor copies it once";
        return nullptr;
    }
    const uint8_t copied = facts.copies[0];
    const uint8_t* cell = nullptr;
    size_t count = 0;
    for (const Store& store : facts.stores) {
        if (store.src != copied) {
            continue;
        }
        cell = store.target;
        ++count;
    }
    if (count != 1) {
        why = "it stores the copied this " + std::to_string(count) +
              " time(s) through RIP, where the constructor stores it once";
        return nullptr;
    }
    const Region* const region = RegionAt(image, cell);
    if (region == nullptr || !region->writable) {
        why = "the copied this goes to rva " + Hex(RvaOf(image, cell)) +
              ", which is not writable data";
        return nullptr;
    }
    return cell;
}

// The destructor's first zeroed-register store, or null and a reason.
const uint8_t* DtorCell(const Image& image, const BodyFacts& facts,
                        std::string& why) {
    for (size_t i = 0; i < facts.zeroed.size(); ++i) {
        const uint8_t reg = facts.zeroed[i];
        bool seen = false;
        for (size_t j = 0; j < i; ++j) {
            if (facts.zeroed[j] == reg) {
                seen = true;
                break;
            }
        }
        if (seen || !ZeroedHere(facts, reg)) {
            continue;
        }
        std::vector<const Store*> stores;
        for (const Store& store : facts.stores) {
            if (store.src == reg) {
                stores.push_back(&store);
            }
        }
        if (stores.size() != 3) {
            continue;
        }
        bool distinct = true;
        bool writable = true;
        for (size_t a = 0; a < stores.size(); ++a) {
            const Region* const region = RegionAt(image, stores[a]->target);
            if (region == nullptr || !region->writable) {
                writable = false;
            }
            for (size_t b = a + 1; b < stores.size(); ++b) {
                if (stores[a]->target == stores[b]->target) {
                    distinct = false;
                }
            }
        }
        if (distinct && writable) {
            return stores[0]->target;
        }
    }
    why = "no self-xored register is stored to three distinct writable cells";
    return nullptr;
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
    if (relations.reposition == nullptr) {
        return Fail(error, "the frame module did not name the reposition");
    }

    // --- the update: the reposition's only direct caller --------------------
    const uint8_t* callAt = nullptr;
    for (const uint8_t* p = image.text.begin; Room(p, image.text.end, 5); ++p) {
        if (p[0] != 0xE8 || CallTarget(p) != relations.reposition) {
            continue;
        }
        if (callAt != nullptr) {
            return Fail(error, "the reposition at rva " +
                                   Hex(RvaOf(image, relations.reposition)) +
                                   " has more than one direct caller; the "
                                   "world update is not unique");
        }
        callAt = p;
    }
    if (callAt == nullptr) {
        return Fail(error, "no direct call to the reposition at rva " +
                               Hex(RvaOf(image, relations.reposition)) +
                               " in .text; the world update is missing");
    }

    Body update;
    if (body == nullptr || !body(callAt, update) || update.begin == nullptr ||
        update.begin > callAt || callAt >= update.end ||
        update.begin < image.text.begin || update.end > image.text.end) {
        return Fail(error, "the reposition's caller at rva " +
                               Hex(RvaOf(image, callAt)) +
                               " is not inside a function the exception "
                               "directory states; the update has no bound");
    }

    // --- the gate, the call and the clear -----------------------------------
    const uint8_t* const clearAt = callAt + 5;
    uint8_t frameBase = 0;
    int64_t dirtyDisp = 0;
    size_t clearSize = 0;
    if (!Room(clearAt, update.end, 7) ||
        !AndClearShape(clearAt, update.end, frameBase, dirtyDisp, clearSize)) {
        return Fail(error, "the instruction at rva " +
                               Hex(RvaOf(image, clearAt)) +
                               " is not `and dword ptr [frame+disp], "
                               "0xfffffffe`; the dirty clear is not where the "
                               "call leaves it");
    }
    if (dirtyDisp < 0) {
        return Fail(error, "the dirty flags live at a negative displacement");
    }
    if (callAt < update.begin + 3 ||
        !MovRcxFromShape(callAt - 3, update.end, frameBase)) {
        return Fail(error, "the three bytes before the reposition call are not "
                           "`mov rcx, <frame>`; the call's argument is not the "
                           "object the clear touches");
    }

    const uint8_t* guardAt = nullptr;
    size_t guardSize = 0;
    for (const uint8_t* p = update.begin; p < update.end; ++p) {
        uint8_t base = 0;
        int64_t disp = 0;
        uint8_t imm = 0;
        size_t size = 0;
        if (!TestByteShape(p, update.end, base, disp, imm, size)) {
            continue;
        }
        if (base != frameBase || disp != dirtyDisp || imm != kDirtyBit) {
            continue;
        }
        if (guardAt != nullptr) {
            return Fail(error, "the update tests bit " +
                                   std::to_string(kDirtyBit) + " at +" +
                                   Hex(static_cast<uint64_t>(dirtyDisp)) +
                                   " in more than one place");
        }
        guardAt = p;
        guardSize = size;
    }
    if (guardAt == nullptr) {
        return Fail(error, "the update never tests bit " +
                               std::to_string(kDirtyBit) + " of [+" +
                               Hex(static_cast<uint64_t>(dirtyDisp)) +
                               "]; the nameplate gate is gone");
    }
    if (guardAt >= callAt) {
        return Fail(error, "the nameplate gate at rva " +
                               Hex(RvaOf(image, guardAt)) +
                               " is after the reposition call, not before it");
    }
    if (!Room(guardAt + guardSize, update.end, 2) ||
        guardAt[guardSize] != 0x74) {
        return Fail(error, "the nameplate gate at rva " +
                               Hex(RvaOf(image, guardAt)) +
                               " is not followed by a short `je`");
    }
    const uint8_t* const skipAt =
        Add(guardAt + guardSize + 2,
            static_cast<int8_t>(guardAt[guardSize + 1]));
    if (skipAt != clearAt + clearSize) {
        return Fail(error, "the gate's `je` lands at rva " +
                               Hex(RvaOf(image, skipAt)) +
                               ", not past the dirty clear at rva " +
                               Hex(RvaOf(image, clearAt + clearSize)));
    }

    // `scene_time_` is the float immediately after the flags.  The 32-bit
    // source states the adjacency (m_namePlateFlags, then m_elapsedSec), and
    // the read is required to be off the same register, at that displacement.
    size_t sceneReads = 0;
    for (const uint8_t* p = update.begin; p < update.end; ++p) {
        uint8_t base = 0;
        int64_t disp = 0;
        if (MovssLoadShape(p, update.end, base, disp) && base == frameBase &&
            disp == dirtyDisp + 4) {
            ++sceneReads;
        }
    }
    if (sceneReads == 0) {
        return Fail(error, "the update never reads a float at [+" +
                               Hex(static_cast<uint64_t>(dirtyDisp + 4)) +
                               "] off the frame; scene_time_ is not adjacent "
                               "to the dirty flags");
    }

    // --- the class, from RTTI ----------------------------------------------
    const char kName[] = ".?AVCGWorldFrame@@";
    const std::vector<const uint8_t*> names = FindInData(
        image, reinterpret_cast<const uint8_t*>(kName), sizeof(kName));
    if (names.size() != 1) {
        return Fail(error, "the image's data holds " +
                               std::to_string(names.size()) +
                               " occurrence(s) of \"" + kName +
                               "\"; the class's name is not unique");
    }
    if (RvaOf(image, names[0]) < 0x10) {
        return Fail(error, "the class's name is too near the image's start for "
                           "a type descriptor");
    }
    const uint8_t* const descriptor = names[0] - 0x10;
    if (ReadU64(descriptor + 8) != 0) {
        return Fail(error, "the type descriptor's spare qword is not zero");
    }
    const uint32_t descriptorRva =
        static_cast<uint32_t>(RvaOf(image, descriptor));

    uint8_t descriptorNeedle[4];
    PutU32(descriptorNeedle, descriptorRva);
    std::vector<const uint8_t*> colHits;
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
    if (cols.size() != 2) {
        return Fail(error, "the type descriptor is named by " +
                               std::to_string(cols.size()) +
                               " complete object locator(s); the class has a "
                               "primary and one secondary");
    }
    const uint8_t* primary = nullptr;
    bool secondary = false;
    for (const Col& col : cols) {
        if (col.offset == 0) {
            primary = col.at;
        } else if (col.offset == 0x38) {
            secondary = true;
        } else {
            return Fail(error, "a complete object locator's offset is +" +
                                   Hex(col.offset) +
                                   ", not 0 or 0x38");
        }
    }
    if (primary == nullptr || !secondary) {
        return Fail(error, "the two complete object locators do not split "
                           "into one primary and one at +0x38");
    }

    uint8_t locatorNeedle[8];
    PutU64(locatorNeedle,
           static_cast<uint64_t>(reinterpret_cast<uintptr_t>(image.base)) +
               RvaOf(image, primary));
    const std::vector<const uint8_t*> locators =
        FindInData(image, locatorNeedle, sizeof(locatorNeedle));
    if (locators.size() != 1) {
        return Fail(error, "the primary locator is named by " +
                               std::to_string(locators.size()) +
                               " qword(s); the vtable's [-1] slot is not "
                               "unique");
    }
    const uint8_t* const primaryVtable = locators[0] + 8;
    if (RegionAt(image, primaryVtable) == nullptr) {
        return Fail(error, "the primary vtable at rva " +
                               Hex(RvaOf(image, primaryVtable)) +
                               " is not inside a data section");
    }

    std::vector<const uint8_t*> leas;
    for (const uint8_t* p = image.text.begin; p < image.text.end; ++p) {
        const uint8_t* target = nullptr;
        if (RipLeaShape(p, image.text.end, target) &&
            target == primaryVtable) {
            leas.push_back(p);
        }
    }
    if (leas.size() != 2) {
        return Fail(error, "the primary vtable is named by " +
                               std::to_string(leas.size()) +
                               " lea(s) in .text; the constructor and the "
                               "destructor are two");
    }

    Body bodies[2];
    for (size_t i = 0; i < 2; ++i) {
        if (body == nullptr || !body(leas[i], bodies[i]) ||
            bodies[i].begin == nullptr || bodies[i].begin > leas[i] ||
            leas[i] >= bodies[i].end ||
            bodies[i].begin < image.text.begin ||
            bodies[i].end > image.text.end) {
            return Fail(error, "the vtable lea at rva " +
                                   Hex(RvaOf(image, leas[i])) +
                                   " is not inside a function the exception "
                                   "directory states");
        }
    }
    if (bodies[0].begin == bodies[1].begin) {
        return Fail(error, "both vtable leas are in the same function; the "
                           "constructor and destructor are distinct");
    }

    const BodyFacts facts[2] = {Facts(bodies[0]), Facts(bodies[1])};
    std::string why;
    const uint8_t* const cells[2] = {CtorCell(image, facts[0], why),
                                     CtorCell(image, facts[1], why)};
    if ((cells[0] == nullptr) == (cells[1] == nullptr)) {
        return Fail(error, "the two vtable leas do not split into one "
                           "constructor and one destructor: " + why);
    }
    const size_t ctorIndex = cells[0] != nullptr ? 0 : 1;
    const uint8_t* const cell = cells[ctorIndex];
    const uint8_t* const dtorCell =
        DtorCell(image, facts[1 - ctorIndex], why);
    if (dtorCell == nullptr) {
        return Fail(error, "the other vtable lea is not the destructor: " +
                           why);
    }
    if (dtorCell != cell) {
        return Fail(error, "the constructor stores s_currentWorldFrame at rva " +
                               Hex(RvaOf(image, cell)) +
                               ", but the destructor zeroes rva " +
                               Hex(RvaOf(image, dtorCell)));
    }
    if ((RvaOf(image, cell) & 7) != 0) {
        return Fail(error, "s_currentWorldFrame at rva " +
                               Hex(RvaOf(image, cell)) +
                               " is not pointer-aligned");
    }

    Targets t;
    t.update = Mutable(update.begin);
    t.repositionCall = Mutable(callAt);
    t.dirtyClear = Mutable(clearAt);
    t.dirtyClearSize = clearSize;
    t.renderDirtyOffset = static_cast<size_t>(dirtyDisp);
    t.sceneTimeOffset = static_cast<size_t>(dirtyDisp + 4);
    t.currentWorldFrameCell = Mutable(cell);
    t.constructor = Mutable(bodies[ctorIndex].begin);
    t.destructor = Mutable(bodies[1 - ctorIndex].begin);
    t.primaryVtable = Mutable(primaryVtable);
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

    if (!frameapi::Ready()) {
        error = "the frame module has not resolved, so the reposition's "
                "address is not known";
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
    relations.reposition = frameapi::Get().reposition;

    Targets t;
    if (!CheckIn(image, relations, BodyFromPdata, t, error)) {
        return false;
    }

    g_targets = t;
    g_ready = true;

    wslog::Info(
        "worldapi: update %p (reposition call %p, dirty clear %p/%zu bytes), "
        "render_dirty_flags_ +0x%zx, scene_time_ +0x%zx, s_currentWorldFrame "
        "cell %p, constructor %p, destructor %p, vtable %p",
        static_cast<void*>(t.update), static_cast<void*>(t.repositionCall),
        static_cast<void*>(t.dirtyClear), t.dirtyClearSize,
        t.renderDirtyOffset, t.sceneTimeOffset,
        static_cast<void*>(t.currentWorldFrameCell),
        static_cast<void*>(t.constructor), static_cast<void*>(t.destructor),
        static_cast<void*>(t.primaryVtable));
    return true;
}

bool Ready() { return g_ready; }

const Targets& Get() { return g_targets; }

void* CurrentWorldFrame() {
    if (!g_ready || g_targets.currentWorldFrameCell == nullptr) {
        return nullptr;
    }
    void* frame = nullptr;
    std::memcpy(&frame, g_targets.currentWorldFrameCell, sizeof frame);
    return frame;
}

uint32_t RenderDirtyFlagsOf(const Targets& targets, const void* frame) {
    if (frame == nullptr) {
        return 0;
    }
    uint32_t flags = 0;
    std::memcpy(&flags,
                static_cast<const uint8_t*>(frame) + targets.renderDirtyOffset,
                sizeof flags);
    return flags;
}

void MarkDirtyOn(const Targets& targets, void* frame) {
    if (frame == nullptr) {
        return;
    }
    uint8_t* const field =
        static_cast<uint8_t*>(frame) + targets.renderDirtyOffset;
    uint32_t flags = 0;
    std::memcpy(&flags, field, sizeof flags);
    flags |= kDirtyBit;
    std::memcpy(field, &flags, sizeof flags);
}

float SceneTimeOf(const Targets& targets, const void* frame) {
    if (frame == nullptr) {
        return 0.0f;
    }
    float value = 0.0f;
    std::memcpy(&value,
                static_cast<const uint8_t*>(frame) + targets.sceneTimeOffset,
                sizeof value);
    return value;
}

void MarkDirty() {
    if (!g_ready) {
        return;
    }
    void* const frame = CurrentWorldFrame();
    if (frame != nullptr) {
        MarkDirtyOn(g_targets, frame);
    }
}

float SceneTime() {
    if (!g_ready) {
        return 0.0f;
    }
    void* const frame = CurrentWorldFrame();
    return frame != nullptr ? SceneTimeOf(g_targets, frame) : 0.0f;
}

bool NopDirtyClearAt(const Targets& targets) {
    if (targets.dirtyClear == nullptr || targets.dirtyClearSize == 0) {
        return false;
    }

    // The site is the client's `.text`, which is executable and read-only until
    // the loader's protection is changed.  The old protection is restored on
    // the way out; a failure to restore is not reported separately because the
    // bytes are already written and the function's answer -- "the clear is
    // gone" -- is what its caller acts on.
    DWORD previous = 0;
    if (!VirtualProtect(targets.dirtyClear, targets.dirtyClearSize,
                        PAGE_EXECUTE_READWRITE, &previous)) {
        return false;
    }
    std::memset(targets.dirtyClear, 0x90, targets.dirtyClearSize);
    FlushInstructionCache(GetCurrentProcess(), targets.dirtyClear,
                          targets.dirtyClearSize);
    DWORD ignored = 0;
    VirtualProtect(targets.dirtyClear, targets.dirtyClearSize, previous, &ignored);
    return true;
}

bool NopDirtyClear() { return g_ready && NopDirtyClearAt(g_targets); }

}  // namespace worldapi
