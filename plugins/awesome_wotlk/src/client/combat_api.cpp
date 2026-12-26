// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// Combat lockdown, derived from the client's own bytes.  the design notes is the
// measurement and `the analysis scripts` is the re-derivation.
//
// combat_api.h says what the two facts are and why upstream needs them.
// This file is the derivation.  It begins at RTTI for the class and at the
// regen toggle for the field, and then requires the two derivations to agree:
//
//   .?AVCSimpleTop@@   -> its one complete object locator -> primary vtable
//     -> the two bodies that lea it (constructor and destructor)
//     -> the body whose `lea vtable; mov [this], reg` names one `this` and
//        whose one RIP store of that `this` names the singleton cell
//     -> the body that stores a self-xored register to the same cell
//   CGGameUI::SetRegenEnabled -> the unique body with
//     * a dword 0 and a dword 1 store at one base and displacement,
//     * that base loaded twice from one writable RIP-relative cell, and
//     * one direct call target appearing twice.
//
// The field is then the displacement at which the constructor writes `1`
// through the same `this` it registers.  If the toggle names one displacement
// and the constructor writes a different one, the check refuses.
//
// The shapes below are raw bytes rather than decoded instructions, as in
// world_api.cpp and camera_api.cpp, so a run inside an immediate can match.
// The guard is the whole step -- one unique body for each fact, and the two
// writers agreeing on one displacement -- not any single instruction.

#include "client/combat_api.h"

#include "client/image.h"
#include "log.h"

#include <cstring>
#include <map>
#include <string>
#include <vector>

#include <windows.h>

namespace combata {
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

bool Fail(std::string& error, const std::string& text) {
    error = text;
    return false;
}

// --- the opcode shapes ------------------------------------------------------
//
// Each decodes one instruction and reports only what the check compares.  A
// REX prefix is optional where the measured instruction has none.

const uint8_t* CallTarget(const uint8_t* p) {
    return Add(p + 5, ReadI32(p + 1));
}

// `REX.W 8D /r [rip+disp32]`: a lea of a vtable.  The target is the address
// the displacement names; the destination register is reported because the
// vptr store that follows it reads that register.
bool RipLeaShape(const uint8_t* p, const uint8_t* end, uint8_t& dest,
                 const uint8_t*& target) {
    if (!Room(p, end, 7) || (p[0] & 0xF8) != 0x48 || p[1] != 0x8D ||
        (p[2] & 0xC7) != 0x05) {
        return false;
    }
    dest = static_cast<uint8_t>(((p[2] >> 3) & 7) | ((p[0] & 4) ? 8 : 0));
    target = Add(p + 7, ReadI32(p + 3));
    return true;
}

// `REX.W 8B /r [rip+disp32]`: a load out of a singleton cell.  The regen
// toggle loads its base register from the same cell in each arm.
bool RipLoadShape(const uint8_t* p, const uint8_t* end, uint8_t& dest,
                  const uint8_t*& target) {
    if (!Room(p, end, 7) || (p[0] & 0xF8) != 0x48 || p[1] != 0x8B ||
        (p[2] & 0xC7) != 0x05) {
        return false;
    }
    dest = static_cast<uint8_t>(((p[2] >> 3) & 7) | ((p[0] & 4) ? 8 : 0));
    target = Add(p + 7, ReadI32(p + 3));
    return true;
}

// `REX.W 89 /r [rip+disp32]`: a store into a global.  The constructor
// registers its `this` this way; the destructor clears the same cell this way.
struct RipStore {
    uint8_t src = 0;
    const uint8_t* target = nullptr;
};

bool RipStoreShape(const uint8_t* p, const uint8_t* end, RipStore& out) {
    if (!Room(p, end, 7) || (p[0] & 0xF8) != 0x48 || p[1] != 0x89 ||
        (p[2] & 0xC7) != 0x05) {
        return false;
    }
    out.src = static_cast<uint8_t>(((p[2] >> 3) & 7) | ((p[0] & 4) ? 8 : 0));
    out.target = Add(p + 7, ReadI32(p + 3));
    return true;
}

struct Store {
    const uint8_t* at = nullptr;
    uint8_t base = 0;
    uint8_t src = 0;
    int64_t disp = 0;
    bool wide = false;
    size_t size = 0;
};

// `mov r/m{32,64}, r{32,64}` (`89 /r`) with a base register and no index.
// The vptr store measured here is `48 89 36` (mod=00), so `size == 3` is what
// distinguishes it from an indexed or displaced store.
bool MovStoreShape(const uint8_t* p, const uint8_t* end, Store& out) {
    size_t i = 0;
    uint8_t rex = 0;
    if (Room(p, end, 1) && (p[0] & 0xF0) == 0x40) {
        rex = p[0];
        i = 1;
    }
    if (!Room(p, end, i + 2) || p[i] != 0x89) {
        return false;
    }
    const uint8_t modrm = p[i + 1];
    const uint8_t mod = modrm >> 6;
    const uint8_t rm = modrm & 7;
    if (mod == 3 || rm == 4 || rm == 5) {
        return false;
    }
    size_t size = i + 2;
    int64_t disp = 0;
    if (mod == 1) {
        if (!Room(p, end, size + 1)) {
            return false;
        }
        disp = static_cast<int8_t>(p[size]);
        size += 1;
    } else if (mod == 2) {
        if (!Room(p, end, size + 4)) {
            return false;
        }
        disp = ReadI32(p + size);
        size += 4;
    }
    out.at = p;
    out.base = static_cast<uint8_t>(rm | ((rex & 1) ? 8 : 0));
    out.src = static_cast<uint8_t>(((modrm >> 3) & 7) | ((rex & 4) ? 8 : 0));
    out.disp = disp;
    out.wide = (rex & 8) != 0;
    out.size = size;
    return true;
}

// `mov r/m{32,64}, imm32` (`[REX] C7 /0`, mod=01 or 10, no index): the
// constructor's field writes and the regen toggle's 1/0 stores.
struct ImmStore {
    const uint8_t* at = nullptr;
    uint8_t base = 0;
    int64_t disp = 0;
    uint32_t imm = 0;
    bool wide = false;
};

bool MovImmRmShape(const uint8_t* p, const uint8_t* end, ImmStore& out) {
    size_t i = 0;
    uint8_t rex = 0;
    if (Room(p, end, 1) && (p[0] & 0xF0) == 0x40) {
        rex = p[0];
        i = 1;
    }
    if (!Room(p, end, i + 2) || p[i] != 0xC7) {
        return false;
    }
    const uint8_t modrm = p[i + 1];
    const uint8_t mod = modrm >> 6;
    const uint8_t rm = modrm & 7;
    if (((modrm >> 3) & 7) != 0 || (mod != 1 && mod != 2) ||
        rm == 4 || rm == 5) {
        return false;
    }
    size_t at = i + 2;
    int64_t disp = 0;
    if (mod == 1) {
        if (!Room(p, end, at + 1)) {
            return false;
        }
        disp = static_cast<int8_t>(p[at]);
        at += 1;
    } else {
        if (!Room(p, end, at + 4)) {
            return false;
        }
        disp = ReadI32(p + at);
        at += 4;
    }
    if (!Room(p, end, at + 4)) {
        return false;
    }
    out.at = p;
    out.base = static_cast<uint8_t>(rm | ((rex & 1) ? 8 : 0));
    out.disp = disp;
    out.imm = ReadU32(p + at);
    out.wide = (rex & 8) != 0;
    return true;
}

// `self-xor`: `33 /r` with reg == rm, optionally under a REX.  `33 c0` zeroes
// eax; the W bit does not matter because either width zeroes the register the
// store later reads.  The measured destructor clears r12 with `45 33 e4`.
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

// --- the bodies -------------------------------------------------------------

// The `.pdata` extent containing `at`, checked against the image's text range.
bool BodyOf(const Image& image, BodyLookup body, const uint8_t* at, Body& out) {
    if (body == nullptr || !body(at, out) || out.begin == nullptr ||
        out.begin > at || at >= out.end || out.begin < image.text.begin ||
        out.end > image.text.end) {
        return false;
    }
    return true;
}

// --- the class, from RTTI ---------------------------------------------------

struct Rtti {
    const uint8_t* vtable = nullptr;
    std::vector<const uint8_t*> leas;
};

// The vtable and its lea sites, from the class name.  `CSimpleTop` has one
// complete object locator at offset 0; more than one is a refusal rather than
// a choice of vtables.
bool ResolveRtti(const Image& image, const char* name, Rtti& out,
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

    const uint8_t* primary = nullptr;
    for (const Col& col : cols) {
        if (col.offset == 0) {
            primary = col.at;
        }
    }
    if (cols.size() != 1 || primary == nullptr) {
        return Fail(error, "the type descriptor of " + className + " is named "
                           "by " + std::to_string(cols.size()) +
                           " complete object locator(s); the class has one "
                           "primary locator at offset 0");
    }

    uint8_t locatorNeedle[8];
    PutU64(locatorNeedle,
           static_cast<uint64_t>(reinterpret_cast<uintptr_t>(image.base)) +
               RvaOf(image, primary));
    const std::vector<const uint8_t*> locators =
        FindInData(image, locatorNeedle, sizeof(locatorNeedle));
    if (locators.size() != 1) {
        return Fail(error, "the primary locator of " + className +
                               " is named by " +
                               std::to_string(locators.size()) +
                               " qword(s); the vtable's [-1] slot is not "
                               "unique");
    }
    const uint8_t* const vtable = locators[0] + 8;
    if (RegionAt(image, vtable) == nullptr) {
        return Fail(error, "the primary vtable of " + className + " at rva " +
                               Hex(RvaOf(image, vtable)) +
                               " is not inside a data section");
    }

    for (const uint8_t* p = image.text.begin; p < image.text.end; ++p) {
        uint8_t dest = 0;
        const uint8_t* target = nullptr;
        if (RipLeaShape(p, image.text.end, dest, target) &&
            target == vtable) {
            out.leas.push_back(p);
        }
    }
    if (out.leas.empty()) {
        return Fail(error, "the primary vtable of " + className + " at rva " +
                               Hex(RvaOf(image, vtable)) +
                               " is named by no lea in .text");
    }
    out.vtable = vtable;
    return true;
}

// --- the field, from the regen toggle ---------------------------------------

struct ToggleMatch {
    Body body;
    size_t offset = 0;
    const uint8_t* cell = nullptr;
};

// `CGGameUI::SetRegenEnabled`, recognised by its three independent statements:
// a 0 and a 1 stored at one base and displacement; that base loaded twice out
// of one writable RIP-relative cell (the two arms each fetch the singleton);
// and one direct call target appearing twice (the two arms notify the same
// list).  A body can have several base registers, so the pair is grouped by
// (body, base, displacement) and each group is tested separately.
bool FindRegenToggle(const Image& image, BodyLookup body, ToggleMatch& out,
                     std::string& error) {
    struct Key {
        const uint8_t* bodyBegin = nullptr;
        uint8_t base = 0;
        int64_t disp = 0;

        bool operator<(const Key& o) const {
            if (bodyBegin != o.bodyBegin) {
                return bodyBegin < o.bodyBegin;
            }
            if (base != o.base) {
                return base < o.base;
            }
            return disp < o.disp;
        }
    };
    struct Values {
        bool zero = false;
        bool one = false;
    };
    std::map<Key, Values> groups;

    for (const uint8_t* p = image.text.begin; p < image.text.end; ++p) {
        ImmStore store;
        if (!MovImmRmShape(p, image.text.end, store)) {
            continue;
        }
        if (store.wide || (store.imm != 0 && store.imm != 1)) {
            continue;
        }
        Body candidate;
        if (!BodyOf(image, body, p, candidate)) {
            continue;
        }
        Key key;
        key.bodyBegin = candidate.begin;
        key.base = store.base;
        key.disp = store.disp;
        Values& values = groups[key];
        if (store.imm == 0) {
            values.zero = true;
        } else {
            values.one = true;
        }
    }

    std::vector<ToggleMatch> matches;
    for (const auto& group : groups) {
        if (!group.second.zero || !group.second.one) {
            continue;
        }
        Body candidate;
        if (!BodyOf(image, body, group.first.bodyBegin, candidate)) {
            continue;
        }

        std::vector<const uint8_t*> loaded;
        for (const uint8_t* p = candidate.begin; p < candidate.end; ++p) {
            uint8_t dest = 0;
            const uint8_t* target = nullptr;
            if (RipLoadShape(p, candidate.end, dest, target) &&
                dest == group.first.base) {
                loaded.push_back(target);
            }
        }
        std::vector<const uint8_t*> cells;
        for (const uint8_t* cell : loaded) {
            size_t count = 0;
            for (const uint8_t* other : loaded) {
                if (other == cell) {
                    ++count;
                }
            }
            if (count < 2) {
                continue;
            }
            bool seen = false;
            for (const uint8_t* known : cells) {
                if (known == cell) {
                    seen = true;
                    break;
                }
            }
            if (!seen) {
                cells.push_back(cell);
            }
        }
        if (cells.size() != 1) {
            continue;
        }
        const Region* const region = RegionAt(image, cells[0]);
        if (region == nullptr || !region->writable) {
            continue;
        }

        std::vector<const uint8_t*> calls;
        for (const uint8_t* p = candidate.begin;
             Room(p, candidate.end, 5); ++p) {
            if (p[0] == 0xE8) {
                calls.push_back(CallTarget(p));
            }
        }
        bool sharedCall = false;
        for (const uint8_t* target : calls) {
            size_t count = 0;
            for (const uint8_t* other : calls) {
                if (other == target) {
                    ++count;
                }
            }
            if (count >= 2) {
                sharedCall = true;
                break;
            }
        }
        if (!sharedCall) {
            continue;
        }

        ToggleMatch match;
        match.body = candidate;
        match.offset = static_cast<size_t>(group.first.disp);
        match.cell = cells[0];
        bool seen = false;
        for (const ToggleMatch& known : matches) {
            if (known.body.begin == match.body.begin &&
                known.offset == match.offset && known.cell == match.cell) {
                seen = true;
                break;
            }
        }
        if (!seen) {
            matches.push_back(match);
        }
    }

    if (matches.empty()) {
        return Fail(error, "no function stores 0 and 1 to one field through a "
                           "cell it loads twice and calls one target twice; "
                           "the regen toggle is not present");
    }
    if (matches.size() != 1) {
        return Fail(error, "more than one function stores 0 and 1 to one "
                           "field through a cell it loads twice; the regen "
                           "toggle is not unique");
    }
    out = matches[0];
    return true;
}

// --- the class's two bodies -------------------------------------------------

struct CtorMatch {
    Body body;
    uint8_t thisReg = 0;
    const uint8_t* cell = nullptr;
};

// The `CSimpleTop` constructor: among the vtable's lea sites, the body with
// exactly one `lea vtable; mov [this], reg` pair, exactly one RIP store of
// that `this`, and a `mov [this+field], 1` at the displacement the toggle
// named.  The last check is the one that joins the two derivations.
bool FindSimpleTopCtor(const Image& image, BodyLookup body, const Rtti& top,
                       size_t fieldOffset, CtorMatch& out,
                       std::string& error) {
    std::vector<CtorMatch> matches;
    // The lea sites include the destructor, which is not a constructor and
    // fails at an early stage.  Reporting whichever body failed *last* would
    // name the destructor's reason, so each refusal is ranked by how far the
    // body got and the most advanced one is what the error says.
    std::string why =
        "no body among the CSimpleTop vtable's lea sites is the constructor";
    int whyStage = -1;
    auto note = [&why, &whyStage](int stage, std::string text) {
        if (stage > whyStage) {
            whyStage = stage;
            why = text;
        }
    };
    for (const uint8_t* lea : top.leas) {
        Body candidate;
        if (!BodyOf(image, body, lea, candidate)) {
            note(0, "a CSimpleTop vtable lea is not inside a function the "
                    "exception table states");
            continue;
        }

        std::vector<uint8_t> thisRegs;
        for (const uint8_t* p = candidate.begin; p < candidate.end; ++p) {
            uint8_t leaDest = 0;
            const uint8_t* target = nullptr;
            if (!RipLeaShape(p, candidate.end, leaDest, target) ||
                target != top.vtable) {
                continue;
            }
            Store store;
            if (!Room(p + 7, candidate.end, 3) ||
                !MovStoreShape(p + 7, candidate.end, store)) {
                continue;
            }
            if (!store.wide || store.src != leaDest || store.size != 3) {
                continue;
            }
            bool seen = false;
            for (const uint8_t reg : thisRegs) {
                if (reg == store.base) {
                    seen = true;
                    break;
                }
            }
            if (!seen) {
                thisRegs.push_back(store.base);
            }
        }
        if (thisRegs.size() != 1) {
            note(1, "a CSimpleTop vtable lea body states " +
                        std::to_string(thisRegs.size()) +
                        " `lea vtable; mov [this], reg` register(s), not one");
            continue;
        }
        const uint8_t thisReg = thisRegs[0];

        std::vector<const uint8_t*> cells;
        for (const uint8_t* p = candidate.begin; p < candidate.end; ++p) {
            RipStore store;
            if (!RipStoreShape(p, candidate.end, store) ||
                store.src != thisReg) {
                continue;
            }
            bool seen = false;
            for (const uint8_t* known : cells) {
                if (known == store.target) {
                    seen = true;
                    break;
                }
            }
            if (!seen) {
                cells.push_back(store.target);
            }
        }
        if (cells.size() != 1) {
            note(2, "a CSimpleTop vtable lea body stores its `this` to " +
                        std::to_string(cells.size()) +
                        " RIP-relative cell(s), not one");
            continue;
        }
        const Region* const region = RegionAt(image, cells[0]);
        if (region == nullptr || !region->writable) {
            note(3, "the CSimpleTop constructor's singleton cell is not in a "
                    "writable data section");
            continue;
        }

        bool field = false;
        for (const uint8_t* p = candidate.begin; p < candidate.end; ++p) {
            ImmStore store;
            if (!MovImmRmShape(p, candidate.end, store)) {
                continue;
            }
            if (store.base == thisReg &&
                store.disp == static_cast<int64_t>(fieldOffset) &&
                store.imm == 1) {
                field = true;
                break;
            }
        }
        if (!field) {
            note(4, "the CSimpleTop constructor writes no `1` at the regen "
                    "toggle's displacement");
            continue;
        }

        CtorMatch match;
        match.body = candidate;
        match.thisReg = thisReg;
        match.cell = cells[0];
        bool seen = false;
        for (const CtorMatch& known : matches) {
            if (known.body.begin == match.body.begin &&
                known.cell == match.cell) {
                seen = true;
                break;
            }
        }
        if (!seen) {
            matches.push_back(match);
        }
    }

    if (matches.empty()) {
        return Fail(error, "no CSimpleTop constructor: " + why);
    }
    if (matches.size() != 1) {
        return Fail(error, "more than one CSimpleTop constructor stores its "
                           "`this` and writes the combat field");
    }
    out = matches[0];
    return true;
}

// The destructor: the other vtable-lea body that stores a self-xored register
// to the constructor's singleton cell.  The zeroing must precede the store in
// the same body; that is the pair the 32-bit destructor has at 0x00496294.
bool FindSimpleTopDtor(const Image& image, BodyLookup body, const Rtti& top,
                       const CtorMatch& ctor, Body& out, std::string& error) {
    std::vector<Body> matches;
    for (const uint8_t* lea : top.leas) {
        Body candidate;
        if (!BodyOf(image, body, lea, candidate) ||
            candidate.begin == ctor.body.begin) {
            continue;
        }
        bool clears = false;
        for (const uint8_t* p = candidate.begin;
             Room(p, candidate.end, 7) && !clears; ++p) {
            RipStore store;
            if (!RipStoreShape(p, candidate.end, store) ||
                store.target != ctor.cell) {
                continue;
            }
            for (const uint8_t* q = candidate.begin; q < p; ++q) {
                uint8_t reg = 0;
                if (SelfXorShape(q, p, reg) && reg == store.src) {
                    clears = true;
                    break;
                }
            }
        }
        if (!clears) {
            continue;
        }
        bool seen = false;
        for (const Body& known : matches) {
            if (known.begin == candidate.begin) {
                seen = true;
                break;
            }
        }
        if (!seen) {
            matches.push_back(candidate);
        }
    }
    if (matches.empty()) {
        return Fail(error, "no CSimpleTop vtable lea body clears the "
                           "constructor's singleton cell with a zeroed "
                           "register; the destructor is not present");
    }
    if (matches.size() != 1) {
        return Fail(error, "more than one CSimpleTop vtable lea body clears "
                           "the singleton cell; the destructor is not unique");
    }
    out = matches[0];
    return true;
}

}  // namespace

bool CheckIn(const Image& image, BodyLookup body, Targets& out,
             std::string& error) {
    out = Targets{};
    if (image.base == nullptr || image.text.begin == nullptr ||
        image.text.end <= image.text.begin) {
        return Fail(error, "the image has no executable section");
    }
    if (image.data == nullptr || image.dataCount == 0) {
        return Fail(error, "the image has no data section");
    }

    Rtti top;
    if (!ResolveRtti(image, ".?AVCSimpleTop@@", top, error)) {
        return false;
    }

    ToggleMatch toggle;
    if (!FindRegenToggle(image, body, toggle, error)) {
        return false;
    }

    CtorMatch ctor;
    if (!FindSimpleTopCtor(image, body, top, toggle.offset, ctor, error)) {
        return false;
    }

    Body dtor;
    if (!FindSimpleTopDtor(image, body, top, ctor, dtor, error)) {
        return false;
    }

    Targets t;
    t.constructor = Mutable(ctor.body.begin);
    t.destructor = Mutable(dtor.begin);
    t.instanceCell = reinterpret_cast<uint8_t**>(Mutable(ctor.cell));
    t.protectedActionsOffset = toggle.offset;
    t.regenToggle = Mutable(toggle.body.begin);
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
        "combata: CSimpleTop ctor %p, dtor %p, s_instance %p, "
        "protected_actions_allowed_ +0x%zx, regen toggle %p",
        static_cast<void*>(t.constructor), static_cast<void*>(t.destructor),
        static_cast<void*>(t.instanceCell), t.protectedActionsOffset,
        static_cast<void*>(t.regenToggle));
    return true;
}

bool Ready() { return g_ready; }

const Targets& Get() { return g_targets; }

bool InCombatLockdownOn(const Targets& targets) {
    if (targets.instanceCell == nullptr) {
        return false;
    }
    void* top = nullptr;
    std::memcpy(&top, targets.instanceCell, sizeof top);
    if (top == nullptr) {
        return false;
    }
    int32_t allowed = 0;
    std::memcpy(&allowed,
                static_cast<const uint8_t*>(top) +
                    targets.protectedActionsOffset,
                sizeof allowed);
    return allowed == 0;
}

bool InCombatLockdown() { return InCombatLockdownOn(g_targets); }

}  // namespace combata
