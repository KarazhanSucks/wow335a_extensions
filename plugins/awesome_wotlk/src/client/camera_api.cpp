// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// The camera, the trace and the movement height, derived from the client's own
// bytes.  the design notes is the measurement and
// `the analysis scripts` is the re-derivation.
//
// camera_api.h says what the five facts are and why upstream needs them.
// This file is the derivation.  It begins at RTTI because no call site names a
// camera, and it climbs by call edges because every class here is reached
// through a constructor:
//
//   .?AVCSimpleCamera@@   -> its primary vtable -> two `lea`s
//     -> the body that zeroes `pos_` and then stores the three clip floats;
//        the second group's displacement is required to be the first's +0x30
//   .?AVCGCamera@@        -> its primary vtable -> two `lea`s
//     -> the one body that calls the simple constructor
//   .?AVCGWorldFrame@@    -> two locators (0 and 0x38) -> primary vtable
//     -> the one body that calls the camera constructor
//     -> its `lea` of the world vtable, then `mov [frame], rax`
//     -> the camera call, `EB 03`, and `mov [frame+disp], rax`
//   .?AVCGUnit_C@@        -> its primary vtable -> two `lea`s
//     -> the one body that calls the movement constructor
//     -> its `lea` of the unit vtable, then `mov [unit], rax`
//     -> `lea [unit+disp]` into a register, `mov rcx, <that register>`, `call`
//   movement constructor  -> the body with the radius/height/scale triple
//   trace                 -> the body with `test 0x40F300FF` and `FF 05`
//
// The call-edge steps are unique-body checks, not first-match checks.  A
// release in which two bodies call the camera constructor refuses rather than
// binding whichever `.pdata` entry the scan saw first.
//
// Note on reading whole bodies by byte, as in world_api.cpp: the shapes below
// are raw bytes rather than decoded instructions, so a run inside an immediate
// can match.  The guard is the exact shape of the whole step -- one body with
// the three stores, one call at the measured place, one triple of immediates --
// not any single instruction.

#include "client/camera_api.h"

#include "client/image.h"
#include "log.h"

#include <cstring>
#include <map>
#include <string>
#include <vector>

#include <windows.h>

namespace cameraapi {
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
// the displacement names, not its bytes.
bool RipLeaShape(const uint8_t* p, const uint8_t* end, const uint8_t*& target) {
    if (!Room(p, end, 7) || (p[0] & 0xF8) != 0x48 || p[1] != 0x8D ||
        (p[2] & 0xC7) != 0x05) {
        return false;
    }
    target = Add(p + 7, ReadI32(p + 3));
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
// Measured forms: `48 89 06` (the vptr store, mod=00) and
// `48 89 86 00 80 00 00` (the camera store, mod=10).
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

// `mov r64, r64` (`8B /r` or `89 /r`, mod=11): the copy of the movement
// pointer into rcx before its constructor is called.
bool MovRegRegShape(const uint8_t* p, const uint8_t* end, uint8_t& dest,
                    uint8_t& src) {
    if (!Room(p, end, 3) || (p[0] & 0xF8) != 0x48 || (p[2] >> 6) != 3) {
        return false;
    }
    const uint8_t rm =
        static_cast<uint8_t>((p[2] & 7) | ((p[0] & 1) ? 8 : 0));
    const uint8_t reg =
        static_cast<uint8_t>(((p[2] >> 3) & 7) | ((p[0] & 4) ? 8 : 0));
    if (p[1] == 0x8B) {
        dest = reg;
        src = rm;
        return true;
    }
    if (p[1] == 0x89) {
        dest = rm;
        src = reg;
        return true;
    }
    return false;
}

// `REX.W 8D /r` with a base register and disp32: `lea rbp, [rdi+0xed0]`.
bool LeaBaseDispShape(const uint8_t* p, const uint8_t* end, uint8_t& dest,
                      uint8_t& base, int64_t& disp, size_t& size) {
    if (!Room(p, end, 7) || (p[0] & 0xF8) != 0x48 || p[1] != 0x8D) {
        return false;
    }
    const uint8_t modrm = p[2];
    const uint8_t rm = modrm & 7;
    if ((modrm >> 6) != 2 || rm == 4 || rm == 5) {
        return false;
    }
    dest = static_cast<uint8_t>(((modrm >> 3) & 7) | ((p[0] & 4) ? 8 : 0));
    base = static_cast<uint8_t>(rm | ((p[0] & 1) ? 8 : 0));
    disp = ReadI32(p + 3);
    size = 7;
    return true;
}

// `self-xor`: `33 /r` with reg == rm, optionally under a REX.  `33 c0` zeroes
// eax; the W bit does not matter because either width zeroes the register the
// stores later read.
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

// `movss dword ptr [base+disp], xmmN` (`F3 0F 11 /r`, mod=01 or 10).  The
// measured stores have no REX, so none is part of the shape.
bool MovssStoreShape(const uint8_t* p, const uint8_t* end, uint8_t& base,
                     int64_t& disp, size_t& size) {
    if (!Room(p, end, 4) || p[0] != 0xF3 || p[1] != 0x0F || p[2] != 0x11) {
        return false;
    }
    const uint8_t modrm = p[3];
    const uint8_t rm = modrm & 7;
    const uint8_t mod = modrm >> 6;
    if ((mod != 1 && mod != 2) || rm == 4 || rm == 5) {
        return false;
    }
    size_t total = 4;
    int64_t displacement = 0;
    if (mod == 1) {
        if (!Room(p, end, total + 1)) {
            return false;
        }
        displacement = static_cast<int8_t>(p[total]);
        total += 1;
    } else {
        if (!Room(p, end, total + 4)) {
            return false;
        }
        displacement = ReadI32(p + total);
        total += 4;
    }
    base = rm;
    disp = displacement;
    size = total;
    return true;
}

// `mov r/m{32,64}, imm32` (`[REX] C7 /0`, mod=01 or 10, no index): the
// movement constructor's three default stores.
struct ImmStore {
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
    out.base = static_cast<uint8_t>(rm | ((rex & 1) ? 8 : 0));
    out.disp = disp;
    out.imm = ReadU32(p + at);
    out.wide = (rex & 8) != 0;
    return true;
}

// `test r32, imm32` (`F7 /0`) with the trace's flag mask.  The measured form
// is `f7 c7 ff 00 f3 40`; a REX without W, R or X is allowed.
bool TestImm32Shape(const uint8_t* p, const uint8_t* end, uint32_t& imm,
                    size_t& size) {
    size_t i = 0;
    uint8_t rex = 0;
    if (Room(p, end, 1) && (p[0] & 0xF0) == 0x40) {
        rex = p[0];
        i = 1;
    }
    if (!Room(p, end, i + 6) || p[i] != 0xF7 || (rex & 0x0E) != 0) {
        return false;
    }
    const uint8_t modrm = p[i + 1];
    if ((modrm >> 6) != 3 || ((modrm >> 3) & 7) != 0) {
        return false;
    }
    imm = ReadU32(p + i + 2);
    size = i + 6;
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

// The measured default floats of `CUnitMovement`, as raw imm32 bits:
// 0.33333334 (bounding radius), 2.0277779 (bounding height), 1.0 (scale).
constexpr uint32_t kMovementRadiusBits = 0x3EAAAAABu;
constexpr uint32_t kMovementHeightBits = 0x4001C71Cu;
constexpr uint32_t kMovementScaleBits = 0x3F800000u;

// `near_clip_` is at `pos_ + 0x30` on 32-bit: +0x08 and +0x38 in
// `CSimpleCamera.h`.  The x64 constructor keeps the same distance.
constexpr int64_t kNearClipFromPosition = 0x30;

// --- the class, from RTTI ---------------------------------------------------

struct Rtti {
    const uint8_t* vtable = nullptr;
    std::vector<const uint8_t*> leas;
};

// The vtable and its two (constructor, deleting-destructor) `lea` sites, from
// a class name.  `secondary` is true only for `CGWorldFrame`, whose two
// complete object locators are at 0 and 0x38; the other three classes have one
// locator at 0.
bool ResolveRtti(const Image& image, const char* name, bool secondary,
                 Rtti& out, std::string& error) {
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
    bool haveSecondary = false;
    for (const Col& col : cols) {
        if (col.offset == 0) {
            primary = col.at;
        } else if (col.offset == 0x38) {
            haveSecondary = true;
        } else if (secondary) {
            return Fail(error, "a complete object locator of " + className +
                                   " is at +" + Hex(col.offset) +
                                   ", not 0 or 0x38");
        }
    }
    const size_t want = secondary ? 2 : 1;
    if (cols.size() != want || primary == nullptr ||
        (secondary && !haveSecondary)) {
        return Fail(error, "the type descriptor of " + className + " is named "
                           "by " + std::to_string(cols.size()) +
                           " complete object locator(s); the class has " +
                           (secondary ? "a primary and one at +0x38"
                                      : "one primary"));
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
        const uint8_t* target = nullptr;
        if (RipLeaShape(p, image.text.end, target) && target == vtable) {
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

// The unique body among `leas` that directly calls `target`, or a refusal.
bool FindCallingBody(const Image& image, BodyLookup body,
                     const std::vector<const uint8_t*>& leas,
                     const uint8_t* target, Body& out, std::string& error,
                     const char* caller, const char* callee) {
    std::vector<Body> bodies;
    for (const uint8_t* lea : leas) {
        Body candidate;
        if (!BodyOf(image, body, lea, candidate)) {
            continue;
        }
        bool calls = false;
        for (const uint8_t* p = candidate.begin;
             Room(p, candidate.end, 5); ++p) {
            if (p[0] == 0xE8 && CallTarget(p) == target) {
                calls = true;
                break;
            }
        }
        if (!calls) {
            continue;
        }
        bool seen = false;
        for (const Body& known : bodies) {
            if (known.begin == candidate.begin) {
                seen = true;
                break;
            }
        }
        if (!seen) {
            bodies.push_back(candidate);
        }
    }
    if (bodies.empty()) {
        return Fail(error, "no " + std::string(caller) + " calls the " +
                               std::string(callee) + " at rva " +
                               Hex(RvaOf(image, target)));
    }
    if (bodies.size() != 1) {
        return Fail(error, "more than one " + std::string(caller) +
                               " calls the " + std::string(callee) +
                               " at rva " + Hex(RvaOf(image, target)) +
                               "; the caller is not unique");
    }
    out = bodies[0];
    return true;
}

// --- the five constructors --------------------------------------------------

struct SimpleMatch {
    const uint8_t* begin = nullptr;
    size_t positionOffset = 0;
};

// The simple camera constructor: a self-xor of a register followed by a wide
// store of it at D, a 32-bit store at D+8 and a wide store at D-8; then a run
// of three `movss` stores at D+0x30, D+0x34 and D+0x38.  The two groups are on
// different base registers (`rcx` and `rbx` on every release measured), which
// is why the run is *not* required to share the zeroing stores' base: the
// constructor copies `this` before storing the clips.
bool FindSimpleCtor(const Image& image, BodyLookup body,
                    const std::vector<const uint8_t*>& leas,
                    SimpleMatch& out, std::string& error) {
    std::vector<SimpleMatch> matches;
    std::string why =
        "no body among the CSimpleCamera vtable's lea sites is the "
        "constructor";
    for (const uint8_t* lea : leas) {
        Body candidate;
        if (!BodyOf(image, body, lea, candidate)) {
            why = "a CSimpleCamera vtable lea is not inside a function the "
                  "exception table states";
            continue;
        }

        struct Zero {
            const uint8_t* at = nullptr;
            uint8_t reg = 0;
        };
        struct Movss {
            uint8_t base = 0;
            int64_t disp = 0;
        };
        std::vector<Zero> zeros;
        std::vector<Store> stores;
        std::vector<Movss> movss;
        for (const uint8_t* p = candidate.begin; p < candidate.end; ++p) {
            uint8_t reg = 0;
            if (SelfXorShape(p, candidate.end, reg)) {
                Zero zero;
                zero.at = p;
                zero.reg = reg;
                zeros.push_back(zero);
            }
            Store store;
            if (MovStoreShape(p, candidate.end, store)) {
                stores.push_back(store);
            }
            uint8_t base = 0;
            int64_t disp = 0;
            size_t size = 0;
            if (MovssStoreShape(p, candidate.end, base, disp, size)) {
                Movss found;
                found.base = base;
                found.disp = disp;
                movss.push_back(found);
            }
        }

        std::vector<int64_t> positions;
        for (const Zero& zero : zeros) {
            for (const Store& first : stores) {
                if (first.at <= zero.at || first.src != zero.reg ||
                    !first.wide) {
                    continue;
                }
                const int64_t D = first.disp;
                bool wideAtD = false;
                bool dwordAtDPlus8 = false;
                bool wideAtDMinus8 = false;
                for (const Store& other : stores) {
                    if (other.at <= zero.at || other.src != zero.reg ||
                        other.base != first.base) {
                        continue;
                    }
                    if (other.disp == D && other.wide) {
                        wideAtD = true;
                    }
                    if (other.disp == D + 8 && !other.wide) {
                        dwordAtDPlus8 = true;
                    }
                    if (other.disp == D - 8 && other.wide) {
                        wideAtDMinus8 = true;
                    }
                }
                if (wideAtD && dwordAtDPlus8 && wideAtDMinus8 && D >= 0) {
                    positions.push_back(D);
                }
            }
        }
        std::vector<int64_t> uniquePositions;
        for (const int64_t p : positions) {
            bool seen = false;
            for (const int64_t q : uniquePositions) {
                if (q == p) {
                    seen = true;
                    break;
                }
            }
            if (!seen) {
                uniquePositions.push_back(p);
            }
        }
        if (uniquePositions.size() != 1) {
            why = "a CSimpleCamera vtable lea body does not state one position "
                  "offset with the wide/dword/wide zeroing triple";
            continue;
        }
        const int64_t D = uniquePositions[0];

        struct Run {
            uint8_t base = 0;
            int64_t disp = 0;
        };
        std::vector<Run> runs;
        for (const Movss& first : movss) {
            bool plus4 = false;
            bool plus8 = false;
            for (const Movss& other : movss) {
                if (other.base != first.base) {
                    continue;
                }
                if (other.disp == first.disp + 4) {
                    plus4 = true;
                }
                if (other.disp == first.disp + 8) {
                    plus8 = true;
                }
            }
            if (!plus4 || !plus8) {
                continue;
            }
            bool seen = false;
            for (const Run& known : runs) {
                if (known.base == first.base && known.disp == first.disp) {
                    seen = true;
                    break;
                }
            }
            if (!seen) {
                runs.push_back(Run{first.base, first.disp});
            }
        }
        if (runs.size() != 1 || runs[0].disp != D + kNearClipFromPosition) {
            why = "the CSimpleCamera construction stores no single clip run at "
                  "pos_ + 0x30";
            continue;
        }

        SimpleMatch match;
        match.begin = candidate.begin;
        match.positionOffset = static_cast<size_t>(D);
        bool seen = false;
        for (const SimpleMatch& known : matches) {
            if (known.begin == match.begin) {
                seen = true;
                break;
            }
        }
        if (!seen) {
            matches.push_back(match);
        }
    }
    if (matches.empty()) {
        return Fail(error, "no CSimpleCamera constructor: " + why);
    }
    if (matches.size() != 1) {
        return Fail(error, "more than one CSimpleCamera constructor matches "
                           "the position and clip stores");
    }
    out = matches[0];
    return true;
}

struct WorldMatch {
    Body body;
    size_t cameraOffset = 0;
};

// The world constructor: the body that calls the camera constructor, the
// `lea` of the world vtable followed immediately by `mov [frame], rax`, and
// the camera call's `EB 03; mov rax, <frame>; mov [frame+disp], rax`.
bool FindWorldCtor(const Image& image, BodyLookup body, const Rtti& world,
                   const uint8_t* cameraConstructor, WorldMatch& out,
                   std::string& error) {
    Body worldBody;
    if (!FindCallingBody(image, body, world.leas, cameraConstructor, worldBody,
                         error, "CGWorldFrame constructor",
                         "CGCamera constructor")) {
        return false;
    }

    std::vector<uint8_t> frameRegs;
    for (const uint8_t* p = worldBody.begin; p < worldBody.end; ++p) {
        const uint8_t* target = nullptr;
        if (!RipLeaShape(p, worldBody.end, target) || target != world.vtable) {
            continue;
        }
        Store store;
        if (!Room(p + 7, worldBody.end, 3) ||
            !MovStoreShape(p + 7, worldBody.end, store)) {
            continue;
        }
        if (!store.wide || store.src != 0 || store.size != 3) {
            continue;
        }
        bool seen = false;
        for (const uint8_t reg : frameRegs) {
            if (reg == store.base) {
                seen = true;
                break;
            }
        }
        if (!seen) {
            frameRegs.push_back(store.base);
        }
    }
    if (frameRegs.size() != 1) {
        return Fail(error, "the CGWorldFrame constructor at rva " +
                               Hex(RvaOf(image, worldBody.begin)) +
                               " has " +
                               std::to_string(frameRegs.size()) +
                               " `lea vtable; mov [frame], rax` pair(s); the "
                               "frame register is not unique");
    }
    const uint8_t frameReg = frameRegs[0];

    std::vector<const uint8_t*> calls;
    for (const uint8_t* p = worldBody.begin; p < worldBody.end; ++p) {
        if (Room(p, worldBody.end, 5) && p[0] == 0xE8 &&
            CallTarget(p) == cameraConstructor) {
            calls.push_back(p);
        }
    }
    if (calls.size() != 1) {
        return Fail(error, "the CGWorldFrame constructor calls the CGCamera "
                           "constructor " +
                               std::to_string(calls.size()) +
                               " time(s); the camera store is not unique");
    }
    const uint8_t* const call = calls[0];
    if (!Room(call + 10, worldBody.end, 7) ||
        call[5] != 0xEB || call[6] != 0x03) {
        return Fail(error, "the CGCamera call at rva " +
                               Hex(RvaOf(image, call)) +
                               " is not followed by `EB 03`");
    }
    Store store;
    if (!MovStoreShape(call + 10, worldBody.end, store) || !store.wide ||
        store.src != 0 || store.size != 7 || store.base != frameReg ||
        store.disp < 0) {
        return Fail(error, "the CGCamera call at rva " +
                               Hex(RvaOf(image, call)) +
                               " is not followed by `mov [frame+disp], rax`");
    }

    out.body = worldBody;
    out.cameraOffset = static_cast<size_t>(store.disp);
    return true;
}

struct MovementMatch {
    Body body;
    size_t boundingHeightOffset = 0;
};

// The movement constructor: the unique body with the radius, height and scale
// stores at one base, at disp, disp+4 and disp+8.  The first two are 32-bit
// stores and the third is a 64-bit one -- the measured `mov qword [..], 1.0`
// -- which is the part of the shape that is not guessable from the values.
bool FindMovementCtor(const Image& image, BodyLookup body, MovementMatch& out,
                      std::string& error) {
    std::map<const uint8_t*, std::vector<ImmStore>> groups;
    for (const uint8_t* p = image.text.begin;
         Room(p, image.text.end, 2); ++p) {
        ImmStore store;
        if (!MovImmRmShape(p, image.text.end, store)) {
            continue;
        }
        if (store.imm != kMovementRadiusBits &&
            store.imm != kMovementHeightBits &&
            store.imm != kMovementScaleBits) {
            continue;
        }
        Body candidate;
        if (!BodyOf(image, body, p, candidate)) {
            continue;
        }
        groups[candidate.begin].push_back(store);
    }

    std::vector<MovementMatch> matches;
    for (const auto& group : groups) {
        const std::vector<ImmStore>& stores = group.second;
        for (const ImmStore& radius : stores) {
            if (radius.imm != kMovementRadiusBits || radius.wide) {
                continue;
            }
            bool height = false;
            bool scale = false;
            for (const ImmStore& other : stores) {
                if (other.base != radius.base) {
                    continue;
                }
                if (other.imm == kMovementHeightBits && !other.wide &&
                    other.disp == radius.disp + 4) {
                    height = true;
                }
                if (other.imm == kMovementScaleBits && other.wide &&
                    other.disp == radius.disp + 8) {
                    scale = true;
                }
            }
            if (!height || !scale) {
                continue;
            }
            MovementMatch match;
            match.body.begin = group.first;
            match.body.end = nullptr;  // filled below
            match.boundingHeightOffset =
                static_cast<size_t>(radius.disp + 4);
            bool seen = false;
            for (const MovementMatch& known : matches) {
                if (known.body.begin == match.body.begin &&
                    known.boundingHeightOffset ==
                        match.boundingHeightOffset) {
                    seen = true;
                    break;
                }
            }
            if (!seen) {
                matches.push_back(match);
            }
        }
    }
    if (matches.empty()) {
        return Fail(error, "no body writes the movement constructor's radius, "
                           "height and scale defaults at one base");
    }
    if (matches.size() != 1) {
        return Fail(error, "more than one body writes the movement "
                           "constructor's default floats; the constructor is "
                           "not unique");
    }

    // The match above was keyed by the body's begin; recover its end by
    // asking the lookup at the begin itself, which is inside the extent.
    Body extent;
    if (!BodyOf(image, body, matches[0].body.begin, extent)) {
        return Fail(error, "the movement constructor at rva " +
                               Hex(RvaOf(image, matches[0].body.begin)) +
                               " has no function extent");
    }
    out = matches[0];
    out.body = extent;
    return true;
}

// The unit constructor: the body that calls the movement constructor, its
// vptr store naming the unit register, and the `lea [unit+disp]` whose
// register is copied into rcx three bytes before the call.
bool FindUnitCtor(const Image& image, BodyLookup body, const Rtti& unit,
                  const uint8_t* movementConstructor, Body& out,
                  size_t& movementOffset, std::string& error) {
    Body unitBody;
    if (!FindCallingBody(image, body, unit.leas, movementConstructor, unitBody,
                         error, "CGUnit_C constructor",
                         "CUnitMovement constructor")) {
        return false;
    }

    std::vector<uint8_t> unitRegs;
    for (const uint8_t* p = unitBody.begin; p < unitBody.end; ++p) {
        const uint8_t* target = nullptr;
        if (!RipLeaShape(p, unitBody.end, target) || target != unit.vtable) {
            continue;
        }
        Store store;
        if (!Room(p + 7, unitBody.end, 3) ||
            !MovStoreShape(p + 7, unitBody.end, store)) {
            continue;
        }
        if (!store.wide || store.src != 0 || store.size != 3) {
            continue;
        }
        bool seen = false;
        for (const uint8_t reg : unitRegs) {
            if (reg == store.base) {
                seen = true;
                break;
            }
        }
        if (!seen) {
            unitRegs.push_back(store.base);
        }
    }
    if (unitRegs.size() != 1) {
        return Fail(error, "the CGUnit_C constructor at rva " +
                               Hex(RvaOf(image, unitBody.begin)) + " has " +
                               std::to_string(unitRegs.size()) +
                               " `lea vtable; mov [unit], rax` pair(s); the "
                               "unit register is not unique");
    }
    const uint8_t unitReg = unitRegs[0];

    std::vector<int64_t> offsets;
    size_t calls = 0;
    for (const uint8_t* p = unitBody.begin;
         Room(p, unitBody.end, 5); ++p) {
        if (p[0] != 0xE8 || CallTarget(p) != movementConstructor) {
            continue;
        }
        ++calls;
        if (p < unitBody.begin + 3) {
            return Fail(error, "the CUnitMovement call at rva " +
                                   Hex(RvaOf(image, p)) +
                                   " is too near its function's start for "
                                   "`mov rcx, <movement>`");
        }
        uint8_t dest = 0;
        uint8_t moved = 0;
        if (!MovRegRegShape(p - 3, unitBody.end, dest, moved) || dest != 1) {
            return Fail(error, "the CUnitMovement call at rva " +
                                   Hex(RvaOf(image, p)) +
                                   " is not preceded by `mov rcx, <movement>`");
        }
        std::vector<int64_t> found;
        const uint8_t* const lower = p - unitBody.begin > 0x20
                                         ? p - 0x20
                                         : unitBody.begin;
        for (const uint8_t* q = lower; q < p; ++q) {
            uint8_t leaDest = 0;
            uint8_t leaBase = 0;
            int64_t disp = 0;
            size_t size = 0;
            if (LeaBaseDispShape(q, unitBody.end, leaDest, leaBase, disp,
                                 size) &&
                leaDest == moved) {
                found.push_back(disp);
                if (leaBase != unitReg) {
                    return Fail(error, "the movement pointer for the "
                                       "CUnitMovement call at rva " +
                                           Hex(RvaOf(image, p)) +
                                           " is not `lea [unit+disp]`");
                }
            }
        }
        if (found.size() != 1) {
            return Fail(error, "the CUnitMovement call at rva " +
                                   Hex(RvaOf(image, p)) + " has " +
                                   std::to_string(found.size()) +
                                   " `lea` sites for its argument register");
        }
        bool seen = false;
        for (const int64_t known : offsets) {
            if (known == found[0]) {
                seen = true;
                break;
            }
        }
        if (!seen) {
            offsets.push_back(found[0]);
        }
    }
    if (calls == 0) {
        return Fail(error, "the CGUnit_C constructor has no call to the "
                           "CUnitMovement constructor");
    }
    if (offsets.size() != 1 || offsets[0] < 0) {
        return Fail(error, "the CGUnit_C constructor names " +
                               std::to_string(offsets.size()) +
                               " `lea [unit+disp]` movement offsets; the "
                               "inline movement is not unique");
    }
    out = unitBody;
    movementOffset = static_cast<size_t>(offsets[0]);
    return true;
}

// --- the trace --------------------------------------------------------------

constexpr uint32_t kIntersectFlagMask = 0x40F300FFu;

// The x64 `CMap::Intersect`: a body whose flag test compares against
// `0x40F300FF` and whose first instructions increment a RIP-relative counter.
// The counter is wowdecomp's `CMap::s_queryTag++` (`Map.cpp:5040-5041`).
bool FindTrace(const Image& image, BodyLookup body, Body& out,
               std::string& error) {
    std::vector<Body> matches;
    for (const uint8_t* p = image.text.begin;
         Room(p, image.text.end, 3); ++p) {
        uint32_t imm = 0;
        size_t size = 0;
        if (!TestImm32Shape(p, image.text.end, imm, size) ||
            imm != kIntersectFlagMask) {
            continue;
        }
        Body candidate;
        if (!BodyOf(image, body, p, candidate)) {
            continue;
        }
        const size_t scan = static_cast<size_t>(candidate.end - candidate.begin);
        const size_t limit = scan < 0x80 ? scan : 0x80;
        bool tag = false;
        for (size_t i = 0; i + 1 < limit; ++i) {
            if (candidate.begin[i] == 0xFF && candidate.begin[i + 1] == 0x05) {
                tag = true;
                break;
            }
        }
        if (!tag) {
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
        return Fail(error, "no function both tests 0x40f300ff and increments "
                           "a RIP-relative counter; the world trace is gone");
    }
    if (matches.size() != 1) {
        return Fail(error, "more than one function tests 0x40f300ff and "
                           "increments a RIP-relative counter; the world "
                           "trace is not unique");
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

    Rtti simple;
    Rtti camera;
    Rtti world;
    Rtti unit;
    if (!ResolveRtti(image, ".?AVCSimpleCamera@@", false, simple, error) ||
        !ResolveRtti(image, ".?AVCGCamera@@", false, camera, error) ||
        !ResolveRtti(image, ".?AVCGWorldFrame@@", true, world, error) ||
        !ResolveRtti(image, ".?AVCGUnit_C@@", false, unit, error)) {
        return false;
    }

    SimpleMatch simpleCtor;
    if (!FindSimpleCtor(image, body, simple.leas, simpleCtor, error)) {
        return false;
    }

    Body cameraCtor;
    if (!FindCallingBody(image, body, camera.leas, simpleCtor.begin,
                         cameraCtor, error, "CGCamera constructor",
                         "CSimpleCamera constructor")) {
        return false;
    }

    WorldMatch worldCtor;
    if (!FindWorldCtor(image, body, world, cameraCtor.begin, worldCtor,
                       error)) {
        return false;
    }

    MovementMatch movementCtor;
    if (!FindMovementCtor(image, body, movementCtor, error)) {
        return false;
    }

    Body unitCtor;
    size_t movementOffset = 0;
    if (!FindUnitCtor(image, body, unit, movementCtor.body.begin, unitCtor,
                      movementOffset, error)) {
        return false;
    }

    Body trace;
    if (!FindTrace(image, body, trace, error)) {
        return false;
    }

    Targets t;
    t.trace = Mutable(trace.begin);
    t.simpleCameraConstructor = Mutable(simpleCtor.begin);
    t.cameraConstructor = Mutable(cameraCtor.begin);
    t.worldConstructor = Mutable(worldCtor.body.begin);
    t.movementConstructor = Mutable(movementCtor.body.begin);
    t.unitConstructor = Mutable(unitCtor.begin);
    t.cameraOffset = worldCtor.cameraOffset;
    t.cameraPositionOffset = simpleCtor.positionOffset;
    t.movementOffset = movementOffset;
    t.boundingHeightOffset = movementCtor.boundingHeightOffset;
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
        "cameraapi: trace %p, simple camera ctor %p, camera ctor %p, world "
        "ctor %p, movement ctor %p, unit ctor %p, camera +0x%zx, pos_ +0x%zx, "
        "movement +0x%zx, bounding_height_ +0x%zx",
        static_cast<void*>(t.trace),
        static_cast<void*>(t.simpleCameraConstructor),
        static_cast<void*>(t.cameraConstructor),
        static_cast<void*>(t.worldConstructor),
        static_cast<void*>(t.movementConstructor),
        static_cast<void*>(t.unitConstructor), t.cameraOffset,
        t.cameraPositionOffset, t.movementOffset, t.boundingHeightOffset);
    return true;
}

bool Ready() { return g_ready; }

const Targets& Get() { return g_targets; }

bool TraceOn(const Targets& targets, clientapi::Vec3f& start,
             clientapi::Vec3f& end, uint32_t hitFlags,
             clientapi::Vec3f& intersectionPoint,
             float& completedBeforeIntersection) {
    completedBeforeIntersection = 1.0f;
    intersectionPoint = clientapi::Vec3f{};
    if (targets.trace == nullptr) {
        return false;
    }
    using TraceLineFn = uint8_t (*)(clientapi::Vec3f*, clientapi::Vec3f*,
                                    clientapi::Vec3f*, float*, uint32_t,
                                    uint32_t);
    const TraceLineFn traceLine =
        reinterpret_cast<TraceLineFn>(targets.trace);
    const uint8_t result =
        traceLine(&start, &end, &intersectionPoint,
                  &completedBeforeIntersection, hitFlags, 0);
    if (result != 0 && result != 1) {
        return false;
    }
    completedBeforeIntersection *= 100.0f;
    return result != 0;
}

bool Trace(clientapi::Vec3f& start, clientapi::Vec3f& end,
           uint32_t hitFlags, clientapi::Vec3f& intersectionPoint,
           float& completedBeforeIntersection) {
    return TraceOn(g_targets, start, end, hitFlags, intersectionPoint,
                   completedBeforeIntersection);
}

bool OccludedOn(const Targets& targets, void* worldFrame, void* unit) {
    if (worldFrame == nullptr || unit == nullptr || targets.trace == nullptr) {
        return false;
    }

    void* camera = nullptr;
    std::memcpy(&camera,
                static_cast<const uint8_t*>(worldFrame) + targets.cameraOffset,
                sizeof camera);
    if (camera == nullptr) {
        return false;
    }

    clientapi::Vec3f start;
    std::memcpy(&start,
                static_cast<const uint8_t*>(camera) +
                    targets.cameraPositionOffset,
                sizeof start);

    clientapi::Vec3f end;
    if (!clientapi::ObjectPosition(unit, end)) {
        return false;
    }
    float height = 0.0f;
    std::memcpy(&height,
                static_cast<const uint8_t*>(unit) + targets.movementOffset +
                    targets.boundingHeightOffset,
                sizeof height);
    end.z += height * kBoundHeightFraction;

    clientapi::Vec3f hitPoint;
    float completed = 1.0f;
    return TraceOn(targets, start, end, kWorldTraceHitFlags, hitPoint,
                   completed);
}

bool Occluded(void* worldFrame, void* unit) {
    return OccludedOn(g_targets, worldFrame, unit);
}

}  // namespace cameraapi
