// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// The four render-filter hooks, derived from the client's bytes.  the design notes
// §52 is the measurement, `the analysis scripts` is the raw-byte
// re-derivation and `the analysis scripts` the same rules through
// Capstone.  `capture_hooks_api.h` states the classes and upstream; this
// file is the check.
//
// The chain, and why each step is where it is:
//
//   A. Four class names in the data exactly once each, four type descriptors
//      with a zero spare qword, four primary complete object locators, and four
//      vtables named by exactly one qword -- §19's chain, run four times.  A
//      class that is not in the image at all is a refusal, not a skip: the
//      capture cannot filter what it cannot name.
//   B. Slot 33 of each vtable.  The three overrides must differ from
//      `CSimpleFrame`'s slot 33 -- the base is what they call, and a class that
//      *is* the base has nothing to filter.
//   C. `CSimpleModel`'s and `CSimpleScrollFrame`'s slot-33 bodies.  Both are
//      `call base`, one layer compare, one `lea` of the callback and one call,
//      in that order, and the two calls name the same callee.  That callee is
//      `CRenderBatch::newCbNode`; the `lea`s are `renderModel` and
//      `renderScrollChild`.
//   D. `CGCooldown`'s slot-33 body: anything that calls the base first is an
//      override; the rest of it (the swipe and edge geometry) is the client's
//      and is not read.
//   E. `CSimpleModel`'s slot-30 body.  It calls the frame's slot 30 first,
//      loads `model_`, tests it, compares `is_drawn_` with zero and
//      `pending_camera_index_` with -1, calls `setAnimating`, then builds the
//      flag word: a `cmove` between two immediates, an `or` of a load of
//      `flags10_`, two `bts` and a store back.  Every one of those is a field
//      this module needs, and the body states all of them.
//
// **The narrow reader.**  `x64::Decode` gives an instruction's length and
// refuses what it does not know.  Every rule above is about operands, so this
// file reads them itself: the reader classifies the families the measured
// bodies contain and marks everything else `eOther`, and a body that fails to
// decode at all is a refusal.  An instruction the reader does not understand is
// *not* a refusal by itself -- the prologue's `movaps` and `xorps` are `eOther`
// and no rule crosses them.  What no rule may do is assume an operand, and none
// does: each looks for its own family and requires exactly one match.
//
// **The two-level load.**  `attach_parent_` is a field of the *model*, not of
// the frame, so the rule that finds it is "a 64-bit load whose base register
// was loaded from `[this + model_]`".  That distinguishes it from the frame's
// own `model_` load, which happens to be tested as well, and it is why the
// offset is derived from the code's register flow rather than from being "the
// second load with a plausible displacement".

#include "client/capture_hooks_api.h"

#include "client/capture_api.h"
#include "client/image.h"
#include "hook64/decode.h"
#include "log.h"

#include <cstring>
#include <string>
#include <vector>

namespace capturehooksapi {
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

uint64_t RvaOf(const Image& image, const uint8_t* p) {
    return static_cast<uint64_t>(reinterpret_cast<uintptr_t>(p) -
                                 reinterpret_cast<uintptr_t>(image.base));
}

int32_t ReadI32(const uint8_t* p) {
    int32_t v = 0;
    std::memcpy(&v, p, sizeof v);
    return v;
}

uint32_t ReadU32(const uint8_t* p) {
    uint32_t v = 0;
    std::memcpy(&v, p, sizeof v);
    return v;
}

uint64_t ReadU64(const uint8_t* p) {
    uint64_t v = 0;
    std::memcpy(&v, p, sizeof v);
    return v;
}

bool Fail(std::string& error, const std::string& message) {
    error = "capturehooksapi: " + message;
    return false;
}

const Region* RegionFor(const Image& image, const uint8_t* p) {
    if (p == nullptr) {
        return nullptr;
    }
    if (image.text.begin != nullptr && p >= image.text.begin &&
        p < image.text.end) {
        return &image.text;
    }
    for (size_t i = 0; i < image.dataCount; ++i) {
        const Region& r = image.data[i];
        if (r.begin != nullptr && p >= r.begin && p < r.end) {
            return &r;
        }
    }
    return nullptr;
}

// The `n` bytes at `rva` if they are inside `r`, or null.  The arithmetic
// happens after the containment test so that no pointer past the image is
// formed.
const uint8_t* Inside(const Region& r, const Image& image, uint64_t rva,
                      size_t n) {
    if (r.begin == nullptr || r.end <= r.begin) {
        return nullptr;
    }
    const uint64_t begin = RvaOf(image, r.begin);
    const uint64_t end = RvaOf(image, r.end);
    if (rva < begin || rva >= end || n > end - rva) {
        return nullptr;
    }
    return r.begin + (rva - begin);
}

const uint8_t* AtRva(const Image& image, uint64_t rva, size_t n) {
    if (image.base == nullptr || n == 0) {
        return nullptr;
    }
    if (const uint8_t* p = Inside(image.text, image, rva, n)) {
        return p;
    }
    for (size_t i = 0; i < image.dataCount; ++i) {
        if (const uint8_t* p = Inside(image.data[i], image, rva, n)) {
            return p;
        }
    }
    return nullptr;
}

const uint8_t* AtData(const Image& image, uint64_t rva, size_t n) {
    const uint8_t* p = AtRva(image, rva, n);
    if (p == nullptr || RegionFor(image, p) == &image.text) {
        return nullptr;
    }
    return p;
}

// Every rva in a data region where `n` bytes equal `needle`.
std::vector<uint64_t> FindInData(const Image& image, const uint8_t* needle,
                                 size_t n) {
    std::vector<uint64_t> out;
    if (n == 0 || image.base == nullptr) {
        return out;
    }
    for (size_t i = 0; i < image.dataCount; ++i) {
        const Region& r = image.data[i];
        if (r.begin == nullptr || r.size() < n) {
            continue;
        }
        const uint8_t* const last = r.end - n;
        for (const uint8_t* p = r.begin; p <= last;) {
            const size_t room = static_cast<size_t>(last - p) + 1;
            const void* found = std::memchr(p, needle[0], room);
            if (found == nullptr) {
                break;
            }
            p = static_cast<const uint8_t*>(found);
            if (std::memcmp(p, needle, n) == 0) {
                out.push_back(RvaOf(image, p));
            }
            ++p;
        }
    }
    return out;
}

// Every rva in a data region holding the eight-byte value `value`.  Eight and
// not four: a vtable's `[-1]` slot holds a *VA* in the loaded image.
std::vector<uint64_t> FindVaInData(const Image& image, uint64_t value) {
    uint8_t needle[8];
    std::memcpy(needle, &value, sizeof value);
    return FindInData(image, needle, sizeof needle);
}

// --- RTTI: a name to a vtable ----------------------------------------------

bool ResolveVtable(const Image& image, const char* name, uint8_t*& vtable,
                   std::string& error) {
    const std::string className = name;
    const size_t nameSize = std::strlen(name) + 1;
    const std::vector<uint64_t> names = FindInData(
        image, reinterpret_cast<const uint8_t*>(name), nameSize);
    if (names.size() != 1) {
        return Fail(error, "the image's data holds " +
                               std::to_string(names.size()) +
                               " occurrence(s) of \"" + className +
                               "\"; the class's name is not unique");
    }
    if (names[0] < 0x10) {
        return Fail(error, "the name of " + className +
                               " is too near the image's start for a type "
                               "descriptor");
    }
    const uint64_t descriptor = names[0] - 0x10;
    const uint8_t* const td = AtData(image, descriptor, 0x18);
    if (td == nullptr) {
        return Fail(error, "the type descriptor of " + className +
                               " is not inside a data section");
    }
    if (ReadU64(td + 8) != 0) {
        return Fail(error, "the type descriptor of " + className +
                               " has a non-zero spare qword at +0x8");
    }

    uint8_t needle[4];
    const uint32_t descriptorRva = static_cast<uint32_t>(descriptor);
    std::memcpy(needle, &descriptorRva, sizeof needle);
    struct Col {
        uint64_t at = 0;
        uint32_t offset = 0;
    };
    std::vector<Col> cols;
    for (uint64_t where : FindInData(image, needle, sizeof needle)) {
        if (where < 0x0C) {
            continue;
        }
        const uint64_t col = where - 0x0C;
        const uint8_t* const p = AtData(image, col, 0x18);
        if (p == nullptr || ReadU32(p) != 1 ||
            ReadU32(p + 0x0C) != descriptorRva ||
            ReadU32(p + 0x14) != static_cast<uint32_t>(col)) {
            continue;
        }
        Col found;
        found.at = col;
        found.offset = ReadU32(p + 4);
        cols.push_back(found);
    }
    uint64_t primary = 0;
    int primaries = 0;
    for (const Col& col : cols) {
        if (col.offset == 0) {
            primary = col.at;
            ++primaries;
        }
    }
    if (primaries != 1) {
        return Fail(error, "the type descriptor of " + className + " is named "
                           "by " + std::to_string(primaries) +
                           " primary complete object locator(s) of " +
                           std::to_string(cols.size()) +
                           "; the class's object offset 0 is not unique");
    }
    const std::vector<uint64_t> slots = FindVaInData(
        image, static_cast<uint64_t>(reinterpret_cast<uintptr_t>(image.base)) +
                   primary);
    if (slots.size() != 1) {
        return Fail(error, "the primary locator of " + className + " is named "
                           "by " + std::to_string(slots.size()) +
                           " qword(s); the vtable's [-1] slot is not unique");
    }
    const uint64_t vtableRva = slots[0] + 8;
    const uint8_t* const at = AtRva(image, vtableRva, 8 * (kLayerSlot + 1));
    if (at == nullptr || RegionFor(image, at) == &image.text) {
        return Fail(error, "the primary vtable of " + className + " at rva " +
                               Hex(vtableRva) + " is not inside a data section");
    }
    vtable = const_cast<uint8_t*>(at);
    return true;
}

// One vtable slot's function, required to be code with a known extent.
bool SlotOf(const Image& image, BodyLookup body, const uint8_t* vtable,
            size_t index, const char* what, uint8_t*& out, std::string& error) {
    const uint64_t entry = ReadU64(vtable + 8 * index);
    if (entry == 0) {
        return Fail(error, std::string(what) + "'s slot " +
                               std::to_string(index) + " is null");
    }
    const uint64_t baseRva = static_cast<uint64_t>(
        reinterpret_cast<uintptr_t>(image.base));
    const uint8_t* const p = AtRva(image, entry - baseRva, 1);
    if (p == nullptr || RegionFor(image, p) != &image.text) {
        return Fail(error, std::string(what) + "'s slot " +
                               std::to_string(index) + " is " + Hex(entry) +
                               ", which is not in .text");
    }
    Body extent;
    if (!body(p, extent)) {
        return Fail(error, std::string(what) + "'s slot " +
                               std::to_string(index) + " at rva " +
                               Hex(RvaOf(image, p)) +
                               " has no `.pdata` extent");
    }
    out = const_cast<uint8_t*>(p);
    return true;
}

// --- the narrow reader -----------------------------------------------------

enum class Kind {
    eOther,
    eCall,
    eLeaRip,
    eMovLoad,
    eMovStore,
    eMovImm,
    eCmpMemImm,
    eCmpRegImm,
    eCmove,
    eBts,
    eTestReg,
    eOrMem,
};

struct Insn {
    const uint8_t* at = nullptr;
    size_t length = 0;
    Kind kind = Kind::eOther;
    uint8_t width = 0;   // operand size in bytes, where the encoding fixes it
    int reg = -1;        // ModRM reg field, or a `mov r32, imm32`'s destination
    int reg2 = -1;       // `cmove`'s source, `test`'s second operand
    int base = -1;       // memory base register, -1 for RIP-relative
    int64_t disp = 0;
    int64_t imm = 0;
    uint64_t target = 0;  // rva, for a call or a RIP-relative lea
};

struct ModRm {
    bool isReg = false;
    int reg = -1;
    int rm = -1;
    int base = -1;
    bool indexed = false;
    int64_t disp = 0;
    size_t end = 0;  // offset just past the operand
};

bool ReadModRm(const uint8_t* at, size_t length, size_t pos, uint8_t rex,
               ModRm& out) {
    if (pos >= length) {
        return false;
    }
    out = ModRm{};
    const uint8_t byte = at[pos++];
    const uint8_t mod = byte >> 6;
    const uint8_t rmField = byte & 7;
    out.reg = ((byte >> 3) & 7) | ((rex & 4) ? 8 : 0);
    if (mod == 3) {
        out.isReg = true;
        out.rm = rmField | ((rex & 1) ? 8 : 0);
        out.end = pos;
        return true;
    }
    if (rmField == 4) {
        if (pos >= length) {
            return false;
        }
        const uint8_t sib = at[pos++];
        const uint8_t indexField = (sib >> 3) & 7;
        if (indexField != 4 || (rex & 2) != 0) {
            out.indexed = true;
        }
        const uint8_t baseField = sib & 7;
        if (baseField == 5 && mod == 0) {
            if (pos + 4 > length) {
                return false;
            }
            out.disp = ReadI32(at + pos);
            pos += 4;
        } else {
            out.base = baseField | ((rex & 1) ? 8 : 0);
        }
    } else if (rmField == 5 && mod == 0) {
        if (pos + 4 > length) {
            return false;
        }
        out.disp = ReadI32(at + pos);
        pos += 4;
    } else {
        out.base = rmField | ((rex & 1) ? 8 : 0);
    }
    if (mod == 1) {
        if (pos >= length) {
            return false;
        }
        out.disp += static_cast<int8_t>(at[pos++]);
    } else if (mod == 2) {
        if (pos + 4 > length) {
            return false;
        }
        out.disp += ReadI32(at + pos);
        pos += 4;
    }
    out.end = pos;
    return true;
}

// Classifies one instruction.  `length` is `x64::Decode`'s answer, and the
// classifier requires the operand walk to end exactly there -- a shape whose
// bytes do not add up to the decoder's length is `eOther`, not a shorter
// reading.
void Classify(const uint8_t* at, size_t length, Insn& out) {
    size_t p = 0;
    uint8_t rex = 0;
    bool rexSeen = false;
    while (p < length) {
        const uint8_t b = at[p];
        if (b == 0x66 || b == 0xF2 || b == 0xF3 || b == 0x2E || b == 0x36 ||
            b == 0x3E || b == 0x26 || b == 0x64 || b == 0x65 || b == 0xF0) {
            ++p;
            continue;
        }
        if ((b & 0xF0) == 0x40) {
            if (rexSeen) {
                return;
            }
            rex = b;
            rexSeen = true;
            ++p;
            continue;
        }
        break;
    }
    if (p >= length) {
        return;
    }
    const uint8_t op = at[p++];
    const bool wide = (rex & 8) != 0;

    if (op == 0xE8) {
        if (p + 4 != length) {
            return;
        }
        out.kind = Kind::eCall;  // `Walk` fills in the target
        return;
    }
    if (op == 0x0F) {
        if (p >= length) {
            return;
        }
        const uint8_t op2 = at[p++];
        if (op2 == 0x44) {
            ModRm m;
            if (!ReadModRm(at, length, p, rex, m) || m.end != length ||
                !m.isReg) {
                return;
            }
            out.kind = Kind::eCmove;
            out.reg = m.reg;
            out.reg2 = m.rm;
            out.width = wide ? 8 : 4;
            return;
        }
        if (op2 == 0xBA) {
            ModRm m;
            if (!ReadModRm(at, length, p, rex, m) || m.end + 1 != length) {
                return;
            }
            if (((at[p] >> 3) & 7) != 5) {
                return;
            }
            out.kind = Kind::eBts;
            out.reg = m.reg;
            out.imm = at[m.end];
            out.width = wide ? 8 : 4;
            return;
        }
        return;
    }
    if (op == 0x8B || op == 0x89) {
        ModRm m;
        if (!ReadModRm(at, length, p, rex, m) || m.end != length || m.isReg ||
            m.indexed) {
            return;
        }
        out.kind = op == 0x8B ? Kind::eMovLoad : Kind::eMovStore;
        out.reg = m.reg;
        out.base = m.base;
        out.disp = m.disp;
        out.width = wide ? 8 : 4;
        return;
    }
    if (op == 0x8D) {
        ModRm m;
        if (!ReadModRm(at, length, p, rex, m) || m.end != length || m.isReg) {
            return;
        }
        out.reg = m.reg;
        out.base = m.base;
        out.disp = m.disp;
        out.width = wide ? 8 : 4;
        if (m.base < 0 && !m.indexed) {
            out.kind = Kind::eLeaRip;
        }
        return;
    }
    if (op >= 0xB8 && op <= 0xBF) {
        if (p + 4 != length) {
            return;
        }
        out.kind = Kind::eMovImm;
        out.reg = (op - 0xB8) | ((rex & 1) ? 8 : 0);
        out.imm = ReadI32(at + p);
        out.width = wide ? 8 : 4;
        return;
    }
    if (op == 0x83) {
        if (p >= length) {
            return;
        }
        ModRm m;
        if (!ReadModRm(at, length, p, rex, m) || m.end + 1 != length) {
            return;
        }
        if (((at[p] >> 3) & 7) != 7) {
            return;
        }
        out.kind = m.isReg ? Kind::eCmpRegImm : Kind::eCmpMemImm;
        out.reg = m.reg;
        out.base = m.base;
        out.disp = m.disp;
        out.imm = static_cast<int8_t>(at[m.end]);
        out.width = wide ? 8 : 4;
        return;
    }
    if (op == 0x85) {
        ModRm m;
        if (!ReadModRm(at, length, p, rex, m) || m.end != length ||
            !m.isReg) {
            return;
        }
        out.kind = Kind::eTestReg;
        out.reg = m.reg;
        out.reg2 = m.rm;
        out.width = wide ? 8 : 4;
        return;
    }
    if (op == 0x0B) {
        ModRm m;
        if (!ReadModRm(at, length, p, rex, m) || m.end != length || m.isReg) {
            return;
        }
        out.kind = Kind::eOrMem;
        out.reg = m.reg;
        out.base = m.base;
        out.disp = m.disp;
        out.width = wide ? 8 : 4;
        return;
    }
}

// Every instruction in the body, or false and where the walk stopped.
bool Walk(const Image& image, const Body& body, std::vector<Insn>& out,
          std::string& error) {
    out.clear();
    const uint8_t* p = body.begin;
    while (p < body.end) {
        x64::Insn decoded;
        if (!x64::Decode(p, static_cast<size_t>(body.end - p), decoded) ||
            decoded.length == 0) {
            return Fail(error, "the body at rva " + Hex(RvaOf(image, p)) +
                                   " has an instruction the decoder does not "
                                   "know");
        }
        Insn insn;
        insn.at = p;
        insn.length = decoded.length;
        Classify(p, decoded.length, insn);
        // The call's and the lea's targets are relative to the instruction's
        // own rva, which only the image can resolve.
        if (insn.kind == Kind::eCall) {
            const int64_t rel = ReadI32(p + decoded.length - 4);
            insn.target = RvaOf(image, p) + decoded.length +
                          static_cast<uint64_t>(rel);
        } else if (insn.kind == Kind::eLeaRip) {
            const int64_t rel = ReadI32(p + decoded.length - 4);
            insn.target = RvaOf(image, p) + decoded.length +
                          static_cast<uint64_t>(rel);
        }
        out.push_back(insn);
        p += decoded.length;
    }
    return true;
}

// --- the five rules ---------------------------------------------------------

bool InTextAndBody(const Image& image, BodyLookup body, uint64_t rva,
                   const char* what, std::string& error) {
    const uint8_t* const p = AtRva(image, rva, 1);
    if (p == nullptr || RegionFor(image, p) != &image.text) {
        return Fail(error, std::string(what) + " is rva " + Hex(rva) +
                               ", which is not in .text");
    }
    Body extent;
    if (!body(p, extent)) {
        return Fail(error, std::string(what) + " at rva " + Hex(rva) +
                               " has no `.pdata` extent");
    }
    return true;
}

bool Only(const std::vector<Insn>& insns, Kind kind, const char* what,
          const char* body, const Insn*& out, std::string& error) {
    const Insn* found = nullptr;
    int count = 0;
    for (const Insn& insn : insns) {
        if (insn.kind == kind) {
            found = &insn;
            ++count;
        }
    }
    if (count != 1) {
        return Fail(error, std::string(body) + " has " + std::to_string(count) +
                               " " + what + ", where this rule needs exactly "
                               "one");
    }
    out = found;
    return true;
}

// The slot-33 bodies of `CSimpleModel` and `CSimpleScrollFrame`, which share
// their shape.  `callback` is the `lea`'s target and `scale` the class name.
struct LayerBody {
    uint64_t call1 = 0;
    uint64_t call2 = 0;
    uint64_t callback = 0;
    int64_t layer = 0;
    int64_t offset = 0;  // model_ for the model body; unused for the scroll one
};

bool ReadLayerBody(const Image& image, BodyLookup body, uint8_t* at,
                   const char* name, bool hasGuard, uint64_t baseLayer,
                   LayerBody& out, std::string& error) {
    Body extent;
    if (!body(at, extent)) {
        return Fail(error, std::string(name) + " has no `.pdata` extent");
    }
    std::vector<Insn> insns;
    if (!Walk(image, extent, insns, error)) {
        return false;
    }
    int calls = 0;
    for (const Insn& insn : insns) {
        if (insn.kind != Kind::eCall) {
            continue;
        }
        ++calls;
        if (calls == 1) {
            out.call1 = insn.target;
        } else if (calls == 2) {
            out.call2 = insn.target;
        }
    }
    if (calls != 2) {
        return Fail(error, std::string(name) + " makes " +
                               std::to_string(calls) + " direct call(s), not "
                               "the base and the queueing call");
    }
    if (out.call1 != baseLayer) {
        return Fail(error, std::string(name) + "'s first call is rva " +
                               Hex(out.call1) + ", not `CSimpleFrame`'s slot 33 "
                               "at rva " + Hex(baseLayer) +
                               "; an override that does not call the base is not "
                               "the override this plugin filters");
    }
    const Insn* lea = nullptr;
    if (!Only(insns, Kind::eLeaRip, "rip-relative `lea`", name, lea, error)) {
        return false;
    }
    out.callback = lea->target;
    const Insn* layer = nullptr;
    if (!Only(insns, Kind::eCmpRegImm, "`cmp r32, imm8`", name, layer, error)) {
        return false;
    }
    out.layer = layer->imm;
    if (hasGuard) {
        const Insn* guard = nullptr;
        if (!Only(insns, Kind::eCmpMemImm, "`cmp qword [this+d], imm8`", name,
                  guard, error)) {
            return false;
        }
        if (guard->imm != 0 || guard->width != 8) {
            return Fail(error, std::string(name) +
                                   "'s guard is not `cmp qword [this+d], 0`");
        }
        out.offset = guard->disp;
    }
    return true;
}

}  // namespace

// --- the check --------------------------------------------------------------

bool CheckIn(const Image& image, const Relations& relations, BodyLookup body,
             Targets& out, std::string& error) {
    Targets t;

    uint8_t* frameVt = nullptr;
    uint8_t* modelVt = nullptr;
    uint8_t* scrollVt = nullptr;
    uint8_t* cooldownVt = nullptr;
    if (!ResolveVtable(image, ".?AVCSimpleFrame@@", frameVt, error) ||
        !ResolveVtable(image, ".?AVCSimpleModel@@", modelVt, error) ||
        !ResolveVtable(image, ".?AVCSimpleScrollFrame@@", scrollVt, error) ||
        !ResolveVtable(image, ".?AVCGCooldown@@", cooldownVt, error)) {
        return false;
    }

    if (!SlotOf(image, body, frameVt, kLayerSlot, "CSimpleFrame", t.baseLayer,
                error) ||
        !SlotOf(image, body, modelVt, kLayerSlot, "CSimpleModel",
                t.modelLayer, error) ||
        !SlotOf(image, body, modelVt, kUpdateSlot, "CSimpleModel",
                t.modelUpdate, error) ||
        !SlotOf(image, body, scrollVt, kLayerSlot, "CSimpleScrollFrame",
                t.scrollLayer, error) ||
        !SlotOf(image, body, cooldownVt, kLayerSlot, "CGCooldown",
                t.cooldownLayer, error)) {
        return false;
    }
    // Slot 30 of the frame class is the update the model's slot 30 calls; it is
    // read here so that the comparison in D is against a resolved address
    // rather than against whatever the model happens to call.
    uint8_t* baseUpdate = nullptr;
    if (!SlotOf(image, body, frameVt, kUpdateSlot, "CSimpleFrame", baseUpdate,
                error)) {
        return false;
    }
    if (t.modelLayer == t.baseLayer || t.scrollLayer == t.baseLayer ||
        t.cooldownLayer == t.baseLayer) {
        return Fail(error, "a class the capture filters inherits `CSimpleFrame`'s "
                           "slot 33 instead of overriding it");
    }

    // --- C: the model's and the scroll frame's layer overrides -------------
    LayerBody model;
    LayerBody scroll;
    if (!ReadLayerBody(image, body, t.modelLayer, "CSimpleModel's slot 33",
                       true, RvaOf(image, t.baseLayer), model, error) ||
        !ReadLayerBody(image, body, t.scrollLayer,
                       "CSimpleScrollFrame's slot 33", false,
                       RvaOf(image, t.baseLayer), scroll, error)) {
        return false;
    }
    if (model.call2 != scroll.call2) {
        return Fail(error, "the model and the scroll frame queue on different "
                           "functions (rva " + Hex(model.call2) + " and " +
                           Hex(scroll.call2) +
                           "); the shared callee is `CRenderBatch::newCbNode` "
                           "and two of them is a class hierarchy this plugin has "
                           "no reading for");
    }
    if (!InTextAndBody(image, body, model.call2, "newCbNode", error) ||
        !InTextAndBody(image, body, model.callback, "renderModel", error) ||
        !InTextAndBody(image, body, scroll.callback, "renderScrollChild",
                       error) ||
        !InTextAndBody(image, body, RvaOf(image, t.modelUpdate),
                       "CSimpleModel's slot 30", error)) {
        return false;
    }
    t.newCbNode = const_cast<uint8_t*>(AtRva(image, model.call2, 1));
    t.renderModel = const_cast<uint8_t*>(AtRva(image, model.callback, 1));
    t.renderScrollChild = const_cast<uint8_t*>(AtRva(image, scroll.callback, 1));
    t.modelOffset = static_cast<size_t>(model.offset);
    t.modelLayerIndex = static_cast<uint32_t>(model.layer);
    t.scrollLayerIndex = static_cast<uint32_t>(scroll.layer);

    // --- D: the cooldown's override ---------------------------------------
    {
        Body extent;
        if (!body(t.cooldownLayer, extent)) {
            return Fail(error, "CGCooldown's slot 33 has no `.pdata` extent");
        }
        std::vector<Insn> insns;
        if (!Walk(image, extent, insns, error)) {
            return false;
        }
        const Insn* first = nullptr;
        for (const Insn& insn : insns) {
            if (insn.kind == Kind::eCall) {
                first = &insn;
                break;
            }
        }
        if (first == nullptr ||
            first->target != RvaOf(image, t.baseLayer)) {
            return Fail(error, "CGCooldown's slot 33 does not call "
                               "`CSimpleFrame`'s slot 33 first");
        }
    }

    // --- E: the re-arm -----------------------------------------------------
    {
        Body extent;
        if (!body(t.modelUpdate, extent)) {
            return Fail(error, "CSimpleModel's slot 30 has no `.pdata` extent");
        }
        std::vector<Insn> insns;
        if (!Walk(image, extent, insns, error)) {
            return false;
        }
        const Insn* firstCall = nullptr;
        for (const Insn& insn : insns) {
            if (insn.kind == Kind::eCall) {
                firstCall = &insn;
                break;
            }
        }
        if (firstCall == nullptr ||
            firstCall->target != RvaOf(image, baseUpdate)) {
            return Fail(error, "CSimpleModel's slot 30 does not call "
                               "`CSimpleFrame`'s slot 30 first");
        }

        // `is_drawn_`: the one dword compare against zero, and the register it
        // is made through is `this`.
        const Insn* visible = nullptr;
        int zeroCompares = 0;
        for (const Insn& insn : insns) {
            if (insn.kind == Kind::eCmpMemImm && insn.imm == 0) {
                visible = &insn;
                ++zeroCompares;
            }
        }
        if (zeroCompares != 1) {
            return Fail(error, "CSimpleModel's slot 30 has " +
                                   std::to_string(zeroCompares) +
                                   " `cmp [this+d], 0`; the re-arm reads "
                                   "`is_drawn_` exactly once");
        }
        if (visible->width != 4) {
            return Fail(error, "the `is_drawn_` compare is not a dword");
        }
        if (visible->disp != static_cast<int64_t>(relations.visibleOffset)) {
            return Fail(error, "the frame's `is_drawn_` is at +" +
                                   Hex(relations.visibleOffset) + " but the "
                                   "re-arm compares +" +
                                   Hex(static_cast<uint64_t>(visible->disp)) +
                                   "; the frame module and the model's update "
                                   "disagree");
        }
        if (visible->base < 0) {
            return Fail(error, "the `is_drawn_` compare has no base register");
        }
        const int thisReg = visible->base;
        t.visibleOffset = relations.visibleOffset;

        // `pending_camera_index_`: the one compare against -1.
        const Insn* pending = nullptr;
        int minusOnes = 0;
        for (const Insn& insn : insns) {
            if (insn.kind == Kind::eCmpMemImm && insn.imm == -1) {
                pending = &insn;
                ++minusOnes;
            }
        }
        if (minusOnes != 1) {
            return Fail(error, "CSimpleModel's slot 30 has " +
                                   std::to_string(minusOnes) +
                                   " `cmp [this+d], -1`; the re-arm reads "
                                   "`pending_camera_index_` exactly once");
        }
        t.pendingCameraOffset = static_cast<size_t>(pending->disp);

        // `setAnimating`: the first call after the pending-camera test.
        const Insn* setAnimating = nullptr;
        for (const Insn& insn : insns) {
            if (insn.kind == Kind::eCall && insn.at > pending->at) {
                setAnimating = &insn;
                break;
            }
        }
        if (setAnimating == nullptr) {
            return Fail(error, "CSimpleModel's slot 30 makes no call after the "
                               "pending-camera test; `setAnimating` is not "
                               "reachable from it");
        }
        if (!InTextAndBody(image, body, setAnimating->target, "setAnimating",
                           error)) {
            return false;
        }
        t.setAnimating = const_cast<uint8_t*>(AtRva(image, setAnimating->target, 1));

        // The mask pair the `cmove` picks between.
        const Insn* cmove = nullptr;
        if (!Only(insns, Kind::eCmove, "`cmove r32, r32`",
                  "CSimpleModel's slot 30", cmove, error)) {
            return false;
        }
        int maskAttach = -1;
        int maskThis = -1;
        for (const Insn& insn : insns) {
            if (insn.kind != Kind::eMovImm || insn.at >= cmove->at) {
                continue;
            }
            if (insn.reg == cmove->reg) {
                maskAttach = static_cast<int>(insn.imm);
            } else if (insn.reg == cmove->reg2) {
                maskThis = static_cast<int>(insn.imm);
            }
        }
        if (maskAttach < 0 || maskThis < 0) {
            return Fail(error, "the `cmove` in `CSimpleModel`'s slot 30 has no "
                               "mask pair; the draw flags are not in it");
        }
        if (maskThis != static_cast<int>(kDrawThisFrame)) {
            return Fail(error, "the this-frame arm of the draw mask is " +
                                   Hex(static_cast<uint32_t>(maskThis)) +
                                   ", not upstream's `eDrawThisFrame` (" +
                                   Hex(kDrawThisFrame) + ")");
        }
        if (maskAttach == maskThis) {
            return Fail(error, "the two draw masks are the same immediate; the "
                               "`cmove` does not choose between them");
        }
        t.drawThisFrame = static_cast<uint32_t>(maskThis);
        t.drawWithParent = static_cast<uint32_t>(maskAttach);

        // `attach_parent_`: the one 64-bit load whose base was itself loaded
        // from `[this + model_]`.
        bool haveModel = false;
        bool modelReg[16] = {};
        for (const Insn& insn : insns) {
            if (insn.kind == Kind::eMovLoad && insn.width == 8 &&
                insn.base == thisReg &&
                insn.disp == static_cast<int64_t>(t.modelOffset) &&
                insn.reg >= 0 && insn.reg < 16) {
                modelReg[insn.reg] = true;
                haveModel = true;
            }
        }
        if (!haveModel) {
            return Fail(error, "CSimpleModel's slot 30 never loads the model "
                               "out of the frame at +" + Hex(t.modelOffset) +
                               "; the model's own fields cannot be reached");
        }
        const Insn* attach = nullptr;
        int throughModel = 0;
        for (const Insn& insn : insns) {
            if (insn.kind != Kind::eMovLoad || insn.width != 8 ||
                insn.base < 0 || insn.base >= 16 || !modelReg[insn.base] ||
                insn.disp == static_cast<int64_t>(t.modelOffset)) {
                continue;
            }
            attach = &insn;
            ++throughModel;
        }
        if (throughModel != 1) {
            return Fail(error, "CSimpleModel's slot 30 makes " +
                                   std::to_string(throughModel) +
                                   " load(s) through the model; the re-arm "
                                   "reads `attach_parent_` exactly once");
        }
        t.attachParentOffset = static_cast<size_t>(attach->disp);
        bool tested = false;
        for (const Insn& insn : insns) {
            if (insn.kind == Kind::eTestReg && insn.at > attach->at &&
                insn.at < cmove->at &&
                (insn.reg == attach->reg || insn.reg2 == attach->reg)) {
                tested = true;
            }
        }
        if (!tested) {
            return Fail(error, "CSimpleModel's slot 30 loads the attach parent "
                               "but never tests it; the `cmove` is not driven "
                               "by it and the pair is not the draw mask");
        }

        // `flags10_`: the flag word the `or` reads and the store writes back.
        const Insn* orMem = nullptr;
        if (!Only(insns, Kind::eOrMem, "`or r32, [base+d]`",
                  "CSimpleModel's slot 30", orMem, error)) {
            return false;
        }
        if (orMem->base < 0 || orMem->base >= 16 || !modelReg[orMem->base]) {
            return Fail(error, "the flag word in `CSimpleModel`'s slot 30 is "
                               "not a field of the model");
        }
        t.flagsOffset = static_cast<size_t>(orMem->disp);
        int stores = 0;
        for (const Insn& insn : insns) {
            if (insn.kind == Kind::eMovStore && insn.base >= 0 &&
                insn.base < 16 && modelReg[insn.base] &&
                insn.disp == orMem->disp) {
                ++stores;
            }
        }
        if (stores != 1) {
            return Fail(error, "`CSimpleModel`'s slot 30 stores the flag word "
                               "back " + std::to_string(stores) +
                               " time(s), not once");
        }

        // The particle pair: two consecutive bits, the "with parent" one
        // higher.
        int bits[2] = {-1, -1};
        int btsCount = 0;
        for (const Insn& insn : insns) {
            if (insn.kind != Kind::eBts) {
                continue;
            }
            if (btsCount < 2) {
                bits[btsCount] = static_cast<int>(insn.imm);
            }
            ++btsCount;
        }
        if (btsCount != 2) {
            return Fail(error, "`CSimpleModel`'s slot 30 sets " +
                                   std::to_string(btsCount) +
                                   " bit(s); the re-arm sets the draw flag and "
                                   "the particle flag, exactly two");
        }
        const int low = bits[0] < bits[1] ? bits[0] : bits[1];
        const int high = bits[0] < bits[1] ? bits[1] : bits[0];
        if (high != low + 1 || high > 31) {
            return Fail(error, "the particle bits are " + std::to_string(low) +
                                   " and " + std::to_string(high) +
                                   "; upstream's pair is two consecutive "
                                   "bits with `eParticlesWithParent` above "
                                   "`eParticlesThisFrame`");
        }
        t.particlesThisFrame = 1u << low;
        t.particlesWithParent = 1u << high;
    }

    // --- the relations between the two derivations ------------------------
    if (t.modelLayerIndex == t.scrollLayerIndex) {
        return Fail(error, "the model and the scroll frame queue on the same "
                           "layer (" + std::to_string(t.modelLayerIndex) + ")");
    }
    if (t.modelOffset == t.visibleOffset) {
        return Fail(error, "`model_` and `is_drawn_` came out at one offset");
    }
    if (t.flagsOffset == t.attachParentOffset) {
        return Fail(error, "`flags10_` and `attach_parent_` came out at one "
                           "offset");
    }
    if (t.renderModel == t.renderScrollChild || t.renderModel == t.newCbNode ||
        t.renderScrollChild == t.newCbNode) {
        return Fail(error, "the model and the scroll frame share a callback "
                           "address; the capture cannot tell which is being "
                           "queued");
    }

    out = t;
    return true;
}

// --- the host module --------------------------------------------------------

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

    if (!captureapi::Ready()) {
        error = "the capture tree has not resolved, so the frame's is_drawn "
                "offset is not known";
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
    relations.visibleOffset = captureapi::Get().visibleOffset;

    Targets t;
    if (!CheckIn(image, relations, BodyFromPdata, t, error)) {
        return false;
    }

    g_targets = t;
    g_ready = true;

    wslog::Info(
        "capturehooksapi: base layer %p, model layer %p (layer %u, model +0x%zx"
        "), scroll layer %p (layer %u), cooldown layer %p; newCbNode %p, "
        "renderModel %p, renderScrollChild %p; update %p, setAnimating %p "
        "(pending +0x%zx, attach +0x%zx, flags +0x%zx, is_drawn +0x%zx); "
        "masks this 0x%x / with-parent 0x%x, particles 0x%x / 0x%x",
        static_cast<void*>(t.baseLayer), static_cast<void*>(t.modelLayer),
        t.modelLayerIndex, t.modelOffset, static_cast<void*>(t.scrollLayer),
        t.scrollLayerIndex, static_cast<void*>(t.cooldownLayer),
        static_cast<void*>(t.newCbNode), static_cast<void*>(t.renderModel),
        static_cast<void*>(t.renderScrollChild),
        static_cast<void*>(t.modelUpdate), static_cast<void*>(t.setAnimating),
        t.pendingCameraOffset, t.attachParentOffset, t.flagsOffset,
        t.visibleOffset, t.drawThisFrame, t.drawWithParent,
        t.particlesThisFrame, t.particlesWithParent);
    return true;
}

bool Ready() { return g_ready; }

const Targets& Get() { return g_targets; }

}  // namespace capturehooksapi
