// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// The nameplate distance cap, derived from the client's own bytes.  the design notes
// §47 is the measurement and `the analysis scripts` is the
// re-derivation.
//
// distance_api.h states what the cell is and why upstream writes it.
// This file is the derivation.  Unlike the modules before it, there is no
// function body to read: the subject is a *data* cell, and the only statement
// the client makes about it is which instructions name it and with what.  So
// the scan is one pass over `.text` for the accepted single-float SSE forms,
// a filter on the four bytes each names, and then the four agreements the
// header lists.
//
// The forms are raw bytes rather than a disassembly, as in camera_api.cpp,
// focus_api.cpp and visible_api.cpp.  The decoder is narrow on purpose: it
// accepts one prefix order, one ModRM shape and one displacement width, and
// anything else is left to the next byte.  Every scan is held to an exact
// count, so a stray match is a refusal rather than a wrong cell, and every
// refusal names the step that disagreed.

#include "client/distance_api.h"

#include "client/image.h"
#include "log.h"

#include <cstring>
#include <string>
#include <vector>

#include <windows.h>

namespace distanceapi {
namespace {

// --- small things -----------------------------------------------------------

float* MutableFloat(const uint8_t* p) {
    return reinterpret_cast<float*>(const_cast<uint8_t*>(p));
}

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

// --- the accepted forms ------------------------------------------------------
//
// One decoder for every instruction the scan is willing to call a reference.
// The accepted bytes, in full:
//
//     [F3] [REX] 0F 10/11 /r    movss, load or store
//     [F3] [REX] 0F 58/59/5C/5E/5D/5F /r   addss, mulss, subss, divss,
//                                          minss, maxss
//          [REX] 0F 2F/2E /r    comiss, ucomiss
//
// with ModRM `mod=00, rm=101`: RIP-relative, disp32.  `F3` after a REX prefix
// is not an encoding this decoder accepts; neither is a second REX.  The
// caller has already established that the two opcode bytes and the ModRM are
// inside `.text`.
struct Form {
    size_t length = 0;
    bool compare = false;
};

bool DecodeReference(const uint8_t* p, const uint8_t* end, Form& out) {
    size_t at = 0;
    bool has_f3 = false;
    if (!Room(p, end, 1)) {
        return false;
    }
    if (p[at] == 0xF3) {
        has_f3 = true;
        ++at;
    }
    if (!Room(p + at, end, 1)) {
        return false;
    }
    if ((p[at] & 0xF0) == 0x40) {
        ++at;
    }
    if (!Room(p + at, end, 7)) {  // opcode, opcode, ModRM, disp32
        return false;
    }
    if (p[at] != 0x0F) {
        return false;
    }
    const uint8_t op = p[at + 1];
    bool compare = false;
    if (has_f3) {
        switch (op) {
            case 0x10:  // movss xmm, m32
            case 0x11:  // movss m32, xmm
            case 0x58:  // addss
            case 0x59:  // mulss
            case 0x5C:  // subss
            case 0x5D:  // minss
            case 0x5E:  // divss
            case 0x5F:  // maxss
                break;
            default:
                return false;
        }
    } else {
        if (op != 0x2F && op != 0x2E) {  // comiss, ucomiss
            return false;
        }
        compare = true;
    }
    const uint8_t modrm = p[at + 2];
    if ((modrm & 0xC0) != 0x00 || (modrm & 0x07) != 0x05) {
        return false;
    }
    out.length = at + 3 + 4;
    out.compare = compare;
    return true;
}

// --- the scan ----------------------------------------------------------------

struct Reference {
    const uint8_t* at = nullptr;
    const uint8_t* cell = nullptr;
    bool compare = false;
};

uint32_t WantedBits() {
    uint32_t bits = 0;
    std::memcpy(&bits, &kDefaultDistanceSq, sizeof bits);
    return bits;
}

// Every single-float SSE reference in `.text` whose target is a float in a
// data section that is bit-for-bit `kDefaultDistanceSq`.  Writable is not a
// filter: the merged cell is in `.rdata` in every release, and the 32-bit cell
// upstream patches is read-only for the same reason.
std::vector<Reference> FindReferences(const Image& image) {
    const uint32_t wanted = WantedBits();
    std::vector<Reference> found;
    const uint8_t* const begin = image.text.begin;
    const uint8_t* const end = image.text.end;
    for (const uint8_t* p = begin; p < end; ++p) {
        Form form;
        if (!DecodeReference(p, end, form)) {
            continue;
        }
        const int64_t disp = ReadI32(p + form.length - 4);
        const uint8_t* const cell = Add(p + form.length, disp);
        const Region* region = RegionAt(image, cell);
        if (region == nullptr || !Room(cell, region->end, sizeof(float))) {
            continue;
        }
        uint32_t bits = 0;
        std::memcpy(&bits, cell, sizeof bits);
        if (bits != wanted) {
            continue;
        }
        found.push_back({p, cell, form.compare});
    }
    return found;
}

bool HasCell(const std::vector<const uint8_t*>& cells, const uint8_t* cell) {
    for (const uint8_t* known : cells) {
        if (known == cell) {
            return true;
        }
    }
    return false;
}

bool HasBody(const std::vector<const uint8_t*>& bodies, const uint8_t* begin) {
    for (const uint8_t* known : bodies) {
        if (known == begin) {
            return true;
        }
    }
    return false;
}

std::string BodyHex(const Image& image, const uint8_t* at) {
    return Hex(RvaOf(image, at));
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

    const std::vector<Reference> references = FindReferences(image);
    if (references.empty()) {
        return Fail(error, "no single-float SSE reference in `.text` names a "
                           "float in a data section equal to 1681.0f");
    }

    std::vector<const uint8_t*> cells;
    for (const Reference& ref : references) {
        if (!HasCell(cells, ref.cell)) {
            cells.push_back(ref.cell);
        }
    }
    if (cells.size() != 1) {
        return Fail(error, "`.text` names " + std::to_string(cells.size()) +
                               " distinct data cells equal to 1681.0f; the "
                               "client has one");
    }
    const uint8_t* const cell = cells[0];

    if (references.size() < 2) {
        return Fail(error, "the 1681.0f cell at rva " +
                               Hex(RvaOf(image, cell)) +
                               " has one reference; the cap is read by more "
                               "than one decision");
    }

    size_t comparisons = 0;
    std::vector<const uint8_t*> bodies;
    for (const Reference& ref : references) {
        if (ref.compare) {
            ++comparisons;
        }
        Body extent;
        if (body == nullptr || !body(ref.at, extent) || extent.begin == nullptr ||
            extent.end <= extent.begin) {
            return Fail(error, "upstream at rva " +
                                   Hex(RvaOf(image, ref.at)) +
                                   " is not inside a `.pdata` function");
        }
        if (!HasBody(bodies, extent.begin)) {
            bodies.push_back(extent.begin);
        }
    }

    if (comparisons == 0) {
        return Fail(error, "none of the " + std::to_string(references.size()) +
                               " references to the 1681.0f cell is a compare; "
                               "a value only ever loaded is not a cap");
    }
    if (bodies.size() < 2) {
        return Fail(error, "every reference to the 1681.0f cell lives in one "
                           "body (" + BodyHex(image, bodies[0]) +
                           "); the merged cap is read by three decisions");
    }

    Targets t;
    t.cell = MutableFloat(cell);
    t.firstReference = references[0].at;
    t.references = references.size();
    t.comparisons = comparisons;
    t.bodies = bodies.size();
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
    if (!CheckIn(img, BodyFromPdata, t, error)) {
        return false;
    }

    g_targets = t;
    g_ready = true;

    wslog::Info(
        "distanceapi: cap %p, %zu reference(s), %zu compare(s), in %zu bodies; "
        "%.1f^2 = 1681.0f",
        static_cast<void*>(t.cell), t.references, t.comparisons, t.bodies,
        kDefaultDistance);
    return true;
}

bool Ready() { return g_ready; }

const Targets& Get() { return g_targets; }

bool SetDistanceOn(const Targets& targets, float distance) {
    if (targets.cell == nullptr) {
        return false;
    }
    const float distance_sq = distance * distance;

    // Upstream's `the 32-bit hook layer::forceWrite` (`the 32-bit hook layer/patch.h:60-63`):
    // `ScopedUnprotect`, `memcpy`, `FlushInstructionCache`, then the old
    // protection on the way out.  The cell is `.rdata`, so the unprotect is
    // what makes the store legal; a refused protection change is the same
    // answer a null cell gives, because nothing was written either way.
    DWORD previous = 0;
    if (!VirtualProtect(targets.cell, sizeof distance_sq,
                        PAGE_EXECUTE_READWRITE, &previous)) {
        return false;
    }
    std::memcpy(targets.cell, &distance_sq, sizeof distance_sq);
    FlushInstructionCache(GetCurrentProcess(), targets.cell,
                          sizeof distance_sq);
    DWORD ignored = 0;
    VirtualProtect(targets.cell, sizeof distance_sq, previous, &ignored);
    return true;
}

bool SetDistance(float distance) { return SetDistanceOn(g_targets, distance); }

}  // namespace distanceapi
