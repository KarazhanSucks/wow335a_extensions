// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// The frame's script-object type id, derived from the client's own RTTI and
// bodies.  the design notes is the measurement and
// `the analysis scripts` is the re-derivation.
//
// frame_type_api.h states what the three bindings are and why upstream
// reads them.  This file is the derivation.  There is no signature and no
// symbol: the class is found by its decorated name, its vtable through the
// complete object locator that names that descriptor, the virtual through the
// shape of its body, and the type id through the lazy getter that writes the
// cell the virtual compares first.
//
// The decoder is raw bytes, as in distance_api.cpp and the modules before it.
// Every scan is held to an exact count, so a stray match is a refusal rather
// than a wrong cell, and every refusal names the step that disagreed.

#include "client/frame_type_api.h"

#include "client/image.h"
#include "log.h"

#include <cstring>
#include <string>
#include <vector>

#include <windows.h>

namespace frametypeapi {
namespace {

// --- small things -----------------------------------------------------------

const uint8_t* Add(const uint8_t* at, int64_t delta) {
    return reinterpret_cast<const uint8_t*>(
        static_cast<intptr_t>(reinterpret_cast<uintptr_t>(at)) + delta);
}

bool Room(const uint8_t* p, const uint8_t* end, size_t n) {
    return p <= end && static_cast<size_t>(end - p) >= n;
}

uint32_t ReadU32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | static_cast<uint32_t>(p[1]) << 8 |
           static_cast<uint32_t>(p[2]) << 16 |
           static_cast<uint32_t>(p[3]) << 24;
}

uint64_t ReadU64(const uint8_t* p) {
    uint64_t value = 0;
    for (int i = 7; i >= 0; --i) {
        value = value << 8 | p[i];
    }
    return value;
}

int64_t ReadI32(const uint8_t* p) {
    return static_cast<int32_t>(ReadU32(p));
}

uint64_t RvaOf(const Image& image, const uint8_t* p) {
    return static_cast<uint64_t>(reinterpret_cast<uintptr_t>(p) -
                                 reinterpret_cast<uintptr_t>(image.base));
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

// The data region wholly containing [p, p + n), or null.
const Region* RegionAt(const Image& image, const uint8_t* p, size_t n) {
    if (p == nullptr) {
        return nullptr;
    }
    for (size_t i = 0; i < image.dataCount; ++i) {
        const Region& region = image.data[i];
        if (p >= region.begin && p < region.end &&
            static_cast<size_t>(region.end - p) >= n) {
            return &region;
        }
    }
    return nullptr;
}

// --- scans over the data sections -------------------------------------------

std::vector<const uint8_t*> FindBytes(const Image& image, const void* needle,
                                      size_t n) {
    const auto* const bytes = static_cast<const uint8_t*>(needle);
    std::vector<const uint8_t*> hits;
    for (size_t i = 0; i < image.dataCount; ++i) {
        const Region& region = image.data[i];
        if (static_cast<size_t>(region.end - region.begin) < n) {
            continue;
        }
        for (const uint8_t* p = region.begin; Room(p, region.end, n); ++p) {
            if (std::memcmp(p, bytes, n) == 0) {
                hits.push_back(p);
            }
        }
    }
    return hits;
}

std::vector<const uint8_t*> FindU32(const Image& image, uint32_t value) {
    return FindBytes(image, &value, sizeof value);
}

std::vector<const uint8_t*> FindU64(const Image& image, uint64_t value) {
    return FindBytes(image, &value, sizeof value);
}

// --- the IsA body ------------------------------------------------------------
//
// `3B 15 dd dd dd dd / 74 rr` repeated, then the two returns:
//
//     32 C0 C3     xor al, al; ret    ; the false arm
//     B0 01 C3     mov al, 1;  ret    ; the true arm, every je's target
//
// The first comparison is the frame's own cell -- wowdecomp's body compares
// `CSimpleFrame::s_objectType` first -- and the cells are returned in that
// order.
bool DecodeIsA(const Image& image, const uint8_t* begin, const uint8_t* limit,
               std::vector<const uint8_t*>& cells) {
    cells.clear();
    std::vector<const uint8_t*> jumps;
    const uint8_t* p = begin;
    for (;;) {
        if (!Room(p, limit, 8) || p[0] != 0x3B || p[1] != 0x15) {
            break;
        }
        const uint8_t* const cell = Add(p + 6, ReadI32(p + 2));
        if (RegionAt(image, cell, sizeof(int32_t)) == nullptr) {
            return false;
        }
        if (p[6] != 0x74) {
            return false;
        }
        jumps.push_back(Add(p + 8, static_cast<int8_t>(p[7])));
        cells.push_back(cell);
        p += 8;
    }
    if (cells.empty() || !Room(p, limit, 6)) {
        return false;
    }
    if (p[0] != 0x32 || p[1] != 0xC0 || p[2] != 0xC3 || p[3] != 0xB0 ||
        p[4] != 0x01 || p[5] != 0xC3) {
        return false;
    }
    const uint8_t* const trueArm = p + 3;
    for (const uint8_t* const target : jumps) {
        if (target != trueArm) {
            return false;
        }
    }
    return true;
}

// --- the lazy getter ---------------------------------------------------------
//
// `mov reg,[cell]; test; jne after-the-stores; mov reg,[counter]; inc;
// mov [counter],reg; mov [cell],reg`, in the EAX or EDX spelling.  Both are
// measured; the older compiler family uses the EDX one in every body, and the
// newer one has one EAX body beside the inlined EDX ones.
struct Lazy {
    const uint8_t* at = nullptr;
    const uint8_t* cell = nullptr;
    const uint8_t* counter = nullptr;
    size_t length = 0;
};

bool DecodeLazy(const uint8_t* p, const uint8_t* limit, Lazy& out) {
    if (!Room(p, limit, 32) || p[0] != 0x8B) {
        return false;
    }
    const uint8_t modrm = p[1];
    if (modrm != 0x05 && modrm != 0x15) {
        return false;
    }
    const bool edx = modrm == 0x15;
    const uint8_t test = edx ? 0xD2 : 0xC0;
    const uint8_t increment = edx ? 0xC2 : 0xC0;
    if (p[6] != 0x85 || p[7] != test || p[8] != 0x75) {
        return false;
    }
    const uint8_t* const dest = Add(p + 10, static_cast<int8_t>(p[9]));
    if (p[10] != 0x8B || p[11] != modrm) {
        return false;
    }
    const uint8_t* const cell = Add(p + 6, ReadI32(p + 2));
    const uint8_t* const counter = Add(p + 16, ReadI32(p + 12));

    size_t q = 16;
    if (p[q] == 0xFF && p[q + 1] == increment) {
        q += 2;
    } else if (p[q] == 0x83 && p[q + 1] == increment && p[q + 2] == 0x01) {
        q += 3;
    } else {
        return false;
    }
    if (p[q] != 0x89 || p[q + 1] != modrm ||
        Add(p + q + 6, ReadI32(p + q + 2)) != counter) {
        return false;
    }
    q += 6;
    if (p[q] != 0x89 || p[q + 1] != modrm ||
        Add(p + q + 6, ReadI32(p + q + 2)) != cell) {
        return false;
    }
    q += 6;
    if (dest != p + q) {
        return false;
    }
    out.at = p;
    out.cell = cell;
    out.counter = counter;
    out.length = q;
    return true;
}

std::vector<Lazy> FindLazy(const Image& image, const uint8_t* cell) {
    std::vector<Lazy> bodies;
    for (const uint8_t* p = image.text.begin; p < image.text.end; ++p) {
        Lazy lazy;
        if (DecodeLazy(p, image.text.end, lazy) && lazy.cell == cell) {
            bodies.push_back(lazy);
        }
    }
    return bodies;
}

}  // namespace

bool CheckIn(const Image& image, Targets& out, std::string& error) {
    out = Targets{};
    if (image.base == nullptr || image.text.begin == nullptr ||
        image.text.end <= image.text.begin) {
        return Fail(error, "the image has no executable section");
    }
    if (image.data == nullptr || image.dataCount == 0) {
        return Fail(error, "the image has no data section");
    }

    // 1. The type descriptor, once, and the MSVC descriptor's zero spare.
    static constexpr char kFrameName[] = ".?AVCSimpleFrame@@";
    const std::vector<const uint8_t*> names =
        FindBytes(image, kFrameName, sizeof kFrameName - 1);
    if (names.empty()) {
        return Fail(error, "the type descriptor `.?AVCSimpleFrame@@` does not "
                           "occur in a data section");
    }
    if (names.size() != 1) {
        return Fail(error, "the type descriptor `.?AVCSimpleFrame@@` occurs " +
                               std::to_string(names.size()) +
                               " times; the client has one");
    }
    const uint8_t* const descriptor = Add(names[0], -0x10);
    if (RegionAt(image, descriptor, 0x18) == nullptr) {
        return Fail(error, "the type descriptor is not wholly inside a data "
                           "section");
    }
    if (ReadU64(descriptor + 8) != 0) {
        return Fail(error, "the type descriptor's spare qword is not zero, so "
                           "this is not the MSVC descriptor layout");
    }
    if (descriptor < image.base) {
        return Fail(error, "the type descriptor lies before the image base, so "
                           "its rva is not a 32-bit field");
    }
    const uint32_t descriptorRva = static_cast<uint32_t>(RvaOf(image, descriptor));

    // 2. The two complete object locators, at class offsets 0 and 0x38.
    std::vector<const uint8_t*> locators;
    for (const uint8_t* const at : FindU32(image, descriptorRva)) {
        const uint8_t* const locator = Add(at, -0xC);
        if (RegionAt(image, locator, 0x18) == nullptr ||
            ReadU32(locator) != 1 || ReadU32(locator + 0xC) != descriptorRva) {
            continue;
        }
        if (ReadU32(locator + 0x14) !=
            static_cast<uint32_t>(RvaOf(image, locator))) {
            continue;
        }
        locators.push_back(locator);
    }
    if (locators.size() != 2) {
        return Fail(error, std::to_string(locators.size()) +
                               " complete object locator(s) name the "
                               "descriptor; the class has two");
    }
    const uint32_t firstOffset = ReadU32(locators[0] + 4);
    const uint32_t secondOffset = ReadU32(locators[1] + 4);
    if (!((firstOffset == 0 && secondOffset == 0x38) ||
          (firstOffset == 0x38 && secondOffset == 0))) {
        return Fail(error, "the locators' class offsets are " +
                               Hex(firstOffset) + " and " + Hex(secondOffset) +
                               "; the class has 0x0 and 0x38");
    }
    const uint8_t* const primary =
        firstOffset == 0 ? locators[0] : locators[1];

    // 3. The vtable header: the only qword holding the primary locator's
    //    address.  The vtable begins eight bytes past it.
    const std::vector<const uint8_t*> headers = FindU64(
        image, static_cast<uint64_t>(reinterpret_cast<uintptr_t>(primary)));
    if (headers.size() != 1) {
        return Fail(error, "the primary locator's address occurs " +
                               std::to_string(headers.size()) +
                               " times in data; the vtable header is the only "
                               "qword");
    }
    const uint8_t* const vtable = Add(headers[0], 8);
    const Region* const vtableRegion = RegionAt(image, vtable, sizeof(uint64_t));
    if (vtableRegion == nullptr) {
        return Fail(error, "the vtable is not wholly inside a data section");
    }

    // 4. The one IsA-shaped slot, and the slot number the script-object
    //    vtable puts it in.
    struct Slot {
        size_t slot = 0;
        const uint8_t* at = nullptr;
        std::vector<const uint8_t*> cells;
    };
    std::vector<Slot> found;
    for (size_t slot = 0; slot < 64; ++slot) {
        const uint8_t* const entry = Add(vtable, slot * sizeof(uint64_t));
        if (!Room(entry, vtableRegion->end, sizeof(uint64_t))) {
            break;
        }
        const auto* const fn = reinterpret_cast<const uint8_t*>(
            static_cast<uintptr_t>(ReadU64(entry)));
        if (fn < image.text.begin || fn >= image.text.end) {
            break;
        }
        std::vector<const uint8_t*> cells;
        if (DecodeIsA(image, fn, image.text.end, cells)) {
            found.push_back(Slot{slot, fn, std::move(cells)});
        }
    }
    if (found.empty()) {
        return Fail(error, "no vtable slot holds an IsA-shaped body; the two "
                           "returns and the three compares are missing");
    }
    if (found.size() != 1) {
        return Fail(error, std::to_string(found.size()) +
                               " vtable slots hold an IsA-shaped body; the "
                               "class has one");
    }
    if (found[0].slot != kIsASlot) {
        return Fail(error, "the IsA body is vtable slot " +
                               std::to_string(found[0].slot) +
                               "; the script-object vtable puts it in slot 4");
    }

    // 5. The three compared cells: distinct, writable, and in the
    //    decompilation's frame/region/object order.
    const std::vector<const uint8_t*>& cells = found[0].cells;
    if (cells.size() != kIsACells) {
        return Fail(error, "the IsA body compares " +
                               std::to_string(cells.size()) +
                               " cells; the class chain is three");
    }
    for (size_t i = 0; i < cells.size(); ++i) {
        for (size_t j = i + 1; j < cells.size(); ++j) {
            if (cells[i] == cells[j]) {
                return Fail(error, "the IsA body compares the cell at rva " +
                                       Hex(RvaOf(image, cells[i])) +
                                       " twice; the three ids are distinct");
            }
        }
        // DecodeIsA already proved the four bytes are in a data section.
        const Region* const region =
            RegionAt(image, cells[i], sizeof(int32_t));
        if (region == nullptr || !region->writable) {
            return Fail(error, "the compared cell at rva " +
                                   Hex(RvaOf(image, cells[i])) +
                                   " is not writable; a type id is assigned "
                                   "at run time");
        }
    }

    // 6. The lazy getters for the first cell, their one shared counter, and
    //    the branch landing after the stores.
    const std::vector<Lazy> lazy = FindLazy(image, cells[0]);
    if (lazy.empty()) {
        return Fail(error, "no lazy getter in `.text` names the first "
                           "compared cell (rva " +
                               Hex(RvaOf(image, cells[0])) +
                               "); the frame type id is not assigned lazily");
    }
    const uint8_t* const counter = lazy[0].counter;
    for (const Lazy& body : lazy) {
        if (body.counter != counter) {
            return Fail(error, "the lazy getters for the frame cell disagree "
                               "on the counter; the registration counter is "
                               "one cell");
        }
    }
    for (const uint8_t* const cell : cells) {
        if (counter == cell) {
            return Fail(error, "the lazy getter's counter is also a type id "
                               "(rva " +
                                   Hex(RvaOf(image, counter)) + ")");
        }
    }
    const Region* const counterRegion =
        RegionAt(image, counter, sizeof(int32_t));
    if (counterRegion == nullptr || !counterRegion->writable) {
        return Fail(error, "the registration counter at rva " +
                               Hex(RvaOf(image, counter)) +
                               " is not writable data");
    }

    Targets t;
    t.objectType =
        reinterpret_cast<int32_t*>(const_cast<uint8_t*>(cells[0]));
    t.objectTypes =
        reinterpret_cast<int32_t*>(const_cast<uint8_t*>(counter));
    t.isA = found[0].at;
    t.vtable = vtable;
    t.codeBegin = image.text.begin;
    t.codeEnd = image.text.end;
    t.slot = found[0].slot;
    t.isACells = cells.size();
    t.lazyBodies = lazy.size();
    out = t;
    return true;
}

namespace {

Targets g_targets;
bool g_ready = false;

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
    if (!CheckIn(img, t, error)) {
        return false;
    }

    g_targets = t;
    g_ready = true;

    wslog::Info(
        "frametypeapi: type id %p, counter %p, IsA %p in slot %zu, %zu lazy "
        "getter(s)",
        static_cast<void*>(t.objectType), static_cast<void*>(t.objectTypes),
        static_cast<const void*>(t.isA), t.slot, t.lazyBodies);
    return true;
}

bool Ready() { return g_ready; }

const Targets& Get() { return g_targets; }

}  // namespace frametypeapi
