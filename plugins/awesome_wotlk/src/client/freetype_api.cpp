// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
#include "client/freetype_api.h"

#include "client/image.h"
#include "pattern.h"

#include <cstring>
#include <string>
#include <vector>

namespace freetypeapi {
namespace {

constexpr const char* kTool = "docs/plugins/awesome_wotlk.md";

// The two spellings, as `the analysis scripts` derives them.
//
// The tool reads the two releases whose `.map` files exist -- build-9 for the
// two-image build and build-10 for the seven-image one -- takes the first 40
// bytes of each function's body, and wildcards two kinds of operand:
// branch/call displacements (where a call goes is the linker's business) and
// RIP-relative displacements (where a global sits moves with the whole image).
// Every other byte is compared.  At 40 bytes each of the eleven matches
// exactly one place in every one of the nine images, or, when the two eras
// disagree, the two spellings together match exactly one.
//
// `older` is null for the five functions whose bytes are the same in both
// eras: `FT_Add_Default_Modules`, `FT_New_Memory_Face`, `FT_Select_Charmap`,
// `FT_Get_Char_Index` and `FT_Render_Glyph`.  The other six --
// `FT_New_Library`, `FT_Done_Library`, `FT_Get_Kerning`, `FT_Load_Glyph`,
// `FT_Set_Pixel_Sizes` and `FT_Done_Face` -- each get a second row.
struct Spelling {
    const char* name;
    const char* newer;  // build-8 and build-9
    const char* older;  // the other seven; null when either spelling matches all
};

constexpr Spelling kSpellings[] = {
    {"FT_New_Library",
     "48 89 5C 24 20 56 48 83 EC 20 48 C7 44 24 30 00 00 00 00 48 8B F2 48 8B D9 48 85 C9 75 ?? B8 06 00 00 00 48 8B 5C 24 48",
     "48 89 5C 24 10 56 48 83 EC 20 48 8B F2 48 8B D9 48 85 C9 75 ?? B8 06 00 00 00 48 8B 5C 24 38 48 83 C4 20 5E C3 48 8B 41 08"},
    {"FT_Add_Default_Modules",
     "48 89 5C 24 08 57 48 83 EC 20 48 8B 05 ?? ?? ?? ?? 48 8D 1D ?? ?? ?? ?? 48 8B F9 48 85 C0 74 ?? 48 8B D0 48 8B CF E8 ?? ?? ?? ??",
     nullptr},
    {"FT_Done_Library",
     "48 89 4C 24 08 53 48 83 EC 30 48 8B D9 48 85 C9 75 ?? B8 21 00 00 00 48 83 C4 30 5B C3 48 8B 41 10 48 89 6C 24 48 48 8B 29",
     "40 53 48 83 EC 20 48 8B D9 48 85 C9 75 ?? B8 21 00 00 00 48 83 C4 20 5B C3 48 8B 41 10 48 89 6C 24 30 48 8B 29 48 89 7C 24 40"},
    {"FT_New_Memory_Face",
     "48 83 EC 68 41 8B C1 48 85 D2 75 ?? B8 06 00 00 00 48 83 C4 68 C3 4C 8B 8C 24 90 00 00 00 48 89 54 24 28 48 8D 54 24 20",
     nullptr},
    {"FT_Select_Charmap",
     "44 8B CA 4C 8B C1 48 85 C9 75 ?? B8 23 00 00 00 C3 48 8B 49 40 48 85 C9 75 ?? B8 26 00 00 00 C3 49 63 40 38 48 8D 14 C1",
     nullptr},
    {"FT_Get_Char_Index",
     "48 85 C9 74 ?? 4C 8B 89 88 00 00 00 4D 85 C9 74 ?? 48 8B 81 90 00 00 00 49 8B C9 4C 8B 40 28 49 8B 80 90 00 00 00 48 FF E0",
     nullptr},
    {"FT_Get_Kerning",
     "48 89 6C 24 18 48 89 74 24 20 57 48 83 EC 20 33 FF 41 8B E9 48 8B F1 48 85 C9 75 ?? B8 23 00 00 00 48 8B 6C 24 40 48 8B 74 24 48",
     "48 89 74 24 18 57 48 83 EC 20 45 33 DB 41 8B F1 48 8B F9 48 85 C9 75 ?? B8 23 00 00 00 48 8B 74 24 40 48 83 C4 20 5F C3"},
    {"FT_Load_Glyph",
     "48 89 5C 24 18 48 89 6C 24 20 56 57 41 56 48 83 EC 30 41 8B F0 8B FA 4C 8B F1 48 85 C9 0F 84 ?? ?? ?? ?? 48 83 B9 80 00 00 00 00",
     "40 53 55 57 41 56 41 57 48 83 EC 30 41 8B F8 44 8B FA 48 8B E9 48 85 C9 0F 84 ?? ?? ?? ?? 48 83 B9 80 00 00 00 00 0F 84 ?? ?? ?? ??"},
    {"FT_Render_Glyph",
     "44 8B C2 48 8B D1 48 85 C9 75 ?? B8 06 00 00 00 C3 48 8B 41 08 48 8B 88 90 00 00 00 48 8B 49 08 E9 ?? ?? ?? ?? CC CC CC",
     nullptr},
    {"FT_Set_Pixel_Sizes",
     "48 89 5C 24 10 48 89 6C 24 18 56 57 41 56 48 83 EC 20 48 8B 81 80 00 00 00 33 ED 41 8B D8 8B FA 48 8B F1 4C 8D 70 18 48 85 C0",
     "40 55 56 41 54 41 56 41 57 48 83 EC 20 4C 8B B9 80 00 00 00 45 33 E4 41 8B F0 8B EA 4C 8B F1 4D 85 FF 0F 84 ?? ?? ?? ??"},
    {"FT_Done_Face",
     "40 53 48 83 EC 20 48 8B D9 48 85 C9 0F 84 ?? ?? ?? ?? 48 89 7C 24 48 48 8B B9 90 00 00 00 48 85 FF 74 ?? 48 8B D1 48 89 6C 24 38",
     "40 53 48 83 EC 20 48 8B D9 48 85 C9 0F 84 ?? ?? ?? ?? 48 89 7C 24 38 48 8B B9 90 00 00 00 48 85 FF 0F 84 ?? ?? ?? ?? 48 8B 57 30"},
};

static_assert(sizeof kSpellings / sizeof kSpellings[0] == kEntryCount,
              "one row per engine entry point: the loop that resolves them is "
              "the only other place that knows the set");

// `48 8D 15 disp32`, `48 8D 0D disp32`, `E8 rel32`.
constexpr uint8_t kLeaRdx[3] = {0x48, 0x8D, 0x15};
constexpr uint8_t kLeaRcx[3] = {0x48, 0x8D, 0x0D};
constexpr uint8_t kCallOpcode = 0xE8;
constexpr size_t kLeaLength = 7;
constexpr size_t kCallLength = 5;

// GxuFontInitialize's measured extent is 0x200 bytes on the oldest release and
// 0x9f on the newest.  A bound an order of magnitude above both is a sanity
// test on the `.pdata` merge, not a claim about the function's size: an extent
// that picked up a chained neighbour would still contain the call, and this is
// what refuses it.
constexpr size_t kMaxInitializerExtent = 0x2000;

Targets g_targets;
bool g_ready = false;

std::string Hex(uint64_t v) {
    static const char kDigits[] = "0123456789abcdef";
    std::string out;
    do {
        out.insert(out.begin(), kDigits[v & 0xF]);
        v >>= 4;
    } while (v != 0);
    return "0x" + out;
}

int32_t ReadI32(const uint8_t* p) {
    int32_t v = 0;
    memcpy(&v, p, sizeof v);
    return v;
}

// `call rel32` at `call` lands here.
const uint8_t* Called(const uint8_t* call) {
    return call + kCallLength + ReadI32(call + 1);
}

struct Candidate {
    const uint8_t* call;
    const uint8_t* cell;
    const uint8_t* record;
};

// Scan `.text` for E8 bytes whose target is `new_library`, keep those whose
// two preceding instructions are the engine's two `lea`s, and require both
// targets to be writable data.
bool FindInitializer(const uint8_t* text, size_t size, const uint8_t* new_library,
                     std::vector<Candidate>& out, std::string& error) {
    out.clear();
    for (size_t at = 0; at + kCallLength <= size; ++at) {
        if (text[at] != kCallOpcode) {
            continue;
        }
        const uint8_t* const call = text + at;
        if (Called(call) != new_library) {
            continue;
        }
        if (at < 2 * kLeaLength) {
            continue;
        }
        const uint8_t* const first = call - 2 * kLeaLength;
        const uint8_t* const second = call - kLeaLength;
        if (memcmp(first, kLeaRdx, sizeof kLeaRdx) != 0 ||
            memcmp(second, kLeaRcx, sizeof kLeaRcx) != 0) {
            continue;
        }
        const uint8_t* const cell = first + kLeaLength + ReadI32(first + 3);
        const uint8_t* const record = second + kLeaLength + ReadI32(second + 3);
        if (!image::InImage(cell, sizeof(void*)) ||
            !image::InWritableData(cell) || !image::InWritableData(record)) {
            continue;
        }
        out.push_back({call, cell, record});
    }

    if (out.empty()) {
        error = std::string("no caller of FT_New_Library has the engine's "
                            "`lea rdx, &g_FTLibrary ; lea rcx, "
                            "&s_GxuMemoryRecord ; call` shape -- re-derive it "
                            "with ") + kTool;
        return false;
    }
    if (out.size() > 1) {
        error = Hex(out.size()) + " callers of FT_New_Library have the engine's "
                "shape; refusing to guess which one creates the font library "
                "-- re-derive it with " + kTool;
        return false;
    }
    return true;
}

}  // namespace

const char* Name(Entry entry) {
    const size_t index = static_cast<size_t>(entry);
    if (index >= kEntryCount) {
        return "FT_?";
    }
    return kSpellings[index].name;
}

bool SelectSingle(const std::vector<size_t>& first,
                  const std::vector<size_t>& second, size_t& out) {
    if (first.empty() && second.empty()) {
        return false;
    }
    const size_t total = first.size() + second.size();
    if (total != 1) {
        return false;
    }
    out = first.empty() ? second[0] : first[0];
    return true;
}

bool ParseInitializerCall(const uint8_t* call, const uint8_t** library_cell,
                          const uint8_t** memory_record) {
    if (call == nullptr || library_cell == nullptr || memory_record == nullptr) {
        return false;
    }
    const uint8_t* const first = call - 2 * kLeaLength;
    const uint8_t* const second = call - kLeaLength;
    if (memcmp(first, kLeaRdx, sizeof kLeaRdx) != 0 ||
        memcmp(second, kLeaRcx, sizeof kLeaRcx) != 0 ||
        call[0] != kCallOpcode) {
        return false;
    }
    *library_cell = first + kLeaLength + ReadI32(first + 3);
    *memory_record = second + kLeaLength + ReadI32(second + 3);
    return true;
}

bool Resolve(std::string& error) {
    error.clear();
    g_ready = false;

    uint8_t* text = nullptr;
    size_t size = 0;
    if (!pattern::CodeSection(text, size)) {
        error = std::string("the host image has no .text to scan");
        return false;
    }

    Targets resolved;
    for (size_t i = 0; i < kEntryCount; ++i) {
        const Spelling& spelling = kSpellings[i];
        pattern::Signature newer, older;
        if (!pattern::Compile(spelling.newer, newer)) {
            error = std::string(spelling.name) + " signature failed to compile "
                    "(internal error)";
            return false;
        }
        std::vector<size_t> hits = pattern::Scan(text, size, newer);
        std::vector<size_t> older_hits;
        if (spelling.older != nullptr) {
            if (!pattern::Compile(spelling.older, older)) {
                error = std::string(spelling.name) + " signature failed to "
                        "compile (internal error)";
                return false;
            }
            older_hits = pattern::Scan(text, size, older);
        }

        size_t offset = 0;
        if (!SelectSingle(hits, older_hits, offset)) {
            const size_t total = hits.size() + older_hits.size();
            error = std::string(spelling.name) + " matches " + Hex(total) +
                    " places in total across " + (spelling.older ? "both" : "its") +
                    " spelling -- the client layout has changed; re-derive it "
                    "with " + kTool;
            return false;
        }
        resolved.entry[i] = text + offset;
    }

    std::vector<Candidate> candidates;
    if (!FindInitializer(text, size, resolved.entry[static_cast<size_t>(Entry::NewLibrary)],
                         candidates, error)) {
        return false;
    }

    const Candidate& candidate = candidates[0];
    image::Extent extent;
    if (!image::FunctionExtent(candidate.call, extent)) {
        error = std::string("the FT_New_Library call at +0x") +
                Hex(static_cast<uint64_t>(candidate.call - text)) +
                " has no .pdata extent; re-derive it with " + kTool;
        return false;
    }
    const size_t span = static_cast<size_t>(extent.end - extent.begin);
    if (extent.begin >= candidate.call || candidate.call >= extent.end ||
        span > kMaxInitializerExtent) {
        error = std::string("the extent around the FT_New_Library call does not "
                            "name the function that contains it (start +0x") +
                Hex(static_cast<uint64_t>(extent.begin - text)) + ", span " +
                Hex(span) + "); re-derive it with " + kTool;
        return false;
    }
    if (*extent.begin == 0xCC) {
        error = std::string("the extent around the FT_New_Library call begins "
                            "on linker padding; re-derive it with ") + kTool;
        return false;
    }

    resolved.font_initialize = const_cast<uint8_t*>(extent.begin);
    resolved.library_cell =
        reinterpret_cast<uint8_t**>(const_cast<uint8_t*>(candidate.cell));
    resolved.memory_record = candidate.record;

    g_targets = resolved;
    g_ready = true;
    return true;
}

const Targets& Get() { return g_targets; }

bool Ready() { return g_ready; }

}  // namespace freetypeapi
