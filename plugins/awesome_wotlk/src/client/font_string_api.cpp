// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
#include "client/font_string_api.h"

#include "client/image.h"
#include "pattern.h"

#include <cstring>
#include <string>
#include <vector>

namespace fontstring {
namespace {

constexpr const char* kTool = "docs/plugins/awesome_wotlk.md";

// The two spellings, as `the analysis scripts` derives them.
//
// The tool reads the two releases whose `.map` files exist -- build-9 for
// `Waystone.map` and build-10 for `Wow64.map` -- takes the first 40 bytes of
// each function's body, and wildcards two kinds of operand: branch/call
// displacements (where a call goes is the linker's business) and RIP-relative
// displacements (where a global sits moves with the whole image).  Every other
// byte is compared.  At 40 bytes each spelling matches exactly one place in
// every image, or, when the two eras disagree, the two together match exactly
// one.
//
// `older` is null for the six functions whose bytes are the same in both
// eras: `CheckGeometry`, `ClearInstanceData`, `CalculateVertsNeeded`,
// `CreateGeometry`, `WriteGeometry` and `TexturePageEvicted`.  The other four
// -- `Initialize`, `InitializeTextLine`, `BATCHEDRENDERFONTDESC::RenderBatch`
// and `CGxStringBatch::RenderBatch` -- each get a second row.
//
// `CGxStringBatch::RenderBatch`'s older spelling has no map to come from:
// build-10 uses the newer bytes, and the five oldest releases have no map at
// all.  It is derived from build-7 instead -- the older font-batch spelling
// names its callee, the caller's `.pdata` primary is the function, and the
// first 40 bytes there are the second row.  That is the same call-chain
// relation `Resolve` checks at the end, so the derivation and the resolver
// agree by construction.
struct Spelling {
    const char* name;
    const char* newer;  // the build-9 `Waystone.map` spelling
    const char* older;  // the build-10 spelling, or RenderBatchString's build-7
};

constexpr Spelling kSpellings[] = {
    {"CGxString::Initialize",
     "48 89 5C 24 08 48 89 74 24 10 48 89 7C 24 18 41 56 48 83 EC 40 0F 29 74 24 30 48 8B F9 48 8B 8C 24 80 00 00 00 4D 8B F0",
     "48 89 5C 24 08 48 89 74 24 10 48 89 7C 24 18 41 56 48 83 EC 40 0F 29 74 24 30 48 8B D9 48 8B 8C 24 80 00 00 00 4D 8B F0"},
    {"CGxString::InitializeTextLine",
     "48 8B C4 48 89 58 18 55 56 57 41 54 41 55 41 56 41 57 48 8D 6C 24 90 48 81 EC 70 01 00 00 F6 81 80 00 00 00 08 41 8B F0",
     "48 8B C4 55 56 57 41 54 41 55 41 56 41 57 48 8D 6C 24 90 48 81 EC 70 01 00 00 F6 81 80 00 00 00 08 4D 8B E9 4C 8B A5 E0 00 00 00"},
    {"CGxString::CheckGeometry",
     "48 89 5C 24 08 57 48 83 EC 20 33 FF 48 8B D9 39 B9 88 00 00 00 74 ?? 48 8B 51 68 48 8B 49 60 E8 ?? ?? ?? ?? 85 C0 75 ??",
     nullptr},
    {"CGxString::ClearInstanceData",
     "48 89 5C 24 08 57 48 83 EC 20 48 8B D9 33 D2 48 81 C1 A8 00 00 00 E8 ?? ?? ?? ?? 48 8D 8B C0 00 00 00 33 D2 E8 ?? ?? ?? ??",
     nullptr},
    {"CGxString::CalculateVertsNeeded",
     "F6 81 80 00 00 00 01 48 63 C2 48 8B 84 C1 F8 00 00 00 8B 40 14 74 ?? 03 C0 C3 CC CC CC CC CC CC 48 89 5C 24 08 57 48 83 EC 20",
     nullptr},
    {"CGxString::CreateGeometry",
     "4C 8B DC 55 53 49 8D AB C8 FE FF FF 48 81 EC 28 02 00 00 48 8B 05 ?? ?? ?? ?? 48 33 C4 48 89 45 70 83 B9 F0 00 00 00 00",
     nullptr},
    {"CGxString::WriteGeometry",
     "48 89 6C 24 10 48 89 74 24 18 57 48 83 EC 50 49 63 C0 41 8B F1 48 8B EA 48 8B BC C1 F8 00 00 00 48 85 FF 74 ?? 8B 84 24 80 00 00 00",
     nullptr},
    {"CGxString::TexturePageEvicted",
     "8B 81 84 00 00 00 0F A3 D0 73 ?? C7 81 88 00 00 00 01 00 00 00 C3 CC CC CC CC CC CC CC CC CC CC 83 B9 F0 00 00 00 00 74 ??",
     nullptr},
    {"BATCHEDRENDERFONTDESC::RenderBatch",
     "48 8B C4 48 89 48 08 41 57 48 81 EC 80 00 00 00 48 83 3D ?? ?? ?? ?? 00 4C 8B F9 0F 84 ?? ?? ?? ?? 48 89 58 F0 48 89 68 E8",
     "48 8B C4 41 55 48 83 EC 70 48 83 3D ?? ?? ?? ?? 00 4C 8B E9 0F 84 ?? ?? ?? ?? 48 89 58 08 48 8B 59 48 48 89 68 F0 48 89 70 E8"},
    {"CGxStringBatch::RenderBatch",
     "48 8B C4 56 48 81 EC 20 01 00 00 80 3D ?? ?? ?? ?? 00 48 8B F1 0F 85 ?? ?? ?? ?? 48 89 58 08 48 8D 4C 24 60 48 89 78 18",
     "48 8B C4 48 89 70 20 55 48 8D 68 C8 48 81 EC 30 01 00 00 80 3D ?? ?? ?? ?? 00 48 8B F1 0F 85 ?? ?? ?? ?? 0F 29 70 E8 48 8D 4C 24 60"},
};

static_assert(sizeof kSpellings / sizeof kSpellings[0] == kEntryCount,
              "one row per entry point: the loop that resolves them is the "
              "only other place that knows the set");

constexpr uint8_t kCallOpcode = 0xE8;
constexpr size_t kCallLength = 5;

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

}  // namespace

const char* Name(Entry entry) {
    const size_t index = static_cast<size_t>(entry);
    if (index >= kEntryCount) {
        return "CGxString::?";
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

bool CheckEntry(const uint8_t* text_begin, const uint8_t* hit,
                const uint8_t* extent_begin, const uint8_t* extent_end,
                std::string& error) {
    error.clear();
    if (text_begin == nullptr || hit == nullptr) {
        error = "a null entry";
        return false;
    }
    if (hit <= text_begin) {
        error = "the hit is at or before the first byte of .text, so there is "
                "no preceding byte to prove it is an entry";
        return false;
    }
    if (*hit == 0xCC) {
        error = "the hit begins on 0xCC linker padding";
        return false;
    }
    if (extent_begin != nullptr) {
        if (extent_end == nullptr || extent_end <= extent_begin) {
            error = "the .pdata extent around the hit is empty";
            return false;
        }
        if (extent_begin != hit) {
            error = "the hit at +0x" + Hex(static_cast<uint64_t>(hit - text_begin)) +
                    " is inside the extent beginning +0x" +
                    Hex(static_cast<uint64_t>(extent_begin - text_begin)) +
                    " -- it is a chained fragment, not a function entry";
            return false;
        }
        return true;
    }
    if (hit[-1] != 0xCC) {
        error = "the hit at +0x" + Hex(static_cast<uint64_t>(hit - text_begin)) +
                " has no .pdata extent and is not preceded by 0xCC padding -- "
                "it is not a function entry";
        return false;
    }
    return true;
}

bool SelectSingleCaller(const uint8_t* text, size_t size, const uint8_t* target,
                        size_t& out, std::string& error) {
    error.clear();
    if (text == nullptr || target == nullptr) {
        error = std::string("a null ") + (text == nullptr ? ".text" : "target") +
                " cannot be scanned";
        return false;
    }
    if (size < kCallLength) {
        error = "the .text is shorter than one call";
        return false;
    }

    size_t found = 0;
    size_t count = 0;
    for (size_t at = 0; at + kCallLength <= size; ++at) {
        if (text[at] != kCallOpcode) {
            continue;
        }
        if (Called(text + at) != target) {
            continue;
        }
        ++count;
        found = at;
    }
    if (count == 0) {
        error = "no direct caller of BATCHEDRENDERFONTDESC::RenderBatch is in "
                ".text -- the batch layer has changed; re-derive it with " +
                std::string(kTool);
        return false;
    }
    if (count > 1) {
        error = Hex(count) + " direct callers of BATCHEDRENDERFONTDESC::"
                "RenderBatch are in .text; refusing to guess which one is "
                "CGxStringBatch::RenderBatch -- re-derive it with " +
                std::string(kTool);
        return false;
    }
    out = found;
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

        uint8_t* hit = text + offset;
        image::Extent extent;
        const bool have_extent = image::FunctionExtent(hit, extent);
        std::string why;
        if (!CheckEntry(text, hit, have_extent ? extent.begin : nullptr,
                        have_extent ? extent.end : nullptr, why)) {
            error = std::string(spelling.name) + ": " + why + " -- re-derive it "
                    "with " + kTool;
            return false;
        }
        resolved.entry[i] = hit;
    }

    // The batch pair's structural anchor.  Upstream's processBatch hangs
    // off BATCHEDRENDERFONTDESC; the function that calls it is the engine's
    // CGxStringBatch::RenderBatch, and the caller's own extent says so without
    // RTTI: MSVC emits the batch body as several chained ranges, so the
    // fragment that holds the call names the primary begin through `UNWIND_INFO`.
    size_t caller_offset = 0;
    std::string why;
    if (!SelectSingleCaller(
            text, size,
            resolved.entry[static_cast<size_t>(Entry::RenderBatchFONT)],
            caller_offset, why)) {
        error = "the batch pair: " + why;
        return false;
    }
    const uint8_t* const caller = text + caller_offset;
    image::Extent extent;
    if (!image::FunctionExtent(caller, extent)) {
        error = std::string("the unique caller of BATCHEDRENDERFONTDESC::"
                            "RenderBatch has no .pdata extent -- re-derive it "
                            "with ") + kTool;
        return false;
    }
    const uint8_t* const batch_string =
        resolved.entry[static_cast<size_t>(Entry::RenderBatchString)];
    if (extent.begin != batch_string) {
        error = std::string("the unique caller of BATCHEDRENDERFONTDESC::"
                            "RenderBatch has its primary at +0x") +
                Hex(static_cast<uint64_t>(extent.begin - text)) +
                ", not the resolved CGxStringBatch::RenderBatch at +0x" +
                Hex(static_cast<uint64_t>(batch_string - text)) +
                " -- the pair does not name each other; re-derive them with " +
                kTool;
        return false;
    }

    g_targets = resolved;
    g_ready = true;
    return true;
}

const Targets& Get() { return g_targets; }

bool Ready() { return g_ready; }

}  // namespace fontstring
