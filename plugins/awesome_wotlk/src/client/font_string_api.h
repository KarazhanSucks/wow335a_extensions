// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// The ten string-layer entry points the x64 client builds its text with, and
// the measured layout of the objects they operate on.
//
// Upstream replaces the engine's batched text renderer: `MSDF.cpp`'s
// `processBatch` walks a `BATCHEDRENDERFONTDESC`, forces `CGxString` geometry,
// and streams its own vertices.  The x64 client already has the skeleton --
// `BATCHEDRENDERFONTDESC::RenderBatch` marks the font's atlas pages, streams
// `CGxVertexPCT` through `GxBufStream`, and calls each string's
// `WriteGeometry` -- but every function it calls is a rebuilt address.  This
// module names the ten functions that layer is made of and resolves them by
// their bodies, never by an address copied out of one release.
//
// What is measured here and nowhere else yet:
//
//   * the ten entries, in the order the plugin will hook them: creation
//     (`Initialize`, `InitializeTextLine`), geometry (`CheckGeometry`,
//     `ClearInstanceData`, `CalculateVertsNeeded`, `CreateGeometry`,
//     `WriteGeometry`, `TexturePageEvicted`), and the batch (`RenderBatch` on
//     `BATCHEDRENDERFONTDESC`, then `RenderBatch` on `CGxStringBatch`);
//   * the offsets of `CGxString`, `TEXTLINETEXTURE`, the engine's `VERT` and
//     `CGxVertexPCT` (upstream's `VertOut`), and the two fields of
//     `BATCHEDRENDERFONTDESC` both eras' bodies read.
//
// Nothing is installed, nothing is translated, and nothing is drawn.  The
// resolver is here so the next landing -- `processBatch` and the two raw
// callsites -- starts from names and offsets that every release in the tree
// agrees on, rather than from one release's addresses.
//
// The era-pair rule is `freetype_api.h`'s: four of the ten have an older and
// a newer spelling, six are shared, and exactly one match across both is the
// answer.  The batch pair carries a second anchor no signature can fake: the
// unique `E8` caller of `BATCHEDRENDERFONTDESC::RenderBatch` resolves through
// `.pdata` to the beginning of `CGxStringBatch::RenderBatch` on all nine
// images.  That relation is checked at the end of `Resolve`.
//
// `the analysis scripts` re-derives every spelling from the two maps and
// holds every rule to the nine executables in `waystone releases/`.

#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace fontstring {

// The engine's functions, in the order the layer runs: create a string, lay
// out its text, then check and write its geometry; the batch wraps the lot.
enum class Entry {
    Initialize,
    InitializeTextLine,
    CheckGeometry,
    ClearInstanceData,
    CalculateVertsNeeded,
    CreateGeometry,
    WriteGeometry,
    TexturePageEvicted,
    RenderBatchFONT,
    RenderBatchString,
    Count,
};

constexpr size_t kEntryCount = static_cast<size_t>(Entry::Count);

// The engine's spelling, for log lines and for the module that installs the
// hooks; `Name` returns a stable literal, never null.
const char* Name(Entry entry);

// --- CGxString --------------------------------------------------------------
//
// Measured from the x64 `Initialize` and `InitializeTextLine` bodies.  The
// order is upstream header's; the widths are the x64 ones, so every
// field after the three `TSLink`s is not the 32-bit offset.
namespace cgxstring {

constexpr size_t kLifecycleLink = 0x00;  // TSLink<CGxString>, 0x10 bytes
constexpr size_t kFontLink = 0x10;       // TSLink<CGxString>
constexpr size_t kRenderLink = 0x20;     // TSLink<CGxString>
constexpr size_t kFontSize = 0x30;       // float
constexpr size_t kFontSizeMult = 0x34;   // float
constexpr size_t kAnchorPos = 0x38;      // Vec3f (three floats)
constexpr size_t kTextColor = 0x44;      // Vec4u8
constexpr size_t kShadowColor = 0x48;    // Vec4u8
constexpr size_t kShadowOffset = 0x4c;   // Vec2f
constexpr size_t kBbox = 0x54;           // Vec2f: width at +0x54, height +0x58
constexpr size_t kBboxHeight = 0x58;
constexpr size_t kGxFont = 0x60;         // CGxFont*
constexpr size_t kText = 0x68;           // char*
constexpr size_t kTextCapacity = 0x70;   // uint32_t
constexpr size_t kVertAlign = 0x74;      // VertAlign: 0 bottom, 1 middle, 2 top
constexpr size_t kHorzAlign = 0x78;      // HorzAlign: 0 left, 1 center, 2 right
constexpr size_t kLineSpacing = 0x7c;    // float
constexpr size_t kFlags = 0x80;          // uint32_t
constexpr size_t kTexturePageMask = 0x84;
constexpr size_t kIsDirty = 0x88;
constexpr size_t kGradientStart = 0x8c;  // int32_t
constexpr size_t kGradientLength = 0x90; // int32_t
constexpr size_t kFinalPos = 0x94;       // Vec3f
constexpr size_t kFontScale = 0xa0;      // float
constexpr size_t kHyperlinks = 0xa8;     // TSGrowableArray, 0x18 bytes
constexpr size_t kEmbeddedTextures = 0xc0;
constexpr size_t kGradientInfo = 0xd8;
constexpr size_t kNumVisibleLines = 0xf0;
constexpr size_t kLines = 0xf8;          // TEXTLINETEXTURE* lines_[8]
constexpr size_t kLineCount = 8;
constexpr size_t kLastRenderTime = 0x138;
constexpr size_t kSize = 0x140;

// Upstream's `CGxString::Flags`.  The x64 bodies test four of them with
// the same bits: 4 in `Initialize`, 0x80 just after it, 8 at the top of
// `InitializeTextLine`, and 0x10 before its vertical-text branch.
constexpr uint32_t kFlagShadow = 0x0001;
constexpr uint32_t kFlagSingleLine = 0x0002;
constexpr uint32_t kFlagWordWrap = 0x0004;
constexpr uint32_t kFlagNoColor = 0x0008;
constexpr uint32_t kFlagVertical = 0x0010;
constexpr uint32_t kFlagGradient = 0x0020;
constexpr uint32_t kFlagOutline = 0x0040;
constexpr uint32_t kFlag3D = 0x0080;
constexpr uint32_t kFlagHangingIndent = 0x2000;

constexpr int kVertBottom = 0;
constexpr int kVertMiddle = 1;
constexpr int kVertTop = 2;
constexpr int kHorzLeft = 0;
constexpr int kHorzCenter = 1;
constexpr int kHorzRight = 2;
constexpr int kAlignCount = 3;  // both enums are stored only when < 3

}  // namespace cgxstring

// --- TEXTLINETEXTURE --------------------------------------------------------
//
// One string's geometry for one atlas page.  `CalculateVertsNeeded` reads the
// vertex count at `kVertsCount`; `WriteGeometry` reads the same count and the
// matching arrays.
namespace textlinetexture {

constexpr size_t kLink = 0x00;       // TSLink, 0x10 bytes
constexpr size_t kVerts = 0x10;      // TSGrowableArray<VERT>, 0x18 bytes
constexpr size_t kVertsCount = 0x14;
constexpr size_t kVertsData = 0x18;
constexpr size_t kColors = 0x28;     // TSGrowableArray<Vec4u8>
constexpr size_t kColorsCount = 0x2c;
constexpr size_t kColorsData = 0x30;
constexpr size_t kSize = 0x40;

}  // namespace textlinetexture

// --- the vertex layouts -----------------------------------------------------
//
// `VERT` is what `WriteGeometry` reads from the line; `CGxVertexPCT` is what
// it writes -- upstream calls that `VertOut`.  Both were measured from
// the streaming constants in `RenderBatch` and from the stride arithmetic in
// `WriteGeometry`.
namespace vert {

constexpr size_t kPosition = 0x00;  // Vec3f
constexpr size_t kU = 0x0c;
constexpr size_t kV = 0x10;
constexpr size_t kStride = 0x14;

}  // namespace vert

namespace vertexpct {  // upstream's VertOut

constexpr size_t kPosition = 0x00;  // Vec3f
constexpr size_t kColor = 0x0c;     // Vec4u8
constexpr size_t kU = 0x10;
constexpr size_t kV = 0x14;
constexpr size_t kStride = 0x18;

}  // namespace vertexpct

// --- BATCHEDRENDERFONTDESC --------------------------------------------------
//
// The descriptor is the argument of `BATCHEDRENDERFONTDESC::RenderBatch`.  The
// font is at +0x30 in both eras; the list changed shape.  The newer body
// passes the object at +0x38 to the list iterator; the older body reads a link
// from +0x48 and uses the object at +0x38 as the base for the next-link read.
namespace batchdesc {

constexpr size_t kFont = 0x30;             // CGxFont*
constexpr size_t kStringsList = 0x38;      // newer era: the list object
constexpr size_t kLegacyListBase = 0x38;   // older era: base of next-link read
constexpr size_t kLegacyLink = 0x48;       // older era: the link cursor

}  // namespace batchdesc

// The ten function entry points, in `Entry` order.
struct Targets {
    uint8_t* entry[kEntryCount] = {};
};

// Resolve every target in the host image.  On failure returns false and sets
// `error` to the rule that refused, naming the re-derivation tool.
bool Resolve(std::string& error);

const Targets& Get();
bool Ready();

// --- the rules, exposed so the host can break them one at a time ------------
//
// `SelectSingle` is the era-pair rule `bindings_api.cpp` and `freetype_api.cpp`
// state: exactly one match in total across the two spellings, not one in
// either.  A release on which both match has two signatures that are no longer
// signatures, and falling back from one to the other would hide it.  `second`
// may be empty, which is how the six shared spellings arrive.
bool SelectSingle(const std::vector<size_t>& first,
                  const std::vector<size_t>& second, size_t& out);

// A signature hit is a function entry only when the image says so:
//
//   * with a `.pdata` extent, the hit must be the extent's primary begin.  A
//     hit inside a chained fragment is a byte pattern inside a function, not
//     the function's start;
//   * without an extent -- a leaf function has no unwind info -- the hit must
//     be immediately preceded by `0xCC` linker padding, which is what proves
//     the preceding bytes are not another function's fallthrough.
//
// `extent_begin` and `extent_end` are null when the image has no extent for
// `hit`.  The rule is checked for every entry on every release by
// `the analysis scripts`.
bool CheckEntry(const uint8_t* text_begin, const uint8_t* hit,
                const uint8_t* extent_begin, const uint8_t* extent_end,
                std::string& error);

// The batch pair's structural anchor: exactly one `E8` in `.text` calls
// `BATCHEDRENDERFONTDESC::RenderBatch`, and following it through the caller's
// `.pdata` extent must land on `CGxStringBatch::RenderBatch`.  `out` receives
// the call's byte offset from `text`.
bool SelectSingleCaller(const uint8_t* text, size_t size, const uint8_t* target,
                        size_t& out, std::string& error);

}  // namespace fontstring
