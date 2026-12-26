// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
#pragma once

// The renderer half of the MSDF port: one glyph's shape to one RGBA tile.
//
// This is not a new design.  `RasterizeGlyph` is
// `awesome_wotlk/src/AwesomeWotlkLib/MSDFFont.cpp`'s `generateMsdf`, and
// `GenerateGlyphTile` is the projection and bounds part of its
// `generateGlyphData` -- the two functions between a FreeType outline and an
// atlas page.  Upstream's `MSDFFont` member state (atlas pages, glyph
// pool, disk cache) is not here yet; this landing is the generator those will
// sit on.
//
// The tile layout is upstream's: RGB is the multi-channel field, A is a
// wider single-channel field.  The fragment shader uses the wide SDF for
// anti-aliasing beyond the RGB spread and the median of RGB for the glyph
// body, which is why the alpha channel is not the MSDF's coverage.

#include <cstdint>
#include <string>
#include <vector>

#include "msdf/msdf.h"
#include "third_party/msdfgen/ext/import-font.h"
#include "third_party/msdfgen/msdfgen.h"

namespace msdf {

// Upstream's atlas constants now live in `msdf/msdf.h`, beside the
// `GlyphMetrics` the atlas fills in; the renderer uses kSdfRenderSize,
// kSdfSpread and kMaxSdfDim from there.

struct GlyphTile {
    uint32_t codepoint = 0;
    uint16_t width = 0;
    uint16_t height = 0;
    int bitmap_left = 0;
    int bitmap_top = 0;
    // width * height RGBA pixels.  Empty for a glyph with no outline (a
    // space), which is not an error: upstream returns such a glyph with
    // zero width and height and lets the advance stand on its own.
    std::vector<uint8_t> rgba;

    [[nodiscard]]
    bool empty() const {
        return width == 0 || height == 0;
    }
};

// Generates the RGB MSDF + A SDF tile from a shape already projected into
// pixel space.  Returns false only when the shape cannot be rasterized into
// the requested size, never because the shape is empty.
bool RasterizeGlyph(std::vector<uint8_t>& out, const msdfgen::Shape& shape,
    const msdfgen::Projection& projection, double scale, int width, int height);

// Loads `codepoint` from `font`, resolves overlaps, colours its edges, and
// renders it at `em_size` pixels per em.  `out.rgba` is laid out exactly as
// upstream's `generateGlyphData` lays it out, including the spread
// margin and the (bitmap_left, bitmap_top) origin.
//
// Returns false when the font has no such glyph or an outline for it; an empty
// outline (space) returns true with an empty tile.
bool GenerateGlyphTile(msdfgen::FontHandle* font, double em_size, uint32_t codepoint, GlyphTile& out);

}  // namespace msdf
