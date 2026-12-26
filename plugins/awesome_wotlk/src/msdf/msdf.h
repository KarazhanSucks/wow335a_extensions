// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
#pragma once

// The shared vocabulary of the MSDF port: `awesome_wotlk/src/AwesomeWotlkLib/
// MSDF.h`, translated.
//
// `GlyphMetrics` is what the client hooks read out of the atlas: the tile's
// size and bearings, its UV rectangle, which page it landed in, and a pointer
// to the pixel data while one is in flight.  `GlyphMetricsToStore` is the same
// glyph on its way to the disk cache -- the fields that survive a restart plus
// the owned bytes the cache writes out.
//
// The constants are upstream's, unchanged.  The two shader slots are not
// used by this landing; they are here because the shader port binds them and a
// second copy of 220/221 elsewhere would be one place too many for them to
// disagree.

#include <cstddef>
#include <cstdint>
#include <vector>

#include <ft2build.h>
#include FT_FREETYPE_H

#include "third_party/msdfgen/ext/import-font.h"

namespace msdf {

struct GlyphMetrics {
    uint16_t width = 0;
    uint16_t height = 0;
    FT_Int bitmap_top = 0;
    FT_Int bitmap_left = 0;
    float u0 = 0.0f, v0 = 0.0f, u1 = 0.0f, v1 = 0.0f;
    uint16_t atlas_page_index = 0;
    const uint8_t* pixel_data = nullptr;
};

struct GlyphMetricsToStore {
    uint32_t codepoint = 0;
    uint16_t width = 0;
    uint16_t height = 0;
    FT_Int bitmap_top = 0;
    FT_Int bitmap_left = 0;
    std::vector<uint8_t> owned_pixel_data;
    uint32_t data_size = 0;
};

inline constexpr int kAtlasSize = 2048;
inline constexpr uint32_t kSdfSamplerSlot = 220;  // shader constant register, `c220` in upstream's MSDFShaders.h
inline constexpr uint32_t kSdfMetricsSlot = 221;  // per-face stroke metrics, `c221`
inline constexpr int kAtlasGutter = 12;
inline constexpr int kSdfRenderSize = 64;
inline constexpr int kSdfSpread = 8;
inline constexpr size_t kMaxAtlasPages = 4;
inline constexpr int kMaxSdfDim = 512;

// The importer handle upstream creates in its `FT_Init_FreeType` hook
// (MSDF.cpp) and destroys in `FT_Done_FreeType`.  The plugin has no FreeType
// hooks yet, so this starts null and `MSDFFont` refuses to construct a face
// until the hook landing sets it -- exactly what upstream does when the
// hook has not run.
inline msdfgen::FreetypeHandle* msdf_freetype = nullptr;

inline bool is_cjk = false;
// Due to how distance fields are calculated, some fonts with self-intersecting
// contours (e.g. diediedie) will break.  MSDFMode's `eEnabledUnsafe` sets this.
inline bool allow_unsafe_fonts = false;

}  // namespace msdf
