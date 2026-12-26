// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
#pragma once

// The monochrome half of the client's glyph path: the two flag words the
// engine passes `FT_Load_Glyph`, and the 1-bit bitmap upstream builds
// from an outline when FreeType has not already rendered one.
//
// This is `MSDF.cpp`'s `renderMonoBitmap` and the two `kLoadFlags*` constants
// from `include/Lib/FreeType.h`, translated.  The constants are measured as
// well as copied: the client's own `FREYTYPE_RenderGlyph` passes 0x20c2 for
// monochrome and 0x208a for gray, and the host asserts both numbers.  That
// equality is why the engine's two paths can be told apart by an exact flag
// compare rather than by a mask.

#include <cstdint>

#include <ft2build.h>
#include FT_FREETYPE_H

namespace msdf {

inline constexpr FT_Int32 kLoadFlagsMono =
    FT_LOAD_LINEAR_DESIGN | FT_LOAD_PEDANTIC | FT_LOAD_CROP_BITMAP |
    FT_LOAD_NO_HINTING;
inline constexpr FT_Int32 kLoadFlagsGray =
    FT_LOAD_LINEAR_DESIGN | FT_LOAD_PEDANTIC | FT_LOAD_NO_BITMAP |
    FT_LOAD_NO_HINTING;

// Render `slot`'s outline into `slot->bitmap` as 1 bit per pixel, the way the
// engine's own mono renderer would, and leave `slot->format` a bitmap.
//
// The box is rounded outward to whole 64ths of a pixel on each side -- that is
// what `& ~63` and `(x + 63) & ~63` do -- because the engine indexes the
// bitmap by whole pixels and `bitmap_left`/`bitmap_top` are the corners.  The
// outline is moved so the box starts at the origin while it is rasterised and
// moved back afterwards, so the glyph's outline is unchanged for the next
// consumer.
//
// The pixel storage is a function-local vector that lives until the next call:
// the engine copies the bitmap before it asks for another glyph, which is the
// upstream's contract too.  The engine's font path is single-threaded; the
// vector is not protected, and neither is upstream's.
//
// Returns a FreeType error from `FT_Outline_Get_Bitmap` on failure.  A glyph
// with an empty box is not a failure: the bitmap is left with a null buffer
// and zero extents, and the format still becomes a bitmap.
FT_Error RenderMonoBitmap(FT_GlyphSlot slot);

}  // namespace msdf
