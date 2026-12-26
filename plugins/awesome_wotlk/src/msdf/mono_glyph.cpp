// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
#include "msdf/mono_glyph.h"

#include <cstddef>
#include <vector>

#include FT_OUTLINE_H

namespace msdf {

FT_Error RenderMonoBitmap(FT_GlyphSlot slot) {
    if (slot == nullptr) {
        return -1;
    }

    FT_BBox cbox;
    FT_Outline_Get_CBox(&slot->outline, &cbox);
    const FT_Pos x_min = cbox.xMin & ~63;
    const FT_Pos y_min = cbox.yMin & ~63;
    const FT_Pos x_max = (cbox.xMax + 63) & ~63;
    const FT_Pos y_max = (cbox.yMax + 63) & ~63;

    FT_Bitmap& bitmap = slot->bitmap;
    bitmap.width = static_cast<unsigned int>((x_max - x_min) >> 6);
    bitmap.rows = static_cast<unsigned int>((y_max - y_min) >> 6);
    bitmap.pitch = static_cast<int>((bitmap.width + 7) >> 3);
    bitmap.pixel_mode = FT_PIXEL_MODE_MONO;
    bitmap.num_grays = 2;
    bitmap.buffer = nullptr;
    slot->bitmap_left = static_cast<FT_Int>(x_min >> 6);
    slot->bitmap_top = static_cast<FT_Int>(y_max >> 6);

    if (const size_t size = static_cast<size_t>(bitmap.pitch) * bitmap.rows;
        size != 0) {
        // The one allocation in this path.  `buffer` points into it and the
        // engine copies the bytes before the next glyph, so the vector has to
        // outlive this call rather than this scope -- hence function-local
        // static rather than a local.
        static std::vector<uint8_t> mono_bitmap;
        mono_bitmap.assign(size, 0);
        bitmap.buffer = mono_bitmap.data();

        FT_Outline_Translate(&slot->outline, -x_min, -y_min);
        const FT_Error error =
            FT_Outline_Get_Bitmap(slot->library, &slot->outline, &bitmap);
        FT_Outline_Translate(&slot->outline, x_min, y_min);
        if (error != 0) {
            return error;
        }
    }

    slot->format = FT_GLYPH_FORMAT_BITMAP;
    return 0;
}

}  // namespace msdf
