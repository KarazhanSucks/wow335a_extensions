// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
#include "msdf/glyph_raster.h"

#include <algorithm>
#include <cmath>
#include <cstddef>
#include <span>

#include "third_party/msdfgen/ext/resolve-shape-geometry.h"

namespace msdf {

namespace {

// Upstream's byte conversion: clamp to [0, 255], truncating.
uint8_t toByte(float value) {
    return static_cast<uint8_t>(std::clamp(value * 255.f, 0.f, 255.f));
}

}  // namespace

bool RasterizeGlyph(std::vector<uint8_t>& out, const msdfgen::Shape& shape,
    const msdfgen::Projection& projection, double scale, int width, int height) {
    if (width <= 0 || height <= 0 || width > kMaxSdfDim || height > kMaxSdfDim) { return false; }

    const auto pixel_count = static_cast<size_t>(width) * static_cast<size_t>(height);
    std::vector<float> msdf_buf(pixel_count * 3);
    std::vector<float> sdf_buf(pixel_count);

    msdfgen::BitmapRef<float, 3> msdf_bitmap(msdf_buf.data(), width, height);
    msdfgen::BitmapRef<float, 1> sdf_bitmap(sdf_buf.data(), width, height);

    msdfgen::MSDFGeneratorConfig config;
    config.overlapSupport = true;

    const msdfgen::Range msdf_range(kSdfSpread / scale);
    msdfgen::generateMSDF(msdf_bitmap, shape, projection, msdf_range, config);
    const msdfgen::SDFTransformation msdf_transform(projection, msdf_range);
    msdfgen::distanceSignCorrection(msdf_bitmap, shape, msdf_transform, msdfgen::FillRule::FILL_NONZERO);

    const msdfgen::Range sdf_range(kSdfSpread / scale * 5.0);
    msdfgen::generateSDF(sdf_bitmap, shape, projection, sdf_range);
    const msdfgen::SDFTransformation sdf_transform(projection, sdf_range);
    msdfgen::distanceSignCorrection(sdf_bitmap, shape, sdf_transform, msdfgen::FillRule::FILL_NONZERO);

    out.resize(pixel_count * 4);
    for (size_t i = 0; i < pixel_count; ++i) {
        out[i * 4 + 0] = toByte(msdf_buf[i * 3 + 0]);
        out[i * 4 + 1] = toByte(msdf_buf[i * 3 + 1]);
        out[i * 4 + 2] = toByte(msdf_buf[i * 3 + 2]);
        out[i * 4 + 3] = toByte(sdf_buf[i]);
    }
    return true;
}

bool GenerateGlyphTile(msdfgen::FontHandle* font, double em_size, uint32_t codepoint, GlyphTile& out) {
    out = {};
    out.codepoint = codepoint;

    if (font == nullptr || em_size <= 0.0) { return false; }

    msdfgen::GlyphIndex index;
    msdfgen::Shape shape;
    if (!msdfgen::getGlyphIndex(index, font, codepoint) || !msdfgen::loadGlyph(shape, font, index)) {
        return false;
    }
    if (shape.contours.empty()) { return true; }

    msdfgen::resolveShapeGeometry(shape);
    msdfgen::edgeColoringInkTrap(shape, 3.0, 0);

    const double scale = kSdfRenderSize / em_size;
    const auto [l, b, r, t] = shape.getBounds();
    if (r <= l || t <= b) { return true; }

    const auto x_min = static_cast<int>(std::floor(l * scale));
    const auto y_min = static_cast<int>(std::floor(b * scale));
    const auto x_max = static_cast<int>(std::ceil(r * scale));
    const auto y_max = static_cast<int>(std::ceil(t * scale));
    out.bitmap_left = x_min;
    out.bitmap_top = y_max;

    const int sdf_w = x_max - x_min + 2 * kSdfSpread;
    const int sdf_h = y_max - y_min + 2 * kSdfSpread;
    if (sdf_w > kMaxSdfDim || sdf_h > kMaxSdfDim) { return true; }

    // pixel = scale * (coord + translate) = scale * coord + spread - min
    const msdfgen::Projection projection(
        msdfgen::Vector2(scale, scale),
        msdfgen::Vector2((kSdfSpread - x_min) / scale, (kSdfSpread - y_min) / scale));

    if (!RasterizeGlyph(out.rgba, shape, projection, scale, sdf_w, sdf_h)) { return false; }
    out.width = static_cast<uint16_t>(sdf_w);
    out.height = static_cast<uint16_t>(sdf_h);
    return true;
}

}  // namespace msdf
