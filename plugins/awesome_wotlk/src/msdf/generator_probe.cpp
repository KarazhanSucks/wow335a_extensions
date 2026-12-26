// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
#include "msdf/generator_probe.h"

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <vector>

#include <ft2build.h>
#include FT_FREETYPE_H

#include "msdf/glyph_raster.h"

namespace msdf {

namespace {

constexpr int kProbeSize = 32;
constexpr int kProbeSpread = kSdfSpread;
constexpr double kProbeScale = 16.0;  // 1 shape unit = 16 pixels

// The same 4x4 square the Skia probe resolves, scaled down to one unit so the
// projection below does not need a second set of constants.  Counter-clockwise
// in shape coordinates, which is the winding a rasterizer expects before the
// sign correction decides the inside for itself.
msdfgen::Shape makeSquare() {
    msdfgen::Shape shape;
    msdfgen::Contour& contour = shape.addContour();
    contour.addEdge(msdfgen::EdgeHolder(msdfgen::Point2(0, 0), msdfgen::Point2(1, 0)));
    contour.addEdge(msdfgen::EdgeHolder(msdfgen::Point2(1, 0), msdfgen::Point2(1, 1)));
    contour.addEdge(msdfgen::EdgeHolder(msdfgen::Point2(1, 1), msdfgen::Point2(0, 1)));
    contour.addEdge(msdfgen::EdgeHolder(msdfgen::Point2(0, 1), msdfgen::Point2(0, 0)));
    return shape;
}

uint8_t channel(const std::vector<uint8_t>& rgba, int x, int y, int index) {
    return rgba[(static_cast<size_t>(y) * kProbeSize + x) * 4 + index];
}

}  // namespace

bool ProbeGenerator(std::string& detail) {
    // FreeType first: this is the plugin's own static 2.14.3, not the client's
    // copy.  Initializing it here proves the library, its module table and the
    // module list in src/msdf/freetype_modules.h came through the link, and
    // the version is what upstream's bundled build calls for.  No face is
    // created -- there is no font to load in this process yet -- but a library
    // that cannot initialize would never create one later either.
    FT_Library ft_library = nullptr;
    if (FT_Init_FreeType(&ft_library) != 0) {
        detail = "FreeType did not initialize";
        return false;
    }
    FT_Int ft_major = 0, ft_minor = 0, ft_patch = 0;
    FT_Library_Version(ft_library, &ft_major, &ft_minor, &ft_patch);
    FT_Done_FreeType(ft_library);

    // The same steps upstream performs for a glyph, minus the font: load
    // a shape, colour its edges, project it into the tile, render, correct
    // signs.  edgeColoringInkTrap is what assigns R/G/B to the four edges, and
    // without it the channels below would all carry the same field.
    msdfgen::Shape shape = makeSquare();
    msdfgen::edgeColoringInkTrap(shape, 3.0, 0);

    // Spread pixels of margin on every side, so the square occupies
    // [8, 24) in both axes: the centre is definitely inside and the corner
    // pixel is definitely outside.
    const msdfgen::Projection projection(
        msdfgen::Vector2(kProbeScale, kProbeScale),
        msdfgen::Vector2(kProbeSpread / kProbeScale, kProbeSpread / kProbeScale));

    std::vector<uint8_t> rgba;
    if (!RasterizeGlyph(rgba, shape, projection, kProbeScale, kProbeSize, kProbeSize)) {
        detail = "the generator refused a 32x32 square";
        return false;
    }

    const int centre = kProbeSize / 2;
    const uint8_t centre_sdf = channel(rgba, centre, centre, 3);
    const uint8_t corner_sdf = channel(rgba, 0, 0, 3);

    int spread = 0;
    for (int y = 0; y < kProbeSize; ++y) {
        for (int x = 0; x < kProbeSize; ++x) {
            const uint8_t r = channel(rgba, x, y, 0);
            const uint8_t g = channel(rgba, x, y, 1);
            const uint8_t b = channel(rgba, x, y, 2);
            const int low = std::min({r, g, b});
            const int high = std::max({r, g, b});
            spread = std::max(spread, high - low);
        }
    }

    char text[256];
    std::snprintf(text, sizeof text,
        "FreeType %d.%d.%d, an MSDF square: %d edges, 32x32, SDF centre %u, SDF corner %u, RGB spread %d",
        static_cast<int>(ft_major), static_cast<int>(ft_minor), static_cast<int>(ft_patch),
        shape.edgeCount(), static_cast<unsigned>(centre_sdf), static_cast<unsigned>(corner_sdf), spread);
    detail = text;

    // A correctly coloured square has its centre well inside and its corner
    // well outside, and at least one pixel where the three channels differ by
    // most of their range.  The wide SDF reads 0.5 + d/40 for a distance of d
    // pixels from the outline; the centre is 7.5 pixels from the nearest edge
    // (0.6875, 175 in a byte), and the corner is sqrt(7.5^2 + 7.5^2) = 10.6
    // pixels from the nearest corner of the square (0.235, 59).  160 and 90
    // leave room for the sampling grid without accepting a field with the
    // wrong sign or the wrong range.  What is checked is the sign and the
    // presence of three independent channels, not a particular
    // float-to-byte conversion.
    return ft_major == 2 && ft_minor == 14 && ft_patch == 3 &&
           shape.edgeCount() == 4 && rgba.size() == static_cast<size_t>(kProbeSize) * kProbeSize * 4 &&
           centre_sdf >= 160 && corner_sdf <= 90 && spread >= 128;
}

}  // namespace msdf
