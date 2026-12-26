// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
#include "msdf/skia_probe.h"

#include <cmath>
#include <string>
#include <vector>

#include "third_party/msdfgen/core/Shape.h"
#include "third_party/msdfgen/ext/resolve-shape-geometry.h"

namespace msdf {
namespace {

bool Fail(std::string& detail, const std::string& why) {
    detail = why;
    return false;
}

}  // namespace

bool ProbeSkia(std::string& detail) {
    using msdfgen::Contour;
    using msdfgen::EdgeHolder;
    using msdfgen::Point2;
    using msdfgen::Shape;

    // The host's unit-square fixture, at 4x4 so the area cannot be confused
    // with an edge count.  The winding matches the host's: (0,0) -> (4,0) ->
    // (4,4) -> (0,4).
    Shape shape;
    Contour& contour = shape.addContour();
    contour.addEdge(EdgeHolder(Point2(0, 0), Point2(4, 0)));
    contour.addEdge(EdgeHolder(Point2(4, 0), Point2(4, 4)));
    contour.addEdge(EdgeHolder(Point2(4, 4), Point2(0, 4)));
    contour.addEdge(EdgeHolder(Point2(0, 4), Point2(0, 0)));

    if (!msdfgen::resolveShapeGeometry(shape)) {
        return Fail(detail, "the Skia resolver refused the 4x4 square");
    }
    if (shape.contours.size() != 1) {
        return Fail(detail, "the square came back as " +
                                std::to_string(shape.contours.size()) +
                                " contours");
    }

    const Contour& resolved = shape.contours[0];
    if (resolved.edges.size() != 4) {
        return Fail(detail, "the square came back with " +
                                std::to_string(resolved.edges.size()) +
                                " edges");
    }

    // The same line-area formula the host uses.  A curved edge is a refusal,
    // not something to approximate: Simplify has no reason to introduce one
    // into four line segments.
    double area = 0.0;
    for (std::vector<EdgeHolder>::const_iterator edge = resolved.edges.begin();
         edge != resolved.edges.end(); ++edge) {
        if ((*edge)->type() != (int)msdfgen::LinearSegment::EDGE_TYPE) {
            return Fail(detail, "the square came back with a curved edge");
        }
        const Point2* p = (*edge)->controlPoints();
        area += 0.5 * (p[0].x * p[1].y - p[0].y * p[1].x);
    }

    const double magnitude = std::fabs(area);
    if (std::fabs(magnitude - 16.0) > 1e-6) {
        return Fail(detail, "the square came back with area " +
                                std::to_string(magnitude));
    }
    if (!shape.validate()) {
        return Fail(detail, "the square's edges do not chain end to end");
    }

    detail = "libSkiaSharp answered: a 4x4 square, 4 linear edges, area 16";
    return true;
}

}  // namespace msdf
