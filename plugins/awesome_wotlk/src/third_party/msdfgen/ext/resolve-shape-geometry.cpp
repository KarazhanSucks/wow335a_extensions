/*
 * msdfgen's Skia-backed geometry resolver, translated to SkiaSharp's C ABI.
 *
 * Source: awesome_wotlk's deps/msdfgen/ext/resolve-shape-geometry.cpp, pinned
 * with the upstream mono/skia tree at commit 5c58d724282c02c418f74edf2b07a065b42088bb.  The
 * algorithms, the traversal order and the pruning rule are upstream's;
 * the change is mechanical and confined to the Skia boundary:
 *
 *   SkPath / SkPathBuilder / SkPath::Iter   -> sk_path_t / sk_pathbuilder_t /
 *                                              sk_path_iterator_t
 *   Simplify(path, &path)                   -> sk_pathop_simplify(path, result),
 *                                              a separate output path
 *   detach() / the destructor               -> detach_path + explicit deletes
 *
 * SkiaSharp has no C++ headers, so the prototypes live in skia_c_api.h.  The
 * resource rules are the C API's: a builder and an iterator each have to be
 * deleted/destroyed explicitly, and detach_path leaves the builder alive.
 */
#include "resolve-shape-geometry.h"

#ifdef MSDFGEN_USE_SKIA

#include "skia_c_api.h"
#include "../core/arithmetics.hpp"
#include "../core/Vector2.hpp"
#include "../core/edge-segments.h"
#include "../core/Contour.h"

namespace msdfgen {

sk_point_t pointToSkiaPoint(Point2 p) {
    sk_point_t point;
    point.x = (float) p.x;
    point.y = (float) p.y;
    return point;
}

Point2 pointFromSkiaPoint(const sk_point_t p) {
    return Point2((double) p.x, (double) p.y);
}

// Upstream deliberately emits no Close verb.  A msdfgen contour's last
// edge already ends at the first edge's start, so the contour is closed
// geometrically; Skia's path ops treat a filled path's contours as closed
// either way.
void shapeToSkiaPath(sk_path_t *&skPath, const Shape &shape) {
    sk_pathbuilder_t *pathBuilder = sk_pathbuilder_new();
    if (!pathBuilder) {
        skPath = NULL;
        return;
    }
    for (std::vector<Contour>::const_iterator contour = shape.contours.begin(); contour != shape.contours.end(); ++contour) {
        if (!contour->edges.empty()) {
            const EdgeSegment *edge = contour->edges.back();
            const sk_point_t start = pointToSkiaPoint(*edge->controlPoints());
            sk_pathbuilder_move_to(pathBuilder, start.x, start.y);
            for (std::vector<EdgeHolder>::const_iterator nextEdge = contour->edges.begin(); nextEdge != contour->edges.end(); edge = *nextEdge++) {
                const Point2 *p = edge->controlPoints();
                switch (edge->type()) {
                    case (int) LinearSegment::EDGE_TYPE:
                        {
                            const sk_point_t end = pointToSkiaPoint(p[1]);
                            sk_pathbuilder_line_to(pathBuilder, end.x, end.y);
                        }
                        break;
                    case (int) QuadraticSegment::EDGE_TYPE:
                        {
                            const sk_point_t control = pointToSkiaPoint(p[1]);
                            const sk_point_t end = pointToSkiaPoint(p[2]);
                            sk_pathbuilder_quad_to(pathBuilder, control.x, control.y, end.x, end.y);
                        }
                        break;
                    case (int) CubicSegment::EDGE_TYPE:
                        {
                            const sk_point_t control1 = pointToSkiaPoint(p[1]);
                            const sk_point_t control2 = pointToSkiaPoint(p[2]);
                            const sk_point_t end = pointToSkiaPoint(p[3]);
                            sk_pathbuilder_cubic_to(pathBuilder, control1.x, control1.y, control2.x, control2.y, end.x, end.y);
                        }
                        break;
                }
            }
        }
    }
    skPath = sk_pathbuilder_detach_path(pathBuilder);
    sk_pathbuilder_delete(pathBuilder);
}

void shapeFromSkiaPath(Shape &shape, sk_path_t *skPath) {
    shape.contours.clear();
    Contour *contour = &shape.addContour();
    sk_path_iterator_t *pathIterator = sk_path_create_iter(skPath, 1);
    if (!pathIterator) {
        shape.contours.pop_back();
        return;
    }
    sk_point_t edgePoints[4];
    for (sk_path_verb_t op; (op = sk_path_iter_next(pathIterator, edgePoints)) != DONE_SK_PATH_VERB;) {
        switch (op) {
            case MOVE_SK_PATH_VERB:
                if (!contour->edges.empty())
                    contour = &shape.addContour();
                break;
            case LINE_SK_PATH_VERB:
                contour->addEdge(EdgeHolder(pointFromSkiaPoint(edgePoints[0]), pointFromSkiaPoint(edgePoints[1])));
                break;
            case QUAD_SK_PATH_VERB:
                contour->addEdge(EdgeHolder(pointFromSkiaPoint(edgePoints[0]), pointFromSkiaPoint(edgePoints[1]), pointFromSkiaPoint(edgePoints[2])));
                break;
            case CUBIC_SK_PATH_VERB:
                contour->addEdge(EdgeHolder(pointFromSkiaPoint(edgePoints[0]), pointFromSkiaPoint(edgePoints[1]), pointFromSkiaPoint(edgePoints[2]), pointFromSkiaPoint(edgePoints[3])));
                break;
            case CONIC_SK_PATH_VERB:
                {
                    sk_point_t quadPoints[5];
                    sk_path_convert_conic_to_quads(&edgePoints[0], &edgePoints[1], &edgePoints[2], sk_path_iter_conic_weight(pathIterator), quadPoints, 1);
                    contour->addEdge(EdgeHolder(pointFromSkiaPoint(quadPoints[0]), pointFromSkiaPoint(quadPoints[1]), pointFromSkiaPoint(quadPoints[2])));
                    contour->addEdge(EdgeHolder(pointFromSkiaPoint(quadPoints[2]), pointFromSkiaPoint(quadPoints[3]), pointFromSkiaPoint(quadPoints[4])));
                }
                break;
            case CLOSE_SK_PATH_VERB:
            case DONE_SK_PATH_VERB:
                break;
        }
    }
    sk_path_iter_destroy(pathIterator);
    if (contour->edges.empty())
        shape.contours.pop_back();
}

static void pruneCrossedQuadrilaterals(Shape &shape) {
    int n = 0;
    for (int i = 0; i < (int) shape.contours.size(); ++i) {
        Contour &contour = shape.contours[i];
        if (
            contour.edges.size() == 4 &&
            contour.edges[0]->type() == (int) LinearSegment::EDGE_TYPE &&
            contour.edges[1]->type() == (int) LinearSegment::EDGE_TYPE &&
            contour.edges[2]->type() == (int) LinearSegment::EDGE_TYPE &&
            contour.edges[3]->type() == (int) LinearSegment::EDGE_TYPE && (
                sign(crossProduct(contour.edges[0]->direction(1), contour.edges[1]->direction(0)))+
                sign(crossProduct(contour.edges[1]->direction(1), contour.edges[2]->direction(0)))+
                sign(crossProduct(contour.edges[2]->direction(1), contour.edges[3]->direction(0)))+
                sign(crossProduct(contour.edges[3]->direction(1), contour.edges[0]->direction(0)))
            ) == 0
        ) {
            contour.edges.clear();
        } else {
            if (i != n) {
                #ifdef MSDFGEN_USE_CPP11
                    shape.contours[n] = (Contour &&) contour;
                #else
                    shape.contours[n] = contour;
                #endif
            }
            ++n;
        }
    }
    shape.contours.resize(n);
}

bool resolveShapeGeometry(Shape &shape) {
    sk_path_t *skPath = NULL;
    shape.normalize();
    shapeToSkiaPath(skPath, shape);
    if (!skPath)
        return false;
    // The one deliberate difference from upstream: the C API has no
    // in-place form, so the answer lands in a second path and the input is
    // released once Simplify has returned.  If Simplify refuses, both paths
    // are released and the shape keeps the normalized form upstream
    // leaves behind on that arm.
    sk_path_t *simplified = sk_path_new();
    if (!simplified) {
        sk_path_delete(skPath);
        return false;
    }
    if (!sk_pathop_simplify(skPath, simplified)) {
        sk_path_delete(skPath);
        sk_path_delete(simplified);
        return false;
    }
    sk_path_delete(skPath);
    // Skia's AsWinding doesn't seem to work for unknown reasons
    shapeFromSkiaPath(shape, simplified);
    sk_path_delete(simplified);
    // In some rare cases, Skia produces tiny residual crossed quadrilateral contours, which are not valid geometry, so they must be removed.
    pruneCrossedQuadrilaterals(shape);
    shape.orientContours();
    return true;
}

}

#endif
