/*
 * The slice of SkiaSharp's C ABI that resolve-shape-geometry.cpp calls.
 *
 * SkiaSharp 4.154.0 (Skia m154) ships one self-contained Windows x64 DLL and
 * exports a flat C API instead of C++ classes.  These declarations are
 * transcribed from the mono/skia submodule that SkiaSharp v4.154.0 pins,
 * commit 993e88f35c9d107669824cf5575c002964e4b087, files:
 *
 *     include/c/sk_types.h        sk_point_t, sk_path_verb_t
 *     include/c/sk_path.h         sk_path_*, sk_pathop_simplify
 *     include/c/sk_pathbuilder.h  sk_pathbuilder_*
 *
 * Only what the resolver calls is here.  Upstream Skia does not ship the C
 * headers at all -- they live in the mono/skia fork -- and the SkiaSharp
 * NuGet package ships the DLL without headers, so the prototypes are written
 * down once, here, and checked against the binary's own export table at
 * startup by src/msdf/skia_probe.cpp.
 *
 * Ownership: every object is created by a *_new/_create call and freed by its
 * matching delete/destroy call.  sk_pathbuilder_detach_path() hands over a new
 * path and leaves the builder alive, so the builder still has to be deleted.
 */
#ifndef MSDFGEN_SKIA_C_API_H
#define MSDFGEN_SKIA_C_API_H

#ifndef __cplusplus
#include <stdbool.h>
#endif

#ifdef __cplusplus
extern "C" {
#endif

typedef struct sk_pathbuilder_t sk_pathbuilder_t;
typedef struct sk_path_t sk_path_t;
typedef struct sk_path_iterator_t sk_path_iterator_t;

typedef struct sk_point_t {
    float x;
    float y;
} sk_point_t;

/* SkPath::Verb's order, which the C enum preserves. */
typedef enum sk_path_verb_t {
    MOVE_SK_PATH_VERB = 0,
    LINE_SK_PATH_VERB,
    QUAD_SK_PATH_VERB,
    CONIC_SK_PATH_VERB,
    CUBIC_SK_PATH_VERB,
    CLOSE_SK_PATH_VERB,
    DONE_SK_PATH_VERB
} sk_path_verb_t;

sk_pathbuilder_t *sk_pathbuilder_new(void);
void sk_pathbuilder_delete(sk_pathbuilder_t *builder);
void sk_pathbuilder_move_to(sk_pathbuilder_t *builder, float x, float y);
void sk_pathbuilder_line_to(sk_pathbuilder_t *builder, float x, float y);
void sk_pathbuilder_quad_to(sk_pathbuilder_t *builder, float x0, float y0,
                            float x1, float y1);
void sk_pathbuilder_cubic_to(sk_pathbuilder_t *builder, float x0, float y0,
                             float x1, float y1, float x2, float y2);
sk_path_t *sk_pathbuilder_detach_path(sk_pathbuilder_t *builder);

sk_path_t *sk_path_new(void);
void sk_path_delete(sk_path_t *path);

sk_path_iterator_t *sk_path_create_iter(sk_path_t *path, int forceClose);
sk_path_verb_t sk_path_iter_next(sk_path_iterator_t *iterator,
                                 sk_point_t points[4]);
float sk_path_iter_conic_weight(sk_path_iterator_t *iterator);
void sk_path_iter_destroy(sk_path_iterator_t *iterator);

int sk_path_convert_conic_to_quads(const sk_point_t *p0, const sk_point_t *p1,
                                   const sk_point_t *p2, float w,
                                   sk_point_t *points, int pow2);

/* Simplifies `path` into `result`, which is a separate path: the C wrapper
 * takes input and output as two arguments, where the C++ header allowed
 * Simplify(path, &path).  Returns false when the operation did not complete. */
bool sk_pathop_simplify(const sk_path_t *path, sk_path_t *result);

#ifdef __cplusplus
}
#endif

#endif
