// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
#pragma once

#include <string>

namespace msdf {

// Generates one MSDF tile from a shape built in code, at the top of
// ModuleInitialize, and returns a one-line description of what it measured.
//
// Two jobs, both the same shape as `msdf::ProbeSkia`:
//
//   * It is the only caller of the msdfgen renderer in the shipped DLL.  The
//     link uses `-Wl,--gc-sections`, so passing `glyph_raster.cpp` and the
//     generator objects to the link is not enough -- unreferenced sections,
//     and with them the code they would have pulled in, are dropped.  This
//     call is what makes the renderer part of the deliverable rather than a
//     pile of objects that were compiled and forgotten.
//   * It checks the generator at run time, in the process that will use it:
//     the square's four edges survive into the shape, the SDF centre says
//     "inside", the SDF corner says "outside", and the R/G/B channels disagree
//     somewhere -- which a single-channel field cannot do.
//
// It initializes the plugin's own static FreeType and checks its version, so the
// library and its module table are part of the deliverable rather than objects
// the linker was free to drop.  It creates no face and loads no font: the
// client has not opened one yet at this point, and the full font-to-tile path
// is `msdf_host`'s subject.  It does not touch Skia at all.
bool ProbeGenerator(std::string& detail);

}  // namespace msdf
