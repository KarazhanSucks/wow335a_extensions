// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// The shipped plugin's one caller of the MSDF geometry resolver.
//
// `third_party/msdfgen/ext/resolve-shape-geometry.cpp` is compiled into
// `awesome_wotlk.dll` and imports `libSkiaSharp.dll`.  Nothing in the plugin
// asks it for a glyph yet -- MSDF rendering is still unported -- so without a
// caller the link would be a lie in both directions: `--gc-sections` would
// drop the unreferenced object and its import with it, and no run would prove
// that the DLL beside the plugin is the Skia the resolver was translated
// against.
//
// The probe resolves a fixed 4x4 square, the simplest fixture the host also
// uses, and returns whether Skia answered with one linear contour of area 16.
// `detail` receives a line for the log either way.  It reads no client state
// and is called once from `ModuleInitialize`, before the bridge resolves a
// single signature.
#pragma once

#include <string>

namespace msdf {

bool ProbeSkia(std::string& detail);

}  // namespace msdf
