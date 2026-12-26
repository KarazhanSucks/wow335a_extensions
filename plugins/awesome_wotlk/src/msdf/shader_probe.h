// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
#pragma once

#include <string>

namespace msdf {

// The startup probe for the shader half.  It does not create a shader -- the
// client hooks own the device and the compile step -- but it does hold the two
// HLSL sources and the state arithmetic in the shipped image, and it checks the
// register plan the shader and the texture binding have to agree on.  The
// bridge logs its answer at startup; the line is also what a live run looks for
// before the hooks land.
[[nodiscard]] bool ProbeShader(std::string& detail);

}  // namespace msdf
