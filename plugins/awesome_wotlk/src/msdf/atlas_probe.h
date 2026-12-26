// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
#pragma once

// The atlas layer's one caller in the shipped plugin, until the client hooks
// land.
//
// The atlas is compiled into the DLL because it is the layer the next landing
// (the D3D texture and the client's FreeType hooks) sits on, but nothing in
// the client calls it yet, and `--gc-sections` drops every section it cannot
// reach.  This probe is that reachability: it constructs an `MSDFFont` with a
// null face (which the constructor refuses before touching anything), and
// holds the addresses of the entry points the hooks will call, so the linker
// keeps the glyph path -- `GetGlyph`, the cache read and write, the manager's
// mappings -- in the binary it produced.
//
// It also says in `awesome_wotlk_64.log` what state the atlas is in at startup: no
// face has been registered and no texture factory is installed, so every
// `GetGlyph` would refuse.  That is the deliberate pre-hook state, not a
// failure; the probe only fails if a null face is accepted.

#include <string>

namespace msdf {

bool ProbeAtlas(std::string& detail);

}  // namespace msdf
