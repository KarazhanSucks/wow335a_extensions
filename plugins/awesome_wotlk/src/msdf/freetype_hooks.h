// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
#pragma once

// The seam between the client's font system and the plugin's FreeType.
//
// `font_util::init` in upstream is the model: a detour on the one function
// that creates the client's FreeType library, and from inside it a table of
// detours on the entry points the engine calls.  The bodies are the
// upstream's, translated: `FT_New_Library` builds the plugin's library,
// `FT_Add_Default_Modules` is a no-op because `FT_Init_FreeType` already added
// them, `FT_New_Memory_Face` registers each face with `MSDFFont`, the mono load
// path renders the 1-bit bitmap itself, and `FT_Done_Library` tears the plugin's
// state down.  The remaining entry points forward to the plugin's own functions,
// which is what makes the swap a swap rather than a partial redirection.
//
// The detour is on `GxuFontInitialize`, not on the eleven entry points
// directly.  That is upstream's ordering (`freetype::init::viaDetour` is
// called from `font_util::init_hook`, after the FT hooks are attached), and it
// is the only ordering that cannot race: the table is installed at the top of
// the call that is about to create the library, so no thread can be inside
// FreeType when the eleven entries are overwritten, and no face can exist
// before the table is in place.  `Install` refuses outright when the client's
// library cell is already non-null -- in that process the hook is too late,
// and the client keeps its own FreeType rather than a mixture.
//
// One thing upstream has that this landing does not: `MSDFFaceSweep` is
// started and stopped from the library hooks.  That is item 10; there is
// nothing to start yet.

#include <string>

namespace freetypehooks {

// Install the `GxuFontInitialize` detour.  `detail` is filled in either way
// with the one line worth logging: what was installed, or the rule that
// refused.  Returns false when the plugin's FreeType will not be behind the
// client's font system this run.
bool Install(std::string& detail);

bool Installed();

}  // namespace freetypehooks
