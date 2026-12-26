# FreeType 2.14.3 — the vendored TrueType engine behind the MSDF glyphs

This directory is a **subset of FreeType 2.14.3**, compiled into the plugin as
a static library. There is no DLL. The tree is vendored source, not a binary.

| | |
| --- | --- |
| release | FreeType 2.14.3 (`FREETYPE_MAJOR/MINOR/PATCH` in `include/freetype/freetype.h`) |
| source | the FreeType 2.14.3 release, with the directories listed below |
| extra files | `FTL.TXT` and `GPLv2.TXT`, copied from the release's `docs/` |
| license | FreeType License, or GPLv2 at the recipient's choice; see `FTL.TXT`, `GPLv2.TXT`, `LICENSE.TXT` |

## What is here, and what is not

Only the directories the plugin's module list needs are present:

```
include/          the public headers, plus FreeType's own configuration headers
src/base          the library proper, bbox, bitmap, glyph, MM and debug support
src/sfnt          the sfnt container, TrueType bytecode interpreter and tables
src/truetype      the TrueType driver
src/cff           the CFF/OpenType driver
src/psnames       Adobe glyph names
src/psaux         PostScript hints and charstrings, shared by CFF
src/pshinter      PostScript hinting
src/autofit       the automatic hinter
src/smooth        the anti-aliased rasterizer
src/raster        the monochrome rasterizer
src/gzip          FreeType's bundled zlib entry point (see below)
```

The release's build systems (`CMakeLists.txt`, `configure`, `meson.build`,
`builds/`, `modules.cfg`), its documentation, its tests and the drivers this
plugin does not compile (BDF, PCF, Type 1, CID, Windows FNT, SVG, bzip2, …)
are deliberately absent. The build disables zlib, PNG, bzip2, Brotli and
HarfBuzz, and the plugin compiles the same set of drivers through its own
module list. `src/dlg` is absent because the `dlg` error-logging macro is
guarded to debug builds and this plugin does not define `FT_DEBUG_LEVEL_ERROR`.

`src/gzip` is present even though external zlib is disabled. `src/sfnt/sfnt.c`
calls `FT_Gzip_Uncompress` for a compressed SVG table whether or not the SVG
module is compiled in, so the symbol has to exist at link time. Disabling
external zlib means "do not use an external zlib", not "no gzip"; this is
FreeType's own copy, compiled from `src/gzip/ftgzip.c`.

## How it is built

`tools/build_freetype.sh` is the whole build system: it compiles FreeType's
eighteen aggregate translation units (the recipe in `docs/INSTALL.ANY`) with
the 64-bit MinGW-w64 compiler and archives them as `build/freetype/libfreetype.a`.
The plugin Makefile calls it before the plugin's own sources, and the plugin
links the archive with `--gc-sections`.

The module list is **not** the vendored `include/freetype/config/ftmodule.h`.
It is `src/msdf/freetype_modules.h`, passed through FreeType's supported
`FT_CONFIG_MODULES_H` override:

```
autofit, truetype, cff, psaux, psnames, pshinter, sfnt,
smooth and monochrome rasterizers
```

The vendored tree has no local edits to `ftmodule.h` or anywhere else.

## Why 2.14.3, and not the client's FreeType

The client embeds FreeType 2.0. Its API predates the MSDF generator's use of
`FT_Get_Advance` and the modern face-loading path, and its ABI is not the one
msdfgen's importer was written against. The plugin compiles 2.14.3 from source
so there is exactly one FreeType in the process.
