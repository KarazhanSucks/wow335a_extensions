#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-WTFPL-plus
#
# Build FreeType 2.14.3 as a static library for the awesome_wotlk plugin.
#
#     bash plugins/awesome_wotlk/tools/build_freetype.sh
#
# Output: build/freetype/libfreetype.a.  The plugin Makefile calls this, so a
# normal plugin build does not have to remember to.
#
# This is the "compile FreeType with your own build tool" recipe from
# `docs/INSTALL.ANY`, not a replacement build system: every source below is one
# of FreeType's aggregate translation units, which #include the rest of their
# directory.  The module list is the plugin's own `src/msdf/freetype_modules.h`,
# passed through FreeType's supported FT_CONFIG_MODULES_H override, so the
# vendored tree itself is untouched.
#
# Only the directories needed by those modules are vendored; see
# deps/freetype-2.14.3/README.md for the list and for the provenance.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ft="$here/deps/freetype-2.14.3"
out_dir="$here/build/freetype"
obj_dir="$out_dir/obj"
lib="$out_dir/libfreetype.a"

CC="${CC:-x86_64-w64-mingw32-gcc}"
AR="${AR:-x86_64-w64-mingw32-ar}"
if ! command -v "$CC" >/dev/null 2>&1; then
    echo "error: $CC not found (install a 64-bit MinGW-w64 toolchain)" >&2
    exit 1
fi

# The single-object sources from docs/INSTALL.ANY, cut to the modules in
# src/msdf/freetype_modules.h:
#
#   base      the library proper, plus bbox, bitmap, glyph and MM helpers
#   drivers   TrueType and CFF/OpenType, with sfnt, psnames, psaux, pshinter
#   hinting   autofit (and TrueType's own interpreter, compiled into sfnt)
#   raster    smooth and monochrome, for the client-side glyph bitmaps
#
# ftdebug.c emits nothing without FT_DEBUG_LEVEL_*, but ftinit.c calls into
# it unconditionally, so it is required even in a release build.
sources=(
    src/base/ftsystem.c
    src/base/ftinit.c
    src/base/ftdebug.c
    src/base/ftbase.c
    src/base/ftbbox.c
    src/base/ftbitmap.c
    src/base/ftglyph.c
    src/base/ftmm.c
    src/sfnt/sfnt.c
    src/truetype/truetype.c
    src/cff/cff.c
    src/psnames/psnames.c
    src/psaux/psaux.c
    src/pshinter/pshinter.c
    src/autofit/autofit.c
    src/smooth/smooth.c
    src/raster/raster.c
    # sfnt.c calls FT_Gzip_Uncompress for the compressed SVG table even when
    # the SVG module is not compiled in, so the bundled zlib's entry point is
    # required at link time.  The upstream build disables external zlib, not
    # gzip: this is FreeType's own copy.
    src/gzip/ftgzip.c
)

cflags=(
    -O2
    -m64
    -ffunction-sections
    -fdata-sections
    -DFT2_BUILD_LIBRARY
    -D_WIN32_WINNT=0x0601
    -DUNICODE -D_UNICODE
    -I"$ft/include"
    -I"$here/src"
    # Angle brackets because FreeType includes this macro as a header name;
    # the -I above is what lets it resolve.
    -DFT_CONFIG_MODULES_H="<msdf/freetype_modules.h>"
)

# The library is a build product, not a checked-in binary: a fresh clone has no
# build/ directory and this script is the only way it appears.  Incremental
# rebuilds compare against every source and header, not just the .c files,
# because FreeType compiles a great deal of code by #include.
if [[ -f "$lib" ]] && [[ -z "$(find "$ft/src" "$ft/include" \
        "$here/src/msdf/freetype_modules.h" -newer "$lib" -print -quit)" ]]; then
    printf '  --  build/freetype/libfreetype.a is up to date\n'
    exit 0
fi

rm -rf "$obj_dir"
mkdir -p "$obj_dir"

objects=()
for src in "${sources[@]}"; do
    obj="$obj_dir/$(basename "${src%.c}").o"
    echo "  CC  deps/freetype-2.14.3/$src"
    "$CC" "${cflags[@]}" -c "$ft/$src" -o "$obj"
    objects+=("$obj")
done

rm -f "$lib"
"$AR" rcs "$lib" "${objects[@]}"
printf '  ok  build/freetype/libfreetype.a (%s bytes)\n' "$(stat -c%s "$lib")"
