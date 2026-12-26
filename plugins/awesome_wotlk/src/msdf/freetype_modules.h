// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
/*
 * The FreeType modules this plugin compiles in.
 *
 * FreeType's own `include/freetype/config/ftmodule.h` registers every driver,
 * including BDF, PCF, Type 1, Type 42, PFR, the Windows FNT reader and the SVG
 * and SDF rasterizers.  None of those can appear in a World of Warcraft font
 * directory, and each one is a parser for input the plugin never hands it.
 * This list is the same list cut down to the two formats the client can load,
 * plus the modules those two need (and the two rasterizers, because the
 * eventual client hooks render a glyph as well as read its outline).
 *
 * It is passed on the compiler command line as
 *
 *     -DFT_CONFIG_MODULES_H='<msdf/freetype_modules.h>'
 *
 * so the vendored FreeType tree is byte-identical to the release it came from;
 * `deps/freetype-2.14.3/README.md` says why that matters.  The order is the
 * order FreeType tests formats in, copied from `ftmodule.h`.
 */

FT_USE_MODULE( FT_Module_Class, autofit_module_class )
FT_USE_MODULE( FT_Driver_ClassRec, tt_driver_class )
FT_USE_MODULE( FT_Driver_ClassRec, cff_driver_class )
FT_USE_MODULE( FT_Module_Class, psaux_module_class )
FT_USE_MODULE( FT_Module_Class, psnames_module_class )
FT_USE_MODULE( FT_Module_Class, pshinter_module_class )
FT_USE_MODULE( FT_Module_Class, sfnt_module_class )
FT_USE_MODULE( FT_Renderer_Class, ft_smooth_renderer_class )
FT_USE_MODULE( FT_Renderer_Class, ft_raster1_renderer_class )
