// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
#include "msdf/atlas_probe.h"

#include <cstdint>
#include <format>
#include <span>

#include "msdf/atlas_texture.h"
#include "msdf/atlas_texture_d3d9.h"
#include "msdf/font.h"
#include "msdf/msdf.h"

namespace msdf {

namespace {

// Taking these addresses is the point of the function below: a function whose
// address appears in a kept section is a function GNU ld keeps.  The glyph
// path is reached from `GetGlyph`; the face map and the shutdown path are the
// other doors the hooks will use.  `LoadGlyphs` pulls the cache's prefetch
// path as well.
using GetGlyphFn = const GlyphMetrics* (MSDFFont::*)(uint32_t);
using FindGlyphFn = const GlyphMetrics* (MSDFFont::*)(uint32_t) const;
using LoadGlyphsFn = void (MSDFFont::*)(std::span<const uint32_t>);
using RegisterFaceFn = void (*)(FT_Face, const FT_Byte*, FT_Long);
using UnregisterFaceFn = void (*)(FT_Face);
using ClearAllCacheFn = void (*)();
using ShutdownFn = void (*)();
using CreateTextureFn = std::unique_ptr<AtlasTexture> (*)(int32_t, int32_t, AtlasTextureSource*);
using InstallD3dTextureFn = bool (*)(IDirect3DDevice9*);
using UninstallD3dTextureFn = void (*)();
using D3dTextureInstalledFn = bool (*)();

struct KeptEntryPoints {
    GetGlyphFn get_glyph;
    FindGlyphFn find_glyph;
    LoadGlyphsFn load_glyphs;
    RegisterFaceFn register_face;
    UnregisterFaceFn unregister_face;
    ClearAllCacheFn clear_all_cache;
    ShutdownFn shutdown;
    CreateTextureFn create_texture;
    InstallD3dTextureFn install_d3d_texture;
    UninstallD3dTextureFn uninstall_d3d_texture;
    D3dTextureInstalledFn d3d_texture_installed;
};

constexpr KeptEntryPoints kKeptEntryPoints{
    .get_glyph = &MSDFFont::GetGlyph,
    .find_glyph = &MSDFFont::FindGlyph,
    .load_glyphs = &MSDFFont::LoadGlyphs,
    .register_face = &MSDFFont::RegisterFace,
    .unregister_face = &MSDFFont::UnregisterFace,
    .clear_all_cache = &MSDFFont::ClearAllCache,
    .shutdown = &MSDFFont::Shutdown,
    .create_texture = &CreateAtlasTexture,
    .install_d3d_texture = &InstallD3dAtlasTextureFactory,
    .uninstall_d3d_texture = &UninstallD3dAtlasTextureFactory,
    .d3d_texture_installed = &D3dAtlasTextureFactoryInstalled,
};

}  // namespace

bool ProbeAtlas(std::string& detail) {
    // `kKeptEntryPoints` is constexpr, so it emits nothing by itself.  Naming
    // it through a volatile read inside a function the bridge calls is what
    // puts the relocations in a section the linker cannot drop.
    static const volatile auto* const kept = &kKeptEntryPoints;
    static_cast<void>(kept);

    MSDFFont refused(nullptr, nullptr, 0);
    if (refused.IsValid()) {
        detail = "a null face was accepted by the atlas";
        return false;
    }
    if (refused.GetAtlasPageCount() != 0) {
        detail = "a refused face still created an atlas page";
        return false;
    }

    detail = std::format(
        "atlas linked ({}x{}, {} pages, batch reserve {}); no face registered, no texture factory",
        kAtlasSize, kAtlasSize, kMaxAtlasPages, MSDFFont::kGlyphPoolReserve);
    return true;
}

}  // namespace msdf
