// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
#pragma once

// The seam between the atlas and the client's texture layer.
//
// Upstream's `MSDFFont::AtlasPage` is a `CGxTexExt::Source`: the client's
// texture class asks it for pixels whenever a dirty region is about to be
// uploaded, and calls `onRecreate` when a device reset has dropped its d3d
// texture.  This plugin does not have CGxTex yet, so the two directions of that
// conversation are named here and the D3D landing supplies the client side.
//
// The contract, one call at a time:
//
//   * `MarkDirty(region)` means "upload whatever `Pixels(0, region)` returns
//     for exactly this region".  The implementation copies the rows before it
//     returns, or not at all: the page clears its upload pointer as soon as
//     `MarkDirty` returns, exactly as upstream does, so those pixels are
//     valid only for the duration of the call.
//   * `MarkDirty()` with no region is the whole surface: creation, or a full
//     re-upload after a reset.  `Pixels` then returns the shared zero row with
//     pitch 0, which is how upstream paints a fresh page.
//   * `NeedsCreate()` is upstream's `needs_create_`: a page whose d3d
//     texture has not been realized has to be given a full dirty before the
//     glyph region, or the creation would not happen.
//   * `OnRecreate()` is called by the implementation after a device reset has
//     destroyed the d3d texture; the page evicts its glyphs because the texels
//     are gone.
//
// With no factory installed, `CreateAtlasTexture` returns nullptr and
// `MSDFFont::GetGlyph` refuses every glyph.  That is deliberate: the DLL ships
// the atlas compiled and tested, and the D3D landing is what installs a real
// factory.

#include <cstdint>
#include <memory>

namespace msdf {

class AtlasTexture {
public:
    struct Region {
        int32_t x0 = 0;
        int32_t y0 = 0;
        int32_t x1 = 0;
        int32_t y1 = 0;

        friend bool operator==(const Region& a, const Region& b) {
            return a.x0 == b.x0 && a.y0 == b.y0 && a.x1 == b.x1 && a.y1 == b.y1;
        }

        friend bool operator!=(const Region& a, const Region& b) {
            return !(a == b);
        }
    };

    AtlasTexture() = default;
    virtual ~AtlasTexture() = default;

    AtlasTexture(const AtlasTexture&) = delete;
    AtlasTexture& operator=(const AtlasTexture&) = delete;
    AtlasTexture(AtlasTexture&&) = delete;
    AtlasTexture& operator=(AtlasTexture&&) = delete;

    // Whole surface: the creation upload.
    virtual void MarkDirty() = 0;
    virtual void MarkDirty(const Region& region) = 0;

    [[nodiscard]]
    virtual bool NeedsCreate() const = 0;
};

class AtlasTextureSource {
public:
    AtlasTextureSource() = default;
    virtual ~AtlasTextureSource() = default;

    AtlasTextureSource(const AtlasTextureSource&) = delete;
    AtlasTextureSource& operator=(const AtlasTextureSource&) = delete;
    AtlasTextureSource(AtlasTextureSource&&) = delete;
    AtlasTextureSource& operator=(AtlasTextureSource&&) = delete;

    // Pixels for `region` at `mip`, with the byte stride of a row in `pitch`.
    // nullptr when the source has nothing pending for that region; pitch 0 for
    // the shared zero row.
    virtual const uint8_t* Pixels(int32_t mip, const AtlasTexture::Region& region, uint32_t& pitch) = 0;

    // The texture was dropped by a device reset; its contents are gone.
    virtual void OnRecreate() = 0;
};

using AtlasTextureFactory =
    std::unique_ptr<AtlasTexture> (*)(int32_t width, int32_t height, AtlasTextureSource* source);

namespace detail {
inline AtlasTextureFactory atlas_texture_factory = nullptr;
}  // namespace detail

inline void SetAtlasTextureFactory(AtlasTextureFactory factory) {
    detail::atlas_texture_factory = factory;
}

[[nodiscard]]
inline std::unique_ptr<AtlasTexture> CreateAtlasTexture(int32_t width, int32_t height, AtlasTextureSource* source) {
    return detail::atlas_texture_factory == nullptr ? nullptr : detail::atlas_texture_factory(width, height, source);
}

}  // namespace msdf
