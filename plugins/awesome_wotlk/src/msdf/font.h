// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
#pragma once

// One face's MSDF atlas: `awesome_wotlk/src/AwesomeWotlkLib/MSDFFont.h`,
// translated.
//
// An `MSDFFont` owns a face's msdfgen handle, its disk cache, up to four
// 2048x2048 atlas pages and the glyph pool that maps a codepoint to the tile
// it was given.  A glyph is looked up in the cache first; a miss renders it
// through `GenerateGlyphTile` (the plugin's `generateMsdf` plus the projection
// half of `generateGlyphData`), packs it into a page and stores it.
//
// Two structural differences from upstream:
//
//   * `CGxTexExt` and its `Source` become `msdf/atlas_texture.h`'s
//     `AtlasTexture` and `AtlasTextureSource`.  `AtlasPage` is still the
//     source: the seam passes the region being uploaded and the page answers
//     with the bytes it was about to upload, or the shared zero row.
//   * Upstream's `generateMsdf` and its projection arithmetic already
//     exist in `glyph_raster.h` as `GenerateGlyphTile`, which is that code
//     extracted and tested by `msdf_host`.  `GenerateGlyphData` composes it
//     rather than keeping a second copy of the renderer in this file.
//
// Everything that decides whether a face gets an atlas, where a glyph is
// packed, and when a page is evicted is upstream's.

#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <unordered_map>
#include <vector>

#include <ft2build.h>
#include FT_FREETYPE_H

#include "msdf/atlas_texture.h"
#include "msdf/cache.h"
#include "msdf/glyph_raster.h"
#include "msdf/msdf.h"
#include "msdf/msdf_utils.h"
#include "msdf/validator.h"

namespace msdf {

class MSDFFont {
    friend class MSDFCache;
    friend struct CacheTest;

    struct AtlasPage final : AtlasTextureSource {
        MSDFFont* owner;
        std::unique_ptr<AtlasTexture> texture;
        int next_x = 0;
        int next_y = 0;
        int row_height = 0;
        int gutter = 0;
        std::vector<uint32_t> codepoints;
        const uint8_t* upload = nullptr;
        uint32_t upload_pitch = 0;
        AtlasTexture::Region upload_rect;

        AtlasPage(MSDFFont* owner, int gutter) : owner(owner), next_x(gutter), next_y(gutter), gutter(gutter) {}

        ~AtlasPage() override = default;

        AtlasPage(const AtlasPage&) = delete;
        AtlasPage& operator=(const AtlasPage&) = delete;
        AtlasPage(AtlasPage&&) = delete;
        AtlasPage& operator=(AtlasPage&&) = delete;

        void Clear() {
            next_x = gutter;
            next_y = gutter;
            row_height = 0;
            codepoints.clear();
        }

        const uint8_t* Pixels(int32_t mip, const AtlasTexture::Region& region, uint32_t& pitch) override;

        void OnRecreate() override {
            owner->EvictPage(*this);
        }
    };

public:
    MSDFFont(FT_Face face, const FT_Byte* font_data, FT_Long data_size);
    ~MSDFFont();

    MSDFFont(const MSDFFont&) = delete;
    MSDFFont& operator=(const MSDFFont&) = delete;
    MSDFFont(MSDFFont&&) = delete;
    MSDFFont& operator=(MSDFFont&&) = delete;

    [[nodiscard]]
    bool IsValid() const {
        return is_valid_;
    }

    [[nodiscard]]
    AtlasPage* GetAtlasPage(size_t index) const;

    [[nodiscard]]
    size_t GetAtlasPageCount() const {
        return atlas_pages_.size();
    }

    [[nodiscard]]
    size_t GetAtlasEvictionCount() const {
        return eviction_count_;
    }

    [[nodiscard]]
    const validator::FaceMetrics& GetFaceMetrics() const {
        return face_metrics_;
    }

    [[nodiscard]]
    const GlyphMetrics* FindGlyph(uint32_t codepoint) const;
    const GlyphMetrics* GetGlyph(uint32_t codepoint);
    void LoadGlyphs(std::span<const uint32_t> codepoints);

    static MSDFFont* Get(FT_Face face);
    static void RegisterFace(FT_Face face, const FT_Byte* data, FT_Long size);
    static void UnregisterFace(FT_Face face);
    static void ClearAllCache();
    static void Shutdown();

    static constexpr size_t kGlyphPoolReserve = 4096;

private:
    bool CreateAtlasPage();
    void EvictPage(AtlasPage& page);
    GlyphMetrics* UploadGlyphToAtlas(GlyphMetrics& metrics, uint32_t codepoint);
    bool GenerateGlyphData(uint32_t codepoint, GlyphMetricsToStore& out_storage) const;

    static msdfgen::FontHandle* CreateMsdfHandle(const FT_Byte* data, FT_Long size);
    static MSDFCache::FaceRecord EvaluateFace(msdfgen::FontHandle* font);
    static const std::vector<uint8_t>& ZeroRow();

    msdfgen::FontHandle* msdf_font_ = nullptr;
    double em_size_ = 0.0;
    validator::FaceMetrics face_metrics_;
    bool is_valid_ = false;
    uint16_t oldest_page_ = 0;
    uint32_t eviction_count_ = 0;

    const FT_Byte* font_data_;
    FT_Long data_size_;

    std::unique_ptr<MSDFCache> cache_;
    std::vector<std::unique_ptr<AtlasPage>> atlas_pages_;

    std::unordered_map<uint32_t, GlyphMetrics> glyph_pool_;

    using FontHandleMap = std::unordered_map<FT_Face, std::unique_ptr<MSDFFont>>;

    static FontHandleMap& Handles();
};

}  // namespace msdf
