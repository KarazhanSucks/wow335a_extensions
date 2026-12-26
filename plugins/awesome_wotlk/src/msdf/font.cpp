// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
#include "msdf/font.h"

#include <algorithm>
#include <ranges>

namespace msdf {

const std::vector<uint8_t>& MSDFFont::ZeroRow() {
    static const std::vector<uint8_t> row(static_cast<size_t>(kAtlasSize) * 4);
    return row;
}

const uint8_t* MSDFFont::AtlasPage::Pixels(
    int32_t mip, const AtlasTexture::Region& region, uint32_t& pitch) {
    if (mip != 0) { return nullptr; }
    if (upload != nullptr) {
        if (region != upload_rect) { return nullptr; }
        pitch = upload_pitch;
        return upload;
    }
    pitch = 0;
    return ZeroRow().data();
}

MSDFFont::MSDFFont(FT_Face face, const FT_Byte* font_data, FT_Long data_size)
    : font_data_(font_data), data_size_(data_size) {
    if (face == nullptr) { return; }

    const char* family = face->family_name != nullptr ? face->family_name : "Unknown";
    const char* style = face->style_name != nullptr ? face->style_name : "";
    if (MSDFCache::IsFontBlacklisted(family, style, font_data, static_cast<size_t>(data_size))) { return; }

    msdf_font_ = CreateMsdfHandle(font_data, data_size);
    if (msdf_font_ == nullptr) { return; }

    msdfgen::FontMetrics font_metrics{};
    if (!msdfgen::getFontMetrics(font_metrics, msdf_font_) || !(font_metrics.emSize > 0.0)) { return; }
    em_size_ = font_metrics.emSize;

    cache_ = std::make_unique<MSDFCache>(
        font_data, data_size, family, style, static_cast<uint32_t>(kSdfRenderSize), static_cast<uint32_t>(kSdfSpread));

    MSDFCache::FaceRecord record = cache_->GetFaceRecord();
    if (record.verdict == MSDFCache::FaceVerdict::eUnknown) {
        record = EvaluateFace(msdf_font_);
        cache_->SetFaceRecord(record);
    }
    face_metrics_ = record.metrics;

    is_valid_ = (allow_unsafe_fonts || record.verdict == MSDFCache::FaceVerdict::eCompatible) &&
        (!is_cjk || cache_->GetFaceRecord().pregen_complete);
    if (is_valid_) { glyph_pool_.reserve(kGlyphPoolReserve); }
}

MSDFFont::~MSDFFont() {
    glyph_pool_.clear();
    atlas_pages_.clear();
    cache_.reset();
    if (msdf_font_ != nullptr) {
        msdfgen::destroyFont(msdf_font_);
        msdf_font_ = nullptr;
    }
}

MSDFFont::AtlasPage* MSDFFont::GetAtlasPage(size_t index) const {
    if (index < atlas_pages_.size()) { return atlas_pages_[index].get(); }
    return nullptr;
}

const GlyphMetrics* MSDFFont::FindGlyph(uint32_t codepoint) const {
    const auto it = glyph_pool_.find(codepoint);
    return it != glyph_pool_.end() ? &it->second : nullptr;
}

const GlyphMetrics* MSDFFont::GetGlyph(uint32_t codepoint) {
    const auto pit = glyph_pool_.find(codepoint);
    if (pit != glyph_pool_.end()) { return &pit->second; }

    auto [it, inserted] = glyph_pool_.try_emplace(codepoint);
    GlyphMetrics& metrics = it->second;

    if (cache_->TryLoadGlyph(codepoint, metrics)) {
        const GlyphMetrics* placed = UploadGlyphToAtlas(metrics, codepoint);
        if (placed == nullptr) { glyph_pool_.erase(codepoint); }
        return placed;
    }

    GlyphMetricsToStore storage;
    if (!GenerateGlyphData(codepoint, storage)) {
        glyph_pool_.erase(it);
        return nullptr;
    }

    metrics.width = storage.width;
    metrics.height = storage.height;
    metrics.bitmap_left = storage.bitmap_left;
    metrics.bitmap_top = storage.bitmap_top;

    const GlyphMetrics* placed = &metrics;
    if (storage.width > 0 && storage.height > 0) {
        metrics.pixel_data = storage.owned_pixel_data.data();
        placed = UploadGlyphToAtlas(metrics, codepoint);
        if (placed == nullptr) {
            glyph_pool_.erase(codepoint);
            return nullptr;
        }
    }

    cache_->StoreGlyph(std::move(storage));

    return placed;
}

void MSDFFont::LoadGlyphs(std::span<const uint32_t> codepoints) {
    for (size_t first = 0; first < codepoints.size();) {
        const std::span<const uint32_t> run =
            codepoints.subspan(first, cache_->PrefetchBlock(codepoints.subspan(first)));
        for (const uint32_t codepoint : run) {
            GetGlyph(codepoint);
        }
        first += run.size();
    }
}

MSDFFont* MSDFFont::Get(FT_Face face) {
    const auto it = Handles().find(face);
    if (it != Handles().end() && it->second->IsValid()) { return it->second.get(); }
    return nullptr;
}

void MSDFFont::RegisterFace(FT_Face face, const FT_Byte* data, FT_Long size) {
    if (Handles().contains(face)) { return; }
    auto font = std::make_unique<MSDFFont>(face, data, size);
    if (font->msdf_font_ != nullptr) { Handles()[face] = std::move(font); }
}

void MSDFFont::UnregisterFace(FT_Face face) {
    Handles().erase(face);
}

void MSDFFont::ClearAllCache() {
    for (auto& handle : Handles() | std::views::values) {
        if (handle) {
            handle->glyph_pool_.clear();
            handle->atlas_pages_.clear();
            handle->oldest_page_ = 0;
            handle->eviction_count_++;
        }
    }
}

void MSDFFont::Shutdown() {
    Handles().clear();
}

bool MSDFFont::CreateAtlasPage() {
    auto page = std::make_unique<AtlasPage>(this, kAtlasGutter);
    page->texture = CreateAtlasTexture(kAtlasSize, kAtlasSize, page.get());
    if (page->texture == nullptr) { return false; }
    page->texture->MarkDirty();
    atlas_pages_.push_back(std::move(page));
    return true;
}

void MSDFFont::EvictPage(AtlasPage& page) {
    for (const uint32_t cp : page.codepoints) {
        glyph_pool_.erase(cp);
    }
    page.Clear();
    eviction_count_++;
}

GlyphMetrics* MSDFFont::UploadGlyphToAtlas(GlyphMetrics& metrics, uint32_t codepoint) {
    if (metrics.pixel_data == nullptr || metrics.width == 0 || metrics.height == 0) { return &metrics; }

    GlyphMetrics* placed = &metrics;
    int16_t page_index = -1;
    AtlasPage* target_page = nullptr;

    for (size_t i = 0; i < atlas_pages_.size(); ++i) {
        AtlasPage* page = atlas_pages_[i].get();
        if (page->next_x + metrics.width + kAtlasGutter <= kAtlasSize &&
            page->next_y + metrics.height + kAtlasGutter <= kAtlasSize) {
            page_index = static_cast<int16_t>(i);
            target_page = page;
            break;
        }
        const int next_y = static_cast<int>(page->next_y + page->row_height + kAtlasGutter);
        if (next_y + metrics.height + kAtlasGutter <= kAtlasSize) {
            page->next_x = kAtlasGutter;
            page->next_y = next_y;
            page->row_height = 0;
            page_index = static_cast<int16_t>(i);
            target_page = page;
            break;
        }
    }
    if (page_index == -1) {
        if (atlas_pages_.size() >= kMaxAtlasPages) {
            page_index = static_cast<int16_t>(oldest_page_);
            target_page = atlas_pages_[oldest_page_].get();

            EvictPage(*target_page);
            placed = &glyph_pool_.find(codepoint)->second;
            target_page->texture->MarkDirty();
            oldest_page_ = (oldest_page_ + 1) % kMaxAtlasPages;
        } else {
            if (!CreateAtlasPage()) { return nullptr; }
            page_index = static_cast<int16_t>(atlas_pages_.size() - 1);
            target_page = atlas_pages_.back().get();
        }
    }
    if (target_page->texture == nullptr) { return nullptr; }

    GlyphMetrics& glyph = *placed;
    if (target_page->texture->NeedsCreate()) { target_page->texture->MarkDirty(); }
    target_page->upload = glyph.pixel_data;
    target_page->upload_pitch = static_cast<uint32_t>(glyph.width) * 4;
    target_page->upload_rect = {
        .x0 = target_page->next_x,
        .y0 = target_page->next_y,
        .x1 = target_page->next_x + static_cast<int32_t>(glyph.width),
        .y1 = target_page->next_y + static_cast<int32_t>(glyph.height)
    };
    target_page->texture->MarkDirty({target_page->upload_rect});
    target_page->upload = nullptr;

    constexpr auto kAtlasSizeF = static_cast<float>(kAtlasSize);
    glyph.u0 = static_cast<float>(target_page->next_x) / kAtlasSizeF;
    glyph.v0 = static_cast<float>(target_page->next_y) / kAtlasSizeF;
    glyph.u1 = static_cast<float>(target_page->next_x + glyph.width) / kAtlasSizeF;
    glyph.v1 = static_cast<float>(target_page->next_y + glyph.height) / kAtlasSizeF;
    glyph.atlas_page_index = static_cast<uint16_t>(page_index);

    target_page->next_x += static_cast<int>(glyph.width + kAtlasGutter);
    target_page->row_height = std::max(target_page->row_height, static_cast<int>(glyph.height));
    target_page->codepoints.push_back(codepoint);

    return placed;
}

bool MSDFFont::GenerateGlyphData(uint32_t codepoint, GlyphMetricsToStore& out_storage) const {
    out_storage = {};
    out_storage.codepoint = codepoint;

    GlyphTile tile;
    if (!GenerateGlyphTile(msdf_font_, em_size_, codepoint, tile)) { return false; }

    out_storage.width = tile.width;
    out_storage.height = tile.height;
    out_storage.bitmap_left = tile.bitmap_left;
    out_storage.bitmap_top = tile.bitmap_top;
    out_storage.owned_pixel_data = std::move(tile.rgba);
    out_storage.data_size = static_cast<uint32_t>(out_storage.owned_pixel_data.size());
    return true;
}

msdfgen::FontHandle* MSDFFont::CreateMsdfHandle(const FT_Byte* data, FT_Long size) {
    return msdf_freetype == nullptr ? nullptr : msdfgen::loadFontData(msdf_freetype, data, size);
}

MSDFCache::FaceRecord MSDFFont::EvaluateFace(msdfgen::FontHandle* font) {
    return {
        .verdict = validator::IsFontMsdfCompatible(font) ? MSDFCache::FaceVerdict::eCompatible
                                                         : MSDFCache::FaceVerdict::eIncompatible,
        .metrics = validator::MeasureFace(font)
    };
}

MSDFFont::FontHandleMap& MSDFFont::Handles() {
    static FontHandleMap handles;
    return handles;
}

}  // namespace msdf
