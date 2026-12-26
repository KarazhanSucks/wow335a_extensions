// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
#pragma once

// The on-disk atlas cache: `awesome_wotlk/src/AwesomeWotlkLib/MSDFCache.h`,
// translated.
//
// A face's glyphs are cached as 512-codepoint blocks, each a header, a sorted
// entry table, a hash table and the RGBA payloads, plus a manifest that maps
// codepoint to block and records the face's verdict, metrics and pregen state.
// Writes go through a temporary file and a journal, and every file is guarded
// by a `LockFileEx` lock, because a pregen process and the client can be
// writing the same cache at the same time.
//
// Two things differ from upstream and only two:
//
//   * `client::getGameLocale()` becomes `CacheLocale()`.  The locale is part
//     of the path because the same face needs different glyph sets per client
//     language; the client-hook landing calls `SetCacheLocale` with the
//     client's answer, and until then the default is the locale this project's
//     client runs in.
//   * ankerl's dense maps become `std::unordered_map`.  The iteration order is
//     not observable in any file -- the block's entries are sorted by codepoint
//     before they are written, and the manifest's entry table is written in map
//     order and read back as a map, so a reader that compares it as a set (the
//     host does) gets the same answer from either container.
//
// The file formats are byte-for-byte upstream's: same magic numbers, same
// cache version, same 64-byte records.  `the host tests` parses
// what this writes and checks the fields and the payload against the glyph the
// renderer produced.

#include <cstddef>
#include <cstdint>
#include <deque>
#include <filesystem>
#include <functional>
#include <span>
#include <string>
#include <unordered_map>
#include <vector>

#include <ft2build.h>
#include FT_FREETYPE_H

#include "msdf/msdf.h"
#include "msdf/msdf_utils.h"
#include "msdf/validator.h"

namespace msdf {

class MSDFManager;
class MSDFFont;
struct CacheTest;

class MSDFCache {
    static constexpr uint32_t kInvalidId = 0xFFFFFFFF;

    struct BlockKey {
        uint32_t font_id;
        uint32_t block_id;

        BlockKey() : font_id(kInvalidId), block_id(kInvalidId) {}

        BlockKey(uint32_t font, uint32_t block) : font_id(font), block_id(block) {}

        bool operator==(const BlockKey& other) const {
            return font_id == other.font_id && block_id == other.block_id;
        }

        [[nodiscard]]
        uint64_t pack() const {
            return (static_cast<uint64_t>(font_id) << 32) | block_id;
        }
    };

    friend class MSDFFont;
    friend class MSDFManager;
    friend struct CacheTest;
    friend struct std::hash<BlockKey>;

public:
    MSDFCache(const FT_Byte* font_data, FT_Long data_size, const char* family_name, const char* style_name,
        uint32_t sdf_render_size, uint32_t sdf_spread);
    ~MSDFCache();

    MSDFCache(const MSDFCache&) = delete;
    MSDFCache& operator=(const MSDFCache&) = delete;
    MSDFCache(MSDFCache&&) = delete;
    MSDFCache& operator=(MSDFCache&&) = delete;

    enum class FaceVerdict : uint32_t { eUnknown, eCompatible, eIncompatible };

    struct FaceRecord {
        FaceVerdict verdict = FaceVerdict::eUnknown;
        validator::FaceMetrics metrics;
        bool pregen_complete = false;
    };

private:
    static constexpr auto* kCacheDir = "Cache_AwesomeWotLK";
    static constexpr auto* kManifestFile = "manifest.dat";
    static constexpr auto* kManifestLockFile = "manifest.lock";
    static constexpr auto* kManifestJournalFile = "manifest.jrn";
    static constexpr uint32_t kCacheVersion = 3;
    static constexpr uint32_t kBlockMagic = 0x4D534442;
    static constexpr uint32_t kManifestMagic = 0x4D534D46;
    static constexpr uint32_t kPregenCompleteMagic = 0x47455250;  // "PREG"
    static constexpr size_t kWriteBatchSize = 64;
    static constexpr size_t kBlockSize = 512;
    static constexpr size_t kMaxSafeAllocation = 32 * 1024 * 1024;

    struct CacheKey {
        uint32_t sdf_render_size = 0;
        uint32_t sdf_spread = 0;

        bool operator==(const CacheKey& other) const {
            return sdf_render_size == other.sdf_render_size && sdf_spread == other.sdf_spread;
        }
    };

    enum class ManifestState : uint8_t { eUnloaded, eLoaded, eFailed };

    struct CacheSummary {
        size_t glyph_count = 0;
        bool pregen_complete = false;
    };

    struct BlockWrap {
        BlockKey key;
        std::filesystem::path path;
    };

#pragma pack(push, 1)

    struct alignas(64) ManifestHeader {
        uint32_t magic{};
        uint32_t version{};
        CacheKey key;
        uint32_t entry_count{};
        uint32_t face_revision{};
        FontHash font_hash{};
        FaceVerdict verdict{};
        validator::FaceMetrics metrics;
        uint32_t pregen_state{};
    };

    struct ManifestEntry {
        uint32_t codepoint;
        uint32_t block_id;
    };

    struct alignas(64) BlockFileHeader {
        uint32_t magic;
        uint32_t version;
        uint32_t block_id;
        uint32_t entry_count;
    };

    struct alignas(64) GlyphEntry {
        uint32_t codepoint;
        uint16_t width;
        uint16_t height;
        FT_Int bitmap_top;
        FT_Int bitmap_left;
        uint32_t data_offset;
        uint32_t data_size;

        bool operator<(const GlyphEntry& other) const {
            return codepoint < other.codepoint;
        }
    };

#pragma pack(pop)

    static_assert(sizeof(ManifestHeader) == 64);
    static_assert(sizeof(ManifestEntry) == 8);
    static_assert(sizeof(BlockFileHeader) == 64);
    static_assert(sizeof(GlyphEntry) == 64);

    using ManifestMap = std::unordered_map<uint32_t, ManifestEntry>;

    bool TryLoadGlyph(uint32_t codepoint, GlyphMetrics& out_metrics);
    size_t PrefetchBlock(std::span<const uint32_t> codepoints);
    const BlockWrap& GetBlockWrap(uint32_t block_id);
    bool StoreGlyph(GlyphMetricsToStore&& metrics);
    size_t GetManifestSize();
    void Refresh();

    [[nodiscard]]
    FaceRecord GetFaceRecord();
    void SetFaceRecord(const FaceRecord& record);
    bool MarkPregenComplete();

    bool LoadManifest();
    bool SaveManifest(bool is_locked = false);

    static bool ReadManifest(const std::filesystem::path& manifest_path, const std::filesystem::path& journal_path,
        const CacheKey& key, FontHash font_hash, ManifestMap& out_map, FaceRecord& out_record,
        std::vector<ManifestEntry>& scratch);
    static bool WriteManifest(const std::filesystem::path& manifest_path, const std::filesystem::path& journal_path,
        const CacheKey& key, FontHash font_hash, const ManifestMap& map, const FaceRecord& record,
        std::vector<ManifestEntry>& scratch);
    static bool LoadManifestFromFile(const std::filesystem::path& path, const CacheKey& key, FontHash font_hash,
        ManifestMap& out_map, FaceRecord& out_record, std::vector<ManifestEntry>& scratch);
    static bool LoadManifestJournal(
        const std::filesystem::path& journal_path, ManifestMap& out_map, size_t& out_entries_applied);
    [[nodiscard]]
    static CacheSummary SummarizeCache(const char* family_name, const char* style_name, FontHash font_hash);
    [[nodiscard]]
    static bool ReadPregenComplete(
        const std::filesystem::path& manifest_path, const CacheKey& key, FontHash font_hash);
    [[nodiscard]]
    bool AppendManifestJournal(const std::vector<ManifestEntry>& entries) const;

    [[nodiscard]]
    std::filesystem::path BuildBlockLockPath(uint32_t block_id) const;
    [[nodiscard]]
    std::filesystem::path BuildBlockPath(uint32_t block_id) const;

    bool FlushPendingWrites();
    bool WriteBlockFile(
        uint32_t block_id, std::vector<GlyphMetricsToStore*>& pending, std::vector<ManifestEntry>& out_entries);
    void CleanupOrphans() const;

    static uint32_t GetBlockId(uint32_t codepoint);
    static std::string GetCacheBasePath(const char* family_name, const char* style_name, uint32_t sdf_render_size,
        uint32_t sdf_spread, FontHash font_hash);

    static bool IsFontBlacklisted(
        const char* family_name, const char* style_name, const uint8_t* font_data, size_t data_size);

    std::filesystem::path cache_base_path_;
    std::filesystem::path cache_manifest_path_;
    std::filesystem::path cache_manifest_lock_path_;
    std::filesystem::path cache_manifest_journal_path_;

    CacheKey key_;
    ManifestMap manifest_;
    FaceRecord face_record_;

    ManifestState manifest_state_ = ManifestState::eUnloaded;
    FontHash font_hash_ = 0;
    uint32_t font_id_ = kInvalidId;

    VectorPool<uint8_t> vec_pool_;
    VectorPool<uint32_t> hash_pool_;
    VectorPool<GlyphEntry> glyph_entry_pool_;
    VectorPool<ManifestEntry> manifest_entry_pool_;

    std::deque<GlyphMetricsToStore> pending_writes_;

    std::unordered_map<uint32_t, BlockWrap> block_wrap_;
};

// The client's `client::getGameLocale()`.  The cache path is per-locale because
// the same face needs different glyph sets per client language; the hook
// landing calls SetCacheLocale with the client's answer, and until then this is
// the locale this project's client runs in.
inline std::string cache_locale = "enUS";

inline void SetCacheLocale(std::string locale) {
    cache_locale = std::move(locale);
}

[[nodiscard]]
inline const std::string& CacheLocale() {
    return cache_locale;
}

}  // namespace msdf

template <>
struct std::hash<msdf::MSDFCache::BlockKey> {
    size_t operator()(const msdf::MSDFCache::BlockKey& k) const noexcept {
        return std::hash<uint64_t>{}(k.pack());
    }
};
