// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
#pragma once

// The memory-mapped block manager: `awesome_wotlk/src/AwesomeWotlkLib/
// MSDFManager.h`, translated.
//
// The cache stores a face's glyphs in 512-codepoint block files.  This is how
// those files get read without a copy: sixteen placeholder slots are reserved
// in one `VirtualAlloc2` range, and each block file is mapped into a slot with
// `MapViewOfFile3(MEM_REPLACE_PLACEHOLDER)`.  A slot can be released and
// re-mapped for another file without the address changing, which is what lets
// `MSDFCache::WriteBlockFile` keep spans into an old mapping while it rebuilds
// the file.
//
// All of it is Win10-era API resolved from kernelbase at run time.  When those
// exports are missing -- or the reservation fails -- `GetFreeSlot` answers
// null, every cache read misses, and the font regenerates its glyphs instead
// of loading them, exactly as upstream does on the same systems.
//
// Upstream's four `utils::Accessor` statics are function-local statics
// here: the arena is not reserved at DLL load, and each table is constructed
// on first use and destroyed with the process.

#include <windows.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <unordered_map>

#include "msdf/cache.h"
#include "msdf/msdf_utils.h"

namespace msdf {

class MSDFManager {
    friend class MSDFCache;

public:
    MSDFManager() = delete;
    ~MSDFManager() = delete;
    MSDFManager(const MSDFManager&) = delete;
    MSDFManager& operator=(const MSDFManager&) = delete;
    MSDFManager(MSDFManager&&) = delete;
    MSDFManager& operator=(MSDFManager&&) = delete;

private:
    static constexpr size_t kMaxArenaSlots = 16;
    static constexpr uint32_t kInvalidIndex = 0xFFFFFFFF;
    static_assert(kMaxArenaSlots <= 64);
    static_assert(MSDFCache::kBlockSize > 0 && (MSDFCache::kBlockSize & (MSDFCache::kBlockSize - 1)) == 0,
        "kBlockSize must be a power of 2");

    // Upstream asserts this is 128 bytes; its standard library's
    // filesystem::path is 16 bytes.  libstdc++'s is 32, so the type is larger
    // here.  Nothing in the plugin depends on the size -- each slot is its own
    // mapping and the arena is an array -- so only the alignment is kept.
    struct alignas(128) MappedBlock {
        FileGuard file;
        MappingGuard mapping;
        ViewGuard view;
        uint64_t file_size = 0;
        const MSDFCache::BlockFileHeader* header = nullptr;
        std::span<const MSDFCache::GlyphEntry> entries;
        std::span<const uint32_t> hash_table;
        std::span<const uint8_t> payload;
        uint32_t slot_index = kInvalidIndex;
        MSDFCache::BlockKey key;

        MappedBlock();
        ~MappedBlock() = default;
        MappedBlock(const MappedBlock&) = delete;
        MappedBlock& operator=(const MappedBlock&) = delete;
        MappedBlock(MappedBlock&&) = delete;
        MappedBlock& operator=(MappedBlock&&) = delete;

        void Close();

        void Reset() {
            Close();
            slot_index = kInvalidIndex;
            key = {};
        }
    };

    class ArenaState {
    public:
        ArenaState();
        ~ArenaState() = default;
        ArenaState(const ArenaState&) = delete;
        ArenaState& operator=(const ArenaState&) = delete;
        ArenaState(ArenaState&&) = delete;
        ArenaState& operator=(ArenaState&&) = delete;

        [[nodiscard]]
        bool IsSlotOccupied(uint32_t i) const {
            return (free_mask_ & (1ULL << i)) == 0;
        }

        [[nodiscard]]
        bool IsFull() const {
            return free_mask_ == 0;
        }

        [[nodiscard]]
        size_t SlotSize() const {
            return effective_slot_size_;
        }

        [[nodiscard]]
        uint32_t SlotBlockIndex(uint32_t slot_index) const {
            return slot_index < kMaxArenaSlots ? slot_to_block_index_[slot_index] : kInvalidIndex;
        }

        void* GetFreeSlot(uint32_t block_index, uint32_t& out_slot_index);
        void FreeSlot(uint32_t slot_index);
        void FlushAll();

    private:
        size_t effective_slot_size_ = 0;
        uint64_t free_mask_ = (1ULL << kMaxArenaSlots) - 1;
        std::array<void*, kMaxArenaSlots> slot_addresses_{};
        std::array<uint32_t, kMaxArenaSlots> slot_to_block_index_{};
    };

    static bool LoadGlyph(const MSDFCache::BlockWrap& wrap, uint32_t codepoint, GlyphMetrics& out_metrics);
    static void PrefetchGlyphs(const MSDFCache::BlockWrap& wrap, std::span<const uint32_t> codepoints);

    static bool LoadMappedBlock(
        const MSDFCache::BlockWrap& wrap, MappedBlock& out_block, void* slot_addr, uint32_t slot_index);
    static MappedBlock* GetOrLoadMappedBlock(const MSDFCache::BlockWrap& wrap);

    static uint32_t GetSlotBlockIndex(uint32_t slot_index) {
        return Arena().SlotBlockIndex(slot_index);
    }

    static void FreeBlock(uint32_t block_index);
    static void FreeBlockByKey(MSDFCache::BlockKey key);
    static void FlushAll();

    static uint32_t RegisterFont(FontHash hash);
    static FontHash GetFontHash(uint32_t font_id);

    static SYSTEM_INFO QuerySystemInfo() {
        SYSTEM_INFO si{};
        GetSystemInfo(&si);
        return si;
    }

    static const SYSTEM_INFO& SystemInfo();
    static ArenaState& Arena();
    static std::array<MappedBlock, kMaxArenaSlots>& MappedBlocks();
    static std::unordered_map<MSDFCache::BlockKey, uint32_t>& BlockCache();
    static MSDFCache::BlockKey& LastBlockKey();
    static uint32_t& LastBlockIndex();

    static std::unordered_map<FontHash, uint32_t>& FontHashToId();
    static std::unordered_map<uint32_t, FontHash>& FontIdToHash();
    static uint32_t& NextFontId();
};

}  // namespace msdf
