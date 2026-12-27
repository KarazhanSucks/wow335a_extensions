// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
#include "msdf/manager.h"

#include <algorithm>
#include <bit>
#include <span>

#include "msdf/msdf.h"

namespace msdf {

MSDFManager::MappedBlock::MappedBlock() = default;

void MSDFManager::MappedBlock::Close() {
    view.Close();
    mapping.Close();
    file.Close();
    header = nullptr;
    entries = {};
    hash_table = {};
    payload = {};
}

MSDFManager::ArenaState::ArenaState() {
    if (!IsWin10()) { return; }

    constexpr uint32_t kMaxGlyphDim = kSdfRenderSize + 2 * kSdfSpread;
    constexpr uint32_t kMaxPixelsPerGlyph = kMaxGlyphDim * kMaxGlyphDim;
    constexpr uint32_t kMaxBytesPerGlyph = kMaxPixelsPerGlyph * 4;

    constexpr size_t kMaxPayload = MSDFCache::kBlockSize * kMaxBytesPerGlyph;
    constexpr size_t kMaxEntries = MSDFCache::kBlockSize * sizeof(MSDFCache::GlyphEntry);
    constexpr size_t kMaxHashTable = MSDFCache::kBlockSize * sizeof(uint32_t);
    constexpr size_t kMaxBlockSize =
        sizeof(MSDFCache::BlockFileHeader) + kMaxEntries + kMaxHashTable + kMaxPayload;

    SYSTEM_INFO si;
    GetSystemInfo(&si);
    const size_t gran = si.dwAllocationGranularity;
    effective_slot_size_ = ((kMaxBlockSize + gran - 1) / gran) * gran;

    slot_to_block_index_.fill(kInvalidIndex);

    const size_t total_size = effective_slot_size_ * kMaxArenaSlots;
    void* base = Win10ApiTable().virtual_alloc2(
        GetCurrentProcess(), nullptr, total_size, MEM_RESERVE | MEM_RESERVE_PLACEHOLDER, PAGE_NOACCESS, nullptr, 0);
    if (base == nullptr) { return; }

    const std::span arena(static_cast<std::byte*>(base), total_size);
    for (size_t i = 0; i < kMaxArenaSlots; ++i) {
        void* slot_addr = arena.subspan(i * effective_slot_size_).data();
        slot_addresses_[i] = slot_addr;
        VirtualFreeEx(GetCurrentProcess(), slot_addr, effective_slot_size_, MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER);
    }
}

void* MSDFManager::ArenaState::GetFreeSlot(uint32_t block_index, uint32_t& out_slot_index) {
    if (free_mask_ == 0 || slot_addresses_[0] == nullptr) { return nullptr; }
    const auto slot_idx = static_cast<uint32_t>(std::countr_zero(free_mask_));
    free_mask_ &= ~(1ULL << slot_idx);
    slot_to_block_index_[slot_idx] = block_index;
    out_slot_index = slot_idx;
    return slot_addresses_[slot_idx];
}

void MSDFManager::ArenaState::FreeSlot(uint32_t slot_index) {
    if (slot_index >= kMaxArenaSlots || !IsSlotOccupied(slot_index)) { return; }

    void* slot_addr = slot_addresses_[slot_index];
    MEMORY_BASIC_INFORMATION mbi;
    if (VirtualQuery(slot_addr, &mbi, sizeof(mbi)) != 0 && mbi.RegionSize < effective_slot_size_) {
        VirtualFreeEx(GetCurrentProcess(), slot_addr, effective_slot_size_, MEM_RELEASE | MEM_COALESCE_PLACEHOLDERS);
    }

    free_mask_ |= (1ULL << slot_index);

    slot_to_block_index_[slot_index] = kInvalidIndex;
}

void MSDFManager::ArenaState::FlushAll() {
    for (uint32_t i = 0; i < kMaxArenaSlots; ++i) {
        if (IsSlotOccupied(i)) { FreeSlot(i); }
    }
}

bool MSDFManager::LoadGlyph(const MSDFCache::BlockWrap& wrap, uint32_t codepoint, GlyphMetrics& out_metrics) {
    const MappedBlock* block = GetOrLoadMappedBlock(wrap);
    if (block == nullptr) { return false; }

    const uint32_t entry_index = block->hash_table[codepoint & (MSDFCache::kBlockSize - 1)];
    if (entry_index == kInvalidIndex || entry_index >= block->entries.size()) { return false; }

    const MSDFCache::GlyphEntry& ge = block->entries[entry_index];
    if (ge.codepoint != codepoint) { return false; }

    out_metrics.width = ge.width;
    out_metrics.height = ge.height;
    out_metrics.bitmap_top = ge.bitmap_top;
    out_metrics.bitmap_left = ge.bitmap_left;
    out_metrics.pixel_data = ge.data_size > 0 ? block->payload.subspan(ge.data_offset).data() : nullptr;

    return true;
}

void MSDFManager::PrefetchGlyphs(const MSDFCache::BlockWrap& wrap, std::span<const uint32_t> codepoints) {
    const auto prefetch = Win10ApiTable().prefetch_virtual_memory;
    if (prefetch == nullptr) { return; }
    const MappedBlock* block = GetOrLoadMappedBlock(wrap);
    if (block == nullptr) { return; }

    std::array<WIN32_MEMORY_RANGE_ENTRY, MSDFCache::kBlockSize> ranges{};
    size_t count = 0;
    for (const uint32_t codepoint : codepoints) {
        const uint32_t entry_index = block->hash_table[codepoint & (MSDFCache::kBlockSize - 1)];
        if (entry_index == kInvalidIndex || entry_index >= block->entries.size()) { continue; }
        const MSDFCache::GlyphEntry& ge = block->entries[entry_index];
        if (ge.codepoint != codepoint || ge.data_size == 0 || count == ranges.size()) { continue; }
        ranges[count++] = {
            .VirtualAddress = const_cast<uint8_t*>(block->payload.subspan(ge.data_offset).data()),
            .NumberOfBytes = ge.data_size
        };
    }
    if (count != 0) { prefetch(GetCurrentProcess(), count, ranges.data(), 0); }
}

bool MSDFManager::LoadMappedBlock(
    const MSDFCache::BlockWrap& wrap, MappedBlock& out_block, void* slot_addr, uint32_t slot_index) {
    const auto fail = [&out_block, slot_index] {
        out_block.Reset();
        Arena().FreeSlot(slot_index);
        return false;
    };

    out_block.file.handle =
        CreateFileW(wrap.path.native().c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_RANDOM_ACCESS, nullptr);
    if (out_block.file.handle == INVALID_HANDLE_VALUE) { return fail(); }

    LARGE_INTEGER file_size_li;
    if (GetFileSizeEx(out_block.file.handle, &file_size_li) == 0) { return fail(); }
    out_block.file_size = static_cast<uint64_t>(file_size_li.QuadPart);

    const size_t alloc_gran = SystemInfo().dwAllocationGranularity;
    const uint64_t split_size =
        std::max<uint64_t>(((out_block.file_size + alloc_gran - 1) / alloc_gran) * alloc_gran, alloc_gran);
    if (split_size > Arena().SlotSize()) { return fail(); }
    out_block.slot_index = slot_index;

    if (split_size < Arena().SlotSize() &&
        VirtualFreeEx(GetCurrentProcess(), slot_addr, split_size, MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER) == 0) {
        return fail();
    }

    const auto size_high = static_cast<DWORD>(split_size >> 32);
    const auto size_low = static_cast<DWORD>(split_size & 0xFFFFFFFF);
    out_block.mapping.handle =
        CreateFileMappingW(out_block.file.handle, nullptr, PAGE_READONLY, size_high, size_low, nullptr);
    if (out_block.mapping.handle == nullptr) { return fail(); }

    out_block.view.ptr = Win10ApiTable().map_view_of_file3(out_block.mapping.handle, nullptr, slot_addr, 0,
        split_size, MEM_REPLACE_PLACEHOLDER, PAGE_READONLY, nullptr, 0);
    if (out_block.view.ptr == nullptr) { return fail(); }

    out_block.header = static_cast<const MSDFCache::BlockFileHeader*>(out_block.view.ptr);
    if (out_block.header->magic != MSDFCache::kBlockMagic || out_block.header->version != MSDFCache::kCacheVersion ||
        out_block.header->block_id != wrap.key.block_id || out_block.header->entry_count > MSDFCache::kBlockSize) {
        return fail();
    }

    const uint32_t entry_count = out_block.header->entry_count;
    constexpr size_t kEntriesOffset = sizeof(MSDFCache::BlockFileHeader);
    const size_t hash_table_offset = kEntriesOffset + entry_count * sizeof(MSDFCache::GlyphEntry);
    const size_t payload_offset = hash_table_offset + (MSDFCache::kBlockSize * sizeof(uint32_t));
    if (out_block.file_size < payload_offset) { return fail(); }

    const std::span view_bytes(
        static_cast<const uint8_t*>(out_block.view.ptr), static_cast<size_t>(out_block.file_size));
    out_block.entries = {
        reinterpret_cast<const MSDFCache::GlyphEntry*>(view_bytes.subspan(kEntriesOffset).data()), entry_count};
    out_block.hash_table = {
        reinterpret_cast<const uint32_t*>(view_bytes.subspan(hash_table_offset).data()), MSDFCache::kBlockSize};
    out_block.payload = view_bytes.subspan(payload_offset);

    for (const MSDFCache::GlyphEntry& e : out_block.entries) {
        if (e.data_size > 0 && static_cast<uint64_t>(e.data_offset) + e.data_size > out_block.payload.size()) {
            return fail();
        }
    }
    out_block.key = wrap.key;

    return true;
}

MSDFManager::MappedBlock* MSDFManager::GetOrLoadMappedBlock(const MSDFCache::BlockWrap& wrap) {
    auto& blocks = MappedBlocks();
    auto& last_block_key = LastBlockKey();
    if (LastBlockIndex() != kInvalidIndex && last_block_key == wrap.key) {
        return &blocks[LastBlockIndex()];
    }

    auto& block_cache = BlockCache();
    const auto it = block_cache.find(wrap.key);
    if (it != block_cache.end()) {
        LastBlockIndex() = it->second;
        last_block_key = wrap.key;
        return &blocks[it->second];
    }
    if (Arena().IsFull()) { FlushAll(); }

    uint32_t slot_index = 0;
    void* slot_addr = Arena().GetFreeSlot(wrap.key.block_id, slot_index);
    if (slot_addr == nullptr) { return nullptr; }

    MappedBlock& new_block = blocks[slot_index];
    if (!LoadMappedBlock(wrap, new_block, slot_addr, slot_index)) { return nullptr; }

    LastBlockIndex() = slot_index;
    last_block_key = wrap.key;

    block_cache[wrap.key] = slot_index;
    return &new_block;
}

void MSDFManager::FreeBlock(uint32_t block_index) {
    if (block_index >= kMaxArenaSlots) { return; }

    MappedBlock& block = MappedBlocks()[block_index];
    const MSDFCache::BlockKey key_to_erase = block.key;

    const uint32_t slot_index = block.slot_index;
    block.Reset();
    if (slot_index != kInvalidIndex) { Arena().FreeSlot(slot_index); }
    BlockCache().erase(key_to_erase);

    if (LastBlockIndex() == block_index) {
        LastBlockIndex() = kInvalidIndex;
        LastBlockKey() = {};
    }
}

void MSDFManager::FreeBlockByKey(MSDFCache::BlockKey key) {
    const auto it = BlockCache().find(key);
    if (it == BlockCache().end()) { return; }
    FreeBlock(it->second);
}

void MSDFManager::FlushAll() {
    for (auto& block : MappedBlocks()) {
        block.Reset();
    }
    BlockCache().clear();
    Arena().FlushAll();

    LastBlockIndex() = kInvalidIndex;
    LastBlockKey() = {};
}

uint32_t MSDFManager::RegisterFont(FontHash hash) {
    const auto it = FontHashToId().find(hash);
    if (it != FontHashToId().end()) { return it->second; }

    const uint32_t font_id = NextFontId()++;
    FontHashToId().emplace(hash, font_id);
    FontIdToHash().emplace(font_id, hash);
    return font_id;
}

FontHash MSDFManager::GetFontHash(uint32_t font_id) {
    const auto it = FontIdToHash().find(font_id);
    return it != FontIdToHash().end() ? it->second : 0;
}

const SYSTEM_INFO& MSDFManager::SystemInfo() {
    static const SYSTEM_INFO si = QuerySystemInfo();
    return si;
}

MSDFManager::ArenaState& MSDFManager::Arena() {
    static ArenaState arena;
    return arena;
}

std::array<MSDFManager::MappedBlock, MSDFManager::kMaxArenaSlots>& MSDFManager::MappedBlocks() {
    static std::array<MappedBlock, kMaxArenaSlots> blocks;
    return blocks;
}

std::unordered_map<MSDFCache::BlockKey, uint32_t>& MSDFManager::BlockCache() {
    static std::unordered_map<MSDFCache::BlockKey, uint32_t> cache;
    return cache;
}

MSDFCache::BlockKey& MSDFManager::LastBlockKey() {
    static MSDFCache::BlockKey key;
    return key;
}

uint32_t& MSDFManager::LastBlockIndex() {
    static uint32_t index = kInvalidIndex;
    return index;
}

std::unordered_map<FontHash, uint32_t>& MSDFManager::FontHashToId() {
    static std::unordered_map<FontHash, uint32_t> map;
    return map;
}

std::unordered_map<uint32_t, FontHash>& MSDFManager::FontIdToHash() {
    static std::unordered_map<uint32_t, FontHash> map;
    return map;
}

uint32_t& MSDFManager::NextFontId() {
    static uint32_t id = 0;
    return id;
}

}  // namespace msdf
