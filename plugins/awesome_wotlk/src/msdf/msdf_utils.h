// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
#pragma once

// The utility layer under the atlas: upstream's MSDFUtils.h, translated
// to this plugin's names and stripped of the pieces no atlas path touches.
//
// `awesome_wotlk/src/AwesomeWotlkLib/MSDFUtils.h` supplies five things the
// cache and the font use: a font hash, a vector pool for the cache's
// per-block payloads, three RAII guards over Win32 file and mapping handles,
// a scoped file lock, and the Win10 placeholder-mapping entry points that
// MSDFManager resolves from kernelbase.  Everything here is that code with
// upstream's names mapped one-for-one; the mapping table is in the design notes
// §67.
//
// The four entry points are declared by mingw-w64 only at recent API levels:
// `PrefetchVirtualMemory` from Win8 (`_WIN32_WINNT >= 0x0602`) and the three
// placeholder-mapping functions from Win10 RS4 (`NTDDI_VERSION >=
// NTDDI_WIN10_RS4`).  The atlas sources are therefore compiled with
// `-D_WIN32_WINNT=0x0A00 -DNTDDI_VERSION=0x0A000005`, appended after the
// plugin's `_WIN32_WINNT=0x0601` so they win for this group alone.  They are
// still resolved at run time, never imported: the cache disables its read path
// when any of the three mapping functions is missing, exactly as `isWin10()`
// does in upstream.

#include <windows.h>

#include <algorithm>
#include <array>
#include <bit>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <span>
#include <system_error>
#include <utility>
#include <vector>

namespace msdf {

// Defined at the bottom of this file; ViewGuard::Close is above it and every
// call still goes through the run-time table.
struct Win10Api;
const Win10Api& Win10ApiTable() noexcept;

// include/Math/Primitives.h's epsilon and the two-dimensional vector the
// validator's flattening and span scans need.  Only the operations
// MSDFValidator.h uses are here.
inline constexpr double kEps9d = 1e-9;

struct Vec2d {
    double x = 0.0;
    double y = 0.0;

    [[nodiscard]]
    double lengthSq() const {
        return x * x + y * y;
    }

    [[nodiscard]]
    double length() const {
        return std::sqrt(lengthSq());
    }

    [[nodiscard]]
    double dot(const Vec2d& other) const {
        return x * other.x + y * other.y;
    }

    [[nodiscard]]
    double distance(const Vec2d& other) const {
        return (*this - other).length();
    }

    friend Vec2d operator+(const Vec2d& a, const Vec2d& b) {
        return {a.x + b.x, a.y + b.y};
    }

    friend Vec2d operator-(const Vec2d& a, const Vec2d& b) {
        return {a.x - b.x, a.y - b.y};
    }

    friend Vec2d operator*(const Vec2d& a, double s) {
        return {a.x * s, a.y * s};
    }
};

class ScopedFileLock {
public:
    ScopedFileLock() = default;

    ~ScopedFileLock() {
        Release();
    }

    ScopedFileLock(const ScopedFileLock&) = delete;
    ScopedFileLock& operator=(const ScopedFileLock&) = delete;
    ScopedFileLock(ScopedFileLock&&) = delete;
    ScopedFileLock& operator=(ScopedFileLock&&) = delete;

    bool AcquireExclusive(const std::filesystem::path& lock_file_path, DWORD timeout_ms = 2000) {
        return AcquireInternal(lock_file_path, LOCKFILE_EXCLUSIVE_LOCK, timeout_ms);
    }

    bool AcquireShared(const std::filesystem::path& lock_file_path, DWORD timeout_ms = 2000) {
        return AcquireInternal(lock_file_path, 0, timeout_ms);
    }

    void Release() noexcept {
        if (locked_ && file_ != INVALID_HANDLE_VALUE) {
            UnlockFileEx(file_, 0, 1, 0, &overlapped_);
            CloseHandle(file_);
            file_ = INVALID_HANDLE_VALUE;
            locked_ = false;
        }
    }

private:
    bool AcquireInternal(const std::filesystem::path& lock_file_path, DWORD flags, DWORD timeout_ms) {
        std::error_code ec;
        std::filesystem::create_directories(lock_file_path.parent_path(), ec);

        file_ = CreateFileW(lock_file_path.c_str(), GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL,
            nullptr);
        if (file_ == INVALID_HANDLE_VALUE) { return false; }

        const ULONGLONG start = GetTickCount64();
        for (;;) {
            overlapped_ = {};
            if (LockFileEx(file_, flags | LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &overlapped_) != FALSE) {
                locked_ = true;
                return true;
            }
            if (timeout_ms == 0) { break; }
            Sleep(10);
            if ((GetTickCount64() - start) >= timeout_ms) { break; }
        }
        CloseHandle(file_);
        file_ = INVALID_HANDLE_VALUE;
        return false;
    }

    HANDLE file_ = INVALID_HANDLE_VALUE;
    OVERLAPPED overlapped_{};
    bool locked_ = false;
};

template <typename T>
class VectorPool {
public:
    VectorPool() = default;

    std::vector<T> Acquire(size_t minimum_capacity) {
        const int idx = BucketIndexFor(minimum_capacity);
        auto& slot = buckets_[idx];

        if (!slot.empty()) {
            auto v = std::move(slot.back());
            slot.pop_back();
            if (v.capacity() < minimum_capacity) { v.reserve(std::max(minimum_capacity, CapacityForIndex(idx))); }
            return v;
        }
        std::vector<T> v;
        v.reserve(std::max(minimum_capacity, CapacityForIndex(idx)));
        return v;
    }

    std::vector<T> AcquireSized(size_t size, T init = 0) {
        auto v = Acquire(size);
        v.resize(size, init);
        return v;
    }

    void Release(std::vector<T>&& v) {
        const size_t cap = v.capacity();
        if (cap < kMinBucketSize) { return; }
        const int idx = BucketIndexFor(cap);
        if (idx >= kBuckets || buckets_[idx].size() >= kMaxVectorsPerBucket) {
            std::vector<T>().swap(v);
            return;
        }
        v.clear();
        buckets_[idx].push_back(std::move(v));
    }

    void TrimAll() {
        for (auto& slot : buckets_) {
            std::vector<std::vector<T>>().swap(slot);
        }
    }

    void TrimToMaxPerBucket(size_t max_per_bucket) {
        for (auto& slot : buckets_) {
            if (slot.size() > max_per_bucket) { slot.resize(max_per_bucket); }
            slot.shrink_to_fit();
        }
    }

private:
    static constexpr size_t kMinBucketSize = 64;
    static constexpr int kBuckets = 12;
    static constexpr size_t kMaxVectorsPerBucket = 100;

    static int BucketIndexFor(size_t cap) {
        if (cap <= kMinBucketSize) { return 0; }
        const int idx = std::bit_width(cap - 1) - 6;
        return std::clamp(idx, 0, kBuckets - 1);
    }

    static size_t CapacityForIndex(int idx) {
        return kMinBucketSize << idx;
    }

    std::array<std::vector<std::vector<T>>, kBuckets> buckets_;
};

struct FileGuard {
    HANDLE handle = INVALID_HANDLE_VALUE;
    std::filesystem::path path;
    bool delete_on_failure = false;
    bool successful = false;

    FileGuard() = default;

    explicit FileGuard(HANDLE h) : handle(h) {}

    FileGuard(FileGuard&& other) noexcept
        : handle(other.handle),
          path(std::move(other.path)),
          delete_on_failure(other.delete_on_failure),
          successful(other.successful) {
        other.handle = INVALID_HANDLE_VALUE;
    }

    ~FileGuard() {
        Close();
    }

    FileGuard(const FileGuard&) = delete;
    FileGuard& operator=(const FileGuard&) = delete;
    FileGuard& operator=(FileGuard&&) = delete;

    HANDLE Release() {
        HANDLE h = handle;
        handle = INVALID_HANDLE_VALUE;
        return h;
    }

    void Close() {
        if (handle != INVALID_HANDLE_VALUE) {
            CloseHandle(handle);
            handle = INVALID_HANDLE_VALUE;
        }
        if (delete_on_failure && !successful && !path.empty()) {
            std::error_code ec;
            std::filesystem::remove(path, ec);
        }
    }

    [[nodiscard]]
    bool IsValid() const {
        return handle != INVALID_HANDLE_VALUE;
    }

    explicit operator HANDLE() const {
        return handle;
    }
};

struct MappingGuard {
    HANDLE handle = nullptr;

    MappingGuard() = default;

    explicit MappingGuard(HANDLE h) : handle(h) {}

    ~MappingGuard() {
        Close();
    }

    MappingGuard(const MappingGuard&) = delete;
    MappingGuard& operator=(const MappingGuard&) = delete;
    MappingGuard(MappingGuard&&) = delete;
    MappingGuard& operator=(MappingGuard&&) = delete;

    HANDLE Release() {
        HANDLE h = handle;
        handle = nullptr;
        return h;
    }

    void Close() {
        if (handle != nullptr) {
            CloseHandle(handle);
            handle = nullptr;
        }
    }

    [[nodiscard]]
    bool IsValid() const {
        return handle != nullptr;
    }

    explicit operator HANDLE() const {
        return handle;
    }
};

struct ViewGuard {
    void* ptr = nullptr;

    ViewGuard() = default;

    explicit ViewGuard(void* p) : ptr(p) {}

    ~ViewGuard() {
        Close();
    }

    ViewGuard(const ViewGuard&) = delete;
    ViewGuard& operator=(const ViewGuard&) = delete;
    ViewGuard(ViewGuard&&) = delete;
    ViewGuard& operator=(ViewGuard&&) = delete;

    void* Release() {
        void* p = ptr;
        ptr = nullptr;
        return p;
    }

    // Out of line: the table it calls is defined below this class.
    void Close();

    explicit operator void*() const {
        return ptr;
    }
};

template <typename F>
struct FinalAction {
    F clean;

    explicit FinalAction(F f) : clean(f) {}

    ~FinalAction() {
        try {
            clean();
        } catch (...) {}
    }

    FinalAction(const FinalAction&) = delete;
    FinalAction& operator=(const FinalAction&) = delete;
    FinalAction(FinalAction&&) = delete;
    FinalAction& operator=(FinalAction&&) = delete;
};

using FontHash = uint64_t;

inline FontHash HashFont(const uint8_t* data, int64_t size) {
    uint64_t h = 0xcbf29ce484222325ULL;
    if (size <= 0) { return h; }
    for (const uint8_t b : std::span(data, static_cast<size_t>(size))) {
        h ^= b;
        h *= 0x100000001b3ULL;
    }
    return h;
}

inline bool ReadFontFile(const std::filesystem::path& path, std::vector<uint8_t>& out) {
    out.clear();
    std::ifstream file(path, std::ios::binary | std::ios::ate);
    if (!file) { return false; }
    const std::streamsize size = file.tellg();
    if (size <= 0 || static_cast<uint64_t>(size) > static_cast<uint64_t>(LONG_MAX)) { return false; }
    out.resize(static_cast<size_t>(size));
    file.seekg(0, std::ios::beg);
    return static_cast<bool>(file.read(reinterpret_cast<char*>(out.data()), size));
}

// tools/Utils.h's four dynamically resolved entry points.  The declarations
// exist because the atlas sources are compiled for NTDDI_WIN10_RS4; the calls
// still go through GetProcAddress so that a missing export means "no cache
// reads", not "the plugin does not load".
// GetProcAddress returns FARPROC, and GCC's -Wcast-function-type warns about
// converting it straight to the real prototype.  Casting through `void (*)()`
// is the form the warning knows to leave alone; the call still goes through
// the table below and nothing is imported.
template <typename Fn>
Fn Win32Proc(HMODULE module, const char* name) {
    return reinterpret_cast<Fn>(reinterpret_cast<void (*)()>(GetProcAddress(module, name)));
}

struct Win10Api {
    decltype(&::VirtualAlloc2) virtual_alloc2 = nullptr;
    decltype(&::MapViewOfFile3) map_view_of_file3 = nullptr;
    decltype(&::UnmapViewOfFile2) unmap_view_of_file2 = nullptr;
    decltype(&::PrefetchVirtualMemory) prefetch_virtual_memory = nullptr;  // Win8+, optional
};

inline const Win10Api& Win10ApiTable() noexcept {
    static const Win10Api api = []() noexcept {
        HMODULE kernel = GetModuleHandleW(L"kernelbase.dll");
        if (!kernel) { return Win10Api{}; }

        return Win10Api{
            .virtual_alloc2 = Win32Proc<decltype(&::VirtualAlloc2)>(kernel, "VirtualAlloc2"),
            .map_view_of_file3 = Win32Proc<decltype(&::MapViewOfFile3)>(kernel, "MapViewOfFile3"),
            .unmap_view_of_file2 = Win32Proc<decltype(&::UnmapViewOfFile2)>(kernel, "UnmapViewOfFile2"),
            .prefetch_virtual_memory = Win32Proc<decltype(&::PrefetchVirtualMemory)>(kernel, "PrefetchVirtualMemory"),
        };
    }();
    return api;
}

inline bool IsWin10() noexcept {
    const Win10Api& api = Win10ApiTable();
    return api.virtual_alloc2 != nullptr && api.map_view_of_file3 != nullptr && api.unmap_view_of_file2 != nullptr;
}

inline void ViewGuard::Close() {
    if (ptr != nullptr) {
        Win10ApiTable().unmap_view_of_file2(GetCurrentProcess(), ptr, MEM_PRESERVE_PLACEHOLDER);
        ptr = nullptr;
    }
}

}  // namespace msdf
