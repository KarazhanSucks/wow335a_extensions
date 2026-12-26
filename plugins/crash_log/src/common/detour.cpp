// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
#include "detour.h"

#include <cstdio>
#include <cstring>

namespace detour {

uint8_t* RelativeTarget(uint8_t* at) {
    int32_t disp;
    memcpy(&disp, at + 1, sizeof(disp));
    return at + kJmpLen + disp;
}

namespace {

// `jmp qword ptr [rip+0]`, then the eight bytes it reads.
constexpr uint8_t kThunkJump[] = {0xFF, 0x25, 0x00, 0x00, 0x00, 0x00};
constexpr size_t  kThunkSize = sizeof(kThunkJump) + sizeof(void*);

// ---- cross-DLL install serialization -------------------------------------
//
// Every module in this tree carries a copy of this engine (or calls this
// shared one), and two of them can install a detour at the same address from
// different threads at startup.  Without this lock both read the stock
// prologue, both patch, and the second patch is not a chain.  The mutex is
// session-local and per-process, so separately built DLLs share it.
class DetourInstallLock {
  public:
    DetourInstallLock() {
        char name[64];
        std::snprintf(name, sizeof name, "Local\\wow335_detour_install_%lu",
                      static_cast<unsigned long>(GetCurrentProcessId()));
        handle_ = CreateMutexA(nullptr, FALSE, name);
        if (handle_ == nullptr) {
            OutputDebugStringA("[detour] install lock unavailable; installing "
                               "unsynchronized\n");
            ok_ = true;
            return;
        }
        const DWORD wait = WaitForSingleObject(handle_, 10000);
        owns_ = (wait == WAIT_OBJECT_0) || (wait == WAIT_ABANDONED);
        ok_ = owns_;
        if (!owns_) {
            OutputDebugStringA(
                "[detour] install lock timeout; skipping this hook\n");
        }
    }
    ~DetourInstallLock() {
        if (owns_) {
            ReleaseMutex(handle_);
        }
        if (handle_ != nullptr) {
            CloseHandle(handle_);
        }
    }
    DetourInstallLock(const DetourInstallLock&) = delete;
    DetourInstallLock& operator=(const DetourInstallLock&) = delete;
    bool ok() const { return ok_; }

  private:
    HANDLE handle_ = nullptr;
    bool owns_ = false;
    bool ok_ = false;
};

bool ExecutableRange(const void* p, size_t n) {
    if (p == nullptr || n == 0) {
        return false;
    }
    const uint8_t* addr = static_cast<const uint8_t*>(p);
    const uint8_t* end = addr + n;
    while (addr < end) {
        MEMORY_BASIC_INFORMATION mbi;
        if (VirtualQuery(addr, &mbi, sizeof mbi) != sizeof mbi) {
            return false;
        }
        if (mbi.State != MEM_COMMIT) {
            return false;
        }
        const DWORD executable = PAGE_EXECUTE | PAGE_EXECUTE_READ |
                                 PAGE_EXECUTE_READWRITE |
                                 PAGE_EXECUTE_WRITECOPY;
        if ((mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD)) != 0 ||
            (mbi.Protect & executable) == 0) {
            return false;
        }
        const uint8_t* region_end =
            static_cast<const uint8_t*>(mbi.BaseAddress) + mbi.RegionSize;
        if (region_end <= addr) {
            return false;
        }
        addr = region_end < end ? region_end : end;
    }
    return true;
}

bool CommittedRange(const void* p, size_t n) {
    if (p == nullptr || n == 0) {
        return false;
    }
    const uint8_t* addr = static_cast<const uint8_t*>(p);
    const uint8_t* end = addr + n;
    while (addr < end) {
        MEMORY_BASIC_INFORMATION mbi;
        if (VirtualQuery(addr, &mbi, sizeof mbi) != sizeof mbi) {
            return false;
        }
        if (mbi.State != MEM_COMMIT ||
            (mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD)) != 0) {
            return false;
        }
        const uint8_t* region_end =
            static_cast<const uint8_t*>(mbi.BaseAddress) + mbi.RegionSize;
        if (region_end <= addr) {
            return false;
        }
        addr = region_end < end ? region_end : end;
    }
    return true;
}

}  // namespace

bool ChainedTargetExecutable(const uint8_t* site, uint8_t** target) {
    if (site == nullptr || !CommittedRange(site, kJmpLen) ||
        site[0] != 0xE9) {
        return false;
    }
    int32_t rel = 0;
    memcpy(&rel, site + 1, sizeof rel);
    uint8_t* const dest = const_cast<uint8_t*>(site) + kJmpLen + rel;
    if (!ExecutableRange(dest, 1)) {
        return false;
    }
    if (target != nullptr) {
        *target = dest;
    }
    return true;
}

uint8_t* AllocateNear(uint8_t* near_to, size_t size) {
    SYSTEM_INFO si = {};
    GetSystemInfo(&si);
    const uintptr_t granularity = si.dwAllocationGranularity;
    const uintptr_t want = reinterpret_cast<uintptr_t>(near_to);
    // Comfortably inside the +/-2GB a rel32 can encode, so the block's own
    // displacements are never sitting on the boundary.
    const uintptr_t reach = 0x70000000ULL;
    const uintptr_t need = size > granularity ? size : granularity;

    // Outward from the patch site in both directions.  The first few probes
    // normally land in free space; the loop only runs long when the address
    // space around the client is unusually crowded.
    for (uintptr_t step = 0; step < reach; step += granularity) {
        for (int dir = 0; dir < 2; ++dir) {
            if (dir == 0 && step > want) {
                continue;
            }
            const uintptr_t raw = dir == 0 ? want - step : want + step;
            const uintptr_t addr = raw & ~(granularity - 1);

            MEMORY_BASIC_INFORMATION mbi;
            if (VirtualQuery(reinterpret_cast<LPCVOID>(addr), &mbi, sizeof(mbi)) !=
                sizeof(mbi)) {
                continue;
            }
            if (mbi.State != MEM_FREE || mbi.RegionSize < need) {
                continue;
            }

            void* got = VirtualAlloc(reinterpret_cast<LPVOID>(addr), need,
                                     MEM_RESERVE | MEM_COMMIT,
                                     PAGE_EXECUTE_READWRITE);
            if (!got) {
                continue;
            }
            return static_cast<uint8_t*>(got);
        }
    }
    return nullptr;
}

uint8_t* AllocateThunk(uint8_t* near_to, void* target) {
    uint8_t* thunk = AllocateNear(near_to, kThunkSize);
    if (!thunk) {
        return nullptr;
    }
    memcpy(thunk, kThunkJump, sizeof(kThunkJump));
    memcpy(thunk + sizeof(kThunkJump), &target, sizeof(target));
    FlushInstructionCache(GetCurrentProcess(), thunk, kThunkSize);
    return thunk;
}

bool InstallJump(uint8_t* site, void* dest, size_t len) {
    DetourInstallLock install_lock;
    if (!install_lock.ok()) {
        return false;
    }
    if (len < kJmpLen || !CommittedRange(site, len)) {
        return false;
    }
    if (site[0] == 0xE9) {
        uint8_t* previous = nullptr;
        if (!ChainedTargetExecutable(site, &previous)) {
            OutputDebugStringA(
                "[detour] site already starts with an E9 whose target is not "
                "committed executable memory; refusing\n");
            return false;
        }
        OutputDebugStringA(
            "[detour] site already starts with a chained E9; shared "
            "InstallJump refuses to clobber another module's hook\n");
        return false;
    }

    uint8_t* thunk = AllocateThunk(site, dest);
    if (!thunk) {
        return false;
    }

    const intptr_t delta =
        reinterpret_cast<intptr_t>(thunk) - (reinterpret_cast<intptr_t>(site) + kJmpLen);
    if (delta < INT32_MIN || delta > INT32_MAX) {
        return false;
    }

    DWORD old = 0;
    if (!VirtualProtect(site, len, PAGE_EXECUTE_READWRITE, &old)) {
        return false;
    }

    site[0] = 0xE9;  // jmp rel32 -- not 0xE8.  A call would push a return
                     // address, shift rsp by 8, and invalidate every stack
                     // offset the stub depends on.
    const int32_t rel = static_cast<int32_t>(delta);
    memcpy(site + 1, &rel, sizeof(rel));

    DWORD ignored = 0;
    VirtualProtect(site, len, old, &ignored);
    FlushInstructionCache(GetCurrentProcess(), site, len);
    return true;
}

bool RestoreBytes(uint8_t* site, const uint8_t* original, size_t len) {
    DetourInstallLock install_lock;
    if (!install_lock.ok()) {
        return false;
    }
    DWORD old = 0;
    if (!VirtualProtect(site, len, PAGE_EXECUTE_READWRITE, &old)) {
        return false;
    }
    memcpy(site, original, len);
    DWORD ignored = 0;
    VirtualProtect(site, len, old, &ignored);
    FlushInstructionCache(GetCurrentProcess(), site, len);
    return true;
}

}  // namespace detour
