// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cstdio>
#include <cstring>
#include "detour.h"

namespace {

// Allocate a small executable block as close as possible to `target`
// (the head's E9 must reach the island with a rel32).
uint8_t* AllocIslandNear(uintptr_t target) {
    uintptr_t addr = (target + 0xFFFF) & ~(uintptr_t)0xFFFF;
    for (int pass = 0; pass < 2; pass++) {
        for (int i = 0; i < 4096; i++) {
            void* p = VirtualAlloc((void*)addr, 0x10000, MEM_RESERVE | MEM_COMMIT,
                                   PAGE_EXECUTE_READWRITE);
            if (p) {
                return (uint8_t*)p;
            }
            addr = pass == 0 ? addr + 0x10000 : addr - 0x10000;
        }
        addr = (target & ~(uintptr_t)0xFFFF) - 0x10000;
    }
    return nullptr;
}

// ---- cross-DLL install serialization -------------------------------------
//
// Every module in this tree carries a copy of this engine, and two of them
// can install a detour at the same address from different worker threads at
// startup.  Without this lock both read the stock prologue, both patch, and
// the second patch is not a chain, leaving an inbound dispatcher jumping into
// the heap.  The mutex is session-local and per-process, so separately built
// DLLs share it.
class DetourInstallLock {
  public:
    DetourInstallLock() {
        char name[64];
        snprintf(name, sizeof(name), "Local\\wow335_detour_install_%lu",
                (unsigned long)GetCurrentProcessId());
        handle_ = CreateMutexA(nullptr, FALSE, name);
        if (!handle_) {
            OutputDebugStringA("[crash_log] detour lock unavailable; installing "
                               "unsynchronized\n");
            ok_ = true;
            return;
        }
        const DWORD wait = WaitForSingleObject(handle_, 10000);
        owns_ = (wait == WAIT_OBJECT_0) || (wait == WAIT_ABANDONED);
        ok_ = owns_;
        if (!owns_) {
            OutputDebugStringA("[crash_log] detour lock timeout; skipping this hook\n");
        }
    }
    ~DetourInstallLock() {
        if (owns_) {
            ReleaseMutex(handle_);
        }
        if (handle_) {
            CloseHandle(handle_);
        }
    }
    bool ok() const { return ok_; }

  private:
    HANDLE handle_ = nullptr;
    bool owns_ = false;
    bool ok_ = false;
};

}  // namespace

size_t DetourKernel32PrologueLen(const uint8_t* head, size_t headLen) {
    if (!head || headLen < 12) return 0;
    // (a) 8B FF 55 8B EC 5D FF 25 imm32   (2+1+2+1+6 = 12 bytes)
    if (head[0] == 0x8B && head[1] == 0xFF && head[2] == 0x55 &&
        head[3] == 0x8B && head[4] == 0xEC && head[5] == 0x5D &&
        head[6] == 0xFF && head[7] == 0x25) {
        return 12;
    }
    // (b) FF 25 imm32
    if (head[0] == 0xFF && head[1] == 0x25) {
        return 6;
    }
    // (c) 55 8B EC 6A FF 68 imm32   (1+2+2+5 = 10 bytes)
    if (head[0] == 0x55 && head[1] == 0x8B && head[2] == 0xEC &&
        head[3] == 0x6A && head[4] == 0xFF && head[5] == 0x68) {
        return 10;
    }
    // (d) 8B FF 55 8B EC
    if (head[0] == 0x8B && head[1] == 0xFF && head[2] == 0x55 &&
        head[3] == 0x8B && head[4] == 0xEC) {
        return 5;
    }
    // (e) E9 rel32 (already detoured: handled by InstallDetour chaining)
    if (head[0] == 0xE9) {
        return 5;
    }
    return 0;
}

// Island layout (64 bytes used):
//   +0 : stub       FF 25 <abs hookFn>
//   +32: trampoline [relocated prologue][E9 -> target+expectedLen]
bool InstallDetour(uintptr_t target, const uint8_t* expected, size_t expectedLen,
                   void* hookFn, void** trampolineOut, bool* chainedOut) {
    // One installer at a time across every module using this engine.
    DetourInstallLock installLock;
    if (!installLock.ok()) {
        return false;
    }

    uint8_t* head = (uint8_t*)target;
    uint8_t* island = nullptr;
    void* trampoline = nullptr;
    bool chained = false;

    // Never touch an address that is not mapped here (e.g. the DLL was
    // loaded outside the game, or a different client build).
    MEMORY_BASIC_INFORMATION mbi;
    if (!VirtualQuery(head, &mbi, sizeof(mbi)) || mbi.State != MEM_COMMIT) {
        OutputDebugStringA("[crash_log] detour target not mapped; skipping\n");
        return false;
    }

    if (memcmp(head, expected, expectedLen) == 0) {
        // Stock client: relocate the prologue into the island trampoline.
        island = AllocIslandNear(target);
        if (!island) {
            return false;
        }
        // Stub: FF 25 <slot> where <slot> holds hookFn (the disp32 is the
        // address of the pointer slot, not the target itself).
        island[0] = 0xFF;
        island[1] = 0x25;
        *(uint32_t*)(island + 2) = (uint32_t)(island + 6);
        *(uint32_t*)(island + 6) = (uint32_t)hookFn;
        uint8_t* t = island + 32;
        memcpy(t, head, expectedLen);
        t[expectedLen] = 0xE9;
        *(int32_t*)(t + expectedLen + 1) =
            (int32_t)((target + expectedLen) - ((uintptr_t)(t + expectedLen) + 5));
        trampoline = t;
    } else if (head[0] == 0xE9) {
        // Already hooked: chain through the previous hook instead of copying
        // its jump (a copied rel32 would point at the wrong place).  Verify
        // the target is committed executable memory first: a stale or
        // truncated E9 must not become a jump into the heap.
        int32_t rel = *(int32_t*)(head + 1);
        const uintptr_t previous =
            (uintptr_t)(uint32_t)((uint32_t)target + 5u + (uint32_t)rel);
        MEMORY_BASIC_INFORMATION prevMbi;
        if (!VirtualQuery((const void*)previous, &prevMbi, sizeof(prevMbi)) ||
            prevMbi.State != MEM_COMMIT ||
            !(prevMbi.Protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ |
                                 PAGE_EXECUTE_READWRITE |
                                 PAGE_EXECUTE_WRITECOPY))) {
            char prevMsg[160];
            snprintf(prevMsg, sizeof(prevMsg),
                     "[crash_log] detour @0x%08X: existing E9 -> 0x%08X is not "
                     "executable; skipping\n",
                     (unsigned)target, (unsigned)previous);
            OutputDebugStringA(prevMsg);
            return false;
        }
        trampoline = (void*)previous;
        chained = true;
        island = AllocIslandNear(target);
        if (!island) {
            return false;
        }
        island[0] = 0xFF;
        island[1] = 0x25;
        *(uint32_t*)(island + 2) = (uint32_t)(island + 6);
        *(uint32_t*)(island + 6) = (uint32_t)hookFn;
    } else {
        // Unknown bytes: wrong client build or a different patch.  Skip.
        char msg[160];
        snprintf(msg, sizeof(msg),
                 "[crash_log] detour @0x%08X: unexpected bytes (wrong client build?); "
                 "skipping\n",
                 (unsigned)target);
        OutputDebugStringA(msg);
        return false;
    }

    // Patch the head.  The rel32 is written first and the E9 opcode last so
    // the detour becomes visible as an atomic-ish 1-byte switch.
    DWORD oldProtect = 0;
    if (!VirtualProtect(head, 5, PAGE_EXECUTE_READWRITE, &oldProtect)) {
        return false;
    }
    *(int32_t*)(head + 1) = (int32_t)((uintptr_t)island - (target + 5));
    head[0] = 0xE9;
    VirtualProtect(head, 5, oldProtect, &oldProtect);
    FlushInstructionCache(GetCurrentProcess(), head, 5);

    *trampolineOut = trampoline;
    *chainedOut = chained;
    return true;
}
