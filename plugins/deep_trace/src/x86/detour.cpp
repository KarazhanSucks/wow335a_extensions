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

bool IsOneByteOpcode(uint8_t b) {
    // Conservative set: push/pop, nop, int3, leave, ret.
    if (b >= 0x50 && b <= 0x5F) return true;
    if (b == 0x90 || b == 0xCC || b == 0xC9 || b == 0xC3) return true;
    return false;
}

// Islands are 0x10000 bytes each; record them so the snapshot can ignore
// code the tracer itself allocated.
const int kMaxIslands = 64;
uintptr_t g_islandBase[kMaxIslands];
size_t g_islandSize[kMaxIslands];
int g_islandCount = 0;

void RecordIsland(uint8_t* island) {
    if (g_islandCount >= kMaxIslands) return;
    g_islandBase[g_islandCount] = (uintptr_t)island;
    g_islandSize[g_islandCount] = 0x10000;
    g_islandCount++;
}

// ---- cross-DLL install serialization -------------------------------------
//
// Every module in this tree carries a copy of this engine, and two of them
// can install a detour at the same address from different worker threads at
// startup.  Without this lock both read the stock prologue, both patch, and
// the second patch is not a chain: on 2026-11-13 that left the inbound
// dispatcher (0x631FE0) jumping into the heap.  The mutex is session-local
// and per-process, so separately built DLLs share it.
class DetourInstallLock {
  public:
    DetourInstallLock() {
        char name[64];
        std::snprintf(name, sizeof(name), "Local\\wow335_detour_install_%lu",
                (unsigned long)GetCurrentProcessId());
        handle_ = CreateMutexA(nullptr, FALSE, name);
        if (!handle_) {
            OutputDebugStringA("[deep_trace] detour lock unavailable; installing "
                               "unsynchronized\n");
            ok_ = true;
            return;
        }
        const DWORD wait = WaitForSingleObject(handle_, 10000);
        owns_ = (wait == WAIT_OBJECT_0) || (wait == WAIT_ABANDONED);
        ok_ = owns_;
        if (!owns_) {
            OutputDebugStringA("[deep_trace] detour lock timeout; skipping this hook\n");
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

bool IsDetourIsland(uintptr_t base, size_t size) {
    uintptr_t end = base + size;
    for (int i = 0; i < g_islandCount; i++) {
        uintptr_t b = g_islandBase[i];
        uintptr_t e = b + g_islandSize[i];
        if (base < e && b < end) return true;
    }
    return false;
}

size_t DetourPrologueLen(const uint8_t* h, size_t n) {
    if (!h || n < 12) return 0;

    // The only hard requirement is that the copied range ends on an
    // instruction boundary and covers at least 5 bytes.  Take the SHORTEST
    // such range: every byte left at target+len executes in place after the
    // trampoline jumps back, exactly as if the prologue had not been moved.
    // Longer copies buy nothing and every extra byte is another chance to
    // split an instruction.

    // 8B FF          mov edi, edi        (2)
    // 55             push ebp            (1)
    // 8B EC          mov ebp, esp        (2)
    // = 5 bytes, a boundary no matter what follows.  This is the usual
    // hotpatch entry (and the Win11 ws2_32 exports all use it).
    if (h[0] == 0x8B && h[1] == 0xFF && h[2] == 0x55 && h[3] == 0x8B &&
        h[4] == 0xEC) {
        return 5;
    }
    // FF 25 <imm32>  jmp dword ptr [imm32]  (6, whole instruction).
    if (h[0] == 0xFF && h[1] == 0x25) {
        return 6;
    }
    // 55 8B EC is only 3 bytes, so one following whole instruction must be
    // included.  Anything not recognized here is skipped, never guessed.
    if (h[0] == 0x55 && h[1] == 0x8B && h[2] == 0xEC) {
        if (h[3] == 0x8B && h[4] == 0xFF) return 5;  // mov edi, edi   (2)
        if (h[3] == 0x6A && h[4] == 0xFF) return 5;  // push -1        (2)
        if (h[3] == 0x83 && h[4] == 0xEC) return 6;  // sub esp, imm8  (3)
        if (h[3] == 0x81 && h[4] == 0xEC) return 9;  // sub esp, imm32 (6)
        if (IsOneByteOpcode(h[3]) && IsOneByteOpcode(h[4])) return 5;
        return 0;
    }
    // Already detoured: chain through the previous hook.
    if (h[0] == 0xE9) return 5;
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

    // Never touch an address that is not mapped here.
    MEMORY_BASIC_INFORMATION mbi;
    if (!VirtualQuery(head, &mbi, sizeof(mbi)) || mbi.State != MEM_COMMIT) {
        OutputDebugStringA("[deep_trace] detour target not mapped; skipping\n");
        return false;
    }

    // The live head decides, not `expected`: expected came from this same
    // read, so the memcmp below always succeeds.  Check for an existing detour
    // FIRST, or a stock-looking "copy the prologue" install silently copies
    // someone else's E9.  Sandboxie hooks the ws2_32 entry points exactly this
    // way, and its rel32 is relative to its own location: copied to an island
    // 0xA7FEB0 bytes away it lands in unmapped memory (the 2026-10-24 crash).
    bool stock = false;
    if (head[0] == 0xE9) {
        // Already hooked: chain through the previous hook instead of copying
        // its jump.  A 32-bit E9 wraps within the address space, as the CPU's
        // (EIP + 5 + rel32) does.
        int32_t rel = *(const int32_t*)(head + 1);
        uintptr_t previous =
            (uintptr_t)(uint32_t)((uint32_t)target + 5u + (uint32_t)rel);
        MEMORY_BASIC_INFORMATION prevMbi;
        if (IsDetourIsland(previous, 1) ||
            !VirtualQuery((const void*)previous, &prevMbi, sizeof(prevMbi)) ||
            prevMbi.State != MEM_COMMIT ||
            !(prevMbi.Protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ |
                                 PAGE_EXECUTE_READWRITE |
                                 PAGE_EXECUTE_WRITECOPY))) {
            // Chaining into our own island would recurse through this hook;
            // chaining into unmapped memory would crash on the first call.
            char msg[160];
            std::snprintf(msg, sizeof(msg),
                          "[deep_trace] detour @0x%08X: existing E9 -> "
                          "0x%08X unusable; skipping\n",
                          (unsigned)target, (unsigned)previous);
            OutputDebugStringA(msg);
            return false;
        }
        trampoline = (void*)previous;
        chained = true;
    } else if (memcmp(head, expected, expectedLen) == 0) {
        // Stock target: relocate the prologue into an island trampoline.
        stock = true;
    } else {
        // Unknown bytes: wrong build or a different patch.  Skip.
        char msg[160];
        std::snprintf(msg, sizeof(msg),
                      "[deep_trace] detour @0x%08X: unexpected bytes; skipping\n",
                      (unsigned)target);
        OutputDebugStringA(msg);
        return false;
    }

    island = AllocIslandNear(target);
    if (!island) {
        return false;
    }
    RecordIsland(island);
    // Stub: FF 25 <slot> where <slot> holds hookFn.
    island[0] = 0xFF;
    island[1] = 0x25;
    *(uint32_t*)(island + 2) = (uint32_t)(island + 6);
    *(uint32_t*)(island + 6) = (uint32_t)hookFn;
    if (stock) {
        uint8_t* t = island + 32;
        memcpy(t, head, expectedLen);
        t[expectedLen] = 0xE9;
        *(int32_t*)(t + expectedLen + 1) =
            (int32_t)((target + expectedLen) - ((uintptr_t)(t + expectedLen) + 5));
        trampoline = t;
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
