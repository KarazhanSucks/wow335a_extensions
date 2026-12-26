// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
#include "hook.h"

#include <windows.h>

#include <cstdio>
#include <cstring>

#include "detour.h"
#include "memory.h"

namespace hook64 {
namespace {

std::string At(const void* p) {
    char buf[32];
    std::snprintf(buf, sizeof buf, "%p", p);
    return buf;
}

// ---- cross-DLL install serialization -------------------------------------
//
// Every module in this tree carries a copy of this engine, and two of them
// can install a detour at the same address from different worker threads at
// startup.  Without this lock both read the stock prologue, both patch, and
// the second patch is not a chain: on 2026-11-13 that left the inbound
// dispatcher jumping into the heap.  The mutex is session-local and
// per-process, so separately built DLLs share it.  Same name and 10 s wait as
// the shared detour engine; a missing mutex degrades to unsynchronized install, a
// timeout refuses the hook.
class DetourInstallLock {
  public:
    DetourInstallLock() {
        char name[64];
        std::snprintf(name, sizeof name, "Local\\wow335_detour_install_%lu",
                      static_cast<unsigned long>(GetCurrentProcessId()));
        handle_ = CreateMutexA(nullptr, FALSE, name);
        if (!handle_) {
            OutputDebugStringA("[deep_trace] detour lock unavailable; "
                               "installing unsynchronized\n");
            ok_ = true;
            return;
        }
        const DWORD wait = WaitForSingleObject(handle_, 10000);
        owns_ = (wait == WAIT_OBJECT_0) || (wait == WAIT_ABANDONED);
        ok_ = owns_;
        if (!owns_) {
            OutputDebugStringA("[deep_trace] detour lock timeout; skipping "
                               "this hook\n");
        }
    }
    ~DetourInstallLock() {
        if (owns_) ReleaseMutex(handle_);
        if (handle_) CloseHandle(handle_);
    }
    bool ok() const { return ok_; }

  private:
    HANDLE handle_ = nullptr;
    bool owns_ = false;
    bool ok_ = false;
};

bool IsExecutableAddress(uintptr_t address) {
    MEMORY_BASIC_INFORMATION mbi;
    if (VirtualQuery(reinterpret_cast<LPCVOID>(address), &mbi, sizeof mbi) !=
        sizeof mbi) {
        return false;
    }
    if (mbi.State != MEM_COMMIT) return false;
    if ((mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD)) != 0) return false;
    const DWORD executable = PAGE_EXECUTE | PAGE_EXECUTE_READ |
                             PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;
    return (mbi.Protect & executable) != 0;
}

// A live E9/EB at the target means another layer hooked it first.  The
// trampoline will relocate that jump, so Original() calls the previous layer;
// a stale or truncated jump into unmapped memory must be refused instead of
// becoming a crash on the first call.  Mirrors the shared engine's chained-E9
// check.
bool ValidateChainedTarget(uint8_t* target, const deeptrace::OwnCode* own,
                           bool* chained, std::string& error) {
    if (chained != nullptr) *chained = false;
    uint8_t head[5] = {};
    if (!deeptrace::memory::SafeReadBytes(target, head, sizeof head)) {
        error = "the hook site " + At(target) + " is not readable";
        return false;
    }
    uintptr_t previous = 0;
    if (head[0] == 0xE9) {
        int32_t rel = 0;
        std::memcpy(&rel, head + 1, sizeof rel);
        previous = reinterpret_cast<uintptr_t>(target) + 5 +
                   static_cast<intptr_t>(rel);
        if (chained != nullptr) *chained = true;
    } else if (head[0] == 0xEB) {
        const int8_t rel = static_cast<int8_t>(head[1]);
        previous = reinterpret_cast<uintptr_t>(target) + 2 +
                   static_cast<intptr_t>(rel);
        if (chained != nullptr) *chained = true;
    } else {
        return true;
    }
    if (own != nullptr && own->Contains(previous)) {
        error = "existing jump at " + At(target) + " points into this "
                "module's own thunk; refusing to chain";
        return false;
    }
    if (!IsExecutableAddress(previous)) {
        char message[200];
        std::snprintf(message, sizeof message,
                      "[deep_trace] detour @%p: existing jump -> %p is not "
                      "committed executable memory; skipping\n",
                      static_cast<void*>(target),
                      reinterpret_cast<void*>(previous));
        OutputDebugStringA(message);
        error = "existing jump at " + At(target) + " -> " +
                At(reinterpret_cast<void*>(previous)) +
                " is not committed executable memory; refusing to chain";
        return false;
    }
    return true;
}

// `jmp qword ptr [rip+0]` (six bytes) followed by the eight-byte address.
// Matches src/common/detour.cpp's thunk layout; named here so the OwnCode
// record covers the whole thing.
constexpr size_t kThunkBytes = 6 + sizeof(void*);

// What AllocateNear actually reserved: at least one allocation granularity.
// Recording only the used bytes would leave the rest of the tracer's own page
// looking like a non-image executable region in the disconnect snapshot.
size_t AllocationSpan(size_t used) {
    SYSTEM_INFO info = {};
    GetSystemInfo(&info);
    const size_t granularity = info.dwAllocationGranularity
                                   ? info.dwAllocationGranularity
                                   : 0x10000u;
    return used > granularity ? used : granularity;
}

// The five-byte jump is not written as one atomic unit.  The caller's thread
// contract -- installation from the plugin loader's early startup thread,
// which the 32-bit build also assumed -- is what makes the write safe.  The
// engine relies on that caller contract rather than suspending other threads
// around the patch.
//
// Only five bytes are written, exactly as the reference did: the rest of the
// displaced region stays as it was, is covered by `saved_`, and is restored by
// Remove.  Control never falls through it -- the E9 leaves the region.
bool WriteJump(uint8_t* site, size_t room, void* dest,
               deeptrace::OwnCode* own, std::string& error) {
    uint8_t* thunk = detour::AllocateThunk(site, dest);
    if (!thunk) {
        error = "no memory within rel32 reach of " + At(site) +
                " to put the jump thunk";
        return false;
    }

    const intptr_t delta = reinterpret_cast<intptr_t>(thunk) -
                           (reinterpret_cast<intptr_t>(site) + detour::kJmpLen);
    if (delta < INT32_MIN || delta > INT32_MAX) {
        VirtualFree(thunk, 0, MEM_RELEASE);
        error = "the jump thunk for " + At(site) + " is out of rel32 range";
        return false;
    }

    uint8_t bytes[detour::kJmpLen];
    bytes[0] = 0xE9;   // jmp rel32.  Never 0xE8: a call would push a return
                       // address and shift rsp by eight, invalidating every
                       // stack offset the displaced instructions depend on.
    const int32_t rel = static_cast<int32_t>(delta);
    std::memcpy(bytes + 1, &rel, sizeof(rel));

    DWORD old = 0;
    if (!VirtualProtect(site, room, PAGE_EXECUTE_READWRITE, &old)) {
        VirtualFree(thunk, 0, MEM_RELEASE);
        error = "cannot make " + At(site) + " writable";
        return false;
    }
    std::memcpy(site, bytes, sizeof(bytes));
    DWORD ignored = 0;
    VirtualProtect(site, room, old, &ignored);
    FlushInstructionCache(GetCurrentProcess(), site, sizeof(bytes));

    if (own != nullptr) {
        own->Add(reinterpret_cast<uintptr_t>(thunk),
                 AllocationSpan(kThunkBytes));
    }
    return true;
}

}  // namespace

Hook::~Hook() {
    std::string ignored;
    Remove(ignored);
}

bool Hook::Install(uint8_t* target, void* detour, void* volatile* original_out,
                   deeptrace::OwnCode* own, std::string& error) {
    if (original_out != nullptr) *original_out = nullptr;
    if (installed()) {
        error = "already attached to " + At(target_);
        return false;
    }
    if (!target || !detour) {
        error = "a hook needs both a target and a detour";
        return false;
    }

    // One installer at a time across every module using this engine.
    DetourInstallLock installLock;
    if (!installLock.ok()) {
        error = "detour install lock timeout; skipping this hook";
        return false;
    }

    bool chained = false;
    if (!ValidateChainedTarget(target, own, &chained, error)) {
        return false;
    }

    if (!BuildTrampoline(target, detour::kJmpLen, tramp_, error)) {
        return false;
    }
    if (tramp_.stolen > sizeof(saved_)) {
        // Not reachable with a five-byte jump -- five bytes of instructions
        // occupy at most two instructions of fifteen -- but a silent overflow
        // here would corrupt the stack, so it is checked rather than reasoned
        // about.
        VirtualFree(tramp_.code, 0, MEM_RELEASE);
        tramp_ = Trampoline{};
        error = "the prologue at " + At(target) + " is unexpectedly large";
        return false;
    }

    std::memcpy(saved_, target, tramp_.stolen);
    if (own != nullptr) {
        own->Add(reinterpret_cast<uintptr_t>(tramp_.code),
                 AllocationSpan(tramp_.size));
    }

    // Published before the entry is touched.  Any thread that reaches the
    // detour from the first patched instruction onward finds a live original.
    if (original_out != nullptr) *original_out = tramp_.Original();

    if (!WriteJump(target, tramp_.stolen, detour, own, error)) {
        if (original_out != nullptr) *original_out = nullptr;
        VirtualFree(tramp_.code, 0, MEM_RELEASE);
        tramp_ = Trampoline{};
        return false;
    }

    target_ = target;
    chained_ = chained;
    return true;
}

bool Hook::Remove(std::string& error) {
    if (!installed()) return true;

    if (!detour::RestoreBytes(target_, saved_, tramp_.stolen)) {
        error = "cannot restore the prologue at " + At(target_);
        return false;
    }
    if (tramp_.code) {
        VirtualFree(tramp_.code, 0, MEM_RELEASE);
    }
    tramp_ = Trampoline{};
    target_ = nullptr;
    chained_ = false;
    return true;
}

}  // namespace hook64
