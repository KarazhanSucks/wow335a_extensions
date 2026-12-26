// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
#include "hook.h"

#include <windows.h>

#include <tlhelp32.h>

#include <cstdio>
#include <cstring>
#include <vector>

#include "detour.h"
#include "memory.h"

namespace hook64 {
namespace {

std::string At(const void* p) {
    char buf[32];
    snprintf(buf, sizeof buf, "%p", p);
    return buf;
}

// ---- cross-DLL install serialization -------------------------------------
//
// Every module in this tree carries a copy of this engine, and two of them
// can install a detour at the same address from different worker threads at
// startup.  Without this lock both read the stock prologue, both patch, and
// the second patch is not a chain, leaving one hook jumping into a stale
// target.  The mutex is session-local and per-process, so separately built
// DLLs share it.  A missing mutex degrades to unsynchronized install; a
// timeout refuses the hook.
class DetourInstallLock {
  public:
    DetourInstallLock() {
        char name[64];
        snprintf(name, sizeof name, "Local\\wow335_detour_install_%lu",
                 static_cast<unsigned long>(GetCurrentProcessId()));
        handle_ = CreateMutexA(nullptr, FALSE, name);
        if (!handle_) {
            OutputDebugStringA("[crash_log] detour lock unavailable; "
                               "installing unsynchronized\n");
            ok_ = true;
            return;
        }
        const DWORD wait = WaitForSingleObject(handle_, 10000);
        owns_ = (wait == WAIT_OBJECT_0) || (wait == WAIT_ABANDONED);
        ok_ = owns_;
        if (!owns_) {
            OutputDebugStringA("[crash_log] detour lock timeout; skipping "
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

bool IsExecutableAddress(const void* p) {
    if (!p) return false;
    MEMORY_BASIC_INFORMATION mbi;
    if (VirtualQuery(p, &mbi, sizeof mbi) != sizeof mbi) return false;
    if (mbi.State != MEM_COMMIT) return false;
    if (mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD)) return false;
    const DWORD executable = PAGE_EXECUTE | PAGE_EXECUTE_READ |
                             PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;
    return (mbi.Protect & executable) != 0;
}

// A live E9/EB at the target means another layer hooked it first.  The
// trampoline will relocate that jump, so Original() calls the previous layer;
// a stale or truncated jump into unmapped memory must be refused instead of
// becoming a crash on the first call.  Mirrors the shared detour engine's
// chained-E9 check.
bool ValidateChainedTarget(uint8_t* target, bool* chained, std::string& error) {
    if (chained != nullptr) *chained = false;
    if (!crashlog::IsReadableRange(target, 1)) {
        error = "the hook site " + At(target) + " is not readable";
        return false;
    }
    const uint8_t opcode = target[0];
    uintptr_t previous = 0;
    if (opcode == 0xE9) {
        if (!crashlog::IsReadableRange(target, 5)) {
            error = "the E9 at " + At(target) + " is not fully readable";
            return false;
        }
        int32_t rel = 0;
        memcpy(&rel, target + 1, sizeof rel);
        previous = reinterpret_cast<uintptr_t>(target) + 5 +
                   static_cast<intptr_t>(rel);
    } else if (opcode == 0xEB) {
        if (!crashlog::IsReadableRange(target, 2)) {
            error = "the EB at " + At(target) + " is not fully readable";
            return false;
        }
        const int8_t rel = static_cast<int8_t>(target[1]);
        previous = reinterpret_cast<uintptr_t>(target) + 2 +
                   static_cast<intptr_t>(rel);
    } else {
        return true;
    }
    if (previous == reinterpret_cast<uintptr_t>(target)) {
        error = "existing jump at " + At(target) + " points to itself; "
                "refusing to chain";
        return false;
    }
    if (!IsExecutableAddress(reinterpret_cast<const void*>(previous))) {
        char message[200];
        snprintf(message, sizeof message,
                 "[crash_log] detour @%p: existing E9 -> %p is not executable; "
                 "skipping\n",
                 static_cast<void*>(target),
                 reinterpret_cast<void*>(previous));
        OutputDebugStringA(message);
        error = "existing jump at " + At(target) + " -> " +
                At(reinterpret_cast<const void*>(previous)) +
                " is not committed executable memory; refusing to chain";
        return false;
    }
    if (chained != nullptr) *chained = true;
    return true;
}

// The detour jump is written with a single atomic store when the site is
// aligned so that the five bytes fall inside one eight-byte word, and the
// three bytes after it can be written harmlessly.  Otherwise the caller's
// thread contract is what makes the write safe, and this reports that it had
// to rely on it.
bool WriteJump(uint8_t* site, size_t room, void* dest, std::string& error) {
    uint8_t* thunk = detour::AllocateThunk(site, dest);
    if (!thunk) {
        error = "no memory within rel32 reach of " + At(site) +
                " to put the jump thunk";
        return false;
    }

    const intptr_t delta = reinterpret_cast<intptr_t>(thunk) -
                           (reinterpret_cast<intptr_t>(site) + detour::kJmpLen);
    if (delta < INT32_MIN || delta > INT32_MAX) {
        error = "the jump thunk for " + At(site) + " is out of rel32 range";
        return false;
    }

    uint8_t bytes[detour::kJmpLen];
    bytes[0] = 0xE9;   // jmp rel32.  Never 0xE8: a call would push a return
                       // address and shift rsp by eight, invalidating every
                       // stack offset the displaced instructions depend on.
    const int32_t rel = static_cast<int32_t>(delta);
    memcpy(bytes + 1, &rel, sizeof(rel));

    DWORD old = 0;
    if (!VirtualProtect(site, room, PAGE_EXECUTE_READWRITE, &old)) {
        error = "cannot make " + At(site) + " writable";
        return false;
    }
    memcpy(site, bytes, sizeof(bytes));
    DWORD ignored = 0;
    VirtualProtect(site, room, old, &ignored);
    FlushInstructionCache(GetCurrentProcess(), site, sizeof(bytes));
    return true;
}

// Is any thread other than this one standing inside [from, to)?  If not, run
// `action` *while every other thread is still suspended*, so a thread cannot
// enter the prologue between the check and the write.
//
// Suspending first is what makes the answer stable: a suspended thread cannot
// enter the region until the action has finished and the threads are resumed.
// The converse -- that suspending proves it was not already there -- is
// exactly what is checked.
template <typename WhileSuspended>
bool RegionIsClear(uint8_t* from, size_t len, std::string& error,
                   WhileSuspended action) {
    const DWORD self = GetCurrentThreadId();
    const DWORD pid = GetCurrentProcessId();

    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap == INVALID_HANDLE_VALUE) {
        error = "cannot enumerate threads to check the hook site";
        return false;
    }

    std::vector<HANDLE> suspended;
    bool ok = true;
    bool acted = false;
    std::string offender;

    THREADENTRY32 te = {};
    te.dwSize = sizeof(te);
    if (Thread32First(snap, &te)) {
        do {
            if (te.th32OwnerProcessID != pid) continue;
            if (te.th32ThreadID == self) continue;

            HANDLE h = OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT |
                                      THREAD_QUERY_INFORMATION,
                                  FALSE, te.th32ThreadID);
            if (!h) {
                char buf[128];
                snprintf(buf, sizeof buf,
                         "cannot open thread %lu to check the hook site",
                         (unsigned long)te.th32ThreadID);
                error = buf;
                ok = false;
                break;
            }
            if (SuspendThread(h) == (DWORD)-1) {
                CloseHandle(h);
                error = "cannot suspend a thread to check the hook site";
                ok = false;
                break;
            }
            suspended.push_back(h);

            CONTEXT ctx = {};
            ctx.ContextFlags = CONTEXT_CONTROL;
            if (!GetThreadContext(h, &ctx)) {
                // Suspended but unreadable.  Unknowable is not clear.
                error = "cannot read a suspended thread's instruction pointer";
                ok = false;
                break;
            }
#if defined(_M_X64) || defined(__x86_64__)
            const uintptr_t rip = static_cast<uintptr_t>(ctx.Rip);
#else
            const uintptr_t rip = static_cast<uintptr_t>(ctx.Eip);
#endif
            if (rip >= reinterpret_cast<uintptr_t>(from) &&
                rip < reinterpret_cast<uintptr_t>(from) + len) {
                char buf[160];
                snprintf(buf, sizeof buf,
                         "thread %lu is executing inside the prologue at %s",
                         (unsigned long)te.th32ThreadID, At(from).c_str());
                offender = buf;
                ok = false;
                break;
            }
        } while (Thread32Next(snap, &te));
    }

    if (ok) {
        acted = action();
        if (!acted && error.empty()) {
            error = "the patch was refused while the process was quiesced";
        }
    }

    for (HANDLE h : suspended) {
        ResumeThread(h);
        CloseHandle(h);
    }
    CloseHandle(snap);

    if (!ok) {
        error = offender.empty() ? error : offender;
        return false;
    }
    return acted;
}

}  // namespace

Hook::~Hook() {
    std::string ignored;
    Remove(ignored);
}

bool Hook::Attach(uint8_t* target, void* detour, Trampoline* prebuilt,
                  void** original, std::string& error) {
    if (original) *original = nullptr;
    if (installed()) {
        error = "already attached to " + At(target_);
        return false;
    }
    if (!target || !detour) {
        error = "a hook needs both a target and a detour";
        return false;
    }

    bool chained = false;
    if (!ValidateChainedTarget(target, &chained, error)) {
        return false;
    }

    if (prebuilt) {
        // InstallQuiesced has already decoded the prologue to find out which
        // region to check.  Building it a second time would allocate and free
        // a second page and, worse, would leave a window in which the two
        // decodes could disagree -- they cannot, since nothing has patched the
        // target in between, but not having the window is better than
        // reasoning about it.
        tramp_ = *prebuilt;
        *prebuilt = Trampoline{};
    } else if (!BuildTrampoline(target, detour::kJmpLen, tramp_, error)) {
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

    memcpy(saved_, target, tramp_.stolen);

    // Publish the original before the entry can reach the detour.  A thread
    // that hits the freshly written jump immediately must be able to call the
    // displaced instructions; assigning this after WriteJump is a race.
    if (original) *original = tramp_.Original();

    if (!WriteJump(target, tramp_.stolen, detour, error)) {
        if (original) *original = nullptr;
        VirtualFree(tramp_.code, 0, MEM_RELEASE);
        tramp_ = Trampoline{};
        return false;
    }

    target_ = target;
    chained_ = chained;
    return true;
}

bool Hook::Install(uint8_t* target, void* detour, std::string& error) {
    // One installer at a time across every module using this engine.  The
    // lock is taken before anything reads or patches the target.
    DetourInstallLock installLock;
    if (!installLock.ok()) {
        error = "detour install lock timeout; skipping this hook";
        return false;
    }
    return Attach(target, detour, nullptr, nullptr, error);
}

bool Hook::InstallQuiesced(uint8_t* target, void* detour, std::string& error) {
    return InstallQuiesced(target, detour, nullptr, error);
}

bool Hook::InstallQuiesced(uint8_t* target, void* detour, void** original,
                           std::string& error) {
    if (original) *original = nullptr;
    if (installed()) {
        error = "already attached to " + At(target_);
        return false;
    }
    if (!target || !detour) {
        error = "a hook needs both a target and a detour";
        return false;
    }

    // Serialize with every other module using this engine.  Take the lock
    // before suspending threads: a mutex holder that got suspended while
    // another installer waited would only time out.
    DetourInstallLock installLock;
    if (!installLock.ok()) {
        error = "detour install lock timeout; skipping this hook";
        return false;
    }

    bool chained = false;
    if (!ValidateChainedTarget(target, &chained, error)) {
        return false;
    }

    // A first pass, unpatched, purely to learn how many bytes would be taken.
    // The sweep has to check the region that will actually be overwritten, and
    // that is not known until the prologue has been decoded.
    Trampoline probe;
    if (!BuildTrampoline(target, detour::kJmpLen, probe, error)) {
        return false;
    }
    // Attach while the sweep still holds every other thread suspended, so no
    // thread can enter the prologue between the check and the write.
    const bool installed = RegionIsClear(
        target, probe.stolen, error,
        [&]() { return Attach(target, detour, &probe, original, error); });
    if (!installed && probe.code) {
        VirtualFree(probe.code, 0, MEM_RELEASE);
    }
    return installed;
}

bool Hook::Reinstall(void* detour, std::string& error) {
    if (!installed()) {
        error = "no hook to reinstall";
        return false;
    }
    if (!detour) {
        error = "reinstall needs a detour";
        return false;
    }
    return WriteJump(target_, tramp_.stolen, detour, error);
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
