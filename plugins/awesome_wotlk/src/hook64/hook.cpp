// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
#include "hook.h"

#include <windows.h>

#include <tlhelp32.h>

#include <cstdio>
#include <cstring>
#include <vector>

#include "detour.h"

namespace hook64 {
namespace {

std::string At(const void* p) {
    char buf[32];
    snprintf(buf, sizeof buf, "%p", p);
    return buf;
}

// The detour jump is a plain five-byte store.  The thread contract in hook.h
// is what makes that safe: `Install`'s caller asserts that no other thread is
// in the bytes, and `InstallQuiesced` checks each one just before this -- a
// check of the moment, not a hold through this write.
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

// The default table: the SDK functions, wrapped so that the quiescent check
// reads the same whichever table it is handed.
HANDLE OpenThreadDefault(DWORD id, DWORD access) {
    return ::OpenThread(access, FALSE, id);
}
DWORD SuspendThreadDefault(HANDLE thread) { return ::SuspendThread(thread); }
BOOL GetExitCodeDefault(HANDLE thread, LPDWORD code) {
    return ::GetExitCodeThread(thread, code);
}

}  // namespace

// Is any thread other than this one standing inside [from, to)?
//
// Suspending is what makes each answer stable: a suspended thread cannot enter
// the region while it is being read, so the instruction pointer that is read
// is the one the answer is about.  The walk releases every thread it suspended
// before it returns, so the guarantee is about the moment of the read, not
// about the write that follows -- that interval is the caller's to accept, as
// it is for `Install`.  The converse -- that suspending proves the thread was
// not already there -- is exactly what is checked.
//
// The snapshot is historical: a thread can end before this walk reaches it.
// Such a thread is skipped rather than treated as unknowable -- it cannot be
// inside a region if it no longer exists -- because the client creates and
// ends threads while the bridge installs its runtime hooks, and refusing on
// one of them would make an install depend on which thread exited when.
// Only a thread that still exists and cannot be opened, suspended or read
// refuses.
bool RegionIsClear(uint8_t* from, size_t len, std::string& error,
                   const QuiesceCalls* calls) {
    const QuiesceCalls defaults = {OpenThreadDefault, SuspendThreadDefault,
                                   GetExitCodeDefault};
    const QuiesceCalls& call = calls ? *calls : defaults;

    const DWORD self = GetCurrentThreadId();
    const DWORD pid = GetCurrentProcessId();

    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap == INVALID_HANDLE_VALUE) {
        error = "cannot enumerate threads to check the hook site";
        return false;
    }

    std::vector<HANDLE> suspended;
    bool ok = true;
    std::string offender;

    THREADENTRY32 te = {};
    te.dwSize = sizeof(te);
    if (Thread32First(snap, &te)) {
        do {
            if (te.th32OwnerProcessID != pid) continue;
            if (te.th32ThreadID == self) continue;

            HANDLE h = call.open_thread(te.th32ThreadID,
                                        THREAD_SUSPEND_RESUME |
                                            THREAD_GET_CONTEXT |
                                            THREAD_QUERY_INFORMATION);
            if (!h) {
                const DWORD open_error = GetLastError();
                // The snapshot is a list of the threads that existed when it
                // was taken, and this walk opens them one at a time.  A
                // thread that ended in between is still in the snapshot and
                // fails to open with ERROR_INVALID_PARAMETER; it no longer
                // exists, so it cannot be standing in the prologue and there
                // is nothing to suspend.  The build-10 world entry produced
                // exactly this: the reaction hook refused on a thread that
                // had gone, and the focus setter's install, a few log lines
                // later, walked the same process and opened every thread it
                // found.  Any other error is still unknowable, and still
                // refuses.
                if (open_error == ERROR_INVALID_PARAMETER) {
                    continue;
                }
                char buf[160];
                snprintf(buf, sizeof buf,
                         "cannot open thread %lu to check the hook site "
                         "(error %lu)",
                         (unsigned long)te.th32ThreadID,
                         (unsigned long)open_error);
                error = buf;
                ok = false;
                break;
            }
            if (call.suspend_thread(h) == (DWORD)-1) {
                // The same race one call later: the open handle keeps the
                // thread object alive, and a thread that has ended cannot be
                // suspended.  Its exit code says whether that is what
                // happened; a thread that ended between the open and here is
                // not inside the prologue either.  A thread still running
                // when the suspend itself fails is unknown, and refuses.
                DWORD exit_code = 0;
                const bool ended = call.get_exit_code(h, &exit_code) != 0 &&
                                   exit_code != STILL_ACTIVE;
                CloseHandle(h);
                if (ended) {
                    continue;
                }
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

    for (HANDLE h : suspended) {
        ResumeThread(h);
        CloseHandle(h);
    }
    CloseHandle(snap);

    if (!ok) {
        error = offender.empty() ? error : offender;
        return false;
    }
    return true;
}

Hook::~Hook() {
    std::string ignored;
    Remove(ignored);
}

bool Hook::Attach(uint8_t* target, void* detour, Trampoline* prebuilt,
                  std::string& error) {
    if (installed()) {
        error = "already attached to " + At(target_);
        return false;
    }
    if (!target || !detour) {
        error = "a hook needs both a target and a detour";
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

    if (!WriteJump(target, tramp_.stolen, detour, error)) {
        VirtualFree(tramp_.code, 0, MEM_RELEASE);
        tramp_ = Trampoline{};
        return false;
    }

    target_ = target;
    return true;
}

bool Hook::Install(uint8_t* target, void* detour, std::string& error) {
    return Attach(target, detour, nullptr, error);
}

bool Hook::InstallQuiesced(uint8_t* target, void* detour, std::string& error) {
    if (installed()) {
        error = "already attached to " + At(target_);
        return false;
    }
    if (!target || !detour) {
        error = "a hook needs both a target and a detour";
        return false;
    }

    // A first pass, unpatched, purely to learn how many bytes would be taken.
    // The sweep has to check the region that will actually be overwritten, and
    // that is not known until the prologue has been decoded.
    Trampoline probe;
    if (!BuildTrampoline(target, detour::kJmpLen, probe, error)) {
        return false;
    }
    if (!RegionIsClear(target, probe.stolen, error)) {
        VirtualFree(probe.code, 0, MEM_RELEASE);
        return false;
    }
    return Attach(target, detour, &probe, error);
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
    return true;
}

}  // namespace hook64
