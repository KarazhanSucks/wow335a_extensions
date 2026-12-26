// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
#include "freeze.h"

#include <cstdio>
#include <cstring>

#include "events.h"
#include "memory.h"
#include "report.h"

namespace deeptrace {
namespace freeze {
namespace {

// Pump heartbeat written by HookPeekMessageA on the main thread and read by
// the watchdog.  Interlocked 64-bit accesses keep the pair lock-free.
alignas(8) volatile LONG64 g_pumpTick64 = 0;
volatile LONG g_pumpThreadId = 0;
volatile LONG g_pumpCount = 0;

bool IsExecutableAddress(uintptr_t address) {
    MEMORY_BASIC_INFORMATION mbi;
    if (VirtualQuery(reinterpret_cast<LPCVOID>(address), &mbi, sizeof mbi) !=
        sizeof mbi) {
        return false;
    }
    if (mbi.State != MEM_COMMIT) return false;
    if ((mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) != 0) return false;
    return events::IsExecutableProtect(mbi.Protect);
}

struct FreezeSample {
    bool ok = false;
    DWORD error = 0;
    uintptr_t rip = 0;
    uintptr_t rsp = 0;
    uintptr_t rbp = 0;
    uintptr_t chain[24] = {};
    int chain_count = 0;
    BYTE stack[32768] = {};
    SIZE_T stack_len = 0;
};

FreezeSample g_freezeSample;

// Runs with `thread_id` suspended: only VirtualQuery and ReadProcessMemory,
// never the module table lock, the log lock or any allocation.
bool CaptureFreezeSample(DWORD thread_id, FreezeSample* sample,
                         unsigned stack_bytes) {
    sample->ok = false;
    sample->error = 0;
    sample->rip = 0;
    sample->rsp = 0;
    sample->rbp = 0;
    sample->chain_count = 0;
    sample->stack_len = 0;

    HANDLE thread = OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT |
                                   THREAD_QUERY_INFORMATION,
                               FALSE, thread_id);
    if (thread == nullptr) {
        sample->error = GetLastError();
        return false;
    }
    if (SuspendThread(thread) == static_cast<DWORD>(-1)) {
        sample->error = GetLastError();
        CloseHandle(thread);
        return false;
    }

    alignas(16) CONTEXT context;
    std::memset(&context, 0, sizeof context);
    context.ContextFlags = CONTEXT_CONTROL;
    const BOOL context_ok = GetThreadContext(thread, &context);
    if (context_ok) {
        sample->rip = static_cast<uintptr_t>(context.Rip);
        sample->rsp = static_cast<uintptr_t>(context.Rsp);
        sample->rbp = static_cast<uintptr_t>(context.Rbp);

        // x64 frame-pointer chain: [rbp] is the caller's rbp and [rbp+8] the
        // return address (the 32-bit reference's [ebp+0]/[ebp+4] widened to
        // qwords).  ReadProcessMemory, not memcpy: a frame can be outside the
        // stack or torn down while we inspect it.  Most x64 code omits frame
        // pointers, so this may be empty; the raw stack scan below is the
        // fallback.
        uintptr_t frame = sample->rbp;
        const uintptr_t stack_low = sample->rsp;
        const uintptr_t window = 0x100000u;  // 1 MB sanity window
        const uintptr_t stack_high =
            stack_low <= UINTPTR_MAX - window ? stack_low + window
                                              : UINTPTR_MAX;
        for (int i = 0; i < 24; ++i) {
            if (frame == 0 || frame < stack_low ||
                frame > stack_high - 2 * sizeof(uintptr_t) ||
                (frame % sizeof(uintptr_t)) != 0) {
                break;
            }
            uintptr_t slots[2] = {0, 0};
            SIZE_T got = 0;
            if (!ReadProcessMemory(GetCurrentProcess(),
                                   reinterpret_cast<LPCVOID>(frame), slots,
                                   sizeof slots, &got) ||
                got != sizeof slots) {
                break;
            }
            const uintptr_t next = slots[0];
            const uintptr_t ret = slots[1];
            if (ret >= 0x10000u && sample->chain_count < 24) {
                sample->chain[sample->chain_count++] = ret;
            }
            if (next <= frame ||
                next > stack_high - 2 * sizeof(uintptr_t)) {
                break;
            }
            frame = next;
        }

        DWORD bytes = static_cast<DWORD>(stack_bytes);
        if (bytes > sizeof sample->stack) {
            bytes = static_cast<DWORD>(sizeof sample->stack);
        }
        if (bytes != 0 && sample->rsp >= 0x10000u) {
            // Clamp to the readable region that contains RSP: reading past
            // the top of the stack (an uncommitted guard page) makes RPM fail
            // as a whole, which left the raw scan empty on some runs.
            MEMORY_BASIC_INFORMATION mbi;
            bool readable = false;
            if (VirtualQuery(reinterpret_cast<LPCVOID>(sample->rsp), &mbi,
                             sizeof mbi) == sizeof mbi &&
                mbi.State == MEM_COMMIT && events::IsReadableProtect(mbi.Protect)) {
                const uintptr_t region_end =
                    reinterpret_cast<uintptr_t>(mbi.BaseAddress) +
                    mbi.RegionSize;
                if (region_end > sample->rsp) {
                    const size_t available =
                        static_cast<size_t>(region_end - sample->rsp);
                    if (bytes > available) bytes = static_cast<DWORD>(available);
                    readable = bytes != 0;
                }
            }
            if (readable) {
                SIZE_T got = 0;
                if (ReadProcessMemory(GetCurrentProcess(),
                                      reinterpret_cast<LPCVOID>(sample->rsp),
                                      sample->stack, bytes, &got)) {
                    sample->stack_len = got & ~static_cast<SIZE_T>(7u);
                }
            }
        }
    } else {
        sample->error = GetLastError();
    }

    ResumeThread(thread);
    CloseHandle(thread);
    sample->ok = context_ok != FALSE;
    return sample->ok;
}

bool AppendItem(char* items, size_t capacity, int& used, const char* text) {
    if (text == nullptr || used < 0) return false;
    const int n = std::snprintf(items + used, capacity - static_cast<size_t>(used),
                                " %s", text);
    if (n <= 0 || static_cast<size_t>(used + n) >= capacity) return false;
    used += n;
    return true;
}

void LogFreezeSample(int index, const FreezeSample* sample) {
    if (!sample->ok) {
        LogLine(report::FreezeSampleUnavailableLine(
            index, static_cast<unsigned long>(sample->error)));
        return;
    }

    char rip[160];
    DescribeAddress(sample->rip, rip, sizeof rip);
    LogLine(report::FreezeSampleLine(index, rip, sample->rsp, sample->rbp));

    char items[900];
    items[0] = '\0';
    int used = 0;
    int shown = 0;
    for (int i = 0; i < sample->chain_count && shown < 12; ++i) {
        const uintptr_t address = sample->chain[i];
        if (!InAnyModule(address) || !IsExecutableAddress(address)) continue;
        char text[160];
        DescribeAddress(address, text, sizeof text);
        if (!AppendItem(items, sizeof items, used, text)) break;
        ++shown;
    }
    if (shown == 0) {
        std::snprintf(items, sizeof items, " (none)");
    }
    LogLine(report::FreezeChainLine(items));

    // Raw stack scan for module executable return-address candidates:
    // innermost first (qword slots on x64), deduplicated, capped at 16.
    items[0] = '\0';
    used = 0;
    uintptr_t seen[16] = {};
    int scan_shown = 0;
    for (SIZE_T off = 0;
         off + sizeof(uintptr_t) <= sample->stack_len && scan_shown < 16;
         off += sizeof(uintptr_t)) {
        uintptr_t address = 0;
        std::memcpy(&address, sample->stack + off, sizeof address);
        if (address < 0x10000u) continue;
        if (!InAnyModule(address)) continue;
        bool duplicate = false;
        for (int k = 0; k < scan_shown; ++k) {
            if (seen[k] == address) {
                duplicate = true;
                break;
            }
        }
        if (duplicate) continue;
        if (!IsExecutableAddress(address)) continue;
        seen[scan_shown] = address;
        char text[160];
        DescribeAddress(address, text, sizeof text);
        if (!AppendItem(items, sizeof items, used, text)) break;
        ++scan_shown;
    }
    if (scan_shown == 0) {
        std::snprintf(items, sizeof items, " (none)");
    }
    LogLine(report::FreezeStackLine(items));
}

}  // namespace

void PumpHeartbeat() {
    const DWORD tid = GetCurrentThreadId();
    LONG owner = InterlockedCompareExchange(&g_pumpThreadId, 0, 0);
    if (owner == 0) {
        owner = InterlockedCompareExchange(&g_pumpThreadId,
                                           static_cast<LONG>(tid), 0);
    }
    if (owner == static_cast<LONG>(tid)) {
        InterlockedExchange64(&g_pumpTick64,
                              static_cast<LONG64>(GetTickCount64()));
        InterlockedIncrement(&g_pumpCount);
    }
}

DWORD WINAPI WatchThread(LPVOID parameter) {
    Runtime& state = *static_cast<Runtime*>(parameter);
    bool in_freeze = false;
    ULONGLONG freeze_start = 0;
    ULONGLONG last_sample = 0;
    int samples = 0;
    while (InterlockedCompareExchange(&state.stop, 0, 0) == 0) {
        const DWORD tid = static_cast<DWORD>(
            InterlockedCompareExchange(&g_pumpThreadId, 0, 0));
        if (tid == 0) {
            Sleep(5);
            continue;
        }
        const ULONGLONG now = GetTickCount64();
        const ULONGLONG pump = static_cast<ULONGLONG>(
            InterlockedCompareExchange64(&g_pumpTick64, 0, 0));
        if (pump == 0 || now < pump) {
            Sleep(5);
            continue;
        }
        const ULONGLONG gap = now - pump;
        const ULONGLONG threshold = state.config.freeze_threshold_ms;
        if (!in_freeze && gap >= threshold) {
            in_freeze = true;
            freeze_start = pump;
            samples = 0;
            last_sample = 0;
            LogLine(report::FreezeBeginLine(
                static_cast<unsigned long>(tid), gap, threshold));
        }
        if (in_freeze) {
            if (samples < static_cast<int>(state.config.freeze_max_samples) &&
                (samples == 0 || now - last_sample >= 150)) {
                CaptureFreezeSample(tid, &g_freezeSample,
                                    state.config.freeze_stack_bytes);
                LogFreezeSample(samples, &g_freezeSample);
                ++samples;
                last_sample = now;
            }
            if (pump > freeze_start) {
                LogLine(report::FreezeEndLine(pump - freeze_start, samples));
                in_freeze = false;
            }
        }
        Sleep(3);
    }
    return 0;
}

}  // namespace freeze
}  // namespace deeptrace
