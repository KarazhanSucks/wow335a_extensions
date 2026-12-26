// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
#include "runtime.h"

#include <tlhelp32.h>

#include <cstdio>
#include <cstring>

namespace deeptrace {
namespace {

Runtime g_runtime;

void LockModule(Runtime& state) {
    if (state.module_lock_ready) EnterCriticalSection(&state.module_lock);
}

void UnlockModule(Runtime& state) {
    if (state.module_lock_ready) LeaveCriticalSection(&state.module_lock);
}

void LockAlloc(Runtime& state) {
    if (state.alloc_lock_ready) EnterCriticalSection(&state.alloc_lock);
}

void UnlockAlloc(Runtime& state) {
    if (state.alloc_lock_ready) LeaveCriticalSection(&state.alloc_lock);
}

char Lower(char c) {
    if (c >= 'A' && c <= 'Z') return static_cast<char>(c - 'A' + 'a');
    return c;
}

bool ContainsNoCase(const char* haystack, const char* needle) {
    if (haystack == nullptr || needle == nullptr) return false;
    const size_t needle_length = std::strlen(needle);
    if (needle_length == 0) return true;
    for (const char* start = haystack; *start; ++start) {
        size_t i = 0;
        while (i < needle_length && start[i] &&
               Lower(start[i]) == Lower(needle[i])) {
            ++i;
        }
        if (i == needle_length) return true;
    }
    return false;
}

}  // namespace

Runtime& State() { return g_runtime; }

bool EnterHook() {
    const DWORD index = g_runtime.tls_index;
    if (index == TLS_OUT_OF_INDEXES) return true;
    if (TlsGetValue(index) != nullptr) return false;
    TlsSetValue(index, reinterpret_cast<LPVOID>(static_cast<uintptr_t>(1)));
    return true;
}

void LeaveHook() {
    const DWORD index = g_runtime.tls_index;
    if (index != TLS_OUT_OF_INDEXES) TlsSetValue(index, nullptr);
}

void DescribeAddress(uintptr_t address, char* out, size_t capacity) {
    if (out == nullptr || capacity == 0) return;
    LockModule(g_runtime);
    g_runtime.modules.Decompose(address, out, capacity);
    UnlockModule(g_runtime);
}

bool InAnyModule(uintptr_t address) {
    LockModule(g_runtime);
    const bool found = g_runtime.modules.Contains(address);
    UnlockModule(g_runtime);
    return found;
}

bool IsOwnAddress(uintptr_t address) {
    return g_runtime.self_base != 0 && address >= g_runtime.self_base &&
           address < g_runtime.self_end;
}

bool IsVersionDllCaller(uintptr_t address) {
    bool found = false;
    LockModule(g_runtime);
    const ModuleRange* ranges = g_runtime.modules.ranges();
    const int count = g_runtime.modules.count();
    for (int i = 0; i < count; ++i) {
        if (address >= ranges[i].base && address < ranges[i].end) {
            // The proxy loader is VCRUNTIME140_1.dll on x64; version.dll is
            // the 32-bit loader name kept for a shared folder.
            found = ContainsNoCase(ranges[i].name, "version.dll") ||
                    ContainsNoCase(ranges[i].name, "VCRUNTIME140_1.dll");
            break;
        }
    }
    UnlockModule(g_runtime);
    return found;
}

void TrackAllocation(void* base, size_t size, uint32_t protect) {
    LockAlloc(g_runtime);
    g_runtime.allocs.Track(base, size, protect);
    UnlockAlloc(g_runtime);
}

bool TrackedOverlaps(void* base, size_t size) {
    LockAlloc(g_runtime);
    const bool overlaps = g_runtime.allocs.Overlaps(base, size);
    UnlockAlloc(g_runtime);
    return overlaps;
}

bool UpdateAllocation(void* base, size_t size, uint32_t protect,
                      bool executable_protect) {
    LockAlloc(g_runtime);
    const bool tracked =
        g_runtime.allocs.Update(base, size, protect, executable_protect);
    UnlockAlloc(g_runtime);
    return tracked;
}

void UntrackAllocation(void* base, size_t size) {
    LockAlloc(g_runtime);
    g_runtime.allocs.Untrack(base, size);
    UnlockAlloc(g_runtime);
}

int TrackedCount() {
    LockAlloc(g_runtime);
    const int count = g_runtime.allocs.count();
    UnlockAlloc(g_runtime);
    return count;
}

int CopyTrackedAllocations(AllocRec* out, int capacity, int* total) {
    LockAlloc(g_runtime);
    const int all = g_runtime.allocs.count();
    const int copied = g_runtime.allocs.CopyTo(out, capacity);
    UnlockAlloc(g_runtime);
    if (total != nullptr) *total = all;
    return copied;
}

int SnapshotModuleRanges(ModuleRange* out, int capacity,
                         unsigned long* error) {
    if (error != nullptr) *error = 0;
    if (out == nullptr || capacity <= 0) return -1;

    HANDLE snap = CreateToolhelp32Snapshot(
        TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, GetCurrentProcessId());
    if (snap == INVALID_HANDLE_VALUE) {
        if (error != nullptr) *error = GetLastError();
        return -1;
    }

    // MinGW spells the ANSI structure MODULEENTRY32; MODULEENTRY32A does not
    // exist in its tlhelp32.h.
    MODULEENTRY32 entry = {};
    entry.dwSize = sizeof entry;
    int count = 0;
    if (Module32First(snap, &entry)) {
        do {
            if (count >= capacity) break;
            ModuleRange& range = out[count];
            range.base = reinterpret_cast<uintptr_t>(entry.modBaseAddr);
            range.end = range.base + entry.modBaseSize;
            std::snprintf(range.name, sizeof range.name, "%s", entry.szModule);
            ++count;
        } while (Module32Next(snap, &entry));
    }
    CloseHandle(snap);
    return count;
}

void AssignModules(const ModuleRange* ranges, int count) {
    LockModule(g_runtime);
    g_runtime.modules.Assign(ranges, count);
    UnlockModule(g_runtime);
}

void RefreshModuleTable(Runtime& state) {
    static ModuleRange ranges[ModuleTable::kCapacity];
    unsigned long error = 0;
    const int count = SnapshotModuleRanges(ranges, ModuleTable::kCapacity,
                                           &error);
    if (count > 0) {
        LockModule(state);
        state.modules.Assign(ranges, count);
        UnlockModule(state);
    }
    (void)error;
}

void MarkModulesDirty() { InterlockedExchange(&g_runtime.module_dirty, 1); }

StatsView SnapshotStats() {
    StatsView view;
    view.allocs = InterlockedCompareExchange(&g_runtime.stat_allocs, 0, 0);
    view.exec_allocs =
        InterlockedCompareExchange(&g_runtime.stat_exec_allocs, 0, 0);
    view.threads = InterlockedCompareExchange(&g_runtime.stat_threads, 0, 0);
    view.loads = InterlockedCompareExchange(&g_runtime.stat_loads, 0, 0);
    view.socket_errors =
        InterlockedCompareExchange(&g_runtime.stat_socket_errors, 0, 0);
    view.closes = InterlockedCompareExchange(&g_runtime.stat_closes, 0, 0);
    view.getproc_lines =
        InterlockedCompareExchange(&g_runtime.stat_getproc_lines, 0, 0);
    return view;
}

void LogLine(const report::Line& line) { g_runtime.logger.WriteLine(line); }

}  // namespace deeptrace
