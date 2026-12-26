// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// The process-wide state the hooks, the worker thread and the entry point
// share.
//
// Everything here is filled before hooks are installed and is read-only
// afterwards except the caches: the module table (rebuilt when a load is
// observed), the tracked allocations, the net tracker, the Warden baseline and
// the counters.  The hooks may run on any client thread, so the two caches
// have their own critical sections and the counters are interlocked.
//
// This file is deliberately Windows-only.  The portable logic it drives
// (config, address attribution, allocation ring, net tracker, event
// predicates, report formatting) lives in its own translation units.
#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <cstddef>
#include <cstdint>

#include "config.h"
#include "logger.h"
#include "model.h"
#include "owncode.h"
#include "settings.h"
#include "sites.h"

namespace deeptrace {

struct Runtime {
    HMODULE self = nullptr;
    uintptr_t self_base = 0;
    uintptr_t self_end = 0;
    uintptr_t main_base = 0;
    uintptr_t main_end = 0;

    Config config;
    settings::Paths paths;
    Logger logger;
    bool started = false;

    CRITICAL_SECTION module_lock;
    bool module_lock_ready = false;
    ModuleTable modules;
    volatile LONG module_dirty = 0;

    CRITICAL_SECTION alloc_lock;
    bool alloc_lock_ready = false;
    AllocTracker allocs;

    Sites sites;
    OwnCode own_code;
    NetTracker net;
    WardenSample warden_last;
    bool warden_seen = false;

    volatile LONG stop = 0;
    DWORD tls_index = TLS_OUT_OF_INDEXES;

    volatile LONG stat_allocs = 0;
    volatile LONG stat_exec_allocs = 0;
    volatile LONG stat_threads = 0;
    volatile LONG stat_loads = 0;
    volatile LONG stat_socket_errors = 0;
    volatile LONG stat_closes = 0;
    volatile LONG stat_getproc_lines = 0;
};

Runtime& State();

// --- re-entrancy -----------------------------------------------------------
//
// TLS, not thread_local: a thread_local on MinGW may allocate on first access
// (emutls), which would re-enter the VirtualAlloc hook before the guard is
// set.  A missing index means "guard unavailable": the hook still runs, and
// the address filters keep it out of its own noise.
bool EnterHook();
void LeaveHook();

// --- caches and attribution -------------------------------------------------
void DescribeAddress(uintptr_t address, char* out, size_t capacity);
bool InAnyModule(uintptr_t address);
bool IsOwnAddress(uintptr_t address);
// True when the address lies in the proxy loader (VCRUNTIME140_1.dll, or the
// 32-bit version.dll name); its allocations are the plugin loader's own.
bool IsVersionDllCaller(uintptr_t address);

void TrackAllocation(void* base, size_t size, uint32_t protect);
bool TrackedOverlaps(void* base, size_t size);
bool UpdateAllocation(void* base, size_t size, uint32_t protect,
                      bool executable_protect);
void UntrackAllocation(void* base, size_t size);
int TrackedCount();
int CopyTrackedAllocations(AllocRec* out, int capacity, int* total);

// Fills `out` with the current process's modules.  Returns the count, or -1
// with `*error` set when the snapshot itself failed.  No locking: callers
// copy the result into the shared table under the module lock.
int SnapshotModuleRanges(ModuleRange* out, int capacity, unsigned long* error);
void AssignModules(const ModuleRange* ranges, int count);
void RefreshModuleTable(Runtime& state);
void MarkModulesDirty();

StatsView SnapshotStats();

void LogLine(const report::Line& line);

}  // namespace deeptrace
