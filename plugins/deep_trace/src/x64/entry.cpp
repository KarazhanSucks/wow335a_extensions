// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// deep_trace_64.dll -- a passive execution tracer for 64-bit WoW 3.3.5a
// clients (Waystone, WowClient64).
//
// This is the 64-bit build of the deep_trace plugin; the 32-bit build lives
// in src/x86.  It
// observes; it does not act.  No hook changes a return value, sends a packet,
// executes a server module, calls a Warden module entry point, or writes one
// byte of client memory.  Every detour calls the original through a trampoline
// and returns that call's exact result (including the error code it set).
//
// ---------------------------------------------------------------------------
// The two entry points
// ---------------------------------------------------------------------------
//
// `ModuleInitialize` is the plugin loader's entry, as for every plugin in this
// repository: the loader calls it from its own thread, outside the loader
// lock, once.  No work is done from DllMain except recording the module
// handle and disabling thread notifications.
//
// The order below is the reference's: open the log, write the session, config
// and environment, resolve every client site by signature, write the one-time
// status lines, install the hooks, start the sampler.  A site that cannot be
// resolved disables only the feature that needed it.
//
// `DeepTraceDiagnoseNow` is the manual request: the same handler-table dump and
// executable snapshot the disconnect path runs, on demand.  The loader never
// calls it.
//
// ---------------------------------------------------------------------------
// Scope
// ---------------------------------------------------------------------------
//
// Static and runtime verification: the build, the portable logic, and the
// runtime signature checks in sites.cpp.  Nothing here changes client
// behavior; every hook calls the original through a trampoline and returns
// that call's exact result.
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include <cstdio>

#include "deep_trace_version.h"
#include "environment.h"
#include "freeze.h"
#include "hooks.h"
#include "memory.h"
#include "report.h"
#include "runtime.h"
#include "sites.h"
#include "trace.h"

namespace deeptrace {
namespace {

// 0 = not started, 1 = starting, 2 = started.  The loader calls
// ModuleInitialize once; this makes a second call a no-op rather than a second
// set of hooks.
volatile LONG g_init_state = 0;

// The export's own address, for the fallback when the loader passes no module
// handle (the reference had the same fallback through GetModuleHandleA).
HMODULE ModuleHandleFromCode() {
    HMODULE module = nullptr;
    GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                           GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                       reinterpret_cast<LPCSTR>(
                           reinterpret_cast<uintptr_t>(&ModuleHandleFromCode)),
                       &module);
    return module;
}

void PrepareLocks(Runtime& state) {
    InitializeCriticalSection(&state.module_lock);
    state.module_lock_ready = true;
    InitializeCriticalSection(&state.alloc_lock);
    state.alloc_lock_ready = true;
    state.tls_index = TlsAlloc();
}

void WriteEarlyFailure(const char* text) {
    // The log may not be open yet; the debugger's output is the only place
    // left.  This is what the reference did when it could not open its file.
    OutputDebugStringA(text);
}

}  // namespace
}  // namespace deeptrace

extern "C" __declspec(dllexport) void ModuleInitialize(HMODULE self) {
    using namespace deeptrace;

    if (InterlockedCompareExchange(&g_init_state, 1, 0) != 0) return;

    Runtime& state = State();
    if (self == nullptr) self = GetModuleHandleA("deep_trace_64.dll");
    if (self == nullptr) self = ModuleHandleFromCode();
    state.self = self;

    // The tracer's own image: used to filter its own calls and to keep its
    // thunk/trampoline allocations out of the snapshot.
    if (self != nullptr) {
        memory::ImageRange(self, &state.self_base, &state.self_end);
    }

    HMODULE main_module = GetModuleHandleA(nullptr);
    if (!memory::ImageRange(main_module, &state.main_base, &state.main_end)) {
        state.main_base = 0;
        state.main_end = 0;
    }

    // Paths and configuration come from the DLL's own folder, not the client's
    // working directory.
    bool ini_found = false;
    int keys_applied = 0;
    settings::ResolvePaths(self, state.config, state.paths, &ini_found,
                           &keys_applied);
    settings::EnsureDirectory(state.paths.log_dir);

    if (!state.logger.Open(state.paths.log_path, state.config.max_log_bytes)) {
        char message[512];
        std::snprintf(message, sizeof message,
                      "[deep_trace] cannot open %s (err %lu)\n",
                      state.paths.log_path,
                      static_cast<unsigned long>(GetLastError()));
        WriteEarlyFailure(message);
        InterlockedExchange(&g_init_state, 2);
        return;
    }

    PrepareLocks(state);

    LogLine(report::VersionLine());
    LogLine(report::SessionStartLine());
    LogLine(report::BuildLine(__DATE__, __TIME__));
    LogLine(report::ConfigLine(state.config));
    LogLine(report::IniLine(state.paths.ini_path, ini_found, keys_applied));

    if (!state.config.enabled) {
        LogLine(report::DisabledLine());
        LogLine(report::SessionEndLine());
        state.logger.Close();
        InterlockedExchange(&g_init_state, 2);
        return;
    }

    if (state.main_base == 0 || state.main_end <= state.main_base) {
        LogLine(report::FailureLine("main image range", GetLastError()));
        LogLine(report::SessionEndLine());
        state.logger.Close();
        InterlockedExchange(&g_init_state, 2);
        return;
    }

    environment::LogEnvironment(state);
    // Also fills the caller-attribution table, so it runs even when the
    // environment block itself is switched off.
    environment::LogModules(state);

    // Every client address comes from these scans.  Nothing here writes client
    // memory; the connection slot and the Warden globals are only read.
    ResolveSites(state.sites, state.logger, state.main_base, state.main_end);

    if (state.config.warden_state) {
        trace::LogWardenStatus(state);
    }
    LogLine(report::WardenWireNoteLine());
    trace::LogHandlerPath(state);

    const int installed = hooks::InstallHooks(state);
    LogLine(report::HooksSummaryLine(installed));

    state.started = true;
    HANDLE worker =
        CreateThread(nullptr, 0, trace::WorkerThread, &state, 0, nullptr);
    if (worker != nullptr) {
        CloseHandle(worker);
    } else {
        LogLine(report::FailureLine("logger thread creation", GetLastError()));
    }

    if (state.config.freeze_trace) {
        HANDLE watchdog =
            CreateThread(nullptr, 0, freeze::WatchThread, &state, 0, nullptr);
        if (watchdog != nullptr) {
            CloseHandle(watchdog);
            LogLine(report::FreezeWatchdogStartedLine(
                static_cast<unsigned long>(state.config.freeze_threshold_ms),
                static_cast<unsigned long>(state.config.freeze_stack_bytes),
                static_cast<unsigned long>(state.config.freeze_max_samples)));
        } else {
            LogLine(report::FreezeWatchdogFailedLine(GetLastError()));
        }
    }

    LogLine(report::InitCompleteLine());
    InterlockedExchange(&g_init_state, 2);
}

// Manual diagnostic request (used by the smoke tool; the loader never calls
// it).  Runs the same handler dump and executable snapshot as the disconnect
// path.
extern "C" __declspec(dllexport) void DeepTraceDiagnoseNow() {
    deeptrace::Runtime& state = deeptrace::State();
    if (!state.started || !state.logger.ready()) return;
    deeptrace::trace::DiagnoseNow(state);
}

BOOL APIENTRY DllMain(HMODULE module, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        deeptrace::State().self = module;
        DisableThreadLibraryCalls(module);
    } else if (reason == DLL_PROCESS_DETACH) {
        // Nothing else: the worker is told to stop, and no log I/O or lock
        // work is done under the loader lock.
        InterlockedExchange(&deeptrace::State().stop, 1);
    }
    return TRUE;
}
