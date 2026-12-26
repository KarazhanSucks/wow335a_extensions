// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// crash_log_64.dll -- plugin entry point.
//
// The 32-bit build did two things in DllMain and split the rest over a worker
// thread it created there.  This build keeps the split but moves thread
// creation into the exported `ModuleInitialize`, which the x64 loader calls
// from its own plugin thread, outside the loader lock:
//
//   DllMain (DLL_PROCESS_ATTACH)
//     crash_logs_64\ created, session log opened, USERPROFILE remembered for
//     redaction, vectored handler and unhandled filter registered.  Nothing
//     else: no ini read, no signature scan, no hook.
//
//   ModuleInitialize(HMODULE)
//     an initialization thread is started.  It reads crash_log_64.ini, installs
//     the process-exit hooks, resolves the client sites by signature, installs
//     the trace hooks, and logs a summary.  Installing hooks from a thread
//     the loader did not create is the only difference the plugin needs here:
//     the 32-bit build could scan from its DllMain thread because a 32-bit
//     in-process patcher has no loader lock to worry about; a 64-bit detour
//     that suspends every thread must not do it while the process is still
//     starting under that lock.
//
// Crash capture stays on with Enabled=0, exactly as the 32-bit build documents.
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include <cstdio>
#include <cstring>

#include "core.h"
#include "crash_reporter.h"
#include "logger.h"
#include "plugin_names.h"
#include "sites.h"
#include "trace.h"

namespace {

// The config and output folder are named after this DLL: crash_log_64.dll
// reads crash_log_64.ini and writes crash_logs_64\, while the 32-bit
// crash_log.dll keeps crash_log.ini / crash_logs in the same folder.
constexpr char kIniFile[] = "crash_log_64.ini";
constexpr char kFallbackStem[] = "crash_log_64";

volatile LONG g_initialized = 0;

// Directory the DLL lives in, computed from the module path so both the ini
// and the output directory are independent of the working directory.
void BuildDllDir(char* out, size_t outSize, HMODULE module) {
    char dllPath[MAX_PATH] = {};
    if (GetModuleFileNameA(module, dllPath, MAX_PATH)) {
        char* slash = std::strrchr(dllPath, '\\');
        if (slash) {
            *slash = '\0';
            std::snprintf(out, outSize, "%s", dllPath);
            return;
        }
    }
    std::snprintf(out, outSize, ".");
}

DWORD WINAPI InitThread(LPVOID param) {
    HMODULE module = reinterpret_cast<HMODULE>(param);

    char iniPath[MAX_PATH] = {};
    const std::string ini_path =
        wsplugin::SiblingOfSelf(module, ".ini", kFallbackStem);
    std::snprintf(iniPath, sizeof(iniPath), "%s", ini_path.c_str());

    const crashlog::Config config = crashlog::LoadConfig(iniPath);
    logger::Log("config: Enabled=%u LogMpqOpens=%u LogCreateFile=%u "
                "LogDbcHeaders=%u LogDbcReads=%u (%s)",
                config.enabled, config.logMpqOpens, config.logCreateFile,
                config.logDbcHeaders, config.logDbcReads,
                GetFileAttributesA(iniPath) == INVALID_FILE_ATTRIBUTES
                    ? "defaults, no ini"
                    : "ini read");

    if (!config.Enabled()) {
        logger::Log("crash_log: Enabled=0 in %s; no hooks installed "
                    "(crash capture still active)",
                    kIniFile);
        return 0;
    }

    // Process-exit hooks first: the scan below can run for a while and an
    // abnormal exit during it is exactly the silent death this DLL must catch.
    CrashReporter::InstallProcessHooks();

    sites::Resolution resolution;
    sites::Resolve(resolution);
    logger::Log("site scan: %s", resolution.sites.Any()
                                     ? "one or more sites resolved"
                                     : "nothing resolved");
    // The resolver's notes are one string of lines; log them line by line so
    // every note shares the timestamp/thread prefix.
    size_t start = 0;
    while (start < resolution.notes.size()) {
        size_t end = resolution.notes.find('\n', start);
        if (end == std::string::npos) end = resolution.notes.size();
        if (end > start) {
            logger::Log("%.*s", static_cast<int>(end - start),
                        resolution.notes.data() + start);
        }
        start = end + 1;
    }

    const int hooks = trace::Install(resolution.sites, config);
    logger::Log("crash_log ready: %d trace hook(s) installed%s", hooks,
                hooks ? "" : " (no verified client sites - is this the stock "
                             "Waystone build?)");
    return 0;
}

}  // namespace

extern "C" __declspec(dllexport) void ModuleInitialize(HMODULE self) {
    // The loader probes several export names; a second call of this one must
    // not start a second installer.
    if (InterlockedCompareExchange(&g_initialized, 1, 0) != 0) {
        logger::Log("init: ModuleInitialize called again; ignored");
        return;
    }

    logger::Log("init: ModuleInitialize -> starting hook installer thread");
    HANDLE thread = CreateThread(nullptr, 0, InitThread, self, 0, nullptr);
    if (thread) {
        CloseHandle(thread);
    } else {
        logger::Log("init: CreateThread failed (%lu); no hooks installed "
                    "(crash capture still active)",
                    static_cast<unsigned long>(GetLastError()));
    }
}

BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hModule);

        // Earliest possible point: session log and crash capture.  Both use
        // only kernel32 calls that are legal on the loader thread.
        char dllDir[MAX_PATH] = {};
        char logDir[MAX_PATH] = {};
        BuildDllDir(dllDir, sizeof(dllDir), hModule);
        std::snprintf(logDir, sizeof(logDir), "%s\\crash_logs_64", dllDir);
        CreateDirectoryA(logDir, nullptr);
        logger::Open(logDir);
        CrashReporterSetLogDir(logDir);

        // Remember the profile root now so every redaction later is just a
        // string comparison; reading the environment under the loader lock is
        // a kernel32 read with no allocation.
        char profile[MAX_PATH] = {};
        if (GetEnvironmentVariableA("USERPROFILE", profile, sizeof(profile))) {
            crashlog::SetProfilePath(profile);
        }

        CrashReporter::RegisterEarly();

        logger::Log("crash_log (x64) attached: log dir %s", logDir);
    } else if (reason == DLL_PROCESS_DETACH) {
        logger::Log("crash_log unloaded");
        logger::Flush();
        logger::Close();
    }
    return TRUE;
}
