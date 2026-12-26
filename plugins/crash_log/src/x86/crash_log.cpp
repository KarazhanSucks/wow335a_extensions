// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// ============================================================================
// crash_log.dll
//
// Passive crash logger for the WoW 3.3.5a (build 12340) client.  It does
// not change what the client does - it only observes:
//
//   - every file the client opens inside its MPQ archives
//     (hook on the core SFileOpenFile, 0x0045FA10)
//   - every on-disk file it opens or fails to open
//     (CreateFileA hook: the .MPQ archives, configs, caches, ...)
//   - every fatal-class exception, first-chance (vectored handler) and
//     unhandled (exception filter), plus silent ExitProcess/TerminateProcess
//
// Output, in <game dir>\crash_logs\:
//   - session_<timestamp>.log  - every observed event, flushed continuously
//   - crash_<timestamp>.txt    - full text report: exception, registers,
//                                stack walk, memory state, module map and
//                                the last MPQ/file opens before the fault
//   - crash_<timestamp>.dmp    - minidump (System32 dbghelp), for WinDbg
//
// The session log and the vectored handler come up in DllMain itself -
// before the client's main() - because the problem this DLL exists for is
// a startup ERROR #132 that leaves no trace of its own.  Hook installation
// happens on a worker thread, off the loader lock.
//
// Configuration (optional): crash_log.ini next to the DLL, in the game
// directory:
//
//   [crash_log]
//   Enabled=1          ; 0 = skip hook installation (crash capture stays on)
//   LogMpqOpens=1      ; 0 = log only FAILED MPQ opens to the session log
//   LogCreateFile=1    ; 0 = log only FAILED on-disk opens to the session log
//   LogDbcHeaders=1    ; 0 = no WDBC header dump (row/field counts)
//   LogDbcReads=0      ; 1 = per-read trace of DBFilesClient files
//                      ;     (millions of 4-byte reads at startup; capped)
//
// Missing file/keys fall back to the values above.
// ============================================================================

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cstdio>
#include <cstring>

#include "logger.h"
#include "crash_reporter.h"
#include "mpq_trace.h"

namespace {

constexpr char kIniFile[] = "crash_log.ini";
constexpr char kIniSection[] = "crash_log";
constexpr char kIniKeyEnabled[] = "Enabled";
constexpr char kIniKeyLogMpq[] = "LogMpqOpens";
constexpr char kIniKeyLogFile[] = "LogCreateFile";
constexpr char kIniKeyLogDbcHeaders[] = "LogDbcHeaders";
constexpr char kIniKeyLogDbcReads[] = "LogDbcReads";

// Directory the DLL lives in (= game dir), computed from the DLL path
// (CWD-independent).
void BuildDllDir(char* out, size_t outSize, HMODULE module) {
    char dllPath[MAX_PATH];
    if (GetModuleFileNameA(module, dllPath, MAX_PATH)) {
        char* slash = strrchr(dllPath, '\\');
        if (slash) {
            *slash = '\0';
            snprintf(out, outSize, "%s", dllPath);
            return;
        }
    }
    snprintf(out, outSize, ".");
}

DWORD WINAPI InitThread(LPVOID param) {
    HMODULE module = reinterpret_cast<HMODULE>(param);

    // crash_log.ini next to the DLL (CWD-independent).
    char dllDir[MAX_PATH];
    char iniPath[MAX_PATH];
    BuildDllDir(dllDir, sizeof(dllDir), module);
    snprintf(iniPath, sizeof(iniPath), "%s\\%s", dllDir, kIniFile);

    const DWORD enabled = GetPrivateProfileIntA(kIniSection, kIniKeyEnabled, 1, iniPath);
    const DWORD logMpq  = GetPrivateProfileIntA(kIniSection, kIniKeyLogMpq, 1, iniPath);
    const DWORD logFile = GetPrivateProfileIntA(kIniSection, kIniKeyLogFile, 1, iniPath);
    const DWORD logDbcHdr = GetPrivateProfileIntA(kIniSection, kIniKeyLogDbcHeaders, 1, iniPath);
    const DWORD logDbcRd  = GetPrivateProfileIntA(kIniSection, kIniKeyLogDbcReads, 0, iniPath);

    Logger::Log("config: Enabled=%lu LogMpqOpens=%lu LogCreateFile=%lu "
                "LogDbcHeaders=%lu LogDbcReads=%lu",
                enabled, logMpq, logFile, logDbcHdr, logDbcRd);

    if (enabled) {
        CrashReporter::InstallProcessHooks();
        MpqTrace::Config cfg;
        cfg.logMpqOpens = (logMpq != 0);
        cfg.logCreateFile = (logFile != 0);
        cfg.logDbcHeaders = (logDbcHdr != 0);
        cfg.logDbcReads = (logDbcRd != 0);
        int hooks = MpqTrace::Install(cfg);
        Logger::Log("crash_log ready: %d trace hooks installed%s", hooks,
                    hooks ? "" : " (not the stock client?)");
    } else {
        Logger::Log("crash_log: Enabled=0 in %s; no hooks installed "
                    "(crash capture still active)", kIniFile);
    }
    return 0;
}

}  // namespace

BOOL APIENTRY DllMain(HMODULE hModule, DWORD ul_reason_for_call, LPVOID) {
    if (ul_reason_for_call == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hModule);

        // Session log + crash capture as early as physically possible:
        // right here, under the loader lock, before the client's main().
        char dllDir[MAX_PATH];
        char logDir[MAX_PATH];
        BuildDllDir(dllDir, sizeof(dllDir), hModule);
        snprintf(logDir, sizeof(logDir), "%s\\crash_logs", dllDir);
        CreateDirectoryA(logDir, nullptr);
        Logger::Open(logDir);
        CrashReporterSetLogDir(logDir);
        CrashReporter::RegisterEarly();

        // Hooks go on a worker thread, off the loader lock.
        HANDLE thread = CreateThread(nullptr, 0, InitThread, hModule, 0, nullptr);
        if (thread) {
            CloseHandle(thread);
        }
    } else if (ul_reason_for_call == DLL_PROCESS_DETACH) {
        Logger::Log("crash_log unloaded");
        Logger::Flush();
        Logger::Close();
    }
    return TRUE;
}
