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
// Output, in <executable dir>\Logs\Plugins\<stamp>_crash_logs\ by default
// (Logs\Plugins\ is the default LogFolder; DateTime=1 prepends the shared
// session stamp to the crash_logs folder name):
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
//   LogFolder=Logs\Plugins ; relative to the executable's folder, or absolute
//   DateTime=1         ; 1 = prepend the shared session stamp to the
//                      ;     crash_logs folder; 0 = plain crash_logs folder
//
// Missing file/keys fall back to the values above.
// ============================================================================

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "../common/log_paths.h"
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

// DllMain runs under the loader lock, where the profile API is not a call to
// make: it takes its own file locks and can load modules.  The two logging
// keys [crash_log] LogFolder / DateTime are read here with the same kernel32
// calls the reporter already uses, from a stack buffer, before the log
// directory is created.  Every other key is still read by InitThread, off
// the loader lock.
bool EqualsNoCase(const char* a, const char* b) {
    while (*a != '\0' && *b != '\0') {
        char ca = *a >= 'A' && *a <= 'Z' ? static_cast<char>(*a + 32) : *a;
        char cb = *b >= 'A' && *b <= 'Z' ? static_cast<char>(*b + 32) : *b;
        if (ca != cb) return false;
        ++a;
        ++b;
    }
    return *a == '\0' && *b == '\0';
}

void CopyTrimmed(const char* begin, const char* end, char* out, size_t cap) {
    if (out == nullptr || cap == 0) return;
    while (begin < end && (*begin == ' ' || *begin == '\t')) ++begin;
    while (end > begin && (end[-1] == ' ' || end[-1] == '\t' ||
                           end[-1] == '\r' || end[-1] == '\n')) {
        --end;
    }
    // Strip an inline ; or # comment and surrounding quotes.
    for (const char* p = begin; p < end; ++p) {
        if (*p == ';' || *p == '#') {
            end = p;
            while (end > begin && (end[-1] == ' ' || end[-1] == '\t')) --end;
            break;
        }
    }
    if (end - begin >= 2 &&
        ((begin[0] == '"' && end[-1] == '"') ||
         (begin[0] == '\'' && end[-1] == '\''))) {
        ++begin;
        --end;
    }
    size_t n = static_cast<size_t>(end - begin);
    if (n >= cap) n = cap - 1;
    std::memcpy(out, begin, n);
    out[n] = '\0';
}

bool ParseBoolText(const char* text, bool fallback) {
    char lower[16] = {};
    size_t n = 0;
    for (const char* p = text; *p != '\0' && n + 1 < sizeof lower; ++p) {
        if (*p == ' ' || *p == '\t') continue;
        lower[n++] = *p >= 'A' && *p <= 'Z' ? static_cast<char>(*p + 32) : *p;
    }
    if (n == 0) return fallback;
    if (std::strcmp(lower, "1") == 0 || std::strcmp(lower, "true") == 0 ||
        std::strcmp(lower, "yes") == 0 || std::strcmp(lower, "on") == 0) {
        return true;
    }
    if (std::strcmp(lower, "0") == 0 || std::strcmp(lower, "false") == 0 ||
        std::strcmp(lower, "no") == 0 || std::strcmp(lower, "off") == 0) {
        return false;
    }
    char* end = nullptr;
    const long value = std::strtol(lower, &end, 0);
    return end != lower && end != nullptr && *end == '\0' ? value != 0
                                                           : fallback;
}

void ReadLogSettingsFromIni(const char* path, char* folder, size_t folderCap,
                            bool* dateTime) {
    if (folder != nullptr && folderCap > 0) folder[0] = '\0';
    if (dateTime != nullptr) *dateTime = true;
    HANDLE file = CreateFileA(path, GENERIC_READ,
                              FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                              OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return;
    char text[16384];
    LARGE_INTEGER size{};
    DWORD got = 0;
    bool ok = GetFileSizeEx(file, &size) && size.QuadPart > 0 &&
              size.QuadPart < static_cast<long long>(sizeof(text) - 1) &&
              ReadFile(file, text, static_cast<DWORD>(size.QuadPart), &got,
                       nullptr) &&
              got == static_cast<DWORD>(size.QuadPart);
    CloseHandle(file);
    if (!ok) return;
    text[got] = '\0';

    bool in_section = false;
    const char* line = text;
    while (*line != '\0') {
        const char* eol = line;
        while (*eol != '\0' && *eol != '\n' && *eol != '\r') ++eol;
        const char* p = line;
        while (p < eol && (*p == ' ' || *p == '\t')) ++p;
        if (p < eol && *p == '[') {
            const char* close = p + 1;
            while (close < eol && *close != ']') ++close;
            char name[64] = {};
            CopyTrimmed(p + 1, close, name, sizeof(name));
            in_section = EqualsNoCase(name, kIniSection);
        } else if (in_section && p < eol) {
            const char* eq = p;
            while (eq < eol && *eq != '=') ++eq;
            if (eq < eol) {
                char key[64] = {};
                CopyTrimmed(p, eq, key, sizeof(key));
                if (EqualsNoCase(key, "LogFolder") && folder != nullptr) {
                    CopyTrimmed(eq + 1, eol, folder, folderCap);
                } else if (EqualsNoCase(key, "DateTime") && dateTime != nullptr) {
                    char value[32] = {};
                    CopyTrimmed(eq + 1, eol, value, sizeof(value));
                    *dateTime = ParseBoolText(value, true);
                }
            }
        }
        line = eol;
        while (*line == '\r' || *line == '\n') ++line;
    }
}

}  // namespace

BOOL APIENTRY DllMain(HMODULE hModule, DWORD ul_reason_for_call, LPVOID) {
    if (ul_reason_for_call == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hModule);

        // Session log + crash capture as early as physically possible:
        // right here, under the loader lock, before the client's main().
        //
        // Output goes under <exe>\\Logs\\Plugins\\ by default, in the session's
        // own crash_logs folder: with DateTime=1 (the default) the folder is
        // <stamp>_crash_logs, using the shared session stamp every plugin
        // computes from the process start time.  [crash_log] LogFolder and
        // DateTime in crash_log.ini move it.
        char dllDir[MAX_PATH];
        BuildDllDir(dllDir, sizeof(dllDir), hModule);
        char iniPath[MAX_PATH];
        snprintf(iniPath, sizeof(iniPath), "%s\\%s", dllDir, kIniFile);
        char folder[MAX_PATH] = {};
        bool dateTime = true;
        ReadLogSettingsFromIni(iniPath, folder, sizeof(folder), &dateTime);
        const wslogpath::Location location =
            wslogpath::MakeLocation(folder, dateTime);
        const std::string crashDir =
            wslogpath::SubfolderPath(location, "crash_logs");
        wslogpath::EnsureDirectory(location.dir);
        wslogpath::EnsureDirectory(crashDir);
        Logger::Open(crashDir.c_str());
        CrashReporterSetLogDir(crashDir.c_str());
        CrashReporter::RegisterEarly();

        Logger::Log("crash_log (x86) attached: log dir %s", crashDir.c_str());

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
