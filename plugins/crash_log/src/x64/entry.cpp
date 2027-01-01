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
//     <LogFolder>\<stamp>_crash_logs_64\ created, session log opened,
//     USERPROFILE remembered for redaction, vectored handler and unhandled
//     filter registered.  Nothing else: no ini parse beyond the two logging
//     keys, no signature scan, no hook.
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
#include <cstdlib>
#include <cstring>

#include "core.h"
#include "crash_reporter.h"
#include "log_paths.h"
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

// DllMain runs under the loader lock, where the profile API is not a call to
// make: it takes its own file locks and can load modules.  The two logging
// keys [crash_log] LogFolder / DateTime are read here with the same kernel32
// calls the reporter already uses, from a stack buffer, before the log
// directory is created.  Every other key is still read by LoadConfig on the
// initialisation thread, off the loader lock.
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
            in_section = EqualsNoCase(name, "crash_log");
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
        //
        // Output goes under <exe>\\Logs\\Plugins\\ by default, in the session's
        // own crash_logs_64 folder: with DateTime=1 (the default) the folder
        // is <stamp>_crash_logs_64, using the shared session stamp every
        // plugin computes from the process start time.  [crash_log] LogFolder
        // and DateTime move it.
        const std::string ini_path =
            wsplugin::SiblingOfSelf(hModule, ".ini", kFallbackStem);
        char folder[MAX_PATH] = {};
        bool date_time = true;
        ReadLogSettingsFromIni(ini_path.c_str(), folder, sizeof(folder),
                               &date_time);
        const wslogpath::Location location =
            wslogpath::MakeLocation(folder, date_time);
        const std::string crashDir =
            wslogpath::SubfolderPath(location, "crash_logs_64");
        wslogpath::EnsureDirectory(location.dir);
        wslogpath::EnsureDirectory(crashDir);
        logger::Open(crashDir.c_str());
        CrashReporterSetLogDir(crashDir.c_str());

        // Remember the profile root now so every redaction later is just a
        // string comparison; reading the environment under the loader lock is
        // a kernel32 read with no allocation.
        char profile[MAX_PATH] = {};
        if (GetEnvironmentVariableA("USERPROFILE", profile, sizeof(profile))) {
            crashlog::SetProfilePath(profile);
        }

        CrashReporter::RegisterEarly();

        logger::Log("crash_log (x64) attached: log dir %s",
                    crashDir.c_str());
    } else if (reason == DLL_PROCESS_DETACH) {
        logger::Log("crash_log unloaded");
        logger::Flush();
        logger::Close();
    }
    return TRUE;
}
