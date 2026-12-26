// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
#define WIN32_LEAN_AND_MEAN
#include "logger.h"

#include "crash_log_version.h"

#include <cstdarg>
#include <cstdio>
#include <cstring>

namespace logger {
namespace {

HANDLE g_log = INVALID_HANDLE_VALUE;
DWORD g_tickBase = 0;
bool g_open = false;
char g_path[MAX_PATH] = {};

crashlog::MpqOpenEntry g_mpqRing[crashlog::kMpqRingSize] = {};
crashlog::FileOpenEntry g_fileRing[crashlog::kFileRingSize] = {};
volatile LONG g_mpqPos = 0;
volatile LONG g_filePos = 0;
volatile LONG g_active = 0;

}  // namespace

bool Open(const char* dir) {
    SYSTEMTIME st;
    GetLocalTime(&st);

    // dir is the crash_logs directory the entry point created beside the DLL.
    // An empty value falls back to the working directory rather than failing:
    // a session log somewhere is better than no session log.
    std::snprintf(g_path, sizeof(g_path),
                  "%s\\session_%04d%02d%02d_%02d%02d%02d.log",
                  (dir && dir[0]) ? dir : ".", st.wYear, st.wMonth, st.wDay,
                  st.wHour, st.wMinute, st.wSecond);

    // No FILE_FLAG_WRITE_THROUGH: the 32-bit build measured that flag turning
    // per-read DBC tracing into a crawl (130k lines in 21 s).  A process crash
    // does not lose system-cache writes, and the crash path calls Flush().
    g_log = CreateFileA(g_path, GENERIC_WRITE,
                        FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                        CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (g_log == INVALID_HANDLE_VALUE) {
        g_open = false;
        return false;
    }
    g_tickBase = GetTickCount();
    g_open = true;

    char exe[MAX_PATH] = {};
    GetModuleFileNameA(nullptr, exe, sizeof(exe));
    Log("crash_log: ---- crash_log (crash_log_64.dll) v%s ----",
        CRASH_LOG_VERSION_STRING);
    Log("=== crash_log session start ===");
    Log("exe: %s", exe);
    Log("pid=%lu cmdline=\"%s\"", static_cast<unsigned long>(GetCurrentProcessId()),
        GetCommandLineA());
    return true;
}

void Close() {
    if (g_log != INVALID_HANDLE_VALUE) {
        CloseHandle(g_log);
        g_log = INVALID_HANDLE_VALUE;
    }
    g_open = false;
}

void Log(const char* fmt, ...) {
    if (!g_open || g_log == INVALID_HANDLE_VALUE) return;

    char body[1024];
    va_list args;
    va_start(args, fmt);
    const int n = std::vsnprintf(body, sizeof(body), fmt, args);
    va_end(args);
    if (n < 0) return;
    const size_t bodyLen =
        static_cast<size_t>(n) < sizeof(body) ? static_cast<size_t>(n)
                                              : sizeof(body) - 1;

    char line[1152];
    const DWORD elapsed = GetTickCount() - g_tickBase;
    const int len = std::snprintf(line, sizeof(line), "[+%6lu ms] [t=%4lu] %.*s\r\n",
                                  static_cast<unsigned long>(elapsed),
                                  static_cast<unsigned long>(GetCurrentThreadId()),
                                  static_cast<int>(bodyLen), body);
    if (len <= 0) return;

    DWORD written = 0;
    WriteFile(g_log, line, static_cast<DWORD>(len), &written, nullptr);
    OutputDebugStringA(line);
}

void Flush() {
    if (g_log != INVALID_HANDLE_VALUE) FlushFileBuffers(g_log);
}

const char* Path() { return g_path; }

// ---------------------------------------------------------------------------
// MPQ ring
// ---------------------------------------------------------------------------

void RecordMpqBegin(uint64_t archive, uint32_t flags, const char* name) {
    const LONG pos = InterlockedIncrement(&g_mpqPos);
    crashlog::MpqOpenEntry entry;
    entry.tick = GetTickCount();
    entry.tid = GetCurrentThreadId();
    entry.archive = archive;
    entry.scope = 0;  // the x64 OpenEx caller has no scope argument
    entry.flags = flags;
    entry.result = -1;  // in flight: a crash inside the open leaves this
    crashlog::CopyText(entry.name, sizeof(entry.name), name);
    crashlog::StoreMpq(g_mpqRing, crashlog::kMpqRingSize,
                       static_cast<uint64_t>(pos), entry);
}

void RecordMpqResult(const char* name, int32_t result) {
    const LONG pos = InterlockedCompareExchange(&g_mpqPos, 0, 0);
    crashlog::CompleteMpq(g_mpqRing, crashlog::kMpqRingSize,
                          static_cast<uint64_t>(pos), name, result);
}

int SnapshotMpq(crashlog::MpqOpenEntry* out, int maxCount) {
    const LONG pos = InterlockedCompareExchange(&g_mpqPos, 0, 0);
    return crashlog::SnapshotMpq(g_mpqRing, crashlog::kMpqRingSize,
                                 static_cast<uint64_t>(pos), out, maxCount);
}

int MpqCount() {
    return static_cast<int>(InterlockedCompareExchange(&g_mpqPos, 0, 0));
}

// ---------------------------------------------------------------------------
// On-disk file ring
// ---------------------------------------------------------------------------

void RecordFileBegin(uint32_t access, uint32_t disposition, const char* path) {
    const LONG pos = InterlockedIncrement(&g_filePos);
    crashlog::FileOpenEntry entry;
    entry.tick = GetTickCount();
    entry.tid = GetCurrentThreadId();
    entry.access = access;
    entry.disposition = disposition;
    entry.ok = 0;
    entry.finished = 0;
    entry.error = 0;
    crashlog::CopyText(entry.path, sizeof(entry.path), path);
    crashlog::StoreFile(g_fileRing, crashlog::kFileRingSize,
                        static_cast<uint64_t>(pos), entry);
}

void RecordFileResult(const char* path, uint32_t ok, uint32_t error) {
    const LONG pos = InterlockedCompareExchange(&g_filePos, 0, 0);
    crashlog::CompleteFile(g_fileRing, crashlog::kFileRingSize,
                           static_cast<uint64_t>(pos), GetCurrentThreadId(),
                           path, ok, error);
}

int SnapshotFile(crashlog::FileOpenEntry* out, int maxCount) {
    const LONG pos = InterlockedCompareExchange(&g_filePos, 0, 0);
    return crashlog::SnapshotFile(g_fileRing, crashlog::kFileRingSize,
                                  static_cast<uint64_t>(pos), out, maxCount);
}

int FileCount() {
    return static_cast<int>(InterlockedCompareExchange(&g_filePos, 0, 0));
}

void SetActive(bool active) {
    InterlockedExchange(&g_active, active ? 1 : 0);
}

bool Active() {
    return InterlockedCompareExchange(&g_active, 0, 0) != 0;
}

}  // namespace logger
