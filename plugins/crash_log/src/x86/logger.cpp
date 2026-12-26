// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cstdio>
#include <cstdarg>
#include <cstring>
#include <ctime>
#include "logger.h"
#include "crash_log_version.h"
#include "mem_guard.h"

namespace {

HANDLE   g_log = INVALID_HANDLE_VALUE;
DWORD    g_tickBase = 0;
bool     g_open = false;

Logger::MpqOpenEntry  g_mpqRing[Logger::kMpqRingSize]  = {};
Logger::FileOpenEntry g_fileRing[Logger::kFileRingSize] = {};
volatile LONG g_mpqPos = 0;
volatile LONG g_filePos = 0;

}  // namespace

namespace Logger {

bool Open(const char* dir) {
    time_t now = time(nullptr);
    struct tm tm_buf;
    localtime_s(&tm_buf, &now);

    char path[MAX_PATH];
    snprintf(path, sizeof(path), "%s\\session_%04d%02d%02d_%02d%02d%02d.log",
             dir, tm_buf.tm_year + 1900, tm_buf.tm_mon + 1, tm_buf.tm_mday,
             tm_buf.tm_hour, tm_buf.tm_min, tm_buf.tm_sec);

    // No FILE_FLAG_WRITE_THROUGH: that turns every line into a synchronous
    // physical disk write.  With per-read tracing that made the client crawl
    // (130k lines in 21 s, still loading the first DBCs).  A process crash
    // does not lose the system-cache writes; the crash handler calls Flush()
    // to force them to disk.
    g_log = CreateFileA(path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                        nullptr, CREATE_ALWAYS,
                        FILE_ATTRIBUTE_NORMAL, nullptr);
    if (g_log == INVALID_HANDLE_VALUE) {
        return false;
    }
    g_tickBase = GetTickCount();
    g_open = true;

    char exe[MAX_PATH];
    GetModuleFileNameA(nullptr, exe, sizeof(exe));
    Log("crash_log: ---- crash_log (crash_log.dll) v%s ----",
        CRASH_LOG_VERSION_STRING);
    Log("=== crash_log session start ===");
    Log("exe: %s", exe);
    Log("pid=%lu cmdline=\"%s\"", GetCurrentProcessId(), GetCommandLineA());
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
    if (!g_open) {
        return;
    }
    char body[1024];
    va_list args;
    va_start(args, fmt);
    int n = vsnprintf(body, sizeof(body), fmt, args);
    va_end(args);
    if (n < 0) {
        return;
    }
    if ((size_t)n >= sizeof(body)) {
        n = sizeof(body) - 1;
    }

    char line[1100];
    DWORD elapsed = GetTickCount() - g_tickBase;
    int len = snprintf(line, sizeof(line), "[+%6lu ms] [t=%4lu] %s\r\n",
                       elapsed, GetCurrentThreadId(), body);
    if (len < 0) {
        return;
    }
    DWORD written = 0;
    WriteFile(g_log, line, (DWORD)len, &written, nullptr);
    OutputDebugStringA(line);
}

void Flush() {
    if (g_log != INVALID_HANDLE_VALUE) {
        FlushFileBuffers(g_log);
    }
}

// ---------------------------------------------------------------------
// MPQ ring
// ---------------------------------------------------------------------

void RecordMpqOpenBegin(uint32_t archive, const char* name, uint32_t scope, uint32_t flags) {
    LONG pos = InterlockedIncrement(&g_mpqPos) - 1;
    MpqOpenEntry& e = g_mpqRing[pos % kMpqRingSize];
    e.tick = GetTickCount();
    e.tid = GetCurrentThreadId();
    e.archive = archive;
    e.scope = scope;
    e.flags = flags;
    e.result = -1;  // in flight
    SafeCopyString(e.name, sizeof(e.name), name);
}

void RecordMpqOpenResult(const char* name, int result) {
    // Best effort: find the most recent entry with a matching name whose
    // result is still "in flight".  This races, but a wrong attribution of
    // a result code is harmless for a crash recorder.
    LONG pos = InterlockedCompareExchange(&g_mpqPos, 0, 0);
    for (int i = 0; i < kMpqRingSize; i++) {
        LONG idx = (pos - 1 - i) % kMpqRingSize;
        if (idx < 0) idx += kMpqRingSize;
        MpqOpenEntry& e = g_mpqRing[idx];
        if (e.result != -1) continue;
        if (name && e.name[0] && strcmp(e.name, name) != 0) continue;
        e.result = result;
        return;
    }
}

int SnapshotMpqRing(MpqOpenEntry* out, int maxCount) {
    LONG pos = InterlockedCompareExchange(&g_mpqPos, 0, 0);
    int n = 0;
    for (int i = 0; i < kMpqRingSize && n < maxCount; i++) {
        LONG idx = (pos - 1 - i) % kMpqRingSize;
        if (idx < 0) idx += kMpqRingSize;
        const MpqOpenEntry& e = g_mpqRing[idx];
        if (e.name[0] == '\0') continue;
        out[n++] = e;
    }
    return n;
}

int MpqOpenCount() {
    return (int)InterlockedCompareExchange(&g_mpqPos, 0, 0);
}

// ---------------------------------------------------------------------
// CreateFile ring
// ---------------------------------------------------------------------

void RecordFileOpenBegin(const char* path, DWORD access, DWORD disposition) {
    LONG pos = InterlockedIncrement(&g_filePos) - 1;
    FileOpenEntry& e = g_fileRing[pos % kFileRingSize];
    e.tick = GetTickCount();
    e.tid = GetCurrentThreadId();
    e.access = access;
    e.disposition = disposition;
    e.ok = FALSE;
    e.error = 0;
    SafeCopyString(e.path, sizeof(e.path), path);
}

void RecordFileOpenResult(const char* path, BOOL ok, DWORD error) {
    LONG pos = InterlockedCompareExchange(&g_filePos, 0, 0);
    for (int i = 0; i < kFileRingSize; i++) {
        LONG idx = (pos - 1 - i) % kFileRingSize;
        if (idx < 0) idx += kFileRingSize;
        FileOpenEntry& e = g_fileRing[idx];
        if (e.ok) continue;               // already finished
        if (e.tid != GetCurrentThreadId()) continue;
        if (path && e.path[0] && strcmp(e.path, path) != 0) continue;
        e.ok = ok;
        e.error = error;
        return;
    }
}

int SnapshotFileRing(FileOpenEntry* out, int maxCount) {
    LONG pos = InterlockedCompareExchange(&g_filePos, 0, 0);
    int n = 0;
    for (int i = 0; i < kFileRingSize && n < maxCount; i++) {
        LONG idx = (pos - 1 - i) % kFileRingSize;
        if (idx < 0) idx += kFileRingSize;
        const FileOpenEntry& e = g_fileRing[idx];
        if (e.path[0] == '\0') continue;
        out[n++] = e;
    }
    return n;
}

int FileOpenCount() {
    return (int)InterlockedCompareExchange(&g_filePos, 0, 0);
}

}  // namespace Logger
