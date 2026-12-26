// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// crash_log.dll - session log + flight-recorder rings.
#pragma once
#include <windows.h>
#include <cstdint>

// Everything in this file must be safe to call from inside the vectored
// exception probe and the unhandled-exception filter: no heap allocation,
// no locks, one WriteFile per line (the kernel serializes writes on a
// synchronous handle).

namespace Logger {

// Opens <dir>\session_YYYYMMDD_HHMMSS.log.  Lines go through the system
// cache (no FILE_FLAG_WRITE_THROUGH - that made per-read tracing crawl);
// the crash handler calls Flush() before writing its report, so a crash
// does not lose the tail.  Safe to call once from DllMain; returns false
// if the log could not be opened.
bool Open(const char* dir);

void Close();

// One printf-style line, prefixed with ms-since-open and thread id.
// Echoes to OutputDebugStringA as well (DebugView).  Returns immediately
// if the log was never opened.
void Log(const char* fmt, ...);

// Forces all written lines to disk.  Called on crash paths.
void Flush();

// -------------------------------------------------------------------------
// Flight-recorder rings.  Fixed-size, lock-free (InterlockedIncrement for
// a slot; racing writers only collide on wrap, which is acceptable for a
// crash recorder).  Dumped into the crash report - these answer "what was
// the client reading when it died".

enum { kMpqRingSize = 512, kFileRingSize = 512, kTraceNameMax = 160 };

struct MpqOpenEntry {
    DWORD    tick;     // GetTickCount at open
    DWORD    tid;
    uint32_t archive;  // MPQ handle argument
    uint32_t scope;
    uint32_t flags;
    int      result;   // -1 = call still in flight (crashed inside?)
    char     name[kTraceNameMax];
};

struct FileOpenEntry {
    DWORD  tick;
    DWORD  tid;
    DWORD  access;
    DWORD  disposition;
    BOOL   ok;
    DWORD  error;
    char   path[kTraceNameMax];
};

// Records an open that is ABOUT to happen (call still in flight).  This is
// what a crash inside the open leaves behind.
void RecordMpqOpenBegin(uint32_t archive, const char* name, uint32_t scope, uint32_t flags);
void RecordFileOpenBegin(const char* path, DWORD access, DWORD disposition);

// Copies of the rings for the crash report.
int SnapshotMpqRing(MpqOpenEntry* out, int maxCount);   // most recent first
int SnapshotFileRing(FileOpenEntry* out, int maxCount); // most recent first

int MpqOpenCount();
int FileOpenCount();

// The ring slots also serve the session log: these finish the record for
// the most recent matching entry (best effort - used by the hook after
// the original call returns, to attach the result).
void RecordMpqOpenResult(const char* name, int result);
void RecordFileOpenResult(const char* path, BOOL ok, DWORD error);

}  // namespace Logger
