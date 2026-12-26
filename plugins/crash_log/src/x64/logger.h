// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// The session log and the two flight-recorder rings.
//
// This is the 32-bit build's logger, translated to x64 and to the pure ring
// helpers in core.h.  The properties that matter on a crash path are kept
// exactly:
//
//   * one WriteFile per line, on a handle opened without FILE_FLAG_WRITE_THROUGH
//     (the 32-bit build measured that flag turning per-read tracing into a crawl),
//   * no heap allocation, no locks, no std::string in Log,
//   * a line format a reader can scan: ms since open and thread id first,
//   * 256-entry rings whose slot is chosen by InterlockedIncrement and whose
//     entries are completed by "the most recent in-flight match".
//
// The rings are always active.  The Log lines are gated by the ini, but the
// crash report always gets the last 256 MPQ opens and 256 on-disk opens.
#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <cstdint>

#include "core.h"

namespace logger {

// Opens <dir>\session_YYYYMMDD_HHMMSS.log.  Safe to call from DllMain: it
// uses only CreateFileA, GetLocalTime and WriteFile, no CRT time functions
// and no allocation.  Returns false if the file could not be created.
bool Open(const char* dir);

void Close();

// One printf-style line, prefixed with ms-since-open and thread id, echoed to
// OutputDebugStringA.  Silent if the log was never opened.  Body is truncated
// to 1023 bytes rather than allocated.
void Log(const char* fmt, ...);

// Forces written lines to disk.  Called before a crash report and around the
// exit hooks.
void Flush();

const char* Path();

// --- flight recorder, MPQ contents -----------------------------------------
void RecordMpqBegin(uint64_t archive, uint32_t flags, const char* name);
void RecordMpqResult(const char* name, int32_t result);
int SnapshotMpq(crashlog::MpqOpenEntry* out, int maxCount);
int MpqCount();

// --- flight recorder, on-disk opens ----------------------------------------
void RecordFileBegin(uint32_t access, uint32_t disposition, const char* path);
void RecordFileResult(const char* path, uint32_t ok, uint32_t error);
int SnapshotFile(crashlog::FileOpenEntry* out, int maxCount);
int FileCount();

// Set once hook installation is finished.  The detours check this so a hook
// that fires during installation cannot log into a half-installed state.
void SetActive(bool active);
bool Active();

}  // namespace logger
