// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// crash_log.dll - exception capture and crash reporting.
#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

// Where crash_*.txt / crash_*.dmp land.  The path contains "crash_logs", which
// is the token the CreateFileA/W hooks skip so the reporter never traces its
// own output.
void CrashReporterSetLogDir(const char* dir);

namespace CrashReporter {

// Called from DllMain, before any client thread exists: registers the
// first-chance vectored handler and installs the unhandled-exception filter.
// Both must be up before the client's main -- a startup fault that leaves no
// Error.txt is the case this DLL exists for.
void RegisterEarly();

// Called from the initialization thread, off the loader lock: hooks
// ExitProcess, TerminateProcess and SetUnhandledExceptionFilter so an abnormal
// exit is logged and nobody can silently replace the crash filter.
void InstallProcessHooks();

// Fatal-class exceptions the first-chance probe has seen.
int FirstChanceTotal();
int FirstChanceRepeats();

}  // namespace CrashReporter
