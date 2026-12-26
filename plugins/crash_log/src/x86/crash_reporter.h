// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// crash_log.dll - exception capture and crash reporting.
#pragma once
#include <windows.h>

// Where crash_*.txt / crash_*.dmp land (must contain "crash_logs" - the
// CreateFileA hook skips those paths so it does not recurse into itself).
void CrashReporterSetLogDir(const char* dir);

namespace CrashReporter {

// Called from DllMain (before any thread exists): registers the
// first-chance vectored handler and installs our unhandled-exception
// filter.  Both are needed as early as possible - an error 132 at client
// start can fire before the client installs its own handlers.
void RegisterEarly();

// Called from the init thread (off the loader lock): hooks kernel32
// SetUnhandledExceptionFilter / ExitProcess / TerminateProcess so nobody
// can replace our filter silently and so abnormal exits get logged.
void InstallProcessHooks();

// Number of fatal-class exceptions seen by the first-chance probe.
int  FirstChanceTotal();
int  FirstChanceRepeats();

}  // namespace CrashReporter
