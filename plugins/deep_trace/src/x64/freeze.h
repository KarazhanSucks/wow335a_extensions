// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// Main-thread freeze watchdog (from the 32-bit build, rewritten for x64).
//
// `LogFreezes=1` hooks user32!PeekMessageA(NULL, ...) as a lazy heartbeat: the
// hook only stamps GetTickCount64() into a global.  A watchdog thread notices
// when that stamp stops advancing for FreezeThresholdMs, suspends the pump
// thread briefly, captures RIP/RSP/RBP, walks the x64 frame-pointer chain and
// copies a bounded stack snapshot, resumes the thread, and only then logs.
//
// No lock is taken while the thread is suspended, so a client stuck inside a
// hook that holds a log or module lock cannot deadlock the watchdog.
#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include "runtime.h"

namespace deeptrace {
namespace freeze {

// Called from HookPeekMessageA for every `PeekMessageA(NULL, ...)` pump.  The
// first thread observed pumping becomes the watched thread.
void PumpHeartbeat();

// Watchdog thread body; `parameter` is the Runtime pointer.  Polls every 3 ms
// (5 ms until the pump thread is known) and stops when state.stop is set.
DWORD WINAPI WatchThread(LPVOID parameter);

}  // namespace freeze
}  // namespace deeptrace
