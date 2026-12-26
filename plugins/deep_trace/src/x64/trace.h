// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// The worker-thread half of the tracer: samplers, snapshots and the reports
// they write.
//
// Every function here runs on the worker thread (or on the diagnostic caller),
// never inside a hook, so it may take locks and format strings freely.  The
// hooks only append events; this file turns the state those events describe
// into the lines the reference log is read for.
#pragma once

#include "runtime.h"

namespace deeptrace {
namespace trace {

// The two one-time status lines: where the handler table is relative to the
// NetClient, and whether the Warden sampler's base is inside the main image.
void LogHandlerPath(Runtime& state);
void LogWardenStatus(Runtime& state);

// Reads the eight opcodes the reference cared about out of the live NetClient.
// Metadata only; the slots are read, never written.
void DumpHandlerTable(Runtime& state, const char* reason);

// One line per change, plus one forced line at disconnect.  Reads the
// resolved Warden globals only; no module code is executed.
void SampleWarden(Runtime& state, const char* reason);

// VirtualQuery walk of non-image executable regions: base, size, protection,
// type and an FNV-1a hash of the first 256 readable bytes.  Never dumps code.
void SnapshotExecutable(Runtime& state, const char* reason);

void OnDisconnect(Runtime& state, int from, int to, bool released);

void LogStats(Runtime& state, const char* tag);
void LogHeartbeat(Runtime& state);

void DiagnoseNow(Runtime& state);

DWORD WINAPI WorkerThread(LPVOID parameter);

}  // namespace trace
}  // namespace deeptrace
