// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// File-access tracing: the four hooks that observe the client.
//
// The 32-bit build hooked four client functions by fixed 32-bit address.  This
// port resolves the equivalent sites by signature (sites.h), proves their
// shape, and only then hooks them:
//
//   * `SFile::OpenEx` -- the MPQ open chokepoint every SFileOpenFile-style
//     wrapper funnels through, and the function the DBC loader calls with a
//     null archive.  One hook feeds the MPQ flight ring and registers the
//     stream object for read attribution.
//   * `SFileReadFile` -- the read dispatch the DBC loader uses.  It
//     accumulates the first 20 bytes of each stream, parses the WDBC header
//     once, and (when enabled) logs the capped per-read trace.
//   * `CreateFileA` / `CreateFileW` -- the on-disk side, through the API hook
//     layer in api.h.  Successes and failures are recorded, paths under the
//     user profile are redacted before they reach the log, and paths under
//     `crash_logs` bypass the hook so the logger never traces itself.
//
// Every detour calls the original, returns its exact value, and restores the
// last-error value the original produced.  Nothing here sends a packet or
// changes a client decision.
#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include "core.h"
#include "sites.h"

namespace trace {

// Installs the hooks whose sites resolved.  `resolved` is never modified.
// Returns the number of hooks actually installed; each refusal is logged with
// the site and the reason.  Safe to call once, from the initialization thread.
int Install(const sites::Resolved& resolved, const crashlog::Config& config);

// The detours check this; Install sets it after every hook attempt is done.
bool Active();

}  // namespace trace
