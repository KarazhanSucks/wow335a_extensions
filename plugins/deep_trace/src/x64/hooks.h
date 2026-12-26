// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// The thirteen observers.
//
// Every function here is a detour: it calls the original through the
// trampoline, returns that call's exact result, and only writes a log line.
// Nothing sends a packet, changes a return value, executes a server module, or
// calls a Warden entry point.  The TLS guard keeps a detour from re-entering
// itself when its own logging happens to allocate.
#pragma once

#include "runtime.h"

namespace deeptrace {
namespace hooks {

// Resolves each export, installs the inline detour, and logs one line per
// hook.  The order matters: VirtualAlloc/VirtualFree/VirtualProtect first, so
// the later installs' own VirtualProtect calls are seen and filtered by the
// caller check rather than by a special case.
//
// Returns how many hooks were installed; the caller logs the summary.
int InstallHooks(Runtime& state);

}  // namespace hooks
}  // namespace deeptrace
