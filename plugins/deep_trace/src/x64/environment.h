// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// The environment block and the module list written at startup.
//
// These are the one-time facts a log needs to be read months later: which
// executable, under which command line (with the password masked), on which
// OS, under which parent, and with which modules present.  Everything here is
// called from ModuleInitialize's thread, after the log is open, and never from
// a hook.
#pragma once

#include "runtime.h"

namespace deeptrace {
namespace environment {

void LogEnvironment(Runtime& state);

// Logs every module and fills the runtime's attribution table from the same
// snapshot, so the two cannot disagree about what was loaded at startup.
void LogModules(Runtime& state);

}  // namespace environment
}  // namespace deeptrace
