// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// crash_log.dll - file-access tracing hooks.
#pragma once

namespace MpqTrace {

struct Config {
    bool logMpqOpens;    // session-log EVERY MPQ open (else failures only)
    bool logCreateFile;  // session-log EVERY on-disk open (else failures only)
    bool logDbcHeaders;  // dump WDBC header (row/field counts) on first read
    bool logDbcReads;    // session-log every read of a DBFilesClient file
};

// Called from the init thread.  Installs:
//   - the MPQ-content open hook on the client's core SFileOpenFile
//     (0x0045FA10, stock 3.3.5a build 12340)
//   - the SFileReadFile wrapper hook (0x0045C5C0) so reads are attributed
//     to file names via the handle, DBC headers are dumped, and a crash
//     during a DBC load leaves a byte-offset trail in the session log
//   - a CreateFileA hook (kernel32, runtime-resolved) for on-disk files
//     (the .MPQ archives themselves, config files, caches, ...)
// Returns the number of hooks installed.  Skipped gracefully outside the
// game or on a different client build.
int Install(const Config& cfg);

}  // namespace MpqTrace
