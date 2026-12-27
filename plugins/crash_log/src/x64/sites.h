// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// The client sites, resolved by signature from the running image.
//
// No address here is compiled in.  `Resolve` scans the host's `.text` for the
// signatures measured across the supported 64-bit client builds (Waystone and
// `WowClient64`).  Where the MSVC code generator produces a different but
// equivalent shape, the site has a second measured spelling and the total
// match count across all spellings must still be exactly one.
//
// `Resolve` derives the DBC loader's open helper from the public
// `SFileOpenFile` thunk, and then reads the structural properties each site
// must have before the trace layer is allowed to hook it:
//
//   * the thunk's tail jump lands on a function whose prologue is one of the
//     two OpenEx shapes measured on those images (the Wow64 and WowClient64
//     builds use the older 0x188/8-push shape), and that function calls the
//     MPQ open site;
//   * the MPQ wrapper's first call is exactly the digest overload, and the
//     wrapper ends with `add rsp,0x58; ret`;
//   * the read dispatch switches on stream type 0..5.
//
// Each failure is a refusal for the dependent feature, with a log line naming
// the site and the reason.  A wrong address is worse than a missing one.
#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <cstdint>
#include <string>

namespace sites {

struct Resolved {
    // The public SFileOpenFile thunk (the client's SFileOpenFile wrapper).
    uint8_t* openFileThunk = nullptr;
    // SFile::OpenEx -- the DBC loader's open helper, derived from the thunk.
    uint8_t* openEx = nullptr;
    // Mopaq::SFileOpenFileEx, the four-argument MPQ open chokepoint.
    uint8_t* mpqOpen = nullptr;
    // Its digest overload; verification only, never hooked here.
    uint8_t* mpqDigest = nullptr;
    // SFileReadFile, the read dispatch the DBC loader calls.
    uint8_t* readFile = nullptr;

    // 1 = older push sequence / frame 0x188, 2 = newer / frame 0x160.
    uint32_t openExShape = 0;
    // 1 = `ja rel8`, 2 = `ja rel32` in the stream-type switch.
    uint32_t readSwitch = 0;
    // 1 = the legacy (Waystone / Wow64) digest prologue, 2 = the MSVC
    // (WowClient64, including the v0.9.2 rebuilds) digest prologue.  Evidence
    // for the log, never a hook.
    uint32_t digestLayout = 0;
    // 1 = the legacy (Waystone / Wow64) read function layout, 2 = the MSVC
    // (WowClient64, including the v0.9.2 rebuilds) layout.
    uint32_t readLayout = 0;

    // Evidence that the two DBC hooks are on the loader's actual path: a WDBC
    // magic compare preceded by calls to both OpenEx and SFileReadFile.
    uint8_t* dbcProbe = nullptr;
    uint8_t* dbcReadCall = nullptr;
    uint8_t* dbcOpenCall = nullptr;

    bool Any() const {
        return openFileThunk || openEx || mpqOpen || mpqDigest || readFile;
    }
};

struct Resolution {
    Resolved sites;
    // Human-readable lines, each ending in '\n'.  The caller logs them; the
    // resolver never touches the session log itself.
    std::string notes;
};

// Resolve everything it can.  A failed site leaves its pointer null and adds
// a note; it never guesses and never falls back to an address from another
// release.  There is no return value because partial success is the point:
// the trace layer installs the hooks whose sites survived.
void Resolve(Resolution& out);

}  // namespace sites
