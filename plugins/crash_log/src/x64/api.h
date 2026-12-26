// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// Runtime-resolved API hooks for the crash_log plugin.
//
// Two things are needed from an API hook here, and neither is a client
// address:
//
//   * the original must still run, with the caller's arguments and its exact
//     return value, so the client behaves as if the hook were not there;
//   * the decision to patch must be based on the live bytes, not on a Windows
//     build number or a hardcoded address.
//
// Inline is preferred: `InstallOnExport` resolves the export, follows the
// forwarder stubs Windows puts between kernel32 and the implementation
// (rel32, short, and `jmp qword ptr [rip+disp32]` forms), proves the first
// five bytes decode as whole instructions, and only then writes a jump through
// the x64 trampoline engine.  If the prologue cannot be proved -- or a
// thread is parked in it -- the IAT fallback patches every loaded module's
// import slot that currently names the same export address.  Both modes chain:
// the trampoline calls the displaced original, and an IAT slot calls the
// export it held before.
#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <cstdint>
#include <string>

namespace api {

struct Installed {
    uint8_t* target = nullptr;   // the function whose entry was patched inline
    bool chained = false;        // the displaced prologue was itself a jump
    bool iat = false;            // inline refused or failed; slots were patched
    std::string note;            // why inline was refused, when IAT took over
};

// Follow rel32/short/indirect jump stubs from `p` to the implementation.
// Stops after four hops or at the first non-jump.  Never reads unproven
// memory.
uint8_t* FollowJumps(uint8_t* p);

// True when `p` is a committed executable address.
bool IsExecutableAddress(const void* p);

// Decode at least five bytes of whole instructions at `target`.  On failure
// the error names the first bytes that were read, so a log answers "what did
// this Windows build look like" without a debugger.
bool VerifyPrologue(uint8_t* target, std::string& error);

// Resolve `exportName` from `moduleName` (falling back to kernelbase.dll),
// verify it, and install `detour`.  `original` receives the address to call
// for the unhooked function before any patched slot or inline jump can reach
// `detour`; it is null on failure.  `error` is set only when no hook was
// installed.  `out.note` may be non-empty on success when IAT was used.
bool InstallOnExport(const char* moduleName, const char* exportName,
                     void* detour, void** original, Installed& out,
                     std::string& error);

// The fallback on its own: patch every loaded module's import slot for
// `exportName` whose current value is the export address from kernel32 or
// kernelbase.  Returns the number of slots patched; 0 is a failure.
int InstallOnIat(const char* exportName, void* detour, void** original,
                 std::string& error);

}  // namespace api
