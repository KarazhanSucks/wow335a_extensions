// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// The VCRUNTIME140_1.dll proxy: the x86-64 sideload point.
//
// Both 64-bit client families (Waystone and WowClient64)
// import __CxxFrameHandler4 from VCRUNTIME140_1.dll, and the stock 32-bit
// Wow.exe does not import VCRUNTIME140_1.dll at all.  That makes this name the
// 64-bit half of a folder-sharing pair: the 32-bit loader proxy is
// version.dll, and both files can sit in one client folder because each client
// only ever loads the one it imports:
//
//   * 32-bit Wow.exe imports version.dll -> loads the x86 version.dll proxy;
//     VCRUNTIME140_1.dll is never referenced by its import table.
//   * 64-bit Waystone.exe / WowClient64.exe imports version.dll first: it finds
//     the x86 file, Windows skips it as the wrong architecture and falls back
//     to System32\version.dll.  Then it imports VCRUNTIME140_1.dll -> loads
//     this x64 proxy, whose DllMain starts the plugin loader thread.
//
// The real System32\VCRUNTIME140_1.dll is loaded by full path and its three
// exports are forwarded, so the client's own exception handling keeps working
// exactly as before.
#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <string>

namespace vcruntime_proxy {

// Load System32\VCRUNTIME140_1.dll by full path and resolve its three exports.
// Returns true when the module and all three exports resolved; `detail`
// describes the result for the loader log.  Idempotent and safe to call from
// any thread other than one holding the loader lock -- the loader thread calls
// it once after DllMain has returned; the forwarding stubs call it lazily as a
// fallback.
bool Init(std::string* detail);

// The resolved address of one of the real DLL's exports, or nullptr.
void* RealExport(const char* name);

}  // namespace vcruntime_proxy

extern "C" {

// The three exports of the real VCRUNTIME140_1.dll.  Waystone and WowClient64
// import only __CxxFrameHandler4 (one IAT entry, called by the MSVC x64
// unwinder with the standard four-argument EXCEPTION_ROUTINE shape).  The NLG
// pair is exported by the real DLL and forwarded too, so the proxy is a
// complete stand-in for anything else that imports the module.
int __cdecl __CxxFrameHandler4(void* exception_record,
                               void* establisher_frame, void* context_record,
                               void* dispatcher_context);
void __cdecl __NLG_Dispatch2(unsigned __int64 a, unsigned __int64 b,
                             unsigned __int64 c, unsigned __int64 d);
void __cdecl __NLG_Return2(unsigned __int64 a, unsigned __int64 b,
                           unsigned __int64 c, unsigned __int64 d);

}  // extern "C"
