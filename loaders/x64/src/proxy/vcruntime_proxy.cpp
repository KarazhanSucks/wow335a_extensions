// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// The three VCRUNTIME140_1.dll exports, forwarded to the real system DLL.
//
// Why this name: Waystone.exe and WowClient64.exe both import
// __CxxFrameHandler4 from VCRUNTIME140_1.dll, and the stock 32-bit Wow.exe
// does not import the module.  Dropping this DLL beside a 64-bit client
// therefore puts our code in the process during import resolution -- before
// the client has executed a line of its own -- while the 32-bit client's
// version.dll proxy can live in the same folder under its own name.  See
// vcruntime_proxy.h and manual.md.
//
// The real DLL is resolved from the system directory and loaded by full path.
// A bare LoadLibraryA("VCRUNTIME140_1.dll") would find *this* file again -- the
// application directory is searched first -- and recurse until the stack runs
// out.  (For a 64-bit process GetSystemDirectoryA is not redirected, so it
// yields the 64-bit System32.)  Nothing here runs in DllMain: the loader
// thread calls Init() once after the loader lock is released, and each stub
// falls back to it lazily if a call arrives first.
#include "vcruntime_proxy.h"

namespace vcruntime_proxy {
namespace {

constexpr char kRealName[] = "VCRUNTIME140_1.dll";

// Resolved once, on first use.  Deliberately not resolved during DllMain:
// loading another DLL from inside the loader lock is how proxy DLLs deadlock.
HMODULE RealModule() {
    static HMODULE module = []() -> HMODULE {
        char dir[MAX_PATH];
        const UINT n = GetSystemDirectoryA(dir, MAX_PATH);
        if (n == 0 || n >= MAX_PATH) {
            return nullptr;
        }
        std::string path(dir, n);
        path += "\\";
        path += kRealName;
        return LoadLibraryA(path.c_str());
    }();
    return module;
}

}  // namespace

void* RealExport(const char* name) {
    HMODULE module = RealModule();
    return module ? reinterpret_cast<void*>(GetProcAddress(module, name))
                  : nullptr;
}

bool Init(std::string* detail) {
    HMODULE module = RealModule();
    if (module == nullptr) {
        if (detail != nullptr) {
            *detail = std::string("could not load System32\\") + kRealName +
                      " (error " + std::to_string(GetLastError()) + ")";
        }
        return false;
    }

    static const char* const kExports[] = {
        "__CxxFrameHandler4",
        "__NLG_Dispatch2",
        "__NLG_Return2",
    };
    int found = 0;
    for (const char* name : kExports) {
        if (GetProcAddress(module, name) != nullptr) {
            ++found;
        }
    }

    if (detail != nullptr) {
        char dir[MAX_PATH] = {};
        const UINT n = GetSystemDirectoryA(dir, MAX_PATH);
        std::string where = (n > 0 && n < MAX_PATH)
                                ? std::string(dir, n) + "\\" + kRealName
                                : std::string(kRealName);
        *detail = where + " (" + std::to_string(found) + "/" +
                  std::to_string(sizeof kExports / sizeof kExports[0]) +
                  " exports resolved)";
    }
    return found == static_cast<int>(sizeof kExports / sizeof kExports[0]);
}

}  // namespace vcruntime_proxy

extern "C" {

int __cdecl __CxxFrameHandler4(void* exception_record,
                               void* establisher_frame, void* context_record,
                               void* dispatcher_context) {
    using Fn = int(__cdecl*)(void*, void*, void*, void*);
    static Fn fn = reinterpret_cast<Fn>(
        vcruntime_proxy::RealExport("__CxxFrameHandler4"));
    if (fn == nullptr) {
        // EXCEPTION_DISPOSITION::ExceptionContinueSearch: without the real
        // handler there is nothing to do but let the unwinder keep looking.
        return 1;
    }
    return fn(exception_record, establisher_frame, context_record,
              dispatcher_context);
}

void __cdecl __NLG_Dispatch2(unsigned __int64 a, unsigned __int64 b,
                             unsigned __int64 c, unsigned __int64 d) {
    using Fn = void(__cdecl*)(unsigned __int64, unsigned __int64,
                              unsigned __int64, unsigned __int64);
    static Fn fn = reinterpret_cast<Fn>(
        vcruntime_proxy::RealExport("__NLG_Dispatch2"));
    if (fn != nullptr) {
        fn(a, b, c, d);
    }
}

void __cdecl __NLG_Return2(unsigned __int64 a, unsigned __int64 b,
                           unsigned __int64 c, unsigned __int64 d) {
    using Fn = void(__cdecl*)(unsigned __int64, unsigned __int64,
                              unsigned __int64, unsigned __int64);
    static Fn fn = reinterpret_cast<Fn>(
        vcruntime_proxy::RealExport("__NLG_Return2"));
    if (fn != nullptr) {
        fn(a, b, c, d);
    }
}

}  // extern "C"
