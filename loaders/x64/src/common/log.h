// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// Minimal leveled logger shared by the loader and the plugins it loads.
//
// Everything written here goes to two places at once: a log file (the caller
// chooses the path; see log_paths.h for the shared location rule), and
// OutputDebugStringA.  That split matters during a proxy-DLL port, because
// the two failure modes look nothing alike.  A plugin
// that refuses to load at all leaves a file nobody can read from the outside;
// a plugin that loads and then misbehaves needs a debugger attached.  Writing
// both costs nothing and means neither case needs a rebuild to diagnose.
//
// Deliberately header-only and dependency-free: the proxy is a drop-in
// replacement for a system DLL, so it must not pull libstdc++ or
// libwinpthread in behind it.  A CRITICAL_SECTION is used rather than
// std::mutex for the same reason.
#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <cstdarg>
#include <cstdio>
#include <string>

namespace wslog {

inline CRITICAL_SECTION& Lock() {
    static CRITICAL_SECTION cs;
    static bool ready = [] { InitializeCriticalSection(&cs); return true; }();
    (void)ready;
    return cs;
}

inline std::string& LogPath() {
    static std::string path;
    return path;
}

// Point the logger at a file.  Called once, from the loader thread, which is
// the first moment the executable's directory is known to be safe to write to.
inline void Init(const std::string& path) {
    EnterCriticalSection(&Lock());
    LogPath() = path;
    LeaveCriticalSection(&Lock());
}

inline void VWrite(const char* level, const char* fmt, va_list ap) {
    char body[1024];
    vsnprintf(body, sizeof(body), fmt, ap);

    SYSTEMTIME st;
    GetLocalTime(&st);

    char line[1152];
    snprintf(line, sizeof(line), "[%04u-%02u-%02u %02u:%02u:%02u] [%s] %s\n",
             st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond,
             level, body);

    OutputDebugStringA(line);

    EnterCriticalSection(&Lock());
    const std::string path = LogPath();
    LeaveCriticalSection(&Lock());
    if (path.empty()) {
        return;
    }

    // Reopened per line.  The volume here is a handful of lines per launch, so
    // the cost is irrelevant, and it means a crash cannot lose buffered output.
    FILE* f = fopen(path.c_str(), "a");
    if (f) {
        fputs(line, f);
        fclose(f);
    }
}

inline void Info(const char* fmt, ...) {
    va_list ap; va_start(ap, fmt); VWrite("INFO", fmt, ap); va_end(ap);
}
inline void Warn(const char* fmt, ...) {
    va_list ap; va_start(ap, fmt); VWrite("WARN", fmt, ap); va_end(ap);
}
inline void Error(const char* fmt, ...) {
    va_list ap; va_start(ap, fmt); VWrite("ERROR", fmt, ap); va_end(ap);
}

}  // namespace wslog
