// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// File names a plugin owns, derived from its own module file name.
//
// The 64-bit plugins in this repository ship with a _64 suffix
// (global_wtf_64.dll, mail_fix_64.dll, ...) so a 64-bit install can share one
// folder with 32-bit plugins, which keep the unsuffixed names.  Each plugin's
// config and log are named after the DLL itself:
//
//     mail_fix_64.dll  ->  mail_fix_64.ini,  mail_fix_64.log
//     mail_fix.dll     ->  mail_fix.ini,     mail_fix.log
//
// Deriving the names rather than fixing them is what lets the two builds read
// and write beside each other without a lookup table: no plugin falls back to
// the other architecture's config, so a missing `foo_64.ini` means defaults
// and never the 32-bit `foo.ini`'s settings.
//
// Header-only and dependency-free apart from <string>, like log.h.
#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <string>

namespace wsplugin {

// Full path of the module's own file, or "" when it cannot be read.
inline std::string SelfPath(HMODULE self) {
    char path[MAX_PATH];
    const DWORD n = GetModuleFileNameA(self, path, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) {
        return {};
    }
    return std::string(path, n);
}

// Directory part of `path`, including the trailing separator; "" when the
// path has none.
inline std::string DirectoryOf(const std::string& path) {
    const size_t slash = path.find_last_of("\\/");
    return slash == std::string::npos ? std::string()
                                      : path.substr(0, slash + 1);
}

// File name without directory or extension: "C:\x\foo_64.dll" -> "foo_64".
inline std::string StemOf(const std::string& path) {
    const size_t slash = path.find_last_of("\\/");
    const size_t start = slash == std::string::npos ? 0 : slash + 1;
    const size_t dot = path.find_last_of('.');
    if (dot == std::string::npos || dot < start) {
        return path.substr(start);
    }
    return path.substr(start, dot - start);
}

// `path` with the extension of its file name replaced by `ext`:
// "C:\x\foo_64.dll" + ".ini" -> "C:\x\foo_64.ini".  A name with no extension
// gets `ext` appended.  An empty path yields `fallbackStem` + `ext`.
inline std::string WithExtension(const std::string& path, const char* ext,
                                 const char* fallbackStem) {
    if (path.empty()) {
        return std::string(fallbackStem) + ext;
    }
    const size_t slash = path.find_last_of("\\/");
    const size_t start = slash == std::string::npos ? 0 : slash + 1;
    const size_t dot = path.find_last_of('.');
    const size_t end =
        (dot == std::string::npos || dot < start) ? path.size() : dot;
    return path.substr(0, end) + ext;
}

// The config (or log) file beside the plugin, named after it:
// "C:\x\foo_64.dll" + ".ini" -> "C:\x\foo_64.ini".  When the module path
// cannot be read, `fallbackStem` + `ext` is returned relative to the working
// directory, which is what the old fixed-name code did.
inline std::string SiblingOfSelf(HMODULE self, const char* ext,
                                 const char* fallbackStem) {
    return WithExtension(SelfPath(self), ext, fallbackStem);
}

// The module's own stem: "foo_64" for "C:\x\foo_64.dll"; `fallbackStem` when
// the module path cannot be read.
inline std::string SelfStem(HMODULE self, const char* fallbackStem) {
    const std::string path = SelfPath(self);
    return path.empty() ? std::string(fallbackStem) : StemOf(path);
}

}  // namespace wsplugin
