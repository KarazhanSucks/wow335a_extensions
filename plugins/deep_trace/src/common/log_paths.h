// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// Where the loader and the plugins write their logs, and the session stamp
// their names carry.
//
// Every logger in this repo writes under one tree by default:
//
//     <executable directory>\Logs\Plugins
//
// A plugin's own config file (section = the plugin's ini section) can move it
// and can turn the timestamp prefix off:
//
//     LogFolder=Logs\Plugins   ; relative to the executable's directory, or
//                              ; an absolute path; empty/missing = the default
//     DateTime=1               ; 1 = prepend the session timestamp to the log
//                              ; file (or, for a logger with its own output
//                              ; folder, to that folder's name); 0 = no prefix
//
// The timestamp is the process creation time, formatted YYYYMMDD_HHMMSS in
// local time.  Every DLL in one client process is handed the same process, so
// the loader and all the plugins compute the same string without talking to
// each other: one session, one prefix on every log file.
//
// Deliberately header-only and dependency-free apart from the C and Win32
// runtime, like log.h and plugin_names.h: the loaders and every plugin compile
// it in.  Each component in this repository keeps its own copy under
// src/common/ so that directory stays self-contained; the copies are identical.
#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

namespace wslogpath {

// The default log tree, relative to the executable's directory.
constexpr char kDefaultFolder[] = "Logs\\Plugins";

inline std::string Trim(const std::string& text) {
    size_t begin = 0;
    size_t end = text.size();
    while (begin < end && (text[begin] == ' ' || text[begin] == '\t' ||
                           text[begin] == '\r' || text[begin] == '\n')) {
        ++begin;
    }
    while (end > begin && (text[end - 1] == ' ' || text[end - 1] == '\t' ||
                           text[end - 1] == '\r' || text[end - 1] == '\n')) {
        --end;
    }
    return text.substr(begin, end - begin);
}

// Drop an unquoted ';' or '#' comment tail.  Configuration files in this repo
// document values inline ("LogFolder=Logs\Plugins ; comment"); the profile API
// returns the whole right-hand side, so the comment has to come off here.
inline std::string StripComment(const std::string& line) {
    bool quoted = false;
    for (size_t i = 0; i < line.size(); ++i) {
        const char c = line[i];
        if (c == '"' || c == '\'') {
            quoted = !quoted;
        } else if (!quoted && (c == ';' || c == '#')) {
            return line.substr(0, i);
        }
    }
    return line;
}

inline std::string CleanIniValue(const std::string& raw) {
    std::string value = Trim(StripComment(raw));
    if (value.size() >= 2 &&
        ((value.front() == '"' && value.back() == '"') ||
         (value.front() == '\'' && value.back() == '\''))) {
        value = Trim(value.substr(1, value.size() - 2));
    }
    return value;
}

// Directory of the executable that owns this process (the client, or a test
// host), without a trailing separator.  Empty when it cannot be read.
inline std::string HostDirectory() {
    char buffer[MAX_PATH];
    const DWORD n = GetModuleFileNameA(nullptr, buffer, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) {
        return {};
    }
    std::string path(buffer, n);
    const size_t slash = path.find_last_of("\\/");
    if (slash == std::string::npos) {
        return {};
    }
    return path.substr(0, slash);
}

inline std::string NormalizeSlashes(const std::string& path) {
    std::string out = path;
    for (char& c : out) {
        if (c == '/') c = '\\';
    }
    return out;
}

inline bool IsAbsolute(const std::string& path) {
    if (path.empty()) return false;
    if (path[0] == '\\' || path[0] == '/') return true;
    return path.size() >= 2 && path[1] == ':' &&
           ((path[0] >= 'A' && path[0] <= 'Z') ||
            (path[0] >= 'a' && path[0] <= 'z'));
}

inline std::string JoinPath(const std::string& directory,
                            const std::string& leaf) {
    if (directory.empty()) return leaf;
    if (leaf.empty()) return directory;
    std::string out = directory;
    if (out.back() != '\\' && out.back() != '/') out += '\\';
    out += leaf;
    return out;
}

inline std::string StripTrailingSeparators(std::string path) {
    while (path.size() > 3 && (path.back() == '\\' || path.back() == '/')) {
        path.pop_back();
    }
    return path;
}

// The common session stamp.  Both pieces matter:
//
//   * it is the process creation time, not the moment a plugin initialised,
//     so the loader and every plugin in one client run agree even though they
//     are loaded milliseconds apart;
//   * it is formatted in local time, the same clock the log lines print, so a
//     file's prefix matches the timestamps inside it.
inline std::string SessionStamp() {
    SYSTEMTIME st = {};
    FILETIME created = {};
    FILETIME exited = {};
    FILETIME kernel = {};
    FILETIME user = {};
    bool have = false;
    if (GetProcessTimes(GetCurrentProcess(), &created, &exited, &kernel,
                        &user)) {
        FILETIME local = {};
        if (FileTimeToLocalFileTime(&created, &local) &&
            FileTimeToSystemTime(&local, &st)) {
            have = true;
        }
    }
    if (!have) {
        GetLocalTime(&st);
    }
    char text[32];
    std::snprintf(text, sizeof(text), "%04u%02u%02u_%02u%02u%02u",
                  static_cast<unsigned>(st.wYear),
                  static_cast<unsigned>(st.wMonth),
                  static_cast<unsigned>(st.wDay),
                  static_cast<unsigned>(st.wHour),
                  static_cast<unsigned>(st.wMinute),
                  static_cast<unsigned>(st.wSecond));
    return text;
}

inline std::string DefaultFolder() {
    return JoinPath(HostDirectory(), kDefaultFolder);
}

// Resolve a configured LogFolder value.  Empty -> <exe dir>\Logs\Plugins.
// Relative -> relative to the executable's directory (never the DLL's folder
// or the working directory, so one answer regardless of where a plugin was
// loaded from).  Absolute -> as written.
inline std::string ResolveFolder(const std::string& configured) {
    std::string folder = NormalizeSlashes(Trim(configured));
    while (folder.size() >= 2 && folder[0] == '.' && folder[1] == '\\') {
        folder.erase(0, 2);
    }
    if (folder.empty()) {
        return DefaultFolder();
    }
    if (IsAbsolute(folder)) {
        return StripTrailingSeparators(folder);
    }
    return StripTrailingSeparators(JoinPath(HostDirectory(), folder));
}

struct Location {
    std::string dir;      // the resolved LogFolder
    bool date_time = true;
    std::string stamp;    // the shared session stamp
};

inline Location MakeLocation(const std::string& configured_folder,
                             bool date_time) {
    Location location;
    location.dir = ResolveFolder(configured_folder);
    location.date_time = date_time;
    location.stamp = SessionStamp();
    return location;
}

// "name" with the session stamp prepended when DateTime is on.
inline std::string StampedName(const std::string& name, bool date_time,
                               const std::string& stamp) {
    if (!date_time || stamp.empty()) return name;
    return stamp + "_" + name;
}

// Full path of a single-file log.  `leaf` may be absolute (then its own
// directory wins) or relative (resolved inside location.dir).  In both cases
// only the base name is prefixed with the session stamp.
inline std::string FilePath(const Location& location, const std::string& leaf) {
    const std::string name = NormalizeSlashes(Trim(leaf));
    if (name.empty()) return {};
    std::string dir;
    std::string base;
    const size_t slash = name.find_last_of('\\');
    if (slash == std::string::npos) {
        dir = IsAbsolute(name) ? std::string() : location.dir;
        base = name;
    } else if (IsAbsolute(name)) {
        dir = name.substr(0, slash);
        base = name.substr(slash + 1);
    } else {
        dir = JoinPath(location.dir, name.substr(0, slash));
        base = name.substr(slash + 1);
    }
    return JoinPath(dir, StampedName(base, location.date_time,
                                     location.stamp));
}

// Directory for a logger that writes several files into its own folder (the
// channel captures, the crash reports): <LogFolder>\<[stamp_]folder_name>.
inline std::string SubfolderPath(const Location& location,
                                 const std::string& folder_name) {
    return JoinPath(location.dir,
                    StampedName(NormalizeSlashes(folder_name),
                                location.date_time, location.stamp));
}

// Create a directory and every missing parent.  True when the final directory
// exists afterwards.
inline bool EnsureDirectory(const std::string& directory) {
    std::string path = StripTrailingSeparators(NormalizeSlashes(Trim(directory)));
    if (path.empty()) return false;
    for (size_t i = 1; i < path.size(); ++i) {
        if (path[i] != '\\') continue;
        std::string part = path.substr(0, i);
        if (!part.empty() && part.back() != ':') {
            CreateDirectoryA(part.c_str(), nullptr);
        }
    }
    if (CreateDirectoryA(path.c_str(), nullptr)) return true;
    return GetLastError() == ERROR_ALREADY_EXISTS;
}

// Create the directory that would hold `file_path`.
inline bool EnsureParentDirectory(const std::string& file_path) {
    const size_t slash = file_path.find_last_of("\\/");
    if (slash == std::string::npos) return true;
    return EnsureDirectory(file_path.substr(0, slash));
}

// ---------------------------------------------------------------------------
// INI reading (the Win32 profile API, matching the plugins' own readers)
// ---------------------------------------------------------------------------

inline std::string ReadIniString(const char* ini_path, const char* section,
                                 const char* key,
                                 const std::string& fallback = {}) {
    if (ini_path == nullptr || ini_path[0] == '\0') return fallback;
    char buffer[1024] = {};
    const DWORD n = GetPrivateProfileStringA(section, key, "", buffer,
                                             sizeof(buffer), ini_path);
    if (n == 0) return fallback;
    const std::string value = CleanIniValue(std::string(buffer, n));
    return value.empty() ? fallback : value;
}

inline bool ReadIniBool(const char* ini_path, const char* section,
                        const char* key, bool fallback) {
    if (ini_path == nullptr || ini_path[0] == '\0') return fallback;
    char buffer[64] = {};
    const DWORD n = GetPrivateProfileStringA(section, key, "", buffer,
                                             sizeof(buffer), ini_path);
    if (n == 0) return fallback;
    const std::string value = CleanIniValue(std::string(buffer, n));
    if (value.empty()) return fallback;
    std::string lower;
    for (char c : value) {
        lower.push_back(c >= 'A' && c <= 'Z' ? static_cast<char>(c + 32) : c);
    }
    if (lower == "1" || lower == "true" || lower == "yes" || lower == "on") {
        return true;
    }
    if (lower == "0" || lower == "false" || lower == "no" ||
        lower == "off") {
        return false;
    }
    char* end = nullptr;
    const long number = std::strtol(lower.c_str(), &end, 0);
    if (end != lower.c_str() && end != nullptr && *end == '\0') {
        return number != 0;
    }
    return fallback;
}

// Read LogFolder / DateTime (and LogFile when the caller uses it) from
// `section` of `ini_path`.
inline Location ReadIniLocation(const char* ini_path, const char* section) {
    const std::string folder =
        ReadIniString(ini_path, section, "LogFolder", std::string());
    const bool date_time =
        ReadIniBool(ini_path, section, "DateTime", true);
    return MakeLocation(folder, date_time);
}

inline std::string ReadIniLogFile(const char* ini_path, const char* section,
                                  const std::string& fallback) {
    return ReadIniString(ini_path, section, "LogFile", fallback);
}

}  // namespace wslogpath
