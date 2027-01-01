// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
#include "settings.h"

#include <cstdio>
#include <cstring>

#include "log_paths.h"
#include "plugin_names.h"

namespace deeptrace {
namespace settings {
namespace {

constexpr size_t kMaxIniBytes = 64 * 1024;

bool DirectoryBeside(HMODULE self, char* out, size_t capacity) {
    if (out == nullptr || capacity == 0) return false;
    char path[MAX_PATH];
    const DWORD length = GetModuleFileNameA(self, path, MAX_PATH);
    if (length == 0 || length >= MAX_PATH) {
        std::snprintf(out, capacity, ".");
        return false;
    }
    char* slash = std::strrchr(path, '\\');
    char* forward = std::strrchr(path, '/');
    if (forward != nullptr && (slash == nullptr || forward > slash)) {
        slash = forward;
    }
    if (slash == nullptr) {
        std::snprintf(out, capacity, ".");
        return true;
    }
    if (slash == path) {
        slash[1] = '\0';
    } else {
        *slash = '\0';
    }
    std::snprintf(out, capacity, "%s", path);
    return true;
}

bool ReadFileBytes(const char* path, char* out, size_t capacity,
                   size_t* size) {
    if (path == nullptr || out == nullptr || capacity == 0) return false;
    *size = 0;

    HANDLE file = CreateFileA(path, GENERIC_READ,
                              FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                              OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;

    LARGE_INTEGER length;
    if (!GetFileSizeEx(file, &length) || length.QuadPart < 0 ||
        static_cast<unsigned long long>(length.QuadPart) >= capacity) {
        CloseHandle(file);
        return false;
    }

    size_t wanted = static_cast<size_t>(length.QuadPart);
    size_t got = 0;
    while (got < wanted) {
        DWORD chunk = 0;
        const DWORD request = static_cast<DWORD>(wanted - got);
        if (!ReadFile(file, out + got, request, &chunk, nullptr)) {
            CloseHandle(file);
            return false;
        }
        if (chunk == 0) break;
        got += chunk;
    }
    CloseHandle(file);
    out[got] = '\0';
    *size = got;
    return true;
}

}  // namespace

bool JoinPath(char* out, size_t capacity, const char* directory,
              const char* leaf) {
    if (out == nullptr || capacity == 0 || directory == nullptr ||
        leaf == nullptr) {
        return false;
    }
    const size_t length = std::strlen(directory);
    const char separator =
        (length > 0 && (directory[length - 1] == '\\' ||
                        directory[length - 1] == '/'))
            ? '\0'
            : '\\';
    const int n = separator
                      ? std::snprintf(out, capacity, "%s%c%s", directory,
                                      separator, leaf)
                      : std::snprintf(out, capacity, "%s%s", directory, leaf);
    return n > 0 && static_cast<size_t>(n) < capacity;
}

bool EnsureDirectory(const char* path) {
    if (path == nullptr) return false;
    char buffer[MAX_PATH];
    const size_t length = std::strlen(path);
    if (length == 0 || length >= sizeof buffer) return false;
    std::memcpy(buffer, path, length + 1);

    for (char* p = buffer + 1; *p; ++p) {
        if (*p != '\\' && *p != '/') continue;
        const char saved = *p;
        *p = '\0';
        CreateDirectoryA(buffer, nullptr);
        *p = saved;
    }
    if (CreateDirectoryA(buffer, nullptr)) return true;
    return GetLastError() == ERROR_ALREADY_EXISTS;
}

bool ResolvePaths(HMODULE self, Config& config, Paths& paths, bool* ini_found,
                  int* keys_applied) {
    if (ini_found) *ini_found = false;
    if (keys_applied) *keys_applied = 0;

    DirectoryBeside(self, paths.dll_dir, sizeof paths.dll_dir);
    if (paths.dll_dir[0] == '\0') {
        std::snprintf(paths.dll_dir, sizeof paths.dll_dir, ".");
    }

    // The ini is named after this DLL (deep_trace_64.dll -> deep_trace_64.ini),
    // so the 32-bit deep_trace.dll / deep_trace.ini in the same folder are
    // never read by this build.
    const std::string ini_path =
        wsplugin::SiblingOfSelf(self, ".ini", "deep_trace_64");
    std::snprintf(paths.ini_path, sizeof paths.ini_path, "%s",
                  ini_path.c_str());

    char text[kMaxIniBytes];
    size_t text_size = 0;
    if (ReadFileBytes(paths.ini_path, text, sizeof text, &text_size)) {
        if (ini_found) *ini_found = true;
        const int applied = ParseIniText(text, text_size, config);
        if (keys_applied) *keys_applied = applied;
    }
    Finalize(config);

    // LogFolder is resolved against the executable's folder (the game folder),
    // not the DLL's, and defaults to Logs\\Plugins\\ beside it.  The log file
    // is <LogFolder>\\<stamp>_deep_trace_64.log when DateTime=1 (the default),
    // or plain deep_trace_64.log when it is 0; every plugin in the process
    // shares the same session stamp.
    const wslogpath::Location location =
        wslogpath::MakeLocation(config.log_folder, config.date_time);
    std::snprintf(paths.log_dir, sizeof paths.log_dir, "%s",
                  location.dir.c_str());
    const std::string log_path = wslogpath::FilePath(location,
                                                     "deep_trace_64.log");
    std::snprintf(paths.log_path, sizeof paths.log_path, "%s",
                  log_path.c_str());
    return paths.ini_path[0] != '\0' && paths.log_path[0] != '\0';
}

}  // namespace settings
}  // namespace deeptrace
