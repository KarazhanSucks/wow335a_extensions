// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// Where deep_trace_64.ini and deep_trace_64.log live, and how the ini is read.
//
// Both belong beside the DLL, not the client's working directory: the plugin
// can be installed anywhere and the reference read its ini from its own folder.
// The parser itself is portable (config.cpp); this file only does the Win32
// path and file work around it.
#pragma once

#include <windows.h>

#include <cstddef>

#include "config.h"

namespace deeptrace {
namespace settings {

struct Paths {
    char dll_dir[MAX_PATH] = {};
    char ini_path[MAX_PATH] = {};
    char log_dir[MAX_PATH] = {};
    char log_path[MAX_PATH] = {};
};

// Fills `paths` and loads `config` from the ini beside the DLL.  A missing ini
// is not an error: the compiled-in defaults stand, and `ini_found` says so.
// `keys_applied` receives the number of known keys that took effect.
bool ResolvePaths(HMODULE self, Config& config, Paths& paths, bool* ini_found,
                  int* keys_applied);

// Creates the log directory and every missing parent.  Intermediate failures
// are ignored the way the reference ignored them; the final directory's
// existence is what this reports.
bool EnsureDirectory(const char* path);

bool JoinPath(char* out, size_t capacity, const char* directory,
              const char* leaf);

}  // namespace settings
}  // namespace deeptrace
