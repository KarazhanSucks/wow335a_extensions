// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// The ini, as a pure value type.
//
// The reference read the same keys through GetPrivateProfileString and
// strtoul(base 0), with a clamp on each number.  This port keeps the key
// names, the defaults and the clamps, and separates parsing from the Win32
// call that reads the file so the host tests can drive every boundary.
#pragma once

#include <cstddef>
#include <cstdint>

namespace deeptrace {

struct Config {
    bool enabled = true;
    char log_folder[260] = "Logs\\Plugins";
    bool date_time = true;
    unsigned long long max_log_bytes = 8ull * 1024ull * 1024ull;
    bool handler_table = true;
    bool warden_state = true;
    bool allocations = true;
    bool large_allocations = false;
    bool threads = true;
    bool module_loads = true;
    bool sockets = true;
    bool snapshot = true;
    bool environment = true;
    unsigned large_alloc_threshold = 8192;
    unsigned heartbeat_seconds = 60;
    bool freeze_trace = false;
    unsigned freeze_threshold_ms = 100;
    unsigned freeze_stack_bytes = 8192;
    unsigned freeze_max_samples = 8;
    bool async_reads = false;
    unsigned async_read_threshold_ms = 20;
};

Config DefaultConfig();

// Applies one key from the [deep_trace] section.  Returns false for a key this
// port does not know, leaving `config` untouched.  Values are parsed the way
// the reference's strtoul(value, nullptr, 0) parsed them: base 0, an empty or
// malformed value yields zero.  Surrounding spaces and tabs are ignored.
bool ApplyValue(Config& config, const char* key, const char* value);

// Parses the text of an ini file into `config`, returning how many known keys
// were applied.  Section and key names are compared without case, matching
// GetPrivateProfileString; only [deep_trace] is read.  Comments (`;` or `#`
// at the start of a line) and blank lines are ignored, as are keys outside the
// section, keys without `=`, and empty values (which keep the default, as the
// reference did).  This is deliberately separate from reading the file so the
// host tests can drive every rule without touching a disk.
int ParseIniText(const char* text, size_t size, Config& config);

// Applies the reference's clamps after all keys have been read.
void Finalize(Config& config);

}  // namespace deeptrace
