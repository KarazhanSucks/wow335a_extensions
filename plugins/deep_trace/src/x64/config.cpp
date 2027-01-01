// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
#include "config.h"

#include <cstdlib>
#include <cstring>

#include "core.h"

namespace deeptrace {
namespace {

const char* SkipSpace(const char* p) {
    while (p && (*p == ' ' || *p == '\t')) ++p;
    return p;
}

void TrimEnd(char* p) {
    size_t len = std::strlen(p);
    while (len > 0) {
        const char c = p[len - 1];
        if (c != ' ' && c != '\t' && c != '\r' && c != '\n') break;
        p[--len] = '\0';
    }
}

bool ParseBool(const char* value) {
    return std::strtoull(SkipSpace(value), nullptr, 0) != 0;
}

unsigned long long ParseNumber(const char* value) {
    return std::strtoull(SkipSpace(value), nullptr, 0);
}

}  // namespace

Config DefaultConfig() { return Config{}; }

bool ApplyValue(Config& config, const char* key, const char* value) {
    if (key == nullptr || value == nullptr) return false;

    if (EqualsNoCase(key, "Enabled")) {
        config.enabled = ParseBool(value);
    } else if (EqualsNoCase(key, "LogFolder")) {
        const char* text = SkipSpace(value);
        std::strncpy(config.log_folder, text, sizeof config.log_folder - 1);
        config.log_folder[sizeof config.log_folder - 1] = '\0';
        TrimEnd(config.log_folder);
    } else if (EqualsNoCase(key, "DateTime")) {
        config.date_time = ParseBool(value);
    } else if (EqualsNoCase(key, "MaxLogBytes")) {
        config.max_log_bytes = ParseNumber(value);
    } else if (EqualsNoCase(key, "LogHandlerTable")) {
        config.handler_table = ParseBool(value);
    } else if (EqualsNoCase(key, "LogWardenState")) {
        config.warden_state = ParseBool(value);
    } else if (EqualsNoCase(key, "LogAllocations")) {
        config.allocations = ParseBool(value);
    } else if (EqualsNoCase(key, "LogLargeAllocations")) {
        config.large_allocations = ParseBool(value);
    } else if (EqualsNoCase(key, "LargeAllocThreshold")) {
        config.large_alloc_threshold =
            static_cast<unsigned>(ParseNumber(value) & 0xFFFFFFFFu);
    } else if (EqualsNoCase(key, "LogThreads")) {
        config.threads = ParseBool(value);
    } else if (EqualsNoCase(key, "LogModuleLoads")) {
        config.module_loads = ParseBool(value);
    } else if (EqualsNoCase(key, "LogSockets")) {
        config.sockets = ParseBool(value);
    } else if (EqualsNoCase(key, "SnapshotExecutable")) {
        config.snapshot = ParseBool(value);
    } else if (EqualsNoCase(key, "LogEnvironment")) {
        config.environment = ParseBool(value);
    } else if (EqualsNoCase(key, "HeartbeatSeconds")) {
        config.heartbeat_seconds =
            static_cast<unsigned>(ParseNumber(value) & 0xFFFFFFFFu);
    } else if (EqualsNoCase(key, "LogFreezes")) {
        config.freeze_trace = ParseBool(value);
    } else if (EqualsNoCase(key, "FreezeThresholdMs")) {
        config.freeze_threshold_ms =
            static_cast<unsigned>(ParseNumber(value) & 0xFFFFFFFFu);
    } else if (EqualsNoCase(key, "FreezeStackBytes")) {
        config.freeze_stack_bytes =
            static_cast<unsigned>(ParseNumber(value) & 0xFFFFFFFFu);
    } else if (EqualsNoCase(key, "FreezeMaxSamples")) {
        config.freeze_max_samples =
            static_cast<unsigned>(ParseNumber(value) & 0xFFFFFFFFu);
    } else if (EqualsNoCase(key, "LogAsyncReads")) {
        config.async_reads = ParseBool(value);
    } else if (EqualsNoCase(key, "AsyncReadThresholdMs")) {
        config.async_read_threshold_ms =
            static_cast<unsigned>(ParseNumber(value) & 0xFFFFFFFFu);
    } else {
        return false;
    }
    return true;
}

int ParseIniText(const char* text, size_t size, Config& config) {
    if (text == nullptr) return 0;

    int applied = 0;
    bool in_section = false;
    size_t at = 0;

    // A UTF-8 BOM is not part of a section name.  Files written by Notepad
    // often carry one, and a BOM would otherwise stop [deep_trace] matching.
    if (size >= 3 && static_cast<unsigned char>(text[0]) == 0xEF &&
        static_cast<unsigned char>(text[1]) == 0xBB &&
        static_cast<unsigned char>(text[2]) == 0xBF) {
        at = 3;
    }

    while (at < size) {
        const size_t start = at;
        while (at < size && text[at] != '\n' && text[at] != '\r') ++at;
        const size_t raw_len = at - start;
        while (at < size && (text[at] == '\n' || text[at] == '\r')) ++at;

        char line[1024];
        size_t len = raw_len < sizeof line - 1 ? raw_len : sizeof line - 1;
        if (len > 0) std::memcpy(line, text + start, len);
        line[len] = '\0';
        TrimEnd(line);

        char* p = line;
        while (*p == ' ' || *p == '\t') ++p;
        if (*p == '\0' || *p == ';' || *p == '#') continue;

        if (*p == '[') {
            char* close = std::strchr(p + 1, ']');
            if (close == nullptr) {
                in_section = false;
                continue;
            }
            *close = '\0';
            char* name = p + 1;
            while (*name == ' ' || *name == '\t') ++name;
            char* name_end = close;
            while (name_end > name &&
                   (name_end[-1] == ' ' || name_end[-1] == '\t')) {
                *--name_end = '\0';
            }
            in_section = EqualsNoCase(name, "deep_trace");
            continue;
        }

        if (!in_section) continue;

        char* equals = std::strchr(p, '=');
        if (equals == nullptr) continue;
        *equals = '\0';
        char* key = p;
        char* key_end = equals;
        while (key_end > key && (key_end[-1] == ' ' || key_end[-1] == '\t')) {
            *--key_end = '\0';
        }
        char* value = equals + 1;
        while (*value == ' ' || *value == '\t') ++value;

        // The reference treated an empty value as "key absent" and kept the
        // compiled-in default.  Preserve that: `Cooldown=; nothing` does not
        // silently become zero.
        if (*key == '\0' || *value == '\0') continue;
        if (ApplyValue(config, key, value)) ++applied;
    }
    return applied;
}

void Finalize(Config& config) {
    if (config.log_folder[0] == '\0') {
        std::strncpy(config.log_folder, "Logs\\Plugins",
                     sizeof config.log_folder - 1);
        config.log_folder[sizeof config.log_folder - 1] = '\0';
    }
    if (config.max_log_bytes < 64ull * 1024ull) {
        config.max_log_bytes = 64ull * 1024ull;
    }
    if (config.max_log_bytes > 256ull * 1024ull * 1024ull) {
        config.max_log_bytes = 256ull * 1024ull * 1024ull;
    }
    if (config.large_alloc_threshold < 1024) {
        config.large_alloc_threshold = 1024;
    }
    if (config.large_alloc_threshold > 16u * 1024u * 1024u) {
        config.large_alloc_threshold = 16u * 1024u * 1024u;
    }
    if (config.heartbeat_seconds > 3600) {
        config.heartbeat_seconds = 3600;
    }
    if (config.freeze_threshold_ms < 20) config.freeze_threshold_ms = 20;
    if (config.freeze_threshold_ms > 5000) config.freeze_threshold_ms = 5000;
    if (config.freeze_stack_bytes < 512) config.freeze_stack_bytes = 512;
    if (config.freeze_stack_bytes > 32768) {
        config.freeze_stack_bytes = 32768;
    }
    config.freeze_stack_bytes &= ~3u;
    if (config.freeze_max_samples < 1) config.freeze_max_samples = 1;
    if (config.freeze_max_samples > 32) config.freeze_max_samples = 32;
    if (config.async_read_threshold_ms > 10000) {
        config.async_read_threshold_ms = 10000;
    }
}

}  // namespace deeptrace
