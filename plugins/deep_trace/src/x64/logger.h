// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// The append-only log file.
//
// The reference used one HANDLE, one critical section, and a byte-counted cap.
// This keeps that shape.  `WriteLine` takes a finished `report::Line` and adds
// the timestamp and newline; nothing here allocates, because hooks call it.
#pragma once

#include <windows.h>

#include <cstddef>
#include <cstdint>

#include "report.h"

namespace deeptrace {

class Logger {
public:
    Logger();
    ~Logger();

    Logger(const Logger&) = delete;
    Logger& operator=(const Logger&) = delete;

    bool Open(const char* path, unsigned long long max_bytes);
    void Close();
    void WriteLine(const report::Line& line);
    void WriteLiteral(const char* text);

    bool ready() const { return ready_; }
    bool capped() const { return capped_; }
    unsigned long long bytes_written() const { return bytes_; }

private:
    void WriteLocked(const char* data, size_t size);

    HANDLE handle_;
    CRITICAL_SECTION lock_;
    bool lock_ready_;
    bool ready_;
    bool capped_;
    unsigned long long bytes_;
    unsigned long long max_bytes_;
};

}  // namespace deeptrace
