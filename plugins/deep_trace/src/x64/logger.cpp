// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
#include "logger.h"

#include <cstring>

namespace deeptrace {
namespace {

constexpr char kCapMessage[] =
    "[deep_trace] log cap reached; further lines suppressed\n";

}  // namespace

Logger::Logger()
    : handle_(INVALID_HANDLE_VALUE),
      lock_ready_(false),
      ready_(false),
      capped_(false),
      bytes_(0),
      max_bytes_(0) {}

Logger::~Logger() { Close(); }

bool Logger::Open(const char* path, unsigned long long max_bytes) {
    if (path == nullptr || path[0] == '\0') return false;
    if (!lock_ready_) {
        InitializeCriticalSection(&lock_);
        lock_ready_ = true;
    }

    handle_ = CreateFileA(path, FILE_APPEND_DATA | SYNCHRONIZE,
                          FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                          OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (handle_ == INVALID_HANDLE_VALUE) return false;

    max_bytes_ = max_bytes;
    bytes_ = 0;
    capped_ = false;
    ready_ = true;
    return true;
}

void Logger::Close() {
    if (handle_ != INVALID_HANDLE_VALUE) {
        CloseHandle(handle_);
        handle_ = INVALID_HANDLE_VALUE;
    }
    ready_ = false;
}

void Logger::WriteLocked(const char* data, size_t size) {
    if (handle_ == INVALID_HANDLE_VALUE || size == 0) return;
    DWORD written = 0;
    WriteFile(handle_, data, static_cast<DWORD>(size), &written, nullptr);
    bytes_ += written;
    if (max_bytes_ != 0 && bytes_ > max_bytes_) {
        WriteFile(handle_, kCapMessage,
                  static_cast<DWORD>(sizeof kCapMessage - 1), &written,
                  nullptr);
        capped_ = true;
    }
}

void Logger::WriteLine(const report::Line& line) {
    if (!ready_ || capped_) return;

    SYSTEMTIME now;
    GetLocalTime(&now);
    char prefix[64];
    report::FormatTimestamp(prefix, sizeof prefix, now.wYear, now.wMonth,
                            now.wDay, now.wHour, now.wMinute, now.wSecond,
                            now.wMilliseconds);

    char buffer[report::Line::kCapacity + sizeof prefix + 2];
    size_t used = 0;
    const size_t prefix_length = std::strlen(prefix);
    std::memcpy(buffer, prefix, prefix_length);
    used += prefix_length;
    const size_t body_length = line.size();
    std::memcpy(buffer + used, line.c_str(), body_length);
    used += body_length;
    buffer[used++] = '\n';

    EnterCriticalSection(&lock_);
    WriteLocked(buffer, used);
    LeaveCriticalSection(&lock_);
}

void Logger::WriteLiteral(const char* text) {
    if (!ready_ || capped_ || text == nullptr) return;
    EnterCriticalSection(&lock_);
    WriteLocked(text, std::strlen(text));
    LeaveCriticalSection(&lock_);
}

}  // namespace deeptrace
