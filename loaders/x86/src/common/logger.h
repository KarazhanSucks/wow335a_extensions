// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// logger.h - minimal thread-safe file + debugger logger for the loader.
//
// One process-wide log file is opened by Logger::Init() and written under a
// mutex; every line is also mirrored to OutputDebugStringA() for debugger
// output. GetLastErrorMessage() formats Win32 error codes and ToHexString()
// prints pointer-sized hex values.

#ifndef LOGGER_H
#define LOGGER_H

#include <windows.h>
#include <string>
#include <fstream>
#include <mutex>
#include <sstream>
#include <iomanip>

namespace Logger {

void Init(const std::string& logFilePath);
void Log(const std::string& message);
void LogWarning(const std::string& message);
void LogError(const std::string& message);
void Close();

std::string GetLastErrorMessage(DWORD errorCode = 0);
std::string ToHexString(uintptr_t value);

} // namespace Logger

#endif // LOGGER_H
