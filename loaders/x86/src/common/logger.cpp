// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// logger.cpp - implementation of the loader's logging helpers.
//
// Log line format: "[YYYY-MM-DD HH:MM:SS] [LEVEL] message", where LEVEL is
// INFO, WARN or ERROR. Init() truncates the log file; every write is flushed
// immediately and mirrored to OutputDebugStringA(). GetLastErrorMessage()
// formats a Win32 error code via FormatMessageA() and trims trailing CR/LF
// and spaces.

#include "logger.h"
#include <ctime>
#include <iostream>

namespace Logger {

static std::ofstream s_LogFile;
static std::mutex s_LogMutex;
static bool s_Initialized = false;

static std::string GetTimestamp() {
    std::time_t now = std::time(nullptr);
    std::tm* tmNow = std::localtime(&now);
    char buffer[32];
    if (tmNow) {
        std::strftime(buffer, sizeof(buffer), "%Y-%m-%d %H:%M:%S", tmNow);
    } else {
        return "0000-00-00 00:00:00";
    }
    return std::string(buffer);
}

void Init(const std::string& logFilePath) {
    std::lock_guard<std::mutex> lock(s_LogMutex);
    if (s_LogFile.is_open()) {
        s_LogFile.close();
    }
    s_LogFile.open(logFilePath, std::ios::out | std::ios::trunc);
    s_Initialized = s_LogFile.is_open();
}

static void WriteLog(const std::string& level, const std::string& message) {
    std::lock_guard<std::mutex> lock(s_LogMutex);
    std::string line = "[" + GetTimestamp() + "] [" + level + "] " + message;
    if (s_Initialized && s_LogFile.is_open()) {
        s_LogFile << line << "\n";
        s_LogFile.flush();
    }
    // Also output to debugger if attached
    OutputDebugStringA((line + "\n").c_str());
}

void Log(const std::string& message) {
    WriteLog("INFO", message);
}

void LogWarning(const std::string& message) {
    WriteLog("WARN", message);
}

void LogError(const std::string& message) {
    WriteLog("ERROR", message);
}

void Close() {
    std::lock_guard<std::mutex> lock(s_LogMutex);
    if (s_LogFile.is_open()) {
        s_LogFile.close();
    }
    s_Initialized = false;
}

std::string GetLastErrorMessage(DWORD errorCode) {
    if (errorCode == 0) {
        errorCode = GetLastError();
    }
    if (errorCode == 0) {
        return "No error";
    }

    LPSTR messageBuffer = nullptr;
    DWORD size = FormatMessageA(
        FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
        NULL,
        errorCode,
        MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT),
        (LPSTR)&messageBuffer,
        0,
        NULL
    );

    std::string message;
    if (size > 0 && messageBuffer != nullptr) {
        message = messageBuffer;
        // Trim trailing newline characters
        while (!message.empty() && (message.back() == '\r' || message.back() == '\n' || message.back() == ' ')) {
            message.pop_back();
        }
        LocalFree(messageBuffer);
    } else {
        message = "Unknown error (code " + std::to_string(errorCode) + ")";
    }

    return message;
}

std::string ToHexString(uintptr_t value) {
    std::stringstream ss;
    ss << "0x" << std::hex << std::uppercase << std::setfill('0') << std::setw(sizeof(uintptr_t) * 2) << value;
    return ss.str();
}

} // namespace Logger
