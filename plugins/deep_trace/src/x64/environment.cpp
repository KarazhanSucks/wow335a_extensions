// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
#include "environment.h"

#include <tlhelp32.h>

#include <cstdio>
#include <cstring>

#include "core.h"

namespace deeptrace {
namespace environment {
namespace {

constexpr int kLogModuleCap = 256;

void LogParent() {
    const DWORD my_pid = GetCurrentProcessId();
    DWORD parent_pid = 0;
    char parent_name[MAX_PATH] = "?";

    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) {
        LogLine(report::EnvParentUnknownLine(GetLastError()));
        return;
    }

    // MinGW's tlhelp32.h names the ANSI structure PROCESSENTRY32 (and the
    // wide one PROCESSENTRY32W); there is no PROCESSENTRY32A spelling.
    PROCESSENTRY32 entry = {};
    entry.dwSize = sizeof entry;
    if (Process32First(snap, &entry)) {
        do {
            if (entry.th32ProcessID == my_pid) {
                parent_pid = entry.th32ParentProcessID;
                break;
            }
        } while (Process32Next(snap, &entry));
    }

    if (parent_pid != 0) {
        entry.dwSize = sizeof entry;
        if (Process32First(snap, &entry)) {
            do {
                if (entry.th32ProcessID == parent_pid) {
                    std::snprintf(parent_name, sizeof parent_name, "%s",
                                  entry.szExeFile);
                    break;
                }
            } while (Process32Next(snap, &entry));
        }
    }
    CloseHandle(snap);
    LogLine(report::EnvParentLine(parent_pid, parent_name));
}

}  // namespace

void LogEnvironment(Runtime& state) {
    if (!state.config.environment) return;

    char exe[MAX_PATH] = {};
    GetModuleFileNameA(nullptr, exe, MAX_PATH);
    LogLine(report::EnvExeLine(exe));

    char command[2048];
    const char* raw = GetCommandLineA();
    if (raw != nullptr) {
        std::snprintf(command, sizeof command, "%s", raw);
    } else {
        command[0] = '\0';
    }
    RedactPassword(command);
    LogLine(report::EnvCmdLine(command));

    BOOL wow64 = FALSE;
    IsWow64Process(GetCurrentProcess(), &wow64);
    const DWORD version = GetVersion();
    LogLine(report::EnvOsLine(
        static_cast<unsigned>(LOBYTE(LOWORD(version))),
        static_cast<unsigned>(HIBYTE(LOWORD(version))),
        static_cast<unsigned>(HIWORD(version)), wow64 != FALSE,
        static_cast<unsigned long>(GetCurrentProcessId()),
        static_cast<unsigned long>(GetCurrentThreadId())));

    LogParent();
}

void LogModules(Runtime& state) {
    (void)state;   // the table is filled through AssignModules below
    static ModuleRange ranges[kLogModuleCap];
    unsigned long error = 0;
    const int count =
        SnapshotModuleRanges(ranges, kLogModuleCap, &error);
    if (count < 0) {
        LogLine(report::ModulesFailedLine(error));
        return;
    }

    LogLine(report::ModulesBeginLine());
    int listed = 0;
    for (int i = 0; i < count; ++i) {
        if (listed >= kLogModuleCap) {
            LogLine(report::ModulesCapLine());
            break;
        }
        LogLine(report::ModuleLine(ranges[i].base,
                                   static_cast<uint32_t>(ranges[i].end -
                                                         ranges[i].base),
                                   ranges[i].name));
        ++listed;
    }
    LogLine(report::ModulesEndLine(listed));

    // The same snapshot feeds caller attribution.  ModuleTable clamps its own
    // capacity; the log above is allowed to list more than the table holds.
    AssignModules(ranges, count);
}

}  // namespace environment
}  // namespace deeptrace
