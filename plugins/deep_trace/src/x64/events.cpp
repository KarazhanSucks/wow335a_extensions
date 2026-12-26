// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
#include "events.h"

#include <cstring>

namespace deeptrace {
namespace events {
namespace {

bool IsAny(uint32_t value, uint32_t a, uint32_t b, uint32_t c, uint32_t d) {
    return value == a || value == b || value == c || value == d;
}

}  // namespace

bool IsExecutableProtect(uint32_t protect) {
    // The reference masked with 0xFF, which drops PAGE_GUARD and the other
    // modifier bits.  A guarded executable page is still executable as far as
    // this question is concerned; the readers check the guard separately.
    const uint32_t base = protect & 0xFFu;
    return IsAny(base, kPageExecute, kPageExecuteRead, kPageExecuteReadWrite,
                 kPageExecuteWriteCopy);
}

bool IsReadableProtect(uint32_t protect) {
    if ((protect & kPageGuard) != 0) return false;
    const uint32_t base = protect & 0xFFu;
    return IsAny(base, kPageReadOnly, kPageReadWrite, kPageWriteCopy,
                 kPageExecuteRead) ||
           base == kPageExecuteReadWrite ||
           base == kPageExecuteWriteCopy;
}

bool IsWritableProtect(uint32_t protect) {
    if ((protect & kPageGuard) != 0) return false;
    const uint32_t base = protect & 0xFFu;
    return IsAny(base, kPageReadWrite, kPageWriteCopy, kPageExecuteReadWrite,
                 kPageExecuteWriteCopy);
}

bool IsNormalSocketWait(int error) {
    return error == kSocketWouldBlock || error == kSocketIOPending ||
           error == kSocketIOIncomplete;
}

bool IsInterestingProc(const char* name) {
    if (name == nullptr) return false;
    static const char* const kNames[] = {
        "VirtualAlloc", "VirtualAllocEx", "VirtualProtect", "VirtualProtectEx",
        "VirtualFree", "CreateThread", "CreateRemoteThread",
        "CreateRemoteThreadEx", "LoadLibraryA", "LoadLibraryW",
        "GetProcAddress", "IsDebuggerPresent", "CheckRemoteDebuggerPresent",
        "NtAllocateVirtualMemory", "NtProtectVirtualMemory", "NtCreateThreadEx",
        "NtWriteVirtualMemory", "WriteProcessMemory", "ReadProcessMemory",
        "SetWindowsHookExA", "SetWindowsHookExW", "OutputDebugStringA",
        "OutputDebugStringW", "TerminateProcess",
        "RtlAddVectoredExceptionHandler"};
    for (const char* candidate : kNames) {
        if (std::strcmp(name, candidate) == 0) return true;
    }
    return false;
}

bool LargeAllocation(bool enabled, uint64_t size, uint32_t threshold,
                     uint32_t type) {
    return enabled && size >= threshold && (type & kMemCommit) != 0;
}

bool LogVirtualAlloc(bool allocations, bool executable, bool large,
                     bool own_caller, bool version_caller) {
    return allocations && (executable || large) && !own_caller &&
           !version_caller;
}

bool LogVirtualFree(bool allocations, bool ok, bool tracked, bool own_caller) {
    return allocations && ok && tracked && !own_caller;
}

bool LogVirtualProtect(bool allocations, bool ok, bool own_caller,
                       bool version_caller, bool exec_new, bool exec_old,
                       bool tracked) {
    return allocations && ok && !own_caller && !version_caller &&
           (exec_new || exec_old || tracked);
}

bool ShouldUpdateAllocation(bool exec_new, bool exec_old, bool tracked) {
    return exec_new || exec_old || tracked;
}

bool LogCreateThread(bool threads, bool own_caller) {
    return threads && !own_caller;
}

bool LogLoadLibrary(bool module_loads, bool own_caller) {
    return module_loads && !own_caller;
}

bool LogGetProcAddress(bool module_loads, bool own_caller, bool in_any_module,
                       bool ordinal, bool interesting) {
    if (!module_loads || own_caller) return false;
    return !in_any_module || (!ordinal && interesting);
}

bool CountGetProcLine(bool module_loads, bool own_caller, bool in_any_module,
                      bool ordinal, bool interesting) {
    return LogGetProcAddress(module_loads, own_caller, in_any_module, ordinal,
                             interesting);
}

bool LogRecv(bool sockets, int result, int length, int error) {
    if (!sockets) return false;
    const bool closed = result == 0 && length > 0;
    const bool failed = result == kSocketError && !IsNormalSocketWait(error);
    return closed || failed;
}

bool LogSend(bool sockets, int result, int error) {
    return sockets && result == kSocketError && !IsNormalSocketWait(error);
}

bool LogWSARecv(bool sockets, int result, uint32_t bytes, bool overlapped,
                int error) {
    if (!sockets) return false;
    const bool closed = result == 0 && bytes == 0 && !overlapped;
    const bool failed = result == kSocketError && !IsNormalSocketWait(error);
    return closed || failed;
}

bool LogWSASend(bool sockets, int result, int error) {
    return sockets && result == kSocketError && !IsNormalSocketWait(error);
}

bool LogOverlappedResult(bool sockets, bool result, uint32_t bytes,
                         int error) {
    if (!sockets) return false;
    if (!result && IsNormalSocketWait(error)) return false;
    return !result || bytes == 0;
}

bool LogCloseSocket(bool sockets) { return sockets; }

bool CountClose(bool sockets) { return sockets; }

}  // namespace events
}  // namespace deeptrace
