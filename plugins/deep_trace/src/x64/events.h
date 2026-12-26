// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// The decisions a hook makes before it writes a line.
//
// Each of these is the reference's `if` written once, as a pure function.
// Keeping them out of hooks.cpp means the interesting cases -- a zero-byte
// recv is a graceful close, WSAEWOULDBLOCK is not an error, GetProcAddress
// from generated code is logged even for an uninteresting name -- are tested
// without installing a hook or running a client.
#pragma once

#include <cstddef>
#include <cstdint>

namespace deeptrace {
namespace events {

// The PAGE_* values this port cares about.  Spelled out instead of including
// windows.h so the host tests are ordinary portable C++.
constexpr uint32_t kPageNoAccess = 0x01;
constexpr uint32_t kPageReadOnly = 0x02;
constexpr uint32_t kPageReadWrite = 0x04;
constexpr uint32_t kPageWriteCopy = 0x08;
constexpr uint32_t kPageExecute = 0x10;
constexpr uint32_t kPageExecuteRead = 0x20;
constexpr uint32_t kPageExecuteReadWrite = 0x40;
constexpr uint32_t kPageExecuteWriteCopy = 0x80;
constexpr uint32_t kPageGuard = 0x100;
constexpr uint32_t kMemCommit = 0x1000;

constexpr int kSocketError = -1;
constexpr int kSocketWouldBlock = 10035;  // WSAEWOULDBLOCK
constexpr int kSocketIOPending = 997;     // WSA_IO_PENDING
constexpr int kSocketIOIncomplete = 996;  // WSA_IO_INCOMPLETE

bool IsExecutableProtect(uint32_t protect);
bool IsReadableProtect(uint32_t protect);
bool IsWritableProtect(uint32_t protect);

// Non-blocking sockets fail with these on nearly every poll.  Logging them
// would bury the close and the real error under thousands of lines.
bool IsNormalSocketWait(int error);

// The reference's fixed list, compared exactly: a lowercase spelling is a
// different exported name, and this list is about the Windows API's names.
bool IsInterestingProc(const char* name);

bool LargeAllocation(bool enabled, uint64_t size, uint32_t threshold,
                     uint32_t type);

bool LogVirtualAlloc(bool allocations, bool executable, bool large,
                     bool own_caller, bool version_caller);
bool LogVirtualFree(bool allocations, bool ok, bool tracked, bool own_caller);
bool LogVirtualProtect(bool allocations, bool ok, bool own_caller,
                       bool version_caller, bool exec_new, bool exec_old,
                       bool tracked);
bool ShouldUpdateAllocation(bool exec_new, bool exec_old, bool tracked);

bool LogCreateThread(bool threads, bool own_caller);
bool LogLoadLibrary(bool module_loads, bool own_caller);
bool LogGetProcAddress(bool module_loads, bool own_caller, bool in_any_module,
                       bool ordinal, bool interesting);
bool CountGetProcLine(bool module_loads, bool own_caller, bool in_any_module,
                      bool ordinal, bool interesting);

bool LogRecv(bool sockets, int result, int length, int error);
bool LogSend(bool sockets, int result, int error);
bool LogWSARecv(bool sockets, int result, uint32_t bytes, bool overlapped,
                int error);
bool LogWSASend(bool sockets, int result, int error);
bool LogOverlappedResult(bool sockets, bool result, uint32_t bytes,
                         int error);
bool LogCloseSocket(bool sockets);

// The reference counted every closesocket call it was configured to observe,
// whether or not the call succeeded.
bool CountClose(bool sockets);

}  // namespace events
}  // namespace deeptrace
