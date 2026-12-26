// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
#include "hooks.h"

// winsock2.h before windows.h: the socket types and the WSA error constants
// come from the winsock2 model, and including the older winsock.h first makes
// the compiler see two different SOCKET typedefs.
#include <winsock2.h>

#include <windows.h>

#include <cstdio>
#include <cstring>
#include <new>
#include <string>

#include "core.h"
#include "events.h"
#include "freeze.h"
#include "hook64/hook.h"
#include "memory.h"
#include "report.h"

namespace deeptrace {
namespace hooks {
namespace {

typedef LPVOID(WINAPI* VirtualAllocFn)(LPVOID, SIZE_T, DWORD, DWORD);
typedef BOOL(WINAPI* VirtualFreeFn)(LPVOID, SIZE_T, DWORD);
typedef BOOL(WINAPI* VirtualProtectFn)(LPVOID, SIZE_T, DWORD, PDWORD);
typedef HANDLE(WINAPI* CreateThreadFn)(LPSECURITY_ATTRIBUTES, SIZE_T,
                                       LPTHREAD_START_ROUTINE, LPVOID, DWORD,
                                       LPDWORD);
typedef HMODULE(WINAPI* LoadLibraryAFn)(LPCSTR);
typedef HMODULE(WINAPI* LoadLibraryWFn)(LPCWSTR);
typedef FARPROC(WINAPI* GetProcAddressFn)(HMODULE, LPCSTR);

typedef int(WSAAPI* RecvFn)(SOCKET, char*, int, int);
typedef int(WSAAPI* SendFn)(SOCKET, const char*, int, int);
typedef int(WSAAPI* WSARecvFn)(SOCKET, LPWSABUF, DWORD, LPDWORD, LPDWORD,
                               LPWSAOVERLAPPED,
                               LPWSAOVERLAPPED_COMPLETION_ROUTINE);
typedef int(WSAAPI* WSASendFn)(SOCKET, LPWSABUF, DWORD, LPDWORD, DWORD,
                               LPWSAOVERLAPPED,
                               LPWSAOVERLAPPED_COMPLETION_ROUTINE);
typedef BOOL(WSAAPI* WSAGetOverlappedResultFn)(SOCKET, LPWSAOVERLAPPED,
                                               LPDWORD, BOOL, LPDWORD);
typedef int(WSAAPI* ClosesocketFn)(SOCKET);
typedef BOOL(WINAPI* PeekMessageAFn)(LPMSG, HWND, UINT, UINT, UINT);

// The main-image wait functions have one x64 ABI; the symbols in the shipped
// maps are declared void, but returning the original's RAX preserves any
// future int-returning spelling as the 32-bit hook did.
typedef uintptr_t (*AsyncFileReadWaitFn)(void* self);
typedef uintptr_t (*AsyncFileReadWaitAllFn)(void);

// The callable originals.  `void*` rather than a typed function pointer so the
// hook engine can publish them through one interface; the call sites cast
// back.  Volatile because a hook may read one on another thread while
// installation is still finishing, and WaitReal below is what makes that
// window harmless.
void* volatile g_realVirtualAlloc = nullptr;
void* volatile g_realVirtualFree = nullptr;
void* volatile g_realVirtualProtect = nullptr;
void* volatile g_realCreateThread = nullptr;
void* volatile g_realLoadLibraryA = nullptr;
void* volatile g_realLoadLibraryW = nullptr;
void* volatile g_realGetProcAddress = nullptr;
void* volatile g_realRecv = nullptr;
void* volatile g_realSend = nullptr;
void* volatile g_realWSARecv = nullptr;
void* volatile g_realWSASend = nullptr;
void* volatile g_realWSAGetOverlappedResult = nullptr;
void* volatile g_realClosesocket = nullptr;
void* volatile g_realPeekMessageA = nullptr;
void* volatile g_realAsyncFileReadWait = nullptr;
void* volatile g_realAsyncFileReadWaitAll = nullptr;

// VirtualProtect is patched while later hooks are being installed, and those
// installs call VirtualProtect to make their own sites writable.  The
// trampoline pointer is published before the E9, so this fallback should never
// be needed -- but resolving it up front costs one GetProcAddress and removes
// a null-call failure mode during installation.
void* g_virtualProtectFallback = nullptr;

template <typename T>
T WaitReal(void* volatile* slot) {
    void* raw = *slot;
    if (raw != nullptr) return reinterpret_cast<T>(raw);
    for (int i = 0; i < 2000; ++i) {
        Sleep(0);
        raw = *slot;
        if (raw != nullptr) return reinterpret_cast<T>(raw);
    }
    return reinterpret_cast<T>(raw);
}

VirtualProtectFn RealVirtualProtect() {
    VirtualProtectFn fn = reinterpret_cast<VirtualProtectFn>(g_realVirtualProtect);
    return fn != nullptr ? fn
                         : reinterpret_cast<VirtualProtectFn>(
                               g_virtualProtectFallback);
}

uintptr_t CallerAddress() {
    return reinterpret_cast<uintptr_t>(__builtin_return_address(0));
}

// --- memory ----------------------------------------------------------------

LPVOID WINAPI HookVirtualAlloc(LPVOID address, SIZE_T size, DWORD type,
                               DWORD protect) {
    Runtime& state = State();
    const uintptr_t caller = CallerAddress();
    if (!EnterHook()) {
        VirtualAllocFn real = WaitReal<VirtualAllocFn>(&g_realVirtualAlloc);
        return real ? real(address, size, type, protect) : nullptr;
    }

    VirtualAllocFn real = WaitReal<VirtualAllocFn>(&g_realVirtualAlloc);
    LPVOID result = real ? real(address, size, type, protect) : nullptr;
    const DWORD saved_error = GetLastError();

    if (result != nullptr) {
        const bool executable = events::IsExecutableProtect(protect);
        const bool large = events::LargeAllocation(
            state.config.large_allocations, size,
            state.config.large_alloc_threshold, type);
        const bool own = IsOwnAddress(caller);
        const bool version = IsVersionDllCaller(caller);
        if (events::LogVirtualAlloc(state.config.allocations, executable,
                                    large, own, version)) {
            char where[160];
            DescribeAddress(caller, where, sizeof where);
            LogLine(report::VirtualAllocLine(
                reinterpret_cast<uintptr_t>(address), size, type, protect,
                reinterpret_cast<uintptr_t>(result), where));
            TrackAllocation(result, size, protect);
            InterlockedIncrement(&state.stat_allocs);
            if (executable) InterlockedIncrement(&state.stat_exec_allocs);
        }
    }

    LeaveHook();
    SetLastError(saved_error);
    return result;
}

BOOL WINAPI HookVirtualFree(LPVOID address, SIZE_T size, DWORD type) {
    Runtime& state = State();
    const uintptr_t caller = CallerAddress();
    if (!EnterHook()) {
        VirtualFreeFn real = WaitReal<VirtualFreeFn>(&g_realVirtualFree);
        return real ? real(address, size, type) : FALSE;
    }

    const bool tracked = TrackedOverlaps(address, size);
    VirtualFreeFn real = WaitReal<VirtualFreeFn>(&g_realVirtualFree);
    const BOOL result = real ? real(address, size, type) : FALSE;
    const DWORD saved_error = GetLastError();

    if (events::LogVirtualFree(state.config.allocations, result != FALSE,
                               tracked, IsOwnAddress(caller))) {
        char where[160];
        DescribeAddress(caller, where, sizeof where);
        LogLine(report::VirtualFreeLine(reinterpret_cast<uintptr_t>(address),
                                        size, type, where));
    }
    if (result) UntrackAllocation(address, size);

    LeaveHook();
    SetLastError(saved_error);
    return result;
}

BOOL WINAPI HookVirtualProtect(LPVOID address, SIZE_T size, DWORD new_protect,
                               PDWORD old_protect) {
    Runtime& state = State();
    const uintptr_t caller = CallerAddress();
    VirtualProtectFn real = RealVirtualProtect();
    if (!EnterHook()) {
        return real ? real(address, size, new_protect, old_protect) : FALSE;
    }

    DWORD local_old = 0;
    const BOOL result =
        real ? real(address, size, new_protect,
                    old_protect ? old_protect : &local_old)
              : FALSE;
    const DWORD saved_error = GetLastError();
    DWORD old_value = 0;
    if (result) old_value = old_protect ? *old_protect : local_old;

    if (result) {
        const bool executable_new = events::IsExecutableProtect(new_protect);
        const bool executable_old = events::IsExecutableProtect(old_value);
        const bool tracked = TrackedOverlaps(address, size);
        const bool own = IsOwnAddress(caller);
        const bool version = IsVersionDllCaller(caller);
        if (events::LogVirtualProtect(state.config.allocations, true, own,
                                      version, executable_new, executable_old,
                                      tracked)) {
            char where[160];
            DescribeAddress(caller, where, sizeof where);
            LogLine(report::VirtualProtectLine(
                reinterpret_cast<uintptr_t>(address), size, old_value,
                new_protect, where));
            if (events::ShouldUpdateAllocation(executable_new, executable_old,
                                               tracked)) {
                UpdateAllocation(address, size, new_protect, executable_new);
            }
        }
    }

    LeaveHook();
    SetLastError(saved_error);
    return result;
}

// --- threads and module loading --------------------------------------------

HANDLE WINAPI HookCreateThread(LPSECURITY_ATTRIBUTES attributes,
                               SIZE_T stack_size,
                               LPTHREAD_START_ROUTINE start,
                               LPVOID parameter, DWORD flags,
                               LPDWORD thread_id) {
    Runtime& state = State();
    const uintptr_t caller = CallerAddress();
    if (!EnterHook()) {
        CreateThreadFn real = WaitReal<CreateThreadFn>(&g_realCreateThread);
        return real ? real(attributes, stack_size, start, parameter, flags,
                           thread_id)
                    : nullptr;
    }

    CreateThreadFn real = WaitReal<CreateThreadFn>(&g_realCreateThread);
    HANDLE handle = real ? real(attributes, stack_size, start, parameter,
                                flags, thread_id)
                         : nullptr;
    const DWORD saved_error = GetLastError();

    if (events::LogCreateThread(state.config.threads,
                                IsOwnAddress(caller))) {
        char where[160];
        char start_where[160];
        DescribeAddress(caller, where, sizeof where);
        DescribeAddress(reinterpret_cast<uintptr_t>(start), start_where,
                        sizeof start_where);
        LogLine(report::CreateThreadLine(
            reinterpret_cast<uintptr_t>(start), start_where,
            reinterpret_cast<uintptr_t>(parameter), flags,
            reinterpret_cast<uintptr_t>(handle), where));
        InterlockedIncrement(&state.stat_threads);
    }

    LeaveHook();
    SetLastError(saved_error);
    return handle;
}

HMODULE WINAPI HookLoadLibraryA(LPCSTR name) {
    Runtime& state = State();
    const uintptr_t caller = CallerAddress();
    char local[260] = {};
    if (name != nullptr) std::snprintf(local, sizeof local, "%s", name);

    if (!EnterHook()) {
        LoadLibraryAFn real = WaitReal<LoadLibraryAFn>(&g_realLoadLibraryA);
        return real ? real(name) : nullptr;
    }

    LoadLibraryAFn real = WaitReal<LoadLibraryAFn>(&g_realLoadLibraryA);
    HMODULE module = real ? real(name) : nullptr;
    const DWORD saved_error = GetLastError();

    if (events::LogLoadLibrary(state.config.module_loads,
                               IsOwnAddress(caller))) {
        char where[160];
        DescribeAddress(caller, where, sizeof where);
        LogLine(report::LoadLibraryLine(
            'A', local[0] ? local : "(null)",
            reinterpret_cast<uintptr_t>(module), where));
        InterlockedIncrement(&state.stat_loads);
        MarkModulesDirty();
    }

    LeaveHook();
    SetLastError(saved_error);
    return module;
}

HMODULE WINAPI HookLoadLibraryW(LPCWSTR name) {
    Runtime& state = State();
    const uintptr_t caller = CallerAddress();
    char local[260] = {};
    if (name != nullptr) {
        WideCharToMultiByte(CP_ACP, 0, name, -1, local,
                            static_cast<int>(sizeof local), nullptr, nullptr);
        local[sizeof local - 1] = '\0';
    }

    if (!EnterHook()) {
        LoadLibraryWFn real = WaitReal<LoadLibraryWFn>(&g_realLoadLibraryW);
        return real ? real(name) : nullptr;
    }

    LoadLibraryWFn real = WaitReal<LoadLibraryWFn>(&g_realLoadLibraryW);
    HMODULE module = real ? real(name) : nullptr;
    const DWORD saved_error = GetLastError();

    if (events::LogLoadLibrary(state.config.module_loads,
                               IsOwnAddress(caller))) {
        char where[160];
        DescribeAddress(caller, where, sizeof where);
        LogLine(report::LoadLibraryLine(
            'W', local[0] ? local : "(null)",
            reinterpret_cast<uintptr_t>(module), where));
        InterlockedIncrement(&state.stat_loads);
        MarkModulesDirty();
    }

    LeaveHook();
    SetLastError(saved_error);
    return module;
}

FARPROC WINAPI HookGetProcAddress(HMODULE module, LPCSTR name) {
    Runtime& state = State();
    const uintptr_t caller = CallerAddress();
    const bool ordinal =
        name != nullptr && (reinterpret_cast<uintptr_t>(name) >> 16) == 0;
    char proc[64];
    if (ordinal) {
        std::snprintf(proc, sizeof proc, "#%u",
                      static_cast<unsigned>(reinterpret_cast<uintptr_t>(name)));
    } else if (name != nullptr) {
        std::snprintf(proc, sizeof proc, "%s", name);
    } else {
        std::snprintf(proc, sizeof proc, "(null)");
    }

    if (!EnterHook()) {
        GetProcAddressFn real =
            WaitReal<GetProcAddressFn>(&g_realGetProcAddress);
        return real ? real(module, name) : nullptr;
    }

    GetProcAddressFn real = WaitReal<GetProcAddressFn>(&g_realGetProcAddress);
    FARPROC result = real ? real(module, name) : nullptr;
    const DWORD saved_error = GetLastError();

    const bool interesting = !ordinal && events::IsInterestingProc(proc);
    const bool in_module = InAnyModule(caller);
    if (events::LogGetProcAddress(state.config.module_loads,
                                  IsOwnAddress(caller), in_module, ordinal,
                                  interesting)) {
        const LONG line = InterlockedIncrement(&state.stat_getproc_lines);
        if (line <= 200) {
            char where[160];
            char target[160];
            DescribeAddress(caller, where, sizeof where);
            if (module != nullptr) {
                DescribeAddress(reinterpret_cast<uintptr_t>(module), target,
                                sizeof target);
            } else {
                std::snprintf(target, sizeof target, "(null)");
            }
            LogLine(report::GetProcAddressLine(
                target, proc, reinterpret_cast<uintptr_t>(result), where,
                !in_module));
            if (line == 200) LogLine(report::GetProcCapLine());
        }
    }

    LeaveHook();
    SetLastError(saved_error);
    return result;
}

// --- sockets ---------------------------------------------------------------
//
// Metadata only.  No payload is read, no buffer is copied, no packet is sent
// or suppressed.  Every function restores the WSA error the original set,
// because the hook's own logging may call Winsock internally.

int WSAAPI HookRecv(SOCKET socket_value, char* buffer, int length, int flags) {
    Runtime& state = State();
    const uintptr_t caller = CallerAddress();
    if (!EnterHook()) {
        RecvFn real = WaitReal<RecvFn>(&g_realRecv);
        return real ? real(socket_value, buffer, length, flags)
                    : SOCKET_ERROR;
    }

    RecvFn real = WaitReal<RecvFn>(&g_realRecv);
    const int result = real ? real(socket_value, buffer, length, flags)
                            : SOCKET_ERROR;
    const int error = result == SOCKET_ERROR ? WSAGetLastError() : 0;

    if (events::LogRecv(state.config.sockets, result, length, error)) {
        char where[160];
        DescribeAddress(caller, where, sizeof where);
        LogLine(report::RecvLine(reinterpret_cast<uintptr_t>(socket_value),
                                 result, error, where));
        InterlockedIncrement(&state.stat_socket_errors);
    }

    LeaveHook();
    if (result == SOCKET_ERROR) WSASetLastError(error);
    return result;
}

int WSAAPI HookSend(SOCKET socket_value, const char* buffer, int length,
                    int flags) {
    Runtime& state = State();
    const uintptr_t caller = CallerAddress();
    if (!EnterHook()) {
        SendFn real = WaitReal<SendFn>(&g_realSend);
        return real ? real(socket_value, buffer, length, flags)
                    : SOCKET_ERROR;
    }

    SendFn real = WaitReal<SendFn>(&g_realSend);
    const int result = real ? real(socket_value, buffer, length, flags)
                            : SOCKET_ERROR;
    const int error = result == SOCKET_ERROR ? WSAGetLastError() : 0;

    if (events::LogSend(state.config.sockets, result, error)) {
        char where[160];
        DescribeAddress(caller, where, sizeof where);
        LogLine(report::SendLine(reinterpret_cast<uintptr_t>(socket_value),
                                 result, error, where));
        InterlockedIncrement(&state.stat_socket_errors);
    }

    LeaveHook();
    if (result == SOCKET_ERROR) WSASetLastError(error);
    return result;
}

int WSAAPI HookWSARecv(SOCKET socket_value, LPWSABUF buffers,
                       DWORD buffer_count, LPDWORD bytes_received,
                       LPDWORD flags, LPWSAOVERLAPPED overlapped,
                       LPWSAOVERLAPPED_COMPLETION_ROUTINE completion) {
    Runtime& state = State();
    const uintptr_t caller = CallerAddress();
    if (!EnterHook()) {
        WSARecvFn real = WaitReal<WSARecvFn>(&g_realWSARecv);
        return real ? real(socket_value, buffers, buffer_count, bytes_received,
                           flags, overlapped, completion)
                    : SOCKET_ERROR;
    }

    WSARecvFn real = WaitReal<WSARecvFn>(&g_realWSARecv);
    const int result =
        real ? real(socket_value, buffers, buffer_count, bytes_received, flags,
                    overlapped, completion)
             : SOCKET_ERROR;
    const int error = result == SOCKET_ERROR ? WSAGetLastError() : 0;
    const DWORD got = bytes_received ? *bytes_received : 0;

    if (events::LogWSARecv(state.config.sockets, result, got,
                           overlapped != nullptr, error)) {
        char where[160];
        DescribeAddress(caller, where, sizeof where);
        LogLine(report::WsaRecvLine(reinterpret_cast<uintptr_t>(socket_value),
                                    result, error, got, overlapped != nullptr,
                                    where));
        InterlockedIncrement(&state.stat_socket_errors);
    }

    LeaveHook();
    if (result == SOCKET_ERROR) WSASetLastError(error);
    return result;
}

int WSAAPI HookWSASend(SOCKET socket_value, LPWSABUF buffers,
                       DWORD buffer_count, LPDWORD bytes_sent, DWORD flags,
                       LPWSAOVERLAPPED overlapped,
                       LPWSAOVERLAPPED_COMPLETION_ROUTINE completion) {
    Runtime& state = State();
    const uintptr_t caller = CallerAddress();
    if (!EnterHook()) {
        WSASendFn real = WaitReal<WSASendFn>(&g_realWSASend);
        return real ? real(socket_value, buffers, buffer_count, bytes_sent,
                           flags, overlapped, completion)
                    : SOCKET_ERROR;
    }

    WSASendFn real = WaitReal<WSASendFn>(&g_realWSASend);
    const int result =
        real ? real(socket_value, buffers, buffer_count, bytes_sent, flags,
                    overlapped, completion)
             : SOCKET_ERROR;
    const int error = result == SOCKET_ERROR ? WSAGetLastError() : 0;

    if (events::LogWSASend(state.config.sockets, result, error)) {
        char where[160];
        DescribeAddress(caller, where, sizeof where);
        LogLine(report::WsaSendLine(reinterpret_cast<uintptr_t>(socket_value),
                                    result, error, overlapped != nullptr,
                                    where));
        InterlockedIncrement(&state.stat_socket_errors);
    }

    LeaveHook();
    if (result == SOCKET_ERROR) WSASetLastError(error);
    return result;
}

BOOL WSAAPI HookWSAGetOverlappedResult(SOCKET socket_value,
                                       LPWSAOVERLAPPED overlapped,
                                       LPDWORD bytes_transferred, BOOL wait,
                                       LPDWORD flags) {
    Runtime& state = State();
    const uintptr_t caller = CallerAddress();
    if (!EnterHook()) {
        WSAGetOverlappedResultFn real =
            WaitReal<WSAGetOverlappedResultFn>(&g_realWSAGetOverlappedResult);
        return real ? real(socket_value, overlapped, bytes_transferred, wait,
                           flags)
                    : FALSE;
    }

    WSAGetOverlappedResultFn real =
        WaitReal<WSAGetOverlappedResultFn>(&g_realWSAGetOverlappedResult);
    const BOOL result =
        real ? real(socket_value, overlapped, bytes_transferred, wait, flags)
             : FALSE;
    const int error = result ? 0 : WSAGetLastError();
    const DWORD got = bytes_transferred ? *bytes_transferred : 0;

    if (events::LogOverlappedResult(state.config.sockets, result != FALSE, got,
                                    error)) {
        char where[160];
        DescribeAddress(caller, where, sizeof where);
        LogLine(report::OverlappedResultLine(
            reinterpret_cast<uintptr_t>(socket_value), result, error, got,
            wait ? 1 : 0, flags ? *flags : 0u, where));
        InterlockedIncrement(&state.stat_socket_errors);
    }

    LeaveHook();
    if (!result) WSASetLastError(error);
    return result;
}

int WSAAPI HookClosesocket(SOCKET socket_value) {
    Runtime& state = State();
    const uintptr_t caller = CallerAddress();
    if (!EnterHook()) {
        ClosesocketFn real = WaitReal<ClosesocketFn>(&g_realClosesocket);
        return real ? real(socket_value) : SOCKET_ERROR;
    }

    ClosesocketFn real = WaitReal<ClosesocketFn>(&g_realClosesocket);
    const int result = real ? real(socket_value) : SOCKET_ERROR;
    const int error = result == SOCKET_ERROR ? WSAGetLastError() : 0;

    if (events::CountClose(state.config.sockets)) {
        char where[160];
        DescribeAddress(caller, where, sizeof where);
        LogLine(report::CloseSocketLine(reinterpret_cast<uintptr_t>(socket_value),
                                        result, error, where));
        InterlockedIncrement(&state.stat_closes);
    }

    LeaveHook();
    if (result == SOCKET_ERROR) WSASetLastError(error);
    return result;
}

// --- freeze heartbeat and async file-read waits ----------------------------
//
// The 32-bit reference hooked two stock addresses for AsyncFileReadWait and
// AsyncFileReadWaitAll.  This port resolves both x64 functions by signature
// in sites.cpp and installs the detours only when LogAsyncReads=1 and the site
// verified.  The wait timing is QueryPerformanceCounter around the original
// call; the path is read from the request object using the x64 layout the
// client itself feeds to its "AsyncFileReadWait():%s" formatter:
//   CAsyncObject* self -> [self] = field0; path = [field0+0x20] if non-NULL
//   else [field0+0x18] (verified in the Wait body's own format call).

BOOL WINAPI HookPeekMessageA(LPMSG msg, HWND hwnd, UINT minMsg, UINT maxMsg,
                             UINT removeMsg) {
    PeekMessageAFn real = WaitReal<PeekMessageAFn>(&g_realPeekMessageA);
    if (!real) return FALSE;
    if (hwnd == nullptr && State().config.freeze_trace) {
        freeze::PumpHeartbeat();
    }
    return real(msg, hwnd, minMsg, maxMsg, removeMsg);
}

double QpcElapsedMs(const LARGE_INTEGER* start, const LARGE_INTEGER* freq) {
    LARGE_INTEGER now;
    QueryPerformanceCounter(&now);
    if (freq->QuadPart <= 0) return 0.0;
    return static_cast<double>(now.QuadPart - start->QuadPart) * 1000.0 /
           static_cast<double>(freq->QuadPart);
}

void ReadAsyncPathSafe(void* self, char* out, size_t capacity) {
    if (out == nullptr || capacity == 0) return;
    out[0] = '\0';
    if (self == nullptr) return;
    uint64_t field0 = 0;
    if (!memory::SafeRead(self, &field0) || field0 < 0x10000u) return;
    const uint8_t* request = reinterpret_cast<const uint8_t*>(
        static_cast<uintptr_t>(field0));
    uint64_t pointer_20 = 0;
    uint64_t pointer_18 = 0;
    if (!memory::SafeRead(request + 0x20, &pointer_20)) pointer_20 = 0;
    if (!memory::SafeRead(request + 0x18, &pointer_18)) pointer_18 = 0;
    const uintptr_t string_address = static_cast<uintptr_t>(
        pointer_20 != 0 ? pointer_20 : pointer_18);
    if (string_address < 0x10000u) return;
    MEMORY_BASIC_INFORMATION mbi;
    if (VirtualQuery(reinterpret_cast<LPCVOID>(string_address), &mbi,
                     sizeof mbi) != sizeof mbi) {
        return;
    }
    if (mbi.State != MEM_COMMIT || !events::IsReadableProtect(mbi.Protect)) {
        return;
    }
    const uintptr_t region_end =
        reinterpret_cast<uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
    if (region_end <= string_address) return;
    const size_t available = static_cast<size_t>(region_end - string_address);
    uint8_t buffer[240];
    const size_t want = available < sizeof buffer - 1 ? available
                                                      : sizeof buffer - 1;
    if (want == 0) return;
    SIZE_T got = 0;
    if (!ReadProcessMemory(GetCurrentProcess(),
                           reinterpret_cast<LPCVOID>(string_address), buffer,
                           want, &got) ||
        got == 0) {
        return;
    }
    SanitizeAsyncPath(buffer, got, out, capacity);
}

uintptr_t HookAsyncFileReadWait(void* self) {
    AsyncFileReadWaitFn real =
        WaitReal<AsyncFileReadWaitFn>(&g_realAsyncFileReadWait);
    if (!real) return 0;
    char path[240];
    path[0] = '\0';
    // The request-path layout (field0+0x20/0x18) is proved by the client's own
    // "AsyncFileReadWait():%s" formatter, present in the frame130 and MSVC
    // shapes.  The frame20 Waystone builds have no formatter call; there the
    // timing is still logged and the path is reported as "?" rather than
    // reading offsets that were not measured for that family.
    const uint32_t wait_shape = State().sites.async_wait_shape;
    if (wait_shape == 1 || wait_shape == 3) {
        ReadAsyncPathSafe(self, path, sizeof path);
    }
    LARGE_INTEGER frequency;
    LARGE_INTEGER start;
    QueryPerformanceFrequency(&frequency);
    QueryPerformanceCounter(&start);
    const uintptr_t result = real(self);
    const double ms = QpcElapsedMs(&start, &frequency);
    if (ms >= static_cast<double>(State().config.async_read_threshold_ms)) {
        LogLine(report::AsyncReadWaitLine(ms, path[0] ? path : "?"));
    }
    return result;
}

uintptr_t HookAsyncFileReadWaitAll(void) {
    AsyncFileReadWaitAllFn real =
        WaitReal<AsyncFileReadWaitAllFn>(&g_realAsyncFileReadWaitAll);
    if (!real) return 0;
    LARGE_INTEGER frequency;
    LARGE_INTEGER start;
    QueryPerformanceFrequency(&frequency);
    QueryPerformanceCounter(&start);
    const uintptr_t result = real();
    const double ms = QpcElapsedMs(&start, &frequency);
    if (ms >= static_cast<double>(State().config.async_read_threshold_ms)) {
        LogLine(report::AsyncReadWaitAllLine(ms));
    }
    return result;
}

// --- installation ----------------------------------------------------------

// 13 API detours + optional PeekMessageA heartbeat + 2 optional main-image
// async-read waits.
constexpr int kMaxHooks = 16;

hook64::Hook* g_hooks = nullptr;
int g_hook_count = 0;

bool InstallOne(Runtime& state, HMODULE module, const char* module_name,
                const char* name, void* detour, void* volatile* slot) {
    if (module == nullptr) {
        LogLine(report::HookNotFoundLine(module_name, name));
        return false;
    }
    FARPROC proc = GetProcAddress(module, name);
    if (proc == nullptr) {
        LogLine(report::HookNotFoundLine(module_name, name));
        return false;
    }

    hook64::Hook& hook = g_hooks[g_hook_count];
    std::string error;
    if (!hook.Install(reinterpret_cast<uint8_t*>(proc), detour, slot,
                      &state.own_code, error)) {
        char target[160];
        DescribeAddress(reinterpret_cast<uintptr_t>(proc), target,
                        sizeof target);
        LogLine(report::HookFailedLine(module_name, name, target,
                                       error.c_str()));
        return false;
    }
    ++g_hook_count;

    char target[160];
    DescribeAddress(reinterpret_cast<uintptr_t>(proc), target, sizeof target);
    const char* note = hook.chained()
                           ? ", chained"
                           : (hook.terminal() ? ", terminal import stub" : "");
    LogLine(report::HookInstalledLine(
        module_name, name, target, hook.stolen(), note));
    return true;
}

bool InstallGameHook(Runtime& state, uint8_t* site, const char* name,
                     void* detour, void* volatile* slot) {
    if (site == nullptr) return false;
    if (g_hook_count >= kMaxHooks) {
        LogLine(report::FailureLine("hook storage", ERROR_NOT_ENOUGH_MEMORY));
        return false;
    }
    hook64::Hook& hook = g_hooks[g_hook_count];
    std::string error;
    if (!hook.Install(site, detour, slot, &state.own_code, error)) {
        char target[160];
        DescribeAddress(reinterpret_cast<uintptr_t>(site), target,
                        sizeof target);
        LogLine(report::HookGameFailedLine(name, target, error.c_str()));
        return false;
    }
    ++g_hook_count;
    char target[160];
    DescribeAddress(reinterpret_cast<uintptr_t>(site), target, sizeof target);
    LogLine(report::HookGameInstalledLine(
        name, target, hook.stolen(), hook.chained() ? " (chained)" : ""));
    return true;
}

}  // namespace

int InstallHooks(Runtime& state) {
    if (g_hooks == nullptr) {
        g_hooks = new (std::nothrow) hook64::Hook[kMaxHooks];
        if (g_hooks == nullptr) {
            LogLine(report::FailureLine("hook storage",
                                        ERROR_NOT_ENOUGH_MEMORY));
            return 0;
        }
    }

    HMODULE kernel32 = GetModuleHandleA("kernel32.dll");
    if (kernel32 == nullptr) {
        LogLine(report::HooksNoKernelLine());
        return 0;
    }

    // VirtualProtect is resolved before any site is patched: installing the
    // first three hooks each calls it, and the later installs may reach the
    // detour for it.
    g_virtualProtectFallback = reinterpret_cast<void*>(
        GetProcAddress(kernel32, "VirtualProtect"));

    int installed = 0;
    if (InstallOne(state, kernel32, "kernel32", "VirtualAlloc",
                   reinterpret_cast<void*>(&HookVirtualAlloc),
                   &g_realVirtualAlloc)) {
        ++installed;
    }
    if (InstallOne(state, kernel32, "kernel32", "VirtualFree",
                   reinterpret_cast<void*>(&HookVirtualFree),
                   &g_realVirtualFree)) {
        ++installed;
    }
    if (InstallOne(state, kernel32, "kernel32", "VirtualProtect",
                   reinterpret_cast<void*>(&HookVirtualProtect),
                   &g_realVirtualProtect)) {
        ++installed;
    }
    if (InstallOne(state, kernel32, "kernel32", "CreateThread",
                   reinterpret_cast<void*>(&HookCreateThread),
                   &g_realCreateThread)) {
        ++installed;
    }
    if (InstallOne(state, kernel32, "kernel32", "LoadLibraryA",
                   reinterpret_cast<void*>(&HookLoadLibraryA),
                   &g_realLoadLibraryA)) {
        ++installed;
    }
    if (InstallOne(state, kernel32, "kernel32", "LoadLibraryW",
                   reinterpret_cast<void*>(&HookLoadLibraryW),
                   &g_realLoadLibraryW)) {
        ++installed;
    }
    if (InstallOne(state, kernel32, "kernel32", "GetProcAddress",
                   reinterpret_cast<void*>(&HookGetProcAddress),
                   &g_realGetProcAddress)) {
        ++installed;
    }

    HMODULE ws2 = GetModuleHandleA("ws2_32.dll");
    if (ws2 == nullptr) {
        LogLine(report::HooksNoSocketsLine());
    } else {
        if (InstallOne(state, ws2, "ws2_32", "recv",
                       reinterpret_cast<void*>(&HookRecv), &g_realRecv)) {
            ++installed;
        }
        if (InstallOne(state, ws2, "ws2_32", "send",
                       reinterpret_cast<void*>(&HookSend), &g_realSend)) {
            ++installed;
        }
        if (InstallOne(state, ws2, "ws2_32", "WSARecv",
                       reinterpret_cast<void*>(&HookWSARecv),
                       &g_realWSARecv)) {
            ++installed;
        }
        if (InstallOne(state, ws2, "ws2_32", "WSASend",
                       reinterpret_cast<void*>(&HookWSASend),
                       &g_realWSASend)) {
            ++installed;
        }
        if (InstallOne(state, ws2, "ws2_32", "WSAGetOverlappedResult",
                       reinterpret_cast<void*>(&HookWSAGetOverlappedResult),
                       &g_realWSAGetOverlappedResult)) {
            ++installed;
        }
        if (InstallOne(state, ws2, "ws2_32", "closesocket",
                       reinterpret_cast<void*>(&HookClosesocket),
                       &g_realClosesocket)) {
            ++installed;
        }
    }

    if (state.config.freeze_trace) {
        HMODULE user32 = GetModuleHandleA("user32.dll");
        if (user32 == nullptr) {
            LogLine(report::HooksNoFreezePumpLine());
        } else if (InstallOne(state, user32, "user32", "PeekMessageA",
                              reinterpret_cast<void*>(&HookPeekMessageA),
                              &g_realPeekMessageA)) {
            ++installed;
        }
    }

    if (state.config.async_reads) {
        if (!state.sites.async_wait_ok && !state.sites.async_wait_all_ok) {
            LogLine(report::AsyncHookSkippedLine());
        } else {
            if (state.sites.async_wait_ok &&
                InstallGameHook(state, state.sites.async_wait,
                                "AsyncFileReadWait",
                                reinterpret_cast<void*>(&HookAsyncFileReadWait),
                                &g_realAsyncFileReadWait)) {
                ++installed;
            }
            if (state.sites.async_wait_all_ok &&
                InstallGameHook(state, state.sites.async_wait_all,
                                "AsyncFileReadWaitAll",
                                reinterpret_cast<void*>(&HookAsyncFileReadWaitAll),
                                &g_realAsyncFileReadWaitAll)) {
                ++installed;
            }
        }
    }

    return installed;
}

}  // namespace hooks
}  // namespace deeptrace
