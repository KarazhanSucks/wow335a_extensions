// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// deep_trace.dll - passive execution tracer for the 32-bit WoW 3.3.5a client.
// It answers ONE question with evidence: does the client-side anti-
// cheat (Warden) code actually run, or is the 0x02E7 exchange simply missing?
//
// What it does:
//   * dumps the network handler table slots for the Warden opcodes
//     (0x02E6 inbound, 0x02E7 outbound) and the channel opcodes;
//   * attributes VirtualAlloc / VirtualProtect / VirtualFree / CreateThread /
//     LoadLibrary / GetProcAddress calls to a module+offset;
//   * attributes socket errors and closes to a module+offset;
//   * samples the Warden host state (module/client objects) so a module load
//     is visible even when no executable allocation is made;
//   * snapshots non-image executable memory when netstate goes 5 -> 2.
//
// What it never does:
//   * it never sends a packet, never forges a Warden ack/challenge, never
//     patches a Warden check, and never dumps module code;
//   * it only observes.  The client's behavior is unchanged.
//
// Build: see Makefile (i686-w64-mingw32-g++).  Load: plugins.ini entry
// `deep_trace = deep_trace.dll`; the loader calls ModuleInitialize().

#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <tlhelp32.h>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "../common/log_paths.h"
#include "deep_trace_version.h"
#include "detour.h"

// ---------------------------------------------------------------------------
// Verified 3.3.5a addresses.
// CNetClient* global; +0x534 is netstate (5 = world ready); +0x53C is the
// message-handler table, indexed by game opcode.
// ---------------------------------------------------------------------------
static const uintptr_t kNetClientGlobal   = 0x00C79CF4;
static const uintptr_t kNetStateOffset    = 0x534;
static const uintptr_t kHandlerTableOffset = 0x53C;

// ---------------------------------------------------------------------------
// Function pointer types for the hooked imports.
// ---------------------------------------------------------------------------
typedef LPVOID (WINAPI* VirtualAllocFn)(LPVOID, SIZE_T, DWORD, DWORD);
typedef BOOL   (WINAPI* VirtualFreeFn)(LPVOID, SIZE_T, DWORD);
typedef BOOL   (WINAPI* VirtualProtectFn)(LPVOID, SIZE_T, DWORD, PDWORD);
typedef HANDLE (WINAPI* CreateThreadFn)(LPSECURITY_ATTRIBUTES, SIZE_T,
                                        LPTHREAD_START_ROUTINE, LPVOID, DWORD, LPDWORD);
typedef HMODULE (WINAPI* LoadLibraryAFn)(LPCSTR);
typedef HMODULE (WINAPI* LoadLibraryWFn)(LPCWSTR);
typedef FARPROC (WINAPI* GetProcAddressFn)(HMODULE, LPCSTR);

typedef int (WSAAPI* RecvFn)(SOCKET, char*, int, int);
typedef int (WSAAPI* SendFn)(SOCKET, const char*, int, int);
typedef int (WSAAPI* WSARecvFn)(SOCKET, LPWSABUF, DWORD, LPDWORD, LPDWORD,
                                LPWSAOVERLAPPED, LPWSAOVERLAPPED_COMPLETION_ROUTINE);
typedef int (WSAAPI* WSASendFn)(SOCKET, LPWSABUF, DWORD, LPDWORD, DWORD,
                                LPWSAOVERLAPPED, LPWSAOVERLAPPED_COMPLETION_ROUTINE);
typedef BOOL (WSAAPI* WSAGetOverlappedResultFn)(SOCKET, LPWSAOVERLAPPED, LPDWORD, BOOL, LPDWORD);
typedef int (WSAAPI* ClosesocketFn)(SOCKET);
typedef BOOL (WINAPI* PeekMessageAFn)(LPMSG, HWND, UINT, UINT, UINT);

// Published by InstallLiveHook() before it logs; hooks may run on other
// threads during the few instructions between the E9 write and this store.
static VirtualAllocFn volatile   g_realVirtualAlloc = nullptr;
static VirtualFreeFn volatile    g_realVirtualFree = nullptr;
static VirtualProtectFn volatile g_realVirtualProtect = nullptr;
static CreateThreadFn volatile   g_realCreateThread = nullptr;
static LoadLibraryAFn volatile   g_realLoadLibraryA = nullptr;
static LoadLibraryWFn volatile   g_realLoadLibraryW = nullptr;
static GetProcAddressFn volatile g_realGetProcAddress = nullptr;
static RecvFn volatile           g_realRecv = nullptr;
static SendFn volatile           g_realSend = nullptr;
static WSARecvFn volatile        g_realWSARecv = nullptr;
static WSASendFn volatile        g_realWSASend = nullptr;
static WSAGetOverlappedResultFn volatile g_realWSAGetOverlappedResult = nullptr;
static ClosesocketFn volatile    g_realClosesocket = nullptr;
static PeekMessageAFn volatile   g_realPeekMessageA = nullptr;

// Main-thread pump heartbeat, written by HookPeekMessageA and read by the
// freeze watchdog thread.
alignas(8) static volatile LONG64 g_pumpTick64 = 0;
static volatile LONG g_pumpThreadId = 0;
static volatile LONG g_pumpCount = 0;

// During its own installation VirtualProtect is already patched while
// InstallDetour performs the final protection restore, but the trampoline is
// only assigned after InstallDetour returns.  This is the callable original
// resolved beforehand.
static VirtualProtectFn g_vpFallback = nullptr;

// ---------------------------------------------------------------------------
// Config
// ---------------------------------------------------------------------------
struct Config {
    bool enabled;
    char logFolder[MAX_PATH];
    bool dateTime;
    unsigned long long maxLogBytes;
    bool handlerTable;
    bool wardenState;
    bool allocations;
    bool largeAllocations;
    bool threads;
    bool moduleLoads;
    bool sockets;
    bool snapshot;
    bool environment;
    DWORD largeAllocThreshold;
    DWORD heartbeatSeconds;
    bool freezeTrace;
    DWORD freezeThresholdMs;
    DWORD freezeStackBytes;
    DWORD freezeMaxSamples;
    bool asyncReads;
    DWORD asyncReadThresholdMs;
};
static Config g_cfg;

// ---------------------------------------------------------------------------
// Log (fixed buffers + WriteFile; no CRT heap allocation inside hooks).
// ---------------------------------------------------------------------------
static HANDLE g_log = INVALID_HANDLE_VALUE;
static CRITICAL_SECTION g_logLock;
static bool g_logReady = false;
static bool g_logCapped = false;
static unsigned long long g_logBytes = 0;
static unsigned long long g_maxLogBytes = 8ull * 1024 * 1024;

static void LogLine(const char* fmt, ...) {
    if (!g_logReady || g_logCapped) return;
    char buf[1024];
    SYSTEMTIME st;
    GetLocalTime(&st);
    int n = std::snprintf(buf, sizeof(buf),
                          "[%04u-%02u-%02u %02u:%02u:%02u.%03u] ",
                          (unsigned)st.wYear, (unsigned)st.wMonth, (unsigned)st.wDay,
                          (unsigned)st.wHour, (unsigned)st.wMinute, (unsigned)st.wSecond,
                          (unsigned)st.wMilliseconds);
    if (n < 0) return;
    size_t used = (size_t)n;
    if (used >= sizeof(buf)) used = sizeof(buf) - 1;
    va_list ap;
    va_start(ap, fmt);
    int m = std::vsnprintf(buf + used, sizeof(buf) - used, fmt, ap);
    va_end(ap);
    if (m < 0) return;
    used += (size_t)m;
    if (used >= sizeof(buf)) used = sizeof(buf) - 1;
    buf[used++] = '\n';

    EnterCriticalSection(&g_logLock);
    DWORD written = 0;
    WriteFile(g_log, buf, (DWORD)used, &written, nullptr);
    g_logBytes += written;
    if (g_maxLogBytes && g_logBytes > g_maxLogBytes) {
        static const char capMsg[] =
            "[deep_trace] log cap reached; further lines suppressed\n";
        WriteFile(g_log, capMsg, (DWORD)(sizeof(capMsg) - 1), &written, nullptr);
        g_logCapped = true;
    }
    LeaveCriticalSection(&g_logLock);
}

// ---------------------------------------------------------------------------
// Safe reads (VirtualQuery + memcpy) and page-protection helpers.
// ---------------------------------------------------------------------------
static bool IsReadableProtect(DWORD p) {
    if (p & PAGE_GUARD) return false;
    switch (p & 0xFF) {
        case PAGE_READONLY:
        case PAGE_READWRITE:
        case PAGE_WRITECOPY:
        case PAGE_EXECUTE_READ:
        case PAGE_EXECUTE_READWRITE:
        case PAGE_EXECUTE_WRITECOPY:
            return true;
        default:
            return false;
    }
}

static bool IsExecProtect(DWORD p) {
    switch (p & 0xFF) {
        case PAGE_EXECUTE:
        case PAGE_EXECUTE_READ:
        case PAGE_EXECUTE_READWRITE:
        case PAGE_EXECUTE_WRITECOPY:
            return true;
        default:
            return false;
    }
}

static bool SafeReadBytes(const void* addr, void* out, size_t len) {
    if (!addr || !out || len == 0) return false;
    uintptr_t p = (uintptr_t)addr;
    uintptr_t end = p + len;
    if (end < p) return false;
    while (p < end) {
        MEMORY_BASIC_INFORMATION mbi;
        if (VirtualQuery((LPCVOID)p, &mbi, sizeof(mbi)) != sizeof(mbi)) return false;
        if (mbi.State != MEM_COMMIT || !IsReadableProtect(mbi.Protect)) return false;
        uintptr_t next = (uintptr_t)mbi.BaseAddress + mbi.RegionSize;
        if (next <= p) return false;
        p = next;
    }
    // ReadProcessMemory, not memcpy: the target region can be freed between
    // the VirtualQuery walk and the copy (the game tears the netclient down
    // while the logger is reading it).  RPM returns an error instead of
    // faulting the process.
    SIZE_T got = 0;
    if (!ReadProcessMemory(GetCurrentProcess(), addr, out, len, &got)) {
        return false;
    }
    return got == len;
}

template <typename T>
static bool SafeRead(const void* addr, T* out) {
    return SafeReadBytes(addr, out, sizeof(T));
}

static uint32_t Fnv1a(const uint8_t* data, size_t len) {
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < len; i++) {
        h ^= data[i];
        h *= 16777619u;
    }
    return h;
}

// ---------------------------------------------------------------------------
// Re-entrancy guard.  TLS, not thread_local: emutls may allocate on first
// access, which would re-enter the VirtualAlloc hook before the guard is set.
// ---------------------------------------------------------------------------
static DWORD g_tlsIndex = TLS_OUT_OF_INDEXES;

static bool EnterHook() {
    if (g_tlsIndex == TLS_OUT_OF_INDEXES) return true;
    if (TlsGetValue(g_tlsIndex) != nullptr) return false;
    TlsSetValue(g_tlsIndex, (LPVOID)(uintptr_t)1);
    return true;
}

static void LeaveHook() {
    if (g_tlsIndex != TLS_OUT_OF_INDEXES) TlsSetValue(g_tlsIndex, nullptr);
}

// ---------------------------------------------------------------------------
// Module range cache.  Hooks must not take the loader lock (GetModuleHandleEx
// / GetModuleFileName) on every event, so the logger thread snapshots ranges
// and hooks only read the cache under a normal critical section.
// ---------------------------------------------------------------------------
struct ModuleRange {
    uintptr_t base;
    uintptr_t end;
    char name[64];
};
static ModuleRange g_modules[192];
static int g_moduleCount = 0;
static CRITICAL_SECTION g_moduleLock;
static volatile LONG g_moduleCacheDirty = 0;

static HMODULE g_selfModule = nullptr;
static uintptr_t g_selfBase = 0;
static uintptr_t g_selfEnd = 0;

// The main module's image range (Wow.exe in the game).  Used to reject address
// samples that only look valid because a different 32-bit host happens to have
// something mapped there; see SampleWardenState.
static uintptr_t g_mainBase = 0;
static uintptr_t g_mainEnd = 0;

static bool IsOwnAddress(uintptr_t addr) {
    return g_selfBase != 0 && addr >= g_selfBase && addr < g_selfEnd;
}

// Read a module's PE headers and return its loaded image range.  A failed read
// leaves the caller's range untouched rather than guessing.
static bool ComputeImageRange(HMODULE module, uintptr_t* outBase,
                              uintptr_t* outEnd) {
    uintptr_t base = (uintptr_t)module;
    if (!base) return false;
    IMAGE_DOS_HEADER dos;
    if (!SafeRead((const void*)base, &dos)) return false;
    if (dos.e_magic != IMAGE_DOS_SIGNATURE) return false;
    if (dos.e_lfanew <= 0 || dos.e_lfanew > 0x1000) return false;
    IMAGE_NT_HEADERS nt;
    if (!SafeRead((const void*)(base + dos.e_lfanew), &nt)) return false;
    if (nt.Signature != IMAGE_NT_SIGNATURE) return false;
    if (nt.OptionalHeader.SizeOfImage == 0) return false;
    *outBase = base;
    *outEnd = base + nt.OptionalHeader.SizeOfImage;
    return true;
}

static void ComputeSelfRange() {
    if (!ComputeImageRange(g_selfModule, &g_selfBase, &g_selfEnd)) {
        g_selfBase = (uintptr_t)g_selfModule;
        g_selfEnd = g_selfBase ? g_selfBase + 0x1000 : 0;
    }
}

static void ComputeMainRange() {
    if (!ComputeImageRange(GetModuleHandleA(nullptr), &g_mainBase, &g_mainEnd)) {
        g_mainBase = 0;
        g_mainEnd = 0;
    }
}

static void RebuildModuleCache() {
    ModuleRange tmp[192];
    int n = 0;
    HANDLE snap = CreateToolhelp32Snapshot(
        TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, GetCurrentProcessId());
    if (snap != INVALID_HANDLE_VALUE) {
        MODULEENTRY32 me;
        me.dwSize = sizeof(me);
        if (Module32First(snap, &me)) {
            do {
                if (n >= 192) break;
                tmp[n].base = (uintptr_t)me.modBaseAddr;
                tmp[n].end = tmp[n].base + me.modBaseSize;
                size_t nameLen = std::strlen(me.szModule);
                if (nameLen >= sizeof(tmp[n].name)) nameLen = sizeof(tmp[n].name) - 1;
                memcpy(tmp[n].name, me.szModule, nameLen);
                tmp[n].name[nameLen] = 0;
                n++;
            } while (Module32Next(snap, &me));
        }
        CloseHandle(snap);
    }
    EnterCriticalSection(&g_moduleLock);
    if (n > 0) {
        memcpy(g_modules, tmp, sizeof(ModuleRange) * (size_t)n);
        g_moduleCount = n;
    }
    LeaveCriticalSection(&g_moduleLock);
}

static void DescribeAddress(uintptr_t addr, char* out, size_t cap) {
    if (!out || cap == 0) return;
    char name[64] = {0};
    uintptr_t base = 0;
    bool found = false;
    EnterCriticalSection(&g_moduleLock);
    for (int i = 0; i < g_moduleCount; i++) {
        if (addr >= g_modules[i].base && addr < g_modules[i].end) {
            base = g_modules[i].base;
            std::strncpy(name, g_modules[i].name, sizeof(name) - 1);
            name[sizeof(name) - 1] = 0;
            found = true;
            break;
        }
    }
    LeaveCriticalSection(&g_moduleLock);
    if (found) {
        std::snprintf(out, cap, "%s+0x%X", name, (unsigned)(addr - base));
    } else {
        std::snprintf(out, cap, "0x%08X", (unsigned)addr);
    }
}

static bool IsInAnyModule(uintptr_t addr) {
    bool found = false;
    EnterCriticalSection(&g_moduleLock);
    for (int i = 0; i < g_moduleCount; i++) {
        if (addr >= g_modules[i].base && addr < g_modules[i].end) {
            found = true;
            break;
        }
    }
    LeaveCriticalSection(&g_moduleLock);
    return found;
}

// ---------------------------------------------------------------------------
// Tracked allocations: only regions we logged are followed through
// VirtualProtect / VirtualFree, so the log stays small.
// ---------------------------------------------------------------------------
struct AllocRec {
    void* base;
    size_t size;
    DWORD protect;
};
static AllocRec g_allocs[256];
static int g_allocCount = 0;
static unsigned g_allocNext = 0;
static CRITICAL_SECTION g_allocLock;

static bool RangesOverlap(uintptr_t a, size_t as, uintptr_t b, size_t bs) {
    if (as == 0) as = 1;
    if (bs == 0) bs = 1;
    return a < b + bs && b < a + as;
}

static void TrackAlloc(void* base, size_t size, DWORD protect) {
    if (!base) return;
    EnterCriticalSection(&g_allocLock);
    for (int i = 0; i < g_allocCount; i++) {
        if (g_allocs[i].base == base) {
            g_allocs[i].size = size;
            g_allocs[i].protect = protect;
            LeaveCriticalSection(&g_allocLock);
            return;
        }
    }
    int idx;
    if (g_allocCount < 256) {
        idx = g_allocCount++;
    } else {
        idx = (int)(g_allocNext++ % 256u);
    }
    g_allocs[idx].base = base;
    g_allocs[idx].size = size;
    g_allocs[idx].protect = protect;
    LeaveCriticalSection(&g_allocLock);
}

static bool TrackedOverlaps(void* base, size_t size) {
    uintptr_t a = (uintptr_t)base;
    bool found = false;
    EnterCriticalSection(&g_allocLock);
    for (int i = 0; i < g_allocCount; i++) {
        if (RangesOverlap(a, size, (uintptr_t)g_allocs[i].base, g_allocs[i].size)) {
            found = true;
            break;
        }
    }
    LeaveCriticalSection(&g_allocLock);
    return found;
}

static void UpdateAlloc(void* base, size_t size, DWORD protect) {
    uintptr_t a = (uintptr_t)base;
    bool found = false;
    EnterCriticalSection(&g_allocLock);
    for (int i = 0; i < g_allocCount; i++) {
        if (RangesOverlap(a, size, (uintptr_t)g_allocs[i].base, g_allocs[i].size)) {
            g_allocs[i].protect = protect;
            found = true;
            break;
        }
    }
    LeaveCriticalSection(&g_allocLock);
    if (!found && IsExecProtect(protect)) TrackAlloc(base, size, protect);
}

static void UntrackAlloc(void* base, size_t size) {
    uintptr_t a = (uintptr_t)base;
    EnterCriticalSection(&g_allocLock);
    for (int i = 0; i < g_allocCount;) {
        if (RangesOverlap(a, size, (uintptr_t)g_allocs[i].base, g_allocs[i].size)) {
            g_allocs[i] = g_allocs[g_allocCount - 1];
            g_allocCount--;
        } else {
            i++;
        }
    }
    LeaveCriticalSection(&g_allocLock);
}

static int TrackedCount() {
    EnterCriticalSection(&g_allocLock);
    int n = g_allocCount;
    LeaveCriticalSection(&g_allocLock);
    return n;
}

// ---------------------------------------------------------------------------
// Counters
// ---------------------------------------------------------------------------
static volatile LONG g_statAllocs = 0;
static volatile LONG g_statExecAllocs = 0;
static volatile LONG g_statThreads = 0;
static volatile LONG g_statLoads = 0;
static volatile LONG g_statSocketErrors = 0;
static volatile LONG g_statCloses = 0;

// Defined here because LoggerThread reads them; DllMain sets g_stop.
static volatile LONG g_stop = 0;
static HANDLE g_startEvent = nullptr;

// ---------------------------------------------------------------------------
// Real-function accessors.  A hook can run on another thread during the few
// instructions after its E9 is written but before the original is published;
// wait briefly rather than calling a null pointer.
// ---------------------------------------------------------------------------
template <typename T>
static T WaitReal(T volatile* slot) {
    T p = *slot;
    if (p) return p;
    for (int i = 0; i < 2000; i++) {
        Sleep(0);
        p = *slot;
        if (p) return p;
    }
    return p;
}

static VirtualProtectFn RealVirtualProtect() {
    VirtualProtectFn p = g_realVirtualProtect;
    return p ? p : g_vpFallback;
}

// ---------------------------------------------------------------------------
// Hooks: memory / threads / module loading
// ---------------------------------------------------------------------------
static LPVOID WINAPI HookVirtualAlloc(LPVOID address, SIZE_T size, DWORD type,
                                      DWORD protect) {
    uintptr_t caller = (uintptr_t)__builtin_return_address(0);
    if (!EnterHook()) {
        VirtualAllocFn real = WaitReal(&g_realVirtualAlloc);
        return real ? real(address, size, type, protect) : nullptr;
    }
    VirtualAllocFn real = WaitReal(&g_realVirtualAlloc);
    LPVOID result = real ? real(address, size, type, protect) : nullptr;
    DWORD savedError = GetLastError();
    if (result && g_cfg.allocations) {
        bool exec = IsExecProtect(protect);
        bool large = g_cfg.largeAllocations &&
                     size >= g_cfg.largeAllocThreshold && (type & MEM_COMMIT) != 0;
        if ((exec || large) && !IsOwnAddress(caller)) {
            char where[160];
            DescribeAddress(caller, where, sizeof(where));
            if (!std::strstr(where, "version.dll")) {
                LogLine("virtualalloc: base=0x%08X size=0x%08X type=0x%08X protect=0x%08X -> 0x%08X caller=%s",
                        (unsigned)(uintptr_t)address, (unsigned)size, (unsigned)type,
                        (unsigned)protect, (unsigned)(uintptr_t)result, where);
                TrackAlloc(result, size, protect);
                InterlockedIncrement(&g_statAllocs);
                if (exec) InterlockedIncrement(&g_statExecAllocs);
            }
        }
    }
    LeaveHook();
    SetLastError(savedError);
    return result;
}

static BOOL WINAPI HookVirtualFree(LPVOID address, SIZE_T size, DWORD type) {
    uintptr_t caller = (uintptr_t)__builtin_return_address(0);
    if (!EnterHook()) {
        VirtualFreeFn real = WaitReal(&g_realVirtualFree);
        return real ? real(address, size, type) : FALSE;
    }
    bool tracked = TrackedOverlaps(address, size);
    VirtualFreeFn real = WaitReal(&g_realVirtualFree);
    BOOL ok = real ? real(address, size, type) : FALSE;
    DWORD savedError = GetLastError();
    if (ok && tracked && g_cfg.allocations && !IsOwnAddress(caller)) {
        char where[160];
        DescribeAddress(caller, where, sizeof(where));
        LogLine("virtualfree: base=0x%08X size=0x%08X type=0x%08X caller=%s",
                (unsigned)(uintptr_t)address, (unsigned)size, (unsigned)type, where);
    }
    if (ok) UntrackAlloc(address, size);
    LeaveHook();
    SetLastError(savedError);
    return ok;
}

static BOOL WINAPI HookVirtualProtect(LPVOID address, SIZE_T size,
                                      DWORD newProtect, PDWORD oldProtect) {
    uintptr_t caller = (uintptr_t)__builtin_return_address(0);
    VirtualProtectFn real = RealVirtualProtect();
    if (!EnterHook()) {
        return real ? real(address, size, newProtect, oldProtect) : FALSE;
    }
    DWORD localOld = 0;
    BOOL ok = real ? real(address, size, newProtect,
                          oldProtect ? oldProtect : &localOld)
                   : FALSE;
    DWORD savedError = GetLastError();
    DWORD oldValue = 0;
    if (ok) oldValue = oldProtect ? *oldProtect : localOld;
    if (ok && g_cfg.allocations && !IsOwnAddress(caller)) {
        bool interesting = IsExecProtect(newProtect) || IsExecProtect(oldValue) ||
                           TrackedOverlaps(address, size);
        if (interesting) {
            char where[160];
            DescribeAddress(caller, where, sizeof(where));
            if (!std::strstr(where, "version.dll")) {
                LogLine("virtualprotect: base=0x%08X size=0x%08X old=0x%08X new=0x%08X caller=%s",
                        (unsigned)(uintptr_t)address, (unsigned)size,
                        (unsigned)oldValue, (unsigned)newProtect, where);
                UpdateAlloc(address, size, newProtect);
            }
        }
    }
    LeaveHook();
    SetLastError(savedError);
    return ok;
}

static HANDLE WINAPI HookCreateThread(LPSECURITY_ATTRIBUTES sa, SIZE_T stackSize,
                                      LPTHREAD_START_ROUTINE start,
                                      LPVOID parameter, DWORD flags, LPDWORD threadId) {
    uintptr_t caller = (uintptr_t)__builtin_return_address(0);
    if (!EnterHook()) {
        CreateThreadFn real = WaitReal(&g_realCreateThread);
        return real ? real(sa, stackSize, start, parameter, flags, threadId) : nullptr;
    }
    CreateThreadFn real = WaitReal(&g_realCreateThread);
    HANDLE h = real ? real(sa, stackSize, start, parameter, flags, threadId) : nullptr;
    DWORD savedError = GetLastError();
    if (g_cfg.threads && !IsOwnAddress(caller)) {
        char where[160];
        char startWhere[160];
        DescribeAddress(caller, where, sizeof(where));
        DescribeAddress((uintptr_t)start, startWhere, sizeof(startWhere));
        LogLine("createthread: start=0x%08X (%s) param=0x%08X flags=0x%08X handle=0x%08X caller=%s",
                (unsigned)(uintptr_t)start, startWhere, (unsigned)(uintptr_t)parameter,
                (unsigned)flags, (unsigned)(uintptr_t)h, where);
        InterlockedIncrement(&g_statThreads);
    }
    LeaveHook();
    SetLastError(savedError);
    return h;
}

static HMODULE WINAPI HookLoadLibraryA(LPCSTR name) {
    uintptr_t caller = (uintptr_t)__builtin_return_address(0);
    char local[260];
    if (name) {
        std::strncpy(local, name, sizeof(local) - 1);
        local[sizeof(local) - 1] = 0;
    } else {
        local[0] = 0;
    }
    if (!EnterHook()) {
        LoadLibraryAFn real = WaitReal(&g_realLoadLibraryA);
        return real ? real(name) : nullptr;
    }
    LoadLibraryAFn real = WaitReal(&g_realLoadLibraryA);
    HMODULE h = real ? real(name) : nullptr;
    DWORD savedError = GetLastError();
    if (g_cfg.moduleLoads && !IsOwnAddress(caller)) {
        char where[160];
        DescribeAddress(caller, where, sizeof(where));
        LogLine("loadlibraryA: \"%s\" -> 0x%08X caller=%s",
                local[0] ? local : "(null)", (unsigned)(uintptr_t)h, where);
        InterlockedIncrement(&g_statLoads);
        InterlockedExchange(&g_moduleCacheDirty, 1);
    }
    LeaveHook();
    SetLastError(savedError);
    return h;
}

static HMODULE WINAPI HookLoadLibraryW(LPCWSTR name) {
    uintptr_t caller = (uintptr_t)__builtin_return_address(0);
    char local[260];
    local[0] = 0;
    if (name) {
        WideCharToMultiByte(CP_ACP, 0, name, -1, local, sizeof(local), nullptr, nullptr);
        local[sizeof(local) - 1] = 0;
    }
    if (!EnterHook()) {
        LoadLibraryWFn real = WaitReal(&g_realLoadLibraryW);
        return real ? real(name) : nullptr;
    }
    LoadLibraryWFn real = WaitReal(&g_realLoadLibraryW);
    HMODULE h = real ? real(name) : nullptr;
    DWORD savedError = GetLastError();
    if (g_cfg.moduleLoads && !IsOwnAddress(caller)) {
        char where[160];
        DescribeAddress(caller, where, sizeof(where));
        LogLine("loadlibraryW: \"%s\" -> 0x%08X caller=%s",
                local[0] ? local : "(null)", (unsigned)(uintptr_t)h, where);
        InterlockedIncrement(&g_statLoads);
        InterlockedExchange(&g_moduleCacheDirty, 1);
    }
    LeaveHook();
    SetLastError(savedError);
    return h;
}

static bool IsInterestingProc(const char* name) {
    static const char* const names[] = {
        "VirtualAlloc", "VirtualAllocEx", "VirtualProtect", "VirtualProtectEx",
        "VirtualFree", "CreateThread", "CreateRemoteThread", "CreateRemoteThreadEx",
        "LoadLibraryA", "LoadLibraryW", "GetProcAddress",
        "IsDebuggerPresent", "CheckRemoteDebuggerPresent",
        "NtAllocateVirtualMemory", "NtProtectVirtualMemory", "NtCreateThreadEx",
        "NtWriteVirtualMemory", "WriteProcessMemory", "ReadProcessMemory",
        "SetWindowsHookExA", "SetWindowsHookExW",
        "OutputDebugStringA", "OutputDebugStringW", "TerminateProcess",
        "RtlAddVectoredExceptionHandler"
    };
    for (const char* candidate : names) {
        if (std::strcmp(name, candidate) == 0) return true;
    }
    return false;
}

static volatile LONG g_statGetProcLines = 0;

static FARPROC WINAPI HookGetProcAddress(HMODULE module, LPCSTR name) {
    uintptr_t caller = (uintptr_t)__builtin_return_address(0);
    char procName[64];
    bool ordinal = name && ((uintptr_t)name >> 16) == 0;
    if (ordinal) {
        std::snprintf(procName, sizeof(procName), "#%u", (unsigned)(uintptr_t)name);
    } else if (name) {
        std::strncpy(procName, name, sizeof(procName) - 1);
        procName[sizeof(procName) - 1] = 0;
    } else {
        std::strncpy(procName, "(null)", sizeof(procName) - 1);
    }

    if (!EnterHook()) {
        GetProcAddressFn real = WaitReal(&g_realGetProcAddress);
        return real ? real(module, name) : nullptr;
    }
    GetProcAddressFn real = WaitReal(&g_realGetProcAddress);
    FARPROC result = real ? real(module, name) : nullptr;
    DWORD savedError = GetLastError();
    if (g_cfg.moduleLoads && !IsOwnAddress(caller)) {
        bool nonModuleCaller = !IsInAnyModule(caller);
        if (nonModuleCaller || (!ordinal && IsInterestingProc(procName))) {
            LONG line = InterlockedIncrement(&g_statGetProcLines);
            if (line <= 200) {
                char where[160];
                char target[160];
                DescribeAddress(caller, where, sizeof(where));
                if (module) {
                    DescribeAddress((uintptr_t)module, target, sizeof(target));
                } else {
                    std::strncpy(target, "(null)", sizeof(target) - 1);
                    target[sizeof(target) - 1] = 0;
                }
                LogLine("getprocaddress: %s!%s -> 0x%08X caller=%s%s",
                        target, procName, (unsigned)(uintptr_t)result, where,
                        nonModuleCaller ? " [non-module caller]" : "");
                if (line == 200) {
                    LogLine("getprocaddress: 200 lines logged; further events "
                            "are counted only");
                }
            }
        }
    }
    LeaveHook();
    SetLastError(savedError);
    return result;
}

// ---------------------------------------------------------------------------
// Hooks: socket layer.  Metadata only; no payload is recorded.
// ---------------------------------------------------------------------------

// Non-blocking sockets fail with these on almost every poll; logging them
// would bury the disconnect evidence under thousands of lines.
static bool IsNormalSocketWait(int err) {
    return err == WSAEWOULDBLOCK || err == WSA_IO_PENDING ||
           err == WSA_IO_INCOMPLETE;
}

static int WSAAPI HookRecv(SOCKET s, char* buf, int len, int flags) {
    uintptr_t caller = (uintptr_t)__builtin_return_address(0);
    if (!EnterHook()) {
        RecvFn real = WaitReal(&g_realRecv);
        return real ? real(s, buf, len, flags) : SOCKET_ERROR;
    }
    RecvFn real = WaitReal(&g_realRecv);
    int result = real ? real(s, buf, len, flags) : SOCKET_ERROR;
    int err = result == SOCKET_ERROR ? WSAGetLastError() : 0;
    bool closed = result == 0 && len > 0;
    if ((closed ||
         (result == SOCKET_ERROR && !IsNormalSocketWait(err))) &&
        g_cfg.sockets) {
        char where[160];
        DescribeAddress(caller, where, sizeof(where));
        LogLine("recv: socket=0x%X ret=%d err=%d caller=%s",
                (unsigned)s, result, err, where);
        InterlockedIncrement(&g_statSocketErrors);
    }
    LeaveHook();
    if (result == SOCKET_ERROR) WSASetLastError(err);
    return result;
}

static int WSAAPI HookSend(SOCKET s, const char* buf, int len, int flags) {
    uintptr_t caller = (uintptr_t)__builtin_return_address(0);
    if (!EnterHook()) {
        SendFn real = WaitReal(&g_realSend);
        return real ? real(s, buf, len, flags) : SOCKET_ERROR;
    }
    SendFn real = WaitReal(&g_realSend);
    int result = real ? real(s, buf, len, flags) : SOCKET_ERROR;
    int err = result == SOCKET_ERROR ? WSAGetLastError() : 0;
    if (result == SOCKET_ERROR && !IsNormalSocketWait(err) && g_cfg.sockets) {
        char where[160];
        DescribeAddress(caller, where, sizeof(where));
        LogLine("send: socket=0x%X ret=%d err=%d caller=%s",
                (unsigned)s, result, err, where);
        InterlockedIncrement(&g_statSocketErrors);
    }
    LeaveHook();
    if (result == SOCKET_ERROR) WSASetLastError(err);
    return result;
}

static int WSAAPI HookWSARecv(SOCKET s, LPWSABUF buffers, DWORD bufferCount,
                              LPDWORD bytesReceived, LPDWORD flags,
                              LPWSAOVERLAPPED overlapped,
                              LPWSAOVERLAPPED_COMPLETION_ROUTINE completion) {
    uintptr_t caller = (uintptr_t)__builtin_return_address(0);
    if (!EnterHook()) {
        WSARecvFn real = WaitReal(&g_realWSARecv);
        return real ? real(s, buffers, bufferCount, bytesReceived, flags,
                           overlapped, completion)
                    : SOCKET_ERROR;
    }
    WSARecvFn real = WaitReal(&g_realWSARecv);
    int result = real ? real(s, buffers, bufferCount, bytesReceived, flags,
                             overlapped, completion)
                      : SOCKET_ERROR;
    int err = result == SOCKET_ERROR ? WSAGetLastError() : 0;
    DWORD got = bytesReceived ? *bytesReceived : 0;
    bool closed = result == 0 && got == 0 && overlapped == nullptr;
    bool failed = result == SOCKET_ERROR && !IsNormalSocketWait(err);
    if ((closed || failed) && g_cfg.sockets) {
        char where[160];
        DescribeAddress(caller, where, sizeof(where));
        LogLine("wsarecv: socket=0x%X ret=%d err=%d bytes=%lu ov=%d caller=%s",
                (unsigned)s, result, err, (unsigned long)got,
                overlapped ? 1 : 0, where);
        InterlockedIncrement(&g_statSocketErrors);
    }
    LeaveHook();
    if (result == SOCKET_ERROR) WSASetLastError(err);
    return result;
}

static int WSAAPI HookWSASend(SOCKET s, LPWSABUF buffers, DWORD bufferCount,
                              LPDWORD bytesSent, DWORD flags,
                              LPWSAOVERLAPPED overlapped,
                              LPWSAOVERLAPPED_COMPLETION_ROUTINE completion) {
    uintptr_t caller = (uintptr_t)__builtin_return_address(0);
    if (!EnterHook()) {
        WSASendFn real = WaitReal(&g_realWSASend);
        return real ? real(s, buffers, bufferCount, bytesSent, flags,
                           overlapped, completion)
                    : SOCKET_ERROR;
    }
    WSASendFn real = WaitReal(&g_realWSASend);
    int result = real ? real(s, buffers, bufferCount, bytesSent, flags,
                             overlapped, completion)
                      : SOCKET_ERROR;
    int err = result == SOCKET_ERROR ? WSAGetLastError() : 0;
    if (result == SOCKET_ERROR && !IsNormalSocketWait(err) && g_cfg.sockets) {
        char where[160];
        DescribeAddress(caller, where, sizeof(where));
        LogLine("wsasend: socket=0x%X ret=%d err=%d ov=%d caller=%s",
                (unsigned)s, result, err, overlapped ? 1 : 0, where);
        InterlockedIncrement(&g_statSocketErrors);
    }
    LeaveHook();
    if (result == SOCKET_ERROR) WSASetLastError(err);
    return result;
}

static BOOL WSAAPI HookWSAGetOverlappedResult(SOCKET s, LPWSAOVERLAPPED overlapped,
                                              LPDWORD bytesTransferred, BOOL wait,
                                              LPDWORD flags) {
    uintptr_t caller = (uintptr_t)__builtin_return_address(0);
    if (!EnterHook()) {
        WSAGetOverlappedResultFn real = WaitReal(&g_realWSAGetOverlappedResult);
        return real ? real(s, overlapped, bytesTransferred, wait, flags) : FALSE;
    }
    WSAGetOverlappedResultFn real = WaitReal(&g_realWSAGetOverlappedResult);
    BOOL result = real ? real(s, overlapped, bytesTransferred, wait, flags) : FALSE;
    int err = result ? 0 : WSAGetLastError();
    DWORD got = bytesTransferred ? *bytesTransferred : 0;
    bool normalWait = !result && IsNormalSocketWait(err);
    if ((!result || got == 0) && !normalWait && g_cfg.sockets) {
        char where[160];
        DescribeAddress(caller, where, sizeof(where));
        LogLine("overlapped-result: socket=0x%X ret=%d err=%d bytes=%lu wait=%d flags=0x%X caller=%s",
                (unsigned)s, (int)result, err, (unsigned long)got, (int)wait,
                flags ? (unsigned)*flags : 0u, where);
        InterlockedIncrement(&g_statSocketErrors);
    }
    LeaveHook();
    if (!result) WSASetLastError(err);
    return result;
}

static int WSAAPI HookClosesocket(SOCKET s) {
    uintptr_t caller = (uintptr_t)__builtin_return_address(0);
    if (!EnterHook()) {
        ClosesocketFn real = WaitReal(&g_realClosesocket);
        return real ? real(s) : SOCKET_ERROR;
    }
    ClosesocketFn real = WaitReal(&g_realClosesocket);
    int result = real ? real(s) : SOCKET_ERROR;
    int err = result == SOCKET_ERROR ? WSAGetLastError() : 0;
    if (g_cfg.sockets) {
        char where[160];
        DescribeAddress(caller, where, sizeof(where));
        LogLine("closesocket: socket=0x%X ret=%d err=%d caller=%s",
                (unsigned)s, result, err, where);
        InterlockedIncrement(&g_statCloses);
    }
    LeaveHook();
    if (result == SOCKET_ERROR) WSASetLastError(err);
    return result;
}

// ---------------------------------------------------------------------------
// Freeze watchdog (main-thread stall detection)
//
// The client pumps its message loop through user32!PeekMessageA(NULL, ...) on
// the main thread.  Hooking that entry gives a per-pump timestamp with almost
// no cost.  A separate watchdog thread notices when the timestamp stops
// advancing for longer than FreezeThresholdMs, suspends the main thread for a
// few microseconds to read EIP/ESP/EBP and a stack snapshot, and logs
// symbolized return-address candidates.  The capture runs with the thread
// suspended but does no locking and no logging until after ResumeThread, so a
// thread stuck inside a hook that holds a lock cannot deadlock the watchdog.
// ---------------------------------------------------------------------------
static bool IsExecutableAddress(uintptr_t addr) {
    MEMORY_BASIC_INFORMATION mbi;
    if (VirtualQuery((LPCVOID)addr, &mbi, sizeof(mbi)) != sizeof(mbi)) return false;
    if (mbi.State != MEM_COMMIT) return false;
    if (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) return false;
    switch (mbi.Protect & 0xFF) {
        case PAGE_EXECUTE:
        case PAGE_EXECUTE_READ:
        case PAGE_EXECUTE_READWRITE:
        case PAGE_EXECUTE_WRITECOPY:
            return true;
        default:
            return false;
    }
}

static BOOL WINAPI HookPeekMessageA(LPMSG msg, HWND hwnd, UINT minMsg,
                                    UINT maxMsg, UINT removeMsg) {
    PeekMessageAFn real = WaitReal(&g_realPeekMessageA);
    if (!real) return FALSE;
    if (hwnd == nullptr && g_cfg.freezeTrace) {
        const DWORD tid = GetCurrentThreadId();
        LONG owner = InterlockedCompareExchange(&g_pumpThreadId, 0, 0);
        if (owner == 0) {
            owner = InterlockedCompareExchange(&g_pumpThreadId, (LONG)tid, 0);
        }
        if (owner == (LONG)tid) {
            InterlockedExchange64(&g_pumpTick64, (LONG64)GetTickCount64());
            InterlockedIncrement(&g_pumpCount);
        }
    }
    return real(msg, hwnd, minMsg, maxMsg, removeMsg);
}

struct FreezeSample {
    bool ok;
    DWORD error;
    DWORD eip;
    DWORD esp;
    DWORD ebp;
    DWORD chain[24];
    int chainCount;
    BYTE stack[32768];
    SIZE_T stackLen;
};
static FreezeSample g_freezeSample;

// Runs with `tid` suspended: only RPM/VirtualQuery-free reads, no locks.
static bool CaptureFreezeSample(DWORD tid, FreezeSample* s) {
    s->ok = false;
    s->error = 0;
    s->chainCount = 0;
    s->stackLen = 0;
    HANDLE th = OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT |
                               THREAD_QUERY_INFORMATION,
                           FALSE, tid);
    if (!th) {
        s->error = GetLastError();
        return false;
    }
    if (SuspendThread(th) == (DWORD)-1) {
        s->error = GetLastError();
        CloseHandle(th);
        return false;
    }
    CONTEXT ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.ContextFlags = CONTEXT_CONTROL;
    BOOL ctxOk = GetThreadContext(th, &ctx);
    if (ctxOk) {
        s->eip = (DWORD)ctx.Eip;
        s->esp = (DWORD)ctx.Esp;
        s->ebp = (DWORD)ctx.Ebp;
        // EBP chain walk.  ReadProcessMemory, not memcpy: the next frame can
        // be outside the stack or torn down while we inspect it.
        DWORD ebp = (DWORD)ctx.Ebp;
        const DWORD stackLow = (DWORD)ctx.Esp;
        const DWORD stackHigh = stackLow + 0x100000u;  // 1 MB sanity window
        for (int i = 0; i < 24; i++) {
            if (ebp == 0 || ebp < stackLow || ebp > stackHigh - 8) break;
            DWORD frame[2] = {0, 0};
            SIZE_T got = 0;
            if (!ReadProcessMemory(GetCurrentProcess(), (const void*)(uintptr_t)ebp,
                                   frame, sizeof(frame), &got) ||
                got != sizeof(frame)) {
                break;
            }
            const DWORD next = frame[0];
            const DWORD ret = frame[1];
            if (ret >= 0x10000u) s->chain[s->chainCount++] = ret;
            if (next <= ebp || next > stackHigh - 8) break;
            ebp = next;
        }
        DWORD bytes = g_cfg.freezeStackBytes;
        if (bytes > sizeof(s->stack)) bytes = sizeof(s->stack);
        if (bytes && s->esp >= 0x10000u) {
            // Clamp to the readable region that contains ESP: reading past the
            // top of the stack (uncommitted guard page) makes RPM fail as a
            // whole, which left the raw stack scan empty on some runs.
            MEMORY_BASIC_INFORMATION mbi;
            if (VirtualQuery((LPCVOID)(uintptr_t)s->esp, &mbi, sizeof(mbi)) ==
                    sizeof(mbi) &&
                mbi.State == MEM_COMMIT && IsReadableProtect(mbi.Protect)) {
                uintptr_t regionEnd = (uintptr_t)mbi.BaseAddress + mbi.RegionSize;
                if (regionEnd > s->esp) {
                    size_t avail = (size_t)(regionEnd - s->esp);
                    if (bytes > avail) bytes = (DWORD)avail;
                }
            }
            SIZE_T got = 0;
            if (bytes && ReadProcessMemory(GetCurrentProcess(),
                                           (const void*)(uintptr_t)s->esp,
                                           s->stack, bytes, &got)) {
                s->stackLen = got & ~(SIZE_T)3u;
            }
        }
    } else {
        s->error = GetLastError();
    }
    ResumeThread(th);
    CloseHandle(th);
    s->ok = ctxOk != FALSE;
    return s->ok;
}

static void LogFreezeSample(int index, const FreezeSample* s) {
    if (!s->ok) {
        LogLine("freeze: sample %d unavailable (err %lu)",
                index, (unsigned long)s->error);
        return;
    }
    char text[80];
    DescribeAddress(s->eip, text, sizeof(text));
    LogLine("freeze: sample %d eip=%s esp=0x%08X ebp=0x%08X",
            index, text, (unsigned)s->esp, (unsigned)s->ebp);

    char line[900];
    int used = std::snprintf(line, sizeof(line), "freeze:   chain");
    int shown = 0;
    for (int i = 0; i < s->chainCount && shown < 12; i++) {
        uintptr_t addr = s->chain[i];
        if (!IsInAnyModule(addr) || !IsExecutableAddress(addr)) continue;
        DescribeAddress(addr, text, sizeof(text));
        int n = std::snprintf(line + used, sizeof(line) - (size_t)used,
                              " %s", text);
        if (n <= 0 || (size_t)(used + n) >= sizeof(line)) break;
        used += n;
        shown++;
    }
    if (shown == 0) {
        std::snprintf(line + used, sizeof(line) - (size_t)used,
                      " (none)");
    }
    LogLine("%s", line);

    // Raw stack scan for module executable return-address candidates.
    // Stack order (innermost first), deduplicated.
    char scanLine[900];
    int scanUsed = std::snprintf(scanLine, sizeof(scanLine), "freeze:   stack");
    uintptr_t seen[16] = {0};
    int scanShown = 0;
    for (SIZE_T off = 0; off + 4 <= s->stackLen && scanShown < 16; off += 4) {
        DWORD val;
        memcpy(&val, s->stack + off, sizeof(val));
        uintptr_t addr = val;
        if (addr < 0x10000u) continue;
        if (!IsInAnyModule(addr)) continue;
        bool dup = false;
        for (int k = 0; k < scanShown; k++) {
            if (seen[k] == addr) {
                dup = true;
                break;
            }
        }
        if (dup) continue;
        if (!IsExecutableAddress(addr)) continue;
        seen[scanShown] = addr;
        DescribeAddress(addr, text, sizeof(text));
        int n = std::snprintf(scanLine + scanUsed,
                              sizeof(scanLine) - (size_t)scanUsed,
                              " %s", text);
        if (n <= 0 || (size_t)(scanUsed + n) >= sizeof(scanLine)) break;
        scanUsed += n;
        scanShown++;
    }
    if (scanShown == 0) {
        std::snprintf(scanLine + scanUsed,
                      sizeof(scanLine) - (size_t)scanUsed, " (none)");
    }
    LogLine("%s", scanLine);
}

static DWORD WINAPI FreezeWatchThread(LPVOID) {
    WaitForSingleObject(g_startEvent, INFINITE);
    bool inFreeze = false;
    ULONGLONG freezeStart = 0;
    ULONGLONG lastSample = 0;
    int samples = 0;
    while (InterlockedCompareExchange(&g_stop, 0, 0) == 0) {
        const DWORD tid = (DWORD)InterlockedCompareExchange(&g_pumpThreadId, 0, 0);
        if (tid == 0) {
            Sleep(5);
            continue;
        }
        const ULONGLONG now = GetTickCount64();
        const ULONGLONG pump =
            (ULONGLONG)InterlockedCompareExchange64(&g_pumpTick64, 0, 0);
        if (pump == 0 || now < pump) {
            Sleep(5);
            continue;
        }
        const ULONGLONG gap = now - pump;
        const ULONGLONG threshold = g_cfg.freezeThresholdMs;
        if (!inFreeze && gap >= threshold) {
            inFreeze = true;
            freezeStart = pump;
            samples = 0;
            lastSample = 0;
            LogLine("freeze: begin thread=%lu age=%llums threshold=%llums",
                    (unsigned long)tid, gap, threshold);
        }
        if (inFreeze) {
            if (samples < (int)g_cfg.freezeMaxSamples &&
                (samples == 0 || now - lastSample >= 150)) {
                CaptureFreezeSample(tid, &g_freezeSample);
                LogFreezeSample(samples, &g_freezeSample);
                samples++;
                lastSample = now;
            }
            if (pump > freezeStart) {
                LogLine("freeze: end dur=%llums samples=%d",
                        pump - freezeStart, samples);
                inFreeze = false;
            }
        }
        Sleep(3);
    }
    return 0;
}

// ---------------------------------------------------------------------------
// Async file-read wait tracing (optional, WoW.exe only)
//
// AsyncFileReadWait (0x004BA060) is the game's synchronous wait for an async
// MPQ/file read; AsyncFileReadWaitAll (0x004BAE10) waits for a batch.  Both
// loop on Sleep(1).  Hooking them measures how long the main thread actually
// waits and logs the request path (request->field0->+0x10 or +0x0c is the
// path string used by 0x00421850 when AsyncFileReadWait formats its own
// message).  Off by default; only installed when LogAsyncReads=1 and the
// addresses lie inside the main image.
// ---------------------------------------------------------------------------
static const uintptr_t kAsyncFileReadWaitAddr = 0x004BA060;
static const uintptr_t kAsyncFileReadWaitAllAddr = 0x004BAE10;

typedef uint32_t (__cdecl* AsyncFileReadWaitFn)(void* self);
typedef uint32_t (__cdecl* AsyncFileReadWaitAllFn)(void);

static AsyncFileReadWaitFn volatile g_realAsyncFileReadWait = nullptr;
static AsyncFileReadWaitAllFn volatile g_realAsyncFileReadWaitAll = nullptr;

static double QpcElapsedMs(const LARGE_INTEGER* start, const LARGE_INTEGER* freq) {
    LARGE_INTEGER now;
    QueryPerformanceCounter(&now);
    if (freq->QuadPart <= 0) return 0.0;
    return (double)(now.QuadPart - start->QuadPart) * 1000.0 /
           (double)freq->QuadPart;
}

static void ReadAsyncPathSafe(void* self, char* out, size_t cap) {
    if (!out || cap == 0) return;
    out[0] = 0;
    if (!self) return;
    uint32_t req = 0;
    if (!SafeRead((const uint8_t*)self, &req) || req < 0x10000u) return;
    uint32_t p10 = 0, p0c = 0;
    if (!SafeRead((const uint8_t*)(uintptr_t)req + 0x10, &p10)) p10 = 0;
    if (!SafeRead((const uint8_t*)(uintptr_t)req + 0x0c, &p0c)) p0c = 0;
    uintptr_t strAddr = (uintptr_t)(p10 ? p10 : p0c);
    if (strAddr < 0x10000u) return;
    MEMORY_BASIC_INFORMATION mbi;
    if (VirtualQuery((LPCVOID)strAddr, &mbi, sizeof(mbi)) != sizeof(mbi)) return;
    if (mbi.State != MEM_COMMIT || !IsReadableProtect(mbi.Protect)) return;
    uintptr_t regionEnd = (uintptr_t)mbi.BaseAddress + mbi.RegionSize;
    if (regionEnd <= strAddr) return;
    size_t avail = (size_t)(regionEnd - strAddr);
    char buf[240];
    size_t want = avail < sizeof(buf) - 1 ? avail : sizeof(buf) - 1;
    if (want == 0) return;
    SIZE_T got = 0;
    if (!ReadProcessMemory(GetCurrentProcess(), (const void*)strAddr, buf, want,
                           &got) || got == 0) {
        return;
    }
    buf[got] = 0;
    size_t n = 0;
    while (n < got && buf[n] && n + 1 < cap) {
        unsigned char c = (unsigned char)buf[n];
        out[n++] = (c >= 0x20 && c <= 0x7e) ? (char)c : '?';
    }
    out[n] = 0;
}

static uint32_t __cdecl HookAsyncFileReadWait(void* self) {
    AsyncFileReadWaitFn real = WaitReal(&g_realAsyncFileReadWait);
    if (!real) return 0;
    char path[240];
    ReadAsyncPathSafe(self, path, sizeof(path));
    LARGE_INTEGER freq, start;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&start);
    uint32_t result = real(self);
    double ms = QpcElapsedMs(&start, &freq);
    if (ms >= (double)g_cfg.asyncReadThresholdMs) {
        LogLine("async: AsyncFileReadWait %.1fms path=\"%s\"",
                ms, path[0] ? path : "?");
    }
    return result;
}

static uint32_t __cdecl HookAsyncFileReadWaitAll(void) {
    AsyncFileReadWaitAllFn real = WaitReal(&g_realAsyncFileReadWaitAll);
    if (!real) return 0;
    LARGE_INTEGER freq, start;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&start);
    uint32_t result = real();
    double ms = QpcElapsedMs(&start, &freq);
    if (ms >= (double)g_cfg.asyncReadThresholdMs) {
        LogLine("async: AsyncFileReadWaitAll %.1fms", ms);
    }
    return result;
}

// ---------------------------------------------------------------------------
// Hook installation
// ---------------------------------------------------------------------------
static bool InstallGameHook(uintptr_t target, const char* name,
                            const uint8_t* expected, size_t expectedLen,
                            void* hookFn, void** originalOut) {
    uint8_t head[12];
    if (!SafeReadBytes((const void*)target, head, sizeof(head))) {
        LogLine("hook: %s @0x%08X head unreadable", name, (unsigned)target);
        return false;
    }
    size_t len = DetourPrologueLen(head, sizeof(head));
    if (len == 0) {
        LogLine("hook: %s @0x%08X unrecognized prologue "
                "%02X %02X %02X %02X %02X %02X %02X %02X; skipping",
                name, (unsigned)target,
                head[0], head[1], head[2], head[3],
                head[4], head[5], head[6], head[7]);
        return false;
    }
    if (head[0] != 0xE9 && memcmp(head, expected, expectedLen) != 0) {
        LogLine("hook: %s @0x%08X unexpected prologue; skipping",
                name, (unsigned)target);
        return false;
    }
    void* original = nullptr;
    bool chained = false;
    if (!InstallDetour(target, head, len, hookFn, &original, &chained)) {
        LogLine("hook: %s @0x%08X install failed", name, (unsigned)target);
        return false;
    }
    *originalOut = original;
    LogLine("hook: %s @0x%08X installed%s (%u-byte prologue)",
            name, (unsigned)target, chained ? " (chained)" : "",
            (unsigned)len);
    return true;
}

static bool InstallLiveHook(HMODULE module, const char* moduleName, const char* name,
                            void* hookFn, void** originalOut) {
    uintptr_t target = (uintptr_t)GetProcAddress(module, name);
    if (!target) {
        LogLine("hook: %s!%s not found", moduleName, name);
        return false;
    }
    uint8_t head[12];
    if (!SafeReadBytes((const void*)target, head, sizeof(head))) {
        LogLine("hook: %s!%s @0x%08X head unreadable", moduleName, name,
                (unsigned)target);
        return false;
    }
    size_t len = DetourPrologueLen(head, sizeof(head));
    if (len == 0) {
        LogLine("hook: %s!%s @0x%08X unrecognized prologue "
                "%02X %02X %02X %02X %02X %02X %02X %02X; skipping",
                moduleName, name, (unsigned)target,
                head[0], head[1], head[2], head[3],
                head[4], head[5], head[6], head[7]);
        return false;
    }
    void* original = nullptr;
    bool chained = false;
    if (!InstallDetour(target, head, len, hookFn, &original, &chained)) {
        LogLine("hook: %s!%s @0x%08X install failed", moduleName, name,
                (unsigned)target);
        return false;
    }
    *originalOut = original;  // publish before logging (other threads may call)
    if (chained) {
        LogLine("hook: %s!%s @0x%08X installed (chained -> 0x%08X)",
                moduleName, name, (unsigned)target,
                (unsigned)(uintptr_t)original);
    } else {
        LogLine("hook: %s!%s @0x%08X installed (%u-byte prologue)",
                moduleName, name, (unsigned)target, (unsigned)len);
    }
    return true;
}

static void InstallHooks() {
    HMODULE kernel32 = GetModuleHandleA("kernel32.dll");
    if (!kernel32) {
        LogLine("hooks: kernel32.dll not found; nothing installed");
        return;
    }

    // Resolve a callable original for VirtualProtect before patching it.
    // InstallDetour restores the page protection after writing the E9, which
    // re-enters HookVirtualProtect; the trampoline is not assigned yet.
    HMODULE kernelbase = GetModuleHandleA("kernelbase.dll");
    if (kernelbase) {
        FARPROC resolved = GetProcAddress(kernelbase, "VirtualProtect");
        memcpy(&g_vpFallback, &resolved, sizeof(g_vpFallback));
    }
    uintptr_t vpTarget = (uintptr_t)GetProcAddress(kernel32, "VirtualProtect");
    if (!g_vpFallback && vpTarget) {
        // Bare forwarder stub: FF 25 <slot>.
        uint8_t stub[8];
        if (SafeReadBytes((const void*)vpTarget, stub, sizeof(stub)) &&
            stub[0] == 0xFF && stub[1] == 0x25) {
            uint32_t slot = *(uint32_t*)(stub + 2);
            VirtualProtectFn slotValue = nullptr;
            if (SafeReadBytes((const void*)slot, &slotValue, sizeof(slotValue))) {
                g_vpFallback = slotValue;
            }
        }
    }

    int installed = 0;
    if (InstallLiveHook(kernel32, "kernel32", "VirtualAlloc",
                        (void*)HookVirtualAlloc, (void**)&g_realVirtualAlloc)) {
        installed++;
    }
    if (InstallLiveHook(kernel32, "kernel32", "VirtualFree",
                        (void*)HookVirtualFree, (void**)&g_realVirtualFree)) {
        installed++;
    }
    if (g_vpFallback && g_vpFallback != (VirtualProtectFn)vpTarget) {
        if (InstallLiveHook(kernel32, "kernel32", "VirtualProtect",
                            (void*)HookVirtualProtect,
                            (void**)&g_realVirtualProtect)) {
            installed++;
        }
    } else {
        LogLine("hook: kernel32!VirtualProtect skipped "
                "(no separate original available during install)");
    }
    if (InstallLiveHook(kernel32, "kernel32", "CreateThread",
                        (void*)HookCreateThread, (void**)&g_realCreateThread)) {
        installed++;
    }
    if (InstallLiveHook(kernel32, "kernel32", "LoadLibraryA",
                        (void*)HookLoadLibraryA, (void**)&g_realLoadLibraryA)) {
        installed++;
    }
    if (InstallLiveHook(kernel32, "kernel32", "LoadLibraryW",
                        (void*)HookLoadLibraryW, (void**)&g_realLoadLibraryW)) {
        installed++;
    }
    if (InstallLiveHook(kernel32, "kernel32", "GetProcAddress",
                        (void*)HookGetProcAddress, (void**)&g_realGetProcAddress)) {
        installed++;
    }

    HMODULE ws2 = GetModuleHandleA("ws2_32.dll");
    if (ws2) {
        if (InstallLiveHook(ws2, "ws2_32", "recv", (void*)HookRecv,
                            (void**)&g_realRecv)) installed++;
        if (InstallLiveHook(ws2, "ws2_32", "send", (void*)HookSend,
                            (void**)&g_realSend)) installed++;
        if (InstallLiveHook(ws2, "ws2_32", "WSARecv", (void*)HookWSARecv,
                            (void**)&g_realWSARecv)) installed++;
        if (InstallLiveHook(ws2, "ws2_32", "WSASend", (void*)HookWSASend,
                            (void**)&g_realWSASend)) installed++;
        if (InstallLiveHook(ws2, "ws2_32", "WSAGetOverlappedResult",
                            (void*)HookWSAGetOverlappedResult,
                            (void**)&g_realWSAGetOverlappedResult)) installed++;
        if (InstallLiveHook(ws2, "ws2_32", "closesocket", (void*)HookClosesocket,
                            (void**)&g_realClosesocket)) installed++;
    } else {
        LogLine("hooks: ws2_32.dll not loaded; socket hooks skipped");
    }
    if (g_cfg.freezeTrace) {
        HMODULE user32 = GetModuleHandleA("user32.dll");
        if (user32) {
            if (InstallLiveHook(user32, "user32", "PeekMessageA",
                                (void*)HookPeekMessageA,
                                (void**)&g_realPeekMessageA)) {
                installed++;
            }
        } else {
            LogLine("hook: user32.dll not loaded; freeze watchdog has no pump hook");
        }
    }
    if (g_cfg.asyncReads) {
        const bool inMain =
            g_mainBase != 0 &&
            kAsyncFileReadWaitAddr >= g_mainBase &&
            kAsyncFileReadWaitAllAddr + 16 <= g_mainEnd;
        if (!inMain) {
            LogLine("hook: async read hooks skipped (not in main image)");
        } else {
            static const uint8_t expectedWait[] = {
                0x55, 0x8B, 0xEC, 0x81, 0xEC, 0x00, 0x01, 0x00, 0x00};
            static const uint8_t expectedAll[] = {
                0x55, 0x8B, 0xEC, 0x83, 0xEC, 0x08};
            if (InstallGameHook(kAsyncFileReadWaitAddr, "AsyncFileReadWait",
                                expectedWait, sizeof(expectedWait),
                                (void*)HookAsyncFileReadWait,
                                (void**)&g_realAsyncFileReadWait)) {
                installed++;
            }
            if (InstallGameHook(kAsyncFileReadWaitAllAddr, "AsyncFileReadWaitAll",
                                expectedAll, sizeof(expectedAll),
                                (void*)HookAsyncFileReadWaitAll,
                                (void**)&g_realAsyncFileReadWaitAll)) {
                installed++;
            }
        }
    }
    LogLine("hooks: %d installed", installed);
}

// ---------------------------------------------------------------------------
// Warden host state sampling
//
// The supported 32-bit 3.3.5a executables (build 12340) share this .data block,
// so the same absolute addresses apply to each of them.  The embedded Warden
// loader module is mapped at connect and creates
// the first client object; when a server module is accepted, the host frees
// that module, maps the new one and installs a new client object:
//
//   0xD31A44  pending module object (transient: consumed by the frame tick)
//   0xD31A48  active module object   (a new value = a new module was loaded)
//   0xD31A4C  Warden client object   (created by the module's export #1)
//   0xD31A50  host-side module-data buffer (SetModuleData/TakeModuleData)
//   0xD31A54  that buffer's size
//
// A module load therefore changes 0xD31A48/0xD31A4C, and the mapper's
// allocation shows up in the VirtualAlloc/VirtualProtect hooks.  If the engine
// rejects the server data before asking the host to load it, both globals stay
// at the connect-time pair.  0xD31A58 is the frame timestamp and changes every
// tick, so it is not part of the sample.
// ---------------------------------------------------------------------------
static const uintptr_t kWardenStateBase = 0x00D31A44;

struct WardenState {
    uint32_t pending;
    uint32_t active;
    uint32_t client;
    uint32_t moduleData;
    uint32_t moduleDataSize;
};

static WardenState g_lastWardenState;
static bool g_wardenStateSeen = false;

static void SampleWardenState(const char* reason) {
    // 0xD31A44 is a Wow.exe .data address.  Sample it only when it really is
    // inside this process's main image: a different 32-bit host that loads
    // this DLL can have unrelated bytes mapped there (the smoke host does),
    // and a bogus "module load" line would be worse than no line.
    uint32_t raw[5];
    if (kWardenStateBase < g_mainBase ||
        kWardenStateBase + sizeof(raw) > g_mainEnd) {
        return;
    }
    if (!SafeReadBytes((const void*)kWardenStateBase, raw, sizeof(raw))) {
        return;
    }
    WardenState state = {raw[0], raw[1], raw[2], raw[3], raw[4]};
    if (g_wardenStateSeen &&
        state.pending == g_lastWardenState.pending &&
        state.active == g_lastWardenState.active &&
        state.client == g_lastWardenState.client &&
        state.moduleData == g_lastWardenState.moduleData &&
        state.moduleDataSize == g_lastWardenState.moduleDataSize) {
        return;
    }
    g_lastWardenState = state;
    g_wardenStateSeen = true;
    LogLine("warden: %s pending=0x%08X active=0x%08X client=0x%08X "
            "moduleData=0x%08X size=%lu",
            reason, state.pending, state.active, state.client,
            state.moduleData, (unsigned long)state.moduleDataSize);
}

// ---------------------------------------------------------------------------
// Handler-table dump and network-state poll
// ---------------------------------------------------------------------------
static void DumpHandlerTable(const char* reason) {
    if (!g_cfg.handlerTable) return;
    void* netclient = nullptr;
    if (!SafeRead((const void*)kNetClientGlobal, &netclient) || !netclient) {
        LogLine("handlers: %s netclient=0x%08X (none)",
                reason, (unsigned)(uintptr_t)netclient);
        return;
    }
    int netstate = -1;
    SafeRead((const char*)netclient + kNetStateOffset, &netstate);
    uintptr_t table = (uintptr_t)netclient + kHandlerTableOffset;
    LogLine("handlers: %s netclient=0x%08X netstate=%d table=0x%08X",
            reason, (unsigned)(uintptr_t)netclient, netstate, (unsigned)table);

    static const unsigned keyOps[] = {
        0x00FD, 0x0100, 0x0150, 0x0151, 0x0153, 0x0156, 0x0157,
        0x0236, 0x0270, 0x0271, 0x0288, 0x0289, 0x02E6, 0x02E7,
        0x04FC, 0x0503
    };
    for (unsigned op : keyOps) {
        void* slot = nullptr;
        if (!SafeRead((const void*)(table + op * 4), &slot)) {
            LogLine("handlers:   op 0x%04X unreadable", op);
            continue;
        }
        if (!slot) {
            LogLine("handlers:   op 0x%04X = null", op);
            continue;
        }
        char where[160];
        DescribeAddress((uintptr_t)slot, where, sizeof(where));
        LogLine("handlers:   op 0x%04X = 0x%08X (%s)",
                op, (unsigned)(uintptr_t)slot, where);
    }

    static const unsigned ranges[][2] = {
        {0x00F8, 0x0108}, {0x0148, 0x0158},
        {0x02E0, 0x02F0}, {0x04F8, 0x0508}
    };
    for (const auto& range : ranges) {
        for (unsigned op = range[0]; op <= range[1]; op++) {
            bool isKey = false;
            for (unsigned key : keyOps) {
                if (key == op) { isKey = true; break; }
            }
            if (isKey) continue;
            void* slot = nullptr;
            if (!SafeRead((const void*)(table + op * 4), &slot) || !slot) continue;
            char where[160];
            DescribeAddress((uintptr_t)slot, where, sizeof(where));
            LogLine("handlers:   op 0x%04X = 0x%08X (%s)",
                    op, (unsigned)(uintptr_t)slot, where);
        }
    }
}

static void LogStats(const char* tag) {
    LogLine("%s: stats allocs=%ld execAllocs=%ld threads=%ld loads=%ld "
            "socketErrors=%ld closes=%ld tracked=%d",
            tag, (long)g_statAllocs, (long)g_statExecAllocs, (long)g_statThreads,
            (long)g_statLoads, (long)g_statSocketErrors, (long)g_statCloses,
            TrackedCount());
}

static void SnapshotExecutable(const char* reason) {
    LogLine("snapshot: begin (%s)", reason);
    uintptr_t address = 0x10000;
    unsigned regions = 0;
    unsigned candidates = 0;
    unsigned listed = 0;
    unsigned skippedIslands = 0;
    unsigned long long bytes = 0;
    while (address < 0x80000000u) {
        MEMORY_BASIC_INFORMATION mbi;
        if (VirtualQuery((LPCVOID)address, &mbi, sizeof(mbi)) != sizeof(mbi)) break;
        uintptr_t base = (uintptr_t)mbi.BaseAddress;
        size_t size = mbi.RegionSize;
        if (size == 0) break;
        regions++;
        if (mbi.State == MEM_COMMIT && mbi.Type != MEM_IMAGE &&
            IsExecProtect(mbi.Protect)) {
            if (IsDetourIsland(base, size)) {
                skippedIslands++;
            } else {
                candidates++;
                bytes += size;
                if (listed < 256) {
                    uint8_t head[256];
                    size_t n = size < sizeof(head) ? size : sizeof(head);
                    bool hashed = SafeReadBytes((const void*)base, head, n);
                    uint32_t hash = hashed ? Fnv1a(head, n) : 0;
                    LogLine("snapshot: exec base=0x%08X size=0x%08X protect=0x%08X "
                            "type=0x%X hash=%08X%s",
                            (unsigned)base, (unsigned)size, (unsigned)mbi.Protect,
                            (unsigned)mbi.Type, hash,
                            hashed ? "" : " (unreadable)");
                    listed++;
                }
            }
        }
        uintptr_t next = base + size;
        if (next <= address) break;
        address = next;
    }
    LogLine("snapshot: end (%s): %u regions, %u non-image exec "
            "(%u detour islands skipped), %llu bytes, %u listed",
            reason, regions, candidates, skippedIslands,
            (unsigned long long)bytes, listed);

    AllocRec local[64];
    int n = 0;
    int total = 0;
    EnterCriticalSection(&g_allocLock);
    total = g_allocCount;
    n = total < 64 ? total : 64;
    if (n > 0) memcpy(local, g_allocs, sizeof(AllocRec) * (size_t)n);
    LeaveCriticalSection(&g_allocLock);
    for (int i = 0; i < n; i++) {
        LogLine("snapshot: tracked base=0x%08X size=0x%08X protect=0x%08X",
                (unsigned)(uintptr_t)local[i].base, (unsigned)local[i].size,
                (unsigned)local[i].protect);
    }
    if (total > n) {
        LogLine("snapshot: %d further tracked allocations omitted", total - n);
    }
}

static void OnDisconnect() {
    LogLine("disconnect: netstate 5 -> 2; collecting evidence");
    LogStats("disconnect");
    if (g_cfg.wardenState) SampleWardenState("disconnect");
    DumpHandlerTable("disconnect");
    if (g_cfg.snapshot) SnapshotExecutable("disconnect");
    LogLine("disconnect: end");
}

static void* g_lastNetClient = nullptr;
static int g_lastNetState = -1;
static bool g_disconnectLogged = false;

static void LogHeartbeat() {
    void* netclient = nullptr;
    int netstate = -1;
    SafeRead((const void*)kNetClientGlobal, &netclient);
    if (netclient) SafeRead((const char*)netclient + kNetStateOffset, &netstate);
    LogLine("heartbeat: netclient=0x%08X netstate=%d allocs=%ld execAllocs=%ld "
            "threads=%ld loads=%ld socketErrors=%ld closes=%ld",
            (unsigned)(uintptr_t)netclient, netstate,
            (long)g_statAllocs, (long)g_statExecAllocs, (long)g_statThreads,
            (long)g_statLoads, (long)g_statSocketErrors, (long)g_statCloses);
}

static DWORD WINAPI LoggerThread(LPVOID) {
    WaitForSingleObject(g_startEvent, INFINITE);
    DWORD lastHeartbeat = GetTickCount();
    while (InterlockedCompareExchange(&g_stop, 0, 0) == 0) {
        void* netclient = nullptr;
        if (SafeRead((const void*)kNetClientGlobal, &netclient)) {
            int netstate = -1;
            bool stateOk = false;
            if (netclient) {
                stateOk = SafeRead((const char*)netclient + kNetStateOffset, &netstate);
            }
            if (netclient != g_lastNetClient) {
                if (g_lastNetClient != nullptr && g_lastNetState == 5 &&
                    netclient == nullptr && !g_disconnectLogged) {
                    g_disconnectLogged = true;
                    OnDisconnect();
                }
                LogLine("netclient: 0x%08X (was 0x%08X), netstate=%d",
                        (unsigned)(uintptr_t)netclient,
                        (unsigned)(uintptr_t)g_lastNetClient, netstate);
                g_lastNetClient = netclient;
                g_lastNetState = -1;
                g_disconnectLogged = false;
                if (netclient) DumpHandlerTable("new netclient");
            }
            if (stateOk && netstate != g_lastNetState) {
                LogLine("netstate: %d -> %d", g_lastNetState, netstate);
                if (netstate == 5) {
                    DumpHandlerTable("netstate 5");
                    g_disconnectLogged = false;
                }
                if (g_lastNetState == 5 && netstate == 2 && !g_disconnectLogged) {
                    g_disconnectLogged = true;
                    OnDisconnect();
                }
                g_lastNetState = netstate;
            }
        }
        if (g_cfg.wardenState) {
            SampleWardenState("change");
        }
        if (InterlockedExchange(&g_moduleCacheDirty, 0)) {
            RebuildModuleCache();
        }
        if (g_cfg.heartbeatSeconds) {
            DWORD now = GetTickCount();
            if ((DWORD)(now - lastHeartbeat) >= g_cfg.heartbeatSeconds * 1000u) {
                LogHeartbeat();
                lastHeartbeat = now;
            }
        }
        Sleep(250);
    }
    return 0;
}

// ---------------------------------------------------------------------------
// Environment / module list
// ---------------------------------------------------------------------------
static bool StartsWithNoCase(const char* text, const char* prefix) {
    while (*prefix) {
        char a = *text++;
        char b = *prefix++;
        if (a >= 'A' && a <= 'Z') a = (char)(a - 'A' + 'a');
        if (b >= 'A' && b <= 'Z') b = (char)(b - 'A' + 'a');
        if (a != b) return false;
    }
    return true;
}

static void RedactPassword(char* text) {
    char* p = text;
    while (*p) {
        if (StartsWithNoCase(p, "pass")) {
            char* q = p + 4;
            while (*q == ' ' || *q == '=' || *q == ':' || *q == '"') q++;
            while (*q && *q != ' ' && *q != '\t' && *q != '"') {
                *q = '*';
                q++;
            }
            p = q;
        } else {
            p++;
        }
    }
}

static void LogParent() {
    DWORD myPid = GetCurrentProcessId();
    DWORD parentPid = 0;
    char parentName[MAX_PATH] = "?";
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) {
        LogLine("env: parent unknown (snapshot failed, err %lu)", GetLastError());
        return;
    }
    PROCESSENTRY32 pe;
    pe.dwSize = sizeof(pe);
    if (Process32First(snap, &pe)) {
        do {
            if (pe.th32ProcessID == myPid) {
                parentPid = pe.th32ParentProcessID;
                break;
            }
        } while (Process32Next(snap, &pe));
    }
    if (parentPid) {
        pe.dwSize = sizeof(pe);
        if (Process32First(snap, &pe)) {
            do {
                if (pe.th32ProcessID == parentPid) {
                    std::strncpy(parentName, pe.szExeFile, sizeof(parentName) - 1);
                    parentName[sizeof(parentName) - 1] = 0;
                    break;
                }
            } while (Process32Next(snap, &pe));
        }
    }
    CloseHandle(snap);
    LogLine("env: parent pid=%lu name=%s", (unsigned long)parentPid, parentName);
}

static void LogEnvironment() {
    if (!g_cfg.environment) return;
    char exe[MAX_PATH] = {0};
    GetModuleFileNameA(nullptr, exe, MAX_PATH);
    LogLine("env: exe=%s", exe);

    const char* raw = GetCommandLineA();
    char cmd[2048];
    if (raw) {
        std::strncpy(cmd, raw, sizeof(cmd) - 1);
        cmd[sizeof(cmd) - 1] = 0;
    } else {
        cmd[0] = 0;
    }
    RedactPassword(cmd);
    LogLine("env: cmdline (password redacted)=%s", cmd);

    BOOL wow64 = FALSE;
    IsWow64Process(GetCurrentProcess(), &wow64);
    DWORD version = GetVersion();
    LogLine("env: os=%u.%u build=%u wow64=%d pid=%lu tid=%lu",
            (unsigned)LOBYTE(LOWORD(version)),
            (unsigned)HIBYTE(LOWORD(version)),
            (unsigned)HIWORD(version), (int)wow64,
            (unsigned long)GetCurrentProcessId(),
            (unsigned long)GetCurrentThreadId());
    LogParent();
}

static void LogModules() {
    HANDLE snap = CreateToolhelp32Snapshot(
        TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, GetCurrentProcessId());
    if (snap == INVALID_HANDLE_VALUE) {
        LogLine("modules: snapshot failed (err %lu)", GetLastError());
        return;
    }
    MODULEENTRY32 me;
    me.dwSize = sizeof(me);
    int count = 0;
    LogLine("modules: begin");
    if (Module32First(snap, &me)) {
        do {
            if (count >= 256) {
                LogLine("modules: cap reached");
                break;
            }
            LogLine("modules:   0x%08X 0x%08X %s",
                    (unsigned)(uintptr_t)me.modBaseAddr,
                    (unsigned)me.modBaseSize, me.szModule);
            count++;
        } while (Module32Next(snap, &me));
    }
    CloseHandle(snap);
    LogLine("modules: end (%d)", count);
}

// ---------------------------------------------------------------------------
// Config and paths
// ---------------------------------------------------------------------------
static DWORD ReadDword(const char* ini, const char* key, DWORD fallback) {
    char value[64];
    if (GetPrivateProfileStringA("deep_trace", key, "", value, sizeof(value), ini) == 0) {
        return fallback;
    }
    if (!value[0]) return fallback;
    return (DWORD)std::strtoul(value, nullptr, 0);
}

static void ReadBool(const char* ini, const char* key, bool* out) {
    *out = ReadDword(ini, key, *out ? 1u : 0u) != 0;
}

static void LoadConfig(const char* ini) {
    g_cfg.enabled = true;
    g_cfg.maxLogBytes = 8ull * 1024 * 1024;
    g_cfg.handlerTable = true;
    g_cfg.wardenState = true;
    g_cfg.allocations = true;
    g_cfg.largeAllocations = false;
    g_cfg.threads = true;
    g_cfg.moduleLoads = true;
    g_cfg.sockets = true;
    g_cfg.snapshot = true;
    g_cfg.environment = true;
    g_cfg.largeAllocThreshold = 8192;
    g_cfg.heartbeatSeconds = 60;
    g_cfg.freezeTrace = false;
    g_cfg.freezeThresholdMs = 100;
    g_cfg.freezeStackBytes = 8192;
    g_cfg.freezeMaxSamples = 8;
    g_cfg.asyncReads = false;
    g_cfg.asyncReadThresholdMs = 20;
    std::snprintf(g_cfg.logFolder, sizeof(g_cfg.logFolder), "Logs\\Plugins");
    g_cfg.dateTime = true;

    char folder[MAX_PATH];
    folder[0] = 0;
    GetPrivateProfileStringA("deep_trace", "LogFolder", "Logs\\Plugins",
                             folder, sizeof(folder), ini);
    if (folder[0]) {
        std::strncpy(g_cfg.logFolder, folder, sizeof(g_cfg.logFolder) - 1);
        g_cfg.logFolder[sizeof(g_cfg.logFolder) - 1] = 0;
    }
    g_cfg.dateTime = wslogpath::ReadIniBool(ini, "deep_trace", "DateTime", true);
    g_cfg.enabled = ReadDword(ini, "Enabled", 1) != 0;
    g_cfg.maxLogBytes = ReadDword(ini, "MaxLogBytes", 8u * 1024u * 1024u);
    if (g_cfg.maxLogBytes < 64u * 1024u) g_cfg.maxLogBytes = 64u * 1024u;
    if (g_cfg.maxLogBytes > 256ull * 1024ull * 1024ull) {
        g_cfg.maxLogBytes = 256ull * 1024ull * 1024ull;
    }
    ReadBool(ini, "LogHandlerTable", &g_cfg.handlerTable);
    ReadBool(ini, "LogWardenState", &g_cfg.wardenState);
    ReadBool(ini, "LogAllocations", &g_cfg.allocations);
    ReadBool(ini, "LogLargeAllocations", &g_cfg.largeAllocations);
    ReadBool(ini, "LogThreads", &g_cfg.threads);
    ReadBool(ini, "LogModuleLoads", &g_cfg.moduleLoads);
    ReadBool(ini, "LogSockets", &g_cfg.sockets);
    ReadBool(ini, "SnapshotExecutable", &g_cfg.snapshot);
    ReadBool(ini, "LogEnvironment", &g_cfg.environment);
    ReadBool(ini, "LogFreezes", &g_cfg.freezeTrace);
    g_cfg.freezeThresholdMs = ReadDword(ini, "FreezeThresholdMs", 100);
    if (g_cfg.freezeThresholdMs < 20) g_cfg.freezeThresholdMs = 20;
    if (g_cfg.freezeThresholdMs > 5000) g_cfg.freezeThresholdMs = 5000;
    g_cfg.freezeStackBytes = ReadDword(ini, "FreezeStackBytes", 8192);
    if (g_cfg.freezeStackBytes < 512) g_cfg.freezeStackBytes = 512;
    if (g_cfg.freezeStackBytes > 32768) g_cfg.freezeStackBytes = 32768;
    g_cfg.freezeStackBytes &= ~3u;
    g_cfg.freezeMaxSamples = ReadDword(ini, "FreezeMaxSamples", 8);
    if (g_cfg.freezeMaxSamples < 1) g_cfg.freezeMaxSamples = 1;
    if (g_cfg.freezeMaxSamples > 32) g_cfg.freezeMaxSamples = 32;
    ReadBool(ini, "LogAsyncReads", &g_cfg.asyncReads);
    g_cfg.asyncReadThresholdMs = ReadDword(ini, "AsyncReadThresholdMs", 20);
    if (g_cfg.asyncReadThresholdMs > 10000) g_cfg.asyncReadThresholdMs = 10000;
    g_cfg.largeAllocThreshold = ReadDword(ini, "LargeAllocThreshold", 8192);
    if (g_cfg.largeAllocThreshold < 1024) g_cfg.largeAllocThreshold = 1024;
    if (g_cfg.largeAllocThreshold > 16u * 1024u * 1024u) {
        g_cfg.largeAllocThreshold = 16u * 1024u * 1024u;
    }
    g_cfg.heartbeatSeconds = ReadDword(ini, "HeartbeatSeconds", 60);
    if (g_cfg.heartbeatSeconds > 3600) g_cfg.heartbeatSeconds = 3600;
}

// ---------------------------------------------------------------------------
// DLL entry points
// ---------------------------------------------------------------------------
static volatile LONG g_initialized = 0;

BOOL APIENTRY DllMain(HMODULE module, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        g_selfModule = module;
        DisableThreadLibraryCalls(module);
    } else if (reason == DLL_PROCESS_DETACH) {
        InterlockedExchange(&g_stop, 1);
    }
    return TRUE;
}

extern "C" __declspec(dllexport) void ModuleInitialize() {
    if (InterlockedCompareExchange(&g_initialized, 1, 0) != 0) return;

    if (!g_selfModule) g_selfModule = GetModuleHandleA("deep_trace.dll");
    ComputeSelfRange();
    ComputeMainRange();

    InitializeCriticalSection(&g_logLock);
    InitializeCriticalSection(&g_allocLock);
    InitializeCriticalSection(&g_moduleLock);
    g_tlsIndex = TlsAlloc();

    char dllDir[MAX_PATH] = {0};
    GetModuleFileNameA(g_selfModule, dllDir, MAX_PATH);
    char* slash = std::strrchr(dllDir, '\\');
    if (slash) {
        *slash = 0;
    } else {
        std::strncpy(dllDir, ".", sizeof(dllDir) - 1);
        dllDir[sizeof(dllDir) - 1] = 0;
    }
    char iniPath[MAX_PATH];
    std::snprintf(iniPath, sizeof(iniPath), "%s\\deep_trace.ini", dllDir);
    LoadConfig(iniPath);

    // LogFolder is resolved against the executable's folder (the game folder),
    // not the DLL's, and defaults to Logs\Plugins\ beside it.  The log file
    // is <LogFolder>\<stamp>_deep_trace.log when DateTime=1 (the default),
    // or plain deep_trace.log when it is 0; every plugin in the process
    // shares the same session stamp.
    const wslogpath::Location location =
        wslogpath::MakeLocation(g_cfg.logFolder, g_cfg.dateTime);
    const std::string logFile =
        wslogpath::FilePath(location, "deep_trace.log");
    wslogpath::EnsureParentDirectory(logFile);
    char logPath[MAX_PATH];
    std::snprintf(logPath, sizeof(logPath), "%s", logFile.c_str());
    g_log = CreateFileA(logPath, FILE_APPEND_DATA | SYNCHRONIZE,
                        FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                        OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (g_log == INVALID_HANDLE_VALUE) {
        char msg[512];
        std::snprintf(msg, sizeof(msg),
                      "[deep_trace] cannot open %s (err %lu)\n",
                      logPath, GetLastError());
        OutputDebugStringA(msg);
        return;
    }
    g_logReady = true;
    g_maxLogBytes = g_cfg.maxLogBytes;

    LogLine("deep_trace: ---- deep_trace (deep_trace.dll) v%s ----",
            DEEP_TRACE_VERSION_STRING);
    LogLine("deep_trace: ==== session started ====");
    LogLine("deep_trace: build %s %s", __DATE__, __TIME__);
    LogLine("deep_trace: config enabled=%d folder=\"%s\" dateTime=%d "
            "handlerTable=%d "
            "wardenState=%d allocations=%d largeAllocs=%d threads=%d "
            "moduleLoads=%d sockets=%d snapshot=%d environment=%d "
            "largeAlloc=0x%X heartbeat=%lu freezes=%d freezeThreshold=%lu "
            "freezeStack=%lu freezeSamples=%lu asyncReads=%d asyncThreshold=%lu",
            (int)g_cfg.enabled, g_cfg.logFolder, (int)g_cfg.dateTime,
            (int)g_cfg.handlerTable,
            (int)g_cfg.wardenState, (int)g_cfg.allocations,
            (int)g_cfg.largeAllocations,
            (int)g_cfg.threads, (int)g_cfg.moduleLoads,
            (int)g_cfg.sockets, (int)g_cfg.snapshot, (int)g_cfg.environment,
            (unsigned)g_cfg.largeAllocThreshold,
            (unsigned long)g_cfg.heartbeatSeconds,
            (int)g_cfg.freezeTrace,
            (unsigned long)g_cfg.freezeThresholdMs,
            (unsigned long)g_cfg.freezeStackBytes,
            (unsigned long)g_cfg.freezeMaxSamples,
            (int)g_cfg.asyncReads,
            (unsigned long)g_cfg.asyncReadThresholdMs);

    if (!g_cfg.enabled) {
        LogLine("deep_trace: disabled by ini; no hooks installed");
        LogLine("deep_trace: ==== session end ====");
        g_logReady = false;
        CloseHandle(g_log);
        g_log = INVALID_HANDLE_VALUE;
        return;
    }

    LogEnvironment();
    LogModules();
    RebuildModuleCache();
    if (g_cfg.wardenState) {
        LogLine("warden: sampler base=0x%08X main=[0x%08X,0x%08X) %s",
                (unsigned)kWardenStateBase, (unsigned)g_mainBase,
                (unsigned)g_mainEnd,
                (kWardenStateBase >= g_mainBase && kWardenStateBase < g_mainEnd)
                    ? "active" : "disabled (base not in main image)");
    }
    LogLine("deep_trace: Warden wire counts are in the packet log; "
            "this file is the client-side execution view");
    LogLine("deep_trace: handler table = netclient(0x%08X)+0x%X; netstate at +0x%X",
            (unsigned)kNetClientGlobal, (unsigned)kHandlerTableOffset,
            (unsigned)kNetStateOffset);

    g_startEvent = CreateEventA(nullptr, TRUE, FALSE, nullptr);
    if (g_startEvent) {
        HANDLE thread = CreateThread(nullptr, 0, LoggerThread, nullptr, 0, nullptr);
        if (thread) {
            CloseHandle(thread);
        } else {
            LogLine("deep_trace: logger thread creation failed (err %lu)", GetLastError());
        }
        if (g_cfg.freezeTrace) {
            HANDLE freezeThread =
                CreateThread(nullptr, 0, FreezeWatchThread, nullptr, 0, nullptr);
            if (freezeThread) {
                CloseHandle(freezeThread);
                LogLine("freeze: watchdog thread started (threshold=%lums, stack=%lu, samples=%lu)",
                        (unsigned long)g_cfg.freezeThresholdMs,
                        (unsigned long)g_cfg.freezeStackBytes,
                        (unsigned long)g_cfg.freezeMaxSamples);
            } else {
                LogLine("freeze: watchdog thread creation failed (err %lu)", GetLastError());
            }
        }
    } else {
        LogLine("deep_trace: start event creation failed (err %lu)", GetLastError());
    }

    InstallHooks();
    if (g_startEvent) SetEvent(g_startEvent);
    LogLine("deep_trace: ==== init complete ====");
}

// Manual diagnostic entry point used by smoke.cpp (the plugin loader never
// calls it).  Runs the same handler dump and executable snapshot that the
// disconnect path runs, so the snapshot code can be exercised safely.
extern "C" __declspec(dllexport) void DeepTraceDiagnoseNow() {
    if (!g_logReady) return;
    LogLine("diagnose: manual request");
    DumpHandlerTable("manual");
    if (g_cfg.snapshot) SnapshotExecutable("manual");
}
