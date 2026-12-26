// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// ============================================================================
// crash_log.dll - exception capture and crash reporting.
//
// Why this exists: the 3.3.5a client dies with ERROR #132 ("memory could
// not be written") on startup without producing Error.txt, dump files, or
// any log - WowError.exe's own reporting fails on modern Windows.  This
// module captures the exception itself, as early as the plugin loader can
// inject, and writes a self-contained text report plus a minidump into
// <game>\crash_logs\.
//
// Capture layers (in the order the OS runs them):
//   1. Vectored first-chance handler   - sees every fatal-class exception
//      the moment it is raised, even ones the client later swallows with
//      its own __except frames.  Logs immediately and flushes.
//   2. Unhandled-exception filter      - runs if nobody handled it.  Writes
//      the full report (registers, stack walks, module map, memory state,
//      the file/MPQ flight-recorder rings) and a minidump, then chains to
//      whatever filter was registered before us (WowError, wow_optimize).
//   3. ExitProcess/TerminateProcess hooks - catches exits that raise no
//      exception at all (the client deciding to die, Warden kills, ...).
//
// Crash-path discipline (several sections are adapted from wow-optimize's
// crash_dumper.cpp design): no heap allocation, no loader lock, no
// GetModuleHandleExA inside the first-chance probe (it runs while another
// thread may hold the loader lock).  The unhandled filter is less constrained
// but still only reads memory through the IsReadableRange / ReadProcessMemory
// guards from mem_guard.h (MinGW has no MSVC SEH).
// ============================================================================

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#include <cstdio>
#include <cstdarg>
#include <cstring>
#include <ctime>
#include <dbghelp.h>

#include "crash_reporter.h"
#include "logger.h"
#include "detour.h"
#include "mem_guard.h"

// Where reports land.  Must contain "crash_logs" - the CreateFileA hook
// skips these paths to avoid recursing into itself.
static char g_logDir[MAX_PATH] = "";

void CrashReporterSetLogDir(const char* dir) {
    strncpy(g_logDir, dir, sizeof(g_logDir) - 1);
    g_logDir[sizeof(g_logDir) - 1] = '\0';
}

// ---------------------------------------------------------------------------
// Exception code -> name
// ---------------------------------------------------------------------------
static const char* ExceptionName(DWORD code) {
    switch (code) {
    case EXCEPTION_ACCESS_VIOLATION:        return "ACCESS_VIOLATION";
    case EXCEPTION_ARRAY_BOUNDS_EXCEEDED:   return "ARRAY_BOUNDS_EXCEEDED";
    case EXCEPTION_BREAKPOINT:              return "BREAKPOINT";
    case EXCEPTION_DATATYPE_MISALIGNMENT:   return "DATATYPE_MISALIGNMENT";
    case EXCEPTION_FLT_DENORMAL_OPERAND:    return "FLT_DENORMAL_OPERAND";
    case EXCEPTION_FLT_DIVIDE_BY_ZERO:      return "FLT_DIVIDE_BY_ZERO";
    case EXCEPTION_FLT_INEXACT_RESULT:      return "FLT_INEXACT_RESULT";
    case EXCEPTION_FLT_INVALID_OPERATION:   return "FLT_INVALID_OPERATION";
    case EXCEPTION_FLT_OVERFLOW:            return "FLT_OVERFLOW";
    case EXCEPTION_FLT_STACK_CHECK:         return "FLT_STACK_CHECK";
    case EXCEPTION_FLT_UNDERFLOW:           return "FLT_UNDERFLOW";
    case EXCEPTION_ILLEGAL_INSTRUCTION:     return "ILLEGAL_INSTRUCTION";
    case EXCEPTION_IN_PAGE_ERROR:           return "IN_PAGE_ERROR";
    case EXCEPTION_INT_DIVIDE_BY_ZERO:      return "INT_DIVIDE_BY_ZERO";
    case EXCEPTION_INT_OVERFLOW:            return "INT_OVERFLOW";
    case EXCEPTION_INVALID_DISPOSITION:     return "INVALID_DISPOSITION";
    case EXCEPTION_NONCONTINUABLE_EXCEPTION:return "NONCONTINUABLE_EXCEPTION";
    case EXCEPTION_PRIV_INSTRUCTION:        return "PRIVILEGED_INSTRUCTION";
    case EXCEPTION_SINGLE_STEP:             return "SINGLE_STEP";
    case EXCEPTION_STACK_OVERFLOW:          return "STACK_OVERFLOW";
    default:                                return "UNKNOWN";
    }
}

static bool IsFatalClass(DWORD code) {
    switch (code) {
    case EXCEPTION_ACCESS_VIOLATION:
    case EXCEPTION_ILLEGAL_INSTRUCTION:
    case EXCEPTION_PRIV_INSTRUCTION:
    case EXCEPTION_STACK_OVERFLOW:
    case EXCEPTION_INT_DIVIDE_BY_ZERO:
    case EXCEPTION_ARRAY_BOUNDS_EXCEEDED:
    case EXCEPTION_IN_PAGE_ERROR:
        return true;
    default:
        return false;  // C++ throws, breakpoints, etc.
    }
}

// ---------------------------------------------------------------------------
// First-chance probe
// ---------------------------------------------------------------------------
static volatile LONG g_firstChanceTotal = 0;
static volatile LONG g_firstChanceRepeats = 0;
static volatile LONG g_firstChanceLogged = 0;
static const LONG FIRST_CHANCE_LOG_LIMIT = 8;

// Re-entry guard via thread id (GCC/MinGW ignores __declspec(thread) in
// DLLs).  Set while a thread is inside the probe; a fault raised from the
// probe's own logging leaves at once instead of recursing.
static volatile DWORD g_probeThreadId = 0;

// Naming the region turns the fault address into a cause rather than a
// number.  Called from the probe: VirtualQuery only.
static const char* RegionName(uintptr_t addr) {
    if (addr < 0x10000)        return "null page - a null pointer plus a small offset";
    if (addr >= 0x80000000)    return "kernel space - almost always a corrupted pointer";
    MEMORY_BASIC_INFORMATION mbi;
    if (VirtualQuery((LPCVOID)addr, &mbi, sizeof(mbi)) == 0) return "unqueryable";
    if (mbi.State == MEM_FREE)       return "freed or never mapped - a stale pointer";
    if (mbi.State == MEM_RESERVE)    return "reserved but not committed";
    if (mbi.Protect & PAGE_NOACCESS) return "committed but no-access";
    if (mbi.Protect & PAGE_READONLY) return "committed READ-ONLY - writing to it faults";
    return "mapped and committed - a length or stride overran it";
}

static void LogAccessViolationDetail(const EXCEPTION_RECORD* er) {
    if (!er || er->ExceptionCode != EXCEPTION_ACCESS_VIOLATION) return;
    if (er->NumberParameters < 2) return;
    ULONG_PTR op = er->ExceptionInformation[0];
    ULONG_PTR addr = er->ExceptionInformation[1];
    const char* what = (op == 0) ? "READING from" :
                       (op == 1) ? "WRITING to"   :
                       (op == 8) ? "EXECUTING"    : "accessing";
    Logger::Log("    FAULT: %s 0x%08X (%s)", what, (unsigned)addr, RegionName(addr));
}

static LONG CALLBACK FirstChanceProbe(EXCEPTION_POINTERS* ep) {
    if (!ep || !ep->ExceptionRecord) return EXCEPTION_CONTINUE_SEARCH;
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (!IsFatalClass(code)) return EXCEPTION_CONTINUE_SEARCH;

    DWORD tid = GetCurrentThreadId();
    if (g_probeThreadId == tid) return EXCEPTION_CONTINUE_SEARCH;
    g_probeThreadId = tid;

    uintptr_t at = (uintptr_t)ep->ExceptionRecord->ExceptionAddress;
    ++g_firstChanceTotal;

    // Collapse a fault loop into one record: a repeated fault at one
    // address is one fact, and a __except loop around it must not fill
    // the disk.
    static uintptr_t s_lastFaultAddr = 0;
    if (at == s_lastFaultAddr) {
        ++g_firstChanceRepeats;
        g_probeThreadId = 0;
        return EXCEPTION_CONTINUE_SEARCH;
    }
    s_lastFaultAddr = at;

    if (InterlockedIncrement(&g_firstChanceLogged) <= FIRST_CHANCE_LOG_LIMIT) {
        // Deliberately no GetModuleHandleExA here: this runs while the
        // process is alive, possibly on a fault raised by a thread that
        // already holds the loader lock (startup/module-load crashes).
        // The raw address resolves fine in a disassembler.
        Logger::Log("!!! FIRST-CHANCE %s at 0x%08X t=%lu - handled or not, it happened",
                    ExceptionName(code), (unsigned)at, tid);
        LogAccessViolationDetail(ep->ExceptionRecord);
        Logger::Flush();
    }

    g_probeThreadId = 0;
    return EXCEPTION_CONTINUE_SEARCH;
}

// ---------------------------------------------------------------------------
// Report writing (all sections take an open report handle, WriteFile only)
// ---------------------------------------------------------------------------
static void WriteSection(HANDLE h, const char* text) {
    DWORD written;
    WriteFile(h, text, (DWORD)strlen(text), &written, nullptr);
}

static void WriteLineF(HANDLE h, char* buf, size_t cap, const char* fmt, ...) {
    va_list args;
    va_start(args, fmt);
    int n = vsnprintf(buf, cap, fmt, args);
    va_end(args);
    if (n < 0) return;
    if ((size_t)n >= cap) n = (int)cap - 1;
    DWORD written;
    WriteFile(h, buf, (DWORD)n, &written, nullptr);
}

static void WriteRegisters(HANDLE h, const CONTEXT* ctx) {
    char buf[512];
    WriteSection(h, "\n=== REGISTERS ===\n");
    WriteLineF(h, buf, sizeof(buf),
        "  EAX=0x%08X  EBX=0x%08X  ECX=0x%08X  EDX=0x%08X\n"
        "  ESI=0x%08X  EDI=0x%08X  EBP=0x%08X  ESP=0x%08X\n"
        "  EIP=0x%08X  EFL=0x%08X\n",
        ctx->Eax, ctx->Ebx, ctx->Ecx, ctx->Edx,
        ctx->Esi, ctx->Edi, ctx->Ebp, ctx->Esp,
        ctx->Eip, ctx->EFlags);
}

static void WriteInstructions(HANDLE h, const CONTEXT* ctx) {
    char buf[128];
    WriteSection(h, "\n=== INSTRUCTIONS AT EIP ===\n");
    // ReadProcessMemory never faults on a bad address - it fails cleanly.
    unsigned char bytes[16];
    if (ReadProcessMemory(GetCurrentProcess(), (void*)ctx->Eip, bytes, 16, nullptr)) {
        int pos = snprintf(buf, sizeof(buf), "  ");
        for (int i = 0; i < 16 && pos < (int)sizeof(buf) - 4; i++) {
            pos += snprintf(buf + pos, sizeof(buf) - pos, "%02X ", bytes[i]);
        }
        snprintf(buf + pos, sizeof(buf) - pos, "\n");
        WriteSection(h, buf);
    } else {
        WriteSection(h, "  (inaccessible)\n");
    }
}

// EBP-chain walk.  WoW.exe is compiled with frame pointers in most of the
// interesting paths; the walk stops when the chain stops making sense.
static void WriteStackWalk(HANDLE h, const CONTEXT* ctx) {
    char buf[256];
    WriteSection(h, "\n=== STACK TRACE (EBP chain) ===\n");

    DWORD ebp = ctx->Ebp;
    DWORD eip = ctx->Eip;

    for (int frame = 0; frame < 64; frame++) {
        HMODULE hMod = nullptr;
        if (GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                               GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                               (LPCSTR)eip, &hMod) && hMod) {
            char modPath[MAX_PATH] = "";
            GetModuleFileNameA(hMod, modPath, sizeof(modPath));
            const char* lastSlash = strrchr(modPath, '\\');
            const char* filename = lastSlash ? (lastSlash + 1) : modPath;
            WriteLineF(h, buf, sizeof(buf), "  [%02d] EIP=%s+0x%08X  EBP=0x%08X\n",
                       frame, filename, eip - (uintptr_t)hMod, ebp);
        } else {
            WriteLineF(h, buf, sizeof(buf), "  [%02d] EIP=0x%08X  EBP=0x%08X\n",
                       frame, eip, ebp);
        }

        if (ebp < 0x10000 || (ebp & 3) != 0) break;
        if (!IsReadableRange((const void*)ebp, 8)) break;

        DWORD nextEbp = *(DWORD*)(ebp);
        DWORD retAddr = *(DWORD*)(ebp + 4);
        if (nextEbp <= ebp || nextEbp == 0 || retAddr < 0x10000) break;
        eip = retAddr;
        ebp = nextEbp;
    }
}

// Raw ESP scan: every stack slot that looks like a code address is a
// candidate return address.  Critical when EIP=0 (call through a null
// function pointer) - [ESP] then holds the caller.
static void WriteRawStackScan(HANDLE h, const CONTEXT* ctx) {
    char buf[256];
    WriteSection(h, "\n=== STACK SCAN (raw ESP values) ===\n");

    DWORD* stack = (DWORD*)ctx->Esp;
    HMODULE hWow = GetModuleHandleA(nullptr);

    for (int i = 0; i < 64; i++) {
        if (!IsReadableRange(stack + i, 4)) break;  // top of the stack
        DWORD val = stack[i];
        if (val < 0x00401000 || val > 0x7FFE0000) continue;

        HMODULE hMod = nullptr;
        if (GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                               GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                               (LPCSTR)val, &hMod) && hMod) {
            const char* label = "?";
            if (hMod == hWow) label = "WoW.exe";
            else {
                static char modName[MAX_PATH];
                if (GetModuleFileNameA(hMod, modName, MAX_PATH)) {
                    char* lastSlash = strrchr(modName, '\\');
                    label = lastSlash ? lastSlash + 1 : modName;
                }
            }
            WriteLineF(h, buf, sizeof(buf),
                       "  [ESP+0x%02X] = 0x%08X  (%s+0x%X)\n",
                       i * 4, val, label, (unsigned)(val - (uintptr_t)hMod));
        }
    }
}

static void WriteModuleMap(HANDLE h) {
    char buf[256];
    WriteSection(h, "\n=== LOADED MODULES ===\n");

    HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, GetCurrentProcessId());
    if (hSnap == INVALID_HANDLE_VALUE) return;

    MODULEENTRY32 me = {};
    me.dwSize = sizeof(me);
    if (Module32First(hSnap, &me)) {
        do {
            WriteLineF(h, buf, sizeof(buf), "  0x%08X - 0x%08X  %s\n",
                       (uintptr_t)me.modBaseAddr,
                       (uintptr_t)me.modBaseAddr + me.modBaseSize,
                       me.szModule);
        } while (Module32Next(hSnap, &me));
    }
    CloseHandle(hSnap);
}

static void WriteMemoryInfo(HANDLE h) {
    char buf[512];
    WriteSection(h, "\n=== MEMORY STATE ===\n");

    MEMORYSTATUSEX ms = {};
    ms.dwLength = sizeof(ms);
    if (GlobalMemoryStatusEx(&ms)) {
        WriteLineF(h, buf, sizeof(buf),
                   "  System: %.1f MB physical, %.1f MB free, pagefile %.1f / %.1f MB\n",
                   ms.ullTotalPhys / (1024.0 * 1024.0),
                   ms.ullAvailPhys / (1024.0 * 1024.0),
                   ms.ullAvailPageFile / (1024.0 * 1024.0),
                   ms.ullTotalPageFile / (1024.0 * 1024.0));
    }

    // 32-bit VA space walk: a fragmented or exhausted address space is the
    // classic reason a big MPQ read fails to map and dies with #132.
    MEMORY_BASIC_INFORMATION mbi;
    uintptr_t addr = 0x10000;
    SIZE_T largestFree = 0, totalFree = 0;
    while (addr < 0x7FFF0000) {
        if (VirtualQuery((void*)addr, &mbi, sizeof(mbi))) {
            if (mbi.State == MEM_FREE) {
                if (mbi.RegionSize > largestFree) largestFree = mbi.RegionSize;
                totalFree += mbi.RegionSize;
            }
            addr += mbi.RegionSize;
            if (mbi.RegionSize == 0) addr += 0x10000;
        } else {
            addr += 0x10000;
        }
    }
    WriteLineF(h, buf, sizeof(buf),
               "  VA free: %.1f MB, largest block %.1f MB%s\n",
               totalFree / (1024.0 * 1024.0),
               largestFree / (1024.0 * 1024.0),
               (largestFree < 64 * 1024 * 1024) ? "  WARNING: FRAGMENTED" : "");
}

// The two flight-recorder dumps - "what was the client reading when it
// died".  These are usually the section that explains an error 132.
static void WriteMpqTrace(HANDLE h) {
    char buf[320];
    DWORD now = GetTickCount();
    Logger::MpqOpenEntry ring[256];
    int n = Logger::SnapshotMpqRing(ring, 256);

    WriteSection(h, "\n=== MPQ FILE OPENS (in-MPQ contents, most recent first) ===\n");
    if (n == 0) {
        WriteSection(h, "  (none recorded - the client died before opening anything)\n");
        return;
    }
    for (int i = 0; i < n; i++) {
        const Logger::MpqOpenEntry& e = ring[i];
        WriteLineF(h, buf, sizeof(buf),
                   "  -%7lu ms t=%4lu rc=%-11s arch=0x%08X scope=0x%X flags=0x%X \"%s\"\n",
                   now - e.tick, e.tid,
                   e.result == -1 ? "IN-FLIGHT" :
                   e.result == 1  ? "OK" : "(failed)",
                   e.archive, e.scope, e.flags, e.name);
    }
    WriteLineF(h, buf, sizeof(buf), "  (%d opens recorded in this session)\n",
               Logger::MpqOpenCount());
}

static void WriteFileTrace(HANDLE h) {
    char buf[320];
    DWORD now = GetTickCount();
    Logger::FileOpenEntry ring[256];
    int n = Logger::SnapshotFileRing(ring, 256);

    WriteSection(h, "\n=== ON-DISK FILE OPENS (most recent first) ===\n");
    if (n == 0) {
        WriteSection(h, "  (none recorded)\n");
        return;
    }
    for (int i = 0; i < n; i++) {
        const Logger::FileOpenEntry& e = ring[i];
        WriteLineF(h, buf, sizeof(buf),
                   "  -%7lu ms t=%4lu %-6s acc=0x%08X disp=%d err=%lu \"%s\"\n",
                   now - e.tick, e.tid,
                   e.ok ? "OK" : "FAIL",
                   e.access, e.disposition, e.error, e.path);
    }
    WriteLineF(h, buf, sizeof(buf), "  (%d opens recorded in this session)\n",
               Logger::FileOpenCount());
}

// ---------------------------------------------------------------------------
// Minidump via System32 dbghelp
//
// Resolved from System32, never from whatever dbghelp.dll sits next to
// Wow.exe - private installs routinely ship their own copy, and a crash
// handler that crashes inside a broken dbghelp is worse than none.  The
// dump is guarded and downgraded (MiniDumpNormal fallback) rather than
// allowed to take the handler down.
// ---------------------------------------------------------------------------
typedef BOOL (WINAPI *MiniDumpWriteDump_fn)(HANDLE, DWORD, HANDLE, MINIDUMP_TYPE,
                                            PMINIDUMP_EXCEPTION_INFORMATION,
                                            PMINIDUMP_USER_STREAM_INFORMATION,
                                            PMINIDUMP_CALLBACK_INFORMATION);

static MiniDumpWriteDump_fn ResolveSystemMiniDumpWriteDump() {
    static MiniDumpWriteDump_fn s_fn = nullptr;
    static bool s_tried = false;
    if (s_tried) return s_fn;
    s_tried = true;

    char path[MAX_PATH];
    UINT n = GetSystemDirectoryA(path, MAX_PATH);
    if (n == 0 || n >= MAX_PATH - 16) return nullptr;
    lstrcatA(path, "\\dbghelp.dll");

    HMODULE h = LoadLibraryA(path);
    if (!h) return nullptr;
    s_fn = (MiniDumpWriteDump_fn)(void*)GetProcAddress(h, "MiniDumpWriteDump");
    return s_fn;
}

static void WriteMinidump(EXCEPTION_POINTERS* ep, const char* dmpPath) {
    MiniDumpWriteDump_fn writeDump = ResolveSystemMiniDumpWriteDump();
    if (!writeDump) {
        Logger::Log("crash: no minidump (System32 dbghelp.dll unavailable)");
        return;
    }

    HANDLE hFile = CreateFileA(dmpPath, GENERIC_WRITE, 0, nullptr,
                               CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hFile == INVALID_HANDLE_VALUE) {
        Logger::Log("crash: could not create %s", dmpPath);
        return;
    }

    MINIDUMP_EXCEPTION_INFORMATION mdei;
    mdei.ThreadId = GetCurrentThreadId();
    mdei.ExceptionPointers = ep;
    mdei.ClientPointers = FALSE;

    // No SEH under MinGW, so the dump writer cannot be wrapped in a guard.
    // If it faults, the OS re-dispatches to the unhandled filter, whose
    // one-shot flag immediately chains onward - the text report stands.
    if (!writeDump(GetCurrentProcess(), GetCurrentProcessId(), hFile,
                   MiniDumpWithIndirectlyReferencedMemory, &mdei, nullptr, nullptr)) {
        writeDump(GetCurrentProcess(), GetCurrentProcessId(), hFile,
                  MiniDumpNormal, &mdei, nullptr, nullptr);
    }
    CloseHandle(hFile);
    Logger::Log("crash: minidump -> %s", dmpPath);
}

// ---------------------------------------------------------------------------
// Text report
// ---------------------------------------------------------------------------
static void WriteTextReport(EXCEPTION_POINTERS* ep, const char* txtPath) {
    HANDLE h = CreateFileA(txtPath, GENERIC_WRITE, 0, nullptr,
                           CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        Logger::Log("crash: could not create %s", txtPath);
        return;
    }

    char buf[512];
    time_t now = time(nullptr);
    struct tm tm_buf;
    localtime_s(&tm_buf, &now);

    DWORD code = ep->ExceptionRecord->ExceptionCode;
    uintptr_t addr = (uintptr_t)ep->ExceptionRecord->ExceptionAddress;

    WriteLineF(h, buf, sizeof(buf),
        "crash_log.dll crash report\n"
        "==================================================\n"
        "Time:       %04d-%02d-%02d %02d:%02d:%02d\n"
        "Process ID: %lu\n"
        "Thread ID:  %lu\n"
        "Exception:  0x%08X (%s) at 0x%08X\n",
        tm_buf.tm_year + 1900, tm_buf.tm_mon + 1, tm_buf.tm_mday,
        tm_buf.tm_hour, tm_buf.tm_min, tm_buf.tm_sec,
        GetCurrentProcessId(), GetCurrentThreadId(),
        code, ExceptionName(code), addr);

    if (code == EXCEPTION_ACCESS_VIOLATION && ep->ExceptionRecord->NumberParameters >= 2) {
        ULONG_PTR op = ep->ExceptionRecord->ExceptionInformation[0];
        ULONG_PTR faultAddr = ep->ExceptionRecord->ExceptionInformation[1];
        const char* what = (op == 0) ? "READING from" :
                           (op == 1) ? "WRITING to"   :
                           (op == 8) ? "EXECUTING"    : "accessing";
        WriteLineF(h, buf, sizeof(buf), "Fault:      %s 0x%08X (%s)\n",
                   what, (unsigned)faultAddr, RegionName(faultAddr));
    }

    // Which module owns the faulting address.
    HMODULE hMod = nullptr;
    if (GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                           GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                           (LPCSTR)addr, &hMod) && hMod) {
        char modPath[MAX_PATH] = "";
        GetModuleFileNameA(hMod, modPath, sizeof(modPath));
        WriteLineF(h, buf, sizeof(buf), "Crash module: %s+0x%08X\n",
                   modPath, (unsigned)(addr - (uintptr_t)hMod));
    } else {
        WriteSection(h, "Crash module: (not inside any loaded module)\n");
    }

    WriteLineF(h, buf, sizeof(buf),
               "\nFirst-chance exceptions this session: %d fatal-class, %d repeats\n",
               CrashReporter::FirstChanceTotal(), CrashReporter::FirstChanceRepeats());

    WriteRegisters(h, ep->ContextRecord);
    WriteInstructions(h, ep->ContextRecord);
    WriteStackWalk(h, ep->ContextRecord);
    WriteRawStackScan(h, ep->ContextRecord);
    WriteMpqTrace(h);
    WriteFileTrace(h);
    WriteMemoryInfo(h);
    WriteModuleMap(h);

    WriteSection(h, "\n=== HOW TO READ THIS ===\n"
                    "  The MPQ/FILE OPEN sections show the last reads before the fault.\n"
                    "  The line marked IN-FLIGHT is the file that was being opened\n"
                    "  when the exception fired - the usual suspect for a startup\n"
                    "  ERROR #132.  Load the .dmp in WinDbg for a full stack.\n");
    CloseHandle(h);
    Logger::Log("crash: text report -> %s", txtPath);
}

// ---------------------------------------------------------------------------
// Unhandled-exception filter
// ---------------------------------------------------------------------------
static LPTOP_LEVEL_EXCEPTION_FILTER s_prevFilter = nullptr;
static volatile LONG s_dumped = 0;

static LONG WINAPI UnhandledFilter(EXCEPTION_POINTERS* ep) {
    // One-shot: only dump the first unhandled crash.
    if (InterlockedCompareExchange(&s_dumped, 1, 0) != 0) {
        return s_prevFilter ? s_prevFilter(ep) : EXCEPTION_EXECUTE_HANDLER;
    }

    // Everything queued in the session log must reach disk first.
    Logger::Flush();

    DWORD code = ep->ExceptionRecord->ExceptionCode;
    uintptr_t at = (uintptr_t)ep->ExceptionRecord->ExceptionAddress;
    Logger::Log("!!! CRASH !!! 0x%08X (%s) at 0x%08X t=%lu",
                code, ExceptionName(code), at, GetCurrentThreadId());
    LogAccessViolationDetail(ep->ExceptionRecord);

    time_t now = time(nullptr);
    struct tm tm_buf;
    localtime_s(&tm_buf, &now);

    char txtPath[MAX_PATH], dmpPath[MAX_PATH];
    snprintf(txtPath, sizeof(txtPath), "%s\\crash_%04d%02d%02d_%02d%02d%02d.txt",
             g_logDir, tm_buf.tm_year + 1900, tm_buf.tm_mon + 1, tm_buf.tm_mday,
             tm_buf.tm_hour, tm_buf.tm_min, tm_buf.tm_sec);
    snprintf(dmpPath, sizeof(dmpPath), "%s\\crash_%04d%02d%02d_%02d%02d%02d.dmp",
             g_logDir, tm_buf.tm_year + 1900, tm_buf.tm_mon + 1, tm_buf.tm_mday,
             tm_buf.tm_hour, tm_buf.tm_min, tm_buf.tm_sec);

    // Each report writer is individually guarded against unreadable
    // memory; if something here still faults, the OS re-dispatches to the
    // unhandled filter, whose one-shot flag chains onward immediately.
    WriteTextReport(ep, txtPath);
    WriteMinidump(ep, dmpPath);
    Logger::Flush();

    // Chain to whatever was registered before us (WowError, wow_optimize,
    // ...) so the client can still do its own reporting.
    if (s_prevFilter) {
        return s_prevFilter(ep);
    }
    return EXCEPTION_EXECUTE_HANDLER;
}

// ---------------------------------------------------------------------------
// Process-exit hooks
// ---------------------------------------------------------------------------
typedef BOOL (WINAPI *TerminateProcess_fn)(HANDLE, UINT);
typedef void (WINAPI *ExitProcess_fn)(UINT);
typedef LPTOP_LEVEL_EXCEPTION_FILTER (WINAPI *SetUnhandledExceptionFilter_fn)(LPTOP_LEVEL_EXCEPTION_FILTER);

static TerminateProcess_fn g_origTerminateProcess = nullptr;
static ExitProcess_fn g_origExitProcess = nullptr;
static SetUnhandledExceptionFilter_fn g_origSuef = nullptr;

static BOOL WINAPI HookedTerminateProcess(HANDLE hProcess, UINT uExitCode) {
    // Logging is best-effort; a fault here would re-dispatch to the
    // unhandled filter (which chains onward), and the original
    // TerminateProcess still runs from the caller's frame below.
    if (hProcess == GetCurrentProcess() ||
        (hProcess && GetProcessId(hProcess) == GetCurrentProcessId())) {
        Logger::Flush();
        Logger::Log("!!! TERMINATE PROCESS (code=%u) caller=0x%08X t=%lu",
                    uExitCode, (unsigned)(uintptr_t)__builtin_return_address(0),
                    GetCurrentThreadId());
        Logger::Flush();
    }
    return g_origTerminateProcess(hProcess, uExitCode);
}

static void WINAPI HookedExitProcess(UINT uExitCode) {
    if (uExitCode != 0) {
        Logger::Flush();
        Logger::Log("!!! EXIT PROCESS (code=%u) caller=0x%08X t=%lu - "
                    "abnormal termination without an exception",
                    uExitCode, (unsigned)(uintptr_t)__builtin_return_address(0),
                    GetCurrentThreadId());
        Logger::Flush();
    } else {
        Logger::Log("exit: normal shutdown (code=0)");
        Logger::Flush();
    }
    g_origExitProcess(uExitCode);
}

static LPTOP_LEVEL_EXCEPTION_FILTER WINAPI HookedSetUnhandledExceptionFilter(
        LPTOP_LEVEL_EXCEPTION_FILTER filter) {
    // If the caller installs our own filter, pass it through so it really
    // registers with the OS.  Anyone else's filter is remembered for
    // chaining but NOT registered - our filter stays the OS's entry point
    // so the report is always written.
    if (filter == (LPTOP_LEVEL_EXCEPTION_FILTER)&UnhandledFilter) {
        return g_origSuef(filter);
    }
    LPTOP_LEVEL_EXCEPTION_FILTER old = s_prevFilter;
    s_prevFilter = filter;
    return old;
}

// ---------------------------------------------------------------------------
// Runtime-resolved kernel32 detours: read the live prologue instead of
// hardcoding bytes (kernel32 varies across Windows versions; hooking the
// live function with its own bytes is build-independent).  The prologue
// length comes from DetourKernel32PrologueLen so the relocated trampoline
// always ends on an instruction boundary - a cut-off FF 25 imm32 is what
// crashes the process.
// ---------------------------------------------------------------------------
static bool DetourKernel32(const char* name, void* hookFn, void** origOut) {
    HMODULE hKernel32 = GetModuleHandleA("kernel32.dll");
    if (!hKernel32) return false;
    uintptr_t target = (uintptr_t)GetProcAddress(hKernel32, name);
    if (!target) return false;

    uint8_t head[12];
    memcpy(head, (const void*)target, sizeof(head));
    size_t len = DetourKernel32PrologueLen(head, sizeof(head));
    if (len == 0) {
        Logger::Log("hook: %s @0x%08X has an unrecognized prologue; skipping",
                    name, (unsigned)target);
        return false;
    }

    bool chained = false;
    void* orig = nullptr;
    if (!InstallDetour(target, head, len, hookFn, &orig, &chained)) {
        return false;
    }
    *origOut = orig;
    return true;
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------
namespace CrashReporter {

void RegisterEarly() {
    // Vectored handler: runs before every frame-based handler AND before
    // the unhandled filter, so a fault the client swallows still leaves a
    // record.  Registered first in DllMain - startup crashes are the point.
    AddVectoredExceptionHandler(1, FirstChanceProbe);

    s_prevFilter = SetUnhandledExceptionFilter(UnhandledFilter);
    Logger::Log("crash: vectored handler + unhandled filter registered");
}

void InstallProcessHooks() {
    if (DetourKernel32("TerminateProcess", (void*)HookedTerminateProcess,
                       (void**)&g_origTerminateProcess)) {
        Logger::Log("crash: TerminateProcess hook active (silent-kill detection)");
    }
    if (DetourKernel32("ExitProcess", (void*)HookedExitProcess,
                       (void**)&g_origExitProcess)) {
        Logger::Log("crash: ExitProcess hook active (abnormal-exit detection)");
    }
    if (DetourKernel32("SetUnhandledExceptionFilter", (void*)HookedSetUnhandledExceptionFilter,
                       (void**)&g_origSuef)) {
        // Our filter was registered with the OS in RegisterEarly.  If a
        // later registration displaced it (another plugin won the chain),
        // re-assert it now that our hook is the outer layer.
        LPTOP_LEVEL_EXCEPTION_FILTER old = g_origSuef(UnhandledFilter);
        if (old && old != UnhandledFilter) {
            s_prevFilter = old;
        }
        Logger::Log("crash: SetUnhandledExceptionFilter hook active (override protection)");
    }
}

int FirstChanceTotal()  { return (int)g_firstChanceTotal; }
int FirstChanceRepeats(){ return (int)g_firstChanceRepeats; }

}  // namespace CrashReporter
