// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// crash_log.dll - exception capture and crash reporting, x64.
//
// The 32-bit build's three capture layers carry over unchanged in order:
//
//   1. Vectored first-chance handler: sees every fatal-class exception the
//      moment it is raised, even one the client later swallows, logs it and
//      returns EXCEPTION_CONTINUE_SEARCH so the client's own handlers and the
//      debugger still run.  Re-entry is guarded by thread id and a repeated
//      fault at one address collapses into a counter.
//   2. Unhandled-exception filter: one-shot; flushes the session log, writes a
//      self-contained text report and a minidump into crash_logs, then chains
//      to the filter that was registered before this DLL.
//   3. ExitProcess / TerminateProcess hooks: catch the silent exits that raise
//      no exception at all.  SetUnhandledExceptionFilter is hooked too, so a
//      later plugin cannot displace the report filter without being seen.
//
// x64 changes the report, not the policy:
//
//   * CONTEXT64 registers, RIP-relative fault reporting and an RSP-based
//     return-address scan instead of an EBP chain;
//   * user/kernel/non-canonical address classification from core.h;
//   * no EBP-only assumption anywhere -- WoW64 code is built without frame
//     pointers in most paths;
//   * dbghelp is loaded by full System32 path with
//     LOAD_LIBRARY_SEARCH_SYSTEM32, never from the game folder.
//
// Crash-path discipline: no heap allocation and no std::string in the report
// writers; every client pointer is read through crashlog::IsReadableRange or
// ReadProcessMemory; the exception record and context are copied before the
// minidump call so the report and the dump agree on one snapshot.
#define WIN32_LEAN_AND_MEAN
#include "crash_reporter.h"

#include <dbghelp.h>
#include <tlhelp32.h>

#include <cstdarg>
#include <cstdio>
#include <cstring>

#include "api.h"
#include "core.h"
#include "logger.h"
#include "memory.h"

#ifndef LOAD_LIBRARY_SEARCH_SYSTEM32
#define LOAD_LIBRARY_SEARCH_SYSTEM32 0x00000800
#endif

namespace {

char g_logDir[MAX_PATH] = {};

// The snapshot the report and the minidump are both written from.  A valid
// copy is what lets the dump writer run after the text report without
// depending on the original EXCEPTION_POINTERS still being intact.
EXCEPTION_RECORD g_recordCopy = {};
CONTEXT g_contextCopy = {};
EXCEPTION_POINTERS g_pointersCopy = {};

volatile LONG g_firstChanceTotal = 0;
volatile LONG g_firstChanceRepeats = 0;
volatile LONG g_firstChanceLogged = 0;
constexpr LONG kFirstChanceLogLimit = 8;

// Re-entry guard by thread id.  A fault raised while the probe is logging
// leaves at once instead of recursing through the logger.
volatile DWORD g_probeThreadId = 0;
uintptr_t g_lastFaultAddr = 0;

// --- report helpers --------------------------------------------------------

void WriteSection(HANDLE h, const char* text) {
    DWORD written = 0;
    WriteFile(h, text, static_cast<DWORD>(std::strlen(text)), &written,
              nullptr);
}

void WriteLineF(HANDLE h, const char* fmt, ...) {
    char buf[768];
    va_list args;
    va_start(args, fmt);
    const int n = std::vsnprintf(buf, sizeof(buf), fmt, args);
    va_end(args);
    if (n <= 0) return;
    const DWORD len = static_cast<DWORD>(
        static_cast<size_t>(n) < sizeof(buf) ? static_cast<size_t>(n)
                                             : sizeof(buf) - 1);
    DWORD written = 0;
    WriteFile(h, buf, len, &written, nullptr);
}

void LogAccessViolationDetail(const EXCEPTION_RECORD* record,
                              const CONTEXT* context) {
    if (!record || record->ExceptionCode != EXCEPTION_ACCESS_VIOLATION) return;
    if (record->NumberParameters < 2) return;
    const ULONG_PTR operation = record->ExceptionInformation[0];
    const ULONG_PTR address = record->ExceptionInformation[1];
    MEMORY_BASIC_INFORMATION mbi = {};
    const bool queryOk =
        VirtualQuery(reinterpret_cast<const void*>(address), &mbi,
                     sizeof(mbi)) == sizeof(mbi);
    logger::Log("    FAULT: %s 0x%016llX (%s)",
                crashlog::AccessKind(operation),
                static_cast<unsigned long long>(address),
                crashlog::RegionName(address, queryOk, mbi.State, mbi.Protect));
    if (context) {
        logger::Log("    RIP=0x%016llX RSP=0x%016llX",
                    static_cast<unsigned long long>(context->Rip),
                    static_cast<unsigned long long>(context->Rsp));
    }
}

void CopyExceptionPointers(EXCEPTION_POINTERS* ep) {
    if (ep && ep->ExceptionRecord) {
        g_recordCopy = *ep->ExceptionRecord;
        if (ep->ContextRecord) {
            g_contextCopy = *ep->ContextRecord;
        } else {
            std::memset(&g_contextCopy, 0, sizeof(g_contextCopy));
        }
    } else {
        std::memset(&g_recordCopy, 0, sizeof(g_recordCopy));
        std::memset(&g_contextCopy, 0, sizeof(g_contextCopy));
    }
    g_pointersCopy.ExceptionRecord = &g_recordCopy;
    g_pointersCopy.ContextRecord = &g_contextCopy;
}

// ---------------------------------------------------------------------------
// First-chance probe
// ---------------------------------------------------------------------------

LONG CALLBACK FirstChanceProbe(EXCEPTION_POINTERS* ep) {
    if (!ep || !ep->ExceptionRecord) return EXCEPTION_CONTINUE_SEARCH;
    const DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (!crashlog::IsFatalClass(code)) return EXCEPTION_CONTINUE_SEARCH;

    const DWORD tid = GetCurrentThreadId();
    if (g_probeThreadId == tid) return EXCEPTION_CONTINUE_SEARCH;
    g_probeThreadId = tid;

    const uintptr_t at =
        reinterpret_cast<uintptr_t>(ep->ExceptionRecord->ExceptionAddress);
    InterlockedIncrement(&g_firstChanceTotal);

    // A fault loop around one address is one fact.  Counting repeats keeps a
    // __except retry loop from filling the disk.
    if (at == g_lastFaultAddr) {
        InterlockedIncrement(&g_firstChanceRepeats);
        g_probeThreadId = 0;
        return EXCEPTION_CONTINUE_SEARCH;
    }
    g_lastFaultAddr = at;

    if (InterlockedIncrement(&g_firstChanceLogged) <= kFirstChanceLogLimit) {
        // Deliberately no GetModuleHandleExA here: this can run on a thread
        // that already holds the loader lock.
        logger::Log("!!! FIRST-CHANCE %s at 0x%016llX t=%lu - handled or "
                    "not, it happened",
                    crashlog::ExceptionName(code),
                    static_cast<unsigned long long>(at),
                    static_cast<unsigned long>(tid));
        LogAccessViolationDetail(ep->ExceptionRecord, ep->ContextRecord);
        logger::Flush();
    }

    g_probeThreadId = 0;
    return EXCEPTION_CONTINUE_SEARCH;
}

// ---------------------------------------------------------------------------
// Report sections
// ---------------------------------------------------------------------------

void WriteRegisters(HANDLE h, const CONTEXT* ctx) {
    WriteSection(h, "\n=== REGISTERS ===\n");
    if (!ctx) {
        WriteSection(h, "  (no context record)\n");
        return;
    }
    crashlog::Registers r;
    r.rax = ctx->Rax;
    r.rbx = ctx->Rbx;
    r.rcx = ctx->Rcx;
    r.rdx = ctx->Rdx;
    r.rsi = ctx->Rsi;
    r.rdi = ctx->Rdi;
    r.rbp = ctx->Rbp;
    r.rsp = ctx->Rsp;
    r.r8 = ctx->R8;
    r.r9 = ctx->R9;
    r.r10 = ctx->R10;
    r.r11 = ctx->R11;
    r.r12 = ctx->R12;
    r.r13 = ctx->R13;
    r.r14 = ctx->R14;
    r.r15 = ctx->R15;
    r.rip = ctx->Rip;
    r.eflags = ctx->EFlags;
    r.cs = ctx->SegCs;
    r.ss = ctx->SegSs;
    char text[1024];
    crashlog::FormatRegisters(text, sizeof(text), r);
    WriteSection(h, text);
}

void WriteInstructions(HANDLE h, const CONTEXT* ctx) {
    WriteSection(h, "\n=== INSTRUCTIONS AT RIP ===\n");
    if (!ctx) {
        WriteSection(h, "  (no context record)\n");
        return;
    }
    unsigned char bytes[16] = {};
    if (!ReadProcessMemory(GetCurrentProcess(),
                           reinterpret_cast<const void*>(
                               static_cast<uintptr_t>(ctx->Rip)),
                           bytes, sizeof(bytes), nullptr)) {
        WriteSection(h, "  (inaccessible)\n");
        return;
    }
    char text[128];
    size_t at = 0;
    at += static_cast<size_t>(
        std::snprintf(text + at, sizeof(text) - at, "  "));
    for (size_t i = 0; i < sizeof(bytes) && at + 5 < sizeof(text); ++i) {
        at += static_cast<size_t>(std::snprintf(
            text + at, sizeof(text) - at, "%02X ", bytes[i]));
    }
    at += static_cast<size_t>(
        std::snprintf(text + at, sizeof(text) - at, "\n"));
    WriteSection(h, text);
}

// Writes "module.dll+0x1234" for an address, or the bare address.  Uses no
// allocation: the caller supplies the buffer.
void ModuleLabel(uint64_t address, char* out, size_t cap) {
    HMODULE module = nullptr;
    if (address &&
        GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                               GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                           reinterpret_cast<LPCSTR>(
                               static_cast<uintptr_t>(address)),
                           &module) &&
        module) {
        char path[MAX_PATH] = {};
        if (GetModuleFileNameA(module, path, sizeof(path))) {
            const char* base = std::strrchr(path, '\\');
            base = base ? base + 1 : path;
            std::snprintf(out, cap, "%s+0x%llX", base,
                          static_cast<unsigned long long>(
                              address - reinterpret_cast<uintptr_t>(module)));
            return;
        }
    }
    std::snprintf(out, cap, "0x%016llX",
                  static_cast<unsigned long long>(address));
}

// x64 stack walk: the frame-pointer chain is not something to depend on, so
// the faulting RSP is scanned for values that point at executable memory.
// Those are the candidate return addresses; the first 64 are printed.  When
// RIP itself is zero -- a call through a null function pointer -- the first
// candidate is usually the caller.
void WriteStackWalk(HANDLE h, const CONTEXT* ctx) {
    WriteSection(h, "\n=== STACK TRACE (RSP scan for return addresses) ===\n");
    if (!ctx) {
        WriteSection(h, "  (no context record)\n");
        return;
    }
    char label[320];
    ModuleLabel(ctx->Rip, label, sizeof(label));
    WriteLineF(h, "  [%02d] RIP=0x%016llX  (%s)\n", 0,
               static_cast<unsigned long long>(ctx->Rip), label);

    int printed = 1;
    bool found = false;
    for (size_t slot = 0; slot < 512 && printed < 64; ++slot) {
        const uint64_t address =
            static_cast<uint64_t>(ctx->Rsp) + slot * sizeof(uint64_t);
        if (!crashlog::IsReadableRange(
                reinterpret_cast<const void*>(
                    static_cast<uintptr_t>(address)),
                sizeof(uint64_t))) {
            break;
        }
        uint64_t value = 0;
        std::memcpy(&value,
                    reinterpret_cast<const void*>(
                        static_cast<uintptr_t>(address)),
                    sizeof(value));
        if (!api::IsExecutableAddress(
                reinterpret_cast<const void*>(
                    static_cast<uintptr_t>(value)))) {
            continue;
        }
        ModuleLabel(value, label, sizeof(label));
        WriteLineF(h, "  [%02d] RSP+0x%03zX = 0x%016llX  (%s)\n", printed,
                   slot * sizeof(uint64_t),
                   static_cast<unsigned long long>(value), label);
        ++printed;
        found = true;
    }
    if (!found) {
        WriteSection(h, "  (no stack value points at executable memory)\n");
    }
}

// The raw scan prints the first 64 stack words and labels the ones that land
// inside a loaded module.  It is the section that still says something when
// the return-address scan finds nothing.
void WriteRawStackScan(HANDLE h, const CONTEXT* ctx) {
    WriteSection(h, "\n=== STACK SCAN (raw RSP values) ===\n");
    if (!ctx) {
        WriteSection(h, "  (no context record)\n");
        return;
    }
    char label[320];
    for (size_t slot = 0; slot < 64; ++slot) {
        const uint64_t address =
            static_cast<uint64_t>(ctx->Rsp) + slot * sizeof(uint64_t);
        if (!crashlog::IsReadableRange(
                reinterpret_cast<const void*>(
                    static_cast<uintptr_t>(address)),
                sizeof(uint64_t))) {
            break;
        }
        uint64_t value = 0;
        std::memcpy(&value,
                    reinterpret_cast<const void*>(
                        static_cast<uintptr_t>(address)),
                    sizeof(value));
        ModuleLabel(value, label, sizeof(label));
        WriteLineF(h, "  [RSP+0x%03zX] = 0x%016llX  (%s)\n",
                   slot * sizeof(uint64_t),
                   static_cast<unsigned long long>(value), label);
    }
}

void WriteMpqTrace(HANDLE h) {
    static crashlog::MpqOpenEntry ring[crashlog::kMpqRingSize];
    const uint32_t now = GetTickCount();
    const int n = logger::SnapshotMpq(ring, crashlog::kMpqRingSize);

    WriteSection(
        h, "\n=== MPQ FILE OPENS (in-MPQ contents, most recent first) ===\n");
    if (n == 0) {
        WriteSection(h, "  (none recorded - the client died before opening "
                        "anything)\n");
        return;
    }
    for (int i = 0; i < n; ++i) {
        char line[512];
        crashlog::FormatMpqTraceLine(line, sizeof(line), now, ring[i]);
        WriteLineF(h, "%s\n", line);
    }
    WriteLineF(h, "  (%d opens recorded in this session)\n",
               logger::MpqCount());
}

void WriteFileTrace(HANDLE h) {
    static crashlog::FileOpenEntry ring[crashlog::kFileRingSize];
    const uint32_t now = GetTickCount();
    const int n = logger::SnapshotFile(ring, crashlog::kFileRingSize);

    WriteSection(h, "\n=== ON-DISK FILE OPENS (most recent first) ===\n");
    if (n == 0) {
        WriteSection(h, "  (none recorded)\n");
        return;
    }
    for (int i = 0; i < n; ++i) {
        char line[512];
        crashlog::FormatFileTraceLine(line, sizeof(line), now, ring[i]);
        WriteLineF(h, "%s\n", line);
    }
    WriteLineF(h, "  (%d opens recorded in this session)\n",
               logger::FileCount());
}

void WriteMemoryInfo(HANDLE h) {
    WriteSection(h, "\n=== MEMORY STATE ===\n");

    MEMORYSTATUSEX status = {};
    status.dwLength = sizeof(status);
    if (GlobalMemoryStatusEx(&status)) {
        WriteLineF(h,
                   "  System: %.1f MB physical, %.1f MB free, pagefile "
                   "%.1f / %.1f MB\n",
                   status.ullTotalPhys / (1024.0 * 1024.0),
                   status.ullAvailPhys / (1024.0 * 1024.0),
                   status.ullAvailPageFile / (1024.0 * 1024.0),
                   status.ullTotalPageFile / (1024.0 * 1024.0));
    }

    // x64 user space is walked by region size, with a hard iteration cap.  A
    // fragmented or exhausted address space is still the classic reason a big
    // MPQ read fails to map and dies at startup.
    uintptr_t address = crashlog::kNullPageLimit;
    SIZE_T largestFree = 0;
    SIZE_T totalFree = 0;
    int regions = 0;
    while (address < crashlog::kUserAddressLimit && regions < 200000) {
        MEMORY_BASIC_INFORMATION mbi = {};
        if (VirtualQuery(reinterpret_cast<const void*>(address), &mbi,
                         sizeof(mbi)) == sizeof(mbi)) {
            if (mbi.State == MEM_FREE) {
                if (mbi.RegionSize > largestFree) largestFree = mbi.RegionSize;
                totalFree += mbi.RegionSize;
            }
            uintptr_t next = address + mbi.RegionSize;
            if (next <= address || mbi.RegionSize == 0) {
                next = address + 0x10000;
            }
            address = next;
        } else {
            address += 0x10000;
        }
        ++regions;
    }
    WriteLineF(h, "  User VA free: %.1f MB, largest block %.1f MB%s\n",
               totalFree / (1024.0 * 1024.0),
               largestFree / (1024.0 * 1024.0),
               largestFree < 256 * 1024 * 1024 ? "  WARNING: FRAGMENTED" : "");
}

void WriteModuleMap(HANDLE h) {
    WriteSection(h, "\n=== LOADED MODULES ===\n");
    HANDLE snap = CreateToolhelp32Snapshot(
        TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, GetCurrentProcessId());
    if (snap == INVALID_HANDLE_VALUE) return;

    MODULEENTRY32 entry = {};
    entry.dwSize = sizeof(entry);
    if (Module32First(snap, &entry)) {
        do {
            WriteLineF(
                h, "  0x%016llX - 0x%016llX  %s\n",
                static_cast<unsigned long long>(
                    reinterpret_cast<uintptr_t>(entry.modBaseAddr)),
                static_cast<unsigned long long>(
                    reinterpret_cast<uintptr_t>(entry.modBaseAddr) +
                    entry.modBaseSize),
                entry.szModule);
        } while (Module32Next(snap, &entry));
    }
    CloseHandle(snap);
}

void WriteTextReport(EXCEPTION_POINTERS* ep, const char* path) {
    HANDLE h = CreateFileA(path, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        logger::Log("crash: could not create %s", path);
        return;
    }

    SYSTEMTIME st;
    GetLocalTime(&st);
    const DWORD code = ep->ExceptionRecord->ExceptionCode;
    const uintptr_t at =
        reinterpret_cast<uintptr_t>(ep->ExceptionRecord->ExceptionAddress);

    WriteLineF(h,
               "crash_log.dll crash report (x64)\n"
               "==================================================\n"
               "Time:       %04d-%02d-%02d %02d:%02d:%02d\n"
               "Process ID: %lu\n"
               "Thread ID:  %lu\n"
               "Exception:  0x%08lX (%s) at 0x%016llX\n",
               st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond,
               static_cast<unsigned long>(GetCurrentProcessId()),
               static_cast<unsigned long>(GetCurrentThreadId()), code,
               crashlog::ExceptionName(code),
               static_cast<unsigned long long>(at));

    if (code == EXCEPTION_ACCESS_VIOLATION &&
        ep->ExceptionRecord->NumberParameters >= 2) {
        const ULONG_PTR operation = ep->ExceptionRecord->ExceptionInformation[0];
        const ULONG_PTR fault =
            ep->ExceptionRecord->ExceptionInformation[1];
        MEMORY_BASIC_INFORMATION mbi = {};
        const bool queryOk =
            VirtualQuery(reinterpret_cast<const void*>(fault), &mbi,
                         sizeof(mbi)) == sizeof(mbi);
        WriteLineF(h, "Fault:      %s 0x%016llX (%s)\n",
                   crashlog::AccessKind(operation),
                   static_cast<unsigned long long>(fault),
                   crashlog::RegionName(fault, queryOk, mbi.State, mbi.Protect));
    }

    char label[320];
    ModuleLabel(at, label, sizeof(label));
    WriteLineF(h, "Crash module: %s\n", label);

    WriteLineF(h, "\nFirst-chance exceptions this session: %d fatal-class, "
                  "%d repeats\n",
               CrashReporter::FirstChanceTotal(),
               CrashReporter::FirstChanceRepeats());

    WriteRegisters(h, ep->ContextRecord);
    WriteInstructions(h, ep->ContextRecord);
    WriteStackWalk(h, ep->ContextRecord);
    WriteRawStackScan(h, ep->ContextRecord);
    WriteMpqTrace(h);
    WriteFileTrace(h);
    WriteMemoryInfo(h);
    WriteModuleMap(h);

    WriteSection(h,
                 "\n=== HOW TO READ THIS ===\n"
                 "  The MPQ/FILE OPEN sections show the last opens before the "
                 "fault.\n"
                 "  The line marked IN-FLIGHT is the file that was being "
                 "opened when the\n"
                 "  exception fired - the usual suspect for a startup error. "
                 "The stack\n"
                 "  trace scans RSP for executable addresses; a value that "
                 "lands here\n"
                 "  without a frame pointer is still a candidate return "
                 "address.\n"
                 "  Load the .dmp in WinDbg for a full stack.\n");
    CloseHandle(h);
    logger::Log("crash: text report -> %s", path);
}

// ---------------------------------------------------------------------------
// Minidump
//
// dbghelp is loaded by full path from System32 with
// LOAD_LIBRARY_SEARCH_SYSTEM32.  A private dbghelp.dll next to the client is
// exactly the copy that must not be used: a broken one takes the handler down
// with it.  The dump types are the 32-bit build's; both are architecture-neutral
// flags understood by the x64 writer.
// ---------------------------------------------------------------------------

using MiniDumpWriteDumpFn =
    BOOL(WINAPI*)(HANDLE, DWORD, HANDLE, MINIDUMP_TYPE,
                  PMINIDUMP_EXCEPTION_INFORMATION,
                  PMINIDUMP_USER_STREAM_INFORMATION,
                  PMINIDUMP_CALLBACK_INFORMATION);

MiniDumpWriteDumpFn ResolveSystemMiniDumpWriteDump() {
    static MiniDumpWriteDumpFn function = nullptr;
    static bool tried = false;
    if (tried) return function;
    tried = true;

    wchar_t path[MAX_PATH] = {};
    const UINT n = GetSystemDirectoryW(path, MAX_PATH);
    if (n == 0 || n + 16 >= MAX_PATH) return nullptr;
    lstrcatW(path, L"\\dbghelp.dll");

    HMODULE module =
        LoadLibraryExW(path, nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!module) {
        // The flag is unavailable only on unpatched pre-8 systems; ask the
        // loader for its System32 copy rather than falling back to the game
        // directory.
        module = LoadLibraryExW(L"dbghelp.dll", nullptr,
                                LOAD_LIBRARY_SEARCH_SYSTEM32);
    }
    if (!module) {
        logger::Log("crash: System32 dbghelp.dll could not be loaded");
        return nullptr;
    }
    // GetProcAddress returns FARPROC, a different function type.  Copying the
    // pointer value rather than casting it keeps -Wcast-function-type quiet
    // and is the same bits either way.
    const FARPROC raw = GetProcAddress(module, "MiniDumpWriteDump");
    MiniDumpWriteDumpFn resolved = nullptr;
    static_assert(sizeof(resolved) == sizeof(raw),
                  "function pointers are address-sized on x64");
    std::memcpy(&resolved, &raw, sizeof(resolved));
    function = resolved;
    return function;
}

void WriteMinidump(EXCEPTION_POINTERS* ep, const char* path) {
    MiniDumpWriteDumpFn writeDump = ResolveSystemMiniDumpWriteDump();
    if (!writeDump) {
        logger::Log("crash: no minidump (System32 dbghelp.dll unavailable)");
        return;
    }

    HANDLE file = CreateFileA(path, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                              FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        logger::Log("crash: could not create %s", path);
        return;
    }

    MINIDUMP_EXCEPTION_INFORMATION info = {};
    info.ThreadId = GetCurrentThreadId();
    info.ExceptionPointers = ep;
    info.ClientPointers = FALSE;

    BOOL ok = writeDump(GetCurrentProcess(), GetCurrentProcessId(), file,
                        MiniDumpWithIndirectlyReferencedMemory, &info,
                        nullptr, nullptr);
    if (!ok) {
        ok = writeDump(GetCurrentProcess(), GetCurrentProcessId(), file,
                       MiniDumpNormal, &info, nullptr, nullptr);
    }
    CloseHandle(file);
    if (ok) {
        logger::Log("crash: minidump -> %s", path);
    } else {
        logger::Log("crash: minidump write failed (GetLastError=%lu)",
                    static_cast<unsigned long>(GetLastError()));
    }
}

// ---------------------------------------------------------------------------
// Unhandled-exception filter
// ---------------------------------------------------------------------------

LPTOP_LEVEL_EXCEPTION_FILTER g_prevFilter = nullptr;
volatile LONG g_dumped = 0;

LONG WINAPI UnhandledFilter(EXCEPTION_POINTERS* ep) {
    if (!ep || !ep->ExceptionRecord) {
        return g_prevFilter ? g_prevFilter(ep) : EXCEPTION_EXECUTE_HANDLER;
    }
    if (InterlockedCompareExchange(&g_dumped, 1, 0) != 0) {
        // One report per process.  A fault inside the report writer lands
        // here with the flag already set and chains immediately.
        return g_prevFilter ? g_prevFilter(ep) : EXCEPTION_EXECUTE_HANDLER;
    }

    logger::Flush();

    const DWORD code = ep->ExceptionRecord->ExceptionCode;
    const uintptr_t at =
        reinterpret_cast<uintptr_t>(ep->ExceptionRecord->ExceptionAddress);
    logger::Log("!!! CRASH !!! 0x%08lX (%s) at 0x%016llX t=%lu",
                static_cast<unsigned long>(code),
                crashlog::ExceptionName(code),
                static_cast<unsigned long long>(at),
                static_cast<unsigned long>(GetCurrentThreadId()));
    LogAccessViolationDetail(ep->ExceptionRecord, ep->ContextRecord);

    CopyExceptionPointers(ep);

    SYSTEMTIME st;
    GetLocalTime(&st);
    char txtPath[MAX_PATH];
    char dmpPath[MAX_PATH];
    std::snprintf(txtPath, sizeof(txtPath),
                  "%s\\crash_%04d%02d%02d_%02d%02d%02d.txt",
                  g_logDir[0] ? g_logDir : ".", st.wYear, st.wMonth, st.wDay,
                  st.wHour, st.wMinute, st.wSecond);
    std::snprintf(dmpPath, sizeof(dmpPath),
                  "%s\\crash_%04d%02d%02d_%02d%02d%02d.dmp",
                  g_logDir[0] ? g_logDir : ".", st.wYear, st.wMonth, st.wDay,
                  st.wHour, st.wMinute, st.wSecond);

    WriteTextReport(&g_pointersCopy, txtPath);
    WriteMinidump(&g_pointersCopy, dmpPath);
    logger::Flush();

    if (g_prevFilter) return g_prevFilter(ep);
    return EXCEPTION_EXECUTE_HANDLER;
}

// ---------------------------------------------------------------------------
// Process-exit and filter hooks
// ---------------------------------------------------------------------------

using TerminateProcessFn = BOOL(WINAPI*)(HANDLE, UINT);
using ExitProcessFn = void(WINAPI*)(UINT);
using SetUnhandledExceptionFilterFn = LPTOP_LEVEL_EXCEPTION_FILTER(WINAPI*)(
    LPTOP_LEVEL_EXCEPTION_FILTER);

TerminateProcessFn g_origTerminateProcess = nullptr;
ExitProcessFn g_origExitProcess = nullptr;
SetUnhandledExceptionFilterFn g_origSuef = nullptr;

BOOL WINAPI HookedTerminateProcess(HANDLE hProcess, UINT uExitCode) {
    // Logging is best effort: a fault here re-dispatches to the unhandled
    // filter, whose one-shot flag chains onward.  The original still runs.
    if (hProcess == GetCurrentProcess() ||
        (hProcess && GetProcessId(hProcess) == GetCurrentProcessId())) {
        logger::Flush();
        logger::Log("!!! TERMINATE PROCESS (code=%u) caller=0x%016llX t=%lu",
                    uExitCode,
                    static_cast<unsigned long long>(
                        reinterpret_cast<uintptr_t>(
                            __builtin_return_address(0))),
                    static_cast<unsigned long>(GetCurrentThreadId()));
        logger::Flush();
    }
    return g_origTerminateProcess(hProcess, uExitCode);
}

void WINAPI HookedExitProcess(UINT uExitCode) {
    if (uExitCode != 0) {
        logger::Flush();
        logger::Log("!!! EXIT PROCESS (code=%u) caller=0x%016llX t=%lu - "
                    "abnormal termination without an exception",
                    uExitCode,
                    static_cast<unsigned long long>(
                        reinterpret_cast<uintptr_t>(
                            __builtin_return_address(0))),
                    static_cast<unsigned long>(GetCurrentThreadId()));
        logger::Flush();
    } else {
        logger::Log("exit: normal shutdown (code=0)");
        logger::Flush();
    }
    g_origExitProcess(uExitCode);
}

LPTOP_LEVEL_EXCEPTION_FILTER WINAPI
HookedSetUnhandledExceptionFilter(LPTOP_LEVEL_EXCEPTION_FILTER filter) {
    // Registering our own filter must reach the OS.  Anybody else's is
    // remembered for chaining but not registered: our filter stays the entry
    // point so the report is always written.
    if (filter == static_cast<LPTOP_LEVEL_EXCEPTION_FILTER>(&UnhandledFilter)) {
        return g_origSuef ? g_origSuef(filter) : nullptr;
    }
    LPTOP_LEVEL_EXCEPTION_FILTER previous = g_prevFilter;
    g_prevFilter = filter;
    return previous;
}

bool InstallExitHook(const char* name, void* detour, void** original,
                     const char* what) {
    api::Installed installed;
    std::string error;
    if (!api::InstallOnExport("kernel32.dll", name, detour, original,
                              installed, error)) {
        logger::Log("crash: %s hook DISABLED - %s", what, error.c_str());
        return false;
    }
    logger::Log("crash: %s hook active (%s)%s", what,
                installed.iat ? "IAT" : "inline",
                installed.iat && !installed.note.empty()
                    ? installed.note.c_str()
                    : "");
    return true;
}

}  // namespace

void CrashReporterSetLogDir(const char* dir) {
    crashlog::CopyText(g_logDir, sizeof(g_logDir), dir);
}

namespace CrashReporter {

void RegisterEarly() {
    // First in DllMain: startup faults are the case this exists for.
    AddVectoredExceptionHandler(1, FirstChanceProbe);
    g_prevFilter = SetUnhandledExceptionFilter(UnhandledFilter);
    logger::Log("crash: vectored handler + unhandled filter registered%s",
                g_prevFilter ? " (previous filter remembered for chaining)"
                             : "");
}

void InstallProcessHooks() {
    InstallExitHook("TerminateProcess",
                    reinterpret_cast<void*>(&HookedTerminateProcess),
                    reinterpret_cast<void**>(&g_origTerminateProcess),
                    "TerminateProcess");
    InstallExitHook("ExitProcess", reinterpret_cast<void*>(&HookedExitProcess),
                    reinterpret_cast<void**>(&g_origExitProcess),
                    "ExitProcess");
    if (InstallExitHook("SetUnhandledExceptionFilter",
                        reinterpret_cast<void*>(
                            &HookedSetUnhandledExceptionFilter),
                        reinterpret_cast<void**>(&g_origSuef),
                        "SetUnhandledExceptionFilter")) {
        // The filter was registered in RegisterEarly.  If a later plugin has
        // displaced it since, re-assert ours now that our hook is outer.
        if (g_origSuef) {
            LPTOP_LEVEL_EXCEPTION_FILTER old = g_origSuef(UnhandledFilter);
            if (old && old != UnhandledFilter) g_prevFilter = old;
        }
    }
}

int FirstChanceTotal() {
    return static_cast<int>(InterlockedCompareExchange(&g_firstChanceTotal, 0, 0));
}

int FirstChanceRepeats() {
    return static_cast<int>(
        InterlockedCompareExchange(&g_firstChanceRepeats, 0, 0));
}

}  // namespace CrashReporter
