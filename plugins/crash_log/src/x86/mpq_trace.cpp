// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// ============================================================================
// crash_log.dll - file-access tracing.
//
// Hooks (all verified against the stock 3.3.5a build 12340 Wow.exe):
//
//   1. The client's core MPQ file open (SFileOpenFile at 0x0045FA10).
//      Every file the client pulls out of an MPQ archive funnels through
//      this one function (the four SFileOpenFileEx-style wrappers at
//      0x4609B0 / 0x460EE4 / 0x460F4C / 0x4611D8 all call it).
//      cdecl, 9 args: (archive, name, scope, flags, 0, &outArchive,
//      &outSize, 0, &outHigh); returns 1 on success.
//
//   2. 0x00424B50 - "open stream by name": the DBC loader's open helper
//      (each DBC-load thunk calls it with the file name and receives a
//      stream object; the SFile handle sits at stream->+4).  The hook
//      registers stream-pointer AND handle -> file name so the read hook
//      can attribute.  __stdcall (a1, name, flags, &outStream), ret 0x10,
//      nonzero on success - the hook must match the callee cleanup or the
//      client's stack is left 16 bytes off.
//
//   3. 0x00422530 - the stream read dispatch (stdcall, 6 args, ret 0x18):
//      (stream, buf, size, ?, ?, ?), switch on stream->type.  This is the
//      read the DBC loader actually performs (the 0x45C5C0 SFileReadFile
//      wrapper is NOT on this path - a first hook attempt there logged
//      zero reads during a full client startup).  The hook:
//        - attributes every read to its file name via the map
//        - accumulates the first 20 bytes of a .dbc across the loader's
//          small header reads and dumps the WDBC header (magic, row
//          count, field count, record size, string block size) once -
//          a row count that differs from stock is the modified-DBC tell
//        - logs each read of a DBFilesClient stream with byte offset and
//          first bytes, so a crash right after a DBC load leaves the
//          exact load trail in the session log
//
//   4. CreateFileA (kernel32, hooked with its own live prologue bytes so
//      no Windows build is hardcoded).  Catches the on-disk side: which
//      .MPQ archive files, WTF configs, caches and logs the client opens
//      or FAILS to open (missing patch-*.MPQ is a classic startup error
//      132 trigger).
//
// Hot-path discipline: no heap, no locks, single WriteFile per log line.
// Paths containing "crash_logs" (our own report/session files) skip the
// CreateFileA hook to avoid recursion.  Never changes client behavior:
// every hook returns exactly what the original did, including GetLastError.
// ============================================================================

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cstdio>
#include <cctype>
#include <cstring>
#include "mpq_trace.h"
#include "logger.h"
#include "detour.h"
#include "mem_guard.h"

namespace {

// ---- client core MPQ open -------------------------------------------------

constexpr uint8_t kCoreOpenPrologue[] = {
    0x55, 0x8B, 0xEC,             // push ebp; mov ebp, esp
    0x64, 0xA1, 0x00, 0x00, 0x00, 0x00,  // mov eax, fs:[0]
    0x6A, 0xFF,                   // push -1
    0x68, 0x30, 0x74, 0x9C, 0x00, // push 0x9C7430 (SEH handler)
};
constexpr uintptr_t kCoreOpenAddr = 0x0045FA10;

typedef int (__cdecl* CoreOpen_fn)(uint32_t archive, const char* name,
                                   uint32_t scope, uint32_t flags,
                                   uint32_t a5, void* outArchive,
                                   void* outSize, uint32_t a8, void* outHigh);
CoreOpen_fn g_origCoreOpen = nullptr;

// ---- open-stream-by-name (DBC loader helper) ------------------------------

constexpr uint8_t kOpenStreamPrologue[] = {
    0x55, 0x8B, 0xEC,             // push ebp; mov ebp, esp
    0x64, 0xA1, 0x00, 0x00, 0x00, 0x00,  // mov eax, fs:[0]
    0x6A, 0xFF,                   // push -1
    0x68, 0x5C, 0x5E, 0x9C, 0x00, // push 0x9C5E5C (SEH handler)
};
constexpr uintptr_t kOpenStreamAddr = 0x00424B50;

// STDCALL - the client target ends in `ret 0x10` and its callers do not
// clean the four arguments.  A cdecl hook here corrupts the caller's stack
// (and the original's ret 0x10 over-pops the hook frame) - that crashed the
// stock client right after the first "Wow.ini" open.
typedef int (__stdcall* OpenStream_fn)(uint32_t a1, const char* name,
                                       uint32_t flags, uint32_t* outStream);
OpenStream_fn g_origOpenStream = nullptr;

// ---- stream read dispatch -------------------------------------------------

constexpr uint8_t kStreamReadPrologue[] = {
    0x55, 0x8B, 0xEC,             // push ebp; mov ebp, esp
    0x81, 0xEC, 0x00, 0x01, 0x00, 0x00,  // sub esp, 0x100
    0x56,                         // push esi
};
constexpr uintptr_t kStreamReadAddr = 0x00422530;

typedef int (__stdcall* StreamRead_fn)(uint32_t stream, void* buf,
                                       uint32_t size, uint32_t a4,
                                       uint32_t a5, uint32_t a6);
StreamRead_fn g_origStreamRead = nullptr;

// ---- handle/stream -> name map (open hooks feed, read hook consumes) ------

constexpr int kHandleMapSize = 128;
constexpr int kHandleNameMax = 128;

struct HandleEntry {
    uint32_t key;                  // stream pointer OR SFile handle (0 = empty)
    char     name[kHandleNameMax];
    uint32_t offset;               // bytes consumed so far (sequential reads)
    uint8_t  headerAccum[20];      // first 20 bytes of the file, gathered
    uint8_t  headerAccumLen;       //   across the loader's small header reads
    bool     headerLogged;
    bool     isDbc;
};

HandleEntry g_handleMap[kHandleMapSize] = {};
volatile LONG g_handleMapPos = 0;
uint32_t g_lastKey = 0;
int      g_lastIndex = -1;

HandleEntry* FindEntry(uint32_t key) {
    if (!key) return nullptr;
    if (key == g_lastKey && g_lastIndex >= 0 &&
        g_handleMap[g_lastIndex].key == key) {
        return &g_handleMap[g_lastIndex];
    }
    for (int i = 0; i < kHandleMapSize; i++) {
        if (g_handleMap[i].key == key) {
            g_lastKey = key;
            g_lastIndex = i;
            return &g_handleMap[i];
        }
    }
    return nullptr;
}

void RegisterEntry(uint32_t key, const char* name) {
    if (!key) return;
    // Re-open of the same key simply overwrites.
    for (int i = 0; i < kHandleMapSize; i++) {
        if (g_handleMap[i].key == key) {
            HandleEntry& e = g_handleMap[i];
            e.key = key;
            SafeCopyString(e.name, sizeof(e.name), name);
            e.offset = 0;
            e.headerAccumLen = 0;
            e.headerLogged = false;
            const char* base = name ? name : "";
            e.isDbc = (strstr(base, "DBFilesClient") != nullptr) ||
                      (strlen(base) > 4 && _stricmp(base + strlen(base) - 4, ".dbc") == 0);
            g_lastKey = key;
            g_lastIndex = i;
            return;
        }
    }
    LONG pos = InterlockedIncrement(&g_handleMapPos) - 1;
    HandleEntry& e = g_handleMap[pos % kHandleMapSize];
    e.key = key;
    SafeCopyString(e.name, sizeof(e.name), name);
    e.offset = 0;
    e.headerAccumLen = 0;
    e.headerLogged = false;
    const char* base = name ? name : "";
    e.isDbc = (strstr(base, "DBFilesClient") != nullptr) ||
              (strlen(base) > 4 && _stricmp(base + strlen(base) - 4, ".dbc") == 0);
    g_lastKey = key;
    g_lastIndex = (int)(pos % kHandleMapSize);
}

// Resolves the entry for a read: by stream pointer first (what the read
// hook receives), then by the SFile handle stored at stream->+4.
HandleEntry* FindForStream(uint32_t stream) {
    HandleEntry* e = FindEntry(stream);
    if (e) return e;
    uint32_t handle = 0;
    if (IsReadableRange((const void*)stream, 8)) {
        handle = *(volatile uint32_t*)(stream + 4);
    }
    if (handle) {
        e = FindEntry(handle);
    }
    return e;
}

// One frame up from the hook: the return address of the function that
// called the client wrapper, i.e. who actually asked for the open/read.
// frame_address(1) is the hook's frame (CallerUp is a separate frame);
// [hookFrame] = the wrapper's saved frame base; [wrapperFrame+4] = the
// wrapper's return address.
//
// Every hop is readability-checked: a frame-pointer-less (FPO) client
// frame leaves a heap/stack garbage value in its saved-ebp slot, and an
// unchecked walk of it crashed the client once already (the first naked
// asm version faulted inside crash_log.dll and took the game down at
// +78 ms).  A hook must never fault - if the walk is not provably safe,
// report 0.
uint32_t CallerUp() __attribute__((noinline));
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wframe-address"
uint32_t CallerUp() {
    uint32_t hookFrame = (uint32_t)(uintptr_t)__builtin_frame_address(1);
    if (!hookFrame || !IsReadableRange((const void*)hookFrame, 4)) return 0;
    uint32_t wrapperFrame = *(volatile uint32_t*)hookFrame;
    if (!wrapperFrame || !IsReadableRange((const void*)wrapperFrame, 8)) return 0;
    return *(volatile uint32_t*)(wrapperFrame + 4);
}
#pragma GCC diagnostic pop

bool g_logMpqOpens = true;
bool g_logCreateFile = true;
bool g_logDbcHeaders = true;
// Off by default: this client reads DBCs four bytes at a time, so a full
// startup is millions of reads.  Logging each one made the client crawl
// through the load screen.  When enabled, the trace is capped.
bool g_logDbcReads = false;
volatile bool g_traceActive = false;
volatile LONG g_unknownReadsLogged = 0;
volatile LONG g_dbcReadLines = 0;
constexpr LONG kMaxDbcReadLines = 200000;

int __cdecl HookedCoreOpen(uint32_t archive, const char* name,
                           uint32_t scope, uint32_t flags,
                           uint32_t a5, void* outArchive,
                           void* outSize, uint32_t a8, void* outHigh) {
    if (g_traceActive) {
        // Record BEFORE the call: if the client faults inside the open,
        // the flight recorder still names the file.
        Logger::RecordMpqOpenBegin(archive, name, scope, flags);
    }

    int rc = g_origCoreOpen(archive, name, scope, flags, a5, outArchive,
                            outSize, a8, outHigh);

    if (g_traceActive) {
        // outArchive receives the archive the file resolved from - the
        // same value as the archive argument in practice.
        uint32_t resolvedArchive = 0;
        if (rc == 1 && outArchive && IsReadableRange(outArchive, 4)) {
            resolvedArchive = *(volatile uint32_t*)outArchive;
        }
        Logger::RecordMpqOpenResult(name, rc);
        if (g_logMpqOpens || rc != 1) {
            Logger::Log("MPQ OPEN rc=%-8d arch=0x%08X scope=0x%X flags=0x%X "
                        "site=0x%08X up=0x%08X \"%s\"",
                        rc, archive, scope, flags,
                        (unsigned)(uintptr_t)__builtin_return_address(0),
                        (unsigned)CallerUp(),
                        name ? name : "(null)");
            (void)resolvedArchive;
        }
    }
    return rc;
}

int __stdcall HookedOpenStream(uint32_t a1, const char* name,
                               uint32_t flags, uint32_t* outStream) {
    int rc = g_origOpenStream(a1, name, flags, outStream);

    if (g_traceActive && rc) {
        // The stream object is handed out through outStream; its SFile
        // handle lives at stream->+4.  Register both keys so the read
        // hook attributes reads to this name.
        uint32_t stream = 0;
        if (outStream && IsReadableRange(outStream, 4)) {
            stream = *(volatile uint32_t*)outStream;
        }
        if (!stream) {
            stream = (uint32_t)rc;  // the helper may return the stream itself
        }
        if (stream) {
            RegisterEntry(stream, name);
            if (IsReadableRange((const void*)stream, 8)) {
                uint32_t handle = *(volatile uint32_t*)(stream + 4);
                if (handle) {
                    RegisterEntry(handle, name);
                }
            }
        }
    }
    return rc;
}

int __stdcall HookedStreamRead(uint32_t stream, void* buf,
                               uint32_t size, uint32_t a4,
                               uint32_t a5, uint32_t a6) {
    HandleEntry* entry = nullptr;
    if (g_traceActive && stream) {
        entry = FindForStream(stream);
    }

    int rc = g_origStreamRead(stream, buf, size, a4, a5, a6);

    if (g_traceActive && entry) {
        // Accumulate the first 20 bytes across reads while the loader
        // walks the header in small pieces, then dump the WDBC header.
        if (!entry->headerLogged && entry->isDbc &&
            entry->headerAccumLen < 20 && rc && buf &&
            entry->offset < 20 && IsReadableRange(buf, size)) {
            const uint8_t* src = (const uint8_t*)buf;
            uint32_t toCopy = size;
            if (toCopy > 20 - entry->offset) toCopy = 20 - entry->offset;
            for (uint32_t i = 0; i < toCopy; i++) {
                entry->headerAccum[entry->offset + i] = src[i];
            }
            entry->headerAccumLen = (uint8_t)(entry->offset + toCopy);
        }
        if (!entry->headerLogged && entry->isDbc &&
            entry->headerAccumLen >= 20) {
            entry->headerLogged = true;
            const uint8_t* h = entry->headerAccum;
            uint32_t rows = h[4] | (h[5] << 8) | (h[6] << 16) | ((uint32_t)h[7] << 24);
            uint32_t fields = h[8] | (h[9] << 8) | (h[10] << 16) | ((uint32_t)h[11] << 24);
            uint32_t recSize = h[12] | (h[13] << 8) | (h[14] << 16) | ((uint32_t)h[15] << 24);
            uint32_t strBlock = h[16] | (h[17] << 8) | (h[18] << 16) | ((uint32_t)h[19] << 24);
            if (g_logDbcHeaders) {
                Logger::Log("DBC HEADER \"%s\": %c%c%c%c rows=%u fields=%u "
                            "recordSize=%u stringBlock=%u",
                            entry->name, (char)h[0], (char)h[1], (char)h[2], (char)h[3],
                            rows, fields, recSize, strBlock);
            }
        }

        if (g_logDbcReads && entry->isDbc) {
            // Cap the per-read trace: a full startup does millions of
            // 4-byte reads, and logging them all starves the client.
            LONG n = InterlockedIncrement(&g_dbcReadLines);
            if (n <= kMaxDbcReadLines) {
                char headBytes[64] = "";
                if (rc && size >= 4 && buf && IsReadableRange(buf, 8)) {
                    const uint8_t* b = (const uint8_t*)buf;
                    snprintf(headBytes, sizeof(headBytes),
                             " head=%02X %02X %02X %02X %02X %02X %02X %02X",
                             b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]);
                }
                uint32_t type = IsReadableRange((const void*)stream, 4)
                                    ? *(volatile uint32_t*)stream : 0xFFFFFFFF;
                Logger::Log("DBC READ \"%s\" off=0x%X size=0x%X rc=%d stream=0x%08X type=%u%s",
                            entry->name, entry->offset, size, rc, stream, type, headBytes);
            } else if (n == kMaxDbcReadLines + 1) {
                Logger::Log("DBC read trace capped at %ld lines; the flight "
                            "recorder and the offset tracker stay active",
                            kMaxDbcReadLines);
            }
        }

        // Sequential-offset tracking (DBC loads are sequential reads; a
        // seek elsewhere makes the offset approximate, which is fine for
        // "which region was being loaded").  On failure (rc==0) the read
        // was not performed, so the offset stays.
        if (rc) {
            entry->offset += size;
        }
    } else if (g_traceActive && stream && !entry) {
        // Streams we never saw opened by name.  Log the first few, then
        // stay quiet.
        if (InterlockedIncrement(&g_unknownReadsLogged) <= 8) {
            Logger::Log("DBC READ stream=0x%08X size=0x%X (unknown stream)",
                        stream, size);
        }
    }
    return rc;
}

// ---- CreateFileA ----------------------------------------------------------

typedef HANDLE (WINAPI* CreateFileA_fn)(LPCSTR, DWORD, DWORD,
                                        LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE);
CreateFileA_fn g_origCreateFileA = nullptr;

// Case-insensitive substring test (MinGW CRT has no _stristr on all configs).
bool ContainsNoCase(const char* hay, const char* needle) {
    if (!hay || !needle) return false;
    size_t n = strlen(needle);
    if (n == 0) return true;
    for (const char* p = hay; *p; p++) {
        size_t i = 0;
        while (i < n && p[i] &&
               (char)tolower((unsigned char)p[i]) == (char)tolower((unsigned char)needle[i])) {
            i++;
        }
        if (i == n) return true;
    }
    return false;
}

HANDLE WINAPI HookedCreateFileA(LPCSTR lpFileName, DWORD dwDesiredAccess,
                                DWORD dwShareMode, LPSECURITY_ATTRIBUTES lpSecurityAttributes,
                                DWORD dwCreationDisposition, DWORD dwFlagsAndAttributes,
                                HANDLE hTemplateFile) {
    // Our own report/session files must not trace through the hook.
    if (ContainsNoCase(lpFileName, "crash_logs")) {
        return g_origCreateFileA(lpFileName, dwDesiredAccess, dwShareMode,
                                 lpSecurityAttributes, dwCreationDisposition,
                                 dwFlagsAndAttributes, hTemplateFile);
    }

    if (g_traceActive) {
        Logger::RecordFileOpenBegin(lpFileName, dwDesiredAccess, dwCreationDisposition);
    }

    DWORD savedError = GetLastError();
    HANDLE result = g_origCreateFileA(lpFileName, dwDesiredAccess, dwShareMode,
                                      lpSecurityAttributes, dwCreationDisposition,
                                      dwFlagsAndAttributes, hTemplateFile);
    DWORD error = GetLastError();
    SetLastError(savedError);

    if (g_traceActive) {
        BOOL ok = (result != INVALID_HANDLE_VALUE);
        Logger::RecordFileOpenResult(lpFileName, ok, error);
        if (g_logCreateFile || !ok) {
            Logger::Log("FILE OPEN %-6s acc=0x%08X disp=%d err=%lu caller=0x%08X \"%s\"",
                        ok ? "OK" : "FAIL",
                        dwDesiredAccess, dwCreationDisposition, error,
                        (unsigned)(uintptr_t)__builtin_return_address(0),
                        lpFileName ? lpFileName : "(null)");
        }
    }
    return result;
}

}  // namespace

namespace MpqTrace {

int Install(const Config& cfg) {
    g_logMpqOpens = cfg.logMpqOpens;
    g_logCreateFile = cfg.logCreateFile;
    g_logDbcHeaders = cfg.logDbcHeaders;
    g_logDbcReads = cfg.logDbcReads;

    int installed = 0;

    bool chained = false;
    void* orig = nullptr;

    // MPQ core open: verified stock bytes, skipped on a wrong build.
    if (InstallDetour(kCoreOpenAddr, kCoreOpenPrologue, sizeof(kCoreOpenPrologue),
                      (void*)HookedCoreOpen, &orig, &chained)) {
        g_origCoreOpen = (CoreOpen_fn)orig;
        Logger::Log("hook: MPQ open core @0x%08X active%s",
                    (unsigned)kCoreOpenAddr, chained ? " (chained onto an existing hook)" : "");
        installed++;
    }

    // Open-stream-by-name + stream read: the DBC loader's actual path.
    // Installed when header dumps or read tracing are on (reads are hot).
    if (g_logDbcHeaders || g_logDbcReads) {
        if (InstallDetour(kOpenStreamAddr, kOpenStreamPrologue, sizeof(kOpenStreamPrologue),
                          (void*)HookedOpenStream, &orig, &chained)) {
            g_origOpenStream = (OpenStream_fn)orig;
            Logger::Log("hook: open-stream-by-name @0x%08X active%s",
                        (unsigned)kOpenStreamAddr,
                        chained ? " (chained onto an existing hook)" : "");
            installed++;
        }
        if (InstallDetour(kStreamReadAddr, kStreamReadPrologue, sizeof(kStreamReadPrologue),
                          (void*)HookedStreamRead, &orig, &chained)) {
            g_origStreamRead = (StreamRead_fn)orig;
            Logger::Log("hook: stream read dispatch @0x%08X active%s (dbc headers=%d, reads=%d)",
                        (unsigned)kStreamReadAddr,
                        chained ? " (chained onto an existing hook)" : "",
                        g_logDbcHeaders ? 1 : 0, g_logDbcReads ? 1 : 0);
            installed++;
        }
    }

    // CreateFileA: runtime-resolved, live prologue via the whole-
    // instruction template picker (kernel32 entry points are forwarder
    // stubs here; a partial copy of an FF 25 imm32 crashes the process).
    HMODULE hKernel32 = GetModuleHandleA("kernel32.dll");
    if (hKernel32) {
        uintptr_t cfa = (uintptr_t)GetProcAddress(hKernel32, "CreateFileA");
        if (cfa) {
            uint8_t head[12];
            memcpy(head, (const void*)cfa, sizeof(head));
            size_t len = DetourKernel32PrologueLen(head, sizeof(head));
            void* cfaOrig = nullptr;
            if (len > 0 && InstallDetour(cfa, head, len,
                                         (void*)HookedCreateFileA, &cfaOrig, &chained)) {
                g_origCreateFileA = (CreateFileA_fn)cfaOrig;
                Logger::Log("hook: CreateFileA @0x%08X active%s",
                            (unsigned)cfa, chained ? " (chained onto an existing hook)" : "");
                installed++;
            }
        }
    }

    // The hooks log into the session log they themselves feed - enable the
    // trace only once every hook that will be used is in place.
    g_traceActive = true;
    return installed;
}

}  // namespace MpqTrace
