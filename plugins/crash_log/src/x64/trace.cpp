// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
#define WIN32_LEAN_AND_MEAN
#include "trace.h"

#include <cstdio>
#include <cstring>
#include <new>

#include "api.h"
#include "hook64/hook.h"
#include "logger.h"
#include "memory.h"

namespace trace {
namespace {

// ---------------------------------------------------------------------------
// Original functions
// ---------------------------------------------------------------------------

// OpenEx's argument list is not declared in any header this build has.  The
// thunk that resolves to it moves name into rdx, zeroes rcx and r8d, and puts
// its second incoming value into r9, which is consistent with
// (archive, name, flags, outStream) and a fifth stack argument this build
// forwards untouched.  Every argument is a 64-bit value and the return is
// passed back in rax unchanged, so the detour cannot narrow the client's call.
using OpenExFn = uint64_t (*)(uint64_t archive, const char* name,
                              uint32_t flags, void* outStream, uint64_t a5);
OpenExFn g_origOpenEx = nullptr;

// SFileReadFile's dispatch: (stream, buffer, size, a4, a5, a6), switch on the
// stream type.  Six arguments are forwarded exactly.
using ReadFileFn = uint64_t (*)(void* stream, void* buffer, uint32_t size,
                                uint64_t a4, uint64_t a5, uint64_t a6);
ReadFileFn g_origReadFile = nullptr;

using CreateFileAFn = HANDLE(WINAPI*)(LPCSTR, DWORD, DWORD,
                                      LPSECURITY_ATTRIBUTES, DWORD, DWORD,
                                      HANDLE);
using CreateFileWFn = HANDLE(WINAPI*)(LPCWSTR, DWORD, DWORD,
                                      LPSECURITY_ATTRIBUTES, DWORD, DWORD,
                                      HANDLE);
CreateFileAFn g_origCreateFileA = nullptr;
CreateFileWFn g_origCreateFileW = nullptr;

crashlog::Config g_config;
hook64::Hook* g_openExHook = nullptr;
hook64::Hook* g_readFileHook = nullptr;

// ---------------------------------------------------------------------------
// Stream -> name map
// ---------------------------------------------------------------------------
//
// The 32-bit build stored the stream's SFile handle at stream+4 and
// looked reads up by that.  The x64 object's layout is not something this
// port has measured live, so it registers the candidate pointers it can prove
// readable and looks each of them up: the value OpenEx writes through its out
// parameter, then the first three pointers of that object.  A miss is not an
// error; it means the read is logged as an unknown stream.
constexpr int kStreamMapSize = 128;

struct StreamEntry {
    uint64_t key = 0;
    char name[crashlog::kTraceNameMax] = {};
    bool isDbc = false;
    bool headerLogged = false;
    crashlog::WdbcAccumulator header;
    uint64_t offset = 0;
};

StreamEntry g_streams[kStreamMapSize] = {};
volatile LONG g_streamPos = 0;
uint64_t g_lastKey = 0;
int g_lastIndex = -1;

StreamEntry* FindEntry(uint64_t key) {
    if (!key) return nullptr;
    if (key == g_lastKey && g_lastIndex >= 0 &&
        g_streams[g_lastIndex].key == key) {
        return &g_streams[g_lastIndex];
    }
    for (int i = 0; i < kStreamMapSize; ++i) {
        if (g_streams[i].key == key) {
            g_lastKey = key;
            g_lastIndex = i;
            return &g_streams[i];
        }
    }
    return nullptr;
}

StreamEntry* RegisterEntry(uint64_t key, const char* name) {
    if (!key) return nullptr;
    StreamEntry* entry = FindEntry(key);
    if (!entry) {
        const LONG pos = InterlockedIncrement(&g_streamPos);
        entry = &g_streams[pos % kStreamMapSize];
        entry->key = key;
    }
    crashlog::CopyText(entry->name, sizeof(entry->name), name);
    entry->offset = 0;
    entry->header.Reset();
    entry->headerLogged = false;
    entry->isDbc = crashlog::IsDbcName(entry->name);
    g_lastKey = key;
    g_lastIndex = static_cast<int>(entry - g_streams);
    return entry;
}

StreamEntry* FindForStream(uint64_t stream) {
    StreamEntry* entry = FindEntry(stream);
    if (entry) return entry;
    if (!stream) return nullptr;
    // A stream wrapper usually holds its implementation pointer in its first
    // words.  Every read is proved first; a wrapper that is not readable is
    // simply not ours to follow.
    if (!crashlog::IsReadableRange(reinterpret_cast<const void*>(stream), 24)) {
        return nullptr;
    }
    const auto* bytes = reinterpret_cast<const uint8_t*>(stream);
    for (size_t off = 0; off < 24; off += sizeof(uint64_t)) {
        uint64_t value = 0;
        std::memcpy(&value, bytes + off, sizeof(value));
        if (!value || value == stream) continue;
        entry = FindEntry(value);
        if (entry) return entry;
    }
    return nullptr;
}

// ---------------------------------------------------------------------------
// DBC header and read trace
// ---------------------------------------------------------------------------

volatile LONG g_dbcReadLines = 0;
volatile LONG g_unknownReads = 0;
constexpr LONG kMaxDbcReadLines = 200000;

void MaybeLogDbcHeader(StreamEntry* entry) {
    if (!entry || entry->headerLogged) return;
    crashlog::WdbcHeader header;
    if (!entry->header.Parse(header)) return;
    entry->headerLogged = true;
    if (!g_config.logDbcHeaders) return;
    if (!entry->isDbc && !header.magicOk) return;
    char line[512];
    crashlog::FormatDbcHeaderLine(
        line, sizeof(line),
        entry->name[0] ? entry->name : "(unknown stream)", header);
    logger::Log("%s", line);
}

void TraceRead(const StreamEntry* entry, uint64_t stream, uint32_t size,
               uint64_t rc, const void* buffer) {
    if (!g_config.logDbcReads || !entry->isDbc) return;
    const LONG n = InterlockedIncrement(&g_dbcReadLines);
    if (n > kMaxDbcReadLines) {
        if (n == kMaxDbcReadLines + 1) {
            logger::Log("DBC read trace capped at %ld lines; the flight "
                        "recorder and the offset tracker stay active",
                        static_cast<long>(kMaxDbcReadLines));
        }
        return;
    }

    uint32_t type = 0xFFFFFFFF;
    if (crashlog::IsReadableRange(reinterpret_cast<const void*>(stream),
                                  sizeof(uint32_t))) {
        std::memcpy(&type, reinterpret_cast<const void*>(stream),
                    sizeof(type));
    }
    const uint8_t* head = nullptr;
    uint32_t headLen = 0;
    if (rc && buffer && size >= 4) {
        const uint32_t want = size < 8 ? size : 8;
        if (crashlog::IsReadableRange(buffer, want)) {
            head = static_cast<const uint8_t*>(buffer);
            headLen = want;
        }
    }
    char line[512];
    crashlog::FormatDbcReadLine(
        line, sizeof(line), entry->name[0] ? entry->name : "(unknown stream)",
        entry->offset, size, static_cast<int>(rc), stream, type, head, headLen);
    logger::Log("%s", line);
}

// ---------------------------------------------------------------------------
// Detours
// ---------------------------------------------------------------------------

uint64_t HookOpenEx(uint64_t archive, const char* name, uint32_t flags,
                    void* outStream, uint64_t a5) {
    char nameBuf[crashlog::kTraceNameMax] = {};
    const bool haveName =
        crashlog::SafeCopyString(nameBuf, sizeof(nameBuf), name);

    if (logger::Active()) {
        logger::RecordMpqBegin(archive, flags, haveName ? nameBuf : "");
    }

    const uint64_t rc = g_origOpenEx(archive, name, flags, outStream, a5);
    const DWORD resultError = GetLastError();
    const bool ok = rc != 0;

    if (logger::Active()) {
        logger::RecordMpqResult(haveName ? nameBuf : nullptr, ok ? 1 : 0);

        // The out parameter receives the stream object.  Register it and the
        // readable pointers inside it so the read hook can attribute.  A
        // candidate that already names another stream is left alone: two
        // names for one key is worse than an unknown read.
        if (ok && outStream &&
            crashlog::IsReadableRange(outStream, sizeof(uint64_t))) {
            uint64_t stream = 0;
            std::memcpy(&stream, outStream, sizeof(stream));
            if (stream) {
                RegisterEntry(stream, nameBuf);
                if (crashlog::IsReadableRange(
                        reinterpret_cast<const void*>(stream), 24)) {
                    const auto* bytes =
                        reinterpret_cast<const uint8_t*>(stream);
                    for (size_t off = 0; off < 24;
                         off += sizeof(uint64_t)) {
                        uint64_t candidate = 0;
                        std::memcpy(&candidate, bytes + off,
                                    sizeof(candidate));
                        if (!candidate || candidate == stream) continue;
                        if (!FindEntry(candidate)) {
                            RegisterEntry(candidate, nameBuf);
                        }
                    }
                }
            }
        }
        // Some paths return the object itself rather than a success flag.
        if (ok && rc >= crashlog::kNullPageLimit &&
            rc < crashlog::kUserAddressLimit &&
            crashlog::IsReadableRange(
                reinterpret_cast<const void*>(static_cast<uintptr_t>(rc)), 8) &&
            !FindEntry(rc)) {
            RegisterEntry(rc, nameBuf);
        }

        if (g_config.logMpqOpens || !ok) {
            char line[512];
            crashlog::FormatMpqLogLine(
                line, sizeof(line), static_cast<int>(rc), archive, flags,
                reinterpret_cast<uint64_t>(__builtin_return_address(0)),
                haveName ? nameBuf : "(null)");
            logger::Log("%s", line);
        }
    }

    SetLastError(resultError);
    return rc;
}

uint64_t HookReadFile(void* stream, void* buffer, uint32_t size,
                      uint64_t a4, uint64_t a5, uint64_t a6) {
    StreamEntry* entry = nullptr;
    uint64_t offset = 0;
    if (logger::Active() && stream) {
        entry = FindForStream(reinterpret_cast<uint64_t>(stream));
        if (entry) offset = entry->offset;
    }

    const uint64_t rc = g_origReadFile(stream, buffer, size, a4, a5, a6);
    const DWORD resultError = GetLastError();

    if (logger::Active()) {
        // A stream the client never opened through OpenEx still announces
        // itself when its first four bytes are the WDBC magic.  That is
        // enough to accumulate a header, even without a name.
        if (!entry && stream && rc && buffer && size >= 4 &&
            crashlog::IsReadableRange(buffer, 4)) {
            uint32_t magic = 0;
            std::memcpy(&magic, buffer, sizeof(magic));
            if (magic == crashlog::kWdbcMagic) {
                entry = RegisterEntry(reinterpret_cast<uint64_t>(stream), "");
                if (entry) {
                    entry->isDbc = true;
                    crashlog::CopyText(entry->name, sizeof(entry->name),
                                       "(unknown stream)");
                    offset = 0;
                }
            }
        }

        if (entry) {
            if (!entry->headerLogged && entry->isDbc && offset < 20 && rc &&
                buffer && crashlog::IsReadableRange(buffer, size)) {
                entry->header.AddRead(offset, buffer, size);
            }
            MaybeLogDbcHeader(entry);
            TraceRead(entry, reinterpret_cast<uint64_t>(stream), size, rc,
                      buffer);
            if (rc) entry->offset += size;
        } else if (stream) {
            if (InterlockedIncrement(&g_unknownReads) <= 8) {
                logger::Log("DBC READ stream=0x%016llX size=0x%X "
                            "(unknown stream)",
                            static_cast<unsigned long long>(
                                reinterpret_cast<uintptr_t>(stream)),
                            size);
            }
        }
    }

    SetLastError(resultError);
    return rc;
}

// ---------------------------------------------------------------------------
// CreateFileA / CreateFileW
// ---------------------------------------------------------------------------

volatile LONG g_fileHookOwner = 0;

bool EnterFileHook() {
    const DWORD tid = GetCurrentThreadId();
    if (InterlockedCompareExchange(&g_fileHookOwner, 0, 0) ==
        static_cast<LONG>(tid)) {
        return false;  // nested on this thread: let the original run directly
    }
    InterlockedExchange(&g_fileHookOwner, static_cast<LONG>(tid));
    return true;
}

void LeaveFileHook() {
    if (InterlockedCompareExchange(&g_fileHookOwner, 0, 0) ==
        static_cast<LONG>(GetCurrentThreadId())) {
        InterlockedExchange(&g_fileHookOwner, 0);
    }
}

bool SkipPath(const char* path) {
    return crashlog::ContainsNoCase(path, "crash_logs");
}

void PreparePathA(const char* path, char* raw, size_t cap, char* redacted) {
    if (!path) {
        crashlog::CopyText(raw, cap, "(null)");
    } else {
        crashlog::SafeCopyString(raw, cap, path);
    }
    crashlog::RedactPath(raw, redacted, cap);
}

void PreparePathW(const wchar_t* path, char* raw, size_t cap, char* redacted) {
    if (!path) {
        crashlog::CopyText(raw, cap, "(null)");
    } else {
        const int n = WideCharToMultiByte(CP_UTF8, 0, path, -1, raw,
                                          static_cast<int>(cap), nullptr,
                                          nullptr);
        if (n <= 0) crashlog::CopyText(raw, cap, "(wide path)");
    }
    crashlog::RedactPath(raw, redacted, cap);
}

void RecordFileOpen(const char* redacted, DWORD access, DWORD disposition,
                    HANDLE result, DWORD error, uint64_t caller) {
    const bool ok = result != INVALID_HANDLE_VALUE;
    logger::RecordFileResult(redacted, ok ? 1 : 0, error);
    if (g_config.logCreateFile || !ok) {
        char line[512];
        crashlog::FormatFileLogLine(line, sizeof(line), ok, access,
                                    disposition, error, caller, redacted);
        logger::Log("%s", line);
    }
}

HANDLE WINAPI HookedCreateFileA(LPCSTR lpFileName, DWORD dwDesiredAccess,
                                DWORD dwShareMode,
                                LPSECURITY_ATTRIBUTES lpSecurityAttributes,
                                DWORD dwCreationDisposition,
                                DWORD dwFlagsAndAttributes,
                                HANDLE hTemplateFile) {
    if (SkipPath(lpFileName)) {
        return g_origCreateFileA(lpFileName, dwDesiredAccess, dwShareMode,
                                 lpSecurityAttributes, dwCreationDisposition,
                                 dwFlagsAndAttributes, hTemplateFile);
    }
    if (!EnterFileHook()) {
        return g_origCreateFileA(lpFileName, dwDesiredAccess, dwShareMode,
                                 lpSecurityAttributes, dwCreationDisposition,
                                 dwFlagsAndAttributes, hTemplateFile);
    }

    char raw[crashlog::kTraceNameMax];
    char redacted[crashlog::kTraceNameMax];
    PreparePathA(lpFileName, raw, sizeof(raw), redacted);

    if (logger::Active()) {
        logger::RecordFileBegin(dwDesiredAccess, dwCreationDisposition,
                                redacted);
    }

    HANDLE result = g_origCreateFileA(
        lpFileName, dwDesiredAccess, dwShareMode, lpSecurityAttributes,
        dwCreationDisposition, dwFlagsAndAttributes, hTemplateFile);
    const DWORD error = GetLastError();

    if (logger::Active()) {
        RecordFileOpen(redacted, dwDesiredAccess, dwCreationDisposition,
                       result, error,
                       reinterpret_cast<uint64_t>(__builtin_return_address(0)));
    }

    // The original's last-error value is client-visible on failure.  The
    // 32-bit build restored the *pre-call* value here, which turned a failed
    // CreateFileA into ERROR_SUCCESS for the caller; this build restores the
    // value the original produced, after the logging that may have moved it.
    SetLastError(error);
    LeaveFileHook();
    return result;
}

HANDLE WINAPI HookedCreateFileW(LPCWSTR lpFileName, DWORD dwDesiredAccess,
                                DWORD dwShareMode,
                                LPSECURITY_ATTRIBUTES lpSecurityAttributes,
                                DWORD dwCreationDisposition,
                                DWORD dwFlagsAndAttributes,
                                HANDLE hTemplateFile) {
    char raw[crashlog::kTraceNameMax];
    char redacted[crashlog::kTraceNameMax];
    PreparePathW(lpFileName, raw, sizeof(raw), redacted);
    if (SkipPath(raw)) {
        return g_origCreateFileW(lpFileName, dwDesiredAccess, dwShareMode,
                                 lpSecurityAttributes, dwCreationDisposition,
                                 dwFlagsAndAttributes, hTemplateFile);
    }
    if (!EnterFileHook()) {
        return g_origCreateFileW(lpFileName, dwDesiredAccess, dwShareMode,
                                 lpSecurityAttributes, dwCreationDisposition,
                                 dwFlagsAndAttributes, hTemplateFile);
    }

    if (logger::Active()) {
        logger::RecordFileBegin(dwDesiredAccess, dwCreationDisposition,
                                redacted);
    }

    HANDLE result = g_origCreateFileW(
        lpFileName, dwDesiredAccess, dwShareMode, lpSecurityAttributes,
        dwCreationDisposition, dwFlagsAndAttributes, hTemplateFile);
    const DWORD error = GetLastError();

    if (logger::Active()) {
        RecordFileOpen(redacted, dwDesiredAccess, dwCreationDisposition,
                       result, error,
                       reinterpret_cast<uint64_t>(__builtin_return_address(0)));
    }

    SetLastError(error);
    LeaveFileHook();
    return result;
}

// ---------------------------------------------------------------------------
// Installation
// ---------------------------------------------------------------------------

int InstallClientHook(uint8_t* site, void* detour, const char* what,
                      hook64::Hook** slot, void** original) {
    if (site) {
        *original = nullptr;
    }
    if (!site) {
        logger::Log("hook: %s DISABLED - the site was not verified", what);
        return 0;
    }
    auto* hook = new (std::nothrow) hook64::Hook();
    if (!hook) {
        logger::Log("hook: %s DISABLED - out of memory", what);
        return 0;
    }
    std::string error;
    if (!hook->InstallQuiesced(site, detour, original, error)) {
        logger::Log("hook: %s refused at %p: %s", what,
                    static_cast<void*>(site), error.c_str());
        delete hook;
        return 0;
    }
    *slot = hook;
    logger::Log("hook: %s at %p active (stole %zu bytes, %s)", what,
                static_cast<void*>(site), hook->stolen(),
                hook->stolen() > 5 ? "whole instructions preserved"
                                   : "one instruction");
    return 1;
}

int InstallApiHook(const char* name, void* detour, void** original,
                   const char* what) {
    api::Installed installed;
    std::string error;
    if (!api::InstallOnExport("kernel32.dll", name, detour, original,
                              installed, error)) {
        logger::Log("hook: %s DISABLED - %s", what, error.c_str());
        return 0;
    }
    if (installed.iat) {
        logger::Log("hook: %s active via IAT (%s)", what,
                    installed.note.c_str());
    } else {
        logger::Log("hook: %s active via inline detour at %p%s", what,
                    static_cast<void*>(installed.target),
                    installed.chained ? " (chained onto an existing hook)"
                                      : "");
    }
    return 1;
}

}  // namespace

bool Active() { return logger::Active(); }

int Install(const sites::Resolved& resolved, const crashlog::Config& config) {
    g_config = config;
    logger::Log("trace: config LogMpqOpens=%u LogCreateFile=%u "
                "LogDbcHeaders=%u LogDbcReads=%u",
                config.logMpqOpens, config.logCreateFile,
                config.logDbcHeaders, config.logDbcReads);

    int installed = 0;

    installed += InstallClientHook(
        resolved.openEx, reinterpret_cast<void*>(&HookOpenEx),
        "MPQ open chokepoint (OpenEx)", &g_openExHook,
        reinterpret_cast<void**>(&g_origOpenEx));

    if (config.logDbcHeaders || config.logDbcReads) {
        installed += InstallClientHook(
            resolved.readFile, reinterpret_cast<void*>(&HookReadFile),
            "SFileReadFile (DBC read dispatch)", &g_readFileHook,
            reinterpret_cast<void**>(&g_origReadFile));
    } else {
        logger::Log("hook: SFileReadFile not installed - LogDbcHeaders and "
                    "LogDbcReads are both 0");
    }

    installed += InstallApiHook("CreateFileA",
                                reinterpret_cast<void*>(&HookedCreateFileA),
                                reinterpret_cast<void**>(&g_origCreateFileA),
                                "CreateFileA");
    installed += InstallApiHook("CreateFileW",
                                reinterpret_cast<void*>(&HookedCreateFileW),
                                reinterpret_cast<void**>(&g_origCreateFileW),
                                "CreateFileW");

    if (installed == 0) {
        logger::Log("trace: no hooks installed; the client is unchanged and "
                    "only exception capture is running");
    }

    // The detours stay dormant until every hook attempt is finished, so a
    // call that arrives during installation cannot observe a half-built map.
    logger::SetActive(true);
    logger::Log("trace: %d hook(s) installed, flight recorder active", installed);
    return installed;
}

}  // namespace trace
