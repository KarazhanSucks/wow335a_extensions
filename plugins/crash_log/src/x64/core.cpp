// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
#define WIN32_LEAN_AND_MEAN
#include "core.h"

#include <cstdio>
#include <cstring>

namespace crashlog {
namespace {

uint32_t ReadDwordLE(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

char LowerAscii(char c) {
    if (c >= 'A' && c <= 'Z') return static_cast<char>(c - 'A' + 'a');
    return c;
}

bool EqualNoCaseN(const char* a, const char* b, size_t n) {
    for (size_t i = 0; i < n; ++i) {
        if (LowerAscii(a[i]) != LowerAscii(b[i])) return false;
    }
    return true;
}

bool IsPathSeparator(char c) { return c == '\\' || c == '/'; }

char MagicChar(uint8_t c) {
    return (c >= 0x20 && c <= 0x7E) ? static_cast<char>(c) : '.';
}

char g_profile[512] = {};

}  // namespace

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

Config LoadConfig(const std::string& iniPath) {
    // The 32-bit build's reader, unchanged in behavior: the profile APIs are
    // case-insensitive for section and key, return the default for a missing
    // key, and accept surrounding spaces.  A value that is not an integer is
    // returned as 0 by GetPrivateProfileIntA -- not as the default -- and this
    // port keeps that, because the 32-bit build called the same function and a
    // different fallback here would be a behavior change.
    const char* path = iniPath.empty() ? "" : iniPath.c_str();
    Config cfg;
    cfg.enabled = static_cast<uint32_t>(GetPrivateProfileIntA(
        kIniSection, "Enabled", static_cast<INT>(cfg.enabled), path));
    cfg.logMpqOpens = static_cast<uint32_t>(GetPrivateProfileIntA(
        kIniSection, "LogMpqOpens", static_cast<INT>(cfg.logMpqOpens), path));
    cfg.logCreateFile = static_cast<uint32_t>(GetPrivateProfileIntA(
        kIniSection, "LogCreateFile", static_cast<INT>(cfg.logCreateFile),
        path));
    cfg.logDbcHeaders = static_cast<uint32_t>(GetPrivateProfileIntA(
        kIniSection, "LogDbcHeaders", static_cast<INT>(cfg.logDbcHeaders),
        path));
    cfg.logDbcReads = static_cast<uint32_t>(GetPrivateProfileIntA(
        kIniSection, "LogDbcReads", static_cast<INT>(cfg.logDbcReads), path));
    return cfg;
}

// ---------------------------------------------------------------------------
// Rings
// ---------------------------------------------------------------------------

size_t RingSlot(uint64_t count, size_t size, size_t age) {
    if (size == 0 || count == 0) return 0;
    if (age >= count) age = static_cast<size_t>(count - 1);
    return static_cast<size_t>((count - 1 - age) % size);
}

void StoreMpq(MpqOpenEntry* ring, size_t size, uint64_t count,
              const MpqOpenEntry& entry) {
    if (!ring || size == 0 || count == 0) return;
    ring[RingSlot(count, size, 0)] = entry;
}

void StoreFile(FileOpenEntry* ring, size_t size, uint64_t count,
               const FileOpenEntry& entry) {
    if (!ring || size == 0 || count == 0) return;
    ring[RingSlot(count, size, 0)] = entry;
}

int SnapshotMpq(const MpqOpenEntry* ring, size_t size, uint64_t count,
                MpqOpenEntry* out, int maxCount) {
    if (!ring || !out || maxCount <= 0 || count == 0 || size == 0) return 0;
    const size_t limit =
        static_cast<size_t>(count < size ? count : size);
    int n = 0;
    for (size_t age = 0; age < limit && n < maxCount; ++age) {
        const MpqOpenEntry& entry = ring[RingSlot(count, size, age)];
        if (entry.name[0] == '\0') continue;
        out[n++] = entry;
    }
    return n;
}

int SnapshotFile(const FileOpenEntry* ring, size_t size, uint64_t count,
                 FileOpenEntry* out, int maxCount) {
    if (!ring || !out || maxCount <= 0 || count == 0 || size == 0) return 0;
    const size_t limit =
        static_cast<size_t>(count < size ? count : size);
    int n = 0;
    for (size_t age = 0; age < limit && n < maxCount; ++age) {
        const FileOpenEntry& entry = ring[RingSlot(count, size, age)];
        if (entry.path[0] == '\0') continue;
        out[n++] = entry;
    }
    return n;
}

bool CompleteMpq(MpqOpenEntry* ring, size_t size, uint64_t count,
                 const char* name, int32_t result) {
    if (!ring || size == 0 || count == 0) return false;
    const size_t limit =
        static_cast<size_t>(count < size ? count : size);
    for (size_t age = 0; age < limit; ++age) {
        MpqOpenEntry& entry = ring[RingSlot(count, size, age)];
        if (entry.result != -1) continue;
        if (name && name[0] && entry.name[0] &&
            std::strcmp(entry.name, name) != 0) {
            continue;
        }
        entry.result = result;
        return true;
    }
    return false;
}

bool CompleteFile(FileOpenEntry* ring, size_t size, uint64_t count,
                  uint32_t tid, const char* path, uint32_t ok,
                  uint32_t error) {
    if (!ring || size == 0 || count == 0) return false;
    const size_t limit =
        static_cast<size_t>(count < size ? count : size);
    for (size_t age = 0; age < limit; ++age) {
        FileOpenEntry& entry = ring[RingSlot(count, size, age)];
        if (entry.finished) continue;
        if (entry.tid != tid) continue;
        if (path && path[0] && entry.path[0] &&
            std::strcmp(entry.path, path) != 0) {
            continue;
        }
        entry.ok = ok;
        entry.finished = 1;
        entry.error = error;
        return true;
    }
    return false;
}

// ---------------------------------------------------------------------------
// WDBC header
// ---------------------------------------------------------------------------

void WdbcAccumulator::Reset() {
    std::memset(bytes, 0, sizeof(bytes));
    coverage = 0;
}

void WdbcAccumulator::AddRead(uint64_t offset, const void* data,
                              uint32_t size) {
    if (!data || size == 0 || offset >= kWdbcHeaderSize) return;
    uint64_t start = offset;
    uint32_t n = size;
    if (start + n > kWdbcHeaderSize) {
        n = static_cast<uint32_t>(kWdbcHeaderSize - start);
    }
    std::memcpy(bytes + start, data, n);
    const uint32_t mask =
        (n >= 32) ? 0xFFFFFFFFu : ((1u << n) - 1u);
    coverage |= mask << static_cast<uint32_t>(start);
}

bool WdbcAccumulator::Complete() const {
    return (coverage & ((1u << kWdbcHeaderSize) - 1u)) ==
           ((1u << kWdbcHeaderSize) - 1u);
}

bool WdbcAccumulator::Parse(WdbcHeader& out) const {
    if (!Complete()) return false;
    out.magic[0] = bytes[0];
    out.magic[1] = bytes[1];
    out.magic[2] = bytes[2];
    out.magic[3] = bytes[3];
    out.rows = ReadDwordLE(bytes + 4);
    out.fields = ReadDwordLE(bytes + 8);
    out.recordSize = ReadDwordLE(bytes + 12);
    out.stringBlock = ReadDwordLE(bytes + 16);
    out.magicOk = ReadDwordLE(bytes) == kWdbcMagic;
    return true;
}

// ---------------------------------------------------------------------------
// Address and exception classification
// ---------------------------------------------------------------------------

const char* ExceptionName(uint32_t code) {
    switch (code) {
        case EXCEPTION_ACCESS_VIOLATION:         return "ACCESS_VIOLATION";
        case EXCEPTION_ARRAY_BOUNDS_EXCEEDED:    return "ARRAY_BOUNDS_EXCEEDED";
        case EXCEPTION_BREAKPOINT:               return "BREAKPOINT";
        case EXCEPTION_DATATYPE_MISALIGNMENT:    return "DATATYPE_MISALIGNMENT";
        case EXCEPTION_FLT_DENORMAL_OPERAND:     return "FLT_DENORMAL_OPERAND";
        case EXCEPTION_FLT_DIVIDE_BY_ZERO:       return "FLT_DIVIDE_BY_ZERO";
        case EXCEPTION_FLT_INEXACT_RESULT:       return "FLT_INEXACT_RESULT";
        case EXCEPTION_FLT_INVALID_OPERATION:    return "FLT_INVALID_OPERATION";
        case EXCEPTION_FLT_OVERFLOW:             return "FLT_OVERFLOW";
        case EXCEPTION_FLT_STACK_CHECK:          return "FLT_STACK_CHECK";
        case EXCEPTION_FLT_UNDERFLOW:            return "FLT_UNDERFLOW";
        case EXCEPTION_ILLEGAL_INSTRUCTION:      return "ILLEGAL_INSTRUCTION";
        case EXCEPTION_IN_PAGE_ERROR:            return "IN_PAGE_ERROR";
        case EXCEPTION_INT_DIVIDE_BY_ZERO:       return "INT_DIVIDE_BY_ZERO";
        case EXCEPTION_INT_OVERFLOW:             return "INT_OVERFLOW";
        case EXCEPTION_INVALID_DISPOSITION:      return "INVALID_DISPOSITION";
        case EXCEPTION_NONCONTINUABLE_EXCEPTION: return "NONCONTINUABLE_EXCEPTION";
        case EXCEPTION_PRIV_INSTRUCTION:         return "PRIVILEGED_INSTRUCTION";
        case EXCEPTION_SINGLE_STEP:              return "SINGLE_STEP";
        case EXCEPTION_STACK_OVERFLOW:           return "STACK_OVERFLOW";
        default:                                 return "UNKNOWN";
    }
}

bool IsFatalClass(uint32_t code) {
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
            return false;  // C++ throws, breakpoints, debug events, ...
    }
}

const char* AccessKind(uint64_t operation) {
    switch (operation) {
        case 0: return "READING from";
        case 1: return "WRITING to";
        case 8: return "EXECUTING";
        default: return "accessing";
    }
}

const char* RegionName(uintptr_t address, bool queryOk, uint32_t state,
                       uint32_t protect) {
    if (address < kNullPageLimit) {
        return "null page - a null pointer plus a small offset";
    }
    if (address >= kKernelAddressStart) {
        return "kernel space - almost always a corrupted pointer";
    }
    if (address >= kUserAddressLimit) {
        return "not a user-mode address - a corrupted or non-canonical pointer";
    }
    if (!queryOk) return "unqueryable";
    if (state == MEM_FREE) {
        return "freed or never mapped - a stale pointer";
    }
    if (state == MEM_RESERVE) return "reserved but not committed";
    if (state != MEM_COMMIT) return "not committed";
    if (protect & PAGE_GUARD) {
        return "guard page - the first touch of a committed region";
    }
    if (protect & PAGE_NOACCESS) return "committed but no-access";
    if (protect & PAGE_READONLY) {
        return "committed READ-ONLY - writing to it faults";
    }
    return "mapped and committed - a length or stride overran it";
}

// ---------------------------------------------------------------------------
// Text, redaction, formatting
// ---------------------------------------------------------------------------

void CopyText(char* dst, size_t cap, const char* src) {
    if (!dst || cap == 0) return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t i = 0;
    while (i + 1 < cap && src[i]) {
        dst[i] = src[i];
        ++i;
    }
    dst[i] = '\0';
}

bool ContainsNoCase(const char* haystack, const char* needle) {
    if (!haystack || !needle) return false;
    const size_t n = std::strlen(needle);
    if (n == 0) return true;
    for (const char* p = haystack; *p; ++p) {
        size_t i = 0;
        while (i < n && p[i] &&
               LowerAscii(p[i]) == LowerAscii(needle[i])) {
            ++i;
        }
        if (i == n) return true;
    }
    return false;
}

bool EndsWithNoCase(const char* text, const char* suffix) {
    if (!text || !suffix) return false;
    const size_t tn = std::strlen(text);
    const size_t sn = std::strlen(suffix);
    if (sn > tn) return false;
    return EqualNoCaseN(text + (tn - sn), suffix, sn);
}

bool IsDbcName(const char* name) {
    if (!name) return false;
    return ContainsNoCase(name, "DBFilesClient") ||
           EndsWithNoCase(name, ".dbc");
}

void RedactProfilePath(const char* path, const char* profile, char* out,
                       size_t cap) {
    if (!out || cap == 0) return;
    if (!path) {
        out[0] = '\0';
        return;
    }
    size_t plen = profile ? std::strlen(profile) : 0;
    while (plen > 0 && IsPathSeparator(profile[plen - 1])) --plen;
    const bool matches =
        plen > 0 && std::strlen(path) >= plen &&
        EqualNoCaseN(path, profile, plen) &&
        (path[plen] == '\0' || IsPathSeparator(path[plen]));
    if (matches) {
        std::snprintf(out, cap, "%%USERPROFILE%%%s", path + plen);
    } else {
        CopyText(out, cap, path);
    }
}

void SetProfilePath(const char* profile) {
    CopyText(g_profile, sizeof(g_profile), profile);
}

const char* ProfilePath() { return g_profile; }

void RedactPath(const char* path, char* out, size_t cap) {
    RedactProfilePath(path, g_profile, out, cap);
}

void FormatRegisters(char* out, size_t cap, const Registers& r) {
    if (!out || cap == 0) return;
    std::snprintf(
        out, cap,
        "  RAX=0x%016llX  RBX=0x%016llX  RCX=0x%016llX  RDX=0x%016llX\n"
        "  RSI=0x%016llX  RDI=0x%016llX  RBP=0x%016llX  RSP=0x%016llX\n"
        "  R8 =0x%016llX  R9 =0x%016llX  R10=0x%016llX  R11=0x%016llX\n"
        "  R12=0x%016llX  R13=0x%016llX  R14=0x%016llX  R15=0x%016llX\n"
        "  RIP=0x%016llX  EFL=0x%08lX  CS=0x%04X  SS=0x%04X\n",
        static_cast<unsigned long long>(r.rax),
        static_cast<unsigned long long>(r.rbx),
        static_cast<unsigned long long>(r.rcx),
        static_cast<unsigned long long>(r.rdx),
        static_cast<unsigned long long>(r.rsi),
        static_cast<unsigned long long>(r.rdi),
        static_cast<unsigned long long>(r.rbp),
        static_cast<unsigned long long>(r.rsp),
        static_cast<unsigned long long>(r.r8),
        static_cast<unsigned long long>(r.r9),
        static_cast<unsigned long long>(r.r10),
        static_cast<unsigned long long>(r.r11),
        static_cast<unsigned long long>(r.r12),
        static_cast<unsigned long long>(r.r13),
        static_cast<unsigned long long>(r.r14),
        static_cast<unsigned long long>(r.r15),
        static_cast<unsigned long long>(r.rip),
        static_cast<unsigned long>(r.eflags),
        static_cast<unsigned>(r.cs), static_cast<unsigned>(r.ss));
}

void FormatMpqLogLine(char* out, size_t cap, int rc, uint64_t archive,
                      uint32_t flags, uint64_t caller, const char* name) {
    if (!out || cap == 0) return;
    std::snprintf(out, cap,
                  "MPQ OPEN rc=%-8d arch=0x%016llX flags=0x%X "
                  "caller=0x%016llX \"%s\"",
                  rc, static_cast<unsigned long long>(archive), flags,
                  static_cast<unsigned long long>(caller),
                  name ? name : "(null)");
}

void FormatMpqTraceLine(char* out, size_t cap, uint32_t now,
                        const MpqOpenEntry& entry) {
    if (!out || cap == 0) return;
    const char* result = entry.result == -1 ? "IN-FLIGHT"
                       : entry.result == 1  ? "OK"
                                            : "(failed)";
    std::snprintf(out, cap,
                  "  -%7lu ms t=%4lu rc=%-11s arch=0x%016llX "
                  "scope=0x%X flags=0x%X \"%s\"",
                  static_cast<unsigned long>(now - entry.tick),
                  static_cast<unsigned long>(entry.tid), result,
                  static_cast<unsigned long long>(entry.archive),
                  entry.scope, entry.flags,
                  entry.name[0] ? entry.name : "(null)");
}

void FormatFileLogLine(char* out, size_t cap, bool ok, uint32_t access,
                       uint32_t disposition, uint32_t error, uint64_t caller,
                       const char* path) {
    if (!out || cap == 0) return;
    std::snprintf(out, cap,
                  "FILE OPEN %-6s acc=0x%08X disp=%d err=%lu "
                  "caller=0x%016llX \"%s\"",
                  ok ? "OK" : "FAIL", access, disposition,
                  static_cast<unsigned long>(error),
                  static_cast<unsigned long long>(caller),
                  path ? path : "(null)");
}

void FormatFileTraceLine(char* out, size_t cap, uint32_t now,
                         const FileOpenEntry& entry) {
    if (!out || cap == 0) return;
    std::snprintf(out, cap,
                  "  -%7lu ms t=%4lu %-6s acc=0x%08X disp=%d err=%lu \"%s\"",
                  static_cast<unsigned long>(now - entry.tick),
                  static_cast<unsigned long>(entry.tid),
                  entry.ok ? "OK" : "FAIL", entry.access, entry.disposition,
                  static_cast<unsigned long>(entry.error),
                  entry.path[0] ? entry.path : "(null)");
}

void FormatDbcHeaderLine(char* out, size_t cap, const char* name,
                         const WdbcHeader& header) {
    if (!out || cap == 0) return;
    std::snprintf(out, cap,
                  "DBC HEADER \"%s\": %c%c%c%c rows=%u fields=%u "
                  "recordSize=%u stringBlock=%u",
                  name ? name : "(null)",
                  MagicChar(header.magic[0]), MagicChar(header.magic[1]),
                  MagicChar(header.magic[2]), MagicChar(header.magic[3]),
                  header.rows, header.fields, header.recordSize,
                  header.stringBlock);
}

void FormatDbcReadLine(char* out, size_t cap, const char* name,
                       uint64_t offset, uint32_t size, int rc,
                       uint64_t stream, uint32_t type, const uint8_t* head,
                       uint32_t headLen) {
    if (!out || cap == 0) return;
    char headText[64] = {};
    if (head && headLen > 0) {
        size_t at = 0;
        at += static_cast<size_t>(std::snprintf(
            headText + at, sizeof(headText) - at, " head="));
        for (uint32_t i = 0; i < headLen && at + 4 < sizeof(headText); ++i) {
            at += static_cast<size_t>(std::snprintf(
                headText + at, sizeof(headText) - at, "%s%02X",
                i == 0 ? "" : " ", head[i]));
        }
    }
    std::snprintf(out, cap,
                  "DBC READ \"%s\" off=0x%llX size=0x%X rc=%d "
                  "stream=0x%016llX type=%u%s",
                  name ? name : "(null)",
                  static_cast<unsigned long long>(offset), size, rc,
                  static_cast<unsigned long long>(stream), type, headText);
}

}  // namespace crashlog
