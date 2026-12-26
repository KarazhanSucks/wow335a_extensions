// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// crash_log.dll -- the part that does not touch the client.
//
// Everything here is ordinary C++ over plain values: the INI read, the
// flight-recorder ring arithmetic, the WDBC header accumulator, the address
// classification, path redaction and the report line formatting.  The DLL
// uses these functions directly; the test host drives the same object, which
// is why the tested code is the shipped code rather than a reimplementation
// of it.
//
// Nothing in this file resolves a client address, and nothing in it runs on
// the exception path unless the crash reporter calls it with values it has
// already proven readable.
#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <cstddef>
#include <cstdint>
#include <string>

namespace crashlog {

// ---------------------------------------------------------------------------
// Configuration: crash_log_64.ini beside the DLL (named after the DLL)
// ---------------------------------------------------------------------------
//
// The 32-bit build reads the file with GetPrivateProfileIntA and the same five
// keys.  This build keeps that reader exactly (it is the client's own profile
// parser, and there is no reason to hand-roll a different one), but exposes it
// through a function tests can call with a temporary file.
constexpr char kIniSection[] = "crash_log";

struct Config {
    uint32_t enabled = 1;
    uint32_t logMpqOpens = 1;
    uint32_t logCreateFile = 1;
    uint32_t logDbcHeaders = 1;
    uint32_t logDbcReads = 0;

    bool Enabled() const { return enabled != 0; }
    bool LogMpqOpens() const { return logMpqOpens != 0; }
    bool LogCreateFile() const { return logCreateFile != 0; }
    bool LogDbcHeaders() const { return logDbcHeaders != 0; }
    bool LogDbcReads() const { return logDbcReads != 0; }
};

// Read the five keys from `iniPath`.  A missing file or missing key leaves
// that key at its compiled-in default, exactly as the 32-bit build's
// GetPrivateProfileIntA calls do.  A value that is present but not an integer
// is read as 0 by that API (not as the default), and this reader inherits
// that behavior deliberately.  Never throws.
Config LoadConfig(const std::string& iniPath);

// ---------------------------------------------------------------------------
// Flight-recorder rings
// ---------------------------------------------------------------------------
//
// 256 entries each, as the 32-bit build's report documents.  The position is the
// number of records written so far (1-based after the first); the newest entry
// is at position-1.  These helpers are pure: the DLL supplies the position it
// got from InterlockedIncrement, tests supply any position they like.
constexpr size_t kMpqRingSize = 256;
constexpr size_t kFileRingSize = 256;
constexpr size_t kTraceNameMax = 160;

struct MpqOpenEntry {
    uint32_t tick = 0;
    uint32_t tid = 0;
    uint64_t archive = 0;
    uint32_t scope = 0;   // kept for the 32-bit build's report shape; the x64
                          // wrapper has no scope argument, so it is always 0
    uint32_t flags = 0;
    int32_t result = -1;  // -1 = in flight; 1 = success (the client's rc)
    char name[kTraceNameMax] = {};
};

struct FileOpenEntry {
    uint32_t tick = 0;
    uint32_t tid = 0;
    uint32_t access = 0;
    uint32_t disposition = 0;
    uint32_t ok = 0;
    // The 32-bit build used `ok` both as the result and as "already completed",
    // which cannot represent a failed open: a FAIL stayed matchable and a
    // later call could overwrite its error.  This build records completion
    // separately so a failed open is finished exactly once.
    uint32_t finished = 0;
    uint32_t error = 0;
    char path[kTraceNameMax] = {};
};

// Index of the entry written `age` records ago (0 = newest), for a ring that
// has seen `count` writes.  Returns 0 when `count` is 0; callers must check
// count first.  `age` >= count is not meaningful and is clamped into the ring.
size_t RingSlot(uint64_t count, size_t size, size_t age);

// Store `entry` as the write at position `count` (1-based).
void StoreMpq(MpqOpenEntry* ring, size_t size, uint64_t count,
              const MpqOpenEntry& entry);
void StoreFile(FileOpenEntry* ring, size_t size, uint64_t count,
               const FileOpenEntry& entry);

// Copy up to `maxCount` recorded entries, most recent first, skipping empty
// names/paths and slots that were never written.  Returns the number copied.
int SnapshotMpq(const MpqOpenEntry* ring, size_t size, uint64_t count,
                MpqOpenEntry* out, int maxCount);
int SnapshotFile(const FileOpenEntry* ring, size_t size, uint64_t count,
                 FileOpenEntry* out, int maxCount);

// Finish the most recent in-flight entry that matches.  For MPQ, "in flight"
// is result == -1 and a non-empty `name` must match when supplied.  For files,
// "in flight" is finished == 0, the thread id must match, and a non-empty
// path must match when supplied.  Returns true when an entry was completed.
bool CompleteMpq(MpqOpenEntry* ring, size_t size, uint64_t count,
                 const char* name, int32_t result);
bool CompleteFile(FileOpenEntry* ring, size_t size, uint64_t count,
                  uint32_t tid, const char* path, uint32_t ok, uint32_t error);

// ---------------------------------------------------------------------------
// WDBC header accumulation
// ---------------------------------------------------------------------------
//
// The client reads a DBC header in 4-byte SFileReadFile calls (the loader reads
// magic, row count, field count, record size and string-block size separately).
// The 32-bit build accumulated the first 20 bytes across those reads; this
// accumulator does the same but tracks which bytes have actually arrived, so a
// split, odd-sized or out-of-order sequence still produces the header once all
// 20 bytes are present, and an incomplete one never does.
constexpr size_t kWdbcHeaderSize = 20;
constexpr uint32_t kWdbcMagic = 0x43424457;  // 'WDBC'

struct WdbcHeader {
    uint8_t magic[4] = {0, 0, 0, 0};
    uint32_t rows = 0;
    uint32_t fields = 0;
    uint32_t recordSize = 0;
    uint32_t stringBlock = 0;
    bool magicOk = false;
};

struct WdbcAccumulator {
    uint8_t bytes[kWdbcHeaderSize] = {};
    uint32_t coverage = 0;  // bit i set when bytes[i] has been received

    void Reset();
    // Copy the part of `data` that lands at [offset, offset+size) within the
    // first 20 bytes.  Bytes outside that window are ignored.  `data` must be
    // readable for `size` bytes; the caller proves that.
    void AddRead(uint64_t offset, const void* data, uint32_t size);
    bool Complete() const;
    bool Parse(WdbcHeader& out) const;
};

// ---------------------------------------------------------------------------
// Address classification and access direction
// ---------------------------------------------------------------------------
//
// x86-64 changes both the addressing range and the interesting failure modes.
// The 32-bit build called anything above 0x80000000 "kernel space"; here
// user-mode addresses routinely sit far above that.  The thresholds below are
// the canonical x64 user/kernel split, with the non-canonical hole named
// separately because a corrupted pointer very often lands there.
constexpr uintptr_t kNullPageLimit = 0x10000;
constexpr uintptr_t kUserAddressLimit = 0x0000800000000000ULL;
constexpr uintptr_t kKernelAddressStart = 0xFFFF800000000000ULL;

const char* ExceptionName(uint32_t code);
bool IsFatalClass(uint32_t code);
const char* AccessKind(uint64_t operation);
// `queryOk` is false when VirtualQuery failed.  `state` and `protect` are the
// MEMORY_BASIC_INFORMATION fields when it succeeded.
const char* RegionName(uintptr_t address, bool queryOk, uint32_t state,
                       uint32_t protect);

// ---------------------------------------------------------------------------
// Text helpers, redaction and report formatting
// ---------------------------------------------------------------------------

// Bounded copy of an ordinary NUL-terminated string.  Never reads past the
// terminator in `src`; writes an empty string for null input.
void CopyText(char* dst, size_t cap, const char* src);

bool ContainsNoCase(const char* haystack, const char* needle);
bool EndsWithNoCase(const char* text, const char* suffix);
bool IsDbcName(const char* name);

// A profile directory (e.g. C:\Users\alice) is replaced by %USERPROFILE% when
// it prefixes a path, case-insensitively and only at a directory boundary.
// The rest of the path is preserved.  This keeps reports useful without
// carrying the local account name into a file someone may paste into a bug
// report.  A null/empty profile copies the path unchanged.
void RedactProfilePath(const char* path, const char* profile, char* out,
                       size_t cap);

// The DLL sets the profile once during early initialization.  Host tests can
// set it directly; RedactPath uses the same pure helper above.
void SetProfilePath(const char* profile);
const char* ProfilePath();
void RedactPath(const char* path, char* out, size_t cap);

// --- report values ---------------------------------------------------------

struct Registers {
    uint64_t rax = 0, rbx = 0, rcx = 0, rdx = 0;
    uint64_t rsi = 0, rdi = 0, rbp = 0, rsp = 0;
    uint64_t r8 = 0, r9 = 0, r10 = 0, r11 = 0;
    uint64_t r12 = 0, r13 = 0, r14 = 0, r15 = 0;
    uint64_t rip = 0;
    uint32_t eflags = 0;
    uint16_t cs = 0, ss = 0;
};

void FormatRegisters(char* out, size_t cap, const Registers& regs);

void FormatMpqLogLine(char* out, size_t cap, int rc, uint64_t archive,
                      uint32_t flags, uint64_t caller, const char* name);
void FormatMpqTraceLine(char* out, size_t cap, uint32_t now,
                        const MpqOpenEntry& entry);
void FormatFileLogLine(char* out, size_t cap, bool ok, uint32_t access,
                       uint32_t disposition, uint32_t error, uint64_t caller,
                       const char* path);
void FormatFileTraceLine(char* out, size_t cap, uint32_t now,
                         const FileOpenEntry& entry);
void FormatDbcHeaderLine(char* out, size_t cap, const char* name,
                         const WdbcHeader& header);
void FormatDbcReadLine(char* out, size_t cap, const char* name,
                       uint64_t offset, uint32_t size, int rc,
                       uint64_t stream, uint32_t type, const uint8_t* head,
                       uint32_t headLen);

}  // namespace crashlog
