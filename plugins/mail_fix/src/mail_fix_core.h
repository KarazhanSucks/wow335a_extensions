// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// The mail-throttle patch, separated from the plugin's front door.
//
// Everything that decides *whether* and *where* to write lives here, and it
// takes the code bytes as an argument instead of resolving them itself.  That
// split lets the decision logic be exercised against a synthetic writable
// buffer, without ever touching the executable the test is running in -- the
// one thing a patch test must never do.
//
// The DLL entry (`src/mail_fix.cpp`) supplies the host's live `.text` from
// `pattern::CodeSection` and the RVA of that section's first byte; a host test
// supplies a `VirtualAlloc`'d buffer and an RVA base of 0.
#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace mailfix {

// The stock client adds this many milliseconds to the current time before
// storing it in `CGMailInfo::m_nextUpdateTime`.  Patch #39 of the St0nys AIO
// patcher rewrites exactly these four immediate bytes.
constexpr DWORD kStockCooldownMs = 0xEA60;  // 60,000

// The shipped default.  `1` is exact parity with stock patch #39, but it lets
// an addon (or any other caller) drive the inbox as fast as the server answers.
// One second still refreshes while the mailbox is open and bounds the traffic.
constexpr DWORD kDefaultCooldownMs = 1000;
constexpr DWORD kMinCooldownMs = 1;
constexpr DWORD kMaxCooldownMs = 600000;  // ten minutes

// `mail_fix_64.ini`, section `[mail_fix]`.
struct Config {
    bool enabled = true;
    bool dryRun = false;
    DWORD cooldownMs = kDefaultCooldownMs;
};

enum class Outcome {
    Disabled,           // Enabled=0; nothing scanned
    NoMatch,            // signature absent -- layout changed
    Ambiguous,          // signature matched more than once -- refused
    AdjacencyMismatch,  // the two stores do not name adjacent fields
    GuardMismatch,      // the in-flight guard names a different field
    UnexpectedValue,    // immediate is neither 0xEA60 nor the configured value
    AlreadyConfigured,  // nothing to do
    DryRun,             // would patch, wrote nothing
    Patched,
    WriteFailed,        // VirtualProtect/write/readback failed
    InternalError,      // signature failed to compile (a bug, not a client state)
};

const char* ToString(Outcome outcome);

// The bytes `Apply` is allowed to look at, and the RVA that `base` maps to.
// `rvaOfBase` is only used for log messages and result fields; nothing in the
// decision path depends on it being correct.
struct Buffer {
    uint8_t* base = nullptr;
    size_t size = 0;
    size_t rvaOfBase = 0;
};

struct Result {
    Outcome outcome = Outcome::InternalError;

    size_t matchOffset = 0;  // offset within the buffer
    size_t matchRva = 0;     // rvaOfBase + matchOffset
    DWORD oldValue = 0;
    DWORD newValue = 0;

    bool adjacencyEvaluated = false;
    bool adjacencyOk = false;
    size_t firstTargetRva = 0;
    size_t secondTargetRva = 0;

    bool guardEvaluated = false;
    bool guardOk = false;
    size_t guardRva = 0;

    // Populated for Outcome::Ambiguous: every candidate, in buffer and RVA form.
    std::vector<size_t> candidateOffsets;
    std::vector<size_t> candidateRvas;
};

// Read `mail_fix.ini` into `out`.  A missing file leaves the compiled-in
// defaults in place.  A missing key or a malformed/out-of-range value falls
// back to that key's default and logs what was read.  Never throws.
void LoadConfig(const std::string& iniPath, Config& out);

// Locate the throttle site in `buffer`, verify its structure, and patch the
// immediate if `config` allows it.  Fails closed: zero hits, multiple hits, a
// failed structural check, or an unrecognised immediate all write nothing.
Result Apply(const Buffer& buffer, const Config& config);

// The runtime signature, in the syntax `pattern::Compile` accepts.  The
// immediate is deliberately wildcarded so the same signature matches the
// unpatched client and one that already carries a configured value.
//
//   05 imm32              add eax, imm32
//   89 05 disp32          mov [rip+disp32], eax      m_nextUpdateTime
//   C7 05 disp32 imm32    mov dword [rip+disp32], 1  m_commandPending
//   48 8D                 start of the next instruction (lea ...)
constexpr char kSignature[] =
    "05 ?? ?? ?? ?? 89 05 ?? ?? ?? ?? C7 05 ?? ?? ?? ?? 01 00 00 00 48 8D";

constexpr size_t kSignatureLength = 23;
constexpr size_t kImmediateOffset = 1;

// `89 05 disp32` -- 6 bytes, no REX prefix and no immediate.  The shared
// pattern.h RIP constant is seven bytes (it covers the REX+opcode forms), so
// these offsets and lengths are spelled out here rather than reused.
constexpr size_t kFirstStoreOffset = 5;
constexpr size_t kFirstStoreDispOffset = 7;
constexpr size_t kFirstStoreLength = 6;

// `C7 05 disp32 imm32` -- 10 bytes.
constexpr size_t kSecondStoreOffset = 11;
constexpr size_t kSecondStoreDispOffset = 13;
constexpr size_t kSecondStoreLength = 10;

// The in-flight guard at the function prologue:
//   83 3D disp32 00     cmp dword ptr [rip+disp32], 0
//   0F 85 rel32         jne ...
// Both compiler codegen variants use this exact pair; only the prologue before
// it differs.
constexpr size_t kGuardWindow = 0x100;
constexpr size_t kGuardCompareLength = 7;
constexpr size_t kGuardShapeLength = 9;

}  // namespace mailfix
