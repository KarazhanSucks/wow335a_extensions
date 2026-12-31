// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// The Billy-Hoyle patch set, separated from the plugin's front door.
//
// One DLL carries seventeen independent fixes.  Each fix is a short list of
// byte writes, and each write names one or more candidate signatures -- one
// per code-generation family of the client.  A fix is applied only when every
// one of its writes resolves to exactly one verified site; otherwise that fix
// is skipped with a reason and its bytes are left alone.  Fixes do not depend
// on each other, so one unrecognised site costs one fix, not the whole set.
//
// Everything that decides whether and where to write lives in billy_core.cpp
// and takes the host's sections as an argument.  That split lets the decision
// logic be exercised against a synthetic writable image, without ever
// touching the executable the test is running in.
//
// The site table in fixes.def / writes.def / anchors.def is the single source
// of truth: the DLL compiles it through X-macros.
#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <cstddef>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace billy {

// --- the site table ---------------------------------------------------------

enum class Section : uint8_t {
    Text,   // .text  -- executable code
    RData,  // .rdata -- read-only data, constants and string literals
    Data,   // .data  -- writable globals; its virtual tail is zero-fill
};

enum class Kind : uint8_t {
    // The patch target is the match itself plus `offset`.
    Inline,
    // `offset` is the position of a four-byte RIP displacement inside the
    // match and `end` is the distance from the match to the end of the
    // instruction that owns it.  The target is
    //     match + end + (int32 at match + offset) + bias
    // which is how x86-64 encodes [rip+disp32].  Signatures are expected to
    // begin at the instruction's first byte, making end = offset + 4, but the
    // two numbers are spelled separately so a signature that begins earlier
    // cannot silently compute the wrong address.  `bias` reaches a field the
    // displacement points beside rather than at (a DNPlanet colour sits 0x14
    // bytes before the m_period store that anchors it), and the target may
    // live in another section from the signature.
    Rip,
    // The signature is an anchor function, and the patch site is the one E8
    // call in the section whose rel32 lands on it.  `offset`, `end`, `bias`
    // and `expected` beyond the E8 are unused.  If the signature matches more
    // than once (an uncalled copy of the same skeleton), exactly one hit must
    // have exactly one E8 caller.  Zero callers is a no-match: an image
    // already carrying the NOPs has no call left to find, and this engine
    // will not guess where it used to be.
    Caller,
    // The signature is a value-free wrapper whose `offset`/`end` name one
    // E8 call; the called function is the callee.  The `callee=<window>:<hex>`
    // check names a pattern -- or several '|'-separated alternatives, one per
    // measured code-generator spelling -- of which exactly one must match
    // exactly once in the first `window` bytes of that callee, and the patch
    // target is that locator match plus `bias`.  The wrapper itself may match
    // more than once (a template shared by several instantiations); exactly
    // one wrapper whose callee carries the locator must pass, and two are
    // ambiguous.
    Callee,
};

struct FixSpec {
    const char* key;      // ini key under [Fixes]
    bool defaultOn;       // Billy's preset switches every one of these on
    const char* summary;  // one line, used in logs and in the README table
};

struct WriteSpec {
    const char* fix;          // FixSpec::key this write belongs to
    const char* label;        // names the write within the fix
    Section section;          // where the signature is scanned
    Section target;           // where the patch lands; Rip may cross sections
    const char* signature;    // pattern syntax, see pattern.h
    Kind kind;
    int16_t offset;           // Inline/Rip: inside the match; Callee: the E8
    int16_t end;              // Rip/Callee: match -> end of disp32/call
    int16_t bias;             // Rip/Callee: added to the resolved address
    const char* expected;     // hex bytes with ?? wildcards
    const char* replacement;  // hex bytes, same length as expected; ?? keeps
                              // the original byte
    // "", "call=<anchor>", "landing=<hex>", "lea=<offset>:<anchor>",
    // "callee=<window>:<hex>", "float=<offset>:<value>".
    //   call=    the target is an E8 whose destination must be the anchor;
    //   landing= the EB xx replacement must land on the given bytes;
    //   lea=     the seven-byte RIP-relative LEA at match+offset must resolve
    //            to the anchor's address (used to tell two same-shape guards
    //            apart by the string literal they load);
    //   callee=  Kind::Callee only: the locator (or '|'-separated alternative
    //            locators), searched only in the first <window> bytes of the
    //            called function;
    //   float=   Inline only: the RIP-relative movss at match+offset must load
    //            <value> from whichever section the displacement reaches.  Two
    //            callbacks built from one skeleton differ only in the constant
    //            they load, so when the signature matches more than once this
    //            check selects the one instance; a site that already holds its
    //            replacement bytes also passes, so a second pass still reports
    //            already-applied.  No instance loading the value means this is
    //            the other generation's spelling, and the candidate is absent.
    const char* check;
    // A build may legitimately lack this write: glue's signature-check half
    // does not exist in images compiled with DISABLE_SIGNATURE_CHECKS.  An
    // optional write that resolves nowhere, or whose section is unavailable,
    // is skipped rather than failing the fix.  A present but ambiguous or
    // wrong site still fails hard -- absence is expected, disagreement is not.
    bool optional;
};

struct AnchorSpec {
    const char* name;         // referenced from WriteSpec::check
    Section section;
    const char* signature;
};

extern const FixSpec kFixes[];
extern const size_t kFixCount;
extern const WriteSpec kWrites[];
extern const size_t kWriteCount;
extern const AnchorSpec kAnchors[];
extern const size_t kAnchorCount;

const FixSpec* FindFix(const char* key);

// --- the host's bytes ------------------------------------------------------

// The bytes `Apply` is allowed to look at.  `rva` is the section's RVA and is
// used only for log lines and result fields; nothing in the decision path
// depends on it being correct.
struct Region {
    uint8_t* base = nullptr;
    size_t size = 0;
    size_t rva = 0;
};

// One function's byte extent inside .text, as offsets from text.base
// (adjacent .pdata fragments already merged; sorted, non-overlapping).
struct FunctionRange {
    size_t begin = 0;
    size_t end = 0;
};

struct Module {
    Region text;
    Region rdata;
    Region data;  // VirtualSize, not SizeOfRawData: the tail is zero-fill
    // Optional function extents from the PE exception table (.pdata).  The
    // Callee kind bounds its locator search by the callee's own function so
    // a wide window cannot spill into the next sibling function.  Null (the
    // synthetic hosts) leaves the search bounded by the section only.
    const FunctionRange* functions = nullptr;
    size_t function_count = 0;
};

// Resolve a named section of the host executable.  The DLL entry uses this;
// a host test builds its regions by hand.
bool HostSection(const char* name, Region& out);

// The host executable's function extents from its .pdata exception table
// (data directory 3), as offsets from .text.base, sorted and merged.  The
// DLL entry uses this; false when the table is absent or malformed.
bool HostFunctionRanges(std::vector<FunctionRange>& out);

// --- configuration ---------------------------------------------------------

// `billy_fixes_64.ini`, beside the DLL:
//
//   [billy_fixes]
//   Enabled=1        ; 0 = do nothing at all
//   DryRun=0         ; 1 = locate and log, write nothing
//   [Fixes]
//   ItemCache=1      ; one key per fix, all on by default
//
// A missing file, key or section leaves the compiled-in default in place; a
// malformed value falls back to that key's default and says so in the log.
struct Config {
    bool enabled = true;
    bool dryRun = false;
    std::vector<std::pair<std::string, bool>> fixes;

    bool IsOn(const char* key) const;
};

void LoadConfig(const std::string& iniPath, Config& out);

// --- results ---------------------------------------------------------------

enum class Outcome {
    Disabled,         // this fix's ini key is 0
    NoMatch,          // no candidate signature matched on this build
    Ambiguous,        // a candidate matched more than once, or two disagreed
    UnexpectedBytes,  // a site was found but holds neither expected nor patched
    CheckFailed,      // call target or jump landing check failed
    AlreadyApplied,   // every write already holds its replacement
    DryRun,           // all writes verified, nothing written
    Patched,
    WriteFailed,      // protect/write/readback failed; original bytes restored
    InternalError,    // table or signature bug, not a client state
};

const char* ToString(Outcome outcome);

struct Site {
    const char* label = "";
    Section section = Section::Text;
    size_t matchRva = 0;
    size_t targetRva = 0;
    bool alreadyApplied = false;
    bool skipped = false;  // an optional write this build does not have
};

struct FixResult {
    const char* key = "";
    Outcome outcome = Outcome::InternalError;
    std::vector<Site> sites;
};

struct Report {
    std::vector<FixResult> fixes;
    size_t applied = 0;
    size_t already = 0;
    size_t disabled = 0;
    size_t skipped = 0;
    size_t failed = 0;

    const FixResult* Find(const char* key) const;
};

// Resolve every enabled fix and apply it if `config` allows.  Fails closed per
// fix: zero hits, multiple hits, a byte mismatch, a failed structural check,
// or an unrecognised ini key all leave that fix's bytes untouched.
Report Apply(const Module& module, const Config& config);

// Number of writes in a fix (used for the report line).
size_t WriteCountFor(const char* key);

}  // namespace billy
