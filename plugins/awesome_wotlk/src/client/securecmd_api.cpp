// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// The client's secure-command parser, and the four things that agree about it.
// the design notes is where the numbers come from; securecmd_api.h is what row 10
// is allowed to assume.
//
// The pattern below is 49 bytes and every one of them was chosen because
// something outside the pattern can contradict it.  That is the point of the
// length: `mov edx, 1` then `call lua_tolstring` is the shape of *any*
// function with a string argument it means to test, so the pattern is not what
// identifies this function -- `pattern::Unique` requires exactly one match, and
// the four agreements below are what say that match is the right one.
//
// Two of them are about addresses, which is a claim this file made before about
// `canAssist`: a `call rel32` in the candidate's body has to land on a function
// that was found by an entirely different mechanism.  Two are not about code at
// all -- the client's own registration table and the function's own usage
// string -- and those are the ones that make this binding worth having, because
// they are statements the *client* makes rather than inferences the plugin drew.
//
// What is checked where is worth stating once, because it is the one thing a
// reader of `CheckIn` will otherwise trip over: the registration table is in
// the image's data and the usage string is read through `image::Text`, and
// neither is available when the input is a synthetic buffer.  So `CheckIn`
// makes the part of each that a buffer can answer and `Resolve` makes the rest
// -- see securecmd_api.h, which carries the same note where a caller will meet
// it.

#include "client/securecmd_api.h"

#include "client/image.h"
#include "detour.h"
#include "log.h"
#include "pattern.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <cstdint>
#include <cstring>
#include <vector>

namespace securecmdapi {
namespace {

// --- the signature ----------------------------------------------------------
//
// The function, in full, as MSVC emitted it on all four of the releases this
// port tracks -- the four bodies are byte-identical and so are the four
// displacements' targets, which is why the wildcards below are only the three
// operands the checks read:
//
//     48 89 5C 24 08        mov    [rsp+8], rbx
//     57                    push   rdi
//     48 83 EC 40           sub    rsp, 0x40
//     45 33 C0              xor    r8d, r8d        ; len = NULL
//     BA 01 00 00 00        mov    edx, 1          ; narg = 1
//     48 8B D9              mov    rbx, rcx        ; L
//     E8 ?? ?? ?? ??        call   lua_tolstring
//     48 8B F8              mov    rdi, rax
//     48 85 C0              test   rax, rax
//     75 1C                 jne    +0x3e           ; the string is there
//     48 8D 15 ?? ?? ?? ??  lea    rdx, [rip+d]    ; the usage message
//     48 8B CB              mov    rcx, rbx
//     E8 ?? ?? ?? ??        call   luaL_error
//
// `xor r8d, r8d` before the call is the null length pointer, and it is in the
// pattern rather than wildcarded because it is the one byte that says this is a
// call that only wants the *text*: `lua_tolstring(L, idx, len)` is called with
// a null `len` by every caller that does not care how long the string is.
//
// `test rax, rax` two instructions later is the whole reason the callee is
// `lua_tolstring` and not `luaL_checklstring`, and it is worth the sentence
// because the two are one byte apart in shape and were confused here once.
// `luaL_checklstring` is the wrapper that raises `bad argument #1` through
// `luaL_argerror` when the value is not a string; it has no path that returns
// null, so a test of its result is dead code. The client's own function tests
// its result and then raises its *own* message -- `Usage: ...` -- which is what
// the `lea` and the second call are, and which only makes sense after a call
// that returns null. (Upstream does the same thing two levels up: it gates
// on `lua::isNoneOrNil` and then calls `lua::toString`, which is
// `lua_tolstring`. A `/interact` with no argument therefore reaches the parser
// as *nil*, the client's read returns null, and the usage error is what the
// upstream's `pcall` catches.)
//
// The two `?? ?? ?? ??` after calls are rel32 targets and the third is a
// RIP-relative displacement.  All three are positions, and positions move
// between releases -- which is exactly why they are read and checked rather
// than written down as constants here.
constexpr const char* kSecureCmdOptionParseSig =
    "48 89 5C 24 08 57 48 83 EC 40 45 33 C0 BA 01 00 00 00 48 8B D9 "
    "E8 ?? ?? ?? ?? 48 8B F8 48 85 C0 75 1C "
    "48 8D 15 ?? ?? ?? ?? 48 8B CB E8 ?? ?? ?? ??";
constexpr const char* kTool = "docs/plugins/awesome_wotlk.md";

// The three operand offsets, as opcode offsets from the match.
//
// Written as sums of the instruction lengths above rather than as the three
// numbers a disassembler prints, because each one *is* "the length of
// everything before it" -- and a pattern edited in the middle should move them
// rather than silently disagree with them.
constexpr size_t kTolStringCallAt = 5 + 1 + 4 + 3 + 5 + 3;        // 0x15
constexpr size_t kUsageLeaAt         = kTolStringCallAt + 5 + 3 + 3 + 2;  // 0x22
constexpr size_t kLuaLErrorCallAt    = kUsageLeaAt + 7 + 3;           // 0x2c

// Every wildcard above is an operand one of the checks reads, and the checks
// below have to be able to reach all three:
//
//   * the last one is the last four bytes of the pattern, so the final `call`'s
//     operand ends exactly where the pattern does;
//   * the `lea`'s operand is seven bytes long from its opcode, and the whole of
//     it has to be inside the pattern for `pattern::RipTarget` to be reading
//     the instruction rather than whatever follows it.
//
// A pattern that grew or lost a byte in the middle moves an offset out of the
// bytes it was derived from, and these are what refuse instead of a
// displacement being read out of the middle of an instruction.  Same shape as
// `kInteractTestAddssAt + kInteractTestAddssLen <= kInteractTestSigLen` in the
// sibling file.
constexpr size_t kSigLen = kLuaLErrorCallAt + 5;
static_assert(kSigLen == 49,
              "the pattern below is 49 bytes; an offset that no longer lands "
              "inside it would be read out of whatever follows");
static_assert(kUsageLeaAt + pattern::kRipInsnLen <= kSigLen,
              "the usage-message `lea` has to fit inside the pattern: its "
              "displacement is read from the pattern's bytes, not from the "
              "function's");

// `C3`.  The end the caller names is held to ending on one, for the reason
// interact_api.cpp gives: an extent that runs past the function is the
// dangerous direction, and a function of any size ends on its return.
constexpr uint8_t kRetOpcode = 0xC3;

// --- the checks' shared pieces ----------------------------------------------

Targets g_targets;
bool g_ready = false;

// The one match, or null with `error` set.  A forwarder so that this module
// names its own re-derivation tool once -- the rule itself is
// src/common/pattern.cpp's, since a second copy of "what counts as ambiguous" is a
// second chance for two modules to disagree about it.
uint8_t* Unique(uint8_t* text, size_t size, const char* sig, const char* name,
                std::string& error) {
    return pattern::Unique(text, size, sig, name, kTool, error);
}

// Where a `call rel32` whose opcode sits at `at` lands.
uint8_t* CalledFrom(uint8_t* at) { return detour::RelativeTarget(at); }

// A number as lowercase hex, for the refusals -- `std::to_string` on an offset
// prints decimal behind a `0x`, and a reader comparing it against a
// disassembly is owed the base it was written in.
std::string Hex(int64_t v) {
    static const char kDigits[] = "0123456789abcdef";
    const bool negative = v < 0;
    uint64_t u = negative ? 0u - static_cast<uint64_t>(v)
                          : static_cast<uint64_t>(v);
    std::string out;
    do {
        out.insert(out.begin(), kDigits[u & 0xF]);
        u >>= 4;
    } while (u != 0);
    return negative ? "-" + out : out;
}

// An address as an offset into the image, for the messages below.
//
// RVAs rather than addresses, and that is a decision about the *reader*: a
// relocated address is different on every launch and can only be compared
// against a debugger attached to this process, while an RVA is what
// `the analysis scripts` prints and what a disassembler shows.  Every
// caller of this is in `Resolve`, which only ever runs against the live image
// -- the buffer-relative messages in `CheckIn` print the addresses they were
// handed, because a synthetic buffer has no image base to subtract.
std::string Rva(const uint8_t* at) {
    return "0x" + Hex(static_cast<int64_t>(at - image::Base()));
}

// Ask the caller where the function containing `at` is, and hold the answer to
// what the pattern found.
//
// The same two claims interact_api.cpp's `BodyOf` makes, for the same reasons:
// the extent has to *begin* where the pattern independently put the function --
// otherwise the pattern matched inside a function that is not the one it claims
// -- and it has to end on a `ret`, because an extent that runs past the
// function would make every offset above an offset into somebody else's code.
bool BodyOf(BodyLookup body, const uint8_t* text, size_t size, const uint8_t* at,
            const char* what, const uint8_t*& end, std::string& error) {
    Body got;
    if (body == nullptr || !body(at, got)) {
        error = std::string("the caller cannot say where the function "
                            "containing ") + what + " ends, and a byte scan "
                "cannot work it out: every offset in this file is read out of "
                "the function's own bytes, and there is no `C3` scan that can "
                "bound it -- refusing";
        return false;
    }
    if (got.begin == nullptr || got.end == nullptr || got.begin > got.end ||
        got.begin < text || got.end > text + size) {
        error = std::string("the answer for ") + what + "'s body is +0x" +
                Hex(static_cast<int64_t>(got.begin - text)) + "..+0x" +
                Hex(static_cast<int64_t>(got.end - text)) +
                ", which is not a range inside the buffer this check was given";
        return false;
    }
    if (got.begin != at) {
        error = std::string(what) + "'s entry is at +0x" +
                Hex(static_cast<int64_t>(at - text)) +
                ", but the function containing it begins at +0x" +
                Hex(static_cast<int64_t>(got.begin - text)) +
                "; the pattern matched inside a function that is not the one it "
                "claims -- refusing";
        return false;
    }
    if (got.end == got.begin || got.end[-1] != kRetOpcode) {
        error = std::string(what) + "'s body ends at +0x" +
                Hex(static_cast<int64_t>(got.end - text)) +
                " and its last byte is not a `ret`; the extent this check was "
                "handed is not the end of the function -- refusing";
        return false;
    }
    end = got.end;
    return true;
}

// --- reading the image's data ------------------------------------------------
//
// The two agreements that are not about code, and the only part of this file
// that reads a section other than `.text`.
//
// `image::` has no enumerator: everything it offers is a question about *one*
// address (`InImage`, `InWritableData`, `Text`), because every caller before
// this one had an address already and only needed to know whether it was
// allowed to read it.  Here the plugin has a *string* and needs its address, so
// the section table is walked directly.
//
// Which sections, and that is a decision rather than a filter: every section
// without `IMAGE_SCN_MEM_EXECUTE`.  Not `.data` by name -- the plugin has been
// bitten by section names not being what the linker called things (image.h says
// so at the top), and a release that put the registration table in `.rdata`
// would be a release this refused for a reason that has nothing to do with the
// binding.  A pointer cannot live in code, so "not executable" is the whole of
// the condition, and it holds whichever section a release chooses.
//
// A section whose span cannot be read is *skipped* rather than refused, and the
// counts below are what makes that safe: both checks require exactly one
// occurrence, so a section quietly dropped from the scan turns a one into a
// zero and the check refuses.  The alternative -- refusing outright because a
// section could not be read -- would take the binding down for a section that
// has nothing to do with it.

// How many sections were walked, so that a walk that visited nothing can be
// told from a walk that found nothing in what it visited.
struct DataWalk {
    size_t sections = 0;
};

template <typename F>
DataWalk ForEachDataSection(F&& f) {
    DataWalk walk;
    const uint8_t* const base = image::Base();
    const IMAGE_NT_HEADERS* const nt = image::NtHeaders();
    if (base == nullptr || nt == nullptr) {
        return walk;
    }
    const uint8_t* const end = base + nt->OptionalHeader.SizeOfImage;
    const IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
    for (unsigned i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++sec) {
        if ((sec->Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0) {
            continue;
        }
        const uint8_t* const start = base + sec->VirtualAddress;
        if (start < base || start >= end) {
            continue;
        }
        // The mapped extent, clamped to the image -- and the clamp is not
        // defensive.  `VirtualSize` is the allocated size and `SizeOfRawData`
        // the initialized one, and a linker may set either below the other, so
        // the larger is what a scan has to read (`image::InWritableData`
        // measures the same way); but the larger can also run past the end of
        // the *image*, which for the last section is the ordinary case, and a
        // string or a pointer table read out of the padding beyond it would be
        // a read of unmapped memory.  Clamping keeps the section's real bytes
        // in the scan, which skipping the whole section would not.
        size_t span = sec->Misc.VirtualSize;
        if (sec->SizeOfRawData > span) {
            span = sec->SizeOfRawData;
        }
        const size_t room = static_cast<size_t>(end - start);
        if (span > room) {
            span = room;
        }
        if (span == 0) {
            continue;
        }
        ++walk.sections;
        f(start, span);
    }
    return walk;
}

// Every occurrence of `needle` -- terminator included -- in the image's data,
// and how many sections the walk could read.
//
// The count is here and not in the caller because this is the search that can
// come back empty for two different reasons, and the caller's refusal is worth
// telling apart: a walk that read no section at all is a header this file does
// not understand, and a walk over real sections that found no string is a
// different image.
struct StringHits {
    size_t sections = 0;
    std::vector<const uint8_t*> at;
};

StringHits FindText(const char* needle) {
    const size_t len = std::strlen(needle) + 1;
    StringHits hits;
    ForEachDataSection([&](const uint8_t* start, size_t span) {
        ++hits.sections;
        if (span < len) {
            return;
        }
        for (size_t i = 0; i + len <= span; ++i) {
            if (start[i] == static_cast<uint8_t>(needle[0]) &&
                std::memcmp(start + i, needle, len) == 0) {
                hits.at.push_back(start + i);
            }
        }
    });
    return hits;
}

// Every 8-byte-aligned qword in the image's data equal to `value` that has a
// second qword after it in the same section.
//
// Aligned, because the thing being looked for is a pointer in a table and a
// pointer in a table is aligned; the same eight bytes can appear inside a
// string or a float array misaligned, and a count that included those would be
// a count over coincidences.  (It is not a *filter* that could hide the real
// entry: the linker lays a relocated pointer out on its natural boundary, and
// every release measured has the entry there.)
//
// The second qword is required because the entry being looked for is a *pair*:
// an occurrence in the last eight bytes of a section has no function beside it,
// and answering with it would have the caller read whatever the next section
// begins with.  A section that ends exactly on the name pointer is not a
// registration table, so nothing is lost by not reporting one.
std::vector<const uint8_t*> FindTableEntry(const void* value) {
    uint64_t wanted = 0;
    std::memcpy(&wanted, &value, sizeof wanted);
    std::vector<const uint8_t*> out;
    ForEachDataSection([&](const uint8_t* start, size_t span) {
        // The first aligned offset at or after `start`.  The image base is
        // 0x1000-aligned and so is every section's VirtualAddress, so this is
        // the same grid a C array of pointers is laid out on.
        const size_t first = (8 - (reinterpret_cast<uintptr_t>(start) & 7)) & 7;
        for (size_t i = first; i + 16 <= span; i += 8) {
            uint64_t got = 0;
            std::memcpy(&got, start + i, sizeof got);
            if (got == wanted) {
                out.push_back(start + i);
            }
        }
    });
    return out;
}

// --- the registration table --------------------------------------------------
//
// The client's own statement about the function's address, and the one check
// here that is about data rather than code.  `the analysis scripts` is how
// it was found: on every release this plugin tracks, the name is a string in
// `.rdata`, there is exactly one 8-byte-aligned pointer to it anywhere in the
// image's data, and that pointer's next qword is the function.
//
// What makes it worth the scan is that it shares nothing with the pattern.  A
// pattern that drifted onto a neighbouring function would have to be *named*
// `SecureCmdOptionParse` in the client's own registration table to survive
// this, and a table entry that moved to another function would have to be
// preceded by a string spelling this name.  The failure mode this rules out is
// the one §15 exists for: a plausible address that is some other function.
bool RegistrationNames(const uint8_t* function, std::string& error) {
    const StringHits names = FindText(kRegistrationName);
    if (names.at.size() != 1) {
        error = "the image's data holds " + std::to_string(names.at.size()) +
                " occurrence(s) of the string \"" + kRegistrationName +
                "\" across " + std::to_string(names.sections) +
                " readable non-executable section(s), and the client registers "
                "the function under exactly one; the release layouts move "
                "between builds, so this is not a string count to adjust -- it "
                "is the check that says the table read below is the client's "
                "own -- refusing";
        return false;
    }

    const std::vector<const uint8_t*> entries = FindTableEntry(names.at[0]);
    if (entries.size() != 1) {
        error = "the name string at rva " + Rva(names.at[0]) +
                " is named by " + std::to_string(entries.size()) +
                " aligned entry qword(s) in the image's data, and a "
                "registration table names it once; without a single entry there "
                "is nothing that says an address is this function's -- refusing";
        return false;
    }

    // The pair: {name, function}.  The qword after the name pointer is a
    // `.text` address the loader relocated, and it is read rather than assumed
    // to be there -- `FindTableEntry` reports only entries with a second qword
    // after them in the same section, which is what makes this read in bounds
    // without a second lookup.
    const uint8_t* const got =
        *reinterpret_cast<const uint8_t* const*>(entries[0] + 8);
    if (got != function) {
        error = "the image's registration table pairs " +
                std::string(kRegistrationName) + " with rva " + Rva(got) +
                ", and the pattern found the function at rva " + Rva(function) +
                "; the two routes to this address disagree, which means one of "
                "them was read wrong -- refusing, because `/interact` would "
                "otherwise call whatever is at one of them";
        return false;
    }
    return true;
}

}  // namespace

bool CheckIn(uint8_t* text, size_t size, BodyLookup body, const LuaCalls& calls,
             Targets& out, std::string& error) {
    out = Targets{};

    uint8_t* const match = Unique(text, size, kSecureCmdOptionParseSig,
                                  "secureCmdOptionsParse", error);
    if (match == nullptr) {
        return false;
    }

    const uint8_t* end = nullptr;
    if (!BodyOf(body, text, size, match, "secureCmdOptionsParse", end, error)) {
        return false;
    }

    // ...and the body has to *contain* the pattern that found it.
    //
    // A `.pdata` entry that began at the match and ended early -- a function the
    // compiler split, an extent this plugin's walk truncated -- would leave every
    // offset below outside the body it was checked against, which is the same
    // hazard the `ret` test above exists for and arrives by a different route.
    // The pattern says these bytes are the function's; this says the extent
    // agrees with the pattern about how far the function reaches.
    if (end < match + kSigLen) {
        error = "the secure-command parser's body is " +
                std::to_string(end - match) +
                " bytes and the pattern that found it is " +
                std::to_string(kSigLen) +
                "; the extent ends inside the signature, so the offsets this "
                "check reads are not in the function it was told about -- "
                "refusing";
        return false;
    }

    // The first call, held to the `lua_tolstring` that `the analysis scripts`
    // resolved through the `index2adr` chain.  Two routes into one address that
    // share no byte: this one is a displacement in a body whose shape depends on
    // the compiler's register allocation, that one is a call graph in a module
    // whose shape is Lua's own source -- `lua_tolstring` is the function that
    // indexes twice, once before the number-to-string conversion and once
    // after, and two calls to the same `index2adr` is what identifies it.
    //
    // A missing address is *reported*, not skipped quietly and not treated as a
    // pass: what it means is that this one agreement cannot be made, which is a
    // different thing from the agreement holding -- and the two below it are
    // still there.
    //
    // The addresses in the refusals below are printed as they are rather than as
    // RVAs, and that is what the split between this function and `Resolve` costs
    // a message: `CheckIn` is handed a buffer and a `BodyLookup`, and the host
    // test hands it neither the image nor a buffer inside one, so subtracting
    // `image::Base()` would print the test process's offsets in a message about
    // a synthetic buffer.  `Resolve`'s messages, which only run against the live
    // image, print RVAs -- which is what `the analysis scripts` prints too.
    if (calls.toLString == nullptr) {
        wslog::Warn("securecmdapi: lua_tolstring did not resolve, so the call "
                    "at +0x%zx of the secure-command parser is not checked "
                    "against it; the registration table and the usage string "
                    "still are",
                    kTolStringCallAt);
    } else if (CalledFrom(match + kTolStringCallAt) != calls.toLString) {
        error = "the secure-command parser's first call lands on " +
                Hex(reinterpret_cast<intptr_t>(
                    CalledFrom(match + kTolStringCallAt))) +
                ", and the lua_tolstring resolved independently is at " +
                Hex(reinterpret_cast<intptr_t>(calls.toLString)) +
                "; the pattern matched a function that does not read its "
                "argument with the Lua call this binding is derived from -- "
                "refusing";
        return false;
    }

    if (calls.luaLError == nullptr) {
        wslog::Warn("securecmdapi: luaL_error did not resolve, so the call at "
                    "+0x%zx of the secure-command parser is not checked against "
                    "it; the registration table and the usage string still are",
                    kLuaLErrorCallAt);
    } else if (CalledFrom(match + kLuaLErrorCallAt) != calls.luaLError) {
        error = "the secure-command parser's second call lands on " +
                Hex(reinterpret_cast<intptr_t>(
                    CalledFrom(match + kLuaLErrorCallAt))) +
                ", and the luaL_error resolved independently is at " +
                Hex(reinterpret_cast<intptr_t>(calls.luaLError)) +
                "; the pattern matched a function that does not raise its usage "
                "error with the lauxlib call this binding is derived from -- "
                "refusing";
        return false;
    }

    // The usage string's displacement, and the one thing about it a buffer can
    // answer: it has to leave `.text`.  A displacement that pointed back into
    // the code the plugin is reading would be an address in the middle of some
    // other function, and the string comparison `Resolve` makes would be a read
    // of executable memory that happens to be NUL-terminated somewhere.
    const uint8_t* const usage =
        pattern::RipTarget(match + kUsageLeaAt, pattern::kRipDispLast);
    if (usage >= text && usage < text + size) {
        error = "the usage-message displacement in the secure-command parser "
                "resolves to +0x" +
                Hex(static_cast<int64_t>(usage - text)) +
                ", inside the .text this check was given; a usage message is "
                "not code, so the operand was read from the wrong offset or the "
                "pattern matched something else -- refusing";
        return false;
    }

    out.optionParse = match;
    return true;
}

// `BodyLookup`, answered by the image's own exception directory -- the same
// query interact_api.cpp makes and for the same reason: everything else in this
// file is about bytes, and "where does this function end" is a claim about the
// function that the client states in `.pdata` rather than in its own body.
bool BodyFromPdata(const uint8_t* at, Body& out) {
    image::Extent extent;
    if (!image::FunctionExtent(at, extent)) {
        return false;
    }
    out.begin = extent.begin;
    out.end = extent.end;
    return true;
}

bool Resolve(const LuaCalls& calls, std::string& error) {
    g_targets = Targets{};
    g_ready = false;

    uint8_t* text = nullptr;
    size_t size = 0;
    if (!pattern::CodeSection(text, size)) {
        error = "could not locate the host .text section";
        return false;
    }

    Targets t;
    if (!CheckIn(text, size, BodyFromPdata, calls, t, error)) {
        return false;
    }

    // --- the two agreements `CheckIn` could not make -------------------------
    //
    // Both are about things a `.text` buffer does not contain, and both are the
    // ones that make this a binding rather than a claim about bytes: the
    // client's own registration table, and the function's own usage string.
    // They are here rather than in `CheckIn` for the reason securecmd_api.h
    // gives -- and they are *not* weaker for being here, because the host test
    // cannot supply either one, so nothing about them is being tested twice and
    // disagreeing.

    // The usage string, read out of the image rather than out of the buffer.
    //
    // Two tests and not one, and neither is redundant with the other: `InImage`
    // is what says the address is inside the module at all, and `Text` is what
    // bounds the read to `kUsageCap` bytes and requires a terminator among them.
    // `Text` does its own `InImage` -- so this first call is not the check, it
    // is the *message*: an address outside the image and an address inside it
    // with no string there are different mistakes, and the reader is owed the
    // one that happened.
    const uint8_t* const usage =
        pattern::RipTarget(t.optionParse + kUsageLeaAt, pattern::kRipDispLast);
    if (!image::InImage(usage, kUsageCap)) {
        error = "the usage-message displacement in the secure-command parser "
                "resolves to rva " + Rva(usage) +
                ", which is not inside the image; the displacement does not "
                "name anything this process can read -- refusing";
        return false;
    }
    const char* const text_at = image::Text(usage, kUsageCap);
    if (text_at == nullptr) {
        error = "the usage-message displacement in the secure-command parser "
                "resolves to rva " + Rva(usage) +
                ", and there is no NUL-terminated string within " +
                std::to_string(kUsageCap) +
                " bytes of it; a usage message is a string, so this is not one "
                "-- refusing";
        return false;
    }
    if (std::strncmp(text_at, kUsagePrefix, std::strlen(kUsagePrefix)) != 0) {
        // The whole text and not a prefix of it: `Text` has already proven a
        // terminator within 64 bytes, so this cannot run away, and a message
        // that stopped at the prefix's length would be printing the thing it
        // just said did not match.
        error = "the secure-command parser's usage message is \"" +
                std::string(text_at) +
                "\", and the function this binding is for raises \"" +
                kUsagePrefix +
                "...\"; the pattern matched a function that raises a usage "
                "error under some other name -- refusing";
        return false;
    }

    // ...and the client's own registration of the same address.
    if (!RegistrationNames(t.optionParse, error)) {
        return false;
    }

    g_targets = t;
    g_ready = true;

    wslog::Info("securecmdapi: secureCmdOptionsParse %p, named \"%s\" by the "
                "client's own registration table and raising \"%s\" through "
                "luaL_error; lua_tolstring at +0x%zx and luaL_error at "
                "+0x%zx of the body",
                static_cast<void*>(t.optionParse), kRegistrationName, text_at,
                kTolStringCallAt, kLuaLErrorCallAt);
    return true;
}

bool Ready() { return g_ready; }

const Targets& Get() { return g_targets; }

}  // namespace securecmdapi
