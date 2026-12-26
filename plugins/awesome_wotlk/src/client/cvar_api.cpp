// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// Finding the client's CVar system in the image.  See cvar_api.h for the
// argument-layout caveat that shapes everything below and the design notes for
// how each signature was derived.
//
// The three functions form a chain, and each one is checked against the others
// rather than merely located:
//
//   get(name)  -- a null test, then a tail call into the shared lookup
//   reg(...)   -- the same lookup, to find out whether the name exists
//   set(...)   -- reads back two fields of the object the other two produce
//
// The first cross-check is the load-bearing one.  `get` and `reg` each name the
// registry global with their own `lea rcx, [rip+disp]`, and the two
// displacements are read out of the two function bodies and required to agree.
// Neither function can see the other, so a match is two independent witnesses
// to one address -- the same shape of evidence the design notes used for the
// descriptor offset, and the reason a signature that drifted onto a lookalike
// is caught rather than believed.
//
// The second cross-check reads the *field offsets* out of `set`'s body.  That
// is the only place in this plugin where an offset is verified by matching the
// instruction that uses it, and it is worth the extra code because these
// offsets are exactly what the 32-bit upstream header cannot supply.

#include "client/cvar_api.h"

#include "client/image.h"
#include "log.h"
#include "pattern.h"

#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace cvarapi {
namespace {

Api g_api;
bool g_value_reads_ok = false;

// --- the signatures --------------------------------------------------------

// `get`: a name to a CVar, or null.
//
//   48 85 C9              test  rcx, rcx        ; the name
//   74 0F                 je    <null>
//   48 8B D1              mov   rdx, rcx
//   48 8D 0D ?? ?? ?? ??  lea   rcx, [rip+disp] ; the registry  <- wildcarded
//   E9 ?? ?? ?? ??        jmp   <lookup>
//   33 C0                 xor   eax, eax
//   C3                    ret
//
// The `lea` displacement is a `.data` address the loader relocates, so it can
// only ever be a wildcard -- and it is the value the cross-check reads, which
// is why the pattern has to reach it rather than stop short.
//
// The pattern continues past the `jmp` to the null path's `xor eax, eax; ret`,
// and that tail is doing real work.  The later releases contain a second
// function with the identical head -- same `test`/`je`/`mov rdx, rcx`/`lea`
// into a different registry, same tail `jmp` -- which is some other registry's
// lookup whose result the caller discards: its null path is a bare `ret`, not
// `xor eax, eax`.  Ending the pattern on the `jmp` therefore matched twice and
// the module refused.  What separates the two is exactly what `get` promises:
// a null name yields null.  A lookup that returns nothing is not `CVar::get`,
// and the four bytes after the branch are where that difference is written.
constexpr const char* kGetSig =
    "48 85 C9 74 0F 48 8B D1 48 8D 0D ?? ?? ?? ?? E9 ?? ?? ?? ?? 33 C0 C3";

// The new-generation spelling.  The function was inlined differently: the
// null test is a long branch, the registry is named twice -- once by its
// uninitialised guard at +0x40 and once by the table pointer at +0x30 -- and
// the tail is no longer a bare `xor eax, eax; ret`.  The cross-check below
// reads those two field accesses instead of the old `lea`, and requires them
// to describe one registry before the function is trusted.
constexpr const char* kGetSigNewer =
    "48 89 5C 24 18 57 48 83 EC 20 48 8B F9 48 85 C9 0F 84 ?? ?? ?? ?? "
    "83 3D ?? ?? ?? ?? FF 0F 84 ?? ?? ?? ?? 48 89 74 24 30 4C 89 74 24 38 "
    "E8 ?? ?? ?? ?? 8B 0D ?? ?? ?? ?? 8B F0 48 8B 05 ?? ?? ?? ??";

// Offsets within `kGetSigNewer`: `cmp dword [rip+disp], -1` and
// `mov rax, [rip+disp]`, both image-base-relative.
constexpr size_t kGetNewerMaskAt   = 22;
constexpr size_t kGetNewerTableAt  = 58;
constexpr size_t kGetMaskField     = 0x40;
constexpr size_t kGetTableField    = 0x30;

// Byte offset of that `lea`'s *opcode*.  Offsets in this file are always where
// the opcode sits and never where the displacement field sits: writing the
// latter by hand is how a target gets read one byte early and resolves to a
// nearby address that looks almost plausible.  The displacement's own offset
// and the instruction's length are pattern::kRipDispLast and
// pattern::kRipInsnLen -- shared with every other file that reads one of these,
// so that the two numbers cannot be one place right and another place wrong.
constexpr size_t kGetRegistryLeaAt = 8;

// `reg`: register or update a CVar.
//
//   ...                   prologue: three saved registers and a 0x30 frame
//   49 8B F1              mov  rsi, r9        ; the init string
//   41 8B E8              mov  ebp, r8d       ; the flags
//   4C 8B F2 / 4C 8B FA   mov  r14/r15, rdx   ; the description
//   48 8B F9 / 4C 8B F1   mov  rdi/r14, rcx   ; the name
//   48 85 C9              test rcx, rcx
//   0F 84 ?? ?? ?? ??     je   <reject>
//   80 39 00              cmp  byte [rcx], 0
//   0F 84 ?? ?? ?? ??     je   <reject>
//   4D 85 C9              test r9, r9
//   0F 84 ?? ?? ?? ??     je   <reject>
//
// The pattern starts at the first of the three tests rather than at the
// prologue, because the prologue is the one part of this function the two
// spellings do not share: the earlier releases save rsi/r14/r15 with the
// description in r15 and the name in r14, and the later ones save rsi/rdi/r14
// with the description in r14 and the name in rdi, and spill rbp at +0x18
// instead of +0x20.  The argument validation is the same in both, and it is
// the part that says what the function is: a null name, an empty name, and a
// null callback are all rejected before anything is registered.
//
// **The match is not the address to call.**  It sits inside the function, and
// `reg` is called by `CVarRegistry::registerAll`, not merely inspected.  For a
// while this file handed the match straight to the API, which is a jump past
// the prologue: the skipped moves include `mov r14, rcx` (the name), so the
// insertion path's `mov rcx, r14` hashed whatever the caller had left in r14.
// On build-10 that was zero, and the client faulted in `SStrHashHT` at
// `0x17140B` on the frame that registered the plugin's first CVar -- the
// enter-world crash recorded in
// `enhancements/002 awesome_wotlk/the host tests - Crash on enter world/`.
// The entry is recovered below from the image's exception directory, which is
// the client's own statement about where the function begins; the two
// distances between that entry and these tests are the only ones measured.
constexpr size_t kRegEntrySkewEarlier = 0x1A;  // build-1..16, build-10
constexpr size_t kRegEntrySkewLater   = 0x19;  // build-8, build-9

// The third `je` is where the pattern ends.  What follows is the `mov rdx, rcx`
// that hands the name to the registry lookup, so the `lea` the cross-check
// reads is a few bytes further on; see the window below.
constexpr const char* kRegSig =
    "48 85 C9 0F 84 ?? ?? ?? ?? 80 39 00 0F 84 ?? ?? ?? ?? "
    "4D 85 C9 0F 84 ?? ?? ?? ??";

// Where in `reg` the registry `lea` may sit.  It is not in the pattern because
// it is behind three branches, which would make the pattern carry three
// wildcarded displacements of its own.  Scanning a window instead keeps the
// pattern structural and still reads the address out of the function.
//
// The window is measured, not guessed.  The pattern starts at the first of
// the three tests, so the offsets are from *there* rather than from the entry
// -- which is why the search below is anchored on `reg_tests` and not on the
// recovered entry: in build-6 and in the later releases the `lea` is at
// +0x23 from the tests (kRegEntrySkewEarlier and kRegEntrySkewLater are the
// matching distances back to the entries).  Between the match and
// the `lea` sit the `mov rdx, rcx` that passes the name and one spill, neither
// of which encodes as `48 8D 0D`.  The upper end matters as much as the lower
// one: `reg` names the registry a second time at +0x114 in the later releases,
// and a window that reached it would report the wrong `lea`'s target -- which
// would happen to be the same address here, hiding the mistake until the
// release where the second access was removed.
constexpr size_t kRegRegistrySearchFrom = 0x20;
constexpr size_t kRegRegistrySearchTo   = 0x60;

// `set`: assign a value to a CVar.
//
//   48 89 5C 24 08        mov  [rsp+0x08], rbx
//   48 89 6C 24 10        mov  [rsp+0x10], rbp
//   48 89 74 24 18        mov  [rsp+0x18], rsi
//   57                    push rdi
//   48 83 EC 30           sub  rsp, 0x30
//   41 0F B6 E9           movzx ebp, r9b       ; the fourth bool
//   41 0F B6 F0           movzx esi, r8b       ; the third bool
//   48 8B FA              mov  rdi, rdx        ; the new value
//   48 8B D9              mov  rbx, rcx        ; this
//   45 84 C0              test r8b, r8b        ; "notify"?
//   74 ??                 je   <skip the callback>
//
// The pattern stops at the `je`.  Everything after it is the field access the
// second cross-check reads, and that is deliberately *not* baked into the
// signature: a signature that contains an offset cannot be used to verify that
// offset, because a mismatch is indistinguishable from a mis-derived pattern.
constexpr const char* kSetSig =
    "48 89 5C 24 08 48 89 6C 24 10 48 89 74 24 18 57 48 83 EC 30 "
    "41 0F B6 E9 41 0F B6 F0 48 8B FA 48 8B D9 45 84 C0 74";

// The three field accesses, as byte offsets from the end of the pattern above
// (which ends on the `je`'s opcode, one byte before its displacement).  The
// true addresses in build-6 are 0x6B3E7, 0x6B402 and 0x6B40C for a match at
// 0x6B3C0, and these are those minus 0x6B3E7.
//
//   +0   48 8B 89 C0 00 00 00   mov rcx, [rcx + kUserData]      disp32
//   +27  4C 8B 8B C8 00 00 00   mov r9,  [rbx + kCallbackArg]   disp32
//   +37  48 8B 53 48            mov rdx, [rbx + kValueString]   disp8
//
// Read as whole instructions including their displacements, which is the point:
// comparing the opcode bytes alone would accept an instruction whose *offset*
// had changed, and the offset is the thing being verified.
//
// The two forms are both here on purpose.  `+0xC0` and `+0xC8` fall past the
// signed-byte range a disp8 can reach, so the assembler emits disp32 for them
// and disp8 for `+0x48`, and a reader who assumes one form everywhere gets the
// second instruction wrong by three bytes -- which is exactly what happened when
// these offsets were first written down, and what the analysis scripts
// caught.  Nothing here is inferred from the disassembly's text: `mov r9,
// [rbx+0xc8]` prints identically for both encodings.
constexpr size_t kSetUserDataAt    = 0;
constexpr size_t kSetCallbackArgAt = 27;
constexpr size_t kSetValueStringAt = 37;

// The instructions the three field accesses must be, with their displacements
// left as wildcards.  Wildcarding is what lets the check *read the offset back*
// and report what it found: "the offset moved from 0xC0 to 0x88" is a
// diagnosis, "the bytes differ" is not.
//
// They are named constants rather than literals inside the table below because
// the analysis scripts reads them out of this file -- a verifier that keeps
// its own copy of a signature is one that can disagree with what shipped.
constexpr const char* kUserDataInsn    = "48 8B 89 ?? ?? ?? ??";
constexpr const char* kCallbackArgInsn = "4C 8B 8B ?? ?? ?? ??";
constexpr const char* kValueStringInsn = "48 8B 53 ??";

// A field access to verify: where it sits past the pattern, the instruction as
// it must be encoded, the offset the plugin believes, and what to call it in an
// error message.
struct FieldCheck {
    size_t      at;
    const char* insn;
    size_t      expected;
    const char* name;
};

// --- small helpers ---------------------------------------------------------

// The length in bytes of a compiled signature, so that offsets past the end of
// a pattern are derived from the pattern rather than counted by hand.  Hand
// counting is how the three offsets above were first written down wrong.
size_t PatternLen(const char* sig) {
    pattern::Signature compiled;
    return pattern::Compile(sig, compiled) ? compiled.bytes.size() : 0;
}

// Read a field access at `at`, returning its displacement through `found`.
// False when the instruction is not encoded as `insn` says it must be.
//
// The displacement's width is taken from the pattern rather than restated: each
// of these instructions *ends* with its displacement and nothing else, so the
// trailing wildcards are exactly the operand.  A separate width constant could
// be edited into disagreement with the encoding it describes; this cannot.
bool ReadFieldAccess(const uint8_t* at, const FieldCheck& check,
                     size_t& found) {
    pattern::Signature sig;
    if (!pattern::Compile(check.insn, sig)) {
        return false;
    }
    for (size_t i = 0; i < sig.bytes.size(); ++i) {
        if (sig.mask[i] != 0 && at[i] != sig.bytes[i]) {
            return false;
        }
    }
    size_t width = 0;
    while (width < sig.mask.size() &&
           sig.mask[sig.mask.size() - 1 - width] == 0) {
        ++width;
    }
    if (width == 0 || width > sizeof(found)) {
        return false;
    }
    found = 0;
    memcpy(&found, at + sig.bytes.size() - width, width);
    return true;
}

// The absolute target of a `lea rcx, [rip+disp]` whose opcode is at `fn + at`.
uint8_t* RipLeaTarget(uint8_t* fn, size_t at) {
    return pattern::RipTarget(fn + at, pattern::kRipDispLast);
}

// The first `lea rcx, [rip+disp]` in [from, to) of the function, as an absolute
// address, or null.  Deliberately exact rather than approximate: an
// approximate answer here is a registry address that does not exist.
uint8_t* FindRipLea(uint8_t* fn, size_t from, size_t to) {
    constexpr uint8_t kLeaRcxRip[3] = {0x48, 0x8D, 0x0D};
    for (size_t i = from; i + pattern::kRipInsnLen <= to; ++i) {
        if (memcmp(fn + i, kLeaRcxRip, sizeof kLeaRcxRip) == 0) {
            return RipLeaTarget(fn, i);
        }
    }
    return nullptr;
}

// The one match across the two spellings, or null with `error` set.  The rule
// is the other client-layer modules': the match has to be the *total* across
// the pair, so a release on which both spellings match is refused rather than
// silently choosing one.  `newer` says which spelling won, because the
// cross-check reads different bytes out of each.
uint8_t* UniqueEither(uint8_t* text, size_t size, const char* sig,
                      const char* sig_newer, const char* name,
                      std::string& error, bool* newer) {
    pattern::Signature earlier_sig, newer_sig;
    if (!pattern::Compile(sig, earlier_sig) ||
        !pattern::Compile(sig_newer, newer_sig)) {
        error = std::string("a ") + name + " signature failed to compile "
                "(internal error)";
        return nullptr;
    }
    std::vector<size_t> hits = pattern::Scan(text, size, earlier_sig);
    const std::vector<size_t> newer_hits = pattern::Scan(text, size, newer_sig);
    const bool matched_earlier = !hits.empty() && newer_hits.empty();
    hits.insert(hits.end(), newer_hits.begin(), newer_hits.end());
    if (hits.empty()) {
        error = std::string(name) + " signature not found in either spelling "
                "-- the client layout has changed; re-derive it with "
                "docs/plugins/awesome_wotlk.md";
        return nullptr;
    }
    if (hits.size() > 1) {
        error = "the two " + std::string(name) + " spellings match " +
                std::to_string(hits.size()) + " places in total; refusing to "
                "guess";
        return nullptr;
    }
    *newer = !matched_earlier;
    return text + hits[0];
}

}  // namespace

const Api& Get() { return g_api; }

bool Resolve(std::string& error) {
    uint8_t* text = nullptr;
    size_t   size = 0;
    if (!pattern::CodeSection(text, size)) {
        error = "could not locate the host .text section";
        return false;
    }

    // --- locate the three -------------------------------------------------
    bool get_newer = false;
    uint8_t* get = UniqueEither(text, size, kGetSig, kGetSigNewer, "CVar::get",
                                error, &get_newer);
    if (get == nullptr) {
        return false;
    }
    // The pattern names the argument tests inside the body, not the entry.
    // `reg` is called, so the entry has to be recovered rather than assumed:
    // the image's exception directory names the function containing the match,
    // and the distance back to its beginning must be one of the two prologue
    // lengths measured across `waystone releases/`.  Anything else is refused
    // rather than called -- calling the match itself is the build-10 crash.
    uint8_t* reg_tests = pattern::Unique(text, size, kRegSig, "CVar::reg",
                                         "docs/plugins/awesome_wotlk.md", error);
    if (reg_tests == nullptr) {
        return false;
    }
    image::Extent reg_extent;
    if (!image::FunctionExtent(reg_tests, reg_extent)) {
        wslog::Error("CVar::reg's tests matched at %p, but the image's "
                     "exception directory does not name the function "
                     "containing them; the match is not a callable address "
                     "and is refused",
                     reinterpret_cast<void*>(reg_tests));
        error = "CVar::reg matched outside any function the image describes";
        return false;
    }
    uint8_t* reg = const_cast<uint8_t*>(reg_extent.begin);
    const size_t reg_skew = static_cast<size_t>(reg_tests - reg);
    if (reg_skew != kRegEntrySkewEarlier && reg_skew != kRegEntrySkewLater) {
        wslog::Error("CVar::reg's entry is 0x%zX bytes before the matched "
                     "tests; the measured prologues put it 0x%zX or 0x%zX "
                     "bytes earlier -- refusing to call either address",
                     reg_skew, kRegEntrySkewEarlier, kRegEntrySkewLater);
        error = "CVar::reg's entry is not at either measured prologue "
                "distance";
        return false;
    }
    uint8_t* set = pattern::Unique(text, size, kSetSig, "CVar::set",
                                   "docs/plugins/awesome_wotlk.md", error);
    if (set == nullptr) {
        return false;
    }

    // --- cross-check 1: one registry, named twice -------------------------
    //
    // `get` reaches it through a displacement inside the pattern; `reg` through
    // one found by scanning its body.  Both are `lea rcx, [rip+disp]` feeding
    // the same lookup, and that lookup is what makes the CVar system the CVar
    // system -- so requiring one address is requiring that both functions mean
    // the same container.
    uint8_t* registry_from_get = nullptr;
    if (get_newer) {
        uint8_t* mask = pattern::RipTarget(get + kGetNewerMaskAt,
                                          pattern::kRipDispBeforeImm);
        uint8_t* table = pattern::RipTarget(get + kGetNewerTableAt,
                                            pattern::kRipDispLast);
        if (mask - kGetMaskField != table - kGetTableField) {
            wslog::Error("CVar::get's two registry references disagree: the "
                         "guard implies %p and the table implies %p; refusing",
                         reinterpret_cast<void*>(mask - kGetMaskField),
                         reinterpret_cast<void*>(table - kGetTableField));
            error = "CVar::get names two different registries";
            return false;
        }
        registry_from_get = mask - kGetMaskField;
    } else {
        registry_from_get = RipLeaTarget(get, kGetRegistryLeaAt);
    }
    uint8_t* registry_from_reg =
        FindRipLea(reg_tests, kRegRegistrySearchFrom, kRegRegistrySearchTo);

    if (registry_from_reg == nullptr) {
        wslog::Error("CVar::reg names no registry in the window after its "
                     "argument tests; the function matched the pattern but not "
                     "the shape, so the registry address it would have "
                     "supplied is not trusted");
        error = "CVar::reg does not name the CVar registry";
        return false;
    }
    if (registry_from_get != registry_from_reg) {
        wslog::Error("CVar::get names %p as the registry and CVar::reg names "
                     "%p; refusing both",
                     reinterpret_cast<void*>(registry_from_get),
                     reinterpret_cast<void*>(registry_from_reg));
        error = "CVar::get and CVar::reg name different registries";
        return false;
    }
    wslog::Info("CVar registry at %p (named by both get and reg)",
                reinterpret_cast<void*>(registry_from_get));

    // --- cross-check 2: the field offsets, out of `set`'s body ------------
    //
    // These are the numbers the 32-bit upstream header cannot give, so each
    // one is read from the instruction that uses it and compared with the
    // constant the rest of the plugin reads through.  A mismatch is a refusal:
    // `kValueString` is dereferenced as a `const char*`, and an offset that had
    // moved by four bytes would hand back a pointer into the middle of another
    // field -- which is a crash a long way from its cause.
    // +1: the pattern ends *on* the `je`'s opcode, so the instruction that
    // follows it begins one byte past the end -- the displacement sits between.
    const uint8_t* past_pattern = set + PatternLen(kSetSig) + 1;

    const FieldCheck field_checks[] = {
        {kSetUserDataAt,    kUserDataInsn,    kUserData,    "user_data"},
        {kSetCallbackArgAt, kCallbackArgInsn, kCallbackArg, "callback argument"},
        {kSetValueStringAt, kValueStringInsn, kValueString, "value string"},
    };
    for (const FieldCheck& check : field_checks) {
        size_t found = 0;
        if (!ReadFieldAccess(past_pattern + check.at, check, found)) {
            wslog::Error("CVar::set no longer holds the instruction that reads "
                         "%s; the object layout or the function's shape has "
                         "changed, so the plugin's offset cannot be confirmed",
                         check.name);
            error = std::string("CVar::set does not read ") + check.name +
                    " where it did when the offset was derived";
            return false;
        }
        if (found != check.expected) {
            wslog::Error("CVar::set reads %s at +0x%zX; the plugin derived "
                         "+0x%zX -- refusing to use either",
                         check.name, found, check.expected);
            error = std::string("CVar ") + check.name +
                    " offset disagrees with the derived one";
            return false;
        }
    }
    g_value_reads_ok = true;
    wslog::Info("CVar field offsets confirmed against CVar::set: value string "
                "+0x%zX, user_data +0x%zX, callback argument +0x%zX",
                kValueString, kUserData, kCallbackArg);

    // --- done -------------------------------------------------------------
    g_api.get = reinterpret_cast<decltype(g_api.get)>(get);
    g_api.reg = reinterpret_cast<decltype(g_api.reg)>(reg);
    g_api.set = reinterpret_cast<decltype(g_api.set)>(set);

    wslog::Info("CVar API resolved: get=%p reg=%p set=%p",
                reinterpret_cast<void*>(get), reinterpret_cast<void*>(reg),
                reinterpret_cast<void*>(set));
    return true;
}

// --- reading a value back ---------------------------------------------------

const char* ValueText(void* cvar) {
    if (cvar == nullptr || !g_value_reads_ok) {
        return nullptr;
    }
    // `kValueString` holds a `const char*`, which is what `CVar::set` loads
    // into rdx and hands to the handler as the previous value.  No copy: the
    // pointer is the client's own storage, and the next assignment may free it.
    return *reinterpret_cast<const char**>(static_cast<uint8_t*>(cvar) +
                                           kValueString);
}

int ValueInt(void* cvar, int fallback) {
    const char* text = ValueText(cvar);
    if (text == nullptr || *text == '\0') {
        return fallback;
    }
    // Parsed rather than read from the client's own int slot, and `strtol`
    // rather than upstream's `atoi`: the int slot is only written when a
    // value is assigned as a number, so a CVar that has only ever been set from
    // Config.wtf has text and no int -- and `atoi` cannot tell "not a number"
    // from "zero", which for a volume is a wrong answer rather than a missing
    // one.  See cvar_api.h.
    char* end = nullptr;
    const long value = std::strtol(text, &end, 10);
    return end != text ? static_cast<int>(value) : fallback;
}

float ValueFloat(void* cvar, float fallback) {
    const char* text = ValueText(cvar);
    if (text == nullptr || *text == '\0') {
        return fallback;
    }
    char* end = nullptr;
    const float value = std::strtof(text, &end);
    return end != text ? value : fallback;
}

}  // namespace cvarapi
