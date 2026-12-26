// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// The two signatures, and the relations that make them bindings.
//
// the design notes is where the numbers come from.  This file's shape is the one
// `interact_api.cpp` established and for the same reason: neither function is
// self-identifying, so each is pinned by things one pattern cannot arrange on
// its own -- displacements that have to equal `client_api.h`'s, call counts
// that have to equal upstream body's, and an extent that has to be the
// image's own statement about where the function ends.
//
// The wildcards in `getUnitReaction`'s prologue are the load-bearing ones.
// `client_api.h` says a unit's descriptors hang at +0x160 and the flags field
// sits at descriptor + 0xd4; §9 says the descriptor block is ABI-portable
// across the 32-bit and 64-bit clients.  This is the second place in the plugin
// where those numbers meet the client's own code, and unlike `canAssist` it
// reads them for *both* operands of a two-unit comparison, which is a stronger
// form: four displacements and two immediates, all read, all compared, and two
// of the six pairs are the same number twice.
//
// `canAttack` has nothing to read.  Its signature is a prologue and one vtable
// call, and the derivation is entirely in the body: three active-player reads
// and one object lookup.  The counts are the identity -- and on the later
// release family one of the three reads is outlined into a helper the function
// calls once, so the count is taken one call down as well as in the body.  See
// `CountActivePlayerReads`.
//
// What is deliberately *not* checked is worth writing down, because each was
// considered and rejected:
//
//   * The three call *offsets*.  They are +0x159/+0x174/+0x1df and
//     +0x2b/+0x39/+0xb3 on the earlier releases and +0x26/+0x35 plus an
//     outlined block on the later ones, but they are a fact about one
//     compiler's register allocation and a recompile may move them without
//     changing the function.  The count is the semantic claim; the offsets are
//     logged.
//   * The line-number immediate `objectGet` receives.  0x3024 on build-1 is
//     the shipped line for wowdecomp's pinned line 11840, and the mapping
//     between the two is exactly the thing that drifted when the source was
//     re-derived.  It is a diagnostic, not an identity.
//   * The mask `objectGet` receives.  It is `TYPEMASK_PLAYER` in the source and
//     would be a seventh agreement, but the register that carries it is set
//     several instructions before the call and a recompile may fold it into a
//     different form.  The call's *target* is the object layer's own resolved
//     `objectGet`, which is already the stronger statement.
//   * The vtable slot byte in `canAttack` is required rather than read.  It is
//     0x250 (slot 74, `IsDeadOrGhost`) on every release measured, but no
//     constant in `client_api.h` claims it and nothing in this plugin calls
//     through it, so there is nothing outside the pattern to compare it with.
//     A release that moved it will fail to resolve, which is the direction
//     this plugin refuses in.

#include "client/reaction_api.h"

#include "client/client_api.h"
#include "client/image.h"
#include "detour.h"
#include "log.h"
#include "pattern.h"

#include <windows.h>

#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace reactionapi {
namespace {

Targets g_targets;
bool g_ready = false;

constexpr const char* kTool = "docs/plugins/awesome_wotlk.md";

// --- the signatures ---------------------------------------------------------

// `getUnitReaction`.  The opening 73 bytes, ending where the duel branch
// begins; the rest of the body is calls to functions this plugin does not bind.
//
//   mov    [rsp+0x10], rbx / [rsp+0x18], rbp
//   push   rsi / push rdi / push r14
//   sub    rsp, 0x20
//   mov    rsi, rdx                 ; the unit whose reaction is asked
//   mov    rdi, rcx                 ; `this`, i.e. the player
//   cmp    rdx, rcx
//   je     <return 4>               ; a unit's reaction to itself is neutral
//   mov    rcx, [rcx + 0x160]       ; `this`'s descriptor block
//   test   byte [rcx + 0xd4], 0x8   ; the unit flag
//   je     <skip the controlled block>
//   mov    rax, [rdx + 0x160]       ; the argument's descriptor block
//   test   byte [rax + 0xd4], 0x8
//   je     <skip the controlled block>
//
// The `test byte` is `F6 /0` with a disp32 and an imm8, and both are wildcards.
// The descriptors displacement is wildcarded in both rows and the flags
// displacement in both, so this pattern says "two descriptor reads and two
// flag-bit tests" and leaves the three numbers to `CheckIn`.  The branch
// displacements are wildcards because they are control flow and nothing here
// depends on where the branches go.
constexpr const char* kUnitReactionSig =
    "48 89 5C 24 10 48 89 6C 24 18 56 57 41 56 48 83 EC 20 "
    "48 8B F2 48 8B F9 48 3B D1 0F 84 ?? ?? ?? ?? "
    "48 8B 89 ?? ?? ?? ?? F6 81 ?? ?? ?? ?? ?? 0F 84 ?? ?? ?? ?? "
    "48 8B 82 ?? ?? ?? ?? F6 80 ?? ?? ?? ?? ?? 0F 84 ?? ?? ?? ??";
constexpr size_t kUnitReactionSigLen = 0x49;
constexpr size_t kUnitReactionSelfDescriptorsAt  = 0x24;
constexpr size_t kUnitReactionSelfFlagsAt        = 0x2A;
constexpr size_t kUnitReactionSelfUnitBitAt      = 0x2E;
constexpr size_t kUnitReactionOtherDescriptorsAt = 0x38;
constexpr size_t kUnitReactionOtherFlagsAt       = 0x3E;
constexpr size_t kUnitReactionOtherUnitBitAt     = 0x42;

// `canAttack` -- which is the client's `CanAttackNow`.  See reaction_api.h for
// the naming disagreement; this pattern follows upstream's binding.
//
//   mov    [rsp+0x08], rbx / [rsp+0x10], rbp / [rsp+0x18], rsi
//   push   rdi
//   sub    rsp, 0x20
//   mov    rax, [rcx]               ; `this`'s vtable
//   mov    rbp, rdx                 ; the target
//   mov    rdi, rcx                 ; `this`, the attacker
//   call   qword ptr [rax + 0x250]  ; slot 74 -- IsDeadOrGhost
//   test   al, al
//
// The slot is concrete because there is nothing to compare it against (see the
// file comment).  Everything else this function is identified by is in the
// body, which the signature deliberately stops short of: the three
// active-player calls and the possessed-unit lookup are counted by `CheckIn`.
//
// The later compiler respelled the prologue.  It keeps only the callee-saved
// registers the body uses -- `rsi` and `rdi` -- so the entry saves `rsi` and
// begins with `mov [rsp+0x10], rsi` instead of three saves, and the target
// arrives in `rsi` instead of `rbp`.  Everything from `mov rax, [rcx]` on is
// byte-identical, including the `[rax+0x250]` slot.  Both spellings are written
// out and exactly one must match; the rule is `UniqueEither`.
constexpr const char* kCanAttackSig =
    "48 89 5C 24 08 48 89 6C 24 10 48 89 74 24 18 57 48 83 EC 20 "
    "48 8B 01 48 8B EA 48 8B F9 FF 90 50 02 00 00 84 C0";
constexpr size_t kCanAttackSigLen = 0x25;

constexpr const char* kCanAttackSigNewer =
    "48 89 74 24 10 57 48 83 EC 20 48 8B 01 48 8B F2 48 8B F9 "
    "FF 90 50 02 00 00 84 C0";
constexpr size_t kCanAttackSigNewerLen = 0x1b;

// How many calls to `getPlayerGuid` each body makes.  wowdecomp's `UnitReaction`
// has exactly three: the two `IsActivePlayer` comparisons in the
// controlled-unit block (lines 2976 and 2980 of the pinned tree) and the third
// in the playerless branch (2996).  `CanAttackNow` has three as well --
// `ClntObjMgrGetActivePlayer()` at line 11836 and the two `ClntObjMgrObjectPtr`
// argument builds inlined around it -- and exactly one `objectGet`
// (`ClntObjMgrObjectPtr` itself, line 11840).
constexpr size_t kUnitReactionPlayerGuidCalls = 3;
constexpr size_t kUnitReactionObjectGetCalls  = 0;
constexpr size_t kCanAttackPlayerGuidCalls    = 3;
constexpr size_t kCanAttackObjectGetCalls     = 1;

// --- reading bytes ----------------------------------------------------------

uint32_t ReadU32(const uint8_t* p) {
    uint32_t v = 0;
    std::memcpy(&v, p, sizeof v);
    return v;
}

// A number as lowercase hex, for the refusals.  Same helper, same reason, as
// `interact_api.cpp`'s: a refusal's reader is comparing against a disassembly.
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

// One `the client has X, client_api.h says Y` pair, so a refusal names the
// number that moved rather than the window it was read from.
struct Claim {
    const char* what;
    int64_t got;
    int64_t want;
};

// Every `call rel32` to `target` in [begin, end), as offsets from `begin`.
//
// The same opcode scan `interact_api.cpp` uses, with the same justification:
// the plugin has no decoder, and every use here requires an exact count, so a
// stray 0xE8 inside another instruction's operand would have to encode a
// displacement landing exactly on this function to be counted -- and then the
// count would refuse rather than lie.  `the analysis scripts` checks
// this scan against a real disassembler on every release; the offsets it
// prints are the same numbers capstone reports.
std::vector<size_t> CallOffsets(const uint8_t* begin, const uint8_t* end,
                                const uint8_t* target) {
    std::vector<size_t> out;
    if (begin == nullptr || end == nullptr || target == nullptr) {
        return out;
    }
    for (const uint8_t* p = begin; p + detour::kJmpLen <= end; ++p) {
        if (*p != 0xE8) {
            continue;
        }
        if (detour::RelativeTarget(const_cast<uint8_t*>(p)) == target) {
            out.push_back(static_cast<size_t>(p - begin));
        }
    }
    return out;
}

std::string JoinOffsets(const std::vector<size_t>& offsets) {
    std::string out;
    for (size_t off : offsets) {
        if (!out.empty()) {
            out += "+";
        }
        out += "0x" + Hex(static_cast<int64_t>(off));
    }
    return out.empty() ? "(none)" : out;
}

// --- the active-player reads, in the body and one call down ------------------
//
// `CanAttackNow`'s identity is three reads of the active player.  On the
// earlier spelling all three are `call getPlayerGuid` in its own body.  The
// later compiler outlined one of them -- the descriptor flag test and the GUID
// comparison, the block that asks "is this unit the active player" -- into a
// helper the function calls once; the direct body then has two.
//
// The outlined block is told apart from the possessed-unit lookup it sits
// beside by what it does *not* do: it performs no `objectGet`.  That helper is
// a real object lookup, and counting its player read would make four.  So a
// direct callee that reads the active player and looks up no object is an
// outlined part of this function, and there may be at most one -- a function
// with two such outlines is a shape this check does not read and refuses.
struct OutlinedReads {
    size_t call_offset = 0;          // where the body calls the helper
    const uint8_t* entry = nullptr;  // the helper itself
    std::vector<size_t> offsets;     // its `getPlayerGuid` calls
};

struct PlayerReads {
    std::vector<size_t> direct;      // offsets in the function's own body
    std::vector<OutlinedReads> outlined;

    size_t Total() const {
        size_t n = direct.size();
        for (const OutlinedReads& o : outlined) {
            n += o.offsets.size();
        }
        return n;
    }
};

bool CountActivePlayerReads(BodyLookup body, const uint8_t* begin,
                            const uint8_t* end, const Relations& relations,
                            PlayerReads& out, std::string& error) {
    out = PlayerReads{};
    if (begin == nullptr || end == nullptr) {
        return true;
    }
    out.direct = CallOffsets(begin, end, relations.getPlayerGuid);
    for (const uint8_t* p = begin; p + detour::kJmpLen <= end; ++p) {
        if (*p != 0xE8) {
            continue;
        }
        const uint8_t* target = detour::RelativeTarget(const_cast<uint8_t*>(p));
        if (target == relations.getPlayerGuid ||
            target == relations.objectGet) {
            continue;
        }
        // A leaf has no body to ask about and cannot call `getPlayerGuid`, so
        // skipping it cannot hide an outlined read.
        Body got;
        if (body == nullptr || !body(target, got)) {
            continue;
        }
        const std::vector<size_t> reads =
            CallOffsets(got.begin, got.end, relations.getPlayerGuid);
        const std::vector<size_t> lookups =
            CallOffsets(got.begin, got.end, relations.objectGet);
        if (reads.empty() || !lookups.empty()) {
            continue;
        }
        OutlinedReads o;
        o.call_offset = static_cast<size_t>(p - begin);
        o.entry = target;
        o.offsets = reads;
        out.outlined.push_back(o);
    }
    if (out.outlined.size() > 1) {
        error = "canAttack calls " + std::to_string(out.outlined.size()) +
                " helpers that read the active player and look up no object; "
                "at most one outlined read is a shape this check reads -- "
                "refusing the binding";
        return false;
    }
    return true;
}

// The reads as the log and the refusals spell them: offsets in the function,
// then the outlined block if there is one.
std::string DescribePlayerReads(const PlayerReads& reads) {
    std::string out = JoinOffsets(reads.direct);
    if (!reads.outlined.empty()) {
        const OutlinedReads& o = reads.outlined.front();
        out += " (plus " + JoinOffsets(o.offsets) +
               " inside the outlined block called at +0x" +
               Hex(static_cast<int64_t>(o.call_offset)) + ")";
    }
    return out;
}

// `C3`, and `E9` for the tail jump the later compiler ends one arm with.
constexpr uint8_t kRetOpcode = 0xC3;
constexpr uint8_t kJmpOpcode = 0xE9;

// Ask the caller where the function containing `entry` is, and hold the answer
// to beginning exactly at `entry` and ending on a `ret` -- or, when the caller
// allows it, on an unconditional tail `jmp rel32` into another function.
//
// The length is not inferred here, for the reason `interact_api.cpp`'s
// `BodyOf` gives at length: a scan for a function's end is the one thing this
// technique cannot do.  `Resolve` answers from `.pdata`; the host test answers
// from a table it wrote, including the modes that begin one byte late and end
// one byte early.
//
// `may_tail_call` is for `canAttack`.  CanAttackNow ends by delegating to the
// inner `CanAttack`; the earlier compiler emits that as `call` + `ret`, the
// later one as a tail `jmp` on the arm that delegates, so the `.pdata` extent
// ends at the jump.  The target is put through the same body lookup and has to
// begin exactly there -- a truncated extent would have to end in a well-formed
// `E9` whose displacement names a real function entry to get past this.
bool BodyOf(BodyLookup body, const uint8_t* text, size_t size,
            const uint8_t* entry, const char* what, bool may_tail_call,
            const uint8_t*& end, std::string& error) {
    Body got;
    if (body == nullptr || !body(entry, got)) {
        error = std::string("the caller cannot say where the function "
                            "containing ") + what + " ends, and a byte scan "
                "cannot work it out; an \"exactly\" over a body with no end is "
                "a count over whatever the linker put next -- refusing";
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
    if (got.begin != entry) {
        error = std::string(what) + "'s entry is at +0x" +
                Hex(static_cast<int64_t>(entry - text)) +
                ", but the function containing it begins at +0x" +
                Hex(static_cast<int64_t>(got.begin - text)) +
                "; the pattern matched inside a function that is not the one it "
                "claims, and the counts below would be over the wrong range -- "
                "refusing";
        return false;
    }
    bool ends_well = got.end != got.begin && got.end[-1] == kRetOpcode;
    if (!ends_well && may_tail_call &&
        got.end - got.begin >= static_cast<ptrdiff_t>(detour::kJmpLen) &&
        *(got.end - detour::kJmpLen) == kJmpOpcode) {
        const uint8_t* target = detour::RelativeTarget(
            const_cast<uint8_t*>(got.end - detour::kJmpLen));
        Body callee;
        ends_well = target >= text && target < text + size &&
                    target != entry && body(target, callee) &&
                    callee.begin == target;
    }
    if (!ends_well) {
        error = std::string(what) + "'s body ends at +0x" +
                Hex(static_cast<int64_t>(got.end - text)) + " and its last " +
                (may_tail_call
                     ? "bytes are neither a `ret` nor a tail `jmp` to another "
                       "function"
                     : "byte is not a `ret`") +
                "; the extent this check was handed is not the end of the "
                "function, so the counts below would run into the next one -- "
                "refusing";
        return false;
    }
    end = got.end;
    return true;
}

// The signature lengths are checked against the strings themselves, so an edit
// to one without the other fails at compile time rather than reading an offset
// past the pattern's end -- which is real code and would pass any test.
constexpr size_t TokenCount(const char* sig) {
    size_t n = 0;
    for (const char* p = sig; *p != '\0'; ++p) {
        if (*p != ' ' && (p == sig || p[-1] == ' ')) {
            ++n;
        }
    }
    return n;
}

static_assert(TokenCount(kUnitReactionSig) == kUnitReactionSigLen,
              "kUnitReactionSigLen does not match the signature's text");
static_assert(kUnitReactionSelfDescriptorsAt + 4 <= kUnitReactionSigLen &&
                  kUnitReactionSelfFlagsAt + 4 <= kUnitReactionSigLen &&
                  kUnitReactionSelfUnitBitAt < kUnitReactionSigLen &&
                  kUnitReactionOtherDescriptorsAt + 4 <= kUnitReactionSigLen &&
                  kUnitReactionOtherFlagsAt + 4 <= kUnitReactionSigLen &&
                  kUnitReactionOtherUnitBitAt < kUnitReactionSigLen,
              "every field getUnitReaction is read for has to be inside its "
              "pattern -- an offset past the end reads whatever instruction "
              "comes next, which is real code and would pass any test");
static_assert(TokenCount(kCanAttackSig) == kCanAttackSigLen,
              "kCanAttackSigLen does not match the signature's text");
static_assert(TokenCount(kCanAttackSigNewer) == kCanAttackSigNewerLen,
              "kCanAttackSigNewerLen does not match the signature's text");

}  // namespace

const Targets& Get() { return g_targets; }

bool Ready() { return g_ready; }

// The rule for a function with two compiler spellings, the same one
// `lua_api.cpp`'s `UniqueEither` states: the one match has to be the total
// across the pair.  Falling back from the earlier spelling to the later would
// do two wrong things -- it would accept a release on which both match, which
// means one of them is no longer a signature, and it would never notice the
// earlier pattern starting to match somewhere else once the later one exists.
uint8_t* UniqueEither(uint8_t* text, size_t size, const char* sig,
                      const char* sig_newer, const char* name, bool& newer,
                      std::string& error) {
    pattern::Signature earlier_sig, newer_sig;
    if (!pattern::Compile(sig, earlier_sig) ||
        !pattern::Compile(sig_newer, newer_sig)) {
        error = std::string("a ") + name + " signature failed to compile "
                "(internal error)";
        return nullptr;
    }
    std::vector<size_t> hits = pattern::Scan(text, size, earlier_sig);
    const std::vector<size_t> newer_hits = pattern::Scan(text, size, newer_sig);
    newer = hits.empty() && newer_hits.size() == 1;
    hits.insert(hits.end(), newer_hits.begin(), newer_hits.end());
    if (hits.empty()) {
        error = std::string(name) + " signature not found in either spelling "
                "-- the client layout has changed; re-derive it with " + kTool;
        return nullptr;
    }
    if (hits.size() > 1) {
        error = "the two " + std::string(name) + " spellings match " +
                std::to_string(hits.size()) + " places in total; refusing to "
                "guess";
        return nullptr;
    }
    return text + hits[0];
}

bool CheckIn(uint8_t* text, size_t size, const Relations& relations,
             BodyLookup body, Targets& out, std::string& error) {
    if (text == nullptr || size == 0) {
        error = "there is no .text buffer to scan";
        return false;
    }
    if (relations.objectGet == nullptr || relations.getPlayerGuid == nullptr) {
        error = "the object layer's objectGet and getPlayerGuid are not both "
                "resolved, so the calls that identify these two functions "
                "cannot be counted; reaction_api resolves after client_api, "
                "and this is the earlier failure, not a fault of this binding";
        return false;
    }

    // --- the two matches ----------------------------------------------------
    uint8_t* reaction = pattern::Unique(text, size, kUnitReactionSig,
                                        "getUnitReaction", kTool, error);
    if (reaction == nullptr) {
        return false;
    }
    bool attack_newer = false;
    uint8_t* attack = UniqueEither(
        text, size, kCanAttackSig, kCanAttackSigNewer,
        "canAttack (the client's CanAttackNow)", attack_newer, error);
    if (attack == nullptr) {
        return false;
    }

    // --- getUnitReaction's two descriptor reads -----------------------------
    //
    // Six numbers, checked one at a time.  Four of them are wildcards in the
    // pattern, and all six are compared with `client_api.h`: the descriptors
    // pointer at 0x160 of both units, the flags word at 0xd4 of both
    // descriptor blocks, and the unit bit of both tests.  That both units'
    // numbers agree is implied by both equalling the header's -- a check that
    // compared them with each other would pass a client that had moved both.
    const int64_t self_descriptors =
        ReadU32(reaction + kUnitReactionSelfDescriptorsAt);
    const int64_t other_descriptors =
        ReadU32(reaction + kUnitReactionOtherDescriptorsAt);
    const int64_t self_flags = ReadU32(reaction + kUnitReactionSelfFlagsAt);
    const int64_t other_flags = ReadU32(reaction + kUnitReactionOtherFlagsAt);
    const int64_t self_bit = reaction[kUnitReactionSelfUnitBitAt];
    const int64_t other_bit = reaction[kUnitReactionOtherUnitBitAt];

    const Claim claims[] = {
        {"this unit's descriptors pointer", self_descriptors,
         static_cast<int64_t>(clientapi::kUnitDescriptorsOffset)},
        {"the argument unit's descriptors pointer", other_descriptors,
         static_cast<int64_t>(clientapi::kUnitDescriptorsOffset)},
        {"this unit's flags field", self_flags,
         static_cast<int64_t>(
             clientapi::FieldOffset(clientapi::eUnitFieldFlags))},
        {"the argument unit's flags field", other_flags,
         static_cast<int64_t>(
             clientapi::FieldOffset(clientapi::eUnitFieldFlags))},
        {"this unit's flag test", self_bit,
         static_cast<int64_t>(clientapi::eTypemaskUnit)},
        {"the argument unit's flag test", other_bit,
         static_cast<int64_t>(clientapi::eTypemaskUnit)},
    };
    for (const Claim& c : claims) {
        if (c.got == c.want) {
            continue;
        }
        error = std::string("the client's getUnitReaction reads ") + c.what +
                " at 0x" + Hex(c.got) + ", where client_api.h has it at 0x" +
                Hex(c.want) +
                "; the descriptor block is not laid out the way this plugin "
                "assumes, which makes every offset in that header suspect at "
                "once -- refusing the binding";
        return false;
    }

    // --- the bodies ---------------------------------------------------------
    //
    // Both patterns begin on their prologue, so both matches *are* the entry,
    // unlike the highlight pair.  `.pdata` is still what says where they end:
    // the counts below are over these ranges and nowhere else.  `canAttack`
    // may end on a tail `jmp` into the inner `CanAttack` it delegates to; see
    // `BodyOf` for why that is an end and how it is bounded.
    const uint8_t* reaction_end = nullptr;
    const uint8_t* attack_end = nullptr;
    if (!BodyOf(body, text, size, reaction, "getUnitReaction", false,
                reaction_end, error) ||
        !BodyOf(body, text, size, attack, "canAttack", true, attack_end,
                error)) {
        return false;
    }

    // --- the call counts ----------------------------------------------------
    //
    // The identity.  A `getUnitReaction` that did not read the active player
    // three times would not be wowdecomp's function, whatever its prologue
    // looked like; the same holds for the possessed-unit lookup in
    // `CanAttackNow`.  Both counts are exact, and the offsets are carried only
    // so the refusal (and the log line on success) can say where they were.
    const std::vector<size_t> reaction_pg =
        CallOffsets(reaction, reaction_end, relations.getPlayerGuid);
    const std::vector<size_t> reaction_og =
        CallOffsets(reaction, reaction_end, relations.objectGet);
    PlayerReads attack_reads;
    if (!CountActivePlayerReads(body, attack, attack_end, relations,
                                attack_reads, error)) {
        return false;
    }
    const std::vector<size_t> attack_og =
        CallOffsets(attack, attack_end, relations.objectGet);

    if (reaction_pg.size() != kUnitReactionPlayerGuidCalls) {
        error = "getUnitReaction makes " +
                std::to_string(reaction_pg.size()) +
                " call(s) to getPlayerGuid in its .pdata body (" +
                JoinOffsets(reaction_pg) +
                "), where upstream's UnitReaction reads the active player "
                "exactly three times; the match is not that function -- "
                "refusing the binding";
        return false;
    }
    if (reaction_og.size() != kUnitReactionObjectGetCalls) {
        error = "getUnitReaction makes " +
                std::to_string(reaction_og.size()) +
                " call(s) to objectGet (" + JoinOffsets(reaction_og) +
                "), where upstream's UnitReaction makes none; this is the "
                "shape of CanAttackNow, not of UnitReaction -- refusing the "
                "binding";
        return false;
    }
    if (attack_reads.Total() != kCanAttackPlayerGuidCalls) {
        error = "canAttack makes " +
                std::to_string(attack_reads.Total()) +
                " call(s) to getPlayerGuid in its .pdata body (" +
                DescribePlayerReads(attack_reads) +
                "), where the client's CanAttackNow reads the active player "
                "exactly three times; the match is not that function -- "
                "refusing the binding";
        return false;
    }
    if (attack_og.size() != kCanAttackObjectGetCalls) {
        error = "canAttack makes " + std::to_string(attack_og.size()) +
                " call(s) to objectGet (" + JoinOffsets(attack_og) +
                "), where the client's CanAttackNow makes exactly one -- the "
                "possessed-unit lookup -- and without it the dead-player arm "
                "is not the function upstream binds -- refusing the "
                "binding";
        return false;
    }

    out.getUnitReaction = reaction;
    out.canAttack = attack;
    out.can_attack_newer = attack_newer;
    return true;
}

// `BodyLookup`, answered by the image's own exception directory.  The one thing
// `CheckIn` cannot read out of `.text`, and the only reason it takes a
// callback: "where does this function end" is a claim about the function, and
// the client states it in `.pdata`.
bool BodyFromPdata(const uint8_t* at, Body& out) {
    image::Extent extent;
    if (!image::FunctionExtent(at, extent)) {
        return false;
    }
    out.begin = extent.begin;
    out.end = extent.end;
    return true;
}

bool Resolve(std::string& error) {
    g_targets = Targets{};
    g_ready = false;

    uint8_t* text = nullptr;
    size_t size = 0;
    if (!pattern::CodeSection(text, size)) {
        error = "could not locate the host .text section";
        return false;
    }

    // The object layer's two functions are the outside witnesses the call
    // counts are taken against.  `clientapi::Resolve` runs first in bridge.cpp;
    // if it did not, there is nothing here to count and the refusal says so
    // rather than blaming these patterns.
    const clientapi::Api& client = clientapi::Get();
    Relations relations;
    relations.objectGet =
        reinterpret_cast<const uint8_t*>(client.objectGet);
    relations.getPlayerGuid =
        reinterpret_cast<const uint8_t*>(client.getPlayerGuid);

    Targets t;
    if (!CheckIn(text, size, relations, BodyFromPdata, t, error)) {
        return false;
    }

    g_targets = t;
    g_ready = true;

    // Asked a second time, only for the line below: `CheckIn` has already made
    // both calls and refused if either answer was not a body.  The sizes and
    // the call offsets are worth recording because they are the ranges and
    // positions every "exactly" in this file was counted over -- a release
    // whose functions grew or moved a call is a release whose counts mean
    // something else, and nothing else in the log would say so.
    Body reaction_body;
    Body attack_body;
    const bool have_bodies =
        BodyFromPdata(t.getUnitReaction, reaction_body) &&
        BodyFromPdata(t.canAttack, attack_body);
    if (have_bodies) {
        const std::vector<size_t> reaction_pg = CallOffsets(
            reaction_body.begin, reaction_body.end, relations.getPlayerGuid);
        // The same count `CheckIn` made, so the line says where the third read
        // lives on a release whose compiler outlined it.  It cannot fail here:
        // `CheckIn` has already run the identical call over these bodies.
        PlayerReads attack_reads;
        std::string reads_error;
        if (!CountActivePlayerReads(BodyFromPdata, attack_body.begin,
                                    attack_body.end, relations, attack_reads,
                                    reads_error)) {
            attack_reads = PlayerReads{};
            attack_reads.direct = CallOffsets(attack_body.begin,
                                              attack_body.end,
                                              relations.getPlayerGuid);
        }
        const std::vector<size_t> attack_og = CallOffsets(
            attack_body.begin, attack_body.end, relations.objectGet);
        wslog::Info(
            "reactionapi: getUnitReaction %p, canAttack %p (%s spelling); "
            "bodies +0x%llx and +0x%llx (.pdata); getPlayerGuid calls at %s "
            "and %s; objectGet at %s",
            static_cast<void*>(t.getUnitReaction),
            static_cast<void*>(t.canAttack),
            t.can_attack_newer ? "later" : "earlier",
            static_cast<unsigned long long>(reaction_body.end -
                                            reaction_body.begin),
            static_cast<unsigned long long>(attack_body.end -
                                            attack_body.begin),
            JoinOffsets(reaction_pg).c_str(),
            DescribePlayerReads(attack_reads).c_str(),
            JoinOffsets(attack_og).c_str());
    } else {
        wslog::Info("reactionapi: getUnitReaction %p, canAttack %p",
                    static_cast<void*>(t.getUnitReaction),
                    static_cast<void*>(t.canAttack));
    }
    return true;
}

// --- calling them -----------------------------------------------------------
//
// Two casts and two calls.  The return types are claims that had to be made
// somewhere: `int32_t` is wowdecomp's declaration and upstream's enum is
// backed by an int; `bool` is upstream's `AW_HOOK` and the client's
// own `test al, al` on the virtual call's result.  A generic `Call<Fn>` would
// erase both and take the reasoning with it.

int32_t GetUnitReaction(void* self, void* target) {
    if (!g_ready || self == nullptr || target == nullptr) {
        return 0;
    }
    return reinterpret_cast<int32_t (*)(void*, void*)>(
        g_targets.getUnitReaction)(self, target);
}

bool CanAttack(void* self, void* target) {
    if (!g_ready || self == nullptr || target == nullptr) {
        return false;
    }
    return reinterpret_cast<bool (*)(void*, void*)>(g_targets.canAttack)(
        self, target);
}

bool IsFriendly(void* unit) {
    if (!g_ready || unit == nullptr) {
        return false;
    }
    const clientapi::Api& api = clientapi::Get();
    if (api.objectGet == nullptr) {
        return false;
    }
    // Upstream's default argument: `object_mgr::get<CGUnit_C>(
    // object_mgr::getPlayerGuid(), eTypemaskPlayer)`.  Zero is not a GUID any
    // object has, so the guard is both "no manager" and "no player".
    const guid_t player_guid = clientapi::GetPlayerGuid();
    if (player_guid == 0) {
        return false;
    }
    void* player =
        api.objectGet(player_guid, clientapi::eTypemaskPlayer, __FILE__,
                      __LINE__);
    if (player == nullptr) {
        return false;
    }
    return IsFriendlyReaction(GetUnitReaction(player, unit),
                              [&] { return CanAttack(player, unit); });
}

}  // namespace reactionapi
