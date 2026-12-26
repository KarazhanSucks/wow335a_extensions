// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// Finding the client's event system in the image.  See framescript_api.h for
// what the checks prove and why they are the whole argument.
//
// All three functions are short and share one shape: test the "events are live"
// flag, load the array's data pointer from a global, index it by the id, test
// the slot.  That shape is the signature, and it is also the thing being
// verified -- which is why the checks below compare the *addresses the three
// functions name* rather than trusting any one pattern to have landed right.
//
// The later releases keep the container and move the reaching.  The count and
// the data pointer are no longer read inline; each entry point passes the
// container to a leaf helper -- `mov eax, [rcx+4]` for the count, `mov rax,
// [rcx+8]` plus a scaled index for the slot -- and `fillEvents` passes it to a
// resize helper that compares the requested count with `[rcx+4]`.  So the three
// now name the container itself rather than its members, and the layout claims
// that used to be inline instructions are the helper bodies.  The signatures
// and the checks below carry both spellings; a release speaks exactly one, and
// `fillEvents`'s head decides which.  See "the later spelling" below.

#include "client/framescript_api.h"

#include "log.h"
#include "pattern.h"

#include <cstdint>
#include <cstring>
#include <string>

namespace framescriptapi {
namespace {

Api g_api;

// --- the signatures --------------------------------------------------------
//
// Where a pattern can end on the displacement of a RIP-relative access it does,
// and the target is then computed from the pattern's own length rather than
// from an offset counted by hand -- see pattern::RipTargetPastSignature.  Only
// `fillEvents` below is built that way.  `fireEvent` and `signalEvent` end on
// the `cmp` that tests the events-live flag, and that instruction's *immediate*
// comes after its displacement, so there is nothing at the pattern's end to
// read and those two reach their accesses by explicit offset instead.  The
// asymmetry is the honest one: it is a fact about the instructions, not a
// preference.

// `fillEvents`: build the event table from a name list.
//
//   40 57                 push  rdi
//   41 56                 push  r14
//   48 83 EC 28           sub   rsp, 0x28
//   4C 8B F1              mov   r14, rcx        ; the name list
//   8B FA                 mov   edi, edx        ; the count
//   48 8D 0D ?? ?? ?? ??  lea   rcx, [rip+disp] ; the array object
//   E8 ?? ?? ?? ??        call  <resize>
//   85 FF                 test  edi, edi
//   0F 84 ?? ?? ?? ??     je    <done>
//
// The pattern stops at the `lea`, which is the first thing in the function that
// names anything -- the five instructions before it are a prologue and two
// register moves, and a pattern that stopped earlier would be four bytes of
// push and a `sub` away from matching every function in the image.
constexpr const char* kFillEventsSig =
    "40 57 41 56 48 83 EC 28 4C 8B F1 8B FA 48 8D 0D ?? ?? ?? ??";

// Where the array's *data pointer* is loaded further down the same function.
// Measured from the entry, not from the pattern: this is a place to look, and
// what is found there is compared against an address derived independently from
// `fireEvent`.  A drift therefore reports a disagreement rather than computing
// a wrong address, which is the difference between a check and a guess.
//
//   48 8B 05 ?? ?? ?? ??  mov  rax, [rip+disp]  ; the array's data
//   48 89 0C 03           mov  [rbx+rax], rcx   ; data[index] = the event
constexpr size_t kFillDataLoadAt = 0x88;

// `fireEvent`: format a payload and dispatch to every listener.
//
//   40 53                 push  rbx
//   55                    push  rbp
//   41 56                 push  r14
//   48 83 EC 20           sub   rsp, 0x20
//   83 3D ?? ?? ?? ?? 00  cmp   dword [rip+disp], 0  ; events live?
//   49 8B D8              mov   rbx, r8              ; the va_list
//   4C 8B F2              mov   r14, rdx            ; the format
//   8B E9                 mov   ebp, ecx            ; the id
//   0F 84 ?? ?? ?? ??     je    <return>
//   48 8B 05 ?? ?? ?? ??  mov   rax, [rip+disp]     ; the array's data
//   48 8B 14 E8           mov   rdx, [rax + rbp*8]  ; data[id]
//
// The pattern ends on the `cmp`'s immediate, one byte past its displacement --
// which is why both the flag and the data pointer below are reached by explicit
// offset rather than from the pattern's end.
constexpr const char* kFireEventSig =
    "40 53 55 41 56 48 83 EC 20 83 3D ?? ?? ?? ?? 00";

// `signalEvent`: dispatch an already-built Lua stack.
//
//   41 56                 push  r14
//   41 57                 push  r15
//   48 83 EC 48           sub   rsp, 0x48
//   83 3D ?? ?? ?? ?? 00  cmp   dword [rip+disp], 0  ; events live?
//   45 8B F0              mov   r14d, r8d           ; the argument count
//   4C 8B FA              mov   r15, rdx            ; the lua_State
//   0F 84 ?? ?? ?? ??     je    <return>
//   48 8B 05 ?? ?? ?? ??  mov   rax, [rip+disp]     ; the array's data
//
// Note `45 8B F0` rather than `4C 8B F0`: it is a 32-bit move into the low half
// of r14, which is what tells this apart from a pointer store.  Two bytes of
// difference, and the disassembly prints both as `mov r14d, r8d` and
// `mov r14, r8` -- close enough to be worth pinning in the pattern rather than
// reading off a listing.
constexpr const char* kSignalEventSig =
    "41 56 41 57 48 83 EC 48 83 3D ?? ?? ?? ?? 00 45 8B F0 4C 8B FA "
    "0F 84 ?? ?? ?? ??";

// The offsets of the RIP-relative accesses the patterns do not reach, as byte
// offsets from each function's entry.  These are "where the opcode sits", never
// where the displacement sits -- a distinction that is not pedantry, as the
// comment below on the two forms explains.
constexpr size_t kFireFlagCmpAt  = 9;
constexpr size_t kFireDataLoadAt = 30;

constexpr size_t kSignalFlagCmpAt  = 8;
constexpr size_t kSignalDataLoadAt = 27;

// The event system is the second place in this plugin that reads a RIP-relative
// operand, and it is the place that has *both* forms side by side: the data
// pointer is loaded with `48 8B 05 disp32`, the live flag is tested with
// `83 3D disp32 imm8`.  Those two put their displacements at different offsets,
// the disassembly prints them identically, and assuming one offset for both is
// how this file first computed the flag's address as 0xAC18F when it lives at
// 0x9615AC.  See pattern::kRipDispLast / pattern::kRipDispBeforeImm for the
// forms and the arithmetic; the values are read from there rather than restated
// so that this file cannot be the one that has it wrong.

// How many bytes the id is scaled by when the array is indexed.  Checked as
// exact instruction bytes in two functions rather than restated as a number,
// because the encoding *is* the claim: `48 8B 14 E8` is `mov rdx,
// [rax+rbp*8]`, and the `E8` is the SIB byte that carries the scale.
constexpr size_t kFireIndexAt   = 37;
constexpr const char* kFireIndexInsn   = "48 8B 14 E8";
constexpr size_t kSignalIndexAt = 41;
constexpr const char* kSignalIndexInsn = "4C 8B 2C C8";

// --- the later spelling -----------------------------------------------------
//
// The later releases keep the same three entry points and the same container,
// and change only how the container is reached: the dispatchers no longer test
// the count and load the data pointer themselves.  Each passes the container
// to two small leaf helpers, and `fillEvents` hands the same container to a
// third.  All three then name the container rather than its members, which is
// why every pattern below ends on that `lea` -- and the identity check is the
// same three-way agreement as before, moved one level up.
//
//   fillEvents   ...  48 8B F9 8B EA       mov rdi,rcx; mov ebp,edx
//                     48 8D 0D ?? ?? ?? ??  lea rcx,[container]
//   fireEvent    ...  48 8D 0D ?? ?? ?? ??  lea rcx,[container]
//                     4C 8B F2 E8          mov r14,rdx; call <count accessor>
//   signalEvent  ...  48 8D 0D ?? ?? ?? ??  lea rcx,[container]
//                     4C 8B E2 E8          mov r12,rdx; call <count accessor>
//
// The heads below the `lea` are the same argument moves the earlier
// signatures pinned, under different register allocation: `mov rdi, rcx;
// mov ebp, edx` where the earlier release had `mov r14, rcx; mov edi, edx`,
// and so on.  What is not different is the container, the helpers, or the
// layout -- see the helper bodies further down.
constexpr const char* kFillEventsSigNew =
    "48 89 5C 24 10 48 89 6C 24 18 48 89 7C 24 20 41 56 48 83 EC 20 "
    "48 8B F9 8B EA 48 8D 0D ?? ?? ?? ??";
constexpr const char* kFireEventSigNew =
    "40 55 41 54 41 56 48 83 EC 30 44 8B E1 49 8B E8 "
    "48 8D 0D ?? ?? ?? ??";
constexpr const char* kSignalEventSigNew =
    "40 53 41 54 41 56 48 83 EC 40 8B D9 45 8B F0 "
    "48 8D 0D ?? ?? ?? ??";

// The three `call` sites, as opcode offsets from each function's match.  Each
// is `E8 rel32`, and the checks compare the *targets* rather than the call
// bytes, so these offsets only have to be right for the target to be read from
// the right place -- they are not themselves the claim.
constexpr size_t kFireCountCallAt   = 0x1A;
constexpr size_t kFireIndexCallAt   = 0x36;
constexpr size_t kSignalCountCallAt = 0x19;
constexpr size_t kSignalIndexCallAt = 0x34;
constexpr size_t kFillResizeCallAt  = 0x21;

// The helpers, by body.  These are the layout claims the earlier spelling made
// inline, and each is one instruction:
//
//   8B 41 04              mov  eax, [rcx+4]       the count
//   48 8B 41 08           mov  rax, [rcx+8]       the data pointer
//   8B D2                 mov  edx, edx           the id, zero-extended
//   48 8D 04 D0           lea  rax, [rax+rdx*8]   the slot
//
// So the count is at +4 and the data pointer at +8 in both spellings, and an
// id is still a scaled index.  This is exactly the pair of facts the earlier
// spelling's `kArrayDataOffset` and index instructions establish, and the
// checks below treat it the same way: an encoding, not a restated number.
constexpr const char* kCountAccessorBody = "8B 41 04 C3";
constexpr const char* kIndexHelperBody =
    "48 8B 41 08 8B D2 48 8D 04 D0 C3";

// The resize helper is checked by the one instruction that ties it to the same
// count rather than by its prologue: `3B 51 04` is `cmp edx, [rcx+4]`, the
// requested count against the object's own.  The prologue is register
// allocation and is deliberately not pinned; the compare is the claim.
constexpr const char* kResizeCountCmp = "3B 51 04";
constexpr size_t kResizeProbe = 0x20;

// One pointer, is the whole claim -- in the earlier spelling, where the
// dispatchers load the data pointer directly and only `fillEvents` names the
// container.  A function that names the container's own address and a function
// that loads the data pointer out of it name addresses this far apart.  (The
// later spelling does not use this number: all three functions name the
// container, and the +8 is read out of the index helper's body instead.)
//
// Deliberately *not* "the data pointer is the container's first member".  The
// events-live flag sits four bytes below the data pointer, which is inside
// these eight, so there is at least one member in front of it.  That the
// container's layout is otherwise unknown is fine -- nothing here reads a
// member by hand, and the client's own resize and dispatch do all the
// touching.  Leaving the false version of this comment in place is what a
// later reader would have built on.
//
// Spelled as a number rather than `sizeof(void*)` so that
// the analysis scripts can read it; the tool checks the image really is
// PE32+ before relying on it, so the number and the pointer width cannot
// silently stop agreeing.
constexpr size_t kArrayDataOffset = 8;

// --- small helpers ---------------------------------------------------------

// The target of a RIP-relative access whose opcode sits at `fn + at`, with
// `disp_at` saying where inside that instruction the displacement sits.
uint8_t* RipTarget(uint8_t* fn, size_t at, size_t disp_at) {
    return pattern::RipTarget(fn + at, disp_at);
}

// The target of the `call rel32` whose opcode sits at `fn + at`, or null when
// there is no call there.
//
// The null is the point.  The later spelling's checks read the *body* of what
// each call reaches, and an offset that drifted by a byte would otherwise
// produce a plausible address inside some other function and a report about
// the wrong thing.  `E8` is the whole test: the one encoding a direct call has.
uint8_t* CallTarget(uint8_t* fn, size_t at) {
    uint8_t* opcode = fn + at;
    if (*opcode != 0xE8) {
        return nullptr;
    }
    int32_t rel;
    memcpy(&rel, opcode + 1, sizeof rel);
    return opcode + 5 + rel;
}

size_t PatternLen(const char* sig) {
    pattern::Signature compiled;
    return pattern::Compile(sig, compiled) ? compiled.bytes.size() : 0;
}

bool MatchesAt(const uint8_t* at, const char* insn) {
    pattern::Signature sig;
    if (!pattern::Compile(insn, sig)) {
        return false;
    }
    for (size_t i = 0; i < sig.bytes.size(); ++i) {
        if (sig.mask[i] != 0 && at[i] != sig.bytes[i]) {
            return false;
        }
    }
    return true;
}

// True if `insn` occurs in the `span` bytes starting at `at`.  Only the resize
// helper uses this: the compare that ties it to the container's count is one
// instruction inside an otherwise unconstrained prologue, and pinning the
// prologue would be a claim about the compiler rather than about the code.
bool Contains(uint8_t* at, size_t span, const char* insn) {
    for (size_t i = 0; i < span; ++i) {
        if (MatchesAt(at + i, insn)) {
            return true;
        }
    }
    return false;
}

std::string BytesAt(const uint8_t* at, size_t n) {
    static const char* kHex = "0123456789ABCDEF";
    std::string out;
    out.reserve(n * 3);
    for (size_t i = 0; i < n; ++i) {
        if (i != 0) {
            out.push_back(' ');
        }
        out.push_back(kHex[at[i] >> 4]);
        out.push_back(kHex[at[i] & 0xF]);
    }
    return out;
}

}  // namespace

const Api& Get() { return g_api; }

namespace {

// The earlier spelling: three functions, the dispatchers reaching through the
// container's members themselves.
bool ResolveEarly(uint8_t* text, size_t size, std::string& error) {
    // --- locate the three -------------------------------------------------
    //
    // One at a time rather than collected into a table: pattern::Unique writes
    // its reason into `error`, and a table would leave the message describing
    // whichever of several failures happened to be evaluated last.
    uint8_t* fill_events = pattern::Unique(text, size, kFillEventsSig,
                                           "fillEvents",
                                           "docs/plugins/awesome_wotlk.md", error);
    if (fill_events == nullptr) {
        return false;
    }
    uint8_t* fire_event = pattern::Unique(text, size, kFireEventSig,
                                          "fireEvent",
                                          "docs/plugins/awesome_wotlk.md", error);
    if (fire_event == nullptr) {
        return false;
    }
    uint8_t* signal_event = pattern::Unique(text, size, kSignalEventSig,
                                            "signalEvent",
                                            "docs/plugins/awesome_wotlk.md", error);
    if (signal_event == nullptr) {
        return false;
    }

    // --- cross-check 1: one flag, one array, named by two strangers --------
    //
    // `fireEvent` and `signalEvent` are different functions doing different
    // work -- one formats text, the other forwards a Lua stack -- and neither
    // refers to the other.  Each independently names the "events are live" flag
    // and the array's data pointer.  Agreement is therefore two witnesses to
    // one array, which is the claim the whole design rests on: an id means the
    // same thing at registration and at fire time.
    uint8_t* fire_flag =
        RipTarget(fire_event, kFireFlagCmpAt, pattern::kRipDispBeforeImm);
    uint8_t* fire_data =
        RipTarget(fire_event, kFireDataLoadAt, pattern::kRipDispLast);
    uint8_t* sig_flag =
        RipTarget(signal_event, kSignalFlagCmpAt, pattern::kRipDispBeforeImm);
    uint8_t* sig_data =
        RipTarget(signal_event, kSignalDataLoadAt, pattern::kRipDispLast);

    if (fire_flag != sig_flag) {
        wslog::Error("fireEvent watches the events-live flag at %p, "
                     "signalEvent watches %p; the two disagree about whether "
                     "the event system exists, so neither is trusted",
                     reinterpret_cast<void*>(fire_flag),
                     reinterpret_cast<void*>(sig_flag));
        error = "fireEvent and signalEvent name different event-system flags";
        return false;
    }
    if (fire_data != sig_data) {
        wslog::Error("fireEvent indexes the array at %p, signalEvent at %p; "
                     "an event id would mean different events depending on "
                     "which entry point fired it",
                     reinterpret_cast<void*>(fire_data),
                     reinterpret_cast<void*>(sig_data));
        error = "fireEvent and signalEvent name different event arrays";
        return false;
    }

    // --- cross-check 2: fillEvents names the same array, one member down ---
    //
    // This is the check with the most content.  `fillEvents` is the only way to
    // *add* an event, so if it were building a different table the plugin could
    // register names that nothing would ever fire.  It reaches the array
    // through the growable-array object rather than through the data pointer,
    // and the two are exactly one pointer apart -- so this ties a third,
    // equally unrelated function to the same container, and it does it through
    // a *layout* claim rather than an address claim.
    uint8_t* fill_data =
        RipTarget(fill_events, kFillDataLoadAt, pattern::kRipDispLast);
    uint8_t* fill_obj =
        pattern::RipTargetPastSignature(fill_events, PatternLen(kFillEventsSig));

    if (fill_data != fire_data) {
        wslog::Error("fillEvents fills the array at %p; fireEvent dispatches "
                     "from %p -- events registered through one would never be "
                     "seen by the other",
                     reinterpret_cast<void*>(fill_data),
                     reinterpret_cast<void*>(fire_data));
        error = "fillEvents and fireEvent name different event arrays";
        return false;
    }
    if (fill_obj != static_cast<uint8_t*>(fill_data) - kArrayDataOffset) {
        wslog::Error("fillEvents names %p, which is not one pointer below the "
                     "array data at %p; the growable array no longer begins "
                     "with its data pointer, so the two are not the same object",
                     reinterpret_cast<void*>(fill_obj),
                     reinterpret_cast<void*>(fill_data));
        error = "fillEvents does not name the event array's own object";
        return false;
    }

    // --- cross-check 3: an id is an index ---------------------------------
    //
    // The scaling instruction is checked as exact bytes in both dispatching
    // functions.  This is the claim that makes a position in a name list into a
    // stable id: if the stride were ever anything but eight, every id would
    // address a different event than the one it was assigned, and the failure
    // would look like events arriving with the wrong payload rather than like a
    // layout change.
    struct {
        uint8_t* fn;
        size_t at;
        const char* insn;
        const char* name;
    } index_checks[] = {
        {fire_event,   kFireIndexAt,   kFireIndexInsn,   "fireEvent"},
        {signal_event, kSignalIndexAt, kSignalIndexInsn, "signalEvent"},
    };
    for (const auto& check : index_checks) {
        uint8_t* fn = check.fn;
        if (!MatchesAt(fn + check.at, check.insn)) {
            wslog::Error("%s indexes the event array with %s where %s was "
                         "derived; an event id is no longer a scaled index, so "
                         "the plugin's ids would address the wrong events",
                         check.name, BytesAt(fn + check.at, 4).c_str(),
                         check.insn);
            error = std::string(check.name) +
                    " no longer indexes the event array by id";
            return false;
        }
    }

    // --- done -------------------------------------------------------------
    g_api.fill_events  = reinterpret_cast<decltype(g_api.fill_events)>(fill_events);
    g_api.fire_event   = reinterpret_cast<decltype(g_api.fire_event)>(fire_event);
    g_api.signal_event = reinterpret_cast<decltype(g_api.signal_event)>(signal_event);

    // The two globals are reported rather than kept: nothing calls them, and an
    // unused address in a struct is one more thing a later reader has to decide
    // whether to trust.  What matters is that all three functions agreed on
    // them, which has already been established above.
    wslog::Info("event system resolved: fillEvents=%p fireEvent=%p "
                "signalEvent=%p, array at %p (live flag %p)",
                reinterpret_cast<void*>(fill_events),
                reinterpret_cast<void*>(fire_event),
                reinterpret_cast<void*>(signal_event),
                reinterpret_cast<void*>(fire_data),
                reinterpret_cast<void*>(fire_flag));
    wslog::Info("event array object at %p; ids are indexes into the pointer "
                "array at %p",
                reinterpret_cast<void*>(fill_obj),
                reinterpret_cast<void*>(fill_data));
    return true;
}

// The later spelling: the same three entry points, all naming the container,
// the dispatchers reaching it through two shared leaf helpers.
bool ResolveLate(uint8_t* text, size_t size, std::string& error) {
    uint8_t* fill_events = pattern::Unique(text, size, kFillEventsSigNew,
                                           "fillEvents",
                                           "docs/plugins/awesome_wotlk.md", error);
    if (fill_events == nullptr) {
        return false;
    }
    uint8_t* fire_event = pattern::Unique(text, size, kFireEventSigNew,
                                          "fireEvent",
                                          "docs/plugins/awesome_wotlk.md", error);
    if (fire_event == nullptr) {
        return false;
    }
    uint8_t* signal_event = pattern::Unique(text, size, kSignalEventSigNew,
                                            "signalEvent",
                                            "docs/plugins/awesome_wotlk.md", error);
    if (signal_event == nullptr) {
        return false;
    }

    // --- cross-check 1: one container, named by all three ------------------
    //
    // Every pattern above ends on the `lea` that loads the container, so the
    // target is read from the pattern's own tail -- the same construction the
    // earlier spelling used for `fillEvents` alone, applied to all three.  The
    // claim is the same one as before moved up a level: the function that grows
    // the table, the one that formats a payload and the one that forwards a
    // Lua stack must all be talking about the same object, or a name registered
    // through one can never be fired through another.
    uint8_t* fill_obj = pattern::RipTargetPastSignature(
        fill_events, PatternLen(kFillEventsSigNew));
    uint8_t* fire_obj = pattern::RipTargetPastSignature(
        fire_event, PatternLen(kFireEventSigNew));
    uint8_t* sig_obj = pattern::RipTargetPastSignature(
        signal_event, PatternLen(kSignalEventSigNew));

    if (fire_obj != sig_obj) {
        wslog::Error("fireEvent names the event container at %p, signalEvent "
                     "names %p; an id would mean different events depending on "
                     "which entry point fired it",
                     reinterpret_cast<void*>(fire_obj),
                     reinterpret_cast<void*>(sig_obj));
        error = "fireEvent and signalEvent name different event containers";
        return false;
    }
    if (fill_obj != fire_obj) {
        wslog::Error("fillEvents grows the table at %p; fireEvent dispatches "
                     "into %p -- events registered through one would never be "
                     "seen by the other",
                     reinterpret_cast<void*>(fill_obj),
                     reinterpret_cast<void*>(fire_obj));
        error = "fillEvents and fireEvent name different event containers";
        return false;
    }

    // --- cross-check 2: one count, read by the same helper -----------------
    //
    // Each dispatcher asks the container how many events it holds before it
    // touches anything -- the later spelling's replacement for the inline
    // `cmp dword [rip+flag], 0`.  Both must call the same helper, and that
    // helper's body must be the one instruction that makes the address an
    // event container rather than an object that happens to be shared: `mov
    // eax, [rcx+4]`.  Two unrelated functions calling one getter is a second
    // witness to the container; the getter's body is what the container's
    // count member is.
    uint8_t* fire_count = CallTarget(fire_event, kFireCountCallAt);
    uint8_t* sig_count = CallTarget(signal_event, kSignalCountCallAt);
    if (fire_count == nullptr || sig_count == nullptr) {
        wslog::Error("the call expected at fireEvent+%#zx or signalEvent+%#zx "
                     "is not a `call`: the dispatchers no longer test the "
                     "container's count where the pattern says they do",
                     kFireCountCallAt, kSignalCountCallAt);
        error = "the dispatchers no longer test the event count";
        return false;
    }
    if (fire_count != sig_count) {
        wslog::Error("fireEvent tests the count through %p, signalEvent "
                     "through %p; the two disagree about which container is "
                     "live",
                     reinterpret_cast<void*>(fire_count),
                     reinterpret_cast<void*>(sig_count));
        error = "fireEvent and signalEvent read different event counts";
        return false;
    }
    if (!MatchesAt(fire_count, kCountAccessorBody)) {
        wslog::Error("the count helper at %p is %s, not %s; the container's "
                     "count is no longer the dword at +0x4",
                     reinterpret_cast<void*>(fire_count),
                     BytesAt(fire_count, 4).c_str(), kCountAccessorBody);
        error = "the event count helper has changed shape";
        return false;
    }

    // --- cross-check 3: one index helper, still scaled by eight ------------
    //
    // The id-to-slot arithmetic moved out of the dispatchers in this spelling,
    // so the scaling claim moves with it.  Both dispatchers must call one
    // helper, and the helper's body must load the data pointer at +0x8,
    // zero-extend the 32-bit id and add it scaled by eight.  This is the same
    // fact `kFireIndexAt`/`kSignalIndexAt` check in the earlier spelling, read
    // out of one body instead of two.
    uint8_t* fire_index = CallTarget(fire_event, kFireIndexCallAt);
    uint8_t* sig_index = CallTarget(signal_event, kSignalIndexCallAt);
    if (fire_index == nullptr || sig_index == nullptr) {
        wslog::Error("the call expected at fireEvent+%#zx or signalEvent+%#zx "
                     "is not a `call`: the dispatchers no longer index the "
                     "container where the pattern says they do",
                     kFireIndexCallAt, kSignalIndexCallAt);
        error = "the dispatchers no longer index the event array";
        return false;
    }
    if (fire_index != sig_index) {
        wslog::Error("fireEvent indexes through %p, signalEvent through %p; an "
                     "id would address different events depending on which "
                     "entry point fired it",
                     reinterpret_cast<void*>(fire_index),
                     reinterpret_cast<void*>(sig_index));
        error = "fireEvent and signalEvent index through different helpers";
        return false;
    }
    if (!MatchesAt(fire_index, kIndexHelperBody)) {
        wslog::Error("the index helper at %p is %s, not %s; an event id is no "
                     "longer a scaled index into the pointer array at +0x8, so "
                     "the plugin's ids would address the wrong events",
                     reinterpret_cast<void*>(fire_index),
                     BytesAt(fire_index, 11).c_str(), kIndexHelperBody);
        error = "the event index helper has changed shape";
        return false;
    }

    // --- cross-check 4: fillEvents resizes the same container -------------
    //
    // `fillEvents` is the only way to add an event, and it is the third,
    // unrelated caller of the container.  What it does with the object is
    // compare the requested count with the object's own before resizing; that
    // compare is what ties its argument to the count the dispatchers test, and
    // it is checked by its own instruction rather than by the helper's
    // prologue, which is register allocation and nothing more.
    uint8_t* fill_resize = CallTarget(fill_events, kFillResizeCallAt);
    if (fill_resize == nullptr) {
        wslog::Error("the call expected at fillEvents+%#zx is not a `call`: "
                     "fillEvents no longer hands the container to a resize",
                     kFillResizeCallAt);
        error = "fillEvents no longer resizes through a helper";
        return false;
    }
    if (!Contains(fill_resize, kResizeProbe, kResizeCountCmp)) {
        wslog::Error("the resize helper at %p does not compare the requested "
                     "count with the container's own at +0x4; fillEvents may "
                     "be resizing something other than the event table",
                     reinterpret_cast<void*>(fill_resize));
        error = "fillEvents does not resize the event container";
        return false;
    }

    // --- done -------------------------------------------------------------
    g_api.fill_events  = reinterpret_cast<decltype(g_api.fill_events)>(fill_events);
    g_api.fire_event   = reinterpret_cast<decltype(g_api.fire_event)>(fire_event);
    g_api.signal_event = reinterpret_cast<decltype(g_api.signal_event)>(signal_event);

    wslog::Info("event system resolved (container spelling): fillEvents=%p "
                "fireEvent=%p signalEvent=%p, container at %p",
                reinterpret_cast<void*>(fill_events),
                reinterpret_cast<void*>(fire_event),
                reinterpret_cast<void*>(signal_event),
                reinterpret_cast<void*>(fire_obj));
    wslog::Info("the container is the count at +0x4 and the pointer array at "
                "+0x8; both dispatchers share the count helper at %p and the "
                "index helper at %p, and fillEvents resizes through %p",
                reinterpret_cast<void*>(fire_count),
                reinterpret_cast<void*>(fire_index),
                reinterpret_cast<void*>(fill_resize));
    return true;
}

}  // namespace

bool Resolve(std::string& error) {
    uint8_t* text = nullptr;
    size_t   size = 0;
    if (!pattern::CodeSection(text, size)) {
        error = "could not locate the host .text section";
        return false;
    }

    // Which spelling a release speaks is decided by `fillEvents`, not by the
    // dispatchers: its head is the one that differs most between the two, and
    // the two sets are disjoint -- neither spelling's `fillEvents` pattern
    // occurs anywhere in the other's releases.  So if the earlier shape is
    // present, this release speaks the earlier spelling and any failure inside
    // it is the failure to report; trying the later shapes would only bury it
    // under a "fillEvents signature not found".
    pattern::Signature early_fill;
    bool early_spelling = false;
    if (pattern::Compile(kFillEventsSig, early_fill)) {
        early_spelling = !pattern::Scan(text, size, early_fill).empty();
    }

    if (early_spelling) {
        return ResolveEarly(text, size, error);
    }
    if (ResolveLate(text, size, error)) {
        return true;
    }
    return false;
}

// --- the caller-facing shape ------------------------------------------------

void FireV(int id, const char* format, va_list args) {
    const Api& api = Get();
    if (api.fire_event != nullptr) {
        api.fire_event(id, format, args);
    }
}

void Fire(int id, const char* format, ...) {
    va_list args;
    va_start(args, format);
    FireV(id, format, args);
    va_end(args);
}

void Signal(int id, lua_State* state, int nargs) {
    const Api& api = Get();
    if (api.signal_event != nullptr) {
        api.signal_event(id, state, nargs);
    }
}

}  // namespace framescriptapi
