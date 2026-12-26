// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// The six signatures, and the relations that make them bindings.
// the design notes is where the numbers come from; interact_api.h is what row 10
// is allowed to assume.
//
// Two more signatures follow them, in their own section, and they are the
// opposite kind of thing: not functions row 10 calls but functions it has to
// *agree with* about where the client keeps things.  §17 is their measurement,
// and §9's rule is why they exist -- a layout constant transcribed from the
// upstream header is this plugin agreeing with itself, and the only thing that
// can contradict it is the client reading the same field in its own code.
//
// The shape of this file is the shape row 10 forced.  Four of these functions
// are between 13 and 41 bytes of *nothing in particular* -- a forwarder, a
// leaf that squares three differences, two mask flips -- and none of them is
// self-identifying the way objectGet is.  So every one of them is checked by
// something it does not control:
//
//   * an agreement between two independently matched patterns (the interface
//     field the two forwarders share; the mask displacement and the shift base
//     the two highlight flips share),
//   * a caller (canUseNow's one caller, sixteen bytes after a call to canUse;
//     canAssist called from inside the same test),
//   * a slot number that §15 derived from the object layer (8 × 11),
//   * or a number that client_api.h already committed to (the descriptors
//     pointer at 0x160 and the flags field at 0xd4, both read out of
//     canAssist's prologue and required to equal what `UnitField` says).
//
// The last of those is the one worth naming, because it is not a check on this
// file at all: `FieldOffset(eUnitFieldFlags)` is a claim about the *descriptor
// block*, which §9 established is ABI-portable and byte-identical on x86-64.
// canAssist reading `[target + 0x160]` and then `[that + 0xd4]` is the client
// saying so in its own code, and it is the only place in this plugin where two
// modules' numbers meet and have to agree.
//
// What none of these checks is allowed to be is a pattern agreeing with itself.
// A wildcard in a signature is a byte this file *reads* rather than requires,
// and every wildcard here is read and then compared with something outside the
// signature that contains it:
//
//     signature        wildcard                compared with
//     ---------------  ----------------------  --------------------------------
//     canUse           the interface field     canUseNow's, byte for byte
//     canUseNow        the interface field     canUse's
//     canAssist        the descriptors offset  clientapi::kUnitDescriptorsOffset
//     canAssist        the flags offset        FieldOffset(eUnitFieldFlags)
//     distanceToPosSq  the vtable slot byte    8 * clientapi::kSlotGetPosition
//     showHighlight    the shift base          hideHighlight's, and the argument
//     showHighlight    the mask displacement   hideHighlight's
//     hideHighlight    the mask displacement   showHighlight's
//     interactTest     the entry offset        clientapi::kObjectEntryOffset
//     interactTest     the type field          clientapi::eObjectFieldType
//     interactTest     the unit bit            clientapi::eTypemaskUnit
//     interactTest     the descriptors offset  clientapi::kUnitDescriptorsOffset
//     interactTest     the npc flags offset    FieldOffset(eUnitNpcFlags)
//     interactTest     the reach offset        FieldOffset(eUnitFieldCombatreach)
//     interactTest     the addss operand       the `.rdata` float it computes,
//                                              read by `Resolve`, logged against
//                                              `kFriendlyReachAddedDist`
//     subtype          the descriptors offset  clientapi::kUnitDescriptorsOffset
//     subtype          the subtype offset      clientapi::kGameobjectSubtypeOffset
//     subtype          the compared immediate  clientapi::eGameobjectTypeMailbox
//     the pair         the object model slot   8 * clientapi::kSlotGetObjectModel
//     the pair         the colour offset       the two functions' own stores
//     the pair         the dirty flag          the two functions' own stores
//     the pair         where each body begins  the image's exception directory,
//                                              against the entry the pattern
//                                              (or the walk back to a prologue)
//                                              independently found
//     the pair         where each body ends    the same answer, held to ending
//                                              on a `ret`
//
// The two signatures with no wildcard at all -- canUseNow's caller, and this
// file's reading of `hideHighlightType`'s entry from a prologue above its body
// -- are the two that lean entirely on a relation, which is why they are the
// two the host test breaks first.

#include "client/interact_api.h"

#include "client/client_api.h"
#include "client/image.h"
#include "detour.h"
#include "log.h"
#include "pattern.h"

#include <windows.h>

#include <cstdint>
#include <cstring>
#include <string>
#include <utility>
#include <vector>

namespace interactapi {
namespace {

Targets g_targets;
bool g_ready = false;

constexpr const char* kTool = "docs/plugins/awesome_wotlk.md";

// --- the signatures ---------------------------------------------------------

// `canUse`: the gameobject's own usability test, forwarded.
//
//   mov    rcx, [rcx + 0x2e0]    ; the interface object
//   mov    rax, [rcx]            ; its vtable
//   jmp    qword ptr [rax + 0x30]  ; slot 6 -- a tail call, so no frame
//
// Thirteen bytes, and the address it jumps to is *not* what identifies it: slot
// 6 is a number this file cannot check (nothing else in the plugin calls it, and
// §15 found no second handle on it).  What identifies it is that `canUseNow` is
// the same function with a frame and arguments, that both read the same
// interface field, and that the client calls them sixteen bytes apart.
//
// The 32-bit original at 0x0070BA00 does the same three things through
// `[this+0x1a0]` and `[eax+0x18]` -- slot 6 again, 4-byte stride.  The stride
// doubling is the one thing about the translation that is predictable, and it
// is also why the slot here is 0x30 and not 0x18.
constexpr const char* kCanUseSig =
    "48 8B 89 E0 02 00 00 48 8B 01 48 FF 60 30";
constexpr size_t kCanUseSigLen   = 14;
constexpr size_t kCanUseIfaceAt  = 0x03;  // the disp32 of `mov rcx,[rcx+d]`

// `canUseNow`: the same question, with the "right now" arguments.
//
//   sub    rsp, 0x28
//   mov    rcx, [rcx + 0x2e0]    ; the interface object -- the same field
//   xor    r9d, r9d              ; three zeroed argument registers
//   xor    r8d, r8d
//   xor    edx, edx
//   mov    rax, [rcx]
//   call   qword ptr [rax + 0x38]  ; slot 7
//   movzx  eax, al                 ; a bool, widened from the low byte
//   add    rsp, 0x28
//   ret
//
// The three zeroed registers are in the pattern on purpose.  They are what
// makes this `canUseNow` rather than `canUse` with a frame: upstream's
// declaration takes no arguments, so the client's own callers leave whatever
// was in rdx/r8/r9, and this function zeroes all three before forwarding.  That
// is a property of *this* function and not of the idiom.
//
// It is also the leaf the whole file hangs from: it has exactly one caller in
// every release measured, and that caller is a call to `canUse` sixteen bytes
// earlier.  A pattern that matched some other forwarder could not satisfy that.
constexpr const char* kCanUseNowSig =
    "48 83 EC 28 48 8B 89 E0 02 00 00 45 33 C9 45 33 C0 33 D2 48 8B 01 "
    "FF 50 38 0F B6 C0 48 83 C4 28 C3";
constexpr size_t kCanUseNowSigLen     = 33;
constexpr size_t kCanUseNowIfaceAt    = 0x07;  // the same disp32, four bytes later
constexpr size_t kCanUseNowCallerBack = 16;    // `call canUse` sits this far back

// How far from that caller a `call canAssist` may sit.  See below.
constexpr size_t kCanAssistCallerWindow = 0x400;

// `canAssist`: whether `this` may assist `target`, with upstream's third
// argument already in the pattern.
//
//   mov    [rsp+0x08], rbx / [rsp+0x18], rsi
//   push   rdi / sub rsp, 0x20
//   mov    rax, [rdx + 0x160]    ; the *target*'s descriptors  (see the header)
//   mov    rbx, rcx              ; `this`
//   movzx  esi, r8b              ; the third argument, a char, widened
//   mov    rdi, rdx              ; the target
//   mov    ecx, [rax + 0xd4]     ; the target's flags
//   bt     ecx, 0x19             ; bit 25
//   jb     <refuse>
//
// This is the 32-bit 0x007293D0 instruction for instruction -- `fs`-relative
// nothing, no pointer widths in the body, just two descriptor reads and a bit
// test, so the translation changed nothing at all except that `movzx esi, r8b`
// took the place of `movzx esi, byte ptr [esp+...]`.  Both descriptor offsets
// are wildcards here and both are *checked*, which is what turns "these two
// numbers are 0x160 and 0xd4 on all four releases" into "these two numbers are
// what client_api.h says they are, or this binding is refused".
//
// The later compiler saves `rsi` at [rsp+0x10] rather than [rsp+0x18]; that is
// the only byte of the window it moves.  Two prologue spellings, and the rule
// for them is the total across the pair -- `UniqueEither` below.
//
// Two of its callers sit in the two adjacent interaction tests: `+0x3B7638` in
// the 147-byte one at `+0x3B75F0` and `+0x3B7857` in the 843-byte one at
// `+0x3B7690`, which is also where `canUseNow`'s sole caller is (on the two
// build-5/e releases; the same two functions, 147 and 843 bytes, one after
// the other, on all four).  The window below is deliberately loose so that it
// does not have to decide which of the two a match landed in -- and because a
// recompile may move either.  The tighter claim, "the call is inside the same
// `.pdata` function as `canUseNow`'s caller", needs the exception directory
// and is made by the analysis scripts instead.
//
// The looseness is not a convenience.  `canAssist` is the client's general
// "can this unit assist that one" predicate and has 42 call sites in the
// image; the two above are simply the ones that sit inside an interaction
// test, so a count could never be the check.  What the tool checks instead is
// the *enclosing `.pdata` function* of each call, which is a fact about the
// call site rather than about how many other callers there are.
constexpr const char* kCanAssistSig =
    "48 89 5C 24 08 48 89 74 24 18 57 48 83 EC 20 "
    "48 8B 82 ?? ?? ?? ?? 48 8B D9 41 0F B6 F0 48 8B FA "
    "8B 88 ?? ?? ?? ?? 0F BA E1 19";
constexpr size_t kCanAssistSigLen        = 42;
constexpr size_t kCanAssistDescriptorsAt = 0x12;  // the `mov rax,[rdx+d]` disp32
constexpr size_t kCanAssistFlagsAt       = 0x22;  // the `mov ecx,[rax+d]` disp32

// The later compiler saves `rsi` four bytes lower -- at [rsp+0x10] instead of
// [rsp+0x18].  Every other byte of the window is the same, including both
// wildcards, so the two descriptor offsets above are still where they were.
// The rule for the pair is `UniqueEither` below: one match, counted across
// both spellings.
constexpr const char* kCanAssistSigNewer =
    "48 89 5C 24 08 48 89 74 24 10 57 48 83 EC 20 "
    "48 8B 82 ?? ?? ?? ?? 48 8B D9 41 0F B6 F0 48 8B FA "
    "8B 88 ?? ?? ?? ?? 0F BA E1 19";
constexpr size_t kCanAssistSigNewerLen   = 42;

// `getDistanceToPosSq`: the squared distance from the object to a point.
//
// The whole function, 72 bytes, ending on the last `addss`:
//
//   push   rbx / sub rsp, 0x30
//   mov    rax, [rcx]            ; `this`'s vtable
//   mov    rbx, rdx              ; the point
//   lea    rdx, [rsp+0x20]       ; a Vec3f out-parameter
//   call   qword ptr [rax + 0x58]  ; slot 11 -- getPosition
//   movss  xmm1, [rsp+0x28] / movss xmm0, [rsp+0x20] / ...
//   subss  xmm0, [rbx] / subss xmm1, [rbx+8] / subss xmm2, [rbx+4]
//   mulss  xmm0, xmm0 / mulss xmm1, xmm1 / mulss xmm2, xmm2
//   addss  xmm0, xmm1 / addss xmm0, xmm2
//
// Two things are worth writing down.  The first is the slot: 0x58 is `8 * 11`,
// and 11 is `clientapi::kSlotGetPosition`, established from the object layer's
// side in §15 by a derivation that shares no bytes with this pattern.  The
// second is the *result type*.  Upstream declares this function as
// returning `double`, and the x64 client returns a `float` in xmm0: every
// arithmetic instruction in the body is `ss`, and a caller at `.text+0x3CF589`
// compares the result with `comiss` against a value it built with `mulss`.  A
// port that declared it `double` would read a garbage high half.  See
// `DistanceToPosSq` below.
//
// The 32-bit 0x004F61D0 is the same function through slot 0x2c, with `fld`/
// `fsub`/`fmul`/`fadd` in place of the SSE forms -- which is why this one is
// bound by shape rather than by translation.
constexpr const char* kDistanceToPosSqSig =
    "40 53 48 83 EC 30 48 8B 01 48 8B DA 48 8D 54 24 20 FF 50 ?? "
    "F3 0F 10 4C 24 28 F3 0F 10 44 24 20 F3 0F 5C 03 F3 0F 5C 4B 08 "
    "F3 0F 10 54 24 24 F3 0F 5C 53 04 F3 0F 59 C0 F3 0F 59 C9 F3 0F 59 D2 "
    "F3 0F 58 C1 F3 0F 58 C2";
constexpr size_t kDistanceToPosSqSigLen = 72;
constexpr size_t kDistanceSlotAt        = 0x13;  // the modrm byte, after FF 50

// `showHighlightType`: set one bit of the object's highlight mask.
//
//   push   rbx / sub rsp, 0x20
//   mov    rbx, rcx              ; `this`
//   mov    eax, 1
//   lea    ecx, [rdx + 0x18]     ; type + shift
//   shl    eax, cl               ; 1 << (type + shift)
//   mov    rcx, rbx
//   or     dword ptr [rbx + 0x148], eax
//
// The whole function, including the `mov rcx, rbx` that exists only to reload
// the register the `shl` clobbered -- which is the kind of thing that makes a
// pattern survive: it is not a line a compiler would emit for any other
// function by accident.
//
// Both numbers in it are wildcards and both are checked against the function
// below: the mask displacement (0x148) and the shift base (0x18).  The
// upstream writes the same two numbers as `1u << (type + 24)` and a word at
// `highlight_mask_`; the plugin does not assume either, it reads them and
// requires the two functions to agree.
constexpr const char* kShowHighlightSig =
    "40 53 48 83 EC 20 48 8B ?? B8 01 00 00 00 8D 4A ?? D3 E0 48 8B ?? "
    "09 ?? ?? ?? ?? ??";
constexpr size_t kShowHighlightSigLen = 28;
constexpr size_t kShowShiftAt         = 0x10;  // the `8D 4A <shift>` immediate
constexpr size_t kShowMaskAt          = 0x18;  // the `or [reg+d], eax` disp32

// `hideHighlightType`: the same bit, cleared.
//
// This pattern does not match the function's entry.  It matches the four bytes
// of the mask operation itself --
//
//   not    eax                   ; F7 D0
//   and    dword ptr [rdi + 0x148], eax
//
// -- and the entry is recovered by walking back to the prologue.  That is not
// a shortcut, it is the better instrument: above the `not`, the function moves
// `this` out of rcx into whichever register the compiler picked -- `rbx` on
// build-1 (`48 8b d9`), `rdi` on the three later releases (`48 8b f9`) -- and
// build-1 also carries an `xor edi, edi` between the `lea` and the `shl`.  A
// pattern anchored at the entry would have to spell out both differences for a
// release that is otherwise identical.  Below the `and` the function goes on to
// do something with the object's model, which is likewise none of this file's
// business.
//
// FOURTEEN BYTES with three wildcards, and it is checked three ways: the mask
// displacement must equal showHighlightType's, the shift it shifts by must
// equal showHighlightType's, and the entry found above it must be a function
// prologue.  A signature this short is exactly the kind this project refuses to
// trust on its own.
constexpr const char* kHideHighlightSig =
    "F7 D0 21 ?? ?? ?? ?? ?? 48 8B ?? 10";
constexpr size_t kHideHighlightSigLen = 12;
constexpr size_t kHideMaskAt          = 0x04;  // the `and [reg+d], eax` disp32

// The prologue `hideHighlightType` is recovered through: `mov [rsp+8], rbx;
// push rdi; sub rsp, 0x20`.  It is a common prologue and that is fine -- the
// window below is what makes the match meaningful, and the host test breaks
// this check first precisely because it is the weakest one here.
constexpr const char* kHidePrologueSig =
    "48 89 5C 24 08 57 48 83 EC 20";
constexpr size_t kHidePrologueLen  = 10;
constexpr size_t kHideEntryWindow  = 0x40;

// The `lea ecx, [rdx + shift]` both highlight functions build their operand
// with.  `hideHighlightType`'s copy of it sits above the pattern above, so the
// check is a byte search between the entry and the body rather than a pattern
// offset -- and it is the third of the three agreements between the pair.
constexpr uint8_t kLeaShiftOpcode[2] = {0x8D, 0x4A};

// --- row 10's layout constants ----------------------------------------------
//
// The two signatures below are not functions this plugin calls.  They are the
// client reading the fields row 10 has to read, and they are here because every
// other number in this file was *written down* from upstream header and
// these are the only places it can be checked against anything.
//
// That is §9's rule, and it is worth saying why it bites here rather than
// somewhere more obvious.  `static_assert(FieldOffset(eUnitFieldCombatreach) ==
// 0xF0)` is arithmetic on two numbers that both live in this repository: it
// proves the enum and the offset agree with each other and nothing about the
// client.  A wrong offset that is written down consistently passes every
// assertion in client_api.h and then reads a different field's float.  What
// cannot be written down consistently is the client performing the read itself,
// and both of these functions do it with the instructions the plugin will emit.

// The unit arm of the client's own interactable test -- the same function §16
// arranged the six bindings around, matched here at the branch that decides a
// candidate is a unit rather than a gameobject or a corpse.
//
//   mov    rax, [rdi + 0x10]           ; entry_ -- the array's own base
//   mov    ecx, [rax + 0x08]           ; entry_[2], the object's type mask
//   test   cl, 0x08                    ; eTypemaskUnit
//   je     <the gameobject arm>
//   mov    rdx, rdi                    ; the candidate
//   mov    rcx, rsi                    ; the player
//   call   <canAssist>
//   test   al, al
//   je     <refuse>
//   mov    rax, [rdi + 0x160]          ; descriptors_
//   cmp    dword ptr [rax + 0x130], 0  ; npc flags
//   je     <refuse>
//   movss  xmm0, [rax + 0xF0]          ; combat reach
//   addss  xmm0, [rip + d]             ; + friendly_reach_added_dist
//
// Seven wildcards and not one of them is taken on trust.  The two disp8s and
// the two of the three disp32s are compared against `clientapi`'s own numbers,
// the type bit against `eTypemaskUnit`, and the `addss` operand is *followed*:
// the check requires the address it computes to lie outside `.text` and hands
// it to `Resolve`, which reads it.  A load-bearing constant in `.rdata` is not
// something this plugin can afford to have transcribed at a wildcard and never
// looked at.
constexpr const char* kInteractTestSig =
    "48 8B 47 ?? 8B 48 ?? F6 C1 ?? 0F 84 ?? ?? ?? ?? "
    "48 8B D7 48 8B CE E8 ?? ?? ?? ?? 84 C0 74 ?? "
    "48 8B 87 ?? ?? ?? ?? 83 B8 ?? ?? ?? ?? 00 74 ?? "
    "F3 0F 10 80 ?? ?? ?? ?? F3 0F 58 05 ?? ?? ?? ??";
constexpr size_t kInteractTestSigLen         = 63;
constexpr size_t kInteractTestEntryAt        = 0x03;  // `mov rax,[rdi+d]` disp8
constexpr size_t kInteractTestTypeAt         = 0x06;  // `mov ecx,[rax+d]` disp8
constexpr size_t kInteractTestUnitBitAt      = 0x09;  // `test cl, imm8`
constexpr size_t kInteractTestDescriptorsAt  = 0x22;  // `mov rax,[rdi+d]` disp32
constexpr size_t kInteractTestNpcFlagsAt     = 0x28;  // `cmp [rax+d], 0`
constexpr size_t kInteractTestReachAt        = 0x33;  // `movss xmm0,[rax+d]`
constexpr size_t kInteractTestAddssAt        = 0x3B;  // `addss xmm0,[rip+d]`
constexpr size_t kInteractTestAddssLen       = 4;     // the operand, not the insn

// The client's own gameobject usability predicate: the one function in the
// image that reads a gameobject's subtype and answers yes or no about it.
//
//   mov    rax, [rcx + 0x160]          ; descriptors_ -- for a gameobject
//   mov    rbx, rcx
//   movsx  edx, byte ptr [rax + 0x2d]  ; the subtype, a signed byte
//   cmp    dl, 0x13                    ; eGameobjectTypeMailbox
//   jne    <next>
//   mov    al, 1
//   ret
//   cmp    dl, 0x20                    ; eGameobjectTypeBarberChair
//   jne    <the DBC path>
//   xor    al, al
//   ret
//
// Two things make this a check rather than another transcription of a header.
// The first is that `0x160` here is read on a *gameobject*, which is the one
// place in the plugin where `kUnitDescriptorsOffset` is confirmed to be about
// `CGObject_C` rather than about units -- a name that has been wrong since
// class O coined it, and that nothing until now had any reason to test.  The
// second is the two immediates: they are gameobject type ids, and the plugin has
// them as `eGameobjectTypeMailbox` and `eGameobjectTypeBarberChair` from a
// different document.
//
// The pattern stops after the mailbox arm rather than running on to the second
// comparison.  Both of the `jne` displacements are relative and a longer
// pattern is a longer list of things a recompile can move; the second
// comparison is the same byte read by the same function fourteen bytes later,
// so it corroborates the offset without telling the check anything the first
// one did not.  It is asserted in client_api.h instead, where the enum lives.
constexpr const char* kSubtypeSig =
    "40 53 48 83 EC 20 48 8B 81 ?? ?? ?? ?? 48 8B D9 0F BE 50 ?? "
    "80 FA ?? 75 08";
constexpr size_t kSubtypeSigLen         = 25;
constexpr size_t kSubtypeDescriptorsAt  = 0x09;  // `mov rax,[rcx+d]` disp32
constexpr size_t kSubtypeAt             = 0x13;  // `movsx edx, byte [rax+d]`
constexpr size_t kSubtypeCompareAt      = 0x16;  // `cmp dl, imm8`

// The later compiler drops the `push rbx` -- the function no longer saves it --
// and zero-extends the subtype with `movzx` instead of sign-extending it.  The
// pattern is two bytes shorter, so all three read offsets move: the spellings
// do not share these numbers.  The rule for the pair is `UniqueEither`, and
// the offsets follow the spelling that matched.
constexpr const char* kSubtypeSigNewer =
    "48 83 EC 28 48 8B 81 ?? ?? ?? ?? 0F B6 50 ?? 80 FA ?? 75 07";
constexpr size_t kSubtypeSigNewerLen        = 20;
constexpr size_t kSubtypeNewerDescriptorsAt = 0x07;  // `mov rax,[rcx+d]` disp32
constexpr size_t kSubtypeNewerAt            = 0x0E;  // `movzx edx, byte [rax+d]`
constexpr size_t kSubtypeNewerCompareAt     = 0x11;  // `cmp dl, imm8`

// --- the checks' shared pieces ----------------------------------------------

uint32_t ReadU32(const uint8_t* p) {
    uint32_t v = 0;
    std::memcpy(&v, p, sizeof v);
    return v;
}

// A number as lowercase hex, for the refusals.  `std::to_string` on an offset
// prints decimal behind a `0x`, which is the kind of half-truth a refusal
// message cannot afford: the reader is comparing it against a disassembly.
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

// One `the client has X, client_api.h says Y` pair.  A refusal that names only
// the field it read is a refusal that has not said which of the two numbers is
// the wrong one.
struct Claim {
    const char* what;
    int64_t got;
    int64_t want;
};

// Every `call rel32` in [text, text + size) whose target is `target`.
//
// This scans for the opcode byte and not for instructions, which is deliberate
// and safe *here* because the match that matters is a `rel32` landing exactly on
// a function another pattern found: a stray 0xE8 inside some other instruction's
// operand would have to encode a displacement that lands on this same address
// to be counted, and the caller check requires *exactly one* such site.  A real
// disassembler would be the wrong instrument -- it cannot tell code from
// padding, and this plugin has no decoder.
std::vector<uint8_t*> CallSites(uint8_t* text, size_t size, const uint8_t* target) {
    std::vector<uint8_t*> out;
    for (size_t i = 0; i + detour::kJmpLen <= size; ++i) {
        if (text[i] != 0xE8) {
            continue;
        }
        if (detour::RelativeTarget(text + i) == target) {
            out.push_back(text + i);
        }
    }
    return out;
}

// The `lea ecx, [rdx + shift]` at or after `from` and before `to`.
bool LeaShiftBetween(const uint8_t* from, const uint8_t* to, uint8_t shift) {
    for (const uint8_t* p = from; p + 2 < to; ++p) {
        if (p[0] == kLeaShiftOpcode[0] && p[1] == kLeaShiftOpcode[1] &&
            p[2] == shift) {
            return true;
        }
    }
    return false;
}

// --- reading a function body ------------------------------------------------
//
// The four scans below all look for opcode bytes rather than decoding, for the
// reason `CallSites` gives: the plugin has no decoder, and every use requires an
// exact count, so a byte sequence that is not an instruction makes the check
// refuse rather than making it wrong.  Refusing is the direction this file is
// willing to be wrong in.
//
// The bound they are given is the exception: it is not read out of these bytes
// at all, because a scan for the end of a function is the one thing this
// technique cannot do.  See `BodyOf`.

// `C3`.  Nothing in this file looks for it; it is here so that the end the
// caller names can be held to ending on one.
constexpr uint8_t kRetOpcode = 0xC3;

// Ask the caller where the function containing `at` is, and hold the answer to
// what the patterns found.
//
// `entry` is what the patterns independently say the function's first byte is
// -- for `showHighlightType` the match itself, for `hideHighlightType` the
// prologue walked back to above its body -- and an answer that begins anywhere
// else means a pattern matched inside a function that is not the one it claims.
// That is the failure this file exists to refuse, and until now nothing could
// see it: a body with no end has no beginning either.
//
// The `ret` at the last byte is the second half.  An extent that runs past the
// function is the dangerous direction -- the counts below are "exactly one", and
// one over somebody else's code is a count of somebody else's stores -- and a
// function of any size ends on its return.  Measured -- and checked on every
// release this plugin tracks -- both functions end on one, three of the eight
// extents the first four releases give being three ranges each.
bool BodyOf(BodyLookup body, const uint8_t* text, size_t size, const uint8_t* at,
            const uint8_t* entry, const char* what, const uint8_t*& end,
            std::string& error) {
    Body got;
    if (body == nullptr || !body(at, got)) {
        error = std::string("the caller cannot say where the function "
                            "containing ") + what + " ends, and a byte scan "
                "cannot work it out: `C3` is a byte, and " + what +
                " has one inside an instruction's operand.  An \"exactly one\" "
                "over a body with no end is a count over whatever the linker "
                "put next -- refusing";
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
    if (got.end == got.begin || got.end[-1] != kRetOpcode) {
        error = std::string(what) + "'s body ends at +0x" +
                Hex(static_cast<int64_t>(got.end - text)) +
                " and its last byte is not a `ret`; the extent this check was "
                "handed is not the end of the function, so the counts below "
                "would run into the next one -- refusing";
        return false;
    }
    end = got.end;
    return true;
}

// True when `modrm` addresses memory through a base register with a 32-bit
// displacement -- `[reg + disp32]`, and not a SIB form or a RIP-relative one.
// Neither of those is a field of `this`, which is all any of the scans want.
bool IsFieldDisp32(uint8_t modrm) {
    return (modrm >> 6) == 2 && (modrm & 7) != 4 && (modrm & 7) != 5;
}

// Every `call qword ptr [reg + disp32]` is six bytes: `FF`, a modrm, and the
// displacement.
constexpr size_t kSlotCallLen = 6;

// The *one* `call qword ptr [reg + slot]` in [from, to), as the offset of its
// opcode from `from`.
//
// Exactly one, and not "the first": both highlight functions reach
// `getObjectModel` through the same slot, and a body that reached it twice
// would leave this check with two candidate models and nothing to choose
// between them.  A call through memory is `FF /2`, so the second byte is a
// modrm whose reg field is 2.
bool SoleSlotCall(const uint8_t* from, const uint8_t* to, size_t slot,
                  size_t& at) {
    bool found = false;
    for (const uint8_t* p = from; p + kSlotCallLen <= to; ++p) {
        if (p[0] != 0xFF || ((p[1] >> 3) & 7) != 2 || !IsFieldDisp32(p[1])) {
            continue;
        }
        if (ReadU32(p + 2) != slot) {
            continue;
        }
        if (found) {
            return false;
        }
        at = static_cast<size_t>(p - from);
        found = true;
    }
    return found;
}

// Every `movss [reg + disp32], xmm` in [from, to), as displacements.
//
// `F3 0F 11 /r` stores and `F3 0F 10 /r` loads; only the first is wanted.
std::vector<uint32_t> FloatStores(const uint8_t* from, const uint8_t* to) {
    std::vector<uint32_t> out;
    for (const uint8_t* p = from; p + 8 <= to; ++p) {
        if (p[0] != 0xF3 || p[1] != 0x0F || p[2] != 0x11 ||
            !IsFieldDisp32(p[3])) {
            continue;
        }
        out.push_back(ReadU32(p + 4));
    }
    return out;
}

// Every `mov dword ptr [reg + disp32], imm32` in [from, to), as
// (displacement, immediate) -- `C7 /0 id`.
std::vector<std::pair<uint32_t, uint32_t>> DwordStores(const uint8_t* from,
                                                       const uint8_t* to) {
    std::vector<std::pair<uint32_t, uint32_t>> out;
    for (const uint8_t* p = from; p + 10 <= to; ++p) {
        if (p[0] != 0xC7 || ((p[1] >> 3) & 7) != 0 || !IsFieldDisp32(p[1])) {
            continue;
        }
        out.emplace_back(ReadU32(p + 2), ReadU32(p + 6));
    }
    return out;
}

// True when some instruction in [from, to) writes to `[reg + disp]` -- any of
// the forms a compiler uses to clear a model's colour: a 32-bit or 64-bit
// register move, a 32-bit immediate, or an xmm store.
bool StoresTo(const uint8_t* from, const uint8_t* to, uint32_t disp) {
    for (const uint8_t* p = from; p + 8 <= to; ++p) {
        if (p[0] == 0x89) {
            if (IsFieldDisp32(p[1]) && ReadU32(p + 2) == disp) {
                return true;
            }
        } else if (p[0] == 0xC7) {
            if (((p[1] >> 3) & 7) == 0 && IsFieldDisp32(p[1]) &&
                ReadU32(p + 2) == disp) {
                return true;
            }
        } else if (p[0] == 0xF3 && p[1] == 0x0F && p[2] == 0x11) {
            if (IsFieldDisp32(p[3]) && ReadU32(p + 4) == disp) {
                return true;
            }
        }
    }
    return false;
}

// The six signatures against the lengths this file claims for them.  These are
// the same class of check item_api.cpp makes: the offsets below are read out of
// patterns, and an offset past a pattern's end reads whatever instruction comes
// next -- which is a way to be confidently wrong that no test would catch,
// because the byte it reads is real code.
constexpr size_t TokenCount(const char* sig) {
    size_t n = 0;
    for (const char* p = sig; *p != '\0'; ++p) {
        if (*p != ' ' && (p == sig || p[-1] == ' ')) {
            ++n;
        }
    }
    return n;
}

static_assert(TokenCount(kCanUseSig) == kCanUseSigLen,
              "kCanUseSigLen does not match the signature's text");
static_assert(kCanUseIfaceAt + 4 <= kCanUseSigLen,
              "the interface displacement has to be inside the pattern");
static_assert(TokenCount(kCanUseNowSig) == kCanUseNowSigLen,
              "kCanUseNowSigLen does not match the signature's text");
static_assert(kCanUseNowIfaceAt + 4 <= kCanUseNowSigLen,
              "the interface displacement has to be inside the pattern");
static_assert(TokenCount(kCanAssistSig) == kCanAssistSigLen,
              "kCanAssistSigLen does not match the signature's text");
static_assert(TokenCount(kCanAssistSigNewer) == kCanAssistSigNewerLen,
              "kCanAssistSigNewerLen does not match the signature's text");
static_assert(kCanAssistDescriptorsAt + 4 <= kCanAssistSigLen,
              "the descriptors displacement has to be inside the pattern");
static_assert(kCanAssistFlagsAt + 4 <= kCanAssistSigLen,
              "the flags displacement has to be inside the pattern");
static_assert(TokenCount(kDistanceToPosSqSig) == kDistanceToPosSqSigLen,
              "kDistanceToPosSqSigLen does not match the signature's text");
static_assert(kDistanceSlotAt < kDistanceToPosSqSigLen,
              "the vtable slot byte has to be inside the pattern");
static_assert(TokenCount(kShowHighlightSig) == kShowHighlightSigLen,
              "kShowHighlightSigLen does not match the signature's text");
static_assert(kShowShiftAt < kShowHighlightSigLen,
              "the shift immediate has to be inside the pattern");
static_assert(kShowMaskAt + 4 <= kShowHighlightSigLen,
              "the mask displacement has to be inside the pattern");
static_assert(TokenCount(kHideHighlightSig) == kHideHighlightSigLen,
              "kHideHighlightSigLen does not match the signature's text");
static_assert(kHideMaskAt + 4 <= kHideHighlightSigLen,
              "the mask displacement has to be inside the pattern");
static_assert(TokenCount(kHidePrologueSig) == kHidePrologueLen,
              "kHidePrologueLen does not match the signature's text");
static_assert(TokenCount(kInteractTestSig) == kInteractTestSigLen,
              "kInteractTestSigLen does not match the signature's text");
static_assert(kInteractTestEntryAt < kInteractTestSigLen &&
              kInteractTestTypeAt < kInteractTestSigLen &&
              kInteractTestUnitBitAt < kInteractTestSigLen &&
              kInteractTestDescriptorsAt + 4 <= kInteractTestSigLen &&
              kInteractTestNpcFlagsAt + 4 <= kInteractTestSigLen &&
              kInteractTestReachAt + 4 <= kInteractTestSigLen &&
              kInteractTestAddssAt + kInteractTestAddssLen <= kInteractTestSigLen,
              "every field the interact test is read for has to be inside its "
              "pattern -- an offset past the end reads whatever instruction "
              "comes next, which is real code and would pass any test");
static_assert(TokenCount(kSubtypeSig) == kSubtypeSigLen,
              "kSubtypeSigLen does not match the signature's text");
static_assert(kSubtypeDescriptorsAt + 4 <= kSubtypeSigLen &&
              kSubtypeAt < kSubtypeSigLen && kSubtypeCompareAt < kSubtypeSigLen,
              "the subtype signature's two fields have to be inside it");
static_assert(TokenCount(kSubtypeSigNewer) == kSubtypeSigNewerLen,
              "kSubtypeSigNewerLen does not match the signature's text");
static_assert(kSubtypeNewerDescriptorsAt + 4 <= kSubtypeSigNewerLen &&
              kSubtypeNewerAt < kSubtypeSigNewerLen &&
              kSubtypeNewerCompareAt < kSubtypeSigNewerLen,
              "the later subtype signature's two fields have to be inside it");

// The rule for a function with two compiler spellings, the same one
// `reaction_api.cpp` and `lua_api.cpp` state: the one match has to be the total
// across the pair.  Falling back from the earlier spelling to the later would
// accept a release on which both match, which means one of them is no longer a
// signature, and would never notice the earlier pattern starting to match
// somewhere else once the later one exists.
uint8_t* UniqueEither(uint8_t* text, size_t size, const char* sig,
                      const char* sig_newer, const char* name,
                      std::string& error, bool* newer = nullptr) {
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
                "-- the client layout has changed; re-derive it with " + kTool;
        return nullptr;
    }
    if (hits.size() > 1) {
        error = "the two " + std::string(name) + " spellings match " +
                std::to_string(hits.size()) + " places in total; refusing to "
                "guess";
        return nullptr;
    }
    if (newer != nullptr) {
        *newer = !matched_earlier;
    }
    return text + hits[0];
}

}  // namespace

const Targets& Get() { return g_targets; }

bool Ready() { return g_ready; }

bool CheckIn(uint8_t* text, size_t size, BodyLookup body, Targets& out,
             std::string& error) {
    // --- the two forwarders -------------------------------------------------
    //
    // Found first because they check each other, and because one of the two
    // callers the rest of this file needs is theirs.
    uint8_t* canUse =
        pattern::Unique(text, size, kCanUseSig, "canUse", kTool, error);
    if (canUse == nullptr) {
        return false;
    }
    uint8_t* canUseNow =
        pattern::Unique(text, size, kCanUseNowSig, "canUseNow", kTool, error);
    if (canUseNow == nullptr) {
        return false;
    }

    // One object, one interface field, two functions.  Both displacements are
    // wildcards in their signatures and neither is required to be 0x2e0 -- what
    // is required is that they agree, which no single pattern can arrange.
    const uint32_t ifaceUse = ReadU32(canUse + kCanUseIfaceAt);
    const uint32_t ifaceNow = ReadU32(canUseNow + kCanUseNowIfaceAt);
    if (ifaceUse != ifaceNow) {
        error = "canUse forwards through +0x" + std::to_string(ifaceUse) +
                " and canUseNow through +0x" + std::to_string(ifaceNow) +
                "; the two are the same function on different objects, so one "
                "of the two patterns is not what it claims -- refusing both";
        return false;
    }
    if (ifaceUse == 0 || (ifaceUse % 8) != 0 || ifaceUse >= 0x1000) {
        error = "the interface field the two forwarders share is at +0x" +
                std::to_string(ifaceUse) + ", which is not a plausible object "
                "field; the displacement was read from the wrong place";
        return false;
    }

    // --- the caller ---------------------------------------------------------
    //
    // `canUseNow`'s only caller, and the call to `canUse` sixteen bytes before
    // it.  This is the load-bearing check of the file: it is the one relation
    // here that is about the *client's* code rather than about the two
    // functions' own bytes, and it is the same arrangement the 32-bit client
    // has (0x51A0BD then 0x51A0CC, inside one interactable test).
    std::vector<uint8_t*> now_callers = CallSites(text, size, canUseNow);
    if (now_callers.size() != 1) {
        error = "canUseNow has " + std::to_string(now_callers.size()) +
                " callers in .text; the client calls it exactly once, from "
                "inside its interactable test, so this is not canUseNow";
        return false;
    }
    uint8_t* site = now_callers[0];
    if (site < text + kCanUseNowCallerBack) {
        error = "canUseNow's caller is at the very start of .text, with no room "
                "for the call to canUse that has to precede it";
        return false;
    }
    uint8_t* before = site - kCanUseNowCallerBack;
    if (*before != 0xE8 || detour::RelativeTarget(before) != canUse) {
        error = "the call sixteen bytes before canUseNow's caller does not call "
                "the canUse found independently; the client's interactable test "
                "calls the two back to back, so one of these is not the "
                "function it claims -- refusing both";
        return false;
    }

    // --- canAssist ----------------------------------------------------------
    uint8_t* canAssist =
        UniqueEither(text, size, kCanAssistSig, kCanAssistSigNewer,
                     "canAssist", error);
    if (canAssist == nullptr) {
        return false;
    }

    // The two descriptor numbers, against the module that already committed to
    // them.  §9 established that the descriptor block is ABI-portable -- it
    // holds no pointers -- which is what makes this a check rather than a
    // coincidence: the same `UnitField` indices have to appear at the same byte
    // offsets here, and if the client ever widened the block this is where the
    // port finds out.
    const uint32_t descriptors = ReadU32(canAssist + kCanAssistDescriptorsAt);
    const uint32_t flags = ReadU32(canAssist + kCanAssistFlagsAt);
    const uint32_t want_flags =
        static_cast<uint32_t>(clientapi::FieldOffset(clientapi::eUnitFieldFlags));
    if (descriptors != clientapi::kUnitDescriptorsOffset || flags != want_flags) {
        error = "canAssist reads the unit's descriptors at +0x" +
                std::to_string(descriptors) + " and flags at +0x" +
                std::to_string(flags) + ", where client_api.h has them at +0x" +
                std::to_string(clientapi::kUnitDescriptorsOffset) + " and +0x" +
                std::to_string(want_flags) +
                "; the descriptor block is not laid out the way this plugin "
                "assumes -- refusing canAssist";
        return false;
    }

    // And a call to it, from the test the two forwarders were found through.
    // The two ends of this relation were found by patterns that share no bytes:
    // the caller site comes from canUseNow's single caller, the target from
    // canAssist's own body.
    const ptrdiff_t window = static_cast<ptrdiff_t>(kCanAssistCallerWindow);
    const uint8_t* const lo = (site - text > window) ? site - window : text;
    const uint8_t* const hi =
        (text + size - site > window) ? site + window : text + size;
    bool assist_called = false;
    for (uint8_t* c : CallSites(text, size, canAssist)) {
        if (c >= lo && c <= hi) {
            assist_called = true;
            break;
        }
    }
    if (!assist_called) {
        error = "nothing within 0x400 bytes of the client's interactable test "
                "calls the canAssist found independently, so that match is not "
                "the function the test uses";
        return false;
    }

    // --- the distance -------------------------------------------------------
    uint8_t* distance = pattern::Unique(text, size, kDistanceToPosSqSig,
                                        "getDistanceToPosSq", kTool, error);
    if (distance == nullptr) {
        return false;
    }

    // The vtable slot it calls through, against §15's number.  Two independent
    // derivations of one slot index: the object layer's `ObjectPosition`, and
    // this function's own call.  If a release reorders the vtable, this is the
    // loud one -- and the alternative is calling whatever ended up in slot 11,
    // which would not fault, it would return something else's position.
    const uint8_t slot = distance[kDistanceSlotAt];
    const size_t want_slot = clientapi::kSlotGetPosition * sizeof(void*);
    if (slot != want_slot || want_slot > 0xFF) {
        error = "getDistanceToPosSq calls through vtable byte 0x" +
                std::to_string(slot) + ", where the object layer's getPosition "
                "is slot " + std::to_string(clientapi::kSlotGetPosition) +
                " (byte 0x" + std::to_string(want_slot) + "); one of the two is "
                "wrong and neither is safe to use -- refusing the binding";
        return false;
    }

    // --- the client's own interactable test ---------------------------------
    //
    // Nothing here is called; this is the function row 10's scan is a
    // translation of.  Its job in this file is to be the place where the layout
    // numbers client_api.h *wrote down* are read back out of the client, which
    // is the only thing that can disagree with them.  Five of the plugin's
    // constants are in this one 63-byte window, and the sixth is followed out
    // of it.
    uint8_t* test = pattern::Unique(text, size, kInteractTestSig,
                                    "the client's interactable test", kTool,
                                    error);
    if (test == nullptr) {
        return false;
    }

    // The two disp8s.  Signed, because a field is addressed the same way
    // whether it sits above or below its base.
    const int32_t test_entry = static_cast<int8_t>(test[kInteractTestEntryAt]);
    const int32_t test_type = static_cast<int8_t>(test[kInteractTestTypeAt]);
    const uint32_t test_unit_bit = test[kInteractTestUnitBitAt];
    const uint32_t test_descriptors = ReadU32(test + kInteractTestDescriptorsAt);
    const uint32_t test_npc_flags = ReadU32(test + kInteractTestNpcFlagsAt);
    const uint32_t test_reach = ReadU32(test + kInteractTestReachAt);

    // Checked one at a time, so a refusal names the number that moved rather
    // than the window it was read from.  Every `want` here is computed from
    // client_api.h's enums -- the same arithmetic the client performed when it
    // compiled the instruction the pattern just matched -- and §9's claim that
    // the descriptor block is ABI-portable is precisely the claim that these
    // six pairs are equal on x86-64.
    const Claim test_claims[] = {
        {"the entry array's offset in the object", test_entry,
         static_cast<int64_t>(clientapi::kObjectEntryOffset)},
        {"the type field's offset in the entry array", test_type,
         static_cast<int64_t>(clientapi::eObjectFieldType) *
             static_cast<int64_t>(sizeof(uint32_t))},
        {"the unit bit of the type mask", test_unit_bit,
         static_cast<int64_t>(clientapi::eTypemaskUnit)},
        {"the descriptors pointer's offset in the unit", test_descriptors,
         static_cast<int64_t>(clientapi::kUnitDescriptorsOffset)},
        {"the npc flags' offset in the descriptor block", test_npc_flags,
         static_cast<int64_t>(
             clientapi::FieldOffset(clientapi::eUnitNpcFlags))},
        {"the combat reach's offset in the descriptor block", test_reach,
         static_cast<int64_t>(
             clientapi::FieldOffset(clientapi::eUnitFieldCombatreach))},
    };
    for (const Claim& c : test_claims) {
        if (c.got == c.want) {
            continue;
        }
        error = std::string("the client's own interactable test reads ") +
                c.what + " at 0x" + Hex(c.got) + ", where client_api.h has it "
                "at 0x" + Hex(c.want) + "; the descriptor block is not laid out "
                "the way this plugin assumes, which makes every offset in that "
                "header suspect at once -- refusing the binding";
        return false;
    }

    // And the sixth, which is not in the window but computed out of it: the
    // `.rdata` float the test adds to that reach before squaring it.
    //
    // `addss xmm0, [rip + d]` is relative to the end of its own instruction, and
    // the operand is the last four bytes of the pattern -- so the instruction
    // ends exactly where the signature does.  That is worth stating because it
    // is a coincidence of where the pattern was cut and not a property of the
    // instruction.
    //
    // The displacement is *followed* rather than compared, and the address it
    // produces has to be outside `.text`: a `.rdata` slot is the only thing a
    // RIP-relative float load can name here, and requiring that also keeps this
    // check and `pattern::Unique` from accepting a displacement that walks back
    // into the code it was read out of.  `Resolve` reads the float; this
    // function only finds it, which is what lets the host test plant a buffer
    // with no `.rdata` in it at all.
    //
    // The displacement is **signed**, and the first version here was not: it
    // reinterpretted the operand as `uint32_t` and added it, which is right for
    // every release measured -- the slot sits after `.text` on all four -- and
    // wrong in the direction that matters.  A negative displacement then adds
    // 0xFFFFFFC1 rather than subtracting 0x3f, the sum lands four gigabytes
    // away, and *four gigabytes away is outside `.text`*: the check passes and
    // `Resolve` dereferences it.  The host test's `BreakReachAddend` is what
    // found it, by aiming the operand at the function's own first byte.  The
    // operand is sign-extended into the pointer arithmetic, so the sum is the
    // one the instruction would compute.
    const int32_t addend_rel =
        static_cast<int32_t>(ReadU32(test + kInteractTestAddssAt));
    const uintptr_t reach_addr = reinterpret_cast<uintptr_t>(
        reinterpret_cast<const uint8_t*>(test) + kInteractTestAddssAt +
        kInteractTestAddssLen + addend_rel);
    if ((reach_addr % alignof(float)) != 0 ||
        (reach_addr >= reinterpret_cast<uintptr_t>(text) &&
         reach_addr < reinterpret_cast<uintptr_t>(text) + size)) {
        error = "the client's interactable test adds a float at " +
                Hex(static_cast<int64_t>(reach_addr)) +
                " to a unit's combat reach, which is not an aligned address "
                "outside .text; the operand of that addss is not a .rdata "
                "displacement -- refusing the binding";
        return false;
    }
    out.friendlyReachAddedDist = reinterpret_cast<const float*>(reach_addr);

    // --- the gameobject subtype ---------------------------------------------
    //
    // client_api.h places a gameobject's subtype at descriptor byte 0x2d and
    // names the type enum up to 35.  Both are claims about upstream, and
    // both are checked here against a function of the client's that has no
    // other reason to read that byte.
    bool subtype_newer = false;
    uint8_t* usable = UniqueEither(text, size, kSubtypeSig, kSubtypeSigNewer,
                                   "the gameobject usability test", error,
                                   &subtype_newer);
    if (usable == nullptr) {
        return false;
    }
    const size_t subtype_descriptors_at =
        subtype_newer ? kSubtypeNewerDescriptorsAt : kSubtypeDescriptorsAt;
    const size_t subtype_field_at =
        subtype_newer ? kSubtypeNewerAt : kSubtypeAt;
    const size_t subtype_compare_at =
        subtype_newer ? kSubtypeNewerCompareAt : kSubtypeCompareAt;

    // The descriptors pointer, read here off a *gameobject*.  §16 read the same
    // number off `canAssist`, which takes a unit; this is the other half of the
    // name, and the only place in the plugin where `kUnitDescriptorsOffset` is
    // confirmed to be about `CGObject_C` rather than about units.
    const uint32_t go_descriptors = ReadU32(usable + subtype_descriptors_at);
    if (go_descriptors != clientapi::kUnitDescriptorsOffset) {
        error = "the client's gameobject usability test reads its descriptors at "
                "0x" + Hex(go_descriptors) + ", where the unit side has them at "
                "0x" + Hex(clientapi::kUnitDescriptorsOffset) + "; the two "
                "object kinds do not share a descriptor base -- refusing";
        return false;
    }
    const int32_t subtype_at = static_cast<int8_t>(usable[subtype_field_at]);
    if (subtype_at != static_cast<int32_t>(clientapi::kGameobjectSubtypeOffset)) {
        error = "the client's gameobject usability test reads the subtype at "
                "descriptor byte 0x" + Hex(subtype_at) + ", where client_api.h "
                "places it at 0x" +
                Hex(static_cast<int64_t>(clientapi::kGameobjectSubtypeOffset)) +
                " -- refusing the offset";
        return false;
    }

    // And the immediate it compares that byte against, which is a gameobject
    // type id out of upstream's own enum: the mailbox arm of a two-arm
    // predicate, and one of the three numbers that pin the enum.
    const int32_t compared = static_cast<int8_t>(usable[subtype_compare_at]);
    if (compared != static_cast<int32_t>(clientapi::eGameobjectTypeMailbox)) {
        error = "the client's gameobject usability test compares the subtype "
                "against " + std::to_string(compared) + ", where upstream's "
                "enum puts the mailbox at " +
                std::to_string(
                    static_cast<int32_t>(clientapi::eGameobjectTypeMailbox)) +
                "; either the offset or the enum is wrong, and the subtype would "
                "be read as the wrong kind of gameobject -- refusing";
        return false;
    }

    // --- the highlight pair -------------------------------------------------
    uint8_t* show = pattern::Unique(text, size, kShowHighlightSig,
                                    "showHighlightType", kTool, error);
    if (show == nullptr) {
        return false;
    }
    const uint32_t shift = show[kShowShiftAt];
    const uint32_t mask = ReadU32(show + kShowMaskAt);
    if (shift >= 32) {
        error = "showHighlightType shifts by " + std::to_string(shift) +
                ", which is not a bit in a 32-bit mask; the byte read as the "
                "shift is not the shift";
        return false;
    }
    if (mask == 0 || (mask % 4) != 0 || mask >= 0x1000) {
        error = "the highlight mask's displacement is +0x" +
                std::to_string(mask) + ", which is not a plausible object "
                "field; the displacement was read from the wrong place";
        return false;
    }

    // `hideHighlightType`, from the one candidate whose mask displacement
    // agrees.  Two agreements would be a contradiction rather than a tie-break,
    // so two candidates is a refusal and not a coin toss.
    pattern::Signature hide_sig;
    if (!pattern::Compile(kHideHighlightSig, hide_sig)) {
        error = "the hideHighlightType signature did not compile";
        return false;
    }
    uint8_t* hide = nullptr;
    for (size_t off : pattern::Scan(text, size, hide_sig)) {
        if (ReadU32(text + off + kHideMaskAt) != mask) {
            continue;
        }
        if (hide != nullptr) {
            error = "two candidates for hideHighlightType touch the same mask "
                    "displacement as showHighlightType; the mask alone cannot "
                    "tell them apart -- refusing both";
            return false;
        }
        hide = text + off;
    }
    if (hide == nullptr) {
        error = "no hideHighlightType touches the highlight mask that "
                "showHighlightType sets (displacement +0x" + std::to_string(mask) +
                "); the pair does not agree, so one of the two patterns matched "
                "something else -- refusing both";
        return false;
    }

    // The entry, from the prologue above it.  Exactly one candidate inside the
    // window: two would mean the window contains another function's prologue,
    // which is a refusal because the entry is about to be *called*.
    pattern::Signature prologue_sig;
    if (!pattern::Compile(kHidePrologueSig, prologue_sig)) {
        error = "the hideHighlightType prologue signature did not compile";
        return false;
    }
    uint8_t* entry = nullptr;
    for (size_t off : pattern::Scan(text, size, prologue_sig)) {
        uint8_t* p = text + off;
        if (p > hide || hide - p > static_cast<ptrdiff_t>(kHideEntryWindow)) {
            continue;
        }
        if (entry != nullptr) {
            error = "two function prologues sit within 0x40 bytes above the "
                    "hideHighlightType body, so its entry cannot be recovered "
                    "from the body alone";
            return false;
        }
        entry = p;
    }
    if (entry == nullptr) {
        error = "no function prologue sits within 0x40 bytes above the "
                "hideHighlightType body; the release was compiled differently "
                "and the entry is not recoverable this way";
        return false;
    }

    // And the third agreement: the shift the pair builds its operand with.
    // `hideHighlightType`'s `lea ecx, [rdx + shift]` is above the pattern that
    // found the body, so it is searched for between the entry and the body.
    if (!LeaShiftBetween(entry, hide, static_cast<uint8_t>(shift))) {
        error = "hideHighlightType does not build its operand with the shift "
                "showHighlightType uses (" + std::to_string(shift) + "); the two "
                "functions are not the complementary pair this plugin requires";
        return false;
    }

    // --- what the pair writes into the model --------------------------------
    //
    // The last thing row 10 needs and the only one it has to *write*: the
    // 3-float colour the pair sets and clears, and the flag beside it that tells
    // the renderer to look.
    //
    // Neither is written down anywhere, and neither can be.  `CM2Model` is a
    // class of pointers and vectors whose layout moved between the four releases
    // this plugin tracks -- the colour is at +0x21c on build-1 and +0x228 on the
    // other three, a drift of exactly one Vec3f -- so a constant here would be a
    // constant that is wrong on one release and right-looking on the rest.  What
    // is portable is the *relation*: that both functions reach the same object
    // through the same vtable slot, and that they write and clear the same
    // bytes of it.
    //
    // The slot is the one thing here with an outside witness.  §15 derived
    // `kSlotGetObjectModel` from the object layer's side, before any of this was
    // read, and the two functions have to agree with it.
    //
    // Before anything is counted, the two bodies.  `show` is the pattern match,
    // which starts on the prologue and so *is* the entry; `hide` is not, and
    // its entry is the prologue found above -- so the two answers are two more
    // agreements, and the second of them is the only thing that can check the
    // walk-back at all.  §17.2.
    const uint8_t* show_end = nullptr;
    const uint8_t* hide_end = nullptr;
    if (!BodyOf(body, text, size, show, show, "showHighlightType", show_end,
                error) ||
        !BodyOf(body, text, size, hide, entry, "hideHighlightType", hide_end,
                error)) {
        return false;
    }

    const size_t want_model = clientapi::kSlotGetObjectModel * sizeof(void*);
    size_t show_model = 0;
    size_t hide_model = 0;
    if (!SoleSlotCall(show, show_end, want_model, show_model)) {
        error = "showHighlightType does not make exactly one call through "
                "vtable byte 0x" + Hex(static_cast<int64_t>(want_model)) +
                " (slot " + std::to_string(clientapi::kSlotGetObjectModel) +
                "), which is the model whose colour it is supposed to dim; "
                "without that call there is nothing to say what the offsets "
                "below are offsets *into* -- refusing the pair";
        return false;
    }
    if (!SoleSlotCall(hide, hide_end, want_model, hide_model)) {
        error = "hideHighlightType does not make exactly one call through "
                "vtable byte 0x" + Hex(static_cast<int64_t>(want_model)) +
                ", the slot showHighlightType reaches the model through; the "
                "two functions are not writing the same object -- refusing the "
                "pair";
        return false;
    }

    // The colour, from the stores the model call is followed by: three floats,
    // consecutive, which is the shape a Vec3f is written in and not a shape
    // anything else in these bodies has.
    const uint8_t* const show_colour =
        show + show_model + kSlotCallLen;
    const std::vector<uint32_t> stores = FloatStores(show_colour, show_end);
    if (stores.size() < 3 || stores[0] + 4 != stores[1] ||
        stores[1] + 4 != stores[2]) {
        error = "showHighlightType does not write three consecutive floats into "
                "the model it obtained; the emissive colour is the only Vec3f "
                "this function has any reason to touch, so the offsets cannot be "
                "recovered from it -- refusing";
        return false;
    }
    const uint32_t colour = stores[0];
    if (colour == 0 || (colour % alignof(float)) != 0 || colour >= 0x1000) {
        error = "showHighlightType's three floats land at model +0x" +
                Hex(colour) + ", which is not a plausible field of an object; "
                "the stores read as a colour are something else -- refusing";
        return false;
    }

    // And hide's side of it, which is the agreement that makes the number a
    // field rather than a coincidence of one function's register allocation:
    // two patterns that share no bytes, writing the same two displacements.
    // The three floats are cleared as a qword and a dword, which is why this
    // asks for `colour` and `colour + 8` rather than for a `movss`.
    const uint8_t* const hide_colour = hide + hide_model + kSlotCallLen;
    if (!StoresTo(hide_colour, hide_end, colour) ||
        !StoresTo(hide_colour, hide_end, colour + 8)) {
        error = "hideHighlightType does not clear the model bytes that "
                "showHighlightType writes at +0x" + Hex(colour) +
                "; the two functions are not writing the same colour -- "
                "refusing the pair";
        return false;
    }

    // The flag, which both functions set to 1.0f and which is the reason a
    // colour written directly is noticed at all.  Row 10 reads it as a fourth
    // agreement -- two bodies, one displacement -- rather than as something it
    // must set, because every path in row 10 that changes the colour has just
    // called show or hide and had this set for it.
    const uint32_t dirty = 0x3F800000u;  // 1.0f, as the immediate `C7 /0` carries
    uint32_t show_flag = 0;
    uint32_t hide_flag = 0;
    size_t show_flags = 0;
    size_t hide_flags = 0;
    for (const auto& s : DwordStores(show, show_end)) {
        if (s.second == dirty) {
            show_flag = s.first;
            ++show_flags;
        }
    }
    for (const auto& s : DwordStores(hide, hide_end)) {
        if (s.second == dirty) {
            hide_flag = s.first;
            ++hide_flags;
        }
    }
    if (show_flags != 1 || hide_flags != 1 || show_flag != hide_flag) {
        error = "showHighlightType sets " + std::to_string(show_flags) +
                " model field(s) to 1.0f and hideHighlightType sets " +
                std::to_string(hide_flags) +
                "; the pair has to agree on exactly one, and this is the field "
                "that makes the colour above take effect -- refusing the pair";
        return false;
    }
    if (show_flag == colour || (show_flag % alignof(float)) != 0 ||
        show_flag >= 0x1000) {
        error = "the pair's 1.0f store lands at model +0x" + Hex(show_flag) +
                ", which is not a plausible flag beside the colour at +0x" +
                Hex(colour) + " -- refusing";
        return false;
    }

    out.canUse = canUse;
    out.canUseNow = canUseNow;
    out.canAssist = canAssist;
    out.distanceToPosSq = distance;
    out.showHighlight = show;
    out.hideHighlight = entry;
    out.highlightMaskOffset = mask;
    out.highlightShift = shift;
    out.interfaceOffset = ifaceUse;
    out.emissiveColorOffset = colour;
    out.emissiveDirtyOffset = show_flag;
    return true;
}

// `BodyLookup`, answered by the image's own exception directory.
//
// The one thing `CheckIn` cannot read out of `.text`, and the only reason it
// takes a callback at all: everything else in this file is a claim about bytes
// and can be checked against bytes, but "where does this function end" is a
// claim about the function, and the client states it in `.pdata` rather than in
// its own body.  `image::FunctionExtent` is that statement; §17.2 is what it
// says on the releases this plugin tracks, and what it caught when the bound
// was a byte scan instead.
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

    Targets t;
    if (!CheckIn(text, size, BodyFromPdata, t, error)) {
        return false;
    }

    // Upstream declares the mask's shift base as 24, in an enum this plugin
    // would otherwise have no reason to doubt.  The client is the one that has
    // to be right -- `HighlightBit` uses what was read, not what is written
    // here -- but a release that moved it is a release whose highlight bits mean
    // something else, and that is worth a line before it is worth a bug report.
    if (t.highlightShift != kHighlightTypeShiftBase) {
        wslog::Info("interactapi: the client biases highlight types by %u, "
                    "where upstream documents %u; the plugin uses the "
                    "client's number",
                    t.highlightShift, kHighlightTypeShiftBase);
    }

    // The `.rdata` float `CheckIn` followed the `addss` to.  `InImage` and not
    // `InWritableData`: the slot is in a read-only section, and the writable
    // test -- which is right for the item table's neighbours -- would refuse
    // every release here.
    if (!image::InImage(t.friendlyReachAddedDist, sizeof(float))) {
        error = "the interact distance's addend at " +
                Hex(reinterpret_cast<intptr_t>(t.friendlyReachAddedDist)) +
                " is not inside the image, so the displacement that named it "
                "does not point at anything this process can read";
        return false;
    }

    // Not a refusal.  The client is the authority on its own reach -- the
    // binding reads the slot, whatever it holds -- but a release that changed
    // 4.0 to something else changed the range at which the client considers a
    // unit interactable, and row 10's scan is a translation of that test.
    // Disagreeing with upstream here means the plugin is highlighting at a
    // different distance from the one the client acts on, which is worth a line
    // before it is worth a bug report.
    const float reach = *t.friendlyReachAddedDist;
    if (reach != kFriendlyReachAddedDist) {
        wslog::Info("interactapi: the client adds %.4f to a unit's combat reach "
                    "before squaring it, where upstream's "
                    "getInteractDistanceSq documents %.4f; the plugin uses the "
                    "client's number",
                    static_cast<double>(reach),
                    static_cast<double>(kFriendlyReachAddedDist));
    }

    g_targets = t;
    g_ready = true;

    // Asked a second time, and only for the line below: the check has already
    // made both calls and refused if either answer was not a body.  Their sizes
    // are worth recording because they are the range every "exactly one" in this
    // file is counted over -- a release whose highlight functions grew a region
    // is a release whose counts mean something else, and nothing else in the log
    // would say so.
    Body show_body;
    Body hide_body;
    const bool have_bodies = BodyFromPdata(t.showHighlight, show_body) &&
                             BodyFromPdata(t.hideHighlight, hide_body);

    wslog::Info("interactapi: canUse %p, canUseNow %p, canAssist %p, "
                "getDistanceToPosSq %p, showHighlightType %p, "
                "hideHighlightType %p; mask at +0x%x, shift %u, interface at "
                "+0x%x; interact reach +%g (at %p), model colour at +0x%x with "
                "its flag at +0x%x",
                static_cast<void*>(t.canUse), static_cast<void*>(t.canUseNow),
                static_cast<void*>(t.canAssist),
                static_cast<void*>(t.distanceToPosSq),
                static_cast<void*>(t.showHighlight),
                static_cast<void*>(t.hideHighlight), t.highlightMaskOffset,
                t.highlightShift, t.interfaceOffset,
                static_cast<double>(reach),
                static_cast<const void*>(t.friendlyReachAddedDist),
                t.emissiveColorOffset, t.emissiveDirtyOffset);
    if (have_bodies) {
        wslog::Info("interactapi: the two bodies are show +0x%llx and hide "
                    "+0x%llx bytes long (.pdata), which is the range the "
                    "model checks above were counted over",
                    static_cast<unsigned long long>(show_body.end -
                                                    show_body.begin),
                    static_cast<unsigned long long>(hide_body.end -
                                                    hide_body.begin));
    }
    return true;
}

// --- calling them -----------------------------------------------------------
//
// Four of the six are a cast and a call, and they are written out rather than
// hidden behind a template because each one's *type* is a claim that had to be
// made somewhere.  `canUse` returning `bool` is the client's own `movzx eax,
// al` in `canUseNow`; `getDistanceToPosSq` returning `float` is the all-`ss`
// body above; the two highlight functions returning `int` is upstream's
// declaration.  A generic `Call<Fn>(t.slot, args...)` would erase all three
// into one line and take the reasoning with it.
//
// The other two -- `HighlightMask` and `DimEmissiveColor` -- are reads and
// writes, and the difference between them and `clientapi::Field` is only that
// their offsets arrive at runtime from §17.2 rather than from a header.

namespace {

// Four bytes as a float and back.  `memcpy` and not a reinterpretation, for the
// reason client_api.h gives about the descriptor block: the object's fields are
// not floats as far as the compiler is concerned, and aliasing them as one is
// what the standard declines to promise.
float FloatAt(const uint8_t* p) {
    float v = 0.0f;
    std::memcpy(&v, p, sizeof v);
    return v;
}

void StoreFloat(uint8_t* p, float v) {
    std::memcpy(p, &v, sizeof v);
}

}  // namespace

bool CanUse(void* object) {
    if (!g_ready || object == nullptr) {
        return false;
    }
    return reinterpret_cast<bool (*)(void*)>(g_targets.canUse)(object);
}

bool CanUseNow(void* object) {
    if (!g_ready || object == nullptr) {
        return false;
    }
    return reinterpret_cast<bool (*)(void*)>(g_targets.canUseNow)(object);
}

bool CanAssist(void* self, void* target, char arg) {
    if (!g_ready || self == nullptr || target == nullptr) {
        return false;
    }
    return reinterpret_cast<bool (*)(void*, void*, char)>(g_targets.canAssist)(
        self, target, arg);
}

float DistanceToPosSq(void* object, const clientapi::Vec3f& point) {
    if (!g_ready || object == nullptr) {
        return 0.0f;
    }
    return reinterpret_cast<float (*)(void*, const clientapi::Vec3f*)>(
        g_targets.distanceToPosSq)(object, &point);
}

int ShowHighlight(void* object, int type) {
    if (!g_ready || object == nullptr) {
        return 0;
    }
    return reinterpret_cast<int (*)(void*, int)>(g_targets.showHighlight)(object,
                                                                          type);
}

int HideHighlight(void* object, int type) {
    if (!g_ready || object == nullptr) {
        return 0;
    }
    return reinterpret_cast<int (*)(void*, int)>(g_targets.hideHighlight)(object,
                                                                          type);
}

uint32_t HighlightMask(void* object) {
    if (!g_ready || object == nullptr || g_targets.highlightMaskOffset == 0) {
        return 0;
    }
    return ReadU32(static_cast<const uint8_t*>(object) +
                   g_targets.highlightMaskOffset);
}

void DimEmissiveColor(void* object) {
    if (!g_ready || object == nullptr || g_targets.emissiveColorOffset == 0) {
        return;
    }
    // Through the object layer's guarded slot call rather than a re-derived
    // one: `ObjectModel` already refuses a slot that does not hold a pointer
    // into the client's `.text`, and a second way to reach the same model is a
    // second place for that refusal to be missing.
    void* model = clientapi::ObjectModel(object);
    if (model == nullptr) {
        return;
    }
    uint8_t* colour =
        static_cast<uint8_t*>(model) + g_targets.emissiveColorOffset;
    for (size_t i = 0; i < 3; ++i) {
        StoreFloat(colour + i * sizeof(float),
                   FloatAt(colour + i * sizeof(float)) * kHighlightDimFactor);
    }
}

float InteractDistanceSq(void* unit) {
    if (!g_ready || unit == nullptr || g_targets.friendlyReachAddedDist == nullptr) {
        return 0.0f;
    }
    // `descriptors_->combatreach`, which is a field of the block and not of the
    // object: `Descriptors` is the accessor that follows the pointer at
    // `kUnitDescriptorsOffset`, and `EntryField` would instead read the array's
    // own base -- two GUIDs early, and a plausible float either way.
    //
    // The null check is not defensive.  `Descriptors` answers null for an
    // object with no block, and a unit that has not been created yet is a real
    // state; `clientapi::Field` folds the same two checks into a zero.
    const uint32_t* block = clientapi::Descriptors(unit);
    if (block == nullptr) {
        return 0.0f;
    }
    const float reach =
        FloatAt(reinterpret_cast<const uint8_t*>(block) +
                clientapi::FieldOffset(clientapi::eUnitFieldCombatreach));
    const float val = reach + *g_targets.friendlyReachAddedDist;
    return val * val;
}

}  // namespace interactapi
