// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// The client's nameplate class, derived from its own RTTI.  the design notes is
// the measurement and `the analysis scripts` is the re-derivation.
//
// nameplate_api.h says what the derivation is and why each step is a relation
// rather than a search.  This file is the relations, and the three of them that
// are *counts* are the reason it is a binding rather than a chain of plausible
// addresses:
//
//   1. one occurrence of the class's RTTI name, whose descriptor has a zero
//      spare qword and a vftable in the image's data;
//   2. two complete object locators naming it -- one at offset 0, one at 0x38 --
//      and no third, each with the compiler's own `pSelf` pointing back at
//      itself, and each named by exactly one qword in the whole image;
//   3. two `lea` sites in the whole of `.text` naming the primary vtable, of
//      which exactly one is a constructor -- the other being the destructor's
//      body, which is either the function slot 0 names or (build-8) the
//      function slot 0 `call`s, and which stores both vtables without being a
//      function the constructor scan can take;
//   4. one builder -- the one function reaching that constructor by `call` or
//      by the tail `jmp` a helper ends with -- and one field both read and
//      written.  On the five unsplit releases the builder *is* the
//      create-or-update path and the field is in it; on build-8 the builder
//      has no field, its one caller is that path, and the field is the
//      caller's;
//   5. one call in the builder whose two register arguments are `lea`s to the
//      class's own name and to a writable cell -- counting the arguments
//      of a call as the bytes between it and the call before it, because the
//      construction that follows the allocation is close enough to be inside
//      its window.
//
// What the six releases this plugin first measured, since the comments below
// lean on it:
//
//   build-1    td 0x8e2dd0 (.data)  vtable 0x768418  ctor 0x411010  factory 0x28a590
//   build-2   td 0x929920 (.data)  vtable 0x7aa4e8  ctor 0x42de10  factory 0x2a7af0
//   build-5   td 0x92f940 (.data)  vtable 0x7af648  ctor 0x431680  factory 0x2ab310
//   build-6   td 0x930940 (.data)  vtable 0x7b0648  ctor 0x431680  factory 0x2ab310
//   build-7    td 0x931940 (.data)  vtable 0x7b16b8  ctor 0x431be0  factory 0x2ab870
//   build-8    td 0xa0d050 (.data)  vtable 0x82b478  ctor 0x487c10  builder 0x2ffe70  factory 0x3094a0
//
// The descriptor is in `.data` on all six, not in `.rdata` where the class's
// other RTTI -- the locators, the vtables -- is: `.data` begins at 0x89b000 and
// the descriptor is at 0x8e2dd0.  Nothing here depends on which, which is why
// `Image` holds a *list* of non-executable regions rather than a section name.
//
// The sixth keeps every number that is a *relation* -- the plate field, the
// guid, the hole, the pad and the two-byte gap are the same on it -- and moves
// the ones that are the compiler's: the deleting destructor's body is outlined
// behind slot 0, and the construct step is a helper that allocates and
// tail-jumps into the constructor, with the create-or-update path above it.
//
// And, on all five unsplit releases without exception: the factory is 594
// bytes; two `lea` sites
// name the vtable; exactly one survives the vtable-membership test; the
// constructor's four instructions occupy 21 bytes; the factory has five stores
// and eighteen loads of a `[base + disp]` and exactly *one* (base,
// displacement) that is both -- `[rbx + 0x1470]`; the allocation call's two
// argument `lea`s sit 0x10 and 7 bytes before it, and the constructor is called
// 0x10 bytes after it -- inside the same window, which is why the window stops
// at the previous call; the vtable is 0x20 bytes after `NAMEPLATE_FONT` and
// 0x268 after `\WoW\Source\Ui\NamePlateFrame.cpp`, which is 0x288 after the
// font.
//
// Three of those numbers are *not* checked here and are recorded instead: 594,
// 0x268 and 0x288 are facts about one compiler's output on these five builds,
// and a check built on them would refuse the next release for being compiled
// rather than for being wrong.  The 0x20 is checked, as a neighbourhood rather
// than an equality, and nameplate_api.h says why.
//
// The five and the eighteen are worth one more line, because the shape this
// file reads is `REX.W` and the factory also touches dword fields: two dword
// stores and three dword loads off a register are in the same 594 bytes and are
// *not* counted.  That narrowing is deliberate -- the plugin has no business
// reading 32-bit fields it has not been asked about -- but it is the reason the
// counts are what they are, and a later step that wants `_alignment` will have
// to widen the shape rather than assume it is covered.
//
// The allocation count is worth one more line too, since `CallAt` reads any
// `E8` and validates nothing else.  The factory has fourteen calls on all five
// releases; thirteen are `E8 rel32` and one goes through a pointer, which
// `CallAt` cannot see and does not need to.  And on build-2 the byte scan
// finds a *fourteenth* `E8`, at rva 0x2a7b1c, which begins no instruction at
// all -- a shape inside a longer one, exactly the false positive the byte-shape
// design accepts.  It does not qualify: neither argument `lea` is in its
// window, so the count is still one and the client is not refused.  That is the
// design's claim, on a real client, rather than an argument for it.

#include "client/nameplate_api.h"

#include "client/image.h"
#include "log.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <cstring>
#include <string>
#include <vector>

namespace nameplateapi {
namespace {

// --- small things -----------------------------------------------------------

// A number as lowercase hex.  `std::to_string` on an address prints decimal
// behind a `0x`, and every message below is one a reader will hold against a
// disassembly -- which is written in hex.
std::string Hex(uint64_t v) {
    static const char kDigits[] = "0123456789abcdef";
    std::string out;
    do {
        out.insert(out.begin(), kDigits[v & 0xF]);
        v >>= 4;
    } while (v != 0);
    return "0x" + out;
}

uint8_t* Mutable(const uint8_t* p) { return const_cast<uint8_t*>(p); }

// --- the opcode shapes ------------------------------------------------------
//
// Seven, and each is read as a *shape* -- a fixed run of bytes with a field or
// two decoded out of it -- rather than by decoding whole functions.  That is the
// choice `bindings_api.cpp` makes for the same reason: a body is not a valid
// stream of instructions from its first byte (the compiler pads between
// functions, and `.text` holds jump tables besides), and a decoder that gives up
// on the first byte it does not know would silently stop partway through a
// function this file then reports as not containing the shape.
//
// The cost of scanning for shapes is that one can be found *inside* a longer
// instruction, and it is paid where it is incurred rather than here: every use
// below is a count or a register agreement, and a byte sequence that happens to
// look like `lea rax, [rip+d]` naming this class's vtable is not a coincidence
// that also survives being the source register of the store that follows it.

// `REX` with the W bit set: `0x48`..`0x4F`.
constexpr uint8_t kRexMask = 0xF8;
constexpr uint8_t kRexW = 0x48;
constexpr uint8_t kRexR = 0x04;
constexpr uint8_t kRexX = 0x02;
constexpr uint8_t kRexB = 0x01;

// Any `REX`: `0x40`..`0x4F`, whatever its four bits say.
constexpr uint8_t kRexAnyMask = 0xF0;
constexpr uint8_t kRexAny = 0x40;

constexpr uint8_t kLeaOpcode = 0x8D;
constexpr uint8_t kStoreOpcode = 0x89;  // mov r/m64, r64
constexpr uint8_t kLoadOpcode = 0x8B;   // mov r64, r/m64
constexpr uint8_t kCallOpcode = 0xE8;
// `jmp rel32`, which is how a compiler ends one function whose tail is
// another's body.  build-8 reaches the constructor this way and not with a
// `call`, and a rule that knew only `call` saw no builder at all.
constexpr uint8_t kTailOpcode = 0xE9;

// The operand-size override the constructor uses for the one two-byte store
// the pad derivation reads: `66 44 89 A7 EC 04 00 00` is `mov word ptr
// [rdi+0x4EC], r12w`.  No other shape in this file takes a prefix, which is
// why it is a constant here and an argument to nothing.
constexpr uint8_t kOperandSizePrefix = 0x66;

// The shapes §22 reads, which are the *four-byte* forms of the same three
// ideas: a store, a comparison and a jump, each with a 32-bit field for its
// operand.  `C7 /0` is the store with its value in the instruction rather than
// in a register -- which is what makes the value readable, and the value is half
// of what the rule decides.  `FF /4` is a jump through a table, and the table is
// the object's vtable.  `81 /7` and `83 /7` are the two encodings of `cmp r/m32,
// imm`, and MSVC emits the sign-extended eight-bit one for the zero this rule
// looks for: `83 B9 48 01 00 00 00` is `cmp dword ptr [rcx + 0x148], 0`, and a
// reader looking only for the 32-bit immediate form finds nothing.
constexpr uint8_t kImmStoreOpcode = 0xC7;  // mov r/m32, imm32
constexpr uint8_t kGroup1Opcode = 0x81;    // with reg 7: cmp r/m32, imm32
constexpr uint8_t kGroup1bOpcode = 0x83;   // with reg 7: cmp r/m32, imm8
constexpr uint8_t kJmpOpcode = 0xFF;       // with reg 4: jmp r/m64
constexpr uint8_t kGroupStore = 0;         // C7's `reg` field: the immediate form
constexpr uint8_t kGroupJmp = 4;           // FF's `reg` field: the near jump
constexpr uint8_t kGroupCmp = 7;           // 81/83's `reg` field: the compare

// §36's, which are the *byte* forms of the same three ideas: `3A /r` compares a
// register byte against a field, `88 /r` stores it back into that field, and
// `0F B6 /r` reads a byte out of one.  The width is the encoding's and also the
// rule's subject: the alpha pair is two adjacent bytes, and a shape reading
// dwords would see neither half of it.
constexpr uint8_t kByteCmpOpcode = 0x3A;    // cmp r8, r/m8
constexpr uint8_t kByteStoreOpcode = 0x88;  // mov r/m8, r8
constexpr uint8_t kMovzxOpcode = 0xB6;      // with 0F: movzx r32, r/m8

// The alpha decision block's opcodes, which are one-byte opcodes and register
// modrm bytes rather than fields: the block is a fixed sequence, and each byte
// below is a word of it rather than a parameter.  The modrm bytes name the
// registers the client keeps its own arguments in -- the unit in `rax`, the
// frame in `rdi`, the locked target in `rcx` -- and the hook's stub relies on
// exactly those registers, which is why they are checked rather than assumed.
constexpr uint8_t kTestOpcode = 0x85;         // test r/m64, r64
constexpr uint8_t kShortJeOpcode = 0x74;      // je rel8
constexpr uint8_t kShortJneOpcode = 0x75;     // jne rel8
constexpr uint8_t kMovDlOpcode = 0xB2;        // mov dl, imm8
constexpr uint8_t kAlphaUnitTestModrm = 0xC0; // rax, rax
constexpr uint8_t kAlphaRipLoadModrm = 0x0D;  // rcx <- [rip + d32]
constexpr uint8_t kAlphaTargetTestModrm = 0xC9;  // rcx, rcx
constexpr uint8_t kAlphaEntryLoadModrm = 0x50;   // rdx <- [rax + d8]
constexpr uint8_t kAlphaGuidCmpModrm = 0x0A;     // cmp rcx, [rdx]
constexpr uint8_t kAlphaFrameMoveModrm = 0xCF;   // rcx <- rdi
constexpr uint8_t kAlphaFull = 0xFF;  // the target arm's alpha
constexpr uint8_t kAlphaDim = 0x7F;   // ... and the non-target arm's
constexpr size_t kAlphaEntrySize = 5;    // test rax, rax; je rel8
constexpr size_t kAlphaArmSize = 10;     // mov dl, imm8; mov rcx, rdi; call rel32
constexpr size_t kAlphaContinuationOffset = 2;  // past `mov dl, imm8`

// §41's shape: `CGUnit_C::UpdateReaction`, the function upstream's
// `updateReaction_hook` replaces.  The whole body is written out, instruction
// for instruction, because its first twenty-one bytes are an ordinary prologue
// that a hundred functions share -- what makes this function itself is the
// sequence after it, and the sequence is the shape:
//
//     mov  rcx, [rcx + 0x130]    ; the unit's name description
//     call PlayerNameTriggerColorUpdate
//     mov  rcx, [rdi + slot]     ; the unit's plate, §21's field
//     test rcx, rcx
//     je   no_plate
//     mov  rdx, rdi
//     call UpdateColorDisplay
//   no_plate:
//     mov  rcx, [rdi + entry]    ; the unit's entry, §21's field
//     mov  edx, 49               ; Script_SendUnitSignal(guid, 49)
//     call Script_SendUnitSignal
//     mov  rbx, [rdi + entry]
//     call getPlayerGuid
//     cmp  [rbx], rax            ; the player's guid?
//     jne  not_player
//     ...                        ; quest query, colour every visible object
//   not_player:
//     test sil, sil              ; the `update_all` argument
//     je   no_pets
//     ...
//
// and so on to `RefreshInteractIcon`, a tail jump through the unit's vtable.
// The body is 163 bytes on every release measured, and identical modulo the
// six relative calls, the two RIP-relative callback addresses and the one tail
// jump -- all of which are `kReactionWild` below.
//
// Three fields in it are not wildcards and not literals either: the plate
// load's displacement, the two entry loads' displacements and the signal's
// immediate are checked *after* the shape matches, against §21's two
// derivations and against upstream's own 49.  They are placeholders here
// so that a body which matches everything else and disagrees about one of them
// is a refusal with its own message, rather than "no match" -- the distinction
// §40 draws between an arm that disagrees and a block that is not there.
constexpr uint8_t kReactionWild = 0xAA;
constexpr uint8_t kReactionShape[] = {
    0x48, 0x89, 0x5C, 0x24, 0x08,              // mov [rsp+8], rbx
    0x48, 0x89, 0x74, 0x24, 0x10,              // mov [rsp+0x10], rsi
    0x57,                                      // push rdi
    0x48, 0x83, 0xEC, 0x20,                    // sub rsp, 0x20
    0x48, 0x8B, 0xF9,                          // mov rdi, rcx
    0x0F, 0xB6, 0xF2,                          // movzx esi, dl
    0x48, 0x8B, 0x89, 0x30, 0x01, 0x00, 0x00,  // mov rcx, [rcx+0x130]
    0xE8, kReactionWild, kReactionWild, kReactionWild, kReactionWild,
    0x48, 0x8B, 0x8F, kReactionWild, kReactionWild, kReactionWild,
    kReactionWild,                             // mov rcx, [rdi+slot]
    0x48, 0x85, 0xC9,                          // test rcx, rcx
    0x74, 0x08,                                // je +8
    0x48, 0x8B, 0xD7,                          // mov rdx, rdi
    0xE8, kReactionWild, kReactionWild, kReactionWild, kReactionWild,
    0x48, 0x8B, 0x4F, kReactionWild,           // mov rcx, [rdi+entry]
    0xBA, kReactionWild, kReactionWild, kReactionWild, kReactionWild,
    0xE8, kReactionWild, kReactionWild, kReactionWild, kReactionWild,
    0x48, 0x8B, 0x5F, kReactionWild,           // mov rbx, [rdi+entry]
    0xE8, kReactionWild, kReactionWild, kReactionWild, kReactionWild,
    0x48, 0x39, 0x03,                          // cmp [rbx], rax
    0x75, 0x22,                                // jne not_player
    0xE8, kReactionWild, kReactionWild, kReactionWild, kReactionWild,
    0x33, 0xD2,                                // xor edx, edx
    0x48, 0x8D, 0x0D, kReactionWild, kReactionWild, kReactionWild,
    kReactionWild,                             // lea rcx, [UnitColorUpdateProc]
    0x48, 0x8B, 0x5C, 0x24, 0x30,              // mov rbx, [rsp+0x30]
    0x48, 0x8B, 0x74, 0x24, 0x38,              // mov rsi, [rsp+0x38]
    0x48, 0x83, 0xC4, 0x20,                    // add rsp, 0x20
    0x5F,                                      // pop rdi
    0xE9, kReactionWild, kReactionWild, kReactionWild, kReactionWild,
    0x40, 0x84, 0xF6,                          // test sil, sil
    0x74, 0x0F,                                // je no_pets
    0x48, 0x8B, 0xD7,                          // mov rdx, rdi
    0x48, 0x8D, 0x0D, kReactionWild, kReactionWild, kReactionWild,
    kReactionWild,                             // lea rcx, [PetColorUpdateProc]
    0xE8, kReactionWild, kReactionWild, kReactionWild, kReactionWild,
    0x48, 0x8B, 0x07,                          // mov rax, [rdi]
    0x48, 0x8B, 0xCF,                          // mov rcx, rdi
    0x48, 0x8B, 0x5C, 0x24, 0x30,              // mov rbx, [rsp+0x30]
    0x48, 0x8B, 0x74, 0x24, 0x38,              // mov rsi, [rsp+0x38]
    0x48, 0x83, 0xC4, 0x20,                    // add rsp, 0x20
    0x5F,                                      // pop rdi
    0x48, 0xFF, 0xA0, 0xA0, 0x00, 0x00, 0x00,  // jmp [rax+0xa0]
};
constexpr size_t kReactionSize = sizeof kReactionShape;
constexpr size_t kReactionSlotAt = 0x24;    // the plate load's disp32
constexpr size_t kReactionEntryAt = 0x38;   // the first entry load's disp8
constexpr size_t kReactionEntry2At = 0x46;  // ... and the second's
constexpr size_t kReactionSignalAt = 0x3A;  // the signal's imm32
constexpr uint32_t kReactionSignal = 49;    // `Script_SendUnitSignal(guid, 49)`
static_assert(kReactionSize == 0xA3,
              "the reaction-change body is 163 bytes on every release "
              "measured; this table is transcribed from build-8's bytes and "
              "a length that drifted means the transcription did, not the "
              "client");


// §23's opcodes, which are the same three tables read at other rows.
//
// The group fields are the encoding's, and the same number means different
// things in different tables -- `0` is `add` under `83` and the immediate store
// under `C7`, `1` is `dec` under `FF` and `or` under `83` -- so the names below
// carry the table they belong to rather than a number a reader would have to
// decode twice.
constexpr uint8_t kAddOpcode = 0x03;       // add r64, r/m64
constexpr uint8_t kAddOtherOpcode = 0x01;  // add r/m64, r64
constexpr uint8_t kGroupAdd = 0;           // 83's `reg` field: add
constexpr uint8_t kGroupSub = 5;           // 83's `reg` field: sub
constexpr uint8_t kGroupDec = 1;           // FF's `reg` field: dec
constexpr uint8_t kCmpOpcode = 0x39;       // cmp r/m32, r32
constexpr uint8_t kCmpOtherOpcode = 0x3B;  // cmp r32, r/m32
constexpr uint8_t kShortJbOpcode = 0x72;   // jb rel8
constexpr uint8_t kShortJlOpcode = 0x7C;   // jl rel8
constexpr uint8_t kNearJbOpcode = 0x82;    // jb rel32, behind 0F
constexpr uint8_t kNearJlOpcode = 0x8C;    // jl rel32, behind 0F
constexpr uint8_t kTwoBytePrefix = 0x0F;
constexpr uint8_t kIMulOpcode = 0xAF;  // with 0F: imul r32, r/m32

// One byte with a meaning of its own in §22's forward walk: the return that ends
// the function the flag's store is in, so a jump past it is not that function's.
constexpr uint8_t kRetOpcode = 0xC3;

constexpr uint8_t kModMask = 0xC0;
constexpr uint8_t kMod00 = 0x00;
constexpr uint8_t kMod01 = 0x40;
constexpr uint8_t kMod10 = 0x80;
constexpr uint8_t kMod11 = 0xC0;
constexpr uint8_t kRmMask = 0x07;
constexpr uint8_t kRmRip = 0x05;  // with mod 00: RIP-relative
constexpr uint8_t kRmSib = 0x04;
constexpr uint8_t kRegShift = 3;
constexpr uint8_t kRegMask = 0x07;

// x64 puts any displacement after modrm and any SIB byte, and `lea r64,
// [rip+disp32]` is always these seven bytes: REX, `8D`, modrm, disp32.
constexpr size_t kRipLeaLength = 7;

// The registers this file asks for by name: the allocation call's two setup
// `lea`s write `rcx` and `r8`, and those are the first and the *third* of the
// x64 convention's four argument registers (`rcx`, `rdx`, `r8`, `r9`).  The
// names are the convention's positions -- zero-based, so the third is
// `kArgument2` -- because a name that counts one way and a value that counts
// another is two answers to a question this file only gets to answer once.
constexpr int kArgument0 = 1;  // rcx, the first
constexpr int kArgument1 = 2;  // rdx, the second
constexpr int kArgument2 = 8;  // r8, the third

// Where a value comes back: `rax`.  The factory gets its new plate there, and
// that is the seed of the register walk §21 does.
constexpr int kReturn = 0;

// The frame registers, which are never an object's `this`.  Excluded from the
// field search below because a spill slot and a member are the same shape, and
// the only thing that tells them apart is which register the address is off.
constexpr int kRsp = 4;
constexpr int kRbp = 5;

// --- reading the image ------------------------------------------------------

uint64_t RvaOf(const Image& img, const uint8_t* p) {
    return static_cast<uint64_t>(p - img.base);
}

uint64_t VaOf(const uint8_t* p) {
    return static_cast<uint64_t>(reinterpret_cast<uintptr_t>(p));
}

uint32_t U32(const uint8_t* p) {
    uint32_t v = 0;
    std::memcpy(&v, p, sizeof v);
    return v;
}

uint64_t U64(const uint8_t* p) {
    uint64_t v = 0;
    std::memcpy(&v, p, sizeof v);
    return v;
}

// The region `p` is in, executable or not, or null.
//
// The two loops rather than one over an array of pointers built here, because
// `.text` is a member and the data sections are a list, and a local array of
// `dataCount + 1` elements is not something this file can make on the stack
// without a bound on `dataCount`.
const Region* RegionFor(const Image& img, const uint8_t* p) {
    if (p == nullptr) {
        return nullptr;
    }
    if (img.text.begin != nullptr && p >= img.text.begin && p < img.text.end) {
        return &img.text;
    }
    for (size_t i = 0; i < img.dataCount; ++i) {
        const Region& r = img.data[i];
        if (r.begin != nullptr && p >= r.begin && p < r.end) {
            return &r;
        }
    }
    return nullptr;
}

// The `n` bytes at `rva` if they are inside `r`, or null.
const uint8_t* Inside(const Region& r, const Image& img, uint64_t rva,
                      size_t n) {
    if (r.begin == nullptr || r.end <= r.begin) {
        return nullptr;
    }
    const uint64_t begin = RvaOf(img, r.begin);
    const uint64_t end = RvaOf(img, r.end);
    if (rva < begin || rva >= end || n > end - rva) {
        return nullptr;
    }
    return r.begin + (rva - begin);
}

// The `n` bytes at `rva`, or null if they are not inside one region.
//
// Written as a search over the regions rather than as `base + rva` followed by a
// containment test, because the arithmetic has to happen *after* the containment
// is known: `base + rva` for an rva past the image is a pointer this code is not
// allowed to form, let alone compare.
const uint8_t* AtRva(const Image& img, uint64_t rva, size_t n) {
    if (img.base == nullptr || n == 0) {
        return nullptr;
    }
    if (const uint8_t* p = Inside(img.text, img, rva, n)) {
        return p;
    }
    for (size_t i = 0; i < img.dataCount; ++i) {
        if (const uint8_t* p = Inside(img.data[i], img, rva, n)) {
            return p;
        }
    }
    return nullptr;
}

// The `n` bytes at the absolute address `va`.
const uint8_t* AtVa(const Image& img, uint64_t va, size_t n) {
    if (img.base == nullptr) {
        return nullptr;
    }
    const uint64_t base = VaOf(img.base);
    if (va < base) {
        return nullptr;
    }
    return AtRva(img, va - base, n);
}

// The bytes at `rva`, required to be non-executable data.
const uint8_t* AtData(const Image& img, uint64_t rva, size_t n) {
    const uint8_t* p = AtRva(img, rva, n);
    if (p == nullptr || RegionFor(img, p) == &img.text) {
        return nullptr;
    }
    return p;
}

// The bytes at the absolute address `va`, required to be non-executable data.
//
// `AtData` takes an rva, and two of this file's fields are *absolute*: a loaded
// image's type descriptor holds the address of its `type_info` vtable, and a
// vtable's `[-1]` slot holds the address of its locator.  Both are written by
// the loader, both are eight-byte VAs, and passing either to `AtData` reads a
// plausible-looking rva that is off by the image base -- which is how this
// function came to exist.
const uint8_t* AtDataVa(const Image& img, uint64_t va, size_t n) {
    const uint8_t* p = AtVa(img, va, n);
    if (p == nullptr || RegionFor(img, p) == &img.text) {
        return nullptr;
    }
    return p;
}

// True when the image's own description of that address says it is writable.
bool IsWritable(const Image& img, const uint8_t* p) {
    const Region* r = RegionFor(img, p);
    return r != nullptr && r != &img.text && r->writable;
}

// Every rva in a data region where `n` bytes equal `needle`.
//
// A byte scan rather than a disassembly, for the reason at the top of the file,
// and `memchr` on the first byte rather than a comparison at every offset for
// the reason `.rdata` is 1.6 MB and the class's name is 21 bytes.
std::vector<uint64_t> FindInData(const Image& img, const uint8_t* needle,
                                 size_t n) {
    std::vector<uint64_t> out;
    if (n == 0 || img.base == nullptr) {
        return out;
    }
    for (size_t i = 0; i < img.dataCount; ++i) {
        const Region& r = img.data[i];
        if (r.begin == nullptr || r.size() < n) {
            continue;
        }
        const uint8_t* const last = r.end - n;
        for (const uint8_t* p = r.begin; p <= last;) {
            const size_t room = static_cast<size_t>(last - p) + 1;
            const void* found = std::memchr(p, needle[0], room);
            if (found == nullptr) {
                break;
            }
            p = static_cast<const uint8_t*>(found);
            if (std::memcmp(p, needle, n) == 0) {
                out.push_back(RvaOf(img, p));
            }
            ++p;
        }
    }
    return out;
}

// Every rva in a data region holding the full eight-byte value `value`.
//
// Eight bytes and not four, on x64, which is the difference that cost this
// project an afternoon: the pointer in a vtable's `[-1]` slot is a *VA* in the
// loaded image and an image-relative RVA in the file, so a reader looking for
// the four-byte form finds only the locator's own `pSelf` field -- which is an
// RVA by definition and always matches itself.
std::vector<uint64_t> FindVaInData(const Image& img, uint64_t value) {
    uint8_t needle[8];
    std::memcpy(needle, &value, sizeof value);
    return FindInData(img, needle, sizeof needle);
}

// --- the shapes -------------------------------------------------------------

struct LeaShape {
    const uint8_t* at = nullptr;  // the REX byte; the instruction ends 7 on
    int reg = -1;
    uint64_t target = 0;  // rva
};

// `REX.W 8D modrm disp32`, with mod 00 and rm 101 -- `lea r64, [rip+disp32]`.
//
// RIP-relative is mod 00 with rm 101 whatever the REX bits say, which is why the
// test is on those two fields and the register is read out of the third.  The
// displacement is resolved against the *image's* layout and not against the
// pointer: `p + 7 + disp` is the same arithmetic only when the section the `lea`
// sits in is adjacent to the one it names, and the one thing certain about a
// linker is that it will move them when it feels like it.
bool LeaAt(const Image& img, const uint8_t* p, size_t room, LeaShape& out) {
    if (room < kRipLeaLength || (p[0] & kRexMask) != kRexW ||
        p[1] != kLeaOpcode) {
        return false;
    }
    const uint8_t modrm = p[2];
    if ((modrm & kModMask) != kMod00 || (modrm & kRmMask) != kRmRip) {
        return false;
    }
    out.at = p;
    out.reg = ((modrm >> kRegShift) & kRegMask) | ((p[0] & kRexR) ? 8 : 0);
    out.target =
        RvaOf(img, p) + kRipLeaLength + static_cast<int32_t>(U32(p + 3));
    return true;
}

struct MemShape {
    const uint8_t* at = nullptr;
    size_t length = 0;
    int reg = -1;   // the register operand: the source of a store, the target of a load
    int base = -1;  // the register the field is addressed off
    int64_t disp = 0;
};

struct FieldShape {
    size_t length = 0;  // modrm, any SIB byte, any displacement
    int reg = -1;       // the modrm's `reg` field
    int base = -1;
    int64_t disp = 0;
};

// The plain `[base + disp]` operand a modrm byte names, decoded under the `REX`
// byte `rex` (`0` when the instruction has none) -- and the register in the
// modrm's `reg` field, whose meaning is the opcode's business and not this
// function's.
//
// The refusals are the whole of the function, and every shape that reads a field
// shares them: a RIP-relative operand (rm 101 with mod 00) is not a field of an
// object, an *indexed* operand is the client walking an array rather than naming
// a member, and `[disp32]` with no base is a static.
bool FieldAt(const uint8_t* p, size_t room, uint8_t rex, FieldShape& out) {
    if (room < 1) {
        return false;
    }
    const uint8_t modrm = p[0];
    const uint8_t mod = modrm & kModMask;
    if (mod != kMod00 && mod != kMod01 && mod != kMod10) {
        return false;
    }

    const uint8_t rm = modrm & kRmMask;
    size_t at = 1;
    int base = -1;
    if (rm == kRmSib) {
        if (room < 2) {
            return false;
        }
        const uint8_t sib = p[1];
        ++at;
        // 100 as an index is the encoding's "no index"; with REX.X it is r12,
        // which is an index, and an indexed operand is not a member.
        const int index = ((sib >> kRegShift) & kRegMask) | ((rex & kRexX) ? 8 : 0);
        if (index != kRsp) {
            return false;
        }
        const int raw = sib & kRmMask;
        if (raw == kRmRip && mod == kMod00) {
            return false;  // [disp32] with no base
        }
        base = raw | ((rex & kRexB) ? 8 : 0);
    } else {
        if (rm == kRmRip && mod == kMod00) {
            return false;  // RIP-relative
        }
        base = rm | ((rex & kRexB) ? 8 : 0);
    }

    int64_t disp = 0;
    if (mod == kMod01) {
        if (room < at + 1) {
            return false;
        }
        disp = static_cast<int8_t>(p[at]);
        ++at;
    } else if (mod == kMod10) {
        if (room < at + 4) {
            return false;
        }
        disp = static_cast<int32_t>(U32(p + at));
        at += 4;
    }

    out.length = at;
    out.reg = ((modrm >> kRegShift) & kRegMask) | ((rex & kRexR) ? 8 : 0);
    out.base = base;
    out.disp = disp;
    return true;
}

// How many bytes of `REX` prefix the instruction at `p` has, and its byte.
//
// A `REX.W` is *not* one of them: every shape that calls this reads a four-byte
// field, and the W bit is the encoding's way of saying the operand is eight
// bytes instead.  Returning 0 for it leaves the caller testing the `REX` byte
// itself as the opcode, which no opcode can be -- the prefix is `0x40`..`0x4F`
// and the opcodes are `0x81`, `0x83`, `0xC7` and `0xFF` -- so the shape is
// refused rather than misread.
size_t RexLengthAt(const uint8_t* p, size_t room, uint8_t& rex) {
    if (room >= 1 && (p[0] & kRexAnyMask) == kRexAny &&
        (p[0] & kRexMask) != kRexW) {
        rex = p[0];
        return 1;
    }
    rex = 0;
    return 0;
}

// `REX.W 89|8B modrm [sib] [disp]`, with a plain `[base + disp]` operand.
bool MemAt(const uint8_t* p, size_t room, uint8_t opcode, MemShape& out) {
    if (room < 3 || (p[0] & kRexMask) != kRexW || p[1] != opcode) {
        return false;
    }
    FieldShape field;
    if (!FieldAt(p + 2, room - 2, p[0], field)) {
        return false;
    }
    out.at = p;
    out.length = 2 + field.length;
    out.reg = field.reg;
    out.base = field.base;
    out.disp = field.disp;
    return true;
}

// `66 [REX] 89 modrm [sib] [disp]` -- a two-byte store into a field.
//
// The one operand-size prefix in this file, and it is here for one measured
// instruction: the constructor zeroes the pair of bools below the pad bytes as
// a single `mov word ptr [rdi+0x4EC], r12w`, which is the lower bound the pad
// derivation reads.  `REX.W` is refused rather than ignored -- the prefix says
// two bytes and the W bit would say eight, and no store is both.
bool WordStoreAt(const uint8_t* p, size_t room, MemShape& out) {
    if (room < 3 || p[0] != kOperandSizePrefix) {
        return false;
    }
    uint8_t rex = 0;
    size_t at = 1;
    if (at < room && (p[at] & kRexAnyMask) == kRexAny) {
        rex = p[at];
        if ((rex & kRexMask) == kRexW) {
            return false;
        }
        ++at;
    }
    if (room < at + 2 || p[at] != kStoreOpcode) {
        return false;
    }
    FieldShape field;
    if (!FieldAt(p + at + 1, room - at - 1, rex, field)) {
        return false;
    }
    out.at = p;
    out.length = at + 1 + field.length;
    out.reg = field.reg;
    out.base = field.base;
    out.disp = field.disp;
    return true;
}

struct ImmStoreShape {
    const uint8_t* at = nullptr;
    size_t length = 0;  // through the immediate
    int base = -1;
    int64_t disp = 0;
    uint32_t value = 0;
};

// `C7 /0 [base + disp], imm32` -- one dword written to a field, the value in
// the instruction rather than in a register.
//
// This is the shape §22 is anchored on, and the value is why: the client's
// `hide` writes a zero at the flag's displacement and its `show` a one, so an
// encoding that loaded the constant into a register first would not be readable
// at all.  The four-byte width is the encoding's, not an assumption: `C7 /0`
// with no `REX.W` writes exactly four bytes, which is what a flag is.
bool ImmStoreAt(const uint8_t* p, size_t room, ImmStoreShape& out) {
    uint8_t rex = 0;
    const size_t prefix = RexLengthAt(p, room, rex);
    if (room < prefix + 2 || p[prefix] != kImmStoreOpcode) {
        return false;
    }
    FieldShape field;
    if (!FieldAt(p + prefix + 1, room - prefix - 1, rex, field) ||
        field.reg != kGroupStore) {
        return false;
    }
    const size_t length = prefix + 1 + field.length;
    if (room < length + 4) {
        return false;
    }
    out.at = p;
    out.length = length + 4;
    out.base = field.base;
    out.disp = field.disp;
    out.value = U32(p + length);
    return true;
}

struct JumpShape {
    const uint8_t* at = nullptr;
    size_t length = 0;
    int base = -1;
    int64_t disp = 0;
};

// `FF /4 [base + disp]` -- a jump through a table of functions, which for §22 is
// the object's own vtable and the slot the function was about to call.
bool JumpAt(const uint8_t* p, size_t room, JumpShape& out) {
    uint8_t rex = 0;
    const size_t prefix = RexLengthAt(p, room, rex);
    if (room < prefix + 2 || p[prefix] != kJmpOpcode) {
        return false;
    }
    FieldShape field;
    if (!FieldAt(p + prefix + 1, room - prefix - 1, rex, field) ||
        field.reg != kGroupJmp) {
        return false;
    }
    out.at = p;
    out.length = prefix + 1 + field.length;
    out.base = field.base;
    out.disp = field.disp;
    return true;
}

struct ByteOpShape {
    const uint8_t* at = nullptr;
    size_t length = 0;
    int reg = -1;   // the byte register: the comparison's operand, the store's source
    int base = -1;
    int64_t disp = 0;
};

// `3A /r` or `88 /r` -- `cmp r8, r/m8` and `mov r/m8, r8`, read as one shape
// because §36 reads them as a pair: the register the compare names is the
// register the store must name, and it is the value being compared *and*
// written that makes the two instructions one statement.
//
// `REX.W` is refused by `RexLengthAt` like every other field shape here, and
// the refusal is the right one for a different reason: the W bit would make the
// operand eight bytes, and the rule is about a byte.
bool ByteOpAt(const uint8_t* p, size_t room, uint8_t opcode, ByteOpShape& out) {
    uint8_t rex = 0;
    const size_t prefix = RexLengthAt(p, room, rex);
    if (room < prefix + 2 || p[prefix] != opcode) {
        return false;
    }
    FieldShape field;
    if (!FieldAt(p + prefix + 1, room - prefix - 1, rex, field)) {
        return false;
    }
    out.at = p;
    out.length = prefix + 1 + field.length;
    out.reg = field.reg;
    out.base = field.base;
    out.disp = field.disp;
    return true;
}

struct ByteLoadShape {
    const uint8_t* at = nullptr;
    size_t length = 0;
    int reg = -1;   // the 32-bit destination the byte is zero-extended into
    int base = -1;
    int64_t disp = 0;
};

// `0F B6 /r` -- `movzx r32, r/m8`, the only way a compiler reads a `uint8_t`
// member into a register it is about to multiply.  The destination is the
// modrm's `reg` field, and it is what §36 ties the multiply to: the pair is
// bound by the `imul` whose operands are the registers these two loads wrote.
bool ByteLoadAt(const uint8_t* p, size_t room, ByteLoadShape& out) {
    uint8_t rex = 0;
    const size_t prefix = RexLengthAt(p, room, rex);
    if (room < prefix + 3 || p[prefix] != kTwoBytePrefix ||
        p[prefix + 1] != kMovzxOpcode) {
        return false;
    }
    FieldShape field;
    if (!FieldAt(p + prefix + 2, room - prefix - 2, rex, field)) {
        return false;
    }
    out.at = p;
    out.length = prefix + 2 + field.length;
    out.reg = field.reg;
    out.base = field.base;
    out.disp = field.disp;
    return true;
}

// Whether the bytes at `p` read the *dword* at `[rX + disp]` for some register
// `X` that is not a frame register.
//
// Three encodings, all of them four bytes wide: `cmp r/m32, imm32` (`81 /7`),
// the sign-extended `cmp r/m32, imm8` (`83 /7`, which is what this release's
// compiler emits), and `mov r32, r/m32` (`8B /r`, which is what a release that
// kept the comparison's value instead of branching on it would emit).  All three
// are the function *looking at* the field, and a rule that accepted only the
// first would be a rule about one compiler's code generation.
//
// The displacement has to be the one asked for, and that is the whole
// discrimination: the function this is asked about reads several fields, and the
// claim is about exactly one of them.
bool ReadsDwordAt(const uint8_t* p, size_t room, int64_t disp) {
    uint8_t rex = 0;
    const size_t prefix = RexLengthAt(p, room, rex);
    if (room < prefix + 2) {
        return false;
    }
    const uint8_t opcode = p[prefix];
    if (opcode != kGroup1Opcode && opcode != kGroup1bOpcode &&
        opcode != kLoadOpcode) {
        return false;
    }
    FieldShape field;
    if (!FieldAt(p + prefix + 1, room - prefix - 1, rex, field) ||
        field.disp != disp || field.base == kRsp || field.base == kRbp) {
        return false;
    }
    return opcode == kLoadOpcode || field.reg == kGroupCmp;
}

struct MoveShape {
    const uint8_t* at = nullptr;
    int dst = -1;
    int src = -1;
};

// `REX.W 89|8B modrm`, with mod 11 -- `mov r64, r64`.
//
// A register-to-register move is the compiler saying that two registers name
// the same object at this point, which is how the two walks §21 does follow
// `this` out of the class's entry convention and into whichever registers the
// allocator actually used.  mod 11 is what makes it a register operand and not
// a field, so a load and a store are one shape read in two directions -- and
// a `mov` whose operand is memory is *not* this shape, which is the whole of
// what keeps the walk from following a pointer into another object.
bool MoveAt(const uint8_t* p, size_t room, MoveShape& out) {
    if (room < 3 || (p[0] & kRexMask) != kRexW ||
        (p[1] != kStoreOpcode && p[1] != kLoadOpcode)) {
        return false;
    }
    const uint8_t modrm = p[2];
    if ((modrm & kModMask) != kMod11) {
        return false;
    }
    const int rm = (modrm & kRmMask) | ((p[0] & kRexB) ? 8 : 0);
    const int reg =
        ((modrm >> kRegShift) & kRegMask) | ((p[0] & kRexR) ? 8 : 0);
    out.at = p;
    out.dst = (p[1] == kLoadOpcode) ? reg : rm;
    out.src = (p[1] == kLoadOpcode) ? rm : reg;
    return true;
}

// Which registers name the object one of them was seeded with, as a linear
// walk advances.
//
// The walk is one pass and the set only grows, which is what makes following
// `this` cheap.  It is deliberately not a dataflow analysis: a register
// *reloaded* from memory is not followed, so the set is the object and never
// some other object the same register holds later -- and a store through a
// register the walk has never seen is a store into something else, which is
// exactly what the caller wants to ignore.
//
// "Not followed" is the second half of `Step` and it is the half that had to be
// measured.  Reading only the moves is enough to follow a constructor's `this`
// out of its entry register, and it is not enough to follow a plate out of a
// factory: the factory hands the new plate to its unit and then calls three
// more things on it, reloading it out of the unit's own slot each time --
// `mov rcx, [rbx + 0x1470]` -- so a walk that folded moves and left loads alone
// went on naming `rcx` the plate for every one of those calls, and the count
// below came out at two on all five releases where the client makes exactly one
// handoff.
struct ObjectWalk {
    bool named[16] = {};

    explicit ObjectWalk(int seed) { named[seed & 15] = true; }

    // Fold the instruction at `p` into the walk: a register move carries the
    // object, and a load ends a register's tenure.
    //
    // The two shapes are the module's own `mov r64, r64` and `mov r64, [..]`,
    // and they are deliberately all: a move whose source does not hold the
    // object stops the destination from holding it, and a load into a register
    // the walk *does* hold stops that register from holding it.  A third way to
    // write a register exists -- the immediate and the arithmetic forms, which
    // are not shapes this module reads -- and a walk that listed them would be
    // a decoder.  What keeps the omission from mattering is the caller: the
    // counts below are refused unless they are exactly what the client is
    // claimed to do, so an unread write costs a resolution rather than an
    // offset.
    void Step(const uint8_t* p, size_t room) {
        MoveShape move;
        if (MoveAt(p, room, move)) {
            named[move.dst & 15] = named[move.dst & 15] || named[move.src & 15];
            return;
        }
        MemShape load;
        if (MemAt(p, room, kLoadOpcode, load)) {
            named[load.reg & 15] = false;
        }
    }

    bool Has(int reg) const { return reg >= 0 && named[reg & 15]; }
};

// --- the shapes §23 adds ----------------------------------------------------
//
// Five of the six are the shapes of an *allocator* rather than of a frame: it
// counts, it multiplies, it threads a free list and it pushes and pops a list of
// chunks.  They are gathered here rather than next to the frame's shapes above
// because §23 is the only rule that reads them, and because three of them read a
// *four-byte* operand where everything above reads an eight-byte one.

// `89|8B /r` with a four-byte operand: the same two opcodes as `MemAt`, with the
// `REX.W` absent.
//
// The two shapes are one thing in the encoding and two here, and the split is
// the one §21's comments predict: that rule's counts are counts of `REX.W` fields
// and say in as many words that a later step wanting `_alignment` would have to
// *widen* the shape rather than assume it is covered.  §23 is that step -- an
// allocator's block size, its chunk size and its count are `uint32_t` -- and this
// is the widening.  A `REX.W` operand is refused rather than ignored, because
// eight bytes is what the other shape is for and the width is the whole of what
// tells them apart.
bool DwordMemAt(const uint8_t* p, size_t room, uint8_t opcode, MemShape& out) {
    if (room < 1 || (p[0] & kRexMask) == kRexW) {
        return false;
    }
    uint8_t rex = 0;
    const size_t prefix = RexLengthAt(p, room, rex);
    if (room < prefix + 2 || p[prefix] != opcode) {
        return false;
    }
    FieldShape field;
    if (!FieldAt(p + prefix + 1, room - prefix - 1, rex, field)) {
        return false;
    }
    out.at = p;
    out.length = prefix + 1 + field.length;
    out.reg = field.reg;
    out.base = field.base;
    out.disp = field.disp;
    return true;
}

// `REX.W 01|03 /r` with mod 11 -- `add r64, r64`.
//
// Two opcodes for the reason `MoveAt` has two: the encoding has a direction and
// which one a compiler emits is code generation.  The registers come back as
// *numbers*, and never as widths, because that is the relation §23's stride
// shape is made of: a dword loaded into `edx` is added to a pointer as `rdx`, and
// a rule that compared `edx` with `rdx` as strings would find nothing.
struct AddShape {
    const uint8_t* at = nullptr;
    int dst = -1;
    int src = -1;
};

bool AddAt(const uint8_t* p, size_t room, AddShape& out) {
    if (room < 3 || (p[0] & kRexMask) != kRexW ||
        (p[1] != kAddOpcode && p[1] != kAddOtherOpcode)) {
        return false;
    }
    const uint8_t modrm = p[2];
    if ((modrm & kModMask) != kMod11) {
        return false;
    }
    const int rm = (modrm & kRmMask) | ((p[0] & kRexB) ? 8 : 0);
    const int reg = ((modrm >> kRegShift) & kRegMask) | ((p[0] & kRexR) ? 8 : 0);
    out.at = p;
    out.dst = (p[1] == kAddOpcode) ? reg : rm;
    out.src = (p[1] == kAddOpcode) ? rm : reg;
    return true;
}

// A *register* at a fixed width, which is the one thing the three shapes below
// have in common and the one thing `FieldAt` cannot answer: it decodes operands
// that address memory, and every one of these is `mod 11`.
//
// The `REX` byte is accepted whatever its `W` bit says, unlike everywhere else in
// this file.  The register number is the same either way -- `ecx` and `rcx` are
// register 1 in both encodings -- and the width is not part of what any of these
// three claims: a hoisted `mov qword ptr [rsp + 8], rbx` and a `mov dword ptr
// [rbx + 8], 1` are read by shapes whose whole subject is the register or the
// constant.
size_t RexPrefixAt(const uint8_t* p, size_t room, uint8_t& rex) {
    if (room >= 1 && (p[0] & kRexAnyMask) == kRexAny) {
        rex = p[0];
        return 1;
    }
    rex = 0;
    return 0;
}

int ModrmRegister(const uint8_t modrm, uint8_t rex, bool rm) {
    if (rm) {
        return (modrm & kRmMask) | ((rex & kRexB) ? 8 : 0);
    }
    return ((modrm >> kRegShift) & kRegMask) | ((rex & kRexR) ? 8 : 0);
}

// `83 /0 ib` or `81 /0 id`, with mod 11 -- `add r32|r64, imm`, and the constant
// is the subject.
//
// This is the shape of the chunk header on the size side: the allocator asks for
// `blocks_per_chunk * block_size` bytes and then adds the header to the product
// before it calls the allocator.  The width is not read because the constant is
// the same either way and the register is the same register.
//
// Both encodings because the immediate's *value* is the subject and the
// encoding is the compiler's choice: MSVC emits the sign-extended eight-bit
// form for the header's small constant, and build-8 emits the 32-bit form for
// the link node's +0x458 -- which is the other rule that reads this shape.
struct AddImmShape {
    const uint8_t* at = nullptr;
    size_t length = 0;
    int reg = -1;
    uint32_t value = 0;
};

bool AddImmAt(const uint8_t* p, size_t room, AddImmShape& out) {
    uint8_t rex = 0;
    const size_t prefix = RexPrefixAt(p, room, rex);
    if (room < prefix + 3) {
        return false;
    }
    const uint8_t opcode = p[prefix];
    if (opcode != kGroup1bOpcode && opcode != kGroup1Opcode) {
        return false;
    }
    const size_t immAt = prefix + 2;
    const size_t width = opcode == kGroup1Opcode ? 4 : 1;
    if (room < immAt + width) {
        return false;
    }
    const uint8_t modrm = p[prefix + 1];
    if ((modrm & kModMask) != kMod11 ||
        ((modrm >> kRegShift) & kRegMask) != kGroupAdd) {
        return false;
    }
    out.at = p;
    out.length = immAt + width;
    out.reg = ModrmRegister(modrm, rex, true);
    out.value = width == 4 ? U32(p + immAt) : p[immAt];
    return true;
}

// `8D /r` with a `[base + disp]` operand -- `lea r, [r + k]`, the other side of
// the chunk header: the allocator adds it to the memory the allocation returned,
// which is where the blocks begin.
//
// Not `LeaAt`: that shape is RIP-relative and this one is off a register, and the
// difference is not cosmetic.  A RIP-relative `lea` names a *static* -- the
// client's own tables -- and this is arithmetic on a value the function was just
// handed.
struct BaseLeaShape {
    const uint8_t* at = nullptr;
    size_t length = 0;
    int reg = -1;
    int base = -1;
    int64_t disp = 0;
};

bool BaseLeaAt(const uint8_t* p, size_t room, BaseLeaShape& out) {
    uint8_t rex = 0;
    const size_t prefix = RexPrefixAt(p, room, rex);
    if (room < prefix + 2 || p[prefix] != kLeaOpcode) {
        return false;
    }
    FieldShape field;
    if (!FieldAt(p + prefix + 1, room - prefix - 1, rex, field)) {
        return false;
    }
    out.at = p;
    out.length = prefix + 1 + field.length;
    out.reg = field.reg;
    out.base = field.base;
    out.disp = field.disp;
    return true;
}

// A dword field's `+ 1`: `FF /0 [base + disp]` -- the `inc` -- or `83 /0 ib` with
// an immediate of one, the `add` form.  Two encodings for the same reason §22's
// `cmp` has two: which one a compiler emits is code generation and the statement
// is the same either way.
//
// `FF /0` with mod 11 is `inc r32` and is refused by the field decode, and a
// `REX.W` is refused by `RexLengthAt` -- this shape is about a four-byte field and
// nothing else.
struct BumpShape {
    const uint8_t* at = nullptr;
    size_t length = 0;
    int base = -1;
    int64_t disp = 0;
};

bool BumpAt(const uint8_t* p, size_t room, BumpShape& out) {
    uint8_t rex = 0;
    const size_t prefix = RexLengthAt(p, room, rex);
    if (room < prefix + 2) {
        return false;
    }
    const uint8_t opcode = p[prefix];
    if (opcode != kJmpOpcode && opcode != kGroup1bOpcode) {
        return false;
    }
    FieldShape field;
    if (!FieldAt(p + prefix + 1, room - prefix - 1, rex, field) ||
        field.reg != kGroupAdd) {
        return false;
    }
    size_t length = prefix + 1 + field.length;
    if (opcode == kGroup1bOpcode) {
        if (room < length + 1 || p[length] != 1) {
            return false;
        }
        ++length;
    }
    out.at = p;
    out.length = length;
    out.base = field.base;
    out.disp = field.disp;
    return true;
}

// A register's `- 1`: `FF /1` (`dec r32`) or `83 /5 ib` with an immediate of one
// (`sub r32, 1`).  The same two encodings as `BumpAt`, on the other group field
// and with the mod that means a register rather than a field.
struct DecrementShape {
    const uint8_t* at = nullptr;
    size_t length = 0;
    int reg = -1;
};

bool DecrementAt(const uint8_t* p, size_t room, DecrementShape& out) {
    uint8_t rex = 0;
    const size_t prefix = RexLengthAt(p, room, rex);
    if (room < prefix + 2) {
        return false;
    }
    const uint8_t modrm = p[prefix + 1];
    if ((modrm & kModMask) != kMod11) {
        return false;
    }
    const uint8_t group = (modrm >> kRegShift) & kRegMask;
    size_t length = prefix + 2;
    if (p[prefix] == kJmpOpcode && group == kGroupDec) {
        // `dec r32`: the opcode and the modrm are the whole instruction
    } else if (p[prefix] == kGroup1bOpcode && group == kGroupSub) {
        if (room < length + 1 || p[length] != 1) {
            return false;
        }
        ++length;
    } else {
        return false;
    }
    out.at = p;
    out.length = length;
    out.reg = ModrmRegister(modrm, rex, true);
    return true;
}

// `39|3B /r` with mod 11 -- `cmp r32, r32`, the loop's test.
//
// Both registers come back because which of the two is the counter and which the
// bound is the compiler's business; what the rule asks is that the field it read
// is *one of them*, and the load that put it there is what says which.
struct RegCmpShape {
    const uint8_t* at = nullptr;
    size_t length = 0;
    int left = -1;
    int right = -1;
};

bool RegCmpAt(const uint8_t* p, size_t room, RegCmpShape& out) {
    uint8_t rex = 0;
    const size_t prefix = RexLengthAt(p, room, rex);
    if (room < prefix + 2 ||
        (p[prefix] != kCmpOpcode && p[prefix] != kCmpOtherOpcode)) {
        return false;
    }
    const uint8_t modrm = p[prefix + 1];
    if ((modrm & kModMask) != kMod11) {
        return false;
    }
    out.at = p;
    out.length = prefix + 2;
    out.left = (p[prefix] == kCmpOpcode) ? ModrmRegister(modrm, rex, true)
                                         : ModrmRegister(modrm, rex, false);
    out.right = (p[prefix] == kCmpOpcode) ? ModrmRegister(modrm, rex, false)
                                          : ModrmRegister(modrm, rex, true);
    return true;
}

// `72|7C rel8` or `0F 82|8C rel32` -- `jb`/`jl`, the branch a loop takes while
// its counter is still below its bound.
//
// The target comes back as an address so the caller can require it to be
// *backwards*, which is the whole of what makes this a loop rather than an early
// exit, and the two signednesses are accepted together because a `uint32_t`
// counter compared against a `uint32_t` bound is the same statement either way.
struct LessJumpShape {
    const uint8_t* at = nullptr;
    size_t length = 0;
    const uint8_t* target = nullptr;
};

bool LessJumpAt(const uint8_t* p, size_t room, LessJumpShape& out) {
    if (room >= 2 && (p[0] == kShortJbOpcode || p[0] == kShortJlOpcode)) {
        out.at = p;
        out.length = 2;
        out.target = p + 2 + static_cast<int8_t>(p[1]);
        return true;
    }
    if (room >= 6 && p[0] == kTwoBytePrefix &&
        (p[1] == kNearJbOpcode || p[1] == kNearJlOpcode)) {
        out.at = p;
        out.length = 6;
        out.target = p + 6 + static_cast<int32_t>(U32(p + 2));
        return true;
    }
    return false;
}

// `0F AF /r` -- `imul r32, r/m32`, the one multiply an allocator's `get` makes.
//
// `dst` is the modrm's `reg` field and the source is the `r/m`: either a field,
// in which case `src` stays -1 and `base`/`disp` carry the operand, or a
// register.  Which of the two the compiler chooses is not a difference in
// meaning -- the chunk's size is the product either way -- and it is not the
// compiler's only freedom here: the `REX` byte is accepted with or without `W`,
// because an `imul` of two four-byte values and one of two eight-byte ones are
// the same statement about a size that is about to be added to a pointer.
struct IMulShape {
    const uint8_t* at = nullptr;
    size_t length = 0;
    int dst = -1;
    int src = -1;
    int base = -1;
    int64_t disp = 0;
};

bool IMulAt(const uint8_t* p, size_t room, IMulShape& out) {
    uint8_t rex = 0;
    const size_t prefix = RexPrefixAt(p, room, rex);
    if (room < prefix + 3 || p[prefix] != kTwoBytePrefix ||
        p[prefix + 1] != kIMulOpcode) {
        return false;
    }
    const uint8_t modrm = p[prefix + 2];
    out.at = p;
    out.dst = ModrmRegister(modrm, rex, false);
    if ((modrm & kModMask) == kMod11) {
        out.src = ModrmRegister(modrm, rex, true);
        out.length = prefix + 3;
        return true;
    }
    FieldShape field;
    if (!FieldAt(p + prefix + 2, room - prefix - 2, rex, field)) {
        return false;
    }
    out.base = field.base;
    out.disp = field.disp;
    out.length = prefix + 2 + field.length;
    return true;
}

// `E8 rel32`, and where it lands, as an rva.
bool CallAt(const Image& img, const uint8_t* p, size_t room, uint64_t& target) {
    if (room < 5 || p[0] != kCallOpcode) {
        return false;
    }
    target = RvaOf(img, p) + 5 + static_cast<int32_t>(U32(p + 1));
    return true;
}

// `E9 rel32`, and where it lands, as an rva.  The same arithmetic as `CallAt`
// because it is the same relative displacement; what differs is the claim it
// supports, which is that the *function* the instruction is in continues into
// the target rather than returning here.
bool TailAt(const Image& img, const uint8_t* p, size_t room, uint64_t& target) {
    if (room < 5 || p[0] != kTailOpcode) {
        return false;
    }
    target = RvaOf(img, p) + 5 + static_cast<int32_t>(U32(p + 1));
    return true;
}

// Every `lea` in [begin, end) whose target is inside the image.
//
// A `lea` naming something outside every region is not an address this plugin can
// compare against anything, so it is dropped here rather than at four call
// sites.  The scan starts at every byte: a shape inside a longer instruction is
// found, and the counts are what decide whether that mattered.
std::vector<LeaShape> LeasIn(const Image& img, const uint8_t* begin,
                             const uint8_t* end) {
    std::vector<LeaShape> out;
    for (const uint8_t* p = begin; p < end; ++p) {
        LeaShape lea;
        if (!LeaAt(img, p, static_cast<size_t>(end - p), lea)) {
            continue;
        }
        if (AtRva(img, lea.target, 1) != nullptr) {
            out.push_back(lea);
        }
    }
    return out;
}

std::vector<MemShape> MemsIn(const uint8_t* begin, const uint8_t* end,
                             uint8_t opcode) {
    std::vector<MemShape> out;
    for (const uint8_t* p = begin; p < end; ++p) {
        MemShape mem;
        if (MemAt(p, static_cast<size_t>(end - p), opcode, mem)) {
            out.push_back(mem);
        }
    }
    return out;
}

// --- the derivation ---------------------------------------------------------

// The RTTI's own five numbers, each an rva.
struct Rtti {
    uint64_t descriptor = 0;
    uint64_t primaryCol = 0;
    uint64_t secondaryCol = 0;
    uint64_t vtable = 0;
    uint64_t subobjectVtable = 0;
};

// MSVC's layouts, as the compiler emits them.
//
// A TypeDescriptor is `[0x00] vftable, [0x08] spare, [0x10] name` -- which is
// why the name's address is not the descriptor's, and why the spare is checked:
// it is the compiler's own padding, it is zero in every type descriptor MSVC
// emits, so a nonzero qword there says that whatever this is, it is not one.
//
// A Complete Object Locator is `[0x00] signature(=1), [0x04] offset,
// [0x08] cdOffset, [0x0c] pTypeDescriptor, [0x10] pClassDescriptor,
// [0x14] pSelf`, all RVAs except the signature, and `pSelf` is the locator's own
// address -- the compiler's own statement of where it put it, which is checked
// below against where this file found it.
constexpr size_t kTypeNameOffset = 0x10;
constexpr size_t kTypeDescriptorSize = 0x18;
constexpr size_t kColSize = 0x18;
constexpr uint32_t kColSignature = 1;
constexpr size_t kColOffsetField = 0x04;
constexpr size_t kColTypeDescriptorField = 0x0c;
constexpr size_t kColClassDescriptorField = 0x10;
constexpr size_t kColSelfField = 0x14;

// The class's whole identity, or nothing.
bool ReadRtti(const Image& img, Rtti& out, std::string& error) {
    const char* const name = kTypeName;
    const size_t nameLen = std::strlen(name);
    const std::vector<uint64_t> names = FindInData(
        img, reinterpret_cast<const uint8_t*>(name), nameLen + 1);
    if (names.size() != 1) {
        error = "the image's data holds " + std::to_string(names.size()) +
                " occurrence(s) of \"" + name +
                "\"; the whole derivation hangs off this one string, and a "
                "client with two of them is a client whose second one this "
                "port cannot see -- refusing";
        return false;
    }
    out.descriptor = names[0] - kTypeNameOffset;

    const uint8_t* const td = AtData(img, out.descriptor, kTypeDescriptorSize);
    if (td == nullptr) {
        error = "the type descriptor at rva " + Hex(out.descriptor) +
                " is not " + Hex(kTypeDescriptorSize) +
                " bytes inside a data section";
        return false;
    }
    if (U64(td + 8) != 0) {
        error = "the type descriptor at rva " + Hex(out.descriptor) +
                " has a nonzero spare qword at +0x8; that slot is the "
                "compiler's padding and is zero in every type descriptor MSVC "
                "emits, so this is not one -- refusing";
        return false;
    }
    if (AtDataVa(img, U64(td), 8) == nullptr) {
        error = "the type descriptor at rva " + Hex(out.descriptor) +
                " has no `type_info` vtable in a data section; its first qword "
                "is " + Hex(U64(td)) + " -- refusing";
        return false;
    }

    // Every locator naming this descriptor, found by the one field that names it
    // and then validated around that field.
    //
    // Two are expected: the class's own, and the one for the base subobject at
    // `kSubobjectOffset`.  A third would mean a class laid out in a way this
    // module has no reading for, which is a refusal and not a choice.
    uint8_t needle[4];
    const uint32_t descriptorRva = static_cast<uint32_t>(out.descriptor);
    std::memcpy(needle, &descriptorRva, sizeof needle);
    std::vector<uint64_t> cols;
    for (uint64_t where : FindInData(img, needle, sizeof needle)) {
        if (where < kColTypeDescriptorField) {
            continue;
        }
        const uint64_t col = where - kColTypeDescriptorField;
        const uint8_t* const p = AtData(img, col, kColSize);
        if (p == nullptr || U32(p) != kColSignature ||
            U32(p + kColTypeDescriptorField) != descriptorRva) {
            continue;
        }
        if (U32(p + kColSelfField) != static_cast<uint32_t>(col)) {
            continue;  // the compiler disagrees about where this locator is
        }
        if (AtData(img, U32(p + kColClassDescriptorField), 4) == nullptr) {
            continue;
        }
        cols.push_back(col);
    }
    if (cols.size() != 2) {
        error = "the image holds " + std::to_string(cols.size()) +
                " complete object locator(s) naming the type descriptor at rva " +
                Hex(out.descriptor) +
                "; a class with one base has two -- its own and the base "
                "subobject's -- and this module has no reading for any other "
                "shape of class -- refusing";
        return false;
    }
    for (uint64_t col : cols) {
        const uint8_t* const p = AtData(img, col, kColSize);
        const uint32_t offset = U32(p + kColOffsetField);
        if (offset == 0) {
            out.primaryCol = col;
        } else if (offset == kSubobjectOffset) {
            out.secondaryCol = col;
        } else {
            error = "a complete object locator at rva " + Hex(col) +
                    " gives the class a base at offset " + Hex(offset) +
                    ", which is neither 0 nor the " + Hex(kSubobjectOffset) +
                    " this module is written for -- refusing";
            return false;
        }
    }

    // Each vtable, from the one qword in the image that names its locator.  The
    // qword is the slot *before* the vtable and the table begins after it, which
    // is the layout on x64: `[-1]` holds the locator and slot 0 is the first
    // virtual member.
    const uint64_t colRvas[2] = {out.primaryCol, out.secondaryCol};
    uint64_t* const vtables[2] = {&out.vtable, &out.subobjectVtable};
    for (int i = 0; i < 2; ++i) {
        const std::vector<uint64_t> slots = FindVaInData(
            img, VaOf(img.base) + colRvas[i]);
        if (slots.size() != 1) {
            error = "the image holds " + std::to_string(slots.size()) +
                    " qword(s) naming the complete object locator at rva " +
                    Hex(colRvas[i]) +
                    "; a vtable's [-1] slot is the only one there is -- "
                    "refusing";
            return false;
        }
        *vtables[i] = slots[0] + 8;
    }
    return true;
}

// The virtual members of a vtable, as addresses, up to the first slot that does
// not name code -- which is the locator of the next class, the null that ends
// the table, or the padding after it.
std::vector<uint64_t> EntriesOf(const Image& img, uint64_t vtable) {
    std::vector<uint64_t> out;
    for (size_t i = 0;; ++i) {
        const uint8_t* const p = AtData(img, vtable + 8 * i, 8);
        if (p == nullptr) {
            break;
        }
        const uint64_t entry = U64(p);
        const uint8_t* const code = AtVa(img, entry, 1);
        if (code == nullptr || RegionFor(img, code) != &img.text) {
            break;
        }
        out.push_back(entry);
    }
    return out;
}

// Whether the four instructions that make a constructor are all here.
//
// `lea rV, [rip+a]` -- the site that was found scanning for the vtable --
// `mov [rB], rV`, `lea rV2, [rip+b]` where `b` is the *base subobject's* vtable,
// and `mov [rB + 0x38], rV2`, with one `rB` across both stores.
//
// Every part of that is a relation between two things derived separately.  The
// second `lea`'s target comes from the other complete object locator, found and
// validated before any code was read; the 0x38 is the offset that locator
// states; and the base register is the one the *first* store used, which is the
// whole reason to believe the second store is into the same object.
//
// The order of the four is not asserted -- the window is `kCtorWindow` bytes --
// because which of two independent stores the compiler emits first is not
// something this plugin has any business requiring.
bool AmongLeas(const Image& img, const LeaShape& site, uint64_t subobjectVtable,
               const uint8_t* bodyEnd, std::string& detail) {
    const uint8_t* const begin = site.at;
    const uint8_t* limit = begin + kCtorWindow;
    if (limit > bodyEnd) {
        limit = bodyEnd;
    }

    // The store whose source is the register this site loaded, at offset 0: the
    // vtable going into `[this]`.
    int thisRegister = -1;
    for (const MemShape& store : MemsIn(begin, limit, kStoreOpcode)) {
        if (store.disp == 0 && store.reg == site.reg) {
            thisRegister = store.base;
            break;
        }
    }
    if (thisRegister < 0) {
        detail = "no store of r" + std::to_string(site.reg) +
                 " at offset 0 follows it";
        return false;
    }

    for (const LeaShape& base : LeasIn(img, begin, limit)) {
        if (base.target != subobjectVtable) {
            continue;
        }
        for (const MemShape& store : MemsIn(begin, limit, kStoreOpcode)) {
            if (store.disp == static_cast<int64_t>(kSubobjectOffset) &&
                store.reg == base.reg && store.base == thisRegister) {
                return true;
            }
        }
        detail = "the `lea` to the base subobject's vtable at rva " +
                 Hex(RvaOf(img, base.at)) +
                 " is not followed by a store of it at +" +
                 Hex(kSubobjectOffset) + " off the same object";
        return false;
    }
    detail = "no `lea` in the window names the base subobject's vtable at rva " +
             Hex(subobjectVtable);
    return false;
}

// --- the allocator's own layout (§23) ---------------------------------------
//
// The five fields of `CDataAllocator<CGNamePlateFrame>`, read out of the one
// function that touches all of them.  `nameplate_api.h` states the argument; what
// follows is the reading, and its shape is the one §21's has: each of the five is
// named by a *relation between instructions* that only it satisfies, and the
// answer is the set of displacements those relations name, held against the set
// of displacements the body touches at all.

// One access to a field of the allocator's `this`, in the order the body makes
// it.
struct ThisAccess {
    const uint8_t* at = nullptr;
    int base = -1;   // the register the field was addressed off
    int64_t disp = 0;
    bool store = false;
    size_t width = 0;
    int reg = -1;    // the register that carried the value, when one did
};

// Every field access off `this` in the body, in order.
//
// The walk is `ObjectWalk`'s, one byte at a time like every other scan in this
// file, and what it collects is the two `mov`s that address off a register the
// walk still holds -- at both widths -- plus the `+ 1` of the count, which is the
// one field the body writes without a `mov`.
//
// What it deliberately does not collect is the multiply's memory operand.  A
// `0F AF` is a third way to read a field, and a walk that listed every way would
// be a decoder; what keeps the omission from mattering is the caller, and it is
// the same claim §21 makes about the walk there: the *set* of displacements is
// compared against the five the relations name, so a field reached only by a
// shape that is missing makes the set too small, which is a refusal and not an
// offset.
//
// **One instruction, one access.**  The scan is at every byte, so a `mov` that
// carries a prefix is also read from its opcode one byte in, and that second
// reading is not a second access: `44 8B 47 08` is `mov r8d, [rdi + 8]`, and
// read from the `8B` it is `mov eax, [rdi + 8]` -- the same field, the same
// displacement, the register's extension bit dropped.  A walk that kept both
// hands the relations *two* candidates for one field, and the relations are
// keyed on the register: the load above is the loop's bound only because `r8d`
// is the register the loop decrements and compares, and its phantom is a
// candidate of its own the moment the count reaches the comparison.  The count
// is a refusal, so a body carrying this client's own `blocks_per_chunk` load
// would be refused for touching one field twice.
//
// The bytes a shape matched are therefore not read again.  That is a claim
// about instruction boundaries and not a decoder: a shape read from inside an
// instruction none of these five reads is still read, and what covers *that* is
// the caller again -- an extra displacement makes the set too large, which is
// also a refusal.
std::vector<ThisAccess> AllocatorFields(const Body& body) {
    std::vector<ThisAccess> out;
    ObjectWalk walk(kArgument0);
    const uint8_t* claimed = body.begin;
    for (const uint8_t* p = body.begin; p < body.end; ++p) {
        const size_t room = static_cast<size_t>(body.end - p);
        walk.Step(p, room);
        if (p < claimed) {
            continue;
        }
        MemShape mem;
        if (MemAt(p, room, kStoreOpcode, mem)) {
            claimed = p + mem.length;
            if (walk.Has(mem.base)) {
                out.push_back(ThisAccess{p, mem.base, mem.disp, true, sizeof(uint64_t), mem.reg});
            }
            continue;
        }
        if (MemAt(p, room, kLoadOpcode, mem)) {
            claimed = p + mem.length;
            if (walk.Has(mem.base)) {
                out.push_back(ThisAccess{p, mem.base, mem.disp, false, sizeof(uint64_t), mem.reg});
            }
            continue;
        }
        if (DwordMemAt(p, room, kStoreOpcode, mem)) {
            claimed = p + mem.length;
            if (walk.Has(mem.base)) {
                out.push_back(ThisAccess{p, mem.base, mem.disp, true, sizeof(uint32_t), mem.reg});
            }
            continue;
        }
        if (DwordMemAt(p, room, kLoadOpcode, mem)) {
            claimed = p + mem.length;
            if (walk.Has(mem.base)) {
                out.push_back(ThisAccess{p, mem.base, mem.disp, false, sizeof(uint32_t), mem.reg});
            }
            continue;
        }
        BumpShape bump;
        if (BumpAt(p, room, bump)) {
            claimed = p + bump.length;
            if (walk.Has(bump.base)) {
                out.push_back(ThisAccess{p, bump.base, bump.disp, true, sizeof(uint32_t), -1});
            }
        }
    }
    return out;
}

// How far past an access its shape's later legs may sit.
const uint8_t* WindowEnd(const Body& body, const uint8_t* from) {
    const uint8_t* limit = from + kAllocatorWindow;
    return limit > body.end ? body.end : limit;
}

// `block_size`: the stride of the free list's threading -- a dword off `this`
// loaded into a register, that register added to a pointer, and the sum stored
// through the pointer.
//
// The register *numbers* are the relation: the load's register is the add's
// destination, and the add's other operand is the base the sum is stored
// through, which is the next block.  That is `base + i * block_size` written one
// link at a time, and the displacement is the answer.
bool StrideOf(const Body& body, const ThisAccess& load, int64_t& disp) {
    const uint8_t* const limit = WindowEnd(body, load.at);
    for (const uint8_t* p = load.at; p < limit; ++p) {
        AddShape add;
        if (!AddAt(p, static_cast<size_t>(body.end - p), add) ||
            add.dst != load.reg) {
            continue;
        }
        for (const uint8_t* q = p; q < limit; ++q) {
            const size_t room = static_cast<size_t>(body.end - q);
            MemShape store;
            if (!(MemAt(q, room, kStoreOpcode, store) ||
                  DwordMemAt(q, room, kStoreOpcode, store))) {
                continue;
            }
            if (store.base != add.src || store.reg != add.dst) {
                continue;
            }
            disp = load.disp;
            return true;
        }
    }
    return false;
}

// `blocks_per_chunk`: the bound of a loop -- a dword off `this` loaded into a
// register, that register decremented by one, compared, and branched
// *backwards* on.
//
// Backwards is the half that makes it a bound.  A comparison against a field
// that branches forward is a test -- `if (active_count == 0)`, say -- and it is
// the loop this rule is looking for: the one that walks the blocks of a chunk.
bool BoundOf(const Body& body, const ThisAccess& load, int64_t& disp) {
    const uint8_t* const limit = WindowEnd(body, load.at);
    for (const uint8_t* p = load.at; p < limit; ++p) {
        DecrementShape dec;
        if (!DecrementAt(p, static_cast<size_t>(body.end - p), dec) ||
            dec.reg != load.reg) {
            continue;
        }
        for (const uint8_t* q = p; q < limit; ++q) {
            RegCmpShape cmp;
            if (!RegCmpAt(q, static_cast<size_t>(body.end - q), cmp) ||
                (cmp.left != load.reg && cmp.right != load.reg)) {
                continue;
            }
            for (const uint8_t* r = q; r < limit; ++r) {
                LessJumpShape jump;
                if (!LessJumpAt(r, static_cast<size_t>(body.end - r), jump) ||
                    jump.target > load.at) {
                    continue;  // a test, not the loop that comes back here
                }
                disp = load.disp;
                return true;
            }
        }
    }
    return false;
}

// `chunk_list`: the push -- a qword off `this` loaded into a register, stored
// through a *second* register, and that register stored back into the same
// field.
//
// The store into the new chunk is at offset 0, which is upstream's own
// `CDataChunk<T>::next_chunk`: the head of the list is written into the front of
// the chunk that is about to become the head.
bool PushOf(const Body& body, const ThisAccess& load, int64_t& disp) {
    const uint8_t* const limit = WindowEnd(body, load.at);
    for (const uint8_t* p = load.at; p < limit; ++p) {
        MemShape into;
        if (!MemAt(p, static_cast<size_t>(body.end - p), kStoreOpcode, into) ||
            into.reg != load.reg || into.disp != 0 || into.base == load.base) {
            continue;
        }
        for (const uint8_t* q = p; q < limit; ++q) {
            MemShape back;
            if (!MemAt(q, static_cast<size_t>(body.end - q), kStoreOpcode, back)) {
                continue;
            }
            if (back.base != load.base || back.disp != load.disp ||
                back.reg != into.base) {
                continue;
            }
            disp = load.disp;
            return true;
        }
    }
    return false;
}

// `free_list`: the pop -- a qword off `this` loaded into a register,
// dereferenced, and the dereference stored back into the same field.
//
// The dereference is at offset 0 and so is upstream's `CDataNode<T>`: a
// free block holds the link where its object will be, which is the union the
// upstream declares and the reason a freed block cannot be told from a live one
// by looking at it.
bool PopOf(const Body& body, const ThisAccess& load, int64_t& disp) {
    const uint8_t* const limit = WindowEnd(body, load.at);
    for (const uint8_t* p = load.at; p < limit; ++p) {
        MemShape node;
        if (!MemAt(p, static_cast<size_t>(body.end - p), kLoadOpcode, node) ||
            node.base != load.reg || node.disp != 0) {
            continue;
        }
        for (const uint8_t* q = p; q < limit; ++q) {
            MemShape back;
            if (!MemAt(q, static_cast<size_t>(body.end - q), kStoreOpcode, back)) {
                continue;
            }
            if (back.base != load.base || back.disp != load.disp ||
                back.reg != node.reg) {
                continue;
            }
            disp = load.disp;
            return true;
        }
    }
    return false;
}

// The field the nearest dword load before `at` put into `reg`, or -1 when no
// load off `this` did.
//
// Nearest and not only-before, because a register is loaded many times in a body
// this size and what the multiply's operand holds is what was put there last.
// Nothing here says the load was not overwritten by something this file does not
// read -- which is the same omission `ObjectWalk` makes, and it is safe for the
// same reason: what it feeds is a *cross-check* between two readings, and a
// wrong answer there refuses a client rather than moving an offset.
int64_t FieldLoadedInto(const std::vector<ThisAccess>& accesses, const uint8_t* at,
                        int reg) {
    int64_t disp = -1;
    for (const ThisAccess& a : accesses) {
        if (a.store || a.width != sizeof(uint32_t) || a.reg != reg || a.at >= at) {
            continue;
        }
        disp = a.disp;
    }
    return disp;
}

// The five fields, or false and why.  `body` is the allocator's own `get`.
bool ReadAllocatorLayout(const Image& img, const Body& body, AllocatorLayout& out,
                         std::string& error) {
    const uint64_t getRva = RvaOf(img, body.begin);
    const std::vector<ThisAccess> accesses = AllocatorFields(body);

    // The set, which is the whole of what makes the five below a binding: every
    // displacement the body touches off `this`, and nothing else.
    std::vector<int64_t> touched;
    for (const ThisAccess& a : accesses) {
        bool seen = false;
        for (int64_t d : touched) {
            seen = seen || d == a.disp;
        }
        if (!seen) {
            touched.push_back(a.disp);
        }
    }

    std::vector<int64_t> strides;
    std::vector<int64_t> bounds;
    std::vector<int64_t> bumps;
    std::vector<int64_t> pushes;
    std::vector<int64_t> pops;
    for (const ThisAccess& a : accesses) {
        int64_t disp = 0;
        if (!a.store && a.width == sizeof(uint32_t)) {
            if (StrideOf(body, a, disp)) {
                strides.push_back(disp);
            }
            if (BoundOf(body, a, disp)) {
                bounds.push_back(disp);
            }
        }
        if (a.store && a.width == sizeof(uint32_t) && a.reg < 0) {
            bumps.push_back(a.disp);
        }
        if (!a.store && a.width == sizeof(uint64_t)) {
            if (PushOf(body, a, disp)) {
                pushes.push_back(disp);
            }
            if (PopOf(body, a, disp)) {
                pops.push_back(disp);
            }
        }
    }

    const auto refuse = [&](const char* what, size_t count, const char* rest) {
        error = "the allocator's `get` at rva " + Hex(getRva) + " has " +
                std::to_string(count) + " field(s) that are " + what +
                "; upstream's `CDataAllocator<T>` has one of each and this "
                "module will not pick between candidates -- refusing" + rest;
        return false;
    };
    if (strides.size() != 1) {
        return refuse("the stride of the free list's threading", strides.size(), "");
    }
    if (bounds.size() != 1) {
        return refuse("the bound of a loop that walks a chunk's blocks",
                      bounds.size(), "");
    }
    if (bumps.size() != 1) {
        return refuse("a `+ 1` written to a dword field", bumps.size(), "");
    }
    if (pushes.size() != 1) {
        return refuse("the push of a chunk onto the chunk list", pushes.size(), "");
    }
    if (pops.size() != 1) {
        return refuse("the pop of a node off the free list", pops.size(), "");
    }

    // The five, held against the set.  The comparison is a containment in one
    // direction and a count in the other, and the count is what rules out a
    // repeat: five relations that named only four distinct displacements could
    // not cover five distinct ones, so a repeat is refused here rather than
    // checked for.
    const int64_t named[5] = {strides[0], bounds[0], bumps[0], pushes[0], pops[0]};
    bool same = touched.size() == 5;
    for (int64_t d : touched) {
        bool found = false;
        for (int64_t n : named) {
            found = found || n == d;
        }
        same = same && found;
    }
    if (!same) {
        std::string why;
        for (int64_t d : touched) {
            why += (why.empty() ? "" : ", ") + Hex(static_cast<uint64_t>(d));
        }
        error = "the allocator's `get` at rva " + Hex(getRva) +
                " touches the displacements " + why + " off `this`, and the five "
                "relations name " + Hex(static_cast<uint64_t>(strides[0])) + ", " +
                Hex(static_cast<uint64_t>(bounds[0])) + ", " +
                Hex(static_cast<uint64_t>(bumps[0])) + ", " +
                Hex(static_cast<uint64_t>(pushes[0])) + " and " +
                Hex(static_cast<uint64_t>(pops[0])) +
                "; `CDataAllocator<T>` has five fields and its `get` touches all "
                "five and nothing else -- refusing";
        return false;
    }
    for (int64_t n : named) {
        if (n < 0) {
            error = "the allocator's `get` at rva " + Hex(getRva) +
                    " reaches a field at a negative displacement (" +
                    Hex(static_cast<uint64_t>(n)) + ") -- refusing";
            return false;
        }
    }

    // The chunk's size, which is the product of the two four-byte fields.
    //
    // The operands are read as the fields the two registers were loaded from --
    // the destination register's, and the source's when the source is a register
    // rather than memory -- and *which* of the two is which is not asserted,
    // because the encoding decides which operand the memory form can name and
    // multiplication does not care.
    //
    // Counted the way the accesses above are, and for the same reason: an
    // `imul` with a prefix contains a second reading of itself one byte in --
    // `41 0F AF C1` is `imul eax, r9d`, and from the `0F` it is `imul eax,
    // ecx`, the same instruction with the extension bit dropped -- and the two
    // readings name *different* source registers, so unlike §19's `add` they
    // cannot be required to agree.  Both are readings of one multiply, so the
    // bytes a match covers are not read again; a body with one multiply has
    // exactly one, and a body with none still has none.
    IMulShape multiply;
    size_t multiplies = 0;
    const uint8_t* claimed = body.begin;
    for (const uint8_t* p = body.begin; p < body.end; ++p) {
        if (p < claimed) {
            continue;
        }
        IMulShape found;
        if (!IMulAt(p, static_cast<size_t>(body.end - p), found)) {
            continue;
        }
        claimed = p + found.length;
        multiply = found;
        ++multiplies;
    }
    if (multiplies != 1) {
        error = "the allocator's `get` at rva " + Hex(getRva) + " has " +
                std::to_string(multiplies) +
                " multiply/multiplies; `CDataAllocator<T>::get` computes the "
                "size of a chunk as `block_size * blocks_per_chunk` and that is "
                "one `imul` -- refusing";
        return false;
    }
    const int64_t lhs = FieldLoadedInto(accesses, multiply.at, multiply.dst);
    const int64_t rhs = multiply.src >= 0
                            ? FieldLoadedInto(accesses, multiply.at, multiply.src)
                            : multiply.disp;
    const bool product = (lhs == strides[0] && rhs == bounds[0]) ||
                         (lhs == bounds[0] && rhs == strides[0]);
    if (!product) {
        error = "the multiply in the allocator's `get` at rva " +
                Hex(RvaOf(img, multiply.at)) + " takes its operands from the "
                "fields at " + Hex(static_cast<uint64_t>(lhs)) + " and " +
                Hex(static_cast<uint64_t>(rhs)) +
                ", which are not the stride (" +
                Hex(static_cast<uint64_t>(strides[0])) + ") and the bound (" +
                Hex(static_cast<uint64_t>(bounds[0])) +
                ") the relations above named; a chunk is `block_size * "
                "blocks_per_chunk` bytes and the client's own multiply is where "
                "that is a fact -- refusing";
        return false;
    }

    // The chunk header, from the two sides of the allocation.
    //
    // The call is the body's first, which is the allocation: the client's
    // `get` computes the size, allocates, and then may zero the node it hands
    // back, and the only other call in the body is that `memset`.  The window
    // before it holds the constant added to the size and the window after it the
    // constant added to the result, and the two have to be the same number --
    // which is `sizeof(CDataChunk<T>*)`, because the header is the pointer the
    // chunk list threads through.
    //
    // The search is for the byte `E8` and not for a call, because a call is what
    // this scan cannot see: an instruction's modrm byte can be `E8` too (`83 /5
    // ib`, the compiler's `sub r32, 1`), and a body whose first `E8` is one of
    // those is refused rather than read, which is why the refusal below names
    // the byte.  That is the same trade the rest of this file makes: the reading
    // is of a byte sequence a body can be *checked* against, and a body that
    // stops satisfying it is a refusal and not a guess.
    const uint8_t* allocation = nullptr;
    for (const uint8_t* p = body.begin; p < body.end; ++p) {
        uint64_t target = 0;
        if (CallAt(img, p, static_cast<size_t>(body.end - p), target)) {
            allocation = p;
            break;
        }
    }
    if (allocation == nullptr) {
        error = "the allocator's `get` at rva " + Hex(getRva) +
                " makes no call; the chunk it hands its blocks out of is one "
                "allocation and the header it keeps in front of them is read "
                "either side of it -- refusing";
        return false;
    }
    const uint8_t* const callEnd = allocation + 5;
    const uint8_t* const before =
        (allocation - body.begin > static_cast<ptrdiff_t>(kChunkHeaderWindow))
            ? allocation - kChunkHeaderWindow
            : body.begin;
    const uint8_t* const after = WindowEnd(body, callEnd);

    // "One constant" rather than "one instruction", because these shapes are
    // read at every byte and a `REX.W` form contains a second, shorter reading
    // of itself one byte in: `48 83 C1 08` is `add rcx, 8`, and `83 C1 08` is
    // the same instruction read from its opcode, its register and its immediate,
    // all three of which agree.  The agreement is the claim.
    size_t sizeSites = 0;
    uint32_t header = 0;
    bool agree = true;
    for (const uint8_t* p = before; p < allocation; ++p) {
        AddImmShape add;
        if (!AddImmAt(p, static_cast<size_t>(body.end - p), add)) {
            continue;
        }
        header = (sizeSites == 0) ? add.value : header;
        agree = agree && add.value == header;
        ++sizeSites;
    }
    size_t blockSites = 0;
    for (const uint8_t* p = callEnd; p < after; ++p) {
        BaseLeaShape lea;
        if (!BaseLeaAt(p, static_cast<size_t>(body.end - p), lea) ||
            lea.base != kReturn) {
            continue;
        }
        agree = agree && lea.disp == static_cast<int64_t>(header);
        ++blockSites;
    }
    if (sizeSites == 0 || blockSites == 0 || !agree) {
        error = "the allocator's `get` at rva " + Hex(getRva) + " has " +
                std::to_string(sizeSites) + " `add r, imm8` in the " +
                Hex(kChunkHeaderWindow) + " bytes before the `E8` at rva " +
                Hex(RvaOf(img, allocation)) + " and " + std::to_string(blockSites) +
                " `lea r, [rax + k]` in the " + Hex(kChunkHeaderWindow) +
                " after it (agreeing: " + (agree ? "yes" : "no") +
                "); the chunk header is one constant added to the size on the way "
                "in and to the memory on the way out, and it is the only thing in "
                "the body that is -- refusing";
        return false;
    }
    if (header != sizeof(void*)) {
        error = "the allocator's `get` at rva " + Hex(getRva) +
                " adds " + Hex(header) +
                " to a chunk's size and to the memory it came back in; the "
                "header is the pointer the chunk list threads through, so it is " +
                Hex(sizeof(void*)) + " bytes wide in this client -- refusing";
        return false;
    }

    out.blockSize = static_cast<uint32_t>(strides[0]);
    out.blocksPerChunk = static_cast<uint32_t>(bounds[0]);
    out.activeCount = static_cast<uint32_t>(bumps[0]);
    out.chunkList = static_cast<uint32_t>(pushes[0]);
    out.freeList = static_cast<uint32_t>(pops[0]);
    out.chunkHeader = header;
    return true;
}

// --- the module's state -----------------------------------------------------

Targets g_targets;
bool g_ready = false;

// `image::FunctionExtent` behind the callback `CheckIn` takes.
bool BodyFromPdata(const uint8_t* at, Body& out) {
    image::Extent extent;
    if (!image::FunctionExtent(at, extent)) {
        return false;
    }
    out.begin = extent.begin;
    out.end = extent.end;
    return true;
}

}  // namespace

bool CheckIn(const Image& image, BodyLookup body, Targets& out,
             std::string& error) {
    out = Targets{};
    if (image.base == nullptr || body == nullptr || image.text.size() == 0 ||
        image.dataCount == 0) {
        error = "the image has no base, no executable bytes or no data";
        return false;
    }
    const uint8_t* const textEnd = image.text.end;

    Rtti rtti;
    if (!ReadRtti(image, rtti, error)) {
        return false;
    }

    // The virtual members, which are the whole of what separates a constructor
    // from the deleting destructor below.
    const std::vector<uint64_t> entries = EntriesOf(image, rtti.vtable);
    if (entries.empty()) {
        error = "the vtable at rva " + Hex(rtti.vtable) +
                " has no entry naming code; slot 0 of a vtable for a class "
                "with virtual members is a function -- refusing";
        return false;
    }

    // Every function slot 0 reaches: the outlined half of a destructor.
    //
    // "Not in the vtable" was enough to separate a constructor from the
    // deleting destructor for as long as the destructor's body was inlined
    // into the slot's function.  build-8 keeps it outlined -- slot 0 is a
    // thunk whose `call` lands on a function that stores both vtables and is
    // not itself a vtable entry -- so the filter below also has to ask
    // whether a virtual member *reaches* the candidate.  The reach is read
    // from slot 0 alone, because slot 0 is the function whose body is the
    // destructor's and the only entry measured to have an outlined body.
    std::vector<uint64_t> outlinedBodies;
    {
        // `entries` holds addresses, not RVAs: `AtVa` is the lookup that takes
        // one.  Reading slot 0 through `AtRva` here was this landing's one
        // live bug, and the fixture is what found it -- the outlined body was
        // never collected, so the destructor's body looked like a second
        // constructor on the shape that exists to prove it does not.
        const uint8_t* const slot0 = AtVa(image, entries[0], 1);
        Body slot0Body;
        if (slot0 != nullptr && body(slot0, slot0Body) &&
            slot0Body.begin == slot0 && slot0Body.end > slot0 &&
            slot0Body.begin >= image.text.begin && slot0Body.end <= textEnd) {
            for (const uint8_t* p = slot0Body.begin; p < slot0Body.end; ++p) {
                uint64_t target = 0;
                const size_t room = static_cast<size_t>(slot0Body.end - p);
                if ((CallAt(image, p, room, target) ||
                     TailAt(image, p, room, target)) &&
                    AtRva(image, target, 1) != nullptr) {
                    outlinedBodies.push_back(target);
                }
            }
        }
    }

    // Every `lea` in `.text` naming the primary vtable, filtered to the one that
    // is a constructor.  The scan is one pass over the section and the filter is
    // applied as it goes, because the alternative -- every `lea` in the section,
    // then the ones that match -- is a vector of tens of thousands of shapes to
    // answer a question about two of them.
    std::vector<const uint8_t*> ctors;
    size_t naming = 0;
    std::string detail;
    for (const uint8_t* p = image.text.begin; p < textEnd; ++p) {
        LeaShape site;
        if (!LeaAt(image, p, static_cast<size_t>(textEnd - p), site) ||
            site.target != rtti.vtable) {
            continue;
        }
        ++naming;
        Body b;
        if (!body(site.at, b) || b.begin > site.at || b.end <= site.at ||
            b.begin < image.text.begin || b.end > textEnd) {
            error = "the `lea` at rva " + Hex(RvaOf(image, site.at)) +
                    " names the vtable but is not inside a function the "
                    "exception directory describes";
            return false;
        }
        // A virtual member is in the vtable and a constructor is not, which is
        // the one thing about either of these two functions that is not a byte
        // of it.  On every release measured the other site is slot 0 -- the
        // deleting destructor -- and it writes both vtables exactly as the
        // constructor does, because a destructor restores them before running
        // the base destructors.
        bool virtualMember = false;
        for (uint64_t entry : entries) {
            if (entry == VaOf(b.begin)) {
                virtualMember = true;
                break;
            }
        }
        if (virtualMember) {
            continue;
        }
        // ... and a function a virtual member reaches is the other half of the
        // same fact when the body is outlined: the slot is the thunk and this
        // is the body, which also stores both vtables and also is not in the
        // vtable.
        bool outlined = false;
        for (uint64_t target : outlinedBodies) {
            if (target == RvaOf(image, b.begin)) {
                outlined = true;
                break;
            }
        }
        if (outlined) {
            continue;
        }
        std::string why;
        if (AmongLeas(image, site, rtti.subobjectVtable, b.end, why)) {
            ctors.push_back(b.begin);
        } else {
            detail = why;
        }
    }
    if (ctors.size() != 1) {
        error = "of the " + std::to_string(naming) +
                " `lea` site(s) in .text naming the vtable at rva " +
                Hex(rtti.vtable) + ", " + std::to_string(ctors.size()) +
                " look like a constructor; expected exactly one -- a "
                "constructor stores the vtable at [this] and the base "
                "subobject's at [this + " + Hex(kSubobjectOffset) +
                "], and the deleting destructor that also stores both is in "
                "the vtable while a constructor is not -- or is the outlined "
                "body slot 0 calls.  Last rejection: " + detail;
        return false;
    }
    const uint8_t* const ctor = ctors[0];
    const uint64_t ctorRva = RvaOf(image, ctor);

    // The functions that reach a target, by `call` or by the tail `jmp` a
    // compiler emits when the target is the last thing a function does.
    //
    // Tail jumps are here because build-8 reaches the constructor with one:
    // the client's create-or-update path no longer builds the plate inline but
    // calls a helper, and that helper's last instruction is `jmp` into the
    // constructor.  A scan that knew only `call` saw no builder on that
    // release at all, which is the break this rule was widened for.
    const auto reaching = [&](const uint8_t* target, std::vector<Body>& out) {
        const uint64_t targetRva = RvaOf(image, target);
        for (const uint8_t* p = image.text.begin; p < textEnd; ++p) {
            uint64_t at = 0;
            const size_t room = static_cast<size_t>(textEnd - p);
            if ((!CallAt(image, p, room, at) && !TailAt(image, p, room, at)) ||
                at != targetRva) {
                continue;
            }
            Body b;
            if (!body(p, b) || b.begin > p || b.end <= p ||
                b.begin < image.text.begin || b.end > textEnd) {
                error = "the call at rva " + Hex(RvaOf(image, p)) +
                        " reaches rva " + Hex(targetRva) +
                        " but is not inside a function the exception directory "
                        "describes";
                return false;
            }
            if (b.begin == target) {
                continue;  // a function reaching itself is not a caller
            }
            bool seen = false;
            for (const Body& other : out) {
                seen = seen || other.begin == b.begin;
            }
            if (!seen) {
                out.push_back(b);
            }
        }
        return true;
    };

    // The builder: the one function that constructs a plate, and the only
    // route this file has to the allocator.
    //
    // On seven of the nine releases measured -- everything before build-8
    // and build-10 -- this is the same function as the factory below: the
    // create-or-update path allocates, constructs and hands the plate over
    // itself.  On build-8 and build-9 the compiler split that: a helper
    // allocates and tail-jumps into the constructor, and the path that caches
    // the plate on its unit calls the helper.  Both are read here as the same
    // two facts -- the constructor has one builder, and the builder has one
    // caller.
    std::vector<Body> builders;
    if (!reaching(ctor, builders)) {
        return false;
    }
    if (builders.size() != 1) {
        error = "the constructor at rva " + Hex(ctorRva) + " has " +
                std::to_string(builders.size()) +
                " distinct caller(s) in .text, counting tail jumps; the "
                "function that allocates and constructs the plate is the one "
                "the allocator is derived from, and it has to be the only one "
                "-- refusing";
        return false;
    }
    const Body builder = builders[0];

    // The allocation: one call whose third argument is a `lea` naming the
    // class's own type-descriptor *name* -- the compiler's mangled string, which
    // is what an allocator is handed together with the class it is for -- and
    // whose first argument is a `lea` into writable data.
    //
    // An argument `lea` belongs to the *nearest* call after it, because
    // arguments are set up after the previous call returns -- and here that
    // bound is not a refinement, it is what the count rests on.  The client
    // allocates and then immediately constructs:
    //
    //     lea r8, [name]        ; C-0x10
    //     lea rcx, [cell]       ; C-7
    //     call allocator        ; C
    //     mov rcx, rax          ; the object comes back in rax
    //     mov r8, rbx
    //     call constructor      ; C+0x10
    //
    // The constructor call is 0x10 bytes after the allocator call, so those two
    // `lea`s sit inside *its* window as well, and a window measured backwards
    // from the call alone counts two allocations and refuses every client.  So
    // the window starts at the end of the previous qualifying call, and the
    // qualified call moves it: the constructor's own window holds no `lea` at
    // all, because everything before it was the allocator's.
    const uint64_t nameRva = rtti.descriptor + kTypeNameOffset;
    const uint8_t* allocator = nullptr;
    const uint8_t* allocationCall = nullptr;
    uint64_t allocatorTarget = 0;
    const uint8_t* floor = builder.begin;
    size_t allocations = 0;
    for (const uint8_t* p = builder.begin; p < builder.end; ++p) {
        if (p < floor) {
            continue;
        }
        uint64_t target = 0;
        if (!CallAt(image, p, static_cast<size_t>(builder.end - p), target)) {
            continue;
        }
        const uint8_t* const window =
            static_cast<size_t>(p - floor) < kArgumentWindow ? floor
                                                             : p - kArgumentWindow;
        const uint8_t* cell = nullptr;
        bool named = false;
        for (const LeaShape& lea : LeasIn(image, window, p)) {
            if (lea.reg == kArgument2 && lea.target == nameRva) {
                named = true;
            }
            if (lea.reg == kArgument0) {
                cell = AtRva(image, lea.target, 1);
            }
        }
        if (!named || cell == nullptr || !IsWritable(image, cell)) {
            continue;
        }
        ++allocations;
        allocator = cell;
        allocationCall = p;
        allocatorTarget = target;
        floor = p + 5;  // the next call's arguments start after this one
    }
    if (allocations != 1) {
        error = "the function that constructs the plate at rva " +
                Hex(RvaOf(image, builder.begin)) + " has " +
                std::to_string(allocations) +
                " call(s) with a `lea` into writable data and a `lea` naming "
                "the class's type descriptor among their arguments (the "
                "arguments being the " + Hex(kArgumentWindow) +
                " bytes between the previous call and the call); the allocator "
                "is the one the class is allocated from, and there is one -- "
                "refusing";
        return false;
    }

    // The field the factory both reads and writes: `unit->nameplate_`, where the
    // client caches the plate it just made so that the next call updates instead
    // of creating one.  Read *and* written is the claim -- a field only written
    // is state being set and one only read is somebody else's -- and it is what
    // makes this a member of the object the factory was called with rather than
    // a spill slot, which is why the two frame registers are excluded.
    //
    // The store has to be a store *of the plate*, and that is the part the
    // pairing alone cannot say.  It is the module's own `ObjectWalk`: seeded with
    // the register a call returns in, re-seeded by each call, grown by register
    // moves and cleared by loads.  A store counts only when its source register
    // is named by that walk.  Without this, every store-and-load pair off an
    // object register qualifies -- the self-compiled image has four of them in
    // this function (two through `rdx`, two through `rbx`) and the refusal that
    // followed was the count, not a widened signature.
    //
    // Which function is asked is the split above: when the builder and the
    // create-or-update path are one function, the field is in it; when they are
    // two, the builder is an allocation-and-construction helper with no state
    // of its own and the field is in its caller.  A builder that had such a
    // field of its own would be refused by the count in that caller's body,
    // rather than misread -- the shape is asserted, not searched for.
    const auto fieldPair = [&](const Body& fn, int64_t& at) {
        const std::vector<MemShape> loads =
            MemsIn(fn.begin, fn.end, kLoadOpcode);
        ObjectWalk plate(kReturn);
        bool started = false;
        size_t count = 0;
        for (const uint8_t* p = fn.begin; p < fn.end; ++p) {
            const size_t room = static_cast<size_t>(fn.end - p);
            uint64_t target = 0;
            if (CallAt(image, p, room, target)) {
                plate = ObjectWalk(kReturn);
                started = true;
                continue;
            }
            if (!started) {
                continue;
            }
            MemShape store;
            if (MemAt(p, room, kStoreOpcode, store) &&
                store.base != kRsp && store.base != kRbp &&
                plate.Has(store.reg)) {
                for (const MemShape& load : loads) {
                    if (load.base == store.base && load.disp == store.disp) {
                        at = store.disp;
                        ++count;
                        break;
                    }
                }
            }
            plate.Step(p, room);
        }
        return count;
    };
    int64_t slot = 0;
    size_t found = fieldPair(builder, slot);
    Body factory = builder;
    const uint8_t* buildTarget = ctor;
    if (found == 0) {
        // The split shape: the helper has no field, so its one caller is the
        // create-or-update path.  That caller is what `factory` names, and the
        // helper is what the factory *calls*, which is where §21's handoff
        // search starts from.
        std::vector<Body> callers;
        if (!reaching(builder.begin, callers)) {
            return false;
        }
        if (callers.size() != 1) {
            error = "the function that constructs the plate at rva " +
                    Hex(RvaOf(image, builder.begin)) + " has " +
                    std::to_string(callers.size()) +
                    " distinct caller(s) in .text; the create-or-update path "
                    "that caches the plate on its unit is the one the plate's "
                    "field is derived from, and it has to be the only one -- "
                    "refusing";
            return false;
        }
        factory = callers[0];
        buildTarget = builder.begin;
        found = fieldPair(factory, slot);
    }
    if (found != 1) {
        error = "the create-or-update path at rva " +
                Hex(RvaOf(image, factory.begin)) + " has " +
                std::to_string(found) +
                " field(s) it both loads and stores off an object register; "
                "the plate's own field is the one that is both, and it is the "
                "only one -- refusing";
        return false;
    }

    if (slot < 0) {
        error = "the factory's plate field is at a negative offset (-" +
                Hex(static_cast<uint64_t>(-slot)) + ") -- refusing";
        return false;
    }

    // --- the frame's own layout (§21) ----------------------------------------
    //
    // The class's instances are what no RTTI describes, and the factory's own
    // bytes are where the first of the two offsets comes from.  Having
    // constructed the frame, it caches it on the unit and then hands both the
    // frame and the unit to the frame's set-unit:
    //
    //     call constructor          ; the plate comes back in rax
    //     mov r9, rax               ; ... kept in a register of its own
    //     mov [rbx + 0x1470], r9    ; unit->nameplate_, whose offset is the
    //     mov rcx, r9               ;   check just above
    //     call set-unit             ; (plate, unit)
    //
    // On build-8 the first line reads `call construct-helper`, and the
    // helper tail-jumps into the constructor; the three lines after it are
    // unchanged, because the call's result is in `rax` whichever function
    // produced it.  That is why the search below is anchored on the build
    // call and not on the constructor's own call site.
    //
    // and the callee stores the unit's guid into the frame.  What that gives
    // this module is not a function the plugin needs to call but a *field offset*:
    // among everything the callee does in its first bytes, exactly one store
    // takes its value from a double dereference through the second argument,
    // and the displacement it writes to is `owner_guid_`.
    //
    // The dereference is the plugin's own object layer seen from the other end --
    // a unit's guid is inside its *entry*, which the plugin reaches as
    // `EntryGuid(unit)` -- so the derivation reports the offset it read through
    // rather than assuming it, and `objectEntryOffset` is that number.  It is
    // the one thing in this file a second module also answers.
    //
    // The call searched for is the one into whatever *constructs* the plate:
    // the constructor itself when the factory builds it inline, and the
    // construct helper when build-8's split shape interposes one.  Either way
    // the plate comes back in `rax` and the bytes after the call are the
    // handoff's.
    const uint8_t* buildCall = nullptr;
    const uint64_t buildRva = RvaOf(image, buildTarget);
    for (const uint8_t* p = factory.begin; p + 5 <= factory.end; ++p) {
        uint64_t target = 0;
        if (CallAt(image, p, static_cast<size_t>(factory.end - p), target) &&
            target == buildRva) {
            buildCall = p;
            break;
        }
    }
    if (buildCall == nullptr) {
        error = "the factory at rva " + Hex(RvaOf(image, factory.begin)) +
                " does not call the function that constructs the plate (rva " +
                Hex(buildRva) +
                ") -- and the frame's own layout is read out of what follows "
                "that call -- refusing";
        return false;
    }

    // The call the plate goes to, found by following the register the
    // constructor's result came back in: the call whose first argument *is* one
    // of the registers the plate is in.  Nothing about the callee is assumed
    // here -- not its address, not its size -- which is the point, because the
    // offset below is derived from it and a derivation that started from a
    // known address would be a lookup.
    //
    // The test is on `rcx` itself and not on the nearest `mov rcx, rX` before
    // the call, and the difference is the whole of what this landing measured.
    // The factory calls three more things on the plate after handing it over,
    // and it reaches them by reloading `rcx` out of the unit's own slot; a test
    // that scanned backwards for a move would step over those loads -- they are
    // not moves -- and find the handoff's `mov rcx, r9` still standing, so every
    // one of the three would come back a second handoff.  Asking the walk
    // instead needs the walk to read loads, which `ObjectWalk::Step` now does,
    // and then the question is the plain one: does `rcx` hold the plate here?
    const uint8_t* const afterBuild = buildCall + 5;
    const uint8_t* setUnitLimit = afterBuild + kSetUnitWindow;
    if (setUnitLimit > factory.end) {
        setUnitLimit = factory.end;
    }
    const uint8_t* setUnit = nullptr;
    uint64_t setUnitTarget = 0;
    size_t setUnitCalls = 0;
    {
        ObjectWalk plate(kReturn);
        for (const uint8_t* p = afterBuild; p < setUnitLimit; ++p) {
            plate.Step(p, static_cast<size_t>(setUnitLimit - p));
            uint64_t target = 0;
            if (!CallAt(image, p, static_cast<size_t>(setUnitLimit - p), target)) {
                continue;
            }
            if (!plate.Has(kArgument0)) {
                continue;
            }
            ++setUnitCalls;
            setUnit = p;
            setUnitTarget = target;
        }
    }
    if (setUnitCalls != 1) {
        error = "of the calls in the " + Hex(kSetUnitWindow) +
                " bytes after the plate's construction call, " +
                std::to_string(setUnitCalls) +
                " take the new plate as their first argument; the client sets a "
                "plate on its unit exactly once, and the frame's owner guid is "
                "read out of that call -- refusing";
        return false;
    }

    // The *callee's* body, not the call site's.
    //
    // `body` answers "which function contains this address", so asking it about
    // the call names the factory -- and every byte read below would then be the
    // factory's, where the shape being looked for is not.  The question is about
    // the function the call *reaches*, so it is asked about the target rva, and
    // the answer has to begin exactly there: a call lands on a function's first
    // byte, and a body that begins after it is a call into the middle of one.
    const uint8_t* const setUnitEntry = AtRva(image, setUnitTarget, 1);
    Body setUnitBody;
    if (setUnitEntry == nullptr || !body(setUnitEntry, setUnitBody) ||
        setUnitBody.begin != setUnitEntry || setUnitBody.end <= setUnitEntry ||
        setUnitBody.begin < image.text.begin || setUnitBody.end > textEnd) {
        error = "the call at rva " + Hex(RvaOf(image, setUnit)) +
                " reaches rva " + Hex(setUnitTarget) +
                ", which the exception directory does not answer for as the "
                "start of a function -- and the frame's owner guid is read out "
                "of that function's own bytes -- refusing";
        return false;
    }

    // The store, and the dereference it takes its value from.  Every
    // displacement here is the client's: nothing in this file knows that a
    // unit's entry is 0x10 bytes in, and if the client moved it, the number
    // this reports would move with it -- which is what makes the plugin's other
    // measurement of the same field a check rather than a restatement.
    const uint8_t* fieldLimit = setUnitBody.begin + kFieldWindow;
    if (fieldLimit > setUnitBody.end) {
        fieldLimit = setUnitBody.end;
    }
    const std::vector<MemShape> unitLoads =
        MemsIn(setUnitBody.begin, fieldLimit, kLoadOpcode);
    const std::vector<MemShape> frameStores =
        MemsIn(setUnitBody.begin, fieldLimit, kStoreOpcode);
    std::vector<int64_t> guidOffsets;
    int64_t entryOffset = 0;
    for (const MemShape& entry : unitLoads) {
        if (entry.base != kArgument1 || entry.disp <= 0) {
            continue;  // not `mov rX, [rdx + d]` off the second argument
        }
        for (const MemShape& guid : unitLoads) {
            if (guid.base != entry.reg || guid.disp != 0) {
                continue;  // not `mov rY, [rX]` -- the entry the guid is in
            }
            for (const MemShape& store : frameStores) {
                if (store.base != kArgument0 || store.reg != guid.reg ||
                    store.disp <= 0) {
                    continue;  // not `mov [rcx + d], rY` -- the field
                }
                guidOffsets.push_back(store.disp);
                entryOffset = entry.disp;
            }
        }
    }
    if (guidOffsets.size() != 1) {
        error = "the function the factory calls at rva " + Hex(setUnitTarget) +
                " has " + std::to_string(guidOffsets.size()) + " store(s) in its "
                "first " + Hex(kFieldWindow) +
                " bytes of a unit's guid into its first argument; a frame caches "
                "the one unit it belongs to, and one store is what that looks "
                "like -- refusing";
        return false;
    }
    const int64_t guidOffset = guidOffsets[0];

    // The four bytes upstream stores the plate's id in.
    //
    // Not a field the client has a name for: it is the padding between the
    // frame's link node and its guid, and the evidence is the *absence* of a
    // store.  The constructor initializes the frame's members in order, so the
    // hole starts where the last store below the guid ended -- and what bounds
    // it from the other side is upstream's own member order, whose id sits
    // immediately before `owner_guid_` with any alignment padding after it.
    //
    // Which is why the gap is checked rather than assumed.  Four is the
    // upstream's `uint32_t`; eight is that dword plus the four bytes an
    // eight-byte guid forces the compiler to insert; anything else is a member
    // this module has no reading for, and a port that guessed would be writing
    // its id into the middle of one.
    Body ctorBody;
    if (!body(ctor, ctorBody) || ctorBody.begin > ctor || ctorBody.end <= ctor) {
        error = "the constructor at rva " + Hex(ctorRva) +
                " is not inside a function the exception directory describes";
        return false;
    }
    const uint8_t* ctorLimit = ctor + kFieldInitWindow;
    if (ctorLimit > ctorBody.end) {
        ctorLimit = ctorBody.end;
    }
    ObjectWalk object(kArgument0);
    int64_t hole = 0;
    for (const uint8_t* p = ctor; p < ctorLimit; ++p) {
        object.Step(p, static_cast<size_t>(ctorLimit - p));
        MemShape store;
        if (!MemAt(p, static_cast<size_t>(ctorLimit - p), kStoreOpcode, store)) {
            continue;
        }
        if (!object.Has(store.base)) {
            continue;  // a store into something that is not this frame
        }
        // Every store this file's shapes read is `REX.W`, so every one of them
        // is eight bytes wide -- which is what makes the end of a store a
        // number and not a guess.
        const int64_t end = store.disp + static_cast<int64_t>(sizeof(uint64_t));
        if (store.disp < 0 || end > guidOffset) {
            continue;  // the guid itself, or a member above it
        }
        if (end > hole) {
            hole = end;
        }
    }

    // ... and the members the compiler constructed through a call.
    //
    // build-8 stops initializing the frame's link node with two stores and
    // calls the node's own constructor instead:
    //
    //     add rcx, 0x458               ; the link node, one member into the frame
    //     call link-node constructor   ; writes [rcx] and [rcx + 8]
    //
    // -- sixteen bytes ending at the guid.  The rule reads the callee's stores
    // off its first argument as the subobject's extent and adds the `add`'s
    // displacement, so the same "last thing below the guid" is recovered from
    // a shape that no longer has the stores in the constructor itself.  The
    // distance from the `add` to its call is the compiler's; the bound is here
    // so an `add` whose call never comes cannot pair with a later call.
    //
    // The walk is the store rule's own `this` tracker plus the one thing the
    // store rule does not need: an `add` of an immediate to a `this` register
    // means the register now names the subobject and no longer the frame, so
    // it is removed from the set -- which is also what stops the byte scanner
    // from reading the same `add` a second time one byte in.
    {
        bool holds[16] = {};
        holds[kArgument0 & 15] = true;
        const uint8_t* pendingAdd = nullptr;
        int64_t pendingDisp = 0;
        for (const uint8_t* p = ctor; p < ctorLimit; ++p) {
            const size_t room = static_cast<size_t>(ctorLimit - p);
            MoveShape move;
            if (MoveAt(p, room, move)) {
                holds[move.dst & 15] =
                    holds[move.dst & 15] || holds[move.src & 15];
            } else {
                MemShape load;
                if (MemAt(p, room, kLoadOpcode, load)) {
                    holds[load.reg & 15] = false;
                }
            }
            if (pendingAdd != nullptr &&
                static_cast<size_t>(p - pendingAdd) > kSubobjectWindow) {
                pendingAdd = nullptr;
            }
            AddImmShape add;
            if (AddImmAt(p, room, add) && holds[add.reg & 15]) {
                holds[add.reg & 15] = false;
                pendingAdd = p;
                pendingDisp = static_cast<int64_t>(add.value);
                continue;
            }
            uint64_t target = 0;
            if (pendingAdd == nullptr || !CallAt(image, p, room, target)) {
                continue;
            }
            pendingAdd = nullptr;
            const uint8_t* callee = AtRva(image, target, 1);
            if (callee == nullptr) {
                continue;
            }
            size_t calleeRoom = static_cast<size_t>(textEnd - callee);
            if (calleeRoom > kSubobjectBodyWindow) {
                calleeRoom = kSubobjectBodyWindow;
            }
            int64_t extent = 0;
            for (const uint8_t* c = callee; c < callee + calleeRoom; ++c) {
                MemShape store;
                if (!MemAt(c, static_cast<size_t>(callee + calleeRoom - c),
                           kStoreOpcode, store)) {
                    continue;
                }
                if (store.base != kArgument0 || store.disp < 0) {
                    continue;  // not a store into the subobject passed in rcx
                }
                const int64_t end =
                    store.disp + static_cast<int64_t>(sizeof(uint64_t));
                if (end > extent) {
                    extent = end;
                }
            }
            if (extent > 0 && pendingDisp + extent <= guidOffset &&
                pendingDisp + extent > hole) {
                hole = pendingDisp + extent;
            }
        }
    }
    if (hole == 0) {
        error = "neither the stores in the constructor's first " +
                Hex(kFieldInitWindow) +
                " bytes nor the subobject it constructs through a call writes "
                "below the owner guid at +" + Hex(guidOffset) +
                "; upstream keeps the plate's id in the padding just before "
                "that guid, and a frame this plugin cannot find that padding in is "
                "a frame it will not write an id into -- refusing";
        return false;
    }
    const int64_t gap = guidOffset - hole;
    if (gap < static_cast<int64_t>(kPlateIdSize) ||
        gap > static_cast<int64_t>(kPlateIdSizeMax)) {
        error = "the constructor's last store below the owner guid ends " +
                Hex(static_cast<uint64_t>(gap)) +
                " bytes before it; upstream's id is " +
                std::to_string(kPlateIdSize) +
                " bytes and the alignment an eight-byte guid demands makes " +
                std::to_string(kPlateIdSizeMax) +
                ", so any other width is a member this module has no reading "
                "for -- refusing";
        return false;
    }

    // --- the two bytes rows 36-39 borrow -------------------------------------
    //
    // Upstream's `CGNamePlateFrameExt` adds no storage to the client's
    // class; it keeps occlusion and freshness in the client's own padding and
    // says so with a `static_assert`.  Nothing in RTTI or a member list names
    // those bytes -- they exist because the compiler aligned something above
    // them -- so the evidence is the pair of stores that bracket them.
    //
    // Measured on all six releases, the constructor ends a word store at the
    // pad's first byte and starts a qword store at the byte after the pad's
    // second, with nothing in between:
    //
    //     mov dword ptr [rdi+0x4E8], r12d   ; below the pair
    //     mov word  ptr [rdi+0x4EC], r12w   ; ends at 0x4EE
    //     mov qword ptr [rdi+0x4F0], r12    ; starts at 0x4F0
    //
    // so `_pad[0]` is +0x4EE and `_pad[1]` +0x4EF, a gap of 0x86 from the id
    // at +0x468.  What is required here is the shape and not the number:
    // exactly one word store whose end is a qword store's start, with no other
    // store of a width this file decodes covering the two bytes between.  A
    // release that moved the layout would move the stores and the gap would be
    // reported as different rather than written into the wrong byte.
    //
    // The overlap test ignores stores decoded *inside* the two instructions
    // themselves.  This file scans for shapes byte by byte, so the `89` in a
    // `66 44 89 ...` is also read as a dword store one byte later; that is the
    // documented cost of scanning and it is paid here rather than by widening
    // the rule -- a store that starts inside one of the two instructions is
    // that instruction re-read, not another write.
    const uint8_t* padLimit = ctor + kPadWindow;
    if (padLimit > ctorBody.end) {
        padLimit = ctorBody.end;
    }
    struct PadStore {
        const uint8_t* at = nullptr;
        size_t length = 0;
        int64_t disp = 0;
        int64_t width = 0;
    };
    std::vector<MemShape> words;
    std::vector<MemShape> qwords;
    std::vector<PadStore> covered;
    //
    // The scan starts where the hole window ends, and that split is measured
    // rather than tidy.  Every release initializes the fields below the guid
    // inside the constructor's first 0x80 bytes, and the pair that brackets the
    // pad lands later -- on build-1 the qword store is at ctor+0x116 and the
    // word store at ctor+0x124, the same shape on the rest -- because the
    // upstream's own `Entry` fields and the two timers above the pad are
    // constructed in between.  Reading from the constructor's first byte would
    // still find that pair, but it would also put every early store into the
    // candidate set, and the count is the claim.
    for (const uint8_t* p = ctorLimit; p < padLimit; ++p) {
        object.Step(p, static_cast<size_t>(padLimit - p));

        MemShape qword;
        if (MemAt(p, static_cast<size_t>(padLimit - p), kStoreOpcode, qword) &&
            object.Has(qword.base) && qword.disp >= 0) {
            qwords.push_back(qword);
            covered.push_back({qword.at, qword.length, qword.disp, 8});
        }
        MemShape dword;
        if (DwordMemAt(p, static_cast<size_t>(padLimit - p), kStoreOpcode,
                       dword) &&
            object.Has(dword.base) && dword.disp >= 0) {
            covered.push_back({dword.at, dword.length, dword.disp, 4});
        }
        MemShape word;
        if (WordStoreAt(p, static_cast<size_t>(padLimit - p), word) &&
            object.Has(word.base) && word.disp >= 0) {
            words.push_back(word);
            covered.push_back({word.at, word.length, word.disp, 2});
        }
    }

    int64_t padWord = 0;
    int64_t padGap = 0;
    size_t padCandidates = 0;
    for (const MemShape& word : words) {
        const MemShape* upper = nullptr;
        for (const MemShape& qword : qwords) {
            if (qword.disp == word.disp + 4) {
                upper = &qword;
                break;
            }
        }
        if (upper == nullptr) {
            continue;
        }

        bool overlapped = false;
        for (const PadStore& store : covered) {
            const bool re_read =
                (store.at >= word.at && store.at < word.at + word.length) ||
                (store.at >= upper->at && store.at < upper->at + upper->length);
            if (re_read) {
                continue;
            }
            if (store.disp < word.disp + 4 &&
                store.disp + store.width > word.disp + 2) {
                overlapped = true;
                break;
            }
        }
        if (overlapped) {
            continue;
        }

        ++padCandidates;
        padWord = word.disp;
        padGap = word.disp + 2 - hole;
    }
    if (padCandidates != 1) {
        error = "the constructor's first " + Hex(kPadWindow) +
                " bytes contain " + std::to_string(padCandidates) +
                " word-store/qword-store pair(s) with two bytes between them; "
                "upstream keeps its occlusion and freshness bytes in the "
                "client's padding between exactly one such pair, and a frame "
                "this plugin cannot locate that padding in is a frame it will not "
                "write those bytes into -- refusing";
        return false;
    }
    if (padWord + 2 <= guidOffset || padGap <= 0) {
        error = "the word-store/qword-store pair the constructor writes ends "
                "at +" + Hex(static_cast<uint64_t>(padWord + 2)) +
                ", which is not above the owner guid at +" + Hex(guidOffset) +
                "; the bytes rows 36-39 borrow are members of the derived "
                "class and sit above the base's guid -- refusing";
        return false;
    }

    // --- the flag the base class holds (§22) ---------------------------------
    //
    // `is_shown_` belongs to `CSimpleFrame`, and neither of the routes above can
    // reach it: the RTTI describes a class's identity and not its members, and
    // the constructor and factory just read belong to the *derived* class, whose
    // first member is the id hole and not this.
    //
    // What reaches it is a pair of functions that are not this class's either.
    // Every client widget shares `CSimpleFrame`, and its `hide` and `show` are
    // the client's two ways of setting the flag: each takes the object's vtable
    // out of `[this]`, writes the flag, and then leaves through the vtable into
    // the virtual member that does the work --
    //
    //     mov rax, qword ptr [rbx]          ; the object's own vtable
    //     mov dword ptr [rbx + 0x148], 0    ; the flag, cleared
    //     jmp qword ptr [rax + 0x190]       ; slot 50, upstream's `hideThis`
    //
    // -- and so for `show`, with a 1 and slot 51.  Three things about that shape
    // are what the scan asks for, and none of them is the displacement: the
    // vtable is taken out of the object the store writes to, the function leaves
    // through the register the vtable came back in, and there is exactly *one*
    // of each in the windows rather than a nearest one.  Everything a compiler
    // decides is left free -- which registers, how far apart, in what order --
    // because that is what changes between releases.
    //
    // The two sites are then read as a pair, and the pair is what names the
    // field: one displacement carrying both constants, and two slots that are
    // adjacent in the vtable with the cleared store on the lower one.  That
    // second half is checked against the *frame's* vtable rather than against a
    // constant: the entry at the one-store's slot has to name code, and that
    // function has to read the displacement the pair was found by.  It does, on
    // every release measured, 6 bytes into its body -- `cmp dword ptr [rcx +
    // 0x148], 0`, upstream's own `showThis` looking at the flag the caller
    // has just set.
    //
    // One thing about the shape is worth stating, because it is the only place
    // where reading bytes and reading instructions give different answers: this
    // client writes the jump as `48 FF A0 ...`, a redundant `REX.W` in front of
    // it, and every shape here is a four-byte field, so none of them consumes a
    // `REX.W`.  The tail is therefore matched at the `FF`, one byte into the
    // instruction, with the same base and the same displacement.  The rule needs
    // no opinion about the prefix and gets none: an instruction-level shape would
    // have had to decide whether `REX.W FF /4` and `FF /4` are the same jump, and
    // the answer to that is the compiler's business rather than this module's.
    //
    // The last check is the one that says the field is a *base* class's: it has
    // to lie below the frame's own first member.  It is the weakest of the four
    // and it is here because the alternative is a scan whose answer is only
    // self-consistent -- a shape that could as well be describing a member of
    // some other class in the same image.
    struct ShownSite {
        const uint8_t* at = nullptr;
        int64_t disp = 0;
        uint32_t value = 0;
        uint64_t slot = 0;
    };
    std::vector<ShownSite> sites;
    size_t candidates = 0;
    for (const uint8_t* p = image.text.begin; p < textEnd; ++p) {
        ImmStoreShape store;
        if (!ImmStoreAt(p, static_cast<size_t>(textEnd - p), store)) {
            continue;
        }
        if (store.value > 1 || store.disp <= 0 || store.base == kRsp ||
            store.base == kRbp) {
            continue;  // not a flag: a wider value, a vtable, or a spill slot
        }
        ++candidates;

        // The vtable, out of the object the store writes to.  Counted rather
        // than searched backwards for the nearest, so that a function which
        // takes the vtable out twice is refused instead of read.
        const uint8_t* const back =
            (p - image.text.begin > static_cast<ptrdiff_t>(kShownBackWindow))
                ? p - kShownBackWindow
                : image.text.begin;
        size_t loads = 0;
        int object = -1;
        for (const uint8_t* q = back; q < p; ++q) {
            MemShape load;
            if (!MemAt(q, static_cast<size_t>(p - q), kLoadOpcode, load)) {
                continue;
            }
            if (load.base != store.base || load.disp != 0 || load.reg == kRsp ||
                load.reg == kRbp) {
                continue;
            }
            ++loads;
            object = load.reg;
        }
        if (loads != 1) {
            continue;
        }

        // And the tail, through that same register, before the function ends.
        const uint8_t* limit = p + kShownForwardWindow;
        if (limit > textEnd) {
            limit = textEnd;
        }
        size_t jumps = 0;
        uint64_t slot = 0;
        for (const uint8_t* q = p + store.length; q < limit; ++q) {
            if (*q == kRetOpcode) {
                break;  // past the end of the function the store is in
            }
            JumpShape jump;
            if (!JumpAt(q, static_cast<size_t>(textEnd - q), jump)) {
                continue;
            }
            if (jump.base != object || jump.disp <= 0) {
                continue;
            }
            ++jumps;
            slot = static_cast<uint64_t>(jump.disp);
        }
        if (jumps != 1) {
            continue;
        }
        sites.push_back(ShownSite{p, store.disp, store.value, slot});
    }

    std::vector<int64_t> displacements;
    for (const ShownSite& site : sites) {
        bool seen = false;
        for (int64_t d : displacements) {
            seen = seen || d == site.disp;
        }
        if (!seen) {
            displacements.push_back(site.disp);
        }
    }
    size_t agreeing = 0;
    int64_t shownOffset = 0;
    const ShownSite* cleared = nullptr;
    const ShownSite* set = nullptr;
    for (int64_t d : displacements) {
        size_t zeros = 0;
        size_t ones = 0;
        const ShownSite* zero = nullptr;
        const ShownSite* one = nullptr;
        for (const ShownSite& site : sites) {
            if (site.disp != d) {
                continue;
            }
            if (site.value == 0) {
                ++zeros;
                zero = &site;
            } else {
                ++ones;
                one = &site;
            }
        }
        if (zeros != 1 || ones != 1) {
            continue;
        }
        ++agreeing;
        shownOffset = d;
        cleared = zero;
        set = one;
    }
    if (agreeing != 1) {
        error = "of the " + std::to_string(candidates) +
                " store(s) in .text of a 0 or a 1 into a field, " +
                std::to_string(sites.size()) + " take the object's vtable and "
                "leave through it, and " + std::to_string(agreeing) +
                " of the " + std::to_string(displacements.size()) +
                " displacement(s) they name carries both constants; the client "
                "clears and sets `CSimpleFrame::is_shown_` exactly once each and "
                "this module will not pick between candidates -- refusing";
        return false;
    }
    if (set->slot <= cleared->slot ||
        set->slot - cleared->slot != sizeof(void*)) {
        error = "the two sites leaving through slots +" + Hex(cleared->slot) +
                " and +" + Hex(set->slot) + " at [this + " +
                Hex(static_cast<uint64_t>(shownOffset)) +
                "] are not adjacent in the object's vtable; upstream "
                "declares `hideThis` and `showThis` next to each other and the "
                "cleared store leaves through the lower one -- refusing";
        return false;
    }

    // The vtable's own statement: the function the one-store leaves through is
    // reached from the frame's vtable, and *it* reads the displacement.
    const uint8_t* const entry =
        AtData(image, rtti.vtable + set->slot, sizeof(uint64_t));
    const uint8_t* const showThis =
        entry == nullptr ? nullptr : AtVa(image, U64(entry), 1);
    if (showThis == nullptr || RegionFor(image, showThis) != &image.text) {
        error = "slot +" + Hex(set->slot) + " of the frame's vtable at rva " +
                Hex(rtti.vtable) +
                " does not name code, and the one-store leaves through that "
                "slot -- so the pair this scan found is not the frame's -- "
                "refusing";
        return false;
    }
    const uint8_t* limit = showThis + kShownReadWindow;
    if (limit > textEnd) {
        limit = textEnd;
    }
    bool reads = false;
    for (const uint8_t* q = showThis; q < limit; ++q) {
        if (ReadsDwordAt(q, static_cast<size_t>(textEnd - q), shownOffset)) {
            reads = true;
            break;
        }
    }
    if (!reads) {
        error = "the function at slot +" + Hex(set->slot) +
                " of the frame's vtable (rva " + Hex(RvaOf(image, showThis)) +
                ") does not read the dword at +" +
                Hex(static_cast<uint64_t>(shownOffset)) +
                " in its first " + Hex(kShownReadWindow) +
                " bytes; the client's `show` sets that field and then calls "
                "this function, which is where upstream reads it -- "
                "refusing";
        return false;
    }
    if (shownOffset >= hole) {
        error = "the pair's displacement +" +
                Hex(static_cast<uint64_t>(shownOffset)) +
                " is not below the frame's own first member at +" + Hex(hole) +
                "; upstream declares `is_shown_` in `CSimpleFrame` and the "
                "id hole is the first member of `CGNamePlateFrame`, so a field "
                "at or above it is this class's and not its base's -- refusing";
        return false;
    }

    // --- the alpha pair (§36) ------------------------------------------------
    //
    // `alpha_self_` and `alpha_parent_` are `CSimpleFrame`'s too, and the
    // upstream's `isTransparent()` reads the first of them on every plate the
    // stack considers.  The route is the same kind of shape §22 reads one field
    // over, at the other width: the client's `SetFrameAlpha` compares the byte
    // it is given against the field, stores it only when the two differ, and
    // leaves through the object's vtable --
    //
    //     cmp dl, byte ptr [rcx + 0x128]    ; already this alpha?
    //     mov byte ptr [rcx + 0x128], dl    ; no: set it
    //     jmp qword ptr [rax + 0x1a8]       ; slot 53, upstream's `UpdateAlpha`
    //
    // -- and a second site, `PreOnAnimUpdate`, keeps the same field in step with
    // `alpha_pending_` and leaves the same way.  The two agree on one
    // displacement and one slot on every release measured.
    //
    // The vtable is counted over the whole compare..tail window rather than
    // backwards from the store the way §22 counts it, because the setter's
    // `mov rax, [rcx]` sits *between* the compare and the store: a rule that
    // looked only after the store found `PreOnAnimUpdate` and missed
    // `SetFrameAlpha` on every release.  The relation asserted is still §22's --
    // the vtable comes out of the object the pair is about, and the jump goes
    // through the register it came back in.
    //
    // The slot's own statement is the second agreement.  Upstream declares
    // `alpha_self_`, `alpha_parent_`, `alpha_pending_`, `flags_` in that order,
    // and its `UpdateAlpha` multiplies the first by the second, so the function
    // the setter leaves through has to read the bytes at +d and +d+1 and
    // multiply the two values it read.  The adjacency is inherited from the
    // upstream's own member order rather than asserted; the multiply is what
    // says the two bytes are an alpha pair and not some other adjacent fields.
    struct AlphaSite {
        const uint8_t* at = nullptr;
        int64_t disp = 0;
        uint64_t slot = 0;
    };
    std::vector<AlphaSite> alphaSites;
    size_t alphaCandidates = 0;
    for (const uint8_t* p = image.text.begin; p < textEnd; ++p) {
        ByteOpShape compare;
        if (!ByteOpAt(p, static_cast<size_t>(textEnd - p), kByteCmpOpcode,
                      compare)) {
            continue;
        }
        if (compare.disp <= 0 || compare.base == kRsp || compare.base == kRbp) {
            continue;  // a vtable read, or a spill slot
        }
        ++alphaCandidates;

        const uint8_t* const limit =
            (textEnd - p > static_cast<ptrdiff_t>(kShownForwardWindow))
                ? p + kShownForwardWindow
                : textEnd;

        // The store, of the byte that was compared, into the field compared.
        size_t stores = 0;
        const uint8_t* storeEnd = nullptr;
        for (const uint8_t* q = p + compare.length; q < limit; ++q) {
            ByteOpShape store;
            if (!ByteOpAt(q, static_cast<size_t>(textEnd - q),
                          kByteStoreOpcode, store)) {
                continue;
            }
            if (store.base != compare.base || store.disp != compare.disp ||
                store.reg != compare.reg) {
                continue;
            }
            ++stores;
            storeEnd = q + store.length;
        }
        if (stores != 1) {
            continue;
        }

        // And the tail, through the register the object's vtable comes back in,
        // before the function ends.
        size_t jumps = 0;
        int vtableBase = -1;
        uint64_t slot = 0;
        const uint8_t* tailEnd = nullptr;
        for (const uint8_t* q = storeEnd; q < limit; ++q) {
            if (*q == kRetOpcode) {
                break;  // past the end of the function the store is in
            }
            JumpShape jump;
            if (!JumpAt(q, static_cast<size_t>(textEnd - q), jump)) {
                continue;
            }
            if (jump.disp <= 0) {
                continue;
            }
            ++jumps;
            vtableBase = jump.base;
            slot = static_cast<uint64_t>(jump.disp);
            tailEnd = q + jump.length;
        }
        if (jumps != 1) {
            continue;
        }

        // The vtable load, *anywhere* between the compare and the tail -- the
        // correction the first probe measured.  Counted rather than searched
        // for, so a function that takes the vtable out twice is refused.
        size_t loads = 0;
        int vtableReg = -1;
        for (const uint8_t* q = p; q < tailEnd; ++q) {
            MemShape load;
            if (!MemAt(q, static_cast<size_t>(tailEnd - q), kLoadOpcode,
                       load)) {
                continue;
            }
            if (load.base != compare.base || load.disp != 0 ||
                load.reg == kRsp || load.reg == kRbp) {
                continue;
            }
            ++loads;
            vtableReg = load.reg;
        }
        if (loads != 1 || vtableReg != vtableBase) {
            continue;
        }
        alphaSites.push_back(AlphaSite{p, compare.disp, slot});
    }

    std::vector<int64_t> alphaDisplacements;
    std::vector<uint64_t> alphaSlots;
    for (const AlphaSite& site : alphaSites) {
        bool seen = false;
        for (int64_t d : alphaDisplacements) {
            seen = seen || d == site.disp;
        }
        if (!seen) {
            alphaDisplacements.push_back(site.disp);
        }
        seen = false;
        for (uint64_t s : alphaSlots) {
            seen = seen || s == site.slot;
        }
        if (!seen) {
            alphaSlots.push_back(site.slot);
        }
    }
    if (alphaSites.empty()) {
        error = "no function in .text compares a byte against the field it then "
                "stores it back into and leaves through the object's vtable; the "
                "client's `SetFrameAlpha` and its per-animation update both have "
                "that shape, and upstream's `isTransparent()` reads the byte "
                "they write -- refusing";
        return false;
    }
    if (alphaDisplacements.size() != 1 || alphaSlots.size() != 1) {
        error = "of the " + std::to_string(alphaCandidates) +
                " byte comparison(s) against a field, " +
                std::to_string(alphaSites.size()) +
                " store the byte back and leave through the object's vtable, "
                "and they name " + std::to_string(alphaDisplacements.size()) +
                " displacement(s) and " + std::to_string(alphaSlots.size()) +
                " slot(s); the client has one alpha byte and one function that "
                "applies it, and this module will not pick between candidates "
                "-- refusing";
        return false;
    }
    const int64_t alphaOffset = alphaDisplacements.front();
    const uint64_t alphaSlot = alphaSlots.front();

    // The vtable's own statement: the function the setter leaves through is
    // reached from the frame's vtable, and *it* multiplies the pair.
    const uint8_t* const alphaEntry =
        AtData(image, rtti.vtable + alphaSlot, sizeof(uint64_t));
    const uint8_t* const updateAlpha =
        alphaEntry == nullptr ? nullptr : AtVa(image, U64(alphaEntry), 1);
    if (updateAlpha == nullptr || RegionFor(image, updateAlpha) != &image.text) {
        error = "slot +" + Hex(alphaSlot) + " of the frame's vtable at rva " +
                Hex(rtti.vtable) +
                " does not name code, and the setter leaves through that slot "
                "-- so the pair this scan found is not the frame's -- refusing";
        return false;
    }
    const uint8_t* const alphaLimit =
        (textEnd - updateAlpha > static_cast<ptrdiff_t>(kAlphaReadWindow))
            ? updateAlpha + kAlphaReadWindow
            : textEnd;
    std::vector<int> selfRegs;
    std::vector<int> parentRegs;
    for (const uint8_t* q = updateAlpha; q < alphaLimit; ++q) {
        ByteLoadShape load;
        if (!ByteLoadAt(q, static_cast<size_t>(textEnd - q), load)) {
            continue;
        }
        if (load.base == kRsp || load.base == kRbp) {
            continue;
        }
        if (load.disp == alphaOffset) {
            selfRegs.push_back(load.reg);
        } else if (load.disp == alphaOffset + 1) {
            parentRegs.push_back(load.reg);
        }
    }
    if (selfRegs.empty() || parentRegs.empty()) {
        error = "the function at slot +" + Hex(alphaSlot) + " of the frame's "
                "vtable (rva " + Hex(RvaOf(image, updateAlpha)) +
                ") does not read the bytes at +" +
                Hex(static_cast<uint64_t>(alphaOffset)) + " and +" +
                Hex(static_cast<uint64_t>(alphaOffset + 1)) + " in its first " +
                Hex(kAlphaReadWindow) +
                " bytes; the setter stores the first of them and leaves through "
                "this slot, and upstream's `UpdateAlpha` reads both -- "
                "refusing";
        return false;
    }
    bool multiplies = false;
    for (const uint8_t* q = updateAlpha; q < alphaLimit && !multiplies; ++q) {
        IMulShape mul;
        if (!IMulAt(q, static_cast<size_t>(textEnd - q), mul) || mul.src < 0) {
            continue;
        }
        for (int self : selfRegs) {
            for (int parent : parentRegs) {
                if ((mul.dst == self && mul.src == parent) ||
                    (mul.dst == parent && mul.src == self)) {
                    multiplies = true;
                }
            }
        }
    }
    if (!multiplies) {
        error = "the function at slot +" + Hex(alphaSlot) + " of the frame's "
                "vtable (rva " + Hex(RvaOf(image, updateAlpha)) +
                ") reads the bytes at +" + Hex(static_cast<uint64_t>(alphaOffset)) +
                " and +" + Hex(static_cast<uint64_t>(alphaOffset + 1)) +
                " but does not multiply the two values it read; upstream's "
                "`UpdateAlpha` multiplies `alpha_self_` by `alpha_parent_`, and "
                "a pair it does not multiply is not the alpha pair -- refusing";
        return false;
    }
    if (alphaOffset >= hole) {
        error = "the pair's displacement +" +
                Hex(static_cast<uint64_t>(alphaOffset)) +
                " is not below the frame's own first member at +" + Hex(hole) +
                "; upstream declares `alpha_self_` in `CSimpleFrame` and "
                "the id hole is the first member of `CGNamePlateFrame`, so a "
                "field at or above it is this class's and not its base's -- "
                "refusing";
        return false;
    }

    // --- the alpha decision block (the alpha hook's site) --------------------
    //
    // Upstream's `plateAlpha_site` replaces a whole decision, not a value.
    // In 32-bit the client pushes a constant for the frame's setter --
    //
    //     cmp edi, edi ... / push 0xFF / push 0x7F, guarded by the locked
    //     target at 0x00BD07B0
    //
    // -- and upstream replaces the guard and both pushes with one lambda
    // whose answer is pushed in their place.  The x64 client spells the same
    // decision out in one block, with `mov dl, imm8` where 32-bit pushes:
    //
    //     test rax, rax              ; the unit
    //     je   dim                   ; no unit
    //     mov  rcx, [rip + cell]     ; the locked target
    //     test rcx, rcx
    //     je   full                  ; no target
    //     mov  rdx, [rax + 0x10]     ; unit->entry_
    //     cmp  rcx, [rdx]            ; entry_->guid_
    //     jne  dim                   ; not the target
    //   full:
    //     mov  dl, 0xFF
    //     mov  rcx, rdi              ; the frame
    //     call setAlpha
    //   dim:
    //     mov  dl, 0x7F
    //     mov  rcx, rdi
    //     call setAlpha              ; <- the continuation
    //
    // The two arms are byte-identical except for the constant, and both call
    // the same function -- the setter §36 already named.  That is the agreement
    // that ties the block to the alpha byte: the hook does not search for a
    // setter of its own, it requires the function the client's own decision
    // hands its answer to to be the one §36 read the byte out of.
    //
    // The block's first five bytes are one whole `je`: `test rax, rax` is three
    // bytes and `je rel8` two.  They are what the hook overwrites, which is why
    // the entry is found as a shape rather than by its displacement: on the six
    // releases measured the jump is +0x36, and a fixture or a release that put
    // the false arm elsewhere would still be the same block.
    //
    // The unit's entry offset is read from §21, not assumed: the block's
    // `mov rdx, [rax + d]` has to name the same field the set-unit function
    // read the guid through, and a block that read some other pointer would be
    // comparing a guid-shaped value that is not the guid.  `[rax + d8]` fixes
    // the width at one signed byte; §21's 0x10 is the answer on every release,
    // and a client that moved the entry beyond 0x7f would be refused here
    // rather than misread.
    const uint8_t* alphaBlock = nullptr;
    const uint8_t* alphaContinuation = nullptr;
    const uint8_t* alphaTargetGuidCell = nullptr;
    const uint8_t* alphaSetter = nullptr;
    size_t alphaBlocks = 0;
    size_t alphaArmDisagreements = 0;
    size_t alphaCellMisses = 0;
    size_t alphaSetterMisses = 0;
    for (const uint8_t* p = image.text.begin;
         p + kAlphaEntrySize <= textEnd; ++p) {
        if (p[0] != kRexW || p[1] != kTestOpcode ||
            p[2] != kAlphaUnitTestModrm || p[3] != kShortJeOpcode) {
            continue;
        }
        const uint8_t* const armDim =
            p + kAlphaEntrySize + static_cast<int8_t>(p[4]);
        if (armDim < p + kAlphaEntrySize || armDim + kAlphaArmSize > textEnd) {
            continue;
        }

        // The locked-target span, one instruction at a time.  Its last branch
        // lands on `dim`, the same place the entry's does -- the two are one
        // condition written twice, and the rule requires the agreement.
        const uint8_t* q = p + kAlphaEntrySize;
        if (q + 7 > textEnd || q[0] != kRexW || q[1] != kLoadOpcode ||
            q[2] != kAlphaRipLoadModrm) {
            continue;
        }
        const int64_t cellRva = static_cast<int64_t>(RvaOf(image, q)) + 7 +
                                static_cast<int32_t>(U32(q + 3));
        q += 7;
        if (q + 3 > textEnd || q[0] != kRexW || q[1] != kTestOpcode ||
            q[2] != kAlphaTargetTestModrm) {
            continue;
        }
        q += 3;
        if (q + 2 > textEnd || q[0] != kShortJeOpcode) {
            continue;
        }
        const uint8_t* const armFull = q + 2 + static_cast<int8_t>(q[1]);
        q += 2;
        if (q + 4 > textEnd || q[0] != kRexW || q[1] != kLoadOpcode ||
            q[2] != kAlphaEntryLoadModrm || entryOffset <= 0 ||
            entryOffset > 0x7F || q[3] != static_cast<uint8_t>(entryOffset)) {
            continue;
        }
        q += 4;
        if (q + 3 > textEnd || q[0] != kRexW || q[1] != kCmpOtherOpcode ||
            q[2] != kAlphaGuidCmpModrm) {
            continue;
        }
        q += 3;
        if (q + 2 > textEnd || q[0] != kShortJneOpcode) {
            continue;
        }
        const uint8_t* const armDimAgain = q + 2 + static_cast<int8_t>(q[1]);
        q += 2;
        if (q != armFull || armDimAgain != armDim) {
            continue;
        }

        // Both arms: `mov dl, imm8; mov rcx, rdi; call rel32`.
        if (q + kAlphaArmSize > textEnd || q[0] != kMovDlOpcode ||
            q[1] != kAlphaFull || q[2] != kRexW || q[3] != kLoadOpcode ||
            q[4] != kAlphaFrameMoveModrm || q[5] != kCallOpcode ||
            armDim[0] != kMovDlOpcode || armDim[1] != kAlphaDim ||
            armDim[2] != kRexW || armDim[3] != kLoadOpcode ||
            armDim[4] != kAlphaFrameMoveModrm || armDim[5] != kCallOpcode) {
            continue;
        }

        const int64_t setterFull =
            static_cast<int64_t>(RvaOf(image, q)) +
            static_cast<int64_t>(kAlphaArmSize) +
            static_cast<int32_t>(U32(q + 6));
        const int64_t setterDim =
            static_cast<int64_t>(RvaOf(image, armDim)) +
            static_cast<int64_t>(kAlphaArmSize) +
            static_cast<int32_t>(U32(armDim + 6));
        if (setterFull != setterDim) {
            ++alphaArmDisagreements;
            continue;
        }
        const uint8_t* const setter =
            setterFull < 0 ? nullptr
                           : AtRva(image, static_cast<uint64_t>(setterFull), 1);
        if (setter == nullptr || RegionFor(image, setter) != &image.text) {
            ++alphaSetterMisses;
            continue;
        }
        bool named = false;
        for (const AlphaSite& site : alphaSites) {
            if (site.at == setter && site.disp == alphaOffset &&
                site.slot == alphaSlot) {
                named = true;
            }
        }
        if (!named) {
            ++alphaSetterMisses;
            continue;
        }
        const uint8_t* const cell =
            cellRva < 0 ? nullptr
                        : AtRva(image, static_cast<uint64_t>(cellRva), 1);
        const Region* const cellRegion = RegionFor(image, cell);
        if (cellRegion == nullptr || cellRegion == &image.text ||
            !cellRegion->writable) {
            ++alphaCellMisses;
            continue;
        }

        ++alphaBlocks;
        alphaBlock = p;
        alphaContinuation = armDim + kAlphaContinuationOffset;
        alphaTargetGuidCell = cell;
        alphaSetter = setter;
    }
    if (alphaBlocks != 1) {
        if (alphaBlocks > 1) {
            error = "the alpha decision block appears " +
                    std::to_string(alphaBlocks) +
                    " times in .text; the client has one nameplate layer "
                    "update, and a hook that patched a second copy would drive "
                    "some other frame's alpha -- refusing";
        } else if (alphaArmDisagreements != 0) {
            error = "a decision block in .text takes its two arms to different "
                    "functions; both arms are the same `mov rcx, rdi; call` on "
                    "every release measured, and a block whose arms disagree is "
                    "not the alpha decision -- refusing";
        } else if (alphaSetterMisses != 0) {
            error = "the function a decision block's two arms call is not the "
                    "setter §36 named; the block's whole subject is the frame's "
                    "alpha byte, and a block that hands its answer to another "
                    "function is not the alpha decision -- refusing";
        } else if (alphaCellMisses != 0) {
            error = "a decision block in .text compares the locked target "
                    "against a cell that is not in writable data; the "
                    "upstream's `object_mgr::getTargetGuid()` is a static the "
                    "client writes, and a block pointing elsewhere is comparing "
                    "something that is not the target -- refusing";
        } else {
            error = "no function in .text tests the unit, compares it against "
                    "the locked target and hands the frame's setter 0xff or "
                    "0x7f; that decision block is what upstream's "
                    "`plateAlpha_site` replaces, and without it the alpha hook "
                    "has no site -- refusing";
        }
        return false;
    }

    // --- the reaction-change function (the reaction hook's site) -------------
    //
    // Upstream hooks `CGUnit_C::updateReaction` and, after the client's
    // own body has run, asks the registry which entries that change touched:
    //
    //     AW_HOOK_BIND(CGUnit_C::updateReaction_hook, [](CGUnit_C* self,
    //                                                    char update_all) {
    //         const int result = self->updateReaction(update_all);
    //         kPlates->onReactionChanged(self);
    //         return result;
    //     });
    //
    // The x64 function that takes that hook is `CGUnit_C::UpdateReaction`, and
    // this scan finds it by its whole body rather than by a prefix: the first
    // twenty-one bytes are a prologue a hundred functions in the image share.
    // What is the function's own is the sequence after them -- the name
    // description, the plate, the signal of 49, the entry guid compared with
    // the player's, the two visible-object walks and the tail through
    // `RefreshInteractIcon` -- and that sequence is `kReactionShape`, 163 bytes
    // with only the relative displacements wildcarded.
    //
    // The three fields the body touches are not taken on faith, and each is a
    // second reading of a number derived elsewhere:
    //
    //   * the plate load `mov rcx, [rdi + d]` has to be §21's `nameplate_`
    //     slot -- the same field the factory both loads and stores, and the
    //     one the hook's fan-out will read to find the frame;
    //   * the two `mov rX, [rdi + d]` entry loads have to be §21's entry
    //     offset -- the same field the set-unit function read the guid
    //     through, and the same one §40's block compares;
    //   * the `mov edx, imm32` signal has to be upstream's 49.
    //
    // A body that matches the shape and disagrees about one of them is a
    // refusal of its own, not a miss: the shape is what identifies the
    // function, and the disagreement is about where its fields are.  The same
    // split §40 makes between an arm that calls another setter and a block
    // that is not there.
    const uint8_t* updateReaction = nullptr;
    size_t reactionBodies = 0;
    size_t reactionSlotMisses = 0;
    size_t reactionEntryMisses = 0;
    size_t reactionSignalMisses = 0;
    for (const uint8_t* p = image.text.begin;
         p + kReactionSize <= textEnd; ++p) {
        bool shape = true;
        for (size_t i = 0; i < kReactionSize; ++i) {
            if (kReactionShape[i] != kReactionWild &&
                p[i] != kReactionShape[i]) {
                shape = false;
                break;
            }
        }
        if (!shape) {
            continue;
        }
        if (slot <= 0 ||
            U32(p + kReactionSlotAt) != static_cast<uint32_t>(slot)) {
            ++reactionSlotMisses;
            continue;
        }
        if (entryOffset <= 0 || entryOffset > 0x7F ||
            p[kReactionEntryAt] != static_cast<uint8_t>(entryOffset) ||
            p[kReactionEntry2At] != static_cast<uint8_t>(entryOffset)) {
            ++reactionEntryMisses;
            continue;
        }
        if (U32(p + kReactionSignalAt) != kReactionSignal) {
            ++reactionSignalMisses;
            continue;
        }
        ++reactionBodies;
        updateReaction = p;
    }
    if (reactionBodies != 1) {
        if (reactionBodies > 1) {
            error = "the reaction-change function appears " +
                    std::to_string(reactionBodies) +
                    " times in .text; the client has one unit update that "
                    "signals a reaction change, and a hook that patched a "
                    "second copy would fan out from a function the client "
                    "never reaches -- refusing";
        } else if (reactionSlotMisses != 0) {
            error = "a function with the reaction-change shape loads the "
                    "unit's plate from a displacement other than +" +
                    Hex(static_cast<uint64_t>(slot)) +
                    ", which §21 derived from the factory's own load and "
                    "store; upstream's `onReactionChanged` reaches the "
                    "frame through that field, and a body that loads another "
                    "is not the update a reaction change runs -- refusing";
        } else if (reactionEntryMisses != 0) {
            error = "a function with the reaction-change shape reads the "
                    "unit's entry from a displacement other than +" +
                    Hex(static_cast<uint64_t>(entryOffset)) +
                    ", which §21 derived from the set-unit function's own "
                    "bytes; upstream compares the entry's guid with the "
                    "player's from exactly that field, and a body reading "
                    "another is not the reaction update -- refusing";
        } else if (reactionSignalMisses != 0) {
            error = "a function with the reaction-change shape sends a signal "
                    "other than upstream's 49; "
                    "`Script_SendUnitSignal(guid, 49)` is what every reaction "
                    "change sends, and a body that signals something else is "
                    "not the update upstream's hook replaces -- refusing";
        } else {
            error = "no function in .text has the reaction-change shape -- the "
                    "unit's name description, its plate, a signal of 49, its "
                    "entry guid compared with the player's, and a tail through "
                    "`RefreshInteractIcon`; that function is what the "
                    "upstream's `updateReaction_hook` replaces, and without "
                    "it a unit that turns hostile keeps the reaction bit it "
                    "was adopted with -- refusing";
        }
        return false;
    }

    // --- the allocator's own layout (§23) ------------------------------------
    //
    // The cell §19 resolved is a `CDataAllocator<CGNamePlateFrame>`, and the
    // function its allocation call reaches is that allocator's own `get`.  That
    // is where the five fields come from: not from the cell, whose file image is
    // zero because it is a static being constructed at run time, and not from
    // the class the RTTI describes, which describes the *frame* and says nothing
    // about the pool the frame is handed out of -- but from the one function the
    // client itself uses to hand one out, which has to know every field to do
    // its job.
    //
    // The body is asked for the way §21 asks for the set-unit's: by the target
    // rva, and required to begin exactly there.  A call lands on a function's
    // first byte, and a body that began after it would mean the call is into the
    // middle of one -- and every offset below would come from bytes that are not
    // the allocator's.
    const uint8_t* const allocatorEntry = AtRva(image, allocatorTarget, 1);
    Body allocatorBody;
    if (allocatorEntry == nullptr || !body(allocatorEntry, allocatorBody) ||
        allocatorBody.begin != allocatorEntry ||
        allocatorBody.end <= allocatorEntry ||
        allocatorBody.begin < image.text.begin || allocatorBody.end > textEnd) {
        error = "the allocation call at rva " + Hex(RvaOf(image, allocationCall)) +
                " reaches rva " + Hex(allocatorTarget) +
                ", which the exception directory does not answer for as the "
                "start of a function -- and the allocator's five fields are read "
                "out of that function's own bytes -- refusing";
        return false;
    }
    AllocatorLayout layout;
    if (!ReadAllocatorLayout(image, allocatorBody, layout, error)) {
        return false;
    }

    out.ownerGuidOffset = static_cast<size_t>(guidOffset);
    out.plateIdOffset = static_cast<size_t>(hole);
    out.padGap = static_cast<size_t>(padGap);
    out.objectEntryOffset = static_cast<size_t>(entryOffset);
    out.isShownOffset = static_cast<size_t>(shownOffset);
    out.alphaSelfOffset = static_cast<size_t>(alphaOffset);
    out.alphaBlock = Mutable(alphaBlock);
    out.alphaContinuation = Mutable(alphaContinuation);
    out.alphaTargetGuidCell = Mutable(alphaTargetGuidCell);
    out.setAlpha = Mutable(alphaSetter);
    out.updateReaction = Mutable(updateReaction);

    out.typeDescriptor = Mutable(
        AtData(image, rtti.descriptor, kTypeDescriptorSize));
    out.primaryCol = Mutable(AtData(image, rtti.primaryCol, kColSize));
    out.secondaryCol = Mutable(AtData(image, rtti.secondaryCol, kColSize));
    out.vtable = Mutable(AtData(image, rtti.vtable, 8));
    out.subobjectVtable = Mutable(AtData(image, rtti.subobjectVtable, 8));
    out.ctor = Mutable(ctor);
    out.builder = Mutable(builder.begin);
    out.factory = Mutable(factory.begin);
    out.allocator = Mutable(allocator);
    out.allocatorGet = Mutable(allocatorEntry);
    out.allocatorLayout = layout;
    out.plateSlotOffset = static_cast<size_t>(slot);
    return true;
}

bool Resolve(std::string& error) {
    g_targets = Targets{};
    g_ready = false;

    const uint8_t* const base = image::Base();
    const IMAGE_NT_HEADERS* const nt = image::NtHeaders();
    if (base == nullptr || nt == nullptr) {
        error = "the host module is not a PE image";
        return false;
    }
    const uint8_t* const limit = base + nt->OptionalHeader.SizeOfImage;

    Image image;
    image.base = base;
    std::vector<Region> data;
    bool haveText = false;
    const IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
    for (unsigned i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++sec) {
        const uint8_t* const start = base + sec->VirtualAddress;
        if (start < base || start >= limit) {
            continue;
        }
        size_t span = sec->Misc.VirtualSize;
        if (sec->SizeOfRawData > span) {
            span = sec->SizeOfRawData;
        }
        const size_t room = static_cast<size_t>(limit - start);
        if (span > room) {
            span = room;
        }
        if (span == 0) {
            continue;
        }
        Region region;
        region.begin = start;
        region.end = start + span;
        region.writable = (sec->Characteristics & IMAGE_SCN_MEM_WRITE) != 0;
        if ((sec->Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0) {
            if (!haveText) {
                image.text = region;
                haveText = true;
            }
            continue;
        }
        data.push_back(region);
    }
    if (!haveText || data.empty()) {
        error = "the host module has no executable section or no data section";
        return false;
    }
    image.data = data.data();
    image.dataCount = data.size();

    Targets t;
    if (!CheckIn(image, BodyFromPdata, t, error)) {
        return false;
    }

    // --- the two agreements that are strings ---------------------------------
    //
    // `CheckIn` has just said the vtable belongs to a class the compiler named
    // `CGNamePlateFrame`.  These say the image also carries the two strings that
    // translation unit emits -- the font the class looks up by name, and the
    // path MSVC wrote into its RTTI -- and that the vtable is that string
    // block's neighbour.  A class name is unique; a *placement* is not implied
    // by it, and this is the only part of the binding the RTTI does not control.
    const size_t fontLen = std::strlen(kFontName);
    const std::vector<uint64_t> fonts = FindInData(
        image, reinterpret_cast<const uint8_t*>(kFontName), fontLen + 1);
    if (fonts.size() != 1) {
        error = "the image's data holds " + std::to_string(fonts.size()) +
                " occurrence(s) of \"" + kFontName +
                "\"; the class looks this font up by name, and the name is what "
                "ties the vtable to the nameplate system -- refusing";
        return false;
    }
    const uint64_t vtableRva = RvaOf(image, t.vtable);
    if (vtableRva < fonts[0] ||
        vtableRva - fonts[0] > kVtableNeighbourhood) {
        error = "the vtable at rva " + Hex(vtableRva) +
                " is not within " + Hex(kVtableNeighbourhood) +
                " bytes after \"" + kFontName + "\" at rva " + Hex(fonts[0]) +
                "; the translation unit that names both emits them as one "
                "block -- refusing";
        return false;
    }

    const size_t pathLen = std::strlen(kSourcePath);
    const std::vector<uint64_t> paths = FindInData(
        image, reinterpret_cast<const uint8_t*>(kSourcePath), pathLen + 1);
    if (paths.size() != 1) {
        error = "the image's data holds " + std::to_string(paths.size()) +
                " occurrence(s) of \"" + kSourcePath +
                "\", the translation unit the class was compiled from -- "
                "refusing";
        return false;
    }
    if (RegionFor(image, AtRva(image, paths[0], 1)) !=
        RegionFor(image, t.vtable)) {
        error = "the source path at rva " + Hex(paths[0]) +
                " and the vtable at rva " + Hex(vtableRva) +
                " are in different sections, and they are emitted together -- "
                "refusing";
        return false;
    }

    g_targets = t;
    g_ready = true;

    wslog::Info(
        "nameplateapi: CGNamePlateFrame vtable %p (descriptor %p, locators "
        "%p and %p, base subobject vtable %p at +0x%zx), constructor %p, "
        "builder %p, factory %p (plate field +0x%zx), allocator %p, "
        "owner guid +0x%zx, plate id +0x%zx (the guid read through "
        "unit+0x%zx), is_shown +0x%zx, alpha_self +0x%zx",
        static_cast<void*>(t.vtable), static_cast<void*>(t.typeDescriptor),
        static_cast<void*>(t.primaryCol), static_cast<void*>(t.secondaryCol),
        static_cast<void*>(t.subobjectVtable),
        static_cast<size_t>(kSubobjectOffset), static_cast<void*>(t.ctor),
        static_cast<void*>(t.builder),
        static_cast<void*>(t.factory), t.plateSlotOffset,
        static_cast<void*>(t.allocator), t.ownerGuidOffset, t.plateIdOffset,
        t.objectEntryOffset, t.isShownOffset, t.alphaSelfOffset);
    return true;
}

bool Ready() { return g_ready; }

const Targets& Get() { return g_targets; }

}  // namespace nameplateapi
