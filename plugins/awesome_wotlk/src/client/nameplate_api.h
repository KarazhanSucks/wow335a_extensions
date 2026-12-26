// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// The client's nameplate class, bound by RTTI and the four things it leads to.
// the design notes is the measurement.
//
// Rows 12-15 are `C_NamePlate.{GetNamePlates, GetNamePlateForUnit,
// GetNamePlateByGUID, GetNamePlateTokenByGUID}`; rows 36-39 are the four
// methods upstream installs on every plate at creation.  Both rest on one
// thing that is not a function: a registry of the client's nameplate frames,
// keyed by guid, that upstream rebuilds every frame by walking the
// client's *allocator* for the class --
//
//     CGNamePlateFrame::CDA.forEachBlock([this](CGNamePlateFrame* block) {
//         if (CGNamePlateFrame::isConstructed(block)) { track(...); }
//     });
//
// -- where `isConstructed` is a comparison of the block's first qword against
// the class's vtable.  So the floor under eight Lua functions is four
// addresses: the allocator, the vtable, the constructor that writes the vtable,
// and the object field the client caches the plate in.
//
// Unlike row 10's, none of them needs a byte pattern, because this class is
// polymorphic and Waystone is an MSVC build with RTTI on.  The image carries
// the compiler's own statement of the class's identity:
//
//     .?AVCGNamePlateFrame@@      a TypeDescriptor, 0x10 bytes after its own start
//     -> a Complete Object Locator whose `pTypeDescriptor` RVA names it
//     -> the vtable whose [-1] slot points at that COL
//     -> the one function in `.text` that stores that vtable at [this]
//
// RTTI is not a signature and cannot drift the way one can: it is emitted by
// the same compiler, in the same pass, as the code that uses the class, and a
// release that renames or reorders the class moves both together.  What it
// does need is an *agreement*, per §15, and this module has three:
//
//   * **The constructor writes two vtables, and the second one's offset is the
//     RTTI's own.**  Exactly two Complete Object Locators name the descriptor:
//     one with `offset` 0 (the primary vtable) and one with `offset` 0x38 (a
//     base-class subobject).  Two `lea` sites in the whole of `.text` name the
//     primary vtable, and only one of them is a constructor -- the one whose
//     function also stores the *secondary* COL's vtable at `[this + 0x38]`.
//     The offset and the address both come out of the RTTI, measured before any
//     code is read, so this is a meeting of two independent derivations rather
//     than a pattern agreeing with itself.
//
//   * **A constructor is not in the vtable, and no virtual member reaches
//     it.**  The other `lea` site is a virtual member -- on every release
//     measured, slot 0 of the primary vtable, the deleting destructor -- and it
//     also stores both vtables, because a destructor restores them before
//     running the base destructors.  What separates them is not a byte of
//     either function: it is that the address of one is *in* the vtable and
//     the address of the other is not.  build-8 adds the second half of that
//     sentence: the destructor's body there is outlined, so slot 0 is a thunk
//     whose `call` lands on a function that stores both vtables and is not
//     itself an entry.  A candidate a virtual member reaches is therefore a
//     destructor's body too, and is filtered out the same way.
//
//   * **The allocator is named by the function that constructs the plate.**
//     The plate is allocated immediately before it is constructed, by a call
//     whose `rcx` is a `lea` out of a cell that is zero in the file's image of
//     it, and whose `r8` is the same type-descriptor string the chain started
//     from.  A cell handed to an allocator together with its class's RTTI name
//     is `CDataAllocator<CGNamePlateFrame>`, and there is nothing else it
//     could be.  That cell is the registry's whole subject: `forEachBlock`
//     over it, with block_size and blocks_per_chunk read out of it at run time
//     rather than fixed, is the plugin's half of the loop above.
//
// The *builder* is that constructing function, and it is found as the one
// function that reaches the constructor -- by `call`, or by the tail `jmp` a
// compiler emits when the constructor is a helper's last statement.  The
// *factory* is the create-or-update path: on seven of the nine releases measured
// the builder and the factory are the same function, and on build-8 and
// build-9 the compiler split them (the helper allocates and jumps into the
// constructor; the path above it caches and hands over).  The allocator is
// read out of the builder and the plate's field out of the factory, and on the
// unsplit shape the two questions land in the same bytes.
//
// The factory also says where the client keeps the plate: it reads a
// pointer out of `[unit + d]` to decide whether to construct a new one, and
// stores the constructed plate back at the same `d`.  `d` is
// `unit->nameplate_`, the field upstream's own alpha hook reads, and it
// falls out of the caller's instructions rather than being searched for.
//
// The class's *instances* are the part no RTTI describes: an offset into an
// object is not a name the compiler emits, and a byte pattern that finds one
// would be guessing.  §21 is the two offsets the registry needs, and both come
// out of code this module has already resolved -- the factory's bytes for the
// unit a plate belongs to, and the constructor's own field-initialization walk
// for the four bytes upstream stores the plate's id in.  They are
// `Targets::ownerGuidOffset`, `Targets::plateIdOffset` and the offset the guid
// was read through, `Targets::objectEntryOffset`.
//
// §22 is one more instance offset, and the exception that proves the rule about
// patterns: `CSimpleFrame::is_shown_` is written by two client functions that
// each end in a jump through the object's own vtable, and *that* is what the
// shape requires -- not the displacement, which is the answer.  `hide` stores a
// zero there and `show` a one; the two stores agree on one displacement in the
// whole image, the slots they leave through are adjacent and are the two the
// upstream numbers 50 and 51, and the function on the higher one reads the
// displacement it was found by.
//
// §36 is the same shape read at the other width: `SetFrameAlpha` *compares* the
// byte before it stores it -- a setter that does nothing when the value has not
// changed -- and leaves through the frame's vtable into the function that
// multiplies the frame's alpha by its parent's.  The compare is what makes the
// byte readable as a pair rather than as any store, and the multiply is what
// says which pair it is.
#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>

namespace nameplateapi {

// The anchor, and the two strings the class's own block names.
//
// `kTypeName` is the whole derivation's root: the TypeDescriptor is found by
// it, and the descriptor leads to the vtable, the constructor and the
// allocator.  `. ?AV` is MSVC's mangling of `class` and `@@` its terminator, so
// this is the class name and not a substring of another one.
//
// `kFontName` and `kSourcePath` are not used to find anything.  They are the
// client's own statements about the translation unit the class was compiled
// from, and they are checked in `Resolve` -- *after* the chain resolves, and
// against strings rather than bytes -- the way `bindings_api` checks its anchor
// and its source path.  They are here rather than absent because they are the
// one part of this binding that the RTTI does not control: a class can only be
// named `CGNamePlateFrame` once, but that the image also carries this TU's
// resource strings is a fact about the linker's placement of the class rather
// than about the class's name.
constexpr const char* kTypeName = ".?AVCGNamePlateFrame@@";
constexpr const char* kFontName = "NAMEPLATE_FONT";
constexpr const char* kSourcePath = "\\WoW\\Source\\Ui\\NamePlateFrame.cpp";

// How far after `kFontName` the primary vtable may sit.
//
// Measured: exactly 0x20 on every release this plugin tracks, because the
// linker lays the class's vtable immediately after the string block the class's
// own code names.  The bound is four times that and not an equality, because
// the distance is the linker's business and a second copy of a number this plugin
// has no way to re-derive is a number that goes stale; what is asserted is that
// the two are *neighbours*, which is a claim about placement and holds as long
// as `NamePlateFrame.obj` is laid out as one block.
constexpr size_t kVtableNeighbourhood = 0x80;

// How far before a call its arguments' `lea`s may sit -- and how far back the
// window may reach, because it stops at the previous call.
//
// The factory sets up the allocation with two `lea`s -- 0x10 and 7 bytes before
// the call, measured -- and what is asserted is that they *are* that call's
// arguments.  The window is the same kind of bound `bindings_api` uses for the
// same reason ("each fed a `lea rdx` within 24 bytes"): a `lea` that sets up an
// argument is within a few instructions of the call, and one that is not is
// some other instruction's operand.
//
// The distance alone is not enough here, which is why the window also stops at
// the previous qualifying call: the client allocates and then constructs 0x10
// bytes later, so the *constructor* call's 0x30 bytes still contain the
// allocator's two `lea`s, and measuring backwards from the call alone finds two
// allocations and refuses every client.  Arguments are set up after the
// previous call returns; that, not the distance, is what says whose they are.
constexpr size_t kArgumentWindow = 0x30;

// How far past the constructor's vtable store its base-class store may sit.
//
// Measured: the whole four-instruction sequence is 21 bytes, and every release
// this plugin tracks emits those four back to back with no padding, because the
// compiler emits them from one statement group.  The window exists because the
// *order* of the two stores is not asserted, and 0x40 leaves room for a
// different register allocation without leaving room for a coincidence.
constexpr size_t kCtorWindow = 0x40;

// The offset RTTI gives for the class's second base, and the one the
// constructor has to agree with.  Named rather than inlined because it is
// *checked*: a release that changed the class's inheritance would move it, and
// the two places that would move together are exactly the two this module
// compares.
constexpr uint32_t kSubobjectOffset = 0x38;

// --- the frame's own layout -------------------------------------------------
//
// Everything above is about the class; these three are about an instance, and
// upstream is what says they matter.  `owner_guid_` is the unit the plate
// belongs to and the key the whole registry is built on -- rows 12-15 answer
// questions about a guid, and `EntryManager::track` reads the field for every
// block of the allocator.  The id is not the client's at all: upstream
// declares `class CGNamePlateFrameExt : public CGNamePlateFrame` with
// `static_assert(sizeof(CGNamePlateFrameExt) == sizeof(CGNamePlateFrame))` --
// adding no storage -- and reads and writes three fields the client never
// touches, of which `getPlateId()` is one:
//
//     int getPlateId() const { return static_cast<int>(_alignment) - 1; }
//     void setPlateId(int id) { _alignment = static_cast<uint32_t>(id + 1); }
//
// `_alignment` is upstream's name for the client's own padding, and its
// position in the header is fixed: `link_active_`, then `_alignment`, then
// `owner_guid_`.  So the id's offset is a *relation* on the frame the client
// lays out, not a number, and the two below are what measures it.

// How far the factory may reach past the constructor call to set the new plate
// on its unit, and how far into that function its store may sit.
//
// Measured on the five unsplit releases: the call is 0x1A bytes after the
// constructor's and the store 0x55 bytes into it.  On build-8 the
// create-or-update path calls the construct helper instead, and the set-unit
// call is 0x12 bytes after that call with the store 0x3A into the callee --
// the same relations, nearer together, which is what the bounds are for.  The
// window exists because two things about the sequence are the compiler's
// business rather than this module's -- whether the null check the factory
// emits between the two calls is a branch or a conditional move, and how much
// of the callee's prologue comes first -- and neither changes what the call
// *is*: the first thing the factory does with the plate it has just made,
// after caching it on the unit, is hand it that unit.
constexpr size_t kSetUnitWindow = 0x40;
constexpr size_t kFieldWindow = 0x80;

// How much of the constructor's body to read for the hole.
//
// Measured, and identically on all five releases: the constructor's stores below
// the guid sit at +0x43 and +0x4a, the second of them is the one that decides
// the hole, and it ends 0x51 bytes in.  The constructor is 2721 bytes long, so
// the hole is decided well inside the first 0x80 and the rest of the body is
// work this rule must not read.  The 32-bit client is the one whose constructor
// writes the guid itself rather than leaving it to the handoff's callee, and it
// does so at +0x69, with its own hole decided at +0x17.  A window and not the
// whole body, because the claim is about the *field initialization* the compiler
// emits from the member list, and a store 0x400 bytes in is a store some inlined
// helper made.
constexpr size_t kFieldInitWindow = 0x80;

// How far an `add thisreg, imm` may sit from the call that constructs the
// subobject it names, and how much of that callee's body to read.
//
// Measured: build-8 emits `add rcx, 0x458` immediately before the call (seven
// bytes, no intervening instruction), and the link node's constructor writes
// its two qwords in its first four instructions.  Both are bounds rather than
// equalities for the reason every window here is: what sits between is the
// compiler's business.  The body bound is deliberately small -- an outlined
// member constructor is a handful of stores, and a window that reached into a
// real function's later branches would start reading stores that are not
// initializations.
constexpr size_t kSubobjectWindow = 0x10;
constexpr size_t kSubobjectBodyWindow = 0x40;

// How much of the constructor to read for the two bytes rows 36-39 borrow.
//
// A second window because it is a second statement group.  The id hole above is
// decided in the first 0x80 bytes; the stores that bracket the pad bytes are
// further in, after the subobject at +0x4E4 is constructed.  Measured, and
// identically on all six releases: the constructor writes the two timers as
// one qword at +0x4F0, a dword at +0x4E8 and a word at +0x4EC -- in that order
// -- and no store touches +0x4EE or +0x4EF.  The word store ends where the two
// pad bytes begin and the qword store starts where they end, which is the whole
// shape the derivation below reads.  The stores sit at +0x116 through +0x12C,
// so 0x180 is the measured distance with the same kind of room
// `kFieldInitWindow` leaves: enough for a different register allocation,
// not enough to reach some later helper's stores.
constexpr size_t kPadWindow = 0x180;

// The width of upstream's id, which is also the smallest hole this module
// will accept: `uint32_t _alignment`.
//
// The *largest* is twice that, and the doubling is the one thing about this
// offset that a reader could get wrong by scaling the 32-bit build.  On the
// 32-bit client the guid is four-byte aligned and the hole is exactly the id,
// 0x2A4 up to 0x2A8.  On Waystone the guid is eight-byte aligned, so the same
// member order leaves four more bytes of padding between the id and the guid:
// the id is at +0x468 and the guid at +0x470, and `guid - 4` would put the
// plugin's id in the compiler's padding rather than in the field upstream
// names.  MSVC places each member at the lowest offset its alignment allows, so
// the padding goes *after* the dword; the check below accepts either width
// because the width is the compiler's business -- what it will not accept is a
// hole that is neither.
constexpr size_t kPlateIdSize = 4;
constexpr size_t kPlateIdSizeMax = 2 * kPlateIdSize;

// --- the flag the base class holds (§22) ------------------------------------
//
// `is_shown_` is not this class's member.  It belongs to `CSimpleFrame`, the
// base every client widget shares, and upstream reads it on every plate its
// registry tracks -- `EntryManager::track` skips a plate whose `is_shown_` is
// zero -- so the plugin needs the number even though the class it is binding has
// no part in laying the field out.
//
// Neither of the two routes above reaches it.  There is no RTTI for a member
// offset, and §21's two offsets come out of this class's own constructor and
// factory, which know nothing about a base class's fields.  What does reach it
// is the pair of functions that *write* it: the client's `hide` stores a zero at
// that displacement and its `show` a one, and each of them takes the object's
// vtable out of `[this]` and then leaves through it --
//
//     mov rax, qword ptr [rbx]          ; the object's own vtable
//     mov dword ptr [rbx + 0x148], 0    ; the flag
//     jmp qword ptr [rax + 0x190]       ; slot 50, upstream's `hideThis`
//
// -- so the displacement is named by two sites in the whole of `.text`, one per
// constant, and the slots they leave through are upstream's own
// `hideThis`/`showThis`: 50 and 51 in the vtable, adjacent, with the zero-store
// on the lower one.
//
// That is a whole-image scan, unlike everything above it.  What makes its answer
// the frame's flag rather than another class's is that the two sites agree on
// one displacement, that its slots are upstream's two, that the function
// the one-store leaves through *reads* that displacement, and that it lies below
// the frame's own members -- which is where a base class's storage is.

// How far before the flag's store the object's vtable may have been taken, and
// how far after it the function may leave through it.
//
// Measured, identically on all six releases: the load is 6 bytes before the
// store and the jump 15 bytes after it, because the compiler emits the three
// instructions from one statement group with nothing between them but the
// register moves.  The windows are bounds rather than equalities because what
// sits between is the compiler's business, and 0x20 either way is more than
// twice the measured distance and less than any run of unrelated code that
// would hold both shapes.
constexpr size_t kShownBackWindow = 0x20;
constexpr size_t kShownForwardWindow = 0x20;

// How far into the function the one-store's slot names the flag may be read.
//
// Measured: 6 bytes in, on all six releases, because the test is the first
// thing the function does -- it begins `cmp dword ptr [rcx + 0x148], 0` and
// branches away when the flag is clear.  A window and not the whole body,
// because the claim is that this is a function that *looks at* the flag; a read
// 0x400 bytes in would be one some other path made.
constexpr size_t kShownReadWindow = 0x40;

// --- the alpha pair (§36) ----------------------------------------------------
//
// `alpha_self_` and `alpha_parent_` are `CSimpleFrame`'s too, and the route to
// them is the same kind of shape §22 reads one field over: the client's
// `SetFrameAlpha` compares the byte it is given against the field, stores it
// only when the two differ, and leaves through the object's own vtable into
// `UpdateAlpha` --
//
//     cmp dl, byte ptr [rcx + 0x128]    ; already this alpha?
//     mov byte ptr [rcx + 0x128], dl    ; no: set it
//     jmp qword ptr [rax + 0x1a8]       ; slot 53
//
// -- and a second site, `PreOnAnimUpdate`, keeps the same field in step with
// `alpha_pending_` and leaves the same way.  The two sites agree on one
// displacement and one slot on every release measured.
//
// The vtable is counted over the whole compare..tail window rather than
// backwards from the store the way §22 counts it, because the setter's
// `mov rax, [rcx]` sits *between* the compare and the store: a first probe that
// looked only after the store found `PreOnAnimUpdate` and missed
// `SetFrameAlpha` on every release.  What is asserted is still the same
// relation -- the vtable comes out of the object the pair is about, and the
// jump goes through the register it came back in.
//
// The slot's own statement is the second agreement.  Upstream declares
// `alpha_self_`, `alpha_parent_`, `alpha_pending_`, `flags_` in that order, and
// its `UpdateAlpha` multiplies the first by the second, so the function the
// setter leaves through has to read the bytes at +d and +d+1 and multiply the
// two values it read.  The pair is adjacent in upstream's header, and the
// port inherits the adjacency rather than asserting the second offset.

// How far into the slot's function the alpha pair may be read and multiplied.
//
// Measured, and differently on two of the releases because the prologue before
// the work is the compiler's: the two `movzx` loads are +0x57 and +0x5e into
// the function on build-1 and +0x59 and +0x60 on build-8, and the `imul`
// that multiplies them is +0x6c and +0x67 in.  The window is a bound rather
// than an equality for the reason every other window here is; 0x80 leaves room
// for either measured shape and stops well short of the propagation to child
// frames that follows, which is work this rule must not read.
constexpr size_t kAlphaReadWindow = 0x80;

// --- the allocator's own layout (§23) ---------------------------------------
//
// Everything above is about the *class*; this is about the object its instances
// are cut from.  `CDataAllocator<CGNamePlateFrame>` is the static §19 resolves --
// the writable cell the factory hands to its allocation call together with the
// class's RTTI name -- and it is the registry's whole input, because the
// upstream rebuilds that registry by walking it:
//
//     CGNamePlateFrame::CDA.forEachBlock([](CGNamePlateFrame* block) {
//         if (CGNamePlateFrame::isConstructed(block)) { track(...); }
//     });
//
// Upstream can write that in four lines because it compiles against the
// client's own header, where the allocator is a struct whose five members are
// named.  This module has no header and nothing to read the five off: a struct's
// layout is not in the RTTI (that describes the *type*, not its members), and
// the cell itself is zero in the file's image of it, because the client fills it
// in at startup.  What is left is the one function that touches all five fields,
// which is the allocator's own `get`, and the shape of each touch:
//
//     mov eax, dword ptr [rcx + 4]      ; blocks_per_chunk, the loop's bound
//     cmp qword ptr [rcx + 0x18], 0     ; free_list, the fast path's test
//     mov ecx, eax                      ; the product's low half ...
//     imul eax, dword ptr [rcx]         ; ... of blocks_per_chunk x block_size
//     add rcx, 8                        ; + the chunk header
//     call alloc                        ; = one MemAlloc, and the chunk is back
//     lea r8, [rax + 8]                 ; the same header: where blocks begin
//     mov qword ptr [rbx + 0x18], r8    ; free_list = the chunk's first block
//     mov edx, dword ptr [rbx]          ; block_size, the stride of ...
//     add rdx, r8                       ; ... the free list's threading ...
//     mov qword ptr [r8], rdx           ; ... block i -> block i + 1
//     mov rax, qword ptr [rbx + 0x10]   ; chunk_list's old head ...
//     mov qword ptr [r10], rax          ; ... written into the new chunk ...
//     mov qword ptr [rbx + 0x10], r10   ; ... which becomes the head
//     mov rdi, qword ptr [rbx + 0x18]   ; free_list, the pop: ...
//     mov rcx, qword ptr [rdi]          ; ... the next free node ...
//     mov qword ptr [rbx + 0x18], rcx   ; ... becomes the head
//     inc dword ptr [rbx + 8]           ; active_count
//
// `get` is reached the way §21's handoff is: §19 already identifies the
// factory's allocation call, and this is the function that call lands on.
// Nothing about the callee is assumed -- not its address, not its size, not the
// register it keeps `this` in -- and the five offsets are read out of its body
// rather than out of a table.
//
// Each of the five is named by a shape only it has, and each shape is a
// *relation between instructions* rather than a displacement:
//
//   * `block_size` is the stride of the free list's threading -- a dword off
//     `this` is added to a pointer and then stored through that pointer, which
//     is `base + i * block_size` one link at a time;
//   * `blocks_per_chunk` is the bound of a loop -- a dword off `this` is
//     decremented by one, compared, and branched *backwards* on;
//   * `active_count` is the increment -- a `+ 1` written straight to a dword
//     field, which the body does exactly once;
//   * `chunk_list` is the push -- a qword off `this` is stored *through* a
//     second register, and that register is then stored back into the field;
//   * `free_list` is the pop -- a qword off `this` is dereferenced, and the
//     dereference is stored back into the field.
//
// The rule's answer is then the *set*, and the count is what makes it a binding
// rather than five plausible readings: exactly five displacements are touched
// off `this` anywhere in the body, the five shapes have to name five distinct
// ones, and the two sets have to be equal.  A release that adds a field, or that
// reaches one of these through an encoding these shapes do not read, is refused
// and reported rather than half-read -- the same claim §19 and §21 make, in the
// same place.
//
// Two more things are checked, and both are agreements between two sites that
// were read separately:
//
//   * **The chunk's size is the product of the two dword fields.**  The body's
//     one `imul` takes its operands from the two fields the stride and the bound
//     named -- in either assignment, because the encoding decides which operand
//     is the memory one and multiplication does not care.
//   * **The chunk header is one pointer wide, and it is added on both sides of
//     the allocation.**  The constant added to the size before the call is the
//     constant added to the result after it, and that constant is
//     `sizeof(void*)`: 8 on Waystone, 4 on the 32-bit client, whose
//     `CDataChunk<T>::data()` is `this + 1` over four-byte pointers.  It is the
//     one number here that is a fact about the *architecture* rather than about
//     the release, and it is checked as one.
//
// The 32-bit client is the calibration for all of it: the same five roles read
// `block_size` 0, `blocks_per_chunk` 4, `active_count` 8, `chunk_list` 0xc and
// `free_list` 0x10 out of its `get` at 0x0095D110, and upstream's own
// declaration -- `uint32_t, uint32_t, uint32_t, CDataChunk<T>*, CDataNode<T>*` --
// is exactly that layout with four-byte pointers.  On Waystone the same five
// roles give 0, 4, 8, 0x10 and 0x18, which is the same declaration with eight.

// How far apart the legs of §23's shapes may sit.
//
// Measured, identically on all five releases: the stride's three instructions
// span 8 bytes, the bound's four span 8, the push's three span 7 and the pop's
// three span 7, because the compiler emits each group from one statement with
// nothing between the parts.  The window is a bound rather than an equality for
// the reason every other window here is -- what sits between is the compiler's
// business -- and 0x30 is more than three times the widest of them and less than
// the distance to the next loop.
constexpr size_t kAllocatorWindow = 0x30;

// How far before and after the allocation call the chunk header's two constants
// may sit.
//
// Measured: the `add` is 4 bytes before the call on every release measured, and
// the `lea` is 0xa after it on x64 and 3 on the 32-bit client, where the size is
// pushed rather than moved into a register and the result is read out of `eax`.
// Small, because these two instructions are the call's own argument setup and
// result use; there is nothing else in the window for them to be confused with.
constexpr size_t kChunkHeaderWindow = 0x10;

// The five fields of `CDataAllocator<CGNamePlateFrame>`, and the width of the
// chunk header, as byte offsets into the cell §19 resolved.
//
// All six are the *client's* numbers and not upstream's.  Upstream
// declares its members in an order, and the offsets those members land at are
// the compiler's business -- which is exactly why they are read out of the code
// that touches them and not out of the header that names them.  The 32-bit
// client is the check on that: there the same five roles give
// `chunk_list` 0xc and `free_list` 0x10 against 0x10 and 0x18 here, because two
// of the five members are pointers and a pointer is four bytes there.
struct AllocatorLayout {
    uint32_t blockSize = 0;       // the field holding the stride between blocks
    uint32_t blocksPerChunk = 0;  // ... and the one holding how many there are
    uint32_t activeCount = 0;     // the dword the `get` adds one to
    uint32_t chunkList = 0;       // the head of the chunk list
    uint32_t freeList = 0;        // the head of the free list
    uint32_t chunkHeader = 0;     // `sizeof(CDataChunk<T>*)`: where blocks begin
};

// What a successful resolution leaves behind.
struct Targets {
    // The class's own identity, as the compiler emitted it.
    uint8_t* typeDescriptor = nullptr;   // the TypeDescriptor, not its name
    uint8_t* primaryCol = nullptr;       // the Complete Object Locator, offset 0
    uint8_t* secondaryCol = nullptr;     // the one with `offset` == kSubobjectOffset

    // The two vtables the constructor writes: at [this] and at
    // [this + kSubobjectOffset].
    uint8_t* vtable = nullptr;
    uint8_t* subobjectVtable = nullptr;

    // `CGNamePlateFrame::ctor(this, parent)` -- the only function in `.text`
    // that writes both vtables and is not itself in one.
    uint8_t* ctor = nullptr;

    // The function that allocates and constructs the plate: the one function
    // that reaches `ctor`, by a `call` or by the tail `jmp` a compiler emits
    // when the constructor is a helper's last statement.  On seven of the nine
    // releases measured this is `factory` itself; on build-8 and build-9 the
    // compiler split the two and this is the helper `factory` calls.
    uint8_t* builder = nullptr;

    // The client's create-or-update path for a unit's plate: the function that
    // caches the plate in `unit->nameplate_` and hands it to its set-unit.
    // Nothing calls this either; it is here because the plugin's route to the
    // two things below is through its bytes.
    uint8_t* factory = nullptr;

    // `CDataAllocator<CGNamePlateFrame>` -- the static the factory allocates
    // from, zero in the file's image of it and filled in at startup.
    uint8_t* allocator = nullptr;

    // `CDataAllocator<CGNamePlateFrame>::get` -- the function that cell's
    // allocation call lands on, and the function §23 reads the cell's own layout
    // out of.  Nothing in the plugin calls it: what it is for is the walk below.
    uint8_t* allocatorGet = nullptr;

    // The five fields of that cell, and the width of its chunk header.
    AllocatorLayout allocatorLayout;

    // Where that function caches the plate in the object it is called with:
    // `unit->nameplate_`, as a byte offset.
    size_t plateSlotOffset = 0;

    // `CGNamePlateFrame::owner_guid_`: the unit the plate belongs to, as a byte
    // offset into the frame.  Derived from the store the factory's next call
    // makes, which writes the value it read through the unit's *entry* pointer.
    size_t ownerGuidOffset = 0;

    // The four bytes the constructor leaves between the frame's link node and
    // that guid -- upstream's `_alignment`, where it keeps the plate's id.
    size_t plateIdOffset = 0;

    // `_pad[0]` relative to `plateIdOffset`: the byte upstream borrows for
    // `isOpaque`, and the one `Set/GetOcclusionEnabled` round-trip.  The
    // upstream's `_pad[1]` is the byte above it: `Track` sets it when a plate
    // is adopted and §40's alpha decision is its only writer back to zero.
    // The alpha byte itself is not padding -- it is
    // `CSimpleFrame::alpha_self_`, `alphaSelfOffset` below.
    //
    // A gap from the id rather than an absolute offset, because the two bytes
    // are not a member of either class: they are what the client leaves between
    // a word store and a qword store, and a client that moved the id would move
    // them with it.  Measured 0x86 on all six releases; derived by `CheckIn`
    // from the constructor's store pattern, not written down here.
    size_t padGap = 0;

    // The offset the guid was read through, inside the unit: `unit->entry` as
    // this client lays it out.  Reported rather than assumed, because the plugin
    // has its own answer for the same field -- `client_api.h`'s
    // `kObjectEntryOffset`, which §17.1 derived from an unrelated call site --
    // and a derivation that is worth anything is one whose answer can be held
    // against another's.
    size_t objectEntryOffset = 0;

    // `CSimpleFrame::is_shown_`, in the base subobject this class shares with
    // every other client widget.  It sits *below* the frame's own members, which
    // is the one thing about it §21's two offsets can confirm: upstream
    // declares it in `CSimpleFrame`, and the id hole §21 measured is the first
    // member of the derived class.
    size_t isShownOffset = 0;

    // `CSimpleFrame::alpha_self_`: the frame's own alpha, the byte the
    // upstream's `isTransparent()` reads (`ptr->alpha_self_ == 0`) and its
    // alpha hook drives.  `alpha_parent_` is the byte above it -- upstream
    // declares the two next to each other, and the function the setter leaves
    // through multiplies them -- so `alphaSelfOffset + 1` is the whole of what
    // the plugin needs to name the pair.  Like `isShownOffset`, it sits below the
    // frame's own first member.
    size_t alphaSelfOffset = 0;

    // --- the alpha decision, as the client decides it -----------------------
    //
    // Upstream's `plateAlpha_site` replaces a whole 32-bit decision block,
    // not a value: it takes the unit, asks whether it is the locked target, and
    // pushes 0xff or 0x7f for the frame's setter.  The x64 client spells the
    // same decision out in one place, and the plugin's hook replaces that block
    // with its own answer.  `CheckIn` derives the four addresses below from the
    // block's bytes, and the block is required to call the function §36 already
    // named -- so the hook and the byte it eventually writes are one measured
    // object rather than two plausible ones.
    //
    //   `alphaBlock`          the `test rax, rax; je dim` the hook overwrites
    //                         (five bytes, the jump's whole displacement)
    //   `alphaContinuation`   the `mov rcx, rdi; call setAlpha` both arms
    //                         share, and where the stub returns
    //   `alphaTargetGuidCell` the cell the block's own span compares against
    //                         -- upstream's `object_mgr::getTargetGuid()`
    //   `setAlpha`            the setter §36 named, which both arms call
    uint8_t* alphaBlock = nullptr;
    uint8_t* alphaContinuation = nullptr;
    uint8_t* alphaTargetGuidCell = nullptr;
    uint8_t* setAlpha = nullptr;

    // --- the reaction-change function (the reaction hook's site) ------------
    //
    // `CGUnit_C::UpdateReaction`: the function upstream's
    // `updateReaction_hook` replaces with a detour that runs the client's body
    // and then asks the registry which entries the change touched.  The x64
    // function is identified by its *whole* body -- the prologue it shares
    // with half the image is not evidence -- and the body's three fields are
    // checked against two other derivations: the plate it loads and the unit
    // entry it compares have to be §21's `plateSlotOffset` and
    // `objectEntryOffset`, and its signal has to be upstream's 49.
    //
    // The entry point is the whole address the hook needs.  `CheckIn` reports
    // it only when the body appears exactly once: two copies would be two
    // update paths, and a hook on the wrong one would fan out from a function
    // the client never runs.
    uint8_t* updateReaction = nullptr;
};

// Resolve every address above against the host module, or answer false and say
// why, having bound nothing.
//
// Reads the module's own section table for the two kinds of range the
// derivation needs -- `.text` for the code, and every section without
// `IMAGE_SCN_MEM_EXECUTE` for the RTTI, the vtables and the allocator -- so a
// release whose linker named its sections something else is still read
// correctly.  Then it makes the two string agreements, which are the part a
// buffer cannot answer.
bool Resolve(std::string& error);

// True when every check above passed.
bool Ready();

// What `Resolve` found.  Only meaningful once `Ready()`.
const Targets& Get();

// `object_mgr::getTargetGuid()` -- upstream's `*reinterpret_cast<guid_t*>(
// 0x00BD07B0)`, the static wowdecomp names `CGGameUI::m_lockedTarget`
// (`GameUI.cpp:1033-1034`).  The cell is not a new derivation: it is exactly
// the one `Targets::alphaTargetGuidCell` names, because the alpha decision
// block's span is upstream's `m_lockedTarget == unit->m_obj->m_guid`
// (`NamePlateFrame.cpp:263`), and §40 requires that span to load the cell in
// writable data before the module is Ready.
//
// Read live, on every call: the client replaces the target whenever the player
// does, and a copy taken at resolve time would be the target at login.  A null
// cell answers zero, which is upstream's answer when there is no target --
// and on a ready module the cell is never null (the alpha block would not have
// resolved), so the guard is for hosts and for callers that arrive before
// `Resolve`.
inline uint64_t TargetGuid() {
    const Targets& t = Get();
    if (t.alphaTargetGuidCell == nullptr) {
        return 0;
    }
    uint64_t guid = 0;
    std::memcpy(&guid, t.alphaTargetGuidCell, sizeof guid);
    return guid;
}

// Every block of every chunk of the nameplates' allocator, live or free.
//
// This is upstream's `CDataAllocator<T>::forEachBlock`, translated: the
// chunk list is walked from its head, a chunk's blocks are the
// `blocksPerChunk` steps of `blockSize` that follow its header, and the header
// is the one pointer the client allocated in front of them -- which is why
// `chunkHeader` is a number this module had to read rather than one it could
// assume.  The numbers are the caller's `layout` because they are the client's,
// and together with the cell they are §23's whole answer.
//
// The free list is deliberately not walked.  A freed block still holds a link
// where its object was, so the allocator cannot say whether a block is a plate;
// what can is the block's own first qword, which is upstream's
// `isConstructed` and the registry's business rather than this function's.  That
// is why every block of every chunk is handed over, and why the callback takes
// an untyped pointer: the plugin has no `CGNamePlateFrame`, only a vtable to
// compare against.
//
// A chunk *is* released by nothing, which is the other half of upstream's
// own comment ("chunks are never released before wipe, so this is a plain walk")
// -- so a chunk handed to this walk cannot be unlinked by the block the callback
// is looking at, and the walk needs no snapshot.
template <typename Fn>
void ForEachBlock(uint8_t* allocator, const AllocatorLayout& layout, Fn&& fn) {
    if (allocator == nullptr) {
        return;
    }
    const auto next = [](const uint8_t* at) -> uint8_t* {
        return *reinterpret_cast<uint8_t* const*>(at);
    };
    const auto dword = [](const uint8_t* at) -> uint32_t {
        return *reinterpret_cast<const uint32_t*>(at);
    };
    // The layout says *where* the two numbers are and the cell says what they
    // are: an allocator's block size is a runtime value, because the cell was
    // built by the client's own constructor, and only its offset is a fact about
    // the release.
    const uint32_t stride = dword(allocator + layout.blockSize);
    const uint32_t count = dword(allocator + layout.blocksPerChunk);
    for (uint8_t* chunk = next(allocator + layout.chunkList); chunk != nullptr;
         chunk = next(chunk)) {
        uint8_t* const base = chunk + layout.chunkHeader;
        for (uint32_t i = 0; i < count; ++i) {
            fn(base + static_cast<size_t>(i) * stride);
        }
    }
}

// --- the check, without an image --------------------------------------------
//
// `Resolve` is the module's section table and then this.  The split is
// `bindings_api.h`'s and `securecmd_api.h`'s, for their reason: every claim
// here is a claim about *bytes*, and a test that can only run against a real
// Waystone.exe can only be run by someone who has one.
//
// It is drawn one notch further out than `bindings_api`'s, and the difference
// is worth stating because a reader who knows that file will look for it.
// `bindingsapi::CheckIn` takes a bare `.text` and leaves every data agreement to
// `Resolve`, because there the data was five addresses a pattern had already
// named.  Here the data *is* the derivation -- the anchor, the COLs, the two
// vtables, the allocator cell -- and a split that left it in `Resolve` would
// leave the RTTI chain, which is the whole of what this module has to say,
// untested.  So `CheckIn` takes the sections and derives everything; what
// `Resolve` keeps is the two strings, which are the only claims here that are
// about the *client* rather than about the image's shape.
//
// `Image` is the sections, as the caller measured them, plus the base the image
// is mapped at -- because a vtable's `[-1]` slot and the RTTI's own `pSelf`
// field are both *absolute* in a loaded image and *image-relative* in the file,
// and which one a reader is looking at is the difference between a working check
// and one that silently finds nothing.  Every RIP-relative displacement this
// module follows is therefore resolved in RVA space and looked up again, rather
// than added to a pointer: the arithmetic is the same only when the sections
// happen to be adjacent, and the one thing that is certain about a linker is
// that it will move them when it feels like it.
//
// There is one `text` and a *list* of data, rather than one of each, because
// this class's RTTI does not live in a fixed section.  Measured: the type
// descriptor is in `.rdata` on build-1 and in `.data` on build-6, and the
// releases this plugin tracks are not consistent about which.  A reader that
// knew which was which would be a reader that refused half the releases for a
// reason that has nothing to do with the binding, so the module asks each
// section the only question it can answer -- is it executable -- and searches
// all the ones that are not.
//
// `writable` is carried per region because exactly one claim in this file is
// about it: the cell the factory allocates from.  A type descriptor, a COL and a
// vtable are all `const` and cannot be in a writable section; an allocator is a
// static that the client fills in at startup and cannot be anywhere else.
struct Region {
    const uint8_t* begin = nullptr;
    const uint8_t* end = nullptr;
    bool writable = false;

    size_t size() const { return static_cast<size_t>(end - begin); }
};

struct Image {
    const uint8_t* base = nullptr;  // the address rva 0 maps to
    Region text;                    // executable
    const Region* data = nullptr;   // every non-executable section, in order
    size_t dataCount = 0;
};

// The function containing `at`, or false when the caller cannot say.
//
// A callback rather than a call into `image.h`, because `image::FunctionExtent`
// asks the *host module's* headers a question and this check has to be runnable
// against a buffer that is not a module.  `bindings_api.h`'s `BodyLookup` is
// the same shape for the same reason.
struct Body {
    const uint8_t* begin = nullptr;
    const uint8_t* end = nullptr;
};

using BodyLookup = bool (*)(const uint8_t* at, Body& out);

// Derive everything in `Targets` from `image`, or answer false and say why.
//
// Nothing is left half-filled on failure.  `body` is asked about the two
// candidate constructors, and every address the answer is compared against was
// derived from the RTTI and not from the code.
bool CheckIn(const Image& image, BodyLookup body, Targets& out, std::string& error);

}  // namespace nameplateapi
