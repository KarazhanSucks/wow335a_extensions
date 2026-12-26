// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// The client's own objects, bound by signature.
//
// Class O reads client state: a unit token becomes a GUID, the GUID becomes a
// `CGUnit_C*`, and a field inside that object answers the question.  All three
// steps are functions the client already has, so this file's job is to find
// them rather than to reimplement them -- the same rule the rest of the plugin
// follows, and the reason the design notes could answer "does a struct layout need
// re-deriving?" with "no".
//
// What made this cheap, written down so the next class can look for the same
// thing:
//
//   * The **descriptor block is ABI-portable**.  `UnitEntry` in upstream
//     headers holds no pointers and no target-width type, so its layout is
//     byte-identical on x86-64.  Field *offsets* never needed re-deriving; only
//     the pointer to the block did, and only once.
//   * The **unit-token strings survive verbatim** in `.rdata`, in the original
//     order, which is what makes the token parser findable at all.
//   * The **object lookup is a faithful translation**.  Waystone's version has
//     the same TLS-slot indirection, the same null checks in the same order,
//     and the same type-mask test as the 32-bit one -- it differs only in the
//     pointer widths.  A function that was translated rather than rewritten is
//     a function whose *shape* is a signature.
//
// The two halves of this layer are two translation units.  client_api.cpp holds
// the signatures and `Resolve`, which need an image with the client's bytes in
// it; object_api.cpp holds the vtable-slot calls (`ObjectName`, `ObjectPosition`
// and the rest of the family declared below) and `GuidFromString`, which run at
// call time and need nothing a test host cannot supply.  See the header comment
// there -- that split is what lets the host tests exercise the real vtable
// guard and the real parser instead of a copy of each.
//
// The signatures live in client_api.cpp and *only* there, for the reason
// lua_api.h gives: the analysis scripts reads them out of that file, so
// the tool that checks them across every release cannot drift from the DLL that
// ships.
#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <type_traits>

// A client object identifier.  Eight bytes, and -- unusually for this plugin --
// the same eight bytes on both targets, which is why the descriptor block
// survived the recompile.
using guid_t = uint64_t;

namespace clientapi {

// `TypeMask`, from upstream `ObjectManagerEnums.h`.  The client tests a
// candidate object against one of these before handing it back, so passing the
// wrong one is how you get a null instead of a crash.
enum TypeMask : uint32_t {
    eTypemaskObject = 0x1,
    eTypemaskItem = 0x2,
    eTypemaskContainer = 0x4,
    eTypemaskUnit = 0x8,
    eTypemaskPlayer = 0x10,
    eTypemaskGameobject = 0x20,
    eTypemaskDynamicobject = 0x40,
    eTypemaskCorpse = 0x80,
};

// Byte offset of `CGUnit_C::descriptors_`.
//
// The one number in this file that is a layout fact rather than a signature,
// and therefore the one the tool re-derives rather than merely re-checks.  It
// is 0x160 in every release measured; the design notes records the two field
// reads that pin it, and neither is an inference from upstream header --
// both are checks the client performs that only come out right if the offset is
// right.
constexpr size_t kUnitDescriptorsOffset = 0x160;

// Field indices into the descriptor block, from upstream
// `DescriptorsEnums.h`.  These are protocol constants, not layout: the client
// and the server agreed on them in 2008 and the recompile did not change them.
//
// Note that the *index* is not the *struct offset*.  `UnitEntry` starts at
// `eObjectEnd`, so `offset = (index - eObjectEnd) * 4`.  The plugin uses indices
// because they cannot drift.
//
// **Every value below is written as upstream writes it: `eObjectEnd + N`,
// with N spelled exactly as `DescriptorsEnums.h` spells it.**  That is not
// decoration.  This block was first written from the *offsets* -- 0x20, 0x28 --
// and a reader "correcting" it against a half-remembered N produced 0x0E and
// 0x10, which are the right numbers for the wrong column and would have made
// `UnitOwner` read two unrelated fields and return a plausible, wrong GUID.
//
// Two things make the sum form worth the width:
//
//   * Upstream's capitalisation is irregular -- `eUnitFieldSummonedby`,
//     with a lowercase `b`.  A grep for `eUnitFieldSummonedBy` finds nothing,
//     and an empty grep is easy to misread as a wrong value instead of a wrong
//     spelling.  Quoting the name here means the next reader greps the name
//     that exists.
//   * `N` and `eObjectEnd + N` differ by six, and the offsets differ by 24
//     bytes.  Both columns are four-ish characters.  Keeping the sum visible
//     puts the two on the same line, where a swap is visible, instead of in a
//     comment and an initialiser, where it is not.
constexpr uint32_t eObjectEnd = 0x0006;

// `ObjectEntry`'s own fields -- the six the block starts with, and the only
// part of the block that is not covered by one of the enums below.
//
//     struct ObjectEntry {     // Descriptors.h
//         guid_t   guid;       // two descriptor fields, like every GUID here
//         int      type;
//         int      entry;
//         float    scale;
//         uint32_t pad;
//     };
//
// Spelled as plain indices rather than as `eObjectEnd + N`, and this is the one
// place in this file where the sum form is *not* used: these six are what
// `eObjectEnd` counts to, so writing them the other way round would put the two
// enums in a circle.
//
// **None of these may be handed to `FieldOffset`.** That conversion subtracts
// `eObjectEnd`, and for an index below it the subtraction wraps: `FieldOffset`
// of `eObjectFieldType` is 0x3FFFFFFF8, not a small negative. The accessors for
// this end of the block are `EntryField` and `TypeMaskOf` below, which index
// `entry_` -- the array's own base pointer, at `obj+0x10` -- rather than
// `descriptors_`, which is that same array `eObjectEnd` fields further in.
enum ObjectField : uint32_t {
    eObjectFieldGuid  = 0x0000,
    eObjectFieldType  = 0x0002,
    eObjectFieldEntry = 0x0003,
    eObjectFieldScale = 0x0004,
};

// Where `CGObject_C::entry_` lives in the object.  The descriptor array is
// embedded in the object at `obj+0x2AA0` and `entry_` points at it, while
// `descriptors_` at `kUnitDescriptorsOffset` is that same array plus the unit
// entry's own start.  §13.1 measured the embedding from one end (the
// player-entry pointer's initializer); §17.1 measures this end out of the
// client's own type dispatch, which does `mov rax,[rdi+0x10]` and indexes
// `[rax+8]` to test the object's type mask -- three different bits of it, in
// three branches of one function.
//
// The same function also reads `[rax]` as the object's GUID, 0x24 bytes past
// the end of the pattern that finds the field.  That is a sighting and not a
// check -- nothing in this plugin would notice if a release stopped doing it --
// so it is recorded here as one rather than folded into the claim above.
constexpr size_t kObjectEntryOffset = 0x10;

// The distance between the two views of the one array.  Assertable, and worth
// asserting because both `eObjectEnd` and the number 0x18 appear in prose
// elsewhere in this plugin and only one of the two was checked by anything.
constexpr size_t kEntryToUnitEntry = eObjectEnd * sizeof(uint32_t);
static_assert(kEntryToUnitEntry == 0x18,
              "the unit entry begins eObjectEnd fields into the descriptor "
              "array and a field is four bytes; if this fails, eObjectEnd was "
              "edited, not the client");

enum UnitField : uint32_t {
    // Three consecutive GUIDs, two fields each, in `UnitEntry`'s own order.
    // The run is the corroboration: a six-field slip in either direction
    // breaks it, and the struct offsets are 0x18, 0x20, 0x28.
    eUnitFieldCharmedby  = eObjectEnd + 0x0006,   // -> +0x18
    eUnitFieldSummonedby = eObjectEnd + 0x0008,   // -> +0x20
    eUnitFieldCreatedby  = eObjectEnd + 0x000A,   // -> +0x28

    eUnitFieldLevel      = eObjectEnd + 0x0030,   // -> +0xC0
    eUnitFieldFlags      = eObjectEnd + 0x0035,   // -> +0xD4
    eUnitFieldCombatreach = eObjectEnd + 0x003C,  // -> +0xF0
    eUnitDynamicFlags    = eObjectEnd + 0x0049,   // -> +0x124
    eUnitNpcFlags        = eObjectEnd + 0x004C,   // -> +0x130
};

// The conversion, once, as a function -- so no call site repeats the
// subtraction and none of them can disagree about it.
constexpr size_t FieldOffset(uint32_t index) {
    return static_cast<size_t>(index - eObjectEnd) * sizeof(uint32_t);
}

// A GUID is **two** descriptor fields.  That is a fact about the protocol, not
// about the recompile, and it is the reason `UnitOwner` needs a 64-bit read
// rather than the 32-bit one every other field here uses.
//
// The two `static_assert`s below say the enum above encodes it: the three GUID
// fields sit eight bytes apart, so each one spans its own index and the next.
// A reader who "fixes" one of these numbers to make the run six apart gets a
// build failure rather than a GUID assembled from half of one field and half of
// its neighbour -- which is a value that looks entirely plausible in a chat
// frame and is wrong.
constexpr size_t kGuidFieldSpan = 2 * sizeof(uint32_t);
static_assert(FieldOffset(eUnitFieldSummonedby) + kGuidFieldSpan ==
                  FieldOffset(eUnitFieldCreatedby),
              "the two GUID fields above must be one GUID apart; if this "
              "fails, the enum was edited, not the client");
static_assert(FieldOffset(eUnitFieldSummonedby) % alignof(uint64_t) == 0,
              "the 64-bit read in Field64 assumes the GUID fields are "
              "aligned; the descriptor block is 16-byte aligned and these "
              "offsets are multiples of eight");

// Two of these offsets were read off the client's own code rather than derived
// from upstream header, which is a different and better kind of evidence:
// `Script_UnitLevel` compares a unit's level against the player's level minus
// ten, and `Script_UnitHealth` tests the DEAD bit, and both only come out right
// for the offsets below.  Asserting them means a future edit that "corrects"
// one of these numbers to match a mis-transcribed column fails the build
// instead of failing in a battleground.
//
// The remaining fields have no independent check yet.  That is stated rather
// than implied, because a `static_assert` list that looks complete but is not
// is worse than a short one that says so.
static_assert(FieldOffset(eUnitFieldLevel) == 0xC0,
              "level's offset was verified against Script_UnitLevel; if this "
              "fails, the enum was edited, not the client");
static_assert(FieldOffset(eUnitDynamicFlags) == 0x124,
              "dynamic_flags' offset was verified against Script_UnitHealth's "
              "DEAD test");
static_assert(FieldOffset(eUnitFieldCombatreach) == 0xF0,
              "combat reach's offset was verified against the client's own "
              "interactable test, which reads it as `movss xmm0,[rax+0xf0]` "
              "and then adds the 4.0 upstream's getInteractDistanceSq "
              "names -- see docs/plugins/awesome_wotlk.md");

// --- where the unit fields end, and the player entry begins ------------------
//
// `GetInventoryItemTransmog` (§3's row 4, class O by dependency) reads further
// into the block than class O's six functions do: it reads
// `PlayerEntry::visible_items`.  Everything below is the same kind of fact as
// the enum above -- an index spelled as `DescriptorsEnums.h` spells it -- but
// this is the first place in the plugin where a *client-side measurement* pins an
// index rather than merely agreeing with the header, and §13.1 is that
// measurement.
//
// The short version, because it is what makes the three numbers below more than
// a transcription.  The client's descriptor array is embedded in the unit
// object (`obj+0x2AA0` in the release §13.1 measured) and indexed by absolute
// index; `[obj+0x160]` -- this file's `kUnitDescriptorsOffset` -- is that array
// **plus 0x18**, which is `eObjectEnd` fields of 4 bytes.  The object's other
// view, `entry_` at `obj+0x10`, is the array itself.  So:
//
//   * the client's own pointer to the *player entry* is a qword in the object
//     whose offset is not fixed: `0x1890` in the release §13.1 measured,
//     `0x1888` or `0x1898` in others (§13.6).  The initializer sets it to
//     `array + 0x250` (`0x94 * 4`, and `0x94` is `eUnitEnd`).
//     `descriptors_ + 0x238` is the same address, which is what `eUnitEnd`'s
//     assertion below says;
//   * the client's own slot code reads a visible item at
//     `[obj+cell] + slot * 8 + 0x21C`, with `cell` as above, and `0x21C` is
//     `offsetof(PlayerEntry, visible_items)` in upstream header -- 40
//     bytes of duel/guild/bytes fields, then 25 twenty-byte quest entries.
//     `descriptors_ + 0x454` is that address, which is `ePlayerVisibleItem1`
//     `Entryid`'s assertion;
//   * it bounds itself with `cmp esi, 0x12`, so the array is 19 slots, which is
//     the third assertion.
//
// All three are one measurement seen from three ends, which is why they are
// asserted together rather than one at a time.  The cell is the one piece that
// moves between releases; the bias, the field, the stride and the count do not,
// and `the analysis scripts` holds every release to that (the design notes
// §13.6).
constexpr uint32_t eUnitEnd = eObjectEnd + 0x008E;   // -> +0x238

enum PlayerField : uint32_t {
    // The first slot of the visible-item array, and both of its fields.  The
    // run continues to `ePlayerVisibleItem19Entryid = eUnitEnd + 0x00AB`
    // (`+0x4E4`), which is what the 19-slot assertion below checks.
    ePlayerVisibleItem1Entryid     = eUnitEnd + 0x0087,   // -> +0x454
    ePlayerVisibleItem1Enchantment = eUnitEnd + 0x0088,   // -> +0x458
};

// `PlayerEntry::PlayerVisibleItem` from upstream `Descriptors.h`.
//
// `enchant` is declared `int` there even though `DescriptorsEnums.h` types the
// field `TWO_SHORT`: the client packs the two enchant ids into one dword and
// upstream hands the whole dword to Lua.  Kept as upstream declares
// it -- unpacking it here would be a different function, and the addon that
// reads it is expecting the client's own packing.
struct PlayerVisibleItem {
    int32_t entry_id;
    int32_t enchant;
};

// `std::ssize(entry->player_entry.visible_items)` in upstream, and
// `cmp esi, 0x12` in the client.
constexpr int kVisibleItemSlots = 19;

// One slot's worth of descriptor *indices*: `entry_id` then `enchant`.  Named
// because a slot step written as a bare `+ 2` at the call site is where a
// reader stops being able to tell an index step from a byte step.
constexpr uint32_t kVisibleItemIndexStride = 2;

static_assert(kVisibleItemIndexStride * sizeof(uint32_t) ==
                  sizeof(PlayerVisibleItem),
              "a visible item is one entry id and one enchantment, four bytes "
              "each; this fails only if PlayerVisibleItem was edited");
static_assert(FieldOffset(eUnitEnd) == 0x238,
              "eUnitEnd is where PlayerEntry begins; the client's own "
              "player-entry pointer ([obj+cell] = array + 0x250, less the "
              "0x18 the descriptor pointer sits above the array; cell moves "
              "by release) is what pins it -- see the comment above, and "
              "docs/plugins/awesome_wotlk.md");
static_assert(FieldOffset(ePlayerVisibleItem1Entryid) == 0x454,
              "the first visible item's entry id was measured as the client's "
              "own [obj+cell] + 0x21C; if this fails the enum was edited, "
              "not the client");
static_assert(FieldOffset(ePlayerVisibleItem1Enchantment) ==
                  FieldOffset(ePlayerVisibleItem1Entryid) + sizeof(uint32_t),
              "a slot's two fields are adjacent -- entry id first, then "
              "enchantment, in upstream's own declaration order");
static_assert(FieldOffset(ePlayerVisibleItem1Entryid) +
                      (kVisibleItemSlots - 1) * sizeof(PlayerVisibleItem) ==
                  0x4E4,
              "the nineteenth slot's entry id must land on "
              "ePlayerVisibleItem19Entryid (eUnitEnd + 0x00AB -> +0x4E4); this "
              "is the count in upstream header, the count the client "
              "bounds itself with, and this file's stride, all at once");

// --- gameobjects ------------------------------------------------------------
//
// A gameobject's descriptor block is reached through the **same** field as a
// unit's -- `[obj+0x160]` -- which is what `kUnitDescriptorsOffset` is really
// about.  The name is historical: class O found the offset on units first, and
// the thing it names is `descriptors_` in `CGObject_C`, the base of all of
// them.  §17 is where a gameobject's own code is seen reading it.
//
// What differs per object type is where inside the block a given field sits,
// and a gameobject's `subtype` is a **byte**, not a dword.  Upstream's
// `GameobjectTypes` is declared `int8_t`, and the client reads it with
// `movsx` -- the same statement from the other end, which is why the plugin
// reads a signed byte too rather than a masked dword.
//
// The client's half of the claim, because an `offsetof` against a struct
// transcribed here only proves the plugin agrees with itself.  Every release
// measured contains exactly one function that does this:
//
//     mov    rax, [rdi + 0x160]            ; descriptors_
//     movsx  rcx, byte ptr [rax + 0x2d]    ; the gameobject's subtype
//     cmp    ecx, 0x23                     ; 35 -- GameobjectTypes' last value
//     ja     <default arm>
//     mov    ecx, [rdx + rcx*4 + <table>]
//     add    rcx, rdx
//     jmp    rcx                           ; a 36-entry switch on the subtype
//
// A byte read out of the descriptor block, bounded by the gameobject type
// enum's top value and used as a jump-table index, is not something a wrong
// offset produces by accident.
constexpr size_t kGameobjectSubtypeOffset = 0x2D;

// `GameobjectTypes`, from upstream `ObjectManagerEnums.h`.  A protocol
// constant like `TypeMask` above, and transcribed in full for the same reason:
// a partial enum with holes leaves a reader unable to tell a deliberate gap from
// a value that was never there.
//
// **`int8_t`, and that is part of the claim rather than a detail.**  It is why
// the client reads the descriptor byte with `movsx` rather than `movzx`, and why
// `GameObjectEntryLayout` below spells the field `int8_t` too.  The values are
// written as upstream writes them -- bare, with no `= N` on every line --
// so that a reader comparing the two can diff them; a value silently renumbered
// here would move every subtype after it.
//
// Three of the values have a witness in the client's own code, and they are the
// three asserted below rather than left to the transcription: the last member
// bounds a jump table, and two others are the arms of a usability predicate.
enum GameobjectType : int8_t {
    eGameobjectTypeDoor = 0,
    eGameobjectTypeButton = 1,
    eGameobjectTypeQuestgiver = 2,
    eGameobjectTypeChest = 3,
    eGameobjectTypeBinder = 4,
    eGameobjectTypeGeneric = 5,
    eGameobjectTypeTrap = 6,
    eGameobjectTypeChair = 7,
    eGameobjectTypeSpellFocus = 8,
    eGameobjectTypeText = 9,
    eGameobjectTypeGoober = 10,
    eGameobjectTypeTransport = 11,
    eGameobjectTypeAreadamage = 12,
    eGameobjectTypeCamera = 13,
    eGameobjectTypeMapObject = 14,
    eGameobjectTypeMoTransport = 15,
    eGameobjectTypeDuelArbiter = 16,
    eGameobjectTypeFishingnode = 17,
    eGameobjectTypeSummoningRitual = 18,
    eGameobjectTypeMailbox = 19,
    eGameobjectTypeDoNotUse = 20,
    eGameobjectTypeGuardpost = 21,
    eGameobjectTypeSpellcaster = 22,
    eGameobjectTypeMeetingstone = 23,
    eGameobjectTypeFlagstand = 24,
    eGameobjectTypeFishinghole = 25,
    eGameobjectTypeFlagdrop = 26,
    eGameobjectTypeMiniGame = 27,
    eGameobjectTypeDoNotUse2 = 28,
    eGameobjectTypeCapturePoint = 29,
    eGameobjectTypeAuraGenerator = 30,
    eGameobjectTypeDungeonDifficulty = 31,
    eGameobjectTypeBarberChair = 32,
    eGameobjectTypeDestructibleBuilding = 33,
    eGameobjectTypeGuildBank = 34,
    eGameobjectTypeTrapdoor = 35,
};

static_assert(eGameobjectTypeMailbox == 19,
              "the client's own usability predicate compares the subtype "
              "against 0x13 and answers true; if this fails the enum was "
              "edited, not the client -- see docs/plugins/awesome_wotlk.md");
static_assert(eGameobjectTypeBarberChair == 32,
              "the same predicate compares against 0x20 fourteen bytes later "
              "and answers false");
static_assert(eGameobjectTypeTrapdoor == 35,
              "0x23 bounds the client's 36-entry switch on the subtype, which "
              "is this enum's last member");

// Upstream's `GameObjectEntry`, transcribed only far enough to say where
// `subtype` is.  This is not a type the plugin uses -- nothing here constructs or
// casts to one -- it is the half of the claim that comes from the header, with
// the other half coming from the client (see below).  `subtype` is spelled
// `int8_t` because that is what `GameobjectTypes` is backed by; a `uint8_t`
// here would still have the same offset and would be the wrong claim.
struct GameObjectEntryLayout {
    uint64_t created_by;
    uint32_t display_id;
    uint32_t flags;
    float parent_rotation[4];
    struct {
        uint16_t low;
        uint16_t high;
    } dynamic;
    uint32_t faction;
    uint32_t level;
    uint8_t byte0;
    int8_t subtype;
    uint8_t byte3;
    uint8_t byte4;
};
static_assert(offsetof(GameObjectEntryLayout, subtype) ==
                  kGameobjectSubtypeOffset,
              "the gameobject subtype's offset was derived from upstream's "
              "own declaration of GameObjectEntry, and the client was measured "
              "reading the same byte; if this fails the struct above was "
              "edited, not the client");
static_assert(sizeof(GameObjectEntryLayout) == 0x30,
              "GameObjectEntry ends four bytes of bytes-and-subtype after "
              "`level` and is padded to eight; a size that drifted would mean "
              "the transcription above dropped or added a field, and the "
              "offsetof assertion would still have passed if it did so before "
              "`subtype`");

// The subset of the client's object layer this plugin calls.
//
// `objectGet` takes a `__FILE__`/`__LINE__` pair.  Those arguments are
// **provably dead** -- Waystone's own body overwrites both registers on entry
// (`mov r8d, [rip+...]` and `mov r9d, 0x10`) -- so passing them costs nothing.
// They are passed anyway, because the day a release revives the assert behind
// them is the day the argument that names the caller starts mattering, and it
// costs nothing to have been right.
struct Api {
    // `unitToken -> GUID`.
    //
    // The client's real signature is
    // `bool f(const char*, guid_t*, bool defaultOnEmpty)` and the plugin declares
    // it without the bool on either end, which is a deliberate narrowing rather
    // than a transcription slip:
    //
    //   * The third argument is a **bool** read only on the empty-token path,
    //     where it selects between the caller's guid and a default. Every
    //     `Usage:` caller passes 0 and so does `GuidFromUnitToken` below, which
    //     is the path the client itself takes.
    //   * The return is a real bool, and the plugin ignores it on purpose. It
    //     does not mean "resolved": an unresolved token writes the sentinel
    //     `0xfffffffffffffffe` into the out-parameter and still returns true.
    //     Checking the guid is the only way to tell, and the caller here
    //     already does — the sentinel fails `objectGet`'s lookup and becomes a
    //     null object. So the bool would carry no information this plugin acts
    //     on, and a bool that is returned and ignored invites the reader to
    //     think something was checked.
    void (*tokenToGuid)(const char* token, guid_t* out, int defaultOnEmpty) = nullptr;

    // `GUID -> object`, or null.  Null also means "the object exists but is not
    // of this type", which is why the mask has to be right.
    //
    // `file`/`line` are provably dead -- the client's own body overwrites both
    // registers on entry -- so anything may be passed.  They are passed anyway
    // because it costs nothing and would matter if a release revived the assert
    // behind them.
    void* (*objectGet)(guid_t guid, uint32_t mask, const char* file, int line) = nullptr;

    // The local player's GUID, or zero when there is no object manager yet.
    //
    // The same three-step indirection `objectGet` performs -- `.data` slot, TEB,
    // TLS block -- stopping at the manager instead of walking on into the hash
    // table, and then reading one field.  Zero rather than a fault when the
    // manager is null, which is the client's own behaviour and the state every
    // caller is in before the first world is entered.
    guid_t (*getPlayerGuid)() = nullptr;

    // Every object in the world, once each: `callback(guid, user)` until it
    // answers zero, then stop.  Returns non-zero when the whole list was
    // walked, zero when the callback stopped it.
    //
    // One 64-bit GUID and one pointer, which is `enumObjs`'s 32-bit signature
    // with the two dwords folded into the register the ABI now has for them --
    // the list, the callback protocol and the return value are unchanged.  That
    // is worth stating because it is the second place in this layer where a
    // *signature* survived the recompile rather than merely a layout: the
    // 32-bit original pushes `guid_low, guid_high, user` and this one loads
    // `rcx, rdx`, and neither is visible to the code that supplies the callback.
    int (*enumObjects)(int (*callback)(guid_t, void*), void* user) = nullptr;

    // `isInWorld()` -- a byte in `.data`, not a function, so it is bound as one.
    //
    // The only entry here that is not a function pointer, and the reason is the
    // whole reason this layer exists: the client compiles the test inline at
    // each of its seven uses, so there is nothing to call.  What there is, is a
    // function that sets it and one that clears it, and those *are* findable --
    // see the derivation in client_api.cpp.  The plugin reads the byte the two of
    // them name rather than any address of its own.
    //
    // `volatile` because the client writes it from its own frame loop while a
    // feature may be holding the read across a call; a cached copy would answer
    // "in world" for a frame after leaving one.
    const volatile uint8_t* inWorldFlag = nullptr;

    // The two functions that write the flag above, bound as hooks rather than
    // called.
    //
    // They were resolved and cross-checked from the beginning -- the four
    // displacements that agree on one `.data` byte are how `inWorldFlag` was
    // found at all -- and until now they were logged and dropped, because a
    // binding nothing used is a binding nothing checks.  `extensions::framescript`
    // is the first user: it detours both so that the plugin's on-enter and
    // on-leave callbacks run where upstream's do, *before* the client has
    // finished the transition.  See extensions/framescript.h for why that
    // timing is not a detail.
    //
    // A `void` with no arguments on both ends.  §17's translation note for this
    // pair is the calling convention and only the convention: the 32-bit
    // `enterWorld` was `eFastcall` and `leaveWorld` was `eCdecl`, which on x64
    // is one convention, and neither takes an argument either way.
    void (*enterWorld)() = nullptr;
    void (*leaveWorld)() = nullptr;

    // True when the object layer itself resolved: a token parses and a GUID
    // finds an object.
    //
    // Deliberately **not** "every entry above", and the distinction is load
    // bearing rather than tidy.  `unit.cpp` installs class O behind this, and
    // class O reads neither the player's GUID nor the object list -- so a
    // predicate that demanded them would refuse to register five working
    // functions on a release where the interact feature is the part that broke.
    // Coupling the two sets of needs through one flag is how a whole class
    // disappears for a reason that has nothing to do with it.
    //
    // `inventory.cpp` already names its own requirements rather than inferring
    // them from here, and says why.  The interact feature does the same; that is
    // the pattern, and this stays the smaller thing it has always been.
    bool ready() const { return tokenToGuid != nullptr && objectGet != nullptr; }
};

// The resolved API.  Null entries until Resolve() succeeds, and they stay null
// if it does not -- safe to call at any point, including from a feature that was
// installed before resolution was attempted.
const Api& Get();

// Find every entry, cross-checking each against the ones it is known to call.
//
// Returns false with a reason in `error` if any entry is missing or fails its
// cross-check.  Partial success is not reported as success.
bool Resolve(std::string& error);

// --- the caller-facing shape ------------------------------------------------
//
// The 32-bit original's `object_mgr::guidFromUnitId` is a 41-byte wrapper that
// turns the three-argument parser into a one-argument one.  This is the same
// wrapper, for the same reason: every call site wants the GUID, not the out
// parameter, and the client's signature is an artefact of how it was compiled.
inline guid_t GuidFromUnitToken(const char* token) {
    guid_t out = 0;
    const Api& api = Get();
    if (api.tokenToGuid != nullptr) {
        api.tokenToGuid(token, &out, 0);
    }
    return out;
}

// --- world state ------------------------------------------------------------

// `object_mgr::isInWorld()`.
//
// False before resolution as well as outside a world, which is one answer for
// two situations on purpose: every caller is asking "may I touch the object
// list yet", and before `Resolve` the honest answer to that is no.  The
// alternative -- a third state -- would be a distinction no caller acts on.
inline bool IsInWorld() {
    const Api& api = Get();
    return api.inWorldFlag != nullptr && *api.inWorldFlag != 0u;
}

// The local player's GUID, or zero.
//
// Zero is not a GUID any object has, so `objectGet` turns it into a null object
// and the caller's null check covers both "no manager" and "no such object".
inline guid_t GetPlayerGuid() {
    const Api& api = Get();
    return api.getPlayerGuid != nullptr ? api.getPlayerGuid() : guid_t{0};
}

// `object_mgr::enumObjects`, translated rather than re-derived.
//
// Upstream's version, in full:
//
//     template <typename F>
//     bool enumObjects(F&& func) {
//         struct Wrapper {
//             static int __cdecl callback(uint64_t guid, void* udata) {
//                 auto& f = *static_cast<std::remove_reference_t<F>*>(udata);
//                 return f(guid) ? 1 : 0;
//             }
//         };
//         return enumObjs{}(&Wrapper::callback, &func) != 0;
//     }
//
// The `? 1 : 0` is upstream's and is kept: `f` returns a `bool` meaning
// "keep going", while the client's protocol counts down from a non-zero it
// compares against zero, and the two happen to agree on every value a `bool`
// can hold.  It is written out anyway so that a caller who returns `2` gets the
// client's behaviour and not C++'s.
//
// `f` must not be a temporary that dies before the walk ends -- it is passed by
// address, and the client holds that address across every call it makes.
//
// Answers false when unresolved, which reads as "the list was not walked".  That
// is the truthful answer and it is the safe one: an empty walk and a refused
// walk are the same thing to every caller here, and neither is an assertion
// failure in a client this plugin is a guest in.
template <typename F>
bool EnumObjects(F&& func) {
    const Api& api = Get();
    if (api.enumObjects == nullptr) {
        return false;
    }
    struct Wrapper {
        static int Callback(guid_t guid, void* user) {
            auto& f = *static_cast<std::remove_reference_t<F>*>(user);
            return f(guid) ? 1 : 0;
        }
    };
    return api.enumObjects(&Wrapper::Callback, &func) != 0;
}

// The descriptor block of an object, or null.  Written as `uint32_t*` and not
// as a typed pointer on purpose: the block is an array of 32-bit fields, and
// upstream header's `getValue` indexes it with `uintptr_t`, which is four
// bytes there and eight here.  Translating that accessor as-is is the one real
// trap in class O .
inline uint32_t* Descriptors(void* object) {
    if (object == nullptr) {
        return nullptr;
    }
    return *reinterpret_cast<uint32_t**>(
        static_cast<uint8_t*>(object) + kUnitDescriptorsOffset);
}

// The descriptor array's own base, or null -- `entry_`, the view that starts at
// the GUID rather than at the unit entry.  The client uses it for two things a
// port has no other way to reach: the object's own GUID (`entry_[0]`, a 64-bit
// read) and its type mask (`entry_[2]`).
inline const uint32_t* Entry(void* object) {
    if (object == nullptr) {
        return nullptr;
    }
    return *reinterpret_cast<const uint32_t* const*>(
        static_cast<const uint8_t*>(object) + kObjectEntryOffset);
}

// One 32-bit field of `entry_`, by **absolute** index -- `ObjectField`'s end of
// the block.
//
// Deliberately not spelled `Field(object, index)`: that one goes through
// `descriptors_`, whose field 0 is `eObjectEnd` fields further in, so the same
// index means two different addresses depending on which accessor is used and
// only one of the two is what a caller has in mind.  Two names, two index
// spaces, no conversion between them but the one in the assert above.
//
// A null `entry_` reads as zero, for the reason `Field` gives.
inline uint32_t EntryField(void* object, uint32_t index) {
    const uint32_t* entry = Entry(object);
    return entry != nullptr ? entry[index] : 0u;
}

// An object's type mask -- the network's `OBJECT_FIELD_TYPE`, which is what the
// client itself dispatches on.
//
// Upstream branches on `type_id_` instead: the client's *internal*
// seven-value enum, where `eTypeidUnit` (3) and `eTypeidPlayer` (4) are
// different values.  The two are not the same test -- `type_id_ == eTypeidUnit`
// asks for a unit that is not a player, and a mask's unit bit does not.  §17.3
// records why the plugin reads the mask anyway: the mask is where the client's
// own interactable test asks the question -- bit 3 for a unit, bit 4 for a
// player, bit 5 for a gameobject, three branches off one field in the very
// function row 10 is arranged around -- while five searches for a reader or a
// writer of `type_id_` in any release that this plugin tracks either came back
// empty or came back as shapes that identify nothing.  So this plugin has no way
// to name that field, and an offset named without a witness is a guess.
//
// A caller that needs "a unit, and not a player" therefore has to say so with
// `eTypemaskPlayer`, and should say why.  The interact scan does not: it
// excludes the local player by GUID and every other player by the npc-flags
// test, so the distinction cannot reach its answer.
inline uint32_t TypeMaskOf(void* object) {
    return EntryField(object, eObjectFieldType);
}

// An object's own GUID -- `entry_[0..1]`, upstream's `getGuid()`.
//
// A 64-bit read of the array's first two fields, which is the same "one value,
// two fields" fact `Field64` records about the descriptor block, seen from the
// other end of the array.  `Field64` cannot answer this one: it goes through
// `descriptors_`, which starts `eObjectEnd` fields in, so index 0 there is not
// the GUID.
//
// §17.1 saw the client read the same two words as a GUID -- `mov rax,[rdi+0x10]`
// then `[rax]` -- in the type dispatch Next to the mask read above, which is
// what makes this a translation rather than a guess about `entry_`'s layout.
// It is a *sighting* and not a check, in the sense §17.1 gives that word: the
// port would not notice a release that stopped doing it.  What the plugin does
// notice is `eObjectFieldGuid` being two fields wide, which the assertion
// below holds it to.
inline guid_t EntryGuid(void* object) {
    const uint32_t* entry = Entry(object);
    if (entry == nullptr) {
        return 0;
    }
    guid_t value = 0;
    memcpy(&value, entry, sizeof value);
    return value;
}
static_assert(eObjectFieldType * sizeof(uint32_t) == kGuidFieldSpan,
              "the object's GUID occupies the entry array's first two fields, "
              "so the type field starts exactly one GUID in; if this fails, "
              "ObjectField was edited, not the client");

// One 32-bit descriptor field.
//
// A null descriptor block reads as zero rather than as a fault: every caller
// here is answering a Lua question, and "the object has no flags" and "the
// object has no descriptor block" are the same answer to that question.
inline uint32_t Field(void* object, uint32_t index) {
    const uint32_t* block = Descriptors(object);
    return block != nullptr ? block[FieldOffset(index) / sizeof(uint32_t)] : 0u;
}

// One 64-bit descriptor field -- a GUID.
//
// This is `desc->summoned_by`, and writing it as a single 64-bit load is the
// point rather than a shortcut.  Upstream stores the GUID as one
// `guid_t`; splitting it into two 32-bit halves here would mean *choosing an
// order*, and a wrong choice produces a well-formed GUID for the wrong object.
// Reading the same eight bytes upstream reads means there is no order to
// choose.  `memcpy` rather than a cast for the usual reason: the block is a
// `uint32_t` array and aliasing a `uint64_t` out of it is what the standard
// declines to promise, even where the offset happens to be 8-aligned.
inline uint64_t Field64(void* object, uint32_t index) {
    const uint32_t* block = Descriptors(object);
    if (block == nullptr) {
        return 0;
    }
    uint64_t value = 0;
    memcpy(&value, reinterpret_cast<const uint8_t*>(block) + FieldOffset(index),
           sizeof value);
    return value;
}

// One row of `PlayerEntry::visible_items`, by zero-based slot.
//
// Two 32-bit reads and **not** one 64-bit load, unlike `Field64` above: the
// entry id and the enchantment are two fields that happen to be adjacent, not
// one value split in half, and upstream reads them as two.  An eight-byte
// read would produce the same two numbers on a little-endian target and would
// be wrong at exactly the moment it stopped being the same target.
//
// A slot outside the array reads as zeroes rather than as a fault, for the same
// reason `Field` does.  Note that the *caller* distinguishes "no such slot"
// from "an empty slot" before it gets here -- both read as zeroes, and the
// upstream answers nothing for the first and two zeroes for the second
// (§13.2) -- so this is the belt and not the braces.
inline PlayerVisibleItem VisibleItem(void* object, int slot) {
    PlayerVisibleItem item{0, 0};
    if (slot < 0 || slot >= kVisibleItemSlots) {
        return item;
    }
    const uint32_t step = static_cast<uint32_t>(slot) * kVisibleItemIndexStride;
    // A conversion and not a reinterpretation: upstream's field is an
    // `int`, so an entry id above 0x7FFFFFFF comes back negative there too, and
    // Lua is handed the same number it would have been handed in 2008.
    item.entry_id =
        static_cast<int32_t>(Field(object, ePlayerVisibleItem1Entryid + step));
    item.enchant = static_cast<int32_t>(
        Field(object, ePlayerVisibleItem1Enchantment + step));
    return item;
}

// --- the object vtable ------------------------------------------------------
//
// Six of `CGObject_C`'s virtual functions, addressed by slot index.  This is
// the one kind of binding in this layer that is not a signature: there are no
// bytes to look for, because a vtable slot holds whatever function the class
// gave it, so the index has to come from somewhere else.
//
//   slot  +off    reference declaration                       who uses it
//      8  +0x040  `virtual void getNamePosition(Vec3f&)`      the visible test
//     11  +0x058  `virtual Vec3f& getPosition(Vec3f&)`        the interact scan
//     13  +0x068  `virtual float getFacing()`                the interact scan
//     44  +0x160  `virtual void onRightClick()`              a queued interaction
//     53  +0x1A8  `virtual CM2Model* getObjectModel()`       the interact highlight
//     54  +0x1B0  `virtual const char* getObjectName()`      class O's unit name
//
// Slot 8 is measured from the client's own visibility function: its body loads
// the unit's vtable and calls `call qword ptr [rax+0x40]` to fill the name
// position, and §46's block is what replaces the rest of that body.
//
// The stride is `sizeof(void*)`, so the byte offsets above are upstream's
// `// N` comments with N doubled -- which is the *whole* of what the recompile
// changed about reaching a virtual function.
//
// What the indices rest on, with the measured part separated from the argued
// part, because "vtable indices are preserved across a recompile" is an
// argument and an argument is not a check:
//
//   * **The class is named by the image itself.**  MSVC leaves the mangled
//     name `.?AVCGObject_C@@` in `.rdata`, and the `_RTTICompleteObjectLocator`
//     that names it is the qword immediately before slot 0 of the vtable.  So
//     the *start* of each table is read out of the release rather than chosen,
//     and the analysis scripts resolves all four this way.
//   * **`CGObject_C`'s table is exactly as long as upstream says.**  The
//     header declares 66 virtuals; slots 0..65 of the client's table all hold
//     pointers into `.text` and slot 66 holds data.
//   * **Indices 11 and 13 are pinned by the class's own code.**  `getRawPosition`
//     (12) and `getNamePosition` (8) both reach position through
//     `call qword ptr [rax+0x58]`, and `getRawFacing` (14) through
//     `jmp qword ptr [rax+0x68]`.  Three functions forwarding to those two is
//     not something an index that has shifted survives.
//   * **Slot 53 is pinned by a relation between two classes.**  The base's body
//     is a single field read; the unit's reads a different field and falls back
//     to the base's.  Both at the same index is the claim, and the fallback is
//     what makes it checkable.
//   * **Slot 44 is pinned by a signature-verified address.**  The unit's
//     override calls `getPlayerGuid` -- the binding found above by its own byte
//     pattern -- as its first call, in every release measured.  An index that
//     moved does not land on a function that asks who the player is.
//
// What none of that proves is written down in the design notes  The short of it:
// these are checks that the callee has the shape the call assumes, not proofs
// of identity -- and so, as with `getObjectName` before them, the calls are
// **guarded rather than trusted**: `object_api.cpp` refuses a slot that does not
// hold a pointer into the client's own `.text`, which turns "the index moved"
// from an indirect jump into an arbitrary function into a nil answer.
constexpr size_t kSlotGetNamePosition = 8;
constexpr size_t kSlotGetPosition = 11;
constexpr size_t kSlotGetFacing = 13;
constexpr size_t kSlotOnRightClick = 44;
constexpr size_t kSlotGetObjectModel = 53;
constexpr size_t kSlotGetObjectName = 54;

// A position: three floats, in the order the client writes them.
//
// Declared here rather than reusing upstream's `Vec3<float>` because the
// upstream's type is a template with unions, operators and constructors, and
// none of that is the part that has to match -- the twelve bytes are.  Its
// `Vec3f` is spelled out anyway so that a reader comparing the two sees the
// same name and the same layout, not a name this plugin invented.
//
// The static_assert is not decoration: `getPosition` takes this by reference and
// the client writes exactly twelve bytes through it, so a size that drifted
// would be a buffer overrun in the client rather than a wrong number here.
struct Vec3f {
    float x = 0.0f;
    float y = 0.0f;
    float z = 0.0f;
};
static_assert(sizeof(Vec3f) == 12,
              "getPosition writes three floats through its out-parameter");

// `CGObject_C::getObjectName`, or null.
//
// Never faults on a wrong slot: if the resolved target does not lie in the
// client's own `.text`, this logs once and answers null, which every caller
// already handles.
const char* ObjectName(void* object);

// `CGObject_C::getNamePosition`: the point a name plate is anchored to, which
// is the unit's head rather than its feet.
//
// Upstream's visibility replacement's first statement is
// `self->getNamePosition(world_pos)` (`NamePlates.cpp:49`), and this is the
// same call by the same slot.  The client's x64 body calls it with the unit in
// rcx and the out-pointer in rdx and ignores the return register, so the
// declaration is `void` even if the compiler left something in rax.
//
// Answers false and zeroes `out` on refusal, for `ObjectPosition`'s reason and
// with the same answer: a slot that moved must not become a screen position.
bool ObjectNamePosition(void* object, Vec3f& out);

// `CGObject_C::getPosition`: fills `out`, and answers false if the slot could
// not be resolved.
//
// `out` is zeroed on refusal, which is what the client's *own* base
// implementation answers -- `xor eax,eax; mov [rdx],rax; mov [rdx+8],eax` -- so
// a refusal here is indistinguishable from a `CGObject_C` that has no position
// to give.  Both mean "no position", both are handled, and the alternative
// would be a caller that has to tell two flavours of nowhere apart.
bool ObjectPosition(void* object, Vec3f& out);

// `CGObject_C::getFacing`, in radians, or zero on refusal.
//
// Zero because the base implementation returns zero for the same reason it
// fills a zero position: a `CGObject_C` with no facing answers `xorps
// xmm0,xmm0`.  The unit and gameobject overrides are real.
float ObjectFacing(void* object);

// `CGObject_C::onRightClick` -- the client's own "interact with this" entry
// point, which is the whole reason the interact feature is a translation rather
// than a reimplementation: upstream calls this, and so does the client's
// right mouse button.
//
// Answers false if the slot could not be resolved, in which case no call was
// made.  There is nothing else to report: the client's return value is void and
// the base implementation is a bare `ret`.
bool ObjectRightClick(void* object);

// `CGObject_C::getObjectModel`, or null on refusal.
//
// `void*` rather than a typed pointer on purpose: the plugin has no `CM2Model`,
// and the one caller in upstream reaches through this to a single field
// rather than using the model as a model.
void* ObjectModel(void* object);

// --- frame names ------------------------------------------------------------

// `CScriptObject::getName`, by vtable slot.
//
// The one client measurement the capture path needs and does not already have.
// FrameScript.h declares it as slot 1 -- `virtual const char* getName() = 0;
// // 1` -- and every frame class in upstream overrides it at that index
// (`CSimpleFrame.h:21`, `CSimpleRegion.h:11`, `CSimpleTexture.h:28`, and the
// rest of Widget/), which is why one slot serves the whole tree the capture
// walks.
//
// The index is guarded the same way the object slots are, but it needed a
// different *check* behind it: there is no caller in the client's own code to
// pin the index to, the way §15 pinned the unit's slots.  What
// the analysis scripts does instead is resolve `.?AVCSimpleFrame@@`
// through its RTTI complete-object locator and read slot 1 of the vtable that
// locator names.  On all nine executable-bearing releases that entry is the
// same five-byte leaf,
//
//     48 8B 41 30 C3      mov rax, qword ptr [rcx+0x30]; ret
//
// at the address below (RVAs; build-3 and build-4 ship no `Waystone.exe`
// and no `Wow64.exe`):
//
//     release     getName
//     build-1    0x05ae80
//     build-2   0x05e840
//     build-5   0x05e840
//     build-6   0x05e840
//     build-7    0x05e840
//     build-8    0x0be5b0
//     build-9    0x0be5b0
//     build-10    0x05cbe0
//     build-11   0x05cbe0
//
// The leaf is `CScriptObject::getName` reading `name_`: wowdecomp's 32-bit
// translation of the same function is at 0x00431E80 and is exactly `return
// this->m_name.m_str;`, with `m_name` the `RCString` at /* 0014 */ in the
// class that declares `getName` second (CScriptObject.h:12,21).  A leaf that
// loads one qword out of the object and returns it is what a `const char*`
// accessor looks like, and it is what upstream uses the slot as -- `if
// (const char* raw = frame->getName())` (MiscCaptureFrame.h:291), with a null
// answer handled there.
//
// Two more structural facts are checked with it.  The table is upstream's
// `CSimpleFrame` shape: its four headers declare virtuals 0..56 and none
// outside that range (`unparentFrame` is the last, at // 56), so slots 0..56
// are code and slot 57 is the class's own secondary complete-object locator,
// with its base-subobject vtable immediately after.  And a constructor must
// install the table at object offset 0, which is what makes the slot the plugin
// reads the one the object receives.
//
// That is one release family's worth of evidence for one index, which is the
// weakest claim in this header, so it stays guarded: a frame whose slot 1 does
// not hold a pointer into the client's `.text` answers null here, and
// `CapturePath` spells that "Anonymous" -- upstream's fallback for an
// unnamed frame.
constexpr size_t kSlotGetName = 1;

// `CScriptObject::getName`: the scripting name, or null for an unnamed frame
// or a slot that would not resolve.
const char* FrameName(void* frame);

// --- GUID text --------------------------------------------------------------

// The GUID in a string to a GUID -- the client's `str2Guid`, which is the exact
// inverse of the `"0x%016X"` form `UnitOwner` hands back.
//
// Null and unparseable both give zero, and zero is not a GUID any object has,
// so the caller's `objectGet` turns it into a null object.  That is the same
// path upstream takes.
guid_t GuidFromString(const char* text);

// The GUID the client writes into an out-parameter for a token it cannot
// resolve.
//
// **The one behavioural difference between the two clients in this layer**, and
// it is the kind that only surfaces on a `Usage:` path.  The 32-bit parser
// zeroes its out-parameter before it tries anything (`0x0060AC35`), so a 32-bit
// caller of `guidFromUnitId` sees `0` for a token that names nothing.  Waystone
// writes `0xfffffffffffffffe` instead -- a value chosen to be *non-zero*, so a
// caller that tests the guid for zero sails straight past it into an object
// lookup for a GUID no object has.
//
// That is exactly what upstream's `GetInventoryItemTransmog` does, so on
// this client the raise it performs for an unresolvable unit id would not
// happen.  `StringToGuid` below folds the sentinel back into the zero the
// upstream sees, which is where that gets fixed -- once, for every caller.
//
// Nothing else in the plugin has needed it: class O's `UnitOwner` and
// `UnitTokenFromGUID` both end in an object lookup whose failure is the same
// answer either way, which is why the sentinel has been harmless until now.
// the host tests keeps its own copy of this number rather than including
// this one, deliberately -- a stand-in that inherited the constant from the
// code under test would agree with a port that had the number wrong.
constexpr guid_t kUnresolvedToken = 0xfffffffffffffffeull;

// `object_mgr::string2Guid`: a `"0x"`-prefixed string is a GUID, anything else
// is a unit token.  Upstream, in full:
//
//     inline guid_t string2Guid(const char* str) {
//         if (!str) { return 0; }
//         if (str[0] == '0' && (str[1] == 'x' || str[1] == 'X')) { return str2Guid{}(str); }
//         return guidFromUnitId{}(str);
//     }
//
// The prefix test is upstream's, `str[1]` included: for the one-character
// string `"0"` it reads the terminator and correctly declines to call that a
// prefix.  The capital-`X` arm is upstream's too, and it is a trap rather
// than a convenience -- `str2Guid` tests `strncmp(s, "0x", 2)` and does *not*
// accept `0X`, so upstream's wrapper routes `"0X0A"` to a parser that
// reads it as 0.  `GuidFromString` above is that parser, so the behaviour is
// preserved here rather than tidied: `"0X0A"` is 0, not 10, and a caller
// comparing against zero raises, the same as it does for `"0A"`.
//
// This is *not* what `UnitTokenFromGUID` calls, and the difference is the
// upstream's: that function calls `str2Guid` directly, so `UnitTokenFromGUID`
// ("target") is nil there and here, while `GetInventoryItemTransmog("target",
// 1)` is not.
inline guid_t StringToGuid(const char* text) {
    if (text == nullptr) {
        return 0;
    }
    if (text[0] == '0' && (text[1] == 'x' || text[1] == 'X')) {
        return GuidFromString(text);
    }
    const guid_t guid = GuidFromUnitToken(text);
    return guid == kUnresolvedToken ? 0 : guid;
}

}  // namespace clientapi
