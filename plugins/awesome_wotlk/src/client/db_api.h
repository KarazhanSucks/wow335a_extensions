// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// The client's DBC tables, bound by signature.
//
// Class D's two Lua functions read the client's own tables.  `GetSpellBaseCooldown`
// needs `spell` by id; `GetItemInfoInstant` needs `itemClass` by class id and
// `itemSubClass` by (class, sub-class).  Upstream does that through
// `include/DB/ClientDB.h`, which holds **236 hardcoded 32-bit addresses** in
// `kDbSrc` -- one per table, an `IDBRec<Rec>` each, read through `getRowById`.
// Not one of those numbers means anything in an x64 image that also relocates,
// so this file derives the four it needs instead: see the design notes for the
// chain, §12.4 for the record layouts and §12.8 for what is left.
//
// ## What upstream could tell us, and what it could not
//
// Upstream's `DBRecords.h` declares each table's record as its own struct.
// The *offsets* in those structs are 32-bit numbers and every pointer in them
// doubles on x64, so not one survives as written.  The field *order*, though,
// does survive, and that turned out to be worth more than the offsets: the
// client's generated row parsers write their columns in declaration order, so
// the measured layout and upstream's field order are two independent
// statements about the same record, and agreement between them is the reason to
// believe either.
//
// `SpellRec` is the sharpest example, because upstream states its own size:
// `static_assert(sizeof(SpellRec) == 0x2A8)`.  The client's stride is **0x2B8**,
// and the whole difference is +0x10 -- the four DBC string columns (name, rank,
// description, tooltip) widening from 4-byte offsets to 8-byte `char*`.  That is
// not a coincidence being read into an agreement: laying upstream's field
// list out by the rule below reproduces every one of the client's 161 measured
// offsets, puts the four widened pointers exactly on the four offsets the
// client's parser never writes, and comes to 0x2B8 -- the stride the client's
// `loadRecords` allocates with, `imul rdx, rax, 0x2b8`.
//
// That comparison also corrected something an earlier draft of this file said:
// upstream's `unk_t _unk_34` and `_unk_3C` are not alignment holes it was
// reproducing.  The parser writes 8 bytes at +0x30 and 8 at +0x38, so they are
// ordinary fields upstream simply has no name for.
//
// ## What is read, and what is not
//
// Only three of the four tables are on class D's path.  `item` is bound anyway,
// for a reason that is about the chain rather than about this class: the four
// tables are resolved by one routine that walks the same four links for each, so
// a fourth result is a fourth independent witness that the chain still works,
// and a failure on any one of them is a failure worth hearing about rather than
// a table worth silently dropping.
//
// It is worth saying plainly, because §12 said otherwise until the record was
// read: **`GetItemInfoInstant` does not read the `item` table.**  Upstream
// gets its `ItemCacheRec` from `DbItemCache::kWdbCacheItem->getItemInfoBlockById`
// -- the client's item *cache*, a different structure with a different layout --
// and reads `item_class`, `sub_class`, `display_id` and `inv_type` out of that.
// It is bound in `client/item_cache.{h,cpp}`, whose header carries the layout;
// §12.7 and §12.9 are the measurement behind it.
//
// `itemClass` and `itemSubClass`, by contrast, are read here: the cache record
// carries a class id and a sub-class id, and these two tables are what turn that
// pair into the two names the function returns beside it.
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

namespace dbapi {

// The tables this plugin binds, in the design notes's order.
enum class Table {
    eItemClass,
    eItemSubClass,
    eItem,
    eSpell,
};

constexpr size_t kTableCount = 4;

// --- the object, in x64 -----------------------------------------------------
//
// `DB<Rec>` and `IDBRec<Rec>` are two polymorphic bases of one object: the
// vptr at +0x00 belongs to `DB<Rec>` and the one at +0x20 to `IDBRec<Rec>`,
// which is why the static initializer that builds each table stamps *two*
// pointers exactly 0x20 apart.  `sizeof` is 0x38, read off the deleting
// destructor of the `ItemClass` table (`mov edx, 0x38; call operator delete`),
// and six of the fields are named outright by `DB<Rec>::reset`, which is four
// lines long and one of them is `mov dword [rcx+0x10], -1`.
//
//   * `kObjectIsLoaded = 0x08` is the guard at the top of `load`: the client
//     loads each DBC lazily, on first use, so this is **zero for an unloaded
//     table** and everything below is null or a sentinel until it is not.  That
//     is why every read in this file goes through `Row` rather than through a
//     pointer cached at resolve time.
//   * `kObjectMaxIndex = 0x10` and `kObjectMinIndex = 0x14` bracket the ids the
//     table holds.  `reset` sets them to -1 and 0x0FFFFFFF, which is how an
//     empty table is spelled, and the shared `getRowById` at `.text` 0x14190
//     range-checks against exactly these two before it indexes.
//   * `kObjectRows = 0x30` is an array of `const Rec*` -- one pointer per id in
//     [min, max] -- with the absent ids left null.  `getRows`, vtable slot 7, is
//     `lea rax,[rcx+0x30]; ret`, which is the whole of its body.
//   * `kObjectFirstRow = 0x28` is the contiguous array those pointers point
//     into.  This plugin never walks it, and records the offset only because
//     `sizeof(Rec)` is measured from the destructor loop that does.
//
// **Upstream's `getRowById` is in the client, at `.text` 0x14190, shared by
// 243 of the 245 tables** -- the linker folded the instantiations because the
// body reads no `Rec`-dependent offset.  This file does not call it, and the
// reason is not caution: `Spell` is one of the twelve tables whose object has no
// `IDBRec` base at all, so the second vptr is never stamped and the virtual is
// not reliably there to call.  Reading `rows_`/`min_index_`/`max_index_` out of
// the object and indexing it directly is what the virtual does anyway, and it is
// the one route that is uniform across all four tables.
constexpr size_t kObjectVptrDb    = 0x00;
constexpr size_t kObjectIsLoaded  = 0x08;
constexpr size_t kObjectNumRows   = 0x0C;
constexpr size_t kObjectMaxIndex  = 0x10;
constexpr size_t kObjectMinIndex  = 0x14;
constexpr size_t kObjectFirstRow  = 0x28;
constexpr size_t kObjectRows      = 0x30;
constexpr size_t kObjectSize      = 0x38;

// --- the layout rule --------------------------------------------------------
//
// The client's DBC loaders are generated, one `call` per group of adjacent file
// columns to a shared reader -- `read(file /*rcx*/, dst /*rdx*/, size /*r8d*/,
// ? /*r9*/)`, where `size` is a byte count and one call can carry three columns
// or eight.  All four arguments are the reader's: the file object comes first,
// the destination second, the count third, and the fourth is a pointer it
// writes a dword through when the count is zero, which this plugin has not
// identified and does not need to, because it never calls the reader.  The
// first three are what the column walk rests on -- `size / 4` is a column count
// only because the count is a byte count -- and `the analysis scripts` asks
// the reader itself which register is which rather than trusting the walk.
//
// Reading what each of those calls writes is how the offsets below were
// obtained.  The rule they follow, measured rather than assumed (the design notes
// §12.4):
//
//   * every numeric column takes four bytes, in file order;
//   * an entire `X_Lang` block -- sixteen columns, one per client locale --
//     collapses to **one** 8-byte `char*`, holding the string already resolved
//     through the client's active locale, placed at the next 8-aligned offset;
//   * the `X_Lang_Mask` column that follows it never reaches the record at all;
//     it is staged on the stack and used only by the loader's validity test;
//   * and the loader **files each row under a key**, which it takes from one of
//     two places depending on the table: the row's own position in the file,
//     written at `stride - 8` into bytes the parser never touches, or the
//     record's own first dword once the row has been parsed.  `itemClass` and
//     `itemSubClass` are the first form, `item` and `spell` the second, and the
//     two are not interchangeable: an object whose keys are positions answers a
//     *position* lookup, and it is only because those two files' ids are their
//     positions that a lookup by class id is the same question.
//
// So a record's size is not the file's column count times four, and the gaps in
// the measured offset sequence are where these rules disagree with the naive
// reading.  Every one of them is accounted for below, and the fourth rule is
// what turned two "unaccounted" tails into named fields.
//
// The rule is not this file's only evidence.  Laying upstream's
// `DBRecords.h` field list out by the same rule is a second statement about the
// same records, made without reading the client at all, and on `SpellRec` the
// two agree at every offset and at the size.

// --- the records ------------------------------------------------------------
//
// These are *views*, not the client's own structs.  Each named field is at a
// measured offset and the byte ranges between them are named rather than left
// implicit, so that `sizeof` is the stride the client's loader allocates with
// and an offset that moved would fail to compile instead of reading the middle
// of a neighbouring field.  The lengths are written as differences of the
// offsets they span, never as literal counts.

// `itemClass`: 20 columns.
//
//   +0x00  id                 +0x04  subclass_map_id      +0x08  flags
//   +0x0C  -- alignment padding, not a field: the parser writes nothing here,
//          and MSVC put it there because the member after it is 8-aligned
//   +0x10  class_name_lang    <- from the `Class_Lang` block, columns 3..18
//   +0x18  the row key        <- the row's position, written by `loadRecords`
//   +0x1C  -- four bytes of padding, to the 0x20 stride
//
// The 32-bit upstream is `{class_id, subclass_map_id, flags, char*}` and would
// be 0x18 here.  The eight bytes at +0x18 are not part of that struct and are
// not part of the parser's output either: they are the last 8-aligned slot of
// the stride, and the loader's own key goes in the first four of them.  That is
// why the key is at `stride - 8` rather than at +0x1C -- an 8-byte-granular
// tail -- and why the four bytes after it are padding rather than a field this
// file failed to account for.
//
// Nothing in this plugin reads the key, and it matters anyway: `itemClass`'s
// `min_index_`/`max_index_` are computed from *these* bytes, so the table's
// `Range` is a range of row positions.  `Row` and `Prove` say what follows.
constexpr size_t kItemClassName  = 0x10;
constexpr size_t kItemClassRowKey = 0x18;   // stride - 8
constexpr size_t kItemClassStride = 0x20;

struct ItemClassRec {
    uint32_t    class_id;         // +0x00
    uint32_t    subclass_map_id;  // +0x04
    uint32_t    flags;            // +0x08
    uint32_t    _pad_0C;          // +0x0C  alignment padding, not a field
    const char* class_name_lang;  // +0x10
    uint32_t    row_key;          // +0x18  the row's position; not a column
    uint32_t    _pad_1C;          // +0x1C  padding, not a field
};
static_assert(sizeof(ItemClassRec) == kItemClassStride,
              "itemClass stride is the client's; see loadRecords' shl rdx, 5");
static_assert(offsetof(ItemClassRec, class_name_lang) == kItemClassName,
              "itemClass class_name_lang is written at +0x10 by the parser");
static_assert(offsetof(ItemClassRec, row_key) == kItemClassRowKey,
              "itemClass's row key is written at stride - 8, not at +0x1C");
static_assert(kItemClassRowKey == kItemClassStride - 8,
              "the key is the 8-aligned tail of the stride, which is the whole "
              "of why it is not next to the last column");

// `itemSubClass`: 44 columns, and upstream's field order exactly.
//
// Ten numeric columns land at +0x00..+0x24, then `DisplayName_Lang` (columns
// 10..25) resolves to the pointer at +0x28 and `VerboseName_Lang` (26..41) to
// the one at +0x30.  Both lang masks stay on the stack.  The natural x64 size of
// upstream's struct is 0x38, so the eight bytes at +0x38 are the same
// 8-aligned tail `itemClass` has -- the row key at +0x38, which is `stride - 8`
// again, and four bytes of padding after it.
constexpr size_t kItemSubClassDisplayName = 0x28;
constexpr size_t kItemSubClassVerboseName = 0x30;
constexpr size_t kItemSubClassRowKey      = 0x38;   // stride - 8
constexpr size_t kItemSubClassStride      = 0x40;

struct ItemSubClassRec {
    uint32_t    class_id;                  // +0x00
    uint32_t    sub_class_id;              // +0x04
    uint32_t    prerequisite_proficiency;  // +0x08
    uint32_t    postrequisite_proficiency; // +0x0C
    uint32_t    flags;                     // +0x10
    uint32_t    display_flags;             // +0x14
    uint32_t    weapon_parry_seq;          // +0x18
    uint32_t    weapon_ready_seq;          // +0x1C
    uint32_t    weapon_attack_seq;         // +0x20
    uint32_t    weapon_swing_size;         // +0x24
    const char* display_name_lang;         // +0x28
    const char* verbose_name_lang;         // +0x30
    uint32_t    row_key;                   // +0x38  the row's position; not a
                                           //        column
    uint32_t    _pad_3C;                   // +0x3C  padding, not a field
};
static_assert(sizeof(ItemSubClassRec) == kItemSubClassStride,
              "itemSubClass stride is the client's; see loadRecords' shl rdx, 6");
static_assert(offsetof(ItemSubClassRec, display_name_lang) ==
                  kItemSubClassDisplayName,
              "itemSubClass display_name_lang is written at +0x28");
static_assert(offsetof(ItemSubClassRec, verbose_name_lang) ==
                  kItemSubClassVerboseName,
              "itemSubClass verbose_name_lang is written at +0x30");
static_assert(offsetof(ItemSubClassRec, row_key) == kItemSubClassRowKey,
              "itemSubClass's row key is written at stride - 8 too -- this is "
              "the scan's table, and its ids are positions for the same reason");
static_assert(kItemSubClassRowKey == kItemSubClassStride - 8,
              "itemSubClass's key is the same 8-aligned tail itemClass has");

// `item`: 8 columns, all numeric, no strings and so no holes -- file order is
// offset order, four bytes each, and the stride is exactly the struct.  The key
// the loader files each row under is the record's own first dword, so for this
// table `min_index_`/`max_index_` are ids and not positions.
//
// There is no record for this table in upstream's `DBRecords.h`; the field
// names are the DBC's own column names.  The client's `CGItem_C` carries the six
// of them from `class_id` to `sheathe_type` as bytes, which is where they are
// read from at run time, and it is the reason this table is worth having bound
// even though class D does not go through it.
constexpr size_t kItemStride = 0x20;

struct ItemRec {
    uint32_t id;                          // +0x00  and the table's key
    uint32_t class_id;                    // +0x04
    uint32_t subclass_id;                 // +0x08
    uint32_t sound_override_subclass_id;  // +0x0C
    uint32_t material;                    // +0x10
    uint32_t display_info_id;             // +0x14
    uint32_t inventory_type;              // +0x18
    uint32_t sheathe_type;                // +0x1C
};
static_assert(sizeof(ItemRec) == kItemStride,
              "item stride is the client's; see loadRecords' shl rdx, 5");

// `spell`: 234 columns, of which 161 reach the record as scalars plus four as
// strings.  The remaining 69 are four 16-column lang blocks (which collapse to
// the four pointers) and their masks.
//
// The loader files each row under the record's first dword, which is the id
// column, so `min_index_`/`max_index_` are spell ids -- the same form `item`
// takes and the opposite of the two tables above.
//
// Only the five fields class D reads are named.  The offsets are measured, and
// all five are corroborated by upstream's field order on the other side of
// the pointer widening described at the top of this file.  The column numbers
// are the walk over the parser's calls, one column per four bytes of the
// reader's `size` argument; the same walk reproduces the well-known 3.3.5a
// numbering at every independently known point (`Reagent[8]` at 52,
// `EquippedItemClass` at 68, `EffectSpellClassMask` at 122/125/128,
// `SpellFamilyFlags` at 209, and 234 columns in all), which is what makes it
// worth quoting:
//
//   * +0x074 recovery_time (column 29) and +0x078 category_recovery_time
//     (column 30) are the two upstream's `recovery_time != 0 ? recovery_time
//     : category_recovery_time` picks between.  **They rest on the parser
//     measurement and on upstream's field order, and on nothing else.**  A
//     search of the client for that idiom -- 61 sites of the shape
//     `mov rX,[rB+N]; test rX,rX; ... cmovne`, over every function that touches
//     the spell object -- found *none* at +0x74/+0x78, so the client does not
//     compute this pair the way upstream does and there is no third witness
//     to be had.  the design notes records the search and its result rather than
//     leaving the claim looking better attested than it is.
//   * +0x1D0 effect_trigger_spell[3] is column 116, and upstream's
//     `effect_trigger_spell[3]` lands on the same offset once its own pointers
//     are widened.
//   * +0x248 start_recovery_time is column 206 -- the third of
//     `mana_cost_percentage`, `start_recovery_category`, `start_recovery_time`,
//     which is exactly where upstream puts them, three scalars after the
//     four string pointers.
constexpr size_t kSpellRecoveryTime         = 0x074;
constexpr size_t kSpellCategoryRecoveryTime = 0x078;
constexpr size_t kSpellEffectTriggerSpell   = 0x1D0;
constexpr size_t kSpellStartRecoveryTime    = 0x248;
constexpr size_t kSpellStride               = 0x2B8;

struct SpellRec {
    uint8_t  _head[kSpellRecoveryTime];
    uint32_t recovery_time;           // +0x074
    uint32_t category_recovery_time;  // +0x078
    uint8_t  _before_trigger_spell[kSpellEffectTriggerSpell -
                                   (kSpellCategoryRecoveryTime + 4)];
    uint32_t effect_trigger_spell[3]; // +0x1D0 .. +0x1D8
    uint8_t  _after_trigger_spell[kSpellStartRecoveryTime -
                                  (kSpellEffectTriggerSpell + 12)];
    uint32_t start_recovery_time;     // +0x248
    uint8_t  _tail[kSpellStride - (kSpellStartRecoveryTime + 4)];
};
static_assert(sizeof(SpellRec) == kSpellStride,
              "spell stride is the client's; see loadRecords' imul rcx,rax,0x2b8");
static_assert(offsetof(SpellRec, recovery_time) == kSpellRecoveryTime, "");
static_assert(offsetof(SpellRec, category_recovery_time) ==
                  kSpellCategoryRecoveryTime, "");
static_assert(offsetof(SpellRec, effect_trigger_spell) ==
                  kSpellEffectTriggerSpell, "");
static_assert(offsetof(SpellRec, start_recovery_time) ==
                  kSpellStartRecoveryTime, "");

// --- the binding ------------------------------------------------------------

// Find the four table objects and check what can be checked without the client
// having loaded them.  Answers false and fills `error` with a reason.
//
// This does *not* prove the objects are real -- nothing can, from the image
// alone -- and it is worth being exact about what it does prove, because the
// difference is the whole design of the file:
//
//   * at resolve time, that each link of §12.1's chain is **unique**.  One
//     filename getter per DBC, one `call` site per column (twelve), one vtable
//     whose `load` calls that getter, one `.data` global that vtable is stamped
//     into.  Every step refuses on zero or on more than one, which is the same
//     bargain `pattern::Unique` strikes.
//   * at *first use*, that the object is the one it claims to be.  The client
//     loads each table lazily, so this is the earliest moment there is anything
//     to check: the object's first word must be the vtable the chain derived,
//     and the row the object's own `min_index_` names must carry that id in its
//     first four bytes.  Two witnesses to one object, and both of them are the
//     client's live state rather than this plugin's arithmetic.
//
//     The second one is worth less than that makes it sound, on two of the four
//     tables: `itemClass` and `itemSubClass` file their rows under the row's
//     *position*, so `min_index_` is a position and the comparison is against a
//     record field that equals it because the file is ordered that way.  It is a
//     real check on `item` and `spell`, where the key is the record's own id, and
//     `Prove` in db_api.cpp says which is which where it runs.
//
// A table that fails the first-use check is refused for the rest of the
// session and every read from it answers null, once, with a log line.
bool Resolve(std::string& error);

// True when all four objects were found and cross-checked.
//
// This is what a feature gates on, and it is deliberately weaker than "the
// tables can be read": a table the client has not loaded yet is not a failure,
// and its rows are null rather than absent.  What this answers is "is there
// anything here at all", which is the question `InstallItem` has to ask before
// it registers a function whose whole body is table reads.
bool Ready();

// The row with this id, or null.
//
// Null is the answer for all of: the table was not bound, the client has not
// loaded it, it failed its first-use check, or the id is outside [min, max] or
// names an absent row.  **This is the only read path**, because the client loads
// these tables lazily and a pointer cached at resolve time would be the null
// `rows_` of a table nobody has asked for yet.
//
// `id` is the row's *key*, and for `itemClass` and `itemSubClass` the key the
// client files rows under is the row's position rather than a value in the
// record -- so for those two tables this is a position lookup that answers the
// same thing as a lookup by class id only because those files' class ids are
// their row positions.  That is a property of the data, not of the client, and
// it is why `Prove`'s second check is weaker for those two tables than for
// `item` and `spell`; both say so where they run.
const uint8_t* Row(Table table, uint32_t id);

// The same, as the record it is.
template <typename Rec>
const Rec* Row(Table table, uint32_t id) {
    return reinterpret_cast<const Rec*>(Row(table, id));
}

// The id range the table holds, once it is loaded and has passed its first-use
// check.  False when it is not readable.  Declared before `FindRow` because the
// call inside it is not dependent on the template's parameters and so is looked
// up where the template is written, not where it is instantiated.
//
// The two ends are keys, which for `itemClass` and `itemSubClass` are row
// positions -- so this is the range `FindRow` below walks, and walking it is
// what makes the scan independent of which of the two forms the table uses.
bool Range(Table table, uint32_t& min, uint32_t& max);

// The first row, by ascending id, that `pred` accepts, or null.
//
// `itemSubClass` is the reason this exists and it is not a convenience: its ids
// are row positions rather than the (class, sub-class) pair anything looks it up
// by -- see the layout rule's fourth point -- so a lookup by pair is a scan and
// upstream's `findRow` is one too.  The scan walks the id range and skips
// the absent ids, which is what the null holes in `rows_` are.
template <typename Rec, typename Pred>
const Rec* FindRow(Table table, Pred pred) {
    uint32_t min = 0;
    uint32_t max = 0;
    if (!Range(table, min, max)) {
        return nullptr;
    }
    for (uint32_t id = min;; ++id) {
        if (const Rec* rec = Row<Rec>(table, id)) {
            if (pred(*rec)) {
                return rec;
            }
        }
        if (id == max) {
            break;  // written this way so that max == UINT32_MAX terminates
        }
    }
    return nullptr;
}

}  // namespace dbapi
