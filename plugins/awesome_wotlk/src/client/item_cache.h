// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// The client's item cache -- the structure `GetItemInfoInstant` reads that is
// not a DBC.
//
// Upstream reaches it through two hardcoded 32-bit numbers:
//
//     DbItemCache* cache = reinterpret_cast<DbItemCache*>(0x00C5D828);
//     ItemCacheRec* rec  = cache->getItemInfoBlockById(id, nullptr, 0, 0, 0);
//
// Neither number means anything in an x64 image, but both are *locatable*,
// because this object is not anonymous: it is the one the client builds for the
// file `"itemcache.wdb"`, and its constructor takes that name as an argument.
// the design notes and §12.9 are the measurement; this header is what the plugin
// relies on and what it checks before relying on it.
//
// ## What the cache is
//
// A hash map from item id to a per-item block, filled from data the server sends
// as items are seen.  That is why the Lua function is called *instant*: it
// answers from what the client already has and asks for nothing.  For an item
// the client has never received it has nothing to answer with, and neither does
// this plugin -- upstream's behaviour, not a shortcut taken here.
//
// Its layout, as far as this plugin names it (§12.9, all measured from the
// constructor and from the accessor's own body):
//
//   +0x00  vptr                    +0x40  the bucket array, allocated on first
//   +0x10  a second vptr                  insert; null until then
//   +0x50  the hash mask, -1 until  +0x58  the file's tag
//          anything is inserted      +0x60  the file name
//   +0x70  the capacity hint        +0x78  the bucket count
//
// **Only +0x60 is read by this plugin, and it is read once**, at resolve time, as
// the second of the two witnesses below.  Everything else in that table is
// recorded because a reader of the accessor needs it and because the two fields
// the accessor walks (`+0x50` and `+0x40`) are what say the object is a hash map
// rather than merely a global that holds a string.
//
// ## The two witnesses
//
// The object is found by the construction stub that names the file, and the
// *shape* of that stub survives the recompile even though its addresses do not:
//
//     mov  dword ptr [rsp+0x38], 0x200      ; the eighth argument, the
//                                           ;   capacity hint (-> object +0x70)
//     lea  r8,  [rip+…]                     ; "itemcache.wdb"     <- witness 1
//     mov  byte  ptr [rsp+0x30], 1
//     lea  rcx, [rip+…]                     ; the object
//     mov  byte  ptr [rsp+0x28], 0
//     mov  r9d, 0x56
//     mov  edx, 0x57494442                  ; the file's tag, in the stub itself
//     mov  dword ptr [rsp+0x20], 0x57
//     call <ctor>
//     lea  rcx, [rip+…]                     ; its destructor thunk
//     jmp  <atexit>
//
//   The eight arguments are laid out by the Win64 convention -- rcx, rdx, r8,
//   r9, then `[rsp+0x20]` upward -- so the widths above are the operand sizes
//   and not a uniform one: the hint is a dword at `[rsp+0x38]`, the two flags
//   are single bytes, and 0x57 is a dword.  A listing that wrote them all the
//   same width would not be this stub.
//
//   * **The `lea r8` names a string that reads `itemcache.wdb`.**  The pattern
//     pins the tag immediate as well, and the tag is what tells this stub apart
//     from the neighbouring `"itemname.wdb"` one (0x57494442 against
//     0x574E4442) -- but "0x57494442 means the item cache" is a reading of four
//     bytes, and the name is what confirms it.  Both are checked.
//   * **The object's `+0x60` names the same text.**  The constructor stores its
//     third argument -- the very pointer the `lea r8` produced -- at `+0x60`, so
//     this is the *client* saying that this global is the cache for that file.
//     Nothing in this plugin's arithmetic can produce it; it is the same kind of
//     witness as the DBC tables' vptr, and it is available at resolve time
//     rather than at first use, because the stub is a static initializer and has
//     already run by the time any Lua is registered.
//
// The comparison is on the *text*, not on the pointer, so a release that copies
// the name is not mistaken for a release that moved the object -- while a global
// that merely happens to hold some other pointer at +0x60 fails, which is the
// case worth failing on.
//
// ## The record, and the one thing about it that is not measured
//
// The block hangs off a hash node: the accessor returns `node + 0x30` and the
// node's own head is the map key (`[node] == id`).  Every field of the block is
// upstream's `ItemCacheRec` offset **+ 4** -- eight fields, eight for eight
// -- so the block carries one 4-byte word in front of the struct upstream
// describes.  What that word holds is not measured and nothing here reads it; it
// is named `_head` and left at that, because a name invented for it would read
// like a fact.
//
// Because of the rule above, the offsets below are the *measured* ones and are
// not derived from upstream's struct -- upstream is the corroboration,
// not the source.  Eight of its nine fields agree with the measurement directly;
// the ninth (`quality`, at upstream's +0x14) agrees with the tally of the
// accessor's 108 call sites and with `GetItemInfo`, and is recorded here without
// being read, like the four below it.
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

namespace itemcache {

// --- the object -------------------------------------------------------------

// Where the constructor stores the file name it was handed.  The only offset
// this plugin reads out of the cache object itself, and the second witness above.
//
// Note the collision with `kRecMaxStack` below, which is also 0x60: they are
// different objects -- this one is the cache, that one is a block inside a hash
// node -- and the coincidence is worth one line here so that a reader who greps
// for 0x60 does not conclude one of the two is a typo.
constexpr size_t kObjectFileName = 0x60;

// --- the record -------------------------------------------------------------
//
// The block, at the offsets `GetItemInfo`'s own reads and the tallies over the
// accessor's call sites agree on.  The fields this plugin does not read are named
// anyway: the byte ranges between named fields are written as differences of the
// offsets they span, so an offset that moved fails to compile here rather than
// reading the middle of a neighbouring field.
constexpr size_t kRecHead      = 0x00;  // one 4-byte word, *not measured*
constexpr size_t kRecItemClass = 0x08;
constexpr size_t kRecSubClass  = 0x0C;
constexpr size_t kRecDisplayId = 0x14;
constexpr size_t kRecQuality   = 0x18;
constexpr size_t kRecSellPrice = 0x28;
constexpr size_t kRecInvType   = 0x2C;
constexpr size_t kRecItemLevel = 0x38;
constexpr size_t kRecReqLevel  = 0x3C;
constexpr size_t kRecMaxStack  = 0x60;

// A view, not the client's struct -- and, unusually for this plugin, one with **no
// claimed size**.  The DBC record views in db_api.h end in a `_tail` sized by a
// stride the client's loader allocates with; here there is no stride to be had:
// the block hangs off a node whose extent is only known as "at least 0x255
// bytes" (the accessor tests a byte at `node+0x254`), and nothing in the plugin
// walks past a named field.  So the struct stops at the last field this plugin
// knows the offset of, and says so rather than asserting a length nobody
// measured.
struct Rec {
    uint8_t  _head[kRecItemClass];  // +0x00  the unnamed head word
    uint32_t item_class;            // +0x08  read: indexes `itemClass`
    uint32_t sub_class;             // +0x0C  read: the second half of the pair
    uint8_t  _before_display[kRecDisplayId - (kRecSubClass + 4)];
    uint32_t display_id;            // +0x14  read: passed to `getInvArtById`
    uint32_t quality;               // +0x18
    uint8_t  _before_sell[kRecSellPrice - (kRecQuality + 4)];
    uint32_t sell_price;            // +0x28
    uint32_t inv_type;              // +0x2C  read: indexes `kIdToStr`
    uint8_t  _before_item_level[kRecItemLevel - (kRecInvType + 4)];
    uint32_t item_level;            // +0x38
    uint32_t req_level;             // +0x3C
    uint8_t  _before_max_stack[kRecMaxStack - (kRecReqLevel + 4)];
    uint32_t max_stack;             // +0x60
};
static_assert(offsetof(Rec, item_class) == kRecItemClass, "");
static_assert(offsetof(Rec, sub_class) == kRecSubClass, "");
static_assert(offsetof(Rec, display_id) == kRecDisplayId, "");
static_assert(offsetof(Rec, quality) == kRecQuality, "");
static_assert(offsetof(Rec, sell_price) == kRecSellPrice, "");
static_assert(offsetof(Rec, inv_type) == kRecInvType, "");
static_assert(offsetof(Rec, item_level) == kRecItemLevel, "");
static_assert(offsetof(Rec, req_level) == kRecReqLevel, "");
static_assert(offsetof(Rec, max_stack) == kRecMaxStack, "");

// --- the binding ------------------------------------------------------------

// Find the object and the accessor, and check the two witnesses above.
//
// Answers false and fills `error` with a reason.  Unlike the DBC tables there is
// no first-use check to defer to: the object exists from the client's static
// initialization onward and its accessor answers null for everything the client
// has not seen, so a wrong binding here would be wrong immediately rather than
// silently -- which is why both witnesses are checked now.
bool Resolve(std::string& error);

// True when both Resolve's checks passed.
bool Ready();

// The cache's block for this item id, or null.
//
// Null is the answer for all of: the cache was not bound or failed its
// witnesses, the client has never seen this id, the id is known but the server
// has not sent the block yet, or the id is zero.  The last two are the answer the
// upstream gets as well -- the accessor's own body is what distinguishes them
// (`cmp [rcx+0x50], -1` for a cache with nothing in it, and a byte at
// `node+0x254` for a node with nothing filled in), so there is no lazy-load guard
// here of the kind db_api.cpp needs.  The client's own state is the guard.
const Rec* Find(uint32_t item_id);

}  // namespace itemcache
