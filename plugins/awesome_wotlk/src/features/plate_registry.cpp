// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// The live-plate registry -- `plate_registry.h` has what it is and why rows
// 12-15 needed it.  This file is the three containers and the walk that keeps
// them in step, against upstream's `EntryManager` (`NamePlateManager.cpp`)
// line for line, plus the two passes over the live set: the stack and the
// manager's motion half (`UpdateMotion`).  The client calls upstream has
// between and after them are the replacement landing's.
//
// Read against upstream, the shape is:
//
//     refresh()          EntryManager::update()'s first half and its last two
//                        calls -- the walk, flushRemoved, flushAdded
//     track(plate)       EntryManager::track(), with the pairs and the clamping
//                        taken out; the classification is read here
//     appendAdded(id)    the same, and the pending bit is the same bit
//     flushAdded()       the same, minus nothing: the Lua push, the `unit`
//                        field on the frame table and the event are all here
//     markRemoved(e,id)  the same two lines
//     updateStacking()   Entry::updateStacking(), in full
//     updateReaction()   Entry::updateReaction()
//     updateClamping()   Entry::updateClamping(), in full
//     refreshStacking()  EntryManager::refreshStacking(), which is the
//                        `nameplateStacking` CVar's `on_change`
//     refreshClamping()  EntryManager::refreshClamping(), the same for
//                        `nameplateClampMode`
//     onReactionChanged() EntryManager::onReactionChanged(), which §41's
//                        reaction hook calls after the client's own update
//     isUnderCursor()    EntryManager::isUnderCursor(), with the settings
//                        snapshot and the frame's own hit test
//     pickPlate()        EntryManager::pickPlate(), in full
//     hoverPlate()       EntryManager::hoverPlate(), in full
//     setHover()         EntryManager::setHover()
//     exchangeHover()    update()'s four mouse lines, as one function
//     mouseInputNow()    EntryManager::mouseInput(), against mouse_api
//     getPair/commitPair/seedPair/resolvePairs
//                        the pairs table's four operations, verbatim
//     stack()            EntryManager::stack(), in full
//     sortForStack()     sort(SortPass::eStack), which is sortBy<eDefault,false>
//     updateMotion()     EntryManager::update()'s motion half: the freeze
//                        loop, the sort, freshState, stack, and the draw loop
//                        through resolvePairs, updVis, the fresh clear and
//                        place
//     the four methods   luaSet/GetStackingEnabled, luaSet/GetOcclusionEnabled,
//                        and the `entryArg` they share, verbatim
//     the four getters   getTokenGuid / getTokenId / getToken / getPlate
//
// Three things upstream does that this file does not, and each is stated
// where it would be:
//
//   * **The constructor hook** (`CGNamePlateFrame::ctor_hook`, which stamps a
//     fresh frame `-1` and installs four methods).  `InitEntry` below widens
//     upstream's `index == -1` test instead, and the argument that the two
//     agree is there; the methods are installed at adoption in
//     `OnPlateCreated`, which is the same point in the frame's life.
//   * **The two wipe hooks** (`wipeActive_hook`, `wipeCDA_hook`, both wired to
//     `clearAll`).  The plugin hooks neither; it watches the Lua state instead,
//     which the client replaces once per UI session and which every claim
//     passes through (`ObserveState`, called from `OpenNamePlates`).  `OnLeave`
//     covers the world leaving, the other half of the same boundary.  §25.4
//     has the measurement: the pool's blocks really are recycled -- `get`
//     increments `active_count`, the frame's deleting destructor calls `free`,
//     and `free` decrements it and returns the block to the free list -- so a
//     registry built on "the pool is never emptied" would be built on a false
//     reading.
//   * **`isNamedUnit`'s table read.**  Upstream asks the client for the
//     text behind `UNKNOWNOBJECT` and compares against *that* as well as
//     against the literal.  The plugin compares against the literal alone; §25.5
//     has the measurement that makes the two the same string on every release
//     this plugin tracks.
//
// The entry's state and motion live in `plate_motion.h`, which is the
// upstream's `NamePlateEntry.h`; this file is upstream's
// `NamePlateManager.cpp`'s share plus the three decision methods that live
// here because they read the CVar registry and the object layer.  The pairs
// table (`NamePlateManager.h:162-255`) is here too: it is the manager's own
// member, and it is what the stack pass will read.  §26 and §31 record the
// split, and §35 the pairs table and the clamp decision.

#include "features/plate_registry.h"

#include "client/client_api.h"
#include "client/combat_api.h"
#include "client/focus_api.h"
#include "client/frame_api.h"
#include "client/nameplate_api.h"
#include "client/reaction_api.h"
#include "client/world_api.h"
#include "extensions/registries.h"
#include "log.h"
#include "lua_bridge/bridge.h"
#include "lua_bridge/lua_api.h"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <string>
#include <utility>
#include <vector>

namespace nameplates {
namespace {

using nameplateapi::Targets;

// --- the registry ------------------------------------------------------------
//
// Three containers and a bitset, which is upstream's own set
// (`NamePlateManager.h:305`): `by_id_` every id ever handed out, `entries_` the
// live subset in the order the plates came up, `tokens_` the names.  The plugin
// declares them at namespace scope rather than as members of an `EntryManager`
// object because there is exactly one of them and upstream's own accessor
// (`kPlates`) is a single instance too.
std::vector<Entry> g_by_id;
std::vector<Entry*> g_entries;
std::vector<std::string> g_tokens;

// Upstream's `pairs_mgr_` (`NamePlateManager.h:308`), beside the three
// containers for the same reason they are namespace-scope: there is one
// manager.  Its size follows the id space -- `Init` allocates one `PairState`
// per unordered pair up to `kMaxPlates`, and `Clear` wipes the slots without
// shrinking them, so a session boundary forgets every pair but a later entry
// still indexes a live table.
PairsManager g_pairs;

// One bit per id, set when a plate is appended and cleared after its event has
// been fired.  Upstream's `pending_`, at the same width: `kMaxPlates / 64`
// words of 64 bits.
std::array<uint64_t, kMaxPlates / 64> g_pending{};

bool g_initialized = false;

// The Lua state the registry last saw, for `ObserveState`.  Null until the
// first claim; a later claim into a different state is the session boundary.
// It is a `const void*` because the registry does not otherwise know what a
// `lua_State` is -- the bridge owns that -- and the only thing this file does
// with the pointer is compare it.
const void* g_sessionState = nullptr;

// Upstream's `hover_`, `last_hover_` and `press_ms_`
// (`NamePlateManager.h:306-307`).  `hover_` is what `setHover` arms, the pass
// consumes and `last_hover_` remembers; `press_ms_` is the drag latch.
HoverState g_hoverState;

// --- reading the client's memory --------------------------------------------
//
// Every one of these is a `memcpy`, including the ones that could be a cast.
// The frame's members are read out of a pool block the client allocated with
// whatever alignment it chose, the registry's own offsets are §21's measured
// displacements, and an unaligned load that the compiler is free to assume away
// is the one class of bug this whole port exists to avoid.
uint32_t DwordAt(const void* at) {
    uint32_t value = 0;
    std::memcpy(&value, at, sizeof value);
    return value;
}

void StoreDword(void* at, uint32_t value) {
    std::memcpy(at, &value, sizeof value);
}

uint64_t QwordAt(const void* at) {
    uint64_t value = 0;
    std::memcpy(&value, at, sizeof value);
    return value;
}

void* PointerAt(const void* at) {
    void* value = nullptr;
    std::memcpy(&value, at, sizeof value);
    return value;
}

// A single byte, for the one upstream writes into `CGNamePlateFrameExt`'s
// `_pad`.  A byte has no alignment, but the read goes through `memcpy` like
// every other client-memory access in this file: the convention is what keeps
// the one access that *does* need it from being the exception a later edit
// forgets.
uint8_t ByteAt(const void* at) {
    uint8_t value = 0;
    std::memcpy(&value, at, sizeof value);
    return value;
}

void StoreByte(void* at, uint8_t value) {
    std::memcpy(at, &value, sizeof value);
}

// `CGNamePlateFrameExt::getPlateId()`: the id hole §21 measured, which the
// upstream's `_alignment` occupies, minus the one it stores.
int PlateIdOf(void* plate, const Targets& t) {
    return static_cast<int>(DwordAt(static_cast<uint8_t*>(plate) +
                                    t.plateIdOffset)) -
        1;
}

// ... and `setPlateId(id)`, which is `_alignment = id + 1`.
void SetPlateId(void* plate, const Targets& t, int id) {
    StoreDword(static_cast<uint8_t*>(plate) + t.plateIdOffset,
               static_cast<uint32_t>(id + 1));
}

// `CGNamePlateFrameExt::setOpaque` / `isOpaque`: `_pad[0]`, the first byte above
// the id.  Upstream's `_alignment` is a four-byte hole the client never
// fills and the plate's id occupies the first of them; everything after the id
// is padding the class does not use, which is why upstream can borrow it
// for an occlusion flag.  `t.padGap` is the measured distance from the id's
// first byte to that byte -- §21 found the hole and 6d measured the pad -- and
// `CheckIn` refuses a release where it is not positive, so this cannot land on
// the id.
//
// `_pad[1]`, the byte above, is upstream's `setFresh`/`isFresh`; its two
// accessors are below.  `Track` sets it at adoption, and §40's alpha decision
// is the only writer back to false -- the byte gates whether the plate's first
// alpha is the target's full one, so nothing else may clear it.
bool IsOpaque(void* plate, const Targets& t) {
    return ByteAt(static_cast<uint8_t*>(plate) + t.plateIdOffset + t.padGap) !=
        0;
}

void SetOpaque(void* plate, const Targets& t, bool opaque) {
    StoreByte(static_cast<uint8_t*>(plate) + t.plateIdOffset + t.padGap,
              opaque ? 1 : 0);
}

// `CSimpleFrame::is_shown_`, a dword -- §22 read it as "the one displacement in
// `.text` that both a 0 and a 1 are stored to", and a flag there is four bytes.
bool IsShown(void* plate, const Targets& t) {
    return DwordAt(static_cast<uint8_t*>(plate) + t.isShownOffset) != 0;
}

guid_t OwnerGuidOf(void* plate, const Targets& t) {
    return QwordAt(static_cast<uint8_t*>(plate) + t.ownerGuidOffset);
}

// `CGNamePlateFrame::isConstructed`: the block's first qword is the class's
// vtable.  This is what tells a live frame from a block that has never been
// handed out or has been returned -- and a returned block is recognisable
// because §23's `free` writes the free list's next link into that first qword,
// so the vtable is gone the moment the frame is deleted (§25.4).  A block that
// was never constructed holds whatever the chunk's own allocation left, which
// is upstream's reading too: its test is the same one comparison.
bool IsConstructed(uint8_t* block, const Targets& t) {
    return PointerAt(block) == t.vtable;
}

void* UnitOf(guid_t guid) {
    const clientapi::Api& api = clientapi::Get();
    if (guid == 0 || api.objectGet == nullptr) {
        return nullptr;
    }
    return api.objectGet(guid, clientapi::eTypemaskUnit, __FILE__, __LINE__);
}

// `unit->nameplate_`: the slot §21 measured, which is how the client itself
// gets from a unit back to the frame that is showing it.
void* UnitPlate(void* unit, const Targets& t) {
    return PointerAt(static_cast<uint8_t*>(unit) + t.plateSlotOffset);
}

// Upstream's:
//
//     const char* name = unit->getName(nullptr, 1);
//     if (name == nullptr) { return false; }
//     const char* unknown_text = framescript::getText{}("UNKNOWNOBJECT", -1, 0);
//     return (unknown_text == nullptr || *unknown_text == '\0' ||
//             std::strcmp(name, unknown_text) != 0) && std::strcmp(name, "Unknown Being") != 0;
//
// The second comparison is the one that survives: it is the name the client's
// own string table gives for `UNKNOWNOBJECT`, and `find_plate_registry.py`
// reads that pair out of every release rather than trusting this literal.  The
// first one asks the client to translate the key at run time, which the plugin
// cannot do -- it binds no `getText` -- so it is dropped rather than faked.
// Where they differ is stated in §25.5: a client whose string table is not the
// one in its image would have upstream refuse more names than this does.
//
// Upstream does *not* test the name for emptiness, and neither does this:
// an empty name fails `strcmp` against the literal and is therefore "named".
// That is a quirk of upstream's, and it is preserved rather than tidied.
bool IsNamedUnit(void* unit) {
    const char* name = clientapi::ObjectName(unit);
    if (name == nullptr) {
        return false;
    }
    return std::strcmp(name, "Unknown Being") != 0;
}

// Upstream's `getEntry(int index)`: the entry at an id, or null for an id
// this registry does not hold *or* holds without a unit -- `guid == 0` is the
// upstream's own test, and it is what makes a plate that was created but not
// yet flushed indistinguishable from an id that was never handed out.
Entry* EntryAt(int index) {
    if (index < 0 || static_cast<size_t>(index) >= g_by_id.size()) {
        return nullptr;
    }
    Entry& entry = g_by_id[static_cast<size_t>(index)];
    return entry.guid != 0 ? &entry : nullptr;
}

// --- the four methods on every plate's table ---------------------------------
//
// Rows 36-39.  These are upstream's `NamePlateManager.cpp` closures,
// translated line for line; the only thing that moved is *where* they are
// installed (see `OnPlateCreated`).
//
// The calling convention is the client's: a method call's first argument is the
// value the frame is known to Lua by -- a table -- and the frame itself is in
// that table's slot 0, put there by the client's own frame script code.  So
// every closure starts by asking `entryArg` which entry the first argument
// names, and an argument that names none makes the closure do nothing (or, for
// a getter, return no value) rather than raise: that is upstream's
// behaviour, and it is what an addon sees when it calls the method with a
// saved table from a plate whose id has since been reused.

// Upstream's `EntryManager::entryArg`:
//
//     Entry* EntryManager::entryArg(LuaState* l) {
//         if (!lua::isTable(l, 1)) { return nullptr; }
//         CSimpleFrame* frame = lua::toFrameSilent(l, 1);
//         if (frame == nullptr) { return nullptr; }
//         auto* plate = frame->as<CGNamePlateFrame>();
//         int index = plate->getPlateId();
//         if (index < 0 || index >= (int)by_id_.size()) { return nullptr; }
//         return by_id_[index].ptr == plate ? &by_id_[index] : nullptr;
//     }
//
// `toFrameSilent` is `rawGetI(t, 0)` + `lua_touserdata` + `pop(1)`, and the
// membership test is the pair of comparisons at the end.  Both are kept: the
// bounds check is what stops a light-userdata that names the middle of a pool
// block from indexing `by_id_` out of range, and the pointer comparison is what
// stops a *valid* id from answering with a frame it does not name.
//
// What is not kept is `frame->as<CGNamePlateFrame>()`.  Upstream's `as<>`
// is a checked downcast against the frame's own type, because the 32-bit client
// has a frame hierarchy; the plugin has no such check and does not need one here,
// because the value it just unwrapped is slot 0 of a frame's table and the only
// things that get to write that slot are the client's own frame constructors.
// An addon can pass a table of its own, but its slot 0 is then nil, nil is not
// userdata, and the first null check ends it.  The one case left -- a crafted
// light userdata at slot 0 -- reads the id out of memory it named, exactly as
// upstream does, and the pointer comparison then refuses it unless that
// memory is in fact the registered frame.
//
// The test deliberately does *not* require `guid != 0`: upstream's does
// not, and a plate created during this pass can have its methods called by
// `NAME_PLATE_CREATED` before `flushAdded` gives it a unit.  `EntryAt`'s
// `guid != 0` is the right test for "is this a live plate" and the wrong one
// for "is this table's frame the one this entry holds".
Entry* EntryArg(lua_State* L) {
    const luaapi::Api& api = luaapi::Get();
    if (!api.methodsReady() || api.type(L, 1) != luaapi::kTTable) {
        return nullptr;
    }

    api.rawGetI(L, 1, 0);
    void* plate = api.toUserdata(L, -1);
    api.setTop(L, -2);  // pop(l, 1)
    if (plate == nullptr) {
        return nullptr;
    }

    const Targets& t = nameplateapi::Get();
    const int index = PlateIdOf(plate, t);
    if (index < 0 || static_cast<size_t>(index) >= g_by_id.size()) {
        return nullptr;
    }
    Entry& entry = g_by_id[static_cast<size_t>(index)];
    return entry.plate == plate ? &entry : nullptr;
}

//     int luaSetStackingEnabled(LuaState* l) {
//         if (Entry* e = kPlates->entryArg(l)) {
//             e->setState(Entry::State::eIsTransient, !lua::toBoolean(l, 2));
//             e->updateStacking();
//         }
//         return 0;
//     }
//
// `SetStackingEnabled(true)` asks for stacking, which clears the transient
// override; `false` sets it.  The argument is read with Lua's own truth test,
// so an absent or nil argument reads as `false` -- "disable" -- exactly as the
// upstream's `toBoolean` does.
int LuaSetStackingEnabled(lua_State* L) {
    const luaapi::Api& api = luaapi::Get();
    if (Entry* entry = EntryArg(L)) {
        entry->setState(Entry::State::eIsTransient, !api.toBoolean(L, 2));
        entry->updateStacking();
    }
    return 0;
}

//     int luaGetStackingEnabled(LuaState* l) {
//         if (const Entry* e = kPlates->entryArg(l)) {
//             lua::pushBoolean(l, e->hasState(Entry::State::eShouldStack));
//             return 1;
//         }
//         return 0;
//     }
//
// Upstream reports `eShouldStack` and not `!eIsTransient`, and the two are
// not the same question: `eShouldStack` is the answer `updateStacking` computed
// from the transient bit *and* the `nameplateStacking` CVar.  The CVar's
// default is 0 (`eDisabled`), so a fresh plate with no addon override answers
// false here -- upstream's answer -- while `SetStackingEnabled(true)`
// clears the transient bit and the same CVar still decides the rest.
int LuaGetStackingEnabled(lua_State* L) {
    const luaapi::Api& api = luaapi::Get();
    if (const Entry* entry = EntryArg(L)) {
        api.pushBoolean(L, entry->hasState(Entry::State::eShouldStack));
        return 1;
    }
    return 0;
}

//     int luaSetOcclusionEnabled(LuaState* l) {
//         if (const Entry* e = kPlates->entryArg(l)) { e->ptr->setOpaque(!lua::toBoolean(l, 2)); }
//         return 0;
//     }
//
// The double negative is upstream's: `SetOcclusionEnabled(true)` means
// "occlusion may hide this plate", so it clears `isOpaque`, which is the bit
// the alpha hook reads.  The name is the addon's and the bit is the engine's,
// and translating the pair as they stand is the only way both stay the same.
int LuaSetOcclusionEnabled(lua_State* L) {
    const luaapi::Api& api = luaapi::Get();
    if (const Entry* entry = EntryArg(L)) {
        SetOpaque(entry->plate, nameplateapi::Get(), !api.toBoolean(L, 2));
    }
    return 0;
}

//     int luaGetOcclusionEnabled(LuaState* l) {
//         if (const Entry* e = kPlates->entryArg(l)) {
//             lua::pushBoolean(l, !e->ptr->isOpaque());
//             return 1;
//         }
//         return 0;
//     }
int LuaGetOcclusionEnabled(lua_State* L) {
    const luaapi::Api& api = luaapi::Get();
    if (const Entry* entry = EntryArg(L)) {
        api.pushBoolean(L, !IsOpaque(entry->plate, nameplateapi::Get()));
        return 1;
    }
    return 0;
}

// The four names, in upstream's installation order.  A method table rather
// than four copies of two lines in `OnPlateCreated`: the order is the
// upstream's and is only visible in one place this way, and a method added
// later is one row instead of another pair of calls between the event push and
// the event fire.
struct Method {
    const char* name;
    int (*fn)(lua_State*);
};
constexpr Method kMethods[] = {
    {"SetStackingEnabled", LuaSetStackingEnabled},
    {"GetStackingEnabled", LuaGetStackingEnabled},
    {"SetOcclusionEnabled", LuaSetOcclusionEnabled},
    {"GetOcclusionEnabled", LuaGetOcclusionEnabled},
};

// The token for an id, on upstream's terms: an id inside the registry has
// a name, anything else answers `"none"` -- which is a string the client's own
// token parser *accepts*, and that is why upstream chose it
// (`NamePlateManager.h:60`).
const char* TokenAt(int index) {
    if (index < 0 || static_cast<size_t>(index) >= g_by_id.size() ||
        static_cast<size_t>(index) >= g_tokens.size()) {
        return "none";
    }
    return g_tokens[static_cast<size_t>(index)].c_str();
}

// --- the events --------------------------------------------------------------
//
// `NAME_PLATE_CREATED` is the one with arguments, and it is fired the
// upstream's way: the name and the frame are pushed, the four methods are
// written into the frame's table, the client's own signal is handed a count of
// two, and both are popped.  The handler sees `(event, frame)` -- the frame's
// Lua table, carrying the methods rows 36-39 promise.
void OnPlateCreated(void* plate) {
    lua_State* L = bridge::State();
    const luaapi::Api& api = luaapi::Get();

    // The event's second argument *is* the frame's Lua table, and
    // `luaapi::PushFrame` self-gates on `framesReady()` and pushes nothing at
    // all when that tier is missing -- so `signal(kEventCreated, L, 2)` would
    // be told about two arguments while the stack holds one.  Without a frame
    // table there is no `NAME_PLATE_CREATED` of upstream's shape to fire,
    // so the whole event is declined: the frame is still registered and
    // `GetNamePlates` still refuses to hand out what it cannot push.  `setTop`
    // is checked for the same reason one step earlier -- it is the pop, and it
    // is in `fieldsReady()` rather than in `framesReady()`.
    if (L == nullptr || !api.framesReady() || api.setTop == nullptr) {
        return;
    }
    api.pushString(L, kEventCreated);
    luaapi::PushFrame(L, plate);

    // Upstream installs the four methods here, in the constructor hook's
    // `onPlateCreated`, between pushing the frame and firing the event -- so
    // that a `NAME_PLATE_CREATED` handler already sees them on the frame it is
    // handed.  The plugin's hook is adoption instead of construction (see
    // `InitEntry`), and that is the only difference: this is the same table,
    // the same moment in its life, and the same order of operations.
    //
    // Gated on `methodsReady()` rather than folded into the block above: a
    // release that lost `lua_toboolean` has not lost `NAME_PLATE_CREATED`, and
    // firing the event without the methods is exactly what the client's own
    // frame would do.  When the gate is closed the frame is still pushed and
    // popped by the call below; only the four fields are missing.
    if (api.methodsReady()) {
        for (const Method& method : kMethods) {
            api.pushCClosure(L, method.fn, 0);
            api.setField(L, -2, method.name);
        }
    }

    extensions::console::Events().signal(kEventCreated, L, 2);
    api.setTop(L, -3);  // pop(l, 2)
}

// --- keeping the three containers in step ------------------------------------

// Upstream's `appendAdded`: remember that this id has an event coming, and
// put its entry into the live list if it is not there already.
void AppendAdded(int index) {
    if (index < 0 || static_cast<size_t>(index) >= g_by_id.size()) {
        return;
    }
    const size_t word = static_cast<size_t>(index) / 64;
    if (word >= g_pending.size()) {
        return;
    }
    g_pending[word] |= 1ull << (static_cast<unsigned>(index) % 64);

    Entry& entry = g_by_id[static_cast<size_t>(index)];
    if (!entry.hasState(Entry::State::eIsActive)) {
        entry.setState(Entry::State::eIsActive, true);
        g_entries.push_back(&entry);
    }
}

// Upstream's `markRemoved`: the event carries the token, and the entry
// stays where it is until `FlushRemoved` -- which is the whole reason the two
// are separate functions.
void MarkRemoved(Entry* entry, int id) {
    extensions::console::Events().fire(kEventUnitRemoved, "%s", TokenAt(id));
    entry->setState(Entry::State::eIsActive, false);
}

// Upstream's `flushRemoved`, including the part that looks like a
// detail and is not: the erased entry's guid is zeroed, which is what makes
// `EntryAt` answer null for it and a plate that comes back up go through the
// create path again.
void FlushRemoved() {
    // Upstream writes this as `std::erase_if(entries_, ...)`.  The plugin
    // builds as C++17 (build.sh) and that overload is C++20, so it is the same
    // algorithm by hand -- and the write-back is why it cannot be
    // `remove_if` + `erase`: the guid has to be zeroed on the way past.
    size_t kept = 0;
    for (Entry* entry : g_entries) {
        if (entry->hasState(Entry::State::eIsActive)) {
            g_entries[kept++] = entry;
        } else {
            entry->guid = 0;
        }
    }
    g_entries.resize(kept);
}

// --- §61's event-path tally --------------------------------------------------
//
// What each counter means is stated in `plate_registry.h`.  The state here is
// the last values and the one-time flags: the summaries carry totals, and
// "last call" / "last hit" / "first unbound" are what turn a total into a
// diagnosis ("the hook ran 40 times and never hit" and "the hook hit, the
// append ran, and the addon never bound it" both have nonzero totals).  The
// trace budgets bound the only per-event lines to eight each per session, and
// `g_earlySummary` bounds the summary to one extra line; a normal session
// writes at most about twenty lines from this file, and a silent one writes
// two at leaveWorld.
TokenEventTally g_tokenEvents;
UnitEventTally g_unitEvents;

guid_t g_lastCallGuid = 0;
int32_t g_lastCallCount = 0;
guid_t g_lastHitGuid = 0;
int g_lastHitId = -1;
int32_t g_lastHitBefore = 0;
int32_t g_lastHitAfter = 0;
char g_lastHitToken[32] = "none";
char g_firstUnboundToken[32] = "none";
char g_firstUnboundUnit[64] = "";
BindingState g_firstUnboundState = BindingState::eNoFrame;

bool g_boundLogged = false;
bool g_unboundWarned = false;
bool g_unassignedWarned = false;
bool g_earlySummary = false;
int g_tokenTraceBudget = 8;
int g_unitTraceBudget = 8;

const char* BindingName(BindingState state) {
    switch (state) {
        case BindingState::eBound: return "bound";
        case BindingState::eUnreadable: return "unreadable";
        case BindingState::eNoFrame: return "no UnitFrame";
        case BindingState::eNoUnit: return "no UnitFrame.unit";
        case BindingState::eOtherUnit: return "another unit";
        case BindingState::eNoToken: return "no token";
    }
    return "?";
}

// Both summary lines, in one place so the early write and the leave write
// cannot drift apart.  The second line is split on `unbound == 0` so the
// "first unbound" fields are not printed as a meaningless placeholder.
void WriteSummary(const char* when) {
    wslog::Info(
        "nameplate event summary (%s): token hook calls %llu, plate hits %llu, "
        "appends %llu, refusals %llu; last call guid 0x%016llX count %d; last "
        "hit guid 0x%016llX -> %s, count %d -> %d",
        when, static_cast<unsigned long long>(g_tokenEvents.calls),
        static_cast<unsigned long long>(g_tokenEvents.hits),
        static_cast<unsigned long long>(g_tokenEvents.appends),
        static_cast<unsigned long long>(g_tokenEvents.refused),
        static_cast<unsigned long long>(g_lastCallGuid), g_lastCallCount,
        static_cast<unsigned long long>(g_lastHitGuid), g_lastHitToken,
        g_lastHitBefore, g_lastHitAfter);
    if (g_unitEvents.unbound == 0) {
        wslog::Info(
            "nameplate event summary (%s): NAME_PLATE_UNIT_ADDED fired %llu, "
            "bound %llu, unbound 0, unassigned %llu",
            when, static_cast<unsigned long long>(g_unitEvents.fired),
            static_cast<unsigned long long>(g_unitEvents.bound),
            static_cast<unsigned long long>(g_unitEvents.unassigned));
    } else {
        wslog::Info(
            "nameplate event summary (%s): NAME_PLATE_UNIT_ADDED fired %llu, "
            "bound %llu, unbound %llu, unassigned %llu; first unbound %s -> "
            "\"%s\" (%s)",
            when, static_cast<unsigned long long>(g_unitEvents.fired),
            static_cast<unsigned long long>(g_unitEvents.bound),
            static_cast<unsigned long long>(g_unitEvents.unbound),
            static_cast<unsigned long long>(g_unitEvents.unassigned),
            g_firstUnboundToken, g_firstUnboundUnit,
            BindingName(g_firstUnboundState));
    }
}

// The crash-safe half of the summary: one write as soon as any half of the
// path has clearly run.  Sixteen hook calls, four appends or four events is
// enough to tell "the hook is called" from "it never is" even if the session
// dies before `leaveWorld`; the flag keeps it to one.
void MaybeEarlySummary() {
    if (g_earlySummary) {
        return;
    }
    if (g_tokenEvents.calls < 16 && g_tokenEvents.appends < 4 &&
        g_unitEvents.fired < 4) {
        return;
    }
    g_earlySummary = true;
    WriteSummary("early");
}

// One `NAME_PLATE_UNIT_ADDED`, classified and counted.  The one-time lines
// live here: an INFO the first time a token really is bound (end-to-end proof,
// one line), and a WARN once two events have failed to bind.  Two and
// not one because the first `UNIT_ADDED` of a session can meet a nameplate
// frame ElvUI has not polled yet -- the `eNoFrame` arm -- while a persistent
// failure is the `eNoUnit`/`eOtherUnit` arms the warning names.
void RecordUnitEvent(BindingState state, const char* token, int event_id,
                     const char* unit) {
    g_unitEvents.record(state);

    if (g_unitTraceBudget > 0) {
        --g_unitTraceBudget;
        wslog::Info(
            "nameplate unit event: event id %d, token %s, UnitFrame.unit %s "
            "(%s)",
            event_id, token != nullptr ? token : "(none)",
            unit != nullptr ? unit : "(none)", BindingName(state));
    }

    if (state == BindingState::eBound) {
        if (!g_boundLogged) {
            g_boundLogged = true;
            wslog::Info(
                "NAME_PLATE_UNIT_ADDED bound %s on its plate's UnitFrame; a "
                "cast bar keyed on the token receives its events",
                token);
        }
        return;
    }

    if (g_unitEvents.unbound == 1) {
        std::snprintf(g_firstUnboundToken, sizeof g_firstUnboundToken, "%s",
                      token != nullptr ? token : "none");
        std::snprintf(g_firstUnboundUnit, sizeof g_firstUnboundUnit, "%s",
                      unit != nullptr ? unit : "");
        g_firstUnboundState = state;
    }

    if (!g_unboundWarned && g_unitEvents.unbound >= 2) {
        g_unboundWarned = true;
        wslog::Warn(
            "NAME_PLATE_UNIT_ADDED is not binding its token: %llu event(s) "
            "left UnitFrame.unit at \"%s\" (%s) instead of the token, so "
            "ElvUI's nameplate frame never registered UNIT_SPELLCAST_* and "
            "cannot draw a non-target plate's cast bar.  The AwesomeWotLK "
            "event path needs ElvUI_Extras enabled (Nameplates.lua:642-662); "
            "without it only the targeted plate gets a bar.",
            static_cast<unsigned long long>(g_unitEvents.unbound),
            g_firstUnboundUnit, BindingName(g_firstUnboundState));
    }
}

// The Lua read the classification is built on.  The stack discipline is the
// point: `PushFrame` pushes one value, each `getField` pushes one and pops
// nothing, and the single `setTop(L, -(pushed + 1))` at the end is the same
// negative-index pop the `unit` field write above uses.  Counting the pushes
// rather than assuming two keeps a later edit that reads one more field from
// leaking a slot; the event handler has already returned, so nothing else is
// on the stack.
void ObserveUnitBinding(void* plate, const char* token, int event_id) {
    lua_State* const L = bridge::State();
    const luaapi::Api& api = luaapi::Get();
    if (L == nullptr || !api.framesReady() || !api.fieldsReady()) {
        RecordUnitEvent(BindingState::eUnreadable, token, event_id, nullptr);
        return;
    }

    int pushed = 0;
    luaapi::PushFrame(L, plate);
    ++pushed;
    api.getField(L, -1, "UnitFrame");
    ++pushed;
    const bool has_frame = api.type(L, -1) == luaapi::kTTable;
    const char* unit = nullptr;
    if (has_frame) {
        api.getField(L, -1, "unit");
        ++pushed;
        unit = api.toLString(L, -1, nullptr);
    }
    RecordUnitEvent(ClassifyBinding(token, has_frame, unit), token, event_id,
                    unit);
    api.setTop(L, -(pushed + 1));
}

// `idOf` is checked before the event is counted because `fire` on an
// unassigned name is deliberately silent: the client was never given the
// plugin's event names, so no addon could have heard the event, and that is the
// plugin's own failure rather than the addon's.  It still counts as an attempt.
void NoteUnitEvent(int event_id, void* plate, const char* token) {
    if (event_id == extensions::console::EventRegistry::kUnassigned) {
        g_unitEvents.recordUnassigned();
        if (!g_unassignedWarned) {
            g_unassignedWarned = true;
            wslog::Warn(
                "NAME_PLATE_UNIT_ADDED has no client event id: the plugin's "
                "event names never reached the client's list, so no addon "
                "(ElvUI_Extras included) can hear a plate's token");
        }
        MaybeEarlySummary();
        return;
    }
    ObserveUnitBinding(plate, token, event_id);
}

// Upstream's `flushAdded`.  One line here is load-bearing and easy to miss
// when reading it against the Lua it produces: the guid is assigned *here* and
// not in `track`, and it is read from the *unit's* plate rather than from the
// frame's own copy.  A plate that still points at the unit is the only case
// that fires, and it is what makes the event's token name the unit that is
// showing.
void FlushAdded() {
    lua_State* L = bridge::State();
    const Targets& t = nameplateapi::Get();
    const size_t words = (g_by_id.size() + 63) / 64;
    for (size_t w = 0; w < words && w < g_pending.size(); ++w) {
        uint64_t word = g_pending[w];
        while (word != 0) {
            const size_t bit = static_cast<size_t>(__builtin_ctzll(word));
            const size_t index = w * 64 + bit;
            word &= word - 1;
            if (index >= g_by_id.size()) {
                continue;
            }
            Entry& entry = g_by_id[index];
            void* unit = UnitOf(OwnerGuidOf(entry.plate, t));
            void* plate = unit != nullptr ? UnitPlate(unit, t) : nullptr;
            if (plate == nullptr) {
                continue;
            }
            entry.guid = OwnerGuidOf(plate, t);

            const char* token = TokenAt(static_cast<int>(index));
            const luaapi::Api& api = luaapi::Get();

            // Upstream's three lines between the assignment and the fire
            // push the frame, write its `unit` field and pop one.  Each needs
            // a different tier -- `PushFrame` needs `framesReady()`, and the
            // field write needs `setField`, which lives in `fieldsReady()` --
            // so the block is skipped wholesale when either is missing.  What
            // survives is the event, whose only argument is the token: it is
            // the client's own, and it says the same thing whether or not the
            // frame's Lua table could be reached.  §25.6 states the departure.
            if (L != nullptr && api.framesReady() && api.setField != nullptr) {
                luaapi::PushFrame(L, entry.plate);
                api.pushString(L, token);
                api.setField(L, -2, "unit");
                api.setTop(L, -2);  // pop(l, 1): the frame, its field written
            }
            const int event_id =
                extensions::console::Events().idOf(kEventUnitAdded);
            extensions::console::Events().fire(kEventUnitAdded, "%s", token);
            NoteUnitEvent(event_id, entry.plate, token);
        }
    }
}

// Upstream's `initEntry`, with its `index == -1` arm widened to "an id
// that does not name this plate" -- and that widening is the plugin's answer to
// the constructor hook it does not have.
//
// Upstream detours the frame's constructor to stamp every fresh frame with
// the id `-1`, so that a plate the registry has never seen is *recognizable* as
// one.  The plugin has no such stamp, and a fresh frame's id hole holds whatever
// the pool block held: the id of a frame that occupied the block in an earlier
// session, or the bytes the chunk's own allocation left.  It is deliberately
// not zeroed -- §25.4 measured that `get` clears the block it hands out only
// when its second argument (edx, saved as esi at entry) is nonzero, and the
// factory's call passes zero -- so the hole cannot be trusted.  The test
// is therefore not "is this id -1" but "does this id name *me*":
//
//   * an id at or past the end of `by_id_`, or one whose row is another plate's,
//     is not this plate's -- and the entry pushed for it gets the next id, the
//     same one upstream would have given it (`by_id_.size() - 1`);
//   * an id that names this plate is this plate's, which is the second and
//     third arms of upstream's function unchanged.
//
// The two differ in exactly one situation: a block that is *reused* for a new
// frame whose old id still names the same block address.  Blocks are recycled
// on this client -- §25.4 measured the frame's deleting destructor returning
// each block to the free list, and `get` handing those blocks out again -- but
// the client deletes the frames at the end of every UI session, and
// `ObserveState` clears the registry when the session's Lua state is replaced.
// So across a session boundary the stale id is at or past the end of an empty
// `by_id_` and the plate is adopted as a fresh row.  Within one session the
// upstream's model is that a live frame is not freed (the client re-binds it
// rather than deleting it), so the residual case is a block freed and reused
// while the registry is live; the cost there is a recycled token and a
// `NAME_PLATE_CREATED` that does not fire, not a crash.
//
// The `kMaxPlates` refusal is the plugin's, not upstream's: upstream's
// `pending_` is a fixed bitset of that many bits, so a 769th plate is an
// out-of-range `std::array::at` there and a skipped plate here.
Entry* InitEntry(void* plate) {
    const Targets& t = nameplateapi::Get();
    const int index = PlateIdOf(plate, t);
    if (index < 0 || static_cast<size_t>(index) >= g_by_id.size() ||
        g_by_id[static_cast<size_t>(index)].plate != plate) {
        if (g_by_id.size() >= kMaxPlates) {
            return nullptr;
        }
        g_by_id.push_back(Entry{});
        Entry& entry = g_by_id.back();
        entry.plate = plate;
        SetPlateId(plate, t, static_cast<int>(g_by_id.size()) - 1);

        OnPlateCreated(plate);
        return &g_by_id.back();
    }
    return &g_by_id[static_cast<size_t>(index)];
}

// Upstream's `track`, which is the walk's whole decision:
//
//   1. not shown            -> an active entry is removed, and nothing else
//   2. shown and active     -> the unit must still be there and still be the
//                              one this entry names; a plate re-bound to
//                              another unit is removed *and* re-added, which
//                              is what re-fires the pair under a new token
//   3. shown and not active -> a *named* unit's plate is created here; an
//                              unnamed one is left alone, which is the gate
//                              that keeps a creature with no name out of the
//                              token space entirely
//
// What upstream does between 3's `initEntry` and its `appendAdded`: the
// state reset, the classification, the reaction, the two decisions and the
// pair scrub are here, and the frame's two borrowed bytes are written at the
// end.  `setFresh(true)` is the alpha hook's gate: the first decision that runs
// on this plate takes its target without interpolating, and the hook is the
// only writer that clears it.
void Track(void* plate) {
    const Targets& t = nameplateapi::Get();
    const int id = PlateIdOf(plate, t);
    Entry* entry = EntryAt(id);
    const bool active =
        entry != nullptr && entry->hasState(Entry::State::eIsActive);

    if (!IsShown(plate, t)) {
        if (active) {
            MarkRemoved(entry, id);
        }
        return;
    }

    void* unit = UnitOf(OwnerGuidOf(plate, t));
    if (active) {
        void* bound = unit != nullptr ? UnitPlate(unit, t) : nullptr;
        if (bound == nullptr) {
            MarkRemoved(entry, id);
        } else if (OwnerGuidOf(bound, t) != entry->guid) {
            // Upstream's two lines before the event: a pinned plate
            // would keep the cursor while showing another unit.  Both bits
            // belong to the motion state, and this is the re-bind branch that
            // has to clear them before the new unit is announced.
            entry->setState(Entry::State::eIsFrozen, false);
            entry->setState(Entry::State::eIsSliding, false);
            extensions::console::Events().fire(kEventUnitRemoved, "%s",
                                               TokenAt(id));
            AppendAdded(id);
        }
        return;
    }

    if (unit == nullptr || !IsNamedUnit(unit)) {
        return;
    }
    entry = InitEntry(plate);
    if (entry == nullptr) {
        return;
    }

    // Upstream's fresh-entry block, in its order.  Upstream spells
    // it as `clearState()`, `setState(eIsFriendly, unit->isFriendly())`, then
    // `updateStacking()`; the plugin folds the middle two into `updateReaction`,
    // which is the same two statements and the one place the reaction bit is
    // ever computed.  The cost is one extra object lookup at adoption -- Track
    // has already resolved the unit it tested above -- and it is taken because
    // the alternative is a second spelling of `isFriendly` that upstream
    // does not have.  `AppendAdded` sets `eIsActive`, which is why nobody else
    // does.
    entry->clearState();
    // Upstream's line between the reaction and the stacking decision:
    // `e->classification = unit->getCreatureRank()`.  `unit` is the lookup
    // this function already made, so this costs one client call and no second
    // object lookup.  An unresolved rank binding answers `eRankNormal`, which
    // leaves the future stack tie-break with all plates equal rather than
    // refusing the whole registry -- the same degradation the reaction API's
    // absence has, and for the same reason.
    entry->classification = rankapi::GetCreatureRank(unit);
    entry->updateReaction();
    entry->updateClamping();

    // Upstream's `resolvePairs(e, static_cast<uint64_t>(-1), 0)`.  A
    // fresh entry's collision bitset may still name pairs from a previous life
    // of this row -- `clearState` deliberately leaves the bits alone -- and an
    // all-ones `ms` makes every one of them stale *and* apart, so each pair is
    // fully reset and its bit cleared.  The zero `delta` means the cooldown
    // has nothing to decay; the full reset has already nulled the entries it
    // would have read.
    ResolvePairs(entry, static_cast<uint64_t>(-1), 0.0f);
    AppendAdded(PlateIdOf(plate, t));

    // ... and the last two lines of upstream's `track`,
    // `plate->setFresh(true); plate->setOpaque(false);`.  The frame is about to
    // be shown, so occlusion starts clear and the alpha decision starts fresh;
    // an addon that turns occlusion off through `SetOcclusionEnabled` gets the
    // same value upstream's engine would start from.
    SetFresh(plate, true);
    SetOpaque(plate, t, false);
}

}  // namespace

// --- §61's tally, public half ------------------------------------------------
//
// `plate_registry.h` has the meaning; these four are the only names
// `features/nameplate.cpp` needs.  The two recorders are called from the token
// detour, which runs for every unit signal, so they do nothing but count and
// store the last values -- the trace lines are budgeted, and `RecordTokenHit`'s
// is the only per-call write.  The pair of summaries is the subscription's:
// `Reset` at `enterWorld`, `Write` at `leaveWorld`, which is also where the
// session's counters stop being meaningful.
BindingState ClassifyBinding(const char* token, bool has_frame,
                             const char* unit) {
    if (token == nullptr || token[0] == '\0') {
        return BindingState::eNoToken;
    }
    if (!has_frame) {
        return BindingState::eNoFrame;
    }
    if (unit == nullptr) {
        return BindingState::eNoUnit;
    }
    return std::strcmp(unit, token) == 0 ? BindingState::eBound
                                         : BindingState::eOtherUnit;
}

void RecordTokenCall(guid_t guid, int32_t count) {
    g_tokenEvents.recordCall();
    g_lastCallGuid = guid;
    g_lastCallCount = count;
    // A miss trail is the hypothesis §61 exists to separate from a bad append:
    // sixteen calls with no hit is all it takes to prove the hook is on the
    // path and the registry is not answering for the GUIDs it sees.
    MaybeEarlySummary();
}

void RecordTokenHit(guid_t guid, int id, int32_t before, int32_t after,
                    bool appended) {
    g_tokenEvents.recordHit(appended);
    g_lastHitGuid = guid;
    g_lastHitId = id;
    g_lastHitBefore = before;
    g_lastHitAfter = after;
    std::snprintf(g_lastHitToken, sizeof g_lastHitToken, "%s", TokenAt(id));

    if (g_tokenTraceBudget > 0) {
        --g_tokenTraceBudget;
        wslog::Info(
            "nameplate event token: guid 0x%016llX is %s, count %d -> %d%s",
            static_cast<unsigned long long>(guid), g_lastHitToken, before,
            after, appended ? "" : " (the client's list refused it)");
    }
    MaybeEarlySummary();
}

void ResetEventDiagnostics() {
    g_tokenEvents = TokenEventTally{};
    g_unitEvents = UnitEventTally{};
    g_lastCallGuid = 0;
    g_lastCallCount = 0;
    g_lastHitGuid = 0;
    g_lastHitId = -1;
    g_lastHitBefore = 0;
    g_lastHitAfter = 0;
    std::snprintf(g_lastHitToken, sizeof g_lastHitToken, "%s", "none");
    std::snprintf(g_firstUnboundToken, sizeof g_firstUnboundToken, "%s",
                  "none");
    g_firstUnboundUnit[0] = '\0';
    g_firstUnboundState = BindingState::eNoFrame;
    g_boundLogged = false;
    g_unboundWarned = false;
    g_unassignedWarned = false;
    g_earlySummary = false;
    g_tokenTraceBudget = 8;
    g_unitTraceBudget = 8;
}

void WriteEventDiagnostics() { WriteSummary("leave"); }

// --- the stacking decision ---------------------------------------------------
//
// `Entry`'s two translation units of work, directly out of
// `NamePlateEntry.cpp`.  They are members and not free functions because the
// upstream's are members: `setState` writes the entry's own word, and
// `updateStacking` is the only reader of the CVar that has to agree with it.

void Entry::updateStacking() {
    // Upstream's first branch: a transient entry is an addon's override
    // (`SetStackingEnabled`), and it wins over the CVar for as long as it is
    // set.  Note that this *clears* `eShouldStack` rather than leaving it
    // alone -- upstream's line is `setState(eShouldStack, false)`.
    if (hasState(State::eIsTransient)) {
        setState(State::eShouldStack, false);
        return;
    }

    // `Settings::stackingMode()`: `static_cast<StackingMode>(std::abs(stacking))`.
    // The CVar's registered range is signed, so the absolute value is not a
    // defensive clamp -- it is how upstream reads its own setting.
    const int raw = extensions::console::Cvars().get<int>(kCVarStacking,
                                                          kStackingDefault);
    const int mode = raw < 0 ? -raw : raw;

    // Upstream's initialization plus two filters, in the same order and
    // with the same absence of a fifth arm.  `should_stack` is assigned before
    // the two filtered arms rather than after, which is what makes `eAll` the
    // value an unknown mode keeps instead of an arm nobody registered.
    bool should_stack = mode != static_cast<int>(StackingMode::eDisabled);
    if (mode == static_cast<int>(StackingMode::eFriendly)) {
        should_stack = hasState(State::eIsFriendly);
    } else if (mode == static_cast<int>(StackingMode::eEnemy)) {
        should_stack = !hasState(State::eIsFriendly);
    }
    setState(State::eShouldStack, should_stack);
}

void Entry::updateReaction() {
    // The frame's `owner_guid_`, not this entry's cached `guid`: the
    // upstream's `ptr->owner_guid_` is the frame's, and the two differ for
    // exactly the moment a plate is re-bound.
    void* unit = UnitOf(OwnerGuidOf(plate, nameplateapi::Get()));
    if (unit == nullptr) {
        return;
    }
    setState(State::eIsFriendly, reactionapi::IsFriendly(unit));
    updateStacking();
}

void Entry::updateClamping() {
    // The same owner-guid lookup as `updateReaction`, and the same rule: a
    // frame that names no unit leaves the bit alone.  Upstream asks the
    // unit for its rank inside the lambda, so the boss clamp modes pay for the
    // lookup only when the mode consults a rank; `Settings::make()` is this
    // plugin's `kSettings` snapshot (see `nameplate_settings.h`).
    void* unit = UnitOf(OwnerGuidOf(plate, nameplateapi::Get()));
    if (unit == nullptr) {
        return;
    }
    setState(State::eShouldClamp,
             Settings::make().clampsRank(
                 [unit] { return rankapi::GetCreatureRank(unit); }));
}

// --- the frame's two borrowed bytes ------------------------------------------
//
// Declarations and the padding argument are in the header.  `isOpaque` is the
// same byte `SetOcclusionEnabled` writes; `isFresh` is its neighbour, which
// nothing else in the plugin touched until the alpha hook landed.

bool IsOpaque(void* plate) { return IsOpaque(plate, nameplateapi::Get()); }

bool IsFresh(void* plate) {
    const Targets& t = nameplateapi::Get();
    return ByteAt(static_cast<uint8_t*>(plate) + t.plateIdOffset + t.padGap +
                  1) != 0;
}

void SetFresh(void* plate, bool fresh) {
    const Targets& t = nameplateapi::Get();
    StoreByte(static_cast<uint8_t*>(plate) + t.plateIdOffset + t.padGap + 1,
              fresh ? 1 : 0);
}

// --- upstream's own surface ---------------------------------------------

void RefreshStacking() {
    for (Entry* entry : g_entries) {
        entry->updateStacking();
    }
}

void RefreshClamping() {
    for (Entry* entry : g_entries) {
        entry->updateClamping();
    }
}

// `EntryManager::onReactionChanged`, translated line for line:
//
//     if (unit->getGuid() == object_mgr::getPlayerGuid()) {
//         for (Entry* e : entries_) { e->updateReaction(); }
//     } else if (CGNamePlateFrame* plate = unit->nameplate_) {
//         if (Entry* e = getEntry(plate->getPlateId())) { e->updateReaction(); }
//     }
//
// The two guards are the plugin's, and the comment in the header says why: an
// unbound player GUID answers zero, which must not be allowed to match a unit
// whose entry could not be read, and nothing here means anything before the
// plate offsets exist.
//
// `unit->getGuid()` is `clientapi::EntryGuid` -- the same entry read §21 and
// §40 make, through the client's own fixed offset -- and `unit->nameplate_` is
// `UnitPlate`, §21's measured slot.  `getEntry` is `EntryAt`, which already
// answers null for an id that names no live entry; that is upstream's
// `guid == 0` test.
void OnReactionChanged(void* unit) {
    if (unit == nullptr || !nameplateapi::Ready()) {
        return;
    }
    const clientapi::Api& api = clientapi::Get();
    const guid_t guid = clientapi::EntryGuid(unit);
    if (api.getPlayerGuid != nullptr && guid != 0 &&
        guid == api.getPlayerGuid()) {
        for (Entry* entry : g_entries) {
            entry->updateReaction();
        }
        return;
    }

    const Targets& t = nameplateapi::Get();
    void* const plate = UnitPlate(unit, t);
    if (plate == nullptr) {
        return;
    }
    if (Entry* entry = EntryAt(PlateIdOf(plate, t))) {
        entry->updateReaction();
    }
}

// --- the mouse paths ---------------------------------------------------------
//
// Upstream's group at `NamePlateManager.h:103-157` and
// `NamePlateManager.cpp:100-109, 345-356`.  The walks read the live set in the
// order `UpdateMotion` left it; nothing here sorts.

bool IsUnderCursorOn(const Settings& settings, const Entry* e, const float* pos) {
    if (e == nullptr || e->plate == nullptr || pos == nullptr ||
        !frameapi::Ready()) {
        return false;
    }
    const frameapi::Targets& f = frameapi::Get();

    // Upstream's guard, read where the frame's `CLayoutFrame` base
    // subobject keeps its flags.  `IsAtTargetPosPercOn` repeats the test --
    // that is the client's own wrapper's test, and upstream's double
    // guard is preserved rather than folded.
    const uint32_t flags =
        DwordAt(static_cast<const uint8_t*>(e->plate) + f.subobjectOffset +
                f.geometry.layoutFlags);
    if ((flags & frameapi::kValidRect) == 0) {
        return false;
    }

    const bool friendly = e->hasState(Entry::State::eIsFriendly);
    const float width =
        friendly ? settings.hitbox_width_friend : settings.hitbox_width_enemy;
    const float height =
        friendly ? settings.hitbox_height_friend : settings.hitbox_height_enemy;
    return frameapi::IsAtTargetPosPercOn(
        f, e->plate, pos, width, height,
        static_cast<frameapi::HitboxAnchor>(settings.hitbox_anchor));
}

bool IsUnderCursor(const Entry* e, const float* pos) {
    return IsUnderCursorOn(Settings::make(), e, pos);
}

void* PickPlate(const std::vector<Entry*>& entries, const Settings& settings,
                guid_t target_guid, bool in_combat, const float* pos,
                ClickLogic mode) {
    // `OwnerGuidOf` reads the frame at §21's offset; without the bindings there
    // are no entries to walk either, because adoption never ran.
    if (!nameplateapi::Ready()) {
        return nullptr;
    }
    const Targets& t = nameplateapi::Get();

    // Upstream's raise pass.  `mouseoverRaise` answers both arms false
    // unless `focusHasPriority` holds, so the whole loop is skipped in the
    // default mode -- upstream's `if` around the loop.
    const RaiseFilter raise =
        mouseoverRaise(Derived::make(settings), in_combat);
    if (raise.friendly || raise.enemy) {
        for (const Entry* e : entries) {
            if (e->hasState(Entry::State::eIsFrozen) &&
                raise.passes(e->hasState(Entry::State::eIsFriendly)) &&
                target_guid != OwnerGuidOf(e->plate, t) &&
                IsUnderCursorOn(settings, e, pos)) {
                return e->plate;
            }
        }
    }

    void* prio = nullptr;
    for (const Entry* e : entries) {
        if (target_guid == OwnerGuidOf(e->plate, t) ||
            !IsUnderCursorOn(settings, e, pos)) {
            continue;
        }
        const bool friendly = e->hasState(Entry::State::eIsFriendly);
        if (mode == ClickLogic::eThruEnemy) {
            if (friendly) {
                return e->plate;
            }
        } else if (mode == ClickLogic::eThruFriend) {
            if (!friendly) {
                return e->plate;
            }
        } else {
            return e->plate;
        }
        if (prio == nullptr) {
            prio = e->plate;
        }
    }
    return prio;
}

void* HoverPlate(const std::vector<Entry*>& entries, const Settings& settings,
                 guid_t target_guid, const void* focus, const float* pos) {
    if (!nameplateapi::Ready()) {
        return nullptr;
    }
    const Targets& t = nameplateapi::Get();
    for (const Entry* e : entries) {  // still in the last draw order
        if (e->plate == focus) {
            return e->plate;
        }
        if (target_guid != 0 && OwnerGuidOf(e->plate, t) == target_guid &&
            IsUnderCursorOn(settings, e, pos)) {
            return e->plate;
        }
    }
    return nullptr;
}

void SetHover(const void* plate) { g_hoverState.hover = plate; }

HoverExchange ExchangeHover(HoverState& state, MouseInput input) {
    const void* hover = state.hover;
    state.hover = nullptr;
    if (hover == nullptr && input == MouseInput::eClickPending) {
        hover = state.last_hover;
    }
    state.last_hover = hover;
    HoverExchange out;
    out.hover = hover;
    out.release_now = hover != nullptr || input == MouseInput::eDragging;
    return out;
}

MouseInput MouseInputNowOn(uint64_t& press_ms, const mouseapi::Targets& targets,
                           const void* control, uint64_t ms) {
    const uint32_t flags = mouseapi::FlagsOn(targets, control);
    if ((flags & mouseapi::kMouseBusyFlags) == 0) {
        press_ms = 0;
        return MouseInput::eIdle;
    }
    if (press_ms == 0) {
        press_ms = ms;
    }
    const bool dragging =
        (flags & (static_cast<uint32_t>(mouseapi::eMouseLook) |
                  static_cast<uint32_t>(mouseapi::eMouseSteer))) != 0 ||
        mouseapi::IsMouseDragOn(targets, control,
                                static_cast<int32_t>(ms - press_ms));
    return dragging ? MouseInput::eDragging : MouseInput::eClickPending;
}

MouseInput MouseInputNow(uint64_t ms) {
    if (!mouseapi::Ready()) {
        return MouseInput::eIdle;
    }
    return MouseInputNowOn(g_hoverState.press_ms, mouseapi::Get(),
                           mouseapi::Control(), ms);
}

// --- the pairs table ---------------------------------------------------------

PairState* PairOf(const Entry* e1, const Entry* e2) {
    const Targets& t = nameplateapi::Get();
    return g_pairs.get(PlateIdOf(e1->plate, t), PlateIdOf(e2->plate, t));
}

void CommitPair(const Entry* e1, const Entry* e2, uint64_t ms, float delta,
                float by, float bx, float hysteresis_decay) {
    PairState* ps = PairOf(e1, e2);
    if ((e1->getTopNdc() + e1->target_offset.y + e1->getAvgHFor(e2, by)) >
            (e2->getBotNdc() + e2->target_offset.y) &&
        e1->getReqDxFor(e2) < e1->getAvgWFor(e2, bx)) {
        // still overlapping: hold the pair apart longer each time it survives
        ps->commit(ms, 1.25f +
                           std::min(static_cast<float>(ps->hyst_steps) * 0.15f,
                                    0.75f));
    } else {
        // bboxes no longer overlap, decay scaled by separation
        ps->commit(
            ms, std::max(1.0f, ps->hysteresis -
                                   (e1->getProximity(e2) * 0.05f) * delta *
                                       hysteresis_decay));
    }
}

void SeedPair(Entry* e1, Entry* e2, uint64_t ms) {
    const Targets& t = nameplateapi::Get();
    const int id1 = PlateIdOf(e1->plate, t);
    const int id2 = PlateIdOf(e2->plate, t);
    g_pairs.get(id1, id2)->seed(ms, e1, e2);
    e1->setActiveCollision(id2);
    e2->setActiveCollision(id1);
}

void ResolvePairs(Entry* e, uint64_t ms, float delta) {
    const int id1 = PlateIdOf(e->plate, nameplateapi::Get());
    const int n = (static_cast<int>(g_by_id.size()) + 31) >> 5;
    for (int w = 0; w < n; ++w) {
        uint32_t mask = e->active_collisions.at(static_cast<size_t>(w));
        while (mask != 0) {
            const int id2 = (w << 5) | static_cast<int>(__builtin_ctz(mask));
            PairState* ps = g_pairs.get(id1, id2);
            const bool apart = ps->isApart(ms);
            if (ps->isStale(ms)) {
                // `apart` chooses the full reset: a pair that is stale *and*
                // still proximate keeps its entries and decay, so the stack
                // can pick it up again without re-seeding.
                ps->reset(apart);
                ps->cooldown(delta);
            }
            if (apart) {
                e->setInactiveCollision(id2);
            }
            mask &= mask - 1;
        }
    }
}

// `EntryManager::stack`, line for line.  The only changes are the ones the
// plugin's shape forces: `entries_` is the caller's vector rather than a member,
// `std::ssize` is a cast (C++17), and `kSettings`'s per-frame snapshot is the
// `settings` parameter.  Everything else -- the skip order, the `freed` latch,
// the rank arm's second `req_y`, the extended-range arm's `isStale(1)` -- is
// upstream's, including the places where it reads one entry's offset
// against the other's.
void Stack(const std::vector<Entry*>& entries, const Settings& settings,
           uint64_t ms, float scene_time, float pull_scale) {
    using State = Entry::State;
    if (settings.stackingMode() == StackingMode::eDisabled) {
        return;
    }
    const float band_x = settings.band_x;
    const float band_y = settings.band_y;
    const auto n = static_cast<std::ptrdiff_t>(entries.size());

    for (std::ptrdiff_t i = 0; i < n; ++i) {
        Entry* e1 = entries.at(static_cast<size_t>(i));
        if (!e1->hasState(State::eShouldStack) ||
            e1->hasState(State::eIsFresh) || e1->isTransparent()) {
            continue;
        }
        const bool frozen1 = e1->hasState(State::eIsFrozen);
        bool freed = frozen1 ||
                     settings.stacking >
                         static_cast<int>(StackingMode::eDisabled);

        for (std::ptrdiff_t j = i + 1; j < n; ++j) {
            Entry* e2 = entries.at(static_cast<size_t>(j));
            // Fresh plates are skipped: a UNIT_ADDED callback may still turn
            // their stacking off.
            if (!e2->hasState(State::eShouldStack) ||
                e2->hasState(State::eIsFresh) || e2->isTransparent()) {
                continue;
            }
            const bool frozen2 = e2->hasState(State::eIsFrozen);
            if (frozen1 && frozen2) {
                continue;  // both pinned, neither can yield
            }
            SeedPair(e1, e2, ms);
            PairState* const ps = PairOf(e1, e2);
            const float dx = e1->getReqDxFor(e2);
            const float min_sep_x = e1->getAvgWFor(e2, band_x * ps->hysteresis);
            if (!(dx <= min_sep_x - kEps4f)) {
                continue;
            }

            if (float req_y = e1->getReqYFor(e2, band_y);
                req_y > e2->target_offset.y) {
                if (frozen2) {
                    continue;
                }
                if (!frozen1 &&
                    e2->getRankWeight() > e1->getRankWeight()) {
                    // Rank priority: the lower-ranked plate is the one moved.
                    req_y = e2->getReqYFor(e1, band_y);
                    if (req_y > e1->target_offset.y) {
                        e1->target_offset.y = req_y;
                        CommitPair(e1, e2, ms, scene_time, band_y, band_x,
                                   settings.hysteresis_decay);
                    }
                } else {
                    if (!freed &&
                        !e1->resolvePush(e2, band_y, ps->hysteresis)) {
                        freed = true;
                        continue;
                    }
                    e2->target_offset.y = req_y;
                    e1->pull(e2, dx, band_x, pull_scale);
                    CommitPair(e1, e2, ms, scene_time, band_y, band_x,
                               settings.hysteresis_decay);
                }
            } else if (!ps->isStale(1) &&
                       (e1->getTopNdc(ps->hysteresis) + e1->target_offset.y +
                            e1->getAvgHFor(e2, band_y) >
                        (e2->getBotNdc(ps->hysteresis) +
                         e2->target_offset.y))) {
                // Overlap at the extended range: keep the commitment and pull
                // the pair further apart.
                e1->pull(e2, dx, band_x, pull_scale);
                CommitPair(e1, e2, ms, scene_time, band_y, band_x,
                           settings.hysteresis_decay);
            }
        }
    }
}

namespace {

// `EntryManager::sort(SortPass::eStack)`, which is `sortBy<eDefault, false>`
// with every default argument (`NamePlateManager.h:259-291`): the plates are
// ordered bottom-up, which is the order the stack's "the other plate is above
// me" arm and the draw loop's frame levels both read.  The two tie-breaks are
// upstream's and in its order: the higher rank first, then the frame
// pointer.
//
// The pointer comparison is upstream's `a->ptr < b->ptr`, kept
// expression for expression.  Its purpose is determinism among equal plates
// rather than any ordering a caller relies on; `std::less<void*>` would give
// the same answer on every platform this builds for, and upstream does
// not spell it.
void SortForStack(std::vector<Entry*>& entries) {
    std::sort(entries.begin(), entries.end(), [](const Entry* a, const Entry* b) {
        const float pos_a = a->tar().y;
        const float pos_b = b->tar().y;
        if (std::abs(pos_a - pos_b) > kEps4f) {
            return pos_a < pos_b;
        }
        const int rank_a = a->getRankWeight();
        const int rank_b = b->getRankWeight();
        if (rank_a != rank_b) {
            return rank_a > rank_b;
        }
        return a->plate < b->plate;
    });
}

// `EntryManager::sort(SortPass::eDraw)`, which is `sortBy<Mode, true>` with the
// mode picked from the target and focus (`NamePlateManager.cpp:218-241`).  The
// shape is the same in every mode; the mode only decides which arms exist, and
// an arm whose input is absent is upstream's `if constexpr` not taken:
//
//   * the mouseover raise, always: a frozen plate the raise filter passes is
//     drawn first (on top), so what the cursor sees is what it keeps;
//   * the target arm, when there is a target: the target's plate first;
//   * the focus arm, when there is a validated focus: the focus first;
//   * depth: lower `depth_z_` first -- the client's own ordering, which the
//     pass is preserving rather than inventing.
//
// The focus is validated before the sort, exactly as `sort` does it: an entry
// whose plate is not the focus, or whose friendly bit the raise filter
// excludes, clears the focus for this pass.  Upstream looks it up by
// plate id and checks the pointer; the live set is the same set, so the search
// is that lookup without the id round trip.
//
// `std::stable_sort` where upstream uses `std::ranges::sort`: equal depth
// is a tie upstream leaves unspecified, and a stable sort answers it with
// the stack order the vector is already in.  That is deterministic where the
// upstream is not, and it cannot disagree with it on a non-tie.
void SortForDraw(std::vector<Entry*>& entries, const MotionInputs& inputs,
                 const Derived& d) {
    const RaiseFilter raise = mouseoverRaise(d, inputs.in_combat);

    const void* focus = inputs.focus;
    if (focus != nullptr) {
        const Entry* found = nullptr;
        for (const Entry* e : entries) {
            if (e->plate == focus) {
                found = e;
                break;
            }
        }
        if (found == nullptr ||
            !raise.passes(found->hasState(Entry::State::eIsFriendly))) {
            focus = nullptr;
        }
    }
    const guid_t target_guid = inputs.target_guid;

    std::stable_sort(entries.begin(), entries.end(), [=](const Entry* a, const Entry* b) {
        const bool frozen_a = a->hasState(Entry::State::eIsFrozen) &&
                              raise.passes(a->hasState(Entry::State::eIsFriendly));
        const bool frozen_b = b->hasState(Entry::State::eIsFrozen) &&
                              raise.passes(b->hasState(Entry::State::eIsFriendly));
        if (frozen_a != frozen_b) {
            return frozen_a;
        }
        if (target_guid != 0) {
            const bool is_target_a = a->guid == target_guid;
            const bool is_target_b = b->guid == target_guid;
            if (is_target_a != is_target_b) {
                return is_target_a;
            }
        }
        if (focus != nullptr) {
            const bool is_focus_a = a->plate == focus;
            const bool is_focus_b = b->plate == focus;
            if (is_focus_a != is_focus_b) {
                return is_focus_a;
            }
        }
        return a->depthZ() < b->depthZ();
    });
}

// Upstream's `update()` opening walk, shared by the timer fallback and the
// replacement hook.  It visits every block of every chunk -- live, hidden, and
// never handed out -- and `IsConstructed` is what tells them apart.  It is the
// upstream's `CGNamePlateFrame::CDA.forEachBlock`, whose two halves are §23's
// chunk list and §21's `isConstructed`, in `nameplate_api.h`.
void TrackAll(const Targets& t) {
    nameplateapi::ForEachBlock(
        t.allocator, t.allocatorLayout,
        [&t](uint8_t* block) {
            if (IsConstructed(block, t)) {
                Track(block);
            }
        });
}

}  // namespace

// `EntryManager::update`, the motion half.  Every expression through `place`
// is upstream's, the draw order included; the client calls around them
// are `DrawFrames`, and the one value they read from the frame that this
// function does not -- `CLayoutFrame::scale_` -- is read there.  The sorts are
// in place because the next loop reads the same vector.
void UpdateMotion(std::vector<Entry*>& entries, const Settings& settings,
                  const MotionInputs& inputs) {
    if (entries.empty()) {
        return;
    }

    const Derived d = Derived::make(settings);
    const float scene_time = sceneDelta(inputs.scene_time);
    const float settle = perFrame(d.lower_settle, scene_time);
    // accum_x sums pulls across frames, rescaled so its steady state matches
    // the tuned rate at any fps.
    const float pull_scale = settle * (1.0f - d.lower_settle) /
                             (d.lower_settle * (1.0f - settle));

    const bool freeze_on = settings.freezeActive(inputs.in_combat);
    for (Entry* e : entries) {
        e->updateFreeze(freeze_on && e->plate == inputs.hover,
                        inputs.release_now, inputs.ms, settings.freeze_grace);
    }

    SortForStack(entries);

    for (Entry* e : entries) {
        e->freshState(settle, settings.pull_distance);
    }

    Stack(entries, settings, inputs.ms, scene_time, pull_scale);

    SortForDraw(entries, inputs, d);

    for (Entry* e : entries) {
        ResolvePairs(e, inputs.ms, scene_time);
        const bool raising = (e->commit_target.y - e->stack_offset.y) > 0.0f;
        MotionParams p;
        p.speed = Vec2f{settings.pull_speed,
                        raising ? settings.raise_speed : settings.lower_speed};
        p.gain = Vec2f{d.pull_gain, raising ? d.raise_gain : d.lower_gain};
        p.inertia = settings.inertia;
        p.delta = scene_time;
        p.max_offset = Vec2f{settings.pull_distance, settings.raise_distance};
        p.ceil = Vec2f{settings.clamp_h_offset, settings.clamp_v_offset};
        p.all_edges = settings.clampAllEdges();
        // Upstream reads the *frame's* owner guid here, not `e->guid`:
        // `flushAdded` assigns the entry's copy after this pass, so during a
        // re-bind the two name different units.  `NamePlateManager.cpp:150-152`
        // says so in upstream's own comment.
        p.clamp = e->hasState(Entry::State::eShouldClamp) &&
                  settings.clampFilterPasses(
                      OwnerGuidOf(e->plate, nameplateapi::Get()),
                      inputs.target_guid, inputs.in_combat);
        e->updVis(p);
        e->setState(Entry::State::eIsFresh, false);
        e->place(settings.freeze_time, scene_time);
    }
}

// The client half: upstream's four calls per entry and the level counter.
// Every expression is `NamePlateManager.cpp:155-159`'s.  `place` ran in
// `UpdateMotion` and left its answer in `drawn`; the division by the frame's
// `scale_` is upstream's and happens here because it is part of the call
// sequence rather than of the motion.
//
// The three callees take different `this` pointers, and upstream's
// compiler made the conversions implicitly.  `SetPoint` is `CLayoutFrame`'s,
// a secondary base at `subobjectOffset`, so both the plate and the relative
// frame reach it through that subobject.  `SetFrameDepth`/`SetFrameLevel` are
// `CSimpleFrame`'s and take the frame object itself (the primary base at
// offset 0).  Passing the frame object to `SetPoint` is not a near miss: its
// `m_framePoints[1]` read lands in `CScriptObject`, `m_name`'s RCString vtable
// stands in for the `CFramePoint`, and the detach walk follows the deleting
// destructor's address out of `.text` -- the build-13 crash.
//
// The world frame's own depth is `subobjectOffset + Geometry::layoutDepth`
// (frame_api.h's note): upstream subtracts `wf->depth_`, and the x64
// reposition's `subss` reads that same subobject field off the world frame.
void DrawFrames(const std::vector<Entry*>& entries, void* world_frame) {
    if (!frameapi::Ready() || world_frame == nullptr) {
        return;
    }
    const frameapi::Targets& t = frameapi::Get();
    if (t.setPoint == nullptr || t.setFrameDepth == nullptr ||
        t.setFrameLevel == nullptr) {
        return;
    }

    const auto set_point = reinterpret_cast<frameapi::SetPointFn>(t.setPoint);
    const auto set_depth = reinterpret_cast<frameapi::SetFrameDepthFn>(t.setFrameDepth);
    const auto set_level = reinterpret_cast<frameapi::SetFrameLevelFn>(t.setFrameLevel);

    uint8_t* const world_layout =
        static_cast<uint8_t*>(world_frame) + t.subobjectOffset;
    float world_depth = 0.0f;
    std::memcpy(&world_depth, world_layout + t.geometry.layoutDepth,
                sizeof world_depth);

    uint32_t level = static_cast<uint32_t>(entries.size()) * 10;
    for (const Entry* e : entries) {
        const Vec2f vis = e->drawn / e->layoutScale();
        uint8_t* const layout =
            static_cast<uint8_t*>(e->plate) + t.subobjectOffset;
        set_point(layout, frameapi::kPointTop, world_layout,
                  frameapi::kPointBottomleft, vis.x, vis.y, true);
        set_depth(e->plate, e->depthZ() - world_depth, true);
        set_level(e->plate, static_cast<int32_t>(level), 1);
        level -= 10;  // addons buffer
    }
}

// `EntryManager::update`, whole.  The walk and `flushRemoved` open it; the
// empty-set return is upstream's `clearPending` + `resizePending`; the
// inputs enter `UpdateMotion`; `DrawFrames` is the client calls inside the
// upstream's loop; and the tail is upstream's dirty bit, resize request,
// `flushAdded` and pending clear, in that order.
//
// The substitutions are the header's: `GetTickCount64` for
// `os::getAsyncTimeMs` (the caller owns the clock).  The target is the client's
// own `m_lockedTarget` cell, read live through §40's derivation -- the same
// static upstream's `object_mgr::getTargetGuid()` reads, no token parser
// and no per-frame unit lookup.  The combat answer is the
// upstream's `game_ui::inCombatLockdown()`, through §43's binding; the focus
// is `CGNamePlateFrame::focus` read out of the client's cell, through §44's.
void Update(void* world_frame, uint64_t ms) {
    if (g_tokens.empty() || !nameplateapi::Ready() || !frameapi::Ready() ||
        !worldapi::Ready() || world_frame == nullptr) {
        return;
    }
    const Targets& t = nameplateapi::Get();
    if (t.allocator == nullptr) {
        return;
    }

    TrackAll(t);
    FlushRemoved();

    // Upstream's mouse block (`NamePlateManager.cpp:98-109`), before the
    // empty-set return: the latch is advanced every frame whether or not any
    // plate is live, and a drag ends the focus outright.  `mouseInput` is the
    // upstream's, with the control read through §48's `mouse_api`; `ClearFocus`
    // performs upstream's `onFocusLost` and zero.
    const MouseInput input = MouseInputNow(ms);
    const HoverExchange hover = ExchangeHover(g_hoverState, input);
    if (input == MouseInput::eDragging) {
        focusapi::ClearFocus();
    }

    if (g_entries.empty()) {
        g_pending.fill(0);
        const frameapi::Targets& f = frameapi::Get();
        if (f.resizePending != nullptr) {
            reinterpret_cast<frameapi::ResizePendingFn>(f.resizePending)();
        }
        return;
    }

    MotionInputs inputs;
    inputs.ms = ms;
    inputs.scene_time = worldapi::SceneTimeOf(worldapi::Get(), world_frame);
    inputs.target_guid = nameplateapi::TargetGuid();
    inputs.in_combat = combata::InCombatLockdown();
    inputs.focus = focusapi::Focus();
    inputs.hover = hover.hover;
    inputs.release_now = hover.release_now;

    const Settings settings = Settings::make();
    UpdateMotion(g_entries, settings, inputs);
    DrawFrames(g_entries, world_frame);

    // Clearing this stops further calls until any plate's raw ndc changes; the
    // hook's install NOPs the client's own clear, so what is set here is what
    // keeps the next frame's gate open.
    worldapi::MarkDirtyOn(worldapi::Get(), world_frame);

    const frameapi::Targets& f = frameapi::Get();
    if (f.resizePending != nullptr) {
        reinterpret_cast<frameapi::ResizePendingFn>(f.resizePending)();
    }
    FlushAdded();
    g_pending.fill(0);
}

void Init(size_t count) {
    if (g_initialized) {
        return;
    }
    g_initialized = true;

    g_tokens.reserve(count);
    for (size_t i = 1; i <= count; ++i) {
        g_tokens.push_back("nameplate" + std::to_string(i));
    }
    g_by_id.reserve(count);
    // Upstream's `pairs_mgr_.init(count)`, between the two reserves.
    // One `PairState` per unordered pair of ids: `count * (count - 1) / 2`.
    g_pairs.init(count);
    g_entries.reserve(count);
}

void Clear() {
    // Upstream's `clearAll` starts here, with `pairs_mgr_.wipe()`.
    g_pairs.wipe();
    g_by_id.clear();
    g_entries.clear();
    g_pending.fill(0);
    // `hover_ = last_hover_ = nullptr; press_ms_ = 0;`, upstream's next
    // two lines.  `g_tokens` survives, which is upstream's `clearAll` too:
    // the names are a function of the index and are rebuilt by nothing.
    g_hoverState = HoverState{};
}

void ObserveState(const void* state) {
    if (state == nullptr || state == g_sessionState) {
        return;
    }
    g_sessionState = state;
    // The first state is a boundary by itself: at install the registry is
    // empty, and if anything ever adopted a plate before the first claim this
    // is the moment that stops being trusted.  Every later change of state is
    // the client's own session boundary -- see the header for why the pointer
    // is the proof.
    Clear();
}

void Refresh() {
    if (g_tokens.empty() || !nameplateapi::Ready()) {
        return;
    }
    const Targets& t = nameplateapi::Get();
    if (t.allocator == nullptr) {
        return;
    }

    // Upstream's `update()` opens with this walk and closes with
    // `flushRemoved` and `flushAdded`; everything between them there is the
    // motion.  The motion exists now -- `UpdateMotion` above, driven by
    // `Update` -- but this function does not call it: it is the fallback for a
    // client where the replacement hook could not be installed, and running
    // the motion from this timer as well would advance every entry while the
    // client is still placing the frames with its own pass.  With the hook in,
    // `InstallNamePlates` does not subscribe this function at all.
    TrackAll(t);

    FlushRemoved();
    FlushAdded();
    g_pending.fill(0);
}

size_t TotalSize() { return g_by_id.size(); }

guid_t TokenGuid(size_t index) {
    if (index >= g_by_id.size()) {
        return 0;
    }
    return g_by_id[index].guid;
}

int TokenIdOf(guid_t guid) {
    if (guid == 0) {
        return -1;
    }
    for (size_t i = 0; i < g_by_id.size(); ++i) {
        if (g_by_id[i].guid == guid) {
            return static_cast<int>(i);
        }
    }
    return -1;
}

const char* Token(size_t index) {
    return TokenAt(static_cast<int>(index));
}

const char* TokenOf(guid_t guid) { return TokenAt(TokenIdOf(guid)); }

void* PlateOf(guid_t guid) {
    const Entry* entry = EntryAt(TokenIdOf(guid));
    return entry != nullptr ? entry->plate : nullptr;
}

const std::vector<Entry*>& Entries() { return g_entries; }

bool ConsumeToken(const char** text, guid_t* out_guid) {
    constexpr char kPrefix[] = "nameplate";
    constexpr size_t kPrefixLength = sizeof(kPrefix) - 1;

    if (text == nullptr || *text == nullptr || out_guid == nullptr ||
        std::strncmp(*text, kPrefix, kPrefixLength) != 0) {
        return false;
    }

    // Upstream hands the rest of the string to the client's own unsigned
    // parser (`storm::str::toUnsignedPtr`, a `uint32_t(const char**)` at
    // `0x0076F190` in the 32-bit client, which is the same call the client's
    // token parser uses for `party<N>`) and takes whatever it returns; the plugin
    // reads decimal digits itself.  The two agree on every string this prefix
    // can produce -- `"nameplate"` followed by digits -- and differ only for a
    // malformed token like `"nameplate0x3"`, which no name in `g_tokens` is.
    //
    // Consuming the digits, and not just reading them, is what makes this the
    // parser-shaped entry: the client's trailing-token pass starts wherever
    // this leaves the pointer, exactly as it does after a matched name.
    const char* at = *text + kPrefixLength;
    uint64_t n = 0;
    for (; *at >= '0' && *at <= '9'; ++at) {
        n = n * 10 + static_cast<uint64_t>(*at - '0');
    }
    *text = at;
    *out_guid = n > 0 ? TokenGuid(static_cast<size_t>(n - 1)) : 0;
    return true;
}

bool ResolveToken(const char* text, guid_t* out_guid) {
    return ConsumeToken(&text, out_guid);
}

// `TokenRegistry::fillTokens`'s store, with the one token this registry owns.
// Upstream's loop breaks before the store when `*size >= 8`; here the
// capacity is the caller's because it is `s_tokenIDs[8]`'s measured length and
// `token_ids_api.h` owns that number.  Everything after the guard is the
// upstream's four lines: the string, its 31-byte truncation against the
// client's buffer, the NUL, and the count's increment.
bool AppendToken(char** tokens, int32_t* count, const char* token,
                 size_t capacity, size_t buffer_size) {
    if (tokens == nullptr || count == nullptr || token == nullptr ||
        buffer_size == 0) {
        return false;
    }
    const int32_t size = *count;
    if (size < 0 || static_cast<size_t>(size) >= capacity) {
        return false;
    }
    char* const buffer = tokens[size];
    if (buffer == nullptr) {
        return false;
    }
    size_t length = std::strlen(token);
    if (length > buffer_size - 1) {
        length = buffer_size - 1;
    }
    std::memcpy(buffer, token, length);
    buffer[length] = '\0';
    *count = size + 1;
    return true;
}

}  // namespace nameplates
