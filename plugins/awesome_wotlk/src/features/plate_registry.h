// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// The live-plate registry -- upstream's `name_plates::EntryManager`
// (`NamePlateManager.h:29`), which is what the four `C_NamePlate` getters and
// the three `NAME_PLATE_*` events are actually about.
//
// §19 through §23 read the *nouns* out of the client's image: the class, the
// pool it is allocated from, the frame's members, the flag that says a frame is
// showing.  None of them is a verb, and rows 12-15 are verbs -- `GetNamePlates`
// answers with a live set, `GetNamePlateTokenByGUID` with the token of a unit
// that is on screen *right now*.  Something has to walk the pool, decide which
// frames are live, remember which unit each belongs to and hand each one a
// stable name.  That is this file, and upstream's name for it is the
// entry manager.
//
// **What it is, in one line:** `by_id_` indexed by a plate's own id, `entries_`
// the live subset of it in the order the plates came up, `tokens_` the names,
// and a pool walk that keeps the three in step.  Everything else in the
// upstream's `EntryManager` -- the stacking engine, the clamping, the pairs
// table, the mouse picking, the freeze -- is machinery over that, and none of
// it is reachable from a getter: `MotionParams` and the `PairsManager` are what
// upstream's *own* motion code reads.  This plugin translates the registry
// and the four `:<plate>` methods that rows 36-39 hang on every frame, and the
// parts of the machinery that are reachable today: the two decisions
// (`updateStacking`, `updateReaction`, `updateClamping`), the pairs table with
// its commit/seed/resolve operations, the two CVar refreshes over the live set,
// the stack, and the manager pass (`UpdateMotion`) that runs the writers in
// `EntryManager::update`'s order.  The entry those two read is upstream's
// `Entry`; its motion state and geometry readers live in `plate_motion.h`.
// The install landed with §39: `features/nameplate.cpp` replaces
// `CGWorldFrame::updateNamePlatePositions` with `Update`, which calls the
// manager, hands `place`'s answer to `setPoint`, and keeps the client's dirty
// gate open.  §40 added the second replacement, the alpha hook: the client's
// two-instruction decision is swapped for a stub that calls `DecideAlpha`, and
// that decision is the only consumer of `_pad[0]`.  §41 added the third: the
// client's own `CGUnit_C::UpdateReaction` is detoured, and when it returns the
// registry re-reads the reaction bit of exactly the entries the change touched
// -- upstream's `EntryManager::onReactionChanged`.  §48 added the mouse
// paths: `IsUnderCursor`, `PickPlate`, `HoverPlate`, `SetHover`,
// `ExchangeHover` and `MouseInputNow` translate upstream's group, `Update`
// runs its mouse block before the empty-set return, and the fourth replacement
// in `features/nameplate.cpp` is the setter hook that drives them.
//
// What that deliberately leaves out, and where each thing is accounted for:
//
//   * **The stacking and occlusion *engine*.**  The state word and the two
//     bytes upstream borrows from the client's padding are here, and
//     `Set/GetOcclusionEnabled` and `Set/GetStackingEnabled` read and write
//     them -- that surface is rows 36-39 and is faithful.  The *decision* above
//     the motion is now faithful too: 6d-2 added `updateReaction` (the
//     `eIsFriendly` bit, from the client's own two reaction predicates) and
//     replaced `updateStacking`'s stand-in with upstream's decision over
//     `nameplateStacking`.  The occlusion byte has its consumer now: §40's alpha
//     hook replaces the client's own decision and `DecideAlpha` reads `_pad[0]`.
//     The reaction fan-out has its hook too: §41 detours the client's
//     `UpdateReaction` and calls `OnReactionChanged`, which re-runs the
//     reaction and stacking decisions over the entries that changed.
//     (`_pad[1]` is not on that path: it is the alpha decision's freshness
//     gate, set at adoption and cleared by the decision that reads it.)
//     The pass itself is installed now: `Update` calls `UpdateMotion` from the
//     client's own per-frame gate.  Everything between the decision and the
//     client call is here: `Stack` consumes `eShouldStack`, and `UpdateMotion`
//     consumes `eShouldClamp` in assembling `MotionParams`.  §27 records the
//     boundary, §31 the data model, §35 the pairs table and the clamp decision,
//     §37 the stack, §38 the manager pass, §39 the replacement pass with its
//     hook, §40 the alpha decision with its and §41 the reaction fan-out with
//     its.
//   * **The constructor hook.**  Upstream detours the frame's constructor
//     to stamp a fresh frame with the id `-1` and install the four methods on
//     its Lua table.  The plugin does not detour the constructor (see `InitEntry`
//     in the .cpp for what replaces the stamp and why it is exact), and it
//     installs the four methods at adoption in `OnPlateCreated` instead -- the
//     same point in the frame's life, and the first moment its Lua table can
//     be reached.
//
// The three events are upstream's strings, spelled as it spells them
// (`NamePlateManager.h:22`), and they are *registered* by `nameplate.cpp` --
// `extensions::console::EventRegistry::add` is what puts a name in front of the
// client, and a name that is never added cannot be fired.
#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "client/client_api.h"
#include "client/mouse_api.h"
#include "client/rank_api.h"
#include "features/nameplate_settings.h"
#include "features/plate_motion.h"

namespace nameplates {

// `NamePlateManager.h:22`.  The client has no events of these names of its own
// -- they are upstream's, and what they are for is the addon side of it.
inline constexpr const char* kEventCreated = "NAME_PLATE_CREATED";
inline constexpr const char* kEventUnitAdded = "NAME_PLATE_UNIT_ADDED";
inline constexpr const char* kEventUnitRemoved = "NAME_PLATE_UNIT_REMOVED";

// `kMaxPlates` is upstream's ceiling on this bookkeeping and lives in
// `plate_motion.h`, beside the entry's collision table -- the other fixed-size
// container that depends on it.  `tokens_` is built up to it and `pending_` is
// a bitset with exactly that many bits.
//
// The stacking CVar and the enum behind it (`NamePlateSettings.h:21`) moved to
// `nameplate_settings.h` when that module landed: `nameplateStacking`'s meaning
// is the settings layer's, and `updateStacking` is one reader of it rather than
// its owner.

// `Entry` itself is `plate_motion.h`'s: upstream's `NamePlateEntry.h` is
// the entry's header and `NamePlateManager.h` is this file's, and the split
// between the two is now upstream's too.  What matters here is that an
// entry is a value in `by_id_`, that `g_entries` holds pointers into that
// vector, and that neither the registry nor the four methods copy one.

// Build the token table.  Upstream calls this once, at install, with
// `kMaxPlates`; a second call is a no-op rather than an error, because the
// plugin's install can run more than once (a Lua state is rebuilt, an install
// that failed at first registration is retried by the next one).
void Init(size_t count);

// Forget every plate.  Upstream's `clearAll`, which it wires to the
// client's own two UI-session wipes -- `wipeActive` and `wipeCDA`, the
// functions that destroy every plate frame and every chunk of the pool.  The
// port hooks neither; `ObserveState` is how the same moment reaches here, and
// `OnLeave` is the world-leaving half of it.
void Clear();

// The session boundary, and the plugin's replacement for the two wipe hooks.
//
// Upstream clears from its hooks because its client deletes the frames
// right after `wipeActive` -- "plates live for one ui session, CSimpleTop
// deletes them right after wipeActive clears us" -- and a registry that
// outlived them would hand out tokens for freed memory.  The plugin sees no such
// hook.  What it does see is the Lua state: the client destroys its script
// state at the start of every UI session and creates a new one, the bridge
// already proves the replacement by pointer (`bridge_on_register`), and every
// claim into the new state runs the openers, `OpenNamePlates` included.  So
// that is the boundary.
//
// Called with the state being claimed into.  The first non-null state is a
// boundary by itself; a state different from the last one seen clears the
// registry before any plate from the old session can be mistaken for one of
// the new session's; the same state does nothing, because a registration burst
// *inside* one session must not forget the plates it just adopted.  Null is
// ignored -- it is the caller reporting that there is no state to observe, not
// a session.  §25.4 has the measured pool and the argument in full.
void ObserveState(const void* state);

// One pass: walk the pool, adopt what is new, notice what is gone, and fire
// the events the pass produced.  Upstream's `update()`, minus everything
// between its `flushRemoved()` and its `flushAdded()`.
void Refresh();

// `EntryManager::refreshStacking()` (`NamePlateManager.h:91-95`): run the
// decision over every live entry.
//
// Upstream's body is one range-for over `entries_` and nothing else, and
// this is the `nameplateStacking` CVar's `on_change`: upstream wires it
// through `applyStackingMode`, which guards on the value having changed and
// then calls this.  The plugin's CVar registry fires `on_change` only on net
// movement itself (see `CVarRegistry::set`/`get`), so the guard is already
// the registry's and does not appear twice.
void RefreshStacking();

// `EntryManager::refreshClamping()` (`NamePlateManager.h:97-101`): run the
// clamp decision over every live entry.  This is the `nameplateClampMode`
// CVar's `on_change`, and upstream wires it the same way it wires
// `refreshStacking` -- through a composed callback that also marks the world
// dirty, which `RegisterSettings` installs when the module passes
// `SettingsHooks::clamp`.
void RefreshClamping();

// `EntryManager::onReactionChanged` (`NamePlateManager.cpp:168-176`): re-read
// the reaction bit of the entries a unit's reaction change touched.
//
// Upstream is called from its `updateReaction_hook` after the client's
// own body has run, and it fans out two ways.
//
//   * **The local player** changed: every live entry is re-read.  A player's
//     reaction is what every unit's `isFriendly` comparison is made against,
//     so one change can flip any plate on the screen.
//   * **Any other unit**: only the plate that unit is currently showing is
//     re-read -- `unit->nameplate_`, the slot §21 measured, then the plate id
//     in the frame's borrowed hole, then the entry at that id.  A unit with no
//     plate and a plate with no entry both do nothing; upstream's two
//     `if` statements have no else.
//
// The plugin adds one guard and one degradation, both of which upstream
// gets from its own bindings: the fan-out does nothing before
// `nameplateapi::Ready()`, and the player branch is only taken when
// `clientapi::GetPlayerGuid()` is bound.  An unbound player GUID answers zero,
// and a zero that matched a zero unit would otherwise fan out over every
// entry.
void OnReactionChanged(void* unit);

// --- what the four getters read --------------------------------------------

// `GetTotalSize()`: the number of ids ever handed out, which is the domain of
// every `nameplate<N>` token that can resolve.
size_t TotalSize();

// `getTokenGuid(index)`: the unit behind `nameplate{index + 1}`, or 0.
guid_t TokenGuid(size_t index);

// `getTokenId(guid)`: the index behind a unit's token, or -1.  This is what
// class O's `UnitTokenFromGUID` tail asks, and the reason the tail could not be
// written before this file existed.
int TokenIdOf(guid_t guid);

// `getToken(index)`: `"nameplate{index + 1}"`, or `"none"` for an index that is
// not a plate -- and `"none"` is upstream's answer *because the client
// takes it as a unit id of its own* (`NamePlateManager.h:60`).
//
// The pointer is the registry's, and stays valid until the next `Clear()`.
const char* Token(size_t index);

// `getToken(guid)`: the same by unit, which is what `GetNamePlateTokenByGUID`
// pushes.
const char* TokenOf(guid_t guid);

// `getPlate(guid)`: the frame, or null.  This is `GetNamePlateByGUID` and two
// thirds of `GetNamePlateForUnit`.
void* PlateOf(guid_t guid);

// The live plates in the order they came up: what `GetNamePlates` walks.
// Pointers into `by_id_`, which is upstream's `entries_` -- `Entry*`, not
// `Entry`, because a getter needs the frame and nothing here copies.
const std::vector<Entry*>& Entries();

// --- the frame's two borrowed bytes ------------------------------------------
//
// `CGNamePlateFrameExt` writes its plate id into the hole §21 measured and
// borrows the two bytes above it: `_pad[0]` is `isOpaque`/`setOpaque`, and
// `_pad[1]` is `isFresh`/`setFresh`.  The id's four-byte hole is followed by
// `padGap` padding, so the two bytes are `plateIdOffset + padGap` and the byte
// above it.
//
// The first byte is the occlusion flag: `SetOcclusionEnabled` writes it, and
// the alpha decision reads it (`plate->isOpaque()` gates the occlusion scale).
// The second is the first-frame gate: `NamePlateManager.cpp:340` sets it when a
// plate comes up, and the alpha hook is its only writer back to false -- the
// plugin's `Track` does the set at adoption, and `nameplate.cpp`'s alpha hook
// does the clear.  Reading or writing either before `nameplateapi::Ready()` is
// meaningless; the registry only adopts a plate after it is.
bool IsOpaque(void* plate);
bool IsFresh(void* plate);
void SetFresh(void* plate, bool fresh);

// --- the pairs table (`NamePlateManager.h:162-255`) --------------------------
//
// The `stack` pass's memory of which plates are currently pulled against each
// other.  A `PairState` per unordered pair of plate ids, in upstream's
// strict-lower-triangle layout, plus the three operations the pass runs over
// it: `commitPair` records an overlap (and grows a pair's hysteresis while the
// overlap persists), `seedPair` marks two entries as colliding and records the
// time, and `resolvePairs` expires the pairs an entry no longer collides with.
//
// `PairState` is upstream's struct member for member, including the
// `alignas(32)`: a pass walks a run of these per plate, and upstream lays
// them out to keep one pair in one cache line.  Its methods are translated
// expression for expression; the only change is `std::fill` in `wipe()` where
// upstream has `std::ranges::fill`, because the plugin builds as C++17
// (build.sh) and that ranges overload is C++20.
//
// **The table's lifetime follows the registry's**: `Init` sizes it for the
// whole id space, `Clear` wipes it at a session boundary, and an entry's
// `active_collisions` bitset is what makes `ResolvePairs` visit only the pairs
// that entry has actually been seeded into.  Upstream keeps the same
// three-way invariant (`init`, `clearAll` -> `wipe`, `set/InactiveCollision`).
struct alignas(32) PairState {
    uint64_t timestamp = 0;

    int hyst_steps = 0;
    float hyst_decay = 0.0f;
    float hysteresis = 1.0f;

    uint64_t proximate = 0;

    const Entry* e1 = nullptr;
    const Entry* e2 = nullptr;

    [[nodiscard]] bool isStale(uint64_t ms) const {
        return timestamp < ms;
    }

    [[nodiscard]] bool isApart(uint64_t ms) const {
        return proximate < ms;
    }

    void commit(uint64_t ms, float hyst) {
        if (hyst_decay > 0.0f && timestamp == 0) {
            hyst_steps++;
            hyst_decay = 1.0f;
        } else if (timestamp == 0) {
            hyst_decay = 1.0f;
        }
        timestamp = ms;
        hysteresis = hyst;
    }

    void cooldown(float delta) {
        if (e1 == nullptr || e2 == nullptr) {
            hyst_decay = 0.0f;
            hyst_steps = 0;
            return;
        }
        if (hyst_decay > 0.0f) {
            hyst_decay -= e1->getProximity(e2) * delta;
            if (hyst_decay <= 0.0f) {
                hyst_decay = 0.0f;
                hyst_steps = 0;
            }
        }
    }

    void seed(uint64_t ms, const Entry* first, const Entry* second) {
        proximate = ms;
        if (e1 == nullptr || e2 == nullptr) {
            e1 = first;
            e2 = second;
        }
    }

    void reset(bool full = false) {
        hysteresis = 1.0f;
        timestamp = 0;
        if (full) {
            proximate = 0;
            hyst_decay = 0.0f;
            hyst_steps = 0;
            e1 = nullptr;
            e2 = nullptr;
        }
    }
};

// Strict lower triangle, rows keyed by the larger id: pairs among the first k
// ids pack into the first k * (k - 1) / 2 slots.  `id1 != id2`.
class PairsManager {
public:
    void init(size_t count) { pairs_.assign(count * (count - 1) / 2, PairState{}); }

    void wipe() { std::fill(pairs_.begin(), pairs_.end(), PairState{}); }

    PairState* get(int id1, int id2) {
        const auto lo = static_cast<size_t>(std::min(id1, id2));
        const auto hi = static_cast<size_t>(std::max(id1, id2));
        return &pairs_[hi * (hi - 1) / 2 + lo];
    }

private:
    std::vector<PairState> pairs_{};
};

// `EntryManager::getPair(e1, e2)`: the slot for two entries' plate ids.  The id
// is the frame's, not a copy on the entry: a plate re-bound to another unit
// keeps its id, and the pair table is keyed on what the pass will read.
PairState* PairOf(const Entry* e1, const Entry* e2);

// `EntryManager::commitPair` (`NamePlateManager.cpp:179-189`).  Still
// overlapping: the pair's hysteresis grows with its `hyst_steps`, capped at
// +0.75 over the 1.25 base.  Apart: it decays from the previous value by
// `proximity * 0.05 * delta * hysteresis_decay`, floored at 1.
//
// `hysteresis_decay` is `kSettings->hysteresis_decay` in upstream.  Here
// it is the caller's snapshot value for the reason `nameplate_settings.h`
// states: this plugin's `get<T>` parses the registry's text on every call, and
// `commitPair` sits in the stack's inner loop -- the pass takes one `make()`
// per frame and hands the number down, which is also what upstream's
// `const float&` member is holding.
void CommitPair(const Entry* e1, const Entry* e2, uint64_t ms, float delta,
                float by, float bx, float hysteresis_decay);

// `EntryManager::seedPair` (`NamePlateManager.cpp:191-197`): record that the
// two entries were considered this pass, and set each one's collision bit for
// the other so `ResolvePairs` can find the pair later.
void SeedPair(Entry* e1, Entry* e2, uint64_t ms);

// `EntryManager::resolvePairs` (`NamePlateManager.cpp:199-216`): walk the
// entry's collision bitset and expire what it names.  A pair whose timestamp
// is older than `ms` is reset (`apart` decides whether the reset is full), and
// a pair whose `proximate` is older than `ms` loses its bit.  The walk is
// bounded by the number of ids the registry has handed out, exactly as the
// upstream bounds it by `getTotalSize()`.
void ResolvePairs(Entry* e, uint64_t ms, float delta);

// `EntryManager::stack` (`NamePlateManager.cpp:358-415`), in full.
//
// Upstream's method walks its own `entries_`; this is the same walk over
// the live set `Entries()` answers, in the same order, with the settings
// snapshot passed in for the reason `CommitPair`'s note gives: `Settings::make`
// is the per-frame snapshot, and holding a reference to it is what the
// upstream's `kSettings` is doing.  `scene_time` is the scene delta
// `commitPair` decays its apart arm by, and `pull_scale` the sideways pull's
// per-frame gain -- both are the caller's, as they are the manager's.
//
// The two skips at the top of each loop are upstream's and not
// optimizations: a fresh plate must not collide (a UNIT_ADDED callback may
// still turn its stacking off), and a transparent plate is not on screen even
// if its state bit says it is.  `freed` starts false only when `stacking` is
// negative -- `stackingMode()` takes the absolute value, so `-n` and `+n` are
// the same mode, and the sign only decides whether the push-resolution latch
// below runs.
void Stack(const std::vector<Entry*>& entries, const Settings& settings,
           uint64_t ms, float scene_time, float pull_scale);

// --- the mouse paths (`NamePlateManager.h:103-157`) --------------------------
//
// §48's group, translated from upstream: the hit test each plate answers
// (`isUnderCursor`), the two walks that pick a plate under the cursor
// (`pickPlate`, `hoverPlate`), the pin the next pass consumes (`setHover`), and
// the client input the pass begins with (`mouseInput`).
//
// **The settings snapshot.**  Upstream's `isUnderCursor` reads `*kSettings`
// directly, because its `Settings` is a live set of CVar references.  This
// plugin's is a snapshot (see `nameplate_settings.h`), so every entry point here
// takes the snapshot its caller already made.  The callers are the focus setter
// hook, which makes one `Settings::make()` per invocation, and `Update`, which
// makes one per frame -- upstream reads the same values either way, and
// the rule that nobody stores a snapshot is kept.
//
// **The order of the walks.**  `PickPlate` and `HoverPlate` walk `entries` in
// the order the vector is in and must not re-sort it: `UpdateMotion` leaves
// `g_entries` in the last draw order (topmost first), and both walks depend on
// that -- the raise loop wants the topmost frozen plate, `HoverPlate` wants the
// topmost plate under the cursor.  A caller between the motion pass and the
// next `UpdateMotion` sees the order upstream's `entries_` has.

// `NamePlateManager.h:103-132`'s `ClickLogic`: which plates a click passes
// through.  It is a runtime value here rather than upstream's template
// parameter; the three arms are the same expressions.
enum class ClickLogic : uint8_t {
    eNone = 0,       // the topmost plate under the cursor wins
    eThruEnemy = 1,  // a friendly plate wins regardless of what is above it
    eThruFriend = 2, // an enemy plate wins regardless of what is above it
};

// `NamePlateManager.cpp:345-356`'s `MouseInput`, the latch's three answers.
enum class MouseInput : uint8_t {
    eIdle = 0,         // no mouse control held; the latch is cleared
    eClickPending = 1, // a control is held and has not moved far or long
    eDragging = 2,     // the control is a camera drag, or held past the drag test
};

// `isUnderCursor` (`NamePlateManager.h:150-157`): the valid-rect guard, the
// friendly/enemy hitbox from the settings, and the frame's own
// `isAtTargetPosPerc`.  `pos` is upstream's `Vec3f*`; only `pos[0]` and
// `pos[1]` are read.  `On` reads the caller's settings snapshot; the wrapper
// makes one, and is upstream's own signature.
//
// The guard is upstream's and is kept in front of the frame call even
// though `frameapi::IsAtTargetPosPercOn` performs it again: upstream's
// `isUnderCursor` tests the frame's `FLAG_VALID_RECT` itself, and the client's
// `isAtTargetPos` wrapper tests it a second time.  The double test is what the
// two clients actually do.
bool IsUnderCursorOn(const Settings& settings, const Entry* e, const float* pos);
bool IsUnderCursor(const Entry* e, const float* pos);

// `EntryManager::pickPlate` (`NamePlateManager.h:103-132`), in full.
//
// The raise-filter pass runs first and only when `mouseoverRaise` enables an
// arm: a frozen plate the filter passes keeps the cursor even when it is not
// the topmost, and the locked target's plate is skipped -- the engine never
// focuses the target.  Then the mode walk: a plate the mode lets through wins
// immediately, and `prio` remembers the first plate the mode did *not* let
// through, which is upstream's fallback.  `target_guid` is
// `object_mgr::getTargetGuid()`'s value; the comparison is against the
// *frame's* owner guid, not `Entry::guid` (they differ during a re-bind).
//
// Answers the frame or null.  `in_combat` is `game_ui::inCombatLockdown()`,
// which selects `mouseoverRaise`'s combat arm.
void* PickPlate(const std::vector<Entry*>& entries, const Settings& settings,
                guid_t target_guid, bool in_combat, const float* pos,
                ClickLogic mode);

// `EntryManager::hoverPlate` (`NamePlateManager.h:136-143`): the plate to pin.
// The focus wins if it is in the live set; otherwise the target's plate, if the
// target has one and the cursor is over it.  `focus` is the frame the picker
// just chose, or null.
void* HoverPlate(const std::vector<Entry*>& entries, const Settings& settings,
                 guid_t target_guid, const void* focus, const float* pos);

// `setHover` (`NamePlateManager.h:146`): arm the pin the next `Update`
// consumes.
void SetHover(const void* plate);

// Upstream's three mouse members (`hover_`, `last_hover_`, `press_ms_`),
// in one struct so `Clear` and the host can zero them together.  `press_ms` is
// the latch `mouseInput` keeps: zero means "this press started on a later
// frame".
struct HoverState {
    const void* hover = nullptr;
    const void* last_hover = nullptr;
    uint64_t press_ms = 0;
};

// What one pass reads out of the exchange.
struct HoverExchange {
    const void* hover = nullptr;  // the pin this pass acts on
    bool release_now = false;     // a drag, or another plate, ended it outright
};

// The four lines at `NamePlateManager.cpp:100-104`, as one function:
//
//     hover = std::exchange(hover_, nullptr);
//     if (hover == nullptr && input == eClickPending) { hover = last_hover_; }
//     last_hover_ = hover;
//     release_now = hover != nullptr || input == eDragging;
//
// `state` is mutated in place.  A pure function of its two arguments besides
// the mutation, which is what makes the latch host-testable.
HoverExchange ExchangeHover(HoverState& state, MouseInput input);

// `EntryManager::mouseInput` (`NamePlateManager.cpp:345-356`), translated
// against `mouseapi`'s derived offsets.  `On` takes the latch and the control
// so a host can drive it with fabricated memory; the wrapper uses the
// registry's own latch and the client's singleton.
//
// The control's null arm is upstream's: a null control reads zero flags,
// which is `eIdle` and clears the latch.  A non-null control with no busy bit
// does the same.  `held_ms` is `ms - press_ms_`, cast exactly as upstream
// casts it.
MouseInput MouseInputNowOn(uint64_t& press_ms, const mouseapi::Targets& targets,
                           const void* control, uint64_t ms);
MouseInput MouseInputNow(uint64_t ms);

// --- the manager pass --------------------------------------------------------

// `EntryManager::update()` (`NamePlateManager.cpp:90-167`) without the client
// calls: `updateFreeze`, the stack order, `freshState`, `Stack`, the *draw*
// order, and then `ResolvePairs`, the `MotionParams` assembly, `updVis`, the
// clearing of `eIsFresh` and `place`, in upstream's order.  What the
// upstream does around them -- `mouseInput`, the focus exchange, `setPoint`/
// `setFrameDepth`/`setFrameLevel`, the division by the frame's `scale_`, the
// per-pass `render_dirty_flags_ |= 1` and `resizePending` -- is `DrawFrames`
// and `Update` below, and every value those pieces would have answered enters
// here as `MotionInputs`.
//
// `entries` is sorted in place, twice: the stack order first, then the draw
// order upstream takes after `Stack`.  Both survive into the next pass --
// `Update` hands the draw order's frame levels out in the same sequence -- so
// a copy here would change which plate is drawn last.
struct MotionInputs {
    // Upstream's `ms`, `os::getAsyncTimeMs{}()` -- the clock the freeze's
    // grace period and every pair timestamp are measured on.  The plugin has no
    // binding for that function; `Update` takes the clock as an argument and
    // the hook supplies `GetTickCount64()`.
    uint64_t ms = 0;

    // `CGWorldFrame::scene_time_`, as `worldapi::SceneTime()` reads it, and
    // *before* the clamp: `update` computes `sceneDelta(wf)` itself, so the
    // pass does here what the manager does there.
    float scene_time = 0.0f;

    // The frame the cursor is pinning this pass -- upstream's `hover`
    // after the `eClickPending` exchange -- or null.
    const void* hover = nullptr;

    // A camera drag or another plate under the cursor ended the pin outright;
    // the grace period does not apply.
    bool release_now = false;

    // `CGNamePlateFrame::focus` for the draw order's focus arm, after the
    // upstream's validation: a focus that is not one of the live entries, or
    // whose raise filter excludes it, is dropped by the sort itself.  Filled
    // by `Update` from `focusapi::Focus()` -- the client's cell, §44's binding
    // -- and null on a release the module could not bind.
    const void* focus = nullptr;

    // `object_mgr::getTargetGuid()` and `game_ui::inCombatLockdown()`: the two
    // inputs of `Settings::clampFilterPasses` and the draw order's target arm,
    // and the combat answer the three settings decisions take.  The first is
    // the client's `CGGameUI::m_lockedTarget` cell, read live through §40's
    // derivation (`nameplateapi::TargetGuid()`, §45); the second is
    // `combata::InCombatLockdown` (§43).  Zero and false are upstream's
    // answers with no target and out of combat.
    guid_t target_guid = 0;
    bool in_combat = false;
};

// One pass over the live set.  Returns immediately when there is none --
// `entries_.empty()` is checked before the settings are even read in the
// upstream, and `Refresh` is what clears the pending word in that case.
//
// Called from `Update`, which is what the replacement hook installs.  The host
// drives it directly for the staging checks.
void UpdateMotion(std::vector<Entry*>& entries, const Settings& settings,
                  const MotionInputs& inputs);

// The client half of the replacement pass: the loop at `NamePlateManager.cpp:
// 155-159`, in upstream's order and with its expressions.
//
//     vis = e->place(...) / e->ptr->CLayoutFrame::scale_;
//     e->ptr->setPoint(eAnchorTop, wf, eAnchorBottomleft, vis.x, vis.y, true);
//     e->ptr->setFrameDepth(e->ptr->depth_z_ - wf->depth_, 1);
//     e->ptr->setFrameLevel(level, 1);
//     level -= 10;
//
// `place` has already run inside `UpdateMotion` and stored its answer in
// `Entry::drawn`, which is why this is a separate loop over the same vector:
// upstream interleaves the two, but nothing between its `place` and the
// calls reads another entry, so the order the client sees is identical.
//
// `world_frame` is upstream's `wf`; its layout depth is read at
// `subobjectOffset + geometry.layoutDepth` (frame_api.h).  Gated on
// `frameapi::Ready()` and a non-null world frame; each entry's own plate is
// its own, and `UpdateMotion` is what a null one would have crashed on first.
void DrawFrames(const std::vector<Entry*>& entries, void* world_frame);

// `EntryManager::update(wf)`, whole: the pool walk, `flushRemoved`, the mouse
// block (`mouseInput`, the hover exchange and the drag's focus clear), the
// empty-set early return (`clearPending` + `resizePending`), `Settings::make`
// and `UpdateMotion`, then `DrawFrames`, the per-pass dirty bit,
// `resizePending`, `flushAdded` and `clearPending`.
//
// `ms` is upstream's `os::getAsyncTimeMs{}()`; the caller supplies it so
// that the pass has one clock for the freeze, the pairs and the host.  The
// target GUID is `nameplateapi::TargetGuid()` -- the client's own
// `m_lockedTarget` cell, read live (§40/§45), which is upstream's
// `object_mgr::getTargetGuid()` without a per-frame unit lookup.  `in_combat` is
// `combata::InCombatLockdown`, upstream's `game_ui::inCombatLockdown()`
// over the bound `CSimpleTop` singleton (§43); the settings still take a bool
// so the header stays free of the client binding.
//
// The hook in `features/nameplate.cpp` installs this on the reposition and
// clears the client's own dirty-bit clear, which is what keeps the pass running
// every frame; this function therefore does not call the client's original.
void Update(void* world_frame, uint64_t ms);

// --- the one token that is not the client's --------------------------------

// Upstream's `TokenRegistry::resolveGuid`, in the form the client's own
// parser needs.  `text` points at that parser's token pointer; on a match the
// prefix and its digits are consumed from it the way a matched name is
// consumed, so the caller continues at the `-target`/`-pet` suffix or at the
// end of the string.  Answers true for any string that begins with
// `nameplate`, having consumed the prefix, and writes the guid the index
// names -- zero for an index no plate holds, upstream's
// `n > 0 ? getter(n - 1) : 0`.
//
// `features/nameplate.cpp` installs this at the entry of the client's name
// resolver (`Script_GetGUIDFromString`, §59), which is where upstream's
// trampoline sits inside `getGuidFromUnitId`: the client's keyword table is
// tried first, this consumes what reaches the fallback, and the parser's own
// trailing-token pass runs on whatever pointer is left.  A string this does
// not own leaves both the pointer and the guid untouched.
bool ConsumeToken(const char** text, guid_t* out_guid);

// The same resolution for a token the plugin already holds as a whole string.
// `GetNamePlateForUnit` asks here before it falls back to
// `clientapi::StringToGuid`; the parser hook above is the path every other
// unit consumer takes.  §25.3 records the deviation this closes.
bool ResolveToken(const char* text, guid_t* out_guid);

// Upstream's `TokenRegistry::fillTokens` (`Extensions.cpp:72-91`), for
// the one token this registry owns.  `Script_GetTokenIDsFromGUID` has just
// written `*count` stock tokens into the client's static `tokens` array; this
// appends `token` into `tokens[*count]` -- one of the client's own buffers,
// which `tokenidsapi::CheckIn` proved is `buffer_size` bytes before the hook
// installed -- truncates it at `buffer_size - 1` characters plus its NUL, and
// moves `*count` by one.  Upstream spells the truncation `std::min(size,
// 31)`, its `s_tokenBuffers`'s 32 bytes minus the terminator; the caller
// supplies the measured buffer size so the number stays the client module's.
//
// Answers false, having written nothing, when an argument is null, when
// `buffer_size` leaves no room for the NUL, when the list is already at
// `capacity` (the client's `s_tokenIDs[8]`, upstream's `if (*size >= 8)
// break`), when `*count` is negative, or when the slot's own pointer is null.
// A refusal leaves the client's list and count exactly as its body returned
// them.  `features/nameplate.cpp`'s detour passes `Token(id)` and the two
// constants `token_ids_api.h` measured; the host drives the same shape at
// smaller sizes, which is how the capacity, count and buffer bounds are
// checked without the client.
bool AppendToken(char** tokens, int32_t* count, const char* token,
                 size_t capacity, size_t buffer_size);

// ## The event path's own tally (§61)
//
// §60's append is one half of a path with two more halves nothing observes:
// the client has to read the list it was appended to, and an addon has to bind
// the token to the frame that draws the bar.  A live run where the append was
// correct and the addon never heard it looks exactly like a run where the hook
// was never called, which is why these tallies record each half separately.
// `features/nameplate.cpp`'s detour records the first two (`RecordTokenCall`
// for every entry, `RecordTokenHit` for a call `TokenIdOf` named a plate for);
// `FlushAdded` records the third (`ClassifyBinding` on the plate's own
// `UnitFrame.unit`).  The totals are written at `leaveWorld` and once early,
// as soon as enough events have gone by that a session killed by a crash still
// shows them -- two lines per write, bounded traces in between, and no CVar.
//
// Why `UnitFrame.unit` is the right cell: it is ElvUI's nameplate frame,
// created at `NAME_PLATE_CREATED` and stored on the client's plate frame
// (`Nameplates.lua:577`), and its `unit` is what `NP:OnEvent` compares an
// incoming event's unit against (`Nameplates.lua:635-640`).  `NP:RegisterEvents`
// returns before it registers any `UNIT_SPELLCAST_*` event until that field is
// set (`Nameplates.lua:642-662`), and the only stock path that sets it is
// `SetTargetFrame`, which writes `"target"` for the targeted plate
// (`Nameplates.lua:722-723`).  A `NAME_PLATE_UNIT_ADDED` that leaves the field
// holding anything else is therefore a cast bar that cannot draw, and `eBound`
// is the measurement "the event reached the addon and the addon claimed it",
// not merely "the event fired".
enum class BindingState {
    eBound,       // UnitFrame.unit holds the token the event carried
    eUnreadable,  // no Lua state, or the field tier is not up
    eNoFrame,     // the plate has no UnitFrame table
    eNoUnit,      // UnitFrame.unit is not a string
    eOtherUnit,   // UnitFrame.unit is a different string (usually "target")
    eNoToken,     // the event carried no token (a port bug, not an addon one)
};

// The decision the probe logs.  Pure, so the host drives every arm without a
// client or a Lua state.  `has_frame` is "the plate's `UnitFrame` field was a
// table"; `unit` is the string in that table's `unit` field, or null.
BindingState ClassifyBinding(const char* token, bool has_frame,
                             const char* unit);

// The hook's counters, with the two update rules as methods so the host can
// drive them without a client.  `calls - hits` is the miss count: calls whose
// GUID `TokenIdOf` did not know.  `refused` is a hit the client's list would
// not take (full, or a null slot) -- `AppendToken`'s false.
struct TokenEventTally {
    uint64_t calls = 0;
    uint64_t hits = 0;
    uint64_t appends = 0;
    uint64_t refused = 0;

    void recordCall() { ++calls; }
    void recordHit(bool appended) {
        ++hits;
        if (appended) {
            ++appends;
        } else {
            ++refused;
        }
    }
};

// The event-side counters.  `unassigned` is separate from `unbound` because it
// is a different failure: the plugin's event name never reached the client's
// list, so `fire` was a no-op and no addon could have heard anything -- the
// plugin's own fault rather than a missing addon's.
struct UnitEventTally {
    uint64_t fired = 0;
    uint64_t bound = 0;
    uint64_t unbound = 0;
    uint64_t unassigned = 0;

    void recordUnassigned() { ++unassigned; }
    void record(BindingState state) {
        ++fired;
        if (state == BindingState::eBound) {
            ++bound;
        } else {
            ++unbound;
        }
    }
};

// Called from the token detour.  `count` is the list's size as the client's own
// body left it, which is the count the caller is about to read.
void RecordTokenCall(guid_t guid, int32_t count);

// Called from the token detour after `AppendToken`, with the count before and
// after it and whether it stored.  `after == before` on a refusal.
void RecordTokenHit(guid_t guid, int id, int32_t before, int32_t after,
                    bool appended);

// The enter/leave pair `features/nameplate.cpp` subscribes.  `Reset` zeroes
// both tallies and re-arms the one-time lines and trace budgets; `Write`
// prints the two summary lines, even when every counter is zero -- "the hook
// was never called" is a fact the next run has to be able to read.
void ResetEventDiagnostics();
void WriteEventDiagnostics();

}  // namespace nameplates
