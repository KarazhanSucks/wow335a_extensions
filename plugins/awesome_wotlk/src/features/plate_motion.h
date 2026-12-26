// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// Upstream's `Entry` (`NamePlateEntry.h:62-229`): one live plate's motion
// state, and the geometry every later pass reads out of it.
//
// This is `NamePlateEntry.h`'s share of 6d-3, and it lands in upstream's
// own order.  First the data model: the fields at upstream's types -- the
// six offsets, the two scalars, the collision bitset, the freeze and slide
// state -- and every `const` helper that reads the frame or does arithmetic
// over two entries.  Then the five functions that *move* that state:
// `freshState`, `pull`, `updVis`, `updateFreeze` and `place`, translated from
// `NamePlateEntry.cpp` expression for expression.  They are pure arithmetic
// over the entry and `MotionParams`; the client enters only through the frame
// reads this file already had.
//
// Apart from `isTransparent()` below, the frame reads are `frame_api`'s
// measurements, not new ones.  `ndc_proj_`
// is the three floats at `Targets::positionOffset`; `dims_ * scale_` is the
// width and height at `subobjectOffset + Geometry::width/height` times the
// scale at `subobjectOffset + Geometry::layoutScale`.  Those numbers were
// derived in §28 from the class's own vtable and the reposition's body; this
// file only decides which of them an entry's arithmetic reads.
//
// `isTransparent()` is here, and it is the one read in this file that is not
// `frame_api`'s.  It reads `CSimpleFrame::alpha_self_`, whose displacement
// `nameplate_api` measured in §36; the frame's pointer is still the entry's
// `plate`, so the expression is upstream's `ptr->alpha_self_ == 0` with
// the byte read at `nameplateapi::Targets::alphaSelfOffset`.  §36 found it as
// the byte two setters compare and store and the slot-53 function multiplies
// the byte above it by, on every release.
//
// `updateClamping()` is here, beside the other two decisions: it reads the
// object layer and the settings snapshot, so like `updateStacking` and
// `updateReaction` it is defined in `plate_registry.cpp`.  Its bit has no
// *reader* until the manager pass assembles `MotionParams::clamp`, but the
// writer itself is reachable now -- `Track` calls it at adoption and the
// `nameplateClampMode` CVar refreshes it over the live set.
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

#include "client/client_api.h"
#include "client/rank_api.h"
#include "features/motion_math.h"

namespace nameplates {

// Upstream's `kMaxPlates` (`NamePlateSettings.h:18`), and it is a ceiling
// on *this* bookkeeping rather than on the client.  Two containers are sized by
// it: the registry's `pending_` bitset (one bit per id) and an entry's
// `active_collisions` table (one bit per other id).  The plates themselves come
// from a pool whose size the client decides.
inline constexpr size_t kMaxPlates = 768;
static_assert(kMaxPlates % 64 == 0, "the pending bitset is 64 plates wide");
static_assert(kMaxPlates % 32 == 0, "the collision bitset is 32 plates wide");

// `MotionParams` (`NamePlateEntry.h:50-60`): the per-pass inputs `updVis`
// reads, assembled by the manager from the snapshot, the derived gains and the
// two per-entry decisions.  It is a value with no methods in upstream and
// none here; the axes are `x = sideways`, `y = raise/lower` throughout.
struct MotionParams {
    Vec2f speed;       // pull_speed, and raise or lower speed for y
    Vec2f gain;        // Derived's step gain of `speed`
    float inertia{};
    float delta{};     // sceneDelta of the frame
    Vec2f max_offset;  // fraction of the plate size: pull_distance, raise_distance
    Vec2f ceil;        // clamp insets from the screen edges
    bool all_edges{};
    bool clamp{};  // eShouldClamp gated by the per-pass filter
};

// Upstream's `Entry`, with the motion's *readers* translated and its
// *writers* still to come.  `plate` is a `CGNamePlateFrame*` as a `void*` --
// the class is the client's and lives in the client layer, exactly as
// `luaapi::PushFrame`'s parameter is.
//
// `alignas(64)` is upstream's (`NamePlateEntry.h:62`), kept because the
// entry is the cache line the per-frame pass touches most; it is also the one
// alignment in this file a host can assert without a client.
//
// `state` is upstream's `State` bitmask, and the values are the
// upstream's own rather than a renumbering of the subset this plugin needs.
// The stacking decision uses `eShouldStack`, `eIsFriendly` and `eIsTransient`;
// the registry uses `eIsActive`; `clearState` sets `eIsFresh`; and the motion
// reads and writes the rest -- `eIsFrozen`, `eIsSliding`, `eIsResync`, and
// `eIsFresh` again in `updateFreeze`.  `eShouldClamp` is written by
// `updateClamping` (the clamp decision); its reader is `UpdateMotion` in
// `plate_registry.h`, which assembles `MotionParams::clamp`.
struct alignas(64) Entry {
    enum class State : uint32_t {
        eNone = 0,
        eShouldStack = 0x1,
        eShouldClamp = 0x2,
        eIsFriendly = 0x4,
        eIsTransient = 0x8,
        eIsFresh = 0x10,
        eIsActive = 0x20,
        eIsFrozen = 0x40,
        eIsSliding = 0x80,
        eIsResync = 0x100,
    };

    void* plate = nullptr;

    // The unit the plate is showing, copied from the *unit's* own pointer when
    // the entry is flushed and not read from the frame at any other time -- the
    // upstream's reason is that the frame's copy is rewritten the moment the
    // plate is re-bound, and this is what makes "the plate now shows somebody
    // else" a thing that can be noticed.
    guid_t guid = 0;

    // `NamePlateEntry.h:78`: `CreatureRank classification = eRankNormal`.
    // `track` stores it when the entry is created, from the same unit lookup
    // that answers `isFriendly`; the stack's rank tie-break and the boss clamp
    // modes are the readers.  It is deliberately not touched by `clearState` --
    // upstream zeroes its motion there and leaves the classification
    // alone, because the rank lives as long as the entry does.
    rankapi::CreatureRank classification = rankapi::eRankNormal;

    // --- the motion state (`NamePlateEntry.h:80-93`) -------------------------
    //
    // Upstream's own order is kept.  Reading the names in this order is
    // the shortest description of the pass: every frame, `freshState` decays
    // the previous pull, `stack` writes `target_offset`, `updVis` integrates it
    // through `commit_target` / `smooth_target` into `stack_offset`,
    // `shown_offset` is the screen-clamped display copy, and `place` hands
    // `drawn` to the client.  `momentum` is the integrator's velocity,
    // `accum_x` and `push_count` are the sideways pull's accumulator, and
    // `freeze_pos` / `slide_from` / `grace_end` / `slide_time` are the mouse
    // freeze's.  None of them is read by a getter; they exist for the pass.
    Vec2f momentum;
    Vec2f commit_target;
    Vec2f target_offset;
    Vec2f smooth_target;
    Vec2f stack_offset;
    Vec2f shown_offset;  // stack_offset after the screen clamp
    float accum_x = 0.0f;
    int push_count = 0;

    Vec2f drawn;        // last position handed to setPoint
    Vec2f freeze_pos;
    Vec2f slide_from;   // offset from the unit at release; the slide moves with the camera
    uint64_t grace_end = 0;
    float slide_time = 0.0f;

    State state = State::eNone;

    // One bit per other plate id, so that `resolvePairs` walks only the pairs
    // this entry has actually been seeded into.  Upstream's width is
    // `kMaxPlates / 32`; `set/InactiveCollision` are its two one-line writers,
    // and the `at` is deliberate (upstream's is `active_collisions.at`,
    // not `[]`) -- an id outside the table is a bug worth stopping on, not a
    // write into the next word.
    std::array<uint32_t, kMaxPlates / 32> active_collisions{};

    [[nodiscard]] bool hasState(State flag) const {
        return (static_cast<uint32_t>(state) & static_cast<uint32_t>(flag)) != 0;
    }
    void setState(State flag, bool on) {
        const uint32_t bit = static_cast<uint32_t>(flag);
        uint32_t word = static_cast<uint32_t>(state);
        state = static_cast<State>(on ? (word | bit) : (word & ~bit));
    }

    // `NamePlateEntry.h:110-118`, in full: every motion field is zeroed and the
    // state word is *replaced*, not masked, so a fresh entry starts from
    // `eIsFresh` and nothing else.  Two fields are deliberately left alone by
    // upstream and by this:
    //
    //   * `classification` -- read from the unit once, at adoption, and kept
    //     for the entry's life; `Track` writes it immediately after this call;
    //   * `active_collisions` -- the bits say which pairs were seeded, and the
    //     pairs table is cleared through `PairsManager::wipe`/`resolvePairs`,
    //     not through an entry's state reset.
    //
    // `plate` and `guid` are the registry's, not the motion's, and are also
    // untouched: upstream's `clearState` is a member of the motion state,
    // not a reinitializer for the row.
    void clearState() {
        momentum = commit_target = target_offset = smooth_target =
            stack_offset = shown_offset = Vec2f{};
        accum_x = 0.0f;
        push_count = 0;
        drawn = freeze_pos = slide_from = Vec2f{};
        grace_end = 0;
        slide_time = 0.0f;
        state = State::eIsFresh;
    }

    void setActiveCollision(int id) {
        active_collisions.at(static_cast<size_t>(id) >> 5) |=
            1u << (static_cast<unsigned>(id) & 31);
    }

    void setInactiveCollision(int id) {
        active_collisions.at(static_cast<size_t>(id) >> 5) &=
            ~(1u << (static_cast<unsigned>(id) & 31));
    }

    // --- the geometry the motion reads ---------------------------------------
    //
    // Every one is `const` and reads the frame through `frame_api`'s targets.
    // They are out of line in `plate_motion.cpp` rather than inline here for
    // one reason: the reads are `memcpy`s through measured offsets, and keeping
    // them in a translation unit that includes `frame_api.h` keeps this header
    // free of the client binding.  Upstream's are inline; the arithmetic
    // and the expressions are the same, and a call is not what the pass spends
    // its time on.

    // `NamePlateEntry.h:124-127`, in full:
    //
    //     [[nodiscard]] bool isTransparent() const {
    //         return ptr->alpha_self_ == 0;
    //     }
    //
    // The stack skips a transparent plate on either side of a pair.  The
    // upstream reads a `uint8_t` member; the plugin reads the byte at
    // `nameplateapi::Targets::alphaSelfOffset`, which §36 measured as the byte
    // the two alpha setters compare and store.  A frame that is not bound, or
    // whose module has not resolved, answers `false` -- "not transparent" --
    // so a missing binding cannot make the stack skip every plate.
    [[nodiscard]] bool isTransparent() const;

    // `ndc_proj_ + target_offset`: where the entry is *trying* to be, and the
    // position the stack sorts on.
    [[nodiscard]] Vec2f tar() const;

    // `ndc_proj_ + shown_offset`: where it is drawn after the screen clamp.
    [[nodiscard]] Vec2f vis() const;

    // `dims_ * scale_`: the plate's own size in NDC units, read from the
    // `CLayoutFrame` fields §28 measured.
    [[nodiscard]] Vec2f size() const;

    // `CLayoutFrame::scale_` on its own, which is the divisor the draw loop
    // applies to `place`'s answer (`NamePlateManager.cpp:155`).  It is not
    // `size()`'s product: upstream divides by the raw layout scale, not
    // by the plate's size.
    //
    // An unbound frame or an unresolved module answers zero, like `size()`;
    // the draw loop is gated on the same resolve, so a zero here is the
    // upstream's division by a frame the client never laid out.
    [[nodiscard]] float layoutScale() const;

    // Upstream's `ptr->depth_z_` (`CGNamePlateFrame.h:65`): the third of
    // the three floats at `Targets::positionOffset`, which wowdecomp's
    // reposition reads as `m_position.z` and hands to `SetFrameDepth` after
    // subtracting the world frame's layout depth (`the design notes`, 6d-3).  The draw
    // sort orders by it and the placement call subtracts from it.
    [[nodiscard]] float depthZ() const;

    [[nodiscard]] float getTopNdc(float perc = 1.0f) const;
    [[nodiscard]] float getBotNdc(float perc = 1.0f) const;

    [[nodiscard]] float getAvgWFor(const Entry* e, float perc = 1.0f) const;
    [[nodiscard]] float getAvgHFor(const Entry* e, float perc = 1.0f) const;

    // The y offset `e` needs to sit right above this plate.  Note that the
    // second term reads `e`'s *projected* y rather than `e->tar().y`: the stack
    // is asking where the other plate is, not where it is trying to be.
    [[nodiscard]] float getReqYFor(const Entry* e, float perc = 1.0f) const;

    [[nodiscard]] float getReqXFor(const Entry* e) const;
    [[nodiscard]] float getReqDxFor(const Entry* e) const;

    // How much of the two plates' boxes overlap, as a fraction in [0, 1].  The
    // divisor is the averaged size scaled per axis, so the same separation
    // reads as a larger gap for smaller plates.
    [[nodiscard]] float getProximity(const Entry* e, float bx = 1.0f, float by = 1.0f) const;

    // `NamePlateEntry.h:188-205`, verbatim.  The switch is over the client's
    // six values; an unknown classification answers 0, which is below
    // `eRankNormal`'s weight and is upstream's own fallthrough.
    // `the analysis scripts` compares this mapping with upstream's,
    // member for member.
    [[nodiscard]] constexpr int getRankWeight() const {
        switch (classification) {
            case rankapi::eRankTrivial:
                return 0;
            case rankapi::eRankNormal:
                return 1;
            case rankapi::eRankRare:
                return 2;
            case rankapi::eRankElite:
                return 3;
            case rankapi::eRankRareelite:
                return 4;
            case rankapi::eRankWorldboss:
                return 5;
        }
        return 0;
    }

    // The stack's overlap test (`NamePlateEntry.h:207-214`), translated
    // expression for expression.  `target_offset.y` is *this* entry's, not
    // `e`'s, in both arms; that is upstream's shape and swapping it would
    // silently change which plate yields.
    [[nodiscard]] bool resolvePush(const Entry* e, float sep, float hyst) const;

    // Whether the entry's settled offset is `offset` within `kEps4f`, per axis.
    [[nodiscard]] bool isAt(Vec2f offset) const;

    // --- the writers (`NamePlateEntry.cpp:12-162`) ----------------------------
    //
    // `freshState` decays the previous pass's offsets toward home; `pull` adds
    // a sideways push from one entry to another; `updVis` integrates
    // `target_offset` through `commit_target` and `smooth_target` into
    // `stack_offset` and computes the screen-clamped `shown_offset`;
    // `updateFreeze` owns the mouse pin and its release; `place` turns the
    // visible offset into the absolute position the frame is given.
    //
    // `updVis`'s clamp arm is the one place the plugin departs from the
    // upstream's text: it asks `aspectapi::Ready()` before reading the screen
    // scale.  Upstream's two globals always exist; this plugin's setter can
    // fail to resolve, and clamping to a made-up screen is worse than not
    // clamping.  See `client/aspect_api.h`.

    // `settle`: per-frame decay of the previous offsets toward home, already
    // converted through `perFrame`.  `pull_distance` is the fraction of the
    // plate's width the sideways pull may reach.
    void freshState(float settle, float pull_distance);

    // A sideways pull on `e`, weighted by the two plates' horizontal overlap.
    // This entry's `push_count` and `target_offset.x` decide whether it is
    // applied; `e->accum_x` and `e->push_count` are what it writes.
    void pull(Entry* e, float dx, float band_x, float scale) const;

    void updVis(const MotionParams& p);

    // `hovered`: this entry is the mouse's; `release_now`: a camera drag or
    // another plate took the cursor, which ends the pin without waiting for the
    // grace period.  `ms` is the client's millisecond clock.
    void updateFreeze(bool hovered, bool release_now, uint64_t ms, float grace);

    // The absolute NDC position to hand the frame, also stored in `drawn`.
    // `slide_duration` is `nameplateMouseFreezeTime`; a zero or negative
    // duration ends a slide on the first call.
    Vec2f place(float slide_duration, float delta);

    // --- the decision functions ----------------------------------------------
    //
    // Defined in `plate_registry.cpp`, where they have lived since 6d-2: they
    // read the CVar registry and the object layer, and moving them would only
    // move the two host stand-ins that answer those.  The header that owns the
    // `Entry` type still owns their declarations, which is what upstream's
    // class does.

    // `NamePlateEntry.cpp:28-41`, in full.
    //
    //     if (hasState(eIsTransient)) { setState(eShouldStack, false); return; }
    //     const StackingMode mode = abs(nameplateStacking);
    //     bool should_stack = mode != eDisabled;
    //     if (mode == eFriendly)      should_stack = eIsFriendly;
    //     else if (mode == eEnemy)    should_stack = !eIsFriendly;
    //     setState(eShouldStack, should_stack);
    void updateStacking();

    // `NamePlateEntry.cpp:49-54`:
    //
    //     if (auto* unit = object_mgr::get<CGUnit_C>(ptr->owner_guid_,
    //                                                eTypemaskUnit)) {
    //         setState(State::eIsFriendly, unit->isFriendly());
    //         updateStacking();
    //     }
    //
    // The frame's `owner_guid_`, not the entry's cached `guid`: the two differ
    // for exactly the moment a plate is re-bound.  A frame whose guid names no
    // unit leaves both the bit and `eShouldStack` alone.
    void updateReaction();

    // `NamePlateEntry.cpp:43-47`:
    //
    //     if (auto* unit = object_mgr::get<CGUnit_C>(ptr->owner_guid_,
    //                                                eTypemaskUnit)) {
    //         setState(State::eShouldClamp,
    //                  kSettings->clampsRank([unit] { return
    //                      unit->getCreatureRank(); }));
    //     }
    //
    // The clamp *mode* decides whether a rank is consulted at all: `eAll` and
    // `eAllEdges` answer yes without asking, and the two boss modes ask the
    // unit.  A frame whose guid names no unit leaves `eShouldClamp` alone,
    // exactly as `updateReaction` leaves its two answers alone.
    void updateClamping();
};

}  // namespace nameplates
