// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// Upstream's `NamePlateSettings.h`: the nameplate CVars, the enums their
// values name, the maths that turns them into the motion's gains, and the
// three questions the rest of the pass asks a combination of them.
//
// **Why this is a snapshot rather than a set of references.**  Upstream's
// `Settings` holds `const int&` / `const float&` into its CVar registry, so a
// field read is always live and one `kSettings` accessor can be built once for
// the whole process.  This plugin's registry has no `ref<T>`: `get<T>` reads the
// client's text on every call and returns a value.  The translation is
// therefore `Settings::make()`, which reads every CVar once, and the rule that
// keeps it faithful is that nobody stores the result.  A pass calls `make()`
// once and uses that snapshot for the frame; a caller that kept one would
// freeze values upstream never freezes.
//
// `Derived` follows from the same fact.  Upstream caches it in
// `derived_settings` and recomputes it from `applyDerived`, a CVar
// `on_change`.  This plugin recomputes it from the snapshot wherever the
// snapshot is taken, so every derived value follows the same read that
// produced it.  That is why `RegisterSettings` installs `markDirty` for the
// CVars upstream routes through `applyDerived`: there is no cache for the
// change to refresh.
//
// **The combat question.**  `Settings::freezeActive`, `focusHasPriority` and
// `mouseoverRaise` call `game_ui::inCombatLockdown()` in upstream, which
// reads `CSimpleTop`'s `protected_actions_allowed_`.  The plugin binds that in
// `client/combat_api.h` (§43), but these decisions still take the answer as a
// `bool`: the header stays free of the client binding, and the call site is
// where the two readers -- the alpha decision in `nameplate.cpp` and the motion
// pass in `plate_registry.cpp` -- can be seen to ask the same question.  A
// caller with no combat source must choose the behaviour where it can be read;
// passing false makes `FreezeMode::eCombat` and `MouseMode::eOverCombat`
// silently behave as their disabled modes, and nothing would say so.
//
// Upstream's `kTunedFps` and `perFrame` are already in `motion_math.h`,
// where the rest of the motion's arithmetic lives; they are not repeated here.
#pragma once

#include <algorithm>
#include <array>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdlib>

#include "client/client_api.h"
#include "client/distance_api.h"
#include "client/rank_api.h"
#include "features/motion_math.h"

namespace nameplates {

// --- the enums (`NamePlateSettings.h:21-57`) -------------------------------

// Upstream's `StackingMode`.  `nameplateStacking` is registered over
// `[-kStackingModeMax, +kStackingModeMax]` and `stackingMode()` takes the
// absolute value, so a negative CVar names the same mode as its positive
// counterpart.  That is upstream's own reading of its range, not a clamp
// invented here.
enum class StackingMode : int { eDisabled = 0, eAll = 1, eEnemy = 2, eFriendly = 3 };

enum class ClampMode : int { eDisabled = 0, eAll = 1, eBoss = 2, eAllEdges = 3, eBossEdges = 4 };

enum class ClampFilter : int {
    eNone = 0,
    eTarget = 1 << 0,
    eCombat = 1 << 1,
    eTargetCombat = eTarget | eCombat,
};

enum class OcclusionMode : int { eAlways = 0, eNotInCombat = 1 };

enum class FreezeMode : int { eDisabled = 0, eAlways = 1, eCombat = 2 };

enum class MouseMode : uint32_t {
    eDisabled = 0,
    eClickThruEnemy = 1 << 0,
    eClickThruFriend = 1 << 1,
    eOverAlways = 1 << 2,
    eOverCombat = 1 << 3,
};

constexpr MouseMode operator|(MouseMode a, MouseMode b) {
    return static_cast<MouseMode>(static_cast<uint32_t>(a) | static_cast<uint32_t>(b));
}

constexpr bool hasFlag(MouseMode mode, MouseMode flag) {
    return (static_cast<uint32_t>(mode) & static_cast<uint32_t>(flag)) != 0;
}

// The nine combinations `nameplateMouseMode` can name, in upstream's
// order.  `MouseMode` is a bitset, but the CVar is an index into this table;
// the table is what gives each value its meaning, and the two are not the same
// enumeration (index 7 is `eOverAlways`, which is bit 2).
inline constexpr std::array kMouseModeMap = {
    MouseMode::eDisabled,
    MouseMode::eClickThruEnemy,
    MouseMode::eClickThruEnemy | MouseMode::eOverAlways,
    MouseMode::eClickThruEnemy | MouseMode::eOverCombat,
    MouseMode::eClickThruFriend,
    MouseMode::eClickThruFriend | MouseMode::eOverAlways,
    MouseMode::eClickThruFriend | MouseMode::eOverCombat,
    MouseMode::eOverAlways,
    MouseMode::eOverCombat,
};

// The CVar names.  Upstream spells them at its registration site and in
// `Settings::make`; naming them once here is what keeps the two readings from
// drifting, and what lets the host and the docs refer to a CVar without a
// string copy.
inline constexpr const char* kCVarDistance = "nameplateDistance";
inline constexpr const char* kCVarPlacement = "nameplatePlacement";
inline constexpr const char* kCVarMouseMode = "nameplateMouseMode";
inline constexpr const char* kCVarBandX = "nameplateBandX";
inline constexpr const char* kCVarBandY = "nameplateBandY";
inline constexpr const char* kCVarHitboxAnchor = "nameplateHitboxAnchor";
inline constexpr const char* kCVarHitboxWidthEnemy = "nameplateHitboxWidthE";
inline constexpr const char* kCVarHitboxHeightEnemy = "nameplateHitboxHeightE";
inline constexpr const char* kCVarHitboxWidthFriend = "nameplateHitboxWidthF";
inline constexpr const char* kCVarHitboxHeightFriend = "nameplateHitboxHeightF";
inline constexpr const char* kCVarRaiseSpeed = "nameplateRaiseSpeed";
inline constexpr const char* kCVarLowerSpeed = "nameplateLowerSpeed";
inline constexpr const char* kCVarPullSpeed = "nameplatePullSpeed";
inline constexpr const char* kCVarRaiseDistance = "nameplateRaiseDistance";
inline constexpr const char* kCVarPullDistance = "nameplatePullDistance";
inline constexpr const char* kCVarOcclusionAlpha = "nameplateOcclusionAlpha";
inline constexpr const char* kCVarOcclusionMode = "nameplateOcclusionMode";
inline constexpr const char* kCVarNonTargetAlpha = "nameplateNonTargetAlpha";
inline constexpr const char* kCVarAlphaSpeed = "nameplateAlphaSpeed";
inline constexpr const char* kCVarInertia = "nameplateInertia";
inline constexpr const char* kCVarHysteresisDecay = "nameplateHysteresisDecay";
inline constexpr const char* kCVarClampMode = "nameplateClampMode";
inline constexpr const char* kCVarClampVOffset = "nameplateClampModeVOffset";
inline constexpr const char* kCVarClampHOffset = "nameplateClampModeHOffset";
inline constexpr const char* kCVarClampFilter = "nameplateClampModeFilter";
inline constexpr const char* kCVarMouseFreeze = "nameplateMouseFreeze";
inline constexpr const char* kCVarMouseFreezeGrace = "nameplateMouseFreezeGrace";
inline constexpr const char* kCVarMouseFreezeTime = "nameplateMouseFreezeTime";
inline constexpr const char* kCVarStacking = "nameplateStacking";

// The registered maxima, in upstream's own spellings (`NamePlates.cpp:
// 300-305`).  The hitbox anchor's two values are `CLayoutFrame::eHbTop` and
// `eHbBottom`, which upstream's header states as 0 and 2; the plugin does
// not bind that enum, because nothing else here reads a hitbox.
inline constexpr int kStackingModeMax = static_cast<int>(StackingMode::eFriendly);
inline constexpr int kClampModeMax = static_cast<int>(ClampMode::eBossEdges);
inline constexpr int kClampFilterMax = static_cast<int>(ClampFilter::eTargetCombat);
inline constexpr int kFreezeModeMax = static_cast<int>(FreezeMode::eCombat);
inline constexpr int kMouseModeMax = static_cast<int>(kMouseModeMap.size()) - 1;
inline constexpr int kHitboxAnchorTop = 0;
inline constexpr int kHitboxAnchorBottom = 2;

// Upstream's `.init = 0` for `nameplateStacking`, written down because the
// registration and `updateStacking`'s pre-registry answer must agree.
inline constexpr int kStackingDefault = 0;

// --- the settings -----------------------------------------------------------

// Upstream's `Settings` (`NamePlateSettings.h:59-169`), with values in
// place of references.  The member initializers are the CVar `init`s, so a
// `Settings{}` is the registered default set and a read before registration
// answers the same numbers the registration would have installed.
struct Settings {
    int stacking = kStackingDefault;
    float band_x = 0.7f;
    float band_y = 1.0f;
    int hitbox_anchor = 1;
    float hitbox_width_enemy = 1.0f;
    float hitbox_height_enemy = 1.0f;
    float hitbox_width_friend = 1.0f;
    float hitbox_height_friend = 1.0f;
    float placement = 0.0f;
    int mouse_mode = 0;
    float raise_speed = 100.0f;
    float lower_speed = 100.0f;
    float pull_speed = 50.0f;
    float raise_distance = 8.0f;
    float pull_distance = 0.25f;
    float occlusion_alpha = 1.0f;
    int occlusion_mode = 0;
    float non_target_alpha = 0.5f;
    float alpha_speed = 0.25f;
    float inertia = 1.0f;
    float hysteresis_decay = 1.0f;
    int clamp_mode = 0;
    float clamp_v_offset = 0.01f;
    float clamp_h_offset = 0.01f;
    int clamp_filter = 0;
    int freeze_mode = 0;
    float freeze_grace = 0.15f;
    float freeze_time = 0.3f;

    // Upstream's `Settings::make()`: every CVar in one snapshot.  Defined
    // in `nameplate_settings.cpp`, which is the only place that includes the
    // registry.
    static Settings make();

    // The four CVars the alpha decision reads -- `occlusion_alpha`,
    // `occlusion_mode`, `non_target_alpha`, `alpha_speed` -- and nothing else.
    //
    // The alpha hook runs once per plate per frame, where `make()` would parse
    // twenty-eight CVar texts per plate per frame; the four fields below are
    // the ones the lambda's expressions actually touch, and every derived value
    // it reads (`occlusion_on`, `occlude_up`, the cap and scale,
    // `non_target_alpha`) depends only on `occlusion_alpha` and
    // `non_target_alpha`.  `Derived::make` therefore sees exactly the numbers
    // the full snapshot would give it for this decision.  The other members are
    // left at their initializers; a caller must not use this snapshot for
    // anything but the alpha decision.
    static Settings makeAlpha();

    // The three CVars the visibility decision reads -- `placement`,
    // `clamp_mode` and `clamp_filter` -- and nothing else.  `isVisible` runs
    // once per unit per frame from inside the client's own visibility check,
    // and upstream's replacement touches exactly these: the placement
    // added to the name position, and the two clamp fields `clampsUnit` asks.
    // As with `makeAlpha`, the other members stay at their initializers and
    // the snapshot must not be used for anything else.
    static Settings makeVisible();

    [[nodiscard]] StackingMode stackingMode() const {
        return static_cast<StackingMode>(std::abs(stacking));
    }

    [[nodiscard]] ClampMode clampMode() const {
        return static_cast<ClampMode>(clamp_mode);
    }

    [[nodiscard]] bool clampAllEdges() const {
        return clampMode() == ClampMode::eAllEdges || clampMode() == ClampMode::eBossEdges;
    }

    // `rank` is a callable rather than a value because upstream's is: the
    // clamp decision asks the unit, and the unit is only looked up when the
    // mode needs it.
    template <typename RankFn>
    [[nodiscard]] bool clampsRank(const RankFn& rank) const {
        switch (clampMode()) {
            case ClampMode::eAll:
            case ClampMode::eAllEdges:
                return true;
            case ClampMode::eBoss:
            case ClampMode::eBossEdges:
                return rank() == rankapi::eRankWorldboss;
            case ClampMode::eDisabled:
            default:
                return false;
        }
    }

    [[nodiscard]] bool clampFilterPasses(guid_t guid, guid_t target, bool in_combat) const {
        const auto filter = static_cast<uint32_t>(clamp_filter);
        const bool target_ok =
            (filter & static_cast<uint32_t>(ClampFilter::eTarget)) == 0 ||
            (guid != 0 && guid == target);
        const bool combat_ok =
            (filter & static_cast<uint32_t>(ClampFilter::eCombat)) == 0 || in_combat;
        return target_ok && combat_ok;
    }

    // Upstream calls `game_ui::inCombatLockdown()` here; see the file
    // comment for why the caller supplies it.
    [[nodiscard]] bool freezeActive(bool in_combat) const {
        const auto mode = static_cast<FreezeMode>(freeze_mode);
        return mode == FreezeMode::eAlways ||
               (mode == FreezeMode::eCombat && in_combat);
    }
};

// Upstream's `sceneDelta(const CGWorldFrame* wf)`:
// `std::min(0.02f, wf->scene_time_)`, capped so a frame below 50 fps slows the
// animation down instead of making it jump.  The plugin's `worldapi::SceneTime()`
// reads the same field; taking the value rather than the frame keeps this
// header free of the client binding.
inline float sceneDelta(float scene_time) {
    return std::min(0.02f, scene_time);
}

// Upstream's `Derived` (`NamePlateSettings.h:180-208`): the CVar values
// turned into the numbers the writer loops actually multiply by.  The gains
// are upstream's `pow(clamp(speed / 60, 0, 1), 1.5)`; `lower_settle` is
// the one value deliberately *not* a gain, and its ceiling of 0.5 is the
// upstream's, not a typo for 1.
struct Derived {
    MouseMode mouse_mode = MouseMode::eDisabled;
    uint8_t non_target_alpha = 255;
    bool occlusion_on = false;
    bool occlude_up = false;  // a negative alpha caps the plate alpha instead of scaling it
    uint8_t occlusion_cap = 255;
    float occlusion_scale = 1.0f;
    float raise_gain = 1.0f;
    float lower_gain = 1.0f;
    float pull_gain = 1.0f;
    float lower_settle = 0.5f;  // freshState's decay rate, before perFrame

    static Derived make(const Settings& s) {
        const auto gain = [](float speed) {
            return std::pow(std::clamp(speed / kTunedFps, 0.0f, 1.0f), 1.5f);
        };
        const float occlusion = std::abs(s.occlusion_alpha);
        Derived d;
        d.mouse_mode = kMouseModeMap.at(static_cast<size_t>(s.mouse_mode));
        d.non_target_alpha = static_cast<uint8_t>(255 * s.non_target_alpha);
        d.occlusion_on = occlusion < 1.0f;
        d.occlude_up = s.occlusion_alpha < 0.0f;
        d.occlusion_cap = static_cast<uint8_t>(255 * occlusion);
        d.occlusion_scale = occlusion;
        d.raise_gain = gain(s.raise_speed);
        d.lower_gain = gain(s.lower_speed);
        d.pull_gain = gain(s.pull_speed);
        d.lower_settle = std::clamp(s.lower_speed / kTunedFps, 0.0f, 0.5f);
        return d;
    }
};

// `kTunedFps` is `motion_math.h`'s, where upstream's own copy now lives.
// The value is load-bearing for every gain below, so it is stated here as well
// as in the header that owns it.
static_assert(kTunedFps == 60.0f, "upstream tunes every gain at 60 fps");

// `focusHasPriority` and `mouseoverRaise` take the `Derived` and the combat
// answer rather than reading a cached global; see the file comment.
inline bool focusHasPriority(const Derived& d, bool in_combat) {
    const MouseMode mode = d.mouse_mode;
    return hasFlag(mode, MouseMode::eOverAlways) ||
           (hasFlag(mode, MouseMode::eOverCombat) && in_combat);
}

struct RaiseFilter {
    bool friendly = false;
    bool enemy = false;

    [[nodiscard]] bool passes(bool is_friendly) const {
        return is_friendly ? friendly : enemy;
    }
};

inline RaiseFilter mouseoverRaise(const Derived& d, bool in_combat) {
    if (!focusHasPriority(d, in_combat)) {
        return {};
    }
    const MouseMode mode = d.mouse_mode;
    RaiseFilter filter;
    filter.friendly = !hasFlag(mode, MouseMode::eClickThruFriend);
    filter.enemy = !hasFlag(mode, MouseMode::eClickThruEnemy);
    return filter;
}

// --- registration -----------------------------------------------------------

// The three `on_change` behaviours upstream wires, as callbacks because
// this module cannot see the features that own them:
//
//   dirty     `markDirty()`: `render_dirty_flags_ |= 1`.  Also stands in for
//             upstream's `applyDerived`, whose only lasting effect here is
//             the dirty because `Derived` is recomputed per snapshot.
//   stacking  `refreshStacking()`.  Upstream's `applyStackingMode` calls
//             it and then `markDirty()`; `RegisterSettings` composes the two.
//   clamp     `refreshClamping()`.  Upstream's clamp-mode change runs the
//             same pair: refresh every live entry's `eShouldClamp`, then mark
//             the world dirty.
//   distance  `applyDistance`'s store: the value squared into the client's
//             merged cell.  It is a separate hook rather than a call into
//             `distanceapi` here for the same layering reason as the other
//             three; `RegisterSettings` composes it with the dirty, because
//             upstream's own `applyDistance` ends in `markDirty`.
//
// A null callback is skipped.  Upstream has no such struct because its
// module owns every one of these functions; the plugin's layering does not.
struct SettingsHooks {
    void (*dirty)() = nullptr;
    void (*stacking)() = nullptr;
    void (*clamp)() = nullptr;
    void (*distance)(float) = nullptr;
};

// Declare the nameplate CVars with upstream's names, initial values,
// ranges and formats, and wire the callbacks above.  That is twenty-eight
// CVars, plus `nameplateDistance` -- which upstream registers first
// (`NamePlates.cpp:308-309`) and this plugin registers first too, but only when
// `hooks.distance` is non-null.  The reason is the one the header comment
// gives for its absence before this landing: a CVar with no reader is a knob
// that does nothing, and the module that writes the cell must have resolved
// before the name is worth declaring.  A caller that leaves the hook null
// gets upstream's set minus that one name, which is exactly the previous
// release's surface.
//
// No client is touched: `CVarRegistry::registerAll` does that once the CVar
// API is known to exist.
//
// Returns false if any name was already declared.  That is not an assertion, as
// it is in upstream: the plugin's install can be retried, and a name that
// survived the first attempt is already registered with its first callbacks.
// Every duplicate is logged, because the failure is otherwise a CVar whose
// settings page is driven by a callback nobody expected.
bool RegisterSettings(const SettingsHooks& hooks);

// The reader `nameplateDistance` otherwise lacks.
//
// Upstream's `applyDistance` is a CVar `on_change`, and the client runs it
// on every assignment because upstream's registry registers a handler with
// the CVar (`CVarRegistry::registerAll` passes `&thunk` and `&entry`, in its
// `Extensions.cpp`).  This plugin registers every CVar with a null handler --
// `client/cvar_api.h` says why the x64 argument order is not guessed -- and
// notices an assignment it did not make on the next *read* instead:
// `CVarRegistry::get` adopts the client's text, clamps it into the entry and
// fires the entry's `on_change` when the value moved.
//
// Every other nameplate CVar has such a reader.  `Settings::make`,
// `makeAlpha` and `makeVisible` take a snapshot once per pass, and the
// `plate_registry` getters take one per query.  `nameplateDistance` is not a
// `Settings` field -- upstream has no field for it either, because its
// only consumer is the client's own visibility compare -- so without a reader
// its callback would run exactly once, at registration, when it writes the
// default 1681.0f back over the client's own literal, and a `SetCVar` from the
// settings page would never reach the cell.
//
// This is that reader.  `InstallNamePlates` registers it on
// `framescript::OnUpdate`, the plugin's per-frame list, and for the same reason
// and by the same mechanism as `interact`'s tick: a CVar whose change has to
// reach the client and has no per-frame reader of its own.  A read of an
// unchanged value fires nothing, which is what lets the caller be a tick.
void PollDistance();

}  // namespace nameplates
