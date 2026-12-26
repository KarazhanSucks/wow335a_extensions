// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// Upstream's `NamePlateSettings.h`, translated: the CVar snapshot, the
// derived gains, and the registration of the nameplate CVars.
//
// Read the header first.  It states why `Settings` is a snapshot here, why
// `Derived` is recomputed rather than cached, and why the three combat
// questions take a `bool`.  This file is the two halves those decisions need:
// `Settings::make()` reads the registry, and `RegisterSettings` declares the
// CVars with upstream's own numbers.
//
// The registration is upstream's block at `NamePlates.cpp:308-369`.  The
// first entry there, `nameplateDistance`, is not a `Settings` field: its
// `applyDistance` writes the squared distance into the client's merged
// visibility/tab-target cell, and `client/distance_api.h` derives that cell.
// The CVar is declared only when the distance hook is supplied -- that is,
// only when the module resolved -- because a registered name whose callback
// writes nothing is worse than an absent one: the absence is legible.
#include "features/nameplate_settings.h"

#include <utility>

#include "extensions/registries.h"
#include "log.h"

namespace nameplates {

namespace {

using extensions::console::CVarDesc;
using extensions::console::Cvars;
using extensions::console::OnChange;

// `CVarRegistry::add` refuses a duplicate rather than asserting, because a
// release build has no assert.  The caller still has to hear about it: a CVar
// that was not added is one whose `on_change` silently belongs to an earlier
// registration, and the settings page is the only place that shows the loss.
template <typename T>
bool AddCVar(const char* name, T init, T min, T max, const char* fmt, OnChange<T> on_change) {
    CVarDesc<T> desc;
    desc.name = name;
    desc.init = init;
    desc.min = min;
    desc.max = max;
    if (fmt != nullptr) {
        desc.fmt = fmt;
    }
    desc.on_change = std::move(on_change);
    if (!Cvars().add(desc)) {
        wslog::Warn("C_NamePlate: the CVar %s was already declared", name);
        return false;
    }
    return true;
}

template <typename T>
bool AddCVar(const char* name, T init, T min, T max, OnChange<T> on_change = {}) {
    return AddCVar(name, init, min, max, nullptr, std::move(on_change));
}

// Upstream's `markDirty` callback.  A null hook leaves the CVar without a
// dispatcher, which is the registry's own representation of "nothing watches
// this" -- assigning a null function pointer would store a callable that
// dereferences it.
template <typename T>
OnChange<T> DirtyOnly(void (*dirty)()) {
    if (dirty == nullptr) {
        return {};
    }
    return OnChange<T>(dirty);
}

// Upstream's `applyStackingMode` and `applyClampMode`: the mode's own
// refresh, then the dirty.  They are composed here rather than in each feature
// because a missed dirty is a pass that keeps drawing the old arrangement until
// something else happens to force a reposition.
template <typename T>
OnChange<T> Composed(void (*first)(), void (*dirty)()) {
    if (first == nullptr && dirty == nullptr) {
        return {};
    }
    return OnChange<T>([first, dirty] {
        if (first != nullptr) {
            first();
        }
        if (dirty != nullptr) {
            dirty();
        }
    });
}

// `applyDistance`'s shape: a callback that takes the value, then the dirty.
// `Composed` takes no-argument callbacks because the mode refreshes take none;
// the distance's store cannot be called without the number, so the pair is
// spelled here.  A null `apply` answers an empty callback, but
// `RegisterSettings` only declares the CVar when the hook exists -- the empty
// answer is for a caller that assembled the hooks by hand.
template <typename T>
OnChange<T> Applied(void (*apply)(T), void (*dirty)()) {
    if (apply == nullptr) {
        return {};
    }
    return OnChange<T>([apply, dirty](T value) {
        apply(value);
        if (dirty != nullptr) {
            dirty();
        }
    });
}

}  // namespace

// Upstream's `Settings::make()` (`NamePlateSettings.h:136-168`).  The
// fallback for each read is the member's own initializer, so a name that is not
// registered -- before `InstallNamePlates`, or after a registration that lost
// the name to a duplicate -- answers the same number the registration would
// have installed.  That is what lets a caller take a snapshot unconditionally;
// upstream's comment says its CVars "must be registered before the first
// access" because it has no such answer.
Settings Settings::make() {
    Settings s;
    extensions::console::CVarRegistry& cvars = Cvars();
    s.stacking = cvars.get<int>(kCVarStacking, s.stacking);
    s.band_x = cvars.get<float>(kCVarBandX, s.band_x);
    s.band_y = cvars.get<float>(kCVarBandY, s.band_y);
    s.hitbox_anchor = cvars.get<int>(kCVarHitboxAnchor, s.hitbox_anchor);
    s.hitbox_width_enemy = cvars.get<float>(kCVarHitboxWidthEnemy, s.hitbox_width_enemy);
    s.hitbox_height_enemy = cvars.get<float>(kCVarHitboxHeightEnemy, s.hitbox_height_enemy);
    s.hitbox_width_friend = cvars.get<float>(kCVarHitboxWidthFriend, s.hitbox_width_friend);
    s.hitbox_height_friend = cvars.get<float>(kCVarHitboxHeightFriend, s.hitbox_height_friend);
    s.placement = cvars.get<float>(kCVarPlacement, s.placement);
    s.mouse_mode = cvars.get<int>(kCVarMouseMode, s.mouse_mode);
    s.raise_speed = cvars.get<float>(kCVarRaiseSpeed, s.raise_speed);
    s.lower_speed = cvars.get<float>(kCVarLowerSpeed, s.lower_speed);
    s.pull_speed = cvars.get<float>(kCVarPullSpeed, s.pull_speed);
    s.raise_distance = cvars.get<float>(kCVarRaiseDistance, s.raise_distance);
    s.pull_distance = cvars.get<float>(kCVarPullDistance, s.pull_distance);
    s.occlusion_alpha = cvars.get<float>(kCVarOcclusionAlpha, s.occlusion_alpha);
    s.occlusion_mode = cvars.get<int>(kCVarOcclusionMode, s.occlusion_mode);
    s.non_target_alpha = cvars.get<float>(kCVarNonTargetAlpha, s.non_target_alpha);
    s.alpha_speed = cvars.get<float>(kCVarAlphaSpeed, s.alpha_speed);
    s.inertia = cvars.get<float>(kCVarInertia, s.inertia);
    s.hysteresis_decay = cvars.get<float>(kCVarHysteresisDecay, s.hysteresis_decay);
    s.clamp_mode = cvars.get<int>(kCVarClampMode, s.clamp_mode);
    s.clamp_v_offset = cvars.get<float>(kCVarClampVOffset, s.clamp_v_offset);
    s.clamp_h_offset = cvars.get<float>(kCVarClampHOffset, s.clamp_h_offset);
    s.clamp_filter = cvars.get<int>(kCVarClampFilter, s.clamp_filter);
    s.freeze_mode = cvars.get<int>(kCVarMouseFreeze, s.freeze_mode);
    s.freeze_grace = cvars.get<float>(kCVarMouseFreezeGrace, s.freeze_grace);
    s.freeze_time = cvars.get<float>(kCVarMouseFreezeTime, s.freeze_time);
    return s;
}

// The alpha decision's four reads; see the header for why the set is closed.
// The order is the same as in `make()` so that a CVar added to one and not the
// other is visible as a missing neighbour rather than as a distant omission.
Settings Settings::makeAlpha() {
    Settings s;
    extensions::console::CVarRegistry& cvars = Cvars();
    s.occlusion_alpha = cvars.get<float>(kCVarOcclusionAlpha, s.occlusion_alpha);
    s.occlusion_mode = cvars.get<int>(kCVarOcclusionMode, s.occlusion_mode);
    s.non_target_alpha = cvars.get<float>(kCVarNonTargetAlpha, s.non_target_alpha);
    s.alpha_speed = cvars.get<float>(kCVarAlphaSpeed, s.alpha_speed);
    return s;
}

// The visibility decision's three reads; see the header for why the set is
// closed.  Spelled in `make()`'s order for the same reason `makeAlpha` is.
Settings Settings::makeVisible() {
    Settings s;
    extensions::console::CVarRegistry& cvars = Cvars();
    s.placement = cvars.get<float>(kCVarPlacement, s.placement);
    s.clamp_mode = cvars.get<int>(kCVarClampMode, s.clamp_mode);
    s.clamp_filter = cvars.get<int>(kCVarClampFilter, s.clamp_filter);
    return s;
}

// The header states why this reader exists; this is only the read.  `get` is
// called for its dispatch: it adopts the client's text into the entry, clamps
// it to the registered bounds, and, when the value moved, calls the entry's
// `on_change` -- `Applied`, which writes `distance * distance` into the client's
// merged cap and then dirties the world.  An unchanged read fires nothing, so
// the per-frame caller is what `CVarRegistry::get` is built to take.
//
// The fallback is upstream's initial value: a process in which the name
// was never declared (no distance hook, so `RegisterSettings` skipped it) reads
// and fires nothing, which is why the caller is registered only when the module
// resolved.
void PollDistance() {
    extensions::console::Cvars().get<float>(kCVarDistance, distanceapi::kDefaultDistance);
}

bool RegisterSettings(const SettingsHooks& hooks) {
    bool ok = true;

    // Upstream's order (`NamePlates.cpp:308-369`), with the callback each
    // CVar carries there.  `nameplateDistance` is first in upstream and
    // first here, and its callback both stores the squared value and dirties
    // the world -- upstream's `applyDistance` does the same two.  A
    // caller with no distance module gets the other twenty-eight and no knob
    // that would do nothing.
    //
    // The five `applyDerived` CVars become `DirtyOnly`: upstream's
    // callback recomputes `derived_settings`, and this plugin has no such cache
    // -- `Derived::make` runs from the snapshot at the start of every pass.
    // The effect that has to survive is the reposition request, so that is
    // what the callback is.
    //
    // The slot offsets and the radius clamp are read by the motion pass; a
    // change to any of them changes where a plate is drawn, and `markDirty`
    // makes the client recompute before the next frame rather than after the
    // next pass happens to move something.
    if (hooks.distance != nullptr) {
        ok &= AddCVar<float>(kCVarDistance, distanceapi::kDefaultDistance,
                             distanceapi::kMinimumDistance,
                             distanceapi::kMaximumDistance,
                             Applied<float>(hooks.distance, hooks.dirty));
    }
    ok &= AddCVar<float>(kCVarPlacement, 0.0f, -1.0f, 2.0f, "%.4f", DirtyOnly<float>(hooks.dirty));
    ok &= AddCVar<int>(kCVarMouseMode, 0, 0, kMouseModeMax, DirtyOnly<int>(hooks.dirty));
    ok &= AddCVar<float>(kCVarBandX, 0.7f, 0.1f, 1.0f, DirtyOnly<float>(hooks.dirty));
    ok &= AddCVar<float>(kCVarBandY, 1.0f, 0.1f, 1.5f, DirtyOnly<float>(hooks.dirty));
    ok &= AddCVar<int>(
        kCVarHitboxAnchor, 1, kHitboxAnchorTop, kHitboxAnchorBottom, DirtyOnly<int>(hooks.dirty));
    ok &= AddCVar<float>(kCVarHitboxWidthEnemy, 1.0f, 0.0f, 1.0f, DirtyOnly<float>(hooks.dirty));
    ok &= AddCVar<float>(kCVarHitboxHeightEnemy, 1.0f, 0.0f, 1.0f, DirtyOnly<float>(hooks.dirty));
    ok &= AddCVar<float>(kCVarHitboxWidthFriend, 1.0f, 0.0f, 1.0f, DirtyOnly<float>(hooks.dirty));
    ok &= AddCVar<float>(kCVarHitboxHeightFriend, 1.0f, 0.0f, 1.0f, DirtyOnly<float>(hooks.dirty));
    ok &= AddCVar<float>(kCVarRaiseSpeed, 100.0f, 1.0f, 250.0f, DirtyOnly<float>(hooks.dirty));
    ok &= AddCVar<float>(kCVarLowerSpeed, 100.0f, 1.0f, 250.0f, DirtyOnly<float>(hooks.dirty));
    ok &= AddCVar<float>(kCVarPullSpeed, 50.0f, 1.0f, 250.0f, DirtyOnly<float>(hooks.dirty));
    ok &= AddCVar<float>(kCVarRaiseDistance, 8.0f, 1.0f, 20.0f, DirtyOnly<float>(hooks.dirty));
    ok &= AddCVar<float>(kCVarPullDistance, 0.25f, 0.0f, 0.75f, DirtyOnly<float>(hooks.dirty));
    ok &= AddCVar<float>(kCVarOcclusionAlpha, 1.0f, -1.0f, 1.0f, DirtyOnly<float>(hooks.dirty));
    ok &= AddCVar<int>(kCVarOcclusionMode, 0, 0, 1, DirtyOnly<int>(hooks.dirty));
    ok &= AddCVar<float>(kCVarNonTargetAlpha, 0.5f, 0.0f, 1.0f, DirtyOnly<float>(hooks.dirty));
    ok &= AddCVar<float>(kCVarAlphaSpeed, 0.25f, 0.01f, 1.0f, "%.3f", DirtyOnly<float>(hooks.dirty));
    ok &= AddCVar<float>(kCVarInertia, 1.0f, 0.0f, 20.0f, DirtyOnly<float>(hooks.dirty));
    ok &= AddCVar<float>(
        kCVarHysteresisDecay, 1.0f, 0.25f, 30.0f, DirtyOnly<float>(hooks.dirty));
    ok &= AddCVar<int>(kCVarClampMode, 0, 0, kClampModeMax,
                       Composed<int>(hooks.clamp, hooks.dirty));
    ok &= AddCVar<float>(
        kCVarClampVOffset, 0.01f, 0.0f, 0.05f, DirtyOnly<float>(hooks.dirty));
    ok &= AddCVar<float>(
        kCVarClampHOffset, 0.01f, 0.0f, 0.1f, DirtyOnly<float>(hooks.dirty));
    ok &= AddCVar<int>(kCVarClampFilter, 0, 0, kClampFilterMax, DirtyOnly<int>(hooks.dirty));
    ok &= AddCVar<int>(kCVarMouseFreeze, 0, 0, kFreezeModeMax, DirtyOnly<int>(hooks.dirty));
    ok &= AddCVar<float>(
        kCVarMouseFreezeGrace, 0.15f, 0.0f, 1.0f, "%.3f", DirtyOnly<float>(hooks.dirty));
    ok &= AddCVar<float>(
        kCVarMouseFreezeTime, 0.3f, 0.0f, 2.0f, "%.3f", DirtyOnly<float>(hooks.dirty));
    ok &= AddCVar<int>(
        kCVarStacking, kStackingDefault, -kStackingModeMax, kStackingModeMax,
        Composed<int>(hooks.stacking, hooks.dirty));
    return ok;
}

}  // namespace nameplates
