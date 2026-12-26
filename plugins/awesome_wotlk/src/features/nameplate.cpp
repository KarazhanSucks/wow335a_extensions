// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// Rows 12-15: `C_NamePlate` and its four getters.
//
//     C_NamePlate.GetNamePlates()
//     C_NamePlate.GetNamePlateForUnit(unit)
//     C_NamePlate.GetNamePlateByGUID(guid)
//     C_NamePlate.GetNamePlateTokenByGUID(guid)
//
// The class is upstream's `NamePlates.cpp:238-283` almost line for line.
// What is not is the registry behind it, which is the whole of
// `src/features/plate_registry.{h,cpp}` -- and the reason this file is short:
// every getter is a lookup, and the lookups are there.
//
// Three things about the translation are worth stating here rather than at
// their sites, because they are what a reader comparing the two files will
// notice first:
//
//   * **`C_NamePlate` is a table, and `bridge::Register` cannot make one.**
//     So it goes through `LuaLibs().add`, the class S idiom, and is rebuilt from
//     `ClaimSurface` at the end of every registration burst -- the position the
//     upstream's own `loadInto` call from its `openFrameXML` hook occupies.
//     See `OpenNamePlates` for the push-key-first shape the plugin's one setter
//     forces.
//
//   * **`GetNamePlates` does not use `rawSetI`,** because the plugin binds no such
//     function.  The array is built the way `voice.cpp`'s `PushVoiceList` builds
//     its list: push the integer key, push the value, `setTable(-3)`.  Lua's
//     `settable` and `rawseti` differ only in whether a metatable can intervene,
//     and the table being written is one this function just created, so the
//     distinction cannot be observed.
//
//   * **The `nameplate<N>` token is resolved by the client's parser and here.**
//     Upstream adds its prefix to a `TokenRegistry` the client's own token
//     parser consults through a callsite trampoline; §59 closes the same door
//     in this plugin by hooking the client's name resolver, so
//     `UnitExists("nameplate3")` answers as it does on upstream.
//     `GetNamePlateForUnit` still asks `nameplates::ResolveToken` first and
//     falls back to `clientapi::StringToGuid`; both paths end in the same
//     registry, and §25.3 keeps the history of the deviation.
//
//   * **The token travels the other way too.**  §60 hooks the client's reverse
//     lookup, `Script_GetTokenIDsFromGUID`, and appends `nameplate<N>` to the
//     stock token list, which is upstream's `fillTokens` arm.  That is
//     what makes `UNIT_SPELLCAST_*` -- and every other unit signal -- carry the
//     token an addon's nameplate frame is keyed on, so a cast bar under a
//     non-target plate receives its events.
//
// The three events are declared here and fired from the registry.  A name that
// is never added cannot be fired -- `EventRegistry::idOf` answers unassigned and
// `fire` is silent -- so the adds are as load-bearing as the fires.
//
// What rows 36-39 add is not here: the four `:<plate>.*` methods are installed
// on each frame at creation in upstream, and this plugin does not install
// them until the stacking and occlusion engine that reads their state exists.
// `plate_registry.h` says where each omitted field is accounted for.

#include "features/features.h"

#include "client/aspect_api.h"
#include "client/camera_api.h"
#include "client/client_api.h"
#include "client/combat_api.h"
#include "client/distance_api.h"
#include "client/focus_api.h"
#include "client/frame_api.h"
#include "client/mouse_api.h"
#include "client/nameplate_api.h"
#include "client/rank_api.h"
#include "client/reaction_api.h"
#include "client/token_api.h"
#include "client/token_ids_api.h"
#include "client/visible_api.h"
#include "client/world_api.h"
#include "detour.h"
#include "extensions/framescript.h"
#include "extensions/registries.h"
#include "features/nameplate_alpha.h"
#include "features/nameplate_settings.h"
#include "features/nameplate_visible.h"
#include "features/plate_registry.h"
#include "hook64/hook.h"
#include "log.h"
#include "lua_bridge/bridge.h"
#include "lua_bridge/lua_api.h"

#include <cstdlib>
#include <cstring>
#include <string>

#include <windows.h>

namespace features {
namespace {

using extensions::console::Events;
using extensions::console::LuaLibs;
using extensions::framescript::OnEnter;
using extensions::framescript::OnLeave;
using extensions::framescript::OnUpdate;

// --- the Lua calls, checked ------------------------------------------------
//
// Same thin wrappers the other groups use, and for the same reason: a feature
// must never dereference an unresolved entry point.  `InstallNamePlates` gates
// the group, so in practice these are live when they run.

// Upstream's `lua::checkString` is `luaL_checklstring` and nothing more --
// unlike class O's entry points, whose `isString` test this plugin reproduces as
// `luaL_checktype`, the four nameplate getters in upstream call
// `checkString` directly.  So a number argument is *coerced* here, exactly as it
// is there, and the plugin must not be stricter than the function it translates.
const char* CheckString(lua_State* L, int idx) {
    const luaapi::Api& api = luaapi::Get();
    return api.checkLstring != nullptr ? api.checkLstring(L, idx, nullptr)
                                       : nullptr;
}

// Upstream's `guidArg`: the numeric GUID a string argument spells, in base
// auto-detection (`0x`-prefixed hex or plain decimal), zero when the argument is
// not a string at all.
//
// `strtoull` is upstream's own call and its base-0 semantics are the
// feature: `"0x0000000000000F01"`, `"3841"` and `" 3841"` all name the same
// object, and a token like `"target"` parses as zero -- which the two GUID
// getters then answer nil for.  This is *not* `clientapi::StringToGuid`: the
// upstream deliberately does not accept a unit token at these two entry points.
guid_t GuidArg(lua_State* L) {
    const char* text = CheckString(L, 1);
    return text != nullptr ? std::strtoull(text, nullptr, 0) : 0;
}

// Upstream's `pushPlate`: answer the frame behind a GUID, or nothing.
//
// The null case is upstream's `return 0` -- a GUID no live plate belongs to
// answers no values, not a nil, because a Lua C function returning zero values
// is what an assignment sees as nil and what a `select("#", ...)` sees as zero.
//
// `PushFrame` self-gates on `framesReady()` and pushes nothing when that tier is
// missing, so answering 1 there would claim a value that is not on the stack.
// Declining is the only honest answer: without the registry accessor there is no
// frame a caller could do anything with.  §25.6.
int PushPlate(lua_State* L, guid_t guid) {
    void* plate = nameplates::PlateOf(guid);
    if (plate == nullptr || !luaapi::Get().framesReady()) {
        return 0;
    }
    luaapi::PushFrame(L, plate);
    return 1;
}

// --- the four getters -------------------------------------------------------

int Lua_GetNamePlates(lua_State* L) {
    const luaapi::Api& api = luaapi::Get();
    api.createTable(L, 0, 0);                                   // [t]

    // Without the frame registry every element would be a key with no value,
    // which `setTable(-3)` would read as a key and a value taken from below the
    // function's own frame.  An empty table is the truthful answer: it is what
    // this function returns when no plate is showing, and no reader can tell the
    // two apart because in both cases there is nothing to hand back.
    if (!api.framesReady()) {
        return 1;
    }

    // Upstream writes `rawSetI(l, -2, id++)` after each `pushframe`.  The
    // plugin's setter pops a key and a value, so the key goes on first and the
    // frame on top of it -- `voice.cpp`'s `PushVoiceList` is the same nesting,
    // and this is its one-level form.
    int id = 1;
    for (const nameplates::Entry* entry : nameplates::Entries()) {
        api.pushNumber(L, id);                                  // [t, i]
        luaapi::PushFrame(L, entry->plate);                     // [t, i, frame]
        api.setTable(L, -3);                                    // t[i] = frame
        ++id;
    }
    return 1;
}

int Lua_GetNamePlateForUnit(lua_State* L) {
    const char* token = CheckString(L, 1);
    if (token == nullptr) {
        return 0;
    }

    // Upstream's `object_mgr::string2Guid(token)` reaches the client's
    // token parser, which in upstream has this plugin's `nameplate` prefix
    // registered inside it.  The plugin's parser does not, so the one prefix this
    // class owns is resolved first and everything else -- `"target"`, a bare
    // hex GUID -- is handed to the same wrapper upstream's function calls.
    // §25.3.
    guid_t guid = 0;
    if (!nameplates::ResolveToken(token, &guid)) {
        guid = clientapi::StringToGuid(token);
    }
    return PushPlate(L, guid);
}

int Lua_GetNamePlateByGUID(lua_State* L) {
    return PushPlate(L, GuidArg(L));
}

int Lua_GetNamePlateTokenByGUID(lua_State* L) {
    const guid_t guid = GuidArg(L);
    if (guid == 0) {
        return 0;
    }

    // `"none"` for a GUID no plate names -- upstream's `getToken` answers
    // it for every id outside the registry, and the string is load-bearing
    // because the client's own token parser accepts it as a unit id.
    const luaapi::Api& api = luaapi::Get();
    if (api.pushString == nullptr) {
        return 0;
    }
    api.pushString(L, nameplates::TokenOf(guid));
    return 1;
}

// --- C_NamePlate ------------------------------------------------------------

int OpenNamePlates(lua_State* L) {
    // The session boundary, before the table is rebuilt.  `ClaimSurface` runs
    // this opener at the end of every registration burst and on the first
    // registration that sees the client replace its Lua state; the registry
    // clears on a *different* state and on the first one, and does nothing on
    // a repeat claim inside one session.  That is the plugin's replacement for
    // upstream's two wipe hooks -- `plate_registry.h` has the argument
    // and §25.4 the measured pool behind it.
    nameplates::ObserveState(L);

    const luaapi::Api& api = luaapi::Get();
    static constexpr struct {
        const char* name;
        lua_CFunction func;
    } kFunctions[] = {
        {"GetNamePlates", &Lua_GetNamePlates},
        {"GetNamePlateForUnit", &Lua_GetNamePlateForUnit},
        {"GetNamePlateByGUID", &Lua_GetNamePlateByGUID},
        {"GetNamePlateTokenByGUID", &Lua_GetNamePlateTokenByGUID},
    };

    // `voice.cpp`'s `OpenTable`, in its one-table form: the key goes on first
    // and the table on top of it, because the plugin's only setter is the raw
    // store the client's own `Register` ends in and it takes the key from the
    // stack.  `setField`/`setGlobal` would need a second setter for the same
    // result.
    api.pushString(L, "C_NamePlate");                           // [key]
    api.createTable(L, 0, 4);                                   // [key, t]
    for (const auto& entry : kFunctions) {
        api.pushString(L, entry.name);                          // [key, t, k]
        api.pushCClosure(L, entry.func, 0);                     // [key, t, k, v]
        api.setTable(L, -3);                                    // t[k] = v
    }
    api.setTable(L, luaapi::kGlobalsIndex);                     // globals[key] = t
    return 0;
}

// --- the replacement pass, and the hook that feeds it -----------------------
//
// Upstream's `CGWorldFrame::updateNamePlatePositions_hook` is a full
// replacement: its detour runs `EntryManager::update(self)` and never calls the
// trampoline.  The x64 function wowdecomp names
// `CGUnit_C::UnitNameplatesReposition` takes the world frame in rcx (the world
// update's own `mov rcx, rdi`, the design notes), which is upstream's `self`,
// so the detour has the same shape.
hook64::Hook g_reposition_hook;

void DetourReposition(void* world_frame) {
    nameplates::Update(world_frame, GetTickCount64());
}

// Attach the replacement and overwrite the two bytes the client's own
// every-frame path would otherwise keep: its dirty-bit clear and its plate
// level assignment.  All three or none.
//
// The clear: the pass sets the bit at the end of every frame, and the client's
// clear runs immediately after the call returns, so a hook with the clear still
// in place would run once and then wait for some other code to dirty the frame
// -- the opposite of what upstream's every-frame engine asks for.
//
// The level: the pass assigns every plate's level from the registry (entries *
// 10, descending), and `CGNamePlateFrame::OnLayerUpdate` assigns the client's
// own (10, or 20 for the locked target) when the strata walk reaches the plate.
// On the pass's high levels the walk reaches the plate *after* it has passed
// the children that reset drags down -- an addon's cast bar among them -- so
// their `OnUpdate` never runs again and the bar freezes.  Upstream removes
// the assignment (`plateLevel_site`) for the same reason.  §62 is the
// measurement.
//
// The level site is written before the clear so a failure there leaves the
// client's dirty gate intact.  If the clear fails after the level bytes are
// written, the hook is removed and the pass stops running; the skipped level
// assignment is then harmless, because every plate keeps the level the pass's
// last frame gave it and no later write moves a child below the walk.
//
// `InstallQuiesced`, not `Install`: this runs from the bridge's first
// registration, when the client's threads are up.  A refusal is survivable and
// is the caller's cue to keep the timer fallback.
bool InstallReplacementPass(std::string& error) {
    if (!frameapi::Ready() || !worldapi::Ready()) {
        error = !frameapi::Ready() ? "the frame layout did not resolve"
                                   : "the world frame did not resolve";
        return false;
    }
    if (!g_reposition_hook.InstallQuiesced(
            frameapi::Get().reposition,
            reinterpret_cast<void*>(&DetourReposition), error)) {
        return false;
    }
    if (!frameapi::NopPlateLevelCall()) {
        error = "the client's plate level assignment could not be overwritten";
        std::string ignored;
        g_reposition_hook.Remove(ignored);
        return false;
    }
    if (!worldapi::NopDirtyClear()) {
        error = "the client's dirty-bit clear could not be overwritten";
        std::string ignored;
        g_reposition_hook.Remove(ignored);
        return false;
    }
    return true;
}

// --- the alpha decision, inside the client's own layer update ---------------

// The stub's C side.  Called with the client's unit in the first argument and
// the frame it is updating in the second -- `nameplate_alpha.h`'s stub moves
// `rax` and `rdi` there -- and answers the byte the block's shared arm hands
// the frame's setter.
//
// Upstream's lambda, read against this plugin:
//
//   * `unit == nullptr || unit->nameplate_ == nullptr` is the caller's null
//     unit; the frame cannot be null, because it is the object whose layer
//     update is running.  255 is upstream's answer and leaves the fresh
//     byte alone, as its early return does.
//   * `unit->getGuid()` is `clientapi::EntryGuid`, the same entry read §21
//     measured and the block itself compares.
//   * `object_mgr::getTargetGuid()` is the locked-target cell the block's own
//     span loads -- not a second binding of the same static, and not the token
//     parser `Update` uses for its clamp filter.
//   * `plate->isOpaque()`, `plate->isFresh()` and `plate->alpha_self_` are the
//     three bytes on the frame; the alpha is at `alphaSelfOffset`, the other
//     two through `plate_registry`'s accessors.
//   * `CGNamePlateFrame::focus` is `focusapi::IsFocus(frame)`, upstream's
//     `plate == CGNamePlateFrame::focus` over §44's binding.  The module adds
//     one null guard upstream does not need: this plugin looks plates up by
//     GUID, so an absent token is a null plate, and a null plate must not equal
//     an empty focus cell.  Every call site with a plate has a non-null one, so
//     the guard changes nothing upstream can observe.
//   * `game_ui::inCombatLockdown()` is `combata::InCombatLockdown`, the
//     upstream's function translated over the bound `CSimpleTop` singleton.
//     §43 is the binding and its derivation.
//   * The camera and the trace are `cameraapi::Occluded`, which is the
//     upstream's `CGCamera::get{}()` block: a null frame, a null camera or a
//     refused unit position leaves the block unentered, exactly as its
//     null-camera arm does.
//   * `CGWorldFrame::get() != nullptr ? sceneDelta(wf) : 1/60` is
//     `worldapi::CurrentWorldFrame` and its `scene_time_`.
//
// The one write upstream makes here is `plate->setFresh(false)`, and it
// happens only when the decision says the plate was fresh -- which is the same
// branch that returns the target without interpolating.
uint8_t AlphaForUnit(void* unit, void* frame) {
    if (unit == nullptr || frame == nullptr) {
        return 255;
    }

    const nameplateapi::Targets& t = nameplateapi::Get();
    const nameplates::Settings settings = nameplates::Settings::makeAlpha();
    const nameplates::Derived d = nameplates::Derived::make(settings);

    void* const world_frame = worldapi::CurrentWorldFrame();

    nameplates::AlphaInputs in;
    in.guid = clientapi::EntryGuid(unit);
    std::memcpy(&in.target_guid, t.alphaTargetGuidCell, sizeof in.target_guid);
    std::memcpy(&in.current,
                static_cast<const uint8_t*>(frame) + t.alphaSelfOffset,
                sizeof in.current);
    in.fresh = nameplates::IsFresh(frame);
    in.opaque = nameplates::IsOpaque(frame);
    in.is_focus = focusapi::IsFocus(frame);
    in.occluded = cameraapi::Occluded(world_frame, unit);
    in.in_combat = combata::InCombatLockdown();

    in.have_world_frame = world_frame != nullptr;
    if (world_frame != nullptr) {
        in.scene_time = worldapi::SceneTimeOf(worldapi::Get(), world_frame);
    }

    const nameplates::AlphaDecision decision =
        nameplates::DecideAlpha(settings, d, in);
    if (decision.clear_fresh) {
        nameplates::SetFresh(frame, false);
    }
    return decision.alpha;
}

// Install the alpha hook: allocate the stub within a `jmp rel32` of the block,
// write it, publish it, and overwrite the block's first five bytes.
//
// A whole instruction is displaced: `test rax, rax` is three bytes and
// `je rel8` two, and the block's entry is exactly those five.  The stub never
// returns to the block -- it hands control to the `mov rcx, rdi; call setAlpha`
// the two arms share, which is where the client would have gone with its own
// byte in `dl`.
//
// `detour::InstallJump` routes through a thunk near the site for the reason
// `detour.h` states: the plugin and the client may be gigabytes apart.  The
// jump lands on the stub, whose tail is an indirect jump to the continuation,
// so both halves of the route are address-space independent.
//
// This runs on the UI thread from `FirstRegistration`, the same thread that
// runs the layer updates, so the five bytes are never observed half-written by
// a thread executing them; that is the same claim §39's replacement hook makes,
// and the reason neither needs `hook64`'s suspend-the-world installation.
bool InstallAlphaHook(std::string& error) {
    const nameplateapi::Targets& t = nameplateapi::Get();
    if (t.alphaBlock == nullptr || t.alphaContinuation == nullptr) {
        error = "the alpha decision block did not resolve";
        return false;
    }

    uint8_t* const stub =
        detour::AllocateNear(t.alphaBlock, nameplates::kAlphaStubSize);
    if (stub == nullptr) {
        error = "no executable memory within reach of the alpha decision block";
        return false;
    }
    nameplates::BuildAlphaStub(stub, &AlphaForUnit, t.alphaContinuation);
    if (!FlushInstructionCache(GetCurrentProcess(), stub,
                               nameplates::kAlphaStubSize)) {
        error = "the alpha stub could not be published to the instruction cache";
        return false;
    }
    if (!detour::InstallJump(t.alphaBlock, stub, detour::kJmpLen)) {
        error = "the alpha decision block could not be overwritten";
        return false;
    }
    return true;
}

// --- the visibility decision, inside the client's own visibility check ------
//
// Upstream's `isVisible_hook` (`NamePlates.cpp:48-75`).  On the
// standalone shape the client kept the block as a function and this replaces
// it at the entry; on the inlined shape the block is part of
// `NamePlateVisible` and the plugin overwrites the five-byte `lea rdx,[rsp+d]`
// before its name-position call with a jump to `BuildVisibleStub`'s code,
// which runs this function and hands control to the client's own continuation
// or false arm.
//
// Upstream's inputs, read against this plugin:
//
//   * `unit->getNamePosition` is `clientapi::ObjectNamePosition` (§15).  A
//     refused vtable entry answers false with a zeroed position; there is
//     then nothing to place a plate at, so the answer is false.
//   * `kSettings->placement` is `Settings::makeVisible()`'s placement -- the
//     same `nameplatePlacement` the client's own 0.6666667 is replaced with.
//   * `wf->getScreenCoords` and `wf->rect_` are `visibleapi::GetScreenCoords`
//     and `visibleapi::RectExtents`, derived from the callee's own body
//     (§46), so the rect is the one the call measured against.
//   * `unit->getGuid()`, `object_mgr::getTargetGuid()` and
//     `game_ui::inCombatLockdown()` are the three readers §21, §45 and §43
//     already bind; `unit->getCreatureRank()` is §30's.
//   * `math::ndcToDdc`'s aspect normal is `aspectapi`'s.  A client whose
//     aspect setter did not resolve leaves the margin at zero rather than at
//     a made-up ratio -- the same direction `Entry::updVis` fails in -- and
//     the clamp modes below are unaffected.
//
// The out position is the caller's own pointer, as it is in upstream: the
// client's continuation reads it on the visible arm, and the margin test reads
// it after a positive mask.  A false answer leaves it as the callee left it,
// which is what the client's own block would have done.
bool VisibleForUnit(void* unit, void* world_frame, clientapi::Vec3f* out) {
    if (unit == nullptr || world_frame == nullptr || out == nullptr) {
        return false;
    }

    clientapi::Vec3f world_pos{};
    if (!clientapi::ObjectNamePosition(unit, world_pos)) {
        return false;
    }

    const nameplates::Settings settings = nameplates::Settings::makeVisible();
    world_pos.z += settings.placement;

    int mask = 0;
    if (visibleapi::GetScreenCoords(world_frame, world_pos, out, &mask)) {
        return true;
    }

    nameplates::VisibleInputs in;
    in.mask = mask;
    in.x = out->x;
    in.y = out->y;
    visibleapi::RectExtents(world_frame, in.rect_width, in.rect_height);
    in.aspect_width = 0.0f;
    in.aspect_height = 0.0f;
    if (aspectapi::Ready()) {
        const aspectapi::Normal normal = aspectapi::AspectNormal();
        in.aspect_width = normal.width;
        in.aspect_height = normal.height;
    }
    in.guid = clientapi::EntryGuid(unit);
    in.target_guid = nameplateapi::TargetGuid();
    in.in_combat = combata::InCombatLockdown();
    in.rank = rankapi::GetCreatureRank(unit);

    return nameplates::DecideVisible(settings, in);
}

hook64::Hook g_visible_hook;

// Install the replacement.  The standalone shape is a function hook; the
// inlined shape is one five-byte instruction overwritten, with the stub
// allocated within a `jmp rel32` of it and published before the overwrite.
//
// This runs on the UI thread from `InstallNamePlates`, the same thread that
// runs the visibility block, so the five bytes are never observed half-written
// by a thread executing them; that is the claim §39 and the alpha hook make,
// and the reason none of them needs `hook64`'s suspend-the-world installation.
bool InstallVisibleHook(std::string& error) {
    if (!visibleapi::Ready()) {
        error = "the client's visibility block did not resolve";
        return false;
    }
    const visibleapi::Targets& t = visibleapi::Get();

    if (t.standalone()) {
        return g_visible_hook.InstallQuiesced(
            t.function, reinterpret_cast<void*>(&VisibleForUnit), error);
    }

    if (t.patch == nullptr || t.continuation == nullptr || t.deny == nullptr) {
        error = "the inlined visibility block has no patch site";
        return false;
    }
    uint8_t* const stub =
        detour::AllocateNear(t.patch, nameplates::kVisibleStubSize);
    if (stub == nullptr) {
        error = "no executable memory within reach of the visibility block";
        return false;
    }
    nameplates::BuildVisibleStub(stub, &VisibleForUnit, t.continuation, t.deny,
                                 t.unitRegister, t.worldFrameRegister,
                                 t.outRegister);
    if (!FlushInstructionCache(GetCurrentProcess(), stub,
                               nameplates::kVisibleStubSize)) {
        error = "the visibility stub could not be published to the instruction "
                "cache";
        return false;
    }
    if (!detour::InstallJump(t.patch, stub, detour::kJmpLen)) {
        error = "the inlined visibility block could not be overwritten";
        return false;
    }
    return true;
}

// --- the reaction-change fan-out, outside the client's own update -----------
//
// Upstream's `CGUnit_C::updateReaction_hook` runs the client's function
// and then asks the registry which entries the change touched:
//
//     AW_HOOK_BIND(CGUnit_C::updateReaction_hook, [](CGUnit_C* self,
//                                                    char update_all) {
//         const int result = self->updateReaction(update_all);
//         kPlates->onReactionChanged(self);
//         return result;
//     });
//
// §41's scan found the x64 function, and this is the same shape: the detour
// calls the trampoline first, so the client's own name-colour update, its
// signal of 49 and its visible-object walks all run in their own order, and
// only then re-reads the reaction bit.  The return value is passed through
// because upstream's binding passes it through; the client leaves a value
// in `eax`, and a detour that dropped it would change what the caller sees for
// a reason unrelated to nameplates.
using ReactionFn = int (*)(void*, char);
hook64::Hook g_reaction_hook;

int DetourReaction(void* unit, char update_all) {
    const int result = g_reaction_hook.Original<ReactionFn>()(unit, update_all);
    nameplates::OnReactionChanged(unit);
    return result;
}

// `InstallQuiesced`, for the replacement pass's reason: this runs from the
// bridge's first registration, when the client's threads are up.  The function
// is called from whatever thread the client's object update runs on -- the
// upstream hooks it the same way, and the fan-out is upstream's -- so
// the install has to be safe rather than merely happen to be.
bool InstallReactionHook(std::string& error) {
    const nameplateapi::Targets& t = nameplateapi::Get();
    if (t.updateReaction == nullptr) {
        error = "the reaction-change function did not resolve";
        return false;
    }
    return g_reaction_hook.InstallQuiesced(
        t.updateReaction, reinterpret_cast<void*>(&DetourReaction), error);
}

// --- the setter hook, the plate the cursor picks ----------------------------
//
// Upstream's `CGUnit_C::setNamePlateFocus_hook` (`NamePlates.cpp:78-99`):
// the other full replacement in this group, and the closing of the last mouse
// input.  The client's own picker -- the `s_namePlates` walk inside
// `SetNamePlateFocus`, which tests the layout frame's rect through
// `isAtTargetPos` -- is never called; this function is the whole body.
//
// Upstream declares the target `eCdecl` with one argument
// (`CGUnit_C.h:200`), and the 32-bit body agrees: it reads `[ebp+8]` and never
// touches `ecx`, so there is no `this` pointer to declare.  That is the one
// place in this hook where the calling convention is not the obvious one.
//
// Each input, read against this plugin:
//
//   * `CGInputControl::get{}()` and the busy gate are `mouse_api`'s singleton
//     and `control_flags_` (§48).  Upstream returns when the control is
//     null *or* any busy bit is set -- the gate is the client's "a mouse button
//     owns the cursor" test, and returning leaves the focus where it is.
//   * `kPlates->pickPlate<ClickLogic>` is `nameplates::PickPlate`, with the
//     mode from `Derived::mouse_mode` in upstream's order: enemy first,
//     then friend, then the plain walk.
//   * `CGNamePlateFrame::focus`'s exchange is `focusapi::ExchangeFocus`, which
//     performs lose/store/gain and answers whether the cell changed.  The
//     upstream's `markDirty()` is inside the changed arm, so the call is gated
//     on that answer and not made on an unchanged cell.
//   * `hoverPlate(prio, pos)` is `nameplates::HoverPlate`; its focus argument
//     is the plate just picked, not the old cell -- upstream passes
//     `prio`.
//
// The settings are snapshotted once per call, the rule every entry point in
// this plugin follows: `Settings::make()` reads every CVar, and the picker's
// hitbox test and the freeze test must see one snapshot.
hook64::Hook g_focus_setter_hook;

void DetourFocusSet(const float* pos) {
    const mouseapi::Targets& m = mouseapi::Get();
    const void* const control = mouseapi::Control();
    if (control == nullptr ||
        (mouseapi::FlagsOn(m, control) & mouseapi::kMouseBusyFlags) != 0) {
        return;
    }

    const nameplates::Settings settings = nameplates::Settings::make();
    const nameplates::Derived d = nameplates::Derived::make(settings);
    nameplates::ClickLogic logic = nameplates::ClickLogic::eNone;
    if (nameplates::hasFlag(d.mouse_mode,
                            nameplates::MouseMode::eClickThruEnemy)) {
        logic = nameplates::ClickLogic::eThruEnemy;
    } else if (nameplates::hasFlag(d.mouse_mode,
                                   nameplates::MouseMode::eClickThruFriend)) {
        logic = nameplates::ClickLogic::eThruFriend;
    }

    const guid_t target_guid = nameplateapi::TargetGuid();
    const bool in_combat = combata::InCombatLockdown();
    void* const prio = nameplates::PickPlate(
        nameplates::Entries(), settings, target_guid, in_combat, pos, logic);

    if (focusapi::ExchangeFocus(prio)) {
        worldapi::MarkDirty();
    }

    if (settings.freezeActive(in_combat)) {
        nameplates::SetHover(nameplates::HoverPlate(
            nameplates::Entries(), settings, target_guid, prio, pos));
    }
}

// Install the replacement.  `mouse_api` owns the setter's address and
// `focus_api` owns the cell the exchange writes; both derive the body from the
// same unique gate, so a disagreement between the two is a derivation fault
// and refusing is the only honest answer.  `frame_api` is the hit test the
// picker stands on; without it every plate reads as not under the cursor and
// the hook would clear the focus on every call.
//
// `InstallQuiesced`, for the reason the other runtime hooks give: this runs
// from the bridge's first registration, when the client's own threads are up.
bool InstallFocusSetterHook(std::string& error) {
    if (!mouseapi::Ready() || !focusapi::Ready() || !frameapi::Ready() ||
        !nameplateapi::Ready()) {
        error = !mouseapi::Ready()  ? "the input control did not resolve"
                : !focusapi::Ready() ? "the focus cell did not resolve"
                : !frameapi::Ready() ? "the frame hit test did not resolve"
                                     : "the nameplate class did not resolve";
        return false;
    }
    if (mouseapi::Get().setter == nullptr ||
        mouseapi::Get().setter != focusapi::Get().setter) {
        error = "the two derivations disagree about the focus setter's body";
        return false;
    }
    return g_focus_setter_hook.InstallQuiesced(
        mouseapi::Get().setter, reinterpret_cast<void*>(&DetourFocusSet),
        error);
}

// --- the client's own token parser, and the one prefix ----------------------
//
// Upstream's `TokenRegistry` is consulted by the *client's* unit-token
// parser, from a callsite trampoline inside `getGuidFromUnitId`
// (`Extensions.cpp:128-147`), which is why `UnitExists("nameplate3")` works
// there.  §25.3 recorded that this plugin had no such hook; §59 binds the x64
// client's corresponding entry, `Script_GetGUIDFromString`, and this detour is
// the registry's answer at that door.
//
// `Script_GetGUIDFromString(const char** name, WOWGUID* guid)` is what
// `Script_GetGUIDFromToken` calls for a token none of its keywords claimed.
// It advances `*name` past the name it matched, and the caller then applies
// the `-target`/`-pet` suffixes from wherever it was left
// (`ScriptEvents.cpp:176-192`).  The detour consumes `nameplate<N>` and leaves
// the pointer exactly where a matched name would, so those suffixes keep
// working; every other token reaches the trampoline untouched -- including a
// string that merely begins with the prefix but is not followed by digits,
// which upstream's resolver also claims and answers zero for.
using FromStringFn = bool (*)(const char**, guid_t*);
hook64::Hook g_token_hook;

bool DetourFromString(const char** name, guid_t* guid) {
    if (nameplates::ConsumeToken(name, guid)) {
        return true;
    }
    return g_token_hook.Original<FromStringFn>()(name, guid);
}

// `InstallQuiesced`, for the runtime hooks' reason: this runs from the bridge's
// first registration, when the client's threads are up, and the resolver is
// called from whatever thread evaluates a unit token.  A refusal is survivable
// -- `GetNamePlateForUnit` still resolves the token through `ResolveToken` --
// but every other unit consumer keeps the client's answer, which for a
// nameplate token is "no such unit".
bool InstallTokenHook(std::string& error) {
    if (!tokenapi::Ready()) {
        error = "the client's name resolver did not resolve";
        return false;
    }
    return g_token_hook.InstallQuiesced(
        tokenapi::Get().fromString,
        reinterpret_cast<void*>(&DetourFromString), error);
}

// --- the other direction: the tokens a GUID answers to ----------------------
//
// `Script_GetTokenIDsFromGUID(const WOWGUID&, int32_t* count)` is what every
// unit signal asks before it fires.  It fills the client's static list with
// the stock tokens a GUID answers to -- `player`, `pet`, `party1`, `target`,
// ... -- and `Script_SendUnitSpellSignal` fires one `UNIT_SPELLCAST_*` per
// entry with that string as the unit argument (`ScriptEvents.cpp:947-972`).
// A nameplate GUID is none of the stock entries, so the list came back with no
// token for it and no cast event ever named a non-target plate.
//
// Upstream's answer is the same shape as §59's, read backwards:
// `getTokensFromGuid_hook` calls the client's body and then
// `TokenRegistry::fillTokens` (`Extensions.cpp:128-133`), which appends the
// registered token into the next free slot, stopping at eight and truncating
// at `sizeof(s_tokenBuffers[0]) - 1` (`Extensions.cpp:72-91`).  This detour is
// that append.  The slot's text is the registry's own `Token(id)`, so the
// event's unit argument is byte-for-byte the string `NAME_PLATE_UNIT_ADDED`
// delivered and the addon's `self.unit ~= unit` filter matches.
//
// The count and the capacity are the client's: the body has just written
// `*count` entries into its static `s_tokenIDs[8]`, checked by
// `tokenidsapi::CheckIn` before this hook could install, and a list already at
// eight stays at eight -- upstream's own `if (*size >= 8) break`.  The
// store itself is `nameplates::AppendToken`, upstream's `fillTokens`
// beside its `resolveGuid`; the constants are `token_ids_api.h`'s, because the
// capacity and the buffer are the client's facts and not this file's.
using GetTokenIdsFn = char** (*)(const guid_t*, int32_t*);
hook64::Hook g_token_ids_hook;

char** DetourTokenIds(const guid_t* guid, int32_t* count) {
    char** const tokens = g_token_ids_hook.Original<GetTokenIdsFn>()(guid, count);

    // §61's first two counters.  The call is counted before the guards so the
    // summary can say "the hook ran and every call had a null argument",
    // which is a different failure from "the hook was never entered"; the hit
    // is counted after the append so its before/after carry the list's size
    // as this detour found it and as the client's caller is about to read it.
    nameplates::RecordTokenCall(guid != nullptr ? *guid : 0,
                                count != nullptr ? *count : -1);
    if (tokens == nullptr || count == nullptr || guid == nullptr) {
        return tokens;
    }
    const int id = nameplates::TokenIdOf(*guid);
    if (id < 0) {
        return tokens;
    }
    const int32_t before = *count;
    const bool appended = nameplates::AppendToken(
        tokens, count, nameplates::Token(static_cast<size_t>(id)),
        tokenidsapi::kTokenCapacity, tokenidsapi::kTokenBufferSize);
    nameplates::RecordTokenHit(*guid, id, before, *count, appended);
    return tokens;
}

// `InstallQuiesced` for §59's reason: the client's unit signals call this from
// whatever thread resolves a unit, and this install runs from the bridge's
// first registration with the client's threads up.  A refusal costs the
// nameplate's cast events and nothing else -- the token parser hook above still
// resolves the forward direction, and every other token consumer is untouched.
bool InstallTokenIdsHook(std::string& error) {
    if (!tokenidsapi::Ready()) {
        error = "the client's unit-token list did not resolve";
        return false;
    }
    return g_token_ids_hook.InstallQuiesced(
        tokenidsapi::Get().entry,
        reinterpret_cast<void*>(&DetourTokenIds), error);
}

}  // namespace

void InstallNamePlates() {
    // Two modules, and each is named rather than inferred: the RTTI chain that
    // finds the class, its allocator and its two member offsets, and the object
    // layer that turns the GUID on a frame into the unit whose plate slot says
    // whether the frame is still showing.  A registry with the first and not the
    // second would walk the pool and adopt nothing; with the second and not the
    // first it would have no pool to walk.
    //
    // The group is refused whole rather than registered half-empty, which is
    // class O's rule: an API that answers nil to every question is not
    // distinguishable at the call site from a client with no nameplates
    // showing, and the difference matters to the addon that is debugging why.
    const clientapi::Api& client = clientapi::Get();
    if (!nameplateapi::Ready() || client.objectGet == nullptr) {
        wslog::Warn("C_NamePlate not registered: %s",
                    !nameplateapi::Ready()
                        ? "the nameplate class did not resolve"
                        : "the client object layer did not resolve");
        return;
    }

    // The token table, before anything can ask for one: `Init` is where
    // `"nameplate1"` through `"nameplate768"` come from, and a getter that ran
    // first would answer `"none"` for a plate that exists.
    nameplates::Init(nameplates::kMaxPlates);

    // The client's own parser, so that a nameplate token resolves wherever a
    // unit id is accepted -- `UnitExists`, `UnitName`, `UnitIsPlayer`, the
    // secure templates' own unit checks and every other consumer, not just the
    // one getter that asks the registry directly (§59).  Installed after
    // `Init` because the first token that arrives has to find the table; it
    // depends on no other hook in this group and fails on its own.
    std::string token_error;
    if (InstallTokenHook(token_error)) {
        wslog::Info(
            "the nameplate token parser is on: Script_GetGUIDFromString %p "
            "hooked",
            static_cast<void*>(tokenapi::Get().fromString));
    } else {
        wslog::Warn(
            "the nameplate token parser could not be installed (%s); only "
            "C_NamePlate.GetNamePlateForUnit will resolve a nameplate token",
            token_error.c_str());
    }

    // The reverse direction, and the one a cast bar watches: the client's own
    // unit signals carry only the tokens this function hands them, and a
    // nameplate GUID has none of the stock ones.  Also after `Init`, for the
    // same reason -- `TokenIdOf` is what the append asks, and it has to find
    // the plate the first event is about (§60).
    std::string token_ids_error;
    if (InstallTokenIdsHook(token_ids_error)) {
        wslog::Info(
            "the nameplate event token hook is on: Script_GetTokenIDsFromGUID "
            "%p appends a nameplate token",
            static_cast<void*>(tokenidsapi::Get().entry));
    } else {
        wslog::Warn(
            "the nameplate event token hook could not be installed (%s); "
            "UNIT_SPELLCAST_* will not name a nameplate",
            token_ids_error.c_str());
    }

    // The three events, spelled in `plate_registry.h`.  Adding them here rather
    // than at each fire site is the registry's contract: `EventRegistry::add`
    // assigns the ids, and `fire` on an unadded name is deliberately silent.
    for (const char* name : {nameplates::kEventCreated,
                             nameplates::kEventUnitAdded,
                             nameplates::kEventUnitRemoved}) {
        Events().add(name);
    }

    // The nameplate CVars (`NamePlates.cpp:308-369`), all twenty-nine when the
    // distance module resolved and twenty-eight when it did not, in one call:
    // the settings module owns their names, defaults, ranges and formats, and
    // `Settings::make()` reads those same names back.  Splitting the table
    // across two translation units is what would let a default and the reading
    // of it drift.
    //
    // The stacking and clamp CVars carry a refresh before the dirty.  Each
    // has its decision over every live entry -- `RefreshStacking` and
    // `RefreshClamping` -- and the composed callback is upstream's
    // `applyStackingMode` / `applyClampMode`, which run their refresh and
    // then `markDirty`.
    //
    // Registration is not gated on the reaction API being resolved.  The
    // stacking decision degrades to "every unit is unfriendly" without it --
    // safe, and the only mode where that is visible is `eFriendly` -- while
    // refusing the whole group would take four getters away over a predicate
    // only one decision uses.  The warn is the whole response.
    nameplates::SettingsHooks settings_hooks;
    settings_hooks.dirty = &worldapi::MarkDirty;
    settings_hooks.stacking = &nameplates::RefreshStacking;
    settings_hooks.clamp = &nameplates::RefreshClamping;

    // `nameplateDistance`, only when the cell it writes resolved.  The hook is
    // a captureless lambda rather than `distanceapi::SetDistance` itself
    // because `SetDistance` answers whether it wrote, and the registry's
    // callback answers nothing; the bool has no reader here.  When the module
    // refused, the hook stays null and `RegisterSettings` leaves the CVar out,
    // which is upstream's set minus the one knob this release cannot
    // honour.
    if (distanceapi::Ready()) {
        settings_hooks.distance = [](float distance) {
            distanceapi::SetDistance(distance);
        };
        // The reader the CVar would otherwise not have.  Upstream's CVar
        // registry hands the client a handler, so its `applyDistance` runs on
        // the client's `SetCVar` itself; this plugin's `cvarapi::Register` passes
        // a null handler and notices a foreign assignment on the next read
        // (`extensions/registries.h`, `CVarRegistry::get`).  Every other
        // nameplate CVar has a per-frame reader -- the `Settings` snapshots,
        // the `plate_registry` getters -- and `nameplateDistance` is not a
        // `Settings` field in either implementation, because its only consumer
        // is the client's own visibility compare.  Without this tick the
        // callback runs once, at registration, and the settings page's slider
        // never reaches the cell.  `interact`'s tick reads its CVar for the
        // same reason, and an unchanged read fires nothing, so a tick is the
        // intended caller.
        OnUpdate().add(&nameplates::PollDistance);
    } else {
        wslog::Warn("C_NamePlate: the nameplate distance cap did not resolve; "
                    "nameplateDistance is not registered");
    }

    if (!nameplates::RegisterSettings(settings_hooks)) {
        wslog::Warn("C_NamePlate: one or more nameplate CVars were already declared");
    }
    if (!reactionapi::Ready()) {
        wslog::Warn("C_NamePlate: the unit reaction API is not resolved; every "
                    "plate will read as unfriendly");
    }
    if (!rankapi::Ready()) {
        wslog::Warn("C_NamePlate: the unit classification API is not resolved; "
                    "every plate will read as normal rank");
    }

    // The table.  Not registered here for the reason class S gives: a table
    // needs a Lua state, the state does not exist until the client makes one,
    // and it is destroyed on every world entry.  The bridge's claim rebuilds it
    // from this list at the end of every registration burst.  The opener is
    // also where the registry observes the session boundary, which is why this
    // is the one entry below that is more than a table build.
    LuaLibs().add(&OpenNamePlates);

    // The replacement pass, which is upstream's whole positioning engine:
    // the walk, the motion, the client calls and the dirty bit, run from the
    // client's own per-frame gate instead of from a timer.  It is installed
    // only when both modules whose numbers it calls through have resolved; a
    // refusal keeps the previous behaviour -- the registry follows the client
    // and the getters answer, but the plates stay where the client put them.
    std::string pass_error;
    if (InstallReplacementPass(pass_error)) {
        wslog::Info(
            "the nameplate replacement pass is on: reposition %p hooked, "
            "dirty clear %p (%zu bytes) nop'd",
            static_cast<void*>(frameapi::Get().reposition),
            static_cast<void*>(worldapi::Get().dirtyClear),
            worldapi::Get().dirtyClearSize);
    } else {
        wslog::Warn(
            "the nameplate replacement pass could not be installed (%s); the "
            "registry will follow the client from the update timer and the "
            "plates will be placed by the client's own pass",
            pass_error.c_str());
        // The timer fallback.  `Refresh` self-gates on the allocator being
        // resolved and on the token table being non-empty; the frame tick it
        // rides on is `framescript`'s.
        OnUpdate().add(&nameplates::Refresh);
    }

    // The alpha decision, independent of the replacement pass: the client calls
    // the block on every plate frame's layer update either way, and the hook
    // replaces its answer with upstream's lambda.  A refusal leaves the
    // client's own target/non-target pair in place -- the plates keep being
    // drawn, just without the non-target floor, the occlusion scale or the
    // interpolation.  It is a separate install because the two features fail
    // independently: this one needs nothing the pass needs beyond the block
    // §40's derivation found, and the pass needs nothing of this.
    std::string alpha_error;
    if (InstallAlphaHook(alpha_error)) {
        wslog::Info(
            "the nameplate alpha decision is on: block %p, continuation %p, "
            "setter %p",
            static_cast<void*>(nameplateapi::Get().alphaBlock),
            static_cast<void*>(nameplateapi::Get().alphaContinuation),
            static_cast<void*>(nameplateapi::Get().setAlpha));
    } else {
        wslog::Warn(
            "the nameplate alpha decision could not be installed (%s); plates "
            "keep the client's own target and non-target alphas",
            alpha_error.c_str());
    }

    // The visibility replacement: upstream's `isVisible_hook`, and the
    // prerequisite the clamp modes were waiting for.  It is independent of the
    // pass and the alpha hook -- it needs the block §46 found and the screen
    // function's body, and nothing either of the other two binds.  A refusal
    // leaves the client's own on-screen test in place, which keeps every plate
    // the client would have kept and adds none of the clamp modes.
    std::string visible_error;
    if (InstallVisibleHook(visible_error)) {
        const visibleapi::Targets& visible = visibleapi::Get();
        wslog::Info(
            "the nameplate visibility decision is on: %s block %p, screen %p "
            "at +0x%zX/+0x%zX/+0x%zX/+0x%zX",
            visible.standalone() ? "standalone function" : "inlined patch",
            static_cast<void*>(visible.block),
            static_cast<void*>(visible.getScreenCoords), visible.rectBottom,
            visible.rectLeft, visible.rectTop, visible.rectRight);
        if (!visible.standalone()) {
            wslog::Info(
                "the nameplate visibility stub replaces %p (continuation %p, "
                "deny %p)",
                static_cast<void*>(visible.patch),
                static_cast<void*>(visible.continuation),
                static_cast<void*>(visible.deny));
        }
    } else {
        wslog::Warn(
            "the nameplate visibility decision could not be installed (%s); "
            "plates keep the client's own on-screen test and the clamp modes "
            "have no effect",
            visible_error.c_str());
    }

    // The reaction fan-out, independent of the two above: it needs §41's
    // function and nothing else.  A refusal leaves every entry's reaction bit
    // at the value it had at adoption -- `updateReaction` still runs there,
    // and this detour is the only other caller -- so a unit that turns hostile
    // mid-life keeps the bit it was adopted with until its plate is adopted
    // again.
    std::string reaction_error;
    if (InstallReactionHook(reaction_error)) {
        wslog::Info("the nameplate reaction hook is on: updateReaction %p",
                    static_cast<void*>(nameplateapi::Get().updateReaction));
    } else {
        wslog::Warn(
            "the nameplate reaction hook could not be installed (%s); plates "
            "keep the reaction bit they were adopted with",
            reaction_error.c_str());
    }

    // The setter replacement, upstream's click-through and mouse-freeze
    // entry point.  It needs the four modules whose facts its body reads and
    // nothing the three hooks above bind, so it fails independently: a refusal
    // leaves the client's own picker in place, which focuses every plate the
    // cursor is inside and none of the settings' hitbox or click-through
    // behaviour applies.
    std::string focus_set_error;
    if (InstallFocusSetterHook(focus_set_error)) {
        wslog::Info(
            "the nameplate focus setter is on: setter %p, input control %p, "
            "focus cell %p",
            static_cast<void*>(mouseapi::Get().setter),
            static_cast<void*>(mouseapi::Control()),
            static_cast<void*>(focusapi::Get().cell));
    } else {
        wslog::Warn(
            "the nameplate focus setter could not be installed (%s); the "
            "client's own plate picker stays in place",
            focus_set_error.c_str());
    }

    // The world-leaving half of upstream's wipe wiring.  The opener above
    // sees every Lua state replacement, which covers `/reload` as well as a
    // world entry; `OnLeave` fires at the top of the `leaveWorld` detour, before
    // the original -- the moment upstream's `wipeActive` and `wipeCDA`
    // hooks fire in, and the last moment at which the frames being forgotten are
    // still the ones the registry saw.  Clearing twice is harmless: `Clear` is
    // idempotent and the tokens are kept either way.
    OnLeave().add(&nameplates::Clear);

    // §61's session boundaries, beside the clear for the same reason: the
    // tally is a world-session fact.  `Reset` at the top of `enterWorld` is
    // what makes the leave summary cover exactly the time the player was in
    // the world, and the guard is what keeps a second install from printing
    // every summary twice -- `InstallNamePlates` can run again on a later
    // registration burst, and unlike `Clear` a duplicated subscription has no
    // idempotent meaning.
    static bool diagnostics_subscribed = false;
    if (!diagnostics_subscribed) {
        diagnostics_subscribed = true;
        OnEnter().add(&nameplates::ResetEventDiagnostics);
        OnLeave().add(&nameplates::WriteEventDiagnostics);
    }
}

}  // namespace features
