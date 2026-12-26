// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// Row 10, tier 1: the interaction highlight -- the scan, the candidate, and the
// detour that keeps it lit.
//
// ## What row 10 is
//
// The client already knows which object the player could interact with: there is
// a function in it that tests a candidate's type, its flags, whether the player
// may assist it and how far away it is, and the client calls it for the mouse
// cursor and for the automatic target highlight.  Row 10 asks the same question
// over *every* object in the world, ten times a second, and answers the nearest
// one -- so a player looking for a questgiver in a crowded camp gets a glow on
// the nearest one without having to sweep the mouse over the camp.
//
// It is a *scan and a decoration*, and that is worth saying before the code, so
// that a reader does not go looking for a client function to call.  Nothing here
// decides whether an interaction is legal; the client does, and the one place the
// port acts on the answer is `processQueuedInteraction`, which calls the same
// `onRightClick` the right mouse button does.
//
// ## The three pieces, and which of them is upstream's
//
//   * **The candidate scan** is upstream's `updateInteractCandidate`,
//     translated statement for statement: the 100 ms throttle, the 20-yard test,
//     the optional facing test against `interactionAngle`, the nearest-wins
//     comparison, and the highlight transition.  Every client call in it is
//     bound in `client/interact_api.h` or `client/client_api.h` and none of it is
//     re-derived.
//
//   * **The `hideHighlightType` detour** is upstream's, and it is installed
//     and removed by a CVar callback rather than at startup -- see below.  It is
//     a plain function-entry detour on a bound entry point, the same shape as the
//     one in `extensions/install.cpp`.
//
//   * **The per-frame tick** is *not* upstream's, and it is the one
//     deviation in this file.  `extensions/framescript.h` carries that argument
//     in full: upstream fires its list from a detour on the client's paint
//     callback, and no admissible binding for that function exists on x64.  The
//     port substitutes a 16 ms timer, and the header says what that does and does
//     not promise.
//
// The file also carries the row's whole Lua surface, which is upstream's
// `luaOpenMisc` entry and its `onEnterWorld` tail: the global `QueueInteract`,
// the `/interact` handler over the client's own `SecureCmdOptionParse`, and the
// keybinding registration that puts `QueueInteract()` on a key in the client's
// own bindings panel.  All three are upstream's, none of them is derived
// here, and the two that write into something the client owns are on `OnEnter`
// because the client's UI does not exist when this file's `Install` runs.
//
// ## Why the detour is a CVar callback and not an `if`
//
// The obvious translation of "do not re-dim when the feature is off" is to test
// the CVar inside the detour, which would let the hook be installed once and
// never touched.  Upstream does the other thing: `interactionHighlight`
// carries `on_change = applyInteractionHighlight`, and that function installs the
// hook when the CVar goes on and removes it when it goes off.  That is worth
// keeping rather than simplifying, because it is what makes the hook's *lifetime*
// observable: a log line says when the client's own code is being intercepted and
// when it is not, and the client runs unmodified for every player who turns the
// setting off.  It also costs nothing on the frames that matter, which the plugin's
// registry can say precisely: a callback fires on a *read* (registries.h), so a
// feature that never reads the CVar would never install anything, and this one
// reads it once per frame -- before every early return, for the reason the scan
// gives.
//
// ## What the scan does not do
//
// Upstream reads an object's *internal* type (`type_id_ == eTypeidUnit` /
// `eTypeidGameobject`); this plugin reads the object's network type mask, because
// five searches for a reader or writer of the internal field in any release this
// port tracks came back empty (§17.3).  The two are not the same test -- a player
// has the unit bit set -- and `client_api.h`'s `TypeMaskOf` carries why the
// difference cannot reach this scan's answer.  It is repeated at the branch
// below, because this is the function it is about.

#include "features/features.h"

#include "client/bindings_api.h"
#include "client/client_api.h"
#include "client/interact_api.h"
#include "client/securecmd_api.h"
#include "extensions/framescript.h"
#include "extensions/registries.h"
#include "hook64/hook.h"
#include "log.h"
#include "lua_bridge/bridge.h"
#include "lua_bridge/lua_api.h"

#include <cctype>
#include <cmath>
#include <cstdint>
#include <string>

#define WIN32_LEAN_AND_MEAN
#include <windows.h>

namespace features {
namespace {

using extensions::console::CVarDesc;
using extensions::console::Cvars;
using extensions::framescript::OnEnter;
using extensions::framescript::OnLeave;
using extensions::framescript::OnUpdate;

// --- names ------------------------------------------------------------------

// The three CVars, spelled once.  An addon reads them by these strings and a
// typo in one is silent, so they live together and nothing else in the file
// writes one out.
constexpr const char* kCVarAngle = "interactionAngle";
constexpr const char* kCVarMode = "interactionMode";
constexpr const char* kCVarHighlight = "interactionHighlight";

// --- upstream's constants ----------------------------------------------

// The scan's period, and the range it will consider -- 20.0f squared.  Both are
// upstream's numbers and neither is read out of the client: the 20 yards is
// awesome_wotlk's choice of "near enough to walk to", and the 100 ms is its
// choice of how often to ask.  What the *client* considers in range is
// `InteractDistanceSq`, which is a different number and is asked separately.
constexpr uint32_t kCandidateScanIntervalMs = 100;
constexpr float kInteractRangeSq = 400.0f;

// `UnitDynamicFlags::eUnitDynflagLootable` and `UnitFlags::eUnitFlagSkinnable`,
// written out here rather than collapsed into a predicate because the union below
// is the thing being translated and a reader has to be able to check its members
// one at a time.  Same arrangement as class O's two flags in unit.cpp.
constexpr uint32_t kUnitDynflagLootable = 0x0001;
constexpr uint32_t kUnitFlagSkinnable = 0x04000000;

// The gameobject subtypes row 10 will offer a player, in upstream's order:
// the twelve that a right click does something useful with.  A `Generic`,
// `Trap`, `Transport` or `Areadamage` object is a gameobject and is not a thing
// to interact with, and upstream has already made that call -- this is a
// transcription of its list, not a filter of the plugin's.
//
// `int8_t` and not upstream's `uint8_t`: the field is signed (the client
// reads it with `movsx`, §17.3) and comparing it in the signed domain is the
// client's own reading of it.  All twelve values are below 0x80, so the two
// spellings hold the same numbers -- which is stated rather than left to be
// worked out, because the day one of them is not is the day the two lists
// differ.
constexpr int8_t kValidGameobjectTypes[] = {
    clientapi::eGameobjectTypeDoor,
    clientapi::eGameobjectTypeButton,
    clientapi::eGameobjectTypeQuestgiver,
    clientapi::eGameobjectTypeChest,
    clientapi::eGameobjectTypeBinder,
    clientapi::eGameobjectTypeChair,
    clientapi::eGameobjectTypeSpellFocus,
    clientapi::eGameobjectTypeGoober,
    clientapi::eGameobjectTypeMailbox,
    clientapi::eGameobjectTypeFishingnode,
    clientapi::eGameobjectTypeMeetingstone,
    clientapi::eGameobjectTypeGuildBank,
};
static_assert(sizeof(kValidGameobjectTypes) / sizeof(kValidGameobjectTypes[0]) == 12,
              "upstream's kValidGameobjectTypes has twelve members; a "
              "thirteenth added here without a look at GameobjectTypes is how "
              "this list stops being a transcription");

// The type mask both of upstream's lookups use, in one place so that the
// candidate's lookup and the highlight's cannot ask for different sets.
constexpr uint32_t kInteractMask =
    clientapi::eTypemaskGameobject | clientapi::eTypemaskUnit;

// `M_PI`, which upstream gets from MSVC's `<corecrt_math_defines.h>` and
// which is not required to exist anywhere else.  Spelled at upstream's own
// precision and used as a `double`, so that `angle / 180 * pi` is evaluated in
// the same precision upstream evaluates it in before the result is cast to
// the `float` the cosine takes.
constexpr double kPi = 3.14159265358979323846;

// --- state -------------------------------------------------------------------

// Upstream's `interact`, field for field.
struct InteractState {
    guid_t request = 0;      // one-shot interaction queued from Lua
    guid_t candidate = 0;    // nearest valid interact target
    guid_t highlighted = 0;  // the candidate currently lit (in range, CVar on)
};

InteractState g_interact;

// The scan's clock.  Not part of `InteractState` and not reset when the world is
// left, which is upstream's arrangement too: it is a property of the loop
// rather than of the world, and carrying the last tick across a load screen means
// the first scan after the load waits for the remainder of one interval rather
// than running immediately.
uint32_t g_last_scan_tick = 0;

// Whether the slash command's registration has already been refused and said so.
//
// A property of the release and not of the world, which is why it is not in
// `InteractState`: `RegisterInteractCommand` runs on every entry and the
// failure it reports is the same failure each time.
bool g_command_reported = false;

// --- the client lookups ------------------------------------------------------

// `object_mgr::get<CGObject_C>(guid, mask)`, which is a call and a null test.
void* ObjectFromGuid(guid_t guid, uint32_t mask) {
    const clientapi::Api& api = clientapi::Get();
    if (api.objectGet == nullptr || guid == 0) {
        return nullptr;
    }
    // The file/line pair is provably dead in Waystone's own body and is passed
    // anyway -- client_api.h gives the reason.
    return api.objectGet(guid, mask, __FILE__, __LINE__);
}

// A gameobject's `subtype`, which is one signed byte of its descriptor block.
//
// Answers -1 for an object with no descriptor block, and that is a real state
// rather than a defensive branch: `Descriptors` returns null for exactly the
// objects whose block has not been created yet, and every one of those is also
// an object whose other descriptor fields read as zero.  -1 is not any
// `GameobjectTypes` member, so the caller's list test refuses it -- which is the
// answer "this is not a subtype I know", the same answer an unknown subtype
// gets.
int8_t GameobjectSubtype(void* object) {
    const uint32_t* block = clientapi::Descriptors(object);
    if (block == nullptr) {
        return -1;
    }
    return *reinterpret_cast<const int8_t*>(
        reinterpret_cast<const uint8_t*>(block) +
        clientapi::kGameobjectSubtypeOffset);
}

bool IsInteractableGameObject(int8_t subtype) {
    for (int8_t candidate : kValidGameobjectTypes) {
        if (candidate == subtype) {
            return true;
        }
    }
    return false;
}

// --- upstream's validity test -------------------------------------------

// `isValidObject`, translated.
//
// The two branches are the two kinds of thing a player can click on, and the
// tests inside them are different questions.  For a unit: is there anything to
// take from it or help it with, and is it within reach?  For a gameobject: is it
// a *kind* of gameobject worth clicking, and will the client let it be used now?
//
// The unit arm's `distance_sq <= InteractDistanceSq(object)` is the client's own
// reach, not upstream's 20 yards -- the caller has already applied the 20.
// `InteractDistanceSq` is upstream's header inline, computed with the number
// the client's own interactable test adds to a unit's combat reach (§17.1), and
// `interact_api.h` records why that number is read out of the image rather than
// written down.
bool IsValidObject(void* object, void* player, float distance_sq) {
    const uint32_t mask = clientapi::TypeMaskOf(object);

    if ((mask & clientapi::eTypemaskUnit) != 0) {
        const uint32_t dyn_flags =
            clientapi::Field(object, clientapi::eUnitDynamicFlags);
        const uint32_t unit_flags =
            clientapi::Field(object, clientapi::eUnitFieldFlags);
        const uint32_t npc_flags =
            clientapi::Field(object, clientapi::eUnitNpcFlags);

        const bool is_lootable = (dyn_flags & kUnitDynflagLootable) != 0;
        const bool is_skinnable = (unit_flags & kUnitFlagSkinnable) != 0;
        // `player->canAssist(candidate, true)`: the player is `self` and the
        // candidate is the argument, which is upstream's order and the
        // opposite of how the pattern reads the function from outside.
        // interact_api.h's `CanAssist` carries it.
        const bool can_assist = interactapi::CanAssist(player, object, 1);

        // The third arm is what excludes *other players*: a player unit has no
        // npc flags, so `can_assist && npc_flags != 0` is false however
        // assistable they are.  That is the whole of why the mask test above can
        // stand in for upstream's `type_id_ == eTypeidUnit`, which would
        // have excluded players at the type test instead.  The *local* player is
        // excluded separately, by GUID, where the enumeration is.
        const bool flags_ok =
            is_lootable || is_skinnable || (can_assist && npc_flags != 0);
        return flags_ok && distance_sq <= interactapi::InteractDistanceSq(object);
    }

    if ((mask & clientapi::eTypemaskGameobject) != 0) {
        // Upstream's order: the subtype first, so that `canUse` is not
        // asked about a transport or a trap.  `canUse` and `canUseNow` are two
        // different questions and both are asked, in that order.
        return IsInteractableGameObject(GameobjectSubtype(object)) &&
               interactapi::CanUse(object) && interactapi::CanUseNow(object);
    }

    return false;
}

// --- the scan ----------------------------------------------------------------

// True when the throttle has elapsed, and takes the tick if so.
//
// Upstream's `now - last >= interval` on `GetTickCount`, keeping the
// subtraction unsigned so that the 49.7-day wrap is a wrap rather than a
// comparison against a value from before the process started.  Windows documents
// the subtraction form as the correct one for exactly this reason.
bool ScanIsDue() {
    const uint32_t now = GetTickCount();
    if (now - g_last_scan_tick < kCandidateScanIntervalMs) {
        return false;
    }
    g_last_scan_tick = now;
    return true;
}

// `updateInteractCandidate`, translated.
//
// ## The one rule that is not visible in the code it sits in
//
// **The read of `interactionHighlight` is the first statement, before every
// early return below it.**  A CVar's `on_change` fires from a *read*
// (registries.h) rather than from the engine's set, so this function is not
// merely a consumer of that CVar -- it is the only thing that notices the player
// changed it, and it notices on the read.  A version that read the CVar after
// the `isInWorld` test would leave the detour installed through every loading
// screen and every logout, and one that read it after the throttle would take up
// to 100 ms to react to a setting the user just changed.  Neither is a crash and
// both are the kind of thing that is only ever found by reading the registry's
// design and then this function.
//
// The other two CVars are read where they are used and that is deliberate: they
// declare no callback, so nothing observes their reads and there is no reason to
// make them unconditional.
void UpdateInteractCandidate() {
    const int highlight_enabled = Cvars().get<int>(kCVarHighlight, 1);

    if (!clientapi::IsInWorld()) {
        return;
    }
    if (!ScanIsDue()) {
        return;
    }

    guid_t candidate = 0;
    float best_distance_sq = kInteractRangeSq;

    // `eTypemaskPlayer` and not the interact mask: upstream asks for the
    // player specifically, and a player object carries the unit bit too, so a
    // lookup with the interact mask would find it either way -- which is exactly
    // why the narrower query is worth keeping.  It cannot answer a unit by
    // mistake.
    void* player = ObjectFromGuid(clientapi::GetPlayerGuid(), clientapi::eTypemaskPlayer);
    if (player == nullptr) {
        return;
    }

    // `angle_degrees` is half the CVar, because the setting is the *width* of the
    // cone and the test below compares against the cosine of its half-angle.
    const float angle_degrees =
        static_cast<float>(Cvars().get<int>(kCVarAngle, 60)) * 0.5f;
    const bool look_in_angle = Cvars().get<int>(kCVarMode, 1) == 1;

    const float facing = clientapi::ObjectFacing(player);
    clientapi::Vec3f pos_player;
    clientapi::ObjectPosition(player, pos_player);

    // Upstream's `try_set_candidate`, a lambda over the four by-reference
    // captures above and the two accumulators.
    //
    // The order of the four tests is upstream's and each one has a reason to
    // be where it is.  The distance test comes first because it is one float
    // comparison against a value that is usually far away, and `isValidObject`
    // below it is four client field reads and up to two client calls.  The
    // facing test is last because it is the most expensive and the one that
    // rejects the fewest.
    const auto try_set_candidate = [&](guid_t guid) {
        void* object = ObjectFromGuid(guid, kInteractMask);
        if (object == nullptr) {
            return;
        }

        // `DistanceToPosSq` is a `float` and upstream declares it a
        // `double` -- interact_api.h records the two witnesses.  The cast is
        // therefore absent rather than moved.
        const float distance_sq = interactapi::DistanceToPosSq(object, pos_player);

        // Three ways to be refused, in upstream's order: an object exactly
        // at the player's position (the client's zero, which is also what a
        // failed call answers), anything past the 20 yards, and anything not
        // closer than the best so far.
        if (distance_sq == 0.0f || distance_sq > kInteractRangeSq ||
            distance_sq > best_distance_sq) {
            return;
        }

        if (!IsValidObject(object, player, distance_sq)) {
            return;
        }

        if (look_in_angle) {
            clientapi::Vec3f pos_object;
            clientapi::ObjectPosition(object, pos_object);

            float dx = pos_object.x - pos_player.x;
            float dy = pos_object.y - pos_player.y;

            const float length_sq = dx * dx + dy * dy;
            if (length_sq == 0.0f) {
                return;
            }

            // Horizontal only, and that is upstream's: a target directly
            // above or below has no bearing to compare with the player's facing,
            // and the 20-yard test above has already said it is close enough.
            const float length = std::sqrt(length_sq);
            dx /= length;
            dy /= length;

            // The cosine test rather than an angle comparison, so that no
            // inverse trigonometry is needed and the wrap at ±pi cannot arise:
            // the dot product of the unit vector to the object with the player's
            // facing is the cosine of the angle between them, and it is compared
            // against the cosine of half the configured cone.
            //
            // `std::sqrt` and `std::cos` on `float` arguments select the `float`
            // overloads upstream reaches with MSVC's `sqrtf`/`cosf` names.
            // The angle conversion stays in `double` for one operation, which is
            // where upstream's own `static_cast<float>(M_PI / 180.0)` puts
            // it.
            if (dx * std::cos(facing) + dy * std::sin(facing) <
                std::cos(angle_degrees * static_cast<float>(kPi / 180.0))) {
                return;
            }
        }

        candidate = guid;
        best_distance_sq = distance_sq;
    };

    // Every object in the world, once each, skipping the player.  Upstream
    // compares the enumerated GUID against the *object's* own GUID
    // (`player->getGuid()`) rather than against the value it looked the player up
    // with; the plugin keeps that, and `EntryGuid` is the binding it needs -- the
    // two-field read §17.1 saw the client perform beside the type dispatch.
    const guid_t player_guid = clientapi::EntryGuid(player);
    clientapi::EnumObjects([&](guid_t guid) {
        if (guid != player_guid) {
            try_set_candidate(guid);
        }
        return true;
    });

    // Upstream's `if (interact.candidate != candidate)`, which is a test and
    // then the assignment it guards.  Kept as upstream has it rather than
    // collapsed: the field is the one the Lua side reads when `/interact` is
    // given no argument, and a reader looking for where it moves should find one
    // place.
    if (g_interact.candidate != candidate) {
        g_interact.candidate = candidate;
    }

    const guid_t visual_candidate = highlight_enabled != 0 ? candidate : 0;

    if (g_interact.highlighted == visual_candidate) {
        return;
    }

    // The transition, in upstream's order: hide the old, adopt the new, show
    // the new.  The order is load-bearing at exactly one point -- the detour below
    // reads `g_interact.highlighted`, so the field is set before the show rather
    // than after it, and a `showHighlightType` that called back into a hide would
    // see the new object rather than the old.
    if (g_interact.highlighted != 0) {
        if (void* old_object = ObjectFromGuid(g_interact.highlighted, kInteractMask)) {
            interactapi::HideHighlight(old_object, interactapi::kHighlightInteract);
        }
    }

    g_interact.highlighted = visual_candidate;

    if (g_interact.highlighted == 0) {
        return;
    }

    if (void* new_object = ObjectFromGuid(g_interact.highlighted, kInteractMask)) {
        interactapi::ShowHighlight(new_object, interactapi::kHighlightInteract);

        // The dim, and its guard.  `kHighlightMaskNative` is the two highlight
        // bits that are not the interact one -- the client's locked target and
        // its object tracking -- and upstream only dims when neither is set,
        // so a target the client is already glowing for its own reasons keeps the
        // colour the client gave it.  The client's own `showHighlightType` asks
        // the same question one line earlier in its own arithmetic (§17.2).
        if ((interactapi::HighlightMask(new_object) & interactapi::kHighlightMaskNative) == 0) {
            interactapi::DimEmissiveColor(new_object);
        }
    }
}

// --- the queue ---------------------------------------------------------------

// `processQueuedInteraction`, translated.  Cleared whether or not the lookup
// found anything, which is upstream's behaviour and the right one: a request
// for an object that has since despawned is spent, and a request that survived
// would fire at whatever moved into range next.
void ProcessQueuedInteraction() {
    if (g_interact.request == 0) {
        return;
    }
    if (void* object = ObjectFromGuid(g_interact.request, kInteractMask)) {
        clientapi::ObjectRightClick(object);
    }
    g_interact.request = 0;
}

// --- the Lua half ------------------------------------------------------------
//
// Three pieces, and they are upstream's `luaQueueInteract`,
// `interactFunctionC` and the `registerSlashCommand` call in `onEnterWorld`,
// in that order.  What the *client* sees is a global function `QueueInteract`,
// and a chat command `/interact` that takes an optional unit token.

// The slash command's two names, spelled once.  The first is the key in
// `SlashCmdList`; the second is the word the player types, and it is also what
// `SLASH_INTERACTCMD1` is set to -- the client's chat parser reads that global
// to learn which words route to the key.
constexpr const char* kCmdKey = "INTERACTCMD";
constexpr const char* kCmdWord = "/interact";

// `luaQueueInteract`, translated.
//
// The argument is a unit id or nothing.  With one, it has to be *alphanumeric
// throughout* -- a token like `"target"`, `"party1"` or `"raid12"` -- and that
// test is upstream's, before the client's parser is asked anything: it is
// what keeps `/interact 0x0000000000000001` and any other punctuation out, and
// it is why the token is not simply handed to `guidFromUnitId` and its answer
// believed.  Without one, the queue takes the scan's current candidate, which
// is the whole reason `/interact` with no argument is useful.
//
// The length and not the `\0`: upstream copies the Lua string into a
// `std::string` and loops over *that*, so a token with an embedded NUL fails
// its alnum test and queues nothing.  Reading the Lua string directly and
// stopping at the terminator would accept `"target\0!"` -- the alnum test would
// end at the NUL and the client's parser would then see only as far as the NUL,
// which is a token upstream refuses.  `toLString`'s length parameter is
// what makes the two agree, and it is why this asks for it.
int LuaQueueInteract(lua_State* L) {
    if (!clientapi::IsInWorld()) {
        return 0;
    }

    const luaapi::Api& api = luaapi::Get();
    if (api.type(L, 1) > 0) {  // !isNoneOrNil(l, 1)
        size_t len = 0;
        const char* const raw = api.toLString(L, 1, &len);
        if (raw == nullptr) {
            return 0;
        }
        for (size_t i = 0; i < len; ++i) {
            if (std::isalnum(static_cast<unsigned char>(raw[i])) == 0) {
                return 0;
            }
        }
        // `guidFromUnitId` on the 32-bit client zeroes its out-parameter for a
        // token that names nothing, so upstream's `if (guid)` skips a
        // token it does not know.  Waystone writes `kUnresolvedToken` instead
        // (client_api.h), which is non-zero and passes that test -- so a token
        // this client cannot resolve queues a request for a GUID no object
        // has, and the next tick looks it up, finds nothing, and clears it.
        // Nothing interacts either way, which is why the plugin keeps the
        // upstream's statement rather than adding a second test; what it does
        // *not* keep is upstream's silence about it, which is this
        // paragraph.
        const guid_t guid = clientapi::GuidFromUnitToken(raw);
        if (guid != 0) {
            g_interact.request = guid;
        }
    } else if (g_interact.candidate != 0) {
        g_interact.request = g_interact.candidate;
    }
    return 0;
}

// `interactFunctionC`, translated -- the `/interact` handler itself.
//
// One argument, and the whole function is a hand-written calling sequence: push
// the client's own `SecureCmdOptionParse`, push the argument (or a nil, which
// is not the same thing to it), call it for two results, and then decide where
// the *second* result goes.  The second result is the unit the parser settled
// on, and it is nil exactly when the parser's answer was not a unit at all --
// in which case the queue falls back to the scan's candidate.
//
// The pops are upstream's and they are worth reading before they are
// changed: `pop(l, 3)` on the first path removes the argument the client's
// chat parser left below the two results, which means the sequence assumes it
// was called with one.  It is, on every path the client can take -- a slash
// command's handler is called with the text after the command word, as one
// string -- and the pop is in upstream's code rather than derived here.
int LuaInteractCommand(lua_State* L) {
    const luaapi::Api& api = luaapi::Get();

    const char* param = nullptr;
    if (api.type(L, 1) > 0) {
        param = api.toLString(L, 1, nullptr);
    }

    // The address securecmd_api.cpp recovered, as a Lua C function.  It *is*
    // one: the client registers it with itself under the name this binding
    // checked, and pushes it here unmodified -- this is the one place in the
    // port where a bound address is handed to the client rather than called.
    api.pushCClosure(
        L, reinterpret_cast<lua_CFunction>(securecmdapi::Get().optionParse), 0);

    if (param != nullptr) {
        api.pushString(L, param);
    } else {
        api.pushNil(L);
    }

    if (api.pcall(L, 1, 2, 0) != 0) {
        // The parser raised -- it raises on a missing argument, and the nil
        // above is what that looks like from inside it.  The error value is
        // dropped and the queue still gets its chance, because a `/interact`
        // with nothing usable in it is the no-argument form.
        api.setTop(L, -2);  // pop(l, 1): the error value
        api.pushCClosure(L, &LuaQueueInteract, 0);
        if (api.type(L, -1) == luaapi::kTFunction) {
            if (api.pcall(L, 0, 0, 0) != 0) {
                api.setTop(L, -2);  // pop(l, 1)
            }
        }
        return 0;
    }

    if (api.type(L, -1) != luaapi::kTNil) {
        api.pushCClosure(L, &LuaQueueInteract, 0);
        if (api.type(L, -1) == luaapi::kTFunction) {
            api.pushValue(L, -2);  // the parser's second result, under the call
            if (api.pcall(L, 1, 0, 0) != 0) {
                api.setTop(L, -2);  // pop(l, 1)
            }
        }
        api.setTop(L, -4);  // pop(l, 3): the argument, and the two results
    } else {
        api.setTop(L, -2);  // pop(l, 1): the nil result, leaving the first
        api.pushCClosure(L, &LuaQueueInteract, 0);
        if (api.type(L, -1) == luaapi::kTFunction) {
            if (api.pcall(L, 0, 0, 0) != 0) {
                api.setTop(L, -2);  // pop(l, 1)
            }
        }
        api.setTop(L, -2);  // pop(l, 1): the first result
    }
    return 0;
}

// The `isFunction` tests above are upstream's and they cannot fail: the
// value was pushed one statement earlier by `pushCClosure`, so `lua_type` on it
// is `kTFunction` unless the client's `lua_pushcclosure` is not the function
// this binding resolved -- in which case the tests are the difference between
// running it and calling a null.  They are kept for that reason and not as
// decoration: a port that dropped them would be relying on the resolution
// having been right, one statement after the only check that says so.

// `/interact`'s registration, as an `OnEnter` callback.
//
// ## Why here and not `InstallInteract`
//
// `SlashCmdList` is a global the client's *addon layer* creates, and the
// plugin's feature groups are installed from the client's Lua registration --
// which is earlier, and is the moment the client installs its own C API rather
// than the moment its UI loads.  Upstream has the same split and the same
// answer: `luaOpenMisc` registers the global functions, and
// `registerSlashCommand` is called from `onEnterWorld`.  OnEnter fires at the
// top of the client's `enterWorld`, which is after the UI exists and before the
// player is in the world -- the state upstream registers in.
//
// ## Why it is not gated on the CVars
//
// The three CVars are read by the scan, not by the registration: `/interact`
// works with the highlight off, because it does not use the highlight.  What it
// does use is `interact.candidate`, and that is filled by the scan whether or
// not anything is lit.
//
// ## The three gates, and why the callback and not the helper logs
//
// `RegisterSlashCommand` refuses the same three things silently, and its doc
// says so.  The job here is to say *which* one, once, in the log -- because a
// player whose `/interact` does nothing has one question and the log is where
// the answer has to be.  Once, and not once per world entry: the failure is a
// property of the release, so a line per load screen would be noise around the
// one line that matters.
//
// Each gate is asked separately rather than as one condition, and that is the
// whole of what is unusual here.  A single `||` would answer "yes, something is
// missing" and leave the reader with three candidates; the chain below costs
// three compares and names the one.  Where two are false the first is reported,
// which is the more fundamental of the two -- a release that lost a stack
// function has almost certainly not lost `enterWorld` as well.
void RegisterInteractCommand() {
    const luaapi::Api& api = luaapi::Get();

    const char* reason = nullptr;
    if (!api.callReady()) {
        reason = "the Lua C API is incomplete";
    } else if (bridge::State() == nullptr) {
        reason = "there is no Lua state to register it in";
    } else if (!securecmdapi::Ready()) {
        reason = "the secure-command parser did not resolve";
    }

    if (reason != nullptr) {
        if (!g_command_reported) {
            g_command_reported = true;
            wslog::Warn("/interact was not registered: %s; the chat command will "
                        "not exist, and QueueInteract is unaffected",
                        reason);
        }
        return;
    }

    // The normal case after the first world entry, and not a failure: the
    // upstream's guard, asked here so that the line below stays true.
    if (luaapi::CheckSlashCommandExists(kCmdKey)) {
        return;
    }

    luaapi::RegisterSlashCommand(kCmdKey, kCmdWord, &LuaInteractCommand);
    wslog::Info("/interact registered as %s[%s], aliased by SLASH_%s1",
                "SlashCmdList", kCmdKey, kCmdKey);
}

// --- the keybinding ----------------------------------------------------------

// The six arguments of upstream's one `registerBinding` call, in its order
// and spelled once:
//
//     registerBinding("AWESOME_KEYBIND", "INTERACTIONKEYBIND", "Interaction Button",
//         "AWESOME_WOTLK_KEYBINDS", "Awesome Wotlk Keybinds", "QueueInteract()");
//
// The order is the whole of what a reader needs to keep straight, because the
// six are three pairs and the pairs are not interchangeable.  The first three
// are the *binding*: the set it joins, the name the client keys it by, and the
// text the keybindings window shows on its row.  The next two are the *header*
// -- the section those rows sit under, whose name is the key and whose text is
// the label.  The last is the *script*, which the client compiles into the key's
// action; it is a call to the global `InstallInteract` registers below, so what
// the player gets when they press the key is the same thing `/interact` does
// with no argument.
constexpr const char* kBindSet = "AWESOME_KEYBIND";
constexpr const char* kBindName = "INTERACTIONKEYBIND";
constexpr const char* kBindText = "Interaction Button";
constexpr const char* kBindHeader = "AWESOME_WOTLK_KEYBINDS";
constexpr const char* kBindHeaderText = "Awesome Wotlk Keybinds";
constexpr const char* kBindScript = "QueueInteract()";

// Whether the keybinding's registration has already been refused and said so.
//
// Separate from `g_command_reported` above and for the same reason it exists at
// all: the two registrations fail independently -- `/interact` needs the
// secure-command parser, the keybinding needs the bindings layer -- so one flag
// between them would report whichever failed first and stay silent about the
// other.  A property of the release, not of the world, so it is not in
// `InteractState`.
bool g_binding_reported = false;

// Upstream's uppercasing, as `Upper`.
//
// `CGUIBindings::registerBinding` uppercases the name and the header before it
// does anything else with them, and the client's own table is keyed by the
// result: the guard asks `bindgingExists(upper_name)`, the loader is handed the
// uppercased name as the node's `name` attribute, and the global the keybindings
// window reads is `BINDING_NAME_` + the same string.  So the uppercasing is not
// cosmetic -- a name that reached the loader in one case and a global in another
// would be a binding the window cannot label.
//
// The `unsigned char` cast is upstream's own (`std::toupper` over a
// `std::ranges::transform` whose lambda takes `unsigned char`) and it is the
// part worth keeping: `toupper` takes an `int` that must be representable as
// `unsigned char` or EOF, and a name with a byte >= 0x80 in it would otherwise
// be passed as a negative int, which is undefined.  What the six literals above
// are is already uppercase, so on this call the function returns what it was
// given -- kept anyway, because the alternative is a port that has quietly
// stopped doing something upstream does and cannot say which of its two
// callers would notice.
std::string Upper(const char* text) {
    std::string out = (text != nullptr) ? text : "";
    for (char& c : out) {
        c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    }
    return out;
}

// Upstream's `registerBinding` call in `onEnterWorld`, as an `OnEnter`
// callback.
//
// ## Why here and not `InstallInteract`
//
// Same split as `/interact` above and one more of its own.  The Lua half needs
// the client's UI, which is why neither can run at install time; and the client
// half needs the *bindings object*, which the client creates for itself when its
// UI loads.  `bindingsapi::AddBinding` is what waits for it: it answers false and
// logs once while the cell is still null, and this callback runs again on the
// next world entry -- so the registration is retried by being on OnEnter rather
// than by any loop here.
//
// ## Why it is self-idempotent
//
// Because the two guards are upstream's and they come *first*.  Once the
// binding exists, `BindingExists` is true and this returns without writing
// anything; once the header exists, `HeaderExists` is true and the same.  That
// is what makes a callback that runs on every world entry safe.  The two
// `BINDING_*` globals are written before the binding is registered rather than
// after, which is upstream's order, so a world entry that gets all the way
// down and then finds the cell null leaves the two globals behind: they are
// constants, so the next entry writes the same two values, and nothing reads
// them until the binding exists to be labelled by them.
//
// ## The three gates, and why the callback and not the helper logs
//
// `SetGlobalString` and the six operations refuse silently, and their docs say
// so.  As with `/interact`, the job here is to say *which* thing is missing,
// once, because a player whose keybinding never appears in the list has one
// question.  `bindingsapi::Resolve` has already logged its own, longer refusal
// by this point -- that is the answer to "why", and the line below is the answer
// to "what does it cost me".
void RegisterAwesomeKeybind() {
    const luaapi::Api& api = luaapi::Get();

    const char* reason = nullptr;
    if (!api.fieldsReady()) {
        reason = "the Lua C API cannot write a global";
    } else if (bridge::State() == nullptr) {
        reason = "there is no Lua state to register it in";
    } else if (!bindingsapi::Ready()) {
        reason = "the binding layer did not resolve";
    }

    if (reason != nullptr) {
        if (!g_binding_reported) {
            g_binding_reported = true;
            wslog::Warn("the interaction keybinding was not registered: %s; "
                        "QueueInteract is unaffected and can still be bound "
                        "with /script QueueInteract()",
                        reason);
        }
        return;
    }

    const std::string upper_name = Upper(kBindName);
    const std::string upper_header = Upper(kBindHeader);

    // Upstream's two guards, in its order: the binding, then the header.
    // Both are asked with the *uppercased* strings, because that is what the
    // client's table is keyed by -- the literals above are uppercase already,
    // so what this actually asks is whether some other registration already
    // took the name, which is the case the guards are for.
    if (bindingsapi::BindingExists(upper_name.c_str())) {
        return;
    }
    if (bindingsapi::HeaderExists(upper_header.c_str())) {
        return;
    }

    // The two globals.  `SetGlobalString` writes `BINDING_HEADER_` + the
    // uppercased header and `BINDING_NAME_` + the uppercased name -- and the
    // upstream's `if (!upper_header.empty())` / `if (!upper_name.empty())`
    // around them are not transcribed, because both strings come from
    // `constexpr` literals that are not empty: the tests would be provably true
    // and a reader would have to check that "INTERACTIONKEYBIND" has a first
    // byte.  Nothing else about the pair changes.
    const std::string header_key = "BINDING_HEADER_" + upper_header;
    const std::string name_key = "BINDING_NAME_" + upper_name;
    luaapi::SetGlobalString(header_key.c_str(), kBindHeaderText);
    luaapi::SetGlobalString(name_key.c_str(), kBindText);

    // The node, and the copy of upstream's asymmetry that is worth naming:
    // the *global* above is keyed by the uppercased header, while the attribute
    // here is the header as the caller spelled it.  On this call the two are the
    // same string, so the plugin cannot tell from upstream's code which one
    // the loader keys the section by -- and the choice made here is to
    // transcribe rather than to pick: a reader comparing the two should not
    // "fix" one of them.
    bindingsapi::Node node;
    bindingsapi::InitNode(node, bindingsapi::kNodeTag);
    bindingsapi::SetAttribute(node, bindingsapi::kNameKey, upper_name.c_str());
    bindingsapi::SetAttribute(node, bindingsapi::kHeaderKey, kBindHeader);
    bindingsapi::SetNodeText(node, kBindScript);

    // The call upstream makes last, and the one thing about it that can
    // fail without the binding layer being wrong: the client's UI has not built
    // the bindings object yet.  `AddBinding` reports that itself, once, and
    // answers false -- and the answer is not acted on here, because there is
    // nothing to do about it that the next world entry will not do.
    static_cast<void>(bindingsapi::AddBinding(kBindSet, node));
}

// --- the detour --------------------------------------------------------------

// `hideHighlightType`'s signature -- `int thiscall (CGObject_C*, HighlightType)`,
// which on x64 is a plain function taking the object first.
using HideHighlightFn = int (*)(void*, int);

hook64::Hook g_hide_highlight;

// Upstream's detour, translated.
//
// The original runs **first**: this one observes a hide that has already
// happened, it does not decide whether the hide happens.  A port that ran the
// dim first would dim a colour the client was about to overwrite.
//
// ## The guard, which is upstream's and is worth reading twice
//
// It fires when the hidden type is *not* the interact one, on the object the plugin
// is currently highlighting, and only when no native highlight bit is left.
// Three conditions and none of them is "the interact highlight was hidden",
// which is what the name of the hooked function invites a reader to assume.
//
// What the plugin knows about the two functions is §17.2's measurement: `show`
// writes three consecutive floats into `getObjectModel`'s result and sets a
// `1.0f` flag 0x30 bytes on, and `hide` writes zeros over the same three and sets
// the same flag -- both at offsets derived per release rather than written down.
// What the plugin does *not* know, and does not need to, is the condition under
// which the client takes its hide path.  Nothing here depends on it: the detour
// re-applies the same multiply the show path above applies, under the same guard
// that path uses, and a reader who wants the rest of the answer wants §17.2 and
// then the client.
//
// ## Why this cannot be a `Reinstall`
//
// Upstream's `applyInteractionHighlight` is
// `HookTransaction::reinstall(hook, enabled ? detour : nullptr)`, and a null
// detour there means "detach".  `hook64::Hook::Reinstall` refuses a null detour
// on purpose (hook64/hook.h) -- it re-points an installed hook's entry jump and
// has nothing to re-point when there is no hook -- so the plugin spells the two
// directions as the two calls that do exist: `InstallQuiesced` to attach and
// `Remove` to detach.
int DetourHideHighlight(void* self, int type) {
    const HideHighlightFn original = g_hide_highlight.Original<HideHighlightFn>();
    const int result = original != nullptr ? original(self, type) : 0;

    if (type != interactapi::kHighlightInteract && g_interact.highlighted != 0 &&
        clientapi::EntryGuid(self) == g_interact.highlighted) {
        if ((interactapi::HighlightMask(self) & interactapi::kHighlightMaskNative) == 0) {
            interactapi::DimEmissiveColor(self);
        }
    }
    return result;
}

// The CVar's `on_change`: attach the detour when the highlight is turned on,
// detach it when it is turned off.
//
// ## `InstallQuiesced` and not `Install`, and this is the one place in the plugin
// ## where that choice is real
//
// The hook is attached at runtime -- from the CVar's first dispatch, which
// happens during `extensions::RegisterCVars`, and from a frame tick for every
// change after that -- so the client's threads are up and one of them could be
// standing in `hideHighlightType`'s first bytes.  hook64/hook.h's thread contract
// names this as the case `InstallQuiesced` exists for: it suspends every other
// thread, asks where each one is, and refuses rather than writing under a thread
// that is executing the bytes being replaced.  `Install` would be an assertion
// the plugin cannot make.
//
// A refusal is reported and survived.  The hook is cosmetic -- it re-applies a
// colour multiply -- so a CVar that says "on" with the detour off is a slightly
// wrong glow in one narrow case, not a broken client.  Inserting a second
// `Timer` here would be one more thing to get wrong.
void ApplyInteractionHighlight(int enabled) {
    if (!interactapi::Ready()) {
        // Nothing to attach to.  The CVar is declared and readable either way, so
        // a player who turns the setting on and off on a release where the
        // interact layer did not resolve gets the setting stored and no
        // highlight -- which is the same thing they get with it on, and the log
        // said so at resolve time.
        return;
    }

    std::string error;
    if (enabled != 0) {
        if (g_hide_highlight.installed()) {
            return;
        }
        if (!g_hide_highlight.InstallQuiesced(interactapi::Get().hideHighlight,
                                              reinterpret_cast<void*>(&DetourHideHighlight),
                                              error)) {
            wslog::Warn("the interact highlight detour could not be installed: %s; "
                        "the highlight will still be shown and will not be "
                        "re-applied when the client hides its own",
                        error.c_str());
            return;
        }
        wslog::Info("the interact highlight detour is on: hideHighlightType at %p, "
                    "%zu bytes displaced",
                    static_cast<void*>(interactapi::Get().hideHighlight),
                    g_hide_highlight.stolen());
        return;
    }

    if (!g_hide_highlight.installed()) {
        return;
    }
    if (!g_hide_highlight.Remove(error)) {
        wslog::Warn("the interact highlight detour could not be removed: %s; the "
                    "client's hideHighlightType is still intercepted",
                    error.c_str());
        return;
    }
    wslog::Info("the interact highlight detour is off");
}

// --- the tick ----------------------------------------------------------------

// What `framescript::OnUpdate` calls, in upstream's order:
// `updateInteractCandidate` first, then `processQueuedInteraction`.
//
// The order matters on the frame a `/interact` with no argument arrives: the
// scan has just refreshed `g_interact.candidate`, and the queue drains whatever
// the Lua call put in `g_interact.request` from that candidate.  A tick that
// drained the queue first would act on the previous scan's candidate, which is
// up to 100 ms and one world position old.
void Tick() {
    UpdateInteractCandidate();
    ProcessQueuedInteraction();
}

// The world going away.  Upstream's `onLeaveWorld`, for the part of row 10
// this file owns: every GUID in the state belongs to an object that no longer
// exists, and a `highlighted` that survived a load screen would be hidden on
// re-entry against whatever object the new world put at that GUID.
//
// The queue is cleared with it, and that is upstream's too: an interaction
// requested as the world was left is not one to perform on the other side.
void ResetOnLeave() {
    g_interact = InteractState{};
}

}  // namespace

void InstallInteract() {
    // The three CVars, with upstream's initial values and bounds.  The
    // angle's minimum is 15 degrees and its maximum 160, so the cone is never
    // narrower than a keyhole or wider than most of the screen.
    CVarDesc<int> angle;
    angle.name = kCVarAngle;
    angle.init = 60;
    angle.min = 15;
    angle.max = 160;
    if (!Cvars().add(angle)) {
        wslog::Warn("interact: the CVar %s was already declared", kCVarAngle);
    }

    CVarDesc<int> mode;
    mode.name = kCVarMode;
    mode.init = 1;
    mode.min = 0;
    mode.max = 1;
    if (!Cvars().add(mode)) {
        wslog::Warn("interact: the CVar %s was already declared", kCVarMode);
    }

    // The one with a callback, and the callback is what installs the detour.
    // The first dispatch is during `extensions::RegisterCVars`, which runs after
    // every feature group has been installed -- so by the time this fires, the
    // tick below is registered and the interact layer has been resolved.
    CVarDesc<int> highlight;
    highlight.name = kCVarHighlight;
    highlight.init = 1;
    highlight.min = 0;
    highlight.max = 1;
    highlight.on_change = &ApplyInteractionHighlight;
    if (!Cvars().add(highlight)) {
        wslog::Warn("interact: the CVar %s was already declared", kCVarHighlight);
    }

    // `QueueInteract`, the global the keybind calls and upstream registers
    // in `luaOpenMisc`.  Registered *here* and not from `OnEnter`, which is the
    // one thing about this function that differs from `/interact` below: a
    // global function does not need anything the client's UI creates, and this
    // is the only place in the plugin where `bridge::Register` is legal -- the
    // client's own registration path, which is what called us.  (The bridge's
    // claim re-installs what it was given from inside the bridge, so this stays
    // the only caller and is called once.)  Moving it to
    // OnEnter would work and would be one more thing that can be missing on a
    // release where `enterWorld` did not resolve.
    bridge::Register("QueueInteract", &LuaQueueInteract);

    OnUpdate().add(&Tick);
    OnEnter().add(&RegisterInteractCommand);
    OnEnter().add(&RegisterAwesomeKeybind);
    OnLeave().add(&ResetOnLeave);
}

}  // namespace features
