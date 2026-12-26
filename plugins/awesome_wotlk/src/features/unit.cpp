// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// Class O: UnitIsControlled, UnitIsDisarmed, UnitIsSilenced, UnitOccupations,
// UnitOwner, UnitTokenFromGUID.
//
// Six functions from awesome_wotlk's UnitAPI.cpp, and the first group in this
// port that *reads client state* rather than only writing to the Lua stack.
// Every one of them is the same three steps -- a unit token to a GUID, the GUID
// to a `CGUnit_C*`, a field inside that object -- and all three steps are the
// client's own functions.  That is why src/client/client_api.h exists and why
// nothing here reimplements a lookup.
//
// What the plugin did *not* have to re-derive is worth one paragraph, because it
// is the reason this group was cheap:
//
//   Upstream's `getValue` accessor indexes the descriptor block with
//   `uintptr_t`, which is four bytes there and eight here -- so the accessor is
//   the one thing that could not be translated as written .
//   Everything around it survives untouched.  `UnitEntry` holds no pointers and
//   no target-width type, so its layout is byte-identical on x86-64; the field
//   *indices* are protocol constants the client and server agreed on in 2008;
//   and the unit-token strings are in `.rdata` in the original order.  Only the
//   pointer to the block had to be found, and only once.
//
// Two deviations from upstream, both deliberate and both recorded where
// they happen rather than here:
//
//   * the argument check is `luaL_checktype`, not a hand-written `Usage:`
//     message (see CheckStringAt);
//   * the `nameplate<N>` tail is answered from the plugin's own registry rather
//     than the client's token parser (see the tail of that function).
//
// `UnitOwner` and `UnitTokenFromGUID` are inverses in the observable sense:
// the first hands out `"0x%016X"` and the second reads it back, which makes
// them testable against each other.  the host tests does exactly that.

#include "features/features.h"

#include "client/client_api.h"
#include "features/plate_registry.h"
#include "log.h"
#include "lua_bridge/bridge.h"
#include "lua_bridge/lua_api.h"

#include <cstdint>
#include <cstdio>

namespace features {
namespace {

// --- the Lua calls, in the client's types ----------------------------------
//
// Same thin checked wrappers as window.cpp, for the same reason: a feature must
// never dereference an unresolved entry point.  InstallUnit() declines to
// register anything whose call is missing, so in practice these are all live
// when they run -- but "in practice" is not a guarantee worth betting a client
// crash on.

void PushNumber(lua_State* L, double v) {
    const luaapi::Api& api = luaapi::Get();
    if (api.pushNumber != nullptr) {
        api.pushNumber(L, v);
    }
}

void PushString(lua_State* L, const char* s) {
    const luaapi::Api& api = luaapi::Get();
    if (api.pushString != nullptr) {
        api.pushString(L, s);
    }
}

const char* CheckString(lua_State* L, int idx) {
    const luaapi::Api& api = luaapi::Get();
    return api.checkLstring != nullptr ? api.checkLstring(L, idx, nullptr)
                                       : nullptr;
}

// Upstream's argument check, in one call.
//
// The original is a pair at every entry point:
//
//     if (!lua::isString(l, 1)) { lua::throwError(l, "Usage: %s(unitID)"); }
//     ... lua::checkString(l, 1) ...
//
// `isString` is `lua_type(l, 1) == 4` and `throwError` is `luaL_error` with the
// *caller's own name* spliced into the format -- `framescript::getCurrentFunction`
// exists in upstream for no other reason.  `luaL_checktype` is all of that
// in one call: it tests the same tag with the same strictness and, on failure,
// raises through `luaL_argerror`, which reads the function name off the Lua
// call stack itself.
//
// So the *set of calls that raise* is identical, and only the message differs:
// Lua's own `bad argument #1 to 'UnitOwner' (string expected, got number)`
// instead of `Usage: UnitOwner(unitID)`.  That is the one place this plugin
// changes what a user sees, and it changes it toward the standard wording every
// other WoW API function already uses.
//
// The strictness is the part that had to be preserved exactly, and is the
// reason `luaL_checklstring` alone is not enough: that one *coerces*.  Lua 5.1
// converts a number to a string in place, so a port that only called it would
// accept `UnitOwner(5)` where upstream raises.
void CheckStringAt(lua_State* L, int idx) {
    const luaapi::Api& api = luaapi::Get();
    if (api.checkType != nullptr) {
        api.checkType(L, idx, luaapi::kTString);
    }
}

// --- the unit a Lua argument names -----------------------------------------

// The three shared steps, in upstream's order: check, parse, look up.
//
// Raises (never returns) when argument 1 is not a string -- that is what
// CheckStringAt is for.  Answers null for every *other* way the lookup can
// fail, which is also upstream's behaviour: `UnitOwner("nosuchunit")`
// returns no values rather than raising, because upstream's only guard is
// the type test.
void* UnitFromArg(lua_State* L) {
    CheckStringAt(L, 1);
    const char* token = CheckString(L, 1);
    if (token == nullptr) {
        return nullptr;
    }

    const clientapi::Api& api = clientapi::Get();
    if (api.objectGet == nullptr) {
        return nullptr;
    }
    // The file/line pair is provably dead in Waystone's own body and is passed
    // anyway -- client_api.h gives the reason.
    return api.objectGet(clientapi::GuidFromUnitToken(token),
                         clientapi::eTypemaskUnit, __FILE__, __LINE__);
}

// --- the flag test ----------------------------------------------------------

// `UnitFlags` members, from upstream `ObjectManagerEnums.h`, spelled the
// way that file spells them.  Written out rather than collapsed into one
// masked constant because the *union* below is the thing being translated and
// a reader has to be able to check its members one at a time.
constexpr uint32_t kUnitFlagSilenced = 0x00002000;
constexpr uint32_t kUnitFlagPacified = 0x00020000;
constexpr uint32_t kUnitFlagStunned  = 0x00040000;
constexpr uint32_t kUnitFlagDisarmed = 0x00200000;
constexpr uint32_t kUnitFlagConfused = 0x00400000;
constexpr uint32_t kUnitFlagFleeing  = 0x00800000;

// `luaUnitIsControlled`'s argument, which upstream builds inline at the
// call site.  Named here because it is the only one of the three that is a
// combination, and an unnamed four-way OR at a call site is where a missing
// member hides.
constexpr uint32_t kUnitFlagControlled =
    kUnitFlagFleeing | kUnitFlagConfused | kUnitFlagStunned | kUnitFlagPacified;

// Upstream's `unitHasFlag`, which is what all three predicates call.
//
// Note the shape rather than just the mask: a null unit is **not** an error and
// not a raise.  `UnitIsSilenced("nonexistent")` returns nil, and so does
// `UnitIsSilenced("target")` with nothing targeted -- which is what makes these
// safe to call from an addon's OnUpdate without a guard.
int UnitHasFlag(lua_State* L, uint32_t flag) {
    void* unit = UnitFromArg(L);
    if (unit != nullptr &&
        (clientapi::Field(unit, clientapi::eUnitFieldFlags) & flag) != 0u) {
        PushNumber(L, 1);
        return 1;
    }
    return 0;
}

// --- the six functions ------------------------------------------------------

int Lua_UnitIsControlled(lua_State* L) {
    return UnitHasFlag(L, kUnitFlagControlled);
}

int Lua_UnitIsDisarmed(lua_State* L) {
    return UnitHasFlag(L, kUnitFlagDisarmed);
}

int Lua_UnitIsSilenced(lua_State* L) {
    return UnitHasFlag(L, kUnitFlagSilenced);
}

int Lua_UnitOccupations(lua_State* L) {
    void* unit = UnitFromArg(L);
    if (unit == nullptr) {
        return 0;
    }
    // `eUnitNpcFlags` and not `eUnitFieldNpcFlags`: upstream's own
    // `DescriptorsEnums.h` drops the `Field` from this one name while keeping
    // it on its neighbours, and client_api.h quotes it as written so that a
    // reader greps a name that exists.
    PushNumber(L, clientapi::Field(unit, clientapi::eUnitNpcFlags));
    return 1;
}

int Lua_UnitOwner(lua_State* L) {
    void* unit = UnitFromArg(L);
    if (unit == nullptr) {
        return 0;
    }

    // `summoned_by` first, `created_by` as the fallback -- upstream's
    // order, and the order is the feature: a summoned pet has both fields set,
    // and the summoner is what a player means by "owner", while `created_by` is
    // who spawned it, which for a hunter pet is the hunter but for a GM-spawned
    // mob is the GM.
    //
    // Field64 and not two `Field` calls.  A GUID is two descriptor fields, and
    // assembling it from halves would mean choosing which half is high -- a
    // choice that, made wrongly, yields a well-formed GUID for the wrong
    // object.  Reading the same eight bytes upstream's `desc->summoned_by`
    // reads means there is no order to get wrong.
    uint64_t owner_guid =
        clientapi::Field64(unit, clientapi::eUnitFieldSummonedby);
    if (owner_guid == 0) {
        owner_guid = clientapi::Field64(unit, clientapi::eUnitFieldCreatedby);
    }
    if (owner_guid == 0) {
        return 0;
    }

    const clientapi::Api& api = clientapi::Get();
    void* owner = api.objectGet != nullptr
                      ? api.objectGet(owner_guid, clientapi::eTypemaskUnit,
                                      __FILE__, __LINE__)
                      : nullptr;
    if (owner == nullptr) {
        return 0;
    }

    // "UNKNOWN" rather than nothing, which is upstream's choice and is
    // load-bearing: it distinguishes "there is an owner and the client cannot
    // name it" from "there is no owner", and the second return value tells an
    // addon which object to go and ask about either way.
    const char* name = clientapi::ObjectName(owner);
    PushString(L, name != nullptr ? name : "UNKNOWN");

    // `std::format("0x{:016X}", owner_guid)` in upstream.  `snprintf`
    // rather than `std::format` because the plugin is built `-std=c++17` --
    // build.sh's floor, not a preference -- and the two produce identical
    // output.  Uppercase because upstream's `:X` is uppercase, and because
    // `GuidFromString` reads either case back, which is what makes the round
    // trip testable.  Nineteen characters plus the terminator.
    char guid_text[20];
    std::snprintf(guid_text, sizeof guid_text, "0x%016llX",
                  static_cast<unsigned long long>(owner_guid));
    PushString(L, guid_text);
    return 2;
}

// `checkToken` from UnitAPI.cpp's anonymous namespace.
//
// Upstream writes this with a shadowed variable --
// `if (const guid_t guid_t = ...; guid_t == guid)` -- which compiles and works
// and is the kind of thing that should not be carried across a port, because
// the next reader has to decode it before they can trust it.  `candidate` says
// the same thing.
bool TokenMatches(lua_State* L, const char* token, uint64_t guid) {
    if (clientapi::GuidFromUnitToken(token) == guid) {
        PushString(L, token);
        return true;
    }
    return false;
}

// `checkIndexedTokens`: `base` + a 1-based index, tried in order.
//
// Upstream builds each token with `std::format("{}{}", base, i)`.  The
// buffer here is sized from the call sites below rather than guessed: the
// longest base is "arenapet" (8 characters) and the largest index any caller
// passes is 40, so the longest token this can produce is "raidpet40" -- nine
// characters and a terminator.
bool IndexedTokenMatches(lua_State* L, const char* base, int first, int last,
                         uint64_t guid) {
    for (int i = first; i <= last; ++i) {
        char token[16];
        std::snprintf(token, sizeof token, "%s%d", base, i);
        if (TokenMatches(L, token, guid)) {
            return true;
        }
    }
    return false;
}

int Lua_UnitTokenFromGUID(lua_State* L) {
    CheckStringAt(L, 1);
    const char* text = CheckString(L, 1);
    if (text == nullptr) {
        return 0;
    }

    // Upstream calls `object_mgr::str2Guid` here -- the 32-bit client's
    // own parser at `0x0074D120` -- and this is the one call in class O whose
    // target is transcribed instead of bound.  object_api.cpp records the four
    // searches that were run for its x64 translation and why a signature built
    // from the surviving structure would have been a guess; the short version
    // is that the function has no client state in it, so a transcription is
    // exact where a weak pattern would have been an indirect call.
    //
    // Upstream calls `str2Guid` and *not* its own `string2Guid` wrapper,
    // which is the difference between accepting a bare hex GUID and also
    // accepting a unit token.  Preserved: `UnitTokenFromGUID("target")` is nil.
    const uint64_t guid = clientapi::GuidFromString(text);

    // Zero is not a GUID any object has, so the client's lookup would fail
    // anyway -- but it is checked first because it is the common case (an
    // unparseable string) and because it makes the `objectGet` call below
    // unconditional on a real GUID.
    const clientapi::Api& api = clientapi::Get();
    if (guid == 0 || api.objectGet == nullptr ||
        api.objectGet(guid, clientapi::eTypemaskUnit, __FILE__, __LINE__) ==
            nullptr) {
        return 0;
    }

    // Upstream's order, and the order is observable: a GUID that is both
    // the player and `raid1` answers "player", and the fixed tokens are tried
    // before any indexed run.
    //
    // This is a brute-force search over the client's token parser and it stays
    // one on purpose.  Waystone has the direction this is *not* -- a
    // `guidToUnitToken` that goes the other way -- but using it would change
    // the answer, because the client resolves a GUID to whichever token it
    // prefers internally, and it returns a pointer into a global scratch buffer
    // that the next call overwrites.  Upstream's preference order is part
    // of this function's contract; the loop is how it is spelled.
    for (const char* token :
         {"player", "vehicle", "pet", "target", "focus", "mouseover"}) {
        if (TokenMatches(L, token, guid)) {
            return 1;
        }
    }
    if (IndexedTokenMatches(L, "party", 1, 4, guid))      { return 1; }
    if (IndexedTokenMatches(L, "partypet", 1, 4, guid))   { return 1; }
    if (IndexedTokenMatches(L, "raid", 1, 40, guid))      { return 1; }
    if (IndexedTokenMatches(L, "raidpet", 1, 40, guid))   { return 1; }
    if (IndexedTokenMatches(L, "arena", 1, 5, guid))      { return 1; }
    if (IndexedTokenMatches(L, "arenapet", 1, 5, guid))   { return 1; }
    if (IndexedTokenMatches(L, "boss", 1, 5, guid))       { return 1; }

    // Upstream's `nameplate<N>` tail, which used to be the note this
    // comment was: `getTokenId(guid)` and `std::format("nameplate{}",
    // token_id + 1)`.  The registry is the plugin's own -- `plate_registry.h` --
    // and it is the same registry the `C_NamePlate` getters read, so the token
    // a unit answers here is the token `GetNamePlateTokenByGUID` answers for
    // it, by construction rather than by two implementations agreeing.
    //
    // Upstream reaches this through `name_plates::getTokenId`, a thin
    // forwarding function over the same `EntryManager`; there is no client call
    // involved at all, which is why this tail could not be written before the
    // registry existed and needs no measurement now.
    //
    // Last, after every fixed and indexed token, and that order is the
    // upstream's: a creature that is the player *and* on a nameplate answers
    // "player".
    const int token_id = nameplates::TokenIdOf(guid);
    if (token_id >= 0) {
        PushString(L, nameplates::Token(static_cast<size_t>(token_id)));
        return 1;
    }
    return 0;
}

}  // namespace

void InstallUnit() {
    const luaapi::Api& lua = luaapi::Get();
    const clientapi::Api& client = clientapi::Get();

    // One all-or-nothing check, unlike window.cpp's per-function split, and
    // the difference is real rather than a shortcut: every function in this
    // group needs the same two things -- the argument checks that raise on a
    // bad call, and the client's object layer -- and there is no partial group
    // to salvage without them.  A unit function that cannot check its argument
    // raises the wrong error; one that cannot look an object up answers zero to
    // every question, silently, which is worse than being absent.
    //
    // `lua.ready()` is exactly "all four of pushnumber, pushstring,
    // checklstring and checktype resolved", which is why it is the test rather
    // than four comparisons.
    if (!lua.ready() || !client.ready()) {
        wslog::Warn("class O not registered: %s",
                    !lua.ready() ? "the Lua C API is incomplete"
                                 : "the client object layer did not resolve");
        return;
    }

    // Registration order follows upstream's `kFuncs` table, so that the
    // log of a real client reads the same way UnitAPI.cpp does.
    //
    // `UnitIsSilenced` is the one name in this list the client registers too:
    // `ChatRegisterScriptFunctions` is the twelfth of the sixty-four registrars
    // in `LoadScriptFunctions`, and this name is in its table.  The client's
    // write is later than this one and wins, which is the whole reason the
    // bridge claims its surface again at the end of every registration burst
    // rather than only here -- bridge.cpp's header carries the argument, and
    // `AwesomeWotlk_BridgeInfo`'s `claims=` field is how a live client shows it.
    bridge::Register("UnitIsControlled", &Lua_UnitIsControlled);
    bridge::Register("UnitIsDisarmed", &Lua_UnitIsDisarmed);
    bridge::Register("UnitIsSilenced", &Lua_UnitIsSilenced);
    bridge::Register("UnitOccupations", &Lua_UnitOccupations);
    bridge::Register("UnitOwner", &Lua_UnitOwner);
    bridge::Register("UnitTokenFromGUID", &Lua_UnitTokenFromGUID);
}

}  // namespace features
