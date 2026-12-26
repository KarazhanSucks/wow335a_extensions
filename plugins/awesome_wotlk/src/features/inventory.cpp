// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// Class H, row 4: GetInventoryItemTransmog.
//
// One function, and the first of class H's eleven to ship.  It travels with
// class H because it was held back with the rest of them, not because it is
// deep: §3's dependency column has it as class **O** -- a unit id, a client
// object, a descriptor field -- and that is what it reads like.  No hook, no
// frame, no client `.text` state.  It needed §9's layout answer and one more
// measurement on top of it (§13.1), and then it was a descriptor read.
//
// Upstream, in full (`Inventory.cpp:14-31`):
//
//     if (!lua::isString(l, 1) || !lua::isNumber(l, 2)) { throwError("Usage: %s(unitID, slotID)"); }
//     const char* uint_id = lua::checkString(l, 1);
//     LuaNumber raw = lua::checkNumber(l, 2);
//     int idx = static_cast<int>(raw) - 1;
//     guid_t guid = object_mgr::string2Guid(uint_id);
//     if (raw != static_cast<LuaNumber>(static_cast<int>(raw)) || (guid == 0u)) {
//         lua::throwError(l, "Usage: %s(unitID, slotID)");
//     }
//     auto* player = object_mgr::get<CGPlayer_C>(guid, eTypemaskPlayer);
//     if (player == nullptr) { return 0; }
//     auto* entry = player->descriptors_;
//     if (entry == nullptr) { return 0; }
//     if (idx < 0 || idx >= std::ssize(entry->player_entry.visible_items)) { return 0; }
//     lua::pushNumber(l, entry->player_entry.visible_items[idx].entry_id);
//     lua::pushNumber(l, entry->player_entry.visible_items[idx].enchant);
//     return 2;
//
// Three things about it decide the plugin, and each is a way to get a
// plausible-looking wrong answer:
//
//   * **The slot is 1-based, and the unit id is a unit id.**  `idx` is
//     `raw - 1`, so slot 1 is `visible_items[0]`; slot 0 -- which is in range
//     for the array -- is not a slot at all and answers nothing.  And a
//     *fractional* slot raises rather than truncating: `0.5` is not slot 1 and
//     `1.5` is not slot 1 either.
//   * **"No answer" and "an empty slot" are different answers.**  A failure
//     answers *no values* -- `select("#", GetInventoryItemTransmog("target",
//     20))` is 0 -- while a live player with an empty slot answers two zeroes.
//     The two pushes below only happen on a live player and a live array, and
//     an addon that counts its returns sees the difference.
//   * **The unit id is resolved upstream's way**, through `string2Guid`
//     and not through `str2Guid` -- so `"target"` and
//     `"0x00000000000000A1"` both name the same player here, where
//     `UnitTokenFromGUID("target")` is nil (`client_api.h`, `StringToGuid`).
//
// Three deviations from upstream, all deliberate:
//
//   * the two argument checks are `luaL_checktype` rather than upstream's
//     `isString`/`isNumber` plus a `Usage:` message -- the same substitution
//     class O makes and class D's spell function makes, for the same reason:
//     the set of calls that raise is identical and only the wording is Lua's
//     own.  It is the *raise itself* that matters here, so the third raise --
//     which is not a type question at all -- keeps upstream's text;
//   * the whole-number test is a range test plus a round trip rather than the
//     upstream's `raw != (LuaNumber)(int)raw`, because that one *performs* the
//     narrowing conversion on values it cannot represent.  The accepted set is
//     identical; `WholeNumber` below is where that is argued;
//   * an unresolvable unit id raises, which on this client needs the sentinel
//     normalised first -- `client_api.h`'s `kUnresolvedToken` and
//     `StringToGuid`.  This is the one place where the plugin does something the
// upstream does not have to, and §13.2 records it.

#include "features/features.h"

#include "client/client_api.h"
#include "log.h"
#include "lua_bridge/bridge.h"
#include "lua_bridge/lua_api.h"

#include <cstdint>

namespace features {
namespace {

// --- the Lua calls, in the client's types ----------------------------------
//
// The same thin checked wrappers as unit.cpp and item.cpp, for the same reason:
// a feature must never dereference an unresolved entry point.  InstallInventory
// below declines to register anything whose call is missing, so in practice
// these are all live when they run -- but "in practice" is not a guarantee
// worth betting a client crash on.

void PushNumber(lua_State* L, double v) {
    const luaapi::Api& api = luaapi::Get();
    if (api.pushNumber != nullptr) {
        api.pushNumber(L, v);
    }
}

const char* CheckString(lua_State* L, int idx) {
    const luaapi::Api& api = luaapi::Get();
    return api.checkLstring != nullptr ? api.checkLstring(L, idx, nullptr)
                                       : nullptr;
}

double CheckNumber(lua_State* L, int idx) {
    const luaapi::Api& api = luaapi::Get();
    return api.toNumber != nullptr ? api.toNumber(L, idx) : 0.0;
}

// Upstream's type tests -- `lua::isString(l, 1)`, `lua::isNumber(l, 2)` --
// plus the raise that follows them, in one call each.
//
// `luaL_checktype` tests the same tag with the same strictness and raises
// through `luaL_argerror`, which reads the function's name off the Lua call
// stack the way upstream's own `throwError` does.  unit.cpp carries the
// longer version of this argument, including why `luaL_checklstring` alone is
// not enough -- it *coerces*, so a port that only called it would accept
// `GetInventoryItemTransmog(5, 1)` where upstream raises.
//
// Two calls rather than one helper per argument: the tags are what differ, and
// a reader comparing this against upstream's single `||` should be able to
// see both tests.
void CheckTypeAt(lua_State* L, int idx, int tag) {
    const luaapi::Api& api = luaapi::Get();
    if (api.checkType != nullptr) {
        api.checkType(L, idx, tag);
    }
}

// --- the slot ---------------------------------------------------------------

// Upstream's `raw != static_cast<LuaNumber>(static_cast<int>(raw))`, which
// is true for exactly the values an `int` cannot hold: everything outside
// [INT_MIN, INT_MAX], and every fraction inside it.
//
// Why it is not spelled that way here: upstream's version *performs* the
// narrowing conversion on `raw` before testing the result, and in C++ that
// conversion is undefined for a value that does not fit.  MSVC's `cvttsd2si`
// happens to yield INT_MIN, which is why upstream gets away with it -- the
// round trip then fails and the value raises, which is the outcome it wants.
// The range test below reaches that outcome without the undefined step, and the
// two agree on every input including NaN: NaN fails the range test here, and
// there `(int)NaN` is INT_MIN while `(LuaNumber)INT_MIN != NaN`.
//
// The bounds are exact rather than approximate -- -2^31 and 2^31-1 are both
// representable as doubles -- so there is no value inside the range that the
// conversion can round and no value outside it that it could have held.
bool WholeNumber(double v) {
    return v >= -2147483648.0 && v <= 2147483647.0 &&
           v == static_cast<double>(static_cast<int>(v));
}

// --- GetInventoryItemTransmog ----------------------------------------------

int Lua_GetInventoryItemTransmog(lua_State* L) {
    const luaapi::Api& lua = luaapi::Get();

    // Upstream's order: argument 1 first, then argument 2.  With the
    // upstream's strictness -- both are tag tests, not coercions.
    CheckTypeAt(L, 1, luaapi::kTString);
    CheckTypeAt(L, 2, luaapi::kTNumber);

    const char* const unit_id = CheckString(L, 1);
    const double raw = CheckNumber(L, 2);

    // The unit id is resolved *before* either condition is tested, which is the
    // upstream's order and is kept: `string2Guid` is where this client's
    // sentinel appears, and doing it in the same place as upstream means
    // the two disagree about nothing.
    const guid_t guid = clientapi::StringToGuid(unit_id);

    if (!WholeNumber(raw) || guid == 0) {
        // Upstream's own message, with the name its `throwError` would
        // have fetched from the call stack spelled out.  Unlike the two checks
        // above this one is not a type question -- "a whole number in range,
        // and a unit id that names something" is not a question `luaL_check*`
        // can ask -- so it is upstream's wording or none.
        //
        // It is a printf format as far as `luaL_error` is concerned, and the
        // text contains no `%`.
        lua.luaLError(L, "Usage: GetInventoryItemTransmog(unitID, slotID)");
        return 0;  // luaL_error does not return
    }

    // Past the raise, so `raw` is a whole number inside `int`'s range and this
    // conversion is defined.  `- 1` because upstream's slots are 1-based:
    // slot 1 is `visible_items[0]`.
    const int idx = static_cast<int>(raw) - 1;

    const clientapi::Api& client = clientapi::Get();
    // The file/line pair is provably dead in Waystone's own body and is passed
    // anyway -- client_api.h gives the reason.  `eTypemaskPlayer` and not
    // `eTypemaskUnit`, which is a real distinction rather than a formality: a
    // wrong mask makes the lookup answer null, and the function then answers
    // nothing for every slot on a player that is standing right there.
    void* player = client.objectGet != nullptr
                       ? client.objectGet(guid, clientapi::eTypemaskPlayer,
                                          __FILE__, __LINE__)
                       : nullptr;
    if (player == nullptr) {
        return 0;
    }

    // Two separate answers, and both are "no values" rather than a raise: a
    // player whose descriptor block is not there, and a slot outside the array.
    // They are checked separately because upstream checks them separately
    // and because the *order* is observable in one case -- a bad slot on a
    // player with no descriptor block is answered by the first test, so the
    // slot bound is never consulted.
    if (clientapi::Descriptors(player) == nullptr) {
        return 0;
    }
    if (idx < 0 || idx >= clientapi::kVisibleItemSlots) {
        return 0;
    }

    // Two zeroes for an empty slot, which is a different answer from the two
    // `return 0`s above: this one returned 2.
    const clientapi::PlayerVisibleItem item =
        clientapi::VisibleItem(player, idx);
    PushNumber(L, item.entry_id);
    PushNumber(L, item.enchant);
    return 2;
}

// --- the gate ---------------------------------------------------------------

// What this one function needs, named rather than inferred from `ready()`.
//
// `lua.ready()` is "pushNumber and pushString and checkLstring and checkType",
// and this function never pushes a string -- so the generic test would decline
// to register a function that would have worked.  Class D's `SpellProblem` is
// the same argument in the other direction; the rule both follow is that the
// gate names every call the function makes and nothing else.
const char* TransmogProblem(const luaapi::Api& lua,
                            const clientapi::Api& client) {
    if (lua.checkType == nullptr || lua.checkLstring == nullptr) {
        return "luaL_checktype or luaL_checklstring did not resolve";
    }
    if (lua.pushNumber == nullptr) {
        return "lua_pushnumber did not resolve";
    }
    if (lua.toNumber == nullptr) {
        return "lua_tonumber did not resolve, and the slot has to be read as a "
               "number";
    }
    if (lua.luaLError == nullptr) {
        return "luaL_error did not resolve, and this function raises its own "
               "Usage: message";
    }
    if (!client.ready()) {
        return "the client object layer did not resolve";
    }
    return nullptr;
}

}  // namespace

void InstallInventory() {
    const char* const problem =
        TransmogProblem(luaapi::Get(), clientapi::Get());
    if (problem != nullptr) {
        wslog::Warn("GetInventoryItemTransmog not registered: %s", problem);
        return;
    }

    // Upstream's `Inventory.cpp` registers exactly this one name (and,
    // through the same `luaOpenInventory`, nothing else), so the "order" here
    // is not a choice.
    bridge::Register("GetInventoryItemTransmog", &Lua_GetInventoryItemTransmog);
}

}  // namespace features
