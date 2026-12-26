// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// Class D: GetItemInfoInstant and GetSpellBaseCooldown.
//
// Two functions that read the client's own data -- a DBC for the spell, the item
// cache and two more DBCs for the item -- and the first group in this plugin whose
// *data* is bound rather than only its functions.  src/client/db_api.h holds the
// tables, item_cache.h the cache, item_api.h the three `CGItem_C` helpers, and
// the design notes is how each was derived.
//
// What upstream does, in the order it does it:
//
//   * `GetItemInfoInstant(itemID | "itemName" | "itemLink")` answers seven
//     values, and every one of them comes from somewhere else: the id it was
//     given, the class and sub-class *names* from `itemClass`/`itemSubClass`,
//     the `INVTYPE_*` token from `kIdToStr`, the art path from `getInvArtById`,
//     and the class and sub-class *ids* straight out of the cache record.  It is
//     called *instant* because none of that asks the server for anything: an
//     item the client has never seen answers with a raise, not a wait.
//
//   * `GetSpellBaseCooldown(spellID)` answers two numbers: the cooldown and the
//     global cooldown.  Its one interesting rule is that when a spell's own
//     cooldown is zero, the spells it triggers are consulted -- a spell whose
//     cooldown lives on what it casts -- and the two answers become maxima over
//     the three trigger slots.
//
// Three deviations from upstream, all deliberate and all argued where they
// happen rather than here:
//
//   * `GetItemInfoInstant`'s string path does not fall back to `getItemId`
//     (item_api.h, `ItemIdFromText`);
//   * `GetSpellBaseCooldown`'s argument check is `luaL_checktype`, so a bad call
//     raises Lua's own wording rather than `Usage: GetSpellBaseCooldown(spellID)`
//     -- the same substitution class O makes, and for the same reason;
//   * a number outside `uint32_t` answers no values on both paths instead of
//     being converted (see the two range tests below).
//
// The one place upstream's own wording *is* kept is `GetItemInfoInstant`'s,
// because it cannot be expressed as a check: "a number or a string" is not a
// question `luaL_checktype` can ask, and `Invalid itemID` is a value error with
// no `luaL_check*` spelling at all.  lua_api.h's `raiseReady()` is the gate that
// exists for that.

#include "features/features.h"

#include "client/db_api.h"
#include "client/item_api.h"
#include "client/item_cache.h"
#include "log.h"
#include "lua_bridge/bridge.h"
#include "lua_bridge/lua_api.h"

#include <algorithm>
#include <cstdint>

namespace features {
namespace {

// --- the Lua calls, in the client's types ----------------------------------
//
// The same thin checked wrappers as unit.cpp, for the same reason.  The gates in
// InstallItem() below are per function and name every call that function makes,
// so in practice these are all live when they run -- but "in practice" is not a
// guarantee worth betting a client crash on.

void PushNumber(lua_State* L, double v) {
    const luaapi::Api& api = luaapi::Get();
    if (api.pushNumber != nullptr) {
        api.pushNumber(L, v);
    }
}

// A null `s` pushes nil, which is Lua 5.1's own behaviour for
// `lua_pushstring(L, NULL)` -- not an accident being relied on: it is the same
// call upstream makes with the same possible nulls, from a client table
// whose string pointer the loader may not have filled in.
void PushString(lua_State* L, const char* s) {
    const luaapi::Api& api = luaapi::Get();
    if (api.pushString != nullptr) {
        api.pushString(L, s);
    }
}

// --- the cache record's class and sub-class, as names -----------------------
//
// Upstream's two `Item.cpp` helpers, translated.  Both walk a DBC, so both
// go through db_api's reads -- and that means both inherit the interesting
// answer: a table the client has not loaded yet has no rows, which is the same
// thing as a table that has no such row, and both answer `""`.

const char* ItemClassName(uint32_t class_id) {
    const dbapi::ItemClassRec* const rec =
        dbapi::Row<dbapi::ItemClassRec>(dbapi::Table::eItemClass, class_id);
    if (rec == nullptr) {
        return "";
    }
    // Not checked for null, which is upstream's behaviour and is safe here:
    // a null reaches `lua_pushstring` and becomes nil.  The locale block is
    // resolved by the client's loader, so a record whose locale had no string is
    // a row the file did not carry -- distinct from the row being absent, and
    // upstream distinguishes them by exactly this.
    return rec->class_name_lang;
}

const char* ItemSubClassName(uint32_t class_id, uint32_t sub_class_id) {
    // A scan and not a lookup, and that is the client's shape rather than this
    // plugin's: `itemSubClass`'s ids are sequential file positions, not the
    // (class, sub-class) pair anything looks it up by.  db_api.h's `FindRow` is
    // the same scan upstream's `findRow` is.
    const dbapi::ItemSubClassRec* const rec =
        dbapi::FindRow<dbapi::ItemSubClassRec>(
            dbapi::Table::eItemSubClass,
            [=](const dbapi::ItemSubClassRec& row) {
                return row.class_id == class_id &&
                       row.sub_class_id == sub_class_id;
            });
    if (rec == nullptr) {
        return "";
    }
    // `verbose_name_lang` when it is there, `display_name_lang` otherwise -- the
    // order is the feature.  "There" means non-null and non-empty: a verbose
    // name of `""` is a string the DBC carries and means nothing, and an addon
    // showing it would show a blank where the display name belongs.
    if (rec->verbose_name_lang != nullptr &&
        *rec->verbose_name_lang != '\0') {
        return rec->verbose_name_lang;
    }
    return rec->display_name_lang;
}

// --- GetItemInfoInstant -----------------------------------------------------

int Lua_GetItemInfoInstant(lua_State* L) {
    const luaapi::Api& lua = luaapi::Get();

    // Upstream's `!isNumber && !isString` test, asked once and kept, so
    // that the two paths below cannot disagree about which one is being taken.
    const int tag = lua.type(L, 1);
    if (tag != luaapi::kTNumber && tag != luaapi::kTString) {
        // Upstream's own message, with the name its `throwError` would have
        // fetched from the call stack spelled out.  It is a printf format as far
        // as `luaL_error` is concerned, and this text contains no `%`.
        lua.luaLError(L,
                      "Usage: GetItemInfoInstant(itemID | \"itemName\" | "
                      "\"itemLink\")");
        return 0;  // luaL_error does not return
    }

    uint32_t item_id = 0;
    if (tag == luaapi::kTNumber) {
        const double n = lua.toNumber(L, 1);
        // Upstream writes this as `n <= 0 || n != (uint32_t)n`, and the two
        // range tests here are that restated so that no conversion is out of
        // range -- a double below 1 or at 2^32 and above makes the conversion
        // undefined in C++ where the original's `cvttsd2si` produced a garbage
        // integer that then failed the equality test anyway.  For every double,
        // the two agree on which branch is taken: everything outside [1, 2^32)
        // answers no values, and an integral value inside it is the id.
        if (!(n >= 1.0) || n >= 4294967296.0) {
            return 0;
        }
        item_id = static_cast<uint32_t>(n);
        if (static_cast<double>(item_id) != n) {
            return 0;  // fractional: upstream's equality test
        }
    } else {
        const char* const input = lua.checkLstring(L, 1, nullptr);
        if (input != nullptr) {
            item_id = itemapi::ItemIdFromText(input);
        }
    }

    // Both paths converge here, including the string path that answered 0 --
    // which is upstream's shape and is worth keeping: an unresolvable name
    // gets `Invalid itemID`, the same error as an id the cache does not hold.
    const itemcache::Rec* const rec = itemcache::Find(item_id);
    if (rec == nullptr) {
        lua.luaLError(L, "Invalid itemID");
        return 0;  // luaL_error does not return
    }

    // Upstream's seven pushes, in its order.  Note which four come from
    // where: the first is the argument, the second and third are two DBCs, the
    // fourth is an array, the fifth is a function, and the last two are the same
    // record the names were derived from.
    PushNumber(L, item_id);
    PushString(L, ItemClassName(rec->item_class));
    PushString(L, ItemSubClassName(rec->item_class, rec->sub_class));
    PushString(L, itemapi::InvTypeToken(rec->inv_type));
    PushString(L, itemapi::InvArtById(rec->display_id));
    PushNumber(L, rec->item_class);
    PushNumber(L, rec->sub_class);
    return 7;
}

// --- GetSpellBaseCooldown ---------------------------------------------------

int Lua_GetSpellBaseCooldown(lua_State* L) {
    const luaapi::Api& lua = luaapi::Get();

    // `luaL_checktype` rather than upstream's `isNumber` plus a `Usage:`
    // raise: the set of calls that raise is identical and only the wording
    // differs -- Lua's own `bad argument #1 to 'GetSpellBaseCooldown' (number
    // expected, got string)` instead of upstream's.  See unit.cpp's
    // `CheckStringAt`, which makes the same substitution for the same reason.
    lua.checkType(L, 1, luaapi::kTNumber);

    // Upstream casts straight to `uint32_t` here, which is undefined for a
    // negative or out-of-range double; on its own 32-bit build `cvttsd2si`
    // produced 0x80000000, which is not a spell id, so the row lookup answered
    // null and the function answered no values.  The range test is that
    // behaviour written down instead of inherited from an instruction.
    const double n = lua.toNumber(L, 1);
    const uint32_t spell_id =
        (n >= 0.0 && n < 4294967296.0) ? static_cast<uint32_t>(n) : 0;

    const dbapi::SpellRec* const spell =
        dbapi::Row<dbapi::SpellRec>(dbapi::Table::eSpell, spell_id);
    if (spell == nullptr) {
        return 0;
    }

    uint32_t cd_time = spell->recovery_time != 0
                           ? spell->recovery_time
                           : spell->category_recovery_time;
    uint32_t gcd_time = spell->start_recovery_time;

    // The triggered-spell rule, and the reason it exists: some spells have no
    // cooldown of their own because the cooldown belongs to what they cast, so
    // with `cd_time` still zero the three `effect_trigger_spell` slots are asked
    // and the answers are folded in as maxima.  A slot naming the spell itself
    // is skipped, which is how the client spells "no trigger" in some rows and
    // would otherwise be a spell reading its own zero cooldown.
    if (cd_time == 0) {
        for (uint32_t triggered_id : spell->effect_trigger_spell) {
            if (triggered_id == 0 || triggered_id == spell_id) {
                continue;
            }
            const dbapi::SpellRec* const triggered =
                dbapi::Row<dbapi::SpellRec>(dbapi::Table::eSpell, triggered_id);
            if (triggered != nullptr) {
                const uint32_t trig_cd = triggered->recovery_time != 0
                                             ? triggered->recovery_time
                                             : triggered->category_recovery_time;
                cd_time = std::max(cd_time, trig_cd);
                gcd_time = std::max(gcd_time, triggered->start_recovery_time);
            }
        }
    }

    PushNumber(L, cd_time);
    PushNumber(L, gcd_time);
    return 2;
}

// --- the gates --------------------------------------------------------------
//
// Two functions, two sets of needs, and the sets are not the same -- so unlike
// class O's single all-or-nothing test, each is asked about on its own.  The
// difference is not hypothetical: `GetSpellBaseCooldown` needs no error message
// of its own and no `lua_type`, and `GetItemInfoInstant` needs no DBC chain
// beyond the two tables.
//
// Each returns the reason it cannot be registered, or null.

const char* InstantProblem(const luaapi::Api& lua) {
    if (!lua.raiseReady()) {
        return "the Lua C API is incomplete, or luaL_error did not resolve";
    }
    if (lua.type == nullptr) {
        return "lua_type did not resolve, and this function takes a number or "
               "a string";
    }
    if (lua.toNumber == nullptr) {
        return "lua_tonumber did not resolve";
    }
    if (!dbapi::Ready()) {
        return "the DBC tables did not resolve";
    }
    if (!itemcache::Ready()) {
        return "the item cache did not resolve";
    }
    if (!itemapi::Ready()) {
        return "the CGItem_C helpers did not resolve";
    }
    return nullptr;
}

const char* SpellProblem(const luaapi::Api& lua) {
    if (lua.checkType == nullptr || lua.pushNumber == nullptr) {
        return "luaL_checktype or lua_pushnumber did not resolve";
    }
    if (lua.toNumber == nullptr) {
        return "lua_tonumber did not resolve";
    }
    if (!dbapi::Ready()) {
        return "the DBC tables did not resolve";
    }
    return nullptr;
}

}  // namespace

void InstallItem() {
    const luaapi::Api& lua = luaapi::Get();

    // Registration order follows upstream's `kFuncs` registry -- Item.cpp
    // before Spell.cpp -- so that a real client's log reads the way the
    // upstream's own initializers run.
    const char* const instant_problem = InstantProblem(lua);
    if (instant_problem != nullptr) {
        wslog::Warn("GetItemInfoInstant not registered: %s", instant_problem);
    } else {
        bridge::Register("GetItemInfoInstant", &Lua_GetItemInfoInstant);
    }

    const char* const spell_problem = SpellProblem(lua);
    if (spell_problem != nullptr) {
        wslog::Warn("GetSpellBaseCooldown not registered: %s", spell_problem);
    } else {
        bridge::Register("GetSpellBaseCooldown", &Lua_GetSpellBaseCooldown);
    }
}

}  // namespace features
