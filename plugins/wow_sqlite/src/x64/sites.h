// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// Runtime site resolution for wow_sqlite.dll.
//
// The 64-bit clients have no fixed Lua addresses and differ in their embedded
// Lua implementation: the nine Waystone images link Lua 5.1 statically, while
// the two WowClient64 images link LuaJIT 2.1 (GC64).  Both expose the Lua 5.1 C
// API, so the DLL calls the same thirteen functions on both families, but the
// machine-code signature of each differs.
//
// Every one of the thirteen functions is resolved by signature with the total
// match count across all measured spellings required to be exactly one, then
// checked structurally (cross-calls, type-tag/mark agreement, and the client's
// own FrameScript_RegisterFunction body for the state global and the
// pushcclosure/string/setfield identities).  The lua_State* global slot, the
// client TLS index/offset, and the function-pointer validator are derived by
// structure from the image's own bytes; nothing is copied from the 32-bit
// build or hard-coded to one client build.
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

#include "validate.h"

namespace wow_sqlite {

enum class Family { None, Waystone, LuaJit };

const char* FamilyName(Family family);

struct ResolvedSites {
    Family family = Family::None;
    bool ok = false;
    std::string error;

    // The thirteen Lua 5.1 C API entry points.
    uint8_t* lua_gettop = nullptr;
    uint8_t* lua_settop = nullptr;
    uint8_t* lua_type = nullptr;
    uint8_t* lua_tonumber = nullptr;
    uint8_t* lua_tolstring = nullptr;
    uint8_t* lua_pushnil = nullptr;
    uint8_t* lua_pushnumber = nullptr;
    uint8_t* lua_pushlstring = nullptr;
    uint8_t* lua_pushstring = nullptr;
    uint8_t* lua_pushcclosure = nullptr;
    uint8_t* lua_pushboolean = nullptr;
    uint8_t* lua_getfield = nullptr;
    uint8_t* lua_setfield = nullptr;

    // FrameScript_RegisterFunction (and the lua_State* global it loads).
    uint8_t* register_function = nullptr;
    bool register_detoured = false;
    void** state_slot = nullptr;

    // Client-thread test chain: _tls_index cell and the TLS block offset of
    // s_curMgr (0x10 on Waystone, 0xa1b30 on WowClient64).
    uint32_t* tls_index = nullptr;
    uint32_t tls_offset = 0;
    bool tls_ok = false;

    // Client OsValidateFunctionPointer and the two bounds cells it loads.
    validate::Targets validator;
};

// Scans the host .text, resolves and structurally verifies every site, and
// resolves the validator targets.  Never writes client memory.
bool ResolveSites(ResolvedSites& out);

}  // namespace wow_sqlite
