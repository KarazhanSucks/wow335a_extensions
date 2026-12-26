// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// wow_sqlite.dll - the native half of LibSQLite-1.0.
//
// The DLL embeds SQLite and exposes one Lua global, WOWSQLITE_NATIVE, which is
// a single opcode-dispatched function (see docs/ABI below and the Lua library
// in LibSQLite-1.0.lua).
//
// Nothing in this file is specific to an addon.  The Lua side owns ergonomics;
// this side owns SQLite, handle validation, file paths and the bridge.
#pragma once

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cstddef>
#include <cstdint>

namespace wow_sqlite {

// The ABI the Lua library speaks.  Bump it only when an opcode's meaning
// changes incompatibly; additive opcodes keep the same number.
constexpr int kAbiVersion = 1;

constexpr const char* kGlobalName = "WOWSQLITE_NATIVE";
constexpr const char* kIniName = "wow_sqlite.ini";
constexpr const char* kIniSection = "wow_sqlite";
constexpr const char* kLogName = "wow_sqlite.log";

// Handle tables.  A handle is (generation << 16) | (slot + 1); the generation
// makes a stale handle from a closed database or finalized statement fail
// instead of aliasing a newly created one.
constexpr int kMaxDatabases = 64;
constexpr int kMaxStatements = 4096;

// Input caps.  A native crash takes the whole client down, so every length is
// checked before SQLite sees it.  Values larger than this are almost certainly
// a bug in the caller (SavedVariables blobs, not SQL parameters).
constexpr size_t kMaxSqlBytes = 1u << 20;    // 1 MiB per statement batch
constexpr size_t kMaxValueBytes = 64u << 20; // 64 MiB per text/blob parameter

// ---------------------------------------------------------------------------
// The stock 3.3.5a (build 12340) Lua 5.1 C API entry points.
//
// These are the client's statically linked Lua functions.  Each address was
// verified against the stock WoW.exe, and the DLL checks every function's
// first bytes again at run time.  The test host substitutes its own
// implementation through lp_set_lua_api(), and the desktop integration test
// fills the table from lua51.dll through luaopen_wow_sqlite().
// ---------------------------------------------------------------------------
constexpr uintptr_t kLuaStateGlobal = 0x00D3F78C;  // lua_State* (FrameXML)
constexpr uintptr_t kLuaGetTop = 0x0084DBD0;
constexpr uintptr_t kLuaSetTop = 0x0084DBF0;
constexpr uintptr_t kLuaType = 0x0084DEB0;
constexpr uintptr_t kLuaToNumber = 0x0084E030;
constexpr uintptr_t kLuaToLString = 0x0084E0E0;
constexpr uintptr_t kLuaPushNil = 0x0084E280;
constexpr uintptr_t kLuaPushNumber = 0x0084E2A0;
constexpr uintptr_t kLuaPushLString = 0x0084E300;
constexpr uintptr_t kLuaPushString = 0x0084E350;
constexpr uintptr_t kLuaPushCClosure = 0x0084E400;
constexpr uintptr_t kLuaPushBoolean = 0x0084E4D0;
constexpr uintptr_t kLuaGetField = 0x0084E590;
constexpr uintptr_t kLuaSetField = 0x0084E900;

constexpr int kLuaGlobalsIndex = -10002;  // LUA_GLOBALSINDEX (Lua 5.1)
constexpr int kLuaTNil = 0;
constexpr int kLuaTBoolean = 1;
constexpr int kLuaTNumber = 3;
constexpr int kLuaTString = 4;

// The client's TLS slot index.  IsClientThread() walks fs:[0x2c] with it, the
// same chain the client's own ClntObjMgrObjectPtr uses.  Lua may only be
// touched from a thread that carries this block.
constexpr uintptr_t kClientTlsIndex = 0x00D439BC;

struct LuaApi {
    int (__cdecl* gettop)(void* L);
    void (__cdecl* settop)(void* L, int idx);
    int (__cdecl* type)(void* L, int idx);
    double (__cdecl* tonumber)(void* L, int idx);
    const char* (__cdecl* tolstring)(void* L, int idx, size_t* len);
    void (__cdecl* pushnil)(void* L);
    void (__cdecl* pushnumber)(void* L, double n);
    void (__cdecl* pushboolean)(void* L, int b);
    void (__cdecl* pushlstring)(void* L, const char* s, size_t len);
    void (__cdecl* pushstring)(void* L, const char* s);
    void (__cdecl* pushcclosure)(void* L, int (__cdecl* fn)(void* L), int n);
    void (__cdecl* getfield)(void* L, int idx, const char* k);
    void (__cdecl* setfield)(void* L, int idx, const char* k);
};

LuaApi ClientLuaApi();
extern LuaApi g_api;

// ---------------------------------------------------------------------------
// Opcodes.  The Lua library's Lib.OP table mirrors this list.
// ---------------------------------------------------------------------------
enum Opcode : int {
    OP_OPEN = 1,
    OP_CLOSE = 2,
    OP_EXEC = 3,
    OP_PREPARE = 4,
    OP_FINALIZE = 5,
    OP_BIND_NULL = 6,
    OP_BIND_INT = 7,
    OP_BIND_DOUBLE = 8,
    OP_BIND_TEXT = 9,
    OP_BIND_BLOB = 10,
    OP_STEP = 11,
    OP_RESET = 12,
    OP_CLEAR_BINDINGS = 13,
    OP_COLUMN_COUNT = 14,
    OP_COLUMN_NAME = 15,
    OP_COLUMN_TYPE = 16,
    OP_COLUMN_INT = 17,
    OP_COLUMN_DOUBLE = 18,
    OP_COLUMN_TEXT = 19,
    OP_COLUMN_BLOB = 20,
    OP_ERRMSG = 21,
    OP_ERRCODE = 22,
    OP_CHANGES = 23,
    OP_LAST_INSERT_ROWID = 24,
    OP_BUSY_TIMEOUT = 25,
    OP_PARAM_COUNT = 26,
    OP_PARAM_INDEX = 27,
    OP_PARAM_NAME = 28,
    OP_BACKUP = 29,
    OP_VERSION = 30,
    OP_ABI_VERSION = 31,
};

enum Status : int {
    SQLITE_ROW_ = 100,
    SQLITE_DONE_ = 101,
};

// ---------------------------------------------------------------------------
// Configuration (wow_sqlite.ini next to the DLL)
// ---------------------------------------------------------------------------
struct Config {
    bool enabled;           // master switch (default 1)
    bool log;               // write wow_sqlite.log (default 1)
    bool restrictToGameDir; // reject paths outside the game directory
    bool allowAbsolutePaths;
    bool createDirectories; // create missing parent folders of a database
    int maxDatabases;
    int maxStatements;
    int defaultBusyTimeoutMs;
    char logPath[MAX_PATH];
    char moduleDir[MAX_PATH];
};

Config& GetConfig();
void ReadConfig(HMODULE module);

// ---------------------------------------------------------------------------
// Logging
// ---------------------------------------------------------------------------
void Log(const char* fmt, ...) __attribute__((format(printf, 1, 2)));

// ---------------------------------------------------------------------------
// Client / Lua state helpers
// ---------------------------------------------------------------------------
bool IsClientThread();
bool IsReadableRange(const void* p, size_t n);

// The client's lua_State*, or nullptr before the script system is up.
void* CurrentLuaState();

// Publishes WOWSQLITE_NATIVE into L.  The caller guarantees it is a client
// thread and that L is the client's live state.
bool InstallGlobal(void* L);
bool GlobalPresent(void* L);
bool Registered();

// Installs the one-shot message-pump hook used to reach a client thread at a
// point where Lua is not executing.  Idempotent; can be called from DllMain.
void InstallPumpHook();
void RemovePumpHook();

// Reads config lazily and attempts registration.  Called from the pump.
void PumpTick();

void Shutdown();

}  // namespace wow_sqlite
