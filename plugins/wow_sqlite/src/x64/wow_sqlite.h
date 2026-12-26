// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// wow_sqlite_64.dll - the native half of LibSQLite-1.0 (64-bit build).
//
// The DLL embeds SQLite 3.54.1 and exposes one Lua global, WOWSQLITE_NATIVE,
// which is a single opcode-dispatched function (see the Opcode table below and
// the Lua library in LibSQLite-1.0.lua).
//
// Nothing in this file is specific to an addon.  The Lua side owns ergonomics;
// this side owns SQLite, handle validation, file paths and the bridge.
//
// The 64-bit clients have no fixed Lua addresses.  The thirteen Lua 5.1 C API
// entry points live in the client image and differ between the Waystone
// family (statically linked Lua 5.1) and the WowClient64 family (LuaJIT 2.1
// GC64); sites.cpp resolves them at run time by signature and structure.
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
constexpr const char* kIniName = "wow_sqlite_64.ini";
constexpr const char* kIniSection = "wow_sqlite";
constexpr const char* kLogName = "wow_sqlite_64.log";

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

constexpr int kLuaGlobalsIndex = -10002;  // LUA_GLOBALSINDEX (Lua 5.1)
constexpr int kLuaTNil = 0;
constexpr int kLuaTBoolean = 1;
constexpr int kLuaTNumber = 3;
constexpr int kLuaTString = 4;

// The x64 Lua 5.1 C API surface the bridge calls.  The same public signatures
// are exposed by both the Waystone Lua 5.1 and WowClient64 LuaJIT 2.1 GC64
// runtimes; only the internal function bodies and TValue layouts differ.
struct LuaApi {
    int (*gettop)(void* L);
    void (*settop)(void* L, int idx);
    int (*type)(void* L, int idx);
    double (*tonumber)(void* L, int idx);
    const char* (*tolstring)(void* L, int idx, size_t* len);
    void (*pushnil)(void* L);
    void (*pushnumber)(void* L, double n);
    void (*pushboolean)(void* L, int b);
    void (*pushlstring)(void* L, const char* s, size_t len);
    void (*pushstring)(void* L, const char* s);
    void (*pushcclosure)(void* L, int (*fn)(void* L), int n);
    void (*getfield)(void* L, int idx, const char* k);
    void (*setfield)(void* L, int idx, const char* k);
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
// Configuration (wow_sqlite_64.ini next to the DLL)
// ---------------------------------------------------------------------------
struct Config {
    bool enabled;           // master switch (default 1)
    bool log;               // write wow_sqlite_64.log (default 1)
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
