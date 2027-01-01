// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// wow_sqlite.dll - SQLite for WoW 3.3.5a addons.
//
// One global Lua function, WOWSQLITE_NATIVE(opcode, ...), is published into
// the client's Lua state.  The Lua library (LibSQLite-1.0) turns it into a
// normal database API.  The opcode table is in wow_sqlite.h and is mirrored
// by LibSQLite-1.0.lua.
//
// Threading: the client's Lua state is single-threaded.  Every opcode runs on
// the client thread that called the Lua function; a global critical section
// also makes the handle tables safe against a late registrant.  SQLite is
// compiled with SQLITE_THREADSAFE=1 as a second line of defence.
//
// Registration: the DLL is loaded long before the client creates its Lua
// state and there is no plugin callback on a game thread.  An IAT hook on
// the main module's PeekMessageA runs on the game's message thread between
// frames.  The client's event wait spins through PeekMessageA at a high rate
// while input is flowing, so PumpTick() throttles everything behind the hook
// -- including the lua_State* lookup and its VirtualQuery readability probes
// -- to one tick; between ticks a pump call is a few comparisons.  Once the
// state exists the tick publishes the global; the hook stays installed as a
// low-cost pass-through so a /reload or world entry (the client destroys and
// recreates its lua_State) is detected and the global is published again.
// The allocator can reuse the old state's address for the new one, so a
// registered state is also checked for the global on the same tick rather
// than trusting pointer equality alone.  IAT patching does not depend on the
// host's code bytes.

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <cmath>
#include <string>
#include <vector>

#include "sqlite3.h"
#include "log_paths.h"
#include "plugin_names.h"
#include "sites.h"
#include "validate.h"
#include "wow_sqlite.h"
#include "wow_sqlite_version.h"

namespace wow_sqlite {

LuaApi g_api = {};

namespace {

// ---------------------------------------------------------------------------
// Module state
// ---------------------------------------------------------------------------
HMODULE g_module = nullptr;
Config g_cfg = {};
INIT_ONCE g_configOnce = INIT_ONCE_STATIC_INIT;
INIT_ONCE g_initOnce = INIT_ONCE_STATIC_INIT;
CRITICAL_SECTION g_lock;
CRITICAL_SECTION g_logLock;
bool g_locksReady = false;

void* g_stateOverride = nullptr;         // test host
std::string g_gameDirOverride;           // test host
volatile bool g_registered = false;
void* g_registeredState = nullptr;       // the lua_State* we published into
volatile bool g_inLoaderLock = false;
volatile bool g_testThreadOk = false;    // test host: bypass the TLS check
volatile bool g_apiIsClient = true;      // false once a host supplies its own
DWORD g_lastRegisterAttempt = 0;
DWORD g_lastPumpCheck = 0;
volatile LONG g_pumpProbes = 0;          // test host: state probes run
bool g_bannerLogged = false;

constexpr const char* kBannerLine =
    "[wow_sqlite] ---- wow_sqlite (wow_sqlite_64.dll) v" WOW_SQLITE_VERSION_STRING
    " ----";

// World entry and /reload replace the client's lua_State, and the allocator
// can hand the new state the same address as the old one.  Re-check a
// registered state at this interval so a vanished global is re-published
// before addons finish their OnAvailable timeout (TSM uses 2 s / 0.25 s).
// The same tick bounds how often PumpTick() reads and validates the state:
// the PeekMessageA hook runs on every pump call, and two VirtualQuery probes
// per call stalled a live WowClient64 main thread for hundreds of
// milliseconds per input burst, so the probe runs once per tick.
constexpr DWORD kPumpIntervalMs = 100;

// ---------------------------------------------------------------------------
// Client site resolution (x64)
//
// The 32-bit build uses fixed Lua addresses and verifies their first bytes.
// The 64-bit Waystone and WowClient64 images have no fixed addresses and use
// two different embedded Lua runtimes (Lua 5.1 and LuaJIT 2.1 GC64), so
// sites.cpp resolves all thirteen Lua C API functions, the
// lua_State* global slot, the client TLS chain and the function-pointer
// validator at load, by signature and structure.  A missing or ambiguous site
// refuses publication; the Lua library stays on its SavedVariables fallback
// rather than calling a wrong address.
// ---------------------------------------------------------------------------

ResolvedSites g_sites;
bool g_sitesResolved = false;
bool g_sitesOk = false;

bool EnsureClientSites() {
    if (g_sitesResolved) {
        return g_sitesOk;
    }
    g_sitesResolved = true;
    if (!ResolveSites(g_sites)) {
        g_sitesOk = false;
        Log("[wow_sqlite] client site resolution failed; refusing to publish "
            "WOWSQLITE_NATIVE: %s", g_sites.error.c_str());
        return false;
    }
    LuaApi api = {};
    api.gettop = reinterpret_cast<decltype(api.gettop)>(g_sites.lua_gettop);
    api.settop = reinterpret_cast<decltype(api.settop)>(g_sites.lua_settop);
    api.type = reinterpret_cast<decltype(api.type)>(g_sites.lua_type);
    api.tonumber =
        reinterpret_cast<decltype(api.tonumber)>(g_sites.lua_tonumber);
    api.tolstring =
        reinterpret_cast<decltype(api.tolstring)>(g_sites.lua_tolstring);
    api.pushnil = reinterpret_cast<decltype(api.pushnil)>(g_sites.lua_pushnil);
    api.pushnumber =
        reinterpret_cast<decltype(api.pushnumber)>(g_sites.lua_pushnumber);
    api.pushboolean =
        reinterpret_cast<decltype(api.pushboolean)>(g_sites.lua_pushboolean);
    api.pushlstring =
        reinterpret_cast<decltype(api.pushlstring)>(g_sites.lua_pushlstring);
    api.pushstring =
        reinterpret_cast<decltype(api.pushstring)>(g_sites.lua_pushstring);
    api.pushcclosure = reinterpret_cast<decltype(api.pushcclosure)>(
        g_sites.lua_pushcclosure);
    api.getfield =
        reinterpret_cast<decltype(api.getfield)>(g_sites.lua_getfield);
    api.setfield =
        reinterpret_cast<decltype(api.setfield)>(g_sites.lua_setfield);
    g_api = api;

    std::string widenError;
    if (!validate::Widen(g_sites.validator, widenError)) {
        g_sitesOk = false;
        Log("[wow_sqlite] could not widen the client's Lua function-pointer "
            "check; refusing to publish WOWSQLITE_NATIVE: %s",
            widenError.c_str());
        return false;
    }

    Log("[wow_sqlite] resolved client sites (family=%s%s, lua_State slot=%p, "
        "TLS=%s)", FamilyName(g_sites.family),
        g_sites.register_detoured ? ", RegisterFunction detoured" : "",
        reinterpret_cast<void*>(g_sites.state_slot),
        g_sites.tls_ok ? "on" : "unresolved");
    g_sitesOk = true;
    return true;
}

// ===========================================================================
// Small utilities
// ===========================================================================

bool EqualsIgnoreCase(const char* a, const char* b) {
    return _stricmp(a, b) == 0;
}

void LogRaw(const char* line) {
    // Timestamp every line so pump/reload events can be lined up with the
    // client's own logs.
    SYSTEMTIME now = {};
    GetLocalTime(&now);
    char stamp[32];
    snprintf(stamp, sizeof(stamp), "[%02u:%02u:%02u.%03u] ",
             now.wHour, now.wMinute, now.wSecond, now.wMilliseconds);

    // DllMain runs under the loader lock; reading the INI there would be
    // file I/O in a place Windows does not allow it.  The hook installation
    // therefore only reaches the debugger; the first pump tick logs normally.
    if (g_inLoaderLock) {
        OutputDebugStringA(stamp);
        OutputDebugStringA(line);
        OutputDebugStringA("\n");
        return;
    }
    Config& cfg = GetConfig();
    if (!cfg.log) {
        return;
    }
    if (g_locksReady) {
        EnterCriticalSection(&g_logLock);
    }
    FILE* f = fopen(cfg.logPath, "a");
    if (f) {
        if (!g_bannerLogged) {
            g_bannerLogged = true;
            fputs(stamp, f);
            fputs(kBannerLine, f);
            fputc('\n', f);
        }
        fputs(stamp, f);
        fputs(line, f);
        fputc('\n', f);
        fclose(f);
    }
    if (g_locksReady) {
        LeaveCriticalSection(&g_logLock);
    }
    OutputDebugStringA(stamp);
    OutputDebugStringA(line);
    OutputDebugStringA("\n");
}

// ===========================================================================
// Init / config
// ===========================================================================

BOOL CALLBACK InitLocksOnce(PINIT_ONCE, PVOID, PVOID*) {
    InitializeCriticalSection(&g_lock);
    InitializeCriticalSection(&g_logLock);
    g_locksReady = true;
    return TRUE;
}

bool EnsureLocks() {
    InitOnceExecuteOnce(&g_initOnce, InitLocksOnce, nullptr, nullptr);
    return g_locksReady;
}

// ===========================================================================
// Handles
// ===========================================================================

struct DbSlot {
    sqlite3* db;
    uint32_t generation;
    bool used;
};

struct StmtSlot {
    sqlite3_stmt* stmt;
    int dbIndex;
    uint32_t dbGeneration;
    uint32_t generation;
    bool used;
};

DbSlot g_dbs[kMaxDatabases] = {};
StmtSlot g_stmts[kMaxStatements] = {};

uint32_t NextGeneration(uint32_t g) {
    uint32_t next = (g + 1) & 0xFFFFu;
    return next == 0 ? 1 : next;
}

uint32_t MakeHandle(int index, uint32_t generation) {
    return (generation << 16) | static_cast<uint32_t>(index + 1);
}

bool ParseHandle(double value, int* index, uint32_t* generation, int limit) {
    if (!(value >= 1.0 && value <= 4294967295.0) || value != std::floor(value)) {
        return false;
    }
    uint32_t handle = static_cast<uint32_t>(value);
    int slot = static_cast<int>(handle & 0xFFFFu) - 1;
    if (slot < 0 || slot >= limit) {
        return false;
    }
    *index = slot;
    *generation = handle >> 16;
    if (*generation == 0) {
        return false;
    }
    return true;
}

DbSlot* LookupDb(double value) {
    int index;
    uint32_t generation;
    if (!ParseHandle(value, &index, &generation, kMaxDatabases)) {
        return nullptr;
    }
    if (!g_dbs[index].used || g_dbs[index].generation != generation) {
        return nullptr;
    }
    return &g_dbs[index];
}

StmtSlot* LookupStmt(double value) {
    int index;
    uint32_t generation;
    if (!ParseHandle(value, &index, &generation, kMaxStatements)) {
        return nullptr;
    }
    if (!g_stmts[index].used || g_stmts[index].generation != generation) {
        return nullptr;
    }
    // The database must still be the one the statement was prepared on.
    int dbIndex = g_stmts[index].dbIndex;
    if (dbIndex < 0 || dbIndex >= kMaxDatabases || !g_dbs[dbIndex].used ||
        g_dbs[dbIndex].generation != g_stmts[index].dbGeneration) {
        return nullptr;
    }
    return &g_stmts[index];
}

int AllocStmtSlot(sqlite3_stmt* stmt, int dbIndex, uint32_t dbGeneration,
                  double* outHandle) {
    for (int i = 0; i < kMaxStatements; i++) {
        if (!g_stmts[i].used) {
            g_stmts[i].used = true;
            g_stmts[i].stmt = stmt;
            g_stmts[i].dbIndex = dbIndex;
            g_stmts[i].dbGeneration = dbGeneration;
            g_stmts[i].generation = g_stmts[i].generation == 0
                                        ? 1
                                        : g_stmts[i].generation;
            *outHandle = static_cast<double>(
                MakeHandle(i, g_stmts[i].generation));
            return i;
        }
    }
    return -1;
}

void FreeStmtSlot(StmtSlot* slot) {
    if (slot && slot->used) {
        slot->used = false;
        slot->stmt = nullptr;
        slot->generation = NextGeneration(slot->generation);
    }
}

int DbIndexOf(const DbSlot* slot) {
    return static_cast<int>(slot - g_dbs);
}

// ===========================================================================
// Path resolution and sandbox
// ===========================================================================

std::string GetGameDirectory() {
    if (!g_gameDirOverride.empty()) {
        return g_gameDirOverride;
    }
    char path[MAX_PATH] = {};
    if (!GetModuleFileNameA(nullptr, path, MAX_PATH)) {
        return std::string();
    }
    char* slash = strrchr(path, '\\');
    if (!slash) {
        return std::string();
    }
    *slash = '\0';
    return std::string(path);
}

bool IsAbsolutePath(const std::string& path) {
    if (path.size() >= 2 && path[1] == ':') {
        return true;  // drive letter
    }
    if (!path.empty() && (path[0] == '\\' || path[0] == '/')) {
        return true;
    }
    return false;
}

bool StartsWithDir(const std::string& path, const std::string& dir) {
    if (path.size() < dir.size()) {
        return false;
    }
    if (_strnicmp(path.c_str(), dir.c_str(), dir.size()) != 0) {
        return false;
    }
    if (path.size() == dir.size()) {
        return true;
    }
    char next = path[dir.size()];
    return next == '\\' || next == '/';
}

bool CreateParentDirectories(const std::string& filePath) {
    size_t pos = filePath.find_last_of("\\/");
    if (pos == std::string::npos) {
        return true;
    }
    std::string dir = filePath.substr(0, pos);
    if (dir.size() < 3) {
        return true;  // drive root
    }
    for (size_t i = 3; i <= dir.size(); i++) {
        if (i == dir.size() || dir[i] == '\\' || dir[i] == '/') {
            std::string part = dir.substr(0, i);
            if (!CreateDirectoryA(part.c_str(), nullptr)) {
                DWORD err = GetLastError();
                if (err != ERROR_ALREADY_EXISTS) {
                    return false;
                }
            }
        }
    }
    return true;
}

// Returns an empty string and fills *err on rejection.
std::string ResolvePath(const std::string& raw, const char** err) {
    *err = nullptr;

    // SQLite's in-memory database needs no sandbox.  URI filenames are not
    // enabled, so the one URI spelling that is unambiguous is mapped too.
    if (raw == ":memory:" || raw == "file::memory:") {
        return ":memory:";
    }

    if (raw.find('\0') != std::string::npos) {
        *err = "path contains a NUL byte";
        return std::string();
    }
    if (raw.empty()) {
        *err = "empty database path";
        return std::string();
    }
    if (raw.size() > 4096) {
        *err = "database path is too long";
        return std::string();
    }
    // URI filenames are not enabled, but a path that looks like one is
    // almost certainly a mistake; only the memory forms above are accepted.
    if (raw.compare(0, 5, "file:") == 0) {
        *err = "URI database paths are not supported";
        return std::string();
    }

    Config& cfg = GetConfig();
    std::string path = raw;
    for (char& c : path) {
        if (c == '/') {
            c = '\\';
        }
    }

    if (IsAbsolutePath(path)) {
        if (!cfg.allowAbsolutePaths) {
            *err = "absolute database paths are disabled";
            return std::string();
        }
    } else {
        std::string gameDir = GetGameDirectory();
        if (gameDir.empty()) {
            *err = "could not determine the game directory";
            return std::string();
        }
        path = gameDir + "\\" + path;
    }

    char full[MAX_PATH * 2] = {};
    DWORD len = GetFullPathNameA(path.c_str(), MAX_PATH * 2, full, nullptr);
    if (len == 0 || len >= MAX_PATH * 2) {
        *err = "invalid database path";
        return std::string();
    }
    std::string resolved(full, len);

    if (cfg.restrictToGameDir) {
        std::string gameDir = GetGameDirectory();
        if (gameDir.empty() || !StartsWithDir(resolved, gameDir)) {
            *err = "database path escapes the game directory";
            return std::string();
        }
    }

    if (cfg.createDirectories && !CreateParentDirectories(resolved)) {
        *err = "could not create the database directory";
        return std::string();
    }

    return resolved;
}

// ===========================================================================
// Lua argument / result helpers
// ===========================================================================

int ArgCount(void* L) {
    return g_api.gettop(L);
}

bool ArgNumber(void* L, int index, double* out) {
    if (g_api.type(L, index) != kLuaTNumber) {
        return false;
    }
    *out = g_api.tonumber(L, index);
    return true;
}

bool ArgInt(void* L, int index, int* out) {
    double value;
    if (!ArgNumber(L, index, &value)) {
        return false;
    }
    if (value != std::floor(value) || value < -2147483648.0 ||
        value > 2147483647.0) {
        return false;
    }
    *out = static_cast<int>(value);
    return true;
}

// Returns nullptr for a non-string argument.  A NUL inside the string is
// allowed here (SQL text and bound text can carry one); path handling rejects
// it separately.
const char* ArgString(void* L, int index, size_t* len) {
    if (g_api.type(L, index) != kLuaTString) {
        return nullptr;
    }
    return g_api.tolstring(L, index, len);
}

int Fail(void* L, const char* message) {
    g_api.pushnil(L);
    g_api.pushstring(L, message ? message : "wow_sqlite error");
    return 2;
}

int FailCode(void* L, const char* message, int code) {
    g_api.pushnil(L);
    g_api.pushstring(L, message ? message : "wow_sqlite error");
    g_api.pushnumber(L, static_cast<double>(code));
    return 3;
}

int FailDb(void* L, sqlite3* db) {
    return FailCode(L, sqlite3_errmsg(db), sqlite3_errcode(db));
}

int ResultTrue(void* L) {
    g_api.pushboolean(L, 1);
    return 1;
}

int ResultNumber(void* L, double value) {
    g_api.pushnumber(L, value);
    return 1;
}

int ResultString(void* L, const char* value) {
    if (!value) {
        g_api.pushnil(L);
        return 1;
    }
    g_api.pushstring(L, value);
    return 1;
}

// ===========================================================================
// Opcodes
// ===========================================================================

// Every opcode starts with its argument-count check.  Extra arguments are
// ignored so a newer Lua library can pass optional ones to an older DLL.
#define REQUIRE_ARGS(L, n)                                                 \
    do {                                                                   \
        if (ArgCount(L) < (n)) {                                           \
            char msg[64];                                                  \
            snprintf(msg, sizeof(msg), "opcode needs %d argument(s)", (n));\
            return Fail((L), msg);                                         \
        }                                                                  \
    } while (0)

#define REQUIRE_DB(L, idx, var)                                            \
    DbSlot* var = LookupDb(g_api.tonumber((L), (idx)));                    \
    if (!var) {                                                            \
        return Fail((L), "invalid database handle");                       \
    }

#define REQUIRE_STMT(L, idx, var)                                          \
    StmtSlot* var = LookupStmt(g_api.tonumber((L), (idx)));                \
    if (!var) {                                                            \
        return Fail((L), "invalid statement handle");                      \
    }

int OpOpen(void* L) {
    REQUIRE_ARGS(L, 2);
    size_t len = 0;
    const char* raw = ArgString(L, 2, &len);
    if (!raw) {
        return Fail(L, "OPEN expects a path string");
    }
    int flags = 0;
    if (ArgCount(L) >= 3) {
        if (!ArgInt(L, 3, &flags)) {
            return Fail(L, "OPEN flags must be an integer");
        }
    }

    std::string path(reinterpret_cast<const char*>(raw), len);
    const char* pathErr = nullptr;
    std::string resolved = ResolvePath(path, &pathErr);
    if (resolved.empty()) {
        return Fail(L, pathErr ? pathErr : "invalid database path");
    }

    int slot = -1;
    for (int i = 0; i < kMaxDatabases; i++) {
        if (!g_dbs[i].used) {
            slot = i;
            break;
        }
    }
    if (slot < 0) {
        return Fail(L, "too many open databases");
    }

    int openFlags = SQLITE_OPEN_READWRITE;
    if (flags & 1) {
        openFlags = SQLITE_OPEN_READONLY;
    } else {
        openFlags |= SQLITE_OPEN_CREATE;
    }

    sqlite3* db = nullptr;
    int rc = sqlite3_open_v2(resolved.c_str(), &db, openFlags, nullptr);
    if (rc != SQLITE_OK) {
        std::string message = db ? sqlite3_errmsg(db) : sqlite3_errstr(rc);
        int code = db ? sqlite3_errcode(db) : rc;
        if (db) {
            sqlite3_close_v2(db);
        }
        return FailCode(L, message.c_str(), code);
    }

    Config& cfg = GetConfig();
    if (cfg.defaultBusyTimeoutMs > 0) {
        sqlite3_busy_timeout(db, cfg.defaultBusyTimeoutMs);
    }

    g_dbs[slot].used = true;
    g_dbs[slot].db = db;
    g_dbs[slot].generation =
        g_dbs[slot].generation == 0 ? 1 : g_dbs[slot].generation;

    double handle = static_cast<double>(MakeHandle(slot, g_dbs[slot].generation));
    return ResultNumber(L, handle);
}

int OpClose(void* L) {
    REQUIRE_ARGS(L, 2);
    REQUIRE_DB(L, 2, slot);
    int dbIndex = DbIndexOf(slot);

    // Finalize every statement prepared on this database first.
    for (int i = 0; i < kMaxStatements; i++) {
        if (g_stmts[i].used && g_stmts[i].dbIndex == dbIndex &&
            g_stmts[i].dbGeneration == slot->generation) {
            sqlite3_finalize(g_stmts[i].stmt);
            FreeStmtSlot(&g_stmts[i]);
        }
    }

    sqlite3* db = slot->db;
    slot->db = nullptr;
    slot->used = false;
    slot->generation = NextGeneration(slot->generation);

    int rc = sqlite3_close_v2(db);
    if (rc != SQLITE_OK) {
        return FailCode(L, sqlite3_errstr(rc), rc);
    }
    return ResultTrue(L);
}

int OpExec(void* L) {
    REQUIRE_ARGS(L, 3);
    REQUIRE_DB(L, 2, slot);
    size_t len = 0;
    const char* sql = ArgString(L, 3, &len);
    if (!sql) {
        return Fail(L, "EXEC expects SQL text");
    }
    if (len > kMaxSqlBytes) {
        return Fail(L, "SQL text exceeds the size cap");
    }
    if (memchr(sql, 0, len) != nullptr) {
        return Fail(L, "SQL text contains a NUL byte");
    }

    char* error = nullptr;
    int rc = sqlite3_exec(slot->db, sql, nullptr, nullptr, &error);
    if (rc != SQLITE_OK) {
        std::string message = error ? error : sqlite3_errmsg(slot->db);
        if (error) {
            sqlite3_free(error);
        }
        return FailCode(L, message.c_str(), rc);
    }

    g_api.pushboolean(L, 1);
    g_api.pushnumber(L, static_cast<double>(sqlite3_changes(slot->db)));
    g_api.pushnumber(L, static_cast<double>(sqlite3_last_insert_rowid(slot->db)));
    return 3;
}

int OpPrepare(void* L) {
    REQUIRE_ARGS(L, 3);
    REQUIRE_DB(L, 2, slot);
    size_t len = 0;
    const char* sql = ArgString(L, 3, &len);
    if (!sql) {
        return Fail(L, "PREPARE expects SQL text");
    }
    if (len > kMaxSqlBytes) {
        return Fail(L, "SQL text exceeds the size cap");
    }
    if (memchr(sql, 0, len) != nullptr) {
        return Fail(L, "SQL text contains a NUL byte");
    }

    sqlite3_stmt* stmt = nullptr;
    int rc = sqlite3_prepare_v2(slot->db, sql, static_cast<int>(len), &stmt,
                                nullptr);
    if (rc != SQLITE_OK) {
        return FailDb(L, slot->db);
    }
    if (!stmt) {
        return Fail(L, "SQL did not produce a statement");
    }

    double handle = 0;
    int stmtIndex = AllocStmtSlot(stmt, DbIndexOf(slot), slot->generation,
                                  &handle);
    if (stmtIndex < 0) {
        sqlite3_finalize(stmt);
        return Fail(L, "too many prepared statements");
    }
    return ResultNumber(L, handle);
}

int OpFinalize(void* L) {
    REQUIRE_ARGS(L, 2);
    REQUIRE_STMT(L, 2, slot);
    sqlite3_finalize(slot->stmt);
    FreeStmtSlot(slot);
    return ResultTrue(L);
}

int OpBindNull(void* L) {
    REQUIRE_ARGS(L, 3);
    REQUIRE_STMT(L, 2, slot);
    int index = 0;
    if (!ArgInt(L, 3, &index) || index < 1) {
        return Fail(L, "invalid bind index");
    }
    int rc = sqlite3_bind_null(slot->stmt, index);
    return rc == SQLITE_OK ? ResultTrue(L) : FailCode(L, sqlite3_errmsg(sqlite3_db_handle(slot->stmt)), rc);
}

int OpBindInt(void* L) {
    REQUIRE_ARGS(L, 4);
    REQUIRE_STMT(L, 2, slot);
    int index = 0;
    double value = 0;
    if (!ArgInt(L, 3, &index) || index < 1) {
        return Fail(L, "invalid bind index");
    }
    if (!ArgNumber(L, 4, &value) || value != std::floor(value) ||
        value < -9223372036854775808.0 || value >= 9223372036854775808.0) {
        return Fail(L, "BIND_INT expects a 64-bit integer");
    }
    int rc = sqlite3_bind_int64(slot->stmt, index,
                                static_cast<sqlite3_int64>(value));
    return rc == SQLITE_OK ? ResultTrue(L) : FailCode(L, sqlite3_errmsg(sqlite3_db_handle(slot->stmt)), rc);
}

int OpBindDouble(void* L) {
    REQUIRE_ARGS(L, 4);
    REQUIRE_STMT(L, 2, slot);
    int index = 0;
    double value = 0;
    if (!ArgInt(L, 3, &index) || index < 1) {
        return Fail(L, "invalid bind index");
    }
    if (!ArgNumber(L, 4, &value)) {
        return Fail(L, "BIND_DOUBLE expects a number");
    }
    int rc = sqlite3_bind_double(slot->stmt, index, value);
    return rc == SQLITE_OK ? ResultTrue(L) : FailCode(L, sqlite3_errmsg(sqlite3_db_handle(slot->stmt)), rc);
}

int OpBindText(void* L) {
    REQUIRE_ARGS(L, 4);
    REQUIRE_STMT(L, 2, slot);
    int index = 0;
    if (!ArgInt(L, 3, &index) || index < 1) {
        return Fail(L, "invalid bind index");
    }
    size_t len = 0;
    const char* text = ArgString(L, 4, &len);
    if (!text) {
        return Fail(L, "BIND_TEXT expects a string");
    }
    if (len > kMaxValueBytes) {
        return Fail(L, "text value exceeds the size cap");
    }
    int rc = sqlite3_bind_text(slot->stmt, index, text,
                               static_cast<int>(len), SQLITE_TRANSIENT);
    return rc == SQLITE_OK ? ResultTrue(L) : FailCode(L, sqlite3_errmsg(sqlite3_db_handle(slot->stmt)), rc);
}

int OpBindBlob(void* L) {
    REQUIRE_ARGS(L, 4);
    REQUIRE_STMT(L, 2, slot);
    int index = 0;
    if (!ArgInt(L, 3, &index) || index < 1) {
        return Fail(L, "invalid bind index");
    }
    size_t len = 0;
    const char* data = ArgString(L, 4, &len);
    if (!data) {
        return Fail(L, "BIND_BLOB expects a string");
    }
    if (len > kMaxValueBytes) {
        return Fail(L, "blob value exceeds the size cap");
    }
    int rc = sqlite3_bind_blob(slot->stmt, index, data,
                               static_cast<int>(len), SQLITE_TRANSIENT);
    return rc == SQLITE_OK ? ResultTrue(L) : FailCode(L, sqlite3_errmsg(sqlite3_db_handle(slot->stmt)), rc);
}

int OpStep(void* L) {
    REQUIRE_ARGS(L, 2);
    REQUIRE_STMT(L, 2, slot);
    int rc = sqlite3_step(slot->stmt);
    if (rc == SQLITE_ROW) {
        return ResultNumber(L, 100.0);
    }
    if (rc == SQLITE_DONE) {
        return ResultNumber(L, 101.0);
    }
    return FailCode(L, sqlite3_errmsg(sqlite3_db_handle(slot->stmt)), rc);
}

int OpReset(void* L) {
    REQUIRE_ARGS(L, 2);
    REQUIRE_STMT(L, 2, slot);
    sqlite3_reset(slot->stmt);
    return ResultTrue(L);
}

int OpClearBindings(void* L) {
    REQUIRE_ARGS(L, 2);
    REQUIRE_STMT(L, 2, slot);
    int rc = sqlite3_clear_bindings(slot->stmt);
    return rc == SQLITE_OK ? ResultTrue(L) : FailCode(L, sqlite3_errmsg(sqlite3_db_handle(slot->stmt)), rc);
}

// The ABI uses 1-based column indices; sqlite3 uses 0-based ones.
bool ColumnIndex(StmtSlot* slot, int requested, int* out) {
    int count = sqlite3_column_count(slot->stmt);
    if (requested < 1 || requested > count) {
        return false;
    }
    *out = requested - 1;
    return true;
}

int OpColumnCount(void* L) {
    REQUIRE_ARGS(L, 2);
    REQUIRE_STMT(L, 2, slot);
    return ResultNumber(L, static_cast<double>(sqlite3_column_count(slot->stmt)));
}

int OpColumnName(void* L) {
    REQUIRE_ARGS(L, 3);
    REQUIRE_STMT(L, 2, slot);
    int requested = 0;
    int index = 0;
    if (!ArgInt(L, 3, &requested) || !ColumnIndex(slot, requested, &index)) {
        return Fail(L, "invalid column index");
    }
    return ResultString(L, sqlite3_column_name(slot->stmt, index));
}

int OpColumnType(void* L) {
    REQUIRE_ARGS(L, 3);
    REQUIRE_STMT(L, 2, slot);
    int requested = 0;
    int index = 0;
    if (!ArgInt(L, 3, &requested) || !ColumnIndex(slot, requested, &index)) {
        return Fail(L, "invalid column index");
    }
    return ResultNumber(L, static_cast<double>(sqlite3_column_type(slot->stmt, index)));
}

int OpColumnInt(void* L) {
    REQUIRE_ARGS(L, 3);
    REQUIRE_STMT(L, 2, slot);
    int requested = 0;
    int index = 0;
    if (!ArgInt(L, 3, &requested) || !ColumnIndex(slot, requested, &index)) {
        return Fail(L, "invalid column index");
    }
    return ResultNumber(L, static_cast<double>(
                               sqlite3_column_int64(slot->stmt, index)));
}

int OpColumnDouble(void* L) {
    REQUIRE_ARGS(L, 3);
    REQUIRE_STMT(L, 2, slot);
    int requested = 0;
    int index = 0;
    if (!ArgInt(L, 3, &requested) || !ColumnIndex(slot, requested, &index)) {
        return Fail(L, "invalid column index");
    }
    return ResultNumber(L, sqlite3_column_double(slot->stmt, index));
}

int OpColumnText(void* L) {
    REQUIRE_ARGS(L, 3);
    REQUIRE_STMT(L, 2, slot);
    int requested = 0;
    int index = 0;
    if (!ArgInt(L, 3, &requested) || !ColumnIndex(slot, requested, &index)) {
        return Fail(L, "invalid column index");
    }
    if (sqlite3_column_type(slot->stmt, index) == SQLITE_NULL) {
        g_api.pushnil(L);
        return 1;
    }
    const unsigned char* text = sqlite3_column_text(slot->stmt, index);
    int len = sqlite3_column_bytes(slot->stmt, index);
    if (!text) {
        g_api.pushnil(L);
        return 1;
    }
    g_api.pushlstring(L, reinterpret_cast<const char*>(text),
                      static_cast<size_t>(len));
    return 1;
}

int OpColumnBlob(void* L) {
    REQUIRE_ARGS(L, 3);
    REQUIRE_STMT(L, 2, slot);
    int requested = 0;
    int index = 0;
    if (!ArgInt(L, 3, &requested) || !ColumnIndex(slot, requested, &index)) {
        return Fail(L, "invalid column index");
    }
    if (sqlite3_column_type(slot->stmt, index) == SQLITE_NULL) {
        g_api.pushnil(L);
        return 1;
    }
    const void* blob = sqlite3_column_blob(slot->stmt, index);
    int len = sqlite3_column_bytes(slot->stmt, index);
    if (!blob) {
        g_api.pushlstring(L, "", 0);
        return 1;
    }
    g_api.pushlstring(L, reinterpret_cast<const char*>(blob),
                      static_cast<size_t>(len));
    return 1;
}

int OpErrmsg(void* L) {
    REQUIRE_ARGS(L, 2);
    double handle = g_api.tonumber(L, 2);
    if (DbSlot* db = LookupDb(handle)) {
        return ResultString(L, sqlite3_errmsg(db->db));
    }
    if (StmtSlot* stmt = LookupStmt(handle)) {
        return ResultString(L, sqlite3_errmsg(sqlite3_db_handle(stmt->stmt)));
    }
    return Fail(L, "invalid database or statement handle");
}

int OpErrcode(void* L) {
    REQUIRE_ARGS(L, 2);
    double handle = g_api.tonumber(L, 2);
    if (DbSlot* db = LookupDb(handle)) {
        return ResultNumber(L, static_cast<double>(sqlite3_errcode(db->db)));
    }
    if (StmtSlot* stmt = LookupStmt(handle)) {
        return ResultNumber(
            L, static_cast<double>(sqlite3_errcode(sqlite3_db_handle(stmt->stmt))));
    }
    return Fail(L, "invalid database or statement handle");
}

int OpChanges(void* L) {
    REQUIRE_ARGS(L, 2);
    REQUIRE_DB(L, 2, slot);
    return ResultNumber(L, static_cast<double>(sqlite3_changes(slot->db)));
}

int OpLastInsertRowid(void* L) {
    REQUIRE_ARGS(L, 2);
    REQUIRE_DB(L, 2, slot);
    return ResultNumber(L, static_cast<double>(
                               sqlite3_last_insert_rowid(slot->db)));
}

int OpBusyTimeout(void* L) {
    REQUIRE_ARGS(L, 3);
    REQUIRE_DB(L, 2, slot);
    int ms = 0;
    if (!ArgInt(L, 3, &ms) || ms < 0) {
        return Fail(L, "BUSY_TIMEOUT expects a non-negative integer");
    }
    int rc = sqlite3_busy_timeout(slot->db, ms);
    return rc == SQLITE_OK ? ResultTrue(L) : FailDb(L, slot->db);
}

int OpParamCount(void* L) {
    REQUIRE_ARGS(L, 2);
    REQUIRE_STMT(L, 2, slot);
    return ResultNumber(L,
                        static_cast<double>(sqlite3_bind_parameter_count(slot->stmt)));
}

int OpParamIndex(void* L) {
    REQUIRE_ARGS(L, 3);
    REQUIRE_STMT(L, 2, slot);
    size_t len = 0;
    const char* name = ArgString(L, 3, &len);
    if (!name) {
        return Fail(L, "PARAM_INDEX expects a name string");
    }
    std::string text(name, len);
    return ResultNumber(L,
                        static_cast<double>(sqlite3_bind_parameter_index(
                            slot->stmt, text.c_str())));
}

int OpParamName(void* L) {
    REQUIRE_ARGS(L, 3);
    REQUIRE_STMT(L, 2, slot);
    int index = 0;
    if (!ArgInt(L, 3, &index) || index < 1) {
        return Fail(L, "invalid parameter index");
    }
    return ResultString(L, sqlite3_bind_parameter_name(slot->stmt, index));
}

int OpBackup(void* L) {
    REQUIRE_ARGS(L, 3);
    REQUIRE_DB(L, 2, slot);
    size_t len = 0;
    const char* raw = ArgString(L, 3, &len);
    if (!raw) {
        return Fail(L, "BACKUP expects a path string");
    }
    std::string path(reinterpret_cast<const char*>(raw), len);
    const char* pathErr = nullptr;
    std::string resolved = ResolvePath(path, &pathErr);
    if (resolved.empty()) {
        return Fail(L, pathErr ? pathErr : "invalid backup path");
    }

    sqlite3* dest = nullptr;
    int rc = sqlite3_open_v2(resolved.c_str(), &dest,
                             SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE,
                             nullptr);
    if (rc != SQLITE_OK) {
        std::string message = dest ? sqlite3_errmsg(dest) : sqlite3_errstr(rc);
        int code = dest ? sqlite3_errcode(dest) : rc;
        if (dest) {
            sqlite3_close_v2(dest);
        }
        return FailCode(L, message.c_str(), code);
    }

    sqlite3_backup* backup =
        sqlite3_backup_init(dest, "main", slot->db, "main");
    if (!backup) {
        std::string message = sqlite3_errmsg(dest);
        int code = sqlite3_errcode(dest);
        sqlite3_close_v2(dest);
        return FailCode(L, message.c_str(), code);
    }

    do {
        rc = sqlite3_backup_step(backup, -1);
        if (rc == SQLITE_BUSY || rc == SQLITE_LOCKED) {
            sqlite3_sleep(10);
        }
    } while (rc == SQLITE_OK || rc == SQLITE_BUSY || rc == SQLITE_LOCKED);

    int finishRc = sqlite3_backup_finish(backup);
    std::string message = sqlite3_errmsg(dest);
    sqlite3_close_v2(dest);

    if (rc != SQLITE_DONE) {
        return FailCode(L, message.c_str(), rc == SQLITE_OK ? finishRc : rc);
    }
    if (finishRc != SQLITE_OK) {
        return FailCode(L, message.c_str(), finishRc);
    }
    return ResultTrue(L);
}

int OpVersion(void* L) {
    return ResultString(L, sqlite3_libversion());
}

int OpAbiVersion(void* L) {
    return ResultNumber(L, static_cast<double>(kAbiVersion));
}

int Dispatch(void* L) {
    int opcode = 0;
    if (!ArgInt(L, 1, &opcode)) {
        return Fail(L, "WOWSQLITE_NATIVE expects an opcode");
    }

    switch (opcode) {
        case OP_OPEN: return OpOpen(L);
        case OP_CLOSE: return OpClose(L);
        case OP_EXEC: return OpExec(L);
        case OP_PREPARE: return OpPrepare(L);
        case OP_FINALIZE: return OpFinalize(L);
        case OP_BIND_NULL: return OpBindNull(L);
        case OP_BIND_INT: return OpBindInt(L);
        case OP_BIND_DOUBLE: return OpBindDouble(L);
        case OP_BIND_TEXT: return OpBindText(L);
        case OP_BIND_BLOB: return OpBindBlob(L);
        case OP_STEP: return OpStep(L);
        case OP_RESET: return OpReset(L);
        case OP_CLEAR_BINDINGS: return OpClearBindings(L);
        case OP_COLUMN_COUNT: return OpColumnCount(L);
        case OP_COLUMN_NAME: return OpColumnName(L);
        case OP_COLUMN_TYPE: return OpColumnType(L);
        case OP_COLUMN_INT: return OpColumnInt(L);
        case OP_COLUMN_DOUBLE: return OpColumnDouble(L);
        case OP_COLUMN_TEXT: return OpColumnText(L);
        case OP_COLUMN_BLOB: return OpColumnBlob(L);
        case OP_ERRMSG: return OpErrmsg(L);
        case OP_ERRCODE: return OpErrcode(L);
        case OP_CHANGES: return OpChanges(L);
        case OP_LAST_INSERT_ROWID: return OpLastInsertRowid(L);
        case OP_BUSY_TIMEOUT: return OpBusyTimeout(L);
        case OP_PARAM_COUNT: return OpParamCount(L);
        case OP_PARAM_INDEX: return OpParamIndex(L);
        case OP_PARAM_NAME: return OpParamName(L);
        case OP_BACKUP: return OpBackup(L);
        case OP_VERSION: return OpVersion(L);
        case OP_ABI_VERSION: return OpAbiVersion(L);
        default:
            // An unknown opcode is how the Lua library feature-detects a
            // newer bridge: nil, with no error message.
            g_api.pushnil(L);
            return 1;
    }
}

}  // namespace

// ===========================================================================
// Public helpers
// ===========================================================================

LuaApi ClientLuaApi() {
    // Filled by EnsureClientSites() from sites.cpp's resolved addresses (or by
    // the test host / desktop Lua host through lp_set_lua_api / luaopen).
    return g_api;
}

BOOL CALLBACK ReadConfigOnce(PINIT_ONCE, PVOID, PVOID*) {
    ReadConfig(g_module);
    return TRUE;
}

Config& GetConfig() {
    InitOnceExecuteOnce(&g_configOnce, ReadConfigOnce, nullptr, nullptr);
    return g_cfg;
}

void ReadConfig(HMODULE module) {
    char iniPath[MAX_PATH] = {};
    char moduleDir[MAX_PATH] = {};
    if (module) {
        if (GetModuleFileNameA(module, moduleDir, MAX_PATH)) {
            char* slash = strrchr(moduleDir, '\\');
            if (slash) {
                *slash = '\0';
            } else {
                moduleDir[0] = '\0';
            }
        }
    }
    // The config and the log are named after this DLL (wow_sqlite_64.dll ->
    // wow_sqlite_64.ini, wow_sqlite_64.log), so a 32-bit wow_sqlite.ini in
    // the same folder is never read.
    const std::string ini_path =
        wsplugin::SiblingOfSelf(module, ".ini", "wow_sqlite_64");
    snprintf(iniPath, sizeof(iniPath), "%s", ini_path.c_str());

    g_cfg.enabled = GetPrivateProfileIntA(kIniSection, "Enabled", 1, iniPath) != 0;
    g_cfg.log = GetPrivateProfileIntA(kIniSection, "Log", 1, iniPath) != 0;
    g_cfg.restrictToGameDir =
        GetPrivateProfileIntA(kIniSection, "RestrictToGameDir", 1, iniPath) != 0;
    g_cfg.allowAbsolutePaths =
        GetPrivateProfileIntA(kIniSection, "AllowAbsolutePaths", 0, iniPath) != 0;
    g_cfg.createDirectories =
        GetPrivateProfileIntA(kIniSection, "CreateDirectories", 1, iniPath) != 0;
    g_cfg.maxDatabases = kMaxDatabases;
    g_cfg.maxStatements = kMaxStatements;
    g_cfg.defaultBusyTimeoutMs =
        GetPrivateProfileIntA(kIniSection, "DefaultBusyTimeoutMs", 5000, iniPath);
    if (g_cfg.defaultBusyTimeoutMs < 0) {
        g_cfg.defaultBusyTimeoutMs = 0;
    }

    snprintf(g_cfg.moduleDir, sizeof(g_cfg.moduleDir), "%s", moduleDir);
    // Log under <exe>\\Logs\\Plugins\\ by default, named
    // <stamp>_wow_sqlite_64.log with the shared session stamp; [wow_sqlite]
    // LogFolder / DateTime adjust it.
    const std::string log_name =
        wsplugin::SelfStem(module, "wow_sqlite_64") + ".log";
    const wslogpath::Location location =
        wslogpath::ReadIniLocation(iniPath, kIniSection);
    const std::string log_path = wslogpath::FilePath(location, log_name);
    wslogpath::EnsureParentDirectory(log_path);
    snprintf(g_cfg.logPath, sizeof(g_cfg.logPath), "%s", log_path.c_str());
}

void Log(const char* fmt, ...) {
    char buffer[1024];
    va_list args;
    va_start(args, fmt);
    vsnprintf(buffer, sizeof(buffer), fmt, args);
    va_end(args);
    LogRaw(buffer);
}

bool IsExecutableAddress(const void* p) {
    if (!p) {
        return false;
    }
    MEMORY_BASIC_INFORMATION info;
    if (!VirtualQuery(p, &info, sizeof(info))) {
        return false;
    }
    if (info.State != MEM_COMMIT || (info.Protect & PAGE_GUARD)) {
        return false;
    }
    DWORD protection = info.Protect & 0xFF;
    return protection == PAGE_EXECUTE || protection == PAGE_EXECUTE_READ ||
           protection == PAGE_EXECUTE_READWRITE ||
           protection == PAGE_EXECUTE_WRITECOPY;
}

bool IsReadableRange(const void* p, size_t n) {
    if (!p || n == 0) {
        return false;
    }
    uintptr_t start = reinterpret_cast<uintptr_t>(p);
    if (start + n < start) {
        return false;
    }
    uintptr_t end = start + n;
    uintptr_t address = start;
    while (address < end) {
        MEMORY_BASIC_INFORMATION info;
        if (!VirtualQuery(reinterpret_cast<void*>(address), &info,
                          sizeof(info))) {
            return false;
        }
        if (info.State != MEM_COMMIT ||
            (info.Protect & (PAGE_NOACCESS | PAGE_GUARD))) {
            return false;
        }
        uintptr_t regionEnd =
            reinterpret_cast<uintptr_t>(info.BaseAddress) + info.RegionSize;
        if (regionEnd <= address) {
            return false;
        }
        address = regionEnd;
    }
    return true;
}

bool IsClientThread() {
    if (g_testThreadOk) {
        return true;
    }
    if (!g_sites.tls_ok || g_sites.tls_index == nullptr ||
        g_sites.tls_offset == 0) {
        return false;
    }
    uint32_t tlsIndex = 0;
    std::memcpy(&tlsIndex, g_sites.tls_index, sizeof(tlsIndex));
    if (tlsIndex == 0 || tlsIndex > 0x10000) {
        return false;
    }
    uintptr_t array = 0;
    __asm__ __volatile__("movq %%gs:0x58, %0" : "=r"(array));
    if (array == 0) {
        return false;
    }
    const uintptr_t cell = array + static_cast<uintptr_t>(tlsIndex) * 8;
    void* block = nullptr;
    if (!IsReadableRange(reinterpret_cast<const void*>(cell), sizeof(block))) {
        return false;
    }
    std::memcpy(&block, reinterpret_cast<const void*>(cell), sizeof(block));
    if (block == nullptr) {
        return false;
    }
    void* manager = nullptr;
    const uintptr_t at =
        reinterpret_cast<uintptr_t>(block) + g_sites.tls_offset;
    if (!IsReadableRange(reinterpret_cast<const void*>(at), sizeof(manager))) {
        return false;
    }
    std::memcpy(&manager, reinterpret_cast<const void*>(at), sizeof(manager));
    return manager != nullptr;
}

void* CurrentLuaState() {
    if (g_stateOverride) {
        return g_stateOverride;
    }
    if (g_sites.state_slot == nullptr ||
        !IsReadableRange(g_sites.state_slot, sizeof(void*))) {
        return nullptr;
    }
    return *reinterpret_cast<void* volatile*>(g_sites.state_slot);
}

bool GlobalPresent(void* L) {
    if (!L) {
        return false;
    }
    int top = g_api.gettop(L);
    g_api.getfield(L, kLuaGlobalsIndex, kGlobalName);
    bool present = g_api.type(L, -1) != kLuaTNil;
    g_api.settop(L, top);
    return present;
}

int WowSqliteNative(void* L) {
    if (!L) {
        return 0;
    }
    EnsureLocks();
    EnterCriticalSection(&g_lock);
    int results = Dispatch(L);
    LeaveCriticalSection(&g_lock);
    return results;
}

bool InstallGlobal(void* L) {
    if (!L) {
        return false;
    }
    EnsureLocks();
    EnterCriticalSection(&g_lock);
    int top = g_api.gettop(L);
    g_api.pushcclosure(L, &WowSqliteNative, 0);
    g_api.setfield(L, kLuaGlobalsIndex, kGlobalName);
    g_api.settop(L, top);
    LeaveCriticalSection(&g_lock);
    return GlobalPresent(L);
}

bool Registered() {
    return g_registered;
}

// ===========================================================================
// Message-pump registration
// ===========================================================================

namespace {

using PeekMessageFn = BOOL(WINAPI*)(LPMSG, HWND, UINT, UINT, UINT);

PeekMessageFn g_originalPeekMessage = nullptr;
void** g_peekMessageSlot = nullptr;
bool g_pumpInstalled = false;

bool FindImportSlot(HMODULE module, const char* dllName, const char* functionName,
                    void*** outSlot) {
    if (!module) {
        return false;
    }
    auto* base = reinterpret_cast<unsigned char*>(module);
    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) {
        return false;
    }
    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS*>(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) {
        return false;
    }
    const IMAGE_DATA_DIRECTORY& dir =
        nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (dir.VirtualAddress == 0 || dir.Size == 0) {
        return false;
    }

    auto* descriptor =
        reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(base + dir.VirtualAddress);
    for (; descriptor->Name != 0; descriptor++) {
        const char* name = reinterpret_cast<const char*>(base + descriptor->Name);
        if (!EqualsIgnoreCase(name, dllName)) {
            continue;
        }
        auto* thunk = reinterpret_cast<IMAGE_THUNK_DATA*>(
            base + descriptor->OriginalFirstThunk);
        auto* iat = reinterpret_cast<void**>(base + descriptor->FirstThunk);
        if (descriptor->OriginalFirstThunk == 0) {
            thunk = reinterpret_cast<IMAGE_THUNK_DATA*>(iat);
        }
        for (int i = 0; thunk[i].u1.Function != 0; i++) {
            if (IMAGE_SNAP_BY_ORDINAL(thunk[i].u1.Ordinal)) {
                continue;
            }
            auto* import =
                reinterpret_cast<IMAGE_IMPORT_BY_NAME*>(base +
                                                        thunk[i].u1.AddressOfData);
            if (strcmp(reinterpret_cast<const char*>(import->Name),
                       functionName) == 0) {
                *outSlot = &iat[i];
                return true;
            }
        }
    }
    return false;
}

BOOL WINAPI PeekMessageHook(LPMSG message, HWND window, UINT filterMin,
                            UINT filterMax, UINT remove) {
    static bool loggedFirst = false;
    if (!loggedFirst) {
        loggedFirst = true;
        Log("[wow_sqlite] first PeekMessageA pump call");
    }
    PumpTick();
    return g_originalPeekMessage(message, window, filterMin, filterMax, remove);
}

}  // namespace

void PumpTick() {
    // First call on a game thread: safe to read the INI here.
    Config& cfg = GetConfig();
    if (!cfg.enabled) {
        return;
    }

    // Resolve and verify the 64-bit client's Lua API and supporting sites
    // once.  On an image where any site is missing, ambiguous or structurally
    // wrong, EnsureClientSites refuses and the Lua library stays on its
    // SavedVariables path -- the addresses are never called.
    if (g_apiIsClient) {
        if (!EnsureClientSites()) {
            return;
        }
    }

    // The PeekMessageA hook runs this on every message-pump call, and the
    // client's event wait spins through PeekMessageA at a high rate while
    // input is flowing.  The state lookup and its readability checks below
    // are VirtualQuery syscalls, so run them on the tick, not per call:
    // between ticks a pump call is one GetTickCount comparison.  A live
    // WowClient64 session stalled the main thread in those calls for
    // hundreds of milliseconds per mouse-input burst (once 37 s).
    static DWORD pumpThread = 0;
    const DWORD currentThread = GetCurrentThreadId();
    if (pumpThread != 0 && currentThread != pumpThread) {
        return;
    }
    const DWORD now = GetTickCount();
    if (g_lastPumpCheck != 0 &&
        now - g_lastPumpCheck < kPumpIntervalMs) {
        return;
    }
    g_lastPumpCheck = now;
    InterlockedIncrement(&g_pumpProbes);

    void* L = CurrentLuaState();
    if (!L) {
        // The state is gone (startup, or a reload is between states).
        static bool loggedNoState = false;
        if (!loggedNoState) {
            loggedNoState = true;
            Log("[wow_sqlite] pump: the client lua_State* is still null");
        }
        if (g_registered) {
            g_registered = false;
            g_registeredState = nullptr;
        }
        return;
    }
    // lua_gettop reads the state's top/base pointers: offsets up to +0x30 in
    // the LuaJIT GC64 layout (Lua 5.1 uses up to +0x28).  A global that holds
    // something other than a lua_State* (a different client layout, or a
    // state being torn down) must not be dereferenced.
    if (!IsReadableRange(L, 0x38)) {
        if (g_registered) {
            g_registered = false;
            g_registeredState = nullptr;
        }
        return;
    }
    // The Lua state is single-threaded.  Prefer the client-TLS thread, but
    // do not make it a hard gate: some clients clear the TLS manager value
    // while the main thread is still the one that owns the Lua state.  The
    // first thread that pumps messages with a live, readable state is the
    // game thread; every later pump must be that same thread.  Once it is
    // captured, other threads return above before any syscall or tick read.
    if (pumpThread == 0) {
        pumpThread = currentThread;
        Log("[wow_sqlite] pump thread captured: %lu (client TLS=%d)",
            static_cast<unsigned long>(currentThread),
            IsClientThread() ? 1 : 0);
    }

    // Already published into this state: verify on the tick, not every pump
    // call.  Pointer equality is not enough: the client destroys and
    // recreates its lua_State on world entry and on every /reload
    // (FrameScript_Destroy/FrameScript_Initialize), and the allocator can
    // give the new state the same address as the old one, leaving the new
    // globals without WOWSQLITE_NATIVE.  If it is gone, the verification
    // below runs again and re-publishes it.
    if (g_registered && g_registeredState == L) {
        // Skip the check while a Lua call is on the stack (a modal dialog
        // can pump messages mid-call); try again on the next tick.
        if (g_api.gettop(L) != 0) {
            return;
        }
        if (GlobalPresent(L)) {
            return;
        }
        Log("[wow_sqlite] WOWSQLITE_NATIVE disappeared from state %p; "
            "publishing it again", L);
        g_registered = false;
        g_registeredState = nullptr;
        g_lastRegisterAttempt = 0;
    }
    if (g_registered && g_registeredState != L) {
        // The client replaced its lua_State with a new pointer (a /reload or
        // world entry without address reuse).  Treat the old publication as
        // stale and publish into the new state without the retry throttle.
        g_registered = false;
        g_registeredState = nullptr;
        g_lastRegisterAttempt = 0;
    }

    // A modal dialog can pump messages while a Lua call is still on the
    // stack.  Publishing then would push values under a running C function.
    // Between frames the stack is empty; wait for that.
    int top = g_api.gettop(L);
    if (top != 0) {
        static bool loggedBusy = false;
        if (!loggedBusy) {
            loggedBusy = true;
            Log("[wow_sqlite] Lua stack is busy (top=%d); registration waits "
                "for the frame to end", top);
        }
        return;
    }

    if (g_lastRegisterAttempt != 0 &&
        now - g_lastRegisterAttempt < 1000) {
        return;
    }
    g_lastRegisterAttempt = now;

    if (GlobalPresent(L)) {
        if (!g_registered || g_registeredState != L) {
            Log("[wow_sqlite] WOWSQLITE_NATIVE is present in the current "
                "Lua state");
        }
        g_registered = true;
        g_registeredState = L;
        return;
    }

    if (InstallGlobal(L)) {
        g_registered = true;
        g_registeredState = L;
        Log("[wow_sqlite] registered WOWSQLITE_NATIVE (ABI %d, SQLite %s, "
            "state=%p)", kAbiVersion, sqlite3_libversion(), L);
    } else {
        Log("[wow_sqlite] could not publish WOWSQLITE_NATIVE; will retry");
    }
}

void InstallPumpHook() {
    EnsureLocks();
    EnterCriticalSection(&g_lock);
    if (g_pumpInstalled || g_registered) {
        LeaveCriticalSection(&g_lock);
        return;
    }

    HMODULE exe = GetModuleHandleA(nullptr);
    void** slot = nullptr;
    if (!FindImportSlot(exe, "USER32.dll", "PeekMessageA", &slot)) {
        LeaveCriticalSection(&g_lock);
        Log("[wow_sqlite] PeekMessageA import not found; Lua registration "
            "cannot start");
        return;
    }

    if (!IsReadableRange(slot, sizeof(void*))) {
        LeaveCriticalSection(&g_lock);
        Log("[wow_sqlite] PeekMessageA slot is not readable; skipping");
        return;
    }
    HMODULE user32 = GetModuleHandleA("USER32.dll");
    auto real = reinterpret_cast<void*>(GetProcAddress(user32, "PeekMessageA"));
    if (!real) {
        LeaveCriticalSection(&g_lock);
        Log("[wow_sqlite] could not resolve the real PeekMessageA");
        return;
    }
    void* const expected = *slot;
    if (expected != real) {
        // Another plugin already owns the slot.  Chaining is only safe if the
        // value is executable; a foreign hook is assumed to be a thunk to the
        // real function left behind by another plugin.
        if (!IsExecutableAddress(expected)) {
            LeaveCriticalSection(&g_lock);
            Log("[wow_sqlite] PeekMessageA slot is not executable; skipping");
            return;
        }
    }
    if (expected == reinterpret_cast<void*>(&PeekMessageHook)) {
        g_peekMessageSlot = slot;
        g_pumpInstalled = true;
        LeaveCriticalSection(&g_lock);
        return;
    }

    DWORD oldProtect = 0;
    if (!VirtualProtect(slot, sizeof(void*), PAGE_READWRITE, &oldProtect)) {
        LeaveCriticalSection(&g_lock);
        Log("[wow_sqlite] VirtualProtect failed on the PeekMessageA slot");
        return;
    }
    // Verify again after the protection change: another plugin could have
    // chained into the slot between the read above and the write.
    if (*slot != expected) {
        VirtualProtect(slot, sizeof(void*), oldProtect, &oldProtect);
        LeaveCriticalSection(&g_lock);
        Log("[wow_sqlite] PeekMessageA slot changed while hooking; skipping");
        return;
    }
    g_originalPeekMessage = reinterpret_cast<PeekMessageFn>(expected);
    *slot = reinterpret_cast<void*>(&PeekMessageHook);
    const bool written = *slot == reinterpret_cast<void*>(&PeekMessageHook);
    if (!written) {
        *slot = expected;
    }
    VirtualProtect(slot, sizeof(void*), oldProtect, &oldProtect);
    if (!written) {
        g_originalPeekMessage = nullptr;
        LeaveCriticalSection(&g_lock);
        Log("[wow_sqlite] PeekMessageA slot write did not read back; skipping");
        return;
    }

    g_peekMessageSlot = slot;
    g_pumpInstalled = true;
    LeaveCriticalSection(&g_lock);
    Log("[wow_sqlite] message-pump hook installed");
}

void RemovePumpHook() {
    if (!g_pumpInstalled || !g_peekMessageSlot) {
        return;
    }
    EnterCriticalSection(&g_lock);
    if (g_pumpInstalled && g_peekMessageSlot) {
        if (*g_peekMessageSlot == reinterpret_cast<void*>(&PeekMessageHook)) {
            DWORD oldProtect = 0;
            if (VirtualProtect(g_peekMessageSlot, sizeof(void*), PAGE_READWRITE,
                               &oldProtect)) {
                *g_peekMessageSlot = reinterpret_cast<void*>(g_originalPeekMessage);
                VirtualProtect(g_peekMessageSlot, sizeof(void*), oldProtect,
                               &oldProtect);
            }
        }
        g_pumpInstalled = false;
    }
    LeaveCriticalSection(&g_lock);
}

void Shutdown() {
    RemovePumpHook();
    if (!g_locksReady) {
        return;
    }
    EnterCriticalSection(&g_lock);
    for (int i = 0; i < kMaxStatements; i++) {
        if (g_stmts[i].used) {
            sqlite3_finalize(g_stmts[i].stmt);
            FreeStmtSlot(&g_stmts[i]);
        }
    }
    for (int i = 0; i < kMaxDatabases; i++) {
        if (g_dbs[i].used) {
            sqlite3_close_v2(g_dbs[i].db);
            g_dbs[i].db = nullptr;
            g_dbs[i].used = false;
            g_dbs[i].generation = NextGeneration(g_dbs[i].generation);
        }
    }
    LeaveCriticalSection(&g_lock);
}

}  // namespace wow_sqlite

// ===========================================================================
// DLL entry point, initializer and test / desktop exports
// ===========================================================================

using namespace wow_sqlite;

BOOL APIENTRY DllMain(HMODULE module, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(module);
        g_module = module;
        g_inLoaderLock = true;
        EnsureLocks();
        InstallPumpHook();
        g_inLoaderLock = false;
    } else if (reason == DLL_PROCESS_DETACH) {
        // Do not touch SQLite from the loader lock during process teardown;
        // the OS reclaims the handles.  Only the IAT slot is put back.
        if (g_pumpInstalled && g_peekMessageSlot && g_originalPeekMessage) {
            DWORD oldProtect = 0;
            if (VirtualProtect(g_peekMessageSlot, sizeof(void*), PAGE_READWRITE,
                               &oldProtect)) {
                *g_peekMessageSlot =
                    reinterpret_cast<void*>(g_originalPeekMessage);
                VirtualProtect(g_peekMessageSlot, sizeof(void*), oldProtect,
                               &oldProtect);
            }
        }
    }
    return TRUE;
}

extern "C" __declspec(dllexport) void ModuleInitialize(HMODULE self) {
    // The loader calls this after LoadLibrary, on its own thread.  The hook is
    // already installed from DllMain; registration itself must wait for a
    // client thread, which the message pump provides.
    if (self != nullptr) {
        g_module = self;
    }
    InstallPumpHook();
    Config& cfg = GetConfig();
    Log("[wow_sqlite] ModuleInitialize (pump hook=%d enabled=%d state=%p)",
        g_pumpInstalled ? 1 : 0, cfg.enabled ? 1 : 0, CurrentLuaState());
}

// ---- off-game test host ---------------------------------------------------
// The fake Lua state in wow_sqlite_test.cpp supplies its own implementation
// through lp_set_lua_api, then calls the registered function directly.

extern "C" __declspec(dllexport) void lp_set_lua_api(const LuaApi* api) {
    if (api) {
        g_api = *api;
        g_apiIsClient = false;
    }
}

extern "C" __declspec(dllexport) void lp_set_lua_state(void* state) {
    g_stateOverride = state;
}

extern "C" __declspec(dllexport) void lp_set_game_dir(const char* dir) {
    g_gameDirOverride = dir ? dir : "";
}

extern "C" __declspec(dllexport) void lp_set_config(int enabled, int log,
                                                    int restrictToGameDir,
                                                    int allowAbsolutePaths,
                                                    int createDirectories,
                                                    int busyTimeoutMs) {
    GetConfig();
    g_cfg.enabled = enabled != 0;
    g_cfg.log = log != 0;
    g_cfg.restrictToGameDir = restrictToGameDir != 0;
    g_cfg.allowAbsolutePaths = allowAbsolutePaths != 0;
    g_cfg.createDirectories = createDirectories != 0;
    g_cfg.defaultBusyTimeoutMs = busyTimeoutMs;
}

extern "C" __declspec(dllexport) int lp_register(void* state) {
    g_stateOverride = state;
    void* L = CurrentLuaState();
    if (!L) {
        return 0;
    }
    if (GlobalPresent(L)) {
        g_registered = true;
        g_registeredState = L;
        return 1;
    }
    if (InstallGlobal(L)) {
        g_registered = true;
        g_registeredState = L;
        return 1;
    }
    return 0;
}

// Test hook: the host has no client TLS, so mark its thread as acceptable
// and let it drive the pump directly.
extern "C" __declspec(dllexport) void lp_set_thread_ok(int on) {
    g_testThreadOk = on != 0;
}

extern "C" __declspec(dllexport) int lp_pump() {
    g_lastRegisterAttempt = 0;
    g_lastPumpCheck = 0;
    PumpTick();
    return g_registered ? 1 : 0;
}

// Test hook: one pump call exactly as the PeekMessageA hook makes it.  Unlike
// lp_pump, the tick stamps are kept, so a host can prove the state probe does
// not run between ticks.
extern "C" __declspec(dllexport) int lp_pump_raw() {
    PumpTick();
    return g_registered ? 1 : 0;
}

// Test hook: how many times PumpTick ran the state probe (CurrentLuaState and
// the VirtualQuery readability checks) since the module loaded.
extern "C" __declspec(dllexport) int lp_pump_probes() {
    return static_cast<int>(g_pumpProbes);
}

extern "C" __declspec(dllexport) int lp_registered() {
    return g_registered ? 1 : 0;
}

extern "C" __declspec(dllexport) int(__cdecl* lp_lua_fn())(void*) {
    return &WowSqliteNative;
}

extern "C" __declspec(dllexport) void lp_shutdown() {
    Shutdown();
}

// ---- desktop integration --------------------------------------------------
// When the DLL is loaded by a normal desktop Lua 5.1 (the test runner) instead
// of the client, fill the API table from lua51.dll and publish the same
// global.  Never called in the game.

template <typename Fn>
Fn ProcAddress(HMODULE module, const char* name) {
    return reinterpret_cast<Fn>(
        reinterpret_cast<void*>(GetProcAddress(module, name)));
}

extern "C" __declspec(dllexport) int luaopen_wow_sqlite(void* L) {
    HMODULE lua = GetModuleHandleA("lua51.dll");
    if (!lua) {
        return 0;
    }

    LuaApi api = {};
    api.gettop = ProcAddress<decltype(api.gettop)>(lua, "lua_gettop");
    api.settop = ProcAddress<decltype(api.settop)>(lua, "lua_settop");
    api.type = ProcAddress<decltype(api.type)>(lua, "lua_type");
    api.tonumber = ProcAddress<decltype(api.tonumber)>(lua, "lua_tonumber");
    api.tolstring = ProcAddress<decltype(api.tolstring)>(lua, "lua_tolstring");
    api.pushnil = ProcAddress<decltype(api.pushnil)>(lua, "lua_pushnil");
    api.pushnumber =
        ProcAddress<decltype(api.pushnumber)>(lua, "lua_pushnumber");
    api.pushboolean =
        ProcAddress<decltype(api.pushboolean)>(lua, "lua_pushboolean");
    api.pushlstring =
        ProcAddress<decltype(api.pushlstring)>(lua, "lua_pushlstring");
    api.pushstring =
        ProcAddress<decltype(api.pushstring)>(lua, "lua_pushstring");
    api.pushcclosure =
        ProcAddress<decltype(api.pushcclosure)>(lua, "lua_pushcclosure");
    api.getfield = ProcAddress<decltype(api.getfield)>(lua, "lua_getfield");
    api.setfield = ProcAddress<decltype(api.setfield)>(lua, "lua_setfield");

    if (!api.gettop || !api.settop || !api.type || !api.tonumber ||
        !api.tolstring || !api.pushnil || !api.pushnumber || !api.pushboolean ||
        !api.pushlstring || !api.pushstring || !api.pushcclosure ||
        !api.getfield || !api.setfield) {
        return 0;
    }

    // Relative database paths resolve against the process working directory
    // in a desktop host; in the game the main module's folder is used.
    char cwd[MAX_PATH] = {};
    if (GetCurrentDirectoryA(MAX_PATH, cwd)) {
        g_gameDirOverride = cwd;
    }

    g_api = api;
    g_apiIsClient = false;
    g_stateOverride = L;
    if (!InstallGlobal(L)) {
        return 0;
    }
    g_registered = true;
    g_registeredState = L;
    return 0;
}
