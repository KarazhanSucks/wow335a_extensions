# wow_sqlite — SQLite bridge for WoW 3.3.5a addons (32-bit + 64-bit)

Native half of the `LibSQLite-1.0` Lua library. The DLL embeds SQLite 3.54.1
and publishes one Lua global, `WOWSQLITE_NATIVE`, a single opcode-dispatched
function (ABI 1, 31 opcodes) that the Lua library wraps as a normal database
API. Addons that do not use it are unaffected; `LibSQLite-1.0` falls back to
SavedVariables when the DLL is absent.

> Full implementation reference: [`../../docs/plugins/wow_sqlite.md`](../../docs/plugins/wow_sqlite.md).
> Current plugin version: **0.3.0** (see [`../../CHANGELOG.md`](../../CHANGELOG.md)).

## Deliverables

The build produces both architectures from one plugin directory:

| Build | Deliverable | Client | Loader manifest | Config / log |
|---|---|---|---|---|
| 32-bit | `bin/x86/wow_sqlite.dll` + `wow_sqlite.ini` + `LibSQLite-1.0.lua` | stock x86 `Wow.exe` | `plugins.ini` | `wow_sqlite.ini` / `Logs\Plugins\<stamp>_wow_sqlite.log` |
| 64-bit | `bin/x64/wow_sqlite_64.dll` + `wow_sqlite_64.ini` + `LibSQLite-1.0.lua` | x64 clients (Waystone, `WowClient64`) | `plugins_64.ini` | `wow_sqlite_64.ini` / `Logs\Plugins\<stamp>_wow_sqlite_64.log` |

The 64-bit files carry a `_64` suffix so both builds can share one game
folder without reading each other's config or mixing logs.

Also in this directory:

- `LibSQLite-1.0.lua` — the pure Lua 5.1 addon library (copy it into the
  addon at `Libs/LibSQLite-1.0/LibSQLite-1.0.lua`).
- `test_addon/SqliteProbe/` — a runnable minimal example addon exercising the
  bridge and its SavedVariables fallback.
- [`TradeSkillMaster_335_sqlite`](https://github.com/KarazhanSucks/TradeSkillMaster_335_sqlite)
  — a complete example implementation maintained in its own repository: the
  TradeSkillMaster 2.8.3 suite for 3.3.5a storing its AuctionDB history and
  module tables in SQLite through this plugin (retains its own original
  licenses).
- `third_party/sqlite/` — the vendored SQLite 3.54.1 amalgamation
  (`sqlite3.c`, `sqlite3.h`) the build compiles in.

## Install

1. Copy the matching DLL, ini and `LibSQLite-1.0.lua` beside the client
   executable (or into `plugins/` beside it):
   - 32-bit: `bin/x86/wow_sqlite.dll`, `wow_sqlite.ini`, list
     `wow_sqlite = plugins\wow_sqlite.dll` in `plugins.ini`.
   - 64-bit: `bin/x64/wow_sqlite_64.dll`, `wow_sqlite_64.ini`, list
     `wow_sqlite = plugins\wow_sqlite_64.dll` in `plugins_64.ini`.
2. Put `LibSQLite-1.0.lua` in the addon at
   `Libs/LibSQLite-1.0/LibSQLite-1.0.lua` and probe for the bridge (the
   library's `Probe`/`OnAvailable` API handles late registration).
3. Start the client. The DLL installs a pass-through IAT hook on the main
   module's `PeekMessageA` in `DllMain` and publishes `WOWSQLITE_NATIVE` on
   the game thread once the client's Lua state exists; a `/reload` or world
   entry (new or reused `lua_State*`) is detected and the global is published
   again. `ModuleInitialize` (called by the loader) only re-installs the hook
   and logs.

## Configuration

`wow_sqlite.ini` / `wow_sqlite_64.ini` beside the DLL, section `[wow_sqlite]`
(read once through `GetPrivateProfileIntA`; missing file or key uses the
compiled default):

| key | compiled default | shipped ini | meaning |
|---|---|---|---|
| `Enabled` | `1` | `1` | `0` loads the DLL but never publishes the Lua global |
| `Log` | `1` | `0` | write `wow_sqlite.log` / `wow_sqlite_64.log` (see `LogFolder`) |
| `RestrictToGameDir` | `1` | `1` | reject database paths that resolve outside the game folder |
| `AllowAbsolutePaths` | `0` | `0` | opt in to drive-letter/rooted database paths |
| `CreateDirectories` | `1` | `1` | create missing parent folders of a database path |
| `DefaultBusyTimeoutMs` | `5000` | `5000` | default `sqlite3_busy_timeout` per connection |
| `LogFolder` | `Logs\Plugins` | `Logs\Plugins` | log folder, relative to the client executable's folder (or absolute) |
| `DateTime` | `1` | `1` | prepend the shared session timestamp (`YYYYMMDD_HHMMSS`) to the log file name |

Both log files go to `Logs\Plugins\` beside the client executable by
default, named `<stamp>_wow_sqlite.log` / `<stamp>_wow_sqlite_64.log` with the
shared session timestamp (the client's start time in local time, identical
for the loader and every plugin of one run); `DateTime=0` drops the prefix.
The two logging keys are read through `src/common/log_paths.h` (the profile
API), like the other keys.

## Versioning

Both builds share `src/wow_sqlite_version.h` (`0.3.0`, config/site format `1`;
the Lua bridge ABI is `kAbiVersion = 1`). The version is printed in the first
line of the plugin log:

```text
[10:54:35.303] [wow_sqlite] ---- wow_sqlite (wow_sqlite.dll) v0.3.0 ----
[10:54:35.324] [wow_sqlite] ---- wow_sqlite (wow_sqlite_64.dll) v0.3.0 ----
```

Changes are recorded in [`../../CHANGELOG.md`](../../CHANGELOG.md).

## Build

Requires both MinGW-w64 cross-compilers (`i686-w64-mingw32-gcc/g++` and
`x86_64-w64-mingw32-gcc/g++`) and `make`. Compiling the SQLite amalgamation
takes a while on the first build; objects go to `build/<arch>/` (ignored).

```sh
make all        # bin/x86 and bin/x64 (DLL + ini + LibSQLite-1.0.lua)
make x86        # 32-bit only
make x64        # 64-bit only
make clean
```

On Debian/Ubuntu/WSL: `sudo apt install g++-mingw-w64-i686 g++-mingw-w64-x86-64 make`.
From the repository root, `make dist-x86` / `make dist-x64` build and stage
the matching architecture under `dist/<arch>/plugins/`. CI builds the two
architectures in separate jobs and uploads `wow-plugin-wow-sqlite-x86` and
`wow-plugin-wow-sqlite-x64`.

## Notes

- **32-bit**: fixed stock 3.3.5a (build 12340) Lua addresses
  (`0x00D3F78C` is the `lua_State*` global, the thirteen Lua C API entry
  points are `0x0084DBD0`–`0x0084E900`, TLS index `0x00D439BC`), verified
  byte-for-byte at run time; a detoured entry is accepted, a different client
  build is refused (the Lua library stays on its SavedVariables fallback).
  Exports `ModuleInitialize()` (no argument), `luaopen_wow_sqlite()` and the
  inert `lp_*` test-host hooks.
- **64-bit**: no client address or RVA is compiled in — all thirteen Lua C
  API functions, `FrameScript_RegisterFunction`, the `lua_State*` global slot
  and the TLS chain are resolved by signature and structure for both the
  Waystone (Lua 5.1) and `WowClient64` (LuaJIT 2.1 GC64) families, and the
  client's function-pointer validator bounds are widened after proof. The host
  family is taken from the first resolved API function; from then on only that
  family's spellings count (a same-shaped function in the other family is a
  lookalike, logged and ignored), and within the family the total match count
  must still be exactly one. An unresolved or ambiguous site refuses
  publication. Exports `ModuleInitialize(HMODULE)`, `luaopen_wow_sqlite()` and
  the inert `lp_*` test-host hooks.
- Both builds resolve database paths against the game directory, reject
  escapes, generation-check every database/statement handle, cap SQL and
  value sizes, and never call Lua from a background thread.
