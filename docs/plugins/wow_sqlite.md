# wow_sqlite — implementation reference

This document describes the dual-architecture `wow_sqlite` plugin in
[`plugins/wow_sqlite`](../../plugins/wow_sqlite/README.md): how the two
builds publish the `WOWSQLITE_NATIVE` Lua bridge, how they resolve the
client's Lua API, how they are configured, how the two builds stay in sync,
and the limitations of the current implementation.

---

## 1. Overview

`wow_sqlite` is the native half of the `LibSQLite-1.0` Lua library. It embeds
SQLite 3.54.1 and publishes exactly one Lua global, `WOWSQLITE_NATIVE`, a
single opcode-dispatched C function (ABI 1, 31 opcodes). The Lua library in
[`LibSQLite-1.0.lua`](../../plugins/wow_sqlite/LibSQLite-1.0.lua) wraps that
opcode surface as a normal database API and falls back to SavedVariables when
the DLL is absent or refuses to register.

The plugin builds both architectures from one directory and one version
header:

| File | Kind | Role |
|---|---|---|
| `bin/x86/wow_sqlite.dll` | plugin DLL | 32-bit build, loaded by [`loaders/x86`](../loaders/x86.md) (`version.dll`) from `plugins.ini`. Stock 32-bit 3.3.5a (build 12340) Lua addresses, checked at run time. |
| `bin/x86/wow_sqlite.ini` | example config | Optional `[wow_sqlite]` settings; defaults apply when absent. |
| `bin/x86/LibSQLite-1.0.lua` | Lua library | Copy of the addon library for a 32-bit install. |
| `bin/x64/wow_sqlite_64.dll` | plugin DLL | 64-bit build, loaded by [`loaders/x64`](../loaders/x64.md) (`VCRUNTIME140_1.dll`) from `plugins_64.ini`. Signature-resolved for Waystone and `WowClient64` images. |
| `bin/x64/wow_sqlite_64.ini` | example config | Optional `[wow_sqlite]` settings; defaults apply when absent. |
| `bin/x64/LibSQLite-1.0.lua` | Lua library | Copy of the addon library for a 64-bit install. |

The 64-bit DLL, config and log carry a `_64` suffix, so both builds can share
one game folder without reading each other's config or mixing logs.

Also shipped in the plugin directory:

- `LibSQLite-1.0.lua` — the Lua half (plain Lua 5.1, no addon-specific code).
- `test_addon/SqliteProbe/` — a runnable minimal example addon exercising the
  bridge, migrations, parameterised DML and the SavedVariables fallback.
- [`TradeSkillMaster_335_sqlite`](https://github.com/KarazhanSucks/TradeSkillMaster_335_sqlite)
  — a complete example implementation maintained in its own repository:
  TradeSkillMaster 2.8.3 for 3.3.5a with its AuctionDB scan history in a
  per-realm SQLite database and every other module table mirrored into a
  second SQLite database (retains its own original licenses).
- `third_party/sqlite/` — the unmodified SQLite 3.54.1 amalgamation
  (`sqlite3.c`, `sqlite3.h`), with provenance in its own `README.md`.

### Bridge ABI

- Global `WOWSQLITE_NATIVE(opcode, ...)`: one C closure installed with
  `lua_pushcclosure` + `lua_setfield(L, LUA_GLOBALSINDEX, ...)`.
- ABI version `1` (`kAbiVersion` in `src/wow_sqlite.h`), mirrored by the
  `Lib.OP` table in `LibSQLite-1.0.lua`.
- 31 opcodes: `OPEN`, `CLOSE`, `EXEC`, `PREPARE`, `FINALIZE`, `BIND_NULL`,
  `BIND_INT`, `BIND_DOUBLE`, `BIND_TEXT`, `BIND_BLOB`, `STEP`, `RESET`,
  `CLEAR_BINDINGS`, `COLUMN_COUNT`, `COLUMN_NAME`, `COLUMN_TYPE`,
  `COLUMN_INT`, `COLUMN_DOUBLE`, `COLUMN_TEXT`, `COLUMN_BLOB`, `ERRMSG`,
  `ERRCODE`, `CHANGES`, `LAST_INSERT_ROWID`, `BUSY_TIMEOUT`, `PARAM_COUNT`,
  `PARAM_INDEX`, `PARAM_NAME`, `BACKUP`, `VERSION`, `ABI_VERSION`.
- Handles are `(generation << 16) | (slot + 1)`; closing a database or
  finalizing a statement bumps its generation, so stale handles fail instead
  of aliasing a newly created object. Tables: 64 databases, 4096 statements.
- Input caps: 1 MiB SQL per statement batch, 64 MiB per text/blob parameter,
  4096-byte database path.
- SQLite is compiled with `SQLITE_THREADSAFE=1` as a second line of defence,
  but every opcode runs on the client thread that called the Lua function and
  a critical section guards the handle tables against late registrants.

### Registration

The client creates its Lua state after the loader has loaded the plugins, and
no plugin callback runs on a game thread. Both builds therefore install a
pass-through **IAT hook** on the main module's `PeekMessageA` (from
`DllMain`, before the client's `main()`). The message pump runs on the client's
own thread between frames. When the Lua state exists and the pump thread is
live, the pump publishes `WOWSQLITE_NATIVE` into the global table and verifies
it is present; the hook stays installed so a `/reload` or world entry (the
client destroys and recreates its `lua_State*`) is detected and the global is
published again. The allocator can reuse the old state's address, so a
registered state is re-checked for the global rather than trusting pointer
equality alone.

Registration rules in both builds:

- `Enabled=0` in the ini leaves the DLL loaded but publishes nothing.
- Lua is only touched on the pump thread (the first thread that pumps with a
  live, readable `lua_State*`; later pumps on other threads return).
- The Lua stack must be empty (`lua_gettop(L) == 0`) before publishing, so a
  modal dialog pumping messages mid-call cannot have values pushed under it.
- Publication retries are throttled to once per second.
- Both resolve/create database paths relative to the game directory (the
  main module's folder), reject `..`/escapes via `GetFullPathNameA`, optionally
  create missing parent directories, and map `:memory:` / `file::memory:` to
  SQLite's in-memory database. Other `file:` URIs are rejected.

---

## 2. Source map

```text
plugins/wow_sqlite/
├── Makefile                 # builds bin/x86 and bin/x64 (all / x86 / x64 / clean)
├── README.md                # quick start
├── wow_sqlite.ini           # 32-bit example config
├── wow_sqlite_64.ini        # 64-bit example config
├── LibSQLite-1.0.lua        # Lua 5.1 addon library (the other half of the bridge)
├── test_addon/SqliteProbe/  # runnable example addon
├── third_party/sqlite/      # vendored SQLite 3.54.1 amalgamation + README
└── src/
    ├── wow_sqlite_version.h # shared plugin version + config/site format version
    ├── x86/                 # 32-bit build (monolithic sources)
    │   ├── wow_sqlite.h     # opcode ABI, config, fixed stock Lua addresses
    │   └── wow_sqlite.cpp   # everything: registration, dispatch, SQLite, paths
    ├── x64/                 # 64-bit build (modular)
    │   ├── wow_sqlite.h     # opcode ABI, LuaApi, config
    │   ├── wow_sqlite.cpp   # registration, dispatch, SQLite, paths, pump
    │   ├── sites.h/.cpp     # signature resolution + structural checks
    │   ├── site_patterns.h  # byte signatures (Waystone Lua 5.1, LuaJIT GC64)
    │   ├── validate.h/.cpp  # function-pointer validator widening
    │   └── validate_rules.h # validator literal, prologues, widened bounds
    └── common/              # shared x64 helpers
        ├── pattern.h/.cpp   # wildcard byte-pattern compile/scan
        └── plugin_names.h   # config name derived from the DLL name
```

---

## 3. Build

### Local build

```sh
cd plugins/wow_sqlite
make all      # both architectures
make x86      # bin/x86/wow_sqlite.dll + .ini + LibSQLite-1.0.lua
make x64      # bin/x64/wow_sqlite_64.dll + .ini + LibSQLite-1.0.lua
make clean    # removes bin/ and build/
```

Requires both MinGW-w64 cross-compilers (`i686-w64-mingw32-gcc/g++` and
`x86_64-w64-mingw32-gcc/g++`) and GNU `make`. On Debian/Ubuntu/WSL:
`sudo apt install g++-mingw-w64-i686 g++-mingw-w64-x86-64 make`.
The SQLite amalgamation (`third_party/sqlite/sqlite3.c`) is compiled once per
architecture into `build/<arch>/sqlite3.o` (ignored); the first build takes a
while, later builds only rebuild the plugin objects.

### Makefile flags

| Build | Flags | Purpose |
|---|---|---|
| x86 | `-std=c++17 -O2 -Wall -Wextra -m32 -D_WIN32_WINNT=0x0601 -I src/x86 -I src -I third_party/sqlite` | C++17, warnings, 32-bit target |
| x86 link | `-m32 -shared -static -Wl,--enable-stdcall-fixup` | DLL, static runtime |
| x64 | `-std=c++17 -O2 -Wall -Wextra -m64 -ffunction-sections -fdata-sections -D_WIN32_WINNT=0x0601 -DUNICODE -D_UNICODE -D__USE_MINGW_ANSI_STDIO=1 -static -static-libgcc -static-libstdc++ -I src/x64 -I src/common -I src -I third_party/sqlite` | C++17, warnings, 64-bit target, static runtime |
| x64 link | `-shared -static -static-libgcc -static-libstdc++ -s -Wl,--gc-sections -Wl,--enable-auto-image-base -Wl,--nxcompat -Wl,--dynamicbase -Wl,--high-entropy-va` | stripped DLL, static runtime, ASLR/NX/HighEntropyVA |
| SQLite (both) | `-O2` + `-m32` / `-m64`, `SQLITE_THREADSAFE=1`, `SQLITE_OMIT_LOAD_EXTENSION`, `SQLITE_DQS=0`, `SQLITE_DEFAULT_MEMSTATUS=0`, `SQLITE_ENABLE_FTS5`, `SQLITE_LIKE_DOESNT_MATCH_BLOBS`, `SQLITE_OMIT_DEPRECATED`, `SQLITE_OMIT_SHARED_CACHE`, `SQLITE_DEFAULT_WAL_SYNCHRONOUS=1` | FTS5/JSON1 in, extension loading and shared cache out |

### Outputs

- `bin/x86/wow_sqlite.dll` (PE32), `bin/x86/wow_sqlite.ini`,
  `bin/x86/LibSQLite-1.0.lua`.
- `bin/x64/wow_sqlite_64.dll` (PE32+), `bin/x64/wow_sqlite_64.ini`,
  `bin/x64/LibSQLite-1.0.lua`.
- Both DLLs are statically linked and import only system DLLs (KERNEL32 and
  the MSVC/UCRT runtime).

### Tests

Both builds were verified with an off-game ABI host (fake Lua 5.1 state, real
SQLite, every opcode exercised through the registered C function) under Wine:
the 32-bit host passed **572 checks, 0 failures**, the 64-bit host passed
**698 checks, 0 failures**. The x64 host additionally covers the
pump-throttle and state-address-reuse re-registration paths. A smoke run with
`Log=1` confirmed the version banner is the first line of both log files.

---

## 4. Configuration

`wow_sqlite.ini` (x86) / `wow_sqlite_64.ini` (x64) beside the DLL, section
`[wow_sqlite]`, read once lazily through `GetPrivateProfileIntA`:

| key | compiled default | shipped ini | meaning |
|---|---|---|---|
| `Enabled` | `1` | `1` | `0` loads the DLL but never publishes `WOWSQLITE_NATIVE` |
| `Log` | `1` | `1` | write `wow_sqlite.log` / `wow_sqlite_64.log` (see `LogFolder`) and mirror lines to `OutputDebugStringA` |
| `RestrictToGameDir` | `1` | `1` | reject resolved database paths outside the game directory |
| `AllowAbsolutePaths` | `0` | `0` | allow drive-letter/rooted database paths |
| `CreateDirectories` | `1` | `1` | create missing parent directories of a database path |
| `DefaultBusyTimeoutMs` | `5000` | `5000` | default `sqlite3_busy_timeout` per connection (clamped to `>= 0`) |
| `LogFolder` | `Logs\Plugins` | `Logs\Plugins` | log folder, relative to the client executable's folder (or absolute) |
| `DateTime` | `1` | `1` | prepend the shared session timestamp (`YYYYMMDD_HHMMSS`) to the log file name |

The config and log file names come from the build's own DLL name
(`wow_sqlite.dll` → `wow_sqlite.ini` / `wow_sqlite.log`; `wow_sqlite_64.dll` →
`wow_sqlite_64.ini` / `wow_sqlite_64.log`), so neither build falls back to
the other architecture's config. Missing file/key uses the compiled default;
the shipped ini ships `Log=1`, so the plugin writes its log file out of the
box (set `Log=0` to turn the log file off).

### 4.1 Log location

Both builds resolve the log path through `src/common/log_paths.h`
(namespace `wslogpath`):

- Default folder `<executable directory>\Logs\Plugins`, created on demand.
- `[wow_sqlite]` `LogFolder=<folder>` — relative to the client executable's
  folder, or absolute; missing/empty means the default.
- `DateTime=1|0` (default `1`) — `1` writes `<stamp>_wow_sqlite.log` /
  `<stamp>_wow_sqlite_64.log` where `<stamp>` is the shared session timestamp
  (the client process creation time in local time, `YYYYMMDD_HHMMSS`,
  identical for the loader and every plugin of one run); `0` writes the plain
  file name, appended across sessions.

The path is computed once in `ReadConfig` (`ReadIniLocation` +
`FilePath` + `EnsureParentDirectory`), from the same ini the other keys come
from. The log format below is unchanged.

### Log format

Every log line is prefixed with a local timestamp
`[HH:MM:SS.mmm] [wow_sqlite] ...`. The first file line is the version banner
(see [Versioning](#9-versioning)). Lines produced inside `DllMain` (under the
loader lock) go to `OutputDebugStringA` only, never to file I/O. Registration,
path rejections, site-resolution results and SQLite errors are logged.

---

## 5. 32-bit build

- Monolithic `src/x86/wow_sqlite.cpp` (~1900 lines) over fixed stock 3.3.5a
  (build 12340) addresses in `src/x86/wow_sqlite.h`:
  - `kLuaStateGlobal = 0x00D3F78C` (`lua_State*`)
  - `lua_gettop` `0x0084DBD0`, `lua_settop` `0x0084DBF0`, `lua_type`
    `0x0084DEB0`, `lua_tonumber` `0x0084E030`, `lua_tolstring` `0x0084E0E0`,
    `lua_pushnil` `0x0084E280`, `lua_pushnumber` `0x0084E2A0`,
    `lua_pushlstring` `0x0084E300`, `lua_pushstring` `0x0084E350`,
    `lua_pushcclosure` `0x0084E400`, `lua_pushboolean` `0x0084E4D0`,
    `lua_getfield` `0x0084E590`, `lua_setfield` `0x0084E900`
  - `kClientTlsIndex = 0x00D439BC` (client TLS slot for the thread check).
- **Runtime build gate**: before publishing, the DLL reads each Lua function's
  first bytes and compares them against the stock bodies; an entry that
  starts with a detour prologue (`E9`/`EB`, `FF 25`, `push imm32; ret`) is
  accepted as the same ABI behind a jump (e.g. a Lua fast-path mod), any other
  mismatch logs the function name and refuses publication. Refusal leaves the
  Lua library on its SavedVariables fallback.
- `IsClientThread()` walks `fs:[0x2c]` with the TLS index; the pump also
  captures the first thread that pumps with a live state and rejects other
  threads.
- `PumpTick()` runs from the `PeekMessageA` hook on every call (no tick
  throttling; the probe is a read of a fixed global pointer).
- Exports `ModuleInitialize()` (no argument), `luaopen_wow_sqlite(void* L)`
  (desktop test loader: fills the API from `lua51.dll`) and the inert `lp_*`
  test-host hooks (`lp_set_lua_api`, `lp_set_lua_state`, `lp_set_game_dir`,
  `lp_set_config`, `lp_register`, `lp_registered`, `lp_set_thread_ok`,
  `lp_pump`, `lp_lua_fn`, `lp_shutdown`).

---

## 6. 64-bit build

- Modular sources: `wow_sqlite.cpp` (registration, dispatch, SQLite, paths),
  `sites.cpp` (signature resolution and structural verification),
  `validate.cpp` (function-pointer validator widening), `common/pattern.cpp`
  (wildcard pattern scan).
- **No client address is compiled in.** `sites.cpp` scans the host `.text`
  for the thirteen Lua 5.1 C API entry points and
  `FrameScript_RegisterFunction` using full-body signatures in
  `site_patterns.h`, and derives the `lua_State*` global slot (from
  `RegisterFunction`'s `mov rdi, [rip+disp]`), the client TLS index/offset
  and the function-pointer validator from the image's own bytes.
  - **Waystone family**: statically linked Lua 5.1 (four Waystone spellings
    where the client's own compiler emitted variants for
    `lua_pushstring`/`lua_pushcclosure`).
  - **`WowClient64` family**: LuaJIT 2.1 GC64, with two spellings of the
    LuaJIT bodies (the second differs in instruction selection, e.g. the push
    tail reloads `L->top` instead of `add qword [rcx+0x28], 8`).
  - The host family is taken from the first resolved API function; from then
    on only that family's spellings count. A same-shaped function in the
    other family is treated as a lookalike (logged and ignored — e.g.
    v0.9.3-e16c04a0's client helper at `0xD2DF0` has the Waystone
    `lua_pushstring` body while the real LuaJIT one sits at `0x8A9FC0`), and
    within the selected family each function is still required to match
    exactly one place. Every resolved family must agree; cross-checks confirm
    `RegisterFunction`'s calls/jumps land on the resolved `lua_pushcclosure`,
    `lua_pushstring` and `lua_setfield`, that `lua_getfield`/`lua_setfield`
    share their index2adr/strlen/interner helpers, that the old and new
    `pushcclosure` variants agree on the GC mark, and that the
    `lua_State*` slot lands on writable data. Any missing or ambiguous site
    refuses publication and logs the reason.
  - `FrameScript_RegisterFunction` can carry two stacked five-byte detours
    (another plugin may own the entry, a second may hook the intact `+5`
    continuation); the resolver matches the intact body suffix uniquely and
    checks each five-byte chunk is either the measured prologue or a valid E9
    detour to executable memory.
- **Function-pointer validator widening**: both 64-bit client families call
  `OsValidateFunctionPointer` on every Lua C function, which rejects pointers
  outside the host's own `.text` — so a callback in this DLL would fatal the
  client on its first addon call. `validate.cpp` locates that validator by its
  unique fatal format literal (`Invalid function pointer: %p`), requires a
  single `.text` referrer inside a `.pdata` function with one of the two
  measured prologues and a unique adjacent writable qword pair (the cached
  `.text` bounds), proves the cells hold the module's real `.text` range (or
  are already widened), then widens them to `0x1` /
  `0x00007FFFFFFFFFFF` (end first) with read-back. An unresolved validator
  refuses publication.
- `PumpTick()` is throttled to one tick per 100 ms (`kPumpIntervalMs`) because
  the pump runs at a high rate while input is flowing and the state probes
  include `VirtualQuery` calls; between ticks the hook is a few comparisons.
  On the tick a registered state is re-checked for the global (handles a
  `/reload`/world entry that reuses the same `lua_State*` address).
- Exports `ModuleInitialize(HMODULE)` (loader initializer; re-installs the
  hook and logs), `luaopen_wow_sqlite(void* L)` (desktop test loader: fills
  the API from `lua51.dll`) and the inert `lp_*` test-host hooks (also
  `lp_pump_raw` / `lp_pump_probes` for the throttle tests).

---

## 7. Path resolution and sandbox

Both builds share the same `ResolvePath` rules:

1. `:memory:` and `file::memory:` map to SQLite's in-memory database; other
   `file:` URIs are rejected.
2. NUL bytes, empty paths and paths longer than 4096 bytes are rejected.
3. `/` is normalized to `\`.
4. Relative paths resolve against the game directory (the main module's
   folder); absolute paths require `AllowAbsolutePaths=1`.
5. `GetFullPathNameA` resolves the final path; with `RestrictToGameDir=1` a
   path outside the game directory (including `..` escapes) is rejected.
6. With `CreateDirectories=1`, missing parent directories are created.

The failure message is returned to the caller as the Lua error string and
logged when logging is on.

---

## 8. Parity table

| Aspect | 32-bit (`wow_sqlite.dll`) | 64-bit (`wow_sqlite_64.dll`) |
|---|---|---|
| Bridge ABI / opcodes | `WOWSQLITE_NATIVE`, ABI 1, 31 opcodes | identical |
| Lua library / config keys | 8 `[wow_sqlite]` keys, defaults and `GetPrivateProfileIntA` reader | identical |
| Outputs | `wow_sqlite.ini` / `<stamp>_wow_sqlite.log` under `Logs\Plugins\` | `wow_sqlite_64.ini` / `<stamp>_wow_sqlite_64.log` under `Logs\Plugins\` |
| SQLite | 3.54.1 amalgamation, same compile flags | identical |
| Handle tables / caps | 64 DB / 4096 stmt, 1 MiB SQL, 64 MiB value, 4096-byte path | identical |
| Path sandbox | game-dir relative, escapes rejected, dirs created | identical |
| Registration | `PeekMessageA` IAT hook, pump thread, empty-stack gate, 1 s retry | identical (plus 100 ms tick throttle and same-address re-check) |
| Logging | timestamped lines, banner first line, loader-lock lines to debugger only | identical |
| Client Lua API | fixed stock 12340 addresses + runtime byte gate (detours accepted) | signature-resolved 13 functions + `RegisterFunction`, state slot, TLS chain, structural checks; Waystone Lua 5.1 and `WowClient64` LuaJIT 2.1 GC64 |
| Function-pointer validator | not needed on the stock 32-bit client | `OsValidateFunctionPointer` bounds located and widened with proof/read-back |
| Exports | `ModuleInitialize()`, `luaopen_wow_sqlite`, `lp_*` | `ModuleInitialize(HMODULE)`, `luaopen_wow_sqlite`, `lp_*` (+ `lp_pump_raw`/`lp_pump_probes`) |
| Verification | off-game ABI host: 572 checks | off-game ABI host: 698 checks |

Both builds are intentionally fail-closed: an unknown client build (x86
mismatch, x64 unresolved/ambiguous site or validator) logs why and refuses to
publish, leaving `LibSQLite-1.0` on its SavedVariables fallback instead of
calling a wrong address.

---

## 9. Versioning

Both builds share `src/wow_sqlite_version.h`:

```c
#define WOW_SQLITE_VERSION_MAJOR 0
#define WOW_SQLITE_VERSION_MINOR 2
#define WOW_SQLITE_VERSION_PATCH 0
#define WOW_SQLITE_VERSION_STRING "0.4.0"
#define WOW_SQLITE_SITE_FORMAT_VERSION 1
```

Semantic versioning: MAJOR for incompatible contract changes (opcode ABI,
export/global names, config keys), MINOR for backwards-compatible additions,
PATCH for fixes. Bump the header and add a `CHANGELOG.md` entry in the same
change. The bridge ABI number `kAbiVersion` (currently `1`) lives in
`src/wow_sqlite.h` and is mirrored by the Lua library's `Lib.OP` table and
`Lib.ABI` check.

The version banner is the first line of the plugin log when `Log=1`:

```text
[10:54:35.303] [wow_sqlite] ---- wow_sqlite (wow_sqlite.dll) v0.4.0 ----
[10:54:35.324] [wow_sqlite] ---- wow_sqlite (wow_sqlite_64.dll) v0.4.0 ----
```

---

## 10. Safety and limitations

- **Observe/extend only**: the plugin adds one Lua global and touches SQLite
  files the addon asks for; it sends no packets and does not modify client
  code other than the `PeekMessageA` IAT slot (restored in `DLL_PROCESS_DETACH`)
  and, on x64, the validator bounds cells (widened with proof and read-back).
- **LuaJIT ABI** on `WowClient64` is verified by shape (the 13 C API bodies
  and their cross-calls), not executed live in the client; the desktop ABI
  tests run stock Lua 5.1.5. The public C API matches, but unusual addon
  values should be checked in a live run.
- **Signature rigidity (x64)**: a client rebuild that changes register
  allocation or inlines a call fails the unique scan and is refused with a
  log; the signatures must be re-derived for that build.
- **Fixed addresses (x86)**: only the stock 3.3.5a build 12340 is accepted;
  a different build is refused at the runtime byte gate.
- **SQLite is a native dependency**: a bug in it takes the client down, so
  the wrapper caps sizes, validates handles and sandboxes paths, and
  `SQLITE_OMIT_LOAD_EXTENSION` keeps addons from loading native extensions.
- **The Lua library falls back to SavedVariables** when the DLL is absent or
  refuses registration, so addons can ship one package that works with and
  without the plugin.
