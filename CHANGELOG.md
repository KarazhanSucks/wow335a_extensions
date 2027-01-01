# Changelog

Notable changes to the loaders and plugins in this repository. Each
component is versioned independently: the x86 loader's version lives in
`loaders/x86/src/common/loader_version.h`, the x64 loader's version in
`loaders/x64/src/common/loader_version.h` and each plugin's version in
`plugins/<name>/src/<name>_version.h`. Each is logged at startup in the first
line of its own log, under `Logs\Plugins\` beside the client executable by
default with the shared session stamp as a prefix (`dll_loader.log` /
`dll_loader_64.log` / `global_wtf_64.log` / `mail_fix_64.log` /
`billy_fixes_64.log` / `deep_trace.log` / `deep_trace_64.log` /
`<stamp>_crash_logs\session_*.log` / `<stamp>_crash_logs_64\session_*.log` /
`wow_sqlite.log` / `wow_sqlite_64.log` / `awesome_wotlk_64.log`).

## awesome_wotlk (64-bit plugin)

### 0.38.2-dev (under development) — 2027-01-01

- The plugin now logs under `Logs\Plugins\` beside the client executable by
  default, named `<stamp>_awesome_wotlk_64.log` with the shared session
  timestamp (the client's start time in local time, `YYYYMMDD_HHMMSS`,
  identical for the loader and every plugin of one run), instead of next to
  the DLL; the startup banner is followed by a `log file: <path>` line.
- New optional `awesome_wotlk_64.ini` beside the DLL (`[awesome_wotlk]`
  `LogFolder=`, default `Logs\Plugins` resolved against the client
  executable's folder or absolute, and `DateTime=1|0`, default `1`; `0` writes
  the plain `awesome_wotlk_64.log`). Without the file the defaults apply. The
  path is resolved in `ModuleInitialize` through `src/common/log_paths.h`
  (`SiblingOfSelf` + `ReadIniLocation` + `FilePath` + `EnsureParentDirectory`);
  the Makefile stages the ini to `bin/x64/` (and so to `dist/x64/plugins/`).
- Plugin version bumped `0.38.1-dev` -> `0.38.2-dev` (PATCH: no plugin-contract
  change; site format version stays `1` and the minor number keeps tracking
  upstream mod version `38`); README and docs updated.

### 0.38.1-dev (under development) — 2026-12-31

- Documented that the 64-bit port is obsolete for the released
  `WowClient64` executables from suprepupre/64-Releases: do not load
  `awesome_wotlk_64.dll` on those builds; the plugin remains for the other
  64-bit client target only. No code or version change.
- Applied the immediate MSDF hardening from the upstream v38 -> v40 delta
  audit: zero-initialise the `WIN32_MEMORY_RANGE_ENTRY` array in
  `MSDFManager::PrefetchGlyphs` (`ranges{}`), matching upstream v39's fix so
  no uninitialised entries are ever formed. Upstream's remaining v40 delta items are feature additions or
  runtime seams that still need Waystone-specific re-derivation and are not
  carried here.
- Plugin version bumped `0.38.0-dev` -> `0.38.1-dev` (PATCH: fix with no
  contract change); upstream mod version stays `38`.

### 0.38.0-dev (under development) — 2026-12-26

- Added the 64-bit-only `awesome_wotlk` plugin (`awesome_wotlk_64.dll`),
  the port of AwesomeWotLK ([noname08662/awesome_wotlk](https://github.com/noname08662/awesome_wotlk)),
  based on upstream mod version **38** (tag `v38`). The plugin is still under
  development: the version header (`src/awesome_wotlk_version.h`) carries
  `0.38.0-dev` and `AWESOME_WOTLK_UPSTREAM_MOD_VERSION 38`, the Lua handshake
  global `AwesomeWotlk` is set to 38, and the first line of
  `awesome_wotlk_64.log` is the version banner with the under-development
  marker.
- Lua bridge over the client's own `Register` path with an x64 preamble
  detour installed before signature scans, per-state surface claims across
  world entry and `/reload`, `AwesomeWotlk = 38` version handshake, client
  C-function-pointer validator widening, and the translated feature groups:
  window, unit, inventory, item, voice/TTS tables, `C_NamePlate` and the
  `NAME_PLATE_*` events, `CaptureFrame` / `/fcapture`, and the interaction
  highlight CVars/detour.
- New x64 hook layer (`src/hook64/`), signature- and structure-verified
  client bindings (`src/client/`), extensions layer (`src/extensions/`),
  nameplate registry/motion/alpha/visibility/focus (`src/features/`), and the
  MSDF font pipeline (msdfgen core, vendored FreeType 2.14.3 built statically,
  `libSkiaSharp.dll`, glyph atlas and MSDF shader plan) with startup probes.
- Vendored `deps/freetype-2.14.3` (FreeType License or GPLv2),
  `deps/skiasharp/libSkiaSharp.dll` (SkiaSharp MIT / Skia BSD-3),
  msdfgen and stb headers with their license texts under `licenses/`, and the
  upstream v38 addons `AwesomeCVar` and `Flash` under GPLv3 (`addons/LICENSE`).
- Build: `plugins/awesome_wotlk/Makefile` produces
  `bin/x64/awesome_wotlk_64.dll`, `bin/x64/libSkiaSharp.dll` and
  `bin/x64/addons/`; root `make all`/`make clean` include the plugin and
  `make dist-x64` stages `libSkiaSharp.dll` at the game root and the addons
  under `Interface/AddOns/`. CI job `build-mingw-x64-awesome-wotlk` uploads
  the `wow-plugin-awesome-wotlk-x64` artifact.
- Documentation: `plugins/awesome_wotlk/README.md`,
  `docs/plugins/awesome_wotlk.md`, root `README.md`, `docs/README.md`,
  `docs/architecture.md`, `CREDITS.md` and this entry.
- Verification: clean MinGW-w64 x86_64 build (PE32+ x86-64, exports
  `ModuleInitialize`, imports only system DLLs plus `libSkiaSharp.dll`);
  Wine off-game smoke load shows the version banner and the MSDF
  geometry/renderer/atlas/shader probes passing, with the bridge refusing
  gracefully on a non-client host.

## TradeSkillMaster_335_sqlite (example addon)

### 2026-12-26

- The example implementation of the `wow_sqlite` plugin now lives in its own
  repository and is referenced by link only:
  [https://github.com/KarazhanSucks/TradeSkillMaster_335_sqlite](https://github.com/KarazhanSucks/TradeSkillMaster_335_sqlite).
  The TradeSkillMaster 2.8.3 "Revived" suite for 3.3.5a (SQLite storage
  through `LibSQLite-1.0` / `WOWSQLITE_NATIVE`, working with both the 32-bit
  and 64-bit `wow_sqlite` builds) retains its own original licenses there and
  is not covered by this repository's WTFPL+.
- Removed the vendored `examples/TradeSkillMaster_335_sqlite/` copy; updated
  `examples/README.md`, the root `README.md`, `docs/README.md`,
  `docs/architecture.md`, `plugins/wow_sqlite/README.md`,
  `docs/plugins/wow_sqlite.md` and `CREDITS.md` to link to the repository.

## wow_sqlite (dual-arch plugin)

### 0.4.0 — 2027-01-01

- The shipped `wow_sqlite.ini` / `wow_sqlite_64.ini` now set `Log=1`, so both
  builds write their `Logs\Plugins\<stamp>_wow_sqlite.log` /
  `<stamp>_wow_sqlite_64.log` out of the box (matching the compiled default the
  ini used to override with `Log=0`). No code or contract change; `Log=0`
  still turns the log file off.
- Plugin version bumped `0.3.0` -> `0.4.0` in
  `plugins/wow_sqlite/src/wow_sqlite_version.h`; README and docs updated.

### 0.3.0 — 2027-01-01

- Both builds now log under `Logs\Plugins\` beside the client executable by
  default, named `<stamp>_wow_sqlite.log` (x86) / `<stamp>_wow_sqlite_64.log`
  (x64) with the shared session timestamp (the client's start time in local
  time, `YYYYMMDD_HHMMSS`, identical for the loader and every plugin of one
  run), instead of next to the DLL.
- New optional `[wow_sqlite]` keys `LogFolder=` (default `Logs\Plugins`,
  resolved against the client executable's folder, or absolute) and
  `DateTime=1|0` (default `1`; `0` writes the plain `wow_sqlite.log` /
  `wow_sqlite_64.log`). Both builds resolve the path in `ReadConfig` through
  `src/common/log_paths.h` (`ReadIniLocation` + `FilePath` +
  `EnsureParentDirectory`). The `Log=` key and the log line format are
  unchanged.
- Config/site format version stays `1` (the key count goes from 6 to 8).
  Plugin version bumped `0.2.0` -> `0.3.0` in
  `plugins/wow_sqlite/src/wow_sqlite_version.h`; README, docs, both example
  ini files and the Makefile dependency lists updated.

### 0.2.0 — 2026-12-31

- Added Lua-family gating to the 64-bit site resolver for the v0.9.3
  `WowClient64` releases: once the first resolved API function names the host
  family (Lua 5.1 on Waystone, LuaJIT 2.1 GC64 on `WowClient64`), only that
  family's spellings count. On v0.9.3-e16c04a0 a client helper at `0xD2DF0`
  has the Waystone `lua_pushstring` body while the real LuaJIT one sits at
  `0x8A9FC0`; the cross-family lookalike is logged and ignored instead of
  making the site ambiguous and disabling the Lua API.
- Within the selected family the total match count must still be exactly one,
  detour retries apply only to in-family spellings, and a site with no
  in-family match is refused with the lookalike count. The config/site
  contract is unchanged (site format version stays `1`).
- Plugin version bumped `0.1.0` -> `0.2.0` in
  `plugins/wow_sqlite/src/wow_sqlite_version.h`; docs updated.

### 0.1.0 — 2026-12-26

- Initial versioned release of the dual-architecture `wow_sqlite` plugin,
  bringing the 32-bit build (`wow_sqlite.dll` + `wow_sqlite.ini`, loaded by
  `loaders/x86`) and the 64-bit build (`wow_sqlite_64.dll` +
  `wow_sqlite_64.ini`, loaded by `loaders/x64`) together in one plugin with a
  shared version, plus the `LibSQLite-1.0` Lua 5.1 addon library, the
  `SqliteProbe` example addon and the vendored SQLite 3.54.1 amalgamation
  (`third_party/sqlite/`, public domain).
- Native half of `LibSQLite-1.0`: publishes one Lua global,
  `WOWSQLITE_NATIVE(opcode, ...)`, a single opcode-dispatched C function
  (ABI 1, 31 opcodes: database open/close/exec/prepare/finalize, binds,
  step/reset/clear bindings, column metadata/values, error text/code,
  changes, last insert rowid, busy timeout, parameter metadata, backup,
  SQLite version, ABI version). The Lua library turns it into a normal
  database API and falls back to SavedVariables when the DLL is absent or
  refuses registration.
- Embedded SQLite 3.54.1 compiled identically in both builds (WAL, FTS5,
  JSON1; `SQLITE_THREADSAFE=1`, `SQLITE_OMIT_LOAD_EXTENSION`, `SQLITE_DQS=0`,
  `SQLITE_DEFAULT_MEMSTATUS=0`, `SQLITE_LIKE_DOESNT_MATCH_BLOBS`,
  `SQLITE_OMIT_DEPRECATED`, `SQLITE_OMIT_SHARED_CACHE`,
  `SQLITE_DEFAULT_WAL_SYNCHRONOUS=1`).
- Generation-checked database/statement handle tables (64 databases, 4096
  statements), input caps (1 MiB SQL, 64 MiB text/blob value, 4096-byte
  path), and a shared path sandbox: `:memory:`/`file::memory:` mapped to
  memory, other `file:` URIs rejected, `/` normalized, relative paths
  resolved against the game directory, absolute paths opt-in, escapes
  rejected via `GetFullPathNameA`, missing parent folders optional.
- Same six `[wow_sqlite]` keys, defaults and `GetPrivateProfileIntA` reader in
  both builds: `Enabled=1`, `Log=1` (shipped ini `0`),
  `RestrictToGameDir=1`, `AllowAbsolutePaths=0`, `CreateDirectories=1`,
  `DefaultBusyTimeoutMs=5000`; config and log names derive from the DLL
  (`wow_sqlite.ini`/`wow_sqlite.log` vs `wow_sqlite_64.ini`/
  `wow_sqlite_64.log`).
- Same registration flow in both builds: pass-through IAT hook on the main
  module's `PeekMessageA` installed from `DllMain`, `WOWSQLITE_NATIVE`
  published on the pump thread once the client's Lua state exists and the
  stack is empty, one-second retry throttle, and the hook stays installed to
  detect a `/reload` or world entry (new or reused `lua_State*`) and publish
  again.
- 32-bit build: monolithic sources over the verified stock 3.3.5a (build
  12340) Lua addresses (state global `0x00D3F78C`, Lua C API
  `0x0084DBD0`–`0x0084E900`, TLS index `0x00D439BC`), with a runtime byte
  gate that accepts detoured entries (`E9`/`EB`, `FF 25`, `push imm32; ret`)
  but refuses a different client build; exports `ModuleInitialize()` and
  `luaopen_wow_sqlite()`.
- 64-bit build: modular sources with no client address compiled in —
  all thirteen Lua C API functions and `FrameScript_RegisterFunction`
  resolved by full-body signature for Waystone (Lua 5.1) and `WowClient64`
  (LuaJIT 2.1 GC64, two spellings), with structural cross-checks and
  unique-match requirements; the `lua_State*` global, TLS chain and
  `OsValidateFunctionPointer` targets derived from the image's own bytes;
  the client's two cached `.text` bounds widened to `0x1` /
  `0x00007FFFFFFFFFFF` after proof and read-back; pump ticks throttled to
  100 ms with same-address state re-checks; exports
  `ModuleInitialize(HMODULE)` and `luaopen_wow_sqlite()`.
- Both builds fail closed: an unknown client build logs why and refuses to
  publish, leaving `LibSQLite-1.0` on its SavedVariables fallback.
- Off-game ABI host tests (fake Lua 5.1 state, real SQLite, every opcode)
  run under Wine: 32-bit build 572 checks / 0 failures, 64-bit build 698
  checks / 0 failures; log smoke runs confirm the version banner is the first
  log line.
- Shared plugin version `0.1.0` and config/site format version `1` in
  `src/wow_sqlite_version.h`, logged in the first line of `wow_sqlite.log`
  and `wow_sqlite_64.log`.
- Builds with MinGW-w64 (`make all`, or `make x86` / `make x64`) into
  `bin/x86/wow_sqlite.dll` + `wow_sqlite.ini` + `LibSQLite-1.0.lua` and
  `bin/x64/wow_sqlite_64.dll` + `wow_sqlite_64.ini` + `LibSQLite-1.0.lua`,
  statically linked and importing only system DLLs.
- Top-level `make all` builds both architectures; `make dist-x86` and
  `make dist-x64` stage the matching plugin files into `dist/<arch>/plugins/`;
  CI builds each architecture in its own job and uploads
  `wow-plugin-wow-sqlite-x86` and `wow-plugin-wow-sqlite-x64`.

## crash_log (dual-arch plugin)

### 0.4.0 — 2027-01-01

- The shipped `crash_log.ini` / `crash_log_64.ini` now set `LogMpqOpens=1`,
  `LogCreateFile=1` and `LogDbcHeaders=1` (the compiled defaults), so the
  session log records every MPQ-content open, every on-disk open and each DBC
  header out of the box. `LogDbcReads` stays `0` (its compiled default): the
  per-read trace is a short diagnostic run only. Set the three keys back to
  `0` for a quieter normal-play log; `Enabled`, the flight recorder and crash
  capture are unchanged.
- Plugin version bumped `0.3.0` -> `0.4.0` in
  `plugins/crash_log/src/crash_log_version.h` (MINOR: shipped-config
  behaviour change; config/site format version stays `1` and the key count
  stays 7); README and docs updated.

### 0.3.0 — 2027-01-01

- Both builds now write their output under `Logs\Plugins\` beside the client
  executable by default, each session in its own timestamped folder:
  `<stamp>_crash_logs\` (32-bit) / `<stamp>_crash_logs_64\` (64-bit), where
  `<stamp>` is the shared session timestamp (the client's start time in local
  time, `YYYYMMDD_HHMMSS`, identical for the loader and every plugin of one
  run). The `session_*.log`, `crash_*.txt` and `crash_*.dmp` file names are
  unchanged.
- New optional `[crash_log]` keys `LogFolder=` (default `Logs\Plugins`,
  resolved against the client executable's folder, or absolute) and
  `DateTime=1|0` (default `1`; `0` writes the plain, shared `crash_logs\` /
  `crash_logs_64\` folder instead). Because crash capture starts in `DllMain`
  under the loader lock, these two keys are read there with a kernel32-only
  parser rather than `GetPrivateProfileIntA`; the existing five keys keep
  their reader and defaults.
- Path construction (default folder, resolution, session stamp, timestamped
  subfolder, directory creation) now comes from `src/common/log_paths.h` in
  both builds. Config/site format version stays `1` (the key count goes from
  5 to 7). Plugin version bumped `0.2.1` -> `0.3.0` in
  `plugins/crash_log/src/crash_log_version.h`; README, docs, both example ini
  files and the Makefile dependency lists updated.

### 0.2.1 — 2026-12-31

- Fixed the 64-bit IAT fallback publication order: `InstallOnIat` patched
  import slots during the module walk and stored `*original` only afterwards,
  so a thread calling through a slot patched early entered the detour with a
  null original (a live `WowClient64` v0.9.3-e16c04a0 crash in the
  `CreateFileA`/`CreateFileW` hooks). The original implementation is now
  published before the first slot is patched and cleared again only when no
  slot was patched (`patched == 0`), matching the contract in `api.h` and
  `Hook::Attach`'s publish-before-jump order. The inline path already
  published its trampoline before the entry jump and is unchanged.
- Plugin version bumped `0.2.0` -> `0.2.1` in
  `plugins/crash_log/src/crash_log_version.h` (PATCH: fix with no contract
  change; site format stays `1`); docs updated.

### 0.2.0 — 2026-12-27

- Added the 64-bit `WowClient64` v0.9.2 site spellings:
  - `MpqDigestMsvcV092a` (v0.9.2-1958706b: output pointer loaded into `rax`
    and saved at `[rsp+0x70]`, cleared with `ecx`/`ebx`) and
    `MpqDigestMsvcV092b` (v0.9.2-8ce11531: output pointer loaded into `r12`,
    cleared with `eax`/`ebx`) added to the digest overload signature set.
  - `ReadFileMsvcV092a` (v0.9.2-1958706b: no saved `rbp`/`r15` push, frame
    `0x148`, length in `esi`, data pointer in `r14`; the 8ce11531 rebuild
    matches the legacy `ReadFile` spelling) added to the `SFileReadFile`
    signature set.
- The total-match-still-one rule and the structural checks are unchanged;
  either change supports the v0.9.2 clients without changing the config or
  site contract (site format version stays `1`).
- Plugin version bumped `0.1.0` -> `0.2.0` in
  `plugins/crash_log/src/crash_log_version.h`; docs updated.

### 0.1.0 — 2026-12-26

- Initial versioned release of the dual-architecture `crash_log` plugin,
  bringing the 32-bit build (`crash_log.dll` + `crash_log.ini`, loaded by
  `loaders/x86`) and the 64-bit build (`crash_log_64.dll` +
  `crash_log_64.ini`, loaded by `loaders/x64`) together in one plugin with a
  shared version.
- Passive crash capture and file-access tracing only: every hook calls the
  original and returns its exact result, the exception filter chain is
  preserved, no packet is sent and no foreign code is injected.
- Shared capture pipeline in both builds: vectored first-chance exception
  handler (fatal-class exceptions logged, `EXCEPTION_CONTINUE_SEARCH`
  returned), one-shot unhandled-exception filter that flushes the session
  log, writes a text crash report and chains to the previously registered
  filter, `ExitProcess`/`TerminateProcess` and
  `SetUnhandledExceptionFilter` hooks, session log
  `session_YYYYMMDD_HHMMSS.log`, text report `crash_YYYYMMDD_HHMMSS.txt` and
  minidump `crash_YYYYMMDD_HHMMSS.dmp` from the System32 `dbghelp.dll`.
  Output goes to `crash_logs\` (x86) or `crash_logs_64\` (x64) beside the
  DLL.
- Shared file tracing: MPQ content opens with archive, flags, caller, name
  and result; DBC loader open path; WDBC header accumulator (magic, rows,
  fields, record size, string block); optional capped per-read DBC trace
  (`LogDbcReads`, 200,000-line cap); on-disk opens (`CreateFileA` in both
  builds, plus `CreateFileW` on x64) including failures such as missing
  `patch-*.MPQ` archives; 256-entry flight rings for MPQ and on-disk opens
  reported in every crash report.
- Same five `[crash_log]` keys, defaults and `GetPrivateProfileIntA` reader
  in both builds: `Enabled=1`, `LogMpqOpens=1`, `LogCreateFile=1`,
  `LogDbcHeaders=1`, `LogDbcReads=0`; the shipped ini files use the
  normal-play profile (all `Log*` keys `0`, `Enabled=1`). With `Enabled=0`
  trace hooks are skipped while crash capture and the session log stay
  active.
- 32-bit build: monolithic sources over the verified stock 3.3.5a addresses
  (`0x0045FA10` core MPQ open, `0x00424B50` DBC open helper, `0x00422530`
  stream read dispatch) plus runtime-resolved `CreateFileA`; EBP chain and raw
  ESP stack scan; initializes from `DllMain` (no exported initializer; the
  x86 loader keeps DllMain-only plugins loaded); whole-instruction E9 detour
  engine with chained-hook support.
- 64-bit build: modular sources with no client address compiled in —
  `SFile::OpenEx` (collapsing the two 32-bit open hooks into one), the Mopaq
  wrapper with digest verification, `SFileReadFile` read dispatch with the
  stream-type switch and the DBC loader probe resolved by signature and
  checked structurally, each site failing closed to its own feature;
  quiesced hook installer with install mutex, near-island checks and
  instruction cache flush; RSP return-address scan plus raw stack scan;
  `%USERPROFILE%` path redaction; exports `ModuleInitialize(HMODULE)`
  resolved and called by the x64 loader; `DllMain` performs early capture
  only.
- Parity documented in `docs/plugins/crash_log.md`: both builds share the
  five config keys and reader, session log format, crash capture layers,
  report sections, minidump resolution, output file names and effective
  last-256 flight recorder; intentional differences are the fixed-address vs
  signature-resolved sites, two vs one open hook, `CreateFileA` only vs
  `CreateFileA`/`CreateFileW` with redaction, EBP vs RSP return-address scan,
  and `DllMain`-only vs `ModuleInitialize(HMODULE)`.
- Shared plugin version `0.1.0` and config/site format version `1` in
  `src/crash_log_version.h`, logged in the first line of both session logs.
- Builds with MinGW-w64 (`make all`, or `make x86` / `make x64`) into
  `bin/x86/crash_log.dll` + `bin/x86/crash_log.ini` and
  `bin/x64/crash_log_64.dll` + `bin/x64/crash_log_64.ini`, statically linked
  and importing only system DLLs.
- Top-level `make all` builds both architectures; `make dist-x86` and
  `make dist-x64` stage the matching plugin files into `dist/<arch>/plugins/`;
  CI builds each architecture in its own job and uploads
  `wow-plugin-crash-log-x86` and `wow-plugin-crash-log-x64`.

## deep_trace (dual-arch plugin)

### 0.5.0 — 2027-01-01

- The shipped `deep_trace.ini` / `deep_trace_64.ini` now set `Enabled=1` (the
  compiled default), so the plugin installs its hooks and writes its
  `Logs\Plugins\<stamp>_deep_trace.log` / `<stamp>_deep_trace_64.log` out of
  the box instead of logging only a banner. Set `Enabled=0` to load the DLL
  without installing hooks (it then logs only its banner). The `Log*` keys
  are unchanged (`LogLargeAllocations`, `LogFreezes` and `LogAsyncReads` stay
  at their compiled default `0`).
- Plugin version bumped `0.4.0` -> `0.5.0` in
  `plugins/deep_trace/src/deep_trace_version.h` (MINOR: shipped-config
  behaviour change; config/site format version stays `1`, key count stays
  21); README and docs updated.

### 0.4.0 — 2027-01-01

- Both builds now log under `Logs\Plugins\` beside the client executable by
  default: `<stamp>_deep_trace.log` (x86) / `<stamp>_deep_trace_64.log` (x64),
  with the shared session timestamp (the client's start time in local time,
  `YYYYMMDD_HHMMSS`) prefixed to the name, so each session writes its own file
  and the loader and every plugin of one run share one prefix.
- `LogFolder=` is now resolved against the client executable's folder (the
  game folder) instead of the DLL's folder, and defaults to `Logs\Plugins`; an
  absolute path is used as written. New optional key `DateTime=1|0` (default
  `1`) turns the timestamp prefix off (`0` keeps the old plain, appended
  `deep_trace.log` / `deep_trace_64.log`). Both builds resolve the path
  through `src/common/log_paths.h`; the x86 build's own `MkdirAll` helper is
  replaced by the shared `EnsureParentDirectory`. The startup config line now
  carries `dateTime=%d` next to `folder="..."`, in both builds.
- Config/site contract otherwise unchanged (site format version stays `1`; the
  key count goes from 20 to 21). Plugin version bumped `0.3.0` -> `0.4.0` in
  `plugins/deep_trace/src/deep_trace_version.h`; README, docs, both example
  ini files and the Makefile dependency lists updated.

### 0.3.0 — 2026-12-31

- Added a structural `WowClient64` `WardenClient::Process` fallback when none
  of the four measured spellings matches. The polling function keeps the same
  body across releases while its prologue, frame size and optional safety-gate
  guard move (early v0.9.1 has no guard, mid v0.9.2 uses a `push rbx` 0xa0
  frame, v0.9.3 uses five saved registers and a 0xb0 frame).
  - `WardenProcessWow64Shaped` validates a `.pdata`-bounded function: an
    in-frame `sub rsp, imm32` (0x80..0x2000) within the first 16 bytes, a
    `/GS` cookie (`48 33 C4`), the critical-section enter block, the
    `call <OsGetAsyncTimeMs>; mov [lastProcessTime], eax; mov ecx, [prev]`
    tail, and the unlock path reloading the same critical section; both
    decoded globals must be inside the image.
  - The resolver anchors on the invariant tail, walks back up to `0x40` bytes
    to the enter block, looks up the containing function in the PE exception
    table (`.pdata`, data directory 3), and requires exactly one candidate.
    The four spellings stay as the fast path; the structural result logs
    `shape=wow64-structural` and uses `warden_shape = 5`.
- The config/site contract is unchanged (site format version stays `1`).
  Plugin version bumped `0.2.0` -> `0.3.0` in
  `plugins/deep_trace/src/deep_trace_version.h`; docs updated.

### 0.2.0 — 2026-12-27

- Added the 64-bit `WowClient64` v0.9.2 site updates:
  - `WardenRegistration`: the literal `lea rdx; mov ecx, 0x2E6; call`
    signature is absent on the v0.9.2 rebuilds. A fallback inside
    `WardenClient_Initialize` (new signature) reads the three
    `c7 45 <slot> imm32` opcode constants, evaluates `(A-B)^C` / `(A-C)^B`
    (the random term is always zero), keeps the one `lea rdx; call` folding
    to `0x2E6`, and still confirms the call at `+7` targets
    `SetMessageHandler`.
  - `WardenClient::Process`: added the v0.9.2-1958706b (`v092a`) and
    v0.9.2-8ce11531 (`v092b`) prologue spellings (frame `0xa0`, critical
    section `lea` at `+0x1F`, timestamp store at `+0x4C`/`+0x4D`, unlock
    scan window `0x200`). `WardenGlobalsAdjacent` now accepts the timestamp
    before or after the critical section within `0x1000` (equal is refused),
    matching 8ce11531's `-0x308` order.
  - `AsyncFileReadWaitAll`: added the v0.9.2-1958706b spelling with the
    `cmp edi, r8d; jae` loop guard.
- All matching rules stay fail-closed and the total match count across
  spellings must still be one. The config/site contract is unchanged (site
  format version stays `1`). Plugin version bumped `0.1.0` -> `0.2.0` in
  `plugins/deep_trace/src/deep_trace_version.h`; docs updated.

### 0.1.0 — 2026-12-26

- Initial versioned release of the dual-architecture `deep_trace` passive
  execution tracer, bringing the 32-bit build (`deep_trace.dll` +
  `deep_trace.ini`, loaded by `loaders/x86`) and the 64-bit build
  (`deep_trace_64.dll` + `deep_trace_64.ini`, loaded by `loaders/x64`)
  together in one plugin with a shared version.
- Passive observation only: hooks `VirtualAlloc`/`VirtualFree`/
  `VirtualProtect`, `CreateThread`, `LoadLibraryA/W`, `GetProcAddress`,
  `recv`/`send`/`WSARecv`/`WSASend`/`WSAGetOverlappedResult`/`closesocket`,
  plus the message-handler table, Warden state, disconnect executable
  snapshot, freeze watchdog (`PeekMessageA` pump heartbeat, `LogFreezes`) and
  async file-read wait tracing (`LogAsyncReads`). No packets sent, no client
  memory written, no module code dumped, no payload bytes recorded.
- Same 20 `[deep_trace]` keys, defaults and clamps in both builds; the
  example ini files ship with `Enabled=0` and config/log names are derived
  from each DLL's own name (`deep_trace.ini` / `deep_trace.log` on x86,
  `deep_trace_64.ini` / `deep_trace_64.log` on x64) so both builds can share
  one folder.
- 32-bit build: monolithic tracer over the verified stock 3.3.5a addresses
  (`0x00C79CF4` netclient, `+0x534` netstate, `+0x53C` handler table, Warden
  globals `0xD31A44/48/4C/50/54`, async reads `0x004BA060`/`0x004BAE10`),
  whole-instruction E9 detour engine with chained-hook support, exported
  `ModuleInitialize()` and `DeepTraceDiagnoseNow()`.
- 64-bit build: modular tracer with no client address compiled in — all
  client sites (`SetMessageHandler`/connection, `Send2`, Warden `0x02E6`
  registration, `WardenClient::Process` Waystone/MSVC shapes and the
  `AsyncFileReadWait`/`All` prologue spellings) resolved by signature at load
  and checked structurally, each site failing closed to its own feature;
  `hook64` engine with RIP-relative relocation, terminal-stub support,
  chained-E9 validation and cross-DLL install mutex; exports
  `ModuleInitialize(HMODULE)` and `DeepTraceDiagnoseNow()`.
- Parity documented in `docs/plugins/deep_trace.md`: both builds share the
  config/log contract, hook set, freeze watchdog and async-read tracing; the
  64-bit build distinguishes itself with signature resolution, WowClient64
  support, the receiver-registration check and two Warden globals instead of
  the five-global block (remaining host fields reported unavailable).
- Shared plugin version `0.1.0` and config/site format version `1` in
  `src/deep_trace_version.h`, logged in the first line of both logs.
- Builds with MinGW-w64 (`make all`, or `make x86` / `make x64`) into
  `bin/x86/deep_trace.dll` + `bin/x86/deep_trace.ini` and
  `bin/x64/deep_trace_64.dll` + `bin/x64/deep_trace_64.ini`, statically
  linked and importing only system DLLs.
- Top-level `make all` builds both architectures; `make dist-x86` and
  `make dist-x64` stage the matching plugin files into `dist/<arch>/plugins/`;
  CI builds each architecture in its own job and uploads
  `wow-plugin-deep-trace-x86` and `wow-plugin-deep-trace-x64`.

## billy_fixes (x64 plugin)

### 0.5.0 — 2027-01-01

- The plugin log now goes to `Logs\Plugins\` under the client executable's
  folder by default, named `<stamp>_billy_fixes_64.log` with the shared
  session timestamp (the client's start time in local time,
  `YYYYMMDD_HHMMSS`), so the loader and every plugin of one client run share
  one prefix.
- `billy_fixes_64.ini` gains two optional logging keys in `[billy_fixes]`:
  `LogFolder=` moves the tree (relative to the client executable's folder, or
  absolute; default `Logs\Plugins`) and `DateTime=1|0` (default `1`) turns the
  timestamp prefix off. The log path is resolved through
  `src/common/log_paths.h` and the startup banner is followed by a
  `log file: ...` line.
- Plugin version bumped `0.4.1` -> `0.5.0` in
  `plugins/billy_fixes/src/billy_fixes_version.h` (MINOR: new optional config
  keys; site format version stays `1`); README and docs updated.

### 0.4.1 — 2026-12-31

- Fixed the `WowClient64` `EnvDetail`/unlock row: its 3-byte replacement
  `0F 28 C8` (`movaps xmm1,xmm0`) was written over the 4-byte `maxss`
  `F3 0F 5F C8`, leaving the original modrm byte `C8` behind as a stray
  opcode that corrupted the stack on the first `environmentDetail` callback
  and stopped the client booting. The replacement is now the 4-byte
  `0F 28 C8 90` (`movaps xmm1,xmm0; nop`), covering the whole span.
- Hardened the engine: `ResolveCandidate` now refuses any write whose
  replacement and expected spans differ in length (`the replacement and
  expected bytes differ in length`) instead of only refusing a longer
  replacement, so a mismatched row fails that fix closed at resolve time;
  `WriteSpec::replacement` is documented as same-length.
- Plugin version bumped `0.4.0` -> `0.4.1` in
  `plugins/billy_fixes/src/billy_fixes_version.h` (PATCH: fix with no
  contract change; site format stays `1`); docs updated.

### 0.4.0 — 2026-12-31

- Extended the write table for the `WowClient64` release family (all 53
  measured releases), with the 17 fixes / 24 logical writes unchanged and no
  engine or contract change (site format version stays `1`):
  - `ForceReaction`: added the full `CGReputationInfo::LeaveWorld` body as a
    second `Caller` anchor (the tail-jump wrapper remains for the Waystone
    images and the v0.9.2-8ce11531 build); both have their one `E8` caller
    inside `CGGameUI::LeaveWorld`.
  - `DeadChat`: added the `WowClient64` guard spelling in
    `Script_SendChatMessage` (query through r12/r14, branch byte wildcarded).
  - `MaxChars`: added three `cmp r8b,0x0A; cmovbe` register spellings
    (`40 80 FF ?? 44 0F 46 E8 4C`, `41 80 FD ?? 44 0F 46 E0 4D`,
    `40 80 FD ?? 44 0F 46 F0 44`; immediate wildcarded).
  - `CastBars`: added the `CGGameUI::ClearTarget` block with the extra
    global/bag-UI guards; its trailing `E8` at `+0x45` is verified with
    `call=StopNamePlateSpellbar`.
  - `Glue`: the folder guard is now an optional write (the `WowClient64`
    releases dropped `DeleteInterfaceFiles` and its literals), and two
    `WowClient64` signature-check spellings were added — the first-generation
    `memcmp` + `neg eax` (patched bytes wildcarded) and the recompiled bswap
    form that negates on the mismatch path only.
  - `EnvDetail`: added the `WowClient64` unlock under the optional unlock
    group (`movss`/`maxss` 0.5 floor becomes `movaps`; the 1.5 ceiling is
    already absent from those exes).
- Documented the `WowClient64` release matrix: `MpqNames`, `FarClip` and
  `GroundDist` are already carried by those exes (the signatures or expected
  bytes do not match, so the fixes refuse), and `NoTransparency` is absent
  there so that fix fails closed; the other twelve fixes resolve.
- Plugin version bumped `0.3.0` -> `0.4.0` in
  `plugins/billy_fixes/src/billy_fixes_version.h` (MINOR: new candidates and
  optional writes); docs updated.

### 0.3.0 — 2026-12-31

- Added the v0.9.3-e16c04a0 `ItemCache` timeout callee spelling as a fourth
  `callee=` locator alternative (`cmp eax, edi; js rel32; add eax, 0x7530;
  mov [rbx+0x7c], ebp; mov r14d, ebp`, pattern `88 ?? ?? ?? ?? 05 ?? ?? ??
  ?? 89 6B 7C 44 8B F5`) and widened the ItemCache window to `0x400` (the
  callee grew to `0x373` bytes and the timeout moved to offset `+0x2A9`).
- Bounded the `Callee` locator search by the callee's own function extent
  from the PE exception table (`.pdata`, data directory 3, chained fragments
  merged): `HostFunctionRanges` and `FunctionAt` in `billy_core`, behind an
  optional `Module::functions` table so synthetic hosts and absent tables keep
  the section bound; `billy_fixes.cpp` loads the table at startup. This keeps
  the `0x400` window from spilling into the neighbouring sibling callees,
  which carry the same timeout code back to back.
- The site table and engine grammar stay backwards compatible (site format
  version stays `1`). Plugin version bumped `0.2.0` -> `0.3.0` in
  `plugins/billy_fixes/src/billy_fixes_version.h`; docs updated.

### 0.2.0 — 2026-12-27

- Added the `WowClient64` v0.9.2 resolution fixes:
  - `callee=` checks now accept `|`-separated alternative locators and the
    ItemCache timeout locator uses all three measured spellings (Waystone/
    v0.9.1 `call rel32; add eax, imm32`, v0.9.2-1958706b `js rel32; add eax,
    imm32` and v0.9.2-8ce11531 `js rel32; lea eax,[rcx+imm32]`) with the
    window widened to `0x100`. A callee carries the locator when exactly one
    alternative matches it once.
  - `Caller` writes now handle an anchor signature that matches more than
    once (the v0.9.2-8ce11531 ForceReaction skeleton has an uncalled copy):
    exactly one anchor hit with exactly one `E8` caller is selected; zero
    called hits is absent, several called hits or callers is ambiguous.
- The site table and engine grammar stay backwards compatible (site format
  version stays `1`). Plugin version bumped `0.1.0` -> `0.2.0` in
  `plugins/billy_fixes/src/billy_fixes_version.h`; docs updated.

### 0.1.0 — 2026-12-26

- Initial versioned release of the 64-bit-only `billy_fixes` plugin
  (`billy_fixes_64.dll` + optional `billy_fixes_64.ini`), loosely based on
  Billy Hoyle's default patch selection in St0nys-AIO-WoW-EXE-Patcher (MIT,
  Copyright © 2026 St0ny) — seventeen independent fixes, 24 logical writes.
- Fixes: `ItemCache`, `MpqNames`, `LocalData`, `AreaTrigger`, `GhostAttack`,
  `Naked`, `ForceReaction`, `DeadChat`, `MaxChars`, `FarClip`, `Horizon`,
  `EnvDetail`, `GroundDist`, `BlueMoon`, `NoTransparency`, `Glue`,
  `CastBars` — each with its own `[Fixes]` key, all on by default.
- Every site located by signature over the host's `.text`/`.rdata`/`.data`
  sections at load; no client address or file offset is compiled in.
- Write kinds `Inline`, `Rip`, `Caller`, `Callee`; structural checks
  `call=`, `landing=`, `lea=`, `callee=`, `float=`; generation-specific
  optional writes; shared constants are never retargeted (branches are forced
  onto the single-use slot instead).
- Per-fix fail-closed resolution and all-or-nothing writes under
  `VirtualProtect` with read-back, rollback on failure and
  `FlushInstructionCache`; idempotent second pass.
- Config `billy_fixes_64.ini`: `[billy_fixes]` `Enabled`/`DryRun`, `[Fixes]`
  one boolean per fix; missing/malformed values fall back per key and log;
  unknown keys are named and ignored.
- Exports `ModuleInitialize(HMODULE)`, resolved and called by the x64
  `VCRUNTIME140_1.dll` loader; `DllMain` does not patch.
- Plugin version `0.1.0` and site format version `1` in
  `src/billy_fixes_version.h`, logged in the first line of
  `billy_fixes_64.log`.
- Builds with MinGW-w64 x86_64 (`make all`) into
  `bin/x64/billy_fixes_64.dll` and `bin/x64/billy_fixes_64.ini`, stripped,
  statically linked and importing only system DLLs.
- Top-level `make all` builds the plugin and `make dist-x64` stages
  `dist/x64/plugins/billy_fixes_64.dll` and `dist/x64/plugins/billy_fixes_64.ini`;
  CI builds it in the `build-mingw-x64-billy-fixes` job and uploads it as the
  `wow-plugin-billy-fixes-x64` artifact.

## mail_fix (x64 plugin)

### 0.2.0 — 2027-01-01

- The plugin log now goes to `Logs\Plugins\` under the client executable's
  folder by default, named `<stamp>_mail_fix_64.log` with the shared session
  timestamp (the client's start time in local time, `YYYYMMDD_HHMMSS`), so the
  loader and every plugin of one client run share one prefix.
- `mail_fix_64.ini` gains two optional logging keys: `LogFolder=` moves the
  tree (relative to the client executable's folder, or absolute; default
  `Logs\Plugins`) and `DateTime=1|0` (default `1`) turns the timestamp prefix
  off. The log path is resolved through `src/common/log_paths.h` and the
  startup banner is followed by a `log file: ...` line.
- Plugin version bumped `0.1.0` -> `0.2.0` in
  `plugins/mail_fix/src/mail_fix_version.h` (MINOR: new optional config keys;
  site format version stays `1`); README and docs updated.

### 0.1.0 — 2026-12-26

- Initial versioned release of the 64-bit-only `mail_fix` plugin
  (`mail_fix_64.dll` + optional `mail_fix_64.ini`), loosely based on patch
  #39 of St0nys-AIO-WoW-EXE-Patcher — removes the client's 60-second mailbox
  refresh throttle.
- Finds `Script_CheckInbox`'s `add eax, 0xEA60` by a 23-byte signature over
  the host `.text` section (immediate wildcarded so patched and unpatched
  clients both match); refuses zero or multiple hits.
- Verifies structure before writing: the two stores must name adjacent
  4-byte fields (`m_nextUpdateTime`, `m_commandPending`), an unambiguous
  in-flight guard must name `m_commandPending`, and the current immediate
  must be `0xEA60` or already equal to the configured `CooldownMs`.
- Rewrites only the 4-byte immediate with `VirtualProtect`, read-back
  verification, protection restore and `FlushInstructionCache`; idempotent
  and fails closed on any unrecognised state.
- Config `mail_fix_64.ini` (`[mail_fix]`): `Enabled` (default `1`),
  `DryRun` (default `0`), `CooldownMs` (default `1000`, range `1..600000`;
  `1` is exact parity with the stock file patch). Missing/malformed values
  fall back per key and log why.
- Removes the throttle only; it does not poll, and the in-flight guard
  remains, so continuous refresh while the mailbox stays open needs a caller.
- Exports `ModuleInitialize(HMODULE)`, resolved and called by the x64
  `VCRUNTIME140_1.dll` loader; `DllMain` does not patch.
- Plugin version `0.1.0` and site format version `1` in
  `src/mail_fix_version.h`, logged in the first line of `mail_fix_64.log`.
- Builds with MinGW-w64 x86_64 (`make all`) into
  `bin/x64/mail_fix_64.dll` and `bin/x64/mail_fix_64.ini`, stripped,
  statically linked and importing only system DLLs.
- Top-level `make all` builds the plugin and `make dist-x64` stages
  `dist/x64/plugins/mail_fix_64.dll` and `dist/x64/plugins/mail_fix_64.ini`;
  CI builds it in the `build-mingw-x64-mail-fix` job and uploads it as the
  `wow-plugin-mail-fix-x64` artifact.

## global_wtf (x64 plugin)

### 0.2.0 — 2027-01-01

- The plugin log now goes to `Logs\Plugins\` under the client executable's
  folder by default, named `<stamp>_global_wtf_64.log` with the shared session
  timestamp (the client's start time in local time, `YYYYMMDD_HHMMSS`), so the
  loader and every plugin of one client run share one prefix.
- New optional `global_wtf_64.ini` beside the DLL (also staged by `make
  dist-x64`): `[global_wtf]` `LogFolder=` moves the tree (relative to the
  client executable's folder, or absolute; default `Logs\Plugins`) and
  `DateTime=1|0` (default `1`) turns the timestamp prefix off. The plugin now
  derives its ini name from its own module file name (`src/common/plugin_names.h`)
  and resolves the log path through `src/common/log_paths.h`; the startup
  banner is followed by a `log file: ...` line.
- Plugin version bumped `0.1.0` -> `0.2.0` in
  `plugins/global_wtf/src/global_wtf_version.h` (MINOR: new optional config
  keys; site format version stays `1`); README and docs updated.

### 0.1.0 — 2026-12-26

- Initial versioned release of the 64-bit-only `global_wtf` plugin
  (`global_wtf_64.dll`), loosely based on the `globalsv` patch in
  St0nys-AIO-WoW-EXE-Patcher (32-bit version originally created by
  FrostAtom) — the plugin DLL only (no 32-bit build).
- Makes every account share `WTF\Account\global` for addon `SavedVariables`
  by detouring the client's `SStrCopy` call that copies the account name into
  the addon-path global buffer, rewriting the source to the literal `"global"`
  and the length limit to `0x7F`.
- Finds the site by signature scan over the host `.text` section for both
  client families (Waystone and `WowClient64`), accepting MSVC and GAS `mov`
  encodings; refuses unless the match is unique, the source register matches,
  the destination is a zero-initialised global (no file backing) and the
  detour can be placed.
- Installs a 5-byte `E9 rel32` detour to a near thunk (`jmp qword ptr
  [rip+0]`, allocated within ±2 GiB for `HIGH_ENTROPY_VA` hosts); the stub
  preserves `rsp` alignment (`jmp`-not-`call` entry) and writes only
  caller-saved `rdx`/`r8d`.
- Reports the buffer's reader count (11 on Waystone, 16 on `WowClient64`) as
  a warning, not a refusal.
- Exports `ModuleInitialize(HMODULE)`, resolved and called by the x64
  `VCRUNTIME140_1.dll` loader; idempotent on a second call; `DllMain` does
  not patch.
- Plugin version `0.1.0` and site format version `1` in
  `src/global_wtf_version.h`, logged in the first line of `global_wtf_64.log`.
- Builds with MinGW-w64 x86_64 (`make all`) into
  `bin/x64/global_wtf_64.dll`, stripped, statically linked and importing only
  system DLLs.
- Top-level `make all` builds the plugin and `make dist-x64` stages
  `dist/x64/plugins/global_wtf_64.dll`; CI builds it in the
  `build-mingw-x64-global-wtf` job and uploads it as the
  `wow-plugin-global-wtf-x64` artifact.

## x64 loader

### 0.3.0 — 2027-01-01

- `plugins_64.ini` now ships with the `awesome_wotlk` entry commented out as
  optional (`; awesome_wotlk = plugins\awesome_wotlk_64.dll`). The port is
  obsolete against the released `WowClient64` executables, which ship
  equivalent fixes themselves, so loading it by default was wrong there. The
  DLL and its `awesome_wotlk_64.ini` are still staged under `plugins\` by
  `make dist-x64`; uncomment the line to load them (for example on the other
  64-bit client target). The manifest format (`1`) and loader behaviour are
  unchanged; an existing manifest that lists `awesome_wotlk` keeps loading it.
- Loader version bumped `0.2.0` -> `0.3.0` in
  `loaders/x64/src/common/loader_version.h` (MINOR: backwards-compatible
  shipped-config behaviour change); README and docs updated.

### 0.2.0 — 2027-01-01

- The loader log now goes to `Logs\Plugins\` under the client executable's
  folder by default, with the shared session timestamp prefixed to the name
  (`<stamp>_dll_loader_64.log`, the client's start time in local time,
  `YYYYMMDD_HHMMSS`). The stamp is computed independently by every component
  from the process creation time, so the loader and every plugin of one
  client run share one prefix and two sessions never share a file.
- New `[log]` section in `plugins_64.ini`: `LogFolder=` moves the tree
  (relative to the client executable's folder, or absolute; default
  `Logs\Plugins`) and `DateTime=1|0` (default `1`) turns the timestamp prefix
  off. With no manifest at all the defaults stand.
- The log path is resolved before the first log line (after manifest
  selection, so the manifest's `[log]` section is honoured) and the folder is
  created on demand; the startup banner is now followed by a `log file: ...`
  line. `src/common/log_paths.h` holds the shared rule (identical copy in
  every component). `src/common/log.h` comment updated.
- Loader version bumped `0.1.0` -> `0.2.0` in
  `loaders/x64/src/common/loader_version.h` (MINOR: new optional manifest
  key/section, no breaking change; `LOADER_MANIFEST_VERSION` stays `1`);
  README, docs and the shipped `plugins_64.ini` updated.

### 0.1.0 — 2026-12-26

- Initial versioned release of the 64-bit `VCRUNTIME140_1.dll` proxy loader,
  adapting the sideload (`plugins.ini`-style DLL loading) approach to the
  64-bit Waystone and `WowClient64` clients — the proxy loader only.
- Proxies the real module's three exports (`__CxxFrameHandler4`,
  `__NLG_Dispatch2`, `__NLG_Return2`) to `System32\VCRUNTIME140_1.dll`,
  resolved by full path and loaded lazily outside the loader lock.
- Loads plugins from `plugins_64.ini` / `plugins_64.txt` on a worker thread
  outside the loader lock, strictly in manifest order; accepts INI
  (`[plugins]`, `label = path`, comments, quotes, BOM, `dll:EntryPoint`) and
  the older one-plugin-per-line txt format, decided by content, with legacy
  `plugins.ini` / `plugins.txt` fallback when neither `_64` manifest yields an
  entry.
- Refuses any plugin whose PE machine field is not x86-64 before
  `LoadLibraryA`; assumes `.dll` for extensionless paths; resolves relative
  paths against the client executable's folder and pins CWD/DLL search there.
- Auto-detects exported initializers (`ModuleInitialize`, `InitMod`,
  `Initialize`, `Init`, `InitPlugin`, `InitializePlugin`, `InitModule`,
  `OnModuleLoad`, `Start`, `Entry`, `Main`) or calls an explicit entry point,
  passing the plugin's module handle; DllMain-only plugins stay loaded.
- Logs the version banner, host directory, forwarding target (`N/3 exports
  resolved`), manifest entries, refusals, load errors and initializer calls to
  `dll_loader_64.log` (appended per line, also mirrored to
  `OutputDebugStringA`).
- Loader version 0.1.0 and manifest format version 1 in
  `src/common/loader_version.h`, logged in the startup banner;
  `CHANGELOG.md` records versions.
- Builds with MinGW-w64 x86_64 (`make all`) into `bin/VCRUNTIME140_1.dll`
  and `bin/plugins_64.ini`, stripped and statically linked against the MinGW
  runtime, exporting exactly the three undecorated names with no self-import.
- Top-level `make dist-x64` stages a drop-in `dist/x64/` overlay; CI builds
  the loader and uploads `dist/x64/VCRUNTIME140_1.dll` and
  `dist/x64/plugins_64.ini` as the `wow-dll-loader-mingw-x64` artifact.
- `plugins_64.ini` uses the `_64` folder-sharing convention with the x86
  `version.dll` loader so both proxies can share one client folder, and ships
  listing the first-party 64-bit plugins (`global_wtf`, `mail_fix`,
  `billy_fixes`, `deep_trace`, `crash_log`, `wow_sqlite`, `awesome_wotlk`)
  under `plugins\`.

## x86 loader

### 0.3.0 — 2027-01-01

- `plugins.ini` now lists the third-party `awesome_wotlk` plugin in
  `[plugins]` load order, last after the first-party plugins:
  `awesome_wotlk = AwesomeWotlkLib.dll:none`. The path has no `plugins\`
  prefix, so the loader resolves `AwesomeWotlkLib.dll` in the game folder
  next to `Wow.exe`; `:none` because the library installs its hooks from
  `DllMain` and exports no initializer. Copy `AwesomeWotlkLib.dll` from the
  awesome_wotlk release next to `Wow.exe` and do not run its
  `AwesomeWotlkPatch.exe` — this loader replaces it. Remove the line if the
  DLL is not installed, or the loader reports the missing file on every
  start. `wow_optimize` remains a commented-out example in the same file.
- Loader version bumped `0.2.1` -> `0.3.0` in
  `loaders/x86/src/common/loader_version.h` (MINOR: backwards-compatible
  shipped-config behaviour change); README and docs updated.

### 0.2.1 — 2027-01-01

- The exported plugin initializer is now called as
  `void (__cdecl *)(HMODULE)` with the plugin's own module handle, so a plugin
  that exports `ModuleInitialize(HMODULE)` can locate its `.ini` beside its
  DLL from the handle. Previously the call passed no arguments, so such a
  plugin received a garbage handle, missed its ini and ran on compiled
  defaults. A no-argument `ModuleInitialize()` ignores the extra cdecl stack
  slot and is unaffected, so existing plugins keep working. The loader log
  line, discovery list and manifest format (`1`) are unchanged.
- Loader version bumped `0.2.0` -> `0.2.1` in
  `loaders/x86/src/common/loader_version.h` (PATCH: fix with no contract
  change); README and docs updated.

### 0.2.0 — 2027-01-01

- The loader log now goes to `Logs\Plugins\` under the client executable's
  folder by default, with the shared session timestamp prefixed to the name
  (`<stamp>_dll_loader.log`, the client's start time in local time,
  `YYYYMMDD_HHMMSS`). The stamp is computed independently by every component
  from the process creation time, so the loader and every plugin of one
  client run share one prefix and two sessions never share a file.
- New `[log]` section in `plugins.ini`: `LogFolder=` moves the tree
  (relative to the game folder, or absolute; default `Logs\Plugins`) and
  `DateTime=1|0` (default `1`) turns the timestamp prefix off. With no
  manifest the defaults stand.
- The log path is resolved before the first log line and the folder is
  created on demand; the startup banner is now followed by a
  `log file: ...` line. The logger still truncates the file it is given, so
  with `DateTime=0` the plain `dll_loader.log` is replaced on every launch.
  `src/common/log_paths.h` holds the shared rule (identical copy in every
  component).
- Loader version bumped `0.1.0` -> `0.2.0` in
  `loaders/x86/src/common/loader_version.h` (MINOR: new optional `[log]` keys,
  no breaking change; `LOADER_MANIFEST_VERSION` stays `1`); README, docs and
  the shipped `plugins.ini` updated.

### 0.1.0 — 2026-12-24

- Initial versioned release of the `version.dll` proxy loader.
- Proxies the 17 system `version.dll` exports to the real
  `SysWOW64\version.dll` / `System32\version.dll` and resolves them lazily if
  the system DLL could not be loaded at attach time.
- Loads plugins from `plugins.ini` on a worker thread outside the loader
  lock, strictly in manifest order.
- `plugins.ini` (manifest format 1): INI-only, `key = value` entries in the
  `[plugins]` section; supports `#`, `;` and `//` comments, inline comments,
  quoted values, relative/absolute paths and `dll:EntryPoint`. The shipped
  manifest lists the first-party 32-bit plugins (`deep_trace`, `crash_log`,
  `wow_sqlite`) under `plugins\`.
- Auto-detects exported initializers (`ModuleInitialize`, `InitMod`,
  `Initialize`, `Init`, `InitPlugin`, `InitializePlugin`, `InitModule`,
  `OnModuleLoad`, `Start`, `Entry`, `Main`) or calls an explicit entry
  point; `:none` skips initialization for DllMain-only plugins.
- Minimal thread-safe `dll_loader.log` writer with Win32 error formatting.
- Builds with MinGW-w64 i686 (`make all`) into `bin/version.dll` and
  `bin/plugins.ini`.
