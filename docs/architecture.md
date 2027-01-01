# Repository architecture

This repository hosts loaders and plugins for the World of Warcraft 3.3.5a
client (build 12340).

## Layout

```text
wow335a_extensions/
├── docs/
│   ├── architecture.md      # this file
│   ├── loaders/x86.md       # x86 loader implementation reference
│   ├── loaders/x64.md       # x64 loader implementation reference
│   ├── plugins/global_wtf.md # global_wtf plugin implementation reference
│   ├── plugins/mail_fix.md  # mail_fix plugin implementation reference
│   ├── plugins/billy_fixes.md # billy_fixes plugin implementation reference
│   ├── plugins/deep_trace.md # deep_trace plugin implementation reference (x86 + x64)
│   ├── plugins/crash_log.md  # crash_log plugin implementation reference (x86 + x64)
│   ├── plugins/wow_sqlite.md # wow_sqlite plugin implementation reference (x86 + x64)
│   └── plugins/awesome_wotlk.md # awesome_wotlk plugin implementation reference (x64, under development)
├── loaders/
│   ├── x86/                 # 32-bit client loader (version.dll proxy + plugin manifest)
│   └── x64/                 # 64-bit client loader (VCRUNTIME140_1.dll proxy + plugin manifest)
├── plugins/
│   ├── global_wtf/          # 64-bit-only plugin: shared WTF\Account\global SavedVariables
│   ├── mail_fix/            # 64-bit-only plugin: removes the mailbox refresh throttle
│   ├── billy_fixes/         # 64-bit-only plugin: Billy Hoyle's default patch set
│   ├── deep_trace/          # dual-arch plugin: passive execution tracer (x86 + x64)
│   ├── crash_log/           # dual-arch plugin: passive crash logger + file-access tracer (x86 + x64)
│   ├── wow_sqlite/          # dual-arch plugin: SQLite bridge for addons + LibSQLite-1.0 (x86 + x64)
│   └── awesome_wotlk/       # 64-bit-only plugin: AwesomeWotLK port (under development, upstream v38)
├── examples/
│   └── README.md            # links to example addons built on these plugins
├── Makefile                 # top-level build + dist/ staging
├── .github/workflows/       # CI
├── CHANGELOG.md             # component versions and changes
├── CREDITS.md               # attribution
├── LICENSE                  # WTFPL+
└── README.md
```

## Conventions

### Bitness matches the client

The original 3.3.5a client (build 12340) is a 32-bit process, so its
loader and plugins are x86 even on a 64-bit OS. Each architecture has its
own directory under `loaders/` and its own build outputs (`bin/` inside
that directory). Artifacts for different architectures are never mixed.

The 64-bit loader lives under `loaders/x64/` and targets 64-bit client
builds (Waystone, `WowClient64`) with its own source-level definitions
(pointer size, calling convention, PE machine, export decoration and
sideload proxy name — `VCRUNTIME140_1.dll` rather than `version.dll`). The
two proxies can share one client folder because Windows skips a
wrong-architecture DLL in the application directory. The public targets for
the 64-bit clients are the `WowClient64` releases at
[`suprepupre/64-Releases`](https://github.com/suprepupre/64-Releases) and
the decompilation reference at
[`satypardus/wowdecomp`](https://github.com/satypardus/wowdecomp).

### Loaders

Each loader directory is self-contained: its own `Makefile`, sources
under `src/`, example manifests and a `README.md`. Building is:

```sh
cd loaders/<arch>
make all
```

Outputs go to `loaders/<arch>/bin/`; binaries, manifest copies, the
staged `dist/` tree and logs are git-ignored and produced by the build or
CI. `make dist` at the repository root stages the deployment overlay (see
[Deployment](#deployment)).

A loader build produces only the proxy DLL and its manifest — for x86:

- `bin/version.dll` — the proxy DLL, loaded by the game process at start;
  forwards the system `version.dll` exports and loads plugins in manifest
  order.
- `bin/plugins.ini` — copy of the example plugin manifest.

and for x64:

- `bin/VCRUNTIME140_1.dll` — the proxy DLL, loaded by 64-bit clients at
  start; forwards the real module's three exports and loads plugins in
  manifest order, refusing non-x86-64 plugin PE headers.
- `bin/plugins_64.ini` — copy of the example x64 plugin manifest.

Source layout (both architectures):

- `src/proxy/` — proxy entry point, export forwarding, plugin loading thread.
- `src/common/` — loader version header, manifest parser and/or logger.

### Plugins

Plugins are loaded by a loader and must only depend on the loader's
documented contract (manifest entry point, exported initializer name,
game-side interfaces). Game-specific signatures and hooks belong in the
plugin, behind its own verification gates, and are documented in
`docs/plugins/<name>.md`.

Plugin build outputs follow the same rule as loaders: one architecture
per `bin/` directory. The convention for a plugin under
`plugins/<name>/` is:

```text
plugins/<name>/
├── Makefile        # builds bin/<arch>/ — e.g. bin/x64/<name>_64.dll
├── README.md
└── src/            # plugin sources, version header, vendored common helpers
```

A plugin may also emit `<name>.ini` (its own settings; the plugin locates
it next to its DLL) into the same `bin/<arch>/` directory.

A plugin that supports both architectures keeps one shared version header and
per-architecture source trees (`src/x86/` and `src/x64/`), builds `bin/x86/`
and `bin/x64/`, and exposes `all`, `x86` and `x64` Makefile targets so
architecture-specific builds (and CI jobs) only need the matching toolchain.
The 64-bit DLL, ini and log folder carry a `_64` suffix so both architectures
can share one game folder.

Current plugins:

- `plugins/global_wtf/` — **64-bit only** (`bin/x64/global_wtf_64.dll`).
  Detours the client's account-name copy so every account shares
  `WTF\Account\global` for addon `SavedVariables`; loaded by `loaders/x64`
  via `plugins_64.ini`. Reference:
  [`plugins/global_wtf.md`](plugins/global_wtf.md).
- `plugins/mail_fix/` — **64-bit only** (`bin/x64/mail_fix_64.dll` plus
  optional `mail_fix_64.ini`). Rewrites the mailbox refresh cooldown
  immediate so `CheckInbox()` is no longer throttled to once per minute;
  loaded by `loaders/x64` via `plugins_64.ini`. Reference:
  [`plugins/mail_fix.md`](plugins/mail_fix.md).
- `plugins/billy_fixes/` — **64-bit only** (`bin/x64/billy_fixes_64.dll`
  plus optional `billy_fixes_64.ini`). Seventeen independent signature-located
  byte-write fixes, each with its own `[Fixes]` switch; loaded by `loaders/x64`
  via `plugins_64.ini`. Reference:
  [`plugins/billy_fixes.md`](plugins/billy_fixes.md).
- `plugins/deep_trace/` — **both architectures**: `bin/x86/deep_trace.dll` +
  `deep_trace.ini` loaded by `loaders/x86` via `plugins.ini`, and
  `bin/x64/deep_trace_64.dll` + `deep_trace_64.ini` loaded by `loaders/x64`
  via `plugins_64.ini`. Passive execution tracer (allocation, thread, module,
  socket, handler-table, Warden-state, disconnect snapshot, freeze watchdog and
  async-read tracing); the x86 build uses the verified stock 3.3.5a addresses
  and the x64 build resolves its sites by signature. Reference:
  [`plugins/deep_trace.md`](plugins/deep_trace.md).
- `plugins/crash_log/` — **both architectures**: `bin/x86/crash_log.dll` +
  `crash_log.ini` loaded by `loaders/x86` via `plugins.ini`, and
  `bin/x64/crash_log_64.dll` + `crash_log_64.ini` loaded by `loaders/x64`
  via `plugins_64.ini`. Passive crash logger and file-access tracer (vectored
  first-chance handler, unhandled-exception filter with chaining,
  `ExitProcess`/`TerminateProcess`/`SetUnhandledExceptionFilter` hooks, text
  crash report, System32 `dbghelp.dll` minidump, session log, MPQ/on-disk
  open flight rings, WDBC header accumulator and optional capped DBC read
  trace); the x86 build uses the verified stock 3.3.5a addresses and the x64
  build resolves its sites by signature. Reference:
  [`plugins/crash_log.md`](plugins/crash_log.md).
- `plugins/wow_sqlite/` — **both architectures**: `bin/x86/wow_sqlite.dll` +
  `wow_sqlite.ini` + `LibSQLite-1.0.lua` loaded by `loaders/x86` via
  `plugins.ini`, and `bin/x64/wow_sqlite_64.dll` + `wow_sqlite_64.ini` +
  `LibSQLite-1.0.lua` loaded by `loaders/x64` via `plugins_64.ini`. SQLite
  3.54.1 bridge that publishes the single `WOWSQLITE_NATIVE` Lua global
  (ABI 1, 31 opcodes) through a pass-through `PeekMessageA` IAT hook, plus the
  pure Lua `LibSQLite-1.0` addon library; the x86 build uses the verified
  stock 3.3.5a Lua addresses checked at run time and the x64 build resolves
  its sites (and widens the client's Lua function-pointer validator) by
  signature and structure; an unknown client build is refused, leaving the
  library on its SavedVariables fallback. Reference:
  [`plugins/wow_sqlite.md`](plugins/wow_sqlite.md).
- `plugins/awesome_wotlk/` — **64-bit only** (`bin/x64/awesome_wotlk_64.dll`
  + `awesome_wotlk_64.ini` + `libSkiaSharp.dll` + `addons/AwesomeCVar`,
  `addons/Flash`), **under development** (`0.38.2-dev`, based on upstream
  AwesomeWotLK v38). Lua API,
  nameplate, camera/capture, voice/TTS and MSDF font extensions ported to the
  64-bit clients: a Lua bridge over the client's `Register` path, an x64
  detour/trampoline hook layer, signature- and structure-verified client
  bindings, the `C_NamePlate`/nameplate subsystem, the MSDF pipeline with
  vendored FreeType 2.14.3 and `libSkiaSharp.dll`, and the upstream GPLv3
  addons. Loaded by `loaders/x64` via `plugins_64.ini` (`libSkiaSharp.dll`
  sits beside the client executable). Reference:
  [`plugins/awesome_wotlk.md`](plugins/awesome_wotlk.md).

Plugin versions live in each plugin's `src/<name>_version.h`, are printed in
the first line of the plugin's own log (`global_wtf_64.log` /
`mail_fix_64.log` / `billy_fixes_64.log` / `deep_trace.log` /
`deep_trace_64.log` / `crash_logs\session_*.log` /
`crash_logs_64\session_*.log` / `wow_sqlite.log` / `wow_sqlite_64.log` /
`awesome_wotlk_64.log`) and recorded in `CHANGELOG.md`.

Every loader and plugin writes its log under `Logs\Plugins\` beside the
client executable by default, prefixed with a shared session stamp
(`<stamp>_<log name>`, the client process creation time in local time,
`YYYYMMDD_HHMMSS`, so one run shares one prefix and two sessions never share
a file). Each component carries an identical copy of the rule as
`src/common/log_paths.h` (namespace `wslogpath`) so its directory stays
self-contained; the x64 loader's `[log]` section and each plugin's ini take
`LogFolder=` (relative to the executable's folder, or absolute; default
`Logs\Plugins`) and `DateTime=1|0` (`0` writes the plain file name).

### Deployment

Deployment is a two-step flow: build each component into its own `bin/`,
then stage a **drop-in overlay** that mirrors the game folder.

```sh
make dist          # stages dist/<arch>/ for every supported arch
make dist-x86      # stages dist/x86/ only
make dist-x64      # stages dist/x64/ only
```

`dist/x86/` is the overlay for the 3.3.5a x86 client:

```text
dist/x86/
├── version.dll      # loader proxy — must sit next to Wow.exe
├── plugins.ini      # loader manifest — one entry per installed plugin
└── plugins/         # first-party plugin DLLs (+ each plugin's own .ini)
```

`dist/x64/` is the overlay for the 64-bit clients:

```text
dist/x64/
├── VCRUNTIME140_1.dll  # loader proxy — must sit next to the 64-bit client exe
├── plugins_64.ini      # x64 loader manifest — one entry per installed 64-bit plugin
├── libSkiaSharp.dll    # awesome_wotlk MSDF runtime dependency — beside the client exe
├── Interface/AddOns/   # addons shipped with awesome_wotlk (AwesomeCVar, Flash)
└── plugins/            # first-party 64-bit plugin DLLs (+ each plugin's own .ini)
```

Deploying means copying the contents of `dist/x86/` over the game folder
(overwriting `version.dll` / `plugins.ini`), or letting a release zip do
the same. First-party plugins live under `plugins/` and are referenced in
`plugins.ini` with relative paths such as
`my_plugin = plugins\my_plugin.dll` (the 32-bit tracer and crash logger are
`deep_trace = plugins\deep_trace.dll` and
`crash_log = plugins\crash_log.dll` and
`wow_sqlite = plugins\wow_sqlite.dll`). The 32-bit manifest also carries
the third-party `awesome_wotlk = AwesomeWotlkLib.dll:none` entry, a
root-folder path because `AwesomeWotlkLib.dll` is copied next to
`Wow.exe`, not under `plugins/`. x64 first-party plugins go under
`plugins/` as well and are referenced in `plugins_64.ini` with relative
paths such as `global_wtf = plugins\global_wtf_64.dll`,
`mail_fix = plugins\mail_fix_64.dll`,
`billy_fixes = plugins\billy_fixes_64.dll`,
`deep_trace = plugins\deep_trace_64.dll` or
`crash_log = plugins\crash_log_64.dll` or
`wow_sqlite = plugins\wow_sqlite_64.dll`; the `awesome_wotlk =
plugins\awesome_wotlk_64.dll` entry is shipped commented out as optional
(its DLL and ini are still staged). The x64 loader uses
`SetCurrentDirectoryA`/`SetDllDirectoryA` to the game folder rather than
`LOAD_WITH_ALTERED_SEARCH_PATH`. A folder shared by the 32-bit and 64-bit
clients holds both proxies and both manifests; Windows maps only the proxy
whose PE machine matches the running process.

Rules that keep this simple:

- **Architecture folders live in the repository, CI and release zips —
  never inside the game folder.** The game resolves its proxy
  (`version.dll` for 32-bit `Wow.exe`, `VCRUNTIME140_1.dll` for 64-bit
  clients) from the executable's own directory; there is exactly one
  architecture per process, so the overlay is flat at the top level. The
  `dist/<arch>/` level exists so x86 and x64 artifacts are never mixed by
  accident.
- **Only the loader proxy sits in the game root.** Plugin DLLs go in
  `plugins/` (or a path listed in `plugins.ini`). The one exception is
  `awesome_wotlk`'s import-time dependency `libSkiaSharp.dll`, which the
  loader resolves from the game folder root (its DLL search path is the game
  folder, not `plugins/`), and the addons staged under
  `Interface/AddOns/`. Third-party sideloads such as wow_optimize are not
  staged by `make dist`; users copy them wherever those projects expect, and
  their entries in `plugins.ini` point at them.
- **`plugins.ini` / `plugins_64.ini` are per-install configuration.** The
  staged copy lists every first-party plugin built for that architecture under
  `plugins\`, so a default install deploys the matching DLLs and helper files
  together; users edit the list to remove plugins they do not want or to add
  their own. Auto-generated manifests are out of scope for now.
- **`dist/`, `bin/` and logs are git-ignored.** They are build/staging
  output, never committed. At run time the logs land in the game folder's
  `Logs\Plugins\` (per session with `DateTime=1`), not in the repository.
- **Logging goes through each component's `src/common/log_paths.h`.** Relative
  `LogFolder` values resolve against the client executable's folder, the
  default is `Logs\Plugins`, and the session stamp comes from the process
  creation time so the loader and every plugin agree on it without talking to
  each other.
- Release zips, when cut, are named
  `wow335a_extensions-<arch>-<loader-version>.zip` and contain the
  `dist/<arch>/` tree at the archive root (so extracting into the game
  folder deploys it).
- **Versions are per component.** The x86 loader version lives in
  `loaders/x86/src/common/loader_version.h`, the x64 loader version in
  `loaders/x64/src/common/loader_version.h`, and each plugin's version in
  its `src/<name>_version.h` (e.g.
  `plugins/global_wtf/src/global_wtf_version.h`,
  `plugins/mail_fix/src/mail_fix_version.h`,
  `plugins/billy_fixes/src/billy_fixes_version.h`,
  `plugins/deep_trace/src/deep_trace_version.h` and
  `plugins/crash_log/src/crash_log_version.h` and
  `plugins/wow_sqlite/src/wow_sqlite_version.h`, shared by both architectures
  of their plugin, and `plugins/awesome_wotlk/src/awesome_wotlk_version.h`,
  whose minor number tracks the upstream AwesomeWotLK mod version and whose
  `-dev` suffix marks it as still under development); each is logged in the
  first line of its own log
  (`dll_loader.log` / `dll_loader_64.log` / `global_wtf_64.log` /
  `mail_fix_64.log` / `billy_fixes_64.log` / `deep_trace.log` /
  `deep_trace_64.log` / `crash_logs\session_*.log` /
  `crash_logs_64\session_*.log` / `wow_sqlite.log` / `wow_sqlite_64.log`),
  all under `Logs\Plugins\` with the shared session stamp by default, and
  recorded in `CHANGELOG.md`.

### Examples

`examples/` points to complete addons built on the plugins in this repository;
the addon code lives in its own repository. The first is
[TradeSkillMaster_335_sqlite](https://github.com/KarazhanSucks/TradeSkillMaster_335_sqlite),
the TradeSkillMaster 2.8.3 "Revived" suite for 3.3.5a storing its AuctionDB
scan history and module tables in SQLite through `plugins/wow_sqlite` (both
architectures). Example addons keep their own upstream licenses and are not
covered by the repository's WTFPL+; they are not part of `make all` /
`make dist` and carry no plugin version header. See
[`examples/README.md`](../examples/README.md).

### Documentation

Every loader has an implementation reference under `docs/loaders/` and every
plugin under `docs/plugins/` that describes the source map, behavior, file
formats, build flags and known limitations. Per-component `README.md` files
are quick starts and link to the reference.

## Licensing and credits

Repository code and documentation are released under the WTFPL+ (Do What
The Fuck You Want To Public License Plus, Version 1 — see
[`LICENSE`](../LICENSE)). Credits for third-party inspiration are in
[`CREDITS.md`](../CREDITS.md).
