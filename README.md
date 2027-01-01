# wow335a_extensions

Source for loaders and plugins for the World of Warcraft 3.3.5a client
(32-bit x86, and x64 where applicable).

## 64-bit client targets

The 64-bit clients are referenced from their public projects:

- [`suprepupre/64-Releases`](https://github.com/suprepupre/64-Releases) — the
  `WowClient64` release builds and update packages (`WowClient64.exe`).
- [`satypardus/wowdecomp`](https://github.com/satypardus/wowdecomp) — the
  64-bit client decompilation reference.

> **Note:** the 64-bit `awesome_wotlk` port (`awesome_wotlk_64.dll`,
> `0.38.2-dev`) is **obsolete for the released `WowClient64` executables**
> from `suprepupre/64-Releases` — do not load it on those builds. It remains
> in the x64 overlay for the other 64-bit client target only.

## Repository layout

```text
docs/
  architecture.md        # repo-wide layout, conventions, design rules
  loaders/x86.md         # full implementation documentation for the x86 loader
  loaders/x64.md         # full implementation documentation for the x64 loader
  plugins/global_wtf.md  # full implementation documentation for the global_wtf plugin
  plugins/mail_fix.md    # full implementation documentation for the mail_fix plugin
  plugins/billy_fixes.md # full implementation documentation for the billy_fixes plugin
  plugins/deep_trace.md  # full implementation documentation for the deep_trace plugin
  plugins/crash_log.md   # full implementation documentation for the crash_log plugin
  plugins/wow_sqlite.md  # full implementation documentation for the wow_sqlite plugin
  plugins/awesome_wotlk.md # full implementation documentation for the awesome_wotlk plugin
loaders/
  x86/                   # 32-bit client: version.dll proxy loader + plugin manifest
  x64/                   # 64-bit client: VCRUNTIME140_1.dll proxy loader + plugin manifest
plugins/
  global_wtf/            # x64 plugin: share WTF\Account\global SavedVariables across accounts
  mail_fix/              # x64 plugin: remove the 60-second mailbox refresh throttle
  billy_fixes/           # x64 plugin: Billy Hoyle's default patch set in memory
  deep_trace/            # dual-arch plugin: passive execution tracer (32-bit + 64-bit)
  crash_log/             # dual-arch plugin: passive crash logger + file-access tracer (32-bit + 64-bit)
  wow_sqlite/            # dual-arch plugin: SQLite bridge for addons + LibSQLite-1.0 (32-bit + 64-bit)
  awesome_wotlk/         # x64-only plugin: AwesomeWotLK 64-bit port (under development)
examples/
  README.md              # links to example addons built on these plugins
```

## Loaders

| Path | Target | Artifacts | Build |
|---|---|---|---|
| [`loaders/x86`](loaders/x86/README.md) | 3.3.5a x86 (build 12340) | `version.dll`, `plugins.ini` | MinGW-w64 i686 + `make` |
| [`loaders/x64`](loaders/x64/README.md) | 3.3.5a x64 (64-bit clients: Waystone, WowClient64) | `VCRUNTIME140_1.dll`, `plugins_64.ini` | MinGW-w64 x86_64 + `make` |

Build a loader locally:

```sh
cd loaders/x86
make all
cd ../x64
make all
```

or via CI (`.github/workflows/build.yml`, Linux MinGW and uploads artifacts).

## Plugins

| Path | Target | Artifacts | Build |
|---|---|---|---|
| [`plugins/global_wtf`](plugins/global_wtf/README.md) | 3.3.5a x64 (Waystone, WowClient64) — **64-bit only** | `global_wtf_64.dll` | MinGW-w64 x86_64 + `make` |
| [`plugins/mail_fix`](plugins/mail_fix/README.md) | 3.3.5a x64 (Waystone, WowClient64) — **64-bit only** | `mail_fix_64.dll`, `mail_fix_64.ini` | MinGW-w64 x86_64 + `make` |
| [`plugins/billy_fixes`](plugins/billy_fixes/README.md) | 3.3.5a x64 (Waystone) — **64-bit only** | `billy_fixes_64.dll`, `billy_fixes_64.ini` | MinGW-w64 x86_64 + `make` |
| [`plugins/deep_trace`](plugins/deep_trace/README.md) | 3.3.5a x86 (stock) and x64 (Waystone, WowClient64) — **both architectures** | `deep_trace.dll` + `deep_trace.ini` (x86); `deep_trace_64.dll` + `deep_trace_64.ini` (x64) | MinGW-w64 i686 + x86_64 + `make` |
| [`plugins/crash_log`](plugins/crash_log/README.md) | 3.3.5a x86 (stock) and x64 (Waystone, WowClient64) — **both architectures** | `crash_log.dll` + `crash_log.ini` (x86); `crash_log_64.dll` + `crash_log_64.ini` (x64) | MinGW-w64 i686 + x86_64 + `make` |
| [`plugins/wow_sqlite`](plugins/wow_sqlite/README.md) | 3.3.5a x86 (stock) and x64 (Waystone, WowClient64) — **both architectures** | `wow_sqlite.dll` + `wow_sqlite.ini` (x86); `wow_sqlite_64.dll` + `wow_sqlite_64.ini` (x64); `LibSQLite-1.0.lua` | MinGW-w64 i686 + x86_64 + `make` |
| [`plugins/awesome_wotlk`](plugins/awesome_wotlk/README.md) | 3.3.5a x64 (Waystone, WowClient64) — **64-bit only**, under development (`0.38.2-dev`, based on AwesomeWotLK v38) and **obsolete for the released `WowClient64` executables** (do not load there) | `awesome_wotlk_64.dll`, `awesome_wotlk_64.ini`, `libSkiaSharp.dll`, `addons/AwesomeCVar`, `addons/Flash` | MinGW-w64 x86_64 + `make` |

Build a plugin locally:

```sh
cd plugins/global_wtf
make all        # bin/x64/global_wtf_64.dll
cd ../mail_fix
make all        # bin/x64/mail_fix_64.dll + bin/x64/mail_fix_64.ini
cd ../billy_fixes
make all        # bin/x64/billy_fixes_64.dll + bin/x64/billy_fixes_64.ini
cd ../deep_trace
make all        # bin/x86/deep_trace.dll + .ini, bin/x64/deep_trace_64.dll + .ini
cd ../crash_log
make all        # bin/x86/crash_log.dll + .ini, bin/x64/crash_log_64.dll + .ini
cd ../wow_sqlite
make all        # bin/x86/wow_sqlite.dll + .ini, bin/x64/wow_sqlite_64.dll + .ini (+ LibSQLite-1.0.lua)
cd ../awesome_wotlk
make all        # bin/x64/awesome_wotlk_64.dll + libSkiaSharp.dll + awesome_wotlk_64.ini + addons/
```

### Examples

- [TradeSkillMaster_335_sqlite](https://github.com/KarazhanSucks/TradeSkillMaster_335_sqlite)
  — complete example implementation of the `wow_sqlite` plugin maintained in
  its own repository: the TradeSkillMaster 2.8.3 "Revived" suite for 3.3.5a
  with AuctionDB scan history in per-realm SQLite and every other TSM module
  table mirrored into `tsm_modules.db`. Works with the x86 and x64 builds
  (`plugins/wow_sqlite`). The addon retains its own original licenses and is
  not covered by this repository's WTFPL+; see
  [`examples/README.md`](examples/README.md).

The top-level `make all` builds both loaders and all plugins. The shipped
manifests already list the first-party plugins for their architecture:
`plugins_64.ini` has `global_wtf = plugins\global_wtf_64.dll`,
`mail_fix = plugins\mail_fix_64.dll`,
`billy_fixes = plugins\billy_fixes_64.dll`,
`deep_trace = plugins\deep_trace_64.dll`,
`crash_log = plugins\crash_log_64.dll`,
`wow_sqlite = plugins\wow_sqlite_64.dll`, with
`; awesome_wotlk = plugins\awesome_wotlk_64.dll` listed commented out as
optional (the port is obsolete on the released `WowClient64` executables —
see the note above; uncomment it for the other 64-bit client target);
`plugins.ini` has
`deep_trace = plugins\deep_trace.dll`,
`crash_log = plugins\crash_log.dll` and
`wow_sqlite = plugins\wow_sqlite.dll`, followed by the third-party
`awesome_wotlk = AwesomeWotlkLib.dll:none` entry for `AwesomeWotlkLib.dll`
copied into the game folder next to `Wow.exe` (remove that line if you do
not install it). Edit the manifest to enable or disable plugins.

## Deploy

Stage a drop-in overlay for the game folder from the repository root:

```sh
make dist-x86     # builds the x86 loader, stages dist/x86/
make dist-x64     # builds the x64 loader, stages dist/x64/
make dist         # both
```

`dist/x86/` mirrors what goes next to `Wow.exe`:

```text
dist/x86/
├── version.dll      # loader proxy
├── plugins.ini      # manifest — list installed plugins
└── plugins/
    ├── deep_trace.dll  # passive execution tracer (32-bit)
    ├── deep_trace.ini  # example config for deep_trace
    ├── crash_log.dll   # passive crash logger + file-access tracer (32-bit)
    ├── crash_log.ini   # example config for crash_log
    ├── wow_sqlite.dll      # SQLite bridge for addons (32-bit)
    ├── wow_sqlite.ini      # example config for wow_sqlite
    └── LibSQLite-1.0.lua   # Lua 5.1 addon library (copy into the addon)
```

`dist/x64/` is the equivalent overlay for 64-bit clients:

```text
dist/x64/
├── VCRUNTIME140_1.dll  # loader proxy for 64-bit clients
├── plugins_64.ini      # x64 manifest — list installed 64-bit plugins
├── libSkiaSharp.dll    # awesome_wotlk MSDF dependency (must sit beside the client exe)
├── Interface/AddOns/
│   ├── AwesomeCVar/    # AwesomeWotLK settings addon (upstream v38, GPLv3)
│   └── Flash/          # AwesomeWotLK Flash addon (upstream v38, GPLv3)
└── plugins/
    ├── global_wtf_64.dll   # global WTF plugin (64-bit only)
    ├── global_wtf_64.ini   # logging config for global_wtf (LogFolder / DateTime)
    ├── mail_fix_64.dll     # mailbox throttle plugin (64-bit only)
    ├── mail_fix_64.ini     # example config for mail_fix
    ├── billy_fixes_64.dll  # Billy Hoyle's patch set (64-bit only)
    ├── billy_fixes_64.ini  # example config for billy_fixes
    ├── deep_trace_64.dll   # passive execution tracer (64-bit)
    ├── deep_trace_64.ini   # example config for deep_trace
    ├── crash_log_64.dll    # passive crash logger + file-access tracer (64-bit)
    ├── crash_log_64.ini    # example config for crash_log
    ├── wow_sqlite_64.dll   # SQLite bridge for addons (64-bit)
    ├── wow_sqlite_64.ini   # example config for wow_sqlite
    ├── LibSQLite-1.0.lua   # Lua 5.1 addon library (copy into the addon)
    ├── awesome_wotlk_64.dll # AwesomeWotLK 64-bit port (under development)
    └── awesome_wotlk_64.ini # logging config for awesome_wotlk (LogFolder / DateTime)
```

Copy the contents of `dist/x86/` over a WoW 3.3.5a install (or extract
the release zip there) and edit `plugins.ini`; for a 64-bit client copy the
contents of `dist/x64/` and edit `plugins_64.ini`. A shared 32-bit/64-bit
folder keeps both proxies and both manifests side by side — Windows resolves
only the proxy matching the process architecture. Every loader and plugin
writes its log under `Logs\Plugins\` beside the client executable by default,
prefixed with a shared session stamp (`<stamp>_<log name>`, the client's start
time in local time); the loader's `[log]` section and each plugin's ini take
`LogFolder=` and `DateTime=0` to move the logs or drop the prefix. Architecture folders exist
only in the repo, CI and release zips — the game folder itself is flat and
single-architecture. Third-party sideloads (wow_optimize, ...)
are not staged; follow their instructions and uncomment the matching line in
the manifest. See
[`docs/architecture.md`](docs/architecture.md#deployment) for the full
rules.

See [`docs/loaders/x86.md`](docs/loaders/x86.md),
[`docs/loaders/x64.md`](docs/loaders/x64.md),
[`docs/plugins/global_wtf.md`](docs/plugins/global_wtf.md),
[`docs/plugins/mail_fix.md`](docs/plugins/mail_fix.md) and
[`docs/plugins/billy_fixes.md`](docs/plugins/billy_fixes.md) and
[`docs/plugins/deep_trace.md`](docs/plugins/deep_trace.md) and
[`docs/plugins/crash_log.md`](docs/plugins/crash_log.md) and
[`docs/plugins/wow_sqlite.md`](docs/plugins/wow_sqlite.md) and
[`docs/plugins/awesome_wotlk.md`](docs/plugins/awesome_wotlk.md) for the complete
implementation references (proxy layer, plugin manifest, initializer
invocation, site verification and patch/detour, logging, constraints).

## Documentation

- [`docs/architecture.md`](docs/architecture.md) — repository layout and design rules
- [`docs/loaders/x86.md`](docs/loaders/x86.md) — x86 loader implementation
- [`docs/loaders/x64.md`](docs/loaders/x64.md) — x64 loader implementation
- [`docs/plugins/global_wtf.md`](docs/plugins/global_wtf.md) — global_wtf plugin implementation
- [`docs/plugins/mail_fix.md`](docs/plugins/mail_fix.md) — mail_fix plugin implementation
- [`docs/plugins/billy_fixes.md`](docs/plugins/billy_fixes.md) — billy_fixes plugin implementation
- [`docs/plugins/deep_trace.md`](docs/plugins/deep_trace.md) — deep_trace plugin implementation (32-bit + 64-bit)
- [`docs/plugins/crash_log.md`](docs/plugins/crash_log.md) — crash_log plugin implementation (32-bit + 64-bit)
- [`docs/plugins/wow_sqlite.md`](docs/plugins/wow_sqlite.md) — wow_sqlite plugin implementation (32-bit + 64-bit)
- [`docs/plugins/awesome_wotlk.md`](docs/plugins/awesome_wotlk.md) — awesome_wotlk plugin implementation (64-bit, under development)
- [`examples/README.md`](examples/README.md) — links to example addons built on the plugins
- [`CHANGELOG.md`](CHANGELOG.md) — versions and changes (x86 loader 0.3.0, x64 loader 0.3.0, global_wtf plugin 0.2.0, mail_fix plugin 0.2.0, billy_fixes plugin 0.5.0, deep_trace plugin 0.5.0, crash_log plugin 0.4.0, wow_sqlite plugin 0.4.0, awesome_wotlk plugin 0.38.2-dev)

## Credits & license

See [`CREDITS.md`](CREDITS.md). Released under the WTFPL+ (Do What The
Fuck You Want To Public License Plus, Version 1) — see [`LICENSE`](LICENSE).
