# version.dll — WoW 3.3.5a DLL loader (x86 / 32-bit)

A drop-in proxy `version.dll` for the 32-bit World of Warcraft 3.3.5a
client (build 12340). Windows loads `version.dll` at process start; it
forwards the system exports to the real `SysWOW64\version.dll` and
chain-loads the DLLs listed in `plugins.ini` from a worker thread, outside
the loader lock.

> Full implementation reference: [`../../docs/loaders/x86.md`](../../docs/loaders/x86.md).
> Loosely inspired by wow-optimize (MIT) — see [`../../CREDITS.md`](../../CREDITS.md).
> Current loader version: **0.3.0** (see [`../../CHANGELOG.md`](../../CHANGELOG.md)).

## Components

The build produces two files in `bin/`:

- **`version.dll`** — proxy DLL loaded automatically by `Wow.exe`.
  - Proxies all 17 `version.dll` exports to the system DLL
    (`SysWOW64\version.dll` / `System32\version.dll`).
  - Starts a background thread from `DllMain(DLL_PROCESS_ATTACH)` to load
    plugins outside the OS loader lock.
  - Loads plugins strictly in manifest order after setting the working
    directory and DLL search path to the game folder.
  - Calls each plugin's exported initializer (`ModuleInitialize`, `InitMod`,
    `Initialize`, `Init`, `InitPlugin`, `InitializePlugin`, `InitModule`,
    `OnModuleLoad`, `Start`, `Entry`, `Main`) or the explicit
    `dll:EntryPoint` from the manifest, passing the plugin's module handle as
    a `__cdecl` argument (a no-arg initializer ignores it).
  - Logs loaded base addresses, initializer results and Win32 error codes to
    `<stamp>_dll_loader.log` under `Logs\Plugins\` beside the client by
    default (`[log]` `LogFolder=` / `DateTime=` in `plugins.ini` move it and
    turn the timestamp prefix off).
- **`plugins.ini`** — the manifest shipped with the build; its `[log]`
  section configures the loader's own log and its `[plugins]` section already
  lists the first-party 32-bit plugins under `plugins\` (`deep_trace`,
  `crash_log`, `wow_sqlite`), followed by the third-party `awesome_wotlk`
  entry for `AwesomeWotlkLib.dll` in the game folder. Edit it to enable or
  disable plugins and to add your own in load order.

## Install

1. Copy `bin/version.dll` and `bin/plugins.ini` next to `Wow.exe`.
2. Check `plugins.ini`; it ships with the first-party plugins staged by
   `make dist-x86` already listed, in load order:

```ini
[plugins]
deep_trace    = plugins\deep_trace.dll
crash_log     = plugins\crash_log.dll
wow_sqlite    = plugins\wow_sqlite.dll
awesome_wotlk = AwesomeWotlkLib.dll:none   ; optional, delete if not installed
```

`awesome_wotlk` is the one third-party entry that ships enabled, so
`AwesomeWotlkLib.dll` (copied into the game folder next to `Wow.exe`) loads
without editing the manifest. Remove the line if you do not install it, or
the loader reports the missing file on every start.

The loader's own log is configured by the `[log]` section right above
`[plugins]`:

```ini
[log]
LogFolder=Logs\Plugins   ; relative to the game folder, or absolute
DateTime=1               ; 1 = <stamp>_dll_loader.log, 0 = plain name
```

`LogFolder` defaults to `Logs\Plugins` beside the client executable and
`DateTime` defaults to `1`, which prefixes every log file with the client's
start time (`YYYYMMDD_HHMMSS`) — the same stamp the plugins compute for their
own logs, so one run's files share one prefix.

Relative paths are resolved against the game folder; absolute paths and
subfolders work too. Comments (`#`, `;`, `//`) and inline comments are
supported. The loader skips itself, so `version.dll` never needs to appear
in the manifest.

## Sideloading existing plugins

`awesome_wotlk` is already listed in `[plugins]` in the shipped
`plugins.ini` — just copy `AwesomeWotlkLib.dll` next to `Wow.exe` (and do
not run `AwesomeWotlkPatch.exe`). `wow_optimize` stays a commented-out
example; uncomment it and copy `wow_optimize.dll` next to `Wow.exe` (do
not copy its own `version.dll`). Both projects initialize from `DllMain`
and export no initializer, hence `:none`:

```ini
; already active in the shipped plugins.ini
awesome_wotlk = AwesomeWotlkLib.dll:none

; uncomment if you install wow_optimize
; wow_optimize  = wow_optimize.dll:none
```

These are third-party projects with their own licenses and are not shipped
in this repository. They hook overlapping client internals — test one at a
time. See [`../../docs/loaders/x86.md`](../../docs/loaders/x86.md) §6.4 for
details.

## Versioning

The loader version is defined in `src/common/loader_version.h`
(`0.3.0`, manifest format `1`) and printed in the first line of
`<stamp>_dll_loader.log`:

```text
[YYYY-MM-DD HH:MM:SS] [INFO] WoW 3.3.5a DLL Proxy Loader Initialized (version.dll) v0.3.0
```

Changes are recorded in [`../../CHANGELOG.md`](../../CHANGELOG.md).

## Build

Requires a 32-bit MinGW-w64 toolchain (`i686-w64-mingw32-g++`) and `make`.
On Debian/Ubuntu/WSL:

```sh
sudo apt install g++-mingw-w64-i686 make
make all          # bin/version.dll and bin/plugins.ini
make clean
```

The Makefile and the GitHub Actions workflow
(`.github/workflows/build.yml`) keep the loader's original build flags and
targets; only `version.dll` and `plugins.ini` are produced.

From the repository root, `make dist-x86` builds the loader and stages a
drop-in overlay in `dist/x86/` (`version.dll`, `plugins.ini`, and a
`plugins/` folder for first-party plugin DLLs). Copy its contents over the
game folder; see [`../../docs/architecture.md`](../../docs/architecture.md#deployment).

## Notes

- 32-bit x86 client only (build 12340).
- The proxy thread starts on `DLL_PROCESS_ATTACH`; the loader lock is never
  held while plugins are loaded or initializers run.
- `<stamp>_dll_loader.log` under `Logs\Plugins\` is runtime output and is
  not tracked.
- Licensed under the WTFPL+ — see [`../../LICENSE`](../../LICENSE).
