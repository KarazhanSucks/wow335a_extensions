# VCRUNTIME140_1.dll — WoW 3.3.5a DLL loader (x64 / 64-bit)

A drop-in proxy `VCRUNTIME140_1.dll` for 64-bit World of Warcraft 3.3.5a
clients (`Waystone.exe`, `WowClient64.exe`). Windows loads
`VCRUNTIME140_1.dll` at process start during import resolution; the proxy
forwards its three exports to the real `System32\VCRUNTIME140_1.dll` and
chain-loads the DLLs listed in `plugins_64.ini` from a worker thread,
outside the loader lock.

> Full implementation reference: [`../../docs/loaders/x64.md`](../../docs/loaders/x64.md).
> See [`../../CREDITS.md`](../../CREDITS.md).
> Current loader version: **0.3.0** (see [`../../CHANGELOG.md`](../../CHANGELOG.md)).

## Why `VCRUNTIME140_1.dll`

Every tested 64-bit client image imports `__CxxFrameHandler4` from
`VCRUNTIME140_1.dll`, and the stock 32-bit `Wow.exe` does not import the
module at all — it imports `version.dll`, which is the
[`loaders/x86`](../x86/README.md) proxy. Both proxies can therefore sit in
one client folder: Windows skips a wrong-architecture DLL in the application
directory, so the 32-bit client loads the x86 `version.dll` and the 64-bit
client loads this x64 `VCRUNTIME140_1.dll`.

## Components

The build produces two files in `bin/`:

- **`VCRUNTIME140_1.dll`** — proxy DLL loaded automatically by the 64-bit
  client.
  - Proxies all three `VCRUNTIME140_1.dll` exports
    (`__CxxFrameHandler4`, `__NLG_Dispatch2`, `__NLG_Return2`) to the real
    system DLL in `System32`, resolved by full path.
  - Starts a background thread from `DllMain(DLL_PROCESS_ATTACH)` to load
    plugins outside the OS loader lock.
  - Loads plugins strictly in manifest order after setting the working
    directory and DLL search path to the game folder.
  - Refuses any plugin whose PE machine field is not x86-64 before
    `LoadLibraryA` runs.
  - Calls each plugin's exported initializer (`ModuleInitialize`, `InitMod`,
    `Initialize`, `Init`, `InitPlugin`, `InitializePlugin`, `InitModule`,
    `OnModuleLoad`, `Start`, `Entry`, `Main`) or the explicit
    `dll:EntryPoint` from the manifest, passing the plugin's module handle.
  - Logs loaded plugins, initializer results, forwarding target and Win32
    error codes to `<stamp>_dll_loader_64.log` under `Logs\Plugins\` beside
    the client by default (`[log]` `LogFolder=` / `DateTime=` in
    `plugins_64.ini` move it and turn the timestamp prefix off).
- **`plugins_64.ini`** — the manifest shipped with the build; its `[log]`
  section configures the loader's own log and its `[plugins]` section already
  lists the first-party 64-bit plugins under `plugins\` (`global_wtf`,
  `mail_fix`, `billy_fixes`, `deep_trace`, `crash_log`, `wow_sqlite`). The
  `awesome_wotlk` entry is listed commented out as optional. Edit it to
  enable or disable plugins and to add your own in load order.

## Install

1. Copy `bin/VCRUNTIME140_1.dll` and `bin/plugins_64.ini` next to the 64-bit
   client executable (`Waystone.exe` or `WowClient64.exe`).
2. Check `plugins_64.ini`; it ships with the first-party plugins staged by
   `make dist-x64` already listed, in load order:

```ini
[plugins]
global_wtf   = plugins\global_wtf_64.dll
mail_fix     = plugins\mail_fix_64.dll
billy_fixes  = plugins\billy_fixes_64.dll
deep_trace   = plugins\deep_trace_64.dll
crash_log    = plugins\crash_log_64.dll
wow_sqlite   = plugins\wow_sqlite_64.dll

; optional, commented out by default:
; awesome_wotlk = plugins\awesome_wotlk_64.dll
```

`awesome_wotlk` ships disabled: the port is obsolete against the released
`WowClient64` executables, which ship equivalent fixes themselves. Its DLL
and ini are still staged under `plugins\` by `make dist-x64`; uncomment the
line to load them (for example on the other 64-bit client target).

The loader's own log is configured by the `[log]` section right above
`[plugins]`:

```ini
[log]
LogFolder=Logs\Plugins   ; relative to the client exe folder, or absolute
DateTime=1               ; 1 = <stamp>_dll_loader_64.log, 0 = plain name
```

`LogFolder` defaults to `Logs\Plugins` beside the client executable and
`DateTime` defaults to `1`, which prefixes every log file with the client's
start time (`YYYYMMDD_HHMMSS`) — the same stamp the plugins compute for their
own logs, so one run's files share one prefix.

Relative paths are resolved against the client executable's folder (not the
working directory); absolute paths and subfolders work too. Comments (`#`,
`;`, `//`) and inline comments are supported. A path without an extension is
assumed to end in `.dll`. The loader skips itself (`VCRUNTIME140_1.dll`),
`version.dll` and all manifest names, so they never need to appear in the
manifest.

A one-plugin-per-line `plugins_64.txt` is also accepted (detected by content:
no `[section]` headers). If neither `_64` manifest yields an entry, the loader
falls back to the legacy `plugins.ini` / `plugins.txt` for pre-`_64` installs;
32-bit plugins listed there are refused by the PE machine check.

## Sharing a folder with the 32-bit client

A shared client folder holds both proxies and both manifests:

```text
version.dll         (x86 proxy: reads plugins.ini, 32-bit plugins)
VCRUNTIME140_1.dll  (x64 proxy: reads plugins_64.ini, 64-bit plugins)
plugins.ini         (32-bit list)
plugins_64.ini      (64-bit list)
```

The 64-bit loader uses the `_64` names (`plugins_64.ini`, `dll_loader_64.log`,
`my_plugin_64.dll` / `my_plugin_64.ini`), so neither side reads the other's
list or settings. Both loaders write under the same `Logs\Plugins\` tree and
use the same session stamp, so a shared folder has one log folder per client
run. See
[`../../docs/loaders/x64.md`](../../docs/loaders/x64.md) §6.5.

## Sideloading existing plugins

Third-party 64-bit plugins are not shipped in this repository. Copy a
plugin's DLL and its sidecar `.ini` next to the client executable (or under
`plugins/`), then add one line per plugin to `plugins_64.ini`. A plugin that
initializes from `DllMain` and exports no initializer can be listed with
`:none` to skip the export probe:

```ini
; third-party plugin, DllMain-only
my_plugin = my_plugin_64.dll:none
```

Unlike an unknown entry point, `:none` (or any name with no matching export)
leaves the plugin loaded and logs `loaded (no initializer)`. Test plugins
that hook overlapping client internals one at a time.

## Versioning

The loader version is defined in `src/common/loader_version.h`
(`0.3.0`, manifest format `1`) and printed in the first line of
`<stamp>_dll_loader_64.log`:

```text
[YYYY-MM-DD HH:MM:SS] [INFO] --- VCRUNTIME140_1.dll proxy/loader (x64) v0.3.0 ---
```

Changes are recorded in [`../../CHANGELOG.md`](../../CHANGELOG.md).

## Build

Requires a 64-bit MinGW-w64 toolchain (`x86_64-w64-mingw32-g++`) and `make`.
On Debian/Ubuntu/WSL:

```sh
sudo apt install g++-mingw-w64-x86-64 make
make all          # bin/VCRUNTIME140_1.dll and bin/plugins_64.ini
make clean
```

The Makefile and the GitHub Actions workflow
(`.github/workflows/build.yml`) keep only `VCRUNTIME140_1.dll` and
`plugins_64.ini` as outputs; plugin DLLs are built by their own components
under `plugins/` (see [`docs/loaders/x64.md`](../../docs/loaders/x64.md)).

From the repository root, `make dist-x64` builds the loader and stages a
drop-in overlay in `dist/x64/` (`VCRUNTIME140_1.dll`, `plugins_64.ini`, and a
`plugins/` folder for first-party x64 plugin DLLs). Copy its contents over the
game folder; see [`../../docs/architecture.md`](../../docs/architecture.md#deployment).

## Notes

- 64-bit x86-64 clients only; the stock 32-bit client uses `loaders/x86`
  (`version.dll`).
- The proxy thread starts on `DLL_PROCESS_ATTACH`; the loader lock is never
  held while plugins are loaded or initializers run.
- The DLL imports only system DLLs (`KERNEL32` and the toolchain's C
  runtime) — no MinGW runtime DLLs and no `VCRUNTIME140_1.dll` self-import.
- `<stamp>_dll_loader_64.log` under `Logs\Plugins\` is runtime output and
  is not tracked; the logger appends per line rather than truncating.
- Licensed under the WTFPL+ — see [`../../LICENSE`](../../LICENSE).
