# global_wtf — global WTF plugin (x64 / 64-bit only)

Makes every account on the machine share one set of addon settings. Normally
each account gets its own `WTF\Account\<account>\SavedVariables`, so an addon
configured on one account starts from defaults on the next. This plugin
redirects the client's account-name string copy to the literal `global`, so
every account reads and writes `WTF\Account\global\...`.

> Full implementation reference: [`../../docs/plugins/global_wtf.md`](../../docs/plugins/global_wtf.md).
> Loosely based on the `globalsv` patch in St0nys-AIO-WoW-EXE-Patcher
> (originally created by FrostAtom); see [`../../CREDITS.md`](../../CREDITS.md).
> Current plugin version: **0.2.0** (see [`../../CHANGELOG.md`](../../CHANGELOG.md)).

## Deliverable

The build produces a 64-bit DLL and an example config in `bin/x64/`:

- **`global_wtf_64.dll`** — the plugin (loaded by the x64
  `VCRUNTIME140_1.dll` loader in [`loaders/x64`](../../loaders/x64/README.md),
  listed in `plugins_64.ini`).
- **`global_wtf_64.ini`** — optional logging settings (`[global_wtf]`
  `LogFolder=` / `DateTime=`); the defaults apply when the file is absent.

There is no 32-bit build, and the plugin takes no behaviour settings. By
default it logs to `<stamp>_global_wtf_64.log` under `Logs\Plugins\` beside
the client executable (`<stamp>` is the shared session timestamp, the client's
start time in local time). `LogFolder=` in `global_wtf_64.ini` moves it
(relative to the executable, or absolute) and `DateTime=0` writes the plain
`global_wtf_64.log`.

## Install

1. Copy `bin/x64/global_wtf_64.dll` next to the client executable
   (`Waystone.exe` or `WowClient64.exe`, or into `plugins/` beside it).
2. List it in `plugins_64.ini`:

```ini
[plugins]
global_wtf = global_wtf_64.dll
```

3. Start the client. `<stamp>_global_wtf_64.log` under `Logs\Plugins\`
   records the resolved site, the buffer address, the detour and the install
   reminder.

Load order does not matter; this plugin patches nothing the other first-party
plugins touch.

### Migrating existing settings

**SavedVariables are not moved for you.** The moment the plugin loads, the
client reads `WTF\Account\global\`, which starts empty, and addons initialise
to defaults on first launch. Copy your settings across before the first run:

```powershell
Copy-Item -Recurse "WTF\Account\<your-account>\*" "WTF\Account\global\"
```

If two accounts have conflicting settings for the same addon, the last one to
log out wins — one file, one value.

### What is merged, and what is not

`SavedVariables` are merged. Macros, keybindings and per-account settings are
not: they are built from a different global, which this plugin does not
touch.

## Versioning

The plugin version is defined in `src/global_wtf_version.h` (`0.2.0`, site
format `1`) and printed in the first line of
`<stamp>_global_wtf_64.log`:

```text
[YYYY-MM-DD HH:MM:SS] [INFO] ---- global wtf (global_wtf_64.dll) v0.2.0 ----
```

Changes are recorded in [`../../CHANGELOG.md`](../../CHANGELOG.md).

## Build

Requires a 64-bit MinGW-w64 toolchain (`x86_64-w64-mingw32-g++`) and `make`.
On Debian/Ubuntu/WSL:

```sh
sudo apt install g++-mingw-w64-x86-64 make
make all          # bin/x64/global_wtf_64.dll + bin/x64/global_wtf_64.ini
make clean
```

From the repository root, `make dist-x64` builds the plugin alongside the x64
loader and stages `dist/x64/plugins/global_wtf_64.dll` and
`global_wtf_64.ini`; see
[`../../docs/architecture.md`](../../docs/architecture.md#deployment).
CI (`.github/workflows/build.yml`) builds the plugin and uploads it as the
`wow-plugin-global-wtf-x64` artifact.

## Notes

- 64-bit x86-64 clients only (Waystone and `WowClient64`); the stock 32-bit
  client needs a separate 32-bit build, which is not part of this repository.
- The plugin finds the site by signature (both Waystone and WowClient64
  spellings), checks the source register, destination section and zero-init
  invariant before installing the detour, and refuses on ambiguity.
- `ModuleInitialize(HMODULE)` is the export the loader calls; `DllMain` does
  not patch. A second initialisation is idempotent.
- The DLL imports only system DLLs (`KERNEL32` and the toolchain's C runtime)
  — no MinGW runtime DLLs.
- Licensed under the WTFPL+ — see [`../../LICENSE`](../../LICENSE).
