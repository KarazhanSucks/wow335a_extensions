# awesome_wotlk — AwesomeWotLK quality-of-life and Lua API plugin (x64 / 64-bit only)

> **Status: obsolete for the released `WowClient64` executables**
> (suprepupre/64-Releases) — do not load `awesome_wotlk_64.dll` on those
> builds; it remains for the other 64-bit client target only.
>
> **Status: under development (pre-release, version `0.38.2-dev`).**
> This is the 64-bit port of the 32-bit [AwesomeWotLK](https://github.com/noname08662/awesome_wotlk)
> mod (upstream mod version **38**, tag `v38`). Features are being ported and
> verified a group at a time; some upstream subsystems are not wired to the
> client yet. It is 64-bit only — there is no 32-bit build.

AwesomeWotLK is a quality-of-life and modernisation pack for the 3.3.5a
client: Lua API backports from later clients, a `C_NamePlate`/nameplate
implementation, camera and frame-capture helpers, interaction highlighting,
voice/TTS helpers, MSDF font rendering and a set of window and unit helpers.
This plugin brings that surface to the 64-bit clients (`Waystone`,
`WowClient64`) through the x64 loader.

> Full implementation reference: [`../../docs/plugins/awesome_wotlk.md`](../../docs/plugins/awesome_wotlk.md).
> Based on [noname08662/awesome_wotlk](https://github.com/noname08662/awesome_wotlk) (GPLv3); see [`../../CREDITS.md`](../../CREDITS.md).
> Current plugin version: **0.38.2-dev** (see [`../../CHANGELOG.md`](../../CHANGELOG.md)).

## Deliverable

The build produces the 64-bit plugin and its runtime files in `bin/x64/`:

| File | Purpose |
| --- | --- |
| `awesome_wotlk_64.dll` | the plugin, loaded by the x64 `VCRUNTIME140_1.dll` loader in [`loaders/x64`](../../loaders/x64/README.md) |
| `libSkiaSharp.dll` | MSDF geometry dependency (SkiaSharp/Skia); must sit next to the client executable (the loader's DLL search path is the game folder) |
| `addons/AwesomeCVar/` | the upstream AwesomeCVar settings addon (GPLv3) |
| `addons/Flash/` | the upstream Flash addon (GPLv3) |
| `addons/LICENSE` | GPLv3 text covering the two addons |
| `awesome_wotlk_64.ini` | optional logging config (`LogFolder` / `DateTime`); the defaults apply without it |

The plugin takes no settings beyond logging: `awesome_wotlk_64.log` goes to
`Logs\Plugins\` beside the client executable by default, prefixed with the
shared session timestamp (`<stamp>_awesome_wotlk_64.log`). The optional
`awesome_wotlk_64.ini` beside the DLL moves it (`[awesome_wotlk]`
`LogFolder=`, relative to the executable or absolute) and turns the prefix
off (`DateTime=0`).

## Install

1. Copy `bin/x64/awesome_wotlk_64.dll` to the game folder's `plugins/`
   directory (or next to the client executable).
2. Copy `bin/x64/libSkiaSharp.dll` **next to the client executable** (the
   game folder root). The loader sets the DLL search path to the game folder,
   so the dependency is resolved there; without it the plugin fails to load
   with error 126 before `ModuleInitialize` runs.
3. Copy `bin/x64/addons/AwesomeCVar` and `bin/x64/addons/Flash` into the
   game's `Interface/AddOns/` folder. Copy `bin/x64/awesome_wotlk_64.ini`
   beside the DLL only if you want to move the log or drop the timestamp.
4. List the plugin in `plugins_64.ini`:

```ini
[plugins]
awesome_wotlk = plugins\awesome_wotlk_64.dll
```

5. Start the 64-bit client. `Logs\Plugins\<stamp>_awesome_wotlk_64.log`
   records the version banner, the log file path, the Lua bridge and
   version-handshake resolution, each feature group installed, and any client
   site that refused its signature checks.

Load order does not matter to the other first-party plugins.

### Deploy overlay

`make dist-x64` from the repository root stages the whole overlay:

```text
dist/x64/
├── VCRUNTIME140_1.dll      # x64 loader proxy
├── plugins_64.ini          # x64 loader manifest
├── libSkiaSharp.dll        # awesome_wotlk runtime dependency (game root)
├── Interface/AddOns/
│   ├── AwesomeCVar/        # AwesomeWotLK settings window addon
│   └── Flash/              # AwesomeWotLK Flash addon
└── plugins/
    ├── awesome_wotlk_64.dll
    └── awesome_wotlk_64.ini
```

## Versioning

The plugin version lives in [`src/awesome_wotlk_version.h`](src/awesome_wotlk_version.h):
`0.38.2-dev` — the minor number tracks the upstream AwesomeWotLK mod version
the port is based on (38), and the `-dev` suffix marks the still-under-
development, pre-release state. The same header defines
`AWESOME_WOTLK_UPSTREAM_MOD_VERSION 38`, which is written to the client's
`AwesomeWotlk` Lua global. That is the handshake `AwesomeCVar/Constants.lua`
compares against its `ACVar.MOD_VERSION = 38` (shipped in the addons above).

The version is printed in the first line of `awesome_wotlk_64.log`:

```text
[YYYY-MM-DD HH:MM:SS] [INFO] ---- awesome wotlk (awesome_wotlk_64.dll) v0.38.2-dev (under development; upstream mod version 38) ----
```

Changes are recorded in [`../../CHANGELOG.md`](../../CHANGELOG.md).

## Build

Requires a 64-bit MinGW-w64 toolchain (`x86_64-w64-mingw32-g++`,
`x86_64-w64-mingw32-gcc`, `x86_64-w64-mingw32-ar`), `make` and `bash`. On
Debian/Ubuntu/WSL:

```sh
sudo apt install g++-mingw-w64-x86-64 make
make all          # bin/x64/awesome_wotlk_64.dll + libSkiaSharp.dll + addons/
make clean
```

The build compiles the vendored FreeType 2.14.3
([`deps/freetype-2.14.3`](deps/freetype-2.14.3/README.md)) into a static
archive with [`tools/build_freetype.sh`](tools/build_freetype.sh), compiles
the msdfgen core and the plugin sources, and links `deps/skiasharp/libSkiaSharp.dll`
as an import ([`deps/skiasharp/README.md`](deps/skiasharp/README.md)). The
result imports only system DLLs plus `libSkiaSharp.dll`.

From the repository root, `make dist-x64` builds the plugin alongside the x64
loader and stages the overlay above; see
[`../../docs/architecture.md`](../../docs/architecture.md#deployment). CI
(`.github/workflows/build.yml`) builds the plugin and uploads it as the
`wow-plugin-awesome-wotlk-x64` artifact.

## Status and limitations

- **Under development.** The Lua bridge, version handshake and several feature
  groups are in place; the MSDF font pipeline (msdfgen, FreeType, Skia,
  atlas and shaders) is compiled in and self-checked at startup while the
  client glyph hooks are still being completed. Not every upstream feature is
  exposed yet.
- **Client layouts are verified by signature.** The plugin resolves the
  client's `Register`, Lua C API, registries and feature sites by byte
  signature and structural checks. A build whose layout does not match is
  reported in the log and the affected site is skipped rather than guessed;
  the error names `docs/plugins/awesome_wotlk.md` for the site definitions.
- **64-bit x86-64 clients only** (`Waystone` and `WowClient64`); the stock
  32-bit client needs the upstream 32-bit mod.
- `ModuleInitialize(HMODULE)` is the export the loader calls; `DllMain` does
  not patch.
- The plugin DLL imports only system DLLs (`KERNEL32`, `USER32`, `ole32`,
  the C runtime API sets) plus `libSkiaSharp.dll`.

## Licensing

The plugin's own source is released under the repository's WTFPL+ (see
[`../../LICENSE`](../../LICENSE)); it is a derivative port of AwesomeWotLK
(GPLv3), and the bundled upstream addons (`addons/AwesomeCVar`,
`addons/Flash`) remain under GPLv3 (`addons/LICENSE`). Vendored third-party
components keep their own licenses: msdfgen (MIT), FreeType 2.14.3 (FreeType
License or GPLv2), SkiaSharp (MIT) / Skia (BSD-3), stb (MIT or public domain),
and `libSkiaSharp.dll` (SkiaSharp/Skia). See [`../../CREDITS.md`](../../CREDITS.md)
and [`licenses/`](licenses).
