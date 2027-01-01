# awesome_wotlk (64-bit plugin) — implementation reference

`plugins/awesome_wotlk` is the 64-bit port of **AwesomeWotLK**, the
quality-of-life and Lua API extension pack for World of Warcraft 3.3.5a. The
upstream 32-bit project is
[noname08662/awesome_wotlk](https://github.com/noname08662/awesome_wotlk).
This port is based on upstream mod version **38** (tag `v38`).

> **Status: obsolete for the released `WowClient64` executables**
> (suprepupre/64-Releases): do not load `awesome_wotlk_64.dll` on those
> builds. The plugin remains for the other 64-bit client target only.
>
> **Status: under development.** Plugin version `0.38.2-dev` is a pre-release.
> The Lua bridge, version handshake and a growing set of feature groups work;
> some upstream subsystems are still being translated or wired to the client.
> The `-dev` suffix is dropped only when the port is considered complete.

See [`plugins/awesome_wotlk/README.md`](../../plugins/awesome_wotlk/README.md)
for install and build quick start.

## Version and upstream handshake

| What | Value |
| --- | --- |
| Plugin version (`src/awesome_wotlk_version.h`) | `0.38.2-dev` |
| Upstream base | AwesomeWotLK mod version 38 (tag `v38`) |
| Upstream mod version macro | `AWESOME_WOTLK_UPSTREAM_MOD_VERSION 38` |
| Site format version | `AWESOME_WOTLK_SITE_FORMAT_VERSION 1` |
| Lua version global | `_G.AwesomeWotlk = 38` |
| Addon constant (`AwesomeCVar/Constants.lua`) | `ACVar.MOD_VERSION = 38` |

The version is defined once in `src/awesome_wotlk_version.h` and printed in
the first line of `awesome_wotlk_64.log`:

```text
[YYYY-MM-DD HH:MM:SS] [INFO] ---- awesome wotlk (awesome_wotlk_64.dll) v0.38.2-dev (under development; upstream mod version 38) ----
```

Upstream's `Entry.cpp` sets `_G.AwesomeWotlk` to the mod version; the addon
compares it against `ACVar.MOD_VERSION` and reports `ok`, `addon_outdated`,
`mod_outdated` or `missing`. The plugin's `InstallVersionGlobal()` writes the
same `38` on every Lua-state claim, so the bundled addons see a matching
version. The three numbers (version header macro, Lua global, addon constant)
must stay in step; the shipped `AwesomeCVar` and `Flash` addons under
`plugins/awesome_wotlk/addons/` are upstream `v38` byte for byte.

## Why a separate 64-bit port

The upstream 32-bit mod is hook-shaped for the stock 32-bit client: it carries
a reverse-engineered 3.3.5a header set with hardcoded addresses and an x86
hook layer with register-level ABI emulation and a runtime x86 trampoline
writer. None of that survives a move to x86-64:

- the 64-bit clients relocate their image on every launch (DYNAMIC_BASE and
  HIGH_ENTROPY_VA), so absolute addresses are wrong within a run and after any
  update; this port finds its sites by byte signature and structural checks;
- the x64 calling convention (four register args, shadow space, different
  callee-saved registers) requires a new hook layer, `src/hook64/`;
- the 32-bit prebuilt Skia and the x86 FreeType assumptions cannot link into
  a 64-bit MinGW DLL; this port vendors FreeType 2.14.3 source and links the
  flat-C-ABI `libSkiaSharp.dll`.

Every site resolution is verified against the running client image and
refuses on ambiguity. The plugin never patches a site it could not verify.

## Source map

```text
plugins/awesome_wotlk/
├── Makefile                      # x64-only build (Make all/x64/clean)
├── README.md
├── src/
│   ├── awesome_wotlk_version.h   # plugin version + upstream mod version
│   ├── lua_bridge/               # bridge.h/.cpp, lua_api.h/.cpp, hook.S
│   ├── hook64/                   # decode, trampoline, hook (x64 detours)
│   ├── extensions/               # install, registries, framescript
│   ├── client/                   # signature resolvers and client bindings
│   ├── features/                 # Lua-facing feature groups and nameplates
│   ├── msdf/                     # MSDF pipeline: glyphs, atlas, shaders, probes
│   ├── common/                   # versioned copies of log/pattern/detour helpers
│   └── third_party/              # msdfgen core/ext + stb_image_write
├── deps/
│   ├── freetype-2.14.3/          # vendored FreeType source subtree
│   └── skiasharp/                # libSkiaSharp.dll + provenance README
├── addons/                       # upstream v38 addons + GPLv3 LICENSE
├── licenses/                     # msdfgen / skiasharp / skia / stb texts
└── tools/build_freetype.sh       # FreeType static-library build
```

Build outputs in `bin/x64/` (git-ignored):

- `awesome_wotlk_64.dll` — the plugin;
- `libSkiaSharp.dll` — copy of `deps/skiasharp/libSkiaSharp.dll`;
- `awesome_wotlk_64.ini` — optional logging config (`LogFolder` / `DateTime`);
- `addons/AwesomeCVar/`, `addons/Flash/`, `addons/LICENSE`.

## Runtime architecture

### Initialization and the Lua bridge

`ModuleInitialize(HMODULE)` is the loader's entry point (called on the x64
loader's worker thread after `DllMain` has returned). It:

1. chooses the log path from `awesome_wotlk_64.ini` (default
   `Logs\Plugins\<stamp>_awesome_wotlk_64.log` beside the client
   executable; see [Logging](#logging)) and writes the version banner plus a
   `log file: <path>` line;
2. resolves the client's FreeType table and installs the FreeType seam hook
   before anything slow runs (`ScrnInitialize` creates the first face early);
3. runs the MSDF self-checks (Skia geometry, msdfgen/FreeType renderer, atlas,
   shader plan) and resolves the client's string layer; the probes keep the
   linked pipeline reachable under `--gc-sections` and put the runtime answers
   in the log;
4. resolves the client's Lua `Register` by signature, installs the detour in
   `src/lua_bridge/hook.S` **before** the remaining scans (the client's
   registration burst is a one-time event and must not pass before the hook),
   and widens the client's C-function-pointer validator (`client/validate_api`)
   so functions living in this DLL are accepted;
5. resolves the Lua C API and the remaining client modules, then lets
   `FirstRegistration()` run.

The bridge works through the client's own `Register(name, lua_CFunction)`
path rather than patching tables. The client destroys and recreates its
`lua_State` on world entry and `/reload`, so every global the plugin owns is
recorded and rewritten by `ClaimSurface()` at the end of each registration
burst and whenever a new state is seen. Tables (`C_VoiceChat`,
`C_TTSSettings`) are built by C functions that push themselves onto a stack at
claim time; the `AwesomeWotlk` version global is written on every claim.

Because the client validates every C function pointer it calls, the bridge
refuses to install its Lua surface if the validator widening fails: an
unwidened pointer would fatal the client on the first addon call.

### Extensions layer

`src/extensions/` installs the hooks into the client's frame-script and
game-UI lifecycle (`install.cpp`, `framescript.cpp`) and provides the CVar
and event registries (`registries.cpp`) used by feature groups. The Lua table
registry (`LuaLibs`) is drained into the state on each claim.

### Hook layer

`src/hook64/` is a from-scratch x64 detour layer:

- `decode.cpp` walks instructions to find complete instruction boundaries
  and reads `.pdata` function extents;
- `trampoline.cpp` allocates executable stubs within ±2 GB so a five-byte
  `jmp rel32` can reach a RIP-relative indirect jump thunk (the client and
  plugin can be several GB apart, and the run must not clobber registers);
- `hook.cpp` installs and reinstalls detours transactionally.

`src/common/` holds the shared pattern scanner (`pattern.cpp/.h`), detour
helper (`detour.cpp/.h`), logger (`log.h`), log-path rule (`log_paths.h`)
and module-name helper (`plugin_names.h`), kept as local copies so the plugin
depends only on its own tree.

### Client bindings

Source comments label the measured 64-bit client builds anonymously as
`build-1` … `build-15` in chronological order; the labels are internal
measurement names, not version identifiers, and only the address/layout
differences they distinguish are meaningful.

`src/client/` holds one module per client surface. Each exposes a `Resolve()`
that scans the running client's `.text`/`.data` by signature, validates
structural rules (operand encodings, `.pdata` extents, RTTI/vtable relations,
literal targets), and reports a refusal naming `docs/plugins/awesome_wotlk.md`
rather than guessing. Modules cover:

- Lua C API and `Register` (`lua_bridge/`), CVars (`cvar_api`), events and
  registries (`extensions/registry`);
- client object/unit data (`client_api`, `object_api`, `unit` features),
  item info and DBC tables (`item_api`, `item_cache`, `db_api`), inventory
  transmog (`inventory`), rank/reaction/token/visible helpers;
- nameplates: frame/plate pool, layout, motion, alpha/clamp/visibility, focus
  and mouse paths (`nameplate_api`, `frame_api`, `framescript_api`,
  `mouse_api`, `reaction_api`, `world_api`, `camera_api`, `combat_api`,
  `distance_api`, `rank_api`, `validate_api`);
- capture: device and capture tree (`device_api`, `capture_api`,
  `capture_hooks_api`, `frame_type_api`, `font_string_api`, `freetype_api`);
- window/voice/interact helpers (`window.cpp`, `voice.cpp`, `interact_api`).

All layout constants and signature sets live with the module that checks
them; the implementation comments record the measured evidence.

### Feature groups

`src/features/features.cpp::InstallAll()` installs the translated groups in
order:

| Group | Source | Surface |
| --- | --- | --- |
| Class W | `window.cpp` | `FlashWindow`, `IsWindowFocused`, `FocusWindow`, `CopyToClipboard` |
| Class O | `unit.cpp` | `UnitIsControlled`, `UnitIsDisarmed`, `UnitIsSilenced`, `UnitOccupations`, `UnitOwner`, `UnitTokenFromGUID` |
| Class H | `inventory.cpp` | `GetInventoryItemTransmog` |
| Class D | `item.cpp` | `GetItemInfoInstant`, `GetSpellBaseCooldown` |
| Class S | `voice.cpp` | `C_VoiceChat`, `C_TTSSettings`, their CVars and events (Windows speech) |
| Class N | `nameplate*.cpp`, `plate_*.cpp`, `plate_registry.cpp` | `C_NamePlate` (`GetNamePlates`, `GetNamePlateForUnit`, `GetNamePlateByGUID`, `GetNamePlateTokenByGUID`), `NAME_PLATE_*` events, stacking/motion/alpha/visibility/focus |
| Capture Lua | `capture_lua.cpp`, `frame_capture.cpp`, `capture_hooks.cpp` | `CaptureFrame`, `/fcapture` handler, frame-script execution |
| Interact | `interact.cpp` | interaction highlight CVars and the `hideHighlightType` detour; the Lua command/keybinding remains under development |

`features::InstallAll()` requires the client's live registration burst; the
interact group is installed last because its CVar callback installs the
highlight detour when the setting is dispatched.

### MSDF font pipeline

`src/msdf/` holds the translated MSDF generator and its runtime seams:

- `glyph_raster.cpp`, `generator_probe.cpp`, `skia_probe.cpp` wrap the
  vendored msdfgen core/ext and `libSkiaSharp.dll`;
- `freetype_hooks.cpp` and `mono_glyph.cpp` install the client FreeType seam
  (eleven process-wide FreeType objects captured at library creation);
- `cache.cpp`, `manager.cpp`, `font.cpp`, `atlas_probe.cpp` implement the
  per-face disk cache, memory-mapped block manager, glyph pool and packer;
- `atlas_texture_d3d9.cpp` is the D3D9 texture seam; D3D calls go through COM
  tables so no d3d9 import is added;
- `shader_state.cpp`, `shader_probe.cpp` hold the MSDF HLSL sources and
  register plan (the plugin links no shader compiler; the probe checks the
  plan without a device).

At startup the probes verify expected answers (Skia square area, FreeType
version and SDF sign/channel agreement, atlas layout, shader plan) and keep
the pipeline linked. The client-side glyph/texture hooks are the next stage of
the port; until then the atlas reports "no face registered, no texture
factory".

### Nameplate subsystem

`features/nameplate*.cpp` and `plate_*.cpp` provide a native `C_NamePlate`
frame registry translated from upstream's entry manager. The plate frames are
owned by the client; the plugin tracks the live registry, per-frame layout,
motion/stacking, alpha, clamping, visibility and focus, and fires the
`NAME_PLATE_*` events. The client sites are signature- and structure-checked
(`nameplate_api`, `frame_api`, `world_api`, `camera_api`, `mouse_api`,
`combat_api`, `distance_api`).

### Logging

`awesome_wotlk_64.log` is written through `src/common/log_paths.h`
(namespace `wslogpath`) and `wslog` (header-only logger in `src/common/log.h`).
By default it goes to `<executable directory>\Logs\Plugins\` with the shared
session timestamp prefixed (`<stamp>_awesome_wotlk_64.log`; the stamp is the
client process creation time in local time, `YYYYMMDD_HHMMSS`, identical for
the loader and every plugin of one run). The optional `awesome_wotlk_64.ini`
beside the DLL takes `[awesome_wotlk]` `LogFolder=` (relative to the client
executable's folder, or absolute; default `Logs\Plugins`) and `DateTime=1|0`
(default `1`; `0` writes the plain, appended file name); missing file or key
means the defaults. Lines are timestamped `INFO`/`WARN`/`ERROR`, also sent to
`OutputDebugStringA`, and the first line is the version banner. The bridge
logs the resolved addresses (`Register`, state, Lua C API), the detour install,
each installed feature group, the `AwesomeWotlk` version global, each surface
claim and any refused signature/structural check. Signature refusals name
`docs/plugins/awesome_wotlk.md` as the site-definition reference.

## Build system

`plugins/awesome_wotlk/Makefile` is x64-only (`all` and `x64` are the same
target; there is no `x86` target). Toolchain: `x86_64-w64-mingw32-g++`,
`x86_64-w64-mingw32-gcc`, `x86_64-w64-mingw32-ar`, `make`, `bash`.

Flag groups:

- plugin sources (`src/lua_bridge`, `src/client`, `src/extensions`,
  `src/features`, `src/hook64`, `src/common`): C++17, `-O2 -Wall -Wextra`,
  `-m64 -ffunction-sections -fdata-sections`, `-D_WIN32_WINNT=0x0601`,
  static runtime, `-I src/common -I src`;
- msdfgen core/import/resolver + probes: C++17 plus `MSDFGEN_*` defines
  (`MSDFGEN_USE_SKIA`, no SVG/PNG) and `deps/freetype-2.14.3/include`;
- atlas, D3D9 texture, shaders and FreeType seam: C++20,
  `-D_WIN32_WINNT=0x0A00 -DNTDDI_VERSION=0x0A000005` (the memory-mapping
  functions are resolved at run time; the declarations are only for types);
- link: `-shared -static`, `--gc-sections`, NX/DYNAMICBASE/HIGH_ENTROPY_VA,
  `-lole32 -lsapi` after the objects, plus `build/freetype/libfreetype.a` and
  `deps/skiasharp/libSkiaSharp.dll`, then `strip --strip-unneeded`.

`tools/build_freetype.sh` compiles FreeType's eighteen aggregate translation
units with `FT_CONFIG_MODULES_H=<msdf/freetype_modules.h>` into
`build/freetype/libfreetype.a`. The vendored tree is unmodified (see
[`deps/freetype-2.14.3/README.md`](../../plugins/awesome_wotlk/deps/freetype-2.14.3/README.md));
FreeType is licensed under the FreeType License or GPLv2.

The exported symbol is `ModuleInitialize` (called with the module handle by
the x64 loader). The PE machine is x86-64; the DLL imports only system DLLs
(`KERNEL32`, `USER32`, `ole32`, C runtime API sets) and `libSkiaSharp.dll`.

## Deployment

`make dist-x64` at the repository root builds every x64 plugin and stages the
overlay:

```text
dist/x64/
├── VCRUNTIME140_1.dll
├── plugins_64.ini
├── libSkiaSharp.dll             # game root: beside the client executable
├── Interface/AddOns/
│   ├── AwesomeCVar/
│   └── Flash/
└── plugins/
    ├── awesome_wotlk_64.dll
    └── awesome_wotlk_64.ini
```

`libSkiaSharp.dll` must be in the game folder root (or another directory on
the loader's DLL search path); the loader sets the current directory and
`SetDllDirectoryA` to the game folder, not to `plugins/`. Add the plugin to
`plugins_64.ini`:

```ini
[plugins]
awesome_wotlk = plugins\awesome_wotlk_64.dll
```

The plugin writes `Logs\Plugins\<stamp>_awesome_wotlk_64.log` in the game
folder by default (the override is `awesome_wotlk_64.ini`, see
[Logging](#logging)).

## Testing and verification

- Off-game runtime smoke (Wine): a small x64 host calls
  `LoadLibraryEx` + `ModuleInitialize`; the log shows the version banner, the
  MSDF geometry/renderer/atlas/shader probes passing, and the bridge refusing
  gracefully when the host is not a client image.
- The DLL is checked for PE32+ x86-64 machine and the `ModuleInitialize`
  export; the link is checked to import `libSkiaSharp.dll` and only system
  DLLs otherwise.
- On a real client the log records each resolved site and feature install;
  any refusal is explicit and skips the affected feature rather than guessing.
- The build is verified with the MinGW-w64 x86_64 toolchain from a clean tree
  (`make clean && make all`).

## Known limitations and development state

- **Pre-release (`0.38.2-dev`).** Not all of upstream's surface is wired to
  the 64-bit client yet; the MSDF atlas/shader/D3D texture layers are linked
  and probed, with client glyph/texture hooks still being completed. The
  interact group's Lua side (`QueueInteract`, `/interact`, keybinding) is not
  yet installed, and other upstream features may be resolved in `src/client/`
  without a Lua binding yet.
- Site resolution depends on the client's exact byte layout and structural
  invariants. An unsupported or changed layout is refused with a log message
  naming `docs/plugins/awesome_wotlk.md`; nothing is patched on a failed check.
- The x64 loader calls `ModuleInitialize` on its own thread while the client
  is booting; the bridge installs its detour before the slow signature scans
  and holds an early registration until initialization finishes.
- 64-bit clients only (`Waystone`, `WowClient64`; see the
  [64-bit client targets](../../README.md#64-bit-client-targets)). The stock
  32-bit client is served by the upstream 32-bit mod, not by this plugin.
- The bundled addons (`AwesomeCVar`, `Flash`) are upstream v38 GPLv3 files
  and are not covered by the repository's WTFPL+; see
  `plugins/awesome_wotlk/addons/LICENSE` and `CREDITS.md`.

## Licensing

- Plugin source and this document: WTFPL+ (`LicenseRef-WTFPL-plus`), the
  repository license. This is a derivative port of AwesomeWotLK (GPLv3,
  Copyright noname08662 and contributors).
- `addons/AwesomeCVar/`, `addons/Flash/` and `addons/LICENSE`: GPLv3, copied
  byte-identically from upstream v38.
- `src/third_party/msdfgen/`: msdfgen (MIT, Viktor Chlumsky); see
  `plugins/awesome_wotlk/licenses/msdfgen.txt`, `src/third_party/msdfgen/LICENSE.txt`.
- `src/third_party/stb/stb_image_write.h`: stb (MIT or public domain); see
  `plugins/awesome_wotlk/licenses/stb.txt`.
- `deps/freetype-2.14.3/`: FreeType 2.14.3 (FreeType License or GPLv2); see
  `deps/freetype-2.14.3/FTL.TXT`, `GPLv2.TXT`, `LICENSE.TXT`.
- `deps/skiasharp/libSkiaSharp.dll`: SkiaSharp (MIT) with embedded Skia
  (BSD-3); see `plugins/awesome_wotlk/licenses/skiasharp.txt`, `skia.txt` and
  `deps/skiasharp/README.md`.

See [`CREDITS.md`](../../CREDITS.md) and [`README.md`](../../README.md).
