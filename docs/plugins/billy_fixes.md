# billy_fixes — implementation reference

This document describes the 64-bit `billy_fixes` plugin in
[`plugins/billy_fixes`](../../plugins/billy_fixes/README.md): what it contains,
how it locates and verifies each site, how writes are applied and rolled back,
how it is configured, and the limitations of the current implementation.

---

## 1. Overview

The plugin builds one 64-bit x86-64 DLL plus an example config:

| File | Kind | Role |
|---|---|---|
| `bin/x64/billy_fixes_64.dll` | plugin DLL | Loaded by [`loaders/x64`](../loaders/x64.md) (`VCRUNTIME140_1.dll`) from `plugins_64.ini`. Carries seventeen independent fixes as signature-located byte writes into the running client's `.text`, `.rdata` and `.data`. |
| `bin/x64/billy_fixes_64.ini` | example config | Optional `[billy_fixes]` (`Enabled`, `DryRun`) and `[Fixes]` (one boolean per fix). Seed from the copy kept in `plugins/billy_fixes/`; defaults apply when absent. |

The plugin is **64-bit only** and targets 64-bit Waystone client builds
(`Waystone.exe` / `Wow64.exe`). It is a fresh x86-64 implementation against
the runtime image; no 32-bit client address or code is reused.

### What it does

Every fix is a short list of byte writes. Each write names one or more
candidate signatures (one per code-generation family), a section to scan, the
site kind, expected bytes, replacement bytes and an optional structural check.
At load the plugin resolves every enabled fix against the host's live
sections, verifies the bytes and checks before touching memory, and either
writes the whole fix or none of it.

Fixes are independent: an unrecognised site costs that one fix, not the whole
set. Each fix has its own `[Fixes]` switch, all on by default.

None of the changes modify the image on disk: the sites are found by signature
in memory and written once at `ModuleInitialize`; restart the client to remove
them.

---

## 2. Source map

```text
plugins/billy_fixes/
├── Makefile                  # MinGW-w64 x86_64 build (bin/x64/billy_fixes_64.dll + .ini copy)
├── README.md                 # quick start
├── billy_fixes_64.ini        # example config
└── src/
    ├── billy_fixes.cpp       # ModuleInitialize: path derivation, config, HostSection, Apply
    ├── billy_core.cpp        # engine: config parser, candidate resolution, checks, write/rollback
    ├── billy_core.h          # Spec/Config/Outcome/Site/Report types, HostSection declaration
    ├── fixes.def             # fix table: key, default, summary (X-macro)
    ├── writes.def            # write table: signatures, kinds, expected/replacement, checks
    ├── anchors.def           # named signatures referenced by call=/lea= checks
    ├── billy_fixes_version.h # plugin version + site format version
    └── common/
        ├── pattern.h/.cpp    # wildcard byte-pattern compile/scan
        ├── plugin_names.h    # config/log names derived from the DLL's own name
        ├── log_paths.h       # shared log-location rule (Logs\Plugins + stamp)
        └── log.h             # wslog logger (file + OutputDebugStringA)
```

| File | Responsibility |
|---|---|
| `src/billy_fixes.cpp` | exported `ModuleInitialize(HMODULE)`, banner, config load, `.text`/`.rdata`/`.data` resolution, `billy::Apply` |
| `src/billy_core.cpp` | `LoadConfig`, `Apply`, `HostSection`, candidate resolution, structural checks, `VirtualProtect` write, read-back, rollback, `FlushInstructionCache` |
| `src/billy_core.h` | `Section`, `Kind`, `FixSpec`, `WriteSpec`, `AnchorSpec`, `Config`, `Outcome`, `Module`, `Report` |
| `src/fixes.def` / `writes.def` / `anchors.def` | the single source of truth for fixes, writes and anchors |
| `src/billy_fixes_version.h` | plugin semantic version (`BILLY_FIXES_VERSION_*`) and site format version (`BILLY_FIXES_SITE_FORMAT_VERSION`) |
| `src/common/pattern.cpp` | signature compile/scan over a supplied buffer |
| `src/common/plugin_names.h` | `billy_fixes_64.ini` / `billy_fixes_64.log` names derived from the DLL path |
| `src/common/log_paths.h` | `wslogpath` log-location rule: default `Logs\Plugins\`, session stamp, `LogFolder` / `DateTime` keys (identical copy in every component) |
| `src/common/log.h` | `wslog` logger: timestamped lines appended to the resolved log file, mirrored to `OutputDebugStringA` |

The pattern engine, logger and name helpers are small self-contained helpers
vendored into `src/common/` so the component has no external dependencies. No
third-party source libraries are used.

---

## 3. Build

### Local build

```sh
cd plugins/billy_fixes
make all      # bin/x64/billy_fixes_64.dll + bin/x64/billy_fixes_64.ini
make clean    # removes bin/
```

Requires `x86_64-w64-mingw32-g++` and GNU `make` (Linux with
`g++-mingw-w64-x86-64`, MSYS2/WSL, or a native MinGW-w64 installation).

### Makefile flags

| Variable | Value | Purpose |
|---|---|---|
| `CXX` | `x86_64-w64-mingw32-g++` | 64-bit Windows cross-compiler |
| `CXXFLAGS` | `-std=c++17 -O2 -Wall -Wextra -m64 -ffunction-sections -fdata-sections -D_WIN32_WINNT=0x0601 -DUNICODE -D_UNICODE -static -static-libgcc -static-libstdc++` | Optimization, warnings, C++17, explicit 64-bit target, section GC, static MinGW runtime |
| `LDFLAGS` | `-shared -static -static-libgcc -static-libstdc++ -s -Wl,--gc-sections -Wl,--enable-auto-image-base -Wl,--nxcompat -Wl,--dynamicbase -Wl,--high-entropy-va` | DLL link, static runtime, strip (`-s`), gc-sections, NX/ASLR flags |

The DLL is linked `-static` so it has no dependency on `libstdc++-6.dll`,
`libgcc_s_*.dll` or `libwinpthread-1.dll`; only system DLLs remain (`KERNEL32`
and the toolchain's C runtime, which is `msvcrt.dll` or the UCRT
`api-ms-win-crt-*` set depending on the MinGW distribution — see the note in
[`docs/loaders/x86.md`](../loaders/x86.md#8-compatibility-and-constraints)).

### Deployment overlay

`make dist-x64` from the repository root builds every plugin and copies
`bin/x64/billy_fixes_64.dll` and `bin/x64/billy_fixes_64.ini` into
`dist/x64/plugins/`. The x64 loader stages `dist/x64/VCRUNTIME140_1.dll` and
`dist/x64/plugins_64.ini` in the same overlay (see
[`docs/architecture.md`](../architecture.md#deployment)).

### CI

`.github/workflows/build.yml` builds the plugin in the
`build-mingw-x64-billy-fixes` job on `ubuntu-latest`:

1. `apt-get install -y g++-mingw-w64-x86-64 make`
2. `make all` with `working-directory: plugins/billy_fixes`
3. Uploads `plugins/billy_fixes/bin/x64/billy_fixes_64.dll` and
   `plugins/billy_fixes/bin/x64/billy_fixes_64.ini` as the
   `wow-plugin-billy-fixes-x64` artifact.

### Versioning

The plugin is versioned so users can tell which build wrote a
`billy_fixes_64.log` and so a change can be tied to a documented release.

Everything lives in `src/billy_fixes_version.h`:

| Macro | Meaning |
|---|---|
| `BILLY_FIXES_VERSION_MAJOR` / `MINOR` / `PATCH` | Semantic version of the plugin (currently `0.5.0`). |
| `BILLY_FIXES_VERSION_STRING` | `"0.5.0"` — the same version as a string. |
| `BILLY_FIXES_SITE_FORMAT_VERSION` | Version of the site/model contract (currently `1`): the fix/write/anchor tables, the write kinds and structural checks, and the ini sections/keys. |

What the version follows (semantic versioning):

- **MAJOR** — incompatible changes to the plugin contract: the
  `ModuleInitialize` export name, logged banner/tooling-parsed lines, or the
  config sections/keys changing incompatibly.
- **MINOR** — backwards-compatible additions: new fixes or optional writes,
  new diagnostics, new optional config keys or behaviour.
- **PATCH** — fixes with no contract change.

`BILLY_FIXES_SITE_FORMAT_VERSION` is bumped independently (integer) when the
site/model contract changes incompatibly. It is documentation, not enforced at
runtime.

Where the version shows up:

- The first line of every `<stamp>_billy_fixes_64.log`:

  ```text
  [YYYY-MM-DD HH:MM:SS] [INFO] ---- billy fixes (billy_fixes_64.dll) v0.4.1 ----
  ```

- `CHANGELOG.md` at the repository root holds one entry per plugin version
  under the `billy_fixes (x64 plugin)` heading.
- There is no embedded Win32 `VERSIONINFO` resource; the header is the single
  source of truth.

Bump rules: change the macros, add a `CHANGELOG.md` entry under the matching
heading, and keep the version in the docs/samples in sync — all in the same
change.

---

## 4. The fix and write tables

The site table is data, not code: `fixes.def`, `writes.def` and `anchors.def`
are included by `billy_core.cpp` through X-macros, and nothing in the engine
names a fix, offset or byte string.

### `fixes.def`

One line per fix: key (used as the `[Fixes]` ini key and log prefix), default
state (`1` = on), and a one-line summary.

| # | key | writes | what it changes |
|---:|---|---|---|
| 3 | `ItemCache` | 1 | The item-cache refresh delay `add eax, 0x7530` (or the v0.9.2 `lea eax,[rcx+0x7530]` / v0.9.3 `add eax, 0x7530; mov [rbx+0x7c], ebp; mov r14d, ebp`) becomes `+ 0`: item changes are visible immediately instead of after 30 seconds. |
| 21 | `MpqNames` | 2 | The two patch-archive literals `patch-?.MPQ` and `patch-%s-?.MPQ` become `patch-*.MPQ` and `patch-%s-*.MPQ`; `?` matches one character, `*` matches any. |
| 22 | `LocalData` | 1 | The first `SFile` disk check call is dropped and its cleared locale becomes `-1`, so the second call uses the loose file path in `Data\`. |
| 33 | `AreaTrigger` | 1 | The area-trigger poll interval `mov ecx, 0x64` becomes `0x32`: 100 ms becomes 50 ms. |
| 37 | `GhostAttack` | 1 | The branch after the target lookup becomes unconditional, so a stored swing is discarded instead of replayed at an NPC that has evaded: no ghost attack. |
| 38 | `Naked` | 1 | `IsXRayVisionActive` returns 0 instead of reading the aura byte; other units are drawn with equipment. |
| 39 | `ForceReaction` | 1 | The one call to `CGReputationInfo::LeaveWorld` is replaced with five NOPs: force reaction survives `/reload`. Two anchor spellings: the tail-jump wrapper (Waystone / v0.9.2-8ce11531) and the full `CGReputationInfo::LeaveWorld` body on the other `WowClient64` releases; in both the site is the single `E8` caller inside `CGGameUI::LeaveWorld`. |
| 41 | `DeadChat` | 1 | The dead-state chat guard after `IsDeadOrGhost` becomes unconditional, so slash commands work while dead. A second signature covers the `WowClient64` guard in `Script_SendChatMessage` (query called through r12/r14, branch byte wildcarded). |
| 46 | `MaxChars` | 1 | The character-per-realm compare `0x0A` becomes `0xFF`: 10 becomes 255. The server must allow it. Three `cmp r8b,0x0A; cmovbe` register spellings cover the `WowClient64` `RealmConnection::HandleCharEnum` site (the immediate is wildcarded). |
| 55 | `FarClip` | 3 | New generation: the two clamped limits 791.667 and 1583.333 both become 10000. Old generation: the `727` limit becomes 10000, and two branches are forced onto that limit's path so the shared `2500` constant is never retargeted. The `183.333` minimum is untouched. |
| 56 | `Horizon` | 1 | The `horizonFarclipScale` callback's 6.0 cap is doubled twice at the clamp, so the maximum becomes 12. The minimum stays 3. |
| 57 | `EnvDetail` | 3 | New generation: the 0.5 load is replaced with a pass-through to the setter, removing both bounds. Old generation: a branch is NOPed and the whole 22-byte `[50, 150]` percent clamp is NOPed, so the raw value passes. A third, optional spelling covers the `WowClient64` unlock (the 4-byte `maxss` `F3 0F 5F C8` becomes the 4-byte `0F 28 C8 90` — `movaps xmm1,xmm0; nop`; the 1.5 ceiling is already absent from those exes). |
| 58 | `GroundDist` | 2 | The ground-effect distance cap 140.0 becomes 3166.667. On the old generation, a branch is forced onto its own 140 slot first, so the shared 500.0 load is never touched. |
| 63 | `BlueMoon` | 1 | A `DNPlanet` colour field 0x14 bytes before the anchored store is set to `-1`, restoring the blue moon. |
| 64 | `NoTransparency` | 1 | The first instruction of the opaque path becomes a jump over the transparency block, so the player character does not fade when the camera is close. |
| 19 | `Glue` | 2 | The folder guard keeps the `GlueXML` fallback instead of renaming local folders, and the signature check reports valid where that half exists. Both writes are optional: the folder guard exists on Waystone images only (the `WowClient64` releases dropped `DeleteInterfaceFiles`), and the signature check has two `WowClient64` spellings — first generation `memcmp` + `neg eax` and the recompiled bswap form that negates on the mismatch path only. |
| 72 | `CastBars` | 1 | The `StopNamePlateSpellbar` call is replaced with five NOPs, so the last target's nameplate cast bar survives a target change. A second signature covers the `WowClient64` `CGGameUI::ClearTarget` block with the extra global/bag-UI guards; its trailing `E8` at match `+0x45` is checked with `call=StopNamePlateSpellbar`. |

Writes marked optional are the two-generation halves and build-dependent
halves (Glue's folder guard, EnvDetail's unlock group): a build either carries
a write or legitimately does not. Absence is expected and skipped; a present
but ambiguous or wrong site still fails the fix hard.

### Write kinds

| kind | where the write lands |
|---|---|
| `Inline` | the signature match plus `offset` |
| `Rip` | a RIP-relative displacement inside the match, optionally biased to a nearby field; the target may be in another section (BlueMoon's `.data` tail) |
| `Caller` | the one `E8` call in the section whose destination is the anchor function (ForceReaction); if the signature matches more than once, exactly one match must have exactly one `E8` caller |
| `Callee` | a locator (or pipe-separated alternative locators, one per measured code-generator spelling) inside the function called by the wrapper's named `E8`; the search is bounded by the callee's own `.pdata` function extent within the window, so a wide window cannot spill into a neighbouring sibling function; exactly one wrapper whose callee carries the locator must pass (ItemCache) |

### Structural checks

| check | what it proves |
|---|---|
| `call=` | the targeted `E8` lands on the named anchor function |
| `landing=` | the replacement jump lands on the measured bytes |
| `lea=` | the RIP-relative `lea` at the site loads the named string anchor, telling two same-shape guards apart |
| `callee=` | the locator (or pipe-separated alternatives) matches exactly once in the first `window` bytes of the callee, clipped to its `.pdata` function extent |
| `float=` | the RIP-relative `movss` at the site loads the named float; when the signature matches more than once this selects the instance. A site already holding its replacement also passes, so a second pass still reports already applied. |

`float=` exists because three world-parameter callbacks and two EnvDetail
callbacks are built from the same compiler skeleton and differ only in the
constant they load. The check resolves the displacement through the host's
section table and compares the four bytes there, not an address.

### Generation families and shared constants

A fix may carry several candidate signatures for one logical write (`Naked`,
`MaxChars`, `GroundDist`, `FarClip`, `EnvDetail`) or optional half-writes
(`Glue`, the old-generation `FarClip` branches, `EnvDetail`). A build carries
only its generation's halves. The `WowClient64` releases add a second spelling
to six writes, each matched once per applicable release and zero times
elsewhere: `ForceReaction`, `DeadChat`, `MaxChars`, `CastBars`, `Glue` and
`EnvDetail`. Three fixes are already carried by those exes (`MpqNames`,
`FarClip`, `GroundDist`); their signatures or expected bytes do not match
there, so the fixes refuse instead of overwriting the newer value, and
`NoTransparency` is absent from those images, so that fix fails closed.

A constant in `.rdata` can have several callers. A write retargets a constant
only where the semantic target is single-use, and otherwise changes a branch
so the shared constant is never touched. FarClip's old-generation `2500` and
GroundDist's old-generation `500` are the two places this matters.

---

## 5. Engine behaviour

For one fix the engine:

1. **Resolves every group first**, against the image as it is when the fix
   starts. A group's signature is scanned over its named section; it must
   match exactly once, pass the `float=` discriminator when the callback
   skeleton is shared, or — for `Callee` — be the one wrapper whose callee
   carries the locator. The expected bytes must still be there, unless the
   site already holds its replacement. Each write's replacement must be the
   same length as its expected span — a shorter replacement would leave the
   tail of the original instruction behind as stray opcodes, a longer one
   would overwrite bytes nothing verified — so a mismatched row fails that fix
   closed at resolve time.
2. **Fails closed at the fix level.** If any non-optional group is absent,
   ambiguous, holds unexpected bytes, or fails a structural check, the fix
   writes nothing; the reason and the fix's key are logged. Optional groups
   that are absent are skipped instead.
3. **Recognises an applied fix.** If every live group already holds its
   replacement, the fix reports `already applied` and writes nothing. A few
   signatures contain the bytes their own write changes (`MpqNames`,
   `LocalData`, `CastBars`, `Glue`'s folder guard, the `ForceReaction`
   caller); those groups no longer match after the first pass, so a second
   `ModuleInitialize` reports `no match` for those fixes instead. Both are
   refusals to write.
4. **Builds replacement bytes before writing**, logs every `old -> new` line,
   and returns without writing under `DryRun=1`.
5. **Writes each site under `VirtualProtect`**, reads it back, restores the
   original protection and flushes the instruction cache. If a write or its
   readback fails, every site this fix already changed is restored; a
   half-applied fix is worse than one that refused from the start.

Fixes are applied in table order. No earlier fix's write overlaps a later
fix's signature or expected bytes, so a later signature still sees its
evidence. The engine also refuses two overlapping writes inside one fix,
because their rollback would be ambiguous.

Host sections are resolved from the running module's PE headers.
`HostSection()` uses `VirtualSize` (not `SizeOfRawData`) for `.data`, because
BlueMoon's colour field lives in the zero-fill tail beyond the raw data. A
missing `.rdata` or `.data` costs only the fixes that need it and is logged as
a warning; a missing `.text` stops everything.

---

## 6. Configuration

`billy_fixes_64.ini` beside the DLL, read once at `ModuleInitialize`:

```ini
[billy_fixes]
Enabled=1      ; 0 = skip the scan and every write
DryRun=0       ; 1 = locate and log every site, write nothing
LogFolder=Logs\Plugins  ; relative to the client exe's folder, or absolute
DateTime=1     ; 1 = <stamp>_billy_fixes_64.log under LogFolder, 0 = plain

[Fixes]
ItemCache=1
...            ; one key per fix, all on by default
```

- `Enabled` / `DryRun` accept `1`/`0` and `true`/`false`, `yes`/`no`,
  `on`/`off` (case-insensitive).
- Missing file, section or key leaves the compiled-in default in place.
- Malformed booleans fall back to that key's default and say so in the log.
- Unknown `[Fixes]` keys are named and ignored, so a typo cannot silently
  leave a fix at its default.

| key (`[billy_fixes]`) | default | meaning |
|---|---|---|
| `LogFolder` | `Logs\Plugins` | log folder, relative to the client executable's folder (or absolute) |
| `DateTime` | `1` | prepend the shared session timestamp (`YYYYMMDD_HHMMSS`) to the log file name |

There is no Lua or CVar setter.

---

## 7. Entry point, logging and diagnostics

The exported entry point is:

```cpp
extern "C" __declspec(dllexport) void ModuleInitialize(HMODULE self);
```

It derives the config name from `self` (`billy_fixes_64.ini` beside the DLL),
resolves the log path through `log_paths.h` (`Logs\Plugins\<stamp>_billy_fixes_64.log`
by default, moved by `[billy_fixes]` `LogFolder=` / `DateTime=0`), initialises
the logger, reads the config, resolves `.text` (required), `.rdata` and `.data` (optional warnings)
in the host, and calls `billy::Apply()`. `DllMain` does nothing; the loader
in `loaders/x64` calls `ModuleInitialize` with the module handle from its
worker thread outside the loader lock.

Header-only `wslog` (`src/common/log.h`) appends timestamped lines to the
resolved log file and mirrors them to `OutputDebugStringA`. The path comes
from `src/common/log_paths.h` (§7.1): `Logs\Plugins\` under the client
executable's folder by default, with the shared session timestamp prefixed
(`<stamp>_billy_fixes_64.log`); `[billy_fixes]` `LogFolder=` and `DateTime=0`
in `billy_fixes_64.ini` move it and drop the prefix:

```text
[YYYY-MM-DD HH:MM:SS] [LEVEL] message
```

Levels: `INFO`, `WARN`, `ERROR`. Writes are protected by a `CRITICAL_SECTION`;
the file is reopened per line so a crash cannot lose buffered output.

Typical log lines:

```text
[2026-12-26 10:25:00] [INFO] ---- billy fixes (billy_fixes_64.dll) v0.5.0 ----
[2026-12-26 10:25:00] [INFO] log file: C:\Games\Waystone\Logs\Plugins\20261226_102500_billy_fixes_64.log
[2026-12-26 10:25:00] [INFO] [billy_fixes] Enabled=1 DryRun=0, 17 of 17 fixes on (C:\Games\Waystone\billy_fixes_64.ini)
[2026-12-26 10:25:00] [INFO] host .text at 00007FF7A0100000 (..., RVA 0x1000), .rdata at ..., .data at ...
[2026-12-26 10:25:00] [INFO] [ItemCache] refresh delay at .text RVA 0x...: 30 75 00 00 -> 00 00 00 00
[2026-12-26 10:25:00] [INFO] [ItemCache] patched (1 site)
...
[2026-12-26 10:25:00] [INFO] billy_fixes finished: N applied, 0 already, 0 disabled, N skipped, 0 failed
```

Failure lines explain the refusal per fix: no candidate signature matched,
ambiguous match (candidate counts/RVAs), unexpected bytes, failed call/landing
/lea/callee/float check, dry-run result, or a write failure with rollback.

---

### 7.1 Log location

Every component resolves its log path with the same header-only rule
(`src/common/log_paths.h`, namespace `wslogpath`):

- Default folder `<executable directory>\Logs\Plugins`, created on demand.
- `[billy_fixes]` in `billy_fixes_64.ini`: `LogFolder=<folder>` (relative to
  the client executable's folder, or absolute; default `Logs\Plugins`) and
  `DateTime=1|0` (default `1`; `1` prepends the session stamp to the log file
  name, `0` writes the plain `billy_fixes_64.log`). A missing file or key means
  the default.
- The session stamp is the client process creation time in local time
  (`YYYYMMDD_HHMMSS`), identical for the loader and every plugin of one run.

## 8. Compatibility and constraints

- **Targets**: 64-bit World of Warcraft 3.3.5a client builds: Waystone
  (`Waystone.exe` / `Wow64.exe`) and the `WowClient64` releases; see the
  [64-bit client targets](../../README.md#64-bit-client-targets). On the
  `WowClient64` releases the table resolves twelve fixes (ItemCache,
  AreaTrigger, GhostAttack, Naked, ForceReaction, DeadChat, MaxChars,
  LocalData, BlueMoon, CastBars, Glue's signature check and EnvDetail),
  `MpqNames`, `FarClip` and `GroundDist` are already carried by the exe, and
  `NoTransparency` is absent there (the Waystone `SetMaxAlpha` transparency
  block does not exist in that implementation), so that fix fails closed.
- **64-bit only**: the stock 32-bit `Wow.exe` cannot load this DLL (the x64
  loader's PE machine check refuses it, and Windows would reject it in any
  case). No 32-bit build is included in this repository.
- **Load mechanism**: loaded by the x64 `VCRUNTIME140_1.dll` proxy loader in
  `loaders/x64`, or equivalent; requires `ModuleInitialize` to be called with
  the module handle.
- **No unload path**: the writes stay until process exit; restart the client
  to remove them.
- **Side effects kept**: Glue's unsigned-addon behavior (the signature check
  passes, and the folder guard keeps the `GlueXML` fallback), MaxChars'
  server requirement and FarClip's performance cost are kept as in the
  reference patch descriptions.
- **Generation-specific writes**: a build carries one generation's halves;
  missing optional writes are expected and logged as skipped.
- **Shared constants**: writes never retarget a shared constant; they force
  branches onto the single-use slot instead (see §4).
- **Signature drift**: a future client rebuild that changes the bytes around
  a site causes that fix to fail closed (skip with a reason) rather than
  patching the wrong bytes.
- **Thread activity**: the plugin writes once early at load, before the
  client's own code has had time to use these sites; this has not been
  measured in a live client.
- **Live client**: not run inside a real `Waystone.exe` / `Wow64.exe` here;
  in-game effects of every fix remain unobserved in this repository.
- **Verification in this repository**: the DLL builds with MinGW-w64 x86_64,
  is PE32+ x86-64, exports `ModuleInitialize` and imports only system DLLs.
  The decision engine was exercised against synthetic images in a throwaway
  host (178 assertions: every table write patches, the table invariant that
  each replacement is the same length as its expected span, every alternate candidate
  of a logical-write group patches on its own synthetic image, second pass
  writes nothing, negative cases, callee function-bounds checks and config
  fallbacks); the
  plugin entry was smoke-tested under Wine (banner, config load, scan, per-fix
  skip logging).

---

## 9. Extending

- **New fix**: add a `BILLY_FIX(...)` line in `src/fixes.def`, one or more
  `BILLY_WRITE(...)` lines in `src/writes.def` (plus any anchor lines in
  `src/anchors.def`), add the key to `billy_fixes_64.ini`, document it in §4
  and the README table, and bump `BILLY_FIXES_VERSION_MINOR`.
- **New write kind or check**: extend `Kind` / `WriteSpec` in
  `src/billy_core.h`, implement it in `Candidates()`/`Check()` in
  `src/billy_core.cpp`, document it in §4, and bump
  `BILLY_FIXES_SITE_FORMAT_VERSION` (or `MAJOR` for a breaking contract).
- **New ini key**: add it to `Config`, parse it in `LoadConfig()`, document
  it in §6 and the example `.ini`, and bump `BILLY_FIXES_VERSION_MINOR`.
- **Different shared pattern/log behaviour**: change `src/common/`; these
  files are self-contained helpers within the plugin — keep them in sync if
  they are copied into another component.
- **Version bump**: update `src/billy_fixes_version.h`, add a `CHANGELOG.md`
  entry under `## billy_fixes (x64 plugin)`, and update the docs in the same
  change.

### Provenance

Loosely based on Billy Hoyle's default patch selection in
[St0nys-AIO-WoW-EXE-Patcher](https://github.com/Raz0r1337/St0nys-AIO-WoW-EXE-Patcher)
(MIT, Copyright © 2026 St0ny) for the 32-bit client. The fixes are the same
behaviours implemented as signature-located in-memory writes for the 64-bit
client; no file offset from the 32-bit patcher is compiled into this DLL.
This component contains only the 64-bit plugin DLL. See
[`CREDITS.md`](../../CREDITS.md).
