# billy_fixes — Billy Hoyle's patch set (x64 / 64-bit only)

In-memory implementation of Billy Hoyle's default selection of patches from
St0nys-AIO-WoW-EXE-Patcher. Each fix is a signature-located byte write applied
once at load; every fix has its own switch in the config file.

> Full implementation reference: [`../../docs/plugins/billy_fixes.md`](../../docs/plugins/billy_fixes.md).
> Loosely based on the Billy Hoyle default patch selection in
> St0nys-AIO-WoW-EXE-Patcher; see [`../../CREDITS.md`](../../CREDITS.md).
> Current plugin version: **0.5.0** (see [`../../CHANGELOG.md`](../../CHANGELOG.md)).

## Deliverable

The build produces a 64-bit DLL and an optional example config in `bin/x64/`:

- **`billy_fixes_64.dll`** — the plugin (loaded by the x64
  `VCRUNTIME140_1.dll` loader in [`loaders/x64`](../../loaders/x64/README.md),
  listed in `plugins_64.ini`).
- **`billy_fixes_64.ini`** — example config, copied from
  [`billy_fixes_64.ini`](billy_fixes_64.ini). Optional: without it every
  fix uses its compiled-in default (`Enabled=1`, `DryRun=0`, all 17 fixes on).

There is no 32-bit build. By default the plugin writes
`<stamp>_billy_fixes_64.log` under `Logs\Plugins\` beside the client
executable (`<stamp>` is the shared session timestamp, the client's start time
in local time). `LogFolder=` in `billy_fixes_64.ini` moves it (relative to the
executable, or absolute) and `DateTime=0` writes the plain
`billy_fixes_64.log`.

## Install

1. Copy `bin/x64/billy_fixes_64.dll` (and optionally
   `bin/x64/billy_fixes_64.ini`) next to the client executable, or into
   `plugins/` beside it.
2. List it in `plugins_64.ini`:

```ini
[plugins]
billy_fixes = plugins\billy_fixes_64.dll
```

3. Start the client. `<stamp>_billy_fixes_64.log` under `Logs\Plugins\`
   records every fix's outcome, the resolved addresses, and every `old -> new`
   byte pair.

## Configuration

`billy_fixes_64.ini` beside the DLL, read once at load:

```ini
[billy_fixes]
Enabled=1      ; 0 = skip the scan and every write
DryRun=0       ; 1 = locate and log every site, write nothing
LogFolder=Logs\Plugins  ; relative to the client exe's folder, or absolute
DateTime=1     ; 1 = <stamp>_billy_fixes_64.log under LogFolder, 0 = plain

[Fixes]
ItemCache=1
AreaTrigger=1
GhostAttack=1
Naked=1
ForceReaction=1
DeadChat=1
MaxChars=1
NoTransparency=1
MpqNames=1
LocalData=1
BlueMoon=1
CastBars=1
Glue=1
FarClip=1
Horizon=1
EnvDetail=1
GroundDist=1
```

- `Enabled` and `DryRun` accept `1`/`0` and `true`/`false`, `yes`/`no`,
  `on`/`off` (case-insensitive).
- Each `[Fixes]` key is a boolean; every fix ships on, matching Billy's
  default preset.
- Missing file, section or key falls back to the compiled-in default.
  Malformed booleans fall back per key and are logged. Unknown `[Fixes]` keys
  are named and ignored so a typo cannot silently leave a fix at its default.

### The seventeen fixes

| # | key | what it changes |
|---:|---|---|
| 3 | `ItemCache` | Item-cache refresh delay `30000 ms` becomes `0`. |
| 21 | `MpqNames` | Patch archive literals `patch-?.MPQ` / `patch-%s-?.MPQ` become `*` wildcards. |
| 22 | `LocalData` | Loose files under `Data\` are used (`locale = -1`, SFile disk check bypassed). |
| 33 | `AreaTrigger` | Area-trigger poll interval `100 ms` becomes `50 ms`. |
| 37 | `GhostAttack` | Branch after the target lookup becomes unconditional: no ghost attack on an evaded NPC. |
| 38 | `Naked` | `IsXRayVisionActive` returns 0 instead of reading the aura byte. |
| 39 | `ForceReaction` | `CGReputationInfo::LeaveWorld` call is replaced with NOPs: force reaction survives `/reload`. |
| 41 | `DeadChat` | Dead-state chat guard becomes unconditional: slash commands work while dead. |
| 46 | `MaxChars` | Character-per-realm compare `10` becomes `255` (server must allow it). |
| 55 | `FarClip` | Farclip caps rise to 10000 yards (generation-specific writes; shared constants are not retargeted). |
| 56 | `Horizon` | `horizonFarclipScale` cap rises from `6` to `12`. |
| 57 | `EnvDetail` | `environmentDetail` passes through instead of clamping to `0.5..1.5` (generation-specific writes). |
| 58 | `GroundDist` | Ground-effect distance cap rises from `140` to `3166.667` (generation-specific writes). |
| 63 | `BlueMoon` | `DNPlanet` colour field set to `-1`, restoring the blue moon. |
| 64 | `NoTransparency` | Player character does not fade when the camera is close. |
| 19 | `Glue` | Keeps the `GlueXML` folder fallback and passes the signature check where present (one optional write). |
| 72 | `CastBars` | Keeps the last target's nameplate cast bar when the target changes. |

A write marked optional is a second code-generation half: a build either
carries it or legitimately does not. Absence is expected and skipped; a
present but ambiguous or wrong site still fails the whole fix.

## Versioning

The plugin version is defined in `src/billy_fixes_version.h` (`0.5.0`, site
format `1`) and printed in the first line of `<stamp>_billy_fixes_64.log`:

```text
[YYYY-MM-DD HH:MM:SS] [INFO] ---- billy fixes (billy_fixes_64.dll) v0.5.0 ----
```

Changes are recorded in [`../../CHANGELOG.md`](../../CHANGELOG.md).

## Build

Requires a 64-bit MinGW-w64 toolchain (`x86_64-w64-mingw32-g++`) and `make`.
On Debian/Ubuntu/WSL:

```sh
sudo apt install g++-mingw-w64-x86-64 make
make all          # bin/x64/billy_fixes_64.dll + bin/x64/billy_fixes_64.ini
make clean
```

From the repository root, `make dist-x64` builds the plugin alongside the x64
loader and stages `dist/x64/plugins/billy_fixes_64.dll` and
`dist/x64/plugins/billy_fixes_64.ini`; see
[`../../docs/architecture.md`](../../docs/architecture.md#deployment).
CI (`.github/workflows/build.yml`) builds the plugin and uploads it as the
`wow-plugin-billy-fixes-x64` artifact.

## Notes

- 64-bit x86-64 clients only; the stock 32-bit client needs a separate 32-bit
  build, which is not part of this repository.
- No client address is compiled in: every site is found by signature at load
  and verified before writing; nothing is guessed. The `Callee` locator search
  is bounded by the callee's own PE exception-table (`.pdata`) function extent,
  so the wide window used for newer builds cannot spill into a sibling
  function.
- Candidate signatures cover several client code-generation families,
  including the `WowClient64` spellings for `ForceReaction`, `DeadChat`,
  `MaxChars`, `CastBars`, `Glue` and `EnvDetail`; where a `WowClient64` exe
  already carries a fix (`MpqNames`, `FarClip`, `GroundDist`) the signature or
  expected bytes do not match and the fix refuses rather than overwriting it,
  and `NoTransparency` is absent there so that fix fails closed.
- Every write's replacement must be the same length as its expected span; a
  shorter replacement would leave the tail of the original instruction behind
  as stray opcodes, so a mismatched row fails that fix closed at resolve time.
- Fixes fail closed independently: one unrecognised site costs one fix, not
  the whole set; a write failure rolls back the bytes that fix already wrote.
- A second `ModuleInitialize` rewrites nothing (`already applied` or `no
  match`, depending on whether the signature covers the changed bytes).
- `ModuleInitialize(HMODULE)` is the export the loader calls; `DllMain` does
  not patch. There is no unload path: restart the client to remove the fixes.
- The DLL imports only system DLLs (`KERNEL32` and the toolchain's C runtime)
  — no MinGW runtime DLLs.
- In-memory `.text`/`.rdata`/`.data` modification; server-side policy and
  anti-cheat considerations apply — see the full reference.
- Licensed under the WTFPL+ — see [`../../LICENSE`](../../LICENSE).
