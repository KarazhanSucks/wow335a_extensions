# Changelog

Notable changes to the loaders and plugins in this repository. Each
component is versioned independently: the x86 loader's version lives in
`loaders/x86/src/common/loader_version.h`, the x64 loader's version in
`loaders/x64/src/common/loader_version.h` and each plugin's version in
`plugins/<name>/src/<name>_version.h`. Each is logged at startup in the first
line of its own log (`dll_loader.log` / `dll_loader_64.log` /
`global_wtf_64.log` / `mail_fix_64.log` / `billy_fixes_64.log`).

## billy_fixes (x64 plugin)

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
- `plugins_64.ini` example uses the `_64` folder-sharing convention with the
  x86 `version.dll` loader so both proxies can share one client folder.

## x86 loader

### 0.1.0 — 2026-12-24

- Initial versioned release of the `version.dll` proxy loader.
- Proxies the 17 system `version.dll` exports to the real
  `SysWOW64\version.dll` / `System32\version.dll` and resolves them lazily if
  the system DLL could not be loaded at attach time.
- Loads plugins from `plugins.ini` on a worker thread outside the loader
  lock, strictly in manifest order.
- `plugins.ini` (manifest format 1): INI-only, `key = value` entries in the
  `[plugins]` section; supports `#`, `;` and `//` comments, inline comments,
  quoted values, relative/absolute paths and `dll:EntryPoint`.
- Auto-detects exported initializers (`ModuleInitialize`, `InitMod`,
  `Initialize`, `Init`, `InitPlugin`, `InitializePlugin`, `InitModule`,
  `OnModuleLoad`, `Start`, `Entry`, `Main`) or calls an explicit entry
  point; `:none` skips initialization for DllMain-only plugins.
- Minimal thread-safe `dll_loader.log` writer with Win32 error formatting.
- Builds with MinGW-w64 i686 (`make all`) into `bin/version.dll` and
  `bin/plugins.ini`.
