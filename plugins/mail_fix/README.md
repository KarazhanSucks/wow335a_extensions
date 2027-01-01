# mail_fix — mailbox throttle plugin (x64 / 64-bit only)

Removes the client's 60-second mailbox refresh throttle. The stock client
stores `now + 60000` into `CGMailInfo::m_nextUpdateTime` at the end of
`Script_CheckInbox`, so a second refresh inside that minute only re-signals
the UI event. This plugin finds that instruction by signature in the running
client, verifies its structure, and rewrites the immediate to the configured
cooldown (default 1000 ms, minimum 1 ms).

> Full implementation reference: [`../../docs/plugins/mail_fix.md`](../../docs/plugins/mail_fix.md).
> Loosely based on patch #39 of St0nys-AIO-WoW-EXE-Patcher; see
> [`../../CREDITS.md`](../../CREDITS.md).
> Current plugin version: **0.2.0** (see [`../../CHANGELOG.md`](../../CHANGELOG.md)).

## Deliverable

The build produces a 64-bit DLL and an optional example config in `bin/x64/`:

- **`mail_fix_64.dll`** — the plugin (loaded by the x64
  `VCRUNTIME140_1.dll` loader in [`loaders/x64`](../../loaders/x64/README.md),
  listed in `plugins_64.ini`).
- **`mail_fix_64.ini`** — example `[mail_fix]` config, copied from
  [`mail_fix_64.ini`](mail_fix_64.ini). Optional: without it the compiled-in
  defaults (`Enabled=1`, `DryRun=0`, `CooldownMs=1000`) apply.

There is no 32-bit build. By default the plugin writes
`<stamp>_mail_fix_64.log` under `Logs\Plugins\` beside the client executable
(`<stamp>` is the shared session timestamp, the client's start time in local
time). `LogFolder=` in `mail_fix_64.ini` moves it (relative to the executable,
or absolute) and `DateTime=0` writes the plain `mail_fix_64.log`.

## Install

1. Copy `bin/x64/mail_fix_64.dll` (and optionally `bin/x64/mail_fix_64.ini`)
   next to the client executable (`Waystone.exe` or `WowClient64.exe`), or
   into `plugins/` beside it.
2. List it in `plugins_64.ini`:

```ini
[plugins]
mail_fix = plugins\mail_fix_64.dll
```

3. Start the client. `<stamp>_mail_fix_64.log` under `Logs\Plugins\`
   records the resolved site, the structural checks, the old/new immediate and
   the outcome.

## Configuration

`mail_fix_64.ini` beside the DLL, section `[mail_fix]`:

| key | default | meaning |
|---|---|---|
| `Enabled` | `1` | `0` = scan nothing and patch nothing |
| `DryRun` | `0` | `1` = locate, verify and log; write nothing |
| `CooldownMs` | `1000` | milliseconds added to the current time; `1..600000` |
| `LogFolder` | `Logs\Plugins` | log folder, relative to the client executable's folder (or absolute) |
| `DateTime` | `1` | prepend the shared session timestamp (`YYYYMMDD_HHMMSS`) to the log file name |

`CooldownMs=1` is exact parity with the stock file patch; `1000` is the
documented safety floor. Missing files or malformed values fall back to
defaults and log why. `Enabled`/`DryRun` also accept `true`/`false`,
`yes`/`no`, `on`/`off`.

### What this does and does not do

This removes the throttle. It does **not** poll: the stock FrameXML calls
`CheckInbox()` on `MAIL_SHOW` and on pagination, not on a timer, so continuous
refresh while the mailbox stays open still needs a Lua addon or another
caller. The in-flight guard is left intact, so the request rate is bounded by
the server round trip as well as by `CooldownMs`.

## Versioning

The plugin version is defined in `src/mail_fix_version.h` (`0.2.0`, site
format `1`) and printed in the first line of `<stamp>_mail_fix_64.log`:

```text
[YYYY-MM-DD HH:MM:SS] [INFO] ---- mail fix (mail_fix_64.dll) v0.2.0 ----
```

Changes are recorded in [`../../CHANGELOG.md`](../../CHANGELOG.md).

## Build

Requires a 64-bit MinGW-w64 toolchain (`x86_64-w64-mingw32-g++`) and `make`.
On Debian/Ubuntu/WSL:

```sh
sudo apt install g++-mingw-w64-x86-64 make
make all          # bin/x64/mail_fix_64.dll + bin/x64/mail_fix_64.ini
make clean
```

From the repository root, `make dist-x64` builds the plugin alongside the x64
loader and stages `dist/x64/plugins/mail_fix_64.dll` and
`dist/x64/plugins/mail_fix_64.ini`; see
[`../../docs/architecture.md`](../../docs/architecture.md#deployment).
CI (`.github/workflows/build.yml`) builds the plugin and uploads it as the
`wow-plugin-mail-fix-x64` artifact.

## Notes

- 64-bit x86-64 clients only (Waystone and `WowClient64`); the stock 32-bit
  client needs a separate 32-bit build, which is not part of this repository.
- The plugin fails closed: it refuses to patch if the signature is missing or
  ambiguous, the two store targets are not adjacent, an unambiguous in-flight
  guard names a different field, or the current immediate is neither
  `0xEA60` nor the configured `CooldownMs`.
- Already patched to `1` by a fixed-offset patcher? Set `CooldownMs=1` to
  adopt that state; otherwise the unrecognised value is refused.
- `ModuleInitialize(HMODULE)` is the export the loader calls; `DllMain` does
  not patch.
- The DLL imports only system DLLs (`KERNEL32` and the toolchain's C runtime)
  — no MinGW runtime DLLs.
- In-memory `.text` modification; server-side policy and anti-cheat
  considerations apply — see the full reference.
- Licensed under the WTFPL+ — see [`../../LICENSE`](../../LICENSE).
