# crash_log — passive crash logger and file-access tracer (32-bit + 64-bit)

Diagnostic plugin that captures client crashes and traces which files the
client was reading when it died. It changes nothing about what the client
does: every hook calls the original and returns its exact result, the
exception filter chain is preserved, no packet is sent and no foreign code is
injected.

> Full implementation reference: [`../../docs/plugins/crash_log.md`](../../docs/plugins/crash_log.md).
> Current plugin version: **0.4.0** (see [`../../CHANGELOG.md`](../../CHANGELOG.md)).
>
> The 64-bit IAT fallback publishes the original implementation before it
> patches the first import slot, so a thread calling through a slot patched
> early in the module walk never enters the detour with a null original.

## Deliverables

The build produces both architectures from one plugin directory:

| Build | Deliverable | Client | Loader manifest | Output folder |
|---|---|---|---|---|
| 32-bit | `bin/x86/crash_log.dll` + `bin/x86/crash_log.ini` | stock x86 `Wow.exe` | `plugins.ini` | `Logs\Plugins\<stamp>_crash_logs\` |
| 64-bit | `bin/x64/crash_log_64.dll` + `bin/x64/crash_log_64.ini` | x64 clients (Waystone, `WowClient64`) | `plugins_64.ini` | `Logs\Plugins\<stamp>_crash_logs_64\` |

Output files in the matching folder (created on first attach; the
`<stamp>` prefix is the shared session timestamp and goes away with
`DateTime=0`, see Configuration):

- `session_YYYYMMDD_HHMMSS.log` — every observed event, written through the
  system cache and flushed before a crash report.
- `crash_YYYYMMDD_HHMMSS.txt` — full text report: exception, registers,
  instructions at the fault, stack scan, last 256 MPQ and on-disk opens,
  memory state, loaded modules.
- `crash_YYYYMMDD_HHMMSS.dmp` — minidump from the System32 `dbghelp.dll`.

The 64-bit files carry a `_64` suffix so both builds can share one game
folder without reading each other's config or mixing output folders.

## Install

1. Copy the matching DLL and ini beside the client executable (or into
   `plugins/` beside it):
   - 32-bit: `bin/x86/crash_log.dll`, `bin/x86/crash_log.ini`, list
     `crash_log = plugins\crash_log.dll` in `plugins.ini`.
   - 64-bit: `bin/x64/crash_log_64.dll`, `bin/x64/crash_log_64.ini`, list
     `crash_log = plugins\crash_log_64.dll` in `plugins_64.ini`.
2. Start the client. The session log and crash capture come up in `DllMain`
   (before the client's `main()`); hook installation happens on a worker
   thread off the loader lock.
3. Look in `Logs\Plugins\<stamp>_crash_logs\` / `..._crash_logs_64\` for the session
   log and any crash report or dump. `Enabled=0` skips trace-hook installation but crash capture
   and the session log stay active.

## Configuration

`crash_log.ini` / `crash_log_64.ini` beside the DLL, section `[crash_log]`:

| key | compiled default | shipped ini | meaning |
|---|---|---|---|
| `Enabled` | `1` | `1` | `0` skips trace hooks; crash capture/session log stay active |
| `LogMpqOpens` | `1` | `1` | `1` logs every MPQ-content open; `0` only failures |
| `LogCreateFile` | `1` | `1` | `1` logs every on-disk open; `0` only failures |
| `LogDbcHeaders` | `1` | `1` | dump the WDBC header once per table |
| `LogDbcReads` | `0` | `0` | per-read DBC trace, capped at 200,000 lines (slow) |
| `LogFolder` | `Logs\Plugins` | `Logs\Plugins` | log folder, relative to the client executable's folder (or absolute) |
| `DateTime` | `1` | `1` | prepend the shared session timestamp (`YYYYMMDD_HHMMSS`) to the output folder name |

`LogFolder` and `DateTime` are read in `DllMain` with a kernel32-only parser
(the profile API is not safe under the loader lock), so crash capture still
comes up first. A relative `LogFolder` resolves against the client
executable's folder; `DateTime=1` writes the session's own
`<stamp>_crash_logs\` / `<stamp>_crash_logs_64\` folder (the stamp is the
client process creation time in local time, `YYYYMMDD_HHMMSS`, identical for
the loader and every plugin of one run), `DateTime=0` writes the plain folder
shared across sessions.

The shipped ini logs out of the box: `LogMpqOpens`, `LogCreateFile` and
`LogDbcHeaders` are `1` (the compiled defaults), so the session log records
every MPQ-content open, every on-disk open and each DBC header. Set them to
`0` for a quieter normal-play log; the flight recorder and crash reporter are
always active and the crash report always contains the last 256 opens of each
kind. Enable `LogDbcReads=1` only for a short diagnostic run.

## What it captures

- **Vectored first-chance handler** — logs fatal-class exceptions the moment
  they are raised, even if the client later swallows them; returns
  `EXCEPTION_CONTINUE_SEARCH` so the client's handlers and any debugger still
  run.
- **Unhandled-exception filter** — one shot per process: flushes the session
  log, writes `crash_*.txt` and `crash_*.dmp`, then chains to the previously
  registered filter.
- **Silent-death hooks** — `ExitProcess` and `TerminateProcess` (non-zero exit
  logged with caller), plus `SetUnhandledExceptionFilter` protection.
- **MPQ content opens** — every open (or failure) with archive, flags, caller,
  name and result; the DBC loader's open path is traced too.
- **DBC headers and reads** — WDBC header (magic, rows, fields, record size,
  string block) parsed across the loader's 4-byte reads; optional capped
  per-read trace.
- **On-disk opens** — `CreateFileA` (both builds) and `CreateFileW` (64-bit),
  including failures such as missing `patch-*.MPQ` archives; the 64-bit build
  redacts `%USERPROFILE%` paths.

## Versioning

Both builds share `src/crash_log_version.h` (`0.4.0`, config/site format `1`).
The version is printed in the first line of the session log:

```text
[+     0 ms] [t=  36] crash_log: ---- crash_log (crash_log.dll) v0.4.0 ----
[+     0 ms] [t=  36] crash_log: ---- crash_log (crash_log_64.dll) v0.4.0 ----
```

Changes are recorded in [`../../CHANGELOG.md`](../../CHANGELOG.md).

## Build

Requires both MinGW-w64 cross-compilers (`i686-w64-mingw32-g++` and
`x86_64-w64-mingw32-g++`) and `make`:

```sh
make all        # bin/x86/crash_log.dll + .ini, bin/x64/crash_log_64.dll + .ini
make x86        # 32-bit only
make x64        # 64-bit only
make clean
```

On Debian/Ubuntu/WSL: `sudo apt install g++-mingw-w64-i686 g++-mingw-w64-x86-64 make`.
From the repository root, `make dist-x86` / `make dist-x64` build and stage
the matching architecture under `dist/<arch>/plugins/`. CI builds the two
architectures in separate jobs and uploads `wow-plugin-crash-log-x86` and
`wow-plugin-crash-log-x64`.

## Notes

- **32-bit**: hooks the verified stock 3.3.5a (build 12340) addresses
  (`0x0045FA10` core MPQ open, `0x00424B50` DBC open helper, `0x00422530`
  stream read dispatch) plus runtime-resolved `CreateFileA`; uses an EBP chain
  and raw ESP stack scan. Initializes from `DllMain` (no exported initializer;
  the x86 loader keeps DllMain-only plugins loaded).
- **64-bit**: no client address is compiled in — `SFile::OpenEx`,
  `SFileReadFile` and the DBC probe are resolved by signature and checked
  structurally (including the v0.9.2 `WowClient64` digest overload and read
  spellings); an unresolved site disables only the dependent hook. Uses a
  quiesced hook installer, an RSP return-address scan instead of an EBP chain,
  and exports `ModuleInitialize(HMODULE)` for [`loaders/x64`](../../loaders/x64/README.md).
- Both builds resolve `MiniDumpWriteDump` from `%SystemRoot%\System32\dbghelp.dll`
  by full path and never load a `dbghelp.dll` from the game folder.
