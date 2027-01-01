# crash_log — implementation reference

This document describes the dual-architecture `crash_log` plugin in
[`plugins/crash_log`](../../plugins/crash_log/README.md): what it captures,
how the two builds install their hooks, how they are configured, how the two
builds stay in sync, and the limitations of the current implementation.

---

## 1. Overview

`crash_log` captures client-side exceptions as early as the plugin loader can
inject, writes a self-contained text report and a minidump, and traces file
access so a startup crash leaves a diagnosis. It is observe-only: every hook
calls the original and returns its exact result, the exception filter chain is
preserved, no packet is sent and no foreign code is injected.

The plugin builds both architectures from one directory and one version header:

| File | Kind | Role |
|---|---|---|
| `bin/x86/crash_log.dll` | plugin DLL | 32-bit build, loaded by [`loaders/x86`](../loaders/x86.md) (`version.dll`) from `plugins.ini`. Stock 32-bit 3.3.5a (build 12340) addresses. |
| `bin/x86/crash_log.ini` | example config | Optional `[crash_log]` settings; defaults apply when absent. |
| `bin/x64/crash_log_64.dll` | plugin DLL | 64-bit build, loaded by [`loaders/x64`](../loaders/x64.md) (`VCRUNTIME140_1.dll`) from `plugins_64.ini`. Signature-resolved for Waystone and `WowClient64` images. |
| `bin/x64/crash_log_64.ini` | example config | Optional `[crash_log]` settings; defaults apply when absent. |

The 64-bit DLL, config and output folder carry a `_64` suffix, so both builds
can share one game folder without reading each other's config or mixing logs.
Both builds write under `Logs\Plugins\` beside the client executable by
default, each in its own session folder prefixed with the shared session
timestamp (`<stamp>_crash_logs\` / `<stamp>_crash_logs_64\`).

### Output

In `<LogFolder>\[<stamp>_]crash_logs\` (32-bit) or
`<LogFolder>\[<stamp>_]crash_logs_64\` (64-bit), where `LogFolder` defaults
to `Logs\Plugins` beside the client executable and `<stamp>` is the shared
session timestamp (see §4.1):

- `session_YYYYMMDD_HHMMSS.log` — every observed event, written through the
  system cache; the crash path flushes it before writing the report.
- `crash_YYYYMMDD_HHMMSS.txt` — text report: exception and fault region,
  registers, instructions at the fault, stack trace/scan, the last 256 MPQ
  content opens and 256 on-disk opens, memory state, loaded module map.
- `crash_YYYYMMDD_HHMMSS.dmp` — minidump from the System32 `dbghelp.dll`.

### Capture layers

1. **Vectored first-chance handler** — logs fatal-class exceptions as soon as
   they are raised, even ones the client later swallows with its own handlers.
   Re-entry is guarded by thread id; repeated faults at one address collapse
   into a counter; the first eight distinct first-chance lines are logged.
   Returns `EXCEPTION_CONTINUE_SEARCH`, so client handlers and debuggers still
   run.
2. **Unhandled-exception filter** — one shot per process: flushes the session
   log, writes the report and minidump, then chains to the filter registered
   before this DLL (e.g. `WowError`, another plugin).
3. **Silent-death hooks** — `ExitProcess` and `TerminateProcess` (non-zero exit
   code logged with caller/thread), plus a `SetUnhandledExceptionFilter` hook
   that remembers and chains any other filter so this DLL's filter stays the
   OS's entry point.

The session log and capture layers come up in `DllMain`, before the client's
`main()`. Hook installation happens on a worker thread off the loader lock.

---

## 2. Source map

```text
plugins/crash_log/
├── Makefile                 # builds bin/x86 and bin/x64 (all / x86 / x64 / clean)
├── README.md                # quick start
├── crash_log.ini            # 32-bit example config
├── crash_log_64.ini         # 64-bit example config
└── src/
    ├── crash_log_version.h  # shared plugin version + config/site format version
    ├── x86/                 # 32-bit build (monolithic sources)
    │   ├── crash_log.cpp    # DllMain: early log/capture, init thread, ini
    │   ├── crash_reporter.* # VEH, UEF, report, minidump, exit/SUEF hooks
    │   ├── mpq_trace.*      # MPQ open hooks, DBC headers/reads, CreateFileA
    │   ├── logger.*         # session log + 512-slot flight rings (last 256 reported)
    │   ├── detour.*         # verify-then-write E9 detour engine + islands
    │   └── mem_guard.h      # VirtualQuery-based safe reads
    ├── x64/                 # 64-bit build (modular)
    │   ├── entry.cpp        # DllMain early capture; ModuleInitialize(HMODULE)
    │   ├── core.*           # config, rings, WDBC accumulator, formatting, redaction
    │   ├── logger.*         # session log + 256-slot flight rings
    │   ├── sites.*          # signature resolution and structural checks
    │   ├── trace.*          # OpenEx/SFileReadFile/DBC tracing, CreateFileA/W
    │   ├── api.*            # runtime API hooks, forwarder following, IAT fallback
    │   ├── crash_reporter.* # VEH, UEF, x64 report, minidump, exit/SUEF hooks
    │   ├── memory.h         # guarded reads (VirtualQuery)
    │   └── hook64/          # x64 instruction decoder + trampoline + hook engine
    └── common/              # shared x64 helpers
        ├── pattern.h/.cpp   # wildcard byte-pattern compile/scan
        ├── detour.h/.cpp    # near thunk allocator, install mutex, E9 helpers
        └── plugin_names.h   # config name derived from the DLL name
```

---

## 3. Build

### Local build

```sh
cd plugins/crash_log
make all      # both architectures
make x86      # bin/x86/crash_log.dll + bin/x86/crash_log.ini
make x64      # bin/x64/crash_log_64.dll + bin/x64/crash_log_64.ini
make clean    # removes bin/
```

Requires both MinGW-w64 cross-compilers (`i686-w64-mingw32-g++` and
`x86_64-w64-mingw32-g++`) and GNU `make`. On Debian/Ubuntu/WSL:
`sudo apt install g++-mingw-w64-i686 g++-mingw-w64-x86-64 make`.

### Makefile flags

| Build | Flags | Purpose |
|---|---|---|
| x86 | `-std=c++17 -O2 -Wall -Wextra -m32 -D_WIN32_WINNT=0x0601` | C++17, warnings, 32-bit target |
| x86 link | `-m32 -shared -static -Wl,--enable-stdcall-fixup` | DLL, static runtime |
| x64 | `-std=c++17 -O2 -Wall -Wextra -m64 -ffunction-sections -fdata-sections -D_WIN32_WINNT=0x0601 -DUNICODE -D_UNICODE -D__USE_MINGW_ANSI_STDIO=1 -static -static-libgcc -static-libstdc++` | C++17, warnings, 64-bit target, `%llX`/`%zX` formatting pinned, static runtime |
| x64 link | `-shared -static -static-libgcc -static-libstdc++ -s -Wl,--gc-sections -Wl,--enable-auto-image-base -Wl,--nxcompat -Wl,--dynamicbase -Wl,--high-entropy-va` | DLL, stripped, section GC, NX/ASLR flags |

Both DLLs link `-static` so they depend only on system libraries (`KERNEL32`
and the toolchain's C runtime `msvcrt.dll` or UCRT `api-ms-win-crt-*` set).

### Deployment overlay

- `make dist-x86` builds the x86 loader and every plugin that exposes an
  `x86` target, then stages `dist/x86/plugins/crash_log.dll` and
  `dist/x86/plugins/crash_log.ini`.
- `make dist-x64` builds the x64 loader and every plugin's x64 target (or
  `all` for x64-only plugins), then stages `dist/x64/plugins/crash_log_64.dll`
  and `dist/x64/plugins/crash_log_64.ini`.

### CI

`.github/workflows/build.yml` builds the plugin in two jobs on `ubuntu-latest`:

- `build-mingw-x86-crash-log` — installs `g++-mingw-w64-i686`, runs
  `make x86` in `plugins/crash_log`, uploads `bin/x86/crash_log.dll` and
  `bin/x86/crash_log.ini` as `wow-plugin-crash-log-x86`.
- `build-mingw-x64-crash-log` — installs `g++-mingw-w64-x86-64`, runs
  `make x64` in `plugins/crash_log`, uploads `bin/x64/crash_log_64.dll` and
  `bin/x64/crash_log_64.ini` as `wow-plugin-crash-log-x64`.

---

## 4. Install and configuration

1. Copy the matching DLL and ini beside the client executable (or into
   `plugins/`).
2. Add one line to the matching loader manifest:
   - `plugins.ini`: `crash_log = plugins\crash_log.dll`
   - `plugins_64.ini`: `crash_log = plugins\crash_log_64.dll`
3. Start the client. The session log is created immediately; the session's
   `<stamp>_crash_logs\` / `<stamp>_crash_logs_64\` folder is created under
   `Logs\Plugins\` beside the client executable.

### `[crash_log]` keys (identical in both builds)

| Key | Compiled default | Shipped ini | Clamp / meaning |
|---|---|---|---|
| `Enabled` | `1` | `1` | `0` skips trace-hook installation; crash capture and session log stay active |
| `LogMpqOpens` | `1` | `1` | `1` logs every MPQ-content open to the session log; `0` only failures |
| `LogCreateFile` | `1` | `1` | `1` logs every on-disk open; `0` only failures |
| `LogDbcHeaders` | `1` | `1` | dump the WDBC header once per table |
| `LogDbcReads` | `0` | `0` | per-read DBC trace, capped at 200,000 lines |
| `LogFolder` | `Logs\Plugins` | `Logs\Plugins` | log folder, relative to the client executable's folder (or absolute) |
| `DateTime` | `1` | `1` | prepend the shared session timestamp (`YYYYMMDD_HHMMSS`) to the `crash_logs` / `crash_logs_64` folder name |

Both builds read the ini with `GetPrivateProfileIntA` from the DLL's own
folder (`crash_log.ini` / `crash_log_64.ini`); a missing file or key uses the
compiled default, and a present non-integer value reads as `0`. The two
logging keys (`LogFolder` / `DateTime`) are read separately in `DllMain` with
a kernel32-only parser (the profile API is not safe under the loader lock),
which is why crash capture still comes up first.

The shipped ini logs out of the box: `LogMpqOpens`, `LogCreateFile` and
`LogDbcHeaders` are `1` (the compiled defaults), so the session log records
every MPQ-content open, every on-disk open and each DBC header; set them to
`0` for a quieter normal-play log. The flight recorder and crash reporter stay
active either way and the report always contains the last 256 MPQ content
opens and 256 on-disk opens.

### 4.1 Log location (`log_paths.h`)

Both builds resolve the output folder with the shared header-only rule
(`src/common/log_paths.h`, namespace `wslogpath`):

- Default folder `<executable directory>\Logs\Plugins`, created on demand.
- `[crash_log]` `LogFolder=<folder>` — relative to the client executable's
  folder, or absolute; missing/empty means the default.
- `DateTime=1|0` (default `1`) — `1` writes the session's own
  `<stamp>_crash_logs\` / `<stamp>_crash_logs_64\` folder (the stamp is the
  client process creation time in local time, `YYYYMMDD_HHMMSS`, identical for
  the loader and every plugin of one run); `0` writes the plain folder, which
  is shared across sessions.

---

## 5. Implementation notes

### 32-bit build (`src/x86`)

The 32-bit build hooks four functions:

| Target | Address | Role |
|---|---|---|
| `SFileOpenFile` core MPQ open | `0x0045FA10` | every MPQ-content open (all `SFileOpenFileEx` wrappers funnel here) |
| open-stream-by-name (DBC loader helper) | `0x00424B50` | stream/handle attribution for the DBC read dispatch |
| stream read dispatch | `0x00422530` | WDBC header accumulation and capped per-read trace |
| `CreateFileA` | runtime-resolved | on-disk file opens, including failures |

Fixed client hooks are verified against the stock prologue bytes at install;
on a different client build the hook is skipped with a log line. The detour
engine relocates whole-instruction prologue templates, allocates near
islands, and chains through an existing `E9` hook. The crash report walks the
EBP chain and performs a raw ESP scan; redaction of `%USERPROFILE%` is not
implemented in this build. The 32-bit DLL has no exported initializer — it
initializes from `DllMain` and the x86 loader keeps DllMain-only plugins
loaded.

### 64-bit build (`src/x64`)

No client address is compiled in. At load `sites.cpp` resolves and
structurally verifies each site in the main module's `.text`:

| Site | How it is found | Structural check |
|---|---|---|
| `SFile::OpenEx` | derived from the unique public `SFileOpenFile` thunk's tail `E9` | prologue matches one of two measured shapes and the function calls the verified MPQ open site |
| `Mopaq::SFileOpenFileEx` wrapper + digest overload | signatures with Waystone, MSVC and v0.9.2 MSVC spellings | wrapper's first call names the digest overload; wrapper ends `add rsp,0x58; ret`; digest layout recorded |
| `SFileReadFile` read dispatch | unique signature with Waystone, MSVC and v0.9.2 MSVC spellings | stream-type switch `0..5` present (`ja rel8` or `ja rel32`) |
| DBC loader probe | WDBC magic compare | preceded by calls to both verified `OpenEx` and `SFileReadFile` sites |
| `CreateFileA` / `CreateFileW` | kernel32/kernelbase export, forwarders followed | first five bytes decode as whole instructions; inline hook or IAT fallback |

An unresolved, ambiguous or structurally different site is refused and only
its dependent hook is skipped.

The 64-bit build hooks `OpenEx` once (the public thunk and the DBC loader both
converge on it), `SFileReadFile`, and `CreateFileA`/`CreateFileW`. API hooks
prefer an inline patch through `hook64` (with `InstallQuiesced` suspending
other threads around the check and write, publishing the trampoline before
the entry jump) and fall back to patching loaded modules' IAT slots if the
inline prologue cannot be proven. The IAT fallback publishes the original
implementation before it patches the first slot (clearing it again only when
no slot was patched), so a thread calling through a slot patched early in the
walk never enters the detour with a null original. The hook engine also takes a per-process
install mutex, validates any existing `E9`/`EB` target as committed
executable memory before chaining, and flushes the instruction cache after
every write. The text report uses `CONTEXT64` registers, RIP-relative fault
reporting, an RSP return-address scan plus raw stack scan (no EBP-only
assumption), and `%USERPROFILE%` path redaction. `ModuleInitialize(HMODULE)`
starts the installer thread; `DllMain` performs only the early log/capture
setup.

---

## 6. Parity between the two builds

| Area | 32-bit | 64-bit | Status |
|---|---|---|---|
| Config keys / defaults / reader | 7 `[crash_log]` keys, `GetPrivateProfileIntA` (+ kernel32-only logging keys in DllMain) | same 7 keys, defaults, reader | in sync |
| Session log format | `[+ms] [t=tid] text\r\n`, system-cache writes, flush on crash | same, plus `%USERPROFILE%` redaction | in sync (x64 adds redaction) |
| Output files | `<stamp>_crash_logs\session_*.log`, `crash_*.txt`, `crash_*.dmp` | `<stamp>_crash_logs_64\` with the same names | in sync (folder suffixed) |
| Capture layers | VEH probe, UEF one-shot + chaining, exit/SUEF hooks | same | in sync |
| Report sections | exception/registers/code/EBP+ESP stack/256 MPQ+file rings/memory/modules | same with `CONTEXT64`, RSP+raw stack scan | in sync (arch-adapted) |
| Minidump | System32 `dbghelp.dll`, `MiniDumpWithIndirectlyReferencedMemory` → `MiniDumpNormal` | same | in sync |
| Flight rings | 512 slots allocated, report shows last 256 | 256 slots, report shows last 256 | in sync (effective) |
| MPQ open hook | two hooks: core open `0x0045FA10` + DBC open helper `0x00424B50` | one `OpenEx` hook + DBC probe verification | intentional difference |
| Read dispatch | fixed `0x00422530` | signature-resolved `SFileReadFile` | in sync (mechanism differs) |
| On-disk opens | `CreateFileA` only | `CreateFileA` + `CreateFileW` | x64 extra |
| Client site model | fixed stock 3.3.5a addresses with prologue checks | signature-resolved and structurally verified; fail-closed per hook | intentional difference |
| Detour engine | E9 engine with prologue templates, islands, chaining | `hook64` decoder/trampoline, quiesced install, chained-E9 validation, cross-DLL mutex | intentional difference |
| Stack trace | EBP chain + raw ESP scan | RSP return-address scan + raw stack scan | intentional difference |
| Entry point | DllMain-only (no export) | `ModuleInitialize(HMODULE)` + early DllMain capture | loader contract / arch limitation |
| Path redaction | none | `%USERPROFILE%` → `%USERPROFILE%` | x64 extra |

Both builds share the same version and feature set; changes to the config
contract, capture pipeline, report/dump contract or hook behavior should be
applied to both and covered by `src/crash_log_version.h`.

---

## 7. Safety and limitations

- **Observe-only.** Hooks call the original and return its exact result; the
  exception filter chain is preserved; no packet is sent, no client memory is
  patched, no foreign code is injected.
- **Crash-path discipline.** No heap allocation and no locks in the crash
  report writers; client pointers are read through `VirtualQuery`/guarded
  copies (`mem_guard.h` / `memory.h`). A fault inside the report leaves the
  one-shot flag set and chains onward so the text report stands.
- **32-bit addresses.** The x86 build assumes the verified stock 3.3.5a
  (build 12340) layout; fixed client hooks are prologue-verified and skipped
  on mismatch. The x64 build fails closed per site when signatures do not
  match.
- **dbghelp.** Both builds resolve `MiniDumpWriteDump` from
  `%SystemRoot%\System32\dbghelp.dll` by full path and never load a
  game-folder `dbghelp.dll`.
- **DBC per-read trace is slow.** A full startup reads DBCs four bytes at a
  time; `LogDbcReads=1` is capped at 200,000 lines and intended only for
  short diagnostic runs. The flight recorder and crash capture are independent
  of it.
- **64-bit stack trace is a scan, not an unwind.** No SEH-table or
  `StackWalk64` unwinding is attempted; the report says so and the minidump
  is the authoritative stack.
- **64-bit stream attribution is best effort.** The x64 stream object layout
  is not fully validated; a stream is identified as DBC by name or first-read
  WDBC magic, and an unattributable read is logged as an unknown stream.

---

## 8. Versioning

`src/crash_log_version.h` defines the shared plugin version
(`CRASH_LOG_VERSION_*`, currently `0.4.0`) and the config/site contract
version (`CRASH_LOG_SITE_FORMAT_VERSION`, currently `1`). The banner is the
first line of the session log in both builds:

```text
[+     0 ms] [t=  36] crash_log: ---- crash_log (crash_log.dll) v0.4.0 ----
[+     0 ms] [t=  36] crash_log: ---- crash_log (crash_log_64.dll) v0.4.0 ----
```

Versions and changes are recorded in [`CHANGELOG.md`](../../CHANGELOG.md);
provenance is in [`CREDITS.md`](../../CREDITS.md).
