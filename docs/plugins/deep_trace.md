# deep_trace — implementation reference

This document describes the dual-architecture `deep_trace` plugin in
[`plugins/deep_trace`](../../plugins/deep_trace/README.md): what it records,
how the two builds locate their hooks, how they are configured, how the two
builds stay in sync, and the limitations of the current implementation.

---

## 1. Overview

`deep_trace` is a **passive execution tracer**. It observes; it does not act.
No hook changes a return value, sends a packet, executes a server module,
calls a Warden module entry point, or writes client memory. Every detour calls
the original through a trampoline and returns that call's exact result
(including the last-error value).

The plugin builds both architectures from one directory and one version header:

| File | Kind | Role |
|---|---|---|
| `bin/x86/deep_trace.dll` | plugin DLL | 32-bit build, loaded by [`loaders/x86`](../loaders/x86.md) (`version.dll`) from `plugins.ini`. Stock 32-bit 3.3.5a (build 12340) addresses. |
| `bin/x86/deep_trace.ini` | example config | Optional `[deep_trace]` settings; defaults apply when absent. |
| `bin/x64/deep_trace_64.dll` | plugin DLL | 64-bit build, loaded by [`loaders/x64`](../loaders/x64.md) (`VCRUNTIME140_1.dll`) from `plugins_64.ini`. Signature-resolved for Waystone and `WowClient64` images. |
| `bin/x64/deep_trace_64.ini` | example config | Optional `[deep_trace]` settings; defaults apply when absent. |

The 64-bit DLL, config and log file carry a `_64` suffix, and each build
derives its config/log names from its own DLL name, so both builds can share
one game folder without reading each other's config or appending to each
other's log. Both write under `Logs\Plugins\` beside the client executable
by default, each file prefixed with the same session timestamp.

### What it records

- **Handler table** — reads the live `CNetClient` connection, its netstate
  and its message-handler table; dumps the slots for `0x02E6` (inbound
  Warden), `0x02E7` (outbound Warden), the channel opcodes (`0x04FC`,
  `0x0503`) and admission/world-entry opcodes at netstate 5, on disconnect
  and on manual request.
- **Warden host state** — sampled every 250 ms, one line per change, plus one
  at disconnect. The 32-bit build reads the five-global state block
  (`pending/active/client/moduleData/size`). The 64-bit build resolves the
  Warden critical section and last-processed timestamp by signature and
  reports the remaining host fields as `unavailable` rather than inventing
  them.
- **Allocations** — `VirtualAlloc`, `VirtualProtect`, `VirtualFree`.
  Executable protections are always logged; non-executable allocations only
  when `LogLargeAllocations=1` and above `LargeAllocThreshold`.
- **Threads** — `CreateThread`: start address, parameter, handle, caller.
- **Module/API resolution** — `LoadLibraryA/W` and interesting
  `GetProcAddress` calls (plus any `GetProcAddress` from non-module/generated
  code).
- **Sockets (metadata only)** — `recv`, `send`, `WSARecv`, `WSASend`,
  `WSAGetOverlappedResult`, `closesocket`. Payload bytes are never recorded.
- **Disconnect snapshot** — on leaving netstate 5 for 2 (or the intermediate
  6 the 64-bit disconnect writes first), lists non-image executable regions
  with base/size/protection/type and an FNV-1a hash of the first 256 bytes.
- **Environment** — exe path, command line (password-like tokens redacted),
  parent process, OS, and module list at startup; periodic heartbeat.
- **Freeze watchdog** (`LogFreezes=1`) — hooks `user32!PeekMessageA(NULL, …)`
  as the main-thread pump heartbeat and runs a watchdog thread. A stall longer
  than `FreezeThresholdMs` is sampled (registers, frame chain, raw stack
  return-address candidates as `module+offset`), and the stall duration is
  logged when the pump resumes.
- **Async file-read waits** (`LogAsyncReads=1`) — hooks the client's
  `AsyncFileReadWait` / `AsyncFileReadWaitAll` and logs waits at or above
  `AsyncReadThresholdMs` with the request path where available.

`DeepTraceDiagnoseNow` is exported by both builds for an on-demand handler
dump and executable snapshot (used by test hosts; the loaders never call it).

---

## 2. Source map

```text
plugins/deep_trace/
├── Makefile                 # builds bin/x86 and bin/x64 (all / x86 / x64 / clean)
├── README.md                # quick start
├── deep_trace.ini           # 32-bit example config
├── deep_trace_64.ini        # 64-bit example config
└── src/
    ├── deep_trace_version.h # shared plugin version + config/site format version
    ├── x86/                 # 32-bit build (monolithic tracer + 32-bit detour engine)
    │   ├── deep_trace.cpp   # ModuleInitialize(), hooks, sampler, logger, config
    │   ├── detour.h/.cpp    # verify-then-write E9 detour engine + islands
    ├── x64/                 # 64-bit build (modular tracer + signature sites)
    │   ├── entry.cpp        # ModuleInitialize(HMODULE), DeepTraceDiagnoseNow
    │   ├── settings.cpp     # paths derived from the DLL name, ini read
    │   ├── config.h/.cpp    # portable ini parser, defaults, clamps
    │   ├── sites.h/.cpp     # signature resolution and structural site checks
    │   ├── hooks.h/.cpp     # import/API hooks and async-read game hooks
    │   ├── trace.h/.cpp     # worker thread: sampler, heartbeats, handler dumps
    │   ├── freeze.h/.cpp    # main-thread freeze watchdog (x64)
    │   ├── environment.h/.cpp # startup environment and module list
    │   ├── events.h/.cpp    # event predicates (pure, testable)
    │   ├── model.h/.cpp     # allocation ring, net tracker, Warden sample
    │   ├── core.h/.cpp      # redaction, hashing, byte-shape predicates
    │   ├── owncode.h/.cpp   # ranges of the tracer's own thunks/trampolines
    │   ├── memory.h/.cpp    # safe reads, image ranges, module snapshots
    │   ├── runtime.h/.cpp   # shared runtime state and caches
    │   ├── logger.h/.cpp    # append-only capped log file
    │   ├── report.h/.cpp    # fixed-buffer log line builders
    │   └── hook64/          # x64 hook engine
    │       ├── decode.h/.cpp     # bounded x86-64 prologue decoder
    │       ├── trampoline.h/.cpp # prologue relocation / trampoline builder
    │       └── hook.h/.cpp       # E9 detour install with chained-E9 validation
    └── common/              # shared helpers (x86 + x64)
        ├── pattern.h/.cpp   # wildcard byte-pattern compile/scan/RIP helpers
        ├── detour.h/.cpp    # near thunk allocator, install mutex, E9 helpers
        ├── plugin_names.h   # config/log names derived from the DLL name
        └── log_paths.h      # shared log-location rule (Logs\Plugins + stamp)
```

The pattern engine, detour allocator and name helpers are vendored into
`src/common/` so the plugin has no external dependencies.

---

## 3. Build

### Local build

```sh
cd plugins/deep_trace
make all      # both architectures
make x86      # bin/x86/deep_trace.dll + bin/x86/deep_trace.ini
make x64      # bin/x64/deep_trace_64.dll + bin/x64/deep_trace_64.ini
make clean    # removes bin/
```

Requires both MinGW-w64 cross-compilers (`i686-w64-mingw32-g++` and
`x86_64-w64-mingw32-g++`) and GNU `make`. On Debian/Ubuntu/WSL:
`sudo apt install g++-mingw-w64-i686 g++-mingw-w64-x86-64 make`.

### Makefile flags

| Build | Flags | Purpose |
|---|---|---|
| x86 | `-std=c++17 -O2 -Wall -Wextra -m32 -fno-omit-frame-pointer -D_WIN32_WINNT=0x0601` | C++17, warnings, 32-bit target, frame pointers kept for the freeze sampler |
| x86 link | `-m32 -shared -static -Wl,--enable-stdcall-fixup -lws2_32` | DLL, static runtime, ws2_32 hooks |
| x64 | `-std=c++17 -O2 -Wall -Wextra -m64 -ffunction-sections -fdata-sections -D_WIN32_WINNT=0x0601 -D__USE_MINGW_ANSI_STDIO=1 -static -static-libgcc -static-libstdc++` | C++17, warnings, 64-bit target, `%ll` printf behaviour pinned, static runtime |
| x64 link | `-shared -static -static-libgcc -static-libstdc++ -s -Wl,--gc-sections -Wl,--enable-auto-image-base -Wl,--nxcompat -Wl,--dynamicbase -Wl,--high-entropy-va -lws2_32` | DLL, stripped, section GC, NX/ASLR flags |

Both DLLs link `-static` so they have no dependency on MinGW runtime DLLs
beyond the system libraries (`KERNEL32`, `WS2_32`, and the toolchain's C
runtime `msvcrt.dll` or UCRT `api-ms-win-crt-*` set).

### Deployment overlay

- `make dist-x86` builds the x86 loader and every plugin that exposes an
  `x86` target, then stages `dist/x86/plugins/deep_trace.dll` and
  `dist/x86/plugins/deep_trace.ini`.
- `make dist-x64` builds the x64 loader and every plugin's x64 target (or
  `all` for x64-only plugins), then stages `dist/x64/plugins/deep_trace_64.dll`
  and `dist/x64/plugins/deep_trace_64.ini`.

### CI

`.github/workflows/build.yml` builds the plugin in two jobs on `ubuntu-latest`:

- `build-mingw-x86-deep-trace` — installs `g++-mingw-w64-i686`, runs
  `make x86` in `plugins/deep_trace`, uploads `bin/x86/deep_trace.dll` and
  `bin/x86/deep_trace.ini` as `wow-plugin-deep-trace-x86`.
- `build-mingw-x64-deep-trace` — installs `g++-mingw-w64-x86-64`, runs
  `make x64` in `plugins/deep_trace`, uploads `bin/x64/deep_trace_64.dll` and
  `bin/x64/deep_trace_64.ini` as `wow-plugin-deep-trace-x64`.

---

## 4. Install and configuration

1. Copy the matching DLL and ini beside the client executable (or into
   `plugins/`).
2. Add one line to the matching loader manifest:
   - `plugins.ini`: `deep_trace = plugins\deep_trace.dll`
   - `plugins_64.ini`: `deep_trace = plugins\deep_trace_64.dll`
3. The ini is read from the DLL's own folder. `LogFolder` is resolved against
   the client executable's folder (the game folder) and defaults to
   `Logs\Plugins`; with `DateTime=1` (the default) the file is
   `<LogFolder>\<stamp>_deep_trace.log` / `<stamp>_deep_trace_64.log` with the
   shared session stamp, so each session writes its own file. The log is
   opened in append mode (`OPEN_ALWAYS`) and capped by `MaxLogBytes`; with
   `DateTime=0` delete or rename the old log before a run.

The shipped ini files set `Enabled=1` (the compiled default), so the tracer
installs its hooks and logs out of the box. With `Enabled=0` the DLL logs
only its banner and installs no hooks.

### `[deep_trace]` keys (identical in both builds)

| Key | Default | Clamp / meaning |
|---|---|---|
| `Enabled` | `1` | `1` installs the tracer hooks and starts the log worker; `0` installs no hooks and logs only the banner |
| `LogFolder` | `Logs\Plugins` | relative to the client executable's folder, or absolute; log file is `<LogFolder>\deep_trace.log` (x86) / `deep_trace_64.log` (x64) |
| `DateTime` | `1` | prepend the shared session timestamp (`YYYYMMDD_HHMMSS`) to the log file name; `0` = plain name (appended across runs) |
| `MaxLogBytes` | `8388608` | 64 KiB … 256 MiB cap for one session |
| `LogHandlerTable` | `1` | dump handler slots at netstate 5, disconnect and manual request |
| `LogWardenState` | `1` | 250 ms Warden state sampler, one line per change |
| `LogAllocations` | `1` | log `VirtualAlloc` / `VirtualProtect` / `VirtualFree` |
| `LogLargeAllocations` | `0` | also log non-executable allocations above threshold |
| `LargeAllocThreshold` | `8192` | 1 KiB … 16 MiB |
| `LogThreads` | `1` | log `CreateThread` |
| `LogModuleLoads` | `1` | log `LoadLibraryA/W` and interesting `GetProcAddress` |
| `LogSockets` | `1` | log socket close/zero-byte/error events (metadata only) |
| `SnapshotExecutable` | `1` | list non-image executable regions on disconnect |
| `LogEnvironment` | `1` | log exe, redacted command line, parent, OS, modules |
| `HeartbeatSeconds` | `60` | 0 disables; clamped to 3600 |
| `LogFreezes` | `0` | freeze watchdog (requires `Enabled=1`) |
| `FreezeThresholdMs` | `100` | 20 … 5000 |
| `FreezeStackBytes` | `8192` | 512 … 32768, rounded down to 4 |
| `FreezeMaxSamples` | `8` | 1 … 32 |
| `LogAsyncReads` | `0` | async file-read wait tracing |
| `AsyncReadThresholdMs` | `20` | 0 … 10000 |

The x86 build reads the values with `GetPrivateProfileStringA` and
`strtoul(..., 0)`; the x64 build parses the same `[deep_trace]` section with a
portable parser (case-insensitive section/key names, `;`/`#` comments, empty
values keep the default) and applies the same defaults and clamps.

---

## 5. Implementation notes

### 32-bit build (`src/x86`)

The x86 build keeps the monolithic 32-bit tracer and its own verify-then-write
`E9` detour engine (`detour.h/.cpp`): whole-instruction prologue templates,
near-island allocation, chained E9 support for foreign hooks (e.g. a sandbox
DLL hooking `ws2_32` before the plugin loads), and an island registry used by
the executable snapshot to skip the tracer's own trampolines.

Client addresses are the verified stock 3.3.5a (build 12340) layout:

| Item | Value |
|---|---|
| `CNetClient*` global | `0x00C79CF4` |
| netstate offset | `+0x534` |
| handler table offset | `+0x53C` |
| Warden state globals | `0xD31A44`, `0xD31A48`, `0xD31A4C`, `0xD31A50`, `0xD31A54` |
| `AsyncFileReadWait` | `0x004BA060` |
| `AsyncFileReadWaitAll` | `0x004BAE10` |

Because these are absolute addresses, the 32-bit build is specific to the
stock 32-bit 3.3.5a executable family. It exports `ModuleInitialize()` (no
arguments) and `DeepTraceDiagnoseNow()`.

### 64-bit build (`src/x64`)

No client address is compiled in. At load `sites.cpp` resolves each site in
the main module's executable section and checks it structurally; an unresolved
or ambiguous site disables only the feature that needs it:

| Site | Role | Verification |
|---|---|---|
| `ClientServices::SetMessageHandler` | locates the connection cell (`s_currentConnection`) and the tail leaf that writes the handler/argument tables | signature unique; tail target in `.text`; leaf shape plain or MSVC bounded; decoded table/netstate offsets eight-aligned |
| `ClientServices::Send2` | independent second guard on the same connection cell | signature unique; same connection global as `SetMessageHandler` |
| Warden `0x02E6` registration | names the shipped receive stand-in in `.text` | every literal match checked; exactly one lea target executable and call target equal to `SetMessageHandler`; on the v0.9.2 rebuilds, where the literal is absent, a `WardenClient_Initialize` fallback finds the three opaque opcode constants, evaluates the fold to `0x2E6`, and confirms that call's target |
| `WardenClient::Process` | Warden critical section and last-processed timestamp | four spellings (legacy Waystone/Wow64, MSVC `WowClient64`, v0.9.2-1958706b `v092a`, v0.9.2-8ce11531 `v092b`); when none matches, a structural pass anchors on the timestamp tail, bounds the function by its `.pdata` extent, validates the frame/`/GS` cookie/enter/tail/unlock body (`wow64-structural`), and requires exactly one candidate; critical-section and unlock loads agree; globals adjacent within `0x1000` in either order |
| `AsyncFileReadWait` | async read single wait | three prologue spellings (Waystone frame130, Waystone frame20, MSVC `WowClient64`); total matches across spellings must be exactly one |
| `AsyncFileReadWaitAll` | async read batch wait | five prologue spellings (old Waystone, new Waystone, Wow64, MSVC, MSVC v0.9.2-1958706b); total matches across spellings must be exactly one |

Hooks: `kernel32` (`VirtualAlloc`, `VirtualFree`, `VirtualProtect`,
`CreateThread`, `LoadLibraryA/W`, `GetProcAddress`), `ws2_32` (`recv`, `send`,
`WSARecv`, `WSASend`, `WSAGetOverlappedResult`, `closesocket`),
`user32!PeekMessageA` when `LogFreezes=1`, and the two main-image async-read
functions when `LogAsyncReads=1`.

The x64 hook engine (`src/x64/hook64/`) relocates whole instructions covering
the first five bytes, corrects RIP-relative operands, widens or refuses short
branches, routes through a near `FF 25` thunk allocated with
`src/common/detour.cpp`, publishes the trampoline before patching, validates
any existing `E9` chain target as committed executable memory before chaining,
and serializes installs across DLLs through a named per-process mutex. The
tracer's thunk/trampoline ranges are recorded in `OwnCode` so the disconnect
snapshot does not report them as client evidence.

It exports `ModuleInitialize(HMODULE)` (self handle, with fallbacks via
`GetModuleHandleA("deep_trace_64.dll")` and the export's own address) and
`DeepTraceDiagnoseNow()`.

---

## 6. Parity between the two builds

Both builds are kept in sync on the tracer contract and feature set:

| Area | 32-bit | 64-bit | Status |
|---|---|---|---|
| Config keys / defaults / clamps | 21 `[deep_trace]` keys | same 21 keys, defaults, clamps | in sync |
| Log line formats | `deep_trace:`, `hooks:`, `site:`, `freeze:`, `async:`, … | same wording, adapted register triple `rip/rsp/rbp` and 64-bit addresses | in sync |
| Hook set | kernel32 (7), ws2_32 (6), user32 `PeekMessageA`, 2 async reads | same set | in sync |
| Freeze watchdog | `PeekMessageA` pump heartbeat + watchdog thread | same | in sync |
| Async read tracing | hard-coded two stock addresses with prologue check | signature-resolved across spellings | in sync (mechanism differs) |
| Handler table / netstate | fixed addresses `0x00C79CF4`/`+0x534`/`+0x53C` | signature-resolved, checked structurally | in sync (mechanism differs) |
| Warden sampling | five-global block `0xD31A44…54` | resolved critical section + last-processed timestamp; remaining host fields reported `unavailable` | intentional difference |
| Warden `0x02E6` receiver check | handler table slot `0x02E6` | resolved registration site + receive stand-in | 64-bit extra |
| Detour engine | 32-bit E9 engine + islands | x64 `hook64` engine + near thunks + cross-DLL mutex + chained-E9 validation | intentional difference |
| Entry point | `ModuleInitialize()` | `ModuleInitialize(HMODULE)` | loader contract per arch |
| Client targets | stock 32-bit 3.3.5a | Waystone and `WowClient64` (see the [64-bit client targets](../../README.md#64-bit-client-targets)) | intentional difference |

Any change to the config contract, hook list or log contract should be applied
to both builds and covered by the single shared version in
`src/deep_trace_version.h`.

---

### Log location

Both builds resolve the log path with the shared header-only rule
(`src/common/log_paths.h`, namespace `wslogpath`):

- Default folder `<executable directory>\Logs\Plugins`, created on demand.
- `[deep_trace]` in the matching ini: `LogFolder=<folder>` (relative to the
  client executable's folder, or absolute; default `Logs\Plugins`) and
  `DateTime=1|0` (default `1`; `1` prepends the session stamp to the log file
  name, `0` writes the plain `deep_trace.log` / `deep_trace_64.log`).
- The session stamp is the client process creation time in local time
  (`YYYYMMDD_HHMMSS`), identical for the loader and every plugin of one run.


## 7. Safety and limitations

- **Observe-only.** The tracer never writes client memory, never sends
  packets, never executes a Warden or server module, and never changes a
  hooked call's behavior. Socket payload bytes and executable code bytes are
  not recorded (the snapshot stores metadata and a 256-byte hash only).
- **Append-only capped log.** The log is opened in append mode and stops at
  `MaxLogBytes`. With the default `DateTime=1` each session writes its own
  file; with `DateTime=0` a fresh diagnostic run should start with a fresh log
  file.
- **32-bit addresses.** The x86 build assumes the verified stock 3.3.5a
  (build 12340) layout; a different 32-bit executable would resolve the wrong
  addresses. The 64-bit build instead fails closed per feature when its
  signatures do not match.
- **Hooks run on arbitrary client threads.** Allocation/socket hooks use a
  TLS re-entrancy guard and fixed buffers, and the log writer guards with a
  critical section; no CRT heap allocation is performed inside the hook paths.
- **Unavailable Warden fields on x64.** The five-global Warden state block
  does not exist in the 64-bit client; those fields are logged as
  `unavailable` rather than guessed.

---

## 8. Versioning

`src/deep_trace_version.h` defines the shared plugin version
(`DEEP_TRACE_VERSION_*`, currently `0.5.0`) and the config/site contract
version (`DEEP_TRACE_SITE_FORMAT_VERSION`, currently `1`). The banner is the
first line of the log in both builds:

```text
deep_trace: ---- deep_trace (deep_trace.dll) v0.5.0 ----
deep_trace: ---- deep_trace (deep_trace_64.dll) v0.5.0 ----
```

The config line logged at startup now includes `dateTime=%d` next to
`folder="..."`, in both builds.

Versions and changes are recorded in [`CHANGELOG.md`](../../CHANGELOG.md);
provenance is in [`CREDITS.md`](../../CREDITS.md).
