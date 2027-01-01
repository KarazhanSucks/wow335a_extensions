# deep_trace — passive execution tracer (32-bit + 64-bit)

Diagnostic plugin that records what the 3.3.5a client does at runtime without
changing its behaviour: it hooks the Win32 allocation/thread/module/socket APIs
and (on 64-bit) the client's message-handler, Warden and async file-read
functions, attributing every event to `module+offset`. It never sends packets,
never patches client state and never dumps module code.

> Full implementation reference: [`../../docs/plugins/deep_trace.md`](../../docs/plugins/deep_trace.md).
> Current plugin version: **0.5.0** (see [`../../CHANGELOG.md`](../../CHANGELOG.md)).

## Deliverables

The build produces both architectures from one plugin directory:

| Build | Deliverable | Client | Loader manifest | Log |
|---|---|---|---|---|
| 32-bit | `bin/x86/deep_trace.dll` + `bin/x86/deep_trace.ini` | stock x86 `Wow.exe` | `plugins.ini` | `<LogFolder>\deep_trace.log` (default `Logs\Plugins\<stamp>_deep_trace.log`) |
| 64-bit | `bin/x64/deep_trace_64.dll` + `bin/x64/deep_trace_64.ini` | x64 clients (Waystone, `WowClient64`) | `plugins_64.ini` | `<LogFolder>\deep_trace_64.log` (default `Logs\Plugins\<stamp>_deep_trace_64.log`) |

The 64-bit files carry a `_64` suffix so both builds can share one game
folder. Config and log names are derived from the plugin's own DLL name.
`<stamp>` is the shared session timestamp (the client's start time in local
time, `YYYYMMDD_HHMMSS`), the same prefix the loader and every other plugin of
that run use; `LogFolder=` moves the folder (relative to the client executable,
or absolute) and `DateTime=0` writes the plain log name instead.

## Install

1. Copy the matching DLL and ini beside the client executable (or into
   `plugins/` beside it):
   - 32-bit: `bin/x86/deep_trace.dll`, `bin/x86/deep_trace.ini`, list
     `deep_trace = plugins\deep_trace.dll` in `plugins.ini`.
   - 64-bit: `bin/x64/deep_trace_64.dll`, `bin/x64/deep_trace_64.ini`, list
     `deep_trace = plugins\deep_trace_64.dll` in `plugins_64.ini`.
2. The shipped ini ships `Enabled=1` (the compiled default), so the plugin
   installs its hooks and writes its log out of the box. Set `Enabled=0` to
   load the DLL without installing hooks; it then logs only its banner. Pick
   the `Log*` keys you need before a trace run.
3. With the default `DateTime=1` each session writes its own stamped log
   file; with `DateTime=0` the log is appended to, so delete or rename the old
   file before a run.

## What it records

Both builds implement the same feature set and accept the same 21
`[deep_trace]` keys:

- **Handler table** — `0x02E6` (inbound Warden), `0x02E7` (outbound Warden),
  channel and admission/world-entry opcodes, dumped at netstate 5, on
  disconnect and on `DeepTraceDiagnoseNow`.
- **Warden state** — sampled every 250 ms, one line per change. The 32-bit
  build reads its five client/Warden host fields from fixed addresses; the
  64-bit build resolves the Warden critical section and last-processed
  timestamp by signature and reports the remaining host fields as
  unavailable.
- **Allocations / threads / modules / sockets** — `VirtualAlloc`,
  `VirtualProtect`, `VirtualFree`, `CreateThread`, `LoadLibraryA/W`,
  `GetProcAddress`, `recv`, `send`, `WSARecv`, `WSASend`,
  `WSAGetOverlappedResult`, `closesocket`, each with caller attribution.
  Socket payload bytes are never recorded.
- **Disconnect snapshot** — metadata-only list of non-image executable
  regions on leaving netstate 5.
- **Freeze watchdog** (`LogFreezes=1`) — main-thread stall detection via the
  `PeekMessageA` pump heartbeat; logs registers, frame chain, stack return
  candidates and stall duration.
- **Async file-read waits** (`LogAsyncReads=1`) — hooks the client's
  `AsyncFileReadWait` / `AsyncFileReadWaitAll` and logs waits at or above
  `AsyncReadThresholdMs` with the request path.

## Configuration

`deep_trace.ini` / `deep_trace_64.ini` beside the DLL, section `[deep_trace]`:
`Enabled`, `LogFolder`, `DateTime`, `MaxLogBytes`, `LogHandlerTable`, `LogWardenState`,
`LogAllocations`, `LogLargeAllocations`, `LargeAllocThreshold`, `LogThreads`,
`LogModuleLoads`, `LogSockets`, `SnapshotExecutable`, `LogEnvironment`,
`HeartbeatSeconds`, `LogFreezes`, `FreezeThresholdMs`, `FreezeStackBytes`,
`FreezeMaxSamples`, `LogAsyncReads`, `AsyncReadThresholdMs`. Defaults and
clamps are documented in [`../../docs/plugins/deep_trace.md`](../../docs/plugins/deep_trace.md)
and in the example ini files.

## Versioning

Both builds share `src/deep_trace_version.h` (`0.5.0`, config/site format `1`).
The version is printed in the first line of the log:

```text
[YYYY-MM-DD HH:MM:SS.mmm] deep_trace: ---- deep_trace (deep_trace.dll) v0.5.0 ----
[YYYY-MM-DD HH:MM:SS.mmm] deep_trace: ---- deep_trace (deep_trace_64.dll) v0.5.0 ----
```

Changes are recorded in [`../../CHANGELOG.md`](../../CHANGELOG.md).

## Build

Requires both MinGW-w64 cross-compilers (`i686-w64-mingw32-g++` and
`x86_64-w64-mingw32-g++`) and `make`:

```sh
make all        # bin/x86/deep_trace.dll + .ini, bin/x64/deep_trace_64.dll + .ini
make x86        # 32-bit only
make x64        # 64-bit only
make clean
```

On Debian/Ubuntu/WSL: `sudo apt install g++-mingw-w64-i686 g++-mingw-w64-x86-64 make`.
From the repository root, `make dist-x86` / `make dist-x64` build and stage
the matching architecture under `dist/<arch>/plugins/`. CI builds the two
architectures in separate jobs and uploads `wow-plugin-deep-trace-x86` and
`wow-plugin-deep-trace-x64`.

## Notes

- **32-bit**: the addresses (`0x00C79CF4` netclient, `+0x53C` handler table,
  `+0x534` netstate, Warden globals `0xD31A44/48/4C/50/54`, async reads
  `0x004BA060`/`0x004BAE10`) are the verified stock 3.3.5a (build 12340)
  layout, so the plugin is specific to that client family.
- **64-bit**: no client address is compiled in — sites are resolved by
  signature at load and checked structurally (including the v0.9.2
  `WowClient64` Warden, async-read and folded-registration spellings and the
  structural `WardenClient::Process` fallback over its `.pdata` bounds for
  releases whose prologue/frame moved); an unresolved site disables only the
  feature that needs it.
  `ModuleInitialize(HMODULE)` is resolved and called by
  [`loaders/x64`](../../loaders/x64/README.md).
- `DeepTraceDiagnoseNow` is exported by both builds for manual, on-demand
  handler dump and executable snapshot.
