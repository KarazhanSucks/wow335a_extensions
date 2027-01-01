# mail_fix — implementation reference

This document describes the 64-bit `mail_fix` plugin in
[`plugins/mail_fix`](../../plugins/mail_fix/README.md): what it contains, how
it finds and verifies its site, how the patch is applied, how it is configured,
and the limitations of the current implementation.

---

## 1. Overview

The plugin builds one 64-bit x86-64 DLL plus an example config:

| File | Kind | Role |
|---|---|---|
| `bin/x64/mail_fix_64.dll` | plugin DLL | Loaded by [`loaders/x64`](../loaders/x64.md) (`VCRUNTIME140_1.dll`) from `plugins_64.ini`. Removes the client's 60-second mailbox refresh throttle by rewriting the cooldown immediate in `Script_CheckInbox`. |
| `bin/x64/mail_fix_64.ini` | example config | Optional `[mail_fix]` settings (`Enabled`, `DryRun`, `CooldownMs`). Seed from the copy kept in `plugins/mail_fix/`; when absent the compiled-in defaults apply. |

The plugin is **64-bit only** and targets the 64-bit client families
(Waystone and `WowClient64`). It is a fresh x86-64 implementation against the
runtime image; no 32-bit client address or code is reused.

### What it does

The stock client stores `now + 60000` into `CGMailInfo::m_nextUpdateTime` at
the end of `Script_CheckInbox`, so a second refresh inside that minute only
re-signals the UI event instead of sending another `CMSG_MAIL_GET_LIST`. The
plugin locates that `add eax, 0xEA60` by signature, verifies the surrounding
store/guard structure, and rewrites the 4-byte immediate to the configured
`CooldownMs` (default `1000`).

Throttle removal is **not** polling. The stock FrameXML calls `CheckInbox()`
on `MAIL_SHOW` and on pagination/success, not on a timer; with only this patch
reopening the mailbox is immediate, while continuous refresh with the mailbox
open still needs a caller (a Lua addon or another plugin). No caller ships
here. The in-flight guard (`m_commandPending`) is left intact, so the request
rate is bounded by the server round trip as well as `CooldownMs`.

`SavedVariables` and other client state are untouched.

---

## 2. Source map

```text
plugins/mail_fix/
├── Makefile                  # MinGW-w64 x86_64 build (bin/x64/mail_fix_64.dll + .ini copy)
├── README.md                 # quick start
├── mail_fix_64.ini           # example config
└── src/
    ├── mail_fix.cpp          # ModuleInitialize: path derivation, config, scan, Apply
    ├── mail_fix_core.cpp     # config parser, signature, verification, patch write
    ├── mail_fix_core.h       # Config, Outcome, Buffer, Result, signature constants
    ├── mail_fix_version.h    # plugin version + site format version
    └── common/
        ├── pattern.h/.cpp    # wildcard byte-pattern compile/scan + CodeSection
        ├── plugin_names.h    # config/log names derived from the DLL's own name
        ├── log_paths.h       # shared log-location rule (Logs\Plugins + stamp)
        └── log.h             # wslog logger (file + OutputDebugStringA)
```

| File | Responsibility |
|---|---|
| `src/mail_fix.cpp` | exported `ModuleInitialize(HMODULE)`, banner, config load, `pattern::CodeSection`, `mailfix::Apply` |
| `src/mail_fix_core.cpp` | `LoadConfig`, `Apply`, `VerifyAndPatch`, adjacency/guard/value checks, `VirtualProtect` + read-back + `FlushInstructionCache` |
| `src/mail_fix_core.h` | `kSignature`, offsets/lengths, `Config`/`Outcome`/`Buffer`/`Result` |
| `src/mail_fix_version.h` | plugin semantic version (`MAIL_FIX_VERSION_*`) and site format version (`MAIL_FIX_SITE_FORMAT_VERSION`) |
| `src/common/pattern.cpp` | signature compile/scan over the host `.text` section |
| `src/common/plugin_names.h` | `mail_fix_64.ini` / `mail_fix_64.log` names derived from the DLL path |
| `src/common/log_paths.h` | `wslogpath` log-location rule: default `Logs\Plugins\`, session stamp, `LogFolder` / `DateTime` keys (identical copy in every component) |
| `src/common/log.h` | `wslog` logger: timestamped lines appended to the resolved log file, mirrored to `OutputDebugStringA` |

The pattern engine, logger and name helpers are small self-contained helpers
vendored into `src/common/` so the component has no external dependencies. No
third-party source libraries are used.

---

## 3. Build

### Local build

```sh
cd plugins/mail_fix
make all      # bin/x64/mail_fix_64.dll + bin/x64/mail_fix_64.ini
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

`make dist-x64` from the repository root runs this Makefile (via the
`plugins/*/bin/x64` loop) and copies `bin/x64/mail_fix_64.dll` and
`bin/x64/mail_fix_64.ini` into `dist/x64/plugins/`. The x64 loader stages
`dist/x64/VCRUNTIME140_1.dll` and `dist/x64/plugins_64.ini` in the same
overlay (see [`docs/architecture.md`](../architecture.md#deployment)).

### CI

`.github/workflows/build.yml` builds the plugin in the
`build-mingw-x64-mail-fix` job on `ubuntu-latest`:

1. `apt-get install -y g++-mingw-w64-x86-64 make`
2. `make all` with `working-directory: plugins/mail_fix`
3. Uploads `plugins/mail_fix/bin/x64/mail_fix_64.dll` and
   `plugins/mail_fix/bin/x64/mail_fix_64.ini` as the
   `wow-plugin-mail-fix-x64` artifact.

### Versioning

The plugin is versioned so users can tell which build wrote a
`mail_fix_64.log` and so a change can be tied to a documented release.

Everything lives in `src/mail_fix_version.h`:

| Macro | Meaning |
|---|---|
| `MAIL_FIX_VERSION_MAJOR` / `MINOR` / `PATCH` | Semantic version of the plugin (currently `0.2.0`). |
| `MAIL_FIX_VERSION_STRING` | `"0.2.0"` — the same version as a string. |
| `MAIL_FIX_SITE_FORMAT_VERSION` | Version of the site/model contract (currently `1`): the 23-byte signature, the adjacent-field stores, the in-flight guard shape, the `0xEA60` stock immediate and the `CooldownMs` range. |

What the version follows (semantic versioning):

- **MAJOR** — incompatible changes to the plugin contract: the
  `ModuleInitialize` export name, logged banner/tooling-parsed lines, or the
  config keys and their accepted values changing incompatibly.
- **MINOR** — backwards-compatible additions: new diagnostics, additional
  site spellings, new optional config keys or behaviour.
- **PATCH** — fixes with no contract change.

`MAIL_FIX_SITE_FORMAT_VERSION` is bumped independently (integer) when the
site/model contract changes incompatibly. It is documentation, not enforced at
runtime.

Where the version shows up:

- The first line of every `<stamp>_mail_fix_64.log`:

  ```text
  [YYYY-MM-DD HH:MM:SS] [INFO] ---- mail fix (mail_fix_64.dll) v0.1.0 ----
  ```

- `CHANGELOG.md` at the repository root holds one entry per plugin version
  under the `mail_fix (x64 plugin)` heading.
- There is no embedded Win32 `VERSIONINFO` resource; the header is the single
  source of truth.

Bump rules: change the macros, add a `CHANGELOG.md` entry under the matching
heading, and keep the version in the docs/samples in sync — all in the same
change.

---

## 4. The site

`Script_CheckInbox` is the client's inbox list request. In pseudocode:

```cpp
if (CGMailInfo::m_commandPending) return 0;          // in-flight guard
WOWGUID object = CGMailInfo::m_object;
if (!object) return 0;                               // no mailbox open
uint32_t now = OsGetAsyncTimeMs();
if (CGMailInfo::m_nextUpdateTime &&
    static_cast<int32_t>(now - CGMailInfo::m_nextUpdateTime) < 0) {
    FrameScript_SignalEvent(SCRIPT_EVENT_MAIL_INBOX_UPDATE, nullptr);
    return 0;                                        // still throttled
}
CGMailInfo::m_nextUpdateTime = now + 60000;          // <- patch target
CGMailInfo::m_commandPending = 1;
CDataStore msg;
msg.Put(static_cast<uint32_t>(CMSG_MAIL_GET_LIST)); // 0x23A
msg.Put(object.m_guid);
msg.Finalize();
ClientServices::Send2(&msg);
```

The stock file patcher (patch #39 of the St0nys AIO patcher) replaces the
five-byte instruction `add eax, 0xEA60` (60,000 ms) with `add eax, 1` at a
fixed file offset in the 32-bit executable. Structurally only the immediate
changes: `60 EA` → `01 00`. The `int32_t` subtraction is wrap-safe, so the
comparison still works across the 32-bit millisecond clock's rollover.

### Three paths, only one of which the patch changes

| path | fields / packets | behavior | affected? |
|---|---|---|---|
| new-mail arrival | `m_nextMailTime` (float), `m_doPendingQuery`; `MSG_QUERY_NEXT_MAIL_TIME` | `CGMailInfo::ReceivedMail` sets a pending flag if the mailbox is open; the flag is consumed when the mailbox closes and sends a next-mail-time query | no |
| inbox list fetch | `m_nextUpdateTime`, `m_commandPending`; `CMSG_MAIL_GET_LIST` `0x23A` → `SMSG_MAIL_LIST_RESULT` `0x23B` | `Script_CheckInbox` sends the list request under the 60 s throttle | **yes**: 60,000 ms → configured `CooldownMs` |
| UI refresh | `SCRIPT_EVENT_MAIL_INBOX_UPDATE` = 408 | the list-result handler clears `m_commandPending` and signals 408; FrameXML redraws | no |

`m_commandPending` is **not** the timer: it is set when a list or mail command
is sent and cleared when the reply arrives. `m_nextUpdateTime` is the timer.
The patch removes the timer's floor but leaves the in-flight guard, so the
request rate is `min(caller rate, 1 / server round trip)`, not an automatic
60 requests per second.

The 64-bit client bodies share the same guard, the same two adjacent stores
and the same `OsGetAsyncTimeMs` call, though the surrounding instruction shape
varies by compiler (the packet opcode is `mov edx, 0x23A` in one build, or an
inlined `mov dword [reg+index], 0x23A` store in another). The runtime
signature below matches all variants unchanged.

The runtime signature, in the `pattern.h` syntax with `immOffset = 1`,
deliberately wildcards the immediate so it matches both the unpatched and an
already-patched client:

```text
05 ?? ?? ?? ??          add eax, imm32
89 05 ?? ?? ?? ??       mov [rip+disp32], eax       ; m_nextUpdateTime
C7 05 ?? ?? ?? ?? 01 00 00 00
                        mov dword [rip+disp32], 1  ; m_commandPending
48 8D                   start of the next instruction
```

The 23-byte signature is:

```text
05 ?? ?? ?? ?? 89 05 ?? ?? ?? ?? C7 05 ?? ?? ?? ?? 01 00 00 00 48 8D
```

All addresses in client code are **RVAs**: the images are
`DYNAMIC_BASE`/`HIGH_ENTROPY_VA`, so only base-relative addresses survive a
relaunch and the site is located by signature on every run. Re-derive against
a new client build by scanning `.text` for the unique `add eax, 0xEA60`
followed by the adjacent two stores and the `48 8D` start of the next
instruction, then confirming the guard and the mail-list opcode nearby.

---

## 5. Verification before installation

A matching signature is not enough to overwrite bytes inside someone else's
process. `Apply()`/`VerifyAndPatch()` fail closed:

| Check | Why |
|---|---|
| The 23-byte signature matches **exactly once** | Zero hits means the layout changed; more than one means the signature is too loose. Every candidate RVA is logged and the plugin refuses to write. |
| The two stores name **adjacent** 4-byte fields | `m_nextUpdateTime`'s target + 4 must equal `m_commandPending`'s target. If not, the signature landed somewhere else and the plugin refuses. |
| The in-flight **guard** names `m_commandPending` | Looks for `cmp dword [rip+disp32], 0` followed by `jne` within `0x100` bytes before the site. If exactly one candidate exists it must name the second store's target; a single candidate naming another field is rejected. If the guard shape is absent or ambiguous and no positive evidence exists, the check is reported as skipped rather than rejecting a correct site. |
| The current immediate is **recognised** | It must be `0xEA60` (stock) or already equal to the configured `CooldownMs`. Any other value is refused, including `1` from a fixed-offset patcher unless `CooldownMs=1` is configured. |

After writing, the plugin reads the DWORD back through the patched page,
restores the old page protection and calls `FlushInstructionCache`. The patch
is idempotent: an immediate already equal to the configured value is logged
and not rewritten.

---

## 6. Configuration

`mail_fix_64.ini` beside the DLL, section `[mail_fix]`. A missing file or key
uses the compiled-in default; a malformed or out-of-range value falls back per
key and logs what it read. `Enabled` and `DryRun` accept `1`/`0` as well as
`true`/`false`, `yes`/`no`, `on`/`off` (case-insensitive).

| key | default | meaning |
|---|---|---|
| `Enabled` | `1` | `0` = scan nothing and patch nothing |
| `DryRun` | `0` | `1` = locate, verify and log; write nothing |
| `CooldownMs` | `1000` | milliseconds added to the current time; `1..600000` |
| `LogFolder` | `Logs\Plugins` | log folder, relative to the client executable's folder (or absolute) |
| `DateTime` | `1` | prepend the shared session timestamp (`YYYYMMDD_HHMMSS`) to the log file name |

`CooldownMs=1` is exact parity with the stock file patch. `1000` is the
documented safety floor: it still lets an open mailbox refresh within a
second, while bounding the request rate if a caller polls.

There is no Lua or CVar setter; the plugin reads the file once at
`ModuleInitialize`.

---

## 7. Entry point, logging and diagnostics

The exported entry point is:

```cpp
extern "C" __declspec(dllexport) void ModuleInitialize(HMODULE self);
```

It derives the config name from `self` (`mail_fix_64.ini` beside the DLL),
resolves the log path through `log_paths.h` (`Logs\Plugins\<stamp>_mail_fix_64.log`
by default, moved by `[mail_fix]` `LogFolder=` / `DateTime=0`), initialises the
logger, reads the config,
resolves the host `.text` via `pattern::CodeSection`, and calls
`mailfix::Apply()`. `DllMain` does nothing; the loader in `loaders/x64` calls
`ModuleInitialize` with the module handle from its worker thread outside the
loader lock.

Header-only `wslog` (`src/common/log.h`) appends timestamped lines to the
resolved log file and mirrors them to `OutputDebugStringA`. The path comes
from `src/common/log_paths.h` (§7.1): `Logs\Plugins\` under the client
executable's folder by default, with the shared session timestamp prefixed
(`<stamp>_mail_fix_64.log`); `[mail_fix]` `LogFolder=` and `DateTime=0` in
`mail_fix_64.ini` move it and drop the prefix:

```text
[YYYY-MM-DD HH:MM:SS] [LEVEL] message
```

Levels: `INFO`, `WARN`, `ERROR`. Writes are protected by a `CRITICAL_SECTION`;
the file is reopened per line so a crash cannot lose buffered output.

Typical successful patch:

```text
[2026-12-26 10:25:00] [INFO] ---- mail fix (mail_fix_64.dll) v0.2.0 ----
[2026-12-26 10:25:00] [INFO] log file: C:\Games\Waystone\Logs\Plugins\20261226_102500_mail_fix_64.log
[2026-12-26 10:25:00] [INFO] [mail_fix] Enabled=1 DryRun=0 CooldownMs=1000 (C:\Games\Waystone\mail_fix_64.ini)
[2026-12-26 10:25:00] [INFO] host .text at 00007FF7A0100000 (7340032 bytes, RVA 0x1000)
[2026-12-26 10:25:00] [INFO] mail throttle signature matched once at .text offset 0x4C1F9D (RVA 0x4C2F9D)
[2026-12-26 10:25:00] [INFO] structural check: m_nextUpdateTime RVA 0xBBB838, m_commandPending RVA 0xBBB83C (adjacency ok)
[2026-12-26 10:25:00] [INFO] structural check: in-flight guard at RVA 0x4C2F50 names RVA 0xBBB83C (m_commandPending)
[2026-12-26 10:25:00] [INFO] mail throttle at RVA 0x4C2F9D holds 0xEA60 -> 0x3E8; patched (protection restored, instruction cache flushed)
[2026-12-26 10:25:00] [INFO] mail_fix finished: patched
```

Failure lines explain the refusal: signature not found (`mail throttle
signature not found in .text -- the client layout has changed; re-derive the
signature for this client build; nothing patched`), ambiguous match (lists
candidate offsets and RVAs), adjacency mismatch, guard mismatch, unrecognised
immediate, dry-run result, or a `VirtualProtect`/write-verification failure.
`ToString(Outcome)` names the final outcome.

---

### 7.1 Log location

Every component resolves its log path with the same header-only rule
(`src/common/log_paths.h`, namespace `wslogpath`):

- Default folder `<executable directory>\Logs\Plugins`, created on demand.
- `[mail_fix]` in `mail_fix_64.ini`: `LogFolder=<folder>` (relative to the
  client executable's folder, or absolute; default `Logs\Plugins`) and
  `DateTime=1|0` (default `1`; `1` prepends the session stamp to the log file
  name, `0` writes the plain `mail_fix_64.log`). A missing file or key means
  the default.
- The session stamp is the client process creation time in local time
  (`YYYYMMDD_HHMMSS`), identical for the loader and every plugin of one run.

## 8. Compatibility and constraints

- **Targets**: 64-bit World of Warcraft 3.3.5a clients (Waystone and
  `WowClient64`); see the
  [64-bit client targets](../../README.md#64-bit-client-targets).
- **64-bit only**: the stock 32-bit `Wow.exe` cannot load this DLL (the x64
  loader's PE machine check refuses it, and Windows would reject it in any
  case). No 32-bit build is included in this repository.
- **Load mechanism**: loaded by the x64 `VCRUNTIME140_1.dll` proxy loader in
  `loaders/x64`, or equivalent; requires `ModuleInitialize` to be called with
  the module handle.
- **No polling**: removing the throttle does not create a caller; continuous
  refresh with the mailbox open still needs a Lua addon or another plugin.
- **Traffic**: a `SMSG_MAIL_LIST_RESULT` can approach `MAX_NETCLIENT_PACKET_SIZE`
  (32,766 bytes) and the inbox is capped at 50 visible mails. At high request
  rates that is significant downstream; `CooldownMs=1000` bounds it, and the
  in-flight guard makes the practical rate server-round-trip-bound.
- **Server policy**: the stock server's default AntiDOS table has no row for
  opcode 570 (0x23A), and `CanOpenMailBox` restricts the request to a player
  at an interactable mailbox. Other cores or custom installations may kick or
  ban an aggressive poller; this is a user/server-policy risk to test.
- **Anti-cheat**: this is an in-memory `.text` modification and a server-side
  Warden-like check could detect it; do not present it as undetectable.
- **Signature drift**: the site moves between client builds and compiler
  changes alter the surrounding code. The plugin fails closed (zero or
  multiple hits, broken structure or unrecognised value patch nothing) and
  must be re-verified against a new client build before shipping it a DLL.
- **Already-patched states**: a client fixed at `1` by a file patcher is
  refused unless `CooldownMs=1` is configured.
- **No uninstall at runtime**: the immediate stays patched until process exit;
  there is no shutdown export.
- **Verification in this repository**: the DLL builds with MinGW-w64 x86_64,
  is PE32+ x86-64, exports `ModuleInitialize` and imports only system DLLs.
  A synthetic stand-in host under Wine was used to exercise the full DLL path
  (locate, structural checks, patch write and config handling); the real
  `Waystone.exe` / `WowClient64.exe` was not launched here.

---

## 9. Extending

- **New site spelling**: extend `kSignature` and the offsets in
  `src/mail_fix_core.h`, adjust `VerifyAndPatch()` in `src/mail_fix_core.cpp`,
  document it in §4, and bump `MAIL_FIX_VERSION_MINOR` (or
  `MAIL_FIX_SITE_FORMAT_VERSION` if the site contract changes incompatibly).
- **New config key**: add it to `Config`, parse it in `LoadConfig()` using the
  existing strict parsers, document it in §6 and the example `.ini`, and bump
  `MAIL_FIX_VERSION_MINOR`.
- **New verification gate**: add it to `VerifyAndPatch()`; keep reporting
  (warn) separate from refusing unless the gate is an invariant the patch's
  safety depends on.
- **Different shared pattern/log behaviour**: change `src/common/`; these
  files are self-contained helpers within the plugin — keep them in sync if
  they are copied into another component.
- **Version bump**: update `src/mail_fix_version.h`, add a `CHANGELOG.md`
  entry under `## mail_fix (x64 plugin)`, and update the docs in the same
  change.

### Provenance

Loosely based on patch #39 of
[St0nys-AIO-WoW-EXE-Patcher](https://github.com/Raz0r1337/St0nys-AIO-WoW-EXE-Patcher)
for the 32-bit client, which removes the same throttle immediate. This
component contains only the 64-bit plugin DLL. See
[`CREDITS.md`](../../CREDITS.md).
