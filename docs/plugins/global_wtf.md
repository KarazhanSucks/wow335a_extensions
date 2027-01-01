# global_wtf — implementation reference

This document describes the 64-bit `global_wtf` plugin in
[`plugins/global_wtf`](../../plugins/global_wtf/README.md): what it contains,
how it finds and verifies its site, how the detour works, and the limitations
of the current implementation.

---

## 1. Overview

The plugin builds one 64-bit x86-64 DLL:

| File | Kind | Role |
|---|---|---|
| `bin/x64/global_wtf_64.dll` | plugin DLL | Loaded by [`loaders/x64`](../loaders/x64.md) (`VCRUNTIME140_1.dll`) from `plugins_64.ini`. Redirects the client's account-name string copy to `"global"` so all accounts share `WTF\Account\global\` for addon `SavedVariables`. |
| `bin/x64/global_wtf_64.ini` | example config | Optional logging settings (`LogFolder=`, `DateTime=`). |

There is no 32-bit build in this component. The plugin takes no behaviour
settings; the optional `global_wtf_64.ini` beside the DLL only moves its log
and turns the session-timestamp prefix off. By default it logs to
`<exe>\Logs\Plugins\<stamp>_global_wtf_64.log`.

The plugin is **64-bit only** and handles both 64-bit client families:
Waystone (`Waystone.exe` / `Wow64.exe`) and `WowClient64.exe`. It is a fresh
x86-64 implementation against the runtime image; no 32-bit client address or
code is reused.

### What it does

The stock client builds every addon path from a global buffer holding the
current account name. The plugin detours the single `SStrCopy` call that copies
the account name into that buffer, rewriting its source to the literal
`"global"` and its length limit to `0x7F`. Every `WTF\Account\...` path the
client builds then reads `WTF\Account\global\...`, so addon `SavedVariables`
are shared across accounts.

`SavedVariables` are merged. Macros, keybindings and per-account settings are
**not** — they are built from a different global, which this plugin does not
touch.

---

## 2. Source map

```text
plugins/global_wtf/
├── Makefile                  # MinGW-w64 x86_64 build (bin/x64/global_wtf_64.dll + .ini)
├── global_wtf_64.ini         # example logging config (LogFolder / DateTime)
├── README.md                 # quick start
└── src/
    ├── global_wtf.cpp        # signature, verification, install, ModuleInitialize
    ├── global_wtf_version.h  # plugin version + site format version
    ├── hook.S                # x86-64 stub the SStrCopy call is redirected to
    └── common/
        ├── detour.h/.cpp     # near-thunk allocation, jmp installation (+ install lock)
        ├── log_paths.h       # shared log-location rule (Logs\Plugins + session stamp)
        ├── pattern.h/.cpp    # wildcard byte-pattern compile/scan
        ├── plugin_names.h    # config/log names derived from the module file name
        └── log.h             # wslog logger (file + OutputDebugStringA)
```

| File | Responsibility |
|---|---|
| `src/global_wtf.cpp` | `Resolve()` (signature scan, encoding/section/zero-init checks), `IsZeroInitGlobal()`, `ModuleInitialize(HMODULE)` |
| `src/hook.S` | `global_wtf_stub`, the `"global"` literal and the resume trampoline target pointers |
| `src/global_wtf_version.h` | Plugin semantic version (`GLOBAL_WTF_VERSION_*`) and site format version (`GLOBAL_WTF_SITE_FORMAT_VERSION`) |
| `src/common/detour.cpp` | `RelativeTarget`, `AllocateNear`, `AllocateThunk`, `InstallJump`, `RestoreBytes`, cross-DLL install mutex |
| `src/common/pattern.cpp` | Signature compile/scan over the host `.text` section |
| `src/common/log.h` | `wslog` logger: timestamped lines appended to the resolved log file, mirrored to `OutputDebugStringA` |
| `src/common/log_paths.h` | `wslogpath` log-location rule: default `Logs\Plugins\`, session stamp, `LogFolder` / `DateTime` keys (identical copy in every component) |
| `src/common/plugin_names.h` | `wsplugin` helpers deriving the `.ini` name from the DLL's own file name |

The pattern engine, logger and detour machinery are small self-contained
helpers vendored into `src/common/` so the component has no external
dependencies. No third-party source libraries are used.

---

## 3. Build

### Local build

```sh
cd plugins/global_wtf
make all      # bin/x64/global_wtf_64.dll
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

The build output is `bin/x64/global_wtf_64.dll` (there is no manifest copy —
the plugin reads no config file). The DLL is linked `-static` so it has no
dependency on `libstdc++-6.dll`, `libgcc_s_*.dll` or `libwinpthread-1.dll`;
only system DLLs remain (`KERNEL32` and the toolchain's C runtime, which is
`msvcrt.dll` or the UCRT `api-ms-win-crt-*` set depending on the MinGW
distribution — see the note in
[`docs/loaders/x86.md`](../loaders/x86.md#8-compatibility-and-constraints)).

### Deployment overlay

`make dist-x64` from the repository root runs this Makefile (via the
`plugins/*/bin/x64` loop) and copies `bin/x64/global_wtf_64.dll` into
`dist/x64/plugins/`. The x64 loader stages `dist/x64/VCRUNTIME140_1.dll` and
`dist/x64/plugins_64.ini` in the same overlay (see
[`docs/architecture.md`](../architecture.md#deployment)).

### CI

`.github/workflows/build.yml` builds the plugin in the
`build-mingw-x64-global-wtf` job on `ubuntu-latest`:

1. `apt-get install -y g++-mingw-w64-x86-64 make`
2. `make all` with `working-directory: plugins/global_wtf`
3. Uploads `plugins/global_wtf/bin/x64/global_wtf_64.dll` as the
   `wow-plugin-global-wtf-x64` artifact.

### Versioning

The plugin is versioned so users can tell which build wrote a
`global_wtf_64.log` and so a change can be tied to a documented release.

Everything lives in `src/global_wtf_version.h`:

| Macro | Meaning |
|---|---|
| `GLOBAL_WTF_VERSION_MAJOR` / `MINOR` / `PATCH` | Semantic version of the plugin (currently `0.2.0`). |
| `GLOBAL_WTF_VERSION_STRING` | `"0.2.0"` — the same version as a string. |
| `GLOBAL_WTF_SITE_FORMAT_VERSION` | Version of the site/model contract (currently `1`): the Waystone/WowClient64 copy shapes, the `0x500` limit and the zero-init destination check. |

What the version follows (semantic versioning):

- **MAJOR** — incompatible changes to the plugin contract: the
  `ModuleInitialize` export name, logged banner/tooling-parsed lines, or the
  detour mechanism changing incompatibly with saved data.
- **MINOR** — backwards-compatible additions: new diagnostics, additional
  site spellings, new optional behaviour.
- **PATCH** — fixes with no contract change.

`GLOBAL_WTF_SITE_FORMAT_VERSION` is bumped independently (integer) when the
site/model contract changes incompatibly. It is documentation, not enforced at
runtime.

Where the version shows up:

- The first line of every `global_wtf_64.log`:

  ```text
  [YYYY-MM-DD HH:MM:SS] [INFO] ---- global wtf (global_wtf_64.dll) v0.2.0 ----
  ```

- `CHANGELOG.md` at the repository root holds one entry per plugin version
  under the `global_wtf (x64 plugin)` heading.
- There is no embedded Win32 `VERSIONINFO` resource; the header is the single
  source of truth.

Bump rules: change the macros, add a `CHANGELOG.md` entry under the matching
heading, and keep the version in the docs/samples in sync — all in the same
change.

---

## 4. The site

The client has one function, run after login, that copies the account name
into the global buffer every addon path is built from.

### Waystone spelling

In a tested Waystone build (RVAs; the image relocates on every launch):

```asm
                               ; Waystone.exe, RVA 0x366430
366430  40 53                  push rbx
366432  55                     push rbp
366433  48 83 EC 38            sub  rsp, 0x38
366437  48 8B D9               mov  rbx, rcx            ; arg1 = the account name
36643A  E8 B1 37 00 00         call 0x369BF0            ; setup
36643F  41 B8 00 05 00 00      mov  r8d, 0x500          ; max length
366445  48 8D 0D 44 D6 69 00   lea  rcx, [rip+disp]     ; destination
36644C  48 8B D3               mov  rdx, rbx            ; source = the account name
36644F  E8 9C 9E E2 FF         call 0x1902F0            ; SStrCopy
366454  45 33 C0               xor  r8d, r8d            ; both argument
366457  48 8D 15 F2 ED FF FF   lea  rdx, [rip+disp]     ; registers reloaded
```

The last two lines are why the stub may write `rdx` and `r8d`: the instruction
immediately after the displaced call overwrites both before reading them.

The signature keeps the leading `call` and the literal `0x500`:

```text
E8 ?? ?? ?? ??          call  <setup>
41 B8 00 05 00 00       mov   r8d, 0x500
48 8D 0D ?? ?? ?? ??    lea   rcx, [rip+disp]   ; destination
?? ?? ??                mov   rdx, rbx          ; MSVC 48 8B D3 / GAS 48 89 DA
E8 ?? ?? ?? ??          call  SStrCopy
```

### WowClient64 spelling

`WowClient64` compiles the same function differently (RVA `0x6C0758`):

```asm
6C0758  41 B8 00 05 00 00      mov  r8d, 0x500          ; max length
6C075E  48 8B D6               mov  rdx, rsi            ; source = account name
6C0761  48 8D 0D D8 3A 96 01   lea  rcx, [rip+disp]     ; destination
6C0768  E8 63 7D D0 FF         call 0x3C84D0            ; SStrCopy
```

Same `0x500` limit, same `SStrCopy`, same zero-init destination, but
`mov rdx, rsi` precedes the destination `lea` and there is no setup call
immediately before it, so the plugin carries a second shape:

```text
41 B8 00 05 00 00       mov   r8d, 0x500
?? ?? ??                mov   rdx, rsi          ; MSVC 48 8B D6 / GAS 48 89 F2
48 8D 0D ?? ?? ?? ??    lea   rcx, [rip+disp]   ; destination
E8 ?? ?? ?? ??          call  SStrCopy
```

Every address is an **RVA**; Waystone is `DYNAMIC_BASE`/`HIGH_ENTROPY_VA`, so
only base-relative addresses survive a relaunch, and the buffer address is
read from the `lea` displacement at run time, never hardcoded.

Re-derive against a new client build by scanning `.text` for the `mov r8d, 0x500`
plus destination `lea` plus `call` shape (with the `mov rdx, <reg>` source
load between them), then confirming the destination is a zero-initialised
global and counting the readers that take its address.

---

## 5. Verification before installation

A matching signature is not the same as a correct site, and this plugin
redirects a pointer inside someone else's process. `Resolve()` refuses to
install unless all of these hold:

| Check | Why |
|---|---|
| The signature matches **exactly once** | Two matches mean the signature is looser than intended; the plugin logs every candidate RVA and stops rather than guessing. The first shape (`Waystone`) is tried first, then the second (`WowClient64`). |
| The source is `mov rdx, <reg>` | Waystone: `mov rdx, rbx` (`48 8B D3` / `48 89 DA`); WowClient64: `mov rdx, rsi` (`48 8B D6` / `48 89 F2`). If a future release folds the account name into the instruction as a constant, the site has been reshaped and the plugin refuses. |
| The destination lies in `.data` / `.bss` (or is reported) | A writable global, not a stack slot or a `.rdata` literal; a different section is warned about. |
| The destination has **no bytes on disk** | Separates "a buffer the client fills at runtime" from "a string constant someone left lying around". Checked on the section's raw-byte backing (`offset_in_section >= SizeOfRawData`), not on the section name alone. |

It reports but does not require the **reader count** — how many `lea`s in
`.text` take the address of the buffer. It is 11 on Waystone and 16 on
WowClient64; a change is logged as a warning for a human to read rather than
refusing to start.

---

## 6. The detour and stub

The 32-bit reference patch rewrites the argument setup in place because 32-bit
passes arguments on the stack. In x86-64 the arguments live in registers and
there is no encoding of "`rdx` = address of a string literal" that fits in the
three-byte `mov rdx, rbx`. The plugin therefore detours the `call` itself.

`detour::InstallJump()` writes a 5-byte `E9 rel32` at the `call SStrCopy`
site, targeting a thunk allocated within ±2 GiB of the site (the plugin and
client can be gigabytes apart because Waystone sets `HIGH_ENTROPY_VA`). The
thunk is `jmp qword ptr [rip+0]` followed by the 8-byte address of
`global_wtf_stub`; it touches no register.

`hook.S`:

```asm
global_wtf_stub:
    leaq    global_wtf_name(%rip), %rdx      /* "global", not the account */
    movl    $0x7F, %r8d                      /* limit, as the 32-bit patch sets it */
    call    *global_wtf_real_copy(%rip)      /* the SStrCopy the site called */
    jmp     *global_wtf_resume(%rip)         /* the instruction after that call */
```

`global_wtf_real_copy` and `global_wtf_resume` are set before the jump is
installed. `global_wtf_name` is a `"global"` literal carried in the plugin's
own `.rdata` (not borrowed from the client).

Two properties make this safe:

- **The `jmp` is not a `call`.** It pushes no return address, so `rsp` at
  stub entry is exactly what it was at the displaced call; the stub's `call`
  pushes one and puts the real `SStrCopy` at the alignment the original call
  would have given it.
- **The stub writes only `rdx` and `r8d`** — both argument registers, both
  caller-saved, and the instruction after the displaced call overwrites both
  before reading them. The caller cannot be corrupted by the stub.

`detour::InstallJump` serializes installs across DLLs in the same process with
a named mutex (`Local\wow335_detour_install_<pid>`), refuses to clobber an
existing `E9` chain, and restores page protection and flushes the instruction
cache. `RestoreBytes` is available for tests but unused at runtime.

### Entry point and idempotence

The exported entry point is:

```cpp
extern "C" __declspec(dllexport) void ModuleInitialize(HMODULE self);
```

It resolves the log path through `log_paths.h` (default
`<exe>\Logs\Plugins\<stamp>_global_wtf_64.log`, moved by `[global_wtf]`
`LogFolder=` / `DateTime=0` in `global_wtf_64.ini` beside the DLL), resolves
the site, installs the detour, and logs the result. `DllMain` does
not patch; the loader in `loaders/x64` calls `ModuleInitialize` with the
module handle. A second call after a successful install finds the site's
signature gone (the `call` is now `E9 ...`) and logs that it was not found
without corrupting anything.

---

## 7. Logging and diagnostics

Header-only `wslog` (`src/common/log.h`) appends timestamped lines to the
resolved log file and mirrors them to `OutputDebugStringA`. The path comes
from `src/common/log_paths.h` (§7.1): `Logs\Plugins\` under the client
executable's folder by default, with the shared session stamp prefixed
(`<stamp>_global_wtf_64.log`); `[global_wtf]` `LogFolder=` and `DateTime=0`
in `global_wtf_64.ini` beside the DLL move it and drop the prefix.

```text
[YYYY-MM-DD HH:MM:SS] [LEVEL] message
```

Levels: `INFO`, `WARN`, `ERROR`. Writes are protected by a `CRITICAL_SECTION`;
the file is reopened per line so a crash cannot lose buffered output.

Typical successful install:

```text
[2026-12-26 10:03:13] [INFO] ---- global wtf (global_wtf_64.dll) v0.2.0 ----
[2026-12-26 10:03:13] [INFO] log file: C:\Games\Waystone\Logs\Plugins\20261226_100313_global_wtf_64.log
[2026-12-26 10:03:13] [INFO] account-name copy found at RVA 0x36643F (Waystone spelling)
[2026-12-26 10:03:13] [INFO] addon path buffer at 00007FF7A03A90 (11 readers)
[2026-12-26 10:03:13] [INFO] redirecting SStrCopy at 00007FF7A36644F -> 00007FF7A1902F0
[2026-12-26 10:03:13] [INFO] installed: the account name becomes "global" for addon paths; addons now read and write WTF\Account\global
[2026-12-26 10:03:13] [INFO] note: existing SavedVariables are not migrated -- copy WTF\Account\<account> to WTF\Account\global before the first run, or the addons will start from defaults
```

### 7.1 Log location

Every component resolves its log path with the same header-only rule
(`src/common/log_paths.h`, namespace `wslogpath`):

- Default folder `<executable directory>\Logs\Plugins`, created on demand.
- `[global_wtf]` in the optional `global_wtf_64.ini` beside the DLL:
  `LogFolder=<folder>` (relative to the client executable's folder, or
  absolute; default `Logs\Plugins`) and `DateTime=1|0` (default `1`; `1`
  prepends the session stamp to the log file name, `0` writes the plain
  `global_wtf_64.log`). A missing file or key means the default.
- The session stamp is the client process creation time in local time
  (`YYYYMMDD_HHMMSS`), identical for the loader and every plugin of one run.

Failure lines explain the refusal: signature not found (`the account-name
copy was not found -- the client layout has changed`), ambiguous match (lists
candidate RVAs), reshaped source instruction (`found XX XX XX`), destination
inside a section with file bytes, or a detour that could not be placed.

---

## 8. Compatibility and constraints

- **Targets**: 64-bit World of WarCraft 3.3.5a clients — the Waystone releases
  (`Waystone.exe` / `Wow64.exe`) and `WowClient64.exe`; see the
  [64-bit client targets](../../README.md#64-bit-client-targets).
- **64-bit only**: the stock 32-bit `Wow.exe` cannot load this DLL (PE machine
  check in `loaders/x64` refuses it, and Windows would reject it in any case).
  No 32-bit build is included in this repository.
- **Load mechanism**: loaded by the x64 `VCRUNTIME140_1.dll` proxy loader in
  `loaders/x64`, or equivalent; requires `ModuleInitialize` to be called with
  the module handle.
- **No config**: no `.ini` file is read; behaviour is fixed.
- **No migration**: existing `WTF\Account\<account>` data is not copied to
  `WTF\Account\global`; the log prints a reminder.
- **No uninstall at runtime**: the detour stays until process exit; there is
  no shutdown export.
- **Not a general proof**: the claim that the buffer holds only addon paths
  was checked by hand during verification (all 11 Waystone readers and 16
  WowClient64 readers build `WTF\Account\...` templates, none builds macros,
  keybindings or settings paths). The honest claim is "verified against the
  tested clients", not "guaranteed by construction".
- **Verification in this repository**: the DLL builds with MinGW-w64 x86_64,
  exports `ModuleInitialize`, is PE32+ x86-64, and imports only system DLLs.
  Four stand-in hosts (Waystone MSVC/GAS and WowClient64 MSVC/GAS site
  encodings) were run against this build under Wine: every check passed, the
  detour rewrote the source to `"global"`, the limit to `0x7F`, and the
  buffer held `"global"`.
- **Live client**: not run inside the real `Waystone.exe` / `WowClient64.exe`
  in this repository; the static compatibility notes above are the extent of
  what has been verified.

---

## 9. Extending

- **New site spelling**: add a `CopyShape` entry to `kCopyShapes` in
  `src/global_wtf.cpp` (signature, offsets, accepted `mov rdx, <reg>`
  encodings, expected reader count), document it in §4, and bump
  `GLOBAL_WTF_VERSION_MINOR` (or `GLOBAL_WTF_SITE_FORMAT_VERSION` if the site
  model changes incompatibly).
- **New verification gate**: add it to `Resolve()` / `IsZeroInitGlobal()`;
  keep reporting (warn) separate from refusing unless the gate is an invariant
  the patch's safety depends on.
- **Different shared detour/pattern behaviour**: change `src/common/`; these
  files are self-contained helpers within the plugin — keep them in sync if
  they are copied into another component.
- **Version bump**: update `src/global_wtf_version.h`, add a `CHANGELOG.md`
  entry under `## global_wtf (x64 plugin)`, and update the docs in the same
  change.

### Provenance

Loosely based on the `globalsv` patch in
[St0nys-AIO-WoW-EXE-Patcher](https://github.com/Raz0r1337/St0nys-AIO-WoW-EXE-Patcher)
for the 32-bit client, which was originally created by FrostAtom. This
component contains only the 64-bit plugin DLL (no 32-bit build). See
[`CREDITS.md`](../../CREDITS.md).
