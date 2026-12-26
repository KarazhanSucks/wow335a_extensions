# Credits

## Loader (x86)

The `loaders/x86` loader is loosely inspired by
[wow-optimize](https://github.com/suprepupre/wow-optimize) (MIT License,
Copyright (c) 2026 Aleksander) — specifically its approach of proxying the
system `version.dll`, forwarding its exports and loading a payload DLL from a
worker thread started in `DllMain`.

No code from that project is included here. The loader's manifest parser,
initializer discovery, proxy layer and logger are an independent
implementation; see [`docs/loaders/x86.md`](docs/loaders/x86.md).

## Loader (x64)

The `loaders/x64` loader (`VCRUNTIME140_1.dll` proxy and plugin loader)
adapts the sideload (`plugins.ini`-style DLL loading) approach to the 64-bit
Waystone and `WowClient64` clients. Only the proxy loader is included here.
See [`docs/loaders/x64.md`](docs/loaders/x64.md).

## Plugin (global_wtf)

The `plugins/global_wtf` plugin (`global_wtf_64.dll`) is loosely based on
the `globalsv` patch in
[St0nys-AIO-WoW-EXE-Patcher](https://github.com/Raz0r1337/St0nys-AIO-WoW-EXE-Patcher)
for the 32-bit client, which was originally created by FrostAtom. Only the
64-bit plugin DLL is included here. See
[`docs/plugins/global_wtf.md`](docs/plugins/global_wtf.md).

## Plugin (mail_fix)

The `plugins/mail_fix` plugin (`mail_fix_64.dll`) is loosely based on patch
#39 of
[St0nys-AIO-WoW-EXE-Patcher](https://github.com/Raz0r1337/St0nys-AIO-WoW-EXE-Patcher)
for the 32-bit client, which removes the same mailbox throttle immediate.
Only the 64-bit plugin DLL is included here. See
[`docs/plugins/mail_fix.md`](docs/plugins/mail_fix.md).

## Plugin (billy_fixes)

The `plugins/billy_fixes` plugin (`billy_fixes_64.dll`) is loosely based on
Billy Hoyle's default patch selection in
[St0nys-AIO-WoW-EXE-Patcher](https://github.com/Raz0r1337/St0nys-AIO-WoW-EXE-Patcher)
(MIT License, Copyright © 2026 St0ny) for the 32-bit client. The fixes are
reimplemented as signature-located in-memory writes for the 64-bit client;
only the 64-bit plugin DLL is included here. See
[`docs/plugins/billy_fixes.md`](docs/plugins/billy_fixes.md).

## Plugin (deep_trace)

The `plugins/deep_trace` plugin combines the earlier 32-bit passive execution
tracer (`deep_trace.dll`, built for the stock 3.3.5a client) with its 64-bit
counterpart (`deep_trace_64.dll`, reimplemented with signature-resolved sites
for 64-bit clients), both developed for the client-side Warden and disconnect
investigations. Both architectures are maintained here from version 0.1.0.
See [`docs/plugins/deep_trace.md`](docs/plugins/deep_trace.md).

## Plugin (crash_log)

The `plugins/crash_log` plugin combines the earlier 32-bit passive crash
logger and file-access tracer (`crash_log.dll`, built for the stock 3.3.5a
client) with its 64-bit counterpart (`crash_log_64.dll`, reimplemented with
signature-resolved sites for 64-bit clients), both maintained here from
version 0.1.0. The crash report format follows the
[wow-optimize](https://github.com/suprepupre/wow-optimize) crash reporter
design (MIT License, Copyright (c) 2026 Aleksander); no code from that
project is included. See [`docs/plugins/crash_log.md`](docs/plugins/crash_log.md).

## Plugin (wow_sqlite)

The `plugins/wow_sqlite` plugin combines the earlier 32-bit SQLite bridge
(`wow_sqlite.dll`, built for the stock 3.3.5a client) with its 64-bit
counterpart (`wow_sqlite_64.dll`, reimplemented with signature-resolved
client sites for 64-bit clients), together with the `LibSQLite-1.0` Lua 5.1
addon library, the `SqliteProbe` example addon and the vendored SQLite 3.54.1
amalgamation (`third_party/sqlite/`). Both architectures are maintained here
from version 0.1.0. SQLite is in the public domain; see the header of
`third_party/sqlite/sqlite3.h` and `third_party/sqlite/README.md`. See
[`docs/plugins/wow_sqlite.md`](docs/plugins/wow_sqlite.md).

## Example addon (TradeSkillMaster_335_sqlite)

[TradeSkillMaster_335_sqlite](https://github.com/KarazhanSucks/TradeSkillMaster_335_sqlite) is an
example implementation of the `wow_sqlite` plugin, maintained in its own
repository and referenced here by link only (its code is not vendored in this
repository): a derivative of
[TradeSkillMaster](https://www.tradeskillmaster.com/) 2.8.3 for 3.3.5a,
ported and fixed by Sapu94, Bart39, Gnomezilla, BlueAo, andrew6180, Yoshiyuka,
DimaSheiko and other community contributors, with cross-faction improvements
by Lugsta for Chromiecraft and maintained fork contributors, plus a SQLite
storage layer by KarazhanSucks. The addon and its bundled libraries retain
their original licenses in that repository and are **not** released under
this repository's WTFPL+; see [`examples/README.md`](examples/README.md).

## Plugin (awesome_wotlk)

The `plugins/awesome_wotlk` plugin (`awesome_wotlk_64.dll`) is the 64-bit port
of [AwesomeWotLK](https://github.com/noname08662/awesome_wotlk) (GPLv3), the
quality-of-life and Lua API extension pack for 3.3.5a; it is based on upstream
mod version 38 (tag `v38`). It is 64-bit only and still under development
(version `0.38.0-dev`), with its Lua bridge, feature groups, signature-checked
client bindings and MSDF font pipeline translated for the 64-bit clients
(`Waystone`, `WowClient64`). The bundled `addons/AwesomeCVar` and
`addons/Flash` are copied from upstream v38 and remain under GPLv3
(`plugins/awesome_wotlk/addons/LICENSE`). Vendored components keep their own
licenses: msdfgen (MIT, Viktor Chlumsky), FreeType 2.14.3 (FreeType License
or GPLv2), SkiaSharp (MIT) and Skia (BSD-3), and stb (MIT or public domain);
see `plugins/awesome_wotlk/licenses/` and the READMEs under
`plugins/awesome_wotlk/deps/`. See
[`docs/plugins/awesome_wotlk.md`](docs/plugins/awesome_wotlk.md).

## License

This repository's own code and documentation are released under the WTFPL+
(Do What The Fuck You Want To Public License Plus, Version 1, with its
"AS IS" disclaimer) — see [`LICENSE`](LICENSE). Source files carry the SPDX
identifier `LicenseRef-WTFPL-plus` because WTFPL+ is not on the SPDX license
list. WTFPL+ (Version 1, August 2025) was created by Norbert Heimsath —
<https://github.com/NorHei/WTFPL_Plus>. Third-party works named above remain under their
own licenses.
