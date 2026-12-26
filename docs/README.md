# Documentation

| Document | Contents |
|---|---|
| [`architecture.md`](architecture.md) | Repository layout, layering rules, bitness conventions, build conventions |
| [`loaders/x86.md`](loaders/x86.md) | Full implementation reference for the x86 `version.dll` proxy loader |
| [`loaders/x64.md`](loaders/x64.md) | Full implementation reference for the x64 `VCRUNTIME140_1.dll` proxy loader |
| [`plugins/global_wtf.md`](plugins/global_wtf.md) | Full implementation reference for the 64-bit-only `global_wtf` plugin |
| [`plugins/mail_fix.md`](plugins/mail_fix.md) | Full implementation reference for the 64-bit-only `mail_fix` plugin |
| [`plugins/billy_fixes.md`](plugins/billy_fixes.md) | Full implementation reference for the 64-bit-only `billy_fixes` plugin |
| [`plugins/deep_trace.md`](plugins/deep_trace.md) | Full implementation reference for the dual-architecture `deep_trace` plugin (32-bit + 64-bit) |
| [`plugins/crash_log.md`](plugins/crash_log.md) | Full implementation reference for the dual-architecture `crash_log` plugin (32-bit + 64-bit) |
| [`plugins/wow_sqlite.md`](plugins/wow_sqlite.md) | Full implementation reference for the dual-architecture `wow_sqlite` plugin (32-bit + 64-bit) |
| [`plugins/awesome_wotlk.md`](plugins/awesome_wotlk.md) | Full implementation reference for the 64-bit-only `awesome_wotlk` plugin (under development, based on AwesomeWotLK v38) |

Per-component quick starts live next to the code
([`loaders/x86/README.md`](../loaders/x86/README.md),
[`loaders/x64/README.md`](../loaders/x64/README.md),
[`plugins/global_wtf/README.md`](../plugins/global_wtf/README.md),
[`plugins/mail_fix/README.md`](../plugins/mail_fix/README.md),
[`plugins/billy_fixes/README.md`](../plugins/billy_fixes/README.md),
[`plugins/deep_trace/README.md`](../plugins/deep_trace/README.md),
[`plugins/crash_log/README.md`](../plugins/crash_log/README.md),
[`plugins/wow_sqlite/README.md`](../plugins/wow_sqlite/README.md),
[`plugins/awesome_wotlk/README.md`](../plugins/awesome_wotlk/README.md)).

The complete example implementation of the SQLite bridge (TradeSkillMaster
2.8.3 for 3.3.5a) is maintained in its own repository:
[TradeSkillMaster_335_sqlite](https://github.com/KarazhanSucks/TradeSkillMaster_335_sqlite). See
[`examples/README.md`](../examples/README.md).
