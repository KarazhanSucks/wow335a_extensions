# Examples

Example addons built on the plugins in this repository.

- [`TradeSkillMaster_335_sqlite/`](TradeSkillMaster_335_sqlite/) — complete
  example implementation of the [`wow_sqlite`](../plugins/wow_sqlite/README.md)
  bridge: the TradeSkillMaster 2.8.3 "Revived" suite for WoW 3.3.5a storing
  AuctionDB scan history in a per-realm SQLite database
  (`WTF/TradeSkillMaster_335_sqlite/<Realm>.db`) and every other module table
  in a second database (`tsm_modules.db`), with a one-time SavedVariables
  import. Works with both the 32-bit and 64-bit `wow_sqlite` builds.

## Licensing

The example addon is a derivative of TradeSkillMaster by Sapu94 and community
contributors, with the SQLite storage layer by KarazhanSucks, and bundles
third-party libraries. It is **not** covered by this repository's WTFPL+
license: every addon folder keeps its original `LICENSE.txt` and every bundled
library keeps its own license. See
[`TradeSkillMaster_335_sqlite/README.md`](TradeSkillMaster_335_sqlite/README.md)
and [`CREDITS.md`](../CREDITS.md).

Local adaptations relative to the addon's own repository: the integration
specs under `tools/tests/` look for the plugin DLL in
`plugins/wow_sqlite/bin/{x86,x64}` of this repository, and the install notes
mention both architectures.
