# Examples

Example addons built on the plugins in this repository live in their own
repositories. They are referenced by link only and are not vendored here.

- [TradeSkillMaster_335_sqlite](https://github.com/KarazhanSucks/TradeSkillMaster_335_sqlite) — complete example
  implementation of the [`wow_sqlite`](../plugins/wow_sqlite/README.md)
  bridge: the TradeSkillMaster 2.8.3 "Revived" suite for WoW 3.3.5a storing
  AuctionDB scan history in a per-realm SQLite database
  (`WTF/TradeSkillMaster_335_sqlite/<Realm>.db`) and every other module table
  in a second database (`tsm_modules.db`), with a one-time SavedVariables
  import. Works with both the 32-bit and 64-bit `wow_sqlite` builds.

## Licensing

The example addon is a derivative of TradeSkillMaster by Sapu94 and community
contributors, with the SQLite storage layer by KarazhanSucks, and bundles
third-party libraries. It is **not** covered by this repository's WTFPL+
license: each addon folder keeps its original `LICENSE.txt` and every bundled
library keeps its own license in that repository. See its README at
<https://github.com/KarazhanSucks/TradeSkillMaster_335_sqlite> and [`CREDITS.md`](../CREDITS.md).
