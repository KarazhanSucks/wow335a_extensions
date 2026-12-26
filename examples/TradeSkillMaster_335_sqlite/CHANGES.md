# Changes

All notable changes to this project. The base is the community TSM 2.8.3
"Revived" 3.3.5a codebase with the cross-faction realm storage, AuctionDB price
analytics and Accounting/Crafting fixes from the maintained forks.

## SQLite storage port

- **SQLite is required.** `wow_sqlite.dll` is an installation requirement. Its
  home, loader and plugin configuration are in the companion client-mod
  project <https://github.com/KarazhanSucks/wow335a_extensions>; the addon
  ships only `Libs/LibSQLite-1.0/LibSQLite-1.0.lua`. There is no SavedVariables
  read/write path after the initial conversion: if the bridge is unavailable,
  AuctionDB prints an error and loads no price data, and the module store keeps
  the legacy tables untouched. If the DLL registers after login, the module
  store refuses to save/clear (`restoreReady` guard) and asks for one
  `/reload`.
- **AuctionDB typed database.** One database per realm at
  `WTF/TradeSkillMaster_335_sqlite/<Realm>.db`, `item` table keyed by
  `(faction, item_id)` with one packed history blob per item, plus a `meta`
  table. The legacy `scanData` string is decoded, imported once per faction in
  one transaction, archived in `meta` and cleared from SavedVariables. New
  scans are queued and flushed every 1000 items, every 5 seconds, when scan
  processing finishes, and at logout. Login streams the item table from SQLite
  instead of parsing SavedVariables. `TSM:Serialize` flushes and clears
  `scanData` while SQLite is active.
- **Cross-faction realm reads.** Module data stays in AceDB's `realm` scope, so
  Alliance and Horde characters on the realm share it. AuctionDB reads both
  factions' rows and the newer `last_scan` row wins per item; new scans are
  written under the logged-in faction. `adbreset` clears all rows and import
  markers. `GetOppositeFactionData` returns the in-memory shared data while
  SQLite is active.
- **Generic module mirror.** `Core/ModuleStore.lua` packs every other module
  table (`TradeSkillMasterDB`, `TradeSkillMasterAppDB` and the eight module
  `*DB` globals) into `WTF/TradeSkillMaster_335_sqlite/tsm_modules.db`
  (`module_section` / `module_meta`). At logout each module is saved in one
  transaction and the raw table is cleared only when every section packed;
  sections are restored from SQLite before each module's `AceDB:New`.
  AuctionDB's `realm` section is skipped during the first-run import because
  the typed database owns `scanData`.
- **First-run import.** On the first `Restore` of a module with no SQLite rows,
  the current Lua SavedVariables table is written to SQLite immediately without
  clearing it. After the first fully successful save-and-clear,
  `module_meta["sv_import_complete"]` disables further imports; later logins
  read SQLite only. Empty SavedVariables globals are removed from the second
  run onward so the client has nothing to write. `Restore` accepts the raw
  table or its global name and creates the global when the client did not load
  a SavedVariables file.
- **Startup hardening.** Storage failures never stop TSM from starting:
  `ModuleStore` calls are wrapped in `pcall`, a fallback module store keeps
  modules and slash commands working if `Core/ModuleStore.lua` is missing from
  a mixed install, and `TSM:RegisterModule` is called through `pcall`.
- **Diagnostics.** `/tsm storestatus` prints the module database path, restore
  readiness, the SavedVariables import state and per-module section counts and
  sizes. `/tsm lasterror` prints the most recent error from `TSMERRORLOG` in
  chat-sized chunks. Both commands are also handled directly in
  `Modules:ChatCommand` so they work even if core registration fails.
- **Early-error guard.** The error handler records and prints errors during
  early initialization without opening the error window until `TSM.db` and the
  design defaults exist (a missing locale key used to abort registration).
- **TOC updates.** `TradeSkillMaster.toc` loads `Libs\LibSQLite-1.0\...` and
  `Core\ModuleStore.lua`; `TradeSkillMaster_AuctionDB.toc` loads
  `Modules\Storage.lua`. Removed two non-existent Shopping sidebar entries
  (`sidebar\Sniper.lua`, `sidebar\Crafting.lua`) so the client logs no load
  errors.
- **Docs.** Added `docs/SQLITE-PORT.md`, `docs/STORAGE-MODEL.md` and
  `docs/NATIVE-STORAGE.md` (DLL ABI and Lua API specification).
- **Tests.** Added `tools/tests/run-all.ps1`, `tools/tests/check-tocs.ps1`,
  `tools/tests/sqlite_lib_spec.lua` (125 assertions against a recording mock
  bridge, stock Lua 5.1) and the real-DLL integration specs
  `tools/tests/sqlite_storage_spec.lua` (40 assertions) and
  `tools/tests/sqlite_modulestore_spec.lua` (67 assertions).

## Base import

- TSM 2.8.3 Revived suite for 3.3.5a with its bundled libraries and locales.
- Cross-faction auction house and item tracking storage (data stored under
  AceDB's `realm` scope in AuctionDB, ItemTracker, Accounting, Crafting,
  Warehousing, Shopping, Mailing and core).
- AuctionDB price analytics: `DBTrend`, `DBVolatility`, `DBConfidence`,
  `DBWeekday` and `DBSmartPrice` price sources with tooltips.
- Accounting data/ledger GUI enhancements.
- Crafting cooldown transmute detection and material cost UI controls.
- Credits: Lugsta's Chromiecraft cross-faction modifications and the TSM help
  screen credit line.
