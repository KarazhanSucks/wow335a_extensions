# TradeSkillMaster 3.3.5 SQLite

An example implementation of the `wow_sqlite` plugin in this repository: an
action house, crafting and gold-making suite for **World of Warcraft 3.3.5a
(Wrath of the Lich King)** that stores its saved data in **SQLite** instead of
Lua SavedVariables.

The addon code is the community TSM 2.8.3 "Revived" codebase for 3.3.5a,
including cross-faction realm storage, AuctionDB price analytics and the
Accounting/Crafting fixes from the maintained forks, plus a SQLite storage
layer for AuctionDB scan history and every other TSM module table.

## Modules

| Folder | Purpose |
| --- | --- |
| `TradeSkillMaster` | Core, groups, operations, pricing API, UI framework, SQLite module store |
| `TradeSkillMaster_AuctionDB` | Auction house scanning, market value data, SQLite scan history |
| `TradeSkillMaster_Auctioning` | Post / cancel / reset auctions |
| `TradeSkillMaster_Shopping` | Search, buy and quick-post |
| `TradeSkillMaster_Crafting` | Profession interface, queues, restock |
| `TradeSkillMaster_Destroying` | Milling / prospecting / disenchanting |
| `TradeSkillMaster_Accounting` | Gold flow, sales and purchase ledger |
| `TradeSkillMaster_ItemTracker` | Inventory across characters and guild banks |
| `TradeSkillMaster_Mailing` | Mailbox auto-open and auto-send |
| `TradeSkillMaster_Warehousing` | Bags / bank / guild bank movement |

## SQLite storage

`wow_sqlite.dll` is required. TSM uses SQLite as its save format:

- **AuctionDB history** lives in `WTF/TradeSkillMaster_335_sqlite/<Realm>.db`.
  The existing `scanData` is imported once per faction, one packed history blob
  per item, and the raw string is archived in the database before the
  SavedVariables copy is cleared. New scans are queued and written
  incrementally (every 1000 items, every 5 seconds, when scan processing
  finishes, and at logout).
- **Every other TSM module table** is packed into
  `WTF/TradeSkillMaster_335_sqlite/tsm_modules.db` at logout. After a fully
  successful save the module table is cleared; sections are restored from
  SQLite before `AceDB:New` at the next login.
- The initial conversion is the only SavedVariables step: on the first login
  the Lua tables are imported into SQLite, and after the first successful save
  TSM stops importing them. The first logout writes empty `.lua` files (the
  client still creates them from the TOC declarations), and later logouts have
  no SavedVariables data to write. Back up `WTF/TradeSkillMaster_335_sqlite/`.
  If the bridge registers after login, run `/reload` once before playing; the
  addon prints a message if that is needed.

The addon ships `LibSQLite-1.0`; the DLL itself comes from the companion
client-mod project [wow335a_extensions](https://github.com/KarazhanSucks/wow335a_extensions)
and must be installed. See [docs/SQLITE-PORT.md](docs/SQLITE-PORT.md) for the
port, [docs/STORAGE-MODEL.md](docs/STORAGE-MODEL.md) for the schemas and the
account/realm/faction sharing rules, and
[docs/NATIVE-STORAGE.md](docs/NATIVE-STORAGE.md) for the DLL ABI and Lua API.

### Cross-faction data

This fork stores module data in AceDB's `realm` scope, so Alliance and Horde
characters on the same realm share AuctionDB prices, the Accounting ledger,
ItemTracker, Crafting, Mailing, Warehousing, Shopping and core settings. The
AuctionDB database keeps one row per faction and merges both factions at read
time, the newer scan winning per item. Auctioning's player/whitelist data
remains per faction and realm.

## Installation

1. Copy every addon folder in this repository into `Interface\AddOns\` in your
   3.3.5a client.
2. Install the native SQLite plugin from this repository
   ([wow335a_extensions](https://github.com/KarazhanSucks/wow335a_extensions),
   `plugins/wow_sqlite`): copy `wow_sqlite.dll` and `wow_sqlite.ini` next to
   `Wow.exe` and add `wow_sqlite = plugins\wow_sqlite.dll` under `[plugins]`
   in `plugins.ini`. For a 64-bit client use `wow_sqlite_64.dll` and
   `wow_sqlite_64.ini` and list `wow_sqlite = plugins\wow_sqlite_64.dll` in
   `plugins_64.ini`.
3. Restart the client (or `/reload`).
4. Type `/tsm` for the main window, `/tsm sources` for the available price
   sources, and `/tsm storestatus` to inspect the SQLite module store.
   `/tsm lasterror` prints the latest recorded TSM error.

Before the first login with this build, back up
`WTF\Account\<Account>\SavedVariables\TradeSkillMaster*.lua`; that is the only
rollback source for pre-SQLite data.

## Development / tests

The pure-Lua parts (the SQLite binding and the storage classes) have offline
tests that run with stock Lua 5.1 and do not need a WoW client:

```powershell
pwsh tools/tests/run-all.ps1 -Lua "C:\Program Files (x86)\Lua\5.1\lua.exe"
```

The runner also executes `tools/tests/check-tocs.ps1`, which verifies that
every file listed in an addon TOC exists (missing entries make the client log
load errors).

`tools/tests/sqlite_storage_spec.lua` and
`tools/tests/sqlite_modulestore_spec.lua` run against the real
`wow_sqlite.dll` and a real SQLite file. They need a Lua 5.1 host that links
`lua51.dll` (for example the test host in the companion project) and are
pointed at the DLL with the `WOW_SQLITE_DLL` environment variable; with the
stock Lua interpreter they print `SKIP`.

## Credits

This is a derivative of [TradeSkillMaster](https://www.tradeskillmaster.com/)
2.8.3 for 3.3.5a. Porting and fixes by Sapu94, Bart39, Gnomezilla, BlueAo,
andrew6180, Yoshiyuka, DimaSheiko and other community contributors.
Cross-faction improvements by Lugsta for Chromiecraft and the maintained fork
contributors. SQLite storage layer by KarazhanSucks. All bundled libraries
retain their original licenses. TSM itself retains its original license file.
