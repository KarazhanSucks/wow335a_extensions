# Storage model: SavedVariables vs SQLite

Status: implemented.

Companion to [SQLITE-PORT.md](SQLITE-PORT.md), which covers the port itself;
this document is the reference for the schemas, the old/new comparison and the
sharing rules.

## 1. Scope

SQLite is a hard requirement for TSM in this build. `wow_sqlite.dll` exposes
libsqlite3 to Lua and `LibSQLite-1.0` wraps it. The DLL lives in the companion
client-mod project <https://github.com/KarazhanSucks/wow335a_extensions>; the
addon only ships the Lua binding. The legacy SavedVariables tables are read
once, during the first conversion, and are not a live store afterwards.

Two databases are used:

| File | Owner | Contents |
| --- | --- | --- |
| `WTF/TradeSkillMaster_335_sqlite/<Realm>.db` | AuctionDB | Typed per-item scan history and market values |
| `WTF/TradeSkillMaster_335_sqlite/tsm_modules.db` | Core (`ModuleStore`) | Every other TSM module table, packed as section blobs |

Both are opened with WAL journaling, `synchronous=NORMAL`,
`tempStore=MEMORY`, a 5 s busy timeout, and a small page cache (32 pages for
the realm database, 16 for the module database). Writes are transactions;
there are no per-row autocommits.

The DLL resolves relative paths against the game directory, so both files
live at the game root, not under `WTF/Account/<account>/`. See section 6.5
for the account implications.

### 1.1 Sharing at a glance

This fork stores all module data in AceDB's `realm` scope instead of
`factionrealm`, so Alliance and Horde characters on the same realm share the
same AuctionDB and module data.

| Boundary | Behavior |
| --- | --- |
| Character | Per-character `char` sections and profile selection; everything else comes from shared tables |
| Alt, same realm (any faction) | Shares AuctionDB rows and the `realm` module data |
| Opposite faction, same realm | Shares AuctionDB rows and the `realm` module data |
| Other realm | Separate: AuctionDB has its own file; module data has separate `realm` keys |
| Same WoW account | Settings/profiles shared across characters and realms; realm data per realm |
| Other WoW account, same installation | **Currently shared** for both databases; there is no account partition (section 6.5) |
| Other installation or machine | Separate unless the database files are copied or TSM's in-game Sync is used |

## 2. AuctionDB realm database

Path: `WTF/TradeSkillMaster_335_sqlite/<Realm>.db`, where `<Realm>` is
`GetRealmName()` with every character outside `[%w_-]` replaced by `_`
(for example `Ahn_Qiraj.db`). One file per realm. Both factions are stored in
the same file.

### 2.1 Schema

Schema version 1, tracked in `PRAGMA user_version`.

```sql
CREATE TABLE meta (
    key TEXT PRIMARY KEY,
    value TEXT
);

CREATE TABLE item (
    faction TEXT NOT NULL,
    item_id INTEGER NOT NULL,
    market_value INTEGER,
    min_buyout INTEGER,
    quantity INTEGER,
    last_scan INTEGER,
    updated_day INTEGER,
    history BLOB,
    PRIMARY KEY (faction, item_id)
);

CREATE INDEX item_market_value ON item(market_value);
CREATE INDEX item_lookup ON item(item_id);
```

### 2.2 `item` columns

| Column | Type | Meaning |
| --- | --- | --- |
| `faction` | TEXT | `UnitFactionGroup("player")`: `Alliance`, `Horde`, or `Unknown` |
| `item_id` | INTEGER | Numeric item ID |
| `market_value` | INTEGER | Last computed weighted market value (copper) |
| `min_buyout` | INTEGER | Last minimum buyout seen for the item (copper), nullable |
| `quantity` | INTEGER | Units listed in the last scan, nullable |
| `last_scan` | INTEGER | `lastCompleteScan` of the scan that produced the row (a `time()` value), nullable |
| `updated_day` | INTEGER | `TSM.Data:GetDay()` at the time the row was written |
| `history` | BLOB | `Lib.Pack(scans)` - the daily scan table |

`history` is a binary-encoded Lua table, not the SavedVariables rope. It maps
a day number to either a number or an `{ avg = ..., count = ... }` table; very
old decoded data can still contain an array of per-scan prices. `Lib.Pack`
rejects cycles, functions, userdata, NaN and infinity.

The row is replaced on every flush (`INSERT OR REPLACE`), so there is exactly
one current row per faction and item. History normalization (recent-day
`{avg, count}` handling, the 15-day weighting window) happens in Lua in
`Data:UpdateMarketValue` before the row is queued, exactly as before.

### 2.3 `meta` keys

| Key | Value |
| --- | --- |
| `auctiondb_sv_imported:<faction>` | `time()` of the successful import; its presence skips conversion |
| `auctiondb_scan_data_backup:<faction>` | The original `scanData` string, archived verbatim before the SavedVariables copy is cleared |
| `auctiondb_sv_import_size:<faction>` | Byte length of the archived string |

The archive is for recovery and inspection. The live read path never uses it.

### 2.4 Write path

`Modules/data.lua` calls `TSM_Storage:QueueItem(itemID, data)` after
`UpdateMarketValue`, during app-data processing, and when the minimum-buyout
pass touches an existing item. The queue coalesces by item ID (last write
wins) and flushes:

- when it reaches 1000 items;
- every 5 seconds on an `OnUpdate` handler;
- when scan processing finishes;
- at `PLAYER_LOGOUT`.

A flush packs each item's history and runs one prepared `INSERT OR REPLACE`
per item inside one transaction. On failure the batch is restored to the
queue and retried on the next flush. Per-item history tables are packed at
flush time, not queued as blobs, so memory is not duplicated while waiting.

New scans are written under the logged-in faction. The `faction` column keeps
rows attributable without moving or deleting anything.

### 2.5 Read path

At login: `Lib.OnAvailable` (2 s timeout) -> open -> migrate -> one-time import
if the faction marker is absent -> clear `TSM.data` -> `LoadInto`.

`LoadInto` selects `item_id, market_value, min_buyout, quantity, last_scan,
history` for both factions ordered by `COALESCE(last_scan, 0)`, unpacks one
history blob per row, and rebuilds
`TSM.data[itemID] = { marketValue, minBuyout, quantity, lastScan, scans }`.
Later rows overwrite earlier ones, so the row with the newest `last_scan` wins
per item. Rows written by the initial conversion use the import day for
`updated_day` and keep the `lastScan` decoded from the legacy data.

## 3. Module database

Path: `WTF/TradeSkillMaster_335_sqlite/tsm_modules.db`. One file for every
non-AuctionDB module table. There is no realm, faction or character column:
those scopes live inside the packed blobs, keyed the same way AceDB keyed
them.

### 3.1 Schema

Schema version 1, tracked in `PRAGMA user_version`.

```sql
CREATE TABLE module_section (
    module TEXT NOT NULL,
    section TEXT NOT NULL,
    data BLOB NOT NULL,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (module, section)
);

CREATE TABLE module_meta (
    key TEXT PRIMARY KEY,
    value TEXT
);
```

### 3.2 Rows

`module` is one of:

| Module | Raw SavedVariables global |
| --- | --- |
| `AppData` | `TradeSkillMasterAppDB` |
| `Core` | `TradeSkillMasterDB` |
| `Accounting` | `TradeSkillMaster_AccountingDB` |
| `AuctionDB` | `TradeSkillMaster_AuctionDBDB` |
| `Auctioning` | `TradeSkillMaster_AuctioningDB` |
| `Crafting` | `TradeSkillMaster_CraftingDB` |
| `Destroying` | `TradeSkillMaster_DestroyingDB` |
| `ItemTracker` | `TradeSkillMaster_ItemTrackerDB` |
| `Mailing` | `TradeSkillMaster_MailingDB` |
| `Shopping` | `TradeSkillMaster_ShoppingDB` |
| `Warehousing` | `TradeSkillMaster_WarehousingDB` |

`section` is a top-level key of the raw AceDB table, and `data` is
`Lib.Pack(value)` for that whole section. In practice the sections are:

| Section | AceDB scope | Example contents |
| --- | --- | --- |
| `global` | Account | Core operations/custom prices, module options |
| `profiles` | Account | Every named profile, keyed by profile name |
| `profileKeys` | Account-wide map, per character | `"Name - Realm"` -> selected profile name |
| `realm` | Realm (shared by both factions) | Scans' app data, ledger CSVs, ItemTracker characters, mail targets, BagState |
| `factionrealm` | One faction + realm | Auctioning player/whitelist/lastSoldFilter only |
| `char` | One character | Mailing gold target and keep amount |
| `class`, `race`, `faction`, `factionrealmregion`, `locale` | AceDB scopes | Not used by current TSM defaults; mirrored if present |

"Account" in this column is the logical AceDB scope. Physically the module
database is installation-wide, so on a multi-account installation those
sections are shared (section 6.5).

### 3.2.1 Where each module's data lives

| Module | Main `realm` data | Other sections |
| --- | --- | --- |
| `Core` | characters, accountKey, syncAccounts, page cache | `global`: operations, custom prices; `profiles`: groups, items, operations |
| `AuctionDB` | appData, lastCompleteScan, appDataUpdate; `scanData` is cleared | `profiles`: display/tooltip options |
| `Accounting` | CSV sales/buys/income/expense, goldLog, ledger settings | `global`: item strings |
| `Auctioning` | `factionrealm`: player, whitelist, lastSoldFilter | `global`: posting/cancel options |
| `Crafting` | tradeSkills, crafts, queueStatus, gathering, craftingCostCache | `global`: crafting options |
| `Destroying` | none | `global`: history, ignore list |
| `ItemTracker` | characters (per-character inventory), guilds, ignoreGuilds | `global`: tooltip mode; `profiles`: price source |
| `Mailing` | mailTargets, mailItems, deMailTarget | `char`: goldMailTarget, goldKeepAmount; `global`: mail options |
| `Shopping` | none | `global`: searches, posting options |
| `Warehousing` | BagState | `global`: bag/bank options |
| `AppData` | legacy app-data emulation, normally empty | none |

AuctionDB's actual scan rows are not in this database; only its small settings
and app-data queue are.

| `module_meta` key | Value |
| --- | --- |
| `<module>.updated_at` | `time()` of the last successful module save |
| `sv_import_complete` | Set after the first fully successful save-and-clear; disables further Lua SavedVariables imports |

`module_meta` is diagnostic and migration-tracking only.

`/tsm storestatus` prints the module database path, restore readiness, the
SavedVariables import state and per-module section counts and sizes.

### 3.3 Save and restore

- **First-run import:** when a module first calls `Restore` and has no rows in
  `module_section` yet, the current Lua SavedVariables table is packed and
  written immediately, without clearing it. A clean SavedVariables setup is
  therefore persisted at login, not only at logout; later calls never
  overwrite existing rows. `Restore` opens the store lazily, so module load
  order does not matter. AuctionDB's `realm` is excluded here because it
  still holds the legacy `scanData` rope that the typed realm database imports
  separately; the logout save stores it after conversion.
- **One-time flag:** after the first fully successful save-and-clear, the store
  writes `module_meta["sv_import_complete"]`. Every later `Restore` skips the
  Lua import and reads SQLite only. A module whose save failed stays non-empty
  and is still used as recovery data until its next successful save.
- **Restore by name:** `Restore("TradeSkillMasterDB", "Core")` looks up the
  global and creates an empty table if the client did not load a SavedVariables
  file. This is required after the flag is set and the old files are gone.
- **Empty SavedVariables after the first run:** a successful logout clears each
  module table. The first run leaves those empty tables in place so the client
  overwrites the legacy files with empty data; from the second run onward the
  empty globals are removed, so the client has no data to write. TSM does not
  store module data in SavedVariables again. If a module's save failed, its
  non-empty table is kept and written for recovery. WoW still creates the files
  themselves because the TOC declares the variables; that declaration cannot be
  removed at runtime. Deleting the `.lua` files after the first run is safe but
  means a future fresh install has no legacy data to import.
- **Save:** at `PLAYER_LOGOUT`, `SaveAllAndClear` walks every module whose raw
  global is a non-empty table. `SaveModule` deletes that module's old rows and
  inserts the current top-level sections in one transaction. If every section
  packed, `SaveAndClearModule` then empties the raw table, so the client writes
  an empty SavedVariables table. If any section cannot be packed, the whole
  module is left in SavedVariables (nothing is lost there); the database keeps
  only the sections that could be packed. The logout handler is registered on
  `PLAYER_LOGIN`, so it runs after the modules' AceDB shutdown handlers and
  after AuctionDB's `Serialize`.
- **Restore:** each module calls `Restore(rawDB, moduleName)` before
  `AceDB:New`. Sections missing from `rawDB` are unpacked from SQLite; existing
  values always win. After a normal SQLite session the raw table is empty, so
  every section comes back from the database.
- **Late-bridge guard:** the first `Restore` records whether the database was
  open (`restoreReady`). If the DLL registers after login, the raw tables may
  still be defaults; `SaveAllAndClear` then refuses to save or clear and asks
  for one `/reload`.

### 3.4 Blob caveats

`Lib.Pack` serializes shared references twice: it only rejects true cycles.
A table referenced from two keys in one module section is stored twice. On
restore the two keys become independent tables again.

Module sections are opaque blobs: you can inspect sizes and timestamps with
SQL, but you cannot query settings without unpacking in Lua.

## 4. Old SavedVariables layout

### 4.1 Files

The client wrote one Lua file per addon under the current WoW account:

```
WTF/Account/<ACCOUNT>/SavedVariables/
    TradeSkillMaster.lua          -- TradeSkillMasterAppDB, TradeSkillMasterDB
    TradeSkillMaster_AuctionDB.lua
    TradeSkillMaster_Accounting.lua
    TradeSkillMaster_Auctioning.lua
    TradeSkillMaster_Crafting.lua
    TradeSkillMaster_Destroying.lua
    TradeSkillMaster_ItemTracker.lua
    TradeSkillMaster_Mailing.lua
    TradeSkillMaster_Shopping.lua
    TradeSkillMaster_Warehousing.lua
```

Each file is Lua source executed by the client at login: the whole table is
parsed, then AceDB copies defaults and binds sections.

### 4.2 Raw table shape

AceDB stores all scopes in one global table per addon:

```lua
TradeSkillMaster_AuctionDBDB = {
    global = { ... },                       -- account-wide settings
    profiles = {                            -- every named profile
        Default = { ... },
        PvP = { ... },
    },
    profileKeys = {                         -- per-character selection
        ["Name - Realm"] = "Default",
    },
    realm = {                               -- one entry per realm, shared by both factions
        ["Realm"] = {
            scanData = "<rope string>",
            appData = { ... },
            -- ...
        },
    },
    char = {                                -- only modules with char defaults
        ["Name - Realm"] = { ... },         -- e.g. Mailing gold target
    },
}
```

AuctionDB's `scanData` was one rope string per realm, holding every scanned
item. `TSM:Deserialize` decoded it on a threaded login pass; `TSM:Serialize`
re-encoded every item at logout and handed the string back to the client for
the Lua-file write.

## 5. Old vs new comparison

| Aspect | SavedVariables (old) | SQLite (new) |
| --- | --- | --- |
| Location | `WTF/Account/<ACCOUNT>/SavedVariables/*.lua` | `WTF/TradeSkillMaster_335_sqlite/<Realm>.db`, `tsm_modules.db` |
| File count | 10 Lua files | 2 databases (+ WAL/SHM while open) |
| Format | Lua source, client serialization | SQLite pages; typed rows for AuctionDB, `Lib.Pack` blobs for module sections |
| AuctionDB granularity | One `scanData` string per realm; whole string re-encoded at logout | One row per item per faction; row-level upserts |
| AuctionDB write cadence | Logout only (plus in-memory updates) | Every 1000 items, every 5 s, scan completion, logout |
| Other modules' write cadence | Whole file rewritten at logout | Whole module packed and rewritten at logout (not incremental) |
| Login cost | Client parses all Lua files; TSM decodes every scan in a time-sliced thread | Client parses (now empty) Lua files; module sections unpack before `AceDB:New`; AuctionDB rows stream and unpack in one pass |
| Crash resilience | Whole-file write at exit; client `.bak` is the fallback | WAL + transaction per flush; failed batch retried; committed data survives a crash |
| Partial update | No | AuctionDB yes; module sections still whole-section replacement |
| Queryability | None | SQL over AuctionDB `item`/`meta`; module sections opaque |
| External tools | Text editor / Lua | `sqlite3` CLI or any SQLite browser |
| Backup | Copy `*.lua` while the client is closed | Copy `.db` (and WAL/SHM, or close the client first) |
| Migration | n/a | One-time `scanData` decode + archive; module sections imported into SQLite at first login |
| Account scope | Per WoW account | Per game installation (see 6.5) |

What did **not** get faster:

- Non-AuctionDB modules are still serialized as a whole at logout, only now by
  `Lib.Pack` into SQLite instead of by the client into Lua source. They do not
  write during play.
- Login still unpacks every module section and every AuctionDB history blob.
  The SavedVariables parse is gone, but the data volume still has to be
  decoded.
- The SavedVariables rope codec is only used to decode the legacy `scanData`
  during conversion. SQLite history uses `Lib.Pack`, not the rope.

## 6. Sharing model

### 6.1 Scope matrix

| Data | Old SavedVariables | New SQLite | Shared between |
| --- | --- | --- | --- |
| `global` sections | Per WoW account | `module_section` blob in `tsm_modules.db` | Every character, realm and faction on the current install (see 6.5) |
| `profiles` / `profileKeys` | Per WoW account; profile selected per character | Same sections in the module blob | Every character and realm on the install; each character keeps its own selected profile |
| `realm` module data | Per realm, all keys in one file | `realm` blob in `tsm_modules.db`, all keys | Every character of the realm, both factions |
| `factionrealm` module data (Auctioning) | Per faction + realm, all keys in one file | `factionrealm` blob in `tsm_modules.db`, all keys | Characters of the same faction on the same realm |
| AuctionDB scans | Per realm, inside `scanData` | `item` rows in `<Realm>.db` | Every character of the realm; reads merge both factions, the newer `last_scan` row wins per item |
| `char` sections | Per character, e.g. Mailing gold target | `char` blob in `tsm_modules.db` | No other character |
| Profiles themselves | Per WoW account | Per install | Every character using that profile name |

### 6.2 Realm

In 3.3.5 a server is a realm; there are no connected realms, so `GetRealmName()`
is the only server key.

- AuctionDB: one file per realm, so realms never read each other's scan
  history. Realm name is sanitized for the filename.
- Module data: all realms live in one `tsm_modules.db`, but inside the packed
  `realm` section they remain separate keys (`"Realm"`). Auctioning's
  `factionrealm` section keeps its `"<Faction> - <Realm>"` keys. No cross-realm
  merging.
- A realm rename or transfer does not migrate data: the old realm's file and
  keys remain, and the new realm starts empty. Copying data requires renaming
  the `.db` file and the realm keys.

### 6.3 Faction

This fork shares data across factions on the same realm:

- Core, AuctionDB, Accounting, Crafting, ItemTracker, Mailing, Shopping and
  Warehousing store their data in AceDB's `realm` scope, so Alliance and Horde
  characters on the realm read and write the same table (the one `"Realm"`
  key). No toggle or reload is involved.
- AuctionDB keeps one row per faction but reads both, keeping the newest
  `last_scan` row per item. New scans are always written under the logged-in
  faction, so the other faction's row can be older. The merge is row-level, not
  a day-by-day union.
- `adbreset` deletes all rows and the import markers (both factions).
  Archived `scanData` backup keys are not deleted.
- Auctioning's `player`, `whitelist` and `lastSoldFilter` still use
  `factionrealm`, so they remain per faction + realm.

### 6.4 Characters

- Every character of the same realm shares the same `realm` table, as in TSM
  2.x. AuctionDB prices, Accounting ledger, Crafting queue, Warehousing state
  and TSM groups are shared across both factions.
- ItemTracker keeps per-character inventories inside `realm.characters`
  (keyed by character name), so alts see each other's inventories but the
  records stay distinct.
- `char` sections are genuinely per character. Mailing stores
  `goldMailTarget` and `goldKeepAmount` there, so each character can mail gold
  to a different alt.
- Profile selection is per character (`profileKeys["Name - Realm"]`), while the
  profile contents are shared. Two characters can therefore use different
  option sets without duplicating the profile data.

### 6.5 Accounts

This is the one behavior that changed in a user-visible way:

- **Old:** SavedVariables lived under `WTF/Account/<ACCOUNT>/`, so two WoW
  accounts on the same client installation had separate TSM data.
- **New:** relative SQLite paths resolve against the game directory, so
  `WTF/TradeSkillMaster_335_sqlite/` is shared by every WoW account that uses
  that installation. There is no account column in either schema and no
  account segment in the path.

Consequences on a multi-account installation:

- Both accounts read and write the same AuctionDB realm database. Rows are
  keyed only by faction and item, so the accounts' scans overwrite each other;
  the newer `last_scan` row wins on read.
- Both accounts read and write the same module sections: global settings,
  profiles, profile selections, ledger, inventory and mail targets are
  effectively shared.
- Module sections are saved as a whole at logout, so the last account to log
  out replaces what that module's section contained. AuctionDB rows are
  per item, so the newest write per item wins.

If per-account isolation is required, the options are a launcher that sets a
per-account path, a DLL-exposed account identifier, or adding an `account`
column plus a path segment once such an identifier is available. Do not assume
a 3.3.5 Lua API exposes the account name; none is used today. On **different**
machines or installations the databases are separate, and TSM's existing
in-game Sync (section 6.6) remains the cross-account mechanism.

### 6.6 Existing TSM account sync

The storage port does not remove TSM's older multi-account sync, and the two
mechanisms are independent:

- TSM's **Sync** module (`TSMAPI.Sync`, `Core/Sync.lua`) sends compressed
  AceComm addon messages (`TSMSyncData`) between two accounts that are logged
  in at the same time, on the same realm and faction. It is set up manually in
  TSM options by entering the other account's character name on both sides,
  and it syncs ItemTracker character data and Crafting trade-skill knowledge.
  `realm.syncAccounts` records the known account keys.
- The SQLite databases add a second, implicit sharing path only when both
  accounts use the same game installation (section 6.5). On different
  machines, copying the database files or the existing in-game Sync are still
  the only ways to move data.
- The Sync module is realm- and faction-bound; it does not sync across realms
  or factions. There is no TSM server or cloud storage; Sync's addon messages
  travel over the game's own chat channel.
- Data does not move between machines unless the database files are copied.
- Data does not move between factions or realms automatically.

## 7. Backup and recovery

- Close the client before copying `WTF/TradeSkillMaster_335_sqlite/`. If it
  must stay running, copy the `.db`, `.db-wal` and `.db-shm` files together;
  copying only the `.db` can miss the latest committed transactions.
- Losing `<Realm>.db` loses AuctionDB scan history. The old `scanData` archive
  is inside that same file, so it is lost too. The SavedVariables copy was
  cleared during conversion.
- Losing `tsm_modules.db` loses every other module's data. The raw
  SavedVariables tables are empty after a successful save/clear cycle.
- Before the first conversion, keep a copy of
  `WTF/Account/<ACCOUNT>/SavedVariables/TradeSkillMaster*.lua`. That is the
  only rollback source for pre-SQLite data.
- To inspect data:

```
sqlite3 "WTF/TradeSkillMaster_335_sqlite/<Realm>.db" \
  "SELECT faction, COUNT(*) FROM item GROUP BY faction"
sqlite3 "WTF/TradeSkillMaster_335_sqlite/<Realm>.db" \
  "SELECT key, length(value) FROM meta"
sqlite3 "WTF/TradeSkillMaster_335_sqlite/tsm_modules.db" \
  "SELECT module, section, length(data), datetime(updated_at,'unixepoch') FROM module_section ORDER BY module, section"
```

## 8. Planned typed tables (not implemented)

The module mirror is the catch-all. These typed schemas are the next phase and
are described in more detail in [SQLITE-PORT.md](SQLITE-PORT.md) section 8:

| Data | Planned table |
| --- | --- |
| Accounting sales/purchases | `sale`, `buy` keyed by faction and record time |
| Accounting money/gold log | `money`, `gold_log` |
| ItemTracker inventory | `inventory(faction, character, item_id, bags, bank, mail, guild_bank, auctions, captured_at)` |
| Auctioning player/whitelist | Small KV or typed table |
| Crafting professions/crafts/queue | `profession`, `craft`, `craft_queue` |
| Mailing / Warehousing | KV or small typed tables |

Until those land, those modules remain whole-section blobs written at logout
and are not queryable with SQL.
