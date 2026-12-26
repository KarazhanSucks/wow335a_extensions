# AuctionDB SQLite port

Status: implemented for AuctionDB and all TSM module tables. SQLite is a hard
requirement.

This is the TSM-specific application of the general SQLite stack. The general
library is shipped as `TradeSkillMaster/Libs/LibSQLite-1.0/`; the native
`wow_sqlite.dll` is installed with the client mod, not with the addon. The DLL,
its loader and the client-mod plugin configuration live in the companion
project <https://github.com/KarazhanSucks/wow335a_extensions>.

For the full DDL, the old/new comparison and the account/realm sharing rules,
see [STORAGE-MODEL.md](STORAGE-MODEL.md). For the DLL ABI and Lua API, see
[NATIVE-STORAGE.md](NATIVE-STORAGE.md).

## 1. What moved and what did not

AceDB keeps the settings and small namespaces; the large, append-heavy scan
history moves to SQLite.

| Data | Storage |
| --- | --- |
| AuctionDB scan history (`scanData`, market value, min buyout, quantity) | **SQLite typed table**; the original `scanData` is archived in SQLite |
| Every other TSM module table (core settings, Accounting, ItemTracker, Mailing, Warehousing, Auctioning, Crafting, Destroying, Shopping) | **SQLite module mirror** (`tsm_modules.db`) |
| AuctionDB settings (`lastCompleteScan`, app data, options) | SQLite mirror |

SavedVariables are a one-time migration source, not a live fallback:

1. On the first login with the DLL, the existing SavedVariables data is
   imported into SQLite.
2. After a fully successful per-module save, the raw module table is
   cleared; the client writes an empty table at logout.
3. On later logins, sections are restored from SQLite before `AceDB:New`.

There is intentionally no ongoing SavedVariables copy. A missing DLL after
migration means the data is unavailable until the DLL is restored; the SQLite
files are the save data now.

## 2. Database

```
WTF/TradeSkillMaster_335_sqlite/<Realm>.db
```

One database per realm. Every item row carries the faction. Data is shared
across factions on the realm (like the rest of this TSM fork): reads cover
both factions' rows and the newer scan wins per item; new scans are written
under the logged-in faction.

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

- `history` is `Lib.Pack(scans)`: the same daily scan table AuctionDB already
  uses, packed as one binary blob. One row per item per faction, not one row
  per item-day.
- The schema version lives in `PRAGMA user_version`; `meta` holds the
  per-faction import marker and diagnostics.
- WAL mode with `synchronous=NORMAL`; one connection, one writer thread (the
  client's Lua thread).

## 3. Old -> new conversion

Runs once per faction, on the first login where SQLite is available.

1. If `meta["auctiondb_sv_imported:<faction>"]` exists, do nothing.
2. Else read `TSM.db.realm.scanData`.
   - Empty: write the marker, done.
   - Non-empty: `TSM:Deserialize(scanData, decoded, true)`, which decodes every
     item with the existing legacy codec.
3. In one `BEGIN IMMEDIATE` transaction, insert one row per item:
   `Lib.Pack(data.scans)` into `history`, plus market value, min buyout,
   quantity and last scan.
4. Write the per-faction marker in the same database (separate statement after
   the item transaction commits).
5. Archive the raw `scanData` string in `meta` under
   `auctiondb_scan_data_backup:<faction>`, then clear
   `TSM.db.realm.scanData`. This satisfies "keep scanData" without
   keeping it in the legacy table: the original bytes remain in SQLite.

If step 3 or the archive write fails, the transaction rolls back and `scanData`
is untouched. AuctionDB prints an error and loads no price data for that
session; the next login retries the import.

After a successful import, `scanData` is empty in SavedVariables and
`TSM:Serialize` skips the legacy encoder. Deleting the `.db` file loses the
scan history; there is deliberately no SavedVariables fallback after the
initial conversion. Back up `WTF/TradeSkillMaster_335_sqlite/`.

## 4. New data capture

`Modules/data.lua` calls `TSM_Storage:QueueItem(itemID, data)` after
`UpdateMarketValue` for every processed item, and after wiping `minBuyout`
during a scan. The queue:

- coalesces repeated updates to the same item (last wins);
- flushes every 1000 items, every 5 seconds on a frame, when the scan
  processing queue finishes, and at `PLAYER_LOGOUT`;
- writes one prepared `INSERT OR REPLACE` per item inside one transaction per
  flush, with the packed history BLOB;
- keeps the batch on failure and retries on the next tick.

`TSM:Serialize` checks `TSM_Storage:IsActive()` and skips the SavedVariables
encoder entirely when the SQLite backend was opened, clearing `scanData`
instead. The original string lives in the SQLite archive.

### Write cadence

The frequency is deliberately low to avoid WAL churn:

| Path | Cadence |
| --- | --- |
| AuctionDB scan batches | 1000 items, 5 s, scan completion, or logout |
| AuctionDB initial conversion | one transaction per faction |
| Generic module data mirror | first login import, then once per module at logout |

Every write is a transaction; there are no per-row autocommits. WAL with
`synchronous=NORMAL` keeps commits cheap, and the writer is the client Lua
thread (the DLL connection is single-threaded).

## 5. Login / read path

1. `TSM_ModuleStore:Restore` runs before each module's `AceDB:New`, so the
   settings and small tables are back in Lua before AceDB reads them.
2. `TSM_Storage:Initialize` probes the bridge (`Lib.OnAvailable`, 2 s timeout).
3. If available: open, migrate the schema, import the legacy `scanData` if
   needed, clear `TSM.data`, and `LoadInto(TSM.data)` streams every row from
   `item` and unpacks the history BLOB.
4. If not available, or the import/load fails: AuctionDB prints a clear error
   and has no price data for the session. There is no SavedVariables read
   path to fall back to.

Pending app data is applied after the SQLite load and queued for writing.

## 6. Cross-faction behavior

- `LoadInto` always reads every faction's rows, ordered by `last_scan` so the
  newer row wins per item. If one side has never seen an item, the other
  side's row is used.
- New scans are written under the logged-in faction. There is no toggle: the
  realm data is shared between Alliance and Horde characters, matching the
  rest of this TSM fork.
- `Reset` (the `adbreset` popup) deletes all rows and the import markers.

The merge is row-level: the newest faction row wins for both the scalar fields
and the history blob. Two factions' scan histories for the same item are not
averaged or day-merged. That is deliberate for the first port; a per-day merge
would need a union across both blobs.

`GetOppositeFactionData` is retained for the app-data API: while SQLite is
active it returns the in-memory `TSM.data` (the same shared realm data) instead
of deserializing the now-empty `scanData` string.

## 7. SQLite requirement

`wow_sqlite.dll` is required. There is no SavedVariables read/write path after
this migration:

- If the bridge is unavailable at login, AuctionDB prints a clear error and
  loads no price data. The module store keeps the legacy tables untouched.
- If the bridge registers after login, the module store refuses to save or
  clear (the `restoreReady` guard). Run `/reload` once; the addon prints a
  message when this happens.
- The legacy tables are read only for the initial conversion. They are not a
  live fallback afterwards.

The 2 s availability probe still runs because the DLL can publish its Lua
global shortly after addon files load; it is not a fallback gate.

The SavedVariables codec is the one this TSM fork already ships (absolute
day values). The compact delta-day codec was not ported because, with SQLite
active, `Serialize` flushes and clears `scanData` instead of encoding the whole
database.

## 7.1 Generic module data mirror (all other data)

`TradeSkillMaster/Core/ModuleStore.lua` ports every TSM module table that does
not have a typed table yet:

```
WTF/TradeSkillMaster_335_sqlite/tsm_modules.db

CREATE TABLE module_section (
    module TEXT NOT NULL,
    section TEXT NOT NULL,
    data BLOB NOT NULL,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (module, section)
);
CREATE TABLE module_meta (key TEXT PRIMARY KEY, value TEXT);
```

- **One-time flag:** after the first fully successful save-and-clear,
  `module_meta["sv_import_complete"]` is written. Later logins skip the Lua
  import and read SQLite only. The first logout leaves empty SavedVariables
  tables so the client overwrites the legacy files with empty data; from the
  second run onward the empty globals are removed, so the client has nothing to
  write. A non-empty table left by a failed save is kept for recovery. The
  files themselves can still be created by the client because the TOC declares
  the variables, which addons cannot change at runtime.
- **Restore by name:** modules call `Restore("TradeSkillMaster_AuctionDBDB",
  "AuctionDB")`; the store creates the global table if the SavedVariables file
  was not loaded, then fills it from SQLite before `AceDB:New`.
- **First-run import:** when `Restore(rawDB, moduleName)` is called and that
  module has no rows in SQLite yet, the current Lua SavedVariables table is
  packed and written immediately, without clearing it. This makes a clean
  SavedVariables setup the source for the initial conversion at login, rather
  than deferring it to logout. Later calls never overwrite existing rows.
  `Restore` initializes the store itself if necessary, so module load order
  does not matter.
- **Save and clear:** a `PLAYER_LOGOUT` handler registered on `PLAYER_LOGIN`
  runs after the modules' AceDB handlers and after AuctionDB's `Serialize`. It
  walks every top-level section of each module's raw `*DB` global, packs the
  value with `Lib.Pack`, and replaces that module's rows in one transaction. If
  every section was packed and committed, the raw table is then cleared, so the
  client writes an empty table. If any section cannot be packed, the whole
  module stays in its legacy table; nothing is lost.
- **Late bridge guard:** if the DLL was not ready when the first module called
  `Restore`, the raw tables may still be empty/defaults. In that case
  `SaveAllAndClear` refuses to run, logs a request to `/reload`, and leaves both
  SQLite and the legacy tables untouched. This prevents an empty session from
  overwriting good rows.
- **Restore:** each module calls `TSM_ModuleStore:Restore(rawDB, moduleName)`
  before `AceDB:New`. Sections missing from the legacy table are unpacked from
  SQLite; existing values win (for example, data written by a session that ran
  without the DLL). After a normal SQLite session the table is empty, so every
  section is restored from the database.
- **Skip rules:** sections that cannot be packed (too large, cyclic, function
  or userdata values) are logged and skipped, and the module is not cleared.
  AuctionDB's `realm` section is skipped during the first-run import because it
  still holds the legacy `scanData` rope, which the typed database imports
  separately; the logout save stores the cleared section.
- **Modules:** `Core` (`TradeSkillMasterDB`), `AppData`
  (`TradeSkillMasterAppDB`), and `Accounting`, `AuctionDB`, `Auctioning`,
  `Crafting`, `Destroying`, `ItemTracker`, `Mailing`, `Shopping` and
  `Warehousing` for their respective `*DB` globals.
- **Diagnostics:** `/tsm storestatus` prints the module database path, restore
  readiness, the SavedVariables import state and per-module section counts and
  sizes. `/tsm lasterror` prints the most recent TSM error with its stack.

The mirror is a catch-all, not the final shape for hot data. It runs at logout,
so it does not make those modules incremental; typed tables do. The translation
plan is:

| Module / data | Current SQLite form | Typed target (next phase) |
| --- | --- | --- |
| AuctionDB market/history | typed `item` table, incremental | done; lazy history loading later |
| AuctionDB `scanData` | archived in `meta`; legacy table cleared | typed table is the live store |
| AuctionDB settings | module mirror | keep mirror until the typed table is proven |
| Accounting item records | module mirror (CSV strings packed at logout) | `sale`, `buy`, `auction_event`; converter from the CSV strings; hooks at `InsertItemRecord` |
| Accounting money/gold log | module mirror | `money`, `gold_log`; hooks at `InsertMoney*` and `LogGold` |
| ItemTracker characters/inventory | module mirror | `inventory('faction','character','item_id',...)`; converter from `characters`; snapshot hooks |
| Auctioning player/whitelist | module mirror | small KV/typed table |
| Crafting trade skills/crafts/queue | module mirror | `profession`, `craft`, `craft_queue` |
| Mailing mail targets/items | module mirror | KV/typed table |
| Warehousing BagState | module mirror | KV/typed table |
| Core groups/operations/profiles | module mirror | keep AceDB for editing semantics; queryable copies later |

## 8. Remaining modules (phase 2+)

The same pattern applies, with different schemas and hooks:

### Accounting

- Tables: `sale`, `buy`, `money`, `gold_log` keyed by faction and record time.
- Converter: decode `csvSales`, `csvBuys`, `csvIncome`, `csvExpense`,
  `csvExpired`, `csvCancelled` with `LibParse:CSVDecode` and the module's
  `*_KEYS` lists; import in chunks; write a per-faction marker; clear the CSV
  strings.
- Capture: hook the two record insertion points in `Modules/data.lua`
  (`LoadItemRecords` and the new-record path) and queue typed rows.
- Keep small settings (`timeFormat`, `mvSource`, tooltip flags) in AceDB.

### ItemTracker

- Table: `inventory(faction, character, item_id, bags, bank, mail, guild_bank,
  auctions, captured_at)` with `PRIMARY KEY (faction, character, item_id)`.
- Converter: walk `TSM.db.realm.characters` and insert one row per item bucket,
  then clear the character tables.
- Capture: queue a character snapshot after each inventory update.

### Mailing / Warehousing

Their `realm` tables are small (`mailTargets`, `mailItems`, `BagState`).
They can stay in the module mirror, or move to typed tables later; they are not
worth a custom schema yet.

## 9. Testing

- `tools/tests/sqlite_storage_spec.lua` runs the real library and
  `wow_sqlite.dll` against a real SQLite file. It covers conversion, scanData
  archiving/clearing, marker idempotence, load, queue/flush, cross-faction
  merge, reset, paths and shutdown: **40 assertions**.
- `tools/tests/sqlite_modulestore_spec.lua` covers the module mirror: pack/save,
  restore-only-missing, section removal, shared/aliased tables, cyclic section
  rejection, save-and-clear, the refusal to clear when a section cannot be
  packed, restore by global name and the one-time import flag: **67
  assertions**.
- `tools/tests/sqlite_lib_spec.lua` exercises the Lua binding against a
  recording mock bridge: **125 assertions**, runs with stock Lua 5.1.
- The two DLL specs require a Lua 5.1 host that links `lua51.dll` (for example
  the bundled host in the companion client-mod project) and are pointed at the
  DLL with `WOW_SQLITE_DLL`. With the stock Lua interpreter they cannot resolve
  the Lua API and print `SKIP`.
- `tools/tests/run-all.ps1` runs `check-tocs.ps1` (every file listed in a TOC
  exists) and every `*_spec.lua` in `tools/tests/`.
- Manual client test: install `wow_sqlite.dll` and `wow_sqlite.ini` next to
  `Wow.exe`, add `wow_sqlite = wow_sqlite.dll` to `plugins.ini`, log in, and
  check `/tsm` chat for the storage lines. Inspect both files:
  ```
  sqlite3 WTF/TradeSkillMaster_335_sqlite/<Realm>.db "SELECT faction, COUNT(*) FROM item GROUP BY faction"
  sqlite3 WTF/TradeSkillMaster_335_sqlite/tsm_modules.db "SELECT module, section, length(data) FROM module_section ORDER BY module, section"
  ```

## 10. Limitations

- AuctionDB is the only typed, incremental port. Accounting, ItemTracker and
  the other modules are mirrored at logout; they are not incremental until
  their typed tables land.
- After the initial conversion there is no SavedVariables fallback. The DLL and
  the SQLite files are required; back up `WTF/TradeSkillMaster_335_sqlite/`.
- `LoadInto` unpacks every item's history at login. That is comparable to the
  old decoder's work but removes the SavedVariables parse. Lazy per-item
  history loading is a later optimization.
- The cross-faction merge is newest-row-per-item, not a day-by-day union.
- The DLL is client-build specific. If the bridge registers after login, run
  `/reload` once before playing.
