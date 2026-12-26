# Native SQLite for WoW 3.3.5 — general-purpose DLL and Lua binding

Status: implemented. The native DLL lives in the companion client-mod project
<https://github.com/KarazhanSucks/wow335a_extensions>; the addon ships only the
Lua binding.

Implemented in this tree:

- `TradeSkillMaster/Libs/LibSQLite-1.0/LibSQLite-1.0.lua` — general-purpose Lua
  binding for a native SQLite bridge. No TSM dependency.
- `tools/tests/sqlite_lib_spec.lua` — 125 offline assertions against a recording
  mock bridge. The library is tested; the DLL is tested in the companion project.

The DLL itself is not part of this repository: it is built and distributed by the
companion client-mod project. Everything below defines its ABI and the behavior
the Lua library expects.

The document has two parts:

1. **The general layer** — a reusable SQLite reader/writer for any WoW addon:
   capabilities, native ABI, Lua API, type mapping, transactions, migrations,
   performance, security and packaging.
2. **Case study: TSM AuctionDB** — how the existing addon would use the layer,
   with measured baselines and a migration plan.

## Part I — The general layer

### 1. Scope

The goal is not a TSM feature. It is a general database facility for 3.3.5a
addons:

- a DLL that embeds SQLite in the client and exposes a small opcode bridge;
- a Lua 5.1 library that turns that bridge into a normal database API;
- a fallback path so addons that use the library still load when the DLL is
  absent.

Any addon can use it for auctions, ledgers, inventories, mail, crafting
queues, configuration snapshots, or plain structured data. The API deliberately
does not know about TSM.

### 2. What the referenced client mods provide

#### SuperWoW (WoW 1.12.1)

SuperWoW is a DLL-injected client mod [1]. Its file API is text-only and
sandboxed to `gamedirectory\imports`:

- `ImportFile("filename")` — read a text file.
- `ExportFile("filename", "text")` — create or write a text file.

It also offers `CombatLogAdd` and feature globals (`SUPERWOW_STRING`,
`SUPERWOW_VERSION`). It documents no SavedVariables API, no database, no
arbitrary path access, no append/seek, and no binary files.

#### TSWoW (WoW 3.3.5a, build 12340)

TSWoW is a server and data modding framework, but its `misc/client-extensions`
subproject builds `ClientExtensions.dll`, injected into the 12340 client. It
registers C functions directly into the game's Lua state using
`lua_pushcclosure` and `lua_setfield` [2][3], and provides binary custom
client–server packets (`CreateCustomPacket`, `WriteUInt8` … `WriteDouble`,
`WriteString`, `Send`) [4].

The reviewed tree contains `_LUA_LOG`, a `luainject` test function,
`GetSpellDescription`, and the `_CLIENT_NETWORK` primitive. It contains no
file, database, or SavedVariables API. It ships Lua 5.1 sources for building
bindings, but that does not by itself expose `io.*` to the game.

**Implication:** neither project supplies a storage engine. SuperWoW supplies
a narrow text-file API; TSWoW supplies the injection mechanism. A general
SQLite DLL is the missing piece, and this document specifies it.

### 3. What a general SQLite reader/writer provides

| Capability | What the addon gets | API |
| --- | --- | --- |
| DDL and DML | Tables, indices, views, triggers; insert/update/delete | `db:Exec`, prepared statements |
| Prepared statements | Parse once, bind and reuse; injection-safe parameters | `db:Prepare`, `stmt:Bind` |
| Row iteration | Stream results without materializing large tables | `stmt:Step`, `stmt:Rows`, `db:Each` |
| Typed values | INTEGER, FLOAT, TEXT, BLOB, NULL | `stmt:GetValue`, `GetInt`, `GetText`, `GetBlob`, `Lib.Blob`, `Lib.NULL` |
| Transactions | Atomic batches; savepoints for nesting | `db:Transaction`, `Begin/Commit/Rollback`, `Savepoint` |
| Pragmas | WAL, synchronous, busy timeout, cache size, foreign keys | `db:SetPragma`, `db:GetPragma` |
| Introspection | List tables, columns, schema | `db:Tables`, `db:Columns`, `sqlite_master` |
| Schema versioning | Migrations keyed to `PRAGMA user_version` | `db:GetUserVersion`, `db:SetUserVersion` |
| Backup | Consistent copy of a live database | `db:Backup` (`sqlite3_backup` or `VACUUM INTO`) |
| Full-text search | FTS5 indices when compiled in | ordinary SQL |
| JSON | JSON1 functions when compiled in | ordinary SQL |
| In-memory databases | Fast scratch data and tests | `Lib.Open(":memory:")` |
| External tooling | Any SQLite browser, CLI or dashboard can read the file | SQLite file format |
| WAL concurrency | Readers do not block the writer | `journal_mode=WAL` |

### 4. Architecture

```
+--------------------------------------------------------------+
| Addon Lua code                                               |
|   TSM AuctionDB / Accounting / any addon                     |
+------------------------------+-------------------------------+
                               | LibSQLite-1.0 (pure Lua)
+------------------------------v-------------------------------+
| DB object  ·  Stmt object  ·  binding  ·  transactions       |
| NULL/BLOB  ·  pragmas  ·  schema helpers  ·  statement cache |
+------------------------------+-------------------------------+
                               | WOWSQLITE_NATIVE(opcode, ...)
+------------------------------v-------------------------------+
| Native DLL                                                   |
|   opcode dispatch  ·  handle table  ·  validation            |
|   SQLite amalgamation (WAL, FTS5, JSON1)                     |
|   one writer connection  ·  serialized reader access         |
+------------------------------+-------------------------------+
                               |
                      WTF/TSMStorage.db (+ -wal, -shm)
```

Two artifacts:

- **The DLL** owns SQLite, file I/O, threading and validation. It exposes one
  global function, `WOWSQLITE_NATIVE`, rather than many globals. One
  versioned opcode surface is easier to keep stable across client builds.
- **The Lua library** owns ergonomics: statement objects, parameter tables,
  type mapping, transaction helpers, schema helpers and caching. It has no
  dependency on TSM and can be embedded by any addon.

The Lua library already supports injecting a mock backend, which is how it is
tested offline. The same mechanism lets a port provide a pure-Lua or desktop
bridge.

### 5. Native ABI

The bridge is a single global function. `opcode` is always the first argument.

```lua
local result = WOWSQLITE_NATIVE(opcode, ...)
```

#### Conventions

- Handles are positive integers chosen by the DLL. `nil` or `0` means failure.
  Handles are opaque to Lua.
- Statement indices, column indices and bind indices are 1-based.
- Success and failure follow each opcode. On failure, return
  `nil, message, code`; on success return the documented values.
- Unknown opcodes return `nil` with no message. The Lua library uses this for
  feature detection (for example, the `BACKUP` fallback).
- `STEP` returns an SQLite status: `100` (row) or `101` (done); any other value
  is an error, with `nil, message, code`.
- Strings are Lua byte strings. The DLL must use a length-aware push
  (`lua_pushlstring`) so BLOBs containing zero bytes survive.

#### Opcodes

| # | Name | Arguments | Returns on success |
| --- | --- | --- | --- |
| 1 | `OPEN` | path, flags | database handle |
| 2 | `CLOSE` | db | true |
| 3 | `EXEC` | db, sql | true, changes, lastInsertRowid |
| 4 | `PREPARE` | db, sql | statement handle |
| 5 | `FINALIZE` | stmt | true |
| 6 | `BIND_NULL` | stmt, index | true |
| 7 | `BIND_INT` | stmt, index, integer | true |
| 8 | `BIND_DOUBLE` | stmt, index, number | true |
| 9 | `BIND_TEXT` | stmt, index, string | true |
| 10 | `BIND_BLOB` | stmt, index, string | true |
| 11 | `STEP` | stmt | status (100 row, 101 done) |
| 12 | `RESET` | stmt | true |
| 13 | `CLEAR_BINDINGS` | stmt | true |
| 14 | `COLUMN_COUNT` | stmt | integer |
| 15 | `COLUMN_NAME` | stmt, index | string |
| 16 | `COLUMN_TYPE` | stmt, index | 1 integer, 2 float, 3 text, 4 blob, 5 null |
| 17 | `COLUMN_INT` | stmt, index | number |
| 18 | `COLUMN_DOUBLE` | stmt, index | number |
| 19 | `COLUMN_TEXT` | stmt, index | string |
| 20 | `COLUMN_BLOB` | stmt, index | string |
| 21 | `ERRMSG` | db or stmt | string |
| 22 | `ERRCODE` | db or stmt | integer |
| 23 | `CHANGES` | db | integer |
| 24 | `LAST_INSERT_ROWID` | db | integer |
| 25 | `BUSY_TIMEOUT` | db, milliseconds | true |
| 26 | `PARAM_COUNT` | stmt | integer |
| 27 | `PARAM_INDEX` | stmt, name | integer (0 when absent) |
| 28 | `PARAM_NAME` | stmt, index | string |
| 29 | `BACKUP` | db, path | true |
| 30 | `VERSION` | — | SQLite version string |
| 31 | `ABI_VERSION` | — | integer |

`flags` for `OPEN`: bit 0 set means read-only. The Lua library passes `1` for
`options.readOnly` and `0` otherwise.

`BUSY_TIMEOUT` exists for completeness; the Lua library currently sets the
timeout with `PRAGMA busy_timeout`, which works everywhere.

#### Handle and lifetime rules

- A statement belongs to the database that prepared it.
- `CLOSE` must finalize every outstanding statement, or the DLL does it and
  reports success; either way the Lua library finalizes explicitly first.
- `FINALIZE` is idempotent from Lua's perspective: the library drops the handle
  before calling the DLL and will not call it twice.
- After `CLOSE`, every operation on the database or its statements returns
  `nil, "database is closed"` / `"statement is closed"` from the Lua layer.

#### Threading

- Compile SQLite with `SQLITE_THREADSAFE=1`, or guard every call with a mutex.
- A single connection is not safe for concurrent use from Lua and a worker
  thread. Recommended: one writable connection owned by the writer thread and
  one read-only connection per reading thread.
- Never call Lua from the writer thread. Queue plain C structs, not Lua values.
- WAL lets readers proceed while a writer commits. `busy_timeout` handles the
  rare writer/writer case.

#### Lua injection and versioning

The DLL must find the client's Lua state. TSWoW's `ClientLua.cpp` demonstrates
the pattern on build 12340: resolve fixed addresses for `GetLuaState`,
`lua_pushcclosure` and `lua_setfield`, then register functions from a detour of
`LoadScriptFunctions`. Addresses differ per client build.

Rules for a shippable DLL:

- Gate on the client build and `ABI_VERSION`; refuse to load on unknown builds
  rather than crashing.
- Register exactly one global (`WOWSQLITE_NATIVE`); route opcodes internally.
- Use integer handles instead of Lua userdata to minimize Lua API surface.
- Validate every Lua argument: counts, string lengths, index ranges, path
  strings. Cap allocation sizes.
- Keep a per-handle last-error string for `ERRMSG`.

### 6. Lua library API — `LibSQLite-1.0`

The library is loaded from the core TOC:
`Libs\LibSQLite-1.0\LibSQLite-1.0.lua`. It registers with LibStub as
`LibSQLite-1.0`, sets `_G.LibSQLite`, and returns the table. It has no
dependencies.

#### Availability and backend injection

```lua
LibSQLite.IsAvailable()        --> boolean
LibSQLite.Version()            --> SQLite version string or nil
LibSQLite.ABIVersion()         --> ABI number or nil
LibSQLite.SetBackend(fn)       --> use an alternate bridge (tests, ports)
LibSQLite.GetBackend()         --> the active bridge function
```

The default bridge is the global `WOWSQLITE_NATIVE`.

#### Opening and closing

```lua
local db = LibSQLite.Open(path, options)
-- path: file path or ":memory:" (default)
-- options = {
--   readOnly    = false,
--   busyTimeout = 5000,           -- milliseconds
--   journalMode = "WAL",
--   synchronous = "NORMAL",
--   tempStore   = "MEMORY",
--   foreignKeys = true,
--   cacheLimit  = 32,             -- cached prepared statements, 0 disables
-- }

db:Close()                      --> true | nil, error
```

Opening applies the pragmas in order. WAL is not meaningful for `:memory:` but
is harmless.

#### Executing SQL

```lua
db:Exec(sql)                    --> true, changes, lastInsertRowid
                                --> nil, error, code
db:Prepare(sql)                 --> stmt | nil, error
db:Query(sql, params, named)    --> rows | nil, error, code
db:QueryNamed(sql, params)      --> rows keyed by column name
db:QueryCached(sql, params, named)
db:Each(sql, params, fn, named) --> true | nil, error, code
```

`Query` always finalizes its statement. `QueryCached` keeps an LRU of prepared
statements per database (`cacheLimit`), resets them between uses, and finalizes
evicted statements. `Each` streams rows through a callback without building a
result table.

#### Statements

```lua
stmt:Bind(params)               -- array and/or named table
stmt:BindValue(index, value)
stmt:ParameterCount()           --> integer
stmt:ParameterName(index)       --> string
stmt:ParameterIndex(name)       --> integer (0 when absent)
stmt:Step()                     --> true (row) | false (done) | nil, error, code
stmt:Rows(named)                --> iterator
stmt:Row(named)                 --> row table for the current row
stmt:ColumnCount()
stmt:ColumnName(index)
stmt:ColumnType(index)          --> "integer" | "float" | "text" | "blob" | "null"
stmt:GetValue(index)            --> typed value, nil for NULL
stmt:GetInt(index)
stmt:GetDouble(index)
stmt:GetText(index)             --> exact decimal text for large integers
stmt:GetBlob(index)
stmt:Reset()
stmt:ClearBindings()
stmt:Finalize()
```

Binding rules:

| Lua value | Bound as |
| --- | --- |
| `nil` | SQL NULL |
| `true` / `false` | INTEGER 1 / 0 |
| integral number within ±2^53 | INTEGER |
| other number | FLOAT |
| string | TEXT |
| `LibSQLite.Blob(data)` | BLOB |
| anything else | error before touching the DLL |

`Bind` accepts an array part (positional parameters) and a hash part (named
parameters). Named keys may be bare (`a`), or carry `:`, `@` or `$`. Unknown
names return `nil, "unknown parameter: name"`. Use `BindValue` for sparse
positional parameters.

#### Rows, NULL and BLOBs

Row tables are dense arrays; named rows also contain column-name keys. SQL NULL
is represented by `LibSQLite.NULL`, so array length is stable:

```lua
local rows = db:QueryNamed("SELECT id, name FROM item")
for _, row in ipairs(rows) do
    if row.name == LibSQLite.NULL then
        -- no name
    end
end
```

`Stmt:GetValue` returns `nil` for NULL; `Stmt:Row` substitutes the sentinel.
BLOBs are Lua strings. Wrap a string in `LibSQLite.Blob(data)` to bind it as a
BLOB instead of TEXT.

#### Transactions and savepoints

```lua
db:Begin(mode)                  -- "deferred" | "immediate" | "exclusive"
db:Commit()
db:Rollback()
db:Transaction(fn, ...)         -- BEGIN IMMEDIATE; rollback on error or false
db:Savepoint(name)
db:ReleaseSavepoint(name)
db:RollbackToSavepoint(name)
```

`Transaction` returns `true, ...` with the callback's return values on success,
or `nil, error`. A callback that raises an error or returns `false` triggers a
rollback. Savepoint names are quoted identifiers.

#### Pragmas and schema helpers

```lua
db:SetPragma(name, value)       -- number, string or boolean
db:GetPragma(name)              --> first value or nil
db:GetUserVersion()             --> integer
db:SetUserVersion(version)
db:TableExists(name)            --> boolean
db:Tables()                     --> sorted array of names
db:Columns(tableName)           --> rows from PRAGMA table_info
db:Changes()                    --> affected rows
db:LastInsertRowid()
db:Backup(path)                 --> true | nil, error
```

Pragma names are validated against `^[%w_]+$`; values are quoted. Identifiers
for dynamic SQL can be quoted with `LibSQLite.QuoteIdentifier(name)`, and
literals with `LibSQLite.QuoteLiteral(value)`.

#### Example: a small schema with a migration

```lua
local db = assert(LibSQLite.Open("WTF/MyAddon.db", {
    journalMode = "WAL",
    synchronous = "NORMAL",
    busyTimeout = 5000,
    foreignKeys = true,
}))

local MIGRATIONS = {
    { version = 1, up = function(d)
        d:Exec([[CREATE TABLE item (
            item_id INTEGER PRIMARY KEY,
            name TEXT NOT NULL
        )]])
        d:Exec("CREATE INDEX item_name ON item(name)")
    end },
    { version = 2, up = function(d)
        d:Exec("ALTER TABLE item ADD COLUMN quality INTEGER")
    end },
}

local function migrate(d)
    local current = d:GetUserVersion()
    for _, migration in ipairs(MIGRATIONS) do
        if migration.version > current then
            assert(d:Transaction(function()
                migration.up(d)
                assert(d:SetUserVersion(migration.version))
            end))
        end
    end
end
migrate(db)

local upsert = assert(db:Prepare([[
    INSERT INTO item(item_id, name, quality) VALUES (?, ?, ?)
    ON CONFLICT(item_id) DO UPDATE SET
        name = excluded.name,
        quality = excluded.quality
]]))

local function saveItem(item)
    assert(upsert:Bind({ item.id, item.name, item.quality or 0 }))
    assert(upsert:Step())
    assert(upsert:Reset())
end

db:Transaction(function()
    for _, item in ipairs(items) do saveItem(item) end
end)

for _, row in ipairs(db:QueryNamed("SELECT item_id, name FROM item ORDER BY name")) do
    print(row.item_id, row.name)
end
```

### 7. Type mapping and precision

SQLite INTEGER is a signed 64-bit value. Lua 5.1 numbers are IEEE-754 doubles,
so integers are exact only to ±2^53. The library:

- binds integral Lua numbers within that range as INTEGER, others as FLOAT;
- reads INTEGER columns as Lua numbers;
- offers `GetText(index)` when exact decimal text is required (IDs from other
  systems, hashes, large timestamps).

Booleans are a Lua convenience: they bind as 1/0 and are not preserved as a
distinct type on read. Store a separate column if tri-state is needed.

BLOBs are byte strings; Lua strings can contain zero bytes. `LibSQLite.Blob`
prevents accidental TEXT affinity. Reading a BLOB returns a Lua string.

### 8. Transactions and concurrency

- Use one transaction per logical batch (a scan, an import, a ledger flush).
  Thousands of individual autocommits are the fastest way to make SQLite slow.
- Prefer `BEGIN IMMEDIATE` for write batches; it acquires the write lock up
  front and avoids late `SQLITE_BUSY` errors.
- Set `busy_timeout` for concurrent clients. Retry a failed transaction only if
  the error is `SQLITE_BUSY`/`SQLITE_LOCKED` and the work is idempotent.
- Nest with savepoints, not nested `BEGIN`.
- WAL allows one writer and many readers. Checkpoint periodically; the default
  `wal_autocheckpoint` is usually sufficient, with a manual
  `PRAGMA wal_checkpoint(TRUNCATE)` on shutdown if desired.

### 9. Schema management

- Version the schema with `PRAGMA user_version`.
- Run each migration in a transaction; update `user_version` in the same
  transaction.
- Keep migrations forward-only and idempotent where possible.
- Add indices with the queries that need them, not speculatively.
- Use `PRAGMA foreign_keys=ON` per connection if foreign keys are declared.
- Validate a database after a crash with `PRAGMA integrity_check` in a repair
  path, and keep automatic backups.

### 10. Performance guidance

| Topic | Recommendation |
| --- | --- |
| Journal | WAL; `synchronous=NORMAL` for addons |
| Batching | One transaction per logical batch; hundreds to thousands of rows |
| Statements | Prepare once, bind many; `QueryCached` for repeated SQL |
| Indices | Cover the actual sort/filter columns; check `EXPLAIN QUERY PLAN` |
| Row shape | Keep hot metadata in narrow tables; keep large history in blobs or separate tables |
| Reads | Stream with `Each` for big results; avoid materializing tooltips' worth of data |
| Cache | `PRAGMA cache_size=-8000` (about 8 MB) when the default is too small |
| Temp | `PRAGMA temp_store=MEMORY` |
| Maintenance | `ANALYZE` after bulk changes; checkpoint WAL on shutdown |
| Lua boundary | Each column read is a Lua↔C call; batch APIs in the app layer reduce crossings |

The native layer should be measured separately from Lua: statement preparation,
binding, stepping and column reads each have a cost. The library's spec already
proves behavior; a desktop build of the DLL should be benchmarked with the same
queries before shipping.

### 11. Security and robustness

- Always bind untrusted values. `QuoteLiteral` is for generated SQL built from
  trusted shapes, not for user input.
- Quote identifiers only from a whitelist of known tables/columns, not from
  arbitrary input.
- Never expose a raw `Exec(string)` to data received over the network or from
  another addon without validation.
- The DLL should sandbox paths to the WoW directory (`WTF/` or an addon folder)
  and reject absolute paths and `..`.
- Compile SQLite with extensions disabled (`SQLITE_OMIT_LOAD_EXTENSION`) unless
  dynamic extension loading is specifically wanted.
- Validate every Lua argument and cap allocations; a native crash takes the
  client with it.
- Keep a backup before migrations. On open failure, fall back and report once,
  never silently swallow data errors.
- Code-sign releases and publish source; users are running native code.

### 12. Packaging and distribution

- The DLL belongs to a client mod/loader; a stock 3.3.5a client cannot load it.
- The Lua library ships in the addon and loads harmlessly without the DLL:
  `LibSQLite.IsAvailable()` returns false and `Open` returns a clear error.
- Consumers should feature-detect once and keep a non-SQLite path for machines
  without the mod.
- Gate the DLL on client build and ABI version. Windows-only; Wine/Proton needs
  the same injection path.
- Keep the SQLite version pinned and recorded by `VERSION` for support.

### 13. Testing

Three levels:

1. **Lua wrapper** — `tools/tests/sqlite_lib_spec.lua` uses a recording mock
   bridge to test handles, binding, typing, NULL/BLOB, iteration, transactions,
   savepoints, pragmas, schema helpers, caching, backup fallback, quoting and
   close semantics. 125 assertions, no DLL required.
2. **ABI conformance** — a small C harness calls every opcode and checks
   argument validation, error returns and handle lifetime.
3. **Real SQLite integration** — build the DLL as a normal desktop Lua 5.1
   module (or wrap a desktop SQLite binding) and run the same API tests against
   a real file, plus WAL concurrency and crash-recovery tests.

## Part II — Case study: TSM AuctionDB

This is where the general layer pays for itself, but it is one consumer, not
the library's design center.

### 14. Current baseline

Synthetic dense history, stock Lua 5.1 on the development machine. Real data is
sparser, so these are upper bounds.

| Items × days | Saved string | Serialize | Deserialize |
| --- | --- | --- | --- |
| 30,000 × 15 | 3.0 MB | 0.6 s | 2.4 s |
| 15,000 × 60 | 4.8 MB | 2.2 s | 4.1 s |
| 30,000 × 60 | 9.6 MB | 7.4 s | 8.5 s |

The AuctionDB SavedVariables codec stores every retained day explicitly, a
few bytes per item-day. It is already close to the entropy of the data. The
cost is that the whole database is encoded or decoded at lifecycle events.

### 15. Storage layout

Use SQLite in WAL mode as the index, metadata and ledger store. Keep each
item's daily history in a packed blob using the same delta/varint scheme as the
Lua codec, implemented in C. A full scan then rewrites **one row per item**,
not one row per item-day.

| Option | Size, 30k×60d | Write path | Query | External tools | Complexity |
| --- | --- | --- | --- | --- | --- |
| Current SavedVariables codec | 9.6 MB | full re-encode at logout | decode on demand | no | baseline |
| SQLite, one row per item-day | 45–55 MB | 1.8M upserts per scan | excellent | excellent | medium |
| **SQLite + packed blob per item** | **10–14 MB** | 30k upserts per scan | excellent index, blob decode per item | excellent | medium |
| Custom memory-mapped columnar | 8–10 MB | in place | excellent | custom reader | high |

The blob layout is the one to build. Row-per-day is only justified if arbitrary
per-day SQL queries are a product requirement; otherwise it multiplies write
volume and disk size for no gain.

#### Schema

```sql
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA temp_store = MEMORY;

CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE item (
  item_id INTEGER PRIMARY KEY,
  item_string TEXT UNIQUE NOT NULL,
  name TEXT, quality INTEGER, item_level INTEGER,
  req_level INTEGER, class INTEGER, subclass INTEGER
);
CREATE TABLE market (
  item_id INTEGER PRIMARY KEY REFERENCES item(item_id),
  market_value INTEGER, min_buyout INTEGER,
  quantity INTEGER, last_scan INTEGER, updated_day INTEGER
);
CREATE TABLE scan_history (
  item_id INTEGER PRIMARY KEY REFERENCES item(item_id),
  newest_day INTEGER NOT NULL,
  days BLOB NOT NULL
);
CREATE TABLE sale (
  id INTEGER PRIMARY KEY,
  item_id INTEGER NOT NULL, character TEXT NOT NULL,
  time INTEGER NOT NULL, quantity INTEGER NOT NULL,
  price INTEGER NOT NULL, source TEXT
);
CREATE INDEX sale_item_time ON sale(item_id, time);
CREATE TABLE inventory (
  character TEXT NOT NULL, item_id INTEGER NOT NULL,
  bags INTEGER, bank INTEGER, mail INTEGER,
  guild_bank INTEGER, auctions INTEGER,
  captured_at INTEGER NOT NULL,
  PRIMARY KEY (character, item_id)
);
CREATE VIRTUAL TABLE item_fts USING fts5(name, content='item', content_rowid='item_id');
```

#### Write path

1. Scan processing computes market values in Lua as it does today.
2. Rows are pushed to the DLL in batches of roughly 500–1000 items.
3. The writer thread applies one transaction per batch with
   `INSERT … ON CONFLICT DO UPDATE` and commits.
4. `synchronous=NORMAL` loses at most the in-flight batch on a crash; WAL
   prevents corruption.
5. No work at logout beyond an optional checkpoint.

#### Read path

- Market value, minimum buyout and quantity: one indexed lookup.
- Daily estimators: decode one item's blob in C, O(60).
- Search: FTS5 or indexed columns; sort in SQL.
- Analytics: the `sale` and `inventory` tables with indices.
- Lua cache: a small LRU of decoded histories.

### 16. Save-path performance

| Path | During scans | At logout | At login | Peak RAM |
| --- | --- | --- | --- | --- |
| Current SavedVariables | ~7.4 s Lua encode at 30k×60, spread over frames | concat remaining strings | parse 9.6 MB, ~8.5 s | 9.6 MB string + decoded tables |
| SQLite, blob per item | C pack + 30k blob + 30k market upserts, writer thread | WAL checkpoint, <100 ms | open + first query, <10 ms | LRU of decoded items |
| SQLite, row per item-day | 1.8M upserts per full scan, seconds | checkpoint | fast | LRU |

A 30k-item scan writes roughly 10–12 MB including WAL, spread over the
scan-processing window on a background thread. On an old HDD, batch larger or
keep recent days as narrow rows and compact them into blobs periodically.

### 17. Features this unlocks for TSM

- No lifecycle stalls: incremental background writes.
- Region and app data: a companion app can write `DBRegionMarketAvg`,
  `DBRegionSaleRate`, `DBRegionMinBuyout` into the same database or a second
  attached file. This removes the current "impossible in-game" limitation.
- Packet-fed auction data: TSWoW custom packets or a DLL hook can deliver full
  AH snapshots without `GetAll`, its cooldown, or paging.
- SQL and FTS search: indexed name/filter search without full Lua decode.
- Long history: years of daily values at roughly the current per-day cost.
- Cross-character analytics and external dashboards reading the WAL database.
- JSON/CSV/Parquet export, hot backups, group/operation sharing.
- Better sync: custom packets remove the 255-byte addon-message limit.
- Multi-client concurrency and crash resilience.

### 18. Risks specific to TSM

| Risk | Mitigation |
| --- | --- |
| DLL-only; stock clients get no benefit | Storage abstraction with SavedVariables fallback |
| Build-specific injection | Gate on build + ABI version |
| Server rules or anti-cheat | Opt-in, documented, never required for core features |
| Native bug corrupts data | WAL, transactions, backups, schema versioning |
| Distribution trust | Signed, reproducible builds and published source |
| Migration churn | Versioned schema and export back to SavedVariables |

### 19. Adoption plan

- **Phase 0 — abstraction.** Add a storage interface around the existing codec.
  No DLL. Keep behavior and tests unchanged.
- **Phase 1 — general layer.** Ship `LibSQLite-1.0` and a validated DLL; a
  mock-backed test suite is already in place.
- **Phase 2 — AuctionDB backend.** Implement the hybrid schema and blob codec
  in the DLL; migrate existing `scanData` on first native open.
- **Phase 3 — app data.** Region price importer feeding new `DBRegion*`
  sources.
- **Phase 4 — packet-fed AH capture** and FTS-backed search.
- **Phase 5 — external tooling**: CLI/dashboard, exports, backups.

### 20. Targets

| Metric | Current | Target |
| --- | --- | --- |
| Logout work, 30k×60 | ~7.4 s encode | < 50 ms flush |
| Login to first query | ~8.5 s full parse | < 100 ms |
| Disk, 30k×60 | 9.6 MB | ≤ 12 MB uncompressed, ≤ 5 MB with zstd |
| Market value lookup | Lua table + decode | indexed row, < 1 ms |
| Daily estimator, one item | O(60) Lua | O(60) C, < 0.1 ms |
| Crash window | whole file | one batch |

### 21. Open questions

1. Which client distribution is the real target: TSWoW-based servers, another
   private-server client, or a standalone patcher?
2. Is packet capture allowed, or is auction data fed by a server addon or
   custom opcode?
3. Do we need external writes for region prices, or read-only external access?
4. Is SQLite acceptable as a bundled dependency, or should the database be a
   custom embedded format?
5. How long should history be retained under native storage? This drives
   compaction and compression.

## Sources

- [1] SuperWoW feature/API wiki: <https://github.com/balakethelock/SuperWoW/wiki/Features>
- [2] TSWoW ClientExtensions README: <https://github.com/tswow/tswow/blob/master/misc/client-extensions/README.md>
- [3] TSWoW ClientLua.cpp (Lua function injection): <https://github.com/tswow/tswow/blob/master/misc/client-extensions/ClientExtensions/ClientLua.cpp>
- [4] TSWoW ClientNetwork.lua (custom packet API): <https://github.com/tswow/tswow/blob/master/misc/client-extensions/ClientExtensions/ClientNetwork.lua>
- [5] TSWoW addon documentation: <https://tswow.github.io/tswow-wiki/documentation/addons.html>
