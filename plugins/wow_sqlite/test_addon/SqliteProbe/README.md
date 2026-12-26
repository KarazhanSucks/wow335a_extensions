# SqliteProbe

An end-to-end example addon for the `wow_sqlite` plugin (both architectures)
and `LibSQLite-1.0`.  It samples
real client data and writes it to SQLite, then reads it back into chat.

Samples are one of:

- the player (zone, coordinates, money, class, guild);
- the current target or mouseover (name, GUID, health percentage);
- a random party or raid member;
- a random item in the player's bags (item id, link, stack count);
- the current world position (zone, subzone, map distance).

Nothing leaves the machine.  The only sink is `WTF/SqliteProbe/samples.db`
(or, without the DLL, the `SqliteProbeDB` SavedVariables table).

## Install

1. Build and install the plugin from the parent `plugins/wow_sqlite` folder
   (`make all`, or `make x86` / `make x64`). Copy `wow_sqlite.dll` (or
   `wow_sqlite_64.dll`) and the matching `.ini` next to the client
   executable, and add the DLL to the manifest:

   ```ini
   [plugins]              ; plugins_64.ini for the 64-bit build
   wow_sqlite = plugins\wow_sqlite.dll        ; or wow_sqlite_64.dll
   ```

2. Assemble the addon folder: copy `SqliteProbe.toc`, `SqliteProbe.lua` and
   this README into `Interface/AddOns/SqliteProbe/`, and copy
   `plugins/wow_sqlite/LibSQLite-1.0.lua` to
   `Interface/AddOns/SqliteProbe/Libs/LibSQLite-1.0/LibSQLite-1.0.lua`.

3. Restart the client (or `/reload`).

If the DLL is missing, the addon still loads: it uses the SavedVariables
fallback and tells you so.  Once the DLL is present, run
`/sqliteprobe upgrade` to move those rows into SQLite.

If `/sqliteprobe` answers with the client's generic "Type '/help'" message,
the addon file did not run.  Check:

1. The folder is `Interface/AddOns/SqliteProbe/` and it contains
   `SqliteProbe.toc`, `SqliteProbe.lua` **and**
   `Libs/LibSQLite-1.0/LibSQLite-1.0.lua`.  The source folder under
   `test_addon/SqliteProbe/` intentionally has no `Libs` copy; add it as in
   step 2.
2. The addon is enabled in the character-select AddOns list.  A newly
   copied addon is only discovered on a client restart, not by `/reload`.
3. If it is listed as out of date, enable "Load out of date AddOns" or
   make sure `## Interface: 30300` matches the client.

A missing `Libs` folder now registers `/sqliteprobe` anyway and prints the
fix instead of leaving the client to answer for it.

## Commands

| Command | Effect |
| --- | --- |
| `/sqliteprobe sample [n]` | Collect `n` random world samples (default 1, max 50) and print them |
| `/sqliteprobe auto on` / `off` / `N` | Sample every `N` seconds (default 10) |
| `/sqliteprobe stats` | Row count and min/max/avg of the sampled value |
| `/sqliteprobe latest [n]` | Read the newest `n` rows back into chat |
| `/sqliteprobe mode` | Backend, SQLite version, bridge ABI, fallback reason |
| `/sqliteprobe upgrade` | Move SavedVariables rows into SQLite |
| `/sqliteprobe clear confirm` | Delete every sample |
| `/sqliteprobe selftest` | Open `:memory:`, write and read one row |

## What it demonstrates

- `LibSQLite.Probe()` and `OnAvailable()`: the DLL registers late, so the
  addon waits for a working bridge and falls back if it never appears.
- `LibSQLite.Migrate()`: the `sample` table is created by a versioned
  migration and `PRAGMA user_version` records it.
- `db:Execute()` for parameterised inserts and `db:QueryNamed()` for reads.
- `LibSQLite.KV` SavedVariables mode as the fallback, including a manual
  migration into SQLite (`/sqliteprobe upgrade`).
- Clean shutdown: `PLAYER_LOGOUT` flushes and closes the database, which also
  checkpoints the WAL.

## Inspect the database externally

The file is ordinary SQLite and can be read while the game is running (WAL
allows a second reader):

```
sqlite3 WTF/SqliteProbe/samples.db "SELECT kind, COUNT(*), AVG(value) FROM sample GROUP BY kind"
```
