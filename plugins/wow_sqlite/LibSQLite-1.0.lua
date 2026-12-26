-- SPDX-License-Identifier: LicenseRef-WTFPL-plus
-- LibSQLite-1.0
-- A small general-purpose SQLite binding for Lua 5.1 / WoW 3.3.5a.
--
-- The library is a thin, typed wrapper around a native bridge function. The
-- bridge is expected as a global function named WOWSQLITE_NATIVE (or injected
-- with Lib:SetBackend). Every native call takes an opcode first; the ABI
-- contract and opcode table live in src/wow_sqlite.h and
-- docs/plugins/wow_sqlite.md.
--
-- Design notes:
--   * No dependency on TSM. The library can be loaded by any addon.
--   * Statements are explicit objects and are finalized by the caller.
--   * Database:Close() finalizes every statement it still owns.
--   * NULL values in row tables use Lib.NULL, so row arrays stay dense.
--   * Lua 5.1 numbers are doubles; large 64-bit integers should be read with
--     Stmt:GetText() when exact decimal text is required.

local MAJOR, MINOR = "LibSQLite-1.0", 10000
local Lib = LibStub and LibStub:NewLibrary(MAJOR, MINOR)
if not Lib then
	if LibStub then return end
	Lib = {}
end

local global = _G or getfenv(0)
global.LibSQLite = Lib

Lib.VERSION = MINOR
Lib.ABI_VERSION = 1

-- Native opcodes. Keep these in sync with src/wow_sqlite.h.
Lib.OP = {
	OPEN = 1,
	CLOSE = 2,
	EXEC = 3,
	PREPARE = 4,
	FINALIZE = 5,
	BIND_NULL = 6,
	BIND_INT = 7,
	BIND_DOUBLE = 8,
	BIND_TEXT = 9,
	BIND_BLOB = 10,
	STEP = 11,
	RESET = 12,
	CLEAR_BINDINGS = 13,
	COLUMN_COUNT = 14,
	COLUMN_NAME = 15,
	COLUMN_TYPE = 16,
	COLUMN_INT = 17,
	COLUMN_DOUBLE = 18,
	COLUMN_TEXT = 19,
	COLUMN_BLOB = 20,
	ERRMSG = 21,
	ERRCODE = 22,
	CHANGES = 23,
	LAST_INSERT_ROWID = 24,
	BUSY_TIMEOUT = 25,
	PARAM_COUNT = 26,
	PARAM_INDEX = 27,
	PARAM_NAME = 28,
	BACKUP = 29,
	VERSION = 30,
	ABI_VERSION = 31,
}

-- SQLite status codes used by the bridge.
Lib.STATUS = {
	OK = 0,
	ERROR = 1,
	BUSY = 5,
	LOCKED = 6,
	MISUSE = 21,
	ROW = 100,
	DONE = 101,
}

-- SQLite storage classes.
Lib.TYPE = {
	INTEGER = 1,
	FLOAT = 2,
	TEXT = 3,
	BLOB = 4,
	NULL = 5,
}

local TYPE_NAMES = {
	[Lib.TYPE.INTEGER] = "integer",
	[Lib.TYPE.FLOAT] = "float",
	[Lib.TYPE.TEXT] = "text",
	[Lib.TYPE.BLOB] = "blob",
	[Lib.TYPE.NULL] = "null",
}

-- Sentinel used for SQL NULL in row tables. GetValue() still returns nil.
Lib.NULL = setmetatable({}, { __tostring = function() return "NULL" end })

-- Exact-integer range that a Lua 5.1 double can represent.
local MAX_SAFE_INTEGER = 9007199254740992

---------------------------------------------------------------------------
-- Native bridge
---------------------------------------------------------------------------

function Lib.SetBackend(native)
	Lib._backend = native
end

function Lib.GetBackend()
	if Lib._backend then return Lib._backend end
	local native = rawget(global, "WOWSQLITE_NATIVE")
	if type(native) == "function" then return native end
	return nil
end

--- True when the bridge function exists, without testing it.  Use Probe()
-- when the answer drives a storage decision.
function Lib.HasBackend()
	return Lib.GetBackend() ~= nil
end

--- True when the bridge is present, ABI-compatible and passes a self-test.
-- Cached per backend function; a bridge that registers later is picked up on
-- the next call.  See Probe() for the detail table and the reason on failure.
function Lib.IsAvailable()
	return (Lib.Probe(false))
end

function Lib.Version()
	local native = Lib.GetBackend()
	if not native then return nil end
	return native(Lib.OP.VERSION)
end

function Lib.ABIVersion()
	local native = Lib.GetBackend()
	if not native then return nil end
	return native(Lib.OP.ABI_VERSION)
end

---------------------------------------------------------------------------
-- Value helpers
---------------------------------------------------------------------------

function Lib.QuoteIdentifier(name)
	if type(name) ~= "string" then return nil end
	return '"' .. (name:gsub('"', '""')) .. '"'
end

function Lib.QuoteLiteral(value)
	local valueType = type(value)
	if value == nil then
		return "NULL"
	elseif valueType == "boolean" then
		return value and "1" or "0"
	elseif valueType == "number" then
		if value ~= value then return "NULL" end -- NaN
		return tostring(value)
	elseif valueType == "string" then
		return "'" .. (value:gsub("'", "''")) .. "'"
	elseif valueType == "table" and value.__libSQLiteBlob then
		local hex = (value.data:gsub(".", function(char)
			return string.format("%02x", string.byte(char))
		end))
		return "X'" .. hex .. "'"
	end
	return nil
end

function Lib.Blob(data)
	if type(data) ~= "string" then return nil, "blob data must be a string" end
	return setmetatable({ __libSQLiteBlob = true, data = data }, {
		__tostring = function(self) return "BLOB(" .. tostring(#self.data) .. ")" end,
	})
end

local function bindOne(stmt, index, value)
	local native = stmt.native
	local valueType = type(value)
	if value == nil then
		native(Lib.OP.BIND_NULL, stmt.handle, index)
	elseif valueType == "boolean" then
		native(Lib.OP.BIND_INT, stmt.handle, index, value and 1 or 0)
	elseif valueType == "number" then
		if value % 1 == 0 and value >= -MAX_SAFE_INTEGER and value <= MAX_SAFE_INTEGER then
			native(Lib.OP.BIND_INT, stmt.handle, index, value)
		else
			native(Lib.OP.BIND_DOUBLE, stmt.handle, index, value)
		end
	elseif valueType == "string" then
		native(Lib.OP.BIND_TEXT, stmt.handle, index, value)
	elseif valueType == "table" and value.__libSQLiteBlob then
		native(Lib.OP.BIND_BLOB, stmt.handle, index, value.data)
	else
		return nil, "unsupported bind type: " .. valueType
	end
	return true
end

---------------------------------------------------------------------------
-- Statement object
---------------------------------------------------------------------------

local Stmt = {}
Stmt.__index = Stmt

function Stmt:_check()
	if not self.handle then return nil, "statement is closed" end
	return true
end

function Stmt:Reset()
	local ok, err = self:_check()
	if not ok then return nil, err end
	self.native(Lib.OP.RESET, self.handle)
	return true
end

function Stmt:ClearBindings()
	local ok, err = self:_check()
	if not ok then return nil, err end
	self.native(Lib.OP.CLEAR_BINDINGS, self.handle)
	return true
end

function Stmt:BindValue(index, value)
	local ok, err = self:_check()
	if not ok then return nil, err end
	index = tonumber(index)
	if not index or index < 1 then return nil, "invalid bind index" end
	return bindOne(self, index, value)
end

--- Binds a table of parameters. Array entries bind by position; string keys
-- bind named parameters (:name, @name or $name). nil is SQL NULL, booleans
-- bind as 0/1, integral numbers bind as INTEGER, other numbers as FLOAT,
-- strings as TEXT, and Lib.Blob() values as BLOB.
function Stmt:Bind(params)
	local ok, err = self:_check()
	if not ok then return nil, err end
	if params == nil then return true end
	if type(params) ~= "table" then return nil, "bind parameters must be a table" end

	self.native(Lib.OP.CLEAR_BINDINGS, self.handle)
	for i = 1, #params do
		local bound, bindErr = bindOne(self, i, params[i])
		if not bound then return nil, bindErr end
	end
	for key, value in pairs(params) do
		if type(key) == "string" then
			local index = self:ParameterIndex(key)
			if not index or index == 0 then
				return nil, "unknown parameter: " .. key
			end
			local bound, bindErr = bindOne(self, index, value)
			if not bound then return nil, bindErr end
		end
	end
	return true
end

function Stmt:ParameterCount()
	local ok, err = self:_check()
	if not ok then return nil, err end
	return self.native(Lib.OP.PARAM_COUNT, self.handle) or 0
end

function Stmt:ParameterName(index)
	local ok, err = self:_check()
	if not ok then return nil, err end
	return self.native(Lib.OP.PARAM_NAME, self.handle, index)
end

--- Resolves a named parameter to its 1-based index, or 0 when absent.
-- Accepts a bare name or one with its :, @ or $ prefix.
function Stmt:ParameterIndex(name)
	local ok, err = self:_check()
	if not ok then return nil, err end
	local cached = self.paramIndex[name]
	if cached ~= nil then return cached end

	local candidates = { name, ":" .. name, "@" .. name, "$" .. name }
	for _, candidate in ipairs(candidates) do
		local index = self.native(Lib.OP.PARAM_INDEX, self.handle, candidate)
		if index and index > 0 then
			self.paramIndex[name] = index
			return index
		end
	end
	self.paramIndex[name] = 0
	return 0
end

--- Advances the statement. Returns true for a row, false when finished, or
-- nil, error, code on failure.
function Stmt:Step()
	local ok, err = self:_check()
	if not ok then return nil, err end
	local status, errMsg, code = self.native(Lib.OP.STEP, self.handle)
	if status == Lib.STATUS.ROW then return true end
	if status == Lib.STATUS.DONE then return false end
	return nil, errMsg or "SQLite step failed", code
end

function Stmt:ColumnCount()
	local ok, err = self:_check()
	if not ok then return nil, err end
	return self.native(Lib.OP.COLUMN_COUNT, self.handle) or 0
end

function Stmt:ColumnName(index)
	local ok, err = self:_check()
	if not ok then return nil, err end
	self.columnNames = self.columnNames or {}
	local name = self.columnNames[index]
	if name == nil then
		name = self.native(Lib.OP.COLUMN_NAME, self.handle, index)
		self.columnNames[index] = name
	end
	return name
end

function Stmt:ColumnType(index)
	local ok, err = self:_check()
	if not ok then return nil, err end
	local valueType = self.native(Lib.OP.COLUMN_TYPE, self.handle, index)
	return TYPE_NAMES[valueType] or "unknown"
end

function Stmt:GetValue(index)
	local ok, err = self:_check()
	if not ok then return nil, err end
	local valueType = self.native(Lib.OP.COLUMN_TYPE, self.handle, index)
	if valueType == Lib.TYPE.INTEGER then
		return self.native(Lib.OP.COLUMN_INT, self.handle, index)
	elseif valueType == Lib.TYPE.FLOAT then
		return self.native(Lib.OP.COLUMN_DOUBLE, self.handle, index)
	elseif valueType == Lib.TYPE.TEXT then
		return self.native(Lib.OP.COLUMN_TEXT, self.handle, index)
	elseif valueType == Lib.TYPE.BLOB then
		return self.native(Lib.OP.COLUMN_BLOB, self.handle, index)
	end
	return nil
end

function Stmt:GetInt(index)
	local ok, err = self:_check()
	if not ok then return nil, err end
	return self.native(Lib.OP.COLUMN_INT, self.handle, index)
end

function Stmt:GetDouble(index)
	local ok, err = self:_check()
	if not ok then return nil, err end
	return self.native(Lib.OP.COLUMN_DOUBLE, self.handle, index)
end

function Stmt:GetText(index)
	local ok, err = self:_check()
	if not ok then return nil, err end
	return self.native(Lib.OP.COLUMN_TEXT, self.handle, index)
end

function Stmt:GetBlob(index)
	local ok, err = self:_check()
	if not ok then return nil, err end
	return self.native(Lib.OP.COLUMN_BLOB, self.handle, index)
end

--- Returns the current row as an array, optionally also keyed by column name.
-- NULL columns are Lib.NULL so arrays stay dense.
function Stmt:Row(named)
	local count = self:ColumnCount()
	local row = {}
	for i = 1, count do
		local value = self:GetValue(i)
		if value == nil then value = Lib.NULL end
		row[i] = value
		if named then
			local name = self:ColumnName(i)
			if name then row[name] = value end
		end
	end
	return row
end

--- Iterator over the remaining rows. Errors during stepping are raised.
function Stmt:Rows(named)
	return function()
		local hasRow, err = self:Step()
		if hasRow == nil then error(err or "SQLite step failed", 0) end
		if hasRow == false then return nil end
		return self:Row(named)
	end
end

function Stmt:Finalize()
	if not self.handle then return true end
	local handle = self.handle
	self.handle = nil
	if self.db and self.db.statements then
		self.db.statements[handle] = nil
	end
	local ok, err = self.native(Lib.OP.FINALIZE, handle)
	if not ok then return nil, err end
	return true
end

---------------------------------------------------------------------------
-- Database object
---------------------------------------------------------------------------

local DB = {}
DB.__index = DB

local function checkOpen(db)
	if not db.handle then return nil, "database is closed" end
	return true
end

function DB:_error(handle)
	local message = self.native(Lib.OP.ERRMSG, handle or self.handle)
	return message or "SQLite error"
end

function Lib.Open(path, options)
	local native = Lib.GetBackend()
	if not native then
		return nil, "SQLite native library is not available"
	end

	path = path or ":memory:"
	local flags = (options and options.readOnly) and 1 or 0
	local handle, err = native(Lib.OP.OPEN, tostring(path), flags)
	if not handle or handle == 0 then
		return nil, err or "failed to open database"
	end

	local db = setmetatable({
		handle = handle,
		native = native,
		statements = {},
		cache = {},
		cacheCount = 0,
		cacheLimit = (options and options.cacheLimit ~= nil) and options.cacheLimit or 32,
		tick = 0,
		transactionDepth = 0,
	}, DB)

	if options then
		if options.busyTimeout ~= nil then db:SetPragma("busy_timeout", options.busyTimeout) end
		if options.journalMode ~= nil then db:SetPragma("journal_mode", options.journalMode) end
		if options.synchronous ~= nil then db:SetPragma("synchronous", options.synchronous) end
		if options.tempStore ~= nil then db:SetPragma("temp_store", options.tempStore) end
		if options.foreignKeys ~= nil then db:SetPragma("foreign_keys", options.foreignKeys) end
	end
	return db
end

--- Executes one or more SQL statements. Returns true, changes, lastInsertRowid
-- on success.
function DB:Exec(sql)
	local ok, err = checkOpen(self)
	if not ok then return nil, err end
	if type(sql) ~= "string" then return nil, "SQL must be a string" end

	local success, first, second = self.native(Lib.OP.EXEC, self.handle, sql)
	if not success then
		return nil, first or self:_error(), second
	end
	return true, first, second
end

--- Executes one parameterized statement.  This is the DML counterpart of
-- Query: no result rows are collected.  Returns true, changes,
-- lastInsertRowid on success.
function DB:Execute(sql, params)
	local ok, err = checkOpen(self)
	if not ok then return nil, err end
	if type(sql) ~= "string" then return nil, "SQL must be a string" end

	local stmt, prepareErr = self:Prepare(sql)
	if not stmt then return nil, prepareErr end

	local bound, bindErr = stmt:Bind(params)
	if not bound then
		stmt:Finalize()
		return nil, bindErr
	end

	local stepped, stepErr, code = stmt:Step()
	if stepped == nil then
		stmt:Finalize()
		return nil, stepErr, code
	end
	local changes = self:Changes()
	local rowid = self:LastInsertRowid()
	stmt:Finalize()
	return true, changes, rowid
end

--- Prepares a statement. The caller owns it and should Finalize() it.
function DB:Prepare(sql)
	local ok, err = checkOpen(self)
	if not ok then return nil, err end
	if type(sql) ~= "string" then return nil, "SQL must be a string" end

	local handle, prepareErr = self.native(Lib.OP.PREPARE, self.handle, sql)
	if not handle or handle == 0 then
		return nil, prepareErr or self:_error()
	end

	local stmt = setmetatable({
		db = self,
		native = self.native,
		handle = handle,
		sql = sql,
		paramIndex = {},
	}, Stmt)
	self.statements[handle] = stmt
	return stmt
end

local function collectRows(stmt, named)
	local rows = {}
	while true do
		local hasRow, err, code = stmt:Step()
		if hasRow == nil then return nil, err, code end
		if hasRow == false then break end
		rows[#rows + 1] = stmt:Row(named)
	end
	return rows
end

function DB:Query(sql, params, named)
	local stmt, err = self:Prepare(sql)
	if not stmt then return nil, err end

	local bound, bindErr = stmt:Bind(params)
	if not bound then
		stmt:Finalize()
		return nil, bindErr
	end

	local rows, stepErr, code = collectRows(stmt, named)
	stmt:Finalize()
	if not rows then return nil, stepErr, code end
	return rows
end

function DB:QueryNamed(sql, params)
	return self:Query(sql, params, true)
end

--- Calls fn(row) for each row without building a result table.
function DB:Each(sql, params, fn, named)
	local stmt, err = self:Prepare(sql)
	if not stmt then return nil, err end

	local bound, bindErr = stmt:Bind(params)
	if not bound then
		stmt:Finalize()
		return nil, bindErr
	end

	while true do
		local hasRow, stepErr, code = stmt:Step()
		if hasRow == nil then
			stmt:Finalize()
			return nil, stepErr, code
		end
		if hasRow == false then break end

		local ok, callbackErr = pcall(fn, stmt:Row(named))
		if not ok then
			stmt:Finalize()
			return nil, callbackErr
		end
	end

	stmt:Finalize()
	return true
end

function DB:Begin(mode)
	mode = mode and tostring(mode):lower() or "deferred"
	if mode ~= "deferred" and mode ~= "immediate" and mode ~= "exclusive" then
		return nil, "invalid transaction mode"
	end
	local ok, err = self:Exec("BEGIN " .. mode:upper())
	if ok then self.transactionDepth = self.transactionDepth + 1 end
	return ok, err
end

function DB:Commit()
	local ok, err = self:Exec("COMMIT")
	if ok and self.transactionDepth > 0 then
		self.transactionDepth = self.transactionDepth - 1
	end
	return ok, err
end

function DB:Rollback()
	local ok, err = self:Exec("ROLLBACK")
	if ok and self.transactionDepth > 0 then
		self.transactionDepth = self.transactionDepth - 1
	end
	return ok, err
end

--- Runs fn(db, ...) inside BEGIN IMMEDIATE / COMMIT. Rolls back when the
-- callback raises an error or explicitly returns false. Returns true, ... on
-- success.
function DB:Transaction(fn, ...)
	local ok, err = self:Begin("immediate")
	if not ok then return nil, err end

	local results = { pcall(fn, self, ...) }
	if not results[1] then
		self:Rollback()
		return nil, results[2]
	end
	if results[2] == false then
		self:Rollback()
		return nil, "transaction aborted"
	end

	local committed, commitErr = self:Commit()
	if not committed then
		self:Rollback()
		return nil, commitErr
	end
	return true, unpack(results, 2)
end

local function checkSavepointName(name)
	if type(name) ~= "string" or name == "" then
		return nil, "invalid savepoint name"
	end
	return Lib.QuoteIdentifier(name)
end

function DB:Savepoint(name)
	local quoted, err = checkSavepointName(name)
	if not quoted then return nil, err end
	return self:Exec("SAVEPOINT " .. quoted)
end

function DB:ReleaseSavepoint(name)
	local quoted, err = checkSavepointName(name)
	if not quoted then return nil, err end
	return self:Exec("RELEASE SAVEPOINT " .. quoted)
end

function DB:RollbackToSavepoint(name)
	local quoted, err = checkSavepointName(name)
	if not quoted then return nil, err end
	return self:Exec("ROLLBACK TO SAVEPOINT " .. quoted)
end

function DB:SetPragma(name, value)
	if type(name) ~= "string" or not name:match("^[%w_]+$") then
		return nil, "invalid pragma name"
	end

	local sql
	if value == nil then
		sql = "PRAGMA " .. name
	elseif type(value) == "boolean" then
		sql = "PRAGMA " .. name .. " = " .. (value and "1" or "0")
	elseif type(value) == "number" then
		sql = "PRAGMA " .. name .. " = " .. tostring(value)
	elseif type(value) == "string" then
		sql = "PRAGMA " .. name .. " = " .. Lib.QuoteLiteral(value)
	else
		return nil, "invalid pragma value"
	end
	return self:Exec(sql)
end

function DB:GetPragma(name)
	if type(name) ~= "string" or not name:match("^[%w_]+$") then
		return nil, "invalid pragma name"
	end
	local rows, err = self:Query("PRAGMA " .. name)
	if not rows then return nil, err end
	if #rows == 0 then return nil end
	return rows[1][1]
end

function DB:GetUserVersion()
	local value = self:GetPragma("user_version")
	return tonumber(value) or 0
end

function DB:SetUserVersion(version)
	version = math.floor(tonumber(version) or 0)
	return self:SetPragma("user_version", version)
end

function DB:TableExists(name)
	local rows, err = self:Query(
		"SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ? LIMIT 1",
		{ name }
	)
	if not rows then return nil, err end
	return #rows > 0
end

function DB:Tables()
	local rows, err = self:QueryNamed(
		"SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
	)
	if not rows then return nil, err end
	local names = {}
	for i, row in ipairs(rows) do
		names[i] = row.name
	end
	return names
end

function DB:Columns(tableName)
	if type(tableName) ~= "string" or tableName == "" then
		return nil, "invalid table name"
	end
	return self:QueryNamed("PRAGMA table_info(" .. Lib.QuoteIdentifier(tableName) .. ")")
end

function DB:Changes()
	local ok, err = checkOpen(self)
	if not ok then return nil, err end
	return self.native(Lib.OP.CHANGES, self.handle)
end

function DB:LastInsertRowid()
	local ok, err = checkOpen(self)
	if not ok then return nil, err end
	return self.native(Lib.OP.LAST_INSERT_ROWID, self.handle)
end

--- Copies the database to path. Uses the native sqlite3_backup when the
-- bridge implements OP_BACKUP, otherwise VACUUM INTO (SQLite 3.27+).
function DB:Backup(path)
	local ok, err = checkOpen(self)
	if not ok then return nil, err end
	if type(path) ~= "string" or path == "" then return nil, "invalid backup path" end

	local backedUp, backupErr = self.native(Lib.OP.BACKUP, self.handle, path)
	if backedUp then return true end
	if backupErr ~= nil then return nil, backupErr end

	local stmt, prepareErr = self:Prepare("VACUUM INTO ?")
	if not stmt then return nil, prepareErr end
	local bound, bindErr = stmt:Bind({ path })
	if not bound then
		stmt:Finalize()
		return nil, bindErr
	end
	local hasRow, stepErr = stmt:Step()
	stmt:Finalize()
	if hasRow == nil then return nil, stepErr end
	return true
end

---------------------------------------------------------------------------
-- Cached prepared statements
---------------------------------------------------------------------------

function DB:_evictOne()
	local oldestSql, oldestUsed
	for sql, entry in pairs(self.cache) do
		if not oldestUsed or entry.used < oldestUsed then
			oldestSql, oldestUsed = sql, entry.used
		end
	end
	if oldestSql then
		local entry = self.cache[oldestSql]
		entry.stmt:Finalize()
		self.cache[oldestSql] = nil
		self.cacheCount = self.cacheCount - 1
	end
end

function DB:_prepareCached(sql)
	if self.cacheLimit <= 0 then return self:Prepare(sql), false end

	local entry = self.cache[sql]
	if entry then
		self.tick = self.tick + 1
		entry.used = self.tick
		entry.stmt:Reset()
		entry.stmt:ClearBindings()
		return entry.stmt, true
	end

	if self.cacheCount >= self.cacheLimit then
		self:_evictOne()
	end

	local stmt, err = self:Prepare(sql)
	if not stmt then return nil, err end
	self.tick = self.tick + 1
	self.cache[sql] = { stmt = stmt, used = self.tick }
	self.cacheCount = self.cacheCount + 1
	return stmt, true
end

--- Like Query, but reuses a cached prepared statement for the same SQL.
function DB:QueryCached(sql, params, named)
	local stmt, cachedOrErr = self:_prepareCached(sql)
	if not stmt then return nil, cachedOrErr end
	local cached = cachedOrErr == true

	local function release()
		if cached then
			stmt:Reset()
		else
			stmt:Finalize()
		end
	end

	local bound, bindErr = stmt:Bind(params)
	if not bound then
		release()
		return nil, bindErr
	end

	local rows, stepErr, code = collectRows(stmt, named)
	release()
	if not rows then return nil, stepErr, code end
	return rows
end

function DB:Close()
	if not self.handle then return true end

	for _, stmt in pairs(self.statements) do
		if stmt.handle then
			stmt.native(Lib.OP.FINALIZE, stmt.handle)
			stmt.handle = nil
		end
	end
	self.statements = {}
	self.cache = {}
	self.cacheCount = 0

	local handle = self.handle
	self.handle = nil
	local ok, err = self.native(Lib.OP.CLOSE, handle)
	if not ok then return nil, err end
	return true
end

---------------------------------------------------------------------------
-- Availability probe
---------------------------------------------------------------------------

local probeState = { checked = false, backend = nil, available = false, info = nil }

local function backendNow()
	return Lib.GetBackend()
end

--- Tests the bridge instead of merely finding it.
--
-- Returns available, info.  info is a table with:
--   available  boolean   the bridge answered and passed a memory-database
--                        round trip
--   version    string    SQLite version, when the bridge answered
--   abi        number    bridge ABI version, when the bridge answered
--   selfTest   boolean   the OPEN/EXEC/PREPARE/STEP/COLUMN path worked
--   reason     string    why the probe failed
--
-- The result is cached per backend function.  A missing global is checked on
-- every call, which is how a DLL that registers after the addon loads is
-- picked up.  Pass force=true after changing the bridge deliberately.
function Lib.Probe(force)
	local backend = backendNow()
	if not backend then
		local info = {
			available = false,
			reason = "WOWSQLITE_NATIVE is not loaded",
		}
		probeState = { checked = true, backend = nil, available = false, info = info }
		return false, info
	end

	if probeState.checked and probeState.backend == backend and not force then
		return probeState.available, probeState.info
	end

	local info = {
		available = false,
		backend = backend,
		version = nil,
		abi = nil,
		selfTest = false,
		reason = nil,
	}

	local okVersion, version = pcall(backend, Lib.OP.VERSION)
	if okVersion and type(version) == "string" then
		info.version = version
	end
	local okAbi, abi = pcall(backend, Lib.OP.ABI_VERSION)
	if okAbi and type(abi) == "number" then
		info.abi = abi
	end

	if type(info.abi) ~= "number" then
		info.reason = "the bridge did not answer ABI_VERSION"
	elseif info.abi < 1 or info.abi > Lib.ABI_VERSION then
		info.reason = ("bridge ABI %d is not supported (library ABI %d)"):format(
			info.abi, Lib.ABI_VERSION)
	else
		-- A real round trip catches a wrong address, a missing SQLite
		-- symbol and a bridge that cannot create a database.
		local db, openErr = Lib.Open(":memory:")
		if not db then
			info.reason = "self-test open failed: " .. tostring(openErr)
		else
			local created = db:Exec(
				"CREATE TABLE probe (x INTEGER); INSERT INTO probe VALUES (7)")
			local rows, queryErr
			if created then
				rows, queryErr = db:Query("SELECT x FROM probe")
			end
			db:Close()

			if created and rows and rows[1] and tonumber(rows[1][1]) == 7 then
				info.available = true
				info.selfTest = true
			else
				info.reason = "self-test query failed: " ..
					tostring(queryErr or "unexpected result")
			end
		end
	end

	probeState = {
		checked = true,
		backend = backend,
		available = info.available,
		info = info,
	}
	return info.available, info
end

--- Forgets the cached probe result.  Useful after replacing a mock backend.
function Lib.ResetProbe()
	probeState = { checked = false }
end

---------------------------------------------------------------------------
-- Late registration
---------------------------------------------------------------------------

-- The DLL can register after the addon has loaded (registration runs on the
-- client's message thread, between frames).  OnAvailable queues a callback
-- and polls until Probe succeeds.  With CreateFrame this is automatic; a
-- host without it can call Pump() from its own loop.
local readyQueue = {}
local poll = {
	frame = nil,
	elapsed = 0,
	total = 0,
	interval = 0.5,
	timeout = 30,
}

local function flushReady(available, info)
	local queued = readyQueue
	readyQueue = {}
	if poll.frame then
		poll.frame:Hide()
		poll.frame = nil
	end
	for i = 1, #queued do
		local ok, err = pcall(queued[i], available, info)
		if not ok and Lib._logger then
			Lib._logger("OnAvailable callback failed: " .. tostring(err))
		end
	end
end

local function pollTick(_, elapsed)
	poll.elapsed = poll.elapsed + elapsed
	poll.total = poll.total + elapsed
	if poll.elapsed < poll.interval then return end
	poll.elapsed = 0

	local available, info = Lib.Probe(false)
	if available then
		flushReady(true, info)
	elseif poll.timeout and poll.total >= poll.timeout then
		flushReady(false, info)
	end
end

local function ensurePollFrame()
	if poll.frame then return true end
	if type(CreateFrame) ~= "function" then return false end
	local frame = CreateFrame("Frame", nil, UIParent)
	frame:SetScript("OnUpdate", pollTick)
	-- A newly created frame is hidden, and a hidden frame does not receive
	-- OnUpdate.  flushReady() hides it again once the queue is served.
	frame:Show()
	poll.frame = frame
	poll.elapsed, poll.total = 0, 0
	return true
end

--- Calls callback(available, info) now when the bridge is ready, otherwise
-- once polling finds it (or once options.timeout seconds have passed, with
-- available=false).  options = { interval = 0.5, timeout = 30 }.
-- Returns true when the callback was called or queued.
function Lib.OnAvailable(callback, options)
	if type(callback) ~= "function" then
		return nil, "callback must be a function"
	end
	options = options or {}

	local available, info = Lib.Probe(false)
	if available then
		local ok, err = pcall(callback, true, info)
		if not ok then return nil, err end
		return true
	end

	readyQueue[#readyQueue + 1] = callback
	if options.interval then poll.interval = options.interval end
	if options.timeout ~= nil then poll.timeout = options.timeout end
	ensurePollFrame()
	return true
end

--- Flushes the OnAvailable queue once.  A host without CreateFrame can call
-- this from its own update loop; returns true when the queue was flushed.
function Lib.Pump()
	local available, info = Lib.Probe(false)
	if available then
		flushReady(true, info)
		return true
	end
	return false
end

function Lib.PendingCallbacks()
	return #readyQueue
end

--- Optional sink for library diagnostics (OnAvailable callback errors,
-- KV fallback reasons).  fn(message).
function Lib.SetLogger(fn)
	Lib._logger = type(fn) == "function" and fn or nil
end

---------------------------------------------------------------------------
-- Error helpers
---------------------------------------------------------------------------

function Lib.IsBusy(_, code)
	return code == Lib.STATUS.BUSY or code == Lib.STATUS.LOCKED
end

--- Runs fn in a transaction, retrying only busy/locked failures.  Retries
-- are immediate; the caller owns any pacing.
function Lib.TransactionRetry(db, attempts, fn, ...)
	attempts = tonumber(attempts) or 3
	local lastErr, lastCode
	for _ = 1, attempts do
		local ok, err, code = db:Transaction(fn, ...)
		if ok then return ok end
		lastErr, lastCode = err, code
		if not Lib.IsBusy(err, code) then
			return nil, err, code
		end
	end
	return nil, lastErr, lastCode
end

---------------------------------------------------------------------------
-- Schema migrations
---------------------------------------------------------------------------

--- Runs migrations whose version is above PRAGMA user_version, each in its
-- own transaction, updating the version in the same transaction.  Migration
-- entries are { version = n, up = function(db) ... end }, applied in version
-- order.  Returns true, finalVersion or nil, error.
function Lib.Migrate(db, migrations, options)
	if type(db) ~= "table" or type(db.Exec) ~= "function" then
		return nil, "database object expected"
	end
	if type(migrations) ~= "table" then
		return nil, "migration list expected"
	end

	local ordered = {}
	for i = 1, #migrations do ordered[i] = migrations[i] end
	table.sort(ordered, function(a, b)
		return (tonumber(a.version) or 0) < (tonumber(b.version) or 0)
	end)

	local current = db:GetUserVersion()
	for _, migration in ipairs(ordered) do
		local version = tonumber(migration.version)
		if not version or version % 1 ~= 0 then
			return nil, "a migration has no integer version"
		end
		if version > current then
			local ok, err = db:Transaction(function()
				if migration.up then
					local result = migration.up(db)
					if result == false then
						error("migration returned false", 0)
					end
				end
				local setOk, setErr = db:SetUserVersion(version)
				if not setOk then
					error(setErr or "could not set user_version", 0)
				end
			end)
			if not ok then
				return nil, ("migration %d failed: %s"):format(
					version, tostring(err))
			end
			current = version
		end
	end
	return true, current
end

---------------------------------------------------------------------------
-- Bulk insert
---------------------------------------------------------------------------

--- Inserts a dense array of rows with one prepared statement, committing in
-- chunks (options.chunkSize, default 500).  Rows may be positional arrays or
-- named-parameter tables, exactly as Stmt:Bind accepts them.
-- Returns true, rowCount or nil, error.
function Lib.InsertMany(db, sql, rows, options)
	if type(db) ~= "table" or type(sql) ~= "string" or type(rows) ~= "table" then
		return nil, "InsertMany expects a database, SQL and a row array"
	end
	local chunkSize = math.max(1, tonumber(options and options.chunkSize) or 500)

	local stmt, prepareErr = db:Prepare(sql)
	if not stmt then return nil, prepareErr end

	local total = 0
	local index = 1
	while index <= #rows do
		local chunkEnd = math.min(#rows, index + chunkSize - 1)
		local ok, txErr = db:Transaction(function()
			for i = index, chunkEnd do
				local row = rows[i]
				if type(row) ~= "table" then
					error("row " .. i .. " is not a table", 0)
				end
				local bound, bindErr = stmt:Bind(row)
				if not bound then error(bindErr, 0) end
				local stepped, stepErr = stmt:Step()
				if stepped == nil then error(stepErr, 0) end
				local resetOk, resetErr = stmt:Reset()
				if not resetOk then error(resetErr, 0) end
			end
		end)
		if not ok then
			stmt:Finalize()
			return nil, txErr
		end
		total = total + (chunkEnd - index + 1)
		index = chunkEnd + 1
	end

	stmt:Finalize()
	return true, total
end

---------------------------------------------------------------------------
-- Pack / Unpack: a compact, binary-safe Lua value codec
---------------------------------------------------------------------------

-- This is deliberately not a SQL statement or a Lua chunk.  It is a small
-- tagged format for storing arbitrary acyclic tables in one BLOB:
--
--   n              nil
--   b0 / b1        boolean
--   d<number>;     Lua number
--   s<len>:<data>  string (length-prefixed, embedded NULs survive)
--   t<count>{...}  table, key/value pairs packed in sequence
--
-- Functions, userdata, threads and NaN/infinity are rejected.  Tables that
-- refer to themselves are rejected.  The format is versionless because the
-- tags are self-describing; a future tag can be added without ambiguity.

local PACK_MAX_DEPTH = 64
local PACK_MAX_VALUES = 1000000

local function packValue(value, out, seen, depth, count)
	if depth > PACK_MAX_DEPTH then
		return nil, "value is nested too deeply"
	end
	count[1] = count[1] + 1
	if count[1] > PACK_MAX_VALUES then
		return nil, "value is too large"
	end

	local valueType = type(value)
	if value == nil then
		out[#out + 1] = "n"
	elseif valueType == "boolean" then
		out[#out + 1] = value and "b1" or "b0"
	elseif valueType == "number" then
		if value ~= value or value == math.huge or value == -math.huge then
			return nil, "cannot pack NaN or infinity"
		end
		-- %.17g round-trips every IEEE-754 double; tostring() uses %.14g and
		-- loses integers above 2^49.
		out[#out + 1] = "d" .. string.format("%.17g", value) .. ";"
	elseif valueType == "string" then
		out[#out + 1] = "s" .. #value .. ":" .. value
	elseif valueType == "table" then
		if seen[value] then
			return nil, "cannot pack a table that refers to itself"
		end
		seen[value] = true
		local parts = {}
		local entries = 0
		for key, item in pairs(value) do
			local keyOk, keyErr = packValue(key, parts, seen, depth + 1, count)
			if not keyOk then
				seen[value] = nil
				return nil, keyErr
			end
			local itemOk, itemErr = packValue(item, parts, seen, depth + 1, count)
			if not itemOk then
				seen[value] = nil
				return nil, itemErr
			end
			entries = entries + 1
		end
		seen[value] = nil
		out[#out + 1] = "t" .. entries .. "{" .. table.concat(parts) .. "}"
	else
		return nil, "cannot pack a " .. valueType
	end
	return true
end

local function unpackValue(blob, pos, depth, count)
	if depth > PACK_MAX_DEPTH then
		return nil, nil, "value is nested too deeply"
	end
	count[1] = count[1] + 1
	if count[1] > PACK_MAX_VALUES then
		return nil, nil, "value is too large"
	end

	local tag = blob:sub(pos, pos)
	if tag == "" then return nil, nil, "unexpected end of packed value" end
	if tag == "n" then
		return nil, pos + 1
	elseif tag == "b" then
		local bit = blob:sub(pos + 1, pos + 1)
		if bit ~= "0" and bit ~= "1" then
			return nil, nil, "bad boolean"
		end
		return bit == "1", pos + 2
	elseif tag == "d" then
		local endPos = blob:find(";", pos + 1, true)
		if not endPos then return nil, nil, "bad number" end
		local value = tonumber(blob:sub(pos + 1, endPos - 1))
		if not value then return nil, nil, "bad number" end
		return value, endPos + 1
	elseif tag == "s" then
		local colon = blob:find(":", pos + 1, true)
		if not colon then return nil, nil, "bad string" end
		local length = tonumber(blob:sub(pos + 1, colon - 1))
		if not length or length < 0 or length % 1 ~= 0 then
			return nil, nil, "bad string length"
		end
		local startPos = colon + 1
		local endPos = startPos + length - 1
		if endPos > #blob then return nil, nil, "truncated string" end
		return blob:sub(startPos, endPos), endPos + 1
	elseif tag == "t" then
		local brace = blob:find("{", pos + 1, true)
		if not brace then return nil, nil, "bad table" end
		local entries = tonumber(blob:sub(pos + 1, brace - 1))
		if not entries or entries < 0 or entries % 1 ~= 0 then
			return nil, nil, "bad table size"
		end
		local result = {}
		local cursor = brace + 1
		for _ = 1, entries do
			local key, keyPos, keyErr = unpackValue(blob, cursor, depth + 1, count)
			if keyErr then return nil, nil, keyErr end
			if key == nil then return nil, nil, "table keys cannot be nil" end
			local item, itemPos, itemErr = unpackValue(blob, keyPos, depth + 1, count)
			if itemErr then return nil, nil, itemErr end
			result[key] = item
			cursor = itemPos
		end
		if blob:sub(cursor, cursor) ~= "}" then
			return nil, nil, "bad table terminator"
		end
		return result, cursor + 1
	end
	return nil, nil, "unknown value tag"
end

--- Packs a Lua value into a binary string.  Returns blob or nil, error.
function Lib.Pack(value)
	local out = {}
	local ok, err = packValue(value, out, {}, 0, { 0 })
	if not ok then return nil, err end
	return table.concat(out)
end

--- Unpacks a value produced by Pack.  Returns value or nil, error.  A packed
-- nil returns nil with no error, so callers that need to distinguish nil
-- should store a sentinel instead.
function Lib.Unpack(blob)
	if type(blob) ~= "string" then
		return nil, "packed value must be a string"
	end
	local value, pos, err = unpackValue(blob, 1, 0, { 0 })
	if err then return nil, err end
	if pos ~= #blob + 1 then
		return nil, "trailing bytes after packed value"
	end
	return value
end

---------------------------------------------------------------------------
-- KV: a small typed key/value store with a SavedVariables fallback
---------------------------------------------------------------------------

-- One general-purpose store that works in both worlds:
--   * native: a table in a SQLite file, written through this library;
--   * fallback: a plain Lua table in a SavedVariables global.
-- The fallback keeps an addon working on machines without the DLL, at the
-- cost of the client's logout serialisation (declare the saved variable in
-- the TOC).  Upgrade() moves the fallback data into SQLite once the bridge
-- appears.
--
-- Values: nil (deletes), boolean, number, string (binary safe) and acyclic
-- tables (packed with Lib.Pack).  Keys are strings.

Lib.KV = {}
local KV = {}
KV.__index = KV

Lib.KV.MISSING = setmetatable({}, {
	__tostring = function() return "LibSQLite.KV.MISSING" end,
})

local KV_SCHEMA = [[
CREATE TABLE IF NOT EXISTS %s (
	key TEXT PRIMARY KEY,
	kind INTEGER NOT NULL,
	num REAL,
	str BLOB,
	updated REAL
)]]

local function sanitizeName(name)
	name = tostring(name or "store")
	name = name:gsub("[^%w_%.%-]", "_")
	if #name > 64 then name = name:sub(1, 64) end
	if name == "" then name = "store" end
	return name
end

local function encodeKV(value)
	local valueType = type(value)
	if valueType == "boolean" then
		return 3, value and 1 or 0, nil
	elseif valueType == "number" then
		return 1, value, nil
	elseif valueType == "string" then
		return 2, nil, Lib.Blob(value)
	elseif valueType == "table" then
		local packed, err = Lib.Pack(value)
		if not packed then return nil, nil, nil, err end
		return 4, nil, Lib.Blob(packed)
	end
	return nil, nil, nil, "cannot store a " .. valueType
end

local function decodeKV(kind, num, str)
	if num == Lib.NULL then num = nil end
	if str == Lib.NULL then str = nil end
	if kind == 1 then
		return num
	elseif kind == 2 then
		return str
	elseif kind == 3 then
		return (num or 0) ~= 0
	elseif kind == 4 then
		if str == nil then return nil end
		return Lib.Unpack(str)
	end
	return nil
end

function KV:_check()
	if self.closed then return nil, "store is closed" end
	return true
end

function KV:_openNative(options)
	options = options or {}
	if options.db then
		self.db = options.db
		self.ownsDb = false
	else
		local db, err = Lib.Open(self.path, {
			journalMode = "WAL",
			synchronous = "NORMAL",
			busyTimeout = options.busyTimeout or 5000,
			cacheLimit = options.cacheLimit or 32,
		})
		if not db then return nil, err end
		self.db = db
		self.ownsDb = true
	end

	local ok, err = self.db:Exec(string.format(KV_SCHEMA, self.quotedTable))
	if not ok then
		if self.ownsDb then self.db:Close() end
		self.db = nil
		return nil, err
	end
	self.mode = "sqlite"
	return true
end

function KV:_beginIfNeeded()
	if not self.batch or self.inTransaction then return true end
	local ok, err = self.db:Begin("immediate")
	if not ok then return nil, err end
	self.inTransaction = true
	return true
end

function KV:_abortIfNeeded()
	if self.inTransaction then
		self.db:Rollback()
		self.inTransaction = false
	end
end

-- A write through the statement cache: QueryCached prepares once, resets
-- between calls and returns an empty row set for DML.  KV is built from a
-- handful of fixed statements, so this avoids a prepare per write.
function KV:_write(sql, params)
	local rows, err, code = self.db:QueryCached(sql, params)
	if not rows then return nil, err, code end
	return true
end

--- Current backend: "sqlite" or "savedvariables".
function KV:GetMode()
	return self.mode
end

--- The reason an auto-mode store fell back to SavedVariables, if any.
function KV:GetFallbackReason()
	return self.fallbackReason
end

function KV:Get(key, default)
	local ok, err = self:_check()
	if not ok then return nil, err end
	if type(key) ~= "string" then return nil, "key must be a string" end

	if self.mode == "savedvariables" then
		local value = self.sv[key]
		if value == nil then return default end
		return value
	end

	local rows, queryErr = self.db:QueryCached(
		"SELECT kind, num, str FROM " .. self.quotedTable ..
		" WHERE key = ?", { key })
	if not rows then return nil, queryErr end
	if #rows == 0 then return default end

	local value, decodeErr = decodeKV(rows[1][1], rows[1][2], rows[1][3])
	if decodeErr then return nil, decodeErr end
	if value == nil then return default end
	return value
end

function KV:Has(key)
	local value = self:Get(key, Lib.KV.MISSING)
	if value == Lib.KV.MISSING or value == nil then return false end
	return true
end

function KV:Set(key, value)
	local ok, err = self:_check()
	if not ok then return nil, err end
	if type(key) ~= "string" then return nil, "key must be a string" end

	if self.mode == "savedvariables" then
		self.sv[key] = value
		return true
	end

	if value == nil then return self:Delete(key) end

	local kind, num, str, encodeErr = encodeKV(value)
	if not kind then return nil, encodeErr end

	local begun, beginErr = self:_beginIfNeeded()
	if not begun then return nil, beginErr end

	local updated = 0
	if type(os) == "table" and os.time then
		updated = os.time()
	elseif type(time) == "function" then
		-- WoW's sandbox removes os but provides time().
		updated = time()
	end
	local sql = "INSERT OR REPLACE INTO " .. self.quotedTable ..
		" (key, kind, num, str, updated) VALUES (?, ?, ?, ?, ?)"
	local okSet, setErr, setCode = self:_write(sql,
		{ key, kind, num, str, updated })
	if not okSet then
		self:_abortIfNeeded()
		return nil, setErr, setCode
	end
	self.dirty = true
	return true
end

function KV:Delete(key)
	local ok, err = self:_check()
	if not ok then return nil, err end
	if type(key) ~= "string" then return nil, "key must be a string" end

	if self.mode == "savedvariables" then
		self.sv[key] = nil
		return true
	end

	local begun, beginErr = self:_beginIfNeeded()
	if not begun then return nil, beginErr end

	local okDelete, deleteErr, deleteCode = self:_write(
		"DELETE FROM " .. self.quotedTable .. " WHERE key = ?", { key })
	if not okDelete then
		self:_abortIfNeeded()
		return nil, deleteErr, deleteCode
	end
	self.dirty = true
	return true
end

function KV:Keys(prefix)
	local ok, err = self:_check()
	if not ok then return nil, err end
	if prefix ~= nil and type(prefix) ~= "string" then
		return nil, "prefix must be a string"
	end

	local keys = {}
	if self.mode == "savedvariables" then
		for key in pairs(self.sv) do
			if type(key) == "string" and
				(prefix == nil or key:sub(1, #prefix) == prefix) then
				keys[#keys + 1] = key
			end
		end
		table.sort(keys)
		return keys
	end

	local rows, queryErr
	if prefix == nil then
		rows, queryErr = self.db:Query(
			"SELECT key FROM " .. self.quotedTable .. " ORDER BY key")
	else
		rows, queryErr = self.db:Query(
			"SELECT key FROM " .. self.quotedTable ..
			" WHERE substr(key, 1, length(?)) = ? ORDER BY key",
			{ prefix, prefix })
	end
	if not rows then return nil, queryErr end
	for i = 1, #rows do
		keys[i] = rows[i][1]
	end
	return keys
end

--- Iterator over key, value pairs in key order.  The key list is captured
-- when the iterator is created; values are read as the iterator advances.
function KV:Iterate(prefix)
	local keys, err = self:Keys(prefix)
	if not keys then return nil, err end
	local index = 0
	return function()
		index = index + 1
		local key = keys[index]
		if key == nil then return nil end
		local value = self:Get(key)
		return key, value
	end
end

function KV:Size(prefix)
	local ok, err = self:_check()
	if not ok then return nil, err end

	if self.mode == "savedvariables" then
		local count = 0
		for key in pairs(self.sv) do
			if type(key) == "string" and
				(prefix == nil or key:sub(1, #prefix) == prefix) then
				count = count + 1
			end
		end
		return count
	end

	local rows, queryErr
	if prefix == nil then
		rows, queryErr = self.db:Query(
			"SELECT COUNT(*) FROM " .. self.quotedTable)
	else
		rows, queryErr = self.db:Query(
			"SELECT COUNT(*) FROM " .. self.quotedTable ..
			" WHERE substr(key, 1, length(?)) = ?", { prefix, prefix })
	end
	if not rows then return nil, queryErr end
	return tonumber(rows[1][1]) or 0
end

function KV:Clear(prefix)
	local ok, err = self:_check()
	if not ok then return nil, err end
	if prefix ~= nil and type(prefix) ~= "string" then
		return nil, "prefix must be a string"
	end

	if self.mode == "savedvariables" then
		if prefix == nil then
			for key in pairs(self.sv) do self.sv[key] = nil end
		else
			for key in pairs(self.sv) do
				if type(key) == "string" and key:sub(1, #prefix) == prefix then
					self.sv[key] = nil
				end
			end
		end
		return true
	end

	local okClear, clearErr, clearCode
	if prefix == nil then
		okClear, clearErr, clearCode = self:_write(
			"DELETE FROM " .. self.quotedTable)
	else
		okClear, clearErr, clearCode = self:_write(
			"DELETE FROM " .. self.quotedTable ..
			" WHERE substr(key, 1, length(?)) = ?", { prefix, prefix })
	end
	if not okClear then return nil, clearErr, clearCode end
	self.dirty = true
	return true
end

--- Commits the batch opened by Set/Delete/Clear.  A no-op in non-batch mode
-- and in SavedVariables mode.
function KV:Flush()
	local ok, err = self:_check()
	if not ok then return nil, err end
	if self.mode ~= "sqlite" or not self.inTransaction then return true end

	local committed, commitErr = self.db:Commit()
	self.inTransaction = false
	if not committed then return nil, commitErr end
	self.dirty = false
	return true
end

--- Moves a SavedVariables-mode store into SQLite.  Safe to call from an
-- OnAvailable callback.  Returns true, migratedCount or nil, error.
function KV:Upgrade()
	local ok, err = self:_check()
	if not ok then return nil, err end
	if self.mode == "sqlite" then return true, 0 end

	local available, info = Lib.Probe(true)
	if not available then
		return nil, "the native SQLite bridge is not available (" ..
			tostring(info and info.reason) .. ")"
	end

	local fallback = self.sv
	local opened, openErr = self:_openNative(self.options)
	if not opened then
		self.mode = "savedvariables"
		return nil, openErr
	end

	local migrated = 0
	for key, value in pairs(fallback) do
		if type(key) == "string" then
			local setOk, setErr = self:Set(key, value)
			if not setOk then
				if self.ownsDb and self.db then self.db:Close() end
				self.db = nil
				self.mode = "savedvariables"
				return nil, setErr
			end
			migrated = migrated + 1
		end
	end
	self:Flush()

	for key in pairs(fallback) do fallback[key] = nil end
	self.sv = nil
	self.fallbackReason = nil
	return true, migrated
end

function KV:Close()
	if self.closed then return true end
	local flushOk, flushErr = self:Flush()
	if self.mode == "sqlite" then
		if self.ownsDb and self.db then self.db:Close() end
		self.db = nil
	end
	self.closed = true
	if not flushOk then return nil, flushErr end
	return true
end

--- Creates a store.  name identifies the database file and the default
-- SavedVariables global.  options:
--   mode            "auto" (default), "sqlite", "savedvariables"
--   path            SQLite path, default WTF/LibSQLite/<name>.db
--   db              an existing LibSQLite database object to share
--   table           SQL table name, default "kv"
--   savedVariable   SavedVariables global, default <name>_DB
--   batch           true to open one transaction and commit on Flush()
--   busyTimeout, cacheLimit   passed to Lib.Open
--
-- Auto mode returns a SavedVariables-backed store when the bridge is absent
-- or unusable; the store can be upgraded later with store:Upgrade().
function Lib.KV.New(name, options)
	options = options or {}
	local cleanName = sanitizeName(name)
	local mode = options.mode or "auto"

	local store = setmetatable({
		name = cleanName,
		mode = nil,
		db = nil,
		ownsDb = true,
		options = options,
		path = options.path or ("WTF/LibSQLite/" .. cleanName .. ".db"),
		table = options.table or "kv",
		batch = options.batch and true or false,
		inTransaction = false,
		dirty = false,
		closed = false,
		sv = nil,
		svName = nil,
		fallbackReason = nil,
	}, KV)

	if not store.table:match("^[%w_]+$") then
		return nil, "invalid table name"
	end
	store.quotedTable = Lib.QuoteIdentifier(store.table)

	local function useFallback(reason)
		store.mode = "savedvariables"
		store.fallbackReason = reason
		store.svName = options.savedVariable or (cleanName .. "_DB")
		global[store.svName] = global[store.svName] or {}
		store.sv = global[store.svName]
		return store
	end

	if mode == "savedvariables" then
		return useFallback(nil)
	end
	if mode ~= "auto" and mode ~= "sqlite" then
		return nil, "invalid KV mode: " .. tostring(mode)
	end

	local available, info = Lib.Probe(false)
	if not available then
		if mode == "sqlite" then
			return nil, "the native SQLite bridge is not available (" ..
				tostring(info and info.reason) .. ")"
		end
		return useFallback(info and info.reason)
	end

	local opened, openErr = store:_openNative(options)
	if not opened then
		if mode == "sqlite" then return nil, openErr end
		return useFallback(openErr)
	end
	return store
end

return Lib
