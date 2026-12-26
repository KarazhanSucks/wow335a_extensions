-- Offline regression tests for LibSQLite-1.0.
-- Run from the repository root with Lua 5.1:
--   lua tools/tests/sqlite_lib_spec.lua
--
-- The native bridge is replaced with a recording mock that understands a few
-- canned SELECT fixtures. This validates the Lua wrapper: handle lifecycle,
-- binding, typing, transactions, caching and error propagation.

local passed, failed = 0, 0
local function check(name, actual, expected)
	if actual == expected then
		passed = passed + 1
	else
		failed = failed + 1
		print(("FAIL %-46s got=%s expected=%s"):format(name, tostring(actual), tostring(expected)))
	end
end

local ROOT = (arg and arg[0] and arg[0]:match("^(.*)[/\\]tools[/\\]tests[/\\]")) or "."
if ROOT == "" then ROOT = "." end
local Lib = assert(loadfile(ROOT .. "/TradeSkillMaster/Libs/LibSQLite-1.0/LibSQLite-1.0.lua"))()

---------------------------------------------------------------------------
-- Mock native bridge
---------------------------------------------------------------------------

local function newMock()
	local mock = {
		dbSeq = 100,
		stmtSeq = 200,
		dbs = {},
		stmts = {},
		execs = {},
		prepares = 0,
		finalizes = 0,
		fixtures = {},
		lastError = "mock error",
	}

	local function fixtureFor(sql)
		return mock.fixtures[sql] or { columns = {}, types = {}, rows = {} }
	end

	local function parseParams(sql)
		local params = {}
		for name in sql:gmatch("[:@$]([%w_]+)") do
			params[#params + 1] = name
		end
		return params
	end

	function mock.native(op, a, b, c)
		if op == Lib.OP.OPEN then
			if a == "bad" then return nil, "cannot open database" end
			mock.dbSeq = mock.dbSeq + 1
			mock.dbs[mock.dbSeq] = { path = a, closed = false }
			return mock.dbSeq
		elseif op == Lib.OP.CLOSE then
			mock.dbs[a].closed = true
			return true
		elseif op == Lib.OP.EXEC then
			local sql = b
			mock.execs[#mock.execs + 1] = sql
			if sql:find("fail", 1, true) then return nil, "exec failed", 1 end
			return true, 3, 42
		elseif op == Lib.OP.PREPARE then
			mock.prepares = mock.prepares + 1
			mock.stmtSeq = mock.stmtSeq + 1
			mock.stmts[mock.stmtSeq] = {
				sql = b,
				fixture = fixtureFor(b),
				params = parseParams(b),
				pos = 0,
				binds = {},
			}
			return mock.stmtSeq
		elseif op == Lib.OP.FINALIZE then
			mock.finalizes = mock.finalizes + 1
			mock.stmts[a] = nil
			return true
		elseif op == Lib.OP.BIND_NULL or op == Lib.OP.BIND_INT
			or op == Lib.OP.BIND_DOUBLE or op == Lib.OP.BIND_TEXT
			or op == Lib.OP.BIND_BLOB then
			mock.stmts[a].binds[b] = { op = op, value = c }
			return true
		elseif op == Lib.OP.STEP then
			local stmt = mock.stmts[a]
			if stmt.fixture.failStep then return nil, "step failed", 1 end
			stmt.pos = stmt.pos + 1
			if stmt.pos <= #stmt.fixture.rows then return Lib.STATUS.ROW end
			return Lib.STATUS.DONE
		elseif op == Lib.OP.RESET then
			mock.stmts[a].pos = 0
			return true
		elseif op == Lib.OP.CLEAR_BINDINGS then
			mock.stmts[a].binds = {}
			return true
		elseif op == Lib.OP.COLUMN_COUNT then
			return #mock.stmts[a].fixture.columns
		elseif op == Lib.OP.COLUMN_NAME then
			return mock.stmts[a].fixture.columns[b]
		elseif op == Lib.OP.COLUMN_TYPE then
			local stmt = mock.stmts[a]
			local row = stmt.fixture.rows[stmt.pos]
			if row and row[b] == nil then return Lib.TYPE.NULL end
			return stmt.fixture.types[b] or Lib.TYPE.NULL
		elseif op == Lib.OP.COLUMN_INT or op == Lib.OP.COLUMN_DOUBLE
			or op == Lib.OP.COLUMN_TEXT or op == Lib.OP.COLUMN_BLOB then
			local stmt = mock.stmts[a]
			local row = stmt.fixture.rows[stmt.pos]
			return row and row[b]
		elseif op == Lib.OP.ERRMSG then
			return mock.lastError
		elseif op == Lib.OP.ERRCODE then
			return 1
		elseif op == Lib.OP.CHANGES then
			return 3
		elseif op == Lib.OP.LAST_INSERT_ROWID then
			return 42
		elseif op == Lib.OP.PARAM_COUNT then
			return #mock.stmts[a].params
		elseif op == Lib.OP.PARAM_INDEX then
			local target = b:gsub("^[:@$]", "")
			for i, name in ipairs(mock.stmts[a].params) do
				if name == target then return i end
			end
			return 0
		elseif op == Lib.OP.PARAM_NAME then
			return mock.stmts[a].params[b]
		elseif op == Lib.OP.BACKUP then
			if b == "unsupported" then return nil end
			if b == "bad" then return nil, "backup failed" end
			return true
		elseif op == Lib.OP.VERSION then
			return "3.mock"
		elseif op == Lib.OP.ABI_VERSION then
			return 1
		end
	end

	return mock
end

local mock = newMock()
local SELECT_T = "SELECT a, b FROM t"
local SELECT_NULLS = "SELECT a, b FROM n"
local SELECT_NAMED = "SELECT * FROM t WHERE a = :a AND b = @b"
local SELECT_BLOB = "SELECT blob FROM b"
local SELECT_FAIL = "SELECT fail"

mock.fixtures[SELECT_T] = {
	columns = { "a", "b" },
	types = { Lib.TYPE.INTEGER, Lib.TYPE.TEXT },
	rows = { { 1, "x" }, { 2, "y" } },
}
mock.fixtures[SELECT_NULLS] = {
	columns = { "a", "b" },
	types = { Lib.TYPE.INTEGER, Lib.TYPE.TEXT },
	rows = { { 1, nil }, { 2, "z" } },
}
mock.fixtures[SELECT_NAMED] = {
	columns = { "a" },
	types = { Lib.TYPE.INTEGER },
	rows = { { 7 } },
}
mock.fixtures[SELECT_BLOB] = {
	columns = { "blob" },
	types = { Lib.TYPE.BLOB },
	rows = { { "abc" } },
}
mock.fixtures[SELECT_FAIL] = {
	columns = { "x" },
	types = { Lib.TYPE.INTEGER },
	rows = {},
	failStep = true,
}
mock.fixtures["PRAGMA user_version"] = {
	columns = { "user_version" },
	types = { Lib.TYPE.INTEGER },
	rows = { { 5 } },
}
mock.fixtures["PRAGMA table_info(\"users\")"] = {
	columns = { "cid", "name", "type", "notnull", "dflt_value", "pk" },
	types = { Lib.TYPE.INTEGER, Lib.TYPE.TEXT, Lib.TYPE.TEXT, Lib.TYPE.INTEGER, Lib.TYPE.NULL, Lib.TYPE.INTEGER },
	rows = { { 0, "id", "INTEGER", 1, nil, 1 } },
}
mock.fixtures["SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name"] = {
	columns = { "name" },
	types = { Lib.TYPE.TEXT },
	rows = { { "users" }, { "sales" } },
}
mock.fixtures["SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ? LIMIT 1"] = {
	columns = { "1" },
	types = { Lib.TYPE.INTEGER },
	rows = { { 1 } },
}
-- Probe() self-test: open :memory:, create/insert, then this query.
mock.fixtures["SELECT x FROM probe"] = {
	columns = { "x" },
	types = { Lib.TYPE.INTEGER },
	rows = { { 7 } },
}

---------------------------------------------------------------------------
-- Availability and opening
---------------------------------------------------------------------------

check("no backend initially", Lib.IsAvailable(), false)
Lib.SetBackend(mock.native)
check("backend detected", Lib.IsAvailable(), true)
check("native version", Lib.Version(), "3.mock")
check("abi version", Lib.ABIVersion(), 1)

local db, openErr = Lib.Open(":memory:", {
	busyTimeout = 1000,
	journalMode = "WAL",
	synchronous = "NORMAL",
	foreignKeys = true,
	cacheLimit = 2,
})
check("open returns database", type(db), "table")
check("open failure", Lib.Open("bad"), nil)
check("open failure message", select(2, Lib.Open("bad")), "cannot open database")

local pragmaSeen = {}
for _, sql in ipairs(mock.execs) do pragmaSeen[sql] = true end
check("busy timeout applied", pragmaSeen["PRAGMA busy_timeout = 1000"], true)
check("journal mode applied", pragmaSeen["PRAGMA journal_mode = 'WAL'"], true)
check("synchronous applied", pragmaSeen["PRAGMA synchronous = 'NORMAL'"], true)
check("foreign keys applied", pragmaSeen["PRAGMA foreign_keys = 1"], true)

---------------------------------------------------------------------------
-- Exec, query and rows
---------------------------------------------------------------------------

check("exec succeeds", db:Exec("CREATE TABLE t(a)"), true)
check("exec reports changes", select(2, db:Exec("INSERT INTO t VALUES (1)")), 3)
check("exec reports rowid", select(3, db:Exec("INSERT INTO t VALUES (1)")), 42)
local execOk, execErr = db:Exec("fail")
check("exec failure", execOk, nil)
check("exec failure message", execErr, "exec failed")

local rows = db:Query(SELECT_T)
check("query row count", #rows, 2)
check("query integer column", rows[1][1], 1)
check("query text column", rows[2][2], "y")
check("query finalizes statement", db.statements and next(db.statements), nil)

local namedRows = db:QueryNamed(SELECT_T)
check("named row count", #namedRows, 2)
check("named column", namedRows[1].a, 1)
check("named text column", namedRows[2].b, "y")

local nullRows = db:QueryNamed(SELECT_NULLS)
check("null sentinel array", nullRows[1][2], Lib.NULL)
check("null sentinel named", nullRows[1].b, Lib.NULL)
check("non-null follows null", nullRows[2].b, "z")

---------------------------------------------------------------------------
-- Binding
---------------------------------------------------------------------------

local bindRows = db:Query(SELECT_NAMED, { a = 7, b = "z" })
check("named bind query", #bindRows, 1)
check("named bind value", bindRows[1][1], 7)

check("array bind query", #db:Query(SELECT_NAMED, { 7, "z" }), 1)
local badBind, badBindErr = db:Query(SELECT_NAMED, { c = 1 })
check("unknown named param", badBind, nil)
check("unknown named param message", badBindErr, "unknown parameter: c")

local stmt = db:Prepare(SELECT_NAMED)
local handle = stmt.handle
check("parameter count", stmt:ParameterCount(), 2)
check("parameter name", stmt:ParameterName(1), "a")
check("parameter index bare", stmt:ParameterIndex("a"), 1)
check("parameter index prefixed", stmt:ParameterIndex("@b"), 2)
check("parameter index missing", stmt:ParameterIndex("missing"), 0)

check("named bind table", stmt:Bind({ a = 7, b = "z" }), true)
check("named bind int op", mock.stmts[handle].binds[1].op, Lib.OP.BIND_INT)
check("named bind int value", mock.stmts[handle].binds[1].value, 7)
check("named bind text op", mock.stmts[handle].binds[2].op, Lib.OP.BIND_TEXT)
check("named bind text value", mock.stmts[handle].binds[2].value, "z")

check("bind booleans", stmt:Bind({ true, false }), true)
check("bool bound as int", mock.stmts[handle].binds[1].op, Lib.OP.BIND_INT)
check("bool true value", mock.stmts[handle].binds[1].value, 1)
check("bool false value", mock.stmts[handle].binds[2].value, 0)

check("bind float", stmt:Bind({ 1.5, "x" }), true)
check("float bound as double", mock.stmts[handle].binds[1].op, Lib.OP.BIND_DOUBLE)
check("integral number as int", stmt:Bind({ 2.0, "x" }), true)
check("integral number op", mock.stmts[handle].binds[1].op, Lib.OP.BIND_INT)

check("bind blob", stmt:Bind({ Lib.Blob("abc"), "x" }), true)
check("blob bound as blob", mock.stmts[handle].binds[1].op, Lib.OP.BIND_BLOB)
check("blob value", mock.stmts[handle].binds[1].value, "abc")
check("blob text helper", tostring(Lib.Blob("abc")), "BLOB(3)")
check("bind unsupported", select(1, stmt:Bind({ {} })), nil)

stmt:Finalize()
check("statement closed", select(2, stmt:Step()), "statement is closed")

---------------------------------------------------------------------------
-- Iterators, Each, NULL and blobs
---------------------------------------------------------------------------

local iterStmt = db:Prepare(SELECT_T)
local seen = {}
for row in iterStmt:Rows() do
	seen[#seen + 1] = row[1] .. ":" .. row[2]
end
iterStmt:Finalize()
check("row iterator count", #seen, 2)
check("row iterator first", seen[1], "1:x")
check("row iterator second", seen[2], "2:y")

local visited = {}
check("each succeeds", db:Each(SELECT_T, nil, function(row) visited[#visited + 1] = row[1] end), true)
check("each count", #visited, 2)
local eachOk, eachErr = db:Each(SELECT_T, nil, function() error("callback boom", 0) end)
check("each callback failure", eachOk, nil)
check("each callback message", eachErr, "callback boom")

local blobRows = db:Query(SELECT_BLOB)
check("blob read", blobRows[1][1], "abc")
check("column type text", (function()
	local s = db:Prepare(SELECT_T)
	local t = s:ColumnType(1)
	s:Finalize()
	return t
end)(), "integer")
check("column type null", (function()
	local s = db:Prepare(SELECT_NULLS)
	s:Step()
	local t = s:ColumnType(2)
	s:Finalize()
	return t
end)(), "null")

local stepRows, stepErr = db:Query(SELECT_FAIL)
check("step failure", stepRows, nil)
check("step failure message", stepErr, "step failed")
check("failed statement finalized", next(db.statements), nil)

---------------------------------------------------------------------------
-- Transactions and savepoints
---------------------------------------------------------------------------

mock.execs = {}
local txOk, txValue = db:Transaction(function()
	db:Exec("INSERT INTO t VALUES (2)")
	return 5
end)
check("transaction succeeds", txOk, true)
check("transaction return value", txValue, 5)
check("transaction begins", mock.execs[1], "BEGIN IMMEDIATE")
check("transaction commits", mock.execs[#mock.execs], "COMMIT")

mock.execs = {}
local txFail, txErr = db:Transaction(function() error("boom", 0) end)
check("transaction failure", txFail, nil)
check("transaction failure message", txErr, "boom")
check("transaction rolls back", mock.execs[#mock.execs], "ROLLBACK")

mock.execs = {}
check("transaction false aborts", db:Transaction(function() return false end), nil)
check("transaction false rollback", mock.execs[#mock.execs], "ROLLBACK")

check("invalid transaction mode", select(2, db:Begin("nope")), "invalid transaction mode")
check("begin", db:Begin("deferred"), true)
check("commit", db:Commit(), true)
check("begin again", db:Begin(), true)
check("rollback", db:Rollback(), true)

mock.execs = {}
check("savepoint quoted", db:Savepoint('sp "x"'), true)
check("savepoint sql", mock.execs[#mock.execs], 'SAVEPOINT "sp ""x"""')
check("release savepoint", db:ReleaseSavepoint("sp"), true)
check("invalid savepoint", select(2, db:Savepoint("")), "invalid savepoint name")

---------------------------------------------------------------------------
-- Pragmas, introspection, metadata
---------------------------------------------------------------------------

check("get pragma", db:GetPragma("user_version"), 5)
check("get user version", db:GetUserVersion(), 5)
mock.execs = {}
check("set user version", db:SetUserVersion(7), true)
check("set user version sql", mock.execs[#mock.execs], "PRAGMA user_version = 7")
check("invalid pragma name", select(2, db:SetPragma("bad name", 1)), "invalid pragma name")
check("invalid pragma value", select(2, db:SetPragma("x", {})), "invalid pragma value")
check("table exists", db:TableExists("users"), true)
local tables = db:Tables()
check("tables count", #tables, 2)
check("tables first", tables[1], "users")
local columns = db:Columns("users")
check("columns count", #columns, 1)
check("column name", columns[1].name, "id")
check("changes", db:Changes(), 3)
check("last insert rowid", db:LastInsertRowid(), 42)

---------------------------------------------------------------------------
-- Cached statements, backup and quoting
---------------------------------------------------------------------------

local cacheDb = Lib.Open(":memory:", { cacheLimit = 1 })
mock.prepares = 0
mock.finalizes = 0
check("cached query 1", #cacheDb:QueryCached(SELECT_T), 2)
check("cached query 2", #cacheDb:QueryCached(SELECT_T), 2)
check("cached prepare reused", mock.prepares, 1)
check("cached query eviction", #cacheDb:QueryCached(SELECT_NAMED), 1)
check("eviction finalized one", mock.finalizes, 1)
check("evicted query re-prepares", #cacheDb:QueryCached(SELECT_T), 2)
check("reprepare count", mock.prepares, 3)

cacheDb:QueryCached(SELECT_NAMED, { a = 1, b = "x" })
cacheDb:QueryCached(SELECT_NAMED)
local cachedBinds
for _, cachedStmt in pairs(mock.stmts) do
	if cachedStmt.sql == SELECT_NAMED then cachedBinds = cachedStmt.binds end
end
check("cache reuse clears binds", next(cachedBinds), nil)
cacheDb:Close()

local noCacheDb = Lib.Open(":memory:", { cacheLimit = 0 })
mock.finalizes = 0
check("no-cache query", #noCacheDb:QueryCached(SELECT_T), 2)
check("no-cache finalizes", mock.finalizes, 1)
check("no-cache statements empty", next(noCacheDb.statements), nil)
noCacheDb:Close()

check("backup succeeds", db:Backup("backup.db"), true)
local backupOk, backupErr = db:Backup("bad")
check("backup failure", backupOk, nil)
check("backup failure message", backupErr, "backup failed")
check("backup fallback", db:Backup("unsupported"), true)

check("quote identifier", Lib.QuoteIdentifier('we"ird'), '"we""ird"')
check("quote literal string", Lib.QuoteLiteral("O'Reilly"), "'O''Reilly'")
check("quote literal number", Lib.QuoteLiteral(12.5), "12.5")
check("quote literal nil", Lib.QuoteLiteral(nil), "NULL")
check("quote literal boolean", Lib.QuoteLiteral(true), "1")
check("quote literal blob", Lib.QuoteLiteral(Lib.Blob("AB")), "X'4142'")

---------------------------------------------------------------------------
-- Close semantics
---------------------------------------------------------------------------

local openStmt = db:Prepare(SELECT_T)
mock.finalizes = 0
check("close succeeds", db:Close(), true)
check("close finalizes statements", mock.finalizes, 1)
check("exec after close", select(1, db:Exec("SELECT 1")), nil)
check("exec after close message", select(2, db:Exec("SELECT 1")), "database is closed")
check("statement after close", select(2, openStmt:Step()), "statement is closed")

print(("%d passed, %d failed"):format(passed, failed))
os.exit(failed == 0 and 0 or 1)
