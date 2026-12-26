-- Integration tests for the AuctionDB SQLite storage port.
--
-- Requires the real wow_sqlite plugin DLL (build it with `make all` in
-- plugins/wow_sqlite) and a Lua 5.1 host that links lua51.dll.  When the
-- bridge cannot be loaded the spec prints SKIP and exits successfully, so the
-- normal offline runner stays portable.
--
-- From the example folder:
--   WOW_SQLITE_DLL=../../plugins/wow_sqlite/bin/x64/wow_sqlite_64.dll \
--       <lua-5.1-host> tools/tests/sqlite_storage_spec.lua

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

local DLL_CANDIDATES = {
	os.getenv("WOW_SQLITE_DLL") or "",
	ROOT .. "/../../plugins/wow_sqlite/bin/x86/wow_sqlite.dll",
	ROOT .. "/../../plugins/wow_sqlite/bin/x64/wow_sqlite_64.dll",
}
local loader
for _, path in ipairs(DLL_CANDIDATES) do
	if path and path ~= "" then
		loader = package.loadlib(path, "luaopen_wow_sqlite")
		if loader then break end
	end
end
if not loader then
	print("SKIP sqlite_storage_spec: wow_sqlite.dll not found or not loadable")
	os.exit(0)
end
loader()
if type(WOWSQLITE_NATIVE) ~= "function" then
	print("SKIP sqlite_storage_spec: WOWSQLITE_NATIVE was not registered")
	os.exit(0)
end

-- Load the library shipped inside the addon.  LibStub is absent in desktop
-- Lua, so the library falls back to the _G.LibSQLite table.
local Lib = assert(loadfile(ROOT .. "/TradeSkillMaster/Libs/LibSQLite-1.0/LibSQLite-1.0.lua"))()
Lib.ResetProbe()
local available, info = Lib.Probe(true)
if not available then
	print("SKIP sqlite_storage_spec: " .. tostring(info and info.reason))
	os.exit(0)
end

-- WoW / addon shims -----------------------------------------------------------
format = string.format
time = os.time
GetRealmName = function() return "TestRealm" end
local currentFaction = "Alliance"
UnitFactionGroup = function() return currentFaction end

local frameStub = {
	RegisterEvent = function() end,
	SetScript = function() end,
	Show = function() end,
}
CreateFrame = function() return frameStub end

LibStub = function(name)
	if name == "LibSQLite-1.0" then return Lib end
	if name == "AceLocale-3.0" then
		return {
			GetLocale = function()
				return setmetatable({}, { __index = function(_, key) return key end })
			end,
		}
	end
end

local TSM = {
	db = { realm = { scanData = "legacy-scan-data", appData = {} } },
	data = {},
	Data = { GetDay = function() return 20000 end },
}
function TSM:Print(message)
	self.printed = self.printed or {}
	self.printed[#self.printed + 1] = message
end
function TSM:Deserialize(_, result)
	result[101] = {
		marketValue = 1000, minBuyout = 900, quantity = 5, lastScan = 123,
		scans = { [20000] = { avg = 1000, count = 1 }, [19999] = 900 },
	}
	result[102] = {
		marketValue = 2000, minBuyout = 1800, quantity = 1, lastScan = 124,
		scans = { [20000] = { avg = 2000, count = 1 } },
	}
end
assert(loadfile(ROOT .. "/TradeSkillMaster_AuctionDB/Modules/Storage.lua"))("TradeSkillMaster_AuctionDB", TSM)
local Storage = TSM_Storage

-- Use an isolated test database under the repo's test data directory.
local DB_PATH = "tools/tests/test_data/sqlite_storage_spec.db"
os.execute('mkdir "' .. ROOT:gsub("/", "\\") .. '\\tools\\tests\\test_data" 2>nul')
os.remove(DB_PATH)
os.remove(DB_PATH .. "-wal")
os.remove(DB_PATH .. "-shm")
local originalGetDBPath = Storage.GetDBPath
Storage.GetDBPath = function() return DB_PATH end

local initialized, initErr = nil, nil
Storage:Initialize(function(ok, err)
	initialized = ok
	initErr = err
end)

check("storage initialized", initialized, true)
check("storage active", Storage:IsActive(), true)
check("init error empty", initErr, nil)

-- Old SavedVariables -> SQLite conversion -------------------------------------
local converted, importedCount = Storage:ConvertFromSavedVariables()
check("import succeeded", converted, true)
check("imported two items", importedCount, 2)
check("scanData cleared after conversion", TSM.db.realm.scanData, "")
check("scanData archived in SQLite", Storage:GetMeta("auctiondb_scan_data_backup:Alliance"), "legacy-scan-data")
check("import marker written", type(Storage:GetMeta("auctiondb_sv_imported:Alliance")), "string")

local target = {}
local loaded, loadedCount = Storage:LoadInto(target)
check("load succeeded", loaded, true)
check("loaded two items", loadedCount, 2)
check("loaded market value", target[101].marketValue, 1000)
check("loaded min buyout", target[101].minBuyout, 900)
check("loaded quantity", target[101].quantity, 5)
check("loaded last scan", target[101].lastScan, 123)
check("loaded recent history", target[101].scans[20000].avg, 1000)
check("loaded recent count", target[101].scans[20000].count, 1)
check("loaded older history", target[101].scans[19999], 900)
check("loaded second item", target[102].marketValue, 2000)

-- The import marker prevents a second import ----------------------------------
local convertedAgain, secondCount = Storage:ConvertFromSavedVariables()
check("second import returns true", convertedAgain, true)
check("second import skips", secondCount, 0)

-- New scan data is queued and flushed incrementally ---------------------------
local updated = target[101]
updated.marketValue = 1100
updated.scans[19998] = 800
Storage:QueueItem(101, updated)
check("flush succeeded", Storage:Flush(), true)

local reloaded = {}
check("reload after flush", select(1, Storage:LoadInto(reloaded)), true)
check("queued market value", reloaded[101].marketValue, 1100)
check("queued history", reloaded[101].scans[19998], 800)
check("other item retained", reloaded[102].marketValue, 2000)

-- Meta round trip -------------------------------------------------------------
Storage:SetMeta("test_key", "test_value")
check("meta round trip", Storage:GetMeta("test_key"), "test_value")

-- Database paths --------------------------------------------------------------
Storage.GetDBPath = originalGetDBPath
check("realm db path", Storage:GetDBPath(), "WTF/TradeSkillMaster_335_sqlite/TestRealm.db")
Storage.GetDBPath = function() return DB_PATH end

-- Reads always cover both factions; the row with the newer lastScan wins -----
currentFaction = "Horde"
local hordeItem = {
	marketValue = 1200, minBuyout = 1000, quantity = 2, lastScan = 200,
	scans = { [20000] = { avg = 1200, count = 1 } },
}
Storage:QueueItem(101, hordeItem)
check("horde flush", Storage:Flush(), true)

local shared = {}
check("shared load", select(1, Storage:LoadInto(shared)), true)
check("shared newer row wins", shared[101].marketValue, 1200)
check("shared other faction kept", shared[102].marketValue, 2000)

-- An older row written by the other faction does not override a newer one ----
currentFaction = "Alliance"
local olderAlliance = {
	marketValue = 1100, minBuyout = 950, quantity = 3, lastScan = 100,
	scans = { [20000] = { avg = 1100, count = 1 } },
}
Storage:QueueItem(101, olderAlliance)
check("alliance flush", Storage:Flush(), true)
local newerWins = {}
check("newer-wins load", select(1, Storage:LoadInto(newerWins)), true)
check("older row does not override", newerWins[101].marketValue, 1200)

-- Reset deletes every faction's rows and the import markers -----------------
Storage:Reset()
local emptied = {}
check("reset load", select(1, Storage:LoadInto(emptied)), true)
check("reset removed rows", next(emptied), nil)
check("reset cleared import marker", Storage:GetMeta("auctiondb_sv_imported:Alliance"), nil)
check("reset cleared horde marker", Storage:GetMeta("auctiondb_sv_imported:Horde"), nil)

-- Shutdown keeps the session in SQLite mode -----------------------------------
Storage:Shutdown()
check("active flag remains after shutdown", Storage:IsActive(), true)
check("database handle closed", Storage.db, nil)

os.remove(DB_PATH)
os.remove(DB_PATH .. "-wal")
os.remove(DB_PATH .. "-shm")

print(("%d passed, %d failed"):format(passed, failed))
os.exit(failed == 0 and 0 or 1)
