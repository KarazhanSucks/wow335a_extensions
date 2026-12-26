-- Integration tests for the generic TSM module data mirror.
--
-- Requires the real wow_sqlite plugin DLL (build it with `make all` in
-- plugins/wow_sqlite) and a Lua 5.1 host that links lua51.dll.  Without the
-- bridge the spec prints SKIP and exits successfully.
--
-- From the example folder:
--   WOW_SQLITE_DLL=../../plugins/wow_sqlite/bin/x64/wow_sqlite_64.dll \
--       <lua-5.1-host> tools/tests/sqlite_modulestore_spec.lua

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
	print("SKIP sqlite_modulestore_spec: wow_sqlite.dll not found or not loadable")
	os.exit(0)
end
loader()
if type(WOWSQLITE_NATIVE) ~= "function" then
	print("SKIP sqlite_modulestore_spec: WOWSQLITE_NATIVE was not registered")
	os.exit(0)
end

local Lib = assert(loadfile(ROOT .. "/TradeSkillMaster/Libs/LibSQLite-1.0/LibSQLite-1.0.lua"))()
Lib.ResetProbe()
local available, info = Lib.Probe(true)
if not available then
	print("SKIP sqlite_modulestore_spec: " .. tostring(info and info.reason))
	os.exit(0)
end

-- WoW / addon shims -----------------------------------------------------------
format = string.format
time = os.time
GetRealmName = function() return "TestRealm" end
UnitFactionGroup = function() return "Alliance" end

local frameStub = {
	RegisterEvent = function() end,
	UnregisterEvent = function() end,
	SetScript = function() end,
	Show = function() end,
}
CreateFrame = function() return frameStub end

LibStub = function(name)
	if name == "LibSQLite-1.0" then return Lib end
end

TSM = {}
function TSM:Print(message)
	self.printed = self.printed or {}
	self.printed[#self.printed + 1] = message
end

assert(loadfile(ROOT .. "/TradeSkillMaster/Core/ModuleStore.lua"))()
local Store = TSM_ModuleStore

local DB_PATH = "tools/tests/test_data/sqlite_modulestore_spec.db"
os.execute('mkdir "' .. ROOT:gsub("/", "\\") .. '\\tools\\tests\\test_data" 2>nul')
os.remove(DB_PATH)
os.remove(DB_PATH .. "-wal")
os.remove(DB_PATH .. "-shm")
Store.GetDBPath = function() return DB_PATH end

local initialized, initErr = nil, nil
Store:Initialize(function(ok, err)
	initialized = ok
	initErr = err
end)
check("module store initialized", initialized, true)
check("module store active", Store:IsActive(), true)
check("module store init error empty", initErr, nil)

-- Saving and reading a packed section ----------------------------------------
local raw = {
	global = { a = 1, b = "text", flag = false },
	profile = { nested = { list = { 1, 2, 3 }, label = "p" } },
	realm = { ["TestRealm"] = { value = 7 } },
}
check("save module", Store:SaveModule("TestModule", raw), true)

local globalSection = Store:GetSection("TestModule", "global")
check("section number", globalSection.a, 1)
check("section string", globalSection.b, "text")
check("section boolean", globalSection.flag, false)
local profileSection = Store:GetSection("TestModule", "profile")
check("nested list item", profileSection.nested.list[3], 3)
check("nested label", profileSection.nested.label, "p")
check("realm section", Store:GetSection("TestModule", "realm")["TestRealm"].value, 7)

-- Restore into an empty table ------------------------------------------------
local restored = {}
check("restore count", Store:Restore(restored, "TestModule"), 3)
check("restored global", restored.global.a, 1)
check("restored profile", restored.profile.nested.list[2], 2)
check("restored realm", restored.realm["TestRealm"].value, 7)

-- Existing values always win --------------------------------------------------
local existing = { global = { a = 999 } }
check("restore missing only", Store:Restore(existing, "TestModule"), 2)
check("existing value kept", existing.global.a, 999)
check("missing section filled", existing.profile.nested.list[1], 1)

-- First run imports the Lua table into SQLite immediately --------------------
-- (Restore is called before the module clears/uses its SavedVariables table.)
local freshRaw = {
	global = { setting = "x" },
	profile = { groups = { ["Test/Group"] = "op" } },
}
check("first run restore count", Store:Restore(freshRaw, "FreshModule"), 0)
check("first run imported global", Store:GetSection("FreshModule", "global").setting, "x")
check("first run kept raw global", freshRaw.global.setting, "x")
check("first run kept raw profile", freshRaw.profile.groups["Test/Group"], "op")
check("first run imported profile", Store:GetSection("FreshModule", "profile").groups["Test/Group"], "op")

local freshRestored = {}
check("second run restore count", Store:Restore(freshRestored, "FreshModule"), 2)
check("second run restored global", freshRestored.global.setting, "x")
check("second run restored profile", freshRestored.profile.groups["Test/Group"], "op")

local freshConflict = { global = { setting = "new" } }
Store:Restore(freshConflict, "FreshModule")
check("existing rows not overwritten", Store:GetSection("FreshModule", "global").setting, "x")
check("existing raw value kept", freshConflict.global.setting, "new")
check("missing section filled on conflict", freshConflict.profile.groups["Test/Group"], "op")

-- Removing a section removes its row ------------------------------------------
raw.profile = nil
check("resave module", Store:SaveModule("TestModule", raw), true)
check("removed section gone", Store:GetSection("TestModule", "profile"), nil)
check("remaining section kept", Store:GetSection("TestModule", "global").a, 1)

-- Shared tables (aliased sub-tables) pack safely ------------------------------
local shared = { value = 42 }
raw.realm = { ["Alliance - TestRealm"] = shared, ["Horde - TestRealm"] = shared }
check("shared table save", Store:SaveModule("TestModule", raw), true)
local sharedSection = Store:GetSection("TestModule", "realm")
check("shared first key", sharedSection["Alliance - TestRealm"].value, 42)
check("shared second key", sharedSection["Horde - TestRealm"].value, 42)

-- Skip sections are excluded from a save (AuctionDB's legacy scanData) --------
local skipRaw = {
	realm = { scanData = "huge-rope" },
	profile = { marketValueTooltip = true },
}
check("skip section save", Store:SaveModule("AuctionDB", skipRaw, { realm = true }), true)
check("skipped section absent", Store:GetSection("AuctionDB", "realm"), nil)
check("other section saved", Store:GetSection("AuctionDB", "profile").marketValueTooltip, true)

-- A cyclic section is skipped without losing the rest -------------------------
raw.cyclic = {}
raw.cyclic.self = raw.cyclic
check("cyclic save succeeds", Store:SaveModule("TestModule", raw), true)
check("cyclic section skipped", Store:GetSection("TestModule", "cyclic"), nil)
check("other section still saved", Store:GetSection("TestModule", "global").a, 1)

-- Save-and-clear: mirror, then empty the module table -------------------------
local clearRaw = {
	global = { a = 1 },
	profile = { b = 2 },
}
check("save and clear", Store:SaveAndClearModule("ClearModule", clearRaw), true)
check("cleared table", next(clearRaw), nil)
check("cleared module mirrored", Store:GetSection("ClearModule", "global").a, 1)
local clearRestored = {}
check("cleared module restores", Store:Restore(clearRestored, "ClearModule"), 2)
check("restored after clear", clearRestored.profile.b, 2)

-- A section that cannot be packed keeps the whole module table ----------------
local keepRaw = { good = { x = 1 } }
keepRaw.cyclic = {}
keepRaw.cyclic.self = keepRaw.cyclic
check("save and clear with bad section", Store:SaveAndClearModule("KeepModule", keepRaw), false)
check("saved table not cleared", keepRaw.good.x, 1)
check("bad section still present", keepRaw.cyclic ~= nil, true)
check("good section mirrored", Store:GetSection("KeepModule", "good").x, 1)

-- SaveAllAndClear mirrors and empties every declared module global ------------
_G.TradeSkillMasterDB = { global = { embeddedTooltip = false }, legacy = { "x" } }
check("save all and clear", Store:SaveAllAndClear(), true)
check("core table cleared", next(_G.TradeSkillMasterDB), nil)
check("core module mirrored", Store:GetSection("Core", "legacy")[1], "x")
_G.TradeSkillMasterDB = nil

-- Restore by global name creates the global when SavedVariables is absent -----
_G.StringModuleDB = { global = { value = 5 } }
check("string restore count", Store:Restore("StringModuleDB", "StringModule"), 0)
check("string first run imported", Store:GetSection("StringModule", "global").value, 5)
_G.StringModuleDB = nil
check("string restore recreates global", Store:Restore("StringModuleDB", "StringModule"), 1)
check("string restore filled global", _G.StringModuleDB.global.value, 5)
_G.StringModuleDB = nil

-- After the one-time import flag, SavedVariables are not imported again -------
Store.svImportComplete = true
_G.FlagModuleDB = { global = { fromSV = true } }
check("flagged restore count", Store:Restore("FlagModuleDB", "FlagModule"), 0)
check("flagged module not imported", Store:GetSection("FlagModule", "global"), nil)
check("flagged raw fallback kept", _G.FlagModuleDB.global.fromSV, true)
Store.svImportComplete = nil
_G.FlagModuleDB = nil

-- From the second run, empty globals are removed so the client writes nothing -
_G.TradeSkillMasterDB = {}
Store:RemoveEmptySavedVariables()
check("empty global removable", _G.TradeSkillMasterDB, nil)
_G.TradeSkillMasterDB = { keep = true }
Store:RemoveEmptySavedVariables()
check("non-empty global kept", _G.TradeSkillMasterDB.keep, true)
_G.TradeSkillMasterDB = nil

-- Shutdown completes the import flag; first run leaves empty tables for client -
_G.TradeSkillMasterDB = {}
check("shutdown saves", Store:Shutdown(), nil)
check("shutdown flag set", Store.svImportComplete, true)
check("empty global kept for client", _G.TradeSkillMasterDB ~= nil, true)
check("empty global still empty", next(_G.TradeSkillMasterDB), nil)
check("store inactive after shutdown", Store:IsActive(), false)
check("store database closed", Store.db, nil)

os.remove(DB_PATH)
os.remove(DB_PATH .. "-wal")
os.remove(DB_PATH .. "-shm")

print(("%d passed, %d failed"):format(passed, failed))
os.exit(failed == 0 and 0 or 1)
