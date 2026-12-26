-- SPDX-License-Identifier: LicenseRef-WTFPL-plus
-- SqliteProbe - a small end-to-end demo of LibSQLite-1.0.
--
-- On login it opens WTF/SqliteProbe/samples.db through the native bridge and
-- creates a sample table with a versioned migration.  If the DLL is absent
-- (or has not registered yet), the same rows are kept in the SavedVariables
-- table SqliteProbeDB through LibSQLite.KV; /sqliteprobe upgrade moves them
-- into SQLite once the bridge appears.
--
-- Every sample is real client data: player/zone/coordinates, a target, a
-- party member or an inventory item.  Nothing is sent anywhere; the addon
-- only writes to the local database and prints what it reads back.

local ADDON = "SqliteProbe"
local PREFIX = "|cff33ff99SqliteProbe|r: "
local DB_PATH = "WTF/SqliteProbe/samples.db"

local Lib = (LibStub and LibStub:GetLibrary("LibSQLite-1.0", true)) or _G.LibSQLite
if not Lib then
	-- The library is listed before this file in the TOC.  Reaching this
	-- means the installation is incomplete (usually the Libs folder was not
	-- copied, or the addon is running from the source folder instead of the
	-- assembled dist folder).  Register the command anyway, so the client
	-- does not answer with its generic "unknown command" and so the user
	-- sees what is actually wrong.
	SLASH_SQLITEPROBE1 = "/sqliteprobe"
	SLASH_SQLITEPROBE2 = "/sp"
	SlashCmdList["SQLITEPROBE"] = function()
		DEFAULT_CHAT_FRAME:AddMessage(PREFIX ..
			"LibSQLite-1.0 is missing from Libs\\LibSQLite-1.0. " ..
			"Copy the assembled sqlite/dist/SqliteProbe folder (the one with " ..
			"the Libs folder inside), not sqlite/test_addon/SqliteProbe.")
	end
	DEFAULT_CHAT_FRAME:AddMessage(PREFIX ..
		"LibSQLite-1.0 is missing; type /sqliteprobe for the fix.")
	return
end

-- Register the command before any other top-level work.  If a later line
-- errors (a missing API on a custom client, a bad frame parent, a bad
-- library load), the command still exists and can say what happened
-- instead of the client answering with its generic "unknown command".
local CommandHandler = nil
local LoadStage = "command registered"
SLASH_SQLITEPROBE1 = "/sqliteprobe"
SLASH_SQLITEPROBE2 = "/sp"
SlashCmdList["SQLITEPROBE"] = function(message)
	if CommandHandler then
		CommandHandler(message)
	else
		DEFAULT_CHAT_FRAME:AddMessage(PREFIX ..
			"did not finish loading at stage '" .. tostring(LoadStage) ..
			"'. Run /console scriptErrors 1, then /reload, and check the " ..
			"chat for the error.")
	end
end

-- The only top-level API calls in the rest of the file are the seed and the
-- frame; everything else is definitions.  Catch these explicitly so a
-- client with scriptErrors off still reports the reason in chat.
LoadStage = "random seed"
-- 3.3.5's Lua does not expose math.randomseed (it is nil), so guard it.
-- math.random itself is present; an unseeded sequence is fine for sampling.
if type(math.randomseed) == "function" then
	local seedOk, seedErr = pcall(function()
		math.randomseed(math.floor(GetTime() * 1000))
	end)
	if not seedOk then
		DEFAULT_CHAT_FRAME:AddMessage(PREFIX ..
			"load: randomseed failed: " .. tostring(seedErr))
	end
end

LoadStage = "creating frame"
local frame
local frameOk, frameErr = pcall(function()
	frame = CreateFrame("Frame", nil, UIParent)
end)
if not frameOk then
	DEFAULT_CHAT_FRAME:AddMessage(PREFIX ..
		"load: CreateFrame failed: " .. tostring(frameErr))
	return
end
LoadStage = "frame ready"
local Store = nil
local initialized = false
local auto = { enabled = false, interval = 10, elapsed = 0, verbose = true }

---------------------------------------------------------------------------
-- Output
---------------------------------------------------------------------------

local function Print(message, ...)
	if select("#", ...) > 0 then
		message = string.format(message, ...)
	end
	DEFAULT_CHAT_FRAME:AddMessage(PREFIX .. tostring(message))
end

local function Color(value)
	if value == nil then return "n/a" end
	return tostring(value)
end

-- WoW 3.3.5 removes the os library.  Its own date() global is the
-- equivalent; keep an os.date fallback for desktop hosts.
local function Clock(timestamp)
	local seconds = tonumber(timestamp)
	if not seconds then
		seconds = type(time) == "function" and time() or 0
	end
	if type(date) == "function" then
		return date("%H:%M:%S", seconds)
	end
	if type(os) == "table" and os.date then
		return os.date("%H:%M:%S", seconds)
	end
	return tostring(seconds)
end

---------------------------------------------------------------------------
-- Collecting real world data
---------------------------------------------------------------------------

LoadStage = "sample functions"

local function PlayerSample()
	local name = UnitName("player")
	local x, y = GetPlayerMapPosition("player")
	local guild = GetGuildInfo("player")
	return {
		taken_at = time(),
		kind = "player",
		zone = GetZoneText(),
		subzone = GetSubZoneText(),
		player = name,
		level = UnitLevel("player"),
		x = x,
		y = y,
		unit = name,
		unit_guid = UnitGUID("player"),
		value = GetMoney(),
		note = string.format("guild=%s class=%s", tostring(guild), tostring(select(2, UnitClass("player")))),
	}
end

local function UnitSample(kind, unit)
	if not UnitExists(unit) then return nil end
	local name = UnitName(unit)
	if not name then return nil end
	local health = UnitHealth(unit) or 0
	local maxHealth = UnitHealthMax(unit) or 0
	local percent = maxHealth > 0 and (health / maxHealth * 100) or 0
	local classToken = select(2, UnitClass(unit))
	local x, y = GetPlayerMapPosition("player")
	return {
		taken_at = time(),
		kind = kind,
		zone = GetZoneText(),
		subzone = GetSubZoneText(),
		player = UnitName("player"),
		level = UnitLevel("player"),
		x = x,
		y = y,
		unit = name,
		unit_guid = UnitGUID(unit),
		value = percent,
		note = string.format("%s %s %d/%d hp", unit, tostring(classToken), health, maxHealth),
	}
end

local function PartySample()
	local raidCount = GetNumRaidMembers and GetNumRaidMembers() or 0
	if raidCount > 0 then
		return UnitSample("raid", "raid" .. math.random(raidCount))
	end
	local partyCount = GetNumPartyMembers and GetNumPartyMembers() or 0
	if partyCount > 0 then
		return UnitSample("party", "party" .. math.random(partyCount))
	end
	return nil
end

local function InventorySample()
	for _ = 1, 12 do
		local bag = math.random(0, 4)
		local slots = GetContainerNumSlots(bag) or 0
		if slots > 0 then
			local slot = math.random(1, slots)
			local link = GetContainerItemLink(bag, slot)
			if link then
				local itemId = tonumber(link:match("item:(%d+)"))
				local itemName = GetItemInfo(link)
				local count = select(2, GetContainerItemInfo(bag, slot)) or 1
				return {
					taken_at = time(),
					kind = "item",
					zone = GetZoneText(),
					subzone = GetSubZoneText(),
					player = UnitName("player"),
					level = UnitLevel("player"),
					x = 0,
					y = 0,
					unit = itemName or tostring(itemId),
					unit_guid = itemId and tostring(itemId) or nil,
					value = count,
					note = link,
				}
			end
		end
	end
	return nil
end

local function WorldSample()
	local x, y = GetPlayerMapPosition("player")
	local distance = math.sqrt((x - 0.5) ^ 2 + (y - 0.5) ^ 2)
	return {
		taken_at = time(),
		kind = "world",
		zone = GetZoneText(),
		subzone = GetSubZoneText(),
		player = UnitName("player"),
		level = UnitLevel("player"),
		x = x,
		y = y,
		unit = nil,
		unit_guid = nil,
		value = distance,
		note = string.format("map distance %.4f", distance),
	}
end

local function CollectSample()
	local roll = math.random(100)
	local sample
	if roll <= 35 then
		sample = PlayerSample()
	elseif roll <= 60 then
		sample = UnitSample("target", "target") or UnitSample("mouseover", "mouseover")
	elseif roll <= 75 then
		sample = PartySample()
	elseif roll <= 90 then
		sample = InventorySample()
	else
		sample = WorldSample()
	end
	return sample or PlayerSample()
end

---------------------------------------------------------------------------
-- Storage backends
---------------------------------------------------------------------------

LoadStage = "storage helpers"

local MIGRATIONS = {
	{
		version = 1,
		up = function(db)
			db:Exec([[
				CREATE TABLE IF NOT EXISTS sample (
					id INTEGER PRIMARY KEY AUTOINCREMENT,
					taken_at REAL NOT NULL,
					kind TEXT NOT NULL,
					zone TEXT,
					subzone TEXT,
					player TEXT,
					level INTEGER,
					x REAL,
					y REAL,
					unit TEXT,
					unit_guid TEXT,
					value REAL,
					note TEXT
				)
			]])
			db:Exec("CREATE INDEX IF NOT EXISTS sample_kind ON sample(kind)")
		end,
	},
}

local INSERT_SQL = [[
	INSERT INTO sample
		(taken_at, kind, zone, subzone, player, level, x, y,
		 unit, unit_guid, value, note)
	VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
]]

local SqliteStore = {}
SqliteStore.__index = SqliteStore

function SqliteStore:Insert(sample)
	local ok, err = self.db:Execute(INSERT_SQL, {
		sample.taken_at, sample.kind, sample.zone, sample.subzone,
		sample.player, sample.level, sample.x, sample.y,
		sample.unit, sample.unit_guid, sample.value, sample.note,
	})
	return ok, err
end

function SqliteStore:Stats()
	local rows, err = self.db:Query(
		"SELECT COUNT(*), MIN(value), MAX(value), AVG(value) FROM sample")
	if not rows then return nil, err end
	local row = rows[1] or {}
	return {
		count = tonumber(row[1]) or 0,
		min = tonumber(row[2]),
		max = tonumber(row[3]),
		avg = tonumber(row[4]),
	}
end

function SqliteStore:Latest(limit)
	limit = math.max(1, math.min(25, tonumber(limit) or 5))
	local rows, err = self.db:QueryNamed(
		"SELECT id, taken_at, kind, zone, unit, value, note FROM sample " ..
		"ORDER BY id DESC LIMIT ?", { limit })
	if not rows then return nil, err end
	return rows
end

function SqliteStore:Clear()
	local ok, err = self.db:Execute("DELETE FROM sample")
	return ok, err
end

function SqliteStore:Flush()
	return true
end

function SqliteStore:Close()
	if self.db then self.db:Close() end
end

function SqliteStore:Mode()
	return "sqlite"
end

local FallbackStore = {}
FallbackStore.__index = FallbackStore

function FallbackStore:New(kv)
	local self = setmetatable({
		kv = kv,
		seq = 0,
	}, FallbackStore)
	-- Continue after the highest existing sample key.
	for _, key in ipairs(kv:Keys("s:")) do
		local value = tonumber(key:sub(3))
		if value and value > self.seq then self.seq = value end
	end
	return self
end

function FallbackStore:Insert(sample)
	self.seq = self.seq + 1
	local key = string.format("s:%012d", self.seq)
	return self.kv:Set(key, sample)
end

function FallbackStore:Stats()
	local iterator, iterateErr = self.kv:Iterate("s:")
	if not iterator then return nil, iterateErr end
	local count, sum, min, max = 0, 0, nil, nil
	for key, sample in iterator do
		if type(sample) == "table" then
			local value = tonumber(sample.value)
			if value then
				count = count + 1
				sum = sum + value
				if not min or value < min then min = value end
				if not max or value > max then max = value end
			end
		end
	end
	return {
		count = count,
		min = min,
		max = max,
		avg = count > 0 and sum / count or nil,
	}
end

function FallbackStore:Latest(limit)
	limit = math.max(1, math.min(25, tonumber(limit) or 5))
	local keys, keysErr = self.kv:Keys("s:")
	if not keys then return nil, keysErr end
	local rows = {}
	for i = #keys, math.max(1, #keys - limit + 1), -1 do
		local sample = self.kv:Get(keys[i])
		if type(sample) == "table" then
			sample.id = keys[i]
			rows[#rows + 1] = sample
		end
	end
	return rows
end

function FallbackStore:Clear()
	self.seq = 0
	return self.kv:Clear("s:")
end

function FallbackStore:Flush()
	return self.kv:Flush()
end

function FallbackStore:Close()
	self.kv:Close()
end

function FallbackStore:Mode()
	return "savedvariables"
end

---------------------------------------------------------------------------
-- Wiring
---------------------------------------------------------------------------

LoadStage = "wiring"

local function OpenSqlite()
	local db, err = Lib.Open(DB_PATH, {
		journalMode = "WAL",
		synchronous = "NORMAL",
		tempStore = "MEMORY",
		busyTimeout = 5000,
		cacheLimit = 32,
	})
	if not db then return nil, err end

	local migrated, migrationErr = Lib.Migrate(db, MIGRATIONS)
	if not migrated then
		db:Close()
		return nil, migrationErr
	end
	return SqliteStore, db
end

local function UseSqlite()
	local storeClass, dbOrErr = OpenSqlite()
	if not storeClass then return nil, dbOrErr end
	Store = setmetatable({ db = dbOrErr }, SqliteStore)
	return true
end

local function UseFallback(reason)
	local kv, err = Lib.KV.New("SqliteProbeSamples", {
		mode = "savedvariables",
		savedVariable = "SqliteProbeDB",
	})
	if not kv then return nil, err end
	Store = FallbackStore:New(kv)
	if reason then
		Print("native bridge unavailable (%s); using SavedVariables fallback", tostring(reason))
	else
		Print("using SavedVariables fallback")
	end
	return true
end

local function InitializeStorage()
	if initialized then return end
	initialized = true

	Lib.OnAvailable(function(available, info)
		if available then
			local ok, err = UseSqlite()
			if ok then
				Print("storage: SQLite %s (ABI %s), %s",
					Color(info and info.version), Color(info and info.abi), DB_PATH)
			else
				Print("SQLite open failed: %s", tostring(err))
				UseFallback(err)
			end
		else
			UseFallback(info and info.reason)
		end
	end, { timeout = 15 })
end

-- Move sample rows that a previous session left in the SavedVariables table
-- into the SQLite store.  This is the cross-session companion to
-- UpgradeToSqlite (which handles the bridge appearing in the same session).
local function MigrateSavedVariableSamples()
	if type(SqliteProbeDB) ~= "table" then return 0 end
	local migrated = 0
	for key, sample in pairs(SqliteProbeDB) do
		if type(key) == "string" and key:sub(1, 2) == "s:" and
			type(sample) == "table" then
			local ok, err = Store:Insert(sample)
			if not ok then return nil, err end
			SqliteProbeDB[key] = nil
			migrated = migrated + 1
		end
	end
	return migrated
end

local function UpgradeToSqlite()
	if Store and Store:Mode() == "sqlite" then
		return true, 0, "already using SQLite"
	end
	if not Lib.Probe(true) then
		return nil, nil, "the native bridge is not available"
	end
	local oldStore = Store
	local ok, err = UseSqlite()
	if not ok then return nil, nil, err end

	local migrated = 0
	if oldStore and oldStore:Mode() == "savedvariables" and oldStore.kv then
		local iterator, iterateErr = oldStore.kv:Iterate("s:")
		if not iterator then return nil, nil, iterateErr end
		for _, sample in iterator do
			if type(sample) == "table" then
				local inserted, insertErr = Store:Insert(sample)
				if not inserted then
					return nil, nil, insertErr
				end
				migrated = migrated + 1
			end
		end
		oldStore:Clear()
	end
	if oldStore then oldStore:Close() end
	return true, migrated
end

---------------------------------------------------------------------------
-- Commands
---------------------------------------------------------------------------

LoadStage = "commands"

local function DescribeSample(sample)
	local where = sample.zone or "?"
	if sample.subzone and sample.subzone ~= "" then
		where = where .. "/" .. sample.subzone
	end
	return string.format("%s %s %s=%s value=%s (%s)",
		Clock(sample.taken_at),
		tostring(sample.kind),
		tostring(sample.unit or sample.player or "?"),
		where,
		Color(sample.value),
		tostring(sample.note or ""))
end

local function TakeSamples(count)
	if not Store then
		Print("storage is still starting; try again in a moment")
		return
	end
	count = math.max(1, math.min(50, tonumber(count) or 1))
	for _ = 1, count do
		local sample = CollectSample()
		local ok, err = Store:Insert(sample)
		if not ok then
			Print("insert failed: %s", tostring(err))
			return
		end
		Print("%s", DescribeSample(sample))
	end
end

local function PrintStats()
	if not Store then
		Print("storage is not ready")
		return
	end
	local stats, err = Store:Stats()
	if not stats then
		Print("stats failed: %s", tostring(err))
		return
	end
	Print("mode=%s rows=%d min=%s max=%s avg=%s",
		Store:Mode(), stats.count, Color(stats.min), Color(stats.max),
		stats.avg and string.format("%.3f", stats.avg) or "n/a")
end

local function PrintLatest(count)
	if not Store then
		Print("storage is not ready")
		return
	end
	local rows, err = Store:Latest(count)
	if not rows then
		Print("read failed: %s", tostring(err))
		return
	end
	if #rows == 0 then
		Print("no samples yet")
		return
	end
	for _, row in ipairs(rows) do
		Print("%s", DescribeSample(row))
	end
end

local function PrintMode()
	local available, info = Lib.Probe(false)
	Print("store=%s bridge=%s sqlite=%s abi=%s",
		Store and Store:Mode() or "none",
		available and "yes" or "no",
		Color(info and info.version),
		Color(info and info.abi))
	if not available and info and info.reason then
		Print("reason: %s", tostring(info.reason))
	end
	if Store and Store:Mode() == "savedvariables" and Store.kv and Store.kv.GetFallbackReason then
		local reason = Store.kv:GetFallbackReason()
		if reason then Print("fallback reason: %s", tostring(reason)) end
	end
end

local function SelfTest()
	local available, info = Lib.Probe(true)
	if not available then
		Print("self-test: bridge unavailable (%s)", tostring(info and info.reason))
		return
	end
	local db, err = Lib.Open(":memory:")
	if not db then
		Print("self-test: open failed: %s", tostring(err))
		return
	end
	local ok = db:Exec("CREATE TABLE t (x INTEGER); INSERT INTO t VALUES (7)")
	local rows = ok and db:Query("SELECT x FROM t")
	db:Close()
	if rows and rows[1] and rows[1][1] == 7 then
		Print("self-test: OK (SQLite %s, ABI %s)", tostring(info.version), tostring(info.abi))
	else
		Print("self-test: FAILED")
	end
end

local function PrintHelp()
	Print("commands:")
	Print("  /sqliteprobe sample [n]   collect n random world samples (default 1)")
	Print("  /sqliteprobe auto on|off|N  auto-sample every N seconds")
	Print("  /sqliteprobe stats        row count and value range")
	Print("  /sqliteprobe latest [n]   read the newest rows back")
	Print("  /sqliteprobe mode         backend, SQLite version and ABI")
	Print("  /sqliteprobe upgrade      move SavedVariables rows into SQLite")
	Print("  /sqliteprobe clear confirm  delete every sample")
	Print("  /sqliteprobe selftest     memory-database round trip")
end

LoadStage = "handler definition"
local function HandleCommand(message)
	local command, rest = tostring(message or ""):match("^(%S*)%s*(.*)$")
	command = (command or ""):lower()

	if command == "" or command == "help" then
		PrintHelp()
	elseif command == "sample" then
		TakeSamples(tonumber(rest))
	elseif command == "auto" then
		local sub, value = rest:lower():match("^(%S*)%s*(%S*)$")
		sub = sub or ""
		if sub == "off" then
			auto.enabled = false
			Print("auto-sampling off")
		elseif sub == "" or sub == "status" then
			Print("auto-sampling %s, every %d seconds",
				auto.enabled and "on" or "off", auto.interval)
		elseif sub == "on" or tonumber(sub) then
			local interval = tonumber(value) or tonumber(sub) or auto.interval
			if interval < 1 then interval = 1 end
			auto.interval = interval
			auto.elapsed = 0
			auto.enabled = true
			Print("auto-sampling on, every %d seconds", auto.interval)
		else
			Print("usage: /sqliteprobe auto on|off|N")
		end
	elseif command == "stats" then
		PrintStats()
	elseif command == "latest" then
		PrintLatest(tonumber(rest) or 5)
	elseif command == "mode" then
		PrintMode()
	elseif command == "upgrade" then
		if Store and Store:Mode() == "sqlite" then
			local migrated, err = MigrateSavedVariableSamples()
			if not migrated then
				Print("upgrade failed: %s", tostring(err))
			elseif migrated > 0 then
				Print("migrated %d SavedVariables row(s) into SQLite", migrated)
			else
				Print("already using SQLite (%s); no SavedVariables rows to migrate", DB_PATH)
			end
		else
			local ok, migrated, err = UpgradeToSqlite()
			if ok then
				Print("upgraded %d row(s) into SQLite", migrated or 0)
			else
				Print("upgrade failed: %s", tostring(err))
			end
		end
	elseif command == "clear" then
		if rest:lower() ~= "confirm" then
			Print("this deletes every sample; run /sqliteprobe clear confirm")
		elseif Store then
			local ok, err = Store:Clear()
			if ok then Print("all samples deleted") else Print("clear failed: %s", tostring(err)) end
		end
	elseif command == "selftest" then
		SelfTest()
	else
		Print("unknown command '%s'; /sqliteprobe help", command)
	end
end

-- From here on /sqliteprobe is fully live.  If the file stopped before this
-- assignment, the early dispatcher prints the "did not finish loading"
-- message instead.
CommandHandler = HandleCommand
LoadStage = "events"

---------------------------------------------------------------------------
-- Events and auto-sampling
---------------------------------------------------------------------------

-- A fresh frame is hidden; OnUpdate only fires on a shown frame.
frame:Show()
frame:RegisterEvent("ADDON_LOADED")
frame:RegisterEvent("PLAYER_LOGOUT")
frame:SetScript("OnEvent", function(_, event, arg1)
	if event == "ADDON_LOADED" and arg1 == ADDON then
		SqliteProbeDB = SqliteProbeDB or {}
		InitializeStorage()
		Print("loaded. /sqliteprobe help for commands.")
	elseif event == "PLAYER_LOGOUT" then
		if Store then
			Store:Flush()
			Store:Close()
			Store = nil
		end
	end
end)

frame:SetScript("OnUpdate", function(_, elapsed)
	if not auto.enabled or not Store then return end
	auto.elapsed = auto.elapsed + elapsed
	if auto.elapsed < auto.interval then return end
	auto.elapsed = 0
	local sample = CollectSample()
	local ok, err = Store:Insert(sample)
	if not ok then
		Print("auto-sample failed: %s", tostring(err))
		return
	end
	if auto.verbose then
		Print("%s", DescribeSample(sample))
	end
end)

LoadStage = "ready"
