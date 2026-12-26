-- ------------------------------------------------------------------------------ --
--                     TradeSkillMaster_AuctionDB: SQLite storage                 --
--                                                                                --
-- Moves the large scan history out of SavedVariables and into a TSM-specific     --
-- SQLite database. wow_sqlite.dll is a hard requirement: if the bridge is not    --
-- available AuctionDB reports the error and loads no price data.                 --
--                                                                                --
-- The database is one file per realm, with a faction column on every item row:   --
--   WTF/TradeSkillMaster_335_sqlite/<Realm>.db                                   --
-- Rows are always read across both factions (the realm data is shared between    --
-- Alliance and Horde, like the rest of this TSM fork): for each item the row     --
-- with the newer lastScan wins. New scans are written under the logged-in        --
-- faction, so toggling nothing and never moving or deleting data.                --
--                                                                                --
-- The first time a faction is opened, its legacy scanData string is decoded and  --
-- imported in one transaction. After that the database is authoritative for      --
-- scan history: new scans are queued and written incrementally, and login loads  --
-- the item table from SQLite instead of parsing SavedVariables.                  --
--                                                                                --
-- There is no SavedVariables fallback: the legacy tables are read only for the   --
-- initial conversion.                                                            --
-- ------------------------------------------------------------------------------ --

local TSM = select(2, ...)
local L = LibStub("AceLocale-3.0"):GetLocale("TradeSkillMaster_AuctionDB")
local Lib = LibStub and LibStub("LibSQLite-1.0", true) or _G.LibSQLite

TSM_Storage = TSM_Storage or {}
local Storage = TSM_Storage

local DB_DIRECTORY = "WTF/TradeSkillMaster_335_sqlite/"
local FLUSH_BATCH = 1000
local FLUSH_INTERVAL = 5
local AVAILABILITY_TIMEOUT = 2

local MIGRATIONS = {
	{
		version = 1,
		up = function(db)
			db:Exec([[
				CREATE TABLE IF NOT EXISTS meta (
					key TEXT PRIMARY KEY,
					value TEXT
				);
				CREATE TABLE IF NOT EXISTS item (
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
				CREATE INDEX IF NOT EXISTS item_market_value ON item(market_value);
				CREATE INDEX IF NOT EXISTS item_lookup ON item(item_id);
			]])
		end,
	},
}

local ITEM_UPSERT = [[
	INSERT OR REPLACE INTO item
		(faction, item_id, market_value, min_buyout, quantity, last_scan, updated_day, history)
	VALUES (?, ?, ?, ?, ?, ?, ?, ?)
]]

local ITEM_SELECT = [[
	SELECT item_id, market_value, min_buyout, quantity, last_scan, history
	FROM item
]]

local function sanitizePathPart(value)
	return (tostring(value or "unknown"):gsub("[^%w_%-]", "_"))
end

local frame
local flushElapsed = 0

local function ensureFrame()
	if frame or type(CreateFrame) ~= "function" then return end
	frame = CreateFrame("Frame")
	frame:RegisterEvent("PLAYER_LOGOUT")
	frame:SetScript("OnEvent", function(_, event)
		if event == "PLAYER_LOGOUT" then
			Storage:Shutdown()
		end
	end)
	frame:SetScript("OnUpdate", function(_, elapsed)
		if not Storage.pending or not next(Storage.pending) then return end
		flushElapsed = flushElapsed + elapsed
		if flushElapsed >= FLUSH_INTERVAL then
			flushElapsed = 0
			Storage:Flush()
		end
	end)
	frame:Show()
end

function Storage:GetFaction()
	return (UnitFactionGroup and UnitFactionGroup("player")) or "Unknown"
end

function Storage:GetDBPath()
	local realm = GetRealmName and GetRealmName() or "Realm"
	return DB_DIRECTORY .. sanitizePathPart(realm) .. ".db"
end

function Storage:GetFallbackReason()
	return self.error
end

--- True once the SQLite backend has been opened for this session. Stays true
-- after Shutdown so logout does not re-encode the in-memory data into
-- SavedVariables.
function Storage:IsActive()
	return self.sqliteMode == true
end

--- Opens the database and runs migrations. callback(available, error) is
-- called once, on the client thread.
function Storage:Initialize(callback)
	if self.initialized then
		if callback then callback(self.sqliteMode, self.error) end
		return
	end
	self.initialized = true
	self.pending = {}
	self.pendingCount = 0

	if not Lib or type(Lib.Open) ~= "function" then
		self.error = "LibSQLite-1.0 is not loaded"
		if callback then callback(false, self.error) end
		return
	end

	ensureFrame()

	local function onAvailable(available, info)
		if not available then
			self.error = (info and info.reason) or "native SQLite bridge unavailable"
			if callback then callback(false, self.error) end
			return
		end

		local db, err = Lib.Open(self:GetDBPath(), {
			journalMode = "WAL",
			synchronous = "NORMAL",
			tempStore = "MEMORY",
			busyTimeout = 5000,
			cacheLimit = 32,
		})
		if not db then
			self.error = err or "could not open the database"
			if callback then callback(false, self.error) end
			return
		end

		local migrated, migrationErr = Lib.Migrate(db, MIGRATIONS)
		if not migrated then
			db:Close()
			self.error = migrationErr or "schema migration failed"
			if callback then callback(false, self.error) end
			return
		end

		self.db = db
		self.sqliteMode = true
		if callback then callback(true) end
	end

	if type(Lib.OnAvailable) == "function" then
		Lib.OnAvailable(onAvailable, { timeout = AVAILABILITY_TIMEOUT, interval = 0.25 })
	else
		onAvailable(Lib.IsAvailable and Lib.IsAvailable(), { reason = "LibSQLite has no OnAvailable" })
	end
end

function Storage:GetMeta(key)
	if not self.db then return nil end
	local rows, err = self.db:Query("SELECT value FROM meta WHERE key = ?", { key })
	if not rows then return nil end
	local row = rows[1]
	if not row or row[1] == Lib.NULL then return nil end
	return row[1]
end

function Storage:SetMeta(key, value)
	if not self.db then return nil end
	return self.db:Execute("INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)", { key, value })
end

function Storage:ImportDecodedItems(decoded, day)
	local faction = self:GetFaction()
	local count = 0
	local ok, err = self.db:Transaction(function(db)
		local stmt = assert(db:Prepare(ITEM_UPSERT))
		for itemID, data in pairs(decoded) do
			local packed, packErr = Lib.Pack(data.scans or {})
			if not packed then
				error("could not pack history for item " .. tostring(itemID) .. ": " .. tostring(packErr), 0)
			end
			local bound, bindErr = stmt:Bind({
				faction, itemID, data.marketValue, data.minBuyout, data.quantity,
				data.lastScan, day, Lib.Blob(packed),
			})
			if not bound then error(bindErr, 0) end
			local stepped, stepErr = stmt:Step()
			if stepped == nil then error(stepErr, 0) end
			local resetOk, resetErr = stmt:Reset()
			if not resetOk then error(resetErr, 0) end
			count = count + 1
		end
		stmt:Finalize()
	end)
	if not ok then return nil, err end
	return count
end

local function importMarker(faction)
	return "auctiondb_sv_imported:" .. faction
end

--- Converts the legacy SavedVariables scanData string into the SQLite database.
-- Runs at most once per faction; the marker is written in the same database.
function Storage:ConvertFromSavedVariables()
	if not self.db then return false, "database is not open" end
	local faction = self:GetFaction()
	local marker = importMarker(faction)
	if self:GetMeta(marker) then return true, 0 end

	local scanData = TSM.db and TSM.db.realm and TSM.db.realm.scanData
	if type(scanData) ~= "string" or scanData == "" then
		self:SetMeta(marker, tostring(time()))
		return true, 0
	end

	local decoded = {}
	TSM:Deserialize(scanData, decoded, true)
	local day = TSM.Data and TSM.Data.GetDay and TSM.Data:GetDay() or 0
	local count, err = self:ImportDecodedItems(decoded, day)
	if not count then
		TSM:Print("AuctionDB SQLite import failed: " .. tostring(err))
		return false, err
	end

	-- Archive the original string in SQLite before clearing the SavedVariables
	-- copy. After conversion there is no ongoing SavedVariables fallback; the
	-- database is the only live store.
	local archived = self:SetMeta("auctiondb_scan_data_backup:" .. faction, scanData)
	if not archived then
		TSM:Print("AuctionDB: could not archive scanData in SQLite; keeping SavedVariables.")
		return false, "could not archive scanData"
	end
	self:SetMeta(marker, tostring(time()))
	self:SetMeta("auctiondb_sv_import_size:" .. faction, tostring(#scanData))
	TSM.db.realm.scanData = ""
	TSM:Print(format("AuctionDB: imported %d %s item histories into SQLite; scanData archived and SavedVariables cleared.", count, faction))
	return true, count
end

--- Fills target with { marketValue, minBuyout, quantity, lastScan, scans }.
-- Data is shared across factions: both factions' rows are read and the row with
-- the newer lastScan wins for each item. Missing keys on one side are kept.
function Storage:LoadInto(target)
	if not self.db then return nil, "database is not open" end

	local ok, err = self.db:Each(
		ITEM_SELECT .. " ORDER BY item_id, COALESCE(last_scan, 0) ASC", nil,
		function(row)
			local itemID = row[1]
			if itemID == nil or itemID == Lib.NULL then return end

			local scans = {}
			local blob = row[6]
			if blob ~= nil and blob ~= Lib.NULL then
				local unpacked, unpackErr = Lib.Unpack(blob)
				if unpacked ~= nil then
					scans = unpacked
				else
					TSM:Print("AuctionDB: could not unpack history for item " ..
						tostring(itemID) .. ": " .. tostring(unpackErr))
				end
			end

			target[itemID] = {
				marketValue = row[2] ~= Lib.NULL and row[2] or nil,
				minBuyout = row[3] ~= Lib.NULL and row[3] or nil,
				quantity = row[4] ~= Lib.NULL and row[4] or nil,
				lastScan = row[5] ~= Lib.NULL and row[5] or nil,
				scans = scans,
			}
		end)
	if not ok then return nil, err end

	local count = 0
	for _ in pairs(target) do count = count + 1 end
	return true, count
end

--- Queues one item's current state for the next flush. The scans table is
-- captured by reference; it is the same table AuctionDB keeps updating.
function Storage:QueueItem(itemID, data)
	if not self.sqliteMode or not self.db or not itemID or not data then return end
	if not self.pending[itemID] then
		self.pendingCount = self.pendingCount + 1
	end
	self.pending[itemID] = {
		marketValue = data.marketValue,
		minBuyout = data.minBuyout,
		quantity = data.quantity,
		lastScan = data.lastScan,
		scans = data.scans,
	}
	if self.pendingCount >= FLUSH_BATCH then
		self:Flush()
	end
end

function Storage:Flush()
	if not self.db or not self.pending or not next(self.pending) then return true end

	local pending = self.pending
	self.pending = {}
	self.pendingCount = 0

	local faction = self:GetFaction()
	local day = TSM.Data and TSM.Data.GetDay and TSM.Data:GetDay() or 0
	local ok, err = self.db:Transaction(function(db)
		local stmt = assert(db:Prepare(ITEM_UPSERT))
		for itemID, data in pairs(pending) do
			local packed, packErr = Lib.Pack(data.scans or {})
			if not packed then
				error("could not pack history for item " .. tostring(itemID) .. ": " .. tostring(packErr), 0)
			end
			local bound, bindErr = stmt:Bind({
				faction, itemID, data.marketValue, data.minBuyout, data.quantity,
				data.lastScan, day, Lib.Blob(packed),
			})
			if not bound then error(bindErr, 0) end
			local stepped, stepErr = stmt:Step()
			if stepped == nil then error(stepErr, 0) end
			local resetOk, resetErr = stmt:Reset()
			if not resetOk then error(resetErr, 0) end
		end
		stmt:Finalize()
	end)

	if not ok then
		-- Keep the batch for the next flush; newer entries win.
		for itemID, data in pairs(pending) do
			if self.pending[itemID] == nil then
				self.pending[itemID] = data
			end
		end
		self.pendingCount = 0
		for _ in pairs(self.pending) do
			self.pendingCount = self.pendingCount + 1
		end
		TSM:Print("AuctionDB SQLite flush failed: " .. tostring(err))
		return nil, err
	end
	return true
end

function Storage:Reset()
	self.pending = {}
	self.pendingCount = 0
	if not self.db then return true end

	-- Data is shared across factions, so a reset clears every faction's rows.
	self.db:Execute("DELETE FROM item")
	self.db:Execute("DELETE FROM meta WHERE key LIKE 'auctiondb_sv_imported:%'")
	return true
end

function Storage:Shutdown()
	self:Flush()
	if self.db then
		self.db:Close()
		self.db = nil
	end
end
