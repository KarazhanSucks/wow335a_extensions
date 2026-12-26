-- ------------------------------------------------------------------------------ --
--                              TradeSkillMaster: SQLite                          --
--                       generic TSM module data mirror                           --
--                                                                                --
-- Keeps a complete packed copy of every TSM module's legacy save tables in       --
-- SQLite. This is the migration layer for data that has not been given a typed   --
-- schema yet:                                                                    --
--                                                                                --
--   * at logout, every top-level section of every module's raw *DB global is     --
--     packed and written to WTF/TradeSkillMaster_335_sqlite/tsm_modules.db;      --
--   * before a module calls AceDB:New, Restore() fills in any section that is    --
--     missing from the raw table (for example after a lost or empty .lua file);  --
--     existing values always win;                                                --
--   * after a fully successful save the raw table is cleared, so the client no   --
--     longer serializes it. On the next login the sections are restored.         --
--                                                                                --
-- Typed tables (AuctionDB history today; Accounting and ItemTracker next) are    --
-- the incremental, queryable path. This mirror is the catch-all for the rest.    --
-- ------------------------------------------------------------------------------ --

local Lib = LibStub and LibStub("LibSQLite-1.0", true) or _G.LibSQLite

TSM_ModuleStore = TSM_ModuleStore or {}
local Store = TSM_ModuleStore

local DB_PATH = "WTF/TradeSkillMaster_335_sqlite/tsm_modules.db"
local AVAILABILITY_TIMEOUT = 2

-- TSM module names and the raw database global each one uses. The AppData
-- database is core-owned but kept under its own name for clarity.
local MODULES = {
	{ name = "AppData", global = "TradeSkillMasterAppDB" },
	{ name = "Core", global = "TradeSkillMasterDB" },
	{ name = "Accounting", global = "TradeSkillMaster_AccountingDB" },
	{ name = "AuctionDB", global = "TradeSkillMaster_AuctionDBDB" },
	{ name = "Auctioning", global = "TradeSkillMaster_AuctioningDB" },
	{ name = "Crafting", global = "TradeSkillMaster_CraftingDB" },
	{ name = "Destroying", global = "TradeSkillMaster_DestroyingDB" },
	{ name = "ItemTracker", global = "TradeSkillMaster_ItemTrackerDB" },
	{ name = "Mailing", global = "TradeSkillMaster_MailingDB" },
	{ name = "Shopping", global = "TradeSkillMaster_ShoppingDB" },
	{ name = "Warehousing", global = "TradeSkillMaster_WarehousingDB" },
}

local MIGRATIONS = {
	{
		version = 1,
		up = function(db)
			db:Exec([[
				CREATE TABLE IF NOT EXISTS module_section (
					module TEXT NOT NULL,
					section TEXT NOT NULL,
					data BLOB NOT NULL,
					updated_at INTEGER NOT NULL,
					PRIMARY KEY (module, section)
				);
				CREATE TABLE IF NOT EXISTS module_meta (
					key TEXT PRIMARY KEY,
					value TEXT
				);
			]])
		end,
	},
}

local loaderFrame
local saverFrame

local function ensureFrames()
	if loaderFrame or type(CreateFrame) ~= "function" then return end

	-- Register the real logout handler on PLAYER_LOGIN so it runs after the
	-- modules' AceDB handlers (registered during ADDON_LOADED). AuctionDB's
	-- Serialize therefore has already produced the current scanData.
	loaderFrame = CreateFrame("Frame")
	loaderFrame:RegisterEvent("PLAYER_LOGIN")
	loaderFrame:SetScript("OnEvent", function(self)
		self:UnregisterEvent("PLAYER_LOGIN")
		saverFrame = CreateFrame("Frame")
		saverFrame:RegisterEvent("PLAYER_LOGOUT")
		saverFrame:SetScript("OnEvent", function()
			Store:Shutdown()
		end)
	end)
end

function Store:GetDBPath()
	return DB_PATH
end

function Store:GetFallbackReason()
	return self.error
end

function Store:IsActive()
	return self.active == true
end

function Store:Initialize(callback)
	if self.initialized then
		if callback then callback(self.active, self.error) end
		return
	end
	self.initialized = true

	if not Lib or type(Lib.Open) ~= "function" then
		self.error = "LibSQLite-1.0 is not loaded"
		if callback then callback(false, self.error) end
		return
	end

	ensureFrames()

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
			cacheLimit = 16,
		})
		if not db then
			self.error = err or "could not open the module database"
			if callback then callback(false, self.error) end
			return
		end

		local migrated, migrationErr = Lib.Migrate(db, MIGRATIONS)
		if not migrated then
			db:Close()
			self.error = migrationErr or "module schema migration failed"
			if callback then callback(false, self.error) end
			return
		end

		self.db = db
		-- Once set, the Lua SavedVariables are no longer imported. They are
		-- still read as a recovery source if a prior save failed (the values
		-- win until the next successful SQLite save).
		self.svImportComplete = self:GetMeta("sv_import_complete") ~= nil
		self.active = true
		if self.restoreChecked and not self.restoreReady then
			self:Log("SQLite bridge registered after login; /reload to restore module data.")
		end
		if callback then callback(true) end
	end

	if type(Lib.OnAvailable) == "function" then
		Lib.OnAvailable(onAvailable, { timeout = AVAILABILITY_TIMEOUT, interval = 0.25 })
	else
		onAvailable(Lib.IsAvailable and Lib.IsAvailable(), { reason = "LibSQLite has no OnAvailable" })
	end
end

function Store:Log(message)
	if TSM and TSM.Print then
		TSM:Print("Module store: " .. tostring(message))
	else
		print("TSM module store: " .. tostring(message))
	end
end

function Store:GetMeta(key)
	if not self.db then return nil end
	local rows, err = self.db:Query("SELECT value FROM module_meta WHERE key = ?", { key })
	if not rows or not rows[1] or rows[1][1] == Lib.NULL then return nil end
	return rows[1][1]
end

function Store:SetMeta(key, value)
	if not self.db then return nil end
	return self.db:Execute(
		"INSERT OR REPLACE INTO module_meta (key, value) VALUES (?, ?)", { key, value })
end

--- Prints the module database row counts. Exposed through /tsm storestatus.
function Store:PrintStatus()
	self:Log("database: " .. tostring(self:GetDBPath()) ..
		(self.active and " (active)" or " (inactive)"))
	if not self.db then
		self:Log("  not open: " .. tostring(self.error or "not initialized"))
		return
	end
	self:Log("  restore state: " .. (self.restoreReady and "ready" or "not ready (reload once)"))
	self:Log("  SavedVariables import: " ..
		(self.svImportComplete and "complete (SQLite only)" or "pending first run"))

	local rows, err = self.db:Query(
		"SELECT module, COUNT(*), SUM(LENGTH(data)) FROM module_section GROUP BY module ORDER BY module")
	if not rows then
		self:Log("  could not read sections: " .. tostring(err))
	elseif #rows == 0 then
		self:Log("  no module sections stored")
	else
		for _, row in ipairs(rows) do
			self:Log(string.format("  %s: %d section(s), %d bytes",
				tostring(row[1]), tonumber(row[2]) or 0, tonumber(row[3]) or 0))
		end
	end
end

--- Packs one top-level section and writes it for moduleName.
-- Returns true or nil, error. A section that cannot be packed is skipped; the
-- old table copy is untouched, so nothing is lost.
function Store:SaveSection(moduleName, section, value, updatedAt)
	if not self.db then return nil, "database is not open" end
	local packed, packErr = Lib.Pack(value)
	if not packed then
		return nil, "could not pack " .. tostring(section) .. ": " .. tostring(packErr)
	end
	local ok, err = self.db:Execute(
		"INSERT OR REPLACE INTO module_section (module, section, data, updated_at) VALUES (?, ?, ?, ?)",
		{ moduleName, section, Lib.Blob(packed), updatedAt or (time and time() or 0) }
	)
	if not ok then return nil, err end
	return true
end

--- Mirrors every top-level section of rawDB for moduleName. The write replaces
-- the module's previous rows in one transaction, so removed sections disappear.
-- skipSections optionally excludes named sections (used for AuctionDB's huge
-- legacy scanData during the first-run import; the typed database owns it).
function Store:SaveModule(moduleName, rawDB, skipSections)
	if not self.db or not moduleName or type(rawDB) ~= "table" or not next(rawDB) then
		return false
	end

	local updatedAt = time and time() or 0
	local skipped = {}
	local ok, err = self.db:Transaction(function(db)
		db:Execute("DELETE FROM module_section WHERE module = ?", { moduleName })
		for section, value in pairs(rawDB) do
			if type(section) == "string" and type(value) ~= "function" and type(value) ~= "userdata"
				and not (skipSections and skipSections[section]) then
				local packed, packErr = Lib.Pack(value)
				if packed then
					local bound, bindErr = db:Execute(
						"INSERT OR REPLACE INTO module_section (module, section, data, updated_at) VALUES (?, ?, ?, ?)",
						{ moduleName, section, Lib.Blob(packed), updatedAt }
					)
					if not bound then error(bindErr, 0) end
				else
					skipped[#skipped + 1] = section .. " (" .. tostring(packErr) .. ")"
				end
			end
		end
		db:Execute("INSERT OR REPLACE INTO module_meta (key, value) VALUES (?, ?)",
			{ moduleName .. ".updated_at", tostring(updatedAt) })
	end)
	if not ok then
		self:Log("could not mirror " .. moduleName .. ": " .. tostring(err))
		return nil, err
	end
	if #skipped > 0 then
		self:Log("skipped unpackable sections in " .. moduleName .. ": " .. table.concat(skipped, ", "))
	end
	return true, #skipped
end

--- Mirrors a module and, only when every section was packed and committed,
-- clears the raw table so the client no longer serializes it. On a packing or
-- save failure the raw table is left intact.
function Store:SaveAndClearModule(moduleName, rawDB)
	local ok, skippedOrErr = self:SaveModule(moduleName, rawDB)
	if not ok then return nil, skippedOrErr end
	if (skippedOrErr or 0) > 0 then
		self:Log("kept " .. moduleName .. " in its legacy table because " ..
			skippedOrErr .. " section(s) could not be mirrored")
		return false, "unpackable sections"
	end

	for key in pairs(rawDB) do
		rawDB[key] = nil
	end
	return true, 0
end

--- Mirrors every TSM module that currently holds data and then clears it.
-- Modules that cannot be fully mirrored keep their legacy table.
function Store:SaveAllAndClear()
	if not self.db then return false end
	if not self.restoreReady then
		-- The bridge was not ready when the first module restored, so the raw
		-- tables may be defaults/empty. Saving or clearing them now could
		-- overwrite good rows with empty data. Keep the tables and let the user
		-- reload once the bridge is published.
		self:Log("SQLite bridge was not ready at login; keeping legacy tables " ..
			"(run /reload to switch this session to SQLite).")
		return false
	end
	local allOk = true
	for _, module in ipairs(MODULES) do
		local rawDB = rawget(_G, module.global)
		if type(rawDB) == "table" and next(rawDB) then
			local ok = self:SaveAndClearModule(module.name, rawDB)
			if not ok then allOk = false end
		end
	end
	return true, allOk
end

--- Mirrors every TSM module without clearing (manual/backup use).
function Store:SaveAll()
	if not self.db then return false end
	for _, module in ipairs(MODULES) do
		local rawDB = rawget(_G, module.global)
		if type(rawDB) == "table" and next(rawDB) then
			self:SaveModule(module.name, rawDB)
		end
	end
	return true
end

--- Restores sections that are absent from rawDB. Existing values are never
-- overwritten. On the first run for a module (no rows in SQLite yet) the
-- current Lua SavedVariables table is imported immediately, without clearing
-- it, so a clean SavedVariables setup is persisted before logout.
-- Returns the number of restored sections. Pass the raw table or its global
-- name; a name lets the store create the global when the client did not load a
-- SavedVariables file (after the first run, TSM nils these globals at logout).
function Store:Restore(rawDB, moduleName)
	-- Modules may initialize before the core when load order differs; opening
	-- the database here makes the first-run import independent of that order.
	if not self.initialized then
		self:Initialize()
	end
	if not self.restoreChecked then
		self.restoreChecked = true
		self.restoreReady = self.db ~= nil
	end

	local globalName
	if type(rawDB) == "string" then
		globalName = rawDB
		rawDB = rawget(_G, globalName)
		if type(rawDB) ~= "table" then
			rawDB = {}
			rawset(_G, globalName, rawDB)
		end
	end
	if not self.db or type(rawDB) ~= "table" or not moduleName then return 0 end

	-- First-run import from the Lua SavedVariables. Only when this module has
	-- no rows yet and the one-time import has not completed, so later logins
	-- never overwrite the database from a stale or partially restored table.
	if next(rawDB) and not self.svImportComplete then
		local present, presentErr = self.db:Query(
			"SELECT 1 FROM module_section WHERE module = ? LIMIT 1", { moduleName })
		if not present then
			self:Log("could not check " .. moduleName .. ": " .. tostring(presentErr))
		elseif #present == 0 then
			-- AuctionDB's realm table still contains the legacy scanData string
			-- here; the typed realm database imports it separately, so do not
			-- duplicate it in the module store. The logout save picks up the
			-- cleared section after conversion.
			local skipSections = moduleName == "AuctionDB" and { realm = true } or nil
			local saved, saveErr = self:SaveModule(moduleName, rawDB, skipSections)
			if saved then
				self:Log("imported " .. moduleName .. " from SavedVariables")
			else
				self:Log("could not import " .. moduleName .. ": " .. tostring(saveErr))
			end
		end
	end

	local rows, err = self.db:Query(
		"SELECT section, data FROM module_section WHERE module = ?", { moduleName })
	if not rows then
		self:Log("could not read sections for " .. moduleName .. ": " .. tostring(err))
		return 0
	end

	local restored = 0
	for _, row in ipairs(rows) do
		local section, blob = row[1], row[2]
		if section ~= nil and section ~= Lib.NULL and blob ~= nil and blob ~= Lib.NULL
			and rawDB[section] == nil then
			local value, unpackErr = Lib.Unpack(blob)
			if value ~= nil then
				rawDB[section] = value
				restored = restored + 1
			else
				self:Log("could not unpack " .. moduleName .. "." .. tostring(section) .. ": " .. tostring(unpackErr))
			end
		end
	end
	return restored
end

function Store:GetSection(moduleName, section)
	if not self.db then return nil end
	local rows, err = self.db:Query(
		"SELECT data FROM module_section WHERE module = ? AND section = ?", { moduleName, section })
	if not rows or not rows[1] or rows[1][1] == Lib.NULL then return nil end
	return Lib.Unpack(rows[1][1])
end

--- Logs any module whose SavedVariables table is still non-empty after the
-- logout save. Those tables are kept for the next login because their SQLite
-- save failed; empty tables are what the client writes as harmless empty files.
function Store:ReportUnsavedModules()
	for _, module in ipairs(MODULES) do
		local rawDB = rawget(_G, module.global)
		if type(rawDB) == "table" and next(rawDB) ~= nil then
			-- A non-empty table means its save failed; keep it for recovery.
			self:Log("kept " .. module.name .. " SavedVariables for recovery")
		end
	end
end

--- Removes module globals whose tables are empty. Used from the second run on:
-- the first run leaves empty tables so the client overwrites the legacy files
-- with empty data; after that the globals can disappear, so the client has
-- nothing to write. Non-empty tables (failed saves) are kept.
function Store:RemoveEmptySavedVariables()
	for _, module in ipairs(MODULES) do
		local rawDB = rawget(_G, module.global)
		if type(rawDB) == "table" and next(rawDB) == nil then
			rawset(_G, module.global, nil)
		end
	end
end

function Store:Shutdown()
	local wasComplete = self.svImportComplete == true
	local saved, allOk = self:SaveAllAndClear()
	if self.db then
		if saved and allOk and not self.svImportComplete then
			self:SetMeta("sv_import_complete", tostring(time and time() or 0))
			self.svImportComplete = true
			self:Log("SavedVariables import complete; TSM now uses SQLite only. " ..
				"The legacy .lua files can be deleted.")
		end
		if saved then
			self:ReportUnsavedModules()
			if wasComplete then
				self:RemoveEmptySavedVariables()
			end
		end
		self.db:Close()
		self.db = nil
	end
	self.active = false
end
