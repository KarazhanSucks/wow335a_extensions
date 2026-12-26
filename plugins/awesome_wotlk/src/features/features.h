// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// The features themselves -- the reason this plugin exists.
//
// Everything under src/lua_bridge/ and src/hook64/ is machinery; nothing here
// is visible to a player until one of these functions is registered into the
// client's Lua state.  Each file in this directory is one group of
// awesome_wotlk's functions, translated, and the design notes is the item-level
// list of what is in which group.
#pragma once

namespace features {

// Every feature group this plugin installs, in one place.
//
// Must be called from inside the client's own Lua registration -- main thread,
// live state, consistent stack.  bridge_on_register() is the only caller, and
// src/lua_bridge/bridge.cpp explains at length why the timing is not optional.
void InstallAll();

// Class W : FlashWindow, IsWindowFocused, FocusWindow,
// CopyToClipboard.  Four functions whose entire body is Win32 plus the game
// window handle, and so the first real features through the bridge.
void InstallWindow();

// Class O : UnitIsControlled, UnitIsDisarmed, UnitIsSilenced,
// UnitOccupations, UnitOwner, UnitTokenFromGUID.  Six functions over client
// unit state, and the first group that reads an object rather than only pushing
// to the Lua stack.
void InstallUnit();

// Class H, row 4 : GetInventoryItemTransmog.
//
// The first of class H's eleven functions, and the shallowest end of it: class
// H is the *port step* the row travelled with, and §3's dependency column has
// this one as class O -- a unit id, a client object, a descriptor field.  It
// reads one structure class O's six functions do not: `PlayerEntry`'s 19-slot
// visible-item array, whose offset needed a measurement of its own (§13.1).
//
// Kept in its own group rather than added to `InstallUnit` because that is how
// upstream groups it (`Inventory.cpp`), and because its gate is a
// different, narrower set of calls -- it raises its own `Usage:` message, so it
// needs `luaL_error` where the six do not.
void InstallInventory();

// Class D : GetItemInfoInstant and GetSpellBaseCooldown.
//
// The first group that binds client *data* rather than only client functions:
// one DBC pair for the item's class names, three more tables for the spell, the
// item cache's own object, and three `CGItem_C` helpers reached from the array
// they read.  Its three client modules resolve separately from each other -- a
// release can move the cache without moving the DBC parser -- so each function
// here is gated on the modules it actually calls and says which one failed.
void InstallItem();

// Class S : C_VoiceChat's four functions, C_TTSSettings' ten,
// the three CVars they read and the five events they fire.
//
// The only group that installs *tables* rather than globals, and the only one
// whose subject is neither the client nor the Lua state but the Windows speech
// engine.  Nothing here touches the client; see the file comment for what it
// touches instead and why.
void InstallVoice();

// Class N, rows 12-15 : `C_NamePlate` and its four getters --
// GetNamePlates, GetNamePlateForUnit, GetNamePlateByGUID,
// GetNamePlateTokenByGUID -- plus the three `NAME_PLATE_*` events.
//
// The first group whose subject is a registry the *port* maintains rather than
// a client structure it reads: the client owns the frames, but which of them is
// live, which unit each shows and what each is called is this plugin's
// bookkeeping, translated from upstream's `EntryManager`.  It is the one
// group with a per-frame walk, and the first to push a *frame* to Lua rather
// than a number or a string.
//
// Its gate names two modules because it uses two: the RTTI chain in
// `client/nameplate_api.h` for the pool and the frame's offsets, and the client
// object layer for the unit on the other side of a GUID.
void InstallNamePlates();

// §53 : `CaptureFrame`, the `/fcapture` blob and the frame
// script runner.
//
// The only group whose subject is a Lua *chunk* run through the client's own
// `FrameScript_Execute` rather than functions registered through the bridge,
// and the group that completes the capture surface §51 and §52 built.  It
// depends on no other group; it is listed between class N and row 10 because
// that is where `InstallAll` calls it, and row 10 has to remain last.
void InstallCaptureLua();

// Row 10, tier 1 : the interaction highlight.
//
// The first group in this plugin with no Lua surface at all.  It declares three
// CVars, registers a frame callback, and -- when the CVar that turns it on is
// first dispatched -- installs a detour on the client's own `hideHighlightType`.
// Every client call it makes is bound in `client/interact_api.h`, which is where
// §16 and §17 put the six functions and the layout constants it reads.
//
// Its Lua side -- `QueueInteract`, the `/interact` slash command and the
// keybinding -- is step 5 of the row and is not here yet.
void InstallInteract();

}  // namespace features
