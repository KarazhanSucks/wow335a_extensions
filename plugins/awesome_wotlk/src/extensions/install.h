// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// Installing the extensions layer: the one hook class S needs, and the moment
// the CVars go in.
//
// Upstream attaches ten hooks (`extensions::initialize` in its
// Extensions.cpp).  Nine of them belong to classes this plugin has not reached
// yet -- the token parser, the GlueXML loaders, the paint callback -- and the
// tenth is the one here.  What follows is why this one is not optional and why
// the CVar registration needs no hook at all.
//
// ## Why `fillEvents` has to be a hook
//
// An event id is the position of its name in the list handed to `fillEvents`.
// That is not a convention the plugin chose; it is what the client's own code
// does (see client/framescript_api.h).  So there are exactly two ways to add an
// event:
//
//   * hand the client a *longer list* than its own, which means being there at
//     the moment it builds the table -- that is a function-entry hook, and it
//     is this one;
//   * or find every one of the client's own lists and edit them, which is the
//     same thing done in more places and with worse failure modes.
//
// Upstream takes the first road and so does this plugin.
// `EventRegistry::extend` is the whole of it -- the client's names, then the
// registry's -- and this file is only the detour that calls it and hands the
// result to the client's own `fillEvents`.  Nothing about the client's table is
// reimplemented, and no event object is ever touched by this plugin.
//
// It runs on **every** call rather than once, and that is load-bearing: the
// client rebuilds its table on every UI reload, and an id that survived a
// reload without being reassigned would point at whatever moved into that slot.
//
// ## The second thing this hook is, which is not about events
//
// Both of the client's `fillEvents` call sites sit immediately after a
// registration burst and before the addons load (`CGlueMgr`'s, and
// `CGGameUI::InitializeFrameXML`'s, which runs `LoadScriptFunctions` and then
// this and only then `LoadAddOns`).  So the call is also the client's own
// signal that **the burst is over** -- and the position upstream occupies
// with a binding of its own, `openFrameXML_site` at the tail of
// `LoadScriptFunctions`.  `OnScriptFunctionsRegistered` below is that signal
// as a callback list, and bridge.cpp's claim is its one subscriber.
//
// ## Why the CVars need no hook
//
// Upstream hooks `CVar::init` and registers its CVars immediately after.
// This plugin registers them at the first live Lua state instead -- see
// `RegisterCVars`, and bridge.cpp for why that moment is the one the whole port
// is built around.  The ordering argument is one line: the client's own startup
// reads CVars (`EnableVoiceChat` is tested during boot), so `CVar::init` has
// certainly run by the time the client registers its first Lua global; and the
// addons that will read the plugin's CVars load after that.  Registering later
// than upstream is safe.  Registering *earlier* would not be, which is the
// only reason upstream needs the hook and this does not.
#pragma once

#include <string>
#include <vector>

#include "extensions/registries.h"

namespace extensions {

// Resolve the client's CVar and event systems and hook `fillEvents`.
//
// Called from ModuleInitialize, on the thread the x64 loader's loader creates from
// `DllMain`; the client's startup is concurrent, so "the process has no other
// thread" is not the argument (this header said that once).  A plain install is
// right because the plugin places the Register detour before this call: the main
// thread that reaches `fillEvents` at the end of a registration burst is either
// ahead of this hook -- held in the stub until every module has resolved -- or
// already past it.
//
// `error` is filled in on failure.  A CVar failure is not fatal to the hook and
// the other way round: the two systems fail independently, and a port that
// gives up on the event system because a CVar signature moved would lose a
// feature it could still have had.  Returns false only when the hook -- the
// part with no fallback -- could not be installed.
bool Install(std::string& error);

// Register every declared CVar with the client and adopt the values it already
// has.  Called once, from the first live Lua state; harmless if called twice.
bool RegisterCVars();

// The callbacks fired when the client's script-function registration has run to
// its end.  Fired at the top of the `fillEvents` detour, before the client's own
// table is rebuilt -- see the header comment for why this hook is that moment.
//
// **Before, not after**, and deliberately: a subscriber is upstream of the
// client's rebuild, so nothing the rebuild does -- including a Lua error inside
// its own resize, which unwinds straight past this detour -- can skip it.
//
// A subscriber is called on the client's main thread, inside a `fillEvents` the
// client itself called, which is the context bridge.h's two conditions describe.
// The lists' firing order is the order they were added in, as everywhere.
CallbackList& OnScriptFunctionsRegistered();

}  // namespace extensions
