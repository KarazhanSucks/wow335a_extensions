// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// The one thing the feature layer needs from the bridge: a way to install a
// global into the client's Lua state.
//
// There is no way to do that from outside the client's own startup, and the
// whole design of bridge.cpp is a consequence of that -- so the constraint is
// stated here rather than left for a caller to discover.
#pragma once

struct lua_State;
typedef int (*lua_CFunction)(lua_State*);

namespace bridge {

// Push `func` and bind it to the global `name`, exactly as the client's own
// `Register` does for its API.
//
// **Called from inside the client's Lua registration.**  In practice that means
// from a function reached through features::InstallAll(), which
// bridge_on_register() calls at the first registration the client makes.  The
// two conditions that make a context safe are `State()`'s below.
//
// Registering through here is also what *claims* the name.  The client destroys
// and recreates its Lua state on entering a world and on every UI reload
// (bridge.cpp's header carries the sequence), so a global installed some other
// way would exist for the glue screens and nowhere else.  This call writes the
// name down, and every registration burst the client runs afterwards ends with
// them all being installed again -- which the `own=` and `claims=` fields of
// `AwesomeWotlk_BridgeInfo`'s line report from inside a running client.
//
// Does nothing, with a warning in the log, if the bridge did not resolve.
void Register(const char* name, lua_CFunction func);

// The state the client is using, or null before it has one.
//
// This is not a second way to find the state; it is the same one `Register`
// uses.  The client's `Register` loads the `lua_State*` from a global, and the
// bridge resolves that global's address by reading the displacement out of
// `Register`'s own first instruction -- so the value answered here is the value
// the client's own registration path would load, read at the same moment.
//
// It exists for the one thing `Register` cannot express: a *table*.  A Lua C
// function can be created by the client on the plugin's behalf, which is what
// `Register` does; a table has to be built on a stack, which means the plugin
// needs the state itself.
//
// **What is required of a caller**, stated as the two conditions rather than
// the one context, because there are two contexts now and the second one is
// where the mistake would be made:
//
//   * **the main thread**, which is the only thread Lua runs on; and
//   * **after the client's startup has created the state** -- which is the same
//     moment the first `Register` call arrives, so "the bridge has been reached
//     at least once" is the test.
//
// The callers are the shapes that satisfy both.  `bridge_on_register` itself,
// which is the main thread inside the client's own registration; `ClaimSurface`,
// which re-installs the plugin's globals from the end of a registration burst;
// lua_api.h's wrappers, which only ever run during a Lua call; and a callback
// off `framescript::OnEnter`/`OnLeave`, which are detours on
// `enterWorld`/`leaveWorld` -- functions the client calls from its main loop,
// by which time the Lua state has existed for a whole session and no other
// thread has ever touched it.  What does *not* satisfy them is a background
// thread, a timer callback on a window belonging to another thread, or the
// loader thread (`ModuleInitialize`), where the state does not exist yet.
//
// A caller that cannot state the two conditions should not call this: the
// failure is a race at best and a null dereference at worst, neither of which
// leaves a log line behind.
lua_State* State();

}  // namespace bridge
