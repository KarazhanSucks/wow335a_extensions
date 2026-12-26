// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// The three callback lists the client's own frame drives, and what drives them
// here.
//
// Upstream declares them in `extensions::framescript` and fires them from
// three of its ten hooks (`Extensions.cpp`):
//
//     AW_HOOK_BIND(framescript::paintCallback_hook, [](int u1, int u2, int u3, float elapsed) {
//         framescript::kOnUpdate->fire();
//         return framescript::paintCallback{}(u1, u2, u3, elapsed);
//     });
//     AW_HOOK_BIND(game_ui::enterWorld_hook, []() { framescript::kOnEnter->fire(); return game_ui::enterWorld{}(); });
//     AW_HOOK_BIND(game_ui::leaveWorld_hook, []() { framescript::kOnLeave->fire(); return game_ui::leaveWorld{}(); });
//
// Two of those three translate and one does not, and the difference is the
// largest deviation this plugin has had to make, so it gets the length.
//
// ## OnEnter and OnLeave: a hook, before the original
//
// These two are the easy half and they are *exactly* upstream's.  The
// client functions were bound long before anything needed them -- `client_api.h`
// finds `enterWorld` by the pair of displacements that set and test one `.data`
// byte, and checks the call to `getPlayerGuid` inside it -- and firing the list
// at the top of a detour is the same five-byte jump `extensions/install.cpp`
// already places.
//
// Firing **before** the original is not a stylistic choice.  `enterWorld` sets
// the world flag inside its own body, so upstream's `kOnEnter` callbacks
// run while `isInWorld()` is still false, and `kOnLeave`'s run while it is still
// true.  A port that polled the flag and fired on the transition would have it
// the other way round for both, which is a different state to be registering a
// slash command or refreshing a CVar in.  Nothing that registers today can tell
// the difference; the point is that nothing has to be trusted to.
//
// ## OnUpdate: not a hook, and why there is no hook to have
//
// Upstream's per-frame callback is `framescript::paintCallback`, the client
// function at `0x00495810`.  On the 3.3.5a image it is five instructions:
//
//     00495810  55            push ebp
//     00495811  8bec          mov  ebp, esp
//     00495813  d945 14       fld  dword ptr [ebp + 0x14]    ; arg 4, the elapsed time
//     00495816  56            push esi
//     00495817  8b35 a899b400 mov  esi, dword ptr [0xb499a8] ; the global UI object
//     0049581d  51            push ecx
//     0049581e  8bce          mov  ecx, esi
//     00495820  d91c24        fstp dword ptr [esp]
//     00495823  e8f8faffff    call 0x495320                  ; (ui, elapsed)
//     00495828  8bce          mov  ecx, esi
//     0049582a  5e            pop  esi
//     0049582b  5d            pop  ebp
//     0049582c  e9dffbffff    jmp  0x495410                  ; nine strata, two calls each
//
// and it is not *called* by anything: the address `10 58 49 00` appears in the
// image exactly once, as an immediate inside the world frame's own constructor,
// which hands it to a registration together with `1.0f`, a count of 4 and a slot
// in the frame at `+0x74`.  So the client reaches its per-frame callback through
// a stored pointer, and the plugin has to find its x64 twin by shape.
//
// **It could not, and that is a result rather than a failure.**  Three x64
// searches were run against the releases this plugin tracks -- for the nine-
// iteration counted loop the tail jump lands in, for a counted loop with two
// calls in it, and for a small function whose address is taken exactly once and
// which nothing ever calls -- and they answered 23, 126 and 528 candidates.
// The candidate count is the smaller problem.  The real one is that *no static
// property distinguishes "called once per frame" from "called once per event"*,
// so there is nothing to check a candidate against: a binding chosen that way
// would be a pattern agreeing with itself, which is the one thing §15's rule
// forbids.  It would be the weakest binding in the plugin and it would be load
// bearing for every feature that ticks.
//
// So the plugin drives `OnUpdate` from a **Win32 timer on a message-only window**
// instead.  That is not a new mechanism: it is the one §11.1 established for
// class S and this file reuses the argument rather than the code -- a
// `HWND_MESSAGE` window created on the main thread, whose messages the client's
// own pump retrieves with `hWnd = NULL` and delivers with `DispatchMessageA`,
// so the callback runs on the main thread by construction.  A `WM_TIMER` is
// posted to that window and arrives the same way.  No client bytes are bound,
// and the one claim being made is the one §11.1 already had to measure.
//
// ## What the timer period is, and what it is not
//
// `kUpdateIntervalMs` is 16 -- one frame at 60 Hz, so that a tick is as close to
// a frame as a timer can be.  It is deliberately *not* 100, which is the
// upstream's own `kCandidateScanIntervalMs`, and the reason is that the two
// numbers do different jobs there.  Upstream throttles the candidate scan
// **inside** `updateInteractCandidate`, and the 100 is that throttle; `onUpdate`
// itself is unthrottled, and the queued-interaction step beside it runs on every
// frame.  A port that made the timer period 100 would be pacing the scan with
// the timer and the queue with the timer at once -- the scan would come out the
// same and a queued interaction would wait up to 100 ms for the frame that the
// upstream gives it in one.  At 16 both halves behave as they do there: the
// scan is still paced by its own translated throttle, and the queue is served
// on the next tick.
//
// What the timer is *not* is a frame, and the difference is worth one sentence
// so that no future reader builds on it.  `WM_TIMER` is a low-priority message:
// the system generates it when the queue is otherwise empty, so under load it is
// coalesced and can arrive late, and it never arrives early.  That is a strictly
// better failure than the alternative -- a tick that ran more often than a frame
// would run the scan more often than upstream does -- but a feature that
// needs "exactly once per rendered frame" cannot be built on this, and nothing
// here is.
#pragma once

#include <string>

#include "extensions/registries.h"

namespace extensions {
namespace framescript {

// The lists, as functions rather than globals.
//
// `registries.h` gives the same reason for the same shape: a function-local
// static is constructed on first use, after everything that could have
// registered into it, and it is the C++17 way to an `Accessor<T, Tag>`.
//
// `registries.h` also names the three -- "the on-enter / on-leave / on-update
// lists" -- and until now they had no instances.  These are they.
CallbackList& OnUpdate();
CallbackList& OnEnter();
CallbackList& OnLeave();

// Detour `enterWorld` and `leaveWorld` so that `OnEnter` and `OnLeave` fire at
// the top of each.
//
// Called from `ModuleInitialize`, up the same path `extensions::Install` is, on
// the loader thread the x64 loader creates from `DllMain` -- not from `DllMain`, and
// not before the client has threads.  Safe without a quiesce for the same
// reason the `fillEvents` hook is: the main thread cannot reach either prologue
// until it is past a registration burst, and the bridge's detour sits in front
// of that burst and holds it until the install is done.
//
// Answers false with a reason in `error` when either hook could not be placed,
// and **what was placed stays placed**: the two are installed independently, so
// losing `leaveWorld` does not take `enterWorld` with it.  A stale `kOnLeave` is
// a narrower loss than losing both, and the caller is expected to log rather
// than unwind -- this is not the load-bearing half of `extensions::Install`,
// which is `fillEvents` and which does refuse the whole layer.
bool Install(std::string& error);

// Start the update tick: create the message-only window and set the timer.
//
// **Deliberately not part of `Install`, and deliberately later.**  `Install`
// runs on the loader thread, which never pumps messages; a window created there
// would own a `WM_TIMER` that no one retrieves.  This runs from the client's own
// Lua registration, on the main thread, whose pump is the one that delivers it.
// features/voice.cpp reached the same conclusion about its window and creates
// it from a Lua entry point for the same reason.
//
// The window belongs to whichever thread calls this, and receives nothing if
// that is not the thread pumping messages.  Answers true if the tick is already
// running, so calling it twice is harmless; answers false -- with a log line --
// if the class, the window or the timer could not be created, in which case
// `OnUpdate` simply never fires and every other list is unaffected.
bool Start();

// Stop the tick and free the window, leaving `Start` able to make a new one.
//
// Nothing in the plugin calls this: the client never unloads a plugin, so the
// timer is meant to outlive everything.  It is written anyway because the
// inverse of an acquisition is not optional to have, and because it is what
// makes `Start` testable without leaving a 16 ms timer in the test process for
// the rest of the run.
void Stop();

// How often the tick fires.  See the header comment for why it is a frame and
// not upstream's 100 ms scan interval.
constexpr unsigned kUpdateIntervalMs = 16;

// The timer's id, and the message it arrives as.  `WM_TIMER` is a system
// message rather than one of the plugin's, so the id is the only thing that says
// which timer it belongs to; a window with one timer does not strictly need it
// and carries it anyway, because the cost is one comparison and the failure it
// prevents is a second timer added later quietly sharing a WndProc.
constexpr unsigned kUpdateTimerId = 1;

}  // namespace framescript
}  // namespace extensions
