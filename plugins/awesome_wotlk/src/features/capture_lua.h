// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// §53's Lua surface: the `CaptureFrame` global, the `/fcapture` blob, and the
// frame-script runner that puts §52's queued chunks into the chat frame.
// the design notes is the measurement.
//
// Upstream's surface is one C function and one Lua chunk.
//
//   * `luaCaptureFrame`, registered by `luaOpenMisc` as the global
//     `CaptureFrame`: read the frame out of the calling table, refuse the world
//     frame, read the optional size argument, and store the request in
//     `frame_capture.pending`.
//   * `MiscCaptureFrameLua.h`'s `kFrameCaptureCommands`: eighteen English
//     `FRAMECAPTURE_*` strings in eight locales, the two message templates
//     (`FRAMECAPTURE_FAILED` and `FRAMECAPTURE_SAVED`), the two slash aliases
//     and the `SlashCmdList.FRAMECAPTURE` handler that parses
//     `/fcapture Frame 2x` and calls `CaptureFrame`.  `onEnterWorld` runs the
//     chunk; `onLeaveWorld` clears the pending request.
//
// **Why the blob runs through the client's own executor.**  The chunk defines
// globals the *client's* Lua owns -- `_G[...]`, `SLASH_FRAMECAPTURE1/2` and an
// entry in `SlashCmdList` -- and it has to run where upstream's
// `framescript::execute` runs it: inside the frame script's context, with the
// client's error handler and taint state around it, so that a mistake in the
// chunk is reported the way an addon's mistake is.  The bridge cannot do this:
// `bridge::Register` installs one C function as one global.  `script_api.h`
// binds `FrameScript_Execute`, and the chunk is handed to it with the filename
// `"FrameCapture"` at both of upstream's call sites and at the plugin's.
//
// The timing is upstream's, too.  `onEnterWorld` is where the chunk runs,
// on every world entry, because that is when `SlashCmdList` exists -- the same
// reason `features/interact.cpp` registers `/interact` from `OnEnter` rather
// than at install.  The plugin keeps upstream's re-run rather than guarding
// it: the globals are pure text, and a world entry that found them missing
// because an addon cleared them is repaired by the same line that defined them
// the first time.
//
// **The size argument.**  Upstream's parser is five lines, and this plugin
// keeps them: a trailing `x`/`X` makes the number a scale, anything else is
// read as the longest side, `std::from_chars` parses the rest, and a value that
// does not parse to something greater than zero is refused with
// `FRAMECAPTURE_INVALID_SIZE`.  `ParseFrameSize` is that parser split out, so
// the host can hold it to the grammar without a Lua state.  `lua::isNumber`
// is a strict `lua_type` test, so a number argument is accepted as-is,
// including a negative one, because upstream does not check it; a string
// goes to the parser, which is the only arm with a refusal.
//
// **The third `GetObjectThis` raise.**  Upstream's `toFrame` ends in
// `frame->IsA(frameObjectType())` and raises "Wrong object type for member
// function" when a table's slot 0 holds a userdata that is not a frame.
// `frameObjectType()` is the client's script-object type id, assigned at
// startup by a registration counter (`CSimpleFrame::s_objectType =
// ++FrameScript_Object::s_objectTypes` in the decompilation).  §55 derived
// what the raise needs -- the id's cell and counter, and `CSimpleFrame::IsA`'s
// vtable slot -- from each release's own RTTI and bodies, so the raise is
// reproduced by calling the object's own virtual with the client's own id,
// exactly as upstream does.  The id is read (and lazily assigned) before
// the call, which is upstream's order.
//
// The guard `IsAOn` adds is the one thing upstream's inline cannot state:
// the slot entry must land in the executable section the resolution measured,
// where upstream would call whatever the object's first qword holds.  A
// userdata whose slot lies outside `.text` therefore raises the same message
// where upstream would have called a garbage address.  §55 records that
// as the module's stricter answer, and the host pins it.
//
// **What this does not do.**  It does not touch `interact` -- upstream's
// `onLeaveWorld` clears that too, and `features/interact.cpp` owns it there.
// It does not call `updateCaptureHooks` on a world change: §52's permanent
// install has no detach to spell, so leaving a world clears the request with
// `capturehooks::Disarm` and nothing else.  And it does not run a real client:
// the host drives the fake Lua stack, the parser and the blob's own text.
#ifndef WAYSTONE_FEATURES_CAPTURE_LUA_H_
#define WAYSTONE_FEATURES_CAPTURE_LUA_H_

#include <string_view>

namespace features {

// What upstream's size argument parsed to.  `is_scale` is whether the
// text ended in `x`/`X`; `value` is the number, always greater than zero when
// the parse succeeded.
struct FrameSize {
    bool is_scale = false;
    double value = 0.0;
};

// Parse upstream's size argument, or answer false.
//
// The grammar is `std::from_chars`' on the text minus an optional trailing
// `x`/`X`, with the whole remainder required to be consumed and the value
// required to be positive.  `"2x"` and `"2X"` are scales of 2, `"2048"` is a
// longest side, and `"x"`, `"1x2"`, `"2,5"`, `"0"`, `"-2"` and `" 2"` are
// refusals.  `out` is written only on success.
bool ParseFrameSize(std::string_view text, FrameSize& out);

// Upstream's `kFrameCaptureCommands`, byte for byte.  Exposed for the
// host and for `the analysis scripts`, which compares it with
// `MiscCaptureFrameLua.h`; nothing in the DLL reads it through this name.
const char* FrameCaptureCommands();

// Register `CaptureFrame`, install the runner §52's queue calls, and add the
// two world-entry callbacks.
//
// Called from `features::InstallAll`, after `scriptapi::Resolve` has run (it
// runs at module initialization, before the features are installed) and before
// `InstallInteract`.  The registration is gated, each check named separately:
// the three `getObjectThis` raises need `luaL_error`, the slot read needs
// `lua_rawgeti`, the stack work needs `lua_tolstring`/`lua_settop`/`lua_type`,
// the IsA raise needs `frametypeapi`, and the world-frame refusal needs
// `worldapi`.  A refusal registers nothing
// and logs why; the capture feature is then absent rather than half-present.
//
// The runner is installed only when `scriptapi::Ready()`.  Without it the
// queue's chunks are logged by `capturehooks::Flush`, which is §52's statement
// that a message was produced rather than lost -- and the blob still runs on
// world entry, or fails to for the same reason.
void InstallCaptureLua();

}  // namespace features

#endif  // WAYSTONE_FEATURES_CAPTURE_LUA_H_
