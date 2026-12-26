// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// The capture's filter: four hooks, the pending request, and the message queue.
// the design notes is the measurement; this file is upstream's
// `FrameCaptureState` and `updateCaptureHooks`, translated.
//
// §51 gave the plugin `framecapture::Capture` -- two full-tree renders, a matte
// and a PNG -- and left it callable by nobody, because on its own it renders
// the *whole* UI into the target.  What makes the result the requested frame
// and nothing else is this layer, and it has three parts.
//
// **The four hooks.**
//
//   CSimpleTop::onLayerRender            the arming point: the client's own
//                                        draw runs first, then a pending
//                                        request is consumed once per frame
//   CSimpleFrame::onFrameRenderLayerBase the filter: a frame outside the
//                                        capture tree draws nothing
//   CGCooldown::onFrameRenderLayer       the same, for the swipe and edge
//                                        geometry
//   CRenderBatch::newCbNode              the queueing filter, plus the re-arm:
//                                        a model frame's `renderModel` callback
//                                        is replaced with `captureRenderModel`,
//                                        which sets the draw and particle bits
//                                        before calling the real one
//
// Upstream's `updateCaptureHooks` attaches those four when a capture is
// armed and detaches them when it ends, because on x86 that is how the state's
// lifetime is spelled.  This plugin installs them **once**, from
// `ModuleInitialize`, and keeps them attached; each detour's first test is
// `root == nullptr`, which is the detached state's behaviour.  The reason is
// `hook64/hook.h`'s thread contract: detaching while another thread might be
// inside the trampoline is unsafe, and upstream's the 32-bit hook layer answers it with
// a vectored exception handler this plugin does not have.  A permanent install
// while the main thread is still held at the bridge's registration gate is the
// one moment this plugin can state no thread is in the bytes, and a pass-through
// branch is cheaper than the machinery that would make a runtime detach safe --
// the loader thread's mere existence is not what makes it safe (see
// `lua_bridge/bridge.cpp`'s `g_init_done`).  The deviation is
// `root == nullptr` meaning "nothing armed", which is what a freshly
// translated the 32-bit hook layer set looks like at startup anyway.
//
// **The state.**  One pending request (upstream's
// `std::optional<FrameCaptureRequest>`), one root, one message batch.  The root
// is set around `framecapture::Capture` and cleared after, and the three
// filters read it.  The pending request is armed by §53's Lua callable and
// consumed by the top hook on the next frame, which is upstream's timing:
// a frame script runs inside an event, an event runs inside the client's own
// update, and a capture cannot render from inside that.
//
// **The messages.**  `capturePrint`'s output -- upstream's Lua chunks --
// is queued rather than executed, exactly as §51 returns it in
// `Report::messages`.  `SetMessageRunner` is where §53 hands in the frame
// script's execute; until then `Flush` logs each chunk, which is the plugin's
// statement that the message was produced rather than lost.  A runner that
// queues during a flush lands in the next flush: `Flush` swaps the vector out
// before it runs anything.
//
// **What this does not do.**  It does not expose Lua: §53 registers
// `CaptureFrame`, defines `/fcapture` and the `FRAMECAPTURE_*` globals, and is
// where `SetMessageRunner` receives the frame script's executor.  This module
// consumes what that surface arms and queues; without it the hooks are
// installed and pass every call through.  It does not allocate: `Capture` owns
// the targets.  And it does not hook `CSimpleModel::renderModel` directly: the
// upstream's `captureRenderModel` is reached by *substituting the callback*
// the batch is handed, which is why `newCbNode`'s detour returns a pointer.
#ifndef WAYSTONE_FEATURES_CAPTURE_HOOKS_H_
#define WAYSTONE_FEATURES_CAPTURE_HOOKS_H_

#include <cstddef>
#include <string>

#include "client/capture_api.h"
#include "client/capture_hooks_api.h"

namespace capturehooks {

// Upstream's `FrameCaptureRequest`, less the frame's name: the name is
// read at capture time through `clientapi::FrameName`, as §51's `Capture`
// expects.
struct Request {
    void* frame = nullptr;  // `CSimpleFrame*`
    float longest_side = 0.0f;
    float scale = 1.0f;
};

// `FrameScript_Execute`, or whatever §53 binds in its place.  `chunk` is the
// whole Lua expression, NUL-terminated for the duration of the call.
using MessageRunner = void (*)(void* context, const char* chunk);

// `updateCaptureHooks`, as this plugin spells it: resolve nothing, install the
// four hooks once, and answer whether all four are attached.
//
// Must be called from `ModuleInitialize`, on the x64 loader's loader thread, while
// the bridge's registration gate still holds the client's main thread -- see
// the thread contract above.  Refuses when `captureapi` or `capturehooksapi` has
// not resolved, and on any failed install, in which case the hooks that did
// attach are removed again (safe at load time) and `FRAMECAPTURE_HOOKS_FAILED`
// is queued.  Idempotent: a second call answers the first call's result.
bool Start();

// True when all four hooks are attached.
bool Ready();

// The filter's root -- upstream's `frame_capture.root`.  Null whenever no
// capture is running, which is also the detours' "pass everything through"
// state.  Set by `Drive` for the duration of one capture.
const void* PendingRoot();

// --- the pending request -----------------------------------------------------

// Store a request for the next `CSimpleTop::onLayerRender` to consume.  Refuses
// when the hooks are not attached or `request.frame` is null; an earlier
// pending request is replaced, as in upstream, where the field is one
// `std::optional` and a second `/fcapture` before the next frame is the same
// slot written twice.
bool Arm(const Request& request);

bool Pending();
bool TakePending(Request& out);

// Upstream's `onLeaveWorld`: clear the pending request, so a `/fcapture`
// armed just before leaving a world does not fire in the next one.  The hooks
// stay attached -- this plugin's one deviation (§52.6) means there is no
// `updateCaptureHooks` to call.
void Disarm();

// --- the message queue -------------------------------------------------------

void SetMessageRunner(MessageRunner runner, void* context);
void Queue(std::string chunk);
void Flush();
size_t Queued();

// --- the filters, without a client -------------------------------------------
//
// The four detours are three decisions and a call.  Each decision takes its
// `Targets` explicitly so the host test can build offsets unlike the measured
// ones and a reader that ignored them could not agree.

// `CSimpleFrame::onFrameRenderLayerBase_hook`'s guard:
// `root != nullptr && !isInCaptureTree(frame)` refuses the draw.
bool LayerAllowedOn(const captureapi::Targets& tree, const void* frame,
                    const void* root);

bool LayerAllowed(const void* frame);

// What `CRenderBatch::newCbNode_hook` does with one (callback, frame) pair.
enum class QueueAction {
    eSkip,     // return the callback and queue nothing
    eKeep,     // queue it unchanged
    eReplace,  // queue `captureRenderModel` instead
};

// Upstream's body, in its order: the scroll frame's exception is tested
// first, the tree containment second, and the model's callback third.
//
//     const bool scroll = callback == renderScrollChild
//                      && isAncestorOfCaptureRoot(frame);
//     if (!scroll && !isInCaptureTree(frame)) { return callback; }  // eSkip
//     if (callback == renderModel) { callback = captureRenderModel; }  // eReplace
QueueAction QueueActionOn(const capturehooksapi::Targets& hooks,
                          const captureapi::Targets& tree, const void* root,
                          const void* callback, const void* frame);

// `captureRenderModel`: the re-arm first, the client's render second.  The
// upstream's callback has one argument, the model frame.
void CaptureRenderModelOn(const capturehooksapi::Targets& hooks,
                          capturehooksapi::RenderModelFn render,
                          capturehooksapi::SetAnimatingFn setAnimating,
                          void* frame);

// `framecapture::Capture` with the runtime this module builds: the two
// resolved client modules, `top`, the top hook's trampoline as the render
// function, and the aspect scales read once per capture.  Sets the filter's
// root for the duration, queues `Report::messages`, then flushes.
//
// Answers the replugin's `Saved()`.  Refuses before doing anything when the
// three modules it reads are not all resolved; the host drives it in that
// state on purpose, because a refusal with no render is the one arm it can
// reach without a client.
bool Drive(void* top, const Request& request);

}  // namespace capturehooks

#endif  // WAYSTONE_FEATURES_CAPTURE_HOOKS_H_
