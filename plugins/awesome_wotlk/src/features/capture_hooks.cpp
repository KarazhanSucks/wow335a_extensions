// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// The capture's filter, translated.  the design notes is the measurement and
// `capture_hooks.h` is the design; this file is the four detours, the state
// they read and the queue they write.
//
// **The detours' shapes are the measured calls', not upstream's
// declarations.**  On x64 a member function is a plain function whose first
// argument is the object, so what matters is how many arguments the *client's*
// code passes and where.  The bodies §52 measures answer that directly:
//
//     CSimpleModel::onFrameRenderLayer:
//         call CSimpleFrame::onFrameRenderLayerBase   ; this, batch, layer
//         ...
//         mov r8, frame
//         lea rdx, [rip+renderModel]
//         mov rcx, batch
//         call newCbNode                              ; this, callback, frame
//
// `rcx` is `this` and `rax` is the return register at both sites, so both are
// three-argument functions with a register return.  That is why the detours
// below are declared `void (*)(void*, void*, int)` and
// `void* (*)(void*, void*, void*)`: not because upstream's `C3Vector`
// return is assumed away, but because the caller the measurement found puts
// `this` in `rcx`, which it could not do if the return were a hidden
// structure pointer.
//
// **The top hook.**  Upstream calls `self->onLayerRender()` first, on
// every frame, and only then consumes a pending request: `captureFrame` does
// its own two renders through `onLayerRender`, so an armed frame is the
// client's draw followed by the capture's two, not the capture instead of the
// draw.  The detour reproduces that order, and passes the *trampoline* to
// `Capture` rather than the patched entry, so the two capture renders do not
// take a detour hop each.  The message flush is once per frame: `Drive` owns
// it on the capture arm, and the other arms flush after the draw.
//
// **Why `Install` and not `InstallQuiesced`.**  `Start` runs from
// `ModuleInitialize`, on the loader thread the x64 loader creates from `DllMain`
// while the client boots.  The simple install is safe because the main thread
// cannot reach these render prologues until its registration burst is past, and
// the bridge's `Register` detour holds that burst until `g_init_done`, which is
// set after this install.  `Remove` is used only on the failure path, at the
// same moment and for the same reason.

#include "features/capture_hooks.h"

#include "client/aspect_api.h"
#include "client/client_api.h"
#include "client/device_api.h"
#include "features/frame_capture.h"
#include "hook64/hook.h"
#include "log.h"

#include <string>
#include <utility>
#include <vector>

namespace capturehooks {
namespace {

// `CSimpleFrame::onFrameRenderLayerBase(this, batch, layer)` and
// `CGCooldown::onFrameRenderLayer(this, batch, layer)`.
using LayerFn = void (*)(void* self, void* batch, int layer);

// `CRenderBatch::newCbNode(this, callback, frame)`.
using NewCbNodeFn = void* (*)(void* self, void* callback, void* frame);

struct State {
    Request pending;
    bool hasPending = false;
    const void* root = nullptr;
    std::vector<std::string> messages;
    MessageRunner runner = nullptr;
    void* runnerContext = nullptr;
};

State g_state;

bool g_started = false;
bool g_ready = false;

hook64::Hook g_topHook;
hook64::Hook g_baseHook;
hook64::Hook g_cooldownHook;
hook64::Hook g_newCbNodeHook;

captureapi::OnLayerRenderFn g_topOriginal = nullptr;
LayerFn g_baseOriginal = nullptr;
LayerFn g_cooldownOriginal = nullptr;
NewCbNodeFn g_newCbNodeOriginal = nullptr;

capturehooksapi::RenderModelFn g_renderModel = nullptr;
capturehooksapi::SetAnimatingFn g_setAnimating = nullptr;

// --- the detours ------------------------------------------------------------

// Whether a capture could run at all.  `Start` needs the tree and the hook
// bodies; the device is resolved separately, so a release that moved it leaves
// the hooks attached and the capture impossible.  Asked *before* a request is
// consumed so that the client's own draw still happens in that state.
bool CaptureAvailable() {
    return g_topOriginal != nullptr && captureapi::Ready() &&
           capturehooksapi::Ready() && deviceapi::Ready();
}

// `CSimpleTop::onLayerRender`.  With nothing armed this is the identity plus
// the frame's flush.  With a request armed the client's draw still runs first
// -- upstream's `self->onLayerRender()` is unconditional -- and the
// capture then renders the tree twice through the trampoline.  The request is
// consumed before `Drive`, so a `Capture` that somehow re-entered the top
// would see an empty slot rather than capture recursively.  It cannot: `Drive`
// hands `Capture` the trampoline.
void DetourTopLayer(void* top) {
    g_topOriginal(top);

    Request request;
    if (!TakePending(request)) {
        Flush();
        return;
    }
    if (!CaptureAvailable()) {
        // Dropped rather than held: the modules will not appear later, and a
        // request that stayed pending would be consumed and refused on every
        // subsequent frame, one warning and one flush each.
        wslog::Warn("a capture was dropped: the capture modules are not ready");
        Flush();
        return;
    }
    Drive(top, request);  // queues the replugin's messages and flushes
}

// `CSimpleFrame::onFrameRenderLayerBase`.  The base implementation clears a
// layer and runs nothing else; refusing it for an out-of-tree frame is the
// whole of upstream's filter on the common path.
void DetourFrameLayer(void* self, void* batch, int layer) {
    if (!LayerAllowed(self)) {
        return;
    }
    g_baseOriginal(self, batch, layer);
}

// `CGCooldown::onFrameRenderLayer`.  The cooldown queues its own swipe and edge
// geometry through the batch, so it needs the same guard even though its frame
// is filtered when the base call returns.
void DetourCooldownLayer(void* self, void* batch, int layer) {
    if (!LayerAllowed(self)) {
        return;
    }
    g_cooldownOriginal(self, batch, layer);
}

// `captureRenderModel`, reached only through the substitution below.
void CaptureRenderModel(void* frame) {
    CaptureRenderModelOn(capturehooksapi::Get(), g_renderModel, g_setAnimating,
                         frame);
}

// `CRenderBatch::newCbNode`.  The decision is `QueueActionOn`; the two arms
// that queue call the original with the callback the decision names.
void* DetourNewCbNode(void* self, void* callback, void* frame) {
    const QueueAction action = QueueActionOn(
        capturehooksapi::Get(), captureapi::Get(), PendingRoot(), callback,
        frame);
    if (action == QueueAction::eSkip) {
        return callback;
    }
    if (action == QueueAction::eReplace) {
        callback = reinterpret_cast<void*>(&CaptureRenderModel);
    }
    return g_newCbNodeOriginal(self, callback, frame);
}

}  // namespace

// --- the state --------------------------------------------------------------

const void* PendingRoot() { return g_state.root; }

bool Arm(const Request& request) {
    if (!g_ready) {
        wslog::Warn("a capture was requested before the hooks attached");
        return false;
    }
    if (request.frame == nullptr) {
        wslog::Warn("a capture was requested with no frame");
        return false;
    }
    g_state.pending = request;
    g_state.hasPending = true;
    return true;
}

bool Pending() { return g_state.hasPending; }

bool TakePending(Request& out) {
    if (!g_state.hasPending) {
        return false;
    }
    out = g_state.pending;
    g_state.hasPending = false;
    g_state.pending = Request{};
    return true;
}

void Disarm() {
    g_state.pending = Request{};
    g_state.hasPending = false;
}

void SetMessageRunner(MessageRunner runner, void* context) {
    g_state.runner = runner;
    g_state.runnerContext = context;
}

void Queue(std::string chunk) { g_state.messages.push_back(std::move(chunk)); }

size_t Queued() { return g_state.messages.size(); }

void Flush() {
    // Swapped out first: a runner that queues (a frame script's print can) is
    // answered by the next flush rather than by this one's loop.
    std::vector<std::string> chunks;
    chunks.swap(g_state.messages);
    for (const std::string& chunk : chunks) {
        if (g_state.runner != nullptr) {
            g_state.runner(g_state.runnerContext, chunk.c_str());
        } else {
            wslog::Info("capture message (no frame script bound): %s",
                        chunk.c_str());
        }
    }
}

// --- the decisions ----------------------------------------------------------

bool LayerAllowedOn(const captureapi::Targets& tree, const void* frame,
                    const void* root) {
    return root == nullptr || captureapi::InCaptureTreeOn(tree, frame, root);
}

bool LayerAllowed(const void* frame) {
    return LayerAllowedOn(captureapi::Get(), frame, PendingRoot());
}

QueueAction QueueActionOn(const capturehooksapi::Targets& hooks,
                          const captureapi::Targets& tree, const void* root,
                          const void* callback, const void* frame) {
    if (root == nullptr) {
        return QueueAction::eKeep;
    }
    // The scroll frame's exception: a scroll frame that is an *ancestor* of the
    // root still queues its child, because the root is drawn inside that
    // child's rect.  The callback stays `renderScrollChild` -- only the model
    // callback is ever substituted.
    const bool scroll = callback == hooks.renderScrollChild &&
                        captureapi::IsAncestorOfCaptureRootOn(tree, frame, root);
    if (!scroll && !captureapi::InCaptureTreeOn(tree, frame, root)) {
        return QueueAction::eSkip;
    }
    if (callback == hooks.renderModel) {
        return QueueAction::eReplace;
    }
    return QueueAction::eKeep;
}

void CaptureRenderModelOn(const capturehooksapi::Targets& hooks,
                          capturehooksapi::RenderModelFn render,
                          capturehooksapi::SetAnimatingFn setAnimating,
                          void* frame) {
    capturehooksapi::ReArmOn(hooks, frame, setAnimating);
    if (render != nullptr) {
        render(frame);
    }
}

// --- the driver -------------------------------------------------------------

bool Drive(void* top, const Request& request) {
    if (!capturehooksapi::Ready() || !captureapi::Ready() ||
        !deviceapi::Ready() || g_topOriginal == nullptr) {
        wslog::Warn("a capture was requested but the capture modules are not "
                    "resolved");
        return false;
    }

    framecapture::Runtime runtime;
    runtime.tree = &captureapi::Get();
    runtime.device = &deviceapi::Get();
    runtime.top = top;
    runtime.onLayerRender = g_topOriginal;
    const aspectapi::Normal normal = aspectapi::AspectNormal();
    runtime.aspect_width = normal.width;
    runtime.aspect_height = normal.height;

    framecapture::CaptureRequest capture;
    capture.frame = request.frame;
    capture.longest_side = request.longest_side;
    capture.scale = request.scale;

    framecapture::Report report;
    g_state.root = request.frame;
    const bool saved = framecapture::Capture(runtime, capture,
                                             clientapi::FrameName(request.frame),
                                             framecapture::LocalTimeNow(),
                                             report);
    g_state.root = nullptr;

    for (std::string& message : report.messages) {
        Queue(std::move(message));
    }
    Flush();
    return saved;
}

// --- the install ------------------------------------------------------------

bool Start() {
    if (g_started) {
        return g_ready;
    }
    g_started = true;

    if (!captureapi::Ready() || !capturehooksapi::Ready()) {
        wslog::Error("the capture hooks were not installed: the capture tree or "
                     "the hook bodies did not resolve");
        Queue(framecapture::CaptureFailed("FRAMECAPTURE_HOOKS_FAILED"));
        return false;
    }

    const captureapi::Targets& tree = captureapi::Get();
    const capturehooksapi::Targets& hooks = capturehooksapi::Get();
    g_renderModel = reinterpret_cast<capturehooksapi::RenderModelFn>(
        hooks.renderModel);
    g_setAnimating = reinterpret_cast<capturehooksapi::SetAnimatingFn>(
        hooks.setAnimating);

    struct Site {
        uint8_t* target;
        void* detour;
        hook64::Hook* hook;
        const char* name;
    };
    Site sites[4] = {
        {tree.onLayerRender, reinterpret_cast<void*>(&DetourTopLayer),
         &g_topHook, "CSimpleTop::onLayerRender"},
        {hooks.baseLayer, reinterpret_cast<void*>(&DetourFrameLayer),
         &g_baseHook, "CSimpleFrame::onFrameRenderLayerBase"},
        {hooks.cooldownLayer, reinterpret_cast<void*>(&DetourCooldownLayer),
         &g_cooldownHook, "CGCooldown::onFrameRenderLayer"},
        {hooks.newCbNode, reinterpret_cast<void*>(&DetourNewCbNode),
         &g_newCbNodeHook, "CRenderBatch::newCbNode"},
    };

    size_t installed = 0;
    for (; installed < 4; ++installed) {
        const Site& site = sites[installed];
        std::string error;
        if (!site.hook->Install(site.target, site.detour, error)) {
            wslog::Error("the capture hook on %s did not attach: %s",
                         site.name, error.c_str());
            // Safe for the reason in this file's header: the client's main
            // thread is held at the bridge's `Register` detour until after this
            // install returns, and nothing else can reach these prologues.
            while (installed > 0) {
                --installed;
                std::string undo;
                if (!sites[installed].hook->Remove(undo)) {
                    wslog::Error("the capture hook on %s also failed to come "
                                 "back out: %s",
                                 sites[installed].name, undo.c_str());
                }
            }
            Queue(framecapture::CaptureFailed("FRAMECAPTURE_HOOKS_FAILED"));
            return false;
        }
        wslog::Info("capture hook %s at %p -> %p (%zu bytes)",
                    site.name, static_cast<void*>(site.target), site.detour,
                    site.hook->stolen());
    }

    g_topOriginal = g_topHook.Original<captureapi::OnLayerRenderFn>();
    g_baseOriginal = g_baseHook.Original<LayerFn>();
    g_cooldownOriginal = g_cooldownHook.Original<LayerFn>();
    g_newCbNodeOriginal = g_newCbNodeHook.Original<NewCbNodeFn>();

    g_ready = true;
    return true;
}

bool Ready() { return g_ready; }

}  // namespace capturehooks
