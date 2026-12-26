// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// The four render-filter hooks, bound by RTTI and five tiny bodies.
// the design notes is the measurement.
//
// `captureFrame` (§51) renders the capture tree twice.  On its own that renders
// the *whole* UI into the target; what makes the result the requested frame and
// nothing else is four hooks, and this module is where the client addresses they
// attach to come from:
//
//   CSimpleFrame::onFrameRenderLayerBase     vtable slot 33 of CSimpleFrame
//   CGCooldown::onFrameRenderLayer           vtable slot 33 of CGCooldown
//   CSimpleModel::onFrameRenderLayer         vtable slot 33 of CSimpleModel
//   CSimpleScrollFrame::onFrameRenderLayer   vtable slot 33 of CSimpleScrollFrame
//   CRenderBatch::newCbNode                  the callee the last two share
//   CSimpleModel::onUpdate                   vtable slot 30 of CSimpleModel
//   CM2Model::setAnimating                   called by the last one
//
// Upstream (`MiscCaptureFrame.h`) states what each does:
//
//     void CSimpleFrame::onFrameRenderLayerBase_hook(self, batch, layer) {
//         if (frame_capture.root != nullptr && !isInCaptureTree(self)) return;
//         self->onFrameRenderLayerBase(batch, layer);
//     }
//     void CCooldown::onFrameRenderLayer_hook(self, batch, layer) {
//         if (frame_capture.root != nullptr && !isInCaptureTree(self)) return;
//         self->onFrameRenderLayer(batch, layer);
//     }
//     void* CRenderBatch::newCbNode_hook(self, callback, frame) {
//         if (frame_capture.root != nullptr) {
//             const bool scroll = callback == &CSimpleScrollFrame::renderScrollChild
//                              && isAncestorOfCaptureRoot(frame);
//             if (!scroll && !isInCaptureTree(frame)) return callback;
//             if (callback == &CSimpleModel::renderModel)
//                 callback = captureRenderModel;
//         }
//         return self->newCbNode(callback, frame);
//     }
//     inline void captureRenderModel(void* param) { ...the re-arm below... }
//
// so what a filter needs is not an address but an *identity*: which function
// is the model's layer override, which is the cooldown's, which callback the
// batch is being handed.  Three of the seven come out of vtables.  The other
// four come out of the two bodies that name them:
//
//     CSimpleModel::onFrameRenderLayer(this, batch, layer):
//         CSimpleFrame::onFrameRenderLayerBase(this, batch, layer);
//         if (model_ != nullptr && layer == 2)
//             batch->newCbNode(&CSimpleModel::renderModel, this);
//
//     CSimpleScrollFrame::onFrameRenderLayer(this, batch, layer):
//         CSimpleFrame::onFrameRenderLayerBase(this, batch, layer);
//         if (layer == 4)
//             batch->newCbNode(&CSimpleScrollFrame::renderScrollChild, this);
//
// Both are eight instructions of prologue and three of body, and both are the
// *same* three: a call to the base, one compare that selects the layer, one
// `lea` of the callback and one call to the shared queueing function.  The two
// overrides agreeing on the callee is what names `newCbNode` -- nothing in the
// image says "newCbNode", and a `renderModel` callback queued by a function
// that is not `newCbNode` would not be queued at all.
//
// The layer indices are measured (2 for models, 4 for scroll children) and so
// is every field offset.  None of them is compared to a guessed number: the one
// constant this module holds the client to is `eDrawThisFrame`, because that is
// the number the *upstream* names and the re-arm's mask pair has one arm the
// upstream calls by name.
//
// ## The re-arm, and why `onUpdate` is part of this
//
// A model frame queues `renderModel` while it is animating; the capture renders
// one frame, so a model that would not have drawn this frame is missing from
// the capture.  `captureRenderModel` therefore runs *before* the real render:
//
//     if (model_ != nullptr && is_drawn_ != 0 && pending_camera_index_ == -1) {
//         model_->setAnimating(1);
//         flags10_ |= attach_parent_ != nullptr
//             ? eDrawWithParent | eParticlesWithParent
//             : eDrawThisFrame  | eParticlesThisFrame;
//     }
//     CSimpleModel::renderModel(model_frame);
//
// and `onUpdate` is where the same three field offsets are stated by the client
// in a body that is *already* correct -- a masked load of `model_`, a compare of
// `is_drawn_`, a compare of `pending_camera_index_` against -1, a call to
// `setAnimating` and then the flag word's read, or and store.  So the offsets
// are read from slot 30's body and slot 33's body has to agree about `model_`.
// Two independent statements of the same displacement, which is the agreement
// this module stands on.
//
// ## What is compared and what is measured
//
// Measured: every address, every field offset, both layer indices, three of the
// four masks.  Compared: upstream's `eDrawThisFrame` (8), and the
// relations between the measurements -- the model and scroll classes override
// slot 33 rather than inheriting it, the two overrides queue on different
// layers, the two callable addresses differ from the entry they are queued by,
// the particle pair is consecutive bits with the "with parent" one higher (the
// upstream's `eParticlesWithParent > eParticlesThisFrame`), and `model_`,
// `is_drawn_` and `flags10_` are three different fields.
//
// ## The one thing the two compilers disagree about
//
// The four older releases put `eDrawWithParent` at 0x40 and the particle pair
// at bits 0x0f/0x10; the five newer ones at 0x80 and bits 0x10/0x11.  The
// upstream's enum (0x80 / 0x8 / 0x20000 / 0x10000) matches the newer family
// only, so every mask here is read out of the code that uses it.  A port that
// shipped upstream's constants would set the wrong bits on four of the
// nine releases and would look correct on the other five.
// `the analysis scripts` is the raw-byte derivation and
// `the analysis scripts` the same rules through Capstone; both print
// the split.
#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>

namespace capturehooksapi {

// The two vtable slots, as upstream's `CSimpleFrame.h` numbers them:
// `onUpdate` and `onFrameRenderLayer`.
inline constexpr size_t kUpdateSlot = 30;
inline constexpr size_t kLayerSlot = 33;

// `CM2Model::Flags10::eDrawThisFrame`.  The one mask upstream names by
// constant *and* the client states as an immediate on all nine releases; the
// check holds the measured pair's other arm (`drawWithParent`) apart from it and
// requires this one to be 0x8.
inline constexpr uint32_t kDrawThisFrame = 0x8;

// What a successful resolution leaves behind.  Every address is a function in
// the host module's `.text`; every offset is the client's, read out of a body.
struct Targets {
    // The three layer overrides the filters attach to, plus the frame class's
    // base implementation they all call first.
    uint8_t* baseLayer = nullptr;       // CSimpleFrame::onFrameRenderLayerBase
    uint8_t* cooldownLayer = nullptr;   // CGCooldown::onFrameRenderLayer
    uint8_t* modelLayer = nullptr;      // CSimpleModel::onFrameRenderLayer

    // The scroll frame's override is not hooked -- nothing in it is filtered --
    // but its body is where `newCbNode` and `renderScrollChild` are named, so
    // both it and the two names are part of what has to hold.
    uint8_t* scrollLayer = nullptr;     // CSimpleScrollFrame::onFrameRenderLayer
    uint8_t* newCbNode = nullptr;       // CRenderBatch::newCbNode
    uint8_t* renderModel = nullptr;     // CSimpleModel::renderModel
    uint8_t* renderScrollChild = nullptr;  // CSimpleScrollFrame::renderScrollChild

    // The re-arm's parts: the update that states the three field tests, the
    // setter it calls, and the two offsets only that body names.
    uint8_t* modelUpdate = nullptr;     // CSimpleModel::onUpdate
    uint8_t* setAnimating = nullptr;    // CM2Model::setAnimating
    size_t pendingCameraOffset = 0;     // CM2Model frame: pending_camera_index_

    // `CSimpleModel`, frame-relative and model-relative.  `visibleOffset` is
    // `is_drawn_` and is *borrowed* from the frame module through `Relations`
    // rather than derived here; the check requires the client to agree with it.
    size_t modelOffset = 0;             // model_
    size_t visibleOffset = 0;           // is_drawn_
    size_t attachParentOffset = 0;      // CM2Model: attach_parent_
    size_t flagsOffset = 0;             // CM2Model: flags10_

    // The four masks the re-arm or-s into `flags10_`.  The pair
    // `drawThisFrame`/`drawWithParent` comes from the `cmove`'s two arms and
    // the particle pair from the two `bts`; all four are the client's.
    uint32_t drawThisFrame = 0;
    uint32_t drawWithParent = 0;
    uint32_t particlesThisFrame = 0;
    uint32_t particlesWithParent = 0;

    // Provenance: the layer each override selects, and the layer slot the base
    // clears.  Shipped so that a reader of the log can see the client's
    // enumeration rather than upstream's.
    uint32_t modelLayerIndex = 0;
    uint32_t scrollLayerIndex = 0;

    // The re-arm as one word: `attach_parent_ != nullptr ? with-parent : this-
    // frame`, for both the draw and the particle bit.  Answers 0 when neither
    // pair has been resolved, which a `Ready()` caller never sees.
    uint32_t QueueMask(bool attached) const {
        return attached ? (drawWithParent | particlesWithParent)
                        : (drawThisFrame | particlesThisFrame);
    }
};

// The piece of the frame module this check cannot derive for itself.
struct Relations {
    size_t visibleOffset = 0;  // CSimpleFrame::is_drawn_
};

// Resolve every address and offset above against the host module, or answer
// false and say why, having bound nothing.
//
// Requires `captureapi::Ready()`: the capture tree's own resolve is where the
// frame's `is_drawn_` offset is borrowed from, and a model frame that is not
// drawn has to be filterable by the same field the tree's bounds pass reads.
bool Resolve(std::string& error);

// True when every check above passed.
bool Ready();

// What `Resolve` found.  Only meaningful once `Ready()`.
const Targets& Get();

// --- the client's two signatures --------------------------------------------

// `CM2Model::setAnimating(int32_t)`: `this` first on x64.
using SetAnimatingFn = void (*)(void* model, int animating);

// `CSimpleModel::renderModel()` -- the callback `newCbNode` is handed, whose
// only argument is the model frame.  Upstream's `CSimpleModel::renderModel{}`.
using RenderModelFn = void (*)(void* frame);

// --- the runtime, translated -------------------------------------------------
//
// Upstream's `captureRenderModel` prelude, and the field reads it makes.
// Every function takes an explicit `Targets` so a host test can drive offsets
// it built, and every one is a plain masked read or write of the same shape the
// client's own body performs.

namespace detail {

inline uint32_t ReadU32At(const uint8_t* p) {
    uint32_t value = 0;
    std::memcpy(&value, p, sizeof value);
    return value;
}

inline int32_t ReadI32At(const uint8_t* p) {
    int32_t value = 0;
    std::memcpy(&value, p, sizeof value);
    return value;
}

inline void WriteU32At(uint8_t* p, uint32_t value) {
    std::memcpy(p, &value, sizeof value);
}

inline const void* ReadPtrAt(const uint8_t* p) {
    const void* value = nullptr;
    std::memcpy(&value, p, sizeof value);
    return value;
}

inline void WritePtrAt(uint8_t* p, const void* value) {
    std::memcpy(p, &value, sizeof value);
}

}  // namespace detail

// `CSimpleModel::model_`: the `CM2Model*` the frame draws, null when the frame
// has none.
inline void* ModelOn(const Targets& targets, const void* frame) {
    if (frame == nullptr) {
        return nullptr;
    }
    return const_cast<void*>(detail::ReadPtrAt(
        static_cast<const uint8_t*>(frame) + targets.modelOffset));
}

inline void* Model(const void* frame) { return ModelOn(Get(), frame); }

// `CSimpleFrame::is_drawn_`: a dword, 0 when the frame is hidden.
inline uint32_t VisibleOn(const Targets& targets, const void* frame) {
    if (frame == nullptr) {
        return 0;
    }
    return detail::ReadU32At(static_cast<const uint8_t*>(frame) +
                             targets.visibleOffset);
}

inline uint32_t Visible(const void* frame) { return VisibleOn(Get(), frame); }

// `CM2Model::pending_camera_index_`: -1 when the model has no camera to snap
// to.  Only a frame with no pending camera is re-armed -- a pending camera is
// the client about to override the transform, and upstream leaves it
// alone.
inline int32_t PendingCameraOn(const Targets& targets, const void* model) {
    if (model == nullptr) {
        return -1;
    }
    return detail::ReadI32At(static_cast<const uint8_t*>(model) +
                             targets.pendingCameraOffset);
}

inline int32_t PendingCamera(const void* model) {
    return PendingCameraOn(Get(), model);
}

// `CM2Model::attach_parent_`: the model this one is drawn relative to.
inline void* AttachParentOn(const Targets& targets, const void* model) {
    if (model == nullptr) {
        return nullptr;
    }
    return const_cast<void*>(detail::ReadPtrAt(
        static_cast<const uint8_t*>(model) + targets.attachParentOffset));
}

inline void* AttachParent(const void* model) {
    return AttachParentOn(Get(), model);
}

// `CM2Model::flags10_`: the dword the draw and particle bits live in.
inline uint32_t FlagsOn(const Targets& targets, const void* model) {
    if (model == nullptr) {
        return 0;
    }
    return detail::ReadU32At(static_cast<const uint8_t*>(model) +
                             targets.flagsOffset);
}

inline uint32_t Flags(const void* model) { return FlagsOn(Get(), model); }

inline void SetFlagsOn(const Targets& targets, void* model, uint32_t flags) {
    if (model == nullptr) {
        return;
    }
    detail::WriteU32At(static_cast<uint8_t*>(model) + targets.flagsOffset,
                       flags);
}

inline void SetFlags(void* model, uint32_t flags) {
    SetFlagsOn(Get(), model, flags);
}

// Upstream's `captureRenderModel` prelude, less the render itself.  The
// four tests are the client's own in `onUpdate` and are performed in the same
// order; the queue mask is the same `cmove`-then-two-`bts` result.
//
// A null `setAnimating` skips the animation call rather than refusing: a
// `Ready()` module always has one, and a caller holding a hand-built `Targets`
// is a test that wants the flag half alone.
inline void ReArmOn(const Targets& targets, void* frame,
                    SetAnimatingFn setAnimating) {
    void* const model = ModelOn(targets, frame);
    if (model == nullptr) {
        return;
    }
    if (VisibleOn(targets, frame) == 0) {
        return;
    }
    if (PendingCameraOn(targets, model) != -1) {
        return;
    }
    if (setAnimating != nullptr) {
        setAnimating(model, 1);
    }
    const uint32_t queue =
        targets.QueueMask(AttachParentOn(targets, model) != nullptr);
    SetFlagsOn(targets, model, FlagsOn(targets, model) | queue);
}

inline void ReArm(void* frame) {
    ReArmOn(Get(), frame,
            reinterpret_cast<SetAnimatingFn>(Get().setAnimating));
}

// --- the check, without an image --------------------------------------------
//
// The same split as the other client modules: every claim here is about bytes,
// and a test that needs a Waystone.exe can only be run by someone who has one.
// `Image`, `Region`, `Body` and `BodyLookup` are spelled again rather than
// included so this header stays readable on its own.
struct Region {
    const uint8_t* begin = nullptr;
    const uint8_t* end = nullptr;
    bool writable = false;

    size_t size() const { return static_cast<size_t>(end - begin); }
};

struct Image {
    const uint8_t* base = nullptr;  // the address rva 0 maps to
    Region text;                    // executable
    const Region* data = nullptr;   // every non-executable section, in order
    size_t dataCount = 0;
};

// The function containing `at`, or false when the caller cannot say.
struct Body {
    const uint8_t* begin = nullptr;
    const uint8_t* end = nullptr;
};

using BodyLookup = bool (*)(const uint8_t* at, Body& out);

// Derive everything in `Targets` from `image`, or answer false and say why.
//
// The numbers compared rather than derived are the four RTTI names, the two
// slot numbers, upstream's `kDrawThisFrame`, and the relations listed at
// the top of this file.  The addresses, every field offset and the other three
// masks are measured, and every body is walked instruction by instruction --
// a shape the reader cannot classify is a refusal, never a guess.
bool CheckIn(const Image& image, const Relations& relations, BodyLookup body,
             Targets& out, std::string& error);

}  // namespace capturehooksapi
