// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// The capture tree: the `CSimpleTop` singleton, the frame list, the strata
// array and the dirty pass that `captureFrame` runs around every render pass.
//
// Row 11's `CaptureFrame` is the largest single unknown in the plugin, and this
// is its first half.  Upstream's `MiscCaptureFrame.h` captures a frame by
// forcing the whole tree to re-batch and re-render, then copying the device's
// colour target.  Everything that *is* the tree -- where the singleton lives,
// which list holds the frames, where the strata and their nodes sit, which flag
// makes a frame re-batch, and how the tree's bounds are computed -- is measured
// here.  The device is §50 and `captureFrame` itself is §51.
//
// The functions this module translates are short, and upstream states
// them exactly (`AwesomeWotlkLib/MiscCaptureFrame.h` and
// `Widget/CSimpleTop.h`):
//
//     void CSimpleTop::markAllBatchesDirty() {
//         for (CFrameStrata* strata : strata_layers_) {
//             if (strata == nullptr) { continue; }
//             strata->batch_dirty = 1;
//             for (uint32_t i = 0; i < strata->top_level &&
//                                 i < strata->nodes.count; ++i) {
//                 if (CFrameStrataNode* node = strata->nodes[i]) {
//                     node->batch_dirty |= 0x1F;
//                 }
//             }
//         }
//         for (CSimpleFrame* frame = frames_.head(); frame != nullptr;
//              frame = frames_.next(frame)) {
//             if ((frame->state_flags_ & eFlagBeingScrolled) != 0) {
//                 frame->dirty_layers_ |= 0x1F;
//             }
//         }
//     }
//
//     Vec2f captureTreeSize(CSimpleTop* top, float window_w, float window_h) {
//         bool any = false;
//         Rectf bounds{};
//         for (CSimpleFrame* frame = top->frames_.head(); frame != nullptr;
//              frame = top->frames_.next(frame)) {
//             if (frame->is_drawn_ == 0 ||
//                 !frame_capture.isInCaptureTree(frame)) { continue; }
//             const Rectf& rect = frame->rect_;
//             if (rect.right <= rect.left || rect.top <= rect.bottom) {
//                 continue;
//             }
//             if (!any) { bounds = rect; any = true; continue; }
//             bounds.left = std::min(bounds.left, rect.left);
//             bounds.right = std::max(bounds.right, rect.right);
//             bounds.bottom = std::min(bounds.bottom, rect.bottom);
//             bounds.top = std::max(bounds.top, rect.top);
//         }
//         if (!any) { return {}; }
//         const Vec2f ndc = math::ddcToNdc(
//             {bounds.right - bounds.left, bounds.top - bounds.bottom});
//         return {ndc.x * window_w, ndc.y * window_h};
//     }
//
//     bool isInCaptureTree(const CSimpleFrame* frame) const {
//         for (const CSimpleFrame* it = frame; it != nullptr;
//              it = it->parent_) {
//             if (it == root) { return true; }
//         }
//         return false;
//     }
//
//     bool isAncestorOfCaptureRoot(const CSimpleFrame* frame) const {
//         for (const CSimpleFrame* it = root->parent_; it != nullptr;
//              it = it->parent_) {
//             if (it == frame) { return true; }
//         }
//         return false;
//     }
//
// `ddcToNdc` divides by `aspectNormal()`, and the result is multiplied by the
// window size, so the bounds are measured in device coordinates and the answer
// is in window pixels.
//
// **The 32-bit answer key.**  Upstream's class headers state the order
// and the roles, and wowdecomp states the functions:
//
//   CSimpleTop.h        TSExplicitList<CSimpleFrame> frames_;
//                       CFrameStrata* strata_layers_[eStrataCount];  // 9
//                       static CSimpleTop* get() -> *0x00B499A8
//   CFrameStrata.h      int32_t batch_dirty; int32_t nodes_dirty;
//                       uint32_t top_level; TSBaseArray<CFrameStrataNode*> nodes;
//   CFrameStrataNode.h  uint32_t batch_dirty;
//   CSimpleFrame.h      FrameState state_flags_; uint32_t is_drawn_;
//                       uint32_t dirty_layers_; CSimpleFrame* parent_;
//   UIEnums.h           eFlagToplevel = 0x1, eFlagBeingScrolled = 0x2000
//   CSimpleTop.cpp      OnLayerRender  0x00495410 loops nine strata and calls
//                       BuildBatches(mouseCapture == nullptr) then RenderBatches;
//                       OnLayerUpdate  0x00495320 is the update pass above it
//
// The x64 client keeps every one of those roles at the same relative place
// inside their classes: the frames list is the first of the constructor's two
// `TSExplicitList` initialisers, the destroyed list is the second, the strata
// array follows them, and the frame fields keep upstream's order while
// landing at different offsets because the two clients are different builds.
// The numbers this module ships are the x64 client's; upstream says what
// to look for and the bytes say where it landed.
//
// **The x64 derivation, rule by rule.**  No disassembler runs in the shipped
// code; every rule is a byte shape, and `the analysis scripts` is the
// re-derivation with Capstone for the prose below.
//
//   * The singleton.  The `CSimpleTop` constructor is reached from its RTTI
//     vtable: exactly one `lea` of the vtable lands in a `.pdata` body that
//     stores `this` RIP-relative into a writable cell, and that cell is read by
//     a leaf whose whole body is `48 8B 05 disp32; C3` (`mov rax,[rip+cell];
//     ret`) -- upstream's `CSimpleTop::get`.
//   * The two lists.  In seven of the nine releases the constructor
//     initialises them inline with `48 C7 /0` qword stores of an
//     offset-immediate: `mov qword [this+disp32], link` with disp in
//     0x1800..0x1B00 and link in 0x400..0x500.
//     build-8 moved both initialisers out of line: `lea rcx,[this+disp32];
//     call init`, and the callee's first `mov edx, imm32` is the link.  Both
//     shapes pair the same way -- the same constructor body, list offsets
//     0x18 apart, link offsets 0x10 apart -- and exactly one pair may exist.
//     The lower list offset is `frames_` because upstream declares it
//     first; the higher is the destroyed-frame list.
//   * `PaintScreen`.  A RIP-relative `lea` in the constructor names a function
//     that loads the singleton cell and ends in a tail `E9` to `OnLayerRender`.
//     The tail jump is the one operand a byte scan must not take at face
//     value: the target must be inside `.text` and outside the function's own
//     extent.
//   * `OnLayerRender`'s strata run.  Its body holds exactly one
//     `REX.W 8D /r` with a strata-sized displacement (0x1000..0x4000) and
//     exactly one `mov r32, 9`.  The displacement is `strata_layers_`; the
//     immediate is upstream's `eStrataCount` (9).
//   * `AddFrame`'s tail.  The measured shape is
//
//         C7 /0 [strata+disp8], 1        levels_dirty = 1
//         39 /r [node+disp32], reg       compare node->batch_dirty
//         0F 95 C?                       setne
//         09 /r [strata], same reg       batch_dirty |= setne
//
//     The C7's displacement is `levels_dirty` (+4) and the compare's is
//     `CFrameStrataNode::batch_dirty` (+0x1F0).  The function's body also
//     holds the one `test dword [frame+disp32], 0x2000` in `.text` -- the
//     being-scrolled flag -- and a `mov dword [node+same disp32], -1` store,
//     which is the pending-node clear the tail's compare reads back.  The two
//     cross-checks are what let the rule derive the displacements instead of
//     spelling them.
//   * The dirty body.  Exactly one `83 /1 [base+disp32], 0x1F` in `.text`
//     sits in a body that stores `state_flags_` on the same base at least
//     twice and toggles bit 13 (0x2000's index) with `btr`/`bts` at least
//     twice.  Its displacement is `dirty_layers_` (+0x3C8) and its immediate
//     is the mask (+0x1F).  0x3C8's siblings in `.text` -- the 0x1F-ors that
//     lack the flag stores -- refuse, which is why the shape is exact.
//   * The parent walk.  `48 8B 9B disp32; 48 85 DB; F6 83 flags bit`:
//     `mov rbx,[rbx+parent]; test rbx,rbx; test byte [rbx+flags], bit`.  It is
//     not unique -- three sites on seven of the nine releases, two on build-8
//     and build-9 -- so the check accepts every occurrence only when all of
//     them agree, and requires the flags to be the `state_flags_` offset
//     AddFrame derived and the bit to be `eFlagToplevel`.
//   * The nodes array.  In AddFrame's body, `lea rcx,[strata+D]` (or `add
//     rcx,D`) feeds a call whose callee reads `[rcx+count]` with `cmp edx` or
//     `mov eax` and `[rcx+data]` with a `REX.W mov` or `lea`.  Exactly one D
//     must produce both reads, the data read must be the count read plus four
//     (TSBaseArray's `m_count` then `m_data`), and every observation for that
//     D must agree.  The array base is +0x10, count +0x14, data +0x18.
//
// **Measured across the nine executable-bearing releases** (build-3 and
// build-4 ship no client image):
//
//     release     ctor                    cell        getter      PaintScreen  OnLayerRender  AddFrame    dirty body
//     build-1    0x81a30..0x81d75        0x912530    0x82480     0x833b0      0x82bc0        0x8409a     0x80927
//     build-2   0x85450..0x85795        0x95a4c0    0x85ea0     0x86dd0      0x865e0        0x87aba     0x84347
//     build-5   0x85450..0x85795        0x9604e0    0x85ea0     0x86dd0      0x865e0        0x87aba     0x84347
//     build-6   0x85450..0x85795        0x9614e0    0x85ea0     0x86dd0      0x865e0        0x87aba     0x84347
//     build-7    0x85450..0x85795        0x9624e0    0x85ea0     0x86dd0      0x865e0        0x87aba     0x84347
//     build-8    0xc8b40..0xc8d4a        0xa3cbb0    0xc9bd0     0xcadf0      0xca630        0xc93c2     0xc77fc
//     build-9    0xc8b40..0xc8d4a        0xa3dbd0    0xc9bd0     0xcadf0      0xca630        0xc93c2     0xc77fc
//     build-10    0x83cf0..0x84035        0x90f550    0x84780     0x85760      0x84f20        0x86466     0x82c47
//     build-11   0x83cf0..0x84035        0x90f550    0x84780     0x85760      0x84f20        0x86466     0x82c47
//
// The offsets are identical on all nine, which is why the module ships them as
// the check's answers rather than as constants to trust:
//
//     frames list +0x1960, link +0x428      destroyed list +0x1978, link +0x438
//     strata array +0x1990, nine entries    nodes array +0x10 (count +0x14, data +0x18)
//     strata batch_dirty +0x0, levels_dirty +0x4, top_level +0x8
//     node batch_dirty +0x1F0               levels_dirty's store takes 1 (-1 clears a node)
//     frame state_flags +0x120 (bit 0x2000) frame dirty_layers +0x3C8 (mask 0x1F)
//     frame parent +0xE8                    frame is_drawn +0x14C (frameapi's visible)
//
// `frameapi` owns the frame's subobject, its `CLayoutFrame::rect_` and the
// `is_drawn_` field; those three numbers reach this module through `Relations`
// and are not re-derived.  The module's own check covers the rest.
//
// **The list ABI.**  The x64 `TSListImpl` is 0x18 bytes: the accessor's offset
// at +0, the terminator's `prev` at +8, its `next` at +0x10.  `head()` is the
// pointer at list+0x10 with bit 0 read as "empty"; `next(frame)` is the
// pointer at `frame + linkOffset + 8`, with the same tag.  The two list
// offsets the constructor stores are 0x18 apart and their link offsets 0x10
// apart, which is the measured confirmation of that ABI.
//
// **What this does not do.**  It does not touch the device, allocate a target,
// set the passes or write a PNG.  It also does not install a hook: the
// upstream's capture calls `top->onLayerRender()` directly, and the address
// this module measures is what §51 calls.  `PaintScreen` is measured because
// it names `OnLayerRender`; the destroyed-list drain that runs inside it is
// not part of the capture path.
#ifndef WAYSTONE_CLIENT_CAPTURE_API_H_
#define WAYSTONE_CLIENT_CAPTURE_API_H_

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>

namespace captureapi {

// `CSimpleTop::eStrataCount`: `eUnknown` through `eTooltip`, nine entries.
inline constexpr size_t kStrataCount = 9;

// Upstream's literals, compared against the client's bytes.
inline constexpr uint32_t kDirtyLayers = 0x1F;      // markAllBatchesDirty
inline constexpr uint32_t kBeingScrolled = 0x2000;  // eFlagBeingScrolled
inline constexpr uint32_t kTopLevel = 0x1;          // eFlagToplevel

// The x64 TSList ABI, from the measured constructor pair and upstream's
// `head`/`next`.
inline constexpr size_t kListHeadOffset = 0x10;  // TSListImpl::link.next
inline constexpr size_t kListNextOffset = 0x8;   // TSLink::next
inline constexpr uintptr_t kListTerminal = 1;    // head/next tag: empty

// What a successful resolution leaves behind.  Every offset is the client's,
// read out of the code that touches it.
struct Targets {
    // `CSimpleTop::get()`'s cell and the leaf that answers it.  The cell holds
    // the `CSimpleTop*`; the pointer is null until the client constructs it.
    uint8_t* cell = nullptr;
    uint8_t* getter = nullptr;

    // The constructor and the two passes measured off it.  `paintScreen` is
    // the function the constructor's RIP `lea` names; its body loads the cell
    // and tail-jumps to `onLayerRender`.
    uint8_t* constructor = nullptr;
    uint8_t* paintScreen = nullptr;
    uint8_t* onLayerRender = nullptr;

    // `CSimpleTop::AddFrame`'s body, found by the tail shape.  It is the
    // member that owns the strata direction (the `-1` pending clear and the
    // top-level bit) and the being-scrolled test.
    uint8_t* addFrame = nullptr;

    // The being-scrolled body: the `or [frame+dirty_layers], 0x1F` that the
    // AddFrame-derived flag gates.  Shipped as provenance; the runtime writes
    // the field itself.
    uint8_t* dirtyBody = nullptr;

    // `CSimpleTop`'s two lists.  `framesListOffset` is the `TSExplicitList`
    // object; `framesLinkOffset` is the same list's accessor offset inside a
    // frame.  The destroyed list is identity only.
    size_t framesListOffset = 0;
    size_t framesLinkOffset = 0;
    size_t destroyedListOffset = 0;
    size_t destroyedLinkOffset = 0;

    // `CSimpleTop::strata_layers_` and its count.  The count is the `mov`'s
    // immediate; the check requires it to equal `kStrataCount`.
    size_t strataOffset = 0;
    size_t strataCount = 0;

    // `CFrameStrata`, strata-relative.  `nodesCountOffset` and
    // `nodesDataOffset` are the array base plus the two readers' displacements.
    size_t strataBatchDirty = 0;
    size_t strataLevelsDirty = 0;
    size_t strataTopLevel = 0;
    size_t nodesArrayOffset = 0;
    size_t nodesCountOffset = 0;
    size_t nodesDataOffset = 0;

    // `CFrameStrataNode::batch_dirty`, node-relative.
    size_t nodeBatchDirty = 0;

    // `CSimpleFrame`, frame-relative.  `stateFlagsOffset` and
    // `dirtyLayersOffset` are what the dirty pass reads and writes;
    // `parentOffset` is the walk.  `visibleOffset` (is_drawn_), `subobjectOffset`
    // and `rectOffset` are borrowed from `frameapi` through `Relations`.
    size_t stateFlagsOffset = 0;
    size_t dirtyLayersOffset = 0;
    size_t parentOffset = 0;
    size_t visibleOffset = 0;
    size_t subobjectOffset = 0;
    size_t rectOffset = 0;

    // The two masks, repeated here so a caller never has to read them out of
    // a `Targets` the check refused.  `dirtyLayersMask` is the client's
    // immediate (required to equal `kDirtyLayers`); `nodeBatchDirtyMask` is
    // upstream's literal, because `markAllBatchesDirty` is inline in the
    // upstream and has no client function to measure.
    uint32_t beingScrolled = 0;
    uint32_t topLevel = 0;
    uint32_t dirtyLayersMask = 0;
    uint32_t nodeBatchDirtyMask = kDirtyLayers;
};

// The pieces of the frame module this check cannot derive for itself.  All
// three are frame-relative or subobject-relative exactly as `frameapi` reports
// them; `rectOffset` is subobject-relative and the frame-relative rect is
// `subobjectOffset + rectOffset`.
struct Relations {
    size_t subobjectOffset = 0;
    size_t rectOffset = 0;
    size_t visibleOffset = 0;
};

// Resolve every address above against the host module, or answer false and say
// why, having bound nothing.
//
// Requires `frameapi::Ready()`: the frame's layout and the plate's geometry are
// that module's measurement, and a frame class that moved would make every
// offset here a plausible answer to the wrong question.
bool Resolve(std::string& error);

// True when every check above passed.
bool Ready();

// What `Resolve` found.  Only meaningful once `Ready()`.
const Targets& Get();

// --- the runtime, translated -------------------------------------------------
//
// The small reads the two upstream functions need.  All of them operate on
// explicit `Targets`, so the host tests can drive hand-built offsets and keep
// "the offset is read" separate from "the offset is the one the check found".
// The convenience wrappers use `Get()` and are what the feature calls.

// `CSimpleTop::get()`: the pointer in the singleton cell.  Null when the cell
// has not been filled or the module is not ready.
inline void* TopOn(const Targets& targets) {
    if (targets.cell == nullptr) {
        return nullptr;
    }
    void* top = nullptr;
    std::memcpy(&top, targets.cell, sizeof top);
    return top;
}

inline void* Top() { return TopOn(Get()); }

// `TLayoutFrame::parent_` (upstream inherits it from `CScriptRegion`).
// A null frame answers null.
inline const void* ParentOn(const Targets& targets, const void* frame) {
    if (frame == nullptr) {
        return nullptr;
    }
    const void* parent = nullptr;
    std::memcpy(&parent, static_cast<const uint8_t*>(frame) +
                            targets.parentOffset,
                sizeof parent);
    return parent;
}

// `FrameCaptureState::isInCaptureTree`: frame is root or a descendant of it.
// A null root or frame answers false.
inline bool InCaptureTreeOn(const Targets& targets, const void* frame,
                            const void* root) {
    for (const void* it = frame; it != nullptr; it = ParentOn(targets, it)) {
        if (it == root) {
            return true;
        }
    }
    return false;
}

inline bool InCaptureTree(const void* frame, const void* root) {
    return InCaptureTreeOn(Get(), frame, root);
}

// `FrameCaptureState::isAncestorOfCaptureRoot`: a strict ancestor of root.  The
// walk starts at root's parent, so root is not its own ancestor.  A null root
// answers false (upstream dereferences it without a branch; the capture
// path only calls this while a root is set).
inline bool IsAncestorOfCaptureRootOn(const Targets& targets, const void* frame,
                                      const void* root) {
    if (root == nullptr) {
        return false;
    }
    for (const void* it = ParentOn(targets, root); it != nullptr;
         it = ParentOn(targets, it)) {
        if (it == frame) {
            return true;
        }
    }
    return false;
}

inline bool IsAncestorOfCaptureRoot(const void* frame, const void* root) {
    return IsAncestorOfCaptureRootOn(Get(), frame, root);
}

namespace detail {

inline uint32_t ReadU32At(const uint8_t* p) {
    uint32_t value = 0;
    std::memcpy(&value, p, sizeof value);
    return value;
}

inline void WriteU32At(uint8_t* p, uint32_t value) {
    std::memcpy(p, &value, sizeof value);
}

inline float ReadF32At(const uint8_t* p) {
    float value = 0.0f;
    std::memcpy(&value, p, sizeof value);
    return value;
}

inline const uint8_t* ReadPtrAt(const uint8_t* p) {
    const void* value = nullptr;
    std::memcpy(&value, p, sizeof value);
    return static_cast<const uint8_t*>(value);
}

inline uint8_t* MutableReadPtrAt(const uint8_t* p) {
    return const_cast<uint8_t*>(ReadPtrAt(p));
}

inline bool Terminal(const uint8_t* p) {
    return p == nullptr ||
           (reinterpret_cast<uintptr_t>(p) & kListTerminal) != 0;
}

}  // namespace detail

// `TSExplicitList<CSimpleFrame>::head()`, against a resolved `CSimpleTop`.
inline const void* FramesHeadOn(const Targets& targets, const void* top) {
    if (top == nullptr) {
        return nullptr;
    }
    const uint8_t* const list =
        static_cast<const uint8_t*>(top) + targets.framesListOffset;
    const uint8_t* const head =
        detail::ReadPtrAt(list + kListHeadOffset);
    return detail::Terminal(head) ? nullptr : head;
}

inline const void* FramesHead(const void* top) {
    return FramesHeadOn(Get(), top);
}

// `TSExplicitList<CSimpleFrame>::next(frame)`.
inline const void* FramesNextOn(const Targets& targets, const void* frame) {
    if (frame == nullptr) {
        return nullptr;
    }
    const uint8_t* const link = static_cast<const uint8_t*>(frame) +
                                targets.framesLinkOffset + kListNextOffset;
    const uint8_t* const next = detail::ReadPtrAt(link);
    return detail::Terminal(next) ? nullptr : next;
}

inline const void* FramesNext(const void* frame) {
    return FramesNextOn(Get(), frame);
}

// `CSimpleTop::markAllBatchesDirty`, upstream's four loops and no more.
// A null `top` does nothing, which is upstream's `get()`-returned-null
// arm made explicit.
inline void MarkAllBatchesDirtyOn(const Targets& targets, void* top) {
    if (top == nullptr) {
        return;
    }
    uint8_t* const self = static_cast<uint8_t*>(top);
    for (size_t i = 0; i < targets.strataCount; ++i) {
        uint8_t* const strata =
            detail::MutableReadPtrAt(self + targets.strataOffset + 8 * i);
        if (strata == nullptr) {
            continue;
        }
        detail::WriteU32At(strata + targets.strataBatchDirty, 1);
        const uint32_t topLevel =
            detail::ReadU32At(strata + targets.strataTopLevel);
        const uint32_t count =
            detail::ReadU32At(strata + targets.nodesCountOffset);
        const uint32_t nodes = topLevel < count ? topLevel : count;
        const uint8_t* const data =
            detail::ReadPtrAt(strata + targets.nodesDataOffset);
        if (data == nullptr) {
            continue;
        }
        for (uint32_t j = 0; j < nodes; ++j) {
            uint8_t* const node =
                detail::MutableReadPtrAt(data + 8 * static_cast<size_t>(j));
            if (node != nullptr) {
                detail::WriteU32At(
                    node + targets.nodeBatchDirty,
                    detail::ReadU32At(node + targets.nodeBatchDirty) |
                        targets.nodeBatchDirtyMask);
            }
        }
    }
    for (const uint8_t* frame = static_cast<const uint8_t*>(
             FramesHeadOn(targets, top));
         frame != nullptr; frame = static_cast<const uint8_t*>(
             FramesNextOn(targets, frame))) {
        if ((detail::ReadU32At(frame + targets.stateFlagsOffset) &
             targets.beingScrolled) != 0) {
            detail::WriteU32At(
                const_cast<uint8_t*>(frame) + targets.dirtyLayersOffset,
                detail::ReadU32At(frame + targets.dirtyLayersOffset) |
                    targets.dirtyLayersMask);
        }
    }
}

inline void MarkAllBatchesDirty(void* top) {
    MarkAllBatchesDirtyOn(Get(), top);
}

// The tree's bounds in window pixels.  `windowWidth`/`windowHeight` are the
// window's size and `aspectWidth`/`aspectHeight` are `aspectapi::Normal`'s two
// scales; the division is upstream's `ddcToNdc`, which divides.  The
// caller reads the scales once per capture because they change with the
// aspect ratio.
struct Size {
    float width = 0.0f;
    float height = 0.0f;
};

inline Size CaptureTreeSizeOn(const Targets& targets, const void* top,
                              const void* root, float windowWidth,
                              float windowHeight, float aspectWidth,
                              float aspectHeight) {
    if (top == nullptr || aspectWidth <= 0.0f || aspectHeight <= 0.0f) {
        return {};
    }
    bool any = false;
    float left = 0.0f;
    float right = 0.0f;
    float bottom = 0.0f;
    float topBound = 0.0f;
    for (const uint8_t* frame = static_cast<const uint8_t*>(
             FramesHeadOn(targets, top));
         frame != nullptr; frame = static_cast<const uint8_t*>(
             FramesNextOn(targets, frame))) {
        if (detail::ReadU32At(frame + targets.visibleOffset) == 0) {
            continue;
        }
        if (!InCaptureTreeOn(targets, frame, root)) {
            continue;
        }
        const uint8_t* const rect = frame + targets.subobjectOffset +
                                    targets.rectOffset;
        const float rBottom = detail::ReadF32At(rect);
        const float rLeft = detail::ReadF32At(rect + 4);
        const float rTop = detail::ReadF32At(rect + 8);
        const float rRight = detail::ReadF32At(rect + 0xC);
        if (rRight <= rLeft || rTop <= rBottom) {
            continue;
        }
        if (!any) {
            left = rLeft;
            right = rRight;
            bottom = rBottom;
            topBound = rTop;
            any = true;
            continue;
        }
        if (rLeft < left) {
            left = rLeft;
        }
        if (rRight > right) {
            right = rRight;
        }
        if (rBottom < bottom) {
            bottom = rBottom;
        }
        if (rTop > topBound) {
            topBound = rTop;
        }
    }
    if (!any) {
        return {};
    }
    return {((right - left) / aspectWidth) * windowWidth,
            ((topBound - bottom) / aspectHeight) * windowHeight};
}

inline Size CaptureTreeSize(const void* top, const void* root,
                            float windowWidth, float windowHeight,
                            float aspectWidth, float aspectHeight) {
    return CaptureTreeSizeOn(Get(), top, root, windowWidth, windowHeight,
                             aspectWidth, aspectHeight);
}

// `CSimpleTop::onLayerRender`'s x64 signature.  Upstream hooks it as
// `void(CSimpleTop*, thiscall)`; on x64 it is one pointer argument.  §51 calls
// it directly between the two dirty passes.
using OnLayerRenderFn = void (*)(void* top);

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
// The numbers compared rather than derived are upstream's four constants
// (`kStrataCount`, `kDirtyLayers`, `kBeingScrolled`, `kTopLevel`), the
// TSList/TSBaseArray relationships (list stride 0x18, link stride 0x10, count
// before data by four), and the two immediate ranges the constructor's list
// initialisers use.  The addresses, every field offset and both masks are
// measured.
bool CheckIn(const Image& image, const Relations& relations, BodyLookup body,
             Targets& out, std::string& error);

}  // namespace captureapi

#endif  // WAYSTONE_CLIENT_CAPTURE_API_H_
