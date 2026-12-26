// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// Upstream's `plateAlpha_site` (`NamePlates.cpp:146-203`): the decision
// that gives a plate frame its alpha, translated out of the client's own code
// and into a function this plugin can call.
//
// **What upstream replaces.**  In 32-bit the client decides a nameplate's
// alpha with a guarded pair of pushes -- `push 0xFF` for the locked target and
// `push 0x7F` for everything else, with the guard comparing the unit's GUID
// against `object_mgr::getTargetGuid()`.  Upstream's `plateAlpha_site`
// detours the whole sequence, ignoring the pushes the client would have made,
// and pushes the answer of a lambda instead.  That lambda is upstream's
// *entire* alpha model: target priority, the non-target floor, the occlusion
// scale, the first-frame fresh gate and the interpolation toward the target.
//
// **What the x64 client looks like.**  The same decision is one block, and its
// shape is `nameplate_api.h`'s four addresses: a `test rax, rax`, the locked
// target compared against the unit's entry, and two arms that differ only in
// the byte they hand the frame's setter.  The plugin's hook overwrites the first
// five bytes of that block and runs `DecideAlpha`; `BuildAlphaStub` writes the
// jump back into the block's own continuation.
//
// **Why this takes plain inputs and not a client.**  The lambda asks the game
// four questions: `CGNamePlateFrame::focus`, `CGCamera`/`math::trace`,
// `game_ui::inCombatLockdown()` and the world frame.  They arrive as
// `AlphaInputs::is_focus`, `occluded`, `in_combat` and
// `have_world_frame`/`scene_time`, because a decision that answered them
// itself would silently replace "not bound yet" with a behaviour.  The caller
// supplies the client's answer where it can read one: `is_focus` is
// `focusapi::IsFocus(plate)` -- upstream's equality over §44's cell --
// `occluded` is `cameraapi::Occluded(world_frame, unit)` -- the camera
// pointer, the unit's height and the client's own trace -- `in_combat` is
// `combata::InCombatLockdown` (§43), and the world frame comes from
// `worldapi`.  The focus question only arises when there is no locked target,
// as in upstream.
//
// The interpolation is upstream's, expression for expression:
//
//     current = plate->alpha_self_
//     delta   = target_alpha - current
//     step    = delta * perFrame(s.alpha_speed, wf ? sceneDelta(wf) : 1/60)
//     next    = current + (|step| < 1 ? copysign(1, delta) : step)
//
// with the two early returns -- already at the target, and arrived at it this
// frame -- preserved in their order.  The overshoot test after them is kept
// even though the numbers here make it unreachable; it is upstream's
// guard against a gain the CVar bounds could change.
#pragma once

#include <cstddef>
#include <cstdint>

#include "client/client_api.h"
#include "features/nameplate_settings.h"

namespace nameplates {

// The lambda's inputs, at the point where it would read them.
//
// `is_focus` is `plate == CGNamePlateFrame::focus`, asked only when there is
// no locked target -- upstream's own `target_guid != 0 ? ... : ...`.
// `occluded` is upstream's camera-and-trace block folded to its answer:
// true means a camera existed *and* `math::trace` hit.  `opaque` is the
// frame's `_pad[0]`; upstream skips occlusion for a plate an addon has
// already made opaque.
struct AlphaInputs {
    // `plate->alpha_self_`, the byte the current frame's interpolation starts
    // from.  Unused when `fresh` is set, as in upstream.
    uint8_t current = 255;

    // `plate->isFresh()`: the first frame a plate is drawn, which takes the
    // target without interpolating.  The caller clears the byte when the
    // decision says to -- upstream's `setFresh(false)`.
    bool fresh = false;

    // `unit->getGuid()`, and `object_mgr::getTargetGuid()`.
    guid_t guid = 0;
    guid_t target_guid = 0;

    // The focus question, asked of `focusapi::IsFocus` and answered from the
    // client's cell (§44), and the folded camera-and-trace and combat answers
    // the caller reads with `cameraapi` and `combata`; see the file comment.
    bool is_focus = false;
    bool occluded = false;
    bool in_combat = false;
    bool opaque = false;

    // `CGWorldFrame::get() != nullptr` and its `scene_time_`.  Upstream
    // reads the frame only when it exists; a null one falls back to a 60 fps
    // step.
    bool have_world_frame = true;
    float scene_time = 0.0f;
};

// The answer, plus the one write upstream makes on the way: a fresh
// plate's byte is cleared whether or not the alpha moves, and the caller owns
// the write because only it has the frame.
struct AlphaDecision {
    uint8_t alpha = 255;
    bool clear_fresh = false;
};

// Upstream's lambda, whole.
AlphaDecision DecideAlpha(const Settings& s, const Derived& d, const AlphaInputs& in);

// The machine code the alpha hook jumps to.  It is hand-written rather than a
// compiled function because it has to run *inside* the client's frame method:
// it receives the unit in `rax` and the frame in `rdi`, calls `decide`, and
// leaves the answer in `dl` before jumping to `continuation`.
//
//     sub  rsp, 0x20          ; shadow space, and 16-byte alignment kept
//     mov  rcx, rax           ; the unit, the decision's first argument
//     mov  rdx, rdi           ; the frame, its second
//     mov  rax, decide
//     call rax
//     add  rsp, 0x20
//     mov  dl, al             ; the answer the shared arm expects in dl
//     mov  r11, continuation
//     jmp  r11
//
// 41 bytes.  `rsp` is 16-byte aligned at the block (every `call` in the client
// is made from that alignment), and 0x20 is a multiple of 16, so the callee
// sees the ABI's rsp % 16 == 8.  The nonvolatile registers the block depends on
// are untouched: `rbx` (the unit, which the continuation still tests), `rdi`
// (the frame), and `xmm9` (the elapsed time) are all preserved by the compiled
// callee.  The volatile registers the stub itself clobbers -- `rax`, `rcx`,
// `rdx`, `r11` -- are already clobbered by the `setAlpha` call the block makes
// unconditionally, so nothing can be live in them across this point.
inline constexpr size_t kAlphaStubSize = 41;

// Write exactly `kAlphaStubSize` bytes to `out`.  `decide` and `continuation`
// are absolute addresses, placed as `mov r64, imm64`; the caller is
// responsible for making the block reachable to the stub and publishing it to
// the instruction cache.
void BuildAlphaStub(uint8_t* out, uint8_t (*decide)(void*, void*),
                    const void* continuation);

}  // namespace nameplates
