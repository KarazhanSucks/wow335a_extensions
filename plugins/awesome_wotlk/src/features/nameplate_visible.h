// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// Upstream's `isVisible` replacement (`NamePlates.cpp:48-75`): whether a
// unit's plate exists at all, and the screen test the clamp modes are built on.
//
// **What upstream replaces.**  `CGUnit_C::isVisible` asks the world frame
// for a plate's screen position and answers whether the unit should have a
// plate.  The 32-bit client's body is three steps: `getNamePosition` into a
// local, `fadd dword [0x009FC830]` to raise it by the client's own 0.6666667,
// and `CGWorldFrame::getScreenCoords` with an out position and an `int mask`.
// Upstream replaces the whole function, keeps the position and the
// placement but takes the placement from `nameplatePlacement`, and then makes
// a decision the client never makes: a plate that is off-screen may stay alive
// (clamped to an edge) instead of disappearing.
//
// **The decision, condition for condition**, as upstream writes it:
//
//     if (getScreenCoords(&world_pos, out, &mask))              return true;
//     if (mask > 0) {
//         margin = ndcToDdc({kDefaultWidth/2, kDefaultHeight/2});
//         if (out->x >= -margin.x && out->x <= wf->width  + margin.x &&
//             out->y >= -margin.y && out->y <= wf->height + margin.y)
//                                                               return true;
//     }
//     if (!clampsUnit(unit))                                    return false;
//     switch (clampMode()) {
//         case eAll:
//         case eBoss:       return mask == 7;
//         case eAllEdges:
//         case eBossEdges:  return mask > 0;
//         default:          return false;
//     }
//
// where
//
//     clampsUnit(unit) =
//         clampMode() != eDisabled &&
//         clampFilterPasses(unit->getGuid(), getTargetGuid(), inCombatLockdown()) &&
//         clampsRank([unit] { return unit->getCreatureRank(); });
//
// The first `true` is the client's own answer and needs no policy.  The second
// is upstream's "a plate whose anchor is only just outside the viewport
// is still shown": `mask > 0` means the callee's first comparison passed
// (x >= 0), and the margin extends every edge by half a default plate so the
// text, not the anchor, has to leave the screen.  The third is the clamp
// policy proper: the mask bit vocabulary is `visible_api.h`'s, and `mask == 7`
// is upstream's `eAll`/`eBoss` state -- inside the left, top and right
// edges and below the bottom, which is the one an edge clamp can pull back in.
//
// **Why the maths is spelled out here and not ported as a formula.**
// `math::ndcToDdc` is `ndc * aspectNormal()` component-wise
// (`Math.h:10`, `Primitives.h:68`), so the margin is
// `{0.05f * normal.width, 0.0125f * normal.height}`.  Upstream's half
// plate is `CGNamePlateFrame::kDefaultWidth / 2` and `kDefaultHeight / 2`,
// and the two constants are repeated here rather than bound: they are
// `static constexpr` in the client's own header (`CGNamePlateFrame.h:18-19`),
// not a field of any object, so there is nothing in the image to read them
// from.  A release that changed them would change upstream's margin
// too, and the plugin would have to be brought along with it.
//
// **What the client supplies, and what it does not.**  `screen_visible`, the
// four mask bits, the out position and the world frame's rect all come from
// one call -- `visibleapi::GetScreenCoords` and `visibleapi::RectExtents`.
// `clampsUnit`'s three questions are `clientapi::EntryGuid`,
// `nameplateapi::TargetGuid()` and `combata::InCombatLockdown`, and the rank is
// `rankapi::GetCreatureRank`.  They arrive as values because a decision that
// answered them itself would silently replace "not bound yet" with a
// behaviour; the caller in `nameplate.cpp` is where the binding is visible.
//
// **The stub.**  On seven of the nine releases this plugin tracks, the client
// inlined the visibility block into `NamePlateVisible`'s body and the block is
// not a function to hook.  The plugin replaces the five-byte
// `lea rdx,[rsp+d]` before the name-position call with a jump to a stub; the
// stub runs `VisibleForUnit` and jumps to the block's own continuation or its
// shared false arm.  The layout is `BuildVisibleStub`'s; the reason it has to
// spill is that the stub writes the three argument registers while reading the
// registers the client kept the arguments in, and those sets may overlap on a
// release this plugin has not seen.  Storing first and loading after makes the
// stub independent of the client's register allocation.
#pragma once

#include <cstddef>
#include <cstdint>

#include "client/client_api.h"
#include "client/rank_api.h"
#include "features/nameplate_settings.h"

namespace nameplates {

// `CGNamePlateFrame::kDefaultWidth` and `kDefaultHeight`
// (`CGNamePlateFrame.h:18-19`), the plate upstream's margin is half of.
inline constexpr float kPlateDefaultWidth = 0.1f;
inline constexpr float kPlateDefaultHeight = 0.025f;

// The decision's inputs, at the point where it would read them.
struct VisibleInputs {
    // `getScreenCoords(&world_pos, out, &mask)`'s answer.  True ends the
    // decision before any policy; it is the client's own word.
    bool screen_visible = false;

    // The four bits, `visible_api.h`'s vocabulary.  Read only when the first
    // answer was false; `mask > 0` is upstream's edge margin gate and
    // `mask == 7` its `eAll`/`eBoss` gate.
    int mask = 0;

    // `out->x` and `out->y`, and the world frame's
    // `rect_.right - rect_.left`, `rect_.top - rect_.bottom`.  The mask and
    // the position come from the same call, so a positive mask means these
    // three floats were written.
    float x = 0.0f;
    float y = 0.0f;
    float rect_width = 0.0f;
    float rect_height = 0.0f;

    // `aspectapi::AspectNormal()`: the client's aspect ratio correction, which
    // `ndcToDdc` multiplies the half plate by.
    float aspect_width = 1.0f;
    float aspect_height = 1.0f;

    // `clampsUnit`'s three questions, read by the caller.
    guid_t guid = 0;
    guid_t target_guid = 0;
    bool in_combat = false;
    rankapi::CreatureRank rank = rankapi::eRankNormal;
};

// Upstream's replacement, whole.  `s` is `Settings::makeVisible()` -- the
// three CVars this decision reads -- and the answer is the bool the client's
// `isVisible` returns.
bool DecideVisible(const Settings& s, const VisibleInputs& in);

// The machine code the inlined shape jumps to, and its length in bytes.
//
//     sub  rsp, 0x40            ; 16-byte alignment kept, and clear of the
//     mov  [rsp+0x20], unit     ;   client's frame
//     mov  [rsp+0x28], frame
//     mov  [rsp+0x30], out
//     mov  rcx, [rsp+0x20]      ; the decision's three arguments
//     mov  rdx, [rsp+0x28]
//     mov  r8,  [rsp+0x30]
//     mov  rax, decide
//     call rax
//     add  rsp, 0x40
//     test al, al
//     jne  .visible
//     mov  rax, deny
//     jmp  rax
//   .visible:
//     mov  rax, continuation
//     jmp  rax
//
// 78 bytes.  `rsp` is 16-byte aligned at the patch site -- the site is the
// `lea` immediately before a `call`, and the function's prologue has already
// subtracted a multiple of 16 -- so 0x40 keeps the alignment and the compiled
// callee sees the ABI's `rsp % 16 == 8`.  The spills live above the callee's
// 32-byte shadow space and below the client's frame, so the callee cannot
// overwrite them and the client's locals are untouched.
//
// Nothing needs restoring after the call.  The continuation's live values are
// the block's nonvolatile registers -- the unit, the world frame and the out
// pointer, which the compiled callee preserves -- and every volatile register
// is already dead there: the client's own `getScreenCoords` call clobbers the
// same set before the continuation runs.  The `test al, al` before the branch
// is the one the client's own block performs, so `al` is 1 on the visible arm
// and 0 on the false arm, as both destinations expect.
inline constexpr size_t kVisibleStubSize = 78;

// Write exactly `kVisibleStubSize` bytes to `out`.  `decide` and the two
// destinations are absolute addresses, placed as `mov r64, imm64`; the caller
// is responsible for making the site reachable to the stub and publishing it
// to the instruction cache.  The three register indices are the ones
// `visibleapi::Targets` derived from the client's own `mov`s, so no release's
// allocation is baked into this file.
void BuildVisibleStub(uint8_t* out, bool (*decide)(void*, void*, clientapi::Vec3f*),
                      const void* continuation, const void* deny,
                      uint8_t unit_register, uint8_t world_frame_register,
                      uint8_t out_register);

}  // namespace nameplates
