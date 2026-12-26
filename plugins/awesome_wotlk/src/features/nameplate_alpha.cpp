// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// The alpha decision and the stub that carries it back into the client.
// `nameplate_alpha.h` states the translation and the byte layout; this file is
// the arithmetic and the writes.
#include "features/nameplate_alpha.h"

#include <algorithm>
#include <cmath>
#include <cstring>

namespace nameplates {

namespace {

// The stub's instructions, kept as byte runs so the host can compare against
// the same sequence rather than parsing a compiled function.  The comment on
// `kAlphaStubSize` in the header is the authoritative listing; these are its
// instructions one at a time.
constexpr uint8_t kSubRsp20[] = {0x48, 0x83, 0xEC, 0x20};
constexpr uint8_t kMovRcxRax[] = {0x48, 0x89, 0xC1};
constexpr uint8_t kMovRdxRdi[] = {0x48, 0x89, 0xFA};
constexpr uint8_t kMovRaxImm[] = {0x48, 0xB8};
constexpr uint8_t kCallRax[] = {0xFF, 0xD0};
constexpr uint8_t kAddRsp20[] = {0x48, 0x83, 0xC4, 0x20};
constexpr uint8_t kMovDlAl[] = {0x8A, 0xD0};
constexpr uint8_t kMovR11Imm[] = {0x49, 0xBB};
constexpr uint8_t kJmpR11[] = {0x41, 0xFF, 0xE3};

template <size_t N>
void Emit(uint8_t*& p, const uint8_t (&bytes)[N]) {
    std::memcpy(p, bytes, N);
    p += N;
}

}  // namespace

AlphaDecision DecideAlpha(const Settings& s, const Derived& d,
                          const AlphaInputs& in) {
    // `target_guid != 0 ? unit->getGuid() == target_guid
    //                   : plate == CGNamePlateFrame::focus`
    const bool is_target_or_mouse_over =
        in.target_guid != 0 ? in.guid == in.target_guid : in.is_focus;

    uint8_t target_alpha = 255;
    if (in.target_guid != 0 && !is_target_or_mouse_over) {
        target_alpha = d.non_target_alpha;
    }

    // Upstream's occlusion block.  Its first three conditions are the
    // settings', the fourth is the frame's own opaque flag, and the last two
    // are the camera existing and the trace hitting -- folded into
    // `in.occluded`, which the caller answers with `cameraapi::Occluded` over
    // the world frame and the unit.  The mode comparison is written out rather
    // than inverted so that a new
    // `OcclusionMode` member would fall to upstream's eAlways arm, as the
    // cast-and-compare does there.
    if (!is_target_or_mouse_over && d.occlusion_on &&
        (static_cast<OcclusionMode>(s.occlusion_mode) == OcclusionMode::eAlways ||
         !in.in_combat) &&
        !in.opaque && in.occluded) {
        if (d.occlude_up) {
            target_alpha = std::min(target_alpha, d.occlusion_cap);
        } else {
            target_alpha = static_cast<uint8_t>(
                static_cast<float>(target_alpha) * d.occlusion_scale);
        }
    }

    AlphaDecision out;
    if (in.fresh) {
        out.alpha = target_alpha;
        out.clear_fresh = true;
        return out;
    }

    const auto current = static_cast<float>(in.current);
    const float delta = static_cast<float>(target_alpha) - current;
    if (std::abs(delta) < 0.5f) {
        out.alpha = target_alpha;
        return out;
    }

    const float frame_delta =
        in.have_world_frame ? sceneDelta(in.scene_time) : 1.0f / kTunedFps;
    const float step = delta * perFrame(s.alpha_speed, frame_delta);
    const float next_alpha =
        current + (std::abs(step) < 1.0f ? std::copysign(1.0f, delta) : step);

    if (std::abs(static_cast<float>(target_alpha) - next_alpha) < 1.0f) {
        out.alpha = target_alpha;
        return out;
    }
    const bool overshoot = (delta > 0.0f && next_alpha > target_alpha) ||
                           (delta < 0.0f && next_alpha < target_alpha);
    out.alpha = overshoot ? target_alpha : static_cast<uint8_t>(next_alpha);
    return out;
}

void BuildAlphaStub(uint8_t* out, uint8_t (*decide)(void*, void*),
                    const void* continuation) {
    static_assert(sizeof(void*) == 8, "the stub is x86-64");
    static_assert(kAlphaStubSize == 41, "the layout below is 41 bytes");

    uint8_t* p = out;
    Emit(p, kSubRsp20);
    Emit(p, kMovRcxRax);   // the unit
    Emit(p, kMovRdxRdi);   // the frame
    Emit(p, kMovRaxImm);
    const uint64_t fn = reinterpret_cast<uint64_t>(decide);
    std::memcpy(p, &fn, sizeof fn);
    p += sizeof fn;
    Emit(p, kCallRax);
    Emit(p, kAddRsp20);
    Emit(p, kMovDlAl);
    Emit(p, kMovR11Imm);
    const uint64_t back = reinterpret_cast<uint64_t>(continuation);
    std::memcpy(p, &back, sizeof back);
    p += sizeof back;
    Emit(p, kJmpR11);
}

}  // namespace nameplates
