// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// The frame reads behind `Entry`'s geometry helpers -- see `plate_motion.h` for
// what the entry is and which of its fields are still to come.
//
// Every read here goes through `frame_api`'s measured offsets:
//
//     ndc_proj_.x/.y   [plate + Targets::positionOffset], two floats
//     dims_.x/.y       [plate + subobjectOffset + Geometry::width/height]
//     scale_           [plate + subobjectOffset + Geometry::layoutScale]
//
// except `isTransparent()`, which reads `CSimpleFrame::alpha_self_` at
// `nameplateapi::Targets::alphaSelfOffset` -- §36 measured that byte from the
// setters that compare and store it, and `frame_api` does not carry the number.
// Upstream reads the same three geometry fields as members of
// `CGNamePlateFrame`;
// the x64 client keeps them in a base subobject, which is why the second and
// third are addressed off `subobjectOffset` rather than off the frame.  §28
// derived each displacement; this file does not add one of its own.
//
// The `frameapi::Ready()` guard is the plugin's addition, and it is a guard
// against a *misread*, not a behaviour upstream has: before `Resolve`
// succeeds, `Targets` is all zeros, and reading "the position" at offset zero
// would read the frame's vtable pointer as two floats.  A client that cannot
// be bound therefore answers a zero-sized, zero-position plate -- which keeps
// the arithmetic finite -- rather than a plausible-looking number computed from
// an address.  The pass that calls these helpers is gated on the same resolve.
//
// Upstream's accessors are inline members; these are out of line because
// the reads belong next to `frame_api.h` and the header should not carry the
// binding.  Every expression below is upstream's, transcribed.

#include "features/plate_motion.h"

#include "client/aspect_api.h"
#include "client/frame_api.h"
#include "client/nameplate_api.h"

#include <algorithm>
#include <cmath>
#include <cstring>

namespace nameplates {
namespace {

// Upstream's `ptr->ndc_proj_`, as the first two of the three floats the
// reposition reads.  The third (`depth_z_`) belongs to the placement call and
// is read where it is used, not here.
Vec2f Projected(const void* plate) {
    Vec2f value{};
    if (plate == nullptr || !frameapi::Ready()) {
        return value;
    }
    std::memcpy(&value,
                static_cast<const uint8_t*>(plate) +
                    frameapi::Get().positionOffset,
                sizeof value);
    return value;
}

// Upstream's `ptr->dims_ * ptr->CLayoutFrame::scale_`.  `dims_` is the
// width/height pair, and both are in the layout subobject; the scale is a
// third field in the same subobject.  Each is read through the measured
// displacement rather than assumed adjacent.
Vec2f PlateSize(const void* plate) {
    if (plate == nullptr || !frameapi::Ready()) {
        return {};
    }
    const frameapi::Targets& t = frameapi::Get();
    const uint8_t* const subobject =
        static_cast<const uint8_t*>(plate) + t.subobjectOffset;

    float width = 0.0f;
    float height = 0.0f;
    float scale = 0.0f;
    std::memcpy(&width, subobject + t.geometry.width, sizeof width);
    std::memcpy(&height, subobject + t.geometry.height, sizeof height);
    std::memcpy(&scale, subobject + t.geometry.layoutScale, sizeof scale);
    return Vec2f{width * scale, height * scale};
}

}  // namespace

// Upstream's `ptr->alpha_self_ == 0`, one byte at §36's displacement.
// The guard is the same kind as `Projected`'s and answers the other way: an
// unbound frame or an unresolved module is "not transparent", so the stack
// cannot skip every plate because a reading failed.
bool Entry::isTransparent() const {
    if (plate == nullptr || !nameplateapi::Ready()) {
        return false;
    }
    uint8_t alpha = 0;
    std::memcpy(&alpha,
                static_cast<const uint8_t*>(plate) +
                    nameplateapi::Get().alphaSelfOffset,
                sizeof alpha);
    return alpha == 0;
}

Vec2f Entry::tar() const { return Projected(plate) + target_offset; }

Vec2f Entry::vis() const { return Projected(plate) + shown_offset; }

Vec2f Entry::size() const { return PlateSize(plate); }

float Entry::layoutScale() const {
    if (plate == nullptr || !frameapi::Ready()) {
        return 0.0f;
    }
    float scale = 0.0f;
    std::memcpy(&scale,
                static_cast<const uint8_t*>(plate) +
                    frameapi::Get().subobjectOffset +
                    frameapi::Get().geometry.layoutScale,
                sizeof scale);
    return scale;
}

// The third float of the position triple.  `Projected` reads the first two;
// this is the one upstream's class names `depth_z_` beside them.
float Entry::depthZ() const {
    if (plate == nullptr || !frameapi::Ready()) {
        return 0.0f;
    }
    float depth = 0.0f;
    std::memcpy(&depth,
                static_cast<const uint8_t*>(plate) +
                    frameapi::Get().positionOffset + 2 * sizeof(float),
                sizeof depth);
    return depth;
}

float Entry::getTopNdc(float perc) const {
    return Projected(plate).y + size().y * 0.5f * perc;
}

float Entry::getBotNdc(float perc) const {
    return Projected(plate).y - size().y * 0.5f * perc;
}

float Entry::getAvgWFor(const Entry* e, float perc) const {
    return (size().x + e->size().x) * 0.5f * perc;
}

float Entry::getAvgHFor(const Entry* e, float perc) const {
    return (size().y + e->size().y) * 0.5f * perc;
}

float Entry::getReqYFor(const Entry* e, float perc) const {
    return tar().y + getAvgHFor(e, perc) - Projected(e->plate).y;
}

float Entry::getReqXFor(const Entry* e) const { return tar().x - e->tar().x; }

float Entry::getReqDxFor(const Entry* e) const {
    return std::abs(getReqXFor(e));
}

float Entry::getProximity(const Entry* e, float bx, float by) const {
    const Vec2f gap = tar() - e->tar();
    return std::clamp(
        std::min(std::abs(gap.x) / getAvgWFor(e, bx),
                 std::abs(gap.y) / getAvgHFor(e, by)),
        0.0f, 1.0f);
}

bool Entry::resolvePush(const Entry* e, float sep, float hyst) const {
    const bool within_band =
        (e->tar().y > getBotNdc(sep * (hyst + 1.0f)) + target_offset.y) &&
        (e->tar().y < getTopNdc(sep * (hyst + 1.0f)) + target_offset.y);
    const bool crossing =
        e->getBotNdc() + e->stack_offset.y > getTopNdc() + target_offset.y &&
        e->getBotNdc() + e->target_offset.y < getTopNdc() + target_offset.y;
    return within_band || crossing;
}

bool Entry::isAt(Vec2f offset) const {
    // `< kEps4f`, not `<=`: upstream's own comparison, and the reason a
    // settled offset of exactly the epsilon is still "not there".
    return std::abs(stack_offset.x - offset.x) < kEps4f &&
           std::abs(stack_offset.y - offset.y) < kEps4f;
}

// `NamePlateEntry.cpp:12-26`.  A frozen entry's target is the pinned position,
// and the pull accumulator is spent: the stack continues from the pin when the
// freeze releases, not from where the pull left off.
void Entry::freshState(float settle, float pull_distance) {
    if (hasState(State::eIsFrozen)) {
        target_offset = freeze_pos - Projected(plate);
        accum_x = 0.0f;
        push_count = 0;
        return;
    }
    const float max_pull = size().x * pull_distance;
    accum_x += (0.0f - accum_x) * settle;
    target_offset.y += (0.0f - target_offset.y) * settle;
    target_offset.x = std::clamp(
        (push_count > 1) ? accum_x / static_cast<float>(push_count) : accum_x,
        -max_pull, max_pull);
    push_count = 0;
}

// `NamePlateEntry.cpp:56-63`.  The guard is upstream's: a pull is only
// added when this entry has not been pushed this pass, or when the push agrees
// with the side its own offset is already on.  The two `signbit` calls are why
// `+0.0f` counts as the positive side.
void Entry::pull(Entry* e, float dx, float band_x, float scale) const {
    const float req_x = getReqXFor(e);
    if (push_count == 0 || std::signbit(target_offset.x) == std::signbit(req_x)) {
        e->accum_x +=
            scale * req_x *
            std::pow(std::clamp(1.0f - (dx / getAvgWFor(e, band_x)), 0.0f, 1.0f), 1.5f);
        e->push_count++;
    }
}

// `NamePlateEntry.cpp:65-123`.  The clamp of `target_offset` to a fraction of
// the plate's own size is here, before the resync, exactly where upstream
// puts it: a resync copies the already-bounded target.  `shown_offset` is a
// display-only copy -- the screen clamp must not feed back into the animated
// state, or a plate at the edge would ratchet its way inward.
void Entry::updVis(const MotionParams& p) {
    if (hasState(State::eIsFrozen)) {
        momentum = Vec2f{};
        shown_offset = stack_offset = smooth_target = commit_target = target_offset =
            freeze_pos - Projected(plate);
        return;
    }
    const Vec2f max = size() * p.max_offset;
    target_offset = Rectf{0.0f, -max.x, max.y, max.x}.clamp(target_offset);
    if (hasState(State::eIsResync)) {
        setState(State::eIsResync, false);
        momentum = Vec2f{};
        stack_offset = smooth_target = commit_target = target_offset;
    }

    // The axes only couple through these two predicates, and both are
    // two-dimensional on purpose: `resting` is "the stack is at the projected
    // position", `settled` is "it is at the target".  Testing an axis alone
    // would let one axis snap while the other is still travelling.
    const bool resting = isAt({});
    const bool settled = isAt(target_offset);
    for (size_t i = 0; i < 2; ++i) {
        const float gap = target_offset[i] - commit_target[i];
        const float want =
            std::abs(gap) > kEps4f ? (gap > 0.0f ? 1.0f : -1.0f) : 0.0f;
        float& mom = momentum[i];
        if (resting) {
            mom = want;
        } else {
            const float rate = (want * mom < 0.0f) ? 1.0f : p.speed[i] * 0.025f;
            mom += (want - mom) * std::clamp(rate * p.inertia * p.delta, 0.0f, 1.0f);
        }

        if (!settled) {
            commit_target[i] +=
                (target_offset[i] - commit_target[i]) *
                std::clamp(10.0f * std::abs(mom) * p.delta, 0.0f, 1.0f);
        } else {
            commit_target[i] = target_offset[i];
            mom *= std::pow(0.1f, p.delta * kTunedFps);
        }

        smooth_target[i] +=
            (commit_target[i] - smooth_target[i]) *
            (1.0f - std::exp(-p.speed[i] * std::abs(mom) * p.delta));

        const float step = perFrame(p.gain[i] * std::abs(mom * mom * mom), p.delta);
        const float d = smooth_target[i] - stack_offset[i];
        stack_offset[i] = std::abs(d) > kEps4f
                              ? stack_offset[i] + d * std::clamp(step, 0.0f, 1.0f)
                              : smooth_target[i];
    }

    // Display only; see the comment above.
    shown_offset = stack_offset;
    if (p.clamp && aspectapi::Ready()) {
        // Anchored at the top center, screen extents follow the aspect ratio.
        // The plugin's `Ready()` is the one departure from upstream: its
        // two globals always exist, this plugin's setter can fail to resolve.
        const aspectapi::Normal normal = aspectapi::AspectNormal();
        const Vec2f screen{normal.width, normal.height};
        const Vec2f dims = size();
        const Vec2f projected = Projected(plate);
        Rectf lim{-10000.0f, -10000.0f, screen.y - p.ceil.y - projected.y, 10000.0f};
        if (p.all_edges) {
            lim.min_y = p.ceil.y + dims.y - projected.y;
            lim.min_x = p.ceil.x + dims.x * 0.5f - projected.x;
            lim.max_x = screen.x - p.ceil.x - dims.x * 0.5f - projected.x;
        }
        shown_offset = lim.clamp(stack_offset);
    }
}

// `NamePlateEntry.cpp:125-147`.  `hovered && !eIsFresh`: a plate that has just
// appeared is not caught by the cursor until a pass has placed it, which is
// what keeps a plate from pinning at a position the cursor merely happened to
// be over.  Already frozen, hovering only extends the grace period -- it must
// not rewrite `freeze_pos`, or a plate under the cursor would follow it.
void Entry::updateFreeze(bool hovered, bool release_now, uint64_t ms, float grace) {
    if (hovered && !hasState(State::eIsFresh)) {
        if (!hasState(State::eIsFrozen)) {
            freeze_pos = drawn;  // mid-slide too; picks up where it is
            setState(State::eIsFrozen, true);
            setState(State::eIsSliding, false);
        }
        grace_end = ms + static_cast<uint64_t>(grace * 1000.0f);
        return;
    }
    if (!hasState(State::eIsFrozen) || (!release_now && ms < grace_end)) {
        return;
    }

    // Stacking resumes from the pinned spot: restarting from home would lose
    // the plate's place in the stack, so the release seeds every offset with
    // the pin and lets the next `updVis` resync.
    momentum = Vec2f{};
    slide_from = freeze_pos - Projected(plate);
    commit_target = target_offset = smooth_target = stack_offset = slide_from;
    accum_x = 0.0f;
    push_count = 0;
    slide_time = 0.0f;
    setState(State::eIsFrozen, false);
    setState(State::eIsSliding, true);
    setState(State::eIsResync, true);
}

// `NamePlateEntry.cpp:149-162`.  The slide is `smoothstep(t^2(3-2t))` between
// the released offset and the current visible one, in *offset* space so the
// interpolation follows the unit as the camera moves.
Vec2f Entry::place(float slide_duration, float delta) {
    Vec2f pos = vis();
    if (hasState(State::eIsSliding)) {
        slide_time += delta;
        const float t =
            slide_duration > 0.0f ? std::min(slide_time / slide_duration, 1.0f) : 1.0f;
        if (t >= 1.0f) {
            setState(State::eIsSliding, false);
        } else {
            pos = Projected(plate) + slide_from +
                  (shown_offset - slide_from) * (t * t * (3.0f - 2.0f * t));
        }
    }
    drawn = pos;
    return pos;
}

}  // namespace nameplates
