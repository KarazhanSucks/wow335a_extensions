// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// The camera, the world trace, and the movement height upstream's
// occlusion question is built from.
//
// §40 left `AlphaForUnit` answering `in.occluded = false` because the three
// client facts behind upstream's block had no binding.  This module binds
// them.  Upstream's block (`NamePlates.cpp:159-178`) is:
//
//     if (!is_target_or_mouse_over && d.occlusion_on && ... && !plate->isOpaque()) {
//         if (CGCamera* camera = CGCamera::get{}()) {
//             Vec3f hit_point;
//             float dist = 1.0f;
//             Vec3f start = camera->pos_;
//             Vec3f end;
//             unit->getPosition(end);
//             end.z += unit->movement_.bounding_height_ * 0.666f;
//             if (math::trace(start, end, CGWorldFrame::kWorldTraceHitFlags,
//                             hit_point, dist)) { ... }
//         }
//     }
//
// Nothing in that block can be found by its 32-bit address, and none of the
// four facts is named at a call site.  What the x64 client does state about
// itself is used instead, and the 32-bit client is the answer key:
//
//   * `CGCamera::get{}()` is `CGWorldFrame::GetActiveCamera()`, which wowdecomp
//     writes as `s_currentWorldFrame ? s_currentWorldFrame->m_camera : nullptr`
//     (`WorldFrame.cpp:139-145`; `m_camera` is at +0x7E20 in
//     `WorldFrame.h:153`).  The getter is inlined on x64, so there is no
//     out-of-line copy to bind: the frame pointer is `worldapi`'s static, and
//     the camera offset is read out of the constructor that stores the camera
//     it has just built (`[frame+0x8000]` on every release measured).
//
//   * `CSimpleCamera::pos_` is +0x08 on 32-bit (`CSimpleCamera.h:18`), three
//     floats before `near_clip_` at +0x38.  The x64 constructor zeroes `pos_`
//     and then stores the three clip floats, and the check derives both
//     offsets and requires the second to be exactly `pos_ + 0x30` -- the same
//     near-minus-position the 32-bit header states.  The plugin does not read the
//     clip fields; the adjacency is how the position is identified.
//
//   * `math::trace` (`Math.h:21-32`) is a ten-line wrapper over the 32-bit
//     `traceLine` at 0x007A3B70, which wowdecomp names `CMap::Intersect`
//     (`Map.cpp:5040`).  Its body starts with `CMap::s_queryTag++`, and its
//     flag mask is `0x40F300FF`.  On x64 the unique body carrying both the
//     `test ..., 0x40F300FF` and an early `inc dword ptr [rip+...]` is the
//     trace.  The wrapper is translated rather than reimplemented: the 1.0
//     distance, the zero hit point, the `result != 0 && result != 1` refusal
//     and the times-100 are all upstream's.
//
//   * `unit->movement_.bounding_height_` is +0x5C from the movement object on
//     32-bit (`CMovement.h:95-96`).  The x64 unit constructor builds the
//     movement inline at +0xED0 and the movement constructor writes its three
//     default floats at +0xEC/+0xF0/+0xF4; the check requires the radius, the
//     height and the scale to be that triple of explicit stores and derives
//     both offsets.  The unit constructor is then identified by the one call
//     to the movement constructor whose argument is a `lea [unit+disp]`.
//
// The four classes are named by RTTI, as in `nameplate_api` and `frame_api`.
// `.?AVCSimpleCamera@@`, `.?AVCGCamera@@` and `.?AVCGUnit_C@@` each have one
// complete object locator at offset 0; `.?AVCGWorldFrame@@` has a primary and
// one at +0x38, which is the check that the two vtables belong to one class.
// Every step after RTTI is a call edge rather than an address:
//
//     simple camera ctor   the body with the position zeroing and clip stores
//       -> camera ctor     the body that calls it
//       -> world ctor      the body that calls the camera ctor
//     movement ctor        the body with the three default float stores
//       -> unit ctor       the body that calls it with a `lea [unit+disp]`
//     trace                the body with the flag test and `s_queryTag++`
//
// A release that moved one of them shows up as a refusal at that step, not as
// a plausible address from the next.
//
// The runtime path is the block above, with `worldapi::CurrentWorldFrame()`
// supplying the frame.  `Occluded` answers false for a null frame, a null
// camera, or a unit position the object layer will not hand out -- the same
// "nothing is in the way" upstream's null-camera arm means.
#ifndef WAYSTONE_CLIENT_CAMERA_API_H_
#define WAYSTONE_CLIENT_CAMERA_API_H_

#include <cstddef>
#include <cstdint>
#include <string>

#include "client/client_api.h"

namespace cameraapi {

// `CGWorldFrame::kWorldTraceHitFlags` (`CGWorldFrame.h:78`).  Upstream
// hands the trace this exact mask; the plugin passes the same number rather than
// deriving it from the client's `0x40F300FF` test, because the two are
// different questions (`0x100111` is a subset of the test mask).
constexpr uint32_t kWorldTraceHitFlags = 0x100111;

// The fraction of the bounding height upstream adds to the unit's
// position before tracing.  Not derived: it is upstream's own `0.666f`,
// and the plugin ships it as written.
constexpr float kBoundHeightFraction = 0.666f;

// What a successful resolution leaves behind.  Every offset is the client's,
// read out of the function that writes it.
struct Targets {
    // The x64 `CMap::Intersect`, which is upstream's `traceLine`.  It is
    // the one `.pdata` body whose flag test names `0x40F300FF` and whose first
    // instructions increment a RIP-relative counter -- wowdecomp's
    // `CMap::s_queryTag++`.
    uint8_t* trace = nullptr;

    // The five constructors the chain walks.  They are kept because every
    // offset below is a fact about one of them, and because the host can then
    // assert the provenance rather than only the number.
    uint8_t* simpleCameraConstructor = nullptr;  // CSimpleCamera
    uint8_t* cameraConstructor = nullptr;        // CGCamera, calls the above
    uint8_t* worldConstructor = nullptr;         // CGWorldFrame, calls CGCamera
    uint8_t* movementConstructor = nullptr;      // CUnitMovement
    uint8_t* unitConstructor = nullptr;          // CGUnit_C, calls CUnitMovement

    // `CGWorldFrame::m_camera`, frame-relative.  It is the displacement of the
    // store after the camera constructor's call: the constructor leaves the
    // new camera in rax and the world constructor stores it into `this`.
    size_t cameraOffset = 0;

    // `CSimpleCamera::pos_`, camera-relative.  Derived from the simple
    // constructor's zeroing stores; the clip-float run beside them is required
    // to land at `cameraPositionOffset + 0x30` (`near_clip_ - pos_`).
    size_t cameraPositionOffset = 0;

    // `CGUnit_C::movement_`, unit-relative, and
    // `CUnitMovement::bounding_height_`, movement-relative.  The first is the
    // `lea` the unit constructor passes to the movement constructor; the
    // second is the middle of the three default floats that constructor writes.
    size_t movementOffset = 0;
    size_t boundingHeightOffset = 0;
};

// Resolve every address and offset above against the host module, or answer
// false and say why, having bound nothing.
//
// There is no `Relations`: the module begins at RTTI and every later address is
// a call edge inside the image, so no other module's measurement is an input.
// The runtime path does ask `clientapi::ObjectPosition` for the unit's
// position, but that is a slot read off the unit, not an address this check
// has to agree with.
bool Resolve(std::string& error);

// True when every check above passed.
bool Ready();

// What `Resolve` found.  Only meaningful once `Ready()`.
const Targets& Get();

// --- the running client ------------------------------------------------------

// `math::trace`, translated line for line: the argument order is the
// upstream's (`start`, `end`, `hit_flags`, `intersection_point`, `dist`).
// `completedBeforeIntersection` starts at 1.0 and is multiplied by 100 only
// when the trace succeeded; the result is the client's byte, with anything
// other than 0 or 1 treated as a refusal rather than as a hit.  The start and
// end vectors are non-const because the client's `traceLine` takes pointers to
// them.
bool TraceOn(const Targets& targets, clientapi::Vec3f& start,
             clientapi::Vec3f& end, uint32_t hitFlags,
             clientapi::Vec3f& intersectionPoint,
             float& completedBeforeIntersection);

// The same against `Get()`.
bool Trace(clientapi::Vec3f& start, clientapi::Vec3f& end,
           uint32_t hitFlags, clientapi::Vec3f& intersectionPoint,
           float& completedBeforeIntersection);

// Upstream's `CGCamera::get{}() != nullptr` and its trace, against an
// explicit frame, unit and set of targets.  The frame is the object
// `worldapi::CurrentWorldFrame()` returns; the camera is read from it at
// `cameraOffset`, the position from the camera at `cameraPositionOffset`, and
// the height from the unit's inline movement at
// `movementOffset + boundingHeightOffset`.
//
// False for a null frame, a null unit, a null camera, a unit whose position the
// object layer refuses to hand out, and a trace that hits nothing.  The
// distinction between "not occluded" and "could not ask" is not observable at
// this call site: both leave upstream's block unentered.
bool OccludedOn(const Targets& targets, void* worldFrame, void* unit);

// The same against `Get()`.
bool Occluded(void* worldFrame, void* unit);

// --- the check, without an image --------------------------------------------
//
// The same split as `world_api.h`, for the same reason: every claim here is
// about bytes, and a test that needs a Waystone.exe can only be run by someone
// who has one.  `Image` and `Body` are spelled again rather than included so
// this header stays readable on its own.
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
// world-frame locator offsets (0 and 0x38), the intersection test mask
// `0x40F300FF`, the `near_clip_ - pos_` distance `0x30`, the three movement
// default floats, and the `EB 03` the world constructor jumps over the copy of
// its frame register.  Everything else is measured.
bool CheckIn(const Image& image, BodyLookup body, Targets& out,
             std::string& error);

}  // namespace cameraapi

#endif  // WAYSTONE_CLIENT_CAMERA_API_H_
