// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// The frame geometry and the nameplate reposition pass, as the x64 client lays
// them out.
//
// §27's lesson was that upstream's class headers describe a 32-bit layout
// and the x64 client is a different compiler's answer to the same source.  This
// module is the second half of that lesson for the frame classes: it binds the
// geometry `CLayoutFrame` hands out through its virtuals, and the function that
// upstream hooks as `CGWorldFrame::updateNamePlatePositions`, purely from
// the client's own bytes.
//
// The 32-bit client is the answer key, and it is a strong one because the
// decompilation states the same layout this module measures:
//
//   CLayoutFrame.h     m_layoutFlags +0x40, m_width +0x54, m_height +0x58,
//                      m_layoutScale +0x5C, m_layoutDepth +0x60
//   CSimpleFrame.h     m_depth +0xC4, m_level +0xD4, m_isVisible +0xE0
//   ConsoleVar.h       m_intValue +0x30
//   Unit_C.cpp         frame->SetPoint(1, world, 6, x, y, 1);
//                      frame->SetFrameDepth(z - world->m_layoutDepth, true);
//                      SmartScreenRectPositionFrame(0, frame, world, position, 0);
//
// The x64 client keeps the same roles at different offsets, and the two clients
// agree on the roles themselves: the width/height virtuals, the depth/level
// setters, the CVar's int field, and the two point ids are the same numbers on
// both.  That agreement is what makes the offsets this module ships a
// measurement rather than a guess -- the 32-bit side says what to look for, and
// the 64-bit side says where it landed.
//
// Nothing here moves a nameplate.  This is the measurement landing the design notes asks
// for before the replacement pass: the geometry, the reposition's signature and
// every field its body touches, bound to bytes.  The pass that uses them is the
// next step, and it will not have to guess at any of these numbers.
//
// §48 extends the measurement with the hit test the plate picker stands on.
// `CLayoutFrame::isAtTargetPos` is a wrapper that tests
// `m_layoutFlags & FLAG_VALID_RECT`, adds the rect's offset to `this`, and
// calls a leaf with the rect and the point; the leaf compares the rect's four
// floats with the point's two, which fixes `Rectf`'s order as bottom +0,
// left +4, top +8, right +0xC.  The 32-bit answer key, as bytes from
// `CLayoutFrame.cpp`:
//
//   CLayoutFrame::isAtTargetPos  0x00489270: `test [ecx+0x40], 0x100`
//                                (0x00489273), `add ecx, 0x44` (0x00489280),
//                                `call 0x00488D40` (0x00489283)
//   PtInFrameRect               0x00488D40: reads `[ecx]`, `[ecx+4]`,
//                                `[ecx+8]`, `[ecx+0xC]` and `[edx]`, `[edx+4]`
//
// On x64 the wrapper is `48 83 EC 28; F7 41 7C 00 01 00 00; 74; 48 83 E9 80;
// E8; 84 C0; 74; B8 01 00 00 00` -- the test names `m_layoutFlags` at +0x7C
// (subobject-relative), the subtraction names the rect at +0x80.  The leaf
// reads the rect with two `comiss` memory operands (+4, +0) and two `movss`
// loads (+0xC, +8), and the point with two `movss` loads (+0, +4); the second
// half of each axis compare is against the xmm the first half loaded, which is
// why a scan for four `comiss` operands finds only two.
//
// Measured wrapper / leaf, RVAs (`the analysis scripts` prints the same
// table from this header):
//
//     release     wrapper     leaf        flags  rect
//     build-1    0x769d0     0x157900    +0x7c  +0x80
//     build-2   0x7a3f0     0x173ff0    +0x7c  +0x80
//     build-5   0x7a3f0     0x176ce0    +0x7c  +0x80
//     build-6   0x7a3f0     0x176ce0    +0x7c  +0x80
//     build-7    0x7a3f0     0x176ff0    +0x7c  +0x80
//     build-8    0xbd3d0     0x1a4a80    +0x7c  +0x80
//     build-9    0xbd3d0     0x1a4a60    +0x7c  +0x80
//     build-10    0x78c20     0x15a390    +0x7c  +0x80
//     build-11   0x78c20     0x15a390    +0x7c  +0x80
#ifndef WAYSTONE_CLIENT_FRAME_API_H_
#define WAYSTONE_CLIENT_FRAME_API_H_

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>

namespace frameapi {

// `CLayoutFrame`'s point ids, from upstream's own enum.  The client's
// reposition passes these two to `SetPoint`; they are the only arguments in the
// pass that are named rather than derived, so they ship here and the check
// compares the call site with them.
constexpr int kPointTop = 1;        // eAnchorTop
constexpr int kPointBottomleft = 6; // eAnchorBottomleft

// `CLayoutFrame::LayoutFlags::FLAG_VALID_RECT`: the rect is only readable when
// the layout pass has set it.  Both the client's `isAtTargetPos` and the
// upstream's `isUnderCursor` test this bit before touching the rect.
constexpr uint32_t kValidRect = 0x100;

// `CLayoutFrame::HitboxAnchor`, upstream's enum.  The settings hold the
// chosen anchor as an integer; the two clients agree on these values.
enum HitboxAnchor : uint32_t {
    eHbTop = 0,
    eHbCenter = 1,
    eHbBottom = 2,
};

// The geometry `CLayoutFrame` owns, at offsets **relative to the base
// subobject** the class shares with `CSimpleFrame`.  The subobject begins at
// `Targets::subobjectOffset` inside the frame, so the frame-relative offset of,
// say, the width is `subobjectOffset + geometry.width`.  The check derives both
// halves and prints the sum, because the two clients disagree about the
// subobject's place while agreeing about the five fields' order.
struct Geometry {
    size_t layoutFlags = 0;  // m_layoutFlags: LayoutFlags
    size_t rect = 0;         // rect_: Rectf, bottom +0, left +4, top +8, right +0xC
    size_t width = 0;        // m_width, as `dims_`'s first float
    size_t height = 0;       // m_height, as `dims_`'s second float
    size_t layoutScale = 0;  // m_layoutScale
    size_t layoutDepth = 0;  // m_layoutDepth
};

// What a successful resolution leaves behind.  Every offset is the client's,
// read out of the code that touches it; none is written down in this header.
struct Targets {
    // The pass upstream replaces.  It is the client's
    // `CGUnit_C::UnitNameplatesReposition(CGWorldFrame*)`, found from the CVar
    // it reads -- see the discovery note in frame_api.cpp.
    uint8_t* reposition = nullptr;

    // The functions its body calls, each identified by its own bytes rather
    // than by the call site's register allocation.
    uint8_t* setPoint = nullptr;        // CLayoutFrame::SetPoint
    uint8_t* setFrameDepth = nullptr;   // CSimpleFrame::SetFrameDepth
    uint8_t* setFrameLevel = nullptr;   // CSimpleFrame::SetFrameLevel
    uint8_t* resizePending = nullptr;   // CLayoutFrame::ResizePending

    // The one `call SetFrameLevel` inside `CGNamePlateFrame::OnLayerUpdate`.
    // It is upstream's `plateLevel_site`, the hook whose comment reads
    // "skips the engine's own frame level assignment, levels are set in
    // updateNamePlatePositions".  The skip is only sound because the
    // replacement pass assigns every plate's level itself; this plugin's pass
    // does the same, so the client's own per-tick reset has to go too.
    //
    // Without the skip, the pass's level (entries * 10, descending) survives
    // only until the next frame's ascending strata walk reaches the plate: the
    // plate's `OnLayerUpdate` runs, calls `SetFrameLevel(10, 1)` (20 for the
    // locked target), and shifts its children -- an addon's cast bar among
    // them -- down to levels the walk has already passed.  Their `OnUpdate`
    // then never runs again, which is what made ElvUI's nameplate cast bars
    // freeze their value and never hide.  §62 is the measurement.
    //
    // The site is anchored on the alpha decision block `nameplateapi` already
    // binds (§40): that block's `.pdata` function *is* the layer update, and
    // exactly one call to `setFrameLevel` sits inside it.  The three
    // immediates in front of the call spell the decision -- 10, 20 and
    // `shiftChildren = 1`.
    uint8_t* plateLevelCall = nullptr;
    size_t plateLevelCallSize = 0;

    // The else branch's callee.  Upstream binds this address as
    // `CGWorldFrame::updateNamePlatePosition`; wowdecomp names the same 32-bit
    // function `SmartScreenRectPositionFrame`, and its source is what the x64
    // argument shape matches.  The plugin uses wowdecomp's name and records the
    // disagreement rather than picking a winner.
    uint8_t* smartScreenRect = nullptr;

    // The static holding `CVar* nameplateAllowOverlap`.  The pointer is null
    // until the client registers its CVars; the cell is writable data, and the
    // value is the int at `cvarValueOffset` inside the CVar.
    uint8_t* allowOverlapCell = nullptr;

    // `CLayoutFrame::isAtTargetPos`, the wrapper the plate picker's hit test
    // mirrors, and the leaf it calls (`PtInFrameRect` in wowdecomp's name).
    // The wrapper's own body names the layout flags and the rect; `Targets`
    // keeps the pair rather than only the numbers so a caller that wants the
    // client's original answer can still reach it.
    uint8_t* isAtTargetPos = nullptr;
    uint8_t* pointInRect = nullptr;

    // `CGNamePlateFrame`'s `CLayoutFrame` base subobject.  The check requires
    // this to be the same number `nameplateapi` measured, because the geometry
    // below is addressed off it.
    size_t subobjectOffset = 0;

    // The plate's NDC position, three floats: x, y, z.  The pass reads x/y for
    // `SetPoint` and z for the depth argument.
    size_t positionOffset = 0;

    // The list link the reposition walks: `next = [frame + nextOffset]`, with
    // the low bit as the client's sentinel.  It is the first field the body's
    // loop touches, and the check uses it as one of the function's identities.
    // In the later compiler's spelling the step was lifted into a leaf that
    // takes the link off the object itself, so the body never names this
    // displacement; `nextOffset` is zero there and the module's log says so.
    size_t nextOffset = 0;

    // `CSimpleFrame::m_depth`, frame-relative.  The pass writes it through
    // `SetFrameDepth`, and the check derives it from that function's own body.
    // It is *not* the layout depth the pass subtracts: that one is
    // `subobjectOffset + geometry.layoutDepth`, and the check requires the
    // reposition's `subss` to read it off the world frame.
    size_t depthOffset = 0;

    // `CSimpleFrame::m_level` and `m_isVisible`, frame-relative, from
    // `SetFrameLevel`'s body.
    size_t levelOffset = 0;
    size_t visibleOffset = 0;

    // `ConsoleVar::m_intValue`, inside the CVar.  It is the field the
    // reposition compares with zero to pick its branch.
    size_t cvarValueOffset = 0;

    // The five `CLayoutFrame` fields, subobject-relative.
    Geometry geometry;
};

// The pieces of the nameplate module this check cannot derive for itself.
//
// The subobject offset is `nameplateapi`'s, measured there from RTTI and the
// constructor.  The vtable is the one the constructor writes at that offset;
// its slots are the five geometry accessors this check reads.  Passing them in
// rather than searching for them again keeps the number's owner in one module
// and makes the agreement between the two a checked claim.
struct Relations {
    const uint8_t* subobjectVtable = nullptr;
    size_t subobjectOffset = 0;

    // `nameplateapi`'s `Targets::alphaBlock`: the block's `.pdata` function is
    // the plate's layer update, which is where the level call lives.  Passing
    // the address in rather than searching for the block a second time keeps
    // the block's owner in one module and makes the agreement between the two
    // a checked claim -- the level call has to be in the function that holds
    // the alpha block, not in some other function that also assigns a level.
    const uint8_t* alphaBlock = nullptr;
};

// Resolve every address above against the host module, or answer false and say
// why, having bound nothing.
//
// Requires `nameplateapi::Ready()`: this module reads the frame through the
// subobject, and a frame class that moved would make every offset here a
// plausible answer to the wrong question.
bool Resolve(std::string& error);

// True when every check above passed.
bool Ready();

// What `Resolve` found.  Only meaningful once `Ready()`.
const Targets& Get();

// Upstream's `plateLevel_site`: overwrite the plate's own
// `call SetFrameLevel` with `nop`s, so the level the replacement pass assigns
// is the level the frame keeps for that frame's walk.
//
// The write is the plugin's, not the client's, so it restores the page protection
// it found; the site and its length are `Targets::plateLevelCall` and
// `plateLevelCallSize`, measured from the instruction itself.  Answers false
// before `Resolve` and when the site did not resolve.  Like
// `worldapi::NopDirtyClear`, it is idempotent -- a second call writes the same
// five bytes -- so a retried installation is safe.
//
// It is a separate function from the hook for the caller's benefit, not a
// separate decision: a hook with the client's level reset still in place is
// exactly the every-frame race upstream's skip exists to remove, so
// `nameplates::InstallReplacementPass` attaches the three together.
bool NopPlateLevelCall();
bool NopPlateLevelCallAt(const Targets& targets);

// --- the hit test ------------------------------------------------------------
//
// `CLayoutFrame::isAtTargetPosPerc`, translated from upstream
// (`CLayoutFrame.h:109-133`) with the client's own `FLAG_VALID_RECT` guard in
// front of it.  Upstream's `isUnderCursor` performs that guard itself
// before calling; the client's `isAtTargetPos` performs it inside the wrapper.
// Keeping it here means no caller can read a rect the layout pass has not set.
//
// `frame` is the plate, `pos` the cursor's NDC point (`Vec3f` in upstream;
// only x and y are read), and the percentages are the friendly/enemy hitbox
// from the settings.  The arithmetic is upstream's exactly:
//
//     size      = dims_ * layoutScale
//     eHbTop    y in [rect.top - size.height * h%, rect.top]
//     eHbBottom y in [rect.bottom, rect.bottom + size.height * h%]
//     eHbCenter y in [mid_y - size.height * h% / 2, mid_y + size.height * h% / 2]
//     x         in [mid_x - size.width * w% / 2, mid_x + size.width * w% / 2]
//
// where `mid_x`/`mid_y` are the rect's centre and every edge test is
// inclusive.  The five fields are read at the derived offsets; a null frame or
// point answers false.
//
// The body is inline here rather than in `frame_api.cpp` because it is pure:
// it reads the `Targets` it is handed and the bytes they name, and nothing
// else.  The registry's host links the feature object without the client
// module, and a host that had to re-implement this would be checking the plate
// picker against its own arithmetic rather than against the shipped one.
inline bool IsAtTargetPosPercOn(const Targets& targets, const void* frame,
                                const float* pos, float widthPerc,
                                float heightPerc, HitboxAnchor anchor) {
    if (frame == nullptr || pos == nullptr) {
        return false;
    }
    const auto read_u32 = [](const uint8_t* p) {
        uint32_t value = 0;
        std::memcpy(&value, p, sizeof value);
        return value;
    };
    const auto read_f32 = [](const uint8_t* p) {
        float value = 0.0f;
        std::memcpy(&value, p, sizeof value);
        return value;
    };

    const uint8_t* const self =
        static_cast<const uint8_t*>(frame) + targets.subobjectOffset;
    if ((read_u32(self + targets.geometry.layoutFlags) & kValidRect) == 0) {
        return false;
    }
    const float scale = read_f32(self + targets.geometry.layoutScale);
    const float sizeWidth = read_f32(self + targets.geometry.width) * scale;
    const float sizeHeight = read_f32(self + targets.geometry.height) * scale;
    const float bottom = read_f32(self + targets.geometry.rect);
    const float left = read_f32(self + targets.geometry.rect + 4);
    const float top = read_f32(self + targets.geometry.rect + 8);
    const float right = read_f32(self + targets.geometry.rect + 0xC);

    float yMin = 0.0f;
    float yMax = 0.0f;
    switch (anchor) {
        case eHbTop:
            yMax = top;
            yMin = top - sizeHeight * heightPerc;
            break;
        case eHbBottom:
            yMin = bottom;
            yMax = bottom + sizeHeight * heightPerc;
            break;
        case eHbCenter:
        default: {
            const float midY = (bottom + top) * 0.5f;
            const float halfHeight = sizeHeight * heightPerc * 0.5f;
            yMin = midY - halfHeight;
            yMax = midY + halfHeight;
            break;
        }
    }
    const float midX = (left + right) * 0.5f;
    const float halfWidth = (sizeWidth * 0.5f) * widthPerc;
    return (pos[0] >= (midX - halfWidth) && pos[0] <= (midX + halfWidth)) &&
           (pos[1] >= yMin && pos[1] <= yMax);
}

// The same against `Get()`.
inline bool IsAtTargetPosPerc(const void* frame, const float* pos,
                              float widthPerc, float heightPerc,
                              HitboxAnchor anchor) {
    return IsAtTargetPosPercOn(Get(), frame, pos, widthPerc, heightPerc, anchor);
}

// --- the check, without an image --------------------------------------------
//
// The same split as `nameplate_api.h`, for the same reason: every claim this
// module makes is about bytes, and a test that needs a Waystone.exe can only be
// run by someone who has one.  `CheckIn` takes the sections, the nameplate
// relations and a function-extent callback; `Resolve` is the host module's
// section table and that call.
//
// `Image` and `Body` are `nameplate_api.h`'s shapes, spelled again rather than
// included so this header stays readable on its own -- the two modules are
// checked independently, and an edit to one should not silently change what the
// other is testing.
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
// The numbers compared rather than derived are `kPointTop`/`kPointBottomleft`
// at the call site (upstream's enum values), `cvar_api.h`'s `kValueInt`
// (the CVar's int field), and the three vtable slots both clients agree on --
// 54 for UpdateDepth, 17 for ResizePending's virtual, and 10/11 for the
// geometry getters.  Everything else is measured.
bool CheckIn(const Image& image, const Relations& relations, BodyLookup body,
             Targets& out, std::string& error);

// --- the calling convention this landing measured ---------------------------
//
// These are the client's own x64 signatures, and they are shipped because the
// next landing calls through them.  Three details cost measurement and are
// worth stating where the typedefs live:
//
//   * `SetPoint` is seven arguments.  The first four fit the register slots
//     (rcx, rdx, r8, r9); x, y and the resize flag are stack arguments at
//     [rsp+0x20], [rsp+0x28] and [rsp+0x30].  The measured call fills exactly
//     those slots, which is why the typedef's parameter order is the client's
//     `(point, relative, relativePoint, x, y, resize)` and not a rearrangement.
//   * `SetFrameDepth` takes `(float depth, bool force)`.  On x64 the float is
//     the second argument and goes to xmm1; `force` is the third and goes to
//     r8b.  The measured call is `movd xmm1, ebx; mov r8b, 1`, which is this
//     signature and not upstream's `(float, int)` transcription read as
//     two integer registers.
//   * `SetFrameDepth` returns bool.  wowdecomp says so, and the client's own
//     no-change arm is `xor al, al; ret`.  A caller that ignores the result is
//     not wrong, but the type is.
using SetPointFn = void (*)(void* frame, int point, void* relative,
                            int relativePoint, float x, float y, bool resize);
using SetFrameDepthFn = bool (*)(void* frame, float depth, bool force);
using SetFrameLevelFn = void (*)(void* frame, int32_t level,
                                 int32_t shiftChildren);
using ResizePendingFn = void (*)();
using SmartScreenRectFn = void (*)(uint32_t grid, void* frame, void* parent,
                                   const float* position, int32_t center);

}  // namespace frameapi

#endif  // WAYSTONE_CLIENT_FRAME_API_H_
