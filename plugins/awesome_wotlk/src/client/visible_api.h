// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// The client's visibility question, and the screen position it is asked with.
//
// Upstream replaces `CGUnit_C::isVisible` whole (`NamePlates.cpp:48-75`):
//
//     AW_HOOK_BIND(CGUnit_C::isVisible_hook, [](CGUnit_C* self, CGWorldFrame* wf,
//                                               Vec3f* out) {
//         Vec3f world_pos;
//         self->getNamePosition(world_pos);
//         world_pos.z += kSettings->placement;
//         int mask = 0;
//         if (wf->getScreenCoords(&world_pos, out, &mask)) { return true; }
//         if (mask > 0) { ... keep a plate half out of the viewport ... }
//         if (!clampsUnit(self)) { return false; }
//         switch (kSettings->clampMode()) { ... }
//     });
//
// Everything after the two client calls is upstream's policy and lives in
// `features/nameplate_visible.h`.  This module is the two client calls and the
// rect the policy measures against:
//
//     getNamePosition   `clientapi::ObjectNamePosition`, slot 8 (§15, §46)
//     getScreenCoords   the callee whose body this module binds
//     wf->rect_         upstream's margin rectangle; the client's body
//                       states a *second* rectangle, its mask-resize rect
//                       (32-bit m_resizeRect +0x64, x64 +0xB8), and this
//                       module derives that one.  On a CGWorldFrame both are
//                       the frame's screen extent; they are not the same
//                       member, and §46 records the difference.
//
// **The 32-bit answer key.**  `CGUnit_C::isVisible` at 0x00715720 is a whole
// function: `getNamePosition` through the vtable (slot 8, `call [eax+0x40]`),
// `fadd dword [0x009FC830]` -- the client's own 0.6666667f -- and a call to
// `CGWorldFrame::getScreenCoords` at 0x004F6D20.  Upstream patches the
// `fadd`'s operand with `&nameplatePlacement` and nops the caller's `add esp,8`
// (`NamePlates.cpp:375-380`), because the replacement cleans its own arguments.
// wowdecomp names the same function `GetNamePlateScreenPos`
// (`Unit_C.cpp:20012-20018`) and calls it from `NamePlateVisible`
// (`Unit_C.cpp:20392`).
//
// **What the x64 client states.**  Nine releases, and the client did not
// keep one shape:
//
//   * build-8 emits `isVisible` out of line at RVA 0x2FFD10 (body
//     0x2FFD10..0x2FFD5D): the same slot-8 call, the same `addss` of
//     0.6666667 from `.rdata`, `xor r9d,r9d` (a null mask) and the call to
//     `getScreenCoords` at RVA 0x42B460; the function returns the callee's
//     answer in `al`.  build-9 compiles it out of line as well.
//   * The other seven releases inline the whole sequence into
//     `NamePlateVisible`'s body, byte for byte, in one place: unit in `rdi`,
//     world frame in `r12`, out in `r15`, the local `Vec3f` at `[rsp+0x20]`,
//     and the callee's answer tested by `test al,al; je <return false>`.
//
// One module has to find both, and the shape is not a detail: the standalone
// is replaced by a function hook, and the inlined copy by overwriting the
// five-byte `lea rdx,[rsp+0x20]` before the name-position call with a jump to
// a stub (`features/nameplate_visible.cpp`).  The two are told apart by the
// bytes before the slot-8 call: the inlined copy sets `rcx` from the unit
// register with a `mov rcx,r64`, while the standalone already has the unit in
// `rcx` and never writes it.
//
// The shared core every release has, and the pattern this module scans for:
//
//     F3 0F 10 44 24 dd        movss xmm0, [rsp+d+8]   ; world_pos.z
//     48 8D 54 24 dd           lea   rdx, [rsp+d]     ; &world_pos
//     F3 0F 58 05 ........     addss xmm0, [0.6666667]
//     45 33 C9                 xor   r9d, r9d         ; mask = nullptr
//     ...                      mov   r8, <out>
//     ...                      mov   rcx, <world frame>
//     F3 0F 11 44 24 dd        movss [rsp+d+8], xmm0
//     E8 ........              call  getScreenCoords
//
// The two stack displacements are wildcards required to differ by eight, and
// the `mov r8`/`mov rcx` pair may be in either order.  The `addss` operand is
// read back and required to be a read-only float equal to the client's
// 0.6666667 -- the number upstream's 32-bit patch replaces.
//
// `getScreenCoords` is then identified by its own body, not by its address:
// the three `subss` from `[camera + pos]`, the quartet that subtracts the
// rect's two minima from its two maxima, and the four-bit mask tail that
// compares with `0xF` and stores to the caller's mask pointer.  The camera
// offsets are `cameraapi`'s, so a release that moved the camera fails here as
// a visible refusal rather than as a plate placed against the wrong matrix.
// The rect quartet states the layout:
//
//     movss xmm3, [reg + right]     ; max_x
//     movss xmm2, [reg + top]       ; max_y
//     subss xmm3, [reg + left]      ; max_x - min_x = width
//     subss xmm2, [reg + bottom]    ; max_y - min_y = height
//
// with `left == bottom + 4`, `top == bottom + 8`, `right == bottom + 0xC` --
// the declared member order in `Math/Primitives.h:648` (`min_y,bottom`,
// `min_x,left`, `max_y,top`, `max_x,right`), which is what upstream reads
// as `rect_.right - rect_.left` and `rect_.top - rect_.bottom`.
//
// The mask is the callee's, and upstream states its meaning by using it:
// bit 1 = x >= 0, bit 2 = y >= 0, bit 4 = width >= x, bit 8 = height >= y.
// The x64 tail builds exactly those four with `comiss`/`setae`/`cmovae` and
// returns `mask == 0xF`; with a null mask pointer it answers the four
// comparisons directly.  `CheckIn` requires the `cmp ...,0xF` and the store,
// because a mask that stopped being four bits would silently change every
// clamp mode.
#ifndef WAYSTONE_CLIENT_VISIBLE_API_H_
#define WAYSTONE_CLIENT_VISIBLE_API_H_

#include <cstddef>
#include <cstdint>
#include <string>

#include "client/client_api.h"

namespace visibleapi {

// The placement the client adds in the body being replaced.  0x3F2AAAAB is
// 0.6666667f, the 32-bit `fadd dword [0x009FC830]`; `CheckIn` reads the x64
// `addss` operand and compares the float, not the bytes.
inline constexpr float kClientPlacement = 0.6666667f;

// The mask's four bits, as upstream's `mask == 7` and `mask > 0` use
// them.  `kMaskAllButHeight` is upstream's `7`: the plate is inside the
// left, top and right edges and off the bottom, which is the state the
// `eAll`/`eBoss` clamp modes keep alive.
inline constexpr int kMaskXPositive = 1;
inline constexpr int kMaskYPositive = 2;
inline constexpr int kMaskXWithinWidth = 4;
inline constexpr int kMaskYWithinHeight = 8;
inline constexpr int kMaskFullyVisible = 0xF;
inline constexpr int kMaskAllButHeight = 7;

// What a successful resolution leaves behind.  The two shapes fill different
// halves; `standalone()` is the question the installer asks.
struct Targets {
    // The out-of-line function (build-8's 0x2FFD10), or null when the client
    // inlined it.  A function hook replaces it at the entry.
    uint8_t* function = nullptr;

    // The `.pdata` extent that contains the block.  On the standalone shape it
    // is the function itself; on the inlined shape it is `NamePlateVisible`.
    uint8_t* body = nullptr;
    size_t bodyBytes = 0;

    // `mov rax, [unit]`, the start of the name-position call's setup.
    uint8_t* setup = nullptr;

    // The shared core's first instruction (`movss xmm0, [rsp+d+8]`).
    uint8_t* block = nullptr;

    // The inlined shape only: the five-byte `lea rdx,[rsp+d]` the stub
    // overwrites, and the two destinations it jumps to -- the code after the
    // `je` (visible) and the function's shared false arm.
    uint8_t* patch = nullptr;
    uint8_t* continuation = nullptr;
    uint8_t* deny = nullptr;

    // The register indices the inlined block holds its three arguments in.
    // `rdi`/`r12`/`r15` on every release that inlines the block; the stub is
    // built from these numbers rather than from a copy of the release.
    uint8_t unitRegister = 0;
    uint8_t worldFrameRegister = 0;
    uint8_t outRegister = 0;

    // `CGWorldFrame::getScreenCoords`, and the client's placement constant the
    // block names.  The constant is kept because it is the measurement that
    // says this is the visibility block and not a lookalike.
    uint8_t* getScreenCoords = nullptr;
    uint8_t* placement = nullptr;

    // The rect's four floats, frame-relative, derived from the callee's
    // quartet.  `left == bottom + 4`, `top == bottom + 8`, `right == bottom +
    // 0xC`; `CheckIn` refuses anything else.
    size_t rectBottom = 0;
    size_t rectLeft = 0;
    size_t rectTop = 0;
    size_t rectRight = 0;

    [[nodiscard]] bool standalone() const { return function != nullptr; }
};

// Resolve every address above against the host module, or answer false and say
// why, having bound nothing.  `cameraapi` must be ready first: its two offsets
// are the witnesses `CheckIn` holds the screen function's body against.
bool Resolve(std::string& error);

// True when every check above passed.
bool Ready();

// What `Resolve` found.  Only meaningful once `Ready()`.
const Targets& Get();

// --- the running client ------------------------------------------------------

// `CGWorldFrame::getScreenCoords(&world_pos, out, &mask)`.  `out` receives x,
// y and depth; `mask` is the four-bit answer above.  False on a refusal to
// call (nothing bound) or on the client's own false, and the two are not
// distinguished: both mean "the client did not say it is visible", and the
// mask is what the policy reads next.
bool GetScreenCoordsOn(const Targets& targets, void* world_frame,
                       const clientapi::Vec3f& world_pos,
                       clientapi::Vec3f* out, int* mask);

// The same against `Get()`.
bool GetScreenCoords(void* world_frame, const clientapi::Vec3f& world_pos,
                     clientapi::Vec3f* out, int* mask);

// `wf->rect_.right - wf->rect_.left` and `wf->rect_.top - wf->rect_.bottom` --
// the viewport upstream's margin test measures against.  Both answer zero
// when nothing is bound.
void RectExtentsOn(const Targets& targets, const void* world_frame,
                   float& width, float& height);

// The same against `Get()`.
void RectExtents(const void* world_frame, float& width, float& height);

// --- the check, without an image --------------------------------------------
//
// The same split as `camera_api.h` and `focus_api.h`: every claim here is about
// bytes, and a host that needed a Waystone.exe would be a host nobody runs.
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

// The two `cameraapi` offsets the screen function's body must name: the frame's
// camera pointer and the position inside that camera.
struct Relations {
    size_t cameraOffset = 0;
    size_t cameraPositionOffset = 0;
};

// Derive everything in `Targets` from `image`, or answer false and say why.
//
// The shape scan is exact enough to refuse a moved block: one occurrence of
// the core in `.text`, the slot-8 call three bytes before it, the inlined
// copy's `mov rcx,<unit>` and `lea` exactly where the compiler put them, the
// standalone's unit already in `rcx`, the placement constant equal to the
// client's 0.6666667 in read-only data, and a screen function whose body
// names both camera offsets and the rect quartet.  Every refusal names the
// step that disagreed.
bool CheckIn(const Image& image, BodyLookup body, const Relations& relations,
             Targets& out, std::string& error);

}  // namespace visibleapi

#endif  // WAYSTONE_CLIENT_VISIBLE_API_H_
