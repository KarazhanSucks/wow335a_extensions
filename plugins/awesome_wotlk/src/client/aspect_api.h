// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// The client's screen scale: upstream's `math::aspectNormal`, which is
// two of `Coordinate.cpp`'s statics read directly.
//
// Upstream binds them as constants (`include/Math/Math.h`):
//
//     inline Vec2f aspectNormal() {
//         return {*reinterpret_cast<const float*>(0x00AC0CB4),
//                 *reinterpret_cast<const float*>(0x00AC0CB8)};
//     }
//
// wowdecomp names the whole block and the function that writes it:
//
//     Coordinate.cpp
//       // STATIC: 0x00AC0CB0   static float s_aspectRatio = 4.0f / 3.0f;
//       // STATIC: 0x00AC0CB4   static float s_ddcWidthScale = 0.8f;
//       // STATIC: 0x00AC0CB8   static float s_ddcHeightScale = 0.6f;
//       // STATIC: 0x00AC0CBC   static float s_aspectCompensation = 1.0f;
//
//       // OFFSET: 0x0047BF90
//       void CoordinateSetAspectRatio(float aspect) {
//           s_aspectRatio = aspect;
//           s_aspectCompensation = aspect * 0.75f;
//           float scale = 1.0f / sqrt(aspect * aspect + 1.0f);
//           s_ddcHeightScale = scale;
//           s_ddcWidthScale = aspect * scale;
//       }
//
// Upstream's two reads are the width and height scales, at block+4 and
// block+8.  The x64 client keeps the same four floats at the same relative
// offsets and has the same setter, so this module binds the setter and reads
// the block through the four stores in its own body.  Nothing here is an
// absolute address.
//
// **How the setter is identified.**  It is a normal function -- stack frame,
// nonvolatile registers and a call -- so `.pdata` gives it an extent, and the
// module requires the signature to begin at that extent's start and to be
// exactly as long as it.  Unlike `getCreatureRank`, which is a leaf with no
// `.pdata` entry at all, the boundary here is the exception directory's.
//
// The body is the compiler's form of the four statements above, and the four
// `movss [rip+...]` stores are the measurement:
//
//     mulss xmm1, [rip+0.75]        ; aspect * 0.75f
//     movss xmm6, [rip+1.0]         ; the numerator of `scale`
//     mulss xmm0, xmm7              ; aspect * aspect
//     movss [rip+comp], xmm1        ; s_aspectCompensation     block + 0xC
//     movss [rip+aspect], xmm7      ; s_aspectRatio            block + 0
//     addss xmm0, xmm6              ; aspect * aspect + 1.0f
//     ... sqrt ... divss xmm6, xmm0 ; 1.0f / sqrt(...)
//     movss [rip+height], xmm6      ; s_ddcHeightScale         block + 8
//     mulss xmm6, xmm7              ; aspect * scale
//     movss [rip+width], xmm6       ; s_ddcWidthScale          block + 4
//
// `CheckIn` reads every displacement back and requires the four targets to
// form one writable sixteen-byte block with width at +4, height at +8 and the
// compensation at +0xC; it also requires the two constants the arithmetic
// loads to be 0.75f and 1.0f, in data.  A release that moved a scale, swapped
// width and height, or changed either constant refuses rather than returning a
// plausible pair of floats.
//
// The setter has two square-root arms, chosen by `ucomiss`/`ja`: the direct
// `sqrtss` and a call to the CRT's `sqrtf`.  `CheckIn` follows both `ja` and
// the `jmp` past the direct arm and requires them to name the call and the
// `divss` where the two meet.  The call's displacement is the one operand that
// is only required to land inside `.text`, because its target is the runtime's
// own square root and no arm of this module wants to name it.
//
// The 32-bit client is the answer key.  Its setter is the x87 form of the same
// four stores, at the address wowdecomp tags; `the analysis scripts` reads
// that function's absolute operands and the block's defaults, and compares the
// upstream's two addresses with wowdecomp's `STATIC:` comments.
//
// `AspectNormal` is upstream's function.  A failed resolve leaves the
// module not ready and both scales zero; the one consumer -- the clamp arm of
// `Entry::updVis` -- asks `Ready()` first, so a client whose setter cannot be
// found does not clamp plates to a made-up screen.  Upstream has no such
// branch because its two pointers always exist.
#ifndef WAYSTONE_CLIENT_ASPECT_API_H_
#define WAYSTONE_CLIENT_ASPECT_API_H_

#include <cstddef>
#include <cstdint>
#include <string>

namespace aspectapi {

// The four floats' offsets inside the block, from wowdecomp's `STATIC:`
// comments.  The pair upstream reads is width then height.
inline constexpr size_t kAspectRatioOffset = 0x0;
inline constexpr size_t kWidthScaleOffset = 0x4;
inline constexpr size_t kHeightScaleOffset = 0x8;
inline constexpr size_t kCompensationOffset = 0xC;
inline constexpr size_t kBlockBytes = 0x10;

// The two constants `CoordinateSetAspectRatio` loads, as the 32-bit source
// states them: `aspect * 0.75f`, and the `1.0f` numerator of
// `1.0f / sqrt(aspect * aspect + 1.0f)`.  `CheckIn` compares the floats the
// x64 body names with these values.
inline constexpr float kCompensationMultiplier = 0.75f;
inline constexpr float kScaleNumerator = 1.0f;

// What a successful resolution leaves behind.  The block is in writable data;
// the setter is the function whose four stores name it.
struct Targets {
    uint8_t* setter = nullptr;
    uint8_t* aspectRatio = nullptr;   // block + 0x0
    uint8_t* widthScale = nullptr;    // block + 0x4
    uint8_t* heightScale = nullptr;   // block + 0x8
    uint8_t* compensation = nullptr;  // block + 0xC
};

// `math::aspectNormal()`'s answer.  Named for the two fields rather than `x`/
// `y` because upstream's value is fed to `ndcToDdc` as a per-axis scale,
// and a bare pair here invites putting them in the wrong order.
struct Normal {
    float width = 0.0f;
    float height = 0.0f;
};

// Scan the host's `.text`, run every check, and fill `g_targets`.
//
// Answers false and fills `error` with the reason, having bound nothing.  This
// module is self-contained: the setter's body names the block and the two
// constants, so no other client binding has to resolve first.  Bridge order
// puts it after the frame and world modules because that is where it reads
// best, not because it depends on them.
bool Resolve(std::string& error);

// True when every check above passed.
bool Ready();

// What `Resolve` found.  Only meaningful once `Ready()`.
const Targets& Get();

// Upstream's `math::aspectNormal()`: the width and height scales at
// block+4 and block+8.  Zero when the module is not ready; callers that would
// act on the value check `Ready()` first.
Normal AspectNormal();

// The same read against explicit targets, for the host and for a caller that
// already has them.  Null scale pointers answer zeros.
Normal AspectNormalOf(const Targets& targets);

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
// The constants compared rather than derived are the four block offsets, the
// two arithmetic constants, the body's length, and the branch targets inside
// it.  Everything else -- the setter's address, the block's address, and the
// call's target -- is measured.
bool CheckIn(const Image& image, BodyLookup body, Targets& out,
             std::string& error);

}  // namespace aspectapi

#endif  // WAYSTONE_CLIENT_ASPECT_API_H_
