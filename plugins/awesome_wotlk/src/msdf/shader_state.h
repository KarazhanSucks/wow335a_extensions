// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
#pragma once

// The shader's state: `MSDF.cpp`'s `setFontShaderState`, `setStringShaderState`
// and `outlineMode`, translated.
//
// The client-facing half -- `CGxShaderExt::define`/`replace`, `CGxDeviceD3dExt::
// setConstants` and `SetTexture` -- belongs to the hooks landing, which is where
// a device and a shader object exist.  What is here is the arithmetic that half
// feeds: the four floats each constant register receives, which sampler a page
// binds to, and the outline mode a font's flags select.  Keeping it separate
// means the numbers can be checked without a client: `msdf_shader_host` reads
// them directly and `the analysis scripts` holds them to upstream's
// expressions.
//
// `kSdfSamplerSlot` and `kSdfMetricsSlot` are `msdf.h`'s names, kept for the
// upstream's sake: 220 and 221 are constant registers (`c220`, `c221`), not
// samplers.  The atlas pages are samplers 12-15, the last four D3D9 samplers,
// which is why `kFirstAtlasSampler` is `16 - kMaxAtlasPages`.

#include <array>
#include <cstdint>

#include "msdf/msdf.h"
#include "msdf/shaders.h"
#include "msdf/validator.h"

namespace msdf {

// Upstream's `kFirstAtlasSampler`; s12-s15 for the four pages.
inline constexpr uint32_t kFirstAtlasSampler =
    16 - static_cast<uint32_t>(kMaxAtlasPages);
inline constexpr uint32_t kAtlasSamplerCount =
    static_cast<uint32_t>(kMaxAtlasPages);
inline constexpr uint32_t kInvalidSampler = 0xFFFFFFFFu;

// One `float4` as the shader's constant registers receive it.
using ShaderVector = std::array<float, 4>;

// `outlineMode(flags)`: a thick outline wins over a thin one.
enum class OutlineMode : int {
    kNone = 0,
    kOutline = 1,
    kThick = 2,
};

[[nodiscard]] OutlineMode OutlineModeFor(bool outline, bool thick_outline);

// `setStringShaderState`: {is3d, outline mode, spread, atlas size}.  A 3D
// string always sends outline mode 0, as upstream does.
[[nodiscard]] ShaderVector ControlForString(bool is_3d, OutlineMode mode);

// `setFontShaderState`'s metrics vector: {stem, hairline, counter, render size},
// the first three scaled from em fractions to atlas texels.
[[nodiscard]] ShaderVector MetricsForFace(
    const validator::FaceMetrics& metrics);

// The state `processBatch` sends before it draws anything: a zero control
// vector and a zero `FaceMetrics`, whose render-size component survives as
// `kSdfRenderSize` because it is a constant rather than a face measurement.
[[nodiscard]] ShaderVector ResetControl();
[[nodiscard]] ShaderVector ResetMetrics();

// The sampler a page's texture binds to, or `kInvalidSampler` past the four
// pages the shader declares.
[[nodiscard]] uint32_t SamplerForPage(uint32_t page);

}  // namespace msdf
