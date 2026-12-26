// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
#include "msdf/shader_state.h"

namespace msdf {
namespace {

constexpr auto kRenderSize = static_cast<float>(kSdfRenderSize);

}  // namespace

OutlineMode OutlineModeFor(bool outline, bool thick_outline) {
    if (thick_outline) { return OutlineMode::kThick; }
    return outline ? OutlineMode::kOutline : OutlineMode::kNone;
}

ShaderVector ControlForString(bool is_3d, OutlineMode mode) {
    return {
        is_3d ? 1.0f : 0.0f,
        is_3d ? 0.0f : static_cast<float>(static_cast<int>(mode)),
        static_cast<float>(kSdfSpread),
        static_cast<float>(kAtlasSize),
    };
}

ShaderVector MetricsForFace(const validator::FaceMetrics& metrics) {
    return {
        metrics.stem * kRenderSize,
        metrics.hairline * kRenderSize,
        metrics.counter * kRenderSize,
        kRenderSize,
    };
}

ShaderVector ResetControl() { return {}; }

ShaderVector ResetMetrics() { return MetricsForFace({}); }

uint32_t SamplerForPage(uint32_t page) {
    return page < kAtlasSamplerCount ? kFirstAtlasSampler + page
                                     : kInvalidSampler;
}

}  // namespace msdf
