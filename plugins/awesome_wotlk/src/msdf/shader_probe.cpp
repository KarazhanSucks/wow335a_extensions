// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
#include "msdf/shader_probe.h"

#include <array>
#include <cstdint>
#include <format>
#include <string_view>

#include "msdf/shader_state.h"
#include "msdf/shaders.h"

namespace msdf {
namespace {

// The same trick as `atlas_probe.cpp`: a function whose address sits in a kept
// section, read through a volatile pointer, is a function GNU ld cannot drop.
// These are the shader state's doorways plus the two source constants; the
// addresses are what keep them when no client code calls them yet.
using OutlineModeFn = OutlineMode (*)(bool, bool);
using ControlFn = ShaderVector (*)(bool, OutlineMode);
using MetricsFn = ShaderVector (*)(const validator::FaceMetrics&);
using ResetFn = ShaderVector (*)();
using SamplerFn = uint32_t (*)(uint32_t);

struct KeptEntryPoints {
    OutlineModeFn outline_mode;
    ControlFn control_for_string;
    MetricsFn metrics_for_face;
    ResetFn reset_control;
    ResetFn reset_metrics;
    SamplerFn sampler_for_page;
    const char* vertex_source;
    const char* pixel_source;
};

constexpr KeptEntryPoints kKeptEntryPoints{
    .outline_mode = &OutlineModeFor,
    .control_for_string = &ControlForString,
    .metrics_for_face = &MetricsForFace,
    .reset_control = &ResetControl,
    .reset_metrics = &ResetMetrics,
    .sampler_for_page = &SamplerForPage,
    .vertex_source = shaders::kVertexShaderHlsl,
    .pixel_source = shaders::kPixelShaderHlsl,
};

bool Required(std::string_view source, std::string_view token,
              const char* part, std::string& detail) {
    if (source.find(token) != std::string_view::npos) { return true; }
    detail = std::format("the {} shader does not declare {}", part, token);
    return false;
}

}  // namespace

bool ProbeShader(std::string& detail) {
    // `kKeptEntryPoints` is constexpr, so it emits nothing by itself.  Naming
    // it through a volatile read inside a function the bridge calls is what
    // puts the relocations in a section the linker cannot drop.
    static const volatile auto* const kept = &kKeptEntryPoints;
    static_cast<void>(kept);

    if (kFirstAtlasSampler != 12 || kAtlasSamplerCount != kMaxAtlasPages) {
        detail = "the atlas sampler plan is not s12-s15";
        return false;
    }
    if (SamplerForPage(3) != 15 || SamplerForPage(4) != kInvalidSampler) {
        detail = "a page's sampler does not follow the four-page plan";
        return false;
    }

    const ShaderVector control = ControlForString(false, OutlineMode::kOutline);
    if (control != ShaderVector{0.0f, 1.0f, 8.0f, 2048.0f}) {
        detail = "the string control vector is not upstream's";
        return false;
    }
    if (MetricsForFace({}) != ShaderVector{0.0f, 0.0f, 0.0f, 64.0f}) {
        detail = "the reset metrics vector is not upstream's";
        return false;
    }

    const std::string_view vertex = shaders::kVertexShaderHlsl;
    const std::string_view pixel = shaders::kPixelShaderHlsl;

    if (!Required(vertex, "register(c220)", "vertex", detail)) { return false; }
    for (const std::string_view token :
         {"register(c220)", "register(c221)", "register(s12)", "register(s13)",
          "register(s14)", "register(s15)", "OUTLINE_PASS"}) {
        if (!Required(pixel, token, "pixel", detail)) { return false; }
    }

    detail = std::format(
        "shader linked ({}; c220 control, c221 metrics, s12-s15 atlas, 2 pixel variants); no compiler, no shader created",
        shaders::kShaderName);
    return true;
}

}  // namespace msdf
