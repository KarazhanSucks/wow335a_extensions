// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// `captureFrame`'s body: the device calls, the two passes, the readback and the
// PNG.  `frame_capture.h` states the translation and what is deferred; this
// file is the code, laid out in upstream's own order so a reader can put
// the two side by side.
#include "features/frame_capture.h"

#include <charconv>
#include <cctype>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <memory>
#include <new>
#include <utility>

// The SDK headers are for the vtable layout and the constants, not for a link:
// every call goes through an interface pointer whose table the client's device
// already carries, so nothing here needs d3d9.lib (the design notes measured the
// offsets; the compiler here derives the same ones from the SDK).
//
// NOMINMAX is load-bearing: `windows.h` otherwise defines `min` and `max` as
// function-like macros, and the inline helpers in the header -- which the host
// test includes after this file does not -- call `std::min`.
#define WIN32_LEAN_AND_MEAN
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <d3d9.h>

#define STB_IMAGE_WRITE_STATIC
#define STB_IMAGE_WRITE_IMPLEMENTATION
#include "third_party/stb/stb_image_write.h"

namespace framecapture {
namespace {

// `ComRelease`: upstream's deleter.  A surface answered by the device
// starts with one reference, and this is the only place the plugin gives it back.
struct ComRelease {
    void operator()(IUnknown* object) const {
        if (object != nullptr) {
            object->Release();
        }
    }
};

using SurfacePtr = std::unique_ptr<IDirect3DSurface9, ComRelease>;

// `createTarget`: an `A8R8G8B8` render target at the requested multisampling,
// or null.  Not lockable -- the capture never locks it; the system-memory
// surface is the one that gets locked.
SurfacePtr CreateTarget(IDirect3DDevice9* d3d, uint32_t width, uint32_t height,
                        D3DMULTISAMPLE_TYPE samples) {
    IDirect3DSurface9* surface = nullptr;
    if (FAILED(d3d->CreateRenderTarget(width, height, D3DFMT_A8R8G8B8, samples,
                                       0, FALSE, &surface, nullptr))) {
        return nullptr;
    }
    return SurfacePtr{surface};
}

// `hasStencil`: the four depth formats with a stencil byte, so the clear can
// include `D3DCLEAR_STENCIL` only where there is one to clear.
bool HasStencil(D3DFORMAT format) {
    return format == D3DFMT_D24S8 || format == D3DFMT_D24X4S4 ||
           format == D3DFMT_D15S1 || format == D3DFMT_D24FS8;
}

// `StripReader`: copies rows `[y0, y0 + rows)` of a resolved pass through a
// strip-sized render target and into the system-memory surface, then into the
// caller's dwords.  The strip is `width` x `kStripRows`; the readback surface
// matches it, so nothing here is ever the target's size.
struct StripReader {
    IDirect3DDevice9* d3d = nullptr;
    IDirect3DSurface9* strip = nullptr;
    IDirect3DSurface9* sys = nullptr;
    IDirect3DSurface9* black = nullptr;
    IDirect3DSurface9* white = nullptr;
    uint32_t width = 0;

    bool ReadOne(IDirect3DSurface9* source, uint32_t y0, uint32_t rows,
                 uint32_t* out) const {
        const RECT srcRect{0, static_cast<LONG>(y0),
                           static_cast<LONG>(width),
                           static_cast<LONG>(y0 + rows)};
        const RECT dstRect{0, 0, static_cast<LONG>(width),
                           static_cast<LONG>(rows)};
        if (FAILED(d3d->StretchRect(source, &srcRect, strip, &dstRect,
                                    D3DTEXF_NONE))) {
            return false;
        }
        if (FAILED(d3d->GetRenderTargetData(strip, sys))) {
            return false;
        }
        D3DLOCKED_RECT locked{};
        if (FAILED(sys->LockRect(&locked, nullptr, D3DLOCK_READONLY))) {
            return false;
        }
        const size_t pitch = static_cast<size_t>(locked.Pitch);
        const auto* const bits = static_cast<const uint8_t*>(locked.pBits);
        for (uint32_t y = 0; y < rows; ++y) {
            std::memcpy(&out[static_cast<size_t>(y) * width],
                        bits + static_cast<size_t>(y) * pitch,
                        static_cast<size_t>(width) * 4);
        }
        sys->UnlockRect();
        return true;
    }

    static bool Read(void* context, uint32_t y0, uint32_t rows,
                     uint32_t* blackRows, uint32_t* whiteRows) {
        const auto* const self = static_cast<const StripReader*>(context);
        return self->ReadOne(self->black, y0, rows, blackRows) &&
               self->ReadOne(self->white, y0, rows, whiteRows);
    }
};

}  // namespace

// --- the three Lua-literal helpers ------------------------------------------

namespace fmt {

std::string FromString(std::string_view text) {
    std::string literal = "\"";
    for (const unsigned char c : text) {
        if (c == '\\' || c == '"') {
            literal += '\\';
            literal += static_cast<char>(c);
        } else if (c < 0x20) {
            char escaped[5] = {};
            std::snprintf(escaped, sizeof escaped, "\\%03u",
                          static_cast<unsigned>(c));
            literal += escaped;
        } else {
            literal += static_cast<char>(c);
        }
    }
    return literal + '"';
}

std::string FromNumber(double value) {
    char buffer[64] = {};
    const auto converted = std::to_chars(buffer, buffer + sizeof buffer, value);
    if (converted.ec != std::errc()) {
        return "0";
    }
    return std::string(buffer, converted.ptr);
}

std::string FromFormat(std::string_view global,
                       std::initializer_list<std::string> args) {
    const std::string name(global);
    std::string expr = "(" + name + " or \"" + name + "\"):format(";
    const char* separator = "";
    for (const std::string& arg : args) {
        expr += separator;
        expr += arg;
        separator = ", ";
    }
    return expr + ')';
}

}  // namespace fmt

// --- the two message constructors --------------------------------------------

std::string CapturePrint(std::string messageExpr) {
    return "print(\"|cff33ff99FrameCapture|r: \" .. " + messageExpr + ")";
}

std::string CaptureFailed(std::string_view global,
                          std::initializer_list<std::string> args) {
    return CapturePrint(fmt::FromFormat(
        "FRAMECAPTURE_FAILED",
        {fmt::FromFormat(global, args)}));
}

// --- the clock and the path --------------------------------------------------

CaptureTime LocalTimeNow() {
    SYSTEMTIME t{};
    GetLocalTime(&t);
    CaptureTime out;
    out.year = t.wYear;
    out.month = t.wMonth;
    out.day = t.wDay;
    out.hour = t.wHour;
    out.minute = t.wMinute;
    out.second = t.wSecond;
    out.millisecond = t.wMilliseconds;
    return out;
}

std::string CapturePath(const char* frameName, const CaptureTime& now) {
    std::string name;
    if (frameName != nullptr) {
        for (const char ch : std::string_view(frameName)) {
            if (std::isalnum(static_cast<unsigned char>(ch)) != 0 || ch == '_') {
                name += ch;
            }
        }
    }
    if (name.empty()) {
        name = "Anonymous";
    }
    char path[512] = {};
    std::snprintf(path, sizeof path,
                  "Screenshots\\FrameCapture_%s_%04d%02d%02d_%02d%02d%02d_%03d"
                  ".png",
                  name.c_str(), now.year, now.month, now.day, now.hour,
                  now.minute, now.second, now.millisecond);
    return path;
}

MatteResult BuildMatteImage(uint32_t width, uint32_t height, PassReader read,
                            void* context, MatteImage& out) {
    out = MatteImage{};
    if (width == 0 || height == 0) {
        return MatteResult::eEmpty;
    }
    std::vector<uint32_t> blackRows;
    std::vector<uint32_t> whiteRows;
    uint32_t minX = width;
    uint32_t minY = height;
    uint32_t maxX = 0;
    uint32_t maxY = 0;

    // First sweep: every strip, only to find the box that has any alpha at all.
    for (uint32_t y0 = 0; y0 < height; y0 += kStripRows) {
        const uint32_t rows = (std::min)(kStripRows, height - y0);
        blackRows.resize(static_cast<size_t>(width) * rows);
        whiteRows.resize(static_cast<size_t>(width) * rows);
        if (!read(context, y0, rows, blackRows.data(), whiteRows.data())) {
            return MatteResult::eReadFailed;
        }
        for (uint32_t y = 0; y < rows; ++y) {
            for (uint32_t x = 0; x < width; ++x) {
                const size_t i = static_cast<size_t>(y) * width + x;
                if (MatteAlpha(blackRows[i], whiteRows[i]) == 0) {
                    continue;
                }
                minX = (std::min)(minX, x);
                maxX = (std::max)(maxX, x);
                minY = (std::min)(minY, y0 + y);
                maxY = (std::max)(maxY, y0 + y);
            }
        }
    }
    if (minX > maxX || minY > maxY) {
        return MatteResult::eEmpty;
    }

    // Second sweep: just the strips the box touches, unmatting only its columns
    // and rows.  A pixel inside the box that alpha says is empty stays zeroed,
    // which is upstream's `continue` over a zeroed buffer.
    const uint32_t boxWidth = maxX - minX + 1;
    const uint32_t boxHeight = maxY - minY + 1;
    std::vector<uint8_t> rgba;
    try {
        rgba.resize(static_cast<size_t>(boxWidth) * boxHeight * 4);
    } catch (const std::bad_alloc&) {
        return MatteResult::eOutOfMemory;
    }
    for (uint32_t y0 = minY - (minY % kStripRows); y0 <= maxY;
         y0 += kStripRows) {
        const uint32_t rows = (std::min)(kStripRows, height - y0);
        blackRows.resize(static_cast<size_t>(width) * rows);
        whiteRows.resize(static_cast<size_t>(width) * rows);
        if (!read(context, y0, rows, blackRows.data(), whiteRows.data())) {
            return MatteResult::eReadFailed;
        }
        for (uint32_t y = (std::max)(y0, minY); y < y0 + rows && y <= maxY;
             ++y) {
            for (uint32_t x = minX; x <= maxX; ++x) {
                const size_t i = static_cast<size_t>(y - y0) * width + x;
                const int alpha = MatteAlpha(blackRows[i], whiteRows[i]);
                if (alpha == 0) {
                    continue;
                }
                const size_t offset =
                    (static_cast<size_t>(y - minY) * boxWidth + (x - minX)) *
                    4;
                WriteMattePixel(blackRows[i], alpha, &rgba[offset]);
            }
        }
    }

    out.width = static_cast<int>(boxWidth);
    out.height = static_cast<int>(boxHeight);
    out.minX = static_cast<int>(minX);
    out.minY = static_cast<int>(minY);
    out.rgba = std::move(rgba);
    return MatteResult::eSaved;
}

// --- the capture ------------------------------------------------------------

bool Capture(const Runtime& runtime, const CaptureRequest& request,
             const char* frameName, const CaptureTime& now, Report& report) {
    report = Report{};
    if (runtime.tree == nullptr || runtime.device == nullptr ||
        runtime.top == nullptr || runtime.onLayerRender == nullptr ||
        request.frame == nullptr) {
        report.outcome = Outcome::eNotReady;
        return false;
    }
    const captureapi::Targets& tree = *runtime.tree;
    const deviceapi::Targets& deviceTargets = *runtime.device;

    // `CGxDevice::getDevice()` and `CGxDeviceD3d::of()`, then the device's own
    // `d3d_device_`.  `of()` refusing is upstream's `d3d_device == nullptr`
    // arm; the second test is upstream's null field.
    void* const device = deviceapi::DeviceOn(deviceTargets);
    IDirect3DDevice9* const d3d = static_cast<IDirect3DDevice9*>(
        deviceapi::D3dDeviceOn(deviceTargets, device));
    if (device == nullptr || deviceapi::OfOn(deviceTargets, device) == nullptr ||
        d3d == nullptr) {
        report.outcome = Outcome::eNoDevice;
        report.messages.push_back(CaptureFailed("FRAMECAPTURE_NO_DEVICE"));
        return false;
    }

    const float windowWidth = deviceapi::WindowWidthOn(deviceTargets, device);
    const float windowHeight = deviceapi::WindowHeightOn(deviceTargets, device);
    if (windowWidth < 1.0f || windowHeight < 1.0f) {
        // Upstream's silent return: no message, no file.
        report.outcome = Outcome::eWindowTooSmall;
        return false;
    }

    const captureapi::Size treeSize = captureapi::CaptureTreeSizeOn(
        tree, runtime.top, request.frame, windowWidth, windowHeight,
        runtime.aspect_width, runtime.aspect_height);
    const float treeLongest = (std::max)(treeSize.width, treeSize.height);
    if (treeLongest < 1.0f) {
        report.outcome = Outcome::eNoSize;
        report.messages.push_back(CaptureFailed("FRAMECAPTURE_NO_SIZE"));
        return false;
    }

    // Every UI viewport is normalized against `cur_window_`, so scaling the
    // window scales models, scroll children and the minimap with everything
    // else; clamp uniformly or the aspect would change.  `maxScale` is the
    // caps' two limits and the pixel budget, whichever is tightest.
    const float wanted = request.longest_side > 0.0f
                             ? request.longest_side / treeLongest
                             : request.scale;
    const float maxScale = (std::min)({
        static_cast<float>(deviceapi::MaxTextureWidthOn(deviceTargets, device)) /
            windowWidth,
        static_cast<float>(
            deviceapi::MaxTextureHeightOn(deviceTargets, device)) /
            windowHeight,
        std::sqrt(static_cast<float>(kPixelBudget) /
                  (windowWidth * windowHeight))});
    const float scale =
        std::clamp(wanted, kMinScale, (std::max)(kMinScale, maxScale));
    const uint32_t width =
        static_cast<uint32_t>(std::lround(windowWidth * scale));
    const uint32_t height =
        static_cast<uint32_t>(std::lround(windowHeight * scale));

    // The depth target takes the default depth surface's format, so the render
    // sees the same stencil the client does; D24S8 when there is no default.
    D3DFORMAT depthFormat = D3DFMT_D24S8;
    IDirect3DSurface9* const defaultDepth =
        static_cast<IDirect3DSurface9*>(
            deviceapi::DefaultDepthSurfaceOn(deviceTargets, device));
    D3DSURFACE_DESC depthDesc{};
    if (defaultDepth != nullptr &&
        SUCCEEDED(defaultDepth->GetDesc(&depthDesc))) {
        depthFormat = depthDesc.Format;
    }

    const int samples = SampleCount(width, height);
    SurfacePtr color;
    SurfacePtr depth;
    int usedSamples = samples;
    for (;; usedSamples /= 2) {
        const D3DMULTISAMPLE_TYPE multisample =
            usedSamples > 1
                ? static_cast<D3DMULTISAMPLE_TYPE>(usedSamples)
                : D3DMULTISAMPLE_NONE;
        color = CreateTarget(d3d, width, height, multisample);
        IDirect3DSurface9* rawDepth = nullptr;
        if (color != nullptr &&
            SUCCEEDED(d3d->CreateDepthStencilSurface(
                width, height, depthFormat, multisample, 0, TRUE, &rawDepth,
                nullptr))) {
            depth.reset(rawDepth);
            break;
        }
        color.reset();
        if (usedSamples <= 1) {
            report.outcome = Outcome::eNoRenderTarget;
            report.messages.push_back(CaptureFailed(
                "FRAMECAPTURE_NO_RENDER_TARGET",
                {fmt::FromNumber(width), fmt::FromNumber(height)}));
            return false;
        }
    }

    const SurfacePtr black = CreateTarget(d3d, width, height,
                                          D3DMULTISAMPLE_NONE);
    const SurfacePtr white = CreateTarget(d3d, width, height,
                                          D3DMULTISAMPLE_NONE);
    const SurfacePtr strip = CreateTarget(d3d, width, kStripRows,
                                          D3DMULTISAMPLE_NONE);
    IDirect3DSurface9* rawSystem = nullptr;
    if (black == nullptr || white == nullptr || strip == nullptr ||
        FAILED(d3d->CreateOffscreenPlainSurface(
            width, kStripRows, D3DFMT_A8R8G8B8, D3DPOOL_SYSTEMMEM,
            &rawSystem, nullptr))) {
        report.outcome = Outcome::eNoReadbackSurfaces;
        report.messages.push_back(CaptureFailed(
            "FRAMECAPTURE_NO_READBACK_SURFACES",
            {fmt::FromNumber(width), fmt::FromNumber(height)}));
        return false;
    }
    const SurfacePtr system{rawSystem};

    // Bound straight through d3d: the engine keeps thinking it draws to the
    // backbuffer, so its viewport and scissor math keeps the backbuffer's Y
    // orientation and nothing the engine tracks has to be restored.  The
    // window's size, though, is the engine's, and the two passes change it.
    IDirect3DSurface9* rawSavedColor = nullptr;
    IDirect3DSurface9* rawSavedDepth = nullptr;
    d3d->GetRenderTarget(0, &rawSavedColor);
    d3d->GetDepthStencilSurface(&rawSavedDepth);
    const SurfacePtr savedColor{rawSavedColor};
    const SurfacePtr savedDepth{rawSavedDepth};
    const deviceapi::WindowRect savedWindow =
        deviceapi::WindowRectOn(deviceTargets, device);

    deviceapi::WindowRect passWindow = savedWindow;
    passWindow.right = static_cast<float>(width);
    passWindow.top = static_cast<float>(height);
    deviceapi::SetWindowRectOn(deviceTargets, device, passWindow);
    d3d->SetRenderTarget(0, color.get());
    d3d->SetDepthStencilSurface(depth.get());
    captureapi::MarkAllBatchesDirtyOn(tree, runtime.top);

    const DWORD clearFlags =
        D3DCLEAR_TARGET | D3DCLEAR_ZBUFFER |
        (HasStencil(depthFormat) ? D3DCLEAR_STENCIL : 0);
    const auto renderPass = [&](D3DCOLOR clearColor,
                                IDirect3DSurface9* resolved) {
        const D3DVIEWPORT9 fullViewport{0, 0, width, height, 0.0f, 1.0f};
        const RECT fullRect{0, 0, static_cast<LONG>(width),
                            static_cast<LONG>(height)};
        d3d->SetViewport(&fullViewport);
        d3d->SetScissorRect(&fullRect);
        d3d->Clear(0, nullptr, clearFlags, clearColor, 1.0f, 0);
        deviceapi::SetViewportDirtyOn(deviceTargets, device, 1);
        deviceapi::SetScissorDirtyOn(deviceTargets, device, 1);
        runtime.onLayerRender(runtime.top);
        return SUCCEEDED(d3d->StretchRect(color.get(), nullptr, resolved,
                                          nullptr, D3DTEXF_NONE));
    };
    const bool rendered = renderPass(0xFF000000, black.get()) &&
                          renderPass(0xFFFFFFFF, white.get());

    deviceapi::SetWindowRectOn(deviceTargets, device, savedWindow);
    d3d->SetRenderTarget(0, savedColor.get());
    d3d->SetDepthStencilSurface(savedDepth.get());
    deviceapi::SetViewportDirtyOn(deviceTargets, device, 1);
    deviceapi::SetScissorDirtyOn(deviceTargets, device, 1);
    captureapi::MarkAllBatchesDirtyOn(tree, runtime.top);

    if (!rendered) {
        report.outcome = Outcome::eRenderFailed;
        report.messages.push_back(CaptureFailed("FRAMECAPTURE_RENDER_FAILED"));
        return false;
    }

    CreateDirectoryA("Screenshots", nullptr);
    const std::string path = CapturePath(frameName, now);
    report.path = path;

    StripReader reader;
    reader.d3d = d3d;
    reader.strip = strip.get();
    reader.sys = system.get();
    reader.black = black.get();
    reader.white = white.get();
    reader.width = width;

    MatteImage image;
    switch (BuildMatteImage(width, height, &StripReader::Read, &reader,
                            image)) {
        case MatteResult::eSaved:
            break;
        case MatteResult::eEmpty:
            report.outcome = Outcome::eNothingDrawn;
            report.messages.push_back(CaptureFailed("FRAMECAPTURE_NOTHING_DRAWN"));
            return false;
        case MatteResult::eReadFailed:
            report.outcome = Outcome::eReadbackFailed;
            report.messages.push_back(CaptureFailed("FRAMECAPTURE_READBACK_FAILED"));
            return false;
        case MatteResult::eOutOfMemory:
            report.outcome = Outcome::eOutOfMemory;
            report.messages.push_back(CaptureFailed("FRAMECAPTURE_OUT_OF_MEMORY"));
            return false;
    }
    if (stbi_write_png(path.c_str(), image.width, image.height, 4,
                       image.rgba.data(), image.width * 4) == 0) {
        report.outcome = Outcome::eWriteFailed;
        report.messages.push_back(
            CaptureFailed("FRAMECAPTURE_WRITE_FAILED", {fmt::FromString(path)}));
        return false;
    }

    report.outcome = Outcome::eSaved;
    report.boxWidth = image.width;
    report.boxHeight = image.height;
    report.width = width;
    report.height = height;
    report.wanted = wanted;
    report.scale = scale;
    report.samples = usedSamples;

    const std::string clamped =
        wanted > scale + 0.001f
            ? fmt::FromFormat("FRAMECAPTURE_CLAMPED", {fmt::FromNumber(wanted)})
            : fmt::FromString("");
    const std::string msaa =
        usedSamples > 1
            ? fmt::FromFormat("FRAMECAPTURE_MSAA",
                              {fmt::FromNumber(usedSamples)})
            : fmt::FromFormat("FRAMECAPTURE_NO_MSAA");
    report.messages.push_back(CapturePrint(fmt::FromFormat(
        "FRAMECAPTURE_SAVED",
        {fmt::FromString(path), fmt::FromNumber(image.width),
         fmt::FromNumber(image.height), fmt::FromNumber(scale), clamped,
         msaa})));
    return true;
}

}  // namespace framecapture
