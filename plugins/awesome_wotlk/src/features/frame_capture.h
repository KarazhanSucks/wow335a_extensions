// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// `captureFrame`, translated from `MiscCaptureFrame.h`: the target allocation,
// the two matte passes around the render, the strip readback and the PNG.
//
// **What this is.**  Row 11's last piece.  `capture_tree` (§49) measured the
// tree, `device_api` (§50) measured the device; this file is upstream's
// `captureFrame` body that puts the two together -- everything from
// `CGxDevice::getDevice()` down to the `FRAMECAPTURE_SAVED` message, expression
// for expression:
//
//     1. the device and its `IDirect3DDevice9`, or FRAMECAPTURE_NO_DEVICE;
//     2. the window's width and height out of `cur_window_`, silent below 1.0;
//     3. the capture tree's bounds in window pixels, or FRAMECAPTURE_NO_SIZE;
//     4. the scale -- a requested longest side or a factor, clamped up to
//        0.25 and down to what the caps and the 32-Mpixel budget allow;
//     5. a colour target and a depth-stencil target at that scale, halving the
//        multisample count until the 64-Msample budget fits and falling back to
//        no multisampling at all, or FRAMECAPTURE_NO_RENDER_TARGET;
//     6. two resolved targets (black and white), a 256-row strip target and a
//        system-memory surface for the readback, or
//        FRAMECAPTURE_NO_READBACK_SURFACES;
//     7. the device's render target, depth target and window saved; the
//        window's `right`/`top` set to the target's size; the capture targets
//        bound; the tree's batches dirtied;
//     8. two full-tree renders, cleared to black and to white, each copied to
//        its resolved target; the saved state put back, the window restored and
//        the batches dirtied again -- or FRAMECAPTURE_RENDER_FAILED;
//     9. the path, the strip readback and the unmatte, or
//        FRAMECAPTURE_NOTHING_DRAWN / FRAMECAPTURE_READBACK_FAILED /
//        FRAMECAPTURE_OUT_OF_MEMORY / FRAMECAPTURE_WRITE_FAILED;
//    10. FRAMECAPTURE_SAVED with the path, the drawn box, the scale and the
//        two optional clauses, FRAMECAPTURE_CLAMPED and MSAA/NO_MSAA.
//
// **What this is not, yet.**  Upstream reaches `captureFrame` through a
// `CSimpleTop::onLayerRender` hook and filters what the render passes draw with
// four more hooks -- `CSimpleFrame::onFrameRenderLayerBase`,
// `CRenderBatch::newCbNode` (which also re-arms a `CSimpleModel` and lets a
// scroll frame's ancestor through), and `CCooldown::onFrameRenderLayer`.  Those
// are what make the passes show the requested frame *and nothing else*, and
// they are `features/capture_hooks.h` (§52): the four detours, the pending
// request and the queue that runs these chunks.  What is still missing is the
// Lua surface -- `/fcapture`, the two slash commands and the `FRAMECAPTURE_*`
// globals -- so nothing can arm a request from the game yet; §53 is that
// landing.  Until then a caller that invoked this function directly would
// render the whole UI into the target, and the only caller is the host test,
// which drives a fake device.
//
// **The one deliberate difference: no globals.**  Upstream keeps the
// capture's root frame, its message batch and its pending request in a
// `FrameCaptureState` singleton, because the five hooks need to see them from
// elsewhere.  This file takes the tree, the device, the top and the render
// function as a `Runtime`, and passes the root through the calls that filter on
// it (`captureapi::CaptureTreeSizeOn` takes it explicitly -- §49 already split
// that function that way).  The state the hooks need is `capturehooks`'s, in
// `features/capture_hooks.{h,cpp}`; the capture core does not own one.
//
// **The messages are strings, not calls.**  Upstream runs each
// `FRAMECAPTURE_*` chunk through `framescript::execute` immediately.  The plugin
// returns the chunks in `Report::messages`, already in upstream's Lua
// shape -- `print("|cff33ff99FrameCapture|r: " .. (FRAMECAPTURE_SAVED or
// "FRAMECAPTURE_SAVED"):format(...))` -- so the caller that owns the frame
// script can run them at the point upstream flushes, and the host test can
// compare them without a frame script.  `fmt::FromString`, `FromNumber` and
// `FromFormat` are upstream's three helpers, translated; the output is
// byte-for-byte what `std::format` produced for the same arguments (a
// `to_chars` double and `%03u` decimal control escapes in place of the two
// format calls).
//
// **Why the two-pass structure survives at all.**  A `CSimpleFrame` draws with
// a destination alpha the backbuffer then ignores; over black one pass sees
// `colour * alpha` and over white it sees `colour * alpha + 255 * (1 - alpha)`,
// so the difference is exactly `255 * (1 - alpha)` and the alpha comes back
// per channel.  That is `MatteAlpha`, and the un-premultiply is
// `WriteMattePixel`.  The readback goes through a 256-row strip because a
// full-size system-memory surface would be a second copy of the target at
// whatever the card's caps allow; the strip is what keeps the capture's memory
// bounded by the two resolved targets it already has.
#ifndef WAYSTONE_FEATURES_FRAME_CAPTURE_H_
#define WAYSTONE_FEATURES_FRAME_CAPTURE_H_

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <string>
#include <string_view>
#include <vector>

#include "client/capture_api.h"
#include "client/device_api.h"

namespace framecapture {

// Upstream's five constants, kept as constants.
inline constexpr uint32_t kStripRows = 256;
inline constexpr int kMaxSamples = 8;
inline constexpr uint64_t kPixelBudget = 32ull << 20;   // pixels of each full-size surface
inline constexpr uint64_t kSampleBudget = 64ull << 20;  // pixels x samples of the multisampled targets
inline constexpr float kMinScale = 0.25f;

// What the caller asks for: a frame, and either a longest side in pixels or a
// scale factor.  `longest_side` wins when it is positive, as in upstream.
struct CaptureRequest {
    void* frame = nullptr;  // `CSimpleFrame*`
    float longest_side = 0.0f;
    float scale = 1.0f;
};

// Everything `Capture` reads that is not a constant or a request.
//
// `tree` and `device` are the two modules' resolved targets rather than their
// `Get()` singletons, so the host test can hand in offsets it built and the
// feature does not need a resolved image to be exercised.  `top` is
// `captureapi::Top()` -- `CSimpleTop::get()` -- and `onLayerRender` is
// `captureapi::Targets::onLayerRender` cast to its x64 signature, which is what
// `CSimpleTop::onLayerRender_hook` will call once it exists.  The two aspect
// scales are `aspectapi::AspectNormal()`'s width and height; `ddcToNdc` divides
// by them, so they must be positive or the tree measures zero.
struct Runtime {
    const captureapi::Targets* tree = nullptr;
    const deviceapi::Targets* device = nullptr;
    void* top = nullptr;
    captureapi::OnLayerRenderFn onLayerRender = nullptr;
    float aspect_width = 1.0f;
    float aspect_height = 1.0f;
};

// How the capture ended.  Upstream distinguishes these only by which
// message it prints; an enum keeps the two arms upstream does *not* print
// -- the not-ready guard a port needs, and the window-too-small return the
// upstream makes silently -- out of the message queue where they would be a
// behaviour upstream does not have.
enum class Outcome {
    eSaved,
    eNotReady,  // a null target, top, frame or render function
    eWindowTooSmall,
    eNoDevice,
    eNoSize,
    eNoRenderTarget,
    eNoReadbackSurfaces,
    eRenderFailed,
    eNothingDrawn,
    eReadbackFailed,
    eOutOfMemory,
    eWriteFailed,
};

// What one call did, in the terms upstream's report uses.
//
// `messages` holds the Lua chunks in the order they were produced; a failure
// carries exactly one, and a success carries one.  `path`, `boxWidth` and
// `boxHeight` are upstream's `path`, `box.max_x - box.min_x` and
// `box.max_y - box.min_y`; `wanted` and `scale` are the two numbers the
// FRAMECAPTURE_CLAMPED test compares; `samples` is the multisample count that
// survived the fallback; `width`/`height` are the target's size.
struct Report {
    Outcome outcome = Outcome::eNotReady;
    std::vector<std::string> messages;
    std::string path;
    int boxWidth = 0;
    int boxHeight = 0;
    uint32_t width = 0;
    uint32_t height = 0;
    float wanted = 0.0f;
    float scale = 0.0f;
    int samples = 1;

    bool Saved() const { return outcome == Outcome::eSaved; }
};

// `SYSTEMTIME`, reduced to the fields the path uses.
//
// The header stays free of `<windows.h>`, so a test can name a timestamp and a
// feature can name one without dragging the SDK's macros through every
// includer.  `LocalTimeNow` is upstream's `GetLocalTime(&t)`.
struct CaptureTime {
    int year = 0;
    int month = 0;
    int day = 0;
    int hour = 0;
    int minute = 0;
    int second = 0;
    int millisecond = 0;
};

CaptureTime LocalTimeNow();

// --- upstream's three Lua-literal helpers ------------------------------

namespace fmt {

// `fmt::fromString`: a string as a Lua literal -- backslash and double quote
// escaped, control bytes as `\ddd` decimal.
std::string FromString(std::string_view text);

// `fmt::fromNumber`: `std::format("{}", value)` for a double, which for every
// number this path formats is the same shortest form `std::to_chars` produces.
std::string FromNumber(double value);

// `fmt::fromFormat`: `(GLOBAL or "GLOBAL"):format(args...)`, the expression the
// upstream hands to `capturePrint`.
std::string FromFormat(std::string_view global,
                       std::initializer_list<std::string> args = {});

}  // namespace fmt

// Upstream's two message constructors, public so that the hook layer can
// speak in the same voice.
//
// `capturePrint` wraps a Lua expression in the addon's prefixed print --
// `print("|cff33ff99FrameCapture|r: " .. EXPR)`.  `captureFailed` is the
// nesting upstream uses for every failure: the global `FRAMECAPTURE_FAILED`
// -- or the literal, when the frame script has not defined it -- formatted with
// the inner message, itself formatted from the remaining arguments.
//
// They are here rather than in the .cpp's anonymous namespace because §52's
// hook layer produces one message of its own (`FRAMECAPTURE_HOOKS_FAILED`, the
// upstream's arm for a hook set that would not attach) and has to produce it
// in exactly this shape.  `Capture` uses them throughout; nothing in either
// function touches the client.
std::string CapturePrint(std::string messageExpr);
std::string CaptureFailed(std::string_view global,
                          std::initializer_list<std::string> args = {});

// `capturePath`: the frame's name reduced to alphanumerics and underscores,
// "Anonymous" when that leaves nothing, and a local-time stamp, under
// `Screenshots\`.  Upstream creates that directory inside this function;
// `Capture` does the `CreateDirectoryA` so this stays a pure string function a
// test can call.  `frameName` is `clientapi::FrameName(frame)`, which is null
// for an unnamed frame and for a refused slot -- both spell "Anonymous".
std::string CapturePath(const char* frameName, const CaptureTime& now);

// The multisample count the budget allows: 8, halved while the target's
// pixels times the count exceed `kSampleBudget`, and never below 1.
inline int SampleCount(uint32_t width, uint32_t height) {
    int samples = kMaxSamples;
    while (samples > 1 &&
           static_cast<uint64_t>(width) * height *
                   static_cast<uint64_t>(samples) >
               kSampleBudget) {
        samples /= 2;
    }
    return samples;
}

// `matteAlpha`: straight alpha from the same pixel rendered over black and over
// white, per channel, averaged over the three channels.  The alpha byte of
// either pass is not read -- it is the clear colour's, which both passes set to
// 255.
inline int MatteAlpha(uint32_t onBlack, uint32_t onWhite) {
    int alphaSum = 0;
    for (int c = 0; c < 3; ++c) {
        const int black = static_cast<int>((onBlack >> (8 * c)) & 0xFF);
        const int white = static_cast<int>((onWhite >> (8 * c)) & 0xFF);
        alphaSum += 255 - std::clamp(white - black, 0, 255);
    }
    return (alphaSum + 1) / 3;
}

// `writeMattePixel`: un-premultiply into RGBA, red last.  A caller with alpha
// zero must not call this -- the division is the alpha.
inline void WriteMattePixel(uint32_t onBlack, int alpha, uint8_t* dst) {
    for (int c = 0; c < 3; ++c) {
        const int black = static_cast<int>((onBlack >> (8 * c)) & 0xFF);
        dst[2 - c] = static_cast<uint8_t>(
            (std::min)(255, (black * 255 + alpha / 2) / alpha));
    }
    dst[3] = static_cast<uint8_t>(alpha);
}

// `MatteResult`, minus the write: encoding is a separate step in this plugin so
// that the buffer can be checked without a PNG decoder.
enum class MatteResult { eSaved, eEmpty, eReadFailed, eOutOfMemory };

// One read of rows `[y0, y0 + rows)` of both passes, `width * rows` dwords
// each, `0xAARRGGBB` in memory order.  The two buffers are sized by the caller
// (`BuildMatteImage`) before each read.  Answers false on a device failure.
//
// Upstream reads the two passes through a D3D surface; the plugin keeps the
// two-sweep algorithm over this callback so the algorithm itself -- the part
// with the strip boundary arithmetic -- is testable without a device.
using PassReader = bool (*)(void* context, uint32_t y0, uint32_t rows,
                            uint32_t* black, uint32_t* white);

// The drawn box and its RGBA image: `width`x`height` at the top-left, and
// `minX`/`minY` saying where it sat in the target.
struct MatteImage {
    int width = 0;
    int height = 0;
    int minX = 0;
    int minY = 0;
    std::vector<uint8_t> rgba;
};

// `writeCapturePng`'s two sweeps without the write: find the drawn box over the
// strips, then unmatte just that box.  `width`/`height` are the target's size;
// the reader is called with rows aligned as upstream aligns them.
MatteResult BuildMatteImage(uint32_t width, uint32_t height, PassReader read,
                            void* context, MatteImage& out);

// Run the capture.  Answers `Report::Saved()`.
//
// `frameName` is the requested frame's name (`clientapi::FrameName`) and `now`
// is the timestamp for the path; both are inputs rather than lookups so that
// this function has no dependency on the vtable guard or the clock and so the
// host test can make every message and file name exact.
bool Capture(const Runtime& runtime, const CaptureRequest& request,
             const char* frameName, const CaptureTime& now, Report& report);

}  // namespace framecapture

#endif  // WAYSTONE_FEATURES_FRAME_CAPTURE_H_
