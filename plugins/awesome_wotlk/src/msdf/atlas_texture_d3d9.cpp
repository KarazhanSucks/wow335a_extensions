// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
#include "msdf/atlas_texture_d3d9.h"

#define WIN32_LEAN_AND_MEAN
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <d3d9.h>

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>

#include "log.h"

namespace msdf {
namespace {

// Upstream's texture is `eGxTexArgb8888` in both format and data format,
// which the client maps to D3DFMT_A8R8G8B8; the atlas's RGBA bytes already
// arrive in that byte order, so the upload is a straight copy with no swizzle.
constexpr D3DFORMAT kAtlasFormat = D3DFMT_A8R8G8B8;
constexpr D3DPOOL kAtlasPool = D3DPOOL_MANAGED;

class D3dAtlasTexture final : public AtlasTexture {
public:
    D3dAtlasTexture(IDirect3DDevice9* device, int32_t width, int32_t height,
                    AtlasTextureSource* source)
        : device_(device), width_(width), height_(height), source_(source) {
        device_->AddRef();
    }

    ~D3dAtlasTexture() override {
        ReleaseTexture();
        device_->Release();
    }

    D3dAtlasTexture(const D3dAtlasTexture&) = delete;
    D3dAtlasTexture& operator=(const D3dAtlasTexture&) = delete;

    // The factory calls this once.  A failure there is clean: the factory
    // returns nullptr and the page is refused before it records anything.
    [[nodiscard]]
    bool Create() {
        return CreateTexture();
    }

    void MarkDirty() override {
        if (!EnsureTexture()) { return; }

        D3DLOCKED_RECT locked{};
        if (FAILED(texture_->LockRect(0, &locked, nullptr, 0))) {
            Lost();
            return;
        }

        const Region whole{0, 0, width_, height_};
        uint32_t pitch = 0;
        const uint8_t* const pixels = source_->Pixels(0, whole, pitch);
        if (pixels == nullptr || pitch == 0) {
            // No pending upload: the whole-surface request always means the
            // page is blank.  This is the creation path and the post-reset
            // path -- painting the shared zero row is upstream's
            // `pixels` contract for a full dirty.
            Fill(locked, nullptr, 0);
        } else if (pitch >= static_cast<uint32_t>(width_) * 4) {
            Fill(locked, pixels, pitch);
        } else {
            Fill(locked, nullptr, 0);
        }
        texture_->UnlockRect(0);
    }

    void MarkDirty(const Region& region) override {
        if (region.x0 >= region.x1 || region.y0 >= region.y1 ||
            region.x0 < 0 || region.y0 < 0 ||
            region.x1 > width_ || region.y1 > height_) {
            return;
        }

        if (texture_ == nullptr) {
            // Defensive: the font asks `NeedsCreate` first, but a texture
            // created here must still start blank, or the page's existing
            // glyphs would sit on undefined texels.
            MarkDirty();
            if (texture_ == nullptr) { return; }
        } else if (FAILED(device_->TestCooperativeLevel())) {
            Lost();
            return;
        }

        uint32_t pitch = 0;
        const uint8_t* const pixels = source_->Pixels(0, region, pitch);
        const uint32_t row_bytes =
            static_cast<uint32_t>(region.x1 - region.x0) * 4;
        if (pixels == nullptr || pitch < row_bytes) { return; }

        const RECT rect{region.x0, region.y0, region.x1, region.y1};
        D3DLOCKED_RECT locked{};
        const HRESULT hr = texture_->LockRect(0, &locked, &rect, 0);
        if (FAILED(hr)) {
            wslog::Warn("MSDF atlas: LockRect(%d,%d,%d,%d) failed: 0x%08lX",
                        region.x0, region.y0, region.x1, region.y1,
                        static_cast<unsigned long>(hr));
            Lost();
            return;
        }

        const size_t rows = static_cast<size_t>(region.y1 - region.y0);
        for (size_t y = 0; y < rows; ++y) {
            std::memcpy(static_cast<uint8_t*>(locked.pBits) +
                            y * static_cast<size_t>(locked.Pitch),
                        pixels + y * static_cast<size_t>(pitch), row_bytes);
        }
        texture_->UnlockRect(0);
    }

    [[nodiscard]]
    bool NeedsCreate() const override {
        if (texture_ == nullptr) { return true; }
        return FAILED(device_->TestCooperativeLevel());
    }

private:
    [[nodiscard]]
    bool CreateTexture() {
        if (texture_ != nullptr) { return true; }
        if (FAILED(device_->TestCooperativeLevel())) { return false; }

        IDirect3DTexture9* texture = nullptr;
        const HRESULT hr = device_->CreateTexture(
            static_cast<UINT>(width_), static_cast<UINT>(height_), 1, 0,
            kAtlasFormat, kAtlasPool, &texture, nullptr);
        if (FAILED(hr) || texture == nullptr) {
            if (FAILED(hr)) {
                wslog::Warn("MSDF atlas: CreateTexture(%dx%d) failed: 0x%08lX",
                            width_, height_, static_cast<unsigned long>(hr));
            }
            return false;
        }
        texture_ = texture;
        lost_notified_ = false;
        return true;
    }

    [[nodiscard]]
    bool EnsureTexture() {
        if (texture_ != nullptr) {
            if (!FAILED(device_->TestCooperativeLevel())) { return true; }
            Lost();
            return false;
        }
        if (CreateTexture()) { return true; }
        if (FAILED(device_->TestCooperativeLevel())) { Lost(); }
        return false;
    }

    // The device was lost or could not be locked: the texels are invalid, so
    // the page has to forget its glyphs.  Notifying once per lost episode
    // keeps a run of failed glyphs from evicting the page repeatedly; a
    // successful create arms it again.
    void Lost() {
        ReleaseTexture();
        if (lost_notified_) { return; }
        lost_notified_ = true;
        wslog::Warn("MSDF atlas: device lost; page dropped and its glyphs evicted");
        if (source_ != nullptr) { source_->OnRecreate(); }
    }

    void ReleaseTexture() {
        if (texture_ == nullptr) { return; }
        texture_->Release();
        texture_ = nullptr;
    }

    void Fill(const D3DLOCKED_RECT& locked, const uint8_t* pixels,
              uint32_t pitch) {
        const size_t row_bytes = static_cast<size_t>(width_) * 4;
        for (int32_t y = 0; y < height_; ++y) {
            uint8_t* const dst = static_cast<uint8_t*>(locked.pBits) +
                                 static_cast<size_t>(y) *
                                     static_cast<size_t>(locked.Pitch);
            if (pixels == nullptr) {
                std::memset(dst, 0, row_bytes);
            } else {
                std::memcpy(dst, pixels + static_cast<size_t>(y) * pitch,
                            row_bytes);
            }
        }
    }

    IDirect3DDevice9* device_;
    int32_t width_;
    int32_t height_;
    AtlasTextureSource* source_;
    IDirect3DTexture9* texture_ = nullptr;
    bool lost_notified_ = false;
};

// The seam's factory has no context argument, so the installed device is a
// file-scope pointer -- the same shape as upstream's `CGxDeviceD3dExt::of`.
IDirect3DDevice9* g_installed_device = nullptr;

std::unique_ptr<AtlasTexture> CreateInstalledTexture(
    int32_t width, int32_t height, AtlasTextureSource* source) {
    if (g_installed_device == nullptr || source == nullptr ||
        width <= 0 || height <= 0) {
        return nullptr;
    }
    auto texture =
        std::make_unique<D3dAtlasTexture>(g_installed_device, width, height,
                                          source);
    if (!texture->Create()) { return nullptr; }
    return texture;
}

bool ThisFactoryIsInstalled() {
    return detail::atlas_texture_factory == &CreateInstalledTexture;
}

}  // namespace

bool InstallD3dAtlasTextureFactory(IDirect3DDevice9* device) {
    if (device == nullptr) {
        UninstallD3dAtlasTextureFactory();
        return false;
    }

    if (g_installed_device != device) {
        if (g_installed_device != nullptr) { g_installed_device->Release(); }
        g_installed_device = device;
        device->AddRef();
    }
    SetAtlasTextureFactory(&CreateInstalledTexture);
    wslog::Info(
        "MSDF atlas: D3D9 texture factory installed (A8R8G8B8, managed pool)");
    return true;
}

void UninstallD3dAtlasTextureFactory() {
    if (ThisFactoryIsInstalled()) { SetAtlasTextureFactory(nullptr); }
    if (g_installed_device != nullptr) {
        g_installed_device->Release();
        g_installed_device = nullptr;
    }
}

bool D3dAtlasTextureFactoryInstalled() {
    return ThisFactoryIsInstalled() && g_installed_device != nullptr;
}

}  // namespace msdf
