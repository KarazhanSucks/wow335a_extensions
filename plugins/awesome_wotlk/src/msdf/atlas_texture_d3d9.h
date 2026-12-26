// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
#pragma once

// The client side of `atlas_texture.h`: the factory that realizes an atlas
// page as a real D3D9 texture.
//
// `atlas_texture.h` is the seam.  This file is the one implementation of it
// that ships, and the pair upstream splits between `MSDFFont::AtlasPage`
// (the source) and the client's `CGxTexExt` (the texture).  The texture is
// 16 MiB of managed A8R8G8B8 -- 2048 x 2048, one mip level -- created on the
// device installed here; a region dirty becomes one `LockRect` and a row-wise
// copy, and a full dirty becomes a zero fill.
//
// Managed, not default-pool: a glyph arrives one small region at a time, and a
// default-pool texture can only be locked when it is dynamic, which makes each
// partial update copy or discard the whole surface.  Managed also lets the
// runtime keep a system copy across a reset -- but the implementation still
// drops the texture and calls `AtlasTextureSource::OnRecreate` when
// `TestCooperativeLevel` reports the device is lost, because a page whose
// texels cannot be trusted has to evict its glyphs rather than draw stale UVs.
// The newest glyph of a lost frame is the one casualty: the seam's
// `MarkDirty(region)` has no failure return, so the page cannot un-record it.
//
// Lifetime:
//
//   * Install AddRefs the device once and the factory AddRefs it once more per
//     live page; Uninstall releases the installation's reference and leaves
//     already-created textures alone.  A texture holds its own reference until
//     the page is destroyed, so uninstalling the factory cannot free a device
//     out from under one.
//   * Installing a different device while pages exist does not recreate them:
//     new pages use the new device, old pages keep locking the old one.  The
//     client hooks own that transition; this landing only supplies the factory.
//   * With no device installed the factory returns nullptr, exactly like no
//     factory at all: `MSDFFont::CreateAtlasPage` then refuses the page and
//     every glyph with it.
//
// The factory signature is the seam's, which has no context parameter.  The
// installed device is therefore a translation-unit global, in the same sense
// as upstream's `CGxDeviceD3dExt::of()`.  Installation is expected at
// startup and on the thread that owns the device; nothing here locks.

#include "msdf/atlas_texture.h"

struct IDirect3DDevice9;

namespace msdf {

// Installs a factory that creates a texture on `device`.  With nullptr this
// uninstalls and returns false.
[[nodiscard]]
bool InstallD3dAtlasTextureFactory(IDirect3DDevice9* device);

// Removes this factory if it is the installed one.  Textures already created
// keep working until their pages are destroyed.
void UninstallD3dAtlasTextureFactory();

// True when this translation unit's factory is the installed one and a device
// is held.
[[nodiscard]]
bool D3dAtlasTextureFactoryInstalled();

}  // namespace msdf
