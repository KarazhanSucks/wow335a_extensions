// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// The world frame: the object the client's per-frame update hands to the
// nameplate pass, and the two fields upstream's motion engine reads.
//
// §28 measured the pass and the plate.  This module is the other end of the
// same call: the unique function in `.text` that calls
// `CGUnit_C::UnitNameplatesReposition` also owns the gate around it, and the
// object whose field that gate tests is the client's `CGWorldFrame`.  Nothing
// in the image names that class at the call site, so the two halves are found
// separately and required to meet:
//
//   * **the update**, from the pass: the only direct caller of the reposition,
//     bounded by its chain-merged `.pdata` extent.  Its body holds
//     `test byte ptr [frame], 1`, the `call`, and the clear immediately after
//     the call -- so the gate's field, the pass, and the clear are one
//     measurement rather than three;
//   * **the class**, from RTTI: `.?AVCGWorldFrame@@` names a type descriptor,
//     the descriptor is named by exactly two complete object locators, the
//     primary locator is named by exactly one qword (the vtable's `[-1]`
//     slot), and the vtable is named by exactly two `lea` sites in `.text` --
//     the constructor and the deleting destructor.
//
// The constructor's one store of its `this` through a copied register is the
// static `s_currentWorldFrame`; the destructor zeroes the same cell from a
// register it has just self-xored.  That provenance is the check: a store from
// some other register, or a cell the two functions do not share, refuses.
//
// The 32-bit side is the answer key.  wowdecomp states the two fields, the
// static and the flag:
//
//   WorldFrame.h     /* 0B10 */ uint32_t m_namePlateFlags;
//                    /* 0B14 */ float    m_elapsedSec;
//                    static CGWorldFrame* s_currentWorldFrame;
//   WorldFrame.cpp   // STATIC: 0x00B7436C
//                    this->m_namePlateFlags |= 0x1;      // SetNamePlateUpdate
// upstream        render_dirty_flags_ == 0xB10, scene_time_ == 0xB14
//
// The roles are the same on both clients; the offsets are not.  The x64 client
// puts the same two fields at +0xcf0 and +0xcf4, and its update function tests
// and clears bit 0 exactly as wowdecomp's `m_namePlateFlags` does.
//
// `MarkDirty` is upstream's `markDirty` and is the statement 6d-2
// deferred: `if (CGWorldFrame* wf = get()) wf->render_dirty_flags_ |= 1;`.
// The pass upstream installs sets the same bit at its end, and the client
// clears it after the call -- which is why the next landing needs
// `dirtyClear`/`dirtyClearSize` as well as this write.
#ifndef WAYSTONE_CLIENT_WORLD_API_H_
#define WAYSTONE_CLIENT_WORLD_API_H_

#include <cstddef>
#include <cstdint>
#include <string>

namespace worldapi {

// `render_dirty_flags_`'s bit 0: the nameplate gate.  wowdecomp's
// `SetNamePlateUpdate` is `m_namePlateFlags |= 0x1`, and the update function
// tests and clears the same bit.
constexpr uint32_t kDirtyBit = 1;

// What a successful resolution leaves behind.  Every offset is the client's,
// read out of the code that touches it.
struct Targets {
    // The per-frame world-frame update: the unique direct caller of the
    // reposition, bounded by its chain-merged `.pdata` extent.
    uint8_t* update = nullptr;

    // The `E8` inside `update` that runs the reposition, and the seven-byte
    // clear that follows it.  The clear is the instruction immediately after
    // the call on every release measured; its length is recorded rather than
    // assumed because the next landing overwrites those bytes.
    uint8_t* repositionCall = nullptr;
    uint8_t* dirtyClear = nullptr;
    size_t dirtyClearSize = 0;

    // `CGWorldFrame::render_dirty_flags_` and `scene_time_`, frame-relative.
    // The second is required to be the first plus four: the check derives it
    // from a `movss` read off the same register, and the 32-bit client states
    // the same adjacency (`m_namePlateFlags`, then `m_elapsedSec`).
    size_t renderDirtyOffset = 0;
    size_t sceneTimeOffset = 0;

    // The static `CGWorldFrame* s_currentWorldFrame`, in writable data.  It is
    // the constructor's `this` store and the destructor's zero store; see the
    // header comment for why that pair is the identity.
    uint8_t* currentWorldFrameCell = nullptr;

    // The two functions that name the cell, kept because they are the proof of
    // which static it is and because a later landing may want to check the
    // pointer against them.
    uint8_t* constructor = nullptr;
    uint8_t* destructor = nullptr;

    // The primary complete object locator's vtable, eight bytes past the
    // locator qword.  The two `lea` sites above name it.
    uint8_t* primaryVtable = nullptr;
};

// The one piece of the frame module this check cannot derive for itself.  The
// reposition's address is `frame_api.h`'s measurement; passing it in rather
// than searching for it a second time keeps the route's owner in one module
// and makes the agreement between the two a checked claim.
struct Relations {
    const uint8_t* reposition = nullptr;
};

// Resolve every address above against the host module, or answer false and say
// why, having bound nothing.
//
// Requires `frameapi::Ready()`: this module starts from the reposition's
// caller, and a pass that moved would make the update's identity a plausible
// answer to the wrong question.
bool Resolve(std::string& error);

// True when every check above passed.
bool Ready();

// What `Resolve` found.  Only meaningful once `Ready()`.
const Targets& Get();

// --- the running client ------------------------------------------------------
//
// `CurrentWorldFrame()` reads the static.  The client writes it in its world
// frame's constructor and clears it in the destructor, so it is null outside a
// world.  Every accessor below is a no-op or zero in that state, which is what
// lets a feature call `MarkDirty()` unconditionally.
void* CurrentWorldFrame();

// Upstream's `markDirty()`: `render_dirty_flags_ |= kDirtyBit`, on the
// current world frame if there is one.  It is 6d-2's deferred statement.
void MarkDirty();

// Upstream's `worldRenderDirty_site`: overwrite the client's seven-byte
// clear with `nop`s, so that the bit the replacement pass sets at the end of
// every frame is still set when the next frame's gate tests it.  Without this
// the pass would run once and then wait for some other code to dirty the frame,
// which is the opposite of what upstream's every-frame engine wants.
//
// The bytes and the length are `Targets::dirtyClear`/`dirtyClearSize`, measured
// from the instruction itself.  The write is the plugin's, not the client's, so
// it restores the page protection it found.  Answers false before `Resolve`,
// on a null site, or when the protection change is refused.
bool NopDirtyClear();

// The same against an explicit set of targets, for the host: the site is a
// pointer in the caller's own memory rather than the client's `.text`.
bool NopDirtyClearAt(const Targets& targets);

// `scene_time_`, the per-frame delta upstream clamps for its motion.
float SceneTime();

// The same three operations against an explicit frame and an explicit set of
// targets.  They are what `the host tests` exercises, because a
// host cannot load a real client; the accessors above are these against
// `Get()` and `CurrentWorldFrame()`.  Like upstream's `markDirty`, the
// write does nothing to a null frame and preserves every other bit.
uint32_t RenderDirtyFlagsOf(const Targets& targets, const void* frame);
void MarkDirtyOn(const Targets& targets, void* frame);
float SceneTimeOf(const Targets& targets, const void* frame);

// --- the check, without an image --------------------------------------------
//
// The same split as `frame_api.h`, for the same reason: every claim here is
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
// The constants compared rather than derived are `kDirtyBit`, the RTTI name
// `.?AVCGWorldFrame@@`, the two object-locator offsets (0 and 0x38), and the
// descriptor's zero spare qword.  Everything else is measured: the caller, the
// two field offsets, the clear's site and size, the cell, and the two
// functions that write it.
bool CheckIn(const Image& image, const Relations& relations, BodyLookup body,
             Targets& out, std::string& error);

}  // namespace worldapi

#endif  // WAYSTONE_CLIENT_WORLD_API_H_
