// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// The D3D device: `CGxDevice`'s singleton, `CGxDeviceD3d`'s measured block,
// the two subclasses the client can construct, and the reads `captureFrame`
// makes of all three.
//
// Row 11's `CaptureFrame` calls `CGxDevice::getDevice()` once, asks
// `CGxDeviceD3d::of()` whether the device is a D3D one, and then reads six
// fields: the `IDirect3DDevice9*`, the window's width and height, the two caps
// that bound a target, the default depth surface, and the two dirty flags it
// sets around its own render passes.  Upstream states every one of them
// (`AwesomeWotlkLib/MiscCaptureFrame.h` and `Graphics/CGxDeviceD3d.h`):
//
//     CGxDevice* CGxDevice::getDevice() {
//         return *reinterpret_cast<CGxDevice**>(0x00C5DF88);
//     }
//
//     CGxDeviceD3d* CGxDeviceD3d::of(CGxDevice* device) {
//         if (device == nullptr) { return nullptr; }
//         const uintptr_t vtbl = *reinterpret_cast<const uintptr_t*>(device);
//         if (vtbl != kD3dVtbl && vtbl != kD3d9ExVtbl) { return nullptr; }
//         return static_cast<CGxDeviceD3d*>(device);
//     }
//
//     void captureFrame(...) {
//         CGxDevice* device = CGxDevice::getDevice();
//         CGxDeviceD3d* d3d_device = CGxDeviceD3d::of(device);
//         if (d3d_device == nullptr || d3d_device->d3d_device_ == nullptr) ...
//         const float window_w = device->cur_window_.right;
//         const float window_h = device->cur_window_.top;
//         ... caps_.MaxTextureWidth / caps_.MaxTextureHeight ...
//         ... default_depth_surface_->GetDesc(&depth_desc) ...
//         device->viewport_dirty_ = 1;
//         device->scissor_dirty_ = 1;
//     }
//
// Upstream's 32-bit class is the answer key.  It says which objects exist
// and in what order, and wowdecomp states where they landed on 32-bit:
//
//   CGxDevice.h       m_defWindowRect 0x164, m_curWindowRect 0x174,
//                     m_viewportDirty 0xF6C, m_scissorRectDirty 0x2534
//   CGxDeviceD3d.h    m_d3d 0x3978, m_d3dDevice 0x397C, m_d3dCaps 0x3980,
//                     m_defColorSurface 0x3B3C, m_defDepthSurface 0x3B40,
//                     sizeof(CGxDeviceD3d) 0x3EA4
//   CGxDeviceD3d.h    kD3dVtbl 0x00A2E718, kD3d9ExVtbl 0x00A2F500
//   CGxDevice.cpp     g_theGxDevicePtr 0x00C5DF88 (STATIC)
//   CGxDeviceD3d.cpp  CreateCGxDeviceD3d 0x00689EF0 allocates
//                     sizeof(CGxDeviceD3d) and placement-news the class;
//                     CGxDeviceD3d9Ex's factory is 0x0068C220
//   MiscCaptureFrame  captureFrame uses the five fields above and no others
//
// **The x64 derivation, rule by rule.**  No disassembler runs in the shipped
// code; the rules are byte shapes over the whole `.text`, and
// `the analysis scripts` is the Capstone re-derivation behind the
// prose.  The module decodes instruction boundaries with `x64::Decode` and
// classifies operands with a narrow reader of its own; the verifier re-derives
// the same answers with raw bytes, without that decoder.
//
//   A. The class.  `".?AVCGxDeviceD3d@@"` occurs once in the data.  Its type
//      descriptor's spare qword is zero, exactly one complete object locator
//      names it at object offset 0, that locator's qword occurs once in the
//      data, and the vtable starts eight bytes after it.  A `REX.W lea` of the
//      vtable in `.text` is the constructor's candidate.
//   B. The constructor and its factory.  Of the two vtable-`lea` candidates
//      (the class and its deleting destructor), exactly one body is the target
//      of exactly one `E9 rel32` elsewhere in `.text`.  That body is the
//      constructor and the tail jump is its factory.  The factory's body holds
//      exactly one `mov ecx, imm32`; the immediate is the class size.  On these
//      nine releases the factory is upstream's `CreateCGxDeviceD3d`:
//      `sub rsp,0x28; xor r9d,r9d; lea rdx,[rip]; mov r8d,7/8; mov ecx,size;
//      call allocator; test rax,rax; je +5; mov rcx,rax; add rsp,0x28;
//      jmp constructor`.
//   C. The singleton and the other subclass.  Exactly one body calls the D3d
//      factory directly and stores `rax` into a writable RIP-relative cell with
//      `48 89 05 disp32`; that body is `CreateGxDevice` and the cell is
//      `g_theGxDevicePtr`.  The same body's three direct `E8` arms are the
//      OpenGL factory, the D3d factory and the second subclass's factory --
//      exactly three distinct targets, one of them the D3d factory, one the
//      other class.  The other class is `CGxDeviceD3d9Ex` on the five newer
//      releases and `CGxDeviceD3d11` on the four older ones; it is resolved by
//      its own RTTI chain and must be reached by its own factory in that
//      switch.  `of()` compares against the D3d vtable and, when the second
//      class is `D3d9Ex`, against the Ex vtable; a `D3d11` vtable is never
//      accepted.
//      The same body makes exactly two indirect calls through memory, after
//      the cell store and on the same base register, with byte slots 0x10
//      apart and the higher first.  They are the two virtual calls
//      `CreateGxDevice` makes on the device it just constructed.  The module
//      ships them as provenance, not as named interface methods.
//   E. `m_d3d` and `m_d3dDevice`.  The `IDirect3D9` pointer is the only
//      receiver of a virtual call to slot 0x80 (`CreateDevice`) whose stack
//      argument at `[rsp+0x30]` is a `lea` of `receiver+8`.  The receiver's
//      field is `m_d3d`; the stack argument's field is `m_d3dDevice`.  Exactly
//      one pair may exist.  The slot is `IDirect3D9::CreateDevice`
//      (index 16, 0x80), and upstream's `ILoadD3dLib`/`CreateDevice`
//      order fixes the roles: the object created here is the device.
//   D. `m_d3dCaps`.  A virtual call to slot 0x70 (`IDirect3D9::GetDeviceCaps`)
//      whose receiver is `m_d3d` and whose `r9` is `lea receiver+0x10` names
//      the caps field.  The 0x10 is measured on the releases whose call
//      resolves strictly; on build-1 the compiler split the vtable load and
//      the call across a branch, so the fallback takes the `lea r9,[this+C]`
//      that feeds the call, with `this` proved by the body's own
//      `mov reg,rcx` and the `mov r8d,1` argument, and requires C to be
//      `m_d3d+0x10` -- the pair the strict shape measures.
//      Exactly one pair (or one fallback value) may exist, and it must agree
//      with E.  Upstream's two pointers are four bytes apart on 32-bit;
//      two pointers are eight bytes apart and the `D3DCAPS9` begins at +0x10.
//   F. The default surfaces.  A virtual call to slot 0x130
//      (`IDirect3DDevice9::GetRenderTarget`) whose receiver is
//      `[this+m_d3dDevice]` and whose `r8` is `lea this+X` fills
//      `m_defColorSurface` at X.  The same shape at slot 0x140
//      (`GetDepthStencilSurface`) with `rdx` names `m_defDepthSurface`.
//      Exactly one X may exist for each, and the depth cell is the colour cell
//      plus eight -- upstream's `m_defColorSurface` and
//      `m_defDepthSurface` four bytes apart, translated to two pointers.
//   G. The dirty flags.  A virtual call to slot 0x178
//      (`IDirect3DDevice9::SetViewport`) whose receiver is
//      `[this+m_d3dDevice]`, followed within four instructions by a zero store
//      to `[this+X]`, names `m_viewportDirty` at X.  Slot 0x258
//      (`SetScissorRect`) names `m_scissorRectDirty`.  The store may be an
//      immediate zero or a register the body has already zeroed, which is why
//      the rule resolves the register backwards rather than reading the byte.
//      Exactly one X may exist for each.  The two setters are the wrappers
//      wowdecomp states at `CGxDeviceD3d.cpp:978` and `:2153`, and the field
//      they clear is the one `captureFrame` writes back to 1.
//      The measured distance `m_scissorRectDirty - m_viewportDirty` is
//      0x15C8 on both families, which is upstream's 0x2534 - 0xF6C.
//   H. The window rect.  The viewport body above contains a direct call to a
//      leaf whose whole body is `lea rax,[rcx+D]; ret`; D is
//      `m_curWindowRect`.  `m_defWindowRect` is D - 0x10 on both the
// upstream (0x174 - 0x164) and the client, and a leaf of its own must
//      exist.  WoW's rect order is bottom, left, top, right, so the width is
//      the field at +0xC and the height the field at +8.  The viewport body
//      must also contain a memory operand at the dirty displacement it just
//      derived, which keeps the two rules tied to the same body.
//
// **Measured across the nine executable-bearing releases** (build-3 and
// build-4 ship no client image).  Addresses are RVAs; every number below
// is re-derived by the verifier on every release:
//
//     release   d3d vtable  ctor      factory   size    second  second vtable  second ctor  second factory  second size  CreateGxDevice  cell        calls
//     build-1  0x71ead8    0xde080   0xcf110   0x4188  D3d9Ex  0x71daf8       0xcf150      0xcf600         0x4288       0xc3230         0x914cd0    0x50,0x40
//     build-2 0x75e868    0xdf410   0xd4630   0x2fe8  D3d11   0x75df98       0xd9ad0      0xd4670         0x38c8       0xc6ca0         0x961ce8    0x30,0x20
//     build-5 0x763868    0xdf410   0xd4630   0x2fe8  D3d11   0x762f98       0xd9ad0      0xd4670         0x38c8       0xc6ca0         0x967d08    0x30,0x20
//     build-6 0x764868    0xdf410   0xd4630   0x2fe8  D3d11   0x763f98       0xd9ad0      0xd4670         0x38c8       0xc6ca0         0x968d08    0x30,0x20
//     build-7  0x765878    0xdf410   0xd4630   0x2fe8  D3d11   0x764fa8       0xd9ad0      0xd4670         0x38c8       0xc6ca0         0x969d08    0x30,0x20
//     build-8  0x7dd6f8    0x128e70  0x114fb0  0x4188  D3d9Ex  0x7dc528       0x115050     0x115600        0x4288       0x1094b0        0xa3f4b0    0x50,0x40
//     build-9  0x7de6f8    0x128e70  0x114fb0  0x4188  D3d9Ex  0x7dd528       0x115050     0x115600        0x4288       0x1094b0        0xa404d0    0x50,0x40
//     build-10  0x7194f8    0x0e5090  0x0d0920  0x4188  D3d9Ex  0x718318       0x0d0960     0x0d0e10        0x4288       0x0c4e80        0x911d10    0x50,0x40
//     build-11 0x7194f8    0x0e5090  0x0d0920  0x4188  D3d9Ex  0x718318       0x0d0960     0x0d0e10        0x4288       0x0c4e80        0x911d10    0x50,0x40
//
// The cell store and the two virtual calls are inside `CreateGxDevice`: the
// store is `mov [rip+cell],rax` and the calls follow it.  The two byte slots
// are the device's, not the `IDirect3D9`'s.
//
// The block offsets are identical on the releases of each family, and
// different between the families, which is why the module ships them as
// the check's answers rather than as constants to trust:
//
//     family                        m_d3d    m_d3dDevice  m_d3dCaps  m_defColor  m_defDepth  m_viewport  m_scissor  m_curWindow  m_defWindow
//     four older (build-2/d/e/16) 0x28e0   0x28e8       0x28f0     0x2b20      0x2b28      0xffc       0x25c4     0x48         0x38
//     five newer (build-1/17/23/build-10/build-11)  0x3bc0   0x3bc8       0x3bd0     0x3dd8      0x3de0      0x100c      0x25d4     0x1f4        0x1e4
//
// The relations the check enforces are upstream's, translated:
//
//     m_d3dDevice = m_d3d + 8            (two pointers, not two DWORDs)
//     m_d3dCaps   = m_d3d + 0x10         (pointer, then the D3DCAPS9)
//     m_defDepth  = m_defColor + 8       (two pointers)
//     m_defWindow = m_curWindow - 0x10   (unchanged: two floats per field)
//     m_scissor   = m_viewport + 0x15C8  (unchanged distance)
//     every offset below the class size the factory passes to the allocator
//
// **The device's own virtual slots**, from the `IDirect3D9` and
// `IDirect3DDevice9` method order (both are 64-bit tables, so each index is
// eight bytes).  The verifier holds these against the two interfaces' stated
// order; the release's bytes are what select the call sites.
//
//     IDirect3D9::GetDeviceCaps          14 * 8 = 0x70
//     IDirect3D9::CreateDevice           16 * 8 = 0x80
//     IDirect3DDevice9::GetRenderTarget  38 * 8 = 0x130
//     IDirect3DDevice9::GetDepthStencilSurface 40 * 8 = 0x140
//     IDirect3DDevice9::SetViewport      47 * 8 = 0x178
//     IDirect3DDevice9::SetScissorRect   75 * 8 = 0x258
//
// `D3DCAPS9::MaxTextureWidth` is +0x58 and `MaxTextureHeight` +0x5C, both
// DWORDs; the checks require the resolved caps to be a field of the D3d object
// and the reads to be in bounds, not that the two DWORDs hold any value.
//
// **What this does not do.**  It does not allocate a target, create a depth
// buffer, set a viewport, run a render pass or read a pixel; §51 translates
// `captureFrame` and calls this module.  It does not ship `readback_surface_`,
// the field `ensureReadbackSurface` fills: captureFrame does not read it, and
// the client's `ensureReadbackSurface` is the function §51 measures when it
// translates that helper.  It also does not install a hook: `getDevice()` is an
// inline cell load in the x64 client -- there is no getter function to hook or
// to measure -- so this module ships the cell address and a copied read.
#ifndef WAYSTONE_CLIENT_DEVICE_API_H_
#define WAYSTONE_CLIENT_DEVICE_API_H_

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>

namespace deviceapi {

// The two IDirect3D9 slots and the four IDirect3DDevice9 slots the client
// calls, as byte offsets into the 64-bit vtables.  The method order is the
// SDK's; the release's calls are what the check finds.
inline constexpr uint32_t kGetDeviceCaps = 0x70;
inline constexpr uint32_t kCreateDevice = 0x80;
inline constexpr uint32_t kGetRenderTarget = 0x130;
inline constexpr uint32_t kGetDepthStencilSurface = 0x140;
inline constexpr uint32_t kSetViewport = 0x178;
inline constexpr uint32_t kSetScissorRect = 0x258;

// D3DCAPS9's two limits, from d3d9.h's structure order.
inline constexpr size_t kMaxTextureWidth = 0x58;
inline constexpr size_t kMaxTextureHeight = 0x5C;

// Upstream's field relations, translated to a 64-bit client.  `TwoPtrs`
// is eight bytes where upstream's pointer pair is four; the window and
// scissor distances survive the translation unchanged because they are made of
// floats and same-sized fields.
inline constexpr size_t kD3dDeviceFromD3d = 8;
inline constexpr size_t kCapsFromD3d = 0x10;
inline constexpr size_t kDepthFromColor = 8;
inline constexpr size_t kDefWindowFromCurWindow = 0x10;
inline constexpr size_t kScissorFromViewport = 0x15C8;

// WoW's `Rectf`: bottom, left, top, right.  `captureFrame` reads `right` as
// the width and `top` as the height.
inline constexpr size_t kRectBottom = 0;
inline constexpr size_t kRectLeft = 4;
inline constexpr size_t kRectTop = 8;
inline constexpr size_t kRectRight = 0xC;

// What a successful resolution leaves behind.  Addresses are the client's;
// offsets are measured and then held against the relations above.
struct Targets {
    // `g_theGxDevicePtr`: the singleton cell.  `CGxDevice::getDevice()` is an
    // inline load of this qword in the x64 client.
    uint8_t* cell = nullptr;

    // `CGxDeviceD3d`'s RTTI vtable, its constructor body, its factory body
    // and the size the factory passes to the allocator.
    uint8_t* d3dVtable = nullptr;
    uint8_t* constructor = nullptr;
    uint8_t* factory = nullptr;
    size_t classSize = 0;

    // The other subclass the client can construct, resolved by its own RTTI.
    // `secondIsD3d9Ex` is what lets `of()` accept it; on the D3d11 releases
    // the vtable is measured and shipped as provenance, and `of()` rejects it.
    uint8_t* secondVtable = nullptr;
    uint8_t* secondConstructor = nullptr;
    uint8_t* secondFactory = nullptr;
    size_t secondClassSize = 0;
    bool secondIsD3d9Ex = false;

    // `CreateGxDevice`: the caller of the D3d factory that stores the result
    // into `cell`.  `createCall1`/`createCall2` are the two indirect calls it
    // makes on that result, in body order, and `createSlot1`/`createSlot2`
    // are their vtable byte offsets.  They are provenance for the switch, not
    // named device methods.
    uint8_t* createGxDevice = nullptr;
    uint8_t* createCall1 = nullptr;
    uint8_t* createCall2 = nullptr;
    size_t createSlot1 = 0;
    size_t createSlot2 = 0;

    // `CGxDeviceD3d`, device-relative.  `d3d`/`caps` are `IDirect3D9*` and
    // `D3DCAPS9`; `d3dDevice` is `IDirect3DDevice9*`; the two surfaces are
    // `IDirect3DSurface9*`.
    size_t d3d = 0;
    size_t d3dDevice = 0;
    size_t caps = 0;
    size_t colorSurface = 0;
    size_t depthSurface = 0;

    // `CGxDevice`, device-relative, inherited by `CGxDeviceD3d`.
    size_t viewportDirty = 0;
    size_t scissorDirty = 0;
    size_t curWindow = 0;
    size_t defWindow = 0;
};

// Resolve every address and offset above against the host module, or answer
// false and say why, having bound nothing.
bool Resolve(std::string& error);

// True when every check above passed.
bool Ready();

// What `Resolve` found.  Only meaningful once `Ready()`.
const Targets& Get();

// --- the runtime, translated -------------------------------------------------
//
// The reads `captureFrame` makes, against explicit `Targets`, so the host tests
// can drive hand-built offsets and keep "the offset is read" separate from
// "the offset is the one the check found".  The convenience wrappers use
// `Get()` and are what the feature calls.

// `CGxDevice::getDevice()`: the pointer in the singleton cell.  Null before
// the client has constructed its device, or when the module is not ready.
inline void* DeviceOn(const Targets& targets) {
    if (targets.cell == nullptr) {
        return nullptr;
    }
    void* device = nullptr;
    std::memcpy(&device, targets.cell, sizeof device);
    return device;
}

inline void* Device() { return DeviceOn(Get()); }

// The vtable qword at the object's start, as a pointer.  Null object answers
// null.
inline void* VtableOn(const void* object) {
    if (object == nullptr) {
        return nullptr;
    }
    void* vtable = nullptr;
    std::memcpy(&vtable, object, sizeof vtable);
    return vtable;
}

// `CGxDeviceD3d::of()`: the device itself when its vtable is the D3d one, or
// the D3d9Ex one on the releases whose second class is that.  A D3d11 vtable
// is never accepted.  A null device answers null.
inline void* OfOn(const Targets& targets, void* device) {
    if (device == nullptr || targets.d3dVtable == nullptr) {
        return nullptr;
    }
    void* const vtable = VtableOn(device);
    if (vtable == targets.d3dVtable) {
        return device;
    }
    if (targets.secondIsD3d9Ex && targets.secondVtable != nullptr &&
        vtable == targets.secondVtable) {
        return device;
    }
    return nullptr;
}

inline void* Of(void* device) { return OfOn(Get(), device); }

// `CGxDeviceD3d::d3d_device_`: the `IDirect3DDevice9*`.  A null device or a
// null field answers null; upstream's caller checks the field.
inline void* D3dDeviceOn(const Targets& targets, const void* device) {
    if (device == nullptr) {
        return nullptr;
    }
    void* d3d = nullptr;
    std::memcpy(&d3d, static_cast<const uint8_t*>(device) + targets.d3dDevice,
                sizeof d3d);
    return d3d;
}

inline void* D3dDevice(const void* device) {
    return D3dDeviceOn(Get(), device);
}

// `CGxDeviceD3d::default_color_surface_` and `default_depth_surface_`.
inline void* DefaultColorSurfaceOn(const Targets& targets, const void* device) {
    if (device == nullptr) {
        return nullptr;
    }
    void* surface = nullptr;
    std::memcpy(&surface,
                static_cast<const uint8_t*>(device) + targets.colorSurface,
                sizeof surface);
    return surface;
}

inline void* DefaultColorSurface(const void* device) {
    return DefaultColorSurfaceOn(Get(), device);
}

inline void* DefaultDepthSurfaceOn(const Targets& targets, const void* device) {
    if (device == nullptr) {
        return nullptr;
    }
    void* surface = nullptr;
    std::memcpy(&surface,
                static_cast<const uint8_t*>(device) + targets.depthSurface,
                sizeof surface);
    return surface;
}

inline void* DefaultDepthSurface(const void* device) {
    return DefaultDepthSurfaceOn(Get(), device);
}

namespace detail {

inline uint32_t ReadU32At(const uint8_t* p) {
    uint32_t value = 0;
    std::memcpy(&value, p, sizeof value);
    return value;
}

inline void WriteU32At(uint8_t* p, uint32_t value) {
    std::memcpy(p, &value, sizeof value);
}

inline float ReadF32At(const uint8_t* p) {
    float value = 0.0f;
    std::memcpy(&value, p, sizeof value);
    return value;
}

inline void WriteF32At(uint8_t* p, float value) {
    std::memcpy(p, &value, sizeof value);
}

}  // namespace detail

// `CGxDevice::cur_window_.right`: the window's width in pixels.
inline float WindowWidthOn(const Targets& targets, const void* device) {
    if (device == nullptr) {
        return 0.0f;
    }
    return detail::ReadF32At(static_cast<const uint8_t*>(device) +
                             targets.curWindow + kRectRight);
}

inline float WindowWidth(const void* device) {
    return WindowWidthOn(Get(), device);
}

// `CGxDevice::cur_window_.top`: the window's height in pixels.
inline float WindowHeightOn(const Targets& targets, const void* device) {
    if (device == nullptr) {
        return 0.0f;
    }
    return detail::ReadF32At(static_cast<const uint8_t*>(device) +
                             targets.curWindow + kRectTop);
}

inline float WindowHeight(const void* device) {
    return WindowHeightOn(Get(), device);
}

// `CGxDevice::cur_window_` as the whole rect the capture saves and restores.
// `captureFrame` writes `right` and `top` for the two passes and then puts the
// saved rect back, so the plugin needs the pair of writes as well as the two
// reads above -- and it must be the *whole* rect, because `bottom` and `left`
// take no part in the capture and still have to survive it.
struct WindowRect {
    float bottom = 0.0f;
    float left = 0.0f;
    float top = 0.0f;
    float right = 0.0f;
};

inline WindowRect WindowRectOn(const Targets& targets, const void* device) {
    if (device == nullptr) {
        return {};
    }
    const uint8_t* const rect =
        static_cast<const uint8_t*>(device) + targets.curWindow;
    WindowRect out;
    out.bottom = detail::ReadF32At(rect + kRectBottom);
    out.left = detail::ReadF32At(rect + kRectLeft);
    out.top = detail::ReadF32At(rect + kRectTop);
    out.right = detail::ReadF32At(rect + kRectRight);
    return out;
}

// The convenience read.  Not `WindowRect`: inside this namespace that name is
// the struct above, and C++ keeps types and ordinary identifiers in one
// namespace -- a function of the same name would hide the type it returns.
// Naming it after the field it reads (`cur_window_`) keeps the pair readable
// and leaves `WindowRect` free for the value.
inline WindowRect CurWindowRect(const void* device) {
    return WindowRectOn(Get(), device);
}

inline void SetWindowRectOn(const Targets& targets, void* device,
                            const WindowRect& rect) {
    if (device == nullptr) {
        return;
    }
    uint8_t* const at = static_cast<uint8_t*>(device) + targets.curWindow;
    detail::WriteF32At(at + kRectBottom, rect.bottom);
    detail::WriteF32At(at + kRectLeft, rect.left);
    detail::WriteF32At(at + kRectTop, rect.top);
    detail::WriteF32At(at + kRectRight, rect.right);
}

inline void SetWindowRect(void* device, const WindowRect& rect) {
    SetWindowRectOn(Get(), device, rect);
}

// `CGxDeviceD3d::caps_.MaxTextureWidth` and `.MaxTextureHeight`.
inline uint32_t MaxTextureWidthOn(const Targets& targets, const void* device) {
    if (device == nullptr) {
        return 0;
    }
    return detail::ReadU32At(static_cast<const uint8_t*>(device) +
                             targets.caps + kMaxTextureWidth);
}

inline uint32_t MaxTextureWidth(const void* device) {
    return MaxTextureWidthOn(Get(), device);
}

inline uint32_t MaxTextureHeightOn(const Targets& targets, const void* device) {
    if (device == nullptr) {
        return 0;
    }
    return detail::ReadU32At(static_cast<const uint8_t*>(device) +
                             targets.caps + kMaxTextureHeight);
}

inline uint32_t MaxTextureHeight(const void* device) {
    return MaxTextureHeightOn(Get(), device);
}

// `CGxDevice::viewport_dirty_` and `scissor_dirty_`.  `captureFrame` sets both
// to 1 after binding its own targets and again after restoring the window, so
// the two setters are part of the translated surface.
inline uint32_t ViewportDirtyOn(const Targets& targets, const void* device) {
    if (device == nullptr) {
        return 0;
    }
    return detail::ReadU32At(static_cast<const uint8_t*>(device) +
                             targets.viewportDirty);
}

inline uint32_t ViewportDirty(const void* device) {
    return ViewportDirtyOn(Get(), device);
}

inline void SetViewportDirtyOn(const Targets& targets, void* device,
                               uint32_t value) {
    if (device == nullptr) {
        return;
    }
    detail::WriteU32At(static_cast<uint8_t*>(device) + targets.viewportDirty,
                       value);
}

inline void SetViewportDirty(void* device, uint32_t value) {
    SetViewportDirtyOn(Get(), device, value);
}

inline uint32_t ScissorDirtyOn(const Targets& targets, const void* device) {
    if (device == nullptr) {
        return 0;
    }
    return detail::ReadU32At(static_cast<const uint8_t*>(device) +
                             targets.scissorDirty);
}

inline uint32_t ScissorDirty(const void* device) {
    return ScissorDirtyOn(Get(), device);
}

inline void SetScissorDirtyOn(const Targets& targets, void* device,
                              uint32_t value) {
    if (device == nullptr) {
        return;
    }
    detail::WriteU32At(static_cast<uint8_t*>(device) + targets.scissorDirty,
                       value);
}

inline void SetScissorDirty(void* device, uint32_t value) {
    SetScissorDirtyOn(Get(), device, value);
}

// --- the check, without an image --------------------------------------------
//
// The same split as the other client modules: every claim here is about bytes,
// and a test that needs a Waystone.exe can only be run by someone who has one.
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

// Derive everything in `Targets` from `image`, or answer false and say why.
//
// The numbers compared rather than derived are the SDK's six vtable byte
// offsets and the two `D3DCAPS9` limits, upstream's field relations, and
// WoW's rect order.  The addresses, every field offset and the two class
// identities are measured.
bool CheckIn(const Image& image, BodyLookup body, Targets& out,
             std::string& error);

}  // namespace deviceapi

#endif  // WAYSTONE_CLIENT_DEVICE_API_H_
