// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// The mouse singleton and the drag predicate, the last inputs §48 needs.
//
// Upstream's plate picker reads the client's input state directly.  Its
// `mouseInput` (`NamePlateManager.cpp:345-356`) begins at
//
//     const CGInputControl* input = CGInputControl::get{}();
//     const uint32_t flags = input != nullptr ? input->control_flags_ : 0;
//     if ((flags & CGInputControl::kMouseBusyFlags) == 0) { press_ms_ = 0;
//                                                          return eIdle; }
//     if (press_ms_ == 0) { press_ms_ = ms; }
//     const bool dragging =
//         (flags & (CGInputControl::eMouseLook | CGInputControl::eMouseSteer)) != 0 ||
//         input->isMouseDrag(static_cast<int32_t>(ms - press_ms_));
//
// and `CGInputControl.h` states both the bits and the inline:
//
//     enum ControlFlag { eTurnOrAction = 0x1, eCameraOrSelect = 0x2, ...
//                        eMouseLook = 0x2000000, eMouseSteer = 0x4000000 };
//     static constexpr uint32_t kMouseBusyFlags =
//         eTurnOrAction | eCameraOrSelect | eMouseLook | eMouseSteer;
//     bool isMouseDrag(int32_t held_ms) const {
//         if (held_ms >= 800) { return true; }
//         return (mouse_x_ >= 8.0f || mouse_y_ >= 8.0f) && held_ms >= 200;
//     }
//
// The fields the inline reads sit in `CGInputControl`'s second, third, fourth
// and sixth words: `control_flags_` +4, `mouse_x_` +8, `mouse_y_` +0xC,
// `mouse_press_time_` +0x14.
//
// **The 32-bit answer key.**  Three functions state the singleton's whole
// life, read as bytes from `WoW Original.exe`:
//
//   * `CGInputControl::get` at 0x005F95D0 is `a1 54 49 c2 00; c3` -- `mov
//     eax,[0x00C24954]`, then `ret`.  The singleton cell.
//   * `CGUnit_C::SetNamePlateFocus` at 0x007271D0 calls it (0x007271D6) and
//     then tests `[eax+4] & 0x6000003` (0x007271DB, `f7 40 04 03 00 00 06`):
//     the busy gate, on the flags word, at the header's offset.
//   * `CGInputControl::IsMouseDrag` at 0x005F9600 computes `held = ms -
//     [ecx+0x14]` (0x005F9606, `2b 51 14`), compares `held - 800`
//     (0x005F9609, `8d 82 e0 fc ff ff`), compares the 8.0f constant at
//     0x00A1DE4C against `[ecx+8]` and `[ecx+0xC]` (`d9 05 4c de a1 00;
//     d8 51 08` / `d8 59 0c`), and ends the click arm with `add edx,
//     0xFFFFFF38; test edx, edx; setge al` (0x005F963E, held >= 200).
//
// **The x64 derivation.**  The gate is still unique: one `test dword
// [reg+disp], 0x6000003` in `.text` (the setter body, whose `.pdata` extent
// also names `CGUnit_C::SetNamePlateFocus` for §48's replacement hook).  From
// it:
//
//   * the five-byte `E8` immediately before the gate is `CGInputControl::get`;
//   * its target is the leaf `48 8B 05 disp32; C3` (`mov rax,[rip+cell]; ret`);
//   * the loaded cell is a writable singleton cell, and the gate's own
//     displacement is `control_flags_`'s offset.
//
// The drag predicate is the one bare-encoded pair in `.text`
//
//     2B /r   sub r32, [r64+disp8]        the held time minus mouse_press_time_
//     8D /r   lea r32, [r32+disp32]       the same value minus 800
//
// whose `lea` base is the `sub` destination and whose `lea` displacement is
// -800.  The bare encoding is part of the rule: build-1 inlines the same
// predicate a second time with REX prefixes (`44 2b 73 14; 41 8d 86 ...`) for
// a caller that also inspects the click type, and that copy is not the body
// the constants are read off.  Inside the pair's body -- chain-merged `.pdata`,
// or, for build-8's standalone leaf, the first `int3` padding -- the two
// `movss` loads off the `sub` base give `mouse_x_` and `mouse_y_`'s offsets,
// exactly one RIP-relative `movss` between them names the 8.0f cell, the
// `lea`'s displacement is the 800 ms delay, and the `mov eax, 0xC7` on the
// click arm is the 199 boundary upstream states as `held >= 200`.
//
// On seven of the nine releases the pair sits in an inlined wrapper; on the
// five early releases its held >= 800 arm returns a `CGWorldFrame` field test
// rather than `true`.  build-8 and build-9 have the real standalone
// `IsMouseDrag`.  The plugin translates upstream's own inline either way,
// and the derivation keeps only the facts every measured release shares.
//
// Measured on the nine exe-bearing releases (`the analysis scripts`
// prints the same table from the shipped headers):
//
//     release     setter      call        getter      cell        gate
//     build-1    0x29d9f0    0x29d9f9    0x356780    0x9ad348    0x29d9fe
//     build-2   0x2bad90    0x2bad99    0x3733f0    0x9fc868    0x2bad9e
//     build-5   0x2be5b0    0x2be5b9    0x376c20    0xa02ff8    0x2be5be
//     build-6   0x2be5b0    0x2be5b9    0x376c20    0xa03ff8    0x2be5be
//     build-7    0x2beb10    0x2beb19    0x377180    0xa05028    0x2beb1e
//     build-8    0x319100    0x319109    0x3d3070    0xad8e58    0x31910e
//     build-9    0x319430    0x319439    0x3d3460    0xad9e70    0x31943e
//     build-10    0x295ef0    0x295ef9    0x350a70    0x9aa590    0x295efe
//     build-11   0x295ef0    0x295ef9    0x350a70    0x9aa590    0x295efe
//
//     release     drag        body                    threshold   8.0f load
//     build-1    0x3570e0    0x3570d0..0x357138      0x70f690    0x3570f2
//     build-2   0x373d50    0x373d40..0x373da8      0x74e698    0x373d62
//     build-5   0x377580    0x377570..0x3775d8      0x753698    0x377592
//     build-6   0x377580    0x377570..0x3775d8      0x754698    0x377592
//     build-7    0x377ae0    0x377ad0..0x377b38      0x7556a8    0x377af2
//     build-8    0x3d3610    0x3d3610..0x3d364d      0x7cdad0    0x3d3628
//     build-9    0x3d3a00    0x3d3a00..0x3d3a3d      0x7cead0    0x3d3a18
//     build-10    0x3513f0    0x3513e0..0x351448      0x709910    0x351402
//     build-11   0x3513f0    0x3513e0..0x351448      0x709910    0x351402
//
// The runtime path is upstream's inline verbatim: the reads below are
// plain field loads at the derived offsets, and the drag answer is the
// upstream's `held >= 800 || (x >= 8 || y >= 8) && held >= 200`.  The
// singleton arm is this plugin's null guard, the same one `focus_api` uses for
// its cell: a null control reads as zero flags, zero movement, and only the
// delay arm can answer true -- which is what upstream's caller computes
// when the client's getter returns null.
#ifndef WAYSTONE_CLIENT_MOUSE_API_H_
#define WAYSTONE_CLIENT_MOUSE_API_H_

#include <cstddef>
#include <cstdint>
#include <string>

namespace mouseapi {

// `CGInputControl::ControlFlag`, the four bits the busy gate tests.  The
// upstream's remaining bits are not read by any ported call site.
enum ControlFlag : uint32_t {
    eTurnOrAction = 0x1,
    eCameraOrSelect = 0x2,
    eMouseLook = 0x2000000,
    eMouseSteer = 0x4000000,
};

// `CGInputControl::kMouseBusyFlags`.  Spelled as the number the 32-bit gate
// compares, with the bits tied to it below.
inline constexpr uint32_t kMouseBusyFlags = 0x6000003;
static_assert(kMouseBusyFlags ==
                  (eTurnOrAction | eCameraOrSelect | eMouseLook | eMouseSteer),
              "the busy gate is not the four control bits upstream names");

// Upstream inline's three constants.
inline constexpr uint32_t kDragDelayMs = 800;
inline constexpr float kDragDistance = 8.0f;
inline constexpr uint32_t kClickDelayMs = 200;

// What a successful resolution leaves behind.  Every address and offset is
// the client's.
struct Targets {
    // The singleton cell `CGInputControl::get` loads.  The runtime reads the
    // control pointer out of it.
    uint8_t** cell = nullptr;

    // `CGInputControl::get` itself, the `mov rax,[cell]; ret` leaf.
    uint8_t* get = nullptr;

    // The `test dword [control+flags], kMouseBusyFlags` instruction whose
    // displacement names the flags offset.
    uint8_t* gate = nullptr;

    // `CGUnit_C::SetNamePlateFocus`, the body the gate is in.  §48's
    // replacement hook installs at this address.
    uint8_t* setter = nullptr;

    // `CGInputControl::IsMouseDrag`, the body containing the drag pair.  On
    // seven of the nine releases this is an inlined wrapper -- on the five
    // early releases its held >= 800 arm is not a `true` return -- and only
    // the shared facts are read out of it.
    uint8_t* drag = nullptr;

    // The client's 8.0f constant, confirmed at resolve time.  Kept as
    // provenance for `kDragDistance`.
    uint8_t* threshold = nullptr;

    // `control_flags_`, `mouse_x_`, `mouse_y_` and `mouse_press_time_`,
    // control-relative, from the gate and from the drag body.
    size_t flagsOffset = 0;
    size_t mouseXOffset = 0;
    size_t mouseYOffset = 0;
    size_t pressOffset = 0;

    // The `lea` displacement (800), and the click boundary plus one (200).
    uint32_t delayMs = 0;
    uint32_t clickMs = 0;
};

// Resolve every address and offset above against the host module, or answer
// false and say why, having bound nothing.
//
// There is no `Relations`: the module begins at the client's own mouse-busy
// gate, and the only external input is the 32-bit answer key above, which is
// calibration rather than a runtime dependency.
bool Resolve(std::string& error);

// True when every check above passed.
bool Ready();

// What `Resolve` found.  Only meaningful once `Ready()`.
const Targets& Get();

// --- the running client ------------------------------------------------------

// `CGInputControl::get{}()`: the control pointer in the cell, or nullptr when
// the cell is null or nothing has been bound.
void* ControlOn(const Targets& targets);

// The same against `Get()`.
void* Control();

// `control->control_flags_` at the derived offset.  A null control reads as
// zero, which is upstream's `input != nullptr ? ... : 0` arm.
uint32_t FlagsOn(const Targets& targets, const void* control);

// `control->mouse_x_` and `control->mouse_y_` at the derived offsets.  A null
// control reads as zero.
float MouseXOn(const Targets& targets, const void* control);
float MouseYOn(const Targets& targets, const void* control);

// `CGInputControl::isMouseDrag(held_ms)`, as upstream inline states it:
//
//     if (held_ms >= 800) { return true; }
//     return (mouse_x_ >= 8.0f || mouse_y_ >= 8.0f) && held_ms >= 200;
//
// `held_ms` is `mouseInput`'s `ms - press_ms_`.
bool IsMouseDragOn(const Targets& targets, const void* control, int32_t held_ms);

// The same against `Get()` and `Control()`.
bool IsMouseDrag(int32_t held_ms);

// --- the check, without an image --------------------------------------------
//
// The same split as `focus_api.h` and `combat_api.h`, for the same reason:
// every claim here is about bytes, and a test that needs a Waystone.exe can
// only be run by someone who has one.  `Image` and `Body` are spelled again
// rather than included so this header stays readable on its own.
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
// The numbers compared rather than derived are the gate's immediate
// (kMouseBusyFlags), the drag pair's delay (`kDragDelayMs`), the threshold
// value (`kDragDistance`) and the click boundary (`kClickMs - 1`).  The
// singleton cell, the offsets, the bodies and the addresses are all measured.
bool CheckIn(const Image& image, BodyLookup body, Targets& out,
             std::string& error);

}  // namespace mouseapi

#endif  // WAYSTONE_CLIENT_MOUSE_API_H_
