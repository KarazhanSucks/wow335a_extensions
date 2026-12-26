// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// The focused name plate, the one client fact §42 left hardcoded false.
//
// Upstream's alpha site asks whether a plate is the focused one:
//
//     plate == CGNamePlateFrame::focus
//
// (`NamePlates.cpp:153-155`), and only when there is no locked target --
// `target_guid != 0 ? unit->getGuid() == target_guid : plate == focus`.  The
// same static is also the draw order's focus arm, and `CGNamePlateFrame.h:22`
// spells it as a reference to one client cell:
//
//     inline static auto& focus = *reinterpret_cast<CGNamePlateFrame**>(0x00CA1204);
//
// wowdecomp names the same cell on a different class -- `CGUnit_C.h:205`
// declares `static CGNamePlateFrame* s_namePlateFocus;` and `Unit_C.cpp:279-280`
// marks it `// STATIC: 0x00CA1204`.  Upstream puts the static on the frame
// because that is where it is read; the client keeps it on the unit because
// that is where it is written.  Both agree on the cell, and that is what this
// module binds.
//
// **The 32-bit answer key.**  Three functions state the cell's whole life, read
// as bytes from `WoW Original.exe`:
//
//   * `CGNamePlateFrame::GetNamePlateFocus` at 0x00715C30 is
//     `a1 04 12 ca 00` (`mov eax,[0x00CA1204]`); `c3`.  The static's getter.
//   * `CGUnit_C::ClearNamePlateFocus` at 0x00715C40 loads the cell into ecx
//     (0x00715C40), tests it (0x00715C46), calls `OnLoseFocus` when it is
//     non-null (0x00715C4A, `e8 31 8d 27 00` -> 0x0098E980), and stores zero to
//     it (0x00715C4F, `c7 05 04 12 ca 00 00 00 00 00`).
//   * `CGUnit_C::SetNamePlateFocus` at 0x007271D0 tests the input-control gate
//     (`f7 40 04 03 00 00 06`, 0x007271DB), walks `s_namePlates`
//     (0x00ADAA88) against `CGGameUI::m_lockedTarget` (0x00BD07B0), picks the
//     frame under the cursor with `PtInFrameRect` (0x00489270), and then
//     exchanges the focus: load the old value (0x0072728A), compare against the
//     new (0x00727290), call `OnLoseFocus` for the old (0x00727298), store the
//     new (0x0072729F), call `OnGainFocus` for it (0x007272A9, 0x0098E910).
//     `OnGainFocus` sets bit 0x10 at `[frame+0x2B0]+0xCC`; `OnLoseFocus`
//     clears it.  Neither shape survives to x64 as a usable anchor.
//
// Upstream hooks the setter and repeats the exchange (`NamePlates.cpp`
// 92-97): if the new focus differs, the old frame loses focus, the static is
// assigned, the new frame gains it, and the plate is marked dirty.  §48
// installs that hook, so the plugin now performs the exchange too:
// `ExchangeFocus` is upstream's three steps and answers whether the cell
// changed, which is what gates the dirty mark.  The drag path's
// lose-and-zero (`NamePlateManager.cpp:106-109`) is `ClearFocus`.
//
// **The x64 derivation.**  The 32-bit gate is the only anchor that is unique in
// the release: one `test dword ptr [reg+disp], 0x6000003` in `.text` (bytes
// `f7 40 04 03 00 00 06` in the 32-bit client; on x64 the same opcode shape,
// with the displacement mode allowed to be either).  The gate names the setter
// body through chain-merged `.pdata`, and the body states the rest:
//
//   * one writable RIP-relative cell with exactly one wide load and exactly one
//     wide register store, load before store, different registers -- the old
//     and the new focus;
//   * a `cmp` pairing those two registers between the load and the store;
//   * a null test of the old register, one call to `OnLoseFocus`, then the
//     store -- upstream's `if (old) OnLoseFocus(); focus = new`;
//   * a null test of the new register, then one call to `OnGainFocus` -- the
//     upstream's `if (new) OnGainFocus();`.
//
// The cell is then confirmed twice more, and both must agree:
//
//   * `ClearNamePlateFocus` is the one other body that loads the same cell
//     exactly once, makes exactly one call -- to the setter's lose target -- and
//     stores zero to the cell after that call, behind a null test of the loaded
//     register;
//   * `GetNamePlateFocus` is the unique `mov rax,[rip+cell]; ret` in `.text`.
//
// A release on which any of the three disagree refuses at the step that
// disagrees; nothing is guessed.  `the analysis scripts` is the verifier
// and `the host tests` is the same check against bytes the test lays
// down itself.
//
// **The runtime path.**  Upstream's equality is translated as written:
// the focused plate is whatever the cell holds, and a plate is focused when it
// is that pointer.  The one addition is the null guard: a plate that is null is
// never the focus, because this plugin looks plates up by GUID and an absent
// token is a null plate -- and a null cell would otherwise make every absent
// token answer true.  At every call site where upstream has a plate, the
// plate is non-null, so the guard changes nothing it can observe.
//
// The cell is written as well as read.  `ExchangeFocus` performs the setter's
// exchange -- lose the old frame, store the new one, gain the new one -- and
// returns whether the cell changed, so the hook's dirty mark lands exactly
// where upstream puts it.  The callbacks are the two functions the
// setter's own body calls, which the check measures; a caller never passes
// addresses in.
#ifndef WAYSTONE_CLIENT_FOCUS_API_H_
#define WAYSTONE_CLIENT_FOCUS_API_H_

#include <cstddef>
#include <cstdint>
#include <string>

namespace focusapi {

// What a successful resolution leaves behind.  Every address is the client's.
struct Targets {
    // `CGNamePlateFrame::focus` (wowdecomp's `CGUnit_C::s_namePlateFocus`),
    // the cell all three derivations agree on.  The runtime reads the focused
    // frame pointer out of it, and the setter hook writes it back.
    uint8_t** cell = nullptr;

    // `CGUnit_C::SetNamePlateFocus`, the body the gate is in.  Kept because
    // the cell and both focus callbacks are facts about it.
    uint8_t* setter = nullptr;

    // `CGUnit_C::ClearNamePlateFocus`, the body that loses focus and clears
    // the cell.
    uint8_t* clear = nullptr;

    // `CGNamePlateFrame::GetNamePlateFocus`, the `mov rax,[cell]; ret` leaf.
    uint8_t* getter = nullptr;

    // `CGNamePlateFrame::OnLoseFocus`, the setter's pre-store call, which the
    // clear body also calls.
    uint8_t* lose = nullptr;

    // `CGNamePlateFrame::OnGainFocus`, the setter's post-store call.
    uint8_t* gain = nullptr;
};

// Resolve every address above against the host module, or answer false and say
// why, having bound nothing.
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

// The frame the cell names, or nullptr when there is none or nothing has been
// bound.  This is `CGNamePlateFrame::focus` read the way upstream reads it.
void* FocusOn(const Targets& targets);

// The same against `Get()`.
void* Focus();

// `plate == CGNamePlateFrame::focus`, with the null guard described above: a
// null plate is never the focus.
bool IsFocusOn(const Targets& targets, const void* plate);

// The same against `Get()`.
bool IsFocus(const void* plate);

// --- the exchange ------------------------------------------------------------
//
// Upstream writes the cell in two places, and both write it the same way:
// lose the old frame, store the new pointer, gain the new frame.  The setter
// hook is the first (`NamePlates.cpp:92-97`):
//
//     if (prio != focus) {
//         if (focus != nullptr) { focus->onFocusLost(); }
//         focus = prio;
//         if (prio != nullptr) { prio->onFocusGained(); }
//         markDirty();
//     }
//
// `ExchangeFocusOn` performs those three steps and answers whether the cell
// changed, because upstream's dirty mark lives inside the changed arm and
// nothing else in the arm is observable.  The mark itself stays with the
// caller: this module knows the cell, not the draw list.
//
// The two callbacks are the functions the setter's own body calls, measured by
// the check (`Targets::lose` and `Targets::gain`); a null cell is a no-op and
// answers false, and a null callback is skipped rather than guessed at.
bool ExchangeFocusOn(const Targets& targets, const void* plate);

// The same against `Get()`.
bool ExchangeFocus(const void* plate);

// The drag path's clear (`NamePlateManager.cpp:106-109`): lose the old frame
// when there is one, then store null.  It is `ClearNamePlateFocus`'s body
// written out, because upstream spells the drag path that way; the
// client's own clear performs the same three steps with the same callback.
void ClearFocusOn(const Targets& targets);

// The same against `Get()`.
void ClearFocus();

// --- the check, without an image --------------------------------------------
//
// The same split as `combat_api.h` and `camera_api.h`, for the same reason:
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
// (0x6000003, upstream's `m_flags & 0x6000003`), the exchange's shape --
// one old register, one new register, a compare, two null tests and two
// distinct callbacks around one store -- and the clear body's zero.  The cell,
// the three bodies, both callbacks and the getter are all measured.
bool CheckIn(const Image& image, BodyLookup body, Targets& out,
             std::string& error);

}  // namespace focusapi

#endif  // WAYSTONE_CLIENT_FOCUS_API_H_
