// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// Combat lockdown, the one client fact §40 left hardcoded false.
//
// §40 left `AlphaForUnit` answering `in.in_combat = false`, and §42 left it
// there: occlusion became live, combat did not.  Upstream's alpha decision
// reads the flag twice -- once in `NamePlates.cpp`'s motion block and once in
// the alpha block -- through `game_ui::inCombatLockdown()`
// (`CGGameUI.h:23-27`):
//
//     inline bool inCombatLockdown() {
//         auto* top = CSimpleTop::get();
//         if (top == nullptr) { return false; }
//         return top->protected_actions_allowed_ == 0;
//     }
//
// Neither half of that is named at a call site.  `CSimpleTop::get{}()` is
// inlined into every caller on x64, so there is no out-of-line getter to bind;
// and `protected_actions_allowed_` is an offset inside an object no symbol
// names.  The 32-bit client is the answer key, read as bytes:
//
//   * `CSimpleTop::s_instance` is 0x00B499A8 (`CSimpleTop.h:96`).  The
//     constructor at 0x00495EB0 writes `1` to `[esi+0x124C]` (0x00495F7E) and
//     then stores `esi` to the singleton cell (0x00495F91).  The destructor at
//     [0x00496170, 0x00496360] clears the cell (0x00496294).  wowdecomp's
//     `CSimpleTop.cpp` has the same two stores; `CSimpleTop.h:93-103` puts
//     `m_allowProtectedActions` at `/* 124C */`.
//
//   * `CGGameUI::SetRegenEnabled` at 0x00524600 is the one function that
//     writes both `1` and `0` to `[top+0x124C]`.  Its body loads
//     `CGGameUI::m_simpleTop` (0x00BD078C in `GameUI.cpp`) twice -- once per
//     arm -- stores the toggle, and calls the same function in each arm.  On
//     x64 that shape is the field's independent derivation: the unique body
//     whose 1/0 store pair sits at one displacement, whose base is loaded twice
//     from one RIP-relative cell, and which calls one target twice.
//
// On every release measured, the x64 field is +0x2158, not +0x2100: the
// constructor writes a dword `1` at +0x2100 *and* a qword `1` at +0x2158, and
// the regen toggle is what says which one is `protected_actions_allowed_`.  The
// port does not trust the offset: it derives it from the toggle, then requires
// the `CSimpleTop` constructor to write `1` at that same displacement through
// the object it registers as the singleton.  A release that moves either fact
// refuses at the step that disagrees.
//
// The class itself is named by RTTI, as in `nameplate_api`, `frame_api` and
// `camera_api`: `.?AVCSimpleTop@@` has one complete object locator at offset 0
// and one vtable.  The constructor and destructor are the two bodies that lea
// that vtable; the constructor is the one that stores its `this` to a writable
// RIP-relative cell, and the destructor is the one that stores a self-xored
// register to the same cell.
//
// The runtime path is upstream's function verbatim: a null singleton
// answers false, and otherwise the lockdown is `protected_actions_allowed_ == 0`.
#ifndef WAYSTONE_CLIENT_COMBAT_API_H_
#define WAYSTONE_CLIENT_COMBAT_API_H_

#include <cstddef>
#include <cstdint>
#include <string>

namespace combata {

// What a successful resolution leaves behind.  Every address and offset is the
// client's; the two bodies are kept because the offsets are facts about them.
struct Targets {
    // `CSimpleTop::CSimpleTop`, the x64 body that leas the vtable, stores its
    // `this` to the singleton cell, and writes `1` to the combat field.
    uint8_t* constructor = nullptr;

    // `CSimpleTop::~CSimpleTop`, the deleting-destructor body that stores a
    // zeroed register to the same cell.
    uint8_t* destructor = nullptr;

    // `CSimpleTop::s_instance`, the cell both bodies write.  The runtime reads
    // a pointer out of it and tests the field below.
    uint8_t** instanceCell = nullptr;

    // `CSimpleTop::protected_actions_allowed_`, singleton-relative.  Derived
    // from the `CGGameUI::SetRegenEnabled`-shaped 1/0 toggle and confirmed by
    // the constructor's `mov [this+disp], 1`.
    size_t protectedActionsOffset = 0;

    // The toggle body that named the offset.  Kept for provenance, and because
    // the host can then assert the two writers agree on one displacement.
    uint8_t* regenToggle = nullptr;
};

// Resolve every address and offset above against the host module, or answer
// false and say why, having bound nothing.
//
// There is no `Relations`: the module begins at RTTI, and the only external
// input is the 32-bit answer key above, which is calibration rather than a
// runtime dependency.
bool Resolve(std::string& error);

// True when every check above passed.
bool Ready();

// What `Resolve` found.  Only meaningful once `Ready()`.
const Targets& Get();

// --- the running client ------------------------------------------------------

// `game_ui::inCombatLockdown()`, translated: read the singleton out of the
// cell, answer false when it is null, and otherwise answer whether
// `protected_actions_allowed_` is zero.  A null cell (before `Resolve`) or a
// null singleton is not in combat, which is upstream's null arm.
bool InCombatLockdownOn(const Targets& targets);

// The same against `Get()`.
bool InCombatLockdown();

// --- the check, without an image --------------------------------------------
//
// The same split as `world_api.h` and `camera_api.h`, for the same reason:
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
// The numbers compared rather than derived are the RTTI name, the one complete
// object locator at offset 0, and the fact that `protected_actions_allowed_`
// is written as `1` and `0` (the two values the 32-bit client's
// `SetRegenEnabled` writes).  The displacement, the singleton cell, the two
// bodies and the class are all measured.
bool CheckIn(const Image& image, BodyLookup body, Targets& out,
             std::string& error);

}  // namespace combata

#endif  // WAYSTONE_CLIENT_COMBAT_API_H_
