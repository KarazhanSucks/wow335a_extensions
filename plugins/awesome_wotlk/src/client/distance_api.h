// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// The client's nameplate distance cap, and the one number upstream writes
// into it.
//
// Upstream registers `nameplateDistance` first (`NamePlates.cpp:308-309`):
//
//     cvars.add<float>(
//         {.name = "nameplateDistance", .init = 41.0f, .min{41.0f},
//          .max{200.0f}, .on_change = applyDistance});
//
// and `applyDistance` (`NamePlates.cpp:224-230`) is the only callback in the
// nameplate block that writes the client rather than the module:
//
//     void applyDistance(float distance, bool changed) {
//         if (!changed) { return; }
//         const float distance_sq = distance * distance;
//         CGNamePlateFrame::max_distance_sq = distance_sq;
//         the 32-bit hook layer::forceWrite<float>(game_ui::kTabTargetRangeCapSqAddr, distance_sq);
//         markDirty();
//     }
//
// **The 32-bit answer key.**  The two names are two addresses, and on the
// 32-bit client they are two cells:
//
//   * `CGNamePlateFrame::max_distance_sq`, `0x00ADAA7C`, read once by
//     `CGUnit_C::ShouldShowNamePlate` (0x0072B060): `fcomp dword ptr
//     [0x00ADAA7C]` at RVA 0x32B331, comparing
//     `dy*dy + dx*dx + dz*dz` with 1681.0f.  wowdecomp names the same
//     function (`Unit_C.cpp:20293`) and prints the same compare (`:20401`).
//   * `game_ui::kTabTargetRangeCapSqAddr`, `0x009FE7F8`, read twice:
//     `fcomp dword ptr [0x009FE7F8]` at RVA 0x118FE1 in
//     `TargetDirectionProc` (0x00518F40; wowdecomp `GameUI.cpp:1440/1461`),
//     and `fld dword ptr [0x009FE7F8]` at RVA 0x12455F in
//     `TargetUpdateProc` (0x00524440; wowdecomp `GameUI.cpp:5106-5150`,
//     where the front cone caps at 1681.0f square yards and the fallback at
//     the adjacent 0x009FE7FC is 100.0f).
//
// Both cells hold 1681.0f = 41.0f^2, the value `nameplateDistance` starts at,
// and upstream writes both so that a plate shows at the same range the
// tab key will pick a target at.
//
// **What the x64 client states.**  The two cells are one.  Every release
// shipped so far has exactly one float in its data equal to 1681.0f that
// `.text` names, and it is named three times -- by the x64 counterparts of
// those three 32-bit readers:
//
//     0F 2F 15 dd dd dd dd     comiss xmm2, [cell]   ; the visibility check's cap
//     0F 2F 15 dd dd dd dd     comiss xmm2, [cell]   ; the tab-direction cap
//     F3 0F 10 05 dd dd dd dd  movss  xmm0, [cell]   ; the front-cone cap
//
// The three sit in three different `.pdata` bodies (measured RVAs for every
// release are in the design notes), so the merge is the linker's: the same
// literal was deduplicated once the two 32-bit addresses lost their separate
// homes.  Upstream's two writes are therefore one store here, and that is
// stated rather than hidden: a release that un-merged them would show as two
// distinct cells and this module would refuse rather than write one of the two
// and leave the other at 41 yards.
//
// The merged cell is **in `.rdata`**, not `.data` -- a read-only page.  That is
// not an accident of this release: one of the two 32-bit cells,
// `kTabTargetRangeCapSqAddr`, is read-only for the same reason, and it is why
// `applyDistance` writes it through `the 32-bit hook layer::forceWrite` rather than a plain
// store.  `forceWrite` (`the 32-bit hook layer/patch.h:60-63`) is `ScopedUnprotect` plus
// `memcpy` plus `FlushInstructionCache`, and `SetDistanceOn` is that function,
// unprotect included.  A rule that required a writable section would refuse
// every shipped client, so the rule requires a data section and lets the
// upstream's own protection change do the writing.
//
// The module binds a *cell*, not a function.  `SetDistance` is upstream's
// `applyDistance` minus the `changed` question -- this plugin's registry fires on
// transitions, including the first dispatch after registration, so every call
// it makes would have been `changed == true` in upstream's terms.  The
// markDirty half stays with the settings module, which composes it.
//
// **Why this is derived and not a signature.**  A pattern for the three
// instructions would be three patterns, and the cell address is a displacement
// even a correct pattern cannot state (ASLR moves it).  The rule below is the
// shape instead: scan every single-float SSE reader in `.text`, keep the ones
// that name a float in a data section equal to 1681.0f, and require exactly
// one such cell, at least two references, at least one compare, and at least
// two `.pdata` bodies.  That is what makes the answer a cell rather than a
// lookalike constant, and every step refuses with its own sentence.
#ifndef WAYSTONE_CLIENT_DISTANCE_API_H_
#define WAYSTONE_CLIENT_DISTANCE_API_H_

#include <cstddef>
#include <cstdint>
#include <string>

namespace distanceapi {

// Upstream's registered values (`NamePlates.cpp:309`), which the default
// squared cell also states: 41.0f is the 32-bit client's own 1681.0f cell.
inline constexpr float kDefaultDistance = 41.0f;
inline constexpr float kMinimumDistance = 41.0f;
inline constexpr float kMaximumDistance = 200.0f;

// 1681.0f exactly -- both numbers are binary-exact, so the equality is a
// statement about the same bit pattern the client stores.
inline constexpr float kDefaultDistanceSq = kDefaultDistance * kDefaultDistance;
static_assert(kDefaultDistanceSq == 1681.0f,
              "41^2 is the 1681.0f the 32-bit client's two cells hold");

// What a successful resolution leaves behind.
struct Targets {
    // The data float every accepted reference names.  In every shipped release
    // it is in `.rdata`, so the page is read-only until `SetDistanceOn`
    // changes its protection; the pointer is never null once resolved, and
    // `SetDistanceOn` does nothing without one.
    float* cell = nullptr;

    // The lowest-rva reference, kept for the log.  The three are reported by
    // count rather than listed, because the module does not use them after
    // `Resolve`.
    const uint8_t* firstReference = nullptr;

    // The evidence the cell is the cap rather than a constant that happened to
    // equal it: how many accepted references name it, how many of those are
    // compares, and how many distinct `.pdata` bodies they live in.
    size_t references = 0;
    size_t comparisons = 0;
    size_t bodies = 0;
};

// Resolve the cell against the host module, or answer false and say why,
// having bound nothing.
bool Resolve(std::string& error);

// True when `Resolve` passed every check.
bool Ready();

// What `Resolve` found.  Only meaningful once `Ready()`.
const Targets& Get();

// --- the running client ------------------------------------------------------

// `applyDistance`'s store: write `distance * distance` into the cell, through
// upstream's `forceWrite` -- the page is made writable, the four bytes
// are copied, the instruction cache is flushed, and the old protection is
// restored.  The cell is read-only in every shipped client, so the unprotect
// is not optional.  A targets with no cell is a no-op and answers false, and
// so is a protection change the kernel refuses; both leave the CVar the state
// a release this module refused leaves it in -- unregistered rather than
// writing through a pointer nothing proved.
bool SetDistanceOn(const Targets& targets, float distance);

// The same against `Get()`.
bool SetDistance(float distance);

// --- the check, without an image --------------------------------------------
//
// The same split as `visible_api.h`, `camera_api.h` and `focus_api.h`: every
// claim here is about bytes, and a host that needed a Waystone.exe would be a
// host nobody runs.  `Image`, `Region`, `Body` and `BodyLookup` are spelled
// again rather than included so this header stays readable on its own.
struct Region {
    const uint8_t* begin = nullptr;
    const uint8_t* end = nullptr;
    bool writable = false;  // from the section header; not a filter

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

// Derive the cell from `image`, or answer false and say why.
//
// The scan accepts exactly the single-float SSE forms that can name the value:
// `movss` load and store (`F3 0F 10/11`), the six arithmetic forms
// (`F3 0F 58/59/5C/5E/5D/5F`), and `comiss`/`ucomiss` (`0F 2F`/`0F 2E`), with
// an optional REX prefix, mod=00 rm=101 (RIP-relative), and a disp32.  A
// upstream counts only when its target lies wholly inside a section the
// image lists as data and those four bytes are bit-for-bit 1681.0f.  The
// target need not be writable: every shipped release keeps the cell in
// `.rdata`, and the 32-bit tab-target cell upstream patches is read-only
// too.  The accepted set is every one the three measured readers use, plus the
// store and the arithmetic forms, so that a compiler that stops folding one of
// them into a compare still lands here; a form outside the list is a refusal
// rather than a guess.
//
// The four agreements:
//
//   1. exactly one distinct cell.  Two are the un-merged state above; zero is
//      a release whose cap moved or whose default changed.
//   2. at least two references.  One use is a constant comparison; the cap is
//      read by more than one decision.
//   3. at least one reference is a compare.  The three measured readers all
//      compare; a cell only ever loaded into a register would be a value
//      somebody else compares, not a cap.
//   4. references in at least two `.pdata` bodies, and every reference inside
//      one.  The merge means the three decisions share a cell; a single body
//      would mean a single decision, which is not the cap upstream
//      patches.
//
// Every refusal names the step that disagreed.
bool CheckIn(const Image& image, BodyLookup body, Targets& out,
             std::string& error);

}  // namespace distanceapi

#endif  // WAYSTONE_CLIENT_DISTANCE_API_H_
