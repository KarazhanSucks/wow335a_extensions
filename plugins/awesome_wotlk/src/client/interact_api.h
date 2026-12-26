// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// The six non-virtual client functions the interaction highlight needs,
// bound by a pattern *and* a relation.  the design notes is the measurement.
//
// Row 10 of upstream hooks six addresses and calls them directly:
//
//     canAssist           0x007293D0   CGUnit_C::canAssist(CGUnit_C*, char)
//     canUse              0x0070BA00   CGGameObject_C::canUse()
//     canUseNow           0x0070BA10   CGGameObject_C::canUseNow()
//     showHighlightType   0x00743C70   CGObject_C::showHighlightType(HighlightType)
//     hideHighlightType   0x00743BC0   CGObject_C::hideHighlightType(HighlightType)
//     getDistanceToPosSq  0x004F61D0   CGObject_C::getDistanceToPosSq(const Vec3f*)
//
// Every one of those numbers is an address in the 3.3.5a image and means
// nothing in any Waystone release, which is the whole reason this file exists.
// §15's rule applies unchanged: **a pattern is not a binding until something
// the pattern does not control agrees with it.**  There is no such thing here as
// a signature that is trusted because it is long.  Four of the six are checked
// by *another function*:
//
//   * `canUse` and `canUseNow` are two forwarders through the same interface
//     field of the same object, and the second has exactly one caller in the
//     whole image -- sixteen bytes after a call to the first, which is the same
//     arrangement the 32-bit client has (0x51A0BD and 0x51A0CC, fifteen bytes
//     apart, inside one interactable test).  The field offset is *derived* from
//     both patterns and required to agree, rather than written down.
//
//   * `canAssist` is called from inside that same test, within ±0x400 of it.
//     The window is loose on purpose -- what it rules out is a match anywhere
//     else in `.text`, not a nearby recompile -- and it is checked against a
//     caller found from a *different* function's pattern.
//
//   * `getDistanceToPosSq` calls through `this`'s own vtable at byte 0x58,
//     which is `8 * 11`: the slot §15 established for `getPosition` from the
//     object layer's side.  Two independent acquisitions of one number.
//
//   * `showHighlightType` and `hideHighlightType` carry three agreements: the
//     mask displacement they touch (0x148, both), the shift base they shift by
//     (0x18, both), and the opcodes that make them complements -- an `or` in one
//     and a `not`-then-`and` in the other.  The two patterns share no bytes, so
//     no single mistake satisfies all three.  Three more come from the model
//     they both write: the vtable slot they reach it through, the three-float
//     colour one sets and the other clears, and the 1.0f flag they both set --
//     §17.2.
//
// The 32-bit test all of this is arranged around is the client's own
// `isInteractable`, at 0x51A000: it tests bit 26 of the candidate's descriptor
// flags, calls `canAssist(player, candidate, 0)`, compares a squared distance
// against a threshold, and then takes a branch that ends in `canUse` and
// `canUseNow`.  The x64 translation of it is at `.text+0x3B7690` on the two
// build-5/e releases -- an 843-byte function, with a 147-byte sibling
// immediately below that calls `canAssist` too -- and the two calls are still
// 16 bytes apart.  That is what makes the addressing scheme here checkable at
// all: the *relations* survive recompilation even though the addresses do not.
//
// What is deliberately not here: `getInteractDistanceSq` (0x0070BAD0) and
// `getInteractDistance` (0x0070BAC0).  Upstream declares them and row 10
// does not call them; a binding nothing uses is a binding nothing checks.
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

#include "client/client_api.h"

namespace interactapi {

// Highlight types, from upstream's `CGObject_C.h`.
//
// The client stores them as bits: `showHighlightType` sets `1 << (type + shift)`
// in a mask word and `hideHighlightType` clears it.  Only the enum lives here --
// the shift and the mask's offset in the object are *read out of the client* at
// resolve time (see `Targets`), because they are properties of the recompiled
// object and not of upstream's declaration.
enum HighlightType {
    kHighlightLockedTarget = 0,
    kHighlightObjectTrack = 1,
    kHighlightInteract = 2,
};

// Upstream's own masks for the three types, as `1u << (type + 24)`.
//
// These are the *upstream's* numbers and are used for exactly two things: to
// check that the shift read out of the client is the 24 upstream documents,
// and to name a type in a log line.  What is written to the object is always the
// derived `1u << (type + shift)`.
constexpr uint32_t kHighlightTypeShiftBase = 24;
constexpr uint32_t kHighlightMaskLockedTarget = 1u << (0 + kHighlightTypeShiftBase);
constexpr uint32_t kHighlightMaskObjectTrack  = 1u << (1 + kHighlightTypeShiftBase);
constexpr uint32_t kHighlightMaskInteract     = 1u << (2 + kHighlightTypeShiftBase);

// `eHighlightMaskNative`: upstream's name for "something other than row 10
// is already highlighting this object", i.e. the two bits that are not the
// interact one.
//
// Row 10 uses it as a guard.  Upstream dims the model's emissive colour
// only when the interact bit it just set is the *only* highlight on the object,
// so a target the client is already glowing for its own reasons is left alone:
//
//     new_obj->showHighlightType(eHighlightTypeInteract);
//     if ((new_obj->highlight_mask_ & eHighlightMaskNative) == 0) { ...dim... }
//
// The client's own `showHighlightType` asks the same question one line earlier,
// in its own arithmetic: `and eax, 0x7000000; cmp eax, 0x4000000` -- `7 << shift`
// against `4 << shift`, which is "the interact bit is set and neither of the
// other two is".  That is the same predicate as upstream's, once the
// function's own `or` has set the interact bit, and §17.2 is the measurement.
// Written as the disjunction of the two masks above so the three cannot drift.
constexpr uint32_t kHighlightMaskNative =
    kHighlightMaskLockedTarget | kHighlightMaskObjectTrack;

// `friendly_reach_added_dist` -- the flat 4.0 the client adds to a unit's combat
// reach before squaring it, seen in upstream at `0x009E8D2C` and named by
// upstream's own `getInteractDistanceSq`:
//
//     float val = descriptors_->combatreach + friendly_reach_added_dist;
//     return val * val;
//
// This is upstream's **value**, not the client's address.  There is no
// address to bind here in the usual sense -- the client inlines the whole
// expression, and all a pattern can reach is the `.rdata` displacement the
// linker patched into its `addss`.  So what `Targets` carries is the *slot*
// that displacement names, resolved out of the client's own interactable test
// (§17.1), and this constant is what the slot is compared against.  A release
// that changed the number is a release whose interact range differs by that
// much, and that is a log line rather than a refusal: the client is the
// authority on its own reach, and the plugin reads the client's slot either way.
constexpr float kFriendlyReachAddedDist = 4.0f;

// What a successful resolution leaves behind.
//
// The six pointers are function *entries*: for the two highlight functions that
// means the first byte of the prologue, which is not where the patterns match
// (see `kHideEntryWindow` in the .cpp -- `hideHighlightType`'s body is found by
// a pattern that sits 23 bytes into the function, and the entry is found by
// walking back to a prologue the same release emits).
struct Targets {
    uint8_t* canUse = nullptr;
    uint8_t* canUseNow = nullptr;
    uint8_t* canAssist = nullptr;
    uint8_t* distanceToPosSq = nullptr;
    uint8_t* showHighlight = nullptr;
    uint8_t* hideHighlight = nullptr;

    // The object field the highlight mask lives in, and the shift the type is
    // biased by.  Both measured from the patterns above; 0x148 and 24 on every
    // release this plugin tracks, and neither written down as a constant.
    uint32_t highlightMaskOffset = 0;
    uint32_t highlightShift = 0;

    // The interface pointer `canUse`/`canUseNow` forward through (0x2e0), read
    // out of both patterns and required to match.  The 32-bit client forwards
    // through 0x1a0 and the meaning is the same: a gameobject that defers to an
    // interface object for its usability.
    uint32_t interfaceOffset = 0;

    // The `.rdata` float the client's own interact-distance test adds to a
    // unit's combat reach, or null when the slot could not be read.  A pointer
    // and not a number: it is a slot the linker fills in, resolved from the
    // displacement one `addss` carries, and 4.0 is only what it is expected to
    // hold (`kFriendlyReachAddedDist` above).
    const float* friendlyReachAddedDist = nullptr;

    // The 3-float colour `showHighlightType` sets and `hideHighlightType`
    // clears, as a byte offset into whatever slot 53 (`getObjectModel`)
    // returns.
    //
    // Derived from the pair, not written down, and it has to be: it is 0x228 on
    // four of the five releases this plugin tracks and 0x21C on build-1, a
    // drift of exactly one Vec3f.  Upstream's own name for the field is
    // `CM2Model::emissive_color_`; §17.2 records what identifies it as that
    // field, which is its role rather than its offset -- `CM2Model` is full of
    // pointers and its layout is exactly the kind this plugin cannot transcribe
    // .
    uint32_t emissiveColorOffset = 0;

    // The float beside it that both highlight functions set to 1.0f -- the
    // "this colour changed, look at it again" flag -- as an offset into the same
    // model.
    //
    // Derived the same way and for the same reason, and **separately**: it is
    // 0x258 on four releases and 0x248 on build-1.  The colour above moved by
    // 0x0c and this by 0x10, so the distance between the two is 0x30 on four
    // releases and 0x2c on build-1 -- they do not move together, and an
    // earlier revision of this comment said they did.  Deriving either from the
    // other would follow a release that moved one of them rather than catching
    // it (§17.2).  It is carried for the agreement it gives the two patterns
    // and not because row 10 has to set it:
    // every path here that writes the colour has just called one of the pair,
    // which sets this itself.  A future caller that dims a model directly has
    // to set it, and that is what this field is for.
    uint32_t emissiveDirtyOffset = 0;
};

// Scan the host's `.text`, run every check, and fill `g_targets`.
//
// Answers false and fills `error` with the reason, having bound nothing.  A
// partial result is not left behind: `Ready()` stays false.
bool Resolve(std::string& error);

// True when every check above passed.
bool Ready();

// What `Resolve` found.  Only meaningful once `Ready()`.
const Targets& Get();

// The mask bit for a highlight type: `1u << (type + highlightShift)`, the
// operand `showHighlightType` builds for itself.
//
// Zero for a type outside the enum -- the client's own `1 << (type + 24)` has
// no guard, and a caller that passes 9 would ask it to set bit 33 of a 32-bit
// word.  Nothing in this plugin can reach that, and this refuses rather than
// supplying the shift.
inline uint32_t HighlightBit(const Targets& t, int type) {
    if (type < kHighlightLockedTarget || type > kHighlightInteract) {
        return 0;
    }
    return 1u << (static_cast<uint32_t>(type) + t.highlightShift);
}

// The factor row 10 multiplies a model's emissive colour by:
//
//     if (CM2Model* model = new_obj->getObjectModel()) { model->emissive_color_ *= 0.8f; }
//
// Upstream's value, and unlike `friendly_reach_added_dist` it has no slot
// in the client to check it against -- the client has no such multiply, this is
// a number awesome_wotlk chose.  It is written here as upstream writes it
// and it is *not* read out of the image, because there is nothing in the image
// to read.
constexpr float kHighlightDimFactor = 0.8f;

// --- calling them -----------------------------------------------------------
//
// The same division client_api.h draws: the awkward parts of these functions
// are properties of how they were *compiled*, and they stop at this boundary.
// A caller here writes upstream's own expression, and the three things
// the recompile changed about it -- a `double` that is a `float`, an enum that
// is an `int`, and a `this` that is a first argument like any other -- are
// absorbed once.
//
// Every one of them answers a **safe default** rather than faulting when
// `Resolve` did not run or did not succeed: false, zero, or nothing done.  That
// is not defensive tidiness.  A feature is installed before it knows whether the
// layer came up, so the alternative to a default is a check at every call site,
// and a feature that checked would have to decide what to do about the failure
// -- which is the same default, written five more times and forgotten once.

// `CGGameObject_C::canUse()` -- may this object be used at all, ever.
//
// False rather than true on refusal, and that direction is the one thing here
// worth stating: `canUse` is a *gate*, and every caller in upstream treats
// a false as "skip this object".  A port that answered true on refusal would
// hand the scan an object whose usability was never established.
bool CanUse(void* object);

// `CGGameObject_C::canUseNow()` -- may it be used in the player's current
// state.  A strict narrowing of `canUse` in practice, and upstream asks
// both, in that order.
bool CanUseNow(void* object);

// `CGUnit_C::canAssist(target, arg)` -- whether `self` may assist `target`.
//
// **The arguments are not symmetric and upstream's call reads backwards.**
// `player->canAssist(reinterpret_cast<CGUnit_C*>(object), true)` puts the
// *player* in `this` and the *candidate* in the first argument, which is the
// opposite of how `interact_api.cpp`'s `kCanAssistSig` reads the function from
// the outside: that pattern's `mov rax, [rdx + 0x160]` is the first
// *argument*'s descriptors, and the client's own interactable test loads
// `rdx` with the candidate and `rcx` with the player.  Both are the same
// statement.  Spelled `self` and `target` here so that the call site cannot
// make the mistake upstream's parameter name invites.
//
// The third argument is a `char` in upstream and a `char` here.  The
// client widens it with `movzx esi, r8b`, so anything above 0x7F would come
// back as the byte -- upstream only ever passes `true`, and so does the
// scan.
bool CanAssist(void* self, void* target, char arg);

// `CGObject_C::getDistanceToPosSq(const Vec3f*)` -- the squared distance from
// the object to a point.
//
// **`float`, and upstream declares it `double`.**  This is the one place
// in the file where following the header would be a memory-safety bug rather
// than a style choice: the x64 client computes every term with `ss`
// instructions and returns in `xmm0`, and a caller that read it as a `double`
// would take the garbage in the upper half of the register as the answer's
// exponent.  `interact_api.cpp` records the two witnesses -- all-`ss`
// arithmetic in the body, and a caller comparing the result with `comiss`
// against a value it built with `mulss`.
//
// Zero on refusal, which is also what a distance of zero is.  Harmless here
// because the scan refuses a zero distance for its own reasons -- see the
// `distance_sq == 0.0f` test -- so the two never have to be told apart.
float DistanceToPosSq(void* object, const clientapi::Vec3f& point);

// `CGObject_C::showHighlightType(HighlightType)` and its inverse.  Both answer
// the client's `int`, which nothing in this plugin uses; they are `int` here so
// that a reader comparing against upstream's `AW_HOOK` declaration
// sees the same type, and so that the detour in features/interact.cpp can
// return what the original returned without a conversion that would hide a
// disagreement.
int ShowHighlight(void* object, int type);
int HideHighlight(void* object, int type);

// --- the two things row 10 reads and writes itself --------------------------
//
// Neither is a call.  The mask lives in the object and the colour lives in the
// model, and the client reaches both with an instruction rather than with a
// function -- which is why the *offsets* are what `Targets` carries, and why
// §17.2 spent its length recovering them from the two functions that do touch
// them.

// `CGObject_C::highlight_mask_`, the word `showHighlightType` sets a bit in and
// `hideHighlightType` clears one from.
//
// Zero on refusal, which is the answer that makes the scan's guard
// (`(mask & kHighlightMaskNative) == 0`) pass and dim the model.  That is the
// *wrong* direction for a guard, and it is upstream's: a model dimmed
// twice is dimmed by 0.64, and a release where this read failed would rather
// show a slightly dark interact target than none at all.
uint32_t HighlightMask(void* object);

// `CM2Model::emissive_color_ *= 0.8f` -- the whole of what row 10 does to make
// an interact target glow, once the client's own highlight has been told to.
//
// Three floats multiplied in place, reached through `getObjectModel`.  Nothing
// is done when there is no model: an object the client has not built one for
// (out of range, not yet streamed in) is a real state and not an error, and the
// upstream's null check is the same one.
//
// The dirty flag beside the colour is deliberately **not** set here, and that
// is not an omission.  Every path in this plugin that calls this has just called
// `ShowHighlight` or `HideHighlight` on the same object, and both of those set
// it themselves -- which is the fourth agreement §17.2 counts between the pair.
// A caller that dims without going through them would have to set it, and
// `Targets::emissiveDirtyOffset` is what it would use.
void DimEmissiveColor(void* object);

// `CGUnit_C::getInteractDistanceSq()`, which is an **inline in upstream's
// header and not a client function**:
//
//     float reach = descriptors_->combatreach;
//     float val = reach + friendly_reach_added_dist;
//     return val * val;
//
// Upstream also declares `CGGameObject_C::getInteractDistanceSq` at
// 0x0070BAD0 and row 10 does not call it, which is why §16 bound six functions
// and not seven.  What it needs is this, and the plugin computes it rather than
// binding it -- because the client compiles the same expression inline at its
// own interactable test, and §17.1 followed that `addss` to the `.rdata` float
// it loads.  So the function is upstream's and the *number* is the
// client's: `Targets::friendlyReachAddedDist`, read once at resolve time, and
// a release that changed 4.0 to something else changes the range this answers
// by that much.
//
// Zero on refusal, for the reason the scan's `distance_sq == 0.0f` test gives.
float InteractDistanceSq(void* unit);

// --- the check, without an image --------------------------------------------
//
// `Resolve` is a call to `pattern::CodeSection`, a call to `image::FunctionExtent`
// and then this.  It is split out because every claim in this file is a claim
// about *bytes*, and a test that can only run against a real Waystone.exe can
// only be run by someone who has one.  `CheckIn` takes any buffer and treats it
// as `.text`: the host tests builds a synthetic one, plants the six
// functions in it at chosen offsets, and then breaks each relation in turn to
// watch the check refuse.
//
// Pointers come back as pointers *into the buffer*, so the caller compares by
// subtraction.  The relations are all `rel32` arithmetic between addresses, and
// there is nothing in here that requires the buffer to be a real image -- which
// is why the one thing that does, the length of a function, arrives as an
// answer rather than as a lookup:

// Where one of the two highlight functions begins and ends.
//
// The end is not a detail.  Three of the checks below are "exactly one" -- one
// call through the model slot in each body, one 1.0f store in each -- and an
// "exactly one" over a range that runs past the function is a count over
// somebody else's code.  The first attempt here bounded each body by its first
// `ret` byte.  That is right for `showHighlightType` on all four releases this
// port tracks -- its only `C3` is the one it returns with -- and wrong for
// `hideHighlightType` on three of them: at +0x2b sits `48 3b c3` (`cmp rax,
// rbx`), whose last byte at +0x2d is a `C3`, so the bound cut the body off
// 0x1e bytes before the model call at +0x4b, the call was not in what was left,
// and the check refused three releases that were correct.  That is the right
// direction to be wrong in and not a working check.
//
// A window is not the answer either.  `showHighlightType` is 0xcb bytes on
// three releases and 0xd6 on build-1; `hideHighlightType` is 0x86 and 0x87.  A
// span short enough to stay inside the first is shorter than the second, and one
// long enough for the second reads past the first.
//
// So the caller is asked, and `Resolve` answers from the image's own exception
// directory (`image::FunctionExtent`): x64 Windows records every function's
// extent there, it is the client's statement about itself, and it is not an
// inference from bytes at all.  The host test answers from a table it wrote by
// hand, which is the same shape of answer from a source that shares nothing with
// the client's.
struct Body {
    const uint8_t* begin = nullptr;
    const uint8_t* end = nullptr;
};

// The function containing `at`, or false when the caller cannot say.
using BodyLookup = bool (*)(const uint8_t* at, Body& out);

// Scan `text` as a `.text`, run every check, and fill `out`.
//
// `body` is asked about the two highlight matches.  Both answers are required
// to begin exactly where the patterns independently put the function, and to be
// the bound the model checks below are counted over.
bool CheckIn(uint8_t* text, size_t size, BodyLookup body, Targets& out,
             std::string& error);

}  // namespace interactapi
