// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// `getUnitReaction` and `canAttack`: the two client predicates that decide
// whether a nameplate is friendly.
//
// Row 6d-2 needs exactly one question answered -- `Entry::isFriendly`, the
// upstream's `CGUnit_C::isFriendly`, which is the input to the stacking
// decision when `nameplateStacking` is `eFriendly` or `eEnemy`.  Upstream
// asks the client twice:
//
//     UnitReaction reaction = player->getUnitReaction(this);
//     return (reaction >= eReactionFriendly) ||
//            (reaction == eReactionNeutral && !player->canAttack(this));
//
// so the plugin binds the two functions that expression names, and computes the
// expression itself.  The binding is the whole of this file; the decision lives
// in `IsFriendlyReaction` below, and it is written as upstream wrote it
// rather than rearranged into something that reads better.
//
// Two things about the names are worth stating before the addresses.
//
// The first is convention.  Both are `this`-call members on the 32-bit client,
// where `this` arrives in `ecx` and the argument on the stack; on x64 both are
// first-argument members, `rcx` and `rdx`.  That is the same translation every
// member in this layer took, and it is why the calls at the bottom of the file
// pass two `void*` and no `this` parameter.
//
// The second is a naming disagreement inside upstream itself, and the
// port follows upstream.  `CGUnit_C.h` binds `canAttack` to 0x00729A70,
// and wowdecomp's symbol at that same original address is **`CanAttackNow`**,
// not `CanAttack` -- the inner `CanAttack` is a separate function 0x310 bytes
// earlier and is the one `CanAttackNow` ends by calling.  Upstream's name
// is the one `isFriendly` was written against, so the plugin binds 0x00729A70
// and documents the difference rather than silently binding the function the
// name suggests.  `CanAttackNow` is a strict narrowing of `CanAttack`: it adds
// the dead-or-ghost, mounted, possessed-unit and target-health gates before
// delegating.  A neutral unit that the player may attack but cannot attack
// *now* is thus friendly by this expression, which is upstream's answer
// and therefore the plugin's.
//
// Neither function is self-identifying in the way `objectGet` is.  Both are
// ordinary-sized members whose bodies are mostly calls to things this plugin
// does not bind, so each is identified by relations that no single pattern can
// satisfy alone:
//
//     getUnitReaction
//       * the prologue compares `this` with its argument and then reads both
//         units' descriptor blocks -- the disp32 at the client's
//         `kUnitDescriptorsOffset` (0x160) on both paths, twice, and the same
//         four bytes each time;
//       * the flags field at descriptor + `FieldOffset(eUnitFieldFlags)`
//         (0xd4), tested with `F6 /0` against the unit mask, twice, and the
//         same disp32 and immediate each time;
//       * **three** calls to `getPlayerGuid` in its `.pdata` body and **none**
//         to `objectGet`.  wowdecomp's body has exactly three active-player
//         reads (the two `IsActivePlayer` comparisons and the third in the
//         controlling-player block) and no object lookup at all;
//       * its `.pdata` extent begins at the match and ends on a `ret`.
//
//     canAttack (the client's CanAttackNow)
//       * **three** calls to `getPlayerGuid` and exactly **one** to
//         `objectGet` -- the possessed-unit lookup at wowdecomp's line 11840.
//         The later compiler outlines one of the three reads (the descriptor
//         flag test and the GUID comparison) into a helper the function calls
//         once; because that helper performs no object lookup, it is counted
//         and the possessed-unit helper -- which does one -- is not.  Three is
//         the count either way;
//       * the first instruction tests a virtual slot at +0x250 (slot 74,
//         `IsDeadOrGhost`), which is concrete in the signature.  It is not a
//         number `client_api.h` claims and nothing in the plugin dereferences it,
//         so it is required rather than read: a release that moved the slot
//         fails to resolve instead of misbinding;
//       * its `.pdata` extent begins at the match and ends on a `ret` -- or,
//         on the later spelling, on a tail `jmp` to the inner `CanAttack` it
//         delegates to, which is a function entry the body lookup confirms.
//
// The three-call count is the same on every release this plugin tracks.  The
// offsets are not: they are +0x2b/+0x39/+0xb3 with objectGet at +0x53 on the
// earlier spelling, and +0x26/+0x35 direct plus the outlined block called at
// +0x93 (which reads the player at +0x25 of its own body) on the later one.
// Only the count is required.  The offsets are a fact about one compiler's
// register allocation; a recompile may move them without changing what the
// function asks.
//
// The wildcards in the `getUnitReaction` signature are read and then compared
// with numbers that come from outside it -- the same discipline §16 and §17
// established for the interact bindings:
//
//     wildcard                  compared with
//     ------------------------  ---------------------------------------
//     this's descriptors         clientapi::kUnitDescriptorsOffset
//     the argument's            the same number, and this match's own
//     this's flags              FieldOffset(eUnitFieldFlags)
//     the argument's            the same number, and this match's own
//     this's unit bit           clientapi::eTypemaskUnit
//     the argument's            the same number, and this match's own
//     the three branch rel32s   nothing -- they are control flow
//
// The `canAttack` signature has no wildcard at all.  It is a prologue and one
// virtual call, and everything that could move -- the calls it makes, where
// its body ends -- comes from the body and the exception directory rather than
// from those bytes.  There are two prologue spellings across the release
// families, and the rule for them is `reaction_api.cpp`'s `UniqueEither`: the
// one match has to be the total across the pair.
//
// the design notes is the recon record: the per-release RVAs, the call maps, and
// why each relation was chosen.  `the analysis scripts` re-derives all
// of it from the source that ships and refuses rather than guessing.

#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

namespace reactionapi {

// Upstream's `UnitReaction`, verbatim from ObjectManagerEnums.h.  The
// client's function returns an `int32_t`; the enum's values are what the
// expression below compares against, and 0 is deliberately not a member -- a
// failed resolve answers 0, and 0 is friendly to nothing.
//
// `int32_t`-backed rather than an `enum class`: upstream declares it
// plainly and the function returns a number, and the comparison
// `reaction >= eReactionFriendly` is upstream's own ordering over the
// enum's values.  Wrapping it would add casts at every use and buy nothing --
// no other enum shares this scale.
enum UnitReaction : int32_t {
    eReactionHated      = 1,
    eReactionHostile    = 2,
    eReactionUnfriendly = 3,
    eReactionNeutral    = 4,
    eReactionFriendly   = 5,
    eReactionHonored    = 6,
    eReactionRevered    = 7,
    eReactionExalted    = 8,
};

// What `Resolve` found: the two function entries, as pointers into the host's
// `.text`.
//
// No derived offsets here, unlike `interactapi::Targets`.  The two descriptor
// displacements this file checks are read from the signatures and compared
// against `client_api.h`; they are not numbers the rest of the plugin needs to
// carry around, because nothing else reaches into a unit through this module.
struct Targets {
    uint8_t* getUnitReaction = nullptr;
    uint8_t* canAttack       = nullptr;
    // Which compiler spelling `canAttack`'s prologue had.  `false` is the
    // earlier spelling -- 37 bytes, three register saves and the target in
    // `rbp`; `true` the later one -- 27 bytes, `rsi`/`rdi` only, the target in
    // `rsi`, and one of the three active-player reads outlined into a helper.
    // Carried for the log and nothing else.
    bool can_attack_newer    = false;
};

// Scan the host's `.text`, run every check, and fill `g_targets`.
//
// Answers false and fills `error` with the reason, having bound nothing: the
// object layer must already have resolved, because the call counts below are
// counts of calls *to its two functions*.  `Ready()` stays false on failure.
bool Resolve(std::string& error);

// True when every check above passed.
bool Ready();

// What `Resolve` found.  Only meaningful once `Ready()`.
const Targets& Get();

// --- calling them -----------------------------------------------------------
//
// The same safe-default rule every module in `client/` follows: a call before
// `Resolve`, or after it failed, answers rather than faults.  Zero is not a
// `UnitReaction` and false is not an attack the client allowed, and the
// expression below turns both into "not friendly" -- which is the direction a
// stacking decision wants to be wrong in, because a plate that stacks when it
// should not is visible; one that declines to stack is merely a plate.

// `CGUnit_C::getUnitReaction(target)` -- `self`'s reaction to `target`.
//
// Upstream's return type is `UnitReaction`; the client's is `int32_t`.
// The plugin uses the client's, because the value is compared with the enum's
// bounds and nothing here constructs one.
int32_t GetUnitReaction(void* self, void* target);

// Upstream's `CGUnit_C::canAttack(target)` -- which is the client's
// `CanAttackNow`, not its `CanAttack`.  See the file comment.
bool CanAttack(void* self, void* target);

// `CGUnit_C::isFriendly`, upstream's expression with the player resolved
// the way upstream's default argument resolves it.
//
// Upstream's `&&` short-circuits, so `canAttack` is asked only when the
// reaction is exactly neutral.  The template takes a callable rather than a
// bool for that reason: passing an eagerly evaluated `CanAttack(...)` would
// call a predicate upstream does not call on every hostile or friendly
// unit, and "it is only a predicate" is an assumption about the client's code
// that this plugin has no reason to make.  The lambda's call is the only
// observable difference between this and the source line, and it is the one
// that preserves the source line's behaviour.
template <typename CanAttackFn>
inline bool IsFriendlyReaction(int32_t reaction, CanAttackFn&& can_attack) {
    return reaction >= static_cast<int32_t>(eReactionFriendly) ||
           (reaction == static_cast<int32_t>(eReactionNeutral) &&
            !can_attack());
}

// `CGUnit_C::isFriendly()` with upstream's default `player` argument: the
// local player, looked up by the object layer.  False when there is no player,
// which is both "before the world" and "the lookup failed".
//
// `unit` is the plate's unit, i.e. upstream's `this`.  The signatures
// read `self` first for that reason: `GetUnitReaction(player, unit)`, never the
// other way round.
bool IsFriendly(void* unit);

// --- the check, without an image --------------------------------------------
//
// `Resolve` is a call to `pattern::CodeSection`, a call to
// `image::FunctionExtent` and then this.  Split out for the reason
// `interactapi::CheckIn` gives: every claim here is a claim about bytes, and a
// test that needs a real Waystone.exe can only be run by someone who has one.
// `the host tests` plants both prologues in a synthetic buffer and
// breaks each relation in turn.

// The client layer's two functions, as addresses.  `Resolve` fills these from
// `clientapi::Get()`; the host test supplies its own.  Both are required to be
// non-null: without them the call counts cannot be taken, and a count that
// silently skipped a missing target is a check that would pass on nothing.
//
// They are passed in rather than read from `clientapi::Get()` inside
// `CheckIn` because the host has no image to resolve the object layer from --
// it plants two stub functions in its own buffer and points here at them.  The
// arrows run the other way in production, and that is the whole seam.
struct Relations {
    const uint8_t* objectGet     = nullptr;
    const uint8_t* getPlayerGuid = nullptr;
};

// Where one of the two functions begins and ends.  Same contract as
// `interactapi::Body`: `Resolve` answers from `image::FunctionExtent` (the
// image's own `.pdata`), the host from a table it wrote by hand.
struct Body {
    const uint8_t* begin = nullptr;
    const uint8_t* end   = nullptr;
};

// The function containing `at`, or false when the caller cannot say.
using BodyLookup = bool (*)(const uint8_t* at, Body& out);

// Scan `text` as a `.text`, run every check, and fill `out`.
//
// `relations` names the two object-layer calls the counts are taken against.
// `body` is asked about both matches; each answer must begin exactly where the
// pattern independently put the function and must end on a `ret`.
bool CheckIn(uint8_t* text, size_t size, const Relations& relations,
             BodyLookup body, Targets& out, std::string& error);

}  // namespace reactionapi
