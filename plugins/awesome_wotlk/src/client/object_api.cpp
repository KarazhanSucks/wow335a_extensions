// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// The half of the client's object layer that runs at *call* time rather than at
// load time: the vtable slots, and GUID text.
//
// client_api.cpp is "find these functions in the image".  This file is "use
// them", and the two are separate translation units because they answer to
// different things:
//
//   * everything in client_api.cpp needs a resolved `Api`, which needs
//     `Resolve()`, which needs an image with the client's bytes in it;
//   * everything here needs nothing that a host cannot supply.  A slot call
//     resolves its target from the *object* it is handed, and `GuidFromString`
//     is a pure parse.
//
// That is not a test-only distinction, it is where the code already divided:
// these functions are bound by slot rather than by signature, and that one is
// not bound at all.  Keeping them apart is also what lets the host tests
// compile the feature layer against a stand-in client and still exercise the
// real guard and the real parser, instead of a copy of each that agrees with
// whatever the plugin got wrong.

#include "client/client_api.h"

#include "log.h"
#include "pattern.h"

#include <atomic>
#include <cstdint>

namespace clientapi {
namespace {

// The bounds of the image this code is running inside -- for the slot calls,
// which have to decide whether a vtable entry holds one of the client's
// functions before they call through it.
//
// Read from the module's own PE headers, so it is the same section `Resolve`
// scans and there is nothing to keep in step.  Constructed once, on first
// use, rather than during resolution, so that the guard works in the test host
// too: the host has an image and a `.text` of its own, and that is enough to
// exercise both halves of the check.
struct CodeBounds {
    uint8_t* base = nullptr;
    size_t size = 0;

    CodeBounds() { pattern::CodeSection(base, size); }

    bool contains(const void* p) const {
        const uint8_t* q = static_cast<const uint8_t*>(p);
        return base != nullptr && q >= base && q < base + size;
    }
};

// The vtable entry at `slot` of `object`, or null if it is not something this
// port is willing to call.
//
// Every function below goes through here, and the reason is the same for all of
// them: a slot index is the one claim in this layer that no signature stands
// behind, so the call is *checked* instead of trusted.  The check is that the
// entry holds a pointer into the client's own `.text`, which is cheap and is
// exactly the right test, because the failure it catches is the one that
// matters.  A slot that has moved points at something that is not a function at
// all -- a data field, a vtable, an integer -- and calling through it is a crash
// in the client, not a wrong answer in a Lua frame.  A pointer into `.text` is
// not a *proof* that this is the function the index names; a pointer outside it
// is a proof that it is not, and that is the half worth paying for.
//
// What the indices themselves rest on is in client_api.h above the slot
// constants and in the design notes  The two halves are deliberately separate
// claims: this one is about *this* release's image at the moment of the call,
// the other is about four releases measured.
//
// `what` names the function for the log line.
void* GuardedSlot(void* object, size_t slot, const char* what) {
    if (object == nullptr) {
        return nullptr;
    }

    uint8_t** vtable = *reinterpret_cast<uint8_t***>(object);
    if (vtable == nullptr) {
        return nullptr;
    }
    uint8_t* fn = vtable[slot];

    static const CodeBounds code;
    if (fn == nullptr || !code.contains(fn)) {
        // Warned once per slot, not per call: this sits on a Lua path an addon
        // can drive as fast as it likes, and a slot that has moved would
        // otherwise fill the log with the same line while the frame rate fell
        // through the floor.  One flag per slot rather than one for the file,
        // because the five are resolved independently and what a reader wants to
        // know is *which* one moved.
        //
        // The bitmask is atomic because a feature may be installed while the
        // frame thread is already inside this path -- the same reason
        // `Api::inWorldFlag` is volatile.
        static std::atomic<uint64_t> warned{0};
        const uint64_t bit = 1ull << (slot & 63u);
        if ((warned.fetch_or(bit, std::memory_order_relaxed) & bit) == 0u) {
            wslog::Warn("%s: vtable slot %zu of %p holds %p, which is not "
                        "inside the client's .text -- refusing to call it from "
                        "here on",
                        what, slot, object, static_cast<void*>(fn));
        }
        return nullptr;
    }

    return fn;
}

}  // namespace

// `CGObject_C::getObjectName`, by vtable slot.
//
// Answers null on refusal, which every caller already handles: upstream
// has an "UNKNOWN" arm for the same reason.
const char* ObjectName(void* object) {
    using Fn = const char* (*)(void*);
    Fn fn = reinterpret_cast<Fn>(GuardedSlot(object, kSlotGetObjectName,
                                             "getObjectName"));
    return fn != nullptr ? fn(object) : nullptr;
}

// `CScriptObject::getName`, by vtable slot -- the capture path's frame name.
//
// A different class from the six above and a different check behind the index
// (client_api.h, "frame names"), but the same guard and the same answer on
// refusal: null, which the one caller already spells "Anonymous".
const char* FrameName(void* frame) {
    using Fn = const char* (*)(void*);
    Fn fn = reinterpret_cast<Fn>(GuardedSlot(frame, kSlotGetName, "getName"));
    return fn != nullptr ? fn(frame) : nullptr;
}

// `CGObject_C::getPosition`.
//
// The call convention is worth stating because it is the one thing about this
// slot that a reader cannot guess from upstream's declaration: the
// out-parameter goes in **rdx**, not rcx -- `this` still takes rcx -- and the
// function returns the same pointer it was handed.  Both are visible in the
// client's own code, in the base body and in a caller that passes a stack slot
// and reads three floats back out of it .
bool ObjectNamePosition(void* object, Vec3f& out) {
    // `void`, not `Vec3f&`: the client's own visibility body calls the slot as
    // `call qword ptr [rax+0x40]` with the out-pointer in rdx and reads nothing
    // back, and upstream's declaration is void as well.  Declaring the
    // upstream's return type rather than a guess about what the compiler left
    // in `rax` keeps the call ABI-exact either way.
    using Fn = void (*)(void*, Vec3f&);
    Fn fn = reinterpret_cast<Fn>(GuardedSlot(object, kSlotGetNamePosition,
                                             "getNamePosition"));
    if (fn == nullptr) {
        out = Vec3f{};
        return false;
    }
    fn(object, out);
    return true;
}

bool ObjectPosition(void* object, Vec3f& out) {
    using Fn = Vec3f& (*)(void*, Vec3f&);
    Fn fn = reinterpret_cast<Fn>(GuardedSlot(object, kSlotGetPosition,
                                             "getPosition"));
    if (fn == nullptr) {
        out = Vec3f{};
        return false;
    }
    out = fn(object, out);
    return true;
}

// `CGObject_C::getFacing`.
//
// A float in xmm0 and no out-parameter, which is what upstream's
// declaration says and what the client's base body does -- `xorps xmm0,xmm0;
// ret`, zero for a `CGObject_C` that has no facing.
float ObjectFacing(void* object) {
    using Fn = float (*)(void*);
    Fn fn = reinterpret_cast<Fn>(GuardedSlot(object, kSlotGetFacing,
                                             "getFacing"));
    return fn != nullptr ? fn(object) : 0.0f;
}

// `CGObject_C::onRightClick`.
//
// The client's own interact entry point.  Nothing is returned and nothing is
// checked beyond the slot: the base implementation is a bare `ret` and the unit
// override is a large handler that consults the player's GUID itself, so what
// happens is the client's business.  This answers whether the call was made.
bool ObjectRightClick(void* object) {
    using Fn = void (*)(void*);
    Fn fn = reinterpret_cast<Fn>(GuardedSlot(object, kSlotOnRightClick,
                                             "onRightClick"));
    if (fn == nullptr) {
        return false;
    }
    fn(object);
    return true;
}

// `CGObject_C::getObjectModel`.
void* ObjectModel(void* object) {
    using Fn = void* (*)(void*);
    Fn fn = reinterpret_cast<Fn>(GuardedSlot(object, kSlotGetObjectModel,
                                             "getObjectModel"));
    return fn != nullptr ? fn(object) : nullptr;
}

// `str2Guid`, translated from the 32-bit client's own body at `0x0074D120`.
//
// The one place in class O where a client function is transcribed rather than
// called, so the reasoning is set out rather than assumed:
//
//   The 32-bit original accumulates a 128-bit value in `esi:edi`, shifting it
//   four bits at a time with `shld edi, esi, 4` and a `cdq` that happens to
//   zero the high half because the digit is small.  That instruction sequence
//   is an artefact of 32-bit codegen, not of the source: the same C compiles on
//   x64 to a single 64-bit shift, so there is no byte-level correspondence for
//   a signature to key on.  Four searches of Waystone's `.text` were run for
//   the *structure* that would survive -- the three nibble range tests, the
//   `+0x30`/`+0x37` digit encoder of the inverse function `guid2Str`, and the
//   literal `'0'`/`'x'` stores that open the encoder -- and none discriminated:
//   the range tests matched 22 unrelated clusters (all of them `[rbp-0x30]`
//   stack locals), the encoder test matched 441 addresses, and the image
//   contains no `mov byte [reg], 0x30` followed by an `'x'` store at all.
//
//   A pattern that weak is not a claim about identity, and here the cost of
//   being wrong is asymmetric in the worst way: the result is called, so a
//   mismatched candidate is an indirect jump into an arbitrary function rather
//   than a wrong number.  Set against that, the function is a *pure* parser --
//   it reads its argument, touches no client state, and its whole behaviour is
//   fixed by the body below.  Transcribing it is exact, and it is checkable in
//   the way a guessed signature is not: the host tests drives it
//   over a table, and `UnitOwner`'s output round-trips back through it.
//
// The original, instruction for instruction:
//
//   if (strncmp(s, "0x", 2) == 0) { s += 2; }
//   for (i = 0; i < 16; ++i) {
//       c = *s++;
//       if      (c - '0' <= 9) { v = c - '0'; }
//       else if (c - 'a' <= 5) { v = c - 'a' + 10; }
//       else if (c - 'A' <= 5) { v = c - 'A' + 10; }
//       else { break; }                  // 0x74d196, and *not* an error path
//       acc = (acc << 4) | v;            // shld edi,esi,4 / shl esi,4 / or
//   }
//   return acc;
//
// Three details a from-scratch parser would get wrong, reproduced rather than
// tidied away, because `UnitTokenFromGUID` is defined by them:
//
//   * the prefix test is `strncmp(s, "0x", 2)`, which is *not* what the
//     upstream's `string2Guid` wrapper does -- that one accepts `0X` too and
//     then hands it to a parser that does not.  Following the parser, and not
//     the wrapper, is deliberate: `UnitAPI.cpp` calls `str2Guid` directly.
//     The consequence is that "0X0A" parses as 0, not 10: the `X` is simply the
//     first invalid character.
//   * the loop stops at the first invalid character and returns what it has, so
//     trailing text is ignored, not rejected.  "0x10zzz" is 0x10.
//   * it accepts at most sixteen digits, so a seventeen-digit string silently
//     keeps the first sixteen.
guid_t GuidFromString(const char* text) {
    if (text == nullptr) {
        return 0;
    }
    if (text[0] == '0' && text[1] == 'x') {
        text += 2;
    }

    uint64_t acc = 0;
    for (int i = 0; i < 16; ++i) {
        const unsigned c = static_cast<unsigned char>(*text++);

        // The casts are load-bearing, not decoration.  The original compares
        // *8-bit unsigned* differences (`sub dl, 0x61` then `ja`), and here
        // `c - 'a'` is a signed int: for every character below 'a' it is
        // negative, and `negative <= 5` is true, so an uncast version classifies
        // `'!'`, `'@'` and every other punctuation mark as a hex digit.  Casting
        // back to unsigned reproduces the wrap, and the two agree for all 256
        // character values because the widest gap either can produce is 158.
        unsigned digit = 0;
        if (static_cast<unsigned>(c - '0') <= 9u) {
            digit = c - '0';
        } else if (static_cast<unsigned>(c - 'a') <= 5u) {
            digit = c - 'a' + 10u;
        } else if (static_cast<unsigned>(c - 'A') <= 5u) {
            digit = c - 'A' + 10u;
        } else {
            break;
        }
        acc = (acc << 4) | digit;
    }
    return acc;
}

}  // namespace clientapi
