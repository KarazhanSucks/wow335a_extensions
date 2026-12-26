// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// The client's event system, bound by signature.
//
// Class S fires five events -- `VOICE_CHAT_TTS_STARTED`, `_FINISHED`,
// `_PLAYBACK_FAILED`, `VOICE_CHAT_TTS_VOICES_UPDATE` and
// `VOICE_CHAT_TTS_SPEAK_TEXT_UPDATE` -- and they have to be *the client's*
// events, not the plugin's.  Two independent reasons, both from the addon:
// `AwesomeCVar/Tts.lua` calls `TtsUpdateFrame:RegisterEvent(
// "VOICE_CHAT_TTS_VOICES_UPDATE")`, and the shipped `C_VoiceChat` C code that
// drives the same frames is what the addon was written against.  A plugin-local
// dispatcher would leave every one of those handlers registered against nothing.
//
// ## The one thing upstream could tell us, and it told us plenty
//
// Unlike the CVar header, this one carries its claim in a form that survives
// the width change.  awesome_wotlk's `include/FrameScript/FrameScript.h`
// declares `PEventObject` as a four-byte struct holding one pointer, indexed by
// event id, and the whole design falls out of that:
//
//   * **An event id is an index into one array.**  The array is grown to the
//     number of names given to `fillEvents`, and slot *n* is the event whose
//     name was the *n*th in that list.  Nothing is hashed at fire time.
//   * **The array grows by append**, which is what makes it possible to add
//     events at all: the plugin reads the client's list, appends its own names,
//     and hands the extended list straight back to the client's own
//     `fillEvents`.  Upstream does exactly this -- see `EventRegistry::
//     fillInto` and the `fillEvents` hook in `Extensions.cpp`.
//
// So the plugin does not reimplement event dispatch, does not keep its own
// listener list, and does not need to know how an `EventObject` is laid out.
// It needs three functions and one invariant, and the invariant is that the
// three of them are talking about the same array.
//
// ## What is checked, and why it is the whole argument
//
// Four checks, in cvar_api.cpp's style but stronger, because here the functions
// are less alike and so agreement between them says more:
//
//   1. `fireEvent` and `signalEvent` each name the *same* "events are live"
//      flag and the *same* array data pointer.  These are two unrelated
//      functions -- one formats a message and dispatches, the other hands an
//      already-built Lua stack over -- and neither can see the other.
//   2. `fillEvents` names an address exactly `sizeof(void*)` *below* that data
//      pointer, and it names it as the argument to the container's own resize
//      -- so it is the container's address, and the pointer the other two load
//      is a member of it rather than a global that happens to sit nearby.  So
//      `fillEvents` is tied to the same array through a *layout* claim rather
//      than an address claim, which is a different kind of evidence from
//      check 1.
//
//      What that does **not** say is how the container is laid out.  The
//      events-live flag sits at +4, which is inside the eight bytes below the
//      data pointer, so the container has at least one member before it and
//      "the data pointer is the first thing in the object" would be false.
//      Nothing here needs the rest of the layout, and nothing here claims it:
//      the plugin never constructs one of these, never indexes it by hand, and
//      never reads a member other than through the client's own code.
//   3. `fireEvent` and `signalEvent` each scale the id by eight when indexing
//      the array, in their own instruction, checked as exact bytes.  This is
//      the claim that makes an id an index and a name-list position a
//      contract; if the stride ever changed, every id would silently address
//      the wrong event rather than fail.
//   4. Every one of the three matches exactly once.  A signature that matches
//      twice is not a signature.
//
// Checks 1-3 are claims no single pattern can make.  A signature is a claim
// about *bytes*; what the plugin needs is a claim about *identity*.
//
// ## The later spelling, and why the claims did not change
//
// The later releases refactor the container behind accessors: the dispatchers
// no longer test the count or load the data pointer themselves, they pass the
// container to two leaf helpers, and `fillEvents` hands it to a resize helper.
// The checks move with the code and say the same things:
//
//   * all three entry points name the *same container* -- three witnesses to
//     one object, where the earlier spelling had two witnesses to the count and
//     the data and a third to the object;
//   * both dispatchers call the *same count helper*, whose body is `mov eax,
//     [rcx+4]`, and the same *index helper*, whose body loads the pointer at
//     +0x8 and adds the id scaled by eight.  The layout claim and the
//     "an id is an index" claim are now one instruction each instead of one
//     inline operand each;
//   * `fillEvents` passes that container to a helper that compares the
//     requested count with the object's own at +0x4, which is what ties its
//     argument to the count the dispatchers test.
//
// What is *not* claimed either way: how the rest of the container is laid out,
// how the event objects are built, or what the client does with a listener.
// The plugin registers names, fires ids, and never touches the container itself.
#pragma once

#include <cstdarg>
#include <cstddef>
#include <cstdint>
#include <string>

struct lua_State;

namespace framescriptapi {

// The subset of the event system this plugin calls.
struct Api {
    // Build the event table from a list of names, in order.
    //
    // Slot *n* becomes the event named by `names[n]`, so **an id is the
    // position of its name in the list passed to the most recent call**.  The
    // call grows (or shrinks) the array to `count` first, so handing back a
    // list longer than the client's own is what registers a new event.
    //
    // `count` is an **`int`, not a `size_t`**, and the difference is not a
    // style choice.  The client's own code moves only the low half -- `8B FA`
    // (`mov edi, edx`) in the earlier releases, `8B EA` (`mov ebp, edx`) in the
    // later ones -- and tests that: the parameter is 32 bits wide, so a caller
    // writes `edx` and leaves the upper half of `rdx` holding whatever was
    // there before.  Calling this with a `size_t` is harmless -- the callee takes the
    // low half either way -- but *receiving* one is not: the plugin detours this
    // function's entry (see extensions/install.cpp), and a detour that declared
    // `size_t` would add a garbage upper half to `names` and hand the client a
    // wild pointer.  A prototype is a claim about how the arguments arrive, and
    // this is how they arrive.
    void (*fill_events)(const char** names, int count) = nullptr;

    // Fire an event by id, formatting its payload with `printf` rules.
    //
    // `args` is a `va_list` -- a plain pointer on x64, passed straight through.
    // The client checks the "events are live" flag and the slot itself before
    // touching anything, so a call before the UI exists, or with an id that was
    // never assigned, returns quietly rather than faulting.  See `Fire`.
    void (*fire_event)(int id, const char* format, va_list args) = nullptr;

    // Fire an event whose arguments are already on a Lua stack.
    //
    // For events that carry structured payloads rather than formatted text.
    // Included because upstream's `EventRegistry` has both entry points
    // and a feature that needs only one of them should not have to re-derive
    // the other.
    void (*signal_event)(int id, lua_State* state, int nargs) = nullptr;

    // True when the whole event system is available.  All three are needed
    // together: an event that can be registered but not fired is worse than one
    // that was never registered, because the addon will have a handler bound to
    // a name that can never arrive and no error anywhere to say so.
    bool ready() const {
        return fill_events != nullptr && fire_event != nullptr &&
               signal_event != nullptr;
    }
};

// The resolved API.  Null entries until Resolve() succeeds.
const Api& Get();

// Find the three entry points and cross-check them against each other.
bool Resolve(std::string& error);

// --- the caller-facing shape ------------------------------------------------

// Fire an event, in upstream's argument pattern.
//
// Deliberately not a variadic template or a forwarding wrapper: this is the one
// place where the plugin's own formatting choices reach the client's parser, and
// keeping it a plain `...` means every call site reads exactly like the
// upstream's and the `va_list` has one obvious lifetime.
void Fire(int id, const char* format, ...);

// Fire an event whose arguments are already collected in a `va_list`.
//
// This exists because C++ has no way to forward `...`: a variadic function
// cannot pass its own arguments to another variadic function, and the
// `v`-suffixed split is the only way to give a wrapper upstream's calling
// shape.  `EventRegistry::fire` is the wrapper -- it is variadic for its call
// sites' sake and needs this to reach the client.
void FireV(int id, const char* format, va_list args);

// Fire an event whose arguments are already on the Lua stack, in the
// upstream's argument pattern.
void Signal(int id, lua_State* state, int nargs);

}  // namespace framescriptapi
