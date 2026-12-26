// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// The client's own Lua 5.1, bound by signature.
//
// Waystone links Lua 5.1 statically, so there is no import table entry to
// follow and no header to include: the only way for a plugin to call
// `lua_pushnumber` is to find it in the image.  This file is where those
// addresses come from, for the bridge and for every feature built on it.
//
// Two rules, both inherited from the x64 loader and both load-bearing:
//
//   * **Signatures, never addresses.**  The image relocates every launch and
//     reshuffles between releases, so a hardcoded RVA is wrong twice over.
//     Each function is found by the bytes that identify it and re-verified
//     against whatever is on disk.
//   * **Refuse rather than guess.**  A signature that matches nothing, or
//     matches twice, produces an error and a null entry -- never a plausible
//     address that turns out to be some other function.  The whole point of
//     binding by pattern is that a wrong answer is silent and this is the
//     mechanism that stops it being silent.
//
// The signatures live in lua_api.cpp and *only* there.  the analysis scripts
// reads them out of that file rather than keeping its own copy, so the tool
// that checks them across every release cannot drift from the DLL that ships.
// (The constants are named `k*Sig` and the offsets `k*At` for that reason: the
// tool parses them by name, so a rename breaks it loudly instead of quietly
// checking nothing.)
//
// What makes Lua findable at all is measured, not assumed, and is written up
// in the design notes  The short version:
//
//   * `index2adr` -- Lua 5.1's static index-to-slot helper -- scales an index
//     by 24 in three distinctive steps.  Everything that takes an index calls
//     it, which turns those calls into the strongest cross-check available:
//     a pattern that claims to be `lua_tolstring` must actually call the
//     `index2adr` found independently, or it is rejected.
//   * The **type tag is a literal** in the instruction stream.  `TValue` is 24
//     bytes with a 32-bit tag at +0x08, so `lua_pushnumber` stores the
//     immediate 3 and names itself.
//   * The **mark is a global**.  The other 8 bytes of that TValue -- the slot
//     at +0x10, which this build writes even for a nil -- are filled from one
//     address in `.data`, so six otherwise unrelated functions end up naming
//     the same global.  That is the `luaO_nilobject` agreement from the other
//     direction: not two functions naming a symbol neither defines, but six
//     naming one address the plugin can hold them all to.
#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>

#include "lua_bridge/bridge.h"

struct lua_State;

// The same declaration bridge.h carries, so that a source which needs to *name*
// a C function's type -- class S's table of fourteen -- needs one header rather
// than two.  Identical typedefs in two headers are legal C++; the alternative
// was a feature including the bridge for a type name it does not otherwise use.
typedef int (*lua_CFunction)(lua_State*);

namespace luaapi {

// The Lua 5.1 string type tag, as stored in a TValue at +0x08.
//
// One number rather than the whole table, for the same reason lua_api.cpp
// carries a single tag constant: what ships is what is used, and the full
// enumeration lives in the analysis scripts where it is applied to every
// release.  A complete-looking table here would be a table nobody applies.
//
// The numbering is not a layout fact and did not change in the recompile.  It
// is a protocol constant between the client's Lua and every addon it has ever
// run, which is why `4` is safe to write down where a struct offset would not
// be.
constexpr int kTString = 4;

// The Lua 5.1 number type tag, for the same reasons and with the same
// caveat: a protocol constant, not a layout fact.
constexpr int kTNumber = 3;

// The Lua 5.1 nil type tag.  Nothing *pushes* by tag -- `pushNil` is its own
// function and stores the immediate itself -- so this is used for the same
// thing `kTagTable` is in lua_api.cpp: reading the immediate back out of the
// matched bytes to prove the pattern and this table still agree about what
// zero means.  A pattern edited to store a different immediate, with this
// left alone, is a table that has stopped describing the image.
constexpr int kTNil = 0;

// Lua 5.1's `LUA_GLOBALSINDEX`, as `lua_settable` takes it.
//
// Not a made-up sentinel: this is `-10002` in every Lua 5.1 ever shipped, and
// the client's own `Register` writes the same `BA EE D8 FF FF` before its
// final call.  The plugin needs the literal because it puts a *table* in the
// globals the way the client puts a *function* there, and the argument to use
// is the one read out of the client's own registration path.
constexpr int kGlobalsIndex = -10002;

// The Lua 5.1 table tag, and the function tag beside it.
//
// Both are protocol constants for the reason `kTString`, `kTNumber` and `kTNil`
// above are, and both are used the way Lua 5.1 spells `lua_istable` and
// `lua_isfunction`: a `lua_type` comparison and nothing else.  `kTTable` is
// what `CheckSlashCommandExists` asks about `SlashCmdList` -- a table the
// *client's* Lua owns, which may not be there at all -- and `kTFunction` is
// what `interactFunctionC` asks about the value it has just pushed.
constexpr int kTTable = 5;
constexpr int kTFunction = 6;

// The boolean tag and the two userdata tags, for the four `:<plate>` methods.
//
// `kTBoolean` is both written and checked: `pushBoolean` stores it into the
// fresh TValue's +0x08, and the patterns for `lua_pushboolean` and
// `lua_toboolean` carry it as immediates that lua_api.cpp reads back and holds
// against this value.  `kTLightUserdata` and `kTUserdata` are only checked --
// they are the two arms of `lua_touserdata`'s switch, and getting either wrong
// would hand a closure a pointer that is not a frame.  All three are protocol
// constants in the same sense as the tags above: Lua 5.1's public numbering,
// which every addon and the client share.
constexpr int kTBoolean = 1;
constexpr int kTLightUserdata = 2;
constexpr int kTUserdata = 7;


// The registry index a frame's Lua value is read out of, and the two fields of
// the frame it is read with.
//
// `-10000` is Lua 5.1's `LUA_REGISTRYINDEX`, which is what upstream's own
// header calls `kRegistryindex`; the client's inlined `getRefTable` passes it
// to `lua_rawgeti` as the literal `BA F0 D8 FF FF`, and that literal is a step
// in the frame-site scan in lua_api.cpp.  A protocol constant between the
// client and every addon it has ever run, so it is safe to write down for the
// same reason `kGlobalsIndex` is -- the *number* is not a layout fact.
//
// The two offsets are layout facts, and are derived rather than guessed.  The
// upstream's `CHandle` is a vtable pointer followed by a `uint32_t ref_count`,
// and `FrameScriptObject` puts `int lua_ref_` and a `ScriptIx on_event_` behind
// that -- `static_assert(sizeof(FrameScriptObject) == 0x14)` in 32-bit, which
// is 8 bytes of `CHandle` and 12 more.  With an eight-byte vtable pointer the
// same three fields land at +0x08 and +0x0C.  Then measured, three ways, on all
// four releases: every one of the forty-six frame sites reads a dword at +0x0C
// as the key it passes to `lua_rawgeti`; every one of them tests the dword at
// +0x08 before calling the registrar; and the registrar's own body contains
// that test once, at +0x14.  A layout that had drifted would have to drift
// identically in all three places to survive the check.
constexpr int kRegistryIndex = -10000;
constexpr size_t kRefCountOffset = 0x08;
constexpr size_t kLuaRefOffset = 0x0C;

// What the bridge derived from the client's own `Register`, by reading its
// body rather than by pattern-matching.
//
// This is the strongest evidence in the file available anywhere in this plugin.
// A pattern is a claim about bytes; these are claims about *behaviour*, made
// by the client itself: if `Register` did not call the function recorded in
// `push_cclosure`, then the client's own Lua globals would not exist, and
// neither would any addon.  The pattern route and this route are compared
// where both exist, and the disagreement is reported.
//
// A null member means the derivation was unavailable -- `Register`'s body did
// not have the shape it has had on every release so far.  That costs the
// capability and not the bridge, exactly as it does for `push_string`: see
// bridge.cpp for the check that decides it.
struct FromRegister {
    // Waystone's Register calls `lua_pushstring`; WowClient64's Register has
    // no such call and tail-jumps straight to the globals setter, so this is
    // null there and `lua_pushstring` is resolved by its own signature below.
    void* push_string   = nullptr;  // `lua_pushstring`, called by Register
    void* push_cclosure = nullptr;  // `lua_pushcclosure`, called by Register
    void* set_table     = nullptr;  // the setter Register ends in, with the
                                    // globals index in `edx`
};

// The subset of the Lua C API this plugin calls, in the client's own types.
// A null entry means "not resolved", and every caller checks.
struct Api {
    void (*pushNumber)(lua_State* L, double n) = nullptr;
    const char* (*pushString)(lua_State* L, const char* s) = nullptr;
    const char* (*checkLstring)(lua_State* L, int narg, size_t* len) = nullptr;

    // `lua_tolstring`: the string at `idx` and its length, converting a number
    // in place, or null if the value is neither.
    //
    // Resolved since the bridge existed -- `luaL_checklstring` is identified by
    // calling it, so `Resolve` has always had this address -- and *bound* only
    // now, because upstream's `toString` is this call and row 10 needs it:
    // `luaQueueInteract` reads its argument as text, and the client's own
    // `secureCmdOptionsParse` is handed one.
    //
    // The `len` argument is nullable in Lua 5.1 -- `lua_tolstring(L, i, NULL)`
    // is how every caller of upstream's `toString` spells it -- and this
    // declaration keeps the parameter so that the one caller that wants a
    // length does not need a second function.
    const char* (*toLString)(lua_State* L, int idx, size_t* len) = nullptr;

    // `lua_type`: the tag of argument `narg`, or LUA_TNONE (-1) if there is no
    // such slot.  Resolved since class O, shipped for class S for one use:
    // Lua 5.1 has no `lua_isnoneornil`, so "argument absent, or nil" -- how
    // every optional argument in upstream's voice API is spelled -- is
    // `type(L, n) <= 0` and nothing else.
    int (*type)(lua_State* L, int idx) = nullptr;

    // `lua_tonumber`: the number at `idx`, converting a numeric *string* in
    // place, or 0 if it is neither.
    //
    // The conversion is the whole reason this is bound rather than the plugin
    // reading the value out of the TValue itself.  Lua 5.1's `lua_tonumber`
    // goes through the same `tonumber` helper the VM uses for arithmetic, so
    // `SpeakText(1, t, "0")` reads as 0 the way it does in upstream --
    // and `luaL_checknumber`, which is what upstream actually calls, is
    // this plus a raise.  The raise is `checkType` below, which the plugin
    // already has and which is the stricter of the two.
    double (*toNumber)(lua_State* L, int idx) = nullptr;

    // `lua_createtable`.  The one function here with no counterpart in class
    // O: nothing the plugin had registered before was a table, because
    // `bridge::Register` can only install a global *function*.
    //
    // This is what makes `C_VoiceChat` and `C_TTSSettings` possible.  Both are
    // tables in upstream and both are tables in the addon's eyes --
    // `C_VoiceChat.GetTtsVoices()` is a field read -- so the alternative is not
    // a different shape but no feature.
    void (*createTable)(lua_State* L, int narray, int nrec) = nullptr;

    // The setter at the end of the client's own `Register`, called with
    // `kGlobalsIndex`.
    //
    // Named for what the plugin does with it rather than for what Lua calls it.
    // The name was the one thing about it that was not witnessed when this was
    // written: the call takes `(L, index)` and pops two values, which is
    // `lua_settable`'s contract, but `lua_rawset` has the same shape and
    // differs in whether a metatable is consulted.  Everything the plugin relies
    // on is the *derivation* -- the client's own registration path ends in this
    // call with `LUA_GLOBALSINDEX` in `edx`, so calling it the same way, with
    // the same index, is the client's own sequence reproduced -- and that is
    // still all that is needed.  But the question was answered rather than left
    // open: on `build-6` this function reaches `luaH_set`, the raw store,
    // while `lua_settable` is a separate 48-byte function that reaches
    // `luaV_settable`, the metamethod walk.  It is `lua_rawset` in the sense
    // that matters, and `Resolve` re-checks that rather than trusting this
    // paragraph -- see the check under `lua_setfield`.
    //
    // What follows from it: `setField` below is a *different* function from
    // this one, which is why the slash-command registration cannot be built out
    // of `setTable`, however similar the two calls look.
    void (*setTable)(lua_State* L, int idx) = nullptr;

    // `lua_pushcclosure`, with `n` upvalues.  The plugin only ever passes zero,
    // which is what the client's own `Register` passes too.
    void (*pushCClosure)(lua_State* L, int (*fn)(lua_State*), int n) = nullptr;

    // `luaL_checktype`: is argument `narg` of type `tag`, or raise.
    //
    // This is the whole of the 32-bit original's
    // `if (!lua::isString(l, 1)) { lua::throwError(l, "Usage: %s(unitID)"); }`
    // -- a type test and a raise -- expressed as the one lauxlib function whose
    // entire job that is.  Upstream spells it in three steps only because
    // its own throwError wants the enclosing Lua function's *name* substituted
    // into the message, which it fetches from the call stack; luaL_argerror,
    // which luaL_checktype ends up in, reads the same name off the same stack
    // frame and reports `bad argument #1 to 'UnitOwner' (string expected, got
    // number)` without being told.
    //
    // Worth preferring over a bare `lua_type` test plus a hand-written message
    // for one non-cosmetic reason: checktype does *not* coerce.  Numbers are
    // acceptable to `luaL_checklstring` on its own -- Lua 5.1 converts them in
    // place -- so a port that only called checkLstring would silently accept
    // `UnitOwner(5)` where the original raises.
    void (*checkType)(lua_State* L, int narg, int tag) = nullptr;

    // `luaL_error`: raise a Lua error whose message is `message` with the
    // varargs that follow it.  It does not return -- it longjmps out of the
    // calling C function and back into the Lua that called it -- so every
    // statement written after one is dead.
    //
    // Upstream's `lua::throwError` is this function with the *caller's own
    // name* spliced into the format, which it fetches from the Lua call stack;
    // §5.1 has why class O does not need that (a single type test is
    // `luaL_checktype`, and Lua's own wording is the wording every other client
    // function uses) and why class D does.  `GetItemInfoInstant` accepts a
    // number *or* a string, which is a question `luaL_checktype` cannot ask,
    // and it raises a second time for a well-typed id the client's cache does
    // not have -- a value error, with no `luaL_check*` spelling at all.
    //
    // **`message` is a printf format**, not a literal: it reaches
    // `lua_pushvfstring` with the varargs behind it.  Every call in this plugin
    // passes a literal with no conversion in it, which is exactly what the
    // upstream ends up passing once throwError has done its substitution --
    // but a `%` typed into one of them would be read as a specifier.
    int (*luaLError)(lua_State* L, const char* message, ...) = nullptr;

    // --- the stack, and calling into it -------------------------------------
    //
    // Seven functions that between them let the plugin build a call and make it.
    // Six are additions; `toLString` above is the seventh, and was already
    // resolved.  Row 10's Lua half is why they exist -- `/interact` has to
    // register itself into a table the *client* owns and then call a value the
    // client put there -- and nothing the plugin shipped before needed to touch
    // the stack at all: `bridge::Register` installs a global by being the
    // client's own registration path, and class S's tables are built with
    // `createTable` and `setTable` alone.
    //
    // All six are in the capability tier, for the reason `createTable` is: a
    // release that recompiles one of them has not moved `index2adr`, and the
    // classes that only register functions should not go down with it.  See
    // `fieldsReady()` and `callReady()` below for what each group gates.

    // `lua_pushnil`: push a nil.  Three instructions, and one of them stores
    // the nil type tag as an immediate -- which is what makes it findable.
    void (*pushNil)(lua_State* L) = nullptr;

    // `lua_pushvalue`: push a copy of the value at `idx`.
    //
    // The copy is the whole 24 bytes of the TValue, mark included, and the
    // mark is the field the GC reads -- so this is not a function the plugin
    // could have spelled itself by reading the value and pushing it back.
    void (*pushValue)(lua_State* L, int idx) = nullptr;

    // `lua_settop`: set the top of the stack to `idx`, filling with nils when
    // the stack grows.
    //
    // Upstream spells every pop with it -- `pop(l, n)` is
    // `setTop(l, -(n)-1)` -- and the negative index is the whole of what the
    // port uses it for, which is why the two halves of its body both matter:
    // the growing loop is what makes the negative branch one instruction.
    void (*setTop)(lua_State* L, int idx) = nullptr;

    // `lua_getfield`: push `t[k]`, where `t` is the table at `idx`.
    //
    // Named `getField` after upstream's own name for it, and taking the
    // same arguments in the same order: `(L, index_of_table, key)`.
    const char* (*getField)(lua_State* L, int idx, const char* k) = nullptr;

    // `lua_setfield`: pop a value and store it as `t[k]`.
    //
    // **Not the same function as `setTable`**, even though both take `(L, index)`
    // and pop two values.  This one interns the key through `luaS_newlstr` and
    // stores through `luaV_settable`, so it consults the table's metatable;
    // `setTable` is the client's own raw store, and that is measured rather than
    // assumed -- `the analysis scripts` finds no call to this
    // function's walker anywhere in `setTable`'s body, on any of the four
    // releases.  For a table the plugin created itself the two are
    // indistinguishable, which is why `setTable` is what builds them;
    // `registerSlashCommand` writes into the client's own `SlashCmdList`, where
    // they are not.
    void (*setField)(lua_State* L, int idx, const char* k) = nullptr;

    // `lua_pcall`: call a value already on the stack, in protected mode.
    //
    // Returns 0 on success and a Lua error code otherwise, having left an error
    // value on the stack in that case -- which the caller must pop, and which
    // is why every call site in upstream checks the return before
    // touching the stack.  `errfunc` is the stack index of a message handler
    // and is 0 at every call the plugin makes.
    int (*pcall)(lua_State* L, int nargs, int nresults, int errfunc) = nullptr;

    // --- the frame registry -------------------------------------------------
    //
    // Upstream's `pushframe` is two functions deep -- its own
    // `getRefTable`, then `lua_rawgeti` -- and in the 64-bit client only the
    // second of them is still a function.  Measured on all four releases: no
    // function in the image begins with `getRefTable`'s test, and the
    // forty-six places that would call it have the whole body inlined
    // instead --
    //
    //     if (ref_count == 0) { registerObj(this, nullptr); }
    //     return lua_ref_;          // then lua_rawgeti(L, -10000, ref)
    //
    // So the plugin binds both halves *and* keeps the sequence between them
    // (see `PushFrame`).  Binding them separately would be the mistake a
    // reader of upstream's source alone would make: `rawGetI` on its own
    // reads whatever `lua_ref_` happens to hold, and for a frame the client
    // has never registered that is zero -- the first slot of the registry
    // table, which belongs to some other object entirely.

    // `lua_rawgeti`: push `t[n]`, where `t` is the table at `idx`, raw.
    //
    // The only function in this file the plugin resolves and binds *because a
    // call site reads it*, not because the plugin has a name for it: the
    // forty-six sites are what identify the registrar, and the registrar is
    // what the frames are worth having.
    void (*rawGetI)(lua_State* L, int idx, int n) = nullptr;

    // `CScriptObject::registerObj`: put the object in the registry table and
    // record the slot in `lua_ref_`, or do nothing but bump upstream
    // count when it is already there.
    //
    // `name` is the *display* name the client keeps in `CScriptObject::name_`;
    // the plugin passes null, which is what all forty-six inlined sites pass --
    // each sets `edx` to zero before the call -- and the registrar's body
    // skips its whole naming block when the argument is null.  That block is
    // reached by the client's own `Register`, which is where a named object
    // comes from, and never from reading a frame's reference.
    void (*registerObj)(void* object, const char* name) = nullptr;

    // --- rows 36-39: the four `:<plate>` methods -----------------------------
    //
    // Upstream's `entryArg` reads the frame out of the table's slot 0 with
    // `toFrameSilent`, which is `rawGetI` above plus `lua_touserdata`; the two
    // boolean functions are what the four closures set and report.  All three
    // are small lapi.c entries and each is found by its own body:
    // `lua_toboolean` and `lua_touserdata` take an index and therefore call
    // `index2adr`, while `lua_pushboolean` has no call at all and names the
    // same taint global every other push function does.
    //
    // `toUserdata` returns the payload of a full userdata (Lua 5.1's
    // `rawuvalue(o) + 1`), which is the pointer the client's own frame code
    // casts to `CScriptObject*` at every one of its sites -- so this is the
    // same value upstream's `toFrameSilent` gets, not an interpretation
    // of it.
    void* (*toUserdata)(lua_State* L, int idx) = nullptr;
    int (*toBoolean)(lua_State* L, int idx) = nullptr;
    void (*pushBoolean)(lua_State* L, int b) = nullptr;

    // True when nothing a feature needs is missing.
    bool ready() const {
        return pushNumber && pushString && checkLstring && checkType;
    }

    // True when a feature that puts a table in the globals has everything it
    // needs.  Separate from `ready()` because the two fail independently: a
    // release that moved `lua_createtable` has not moved `lua_pushstring`, and
    // class O's six functions care about the first set only.
    //
    // Note what is *not* here: `toNumber` and `type`.  Both are used by one
    // function of the voice API's fourteen, and both have a fallback that is
    // correct rather than merely present -- an unresolved `type` reads an
    // optional argument as absent and an unresolved `toNumber` reads a number
    // as zero, so a release that moved either loses defaults, not the feature.
    bool tablesReady() const {
        return ready() && createTable && setTable && pushCClosure;
    }

    // True when a feature that raises its *own* error messages has everything
    // it needs.  Separate from `ready()` because the two fail independently,
    // and narrow on purpose: exactly one function in the plugin needs
    // `luaLError`, and everything else should keep working on a release that
    // lost it.
    //
    // What a caller does when this is false is not "raise some other way" --
    // there is no other way to say `Invalid itemID` -- but to decline to
    // register the function whose contract is that raise.  See item.cpp.
    bool raiseReady() const { return ready() && luaLError != nullptr; }

    // True when a feature can reach into a table the client owns: read a field
    // by name, write one, and move values onto the stack to be written.
    //
    // The set is wider than the name because the functions are not separable in
    // practice: `checkSlashCommandExists` reads `SlashCmdList` through
    // `getField` and round-trips a value with `pushValue`/`setTop`, and the
    // upstream's `registerSlashCommand` does all of that plus `setField` in
    // one function.  Gating on `getField` alone would register a slash command
    // whose second half throws.
    //
    // `toLString` is in the list although it cannot be missing here: it is part
    // of the chain that identifies `luaL_checklstring`, so a failed resolution
    // of it has already stopped `Resolve` with an error and nothing is resolved
    // at all.  It is named anyway because the two functions this gates read
    // their argument with it, and a reader comparing the list against them
    // should find it.
    //
    // `type` was added with those two and is the one member here that is not a
    // stack operation at all.  It is load-bearing for the same two functions:
    // Lua 5.1 has no `lua_istable` or `lua_isnil`, so `SlashCmdList` being a
    // table and a field being absent are both `lua_type` comparisons, and a
    // release that moved `lua_type` would make `registerSlashCommand` write
    // into whatever the tag happened to equal.  It is *not* in `ready()`: class
    // O's six functions, the voice API's fourteen and the window pair never ask
    // for a type, and coupling them to a fifth entry point would take them down
    // for a reason that has nothing to do with them.
    bool fieldsReady() const {
        return ready() && toLString && pushNil && pushValue && setTop &&
               getField && setField && type;
    }

    // True when a feature can also *call* a value it finds there, which is the
    // other half of what `/interact` is: the client's own slash-command parser,
    // invoked with one argument and asked whether it consumed it.
    //
    // Separate from `fieldsReady()` because the failure is separate and the
    // right answer is different: a release that lost `lua_pcall` while keeping
    // `setField` could still register the command, and the command would then
    // silently do nothing when typed.  Declining to register it is the smaller
    // lie, and it is the same choice class W makes one rung down.
    //
    // `pushCClosure` is here for the same reason and is a different *kind* of
    // entry from the rest of the list: it is not scanned, it is *derived* --
    // bridge.cpp reads it out of the client's own `Register`, so a release whose
    // `Register` body did not have the shape the derivation expects loses this
    // one and `/interact` with it.  `tablesReady()` names the same entry for
    // class S's tables, which is the other thing in the plugin that cannot be
    // built out of a scanned function alone.
    bool callReady() const {
        return fieldsReady() && pcall != nullptr && pushCClosure != nullptr;
    }

    // True when a feature can push the Lua value a frame is known to Lua by --
    // which is every `:<plate>` method of step 6c and every frame the
    // `C_NamePlate` getters hand back.  An addon never receives the frame
    // itself; it receives the value at the registry slot `pushframe` reads,
    // and a port that returned a table of its own invention would be a
    // different client.
    //
    // Separate from `ready()` because the failure is separate, and narrow on
    // purpose: the two entries here are the whole of what `PushFrame` touches,
    // and a release that recompiled the registry has not moved `index2adr`.
    //
    // `createTable` is deliberately *not* in the list although the registrar
    // calls it.  That call is evidence for the registrar's identity -- see the
    // check in lua_api.cpp -- and evidence is not a dependency: `PushFrame`
    // itself never creates a table.
    bool framesReady() const {
        return ready() && rawGetI != nullptr && registerObj != nullptr;
    }

    // True when the plugin can install and run the four `:<plate>` methods.
    //
    // Wider than `framesReady()` because installation writes a field into the
    // frame's table and pushes four closures, and wider than `fieldsReady()`
    // because the closures themselves read and write booleans and unwrap the
    // frame from slot 0 with `lua_touserdata`.  Kept separate so that a release
    // which moved one of the three small entries loses the four methods --
    // which are addon surface -- rather than the `C_NamePlate` getters, which
    // are not.
    bool methodsReady() const {
        return framesReady() && fieldsReady() && pushCClosure != nullptr &&
               toUserdata != nullptr && toBoolean != nullptr &&
               pushBoolean != nullptr;
    }
};

// The resolved API.  Entries are null until Resolve() succeeds, and stay null
// if it does not -- so this is safe to call at any point, including from a
// feature that was installed before resolution was attempted.
const Api& Get();

// Find every entry, cross-checking each against the ones it is known to call.
//
// `from_register` is what the bridge derived from the client's own `Register`
// by reading its body -- see `FromRegister`.  Its `push_string` is compared
// against the independently scanned `lua_pushstring`: two routes to the same
// function that disagree mean one of them is misreading the image, and the
// disagreement is reported even though the derivation is preferred.  Its other
// two members have no pattern to compare against and are taken as given, which
// is why they are recorded as *derived* and not as scanned: the evidence for
// them is the client's own behaviour and there is nothing to double-check it
// with, and saying so is worth more than a check that would prove nothing.
//
// Returns false with a reason in `error` if any *required* entry is missing or
// fails its cross-check.  Partial success is not reported as success.
bool Resolve(const FromRegister& from_register, std::string& error);

// --- the frame registry, without an image -------------------------------------
//
// `Resolve` is the running module and then this.  The split is
// `bindings_api.h`'s and `nameplate_api.h`'s, for their reason: every claim
// here is a claim about *bytes* -- a `call` that lands where an independently
// resolved function is, one rip-relative load that names the mark, forty-six
// sites agreeing about one registrar and one field -- and a test that can only
// run against a real Waystone.exe can only be run by someone who has one.
//
// What is *not* here is the pattern: it stays in lua_api.cpp, where
// the analysis scripts reads it out, and the address it resolved to arrives
// as an input.  A check that carried its own copy of a signature would be a
// second place for the two to disagree, which is the thing this whole file is
// arranged to prevent.
//
// The scan is not a search for `getRefTable`.  There is no such function in
// the 64-bit image -- measured, not assumed: no function entry in any of the
// four releases begins with the `cmp dword ptr [rcx+8], 0` the 32-bit one
// opens with.  What there is instead is the inlined sequence, forty-six times,
// and the function it calls in the middle: `registerObj`.  So the scan starts
// at the one thing that is still findable by pattern -- `lua_rawgeti` -- and
// walks *backwards* from each of its callers through four instructions that
// are the same at every site:
//
//     mov  r8d, [obj+0x0C]        ; frame->lua_ref_
//     mov  edx, 0xFFFFD8F0        ; -10000, the registry index
//     mov  rcx, L
//     call lua_rawgeti
//
// with, before them, `xor edx, edx` / `mov rcx, obj` / `call registerObj`
// guarded by a test of `[obj+0x08]` -- `frame->ref_count`.
//
// Two things about that rule are worth stating, because both were measured and
// both are the kind of thing a reader would otherwise assume:
//
//   * The guard's *encoding* varies and its displacement does not.  On the four
//     releases the forty-six sites use five forms -- thirty `cmp dword ptr
//     [rbx+8], 0`, ten `[rax+8]`, four `[rdi+8]`, one `cmp dword ptr [rsi+8],
//     r14d` and one `cmp dword ptr [rbp+8], ebx` -- and the register is the
//     compiler's choice while the `8` is the layout.  So the check accepts both
//     encodings and holds the sites to the *displacement*.
//   * The site is a site, not a function.  Three of the forty-six share their
//     function with another site -- 46 sites in 43 functions -- and one of them
//     *is* a loop: the site at 0x9B1BA on the three later releases advances a
//     linked list and the branch after its `call lua_rawgeti` lands six bytes
//     into its own bytes, so the four instructions are re-run for each element.
//     Nothing here may be phrased as "a function whose body is the idiom", and
//     the census is of 46 sites rather than of 43 functions.
//
// Unanimity is the claim.  Forty-six sites that name one registrar and one
// upstream offset is a fact about the image; forty-five and a straggler is a
// fact about the scan, and the difference is exactly what the plugin must not
// paper over -- see `CheckIn` for what it does with a site that passes the
// walk and then fails the guard.

struct Body {
    const uint8_t* begin = nullptr;
    const uint8_t* end = nullptr;
};

using BodyLookup = bool (*)(const uint8_t* at, Body& out);

struct Code {
    const uint8_t* text = nullptr;  // the host module's `.text`
    size_t size = 0;

    // Resolved before this is called, each by its own route: `rawGetI` by its
    // signature, `index2Adr` by its own, `mark` out of `lua_pushnumber`'s
    // body.  Absolute addresses in the image `text` belongs to -- a `call
    // rel32` and a rip-relative load both resolve against the instruction's
    // own address, so nothing here needs the module's base.
    const uint8_t* rawGetI = nullptr;
    const uint8_t* index2Adr = nullptr;
    const uint8_t* mark = nullptr;

    // `lua_createtable`, or null.  Null is not a failure: the agreement it
    // takes part in -- the registrar must call it -- is skipped and the rest
    // of the check stands, the distinction luaL_error's second route makes.
    const uint8_t* createTable = nullptr;
};

// What the scan found.  Only meaningful when `CheckIn` answered true.
struct Frames {
    // `CScriptObject::registerObj` -- the one function every frame site calls,
    // found by the sites rather than by a signature of its own.
    const uint8_t* registrar = nullptr;

    // `lua_ref_` and `ref_count`, as the sites and the registrar agree about
    // them.  Reported rather than assumed equal to the constants above: the
    // check's whole job is to find out whether they still are.
    size_t refOffset = 0;
    size_t refCountOffset = 0;

    // How many sites agreed.  Forty-six on all four releases, and reported so
    // that a release where it is three is visible in the log rather than
    // looking like the same answer.
    size_t sites = 0;

    // How many times the registrar's own body tests upstream count, and
    // whether it calls `lua_createtable`.  The first is 1 at +0x14 and the
    // second is true on all four releases; both are evidence about *which*
    // function the sites named, which is the one thing a scan like this could
    // get wrong without any single step looking wrong.
    size_t registrarTests = 0;
    bool registrarCreatesTable = false;
};

// Derive `out` from `code`, or answer false and say why.
//
// Nothing is left half-filled on failure.  `body` is asked about the registrar
// -- a function the image must have an extent for, since it calls four others
// -- and every address compared here was resolved somewhere else first.
bool CheckIn(const Code& code, BodyLookup body, Frames& out, std::string& error);

// --- the client's own slash commands -----------------------------------------
//
// `/interact` is not a Lua function the plugin registers.  It is an entry in
// `SlashCmdList` -- a table the *client's* Lua owns -- together with the string
// `SLASH_INTERACTCMD1` that tells the client's chat parser which typed words
// route to that entry.  Both are what `framescript`'s addon layer looks at, so
// both are where upstream puts them:
//
//     inline bool checkSlashCommandExists(const char* cmd_key) {
//         LuaState* l = getLuaState();
//         if (!l || !cmd_key) { return false; }
//         getGlobal(l, "SlashCmdList");
//         if (isTable(l, -1)) {
//             getField(l, -1, cmd_key);
//             if (!isNil(l, -1)) { pop(l, 2); return true; }
//             pop(l, 1);
//         }
//         pop(l, 1);
//         std::string global_var = "SLASH_" + std::string(cmd_key) + "1";
//         getGlobal(l, global_var.c_str());
//         bool exists = !isNil(l, -1);
//         pop(l, 1);
//         return exists;
//     }
//
//     inline void registerSlashCommand(const char* cmd_key, const char* slash_str, LuaCFunction func) {
//         LuaState* l = getLuaState();
//         if (!l || !cmd_key || !slash_str) { return; }
//         if (checkSlashCommandExists(cmd_key)) { return; }
//         pushCFunction(l, func);
//         getGlobal(l, "SlashCmdList");
//         if (isTable(l, -1)) {
//             pushValue(l, -2);
//             setField(l, -2, cmd_key);
//         }
//         pop(l, 2);
//         std::string global_var = "SLASH_" + std::string(cmd_key) + "1";
//         pushString(l, slash_str);
//         setGlobal(l, global_var.c_str());
//     }
//
// They are here, in `luaapi`, and `inline`, because that is what they are in the
// upstream (`include/Lib/Lua.h`, beside its own `getGlobal`/`pop`/`isTable`)
// and because being inline is what puts the *real* implementation in the host
// test: `features/interact.cpp` instantiates them, and the host tests
// links that translation unit against a `luaapi::Get()` and a `bridge::State()`
// of its own -- so the stack arithmetic below is exercised rather than stubbed.
// A `.cpp` would have to be faked by every host that links the feature, and the
// pops are exactly the part worth not faking.
//
// The four spellings upstream gets from its own header, translated:
//
//   * `getGlobal(l, s)` / `setGlobal(l, s)` are `getField`/`setField` with
//     `kGlobalsIndex`, which is why the two functions use the field calls
//     directly and the index appears at each of the four sites;
//   * `pop(l, n)` is `setTop(l, -(n) - 1)`, so the `-2` below pops one value
//     and the `-3` pops two;
//   * `isTable`/`isNil` are `type(...) == kTTable`/`kTNil`, Lua 5.1 having no
//     predicate of its own;
//   * `pushCFunction(l, f)` is `pushCClosure(l, f, 0)`, as it is in
//     bridge.cpp and in the client's own `Register`.
//
// A third, `SetGlobalString`, is upstream's `lua::pushString` followed by
// `lua::setGlobal` -- the pair `CGUIBindings::registerBinding` uses twice, for
// `BINDING_HEADER_*` and `BINDING_NAME_*`.  It is not one of upstream's own
// functions: upstream writes those two calls out at both sites, and the
// port keeps them together because the pair has one stack obligation between
// them (the push is what the store pops) and because the second site is where a
// reader would otherwise have to check that the obligation was met again.
//
// A fourth, `PushFrame`, is upstream's `pushframe` with its inlined half
// written out -- see `Api::rawGetI` for why that half has to be here and could
// not be bound.  It gates on `framesReady()`.
//
// All four self-gate on their tier and on `bridge::State()`,
// and none of them *reports* anything: the caller is expected to have made the
// same checks and to be the one that logs, because the caller is where the
// reason is known (features/interact.cpp does exactly that).  What these guards
// are for is the case that never reaches a log line -- a null function pointer,
// called because a reader assumed the caller had gated.  Upstream's are the
// same two guards in the same two places.

// Is `cmd_key` already spoken for -- as an entry in `SlashCmdList`, or as the
// `SLASH_<key>1` alias?
//
// Both questions, and not one of them: an addon that set `SLASH_FOO1` without
// the table entry has still taken the *word*, and one that set the table entry
// without the alias has taken the function.  Upstream asks both and the
// port does not tidy it, because the tidy version writes over one of the two.
inline bool CheckSlashCommandExists(const char* cmd_key) {
    lua_State* const l = bridge::State();
    const Api& api = Get();
    if (l == nullptr || cmd_key == nullptr || !api.fieldsReady()) {
        return false;
    }

    api.getField(l, kGlobalsIndex, "SlashCmdList");
    if (api.type(l, -1) == kTTable) {
        api.getField(l, -1, cmd_key);
        if (api.type(l, -1) != kTNil) {
            api.setTop(l, -3);  // pop(l, 2): the field and the table
            return true;
        }
        api.setTop(l, -2);      // pop(l, 1): the nil field, leaving the table
    }
    api.setTop(l, -2);          // pop(l, 1): the table, or whatever stood in it

    const std::string global_var = std::string("SLASH_") + cmd_key + "1";
    api.getField(l, kGlobalsIndex, global_var.c_str());
    const bool exists = api.type(l, -1) != kTNil;
    api.setTop(l, -2);          // pop(l, 1)
    return exists;
}

// Put `func` in `SlashCmdList[cmd_key]` and `slash_str` in `SLASH_<key>1`,
// unless either is already taken.
//
// The `isTable` test around the table write is upstream's and it is not
// defensive: `SlashCmdList` is created by the client's own addon layer, which
// runs long after this plugin's feature groups are installed, so a call from the
// registration context would find nothing there.  That is why `/interact` is
// registered on entering the world rather than at install -- see
// features/interact.cpp -- and the test is what keeps the *other* case honest,
// which is a client whose UI never created the table at all: the alias global
// is still written, and nothing writes a field into a non-table.
inline void RegisterSlashCommand(const char* cmd_key, const char* slash_str,
                                 lua_CFunction func) {
    lua_State* const l = bridge::State();
    const Api& api = Get();
    if (l == nullptr || cmd_key == nullptr || slash_str == nullptr ||
        func == nullptr || !api.callReady()) {
        return;
    }

    if (CheckSlashCommandExists(cmd_key)) {
        return;
    }

    api.pushCClosure(l, func, 0);
    api.getField(l, kGlobalsIndex, "SlashCmdList");
    if (api.type(l, -1) == kTTable) {
        api.pushValue(l, -2);
        // `-2` and not `-1`: `setField` pops the value it stores, so the table
        // is the slot below it.  Upstream's index and the plugin's agree
        // because the value pushed above is the one being stored.
        api.setField(l, -2, cmd_key);
    }
    api.setTop(l, -3);  // pop(l, 2): the closure and the table

    const std::string global_var = std::string("SLASH_") + cmd_key + "1";
    api.pushString(l, slash_str);
    api.setField(l, kGlobalsIndex, global_var.c_str());
}

// Put `value` in the global `key`.
//
// Upstream's two lines, which `CGUIBindings::registerBinding` writes out
// twice -- once for `BINDING_HEADER_<HEADER>` and once for
// `BINDING_NAME_<NAME>`.  Those two globals are the whole of what the key
// bindings UI reads to label a binding: the window shows the header's text as a
// section title and the binding's as a row, and a binding registered without
// them appears in the list under its own raw name.
//
// `setField` on `kGlobalsIndex` rather than a `setGlobal` of its own, because
// that is what upstream's `setGlobal` is -- see the note above, and the
// four sites in the two functions above that already write the index out.
//
// Gates on `fieldsReady()` and not on `callReady()`, and the difference is
// load-bearing here rather than pedantic: nothing in this function *calls* a
// value, so a release that lost `lua_pcall` has lost nothing this needs.  The
// other gate upstream has is on the state itself, and it is the caller's
// to ask -- `registerBinding` asks it first, at the top, because everything
// after it needs the state too.
inline void SetGlobalString(const char* key, const char* value) {
    lua_State* const l = bridge::State();
    const Api& api = Get();
    if (l == nullptr || key == nullptr || value == nullptr ||
        !api.fieldsReady()) {
        return;
    }

    api.pushString(l, value);
    api.setField(l, kGlobalsIndex, key);
}

// Put the number `value` in the global `key`.
//
// Upstream writes exactly this shape once: `luaOpenAwesomeWotlk` is
// `lua::pushNumber(l, 38); lua::setGlobal(l, "AwesomeWotlk");`, and the reader
// is `AwesomeCVar/Constants.lua`, whose `GetVersionStatus` compares
// `tonumber(_G.AwesomeWotlk)` against its own `ACVar.MOD_VERSION`.  A missing
// global is that function's "missing" status -- a red line in the addon's
// About tab that says the mod is not loaded, which would be wrong about a mod
// that is.
//
// Gates on the two entries the write actually uses, and on nothing else.  That
// is narrower than `SetGlobalString`'s `fieldsReady()`, deliberately:
// `fieldsReady()` also requires the `nil`/`value`/`settop`/`getfield`/`type`
// half of the stack API, none of which a `pushNumber` and a `setField` touch.
// The version handshake is the first thing the addon reads after it loads, and
// a release that lost, say, `lua_getfield` has lost nothing this needs.
//
// Like the other helpers it reports nothing: the caller made the same checks
// and is the one that logs.
inline void SetGlobalNumber(const char* key, double value) {
    lua_State* const l = bridge::State();
    const Api& api = Get();
    if (l == nullptr || key == nullptr || api.pushNumber == nullptr ||
        api.setField == nullptr) {
        return;
    }

    api.pushNumber(l, value);
    api.setField(l, kGlobalsIndex, key);
}

// Push the Lua value `frame` is known to Lua by -- the whole of what an addon
// ever sees of a frame.
//
// Upstream is one line, because in 32-bit `getRefTable` is a function:
//
//     inline void pushframe(LuaState* l, CSimpleFrame* frame) {
//         rawGetI(l, kRegistryindex, frame->getRefTable());
//     }
//
// and the plugin is five, because in the 64-bit client it is not.  `getRefTable`
// is inlined at all forty-six sites -- the check in lua_api.cpp finds them by
// the rawgeti call at the end of each -- and the sequence they share is
//
//     if (ref_count == 0) { registerObj(this, nullptr); }
//     return lua_ref_;
//
// which is what is written out below.  Two details are the client's and are
// not tidied:
//
//   * The field is read *after* the call, not before.  `registerObj` is what
//     writes `lua_ref_`, so a port that read it first would push upstream
//     of a frame that has never been registered -- which for a fresh frame is
//     zero, and slot zero of the registry is not this frame.  The order is
//     visible in the client's own code at every site: the load of `[obj+0x0C]`
//     sits after the `call registerObj`, inside the same basic block as the
//     fall-through from the guard.
//   * `ref_count == 0` is the client's test, not a null check of the plugin's
//     own.  A frame whose count is non-zero has a slot already, and calling
//     the registrar again would be a second registration of the same object.
//
// `void*` rather than upstream's `CSimpleFrame*` because the type is the
// client's and lives in the client layer, which this one does not include --
// exactly as `bridge::State` hands out a `lua_State*` this header forward
// declares rather than defines.
inline void PushFrame(lua_State* L, void* frame) {
    const Api& api = Get();
    if (L == nullptr || frame == nullptr || !api.framesReady()) {
        return;
    }

    const uint8_t* const object = static_cast<const uint8_t*>(frame);
    uint32_t refCount = 0;
    memcpy(&refCount, object + kRefCountOffset, sizeof(refCount));
    if (refCount == 0) {
        api.registerObj(frame, nullptr);
    }

    uint32_t ref = 0;
    memcpy(&ref, object + kLuaRefOffset, sizeof(ref));
    api.rawGetI(L, kRegistryIndex, static_cast<int>(ref));
}

}  // namespace luaapi
