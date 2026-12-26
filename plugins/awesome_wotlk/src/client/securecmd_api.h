// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// The client's own secure-command parser, bound by a pattern and four
// agreements.  the design notes is the measurement.
//
// Row 10's `/interact` is "run the client's secure-command parser on whatever
// the player typed, and interact with what it says".  Upstream has that
// parser as one address and a hook handle:
//
//     AW_HOOK_HANDLE(secureCmdOptionsParse, 0x00564AE0,
//                         the 32-bit hook layer::Conv::eCdecl, int, LuaState*);
//
// and never names it anywhere else -- it is called by address, as a C function
// taking a `LuaState*`.  On x64 the plugin cannot call an address, and a pattern
// is not a binding until something the pattern does not control agrees with it
// (§15), so what this file is depends on a fact the 32-bit upstream never
// needed: **the client registers the same function with itself.**
//
// `SecureCmdOptionParse` is a Lua C function the client installs into its own
// globals, and a C function the client installs has a name string in the image
// and a registration site.  On every release this plugin tracks that site is
// a `luaL_reg`-shaped table in `.data` -- pairs of {name pointer, function
// pointer} -- whose third entry is this function, right after `IsModifiedClick`
// and `GetClickFrame`.  `the analysis scripts` walks the three routes to
// that address (the name string, the absolute pointers to it, the RIP-relative
// references to it) and is the derivation record; the cleanest of the three is
// the one the binding uses, because it is a statement the *client* makes about
// its own code rather than an inference from either one's bytes.
//
// So there are four things that have to agree, and no single mistake satisfies
// all of them:
//
//   * **The registration table.**  Exactly one `SecureCmdOptionParse\0` in the
//     image's data, exactly one 8-byte-aligned pointer to it, and the qword
//     after that pointer is the function the pattern found.  This is the
//     strongest agreement here and the only one that is about data: it is the
//     client's own claim about what its address means, and it shares nothing
//     with the pattern -- a pattern that drifted onto a neighbouring function
//     would have to be named `SecureCmdOptionParse` in the client's own table
//     to survive it.
//
//   * **The usage string.**  The function's own body, on the path where the
//     argument is missing, loads a string and hands it to `luaL_error`.  That
//     string begins `Usage: SecureCmdOptionParse`, which is two facts in one
//     comparison -- that this function raises a usage error at all, and that
//     the name it raises it under is this one.  It is read, not assumed: the
//     displacement is followed and the text there is compared.
//
//   * **`lua_tolstring`.**  The first call in the body is that function, with
//     the argument index 1 and a null length pointer -- `lua_tolstring(L, 1,
//     NULL)`, which is the client's own spelling of upstream's
//     `lua::isNoneOrNil`-then-`lua::toString` pair.  It is *not*
//     `luaL_checklstring`, and the difference is the point: `lua_tolstring`
//     returns null for a value that is not a string and raises nothing, which
//     is why the body tests its result and raises the usage error itself,
//     while `luaL_checklstring` is the wrapper that raises *for* you and
//     therefore never returns null at all.  A `test rax, rax` immediately
//     after a call that cannot return null is dead code, and the four releases
//     this plugin tracks do not contain any -- so the byte that told the two
//     apart was inside the pattern the whole time, four bytes after the call
//     site this check reads.
//     The address it is held to is the one `the analysis scripts` resolved by
//     an entirely different mechanism (`index2adr` cross-check chain), so the
//     two routes into this claim do not share a byte.
//
//   * **`luaL_error`.**  The second call is that one, on the missing-argument
//     path.  Same kind of agreement, same source, and it is the *pair* that
//     makes the shape unmistakable: the idiom for "this argument is required
//     and I will say so myself" is precisely read-it-with-`lua_tolstring`,
//     test the result, and raise through `luaL_error` -- and a function
//     matching this pattern that called two *other* functions would not be
//     that idiom.
//
// The last two are made only when the plugin has the addresses, which is the one
// place this file is deliberately weaker than it could be.  `luaapi::Resolve`
// may fail to identify `luaL_error` on a release -- it is in the capability
// tier, and the route to it goes through two other functions -- and the honest
// answer there is that *this* check cannot be made, not that this binding is
// wrong: the registration table and the usage string are still two independent
// agreements and neither depends on the Lua layer at all.  A caller passes what
// it has; a null entry is reported and skipped, and never silently treated as a
// pass.  (Passing nothing at all is not a configuration the plugin ships: `/interact`
// gates on `luaapi::Api::callReady()` for its own reasons, and that tier
// contains `lua_tolstring`, which the field below has to be.)
//
// What is deliberately not here: the parser the body calls further down --
// `0x4df400` on build-6, the function that actually reads the option syntax.
// The plugin never calls it and never needs to: `SecureCmdOptionParse` is the
// client's own entry point, it is what upstream calls, and binding the
// thing below it would be a binding nothing checks.
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

namespace securecmdapi {

// The name the client registers the function under, and the name the pattern's
// usage string has to agree with.  One constant rather than two literals,
// because the whole point of the pair of checks is that they are about the same
// name -- a table check against one spelling and a usage check against another
// would be two claims that agree only by accident.
constexpr const char* kRegistrationName = "SecureCmdOptionParse";

// The prefix the usage string must carry.
//
// The full string on all four releases is
// `Usage: SecureCmdOptionParse("options")`, and the parenthesised part is
// *prose* -- a release that reworded it would still be this function, and this
// comparison would refuse a client that was right.  What is not prose is the
// name, and that is where the prefix stops.
constexpr const char* kUsagePrefix = "Usage: SecureCmdOptionParse";

// How much of the usage string is read.  `image::Text` needs a bound because a
// displacement read out of an instruction is not evidence that a string is
// there; 64 bytes is longer than the measured string (37) and shorter than
// anything worth calling a scan.
constexpr size_t kUsageCap = 64;

// What a successful resolution leaves behind.
struct Targets {
    // `secureCmdOptionsParse` -- the function entry, which for a pattern that
    // starts on the prologue is where the match is.
    //
    // Cast to `lua_CFunction` by its one caller, because on this client it *is*
    // one: the client registered it with itself as a Lua C function taking a
    // `lua_State*` and returning the number of values it pushed, and that is
    // the signature upstream calls it through too.  Nothing here calls it
    // -- the plugin pushes it onto the stack and lets Lua call it -- so this is
    // an address to hand over rather than a function to invoke.
    uint8_t* optionParse = nullptr;
};

// The two addresses in the client's Lua this binding is checked against.
//
// Passed in rather than read here, and that is a layering decision rather than
// a convenience: `lua_bridge/lua_api.h` includes this layer (`client/image.h`),
// so a `client/` module that included it back would be a cycle, and one whose
// checks silently changed with the Lua layer's tiering would be a check that
// does not say what it is about.
// The first field is `luaapi::Api::toLString` and not `checkLstring`, and that
// is not a preference: the client's function calls `lua_tolstring`, and a
// binding that insisted on its wrapper would refuse on every release this plugin
// has -- which is what the verifier caught, and what the dead `test rax, rax`
// after the call had been saying all along.
struct LuaCalls {
    const void* toLString = nullptr;  // `luaapi::Api::toLString`
    const void* luaLError = nullptr;  // `luaapi::Api::luaLError`
};

// Scan the host's `.text` and its data sections, run every check, and fill
// `g_targets`.
//
// Answers false and fills `error` with the reason, having bound nothing.  A
// partial result is not left behind: `Ready()` stays false.
bool Resolve(const LuaCalls& calls, std::string& error);

// True when every check above passed.
bool Ready();

// What `Resolve` found.  Only meaningful once `Ready()`.
const Targets& Get();

// --- the check, without an image --------------------------------------------
//
// `Resolve` is a call to `pattern::CodeSection`, a call to `image::FunctionExtent`
// and then this.  The split is `interact_api.h`'s, for its reason: every claim
// in this file is a claim about *bytes*, and a test that can only run against a
// real Waystone.exe can only be run by someone who has one.
//
// Two of the four agreements do not survive the split, and both for the same
// reason -- they are not about `.text`:
//
//   * the registration table is in the image's *data*, and `CheckIn` is handed
//     a `.text` and nothing else;
//   * the usage string is read through `image::Text`, which asks the loader
//     where the image is, and a synthetic buffer is not in it.
//
// So `CheckIn` makes the part of each that a buffer can answer -- the `lea` has
// to name an address *outside* the buffer, which is the whole of what "this
// displacement does not stay in .text" means -- and `Resolve` makes the rest
// against the live image.  That is the same division §17.2 drew for the
// interact distance's `.rdata` addend, and it is stated here rather than left
// for a reader to notice, because a check that quietly does less in the host
// than in the client is a check whose test proves less than it looks like.

struct Body {
    const uint8_t* begin = nullptr;
    const uint8_t* end = nullptr;
};

// The function containing `at`, or false when the caller cannot say.
using BodyLookup = bool (*)(const uint8_t* at, Body& out);

// Scan `text` as a `.text`, run every check a buffer can answer, and fill `out`.
//
// `body` is asked about the pattern's match, and its answer is required to
// begin exactly where the pattern put the function and to be the bound the
// `ret` test below is made against.
bool CheckIn(uint8_t* text, size_t size, BodyLookup body, const LuaCalls& calls,
             Targets& out, std::string& error);

}  // namespace securecmdapi
