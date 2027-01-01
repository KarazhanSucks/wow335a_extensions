// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// The Lua bridge: how this plugin gives Waystone a function its addon-facing
// API does not have.
//
// Waystone registers its whole global API as arrays of {name, lua_CFunction}
// walked by loops that call one shared helper -- `Register` in this file --
// once per entry.  It has 72 call sites, so it is the client's own universal
// path for installing a global function, and calling it is all this plugin
// needs to do.  No table patching, no Lua-state juggling.
//
// Three things make that less trivial than it sounds.
//
// The first is that `Register` dereferences a global `lua_State*` which is
// null until startup creates the state, and Lua 5.1 is not thread-safe.  A
// background thread waiting for the pointer and then registering would race
// the main thread's own registration on the same Lua stack.  So instead of
// waiting, the bridge detours `Register` and does its work from inside the
// client's own registration sequence: main thread, valid state, stack
// consistent.  See hook.S for why that detour needs no trampoline.
//
// The second is the addresses.  `Register` moves between releases and the
// whole image relocates on every launch, so both it and the state global are
// resolved by signature against the running module -- the rule the x64 loader
// established.  The signature is deliberately the shortest thing that still
// matches exactly once (verified across every release that ships a client),
// and the extra offsets this file reads inside `Register` are checked
// against their expected opcodes at install time rather than trusted.  A
// release that reshapes the function is reported and skipped, never
// misread.
//
// The third is that the client does not have *a* Lua state, it has a sequence
// of them, so registering is not the one-time act the first two sections make
// it look like.  `FrameScript_Destroy` is `lua_close(s_context)`,
// `FrameScript_Initialize` is a fresh `lua_newstate`, and
// `CGGameUI::InitializeFrameXML` calls the pair followed by the client's whole
// registration burst -- on entering the world, and again on every `/reload`
// (`CGGameUI::Idle` -> `Shutdown()` -> `InitializeFrameXML`):
//
//     FrameScript_Destroy();
//     FrameScript_Initialize(g_scriptProfileCVar->m_intValue);
//     LoadScriptFunctions();                        // 64 registrars
//     FrameScript_CreateEvents(g_scriptEvents, NUM_SCRIPT_EVENTS);
//     ...
//     LoadAddOns(...);                              // the addons, last
//
// There is a third path, and it is not a burst at all: `CGGameUI::ShutdownGame`
// ends with `FrameScript_Flush()` (FrameScript.cpp:1503 -- the same destroy and
// create, with nothing after it) on the way out of the world, from
// `ClientDestroyGame` at Client.cpp:1599.  Nothing in the *game* registers after
// that one; the addons are already gone, and the next burst anywhere is the glue
// screens', which flush once more and then register their own
// (`SystemRegisterFunctions` and its neighbours in a row, CGlueMgr.cpp:707).
// That is still enough, because the surface is compared against the state it was
// last *claimed into* rather than against the state that existed when the plugin
// loaded: whatever burst comes next rewrites it into whatever state is live by
// then, and the window in between has no addon Lua left in it to call the plugin.
//
// Everything this plugin installs is therefore gone by the time an addon could
// call it.  The burst that follows is not neutral either: the twelfth of those
// 64 registrars is `ChatRegisterScriptFunctions`, whose own table contains
// `UnitIsSilenced` -- the same name class S registers -- so the client's write
// lands after the plugin's and wins.
//
// Upstream answers this by registering from a binding at the *tail* of
// `LoadScriptFunctions` (`openFrameXML_site`, Extensions.cpp), which is after
// the client's last registrar and before the addons load.  This plugin occupies
// that position already: its `fillEvents` detour is reached from the client's
// very next call.  What is left is the mechanism, and it is `ClaimSurface`
// below -- write down every global the plugin owns, and write them all again
// every time the client's registration ends.  Nothing else about the design
// changes: `Register` is still the client's own path, and the state is still
// read from `Register`'s body rather than assumed.

#include "lua_bridge/bridge.h"

#include "awesome_wotlk_version.h"

#include "client/aspect_api.h"
#include "client/bindings_api.h"
#include "client/camera_api.h"
#include "client/capture_api.h"
#include "client/capture_hooks_api.h"
#include "client/client_api.h"
#include "client/combat_api.h"
#include "client/db_api.h"
#include "client/device_api.h"
#include "client/distance_api.h"
#include "client/focus_api.h"
#include "client/font_string_api.h"
#include "client/frame_api.h"
#include "client/frame_type_api.h"
#include "client/freetype_api.h"
#include "client/interact_api.h"
#include "client/item_api.h"
#include "client/item_cache.h"
#include "client/mouse_api.h"
#include "client/nameplate_api.h"
#include "client/rank_api.h"
#include "client/reaction_api.h"
#include "client/securecmd_api.h"
#include "client/script_api.h"
#include "client/token_api.h"
#include "client/token_ids_api.h"
#include "client/validate_api.h"
#include "client/visible_api.h"
#include "client/world_api.h"
#include "detour.h"
#include "extensions/framescript.h"
#include "extensions/install.h"
#include "extensions/registries.h"
#include "features/capture_hooks.h"
#include "features/features.h"
#include "log.h"
#include "log_paths.h"
#include "lua_bridge/lua_api.h"
#include "msdf/atlas_probe.h"
#include "msdf/freetype_hooks.h"
#include "msdf/generator_probe.h"
#include "msdf/shader_probe.h"
#include "msdf/skia_probe.h"
#include "pattern.h"
#include "plugin_names.h"

#include <windows.h>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>

extern "C" {
// Defined in hook.S, entered by the patched prologue of Register.
void bridge_register_stub(void);
// Where the stub resumes once it is done: Register + 5.
void* bridge_resume = nullptr;
}

namespace {

// `Register` as the client declares it.
typedef void (*RegisterFn)(const char* name, lua_CFunction func);

// The prologue of Register, and enough of the body to confirm the shape.
//
//   48 89 5C 24 08        mov  [rsp+8], rbx      <- displaced by the detour
//   57                    push rdi
//   48 83 EC 20           sub  rsp, 0x20
//   48 8B 3D ?? ?? ?? ??  mov  rdi, [rip+disp]   <- the lua_State* global
//   48 8B D9              mov  rbx, rcx
//   48 8B CF              mov  rcx, rdi
//   45 33 C0              xor  r8d, r8d
//   E8 ?? ?? ?? ??        call lua_pushcclosure
//
// Waystone's Register then calls lua_pushstring before installing the global:
//
//   48 8B D3              mov  rdx, rbx
//   48 8B CF              mov  rcx, rdi
//   E8 ?? ?? ?? ??        call lua_pushstring
//
// Every WowClient64 build instead tail-jumps straight to the globals setter:
//
//   4C 8B C3              mov  r8, rbx
//   BA EE D8 FF FF        mov  edx, LUA_GLOBALSINDEX
//   48 8B CF              mov  rcx, rdi
//   48 8B 5C 24 30        mov  rbx, [rsp+0x30]
//   48 83 C4 20           add  rsp, 0x20
//   5F                    pop  rdi
//   E9 ?? ?? ?? ??        jmp  lua_setfield
//
// Only the first eleven bytes are load-bearing for *finding* the function;
// the rest is verified separately at install time.  Keeping the match short
// is deliberate: a longer signature is more specific but matches fewer
// future releases, and a site that fails to match is a feature that silently
// stops working.
constexpr const char* kRegisterSig =
    "48 89 5C 24 08 57 48 83 EC 20 48 8B 3D ?? ?? ?? ?? "
    "48 8B D9 48 8B CF 45 33 C0 E8";

// Byte offsets inside Register, all relative to its first byte.
constexpr size_t kStateDispOff    = 13;  // disp32 of `mov rdi, [rip+disp]`
constexpr size_t kPushCClosureOff = 26;  // `call rel32`
constexpr size_t kShapeOff        = 31;  // `mov rdx, rbx; mov rcx, rdi`
constexpr size_t kPushStringOff   = 37;  // `call rel32`
constexpr size_t kDisplacedLen    = 5;   // one whole instruction
constexpr size_t kShapeLen        = 6;

// The bytes that must be present at kShapeOff for the pushstring derivation
// to be valid, and the opcode each call site must carry.
constexpr uint8_t kShapeBytes[kShapeLen] = {0x48, 0x8B, 0xD3, 0x48, 0x8B, 0xCF};

// WowClient64's direct-setfield body: `mov r8, rbx; mov edx, LUA_GLOBALSINDEX;
// mov rcx, rdi` at +31, then the epilogue with a tail `jmp` at +52.  It has
// no lua_pushstring call at all; lua_pushstring is resolved independently by
// signature in lua_api.cpp.
constexpr size_t kDirectShapeOff = 31;
constexpr uint8_t kDirectShapeBytes[] = {0x4C, 0x8B, 0xC3, 0xBA, 0xEE,
                                         0xD8, 0xFF, 0xFF, 0x48, 0x8B, 0xCF};
constexpr size_t kDirectTailOff = 52;
// What Register's own body contains, and so what the shape check looks for.
// The byte this plugin *writes* is 0xE9, not 0xE8 -- a call would push a return
// address, shift rsp by 8, and quietly invalidate every stack offset the stub
// depends on.  That distinction lives with the write, in src/common/detour.cpp.
constexpr uint8_t kCallOpcode = 0xE8;

RegisterFn   g_register    = nullptr;
lua_State**  g_stateSlot   = nullptr;

// lua_pushstring as derived from Register's own body.  The Lua C API resolver
// reaches the same function by signature and is the preferred route -- but it
// can fail on its own, and this derivation cannot, so it is kept as the
// fallback Lua_BridgeInfo needs to be able to report anything at all.
const char* (*g_pushStringFromRegister)(lua_State*, const char*) = nullptr;

// The hook runs on the main thread inside the client's own registration, so
// this guard is about re-entrancy (our own registration calls Register, which
// re-enters the stub), not about concurrency.  An atomic is used anyway
// because the alternative costs nothing and a data race here would be
// extremely unpleasant.
volatile long g_registered = 0;

// The end of `ModuleInitialize`, as the registration path reads it.
//
// The x64 loader's loader calls `ModuleInitialize` on the thread it creates from
// `DllMain`, and the client's own startup is already running by then -- the
// loader thread blocks on the loader lock only until `DllMain` returns, which
// is during import resolution.  The client's registration burst can therefore
// arrive while the signature scans below are still running, and on one live run
// it did: the detour was installed last, the burst passed before it, and the
// plugin's whole Lua surface was missing from a client that otherwise loaded and
// ran.  `ModuleInitialize` now installs the detour first, so the burst cannot
// get past the stub -- and a registration that arrives during the scans waits
// on this flag rather than installing against half-resolved modules.
volatile long g_init_done = 0;

// --- the globals this plugin owns --------------------------------------------
//
// Every name the plugin has installed, kept as the list to install again.
//
// A global in Lua belongs to a state, and the client throws its states away
// (this file's header is the argument).  `Register` binds a name and forgets
// it, so a name that is not written down here is a name that exists in the
// first state and in no other -- a feature that works until the player enters
// the world and then does not.  There is therefore exactly one door into
// `g_register` for anything this plugin owns, and it both installs and remembers.
struct Owned {
    const char*   name = nullptr;
    lua_CFunction func = nullptr;
};

// Twice the fifteen names the plugin installs today: sized so that no release
// reaches it, and small enough that the error below means what it says -- a
// name arriving with no room is a name added without looking here.
constexpr size_t kMaxOwned = 32;
Owned  g_owned[kMaxOwned];
size_t g_ownedCount = 0;

// The state the plugin's surface was last written into, and how many times it has
// been written.  The registration path is what reads the first of these: a
// registration arriving in a different state is the plugin's earliest notice that
// everything it installed is gone.
lua_State* g_claimState = nullptr;
size_t     g_claims = 0;

// Install one global and remember it.  The single door named above: everything
// the plugin owns goes through here, so that "installed" and "remembered" cannot
// come apart -- which is the failure that would be invisible until a reload.
void ClaimGlobal(const char* name, lua_CFunction func) {
    if (g_ownedCount < kMaxOwned) {
        g_owned[g_ownedCount++] = Owned{name, func};
    } else {
        // The one case where the plugin's surface is knowingly incomplete.  Not
        // fatal -- the name is installed, and works until the client rebuilds
        // its state -- which is exactly why it has to be said out loud, with
        // the name: the alternative is a feature that disappears on a world
        // entry with nothing in the log to explain it.
        wslog::Error("the plugin owns more than %zu Lua globals; '%s' is installed "
                     "but not remembered, so it will be missing after the client "
                     "rebuilds its Lua state -- raise kMaxOwned",
                     kMaxOwned, name);
    }
    g_register(name, func);
}

// --- the first function the bridge installs --------------------------------
//
// Deliberately a debugging aid rather than a feature.  Stage 1's job is to
// prove the mechanism, and the most useful thing to be able to ask a
// running client is "did the bridge find what it expected, and where".
// Returning a string also proves lua_pushstring was derived correctly --
// a function returning nothing would pass whether or not it was.
//
// /run AwesomeWotlk_BridgeInfo() prints the line, and it is the only way to
// see the resolved addresses from inside a running client.
//
// `state` and `claim` are the pair that answers the question the rest of the
// line cannot: `state` is the state the client is using now, `claim` is the one
// the plugin's surface was last written into.  Equal means the surface is where
// the caller is; different means the client has replaced its Lua state since
// the last claim, and the next registration or the next end-of-burst will
// install it into the new one.
int Lua_BridgeInfo(lua_State* L) {
    const luaapi::Api& api = luaapi::Get();
    char buf[384];
    snprintf(buf, sizeof(buf),
             "awesome_wotlk lua bridge | Register=%p state=%p claim=%p "
             "pushstring=%p pushnumber=%p checklstring=%p own=%zu claims=%zu",
             reinterpret_cast<void*>(g_register),
             g_stateSlot ? reinterpret_cast<void*>(*g_stateSlot) : nullptr,
             reinterpret_cast<void*>(g_claimState),
             reinterpret_cast<void*>(api.pushString),
             reinterpret_cast<void*>(api.pushNumber),
             reinterpret_cast<void*>(api.checkLstring),
             g_ownedCount, g_claims);
    // The checked address first; the bridge's own derivation from Register's
    // body if the Lua API resolver came up empty.  That fallback is worth more
    // than it looks: the situation where this function is most worth calling
    // is the one where something failed to resolve, and a diagnostic that goes
    // silent exactly then is not a diagnostic.
    auto push = api.pushString;
    if (push == nullptr) {
        push = g_pushStringFromRegister;
    }
    if (push != nullptr) {
        push(L, buf);
        return 1;
    }
    // Reachable only if both routes failed, in which case there is nothing to
    // say it with.  Returning 0 values is still a valid Lua function, which is
    // the point.
    return 0;
}

void RegisterOurs() {
    ClaimGlobal("AwesomeWotlk_BridgeInfo", &Lua_BridgeInfo);
}

// --- resolving the site ----------------------------------------------------

struct Site {
    uint8_t*    register_fn = nullptr;
    lua_State** state_slot  = nullptr;
    lua_State*  state_value = nullptr;   // observed now; null before startup
    uint8_t*    push_string = nullptr;
    uint8_t*    push_cclosure = nullptr;
    uint8_t*    set_table = nullptr;
};

// How far past Register's entry the search for its last call is allowed to
// look.  Register is 0x50 bytes on every release seen so far; the margin is
// there so that a release which inlines something into it is still read,
// while a search that has gone this far without finding the marker has
// certainly left the function and must stop rather than run on into the next
// one and return its neighbour's call target.
constexpr size_t kRegisterReach = 0x100;

// `mov edx, 0xFFFFD8EE` -- LUA_GLOBALSINDEX, as `lua_settable` takes it.
//
// This is the marker, and it is a better one than any offset: -10002 is a
// constant only a globals access uses, so a `mov edx, -10002` inside Register
// can only be the argument to the call that installs the global.  Offset
// arithmetic would find the same instruction today and a different one the
// first time MSVC reorders the tail.
constexpr uint8_t kGlobalsIndexMov[] = {0xBA, 0xEE, 0xD8, 0xFF, 0xFF};

// The first `call rel32` or `jmp rel32` at or after `from`, or null if there
// is none before `end`.  Register ends in a *tail* `jmp` rather than a call --
// it restores its frame and jumps -- so both opcodes have to be accepted, and
// `detour::RelativeTarget` reads either.
uint8_t* NextRel32(uint8_t* from, uint8_t* end) {
    for (uint8_t* p = from; p + 5 <= end; ++p) {
        if (*p == 0xE8 || *p == 0xE9) {
            return p;
        }
    }
    return nullptr;
}

// Where Register's `mov edx, LUA_GLOBALSINDEX` says the globals setter is.
uint8_t* FindGlobalsSetter(uint8_t* fn, uint8_t* end) {
    for (uint8_t* p = fn; p + sizeof(kGlobalsIndexMov) <= end; ++p) {
        if (memcmp(p, kGlobalsIndexMov, sizeof(kGlobalsIndexMov)) != 0) {
            continue;
        }
        uint8_t* call = NextRel32(p + sizeof(kGlobalsIndexMov), end);
        return call != nullptr ? detour::RelativeTarget(call) : nullptr;
    }
    return nullptr;
}

bool Resolve(Site& site) {
    uint8_t* text = nullptr;
    size_t   size = 0;
    if (!pattern::CodeSection(text, size)) {
        wslog::Error("could not locate the host .text section");
        return false;
    }

    pattern::Signature sig;
    if (!pattern::Compile(kRegisterSig, sig)) {
        wslog::Error("the Register signature failed to compile (internal error)");
        return false;
    }

    const std::vector<size_t> hits = pattern::Scan(text, size, sig);
    if (hits.empty()) {
        wslog::Error("Register signature not found -- the client layout has "
                     "changed; re-derive it with docs/plugins/awesome_wotlk.md");
        return false;
    }
    if (hits.size() > 1) {
        wslog::Error("Register signature is ambiguous (%zu matches); refusing "
                     "to guess which one is the Lua registry", hits.size());
        for (size_t h : hits) {
            wslog::Info("  candidate RVA 0x%zX", h);
        }
        return false;
    }

    uint8_t* fn = text + hits[0];
    site.register_fn = fn;
    // Scan reports offsets from the start of .text, so add the section's own
    // address to get the RVA -- the number that matches a disassembler, which
    // is the only reason to log it at all.
    const uintptr_t section_rva =
        reinterpret_cast<uintptr_t>(text) -
        reinterpret_cast<uintptr_t>(GetModuleHandleA(nullptr));
    wslog::Info("Register found at RVA 0x%zX", section_rva + hits[0]);

    // The lua_State* global, from the displacement of `mov rdi, [rip+disp]`.
    {
        int32_t disp;
        memcpy(&disp, fn + kStateDispOff, sizeof(disp));
        site.state_slot = reinterpret_cast<lua_State**>(fn + kStateDispOff + 4 + disp);
        wslog::Info("lua_State* global at %p (currently %p)",
                    reinterpret_cast<void*>(site.state_slot),
                    reinterpret_cast<void*>(*site.state_slot));
    }

    // Everything past the prologue is an inference about the body, so it is
    // checked rather than assumed.  A mismatch costs the string-returning
    // capability but not the bridge itself: registering a function that
    // takes no arguments still works, and a degraded bridge that says so is
    // worth more than one that quietly reads the wrong bytes.
    const bool waystoneShape =
        fn[kPushCClosureOff] == kCallOpcode &&
        memcmp(fn + kShapeOff, kShapeBytes, kShapeLen) == 0 &&
        fn[kPushStringOff] == kCallOpcode;
    const bool directShape =
        fn[kPushCClosureOff] == kCallOpcode &&
        memcmp(fn + kDirectShapeOff, kDirectShapeBytes,
               sizeof(kDirectShapeBytes)) == 0 &&
        fn[kDirectTailOff] == 0xE9;
    if (waystoneShape) {
        site.push_string = detour::RelativeTarget(fn + kPushStringOff);
        site.push_cclosure = detour::RelativeTarget(fn + kPushCClosureOff);
        wslog::Info("lua_pushstring found at %p (via Register+%zu)",
                    reinterpret_cast<void*>(site.push_string), kPushStringOff);
        wslog::Info("lua_pushcclosure found at %p (via Register+%zu)",
                    reinterpret_cast<void*>(site.push_cclosure),
                    kPushCClosureOff);
    } else if (directShape) {
        // WowClient64's Register pushes the closure and tail-jumps straight
        // to the globals setter: there is no lua_pushstring call in its body.
        // The closure builder is still derived from the client's own call;
        // lua_pushstring comes from its independent signature in lua_api.cpp.
        site.push_cclosure = detour::RelativeTarget(fn + kPushCClosureOff);
        wslog::Info("lua_pushcclosure found at %p (via Register+%zu); Register "
                    "has the direct-setfield shape (tail jmp at +%zu) and calls "
                    "no lua_pushstring -- that address is resolved by signature",
                    reinterpret_cast<void*>(site.push_cclosure),
                    kPushCClosureOff, kDirectTailOff);
    } else {
        wslog::Warn("Register's body does not have the expected shape; "
                    "lua_pushstring and lua_pushcclosure not derived. Functions "
                    "can still be registered but must return no values, and no "
                    "feature can put a table in the client's globals.");
    }

    // The globals setter, by the constant Register passes it rather than by
    // where the instruction sits.  Checked against nothing, because there is
    // nothing to check it against -- see lua_api.h's FromRegister.
    {
        // Bounded by whichever comes first: the reach, or the end of .text.
        // The second bound matters because Register can sit at the very end of
        // the section, where a fixed reach would walk off it.
        uint8_t* const reach = fn + kRegisterReach;
        site.set_table = FindGlobalsSetter(fn, reach < text + size ? reach : text + size);
        if (site.set_table != nullptr) {
            wslog::Info("globals setter found at %p (via Register's "
                        "LUA_GLOBALSINDEX call)", reinterpret_cast<void*>(site.set_table));
        } else {
            wslog::Warn("Register's body has no `mov edx, LUA_GLOBALSINDEX` "
                        "followed by a call; the globals setter is not derived, "
                        "so no feature can put a table in the client's globals. "
                        "Functions are unaffected.");
        }
    }

    return true;
}

// --- installing the detour -------------------------------------------------
//
// The jump itself, and the reason it has to go through a thunk rather than
// naming the stub directly, live in src/common/detour.cpp -- the x64 loader needs the
// same reach and the same reasoning, and a second copy of an address-space
// argument is a second chance to get it wrong.

bool Install(uint8_t* fn) {
    // Set the resume address first.  If the stub were ever entered before
    // this was written it would jump to null, and the window is one
    // instruction wide -- not worth leaving open to save a store.
    bridge_resume = fn + kDisplacedLen;

    if (!detour::InstallJump(fn, reinterpret_cast<void*>(&bridge_register_stub),
                             kDisplacedLen)) {
        wslog::Error("could not place a detour at Register (%p); no thunk "
                     "within rel32 range, or the page would not open",
                     reinterpret_cast<void*>(fn));
        return false;
    }

    wslog::Info("detour installed at Register %p -> stub %p (via thunk)",
                reinterpret_cast<void*>(fn),
                reinterpret_cast<void*>(&bridge_register_stub));
    return true;
}

// --- the claim --------------------------------------------------------------

// Upstream's `AwesomeWotlk` version number, and the addon side of the
// same contract.
//
// Upstream's `Entry.cpp` ends `onAttach` by registering
// `luaOpenAwesomeWotlk` in `extensions::console::kLuaLibRegistry`, and that
// function is `lua::pushNumber(l, 38); lua::setGlobal(l, "AwesomeWotlk");`.
// `AwesomeCVar/Constants.lua` holds `ACVar.MOD_VERSION = 38`, and its
// `GetVersionStatus` compares `tonumber(_G.AwesomeWotlk)` against it:
// "addon_outdated" when the global is greater, "mod_outdated" when it is
// smaller, and "missing" when there is no global at all.  The three numbers
// move together, and `the analysis scripts` is what holds them to each other.
constexpr double kModVersion = AWESOME_WOTLK_UPSTREAM_MOD_VERSION;

// Write upstream's `AwesomeWotlk` global into the client's state.
//
// **Why this is not a `LuaLibs()` entry.**  Upstream's registry is where
// its `luaOpenAwesomeWotlk` sits, and by shape the plugin's `LuaLibRegistry` is
// the direct analogue -- but that registry is drained under `tablesReady()`,
// because everything else in it builds a table, and this is a number and a
// `setField`.  Putting it there would make the version handshake disappear on
// a release that lost `lua_createtable` or `lua_pushcclosure`, and the addon's
// own comparison would then read "addon out of date" on a client whose mod is
// current.  The write's needs are its own gate, two entries wide, and the
// refusal names them.
//
// Called from every claim because the global lives in the state: the claim
// after a state replacement writes it again, for the same reason the owned
// names are registered again.
void InstallVersionGlobal() {
    const luaapi::Api& api = luaapi::Get();
    if (api.pushNumber == nullptr || api.setField == nullptr) {
        wslog::Warn("the AwesomeWotlk version global was not set: "
                    "lua_pushnumber or lua_setfield did not resolve");
        return;
    }

    luaapi::SetGlobalNumber("AwesomeWotlk", kModVersion);
    wslog::Info("the AwesomeWotlk version global is %d",
                static_cast<int>(kModVersion));
}

// Install everything this plugin owns into whatever state the client has now.
//
// Two triggers, and this file's header is the argument for both: the end of
// every registration burst, from the extensions layer's list (which is where
// upstream's own binding sits -- after the client's last registrar and
// before the addons load), and the registration that first sees the client
// replace its Lua state.  The second is not redundant: it is the trigger that
// survives `extensions::Install` refusing the layer, which it does as a whole
// when the event system does not resolve, and a port whose Lua surface vanished
// as well would have lost twice.
//
// Idempotent by construction.  `Register` binds a name, and binding a name that
// is already bound replaces what was there; the tables are built again rather
// than patched, for the same reason -- the state a table would be patched in no
// longer exists.
void ClaimSurface() {
    if (g_register == nullptr) {
        // The same test `bridge::Register` makes, and unreachable by the same
        // argument: the stub exists only as a detour on `Register`.
        return;
    }

    lua_State* state = bridge::State();
    if (state == nullptr) {
        // A registration implies a live state -- the client's own `Register`
        // loaded it a few instructions ago -- so this is unreachable from that
        // trigger.  It is checked because the other trigger is a hook on a
        // function the plugin does not own, and pushing onto a null state is a
        // crash rather than a refusal.
        wslog::Warn("the plugin's Lua surface was not claimed: there is no state "
                    "to claim it into");
        return;
    }

    // Written down *before* the first registration below, because `Register`
    // re-enters the stub: a claim still comparing against the previous state
    // would see a difference on every one of these names and claim again from
    // inside itself.
    g_claimState = state;
    ++g_claims;

    for (size_t i = 0; i < g_ownedCount; ++i) {
        g_register(g_owned[i].name, g_owned[i].func);
    }

    // The global *tables* -- class S's C_VoiceChat and C_TTSSettings.
    //
    // A table cannot be made the way a function can: `Register` builds a closure
    // inside the client, but a table has to be assembled on a stack, which means
    // holding the state.  So these are C functions that build their own table
    // when called with one, and this is where they are called -- at the end of
    // every registration burst, which is what upstream's `loadInto` call
    // from its `openFrameXML` hook amounts to in its own lifecycle.
    //
    // Gated on the API being complete rather than on the bridge being up,
    // because an opener that ran without `lua_createtable` would build nothing
    // and still leave the client's globals half written.  The gate is not
    // defensive: `tablesReady()` is false on a release where any one of the
    // four calls it needs failed to resolve, and on such a release class S has
    // no Lua surface at all -- which the log says, and which is better than a
    // table that is missing half its fields.
    if (luaapi::Get().tablesReady()) {
        extensions::console::LuaLibs().loadInto(state);
    } else {
        wslog::Warn("the Lua tables were not loaded: the Lua C API is "
                    "incomplete");
    }

    // Stage 4's version contract.  Outside the block above because its gate is
    // its own -- see `InstallVersionGlobal` -- and on every claim because the
    // addon reads it out of this state, which a replacement destroys.
    InstallVersionGlobal();

    wslog::Info("claimed the plugin's Lua surface into state %p: %zu global(s), "
                "%zu lib(s), claim %zu",
                reinterpret_cast<void*>(state), g_ownedCount,
                extensions::console::LuaLibs().size(), g_claims);
}

// Everything the first registration installs.
//
// Split out of `bridge_on_register` so that the shape of that function shows the
// two jobs a registration has: the first one installs the plugin, and every later
// one only has to notice that the state was replaced.
void FirstRegistration() {
    // The one thing that makes this plugin's Lua surface dangerous rather than
    // useful: the client checks every C function pointer it calls against its
    // own `.text`, and every function this plugin registers lives in this DLL.
    // Without the widening `client/validate_api.h` performs, the first addon
    // call to any `aw` function is an `Invalid function pointer` fatal --
    // build-12, from `C_NamePlate.GetNamePlates`.  `ModuleInitialize` refuses
    // the install above when the widening failed; this is the same refusal at
    // the only door the surface has, so no future caller can get past it.
    if (!validateapi::Ready()) {
        wslog::Error("the plugin's Lua surface was not installed: the client's "
                     "function-pointer check was not widened, so the first "
                     "addon call to a function this DLL registers would fatal "
                     "the client -- see the validateapi line above");
        return;
    }

    // From here, not from ModuleInitialize: this is the first moment the state
    // exists and the main thread is inside its own registration, which is the
    // only safe time to touch it.
    RegisterOurs();
    wslog::Info("registered AwesomeWotlk_BridgeInfo with the client's Lua state");

    // Everything else this plugin puts in the client's Lua state.
    features::InstallAll();

    // The per-frame tick, started here rather than in `ModuleInitialize` and
    // started *after* the groups that register on it.
    //
    // Two reasons, and the second is the one that would be missed.  A window
    // created from `ModuleInitialize` would belong to the x64 loader's loader thread,
    // which never pumps messages, so its timer would never arrive
    // (framescript.h carries that argument).  And this is the client's main
    // thread -- it is here because the client called `Register` from its own
    // startup -- whose pump is the one that delivers the timer.  That is a fact
    // about where this function runs, not a fact about ModuleInitialize, which
    // runs on the loader thread.
    if (!extensions::framescript::Start()) {
        wslog::Error("the frame tick did not start; features that run per frame "
                     "will not run");
    }

    // The CVars this plugin declares, registered with the client.  Here for the
    // same reason the feature groups are, and later than upstream does it
    // -- see extensions/install.h for why that direction is the safe one.
    //
    // **After** `InstallAll` and not before: the first dispatch of a CVar fires
    // its `on_change`, and row 10's uses that moment to install the
    // `hideHighlightType` detour.  Anything the callback reaches has to exist by
    // the time it runs, which is why `features/features.cpp` puts that group
    // last.
    extensions::RegisterCVars();

    // Every registration burst the client runs from here on ends with a claim.
    // This is where the plugin subscribes to that moment -- the `fillEvents` hook
    // the extensions layer installed, which the client reaches from the call
    // after its last registrar -- and the claim below is the first of them, so
    // that the surface is in the state now rather than at the next burst.
    extensions::OnScriptFunctionsRegistered().add(&ClaimSurface);

    ClaimSurface();
}

// Block the calling thread until `ModuleInitialize` has resolved everything
// `FirstRegistration` touches.
//
// Called from the client's main thread, from the Register detour or from the
// end-of-burst fallback below, and this is the one place in the plugin where
// blocking that thread is the lesser evil.  The alternative is not "no wait":
// it is installing the plugin against half-resolved modules, where every feature
// group that gates on its own resolver stays switched off for the session and
// the surface is claimed before the event system can be told about it.
// `ModuleInitialize` is already running on the loader thread and needs nothing
// from the main thread, so the wait is bounded by work that is already
// happening.
//
// The ceiling is far above the eleven seconds the scans take on the build-10
// image.  It exists so that a loader thread that died cannot wedge the client:
// on expiry the install goes ahead with whatever resolved, every feature group
// still gates on its own modules, and the log says so.
void WaitForInitialization() {
    if (InterlockedCompareExchange(&g_init_done, 0, 0) != 0) {
        return;
    }
    wslog::Info("a registration arrived while ModuleInitialize was still "
                "resolving; holding the client's main thread until it finishes");
    for (int i = 0; i < 60000; ++i) {
        if (InterlockedCompareExchange(&g_init_done, 0, 0) != 0) {
            return;
        }
        Sleep(i < 100 ? 0 : 1);
    }
    wslog::Error("ModuleInitialize did not finish within 60 s; installing the "
                 "port with whatever resolved");
}

// The end of the client's registration burst, as a safety net for a burst the
// detour never saw.
//
// With the detour installed first (see `ModuleInitialize`) the burst reaches
// `Register` and this never runs.  It is here for the one window that remains
// -- a registration that happened before the detour was placed, between
// `Resolve` and `Install` -- and it installs the plugin from the position the
// upstream uses anyway: the tail of the client's own registration sequence,
// before the addons load.  This is the same call `FirstRegistration` makes from
// the detour, from the other side of the burst.
//
// The state test is the one `ClaimSurface` makes, for the same reason:
// `fillEvents` is reachable from paths that have no Lua state yet, and pushing
// onto a null state is a crash rather than a refusal.  A null leaves the flag
// clear so a later burst can still take the job.
void OnRegistrationBurstEnd() {
    if (InterlockedCompareExchange(&g_registered, 1, 0) != 0) {
        return;  // the detour saw the burst; it owns the install and the claim
    }
    if (bridge::State() == nullptr) {
        InterlockedExchange(&g_registered, 0);
        return;
    }
    wslog::Warn("the client's registration burst ended without passing through "
                "the bridge detour; installing the plugin from its end instead");
    WaitForInitialization();
    FirstRegistration();
}

}  // namespace

// Called from bridge_register_stub on every client registration, on the main
// thread, with a live Lua state.  The first one is the signal we were waiting
// for: the state exists and it is safe to touch.  Every later one is also a
// chance to notice that the state it was touched in is gone.
extern "C" void bridge_on_register() {
    if (InterlockedCompareExchange(&g_registered, 1, 0) != 0) {
        // A registration after the first.  Normally there is nothing to do --
        // this is the client's registration, and `Register`'s own body finishes
        // it once the stub resumes.  The exception is the one thing only this
        // path can see: a state the plugin has not claimed its surface into.
        //
        // A registration arriving here at all means the client is rebuilding
        // its script functions, which is what entering the world and reloading
        // the UI both start with (`FrameScript_Initialize` and then the burst),
        // and the state being a different one is the proof that the old state
        // was destroyed.  The burst's *end* claims too -- see
        // `FirstRegistration` -- which is the position that wins the race
        // against the client's own registrars; this one exists because the
        // registration path is the one that still works when the extensions
        // layer did not install.
        // The null test is the plugin's own install passing through here: the
        // first registration calls `Register` while it installs, those calls
        // re-enter this function, and `g_claimState` has not been written yet --
        // the claim at the end of `FirstRegistration` is what writes it.  Without
        // the test the plugin's first act would be to claim a surface holding one
        // name, and to log that the client had changed its Lua state when it had
        // not.
        lua_State* state = bridge::State();
        if (g_claimState != nullptr && state != g_claimState) {
            wslog::Info("the client's Lua state changed (%p -> %p); claiming the "
                        "plugin's surface into the new one",
                        reinterpret_cast<void*>(g_claimState),
                        reinterpret_cast<void*>(state));
            ClaimSurface();
        }
        return;
    }
    if (g_register == nullptr) {
        // Cannot happen through the stub, which only exists as a detour on
        // Register.  Checked anyway because the alternative is a null call.
        return;
    }
    // The burst can arrive while ModuleInitialize is still resolving; see the
    // flag.  Waiting here, inside the client's own Register, is what makes the
    // early detour safe: the registration is held rather than missed, and the
    // install runs with every module the features need already bound.
    WaitForInitialization();
    FirstRegistration();
}

namespace bridge {

void Register(const char* name, lua_CFunction func) {
    if (g_register == nullptr) {
        wslog::Warn("cannot register %s: the bridge did not resolve Register",
                    name);
        return;
    }
    ClaimGlobal(name, func);
    wslog::Info("registered %s", name);
}

lua_State* State() {
    return g_stateSlot != nullptr ? *g_stateSlot : nullptr;
}

}  // namespace bridge

// Entry point, following the convention the x64 loader's loader probes for.
extern "C" __declspec(dllexport) void ModuleInitialize(HMODULE self) {
    // Log under <exe>\\Logs\\Plugins\\ by default, named
    // <stamp>_awesome_wotlk_64.log with the shared session stamp.  The optional
    // awesome_wotlk_64.ini beside the DLL can move it ([awesome_wotlk]
    // LogFolder) and turn the prefix off (DateTime=0).
    const std::string iniPath =
        wsplugin::SiblingOfSelf(self, ".ini", "awesome_wotlk_64");
    const wslogpath::Location logLocation =
        wslogpath::ReadIniLocation(iniPath.c_str(), "awesome_wotlk");
    const std::string logPath =
        wslogpath::FilePath(logLocation, "awesome_wotlk_64.log");
    wslogpath::EnsureParentDirectory(logPath);
    wslog::Init(logPath);

    wslog::Info("---- awesome wotlk (awesome_wotlk_64.dll) v"
                AWESOME_WOTLK_VERSION_STRING
                " (under development; upstream mod version %d) ----",
                AWESOME_WOTLK_UPSTREAM_MOD_VERSION);
    wslog::Info("log file: %s", logPath.c_str());

    // **The client's FreeType table, before anything slow.**
    //
    // `ScrnInitialize` creates the client's first font face early in startup,
    // and the registration burst this bridge waits for can arrive after it.
    // The hook is not on the eleven FreeType entry points but on
    // `GxuFontInitialize`, the one function that creates the library: the
    // eleven are installed at the top of that call, which is upstream's
    // ordering and the only moment at which no face and no thread can be
    // inside FreeType.  `freetypehooks::Install` reads the client's
    // `g_FTLibrary` cell first and refuses when it is already non-null --
    // a library created before this line means the hook is too late.
    //
    // It sits ahead of the four probes and the bridge's own signature scans
    // for the same reason the Register detour is placed before module
    // resolution: this is a one-time event, and eleven seconds of scans can
    // miss it.
    {
        std::string freetype_detail;
        if (!freetypeapi::Resolve(freetype_detail)) {
            wslog::Error("MSDF FreeType: %s", freetype_detail.c_str());
        } else if (freetypehooks::Install(freetype_detail)) {
            wslog::Info("MSDF FreeType: %s", freetype_detail.c_str());
        } else {
            wslog::Error("MSDF FreeType: %s", freetype_detail.c_str());
        }
    }

    // The MSDF geometry resolver is linked into this DLL, so libSkiaSharp.dll
    // must be beside it or the loader never reaches this function.  The probe
    // is the resolver's one caller in the shipped plugin: it keeps the object
    // reachable under `--gc-sections` and proves at runtime that the DLL which
    // satisfied the import table answers as the ABI the resolver was
    // translated against.  Before `Resolve`, because it needs nothing from the
    // client and its answer should be in the log even when every signature
    // below refuses.
    std::string msdf_detail;
    if (msdf::ProbeSkia(msdf_detail)) {
        wslog::Info("MSDF geometry: %s", msdf_detail.c_str());
    } else {
        wslog::Error("MSDF geometry: %s", msdf_detail.c_str());
    }

    // The renderer is linked for the same reason, and needs the same caller:
    // `msdf::ProbeGenerator` initializes the static FreeType, renders a square
    // and checks the SDF's sign and the RGB channels' disagreement.  It does
    // not touch Skia or open a face -- the font path is a host test, because no
    // font is loaded yet in this process.
    if (msdf::ProbeGenerator(msdf_detail)) {
        wslog::Info("MSDF renderer: %s", msdf_detail.c_str());
    } else {
        wslog::Error("MSDF renderer: %s", msdf_detail.c_str());
    }

    // The atlas has no face to draw yet -- the client hooks are the next
    // landing -- but it is in this DLL now, and the probe is what keeps its
    // glyph path from being garbage-collected out of the link.  Its answer is
    // also the line to look for in a live run: the atlas layer loaded, and it
    // is waiting for a face and a texture factory.
    if (msdf::ProbeAtlas(msdf_detail)) {
        wslog::Info("MSDF atlas: %s", msdf_detail.c_str());
    } else {
        wslog::Error("MSDF atlas: %s", msdf_detail.c_str());
    }

    // The shader is linked beside the atlas for the same reason: the hooks that
    // compile and install it are the next landing, and until then the probe is
    // what keeps the two HLSL sources and the register plan in the image.  It
    // checks the plan without a device or a compiler; `msdf_shader_host` is
    // where the two programs are actually compiled.
    if (msdf::ProbeShader(msdf_detail)) {
        wslog::Info("MSDF shader: %s", msdf_detail.c_str());
    } else {
        wslog::Error("MSDF shader: %s", msdf_detail.c_str());
    }

    // **The x64 string layer, named but not yet replaced.**
    //
    // Section 71 measured the ten functions the batched text renderer is made
    // of.  Nothing here hooks them -- `BATCHEDRENDERFONTDESC::RenderBatch` is
    // the next landing -- but resolving them now keeps the table reachable
    // under `--gc-sections` and puts the one answer a host cannot produce into
    // the log: whether these bodies exist in the client that is actually
    // running.  The resolver only scans `.text`; a failure logs the rule that
    // refused and names `the analysis scripts`.
    {
        std::string string_detail;
        if (fontstring::Resolve(string_detail)) {
            wslog::Info("MSDF string layer: ten entry points resolved; the "
                        "batch pair names each other");
        } else {
            wslog::Error("MSDF string layer: %s", string_detail.c_str());
        }
    }

    Site site;
    if (!Resolve(site)) {
        wslog::Error("bridge not installed");
        return;
    }

    g_register  = reinterpret_cast<RegisterFn>(site.register_fn);
    g_stateSlot = site.state_slot;
    g_pushStringFromRegister =
        reinterpret_cast<decltype(g_pushStringFromRegister)>(site.push_string);

    // **The detour goes in first, before a single module is resolved.**
    //
    // The loader calls this function on its own thread while the client is
    // already booting (see `g_init_done`), and the client's registration burst
    // is a one-time event: a detour placed after the eleven seconds of
    // signature scans below can miss it entirely, and a missed burst means no
    // `FirstRegistration` and no port -- which is precisely the one live run run,
    // where the client loaded, the addons ran and every `aw` global was nil.
    // What is needed to place the jump is `site`, which `Resolve` has just
    // delivered; nothing below is.
    //
    // A registration that arrives during the scans re-enters the stub and waits
    // there (`WaitForInitialization`), so this moves the installation earlier
    // without moving `FirstRegistration` earlier, and the install still sees
    // the whole resolved module set.
    if (!Install(site.register_fn)) {
        wslog::Error("bridge not installed");
        return;
    }
    wslog::Info("detour in place before module resolution; a registration that "
                "arrives during it waits instead of being missed");

    // **The client's own check on our function pointers, widened before
    // anything can be registered.**
    //
    // Every function this plugin hands the client's Lua VM lives in this DLL, and
    // the VM validates each one against the client's `.text` before calling it
    // (`client/validate_api.h` has the source and the fatal).  That is the
    // build-12 crash: the plugin registered, `ElvUI_Extras` called
    // `C_NamePlate.GetNamePlates`, and the client died on our pointer before
    // the function ran.  Upstream answers this by writing the two bounds
    // globals (`Entry.cpp:44`, the "invalid function pointer hack"); this is
    // the same answer, bound by signature.
    //
    // Here, and before `g_init_done` is set, so no registration can reach
    // `FirstRegistration` -- the only way the plugin's Lua surface is ever
    // installed -- with the check still closed.  A failure is reported and the
    // rest of the resolution abandoned: with the check closed the plugin has no
    // safe Lua surface at all, and the eleven seconds of scans below would
    // build features that can never be called.  The detour above stays in
    // place and refuses the surface with its own message when the client
    // registers.
    std::string validate_problem;
    if (!validateapi::Resolve(validate_problem)) {
        wslog::Error("the client's function-pointer check could not be widened: "
                     "%s",
                     validate_problem.c_str());
        wslog::Error("the plugin's Lua surface will not be installed: every C "
                     "function it registers would fatal the client the first "
                     "time an addon called it");
        InterlockedExchange(&g_init_done, 1);
        return;
    }

    // The rest of the Lua C API the features need.  Resolved after Register
    // rather than before, because the one thing that makes the scan
    // trustworthy is that on Waystone it can be checked against the pushstring
    // Register's own body names -- see lua_api.h.  On WowClient64 Register has
    // no pushstring call (direct-setfield shape) and the API resolver refuses
    // on the LuaJIT runtime independently, so that path is logged and the
    // bridge still installs the functions that need no Lua C API.
    //
    // A failure here is not fatal to the bridge: the detour still installs and
    // still registers whatever needs nothing from Lua.  Which features that
    // leaves is InstallWindow()'s decision, and it logs it.
    const luaapi::FromRegister from_register = {
        reinterpret_cast<void*>(site.push_string),
        reinterpret_cast<void*>(site.push_cclosure),
        reinterpret_cast<void*>(site.set_table),
    };
    std::string lua_problem;
    if (!luaapi::Resolve(from_register, lua_problem)) {
        wslog::Error("the Lua C API could not be resolved: %s",
                     lua_problem.c_str());
    }

    // The client's object layer, which the unit queries need.  Resolved
    // separately from the Lua API because the two fail independently -- a
    // release can move the token parser without moving index2adr -- and
    // because a feature that only pushes a window cares about neither.
    std::string client_problem;
    if (!clientapi::Resolve(client_problem)) {
        wslog::Error("the client object API could not be resolved: %s",
                     client_problem.c_str());
    }

    // The extensions layer: the CVar system, the event system, and the one
    // function-entry hook class S needs.  **Here, before the long scans**, and
    // not at the end where it started out: its `fillEvents` hook has to be in
    // place before the client builds its event table, which happens at the end
    // of the same registration sequence, after the last registrar.  Leaving it
    // after the eleven seconds of module work is the same race the detour above
    // was moved to close, and losing it a second way would cost every event
    // class S declares even if the bridge itself got in.
    //
    // It needs `cvarapi` and `framescriptapi` (its own two scans) and
    // `clientapi`'s two transition addresses, which is why it cannot go above
    // the object layer; it needs nothing from anything below.
    //
    // The thread contract is hook64/hook.h's first case in substance but not in
    // the letter: the loader thread is not `DllMain`, and the client's startup
    // is concurrent with it.  What makes a plain `Install` right is that the
    // client's main thread cannot be standing in these prologues -- it is
    // either held in the Register stub until this call has finished, or it
    // passed them before the detour existed.
    std::string extension_problem;
    if (!extensions::Install(extension_problem)) {
        wslog::Error("the extensions layer did not install: %s",
                     extension_problem.c_str());
    }

    // The fallback for a burst the detour did not see -- a registration that
    // ran between `Resolve` and `Install` above.  Subscribed even when the
    // extensions layer refused, where the list simply never fires.  See
    // `OnRegistrationBurstEnd` for why this is safe next to the detour path.
    extensions::OnScriptFunctionsRegistered().add(&OnRegistrationBurstEnd);

    // The two reaction predicates, and **immediately after the object layer**.
    // That ordering is a real constraint and not the list's shape: the
    // bindings are identified by counting calls to `objectGet` and
    // `getPlayerGuid`, so those two addresses have to be known before the scan
    // can verify anything.  If the object layer failed, this refuses with a
    // message that says so rather than reporting two unmatched signatures.
    //
    // `Entry::isFriendly` asks these and nothing else, which is why row 6d-2
    // resolves them with the rest -- the registry may adopt its first plate
    // before any Lua registration, and `updateStacking` wants the answer then.
    std::string reaction_problem;
    if (!reactionapi::Resolve(reaction_problem)) {
        wslog::Error("the unit reaction API could not be resolved: %s",
                     reaction_problem.c_str());
    }

    // The classification every adopted plate stores (`Entry::classification`).
    // Self-contained like the reaction pair -- the pattern carries its own
    // identity and needs no outside witness -- and resolved here for the same
    // reason: `track` may adopt a plate before any Lua registration, and the
    // classification has to be readable then.  It does compare one wildcard
    // with `client_api.h`'s descriptor offset, so the resolve above is still
    // the earlier failure when the object layer is what moved.
    std::string rank_problem;
    if (!rankapi::Resolve(rank_problem)) {
        wslog::Error("the unit classification API could not be resolved: %s",
                     rank_problem.c_str());
    }

    // The nameplate class and the allocator its frames come out of.  After the
    // object layer and *only* because this is where it reads best: the two are
    // independent -- this one derives everything from the image's RTTI and the
    // factory's own bytes, and asks `clientapi` for nothing -- so there is no
    // ordering constraint here the way `securecmdapi::Resolve` has one.  It is
    // resolved with the rest rather than at the first registration because it
    // needs no Lua state, and because the feature group that uses it decides at
    // install time whether the registry can exist at all.
    std::string nameplate_problem;
    if (!nameplateapi::Resolve(nameplate_problem)) {
        wslog::Error("the nameplate class could not be bound: %s",
                     nameplate_problem.c_str());
    }

    // The frame's geometry and the world frame it is drawn on, in that order
    // because each stands on the resolve above it: the frame is reached
    // through the subobject the nameplate class's constructor writes, and the
    // world frame is found through the reposition's only caller, which is
    // `frameapi`'s measurement.  A release that moved one layer is therefore
    // reported at that layer rather than as a plausible answer from the next.
    //
    // Both are resolved here rather than at the feature group's install for
    // the reason the nameplate class is: neither needs a Lua state, and the
    // stacking CVar's callback writes the world frame's dirty bit from the
    // moment it is declared.
    std::string frame_problem;
    if (!frameapi::Resolve(frame_problem)) {
        wslog::Error("the frame geometry could not be bound: %s",
                     frame_problem.c_str());
    }

    std::string world_problem;
    if (!worldapi::Resolve(world_problem)) {
        wslog::Error("the world frame could not be bound: %s",
                     world_problem.c_str());
    }

    // The frame's script-object type id and the virtual that tests it.
    // Self-contained like the nameplate class: `.?AVCSimpleFrame@@`'s RTTI
    // names the vtable, the vtable's slot 4 names `IsA`, and that body's first
    // compared cell names the lazy getter and the counter it shares with every
    // other getter for the same cell.  Resolved with the rest because it needs
    // no Lua state; it stands next to `worldapi` because the one caller uses
    // both, in that order -- the raises first, the world refusal second.
    std::string frametype_problem;
    if (!frametypeapi::Resolve(frametype_problem)) {
        wslog::Error("the frame type id could not be bound: %s",
                     frametype_problem.c_str());
    }

    // The camera, the trace and the unit's bounding height.  Self-contained in
    // the same sense as the nameplate class: every address is an RTTI entry or
    // a call edge inside the image, so no measurement above is an input, and a
    // failure here is the occlusion block's, not the world frame's.  It is
    // placed after `worldapi` because the one object it is handed at runtime is
    // that module's frame -- a reading order, not a dependency.
    std::string camera_problem;
    if (!cameraapi::Resolve(camera_problem)) {
        wslog::Error("the camera and world trace could not be bound: %s",
                     camera_problem.c_str());
    }

    // Combat lockdown.  Self-contained in the same sense as the two modules
    // above: `.?AVCSimpleTop@@`'s RTTI names the class, its two vtable-lea
    // bodies name the singleton cell, and the `SetRegenEnabled`-shaped toggle
    // names the field -- no measurement above is an input.  Placed after the
    // camera because both are read by the same two nameplate decisions, and
    // because neither has an ordering constraint the other could violate.
    std::string combat_problem;
    if (!combata::Resolve(combat_problem)) {
        wslog::Error("the combat singleton could not be bound: %s",
                     combat_problem.c_str());
    }

    // The focused name plate.  Self-contained like the two above: one unique
    // `test dword [reg+disp], 0x6000003` gate names the setter body, and the
    // cell, the clear body and the getter are three statements about that body
    // that have to agree -- no measurement above is an input.  Placed after
    // the combat singleton because both answer the nameplate decisions, and
    // because a failure here leaves the focus arm and the alpha's focus input
    // switched off rather than naming a plate the client did not.
    std::string focus_problem;
    if (!focusapi::Resolve(focus_problem)) {
        wslog::Error("the focused name plate could not be bound: %s",
                     focus_problem.c_str());
    }

    // The input control and the drag predicate.  Self-contained like the focus
    // module and beginning at the same unique gate: `mouse_api` measures the
    // control's cell and offsets from it, and `focus_api` measures the cell's
    // exchange from it.  Resolved here so the setter hook's install sees both
    // answers before it decides, and so a release that moved one is reported
    // by the module that owns it rather than by the hook as a missing input.
    std::string mouse_problem;
    if (!mouseapi::Resolve(mouse_problem)) {
        wslog::Error("the input control could not be bound: %s",
                     mouse_problem.c_str());
    }

    // The screen scale is self-contained: its setter's four stores name the
    // block, so nothing above it has to resolve first.  It is read here rather
    // than at the motion's install because its one consumer -- `updVis`'s
    // clamp arm -- is the landing after this one, and a failed resolve leaves
    // that arm switched off rather than clamping to a made-up screen.
    std::string aspect_problem;
    if (!aspectapi::Resolve(aspect_problem)) {
        wslog::Error("the screen scale could not be bound: %s",
                     aspect_problem.c_str());
    }

    // The visibility block and the screen function it calls.  This one *does*
    // depend on a measure above it: the screen function is identified partly
    // by naming `cameraapi`'s two offsets, so a release that moved the camera
    // is reported by the camera's resolve and this module refuses rather than
    // binding a function that only looks like the screen projection.  Placed
    // after the aspect scale because that is the last module the visibility
    // decision reads, and because both are read by the clamp modes.
    std::string visible_problem;
    if (!visibleapi::Resolve(visible_problem)) {
        wslog::Error("the nameplate visibility block could not be bound: %s",
                     visible_problem.c_str());
    }

    // The nameplate distance cap.  Self-contained like the camera and combat
    // modules -- it reads a data cell and the instructions that name it, and
    // no measurement above is an input -- but placed here because it is the
    // last of the cells the nameplate decisions read.  A failure leaves
    // `nameplateDistance` unregistered rather than writing through a cell
    // nothing proved; `InstallNamePlates` asks `Ready()` before it wires the
    // callback, and the CVar's first dispatch happens later still, at
    // `extensions::RegisterCVars`.
    std::string distance_problem;
    if (!distanceapi::Resolve(distance_problem)) {
        wslog::Error("the nameplate distance cap could not be bound: %s",
                     distance_problem.c_str());
    }

    // Class D's three client modules, resolved here rather than at the first
    // Lua registration with the feature groups, because they bind data and
    // because none of them needs a Lua state: the DBC parser walks the client's
    // own table objects, the item cache is a global the client constructs for
    // itself, and the three CGItem_C helpers are functions.
    //
    // Three calls and not one, for the reason the comment above gives about the
    // Lua API and the object layer: they fail independently, and a release that
    // moved the cache has no reason to have moved the DBC parser.  Each is
    // reported on its own, and features/item.cpp gates each Lua function on the
    // modules it actually calls.
    std::string db_problem;
    if (!dbapi::Resolve(db_problem)) {
        wslog::Error("the DBC tables could not be resolved: %s",
                     db_problem.c_str());
    }

    std::string cache_problem;
    if (!itemcache::Resolve(cache_problem)) {
        wslog::Error("the item cache could not be resolved: %s",
                     cache_problem.c_str());
    }

    std::string item_problem;
    if (!itemapi::Resolve(item_problem)) {
        wslog::Error("the CGItem_C helpers could not be resolved: %s",
                     item_problem.c_str());
    }

    // Row 10's six client functions and the layout constants they touch,
    // resolved here with the rest and for the same reason: none of them needs a
    // Lua state, and the one feature that uses them does not register a Lua
    // function at all.
    //
    // Here rather than at the first Lua registration, and that *is* load
    // bearing: the first dispatch of `interactionHighlight` installs a detour on
    // one of these addresses, and that dispatch happens during the registration
    // the feature groups are installed from.  A resolve that ran later would
    // leave the CVar callback with nothing to point at.
    std::string interact_problem;
    if (!interactapi::Resolve(interact_problem)) {
        wslog::Error("the interaction API could not be resolved: %s",
                     interact_problem.c_str());
    }

    // The client's own secure-command parser, which `/interact` hands whatever
    // the player typed to.
    //
    // **After `luaapi::Resolve` and not before**, which is the one ordering
    // constraint in this list of resolves: two of this binding's four
    // agreements are checkable only against the Lua API's addresses -- the
    // calls its body makes are held to `lua_tolstring` and `luaL_error` --
    // and a resolve that ran first would silently make those two checks
    // unavailable on every release rather than only the ones where the Lua
    // layer genuinely failed.  `luaapi::Resolve` above has already run, so what
    // is passed here is whatever it left: the addresses, or nulls, which
    // `securecmd_api.h` says are reported and skipped rather than treated as a
    // pass.
    //
    // Resolved here with the rest and not at the registration the feature
    // groups are installed from, for the reason row 10's six functions are: it
    // binds a function in `.text`, it needs no Lua state, and the feature that
    // uses it should not have to resolve anything at OnEnter time.
    const luaapi::Api& lua = luaapi::Get();
    const securecmdapi::LuaCalls calls = {
        reinterpret_cast<const void*>(lua.toLString),
        reinterpret_cast<const void*>(lua.luaLError),
    };
    std::string securecmd_problem;
    if (!securecmdapi::Resolve(calls, securecmd_problem)) {
        wslog::Error("the secure-command parser could not be bound: %s",
                     securecmd_problem.c_str());
    }

    // The client's own key-binding registration, which is row 10's third and
    // last step: the five patterns in `bindings_api.cpp` and the agreements
    // between them, so that `QueueInteract()` can be put on a key through the
    // binding UI the player already has.
    //
    // Last of the client layers and independent of all of them: it binds
    // functions in `.text` and reads one writable cell, so it needs no Lua state
    // and no address from the resolves above -- which is why it is not subject
    // to the ordering note the secure-command parser carries.  It is placed
    // here, after that note, only because that is the order row 10's three steps
    // landed in, and a reader comparing this list against the design notes should
    // find them in the same one.
    std::string bindings_problem;
    if (!bindingsapi::Resolve(bindings_problem)) {
        wslog::Error("the key-binding registration could not be bound: %s",
                     bindings_problem.c_str());
    }

    // Row 11's two measurements, resolved with the rest because neither needs a
    // Lua state and both are pure image work: the capture tree's five bodies,
    // and the device's RTTI chain and switch.
    //
    // `captureapi` stands on `frameapi` -- it borrows the frame's subobject,
    // rect and visibility offsets through `Relations`, and its `Resolve` asks
    // `frameapi::Ready()` before deriving anything -- so it is placed after
    // that module above.  A release that moved the frame layer is reported by
    // the frame's resolve rather than as a plausible capture-tree answer from
    // the next; that is the same reading-order rule the camera and visibility
    // modules carry.  `deviceapi` derives everything from its own bytes and
    // could sit anywhere in this list.
    //
    // The two captures of row 11 sit below them: `capturehooksapi` binds the
    // four hook bodies and the five functions that name them, and
    // `capturehooks::Start` attaches the four.  Both are resolved here rather
    // than at a Lua registration because neither needs a Lua state and because
    // the hooks have to be in place before the client draws its first frame.
    std::string capture_problem;
    if (!captureapi::Resolve(capture_problem)) {
        wslog::Error("the capture tree could not be bound: %s",
                     capture_problem.c_str());
    }

    std::string device_problem;
    if (!deviceapi::Resolve(device_problem)) {
        wslog::Error("the D3D device could not be bound: %s",
                     device_problem.c_str());
    }

    // The four render-filter hooks and the five bodies that name them.  This
    // one *does* depend on a resolve above it: `capturehooksapi::Resolve`
    // borrows the frame's `is_drawn_` offset through `Relations` and refuses
    // when `captureapi` is not ready, which is why it cannot sit beside the two
    // above.  It needs no Lua state and no address from `deviceapi`.
    std::string capture_hooks_problem;
    if (!capturehooksapi::Resolve(capture_hooks_problem)) {
        wslog::Error("the capture hooks could not be bound: %s",
                     capture_hooks_problem.c_str());
    }

    // The client's own `FrameScript_Execute`, the function §53's Lua surface
    // runs every queued chunk and the `/fcapture` blob through.
    //
    // **After `luaapi::Resolve`**, because four of the body's six calls are held
    // to `lua_rawgeti`, `lua_pcall` (twice) and `lua_settop`: a resolve that ran
    // first would hand it nulls, and `script_api.h` refuses null anchors rather
    // than skipping the comparison -- a plausible `FrameScript_Execute` that
    // calls something else is exactly the answer that module exists to reject.
    // Independent of every capture resolve above and placed after them only
    // because §53 runs the queue §52's hooks fill.
    const scriptapi::Anchors script_calls = {
        reinterpret_cast<const void*>(lua.rawGetI),
        reinterpret_cast<const void*>(lua.pcall),
        reinterpret_cast<const void*>(lua.setTop),
    };
    std::string script_problem;
    if (!scriptapi::Resolve(script_calls, script_problem)) {
        wslog::Error("the frame script executor could not be bound: %s",
                     script_problem.c_str());
    }

    // The client's own name resolver, the entry §59's token hook detours.  It
    // needs no anchors: the check is the signature, the `.pdata` extent and the
    // four `-target`/`-pet` literals the body compares, all inside the body
    // itself.  Independent of `luaapi` and of `scriptapi` above; placed here
    // because the hook that uses it installs from `features::InstallAll`, which
    // runs after this function returns.
    std::string token_problem;
    if (!tokenapi::Resolve(token_problem)) {
        wslog::Error("the client's name resolver could not be bound: %s",
                     token_problem.c_str());
    }

    // The client's reverse lookup -- the list of unit tokens a GUID answers to
    // -- which §60's hook appends `nameplate<N>` to.  It needs no anchors
    // either: the check is the signature, the `.pdata` extent, the eight-slot
    // token table and the `player` literal, all inside the body itself.
    // Independent of `tokenapi` above: the two directions are separate
    // functions, and either can refuse without taking the other down.
    std::string token_ids_problem;
    if (!tokenidsapi::Resolve(token_ids_problem)) {
        wslog::Error("the client's unit-token list could not be bound: %s",
                     token_ids_problem.c_str());
    }

    // `updateCaptureHooks`, translated: the four hooks go in once, from here,
    // and stay in with a null-root pass-through (`features/capture_hooks.h`
    // has the thread argument for the deviation).  The main thread is held at
    // the bridge's registration gate until this install has returned, so no
    // thread is in these render prologues -- not the "no client threads exist"
    // reading the comment here used to carry.  A failure queues
    // `FRAMECAPTURE_HOOKS_FAILED` and leaves nothing armed, which is the state
    // §51 left the capture in.
    if (!capturehooks::Start()) {
        wslog::Error("the capture hooks did not install; no frame can be "
                     "captured");
    }

    // Everything `FirstRegistration` reaches has been resolved: release the
    // registration path.  Written last on purpose -- the flag's whole job is to
    // say that the list above is complete -- and unconditionally, because a
    // module that failed to resolve is a feature group switched off (each group
    // gates on its own resolvers), not a reason to leave a waiting registration
    // blocked.
    InterlockedExchange(&g_init_done, 1);

    if (InterlockedCompareExchange(&g_registered, 0, 0) != 0) {
        wslog::Info("module resolution finished; the plugin was installed from a "
                    "registration that arrived during it");
    } else {
        wslog::Info("module resolution finished; waiting for the client's first "
                    "Lua registration to install bridge functions");
    }
}
