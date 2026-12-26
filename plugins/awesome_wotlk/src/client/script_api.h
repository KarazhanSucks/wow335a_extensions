// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// `FrameScript_Execute`, bound by signature -- the client's own way of running
// a Lua chunk, and the one §53's message queue hands its chunks to.
// the design notes is the measurement.
//
// The capture layer built through §51 and §52 produces its results as Lua
// *source*: `capturePrint` wraps a message in the addon's own prefixed
// `print(...)` and queues the whole expression.  `flushCaptureMessages` then
// runs each queued chunk through the client's `FrameScript_Execute`, which is
// what puts the line in the chat frame with the frame script's own error
// handler and taint state around it.  A port that ran the chunk some other way
// -- calling `print` through `lua_pcall` from the plugin's own stack, say --
// would print in the addon's name but not from the frame script's context, and
// the difference is observable to every addon that replaces `print`.
//
// The same function is what `onEnterWorld` uses to define `/fcapture`, the two
// `SLASH_FRAMECAPTURE*` globals and the whole `FRAMECAPTURE_*` table.  That
// blob is one more chunk, executed with the same filename (`"FrameCapture"`)
// so that a mistake in it is reported the way upstream reports it.
//
// ## The answer key, and why it survives the width change
//
// wowdecomp's `FrameScript.cpp:952` states the 32-bit body, and unlike most of
// this plugin's answer keys it is a function a reader can translate statement for
// statement:
//
//     void FrameScript_Execute(const char* source, const char* filename,
//                              const char* taint) {
//         const char* savedTaint = lua_tainted;
//         if (++lua_taintexpected && !lua_taintedclosure) {
//             lua_tainted = taint;
//         }
//         size_t length = SStrLen(source);
//         lua_State* L = s_context;
//         lua_rawgeti(L, LUA_REGISTRYINDEX, s_errorHandlerRef);
//         if (luaL_loadbuffer(L, source, length, filename)) {
//             if (lua_pcall(L, 1, 0, 0)) { lua_pop(L, 1); }
//         } else if (lua_pcall(L, 0, 0, -2)) {
//             lua_pop(L, 2);
//         } else {
//             lua_pop(L, 1);
//         }
//         if (lua_taintexpected && !lua_taintedclosure) {
//             lua_tainted = savedTaint;
//         }
//         if (--lua_taintexpected <= 0) { lua_taintexpected = 0; }
//     }
//
// The x64 body is the same function with the same six calls, and they are what
// this module holds the image to.  Three of the callees are found by their own
// signatures elsewhere in the plugin -- `lua_rawgeti`, `lua_pcall` and
// `lua_settop` are `luaapi`'s -- and arrive here as `Anchors`; a match whose
// calls do not land on those three is a function that does something else.
// The other two, `SStrLen` and `luaL_loadbuffer`, are named by *this* body and
// nowhere else the plugin binds, so they are what the module derives for itself.
//
// The source declares the return `void`, and the x64 compiler still leaves the
// clamped counter in `eax` before the epilogue -- `dec eax; mov [rip+d],
// eax; test eax,eax; ...; ret` -- because the counter is the last value the
// body computes.  Nothing in upstream reads it and nothing in the plugin
// reads it; the declaration below says `int` because that is what the
// instruction after the call finds in the register, and a `void` prototype
// would be a claim about the callee the disassembly contradicts.
//
// The six calls, at fixed offsets from the entry because the signature pins
// them:
//
//     +0x38  SStrLen           the length the loader is handed
//     +0x56  lua_rawgeti       the registry's error handler
//     +0x67  luaL_loadbuffer   the chunk and its filename
//     +0x7E  lua_pcall         the load-error arm
//     +0x91  lua_pcall         the success arm -- *the same function*, twice
//     +0xA7  lua_settop        the stack cleanup
//
// The two `lua_pcall` sites naming one address is the strongest relation the
// body states: they are the two arms of one branch, written by one source
// statement twice, and a compiler that moved one of them would be a compiler
// that changed the function's meaning.  `lua_settop` last, exactly where the
// signature ends, is why `kSignatureSize` is also the offset past the final
// call: the epilogue that follows is code and not signature.
//
// **The return value is not a status.**  The function leaves the taint counter
// it decremented in `eax`, which for a balanced call is zero and says nothing
// about whether the chunk ran.  Upstream ignores it
// (`static_cast<void>(framescript::execute{}(...))`) and the plugin's `Execute`
// passes it through anyway, because that is the client's answer and a caller
// that ever wants it should not have to re-resolve the function.  `-1` is the
// plugin's "not resolved", which the client never returns.
//
// ## Measured across the nine executable-bearing releases
//
//     release     execute   SStrLen     rawGeti   loadBuffer  pcall      setTop
//     build-1    0x09c7e0  0x1710b0    0x0a32a0   0x0a4580   0x0a2d30   0x0a3860
//     build-2   0x0a0240  0x18d2f0    0x0a6d00   0x0a7fe0   0x0a6790   0x0a72c0
//     build-5   0x0a0240  0x190840    0x0a6d00   0x0a7fe0   0x0a6790   0x0a72c0
//     build-6   0x0a0240  0x190840    0x0a6d00   0x0a7fe0   0x0a6790   0x0a72c0
//     build-7    0x0a0240  0x190b50    0x0a6d00   0x0a7fe0   0x0a6790   0x0a72c0
//     build-8    0x0e3880  0x1baef0    0x0ea470   0x0eba40   0x0e9f70   0x0eaa50
//     build-9    0x0e3880  0x1bb220    0x0ea470   0x0eba40   0x0e9f70   0x0eaa50
//     build-10    0x09e0b0  0x171650    0x0a4b50   0x0a5e30   0x0a45e0   0x0a5110
//     build-11   0x09e0b0  0x171650    0x0a4b50   0x0a5e30   0x0a45e0   0x0a5110
//
// The entry is 0xEF bytes on every release, from the signature's first byte to
// the closing `ret`, and every one of the six calls is inside it.  The
// addresses move with the compiler and no address from the table ships; the
// module reads the live image and `the analysis scripts` re-runs
// the same rules over all nine.
//
// **What this does not bind.**  It does not bind `SStrLen` or
// `luaL_loadbuffer` as callable functions -- nothing in the plugin calls either
// directly.  They are derived so that the call targets can be checked to be
// two distinct `.text` functions with `.pdata` extents, which is what makes
// "the sixth callee is not a copy of the first" a claim and not an assumption.
// It also does not reproduce the taint bookkeeping: the three globals the body
// reads and writes are not measured, and a port that wrote them without
// knowing their addresses would corrupt the client's taint state.  The client
// does its own bookkeeping inside the function; calling it *is* the protocol.
#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>

namespace scriptapi {

// The measured size of the signature, and therefore the offset just past the
// final (`lua_settop`) call: the epilogue is not part of it.
inline constexpr size_t kSignatureSize = 0xAC;

// The measured length of the whole function, entry to closing `ret`, on every
// release in the table below.  The signature stops at the last call and this is
// what the exception directory says the function is; `CheckIn` requires both,
// and `kEntryExtent == kSignatureSize` would leave the epilogue unbounded.
inline constexpr size_t kEntryExtent = 0xEF;

// The six call opcodes' offsets from the entry.  Named rather than commented
// because the check reads each one and a reader comparing the table above
// against the code should find the same numbers.
inline constexpr size_t kStrLenCallAt = 0x38;
inline constexpr size_t kRawGetICallAt = 0x56;
inline constexpr size_t kLoadBufferCallAt = 0x67;
inline constexpr size_t kPcallCallAt = 0x7E;
inline constexpr size_t kPcallAgainAt = 0x91;
inline constexpr size_t kSetTopCallAt = 0xA7;

// `FrameScript_Execute`'s x64 signature: the three arguments are in `rcx`,
// `rdx` and `r8`, and the `lua_State*` is loaded from a global in the body
// (`48 8B 3D` at +0x3D, the value wowdecomp calls `s_context`), which is why
// the function needs no state argument.
//
// `filename` is what the Lua error message names when a chunk fails to load or
// raises; upstream passes `"FrameCapture"` at both of its call sites, and
// so does this plugin.  `taint` is null on every call either makes.
using ExecuteFn = int (*)(const char* source, const char* filename,
                          const char* taint);

// What a successful resolution leaves behind.  Every address is in the host
// module's `.text`; `size` is the `.pdata` extent's length.
struct Targets {
    uint8_t* execute = nullptr;     // FrameScript_Execute's entry
    uint8_t* strLen = nullptr;      // SStrLen, called at +0x38
    uint8_t* rawGetI = nullptr;     // lua_rawgeti, called at +0x56
    uint8_t* loadBuffer = nullptr;  // luaL_loadbuffer, called at +0x67
    uint8_t* pcall = nullptr;       // lua_pcall, called at +0x7E and +0x91
    uint8_t* setTop = nullptr;      // lua_settop, called at +0xA7
    size_t size = 0;                // the entry's extent
};

// The three addresses this check cannot derive for itself.  They are
// `luaapi`'s, resolved before this module and passed in by `bridge.cpp`, so
// that a release which moved one of them is reported by the Lua resolve and
// not as a plausible `FrameScript_Execute` that calls something else.
struct Anchors {
    const void* rawGetI = nullptr;
    const void* pcall = nullptr;
    const void* setTop = nullptr;
};

// Resolve the entry against the host module, or answer false and say why,
// having bound nothing.  Requires all three anchors; a null one is a refusal
// rather than a skipped comparison, because a `FrameScript_Execute` whose three
// known callees cannot be checked is exactly the plausible-and-wrong answer
// this module exists to refuse.
bool Resolve(const Anchors& anchors, std::string& error);

// True when every check above passed.
bool Ready();

// What `Resolve` found.  Only meaningful once `Ready()`.
const Targets& Get();

// Run a Lua chunk through the client's own `FrameScript_Execute`, or answer
// `-1` when the module is not ready.  `source` must be NUL-terminated for the
// duration of the call; `filename` and `taint` may be null, and every caller in
// this plugin passes `"FrameCapture"` and null.
inline int Execute(const char* source, const char* filename, const char* taint) {
    const Targets& targets = Get();
    if (!Ready() || targets.execute == nullptr || source == nullptr) {
        return -1;
    }
    return reinterpret_cast<ExecuteFn>(targets.execute)(source, filename, taint);
}

// --- the check, without an image --------------------------------------------
//
// The same split as the other client modules: every claim here is about bytes,
// and a test that needs a Waystone.exe can only be run by someone who has one.
// `Image`, `Region`, `Body` and `BodyLookup` are spelled again rather than
// included so this header stays readable on its own.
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

// Derive everything in `Targets` for the entry at `entry`, or answer false and
// say why.
//
// `entry` is where the signature matched; it is an input rather than a scan
// here because the signature lives in `script_api.cpp`, where the verifier
// reads it -- a check carrying its own copy would be a second place for the two
// to disagree.
//
// The numbers compared rather than derived are `kSignatureSize` and the six
// call offsets, which are in the signature's own bytes, plus the three anchors.
// The six callees, their extents and every relation between them are measured.
bool CheckIn(const Image& image, uint8_t* entry, const Anchors& anchors,
             BodyLookup body, Targets& out, std::string& error);

}  // namespace scriptapi
