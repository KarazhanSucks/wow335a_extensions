// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// Finding the client's Lua 5.1 in the image.  See lua_api.h for the rules and
// the design notes for how each signature was derived.
//
// The one thing worth repeating here: every signature below is *short*, and
// what makes a short signature safe is that the address it produces is then
// checked against something already known.  `lua_tolstring` must call the
// `index2adr` that was found on its own; `luaL_checklstring` must call the
// `lua_tolstring` that was found on its own.  A pattern that drifts onto a
// neighbouring function cannot satisfy those checks, so drift is a refusal
// with a reason rather than a call into the wrong place.

#include "lua_bridge/lua_api.h"

#include "client/image.h"
#include "detour.h"
#include "log.h"
#include "pattern.h"

#include <windows.h>

#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace luaapi {
namespace {

// --- the signatures --------------------------------------------------------
//
// Each is given as raw bytes with wildcards, and each is a *transcription of
// the compiler's output*, not of the C source.  Where a register was chosen by
// MSVC's allocator it is written as it was emitted; that is a deliberate
// trade, and the analysis scripts is what catches it if a release re-chooses.

// `index2adr`: the index-to-slot arithmetic, which is far more distinctive
// than any prologue.
//
//   mov    r8, rcx             ; L
//   test   edx, edx            ; idx
//   jle    <negative branch>
//   movsxd rax, edx
//   lea    rdx, [rax+rax*2]    ; idx * 3
//   mov    rax, [rcx+0x20]     ; L->base
//   lea    rcx, [rip+disp]     ; luaO_nilobject
//   lea    rax, [rax+rdx*8]    ; base + idx*24
//   add    rax, -0x18          ; base + (idx-1)*24
//   cmp    rax, [r8+0x18]      ; vs L->top
//   cmovae rax, rcx            ; out of range -> nilobject
//
// The whole prologue is in the pattern on purpose, so a match *is* the
// function entry: the arithmetic alone starts ten bytes in and would report an
// address that nothing may call.
constexpr const char* kIndex2AdrSig =
    "4C 8B C1 85 D2 7E ?? 48 63 C2 "
    "48 8D 14 40 48 8B 41 20 48 8D 0D ?? ?? ?? ?? "
    "48 8D 04 D0 48 83 C0 E8 49 3B 40 18 48 0F 43 C1";

// Where the `48 8D 0D` above sits, as an opcode offset.  The displacement is
// the last four bytes of the instruction, so it is derived from the opcode
// offset and the instruction length -- never written down separately.  Getting
// this wrong by one byte yields a plausible address, not a crash.
//
// The length is not named here because it is not this instruction's: every
// rip-relative operand this file reads has a three-byte opcode and a four-byte
// displacement, so there is one `kRipForm` below rather than a `*Len` per
// call site.  Eight functions now read one, which is where a shared name stops
// being a shortcut and starts being the only sane spelling.
constexpr size_t kIndex2AdrNilAt = 18;

// `lua_tolstring`, a direct transcription of lua 5.1's lapi.c:
//
//   o = index2adr(L, idx);
//   if (!ttisstring(o)) { ... luaV_tostring ... if it fails, *len = 0, return
//   NULL ... o = index2adr(L, idx) again ... }
//   if (len) *len = tsvalue(o)->len;
//   return svalue(o);
//
// Three things in it are load-bearing and all three are in the pattern: the
// string tag compare (`83 78 08 04` -- cmp dword [rax+8], 4), the call that
// follows it, and the `*len = 0` store on the failure path.
constexpr const char* kLuaToLstringSig =
    "48 89 5C 24 08 48 89 74 24 10 57 48 83 EC 20 49 8B D8 8B F2 48 8B F9 "
    "E8 ?? ?? ?? ?? 4C 8B D0 83 78 08 04 74 ?? 48 8B D0 48 8B CF "
    "E8 ?? ?? ?? ?? 85 C0 75 ?? 48 85 DB 74 ?? 48 C7 03 00 00 00 00";

// The two `call index2adr` inside it: the first is the one the pattern
// already covers, the second is the re-index after luaV_tostring may have
// moved the stack.  Both must land on index2adr, which is the cross-check.
constexpr size_t kToLstringIndex2Adr1 = 23;
constexpr size_t kToLstringIndex2Adr2 = 109;

// `luaL_checklstring`, from lauxlib.c:
//
//   s = lua_tolstring(L, narg, len);
//   if (!s) tag_error(L, narg, LUA_TSTRING);
//   return s;
//
// The string tag on the failure path is in the pattern because it is what
// distinguishes this from every other small function that calls lua_tolstring
// -- notably luaL_checkinteger, whose body is otherwise the same shape.  The
// register allocation around it is the compiler's, and it changed between the
// release families: the five older builds keep narg in ebp and the result in
// rdi and encode the tag as `mov edx, 4` (five bytes); the two newer ones keep
// narg in edi and the result in rbx and encode it as `mov r8d, 4` (six bytes).
// Those lengths are what make a single pattern impossible -- nothing after the
// tag lines up between the two.  Both spellings are written out, and exactly
// one of them must match; see `UniqueCheckLstring`.
constexpr const char* kLuaLCheckLstringSig =
    "48 89 6C 24 10 48 89 74 24 18 57 48 83 EC 20 8B EA 48 8B F1 "
    "E8 ?? ?? ?? ?? 48 8B F8 48 85 C0 75 ?? BA 04 00 00 00";
constexpr const char* kLuaLCheckLstringSigNewer =
    "48 89 5C 24 08 48 89 74 24 10 57 48 83 EC 20 8B FA 48 8B F1 "
    "E8 ?? ?? ?? ?? 48 8B D8 48 85 C0 75 ?? 41 B8 04 00 00 00";

// The call to lua_tolstring inside it, as an opcode offset.  The twenty bytes
// in front of it are two five-byte saves, a push, a `sub rsp` and the two
// register moves -- the moves changed registers between the spellings, not
// lengths, so the same offset holds in both.
constexpr size_t kCheckLstringToLstring = 20;

// `lua_type`, from lapi.c:
//
//   o = index2adr(L, idx);
//   return (isvalid(o) ? ttnov(o) : LUA_TNONE);
//
// Thirty-nine bytes and all of them are in the pattern, so a match *is* the
// entry point rather than an offset into the body.  Two things in it are
// independently checkable and both are checked: the call to index2adr, and the
// `lea` naming luaO_nilobject -- which must resolve to the same TValue that
// index2adr's own `lea` names.  Two functions agreeing about the address of a
// symbol that neither one defines is the strongest evidence available that both
// were read correctly.
//
// The plugin does not call this.  It ships anyway, for the reason lua_pushstring
// does: it is what names `luaL_checktype` below, and a function identified only
// by a pattern is identified by a claim about bytes, while one that calls a
// *second, independently resolved* function is identified by a claim about
// behaviour.  That is the difference between a lead and a guarantee.
//
// Note what is absent: no `and eax, 0x0F`.  Lua 5.1's ttnov() masks off the
// variant bits and 5.2's does not, so the missing mask looks like evidence of
// the wrong version -- but the compiler folded the mask away because the tag's
// range is already known at that point.  What identifies this as 5.1 is the
// `mov eax, 0xffffffff` for LUA_TNONE, which 5.2 also has, and the `-1` rather
// than 5.2's separate handling.  The version claim rests on the rest of the
// file, not on this instruction.
constexpr const char* kLuaTypeSig =
    "48 83 EC 28 E8 ?? ?? ?? ?? 48 8D 0D ?? ?? ?? ?? 48 3B C1 75 ?? "
    "B8 FF FF FF FF 48 83 C4 28 C3 8B 40 08 48 83 C4 28 C3";
constexpr size_t kLuaTypeIndex2AdrAt = 4;
constexpr size_t kLuaTypeNilAt = 9;

// `luaL_checktype`, from lauxlib.c, with both of its callees inlined into the
// caller and `tag_error` left out of line:
//
//   if (lua_type(L, narg) != t) tag_error(L, narg, t);
//
// The whole test-and-raise is in the pattern -- `call lua_type`, `cmp eax, ebx`
// against the tag argument, the conditional skip, and the reload of the
// `(L, narg, tag)` triple -- which matters because the branch is the only thing
// distinguishing this from `tag_error` itself.  Dump the neighbourhood and you
// will find `tag_error` (100 bytes, no branch anywhere in it, raises
// unconditionally); take that one for `luaL_checktype` and every well-formed
// call starts throwing.
//
// The check below is the call to lua_type.  The raise half of this function's
// identity has no independent route to `tag_error` itself -- the plugin never
// calls tag_error, so nothing else in the image names it.  What the last
// instruction of this signature *does* have is a route past it: `tag_error`
// tail-jumps into `luaL_argerror`, which raises by calling `luaL_error`, and
// that one is found independently by its own 204-byte body.  So the whole chain
// is checked at the far end -- see Resolve().  It is not a second identification
// of tag_error and is not written up as one; it is a reason to believe the
// signature landed where it claims, since a drift onto some other function's
// body would have to reproduce lauxlib's raise path to survive it.
constexpr const char* kLuaLCheckTypeSig =
    "48 89 5C 24 08 48 89 74 24 10 57 48 83 EC 20 41 8B D8 8B FA "
    "48 8B F1 E8 ?? ?? ?? ?? 3B C3 74 ?? 44 8B C3 8B D7 48 8B CE "
    "E8 ?? ?? ?? ??";
constexpr size_t kCheckTypeLuaTypeAt = 0x17;

// The same signature's *length*, which is the offset of its last instruction's
// opcode plus the five bytes of that call -- the call to `tag_error`.  Named
// rather than folded into the constant below so that the two facts stay
// separate: one is a length, the other is "the last instruction is the call to
// tag_error", and the second is only true because of the first.
// the analysis scripts checks the length against the signature before it does
// anything else with either, the same treatment kToNumberHitAt gets.
constexpr size_t kLuaLCheckTypeSigLen = 45;
constexpr size_t kCheckTypeTagErrorAt = kLuaLCheckTypeSigLen - 5;

// `luaL_error`, from lauxlib.c, with `luaL_where` inlined into it:
//
//   luaL_where(L, 1);
//   lua_pushvfstring(L, fmt, argp);
//   lua_concat(L, 2);
//   return lua_error(L);
//
// The whole function is in the pattern -- 204 bytes, from the varargs spill
// that opens it to the `ret` that never runs -- because this one *raises*.  A
// pattern that drifted onto a neighbouring varargs function would not be a
// wrong answer, it would be a call with this function's arguments and something
// else's contract, and the arguments here are a format string and a `va_list`.
//
// Every wildcard below is a displacement -- the twelve of them are the stack
// cookie, seven call targets, three string addresses and the cookie check at
// the end -- because a displacement is a *position* and positions move between
// releases.  That is a deliberate margin over the minimum: the four releases
// differ in fifteen bytes, and wildcarding only those would leave a pattern
// that refuses as soon as a release recompiles one of the seven callees.  What
// is left is 156 bytes of instruction encoding, and what they spell out is
// Lua 5.1's error path and nothing else: `lua_getstack(L, 1, &ar)`, the mode
// string "Sl", the format "%s:%d: ", the `lua_pushlstring(L, "", 0)` that
// luaL_where pushes when there is no line information, then
// `lua_pushvfstring`, `lua_concat(L, 2)` and `lua_error`.  A match is the entry
// point: the prologue is in the pattern, so this cannot report an address
// inside somebody else's body.
//
// The identity rests on those bytes.  What makes it a *check* is the route in
// Resolve() below, which reaches the same function from `luaL_checktype` -- a
// function this file already trusts -- through two more of lauxlib's own.
constexpr const char* kLuaLErrorSig =
    "4C 8B DC 49 89 53 10 4D 89 43 18 4D 89 4B 20 53 57 48 81 EC B8 00 00 00 "
    "48 8B 05 ?? ?? ?? ?? 48 33 C4 48 89 84 24 A0 00 00 00 4C 8D 44 24 20 "
    "BA 01 00 00 00 48 8B D9 49 8D 7B 18 E8 ?? ?? ?? ?? 85 C0 74 34 "
    "4C 8D 44 24 20 48 8B CB 48 8D 15 ?? ?? ?? ?? E8 ?? ?? ?? ?? "
    "44 8B 4C 24 48 45 85 C9 7E 16 4C 8D 44 24 58 48 8B CB 48 8D 15 ?? ?? ?? ?? "
    "E8 ?? ?? ?? ?? EB 12 45 33 C0 48 8D 15 ?? ?? ?? ?? 48 8B CB E8 ?? ?? ?? ?? "
    "48 8B 94 24 D8 00 00 00 4C 8B C7 48 8B CB E8 ?? ?? ?? ?? BA 02 00 00 00 "
    "48 8B CB E8 ?? ?? ?? ?? 48 8B CB E8 ?? ?? ?? ?? "
    "48 8B 8C 24 A0 00 00 00 48 33 CC E8 ?? ?? ?? ?? 48 81 C4 B8 00 00 00 "
    "5F 5B C3";

// The newer spelling of the same function.  The compiler that built the older
// releases inlined `luaL_where` into `luaL_error` -- that is where the 204
// bytes, the stack cookie and the two inlined format pushes above come from --
// while the two newer releases call it.  What is left is lauxlib's four
// statements and nothing else: `luaL_where`, `lua_pushvfstring`, `lua_concat`
// and `lua_error`, in that order, each still a call.  The whole 0x53-byte body
// is in the pattern and it ends on the `ret`, so a match is the entry point.
// The four call displacements are the only wildcards.
//
// The route from `luaL_checktype` below is what still identifies it: a
// candidate that `luaL_argerror` never calls is not luaL_error, whichever
// spelling it is in.
constexpr const char* kLuaLErrorSigNewer =
    "48 89 54 24 10 4C 89 44 24 18 4C 89 4C 24 20 53 57 48 83 EC 28 "
    "BA 01 00 00 00 48 8D 7C 24 50 48 8B D9 E8 ?? ?? ?? ?? "
    "48 8B 54 24 48 4C 8B C7 48 8B CB E8 ?? ?? ?? ?? "
    "BA 02 00 00 00 48 8B CB E8 ?? ?? ?? ?? "
    "48 8B CB E8 ?? ?? ?? ?? 48 83 C4 28 5F 5B C3";

// How far into luaL_argerror its calls to luaL_error are looked for is not a
// constant: it is the end the image states for that function.  See `BodyOf`
// below.  Measured on all four releases, the three calls sit at `+0x45`,
// `+0x89` and `+0xBA` of a 0xDA-byte function, and the requirement is only that
// *some* call inside the function lands on the candidate -- that is the
// behavioural claim.  The offsets are compiler output and a recompile may move
// them; what may not move is the function's own extent.

// `lua_pushnumber`.  The pushing functions all end with the same
// `add qword ptr [rcx+0x18], 0x18`; what names this one is the tag immediate
// `3` it stores, and the tag is *checked* below rather than trusted.
constexpr const char* kLuaPushNumberSig =
    "48 8B 51 18 48 8B 05 ?? ?? ?? ?? F2 0F 11 0A "
    "48 89 42 10 C7 42 08 03 00 00 00 48 83 41 18 18 C3";
constexpr size_t kPushNumberTagAt = 22;
// The `mov rax, [rip+disp]` that fills the new TValue's `+0x10` slot -- the
// second instruction of the pattern, so its position is pinned by the pattern
// itself rather than by this constant.  That is why this one is the witness
// the other five functions are held to; see the check in Resolve().
constexpr size_t kPushNumberMarkAt = 4;
constexpr uint32_t kTagNumber = 3;

// `lua_pushstring`.  Not called through this address by the bridge -- which
// derives it from Register's own body, the exact function the client's API
// path uses -- but scanned anyway, because two independent routes to the same
// function is the cheapest correctness argument in the file.  This is the
// `s == NULL -> pushnil` branch, so it has a prologue of its own.
constexpr const char* kLuaPushStringSig =
    "48 89 74 24 18 57 48 83 EC 20 48 8B F2 48 8B F9 48 85 D2 75";

// The newer spelling.  The older releases inline both arms -- the `s == NULL`
// arm writes nil into the TValue, and the other calls `luaS_newlstr` -- while
// the newer ones keep `lua_pushstring` as a leaf wrapper that tail-jumps to
// `lua_pushnil` and `lua_pushlstring`.  The whole body is in the pattern, from
// the prologue to the second tail `jmp`, so a match is the entry point; the
// wildcards are the two `jne`/`jmp` displacements, the `strlen` call and the
// two tail jumps.
constexpr const char* kLuaPushStringSigNewer =
    "48 89 5C 24 08 57 48 83 EC 20 48 8B DA 48 8B F9 48 85 D2 75 ?? "
    "48 8B 5C 24 30 48 83 C4 20 5F E9 ?? ?? ?? ?? "
    "48 8B CB E8 ?? ?? ?? ?? 4C 8B C0 48 8B D3 48 8B CF "
    "48 8B 5C 24 30 48 83 C4 20 5F E9 ?? ?? ?? ??";

// `lua_createtable`, from lapi.c:
//
//   luaC_checkGC(L);
//   t = luaH_new(L, narray, nrec);
//   sethvalue(L, L->top, t);
//   api_incr_top(L);
//
// Every instruction of it is in the pattern, so a match *is* the entry point
// and not an offset into somebody else's body.  Four things name it and all
// four are checked:
//
//   * the inlined `luaC_checkGC` -- `L->ci` at `[L+0x28]`, then
//     `[ci+0x78] < [ci+0x70]` against the GC threshold, then a call.  This is
//     the same six instructions `lua_pushcclosure` opens with, and it is what
//     says "this function allocates" rather than merely "this function
//     pushes";
//   * the call to `luaH_new`, which is *not* cross-checked against anything --
//     nothing else in the plugin resolves a Table constructor -- and is said so
//     plainly rather than left to be assumed;
//   * the tag store at `kCreateTableTagAt`, checked below as a literal the way
//     `lua_pushnumber`'s is.  A table is tag 5 and a function is tag 6; a
//     pattern that drifted onto `lua_pushcclosure` would store the other one;
//   * `add qword ptr [L+0x18], 0x18`, the push every one of Lua 5.1's pushing
//     functions ends with.
//
// Note the `mov rax, [rip+disp]` before the constructor call: that is the
// current-white mark, written into the new TValue's `+0x10` slot.  It is in
// the pattern because MSVC scheduled it there, not because the plugin depends
// on it, and `the analysis scripts` reports it if a release moves it.
constexpr const char* kLuaCreateTableSig =
    "48 89 5C 24 08 48 89 6C 24 10 48 89 74 24 18 57 48 83 EC 20 "
    "4C 8B 49 28 41 8B F0 8B EA 48 8B F9 "
    "49 8B 41 70 49 39 41 78 72 05 E8 ?? ?? ?? ?? "
    "48 8B 5F 18 44 8B C6 48 8B 05 ?? ?? ?? ?? 8B D5 48 8B CF "
    "48 89 43 10 E8 ?? ?? ?? ?? "
    "48 8B 6C 24 38 48 8B 74 24 40 "
    "48 89 03 C7 43 08 05 00 00 00 48 83 47 18 18";
// The `imm32` of `mov dword ptr [rbx+8], 5`, which is the third byte of that
// instruction.  Given as the opcode's offset plus three rather than as 0x5B,
// because the constant that matters is where the *instruction* is.
constexpr size_t kCreateTableTagInst = 0x58;
constexpr size_t kCreateTableTagAt   = kCreateTableTagInst + 3;
constexpr uint32_t kTagTable = 5;

// `lua_tonumber`, from lapi.c:
//
//   TValue n;
//   const TValue *o = index2adr(L, idx);
//   if (tonumber(o, &n)) return nvalue(o);
//   else return 0;
//
// Its two siblings are in the image and differ from it by one instruction,
// which is why the pattern carries the branch displacement and not just the
// shape:
//
//   lua_isnumber    0xA64F0   `mov eax, 1`            je +0x17
//   lua_tointeger   0xA7380   `cvttsd2si rax, [rax]`  je +0x17
//   lua_tonumber    0xA7450   `movsd xmm0, [rax]`     je +0x1A
//
// All three open identically, all three call `index2adr`, and all three fall
// through to the same `tonumber` converter at `0xBA2D0`.  The `je` after the
// number-tag test is what tells them apart: `1A` here against `17` in both
// others, because `lua_tonumber` has a third instruction on its failure path
// (`xorps xmm0, xmm0`) that the integer one has none of.  So the pattern
// carries the displacement, and the check below reads the *hit path* back --
// the four bytes the branch lands on must be the `movsd`, which is what turns
// "the displacement matches" into "this is the function that returns a double".
constexpr const char* kLuaToNumberSig =
    "48 83 EC 48 E8 ?? ?? ?? ?? 83 78 08 03 74 1A "
    "48 8D 54 24 20 48 8B C8 E8 ?? ?? ?? ?? 48 85 C0 75 08 "
    "0F 57 C0 48 83 C4 48 C3 F2 0F 10 00";
constexpr size_t kToNumberIndex2AdrAt = 4;
// Where the `movsd` sits: the pattern's length (45) minus the instruction's
// four bytes, because the hit path is the last thing in the function and so
// the last thing in the pattern.  That equality is the fact worth recording;
// 41 on its own is a number that can be one out and still look like an answer
// -- and *was* one out when this was first written, which is why
// the analysis scripts now applies the constant to the signature before it
// applies the signature to anything else.  The check is there because a wrong
// offset here is invisible in an executable: it reads four plausible bytes and
// refuses, and the plugin would have shipped with no `lua_tonumber` and no way
// to tell that from a release that had moved the function.
constexpr size_t kToNumberHitAt = 41;
constexpr uint8_t kToNumberHit[4] = {0xF2, 0x0F, 0x10, 0x00};

// --- the stack, and the calls row 10 makes ---------------------------------
//
// Six more functions, all from lapi.c and ldo.c, and the four things they have
// in common are what the checks below are built on:
//
//   * **the mark.**  Every one of them that writes a fresh TValue copies the
//     contents of one global into that TValue's `+0x10` slot, so the load's
//     displacement is a second way to ask "is this the function it claims to
//     be".  `lua_pushnumber` is the one whose *pattern* pins that load's
//     position, which is why it is the witness every other one is held to.
//   * **`index2adr`.**  Four of the six take an index, and every one of those
//     calls the `index2adr` found on its own.  `lua_settop` does not: it
//     inlines the arithmetic, so its whole body is in the pattern instead.
//   * **the interner.**  `lua_getfield` and `lua_setfield` are one function
//     cut in two -- the first 0x48 bytes of the two are identical -- and both
//     intern their key through the same Lua function, which is the agreement
//     that says the pair was read correctly rather than one of them twice.
//   * **the callee that is not shared.**  The same two go on to *different*
//     table walkers, one to read and one to write.  That difference is the
//     whole of what separates `lua_getfield` from `lua_setfield`, and it is
//     checked.

// `lua_pushnil`.  The shortest of the six and the only one with no call in it
// at all, which is what makes it the cleanest statement of the mark rule: four
// instructions, and the third of them names the global.
constexpr const char* kLuaPushNilSig =
    "48 8B 51 18 48 8B 05 ?? ?? ?? ?? 48 89 42 10 "
    "C7 42 08 00 00 00 00 48 83 41 18 18 C3";
constexpr size_t kPushNilMarkAt = 4;
// The nil tag as an immediate in `mov dword ptr [rdx+8], 0`.  The pattern
// already pins it; this is what proves the pattern and `kTNil` still agree,
// the same treatment `lua_pushnumber`'s tag gets.
constexpr size_t kPushNilTagAt = 18;

// `lua_pushvalue`, from lapi.c:
//
//   setobj2s(L, L->top, index2adr(L, idx));
//   api_incr_top(L);
//
// The copy is not a copy in this build: `TValue` carries a mark of its own at
// `+0x10`, so the value is moved with a 16-byte `movups` and an 8-byte `movsd`
// and then the mark is re-registered -- two `gcstate` compares against globals
// in `.data` and a store back into the same one.  The whole body is in the
// pattern because that tail is where the second and third agreements live: the
// global it *writes* on the barrier path and the global it *loads* on the nil
// path are the same address as the one `lua_pushnumber` loads, and a function
// that got either one wrong would be filling in the wrong field of every value
// it pushed.
constexpr const char* kLuaPushValueSig =
    "48 83 EC 28 4C 8B D1 E8 ?? ?? ?? ?? 49 8B 4A 18 0F 10 00 0F 11 01 "
    "F2 0F 10 48 10 F2 0F 11 49 10 48 8B 50 10 48 85 D2 74 23 "
    "83 3D ?? ?? ?? ?? 00 74 25 83 3D ?? ?? ?? ?? 00 75 1C "
    "48 89 15 ?? ?? ?? ?? 49 83 42 18 18 48 83 C4 28 C3 "
    "48 8B 05 ?? ?? ?? ?? 48 89 41 10 49 83 42 18 18 48 83 C4 28 C3";
constexpr size_t kPushValueIndex2AdrAt  = 0x07;
constexpr size_t kPushValueMarkStoreAt  = 0x3B;
constexpr size_t kPushValueMarkAt       = 0x4C;

// `lua_settop`, from lapi.c:
//
//   if (idx >= 0) {
//     while (L->top < L->base + idx) setnilvalue(L->top++);
//     L->top = L->base + idx;
//   }
//   else L->top += idx+1;
//
// The whole function is the pattern -- both halves, to the `ret` -- for a
// reason that is about evidence rather than about bytes: it is the one
// function of the six that calls nothing, so the mark is its only cross-check
// and the pattern has to carry the identification by itself.  Note what that
// costs: `index2adr` is *inlined* here, arithmetic and all, which is why the
// `movsxd`/`test`/`js` opening below is not the index2adr signature in a
// different order -- the signature needs its first six bytes contiguous and
// this function interleaves them.
//
// The negative half is the one the plugin uses: upstream's `pop(l, n)` is
// `setTop(l, -(n)-1)`, which is `inc rax; lea rcx,[rax+rax*2]; ...` at +0x61.
constexpr const char* kLuaSetTopSig =
    "48 63 C2 4C 8B C1 85 D2 78 57 48 8D 14 40 4C 8D 0C D5 00 00 00 00 "
    "48 8B 51 20 48 8B 49 18 4A 8D 04 0A 48 3B C8 73 31 45 33 D2 "
    "66 0F 1F 44 00 00 48 8D 41 18 49 89 40 18 "
    "48 8B 05 ?? ?? ?? ?? 48 89 41 10 44 89 51 08 "
    "49 8B 50 20 49 8B 48 18 4A 8D 04 0A 48 3B C8 72 D8 "
    "49 8D 04 11 49 89 40 18 C3 "
    "48 FF C0 48 8D 0C 40 49 8B 40 18 48 8D 0C C8 49 89 48 18 C3";
constexpr size_t kSetTopMarkAt = 0x38;

// `lua_getfield` and `lua_setfield`, from lapi.c, side by side because they
// are the same function twice:
//
//   lua_getfield:  t = index2adr(L, idx); k = luaS_newlstr(L, key, strlen);
//                  luaV_gettable(L, t, k, L->top);  L->top++;
//   lua_setfield:  t = index2adr(L, idx); k = luaS_newlstr(L, key, strlen);
//                  L->top--;  luaV_settable(L, t, k, L->top);
//
// The shared head is 0x48 bytes of identical instruction bytes -- same
// registers, same order, same stack slots -- so the two patterns differ only
// where the functions do: `lua_setfield` decrements the top (`sub r9, 0x18` at
// +0x48) and calls the walker that writes (`luaV_settable`), `lua_getfield`
// calls the one that reads (`luaV_gettable`) and pushes afterwards.  Their
// lengths differ by four bytes for the same reason: the push is `add ...,0x18`
// and the pop is `add ...,-0x18`, and both are the last instruction in the
// pattern.
//
// What is *not* checked, and is in the pattern anyway: both call `strlen` at
// +0x2C.  Two functions calling `strlen` is not evidence of anything -- every
// function in the image that touches a C string calls it -- so it is left as
// bytes rather than promoted to a claim.  The call at +0x3A is the interner,
// which *is* Lua's own, and that one is checked: the two must agree about it.
constexpr const char* kLuaGetFieldSig =
    "48 89 5C 24 08 48 89 74 24 10 57 48 83 EC 40 49 8B D8 48 8B F1 "
    "E8 ?? ?? ?? ?? 48 8B 15 ?? ?? ?? ?? 48 8B CB 48 89 54 24 30 48 8B F8 "
    "E8 ?? ?? ?? ?? 4C 8B C0 48 8B D3 48 8B CE E8 ?? ?? ?? ?? "
    "4C 8B 4E 18 4C 8D 44 24 20 48 8B D7 48 89 44 24 20 48 8B CE "
    "C7 44 24 28 04 00 00 00 E8 ?? ?? ?? ?? 48 83 46 18 18";
constexpr size_t kGetFieldIndex2AdrAt = 0x15;
constexpr size_t kGetFieldMarkAt      = 0x1A;
constexpr size_t kGetFieldInternAt    = 0x3A;
constexpr size_t kGetFieldVMAt        = 0x5B;

constexpr const char* kLuaSetFieldSig =
    "48 89 5C 24 08 48 89 74 24 10 57 48 83 EC 40 49 8B D8 48 8B F1 "
    "E8 ?? ?? ?? ?? 48 8B 15 ?? ?? ?? ?? 48 8B CB 48 89 54 24 30 48 8B F8 "
    "E8 ?? ?? ?? ?? 4C 8B C0 48 8B D3 48 8B CE E8 ?? ?? ?? ?? "
    "4C 8B 4E 18 4C 8D 44 24 20 49 83 E9 18 48 89 44 24 20 48 8B D7 "
    "C7 44 24 28 04 00 00 00 48 8B CE E8 ?? ?? ?? ?? 48 83 46 18 E8";
constexpr size_t kSetFieldIndex2AdrAt = 0x15;
constexpr size_t kSetFieldMarkAt      = 0x1A;
constexpr size_t kSetFieldInternAt    = 0x3A;
constexpr size_t kSetFieldVMAt        = 0x5F;

// `lua_pcall`, from lapi.c, down to the point where the call is made:
//
//   if (errfunc == 0) func = 0;
//   else { o = index2adr(L, errfunc); func = savestack(L, o); }
//   c.func = L->top - (nargs+1);
//   c.nresults = nresults;
//   status = luaD_pcall(L, f_call, &c, savestack(L, c.func), func);
//
// The first 0x29 bytes are the errfunc branch, and the `call index2adr` inside
// it is only there *because* the plugin passes 0 for `errfunc` -- the call is
// still emitted, and it is still a cross-check the compiler cannot skip.
//
// The `lea` at +0x49 is `f_call`, and it is the one address in this file that
// is checked twice over: the pattern names it by displacement, and the
// function it names has a signature of its own (`kFCallSig` below) that finds
// it independently.  Two routes to the same address is the strongest check
// this plugin has -- it is what `lua_tolstring` gets from `index2adr` -- and it
// is available here for nothing.
//
// Note where the pattern stops: at the call, not at the `cmp edi, -1` after
// it.  That tail is `luaD_pcall`'s return being checked against LUA_MULTRET
// and the stack being restored, and it says nothing about which function this
// is -- while the ten bytes of `sub r9, [rbx+0x48]` and `mov [rsp+0x30], r9`
// before the call say everything about what is being called.
constexpr const char* kLuaPcallSig =
    "48 89 5C 24 08 57 48 83 EC 40 41 8B F8 44 8B D2 48 8B D9 45 85 C9 "
    "75 04 33 C0 EB 0C 41 8B D1 E8 ?? ?? ?? ?? 48 2B 43 48 4C 8B 4B 18 "
    "41 8D 4A 01 48 63 D1 4C 8D 44 24 30 89 7C 24 38 48 89 44 24 20 "
    "48 8D 0C 52 48 C1 E1 03 48 8D 15 ?? ?? ?? ?? 4C 2B C9 48 8B CB "
    "4C 89 4C 24 30 4C 2B 4B 48 E8 ?? ?? ?? ??";
constexpr size_t kPcallIndex2AdrAt = 0x1F;
constexpr size_t kPcallFCallAt     = 0x49;

// How far into the setter `Register` ends in its calls are looked for is the
// same answer as above: the end the image states for that function, through
// `BodyOf` below.  Measured, that function is 0x9A bytes on all four releases,
// and the 0x100-byte window this replaced read 0x66 bytes of the function next
// to it -- §17.2's mistake, made here before §17.2 had a name.

// `f_call`, ldo.c's callback for `lua_pcall` -- twelve bytes with no `.pdata`
// entry of its own, because it is a leaf that ends in a tail jump:
//
//   luaD_call(L, c->func, c->nresults);
//
// It is here rather than in the analysis scripts's list of leads for the one
// reason anything is: `lua_pcall` needs something independent to be checked
// against, and this is the function it hands to `luaD_pcall`.  Which is also
// why a failure to find it is *not* a failure of `lua_pcall`'s binding -- see
// the comment on the check.
constexpr const char* kFCallSig =
    "44 8B 42 08 48 8B 12 E9 ?? ?? ?? ??";

// --- the frame registry ------------------------------------------------------
//
// `pushframe` is two functions deep in upstream and one and a half in the
// 64-bit client.  `lua_rawgeti` is still a function; `CScriptObject::getRefTable`
// is not -- and rather than write that down as a fact about the four releases
// in hand, the scan in `CheckIn` *uses* it: what it looks for is not the
// missing function but the forty-six places that carry its body inlined, and
// the one real function those places call.
//
// `lua_rawgeti`, from lapi.c:
//
//   TValue* o = index2adr(L, idx);
//   setobj2s(L, L->top, luaH_getnum(hvalue(o), n));
//   api_incr_top(L);
//
// Two calls, and the pattern is written around both of them: +0x0C is
// `index2adr`, which this file resolved before it went looking for this, and
// +0x17 is the table walker -- recorded rather than checked, because nothing
// here resolves it independently, and named so that a reader of the pattern
// knows which call is which.
//
// The rest of the function is read out of its extent rather than pinned by a
// further offset, and that is deliberate.  The mark's load is at +0x5D and its
// store at +0x4B: both inside the function's 115 bytes, neither inside these
// 24.  A constant apiece would be two numbers a release can move by one
// instruction with nothing to notice -- so the check asks the image for the
// extent instead and holds *every* rip-relative load and store in it to the
// mark.  Measured on all four releases: exactly one of each, at those two
// offsets, both naming the global `lua_pushnumber` reads at its own +4.
//
// That pair is the strongest thing this half of the file has, and it is what a
// drift onto `lua_rawseti` could not survive.  A setter takes its value off the
// stack: it copies the mark out of the TValue it is moving rather than loading
// the global and storing it back, so it has neither instruction.  Which is also
// why `lua_rawseti` is deliberately *not* bound: `getRefTable` does not need
// it, and the one place the plugin writes an array into a table --
// features/voice.cpp's `OpenTable`/`PushVoiceList` -- establishes the
// numeric-key and `setTable` idiom that `C_NamePlate.GetNamePlates()` is built
// with.
constexpr const char* kLuaRawGetISig =
    "40 53 48 83 EC 20 45 8B D0 48 8B D9 E8 ?? ?? ?? ?? 41 8B D2 48 8B 08 E8";
constexpr size_t kRawGetIIndex2AdrAt = 0x0C;
constexpr size_t kRawGetIWalkerAt    = 0x17;

// How far back from a `call lua_rawgeti` the frame-site walk looks.
//
// The four instructions it wants take 18 bytes at most and the guard adds 2 to
// 5, so this is sized from the measurement rather than rounded: the furthest
// byte the walk *uses* at any of the 46 sites on any of the four releases is
// 0x1C back from the call, and it is a guard.  The other side is measured too:
// the nearest `call lua_rawgeti` that belongs to *another* push is 0x2C bytes
// back from the closest of those sites (four sites have a neighbour inside
// 0x40), so a window that reached past 0x2C would start reading the push
// before this one -- bytes that describe a frame site exactly as well as this
// site's own do.  The window sits four bytes above what the walk needs and
// twelve below what would make it wrong.
constexpr size_t kFrameWalkWindow = 0x20;

// --- rows 36-39: the three lapi.c entries the methods need ------------------
//
// `lua_toboolean`, `lua_touserdata` and `lua_pushboolean`, and they are the
// first functions in this file that are identified by no call to anything the
// port has a name for.  The two readers call `index2adr`, which is an
// independent route; the writer calls nothing at all, and the mark is its only
// cross-check -- the same two kinds of evidence the stack block above uses.
//
// The bodies are small enough to be the whole pattern on all five releases,
// and each pattern pins what the Lua source says the function does:
//
//   * `lua_toboolean` is `!l_isfalse(o)`: nil is false, a boolean is its value,
//     and every other tag is true.  So the body tests the tag against 0 and 1
//     and reads the boolean's dword at +0, and the immediate 1 is the tag.
//   * `lua_touserdata` switches on the tag: light userdata (2) returns the
//     value, full userdata (7) returns it advanced by the Udata header --
//     `0x30` bytes in this 64-bit build, which the source spells
//     `rawuvalue(o) + 1`.  The two tag immediates and the advance are checked,
//     not just matched: they are the function's whole contract.
//   * `lua_pushboolean` is `setbvalue(top, b != 0)` and a top increment.  The
//     `setne` is the source's "ensure that true is 1", the mark load is the
//     same global `lua_pushnumber` names, and the tag store is the immediate 1.

// `lua_toboolean`, lapi.c: `index2adr`, then the two-tag test against nil and
// boolean, then the boolean's own value.
constexpr const char* kLuaToBooleanSig =
    "48 83 EC 28 E8 ?? ?? ?? ?? 8B 48 08 85 C9 74 ?? 83 F9 01 75 ?? "
    "83 38 00 74 ?? B8 01 00 00 00 48 83 C4 28 C3 33 C0 48 83 C4 28 C3";
constexpr size_t kToBooleanIndex2AdrAt = 0x04;
// The boolean tag, as the `cmp ecx, 1` immediate.  The pattern pins it; this is
// what proves the pattern and `kTBoolean` still agree.
constexpr size_t kToBooleanTagAt = 0x12;

// `lua_pushboolean`, lapi.c: the mark into the fresh TValue's +0x10 slot, the
// normalized boolean into +0, the tag 1 into +8, and the top advanced by the
// 24-byte TValue.
constexpr const char* kLuaPushBooleanSig =
    "48 8B 05 ?? ?? ?? ?? 4C 8B 41 18 49 89 40 10 33 C0 85 D2 "
    "41 C7 40 08 01 00 00 00 0F 95 C0 41 89 00 48 83 41 18 18 C3";
constexpr size_t kPushBooleanMarkAt = 0x00;
constexpr size_t kPushBooleanTagAt = 0x17;

// `lua_touserdata`, lapi.c: the tag switch with light userdata returning the
// value and full userdata returning it one `Udata` further on.
constexpr const char* kLuaToUserdataSig =
    "48 83 EC 28 E8 ?? ?? ?? ?? 8B 48 08 83 F9 02 74 ?? 83 F9 07 74 ?? "
    "33 C0 48 83 C4 28 C3 48 8B 00 48 83 C0 30 48 83 C4 28 C3 "
    "48 8B 00 48 83 C4 28 C3";
constexpr size_t kToUserdataIndex2AdrAt = 0x04;
constexpr size_t kToUserdataLightAt = 0x0E;
constexpr size_t kToUserdataTagAt = 0x13;
// `sizeof(Udata)` in this build: `rawuvalue(o) + 1`.  GCObject's header is
// eight bytes of link, eight of taint, a byte of tag and a byte of mark; the
// Udata tail is metatable, environment and length, three eight-byte fields.
constexpr uint8_t kUdataPayload = 0x30;
constexpr size_t kToUserdataPayloadAt = 0x23;

// --- reading the image -----------------------------------------------------

Api g_api;

// One unique match, or nullptr with `error` set.  Ambiguity is a refusal, not
// a coin toss: two matches means the pattern no longer identifies the thing it
// was written for, and picking either one is how a plugin ends up calling into
// an unrelated function that happens to start the same way.
// The "exactly one match, or refuse" rule now lives in src/common/pattern.cpp,
// because the client-object binding needs it too and a second copy of it is a
// second chance for the two to disagree about what counts as ambiguous.  This
// forwarder exists only to name this module's tool once.
uint8_t* Unique(uint8_t* text, size_t size, const char* sig, const char* name,
                std::string& error) {
    return pattern::Unique(text, size, sig, name, "docs/plugins/awesome_wotlk.md", error);
}

// Three functions here have two spellings across the release families --
// `luaL_checklstring`, `luaL_error` and `lua_pushstring` -- and this is the
// rule for a function that does: the one match has to be the *total* across the
// pair.  Trying the older spelling first and falling back to the newer would do
// two wrong things.  It would accept a release on which both match -- which
// means one of them is no longer a signature -- and it would never notice the
// older spelling starting to match somewhere else once the newer one exists.
//
// `newer` reports which spelling was found, so the log says what the image
// actually is rather than only that something was found.
uint8_t* UniqueEither(uint8_t* text, size_t size, const char* sig,
                      const char* sig_newer, const char* name, bool& newer,
                      std::string& error) {
    pattern::Signature older_sig, newer_sig;
    if (!pattern::Compile(sig, older_sig) ||
        !pattern::Compile(sig_newer, newer_sig)) {
        error = std::string("a ") + name + " signature failed to compile "
                "(internal error)";
        return nullptr;
    }
    std::vector<size_t> hits = pattern::Scan(text, size, older_sig);
    const std::vector<size_t> newer_hits = pattern::Scan(text, size, newer_sig);
    newer = hits.empty() && newer_hits.size() == 1;
    hits.insert(hits.end(), newer_hits.begin(), newer_hits.end());
    if (hits.empty()) {
        error = std::string(name) + " signature not found in either spelling "
                "-- the client layout has changed; re-derive it with "
                "docs/plugins/awesome_wotlk.md";
        return nullptr;
    }
    if (hits.size() > 1) {
        error = "the two " + std::string(name) + " spellings match " +
                std::to_string(hits.size()) + " places in total; refusing to "
                "guess";
        return nullptr;
    }
    return text + hits[0];
}

// Where a `call rel32` whose opcode sits at `at` lands.
uint8_t* CalledFrom(uint8_t* at) { return detour::RelativeTarget(at); }

// The first `int3` at or after `p`, or null if the section ends first.  This is
// where the compiler stops padding one function and starts the next, which is
// the only statement of a *leaf* function's length in the image itself --
// db_api.cpp's store window stops at the same byte for the same reason.  It is
// used for one function here, and that function is a leaf in the unwinder's
// sense as well as in the caller's: `tag_error` calls nothing and ends in a
// tail jump, so `.pdata` has no entry for it and this is what is left.  Every
// other bound in this file is `BodyOf` below, which asks the image rather than
// reading it.  Nothing here trusts this alone either: what it finds is the
// *last* instruction of a function whose body has no branch in it, and the byte
// it finds is then required to be the opcode of a jump rather than assumed to
// be.
uint8_t* FirstInt3(uint8_t* p, uint8_t* limit) {
    while (p < limit && *p != 0xCC) {
        ++p;
    }
    return p < limit ? p : nullptr;
}

// Where a function the plugin reads *calls* out of begins and ends, as the image
// states it -- `IMAGE_DIRECTORY_ENTRY_EXCEPTION`, the `.pdata` array x64
// Windows requires for every function that calls anything, because the unwinder
// needs it.  Both of the functions read this way here call other functions --
// the setter `Register` ends in calls `index2adr`, `luaH_set` and
// `luaC_barrierback`, and `luaL_argerror` calls `luaL_error`, which is the whole
// point of the check -- so neither can be a leaf, and a release whose table has
// no entry for one of them has changed something other than its padding.  That
// is why there is no window to fall back to.
//
// Both checks that use this were bounded by a byte window instead, and §17.2 is
// the measurement that retired that technique for row 10: "a count over a range
// that runs past the function is a count over somebody else's code".  The two
// here survived that pass because they ask a bookkeeping question rather than
// counting stores, and both of them run past their function by measurement: the
// setter is 0x9A bytes and was read for 0x100, `luaL_argerror` is 0xDA and was
// read for 0x200.  The 0x66 and 0x126 bytes that covered contain no call either
// check looks for -- today, on these four releases, which is the kind of
// "correct" a window is: an answer about whatever the linker put next.
//
// The image's answer is held to the two things `image::FunctionExtent`'s own
// comment says it assumes and that its callers must check: the extent begins
// where something else independently says the function begins, and it ends on a
// `ret`.  An extent that fails either is an extent that has drifted or a chain
// that was followed wrongly, and neither is a range to count inside.
//
// Named `Extent` rather than `Body` because `luaapi::Body` is now the *public*
// check surface's answer -- a pair of `const uint8_t*` a caller supplies to
// `CheckIn` -- and two types with one name, one of them in this anonymous
// namespace, is a reading trap rather than a compile error.
struct Extent {
    uint8_t* begin = nullptr;
    uint8_t* end = nullptr;
};

// The extent the exception directory states for the function beginning at `p`,
// with no claim about how the function ends.  `BodyOf` is this plus the claim;
// they are separate because the luaL_error route reads the end of a function
// that forwards with a tail jump, and a function that forwards has no `ret`.
bool ExtentOf(const uint8_t* p, uint8_t* text, size_t size, Extent& out) {
    if (p < text || p >= text + size) {
        return false;
    }
    image::Extent extent;
    if (!image::FunctionExtent(p, extent)) {
        return false;
    }
    if (extent.begin != p || extent.end <= extent.begin ||
        extent.end > text + size) {
        return false;
    }
    // The exception directory states addresses, not mutability.  `.text` is a
    // `uint8_t*` here because the hook layer writes to it, so this is giving
    // back a const the table's type added rather than granting one.
    out.begin = const_cast<uint8_t*>(extent.begin);
    out.end = const_cast<uint8_t*>(extent.end);
    return true;
}

bool BodyOf(const uint8_t* p, uint8_t* text, size_t size, Extent& out) {
    Extent extent;
    if (!ExtentOf(p, text, size, extent) || extent.end[-1] != 0xC3) {
        return false;
    }
    out = extent;
    return true;
}

int32_t Disp32At(uint8_t* at) {
    int32_t v;
    memcpy(&v, at, sizeof(v));
    return v;
}

// The instruction form every rip-relative operand in this file is read from:
// a three-byte opcode (`48 8D 0D`, `48 8B 05`, `48 8B 15`, `48 89 15`) and a
// four-byte displacement.  RIP is measured from the end of the instruction,
// hence the total.
//
// One constant rather than one per call site, because the call sites are now
// eight: `index2adr` and `lua_type` naming `luaO_nilobject`, and six functions
// naming the mark.  Eight chances to write the length as 6 or 8 and get an
// address that is plausible and wrong is not a margin worth keeping.
constexpr size_t kRipForm = 7;

// Where the rip-relative operand whose opcode sits at `at` points.
uint8_t* RipTarget(uint8_t* at) { return at + kRipForm + Disp32At(at + 3); }

// --- reading the frame sites ------------------------------------------------
//
// Four helpers and a walk, all of them reading a buffer the *caller* owns --
// `CheckIn` below works on whatever `.text` the host hands it, which is what
// makes it testable without a Waystone.exe (see the header).  That is the one
// difference from the rest of this file, and it is why the pointers here are
// `const uint8_t*` and the four helpers above are not: the resolver writes
// into the image's code, the check only reads it.

// A number as lowercase hex.  Four other modules of this plugin keep their own
// copy of this ten-line function in their own anonymous namespace rather than
// share one; it is cheaper to read than a dependency, and the alternative --
// `std::to_string` behind a `0x` -- prints decimal, which is not a thing a
// reader can hold against a disassembly.
std::string Hex(uint64_t v) {
    static const char kDigits[] = "0123456789abcdef";
    std::string out;
    do {
        out.insert(out.begin(), kDigits[v & 0xF]);
        v >>= 4;
    } while (v != 0);
    return "0x" + out;
}

// Where a `call rel32` whose opcode sits at `at` lands.  `CalledFrom` above is
// the same arithmetic for the mutable pointers `Resolve` holds.
const uint8_t* TargetOf(const uint8_t* at) {
    int32_t rel = 0;
    memcpy(&rel, at + 1, sizeof(rel));
    return at + 5 + rel;
}

// Where the rip-relative operand whose opcode sits at `at` points; `kRipForm`
// above is the same 7.
const uint8_t* RipTargetOf(const uint8_t* at) {
    int32_t disp = 0;
    memcpy(&disp, at + 3, sizeof(disp));
    return at + kRipForm + disp;
}

// How many `call rel32` instructions in `body` land on `target`.  The `E8`
// bytes that are operands of other instructions -- and a 368-byte function has
// several -- resolve to addresses that are nothing, and nothing is not what is
// being counted.
size_t CallsIn(const Body& body, const uint8_t* target) {
    size_t calls = 0;
    for (const uint8_t* p = body.begin; p + 5 <= body.end; ++p) {
        if (*p == 0xE8 && TargetOf(p) == target) {
            ++calls;
        }
    }
    return calls;
}

// The test of an object's reference count at `at`, as its length in bytes, with
// the displacement it compares written to `offset`.  Zero when there is no test
// there.
//
// The count sits at a fixed displacement from the object and the *register* is
// the compiler's choice, and that is the whole shape of this: five spellings
// across the four releases -- `83 7B 08 00` ([rbx+8]), `83 78 08 00` ([rax+8]),
// `83 7F 08 00` ([rdi+8]), `44 39 76 08` ([rsi+8] against r14d) and
// `39 5D 08` ([rbp+8] against ebx) -- two encodings and one displacement.  So
// the check requires the displacement, accepts either encoding, and *reports*
// which displacement it saw, to be held unanimous afterwards.
//
// The asymmetry between the two encodings is real and is not papered over.  The
// immediate form is required to compare against zero, because the zero is there
// in the instruction and can be read.  The register forms can only be read as
// "a comparison of that dword": which register holds the zero is a dataflow
// question, and it is the one the compiler had cleared earlier in the same
// block (r14d, ebx).  A check that followed that back would be a different,
// much larger thing than this one, and this one is what the measurement
// supports.
//
// `branch` is what separates the two places this is used.  At a frame site the
// test is the guard of a call four instructions later, and the compiler emits
// the branch immediately after it: measured, all 46 sites of the older
// releases and all 47 of the newer ones are a short `jne`, which is why the
// sites can be held to that.  In the registrar's own body the same test opens
// the function and its branch is a `0F 85 rel32` after a `mov rbp, rdx`, so a
// rule that required the branch there would find nothing at all -- which is how
// this parameter came to exist.
//
// `base` is the register the test is read through -- the low three bits of the
// ModRM byte, since the REX prefix this accepts has no B bit.  It is what lets
// FrameWalkAt notice a site that computes the registrar's argument through an
// interior pointer rather than handing over the object the test was read from.
//
// `compare_register` says whether the register forms count.  At a frame site
// they do: two of the five measured spellings are register forms.  In the
// registrar's own body they do not, because there the test is a compare against
// a literal zero on every measured release, and a register form is the one
// shape a byte scan can misread out of another instruction's operand.  build-9
// is the release that proves it: `mov qword ptr [rip+0x956e39], 0` is encoded
// `48 C7 05 39 6E 95 00 00 00 00 00`, and starting three bytes in, `39 6E 95`
// reads as `cmp [rsi+0x95], ebp`.  It is not an instruction, and a body check
// that accepted register forms failed the release on it.
size_t RefCountTestAt(const uint8_t* at, const uint8_t* limit, bool branch,
                      bool compare_register, size_t& offset, int& base) {
    const uint8_t* p = at;
    if (p < limit && (*p & 0xF8) == 0x40 && (*p & 0x08) == 0) {
        ++p;  // a REX without the width bit; `48` would be a 64-bit compare
    }
    if (p + 4 > limit) {
        return 0;
    }
    const uint8_t modrm = p[1];
    if (*p == 0x83) {
        // cmp r/m32, imm8 -- /7, and the immediate is the zero being compared
        if ((modrm & 0xC0) == 0x40 && (modrm & 0x38) == 0x38 &&
            (modrm & 0x07) != 0x04 && p[3] == 0x00) {
            if (!branch) {
                offset = p[2];
                base = modrm & 0x07;
                return static_cast<size_t>(p + 4 - at);
            }
            if (p + 5 <= limit && p[4] >= 0x70 && p[4] <= 0x7F) {
                offset = p[2];
                base = modrm & 0x07;
                return static_cast<size_t>(p + 5 - at);
            }
        }
        return 0;
    }
    if (*p == 0x39 || *p == 0x3B) {
        // cmp r/m32, r32 -- mod 01, so there is a displacement to read
        if (!compare_register) {
            return 0;
        }
        if ((modrm & 0xC0) == 0x40 && (modrm & 0x07) != 0x04) {
            if (!branch) {
                offset = p[2];
                base = modrm & 0x07;
                return static_cast<size_t>(p + 3 - at);
            }
            if (p + 4 <= limit && p[3] >= 0x70 && p[3] <= 0x7F) {
                offset = p[2];
                base = modrm & 0x07;
                return static_cast<size_t>(p + 4 - at);
            }
        }
    }
    return 0;
}

// What one accepted frame site says.
struct FrameSite {
    const uint8_t* registrar = nullptr;  // the `call` at the site, resolved
    size_t refOffset = 0;                // `mov r8d, [obj+disp8]` -- lua_ref_
    size_t refCountOffset = 0;           // the guard's `[obj+disp8]`
    bool guarded = false;                // whether there was a guard at all
};

// The four-step walk backwards from a `call lua_rawgeti` at `call`.
//
// The rule is a rule about distance from the call, not about the function
// containing it -- see the header on why the census is of sites rather than of
// functions.  In order, walking back:
//
//   1. `BA F0 D8 FF FF` -- `mov edx, -10000`.  The bytes are built from
//      `kRegistryIndex` rather than written out here, so that the image is
//      being held to the constant the plugin ships instead of to a copy of
//      itself.
//   2. `44 8B` with a disp8 -- `mov r8d, [obj+disp]`, upstream.  The load
//      is 32 bits because the field is an `int` in upstream's own headers;
//      a release that widened it is a release this refuses to guess about,
//      which is what those two fixed bytes say.
//   3. an `E8` whose target is *not* this lua_rawgeti -- `call registerObj`.
//      The exclusion is the walk saying which call it means, and the four
//      releases do not need it: measured, deleting it changes nothing -- the
//      same 46 sites name the same registrar -- because at every one of them
//      the nearest *other* `call lua_rawgeti` is 0x2C bytes back or further.
//      The shape it is written for does occur, at two of the other 126 calls,
//      and both are refused either way.
//   4. `33 D2` -- `xor edx, edx`, the registrar's `name` argument.  Null at all
//      46 sites: the inlined sequence has no name to give, which is why the
//      plugin's `PushFrame` passes null too.
//
// and then the guard, which none of the four implies: a test of upstream
// count of the object whose reference is about to be pushed, so that a frame
// nobody has registered is registered first.  It is found by bytes anywhere in
// the window rather than by decoding from the window's start, because the
// window starts at an `E8` minus 0x20 and that is not an instruction boundary.
//
// The guard and upstream are read from the object's fields, but the
// registrar is handed a register, and the compiler may hand it an *interior*
// pointer when the registered object is embedded in a larger one.  At one site
// in build-8 and build-9 the sequence is `lea rcx, [rdi-0x38]` before the
// call and `mov r8d, [rdi-0x2c]` after it, so the raw displacements (0xd0 and
// 0xd4) are measured from rdi while PushFrame's are measured from the object
// the registrar receives; relative to that object they are +0x8 and +0xc, as
// at every other site.  So when the last `lea rcx, [base+disp8]` before the
// registrar call shares its base register with both reads, the two
// displacements are shifted by the lea's displacement.  All three registers
// have to agree: an ordinary site hands over the same object with `mov rcx,
// reg` and has no lea to shift by, and shifting its correct displacement would
// move it off the field.
bool FrameWalkAt(const uint8_t* call, const Code& code, FrameSite& out) {
    const uint8_t* const text = code.text;
    const uint8_t* const lo =
        static_cast<size_t>(call - text) > kFrameWalkWindow
            ? call - kFrameWalkWindow
            : text;

    uint8_t index_move[5] = {0xBA, 0x00, 0x00, 0x00, 0x00};
    memcpy(index_move + 1, &kRegistryIndex, sizeof(kRegistryIndex));

    const uint8_t* index = nullptr;
    for (const uint8_t* p = lo; p + 5 <= call; ++p) {
        if (memcmp(p, index_move, 5) == 0) {
            index = p;
        }
    }
    if (index == nullptr) {
        return false;
    }

    const uint8_t* ref = nullptr;
    int ref_base = -1;
    for (const uint8_t* p = lo; p + 4 <= index; ++p) {
        if (p[0] != 0x44 || p[1] != 0x8B) {
            continue;
        }
        const uint8_t modrm = p[2];
        if ((modrm & 0xC0) == 0x40 && (modrm & 0x38) == 0x00 &&
            (modrm & 0x07) != 0x04) {
            ref = p;
            out.refOffset = p[3];
            ref_base = modrm & 0x07;
        }
    }
    if (ref == nullptr) {
        return false;
    }

    const uint8_t* registrar = nullptr;
    for (const uint8_t* p = lo; p + 5 <= ref; ++p) {
        if (p[0] == 0xE8 && TargetOf(p) != code.rawGetI) {
            registrar = p;
        }
    }
    if (registrar == nullptr) {
        return false;
    }

    const uint8_t* cleared = nullptr;
    for (const uint8_t* p = lo; p + 2 <= registrar; ++p) {
        if (p[0] == 0x33 && p[1] == 0xD2) {
            cleared = p;
        }
    }
    if (cleared == nullptr) {
        return false;
    }

    out.registrar = TargetOf(registrar);

    // The *first* candidate in the window is taken -- the furthest back -- and
    // the caller holds every site to the displacement it reported.  A candidate
    // that is not a comparison would have to encode the same displacement as
    // the real guard to survive that, and one that encodes a different
    // displacement is a refusal rather than a silent choice between two
    // answers.
    int count_base = -1;
    for (const uint8_t* p = lo; p < registrar; ++p) {
        size_t offset = 0;
        int base = -1;
        if (RefCountTestAt(p, registrar, true, true, offset, base) != 0) {
            out.refCountOffset = offset;
            count_base = base;
            out.guarded = true;
            break;
        }
    }

    // The interior-pointer shift, taken only when the lea and both reads name
    // the same base register.  See the note above on why it must be all three.
    if (out.guarded) {
        int interior_base = -1;
        int8_t shift = 0;
        for (const uint8_t* p = lo; p + 4 <= registrar; ++p) {
            if (p[0] == 0x48 && p[1] == 0x8D && (p[2] & 0xF8) == 0x48 &&
                (p[2] & 0x07) != 0x04) {
                interior_base = p[2] & 0x07;
                shift = static_cast<int8_t>(p[3]);
            }
        }
        if (interior_base >= 0 && ref_base == interior_base &&
            count_base == interior_base) {
            out.refOffset = static_cast<uint8_t>(
                static_cast<int>(out.refOffset) - static_cast<int>(shift));
            out.refCountOffset = static_cast<uint8_t>(
                static_cast<int>(out.refCountOffset) - static_cast<int>(shift));
        }
    }
    return true;
}

// `CheckIn` takes a plain function pointer -- a capture would make it something
// other than one -- and `BodyOf` needs to be told which image it is reading.
// So the two values travel the way `g_api` above does: set for the length of
// one call, on one thread, by the one caller.  The alternative was to hand the
// check an image, and an image is exactly what it must not need, since the
// point of the split is that the check can run without one.
uint8_t* extent_text = nullptr;
size_t extent_size = 0;

bool LookupBody(const uint8_t* at, Body& out) {
    Extent extent;
    if (extent_text == nullptr || !BodyOf(at, extent_text, extent_size, extent)) {
        return false;
    }
    out.begin = extent.begin;
    out.end = extent.end;
    return true;
}

}  // namespace

const Api& Get() { return g_api; }
bool Resolve(const FromRegister& from_register, std::string& error) {
    void* const pushStringFromRegister = from_register.push_string;
    uint8_t* text = nullptr;
    size_t size = 0;
    if (!pattern::CodeSection(text, size)) {
        error = "could not locate the host .text section";
        return false;
    }

    // --- index2adr, which everything else is checked against ----------------
    uint8_t* index2adr = Unique(text, size, kIndex2AdrSig, "index2adr", error);
    if (index2adr == nullptr) {
        return false;
    }

    // luaO_nilobject is not called, only named: it is the fallback slot
    // index2adr returns for an out-of-range index, and it lives in Lua's own
    // data.  Resolving it proves the displacement inside index2adr still reads
    // what it should -- a target *inside* .text would mean the resolution
    // above landed somewhere else entirely.
    //
    // Kept rather than logged and dropped, because `lua_type` names the same
    // symbol from a different function and the two have to agree.
    uint8_t* nilobject = nullptr;
    {
        nilobject = RipTarget(index2adr + kIndex2AdrNilAt);
        if (nilobject >= text && nilobject < text + size) {
            error = "index2adr's luaO_nilobject displacement resolves into "
                    ".text; the signature matched the wrong place";
            return false;
        }
        wslog::Info("luaapi: index2adr %p, luaO_nilobject %p",
                    static_cast<void*>(index2adr), static_cast<void*>(nilobject));
    }

    // --- lua_tolstring, checked against index2adr ---------------------------
    uint8_t* tolstring = Unique(text, size, kLuaToLstringSig, "lua_tolstring", error);
    if (tolstring == nullptr) {
        return false;
    }
    if (CalledFrom(tolstring + kToLstringIndex2Adr1) != index2adr ||
        CalledFrom(tolstring + kToLstringIndex2Adr2) != index2adr) {
        error = "the lua_tolstring signature matched a function that does not "
                "call the index2adr found independently; refusing";
        return false;
    }

    // --- luaL_checklstring, checked against lua_tolstring -------------------
    //
    // Two spellings, one function; the rule for the pair is in `UniqueEither`.
    // The cross-check below is what makes the tag immediate more than a byte
    // match: whichever spelling was found must call the lua_tolstring that was
    // found independently.
    bool checklstring_newer = false;
    uint8_t* checklstring = UniqueEither(text, size, kLuaLCheckLstringSig,
                                         kLuaLCheckLstringSigNewer,
                                         "luaL_checklstring",
                                         checklstring_newer, error);
    if (checklstring == nullptr) {
        return false;
    }
    wslog::Info("luaapi: luaL_checklstring %p (%s spelling)",
                static_cast<void*>(checklstring),
                checklstring_newer ? "newer" : "older");
    if (CalledFrom(checklstring + kCheckLstringToLstring) != tolstring) {
        error = "the luaL_checklstring signature matched a function that does "
                "not call the lua_tolstring found independently; refusing";
        return false;
    }

    // --- lua_type, checked against index2adr and luaO_nilobject -------------
    //
    // Verified, not bound.  It is here because `luaL_checktype` below is
    // identified *by calling it*, and a cross-check against a function that was
    // itself only pattern-matched proves nothing.  Order matters: this has to
    // resolve before checktype, or checktype's check has nothing to check
    // against.
    uint8_t* luatype = Unique(text, size, kLuaTypeSig, "lua_type", error);
    if (luatype == nullptr) {
        return false;
    }
    if (CalledFrom(luatype + kLuaTypeIndex2AdrAt) != index2adr) {
        error = "the lua_type signature matched a function that does not call "
                "the index2adr found independently; refusing";
        return false;
    }
    {
        uint8_t* theirs = RipTarget(luatype + kLuaTypeNilAt);
        if (theirs != nilobject) {
            error = "lua_type and index2adr name different luaO_nilobject "
                    "addresses; one of the two was read wrong";
            return false;
        }
    }

    // --- luaL_checktype, checked against lua_type ---------------------------
    uint8_t* checktype = Unique(text, size, kLuaLCheckTypeSig, "luaL_checktype",
                                error);
    if (checktype == nullptr) {
        return false;
    }
    if (CalledFrom(checktype + kCheckTypeLuaTypeAt) != luatype) {
        error = "the luaL_checktype signature matched a function that does not "
                "call the lua_type found independently; refusing";
        return false;
    }

    // --- luaL_error, reached the long way round from luaL_checktype --------
    //
    // The pattern above is the identity; this is the *witness*, and it is the
    // same kind of witness index2adr is for lua_tolstring -- a function found
    // on its own, which the candidate must then be shown to call.  The route is
    // three hops and every one of them is a fact about Lua 5.1's lauxlib rather
    // than about this client:
    //
    //   luaL_checktype --call--> tag_error --jmp--> luaL_argerror --call--> luaL_error
    //
    // Hop one is arithmetic on the signature's own length, because the call to
    // tag_error is its last instruction.  tag_error is a hundred bytes with no
    // branch anywhere in it, which is what makes hop two a walk to the next
    // `int3` and a look at the five bytes before it: a function with no branch
    // ends at its last instruction, and the compiler pads after it.  Hop three
    // asks the question the whole route exists to ask -- lauxlib's
    // luaL_argerror is the one function whose entire job is to raise about an
    // argument, it raises by calling luaL_error, and one of those calls has to
    // land on the candidate.
    //
    // Hop three is written two ways.  The compiler that built the older
    // releases inlined luaL_typerror into tag_error, so tag_error's tail jump
    // lands on luaL_argerror itself.  The newer one emits luaL_typerror as a
    // function of its own: tag_error's tail jump lands on *it*, and its last
    // instruction is another tail jump into luaL_argerror.  A function that
    // calls the candidate nowhere in its own body and ends on a jump has not
    // raised -- it has forwarded -- so that jump is followed once more.  Once,
    // not in a loop: the claim is "this is the function that raises", and a
    // chain of forwards would be a walk with no destination.
    //
    // A walk that cannot be *made* is not a failure.  If a release compiles
    // tag_error so that its tail is not a jump, or pads it differently, then
    // the second route is unavailable rather than wrong: the pattern's answer
    // stands and the log says so -- the distinction lua_pushstring's two routes
    // already make.  A walk that succeeds and *disagrees* is a refusal of the
    // binding: one of the two readings is misreading the image and there is
    // nothing left to prefer between them, so the entry stays null.
    //
    // Losing `luaL_error` costs one function and not the bridge, which is why
    // it sits in the tier of `lua_tonumber` and `lua_createtable` rather than
    // of `index2adr`.  Class D's `GetItemInfoInstant` is its only caller, and
    // upstream raises `Invalid itemID` from it; a port that cannot raise
    // declines to register that one function instead of accepting the id and
    // staying quiet.  `Api::raiseReady()` is what makes that decision.
    std::string lualerror_problem;
    bool lualerror_newer = false;
    uint8_t* lualerror = UniqueEither(text, size, kLuaLErrorSig,
                                      kLuaLErrorSigNewer, "luaL_error",
                                      lualerror_newer, lualerror_problem);
    if (lualerror == nullptr) {
        wslog::Warn("luaapi: %s; GetItemInfoInstant will not be registered, "
                    "since `Invalid itemID` has no other spelling here",
                    lualerror_problem.c_str());
    } else {
        uint8_t* const call = checktype + kCheckTypeTagErrorAt;
        uint8_t* tag_error = *call == 0xE8 ? CalledFrom(call) : nullptr;
        uint8_t* argerror = nullptr;
        if (tag_error != nullptr && tag_error >= text && tag_error < text + size) {
            uint8_t* const end = FirstInt3(tag_error, text + size);
            if (end != nullptr && end - tag_error >= 5 && end[-5] == 0xE9) {
                argerror = CalledFrom(end - 5);
            }
        }
        // The forwarding hop, taken only where the image says enough to take
        // it: the first target's own extent, no call to the candidate anywhere
        // in it, and a tail jump as its last instruction.  A body that cannot
        // be read leaves `argerror` alone and falls through to the warning
        // below, the same tier as a tag_error with no tail jump at all.
        Extent forwarded;
        if (argerror != nullptr && argerror >= text && argerror < text + size &&
            ExtentOf(argerror, text, size, forwarded) &&
            forwarded.end - forwarded.begin >= 5 &&
            forwarded.end[-5] == 0xE9) {
            bool raises = false;
            for (uint8_t* p = forwarded.begin; p + 5 <= forwarded.end; ++p) {
                if (*p == 0xE8 && CalledFrom(p) == lualerror) {
                    raises = true;
                    break;
                }
            }
            if (!raises) {
                uint8_t* const hop = CalledFrom(forwarded.end - 5);
                if (hop >= text && hop < text + size) {
                    argerror = hop;
                    wslog::Info("luaapi: tag_error forwards through "
                                "luaL_typerror in this build; luaL_argerror is "
                                "%p", static_cast<void*>(argerror));
                }
            }
        }
        Extent body;
        if (argerror == nullptr || argerror < text || argerror >= text + size) {
            wslog::Warn("luaapi: luaL_error is identified by its own body only -- "
                        "the route through tag_error and luaL_argerror could not "
                        "be walked in this build");
        } else if (!BodyOf(argerror, text, size, body)) {
            // The tier §5.2 gives a route that cannot be *made*: the pattern's
            // answer stands and the log says why the second one is missing.  A
            // window here would answer the question with the next function's
            // bytes, which is the failure this branch exists to refuse to make.
            wslog::Warn("luaapi: luaL_error is identified by its own body only -- "
                        "the image does not state where the luaL_argerror this "
                        "route found (%p) ends, or states an extent that does "
                        "not begin there and end on a `ret`",
                        static_cast<void*>(argerror));
        } else {
            size_t calls = 0;
            for (uint8_t* p = body.begin; p + 5 <= body.end; ++p) {
                if (*p == 0xE8 && CalledFrom(p) == lualerror) {
                    ++calls;
                }
            }
            if (calls == 0) {
                wslog::Warn("luaapi: the luaL_error signature matched a function "
                            "that the luaL_argerror found independently does not "
                            "call anywhere in its own 0x%zX bytes; treating it "
                            "as unresolved rather than raising into it",
                            static_cast<size_t>(body.end - body.begin));
                lualerror = nullptr;
            } else {
                wslog::Info("luaapi: luaL_error agreed by both routes (%p): "
                            "luaL_argerror at %p calls it %zu time(s) in its own "
                            "0x%zX bytes (.pdata)",
                            static_cast<void*>(lualerror),
                            static_cast<void*>(argerror), calls,
                            static_cast<size_t>(body.end - body.begin));
            }
        }
    }

    // --- lua_pushnumber -----------------------------------------------------
    uint8_t* pushnumber = Unique(text, size, kLuaPushNumberSig, "lua_pushnumber", error);
    if (pushnumber == nullptr) {
        return false;
    }
    // The pattern already pins the tag as a literal, so this only proves the
    // pattern and the tag table still agree.  If Lua's type numbering ever
    // changed, the pattern would have been edited to match and this is what
    // notices that the table was not.
    {
        const uint32_t tag = static_cast<uint32_t>(Disp32At(pushnumber + kPushNumberTagAt));
        if (tag != kTagNumber) {
            error = "lua_pushnumber stores type tag " + std::to_string(tag) +
                    ", expected number (" + std::to_string(kTagNumber) + ")";
            return false;
        }
    }

    // The mark, read out of *this* function's body and held for the six
    // below.  `lua_pushnumber` is where it is read from because its pattern is
    // the one that pins the instruction's position: the load is the second
    // instruction of the signature, so a match guarantees that what sits at
    // `kPushNumberMarkAt` is that load.  Every other function's agreement is
    // then a comparison against a fact rather than two offsets that happen to
    // coincide.
    //
    // Deliberately *not* read from `lua_pushstring`, which would have been the
    // obvious choice: the bridge may have overridden that address with the
    // function `Register` calls, and if the two routes disagreed, the plugin
    // would be reading the mark out of a body it never matched.
    uint8_t* const mark = RipTarget(pushnumber + kPushNumberMarkAt);

    // --- lua_pushstring, and the agreement check ----------------------------
    bool pushstring_newer = false;
    uint8_t* pushstring = UniqueEither(text, size, kLuaPushStringSig,
                                       kLuaPushStringSigNewer, "lua_pushstring",
                                       pushstring_newer, error);
    if (pushstring == nullptr) {
        return false;
    }
    if (pushstring_newer) {
        wslog::Info("luaapi: lua_pushstring %p (newer spelling)",
                    static_cast<void*>(pushstring));
    }
    if (pushStringFromRegister != nullptr && pushStringFromRegister != pushstring) {
        // Not fatal.  The derived address is the one the client's own
        // registration path calls, which is a stronger claim than any pattern;
        // so it wins, and the disagreement is recorded because it means one of
        // the two readings is wrong and that is worth knowing before the next
        // release makes it matter.
        wslog::Warn("luaapi: lua_pushstring resolved two ways and they "
                    "disagree -- Register calls %p, the signature found %p; "
                    "using the former",
                    pushStringFromRegister, static_cast<void*>(pushstring));
        pushstring = static_cast<uint8_t*>(pushStringFromRegister);
    } else if (pushStringFromRegister != nullptr) {
        wslog::Info("luaapi: lua_pushstring agreed by both routes (%p)",
                    static_cast<void*>(pushstring));
    }

    // --- the two that a release may lose without taking the rest down -------
    //
    // Everything below is used by features that put a *table* in the client's
    // globals, and by nothing class O registers.  So a failure here is logged
    // and left null rather than returned: a release that moved
    // `lua_createtable` has not moved `lua_pushstring`, and a resolver that
    // aborts on the first thing it cannot find takes six working functions
    // down with one broken one.
    //
    // That is not a weaker reading of "refuse rather than guess".  The refusal
    // is still `pattern::Unique`'s -- one match or none, never a plausible
    // neighbour.  What is being refused here is a different thing: refusing to
    // let a missing *capability* be reported as a missing *bridge*.  What
    // keeps the degradation visible is `Api::tablesReady()`, which is what
    // every caller of these two actually checks.
    std::string table_problem;
    std::string number_problem;

    // The tag check is the same idea as lua_pushnumber's and for the same
    // reason: the pattern already pins the immediate, so what this proves is
    // that the pattern and the tag table still agree.  What it adds over that
    // one is the *pair* -- a release that moved this pattern onto
    // `lua_pushcclosure` would store 6 here, and 6 is the number that means
    // "function".  A port that built its tables out of closures would find out
    // when an addon indexed them.
    uint8_t* createtable = Unique(text, size, kLuaCreateTableSig,
                                  "lua_createtable", table_problem);
    if (createtable == nullptr) {
        wslog::Warn("luaapi: %s; no feature can put a table in the client's "
                    "globals", table_problem.c_str());
    } else {
        const uint32_t tag =
            static_cast<uint32_t>(Disp32At(createtable + kCreateTableTagAt));
        if (tag != kTagTable) {
            wslog::Warn("luaapi: lua_createtable stores type tag %u, expected "
                        "table (%u); treating it as unresolved rather than "
                        "building a table out of it",
                        tag, static_cast<unsigned>(kTagTable));
            createtable = nullptr;
        }
    }

    // `lua_tonumber`, checked against index2adr.  Its two siblings --
    // `lua_tointeger` and `lua_isnumber` -- open identically, so the check
    // that it calls the independently found index2adr and the check on the
    // hit path below are between them what says which of the three this is.
    uint8_t* tonumber = Unique(text, size, kLuaToNumberSig, "lua_tonumber",
                               number_problem);
    if (tonumber == nullptr) {
        wslog::Warn("luaapi: %s; Lua functions that take a number will read "
                    "their defaults instead", number_problem.c_str());
    } else if (CalledFrom(tonumber + kToNumberIndex2AdrAt) != index2adr) {
        wslog::Warn("luaapi: the lua_tonumber signature matched a function that "
                    "does not call the index2adr found independently; treating "
                    "it as unresolved");
        tonumber = nullptr;
    } else if (memcmp(tonumber + kToNumberHitAt, kToNumberHit,
                      sizeof(kToNumberHit)) != 0) {
        // Belt and braces on the one branch that separates this function from
        // its two siblings.  The pattern carries the displacement, so a match
        // already implies the target; reading it back is what turns "implies"
        // into "reports the address", and it is the byte that would move first
        // if a release emitted `lua_tointeger` a little differently.
        wslog::Warn("luaapi: the lua_tonumber signature's hit path is not "
                    "`movsd xmm0, [rax]`; this may be lua_tointeger or "
                    "lua_isnumber, so it is treated as unresolved");
        tonumber = nullptr;
    }

    // --- the stack, and the calls row 10 makes ------------------------------
    //
    // Six more in the same tier as the two above, and for the same reason:
    // row 10's Lua half is their only user, and a release that recompiled
    // `lua_pcall` has not moved `index2adr`.
    //
    // Every one of them is checked against one or both of two things that no
    // pattern can state for itself:
    //
    //   * the `index2adr` found on its own -- four of the six take an index,
    //     and `lua_settop`, which inlines the arithmetic instead of calling
    //     it, is the one that cannot be checked this way;
    //   * the mark read out of `lua_pushnumber` -- the global every one of
    //     these copies into a fresh TValue's `+0x10` slot.
    //
    // `callReady()` gates all six together, so any single failure below costs
    // the whole of `/interact`.  They are logged separately anyway, because
    // which one went missing is the thing a reader needs to know.
    std::string stack_problem;

    // lua_pushnil: four instructions, no calls, and the mark is therefore the
    // whole of its cross-check.  What the tag check adds is the same thing it
    // adds for lua_pushnumber -- the pattern and the constant table agreeing
    // about what the immediate means.
    uint8_t* pushnil = Unique(text, size, kLuaPushNilSig, "lua_pushnil",
                              stack_problem);
    if (pushnil == nullptr) {
        wslog::Warn("luaapi: %s; a call with no argument cannot be built, so "
                    "there is no `/interact`", stack_problem.c_str());
    } else if (RipTarget(pushnil + kPushNilMarkAt) != mark) {
        wslog::Warn("luaapi: the lua_pushnil signature names %p as the mark and "
                    "lua_pushnumber names %p; one of the two was read wrong, so "
                    "neither is used",
                    static_cast<void*>(RipTarget(pushnil + kPushNilMarkAt)),
                    static_cast<void*>(mark));
        pushnil = nullptr;
    } else {
        const uint32_t tag =
            static_cast<uint32_t>(Disp32At(pushnil + kPushNilTagAt));
        if (tag != static_cast<uint32_t>(kTNil)) {
            wslog::Warn("luaapi: the lua_pushnil signature stores type tag %u, "
                        "and kTNil is %d; the pattern and the constant table "
                        "have drifted apart", tag, kTNil);
            pushnil = nullptr;
        }
    }

    // lua_pushvalue, against index2adr and against the mark from both ends:
    // the global it loads on the nil path and the one it stores on the barrier
    // path have to be the same address.  They are two different instructions
    // in two different halves of the function, so agreeing is a fact about the
    // function rather than about one offset.
    uint8_t* pushvalue = Unique(text, size, kLuaPushValueSig, "lua_pushvalue",
                                stack_problem);
    if (pushvalue == nullptr) {
        wslog::Warn("luaapi: %s; a value cannot be copied up the stack, so "
                    "there is no `/interact`", stack_problem.c_str());
    } else if (CalledFrom(pushvalue + kPushValueIndex2AdrAt) != index2adr) {
        wslog::Warn("luaapi: the lua_pushvalue signature matched a function "
                    "that does not call the index2adr found independently; "
                    "treating it as unresolved");
        pushvalue = nullptr;
    } else if (RipTarget(pushvalue + kPushValueMarkAt) != mark ||
               RipTarget(pushvalue + kPushValueMarkStoreAt) != mark) {
        wslog::Warn("luaapi: lua_pushvalue reads the mark from %p and writes "
                    "it to %p, and lua_pushnumber names %p; a function that "
                    "got either one wrong would be filling in the wrong field "
                    "of every value it copies",
                    static_cast<void*>(RipTarget(pushvalue + kPushValueMarkAt)),
                    static_cast<void*>(RipTarget(pushvalue + kPushValueMarkStoreAt)),
                    static_cast<void*>(mark));
        pushvalue = nullptr;
    }

    // lua_settop.  No call anywhere in its body -- `index2adr`'s arithmetic is
    // inlined -- so the mark is the only check it can be held to, and the
    // pattern being the whole function is what makes that enough.
    uint8_t* settop = Unique(text, size, kLuaSetTopSig, "lua_settop",
                             stack_problem);
    if (settop == nullptr) {
        wslog::Warn("luaapi: %s; the stack cannot be popped back down, so "
                    "there is no `/interact`", stack_problem.c_str());
    } else if (RipTarget(settop + kSetTopMarkAt) != mark) {
        wslog::Warn("luaapi: the lua_settop signature names %p as the mark and "
                    "lua_pushnumber names %p; lua_settop has no call in it to "
                    "be checked against instead, so it is treated as unresolved",
                    static_cast<void*>(RipTarget(settop + kSetTopMarkAt)),
                    static_cast<void*>(mark));
        settop = nullptr;
    }

    // lua_getfield and lua_setfield.  Resolved as a pair, because each is the
    // other's check: they have to agree about which function interns the key
    // and disagree about which one walks the table.  A pair that agrees about
    // the first is the pair this file describes; a pair that agreed about the
    // second would be one function read twice, and both are dropped rather
    // than one being preferred -- there is nothing to prefer it *with*.
    uint8_t* getfield = Unique(text, size, kLuaGetFieldSig, "lua_getfield",
                               stack_problem);
    if (getfield == nullptr) {
        wslog::Warn("luaapi: %s; `SlashCmdList` cannot be read, so there is no "
                    "`/interact`", stack_problem.c_str());
    } else if (CalledFrom(getfield + kGetFieldIndex2AdrAt) != index2adr) {
        wslog::Warn("luaapi: the lua_getfield signature matched a function that "
                    "does not call the index2adr found independently; treating "
                    "it as unresolved");
        getfield = nullptr;
    } else if (RipTarget(getfield + kGetFieldMarkAt) != mark) {
        wslog::Warn("luaapi: the lua_getfield signature names %p as the mark and "
                    "lua_pushnumber names %p; treating it as unresolved",
                    static_cast<void*>(RipTarget(getfield + kGetFieldMarkAt)),
                    static_cast<void*>(mark));
        getfield = nullptr;
    }

    uint8_t* setfield = Unique(text, size, kLuaSetFieldSig, "lua_setfield",
                               stack_problem);
    if (setfield == nullptr) {
        wslog::Warn("luaapi: %s; `SlashCmdList` cannot be written, so there is "
                    "no `/interact`", stack_problem.c_str());
    } else if (CalledFrom(setfield + kSetFieldIndex2AdrAt) != index2adr) {
        wslog::Warn("luaapi: the lua_setfield signature matched a function that "
                    "does not call the index2adr found independently; treating "
                    "it as unresolved");
        setfield = nullptr;
    } else if (RipTarget(setfield + kSetFieldMarkAt) != mark) {
        wslog::Warn("luaapi: the lua_setfield signature names %p as the mark and "
                    "lua_pushnumber names %p; treating it as unresolved",
                    static_cast<void*>(RipTarget(setfield + kSetFieldMarkAt)),
                    static_cast<void*>(mark));
        setfield = nullptr;
    } else if (getfield != nullptr) {
        uint8_t* const their_interner = CalledFrom(getfield + kGetFieldInternAt);
        uint8_t* const our_interner   = CalledFrom(setfield + kSetFieldInternAt);
        uint8_t* const their_walker   = CalledFrom(getfield + kGetFieldVMAt);
        uint8_t* const our_walker     = CalledFrom(setfield + kSetFieldVMAt);
        if (our_interner != their_interner) {
            wslog::Warn("luaapi: lua_getfield and lua_setfield intern their key "
                        "through different functions (%p and %p); the two are "
                        "the same code path in Lua, so one of them was read "
                        "wrong and neither is used",
                        static_cast<void*>(their_interner),
                        static_cast<void*>(our_interner));
            getfield = nullptr;
            setfield = nullptr;
        } else if (our_walker == their_walker) {
            wslog::Warn("luaapi: lua_getfield and lua_setfield name the same "
                        "table walker (%p); reading and writing a field are "
                        "different paths in Lua, so one of the two patterns is "
                        "matching the other's function and neither is used",
                        static_cast<void*>(our_walker));
            getfield = nullptr;
            setfield = nullptr;
        } else {
            // The question `Api::setTable`'s name leaves open, answered by
            // comparison rather than by reading a body and describing it: the
            // client's own globals setter must not reach the walker
            // `lua_setfield` reaches.  If it did, the setter is
            // `lua_settable` under another name and every table the plugin has
            // ever installed went through a metatable.
            //
            // Reported and not refused.  The plugin calls that setter exactly as
            // the client does, so nothing the plugin *does* would change -- what
            // would change is what this file's comments mean, which is worth a
            // line in the log and not worth losing `/interact` over.
            uint8_t* const setter = static_cast<uint8_t*>(from_register.set_table);
            Extent body;
            if (!BodyOf(setter, text, size, body)) {
                wslog::Warn("luaapi: the image does not state where the setter "
                            "Register ends in (%p) ends, or states an extent "
                            "that does not begin there and end on a `ret`, so "
                            "whether it is a raw store is not answered here -- "
                            "and a byte window would be an answer about the "
                            "function next to it",
                            static_cast<void*>(setter));
            } else {
                size_t reaches = 0;
                for (uint8_t* p = body.begin; p + 5 <= body.end; ++p) {
                    if (*p == 0xE8 && CalledFrom(p) == our_walker) {
                        ++reaches;
                    }
                }
                if (reaches != 0) {
                    wslog::Warn("luaapi: the setter Register ends in reaches "
                                "lua_setfield's table walker %p %zu time(s) in "
                                "its own 0x%zX bytes (.pdata), so this release's "
                                "client installs globals through the "
                                "metatable-aware path -- the plugin has been "
                                "calling it either way, but `setTable` is not "
                                "the raw store this file describes it as",
                                static_cast<void*>(our_walker), reaches,
                                static_cast<size_t>(body.end - body.begin));
                } else {
                    wslog::Info("luaapi: the setter Register ends in (%p) does "
                                "not reach lua_setfield's walker (%p) in its own "
                                "0x%zX bytes (.pdata); it is the raw store, as "
                                "Api::setTable's comment says",
                                static_cast<void*>(setter),
                                static_cast<void*>(our_walker),
                                static_cast<size_t>(body.end - body.begin));
                }
            }
        }
    }

    // lua_pcall, checked against index2adr and against `f_call`.
    //
    // The second of those is the strongest check in this half of the file and
    // the reason `f_call` is in it at all: the pattern names an address by
    // displacement, and that address has a signature of its own that finds it
    // independently.  Two routes, one address -- the same argument
    // `lua_tolstring` gets from `index2adr`.
    //
    // A route that cannot be walked is not a failure.  `f_call` is a leaf with
    // no `.pdata` entry of its own, and a release that inlined it into
    // `lua_pcall` would leave nothing to find: the pattern's answer then
    // stands and the log says which kind of answer it is.  A route that
    // succeeds and disagrees is a refusal, because then one of the two
    // readings is wrong and there is nothing to prefer between them.
    uint8_t* pcall = Unique(text, size, kLuaPcallSig, "lua_pcall", stack_problem);
    if (pcall == nullptr) {
        wslog::Warn("luaapi: %s; the client's own slash-command parser cannot "
                    "be called, so there is no `/interact`",
                    stack_problem.c_str());
    } else if (CalledFrom(pcall + kPcallIndex2AdrAt) != index2adr) {
        wslog::Warn("luaapi: the lua_pcall signature matched a function that "
                    "does not call the index2adr found independently; treating "
                    "it as unresolved");
        pcall = nullptr;
    } else {
        std::string fcall_problem;
        uint8_t* const named = RipTarget(pcall + kPcallFCallAt);
        uint8_t* fcall = Unique(text, size, kFCallSig, "f_call", fcall_problem);
        if (fcall == nullptr) {
            wslog::Warn("luaapi: lua_pcall is identified by its own body only -- "
                        "%s, so the route through the callback it hands to "
                        "luaD_pcall could not be walked in this build",
                        fcall_problem.c_str());
        } else if (fcall != named) {
            wslog::Warn("luaapi: lua_pcall hands %p to luaD_pcall and the f_call "
                        "signature finds %p; one of the two was read wrong, so "
                        "lua_pcall is treated as unresolved",
                        static_cast<void*>(named), static_cast<void*>(fcall));
            pcall = nullptr;
        } else {
            wslog::Info("luaapi: lua_pcall agreed by both routes (%p): the "
                        "callback it hands to luaD_pcall is the f_call found "
                        "independently", static_cast<void*>(pcall));
        }
    }

    // --- the frame registry -------------------------------------------------
    //
    // The one tier in this file whose second function has no pattern of its
    // own: `registerObj` is found by the forty-six sites that call it, and the
    // sites are found by walking back from `lua_rawgeti`.  A failure here
    // therefore has two quite different readings, and the log is written to
    // tell them apart -- a `lua_rawgeti` that is not `lua_rawgeti` says the
    // signature is wrong, and a scan that finds no site says this release's
    // frames are not built the way upstream's are.
    //
    // Degradable, like the stack tier above it: both entries stay null and the
    // port loses `C_NamePlate` rather than the rest of the bridge.  There is no
    // half of it to keep -- `PushFrame` without the registrar would push
    // registry slot zero for every frame nobody has registered, which is not a
    // frame but the registry's own table, and every one of the 46 sites is
    // there to prevent exactly that.
    std::string frames_problem;
    uint8_t* rawgeti = Unique(text, size, kLuaRawGetISig, "lua_rawgeti", frames_problem);
    uint8_t* registerobj = nullptr;
    if (rawgeti == nullptr) {
        wslog::Warn("luaapi: %s; C_NamePlate cannot be registered, since "
                    "pushing a frame is pushing its reference out of the "
                    "registry", frames_problem.c_str());
    } else {
        Code code;
        code.text = text;
        code.size = size;
        code.rawGetI = rawgeti;
        code.index2Adr = index2adr;
        code.mark = mark;
        code.createTable = createtable;

        // `BodyOf` wants the image and `CheckIn` takes a plain function
        // pointer -- a capture would make it something else -- so the two
        // values travel the way `g_api` does, set for the length of one call on
        // one thread.  The check otherwise has no business holding an image,
        // which is what lets it run in a host test without one.
        extent_text = text;
        extent_size = size;
        Frames frames;
        if (!CheckIn(code, LookupBody, frames, frames_problem)) {
            wslog::Warn("luaapi: %s; C_NamePlate cannot be registered, since "
                        "the registrar it would call through is not bound",
                        frames_problem.c_str());
        } else {
            registerobj = const_cast<uint8_t*>(frames.registrar);
            wslog::Info("luaapi: the frame registry: lua_rawgeti %p, registerObj "
                        "%p, %zu site(s) unanimous on upstream at +%s and "
                        "the count at +%s; the registrar tests it %zu time(s) "
                        "in its own bytes and %s lua_createtable",
                        static_cast<void*>(rawgeti),
                        static_cast<void*>(registerobj), frames.sites,
                        Hex(frames.refOffset).c_str(),
                        Hex(frames.refCountOffset).c_str(),
                        frames.registrarTests,
                        frames.registrarCreatesTable ? "calls" : "does not call");
        }
    }

    // --- the three small entries the `:<plate>` methods need ---------------
    //
    // One tier, unlike the stack's six: `methodsReady()` gates all four method
    // installations on all three of these, because a method that can read its
    // argument but not set the state is not half a method.  They are resolved
    // separately anyway so the log says which one this release moved.
    //
    // The checks are the two kinds used above, one per function:
    //
    //   * the two readers call the `index2adr` found independently;
    //   * the writer names the same mark global as `lua_pushnumber`, and its
    //     tag store is read back against `kTBoolean`;
    //   * each reader's tag immediates are read back against the constant
    //     table, which is what a signature carrying `cmp ecx, 7` can agree
    //     with -- a pattern that drifted to another tag is caught here.
    std::string methods_problem;

    uint8_t* toboolean = Unique(text, size, kLuaToBooleanSig, "lua_toboolean",
                                methods_problem);
    if (toboolean == nullptr) {
        wslog::Warn("luaapi: %s; the four `:<plate>` methods cannot be "
                    "installed, since their setters read a boolean with "
                    "lua_toboolean", methods_problem.c_str());
    } else if (CalledFrom(toboolean + kToBooleanIndex2AdrAt) != index2adr) {
        wslog::Warn("luaapi: the lua_toboolean signature matched a function "
                    "that does not call the index2adr found independently; "
                    "the `:<plate>` methods will not be installed");
        toboolean = nullptr;
    } else if (toboolean[kToBooleanTagAt] !=
               static_cast<uint8_t>(kTBoolean)) {
        wslog::Warn("luaapi: the lua_toboolean signature compares against type "
                    "tag %u, and kTBoolean is %d; the pattern and the constant "
                    "table have drifted apart, so the `:<plate>` methods will "
                    "not be installed",
                    static_cast<unsigned>(toboolean[kToBooleanTagAt]), kTBoolean);
        toboolean = nullptr;
    }

    uint8_t* touserdata = Unique(text, size, kLuaToUserdataSig, "lua_touserdata",
                                 methods_problem);
    if (touserdata == nullptr) {
        wslog::Warn("luaapi: %s; the four `:<plate>` methods cannot be "
                    "installed, since their argument check unwraps the frame "
                    "with lua_touserdata", methods_problem.c_str());
    } else if (CalledFrom(touserdata + kToUserdataIndex2AdrAt) != index2adr) {
        wslog::Warn("luaapi: the lua_touserdata signature matched a function "
                    "that does not call the index2adr found independently; "
                    "the `:<plate>` methods will not be installed");
        touserdata = nullptr;
    } else if (touserdata[kToUserdataLightAt] !=
                   static_cast<uint8_t>(kTLightUserdata) ||
               touserdata[kToUserdataTagAt] !=
                   static_cast<uint8_t>(kTUserdata)) {
        wslog::Warn("luaapi: the lua_touserdata signature switches on tags "
                    "%u and %u, and kTLightUserdata/kTUserdata are %d and %d; "
                    "the pattern and the constant table have drifted apart, so "
                    "the `:<plate>` methods will not be installed",
                    static_cast<unsigned>(touserdata[kToUserdataLightAt]),
                    static_cast<unsigned>(touserdata[kToUserdataTagAt]),
                    kTLightUserdata, kTUserdata);
        touserdata = nullptr;
    } else if (touserdata[kToUserdataPayloadAt] != kUdataPayload) {
        // `rawuvalue(o) + 1`: the advance is the size of this build's Udata
        // header, and a build where it is not 0x30 hands a closure a pointer
        // into the middle of a frame.  The constant is checked rather than
        // derived because the header is Lua's, not this client's -- but it is
        // still read out of the instruction stream, so a release that changed
        // it says so here.
        wslog::Warn("luaapi: the lua_touserdata signature advances a full "
                    "userdata by %u bytes, and this build's Udata header is "
                    "%u; the `:<plate>` methods will not be installed",
                    static_cast<unsigned>(touserdata[kToUserdataPayloadAt]),
                    static_cast<unsigned>(kUdataPayload));
        touserdata = nullptr;
    }

    uint8_t* pushboolean = Unique(text, size, kLuaPushBooleanSig,
                                  "lua_pushboolean", methods_problem);
    if (pushboolean == nullptr) {
        wslog::Warn("luaapi: %s; the four `:<plate>` methods cannot be "
                    "installed, since their getters push a boolean with "
                    "lua_pushboolean", methods_problem.c_str());
    } else if (RipTarget(pushboolean + kPushBooleanMarkAt) != mark) {
        wslog::Warn("luaapi: the lua_pushboolean signature names %p as the "
                    "mark and lua_pushnumber names %p; one of the two was read "
                    "wrong, so the `:<plate>` methods will not be installed",
                    static_cast<void*>(RipTarget(pushboolean +
                                                 kPushBooleanMarkAt)),
                    static_cast<void*>(mark));
        pushboolean = nullptr;
    } else {
        const uint32_t tag =
            static_cast<uint32_t>(Disp32At(pushboolean + kPushBooleanTagAt));
        if (tag != static_cast<uint32_t>(kTBoolean)) {
            wslog::Warn("luaapi: the lua_pushboolean signature stores type tag "
                        "%u, and kTBoolean is %d; the pattern and the constant "
                        "table have drifted apart, so the `:<plate>` methods "
                        "will not be installed", tag, kTBoolean);
            pushboolean = nullptr;
        }
    }

    g_api.pushNumber    = reinterpret_cast<decltype(g_api.pushNumber)>(pushnumber);
    g_api.pushString    = reinterpret_cast<decltype(g_api.pushString)>(pushstring);
    g_api.checkLstring  = reinterpret_cast<decltype(g_api.checkLstring)>(checklstring);
    g_api.checkType     = reinterpret_cast<decltype(g_api.checkType)>(checktype);
    g_api.luaLError     = reinterpret_cast<decltype(g_api.luaLError)>(lualerror);
    g_api.type          = reinterpret_cast<decltype(g_api.type)>(luatype);
    g_api.toNumber      = reinterpret_cast<decltype(g_api.toNumber)>(tonumber);
    g_api.createTable   = reinterpret_cast<decltype(g_api.createTable)>(createtable);
    g_api.toLString     = reinterpret_cast<decltype(g_api.toLString)>(tolstring);
    g_api.pushNil       = reinterpret_cast<decltype(g_api.pushNil)>(pushnil);
    g_api.pushValue     = reinterpret_cast<decltype(g_api.pushValue)>(pushvalue);
    g_api.setTop        = reinterpret_cast<decltype(g_api.setTop)>(settop);
    g_api.getField      = reinterpret_cast<decltype(g_api.getField)>(getfield);
    g_api.setField      = reinterpret_cast<decltype(g_api.setField)>(setfield);
    g_api.pcall         = reinterpret_cast<decltype(g_api.pcall)>(pcall);
    g_api.rawGetI       = reinterpret_cast<decltype(g_api.rawGetI)>(rawgeti);
    g_api.registerObj   = reinterpret_cast<decltype(g_api.registerObj)>(registerobj);
    g_api.toBoolean     = reinterpret_cast<decltype(g_api.toBoolean)>(toboolean);
    g_api.toUserdata    = reinterpret_cast<decltype(g_api.toUserdata)>(touserdata);
    g_api.pushBoolean   = reinterpret_cast<decltype(g_api.pushBoolean)>(pushboolean);

    // The three the bridge derived from Register's own body.  Not scanned, not
    // cross-checked, and taken only because the client's own registration path
    // uses them: a null here is a release whose Register does not look like
    // Register, and the plugin runs without tables rather than with guesses.
    g_api.pushCClosure  = reinterpret_cast<decltype(g_api.pushCClosure)>(from_register.push_cclosure);
    g_api.setTable      = reinterpret_cast<decltype(g_api.setTable)>(from_register.set_table);

    wslog::Info("luaapi: lua_pushnumber %p, lua_tolstring %p, "
                "luaL_checklstring %p, luaL_checktype %p (via lua_type %p), "
                "luaL_error %p",
                static_cast<void*>(pushnumber), static_cast<void*>(tolstring),
                static_cast<void*>(checklstring), static_cast<void*>(checktype),
                static_cast<void*>(luatype), static_cast<void*>(lualerror));
    wslog::Info("luaapi: lua_createtable %p, lua_tonumber %p; via Register: "
                "lua_pushcclosure %p, setter %p",
                static_cast<void*>(createtable), static_cast<void*>(tonumber),
                from_register.push_cclosure, from_register.set_table);
    wslog::Info("luaapi: the stack: lua_pushnil %p, lua_pushvalue %p, "
                "lua_settop %p, lua_getfield %p, lua_setfield %p, lua_pcall %p",
                static_cast<void*>(pushnil), static_cast<void*>(pushvalue),
                static_cast<void*>(settop), static_cast<void*>(getfield),
                static_cast<void*>(setfield), static_cast<void*>(pcall));
    wslog::Info("luaapi: the `:<plate>` methods: lua_toboolean %p, "
                "lua_touserdata %p, lua_pushboolean %p",
                static_cast<void*>(toboolean), static_cast<void*>(touserdata),
                static_cast<void*>(pushboolean));
    if (!g_api.callReady()) {
        wslog::Warn("luaapi: `/interact` will not be registered -- it needs "
                    "all six of the stack functions above, and one of them is "
                    "null; the rest of the bridge is unaffected");
    }
    if (!g_api.framesReady()) {
        wslog::Warn("luaapi: C_NamePlate will not be registered -- it needs "
                    "lua_rawgeti and the registerObj the frame sites call, and "
                    "one of them is null; the rest of the bridge is unaffected");
    }
    if (from_register.push_cclosure == nullptr || from_register.set_table == nullptr) {
        wslog::Warn("luaapi: Register's body did not yield %s, so no feature "
                    "can put a table in the client's globals; classes that only "
                    "register functions are unaffected",
                    from_register.push_cclosure == nullptr
                        ? (from_register.set_table == nullptr
                               ? "lua_pushcclosure or the globals setter"
                               : "lua_pushcclosure")
                        : "the globals setter");
    }
    return true;
}

bool CheckIn(const Code& code, BodyLookup body, Frames& out, std::string& error) {
    out = Frames();

    if (code.text == nullptr || code.size == 0 || code.rawGetI == nullptr ||
        code.index2Adr == nullptr || code.mark == nullptr || body == nullptr) {
        error = "the frame registry is read out of lua_rawgeti, the index2adr "
                "found on its own and the mark read out of lua_pushnumber, and "
                "one of them arrived missing";
        return false;
    }

    // --- lua_rawgeti's own body ---------------------------------------------
    //
    // The call at +0x0C is the index2adr this file resolved before it went
    // looking for lua_rawgeti, by a signature of its own.  A pattern that had
    // matched some other function would have to call that same index2adr at
    // that same displacement to get past here.
    const uint8_t* const call = code.rawGetI + kRawGetIIndex2AdrAt;
    if (*call != 0xE8 || TargetOf(call) != code.index2Adr) {
        error = "lua_rawgeti's +0x" + Hex(kRawGetIIndex2AdrAt) + " call does not "
                "land on the index2adr found independently; the signature "
                "matched something else";
        return false;
    }

    Body raw_get_i;
    if (!body(code.rawGetI, raw_get_i)) {
        error = "the image does not state where lua_rawgeti ends, or states an "
                "extent that does not begin there and end on a `ret`; the mark "
                "is read out of that extent and there is nothing else to read "
                "it from";
        return false;
    }

    // The mark, twice: the load that puts it into the TValue lua_rawgeti
    // pushes, and the store of the barrier that keeps it alive.  Both are found
    // by scanning the extent rather than looked for at two hand-written
    // offsets, and both are required -- a function that loads the mark without
    // storing it is a different function from this one, and `lua_rawseti` is
    // exactly that function: it takes its value off the stack instead of
    // building one.
    size_t loads = 0;
    size_t stores = 0;
    for (const uint8_t* p = raw_get_i.begin; p + kRipForm <= raw_get_i.end; ++p) {
        if (p[0] != 0x48 && p[0] != 0x4C) {
            continue;
        }
        const bool load = p[1] == 0x8B && (p[2] & 0xC7) == 0x05;
        const bool store = p[1] == 0x89 && (p[2] & 0xC7) == 0x05;
        if (!load && !store) {
            continue;
        }
        if (RipTargetOf(p) != code.mark) {
            error = "lua_rawgeti's body has a rip-relative " +
                    std::string(load ? "load" : "store") + " at +" +
                    Hex(static_cast<uint64_t>(p - raw_get_i.begin)) +
                    " that does not name the mark; the body is not the one this "
                    "check was written against";
            return false;
        }
        if (load) {
            ++loads;
        } else {
            ++stores;
        }
    }
    if (loads != 1 || stores != 1) {
        error = "lua_rawgeti's body has " + std::to_string(loads) +
                " rip-relative load(s) and " + std::to_string(stores) +
                " store(s) of the mark in its own " +
                std::to_string(static_cast<size_t>(raw_get_i.end -
                                                   raw_get_i.begin)) +
                " bytes; every release measured has exactly one of each";
        return false;
    }

    // --- the sites -----------------------------------------------------------
    //
    // Every `call lua_rawgeti` in `.text`, held to the walk.  Most of them are
    // the client's own code reading the registry and walk nothing like a frame
    // site, which is why this is a filter and not a census: what the claim is
    // about is the sites that pass.
    size_t calls = 0;
    size_t walked = 0;
    size_t unguarded = 0;
    const uint8_t* registrar = nullptr;
    size_t refOffset = 0;
    size_t refCountOffset = 0;
    for (const uint8_t* p = code.text; p + 5 <= code.text + code.size; ++p) {
        if (*p != 0xE8 || TargetOf(p) != code.rawGetI) {
            continue;
        }
        ++calls;
        FrameSite site;
        if (!FrameWalkAt(p, code, site)) {
            continue;
        }
        ++walked;
        if (!site.guarded) {
            ++unguarded;
            continue;
        }
        if (registrar == nullptr) {
            registrar = site.registrar;
            refOffset = site.refOffset;
            refCountOffset = site.refCountOffset;
            continue;
        }
        if (registrar != site.registrar || refOffset != site.refOffset ||
            refCountOffset != site.refCountOffset) {
            const std::string what =
                registrar != site.registrar
                    ? "calls " + Hex(reinterpret_cast<uintptr_t>(site.registrar))
                    : refOffset != site.refOffset
                          ? "reads upstream at +" + Hex(site.refOffset)
                          : "tests the count at +" + Hex(site.refCountOffset);
            error = "the frame site at " +
                    Hex(reinterpret_cast<uintptr_t>(p)) + " " + what +
                    ", and the " + std::to_string(walked - 1) +
                    " before it agree on " +
                    Hex(reinterpret_cast<uintptr_t>(registrar)) + " with the "
                    "reference at +" + Hex(refOffset) + " and the count at +" +
                    Hex(refCountOffset) +
                    "; unanimity is the claim, so this is a refusal";
            return false;
        }
    }
    if (walked == 0) {
        error = "none of the " + std::to_string(calls) +
                " call(s) to lua_rawgeti in .text walks back through the four "
                "instructions a frame site is made of";
        return false;
    }
    if (unguarded != 0) {
        error = std::to_string(unguarded) + " of the " + std::to_string(walked) +
                " frame site(s) do not test upstream count before "
                "registering; a site is counted or refused, and one without its "
                "guard is neither";
        return false;
    }
    if (refOffset != kLuaRefOffset || refCountOffset != kRefCountOffset) {
        error = "the frame sites read upstream at +" + Hex(refOffset) +
                " and test the count at +" + Hex(refCountOffset) +
                ", and this plugin's PushFrame reads +" +
                Hex(kLuaRefOffset) + " and +" + Hex(kRefCountOffset) +
                " -- one of the two is wrong and reading the other one would "
                "be reading whatever is next to it";
        return false;
    }

    // --- the function the sites named ----------------------------------------
    //
    // Unanimity got this far; what is left is the one thing a scan like this
    // could still get wrong without any single step looking wrong, which is
    // having named a real function that is not the registrar.  So the address
    // is asked for its own body and held to the two things the 32-bit
    // upstream says about `CScriptObject::registerObj`: it is the function
    // that tests the ref count, and it is the one that builds the table.
    Body registrar_body;
    if (!body(registrar, registrar_body)) {
        error = "the image does not state where the function the frame sites "
                "call (" + Hex(reinterpret_cast<uintptr_t>(registrar)) +
                ") ends, or states an extent that does not begin there and end "
                "on a `ret`, so it cannot be read as the registrar";
        return false;
    }
    size_t tests = 0;
    for (const uint8_t* p = registrar_body.begin; p + 4 <= registrar_body.end;
         ++p) {
        size_t offset = 0;
        int base = -1;
        if (RefCountTestAt(p, registrar_body.end, false, false, offset,
                           base) == 0) {
            continue;
        }
        if (offset != refCountOffset) {
            error = "the function the frame sites call tests a reference count "
                    "at +" + Hex(offset) + " in its own body and the sites test "
                    "+" + Hex(refCountOffset) + "; the layout is one number and "
                    "this is two";
            return false;
        }
        ++tests;
    }
    if (tests == 0) {
        error = "the function the frame sites call (" +
                Hex(reinterpret_cast<uintptr_t>(registrar)) +
                ") does not test a reference count anywhere in its own " +
                std::to_string(static_cast<size_t>(registrar_body.end -
                                                   registrar_body.begin)) +
                " bytes; a registrar that never checks the count is some other "
                "function";
        return false;
    }
    bool creates = false;
    if (code.createTable != nullptr) {
        if (CallsIn(registrar_body, code.createTable) == 0) {
            error = "the function the frame sites call (" +
                    Hex(reinterpret_cast<uintptr_t>(registrar)) +
                    ") does not call the lua_createtable found independently, "
                    "in its own " +
                    std::to_string(static_cast<size_t>(registrar_body.end -
                                                       registrar_body.begin)) +
                    " bytes; the registrar is the function that builds the "
                    "frame's table, so this is not it";
            return false;
        }
        creates = true;
    }

    out.registrar = registrar;
    out.refOffset = refOffset;
    out.refCountOffset = refCountOffset;
    out.sites = walked;
    out.registrarTests = tests;
    out.registrarCreatesTable = creates;
    return true;
}

}  // namespace luaapi
