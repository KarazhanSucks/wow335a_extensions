// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// The client's key-binding registration, and the agreements that make the five
// patterns it is bound by mean something.  the design notes is where the numbers
// come from; bindings_api.h is what row 10 is allowed to assume.
//
// The shape of this file is the shape of the problem.  `AWESOME_KEYBIND` is
// registered by building an `XMLNode` and handing it to the function that parses
// `<Binding>` elements out of `Bindings.xml` -- one call, four of whose five
// operands are addresses that do not exist in the 64-bit image:
//
//     loadBinding   private member of a class the client neither exports nor
//                   registers, and upstream reaches it through a hook
//                   framework's 32-bit address;
//     ctor          same, over `XMLNode`;
//     setValue      same, over `XMLNode`;
//     CStatus::get() the 32-bit address upstream's SDK gives has no
// upstream anywhere in the 32-bit client's `.text`, which is
//                   to say the SDK is guessing;
//     the object    `CGUIBindings::get()` dereferences a BSS cell that is null on
//                   disk and written when the client's UI initialises.
//
// So each is bound by a pattern, `pattern::Unique` requires exactly one match,
// and then -- the part that makes this a binding rather than a guess -- every
// pattern is held to something its own bytes do not control.  What those are, in
// the order they are checked below:
//
//   1. the loader's extent holds exactly ten `call` sites of one callee, each fed
//      a `lea rdx` within 24 bytes naming a string outside `.text`, the first of
//      which is the pattern's own wildcard at the offset the pattern's bytes put
//      it (`Resolve` then reads the ten and requires two of them, by name);
//   2. the loader passes its member table to exactly two *duplicate* lookups --
//      one (displacement, callee) pair occurring exactly twice in its extent --
//      and that target is a *separately scanned* shape whose own hash is called
//      from inside the loader's extent.  The later releases carry a third guard
//      for the insert path, with a different callee; grouping by pair rather
//      than counting is what tells the two statements apart;
//   3. the loader's fourth argument -- the pattern's own `4D 8B F1`, or the
//      later `49 8B F1` -- is called through a vtable slot 0x18, and the object
//      the plugin passes as argument four is writable, points at read-only data
//      whose 0x18 entry is code;
//   4. `ctor` and the loader write and read `body_text_` at the same
//      displacement, out of two patterns found separately;
//   5. the one function `ctor` calls is a function `setValue` also calls --
//      §15's agreement in the place where it is easiest to skip, because it is
//      `ctor`'s only operand no other check reads;
//   6. `setValue`'s callers each pass it a key through a `lea rdx` within 24
//      bytes, all of them from one function, and one of those keys is `name`;
//   7. the loader is called by a function that loads its own `this` from one
//      writable global in a whole 7-byte instruction immediately before each
//      call, and the branch into `loadBinding` is guarded by the string `ctor`
//      is given;
//   8. the loader's extent names `Binding %s is defined more than once in %s`
//      (the client's own statement of what the loader is for) and a string
//      ending in `\WoW\Source\Ui\UIBindings.cpp` (the client's own statement of
//      which class it is -- a suffix, because the later compiler names the full
//      build path rather than the path relative to its own root).
//
// Each of those is a *count* or an *equality* over an extent, which is the
// difference between this file and a list of signatures: a pattern can be
// satisfied by a longer function that begins the same way, and "exactly ten
// calls of this callee before the extent ends" cannot.
//
// What is checked where is worth stating once, because it is what a reader of
// `CheckIn` will otherwise trip over: the anchor, the tag, the source path, the
// ten attribute names and the status object's vtable are all in the image's
// *data*, and a synthetic buffer has none of them.  So `CheckIn` makes the part
// of each that a buffer can answer -- a displacement that does not stay inside
// the buffer is the whole of what "this names data" means -- and `Resolve` makes
// the rest against the live image.  bindings_api.h carries the same note where a
// caller meets it.
//
// Upstream's own `registerBinding` is not here.  It is in
// `features/interact.cpp`, where the six literals are, because two of its steps
// write Lua globals and this layer may not include the Lua layer -- the cycle
// securecmd_api.h describes.  What is here is the client's half of it.

#include "client/bindings_api.h"

#include "client/image.h"
#include "detour.h"
#include "log.h"
#include "pattern.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace bindingsapi {
namespace {

// --- the five signatures ----------------------------------------------------
//
// All five are byte-identical on the releases this plugin was first derived from
// (`waystone releases/build-1`, `build-2`, `build-5`, `build-6` and
// `build-7`).  The two later releases (`build-8` and `build-9`) come from a
// compiler that re-spelled four of them -- `loadBinding`, the `Bindings.xml`
// loader, `XMLNode::setValue` and the lookup shape -- while `XMLNode::ctor` is
// unchanged.  Each of those four is therefore carried twice, and `UniqueEither`
// below is the rule: the one match has to be the *total* across the pair,
// because a release on which both spellings match means one of them is no
// longer a signature.
//
// Four of the five are found by that rule; the fifth, `kTableGetSig`, is a
// *shape* -- it matches four functions on one release, three on the others and
// 33 on the later two -- and is used as a check on an address the loader's own
// bytes name rather than as a way to find an address.

// `CGUIBindings::loadBinding(this, bindSet, node, status)`, in full, as MSVC
// emitted it:
//
//     40 55                   push   rbp
//     56                      push   rsi
//     57                      push   rdi
//     41 56                   push   r14
//     41 57                   push   r15
//     48 81 EC 70 04 00 00    sub    rsp, 0x470
//     48 8B 05 ?? ?? ?? ??    mov    rax, [rip+d]        ; the /GS cookie
//     48 33 C4                xor    rax, rsp
//     48 89 84 24 40 04 00 00 mov    [rsp+0x440], rax
//     4C 8B FA                mov    r15, rdx            ; bindSet
//     48 8B F9                mov    rdi, rcx            ; this
//     48 8D 15 ?? ?? ?? ??    lea    rdx, [rip+d]        ; "name"
//     49 8B C8                mov    rcx, r8             ; node
//     4D 8B F1                mov    r14, r9             ; status
//     49 8B F0                mov    rsi, r8             ; node
//     E8 ?? ?? ?? ??          call   XMLNode::getValue
//     48 8B E8                mov    rbp, rax
//     48 8B 46 ??             mov    rax, [rsi+d]        ; node->body_text_
//
// Three of those instructions are in the pattern rather than wildcarded because
// each is a claim the checks below rest on:
//
//   * `48 8B F9` is what makes `rdi` mean `this`, and the guards are scanned for
//     as `lea rcx, [rdi+d]` on the strength of it;
//   * `4D 8B F1` is what makes the fourth argument -- the status -- something the
//     port can name, and `mov rcx, r14 ; call [rax+0x18]` is how the checks find
//     the client using it;
//   * `48 8B 46 ??` is the read of `body_text_` whose displacement has to equal
//     the one `ctor` writes at.  If the compiler had used a disp32 there this
//     byte would not be one, and the field would be at an offset this binding
//     could not read out of a single instruction.
//
// On the earlier spelling the function is 0x39c bytes and ends `EB C7` -- a
// short jump into its own epilogue, which is why `EndsOnExit` below is not the
// `ret` test the other two modules use.
constexpr const char* kLoadBindingSig =
    "40 55 56 57 41 56 41 57 48 81 EC 70 04 00 00 "
    "48 8B 05 ?? ?? ?? ?? 48 33 C4 48 89 84 24 40 04 00 00 "
    "4C 8B FA 48 8B F9 48 8D 15 ?? ?? ?? ?? 49 8B C8 4D 8B F1 49 8B F0 "
    "E8 ?? ?? ?? ?? 48 8B E8 48 8B 46 ??";

// The same function as the later compiler emits it.  The instructions are the
// same instructions -- the /GS cookie, the `lea rdx` for the first attribute,
// the `getValue` call, the `body_text_` read -- with the registers renamed:
// `this` is in `rbx` rather than `rdi`, the status in `rsi` rather than `r14`,
// and the node in `rdi` rather than `rsi`.  So the offsets below are the sums
// of the later lengths rather than the earlier ones shifted by a constant.
//
//     40 53                   push   rbx
//     55                      push   rbp
//     56                      push   rsi
//     57                      push   rdi
//     41 57                   push   r15
//     48 81 EC 70 04 00 00    sub    rsp, 0x470
//     48 8B 05 ?? ?? ?? ??    mov    rax, [rip+d]        ; the /GS cookie
//     48 33 C4                xor    rax, rsp
//     48 89 84 24 40 04 00 00 mov    [rsp+0x440], rax
//     4C 8B FA                mov    r15, rdx            ; bindSet
//     48 8B D9                mov    rbx, rcx            ; this
//     48 8D 15 ?? ?? ?? ??    lea    rdx, [rip+d]        ; "name"
//     49 8B C8                mov    rcx, r8             ; node
//     49 8B F1                mov    rsi, r9             ; status
//     49 8B F8                mov    rdi, r8             ; node
//     E8 ?? ?? ?? ??          call   XMLNode::getValue
//     48 8B E8                mov    rbp, rax
//     48 8B 47 ??             mov    rax, [rdi+d]        ; node->body_text_
//
// The three claims the earlier pattern's fixed bytes make are the same three
// here, one register over: `48 8B D9` makes `rbx` mean `this` (the guards are
// scanned as `lea rcx, [rbx+d]` on the strength of it), `49 8B F1` makes the
// fourth argument `rsi` (the status call is `mov rcx, rsi ; call [rax+0x18]`),
// and `48 8B 47 ??` is the `body_text_` read whose displacement `ctor` has to
// agree with.
//
// The function is 0x34a bytes and ends `E9` -- a *near* jump back into its own
// epilogue.  The shared-tail shape is the earlier spelling's `EB C7`; the
// distance is simply too far for a rel8 on this layout.
constexpr const char* kLoadBindingSigNewer =
    "40 53 55 56 57 41 57 48 81 EC 70 04 00 00 "
    "48 8B 05 ?? ?? ?? ?? 48 33 C4 48 89 84 24 40 04 00 00 "
    "4C 8B FA 48 8B D9 48 8D 15 ?? ?? ?? ?? 49 8B C8 49 8B F1 49 8B F8 "
    "E8 ?? ?? ?? ?? 48 8B E8 48 8B 47 ??";

// `CGUIBindings::loadBindings(this, ?, ?, status)` -- the function that parses
// `Bindings.xml` and calls the above:
//
//     40 53                   push   rbx
//     56                      push   rsi
//     41 55                   push   r13
//     41 56                   push   r14
//     48 83 EC 58             sub    rsp, 0x58
//     4D 85 C9                test   r9, r9             ; a status was passed?
//     48 8D 35 ?? ?? ?? ??    lea    rsi, [rip+d]        ; the static status
//     49 8B D8                mov    rbx, r8
//     4C 8B E9                mov    r13, rcx            ; this
//     49 0F 45 F1             cmovne rsi, r9             ; ...use it, else the static
//
// `test r9, r9` followed by `cmovne` is the whole reason this pattern is in the
// file.  The fourth argument is optional, the loader substitutes a static when
// it is null, and that static -- named by a displacement *inside this pattern*,
// selected by an instruction the pattern carries, and never passed by the
// client's own two callers, which both hand over a stack-local object -- is the
// only status sink reachable from outside a stack frame.  It is what the plugin
// passes, and it is why `CStatus::get()` is not needed.
//
// On the earlier spelling the loader is 0x2aa bytes and ends on a `ret`.
constexpr const char* kLoaderSig =
    "40 53 56 41 55 41 56 48 83 EC 58 4D 85 C9 48 8D 35 ?? ?? ?? ?? "
    "49 8B D8 4C 8B E9 49 0F 45 F1";

// The same function on the later compiler.  The `test r9, r9` / `cmovne` pair
// is still the whole reason the pattern is here -- the fourth argument is
// optional and the static is what the loader substitutes -- but the static is
// selected into `rdi` rather than `rsi`, and the frame is set up through `r11`:
//
//     4C 8B DC                mov    r11, rsp
//     49 89 5B 10             mov    [r11+0x10], rbx
//     55                      push   rbp
//     56                      push   rsi
//     57                      push   rdi
//     48 83 EC 50             sub    rsp, 0x50
//     4D 85 C9                test   r9, r9             ; a status was passed?
//     48 8D 3D ?? ?? ?? ??    lea    rdi, [rip+d]        ; the static status
//     49 8B D8                mov    rbx, r8
//     48 8B E9                mov    rbp, rcx            ; this
//     49 0F 45 F9             cmovne rdi, r9             ; ...use it, else the static
//
// The function is 0x196 bytes and ends on a `ret`.
constexpr const char* kLoaderSigNewer =
    "4C 8B DC 49 89 5B 10 55 56 57 48 83 EC 50 4D 85 C9 "
    "48 8D 3D ?? ?? ?? ?? 49 8B D8 48 8B E9 49 0F 45 F9";

// `XMLNode::ctor(this, parent, tag)`:
//
//     48 89 5C 24 08          mov    [rsp+8], rbx
//     57                      push   rdi
//     48 83 EC 20             sub    rsp, 0x20
//     48 89 51 08             mov    [rcx+8], rdx       ; the parent
//     48 8B D9                mov    rbx, rcx
//     33 FF                   xor    edi, edi
//     49 8B D0                mov    rdx, r8            ; the tag
//     48 89 79 10             mov    [rcx+0x10], rdi
//     48 83 C1 18             add    rcx, 0x18          ; &the tag string
//     E8 ?? ?? ?? ??          call   the string assign
//     48 8B 43 08             mov    rax, [rbx+8]
//     48 89 7B ??             mov    [rbx+d], rdi       ; body_text_ = null
//
// The call at +0x1e is this pattern's one operand that no other structure in the
// file reads, which is exactly the kind of operand §15 is about -- and it is
// held to something: the same function is called from inside `setValue`'s
// extent, so the two patterns, found separately eight ways, agree about one
// address.  (Measured: that callee is called three times inside `setValue`'s
// 0xab bytes -- the hash, the array-grow helper, and this one.)
constexpr const char* kNodeCtorSig =
    "48 89 5C 24 08 57 48 83 EC 20 48 89 51 08 48 8B D9 33 FF 49 8B D0 "
    "48 89 79 10 48 83 C1 18 E8 ?? ?? ?? ?? 48 8B 43 08 48 89 7B ??";

// `XMLNode::setValue(this, key, value)`:
//
//     48 89 5C 24 08          mov    [rsp+8], rbx
//     48 89 6C 24 10          mov    [rsp+0x10], rbp
//     48 89 74 24 18          mov    [rsp+0x18], rsi
//     48 89 7C 24 20          mov    [rsp+0x20], rdi
//     41 55                   push   r13
//     41 56                   push   r14
//     41 57                   push   r15
//     48 83 EC 20             sub    rsp, 0x20
//     8B 69 44                mov    ebp, [rcx+0x44]    ; the attribute count
//     4C 8D 69 40             lea    r13, [rcx+0x40]    ; the attribute array
//     33 DB                   xor    ebx, ebx
//     48 8D 71 48             lea    rsi, [rcx+0x48]
//     4D 8B F8                mov    r15, r8            ; the value
//     4C 8B F2                mov    r14, rdx           ; the key
//     85 ED                   test   ebp, ebp
//
// No wildcards at all, which is not a boast: the count at +0x44 and the array
// at +0x48 are read *before* anything writes them, and that is the reason
// `InitNode` zeroes the plugin's buffer first.  Upstream's stack node does
// not, and gets away with it because a stack frame that happens to be zero is a
// stack frame that happens to be zero.
//
// On the earlier spelling `setValue` is 0xab bytes and ends `EB C7`.
constexpr const char* kNodeSetValueSig =
    "48 89 5C 24 08 48 89 6C 24 10 48 89 74 24 18 48 89 7C 24 20 "
    "41 55 41 56 41 57 48 83 EC 20 "
    "8B 69 44 4C 8D 69 40 33 DB 48 8D 71 48 4D 8B F8 4C 8B F2 85 ED";

// The later spelling's first 0x27 bytes, up to the call the plugin does not name
// (the walk that finds the attribute is this spelling's business):
//
//     48 89 5C 24 08          mov    [rsp+8], rbx
//     48 89 6C 24 10          mov    [rsp+0x10], rbp
//     48 89 74 24 18          mov    [rsp+0x18], rsi
//     48 89 7C 24 20          mov    [rsp+0x20], rdi
//     41 56                   push   r14
//     48 83 EC 20             sub    rsp, 0x20
//     48 8D 71 40             lea    rsi, [rcx+0x40]    ; the attribute array
//     4D 8B F0                mov    r14, r8            ; the value
//     48 8B CE                mov    rcx, rsi
//     48 8B EA                mov    rbp, rdx           ; the key
//
// No wildcards, like the earlier spelling, and for the same reason: the field
// at +0x40 is read before anything writes it.  The function is 0xac bytes and
// *tail-calls* the string assign on its last instruction (`E9`), which is one
// of the two exits `EndsOnExit` below had to learn when this spelling arrived.
constexpr const char* kNodeSetValueSigNewer =
    "48 89 5C 24 08 48 89 6C 24 10 48 89 74 24 18 48 89 7C 24 20 "
    "41 56 48 83 EC 20 48 8D 71 40 4D 8B F0 48 8B CE 48 8B EA";

// The hash-table lookup both of the loader's duplicate checks call:
//
//     48 89 5C 24 08          mov    [rsp+8], rbx
//     48 89 6C 24 10          mov    [rsp+0x10], rbp
//     48 89 74 24 18          mov    [rsp+0x18], rsi
//     57                      push   rdi
//     48 83 EC 20             sub    rsp, 0x20
//     83 79 40 FF             cmp    dword [rcx+0x40], -1
//     48 8B EA                mov    rbp, rdx           ; the key
//     48 8B F9                mov    rdi, rcx           ; the table
//     74 ??                   je     ...
//     48 8B CA                mov    rcx, rdx
//     E8 ?? ?? ?? ??          call   the hash
//     48 8B 5F 30             mov    rbx, [rdi+0x30]    ; the buckets
//     8B F0                   mov    esi, eax
//     8B 47 40                mov    eax, [rdi+0x40]
//     48 23 C6                and    rax, rsi
//
// The call at +0x23 is the reason this pattern is worth carrying: it means the
// function takes the *key* and not a pre-computed hash, which is what makes the
// plugin's `BindingExists(name)` a call the client's own call sites match.
constexpr const char* kTableGetSig =
    "48 89 5C 24 08 48 89 6C 24 10 48 89 74 24 18 57 48 83 EC 20 "
    "83 79 40 FF 48 8B EA 48 8B F9 74 ?? 48 8B CA E8 ?? ?? ?? ?? "
    "48 8B 5F 30 8B F0 8B 47 40 48 23 C6";

// The same lookup as the later compiler emits it, and the same two operands
// at the same offsets -- `74 ??` at +0x1e and the hash call at +0x23 -- so the
// branch and hash checks read both spellings identically.  What moved is which
// register holds what: the key is in `rsi` and the table in `rbx`.
//
//     48 89 5C 24 08          mov    [rsp+8], rbx
//     48 89 6C 24 10          mov    [rsp+0x10], rbp
//     48 89 74 24 18          mov    [rsp+0x18], rsi
//     57                      push   rdi
//     48 83 EC 20             sub    rsp, 0x20
//     83 79 40 FF             cmp    dword [rcx+0x40], -1
//     48 8B F2                mov    rsi, rdx           ; the key
//     48 8B D9                mov    rbx, rcx           ; the table
//     74 ??                   je     ...
//     48 8B CA                mov    rcx, rdx
//     E8 ?? ?? ?? ??          call   the hash
//
// The shape stops at the call rather than running on through the bucket walk,
// because the call is the last byte either check reads: the later function
// continues past it, and a signature that included the continuation would be
// claiming bytes nothing in this file reads.
constexpr const char* kTableGetSigNewer =
    "48 89 5C 24 08 48 89 6C 24 10 48 89 74 24 18 57 48 83 EC 20 "
    "83 79 40 FF 48 8B F2 48 8B D9 74 ?? 48 8B CA E8 ?? ?? ?? ??";

// The same lookup as the self-compiled build-10 compiler emits it.  The frame
// is the later one's, but the prologue saves rsi and rdi instead of rbp and
// rsi, so the branch sits one byte later than in either earlier shape:
//
//     48 89 5C 24 08          mov    [rsp+8], rbx
//     48 89 74 24 10          mov    [rsp+0x10], rsi
//     48 89 7C 24 18          mov    [rsp+0x18], rdi
//     41 56                   push   r14
//     48 83 EC 20             sub    rsp, 0x20
//     83 79 40 FF             cmp    dword [rcx+0x40], -1
//     48 8B F2                mov    rsi, rdx           ; the key
//     48 8B D9                mov    rbx, rcx           ; the table
//     74 ??                   je     ...
//     48 8B CA                mov    rcx, rdx
//     E8 ?? ?? ?? ??          call   the hash
//
// 41 bytes, and the branch and hash call are at +0x1f and +0x24 rather than
// +0x1e and +0x23.  The offsets are per-spelling: reading the earlier ones out
// of these bytes would read the middle of `mov rsi, rdx`.
constexpr const char* kTableGetSigThird =
    "48 89 5C 24 08 48 89 74 24 10 48 89 7C 24 18 41 56 48 83 EC 20 "
    "83 79 40 FF 48 8B F2 48 8B D9 74 ?? 48 8B CA E8 ?? ?? ?? ??";

// The three shapes and the operands each carries.  One table rather than three
// parallel sets of constants: `matched` picks a row, and the branch and hash
// checks read that row's offsets.  The earlier and later shapes agree on
// +0x1e/+0x23; the third does not, which is exactly the kind of difference a
// single shared pair of offsets would hide.
struct TableGetSpelling {
    const char* sig;
    size_t      len;
    size_t      branch_at;
    size_t      branch_disp_at;
    size_t      hash_call_at;
};

constexpr const char* kTool = "docs/plugins/awesome_wotlk.md";

// The operands, as opcode offsets from the match.
//
// Sums of the instruction lengths above rather than the numbers a disassembler
// prints, because each one *is* "the length of everything before it" -- and a
// pattern edited in the middle should move these rather than silently disagree
// with them.
constexpr size_t kCookieLeaAt = 2 + 1 + 1 + 2 + 2 + 7;              // 0x0f
constexpr size_t kKeyLeaAt    = kCookieLeaAt + 7 + 3 + 8 + 3 + 3;    // 0x27
constexpr size_t kGetterCallAt = kKeyLeaAt + 7 + 3 + 3 + 3;          // 0x37
constexpr size_t kBodyReadDispAt = kGetterCallAt + 5 + 3 + 3;        // 0x42
constexpr size_t kLoadBindingSigLen = kBodyReadDispAt + 1;           // 0x43

// The later spelling's offsets, the sums of *its* instruction lengths.  They
// are not the earlier numbers shifted by a constant: the prologue saves one
// more register before the frame, and two of the moves after the cookie are
// three bytes rather than four.
constexpr size_t kCookieLeaAtNewer = 2 + 1 + 1 + 1 + 2 + 7;          // 0x0e
constexpr size_t kKeyLeaAtNewer = kCookieLeaAtNewer + 7 + 3 + 8 + 3 + 3;      // 0x26
constexpr size_t kGetterCallAtNewer = kKeyLeaAtNewer + 7 + 3 + 3 + 3;         // 0x36
constexpr size_t kBodyReadDispAtNewer = kGetterCallAtNewer + 5 + 3 + 3;       // 0x41
constexpr size_t kLoadBindingSigLenNewer = kBodyReadDispAtNewer + 1;          // 0x42

constexpr size_t kStatusLeaAt = 2 + 1 + 2 + 2 + 4 + 3;               // 0x0e
constexpr size_t kLoaderSigLen = kStatusLeaAt + 7 + 3 + 3 + 4;       // 0x1f

constexpr size_t kStatusLeaAtNewer = 3 + 4 + 1 + 1 + 1 + 4 + 3;      // 0x11
constexpr size_t kLoaderSigLenNewer = kStatusLeaAtNewer + 7 + 3 + 3 + 4;  // 0x22

constexpr size_t kCtorCallAt = 5 + 1 + 4 + 4 + 3 + 2 + 3 + 4 + 4;     // 0x1e
constexpr size_t kCtorBodyDispAt = kCtorCallAt + 5 + 4 + 3;          // 0x2a
constexpr size_t kNodeCtorSigLen = kCtorBodyDispAt + 1;              // 0x2b

constexpr size_t kNodeSetValueSigLen = 51;                           // 0x33

// The later setter's signature is a prefix rather than the whole prologue: it
// ends where the call the plugin does not name begins.
constexpr size_t kNodeSetValueSigLenNewer =
    5 + 5 + 5 + 5 + 2 + 4 + 4 + 3 + 3 + 3;  // 0x27

constexpr size_t kTableGetBranchAt = 5 + 5 + 5 + 1 + 4 + 4 + 3 + 3;  // 0x1e
constexpr size_t kTableGetHashCallAt = kTableGetBranchAt + 2 + 3;    // 0x23
constexpr size_t kTableGetSigLen = kTableGetHashCallAt + 5 + 4 + 2 + 3 + 3;    // 0x34

// The later shape ends at its hash call, which is the last byte either check
// reads; the function itself continues past it.
constexpr size_t kTableGetSigLenNewer = kTableGetHashCallAt + 5;     // 0x28

// The shape's own branch, which is the five patterns' one wildcard that no
// `k*At` offset names: `74 ??` skips the hash call when the table has not been
// initialised (`cmp dword [rcx+0x40], -1`).
//
// A branch displacement is a wildcard because where the branch *is* is the
// compiler's business -- and where it *goes* is not unconstrained: a short jump
// out of the function it was found in is a shape that matched across a function
// boundary.  So the byte nobody else reads is read here, which is what the
// house rule about wildcards asks for and what `the analysis scripts` audits
// for the other four patterns.
constexpr size_t kTableGetBranchDispAt = kTableGetBranchAt + 1;      // 0x1f
constexpr uint8_t kJccShortOpcode = 0x74;

// The third shape's operands.  Its prologue is one byte longer, so everything
// after the frame moves: branch at +0x1f, hash call at +0x24, pattern 41 bytes.
constexpr size_t kTableGetBranchAtThird = 5 + 5 + 5 + 2 + 4 + 4 + 3 + 3;  // 0x1f
constexpr size_t kTableGetBranchDispAtThird = kTableGetBranchAtThird + 1; // 0x20
constexpr size_t kTableGetHashCallAtThird = kTableGetBranchAtThird + 2 + 3;  // 0x24
constexpr size_t kTableGetSigLenThird = kTableGetHashCallAtThird + 5;     // 0x29

constexpr TableGetSpelling kTableGetSpellings[] = {
    {kTableGetSig,      kTableGetSigLen,      kTableGetBranchAt,
     kTableGetBranchDispAt, kTableGetHashCallAt},
    {kTableGetSigNewer, kTableGetSigLenNewer, kTableGetBranchAt,
     kTableGetBranchDispAt, kTableGetHashCallAt},
    {kTableGetSigThird, kTableGetSigLenThird, kTableGetBranchAtThird,
     kTableGetBranchDispAtThird, kTableGetHashCallAtThird},
};
constexpr size_t kTableGetSpellingCount =
    sizeof kTableGetSpellings / sizeof kTableGetSpellings[0];

// Every offset has to land inside the pattern it was derived from: a pattern
// that lost or gained a byte in the middle moves one of these out of the bytes
// it is read from, and reading a displacement out of whatever follows the
// pattern is the failure these refuse.  Same shape as the sibling modules'.
static_assert(kLoadBindingSigLen == 67,
              "the loader pattern is 67 bytes; an offset that no longer lands "
              "inside it would be read out of whatever follows");
static_assert(kCookieLeaAt + pattern::kRipInsnLen <= kLoadBindingSigLen,
              "the cookie `mov` has to fit inside the pattern: its displacement "
              "is read from the pattern's bytes, not from the function's");
static_assert(kKeyLeaAt + pattern::kRipInsnLen <= kLoadBindingSigLen,
              "the first attribute `lea` has to fit inside the pattern");
static_assert(kGetterCallAt + 5 <= kLoadBindingSigLen,
              "the pattern's own call has to be callable from the pattern's bytes");
static_assert(kBodyReadDispAt < kLoadBindingSigLen,
              "the body-text displacement is the pattern's last byte");
static_assert(kLoaderSigLen == 31, "the loader pattern is 31 bytes");
static_assert(kStatusLeaAt + pattern::kRipInsnLen <= kLoaderSigLen,
              "the default-status `lea` has to fit inside the pattern");
static_assert(kNodeCtorSigLen == 43, "the constructor pattern is 43 bytes");
static_assert(kCtorCallAt + 5 <= kNodeCtorSigLen,
              "the constructor's call has to be callable from the pattern's bytes");
static_assert(kCtorBodyDispAt < kNodeCtorSigLen,
              "the body-text displacement is the pattern's last byte");
static_assert(kNodeSetValueSigLen == 51, "the setter pattern is 51 bytes");
static_assert(kTableGetSigLen == 52, "the lookup shape is 52 bytes");
static_assert(kTableGetHashCallAt + 5 <= kTableGetSigLen,
              "the lookup's hash call has to be callable from the shape's bytes");
static_assert(kTableGetBranchDispAt < kTableGetSigLen,
              "the lookup's branch displacement is inside the shape");

// The later spellings, held to the same rule: every offset lands in the bytes
// of the pattern it is read from, and each length is the pattern's own.
static_assert(kLoadBindingSigLenNewer == 66,
              "the later loader pattern is 66 bytes");
static_assert(kCookieLeaAtNewer + pattern::kRipInsnLen <= kLoadBindingSigLenNewer,
              "the later cookie `mov` has to fit inside its pattern");
static_assert(kKeyLeaAtNewer + pattern::kRipInsnLen <= kLoadBindingSigLenNewer,
              "the later first attribute `lea` has to fit inside its pattern");
static_assert(kGetterCallAtNewer + 5 <= kLoadBindingSigLenNewer,
              "the later getter call has to be callable from the pattern's bytes");
static_assert(kBodyReadDispAtNewer < kLoadBindingSigLenNewer,
              "the later body-text displacement is the pattern's last byte");
static_assert(kLoaderSigLenNewer == 34, "the later loader pattern is 34 bytes");
static_assert(kStatusLeaAtNewer + pattern::kRipInsnLen <= kLoaderSigLenNewer,
              "the later default-status `lea` has to fit inside its pattern");
static_assert(kNodeSetValueSigLenNewer == 39, "the later setter pattern is 39 bytes");
static_assert(kTableGetSigLenNewer == 40, "the later lookup shape is 40 bytes");
static_assert(kTableGetHashCallAt + 5 <= kTableGetSigLenNewer,
              "the later shape's hash call has to be callable from its bytes");
static_assert(kTableGetBranchDispAt < kTableGetSigLenNewer,
              "the later shape's branch displacement is inside it");

static_assert(kTableGetSigLenThird == 41, "the third lookup shape is 41 bytes");
static_assert(kTableGetBranchAtThird == 0x1f,
              "the third shape's branch is one byte past the earlier shapes'");
static_assert(kTableGetHashCallAtThird + 5 <= kTableGetSigLenThird,
              "the third shape's hash call has to be callable from its bytes");
static_assert(kTableGetBranchDispAtThird < kTableGetSigLenThird,
              "the third shape's branch displacement is inside it");
static_assert(sizeof kTableGetSpellings / sizeof kTableGetSpellings[0] == 3,
              "every table-lookup spelling needs a row: the loop that scans "
              "them is the only thing that knows three exist");

// --- the opcode shapes the checks scan for -----------------------------------

// `C3`, `EB` and `E9`.  The extent a caller hands this file is held to ending on
// an exit, and "an exit" is broader here than in the sibling modules: `loadBinding`
// and `setValue` end `EB C7` on the early releases -- a short jump back into
// their own epilogue, which MSVC emits when the tail is shared between a
// fall-through exit and a jump.  Both were measured on all four releases;
// refusing a function for returning by jumping to its own `ret` would be
// refusing the client for being compiled.
//
// The later compiler reaches for `E9 rel32` in both places it did that.  In
// `loadBinding` the target is still inside the function's own extent, so the
// same rule holds.  In `setValue` the target is *outside*: it is the shared
// string-assign function, and the tail call makes the setter's last instruction
// a jump into another function's first.  So `E9` is accepted only when its
// target is inside the body, or is itself a function start that the caller can
// corroborate -- and the one caller that passes a body (`CheckIn`) does.
constexpr uint8_t kRetOpcode = 0xC3;
constexpr uint8_t kJmpShortOpcode = 0xEB;
constexpr uint8_t kJmpNearOpcode = 0xE9;

// `E8`.  Every call this file makes a claim about is a `call rel32`, which is
// what a scan for `E8` plus a target test finds; a register-indirect call would
// not be scanned for, and a release that used one would fail the count rather
// than be missed.
constexpr uint8_t kCallOpcode = 0xE8;

// `48 8D 4F d` -- `lea rcx, [rdi+d]`, the loader passing a member of `this` --
// immediately followed by `E8 rel32`.
//
// `rdi` is `this` because the pattern's own `48 8B F9` says so, four bytes of
// which are inside the signature.  The call has to be the *next* instruction and
// not merely nearby: a lea followed by something else is not an argument being
// set up.
//
// The later compiler keeps `this` in `rbx` for the same read, so the first three
// bytes become `48 8D 4B`; the displacement and the following call are shaped
// identically.  Both spellings are scanned for, and the checks group the hits
// rather than counting them, because the later `loadBinding` also guards an
// insert with a third lea whose target is *not* the lookup -- a guard triplet
// that a bare count of three would read as three duplicate checks.
constexpr uint8_t kGuardLea[3] = {0x48, 0x8D, 0x4F};
constexpr uint8_t kGuardLeaNewer[3] = {0x48, 0x8D, 0x4B};
constexpr size_t kGuardLen = 4 + 5;

// `48 8B 0D disp32` -- `mov rcx, [rip+d]` -- whole in seven bytes, sitting
// immediately before each of the loader's call sites.  The plugin's route to the
// bindings object is this instruction: it is how the client's own callers load
// `this`, so it is `CGUIBindings::get()` with the address read out of the bytes
// rather than written down as a constant.
constexpr uint8_t kCellLoad[3] = {0x48, 0x8B, 0x0D};
constexpr size_t kCellLoadLen = 7;

// `48 89 05 disp32` -- `mov [rip+d], rax` -- the instruction a static
// initializer uses to write a vtable into an object's first qword.
//
// The later releases leave the status object zero in the file's image of it and
// assign its vtable from a function the CRT runs before anything uses it, so
// the object's first qword is not where the vtable is written -- the store is.
// `Resolve` reads that store to find the vtable rather than treating a zero as
// "no status", because the object is still the client's own and the plugin still
// passes it.
constexpr uint8_t kStoreRax[3] = {0x48, 0x89, 0x05};

// `49 8B CE FF 50 18` -- `mov rcx, r14 ; call qword [rax+0x18]` -- the shape of
// the client reporting through the fourth argument's vtable.
//
// The later compiler copies `rsi` -- where its own pattern put the fourth
// argument (`49 8B F1`) -- into `rcx` instead of `r14`, so the call is spelled
// `48 8B CE FF 50 18`.  The callee is the same slot of the same object; only the
// register the argument lives in changed, and the pattern already says which
// register that is.
constexpr uint8_t kStatusCall[6] = {0x49, 0x8B, 0xCE, 0xFF, 0x50, 0x18};
constexpr uint8_t kStatusCallNewer[6] = {0x48, 0x8B, 0xCE, 0xFF, 0x50, 0x18};
constexpr size_t kStatusCallLen = 6;

// The register a key travels in: the second argument of the loader's getter and
// of `setValue` alike, which is `rdx`.  `Leas` decodes it from the modrm byte.
constexpr size_t kKeyRegister = 2;

// The register a vtable-producing `lea` writes in the static initializer the
// later releases use: `rax`, which is where the `mov [rip+d], rax` that follows
// reads it.  `Leas` decodes it from the modrm byte, the same way it decodes
// `kKeyRegister`; `Resolve` uses it to find the one `lea` before the store.
constexpr size_t kVtableRegister = 0;

// What the client prefixes a binding header with when it looks one up.
//
// A header is not a separate table: `Bindings.xml`'s `<Binding header="...">`
// and its header both land in `keycmd_tsht_`, and the client tells them apart by
// this prefix on the key.  It is a byte string the plugin has to write the same
// way the client does, so it lives here rather than at the one call -- and it is
// not `kHeaderKey`, which is the *attribute* name the node carries.
constexpr const char* kHeaderPrefix = "HEADER_";

// --- the checks' shared pieces ----------------------------------------------

Targets g_targets;
bool g_ready = false;

// The one match, or null with `error` set.  A forwarder so that this module
// names its own re-derivation tool once -- the rule itself is
// src/common/pattern.cpp's, since a second copy of "what counts as ambiguous" is a
// second chance for two modules to disagree about it.
uint8_t* Unique(uint8_t* text, size_t size, const char* sig, const char* name,
                std::string& error) {
    return pattern::Unique(text, size, sig, name, kTool, error);
}

// The one match across a pattern's two spellings, or null with `error` set.
//
// The rule is `interact_api.cpp`'s, stated there and in `reaction_api.cpp` and
// `lua_api.cpp`: the one match has to be the *total* across the pair.  Falling
// back from the earlier spelling to the later would accept a release on which
// both match -- which means one of them is no longer a signature -- and would
// never notice the earlier pattern starting to match somewhere else once the
// later one exists.
//
// `newer` says which spelling the match came from, because the offsets into it
// and the shapes that surround it are per-spelling: the earlier function's
// registers are not the later one's, so a check that read the earlier offsets
// out of the later bytes would be reading real instructions and drawing the
// wrong conclusions from them.
uint8_t* UniqueEither(uint8_t* text, size_t size, const char* sig,
                      const char* sig_newer, const char* name,
                      std::string& error, bool* newer) {
    pattern::Signature earlier_sig, newer_sig;
    if (!pattern::Compile(sig, earlier_sig) ||
        !pattern::Compile(sig_newer, newer_sig)) {
        error = std::string("a ") + name + " signature failed to compile "
                "(internal error)";
        return nullptr;
    }
    std::vector<size_t> hits = pattern::Scan(text, size, earlier_sig);
    const std::vector<size_t> newer_hits = pattern::Scan(text, size, newer_sig);
    const bool matched_earlier = !hits.empty() && newer_hits.empty();
    hits.insert(hits.end(), newer_hits.begin(), newer_hits.end());
    if (hits.empty()) {
        error = std::string(name) + " signature not found in either spelling "
                "-- the client layout has changed; re-derive it with " + kTool;
        return nullptr;
    }
    if (hits.size() > 1) {
        error = "the two " + std::string(name) + " spellings match " +
                std::to_string(hits.size()) + " places in total; refusing to "
                "guess";
        return nullptr;
    }
    *newer = !matched_earlier;
    return text + hits[0];
}

// Where a `call rel32` whose opcode sits at `at` lands.
const uint8_t* CalledFrom(const uint8_t* at) {
    return detour::RelativeTarget(const_cast<uint8_t*>(at));
}

// `pattern::RipTarget` for a reader that is const throughout.  The cast is here
// once rather than at ten call sites, and it is the same cast `pattern::Unique`
// makes internally: the buffers this file reads are `.text`, which the client
// may execute.
const uint8_t* RipTarget(const uint8_t* opcode, size_t disp_at) {
    return pattern::RipTarget(const_cast<uint8_t*>(opcode), disp_at);
}

// A number as lowercase hex, for the refusals -- `std::to_string` on an offset
// prints decimal behind a `0x`, and a reader comparing it against a
// disassembly is owed the base it was written in.
std::string Hex(int64_t v) {
    static const char kDigits[] = "0123456789abcdef";
    const bool negative = v < 0;
    uint64_t u = negative ? 0u - static_cast<uint64_t>(v)
                          : static_cast<uint64_t>(v);
    std::string out;
    do {
        out.insert(out.begin(), kDigits[u & 0xF]);
        u >>= 4;
    } while (u != 0);
    return negative ? "-" + out : out;
}

// An address as an offset into the image, for the messages below.
//
// RVAs rather than addresses, and that is a decision about the *reader*: a
// relocated address is different on every launch and can only be compared
// against a debugger attached to this process, while an RVA is what
// `the analysis scripts` prints and what a disassembler shows.  Every caller is
// in `Resolve`, which only ever runs against the live image -- the
// buffer-relative messages in `CheckIn` print offsets from the buffer it was
// handed, because a synthetic buffer has no image base to subtract.
std::string Rva(const uint8_t* at) {
    return "0x" + Hex(static_cast<int64_t>(at - image::Base()));
}

// True when [begin, end) ends on an exit: a `ret`, a short jump that lands back
// inside the range, or a near jump that either lands back inside the range or
// tail-calls a function the caller can corroborate.
//
// The second half is not a convenience: two of the five functions this file
// binds -- `loadBinding` and `setValue` -- end `EB C7`, jumping backwards into
// an epilogue the compiler shared.  The test is "ends on an exit" rather than
// "ends on a `ret`" for that reason, and the alternative -- accepting any extent
// at all -- would make every offset in this file an offset into whatever
// function the extent ran into.
//
// The later compiler uses `E9 rel32` for both of those shared tails, and the
// two land in different places.  `loadBinding`'s jumps back into its own body,
// which the first clause already covers.  `setValue`'s jumps *out*, to the
// string-assign function it tail-calls -- so that target is accepted when the
// caller's `body` says a function begins exactly there.  "A function starts at
// the target" is the whole claim: a near jump to the middle of another function
// is not a tail call, and a near jump to a function start is what a tail call
// compiles to.  The jump is read backwards, from the last bytes, so nothing here
// reads past the extent.
bool EndsOnExit(const uint8_t* begin, const uint8_t* end, BodyLookup body) {
    if (end <= begin) {
        return false;
    }
    if (end[-1] == kRetOpcode) {
        return true;
    }
    if (end - begin >= 2 && end[-2] == kJmpShortOpcode) {
        const int8_t rel = static_cast<int8_t>(end[-1]);
        const uint8_t* const target = end + rel;
        return target >= begin && target < end;
    }
    if (end - begin >= 5 && end[-5] == kJmpNearOpcode) {
        const int32_t rel = static_cast<int32_t>(
            static_cast<uint32_t>(end[-4]) | (static_cast<uint32_t>(end[-3]) << 8) |
            (static_cast<uint32_t>(end[-2]) << 16) |
            (static_cast<uint32_t>(end[-1]) << 24));
        const uint8_t* const target = end + rel;
        if (target >= begin && target < end) {
            return true;
        }
        Body tail;
        return body != nullptr && body(target, tail) && tail.begin == target;
    }
    return false;
}

// Ask the caller where the function containing `at` is, and hold the answer to
// what the pattern found.
//
// The same two claims interact_api.cpp's `BodyOf` makes, for the same reasons --
// the extent has to *begin* where the pattern independently put the function,
// and it has to end on an exit -- with this file's `EndsOnExit` in place of the
// `ret` test, and with the reason written at that function rather than here.
bool BodyOf(BodyLookup body, const uint8_t* text, size_t size, const uint8_t* at,
            const char* what, Body& out, std::string& error) {
    Body got;
    if (body == nullptr || !body(at, got)) {
        error = std::string("the caller cannot say where the function "
                            "containing ") + what + " ends, and a byte scan "
                "cannot work it out: every offset in this file is read out of "
                "the function's own bytes, and there is no `C3` scan that can "
                "bound it -- refusing";
        return false;
    }
    if (got.begin == nullptr || got.end == nullptr || got.begin > got.end ||
        got.begin < text || got.end > text + size) {
        error = std::string("the answer for ") + what + "'s body is +0x" +
                Hex(static_cast<int64_t>(got.begin - text)) + "..+0x" +
                Hex(static_cast<int64_t>(got.end - text)) +
                ", which is not a range inside the buffer this check was given";
        return false;
    }
    if (got.begin != at) {
        error = std::string(what) + "'s entry is at +0x" +
                Hex(static_cast<int64_t>(at - text)) +
                ", but the function containing it begins at +0x" +
                Hex(static_cast<int64_t>(got.begin - text)) +
                "; the pattern matched inside a function that is not the one it "
                "claims -- refusing";
        return false;
    }
    if (!EndsOnExit(got.begin, got.end, body)) {
        error = std::string(what) + "'s body ends at +0x" +
                Hex(static_cast<int64_t>(got.end - text)) +
                " and its last instruction is not an exit -- not a `ret`, not a "
                "jump back into the function, and not a near jump to a function "
                "the caller can confirm starts there; the extent this check was "
                "handed is not the end of the function -- refusing";
        return false;
    }
    out = got;
    return true;
}

// The extent containing a *call site*.
//
// The same query as `BodyOf` with two of its claims dropped, and dropping them
// is the point: a call site is inside a function rather than at its entry, so
// "the extent begins here" is not a question to ask about one.  What is left is
// the part a call site does need -- the caller can say where the function ends,
// and the answer contains the site.
bool SiteBody(BodyLookup body, const uint8_t* text, size_t size, const uint8_t* at,
              const char* what, Body& out, std::string& error) {
    Body got;
    if (body == nullptr || !body(at, got)) {
        error = std::string("the caller cannot say where the function containing "
                            "the call to ") + what +
                " ends, and the claim this check makes is about that function "
                "rather than about the call -- refusing";
        return false;
    }
    if (got.begin == nullptr || got.end == nullptr || got.begin > got.end ||
        got.begin < text || got.end > text + size || at < got.begin ||
        at >= got.end) {
        error = std::string("the answer for the function containing the call to ") +
                what + " is +0x" + Hex(static_cast<int64_t>(got.begin - text)) +
                "..+0x" + Hex(static_cast<int64_t>(got.end - text)) +
                ", which does not contain the call at +0x" +
                Hex(static_cast<int64_t>(at - text)) + " -- refusing";
        return false;
    }
    out = got;
    return true;
}

// --- scanning for shapes -----------------------------------------------------
//
// Five scans, no decoder.  Each is a byte loop over a bounded range, and each
// one's comment says what it can be fooled by; what keeps them honest is that
// every result is *counted* or *compared* rather than used, so a false positive
// has to appear a specific number of times in a specific place to matter.

// A `lea r64, [rip+d]`, with the register it writes and where it lands.
struct Lea {
    const uint8_t* at = nullptr;
    size_t reg = 0;
    const uint8_t* target = nullptr;
};

// Every `lea r64, [rip+d]` in [begin, end).
//
// Two REX bytes appear: `48 8D` writes a register below r8 and `4C 8D` one at or
// above it.  The modrm byte's low three bits are the RIP-relative form's own
// signature -- mod = 00, rm = 101 -- and the register is the middle three, with
// REX.R adding eight.
//
// This can be fooled by these four bytes appearing inside an instruction's
// immediate.  What makes that harmless is the pairing: every use of a `Lea` is
// against a call it is supposed to feed, a lea that is not within the gap of
// such a call is not paired with anything, and the count of *paired* calls is
// what the checks require.
std::vector<Lea> Leas(const uint8_t* begin, const uint8_t* end) {
    std::vector<Lea> out;
    for (const uint8_t* at = begin; at + pattern::kRipInsnLen <= end; ++at) {
        if ((at[0] != 0x48 && at[0] != 0x4C) || at[1] != 0x8D ||
            (at[2] & 0xC7) != 0x05) {
            continue;
        }
        Lea lea;
        lea.at = at;
        lea.reg = static_cast<size_t>((at[2] >> 3) & 7) +
                  (at[0] == 0x4C ? 8u : 0u);
        lea.target = RipTarget(at, pattern::kRipDispLast);
        out.push_back(lea);
    }
    return out;
}

// The `lea` writing `reg` nearest before `at`, at or after `floor`, or null.
//
// "Nearest" rather than "at a fixed offset" because the compiler is free to
// reorder an argument setup, and the *floor* is what makes the pairing a claim
// about the client rather than about this file's arithmetic: for the ten
// attribute reads the floor is the previous read, because an argument for one
// call can sit after the call before it and nowhere else.  A release that hoisted
// a name load out of the sequence, or reused one register across two reads, puts
// the nearest lea outside the gap and the check refuses.
const Lea* NearestLea(const std::vector<Lea>& leas, size_t reg, const uint8_t* at,
                      const uint8_t* floor) {
    const Lea* best = nullptr;
    for (const Lea& lea : leas) {
        if (lea.reg != reg || lea.at >= at || lea.at < floor) {
            continue;
        }
        if (best == nullptr || lea.at > best->at) {
            best = &lea;
        }
    }
    return best;
}

// Every `call rel32` in [begin, end) whose target is `target`.
//
// The same scan the sibling modules make for their one-off call checks, made a
// loop because three of the checks here need *every* site rather than one: the
// ten reads, the loader's cell, and the loader's callers.
std::vector<const uint8_t*> CallSites(const uint8_t* begin, const uint8_t* end,
                                      const uint8_t* target) {
    std::vector<const uint8_t*> out;
    for (const uint8_t* at = begin; at + 5 <= end; ++at) {
        if (*at == kCallOpcode && CalledFrom(at) == target) {
            out.push_back(at);
        }
    }
    return out;
}

// Every `mov [rip+d], rax` in [begin, end) whose displacement names `target`.
//
// The sibling of `CallSites` for the one static initializer `Resolve` has to
// find.  A seven-byte constant can match inside an instruction, the same bargain
// every scan here makes, and the count is what pays for it: the caller requires
// exactly one store naming the status object, so a false positive would have to
// appear exactly where the real one does and name the same address.
std::vector<const uint8_t*> StoresNaming(const uint8_t* begin,
                                         const uint8_t* end,
                                         const uint8_t* target) {
    std::vector<const uint8_t*> out;
    for (const uint8_t* at = begin; at + pattern::kRipInsnLen <= end; ++at) {
        if (at[0] != kStoreRax[0] || at[1] != kStoreRax[1] ||
            at[2] != kStoreRax[2]) {
            continue;
        }
        if (RipTarget(at, pattern::kRipDispLast) == target) {
            out.push_back(at);
        }
    }
    return out;
}

// A duplicate check: `lea rcx, [this+d]` with a call immediately after it.
struct Guard {
    const uint8_t* at = nullptr;
    size_t disp = 0;
    const uint8_t* target = nullptr;
};

// Every guard in [begin, end) whose first three bytes are `prefix`.
//
// The prefix is a parameter rather than a constant because there are two of
// them -- `48 8D 4F` and `48 8D 4B` -- and the caller knows which register its
// own pattern put `this` in.  Scanning for both at once would let a release
// where the register meaning had changed satisfy the scan with leas read
// against a register the function does not use for `this`.
std::vector<Guard> Guards(const uint8_t* begin, const uint8_t* end,
                          const uint8_t* prefix) {
    std::vector<Guard> out;
    for (const uint8_t* at = begin; at + kGuardLen <= end; ++at) {
        if (at[0] != prefix[0] || at[1] != prefix[1] || at[2] != prefix[2] ||
            at[4] != kCallOpcode) {
            continue;
        }
        Guard guard;
        // The displacement is a disp8 here, and that is a fact about the
        // client's table rather than about this reader: a member past +0x7f
        // would have been emitted as `48 8D 8F disp32` and this scan would find
        // nothing, which fails the count below rather than reading the wrong
        // byte.
        guard.at = at;
        guard.disp = at[3];
        guard.target = CalledFrom(at + 4);
        out.push_back(guard);
    }
    return out;
}

// Every status call in [begin, end), in the given spelling.
//
// A six-byte constant, and it can match inside an instruction -- the same
// bargain the other scans make, and here the count is what pays for it: the
// client's error path has three of these in the loader, all with that exact
// shape, and a false positive would have to make four.  The two spellings
// differ only in the register the fourth argument is copied from, and the
// caller picks the one its own pattern's `mov` established.
std::vector<const uint8_t*> StatusCalls(const uint8_t* begin, const uint8_t* end,
                                        const uint8_t* bytes) {
    std::vector<const uint8_t*> out;
    for (const uint8_t* at = begin; at + kStatusCallLen <= end; ++at) {
        if (std::memcmp(at, bytes, kStatusCallLen) == 0) {
            out.push_back(at);
        }
    }
    return out;
}

// Every match of a *shape* -- a signature used as a check rather than as a way
// to find an address.
//
// `pattern::Unique` is not usable for this: the lookup's shape matches four
// functions on one release and three on the others, and all of them are
// plausible.  What makes the ambiguity harmless is that this file never picks
// one of the matches -- it is handed an address by the loader's own bytes and
// asks whether that address is among them.
struct Shape {
    bool compiled = false;
    std::vector<const uint8_t*> at;
};

Shape FindShape(uint8_t* text, size_t size, const char* sig) {
    Shape hits;
    pattern::Signature compiled;
    if (!pattern::Compile(sig, compiled)) {
        return hits;
    }
    hits.compiled = true;
    for (size_t offset : pattern::Scan(text, size, compiled)) {
        hits.at.push_back(text + offset);
    }
    return hits;
}

// --- reading the image's data ------------------------------------------------
//
// The agreements that are not about code, and the only part of this file that
// reads a section other than `.text`.
//
// `image::` has no enumerator: everything it offers is a question about *one*
// address, because every caller before this one had an address already and only
// needed to know whether it was allowed to read it.  Here the plugin has a
// *string* and needs its address, so the section table is walked directly.
//
// Which sections, and that is a decision rather than a filter: every section
// without `IMAGE_SCN_MEM_EXECUTE`.  Not `.data` by name -- the plugin has been
// bitten by section names not being what the linker called things (image.h says
// so at the top), and a release that put the anchor string in `.rdata` would be
// a release this refused for a reason that has nothing to do with the binding.
//
// A section whose span cannot be read is *skipped* rather than refused, and the
// counts below are what makes that safe: the anchor is required to occur exactly
// once, so a section quietly dropped from the scan turns a one into a zero and
// the check refuses.

// How many sections were walked, so that a walk that visited nothing can be told
// from a walk that found nothing in what it visited.
struct DataWalk {
    size_t sections = 0;
};

template <typename F>
DataWalk ForEachDataSection(F&& f) {
    DataWalk walk;
    const uint8_t* const base = image::Base();
    const IMAGE_NT_HEADERS* const nt = image::NtHeaders();
    if (base == nullptr || nt == nullptr) {
        return walk;
    }
    const uint8_t* const end = base + nt->OptionalHeader.SizeOfImage;
    const IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
    for (unsigned i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++sec) {
        if ((sec->Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0) {
            continue;
        }
        const uint8_t* const start = base + sec->VirtualAddress;
        if (start < base || start >= end) {
            continue;
        }
        // The mapped extent, clamped to the image -- and the clamp is not
        // defensive.  `VirtualSize` is the allocated size and `SizeOfRawData`
        // the initialized one, and a linker may set either below the other, so
        // the larger is what a scan has to read (`image::InWritableData`
        // measures the same way); but the larger can also run past the end of
        // the *image*, which for the last section is the ordinary case, and a
        // string read out of the padding beyond it would be a read of unmapped
        // memory.  Clamping keeps the section's real bytes in the scan, which
        // skipping the whole section would not.
        size_t span = sec->Misc.VirtualSize;
        if (sec->SizeOfRawData > span) {
            span = sec->SizeOfRawData;
        }
        const size_t room = static_cast<size_t>(end - start);
        if (span > room) {
            span = room;
        }
        if (span == 0) {
            continue;
        }
        ++walk.sections;
        f(start, span);
    }
    return walk;
}

// Every occurrence of `needle` -- terminator included -- in the image's data,
// and how many sections the walk could read.
struct StringHits {
    size_t sections = 0;
    std::vector<const uint8_t*> at;
};

StringHits FindText(const char* needle) {
    const size_t len = std::strlen(needle) + 1;
    StringHits hits;
    ForEachDataSection([&](const uint8_t* start, size_t span) {
        ++hits.sections;
        if (span < len) {
            return;
        }
        for (size_t i = 0; i + len <= span; ++i) {
            if (start[i] == static_cast<uint8_t>(needle[0]) &&
                std::memcmp(start + i, needle, len) == 0) {
                hits.at.push_back(start + i);
            }
        }
    });
    return hits;
}

// Every `lea` in the function containing `function` whose target is `wanted`.
//
// The census the two string agreements are made with: the claim is never "this
// string exists" -- both strings are in the image whether or not the plugin is
// right -- but "the function this pattern found is the one that names it".
size_t LeasNaming(const uint8_t* function, const uint8_t* wanted,
                  std::string& error) {
    image::Extent extent;
    if (!image::FunctionExtent(function, extent)) {
        error = "the exception directory no longer says where the function at rva " +
                Rva(function) +
                " ends, which it did when the same query was made a moment "
                "ago; the image changed under this check -- refusing";
        return 0;
    }
    size_t named = 0;
    for (const Lea& lea : Leas(extent.begin, extent.end)) {
        if (lea.target == wanted) {
            ++named;
        }
    }
    return named;
}

// How many `lea`s in the function containing `function` name a string whose
// bytes end with `suffix`.
//
// The source path is the one agreement where the client's spelling changed
// without the claim changing: the early releases name the `UIBindings.cpp`
// path as it is spelled in `kSourcePath`, and the later compiler names the full
// build path that ends with it.  Comparing the tail is what makes one rule cover
// both, and it is still an identity claim -- 27 bytes of a path no other string
// in the image ends with.
//
// The string is read through `image::Text` with `kSourcePathCap`, because a
// `lea` in the loader's extent may point at anything the function uses -- an
// attribute name, a format string -- and reading a `strlen` off the end of one
// is exactly what the bound is for.
size_t LeasNamingSuffix(const uint8_t* function, const char* suffix,
                        std::string& error) {
    image::Extent extent;
    if (!image::FunctionExtent(function, extent)) {
        error = "the exception directory no longer says where the function at rva " +
                Rva(function) +
                " ends, which it did when the same query was made a moment "
                "ago; the image changed under this check -- refusing";
        return 0;
    }
    const size_t suffix_len = std::strlen(suffix);
    size_t named = 0;
    for (const Lea& lea : Leas(extent.begin, extent.end)) {
        const char* const text = image::Text(lea.target, kSourcePathCap);
        if (text == nullptr) {
            continue;
        }
        const size_t len = std::strlen(text);
        if (len >= suffix_len &&
            std::strcmp(text + len - suffix_len, suffix) == 0) {
            ++named;
        }
    }
    return named;
}

}  // namespace

bool CheckIn(uint8_t* text, size_t size, BodyLookup body, Targets& out,
             std::string& error) {
    out = Targets{};
    if (text == nullptr || size == 0) {
        error = "the buffer this check was handed is empty; there is nothing to "
                "scan -- refusing";
        return false;
    }
    const uint8_t* const limit = text + size;

    // --- the loader ----------------------------------------------------------
    //
    // First, because most of what follows is an offset inside *its* extent: the
    // ten reads, the two guards and the tag branch are all statements about
    // this function, and an extent that is wrong makes every one of them a
    // statement about somebody else's code.

    bool lb_newer = false;
    uint8_t* const load =
        UniqueEither(text, size, kLoadBindingSig, kLoadBindingSigNewer,
                     "the key-binding loader", error, &lb_newer);
    if (load == nullptr) {
        return false;
    }
    // The offsets into, and the shapes around, the spelling that matched.  Each
    // is selected once here rather than at every use, so that a reader can see
    // the whole set in one place and so that no check can accidentally mix an
    // earlier offset with a later body.
    const size_t cookie_lea_at = lb_newer ? kCookieLeaAtNewer : kCookieLeaAt;
    const size_t key_lea_at = lb_newer ? kKeyLeaAtNewer : kKeyLeaAt;
    const size_t getter_call_at = lb_newer ? kGetterCallAtNewer : kGetterCallAt;
    const size_t body_read_disp_at =
        lb_newer ? kBodyReadDispAtNewer : kBodyReadDispAt;
    const size_t load_sig_len =
        lb_newer ? kLoadBindingSigLenNewer : kLoadBindingSigLen;
    const uint8_t* const guard_prefix = lb_newer ? kGuardLeaNewer : kGuardLea;
    const uint8_t* const status_call_bytes =
        lb_newer ? kStatusCallNewer : kStatusCall;

    Body lb;
    if (!BodyOf(body, text, size, load, "the key-binding loader", lb, error)) {
        return false;
    }
    if (lb.end < load + load_sig_len) {
        error = "the key-binding loader's body is " +
                std::to_string(lb.end - load) +
                " bytes and the pattern that found it is " +
                std::to_string(load_sig_len) +
                "; the extent ends inside the signature, so the offsets this "
                "check reads are not in the function it was told about -- "
                "refusing";
        return false;
    }

    // The `/GS` cookie, and the one thing a buffer can say about it: it has to
    // leave.  A function with a 0x470-byte frame reads a cookie, and a cookie is
    // a writable global -- `Resolve` says *writable*, a buffer can only say "not
    // here".
    const uint8_t* const cookie = RipTarget(load + cookie_lea_at,
                                            pattern::kRipDispLast);
    if (cookie >= text && cookie < limit) {
        error = "the /GS-cookie displacement in the key-binding loader resolves "
                "to +0x" + Hex(static_cast<int64_t>(cookie - text)) +
                ", inside the .text this check was given; the cookie is a "
                "writable global, so the operand was read from the wrong offset "
                "or the pattern matched something else -- refusing";
        return false;
    }
    out.cookie = const_cast<uint8_t*>(cookie);

    // The body-text displacement, read as a single byte because that is what
    // `mov rax, [rsi+d]` carries: a field past +0x7f would have been emitted as
    // a disp32, the byte here would be a REX prefix, and the pattern would not
    // have matched in the first place.
    out.bodyTextOffset = load[body_read_disp_at];
    if (out.bodyTextOffset + sizeof(uint8_t*) > kNodeBytes) {
        error = "the key-binding loader reads `body_text_` at +0x" +
                Hex(static_cast<int64_t>(out.bodyTextOffset)) +
                " of a node, and this plugin's node is " +
                std::to_string(kNodeBytes) +
                " bytes; a pointer does not fit inside the buffer the plugin "
                "hands the client, so the client would write past it -- "
                "refusing";
        return false;
    }

    // --- the ten attribute reads --------------------------------------------
    //
    // The load-bearing check of the file.  Everything else here is an identity
    // question -- is this address this function -- and this is a question about
    // *shape*: a function that reads exactly ten named attributes through one
    // getter is the function that parses `<Binding>` elements, whatever its
    // first 67 bytes look like on the release in front of you.
    //
    // The count is what a pattern cannot express.  `pattern::Unique` says "one
    // match anywhere in `.text`", which a longer function beginning identically
    // would also satisfy; "ten calls of this one callee, before this extent
    // ends" cannot be satisfied by anything but the function that does it.

    const std::vector<Lea> leas = Leas(lb.begin, lb.end);
    // The getter is the *callee* of the pattern's own call -- `CalledFrom` of
    // it, not the offset the call sits at.  The two are one `E8` apart and
    // nothing else distinguishes them: `load + getter_call_at` is an address
    // inside this very function, so a count taken against it is a count of the
    // calls that land in the middle of the loader's own body, which is zero on
    // every release.  `the analysis scripts` derives the same address
    // (`lua.call_target` of the pattern's call) and this host's synthetic
    // `.text` is what made the difference visible: it is the only place both
    // readings of that offset can be pointed at something real.
    const uint8_t* const getter = CalledFrom(load + getter_call_at);
    const std::vector<const uint8_t*> reads =
        CallSites(lb.begin, lb.end, getter);
    if (reads.size() != kAttributeReads) {
        error = "the key-binding loader's extent calls the getter -- the "
                "function the pattern's own call at +0x" +
                Hex(static_cast<int64_t>(getter_call_at)) +
                " lands on -- " + std::to_string(reads.size()) +
                " time(s), and the loader reads exactly " +
                std::to_string(kAttributeReads) +
                " attributes through one getter -- the count is the check, so a "
                "release that changed the loader is a release this binding has "
                "to be re-derived for rather than a number to adjust -- "
                "refusing";
        return false;
    }

    const uint8_t* floor = lb.begin;
    for (size_t i = 0; i < kAttributeReads; ++i) {
        const Lea* const key = NearestLea(leas, kKeyRegister, reads[i], floor);
        if (key == nullptr) {
            error = "the call at +0x" + Hex(static_cast<int64_t>(reads[i] - load)) +
                    " of the key-binding loader has no `lea rdx, [rip+d]` "
                    "between it and +0x" + Hex(static_cast<int64_t>(floor - load)) +
                    "; an attribute read passes its name in the second argument, "
                    "so a call with no name before it is not one -- refusing";
            return false;
        }
        if (static_cast<size_t>(reads[i] - key->at) > kAttributeLeaGap) {
            error = "the nearest `lea rdx` before the call at +0x" +
                    Hex(static_cast<int64_t>(reads[i] - load)) +
                    " of the key-binding loader is " +
                    std::to_string(reads[i] - key->at) +
                    " bytes before it, and an argument the compiler sets up for "
                    "*this* call sits within " +
                    std::to_string(kAttributeLeaGap) +
                    " bytes of it (the ten measured gaps are 10 to 18); a lea "
                    "that far back belongs to an earlier call -- refusing";
            return false;
        }
        if (key->target >= text && key->target < limit) {
            error = "the key the call at +0x" +
                    Hex(static_cast<int64_t>(reads[i] - load)) +
                    " of the key-binding loader passes resolves to +0x" +
                    Hex(static_cast<int64_t>(key->target - text)) +
                    ", inside the .text this check was given; an attribute name "
                    "is a string, so this is a read of executable memory that "
                    "happens to be NUL-terminated somewhere -- refusing";
            return false;
        }
        // The first read is the pattern's own, and this is where the two halves
        // of the check meet: the pattern's bytes say the lea feeding it is at
        // this offset, and the scan just found the nearest lea *before the
        // call*, which is a different route to the same instruction.  If they
        // disagree, one of the two offsets in this file is wrong, and the
        // attribute read pairs below would be pairing strings with the wrong
        // calls.
        if (i == 0 && key->at != load + key_lea_at) {
            error = "the lea feeding the pattern's own call is at +0x" +
                    Hex(static_cast<int64_t>(key->at - load)) +
                    " of the key-binding loader, and the pattern's bytes put it "
                    "at +0x" + Hex(static_cast<int64_t>(key_lea_at)) +
                    "; the offset this check reads pairs keys at and the bytes "
                    "it matched disagree -- refusing";
            return false;
        }
        out.attributeKey[i] = const_cast<uint8_t*>(key->target);
        floor = reads[i];
    }

    // --- the two duplicate checks -------------------------------------------
    //
    // `keycmd_tsht_` is one table holding both bindings and their headers (the
    // client looks a header up under a `HEADER_` prefix in the same table), so
    // the loader's two duplicate checks are the same member passed to the same
    // function -- and that sameness is what this check is: two spells of one
    // claim, at two places in the function, found by scanning rather than by
    // reading either displacement out of the pattern.
    //
    // The later releases carry a *third* guard, and it is not a duplicate check:
    // the insert path passes a different callee.  So the check groups the hits
    // by (displacement, callee) rather than counting them: exactly one pair has
    // to occur exactly twice, no pair more than twice, and no second pair twice.
    // A release whose duplicate checks were emitted against two different
    // functions, or which grew a third duplicate check, is refused here rather
    // than being averaged into a count of three.

    const std::vector<Guard> guards = Guards(lb.begin, lb.end, guard_prefix);
    struct GuardGroup {
        size_t disp = 0;
        const uint8_t* target = nullptr;
        size_t count = 0;
    };
    std::vector<GuardGroup> groups;
    for (const Guard& guard : guards) {
        bool merged = false;
        for (GuardGroup& known : groups) {
            if (known.disp == guard.disp && known.target == guard.target) {
                ++known.count;
                merged = true;
                break;
            }
        }
        if (!merged) {
            GuardGroup group;
            group.disp = guard.disp;
            group.target = guard.target;
            group.count = 1;
            groups.push_back(group);
        }
    }
    const GuardGroup* duplicate = nullptr;
    for (const GuardGroup& known : groups) {
        if (known.count > 2) {
            error = "the key-binding loader's extent passes +0x" +
                    Hex(static_cast<int64_t>(known.disp)) +
                    " off `this` to the function at +0x" +
                    Hex(static_cast<int64_t>(known.target - text)) +
                    " " + std::to_string(known.count) +
                    " time(s); the two duplicate checks are one member looked "
                    "up two ways, and a third call of that same pair is a third "
                    "check the plugin's guards do not model -- refusing";
            return false;
        }
        if (known.count == 2) {
            if (duplicate != nullptr) {
                error = "the key-binding loader's extent holds two different "
                        "(displacement, callee) pairs that each occur twice "
                        "(+0x" + Hex(static_cast<int64_t>(duplicate->disp)) +
                        " and +0x" + Hex(static_cast<int64_t>(known.disp)) +
                        " off `this`); one table checked under two names is the "
                        "assumption the plugin's guards are built on, and two "
                        "pairs is a loader this binding has not been checked "
                        "against -- refusing";
                return false;
            }
            duplicate = &known;
        }
    }
    if (duplicate == nullptr) {
        error = "the key-binding loader's extent holds " +
                std::to_string(guards.size()) +
                " `lea rcx, [this+d]` immediately followed by a call, and no "
                "(displacement, callee) pair occurs exactly twice; the loader "
                "passes its member table to exactly two duplicate lookups -- one "
                "for a binding name and one for a header name -- and a release "
                "without such a pair is a release this binding has to be "
                "re-derived for -- refusing";
        return false;
    }
    out.tableOffset = duplicate->disp;
    out.tableGet = const_cast<uint8_t*>(duplicate->target);

    // --- the lookup those two checks call ------------------------------------
    //
    // The address comes from the loader's own bytes; this asks whether it is the
    // shape the plugin derived its binding from.  Not `Unique`: the shape is not
    // unique, and it does not need to be -- the question is whether *this*
    // address is one of the matches, and the count of matches is in the refusal
    // so that a reader can tell "the shape moved" from "the address did".
    //
    // All three spellings are scanned, because the loader's guard names an
    // address and any spelling of the shape is a valid answer to "is this the
    // table lookup".  Exactly one hit across the three may be that address,
    // and which spelling it belongs to decides how many bytes the extent below
    // has to contain and where this file reads the branch and the hash call.
    // The earlier and later shapes put those at the same offsets; the third
    // does not, so the spelling -- not a shared constant -- is what the checks
    // below use.

    Shape lookups[kTableGetSpellingCount];
    bool all_compiled = true;
    for (size_t i = 0; i < kTableGetSpellingCount; ++i) {
        lookups[i] = FindShape(text, size, kTableGetSpellings[i].sig);
        all_compiled = all_compiled && lookups[i].compiled;
    }
    if (!all_compiled) {
        error = "a table-lookup shape this module carries does not compile, "
                "which is a bug in the plugin and not in the image";
        return false;
    }
    size_t at_target = 0;
    const TableGetSpelling* lookup_spelling = nullptr;
    for (size_t i = 0; i < kTableGetSpellingCount; ++i) {
        for (const uint8_t* hit : lookups[i].at) {
            if (hit == out.tableGet) {
                ++at_target;
                lookup_spelling = &kTableGetSpellings[i];
            }
        }
    }
    const size_t lookup_sig_len = lookup_spelling != nullptr
                                      ? lookup_spelling->len
                                      : kTableGetSigLen;
    if (at_target != 1) {
        std::string counts;
        for (size_t i = 0; i < kTableGetSpellingCount; ++i) {
            counts += (i == 0 ? "" : ", ") + std::to_string(lookups[i].at.size());
        }
        error = "the address the key-binding loader's two duplicate checks call "
                "begins one of the three spellings of the table lookup this "
                "module carries " + std::to_string(at_target) +
                " time(s), and `pattern::Scan` finds " +
                counts + " function(s) with the three shapes in this buffer; "
                "the plugin's call into the client's table is derived from that "
                "shape, so an address that is not one of its matches is a "
                "different function -- refusing";
        return false;
    }
    Body tg;
    if (!BodyOf(body, text, size, out.tableGet, "the binding table lookup", tg,
                error)) {
        return false;
    }
    if (tg.end < out.tableGet + lookup_sig_len) {
        error = "the binding table lookup's body is " +
                std::to_string(tg.end - out.tableGet) +
                " bytes and the shape that found it is " +
                std::to_string(lookup_sig_len) +
                "; the extent ends inside the pattern -- refusing";
        return false;
    }

    // ...and the one wildcard in the shape that no offset names: the branch's
    // displacement.  `74 ??` is `je` past the hash call, taken when the table
    // has not been initialised; a short jump is encoded against its own end, so
    // a displacement that lands outside this function is a shape that matched
    // across a boundary rather than the client's lookup.  Both offsets come from
    // the spelling that matched, because the third shape's prologue is one byte
    // longer and its branch and call sit one byte later.
    const size_t branch_at = lookup_spelling->branch_at;
    const size_t branch_disp_at = lookup_spelling->branch_disp_at;
    const size_t hash_call_at = lookup_spelling->hash_call_at;
    if (out.tableGet[branch_at] != kJccShortOpcode) {
        error = "the binding table lookup's byte at +0x" +
                Hex(static_cast<int64_t>(branch_at)) +
                " is not the `74` of the conditional branch the shape carries; "
                "the offsets this file reads are the sums of the instruction "
                "lengths above, so a shape that lost or gained a byte in the "
                "middle moves the hash call out of the bytes it is read from "
                "-- refusing";
        return false;
    }
    const int8_t branch_disp =
        static_cast<int8_t>(out.tableGet[branch_disp_at]);
    const uint8_t* const branch_to =
        out.tableGet + branch_at + 2 + branch_disp;
    if (branch_to < tg.begin || branch_to >= tg.end) {
        error = "the binding table lookup's conditional branch at +0x" +
                Hex(static_cast<int64_t>(branch_at)) +
                " (the one that skips the hash call for an uninitialised "
                "table) lands at +0x" +
                Hex(static_cast<int64_t>(branch_to - out.tableGet)) +
                " of its own entry, outside its " +
                std::to_string(tg.end - tg.begin) +
                "-byte body; a short jump out of the function it was found in "
                "is a shape that matched across a function boundary -- "
                "refusing";
        return false;
    }

    // ...and its hash, called from inside the *loader's* extent.
    //
    // Two routes to one address, and this one is worth the sentence: the
    // lookup's own call is read out of the lookup's bytes, while where else the
    // hash is called from is read out of the loader's.  The loader reaches this
    // hash on its own, twice, in the path that inserts a parsed binding -- so a
    // lookup whose hash the loader never calls is somebody else's table, and
    // "the plugin calls the same lookup the client's duplicate checks do" becomes
    // a statement about the client's code rather than about this file's
    // offsets.  The count is not fixed: where in the loader's extent those
    // calls sit is the compiler's business, and the measured answer (+0x175 and
    // +0x1e7, the same on every release this plugin tracks) is recorded in
    // the design notes rather than asserted here.
    const uint8_t* const hash = CalledFrom(out.tableGet + hash_call_at);
    if (CallSites(lb.begin, lb.end, hash).empty()) {
        error = "the binding table lookup hashes its keys with the function at "
                "+0x" + Hex(static_cast<int64_t>(hash_call_at)) +
                " of its own entry, and the key-binding loader's extent does "
                "not call that function; the loader hashes its own keys with "
                "the same function the lookup it calls does, so a lookup whose "
                "hash the loader never reaches is a different table's -- "
                "refusing";
        return false;
    }

    // --- the status the plugin passes -----------------------------------------
    //
    // The loader's fourth argument is a status sink: the client's error paths
    // call a vtable slot on it, passing it in `rcx`, and the pattern's own move
    // of the fourth argument into a register (`4D 8B F1` on the earlier
    // releases, `49 8B F1` on the later ones) is what makes those bytes a
    // statement about *the status* rather than about some object the loader
    // happens to hold.
    //
    // The count is not required to be any particular number, and that is
    // deliberate: what the plugin needs is the shape existing at least once in
    // the function whose fourth argument it fills, and a release that changed
    // how many error paths report is a release that changed nothing the plugin
    // does.  `Resolve` makes the other half of the claim -- that the object the
    // port passes is the one this shape is about -- by walking the static's
    // vtable.

    const std::vector<const uint8_t*> status_calls =
        StatusCalls(lb.begin, lb.end, status_call_bytes);
    if (status_calls.empty()) {
        error = "the key-binding loader's extent holds no status call -- no "
                "`mov rcx, <the fourth argument> ; call qword [rax+0x18]` in "
                "either spelling -- and the loader reports through the fourth "
                "argument's vtable slot 0x18 (the pattern's own move of the "
                "fourth argument is what makes it recognizable); the status "
                "object the plugin passes is bound by that call existing, so an "
                "extent without one is not this function -- refusing";
        return false;
    }
    // Where the plugin's status object comes from is the *loader's* operand, not
    // this function's: the address read below is the one the loader substitutes
    // when its caller passes none.  Nothing is read out of `loadBinding` for it.

    // --- the node constructor ------------------------------------------------
    //
    // The plugin builds the node the loader reads, which means the plugin's idea of
    // where `body_text_` lives has to be the client's idea -- and the two are
    // read out of two different patterns, so the equality is an agreement
    // rather than a constant written twice.

    uint8_t* const ctor =
        Unique(text, size, kNodeCtorSig, "the binding node constructor", error);
    if (ctor == nullptr) {
        return false;
    }
    Body cb;
    if (!BodyOf(body, text, size, ctor, "the binding node constructor", cb, error)) {
        return false;
    }
    if (cb.end < ctor + kNodeCtorSigLen) {
        error = "the binding node constructor's body is " +
                std::to_string(cb.end - ctor) +
                " bytes and the pattern that found it is " +
                std::to_string(kNodeCtorSigLen) +
                "; the extent ends inside the signature -- refusing";
        return false;
    }
    const size_t ctor_body_disp = ctor[kCtorBodyDispAt];
    if (ctor_body_disp != out.bodyTextOffset) {
        error = "the binding node constructor stores to +0x" +
                Hex(static_cast<int64_t>(ctor_body_disp)) +
                " of a node and the key-binding loader reads `body_text_` at "
                "+0x" + Hex(static_cast<int64_t>(out.bodyTextOffset)) +
                "; the two patterns, found separately, disagree about where the "
                "field is, and `SetNodeText` writes where the loader reads -- "
                "refusing";
        return false;
    }

    // --- the node's attribute setter ----------------------------------------
    //
    // Bound for two reasons.  It is where the plugin's two attributes go, so the
    // displacement its callers pass keys through is worth knowing; and it is the
    // function whose extent witnesses `ctor`'s otherwise-unread call target.

    bool set_newer = false;
    uint8_t* const set_value =
        UniqueEither(text, size, kNodeSetValueSig, kNodeSetValueSigNewer,
                     "the node's attribute setter", error, &set_newer);
    if (set_value == nullptr) {
        return false;
    }
    const size_t set_sig_len =
        set_newer ? kNodeSetValueSigLenNewer : kNodeSetValueSigLen;
    Body sv;
    if (!BodyOf(body, text, size, set_value, "the node's attribute setter", sv,
                error)) {
        return false;
    }
    if (sv.end < set_value + set_sig_len) {
        error = "the node's attribute setter's body is " +
                std::to_string(sv.end - set_value) +
                " bytes and the pattern that found it is " +
                std::to_string(set_sig_len) +
                "; the extent ends inside the signature -- refusing";
        return false;
    }

    // The setter's call sites, and the keys they pass.  Every one of them has
    // to be a call the compiler set a key up for -- a `lea rdx` within the same
    // gap the loader's reads are held to -- and all of them have to come from
    // one function, because the plugin's claim is about *that* function: it is the
    // client's own node builder, and "the client writes an attribute called
    // `name`" is a statement about one function's four calls and not a count
    // over the image.
    //
    // The floor here is the caller's entry rather than the previous call, and
    // that is honest rather than lax: this file makes no claim about the
    // caller's other calls, so there is nothing for a closer floor to be.  The
    // gap bound is what does the work -- an argument for a call does not sit 24
    // bytes back from it.
    const std::vector<const uint8_t*> keyed = CallSites(text, limit, set_value);
    if (keyed.empty()) {
        error = "the node's attribute setter is called from nowhere in the "
                ".text this check was given, and the client's own node builder "
                "writes its attributes through it; a setter with no caller is "
                "not the function this binding is for -- refusing";
        return false;
    }
    Body caller;
    bool have_caller = false;
    for (const uint8_t* site : keyed) {
        Body here;
        if (!SiteBody(body, text, size, site,
                      "the node's attribute setter", here, error)) {
            return false;
        }
        if (have_caller &&
            (here.begin != caller.begin || here.end != caller.end)) {
            error = "the node's attribute setter is called from two functions "
                    "(+0x" + Hex(static_cast<int64_t>(caller.begin - text)) +
                    " and +0x" + Hex(static_cast<int64_t>(here.begin - text)) +
                    "); the keys below are read as the client's node builder's, "
                    "and that is one function -- refusing";
            return false;
        }
        caller = here;
        have_caller = true;
    }
    const std::vector<Lea> caller_leas = Leas(caller.begin, caller.end);
    for (const uint8_t* site : keyed) {
        const Lea* const key = NearestLea(caller_leas, kKeyRegister, site,
                                         caller.begin);
        if (key == nullptr) {
            error = "the call to the node's attribute setter at +0x" +
                    Hex(static_cast<int64_t>(site - text)) +
                    " has no `lea rdx, [rip+d]` between it and the entry of the "
                    "function it is in; an attribute is set by name, so a call "
                    "with no name before it is not one -- refusing";
            return false;
        }
        if (static_cast<size_t>(site - key->at) > kAttributeLeaGap) {
            error = "the nearest `lea rdx` before the call to the node's "
                    "attribute setter at +0x" +
                    Hex(static_cast<int64_t>(site - text)) + " is " +
                    std::to_string(site - key->at) +
                    " bytes before it, past the " +
                    std::to_string(kAttributeLeaGap) +
                    "-byte gap this file allows an argument setup -- refusing";
            return false;
        }
        if (key->target >= text && key->target < limit) {
            error = "the key the call to the node's attribute setter at +0x" +
                    Hex(static_cast<int64_t>(site - text)) +
                    " passes resolves to +0x" +
                    Hex(static_cast<int64_t>(key->target - text)) +
                    ", inside the .text this check was given; an attribute name "
                    "is a string -- refusing";
            return false;
        }
        out.valueKey.push_back(const_cast<uint8_t*>(key->target));
    }

    // The two patterns, and the callee they share -- §15 in the place where it
    // is easiest to skip.  `ctor`'s only operand no other check reads is its
    // string-assign call; `setValue`'s extent calls the same function three
    // times, and neither pattern was derived from the other.
    const uint8_t* const assign = CalledFrom(ctor + kCtorCallAt);
    if (CallSites(sv.begin, sv.end, assign).empty()) {
        error = "the binding node constructor's only call lands on the function "
                "at +0x" + Hex(static_cast<int64_t>(assign - text)) +
                " of this buffer, and the node's attribute setter never calls "
                "it; the two patterns were derived separately, so a constructor "
                "whose string-assign is not the setter's is one of the two "
                "matched wrong -- refusing";
        return false;
    }

    // --- the loader ----------------------------------------------------------
    //
    // The function that parses `Bindings.xml`, whose own `this` is the plugin's
    // route to the bindings object, and whose call of `loadBinding` is the
    // branch the plugin's node has to be shaped for.

    bool loader_newer = false;
    uint8_t* const loader =
        UniqueEither(text, size, kLoaderSig, kLoaderSigNewer,
                     "the bindings loader", error, &loader_newer);
    if (loader == nullptr) {
        return false;
    }
    const size_t loader_sig_len =
        loader_newer ? kLoaderSigLenNewer : kLoaderSigLen;
    const size_t status_lea_at =
        loader_newer ? kStatusLeaAtNewer : kStatusLeaAt;
    Body ld;
    if (!BodyOf(body, text, size, loader, "the bindings loader", ld, error)) {
        return false;
    }
    if (ld.end < loader + loader_sig_len) {
        error = "the bindings loader's body is " +
                std::to_string(ld.end - loader) +
                " bytes and the pattern that found it is " +
                std::to_string(loader_sig_len) +
                "; the extent ends inside the signature -- refusing";
        return false;
    }

    // The default status leaves the buffer, and `Resolve` says writable.  It is
    // not read out of the pattern's last bytes by accident: the pattern carries
    // the `lea` and the `cmovne` that select it, so this is an operand the
    // pattern's own shape claims.
    const uint8_t* const status =
        RipTarget(loader + status_lea_at, pattern::kRipDispLast);
    if (status >= text && status < limit) {
        error = "the bindings loader's default-status displacement resolves to "
                "+0x" + Hex(static_cast<int64_t>(status - text)) +
                ", inside the .text this check was given; a status object is "
                "writable data -- refusing";
        return false;
    }
    out.status = const_cast<uint8_t*>(status);

    // The cell: the global the loader's own callers load `this` from.
    //
    // Every call site, not the first, and each one held to the whole 7-byte
    // instruction immediately before it.  A caller that obtained the object some
    // other way -- out of a member, off the stack -- is a caller this binding has
    // no address for, and "every caller loads the same global in the same
    // instruction" is the statement that makes `bindingsCell` a fact about the
    // client rather than a guess made from one site.
    const std::vector<const uint8_t*> loader_callers = CallSites(text, limit, loader);
    if (loader_callers.empty()) {
        error = "the bindings loader is called from nowhere in the .text this "
                "check was given, and the plugin reads `CGUIBindings::get()` as "
                "the global its callers load `this` from; a function the client "
                "never calls is a pattern that matched something else -- "
                "refusing";
        return false;
    }
    const uint8_t* cell = nullptr;
    for (const uint8_t* site : loader_callers) {
        if (site - text < static_cast<ptrdiff_t>(kCellLoadLen)) {
            error = "the call to the bindings loader at +0x" +
                    Hex(static_cast<int64_t>(site - text)) +
                    " is less than " + std::to_string(kCellLoadLen) +
                    " bytes into this buffer, so the instruction that has to "
                    "precede it is not in it -- refusing";
            return false;
        }
        const uint8_t* const pre = site - kCellLoadLen;
        if (pre[0] != kCellLoad[0] || pre[1] != kCellLoad[1] ||
            pre[2] != kCellLoad[2]) {
            error = "the call to the bindings loader at +0x" +
                    Hex(static_cast<int64_t>(site - text)) +
                    " is not preceded by a 7-byte `48 8B 0D disp32`; the plugin "
                    "reads `CGUIBindings::get()` as the global the loader's own "
                    "callers load `this` from, and a caller that gets the object "
                    "some other way leaves the plugin no address to read -- "
                    "refusing";
            return false;
        }
        const uint8_t* const got = RipTarget(pre, pattern::kRipDispLast);
        if (cell != nullptr && got != cell) {
            error = "the bindings loader's callers load two different globals as "
                    "`this` (+0x" + Hex(static_cast<int64_t>(cell - text)) +
                    " and +0x" + Hex(static_cast<int64_t>(got - text)) +
                    " in this buffer); `CGUIBindings::get()` is one cell, and a "
                    "second one is a second bindings object the plugin would be "
                    "registering into half the time -- refusing";
            return false;
        }
        if (got >= text && got < limit) {
            error = "the global the bindings loader's caller loads at +0x" +
                    Hex(static_cast<int64_t>(site - text)) +
                    " resolves to +0x" + Hex(static_cast<int64_t>(got - text)) +
                    ", inside the .text this check was given; the bindings "
                    "object is written into a global, so this is not one -- "
                    "refusing";
            return false;
        }
        cell = got;
    }
    out.bindingsCell = const_cast<uint8_t*>(cell);

    // The branch into `loadBinding`, and the tag it is guarded by.
    //
    // The node the plugin builds is tagged `kNodeTag` because this is the branch
    // the client takes for a `<Binding>` element: the loader compares the node's
    // tag and calls `loadBinding` on one side, and names `ModifiedClick` on the
    // other.  Every call site is held to being inside the *loader's* extent --
    // the loader is the only function that calls it -- and the nearest key lea
    // before it is the string the plugin passes to `ctor`.
    const std::vector<const uint8_t*> into = CallSites(text, limit, load);
    if (into.empty()) {
        error = "the key-binding loader is called from nowhere in the .text this "
                "check was given; the plugin registers a binding by calling it, "
                "and a function no release calls is a pattern that matched "
                "something else -- refusing";
        return false;
    }
    const std::vector<Lea> loader_leas = Leas(ld.begin, ld.end);
    for (const uint8_t* site : into) {
        Body here;
        if (!SiteBody(body, text, size, site, "the key-binding loader", here,
                      error)) {
            return false;
        }
        if (here.begin != ld.begin || here.end != ld.end) {
            error = "the key-binding loader is called from the function at +0x" +
                    Hex(static_cast<int64_t>(here.begin - text)) +
                    ", which is not the bindings loader at +0x" +
                    Hex(static_cast<int64_t>(ld.begin - text)) +
                    "; the only caller measured is the one this binding's tag "
                    "and cell are derived from, and a second caller would be a "
                    "second context the plugin's node has not been checked "
                    "against -- refusing";
            return false;
        }
        const Lea* const tag = NearestLea(loader_leas, kKeyRegister, site, ld.begin);
        if (tag == nullptr ||
            static_cast<size_t>(site - tag->at) > kTagLeaGap) {
            error = "the call to the key-binding loader at +0x" +
                    Hex(static_cast<int64_t>(site - text)) +
                    " has no `lea rdx, [rip+d]` within " +
                    std::to_string(kTagLeaGap) +
                    " bytes before it inside the bindings loader; the branch "
                    "that reaches this call is guarded by the node's tag, so a "
                    "call with no tag set up for it is a different branch -- "
                    "refusing";
            return false;
        }
        if (tag->target >= text && tag->target < limit) {
            error = "the bindings loader's tag displacement for the call at +0x" +
                    Hex(static_cast<int64_t>(site - text)) +
                    " resolves to +0x" +
                    Hex(static_cast<int64_t>(tag->target - text)) +
                    ", inside the .text this check was given; a tag is a string "
                    "-- refusing";
            return false;
        }
        if (out.nodeTag != nullptr && tag->target != out.nodeTag) {
            error = "the bindings loader's two calls into the key-binding "
                    "loader are set up with two different tags (+0x" +
                    Hex(static_cast<int64_t>(out.nodeTag - text)) + " and +0x" +
                    Hex(static_cast<int64_t>(tag->target - text)) +
                    " in this buffer); the plugin passes one tag, and a second "
                    "branch guarded by a second string is a branch it has not "
                    "been checked against -- refusing";
            return false;
        }
        out.nodeTag = const_cast<uint8_t*>(tag->target);
    }

    out.loadBinding = load;
    out.loader = loader;
    out.nodeCtor = ctor;
    out.nodeSetValue = set_value;
    return true;
}

// `BodyLookup`, answered by the image's own exception directory -- the same
// query interact_api.cpp makes and for the same reason: everything else in this
// file is about bytes, and "where does this function end" is a claim about the
// function that the client states in `.pdata` rather than in its own body.
bool BodyFromPdata(const uint8_t* at, Body& out) {
    image::Extent extent;
    if (!image::FunctionExtent(at, extent)) {
        return false;
    }
    out.begin = extent.begin;
    out.end = extent.end;
    return true;
}

bool Resolve(std::string& error) {
    g_targets = Targets{};
    g_ready = false;

    uint8_t* text = nullptr;
    size_t size = 0;
    if (!pattern::CodeSection(text, size)) {
        error = "could not locate the host .text section";
        return false;
    }

    Targets t;
    if (!CheckIn(text, size, BodyFromPdata, t, error)) {
        return false;
    }

    // --- the agreements a buffer cannot make ---------------------------------
    //
    // Seven of them, and each is a string, a vtable or a writability question
    // rather than a shape.  They are here rather than in `CheckIn` for the
    // reason bindings_api.h gives, and they are not weaker for it: the host test
    // cannot supply any of them, so nothing about them is being tested twice and
    // disagreeing.

    // The anchor, and the loader naming it.
    //
    // Two claims.  The string occurs once in the image's data -- it is the
    // client's own message about a duplicate binding, and a client with two
    // spellings of it would be a client whose second spelling this file cannot
    // see.  And the loader's extent names it, exactly once, which is the
    // client's own statement about what the function the pattern found is for.
    const StringHits anchor = FindText(kAnchor);
    if (anchor.at.size() != 1) {
        error = "the image's data holds " + std::to_string(anchor.at.size()) +
                " occurrence(s) of \"" + kAnchor + "\" across " +
                std::to_string(anchor.sections) +
                " readable non-executable section(s); the client raises this "
                "message from exactly one function, and this is the string the "
                "whole binding is derived from -- refusing";
        return false;
    }
    if (LeasNaming(t.loadBinding, anchor.at[0], error) != 1) {
        if (!error.empty()) {
            return false;
        }
        error = "no `lea` in the key-binding loader's extent names the string "
                "at rva " + Rva(anchor.at[0]) +
                " (\"" + kAnchor +
                "\"); the loader is the function that raises this message, so a "
                "function where the string is not named is a function the "
                "pattern matched by shape alone -- refusing";
        return false;
    }

    // The ten attribute names, and the two the plugin's own node carries.
    //
    // The other eight are printed rather than constrained: a release that
    // dropped `pressure` has not changed anything this plugin does, and refusing
    // it would be the plugin inventing a requirement.  `name` and `header` are
    // different -- they are the two keys `AddBinding`'s node is built with, and
    // if the loader does not read them then the node the plugin builds is not the
    // node this function wants.
    std::string names;
    bool have_name = false;
    bool have_header = false;
    for (size_t i = 0; i < kAttributeReads; ++i) {
        const uint8_t* const key = t.attributeKey[i];
        if (!image::InImage(key, kAttributeCap)) {
            error = "attribute read #" + std::to_string(i + 1) +
                    " of the key-binding loader resolves to rva " + Rva(key) +
                    ", which is not inside the image; the displacement does not "
                    "name anything this process can read -- refusing";
            return false;
        }
        const char* const name = image::Text(key, kAttributeCap);
        if (name == nullptr) {
            error = "attribute read #" + std::to_string(i + 1) +
                    " of the key-binding loader resolves to rva " + Rva(key) +
                    ", and there is no NUL-terminated string within " +
                    std::to_string(kAttributeCap) +
                    " bytes of it; an attribute name is a string -- refusing";
            return false;
        }
        for (size_t j = 0; j < i; ++j) {
            const char* const other = image::Text(t.attributeKey[j], kAttributeCap);
            if (other != nullptr && std::strcmp(name, other) == 0) {
                error = "the key-binding loader reads the attribute \"" +
                        std::string(name) + "\" twice (reads #" +
                        std::to_string(j + 1) + " and #" + std::to_string(i + 1) +
                        "); ten reads of ten distinct names is the shape this "
                        "binding is bound by -- refusing";
                return false;
            }
        }
        if (std::strcmp(name, kNameKey) == 0) {
            have_name = true;
        }
        if (std::strcmp(name, kHeaderKey) == 0) {
            have_header = true;
        }
        if (!names.empty()) {
            names += ", ";
        }
        names += name;
    }
    if (!have_name || !have_header) {
        error = "the key-binding loader's ten attribute reads are " + names +
                ", and the node this plugin builds carries \"" + kNameKey +
                "\" and \"" + kHeaderKey + "\"; it does not read " +
                std::string(!have_name ? kNameKey : kHeaderKey) +
                ", so the node this plugin writes is not the node this function "
                "reads -- refusing";
        return false;
    }

    // The tag, and the source path.
    //
    // Both are the client's own statements about itself: the string the branch
    // into `loadBinding` is guarded by, and the file name an assertion in the
    // loader carries.  Neither shares a byte with the patterns.
    const char* const tag = image::Text(t.nodeTag, kAttributeCap);
    if (tag == nullptr || std::strcmp(tag, kNodeTag) != 0) {
        error = "the bindings loader's branch into the key-binding loader is "
                "guarded by the string at rva " + Rva(t.nodeTag) + " (" +
                (tag == nullptr ? std::string("no string there")
                                : "\"" + std::string(tag) + "\"") +
                "), and the node this plugin builds is tagged \"" + kNodeTag +
                "\"; a node tagged anything else takes the branch the loader "
                "reserves for something else -- refusing";
        return false;
    }
    const StringHits source = FindText(kSourcePath);
    if (source.at.empty()) {
        error = std::string("the image's data holds no occurrence of \"") +
                kSourcePath + "\" across " +
                std::to_string(source.sections) +
                " readable non-executable section(s); the bindings loader names "
                "its own source file, which is the client's statement about "
                "which class it belongs to -- refusing";
        return false;
    }
    // ...and the loader names it, as a suffix rather than as the whole string:
    // the later compiler spells the client's source paths from the build root,
    // so the loader's `lea` can name a longer string that ends with this one.
    // Exactly one lea, which is the same "the client says this once" claim the
    // anchor is held to.
    const size_t named_source = LeasNamingSuffix(t.loader, kSourcePath, error);
    if (!error.empty()) {
        return false;
    }
    if (named_source != 1) {
        error = "the bindings loader's extent names " +
                std::to_string(named_source) +
                " string(s) whose bytes end in \"" + kSourcePath +
                "\"; that path is what the client says the loader's class is, "
                "and exactly one `lea` in the loader should name it -- a loader "
                "that does not carry it is not the function this binding was "
                "derived from -- refusing";
        return false;
    }

    // The status, three hops deep.
    //
    // The plugin passes the address the loader defaults to, and the whole of what
    // is claimed about it is that the client's own error path can use it:
    // writable, a vtable reachable from it that is read-only, and the qword 0x18
    // into that a code address.  This is the agreement `CStatus::get()` would
    // otherwise be, made against the object the client itself defaults to
    // rather than against a number from a 32-bit SDK.
    //
    // Where the vtable comes from depends on the release -- the object's own
    // first qword on the early ones, a static initializer's store on the later
    // ones -- and that difference is the next block's.
    if (!image::InWritableData(t.status)) {
        error = "the bindings loader's default status object resolves to rva " +
                Rva(t.status) +
                ", which is not writable, non-executable data; a status sink is "
                "written through, so this is not one -- refusing";
        return false;
    }

    // The vtable, from the file's image of the object or from the initializer
    // that writes it.
    //
    // On the early releases the status object's first qword is its vtable in
    // the file's image of `.data`: a static, fully formed on disk.  On the later
    // two the object is BSS on disk -- the qword is zero -- and a static
    // initializer writes the vtable before anything uses the object.  A zero in
    // the file is therefore not "there is no vtable": it is "the vtable is
    // written by code", and the code that writes it is found from the store's
    // own displacement.
    //
    // Whichever route found the vtable, the checks below are the same and they
    // are the claim: it has to be read-only data inside the image, and the
    // qword 0x18 into it has to be code.  The route is in the refusal so that a
    // reader can tell which half of the derivation moved.
    const uint8_t* vtable = *reinterpret_cast<const uint8_t* const*>(t.status);
    std::string vtable_source = "the first qword of the default status object";
    if (vtable == nullptr) {
        const std::vector<const uint8_t*> stores =
            StoresNaming(text, text + size, t.status);
        if (stores.size() != 1) {
            error = "the bindings loader's default status object has a zero "
                    "first qword in the file's image of it, and the "
                    "`mov [rip+d], rax` stores naming it number " +
                    std::to_string(stores.size()) +
                    "; a static initializer writes the vtable of an object that "
                    "is BSS on disk, and an object with two initializers -- or "
                    "none -- is a status sink this check cannot bind -- "
                    "refusing";
            return false;
        }
        image::Extent init;
        if (!image::FunctionExtent(stores[0], init)) {
            error = "the store that writes the default status object's vtable "
                    "(at rva " + Rva(stores[0]) +
                    ") is not inside a function the exception directory knows; "
                    "the initializer is the only place the vtable is written, so "
                    "this is not a status object the plugin can bind -- refusing";
            return false;
        }
        const std::vector<Lea> init_leas = Leas(init.begin, init.end);
        const Lea* const make =
            NearestLea(init_leas, kVtableRegister, stores[0], init.begin);
        if (make == nullptr) {
            error = "the static initializer at rva " + Rva(init.begin) +
                    " stores the default status object's vtable but has no "
                    "`lea rax, [rip+d]` between its entry and the store; the "
                    "vtable is the value the lea sets up -- refusing";
            return false;
        }
        vtable = make->target;
        vtable_source = "the `lea rax` in the initializer at rva " + Rva(make->at);
    }
    if (!image::InImage(vtable) || image::InWritableData(vtable) ||
        (vtable >= text && vtable < text + size)) {
        error = "the vtable of the bindings loader's default status object -- " +
                vtable_source + " -- is rva " + Rva(vtable) +
                ", which is not read-only data inside the image; an object's "
                "first qword is its vtable, and a vtable is neither writable nor "
                "code -- refusing";
        return false;
    }
    const uint8_t* const slot =
        *(reinterpret_cast<const uint8_t* const*>(vtable) + 3);
    if (slot < text || slot >= text + size) {
        error = "the qword 0x18 into the vtable at rva " + Rva(vtable) +
                " is rva " + Rva(slot) +
                ", which is not inside .text; the loader calls that slot on the "
                "status object it is given, and the plugin passes the same object "
                "-- refusing";
        return false;
    }

    // The cell and the cookie are written by the client, and the plugin reads
    // both.
    if (!image::InWritableData(t.bindingsCell)) {
        error = "the global the bindings loader's callers load `this` from "
                "resolves to rva " + Rva(t.bindingsCell) +
                ", which is not writable, non-executable data; `CGUIBindings::"
                "get()` is a written cell -- refusing";
        return false;
    }
    if (!image::InWritableData(t.cookie)) {
        error = "the key-binding loader's /GS cookie resolves to rva " +
                Rva(t.cookie) +
                ", which is not writable, non-executable data; the cookie is "
                "compared against the stack on every return -- refusing";
        return false;
    }

    // ...and the client's own node builder writes one of the plugin's keys.
    //
    // The last agreement, and the one that closes the loop: the plugin sets
    // `kNameKey` on its node, and this says the client's own builder -- the
    // function whose four calls the setter's call sites are -- sets it too.  A
    // release that renamed the attribute would leave the plugin writing a key
    // nothing reads.
    bool setter_names_name = false;
    for (const uint8_t* const key : t.valueKey) {
        if (!image::InImage(key, kAttributeCap)) {
            error = "a key the client's own node builder passes to its attribute "
                    "setter resolves to rva " + Rva(key) +
                    ", which is not inside the image -- refusing";
            return false;
        }
        const char* const name = image::Text(key, kAttributeCap);
        if (name == nullptr) {
            error = "a key the client's own node builder passes to its attribute "
                    "setter resolves to rva " + Rva(key) +
                    ", and there is no NUL-terminated string within " +
                    std::to_string(kAttributeCap) + " bytes of it -- refusing";
            return false;
        }
        if (std::strcmp(name, kNameKey) == 0) {
            setter_names_name = true;
        }
    }
    if (!setter_names_name) {
        error = "none of the " + std::to_string(t.valueKey.size()) +
                " key(s) the client's own node builder passes to its attribute "
                "setter is \"" + kNameKey +
                "\", and the plugin sets that key on the node it registers; the "
                "client's builder and this plugin are writing different nodes -- "
                "refusing";
        return false;
    }

    g_targets = t;
    g_ready = true;

    wslog::Info("bindingsapi: bindings object through the cell at %p, "
                "loadBinding %p, loader %p (this+0x%zx is the key-command "
                "table, through %p), node ctor %p and setValue %p (body text "
                "+0x%zx), default status %p; the loader's ten attributes are %s",
                static_cast<void*>(t.bindingsCell),
                static_cast<void*>(t.loadBinding), static_cast<void*>(t.loader),
                t.tableOffset, static_cast<void*>(t.tableGet),
                static_cast<void*>(t.nodeCtor),
                static_cast<void*>(t.nodeSetValue), t.bodyTextOffset,
                static_cast<void*>(t.status), names.c_str());
    return true;
}

bool Ready() { return g_ready; }

const Targets& Get() { return g_targets; }

// --- what the plugin does with it ---------------------------------------------

bool BindingExists(const char* name) {
    // Upstream's two guards, and the client's own shape as well: the
    // loader's duplicate check is inside an `if (name && *name)`.
    if (!g_ready || name == nullptr || *name == '\0') {
        return false;
    }
    auto* const self = *reinterpret_cast<uint8_t**>(g_targets.bindingsCell);
    if (self == nullptr) {
        return false;
    }
    // The member table's address and not the object's, which is what the
    // client's own call sites pass: `lea rcx, [this + tableOffset]`.
    using Get = const void* (*)(void*, const char*);
    return reinterpret_cast<Get>(g_targets.tableGet)(
               self + g_targets.tableOffset, name) != nullptr;
}

bool HeaderExists(const char* header) {
    // A header is kept in the same table as a binding, under this prefix --
    // which is why one call answers both questions, and why upstream's two
    // guards are here rather than at the call.
    if (!g_ready || header == nullptr || *header == '\0') {
        return false;
    }
    std::string prefixed(kHeaderPrefix);
    prefixed += header;
    return BindingExists(prefixed.c_str());
}

void InitNode(Node& node, const char* tag) {
    if (!g_ready) {
        return;
    }
    // Zeroed first, and that is load-bearing rather than tidy: the constructor
    // writes the tag, the parent and `body_text_` and leaves the attribute
    // container at +0x40 alone, while `setValue` reads its count at +0x44 and
    // its array at +0x48 *before* it writes either.  The client's own node
    // factory zeroes those same words on its fresh path; upstream's stack
    // node does not.
    std::memset(node.bytes, 0, sizeof node.bytes);
    using Ctor = void (*)(void*, void*, const char*);
    reinterpret_cast<Ctor>(g_targets.nodeCtor)(node.bytes, nullptr, tag);
}

void SetAttribute(Node& node, const char* key, const char* value) {
    if (!g_ready) {
        return;
    }
    using SetValue = void (*)(void*, const char*, const char*);
    reinterpret_cast<SetValue>(g_targets.nodeSetValue)(node.bytes, key, value);
}

void SetNodeText(Node& node, const char* text) {
    if (!g_ready) {
        return;
    }
    // The pointer is stored as given: the client reads it back when it compiles
    // the binding, so a copy would have nothing to outlive.  Every caller passes
    // a literal.
    std::memcpy(node.bytes + g_targets.bodyTextOffset, &text, sizeof text);
}

bool AddBinding(const char* bindSet, Node& node) {
    if (!g_ready) {
        return false;
    }
    auto* const self = *reinterpret_cast<uint8_t**>(g_targets.bindingsCell);
    if (self == nullptr) {
        // Once, because a player whose keybinding never appears has one question
        // and the log is where the answer has to be -- and because upstream
        // dereferences `get()` unconditionally, which before the client's UI
        // exists is a null dereference inside the client rather than a missing
        // binding.
        static bool reported = false;
        if (!reported) {
            reported = true;
            wslog::Warn("bindingsapi: the bindings object is still null, so "
                        "\"%s\" was not registered; the client's UI has not "
                        "created it yet, and whatever asked for the keybinding "
                        "has to ask again later",
                        bindSet != nullptr ? bindSet : "");
        }
        return false;
    }
    using LoadBinding = const void* (*)(void*, const char*, void*, void*);
    reinterpret_cast<LoadBinding>(g_targets.loadBinding)(
        self, bindSet, node.bytes, g_targets.status);
    return true;
}

}  // namespace bindingsapi
