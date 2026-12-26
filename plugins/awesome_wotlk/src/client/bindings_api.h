// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// The client's own key-binding registration, bound by five patterns and the
// agreements between them.  the design notes is the measurement.
//
// Row 10's third step is `AWESOME_KEYBIND`.  Upstream registers one
// keybinding into the client's binding system, so that `QueueInteract()` can be
// put on a key through the binding UI the player already has, and the whole of
// it is one call:
//
//     CGUIBindings::get()->registerBinding("AWESOME_KEYBIND", "INTERACTIONKEYBIND",
//         "Interaction Button", "AWESOME_WOTLK_KEYBINDS", "Awesome Wotlk Keybinds",
//         "QueueInteract()");
//
// which it can write because the 32-bit SDK it ships declares `CGUIBindings`,
// `XMLNode` and `CStatus` -- classes whose members are addresses.  Here is that
// method, as upstream ships it, with the addresses it rests on:
//
//     CGUIBindings* get() { return *reinterpret_cast<CGUIBindings**>(0x00BEADD8); }
//     bool bindgingExists(const char* name) { ... keycmd_tsht_.get(hash(name)) ... }
//     bool headerExists(const char* header) { ... "HEADER_" + header ... }
//     XMLNode node; node.ctor(0, "Binding");
//     node.setValue("name", upper_name);
//     node.setValue("header", header_name);
//     node.body_text_ = script;
//     AW_HOOK(loadBinding, 0x00564470, eThiscall, KEYBINDING*, CGUIBindings*, ...)
//
// Five of those are not names in the 64-bit image.  `CGUIBindings::get()` is a
// literal in the SDK, and on this client the global it dereferences is a BSS
// cell that is null on disk and written at startup; `loadBinding`, `ctor` and
// `setValue` are private member functions of classes the client does not export
// or register anywhere; and `CStatus::get()` is worse than missing -- the
// 32-bit address the SDK gives for it (`0xAC0CE4`) has **no reference anywhere
// in the 32-bit client's `.text`**, so upstream is passing an address that
// nothing in the image it was built against confirms.
//
// So each of those is bound by a pattern, or reached as a displacement out of
// the client's own bytes, and each is held to something it does not control:
//
//   * **`loadBinding` reads ten attributes by name through one callee.**  The
//     pattern is the function's first 67 bytes, and what makes it this function
//     is what the function then *does*: ten `lea rdx, [rip+d]` instructions,
//     each passing a string to the same `call rel32` target within 24 bytes.
//     Those ten are `name`, `debug`, `platform`, `header`, `hidden`, `joystick`,
//     `runOnUp`, `pressure`, `angle` and `default`.  A pattern that drifted onto
//     a neighbouring function would have to find ten attribute names read
//     through one callee there too.  Two of the ten are the plugin's own business
//     -- `kNameKey` and `kHeaderKey`, the two the node it builds carries -- and
//     those two are compared by name; the other eight are printed by
//     `the analysis scripts` per release and asserted by nothing here, on
//     purpose: a release that dropped `pressure` has not changed anything the
//     port does, and refusing it would be the plugin inventing a requirement.
//
//   * **The same function reads `Binding %s is defined more than once in %s`.**
//     That string is not decoration: it is the loader's own complaint about a
//     duplicate binding, and every guard the plugin runs exists to keep it from
//     ever being said.  It occurs exactly once in the image's data on every
//     release this plugin tracks, and it is named from inside this function's
//     extent -- by one `lea`, at one offset -- which is the client's own
//     statement about what its code is for.
//
//   * **The node the plugin builds is the node this function reads.**  `ctor` and
//     `setValue` are bound by their own patterns, the loader is held to the
//     offset `ctor` writes `body_text_` at (both patterns carry the displacement
//     as a wildcard and the two have to be the same number), and the one callee
//     `ctor` names is a callee `setValue` also makes: the client's own

//     string-assign, reached from two patterns found separately.  That last
//     check is what §15 asks for in the place where it is easiest to skip --
//     `ctor`'s call target is its one operand no other check reads.
//
//   * **The duplicate checks are the client's own table lookup.**  Two `lea
//     rcx, [this + d]` instructions in the loader's extent pass the same `d`
//     and call the same address, and that address has the table-lookup shape
//     -- found independently by `pattern::Scan` -- and hashes its keys with a
//     function the loader's extent reaches on its own as well: two calls to
//     that hash, in the loader's insert path, at the same two offsets on every
//     release this plugin tracks.  So the two routes to the hash meet -- one
//     through the lookup whose address came out of the loader's guard, one out
//     of the loader's own bytes -- and neither was derived from the other.
//     `d` is `tableOffset`, and the address is `tableGet`: the plugin calls it
//     rather than walking the client's table itself.  The later releases carry
//     a *third* guard in the same function -- the insert path's, against a
//     different callee -- so `CheckIn` groups the hits by (displacement,
//     callee) and requires one pair to occur exactly twice rather than
//     counting guards.
//
//   * **The loader this function hangs off names the object to pass it.**  The
//     function that calls `loadBinding` is `CGUIBindings::loadBindings` -- the
//     one that parses `Bindings.xml` -- and its own `this` comes from a writable
//     global loaded 7 bytes before each of its call sites (`48 8B 0D disp32`,
//     exactly one whole instruction, both sites naming the same cell).  That
//     global is `CGUIBindings::get()`.  The loader is also the only function in
//     the image that calls `loadBinding`, it names its own source file (a
//     string whose bytes end in `kSourcePath`), and the branch that reaches the
//     call is the one taken when the node's tag is `kNodeTag` -- the string the
//     port passes to `ctor`.
//
//   * **The object the plugin passes as the status is the client's own.**  The
//     loader's fourth argument is a status sink; its own two call sites pass
//     stack-local objects, and the loader's prologue *defaults* to a static it
//     names by displacement and selects with `cmovne`.  That static is what the
//     port passes: it is the object the client's own code generates when it has
//     no status to hand over -- which is what upstream's `CStatus::get()`
//     is for, and the only status object reachable from outside a stack frame.
//     It is not taken on faith: it must be writable, the qword at it must be a
//     read-only pointer, the qword 0x18 into *that* must be a code address, and
//     the loader's own extent must call that slot with the status argument in
//     `rcx`.
//
// What is deliberately not here: `CStatus::get()`.  The 32-bit address the SDK
// gives is unverified (see above), and what the plugin has instead is the object
// the loader itself defaults to, reached as a displacement out of the client's
// own bytes rather than as a number.  The difference it makes is one the plugin's
// guards make unreachable: if the loader ever *did* report through the sink, the
// report would go to the client's default sink rather than to a caller's stack
// object.
//
// Also deliberately not here: anything about `XMLNode`'s lifetime.  `~XMLNode`
// frees `body_text_` through the CRT's operator delete **and pushes the node
// onto the client's free list**, whose head is a global the client's own node
// factory pops on every allocation -- so a destroyed stack node would be handed
// out by the next binding the client parses.  Upstream's node is
// stack-scoped and its destructor runs; that is a bug in upstream that does
// not surface because the text it points `body_text_` at is a literal.  The plugin
// builds the node in a buffer it owns and abandons it, which leaks the two
// attribute strings and the array backing them once for the life of the process
// -- upstream's own outcome for the text, and no free list involved.
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace bindingsapi {

// The two attribute names the plugin's own node carries, and therefore the only
// two of the loader's ten that are compared rather than printed.
//
// One constant each rather than a literal at the write and another at the
// check: the pair is the point, and two spellings of "name" that agreed only by
// accident is the failure this constant exists to make impossible.
constexpr const char* kNameKey = "name";
constexpr const char* kHeaderKey = "header";

// The loader's own complaint, which identifies it.
//
// This is the anchor `the analysis scripts` derived the whole binding from --
// `loadBinding` is the only function in `.text` that loads the displacement of
// this string -- and it is read here for a different reason: it is the client's
// statement that this function is the one that knows about duplicate bindings,
// and the plugin's two guards exist to keep it quiet.
constexpr const char* kAnchor = "Binding %s is defined more than once in %s";

// The tag a node has to carry to reach `loadBinding`, and the path the loader
// names as its own source file.
//
// `kNodeTag` is not the plugin's word for anything: the loader's branch into
// `loadBinding` is guarded by a comparison against this literal, and the same
// extent names `"ModifiedClick"` on the other side of the call.  A node tagged
// anything else is a modified-click binding and this whole path is the wrong
// one.
//
// `kSourcePath` is what the client says about which class this is -- the
// `UIBindings.cpp` upstream's SDK declares `CGUIBindings` in.  It is an
// assertion's file name rather than a symbol, and it is used as identity
// evidence, not as a constraint: it shares no byte with the patterns.
//
// The early releases name this string exactly.  The later two name the client's
// full build path, whose bytes *end* with it -- so the check compares the tail
// of whatever string the loader's `lea` names, not the whole of it.  That is
// the only form that survives a compiler which started spelling source paths
// from the build root, and it is no weaker: the suffix is 27 bytes and belongs
// to one string in the image.
constexpr const char* kNodeTag = "Binding";
constexpr const char* kSourcePath = "\\WoW\\Source\\Ui\\UIBindings.cpp";

// How much of a string named by a `lea` is read when the comparison is a suffix.
//
// `image::Text` needs a bound because a displacement is not evidence that a
// string is there.  0x100 is longer than the full build path measured on the
// later releases (66 bytes) with room to spare, and far shorter than anything
// that would be called a scan.
constexpr size_t kSourcePathCap = 0x100;

// How many attributes the loader reads through its one getter.
//
// Ten is what every release this plugin tracks has, at the same ten offsets,
// and the count is the strongest of the structural claims about this function:
// it is a statement about a bounded extent, so unlike a pattern it cannot be
// satisfied by a longer function that merely starts the same way.  A release
// that changed it changed the loader; this is the check that says so, in the
// place where the plugin would otherwise go on reading a table whose meaning had
// moved under it.
constexpr size_t kAttributeReads = 10;

// How far a loader's `lea` may sit from the call it feeds.
//
// Two gaps, because two of the loader's arguments are set up differently.  The
// ten attribute reads measure 10 to 18 bytes; 24 leaves room for a longer
// argument setup while still refusing a `lea` that belongs to some *other*
// call.  The tag comparison measures 34 -- the lea, the call that compares it,
// and the branch between them -- and 48 is the same statement about that pair.
constexpr size_t kAttributeLeaGap = 24;
constexpr size_t kTagLeaGap = 48;

// How much of a string named by one of those `lea`s is read.  `image::Text`
// needs a bound because a displacement read out of an instruction is not
// evidence that a string is there; 32 bytes is longer than the longest measured
// name (`platform`, 8) and shorter than anything worth calling a scan.
constexpr size_t kAttributeCap = 32;

// How many bytes the plugin reserves for a node, and how many of them are the
// object.
//
// The object is 0x68: the client's node factory pops a freed node off a global
// free list through a qword at +0x60, and every field the four bound functions
// touch -- the tag at +0x28, `body_text_` at +0x30, the attribute container at
// +0x40..+0x57 -- is below it.  0x68 is therefore the floor, and the buffer
// carries 0x20 more than the floor for an asymmetry that is worth the 32 bytes:
// a buffer that is too large costs stack and is invisible, and one that is too
// small is a write into whatever the plugin's stack holds next, inside a call the
// client makes.
//
// The size is also checked against the client rather than assumed:
// `bodyTextOffset` is read out of `ctor`'s and the loader's own instructions and
// has to leave room for a pointer inside this buffer, so a release that moved
// `body_text_` past 0x80 is refused instead of being written past.
constexpr size_t kNodeBytes = 0x88;

// The node, as a buffer the client writes into through its own constructor.
//
// Sixteen-aligned because the client's nodes come from an allocator that
// guarantees it (the CRT's, on x64), and one of the fields is written with an
// unaligned-capable but wide store.
//
// The plugin never calls the destructor, and that is load-bearing rather than an
// omission: see the file header.  There is no destructor here to call by
// accident -- this is bytes, not a class -- which is the only reason a type
// this shape is the right one to hand a client that owns the real object's
// lifetime.
struct Node {
    alignas(16) uint8_t bytes[kNodeBytes];
};

// What a successful resolution leaves behind.
//
// The first block is what the plugin calls; the second is what `Resolve` needs
// and the plugin does not.  Both live here because `CheckIn` is the only code
// that reads them out of the client's instructions, and a second copy of that
// pairing rule in `Resolve` would be a second chance for the two to disagree.
struct Targets {
    // --- what the plugin calls ------------------------------------------------

    // `CGUIBindings::loadBinding(this, bindSet, node, status)` -- the function
    // upstream hooks at `0x00564470`, called directly.
    //
    // Called through the address, with the calling convention the client's own
    // call site uses (four register arguments, no stack, no hidden return-value
    // pointer: the client reads the result from rax and branches on it), so the
    // signature in the implementation is the client's and not a guess.
    uint8_t* loadBinding = nullptr;

    // `CGUIBindings::loadBindings` -- the loader that parses `Bindings.xml` and
    // calls the above.
    //
    // Nothing calls this.  It is here because the plugin's route to the object
    // *is* this function: the cell is the global its own `this` is loaded from,
    // so a reader asking "where did `bindingsCell` come from" gets an address
    // rather than a paragraph.
    uint8_t* loader = nullptr;

    // `keycmd_tsht_.get(const char*)` -- the hash-table lookup behind both of
    // the loader's duplicate checks, and behind the plugin's two guards.
    //
    // Takes the table's address rather than the object's, which is what the
    // client's own call sites pass: `lea rcx, [this + tableOffset]`.
    uint8_t* tableGet = nullptr;

    // `XMLNode::ctor(this, parent, tag)` and `XMLNode::setValue(this, key,
    // value)`, both void.
    uint8_t* nodeCtor = nullptr;
    uint8_t* nodeSetValue = nullptr;

    // The writable global holding `CGUIBindings*` -- `CGUIBindings::get()`, as
    // a cell that is null until the client's UI initialises.
    //
    // Null on disk and null in the file's image of it: the plugin must read it at
    // the moment it registers and refuse to call through it while it is null,
    // which upstream does not and cannot (its `get()` dereferences a
    // constant).
    uint8_t* bindingsCell = nullptr;

    // The object the loader's fourth argument defaults to -- the client's own
    // status sink, and the plugin's answer to `CStatus::get()`.
    uint8_t* status = nullptr;

    // Where `keycmd_tsht_` sits inside the object, and where `body_text_` sits
    // inside a node.
    //
    // Both are read out of the client's own instructions rather than fixed:
    // `tableOffset` is the displacement the loader's two duplicate checks pass,
    // and `bodyTextOffset` is the one `ctor` stores to and the loader reads
    // from -- the two having to agree is one of the agreements above.
    size_t tableOffset = 0;
    size_t bodyTextOffset = 0;

    // --- what `Resolve` checks and the plugin never calls ----------------------

    // The `/GS` cookie global the pattern's own first wildcard names.  A
    // `mov rax, [rip+d]` in a function with a frame this large is the stack
    // cookie and nothing else, so the operand has to name writable data.
    uint8_t* cookie = nullptr;

    // The ten attribute keys, in the order the loader reads them.  The
    // addresses, not the strings: `CheckIn` sees a buffer and can only say
    // they are outside it.
    uint8_t* attributeKey[kAttributeReads] = {};

    // The string the branch into `loadBinding` compares the node's tag
    // against, and the keys of the client's own `setValue` calls.
    //
    // The keys are a vector because that count is the client's business rather
    // than the plugin's: the check is that `kNameKey` is among them, and nothing
    // here requires there to be four.
    uint8_t* nodeTag = nullptr;
    std::vector<uint8_t*> valueKey;
};

// Scan the host's `.text` and its data sections, run every check, and fill
// `g_targets`.
//
// Answers false and fills `error` with the reason, having bound nothing.  A
// partial result is not left behind: `Ready()` stays false.
bool Resolve(std::string& error);

// True when every check above passed.
bool Ready();

// What `Resolve` found.  Only meaningful once `Ready()`.
const Targets& Get();

// --- the check, without an image --------------------------------------------
//
// `Resolve` is a call to `pattern::CodeSection`, five `image::FunctionExtent`
// queries, a walk of the data sections and then this.  The split is
// `interact_api.h`'s and `securecmd_api.h`'s, for their reason: every claim
// here is a claim about *bytes*, and a test that can only run against a real
// Waystone.exe can only be run by someone who has one.
//
// Four of the agreements do not survive the split, and they are named here
// rather than left for a reader to notice, because a check that quietly does
// less in the host than in the client is a check whose test proves less than it
// looks like:
//
//   * the anchor string, the tag string and the source path are in the image's
//     *data*, and the data-section walk is `Resolve`'s;
//   * the ten attribute *names* are strings at addresses the `lea`s name, and
//     `CheckIn` can only check that those addresses are outside the buffer;
//   * the status object's three hops start at a `.data` qword;
//   * so does the cell, and the `/GS` cookie.
//
// `CheckIn` makes the part of each that a buffer can answer -- a displacement
// that does not stay in `.text` is the whole of what "this names data" means --
// and `Resolve` makes the rest against the live image.

struct Body {
    const uint8_t* begin = nullptr;
    const uint8_t* end = nullptr;
};

// The function containing `at`, or false when the caller cannot say.
using BodyLookup = bool (*)(const uint8_t* at, Body& out);

// Scan `text` as a `.text`, run every check a buffer can answer, and fill `out`.
//
// `body` is asked about each of the five matches, and each answer is required to
// begin exactly where its pattern put the function.  Unlike the other two
// modules, the end of an extent is not required to be a `ret`: two of these five
// functions end `EB C7` -- a short jump back into their own epilogue, which the
// compiler emits when an exit is shared -- so the test is "ends on an exit", and
// the reason is written at the test.  The later releases use `E9 rel32` for the
// same two shared tails: `loadBinding`'s jumps back into its own body, and
// `setValue`'s tail-calls the string-assign function, which the test accepts
// when the caller confirms a function starts at the target.
bool CheckIn(uint8_t* text, size_t size, BodyLookup body, Targets& out,
             std::string& error);

// --- what the plugin does with it ---------------------------------------------
//
// Six operations, which are upstream's `bindgingExists`, `headerExists`,
// `node.ctor`, `node.setValue`, `node.body_text_ = ...` and `loadBinding` call.
// (Upstream's own spelling of the first is `bindgingExists`; the plugin fixes
// the typo, and says so here so that a reader comparing the two does not go
// looking for a rename that did not happen.)
//
// Upstream's `registerBinding` -- the six literals, the uppercasing, the
// two `BINDING_*` globals, the order of the guards -- is *not* here.  It is in
// `features/interact.cpp`, where the literals live, because two of its steps
// write Lua globals and this layer may not include the Lua layer (that would be
// the cycle `securecmd_api.h` describes).  What is here is the client's half.

// Is `name` already a key command?  Upstream's `bindgingExists`, including
// its two guards against a null or empty name -- which are the client's own
// shape as well: the loader's duplicate check is inside an `if (name && *name)`.
//
// False when the object is not there, which is not an answer about the name.
bool BindingExists(const char* name);

// Is `header` already a binding header?  Upstream's `headerExists`, which
// asks about `HEADER_` + header: the client keeps headers in the same table as
// bindings, under that prefix, which is why one call answers both.
bool HeaderExists(const char* header);

// `node.ctor(0, tag)`, over a node the plugin owns.
//
// Zeroes the buffer first, and that is not tidiness: the constructor writes the
// tag, the parent and `body_text_`, and leaves the attribute container at
// +0x40 uninitialised -- while `setValue` reads its count at +0x44 and its
// array at +0x48 *before* it writes either.  The client's own node factory
// zeroes those same three words on its fresh path for the same reason; the
// upstream's stack node does not, and gets away with it because a stack frame
// that happens to be zero is a stack frame that happens to be zero.
void InitNode(Node& node, const char* tag);

// `node.setValue(key, value)` -- replace the attribute if it is there, append it
// otherwise, reallocating the array through the client's own growth function.
void SetAttribute(Node& node, const char* key, const char* value);

// `node.body_text_ = text`, which is the whole of what the field means: the
// client wraps what it finds there as `return function(keystate, pressure,
// angle, precision) <text> end` before compiling it, so the plugin hands over a
// statement and not a chunk.
//
// The pointer is stored as given and must outlive the call below.  Every caller
// passes a literal, which is what upstream passes too.
void SetNodeText(Node& node, const char* text);

// `loadBinding(bindSet, &node, status)`, with the object the cell holds.
//
// Answers false without calling anything when the cell is still null -- the
// client's UI has not created the bindings object yet -- and reports that once,
// because a player whose keybinding never appears has one question and the log
// is where the answer has to be.
//
// The one place this deliberately departs from upstream: it dereferences
// `get()` unconditionally, so a call before the object exists is a null
// dereference inside the client rather than a missing binding.
bool AddBinding(const char* bindSet, Node& node);

}  // namespace bindingsapi
