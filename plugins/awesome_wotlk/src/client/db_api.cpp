// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// Finding the client's DBC tables in the image.  See db_api.h for the object
// layout, the record views and what each of the two checks does and does not
// prove, and the design notes for how the chain and the offsets were derived.
//
// The chain has four links and every one of them is *read*, never assumed:
//
//   1. `lea rax,[rip+disp]; ret` whose target holds `DBFilesClient\X.dbc`
//   2. the `load` function that calls that getter -- twelve times, once per
//      error message, because the filename is baked into the loader
//   3. the vtable whose slot 1 is that `load`, bound by the loader's own
//      `.pdata` extent rather than by a window
//   4. the `.data` global the vtable is stamped into.  There are two spellings,
//      and the chain accepts either: a static initializer that follows its own
//      `lea rax,[rip+vtable]` with `mov [rip+global], rax`, as the older
//      releases do, or -- as build-8 and later do, because the compiler no
//      longer inlines the constructor -- the constructor that stamps the vtable
//      through its `this`, called from an initializer that loads the global
//      into `rcx` just before the call.
//
// Links 1, 2 and 4 are found by matching bytes.  Link 3 is the one that is
// *searched* rather than matched, because a vtable is data and nothing in it
// points back at the function that names it: the direction has to be inverted,
// and every candidate vtable in the image asked whether its slot 1 calls this
// table's getter.
//
// Every step refuses on zero or on more than one candidate, and on all nine
// releases each step resolves to exactly one -- the same bargain
// `pattern::Unique` strikes, applied to a chain rather than to a single site.
// The uniqueness is not decoration: a second vtable whose slot 1 happened to
// call the getter would make "the vtable" meaningless, and the plugin would stamp
// the wrong object without a single subsequent check failing.
//
// The newer releases are why link 3 and link 4 are written the way they are.
// `WowClientDB<Rec>` derives from `WowClientDB_Common<Rec>` and `IDatabase<Rec>`,
// and on those releases the base class gets its own out-of-line constructor and
// its own vtable -- a second vtable with the *same* slot 1.  What separates them
// is link 4: only the derived class's constructor is called with a writable
// global as `this`, so only its vtable resolves to an object.  Link 3 therefore
// counts candidates, and link 4 decides which one is the table.

#include "client/db_api.h"

#include "client/image.h"
#include "log.h"
#include "pattern.h"

#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace dbapi {
namespace {

// --- what resolution leaves behind ------------------------------------------

// One table, as far as the image can tell us.
//
// `state` is the part worth reading carefully.  Resolution proves the *chain*;
// it cannot prove the object is the client's, because the client loads each DBC
// lazily and at resolve time there is nothing in the object to look at.  So the
// object's own two witnesses -- its vtable, and the id its `min_index_` names --
// are checked at first use instead, exactly once, and a table that fails is
// refused for the rest of the session rather than re-checked on every read.
struct Bound {
    uint8_t* object = nullptr;  // the `.data` global, null until resolved
    uint8_t* vtable = nullptr;  // what the object's first word must be
    int      state  = 0;        // 0 = unproven, 1 = proven, -1 = refused
};

Bound             g_tables[kTableCount];
bool              g_ready = false;
const char* const kDbcNames[kTableCount] = {
    "ItemClass", "ItemSubClass", "Item", "Spell",
};
const char* const kTableNames[kTableCount] = {
    "itemClass", "itemSubClass", "item", "spell",
};

size_t Index(Table table) { return static_cast<size_t>(table); }

// The image helpers this file used to keep to itself -- `InImage`,
// `InWritableData` and the two header walks under them -- are in
// client/image.h now: links 3 and 4 need them, and so do class D's other two
// client modules, and one section test with three copies is three answers to
// the same question.  Nothing about them changed in the move.  The names are
// used as `image::` below rather than imported, so that a reader can see which
// of the predicates here are the client layer's and which are this file's.

// --- the signatures ---------------------------------------------------------
//
// Named constants rather than literals inside `Resolve`, because
// the analysis scripts reads them out of this file: a verifier that keeps its
// own copy of a signature is one that can disagree with what shipped.

// Link 1.  A DBC's filename getter: `lea rax,[rip+disp]; ret`, whose target is a
// NUL-terminated `DBFilesClient\<Name>.dbc`.  245 of these in build-6, 241 in
// build-1 -- the client grows tables between releases, which is why the match
// is on the *string* and never on a count.
//
//   48 8D 05 ?? ?? ?? ??   lea rax, [rip+disp]
//   C3                     ret
//
// The `ret` is part of the pattern on purpose.  Without it this is also the
// shape of link 4's `lea` -- every static initializer opens with one -- so the
// two searches would be one search, and "the filename getter" would be "some
// `lea rax`".
constexpr const char* kGetterSig = "48 8D 05 ?? ?? ?? ?? C3";

// The same `lea` without its `ret`: the form that names a vtable.  Not selective
// on its own -- there are tens of thousands of them in `.text` -- and not meant
// to be.  Link 3 is what decides which one belongs to a table.
constexpr const char* kLeaRaxSig = "48 8D 05 ?? ?? ?? ??";

// Link 4's store: `mov [rip+disp], rax`, seven bytes with the displacement last.
constexpr const char* kStoreRaxSig = "48 89 05 ?? ?? ?? ??";

// Link 2's call.  `call rel32` is five bytes with the displacement last, so the
// target comes from `RipTargetPastSignature` rather than from arithmetic written
// out here -- the offset of a displacement inside its instruction is the thing
// this project has got wrong most often, and pattern.h is where it is written
// down once.
constexpr const char* kCallSig = "E8 ?? ?? ?? ??";

// Link 4's second spelling: the first argument of the constructor call.  The
// initializers measured on build-8 and build-9 spell it `sub rsp,0x28;
// lea rcx,[rip+global]; call ctor`, so the `lea` ends exactly where the call
// begins.  The window is slack for a compiler that puts another argument
// between the two.
//
// What the window is not is the set of candidates: only the **nearest**
// `lea rcx` in it is this call's argument.  The shorter initializers -- the
// ones that tail-jump instead of calling -- are 0x10 bytes long, so the
// *previous* initializer's `lea` can sit as close as 0x19 behind the next
// call, inside this window.  That was measured, not imagined: it is
// `Startup_Strings`' initializer on build-8, whose constructor was credited
// with two globals and refused link 4 until the earlier lea was ignored.  A
// lea that flows into a `jmp` does not set the argument of a later call.
constexpr const char* kLeaRcxSig = "48 8D 0D ?? ?? ?? ??";

// How far behind a call its first argument may be set.
constexpr size_t kCtorArgumentWindow = 0x20;

// How far past link 4's `lea` its store may sit, and where the window stops
// early: at the first `int3`.  Both bounds are load-bearing and both were got
// wrong once.
//
//   * The window starts at the end of the `lea` **by offset into `.text`**, not
//     by address.  An address-bounded window was shifted 0x1000 bytes -- `.text`'s
//     virtual address -- into the next function, where it found a real store at a
//     wrong global with every subsequent check still passing.
//   * It stops at `int3` because these initializers are function bodies and
//     `int3` is the padding between them, so a store on the far side of one
//     belongs to some other object's initializer.
constexpr size_t kStoreWindow = 0x60;

// The gap between the two vptrs one object holds, and the reason link 4 is
// allowed to be ambiguous at all: an object with both `DB<Rec>` and `IDBRec<Rec>`
// bases stamps them exactly this far apart, and the *lower* one is `DB<Rec>` --
// the base `rows_`/`min_index_`/`max_index_` hang off.  Taking the lower of a
// pair is therefore taking a specific one of the two, not an arbitrary one.
//
// It is a preference and not a requirement: `Spell` is one of the twelve tables
// whose object has no second base, and stamps exactly one pointer.
constexpr size_t kSecondBaseOffset = 0x20;

// --- scanning ---------------------------------------------------------------

bool ScanAll(uint8_t* text, size_t size, const char* sig,
             std::vector<uint8_t*>& out, std::string& error) {
    pattern::Signature compiled;
    if (!pattern::Compile(sig, compiled)) {
        error = std::string("could not compile the pattern ") + sig;
        return false;
    }
    for (size_t offset : pattern::Scan(text, size, compiled)) {
        out.push_back(text + offset);
    }
    return true;
}

// --- one table --------------------------------------------------------------

struct Found {
    uint8_t* getter = nullptr;
    uint8_t* load   = nullptr;
    uint8_t* vtable = nullptr;
    uint8_t* object = nullptr;
    size_t   calls  = 0;      // how many times `load` calls its getter
    bool     pair   = false;  // link 4 found the second base and used it
};

// The writable data every `mov [rip+disp], rax` in the window after one
// `lea rax,[rip+vtable]` names, in the order they appear and without repeats.
//
// The scan is over a *sub-range* of `.text`, which is why `pattern::Scan` is
// handed `text + start` rather than the whole section: the window's ends are the
// point, and a displacement read from outside it is a different function's
// initializer.
void StoresAfter(uint8_t* text, size_t size, uint8_t* lea_site,
                 const pattern::Signature& store_sig, std::vector<uint8_t*>& out) {
    const size_t start = static_cast<size_t>(lea_site - text) + pattern::kRipInsnLen;
    size_t stop = start + kStoreWindow;
    if (stop > size) {
        stop = size;
    }
    for (size_t i = start; i < stop; ++i) {
        if (text[i] == 0xCC) {
            stop = i;
            break;
        }
    }
    if (start + pattern::kRipInsnLen > stop) {
        return;
    }

    for (size_t offset : pattern::Scan(text + start, stop - start, store_sig)) {
        uint8_t* global =
            pattern::RipTarget(text + start + offset, pattern::kRipDispLast);
        if (!image::InWritableData(global)) {
            continue;
        }
        bool seen = false;
        for (uint8_t* g : out) {
            if (g == global) {
                seen = true;
                break;
            }
        }
        if (!seen) {
            out.push_back(global);
        }
    }
}

// The writable data named as the first argument of the call at `call`, in the
// window behind it -- link 4's second spelling.  The constructor takes its
// object in `rcx`, and the initializer that builds a global spells that
// argument `lea rcx,[rip+global]`.
//
// The candidate is the **last** match in the window, not every match.  The
// window's near end does not reliably separate one initializer from the one
// before it: a tail-jump initializer is 0x10 bytes, so its `lea` can lie 0x19
// behind the next call.  The nearest lea is the one that set `rcx` for this
// call; an earlier one was consumed by its own `jmp` or `call`.  Taking all of
// them made `Startup_Strings` resolve to two globals on build-8.
//
// A last match that is not writable data means `rcx` was set to something else
// between the global and the call, so this call names no object -- which is
// the honest answer, not a reason to fall back to an earlier lea.
void ArgumentsBefore(uint8_t* text, size_t size, uint8_t* call,
                     const pattern::Signature& lea_sig,
                     std::vector<uint8_t*>& out) {
    const size_t call_off = static_cast<size_t>(call - text);
    const size_t start = call_off > kCtorArgumentWindow
                             ? call_off - kCtorArgumentWindow
                             : 0;
    if (size < call_off || start + pattern::kRipInsnLen > call_off) {
        return;
    }

    bool found = false;
    size_t last = 0;
    for (size_t offset : pattern::Scan(text + start, call_off - start, lea_sig)) {
        last = offset;
        found = true;
    }
    if (!found) {
        return;
    }

    uint8_t* global =
        pattern::RipTarget(text + start + last, pattern::kRipDispLast);
    if (!image::InWritableData(global)) {
        return;
    }
    for (uint8_t* g : out) {
        if (g == global) {
            return;
        }
    }
    out.push_back(global);
}


// One vtable that could be this table's, and the globals its leas name.
struct Candidate {
    uint8_t* vtable = nullptr;
    uint8_t* object = nullptr;
    std::vector<uint8_t*> leas;
    std::vector<uint8_t*> objects;
};

bool ResolveOne(size_t index, uint8_t* text, size_t size,
                const std::vector<uint8_t*>& all_calls,
                const std::vector<uint8_t*>& all_leas,
                const pattern::Signature& store_sig,
                Found& found, std::string& error) {
    const char* table = kTableNames[index];

    // --- link 1: the filename getter --------------------------------------
    //
    // The string is compared rather than the getters counted, so nothing here
    // depends on how many DBCs the client has.  It is compared *exactly*, and it
    // has to be: `Item` and `ItemClass` differ by five characters and both end
    // in `.dbc`, so a prefix test would answer for the wrong table.
    const std::string want =
        std::string("DBFilesClient\\") + kDbcNames[index] + ".dbc";

    std::vector<uint8_t*> getters;
    {
        pattern::Signature sig;
        if (!pattern::Compile(kGetterSig, sig)) {
            error = "could not compile the filename-getter pattern";
            return false;
        }
        for (size_t offset : pattern::Scan(text, size, sig)) {
            uint8_t* at = text + offset;
            const uint8_t* name = pattern::RipTarget(at, pattern::kRipDispLast);
            if (image::InImage(name, want.size()) &&
                std::memcmp(name, want.c_str(), want.size()) == 0) {
                getters.push_back(at);
            }
        }
    }
    if (getters.size() != 1) {
        wslog::Error("%zu filename getter(s) name \"%s\"; the chain needs "
                     "exactly one", getters.size(), want.c_str());
        error = std::string("the ") + table +
                " filename getter is not unique in this build";
        return false;
    }
    found.getter = getters[0];

    // --- link 2: the loader that calls it ---------------------------------
    //
    // The count is reported but not required.  It is twelve because the loader
    // bakes the filename into twelve error messages, and twelve is not a property
    // of the *loader*: a release that adds an error message would make this
    // refuse a chain that is still perfectly good.  What link 3 needs is that the
    // getter is called at all, and where.
    std::vector<uint8_t*> getter_calls;
    for (uint8_t* call : all_calls) {
        if (pattern::RipTargetPastSignature(call, 5) == found.getter) {
            getter_calls.push_back(call);
        }
    }
    found.calls = getter_calls.size();
    if (found.calls == 0) {
        wslog::Error("nothing in .text calls the %s filename getter at %p; the "
                     "string is in the image but nothing loads it", table,
                     static_cast<void*>(found.getter));
        error = std::string("nothing calls the ") + table + " filename getter";
        return false;
    }

    // --- link 3: the vtables whose slot 1 is that loader -------------------
    //
    // A vtable is data, so it cannot be pattern-matched; the image has 245 of
    // them and every one has the same shape.  What distinguishes this one is what
    // its slot 1 *does*: `load` is virtual slot 1 of `DB<Rec>`, and that function
    // calls this table's filename getter.  Requiring the call site to sit inside
    // the slot's own `.pdata` extent is requiring it to be in the loader rather
    // than merely in a function the loader calls.
    //
    // The window this used to be -- 0x300 bytes from the slot -- is gone, and
    // the newer releases are why.  Their generated loaders begin 0x2E0 bytes
    // apart, so one loader's window reaches into the next and credits it with
    // the neighbour's getter call.  It is the same mistake §12.6 records for the
    // store window, and the same answer: the extent is the image's own statement
    // about where the function ends, and a window is an inference from bytes.
    //
    // Counting *distinct vtables* rather than matching `lea` sites, because one
    // vtable can be named by more than one `lea` -- a constructor and a
    // destructor, or a second initializer -- and that is not a second candidate.
    std::vector<Candidate> candidates;
    for (uint8_t* lea : all_leas) {
        uint8_t* vt = pattern::RipTarget(lea, pattern::kRipDispLast);
        if (!image::InImage(vt, 2 * sizeof(void*))) {
            continue;
        }
        uint8_t* slot1 = reinterpret_cast<uint8_t**>(vt)[1];
        if (slot1 == nullptr || !image::InImage(slot1)) {
            continue;
        }
        // The extent the exception directory states, required to begin at the
        // slot itself: anything else is a pointer into the middle of a function,
        // which no vtable slot of a class is.
        image::Extent extent;
        if (!image::FunctionExtent(slot1, extent) || extent.begin != slot1) {
            continue;
        }
        bool is_loader = false;
        for (uint8_t* call : getter_calls) {
            if (call >= extent.begin && call < extent.end) {
                is_loader = true;
                break;
            }
        }
        if (!is_loader) {
            continue;
        }
        size_t at = 0;
        for (; at < candidates.size(); ++at) {
            if (candidates[at].vtable == vt) {
                break;
            }
        }
        if (at == candidates.size()) {
            Candidate fresh;
            fresh.vtable = vt;
            candidates.push_back(fresh);
        }
        candidates[at].leas.push_back(lea);
    }
    if (candidates.empty()) {
        wslog::Error("no vtable for %s has a slot 1 whose own extent calls that "
                     "table's filename getter", table);
        error = std::string("the ") + table + " vtable is not in this build";
        return false;
    }

    // --- link 4: the global the vtable is stamped into ----------------------
    //
    // Two spellings, both measured:
    //
    //   * the older releases inline the constructor into a static initializer:
    //     `lea rax,[rip+vtable]` then `mov [rip+global], rax` within the store
    //     window, so the global is the store's target;
    //   * the newer releases emit the constructor out of line and have the
    //     initializer call it with the global in `rcx`: `sub rsp,0x28;
    //     lea rcx,[rip+global]; call ctor`.  The global is the call's argument,
    //     found behind the call within kCtorArgumentWindow.
    //
    // A vtable that is named only inside a function nobody calls -- the base
    // class's own constructor on the newer releases -- resolves to no global,
    // which is exactly what separates it from the derived class's vtable that
    // shares its slot 1.
    pattern::Signature lea_rcx_sig;
    if (!pattern::Compile(kLeaRcxSig, lea_rcx_sig)) {
        error = std::string("could not compile the pattern ") + kLeaRcxSig;
        return false;
    }

    std::vector<Candidate*> resolved;
    for (Candidate& c : candidates) {
        for (uint8_t* lea : c.leas) {
            StoresAfter(text, size, lea, store_sig, c.objects);

            image::Extent owner;
            if (!image::FunctionExtent(lea, owner)) {
                continue;
            }
            for (uint8_t* call : all_calls) {
                if (pattern::RipTargetPastSignature(call, 5) != owner.begin) {
                    continue;
                }
                ArgumentsBefore(text, size, call, lea_rcx_sig, c.objects);
            }
        }

        if (c.objects.size() == 1) {
            c.object = c.objects[0];
            resolved.push_back(&c);
            continue;
        }
        for (size_t i = 0; i < c.objects.size() && c.object == nullptr; ++i) {
            for (size_t j = i + 1; j < c.objects.size(); ++j) {
                if (c.objects[j] - c.objects[i] == kSecondBaseOffset) {
                    c.object = c.objects[i];
                    found.pair = true;
                    resolved.push_back(&c);
                    break;
                }
            }
        }
        if (c.object == nullptr) {
            wslog::Info("%zu writable global(s) stand behind the %s vtable at %p "
                        "and no two are 0x%zX apart; this is not the table",
                        c.objects.size(), table, static_cast<void*>(c.vtable),
                        kSecondBaseOffset);
        }
    }

    if (resolved.empty()) {
        wslog::Error("no initializer stamps %s's vtable into a writable global: "
                     "%zu candidate(s), none reachable from a call or a store",
                     table, candidates.size());
        error = std::string("no global holds the ") + table + " vtable";
        return false;
    }
    if (resolved.size() > 1) {
        wslog::Error("%zu vtables for %s have a slot 1 that calls that table's "
                     "filename getter *and* a global that holds them; exactly one "
                     "should", resolved.size(), table);
        error = std::string("the ") + table + " vtable is not unique in this build";
        return false;
    }

    found.vtable = resolved[0]->vtable;
    found.load = reinterpret_cast<uint8_t**>(found.vtable)[1];
    found.object = resolved[0]->object;

    return true;
}

// --- the first-use check ----------------------------------------------------
//
// The only place the client's live state is asked whether the chain was right.
// It runs once per table, the first time that table is seen loaded, and what it
// has to work with is both of the object's own pointers to itself.
//
// Both checks are one read and one compare, and both are *refusals* rather than
// warnings: `rows_` is dereferenced to answer a Lua call, so an object that is
// not the object would be a read of arbitrary memory reported as an item name.
bool Prove(const char* table, Bound& bound) {
    const uint8_t* object = bound.object;

    // 1. The object's first word is the vtable the chain derived.  This is the
    //    check that catches a wrong *global* -- a neighbouring static, or the
    //    `IDBRec` half of the same object, which is exactly 0x20 away and is
    //    what an offset that slipped by one instruction would land on.  The
    //    client's static initializers have run before any table can be loaded,
    //    so a first word that is not this vtable means this is not that object.
    const void* vptr = *reinterpret_cast<const void* const*>(object);
    if (vptr != bound.vtable) {
        bound.state = -1;
        wslog::Error("%s: the object at %p holds %p where the chain says %p; "
                     "refusing the table", table,
                     static_cast<const void*>(object), vptr,
                     static_cast<void*>(bound.vtable));
        return false;
    }

    // 2. The row its own `min_index_` names carries that id in its first four
    //    bytes.  This is the check that catches a wrong *offset*, and it is
    //    stronger than it looks: both numbers were written by the client's own
    //    loader, `loadRecords` derives `min_index_` from the key it files rows
    //    under, so agreement between them is agreement about the object layout
    //    and the record layout at once.
    //
    //    **Except on the two tables whose key is a row position.**  itemClass and
    //    itemSubClass are filed under their rows' positions, so `min_index_` is a
    //    position and what is compared against it is a class id that equals that
    //    position because the file is ordered that way -- a property of the data
    //    rather than a second derivation.  The check still has work to do there
    //    (a wrong object offset makes one of the two numbers garbage, and this is
    //    where that shows), but a reader should not count it as two independent
    //    witnesses on those two tables.  the analysis scripts reports which
    //    form each table's key takes.
    const uint32_t min = *reinterpret_cast<const uint32_t*>(object + kObjectMinIndex);
    const uint32_t max = *reinterpret_cast<const uint32_t*>(object + kObjectMaxIndex);
    const uint8_t* const* rows =
        *reinterpret_cast<const uint8_t* const* const*>(object + kObjectRows);

    if (rows == nullptr || max < min) {
        bound.state = -1;
        wslog::Error("%s: loaded, but its row array is %p over ids [%u, %u]; "
                     "refusing the table", table,
                     static_cast<const void*>(rows), min, max);
        return false;
    }
    const uint8_t* first = rows[0];
    if (first == nullptr || *reinterpret_cast<const uint32_t*>(first) != min) {
        bound.state = -1;
        wslog::Error("%s: the row for id %u is %p, which does not begin with that "
                     "id; the object or the record layout has moved, and this "
                     "plugin's offsets are not trusted from here on",
                     table, min, static_cast<const void*>(first));
        return false;
    }

    bound.state = 1;
    wslog::Info("%s: ids [%u, %u], %u rows, confirmed against the client's own "
                "data -- min_index_ names a row that begins with it",
                table, min, max, max - min + 1);
    return true;
}

// The table's object, if it is loaded and its layout is proven.  Null otherwise,
// which every caller turns into a null row.
const uint8_t* Loaded(Table table) {
    Bound& bound = g_tables[Index(table)];
    if (bound.object == nullptr || bound.state < 0) {
        return nullptr;
    }
    // The client loads each DBC lazily, so this is the ordinary answer early in a
    // session and is not an error.  Everything below the guard -- `rows_`,
    // `min_index_`, `max_index_` -- is a null or a sentinel until it clears,
    // which is also why there is no pointer cached at resolve time to read from.
    if (*reinterpret_cast<const uint32_t*>(bound.object + kObjectIsLoaded) == 0) {
        return nullptr;
    }
    if (bound.state == 0 && !Prove(kTableNames[Index(table)], bound)) {
        return nullptr;
    }
    return bound.object;
}

}  // namespace

// --- resolution -------------------------------------------------------------

bool Resolve(std::string& error) {
    uint8_t* text = nullptr;
    size_t   size = 0;
    if (!pattern::CodeSection(text, size)) {
        error = "could not locate the host .text section";
        return false;
    }
    if (image::NtHeaders() == nullptr) {
        error = "the host image has no PE headers to read";
        return false;
    }

    g_ready = false;
    for (Bound& bound : g_tables) {
        bound = Bound{};
    }

    // Three scans of `.text`, once, for all four tables.  Each is a pass over
    // 7.6 MB with a five- to eight-byte pattern, and doing them per table instead
    // would be twelve passes for the same answer.
    std::vector<uint8_t*> calls;
    std::vector<uint8_t*> leas;
    if (!ScanAll(text, size, kCallSig, calls, error) ||
        !ScanAll(text, size, kLeaRaxSig, leas, error)) {
        return false;
    }

    pattern::Signature store_sig;
    if (!pattern::Compile(kStoreRaxSig, store_sig)) {
        error = std::string("could not compile the pattern ") + kStoreRaxSig;
        return false;
    }

    Found found[kTableCount];
    for (size_t i = 0; i < kTableCount; ++i) {
        if (!ResolveOne(i, text, size, calls, leas, store_sig, found[i], error)) {
            return false;
        }
    }

    // --- the cross-check the four results make possible ---------------------
    //
    // Four independent walks of the same chain.  Each one resolving is already
    // evidence the chain works; what follows is that they did not resolve to
    // *each other*, which no single walk can notice and which is how a
    // displacement that is consistently one instruction out would present.
    for (size_t i = 0; i < kTableCount; ++i) {
        for (size_t j = i + 1; j < kTableCount; ++j) {
            const char* shared = nullptr;
            if (found[i].getter == found[j].getter) {
                shared = "filename getter";
            } else if (found[i].load == found[j].load) {
                shared = "loader";
            } else if (found[i].vtable == found[j].vtable) {
                shared = "vtable";
            } else if (found[i].object == found[j].object) {
                shared = "object";
            }
            if (shared != nullptr) {
                wslog::Error("%s and %s resolved to the same %s; two tables cannot "
                             "share one", kTableNames[i], kTableNames[j], shared);
                error = std::string("the ") + kTableNames[i] + " and " +
                        kTableNames[j] + " tables resolved to the same address";
                return false;
            }
        }
    }

    for (size_t i = 0; i < kTableCount; ++i) {
        g_tables[i].object = found[i].object;
        g_tables[i].vtable = found[i].vtable;
        g_tables[i].state = 0;
        wslog::Info("%s: getter %p, load %p (%zu caller%s), vtable %p, object %p "
                    "(%s witness)",
                    kTableNames[i], static_cast<void*>(found[i].getter),
                    static_cast<void*>(found[i].load), found[i].calls,
                    found[i].calls == 1 ? "" : "s",
                    static_cast<void*>(found[i].vtable),
                    static_cast<void*>(found[i].object),
                    found[i].pair ? "pair" : "single");
    }
    g_ready = true;
    return true;
}

bool Ready() { return g_ready; }

// --- reading ----------------------------------------------------------------

const uint8_t* Row(Table table, uint32_t id) {
    const uint8_t* object = Loaded(table);
    if (object == nullptr) {
        return nullptr;
    }
    const uint32_t min = *reinterpret_cast<const uint32_t*>(object + kObjectMinIndex);
    const uint32_t max = *reinterpret_cast<const uint32_t*>(object + kObjectMaxIndex);
    if (id < min || id > max) {
        return nullptr;
    }
    // `rows_` is an array of `const Rec*`, one per id in [min, max], with the
    // absent ids left null -- so a null here is a well-formed answer meaning "the
    // file does not carry that id" rather than a failure.
    const uint8_t* const* rows =
        *reinterpret_cast<const uint8_t* const* const*>(object + kObjectRows);
    return rows[id - min];
}

bool Range(Table table, uint32_t& min, uint32_t& max) {
    const uint8_t* object = Loaded(table);
    if (object == nullptr) {
        return false;
    }
    min = *reinterpret_cast<const uint32_t*>(object + kObjectMinIndex);
    max = *reinterpret_cast<const uint32_t*>(object + kObjectMaxIndex);
    return true;
}

}  // namespace dbapi
