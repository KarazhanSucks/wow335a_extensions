// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// The frame's script-object type id, and the virtual that tests it.
//
// §53 measured `CaptureFrame` and found one raise it could not reproduce: the
// upstream's `GetObjectThis<CSimpleFrame>` ends in
//
//     if (!object->IsA(frameObjectType())) {
//         luaL_error(L, "Wrong object type for member function");
//     }
//
// and §53.3 recorded that the type id is assigned at startup by a registration
// counter, not a constant, so the raise would have been a guess.  This module
// is the measurement that removes the guess.  It binds three things:
//
//   * `frameObjectType()`'s cell and counter, so the id can be read the way
//     upstream reads it;
//   * `CSimpleFrame::IsA(int)`, so the test can be the client's own virtual
//     rather than a comparison against one id;
//   * the class's vtable and the slot `IsA` sits in, so the call is a call and
//     not a guess about the object's layout.
//
// **Upstream's two functions.**  `include/Lib/Lua.h:182-194`:
//
//     using kGetObjectThisAbi = ...;
//     static kGetObjectThisAbi getObjectThis{0x004A81B0};
//
//     inline int frameObjectType() {
//         int& type = *reinterpret_cast<int*>(0x00B49984);
//         if (type == 0) {
//             type = ++*reinterpret_cast<int*>(0x00D3F778);
//         }
//         return type;
//     }
//
// The two 32-bit cells are the decompilation's own names: `0x00B49984` is
// `CSimpleFrame::s_objectType` and `0x00D3F778` is
// `FrameScript_Object::s_objectTypes`, the registration counter every script
// class's lazy getter pre-increments.
//
// **The 32-bit answer key.**  wowdecomp states both functions:
//
//   `CSimpleFrame::GetObjectType` (0x0049CAB0) is the same three lines as
//   `frameObjectType()`; wowdecomp prints the two globals it names, and the
//   body is byte-for-byte upstream's inline.
//
//   `CSimpleFrame::IsA(int)` (0x004926C0) is
//
//       return type == CSimpleFrame::s_objectType ||
//              type == CScriptRegion::s_objectType ||
//              type == CScriptObject::s_objectType;
//
//   in that order -- the frame's own cell is the **first** comparison.  That
//   order is what lets this module take the first compared cell as the frame's.
//
// **What the x64 client states.**  No shipped release carries a symbol table,
// so the derivation is the object's own RTTI and the bodies:
//
//   1. the type descriptor `. ?AVCSimpleFrame@@` occurs once, and the
//      descriptor's spare qword is zero (the MSVC descriptor layout);
//   2. exactly two complete object locators name it, at class offsets 0 and
//      0x38, the signature word 1, the descriptor at +0xC and the locator's
//      own rva at +0x14;
//   3. the primary locator's rva occurs as one qword in data -- the vtable's
//      -8 header -- and the vtable begins just past it;
//   4. exactly one vtable slot holds an `IsA(int)`-shaped body, and it is slot
//      4;
//   5. that body compares exactly three writable data cells and gives the
//      three-way answer the decompilation states; and
//   6. the first compared cell has at least one lazy getter in `.text`, whose
//      increment names one counter cell shared by every such getter, and the
//      counter is none of the three type ids.
//
// The IsA body's shape, measured identical on every release:
//
//     3B 15 dd dd dd dd     cmp  edx, [rip+cell]
//     74 rr                 je   true
//     ... two more of the pair ...
//     32 C0 C3              xor  al, al; ret      ; the false arm
//     B0 01 C3              mov  al, 1;  ret      ; `true`, every je's target
//
// and the lazy getter's, in either register spelling (the older compiler
// family inlines it almost everywhere in EDX; the newer one leaves one EAX
// body and inlines the rest in EDX):
//
//     8B 05/15 dd dd dd dd   mov  reg, [cell]
//     85 C0/D2               test reg, reg
//     75 rr                  jne  after the stores
//     8B 05/15 dd dd dd dd   mov  reg, [counter]
//     FF C0/C2  (or 83 C0/C2 01)   inc reg
//     89 05/15 dd dd dd dd   mov  [counter], reg
//     89 05/15 dd dd dd dd   mov  [cell], reg
//
// Measured vtable / slot / cell / counter, RVAs (`the analysis scripts`
// prints the same table from this header):
//
//     release     vtable    slot  IsA       cell       counter
//     build-1    0x715660    4   0x7d570   0x912504   0x912b28
//     build-2   0x754840    4   0x80f90   0x95a494   0x95aab8
//     build-5   0x759840    4   0x80f90   0x9604b4   0x960ad8
//     build-6   0x75a840    4   0x80f90   0x9614b4   0x961ad8
//     build-7    0x75b850    4   0x80f90   0x9624b4   0x962ad8
//     build-8    0x7d3eb8    4   0xc3e40   0xa3cb84   0xa3d248
//     build-9    0x7d4eb8    4   0xc3e40   0xa3dba4   0xa3e268
//     build-10    0x70fd10    4   0x7f840   0x90f524   0x90fb48
//     build-11   0x70fd10    4   0x7f840   0x90f524   0x90fb48
//
// **Why the object's own virtual, not a comparison.**  Upstream calls
// `object->IsA(type)`; a derived frame class's override includes the base
// frame type, so comparing `type == frameType` would refuse every `CSimpleUI`
// and every other subclass.  `IsAOn` therefore dispatches through the object's
// own first qword exactly as upstream does.  The one check added is the
// one an inline cannot do without an image: the slot entry must lie in the
// executable section the resolution measured.  A slot that does not is
// answered `false` -- so the caller raises upstream's own message --
// where upstream would have called a garbage pointer.  That is a
// *stricter* answer and it is recorded in the design notes rather than hidden.
//
// The module binds cells and a virtual, not a signature: the type id is a
// registration counter whose value is not in the file, and the addresses move
// with ASLR, so every number here is an RVA derived from the image's own bytes.
#ifndef WAYSTONE_CLIENT_FRAME_TYPE_API_H_
#define WAYSTONE_CLIENT_FRAME_TYPE_API_H_

#include <cstddef>
#include <cstdint>
#include <string>

namespace frametypeapi {

// The vtable slot `IsA(int)` occupies on every script object: dtor (0),
// GetName (1), GetScriptMetaTable (2), GetScriptByName (3), IsA (4).  The
// derivation refuses a vtable whose IsA-shaped body sits anywhere else.
inline constexpr size_t kIsASlot = 4;

// The number of cells `CSimpleFrame::IsA(int)` compares: its own, the region's
// and the script object's, in that order.  The first is the frame's.
inline constexpr size_t kIsACells = 3;

// What a successful resolution leaves behind.
struct Targets {
    // `CSimpleFrame::s_objectType`: the frame's type id.  Zero until the lazy
    // getter runs (the client's startup assignment normally runs first, and
    // this module's getter covers the case where it has not).
    int32_t* objectType = nullptr;

    // `FrameScript_Object::s_objectTypes`: the registration counter.  Every
    // lazy getter pre-increments it; it is none of the three type ids.
    int32_t* objectTypes = nullptr;

    // `CSimpleFrame::IsA(int)`: the virtual upstream calls.  Kept for the
    // log and for the check's evidence; the runtime path dispatches through
    // each object's own vtable, as upstream does.
    const uint8_t* isA = nullptr;

    // The class's primary vtable, just past the complete object locator.
    const uint8_t* vtable = nullptr;

    // The executable section the called slot must land in.  Copied from the
    // image the check was given, so `IsAOn` needs no second walk of headers.
    const uint8_t* codeBegin = nullptr;
    const uint8_t* codeEnd = nullptr;

    // What the check proved: the slot (always `kIsASlot`), the number of
    // compared cells (always `kIsACells`), and how many lazy getters named the
    // frame's cell -- two on the newest releases, fourteen on the oldest, all
    // sharing one counter.
    size_t slot = 0;
    size_t isACells = 0;
    size_t lazyBodies = 0;
};

// Resolve the type id, the virtual and the call guard against the host module,
// or answer false and say why, having bound nothing.
bool Resolve(std::string& error);

// True when `Resolve` passed every check.
bool Ready();

// What `Resolve` found.  Only meaningful once `Ready()`.
const Targets& Get();

// --- upstream's two functions -------------------------------------------

// `frameObjectType()`: read the cell, and if it is zero assign it the next
// registration id and read that.  A targets with no cells answers zero, which
// no real type id is; `IsAOn` then answers false and the caller raises.
//
// These five are inline for `frame_api.h`'s reason: the semantics are about
// the cells and the object, not about finding them, so a host can hold the
// three lines and the virtual call to them without a Waystone image.  The
// module's only out-of-line surface is `Resolve`/`Ready`/`Get`.
inline int32_t ObjectTypeOn(const Targets& targets) {
    if (targets.objectType == nullptr || targets.objectTypes == nullptr) {
        return 0;
    }
    if (*targets.objectType == 0) {
        *targets.objectType = ++*targets.objectTypes;
    }
    return *targets.objectType;
}

inline int32_t ObjectType() { return ObjectTypeOn(Get()); }

// `object->IsA(type)`: read the object's virtual table pointer, take slot
// `targets.slot`, require the entry to lie in the executable section the check
// measured, and call it with `this = object` and `type` in its second
// argument.  A null object, a null table, an entry outside the section or an
// unresolved targets answers false -- the caller's raise, not a call through
// an address nothing proved.
inline bool IsAOn(const Targets& targets, const void* object, int32_t type) {
    if (object == nullptr || targets.codeBegin == nullptr ||
        targets.codeEnd == nullptr || targets.codeEnd <= targets.codeBegin) {
        return false;
    }
    uint8_t** const vtable =
        *reinterpret_cast<uint8_t***>(const_cast<void*>(object));
    if (vtable == nullptr) {
        return false;
    }
    uint8_t* const fn = vtable[targets.slot];
    if (fn == nullptr || fn < targets.codeBegin || fn >= targets.codeEnd) {
        return false;
    }
    return reinterpret_cast<bool (*)(const void*, int32_t)>(fn)(object, type);
}

// `object->IsA(frameObjectType())`, in upstream's order: the type id is
// read (and lazily assigned) first, then tested.
inline bool IsAOn(const Targets& targets, const void* object) {
    return IsAOn(targets, object, ObjectTypeOn(targets));
}

// The same against `Get()`.
inline bool IsA(const void* object) { return IsAOn(Get(), object); }

// --- the check, without an image --------------------------------------------
//
// The same split as `distance_api.h`: every claim here is about bytes, and a
// host that needed a Waystone.exe would be a host nobody runs.  `Image`,
// `Region` are spelled again rather than included so this header stays
// readable on its own.
struct Region {
    const uint8_t* begin = nullptr;
    const uint8_t* end = nullptr;
    bool writable = false;  // from the section header; a filter for the cells

    size_t size() const { return static_cast<size_t>(end - begin); }
};

struct Image {
    const uint8_t* base = nullptr;  // the address rva 0 maps to
    Region text;                    // executable
    const Region* data = nullptr;   // every non-executable section, in order
    size_t dataCount = 0;
};

// Derive the three bindings from `image`, or answer false and say why.
//
// The six agreements, in order, each refusing with its own sentence:
//
//   1. one type descriptor and two complete object locators.  The descriptor
//      is found by name, and its two locators are the offsets 0 and 0x38 the
//      x64 class layout states.  A release with a third locator, or a class
//      that stopped being the primary base, is refused rather than guessed.
//   2. one vtable header.  The qword holding the primary locator's address
//      occurs once in data; the vtable is the eight bytes after it.
//   3. one IsA-shaped slot, at slot 4.  Every entry of the vtable that points
//      into `.text` is decoded; exactly one may have the three-compare body.
//   4. three distinct writable cells, compared in the decompilation's
//      frame/region/object order, every compare jumping to the true arm.
//   5. at least one lazy getter in `.text` names the first cell, and every
//      lazy getter that names it uses one counter cell, distinct from the
//      three ids and writable.  This is what identifies the first cell as the
//      frame's rather than the region's: the frame type is the id the client
//      re-reads in its inlined checks, and those are the bodies that agree on
//      one shared counter.
//   6. the lazy getter's branch lands after both stores, which is the shape
//      upstream's three lines compile to: the early exit skips the
//      counter increment as well as the assignment.
//
// Every refusal names the step that disagreed.
bool CheckIn(const Image& image, Targets& out, std::string& error);

}  // namespace frametypeapi

#endif  // WAYSTONE_CLIENT_FRAME_TYPE_API_H_
