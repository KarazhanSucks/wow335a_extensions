// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// `getCreatureRank`: the client's `CGUnit_C` classification, which is the
// upstream's input to the stack's tie-break and to the boss clamp modes.
//
// Upstream binds one member (`CGUnit_C.h:193`):
//
//     AW_HOOK(getCreatureRank, 0x00718A00, the 32-bit hook layer::Conv::eThiscall,
//                  CreatureRank, CGUnit_C*);
//
// and wowdecomp names that address `CGUnit_C::GetCreatureClassification`
// (`Unit_C.cpp:6260-6268`), whose body is two tests and a load:
//
//     uint32_t CGUnit_C::GetCreatureClassification() const {
//         if (!this->m_creatureCacheEntry || this->m_unit->m_unitFieldPetnumber)
//             return 0;
//         return this->m_creatureCacheEntry->m_rank;
//     }
//
// The two names are the same function, and the plugin uses the client's return
// type rather than inventing one: `uint32_t`, which upstream casts to its
// `CreatureRank`.  The enum below is upstream's, verbatim, because
// `getRankWeight` is a switch over these six values and nothing else in the
// port gives them meaning.
//
// **Why this function needs a signature at all.**  It is a leaf: no stack
// frame, no nonvolatile register, no call.  MSVC gives such a function no
// `RUNTIME_FUNCTION`, so `.pdata` -- the boundary every other client binding in
// this plugin reads -- has nothing to say about it.  What the image does state is
// the linker's `int3` padding on both sides, and the body itself is 35 bytes
// with a unique shape:
//
//     mov    rax, [rcx + cache]       ; m_creatureCacheEntry
//     test   rax, rax
//     je     <zero>
//     mov    rcx, [rcx + unit]        ; m_unit, the descriptor block
//     cmp    dword [rcx + pet], 0     ; m_unitFieldPetnumber
//     jne    <zero>
//     mov    eax, [rax + rank]        ; m_creatureCacheEntry->m_rank
//     ret
//   <zero>:
//     xor    eax, eax
//     ret
//
// Every displacement is a wildcard in the pattern and is read back and
// compared with the constants below.  The two branches are wildcards too, and
// `CheckIn` follows them: both must land on the `xor eax, eax` arm, because
// "either guard failing returns zero" is the source's expression.
//
// The four numbers, measured on every release this plugin tracks and calibrated
// against wowdecomp's 32-bit layout:
//
//     role                        32-bit (wowdecomp)   x64 (this plugin)
//     -------------------------   ------------------   ---------------
//     m_creatureCacheEntry        +0x0964              +0x1120
//     m_unit (descriptor block)   +0x00D0              +0x0160
//     m_unitFieldPetnumber        +0x0114              +0x0114
//     m_rank inside the cache     +0x0018              +0x0024
//
// The descriptor block's displacement is the same number `client_api.h` ships
// as `kUnitDescriptorsOffset`; the plugin compares this pattern's wildcard with
// that constant rather than with a second copy, so a client that moved the
// descriptor block fails both bindings the same way.  The pet number is the
// one offset that does not move between the two architectures -- a fixed-size
// field behind eight-byte GUIDs.
//
// the design notes is the derivation record.  `the analysis scripts`
// re-derives every number here from the source that ships, refuses on the
// first disagreement, and repeats the 32-bit half against `WoW Original.exe`.
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

namespace rankapi {

// Upstream's `CreatureRank`, verbatim from ObjectManagerEnums.h.  The
// values are the client's `m_rank` values, and `getRankWeight`'s order is not
// the numeric order -- which is why upstream's switch spells every case
// and why this plugin does too.
enum CreatureRank : uint32_t {
    eRankNormal    = 0,
    eRankElite     = 1,
    eRankRareelite = 2,
    eRankWorldboss = 3,
    eRankRare      = 4,
    eRankTrivial   = 5,
};

// The client's field offsets.  The bound function carries them in its own
// bytes; they are shipped here because `CheckIn` reads each wildcard back and
// compares it with these, and because a reader of the pattern deserves the
// numbers next to the comment that names them.  The descriptor-block offset is
// not repeated -- it is `clientapi::kUnitDescriptorsOffset`.
inline constexpr size_t kCreatureCacheOffset = 0x1120;
inline constexpr size_t kCreatureRankOffset  = 0x24;
inline constexpr size_t kUnitPetNumberOffset = 0x114;

// What `Resolve` found: the one function, as a pointer into the host's
// `.text`.
struct Targets {
    uint8_t* getCreatureRank = nullptr;
};

// Scan the host's `.text`, run every check, and fill `g_targets`.
//
// Answers false and fills `error` with the reason, having bound nothing.  The
// check is self-contained -- unlike `reactionapi::Resolve` there are no calls to
// count against another module -- so it needs no resolved dependency and can
// run before the object layer.  Bridge order keeps it after `client_api`
// anyway, because the descriptor-block constant it compares against lives
// there and a failed object resolve should be reported as such.
bool Resolve(std::string& error);

// True when every check above passed.
bool Ready();

// What `Resolve` found.  Only meaningful once `Ready()`.
const Targets& Get();

// `CGUnit_C::getCreatureRank(unit)`, as upstream spells it.
//
// The safe default is `eRankNormal`, which is both the client's answer when
// there is no CreatureStats record and the value upstream's
// `Entry::classification` starts from.  A failed resolve therefore makes every
// plate rank normal, and the stack's tie-break treats them all equally rather
// than preferring one; that is the direction an unresolved binding should fail
// in.
CreatureRank GetCreatureRank(void* unit);

// --- the check, without an image --------------------------------------------
//
// `Resolve` is a call to `pattern::CodeSection` and then this.  Split out for
// the reason the other client modules split theirs: every claim here is a
// claim about bytes, and a host test can supply a buffer the test wrote.
//
// There is no `Body`/`BodyLookup` parameter, and that absence is the point:
// this function is a leaf and the image has no `.pdata` extent for it.  The
// pattern covers the whole body, and `CheckIn` uses the two `int3` bytes the
// linker puts around it as the boundary instead.
bool CheckIn(uint8_t* text, size_t size, Targets& out, std::string& error);

}  // namespace rankapi
