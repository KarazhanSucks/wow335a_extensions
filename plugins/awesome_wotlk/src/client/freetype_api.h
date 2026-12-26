// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// The eleven FreeType entry points the client's font system calls, and the
// function that creates the library they operate on.
//
// The plugin brings its own FreeType -- 2.14.3, vendored and static -- while the
// client ships its own copy in its executable.  Redirecting one to the other
// is not an import-table swap: neither build exports anything, and the client
// reaches its copy through direct calls.  What upstream does, and what
// this resolves, is the engine's own `GxuFontInitialize`: the one function
// whose body passes `&g_FTLibrary` and `&s_GxuMemoryRecord` to
// `FT_New_Library`.  A detour on it installs detours on the eleven entry
// points before the original body runs, so the library that body creates is
// the plugin's.
//
// Why the table and not the call sites: the eleven bodies are FreeType's, byte
// for byte, on every release in `waystone releases/`.  The engine's call sites
// are rebuilt per release, as §69's caller search showed.  Two eras of the
// bundled FreeType exist -- the two newest images are one build, the other
// seven are another -- so six of the eleven have two spellings and five have
// one.  `the analysis scripts` derives both spellings from the two releases
// whose `.map` files exist and holds every spelling to one match per image.
//
// The entry points are found by `pattern::Unique`, never by an absolute
// address.  `Resolve` additionally refuses a caller whose `lea` targets are
// not writable data, whose `.pdata` extent does not contain the call, or whose
// shape has more than one candidate -- a wrong `g_FTLibrary` is a wrong library
// written into a cell the engine will later pass to FreeType, and the crash
// would surface in the font renderer rather than here.

#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace freetypeapi {

// The engine's calls, in the order `GxuFontInitialize`'s detour installs the
// hooks.  The order is upstream's; the engine makes no call before
// `FT_New_Library`, so no ordering is load-bearing beyond that.
enum class Entry {
    NewLibrary,
    AddDefaultModules,
    DoneLibrary,
    NewMemoryFace,
    SelectCharmap,
    GetCharIndex,
    GetKerning,
    LoadGlyph,
    RenderGlyph,
    SetPixelSizes,
    DoneFace,
    Count,
};

constexpr size_t kEntryCount = static_cast<size_t>(Entry::Count);

// The engine's spelling, for log lines and for the module that installs the
// hooks; `Name` returns a stable literal, never null.
const char* Name(Entry entry);

struct Targets {
    // The eleven function entry points, in `Entry` order.
    uint8_t* entry[kEntryCount] = {};

    // `GxuFontInitialize` -- the `.pdata` extent's begin, the function the
    // detour is installed on.
    uint8_t* font_initialize = nullptr;

    // `&g_FTLibrary`.  The cell is writable data and starts null; the
    // detour's `FT_New_Library` writes the plugin's library through it.
    uint8_t** library_cell = nullptr;

    // `&s_GxuMemoryRecord`, the client's `FT_Memory`.  It is read as evidence
    // that the caller is the engine's -- the plugin never uses it, because
    // `FT_Init_FreeType` allocates with its own memory manager.
    const uint8_t* memory_record = nullptr;
};

// Resolve every target in the host image.  On failure returns false and sets
// `error` to the rule that refused, naming the re-derivation tool.
bool Resolve(std::string& error);

const Targets& Get();
bool Ready();

// --- the rules, exposed so the host can break them one at a time ------------
//
// `SelectSingle` is the era-pair rule `bindings_api.cpp` states: exactly one
// match in total across the two spellings, not one in either.  A release on
// which both match has two signatures that are no longer signatures, and
// falling back from one to the other would hide it.  `second` may be empty,
// which is how the five shared spellings arrive.
bool SelectSingle(const std::vector<size_t>& first,
                  const std::vector<size_t>& second, size_t& out);

// Parse the engine's call shape at `call`:
//
//     48 8D 15 disp32     lea rdx, [rip + g_FTLibrary]
//     48 8D 0D disp32     lea rcx, [rip + s_GxuMemoryRecord]
//     E8 rel32            call FT_New_Library
//
// `call` points at the `E8`.  On success the two lea targets are written to
// `library_cell` and `memory_record`.  The instruction lengths are fixed by
// the opcodes; a byte that is not exactly this shape is a refusal, not a
// search, because the caller has already decided this is the site.
bool ParseInitializerCall(const uint8_t* call, const uint8_t** library_cell,
                          const uint8_t** memory_record);

}  // namespace freetypeapi
