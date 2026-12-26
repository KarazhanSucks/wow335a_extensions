// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
#include "msdf/freetype_hooks.h"

#include "client/freetype_api.h"
#include "client/image.h"
#include "hook64/hook.h"
#include "log.h"
#include "msdf/font.h"
#include "msdf/mono_glyph.h"
#include "msdf/msdf.h"

#include <ft2build.h>
#include FT_FREETYPE_H

#include <cstddef>
#include <cstdint>
#include <string>

namespace freetypehooks {
namespace {

namespace ft = freetypeapi;

// The one detour this module owns on the client's own code.  The eleven
// below are installed from inside it.
hook64::Hook g_font_initialize;

// One per `freetypeapi::Entry`, same order.  An entry that was never installed
// is a `Hook` with no target, and `Remove` on one is safe.
hook64::Hook g_entry_hooks[ft::kEntryCount];

bool g_table_installed = false;

// The library this module created.  The client's cell holds the same pointer;
// this is the copy `FT_Done_Library` destroys even if the engine's cell has
// been cleared first.
FT_Library g_port_library = nullptr;

bool g_installed = false;

std::string Hex(uintptr_t v) {
    static const char kDigits[] = "0123456789abcdef";
    std::string out;
    do {
        out.insert(out.begin(), kDigits[v & 0xF]);
        v >>= 4;
    } while (v != 0);
    return "0x" + out;
}

// --- the entry-point bodies, translated from MSDF.cpp ----------------------

// `freetype::init_hook`: the engine's FT_New_Library becomes FT_Init_FreeType
// on the plugin's copy.  The client's `FT_Memory` argument is deliberately not
// used: upstream lets FreeType allocate with its own manager too, and
// that is why the engine's cleanup path (which would call the ancient
// library's allocator) is never reached.
FT_Error DetourNewLibrary(FT_Memory /*memory*/, FT_Library* alibrary) {
    const FT_Error error = FT_Init_FreeType(alibrary);
    if (error != 0) {
        return error;
    }

    msdf::msdf_freetype = msdfgen::initializeFreetype();
    if (msdf::msdf_freetype == nullptr) {
        if (*alibrary != nullptr) {
            FT_Done_FreeType(*alibrary);
            *alibrary = nullptr;
        }
        return -1;
    }

    g_port_library = *alibrary;

    FT_Int major = 0, minor = 0, patch = 0;
    FT_Library_Version(g_port_library, &major, &minor, &patch);
    wslog::Info("MSDF FreeType: library created (FreeType %d.%d.%d); the "
                "client's font system now runs on the plugin's copy",
                major, minor, patch);
    return 0;
}

// The plugin's `FT_Init_FreeType` already called `FT_Add_Default_Modules`.  The
// engine calls it explicitly because it creates its library with
// `FT_New_Library` rather than the convenience function; letting the client's
// ancient copy run here would add its modules to the plugin's library.
void DetourAddDefaultModules(FT_Library /*library*/) {}

FT_Error DetourDoneLibrary(FT_Library /*library*/) {
    msdf::MSDFFont::Shutdown();
    if (msdf::msdf_freetype != nullptr) {
        msdfgen::deinitializeFreetype(msdf::msdf_freetype);
        msdf::msdf_freetype = nullptr;
    }
    if (g_port_library != nullptr) {
        FT_Done_FreeType(g_port_library);
        g_port_library = nullptr;
    }
    wslog::Info("MSDF FreeType: library destroyed");
    return 0;
}

// `freetype::newMemoryFace_hook`.  Registration happens here, before the
// engine can ask the face for a glyph.  The fallback is upstream's: a
// library that was not created by the hook above still gets one, so a face is
// never handed to the client's FreeType by accident.
FT_Error DetourNewMemoryFace(FT_Library library, const FT_Byte* file_base,
                             FT_Long file_size, FT_Long face_index,
                             FT_Face* aface) {
    if (g_port_library == nullptr && FT_Init_FreeType(&g_port_library) != 0) {
        return -1;
    }
    if (library == nullptr) {
        library = g_port_library;
    }

    const FT_Error result =
        FT_New_Memory_Face(library, file_base, file_size, face_index, aface);
    if (result != 0 || aface == nullptr || *aface == nullptr) {
        return result;
    }

    msdf::MSDFFont::RegisterFace(*aface, file_base, file_size);
    return result;
}

FT_Error DetourSelectCharmap(FT_Face face, FT_Encoding encoding) {
    return FT_Select_Charmap(face, encoding);
}

FT_UInt DetourGetCharIndex(FT_Face face, FT_ULong charcode) {
    return FT_Get_Char_Index(face, charcode);
}

FT_Error DetourGetKerning(FT_Face face, FT_UInt left_glyph,
                          FT_UInt right_glyph, FT_UInt kern_mode,
                          FT_Vector* akerning) {
    return FT_Get_Kerning(face, left_glyph, right_glyph, kern_mode, akerning);
}

// `freetype::loadGlyph_hook`, including its comment: without `FT_LOAD_RENDER`
// the engine's read of `glyph->bitmap` sees nothing.  The two paths are told
// apart by an exact flag compare because the engine passes exactly
// `kLoadFlagsMono` or `kLoadFlagsGray`; anything else -- there is nothing else
// in the client's font code -- gets the gray treatment, as in upstream.
FT_Error DetourLoadGlyph(FT_Face face, FT_UInt glyph_index,
                         FT_Int32 load_flags) {
    if (load_flags != msdf::kLoadFlagsMono) {
        return FT_Load_Glyph(face, glyph_index,
                             FT_LOAD_RENDER | FT_LOAD_LINEAR_DESIGN |
                                 FT_LOAD_PEDANTIC | FT_LOAD_NO_BITMAP |
                                 FT_LOAD_NO_HINTING);
    }

    FT_Error error = FT_Load_Glyph(
        face, glyph_index,
        msdf::kLoadFlagsMono | FT_LOAD_MONOCHROME | FT_LOAD_TARGET_MONO);
    if (error != 0) {
        return error;
    }

    // Embedded bitmap strikes arrive already rendered.
    FT_GlyphSlot slot = face->glyph;
    if (slot->format == FT_GLYPH_FORMAT_OUTLINE &&
        msdf::RenderMonoBitmap(slot) != 0) {
        error = FT_Render_Glyph(slot, FT_RENDER_MODE_MONO);
        if (error != 0) {
            return error;
        }
        // The box can start at floor(xMin) + 1; re-anchor the bearing to its
        // first column.
        slot->metrics.horiBearingX =
            static_cast<FT_Pos>(slot->bitmap_left) * 64 +
            (slot->metrics.horiBearingX & 63);
    }
    return error;
}

// The x64 client calls this after the load hook, unlike the 32-bit engine the
// upstream was written for.  The slot is already a bitmap by then and
// FreeType's own answer to "render a bitmap" is success without a change, so
// this forwards rather than reimplementing that no-op.
FT_Error DetourRenderGlyph(FT_GlyphSlot slot, FT_Render_Mode render_mode) {
    return FT_Render_Glyph(slot, render_mode);
}

FT_Error DetourSetPixelSizes(FT_Face face, FT_UInt width, FT_UInt height) {
    return FT_Set_Pixel_Sizes(face, width, height);
}

// `freetype::doneFace_hook`: the face's atlas and its msdfgen handle go away
// before FreeType frees the face the handle was built from.
FT_Error DetourDoneFace(FT_Face face) {
    msdf::MSDFFont::UnregisterFace(face);
    return FT_Done_Face(face);
}

// --- installation -----------------------------------------------------------

struct HookRow {
    ft::Entry entry;
    void* detour;
};

// The order is upstream's and the enum's.  `FT_New_Library` is first
// because it is the first call the original body makes; the rest do not
// depend on order, but a table that drifted from the enum would be a hook
// installed on the wrong entry point, so the static assertions below hold the
// two together.
const HookRow* HookRows(size_t& count) {
    static const HookRow rows[] = {
        {ft::Entry::NewLibrary, reinterpret_cast<void*>(&DetourNewLibrary)},
        {ft::Entry::AddDefaultModules,
         reinterpret_cast<void*>(&DetourAddDefaultModules)},
        {ft::Entry::DoneLibrary, reinterpret_cast<void*>(&DetourDoneLibrary)},
        {ft::Entry::NewMemoryFace, reinterpret_cast<void*>(&DetourNewMemoryFace)},
        {ft::Entry::SelectCharmap, reinterpret_cast<void*>(&DetourSelectCharmap)},
        {ft::Entry::GetCharIndex, reinterpret_cast<void*>(&DetourGetCharIndex)},
        {ft::Entry::GetKerning, reinterpret_cast<void*>(&DetourGetKerning)},
        {ft::Entry::LoadGlyph, reinterpret_cast<void*>(&DetourLoadGlyph)},
        {ft::Entry::RenderGlyph, reinterpret_cast<void*>(&DetourRenderGlyph)},
        {ft::Entry::SetPixelSizes, reinterpret_cast<void*>(&DetourSetPixelSizes)},
        {ft::Entry::DoneFace, reinterpret_cast<void*>(&DetourDoneFace)},
    };
    static_assert(sizeof rows / sizeof rows[0] == ft::kEntryCount,
                  "one hook per entry point: a missing row would leave that "
                  "call in the client's ancient FreeType, receiving a face "
                  "this library made");
    count = sizeof rows / sizeof rows[0];
    return rows;
}

void RemoveInstalled(size_t count) {
    size_t total = 0;
    const HookRow* rows = HookRows(total);
    for (size_t i = 0; i < count && i < total; ++i) {
        std::string ignored;
        g_entry_hooks[static_cast<size_t>(rows[i].entry)].Remove(ignored);
    }
}

// Install the eleven.  Plain `Install`, not `InstallQuiesced`: this runs at
// the top of `GxuFontInitialize`, before the engine has called FreeType at all,
// and the client's FreeType lives in the image only -- it exports nothing, so
// no other module can have a thread inside it.  `InstallQuiesced`'s suspend-
// every-thread walk would be checking a claim the code already states.
//
// A failure rolls back the entries already installed.  The client then runs
// the rest of `GxuFontInitialize` on its own library, which is a working font
// system -- just not the plugin's.
bool InstallTable(std::string& error) {
    if (g_table_installed) {
        return true;
    }

    size_t total = 0;
    const HookRow* rows = HookRows(total);

    const ft::Targets& targets = ft::Get();
    size_t installed = 0;
    for (size_t i = 0; i < total; ++i) {
        const HookRow& row = rows[i];
        hook64::Hook& hook =
            g_entry_hooks[static_cast<size_t>(row.entry)];
        std::string why;
        if (!hook.Install(targets.entry[static_cast<size_t>(row.entry)],
                          row.detour, why)) {
            error = std::string("installing the ") + ft::Name(row.entry) +
                    " detour failed: " + why;
            RemoveInstalled(installed);
            return false;
        }
        ++installed;
    }

    g_table_installed = true;
    return true;
}

// The detour `Install` attaches to GxuFontInitialize.  The table goes in
// first; then the original body runs and its FT_New_Library lands in
// DetourNewLibrary.
void DetourFontInitialize() {
    const auto original = g_font_initialize.Original<void (*)()>();

    if (!g_table_installed) {
        std::string error;
        if (!InstallTable(error)) {
            wslog::Error("MSDF FreeType: %s; the client will keep its own "
                         "FreeType", error.c_str());
            original();
            return;
        }
        wslog::Info("MSDF FreeType: %zu entry-point detours installed; the "
                    "client's next call creates the plugin's library",
                    ft::kEntryCount);
    }

    original();
}

}  // namespace

bool Install(std::string& detail) {
    if (g_installed) {
        detail = "the FreeType table is already hooked";
        return true;
    }
    if (!ft::Ready()) {
        detail = "the FreeType entry points were not resolved";
        return false;
    }

    const ft::Targets& targets = ft::Get();

    // The cell is the client's own statement that its font system has already
    // started.  A hook installed now would never be entered, and a table
    // installed without `GxuFontInitialize` running would put the plugin's
    // library behind no library at all -- so this refuses rather than
    // pretending.
    if (*targets.library_cell != nullptr) {
        detail = "the client created its FreeType library before the hook "
                 "could go in (+0x" +
                 Hex(reinterpret_cast<uintptr_t>(targets.library_cell) -
                     reinterpret_cast<uintptr_t>(image::Base())) +
                 " is not null); its own FreeType stays in place";
        return false;
    }

    const uintptr_t base = reinterpret_cast<uintptr_t>(image::Base());
    const uintptr_t initialize =
        reinterpret_cast<uintptr_t>(targets.font_initialize);

    std::string error;
    if (!g_font_initialize.InstallQuiesced(
            targets.font_initialize,
            reinterpret_cast<void*>(&DetourFontInitialize), error)) {
        detail = "the GxuFontInitialize detour could not be installed: " + error;
        return false;
    }

    // A thread that entered the function between the cell read and the entry
    // jump landing would run the original body to completion without ever
    // seeing the detour.  The cell is the observable proof: if it is non-null
    // now, that happened, and the hook is removed rather than left to fire on
    // a second, hypothetical initialization.
    if (*targets.library_cell != nullptr) {
        std::string ignored;
        g_font_initialize.Remove(ignored);
        detail = "the client initialized its font system while the detour was "
                 "being installed; the hook was removed and the client's own "
                 "FreeType stays in place";
        return false;
    }

    g_installed = true;
    detail = "GxuFontInitialize at +0x" + Hex(initialize - base) +
             " is detoured; the eleven FT entry points install when it runs";
    return true;
}

bool Installed() { return g_installed; }

}  // namespace freetypehooks
