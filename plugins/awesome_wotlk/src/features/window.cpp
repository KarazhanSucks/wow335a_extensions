// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// Class W: FlashWindow, IsWindowFocused, FocusWindow, CopyToClipboard.
//
// Four Lua functions from awesome_wotlk's Misc.cpp:468-492, whose entire body
// is Win32 plus one client global -- the game window handle.  the design notes
// calls them "the cheapest real features in the plugin", and the reason is
// visible below: three of the four are two lines long, and the fourth is the
// clipboard routine from tools/Utils.h, which is already pure Win32.
//
// The one thing that does not translate is the global itself:
//
//     inline HWND getGameWindow() { return *reinterpret_cast<HWND*>(0x00D41620); }
//
// On x64 that address means nothing, and there are two honest ways to replace
// it -- find the client's own handle by signature, or ask the OS the same
// question.  This uses the OS, for the reason in GameWindow() below.
//
// Translated, not reimplemented: the bodies are the originals with the window
// lookup and the Lua calls replaced by the 64-bit equivalents.  Where a
// deviation was unavoidable it is called out in a comment at the site.

#include "features/features.h"

#include "log.h"
#include "lua_bridge/bridge.h"
#include "lua_bridge/lua_api.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <cstring>

namespace features {
namespace {

// --- the Lua calls, in the client's types ----------------------------------
//
// Thin, checked wrappers so that a feature never dereferences an unresolved
// entry point.  InstallWindow() declines to register the functions that need a
// missing one, so in practice these are all live when they run -- but "in
// practice" is not a guarantee worth betting a client crash on.

void PushNumber(lua_State* L, double v) {
    const luaapi::Api& api = luaapi::Get();
    if (api.pushNumber != nullptr) {
        api.pushNumber(L, v);
    }
}

const char* CheckString(lua_State* L, int idx) {
    const luaapi::Api& api = luaapi::Get();
    return api.checkLstring != nullptr ? api.checkLstring(L, idx, nullptr)
                                       : nullptr;
}

// --- the game window -------------------------------------------------------

HWND g_window = nullptr;

// How good a candidate a window is.  Higher wins.
//
// The client owns more than one top-level window -- the game window plus
// hidden helper windows -- so "belongs to this process" is not by itself an
// answer.  The game window is visible and titled, which is what this ranks on.
//
// A tie goes to whichever EnumWindows reached first, which is Z-order, which
// is the frontmost.  That is the same rule the window manager would use.
int RankOf(HWND hwnd) {
    if (!IsWindowVisible(hwnd)) {
        return 0;
    }
    return GetWindowTextLengthA(hwnd) > 0 ? 2 : 1;
}

BOOL CALLBACK RankWindow(HWND hwnd, LPARAM param) {
    DWORD owner = 0;
    GetWindowThreadProcessId(hwnd, &owner);
    if (owner != GetCurrentProcessId()) {
        return TRUE;  // someone else's window entirely
    }

    int* best = reinterpret_cast<int*>(param);
    const int rank = RankOf(hwnd);
    if (rank > *best) {
        *best = rank;
        g_window = hwnd;
    }
    return TRUE;
}

// The client's game window.
//
// The 32-bit original dereferences a client global.  Nothing about that global
// is portable -- its address is a 32-bit literal, and on x64 it does not exist
// at all -- so the replacement has to answer the same question a different
// way.  EnumWindows does, exactly: the game window is a top-level window owned
// by this process, and this is already running inside it.
//
// The trade, stated plainly because it is a real one: signature-scanning for
// the client's own handle would return *the* value the client uses, whereas
// this returns *a* value that satisfies the same description.  The ranking
// above is what makes those the same window in practice, and if they ever
// diverge the failure is a flashing taskbar button or a failed focus call --
// both cosmetic, neither a crash -- which is why the cheaper and far more
// robust option was taken.  The class name is logged so that a wrong pick is
// diagnosable rather than mysterious.
//
// The handle is cached and re-derived only when it stops being a window: the
// client can destroy and recreate it (a fullscreen toggle, a resolution
// change), and every Lua call enumerating the desktop would be silly.
HWND GameWindow() {
    if (g_window != nullptr && IsWindow(g_window)) {
        return g_window;
    }

    g_window = nullptr;
    int best = -1;
    EnumWindows(&RankWindow, reinterpret_cast<LPARAM>(&best));

    if (g_window != nullptr) {
        char klass[128] = {0};
        char title[128] = {0};
        GetClassNameA(g_window, klass, sizeof(klass));
        GetWindowTextA(g_window, title, sizeof(title));
        wslog::Info("the game window is %p (class \"%s\", title \"%s\")",
                    static_cast<void*>(g_window), klass, title);
    }
    return g_window;
}

// --- the clipboard ---------------------------------------------------------

// utils::copyToClipboardU8, from awesome_wotlk's tools/Utils.h:115.
//
// Pure Win32 throughout -- OpenClipboard / GlobalAlloc / MultiByteToWideChar /
// SetClipboardData -- and nothing about it is 32-bit, so this is a
// transcription.  Two deviations, both deliberate:
//
//   * the original ends with `cb_buf[w_chars_len] = L'\0';` after asking
//     MultiByteToWideChar to convert `strlen + 1` characters.  That count
//     already includes the terminator, so the store lands one wchar_t past a
//     buffer allocated for exactly `w_chars_len` and is a one-element heap
//     overflow.  It is dropped here; the conversion already terminates the
//     string, which is what the line was there to ensure.
//   * the original leaks `mem` when SetClipboardData fails.  It is freed here.
bool CopyToClipboardUtf8(const char* text) {
    if (text == nullptr || text[0] == '\0') {
        // Empty and null both mean "clear the clipboard", which is what the
        // original does before it ever allocates.
        if (!OpenClipboard(nullptr)) {
            return false;
        }
        const bool cleared = EmptyClipboard() != FALSE;
        CloseClipboard();
        return cleared;
    }

    // `strlen + 1` so the terminator is converted too.
    const int utf8_chars = static_cast<int>(std::strlen(text)) + 1;
    const int wide_chars = MultiByteToWideChar(CP_UTF8, 0, text, utf8_chars,
                                               nullptr, 0);
    if (wide_chars <= 0) {
        return false;
    }

    HGLOBAL mem = GlobalAlloc(GMEM_MOVEABLE, sizeof(wchar_t) * wide_chars);
    if (mem == nullptr) {
        return false;
    }

    wchar_t* buffer = static_cast<wchar_t*>(GlobalLock(mem));
    if (buffer == nullptr) {
        GlobalFree(mem);
        return false;
    }
    MultiByteToWideChar(CP_UTF8, 0, text, utf8_chars, buffer, wide_chars);
    GlobalUnlock(mem);

    if (!OpenClipboard(nullptr)) {
        GlobalFree(mem);
        return false;
    }
    if (!EmptyClipboard()) {
        CloseClipboard();
        GlobalFree(mem);
        return false;
    }

    // Past this point the clipboard owns `mem` if the call succeeded, and only
    // if it succeeded -- freeing it either way is how the handle ends up
    // dangling inside the clipboard.
    if (SetClipboardData(CF_UNICODETEXT, mem) == nullptr) {
        CloseClipboard();
        GlobalFree(mem);
        return false;
    }
    CloseClipboard();
    return true;
}

// --- the four functions ----------------------------------------------------
//
// Misc.cpp:468-492, one for one.  The signatures are the originals': three
// return nothing, and IsWindowFocused returns one number.

int Lua_FlashWindow(lua_State*) {
    if (HWND hwnd = GameWindow()) { FlashWindow(hwnd, FALSE); }
    return 0;
}

int Lua_IsWindowFocused(lua_State* L) {
    HWND hwnd = GameWindow();
    if (hwnd == nullptr || GetForegroundWindow() != hwnd) { return 0; }
    PushNumber(L, 1.0);
    return 1;
}

int Lua_FocusWindow(lua_State*) {
    if (HWND hwnd = GameWindow()) { SetForegroundWindow(hwnd); }
    return 0;
}

int Lua_CopyToClipboard(lua_State* L) {
    const char* text = CheckString(L, 1);
    // An empty string is not a request to clear the clipboard; it is not a
    // request at all.  The original skips the call outright here (Misc.cpp:487,
    // `if (!text.empty())`), which means the EmptyClipboard branch inside
    // CopyToClipboardUtf8 is unreachable from Lua -- it stays because that
    // function is a translation of copyToClipboardU8, not of this call site.
    // Preserved deliberately: an addon calling CopyToClipboard("") must not
    // silently destroy what the user had copied.
    if (text != nullptr && text[0] != '\0') {
        // The original ignores the result; a clipboard that silently did not
        // take the text is worth one line in the log, and costs nothing.
        if (!CopyToClipboardUtf8(text)) {
            wslog::Warn("CopyToClipboard: the clipboard did not accept the "
                        "text (error %lu)", GetLastError());
        }
    }
    return 0;
}

}  // namespace

void InstallWindow() {
    const luaapi::Api& api = luaapi::Get();

    // Registration order follows the original's table, so that the log of a
    // real client reads the same way the 32-bit source does.
    bridge::Register("FlashWindow", &Lua_FlashWindow);

    // The other three each need one Lua call, and registering them without it
    // would be worse than not registering them at all: IsWindowFocused would
    // return 1 having pushed nothing, and Lua reports that as a crashed
    // function rather than a missing one.  Declining, and saying why, is the
    // same choice the bridge makes when it cannot derive lua_pushstring.
    if (api.pushNumber != nullptr) {
        bridge::Register("IsWindowFocused", &Lua_IsWindowFocused);
    } else {
        wslog::Warn("IsWindowFocused not registered: lua_pushnumber unresolved");
    }

    bridge::Register("FocusWindow", &Lua_FocusWindow);

    if (api.checkLstring != nullptr) {
        bridge::Register("CopyToClipboard", &Lua_CopyToClipboard);
    } else {
        wslog::Warn("CopyToClipboard not registered: luaL_checklstring "
                    "unresolved");
    }
}

}  // namespace features
