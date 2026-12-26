// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// The three callback lists and the tick.  See framescript.h for the argument --
// this file is the mechanism it argues for.

#include "extensions/framescript.h"

#include "client/client_api.h"
#include "hook64/hook.h"
#include "log.h"

#define WIN32_LEAN_AND_MEAN
#include <windows.h>

namespace extensions {
namespace framescript {
namespace {

// --- the two world hooks -----------------------------------------------------

// Both are `void()` on both ends, which is what `clientapi::Api` spells for
// them and what the 32-bit upstream's two conventions both come to on x64.
using WorldFn = void (*)();

hook64::Hook g_enter_world;
hook64::Hook g_leave_world;

// The original, or nothing.  The trampoline is the only way in -- the hook's own
// jump is what routes a call to the detour -- so a null here would mean the hook
// was not installed, which `Install` does not allow.  Tested because the
// alternative to a redundant test is a call through a null pointer.
void CallOriginal(const hook64::Hook& hook) {
    const WorldFn original = hook.Original<WorldFn>();
    if (original != nullptr) {
        original();
    }
}

void DetourEnterWorld() {
    // **Before** the original, and the header says why: the client sets its
    // world flag inside `enterWorld`, so a callback fired here sees
    // `IsInWorld()` still false -- which is where upstream's own
    // `kOnEnter` callbacks run.
    OnEnter().fire();
    CallOriginal(g_enter_world);
}

void DetourLeaveWorld() {
    // And the mirror: `leaveWorld` clears the flag in its own body, so this
    // fires while the plugin still reads "in world".
    OnLeave().fire();
    CallOriginal(g_leave_world);
}

// --- the tick ----------------------------------------------------------------

// `WM_APP` and up, which is the range reserved for exactly this.  The class name
// carries the plugin's own prefix for the reason voice.cpp's does: a window
// class is process-wide, and a generic name would collide with an addon that
// made the same choice.  The two names differ, so the two windows cannot be
// confused for one another in a message trace.
constexpr const wchar_t* kWindowClass = L"AwesomeWotlk_FrameTick";

HWND g_window = nullptr;

void OnTick() {
    // Fires on a copy of the list (registries.h), so a callback that adds
    // another one is safe, and a tick with nothing registered is a comparison
    // rather than a call.
    OnUpdate().fire();
}

LRESULT CALLBACK TickWndProc(HWND hwnd, UINT message, WPARAM wparam,
                             LPARAM lparam) {
    if (message == WM_TIMER && wparam == kUpdateTimerId) {
        OnTick();
        return 0;
    }
    return DefWindowProcW(hwnd, message, wparam, lparam);
}

}  // namespace

CallbackList& OnUpdate() {
    static CallbackList list;
    return list;
}

CallbackList& OnEnter() {
    static CallbackList list;
    return list;
}

CallbackList& OnLeave() {
    static CallbackList list;
    return list;
}

bool Install(std::string& error) {
    const clientapi::Api& client = clientapi::Get();
    if (client.enterWorld == nullptr || client.leaveWorld == nullptr) {
        // Not `client.ready()`: that predicate is deliberately about the object
        // layer and stays that way (client_api.h says why).  The transition
        // functions are what this file needs and all this file asks about.
        wslog::Warn("the world-transition callbacks are not available: the "
                    "client layer did not bind enterWorld and leaveWorld, so "
                    "nothing will be told when the world is entered or left");
        error = "the client layer did not bind enterWorld and leaveWorld";
        return false;
    }

    // `Install`, not `InstallQuiesced`: this runs from ModuleInitialize, on the
    // loader thread the x64 loader creates from `DllMain`, while the client is already
    // booting.  The safe ordering is the bridge's: the Register detour is in
    // place first, and the main thread cannot reach either transition until it
    // is past a registration burst the detour gates.  Same case as the
    // `fillEvents` hook in install.cpp, and the same reason a plain install is
    // the right one.
    if (!g_enter_world.Install(reinterpret_cast<uint8_t*>(client.enterWorld),
                               reinterpret_cast<void*>(&DetourEnterWorld),
                               error)) {
        wslog::Error("could not hook enterWorld at %p: %s",
                     reinterpret_cast<void*>(client.enterWorld), error.c_str());
        return false;
    }
    wslog::Info("enterWorld hooked at %p, %zu bytes displaced",
                reinterpret_cast<void*>(client.enterWorld),
                g_enter_world.stolen());

    // The second one is not allowed to fail the first.  If `leaveWorld` cannot
    // be hooked the enter callbacks are still correct -- a stale `kOnLeave` is a
    // narrower loss than losing both -- and the hook that did install stays.
    std::string leave_error;
    if (!g_leave_world.Install(reinterpret_cast<uint8_t*>(client.leaveWorld),
                               reinterpret_cast<void*>(&DetourLeaveWorld),
                               leave_error)) {
        wslog::Error("could not hook leaveWorld at %p: %s",
                     reinterpret_cast<void*>(client.leaveWorld),
                     leave_error.c_str());
        error = "leaveWorld could not be hooked: " + leave_error;
        return false;
    }
    wslog::Info("leaveWorld hooked at %p, %zu bytes displaced",
                reinterpret_cast<void*>(client.leaveWorld),
                g_leave_world.stolen());
    return true;
}

bool Start() {
    if (g_window != nullptr) {
        return true;
    }

    WNDCLASSEXW klass = {};
    klass.cbSize = sizeof(klass);
    klass.lpfnWndProc = &TickWndProc;
    klass.hInstance = GetModuleHandleW(nullptr);
    klass.lpszClassName = kWindowClass;
    // Registered once; a second registration of the same name fails with
    // ERROR_CLASS_ALREADY_EXISTS, which is success for this purpose.
    if (RegisterClassExW(&klass) == 0 &&
        GetLastError() != ERROR_CLASS_ALREADY_EXISTS) {
        wslog::Warn("the frame tick could not start: the window class could not "
                    "be registered (error %lu)", GetLastError());
        return false;
    }

    // `HWND_MESSAGE`, so this window is never shown, never activated and never
    // in the foreground -- which is also what keeps it out of the client's
    // accelerator pass.  voice.cpp's deviation 2 is where that was checked.
    g_window = CreateWindowExW(0, kWindowClass, L"", 0, 0, 0, 0, 0,
                               HWND_MESSAGE, nullptr, klass.hInstance, nullptr);
    if (g_window == nullptr) {
        wslog::Warn("the frame tick could not start: the window could not be "
                    "created (error %lu)", GetLastError());
        return false;
    }

    // A window timer, not a thread timer: `SetTimer(NULL, ...)` posts a
    // `WM_TIMER` whose `hwnd` is null, and `DispatchMessageW` on that is not
    // something to rely on -- the client's pump would retrieve it and have
    // nowhere to send it.  With a window, the message is addressed to this
    // WndProc and arrives there.
    if (SetTimer(g_window, kUpdateTimerId, kUpdateIntervalMs, nullptr) == 0) {
        wslog::Warn("the frame tick could not start: SetTimer failed "
                    "(error %lu)", GetLastError());
        DestroyWindow(g_window);
        g_window = nullptr;
        return false;
    }

    wslog::Info("the frame tick is running on window %p every %u ms",
                static_cast<void*>(g_window), kUpdateIntervalMs);
    return true;
}

void Stop() {
    if (g_window == nullptr) {
        return;
    }
    KillTimer(g_window, kUpdateTimerId);
    DestroyWindow(g_window);
    g_window = nullptr;
}

}  // namespace framescript
}  // namespace extensions
