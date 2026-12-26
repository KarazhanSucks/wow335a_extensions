// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// The `fillEvents` hook.  See install.h for why this one is a hook and the
// CVars are not.

#include "extensions/install.h"

#include "client/cvar_api.h"
#include "client/framescript_api.h"
#include "extensions/framescript.h"
#include "extensions/registries.h"
#include "hook64/hook.h"
#include "log.h"

namespace extensions {
namespace {

hook64::Hook g_fill_events;

// The trampoline's `fillEvents`, and the shape the client's own code reads:
// `8B FA` says the count is 32 bits wide.  Spelled once, here, so that the
// detour and the call into the original cannot disagree about it.
using FillEventsFn = void (*)(const char** names, int count);

void DetourFillEvents(const char** names, int count) {
    const FillEventsFn original = g_fill_events.Original<FillEventsFn>();
    if (original == nullptr) {
        // Unreachable through the hook, which is the only way in.  Checked
        // because the alternative to a redundant test is a null call.
        return;
    }

    // The registration burst is over; say so before touching anything the
    // client gave us.  This is the plugin's copy of upstream's
    // `openFrameXML_site` binding -- the tail of `LoadScriptFunctions` in the
    // client's own sequence -- and it is *first* here so that neither the
    // extension below nor the client's own resize can come between the client
    // finishing its registrations and the plugin noticing.  install.h carries the
    // argument; bridge.cpp's `ClaimSurface` is the one subscriber today.
    OnScriptFunctionsRegistered().fire();

    // Not const: the client's parameter is `const char**`, and a const vector's
    // `data()` is `const char* const*`, which the client cannot take.
    std::vector<const char*> events = console::Events().extend(names, count);

    // The client's own resize, its own allocation, its own table -- handed a
    // list that happens to be longer.  `data()` on an empty vector is allowed
    // to be null, and the client's first act is a resize followed by a test of
    // the count, so a port with no names and a client with none either ends in
    // the same no-op the client would have done by itself.
    original(events.data(), static_cast<int>(events.size()));
}

}  // namespace

CallbackList& OnScriptFunctionsRegistered() {
    // The shape `framescript.h` gives the other three lists, and for the same
    // reason: a function-local static is constructed on first use, after
    // everything that could have registered into it.
    static CallbackList list;
    return list;
}

bool Install(std::string& error) {
    // The two systems are resolved separately and neither failure stops the
    // other.  A release that moved a CVar function has not moved the event
    // system, and the plugin would rather have five working events than a
    // refusal to install anything.
    std::string cvar_problem;
    if (!cvarapi::Resolve(cvar_problem)) {
        wslog::Error("the CVar API could not be resolved: %s; the CVars class S "
                     "declares cannot be registered, and every Lua function "
                     "that reads one will answer its fallback",
                     cvar_problem.c_str());
    }

    std::string event_problem;
    if (!framescriptapi::Resolve(event_problem)) {
        wslog::Error("the event system could not be resolved: %s",
                     event_problem.c_str());
        error = "the event system could not be resolved: " + event_problem;
        return false;
    }

    // `Install`, not `InstallQuiesced`: this runs from ModuleInitialize, on the
    // thread the x64 loader's loader creates from `DllMain` -- not from `DllMain`
    // itself, and the client's startup is concurrent with it.  What makes the
    // plain install safe is the plugin's own ordering: the Register detour went
    // in first (bridge.cpp), so the main thread that reaches `fillEvents` at
    // the end of a registration burst is either still ahead of this hook -- and
    // held in the stub until every module has resolved -- or already past it.
    // Nothing is standing in the prologue being written.
    const framescriptapi::Api& api = framescriptapi::Get();
    if (!g_fill_events.Install(reinterpret_cast<uint8_t*>(api.fill_events),
                               reinterpret_cast<void*>(&DetourFillEvents),
                               error)) {
        wslog::Error("could not hook fillEvents at %p: %s",
                     reinterpret_cast<void*>(api.fill_events), error.c_str());
        return false;
    }

    wslog::Info("fillEvents hooked at %p, %zu bytes displaced",
                reinterpret_cast<void*>(api.fill_events),
                g_fill_events.stolen());

    // The world transitions, which are the other two of upstream's ten
    // hooks that this plugin can have.  Installed here for the same reason and
    // under the same thread contract as the one above -- the main thread is
    // still in its startup, and neither transition is reachable from it until
    // it is past the registration burst the bridge's detour gates.
    //
    // The failure is reported and survived, unlike `fillEvents`: the enter and
    // leave callbacks are not what this layer is *for*, and a release that moved
    // `enterWorld` has not moved the event table.  framescript.h carries the
    // argument, including why firing before the original is upstream's
    // behaviour rather than an accident of where the jump landed.
    std::string transition_problem;
    if (!framescript::Install(transition_problem)) {
        wslog::Error("the world-transition callbacks are not installed: %s",
                     transition_problem.c_str());
    }

    return true;
}

bool RegisterCVars() {
    console::CVarRegistry& cvars = console::Cvars();
    if (cvars.size() == 0) {
        // Nothing declares CVars yet.  Not a warning: this is the state the
        // port is in between the registry arriving and class S using it, and a
        // log line that fires on every launch of a working client is worse than
        // no log line.
        return true;
    }
    if (!cvarapi::Get().ready()) {
        wslog::Warn("the CVar API did not resolve; %zu declared CVar(s) are "
                    "running on their declared defaults and cannot be changed "
                    "from Lua",
                    cvars.size());
        return false;
    }
    return cvars.registerAll();
}

}  // namespace extensions
