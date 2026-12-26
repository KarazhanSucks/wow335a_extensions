// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// Every feature group this plugin installs, in one place.
//
// This file exists so that features.h's promise -- "the item-level list of what
// is in which group" -- has a single place to be true.  Until class O arrived,
// InstallAll lived at the bottom of window.cpp with a note saying it would move
// here as soon as there was a list worth the name; this is that move, and
// window.cpp is now only about the window functions.

#include "features/features.h"

namespace features {

void InstallAll() {
    // The order is the plugin's, not upstream's -- awesome_wotlk registers
    // each group from its own static initialiser and the order there is
    // whatever the linker chose.  Cheapest-first is the rule here, and it is a
    // deliberate one: class W touches no client state at all, so a log from a
    // release where the object layer failed to resolve still shows the window
    // functions going in.  A reader debugging such a release sees which half of
    // the plugin survived without having to know what class O needs.
    //
    // Nothing depends on the order otherwise: the groups share no globals and
    // neither reads anything the other writes.  Class D comes after class O
    // because it needs strictly more of the client than class O does -- five
    // tables and an object, against one object layer -- and class S is last
    // because it is the first of the two that declare into the registries rather
    // than registering with the client, and because it is the only one that can
    // fail for a reason outside the client entirely: no speech engine installed.
    //
    // Row 10 follows class S, and it is the one group whose position is a
    // requirement rather than a preference.  It declares CVars *and* acts on the
    // first dispatch of one -- the `interactionHighlight` callback installs a
    // detour -- so it has to be last: `extensions::RegisterCVars` runs after this
    // function returns, and everything a CVar callback can reach has to be in
    // place by then.  The frame tick it registers on is the thing that reads that
    // CVar, and a tick that existed while the CVar did not would be a tick that
    // never noticed a change.
    //
    // Class H's row 4 sits with class O rather than at the end, and the reason
    // is the dependency column rather than the step: it reads a client object
    // and nothing else, so a release that got as far as class O has everything
    // this needs.  What it does *not* share with class O is its gate -- it
    // raises its own message, so it wants `luaL_error`, which class O's six do
    // without -- and that is one more reason to install it after them and be
    // able to read which half survived.
    InstallWindow();
    InstallUnit();
    InstallInventory();
    InstallItem();
    InstallVoice();
    // Class N before row 10, and the reason is the one position that matters
    // rather than a dependency: `InstallInteract` has to be last, because its
    // CVar callback installs a detour when `RegisterCVars` dispatches it and
    // everything it can reach must exist by then.  Class N asks for no such
    // ordering -- it registers a Lua table through the claim and two callbacks
    // on lists that fire from the frame tick -- so it goes immediately before.
    InstallNamePlates();
    // §53 comes between class N and row 10 for the same reason class N does:
    // nothing orders it, and `InstallInteract` has to stay last.  It is the
    // capture surface's Lua half, and it needs the frame script's executor,
    // the world frame and the Lua stack -- none of which is another feature
    // group's.
    InstallCaptureLua();
    InstallInteract();
}

}  // namespace features
