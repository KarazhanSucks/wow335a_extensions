// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// Attaching a detour to an imported kernel32/ws2_32 function.
//
// The 32-bit build hooked exported APIs with a hand-rolled inline detour and a
// small island.  This plugin uses the x64 hook engine in this directory, which
// does the two things the 32-bit prologue table did not need to do:
//
//   * **Relocate RIP-relative operands.**  x64 has no absolute addressing to
//     fall back on; a copied `mov rax, [rip+disp32]` that is not corrected
//     reads the wrong global without faulting.
//   * **Widen short branches, or refuse.**  A `jcc rel8` cannot reach from the
//     trampoline, and a `loop` has no long form at all.
//
// ## The thunk
//
// Waystone sets HIGH_ENTROPY_VA, so the plugin and the client can be gigabytes
// apart and `jmp rel32` cannot name the detour directly.  Every hook goes
// through a 14-byte thunk in reach of the target:
//
//     FF 25 00 00 00 00        jmp qword ptr [rip+0]
//     <8-byte detour address>
//
// which touches no register.  The trampoline is another allocation in the same
// reachable window.  Both are recorded in OwnCode so the disconnect snapshot
// does not report the tracer's own executable memory as client evidence.
//
// ## Publishing the original before the jump
//
// A hook can run on another thread in the few instructions between the E9
// write and the caller storing the trampoline pointer.  The reference hit this
// and answered it with a WaitReal spin plus a pre-resolved VirtualProtect
// fallback.  This port removes the window instead: `Install` writes the
// trampoline pointer through `original_out` *before* it touches the target, so
// any thread that reaches the detour already has a callable original.
//
// ## What is not here
//
// `InstallQuiesced` and `Reinstall` are not ported.  Nothing in this observer
// changes a detour at runtime, and `ModuleInitialize` is called by the plugin
// loader outside the loader lock only once.  Installing from `DllMain` is not
// done; the worker thread is created from `ModuleInitialize` for the same
// reason.
#pragma once

#include <cstdint>
#include <string>

#include "owncode.h"
#include "trampoline.h"

namespace hook64 {

class Hook {
public:
    Hook() = default;
    Hook(const Hook&) = delete;
    Hook& operator=(const Hook&) = delete;
    ~Hook();

    // Overwrite the entry of `target` with a jump to `detour`, having first
    // moved a whole number of its instructions into a trampoline.
    //
    // `original_out` receives the callable trampoline *before* the entry is
    // patched; it is cleared if installation fails.  `own`, when non-null,
    // records the thunk and trampoline pages so the snapshot can skip them.
    //
    // The caller asserts that no other thread is executing the first bytes of
    // `target`.  On this port that is the plugin loader's initialisation
    // window, and it is the same assertion the reference made.
    bool Install(uint8_t* target, void* detour, void* volatile* original_out,
                 deeptrace::OwnCode* own, std::string& error);

    // Put the original bytes back and release the trampoline.  Safe to call on
    // a hook that was never installed.
    bool Remove(std::string& error);

    bool installed() const { return target_ != nullptr; }
    uint8_t* target() const { return target_; }
    bool terminal() const { return tramp_.terminal; }

    // True when the target's first bytes were already an E9/EB jump to
    // another layer.  The trampoline relocates that jump, so Original()
    // calls the previous layer and both hooks run.
    bool chained() const { return chained_; }

    // The original function, as a callable of the caller's choosing.  Only
    // meaningful while installed.
    template <typename Fn>
    Fn Original() const {
        return reinterpret_cast<Fn>(tramp_.Original());
    }

    size_t stolen() const { return tramp_.stolen; }

private:
    uint8_t* target_ = nullptr;
    Trampoline tramp_;
    uint8_t saved_[32] = {};
    bool chained_ = false;
};

}  // namespace hook64
