// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// Attaching a detour to a function in the client.
//
// The x64 hook engine: every client site and every inline API entry point is
// patched through `Hook::InstallQuiesced`. The thread contract and the
// relocation reasoning are explicit rather than assumed.
//
// ## Why the x64 ABI needs no marshalling layer
//
// x86-64 has one calling convention: integer arguments go in RCX, RDX, R8, R9
// then the stack; `this` is simply the first argument; the caller allocates
// shadow space and cleans up. A member function pointer is a plain function
// pointer whose first parameter is the object, so a detour has the hooked
// function's own signature with the object as its first parameter.
//
// ## What is the same as the 32-bit design
//
//   * **`jmp rel32` cannot reach.**  The client sets HIGH_ENTROPY_VA, so a
//     plugin and the client are routinely gigabytes apart.  Every jump goes
//     through a thunk within reach (`src/common/detour.h`).
//   * **The prologue is not five whole instructions.**  43.9% of real
//     prologues need more than one instruction displaced, 6.81% contain a
//     RIP-relative operand and 4.36% a relative branch.  See trampoline.h.
//
// ## Calling the original
//
// `Original()` returns the trampoline, and calling it runs the displaced
// instructions and then continues in the real function: the trampoline *is*
// the original, and control reaches the detour only through the jump at the
// entry point.
//
// ## Threads
//
// Writing a five-byte jump is not atomic, so a thread whose instruction
// pointer is inside the bytes being overwritten when they change will execute
// a mixture of the old and the new -- which is a crash with no relationship to
// its cause.
//
// The contract is therefore explicit rather than assumed:
//
//   * **Installing from `DllMain` is safe** only because the client has not
//     created its threads yet. This plugin does not install from `DllMain`:
//     it installs from its own initialization thread, outside the loader lock.
//   * **`InstallQuiesced()` proves thread safety instead of assuming it**: it
//     suspends every other thread in the process, asks each one where it is,
//     refuses if any of them is inside the region it is about to overwrite,
//     and writes the patch before letting any of them run again. It also hands
//     the trampoline to the caller before the entry jump is written, so a
//     detour that becomes reachable immediately has a valid original.
//
// A refusal is the failure mode when the region cannot be proven clear.
#pragma once
#pragma once

#include <cstdint>
#include <string>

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
    // The caller asserts that no other thread is executing the first bytes of
    // `target`.  See the thread contract above.
    bool Install(uint8_t* target, void* detour, std::string& error);

    // As Install, but suspends every other thread first and refuses if any of
    // them is standing in the bytes that would be overwritten.  Slower, and it
    // can fail where Install would not -- a thread parked in the prologue is a
    // real possibility and not one to paper over.
    bool InstallQuiesced(uint8_t* target, void* detour, std::string& error);

    // As above, and publish the trampoline through `original` before the entry
    // jump is written.  A detour becomes reachable the instant the entry is
    // patched; asking for the original afterwards leaves a window in which the
    // detour can run with a null original.  On failure `*original` is null.
    bool InstallQuiesced(uint8_t* target, void* detour, void** original,
                         std::string& error);

    // Point the entry jump at a different detour, leaving the trampoline
    // alone: the displaced instructions are already relocated, so swapping
    // the destination is one write.
    bool Reinstall(void* detour, std::string& error);

    // Put the original bytes back and release the trampoline.  Safe to call on
    // a hook that was never installed.
    bool Remove(std::string& error);

    bool installed() const { return target_ != nullptr; }
    uint8_t* target() const { return target_; }

    // True when the target's first bytes were already an E9/EB jump to
    // another layer.  The trampoline relocates that jump, so Original()
    // calls the previous layer and both hooks run.
    bool chained() const { return chained_; }

    // The original function, as a callable of the caller's choosing.  Only
    // meaningful while installed.
    //
    //     using Fn = int (*)(CGUnit_C*, char);
    //     int r = hook.Original<Fn>()(self, update_all);
    template <typename Fn>
    Fn Original() const {
        return reinterpret_cast<Fn>(tramp_.Original());
    }

    // The size of the region that was taken, for a caller that wants to check
    // something about it.  Zero when not installed.
    size_t stolen() const { return tramp_.stolen; }

private:
    // `prebuilt` lets InstallQuiesced hand over the trampoline it already
    // built while working out which region to check.  `original`, when given,
    // receives the trampoline before the entry jump is written.
    bool Attach(uint8_t* target, void* detour, Trampoline* prebuilt,
                void** original, std::string& error);

    uint8_t* target_ = nullptr;
    Trampoline tramp_;
    uint8_t saved_[32] = {};
    bool chained_ = false;
};

}  // namespace hook64
