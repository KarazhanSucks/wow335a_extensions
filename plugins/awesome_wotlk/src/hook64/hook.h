// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// Attaching a detour to a function in the client.
//
// This replaces the 32-bit hook layer's hook layer.  Most of what that layer does is not
// ported, because most of what it does exists to solve a problem x64 does not
// have.
//
// ## The calling convention collapse
//
// the 32-bit hook layer carries two headers of ABI emulation -- `desc.h` and `wildabi.h` --
// and between them they are the largest and subtlest part of the library.
// They exist because x86-32 has *four* calling conventions that disagree about
// where arguments go: `__thiscall` passes `this` in ECX and cleans up
// differently from `__cdecl`; `__fastcall` uses ECX and EDX; `__usercall` can
// put an argument in any register the compiler felt like.  So a detour written
// as a normal function could not be attached to a member function at all --
// the 32-bit hook layer's `Desc<Conv::eThiscall>` passes a throwaway `void*` as a *second*
// argument purely to make MSVC's `__fastcall` put the real `this` in ECX.
//
// x86-64 has one convention.  `__cdecl`, `__stdcall`, `__fastcall` and
// `__thiscall` all compile to the same code: integer arguments in RCX, RDX,
// R8, R9 then the stack; `this` is simply the first argument; the caller
// allocates shadow space and cleans up.  A member function pointer *is* a
// plain function pointer whose first parameter is the object.
//
// So on x64, the entire ABI layer evaporates.  A detour is a function of the
// hooked function's own signature, with the object as its first parameter, and
// there is nothing to marshal in either direction.  That covers all 131 of
// 002's `eThiscall` sites and all 9 `eFastcall` ones.
//
// What does *not* evaporate is `eUserpurge` -- the one site in 002 where the
// 32-bit code deliberately keeps `this` in ECX for a callee-cleans function,
// which no C++ declaration can express.  On x64 that site is a normal member
// function again, because callee-cleanup does not exist in the x64 convention.
// It is worth stating plainly because it looks like a problem and is not.
//
// ## What is genuinely the same
//
// Two things survive from the 32-bit design unchanged:
//
//   * **`jmp rel32` cannot reach.**  The client sets HIGH_ENTROPY_VA, so a
//     plugin and the client are routinely gigabytes apart.  Every jump goes
//     through a thunk within reach -- `src/common/detour.h`, shared with the x64 loader.
//   * **The prologue is not five whole instructions.**  43.9% of real
//     prologues need more than one instruction displaced, 6.81% contain a
//     RIP-relative operand and 4.36% a relative branch.  See trampoline.h.
//
// ## Calling the original
//
// `Original()` returns the trampoline, and calling it runs the displaced
// instructions and then continues in the real function.  That is what the 32-bit hook layer
// calls `viaDetour()`, and the distinction it draws between "call the original"
// and "call the original without re-entering my own hook" does not exist here:
// the trampoline *is* the original, and control reaches the detour only
// through the jump at the entry point.  One concept, not two.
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
//   * **Installing from `DllMain` is safe** while a DLL is being loaded at
//     process start: the loader has not begun running the process yet.
//     This plugin does *not* use that door -- the x64 loader calls its initializer on a
//     thread created from `DllMain`, with the client already booting -- so its
//     startup hooks rely on the next clause, with the bridge's `Register`
//     detour holding the client's registration path until each install ends.
//   * **Installing at runtime is safe against threads that cannot reach the
//     target.**  For a UI or render hook that is most of them, but it is the
//     caller's claim to make, not this class's to assume.
//   * **`InstallQuiesced()` checks the other threads instead of assuming
//     they cannot reach the target**: it suspends every other thread in the
//     process, asks each one where it is, and refuses if any of them is inside
//     the region it is about to overwrite.  It releases them before it
//     returns, so the check is a snapshot of each thread at the moment it was
//     read; a thread that was outside can still enter before the write.  That
//     interval is not closed here -- the exception handler below is what
//     closes it -- and it is short enough that every install this plugin
//     performs at runtime relies on this check rather than on a hold.
//
// the 32-bit hook layer answers the same problem with substantially more machinery -- a
// vectored exception handler that catches threads executing on pages
// temporarily set to PAGE_NOACCESS and rewrites their instruction pointer into
// the trampoline.  That is the right answer for a mod that swaps detours while
// the game is running under load, and it is not ported here because nothing in
// this plugin does that yet.  `InstallQuiesced` covers the runtime case that
// does occur, and the failure mode when it cannot is a refusal rather than a
// crash.
#pragma once

#include <windows.h>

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

    // Point the entry jump at a different detour, leaving the trampoline
    // alone.  This is the 32-bit hook layer's `HookTransaction::reinstall`, and it is how
    // 002 switches behaviour when a CVar changes: the displaced instructions
    // are already relocated, so swapping the destination is one write.
    bool Reinstall(void* detour, std::string& error);

    // Put the original bytes back and release the trampoline.  Safe to call on
    // a hook that was never installed.
    bool Remove(std::string& error);

    bool installed() const { return target_ != nullptr; }
    uint8_t* target() const { return target_; }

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
    // built while working out which region to check.
    bool Attach(uint8_t* target, void* detour, Trampoline* prebuilt,
                std::string& error);

    uint8_t* target_ = nullptr;
    Trampoline tramp_;
    uint8_t saved_[32] = {};
};

// The system calls the quiescent check makes, in the order it makes them.
//
// Production passes nothing and gets the SDK.  The host passes a table because
// two of the branches exist for a thread that *ends* in the middle of the
// walk -- a thing a live process does on its own (the build-10 world entry did
// it) but cannot be asked to do on cue.  `get_context` is deliberately not in
// the table: it has no such branch, and a suspended thread that cannot be read
// is a refusal whichever table is in use.
struct QuiesceCalls {
    HANDLE (*open_thread)(DWORD id, DWORD access);
    DWORD  (*suspend_thread)(HANDLE thread);
    BOOL   (*get_exit_code)(HANDLE thread, LPDWORD code);
};

// Is any thread other than this one standing inside [from, from + len)?
//
// This is the whole of `InstallQuiesced`'s safety argument, and it is exposed
// for the host for the same reason `BuildTrampoline` is: the skip and the
// refusal are the behaviour under test, and the skips are not reachable from a
// process whose threads stay alive.  The defaults are the SDK functions, so a
// caller that passes nothing gets the production walk.
bool RegionIsClear(uint8_t* from, size_t len, std::string& error,
                   const QuiesceCalls* calls = nullptr);

}  // namespace hook64
