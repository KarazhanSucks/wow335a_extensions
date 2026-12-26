// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// The client's Lua function-pointer validator, and the widening rule.
//
// Waystone's Lua 5.1 and WowClient64's LuaJIT both call the client's
// OsValidateFunctionPointer on every C function before invoking it.  The check
// rejects any pointer outside the host executable's own .text, so a callback
// living in this DLL would fatal the client on its first addon call.  The
// safe answer is to widen the client's two cached .text bounds globals once,
// at load, after checking the values against the module's real .text range.
//
// This header carries only the constants the runtime needs; validate.cpp has
// the measurements.
#pragma once

#include <cstdint>

namespace wow_sqlite {
namespace validate {
namespace rules {

// The fatal format string in the client's validator.  It occurs exactly once
// in the non-executable sections of every one of the eleven images.
inline constexpr char kLiteral[] = "Invalid function pointer: %p";

// The two values the bounds cells are widened to.  This is the 64-bit spelling
// of the 32-bit build's 0x1 / 0x7FFFFFFF: the end is written first and is the
// top of canonical user space.
inline constexpr uint64_t kWidenedStart = 0x1;
inline constexpr uint64_t kWidenedEnd = 0x00007FFFFFFFFFFFULL;

// Waystone's validator prologue: `push rbx/rbp/rsi/rdi; sub rsp, 0x70`.
inline constexpr uint8_t kWayProloguePrefix = 0x40;
inline constexpr uint8_t kWayProloguePushes[4] = {0x53, 0x55, 0x56, 0x57};
inline constexpr uint8_t kWayPrologueFrame[4] = {0x48, 0x83, 0xEC, 0x70};

// WowClient64's validator prologue: `push rsi; sub rsp, 0x80`.
inline constexpr uint8_t kJitPrologue[9] = {
    0x40, 0x56, 0x48, 0x81, 0xEC, 0x80, 0x00, 0x00, 0x00,
};

}  // namespace rules
}  // namespace validate
}  // namespace wow_sqlite
