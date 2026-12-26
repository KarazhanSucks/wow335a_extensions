// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// Log-line formatting, without a heap and without a client.
//
// The hooks build these lines on their own stacks.  Returning std::string from
// a detour would call the CRT heap from inside a VirtualAlloc hook, which is
// the one thing a tracer must not do: the observation would change the
// allocation stream it is observing.  `Line` is a fixed 1 KiB buffer with an
// appending printf, and every builder below writes into one.
//
// The host tests compare these strings exactly.  That is why the formats live
// here rather than in a variadic LogLine call at each hook.
#pragma once

#include <cstddef>
#include <cstdint>

#include "config.h"
#include "model.h"

namespace deeptrace {
namespace report {

class Line {
public:
    static constexpr size_t kCapacity = 1024;

    Line();
    void Clear();
    void Add(const char* format, ...);
    const char* c_str() const { return text_; }
    size_t size() const { return length_; }
    bool truncated() const { return truncated_; }

private:
    char text_[kCapacity];
    size_t length_;
    bool truncated_;
};

// "0x00007FF6A1B2C3D4": fixed width, because a caller attribution and a raw
// address should line up in a log.
size_t FormatAddress(char* out, size_t capacity, uintptr_t value);

// "0x540": the short form used for sizes, offsets, protections and counts.
size_t FormatHex(char* out, size_t capacity, uint64_t value);

size_t FormatTimestamp(char* out, size_t capacity, unsigned year,
                       unsigned month, unsigned day, unsigned hour,
                       unsigned minute, unsigned second,
                       unsigned millisecond);

size_t FormatModuleOffset(char* out, size_t capacity, const char* name,
                          uintptr_t offset);

Line VirtualAllocLine(uintptr_t base, size_t size, uint32_t type,
                      uint32_t protect, uintptr_t result, const char* caller);
Line VirtualFreeLine(uintptr_t base, size_t size, uint32_t type,
                     const char* caller);
Line VirtualProtectLine(uintptr_t base, size_t size, uint32_t old_protect,
                        uint32_t new_protect, const char* caller);
Line CreateThreadLine(uintptr_t start, const char* start_where,
                      uintptr_t parameter, uint32_t flags, uintptr_t handle,
                      const char* caller);
Line LoadLibraryLine(char api, const char* name, uintptr_t result,
                     const char* caller);
Line GetProcAddressLine(const char* module, const char* proc,
                        uintptr_t result, const char* caller,
                        bool non_module_caller);

Line RecvLine(uintptr_t socket_value, int result, int error,
              const char* caller);
Line SendLine(uintptr_t socket_value, int result, int error,
              const char* caller);
Line WsaRecvLine(uintptr_t socket_value, int result, int error,
                 uint32_t bytes, bool overlapped, const char* caller);
Line WsaSendLine(uintptr_t socket_value, int result, int error,
                 bool overlapped, const char* caller);
Line OverlappedResultLine(uintptr_t socket_value, int result, int error,
                          uint32_t bytes, int wait, uint32_t flags,
                          const char* caller);
Line CloseSocketLine(uintptr_t socket_value, int result, int error,
                     const char* caller);

Line HandlerHeaderLine(const char* reason, const char* client, int netstate,
                       const char* table);
Line HandlerSlotLine(unsigned op, const char* value, const char* where);
Line HandlerNullLine(unsigned op);
Line HandlerUnreadableLine(unsigned op);
Line HandlersNoneLine(const char* reason, const char* client);
Line HandlersDisabledLine(const char* reason);

Line WardenStatusLine(const char* critsect, const char* main_base,
                      const char* main_end, bool in_main,
                      const char* receiver, const char* registration);
Line WardenChangeLine(const char* reason, const char* critsect,
                      const char* receiver, const char* last_process_time,
                      const char* registered);

Line SnapshotBeginLine(const char* reason);
Line SnapshotRegionLine(const char* base, size_t size, uint32_t protect,
                        uint32_t type, uint32_t hash, bool hashed);
Line SnapshotEndLine(const char* reason, unsigned regions,
                     unsigned candidates, unsigned skipped_own,
                     unsigned long long bytes, unsigned listed);
Line TrackedAllocationLine(const char* base, size_t size, uint32_t protect);
Line TrackedOmittedLine(int omitted);

Line HeartbeatLine(const char* client, int netstate, const StatsView& stats);
Line StatsLine(const char* tag, const StatsView& stats, int tracked);
Line NetClientLine(const char* client, const char* previous, int netstate);
Line NetStateLine(int from, int to);
Line DisconnectStartLine(int from, int to);
Line DisconnectReleasedLine(int state);
Line DisconnectEndLine();

Line EnvExeLine(const char* exe);
Line EnvCmdLine(const char* command_line);
Line EnvOsLine(unsigned major, unsigned minor, unsigned build, bool wow64,
               unsigned long pid, unsigned long tid);
Line EnvParentLine(unsigned long pid, const char* name);
Line EnvParentUnknownLine(unsigned long error);

Line ModulesBeginLine();
Line ModuleLine(uintptr_t base, uint32_t size, const char* name);
Line ModulesCapLine();
Line ModulesEndLine(int count);
Line ModulesFailedLine(unsigned long error);

Line HookNotFoundLine(const char* module, const char* name);
Line HookInstalledLine(const char* module, const char* name,
                       const char* target, size_t stolen, const char* note);
Line HookFailedLine(const char* module, const char* name, const char* target,
                    const char* why);
Line HookSkippedLine(const char* module, const char* name, const char* why);
Line HooksNoKernelLine();
Line HooksNoSocketsLine();
Line GetProcCapLine();
Line HooksSummaryLine(int installed);
Line SiteResolvedLine(const char* name, const char* rva, const char* detail);
Line SiteDisabledLine(const char* name, const char* why);
Line SitesSummaryLine(bool netclient, bool warden, bool receiver,
                      bool registration);

// Freeze watchdog and async-read tracing lines.  The freeze labels match the
// 32-bit build; on x64 the register triple is rip/rsp/rbp instead of the
// 32-bit eip/esp/ebp and addresses are fixed-width 64-bit.
Line FreezeWatchdogStartedLine(unsigned long threshold_ms,
                               unsigned long stack_bytes,
                               unsigned long samples);
Line FreezeWatchdogFailedLine(unsigned long error);
Line FreezeBeginLine(unsigned long thread_id, unsigned long long age_ms,
                     unsigned long long threshold_ms);
Line FreezeEndLine(unsigned long long duration_ms, int samples);
Line FreezeSampleLine(int index, const char* rip, uintptr_t rsp,
                      uintptr_t rbp);
Line FreezeSampleUnavailableLine(int index, unsigned long error);
Line FreezeChainLine(const char* items);
Line FreezeStackLine(const char* items);
Line AsyncReadWaitLine(double ms, const char* path);
Line AsyncReadWaitAllLine(double ms);
Line AsyncHookSkippedLine();
Line HooksNoFreezePumpLine();
Line HookGameInstalledLine(const char* name, const char* target,
                           size_t stolen, const char* note);
Line HookGameFailedLine(const char* name, const char* target,
                        const char* why);

Line ConfigLine(const Config& config);
Line IniLine(const char* path, bool found, int keys_applied);
Line VersionLine();
Line SessionStartLine();
Line SessionEndLine();
Line BuildLine(const char* date, const char* time);
Line InitCompleteLine();
Line DisabledLine();
Line DiagnoseLine();
Line HandlerPathLine(const char* handler_offset,
                     const char* netstate_offset);
Line HandlerPathDisabledLine();
Line WardenWireNoteLine();
Line FailureLine(const char* what, unsigned long error);

}  // namespace report
}  // namespace deeptrace
