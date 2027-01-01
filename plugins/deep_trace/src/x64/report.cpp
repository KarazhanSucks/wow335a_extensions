// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
#include "report.h"

#include "deep_trace_version.h"

#include <cstdarg>
#include <cstdio>

namespace deeptrace {
namespace report {
namespace {

// Every builder starts with a clear buffer and one format string, so a test
// failure names one line rather than a stack of appends.
Line Begin(const char* format, ...) {
    Line line;
    va_list ap;
    va_start(ap, format);
    char scratch[Line::kCapacity];
    const int n = std::vsnprintf(scratch, sizeof scratch, format, ap);
    va_end(ap);
    if (n < 0) return line;
    // Add is printf-shaped; passing a finished string through it would
    // interpret any '%' the caller supplied.  Append through the buffer's one
    // public operation instead.
    line.Add("%s", scratch);
    return line;
}

struct Text {
    char data[64];
};

Text Hex(uint64_t value) {
    Text text;
    std::snprintf(text.data, sizeof text.data, "0x%llX",
                  static_cast<unsigned long long>(value));
    return text;
}

Text Address(uintptr_t value) {
    Text text;
    std::snprintf(text.data, sizeof text.data, "0x%016llX",
                  static_cast<unsigned long long>(value));
    return text;
}

}  // namespace

Line::Line() : length_(0), truncated_(false) { text_[0] = '\0'; }

void Line::Clear() {
    length_ = 0;
    truncated_ = false;
    text_[0] = '\0';
}

void Line::Add(const char* format, ...) {
    if (truncated_ || format == nullptr) return;
    const size_t room = kCapacity - length_;
    if (room <= 1) {
        truncated_ = true;
        return;
    }
    va_list ap;
    va_start(ap, format);
    const int n = std::vsnprintf(text_ + length_, room, format, ap);
    va_end(ap);
    if (n < 0) {
        truncated_ = true;
        text_[length_] = '\0';
        return;
    }
    const size_t wrote = static_cast<size_t>(n);
    if (wrote >= room) {
        length_ = kCapacity - 1;
        text_[length_] = '\0';
        truncated_ = true;
    } else {
        length_ += wrote;
    }
}

size_t FormatAddress(char* out, size_t capacity, uintptr_t value) {
    if (out == nullptr || capacity == 0) return 0;
    const int n = std::snprintf(out, capacity, "0x%016llX",
                                static_cast<unsigned long long>(value));
    return n < 0 ? 0 : static_cast<size_t>(n);
}

size_t FormatHex(char* out, size_t capacity, uint64_t value) {
    if (out == nullptr || capacity == 0) return 0;
    const int n = std::snprintf(out, capacity, "0x%llX",
                                static_cast<unsigned long long>(value));
    return n < 0 ? 0 : static_cast<size_t>(n);
}

size_t FormatTimestamp(char* out, size_t capacity, unsigned year,
                       unsigned month, unsigned day, unsigned hour,
                       unsigned minute, unsigned second,
                       unsigned millisecond) {
    if (out == nullptr || capacity == 0) return 0;
    const int n = std::snprintf(out, capacity,
                                "[%04u-%02u-%02u %02u:%02u:%02u.%03u] ",
                                year, month, day, hour, minute, second,
                                millisecond);
    return n < 0 ? 0 : static_cast<size_t>(n);
}

size_t FormatModuleOffset(char* out, size_t capacity, const char* name,
                          uintptr_t offset) {
    if (out == nullptr || capacity == 0) return 0;
    const int n = std::snprintf(out, capacity, "%s+0x%llX",
                                name ? name : "?",
                                static_cast<unsigned long long>(offset));
    return n < 0 ? 0 : static_cast<size_t>(n);
}

Line VirtualAllocLine(uintptr_t base, size_t size, uint32_t type,
                      uint32_t protect, uintptr_t result, const char* caller) {
    return Begin("virtualalloc: base=%s size=%s type=%s protect=%s -> %s caller=%s",
                 Address(base).data, Hex(size).data, Hex(type).data,
                 Hex(protect).data, Address(result).data,
                 caller ? caller : "(unknown)");
}

Line VirtualFreeLine(uintptr_t base, size_t size, uint32_t type,
                     const char* caller) {
    return Begin("virtualfree: base=%s size=%s type=%s caller=%s",
                 Address(base).data, Hex(size).data, Hex(type).data,
                 caller ? caller : "(unknown)");
}

Line VirtualProtectLine(uintptr_t base, size_t size, uint32_t old_protect,
                        uint32_t new_protect, const char* caller) {
    return Begin("virtualprotect: base=%s size=%s old=%s new=%s caller=%s",
                 Address(base).data, Hex(size).data, Hex(old_protect).data,
                 Hex(new_protect).data, caller ? caller : "(unknown)");
}

Line CreateThreadLine(uintptr_t start, const char* start_where,
                      uintptr_t parameter, uint32_t flags, uintptr_t handle,
                      const char* caller) {
    return Begin("createthread: start=%s (%s) param=%s flags=%s handle=%s caller=%s",
                 Address(start).data, start_where ? start_where : "(unknown)",
                 Address(parameter).data, Hex(flags).data, Address(handle).data,
                 caller ? caller : "(unknown)");
}

Line LoadLibraryLine(char api, const char* name, uintptr_t result,
                     const char* caller) {
    return Begin("loadlibrary%c: \"%s\" -> %s caller=%s", api,
                 name ? name : "(null)", Address(result).data,
                 caller ? caller : "(unknown)");
}

Line GetProcAddressLine(const char* module, const char* proc,
                        uintptr_t result, const char* caller,
                        bool non_module_caller) {
    return Begin("getprocaddress: %s!%s -> %s caller=%s%s",
                 module ? module : "(null)", proc ? proc : "(null)",
                 Address(result).data, caller ? caller : "(unknown)",
                 non_module_caller ? " [non-module caller]" : "");
}

Line RecvLine(uintptr_t socket_value, int result, int error,
              const char* caller) {
    return Begin("recv: socket=0x%X ret=%d err=%d caller=%s",
                 static_cast<unsigned>(socket_value), result, error,
                 caller ? caller : "(unknown)");
}

Line SendLine(uintptr_t socket_value, int result, int error,
              const char* caller) {
    return Begin("send: socket=0x%X ret=%d err=%d caller=%s",
                 static_cast<unsigned>(socket_value), result, error,
                 caller ? caller : "(unknown)");
}

Line WsaRecvLine(uintptr_t socket_value, int result, int error,
                 uint32_t bytes, bool overlapped, const char* caller) {
    return Begin("wsarecv: socket=0x%X ret=%d err=%d bytes=%u ov=%d caller=%s",
                 static_cast<unsigned>(socket_value), result, error,
                 static_cast<unsigned>(bytes), overlapped ? 1 : 0,
                 caller ? caller : "(unknown)");
}

Line WsaSendLine(uintptr_t socket_value, int result, int error,
                 bool overlapped, const char* caller) {
    return Begin("wsasend: socket=0x%X ret=%d err=%d ov=%d caller=%s",
                 static_cast<unsigned>(socket_value), result, error,
                 overlapped ? 1 : 0, caller ? caller : "(unknown)");
}

Line OverlappedResultLine(uintptr_t socket_value, int result, int error,
                          uint32_t bytes, int wait, uint32_t flags,
                          const char* caller) {
    return Begin("overlapped-result: socket=0x%X ret=%d err=%d bytes=%u "
                 "wait=%d flags=%s caller=%s",
                 static_cast<unsigned>(socket_value), result, error,
                 static_cast<unsigned>(bytes), wait, Hex(flags).data,
                 caller ? caller : "(unknown)");
}

Line CloseSocketLine(uintptr_t socket_value, int result, int error,
                     const char* caller) {
    return Begin("closesocket: socket=0x%X ret=%d err=%d caller=%s",
                 static_cast<unsigned>(socket_value), result, error,
                 caller ? caller : "(unknown)");
}

Line HandlerHeaderLine(const char* reason, const char* client, int netstate,
                       const char* table) {
    return Begin("handlers: %s netclient=%s netstate=%d table=%s",
                 reason ? reason : "(unknown)",
                 client ? client : Address(0).data, netstate,
                 table ? table : Address(0).data);
}

Line HandlerSlotLine(unsigned op, const char* value, const char* where) {
    return Begin("handlers:   op 0x%04X = %s (%s)", op,
                 value ? value : Address(0).data,
                 where ? where : "(unknown)");
}

Line HandlerNullLine(unsigned op) {
    return Begin("handlers:   op 0x%04X = null", op);
}

Line HandlerUnreadableLine(unsigned op) {
    return Begin("handlers:   op 0x%04X unreadable", op);
}

Line HandlersNoneLine(const char* reason, const char* client) {
    return Begin("handlers: %s netclient=%s (none)",
                 reason ? reason : "(unknown)",
                 client ? client : Address(0).data);
}

Line HandlersDisabledLine(const char* reason) {
    return Begin("handlers: disabled (%s)", reason ? reason : "unresolved");
}

Line WardenStatusLine(const char* critsect, const char* main_base,
                      const char* main_end, bool in_main,
                      const char* receiver, const char* registration) {
    return Begin("warden: sampler critsect=%s main=[%s,%s) %s; "
                 "module-host fields unavailable "
                 "(pending/active/client/moduleData/size); "
                 "receiver=%s registration=%s",
                 critsect ? critsect : "(unresolved)",
                 main_base ? main_base : Address(0).data,
                 main_end ? main_end : Address(0).data,
                 in_main ? "active" : "disabled (base not in main image)",
                 receiver ? receiver : "(unresolved)",
                 registration ? registration : "(unresolved)");
}

Line WardenChangeLine(const char* reason, const char* critsect,
                      const char* receiver, const char* last_process_time,
                      const char* registered) {
    return Begin("warden: %s pending=unavailable active=unavailable "
                 "client=unavailable moduleData=unavailable size=unavailable "
                 "lastProcessTime=%s critsect=%s receiver=%s registered=%s",
                 reason ? reason : "(unknown)",
                 last_process_time ? last_process_time : "(unavailable)",
                 critsect ? critsect : "(unresolved)",
                 receiver ? receiver : "(unresolved)",
                 registered ? registered : "(unreadable)");
}

Line SnapshotBeginLine(const char* reason) {
    return Begin("snapshot: begin (%s)", reason ? reason : "(unknown)");
}

Line SnapshotRegionLine(const char* base, size_t size, uint32_t protect,
                        uint32_t type, uint32_t hash, bool hashed) {
    return Begin("snapshot: exec base=%s size=%s protect=0x%08X type=0x%X "
                 "hash=%08X%s",
                 base ? base : Address(0).data, Hex(size).data,
                 static_cast<unsigned>(protect), static_cast<unsigned>(type),
                 static_cast<unsigned>(hash), hashed ? "" : " (unreadable)");
}

Line SnapshotEndLine(const char* reason, unsigned regions,
                     unsigned candidates, unsigned skipped_own,
                     unsigned long long bytes, unsigned listed) {
    return Begin("snapshot: end (%s): %u regions, %u non-image exec "
                 "(%u own code blocks skipped), %llu bytes, %u listed",
                 reason ? reason : "(unknown)", regions, candidates,
                 skipped_own, bytes, listed);
}

Line TrackedAllocationLine(const char* base, size_t size, uint32_t protect) {
    return Begin("snapshot: tracked base=%s size=%s protect=0x%08X",
                 base ? base : Address(0).data, Hex(size).data,
                 static_cast<unsigned>(protect));
}

Line TrackedOmittedLine(int omitted) {
    return Begin("snapshot: %d further tracked allocations omitted", omitted);
}

Line HeartbeatLine(const char* client, int netstate, const StatsView& stats) {
    return Begin("heartbeat: netclient=%s netstate=%d allocs=%ld execAllocs=%ld "
                 "threads=%ld loads=%ld socketErrors=%ld closes=%ld",
                 client ? client : Address(0).data, netstate,
                 static_cast<long>(stats.allocs),
                 static_cast<long>(stats.exec_allocs),
                 static_cast<long>(stats.threads),
                 static_cast<long>(stats.loads),
                 static_cast<long>(stats.socket_errors),
                 static_cast<long>(stats.closes));
}

Line StatsLine(const char* tag, const StatsView& stats, int tracked) {
    return Begin("%s: stats allocs=%ld execAllocs=%ld threads=%ld loads=%ld "
                 "socketErrors=%ld closes=%ld tracked=%d",
                 tag ? tag : "stats", static_cast<long>(stats.allocs),
                 static_cast<long>(stats.exec_allocs),
                 static_cast<long>(stats.threads),
                 static_cast<long>(stats.loads),
                 static_cast<long>(stats.socket_errors),
                 static_cast<long>(stats.closes), tracked);
}

Line NetClientLine(const char* client, const char* previous, int netstate) {
    return Begin("netclient: %s (was %s), netstate=%d",
                 client ? client : Address(0).data,
                 previous ? previous : Address(0).data, netstate);
}

Line NetStateLine(int from, int to) {
    return Begin("netstate: %d -> %d", from, to);
}

Line DisconnectStartLine(int from, int to) {
    return Begin("disconnect: netstate %d -> %d; collecting evidence", from, to);
}

Line DisconnectReleasedLine(int state) {
    return Begin("disconnect: netclient released while netstate=%d; "
                 "collecting evidence", state);
}

Line DisconnectEndLine() { return Begin("disconnect: end"); }

Line EnvExeLine(const char* exe) {
    return Begin("env: exe=%s", exe ? exe : "(unknown)");
}

Line EnvCmdLine(const char* command_line) {
    return Begin("env: cmdline (password redacted)=%s",
                 command_line ? command_line : "");
}

Line EnvOsLine(unsigned major, unsigned minor, unsigned build, bool wow64,
               unsigned long pid, unsigned long tid) {
    return Begin("env: os=%u.%u build=%u wow64=%d pid=%lu tid=%lu", major,
                 minor, build, wow64 ? 1 : 0, pid, tid);
}

Line EnvParentLine(unsigned long pid, const char* name) {
    return Begin("env: parent pid=%lu name=%s", pid,
                 name ? name : "?");
}

Line EnvParentUnknownLine(unsigned long error) {
    return Begin("env: parent unknown (snapshot failed, err %lu)", error);
}

Line ModulesBeginLine() { return Begin("modules: begin"); }

Line ModuleLine(uintptr_t base, uint32_t size, const char* name) {
    return Begin("modules:   %s %s %s", Address(base).data, Hex(size).data,
                 name ? name : "?");
}

Line ModulesCapLine() { return Begin("modules: cap reached"); }

Line ModulesEndLine(int count) { return Begin("modules: end (%d)", count); }

Line ModulesFailedLine(unsigned long error) {
    return Begin("modules: snapshot failed (err %lu)", error);
}

Line HookNotFoundLine(const char* module, const char* name) {
    return Begin("hook: %s!%s not found", module ? module : "?",
                 name ? name : "?");
}

Line HookInstalledLine(const char* module, const char* name,
                       const char* target, size_t stolen, const char* note) {
    return Begin("hook: %s!%s @%s installed (%u-byte prologue%s)",
                 module ? module : "?", name ? name : "?",
                 target ? target : "(unknown)",
                 static_cast<unsigned>(stolen),
                 (note && note[0]) ? note : "");
}

Line HookFailedLine(const char* module, const char* name, const char* target,
                    const char* why) {
    return Begin("hook: %s!%s @%s failed: %s", module ? module : "?",
                 name ? name : "?", target ? target : "(unknown)",
                 why ? why : "unknown");
}

Line HookSkippedLine(const char* module, const char* name, const char* why) {
    return Begin("hook: %s!%s skipped (%s)", module ? module : "?",
                 name ? name : "?", why ? why : "unknown");
}

Line HooksNoKernelLine() {
    return Begin("hooks: kernel32.dll not found; nothing installed");
}

Line HooksNoSocketsLine() {
    return Begin("hooks: ws2_32.dll not loaded; socket hooks skipped");
}

Line GetProcCapLine() {
    return Begin("getprocaddress: 200 lines logged; further events are "
                 "counted only");
}

Line HooksSummaryLine(int installed) {
    return Begin("hooks: %d installed", installed);
}

Line SiteResolvedLine(const char* name, const char* rva, const char* detail) {
    if (detail && detail[0]) {
        return Begin("site: %s RVA %s [%s]", name ? name : "?",
                     rva ? rva : "(unknown)", detail);
    }
    return Begin("site: %s RVA %s", name ? name : "?",
                 rva ? rva : "(unknown)");
}

Line SiteDisabledLine(const char* name, const char* why) {
    return Begin("site: %s unavailable (%s) - dependent feature disabled",
                 name ? name : "?", why ? why : "signature not found");
}

Line SitesSummaryLine(bool netclient, bool warden, bool receiver,
                      bool registration) {
    return Begin("sites: netclient=%s warden=%s receiver=%s registration=%s",
                 netclient ? "ok" : "unavailable",
                 warden ? "ok" : "unavailable",
                 receiver ? "ok" : "unavailable",
                 registration ? "ok" : "unavailable");
}

Line FreezeWatchdogStartedLine(unsigned long threshold_ms,
                               unsigned long stack_bytes,
                               unsigned long samples) {
    return Begin("freeze: watchdog thread started (threshold=%lums, "
                 "stack=%lu, samples=%lu)",
                 threshold_ms, stack_bytes, samples);
}

Line FreezeWatchdogFailedLine(unsigned long error) {
    return Begin("freeze: watchdog thread creation failed (err %lu)", error);
}

Line FreezeBeginLine(unsigned long thread_id, unsigned long long age_ms,
                     unsigned long long threshold_ms) {
    return Begin("freeze: begin thread=%lu age=%llums threshold=%llums",
                 thread_id, age_ms, threshold_ms);
}

Line FreezeEndLine(unsigned long long duration_ms, int samples) {
    return Begin("freeze: end dur=%llums samples=%d", duration_ms, samples);
}

Line FreezeSampleLine(int index, const char* rip, uintptr_t rsp,
                      uintptr_t rbp) {
    return Begin("freeze: sample %d rip=%s rsp=0x%016llX rbp=0x%016llX",
                 index, rip ? rip : "(unknown)",
                 static_cast<unsigned long long>(rsp),
                 static_cast<unsigned long long>(rbp));
}

Line FreezeSampleUnavailableLine(int index, unsigned long error) {
    return Begin("freeze: sample %d unavailable (err %lu)", index, error);
}

Line FreezeChainLine(const char* items) {
    return Begin("freeze:   chain%s", items ? items : " (none)");
}

Line FreezeStackLine(const char* items) {
    return Begin("freeze:   stack%s", items ? items : " (none)");
}

Line AsyncReadWaitLine(double ms, const char* path) {
    return Begin("async: AsyncFileReadWait %.1fms path=\"%s\"", ms,
                 path ? path : "?");
}

Line AsyncReadWaitAllLine(double ms) {
    return Begin("async: AsyncFileReadWaitAll %.1fms", ms);
}

Line AsyncHookSkippedLine() {
    return Begin("hook: async read hooks skipped (sites unresolved)");
}

Line HooksNoFreezePumpLine() {
    return Begin("hook: user32.dll not loaded; freeze watchdog has no pump "
                 "hook");
}

Line HookGameInstalledLine(const char* name, const char* target,
                           size_t stolen, const char* note) {
    return Begin("hook: %s @%s installed%s (%u-byte prologue)",
                 name ? name : "?",
                 target ? target : "(unknown)",
                 (note && note[0]) ? note : "",
                 static_cast<unsigned>(stolen));
}

Line HookGameFailedLine(const char* name, const char* target,
                        const char* why) {
    return Begin("hook: %s @%s failed: %s", name ? name : "?",
                 target ? target : "(unknown)",
                 why ? why : "unknown");
}

Line ConfigLine(const Config& config) {
    return Begin("deep_trace: config enabled=%d folder=\"%s\" dateTime=%d "
                 "handlerTable=%d wardenState=%d allocations=%d largeAllocs=%d "
                 "threads=%d "
                 "moduleLoads=%d sockets=%d snapshot=%d environment=%d "
                 "largeAlloc=0x%X heartbeat=%lu freezes=%d freezeThreshold=%lu "
                 "freezeStack=%lu freezeSamples=%lu asyncReads=%d "
                 "asyncThreshold=%lu",
                 config.enabled ? 1 : 0, config.log_folder,
                 config.date_time ? 1 : 0,
                 config.handler_table ? 1 : 0, config.warden_state ? 1 : 0,
                 config.allocations ? 1 : 0,
                 config.large_allocations ? 1 : 0,
                 config.threads ? 1 : 0, config.module_loads ? 1 : 0,
                 config.sockets ? 1 : 0, config.snapshot ? 1 : 0,
                 config.environment ? 1 : 0, config.large_alloc_threshold,
                 static_cast<unsigned long>(config.heartbeat_seconds),
                 config.freeze_trace ? 1 : 0,
                 static_cast<unsigned long>(config.freeze_threshold_ms),
                 static_cast<unsigned long>(config.freeze_stack_bytes),
                 static_cast<unsigned long>(config.freeze_max_samples),
                 config.async_reads ? 1 : 0,
                 static_cast<unsigned long>(config.async_read_threshold_ms));
}

Line IniLine(const char* path, bool found, int keys_applied) {
    if (found) {
        return Begin("deep_trace: ini %s (%d keys applied)",
                     path ? path : "(unknown)", keys_applied);
    }
    return Begin("deep_trace: ini %s not found; defaults in effect",
                 path ? path : "(unknown)");
}

Line VersionLine() {
    return Begin("deep_trace: ---- deep_trace (deep_trace_64.dll) v%s ----",
                 DEEP_TRACE_VERSION_STRING);
}

Line SessionStartLine() {
    return Begin("deep_trace: ==== session started ====");
}

Line SessionEndLine() { return Begin("deep_trace: ==== session end ===="); }

Line BuildLine(const char* date, const char* time) {
    return Begin("deep_trace: build %s %s", date ? date : "?",
                 time ? time : "?");
}

Line InitCompleteLine() {
    return Begin("deep_trace: ==== init complete ====");
}

Line DisabledLine() {
    return Begin("deep_trace: disabled by ini; no hooks installed");
}

Line DiagnoseLine() { return Begin("diagnose: manual request"); }

Line HandlerPathLine(const char* handler_offset,
                     const char* netstate_offset) {
    return Begin("deep_trace: handler table = netclient+%s; netstate at +%s",
                 handler_offset ? handler_offset : "(unresolved)",
                 netstate_offset ? netstate_offset : "(unresolved)");
}

Line HandlerPathDisabledLine() {
    return Begin("deep_trace: handler table path unavailable; "
                 "handler dumps disabled");
}

Line WardenWireNoteLine() {
    return Begin("deep_trace: Warden wire counts are in the packet log; "
                 "this file is the client-side execution view");
}

Line FailureLine(const char* what, unsigned long error) {
    return Begin("deep_trace: %s failed (err %lu)", what ? what : "operation",
                 error);
}

}  // namespace report
}  // namespace deeptrace
