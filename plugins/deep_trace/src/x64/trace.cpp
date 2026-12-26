// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
#include "trace.h"

#include <cstdio>
#include <cstring>

#include "core.h"
#include "events.h"
#include "memory.h"
#include "report.h"

namespace deeptrace {
namespace trace {
namespace {

// The eight opcodes the reference dumped, in its order.  The 64-bit client's
// slots are eight bytes wide; the index is the opcode itself, so the slot is
// netclient + handler_off + opcode * 8.
constexpr unsigned kKeyOps[] = {
    0x02E6, 0x02E7, 0x04FC, 0x0503, 0x0288, 0x0289, 0x0270, 0x0271,
};

constexpr uint64_t kWardenDataOpcode = 0x02E6;
constexpr unsigned kSnapshotListCap = 256;
constexpr int kTrackedListCap = 64;

char* AddressText(uintptr_t value, char* out, size_t capacity) {
    report::FormatAddress(out, capacity, value);
    return out;
}

char* HexText(uint64_t value, char* out, size_t capacity) {
    report::FormatHex(out, capacity, value);
    return out;
}

bool WardenInsideMainImage(const Runtime& state) {
    if (!state.sites.warden_ok) return false;
    const uintptr_t critsect = state.sites.warden_critsect;
    const uintptr_t last = state.sites.warden_last_process_time;
    return state.main_base != 0 && state.main_end > state.main_base &&
           critsect >= state.main_base && critsect < state.main_end &&
           last >= state.main_base && last + sizeof(uint32_t) <= state.main_end;
}

// The receiver stand-in is "registered" when the client's 0x02E6 slot holds
// its address.  This is the 64-bit substitute for the reference's
// s_wardenReceiver-style host globals: it observes the same registration
// without touching a module entry point.
void ReadRegistered(Runtime& state, WardenSample& sample) {
    sample.have_registered = false;
    sample.registered = false;
    if (!state.sites.receiver_ok || !state.sites.netclient_ok) return;

    uintptr_t client = 0;
    if (!memory::SafeRead(state.sites.connection_slot, &client) ||
        client == 0) {
        return;
    }
    const uintptr_t slot_address =
        client + state.sites.handler_off + kWardenDataOpcode * sizeof(uint64_t);
    uint64_t slot = 0;
    if (!memory::SafeRead(reinterpret_cast<const void*>(slot_address), &slot)) {
        return;
    }
    sample.have_registered = true;
    sample.registered =
        slot == static_cast<uint64_t>(
                    reinterpret_cast<uintptr_t>(state.sites.receiver));
}

}  // namespace

void LogHandlerPath(Runtime& state) {
    if (!state.sites.netclient_ok) {
        LogLine(report::HandlerPathDisabledLine());
        return;
    }
    char handler[24];
    char netstate[24];
    LogLine(report::HandlerPathLine(
        HexText(state.sites.handler_off, handler, sizeof handler),
        HexText(state.sites.netstate_off, netstate, sizeof netstate)));
}

void LogWardenStatus(Runtime& state) {
    if (!state.config.warden_state) return;

    char critsect[40] = "(unresolved)";
    if (state.sites.warden_ok) {
        AddressText(state.sites.warden_critsect, critsect, sizeof critsect);
    }
    char main_base[40];
    char main_end[40];
    AddressText(state.main_base, main_base, sizeof main_base);
    AddressText(state.main_end, main_end, sizeof main_end);

    char receiver[40] = "(unresolved)";
    if (state.sites.receiver_ok) {
        AddressText(reinterpret_cast<uintptr_t>(state.sites.receiver), receiver,
                    sizeof receiver);
    }

    LogLine(report::WardenStatusLine(
        critsect, main_base, main_end, WardenInsideMainImage(state), receiver,
        state.sites.registration_ok ? "confirmed" : "unconfirmed"));
}

void DumpHandlerTable(Runtime& state, const char* reason) {
    if (!state.config.handler_table) return;
    if (!state.sites.netclient_ok || state.sites.connection_slot == nullptr) {
        LogLine(report::HandlersDisabledLine("netclient site unavailable"));
        return;
    }

    uintptr_t client = 0;
    const bool client_read =
        memory::SafeRead(state.sites.connection_slot, &client);
    char client_text[40];
    if (client_read) {
        AddressText(client, client_text, sizeof client_text);
    } else {
        std::snprintf(client_text, sizeof client_text, "(unreadable)");
    }
    if (!client_read || client == 0) {
        LogLine(report::HandlersNoneLine(reason, client_text));
        return;
    }

    int netstate = -1;
    const bool state_read = memory::SafeRead(
        reinterpret_cast<const void*>(client + state.sites.netstate_off),
        &netstate);
    char table_text[40];
    AddressText(client + state.sites.handler_off, table_text,
                sizeof table_text);
    LogLine(report::HandlerHeaderLine(reason, client_text,
                                      state_read ? netstate : -1,
                                      table_text));

    for (unsigned op : kKeyOps) {
        const uintptr_t slot_address =
            client + state.sites.handler_off +
            static_cast<uintptr_t>(op) * sizeof(uint64_t);
        uint64_t slot = 0;
        if (!memory::SafeRead(reinterpret_cast<const void*>(slot_address),
                              &slot)) {
            LogLine(report::HandlerUnreadableLine(op));
            continue;
        }
        if (slot == 0) {
            LogLine(report::HandlerNullLine(op));
            continue;
        }
        char value[40];
        char where[160];
        AddressText(static_cast<uintptr_t>(slot), value, sizeof value);
        DescribeAddress(static_cast<uintptr_t>(slot), where, sizeof where);
        LogLine(report::HandlerSlotLine(op, value, where));
    }
}

void SampleWarden(Runtime& state, const char* reason) {
    if (!state.config.warden_state) return;
    if (!WardenInsideMainImage(state)) return;

    WardenSample current;
    uint32_t last_process_time = 0;
    current.have_last = memory::SafeRead(
        reinterpret_cast<const void*>(state.sites.warden_last_process_time),
        &last_process_time);
    current.last_process_time = last_process_time;
    ReadRegistered(state, current);

    const bool force = reason != nullptr && std::strcmp(reason, "disconnect") == 0;
    if (!force &&
        !WardenChanged(state.warden_last, current, state.warden_seen)) {
        return;
    }

    char critsect[40];
    AddressText(state.sites.warden_critsect, critsect, sizeof critsect);
    char receiver[40] = "(unresolved)";
    if (state.sites.receiver_ok) {
        AddressText(reinterpret_cast<uintptr_t>(state.sites.receiver), receiver,
                    sizeof receiver);
    }
    char last_text[24];
    if (current.have_last) {
        std::snprintf(last_text, sizeof last_text, "0x%08X",
                      static_cast<unsigned>(current.last_process_time));
    } else {
        std::snprintf(last_text, sizeof last_text, "(unreadable)");
    }
    const char* registered =
        current.have_registered ? (current.registered ? "yes" : "no")
                                : "unreadable";

    LogLine(report::WardenChangeLine(reason, critsect, receiver, last_text,
                                     registered));
    state.warden_last = current;
    state.warden_seen = true;
}

void SnapshotExecutable(Runtime& state, const char* reason) {
    if (!state.config.snapshot) return;

    LogLine(report::SnapshotBeginLine(reason));

    SYSTEM_INFO info = {};
    GetSystemInfo(&info);
    uintptr_t address =
        reinterpret_cast<uintptr_t>(info.lpMinimumApplicationAddress);
    const uintptr_t maximum =
        reinterpret_cast<uintptr_t>(info.lpMaximumApplicationAddress);

    unsigned regions = 0;
    unsigned candidates = 0;
    unsigned skipped_own = 0;
    unsigned listed = 0;
    unsigned long long bytes = 0;

    while (address < maximum) {
        MEMORY_BASIC_INFORMATION mbi = {};
        if (VirtualQuery(reinterpret_cast<LPCVOID>(address), &mbi,
                         sizeof mbi) != sizeof mbi) {
            break;
        }
        const uintptr_t base = reinterpret_cast<uintptr_t>(mbi.BaseAddress);
        const size_t size = mbi.RegionSize;
        if (size == 0) break;
        ++regions;

        if (mbi.State == MEM_COMMIT && mbi.Type != MEM_IMAGE &&
            events::IsExecutableProtect(mbi.Protect)) {
            if (state.own_code.Overlaps(base, size)) {
                ++skipped_own;
            } else {
                ++candidates;
                bytes += size;
                if (listed < kSnapshotListCap) {
                    uint8_t head[256];
                    const size_t bytes_to_hash =
                        size < sizeof head ? size : sizeof head;
                    const bool hashed = memory::SafeReadBytes(
                        reinterpret_cast<const void*>(base), head,
                        bytes_to_hash);
                    const uint32_t hash =
                        hashed ? Fnv1a(head, bytes_to_hash) : 0;
                    char base_text[40];
                    AddressText(base, base_text, sizeof base_text);
                    LogLine(report::SnapshotRegionLine(
                        base_text, size, mbi.Protect, mbi.Type, hash, hashed));
                    ++listed;
                }
            }
        }

        const uintptr_t next = base + size;
        if (next <= address) break;
        address = next;
    }

    LogLine(report::SnapshotEndLine(reason, regions, candidates, skipped_own,
                                    bytes, listed));

    AllocRec tracked[kTrackedListCap];
    int total = 0;
    const int copied =
        CopyTrackedAllocations(tracked, kTrackedListCap, &total);
    for (int i = 0; i < copied; ++i) {
        char base_text[40];
        AddressText(reinterpret_cast<uintptr_t>(tracked[i].base), base_text,
                    sizeof base_text);
        LogLine(report::TrackedAllocationLine(base_text, tracked[i].size,
                                              tracked[i].protect));
    }
    if (total > copied) {
        LogLine(report::TrackedOmittedLine(total - copied));
    }
}

void OnDisconnect(Runtime& state, int from, int to, bool released) {
    if (released) {
        LogLine(report::DisconnectReleasedLine(from));
    } else {
        LogLine(report::DisconnectStartLine(from, to));
    }
    LogStats(state, "disconnect");
    if (state.config.warden_state) SampleWarden(state, "disconnect");
    DumpHandlerTable(state, "disconnect");
    if (state.config.snapshot) SnapshotExecutable(state, "disconnect");
    LogLine(report::DisconnectEndLine());
}

void LogStats(Runtime& state, const char* tag) {
    (void)state;
    LogLine(report::StatsLine(tag, SnapshotStats(), TrackedCount()));
}

void LogHeartbeat(Runtime& state) {
    uintptr_t client = 0;
    int netstate = -1;
    if (state.sites.netclient_ok && state.sites.connection_slot != nullptr) {
        if (memory::SafeRead(state.sites.connection_slot, &client) &&
            client != 0) {
            memory::SafeRead(
                reinterpret_cast<const void*>(client +
                                              state.sites.netstate_off),
                &netstate);
        }
    }
    char client_text[40];
    AddressText(client, client_text, sizeof client_text);
    LogLine(report::HeartbeatLine(client_text, netstate, SnapshotStats()));
}

void DiagnoseNow(Runtime& state) {
    if (!state.logger.ready()) return;
    LogLine(report::DiagnoseLine());
    DumpHandlerTable(state, "manual");
    if (state.config.snapshot) SnapshotExecutable(state, "manual");
}

DWORD WINAPI WorkerThread(LPVOID parameter) {
    Runtime& state = *static_cast<Runtime*>(parameter);
    DWORD last_heartbeat = GetTickCount();

    while (InterlockedCompareExchange(&state.stop, 0, 0) == 0) {
        NetSample sample;
        if (state.sites.netclient_ok && state.sites.connection_slot != nullptr) {
            uintptr_t client = 0;
            sample.client_cell_readable =
                memory::SafeRead(state.sites.connection_slot, &client);
            sample.client = client;
            if (sample.client_cell_readable && client != 0) {
                int netstate = -1;
                sample.state_readable = memory::SafeRead(
                    reinterpret_cast<const void*>(
                        client + state.sites.netstate_off),
                    &netstate);
                sample.netstate = netstate;
            }
        }
        const NetEvent event = state.net.Feed(sample);

        // A client released while the state still said 5 is the same
        // disconnect as 5 -> 2; the reference logged it on the client-change
        // path.  The evidence is collected before the change line so the
        // report is anchored to the state that was observed.
        if (event.client_changed && event.disconnect) {
            OnDisconnect(state, event.from_state, event.to_state, true);
        }

        if (event.client_changed) {
            char client_text[40];
            char previous_text[40];
            AddressText(event.client, client_text, sizeof client_text);
            AddressText(event.previous_client, previous_text,
                        sizeof previous_text);
            LogLine(report::NetClientLine(client_text, previous_text,
                                          event.new_client
                                              ? sample.netstate
                                              : -1));
            if (event.new_client_dump) {
                DumpHandlerTable(state, "new netclient");
            }
        }

        if (event.state_changed) {
            LogLine(report::NetStateLine(event.from_state, event.to_state));
            if (event.world_entry) {
                DumpHandlerTable(state, "netstate 5");
            }
            if (event.disconnect && !event.client_gone) {
                OnDisconnect(state, event.from_state, event.to_state, false);
            }
        }

        if (state.config.warden_state) {
            SampleWarden(state, "change");
        }
        if (InterlockedExchange(&state.module_dirty, 0) != 0) {
            RefreshModuleTable(state);
        }
        if (state.config.heartbeat_seconds != 0) {
            const DWORD now = GetTickCount();
            if (static_cast<DWORD>(now - last_heartbeat) >=
                state.config.heartbeat_seconds * 1000u) {
                LogHeartbeat(state);
                last_heartbeat = now;
            }
        }
        Sleep(250);
    }
    return 0;
}

}  // namespace trace
}  // namespace deeptrace
