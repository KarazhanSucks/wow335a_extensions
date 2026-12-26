// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// The state machines and fixed-size tables the runtime owns.
//
// These are portable on purpose.  Address attribution, allocation tracking,
// netstate transitions and the Warden change test are exactly the parts whose
// edge cases (an address at a module's end, a zero-size free, a 5 -> 6 -> 2
// disconnect) are easy to get wrong and cheap to test without a client.
#pragma once

#include <cstddef>
#include <cstdint>

namespace deeptrace {

struct ModuleRange {
    uintptr_t base = 0;
    uintptr_t end = 0;
    char name[64] = {};
};

// The module list hooks attribute callers against.  It is filled by the logger
// thread and read under the runtime's module lock; the class itself does no
// locking so the host tests can drive it directly.
class ModuleTable {
public:
    static constexpr int kCapacity = 192;

    void Clear();
    void Assign(const ModuleRange* ranges, int count);
    int count() const { return count_; }
    bool Contains(uintptr_t address) const;

    // Writes `name+0xOFFSET` when the address lies in a module and
    // `0x................` (16 hex digits) when it does not.  Always
    // NUL-terminates when capacity is non-zero.
    void Decompose(uintptr_t address, char* out, size_t capacity) const;

    const ModuleRange* ranges() const { return ranges_; }

private:
    ModuleRange ranges_[kCapacity] = {};
    int count_ = 0;
};

struct AllocRec {
    void* base = nullptr;
    size_t size = 0;
    uint32_t protect = 0;
};

bool RangesOverlap(uintptr_t a, size_t a_size, uintptr_t b, size_t b_size);

// The reference's 256-entry tracked-allocation ring, minus the lock.  A
// zero-size region still occupies one byte for overlap purposes, because a
// VirtualFree(base, 0, MEM_RELEASE) describes the whole reservation and must
// match the record it releases.
class AllocTracker {
public:
    static constexpr int kCapacity = 256;

    void Clear();
    void Track(void* base, size_t size, uint32_t protect);
    bool Overlaps(void* base, size_t size) const;
    // Updates the first overlapping record, or tracks the region when
    // `executable_protect` is true and nothing overlapped it.  Returns true
    // when a record now covers the region.
    bool Update(void* base, size_t size, uint32_t protect,
                bool executable_protect);
    void Untrack(void* base, size_t size);
    int count() const { return count_; }

    // Copies the first min(total, capacity) records, matching the reference's
    // snapshot of the array's first entries.
    int CopyTo(AllocRec* out, int capacity) const;

private:
    AllocRec records_[kCapacity] = {};
    int count_ = 0;
    unsigned next_ = 0;
};

struct NetSample {
    bool client_cell_readable = false;
    uintptr_t client = 0;
    bool state_readable = false;
    int netstate = 0;
};

struct NetEvent {
    bool client_changed = false;
    bool new_client = false;
    bool new_client_dump = false;
    bool client_gone = false;
    uintptr_t previous_client = 0;
    uintptr_t client = 0;

    bool state_changed = false;
    bool world_entry = false;
    bool disconnect = false;
    int from_state = -1;
    int to_state = -1;
};

// Turns 250 ms polls of (connection cell, netstate) into the events the
// reference logger acted on:
//   * a new or vanished CNetClient;
//   * a netstate change, with netstate 5 as world entry;
//   * a disconnect exactly once per connection.
//
// The reference triggered on 5 -> 2.  The 64-bit Disconnect writes 6 before 2,
// so a sampler can observe either; leaving 5 toward 2 *or* 6 is the same
// disconnect and is reported once, with `to_state` naming what was seen.
class NetTracker {
public:
    NetEvent Feed(const NetSample& sample);
    void Reset();

    uintptr_t client() const { return client_; }
    int state() const { return state_; }
    bool disconnect_logged() const { return disconnect_logged_; }

private:
    uintptr_t client_ = 0;
    int state_ = -1;
    bool known_ = false;
    bool disconnect_logged_ = false;
};

struct WardenSample {
    bool have_last = false;
    uint32_t last_process_time = 0;
    bool have_registered = false;
    bool registered = false;
};

// The sampler logs when the timestamp moves (the Warden process function ran)
// or when the inbound receiver's registration changes.  The resolved global
// addresses are constants for the session and are not part of "changed".
bool WardenChanged(const WardenSample& previous, const WardenSample& current,
                   bool seen);

struct StatsView {
    long allocs = 0;
    long exec_allocs = 0;
    long threads = 0;
    long loads = 0;
    long socket_errors = 0;
    long closes = 0;
    long getproc_lines = 0;
};

}  // namespace deeptrace
