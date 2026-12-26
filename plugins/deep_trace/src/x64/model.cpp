// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
#include "model.h"

#include <cstdio>
#include <cstring>

namespace deeptrace {

void ModuleTable::Clear() { *this = ModuleTable{}; }

void ModuleTable::Assign(const ModuleRange* ranges, int count) {
    if (ranges == nullptr || count <= 0) return;
    if (count > kCapacity) count = kCapacity;
    for (int i = 0; i < count; ++i) {
        ranges_[i] = ranges[i];
        ranges_[i].name[sizeof ranges_[i].name - 1] = '\0';
    }
    count_ = count;
}

bool ModuleTable::Contains(uintptr_t address) const {
    for (int i = 0; i < count_; ++i) {
        if (address >= ranges_[i].base && address < ranges_[i].end) {
            return true;
        }
    }
    return false;
}

void ModuleTable::Decompose(uintptr_t address, char* out,
                            size_t capacity) const {
    if (out == nullptr || capacity == 0) return;
    for (int i = 0; i < count_; ++i) {
        if (address >= ranges_[i].base && address < ranges_[i].end) {
            std::snprintf(out, capacity, "%s+0x%llX", ranges_[i].name,
                          static_cast<unsigned long long>(address -
                                                          ranges_[i].base));
            return;
        }
    }
    std::snprintf(out, capacity, "0x%016llX",
                  static_cast<unsigned long long>(address));
}

bool RangesOverlap(uintptr_t a, size_t a_size, uintptr_t b, size_t b_size) {
    if (a_size == 0) a_size = 1;
    if (b_size == 0) b_size = 1;
    // Either a starts inside b, or b starts inside a.  The two tests are
    // written as subtraction so a region near the top of the address space
    // cannot wrap a + size back below a.  They are joined with `||`: `&&`
    // would only match intervals whose starts nest, and would miss a region
    // that begins before the other and ends inside it -- the ordinary partial
    // overlap an allocation tracker exists to catch.
    return a - b < b_size || b - a < a_size;
}

void AllocTracker::Clear() { *this = AllocTracker{}; }

void AllocTracker::Track(void* base, size_t size, uint32_t protect) {
    if (base == nullptr) return;
    for (int i = 0; i < count_; ++i) {
        if (records_[i].base == base) {
            records_[i].size = size;
            records_[i].protect = protect;
            return;
        }
    }
    int index;
    if (count_ < kCapacity) {
        index = count_++;
    } else {
        index = static_cast<int>(next_++ % static_cast<unsigned>(kCapacity));
    }
    records_[index].base = base;
    records_[index].size = size;
    records_[index].protect = protect;
}

bool AllocTracker::Overlaps(void* base, size_t size) const {
    const uintptr_t address = reinterpret_cast<uintptr_t>(base);
    for (int i = 0; i < count_; ++i) {
        if (RangesOverlap(address, size,
                          reinterpret_cast<uintptr_t>(records_[i].base),
                          records_[i].size)) {
            return true;
        }
    }
    return false;
}

bool AllocTracker::Update(void* base, size_t size, uint32_t protect,
                          bool executable_protect) {
    const uintptr_t address = reinterpret_cast<uintptr_t>(base);
    for (int i = 0; i < count_; ++i) {
        if (RangesOverlap(address, size,
                          reinterpret_cast<uintptr_t>(records_[i].base),
                          records_[i].size)) {
            records_[i].protect = protect;
            return true;
        }
    }
    if (executable_protect) {
        Track(base, size, protect);
        return true;
    }
    return false;
}

void AllocTracker::Untrack(void* base, size_t size) {
    const uintptr_t address = reinterpret_cast<uintptr_t>(base);
    for (int i = 0; i < count_;) {
        if (RangesOverlap(address, size,
                          reinterpret_cast<uintptr_t>(records_[i].base),
                          records_[i].size)) {
            records_[i] = records_[count_ - 1];
            --count_;
        } else {
            ++i;
        }
    }
}

int AllocTracker::CopyTo(AllocRec* out, int capacity) const {
    if (out == nullptr || capacity <= 0) return 0;
    const int n = count_ < capacity ? count_ : capacity;
    if (n > 0) std::memcpy(out, records_, sizeof(AllocRec) * size_t(n));
    return n;
}

NetEvent NetTracker::Feed(const NetSample& sample) {
    NetEvent event;
    if (!sample.client_cell_readable) {
        // The cell itself could not be read this tick.  The reference skipped
        // the iteration rather than inventing a null client.
        return event;
    }

    const uintptr_t current = sample.client;
    const bool have_current = current != 0;

    // A null client on the very first sample is the normal pre-login state,
    // not "the client vanished".  Record it as the baseline so the first real
    // client still produces one client_changed line with previous=0.
    if (!known_ && !have_current) {
        known_ = true;
        client_ = 0;
        state_ = -1;
        return event;
    }

    if (!known_ || current != client_) {
        event.client_changed = true;
        event.previous_client = client_;
        event.client = current;
        event.new_client = have_current;
        event.new_client_dump = have_current;

        if (known_ && client_ != 0 && !have_current && state_ == 5 &&
            !disconnect_logged_) {
            event.disconnect = true;
            event.client_gone = true;
            event.from_state = state_;
            event.to_state = -1;
            disconnect_logged_ = true;
        }

        client_ = current;
        known_ = true;
        state_ = -1;
        disconnect_logged_ = false;
    }

    if (have_current && sample.state_readable &&
        sample.netstate != state_) {
        event.state_changed = true;
        event.from_state = state_;
        event.to_state = sample.netstate;
        if (sample.netstate == 5) {
            event.world_entry = true;
            disconnect_logged_ = false;
        } else if (state_ == 5 &&
                   (sample.netstate == 2 || sample.netstate == 6) &&
                   !disconnect_logged_) {
            event.disconnect = true;
            disconnect_logged_ = true;
        }
        state_ = sample.netstate;
    }

    return event;
}

void NetTracker::Reset() {
    client_ = 0;
    state_ = -1;
    known_ = false;
    disconnect_logged_ = false;
}

bool WardenChanged(const WardenSample& previous, const WardenSample& current,
                   bool seen) {
    if (!seen) return true;
    if (previous.have_last != current.have_last) return true;
    if (current.have_last &&
        previous.last_process_time != current.last_process_time) {
        return true;
    }
    if (previous.have_registered != current.have_registered) return true;
    if (current.have_registered &&
        previous.registered != current.registered) {
        return true;
    }
    return false;
}

}  // namespace deeptrace
