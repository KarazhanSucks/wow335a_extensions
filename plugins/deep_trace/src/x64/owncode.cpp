// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
#include "owncode.h"

namespace deeptrace {

void OwnCode::Clear() { *this = OwnCode{}; }

void OwnCode::Add(uintptr_t base, size_t size) {
    if (base == 0 || size == 0) return;
    if (count_ >= kCapacity) return;  // a full registry only under-counts
    ranges_[count_].base = base;
    ranges_[count_].end = base + size;
    if (ranges_[count_].end < base) return;
    ++count_;
}

bool OwnCode::Contains(uintptr_t address) const {
    for (int i = 0; i < count_; ++i) {
        if (address >= ranges_[i].base && address < ranges_[i].end) return true;
    }
    return false;
}

bool OwnCode::Overlaps(uintptr_t base, size_t size) const {
    if (size == 0) size = 1;
    const uintptr_t end = base + size;
    if (end < base) return true;  // a wrapped range cannot be proven clear
    for (int i = 0; i < count_; ++i) {
        if (base < ranges_[i].end && ranges_[i].base < end) return true;
    }
    return false;
}

}  // namespace deeptrace
