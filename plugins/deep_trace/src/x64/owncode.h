// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// The executable blocks this port allocated for itself.
//
// The hook engine needs a trampoline within rel32 reach of every hooked import,
// and src/common/detour.cpp supplies those pages as PAGE_EXECUTE_READWRITE private
// memory.  To the disconnect snapshot that is indistinguishable from the
// interesting case it exists to find: a non-image executable region.  Listing
// our own thunks as evidence would be a false positive in the one report the
// log exists to support, so their ranges are recorded here and skipped.
#pragma once

#include <cstddef>
#include <cstdint>

namespace deeptrace {

class OwnCode {
public:
    static constexpr int kCapacity = 64;

    void Clear();
    void Add(uintptr_t base, size_t size);
    bool Contains(uintptr_t address) const;
    bool Overlaps(uintptr_t base, size_t size) const;
    int count() const { return count_; }

private:
    struct Range {
        uintptr_t base = 0;
        uintptr_t end = 0;
    };
    Range ranges_[kCapacity] = {};
    int count_ = 0;
};

}  // namespace deeptrace
