// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// Bounded reads of another thread's memory, and image ranges.
//
// Every runtime-site check and every sample this port makes goes through these
// functions.  They answer "is this range committed with a protection that
// permits the read" with VirtualQuery first, and then copy with
// ReadProcessMemory rather than memcpy: the client can tear a NetClient down
// between the query and the read, and RPM reports that instead of faulting the
// process.  A tracer that crashes the client it is observing has changed the
// behavior it was there to measure.
#pragma once

#include <windows.h>

#include <cstddef>
#include <cstdint>

namespace deeptrace {
namespace memory {

bool IsReadableRange(const void* address, size_t size);
bool IsWritableRange(const void* address, size_t size);

// True only when the whole range was committed and readable and every byte
// was copied.
bool SafeReadBytes(const void* address, void* out, size_t size);

template <typename T>
bool SafeRead(const void* address, T* out) {
    return SafeReadBytes(address, out, sizeof(T));
}

// The loaded image's [base, base + SizeOfImage).  False when the PE headers
// are not readable or do not validate.
bool ImageRange(HMODULE module, uintptr_t* base, uintptr_t* end);

}  // namespace memory
}  // namespace deeptrace
