// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
#include "memory.h"

#include <cstring>

#include "events.h"

namespace deeptrace {
namespace memory {
namespace {

typedef bool (*ProtectPredicate)(uint32_t);

bool Walk(const void* address, size_t size, ProtectPredicate permitted) {
    if (address == nullptr) return false;
    uintptr_t at = reinterpret_cast<uintptr_t>(address);
    const uintptr_t end = at + size;
    if (end < at) return false;  // wrapped

    while (at < end) {
        MEMORY_BASIC_INFORMATION info;
        if (VirtualQuery(reinterpret_cast<LPCVOID>(at), &info, sizeof info) !=
            sizeof info) {
            return false;
        }
        if (info.State != MEM_COMMIT) return false;
        if ((info.Protect & PAGE_GUARD) != 0) return false;
        if (!permitted(info.Protect)) return false;

        const uintptr_t base = reinterpret_cast<uintptr_t>(info.BaseAddress);
        if (info.RegionSize == 0) return false;
        const uintptr_t next = base + info.RegionSize;
        if (next <= at) return false;
        at = next;
    }
    return true;
}

bool ReadableProtect(uint32_t protect) {
    return events::IsReadableProtect(protect);
}

bool WritableProtect(uint32_t protect) {
    return events::IsWritableProtect(protect);
}

}  // namespace

bool IsReadableRange(const void* address, size_t size) {
    if (size == 0) return address != nullptr;
    return Walk(address, size, ReadableProtect);
}

bool IsWritableRange(const void* address, size_t size) {
    if (size == 0) return address != nullptr;
    return Walk(address, size, WritableProtect);
}

bool SafeReadBytes(const void* address, void* out, size_t size) {
    if (!address || !out || size == 0) return false;
    if (!IsReadableRange(address, size)) return false;

    SIZE_T copied = 0;
    if (!ReadProcessMemory(GetCurrentProcess(), address, out, size, &copied)) {
        return false;
    }
    return copied == size;
}

bool ImageRange(HMODULE module, uintptr_t* base, uintptr_t* end) {
    if (base == nullptr || end == nullptr || module == nullptr) return false;

    const uintptr_t image = reinterpret_cast<uintptr_t>(module);
    IMAGE_DOS_HEADER dos;
    if (!SafeRead(reinterpret_cast<const void*>(image), &dos)) return false;
    if (dos.e_magic != IMAGE_DOS_SIGNATURE) return false;
    if (dos.e_lfanew <= 0 || dos.e_lfanew > 0x1000) return false;

    IMAGE_NT_HEADERS64 nt;
    if (!SafeRead(reinterpret_cast<const void*>(image + dos.e_lfanew), &nt)) {
        return false;
    }
    if (nt.Signature != IMAGE_NT_SIGNATURE) return false;
    if (nt.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) return false;
    if (nt.OptionalHeader.SizeOfImage == 0) return false;

    *base = image;
    *end = image + nt.OptionalHeader.SizeOfImage;
    return true;
}

}  // namespace memory
}  // namespace deeptrace
