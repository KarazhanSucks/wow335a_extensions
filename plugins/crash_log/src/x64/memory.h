// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// Guarded reads for a process that is allowed to be crashing.
//
// MinGW has no __try/__except, so every client pointer this DLL follows is
// proved readable with VirtualQuery first: committed, not PAGE_NOACCESS, not
// PAGE_GUARD.  The check-then-read window is a benign race for a crash logger
// (the client keeps these strings and stream objects mapped while it calls
// into the hook); a faulting copy would take the handler -- and the client --
// down, which is the one failure mode this file exists to prevent.
#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <cstddef>
#include <cstdint>

namespace crashlog {

// True when every byte of [p, p+n) sits in one or more committed, readable
// pages.  Walks page/region boundaries without touching the memory.
inline bool IsReadableRange(const void* p, size_t n) {
    if (!p) return false;
    if (n == 0) return true;
    const uint8_t* addr = static_cast<const uint8_t*>(p);
    const uint8_t* end = addr + n;
    if (end < addr) return false;  // overflow
    while (addr < end) {
        MEMORY_BASIC_INFORMATION mbi;
        if (VirtualQuery(addr, &mbi, sizeof(mbi)) != sizeof(mbi)) {
            return false;
        }
        if (mbi.State != MEM_COMMIT) return false;
        if (mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD)) return false;
        const uint8_t* regionEnd =
            static_cast<const uint8_t*>(mbi.BaseAddress) + mbi.RegionSize;
        if (regionEnd <= addr) return false;  // arithmetic safety
        addr = regionEnd < end ? regionEnd : end;
    }
    return true;
}

// Copies at most dstSize-1 bytes of a client-supplied string, only after
// proving the source readable.  On any doubt writes an empty string and
// returns false.  One VirtualQuery per page, not per byte.
inline bool SafeCopyString(char* dst, size_t dstSize, const char* src) {
    if (!dst || dstSize == 0) return false;
    if (!src) {
        dst[0] = '\0';
        return false;
    }
    if (!IsReadableRange(src, 1)) {
        dst[0] = '\0';
        return false;
    }
    size_t i = 0;
    const char* validatedPage = src;
    while (i < dstSize - 1) {
        const char* p = src + i;
        if ((reinterpret_cast<uintptr_t>(p) & 0xFFF) == 0 &&
            p != validatedPage) {
            if (!IsReadableRange(p, 1)) break;
            validatedPage = p;
        }
        const char c = *p;
        dst[i] = c;
        if (c == '\0') return true;
        ++i;
    }
    dst[i] = '\0';
    return false;
}

// A bounded copy for strings the caller has already proved readable.  Used on
// the hot path where the source length is not otherwise known.
inline void SafeCopyKnown(char* dst, size_t dstSize, const char* src) {
    if (!dst || dstSize == 0) return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t i = 0;
    while (i + 1 < dstSize && src[i]) {
        dst[i] = src[i];
        ++i;
    }
    dst[i] = '\0';
}

}  // namespace crashlog
