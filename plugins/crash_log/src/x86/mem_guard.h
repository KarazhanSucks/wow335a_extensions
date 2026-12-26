// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// crash_log.dll - safe read validation without MSVC SEH.
//
// GCC (MinGW) has no __try/__except, so guarded reads use VirtualQuery
// page walks instead: deterministic, no compiler extensions, and safe to
// call from the vectored probe.  The check-then-read window is a benign
// race for a crash logger (the client keeps these strings mapped while it
// calls into the hook), unlike a faulting copy which would take the
// handler - and the client - down.
#pragma once
#include <windows.h>

// True when every byte of [p, p+n) sits in a committed, readable page
// (no PAGE_NOACCESS, no PAGE_GUARD).
inline bool IsReadableRange(const void* p, size_t n) {
    if (!p) return false;
    const uint8_t* addr = (const uint8_t*)p;
    const uint8_t* end = addr + n;
    while (addr < end) {
        MEMORY_BASIC_INFORMATION mbi;
        if (VirtualQuery(addr, &mbi, sizeof(mbi)) != sizeof(mbi)) return false;
        if (mbi.State != MEM_COMMIT) return false;
        if (mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD)) return false;
        const uint8_t* regionEnd = (const uint8_t*)mbi.BaseAddress + mbi.RegionSize;
        if (regionEnd <= addr) return false;      // arithmetic safety
        addr = regionEnd < end ? regionEnd : end; // jump to next region
    }
    return true;
}

// Copies at most dstSize-1 bytes of a client-supplied string, only after
// proving the source readable; on any doubt, writes an empty string and
// returns false.  One VirtualQuery per page of string (not per byte), so
// it stays cheap enough for the hot MPQ-open path.
inline bool SafeCopyString(char* dst, size_t dstSize, const char* src) {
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
        if (((uintptr_t)p & 0xFFF) == 0 && p != validatedPage) {
            // Crossing into the next page: prove it readable first.
            if (!IsReadableRange(p, 1)) break;
            validatedPage = p;
        }
        char c = *p;
        dst[i] = c;
        if (c == '\0') return true;
        i++;
    }
    dst[i] = '\0';
    return false;
}
