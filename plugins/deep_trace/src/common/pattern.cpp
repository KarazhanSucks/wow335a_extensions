// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
#include "pattern.h"

namespace pattern {
namespace {

int HexNibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

// The position `memchr` should search for, or the signature's length when it
// has no byte compared exactly.
//
// The first fixed byte is not a good anchor in this code: most patterns begin
// with a REX prefix (`48`, `40`), and measured over a 7.3 MB `.text` those are
// on one start in five, so the search still verifies millions of candidates.
// Choosing the least frequent fixed byte turns the same signature into tens of
// thousands of candidates instead.
//
// The frequency comes from a sample rather than the whole buffer: at most
// about a megabyte, strided, which costs a fraction of the `memchr` that
// follows.  A small buffer -- the windows `db_api` scans are 0x60 bytes -- is
// not worth sampling, and its first fixed byte is as good as any.
constexpr size_t kSampleBytes = 1u << 20;
constexpr size_t kSampleFloor = 64u << 10;

size_t AnchorFor(uint8_t* base, size_t size, const Signature& sig) {
    const size_t n = sig.bytes.size();
    size_t first = n;
    for (size_t j = 0; j < n; ++j) {
        if (sig.mask[j] == 0xFF) {
            first = j;
            break;
        }
    }
    if (first == n || size < kSampleFloor) {
        return first;
    }

    size_t freq[256] = {0};
    const size_t stride = size > kSampleBytes ? size / kSampleBytes : 1;
    for (size_t i = 0; i < size; i += stride) {
        ++freq[base[i]];
    }

    size_t best = first;
    size_t best_freq = freq[sig.bytes[first]];
    for (size_t j = first + 1; j < n; ++j) {
        if (sig.mask[j] != 0xFF) {
            continue;
        }
        if (freq[sig.bytes[j]] < best_freq) {
            best_freq = freq[sig.bytes[j]];
            best = j;
        }
    }
    return best;
}

}  // namespace

bool Compile(const char* hex, Signature& out) {
    out.bytes.clear();
    out.mask.clear();

    for (const char* p = hex; *p;) {
        while (*p == ' ' || *p == '\t') ++p;
        if (!*p) break;

        if (p[0] == '?' && p[1] == '?') {
            out.bytes.push_back(0x00);
            out.mask.push_back(0x00);
            p += 2;
            continue;
        }

        const int hi = HexNibble(p[0]);
        const int lo = p[1] ? HexNibble(p[1]) : -1;
        if (hi < 0 || lo < 0) {
            return false;
        }
        out.bytes.push_back(static_cast<uint8_t>((hi << 4) | lo));
        out.mask.push_back(0xFF);
        p += 2;
    }

    return !out.bytes.empty();
}

bool CodeSection(uint8_t*& base, size_t& size) {
    // The host process image -- Waystone.exe, since that is what loaded us.
    uint8_t* module = reinterpret_cast<uint8_t*>(GetModuleHandleA(nullptr));
    if (!module) {
        return false;
    }

    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(module);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) {
        return false;
    }
    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS*>(module + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) {
        return false;
    }

    auto* section = IMAGE_FIRST_SECTION(nt);
    for (unsigned i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++section) {
        // 8 bytes, not NUL-terminated when the name is exactly 8 characters.
        if (memcmp(section->Name, ".text", 5) != 0) {
            continue;
        }
        base = module + section->VirtualAddress;
        // VirtualSize is the mapped size; SizeOfRawData can be larger and
        // would run the scan off the end of what the loader actually mapped.
        size = section->Misc.VirtualSize;
        return size != 0;
    }
    return false;
}

std::vector<size_t> Scan(uint8_t* base, size_t size, const Signature& sig) {
    std::vector<size_t> hits;

    const size_t n = sig.bytes.size();
    if (n == 0 || size < n || sig.mask.size() < n) {
        return hits;
    }

    const size_t last = size - n;  // the last offset at which the pattern fits

    // The scan is over every start position, but most starts can be rejected
    // by one byte rather than by the whole pattern.  `AnchorFor` picks a byte
    // the signature pins exactly (mask 0xFF) -- the least frequent one in this
    // buffer, when there is enough of it to sample -- and `memchr` finds the
    // only starts that can match.  It searches 16 or 32 bytes at a time, where
    // the loop it replaces looked at one.
    //
    // A partial mask cannot be used: `memchr` tests equality, and a masked
    // compare accepts more than one byte.  A signature with no 0xFF byte --
    // only wildcards, or only partial masks hand-built by a caller -- takes
    // the plain loop below, which is also what an all-wildcard signature needs
    // because every start position is a match.
    const size_t anchor = AnchorFor(base, size, sig);

    if (anchor == n) {
        for (size_t i = 0; i <= last; ++i) {
            size_t j = 0;
            for (; j < n; ++j) {
                const uint8_t m = sig.mask[j];
                if (m && ((base[i + j] ^ sig.bytes[j]) & m)) {
                    break;
                }
            }
            if (j == n) {
                hits.push_back(i);
            }
        }
        return hits;
    }

    const uint8_t needle = sig.bytes[anchor];
    for (size_t i = 0; i <= last;) {
        // A candidate start is in [i, last], so its anchor byte is somewhere
        // in [i + anchor, last + anchor].  That span is exactly the number of
        // candidates left, and computing it as `last - i + 1` keeps the
        // addition from ever naming a byte past the buffer.
        const size_t span = last - i + 1;
        const void* const found = memchr(base + i + anchor, needle, span);
        if (found == nullptr) {
            break;
        }
        const size_t at =
            static_cast<size_t>(static_cast<const uint8_t*>(found) - base) -
            anchor;

        size_t j = 0;
        for (; j < n; ++j) {
            if (j == anchor) {
                continue;  // already equal, by construction
            }
            const uint8_t m = sig.mask[j];
            if (m && ((base[at + j] ^ sig.bytes[j]) & m)) {
                break;
            }
        }
        if (j == n) {
            hits.push_back(at);
        }
        i = at + 1;
    }
    return hits;
}

uint8_t* Unique(uint8_t* base, size_t size, const char* sig, const char* name,
                const char* tool, std::string& error) {
    Signature compiled;
    if (!Compile(sig, compiled)) {
        error = std::string("the ") + name + " signature failed to compile "
                "(internal error)";
        return nullptr;
    }
    const std::vector<size_t> hits = Scan(base, size, compiled);
    if (hits.empty()) {
        error = std::string(name) + " signature not found -- the client layout "
                "has changed";
        if (tool != nullptr && tool[0] != '\0') {
            error += "; re-derive it with ";
            error += tool;
        }
        return nullptr;
    }
    if (hits.size() > 1) {
        error = std::string(name) + " signature is ambiguous (";
        error += std::to_string(hits.size());
        error += " matches); refusing to guess";
        return nullptr;
    }
    return base + hits[0];
}

}  // namespace pattern
