// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// Portable helpers: password redaction, FNV-1a, and the byte-shape predicates
// the runtime applies to a signature match before it trusts the site.
//
// Everything here is ordinary C++ with no Windows dependency, because the host
// tests drive exactly these functions.  The Windows half of the port decides
// *where* a site is; this half decides whether the bytes there are the shape
// the port expects.
#pragma once

#include <cstddef>
#include <cstdint>

namespace deeptrace {

// Case-insensitive prefix test.  The redactor in the reference walked the
// command line looking for "pass" anywhere, so this is deliberately not
// anchored to a word boundary.  The cost is over-redaction: "bypass thing"
// becomes "bypass *****".  Hiding one harmless word is the right trade when
// the alternative is leaving a password in a log.
bool StartsWithNoCase(const char* text, const char* prefix);

// Exact, case-insensitive comparison of two NUL-terminated strings.
bool EqualsNoCase(const char* a, const char* b);

// Masks password-like values in a command line, in place.
//
// A "pass"-prefixed token (including `password`) is followed by the value,
// separated by `=`, `:` or whitespace.  The value is overwritten with `*`
// while separators, quotes and the rest of the command line are left alone.
// An occurrence with no separator at all after it ("passphrase" at the end of
// the line) is left as it is, because there is no value to hide.
void RedactPassword(char* text);

uint32_t Fnv1a(const uint8_t* data, size_t size);

// Copies `raw[0..raw_size)` up to the first NUL into `out` as printable ASCII,
// replacing every byte outside 0x20..0x7E with '?'.  Stops at capacity-1 and
// always NUL-terminates.  This is the sanitization the AsyncFileReadWait path
// line applies to the client's own request path before logging it.
size_t SanitizeAsyncPath(const uint8_t* raw, size_t raw_size, char* out,
                         size_t capacity);

namespace sitechecks {

// The two table offsets the NetClient dispatch leaf writes:
//
//   48 63 C2                  movsxd rax, edx
//   4C 89 84 C1 <handler_off> mov [rcx+rax*8+handler_off], r8
//   4C 89 8C C1 <arg_off>     mov [rcx+rax*8+arg_off], r9
//   C3                        ret
//
// The MSVC-built WowClient64 emits a bounds guard in front of the same body:
//
//   81 FA <limit32>           cmp edx, limit
//   7D <rel8>                 jge <ret>          ; skip both stores
//   48 63 C2 ...              (the 20-byte body above)
//
// Both shapes are accepted.  For the bounded shape the branch must land
// exactly on the ret at offset 27 and the limit must be a plausible slot
// index, so a near miss is refused rather than decoded from a shifted body.
//
// Returns false with a human-readable reason on anything else.  The offsets
// are not compared against constants: they are what the release says they are,
// and the plausibility check below is what keeps a wrong leaf from being used.
struct DispatchLeaf {
    uint32_t handler_off = 0;
    uint32_t arg_off = 0;
    bool bounded = false;
};

bool DecodeDispatchLeaf(const uint8_t* leaf, size_t size, DispatchLeaf& out,
                        const char** why);

// A dispatch table whose slots are eight bytes is indexed by *slot*, not by
// byte offset, so both table offsets are eight-aligned in every shipped
// release.  The lower bound keeps offset 0 (the object's vtable) or a small
// field from being mistaken for a table; the spread bound rejects a leaf whose
// two operands are not two tables in the same object.
bool PlausibleOffsets(uint32_t handler_off, uint32_t arg_off,
                      const char** why);

// The 64-bit NetClient keeps netstate in the eight bytes immediately before
// the handler table (the Send path proves this independently by comparing the
// dword at <netclient>+offset against 5).  Refuses a handler offset that
// cannot have eight bytes before it.
bool DeriveNetstateOffset(uint32_t handler_off, uint32_t& netstate_off,
                          const char** why);

// The Warden sampler reads a critical section and a "last processed" counter
// that sit next to each other in the image's writable data.  They are not the
// same address and the distance is small (0x38 on Waystone, +0x68 / -0x308 on
// the v0.9.2 rebuilds), so a decoded pair that fails this is not the pair the
// reference sampled.
bool WardenGlobalsAdjacent(uintptr_t critsect, uintptr_t last_process_time,
                           const char** why);

}  // namespace sitechecks

}  // namespace deeptrace
