// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// The image, as the client layer needs to see it.
//
// `pattern::CodeSection` answers where `.text` is, which is all a signature scan
// needs.  Binding a *global* needs two more things it does not:
//
//   * whether an address a displacement named is inside the image at all -- a
//     displacement read out of the middle of an instruction can point anywhere,
//     including at nothing; and
//   * whether it is writable, non-executable data, because an object the client
//     constructs for itself at run time lives in a section that has to be
//     writable, and a `.rdata` "global" would be somebody else's constant.
//
// Both walk the module's own headers rather than testing a section *name*, so
// they hold whatever the linker called things -- which matters here, because
// the three sections involved are `.rdata`, `.data` and `.text` on the PE
// releases measured and nothing guarantees those names.
//
// These four functions began inside db_api.cpp's anonymous namespace, which was
// the right place while one file was the only caller.  Class D's three modules
// all need them, and a second copy of a section test is a second thing that can
// disagree about what "writable" means -- in a check whose whole job is to
// refuse addresses that are plausible and wrong.
#pragma once

#include <windows.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <vector>

namespace image {

// The host module's base -- the client's, since this code runs inside it.
inline const uint8_t* Base() {
    return reinterpret_cast<const uint8_t*>(GetModuleHandleA(nullptr));
}

// The host's NT headers, or null if this is not a PE image at all.
inline const IMAGE_NT_HEADERS* NtHeaders() {
    const uint8_t* base = Base();
    if (base == nullptr) {
        return nullptr;
    }
    const IMAGE_DOS_HEADER* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) {
        return nullptr;
    }
    const uint8_t* nt = base + dos->e_lfanew;
    if (reinterpret_cast<const IMAGE_NT_HEADERS*>(nt)->Signature !=
        IMAGE_NT_SIGNATURE) {
        return nullptr;
    }
    return reinterpret_cast<const IMAGE_NT_HEADERS*>(nt);
}

// True when [p, p + n) is inside the image's mapped range.
//
// Read before every unchecked dereference of an address a displacement named,
// because at that point all the image has said is that *something* is there.
//
// The lower bound is tested and the upper one is *arithmetic*, which is the
// whole reason this is written as a subtraction: `end - q` alone answers the
// question for every `q` at or below `end`, and for a `q` beyond it the
// subtraction underflows to a size_t so large that everything is "within" it.
// An upper-bound test is therefore not redundant with it -- it is the only
// thing standing between this function and its one wrong answer, and the caller
// it protects is `Text`, which would otherwise walk `cap` bytes forward from an
// address past the image.  (Step 5b is what noticed: the usage-string check
// makes both calls with an address read out of a `lea`, which is the exact
// input this is for.)
inline bool InImage(const void* p, size_t n) {
    const uint8_t* base = Base();
    const IMAGE_NT_HEADERS* nt = NtHeaders();
    if (base == nullptr || nt == nullptr) {
        return false;
    }
    const uint8_t* q = static_cast<const uint8_t*>(p);
    const uint8_t* const end = base + nt->OptionalHeader.SizeOfImage;
    if (q < base || q > end) {
        return false;
    }
    return n <= static_cast<size_t>(end - q);
}

inline bool InImage(const void* p) { return InImage(p, 1); }

// True when `p` names writable, non-executable bytes.
inline bool InWritableData(const void* p) {
    const uint8_t* base = Base();
    const IMAGE_NT_HEADERS* nt = NtHeaders();
    if (base == nullptr || nt == nullptr || !InImage(p)) {
        return false;
    }
    const IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
    for (unsigned i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++sec) {
        size_t span = sec->Misc.VirtualSize;
        if (sec->SizeOfRawData > span) {
            span = sec->SizeOfRawData;
        }
        const uint8_t* start = base + sec->VirtualAddress;
        if (static_cast<const uint8_t*>(p) < start ||
            static_cast<const uint8_t*>(p) >= start + span) {
            continue;
        }
        return (sec->Characteristics & IMAGE_SCN_MEM_WRITE) != 0 &&
               (sec->Characteristics & IMAGE_SCN_MEM_EXECUTE) == 0;
    }
    return false;
}

// There was an `InReadOnlyData` here, written for `itemapi`'s table of 29
// pointers, and it is gone rather than unused: the table is in `.data`, so the
// test refused a client that was right.  The worry it was meant to answer -- that
// checking 29 entries at resolve time says nothing about them afterwards -- is
// answered by `itemapi` copying them, which holds whatever the client does to its
// own array, and which read-only data would only have held until it didn't.
//
// The NUL-terminated text at `p`, or null when `p` does not name a string this
// port is willing to read.
//
// Every string the client hands the plugin is checked with this before it is
// compared, and the bound is the point rather than the length: a pointer read
// out of a global the plugin has not proven anything about yet is exactly the case
// where a `strcmp` would fault on a length that is not there.  `cap` is how many
// bytes are worth reading -- a comparison only ever needs as many as the text it
// is comparing against.
inline const char* Text(const void* p, size_t cap) {
    if (p == nullptr || cap == 0 || !InImage(p, cap)) {
        return nullptr;
    }
    const char* const text = static_cast<const char*>(p);
    for (size_t i = 0; i < cap; ++i) {
        if (text[i] == '\0') {
            return text;
        }
    }
    return nullptr;  // no terminator within the bound: not that string
}

// The exception directory, read the way a reader of it has to.
namespace detail {

// UNWIND_INFO's first four bytes are Version:3 then Flags:5, the size of the
// prologue, and the count of USHORT unwind codes that follow.  This is the one
// flag bit of the five that matters here; winnt.h spells the same value without
// the `UNWIND_INFO` struct it belongs to.
constexpr uint8_t kUnwindChainInfo = 0x4;

// How many hops a chain may take before it is a table this code does not
// understand.  The chains measured are one or two links long.
constexpr int kMaxChainHops = 64;

// The index of the range containing `rva`, by binary search over a table the
// loader requires to be sorted by BeginAddress -- and then checked for
// containment, because sortedness is what makes the search *fast*, not what
// makes it right.  This is the same bargain `pattern::Unique` makes with a
// signature: the search is a way to find a candidate, and the check is what
// decides whether the candidate is the answer.
inline bool FindRange(const IMAGE_RUNTIME_FUNCTION_ENTRY* table, size_t count,
                      uint32_t rva, size_t& out) {
    size_t lo = 0;
    size_t hi = count;
    while (lo < hi) {
        const size_t mid = lo + (hi - lo) / 2;
        if (table[mid].BeginAddress > rva) {
            hi = mid;
        } else {
            lo = mid + 1;
        }
    }
    if (lo == 0 || rva < table[lo - 1].BeginAddress ||
        rva >= table[lo - 1].EndAddress) {
        return false;
    }
    out = lo - 1;
    return true;
}

// The BeginAddress of the function `table[index]` is a range of.
//
// The chain is a linked list through the unwind info and it is *not*
// monotonic: on build-6 one of them walks 0x9294b -> 0x92a40 -> 0x928c0, a
// hop forward before the hop back.  Hence the hop count rather than a direction
// test, and no visited set -- a cycle would be a corrupt table, and the thing
// that happens then is that this refuses.
inline bool PrimaryOf(const uint8_t* base, const uint8_t* limit,
                      const IMAGE_RUNTIME_FUNCTION_ENTRY* table, size_t count,
                      size_t index, uint32_t& primary) {
    const size_t size = static_cast<size_t>(limit - base);
    for (int hop = 0; hop < kMaxChainHops; ++hop) {
        const uint32_t unwind = table[index].UnwindInfoAddress;
        if (size < 4 || unwind > size - 4) {
            return false;
        }
        const uint8_t* const info = base + unwind;
        if ((info[0] >> 3 & kUnwindChainInfo) == 0) {
            primary = table[index].BeginAddress;
            return true;
        }
        // The chained RUNTIME_FUNCTION sits past the unwind-code array, which
        // is USHORTs padded to an even count.  Measured over this release's
        // 13589 chained ranges: the padding changes the answer for the 6 whose
        // count is odd, and for all 6 the unpadded offset names something that
        // is not a range at all.
        const size_t chained =
            unwind + 4 + 2 * ((static_cast<uint32_t>(info[2]) + 1) & ~1u);
        if (chained > size ||
            size - chained < sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY)) {
            return false;
        }
        const uint32_t next =
            reinterpret_cast<const IMAGE_RUNTIME_FUNCTION_ENTRY*>(base + chained)
                ->BeginAddress;
        size_t at = 0;
        if (!FindRange(table, count, next, at) ||
            table[at].BeginAddress != next) {
            return false;
        }
        index = at;
    }
    return false;
}

}  // namespace detail

// The half-open range of a function.
struct Extent {
    const uint8_t* begin = nullptr;
    const uint8_t* end = nullptr;
};

// The exception-directory reader, and its answer for every range.
//
// The query is not cheap to answer by walking the table: `count` is 33,847 on
// build-6, each entry's chain costs a binary search per hop, and the union of
// the ranges sharing a primary is a second pass over all 33,847.  The old body
// did that on every call, and `Resolve` calls it tens of times -- once per
// bound function, per module.  What makes the repetition pointless is that the
// table and the unwind info are the image itself: they do not change for the
// life of the process.
//
// So the reader walks the table once, on construction, and stores for each
// range the merged extent of the function that range belongs to.  A query is
// then `FindRange` -- already O(log count) -- plus two array reads.  The merge
// is the same one the old body performed, including its two refusals: a chain
// that cannot be read is skipped as another function's statement, and a
// function whose union is empty or past the image is refused.  The one thing
// this cannot notice is a table rewritten in place after construction; the
// loader does not do that, and a fixture that needs to move a range makes a
// new reader.
//
// The cache holds no copied unwind bytes and no absolute address, so nothing
// in it can outlive the module; `Read` answers in the caller's address space.
class ExtentReader {
   public:
    // The process image -- what `FunctionExtent` uses.
    ExtentReader() {
        const uint8_t* base = Base();
        const IMAGE_NT_HEADERS* nt = NtHeaders();
        if (base == nullptr || nt == nullptr) {
            return;
        }
        const uint8_t* const limit = base + nt->OptionalHeader.SizeOfImage;
        const IMAGE_DATA_DIRECTORY& dir =
            nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
        if (dir.VirtualAddress == 0 ||
            dir.Size < sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY)) {
            return;
        }
        const uint8_t* const table_at = base + dir.VirtualAddress;
        if (table_at < base || limit - table_at < dir.Size) {
            return;
        }
        base_ = base;
        limit_ = limit;
        table_ = reinterpret_cast<const IMAGE_RUNTIME_FUNCTION_ENTRY*>(table_at);
        count_ = dir.Size / sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY);
        Build();
    }

    // An image the caller describes.  Tests use this with a synthetic table;
    // a release tool can use it with a mapped file, where `GetModuleHandle`
    // would name the tool rather than the client.
    ExtentReader(const uint8_t* base, const uint8_t* limit,
                 const IMAGE_RUNTIME_FUNCTION_ENTRY* table, size_t count)
        : base_(base), limit_(limit), table_(table), count_(count) {
        if (base_ != nullptr && limit_ != nullptr && table_ != nullptr &&
            limit_ > base_) {
            Build();
        }
    }

    bool Read(const void* p, Extent& out) const {
        if (base_ == nullptr || table_ == nullptr || p == nullptr) {
            return false;
        }
        const uint8_t* const q = static_cast<const uint8_t*>(p);
        if (q < base_ || q >= limit_) {
            return false;
        }

        size_t index = 0;
        if (!detail::FindRange(table_, count_,
                               static_cast<uint32_t>(q - base_), index)) {
            return false;
        }
        if (index >= readable_.size() || !readable_[index]) {
            return false;
        }

        const uint32_t begin = begin_[index];
        const uint32_t end = end_[index];
        if (end <= begin ||
            static_cast<size_t>(limit_ - base_) < static_cast<size_t>(end)) {
            return false;
        }
        out.begin = base_ + begin;
        out.end = base_ + end;
        return true;
    }

   private:
    // One range's primary and its table index, sorted by primary so the
    // ranges of one function are adjacent.
    struct Group {
        uint32_t primary;
        size_t index;
    };

    void Build() {
        begin_.assign(count_, 0);
        end_.assign(count_, 0);
        readable_.assign(count_, 0);

        std::vector<Group> groups;
        groups.reserve(count_);
        for (size_t i = 0; i < count_; ++i) {
            uint32_t primary = 0;
            if (detail::PrimaryOf(base_, limit_, table_, count_, i, primary)) {
                groups.push_back({primary, i});
            }
        }
        std::sort(groups.begin(), groups.end(),
                  [](const Group& a, const Group& b) {
                      if (a.primary != b.primary) {
                          return a.primary < b.primary;
                      }
                      return a.index < b.index;
                  });

        for (size_t at = 0; at < groups.size();) {
            size_t stop = at + 1;
            while (stop < groups.size() &&
                   groups[stop].primary == groups[at].primary) {
                ++stop;
            }

            // The primary's own range is in the group and resolves to itself,
            // so `begin` is its BeginAddress.  Starting the union there is
            // what the per-call loop did; the minimum is kept anyway because
            // a chained range is allowed to sit before its primary.
            uint32_t begin = groups[at].primary;
            uint32_t end = 0;
            for (size_t k = at; k < stop; ++k) {
                const IMAGE_RUNTIME_FUNCTION_ENTRY& range =
                    table_[groups[k].index];
                if (range.BeginAddress < begin) {
                    begin = range.BeginAddress;
                }
                if (range.EndAddress > end) {
                    end = range.EndAddress;
                }
            }

            const bool sane =
                end > begin &&
                static_cast<size_t>(limit_ - base_) >= static_cast<size_t>(end);
            if (sane) {
                for (size_t k = at; k < stop; ++k) {
                    const size_t index = groups[k].index;
                    begin_[index] = begin;
                    end_[index] = end;
                    readable_[index] = 1;
                }
            }
            at = stop;
        }
    }

    const uint8_t* base_ = nullptr;
    const uint8_t* limit_ = nullptr;
    const IMAGE_RUNTIME_FUNCTION_ENTRY* table_ = nullptr;
    size_t count_ = 0;
    std::vector<uint32_t> begin_;
    std::vector<uint32_t> end_;
    std::vector<uint8_t> readable_;
};

// The function containing `p`, or false when the image does not say.
//
// A check that reads a function *body* needs this and cannot work it out from
// the body.  A `C3` byte is a byte: `hideHighlightType` carries one inside a
// `cmp rax, rbx` operand 0x2d bytes in, which is where the first attempt at
// bounding these two functions cut one of them short, and it is why that bound
// was a scan for the first `ret` rather than a window.  A window has the
// mirror-image problem -- long enough for the 0xcb-byte `showHighlightType` and
// it reads past the 0x86-byte `hideHighlightType` on three of the four releases
// this plugin tracks.  The exception directory has neither problem, because it is
// the client's own statement about itself rather than an inference from bytes.
//
// The table is not one entry per function.  MSVC emits a body as several
// ranges, each with its own RUNTIME_FUNCTION, and every range after the first
// carries UNW_FLAG_CHAININFO in its UNWIND_INFO naming the first as its
// primary, so the function is the *union* of the ranges that resolve to the
// same primary.  Measured over the releases in `waystone releases/`:
// build-6 has 33847 ranges over 20258 functions, every function's ranges
// tiling its extent with no gap and no overlap, and no range's primary after
// it.  Merging merely *adjacent* entries instead is what the same measurement
// rules out -- 1350 of that release's 14939 adjacent pairs have different
// primaries, so such a bound would grow a neighbour on one pair in eleven.
//
// Not free of assumptions, and the two it makes are checked where it is used:
// that a function's last range ends on its `ret`, and that the range begins
// where a pattern independently says the function begins.
inline bool FunctionExtent(const void* p, Extent& out) {
    // Built once, on the first query, and read-only afterwards.  The
    // construction cost is one pass over the table; the alternative was that
    // pass on every call, which is what `ModuleInitialize` was paying for.
    static const ExtentReader host;
    return host.Read(p, out);
}

}  // namespace image
