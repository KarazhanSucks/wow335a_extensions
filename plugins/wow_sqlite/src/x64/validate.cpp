// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// Runtime function-pointer-check widening for both x64 client families.
//
// The 64-bit clients validate every Lua C function pointer against the host's
// own .text before calling it.  A callback that lives in this DLL therefore
// fails the client's check unless the two cached .text bounds are widened.
// Waystone and WowClient64 share the same validator design (a different
// compiler shape of the same function, with the same fatal literal and the
// same pair of bounds cells).
//
// Every address and cell is derived at run time from the module's own headers
// and bytes:
//   * the literal `Invalid function pointer: %p` must occur exactly once in a
//     non-executable section;
//   * exactly one function in .text must reference it (the .pdata primary
//     extent is used as the function boundary);
//   * that function must load exactly one adjacent, 8-byte-aligned pair of
//     writable qwords;
//   * its prologue must be one of the two measured spellings.
// The bounds cells are then proved to hold the module's real .text range (or
// the already-widened values) before the write, the end is written first, and
// both values are read back.
#include "validate.h"

#include "validate_rules.h"

#include <windows.h>

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace wow_sqlite {
namespace validate {
namespace {

bool IsReadable(const void* p, size_t n) {
    if (p == nullptr || n == 0) {
        return false;
    }
    uintptr_t at = reinterpret_cast<uintptr_t>(p);
    const uintptr_t end = at + n;
    if (end < at) {
        return false;
    }
    while (at < end) {
        MEMORY_BASIC_INFORMATION info;
        if (VirtualQuery(reinterpret_cast<void*>(at), &info, sizeof(info)) == 0) {
            return false;
        }
        if (info.State != MEM_COMMIT ||
            (info.Protect & (PAGE_NOACCESS | PAGE_GUARD)) != 0) {
            return false;
        }
        const uintptr_t regionEnd =
            reinterpret_cast<uintptr_t>(info.BaseAddress) + info.RegionSize;
        if (regionEnd <= at) {
            return false;
        }
        at = regionEnd < end ? regionEnd : end;
    }
    return true;
}

bool IsWritable(const void* p, size_t n) {
    if (p == nullptr || n == 0) {
        return false;
    }
    uintptr_t at = reinterpret_cast<uintptr_t>(p);
    const uintptr_t end = at + n;
    if (end < at) {
        return false;
    }
    const DWORD writable = PAGE_READWRITE | PAGE_WRITECOPY |
                           PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;
    while (at < end) {
        MEMORY_BASIC_INFORMATION info;
        if (VirtualQuery(reinterpret_cast<void*>(at), &info, sizeof(info)) == 0) {
            return false;
        }
        if (info.State != MEM_COMMIT ||
            (info.Protect & (PAGE_NOACCESS | PAGE_GUARD)) != 0 ||
            (info.Protect & writable) == 0) {
            return false;
        }
        const uintptr_t regionEnd =
            reinterpret_cast<uintptr_t>(info.BaseAddress) + info.RegionSize;
        if (regionEnd <= at) {
            return false;
        }
        at = regionEnd < end ? regionEnd : end;
    }
    return true;
}

bool IsExecutable(const void* p, size_t n) {
    if (p == nullptr || n == 0) {
        return false;
    }
    uintptr_t at = reinterpret_cast<uintptr_t>(p);
    const uintptr_t end = at + n;
    if (end < at) {
        return false;
    }
    const DWORD executable = PAGE_EXECUTE | PAGE_EXECUTE_READ |
                             PAGE_EXECUTE_READWRITE |
                             PAGE_EXECUTE_WRITECOPY;
    while (at < end) {
        MEMORY_BASIC_INFORMATION info;
        if (VirtualQuery(reinterpret_cast<void*>(at), &info, sizeof(info)) == 0) {
            return false;
        }
        if (info.State != MEM_COMMIT ||
            (info.Protect & (PAGE_NOACCESS | PAGE_GUARD)) != 0 ||
            (info.Protect & executable) == 0) {
            return false;
        }
        const uintptr_t regionEnd =
            reinterpret_cast<uintptr_t>(info.BaseAddress) + info.RegionSize;
        if (regionEnd <= at) {
            return false;
        }
        at = regionEnd < end ? regionEnd : end;
    }
    return true;
}

struct Section {
    const IMAGE_SECTION_HEADER* header = nullptr;
    uint32_t rva = 0;
    uint32_t span = 0;
    uint8_t* begin = nullptr;
    bool writable = false;
    bool executable = false;
};

struct Module {
    uint8_t* base = nullptr;
    size_t size = 0;
    const IMAGE_NT_HEADERS* nt = nullptr;
    std::vector<Section> sections;
    const Section* text = nullptr;
    const Section* namedText = nullptr;
};

bool BuildModule(Module& out, std::string& error) {
    out = Module{};
    uint8_t* base = reinterpret_cast<uint8_t*>(GetModuleHandleA(nullptr));
    if (base == nullptr) {
        error = "the host module has no base address";
        return false;
    }
    const IMAGE_DOS_HEADER* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) {
        error = "the host module is not a PE image";
        return false;
    }
    const uint8_t* ntAt = base + dos->e_lfanew;
    if (!IsReadable(ntAt, sizeof(IMAGE_NT_HEADERS))) {
        error = "the host module's NT headers are not readable";
        return false;
    }
    const IMAGE_NT_HEADERS* nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(ntAt);
    if (nt->Signature != IMAGE_NT_SIGNATURE) {
        error = "the host module has no PE signature";
        return false;
    }
    out.base = base;
    out.nt = nt;
    out.size = nt->OptionalHeader.SizeOfImage;
    out.sections.reserve(nt->FileHeader.NumberOfSections);

    const IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
    for (unsigned i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++sec) {
        Section s;
        s.header = sec;
        s.rva = sec->VirtualAddress;
        s.span = sec->Misc.VirtualSize;
        if (s.span < sec->SizeOfRawData) {
            // The mapped section can be smaller than the raw data for a
            // writable tail that exists only in the file; keep the mapped
            // virtual size when it is stated, otherwise the raw size.
            if (s.span == 0) {
                s.span = sec->SizeOfRawData;
            }
        }
        if (s.rva >= out.size) {
            continue;
        }
        const size_t room = out.size - s.rva;
        if (s.span > room) {
            s.span = static_cast<uint32_t>(room);
        }
        if (s.span == 0) {
            continue;
        }
        s.begin = base + s.rva;
        s.writable = (sec->Characteristics & IMAGE_SCN_MEM_WRITE) != 0;
        s.executable = (sec->Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0;
        out.sections.push_back(s);
        const Section* stored = &out.sections.back();
        if (out.namedText == nullptr &&
            std::strncmp(reinterpret_cast<const char*>(sec->Name), ".text",
                         8) == 0) {
            out.namedText = stored;
        }
        if (out.text == nullptr && s.executable) {
            out.text = stored;
        }
    }
    if (out.namedText == nullptr) {
        error = "the host module has no section named .text";
        return false;
    }
    if (out.text == nullptr) {
        error = "the host module has no executable section";
        return false;
    }
    if (out.text->rva != out.namedText->rva) {
        error = "the first executable section is not .text";
        return false;
    }
    return true;
}

const Section* SectionAt(const Module& m, uint64_t rva, uint32_t length) {
    for (const Section& s : m.sections) {
        if (rva >= s.rva && rva < static_cast<uint64_t>(s.rva) + s.span &&
            length <= static_cast<uint64_t>(s.rva) + s.span - rva) {
            return &s;
        }
    }
    return nullptr;
}

bool IsRexW(uint8_t b) {
    return b == 0x48 || b == 0x4C || b == 0x49 || b == 0x4D;
}

bool IsWideRipOpcode(uint8_t b) {
    return b == 0x8B || b == 0x89 || b == 0x8D || b == 0x3B || b == 0x39;
}

int32_t ReadI32(const uint8_t* p) {
    int32_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

std::string Hex(uint64_t v) {
    char buf[32];
    std::snprintf(buf, sizeof(buf), "%llX",
                  static_cast<unsigned long long>(v));
    return buf;
}

// The exception-directory reader: a function is the union of every range whose
// unwind chain resolves to the same primary BeginAddress.
struct ExtentReader {
    const Module* module = nullptr;
    const IMAGE_RUNTIME_FUNCTION_ENTRY* table = nullptr;
    size_t count = 0;
    bool ready = false;
    std::string error;

    bool Build(const Module& m) {
        module = &m;
        const IMAGE_DATA_DIRECTORY& dir =
            m.nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
        if (dir.VirtualAddress == 0 || dir.Size < sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY)) {
            error = "the host module has no .pdata exception directory";
            return false;
        }
        if (dir.Size % sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY) != 0) {
            error = "the .pdata size is not a multiple of a runtime function entry";
            return false;
        }
        const Section* s = SectionAt(m, dir.VirtualAddress, dir.Size);
        if (s == nullptr || s->executable) {
            error = "the .pdata directory is not in a readable data section";
            return false;
        }
        const uint8_t* at = m.base + dir.VirtualAddress;
        if (!IsReadable(at, dir.Size)) {
            error = "the .pdata table is not readable";
            return false;
        }
        table = reinterpret_cast<const IMAGE_RUNTIME_FUNCTION_ENTRY*>(at);
        count = dir.Size / sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY);
        ready = true;
        return true;
    }

    bool FindRange(uint32_t rva, size_t& out) const {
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

    bool PrimaryOf(size_t index, uint32_t& primary) const {
        for (int hop = 0; hop < 64; ++hop) {
            const IMAGE_RUNTIME_FUNCTION_ENTRY& entry = table[index];
            const uint32_t unwindRva = entry.UnwindInfoAddress;
            if (unwindRva > module->size ||
                module->size - unwindRva < 4) {
                return false;
            }
            const uint8_t* info = module->base + unwindRva;
            if (!IsReadable(info, 4)) {
                return false;
            }
            if (((info[0] >> 3) & 4) == 0) {  // UNW_FLAG_CHAININFO
                primary = entry.BeginAddress;
                return true;
            }
            const uint32_t chained =
                unwindRva + 4 + 2 * ((static_cast<uint32_t>(info[2]) + 1) & ~1u);
            if (chained > module->size || module->size - chained < 4) {
                return false;
            }
            const uint8_t* chainedAt = module->base + chained;
            if (!IsReadable(chainedAt, sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY))) {
                return false;
            }
            const uint32_t next =
                reinterpret_cast<const IMAGE_RUNTIME_FUNCTION_ENTRY*>(chainedAt)
                    ->BeginAddress;
            size_t at = 0;
            if (!FindRange(next, at) || table[at].BeginAddress != next) {
                return false;
            }
            index = at;
        }
        return false;
    }

    bool Extent(uint32_t rva, uint32_t& begin, uint32_t& end,
                std::string& why) const {
        if (!ready) {
            why = error;
            return false;
        }
        size_t index = 0;
        if (!FindRange(rva, index)) {
            why = "the validator reference is not inside any .pdata function";
            return false;
        }
        uint32_t primary = 0;
        if (!PrimaryOf(index, primary)) {
            why = "the validator's .pdata unwind chain could not be followed";
            return false;
        }
        uint32_t lo = table[index].BeginAddress;
        uint32_t hi = table[index].EndAddress;
        for (size_t i = 0; i < count; ++i) {
            uint32_t p = 0;
            if (!PrimaryOf(i, p) || p != primary) {
                continue;
            }
            lo = std::min<uint32_t>(lo, static_cast<uint32_t>(table[i].BeginAddress));
            hi = std::max<uint32_t>(hi, static_cast<uint32_t>(table[i].EndAddress));
        }
        if (hi <= lo) {
            why = "the validator's .pdata extent is empty";
            return false;
        }
        begin = lo;
        end = hi;
        return true;
    }
};

bool PrologueMatches(const uint8_t* p, size_t length) {
    if (length >= 6 && p[0] == rules::kWayProloguePrefix) {
        for (uint8_t push : rules::kWayProloguePushes) {
            if (p[1] == push &&
                std::memcmp(p + 2, rules::kWayPrologueFrame,
                            sizeof(rules::kWayPrologueFrame)) == 0) {
                return true;
            }
        }
    }
    if (length >= sizeof(rules::kJitPrologue) &&
        std::memcmp(p, rules::kJitPrologue, sizeof(rules::kJitPrologue)) == 0) {
        return true;
    }
    return false;
}

}  // namespace

bool Resolve(Targets& out, std::string& error) {
    out = Targets{};
    Module m;
    if (!BuildModule(m, error)) {
        return false;
    }

    // 1 -- the literal, exactly once across the non-executable sections.
    const std::string literal(rules::kLiteral);
    struct LiteralHit { const Section* section; const uint8_t* at; uint32_t rva; };
    std::vector<LiteralHit> literals;
    for (const Section& s : m.sections) {
        if (s.executable) {
            continue;
        }
        // Discardable sections (`.reloc`) are not needed for the literal and
        // may be trimmed under memory pressure; an unreadable one is skipped
        // rather than turning into a false refusal.
        if ((s.header->Characteristics & IMAGE_SCN_MEM_DISCARDABLE) != 0) {
            continue;
        }
        if (!IsReadable(s.begin, s.span)) {
            continue;
        }
        const uint8_t* data = s.begin;
        for (size_t i = 0; i + literal.size() <= s.span; ++i) {
            if (data[i] != static_cast<uint8_t>(literal[0])) {
                continue;
            }
            if (std::memcmp(data + i, literal.data(), literal.size()) == 0) {
                literals.push_back(
                    LiteralHit{&s, data + i, static_cast<uint32_t>(s.rva + i)});
            }
        }
    }
    if (literals.empty()) {
        error = "the validator literal was not found in any non-executable "
                "section";
        return false;
    }
    if (literals.size() > 1) {
        error = "the validator literal occurs more than once (" +
                std::to_string(literals.size()) + " times)";
        return false;
    }
    const uint32_t literalRva = literals[0].rva;

    // 2 -- every RIP-relative reference to it in .text, and the one function
    // that contains them.
    const Section* text = m.text;
    const uint8_t* textData = text->begin;
    std::vector<uint32_t> refs;
    for (size_t i = 0; i + 7 <= text->span; ++i) {
        if (!IsRexW(textData[i]) || !IsWideRipOpcode(textData[i + 1]) ||
            (textData[i + 2] & 0xC7) != 0x05) {
            continue;
        }
        const int64_t target =
            static_cast<int64_t>(text->rva + i + 7) + ReadI32(textData + i + 3);
        if (target == static_cast<int64_t>(literalRva)) {
            refs.push_back(text->rva + static_cast<uint32_t>(i));
        }
    }
    if (refs.empty()) {
        error = "no instruction in .text references the validator literal";
        return false;
    }

    ExtentReader reader;
    if (!reader.Build(m)) {
        error = reader.error;
        return false;
    }
    uint32_t fnBegin = 0;
    uint32_t fnEnd = 0;
    bool haveFunction = false;
    for (uint32_t ref : refs) {
        uint32_t begin = 0;
        uint32_t end = 0;
        std::string why;
        if (!reader.Extent(ref, begin, end, why)) {
            error = why;
            return false;
        }
        if (!haveFunction) {
            fnBegin = begin;
            fnEnd = end;
            haveFunction = true;
        } else if (begin != fnBegin || end != fnEnd) {
            error = "the validator literal is referenced from more than one "
                    "function";
            return false;
        }
    }
    if (fnBegin < text->rva || fnEnd > text->rva + text->span ||
        fnEnd <= fnBegin) {
        error = "the validator's .pdata extent is outside .text";
        return false;
    }
    const uint8_t* fn = m.base + fnBegin;
    const size_t fnLength = fnEnd - fnBegin;
    if (!PrologueMatches(fn, fnLength)) {
        error = "the function referencing the validator literal does not have "
                "the measured prologue";
        return false;
    }

    // 3 -- the one adjacent, aligned pair of writable qwords it loads.
    std::vector<uint32_t> loads;
    for (size_t i = 0; i + 7 <= fnLength; ++i) {
        const uint8_t* p = fn + i;
        if (!IsRexW(p[0]) || p[1] != 0x8B || (p[2] & 0xC7) != 0x05) {
            continue;
        }
        const int64_t target =
            static_cast<int64_t>(fnBegin + i + 7) + ReadI32(p + 3);
        if (target < 0 || target >= static_cast<int64_t>(m.size)) {
            continue;
        }
        const uint32_t targetRva = static_cast<uint32_t>(target);
        if ((targetRva & 7u) != 0) {
            continue;
        }
        const Section* s = SectionAt(m, targetRva, 8);
        if (s == nullptr || !s->writable || s->executable) {
            continue;
        }
        loads.push_back(targetRva);
    }
    std::sort(loads.begin(), loads.end());
    loads.erase(std::unique(loads.begin(), loads.end()), loads.end());
    std::vector<uint32_t> pairs;
    for (uint32_t q : loads) {
        if (std::binary_search(loads.begin(), loads.end(), q + 8)) {
            const Section* a = SectionAt(m, q, 8);
            const Section* b = SectionAt(m, q + 8, 8);
            if (a != nullptr && a == b) {
                pairs.push_back(q);
            }
        }
    }
    if (pairs.size() != 1) {
        error = "found " + std::to_string(pairs.size()) +
                " adjacent loaded writable qword pair(s) in the validator, "
                "expected one";
        return false;
    }

    out.function = const_cast<uint8_t*>(fn);
    out.cellA = reinterpret_cast<uint64_t*>(m.base + pairs[0]);
    out.cellB = reinterpret_cast<uint64_t*>(m.base + pairs[0] + 8);
    return true;
}

bool Widen(const Targets& targets, std::string& error) {
    if (targets.function == nullptr || targets.cellA == nullptr ||
        targets.cellB == nullptr) {
        error = "the validator targets are null";
        return false;
    }
    Module m;
    if (!BuildModule(m, error)) {
        return false;
    }
    if (m.nt->OptionalHeader.ImageBase !=
        static_cast<uint64_t>(reinterpret_cast<uintptr_t>(m.base))) {
        error = "the host's in-memory ImageBase is not its load address";
        return false;
    }
    const IMAGE_SECTION_HEADER* namedText = m.namedText->header;
    const uint64_t expectedStart =
        static_cast<uint64_t>(reinterpret_cast<uintptr_t>(m.base)) +
        namedText->VirtualAddress;
    const uint64_t expectedEnd = expectedStart + namedText->Misc.VirtualSize;
    if (!IsExecutable(targets.function, 1)) {
        error = "the resolved validator function is not executable";
        return false;
    }
    if (!IsWritable(targets.cellA, 8) || !IsWritable(targets.cellB, 8)) {
        error = "the validator bounds cells are not writable";
        return false;
    }

    volatile uint64_t* const va = targets.cellA;
    volatile uint64_t* const vb = targets.cellB;
    uint64_t x = *va;
    uint64_t y = *vb;
    if (x == 0 || y == 0) {
        // Ask the client to populate its own bounds rather than writing a
        // range of our own; the comparison below then proves the cells are the
        // validator's and that the expected .text range agrees with it.
        using ValidateFn = void (*)(const void*);
        reinterpret_cast<ValidateFn>(targets.function)(
            reinterpret_cast<const void*>(
                static_cast<uintptr_t>(expectedStart)));
        x = *va;
        y = *vb;
    }

    if ((x == rules::kWidenedStart && y == rules::kWidenedEnd) ||
        (y == rules::kWidenedStart && x == rules::kWidenedEnd)) {
        return true;  // already widened by an earlier load
    }

    volatile uint64_t* start = nullptr;
    volatile uint64_t* end = nullptr;
    if (x == expectedStart && y == expectedEnd) {
        start = va;
        end = vb;
    } else if (y == expectedStart && x == expectedEnd) {
        start = vb;
        end = va;
    } else {
        error = "the validator bounds cells hold " + Hex(x) + " / " + Hex(y) +
                ", not the module's .text range " + Hex(expectedStart) + ".." +
                Hex(expectedEnd);
        return false;
    }

    // Write the end first: the client recomputes the pair only when either
    // member is zero, and while the start still holds its real value a
    // concurrent check accepts everything the finished write accepts above
    // .text without recomputing over the write.
    *end = rules::kWidenedEnd;
    *start = rules::kWidenedStart;
    if (*start != rules::kWidenedStart || *end != rules::kWidenedEnd) {
        error = "the widened validator bounds did not read back (" + Hex(*start) +
                " / " + Hex(*end) + ")";
        return false;
    }
    return true;
}

}  // namespace validate
}  // namespace wow_sqlite
