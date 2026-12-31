// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// Runtime resolution and structural verification of every client site.
// See sites.h for the contract.  All patterns and offsets live in
// site_patterns.h.
#include "sites.h"

#include "pattern.h"
#include "site_patterns.h"

#include <windows.h>

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace wow_sqlite {
namespace {

struct Variant {
    Family family;
    const char* sig;
};

struct ScanHit {
    Family family = Family::None;
    uint8_t* site = nullptr;
    bool detoured = false;
    int variant = -1;
};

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

bool IsWritableData(const void* p, size_t n) {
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
            (info.Protect & writable) == 0 ||
            (info.Protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ |
                             PAGE_EXECUTE_READWRITE |
                             PAGE_EXECUTE_WRITECOPY)) != 0) {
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

int32_t ReadI32(const uint8_t* p) {
    int32_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

uint32_t ReadU32(const uint8_t* p) {
    uint32_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

bool InRange(const uint8_t* base, size_t size, const uint8_t* p, size_t n) {
    if (base == nullptr || p == nullptr || p < base) {
        return false;
    }
    const uintptr_t off = static_cast<uintptr_t>(p - base);
    return off <= size && n <= size - off;
}

// Drop `count` byte tokens from the front of a hex signature string.
const char* SkipTokens(const char* sig, size_t count) {
    const char* p = sig;
    for (size_t i = 0; i < count; ++i) {
        while (*p == ' ' || *p == '\t') {
            ++p;
        }
        if (!*p) {
            return p;
        }
        // A token is either "??" or two hex digits.
        if (p[0] == '?' && p[1] == '?') {
            p += 2;
        } else if (p[0] && p[1]) {
            p += 2;
        } else {
            return "";
        }
    }
    while (*p == ' ' || *p == '\t') {
        ++p;
    }
    return p;
}

bool PrefixMatchesDetour(const uint8_t* entry, int kind) {
    switch (kind) {
        case 0:  // E9 rel32
            return entry[0] == 0xE9;
        case 1:  // FF 25 disp32
            return entry[0] == 0xFF && entry[1] == 0x25;
        case 2:  // EB rel8
            return entry[0] == 0xEB;
        case 3:  // push imm32; ret
            return entry[0] == 0x68 && entry[5] == 0xC3;
        default:
            return false;
    }
}

bool DetourPrefixLength(int kind) {
    switch (kind) {
        case 0: return 5;
        case 1: return 6;
        case 2: return 2;
        case 3: return 6;
        default: return 0;
    }
}

// A client mod (Lua fast paths, etc.) can detour a Lua C API entry with a jump
// at its entry.  The address is still the same ABI.  Accept the common detour
// prologues only when the remainder of the shipped signature matches uniquely
// and the entry bytes are one of those prologues; arbitrary bytes are refused.
bool TryDetoured(const uint8_t* text, size_t size, const char* sig,
                 Family family, std::vector<ScanHit>& hits, std::string& error) {
    for (int kind = 0; kind < 4; ++kind) {
        const int prefixLen = DetourPrefixLength(kind);
        const char* suffix = SkipTokens(sig, static_cast<size_t>(prefixLen));
        if (suffix == nullptr || *suffix == '\0') {
            continue;
        }
        pattern::Signature compiled;
        if (!pattern::Compile(suffix, compiled)) {
            error = "a detour suffix signature failed to compile (internal error)";
            return false;
        }
        const std::vector<size_t> found = pattern::Scan(
            const_cast<uint8_t*>(text), size, compiled);
        for (size_t off : found) {
            if (off < static_cast<size_t>(prefixLen)) {
                continue;
            }
            const size_t entryOff = off - static_cast<size_t>(prefixLen);
            const uint8_t* entry = text + entryOff;
            if (!InRange(text, size, entry, static_cast<size_t>(prefixLen))) {
                continue;
            }
            if (!PrefixMatchesDetour(entry, kind)) {
                continue;
            }
            bool targetOk = true;
            if (kind == 0) {
                const int64_t target = reinterpret_cast<intptr_t>(entry + 5) +
                                       ReadI32(entry + 1);
                targetOk = IsExecutable(reinterpret_cast<const void*>(target), 1);
            } else if (kind == 1) {
                const int64_t slot = reinterpret_cast<intptr_t>(entry + 6) +
                                     ReadI32(entry + 2);
                targetOk = IsReadable(reinterpret_cast<const void*>(slot), sizeof(void*));
            } else if (kind == 2) {
                const int8_t rel = static_cast<int8_t>(entry[1]);
                const int64_t target = reinterpret_cast<intptr_t>(entry + 2) + rel;
                targetOk = IsExecutable(reinterpret_cast<const void*>(target), 1);
            }
            if (!targetOk) {
                continue;
            }
            hits.push_back(ScanHit{family,
                                   const_cast<uint8_t*>(entry), true, -1});
        }
    }
    return true;
}

// FrameScript_RegisterFunction can carry two stacked five-byte detours:
// another plugin may own the entry (bytes 0-4), and a second may hook the
// intact +5 continuation (`push rdi; sub rsp,0x20`, bytes 5-9) when the
// entry is already claimed.  Both families' functions share the same ten-byte
// prologue, so the body from +0xa is intact in every combination (none, one
// detour, or both).  Match the body suffix uniquely and check each of the two
// five-byte chunks is either the measured prologue bytes or a valid E9
// detour to executable memory.
bool TryChainedRegister(const uint8_t* text, size_t size, Family family,
                        ScanHit& out, std::string& error) {
    const char* full = family == Family::LuaJit ? sig::kJitRegisterFunction
                                                : sig::kWayRegisterFunction;
    const char* suffix = SkipTokens(full, 10);
    if (!suffix || *suffix == '\0') {
        error = "FrameScript_RegisterFunction: internal signature error";
        return false;
    }
    pattern::Signature compiled;
    if (!pattern::Compile(suffix, compiled)) {
        error = "FrameScript_RegisterFunction: chained suffix signature failed "
                "to compile";
        return false;
    }
    const std::vector<size_t> found =
        pattern::Scan(const_cast<uint8_t*>(text), size, compiled);
    if (found.size() != 1) {
        error = "FrameScript_RegisterFunction: chained body matched " +
                std::to_string(found.size()) +
                " places across its measured spellings; refusing to guess";
        return false;
    }
    const size_t bodyOff = found[0];
    if (bodyOff < 10) {
        error = "FrameScript_RegisterFunction: chained body hit precedes its "
                "prologue";
        return false;
    }
    uint8_t* entry = const_cast<uint8_t*>(text) + bodyOff - 10;
    if (!InRange(text, size, entry, 10)) {
        error = "FrameScript_RegisterFunction: chained entry is outside .text";
        return false;
    }
    static const uint8_t kFirst[5] = {0x48, 0x89, 0x5C, 0x24, 0x08};
    static const uint8_t kSecond[5] = {0x57, 0x48, 0x83, 0xEC, 0x20};
    auto chunkOk = [&](const uint8_t* at, const uint8_t expected[5],
                       const char* where, std::string& why) -> bool {
        if (std::memcmp(at, expected, 5) == 0) return true;
        if (at[0] != 0xE9) {
            why = std::string("FrameScript_RegisterFunction's ") + where +
                  " bytes are neither the measured prologue nor an E9 detour";
            return false;
        }
        const int64_t target =
            reinterpret_cast<intptr_t>(at + 5) + ReadI32(at + 1);
        if (!IsExecutable(reinterpret_cast<const void*>(target), 1)) {
            why = std::string("FrameScript_RegisterFunction's ") + where +
                  " E9 detour does not land on executable memory";
            return false;
        }
        return true;
    };
    std::string why;
    if (!chunkOk(entry, kFirst, "entry", why)) {
        error = why;
        return false;
    }
    if (!chunkOk(entry + 5, kSecond, "+5 continuation", why)) {
        error = why;
        return false;
    }
    out.family = family;
    out.site = entry;
    out.detoured = true;
    out.variant = -1;
    return true;
}

// Once the first resolved API site has named the host family (Lua 5.1 on
// Waystone, LuaJIT 2.1 GC64 on WowClient64), a match in the other family's
// spellings is a lookalike, not an ambiguity.  v0.9.3-e16c04a0 added a
// client helper at 0xD2DF0 with the Waystone lua_pushstring body while the
// real LuaJIT lua_pushstring sits at 0x8A9FC0; counting both left the site
// unresolved and the whole Lua API refused.  Within the selected family the
// count must still be exactly one, and a site with no in-family match is
// still refused.
bool ScanGroup(const uint8_t* text, size_t size, const char* name,
               const Variant* variants, size_t variantCount,
               Family known, ScanHit& out, std::string& error) {
    std::vector<ScanHit> hits;
    std::vector<ScanHit> lookalikes;
    for (size_t i = 0; i < variantCount; ++i) {
        pattern::Signature compiled;
        if (!pattern::Compile(variants[i].sig, compiled)) {
            error = std::string(name) + " signature failed to compile "
                    "(internal error)";
            return false;
        }
        const std::vector<size_t> found =
            pattern::Scan(const_cast<uint8_t*>(text), size, compiled);
        for (size_t off : found) {
            ScanHit hit{variants[i].family,
                        const_cast<uint8_t*>(text + off), false,
                        static_cast<int>(i)};
            if (known == Family::None || hit.family == known) {
                hits.push_back(hit);
            } else {
                lookalikes.push_back(hit);
            }
        }
    }
    if (hits.size() == 1) {
        out = hits[0];
        return true;
    }
    if (hits.size() > 1) {
        error = std::string(name) + " matched " +
                std::to_string(hits.size()) +
                " places across its measured spellings" +
                (known == Family::None
                     ? std::string()
                     : std::string(" in the ") + FamilyName(known) +
                           " family") +
                "; refusing to guess";
        return false;
    }
    // No exact in-family match: try the common detour prologues against each
    // accepted spelling.
    for (size_t i = 0; i < variantCount; ++i) {
        if (known != Family::None && variants[i].family != known) {
            continue;
        }
        std::string detourError;
        if (!TryDetoured(text, size, variants[i].sig, variants[i].family,
                         hits, detourError)) {
            error = detourError;
            return false;
        }
    }
    std::sort(hits.begin(), hits.end(),
              [](const ScanHit& a, const ScanHit& b) { return a.site < b.site; });
    hits.erase(std::unique(hits.begin(), hits.end(),
                           [](const ScanHit& a, const ScanHit& b) {
                               return a.site == b.site;
                           }),
               hits.end());
    if (hits.size() == 1) {
        out = hits[0];
        return true;
    }
    if (hits.empty()) {
        if (!lookalikes.empty()) {
            error = std::string(name) + ": no " + FamilyName(known) +
                    " spelling matched (ignored " +
                    std::to_string(lookalikes.size()) +
                    " cross-family lookalike(s))";
        } else {
            error = std::string(name) + " signature not found -- the client "
                    "layout has changed; re-derive the signatures for this "
                    "client build";
        }
        return false;
    }
    error = std::string(name) + " matched " +
            std::to_string(hits.size()) + " detoured places; refusing to guess";
    return false;
}

bool CallTarget(const uint8_t* text, size_t size, uint8_t* fn, size_t at,
                uint8_t** out, std::string& error, const char* what) {
    if (!InRange(text, size, fn + at, 5)) {
        error = std::string(what) + ": call site is outside .text";
        return false;
    }
    if (fn[at] != 0xE8) {
        error = std::string(what) + ": expected a call opcode at the measured offset";
        return false;
    }
    const int64_t target = reinterpret_cast<intptr_t>(fn + at + 5) +
                           ReadI32(fn + at + 1);
    if (!InRange(text, size, reinterpret_cast<const uint8_t*>(target), 1)) {
        error = std::string(what) + ": call target is outside .text";
        return false;
    }
    *out = reinterpret_cast<uint8_t*>(target);
    return true;
}

bool JumpTarget(const uint8_t* text, size_t size, uint8_t* fn, size_t at,
                uint8_t** out, std::string& error, const char* what) {
    if (!InRange(text, size, fn + at, 5)) {
        error = std::string(what) + ": jump site is outside .text";
        return false;
    }
    if (fn[at] != 0xE9) {
        error = std::string(what) + ": expected a jump opcode at the measured offset";
        return false;
    }
    const int64_t target = reinterpret_cast<intptr_t>(fn + at + 5) +
                           ReadI32(fn + at + 1);
    if (!InRange(text, size, reinterpret_cast<const uint8_t*>(target), 1)) {
        error = std::string(what) + ": jump target is outside .text";
        return false;
    }
    *out = reinterpret_cast<uint8_t*>(target);
    return true;
}

bool RipTarget(const uint8_t* text, size_t size, uint8_t* fn, size_t at,
               size_t instrLen, size_t dispOff, uintptr_t* out,
               std::string& error, const char* what) {
    if (!InRange(text, size, fn + at, instrLen)) {
        error = std::string(what) + ": RIP-relative instruction is outside .text";
        return false;
    }
    const int32_t disp = ReadI32(fn + at + dispOff);
    const int64_t target = reinterpret_cast<intptr_t>(fn + at + instrLen) + disp;
    if (target <= 0) {
        error = std::string(what) + ": RIP-relative target underflowed";
        return false;
    }
    *out = static_cast<uintptr_t>(target);
    return true;
}

bool RequireCallTarget(const uint8_t* text, size_t size, uint8_t* fn,
                       size_t at, uint8_t* expected, std::string& error,
                       const char* what) {
    uint8_t* target = nullptr;
    if (!CallTarget(text, size, fn, at, &target, error, what)) {
        return false;
    }
    if (target != expected) {
        error = std::string(what) + ": call target does not match the "
                "independently resolved function";
        return false;
    }
    return true;
}

bool RequireRipEquals(const uint8_t* text, size_t size, uint8_t* fn,
                      size_t at, size_t instrLen, size_t dispOff,
                      uintptr_t expected, std::string& error,
                      const char* what) {
    uintptr_t target = 0;
    if (!RipTarget(text, size, fn, at, instrLen, dispOff, &target, error, what)) {
        return false;
    }
    if (target != expected) {
        error = std::string(what) + ": RIP-relative target disagrees with the "
                "marker resolved from lua_pushnumber";
        return false;
    }
    return true;
}

bool IsInText(const uint8_t* text, size_t size, uintptr_t p) {
    const uintptr_t start = reinterpret_cast<uintptr_t>(text);
    return p >= start && p < start + size;
}

}  // namespace

const char* FamilyName(Family family) {
    switch (family) {
        case Family::Waystone: return "waystone";
        case Family::LuaJit: return "luajit";
        default: return "none";
    }
}

bool ResolveSites(ResolvedSites& out) {
    out = ResolvedSites{};
    uint8_t* textMutable = nullptr;
    size_t textSize = 0;
    if (!pattern::CodeSection(textMutable, textSize)) {
        out.error = "could not locate the host module's .text section";
        return false;
    }
    const uint8_t* text = textMutable;

    struct Entry {
        const char* name;
        const Variant* variants;
        size_t count;
        uint8_t** out;
        ScanHit hit;
    };

    static const Variant kGetTop[] = {
        {Family::Waystone, sig::kWayGetTop},
        {Family::LuaJit, sig::kJitGetTop},
    };
    static const Variant kSetTop[] = {
        {Family::Waystone, sig::kWaySetTop},
        {Family::LuaJit, sig::kJitSetTop},
    };
    static const Variant kType[] = {
        {Family::Waystone, sig::kWayType},
        {Family::LuaJit, sig::kJitType},
    };
    static const Variant kToNumber[] = {
        {Family::Waystone, sig::kWayToNumber},
        {Family::LuaJit, sig::kJitToNumber},
    };
    static const Variant kToLString[] = {
        {Family::Waystone, sig::kWayToLString},
        {Family::LuaJit, sig::kJitToLString},
    };
    static const Variant kPushNil[] = {
        {Family::Waystone, sig::kWayPushNil},
        {Family::LuaJit, sig::kJitPushNil},
        {Family::LuaJit, sig::kJitPushNilNew},
    };
    static const Variant kPushNumber[] = {
        {Family::Waystone, sig::kWayPushNumber},
        {Family::LuaJit, sig::kJitPushNumber},
        {Family::LuaJit, sig::kJitPushNumberNew},
    };
    static const Variant kPushLString[] = {
        {Family::Waystone, sig::kWayPushLString},
        {Family::LuaJit, sig::kJitPushLString},
        {Family::LuaJit, sig::kJitPushLStringNew},
    };
    static const Variant kPushString[] = {
        {Family::Waystone, sig::kWayPushStringOld},
        {Family::Waystone, sig::kWayPushStringNew},
        {Family::LuaJit, sig::kJitPushString},
        {Family::LuaJit, sig::kJitPushStringNew},
    };
    static const Variant kPushCClosure[] = {
        {Family::Waystone, sig::kWayPushCClosureOld},
        {Family::Waystone, sig::kWayPushCClosureNew},
        {Family::LuaJit, sig::kJitPushCClosure},
        {Family::LuaJit, sig::kJitPushCClosureNew},
    };
    static const Variant kPushBoolean[] = {
        {Family::Waystone, sig::kWayPushBoolean},
        {Family::LuaJit, sig::kJitPushBoolean},
        {Family::LuaJit, sig::kJitPushBooleanNew},
    };
    static const Variant kGetField[] = {
        {Family::Waystone, sig::kWayGetField},
        {Family::LuaJit, sig::kJitGetField},
        {Family::LuaJit, sig::kJitGetFieldNew},
    };
    static const Variant kSetField[] = {
        {Family::Waystone, sig::kWaySetField},
        {Family::LuaJit, sig::kJitSetField},
    };

    Entry entries[] = {
        {"lua_gettop", kGetTop, 2, &out.lua_gettop, {}},
        {"lua_settop", kSetTop, 2, &out.lua_settop, {}},
        {"lua_type", kType, 2, &out.lua_type, {}},
        {"lua_tonumber", kToNumber, 2, &out.lua_tonumber, {}},
        {"lua_tolstring", kToLString, 2, &out.lua_tolstring, {}},
        {"lua_pushnil", kPushNil, 3, &out.lua_pushnil, {}},
        {"lua_pushnumber", kPushNumber, 3, &out.lua_pushnumber, {}},
        {"lua_pushlstring", kPushLString, 3, &out.lua_pushlstring, {}},
        {"lua_pushstring", kPushString, 4, &out.lua_pushstring, {}},
        {"lua_pushcclosure", kPushCClosure, 4, &out.lua_pushcclosure, {}},
        {"lua_pushboolean", kPushBoolean, 3, &out.lua_pushboolean, {}},
        {"lua_getfield", kGetField, 3, &out.lua_getfield, {}},
        {"lua_setfield", kSetField, 2, &out.lua_setfield, {}},
    };

    std::vector<std::string> problems;
    Family family = Family::None;
    for (Entry& e : entries) {
        std::string error;
        if (!ScanGroup(text, textSize, e.name, e.variants, e.count, family,
                       e.hit, error)) {
            problems.push_back(error);
            continue;
        }
        *e.out = e.hit.site;
        if (family == Family::None) {
            family = e.hit.family;
        } else if (family != e.hit.family) {
            problems.push_back(std::string(e.name) +
                               " resolved to the other client family");
        }
        if (e.hit.detoured) {
            // A detoured entry loses its first bytes; structural checks that
            // read inside the overwritten prologue are skipped below.
            // Logging happens in the caller once resolution returns.
        }
    }

    static const Variant kRegister[] = {
        {Family::Waystone, sig::kWayRegisterFunction},
        {Family::Waystone, sig::kWayRegisterFunctionDetoured},
        {Family::LuaJit, sig::kJitRegisterFunction},
        {Family::LuaJit, sig::kJitRegisterFunctionDetoured},
    };
    ScanHit regHit;
    std::string regError;
    bool regFound = ScanGroup(text, textSize, "FrameScript_RegisterFunction",
                              kRegister, 4, family, regHit, regError);
    if (!regFound && family != Family::None) {
        std::string chainedError;
        ScanHit chained;
        if (TryChainedRegister(text, textSize, family, chained,
                               chainedError)) {
            regHit = chained;
            regFound = true;
        } else if (!chainedError.empty()) {
            regError += "; " + chainedError;
        }
    }
    if (!regFound) {
        problems.push_back(regError);
    } else {
        out.register_function = regHit.site;
        out.register_detoured = regHit.detoured ||
                                (regHit.site != nullptr && regHit.site[0] == 0xE9);
        if (family == Family::None) {
            family = regHit.family;
        } else if (family != regHit.family) {
            problems.push_back("FrameScript_RegisterFunction resolved to the "
                               "other client family");
        }
    }

    if (!problems.empty()) {
        out.error.clear();
        for (size_t i = 0; i < problems.size(); ++i) {
            if (!out.error.empty()) {
                out.error += "; ";
            }
            out.error += problems[i];
        }
        return false;
    }
    out.family = family;

    // Every function was found; a detoured entry means its body prefix is
    // gone, so cross-checks that read inside the overwritten bytes are
    // skipped for that function.
    bool detoured[13] = {};
    for (size_t i = 0; i < 13; ++i) {
        detoured[i] = entries[i].hit.detoured;
    }
    const bool det_gettop = detoured[0];
    const bool det_settop = detoured[1];
    const bool det_type = detoured[2];
    const bool det_tonumber = detoured[3];
    const bool det_tolstring = detoured[4];
    const bool det_pushnil = detoured[5];
    const bool det_pushnumber = detoured[6];
    const bool det_pushlstring = detoured[7];
    const bool det_pushstring = detoured[8];
    const bool det_pushcclosure = detoured[9];
    const bool det_pushboolean = detoured[10];
    const bool det_getfield = detoured[11];
    const bool det_setfield = detoured[12];
    (void)det_gettop;

    // --- the lua_State* global slot, from RegisterFunction's body ----------
    std::string error;
    if (!InRange(text, textSize, out.register_function + sig::kRegisterStateInstrAt, 3) ||
        std::memcmp(out.register_function + sig::kRegisterStateInstrAt,
                    "\x48\x8B\x3D", 3) != 0) {
        out.error = "FrameScript_RegisterFunction does not load the lua_State* "
                    "global with the expected instruction";
        out.ok = false;
        return false;
    }
    uintptr_t stateSlot = 0;
    if (!RipTarget(text, textSize, out.register_function,
                   sig::kRegisterStateInstrAt, 7, sig::kRegisterStateDispAt - sig::kRegisterStateInstrAt,
                   &stateSlot, error, "lua_State* global")) {
        out.error = error;
        out.ok = false;
        return false;
    }
    if (!IsWritableData(reinterpret_cast<const void*>(stateSlot),
                        sizeof(void*))) {
        out.error = "the lua_State* global load does not land on writable data";
        out.ok = false;
        return false;
    }
    out.state_slot = reinterpret_cast<void**>(stateSlot);

    // --- cross-check RegisterFunction's calls against resolved functions ----
    if (family == Family::Waystone) {
        if (!RequireCallTarget(text, textSize, out.register_function,
                               sig::kWayRegisterPushCClosureCallAt,
                               out.lua_pushcclosure, error,
                               "FrameScript_RegisterFunction -> lua_pushcclosure")) {
            out.error = error;
            out.ok = false;
            return false;
        }
        if (!RequireCallTarget(text, textSize, out.register_function,
                               sig::kWayRegisterPushStringCallAt,
                               out.lua_pushstring, error,
                               "FrameScript_RegisterFunction -> lua_pushstring")) {
            out.error = error;
            out.ok = false;
            return false;
        }
    } else {
        if (!RequireCallTarget(text, textSize, out.register_function,
                               sig::kJitRegisterPushCClosureCallAt,
                               out.lua_pushcclosure, error,
                               "FrameScript_RegisterFunction -> lua_pushcclosure")) {
            out.error = error;
            out.ok = false;
            return false;
        }
        uint8_t* setfieldTarget = nullptr;
        if (!JumpTarget(text, textSize, out.register_function,
                        sig::kJitRegisterSetFieldJumpAt, &setfieldTarget,
                        error,
                        "FrameScript_RegisterFunction -> lua_setfield")) {
            out.error = error;
            out.ok = false;
            return false;
        }
        if (setfieldTarget != out.lua_setfield) {
            out.error = "FrameScript_RegisterFunction's tail jump does not "
                        "land on the resolved lua_setfield";
            out.ok = false;
            return false;
        }
    }

    // --- family-specific structural checks ---------------------------------
    if (family == Family::Waystone) {
        pattern::Signature i2aSig;
        if (!pattern::Compile(sig::kWayIndex2Adr, i2aSig)) {
            out.error = "index2adr signature failed to compile (internal error)";
            out.ok = false;
            return false;
        }
        const std::vector<size_t> i2aHits =
            pattern::Scan(textMutable, textSize, i2aSig);
        if (i2aHits.size() != 1) {
            out.error = "index2adr matched " + std::to_string(i2aHits.size()) +
                        " places; refusing";
            out.ok = false;
            return false;
        }
        uint8_t* index2adr = textMutable + i2aHits[0];
        uintptr_t nilObject = 0;
        if (!RipTarget(text, textSize, index2adr, sig::kWayIndex2AdrNilAt,
                       7, 3, &nilObject, error, "index2adr luaO_nilobject")) {
            out.error = error;
            out.ok = false;
            return false;
        }
        if (IsInText(text, textSize, nilObject)) {
            out.error = "index2adr's luaO_nilobject resolution lands in .text";
            out.ok = false;
            return false;
        }
        if (!det_type) {
            if (!RequireCallTarget(text, textSize, out.lua_type,
                                   sig::kWayTypeIndex2AdrAt, index2adr, error,
                                   "lua_type -> index2adr")) {
                out.error = error;
                out.ok = false;
                return false;
            }
            uintptr_t typeNil = 0;
            if (!RipTarget(text, textSize, out.lua_type, sig::kWayTypeNilAt,
                           7, 3, &typeNil, error, "lua_type luaO_nilobject")) {
                out.error = error;
                out.ok = false;
                return false;
            }
            if (typeNil != nilObject) {
                out.error = "lua_type and index2adr name different "
                            "luaO_nilobject addresses";
                out.ok = false;
                return false;
            }
        }
        if (!det_tolstring) {
            if (!RequireCallTarget(text, textSize, out.lua_tolstring,
                                   sig::kWayToLStringI2A1, index2adr, error,
                                   "lua_tolstring -> index2adr (first)")) {
                out.error = error;
                out.ok = false;
                return false;
            }
            if (!RequireCallTarget(text, textSize, out.lua_tolstring,
                                   sig::kWayToLStringI2A2, index2adr, error,
                                   "lua_tolstring -> index2adr (second)")) {
                out.error = error;
                out.ok = false;
                return false;
            }
        }
        if (!det_tonumber) {
            if (!RequireCallTarget(text, textSize, out.lua_tonumber,
                                   sig::kWayToNumberI2A, index2adr, error,
                                   "lua_tonumber -> index2adr")) {
                out.error = error;
                out.ok = false;
                return false;
            }
        }
        if (!det_getfield && !det_setfield) {
            if (!RequireCallTarget(text, textSize, out.lua_getfield,
                                   sig::kWayGetFieldIndex2AdrAt, index2adr,
                                   error, "lua_getfield -> index2adr") ||
                !RequireCallTarget(text, textSize, out.lua_setfield,
                                   sig::kWaySetFieldIndex2AdrAt, index2adr,
                                   error, "lua_setfield -> index2adr")) {
                out.error = error;
                out.ok = false;
                return false;
            }
            uint8_t* getIntern = nullptr;
            uint8_t* setIntern = nullptr;
            uint8_t* getVm = nullptr;
            uint8_t* setVm = nullptr;
            if (!CallTarget(text, textSize, out.lua_getfield,
                            sig::kWayGetFieldInternAt, &getIntern, error,
                            "lua_getfield interner") ||
                !CallTarget(text, textSize, out.lua_setfield,
                            sig::kWaySetFieldInternAt, &setIntern, error,
                            "lua_setfield interner")) {
                out.error = error;
                out.ok = false;
                return false;
            }
            if (getIntern != setIntern) {
                out.error = "lua_getfield and lua_setfield do not intern the key "
                            "through the same function";
                out.ok = false;
                return false;
            }
            if (!CallTarget(text, textSize, out.lua_getfield,
                            sig::kWayGetFieldVMAt, &getVm, error,
                            "lua_getfield table reader") ||
                !CallTarget(text, textSize, out.lua_setfield,
                            sig::kWaySetFieldVMAt, &setVm, error,
                            "lua_setfield table writer")) {
                out.error = error;
                out.ok = false;
                return false;
            }
            if (getVm == setVm) {
                out.error = "lua_getfield and lua_setfield name the same table "
                            "walker; one of the two patterns drifted";
                out.ok = false;
                return false;
            }
        }

        // The mark (the GC marker every 64-bit Lua 5.1 push writes into a
        // TValue's +0x10 slot) must agree across every push function and the
        // table pair.  Anchor it on a function whose mark instruction was not
        // overwritten by a detour.
        struct MarkCheck { bool detoured; uint8_t* fn; size_t off; const char* name; };
        const MarkCheck marks[] = {
            {det_pushnumber, out.lua_pushnumber, sig::kWayPushNumberMarkAt, "lua_pushnumber"},
            {det_pushnil, out.lua_pushnil, sig::kWayPushNilMarkAt, "lua_pushnil"},
            {det_pushlstring, out.lua_pushlstring, sig::kWayPushLStringMarkAt, "lua_pushlstring"},
            {det_pushboolean, out.lua_pushboolean, sig::kWayPushBooleanMarkAt, "lua_pushboolean"},
            {det_settop, out.lua_settop, sig::kWaySetTopMarkAt, "lua_settop"},
            {det_getfield, out.lua_getfield, sig::kWayGetFieldMarkAt, "lua_getfield"},
            {det_setfield, out.lua_setfield, sig::kWaySetFieldMarkAt, "lua_setfield"},
        };
        uintptr_t mark = 0;
        bool haveMark = false;
        for (const MarkCheck& m : marks) {
            if (m.detoured) {
                continue;
            }
            if (!RipTarget(text, textSize, m.fn, m.off, 7, 3, &mark, error,
                           m.name)) {
                out.error = error;
                out.ok = false;
                return false;
            }
            haveMark = true;
            break;
        }
        if (haveMark) {
            for (const MarkCheck& m : marks) {
                if (m.detoured) {
                    continue;
                }
                if (!RequireRipEquals(text, textSize, m.fn, m.off, 7, 3, mark,
                                      error, m.name)) {
                    out.error = error;
                    out.ok = false;
                    return false;
                }
            }
            if (!det_pushcclosure) {
                // Old vs new Waystone pushcclosure differ in the offset of
                // the mark load; variant 0 is the older spelling.
                const size_t pccOff = entries[9].hit.variant == 0
                                          ? sig::kWayPushCClosureOldMarkAt
                                          : sig::kWayPushCClosureNewMarkAt;
                if (!RequireRipEquals(text, textSize, out.lua_pushcclosure,
                                      pccOff, 7, 3, mark, error,
                                      "lua_pushcclosure")) {
                    out.error = error;
                    out.ok = false;
                    return false;
                }
            }
        }
    } else {
        // LuaJIT 2.1 GC64 structural checks.
        if (!det_getfield && !det_setfield) {
            uint8_t* a = nullptr;
            uint8_t* b = nullptr;
            struct Shared { size_t getOff; size_t setOff; const char* what; };
            const Shared shared[] = {
                {sig::kJitGetFieldIndex2AdrAt, sig::kJitSetFieldIndex2AdrAt, "index2adr"},
                {sig::kJitGetFieldStrlenAt, sig::kJitSetFieldStrlenAt, "strlen"},
                {sig::kJitGetFieldNewStrAt, sig::kJitSetFieldNewStrAt, "string interner"},
            };
            for (const Shared& s : shared) {
                if (!CallTarget(text, textSize, out.lua_getfield, s.getOff, &a,
                                error, "lua_getfield shared callee") ||
                    !CallTarget(text, textSize, out.lua_setfield, s.setOff, &b,
                                error, "lua_setfield shared callee")) {
                    out.error = error;
                    out.ok = false;
                    return false;
                }
                if (a != b) {
                    out.error = std::string("lua_getfield and lua_setfield disagree "
                                            "on their ") + s.what + " callee";
                    out.ok = false;
                    return false;
                }
            }
            if (!CallTarget(text, textSize, out.lua_getfield,
                            sig::kJitGetFieldVMAt, &a, error,
                            "lua_getfield table reader") ||
                !CallTarget(text, textSize, out.lua_setfield,
                            sig::kJitSetFieldVMAt, &b, error,
                            "lua_setfield table writer")) {
                out.error = error;
                out.ok = false;
                return false;
            }
            if (a == b) {
                out.error = "lua_getfield and lua_setfield name the same table "
                            "walker; one of the two patterns drifted";
                out.ok = false;
                return false;
            }
        }
        if (!det_pushlstring && !det_pushstring) {
            uint8_t* a = nullptr;
            uint8_t* b = nullptr;
            if (!CallTarget(text, textSize, out.lua_pushlstring,
                            sig::kJitPushLStringNewStrAt, &a, error,
                            "lua_pushlstring string interner") ||
                !CallTarget(text, textSize, out.lua_pushstring,
                            sig::kJitPushStringNewStrAt, &b, error,
                            "lua_pushstring string interner")) {
                out.error = error;
                out.ok = false;
                return false;
            }
            if (a != b) {
                out.error = "lua_pushlstring and lua_pushstring do not name the "
                            "same string interner";
                out.ok = false;
                return false;
            }
        }
    }

    // --- client TLS chain ----------------------------------------------------
    {
        pattern::Signature direct;
        if (!pattern::Compile(sig::kWayTlsGetter, direct)) {
            out.error = "TLS getter signature failed to compile (internal error)";
            out.ok = false;
            return false;
        }
        const std::vector<size_t> directHits =
            pattern::Scan(textMutable, textSize, direct);
        auto parseGetter = [&](uint8_t* getter) -> bool {
            if (!InRange(text, textSize, getter, 29)) {
                return false;
            }
            static const uint8_t kGs[9] = {0x65, 0x48, 0x8B, 0x04, 0x25,
                                           0x58, 0x00, 0x00, 0x00};
            static const uint8_t kTail1[4] = {0x48, 0x8B, 0x04, 0xC8};
            static const uint8_t kTail2[4] = {0x48, 0x8B, 0x04, 0x02};
            if (getter[0] != 0x8B || getter[1] != 0x0D ||
                std::memcmp(getter + 6, kGs, sizeof(kGs)) != 0 ||
                getter[15] != 0xBA ||
                std::memcmp(getter + 20, kTail1, sizeof(kTail1)) != 0 ||
                std::memcmp(getter + 24, kTail2, sizeof(kTail2)) != 0 ||
                getter[28] != 0xC3) {
                return false;
            }
            uintptr_t indexCell = 0;
            std::string why;
            if (!RipTarget(text, textSize, getter, 0, 6, 2, &indexCell, why,
                           "TLS getter _tls_index")) {
                return false;
            }
            if (!IsWritableData(reinterpret_cast<const void*>(indexCell),
                                sizeof(uint32_t))) {
                return false;
            }
            const uint32_t offset = ReadU32(getter + 16);
            if (offset == 0 || offset > 0x10000000u || (offset & 7u) != 0) {
                return false;
            }
            out.tls_index = reinterpret_cast<uint32_t*>(indexCell);
            out.tls_offset = offset;
            out.tls_ok = true;
            return true;
        };
        if (directHits.size() == 1) {
            (void)parseGetter(textMutable + directHits[0]);
        } else if (directHits.size() > 1) {
            out.tls_ok = false;
        } else {
            pattern::Signature anchor;
            if (pattern::Compile(sig::kTlsAnchor, anchor)) {
                const std::vector<size_t> anchorHits =
                    pattern::Scan(textMutable, textSize, anchor);
                std::vector<uint8_t*> getters;
                for (size_t off : anchorHits) {
                    if (off + 5 > textSize) {
                        continue;
                    }
                    uint8_t* call = textMutable + off;
                    if (call[0] != 0xE8) {
                        continue;
                    }
                    const int64_t target = reinterpret_cast<intptr_t>(call + 5) +
                                           ReadI32(call + 1);
                    if (!InRange(text, textSize,
                                 reinterpret_cast<const uint8_t*>(target), 29)) {
                        continue;
                    }
                    uint8_t* getter = reinterpret_cast<uint8_t*>(target);
                    if (!parseGetter(getter)) {
                        continue;
                    }
                    if (std::find(getters.begin(), getters.end(), getter) ==
                        getters.end()) {
                        getters.push_back(getter);
                    }
                }
                if (getters.size() != 1) {
                    out.tls_ok = false;
                    out.tls_index = nullptr;
                    out.tls_offset = 0;
                }
            }
        }
    }

    // --- the client's function-pointer validator ----------------------------
    std::string validateError;
    if (!validate::Resolve(out.validator, validateError)) {
        out.error = "OsValidateFunctionPointer: " + validateError;
        out.ok = false;
        return false;
    }

    out.ok = true;
    return true;
}

}  // namespace wow_sqlite
