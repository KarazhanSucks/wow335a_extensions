// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// The one signature, and the four numbers it carries.
//
// the design notes is where the numbers come from.  The shape is
// `reaction_api.cpp`'s without the call-count half: nothing else in the image
// identifies this function, so the pattern is the whole body and every
// displacement in it is read back and compared with a shipped constant.
//
// The two `int3` bytes around the match are load-bearing.  This function is a
// leaf -- no stack, no nonvolatile register, no call -- and MSVC does not give
// such a function a `RUNTIME_FUNCTION`.  `.pdata`, which bounds every other
// binding in this layer, is silent about it.  What the linker states instead is
// one byte of padding before the body and one after it, on every release this
// port tracks, and `CheckIn` requires both.  A release that packed the
// function's neighbours differently would fail to resolve, which is the
// direction this plugin refuses in; silently reading into the next function is
// the failure this check exists to prevent.
//
// The two branches are wildcards because their displacements are a fact about
// the code, but both are followed and both must land on the zero arm.  That is
// the source's expression: either guard failing returns 0, and the arm is the
// only `xor eax, eax` in the body.

#include "client/rank_api.h"

#include "client/client_api.h"
#include "log.h"
#include "pattern.h"

#include <cstdint>
#include <cstring>
#include <string>

namespace rankapi {
namespace {

Targets g_targets;
bool g_ready = false;

constexpr const char* kTool = "docs/plugins/awesome_wotlk.md";

// The whole body, 35 bytes.  Every displacement is wildcarded:
//
//   48 8B 81 ?? ?? ?? ??   mov rax, [rcx + cache]
//   48 85 C0               test rax, rax
//   74 ??                  je <zero>
//   48 8B 89 ?? ?? ?? ??   mov rcx, [rcx + descriptors]
//   83 B9 ?? ?? ?? ?? 00   cmp dword [rcx + petnumber], 0
//   75 ??                  jne <zero>
//   8B 40 ??               mov eax, [rax + rank]
//   C3                     ret
//   33 C0                  xor eax, eax
//   C3                     ret
constexpr const char* kCreatureRankSig =
    "48 8B 81 ?? ?? ?? ?? 48 85 C0 74 ?? "
    "48 8B 89 ?? ?? ?? ?? 83 B9 ?? ?? ?? ?? 00 75 ?? "
    "8B 40 ?? C3 33 C0 C3";
constexpr size_t kCreatureRankSigLen = 0x23;

// Where each wildcard sits in the pattern.  The two branch displacements are
// the rel8 operands of `74` and `75`; the zero arm is the `33 C0` both land on.
constexpr size_t kCacheOffsetAt   = 0x03;
constexpr size_t kDescriptorsAt   = 0x0F;
constexpr size_t kPetNumberAt     = 0x15;
constexpr size_t kRankOffsetAt    = 0x1E;
constexpr size_t kFirstBranchAt   = 0x0B;
constexpr size_t kSecondBranchAt  = 0x1B;
constexpr size_t kZeroArmAt       = 0x20;

// The linker's padding byte.  Both sides of the match must be one.
constexpr uint8_t kInt3 = 0xCC;

// The signature length is checked against the string itself, so an edit to one
// without the other fails at compile time rather than reading an offset past
// the pattern's end -- which is real code and would pass any test.
constexpr size_t TokenCount(const char* sig) {
    size_t n = 0;
    for (const char* p = sig; *p != '\0'; ++p) {
        if (*p != ' ' && (p == sig || p[-1] == ' ')) {
            ++n;
        }
    }
    return n;
}

static_assert(TokenCount(kCreatureRankSig) == kCreatureRankSigLen,
              "kCreatureRankSigLen does not match the signature's text");
static_assert(kCacheOffsetAt + 4 <= kCreatureRankSigLen &&
                  kDescriptorsAt + 4 <= kCreatureRankSigLen &&
                  kPetNumberAt + 4 <= kCreatureRankSigLen &&
                  kRankOffsetAt + 1 <= kCreatureRankSigLen &&
                  kFirstBranchAt + 1 < kCreatureRankSigLen &&
                  kSecondBranchAt + 1 < kCreatureRankSigLen &&
                  kZeroArmAt + 3 <= kCreatureRankSigLen,
              "every field this check reads has to be inside the pattern -- an "
              "offset past the end reads whatever instruction comes next, "
              "which is real code and would pass any test");

// --- reading bytes ----------------------------------------------------------

uint32_t ReadU32(const uint8_t* p) {
    uint32_t v = 0;
    std::memcpy(&v, p, sizeof v);
    return v;
}

// A number as lowercase hex, for the refusals.  Same helper, same reason, as
// `reaction_api.cpp`'s: a refusal's reader is comparing against a disassembly.
std::string Hex(int64_t v) {
    static const char kDigits[] = "0123456789abcdef";
    const bool negative = v < 0;
    uint64_t u = negative ? 0u - static_cast<uint64_t>(v)
                          : static_cast<uint64_t>(v);
    std::string out;
    do {
        out.insert(out.begin(), kDigits[u & 0xF]);
        u >>= 4;
    } while (u != 0);
    return negative ? "-" + out : out;
}

}  // namespace

const Targets& Get() { return g_targets; }

bool Ready() { return g_ready; }

bool CheckIn(uint8_t* text, size_t size, Targets& out, std::string& error) {
    if (text == nullptr || size == 0) {
        error = "there is no .text buffer to scan";
        return false;
    }

    uint8_t* entry = pattern::Unique(text, size, kCreatureRankSig,
                                     "getCreatureRank", kTool, error);
    if (entry == nullptr) {
        return false;
    }

    // --- the four fields ----------------------------------------------------
    //
    // The descriptor-block wildcard is compared with `client_api.h`'s number,
    // not with a copy: the block is the same object `getUnitReaction` reads,
    // and a client that moved it must fail both bindings the same way.
    struct Claim {
        const char* what;
        int64_t got;
        int64_t want;
    };
    const int64_t cache = ReadU32(entry + kCacheOffsetAt);
    const int64_t descriptors = ReadU32(entry + kDescriptorsAt);
    const int64_t pet = ReadU32(entry + kPetNumberAt);
    const int64_t rank = entry[kRankOffsetAt];
    const Claim claims[] = {
        {"the CreatureStats cache", cache,
         static_cast<int64_t>(kCreatureCacheOffset)},
        {"the descriptor block", descriptors,
         static_cast<int64_t>(clientapi::kUnitDescriptorsOffset)},
        {"the pet number", pet,
         static_cast<int64_t>(kUnitPetNumberOffset)},
        {"the rank inside the cache", rank,
         static_cast<int64_t>(kCreatureRankOffset)},
    };
    for (const Claim& c : claims) {
        if (c.got == c.want) {
            continue;
        }
        error = std::string("the client's getCreatureRank reads ") + c.what +
                " at +0x" + Hex(c.got) + ", where this plugin has it at +0x" +
                Hex(c.want) +
                "; the unit layout is not the one the binding was measured "
                "against, so every offset in `client_api.h` and `rank_api.h` "
                "is suspect at once -- refusing the binding";
        return false;
    }

    // --- both guards reach the zero arm -------------------------------------
    //
    // `je <zero>` after the null test and `jne <zero>` after the pet-number
    // test.  Their displacements are not constants -- they are a fact about
    // where the compiler put the arm -- but their *targets* are: the source's
    // two failure paths return 0, and 0 is the arm that clears eax.
    //
    // A short jump's displacement is relative to the end of its own two bytes,
    // so the operand sits at `k...BranchAt` and the next instruction begins one
    // byte later.  `+ 1`, not `+ 2`: the offsets below name the operand byte,
    // not the opcode.
    const int64_t first_rel = static_cast<int8_t>(entry[kFirstBranchAt]);
    const int64_t second_rel = static_cast<int8_t>(entry[kSecondBranchAt]);
    const int64_t first_target =
        static_cast<int64_t>(kFirstBranchAt) + 1 + first_rel;
    const int64_t second_target =
        static_cast<int64_t>(kSecondBranchAt) + 1 + second_rel;
    if (first_target != static_cast<int64_t>(kZeroArmAt)) {
        error = "the null test's branch lands at +0x" + Hex(first_target) +
                ", not on the zero arm at +0x" + Hex(kZeroArmAt) +
                "; the function is not the two-guards-return-zero shape "
                "wowdecomp states -- refusing the binding";
        return false;
    }
    if (second_target != static_cast<int64_t>(kZeroArmAt)) {
        error = "the pet-number test's branch lands at +0x" +
                Hex(second_target) + ", not on the zero arm at +0x" +
                Hex(kZeroArmAt) +
                "; the function is not the two-guards-return-zero shape "
                "wowdecomp states -- refusing the binding";
        return false;
    }

    // --- the leaf's boundary ------------------------------------------------
    //
    // No `.pdata` extent exists to ask for.  The linker's padding is what says
    // where the function begins and ends; both bytes are required, so a match
    // that is a fragment of a longer function refuses rather than being read
    // as a whole one.
    const size_t at = static_cast<size_t>(entry - text);
    if (at == 0 || text[at - 1] != kInt3) {
        error = "getCreatureRank's match is not preceded by an `int3` pad "
                "byte; this is a leaf and has no `.pdata` extent, so the "
                "padding is the only boundary the image states -- refusing the "
                "binding";
        return false;
    }
    if (at + kCreatureRankSigLen >= size ||
        text[at + kCreatureRankSigLen] != kInt3) {
        error = "getCreatureRank's body is not followed by an `int3` pad byte; "
                "this is a leaf and has no `.pdata` extent, so the padding is "
                "the only boundary the image states -- refusing the binding";
        return false;
    }

    out.getCreatureRank = entry;
    return true;
}

bool Resolve(std::string& error) {
    g_targets = Targets{};
    g_ready = false;

    uint8_t* text = nullptr;
    size_t size = 0;
    if (!pattern::CodeSection(text, size)) {
        error = "could not locate the host .text section";
        return false;
    }

    Targets t;
    if (!CheckIn(text, size, t, error)) {
        return false;
    }

    g_targets = t;
    g_ready = true;

    // The four displacements are worth recording because they are exactly what
    // `CheckIn` compared, and a release whose body moved a field while still
    // matching the shape would be invisible in the log otherwise.
    const uint8_t* body = t.getCreatureRank;
    wslog::Info(
        "rankapi: getCreatureRank %p; cache +0x%x, descriptors +0x%x, pet "
        "number +0x%x, rank +0x%x; zero arm at +0x%x",
        static_cast<const void*>(body),
        ReadU32(body + kCacheOffsetAt), ReadU32(body + kDescriptorsAt),
        ReadU32(body + kPetNumberAt),
        static_cast<unsigned>(body[kRankOffsetAt]),
        static_cast<unsigned>(kZeroArmAt));
    return true;
}

// --- calling it -------------------------------------------------------------

CreatureRank GetCreatureRank(void* unit) {
    if (!g_ready || unit == nullptr) {
        return eRankNormal;
    }
    return static_cast<CreatureRank>(
        reinterpret_cast<uint32_t (*)(void*)>(g_targets.getCreatureRank)(unit));
}

}  // namespace rankapi
