// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// The one signature, and the four stores that make it the aspect setter.
//
// the design notes is the derivation record and `the analysis scripts` is the
// verifier.  The shape is `rank_api.cpp`'s: the pattern is the whole body, and
// every displacement in it is wildcarded and read back.  The difference is the
// boundary -- this function has a stack frame, nonvolatile registers and a
// call, so `.pdata` states exactly where it begins and ends, and `CheckIn`
// requires the signature to be that extent rather than the padding around a
// leaf.
//
// The body is the x64 compiler's form of Coordinate.cpp's four statements:
//
//   48 83 EC 48                   sub    rsp, 0x48
//   0F 28 C8                      movaps xmm1, xmm0
//   0F 29 74 24 30                movaps [rsp+0x30], xmm6
//   F3 0F 59 0D ?? ?? ?? ??       mulss  xmm1, [rip+0.75]
//   F3 0F 10 35 ?? ?? ?? ??       movss  xmm6, [rip+1.0]
//   0F 29 7C 24 20                movaps [rsp+0x20], xmm7
//   0F 28 F8                      movaps xmm7, xmm0
//   F3 0F 59 C7                   mulss  xmm0, xmm7          ; aspect * aspect
//   F3 0F 11 0D ?? ?? ?? ??       movss  [rip+comp], xmm1      ; block + 0xC
//   0F 57 C9                      xorps  xmm1, xmm1
//   F3 0F 11 3D ?? ?? ?? ??       movss  [rip+aspect], xmm7    ; block + 0
//   F3 0F 58 C6                   addss  xmm0, xmm6           ; + 1.0f
//   0F 2E C8                      ucomiss xmm1, xmm0
//   77 ??                         ja     <call sqrtf>
//   F3 0F 51 C0                   sqrtss xmm0, xmm0
//   EB ??                         jmp    <divss>
//   E8 ?? ?? ?? ??                call   <sqrtf>
//   F3 0F 5E F0                   divss  xmm6, xmm0           ; 1.0f / sqrt(...)
//   F3 0F 11 35 ?? ?? ?? ??       movss  [rip+height], xmm6   ; block + 8
//   F3 0F 59 F7                   mulss  xmm6, xmm7           ; aspect * scale
//   0F 28 7C 24 20                movaps xmm7, [rsp+0x20]
//   F3 0F 11 35 ?? ?? ?? ??       movss  [rip+width], xmm6    ; block + 4
//   0F 28 74 24 30                movaps xmm6, [rsp+0x30]
//   48 83 C4 48                   add    rsp, 0x48
//   C3                            ret
//
// The two branch operands and the call displacement are wildcards, and both
// branches are followed: `ja` must name the call, `jmp` must name the `divss`
// that follows it.  That is the compiler's square-root selection, and the
// point of requiring both is that the four stores stay on one side of a real
// `sqrt(aspect*aspect + 1.0f)` rather than on a plausible constant.

#include "client/aspect_api.h"

#include "client/image.h"
#include "log.h"
#include "pattern.h"

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace aspectapi {
namespace {

Targets g_targets;
bool g_ready = false;

constexpr const char* kTool = "docs/plugins/awesome_wotlk.md";

// The whole body, 0x76 bytes.  The six RIP displacements, the two short-jump
// operands and the call's displacement are wildcarded; every other byte is the
// measured form.
constexpr const char* kAspectSig =
    "48 83 EC 48 0F 28 C8 0F 29 74 24 30 F3 0F 59 0D ?? ?? ?? ?? "
    "F3 0F 10 35 ?? ?? ?? ?? 0F 29 7C 24 20 0F 28 F8 F3 0F 59 C7 "
    "F3 0F 11 0D ?? ?? ?? ?? 0F 57 C9 F3 0F 11 3D ?? ?? ?? ?? "
    "F3 0F 58 C6 0F 2E C8 77 ?? F3 0F 51 C0 EB ?? E8 ?? ?? ?? ?? "
    "F3 0F 5E F0 F3 0F 11 35 ?? ?? ?? ?? F3 0F 59 F7 0F 28 7C 24 20 "
    "F3 0F 11 35 ?? ?? ?? ?? 0F 28 74 24 30 48 83 C4 48 C3";
constexpr size_t kAspectSigLen = 0x76;

// Where each wildcard sits in the pattern.  The six displacements are the four
// stores and the two constants; the two branch offsets and the call's
// displacement are followed rather than compared.
constexpr size_t kMulConstDispAt = 0x10;
constexpr size_t kOneConstDispAt = 0x18;
constexpr size_t kCompDispAt     = 0x2C;
constexpr size_t kAspectDispAt   = 0x37;
constexpr size_t kHeightDispAt   = 0x57;
constexpr size_t kWidthDispAt    = 0x68;
constexpr size_t kJaAt           = 0x42;  // 77 rel8
constexpr size_t kJmpAt          = 0x48;  // EB rel8
constexpr size_t kCallAt         = 0x4A;  // E8 rel32
constexpr size_t kDivssAt        = 0x4F;  // where both sqrt arms converge

constexpr size_t TokenCount(const char* sig) {
    size_t n = 0;
    for (const char* p = sig; *p != '\0'; ++p) {
        if (*p != ' ' && (p == sig || p[-1] == ' ')) {
            ++n;
        }
    }
    return n;
}

static_assert(TokenCount(kAspectSig) == kAspectSigLen,
              "kAspectSigLen does not match the signature's text");
static_assert(kMulConstDispAt + 4 <= kAspectSigLen &&
                  kOneConstDispAt + 4 <= kAspectSigLen &&
                  kCompDispAt + 4 <= kAspectSigLen &&
                  kAspectDispAt + 4 <= kAspectSigLen &&
                  kHeightDispAt + 4 <= kAspectSigLen &&
                  kWidthDispAt + 4 <= kAspectSigLen &&
                  kJaAt + 2 <= kAspectSigLen &&
                  kJmpAt + 2 <= kAspectSigLen &&
                  kCallAt + 5 <= kAspectSigLen,
              "every field this check reads has to be inside the pattern -- an "
              "offset past the end reads whatever instruction comes next, "
              "which is real code and would pass any test");

// --- reading bytes ----------------------------------------------------------

int32_t ReadI32(const uint8_t* p) {
    int32_t v = 0;
    std::memcpy(&v, p, sizeof v);
    return v;
}

float ReadF32(const uint8_t* p) {
    float v = 0.0f;
    std::memcpy(&v, p, sizeof v);
    return v;
}

const uint8_t* Add(const uint8_t* at, int64_t delta) {
    return reinterpret_cast<const uint8_t*>(
        static_cast<intptr_t>(reinterpret_cast<uintptr_t>(at)) + delta);
}

uint64_t RvaOf(const Image& image, const uint8_t* p) {
    return static_cast<uint64_t>(reinterpret_cast<uintptr_t>(p) -
                                 reinterpret_cast<uintptr_t>(image.base));
}

// The target of a RIP-relative instruction whose displacement is the four
// bytes at `dispAt`, where the instruction ends four bytes later.  Every form
// in this body puts the displacement last, so one helper covers all eight.
const uint8_t* RipTarget(const uint8_t* entry, size_t dispAt) {
    return Add(entry + dispAt + 4, ReadI32(entry + dispAt));
}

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

std::string FloatText(float v) {
    char text[32];
    std::snprintf(text, sizeof text, "%g", static_cast<double>(v));
    return text;
}

const Region* RegionAt(const Image& image, const uint8_t* p) {
    for (size_t i = 0; i < image.dataCount; ++i) {
        const Region& r = image.data[i];
        if (p >= r.begin && p < r.end) {
            return &r;
        }
    }
    return nullptr;
}

bool InText(const Image& image, const uint8_t* p) {
    return p >= image.text.begin && p < image.text.end;
}

}  // namespace

const Targets& Get() { return g_targets; }

bool Ready() { return g_ready; }

bool CheckIn(const Image& image, BodyLookup body, Targets& out,
             std::string& error) {
    out = Targets{};
    if (image.base == nullptr || image.text.begin == nullptr ||
        image.text.end <= image.text.begin) {
        error = "the image has no executable section";
        return false;
    }
    if (image.data == nullptr || image.dataCount == 0) {
        error = "the image has no data section";
        return false;
    }

    uint8_t* entry = pattern::Unique(
        const_cast<uint8_t*>(image.text.begin), image.text.size(), kAspectSig,
        "CoordinateSetAspectRatio", kTool, error);
    if (entry == nullptr) {
        return false;
    }

    // --- the boundary -------------------------------------------------------
    //
    // The setter has a stack frame, two nonvolatile registers and a call, so
    // MSVC gives it a `RUNTIME_FUNCTION`.  The extent is the image's own
    // statement of where the body begins and ends, and the signature has to be
    // exactly that, not a fragment of a larger function or a run that happens
    // to continue into the next one.
    Body extent;
    if (body == nullptr || !body(entry, extent) || extent.begin != entry ||
        extent.end != entry + kAspectSigLen ||
        extent.begin < image.text.begin || extent.end > image.text.end) {
        error = "CoordinateSetAspectRatio's match is not a complete "
                "`.pdata` function of 0x" + Hex(kAspectSigLen) +
                " bytes; the exception directory does not state this extent, "
                "so the four stores are not bounded -- refusing the binding";
        return false;
    }

    // --- the two constants the arithmetic loads -----------------------------
    const uint8_t* const compMultiplier = RipTarget(entry, kMulConstDispAt);
    const uint8_t* const scaleNumerator = RipTarget(entry, kOneConstDispAt);
    if (RegionAt(image, compMultiplier) == nullptr) {
        error = "the setter's `aspect * constant` multiply reads rva " +
                Hex(static_cast<int64_t>(RvaOf(image, compMultiplier))) +
                ", which is not inside a data section";
        return false;
    }
    if (RegionAt(image, scaleNumerator) == nullptr) {
        error = "the setter's scale numerator reads rva " +
                Hex(static_cast<int64_t>(RvaOf(image, scaleNumerator))) +
                ", which is not inside a data section";
        return false;
    }
    if (ReadF32(compMultiplier) != kCompensationMultiplier) {
        error = "the setter multiplies the aspect by " +
                FloatText(ReadF32(compMultiplier)) +
                ", where Coordinate.cpp states 0.75f for the compensation; "
                "the arithmetic is not the source's -- refusing the binding";
        return false;
    }
    if (ReadF32(scaleNumerator) != kScaleNumerator) {
        error = "the setter divides by sqrt(aspect * aspect + " +
                FloatText(ReadF32(scaleNumerator)) +
                "), where Coordinate.cpp states 1.0f; the scales would not be "
                "the source's -- refusing the binding";
        return false;
    }

    // --- the four stores name one block -------------------------------------
    const uint8_t* const aspect = RipTarget(entry, kAspectDispAt);
    const uint8_t* const width = RipTarget(entry, kWidthDispAt);
    const uint8_t* const height = RipTarget(entry, kHeightDispAt);
    const uint8_t* const comp = RipTarget(entry, kCompDispAt);

    const Region* const block = RegionAt(image, aspect);
    if (block == nullptr || !block->writable ||
        static_cast<size_t>(block->end - aspect) < kBlockBytes) {
        error = "the setter's aspect store names rva " +
                Hex(static_cast<int64_t>(RvaOf(image, aspect))) +
                ", which is not a writable sixteen-byte block; the scales are "
                "not in the data the setter owns -- refusing the binding";
        return false;
    }
    if ((reinterpret_cast<uintptr_t>(aspect) & 3) != 0) {
        error = "the aspect block is not four-byte aligned";
        return false;
    }

    struct Claim {
        const char* what;
        const uint8_t* got;
        const uint8_t* want;
        const char* named;
    };
    const Claim claims[] = {
        {"width scale", width, aspect + kWidthScaleOffset, "block+4"},
        {"height scale", height, aspect + kHeightScaleOffset, "block+8"},
        {"aspect compensation", comp, aspect + kCompensationOffset, "block+0xC"},
    };
    for (const Claim& c : claims) {
        if (c.got == c.want) {
            continue;
        }
        error = std::string("the setter stores the ") + c.what + " at rva " +
                Hex(static_cast<int64_t>(RvaOf(image, c.got))) +
                ", where Coordinate.cpp puts it at " + c.named +
                " of the aspect block (rva " +
                Hex(static_cast<int64_t>(RvaOf(image, c.want))) +
                "); the four floats are not the block upstream reads -- "
                "refusing the binding";
        return false;
    }

    // --- both square-root arms meet where the source says -------------------
    const int64_t jaTarget =
        static_cast<int64_t>(kJaAt) + 2 +
        static_cast<int8_t>(entry[kJaAt + 1]);
    const int64_t jmpTarget =
        static_cast<int64_t>(kJmpAt) + 2 +
        static_cast<int8_t>(entry[kJmpAt + 1]);
    if (jaTarget != static_cast<int64_t>(kCallAt)) {
        error = "the setter's `ja` lands at +0x" + Hex(jaTarget) +
                ", not on the CRT square-root call at +0x" + Hex(kCallAt) +
                "; the fallback arm is not the one the body states -- "
                "refusing the binding";
        return false;
    }
    if (jmpTarget != static_cast<int64_t>(kDivssAt)) {
        error = "the setter's `jmp` lands at +0x" + Hex(jmpTarget) +
                ", not on the `divss` at +0x" + Hex(kDivssAt) +
                "; the direct and fallback arms do not meet at the source's "
                "division -- refusing the binding";
        return false;
    }
    const uint8_t* const sqrtFallback = RipTarget(entry, kCallAt + 1);
    if (!InText(image, sqrtFallback)) {
        error = "the setter's square-root call lands outside `.text`; the "
                "fallback arm is not a code address -- refusing the binding";
        return false;
    }

    Targets t;
    t.setter = entry;
    t.aspectRatio = const_cast<uint8_t*>(aspect);
    t.widthScale = const_cast<uint8_t*>(width);
    t.heightScale = const_cast<uint8_t*>(height);
    t.compensation = const_cast<uint8_t*>(comp);
    out = t;
    return true;
}

namespace {

bool BodyFromPdata(const uint8_t* at, Body& out) {
    image::Extent extent;
    if (!image::FunctionExtent(at, extent)) {
        return false;
    }
    out.begin = extent.begin;
    out.end = extent.end;
    return true;
}

}  // namespace

bool Resolve(std::string& error) {
    g_targets = Targets{};
    g_ready = false;

    const uint8_t* const base = image::Base();
    const IMAGE_NT_HEADERS* const nt = image::NtHeaders();
    if (base == nullptr || nt == nullptr) {
        error = "the host module is not a PE image";
        return false;
    }
    const uint8_t* const limit = base + nt->OptionalHeader.SizeOfImage;

    Image image;
    image.base = base;
    std::vector<Region> data;
    bool haveText = false;
    const IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
    for (unsigned i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++sec) {
        const uint8_t* const start = base + sec->VirtualAddress;
        if (start < base || start >= limit) {
            continue;
        }
        size_t span = sec->Misc.VirtualSize;
        if (sec->SizeOfRawData > span) {
            span = sec->SizeOfRawData;
        }
        const size_t room = static_cast<size_t>(limit - start);
        if (span > room) {
            span = room;
        }
        if (span == 0) {
            continue;
        }
        Region region;
        region.begin = start;
        region.end = start + span;
        region.writable = (sec->Characteristics & IMAGE_SCN_MEM_WRITE) != 0;
        if ((sec->Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0) {
            if (!haveText) {
                image.text = region;
                haveText = true;
            }
            continue;
        }
        data.push_back(region);
    }
    if (!haveText || data.empty()) {
        error = "the host module has no executable section or no data section";
        return false;
    }
    image.data = data.data();
    image.dataCount = data.size();

    Targets t;
    if (!CheckIn(image, BodyFromPdata, t, error)) {
        return false;
    }

    g_targets = t;
    g_ready = true;

    wslog::Info(
        "aspectapi: CoordinateSetAspectRatio %p; aspect block %p (ratio %p, "
        "width %p, height %p, compensation %p)",
        static_cast<void*>(t.setter), static_cast<void*>(t.aspectRatio),
        static_cast<void*>(t.aspectRatio), static_cast<void*>(t.widthScale),
        static_cast<void*>(t.heightScale),
        static_cast<void*>(t.compensation));
    return true;
}

Normal AspectNormalOf(const Targets& targets) {
    Normal normal;
    if (targets.widthScale == nullptr || targets.heightScale == nullptr) {
        return normal;
    }
    normal.width = ReadF32(targets.widthScale);
    normal.height = ReadF32(targets.heightScale);
    return normal;
}

Normal AspectNormal() {
    if (!g_ready) {
        return Normal{};
    }
    return AspectNormalOf(g_targets);
}

}  // namespace aspectapi
