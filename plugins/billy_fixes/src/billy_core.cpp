// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
#include "billy_core.h"

#include "common/log.h"
#include "common/pattern.h"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>

// The three tables are generated from the .def files at the top of src/.
// Nothing else in this file names a fix, an offset or a byte string: adding a
// fix means editing the table, not this engine.
#define BILLY_FIX(key, on, summary) \
    {#key, (on) != 0, summary},
const billy::FixSpec billy::kFixes[] = {
#include "fixes.def"
};
#undef BILLY_FIX

#define BILLY_WRITE(fix, label, section, target, sig, kind, off, end, bias,   \
                    expected, replacement, check, optional)                   \
    {#fix, label, billy::Section::section, billy::Section::target, sig,       \
     billy::Kind::kind, (off), (end), (bias), expected, replacement, check,   \
     (optional) != 0},
const billy::WriteSpec billy::kWrites[] = {
#include "writes.def"
};
#undef BILLY_WRITE

#define BILLY_ANCHOR(name, section, sig) \
    {#name, billy::Section::section, sig},
const billy::AnchorSpec billy::kAnchors[] = {
#include "anchors.def"
};
#undef BILLY_ANCHOR

const size_t billy::kFixCount = sizeof(billy::kFixes) / sizeof(billy::kFixes[0]);
const size_t billy::kWriteCount =
    sizeof(billy::kWrites) / sizeof(billy::kWrites[0]);
const size_t billy::kAnchorCount =
    sizeof(billy::kAnchors) / sizeof(billy::kAnchors[0]);

namespace billy {
namespace {

constexpr char kIniSection[] = "billy_fixes";
constexpr char kFixesSection[] = "Fixes";

// GetPrivateProfileStringA cannot distinguish "key absent" from "key present
// with an empty value", so ask for this sentinel as the default and compare.
constexpr char kMissing[] = "\x01";

std::string Trim(const std::string& s) {
    size_t b = 0;
    size_t e = s.size();
    while (b < e && std::isspace(static_cast<unsigned char>(s[b]))) ++b;
    while (e > b && std::isspace(static_cast<unsigned char>(s[e - 1]))) --e;
    return s.substr(b, e - b);
}

std::string Lower(const std::string& s) {
    std::string out = s;
    std::transform(out.begin(), out.end(), out.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return out;
}

bool IsMissing(const std::string& value) {
    return value.size() == 1 && value[0] == kMissing[0];
}

std::string ReadKey(const std::string& iniPath, const char* section,
                    const char* key) {
    char buffer[128] = {0};
    const DWORD n = GetPrivateProfileStringA(section, key, kMissing, buffer,
                                             sizeof buffer, iniPath.c_str());
    if (n == 0 || n >= sizeof buffer) {
        return {};
    }
    return std::string(buffer, n);
}

bool ParseBool(const std::string& text, bool& out) {
    const std::string s = Lower(Trim(text));
    if (s == "1" || s == "true" || s == "yes" || s == "on") {
        out = true;
        return true;
    }
    if (s == "0" || s == "false" || s == "no" || s == "off") {
        out = false;
        return true;
    }
    return false;
}

const Region& RegionFor(const Module& module, Section section) {
    switch (section) {
        case Section::Text: return module.text;
        case Section::RData: return module.rdata;
        case Section::Data: return module.data;
    }
    return module.text;
}

const char* SectionName(Section section) {
    switch (section) {
        case Section::Text: return ".text";
        case Section::RData: return ".rdata";
        case Section::Data: return ".data";
    }
    return "?";
}

Section SectionOf(const Module& module, const Region* region) {
    if (region == &module.text) return Section::Text;
    if (region == &module.rdata) return Section::RData;
    return Section::Data;
}

// A RIP displacement or a call target is an address, not a section offset,
// and the signature and the field it reaches can sit in different sections:
// bluemoon's colour lives in .data virtual zero-fill, its anchor in .text.
// Resolve the address against the host's regions and report where it landed.
struct AddressMatch {
    const Region* region = nullptr;
    size_t offset = 0;
};

// The .pdata function extent containing `offset` (relative to text.base), or
// null when the module carries no function table or the offset is in none.
const FunctionRange* FunctionAt(const Module& module, size_t offset) {
    if (module.functions == nullptr || module.function_count == 0) {
        return nullptr;
    }
    size_t lo = 0;
    size_t hi = module.function_count;
    while (lo < hi) {
        const size_t mid = lo + (hi - lo) / 2;
        const FunctionRange& range = module.functions[mid];
        if (offset < range.begin) {
            hi = mid;
        } else if (offset >= range.end) {
            lo = mid + 1;
        } else {
            return &range;
        }
    }
    return nullptr;
}

bool FindAddress(const Module& module, int64_t address, size_t length,
                 AddressMatch& out) {
    if (address < 0) {
        return false;
    }
    const uintptr_t value = static_cast<uintptr_t>(address);
    const Region* regions[] = {&module.text, &module.rdata, &module.data};
    for (const Region* region : regions) {
        if (region->base == nullptr || region->size == 0) {
            continue;
        }
        const uintptr_t begin = reinterpret_cast<uintptr_t>(region->base);
        if (value < begin) {
            continue;
        }
        const uintptr_t offset = value - begin;
        if (offset > region->size || length > region->size - offset) {
            continue;
        }
        out.region = region;
        out.offset = static_cast<size_t>(offset);
        return true;
    }
    return false;
}

std::string HexBytes(const uint8_t* data, size_t size) {
    static const char* digits = "0123456789ABCDEF";
    std::string out;
    for (size_t i = 0; i < size; ++i) {
        if (i != 0) out.push_back(' ');
        out.push_back(digits[data[i] >> 4]);
        out.push_back(digits[data[i] & 0x0F]);
    }
    return out;
}

std::string HexPattern(const std::vector<uint8_t>& value,
                       const std::vector<uint8_t>& mask) {
    static const char* digits = "0123456789ABCDEF";
    std::string out;
    for (size_t i = 0; i < value.size(); ++i) {
        if (i != 0) out.push_back(' ');
        if (!mask[i]) {
            out += "??";
        } else {
            out.push_back(digits[value[i] >> 4]);
            out.push_back(digits[value[i] & 0x0F]);
        }
    }
    return out;
}

int32_t ReadI32(const uint8_t* p) {
    int32_t value = 0;
    std::memcpy(&value, p, sizeof value);
    return value;
}

// True when every fixed byte of `pattern` matches `at`.
bool Matches(const uint8_t* at, const std::vector<uint8_t>& value,
             const std::vector<uint8_t>& mask) {
    for (size_t i = 0; i < value.size(); ++i) {
        if (mask[i] && at[i] != value[i]) {
            return false;
        }
    }
    return true;
}

// The bytes a write would leave behind: fixed replacement bytes, and the
// original byte wherever the replacement is `??`.
std::vector<uint8_t> PatchedBytes(const uint8_t* current,
                                  const std::vector<uint8_t>& value,
                                  const std::vector<uint8_t>& mask) {
    std::vector<uint8_t> out(value.size());
    for (size_t i = 0; i < value.size(); ++i) {
        out[i] = mask[i] ? value[i] : current[i];
    }
    return out;
}

// --- float= checks ---------------------------------------------------------
//
// `float=<offset>:<value>` names a RIP-relative float load at match+offset:
// the four opcode bytes there must be F3 0F 10 05, the displacement that
// follows resolves through the host's sections, and the dword it reaches must
// hold the given value.  The two horizon and environment-detail callbacks are
// byte-identical apart from the constants they load, so the displacement is
// the only thing that tells them apart; when such a signature matches more
// than once this check is the selector, and when it matches once it is a
// verification like call= and lea=.

struct FloatCheck {
    size_t offset = 0;
    uint32_t bits = 0;
};

bool ParseFloatCheck(const char* text, FloatCheck& out) {
    if (text == nullptr || std::strncmp(text, "float=", 6) != 0) {
        return false;
    }
    const char* offsetText = text + 6;
    char* offsetEnd = nullptr;
    const long offset = std::strtol(offsetText, &offsetEnd, 0);
    if (offsetEnd == offsetText || *offsetEnd != ':' || offset < 0) {
        return false;
    }
    const char* valueText = offsetEnd + 1;
    char* valueEnd = nullptr;
    const float value = std::strtof(valueText, &valueEnd);
    if (valueEnd == valueText || *valueEnd != '\0') {
        return false;
    }
    uint32_t bits = 0;
    std::memcpy(&bits, &value, sizeof bits);
    out.offset = static_cast<size_t>(offset);
    out.bits = bits;
    return true;
}

bool FloatAt(const Module& module, const Region& region, size_t hit,
             const FloatCheck& check, uint32_t& bits, std::string& why) {
    if (hit + check.offset + 8 > region.size) {
        why = "the float load runs past the section";
        return false;
    }
    const uint8_t* const load = region.base + hit + check.offset;
    // F3 0F 10 /r with mod=00, rm=101: any xmm register, RIP-relative.  The
    // callbacks load their constant into xmm1 as often as into xmm0.
    if (load[0] != 0xF3 || load[1] != 0x0F || load[2] != 0x10 ||
        (load[3] & 0xC7) != 0x05) {
        why = "the float= site is not a RIP-relative movss";
        return false;
    }
    const int64_t address =
        static_cast<int64_t>(reinterpret_cast<uintptr_t>(region.base)) +
        static_cast<int64_t>(hit) + static_cast<int64_t>(check.offset) + 8 +
        ReadI32(load + 4);
    AddressMatch found;
    if (!FindAddress(module, address, 4, found)) {
        why = "the float= target falls outside every host section";
        return false;
    }
    std::memcpy(&bits, found.region->base + found.offset, sizeof bits);
    return true;
}

std::string FloatText(uint32_t bits) {
    float value = 0.0f;
    std::memcpy(&value, &bits, sizeof value);
    char text[64];
    std::snprintf(text, sizeof text, "%g", static_cast<double>(value));
    return text;
}

// --- anchors ---------------------------------------------------------------

struct AnchorCache {
    std::map<std::string, std::pair<bool, uint8_t*>> resolved;
};

bool ResolveAnchor(const char* name, const Module& module,
                   AnchorCache& cache, uint8_t*& out, std::string& why) {
    const auto cached = cache.resolved.find(name);
    if (cached != cache.resolved.end()) {
        if (!cached->second.first) {
            why = std::string("anchor '") + name + "' did not resolve";
            return false;
        }
        out = cached->second.second;
        return true;
    }

    const AnchorSpec* spec = nullptr;
    for (size_t i = 0; i < kAnchorCount; ++i) {
        if (std::strcmp(kAnchors[i].name, name) == 0) {
            spec = &kAnchors[i];
            break;
        }
    }
    if (spec == nullptr) {
        cache.resolved[name] = {false, nullptr};
        why = std::string("check names unknown anchor '") + name + "'";
        return false;
    }

    pattern::Signature signature;
    if (!pattern::Compile(spec->signature, signature)) {
        cache.resolved[name] = {false, nullptr};
        why = std::string("anchor '") + name + "' signature does not compile";
        return false;
    }
    const Region& region = RegionFor(module, spec->section);
    if (region.base == nullptr || region.size < signature.bytes.size()) {
        cache.resolved[name] = {false, nullptr};
        why = std::string("anchor '") + name + "' section is unavailable";
        return false;
    }
    const std::vector<size_t> hits =
        pattern::Scan(region.base, region.size, signature);
    if (hits.size() != 1) {
        cache.resolved[name] = {false, nullptr};
        why = std::string("anchor '") + name + "' matched " +
              std::to_string(hits.size()) + " times, not exactly once";
        return false;
    }
    out = region.base + hits[0];
    cache.resolved[name] = {true, out};
    return true;
}

// --- resolving one write ---------------------------------------------------

enum class CandidateStatus {
    Absent,
    Ambiguous,
    Verified,
    AlreadyApplied,
    UnexpectedBytes,
    CheckFailed,
    InternalError,
};

struct CandidateResult {
    CandidateStatus status = CandidateStatus::InternalError;
    const WriteSpec* spec = nullptr;
    size_t matchOffset = 0;
    size_t matchRva = 0;
    size_t targetOffset = 0;
    size_t targetRva = 0;
    Section targetSection = Section::Text;
    std::vector<uint8_t> replacementValue;
    std::vector<uint8_t> replacementMask;
    std::vector<size_t> hits;
    std::string why;
};

CandidateResult ResolveCandidate(const WriteSpec& spec, const Module& module,
                                 AnchorCache& anchors) {
    CandidateResult result;
    result.spec = &spec;

    const Region& region = RegionFor(module, spec.section);
    if (region.base == nullptr || region.size == 0) {
        result.status = CandidateStatus::InternalError;
        result.why = std::string("the ") + SectionName(spec.section) +
                     " section is unavailable";
        return result;
    }

    pattern::Signature signature;
    if (!pattern::Compile(spec.signature, signature)) {
        result.status = CandidateStatus::InternalError;
        result.why = "the table's signature does not compile";
        return result;
    }
    pattern::Signature expected;
    if (!pattern::Compile(spec.expected, expected)) {
        result.status = CandidateStatus::InternalError;
        result.why = "the table's expected bytes do not compile";
        return result;
    }
    pattern::Signature replacement;
    if (!pattern::Compile(spec.replacement, replacement)) {
        result.status = CandidateStatus::InternalError;
        result.why = "the table's replacement bytes do not compile";
        return result;
    }
    // The replacement must cover exactly the bytes the expected pattern
    // matched: a shorter one would leave the tail of the original instruction
    // behind as stray opcodes, a longer one would overwrite bytes nothing
    // verified.
    if (expected.bytes.size() != replacement.bytes.size()) {
        result.status = CandidateStatus::InternalError;
        result.why = "the replacement and expected bytes differ in length";
        return result;
    }

    result.hits = pattern::Scan(region.base, region.size, signature);
    if (result.hits.empty()) {
        result.status = CandidateStatus::Absent;
        result.why = "no match";
        return result;
    }
    // A Callee signature names a template, not an instance: several wrappers
    // may match, and the callee= locator is what selects the live one.  An
    // Inline signature with a float= check is the same arrangement: the
    // callbacks share one skeleton and the constant each loads is the
    // discriminator.
    FloatCheck floatCheck;
    const bool hasFloatCheck = ParseFloatCheck(spec.check, floatCheck);
    if (result.hits.size() > 1) {
        if (spec.kind == Kind::Inline && hasFloatCheck) {
            std::vector<size_t> passed;
            for (const size_t candidate : result.hits) {
                uint32_t bits = 0;
                std::string why;
                if (FloatAt(module, region, candidate, floatCheck, bits, why) &&
                    bits == floatCheck.bits) {
                    passed.push_back(candidate);
                    continue;
                }
                // A site that already holds its replacement no longer carries
                // the constant it used to load, but the replacement bytes name
                // it just as well; without this a second pass would report a
                // check failure instead of already-applied.
                if (spec.offset >= 0 &&
                    static_cast<size_t>(spec.offset) + replacement.bytes.size()
                        <= region.size - candidate) {
                    const uint8_t* const site =
                        region.base + candidate +
                        static_cast<size_t>(spec.offset);
                    const std::vector<uint8_t> patched =
                        PatchedBytes(site, replacement.bytes, replacement.mask);
                    if (std::memcmp(site, patched.data(), patched.size()) == 0) {
                        passed.push_back(candidate);
                    }
                }
            }
            if (passed.empty()) {
                // The template exists but no instance loads the measured
                // constant: this is the other code-generation family, whose
                // own candidate covers the site.
                result.status = CandidateStatus::Absent;
                result.why = "matched " + std::to_string(result.hits.size()) +
                             " times, none loading the checked float";
                return result;
            }
            if (passed.size() > 1) {
                result.status = CandidateStatus::Ambiguous;
                result.why = "matched " + std::to_string(result.hits.size()) +
                             " times and " + std::to_string(passed.size()) +
                             " pass the float check";
                return result;
            }
            result.hits = passed;
        } else if (spec.kind == Kind::Caller) {
            // An anchor skeleton may be shared by a copy that no call site
            // targets (seen on v0.9.2-8ce11531's ForceReaction).  Select the
            // one anchor hit with E8 callers; one hit with one caller passes,
            // two called hits or several callers are ambiguous.
            std::vector<size_t> withCallers;
            size_t totalCallers = 0;
            for (const size_t candidate : result.hits) {
                size_t calls = 0;
                const uintptr_t anchor =
                    reinterpret_cast<uintptr_t>(region.base) + candidate;
                for (size_t i = 0; i + 5 <= region.size; ++i) {
                    if (region.base[i] != 0xE8) {
                        continue;
                    }
                    const int32_t rel = ReadI32(region.base + i + 1);
                    const uintptr_t destination =
                        reinterpret_cast<uintptr_t>(region.base) + i + 5 +
                        static_cast<intptr_t>(rel);
                    if (destination == anchor) {
                        ++calls;
                    }
                }
                if (calls > 0) {
                    withCallers.push_back(candidate);
                    totalCallers += calls;
                }
            }
            if (withCallers.empty()) {
                result.status = CandidateStatus::Absent;
                result.why = "no call to any anchor match remains";
                return result;
            }
            if (withCallers.size() != 1 || totalCallers != 1) {
                result.status = CandidateStatus::Ambiguous;
                result.why =
                    "matched " + std::to_string(result.hits.size()) +
                    " times and " + std::to_string(withCallers.size()) +
                    " have callers (" + std::to_string(totalCallers) +
                    " calls), not exactly one caller for one match";
                return result;
            }
            result.hits = withCallers;
        } else if (spec.kind != Kind::Callee) {
            result.status = CandidateStatus::Ambiguous;
            result.why = "matched " + std::to_string(result.hits.size()) +
                         " times, not exactly once";
            return result;
        }
    }

    const size_t hit = result.hits[0];
    result.matchOffset = hit;
    result.matchRva = region.rva + hit;
    uint8_t* const match = region.base + hit;

    uint8_t* target = nullptr;
    const Region* targetRegion = nullptr;

    if (spec.kind == Kind::Inline) {
        if (spec.target != spec.section) {
            result.status = CandidateStatus::InternalError;
            result.why = "an Inline write must patch the section it scans";
            return result;
        }
        if (spec.offset < 0 ||
            hit + static_cast<size_t>(spec.offset) > region.size) {
            result.status = CandidateStatus::UnexpectedBytes;
            result.why = "the inline offset falls outside the section";
            return result;
        }
        target = match + spec.offset;
        targetRegion = &region;
    } else if (spec.kind == Kind::Rip) {
        if (spec.offset < 0 || spec.end < 0 ||
            hit + static_cast<size_t>(spec.end) > region.size ||
            hit + static_cast<size_t>(spec.offset) + 4 > region.size) {
            result.status = CandidateStatus::UnexpectedBytes;
            result.why = "the RIP displacement falls outside the section";
            return result;
        }
        const int32_t disp = ReadI32(match + spec.offset);
        // Compute the absolute address in 64-bit integers: the displacement
        // is hostile input as far as this engine is concerned, and pointer
        // arithmetic through `match + end + disp` would be signed overflow.
        const int64_t address =
            static_cast<int64_t>(reinterpret_cast<uintptr_t>(region.base)) +
            static_cast<int64_t>(hit) + spec.end + disp + spec.bias;
        AddressMatch found;
        if (!FindAddress(module, address, expected.bytes.size(), found)) {
            result.status = CandidateStatus::UnexpectedBytes;
            result.why = "the RIP target falls outside every host section";
            return result;
        }
        if (SectionOf(module, found.region) != spec.target) {
            char detail[192];
            std::snprintf(detail, sizeof detail,
                          "the RIP target is in %s, not the table's %s",
                          SectionName(SectionOf(module, found.region)),
                          SectionName(spec.target));
            result.status = CandidateStatus::InternalError;
            result.why = detail;
            return result;
        }
        targetRegion = found.region;
        target = targetRegion->base + found.offset;
    } else if (spec.kind == Kind::Caller) {
        if (spec.target != Section::Text) {
            result.status = CandidateStatus::InternalError;
            result.why = "a Caller write patches .text";
            return result;
        }
        // The signature is the anchor function; the site is the one E8 in
        // this section whose rel32 lands on it.
        size_t callers = 0;
        size_t callerOffset = 0;
        const uintptr_t anchor = reinterpret_cast<uintptr_t>(match);
        for (size_t i = 0; i + 5 <= region.size; ++i) {
            if (region.base[i] != 0xE8) {
                continue;
            }
            const int32_t rel = ReadI32(region.base + i + 1);
            const uintptr_t destination =
                reinterpret_cast<uintptr_t>(region.base) + i + 5 +
                static_cast<intptr_t>(rel);
            if (destination == anchor) {
                ++callers;
                callerOffset = i;
            }
        }
        if (callers == 0) {
            // On an already-patched image the call has been replaced by NOPs,
            // so the anchor no longer has a caller.  There is no site left to
            // find, and guessing one would be the blind write this engine
            // exists to avoid.
            result.status = CandidateStatus::Absent;
            result.why = "no call to the anchor remains";
            return result;
        }
        if (callers > 1) {
            result.status = CandidateStatus::Ambiguous;
            result.why = std::to_string(callers) +
                         " calls target the anchor, not exactly one";
            return result;
        }
        target = region.base + callerOffset;
        targetRegion = &region;
    } else {  // Kind::Callee
        if (spec.check == nullptr ||
            std::strncmp(spec.check, "callee=", 7) != 0) {
            result.status = CandidateStatus::InternalError;
            result.why = "a Callee write needs a callee= check";
            return result;
        }
        const std::string check = spec.check;
        const size_t colon = check.find(':', 7);
        if (colon == std::string::npos) {
            result.status = CandidateStatus::InternalError;
            result.why = "a callee= check needs '<window>:<hex>'";
            return result;
        }
        if (spec.offset < 0 || spec.end != spec.offset + 5) {
            result.status = CandidateStatus::InternalError;
            result.why = "a Callee write's end must be its E8 offset plus 5";
            return result;
        }
        const std::string windowText = check.substr(7, colon - 7);
        char* endText = nullptr;
        const long long window =
            std::strtoll(windowText.c_str(), &endText, 0);
        if (endText == windowText.c_str() || *endText != '\0' || window <= 0) {
            result.status = CandidateStatus::InternalError;
            result.why = "the callee= window is not a positive number";
            return result;
        }
        // The locator text after the colon may hold '|'-separated alternative
        // patterns (the ItemCache timeout function has three measured
        // spellings); a callee carries the locator when exactly one
        // alternative matches it once.
        std::vector<pattern::Signature> locators;
        {
            const std::string text = check.substr(colon + 1);
            size_t start = 0;
            while (true) {
                const size_t bar = text.find('|', start);
                const std::string part = text.substr(
                    start, bar == std::string::npos ? std::string::npos
                                                    : bar - start);
                if (part.empty()) {
                    result.status = CandidateStatus::InternalError;
                    result.why = "a callee= locator alternative is empty";
                    return result;
                }
                pattern::Signature parsed;
                if (!pattern::Compile(part.c_str(), parsed)) {
                    result.status = CandidateStatus::InternalError;
                    result.why = "the callee= locator does not compile";
                    return result;
                }
                locators.push_back(parsed);
                if (bar == std::string::npos) {
                    break;
                }
                start = bar + 1;
            }
        }

        // Every wrapper whose named call lands in the target section gets a
        // look at its callee.  Exactly one may carry the locator; zero means
        // this build does not meet the table's premise, two is ambiguity.
        size_t passes = 0;
        size_t wrapperOffset = 0;
        size_t locatorOffset = 0;
        const Region* locatorRegion = nullptr;
        bool locatorTwice = false;
        std::string badCallee;
        for (const size_t candidate : result.hits) {
            if (spec.offset < 0 ||
                candidate + static_cast<size_t>(spec.offset) + 5 >
                    region.size) {
                badCallee = "a candidate's call falls outside the section";
                continue;
            }
            const uint8_t* const call =
                region.base + candidate + spec.offset;
            if (call[0] != 0xE8) {
                badCallee = "a candidate's offset is not an E8 call";
                continue;
            }
            const int32_t rel = ReadI32(call + 1);
            const int64_t calleeAddress =
                static_cast<int64_t>(
                    reinterpret_cast<uintptr_t>(region.base)) +
                static_cast<int64_t>(candidate) + spec.end + rel;
            AddressMatch callee;
            if (!FindAddress(module, calleeAddress, 1, callee)) {
                badCallee =
                    "a candidate's callee falls outside every host section";
                continue;
            }
            if (SectionOf(module, callee.region) != spec.target) {
                badCallee =
                    "a candidate's callee is not in the table's section";
                continue;
            }
            size_t windowBytes =
                std::min(static_cast<size_t>(window),
                         callee.region->size - callee.offset);
            if (callee.region == &module.text) {
                const FunctionRange* fn = FunctionAt(module, callee.offset);
                if (fn != nullptr && fn->end > callee.offset) {
                    windowBytes = std::min(windowBytes,
                                           fn->end - callee.offset);
                }
            }
            std::vector<size_t> found;
            for (const pattern::Signature& locator : locators) {
                for (const size_t hit : pattern::Scan(
                         callee.region->base + callee.offset, windowBytes,
                         locator)) {
                    if (std::find(found.begin(), found.end(), hit) ==
                        found.end()) {
                        found.push_back(hit);
                    }
                }
            }
            if (found.size() > 1) {
                locatorTwice = true;
                continue;
            }
            if (found.size() == 1) {
                ++passes;
                wrapperOffset = candidate;
                locatorOffset = callee.offset + found[0];
                locatorRegion = callee.region;
            }
        }
        if (locatorTwice) {
            result.status = CandidateStatus::CheckFailed;
            result.why = "a callee holds the locator more than once";
            return result;
        }
        if (passes == 0) {
            result.status = CandidateStatus::CheckFailed;
            result.why = badCallee.empty()
                             ? "no wrapper's callee carries the locator"
                             : badCallee;
            return result;
        }
        if (passes > 1) {
            result.status = CandidateStatus::Ambiguous;
            result.why =
                "two wrappers' callees carry the locator, not exactly one";
            return result;
        }
        result.matchOffset = wrapperOffset;
        result.matchRva = region.rva + wrapperOffset;
        const int64_t address =
            static_cast<int64_t>(
                reinterpret_cast<uintptr_t>(locatorRegion->base)) +
            static_cast<int64_t>(locatorOffset) + spec.bias;
        AddressMatch found;
        if (!FindAddress(module, address, expected.bytes.size(), found)) {
            result.status = CandidateStatus::UnexpectedBytes;
            result.why = "the locator target falls outside every host section";
            return result;
        }
        if (SectionOf(module, found.region) != spec.target) {
            result.status = CandidateStatus::InternalError;
            result.why = "the locator target is not in the table's section";
            return result;
        }
        targetRegion = found.region;
        target = targetRegion->base + found.offset;
    }

    result.targetSection = spec.target;
    result.targetOffset = static_cast<size_t>(target - targetRegion->base);
    result.targetRva = targetRegion->rva + result.targetOffset;

    if (target < targetRegion->base ||
        target + expected.bytes.size() >
            targetRegion->base + targetRegion->size) {
        result.status = CandidateStatus::UnexpectedBytes;
        result.why = "the patch target falls outside its section";
        return result;
    }

    if (Matches(target, expected.bytes, expected.mask)) {
        // Run the structural check before calling the site verified.
        if (spec.check != nullptr && *spec.check != '\0') {
            const std::string check = spec.check;
            if (check.rfind("callee=", 0) == 0) {
                if (spec.kind != Kind::Callee) {
                    result.status = CandidateStatus::InternalError;
                    result.why = "callee= is only valid on a Callee write";
                    return result;
                }
                // The Callee branch already used it to select the wrapper
                // and to compute the target.
            } else if (check.rfind("call=", 0) == 0) {
                const std::string anchorName = check.substr(5);
                if (target + 5 > targetRegion->base + targetRegion->size) {
                    result.status = CandidateStatus::CheckFailed;
                    result.why = "the call instruction runs past the section";
                    return result;
                }
                if (target[0] != 0xE8) {
                    result.status = CandidateStatus::CheckFailed;
                    result.why = "the site is not an E8 call";
                    return result;
                }
                const int32_t rel = ReadI32(target + 1);
                const int64_t destination =
                    static_cast<int64_t>(
                        reinterpret_cast<uintptr_t>(targetRegion->base)) +
                    static_cast<int64_t>(result.targetOffset) + 5 + rel;
                uint8_t* anchor = nullptr;
                std::string why;
                if (!ResolveAnchor(anchorName.c_str(), module, anchors, anchor,
                                   why)) {
                    result.status = CandidateStatus::CheckFailed;
                    result.why = why;
                    return result;
                }
                if (destination < 0 ||
                    static_cast<uint64_t>(destination) !=
                        reinterpret_cast<uintptr_t>(anchor)) {
                    char detail[192];
                    std::snprintf(detail, sizeof detail,
                                  "the call does not land on anchor '%s'",
                                  anchorName.c_str());
                    result.status = CandidateStatus::CheckFailed;
                    result.why = detail;
                    return result;
                }
            } else if (check.rfind("landing=", 0) == 0) {
                pattern::Signature landing;
                if (!pattern::Compile(check.substr(8).c_str(), landing)) {
                    result.status = CandidateStatus::InternalError;
                    result.why = "the landing check does not compile";
                    return result;
                }
                if (replacement.bytes.size() < 2 ||
                    replacement.bytes[0] != 0xEB || !replacement.mask[0] ||
                    !replacement.mask[1]) {
                    result.status = CandidateStatus::InternalError;
                    result.why = "a landing check needs a two-byte EB xx "
                                 "replacement";
                    return result;
                }
                const int8_t disp = static_cast<int8_t>(replacement.bytes[1]);
                const int64_t landingOffset =
                    static_cast<int64_t>(result.targetOffset) + 2 + disp;
                if (landingOffset < 0 ||
                    static_cast<size_t>(landingOffset) + landing.bytes.size() >
                        targetRegion->size) {
                    result.status = CandidateStatus::CheckFailed;
                    result.why = "the jump lands outside the section";
                    return result;
                }
                const uint8_t* landingAt =
                    targetRegion->base + static_cast<size_t>(landingOffset);
                if (!Matches(landingAt, landing.bytes, landing.mask)) {
                    char detail[192];
                    std::snprintf(
                        detail, sizeof detail,
                        "the jump lands on %s, not the measured %s",
                        HexBytes(landingAt, landing.bytes.size()).c_str(),
                        HexPattern(landing.bytes, landing.mask).c_str());
                    result.status = CandidateStatus::CheckFailed;
                    result.why = detail;
                    return result;
                }
            } else if (check.rfind("lea=", 0) == 0) {
                const size_t colon = check.find(':', 4);
                if (colon == std::string::npos) {
                    result.status = CandidateStatus::InternalError;
                    result.why = "a lea= check needs '<offset>:<anchor>'";
                    return result;
                }
                const std::string offsetText = check.substr(4, colon - 4);
                const std::string anchorName = check.substr(colon + 1);
                char* endText = nullptr;
                const long long leaOffset =
                    std::strtoll(offsetText.c_str(), &endText, 0);
                if (endText == offsetText.c_str() || *endText != '\0' ||
                    leaOffset < 0) {
                    result.status = CandidateStatus::InternalError;
                    result.why = "the lea= offset is not a non-negative number";
                    return result;
                }
                if (hit + static_cast<size_t>(leaOffset) + 7 > region.size) {
                    result.status = CandidateStatus::CheckFailed;
                    result.why = "the LEA runs past the section";
                    return result;
                }
                const uint8_t* const lea = match + leaOffset;
                // Any REX prefix, 8D opcode, mod=00 rm=101: [rip+disp32].
                if ((lea[0] & 0xFB) != 0x48 || lea[1] != 0x8D ||
                    (lea[2] & 0xC7) != 0x05) {
                    result.status = CandidateStatus::CheckFailed;
                    result.why = "the lea= site is not a RIP-relative LEA";
                    return result;
                }
                const int32_t rel = ReadI32(lea + 3);
                // The LEA's destination is usually in .rdata, not this
                // region, so compare absolute addresses rather than checking
                // the destination against the text region's bounds.
                const int64_t destinationOffset =
                    static_cast<int64_t>(hit) + leaOffset + 7 + rel;
                uint8_t* anchor = nullptr;
                std::string why;
                if (!ResolveAnchor(anchorName.c_str(), module, anchors, anchor,
                                   why)) {
                    result.status = CandidateStatus::CheckFailed;
                    result.why = why;
                    return result;
                }
                if (destinationOffset < 0 ||
                    reinterpret_cast<uintptr_t>(region.base) +
                            static_cast<uintptr_t>(destinationOffset) !=
                        reinterpret_cast<uintptr_t>(anchor)) {
                    char detail[192];
                    std::snprintf(detail, sizeof detail,
                                  "the LEA does not load anchor '%s'",
                                  anchorName.c_str());
                    result.status = CandidateStatus::CheckFailed;
                    result.why = detail;
                    return result;
                }
            } else if (check.rfind("float=", 0) == 0) {
                if (spec.kind != Kind::Inline) {
                    result.status = CandidateStatus::InternalError;
                    result.why = "float= is only valid on an Inline write";
                    return result;
                }
                FloatCheck parsed;
                if (!ParseFloatCheck(spec.check, parsed)) {
                    result.status = CandidateStatus::InternalError;
                    result.why = "the float= check does not parse";
                    return result;
                }
                uint32_t bits = 0;
                std::string why;
                if (!FloatAt(module, region, hit, parsed, bits, why)) {
                    result.status = CandidateStatus::CheckFailed;
                    result.why = why;
                    return result;
                }
                if (bits != parsed.bits) {
                    char detail[192];
                    std::snprintf(detail, sizeof detail,
                                  "the site loads %s, not the checked %s",
                                  FloatText(bits).c_str(),
                                  FloatText(parsed.bits).c_str());
                    result.status = CandidateStatus::CheckFailed;
                    result.why = detail;
                    return result;
                }
            } else {
                result.status = CandidateStatus::InternalError;
                result.why = "the table's check is not understood";
                return result;
            }
        }
        result.status = CandidateStatus::Verified;
        result.replacementValue = replacement.bytes;
        result.replacementMask = replacement.mask;
        return result;
    }

    // Already patched?  Compare the site against what the replacement would
    // leave behind, which for `??` tokens includes the byte currently there.
    const std::vector<uint8_t> patched =
        PatchedBytes(target, replacement.bytes, replacement.mask);
    bool already = true;
    for (size_t i = 0; i < patched.size(); ++i) {
        if (target[i] != patched[i]) {
            already = false;
            break;
        }
    }
    if (already) {
        result.status = CandidateStatus::AlreadyApplied;
        result.replacementValue = replacement.bytes;
        result.replacementMask = replacement.mask;
        return result;
    }

    result.status = CandidateStatus::UnexpectedBytes;
    result.why = "the site holds " + HexBytes(target, expected.bytes.size()) +
                 ", not the expected " +
                 HexPattern(expected.bytes, expected.mask);
    return result;
}

// --- resolving one logical write (all of its family candidates) ------------

struct GroupResult {
    bool ok = false;
    bool already = false;
    bool skipped = false;  // optional write this build does not have
    CandidateStatus failure = CandidateStatus::InternalError;
    std::string why;
    const WriteSpec* spec = nullptr;
    size_t targetOffset = 0;
    size_t targetRva = 0;
    Section targetSection = Section::Text;
    std::vector<uint8_t> replacementValue;
    std::vector<uint8_t> replacementMask;
    size_t matchRva = 0;
};

GroupResult ResolveGroup(const std::vector<const WriteSpec*>& candidates,
                         const Module& module, AnchorCache& anchors) {
    GroupResult group;
    group.spec = candidates.front();
    const bool optional = candidates.front()->optional;
    bool anyAlready = false;
    bool anyUnexpected = false;
    std::string unexpectedWhy;

    // An optional write whose section the host does not have is simply not
    // present on this build, not a failure.
    const Region& groupRegion = RegionFor(module, group.spec->section);
    const Region& groupTarget = RegionFor(module, group.spec->target);
    if (optional && (groupRegion.base == nullptr || groupRegion.size == 0 ||
                     groupTarget.base == nullptr || groupTarget.size == 0)) {
        group.skipped = true;
        return group;
    }

    for (const WriteSpec* spec : candidates) {
        const CandidateResult result = ResolveCandidate(*spec, module, anchors);
        switch (result.status) {
            case CandidateStatus::InternalError:
                group.failure = CandidateStatus::InternalError;
                group.why = result.why;
                return group;
            case CandidateStatus::Ambiguous:
                group.failure = CandidateStatus::Ambiguous;
                group.why = result.why;
                return group;
            case CandidateStatus::CheckFailed:
                group.failure = CandidateStatus::CheckFailed;
                group.why = result.why;
                return group;
            case CandidateStatus::UnexpectedBytes:
                anyUnexpected = true;
                if (unexpectedWhy.empty()) {
                    unexpectedWhy = result.why;
                    group.matchRva = result.matchRva;
                }
                break;
            case CandidateStatus::AlreadyApplied:
                anyAlready = true;
                group.already = true;
                group.targetRva = result.targetRva;
                group.targetOffset = result.targetOffset;
                group.targetSection = result.targetSection;
                group.replacementValue = result.replacementValue;
                group.replacementMask = result.replacementMask;
                break;
            case CandidateStatus::Verified:
                if (group.ok) {
                    if (group.targetSection != result.targetSection ||
                        group.targetOffset != result.targetOffset) {
                        group.failure = CandidateStatus::Ambiguous;
                        group.why =
                            "two family candidates both verified but point at "
                            "different sites";
                        group.ok = false;
                        return group;
                    }
                    // Same site reached by two signatures: harmless.
                } else {
                    group.ok = true;
                    group.already = false;
                    group.targetOffset = result.targetOffset;
                    group.targetRva = result.targetRva;
                    group.targetSection = result.targetSection;
                    group.matchRva = result.matchRva;
                    group.replacementValue = result.replacementValue;
                    group.replacementMask = result.replacementMask;
                }
                break;
            case CandidateStatus::Absent:
                break;
        }
    }

    if (group.ok) {
        return group;
    }
    if (anyUnexpected) {
        group.failure = CandidateStatus::UnexpectedBytes;
        group.why = unexpectedWhy;
        return group;
    }
    if (anyAlready) {
        group.already = true;
        return group;
    }
    if (optional) {
        // Every candidate was absent: this build does not carry the write.
        group.skipped = true;
        return group;
    }
    group.failure = CandidateStatus::Absent;
    group.why = "no candidate signature matched this build";
    return group;
}

Outcome OutcomeFor(CandidateStatus status) {
    switch (status) {
        case CandidateStatus::InternalError: return Outcome::InternalError;
        case CandidateStatus::Ambiguous: return Outcome::Ambiguous;
        case CandidateStatus::CheckFailed: return Outcome::CheckFailed;
        case CandidateStatus::UnexpectedBytes: return Outcome::UnexpectedBytes;
        case CandidateStatus::Absent: return Outcome::NoMatch;
        default: return Outcome::InternalError;
    }
}

// --- writing ---------------------------------------------------------------

struct PendingWrite {
    uint8_t* at = nullptr;
    std::vector<uint8_t> bytes;
    std::vector<uint8_t> original;
    Region region;
    const char* label = "";
};

bool WriteAll(const std::vector<PendingWrite>& pending, std::string& why) {
    std::vector<size_t> written;
    bool ok = true;

    for (size_t i = 0; i < pending.size() && ok; ++i) {
        const PendingWrite& write = pending[i];

        // Overlapping writes within one fix would make the rollback ambiguous.
        for (size_t j = 0; j < i; ++j) {
            const PendingWrite& earlier = pending[j];
            const uint8_t* a = write.at;
            const uint8_t* b = earlier.at;
            const uint8_t* ae = a + write.bytes.size();
            const uint8_t* be = b + earlier.bytes.size();
            if (a < be && b < ae) {
                why = "two writes of this fix overlap";
                return false;
            }
        }

        DWORD oldProtect = 0;
        if (!VirtualProtect(write.at, write.bytes.size(), PAGE_EXECUTE_READWRITE,
                            &oldProtect)) {
            why = std::string("VirtualProtect failed at ") +
                  std::to_string(write.at - write.region.base) + " (" +
                  std::to_string(GetLastError()) + ")";
            ok = false;
            break;
        }

        std::memcpy(write.at, write.bytes.data(), write.bytes.size());
        const bool readBack =
            std::memcmp(write.at, write.bytes.data(), write.bytes.size()) == 0;

        DWORD ignored = 0;
        if (!VirtualProtect(write.at, write.bytes.size(), oldProtect,
                            &ignored)) {
            wslog::Warn("[%s] the write is in place but protection could not "
                        "be restored (%lu)", write.label,
                        static_cast<unsigned long>(GetLastError()));
        }
        if (!readBack) {
            why = std::string("write verification failed at ") +
                  std::to_string(write.at - write.region.base);
            ok = false;
            break;
        }
        written.push_back(i);
    }

    if (!ok) {
        // Put back every site this call already changed.  A half-applied fix
        // is worse than one that refused from the start.
        for (const size_t index : written) {
            const PendingWrite& write = pending[index];
            DWORD oldProtect = 0;
            if (VirtualProtect(write.at, write.original.size(),
                               PAGE_EXECUTE_READWRITE, &oldProtect)) {
                std::memcpy(write.at, write.original.data(),
                            write.original.size());
                DWORD ignored = 0;
                VirtualProtect(write.at, write.original.size(), oldProtect,
                               &ignored);
                wslog::Info("[%s] rolled back %zu byte(s) at offset 0x%zX",
                            write.label, write.original.size(),
                            static_cast<size_t>(write.at - write.region.base));
            } else {
                wslog::Error("[%s] ROLLBACK FAILED at offset 0x%zX: the fix is "
                             "partially applied", write.label,
                             static_cast<size_t>(write.at - write.region.base));
            }
        }
        return false;
    }

    for (const PendingWrite& write : pending) {
        if (FlushInstructionCache(GetCurrentProcess(), write.at,
                                  write.bytes.size())) {
            continue;
        }
        wslog::Warn("[%s] FlushInstructionCache failed (%lu); the bytes are "
                    "written but a stale instruction may run", write.label,
                    static_cast<unsigned long>(GetLastError()));
    }
    return true;
}

// --- one fix ---------------------------------------------------------------

FixResult ApplyFix(const Module& module, const Config& config,
                   const FixSpec& fix, AnchorCache& anchors) {
    FixResult result;
    result.key = fix.key;

    // Group the table's writes by label, preserving table order.
    std::vector<std::string> order;
    std::map<std::string, std::vector<const WriteSpec*>> groups;
    for (size_t i = 0; i < kWriteCount; ++i) {
        const WriteSpec& write = kWrites[i];
        if (std::strcmp(write.fix, fix.key) != 0) {
            continue;
        }
        const std::string label = write.label;
        if (groups.find(label) == groups.end()) {
            order.push_back(label);
        }
        groups[label].push_back(&write);
    }

    std::vector<GroupResult> resolved;
    bool anyFailure = false;
    for (const std::string& label : order) {
        const GroupResult group = ResolveGroup(groups[label], module, anchors);
        resolved.push_back(group);
        Site site;
        site.label = groups[label].front()->label;
        site.section = groups[label].front()->target;
        site.matchRva = group.matchRva;
        site.targetRva = group.targetRva;
        site.alreadyApplied = group.already;
        site.skipped = group.skipped;
        result.sites.push_back(site);

        if (group.skipped) {
            wslog::Info("[%s] %s: not present on this build; optional, "
                        "skipped", fix.key, label.c_str());
        } else if (!group.ok && !group.already) {
            anyFailure = true;
            result.outcome = OutcomeFor(group.failure);
            wslog::Warn("[%s] %s: %s -- this fix is skipped and writes nothing",
                        fix.key, label.c_str(), group.why.c_str());
        }
    }

    if (anyFailure) {
        return result;
    }
    if (order.empty()) {
        result.outcome = Outcome::InternalError;
        wslog::Error("[%s] the table has no writes for this fix", fix.key);
        return result;
    }

    std::vector<const GroupResult*> live;
    for (const GroupResult& group : resolved) {
        if (!group.skipped) {
            live.push_back(&group);
        }
    }
    if (live.empty()) {
        result.outcome = Outcome::NoMatch;
        wslog::Info("[%s] every write is optional and absent on this build; "
                    "nothing written", fix.key);
        return result;
    }

    const bool allAlready =
        std::all_of(live.begin(), live.end(),
                    [](const GroupResult* group) { return group->already; });
    if (allAlready) {
        result.outcome = Outcome::AlreadyApplied;
        wslog::Info("[%s] already applied on this client; nothing written",
                    fix.key);
        return result;
    }

    // Everyone agrees on a site.  Describe what would happen before touching
    // anything, so a dry run and a real run produce the same evidence lines.
    std::vector<PendingWrite> pending;
    for (size_t i = 0; i < resolved.size(); ++i) {
        const GroupResult& group = resolved[i];
        if (group.skipped) {
            continue;
        }
        if (group.already) {
            wslog::Info("[%s] %s: already holds its replacement at RVA 0x%zX",
                        fix.key, group.spec->label, group.targetRva);
            continue;
        }
        const Region& region = RegionFor(module, group.targetSection);
        uint8_t* const at = region.base + group.targetOffset;
        PendingWrite write;
        write.at = at;
        write.bytes = PatchedBytes(at, group.replacementValue,
                                   group.replacementMask);
        write.original.assign(at, at + write.bytes.size());
        write.region = region;
        write.label = group.spec->label;
        pending.push_back(write);

        wslog::Info("[%s] %s at %s RVA 0x%zX: %s -> %s", fix.key,
                    group.spec->label, SectionName(group.targetSection),
                    group.targetRva,
                    HexBytes(write.original.data(),
                             write.original.size()).c_str(),
                    HexBytes(write.bytes.data(), write.bytes.size()).c_str());
    }

    if (config.dryRun) {
        result.outcome = Outcome::DryRun;
        wslog::Info("[%s] dry run: nothing written", fix.key);
        return result;
    }

    std::string why;
    if (!WriteAll(pending, why)) {
        result.outcome = Outcome::WriteFailed;
        wslog::Error("[%s] write failed: %s", fix.key, why.c_str());
        return result;
    }

    result.outcome = Outcome::Patched;
    wslog::Info("[%s] patched (%zu site%s)", fix.key, pending.size(),
                pending.size() == 1 ? "" : "s");
    return result;
}

}  // namespace

// --- table lookups ---------------------------------------------------------

const FixSpec* FindFix(const char* key) {
    for (size_t i = 0; i < kFixCount; ++i) {
        if (std::strcmp(kFixes[i].key, key) == 0) {
            return &kFixes[i];
        }
    }
    return nullptr;
}

size_t WriteCountFor(const char* key) {
    std::vector<std::string> labels;
    for (size_t i = 0; i < kWriteCount; ++i) {
        if (std::strcmp(kWrites[i].fix, key) != 0) {
            continue;
        }
        if (std::find(labels.begin(), labels.end(), kWrites[i].label) ==
            labels.end()) {
            labels.push_back(kWrites[i].label);
        }
    }
    return labels.size();
}

const char* ToString(Outcome outcome) {
    switch (outcome) {
        case Outcome::Disabled: return "disabled";
        case Outcome::NoMatch: return "no match";
        case Outcome::Ambiguous: return "ambiguous";
        case Outcome::UnexpectedBytes: return "unexpected bytes";
        case Outcome::CheckFailed: return "check failed";
        case Outcome::AlreadyApplied: return "already applied";
        case Outcome::DryRun: return "dry run";
        case Outcome::Patched: return "patched";
        case Outcome::WriteFailed: return "write failed";
        case Outcome::InternalError: return "internal error";
    }
    return "unknown";
}

const FixResult* Report::Find(const char* key) const {
    for (const FixResult& fix : fixes) {
        if (std::strcmp(fix.key, key) == 0) {
            return &fix;
        }
    }
    return nullptr;
}

// --- configuration ---------------------------------------------------------

bool Config::IsOn(const char* key) const {
    for (const auto& entry : fixes) {
        if (entry.first == key) {
            return entry.second;
        }
    }
    // Every table key has an entry after LoadConfig; this is only reachable
    // when a caller constructs Config by hand in a test.
    const FixSpec* spec = FindFix(key);
    return spec != nullptr && spec->defaultOn;
}

void LoadConfig(const std::string& iniPath, Config& out) {
    out = Config{};

    const bool exists =
        GetFileAttributesA(iniPath.c_str()) != INVALID_FILE_ATTRIBUTES;
    if (!exists) {
        wslog::Info("no %s; using the compiled-in defaults (Enabled=1, "
                    "DryRun=0, every fix on)", iniPath.c_str());
    } else {
        const std::string enabledText = ReadKey(iniPath, kIniSection, "Enabled");
        if (enabledText.empty() && !IsMissing(enabledText)) {
            wslog::Warn("[billy_fixes] Enabled is empty; using default 1");
        } else if (!IsMissing(enabledText)) {
            bool enabled = true;
            if (ParseBool(enabledText, enabled)) {
                out.enabled = enabled;
            } else {
                wslog::Warn("[billy_fixes] Enabled=\"%s\" is not a boolean; "
                            "using default 1", Trim(enabledText).c_str());
            }
        }

        const std::string dryRunText = ReadKey(iniPath, kIniSection, "DryRun");
        if (dryRunText.empty() && !IsMissing(dryRunText)) {
            wslog::Warn("[billy_fixes] DryRun is empty; using default 0");
        } else if (!IsMissing(dryRunText)) {
            bool dryRun = false;
            if (ParseBool(dryRunText, dryRun)) {
                out.dryRun = dryRun;
            } else {
                wslog::Warn("[billy_fixes] DryRun=\"%s\" is not a boolean; "
                            "using default 0", Trim(dryRunText).c_str());
            }
        }
    }

    for (size_t i = 0; i < kFixCount; ++i) {
        const FixSpec& fix = kFixes[i];
        bool on = fix.defaultOn;
        if (exists) {
            const std::string text = ReadKey(iniPath, kFixesSection, fix.key);
            if (text.empty() && !IsMissing(text)) {
                wslog::Warn("[Fixes] %s is empty; using default %d", fix.key,
                            fix.defaultOn ? 1 : 0);
            } else if (!IsMissing(text)) {
                bool parsed = on;
                if (ParseBool(text, parsed)) {
                    on = parsed;
                } else {
                    wslog::Warn("[Fixes] %s=\"%s\" is not a boolean; using "
                                "default %d", fix.key, Trim(text).c_str(),
                                fix.defaultOn ? 1 : 0);
                }
            }
        }
        out.fixes.emplace_back(fix.key, on);
    }

    // A typo in a fix name would otherwise silently keep that fix at its
    // default.  Enumerate the section and name the keys the table does not.
    if (exists) {
        std::vector<char> section(4096);
        const DWORD n = GetPrivateProfileSectionA(
            kFixesSection, section.data(),
            static_cast<DWORD>(section.size()), iniPath.c_str());
        if (n > 0 && n < section.size() - 2) {
            const char* line = section.data();
            while (*line != '\0') {
                const std::string entry = line;
                const size_t equals = entry.find('=');
                const std::string key =
                    Trim(equals == std::string::npos ? entry
                                                     : entry.substr(0, equals));
                if (!key.empty() && FindFix(key.c_str()) == nullptr) {
                    wslog::Warn("[Fixes] unknown key \"%s\"; not a fix in this "
                                "DLL -- ignored", key.c_str());
                }
                line += entry.size() + 1;
            }
        }
    }

    size_t on = 0;
    for (const auto& entry : out.fixes) {
        on += entry.second ? 1 : 0;
    }
    wslog::Info("[billy_fixes] Enabled=%d DryRun=%d, %zu of %zu fixes on (%s)",
                out.enabled ? 1 : 0, out.dryRun ? 1 : 0, on, out.fixes.size(),
                iniPath.c_str());
}

// --- the host's sections ---------------------------------------------------

bool HostSection(const char* name, Region& out) {
    out = Region{};
    HMODULE module = GetModuleHandleA(nullptr);
    if (module == nullptr) {
        return false;
    }
    const auto* base = reinterpret_cast<const uint8_t*>(module);
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0) {
        return false;
    }
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(
        base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE ||
        nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        return false;
    }
    const IMAGE_SECTION_HEADER* section = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++section) {
        char sectionName[9] = {0};
        std::memcpy(sectionName, section->Name, 8);
        if (std::strcmp(sectionName, name) != 0) {
            continue;
        }
        size_t size = section->Misc.VirtualSize;
        if (size == 0) {
            size = section->SizeOfRawData;
        }
        out.base = const_cast<uint8_t*>(base) + section->VirtualAddress;
        out.size = size;
        out.rva = section->VirtualAddress;
        return true;
    }
    return false;
}

bool HostFunctionRanges(std::vector<FunctionRange>& out) {
    out.clear();
    HMODULE module = GetModuleHandleA(nullptr);
    if (module == nullptr) {
        return false;
    }
    const auto* base = reinterpret_cast<const uint8_t*>(module);
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0) {
        return false;
    }
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(
        base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE ||
        nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        return false;
    }
    uint32_t text_rva = 0;
    const IMAGE_SECTION_HEADER* section = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++section) {
        char sectionName[9] = {0};
        std::memcpy(sectionName, section->Name, 8);
        if (std::strcmp(sectionName, ".text") == 0) {
            text_rva = section->VirtualAddress;
            break;
        }
    }
    if (text_rva == 0) {
        return false;
    }
    const IMAGE_DATA_DIRECTORY& table =
        nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
    if (table.VirtualAddress == 0 ||
        table.Size < sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY) ||
        static_cast<uint64_t>(table.VirtualAddress) + table.Size >
            nt->OptionalHeader.SizeOfImage) {
        return false;
    }
    const auto* entries = reinterpret_cast<const IMAGE_RUNTIME_FUNCTION_ENTRY*>(
        base + table.VirtualAddress);
    const size_t count = table.Size / sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY);
    std::vector<FunctionRange> ranges;
    for (size_t i = 0; i < count; ++i) {
        const uint32_t begin = entries[i].BeginAddress;
        const uint32_t end = entries[i].EndAddress;
        if (begin == 0 && end == 0) {
            break;
        }
        if (end <= begin || begin < text_rva) {
            continue;
        }
        ranges.push_back(FunctionRange{begin - text_rva, end - text_rva});
    }
    std::sort(ranges.begin(), ranges.end(),
              [](const FunctionRange& a, const FunctionRange& b) {
                  return a.begin < b.begin;
              });
    // Chained unwind fragments are consecutive entries; merge them so one
    // function is one extent.
    for (const FunctionRange& range : ranges) {
        if (!out.empty() && out.back().end == range.begin) {
            out.back().end = std::max(out.back().end, range.end);
        } else {
            out.push_back(range);
        }
    }
    return !out.empty();
}

// --- top level -------------------------------------------------------------

Report Apply(const Module& module, const Config& config) {
    Report report;
    AnchorCache anchors;

    if (!config.enabled) {
        for (size_t i = 0; i < kFixCount; ++i) {
            FixResult fix;
            fix.key = kFixes[i].key;
            fix.outcome = Outcome::Disabled;
            report.fixes.push_back(fix);
            ++report.disabled;
        }
        wslog::Info("billy_fixes Enabled=0; nothing scanned or patched");
        return report;
    }

    wslog::Info("host .text at %p (%zu bytes, RVA 0x%zX), .rdata at %p "
                "(%zu bytes, RVA 0x%zX), .data at %p (%zu bytes, RVA 0x%zX)",
                static_cast<void*>(module.text.base), module.text.size,
                module.text.rva, static_cast<void*>(module.rdata.base),
                module.rdata.size, module.rdata.rva,
                static_cast<void*>(module.data.base), module.data.size,
                module.data.rva);

    for (size_t i = 0; i < kFixCount; ++i) {
        const FixSpec& spec = kFixes[i];
        if (!config.IsOn(spec.key)) {
            FixResult fix;
            fix.key = spec.key;
            fix.outcome = Outcome::Disabled;
            report.fixes.push_back(fix);
            ++report.disabled;
            wslog::Info("[%s] disabled by the ini; nothing scanned", spec.key);
            continue;
        }

        const FixResult fix = ApplyFix(module, config, spec, anchors);
        report.fixes.push_back(fix);
        switch (fix.outcome) {
            case Outcome::Patched: ++report.applied; break;
            case Outcome::AlreadyApplied: ++report.already; break;
            case Outcome::Disabled: ++report.disabled; break;
            case Outcome::WriteFailed:
            case Outcome::InternalError: ++report.failed; break;
            default: ++report.skipped; break;
        }
    }

    wslog::Info("billy_fixes finished: %zu applied, %zu already, %zu disabled, "
                "%zu skipped, %zu failed",
                report.applied, report.already, report.disabled,
                report.skipped, report.failed);
    return report;
}

}  // namespace billy
