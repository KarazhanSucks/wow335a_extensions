// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
#include "mail_fix_core.h"

#include "common/log.h"
#include "common/pattern.h"

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <utility>

namespace mailfix {
namespace {

constexpr char kIniSection[] = "mail_fix";

// GetPrivateProfileStringA cannot distinguish "key absent" from "key present
// with an empty value", so ask for this sentinel as the default and compare.
// No plausible ini value is a single 0x01 byte.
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

std::string ReadString(const std::string& iniPath, const char* key) {
    char buffer[128] = {0};
    const DWORD n =
        GetPrivateProfileStringA(kIniSection, key, kMissing, buffer, sizeof buffer,
                                 iniPath.c_str());
    if (n == 0 || n >= sizeof buffer) {
        return {};
    }
    return std::string(buffer, n);
}

bool IsMissing(const std::string& value) {
    return value.size() == 1 && value[0] == kMissing[0];
}

// Strict: the whole trimmed string must be a base-10 integer.
bool ParseLong(const std::string& text, long& out) {
    const std::string s = Trim(text);
    if (s.empty()) {
        return false;
    }
    errno = 0;
    char* end = nullptr;
    const long value = std::strtol(s.c_str(), &end, 10);
    if (end == s.c_str() || *end != '\0' || errno == ERANGE) {
        return false;
    }
    out = value;
    return true;
}

// 1/0 and the documented word forms, case-insensitively.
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

bool ParseCooldown(const std::string& text, DWORD& out) {
    long value = 0;
    if (!ParseLong(text, value) || value < static_cast<long>(kMinCooldownMs) ||
        value > static_cast<long>(kMaxCooldownMs)) {
        return false;
    }
    out = static_cast<DWORD>(value);
    return true;
}

int32_t ReadI32(const uint8_t* p) {
    int32_t value = 0;
    std::memcpy(&value, p, sizeof value);
    return value;
}

uint32_t ReadU32(const uint8_t* p) {
    uint32_t value = 0;
    std::memcpy(&value, p, sizeof value);
    return value;
}

size_t RvaOf(const Buffer& buffer, const uint8_t* address) {
    // In the DLL, base is moduleBase + sectionRva, so this subtraction is the
    // image base.  Nothing is dereferenced here; it is for log output only.
    const uintptr_t imageBase =
        reinterpret_cast<uintptr_t>(buffer.base) - buffer.rvaOfBase;
    const uintptr_t value = reinterpret_cast<uintptr_t>(address);
    return value >= imageBase ? static_cast<size_t>(value - imageBase) : 0;
}

uintptr_t TargetOf(const uint8_t* instruction, size_t length, int32_t disp) {
    return reinterpret_cast<uintptr_t>(instruction) + length +
           static_cast<uintptr_t>(static_cast<intptr_t>(disp));
}

// A guard candidate is `cmp dword ptr [rip+disp32], 0` immediately followed by
// a conditional jump.  Both compiler codegen variants use `0F 85`; `75` is
// accepted so a future compiler choosing the short form is not mistaken for a
// layout change.  Returns false when the bytes at `p` are not that shape.
bool IsGuardCompare(const uint8_t* p, const uint8_t* end) {
    if (static_cast<size_t>(end - p) < kGuardShapeLength) {
        return false;
    }
    return p[0] == 0x83 && p[1] == 0x3D && p[6] == 0x00 &&
           (p[7] == 0x75 || (p[7] == 0x0F && p[8] == 0x85));
}

// Order matters: structure first, then the value being written.  A value check
// against the wrong instruction would happily report "already configured" on a
// client build where the signature landed in an unrelated function.
Result VerifyAndPatch(const Buffer& buffer, const Config& config, size_t hit) {
    Result result;
    result.matchOffset = hit;
    result.matchRva = buffer.rvaOfBase + hit;

    uint8_t* const site = buffer.base + hit;

    // --- the two stores must name adjacent 4-byte fields -------------------
    const int32_t firstDisp = ReadI32(site + kFirstStoreDispOffset);
    const int32_t secondDisp = ReadI32(site + kSecondStoreDispOffset);
    const uintptr_t firstTarget =
        TargetOf(site + kFirstStoreOffset, kFirstStoreLength, firstDisp);
    const uintptr_t secondTarget =
        TargetOf(site + kSecondStoreOffset, kSecondStoreLength, secondDisp);

    result.adjacencyEvaluated = true;
    result.firstTargetRva =
        RvaOf(buffer, reinterpret_cast<const uint8_t*>(firstTarget));
    result.secondTargetRva =
        RvaOf(buffer, reinterpret_cast<const uint8_t*>(secondTarget));
    result.adjacencyOk = firstTarget + 4 == secondTarget;

    wslog::Info("structural check: m_nextUpdateTime RVA 0x%zX, "
                "m_commandPending RVA 0x%zX (adjacency %s)",
                result.firstTargetRva, result.secondTargetRva,
                result.adjacencyOk ? "ok" : "BROKEN");

    if (!result.adjacencyOk) {
        wslog::Warn("the two stores do not name adjacent fields "
                    "(0x%zX + 4 != 0x%zX); this is not the throttle site -- "
                    "refusing to patch",
                    result.firstTargetRva, result.secondTargetRva);
        result.outcome = Outcome::AdjacencyMismatch;
        return result;
    }

    // --- the in-flight guard should name m_commandPending ------------------
    //
    // This check is hardening, not identification: if the guard shape cannot
    // be found unambiguously it is skipped rather than allowed to reject a
    // correct site.  The one case that *is* rejected is a single, unambiguous
    // guard candidate naming some other field -- that says the function's
    // shape changed underneath a matching signature.
    const size_t windowStart = hit > kGuardWindow ? hit - kGuardWindow : 0;
    std::vector<std::pair<size_t, uintptr_t>> guards;
    for (size_t p = windowStart; p + kGuardShapeLength <= hit; ++p) {
        const uint8_t* candidate = buffer.base + p;
        if (!IsGuardCompare(candidate, buffer.base + buffer.size)) {
            continue;
        }
        const int32_t disp = ReadI32(candidate + 2);
        guards.emplace_back(p, TargetOf(candidate, kGuardCompareLength, disp));
    }

    if (guards.size() == 1) {
        result.guardEvaluated = true;
        result.guardRva = buffer.rvaOfBase + guards[0].first;
        result.guardOk = guards[0].second == secondTarget;
        wslog::Info("structural check: in-flight guard at RVA 0x%zX names "
                    "RVA 0x%zX (%s)",
                    result.guardRva, RvaOf(buffer, reinterpret_cast<const uint8_t*>(
                                                       guards[0].second)),
                    result.guardOk ? "m_commandPending" : "a different field");
        if (!result.guardOk) {
            wslog::Warn("the in-flight guard does not name m_commandPending; "
                        "the function shape changed under a matching "
                        "signature -- refusing to patch");
            result.outcome = Outcome::GuardMismatch;
            return result;
        }
    } else if (guards.empty()) {
        wslog::Info("structural check: no cmp [rip+disp],0/jne guard within "
                    "0x%zX bytes before the site; guard check skipped "
                    "(adjacency already passed)", kGuardWindow);
    } else {
        // More than one guard-shaped compare.  The closest match is positive
        // evidence if it names the field; otherwise guessing which one is the
        // in-flight guard would be exactly the kind of guess this plugin
        // refuses to make, so the check is skipped.
        const auto& closest = guards.back();
        if (closest.second == secondTarget) {
            result.guardEvaluated = true;
            result.guardRva = buffer.rvaOfBase + closest.first;
            result.guardOk = true;
            wslog::Info("structural check: %zu guard-shaped compares before the "
                        "site; the closest (RVA 0x%zX) names m_commandPending",
                        guards.size(), result.guardRva);
        } else {
            wslog::Info("structural check: %zu guard-shaped compares before the "
                        "site and the closest does not name m_commandPending; "
                        "guard check skipped (adjacency already passed)",
                        guards.size());
        }
    }

    // --- the value ---------------------------------------------------------
    const DWORD current = ReadU32(site + kImmediateOffset);
    result.oldValue = current;
    result.newValue = config.cooldownMs;

    if (current != kStockCooldownMs && current != config.cooldownMs) {
        wslog::Warn("immediate at RVA 0x%zX is 0x%lX, which is neither the "
                    "stock 0xEA60 nor the configured CooldownMs 0x%lX; "
                    "refusing to overwrite an unrecognised value",
                    result.matchRva, static_cast<unsigned long>(current),
                    static_cast<unsigned long>(config.cooldownMs));
        if (current == 1) {
            wslog::Warn("this client looks like it was already patched by "
                        "a fixed-offset patcher; set CooldownMs=1 to adopt "
                        "that value");
        }
        result.outcome = Outcome::UnexpectedValue;
        return result;
    }

    if (current == config.cooldownMs) {
        wslog::Info("mail throttle at RVA 0x%zX is already 0x%lX "
                    "(CooldownMs=%lu); nothing written",
                    result.matchRva, static_cast<unsigned long>(current),
                    static_cast<unsigned long>(config.cooldownMs));
        result.outcome = Outcome::AlreadyConfigured;
        return result;
    }

    if (config.dryRun) {
        wslog::Info("mail throttle at RVA 0x%zX holds 0x%lX -> 0x%lX "
                    "(dry run, not written)",
                    result.matchRva, static_cast<unsigned long>(current),
                    static_cast<unsigned long>(config.cooldownMs));
        result.outcome = Outcome::DryRun;
        return result;
    }

    // --- write -------------------------------------------------------------
    uint8_t* const immediate = site + kImmediateOffset;
    DWORD oldProtect = 0;
    if (!VirtualProtect(immediate, sizeof(DWORD), PAGE_EXECUTE_READWRITE,
                        &oldProtect)) {
        wslog::Error("VirtualProtect failed at RVA 0x%zX (%lu); nothing patched",
                     result.matchRva, static_cast<unsigned long>(GetLastError()));
        result.outcome = Outcome::WriteFailed;
        return result;
    }

    const DWORD value = config.cooldownMs;
    std::memcpy(immediate, &value, sizeof value);

    // Read back through the patched page before restoring protection.  This is
    // cheap and turns a silently-failed write into a logged failure.
    const DWORD readBack = ReadU32(immediate);
    if (readBack != value) {
        DWORD ignored = 0;
        VirtualProtect(immediate, sizeof(DWORD), oldProtect, &ignored);
        wslog::Error("write verification failed at RVA 0x%zX: read back 0x%lX "
                     "instead of 0x%lX", result.matchRva,
                     static_cast<unsigned long>(readBack),
                     static_cast<unsigned long>(value));
        result.outcome = Outcome::WriteFailed;
        return result;
    }

    DWORD restored = 0;
    if (!VirtualProtect(immediate, sizeof(DWORD), oldProtect, &restored)) {
        // The patch is in place; the page is just left writable.  Say so.
        wslog::Warn("patch applied but protection could not be restored at "
                    "RVA 0x%zX (%lu)", result.matchRva,
                    static_cast<unsigned long>(GetLastError()));
    }
    if (!FlushInstructionCache(GetCurrentProcess(), immediate, sizeof(DWORD))) {
        wslog::Warn("FlushInstructionCache failed at RVA 0x%zX (%lu); the "
                    "write is in place but a stale instruction may run",
                    result.matchRva, static_cast<unsigned long>(GetLastError()));
    }

    wslog::Info("mail throttle at RVA 0x%zX holds 0x%lX -> 0x%lX; patched "
                "(protection restored, instruction cache flushed)",
                result.matchRva, static_cast<unsigned long>(current),
                static_cast<unsigned long>(value));
    result.outcome = Outcome::Patched;
    return result;
}

}  // namespace

const char* ToString(Outcome outcome) {
    switch (outcome) {
        case Outcome::Disabled: return "disabled";
        case Outcome::NoMatch: return "no match";
        case Outcome::Ambiguous: return "ambiguous";
        case Outcome::AdjacencyMismatch: return "adjacency mismatch";
        case Outcome::GuardMismatch: return "guard mismatch";
        case Outcome::UnexpectedValue: return "unexpected value";
        case Outcome::AlreadyConfigured: return "already configured";
        case Outcome::DryRun: return "dry run";
        case Outcome::Patched: return "patched";
        case Outcome::WriteFailed: return "write failed";
        case Outcome::InternalError: return "internal error";
    }
    return "unknown";
}

void LoadConfig(const std::string& iniPath, Config& out) {
    out = Config{};

    if (GetFileAttributesA(iniPath.c_str()) == INVALID_FILE_ATTRIBUTES) {
        wslog::Info("no %s; using defaults Enabled=1 DryRun=0 CooldownMs=%lu",
                    iniPath.c_str(),
                    static_cast<unsigned long>(kDefaultCooldownMs));
        return;
    }

    const std::string enabledText = ReadString(iniPath, "Enabled");
    if (enabledText.empty() && !IsMissing(enabledText)) {
        // Empty value: malformed.  (A missing key yields the sentinel, which
        // IsMissing catches below.)
        wslog::Warn("[mail_fix] Enabled is empty; using default 1");
    } else if (!IsMissing(enabledText)) {
        bool enabled = true;
        if (ParseBool(enabledText, enabled)) {
            out.enabled = enabled;
        } else {
            wslog::Warn("[mail_fix] Enabled=\"%s\" is not a boolean; "
                        "using default 1", Trim(enabledText).c_str());
        }
    }

    const std::string dryRunText = ReadString(iniPath, "DryRun");
    if (dryRunText.empty() && !IsMissing(dryRunText)) {
        wslog::Warn("[mail_fix] DryRun is empty; using default 0");
    } else if (!IsMissing(dryRunText)) {
        bool dryRun = false;
        if (ParseBool(dryRunText, dryRun)) {
            out.dryRun = dryRun;
        } else {
            wslog::Warn("[mail_fix] DryRun=\"%s\" is not a boolean; "
                        "using default 0", Trim(dryRunText).c_str());
        }
    }

    const std::string cooldownText = ReadString(iniPath, "CooldownMs");
    if (cooldownText.empty() && !IsMissing(cooldownText)) {
        wslog::Warn("[mail_fix] CooldownMs is empty; using default %lu",
                    static_cast<unsigned long>(kDefaultCooldownMs));
    } else if (!IsMissing(cooldownText)) {
        DWORD cooldown = kDefaultCooldownMs;
        if (ParseCooldown(cooldownText, cooldown)) {
            out.cooldownMs = cooldown;
        } else {
            wslog::Warn("[mail_fix] CooldownMs=\"%s\" is not an integer in "
                        "%lu..%lu; using default %lu",
                        Trim(cooldownText).c_str(),
                        static_cast<unsigned long>(kMinCooldownMs),
                        static_cast<unsigned long>(kMaxCooldownMs),
                        static_cast<unsigned long>(kDefaultCooldownMs));
        }
    }

    wslog::Info("[mail_fix] Enabled=%d DryRun=%d CooldownMs=%lu (%s)",
                out.enabled ? 1 : 0, out.dryRun ? 1 : 0,
                static_cast<unsigned long>(out.cooldownMs), iniPath.c_str());
}

Result Apply(const Buffer& buffer, const Config& config) {
    Result result;

    if (!config.enabled) {
        wslog::Info("Enabled=0; nothing scanned or patched");
        result.outcome = Outcome::Disabled;
        return result;
    }
    if (buffer.base == nullptr || buffer.size < kSignatureLength) {
        wslog::Error("the supplied code buffer is empty or too small; "
                     "nothing patched");
        result.outcome = Outcome::InternalError;
        return result;
    }

    pattern::Signature signature;
    if (!pattern::Compile(kSignature, signature)) {
        // A literal in this file failed to parse: a build bug, not a client
        // layout change.  Still fail closed.
        wslog::Error("the built-in signature failed to compile (internal "
                     "error); nothing patched");
        result.outcome = Outcome::InternalError;
        return result;
    }

    const std::vector<size_t> hits = pattern::Scan(buffer.base, buffer.size, signature);

    if (hits.empty()) {
        wslog::Warn("mail throttle signature not found in .text -- the client "
                    "layout has changed; re-derive the signature for this "
                    "client build; nothing patched");
        result.outcome = Outcome::NoMatch;
        return result;
    }
    if (hits.size() > 1) {
        wslog::Warn("mail throttle signature matched %zu times -- ambiguous; "
                    "refusing to guess and patching nothing", hits.size());
        result.candidateOffsets = hits;
        for (const size_t hit : hits) {
            result.candidateRvas.push_back(buffer.rvaOfBase + hit);
            wslog::Warn("    candidate at .text offset 0x%zX (RVA 0x%zX)", hit,
                        buffer.rvaOfBase + hit);
        }
        result.outcome = Outcome::Ambiguous;
        return result;
    }

    const size_t hit = hits[0];
    wslog::Info("mail throttle signature matched once at .text offset 0x%zX "
                "(RVA 0x%zX)", hit, buffer.rvaOfBase + hit);
    return VerifyAndPatch(buffer, config, hit);
}

}  // namespace mailfix
