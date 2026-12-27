// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
#define WIN32_LEAN_AND_MEAN
#include "sites.h"

#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <vector>

#include "pattern.h"
#include "hook64/decode.h"

namespace sites {
namespace {

// Each signature is a hex byte string where `??` is one wildcard byte.
constexpr char kOpenFileThunk[] =
    "4C 8B CA 45 33 C0 48 8B D1 33 C9 E9";

constexpr char kMpqOpen[] =
    "48 83 EC 58 48 8B 05 ?? ?? ?? ?? 48 33 C4 48 89 44 24 40 "
    "0F 10 05 ?? ?? ?? ?? 4C 89 4C 24 20 45 8B C8 4C 8D 44 24 30 "
    "0F 11 44 24 30 E8 ?? ?? ?? ?? 48 8B 4C 24 40 48 33 CC E8";

constexpr char kMpqDigest[] =
    "40 55 53 56 57 41 54 41 55 41 56 41 57 48 8D AC 24 E8 FE FF FF "
    "48 81 EC 18 02 00 00 48 8B 05 ?? ?? ?? ?? 48 33 C4 48 89 85 00 01 "
    "00 00 41 8B F1 4C 8B F2 4C 8B BD 80 01 00 00 45 33 ED 41 8B DD";

// The same digest overload as MSVC emitted it in WowClient64: the frame is
// 0x258, the frame pointer is `lea rbp,[rsp-0x158]`, the stack cookie sits at
// [rbp+0x140], and the argument registers are allocated differently.  The
// signature fixes the whole prologue, including the frame immediate, so a
// near miss is refused.
constexpr char kMpqDigestMsvc[] =
    "40 55 53 56 57 41 54 41 55 41 56 41 57 48 8D AC 24 A8 FE FF FF "
    "48 81 EC 58 02 00 00 48 8B 05 ?? ?? ?? ?? 48 33 C4 48 89 85 40 01 "
    "00 00 45 8B F1 4D 8B E0 4C 8B FA 48 8B F9 4C 8B AD C0 01 00 00 33 C0 "
    "8B D8 49 89 45 00";

// The same digest overload on the v0.9.2 rebuilds: the frame and the first
// four argument moves are unchanged, but the stack-argument load and the
// output store re-allocated their registers.  v0.9.2-1958706b loads the
// output pointer into rax and saves it at [rsp+0x70], clears with ecx/ebx and
// stores through rax; v0.9.2-8ce11531 loads it into r12, clears with
// eax/ebx and stores through r12.
constexpr char kMpqDigestMsvcV092a[] =
    "40 55 53 56 57 41 54 41 55 41 56 41 57 48 8D AC 24 A8 FE FF FF "
    "48 81 EC 58 02 00 00 48 8B 05 ?? ?? ?? ?? 48 33 C4 48 89 85 40 01 "
    "00 00 45 8B F1 4D 8B E8 4C 8B FA 48 8B F9 48 8B 85 C0 01 00 00 "
    "48 89 44 24 70 33 C9 8B D9 48 89 08";
constexpr char kMpqDigestMsvcV092b[] =
    "40 55 53 56 57 41 54 41 55 41 56 41 57 48 8D AC 24 A8 FE FF FF "
    "48 81 EC 58 02 00 00 48 8B 05 ?? ?? ?? ?? 48 33 C4 48 89 85 40 01 "
    "00 00 45 8B F1 4D 8B E8 4C 8B FA 48 8B F9 4C 8B A5 C0 01 00 00 33 C0 "
    "8B D8 49 89 04 24";

constexpr char kReadFile[] =
    "40 53 56 57 41 56 41 57 48 81 EC 50 01 00 00 48 8B 05 ?? ?? ?? ?? "
    "48 33 C4 48 89 84 24 30 01 00 00 48 8B D9 49 8B F9 33 C9 41 8B F0 "
    "4C 8B FA E8";

// WowClient64's SFileReadFile: MSVC saves rbp as well, uses a 0x148 frame and
// keeps the requested length in ebp rather than esi.  The stream-type switch
// (`mov eax,[rbx]; cmp eax,5; ja rel32`) is at offset 0x5d, inside the first
// 0x100 bytes the structural check scans.
constexpr char kReadFileMsvc[] =
    "40 53 55 56 57 41 56 41 57 48 81 EC 48 01 00 00 48 8B 05 ?? ?? ?? ?? "
    "48 33 C4 48 89 84 24 30 01 00 00 48 8B D9 49 8B F9 33 C9 41 8B E8 "
    "4C 8B FA E8";

// v0.9.2-1958706b's SFileReadFile: no saved rbp and no r15 push (frame
// 0x148), the requested length is in esi (41 8B F0) and the data pointer in
// r14 (4C 8B F2).  The 8ce11531 rebuild went back to the legacy kReadFile
// spelling (frame 0x150, r15 push) above.
constexpr char kReadFileMsvcV092a[] =
    "40 53 56 57 41 56 48 81 EC 48 01 00 00 48 8B 05 ?? ?? ?? ?? "
    "48 33 C4 48 89 84 24 30 01 00 00 48 8B D9 49 8B F9 33 C9 41 8B F0 "
    "4C 8B F2 E8";

// Measured OpenEx prologues.  Old: five pushes including r13, frame 0x188.
// New: no r13, frame 0x160.  Both begin with rbx, rbp, rsi, rdi, r12.
constexpr uint8_t kOpenExPrefixOld[] = {
    0x40, 0x53, 0x55, 0x56, 0x57, 0x41, 0x54, 0x41,
    0x55, 0x41, 0x56, 0x41, 0x57, 0x48, 0x81, 0xEC,
};
constexpr uint8_t kOpenExPrefixNew[] = {
    0x40, 0x53, 0x55, 0x56, 0x57, 0x41, 0x54, 0x41,
    0x56, 0x41, 0x57, 0x48, 0x81, 0xEC,
};
constexpr uint32_t kOpenExFrameOld = 0x188;
constexpr uint32_t kOpenExFrameNew = 0x160;

// The read dispatch's stream-type switch.  Older builds use a rel8 `ja`; newer
// ones use the rel32 form.
constexpr uint8_t kReadSwitchOld[] = {0x8B, 0x03, 0x83, 0xF8, 0x05, 0x77};
constexpr uint8_t kReadSwitchNew[] = {
    0x8B, 0x03, 0x83, 0xF8, 0x05, 0x0F, 0x87,
};

// cmp dword ptr [rsp+disp8], 0x43424457 ('WDBC') -- the legacy/Waystone form.
constexpr char kWdbcCompare[] = "81 7C 24 ?? 57 44 42 43";

// WowClient64's form: mov eax,[rbp+disp8]; cmp eax, 0x43424457.  The `3D`
// immediate compare starts three bytes into the match.
constexpr char kWdbcCompareMsvc[] = "8B 45 ?? 3D 57 44 42 43";
constexpr size_t kWdbcCompareMsvcOpcode = 3;

uint8_t* g_text = nullptr;
size_t g_textSize = 0;
uintptr_t g_moduleBase = 0;

void Note(Resolution& out, const char* fmt, ...) {
    char body[512];
    va_list args;
    va_start(args, fmt);
    const int n = std::vsnprintf(body, sizeof(body), fmt, args);
    va_end(args);
    if (n < 0) return;
    out.notes.append(body, static_cast<size_t>(
                               n < static_cast<int>(sizeof(body))
                                   ? n
                                   : static_cast<int>(sizeof(body)) - 1));
    out.notes.push_back('\n');
}

bool InText(const uint8_t* p, size_t n) {
    if (!g_text || !p) return false;
    const uintptr_t start = reinterpret_cast<uintptr_t>(g_text);
    const uintptr_t at = reinterpret_cast<uintptr_t>(p);
    return at >= start && at + n <= start + g_textSize && at + n >= at;
}

size_t BytesToTextEnd(const uint8_t* p) {
    if (!InText(p, 1)) return 0;
    const uintptr_t start = reinterpret_cast<uintptr_t>(g_text);
    const uintptr_t at = reinterpret_cast<uintptr_t>(p);
    return static_cast<size_t>((start + g_textSize) - at);
}

uint32_t ReadU32(const uint8_t* p) {
    uint32_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

int32_t ReadI32(const uint8_t* p) {
    int32_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

// `call` at `p` (p points at the E8).  Returns null outside .text.
uint8_t* CallTarget(const uint8_t* p) {
    if (!p || p[0] != 0xE8) return nullptr;
    const int64_t target = reinterpret_cast<int64_t>(p) + 5 + ReadI32(p + 1);
    uint8_t* result = reinterpret_cast<uint8_t*>(target);
    return InText(result, 1) ? result : nullptr;
}

// Number of `call rel32` instructions in [p, p+window) whose target is
// `target`.  The window is walked as whole instructions, not as a byte scan:
// an 0xE8 inside a displacement is not a call, and a structural check that
// counted it would accept a function that does not actually call the site.
int CountCallsTo(const uint8_t* p, size_t window, const uint8_t* target) {
    if (!p || !target) return 0;
    int count = 0;
    size_t at = 0;
    while (at < window) {
        // Decode past the window's end by an instruction's maximum length so
        // an instruction that straddles the boundary does not stop the walk
        // before the call it was looking for.  The bytes are still inside
        // .text, which InText has already established.
        size_t available = BytesToTextEnd(p + at);
        const size_t want = window - at + 15;
        if (available > want) available = want;
        x64::Insn insn;
        if (!x64::Decode(p + at, available, insn)) break;
        if (p[at] == 0xE8 && insn.relative && insn.relSize == 4) {
            const int64_t dest =
                reinterpret_cast<int64_t>(p + at) + insn.length +
                ReadI32(p + at + insn.relOffset);
            if (reinterpret_cast<const uint8_t*>(dest) == target) ++count;
        }
        at += insn.length;
    }
    return count;
}

bool OpenExShape(uint8_t* openEx, uint32_t& shape, std::string& why) {
    const size_t available = BytesToTextEnd(openEx);
    if (available < 24) {
        why = "OpenEx is too close to the end of .text to verify";
        return false;
    }
    if (std::memcmp(openEx, kOpenExPrefixOld, sizeof(kOpenExPrefixOld)) == 0) {
        const uint32_t frame = ReadU32(openEx + sizeof(kOpenExPrefixOld));
        if (frame != kOpenExFrameOld) {
            char buf[128];
            std::snprintf(buf, sizeof(buf),
                          "OpenEx has the older push sequence but frame 0x%X, "
                          "not 0x%X", frame, kOpenExFrameOld);
            why = buf;
            return false;
        }
        shape = 1;
        return true;
    }
    if (std::memcmp(openEx, kOpenExPrefixNew, sizeof(kOpenExPrefixNew)) == 0) {
        const uint32_t frame = ReadU32(openEx + sizeof(kOpenExPrefixNew));
        if (frame != kOpenExFrameNew) {
            char buf[128];
            std::snprintf(buf, sizeof(buf),
                          "OpenEx has the newer push sequence but frame 0x%X, "
                          "not 0x%X", frame, kOpenExFrameNew);
            why = buf;
            return false;
        }
        shape = 2;
        return true;
    }
    why = "OpenEx prologue matches neither measured shape";
    return false;
}

uint8_t* ResolveSignature(const char* signature, const char* name,
                          std::string& error) {
    return pattern::Unique(g_text, g_textSize, signature, name, nullptr, error);
}

// Resolve a site that has several measured code-generator spellings.  Every
// spelling is scanned and the TOTAL number of matches must be exactly one:
// a signature that matches once in each of two spellings is still ambiguous.
// `which` receives the spelling index that matched.
uint8_t* ResolveUniqueAny(const char* const* signatures, size_t count,
                          const char* name, int& which, std::string& error) {
    size_t total = 0;
    uint8_t* found = nullptr;
    int foundWhich = -1;
    for (size_t i = 0; i < count; ++i) {
        pattern::Signature compiled;
        if (!pattern::Compile(signatures[i], compiled)) {
            error = std::string("the ") + name + " signature failed to compile "
                    "(internal error)";
            return nullptr;
        }
        const std::vector<size_t> hits =
            pattern::Scan(g_text, g_textSize, compiled);
        if (!hits.empty() && found == nullptr) {
            found = g_text + hits[0];
            foundWhich = static_cast<int>(i);
        }
        total += hits.size();
    }
    if (total == 0) {
        error = std::string(name) + " signature not found in any measured "
                "spelling -- the client layout has changed";
        return nullptr;
    }
    if (total > 1) {
        error = std::string(name) + " signature is ambiguous (" +
                std::to_string(total) + " matches across " +
                std::to_string(count) + " spellings); refusing to guess";
        return nullptr;
    }
    which = foundWhich;
    return found;
}

uintptr_t Rva(const uint8_t* p) {
    if (!p) return 0;
    return reinterpret_cast<uintptr_t>(p) - g_moduleBase;
}

void ResolveDbcProbe(Resolution& out) {
    Resolved& r = out.sites;
    if (!r.openEx || !r.readFile) {
        Note(out, "DBC loader path: not probed (OpenEx or SFileReadFile is "
                  "unresolved)");
        return;
    }
    // Two measured spellings: the Waystone form compares a stack slot
    // directly, the MSVC WowClient64 form loads a dword from [rbp+disp8] and
    // then compares eax with the magic immediate.  Either form is accepted
    // only when the preceding 0x100 bytes contain calls to both resolved
    // sites; the WowClient64 image has 241 such loader sites and the first
    // qualifying one is recorded.
    const char* const probes[] = {kWdbcCompare, kWdbcCompareMsvc};
    const size_t probeCount = sizeof(probes) / sizeof(probes[0]);
    for (size_t p = 0; p < probeCount; ++p) {
        pattern::Signature sig;
        if (!pattern::Compile(probes[p], sig)) {
            Note(out, "DBC loader path: internal signature compile failed");
            return;
        }
        const std::vector<size_t> hits =
            pattern::Scan(g_text, g_textSize, sig);
        for (size_t hit : hits) {
            const uint8_t* anchor = g_text + hit;
            const size_t back = hit < 0x100 ? hit : 0x100;
            const uint8_t* window = anchor - back;
            uint8_t* openCall = nullptr;
            uint8_t* readCall = nullptr;
            for (size_t i = 0; i + 5 <= back; ++i) {
                const uint8_t* q = window + i;
                if (q[0] != 0xE8) continue;
                const int64_t dest =
                    reinterpret_cast<int64_t>(q) + 5 + ReadI32(q + 1);
                uint8_t* target = reinterpret_cast<uint8_t*>(dest);
                if (target == r.openEx) openCall = const_cast<uint8_t*>(q);
                if (target == r.readFile) readCall = const_cast<uint8_t*>(q);
            }
            if (openCall && readCall) {
                const uint8_t* compare =
                    anchor + (p == 1 ? kWdbcCompareMsvcOpcode : 0);
                r.dbcProbe = const_cast<uint8_t*>(compare);
                r.dbcReadCall = readCall;
                r.dbcOpenCall = openCall;
                Note(out, "DBC loader path: WDBC compare at RVA 0x%zX, read "
                          "call at 0x%zX, open call at 0x%zX (%s form)",
                     Rva(compare), Rva(readCall), Rva(openCall),
                     p == 1 ? "MSVC" : "legacy");
                return;
            }
        }
    }
    Note(out, "DBC loader path: no WDBC compare is preceded by calls to both "
              "OpenEx and SFileReadFile; header attribution is unproven on "
              "this image");
}

}  // namespace

void Resolve(Resolution& out) {
    out = Resolution{};
    if (!pattern::CodeSection(g_text, g_textSize) || !g_text ||
        g_textSize == 0) {
        Note(out, "site resolution: could not locate the host .text section");
        return;
    }
    g_moduleBase =
        reinterpret_cast<uintptr_t>(GetModuleHandleA(nullptr));
    if (!g_moduleBase) {
        Note(out, "site resolution: could not read the host module base");
        return;
    }

    // The digest overload first: the MPQ wrapper is only accepted if its
    // first call names this exact function.  Every measured code-generator
    // spelling is scanned; the total match count must be one.
    std::string error;
    const char* const digestSigs[] = {kMpqDigest, kMpqDigestMsvc,
                                      kMpqDigestMsvcV092a,
                                      kMpqDigestMsvcV092b};
    int digestWhich = -1;
    if (uint8_t* digest = ResolveUniqueAny(
            digestSigs, sizeof(digestSigs) / sizeof(digestSigs[0]),
            "MPQ digest overload", digestWhich, error)) {
        out.sites.mpqDigest = digest;
        out.sites.digestLayout = digestWhich == 0 ? 1 : 2;
        Note(out, "site: MPQ digest overload at RVA 0x%zX (%s form)",
             Rva(digest), digestWhich == 0 ? "legacy" : "MSVC");
    } else {
        Note(out, "refused: MPQ digest overload: %s", error.c_str());
    }

    if (uint8_t* mpq = ResolveSignature(kMpqOpen, "MPQ open chokepoint",
                                        error)) {
        const size_t available = BytesToTextEnd(mpq);
        bool ok = available >= 0x50;
        const char* why = "MPQ wrapper is too close to the end of .text";
        if (ok && mpq[44] != 0xE8) {
            ok = false;
            why = "MPQ wrapper does not start its body with the measured call";
        }
        if (ok) {
            uint8_t* target = CallTarget(mpq + 44);
            if (!target) {
                ok = false;
                why = "MPQ wrapper's first call target is outside .text";
            } else if (!out.sites.mpqDigest) {
                ok = false;
                why = "the digest overload was not resolved, so the wrapper's "
                      "call cannot be verified";
            } else if (target != out.sites.mpqDigest) {
                ok = false;
                why = "MPQ wrapper's first call does not name the digest "
                      "overload";
            }
        }
        if (ok) {
            static const uint8_t kEpilogue[] = {
                0x48, 0x83, 0xC4, 0x58, 0xC3};
            bool epilogue = false;
            for (size_t i = 0; i + sizeof(kEpilogue) <= available; ++i) {
                if (std::memcmp(mpq + i, kEpilogue, sizeof(kEpilogue)) == 0) {
                    epilogue = true;
                    break;
                }
            }
            if (!epilogue) {
                ok = false;
                why = "MPQ wrapper has no `add rsp,0x58; ret` epilogue";
            }
        }
        if (ok) {
            out.sites.mpqOpen = mpq;
            Note(out, "site: MPQ open chokepoint at RVA 0x%zX", Rva(mpq));
        } else {
            Note(out, "refused: MPQ open chokepoint: %s", why);
        }
    } else {
        Note(out, "refused: MPQ open chokepoint: %s", error.c_str());
    }

    if (uint8_t* thunk = ResolveSignature(kOpenFileThunk,
                                          "SFileOpenFile thunk", error)) {
        // 12 bytes of moves and a 4-byte E9: 16 total.
        const size_t available = BytesToTextEnd(thunk);
        bool ok = available >= 16;
        const char* why = "SFileOpenFile thunk is too close to the end of .text";
        uint8_t* target = nullptr;
        if (ok && thunk[11] != 0xE9) {
            ok = false;
            why = "SFileOpenFile thunk does not end in a rel32 jump";
        }
        if (ok) {
            const int64_t dest =
                reinterpret_cast<int64_t>(thunk) + 16 + ReadI32(thunk + 12);
            target = reinterpret_cast<uint8_t*>(dest);
            if (!InText(target, 24)) {
                ok = false;
                why = "SFileOpenFile thunk's tail jump lands outside .text";
            }
        }
        uint32_t shape = 0;
        std::string shapeWhy;
        if (ok && !OpenExShape(target, shape, shapeWhy)) {
            ok = false;
            why = shapeWhy.c_str();
        }
        if (ok && out.sites.mpqOpen) {
            const size_t room = BytesToTextEnd(target);
            const size_t window = room < 0x800 ? room : 0x800;
            if (CountCallsTo(target, window, out.sites.mpqOpen) < 1) {
                ok = false;
                why = "OpenEx does not call the MPQ open chokepoint within "
                      "its first 0x800 bytes";
            }
        }
        if (ok && !out.sites.mpqOpen) {
            // The OpenEx hook is still useful for DBC attribution, but the
            // structural claim ("this is the function that calls the MPQ
            // chokepoint") is unproven.  Refuse rather than half-verify.
            ok = false;
            why = "the MPQ open chokepoint is unresolved, so the thunk's "
                  "target cannot be verified";
        }
        if (ok) {
            out.sites.openFileThunk = thunk;
            out.sites.openEx = target;
            out.sites.openExShape = shape;
            Note(out, "site: SFileOpenFile thunk at RVA 0x%zX -> OpenEx at "
                      "RVA 0x%zX (prologue shape %s)",
                 Rva(thunk), Rva(target),
                 shape == 1 ? "older/0x188" : "newer/0x160");
        } else {
            Note(out, "refused: SFileOpenFile thunk at RVA 0x%zX: %s",
                 Rva(thunk), why);
        }
    } else {
        Note(out, "refused: SFileOpenFile thunk: %s", error.c_str());
    }

    const char* const readSigs[] = {kReadFile, kReadFileMsvc,
                                    kReadFileMsvcV092a};
    int readWhich = -1;
    if (uint8_t* read = ResolveUniqueAny(
            readSigs, sizeof(readSigs) / sizeof(readSigs[0]), "SFileReadFile",
            readWhich, error)) {
        const size_t available = BytesToTextEnd(read);
        const size_t window = available < 0x100 ? available : 0x100;
        bool oldForm = false;
        bool newForm = false;
        for (size_t i = 0; i + sizeof(kReadSwitchOld) <= window; ++i) {
            if (std::memcmp(read + i, kReadSwitchOld,
                            sizeof(kReadSwitchOld)) == 0) {
                oldForm = true;
                break;
            }
        }
        for (size_t i = 0; i + sizeof(kReadSwitchNew) <= window; ++i) {
            if (std::memcmp(read + i, kReadSwitchNew,
                            sizeof(kReadSwitchNew)) == 0) {
                newForm = true;
                break;
            }
        }
        if (oldForm || newForm) {
            out.sites.readFile = read;
            out.sites.readSwitch = oldForm ? 1 : 2;
            out.sites.readLayout = readWhich == 0 ? 1 : 2;
            Note(out, "site: SFileReadFile at RVA 0x%zX (%s layout, stream "
                      "switch %s)",
                 Rva(read), readWhich == 0 ? "legacy" : "MSVC",
                 oldForm ? "ja rel8" : "ja rel32");
        } else {
            Note(out, "refused: SFileReadFile: no stream-type switch (0..5) "
                      "in the first 0x100 bytes");
        }
    } else {
        Note(out, "refused: SFileReadFile: %s", error.c_str());
    }

    ResolveDbcProbe(out);
}

}  // namespace sites
