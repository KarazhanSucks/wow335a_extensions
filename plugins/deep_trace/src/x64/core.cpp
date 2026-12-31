// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
#include "core.h"

#include <cstring>

namespace deeptrace {

bool StartsWithNoCase(const char* text, const char* prefix) {
    if (text == nullptr || prefix == nullptr) return false;
    while (*prefix) {
        char a = *text++;
        char b = *prefix++;
        if (a >= 'A' && a <= 'Z') a = static_cast<char>(a - 'A' + 'a');
        if (b >= 'A' && b <= 'Z') b = static_cast<char>(b - 'A' + 'a');
        if (a != b) return false;
    }
    return true;
}

bool EqualsNoCase(const char* a, const char* b) {
    if (a == nullptr || b == nullptr) return false;
    while (*a && *b) {
        char x = *a++;
        char y = *b++;
        if (x >= 'A' && x <= 'Z') x = static_cast<char>(x - 'A' + 'a');
        if (y >= 'A' && y <= 'Z') y = static_cast<char>(y - 'A' + 'a');
        if (x != y) return false;
    }
    return *a == '\0' && *b == '\0';
}

void RedactPassword(char* text) {
    if (text == nullptr) return;
    char* p = text;
    while (*p) {
        if (!StartsWithNoCase(p, "pass")) {
            ++p;
            continue;
        }

        // "password" is "pass" followed by "word"; both spellings name the
        // same option, so the suffix is consumed before looking for the
        // separator.  Without this, `--password hunter2` would mask the
        // literal string "word" and leave the password in the log.
        char* q = p + 4;
        if (StartsWithNoCase(q, "word")) q += 4;

        bool separated = false;
        while (*q == ' ' || *q == '\t' || *q == '=' || *q == ':' ||
               *q == '"') {
            separated = true;
            ++q;
        }
        if (!separated) {
            // No value follows at all: "passphrase" at end of line, and so on.
            p = q;
            continue;
        }
        while (*q && *q != ' ' && *q != '\t' && *q != '"') {
            *q = '*';
            ++q;
        }
        p = q;
    }
}

uint32_t Fnv1a(const uint8_t* data, size_t size) {
    uint32_t hash = 2166136261u;
    for (size_t i = 0; i < size; ++i) {
        hash ^= data[i];
        hash *= 16777619u;
    }
    return hash;
}

size_t SanitizeAsyncPath(const uint8_t* raw, size_t raw_size, char* out,
                         size_t capacity) {
    if (out == nullptr || capacity == 0) return 0;
    size_t n = 0;
    if (raw != nullptr) {
        while (n < raw_size && raw[n] != 0 && n + 1 < capacity) {
            const unsigned char c = raw[n];
            out[n++] = (c >= 0x20 && c <= 0x7e) ? static_cast<char>(c) : '?';
        }
    }
    out[n] = '\0';
    return n;
}

namespace sitechecks {
namespace {

uint32_t ReadU32(const uint8_t* p) {
    uint32_t value = 0;
    std::memcpy(&value, p, sizeof value);
    return value;
}

bool IsAligned(uint32_t value, uint32_t alignment) {
    return value % alignment == 0;
}

}  // namespace

bool DecodeDispatchLeaf(const uint8_t* leaf, size_t size, DispatchLeaf& out,
                        const char** why) {
    if (why) *why = "";
    if (leaf == nullptr) {
        if (why) *why = "the dispatch leaf is null";
        return false;
    }
    const uint8_t* body = leaf;
    size_t body_size = size;
    bool bounded = false;
    // WowClient64 / MSVC form: `cmp edx, imm32; jge ret;` in front of the
    // same 20-byte two-store body.  Require the branch to reach the ret and
    // the slot limit to be plausible before accepting the shifted body.
    if (size >= 2 && leaf[0] == 0x81 && leaf[1] == 0xFA) {
        if (size < 28) {
            if (why) *why = "the bounded dispatch leaf is shorter than its "
                            "28-byte shape";
            return false;
        }
        if (leaf[6] != 0x7D) {
            if (why) *why = "the bounded dispatch leaf's guard is not "
                            "jge rel8";
            return false;
        }
        const int8_t rel = static_cast<int8_t>(leaf[7]);
        if (8 + rel != 27) {
            if (why) *why = "the bounded dispatch leaf's guard does not skip "
                            "to its ret";
            return false;
        }
        const uint32_t limit = ReadU32(leaf + 2);
        if (limit < 0x100 || limit > 0x100000) {
            if (why) *why = "the bounded dispatch leaf's slot limit is "
                            "implausible";
            return false;
        }
        body = leaf + 8;
        body_size = size - 8;
        bounded = true;
    }
    if (body_size < 20) {
        if (why) *why = "the dispatch leaf is shorter than its 20-byte shape";
        return false;
    }
    static const uint8_t kHead[6] = {0x48, 0x63, 0xC2, 0x4C, 0x89, 0x84};
    static const uint8_t kArg[4] = {0x4C, 0x89, 0x8C, 0xC1};
    if (std::memcmp(body, kHead, sizeof kHead) != 0) {
        if (why) *why = "the leaf does not start with movsxd rax, edx / mov "
                        "[rcx+rax*8+off], r8";
        return false;
    }
    if (std::memcmp(body + 11, kArg, sizeof kArg) != 0) {
        if (why) *why = "the leaf's second store is not mov "
                        "[rcx+rax*8+off], r9";
        return false;
    }
    if (body[19] != 0xC3) {
        if (why) *why = "the leaf does not return after its two stores";
        return false;
    }
    out.handler_off = ReadU32(body + 7);
    out.arg_off = ReadU32(body + 15);
    out.bounded = bounded;
    return true;
}

bool PlausibleOffsets(uint32_t handler_off, uint32_t arg_off,
                      const char** why) {
    if (why) *why = "";
    if (handler_off < 0x100) {
        if (why) *why = "the handler table offset is too small to be a table";
        return false;
    }
    if (handler_off > 0x100000) {
        if (why) *why = "the handler table offset is larger than the object";
        return false;
    }
    if (arg_off <= handler_off) {
        if (why) *why = "the argument table offset is not above the handler "
                        "table offset";
        return false;
    }
    if (arg_off > 0x100000) {
        if (why) *why = "the argument table offset is larger than the object";
        return false;
    }
    if (!IsAligned(handler_off, 8) || !IsAligned(arg_off, 8)) {
        if (why) *why = "the table offsets are not 8-byte slot boundaries";
        return false;
    }
    if (arg_off - handler_off > 0x10000) {
        if (why) *why = "the two table offsets are too far apart to belong to "
                        "one NetClient";
        return false;
    }
    return true;
}

bool DeriveNetstateOffset(uint32_t handler_off, uint32_t& netstate_off,
                          const char** why) {
    if (why) *why = "";
    if (handler_off < 0x10) {
        if (why) *why = "the handler table offset leaves no room for netstate";
        return false;
    }
    if (!IsAligned(handler_off, 8)) {
        if (why) *why = "the handler table offset is not an 8-byte boundary";
        return false;
    }
    netstate_off = handler_off - 8;
    return true;
}

bool WardenGlobalsAdjacent(uintptr_t critsect, uintptr_t last_process_time,
                           const char** why) {
    if (why) *why = "";
    if (critsect == 0 || last_process_time == 0) {
        if (why) *why = "the Warden globals decoded to null";
        return false;
    }
    if (last_process_time == critsect) {
        if (why) *why = "the Warden timestamp and the critical section are "
                        "the same address";
        return false;
    }
    // The 0x38 (Waystone) and v0.9.1 MSVC pair put the timestamp after the
    // critical section; the v0.9.2 rebuilds put it before it (1958706b -0x308,
    // 8ce11531 -0x68 from the lea) and still inside the same small data
    // region, so either order is accepted up to the same distance limit.
    const uintptr_t distance = last_process_time > critsect
                                   ? last_process_time - critsect
                                   : critsect - last_process_time;
    if (distance > 0x1000) {
        if (why) *why = "the Warden globals are too far apart to be the "
                        "sampled pair";
        return false;
    }
    return true;
}

bool WardenProcessWow64Shaped(const uint8_t* fn, size_t fn_len,
                              uintptr_t fn_va, size_t enter_off,
                              size_t tail_off, uintptr_t* critsect,
                              uintptr_t* last_process_time, const char** why) {
    if (why) *why = "";
    if (fn == nullptr || fn_len < 0x80 || fn_len > 0x800) {
        if (why) *why = "the WardenProcess candidate is not a bounded function";
        return false;
    }
    if (enter_off > 0x40 || enter_off + 14 > fn_len ||
        tail_off <= enter_off || tail_off + 17 > fn_len ||
        tail_off - enter_off > 0x40) {
        if (why) *why = "the WardenProcess body markers are not inside one "
                        "bounded function";
        return false;
    }
    // lea rcx,[critsect]; call qword ptr [EnterCriticalSection]
    if (!(fn[enter_off] == 0x48 && fn[enter_off + 1] == 0x8D &&
          fn[enter_off + 2] == 0x0D && fn[enter_off + 7] == 0xFF &&
          fn[enter_off + 8] == 0x15)) {
        if (why) *why = "no critical-section enter block before the "
                        "timestamp call";
        return false;
    }
    // call <time>; mov [lastProcessTime], eax; mov ecx, [prev]
    if (!(fn[tail_off] == 0xE8 && fn[tail_off + 5] == 0x89 &&
          fn[tail_off + 6] == 0x05 && fn[tail_off + 11] == 0x8B &&
          fn[tail_off + 12] == 0x0D)) {
        if (why) *why = "the timestamp call/store/load tail is not the "
                        "verified shape";
        return false;
    }
    // `sub rsp, imm32` frame within the first 16 bytes, at least 0x80.
    bool frame_ok = false;
    for (size_t i = 0; i + 7 <= 0x10 && i + 7 <= fn_len; ++i) {
        if (fn[i] == 0x48 && fn[i + 1] == 0x81 && fn[i + 2] == 0xEC) {
            uint32_t frame = 0;
            std::memcpy(&frame, fn + i + 3, sizeof frame);
            frame_ok = frame >= 0x80 && frame <= 0x2000;
            break;
        }
    }
    if (!frame_ok) {
        if (why) *why = "the WardenProcess prologue has no checked-frame "
                        "sub rsp";
        return false;
    }
    // /GS cookie: `xor rax, rsp` between the frame and the enter block.
    bool cookie = false;
    for (size_t i = 0; i + 3 <= enter_off; ++i) {
        if (fn[i] == 0x48 && fn[i + 1] == 0x33 && fn[i + 2] == 0xC4) {
            cookie = true;
            break;
        }
    }
    if (!cookie) {
        if (why) *why = "the WardenProcess prologue has no /GS cookie check";
        return false;
    }
    int32_t cs_disp = 0;
    int32_t lpt_disp = 0;
    std::memcpy(&cs_disp, fn + enter_off + 3, sizeof cs_disp);
    std::memcpy(&lpt_disp, fn + tail_off + 7, sizeof lpt_disp);
    const uintptr_t cs = fn_va + enter_off + 7 + cs_disp;
    const uintptr_t lpt = fn_va + tail_off + 11 + lpt_disp;
    // The unlock path reloads the same critical section in the function body.
    bool second = false;
    for (size_t i = enter_off + 1; i + 7 <= fn_len; ++i) {
        if (fn[i] == 0x48 && fn[i + 1] == 0x8D && fn[i + 2] == 0x0D) {
            int32_t disp = 0;
            std::memcpy(&disp, fn + i + 3, sizeof disp);
            if (fn_va + i + 7 + disp == cs) {
                second = true;
                break;
            }
        }
    }
    if (!second) {
        if (why) *why = "the WardenProcess body never reloads the same "
                        "critical section";
        return false;
    }
    *critsect = cs;
    *last_process_time = lpt;
    return true;
}

}  // namespace sitechecks

}  // namespace deeptrace
