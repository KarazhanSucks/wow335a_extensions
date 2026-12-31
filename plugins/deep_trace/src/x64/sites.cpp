// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// Runtime re-verification of every site the DLL uses.  See sites.h.
#include "sites.h"

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include "core.h"
#include "logger.h"
#include "memory.h"
#include "pattern.h"
#include "report.h"

namespace deeptrace {
namespace {

// 48 83 EC 28            sub  rsp, 0x28
// 8B C1                  mov  eax, ecx
// 48 85 D2               test rdx, rdx          ; the handler
// 74 ??                  je   <cold: fatal dialog>
// 48 8B 0D ??..          mov  rcx, [rip+s_currentConnection]
// 48 85 C9               test rcx, rcx
// 74 ??                  je   <cold>
// 4D 8B C8               mov  r9, r8
// 4C 8B C2               mov  r8, rdx
// 8B D0                  mov  edx, eax
// 48 83 C4 28            add  rsp, 0x28
// E9 ??..                jmp  <NetClient handler leaf>
//
// The tail target is the leaf that stores into the handler and argument
// tables; the load at +11 is the connection cell every caller goes through.
constexpr char kSetMessageHandlerSig[] =
    "48 83 EC 28 8B C1 48 85 D2 74 ?? 48 8B 0D ?? ?? ?? ?? "
    "48 85 C9 74 ?? 4D 8B C8 4C 8B C2 8B D0 48 83 C4 28 E9 ?? ?? ?? ??";
constexpr size_t kSetMessageHandlerConnection = 11;
constexpr size_t kSetMessageHandlerTail = 35;

// 48 83 EC 28            sub  rsp, 0x28
// 48 8B D1               mov  rdx, rcx
// 48 8B 0D ??..          mov  rcx, [rip+s_currentConnection]
// 48 85 C9               test rcx, rcx
// 74 ??                  je   <cold>
// 48 83 C4 28            add  rsp, 0x28
// E9 ??..                jmp  <ClientConnection::Send>
//
// A second, independent guard on the same connection cell.  If it ever names a
// different global, the snapshot follows neither: one of the two signatures
// would be wrong, and reading the wrong object would produce a confident dump
// of something that is not a NetClient.
constexpr char kSend2Sig[] =
    "48 83 EC 28 48 8B D1 48 8B 0D ?? ?? ?? ?? 48 85 C9 74 ?? "
    "48 83 C4 28 E9 ?? ?? ?? ??";
constexpr size_t kSend2Connection = 7;
constexpr size_t kSend2Tail = 23;

// 48 8D 15 ??..          lea  rdx, [rip+receiver]
// B9 E6 02 00 00         mov  ecx, 0x2E6        ; SMSG_WARDEN_DATA
// E8 ??..                call <SetMessageHandler>
//
// Not unique: three other sites load a .rdata address into rdx and call a
// different function.  The discriminator is the lea target -- the WARDEN
// registration is the one that names a .text address, the receive stand-in --
// so this scans every match and keeps the one whose target is executable.
constexpr char kRegistrationSig[] =
    "48 8D 15 ?? ?? ?? ?? B9 E6 02 00 00 E8 ?? ?? ?? ??";
constexpr size_t kRegistrationLea = 0;
constexpr size_t kRegistrationCall = 12;

// 48 83 EC 28            sub  rsp, 0x28
// 48 8D 0D ??..          lea  rcx, [rip+s_wardenCritSect]
// E8 ??..                call EnterCriticalSection
// E8 ??..                call OsGetAsyncTimeMs
// 48 8D 0D ??..          lea  rcx, [rip+s_wardenCritSect]
// 89 05 ??..             mov  [rip+s_lastProcessTime], eax
// 48 83 C4 28            add  rsp, 0x28
// E9 ??..                jmp  LeaveCriticalSection
//
// The reference sampled five host globals from a fixed 32-bit address.  Those
// do not exist in the 64-bit client; these two do, and they answer the same
// question: when the Warden process function last ran.  The two
// critical-section loads must agree or the decode is not this function.
constexpr char kWardenProcessSig[] =
    "48 83 EC 28 48 8D 0D ?? ?? ?? ?? E8 ?? ?? ?? ?? E8 ?? ?? ?? ?? "
    "48 8D 0D ?? ?? ?? ?? 89 05 ?? ?? ?? ?? 48 83 C4 28 E9 ?? ?? ?? ??";
constexpr size_t kWardenCritsectFirst = 4;
constexpr size_t kWardenCritsectSecond = 21;
constexpr size_t kWardenLastProcessTime = 28;

// The same polling function as MSVC emitted it in WowClient64:
//
//   48 83 EC 28                  sub  rsp, 0x28
//   48 8D 0D ??..                lea  rcx, [rip+cWardenCritSect]
//   FF 15 ??..                   call qword ptr [rip+EnterCriticalSection]
//   E8 ??..                      call OsGetAsyncTimeMs
//   8B 0D ??..                   mov  ecx, [rip+previous tick/limit]
//   89 05 ??..                   mov  [rip+cLastProcessTime], eax
//   85 C9                        test ecx, ecx
//   ... extra pending/safety-gate logic ...
//   48 8D 0D ??..                lea  rcx, [rip+cWardenCritSect]  (unlock)
//   48 83 C4 28 48 FF 25 ??..    add rsp, 0x28; jmp [IAT Leave]
//
// The critical section is still loaded at +4 and the last-processed store is
// still the six-byte `89 05 disp32` at +28, and the two globals keep the same
// 0x38 separation as every Waystone image.  Because the body between the
// store and the unlock varies, the shape check finds the second lea to the
// same critical section inside the first 0x100 bytes by scanning the bytes,
// as a structural confirmation that this really is the lock/unlock pair.
constexpr char kWardenProcessSigMsvc[] =
    "48 83 EC 28 48 8D 0D ?? ?? ?? ?? FF 15 ?? ?? ?? ?? E8 ?? ?? ?? ?? "
    "8B 0D ?? ?? ?? ?? 89 05 ?? ?? ?? ?? 85 C9";
constexpr size_t kWardenMsvcLeaveWindow = 0x100;

// The v0.9.2 rebuilds keep the same polling function with a larger frame:
// saves rbx, pushes rdi, sub rsp,0xa0, cookie at [rsp+0x90], the IAT-indirect
// EnterCriticalSection, a flags guard, the OsGetAsyncTimeMs call, the
// last-processed store (89 05) and the previous-tick load (8B 0D).  1958706b
// has no nop after the `movzx eax,byte [rip+flag]` (store at +0x4C); 8ce11531
// has one (store at +0x4D).
constexpr char kWardenProcessSigV092a[] =
    "48 89 5C 24 08 57 48 81 EC A0 00 00 00 48 8B 05 ?? ?? ?? ?? 48 33 C4 "
    "48 89 84 24 90 00 00 00 48 8D 0D ?? ?? ?? ?? FF 15 ?? ?? ?? ?? "
    "80 3D ?? ?? ?? ?? 00 74 ?? 0F B6 05 ?? ?? ?? ?? 84 C0 74 07 33 C9 "
    "E8 ?? ?? ?? ?? E8 ?? ?? ?? ?? 89 05 ?? ?? ?? ?? 8B 0D";
constexpr char kWardenProcessSigV092b[] =
    "48 89 5C 24 08 57 48 81 EC A0 00 00 00 48 8B 05 ?? ?? ?? ?? 48 33 C4 "
    "48 89 84 24 90 00 00 00 48 8D 0D ?? ?? ?? ?? FF 15 ?? ?? ?? ?? "
    "80 3D ?? ?? ?? ?? 00 74 ?? 0F B6 05 ?? ?? ?? ?? 90 84 C0 74 07 33 C9 "
    "E8 ?? ?? ?? ?? E8 ?? ?? ?? ?? 89 05 ?? ?? ?? ?? 8B 0D";
constexpr size_t kWardenV092CritsectFirst = 0x1F;
constexpr size_t kWardenV092aLastProcessTime = 0x4C;
constexpr size_t kWardenV092bLastProcessTime = 0x4D;
constexpr size_t kWardenV092LeaveWindow = 0x200;

// The WowClient64 polling function's invariant body tail:
//   E8 <OsGetAsyncTimeMs>; 89 05 <lastProcessTime>; 8B 0D <prev>
// The prologue, frame size and the optional safety-gate guard between the
// critical-section lock and the timestamp call have all been re-spelled by
// the compiler (early v0.9.1 has no guard at all; v0.9.3 moves to a 0xb0
// frame with five saved registers).  The function is anchored on this tail
// and validated structurally by WardenProcessWow64Shaped over its .pdata
// bounds (see FindWardenProcessWow64).
constexpr char kWardenWow64TailSig[] =
    "E8 ?? ?? ?? ?? 89 05 ?? ?? ?? ?? 8B 0D ?? ?? ?? ??";
constexpr size_t kWardenWow64EnterLookback = 0x40;

// v0.9.2 WardenClient_Initialize: the function that registers the Warden
// opcodes.  On v0.9.2 the 0x2E6 registration (and the 0x4B8/0x2E9 ones) sit
// inside it, and the opcode is folded from three opaque constants stored as
// `c7 45 <slot> imm32` ([rbp-0x21], [rbp-0x1d], [rbp-0x25]) followed by
// `lea rdx,[receiver]; call SetMessageHandler`.
constexpr char kWardenInitSigV092[] =
    "48 89 5C 24 ?? 48 89 7C 24 ?? 55 48 8D 6C 24 ?? 48 81 EC ?? 00 00 00 "
    "48 8B 05 ?? ?? ?? ?? 48 33 C4 48 89 45 ?? 48 8D 0D ?? ?? ?? ?? "
    "FF 15 ?? ?? ?? ?? E8 ?? ?? ?? ?? E8 ?? ?? ?? ??";
constexpr size_t kRegistrationV092ScanWindow = 0x500;
constexpr size_t kRegistrationV092SlotsBack = 0x70;

// Async file-read waits (LogAsyncReads=1).  The 32-bit build hooked two stock
// addresses; neither exists in a 64-bit image, so both functions are resolved
// by signature here.  Each site has several code-generator spellings and the
// TOTAL match count across them must be exactly one.  The signatures cover
// whole prologues and the wait-loop entry, so a match names the function, not
// a similar stub.
//
// AsyncFileReadWait:
//   frame130 Waystone: push rbx; sub rsp,0x130; stack cookie at [rsp+0x120];
//       s_waiting flag load/test/inc + counter store.
//   frame20 Waystone: push rbx; sub rsp,0x20; the same s_waiting and counter
//       stores without a stack cookie.
//   MSVC WowClient64: test rcx,rcx; je early return; push rbx; sub rsp,0x130;
//       stack cookie; indirect IAT calls for the logging helpers and the
//       byte flag checks at [rbx+0x3d]/[rbx+0x3f].
//
// AsyncFileReadWaitAll:
//   old Waystone: save rbx/rbp/rsi/rdi, sub rsp,0x40, status-callback verdict
//       loop.
//   new Waystone: push rbx, sub rsp,0x40, list-count/callback loop.
//   Wow64: saves rbx/rbp/rsi/rdi, zeroes ebp before the SSE spills,
//       list-count/callback loop.
//   MSVC WowClient64: sub rsp,0x58, callback table loop, test ebx for the
//       wait path.
constexpr char kAsyncWaitFrame130Sig[] =
    "40 53 48 81 EC 30 01 00 00 48 8B 05 ?? ?? ?? ?? 48 33 C4 "
    "48 89 84 24 20 01 00 00 8B 05 ?? ?? ?? ?? 48 8B D9 85 C0 74 ?? "
    "48 8D 0D ?? ?? ?? ?? E8 ?? ?? ?? ?? 8B 05 ?? ?? ?? ?? FF C0 "
    "48 8D 0D ?? ?? ?? ?? 89 05 ?? ?? ?? ?? E8 ?? ?? ?? ??";
constexpr char kAsyncWaitFrame20Sig[] =
    "40 53 48 83 EC 20 8B 05 ?? ?? ?? ?? 48 8B D9 85 C0 74 ?? "
    "48 8D 0D ?? ?? ?? ?? E8 ?? ?? ?? ?? 8B 05 ?? ?? ?? ?? FF C0 "
    "48 8D 0D ?? ?? ?? ?? 89 05 ?? ?? ?? ?? E8 ?? ?? ?? ??";
constexpr char kAsyncWaitMsvcSig[] =
    "48 85 C9 0F 84 ?? ?? ?? ?? 53 48 81 EC 30 01 00 00 48 8B 05 ?? ?? ?? ?? "
    "48 33 C4 48 89 84 24 20 01 00 00 48 8B D9 48 8D 0D ?? ?? ?? ?? "
    "FF 15 ?? ?? ?? ?? 80 7B 3D 00 74 ?? 48 8D 0D ?? ?? ?? ?? "
    "FF 15 ?? ?? ?? ?? E9 ?? ?? ?? ?? 80 7B 3F 00";
constexpr const char* const kAsyncWaitShapes[] = {
    "frame130", "frame20", "msvc",
};

constexpr char kAsyncWaitAllOldSig[] =
    "48 89 5C 24 08 48 89 6C 24 10 48 89 74 24 18 57 48 83 EC 40 "
    "0F 29 74 24 30 48 8D 0D ?? ?? ?? ?? 0F 29 7C 24 20 E8 ?? ?? ?? ?? "
    "33 ED 8B DD 8B FD 39 1D ?? ?? ?? ?? 76 ??";
constexpr char kAsyncWaitAllNewSig[] =
    "40 53 48 83 EC 40 48 89 7C 24 50 48 8D 0D ?? ?? ?? ?? 33 FF 33 DB "
    "E8 ?? ?? ?? ?? 85 C0 74 ?? 90 8B D7 48 8D 0D ?? ?? ?? ?? "
    "E8 ?? ?? ?? ?? FF 10 48 8D 0D ?? ?? ?? ?? FF C7 03 D8 "
    "E8 ?? ?? ?? ?? 3B F8 72 ??";
constexpr char kAsyncWaitAllWow64Sig[] =
    "48 89 5C 24 08 48 89 6C 24 10 48 89 74 24 18 57 48 83 EC 40 33 ED "
    "0F 29 74 24 30 8B DD 0F 29 7C 24 20 39 1D ?? ?? ?? ?? 8B FD 76 ?? "
    "0F 1F 40 00 48 8B 05 ?? ?? ?? ?? 8B CB FF 14 C8";
constexpr char kAsyncWaitAllMsvcSig[] =
    "48 83 EC 58 44 8B 05 ?? ?? ?? ?? 0F 29 7C 24 30 48 89 5C 24 60 33 DB "
    "48 89 7C 24 50 33 FF 45 85 C0 74 ?? 0F 1F 40 00 "
    "66 0F 1F 84 00 00 00 00 00 48 8B 05 ?? ?? ?? ?? 48 8B 14 F8 "
    "48 85 D2 74 ?? FF D2";
// v0.9.2-1958706b's AsyncFileReadWaitAll: same body but the loop-entry guard
// is `cmp edi, r8d; jae` (41 3B F8 73) rather than `test r8d,r8d; je`.
constexpr char kAsyncWaitAllMsvcV092aSig[] =
    "48 83 EC 58 44 8B 05 ?? ?? ?? ?? 0F 29 7C 24 30 48 89 5C 24 60 33 DB "
    "48 89 7C 24 50 33 FF 41 3B F8 73 ?? 0F 1F 40 00 "
    "66 0F 1F 84 00 00 00 00 00 48 8B 05 ?? ?? ?? ?? 48 8B 14 F8 "
    "48 85 D2 74 ?? FF D2";
constexpr const char* const kAsyncWaitAllShapes[] = {
    "old", "new", "wow64-1101", "msvc", "msvc-v092a",
};

// The target of an `E9 rel32` or `E8 rel32` at `opcode`.  The five bytes must
// already be known to lie in .text: the caller checks before calling this.
uint8_t* Rel32Target(uint8_t* opcode) {
    int32_t rel = 0;
    std::memcpy(&rel, opcode + 1, sizeof rel);
    return opcode + 5 + rel;
}

// The target of a `89 05 disp32` (six bytes, displacement at +2).  The two
// seven-byte RIP forms are pattern::RipTarget's; this one is not.
uint8_t* RipTargetStoreDword(uint8_t* opcode) {
    int32_t disp = 0;
    std::memcpy(&disp, opcode + 2, sizeof disp);
    return opcode + 6 + disp;
}

uint32_t ReadU16(const uint8_t* p) {
    uint16_t v = 0;
    std::memcpy(&v, p, sizeof v);
    return v;
}

uint32_t ReadU32(const uint8_t* p) {
    uint32_t v = 0;
    std::memcpy(&v, p, sizeof v);
    return v;
}

// The PE exception table (.pdata, data directory 3): the [begin, end) RVAs
// of the function that contains `rva`, from the main module's sorted
// RuntimeFunction entries.  Returns false when the headers or table are
// malformed or no entry contains `rva`.
bool PdataFunctionRange(const Sites& sites, uint32_t rva, uint32_t* begin_out,
                        uint32_t* end_out) {
    const uintptr_t base = sites.module_base;
    if (base == 0 || sites.module_end <= base + 0x40) return false;
    const size_t image_size =
        static_cast<size_t>(sites.module_end - base);
    const uint8_t* const image = reinterpret_cast<const uint8_t*>(base);
    const uint32_t lfanew = ReadU32(image + 0x3C);
    if (lfanew < 0x40 || lfanew + 24 > image_size) return false;
    const uint8_t* const nt = image + lfanew;
    if (!(nt[0] == 'P' && nt[1] == 'E' && nt[2] == 0 && nt[3] == 0)) {
        return false;
    }
    if (ReadU16(nt + 4) != 0x8664) return false;
    const uint32_t opt_size = ReadU16(nt + 20);
    if (opt_size < 112 + 32 || lfanew + 24 + opt_size > image_size) {
        return false;
    }
    const uint8_t* const opt = nt + 24;
    if (ReadU16(opt) != 0x20B) return false;
    const uint32_t exc_rva = ReadU32(opt + 112 + 3 * 8);
    const uint32_t exc_size = ReadU32(opt + 112 + 3 * 8 + 4);
    if (exc_rva == 0 || exc_size < 12 ||
        static_cast<uint64_t>(exc_rva) + exc_size > image_size) {
        return false;
    }
    const size_t count = exc_size / 12;
    const uint8_t* const table = image + exc_rva;
    size_t lo = 0;
    size_t hi = count;
    while (lo < hi) {
        const size_t mid = lo + (hi - lo) / 2;
        const uint8_t* const entry = table + mid * 12;
        const uint32_t begin = ReadU32(entry);
        const uint32_t end = ReadU32(entry + 4);
        if (rva < begin) {
            hi = mid;
        } else if (rva >= end) {
            lo = mid + 1;
        } else {
            *begin_out = begin;
            *end_out = end;
            return true;
        }
    }
    return false;
}

bool InText(const Sites& sites, const void* p, size_t n) {
    if (sites.text_base == nullptr || p == nullptr) return false;
    const uintptr_t at = reinterpret_cast<uintptr_t>(p);
    const uintptr_t begin = reinterpret_cast<uintptr_t>(sites.text_base);
    return at >= begin && at + n >= at && at + n <= begin + sites.text_size;
}

bool InImage(const Sites& sites, const void* p, size_t n) {
    if (p == nullptr) return false;
    const uintptr_t at = reinterpret_cast<uintptr_t>(p);
    return sites.module_base != 0 && sites.module_end > sites.module_base &&
           at >= sites.module_base && at + n >= at &&
           at + n <= sites.module_end;
}

std::string Hex(uintptr_t value) {
    char text[24];
    std::snprintf(text, sizeof text, "0x%llX",
                  static_cast<unsigned long long>(value));
    return std::string(text);
}

void Log(Logger& logger, const report::Line& line) { logger.WriteLine(line); }

void LogRva(Logger& logger, const Sites& sites, const char* name,
            const void* site, const std::string& detail) {
    const unsigned long long rva =
        static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(site) -
                                        sites.module_base);
    char rva_text[24];
    std::snprintf(rva_text, sizeof rva_text, "0x%llX", rva);
    Log(logger, report::SiteResolvedLine(name, rva_text, detail.c_str()));
}

void LogDisabled(Logger& logger, const char* name, const std::string& why) {
    Log(logger, report::SiteDisabledLine(name, why.c_str()));
}

bool ResolveSetMessageHandler(Sites& sites, Logger& logger) {
    std::string error;
    uint8_t* const site = pattern::Unique(
        sites.text_base, sites.text_size, kSetMessageHandlerSig,
        "ClientServices::SetMessageHandler", nullptr, error);
    if (site == nullptr) {
        LogDisabled(logger, "SetMessageHandler", error);
        return false;
    }

    if (!InText(sites, site + kSetMessageHandlerTail, 5)) {
        LogDisabled(logger, "SetMessageHandler",
                    "the tail jump leaves .text");
        return false;
    }
    uint8_t* const leaf = Rel32Target(site + kSetMessageHandlerTail);
    // 28 bytes covers both the plain 20-byte leaf and the MSVC bounded leaf
    // (8-byte guard + the same 20-byte body).
    if (!InText(sites, leaf, 28)) {
        LogDisabled(logger, "SetMessageHandler",
                    "the tail target leaves .text");
        return false;
    }

    sitechecks::DispatchLeaf decoded;
    const char* why = "";
    if (!sitechecks::DecodeDispatchLeaf(leaf, 28, decoded, &why)) {
        LogDisabled(logger, "SetMessageHandler", why);
        return false;
    }
    if (!sitechecks::PlausibleOffsets(decoded.handler_off, decoded.arg_off,
                                      &why)) {
        LogDisabled(logger, "SetMessageHandler", why);
        return false;
    }
    uint32_t netstate_off = 0;
    if (!sitechecks::DeriveNetstateOffset(decoded.handler_off, netstate_off,
                                          &why)) {
        LogDisabled(logger, "SetMessageHandler", why);
        return false;
    }

    uint8_t** const connection = reinterpret_cast<uint8_t**>(
        pattern::RipTarget(site + kSetMessageHandlerConnection,
                           pattern::kRipDispLast));
    if ((reinterpret_cast<uintptr_t>(connection) % sizeof(void*)) != 0 ||
        !InImage(sites, connection, sizeof(void*)) ||
        !memory::IsWritableRange(connection, sizeof(void*))) {
        LogDisabled(logger, "SetMessageHandler",
                    "the connection load does not land on an aligned writable "
                    "cell inside the main image");
        return false;
    }

    sites.set_message_handler = site;
    sites.connection_slot = connection;
    sites.handler_leaf = leaf;
    sites.handler_off = decoded.handler_off;
    sites.arg_off = decoded.arg_off;
    sites.netstate_off = netstate_off;
    LogRva(logger, sites, "SetMessageHandler", site,
           "connection=" + Hex(reinterpret_cast<uintptr_t>(connection)) +
               " handler_off=" + Hex(decoded.handler_off) +
               " arg_off=" + Hex(decoded.arg_off) +
               " netstate_off=" + Hex(netstate_off) +
               (decoded.bounded ? " leaf=bounded" : " leaf=plain"));
    return true;
}

bool ResolveSend2(Sites& sites, Logger& logger, bool* same_connection) {
    *same_connection = false;
    std::string error;
    uint8_t* const site =
        pattern::Unique(sites.text_base, sites.text_size, kSend2Sig,
                        "ClientServices::Send2", nullptr, error);
    if (site == nullptr) {
        LogDisabled(logger, "Send2", error);
        return false;
    }
    if (!InText(sites, site + kSend2Tail, 5)) {
        LogDisabled(logger, "Send2", "the tail jump leaves .text");
        return false;
    }
    uint8_t* const tail = Rel32Target(site + kSend2Tail);
    if (!InText(sites, tail, 1)) {
        LogDisabled(logger, "Send2", "the tail target leaves .text");
        return false;
    }
    uint8_t** const connection = reinterpret_cast<uint8_t**>(
        pattern::RipTarget(site + kSend2Connection, pattern::kRipDispLast));
    if ((reinterpret_cast<uintptr_t>(connection) % sizeof(void*)) != 0 ||
        !InImage(sites, connection, sizeof(void*)) ||
        !memory::IsWritableRange(connection, sizeof(void*))) {
        LogDisabled(logger, "Send2",
                    "the connection load does not land on an aligned writable "
                    "cell inside the main image");
        return false;
    }

    sites.send2 = site;
    *same_connection =
        sites.connection_slot != nullptr && connection == sites.connection_slot;
    LogRva(logger, sites, "Send2", site,
           "connection=" + Hex(reinterpret_cast<uintptr_t>(connection)));
    return true;
}

bool ResolveRegistration(Sites& sites, Logger& logger) {
    uint8_t* found = nullptr;
    uint8_t* receiver = nullptr;
    size_t call_offset = kRegistrationCall;
    bool v092 = false;

    pattern::Signature signature;
    if (!pattern::Compile(kRegistrationSig, signature)) {
        LogDisabled(logger, "WardenRegistration",
                    "the registration signature failed to compile");
        return false;
    }
    const std::vector<size_t> hits =
        pattern::Scan(sites.text_base, sites.text_size, signature);

    int executable_targets = 0;
    for (size_t offset : hits) {
        uint8_t* const candidate = sites.text_base + offset;
        uint8_t* const target = pattern::RipTarget(
            candidate + kRegistrationLea, pattern::kRipDispLast);
        if (!InText(sites, target, 1)) continue;
        ++executable_targets;
        if (executable_targets == 1) found = candidate;
    }
    if (hits.empty()) {
        // v0.9.2: the registration sits inside WardenClient_Initialize and
        // folds its opcode from three opaque constants before moving them into
        // ecx.  The random term is x*(x-1) & 1, always zero, so the two
        // measured fold orders (A-B)^C and (A-C)^B give the static opcode.
        // Keep the one `lea rdx; call` whose fold is 0x2E6.
        pattern::Signature init_sig;
        if (!pattern::Compile(kWardenInitSigV092, init_sig)) {
            LogDisabled(logger, "WardenRegistration",
                        "the v0.9.2 WardenClient_Initialize signature failed "
                        "to compile");
            return false;
        }
        const std::vector<size_t> init_hits =
            pattern::Scan(sites.text_base, sites.text_size, init_sig);
        if (init_hits.size() != 1) {
            char why[160];
            std::snprintf(why, sizeof why,
                          "0 literal matches and %zu v0.9.2 "
                          "WardenClient_Initialize matches, expected one",
                          init_hits.size());
            LogDisabled(logger, "WardenRegistration", why);
            return false;
        }
        uint8_t* const init = sites.text_base + init_hits[0];
        const size_t room = sites.text_size - init_hits[0];
        const size_t window = room < kRegistrationV092ScanWindow
                                  ? room
                                  : kRegistrationV092ScanWindow;
        int folded_matches = 0;
        for (size_t off = kRegistrationV092SlotsBack;
             off + 12 <= window; ++off) {
            if (!(init[off] == 0x48 && init[off + 1] == 0x8D &&
                  init[off + 2] == 0x15 && init[off + 7] == 0xE8)) {
                continue;
            }
            bool have[3] = {false, false, false};
            uint32_t value[3] = {0, 0, 0};
            bool conflict = false;
            for (size_t k = off - kRegistrationV092SlotsBack; k + 7 <= off;
                 ++k) {
                if (!(init[k] == 0xC7 && init[k + 1] == 0x45)) continue;
                int slot = -1;
                if (init[k + 2] == 0xDF) slot = 0;      // [rbp-0x21]
                else if (init[k + 2] == 0xE3) slot = 1; // [rbp-0x1d]
                else if (init[k + 2] == 0xDB) slot = 2; // [rbp-0x25]
                if (slot < 0) continue;
                uint32_t imm = 0;
                std::memcpy(&imm, init + k + 3, sizeof imm);
                if (have[slot] && value[slot] != imm) conflict = true;
                have[slot] = true;
                value[slot] = imm;
                k += 6;
            }
            if (conflict || !have[0] || !have[1] || !have[2]) continue;
            const uint32_t op_a =
                (value[0] - value[1]) ^ value[2];  // (A-B)^C
            const uint32_t op_b =
                (value[0] - value[2]) ^ value[1];  // (A-C)^B
            if (op_a != 0x2E6 && op_b != 0x2E6) continue;
            ++folded_matches;
            if (folded_matches == 1) {
                found = init + off;
                receiver = pattern::RipTarget(
                    found, pattern::kRipDispLast);
                call_offset = 7;
                v092 = true;
            }
        }
        if (folded_matches != 1) {
            char why[160];
            std::snprintf(why, sizeof why,
                          "0 literal matches and %d v0.9.2 folded-0x2E6 "
                          "registrations, expected one",
                          folded_matches);
            LogDisabled(logger, "WardenRegistration", why);
            return false;
        }
    } else if (executable_targets != 1) {
        char why[128];
        std::snprintf(why, sizeof why,
                      "%d of %d matches load a .text address into rdx, "
                      "expected exactly one",
                      executable_targets, static_cast<int>(hits.size()));
        LogDisabled(logger, "WardenRegistration", why);
        return false;
    }

    if (receiver == nullptr) {
        receiver = pattern::RipTarget(found + kRegistrationLea,
                                      pattern::kRipDispLast);
    }
    sites.registration_site = found;
    sites.receiver = receiver;
    sites.receiver_ok = true;
    LogRva(logger, sites, "WardenRegistration", found,
           "receiver=" + Hex(reinterpret_cast<uintptr_t>(receiver)) +
               (v092 ? " (v0.9.2 folded opcode)" : ""));

    if (sites.set_message_handler == nullptr) {
        LogDisabled(logger, "WardenRegistration",
                    "SetMessageHandler is unavailable, so the registration's "
                    "call target cannot be confirmed");
        return false;
    }
    if (!InText(sites, found + call_offset, 5)) {
        LogDisabled(logger, "WardenRegistration",
                    "the registration's call leaves .text");
        return false;
    }
    uint8_t* const called = Rel32Target(found + call_offset);
    if (called != sites.set_message_handler) {
        LogDisabled(logger, "WardenRegistration",
                    "the registration's call target is not SetMessageHandler");
        return false;
    }
    sites.registration_ok = true;
    return true;
}

// Resolve a site that has more than one measured code-generator spelling.
// Every spelling is scanned and the TOTAL match count must be exactly one; a
// signature that matches once in each spelling is still ambiguous.  `which`
// receives the index of the spelling that matched.
uint8_t* ResolveUniqueAny(const Sites& sites, const char* const* signatures,
                          size_t count, const char* name, int& which,
                          std::string& error) {
    size_t total = 0;
    uint8_t* found = nullptr;
    int found_which = -1;
    for (size_t i = 0; i < count; ++i) {
        pattern::Signature compiled;
        if (!pattern::Compile(signatures[i], compiled)) {
            error = std::string("the ") + name + " signature failed to compile "
                    "(internal error)";
            return nullptr;
        }
        const std::vector<size_t> hits =
            pattern::Scan(sites.text_base, sites.text_size, compiled);
        if (!hits.empty() && found == nullptr) {
            found = sites.text_base + hits[0];
            found_which = static_cast<int>(i);
        }
        total += hits.size();
    }
    if (total == 0) {
        error = std::string(name) + " signature not found in any known "
                "spelling -- the client layout has changed";
        return nullptr;
    }
    if (total > 1) {
        error = std::string(name) + " signature is ambiguous (" +
                std::to_string(total) + " matches across " +
                std::to_string(count) + " spellings); refusing to guess";
        return nullptr;
    }
    which = found_which;
    return found;
}

bool ResolveAsyncWait(Sites& sites, Logger& logger) {
    const char* const signatures[] = {
        kAsyncWaitFrame130Sig, kAsyncWaitFrame20Sig, kAsyncWaitMsvcSig,
    };
    int variant = -1;
    std::string error;
    uint8_t* const site = ResolveUniqueAny(
        sites, signatures, sizeof(signatures) / sizeof(signatures[0]),
        "AsyncFileReadWait", variant, error);
    if (site == nullptr) {
        LogDisabled(logger, "AsyncFileReadWait", error);
        return false;
    }
    sites.async_wait = site;
    sites.async_wait_shape = static_cast<uint32_t>(variant + 1);
    LogRva(logger, sites, "AsyncFileReadWait", site,
           std::string("shape=") + kAsyncWaitShapes[variant]);
    return true;
}

bool ResolveAsyncWaitAll(Sites& sites, Logger& logger) {
    const char* const signatures[] = {
        kAsyncWaitAllOldSig, kAsyncWaitAllNewSig, kAsyncWaitAllWow64Sig,
        kAsyncWaitAllMsvcSig, kAsyncWaitAllMsvcV092aSig,
    };
    int variant = -1;
    std::string error;
    uint8_t* const site = ResolveUniqueAny(
        sites, signatures, sizeof(signatures) / sizeof(signatures[0]),
        "AsyncFileReadWaitAll", variant, error);
    if (site == nullptr) {
        LogDisabled(logger, "AsyncFileReadWaitAll", error);
        return false;
    }
    sites.async_wait_all = site;
    sites.async_wait_all_shape = static_cast<uint32_t>(variant + 1);
    LogRva(logger, sites, "AsyncFileReadWaitAll", site,
           std::string("shape=") + kAsyncWaitAllShapes[variant]);
    return true;
}

// The WowClient64 WardenClient::Process structural pass used when none of the
// measured spellings matched.  Scans for the timestamp tail, walks back to
// the critical-section enter block, bounds the function by .pdata and hands
// the body to the pure validator.  Requires exactly one candidate function.
bool FindWardenProcessWow64(const Sites& sites, Logger& logger,
                            uint8_t** site_out, uintptr_t* critsect_out,
                            uintptr_t* last_process_out) {
    pattern::Signature tail_sig;
    if (!pattern::Compile(kWardenWow64TailSig, tail_sig)) {
        LogDisabled(logger, "WardenProcess",
                    "the WowClient64 WardenProcess body signature failed to "
                    "compile");
        return false;
    }
    const std::vector<size_t> tails =
        pattern::Scan(sites.text_base, sites.text_size, tail_sig);
    size_t matches = 0;
    const char* last_why = "";
    uint8_t* chosen = nullptr;
    uintptr_t chosen_cs = 0;
    uintptr_t chosen_lpt = 0;
    for (size_t toff : tails) {
        uint8_t* const tail = sites.text_base + toff;
        uint8_t* enter = nullptr;
        for (size_t back = 1; back <= kWardenWow64EnterLookback; ++back) {
            if (toff < back) break;
            uint8_t* const p = tail - back;
            if (p[0] == 0x48 && p[1] == 0x8D && p[2] == 0x0D &&
                p[7] == 0xFF && p[8] == 0x15) {
                enter = p;
                break;
            }
        }
        if (enter == nullptr) continue;
        const uint32_t rva = static_cast<uint32_t>(
            reinterpret_cast<uintptr_t>(enter) - sites.module_base);
        uint32_t fn_begin = 0;
        uint32_t fn_end = 0;
        if (!PdataFunctionRange(sites, rva, &fn_begin, &fn_end)) continue;
        if (fn_end <= fn_begin) continue;
        uint8_t* const fn =
            reinterpret_cast<uint8_t*>(sites.module_base + fn_begin);
        const size_t fn_len = fn_end - fn_begin;
        if (!InText(sites, fn, fn_len)) continue;
        const size_t enter_off = static_cast<size_t>(enter - fn);
        const size_t tail_off = static_cast<size_t>(tail - fn);
        uintptr_t cs = 0;
        uintptr_t lpt = 0;
        const char* why = "";
        if (!sitechecks::WardenProcessWow64Shaped(
                fn, fn_len, sites.module_base + fn_begin, enter_off, tail_off,
                &cs, &lpt, &why)) {
            if (why != nullptr && why[0] != '\0') last_why = why;
            continue;
        }
        if (!InImage(sites, reinterpret_cast<const void*>(cs), 8) ||
            !InImage(sites, reinterpret_cast<const void*>(lpt), 4)) {
            last_why = "the decoded Warden globals are outside the image";
            continue;
        }
        ++matches;
        if (matches == 1) {
            chosen = fn;
            chosen_cs = cs;
            chosen_lpt = lpt;
        } else if (chosen != fn) {
            matches = 2;
            break;
        }
    }
    if (matches == 1 && chosen != nullptr) {
        *site_out = chosen;
        *critsect_out = chosen_cs;
        *last_process_out = chosen_lpt;
        return true;
    }
    if (matches > 1) {
        LogDisabled(logger, "WardenProcess",
                    "WardenClient::Process is ambiguous (" +
                        std::to_string(matches) +
                        " structural matches); refusing");
    } else {
        std::string why = "no measured spelling matched (4 spellings) and no "
                          "WowClient64 body matched structurally";
        if (last_why != nullptr && last_why[0] != '\0') {
            why += " (";
            why += last_why;
            why += ")";
        }
        LogDisabled(logger, "WardenProcess", why);
    }
    return false;
}

struct WardenProcessSpelling {
    const char* signature;
    size_t critsect_first;
    size_t last_process_time;
    size_t leave_window;  // 0: the legacy same-offset second lea; else scan
    const char* shape;
};

constexpr WardenProcessSpelling kWardenProcessSpellings[] = {
    {kWardenProcessSig, kWardenCritsectFirst, kWardenLastProcessTime, 0,
     "legacy"},
    {kWardenProcessSigMsvc, kWardenCritsectFirst, kWardenLastProcessTime,
     kWardenMsvcLeaveWindow, "msvc"},
    {kWardenProcessSigV092a, kWardenV092CritsectFirst,
     kWardenV092aLastProcessTime, kWardenV092LeaveWindow, "v092a"},
    {kWardenProcessSigV092b, kWardenV092CritsectFirst,
     kWardenV092bLastProcessTime, kWardenV092LeaveWindow, "v092b"},
};

bool ResolveWardenProcess(Sites& sites, Logger& logger) {
    constexpr size_t kCount =
        sizeof(kWardenProcessSpellings) / sizeof(kWardenProcessSpellings[0]);
    uint8_t* site = nullptr;
    int variant = -1;
    size_t total = 0;
    for (size_t i = 0; i < kCount; ++i) {
        pattern::Signature compiled;
        if (!pattern::Compile(kWardenProcessSpellings[i].signature, compiled)) {
            LogDisabled(logger, "WardenProcess",
                        "a WardenClient::Process signature failed to compile");
            return false;
        }
        const std::vector<size_t> hits =
            pattern::Scan(sites.text_base, sites.text_size, compiled);
        if (!hits.empty() && site == nullptr) {
            site = sites.text_base + hits[0];
            variant = static_cast<int>(i);
        }
        total += hits.size();
    }
    uintptr_t critsect = 0;
    uintptr_t last_process_time = 0;
    const char* shape = nullptr;
    if (total == 0) {
        // No measured spelling matched: the WowClient64 body is validated
        // structurally over its .pdata bounds (see FindWardenProcessWow64).
        if (!FindWardenProcessWow64(sites, logger, &site, &critsect,
                                    &last_process_time)) {
            return false;
        }
        shape = "wow64-structural";
    } else {
        if (total > 1) {
            LogDisabled(logger, "WardenProcess",
                        "WardenClient::Process is ambiguous (" +
                            std::to_string(total) + " matches across " +
                            std::to_string(kCount) + " spellings); refusing");
            return false;
        }
        const WardenProcessSpelling& spelling =
            kWardenProcessSpellings[variant];
        uint8_t* const first = pattern::RipTarget(
            site + spelling.critsect_first, pattern::kRipDispLast);
        if (spelling.leave_window == 0) {
            uint8_t* const second = pattern::RipTarget(
                site + kWardenCritsectSecond, pattern::kRipDispLast);
            if (first != second) {
                LogDisabled(logger, "WardenProcess",
                            "the two critical-section loads disagree");
                return false;
            }
        } else {
            // WowClient64 bodies: the unlock path reloads the same critical
            // section into rcx later in the function.  The body between the
            // timestamp store and the unlock varies, so scan the measured
            // window for a second `48 8D 0D disp32` targeting the first lea's
            // address.
            const uintptr_t begin =
                reinterpret_cast<uintptr_t>(sites.text_base);
            const uintptr_t at = reinterpret_cast<uintptr_t>(site);
            const size_t available =
                (at >= begin && at < begin + sites.text_size)
                    ? static_cast<size_t>(begin + sites.text_size - at)
                    : 0;
            const size_t window = available < spelling.leave_window
                                      ? available
                                      : spelling.leave_window;
            bool second_seen = false;
            for (size_t i = 8; i + 7 <= window; ++i) {
                if (site[i] == 0x48 && site[i + 1] == 0x8D &&
                    site[i + 2] == 0x0D) {
                    int32_t disp = 0;
                    std::memcpy(&disp, site + i + 3, sizeof disp);
                    uint8_t* const target = site + i + 7 + disp;
                    if (target == first) {
                        second_seen = true;
                        break;
                    }
                }
            }
            if (!second_seen) {
                char why[128];
                std::snprintf(why, sizeof why,
                              "the %s body has no second critical-section "
                              "load inside its first 0x%zX bytes",
                              spelling.shape, spelling.leave_window);
                LogDisabled(logger, "WardenProcess", why);
                return false;
            }
        }
        critsect = reinterpret_cast<uintptr_t>(first);
        last_process_time = reinterpret_cast<uintptr_t>(
            RipTargetStoreDword(site + spelling.last_process_time));
        shape = spelling.shape;
    }

    const uintptr_t critsect_addr = critsect;
    const uintptr_t last_process_addr = last_process_time;
    uint8_t* const first = reinterpret_cast<uint8_t*>(critsect_addr);
    uint8_t* const last_process = reinterpret_cast<uint8_t*>(last_process_addr);
    const char* why = "";
    if (!sitechecks::WardenGlobalsAdjacent(critsect_addr, last_process_addr,
                                           &why)) {
        LogDisabled(logger, "WardenProcess", why);
        return false;
    }
    if ((critsect_addr % 8) != 0 || (last_process_addr % 4) != 0) {
        LogDisabled(logger, "WardenProcess",
                    "the decoded Warden globals are not naturally aligned");
        return false;
    }
    if (!memory::IsWritableRange(first, 8) ||
        !memory::IsWritableRange(last_process, 4)) {
        LogDisabled(logger, "WardenProcess",
                    "the decoded Warden globals are not writable data");
        return false;
    }

    sites.warden_process = site;
    sites.warden_critsect = critsect_addr;
    sites.warden_last_process_time = last_process_addr;
    sites.warden_shape = total == 0 ? 5 : static_cast<uint32_t>(variant + 1);
    LogRva(logger, sites, "WardenProcess", site,
           "critsect=" + Hex(critsect_addr) +
               " lastProcessTime=" + Hex(last_process_addr) +
               " shape=" + shape);
    return true;
}

}  // namespace

void ResolveSites(Sites& sites, Logger& logger, uintptr_t module_base,
                  uintptr_t module_end) {
    sites = Sites{};
    sites.module_base = module_base;
    sites.module_end = module_end;

    uint8_t* text = nullptr;
    size_t size = 0;
    if (!pattern::CodeSection(text, size)) {
        const std::string why =
            "the main image's .text could not be read; the signatures can "
            "only be scanned inside the client";
        for (const char* name : {"SetMessageHandler", "Send2",
                                 "WardenRegistration", "WardenProcess",
                                 "AsyncFileReadWait",
                                 "AsyncFileReadWaitAll"}) {
            LogDisabled(logger, name, why);
        }
        return;
    }
    sites.text_base = text;
    sites.text_size = size;

    const bool set_handler_ok = ResolveSetMessageHandler(sites, logger);
    bool same_connection = false;
    const bool send2_ok = ResolveSend2(sites, logger, &same_connection);
    if (set_handler_ok && send2_ok && !same_connection) {
        LogDisabled(logger, "Send2",
                    "Send2 guards a different connection global from "
                    "SetMessageHandler; the netclient snapshot is disabled "
                    "rather than reading one and reporting the other");
    }
    sites.netclient_ok = set_handler_ok && send2_ok && same_connection;

    sites.registration_ok = ResolveRegistration(sites, logger);
    sites.warden_ok = ResolveWardenProcess(sites, logger);
    sites.async_wait_ok = ResolveAsyncWait(sites, logger);
    sites.async_wait_all_ok = ResolveAsyncWaitAll(sites, logger);

    Log(logger, report::SitesSummaryLine(sites.netclient_ok, sites.warden_ok,
                                         sites.receiver_ok,
                                         sites.registration_ok));
}

}  // namespace deeptrace
