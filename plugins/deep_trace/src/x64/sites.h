// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// Every client address this port uses, resolved from the running image.
//
// The reference hard-coded stock 32-bit absolute addresses for the connection
// global and for a five-field Warden state block, and so on.  Waystone is a
// 64-bit image with DYNAMIC_BASE and HIGH_ENTROPY_VA, and each release
// reshuffles its code, so none of those numbers mean anything here.  Each site
// below is found by a byte signature in the main module's .text and then
// checked structurally: the instruction the signature decoded must point at
// writable image data, a tail jump must land in .text, the handler leaf must
// have the two-store shape (plain or with the MSVC slot bounds guard), the
// Warden pair must be adjacent.  A site that fails any check is refused,
// logged, and disables only the feature that needed it.
//
// The MSVC-built WowClient64 image is also a target.  Its SetMessageHandler,
// Send2 and WardenRegistration bodies match the Waystone signatures exactly
// (on v0.9.2 the registration is found instead by a folded-opcode fallback
// inside WardenClient_Initialize); its dispatch leaf has the bounded shape
// and its WardenClient::Process body has measured signatures
// (`kWardenProcessSigMsvc` and the v0.9.2 spellings) because it calls
// Enter/LeaveCriticalSection through the IAT and carries extra logic.
//
// Nothing here writes client memory.  The connection slot is read, never stored.
#pragma once

#include <cstddef>
#include <cstdint>

namespace deeptrace {

class Logger;
struct Config;

struct Sites {
    // The main module, as the runtime measured it.
    uintptr_t module_base = 0;
    uintptr_t module_end = 0;
    uint8_t* text_base = nullptr;
    size_t text_size = 0;

    // ClientServices::SetMessageHandler and the connection cell it guards.
    // `handler_off`/`arg_off` are the two table offsets the tail leaf writes;
    // `netstate_off` is the eight bytes immediately before the handler table.
    bool netclient_ok = false;
    uint8_t* set_message_handler = nullptr;
    uint8_t** connection_slot = nullptr;
    uint8_t* handler_leaf = nullptr;
    uint32_t handler_off = 0;
    uint32_t arg_off = 0;
    uint32_t netstate_off = 0;
    uint8_t* send2 = nullptr;

    // The WARDEN (0x02E6) registration: the instruction that names the shipped
    // receive stand-in, and that stand-in's address in .text.  This is not a
    // global; it is a function the client installs at world entry.
    bool receiver_ok = false;
    bool registration_ok = false;
    uint8_t* registration_site = nullptr;
    uint8_t* receiver = nullptr;

    // WardenClient_Process's critical section and its "last processed"
    // timestamp.  The reference's five host globals do not exist in the 64-bit
    // client; these two do, and they say when the process function ran.
    bool warden_ok = false;
    uint8_t* warden_process = nullptr;
    uintptr_t warden_critsect = 0;
    uintptr_t warden_last_process_time = 0;
    // 1 = legacy Waystone/Wow64 body, 2 = MSVC WowClient64 body (IAT calls,
    // extra safety-gate logic before the leave); the per-release MSVC
    // spellings are 3 (v092a) and 4 (v092b); 5 = the structural WowClient64
    // body (WardenProcessWow64Shaped over the .pdata bounds).
    uint32_t warden_shape = 0;

    // Optional async file-read wait tracing sites (main-image functions used
    // only when LogAsyncReads=1).  Each is resolved across the measured code
    // generator spellings and the total match count must be one; failure
    // disables only that hook.  Shapes: AsyncFileReadWait 1=frame130 Waystone,
    // 2=frame20 Waystone, 3=MSVC WowClient64; AsyncFileReadWaitAll 1=old
    // Waystone, 2=new Waystone, 3=new Wow64, 4=MSVC WowClient64,
    // 5=MSVC WowClient64 v0.9.2-1958706b.
    bool async_wait_ok = false;
    uint8_t* async_wait = nullptr;
    uint32_t async_wait_shape = 0;
    bool async_wait_all_ok = false;
    uint8_t* async_wait_all = nullptr;
    uint32_t async_wait_all_shape = 0;
};

// Resolves all four signatures in [module_base, module_end)'s executable
// section.  Logs one `site:` line per resolved site and one per refusal.
// `main_base`/`main_end` are the main image's full range; a decoded data target
// outside it is refused as a structural failure.
void ResolveSites(Sites& sites, Logger& logger, uintptr_t module_base,
                  uintptr_t module_end);

}  // namespace deeptrace
