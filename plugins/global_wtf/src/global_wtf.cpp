// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// global_wtf -- the global WTF.
//
// The enhancement: every account on the machine shares one set of addon
// settings, so an addon is configured once and is configured everywhere.
//
// Loosely based on the `globalsv` patch in St0nys-AIO-WoW-EXE-Patcher (the
// 32-bit version was originally created by FrostAtom), nine bytes written
// into the 32-bit Wow.exe at VA 0x5F9088:
//
//     original  8B 45 08 68 00 05 00 00 50    mov eax,[ebp+8]; push 0x500; push eax
//     patched   6A 7F 68 A0 84 A3 00 90 90    push 0x7F; push 0xA384A0; nop; nop
//
// One call, `SStrCopy(dest, accountName, 0x500)`, becomes
// `SStrCopy(dest, "global", 0x7F)`.  Nothing else about the client changes:
// the destination buffer is the same, the path templates are the same, and
// because the same buffer feeds both reading and writing, the merge is
// symmetric for free.
//
// There is no patching a signed binary here, and no address to patch even if
// we wanted to -- Waystone relocates on every launch.  So this plugin does
// the same thing the patch does, by detouring that one call.
//
// ---------------------------------------------------------------------------
// What the detour is attached to, and why *that*
// ---------------------------------------------------------------------------
//
// The client has one function, run after login, that copies the account name
// into the global buffer every addon path is built from.  In a tested
// Waystone build it looks like this -- RVAs, not VAs, because the image
// relocates on every launch and only base-relative addresses survive a
// restart:
//
//     0x366430  40 53               push rbx
//     0x366432  55                  push rbp
//     0x366433  48 83 EC 38         sub  rsp, 0x38
//     0x366437  48 8B D9            mov  rbx, rcx           ; arg1 = account name
//     0x36643A  E8 B1 37 00 00      call 0x369BF0           ; setup
//     0x36643F  41 B8 00 05 00 00   mov  r8d, 0x500         ; max length
//     0x366445  48 8D 0D 44 D6 69 00 lea  rcx, [rip+disp]    ; dest
//     0x36644C  48 8B D3            mov  rdx, rbx           ; src = account name
//     0x36644F  E8 9C 9E E2 FF      call 0x1902F0           ; SStrCopy
//     0x366454  45 33 C0            xor  r8d, r8d           ; both argument
//     0x366457  48 8D 15 F2 ED FF FF lea  rdx, [rip+disp]    ; registers reloaded
//
// The last two lines are not decoration: they are why the stub is allowed to
// write rdx and r8d.  The instruction immediately after the displaced call
// overwrites both before reading them, so even a caller that somehow expected
// them to survive could not have been relying on it.
//
// which is the same call the 32-bit patch rewrites, aged a decade and a half
// and recompiled for a different architecture: the same preceding call into
// the same setup routine, the same 0x500, the same "copy the name into this
// global" shape.  A signature scan finds it in every tested client build, and
// finds it the same way this file does -- by `0x500`, which is a
// buffer size someone chose in 2008 and which a recompile has no reason to
// change.
//
// The detour goes on the `call`, not on the function.  That keeps the plugin
// as narrow as the patch it translates: the surrounding function -- which
// does other work, and whose other work this plugin has no opinion about -- runs
// completely untouched, and the only thing redirected is the one string copy
// the enhancement is actually about.
//
// ---------------------------------------------------------------------------
// What is verified before anything is written
// ---------------------------------------------------------------------------
//
// A signature that matches is not the same as a site that is right, and this
// plugin exists to redirect a pointer inside someone else's process.  So the
// match is checked against the properties the patch's own reasoning depends
// on, and the install is abandoned if any of them is missing:
//
//   * the signature matches exactly once;
//   * the instruction feeding the copy's source is `mov rdx, rbx` in one of
//     the two encodings a compiler may emit for it -- i.e. the source really
//     is a register (the account name) and not something already constant;
//   * the destination lies in .data;
//   * the destination has no bytes on disk, because it is a zero-initialised
//     runtime buffer and not a string constant someone left lying around.
//
// The last two together are what distinguish "a global that gets filled in at
// runtime" from "a literal", and they are cheap.  The reader count -- how many
// places take the address of that buffer -- is reported but not required: it
// is 11 on Waystone and 16 on WowClient64 (reported per shape); a change in
// it is worth a human reading the log rather than a plugin refusing to start.
//
// What it is *not* claimed to be: a proof that the buffer holds only addon
// paths.  That was checked by hand instead -- all 11 readers build
// `WTF\Account\...` templates and none builds a macros, keybindings or
// settings path -- and is recorded in README.md, because the honest statement
// is "verified against the tested clients" and not "guaranteed by
// construction".

#include "common/detour.h"
#include "common/log.h"
#include "common/log_paths.h"
#include "common/pattern.h"
#include "common/plugin_names.h"
#include "global_wtf_version.h"

#include <windows.h>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>

extern "C" {
// Defined in hook.S, entered in place of the client's SStrCopy call.
void global_wtf_stub(void);
// Set at install time, read by the stub.
void* global_wtf_real_copy = nullptr;   // the SStrCopy this site used to call
void* global_wtf_resume    = nullptr;   // the instruction after that call
}

namespace {

// The call, in the form the compiler leaves it.  `0x500` is literal here: it
// is the discriminator that makes this signature specific, so it is matched
// rather than wildcarded.
//
//   41 B8 00 05 00 00    mov  r8d, 0x500
//   48 8D 0D ?? ?? ?? ?? lea  rcx, [rip+disp]   -> destination
//   ?? ?? ??             mov  rdx, rbx         (MSVC 48 8B D3 / GAS 48 89 DA)
//   E8 ?? ?? ?? ??       call SStrCopy
//
// The leading `call` is included because it is part of what makes the site
// unmistakable -- a copy limited to 0x500 immediately after a call is the
// shape, and dropping it would be trading specificity for nothing.
constexpr const char* kCopySig =
    "E8 ?? ?? ?? ?? "
    "41 B8 00 05 00 00 "
    "48 8D 0D ?? ?? ?? ?? "
    "?? ?? ?? "
    "E8 ?? ?? ?? ??";

// WowClient64 compiled the same function differently: it saves the account
// name from rcx into rsi, has no setup call immediately before the copy, and
// issues `mov rdx, rsi` before the destination `lea`.
//
//   41 B8 00 05 00 00    mov  r8d, 0x500
//   48 8B D6             mov  rdx, rsi         (MSVC 48 8B D6 / GAS 48 89 F2)
//   48 8D 0D ?? ?? ?? ?? lea  rcx, [rip+disp]  -> destination
//   E8 ?? ?? ?? ??       call SStrCopy
//
// Same 0x500 limit, same copy call, same global destination; only the
// instruction order and the source register changed.
constexpr const char* kCopySigWowClient64 =
    "41 B8 00 05 00 00 "
    "?? ?? ?? "
    "48 8D 0D ?? ?? ?? ?? "
    "E8 ?? ?? ?? ??";

// One spelling of the site: the signature plus where each field sits inside a
// match, the accepted encodings of its `mov rdx, <reg>`, and how many readers
// of the destination buffer that family has shown (reported, never enforced).
struct CopyShape {
    const char* signature;
    const char* label;
    size_t leaDestOff;
    size_t destDispOff;
    size_t movSrcOff;
    size_t callCopyOff;
    uint8_t srcMsvc[3];
    uint8_t srcGas[3];
    size_t expectedReaders;
};

// Offsets for the Waystone spelling, checked by hand:
//   call 5 + mov r8d,imm32 6 + lea 7 + mov 3 + call 5 = 26.
// For WowClient64:
//   mov r8d 6 + mov rdx,rsi 3 + lea 7 + call 5 = 21.
constexpr CopyShape kCopyShapes[] = {
    {
        kCopySig,
        "Waystone",
        11,   // lea rcx
        14,   // lea displacement
        18,   // mov rdx, rbx
        21,   // call SStrCopy
        {0x48, 0x8B, 0xD3},  // MSVC mov rdx, rbx
        {0x48, 0x89, 0xDA},  // GAS  mov rdx, rbx
        11,
    },
    {
        kCopySigWowClient64,
        "WowClient64",
        9,    // lea rcx
        12,   // lea displacement
        6,    // mov rdx, rsi
        16,   // call SStrCopy
        {0x48, 0x8B, 0xD6},  // MSVC mov rdx, rsi
        {0x48, 0x89, 0xF2},  // GAS  mov rdx, rsi
        16,
    },
};

bool IsZeroInitGlobal(uint8_t* dest, size_t& reader_count) {
    const uintptr_t image = reinterpret_cast<uintptr_t>(GetModuleHandleA(nullptr));

    // Find which section holds the destination, and whether that section has
    // file bytes there.
    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(image);
    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(image + dos->e_lfanew);
    const IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);

    const uintptr_t want = reinterpret_cast<uintptr_t>(dest);
    const IMAGE_SECTION_HEADER* found = nullptr;
    for (unsigned i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++sec) {
        const uintptr_t va = image + sec->VirtualAddress;
        const uintptr_t span = sec->Misc.VirtualSize > sec->SizeOfRawData
                                   ? sec->Misc.VirtualSize
                                   : sec->SizeOfRawData;
        if (want >= va && want < va + span) {
            found = sec;
            break;
        }
    }
    if (!found) {
        wslog::Error("destination %p is not inside any section", dest);
        return false;
    }

    char name[9] = {0};
    memcpy(name, found->Name, 8);

    // The invariant that matters is "no bytes on disk", because that is what
    // separates a buffer the client fills at runtime from a string constant
    // someone left lying around.  Which section it lands in is the linker's
    // business and differs by toolchain: Waystone puts it in the
    // uninitialised tail of .data (virtual size 0x321610, raw 0x62C00), while
    // a MinGW-built module would put the same thing in .bss.  Both are the
    // same object to the loader, so both are accepted and anything else is
    // reported rather than assumed.
    const uintptr_t offset_in_section = want - (image + found->VirtualAddress);
    if (offset_in_section < found->SizeOfRawData) {
        wslog::Error("destination %p is initialised on disk (section %s); it "
                     "should be a zero-initialised runtime buffer",
                     dest, name);
        return false;
    }
    if (strcmp(name, ".data") != 0 && strcmp(name, ".bss") != 0) {
        wslog::Warn("destination %p is in %s, not .data or .bss -- proceeding, "
                    "but that is worth a look", dest, name);
    }

    // Count the lea's that take its address.  Worth knowing even though it is
    // not a gate: it is the cheapest available evidence that this buffer is
    // the one the path builders read.
    uint8_t* text = nullptr;
    size_t size = 0;
    reader_count = 0;
    if (pattern::CodeSection(text, size)) {
        for (size_t i = 2; i + 4 <= size; ++i) {
            int32_t disp;
            memcpy(&disp, text + i, sizeof(disp));
            if (reinterpret_cast<uintptr_t>(text + i + 4 + disp) == want) {
                ++reader_count;
            }
        }
    }
    return true;
}

struct Site {
    uint8_t* call_site  = nullptr;   // the `call SStrCopy` to displace
    uint8_t* copy_fn    = nullptr;   // where that call used to go
    uint8_t* dest       = nullptr;   // the account-name buffer
    size_t   readers    = 0;
};

bool Resolve(Site& site) {
    uint8_t* text = nullptr;
    size_t size = 0;
    if (!pattern::CodeSection(text, size)) {
        wslog::Error("could not locate the host .text section");
        return false;
    }

    const CopyShape* shape = nullptr;
    std::vector<size_t> hits;
    for (const CopyShape& candidate : kCopyShapes) {
        pattern::Signature sig;
        if (!pattern::Compile(candidate.signature, sig)) {
            wslog::Error("the %s signature failed to compile (internal error)",
                         candidate.label);
            return false;
        }
        hits = pattern::Scan(text, size, sig);
        if (hits.empty()) {
            continue;
        }
        if (hits.size() > 1) {
            wslog::Error("the %s signature matched %zu times; refusing to guess "
                         "which one fills the addon path buffer",
                         candidate.label, hits.size());
            for (size_t h : hits) {
                wslog::Info("  candidate RVA 0x%zX", h);
            }
            return false;
        }
        shape = &candidate;
        break;
    }

    if (shape == nullptr) {
        wslog::Error("the account-name copy was not found -- the client layout "
                     "has changed; re-derive the site (see docs/plugins/global_wtf.md)");
        return false;
    }

    uint8_t* fn = text + hits[0];
    const uintptr_t section_rva =
        reinterpret_cast<uintptr_t>(text) -
        reinterpret_cast<uintptr_t>(GetModuleHandleA(nullptr));
    wslog::Info("account-name copy found at RVA 0x%zX (%s spelling)",
                section_rva + hits[0], shape->label);

    // The source must still be a register.  If a future release folds the
    // account name into the instruction as a constant, redirecting it here
    // would mean writing into the client's code, which is not what this plugin
    // does and not something it should do quietly.
    if (memcmp(fn + shape->movSrcOff, shape->srcMsvc, 3) != 0 &&
        memcmp(fn + shape->movSrcOff, shape->srcGas, 3) != 0) {
        wslog::Error("the copy's source is not the expected `mov rdx, <reg>` "
                     "for the %s spelling (found %02X %02X %02X); the site has "
                     "been reshaped and this plugin will not guess at it",
                     shape->label,
                     fn[shape->movSrcOff], fn[shape->movSrcOff + 1],
                     fn[shape->movSrcOff + 2]);
        return false;
    }

    int32_t disp;
    memcpy(&disp, fn + shape->destDispOff, sizeof(disp));
    uint8_t* dest = fn + shape->leaDestOff + 7 + disp;

    if (!IsZeroInitGlobal(dest, site.readers)) {
        return false;
    }

    site.call_site = fn + shape->callCopyOff;
    site.copy_fn   = detour::RelativeTarget(site.call_site);
    site.dest      = dest;

    wslog::Info("addon path buffer at %p (%zu readers)",
                reinterpret_cast<void*>(dest), site.readers);
    if (site.readers != shape->expectedReaders) {
        wslog::Warn("expected %zu readers of that buffer for the %s spelling, "
                    "found %zu -- worth checking what changed",
                    shape->expectedReaders, shape->label, site.readers);
    }
    wslog::Info("redirecting SStrCopy at %p -> %p",
                reinterpret_cast<void*>(site.call_site),
                reinterpret_cast<void*>(site.copy_fn));
    return true;
}

}  // namespace

// Entry point, following the convention the x64 loader probes for.
extern "C" __declspec(dllexport) void ModuleInitialize(HMODULE self) {
    // Log under <exe>\Logs\Plugins\ by default, named
    // <stamp>_global_wtf_64.log with the shared session stamp.  The optional
    // global_wtf_64.ini beside the DLL can move it ([global_wtf] LogFolder)
    // and turn the prefix off (DateTime=0).
    const std::string ini_path =
        wsplugin::SiblingOfSelf(self, ".ini", "global_wtf_64");
    const wslogpath::Location log_location =
        wslogpath::ReadIniLocation(ini_path.c_str(), "global_wtf");
    const std::string log_path =
        wslogpath::FilePath(log_location, "global_wtf_64.log");
    wslogpath::EnsureParentDirectory(log_path);
    wslog::Init(log_path);

    wslog::Info("---- global wtf (global_wtf_64.dll) v" GLOBAL_WTF_VERSION_STRING " ----");
    wslog::Info("log file: %s", log_path.c_str());

    Site site;
    if (!Resolve(site)) {
        wslog::Error("global WTF not installed; the client is unchanged");
        return;
    }

    // The stub reads these, so they are set before the jump exists.  Either
    // one being null when the stub ran would be a jump to address zero, and
    // the window is one instruction wide -- not worth leaving open.
    global_wtf_real_copy = reinterpret_cast<void*>(site.copy_fn);
    global_wtf_resume    = reinterpret_cast<void*>(site.call_site + detour::kJmpLen);

    if (!detour::InstallJump(site.call_site,
                             reinterpret_cast<void*>(&global_wtf_stub),
                             detour::kJmpLen)) {
        wslog::Error("could not place the detour at %p; no thunk within rel32 "
                     "range, or the page would not open",
                     reinterpret_cast<void*>(site.call_site));
        return;
    }

    wslog::Info("installed: the account name becomes \"global\" for addon "
                "paths; addons now read and write WTF\\Account\\global");
    wslog::Info("note: existing SavedVariables are not migrated -- copy "
                "WTF\\Account\\<account> to WTF\\Account\\global before the "
                "first run, or the addons will start from defaults");
}
