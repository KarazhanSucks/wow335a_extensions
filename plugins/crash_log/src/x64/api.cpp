// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
#define WIN32_LEAN_AND_MEAN
#include "api.h"

#include <tlhelp32.h>

#include <cstdio>
#include <cstring>
#include <new>

#include "hook64/decode.h"
#include "hook64/hook.h"
#include "memory.h"

namespace api {
namespace {

constexpr int kMaxTrackedHooks = 32;
hook64::Hook* g_hooks[kMaxTrackedHooks] = {};
int g_hookCount = 0;

void KeepHook(hook64::Hook* hook) {
    // Hooks live for the life of the process.  The client never unloads its
    // plugins and unhooking from a detach path while other threads still run
    // is strictly worse than leaking a few bytes.
    if (g_hookCount < kMaxTrackedHooks) g_hooks[g_hookCount++] = hook;
}

size_t ReadableSpan(const uint8_t* p, size_t max) {
    for (size_t n = max; n > 0; --n) {
        if (crashlog::IsReadableRange(p, n)) return n;
    }
    return 0;
}

std::string At(const void* p) {
    char buf[32];
    std::snprintf(buf, sizeof(buf), "%p", p);
    return buf;
}

std::string PrologueHex(const uint8_t* p, size_t n) {
    char buf[64];
    size_t at = 0;
    at += static_cast<size_t>(
        std::snprintf(buf + at, sizeof(buf) - at, "  bytes:"));
    for (size_t i = 0; i < n && at + 4 < sizeof(buf); ++i) {
        at += static_cast<size_t>(std::snprintf(
            buf + at, sizeof(buf) - at, " %02X", p[i]));
    }
    return std::string(buf, at);
}

HMODULE SelfModule() {
    HMODULE self = nullptr;
    GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                           GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                       reinterpret_cast<LPCSTR>(&IsExecutableAddress), &self);
    return self;
}

int32_t ReadI32(const uint8_t* p) {
    int32_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

bool FindExport(const char* moduleName, const char* exportName,
                FARPROC& proc, std::string& error) {
    const char* candidates[2] = {moduleName, "kernelbase.dll"};
    for (const char* name : candidates) {
        if (!name || !name[0]) continue;
        HMODULE mod = GetModuleHandleA(name);
        if (!mod) continue;
        FARPROC found = GetProcAddress(mod, exportName);
        if (found) {
            proc = found;
            return true;
        }
    }
    const std::string where =
        (moduleName && moduleName[0]) ? moduleName : "kernel32.dll";
    error = std::string("GetProcAddress(\"") + exportName +
            "\") returned nothing in " + where + " or kernelbase.dll";
    return false;
}

bool IsForwarderModule(const wchar_t* name) {
    if (!name) return false;
    return _wcsnicmp(name, L"api-ms-", 7) == 0 ||
           _wcsnicmp(name, L"ext-ms-", 7) == 0;
}

int PatchModuleIat(HMODULE module, const char* wanted,
                   const uint8_t* acceptedA, const uint8_t* acceptedB,
                   void* detour, int& patched) {
    if (!module) return 0;
    auto* base = reinterpret_cast<uint8_t*>(module);
    if (!crashlog::IsReadableRange(base, sizeof(IMAGE_DOS_HEADER))) return 0;
    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0) return 0;

    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS*>(base + dos->e_lfanew);
    if (!crashlog::IsReadableRange(nt, sizeof(IMAGE_NT_HEADERS))) return 0;
    if (nt->Signature != IMAGE_NT_SIGNATURE) return 0;
    if (nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) return 0;

    const size_t imageSize = nt->OptionalHeader.SizeOfImage;
    const IMAGE_DATA_DIRECTORY& dir =
        nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (dir.VirtualAddress == 0 || dir.Size == 0) return 0;
    if (dir.VirtualAddress >= imageSize) return 0;

    auto* desc = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(
        base + dir.VirtualAddress);
    for (; desc->Name != 0; ++desc) {
        if (!crashlog::IsReadableRange(desc, sizeof(*desc))) break;
        if (desc->Name >= imageSize || desc->FirstThunk >= imageSize) continue;
        const DWORD nameRva = desc->Name;
        if (!crashlog::IsReadableRange(base + nameRva, 1)) continue;

        const DWORD thunkRva =
            desc->OriginalFirstThunk ? desc->OriginalFirstThunk
                                     : desc->FirstThunk;
        if (thunkRva >= imageSize) continue;
        auto* thunk = reinterpret_cast<IMAGE_THUNK_DATA*>(base + thunkRva);
        auto* iat = reinterpret_cast<IMAGE_THUNK_DATA*>(base +
                                                        desc->FirstThunk);

        for (size_t i = 0; i < 65536; ++i) {
            if (!crashlog::IsReadableRange(thunk + i, sizeof(IMAGE_THUNK_DATA)))
                break;
            if (!crashlog::IsReadableRange(iat + i, sizeof(IMAGE_THUNK_DATA)))
                break;
            const ULONGLONG ordinal = thunk[i].u1.Ordinal;
            if (ordinal == 0) break;
            if ((ordinal & IMAGE_ORDINAL_FLAG64) != 0) continue;
            const ULONGLONG nameOffset = thunk[i].u1.AddressOfData;
            if (nameOffset >= imageSize) continue;
            auto* byName =
                reinterpret_cast<IMAGE_IMPORT_BY_NAME*>(base + nameOffset);
            if (!crashlog::IsReadableRange(byName, sizeof(IMAGE_IMPORT_BY_NAME)))
                continue;
            if (!crashlog::IsReadableRange(byName->Name, 1)) continue;
            if (lstrcmpiA(reinterpret_cast<const char*>(byName->Name), wanted) !=
                0) {
                continue;
            }

            auto* slot = reinterpret_cast<void**>(&iat[i]);
            uint8_t* current = reinterpret_cast<uint8_t*>(*slot);
            if (current != acceptedA && current != acceptedB) {
                // Someone else already redirected this slot, or the image is
                // bound to a different address.  Do not stack on top of it.
                continue;
            }
            DWORD old = 0;
            if (!VirtualProtect(slot, sizeof(void*), PAGE_READWRITE, &old)) {
                continue;
            }
            *slot = detour;
            DWORD restored = 0;
            VirtualProtect(slot, sizeof(void*), old, &restored);
            ++patched;
        }
    }
    return patched;
}

bool InstallInline(const char* moduleName, const char* exportName, void* detour,
                   void** original, Installed& out, std::string& error) {
    FARPROC proc = nullptr;
    if (!FindExport(moduleName, exportName, proc, error)) return false;

    uint8_t* target = FollowJumps(reinterpret_cast<uint8_t*>(proc));
    if (!target) {
        error = std::string("could not follow the forwarder for ") + exportName;
        return false;
    }

    HMODULE owner = nullptr;
    GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                           GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                       reinterpret_cast<LPCSTR>(target), &owner);
    if (owner && owner == SelfModule()) {
        error = std::string(exportName) + " resolves inside crash_log.dll";
        return false;
    }

    if (!VerifyPrologue(target, error)) return false;

    auto* hook = new (std::nothrow) hook64::Hook();
    if (!hook) {
        error = "out of memory for the hook object";
        return false;
    }
    std::string installError;
    if (!hook->InstallQuiesced(target, detour, original, installError)) {
        delete hook;
        error = "inline hook at " + At(target) + " refused: " + installError;
        return false;
    }

    KeepHook(hook);
    out.target = target;
    out.chained = hook->chained();
    out.iat = false;
    return true;
}

}  // namespace

bool IsExecutableAddress(const void* p) {
    if (!p) return false;
    MEMORY_BASIC_INFORMATION mbi;
    if (VirtualQuery(p, &mbi, sizeof(mbi)) != sizeof(mbi)) return false;
    if (mbi.State != MEM_COMMIT) return false;
    if (mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD)) return false;
    const DWORD executable = PAGE_EXECUTE | PAGE_EXECUTE_READ |
                             PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;
    return (mbi.Protect & executable) != 0;
}

uint8_t* FollowJumps(uint8_t* p) {
    for (int depth = 0; depth < 4 && p; ++depth) {
        if (!IsExecutableAddress(p)) break;
        const size_t available = ReadableSpan(p, 8);
        if (available < 2) break;

        if (p[0] == 0xE9 && available >= 5) {
            uint8_t* next = p + 5 + ReadI32(p + 1);
            if (!IsExecutableAddress(next)) break;
            p = next;
            continue;
        }
        if (p[0] == 0xEB) {
            uint8_t* next = p + 2 + static_cast<int8_t>(p[1]);
            if (!IsExecutableAddress(next)) break;
            p = next;
            continue;
        }
        if (p[0] == 0xFF && p[1] == 0x25 && available >= 6) {
            uint8_t* slot = p + 6 + ReadI32(p + 2);
            if (!crashlog::IsReadableRange(slot, sizeof(void*))) break;
            uint8_t* next = *reinterpret_cast<uint8_t**>(slot);
            if (!IsExecutableAddress(next)) break;
            p = next;
            continue;
        }
        if (p[0] == 0x48 && p[1] == 0xFF && p[2] == 0x25 && available >= 7) {
            uint8_t* slot = p + 7 + ReadI32(p + 3);
            if (!crashlog::IsReadableRange(slot, sizeof(void*))) break;
            uint8_t* next = *reinterpret_cast<uint8_t**>(slot);
            if (!IsExecutableAddress(next)) break;
            p = next;
            continue;
        }
        break;
    }
    return p;
}

bool VerifyPrologue(uint8_t* target, std::string& error) {
    if (!target) {
        error = "the prologue address is null";
        return false;
    }
    const size_t available = ReadableSpan(target, 15);
    if (available < 5) {
        error = "fewer than five readable bytes at " + At(target);
        return false;
    }
    // WalkPrologue returns 0 for an undecodable instruction, for a terminal
    // instruction, and for a function that ends before five bytes: three
    // different facts, all of which mean "do not patch this".
    if (x64::WalkPrologue(target, available, 5) == 0) {
        error = "the first five bytes at " + At(target) +
                " do not decode as whole instructions" +
                PrologueHex(target, available < 8 ? available : 8);
        return false;
    }
    return true;
}

int InstallOnIat(const char* exportName, void* detour, void** original,
                 std::string& error) {
    if (!exportName || !detour || !original) {
        error = "IAT installation needs a name, a detour and an original slot";
        return 0;
    }

    HMODULE kernel32 = GetModuleHandleA("kernel32.dll");
    HMODULE kernelbase = GetModuleHandleA("kernelbase.dll");
    if (!kernel32) {
        error = "kernel32.dll is not loaded";
        return 0;
    }

    auto* acceptedA = reinterpret_cast<uint8_t*>(
        kernel32 ? GetProcAddress(kernel32, exportName) : nullptr);
    auto* acceptedB = reinterpret_cast<uint8_t*>(
        kernelbase ? GetProcAddress(kernelbase, exportName) : nullptr);
    if (!acceptedA && !acceptedB) {
        error = std::string("no export named ") + exportName +
                " in kernel32 or kernelbase";
        return 0;
    }

    // The original must be the real implementation, not whatever a patched
    // slot happened to hold.  On Windows 11 kernel32's CreateFileA/W exports
    // are forwarder stubs that jump through kernel32's own import slots for
    // api-ms-win-core-file-l1-1-0.dll.  Patching those slots -- which an
    // unfiltered module walk does -- makes the kernel32 stub re-enter the
    // detour, and storing that stub as `original` recurses until the stack
    // overflows.  Skip the forwarder modules and resolve the implementation.
    uint8_t* implementation = acceptedB
        ? FollowJumps(const_cast<uint8_t*>(acceptedB))
        : nullptr;
    if (!implementation) {
        implementation = FollowJumps(const_cast<uint8_t*>(acceptedA));
    }
    if (!implementation || !IsExecutableAddress(implementation)) {
        error = std::string("cannot resolve the implementation of ") +
                exportName;
        return 0;
    }

    HANDLE snap = CreateToolhelp32Snapshot(
        TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, GetCurrentProcessId());
    if (snap == INVALID_HANDLE_VALUE) {
        error = "cannot enumerate modules to patch the import table";
        return 0;
    }

    // Publish the original before the first slot is patched.  The walk below
    // patches slots one module at a time and returns only after the last one;
    // a thread calling through a slot patched early enters the detour while
    // the walk is still running, and the detour calls *original.  Storing it
    // after the walk (as the first version did) leaves a window in which that
    // call lands on a null pointer: ~1 ms with the host test's modules, tens
    // of milliseconds in a client loading dozens of plugins and system
    // modules, and the 2026-12-31 live crashes on v0.9.3-e16c04a0 hit it on
    // CreateFileA (the loader's slot, mid-walk) and CreateFileW (the first
    // game open, entering the detour before the walk's store).  Hook::Attach
    // publishes its trampoline before writing the jump for the same reason.
    if (original) *original = implementation;

    const HMODULE self = SelfModule();
    const HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    int patched = 0;
    MODULEENTRY32 entry = {};
    entry.dwSize = sizeof(entry);
    if (Module32First(snap, &entry)) {
        do {
            if (entry.hModule == self) continue;  // never hook our own imports
            if (entry.hModule == kernel32 || entry.hModule == kernelbase ||
                entry.hModule == ntdll) {
                continue;
            }
            if (IsForwarderModule(entry.szModule)) continue;
            PatchModuleIat(entry.hModule, exportName, acceptedA, acceptedB,
                           detour, patched);
        } while (Module32Next(snap, &entry));
    }
    CloseHandle(snap);

    if (patched == 0) {
        // Nothing was redirected, so the published original is unreachable;
        // clear it again so a caller that inspects it on failure still sees
        // the documented null.
        if (original) *original = nullptr;
        error = std::string("no loaded module imports ") + exportName +
                " from the address this process resolved";
        return 0;
    }
    return patched;
}

bool InstallOnExport(const char* moduleName, const char* exportName,
                     void* detour, void** original, Installed& out,
                     std::string& error) {
    out = Installed{};
    error.clear();
    if (original) *original = nullptr;
    if (!exportName || !detour || !original) {
        error = "an API hook needs an export name, a detour and an original "
                "slot";
        return false;
    }

    std::string inlineError;
    if (InstallInline(moduleName, exportName, detour, original, out,
                      inlineError)) {
        return true;
    }

    std::string iatError;
    const int patched = InstallOnIat(exportName, detour, original, iatError);
    if (patched > 0) {
        out.iat = true;
        out.note = inlineError + "; patched " + std::to_string(patched) +
                   " import slot(s) instead";
        error.clear();
        return true;
    }

    error = inlineError;
    if (!iatError.empty()) {
        error += "; IAT fallback: ";
        error += iatError;
    }
    return false;
}

}  // namespace api
