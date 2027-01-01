// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// dllmain.cpp - entry point of the version.dll proxy loader.
//
// DLL_PROCESS_ATTACH resolves the real version.dll, then starts
// PluginLoaderThread so plugins are loaded outside the loader lock. The
// thread reads plugins.ini, loads each entry in manifest order with
// LoadLibraryExA(LOAD_WITH_ALTERED_SEARCH_PATH) and calls
// its exported initializer (explicit or auto-detected from
// kCommonInitializers) as a void __cdecl function taking the plugin's module
// handle. On MSVC the call is wrapped in SEH so a faulting initializer is
// logged instead of killing the loader thread; MinGW builds call it directly.

#include <windows.h>
#include <vector>
#include <string>
#include "version_proxy.h"
#include "../common/loader_version.h"
#include "../common/log_paths.h"
#include "../common/logger.h"
#include "../common/manifest_parser.h"

// Standard initializer names commonly exported by WoW client mod frameworks
static const char* const kCommonInitializers[] = {
    "ModuleInitialize",
    "InitMod",
    "Initialize",
    "Init",
    "InitPlugin",
    "InitializePlugin",
    "InitModule",
    "OnModuleLoad",
    "Start",
    "Entry",
    "Main"
};

static void InvokePluginInitializer(HMODULE hModule, const std::string& dllPath, const std::string& explicitEntryPoint) {
    if (!hModule) {
        return;
    }

    FARPROC pfnProc = nullptr;
    std::string funcName;

    if (!explicitEntryPoint.empty()) {
        if (explicitEntryPoint == "none" || explicitEntryPoint == "-" || explicitEntryPoint == "no_init") {
            Logger::Log("  -> Initializer invocation skipped by manifest directive ('" + explicitEntryPoint + "').");
            return;
        }
        pfnProc = GetProcAddress(hModule, explicitEntryPoint.c_str());
        if (pfnProc) {
            funcName = explicitEntryPoint;
        } else {
            Logger::LogWarning("  -> Specified entry point '" + explicitEntryPoint + "' not found in " + dllPath);
            return;
        }
    } else {
        // Auto-detect common initializer functions
        for (const char* candidate : kCommonInitializers) {
            pfnProc = GetProcAddress(hModule, candidate);
            if (pfnProc) {
                funcName = candidate;
                break;
            }
        }
    }

    if (pfnProc) {
        Logger::Log("  -> Found exported initializer: " + funcName + "(). Invoking...");

        // Plugins come in two spellings of the exported initializer:
        // ModuleInitialize() and ModuleInitialize(HMODULE), the second using
        // the handle to locate the .ini beside the DLL.  Pass the module
        // handle as a cdecl argument: a no-arg callee ignores the extra stack
        // slot and the caller cleans it, so both work.
        typedef void (__cdecl *InitFuncCdecl)(HMODULE);
        // Go through void* so GCC does not warn about casting FARPROC
        // (__stdcall, no parameters) to the __cdecl(HMODULE) call type.
        InitFuncCdecl initFunc =
            reinterpret_cast<InitFuncCdecl>(reinterpret_cast<void*>(pfnProc));

#if defined(_MSC_VER)
        __try {
            initFunc(hModule);
            Logger::Log("  -> [SUCCESS] Initializer " + funcName + "() completed successfully.");
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            DWORD excCode = GetExceptionCode();
            Logger::LogError("  -> [CRASH] Exception 0x" + Logger::ToHexString(excCode) + " inside " + funcName + "()!");
        }
#else
        initFunc(hModule);
        Logger::Log("  -> [SUCCESS] Initializer " + funcName + "() completed successfully.");
#endif
    } else {
        Logger::Log("  -> No exported initializer found (standard DllMain-only plugin).");
    }
}

DWORD WINAPI PluginLoaderThread(LPVOID lpParam) {
    (void)lpParam;
    std::string exeDir = ManifestParser::GetExecutableDirectory();
    if (exeDir.empty()) {
        return 0;
    }

    std::string manifestPath = exeDir + "\\plugins.ini";

    // The loader's log goes under <exe>\Logs\Plugins\ by default, named
    // <stamp>_dll_loader.log with the shared session stamp.  The manifest can
    // move it with a [log] section (LogFolder / DateTime); with no manifest
    // the defaults stand.  The path is resolved before the first log line so
    // every line lands in the session's own file.
    const wslogpath::Location logLocation =
        wslogpath::ReadIniLocation(manifestPath.c_str(), "log");
    const std::string logPath =
        wslogpath::FilePath(logLocation, "dll_loader.log");
    wslogpath::EnsureParentDirectory(logPath);
    Logger::Init(logPath);
    Logger::Log("==================================================");
    Logger::Log("WoW 3.3.5a DLL Proxy Loader Initialized (version.dll) v" LOADER_VERSION_STRING);
    Logger::Log("log file: " + logPath);
    Logger::Log("Game Directory: " + exeDir);

    // Ensure working directory and DLL search path match the WoW game folder
    SetCurrentDirectoryA(exeDir.c_str());
    SetDllDirectoryA(exeDir.c_str());

    Logger::Log("Reading plugin manifest: " + manifestPath);

    std::vector<ManifestParser::PluginEntry> plugins = ManifestParser::LoadManifest(manifestPath, exeDir);
    if (plugins.empty()) {
        Logger::Log("No plugins to load. (Manifest empty or not found)");
        Logger::Log("==================================================");
        return 0;
    }

    Logger::Log("Discovered " + std::to_string(plugins.size()) + " plugin(s) to load.");

    size_t loadedCount = 0;
    for (size_t i = 0; i < plugins.size(); ++i) {
        const auto& entry = plugins[i];
        Logger::Log("[" + std::to_string(i + 1) + "/" + std::to_string(plugins.size()) + "] Loading: " + entry.fullPath);

        // Use LOAD_WITH_ALTERED_SEARCH_PATH so the loaded DLL can resolve dependencies in its own directory
        HMODULE hModule = LoadLibraryExA(entry.fullPath.c_str(), NULL, LOAD_WITH_ALTERED_SEARCH_PATH);
        if (hModule != NULL) {
            Logger::Log("  -> [SUCCESS] Module mapped at base address " + Logger::ToHexString((uintptr_t)hModule));
            loadedCount++;

            // Invoke ModuleInitialize / InitMod or explicit entry point
            InvokePluginInitializer(hModule, entry.fullPath, entry.entryPoint);
        } else {
            DWORD errorCode = GetLastError();
            Logger::LogError("  -> [FAILED] Could not load module. Error " + std::to_string(errorCode) + ": " + Logger::GetLastErrorMessage(errorCode));
        }
    }

    Logger::Log("Plugin loading summary: " + std::to_string(loadedCount) + "/" + std::to_string(plugins.size()) + " loaded successfully.");
    Logger::Log("==================================================");
    return 1;
}

BOOL APIENTRY DllMain(HMODULE hModule, DWORD ul_reason_for_call, LPVOID lpReserved) {
    (void)lpReserved;
    switch (ul_reason_for_call) {
    case DLL_PROCESS_ATTACH:
        // Optimization: tells Windows not to notify this DLL about thread creation/exit
        DisableThreadLibraryCalls(hModule);

        // Initialize proxy function pointers to system version.dll
        VersionProxy::Init();

        // Create background thread to load plugins without causing Loader Lock deadlocks
        CreateThread(nullptr, 0, PluginLoaderThread, hModule, 0, nullptr);
        break;

    case DLL_PROCESS_DETACH:
        VersionProxy::Shutdown();
        Logger::Close();
        break;
    }
    return TRUE;
}
