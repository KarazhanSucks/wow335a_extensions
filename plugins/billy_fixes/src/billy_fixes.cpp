// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// billy_fixes.cpp -- Billy Hoyle's default patch set, in memory, on x64.
//
// The reference patcher (St0nys AIO patcher) edits a stock 32-bit Wow.exe at
// fixed file offsets behind a SHA-256 gate.  The 64-bit clients are
// DYNAMIC_BASE / HIGH_ENTROPY_VA builds that reshuffle their code between
// builds, so neither the offsets nor the addresses survive.  This DLL carries
// the same fixes as signature-located byte writes: every site is found by its
// surrounding bytes, verified against the bytes it must hold, and refused when
// it is missing, ambiguous or different.
//
// The plugin is loaded by the x64 loader in `loaders/x64` from
// `plugins_64.ini`.  There is deliberately no DllMain work: `ModuleInitialize`
// is called from the loader's own thread, outside the loader lock.
//
// ---------------------------------------------------------------------------
// What is here
// ---------------------------------------------------------------------------
//
// Seventeen portable fixes from the default patch set; README.md and
// docs/plugins/billy_fixes.md describe each one.  Each fix has its own key
// under [Fixes]; turning one off does not affect any other.  A fix whose site
// cannot be verified is skipped, not guessed: the log says which fix, at which
// step, and why.
//
// ---------------------------------------------------------------------------
// Configuration: billy_fixes_64.ini beside the DLL (named after the DLL)
// ---------------------------------------------------------------------------
//
//   [billy_fixes]
//   Enabled=1     ; 0 = do nothing at all
//   DryRun=0      ; 1 = locate and log every site, write nothing
//   LogFolder=Logs\Plugins  ; relative to the client exe's folder, or absolute
//   DateTime=1    ; 1 = <stamp>_billy_fixes_64.log under LogFolder, 0 = plain
//   [Fixes]
//   ItemCache=1   ; one boolean per fix; the shipped file lists them all
//
// Missing file, missing key, or a malformed value falls back to that key's
// compiled-in default and says so in billy_fixes_64.log.  Unknown keys are
// named and ignored, so a typo cannot silently leave a fix at its default.
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include <string>

#include "billy_core.h"
#include "billy_fixes_version.h"
#include "common/log.h"
#include "common/log_paths.h"
#include "common/plugin_names.h"

namespace {

// The config and the log are named after the DLL: billy_fixes_64.dll reads
// billy_fixes_64.ini and writes billy_fixes_64.log; a 32-bit billy_fixes.dll
// keeps billy_fixes.ini / billy_fixes.log in the same folder.
constexpr char kFallbackStem[] = "billy_fixes_64";

}  // namespace

extern "C" __declspec(dllexport) void ModuleInitialize(HMODULE self) {
    const std::string iniPath =
        wsplugin::SiblingOfSelf(self, ".ini", kFallbackStem);
    // Log under <exe>\Logs\Plugins\ by default, named
    // <stamp>_billy_fixes_64.log with the shared session stamp; [billy_fixes]
    // LogFolder / DateTime in billy_fixes_64.ini move it and turn the prefix
    // off.
    const wslogpath::Location logLocation =
        wslogpath::ReadIniLocation(iniPath.c_str(), "billy_fixes");
    const std::string logName =
        wsplugin::SelfStem(self, kFallbackStem) + ".log";
    const std::string logPath = wslogpath::FilePath(logLocation, logName);
    wslogpath::EnsureParentDirectory(logPath);
    const std::string directory = wsplugin::DirectoryOf(wsplugin::SelfPath(self));
    wslog::Init(logPath);

    wslog::Info("---- billy fixes (billy_fixes_64.dll) v"
                BILLY_FIXES_VERSION_STRING " ----");
    wslog::Info("log file: %s", logPath.c_str());
    if (directory.empty()) {
        wslog::Warn("could not resolve the plugin directory; billy_fixes_64.ini "
                    "and billy_fixes_64.log are relative to the working directory");
    }

    billy::Config config;
    billy::LoadConfig(iniPath, config);
    if (!config.enabled) {
        wslog::Info("Enabled=0; nothing scanned or patched");
        return;
    }

    billy::Module module;
    if (!billy::HostSection(".text", module.text)) {
        wslog::Error("could not locate the host .text section; nothing patched");
        return;
    }
    if (!billy::HostSection(".rdata", module.rdata)) {
        // The mpqnames strings and every float constant live here.  Without
        // .rdata those fixes cannot be verified, and Apply will skip them;
        // the code fixes can still be applied, so this is a warning.
        wslog::Warn("could not locate the host .rdata section; fixes that "
                    "patch strings or constants will be skipped");
    }
    if (!billy::HostSection(".data", module.data)) {
        // bluemoon's m_color lives in .data's zero-fill tail, beyond
        // SizeOfRawData.  HostSection uses VirtualSize for exactly that
        // reason; a missing .data costs that one fix, so warn, do not abort.
        wslog::Warn("could not locate the host .data section; bluemoon's "
                    "moon colour will be skipped");
    }

    // The Callee locator search is bounded by each callee's own .pdata
    // function extent; without the table it falls back to the section bound.
    std::vector<billy::FunctionRange> functions;
    if (billy::HostFunctionRanges(functions)) {
        module.functions = functions.data();
        module.function_count = functions.size();
    }

    const billy::Report report = billy::Apply(module, config);
    wslog::Info("billy_fixes finished: %zu applied, %zu already, %zu disabled, "
                "%zu skipped, %zu failed",
                report.applied, report.already, report.disabled,
                report.skipped, report.failed);
}
