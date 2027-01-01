// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// mail_fix.cpp -- remove the client's 60-second mailbox refresh throttle.
//
// The stock 3.3.5a client stores `now + 60000` into
// `CGMailInfo::m_nextUpdateTime` at the end of `Script_CheckInbox`, so a second
// call inside that minute is answered by re-signalling the UI event instead of
// sending another `CMSG_MAIL_GET_LIST`.  Loosely based on patch #39 of the
// St0nys AIO patcher, which rewrites that one immediate to `1`; this plugin
// does the same in memory, after locating the instruction by signature in the
// running 64-bit client.
//
// The reference patcher cannot be reused: it is a 32-bit tool with fixed file
// offsets and a stock SHA-256 gate.  The 64-bit clients are DYNAMIC_BASE /
// HIGH_ENTROPY_VA builds with a different code layout, so the only portable
// locator is the signature in mail_fix_core.h.
//
// ---------------------------------------------------------------------------
// Scope, said plainly
// ---------------------------------------------------------------------------
//
// This removes the throttle.  It does NOT poll.  The stock FrameXML calls
// `CheckInbox()` on MAIL_SHOW and on pagination/success, not on a timer, so
// with only this patch "reopen the mailbox" is immediate but "keep the mailbox
// open and watch mail arrive" still needs a caller: a Lua addon calling
// `CheckInbox()` or a main-thread driver in some other plugin.  No such caller
// ships here.
//
// The in-flight guard (`m_commandPending`) is left intact, so the practical
// request rate is bounded by the server round trip as well as by CooldownMs.
//
// ---------------------------------------------------------------------------
// Configuration: mail_fix_64.ini beside the DLL (named after the DLL)
// ---------------------------------------------------------------------------
//
//   [mail_fix]
//   Enabled=1        ; 0 = do nothing at all
//   DryRun=0         ; 1 = locate and log, write nothing
//   CooldownMs=1000  ; 1..600000; 1 is exact parity with stock patch #39
//   LogFolder=Logs\Plugins  ; relative to the client exe's folder, or absolute
//   DateTime=1       ; 1 = <stamp>_mail_fix_64.log under LogFolder, 0 = plain
//
// Missing file, missing key, or malformed/out-of-range value falls back to the
// compiled-in default and says so in mail_fix_64.log.
//
// There is deliberately no DllMain work.  The x64 loader in `loaders/x64`
// calls the exported `ModuleInitialize` from its own plugin-loader thread,
// which is outside the loader lock.
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include <string>

#include "common/log.h"
#include "common/log_paths.h"
#include "common/pattern.h"
#include "common/plugin_names.h"
#include "mail_fix_core.h"
#include "mail_fix_version.h"

namespace {

// The config and the log are named after the DLL: mail_fix_64.dll reads
// mail_fix_64.ini and writes mail_fix_64.log, while the 32-bit mail_fix.dll
// keeps mail_fix.ini / mail_fix.log in the same folder.  The stem is only the
// fallback when the module path cannot be read.
constexpr char kFallbackStem[] = "mail_fix_64";

}  // namespace

extern "C" __declspec(dllexport) void ModuleInitialize(HMODULE self) {
    const std::string iniPath =
        wsplugin::SiblingOfSelf(self, ".ini", kFallbackStem);
    // Log under <exe>\Logs\Plugins\ by default, named
    // <stamp>_mail_fix_64.log with the shared session stamp; [mail_fix]
    // LogFolder / DateTime in mail_fix_64.ini move it and turn the prefix off.
    const wslogpath::Location logLocation =
        wslogpath::ReadIniLocation(iniPath.c_str(), "mail_fix");
    const std::string logName =
        wsplugin::SelfStem(self, kFallbackStem) + ".log";
    const std::string logPath = wslogpath::FilePath(logLocation, logName);
    wslogpath::EnsureParentDirectory(logPath);
    const std::string directory = wsplugin::DirectoryOf(wsplugin::SelfPath(self));
    wslog::Init(logPath);

    wslog::Info("---- mail fix (mail_fix_64.dll) v" MAIL_FIX_VERSION_STRING
                " ----");
    wslog::Info("log file: %s", logPath.c_str());
    if (directory.empty()) {
        wslog::Warn("could not resolve the plugin directory; mail_fix_64.ini and "
                    "mail_fix_64.log are relative to the working directory");
    }

    mailfix::Config config;
    mailfix::LoadConfig(iniPath, config);
    if (!config.enabled) {
        // Apply logs this too, but saying it here makes the early return
        // explicit: the client is not even scanned.
        wslog::Info("Enabled=0; nothing scanned or patched");
        return;
    }

    uint8_t* text = nullptr;
    size_t textSize = 0;
    if (!pattern::CodeSection(text, textSize)) {
        wslog::Error("could not locate the host .text section; nothing patched");
        return;
    }

    // CodeSection returns moduleBase + section RVA, so this difference is the
    // section's RVA and lets the log name the patched site the same way the
    // research record does.  It is cosmetic: the decision never uses it.
    const auto* module = reinterpret_cast<const uint8_t*>(GetModuleHandleA(nullptr));
    const size_t textRva =
        module ? static_cast<size_t>(text - module) : static_cast<size_t>(0);

    wslog::Info("host .text at %p (%zu bytes, RVA 0x%zX)",
                static_cast<void*>(text), textSize, textRva);

    const mailfix::Result result =
        mailfix::Apply({text, textSize, textRva}, config);
    wslog::Info("mail_fix finished: %s", mailfix::ToString(result.outcome));
}
