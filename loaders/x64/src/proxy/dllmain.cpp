// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// VCRUNTIME140_1.dll -- the x86-64 sideload point, and the plugin loader
// behind it.
//
// Waystone.exe and WowClient64.exe import __CxxFrameHandler4 from
// VCRUNTIME140_1.dll, and the stock 32-bit Wow.exe does not import the module
// at all.  Windows resolves the import from the application directory before
// System32, so this file, dropped next to the 64-bit executable, is what the
// client actually loads.  Its three exports are forwarded to the real system
// DLL (vcruntime_proxy.cpp); what makes the file useful is the second job it
// does on the way in: it loads every plugin named in plugins_64.ini.
//
// Why VCRUNTIME140_1.dll and not version.dll: the 32-bit loader proxy is
// version.dll, and both proxies need to share one client folder.  A
// PE file has one machine type and Windows skips a wrong-architecture DLL in
// the application directory (falling back to the system copy), so this x64
// proxy can sit beside the x86 version.dll: the 64-bit client loads this one,
// the 32-bit client loads version.dll and never imports VCRUNTIME140_1.dll.
//
// The `_64` names are the rest of the folder-sharing convention.  The 32-bit
// side keeps plugins.ini, dll_loader.log and unsuffixed plugin/config names;
// this loader reads its own manifest (plugins_64.ini / plugins_64.txt), writes
// dll_loader_64.log, and refuses any plugin whose PE machine is not x86-64 --
// so a 32-bit plugin listed in either manifest is never loaded here.  A
// pre-_64 install keeps working: when no plugins_64 manifest yields an entry,
// plugins.ini and plugins.txt are still read as a legacy fallback.
//
// That ordering is the whole point of a proxy DLL.  The client is still in
// its import-resolution phase when this code runs, which is earlier than any
// patch applied after launch can be -- early enough that a plugin's hooks and
// patches are in place before the client has executed a single line of its
// own.  No injection, no launcher, no debugger: copy two files, done.
//
// The loading itself cannot happen inside DllMain.  DllMain runs while the
// process holds the loader lock, and calling LoadLibrary from there deadlocks
// the moment the plugin does anything non-trivial.  The standard escape is a
// thread created in DllMain that does the real work; the new thread blocks on
// the loader lock until DllMain returns, then proceeds safely.
#include <windows.h>

#include "../common/loader_version.h"
#include "../common/log.h"
#include "../common/log_paths.h"
#include "vcruntime_proxy.h"

#include <algorithm>
#include <cctype>
#include <string>
#include <vector>

namespace {

constexpr char kManifestIni[] = "plugins_64.ini";
constexpr char kManifestTxt[] = "plugins_64.txt";
// Pre-_64 installs (and the 32-bit loader's manifest, if the two share a
// folder) use these.  Read only when neither _64 manifest yields an entry.
constexpr char kLegacyManifestIni[] = "plugins.ini";
constexpr char kLegacyManifestTxt[] = "plugins.txt";
constexpr char kLogFile[] = "dll_loader_64.log";

struct PluginEntry {
    std::string fullPath;
    std::string entryPoint;  // empty = auto-detect
};

// ---------------------------------------------------------------------------
// Path helpers
// ---------------------------------------------------------------------------

std::string ExeDirectory() {
    char buffer[MAX_PATH];
    const DWORD n = GetModuleFileNameA(nullptr, buffer, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) {
        return {};
    }
    std::string path(buffer, n);
    const size_t slash = path.find_last_of("\\/");
    return slash == std::string::npos ? std::string{} : path.substr(0, slash);
}

std::string JoinPath(const std::string& dir, const std::string& name) {
    if (dir.empty()) return name;
    std::string out = dir;
    if (out.back() != '\\') out += '\\';
    out += name;
    return out;
}

// ---------------------------------------------------------------------------
// Manifest parsing
//
// Two formats are accepted, and which one is in use is decided by content
// rather than by filename: if any line is a [section] header the file is
// treated as ini, otherwise as the older one-plugin-per-line txt.  That means
// an existing plugins_64.txt keeps working unchanged while new installs get a
// file that can carry comments and a [plugins] section.
//
// A line is "path" or "path:EntryPoint", optionally "label = path".  Quotes,
// #/;// comments and a UTF-8 BOM (which Notepad adds by default) are all
// tolerated, because these files are hand-edited on Windows.
// ---------------------------------------------------------------------------

bool EqualsIgnoreCase(const std::string& a, const std::string& b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) {
        if (std::tolower(static_cast<unsigned char>(a[i])) !=
            std::tolower(static_cast<unsigned char>(b[i]))) {
            return false;
        }
    }
    return true;
}

std::string Trim(const std::string& s) {
    size_t b = 0;
    // Skip a UTF-8 BOM before anything else, or every line looks quoted.
    if (s.size() >= 3 && static_cast<unsigned char>(s[0]) == 0xEF &&
        static_cast<unsigned char>(s[1]) == 0xBB &&
        static_cast<unsigned char>(s[2]) == 0xBF) {
        b = 3;
    }
    while (b < s.size() && (std::isspace(static_cast<unsigned char>(s[b])) ||
                            s[b] == '"' || s[b] == '\'')) {
        ++b;
    }
    if (b >= s.size()) return {};
    size_t e = s.size() - 1;
    while (e > b && (std::isspace(static_cast<unsigned char>(s[e])) ||
                     s[e] == '"' || s[e] == '\'')) {
        --e;
    }
    return s.substr(b, e - b + 1);
}

std::string StripComment(const std::string& line) {
    bool quoted = false;
    for (size_t i = 0; i < line.size(); ++i) {
        if (line[i] == '"' || line[i] == '\'') {
            quoted = !quoted;
        } else if (!quoted) {
            if (line[i] == '#' || line[i] == ';') return line.substr(0, i);
            if (line[i] == '/' && i + 1 < line.size() && line[i + 1] == '/') {
                return line.substr(0, i);
            }
        }
    }
    return line;
}

bool IsSectionHeader(const std::string& line, std::string& section) {
    const std::string t = Trim(line);
    if (t.size() < 3 || t.front() != '[' || t.back() != ']') return false;
    section = t.substr(1, t.size() - 2);
    std::transform(section.begin(), section.end(), section.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    section = Trim(section);
    return !section.empty();
}

// A proxy must never try to load itself, and a manifest must never be
// mistaken for a plugin -- either would recurse.  version.dll stays reserved
// too: it is the 32-bit proxy that shares this folder.
bool IsReserved(const std::string& fileName) {
    return EqualsIgnoreCase(fileName, "version.dll") ||
           EqualsIgnoreCase(fileName, "VCRUNTIME140_1.dll") ||
           EqualsIgnoreCase(fileName, kManifestIni) ||
           EqualsIgnoreCase(fileName, kManifestTxt) ||
           EqualsIgnoreCase(fileName, kLegacyManifestIni) ||
           EqualsIgnoreCase(fileName, kLegacyManifestTxt);
}

PluginEntry ParseSpec(const std::string& spec, const std::string& baseDir) {
    PluginEntry entry;
    const std::string cleaned = Trim(spec);
    if (cleaned.empty()) return entry;

    // "path:EntryPoint", but a drive letter ("C:\...") is not an entry point.
    const size_t lastSlash = cleaned.find_last_of("\\/");
    size_t colon = cleaned.find(':', lastSlash == std::string::npos ? 0 : lastSlash);
    if (lastSlash == std::string::npos && colon == 1) {
        colon = std::string::npos;
    }

    std::string path = cleaned;
    if (colon != std::string::npos) {
        path = cleaned.substr(0, colon);
        entry.entryPoint = Trim(cleaned.substr(colon + 1));
    }
    path = Trim(path);
    if (path.empty()) return entry;

    const size_t slash = path.find_last_of("\\/");
    const std::string fileName = slash == std::string::npos ? path : path.substr(slash + 1);
    if (IsReserved(fileName)) {
        return entry;
    }

    // Relative names are relative to the executable, never to the CWD: the
    // client changes directory during startup and plugins_64.ini has to keep
    // meaning the same thing afterwards.
    if (path.size() >= 3 && std::isalpha(static_cast<unsigned char>(path[0])) &&
        path[1] == ':' && (path[2] == '\\' || path[2] == '/')) {
        entry.fullPath = path;
    } else {
        if (path.rfind(".\\", 0) == 0) path.erase(0, 2);
        entry.fullPath = JoinPath(baseDir, path);
    }
    return entry;
}

// Read a whole file through the Win32 API rather than <fstream>.
//
// This is not premature optimisation.  Pulling in <fstream> costs about 750 KB
// of .text -- libstdc++'s iostream and locale machinery -- and every byte of it
// is reachable from the stream constructors, so the linker cannot discard any
// of it.  It also runs locale initialisation inside the game process at load
// time.  A manifest is a few hundred bytes of text; reading it whole avoids
// all of that for a dozen lines of code.
bool ReadWholeFile(const std::string& path, std::string& out) {
    HANDLE file = CreateFileA(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                              OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        return false;
    }

    LARGE_INTEGER size{};
    if (!GetFileSizeEx(file, &size) || size.QuadPart < 0 ||
        size.QuadPart > (16 << 20)) {  // a manifest larger than this is not one
        CloseHandle(file);
        return false;
    }

    out.resize(static_cast<size_t>(size.QuadPart));
    DWORD read = 0;
    const BOOL ok = out.empty() ||
                    ReadFile(file, &out[0], static_cast<DWORD>(out.size()), &read, nullptr);
    CloseHandle(file);
    if (!ok) {
        return false;
    }
    out.resize(read);
    return true;
}

std::vector<std::string> SplitLines(const std::string& text) {
    std::vector<std::string> lines;
    size_t start = 0;
    for (;;) {
        size_t end = text.find('\n', start);
        const bool last = (end == std::string::npos);
        if (last) end = text.size();

        std::string line = text.substr(start, end - start);
        if (!line.empty() && line.back() == '\r') {  // CRLF
            line.pop_back();
        }
        lines.push_back(std::move(line));

        if (last) break;
        start = end + 1;
    }
    return lines;
}

std::vector<PluginEntry> LoadManifest(const std::string& manifestPath, const std::string& baseDir) {
    std::string text;
    if (!ReadWholeFile(manifestPath, text)) {
        return {};
    }
    const std::vector<std::string> lines = SplitLines(text);

    std::vector<PluginEntry> plugins;
    bool iniMode = false;
    for (const std::string& line : lines) {
        std::string section;
        if (IsSectionHeader(line, section)) { iniMode = true; break; }
    }

    std::string currentSection;
    for (const std::string& line : lines) {
        std::string section;
        if (IsSectionHeader(line, section)) {
            currentSection = section;
            continue;
        }
        if (iniMode && currentSection != "plugins") {
            continue;
        }

        std::string cleaned = Trim(StripComment(line));
        if (cleaned.empty()) continue;

        // "label = path": the label is decoration, the value is the plugin.
        const size_t eq = cleaned.find('=');
        if (eq != std::string::npos) {
            cleaned = Trim(cleaned.substr(eq + 1));
            if (cleaned.empty()) continue;
        }

        PluginEntry entry = ParseSpec(cleaned, baseDir);
        if (!entry.fullPath.empty()) {
            plugins.push_back(entry);
        }
    }
    return plugins;
}

// ---------------------------------------------------------------------------
// Loading
// ---------------------------------------------------------------------------

// Tried in order; the first one the plugin actually exports wins.  The list is
// the union of what the 3.3.5a DLL ecosystem uses, so an existing 32-bit
// plugin source needs no change to be picked up.
constexpr const char* kInitializers[] = {
    "ModuleInitialize", "InitMod",  "Initialize",     "Init",
    "InitPlugin",       "InitializePlugin", "InitModule", "OnModuleLoad",
    "Start",            "Entry",    "Main",
};

FARPROC FindInitializer(HMODULE module, const std::string& explicitName, std::string& usedName) {
    if (!explicitName.empty()) {
        FARPROC fn = GetProcAddress(module, explicitName.c_str());
        if (fn) usedName = explicitName;
        return fn;
    }
    for (const char* name : kInitializers) {
        if (FARPROC fn = GetProcAddress(module, name)) {
            usedName = name;
            return fn;
        }
    }
    return nullptr;
}

// Read the COFF machine field from a PE file's header.  Returns false when the
// file cannot be opened or has no PE header; the caller then leaves the report
// to LoadLibraryA, which names the file and the real error.
bool PeMachine(const std::string& path, WORD& machine) {
    HANDLE file = CreateFileA(path.c_str(), GENERIC_READ,
                              FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                              OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        return false;
    }

    IMAGE_DOS_HEADER dos{};
    DWORD read = 0;
    bool ok = ReadFile(file, &dos, sizeof dos, &read, nullptr) &&
              read == sizeof dos && dos.e_magic == IMAGE_DOS_SIGNATURE &&
              dos.e_lfanew > 0;
    if (ok) {
        ok = SetFilePointer(file, dos.e_lfanew, nullptr, FILE_BEGIN) !=
             INVALID_SET_FILE_POINTER;
    }
    DWORD sig = 0;
    IMAGE_FILE_HEADER header{};
    if (ok) {
        ok = ReadFile(file, &sig, sizeof sig, &read, nullptr) &&
             read == sizeof sig && sig == IMAGE_NT_SIGNATURE;
    }
    if (ok) {
        // IMAGE_FILE_HEADER.Machine is the first WORD after "PE\0\0".
        ok = ReadFile(file, &header, sizeof header, &read, nullptr) &&
             read == sizeof header;
    }
    CloseHandle(file);
    if (!ok) {
        return false;
    }
    machine = header.Machine;
    return true;
}

void LoadOne(const PluginEntry& entry) {
    std::string path = entry.fullPath;

    // A manifest entry written without an extension is the common case for
    // hand-edited files; assume .dll rather than reporting a missing file.
    const bool hasDll =
        path.size() >= 4 && EqualsIgnoreCase(path.substr(path.size() - 4), ".dll");
    if (!hasDll && GetFileAttributesA(path.c_str()) == INVALID_FILE_ATTRIBUTES) {
        const std::string withExt = path + ".dll";
        if (GetFileAttributesA(withExt.c_str()) != INVALID_FILE_ATTRIBUTES) {
            path = withExt;
        }
    }

    // Refuse the wrong architecture before the OS does.  LoadLibraryA would
    // fail anyway (ERROR_BAD_EXE_FORMAT), but a log line that names the plugin
    // and says what is wrong is the difference between a five-second fix and
    // an afternoon: a 32-bit plugin in a shared folder is the expected case.
    WORD machine = 0;
    if (PeMachine(path, machine) && machine != IMAGE_FILE_MACHINE_AMD64) {
        wslog::Error("refused %s: PE machine 0x%04X is not x86-64 -- a 32-bit "
                     "plugin cannot load into the 64-bit client; list the _64 "
                     "plugin instead", entry.fullPath.c_str(), machine);
        return;
    }

    HMODULE module = LoadLibraryA(path.c_str());
    if (!module) {
        wslog::Error("load failed (%lu): %s", GetLastError(), entry.fullPath.c_str());
        return;
    }

    std::string usedName;
    FARPROC init = FindInitializer(module, entry.entryPoint, usedName);
    if (!init) {
        // Not an error: some plugins act purely through hooks installed from
        // their own DllMain.  Loaded is a perfectly good outcome for those.
        wslog::Info("loaded (no initializer): %s", entry.fullPath.c_str());
        return;
    }

    // Called with the module handle.  A plugin that declares its initializer
    // with no parameters is still fine -- the extra argument is ignored by
    // both the Microsoft x64 convention and cdecl.
    using InitFn = void (*)(HMODULE);
    reinterpret_cast<InitFn>(init)(module);
    wslog::Info("loaded, called %s(): %s", usedName.c_str(), entry.fullPath.c_str());
}

// Runs on its own thread, created from DllMain.  See the file header.
DWORD WINAPI PluginLoaderThread(LPVOID) {
    const std::string exeDir = ExeDirectory();

    // Prefer the _64 manifests; a folder shared with the 32-bit loader has
    // plugins.ini for the other side, so the legacy pair is consulted only
    // when neither _64 file names anything.  Even then every entry is checked
    // for x86-64 above, so a legacy manifest's 32-bit plugins are refused
    // rather than loaded.
    struct ManifestCandidate {
        const char* name;
        bool legacy;
    };
    const ManifestCandidate candidates[] = {
        {kManifestIni, false},
        {kManifestTxt, false},
        {kLegacyManifestIni, true},
        {kLegacyManifestTxt, true},
    };

    std::string manifest;
    bool legacy = false;
    std::vector<PluginEntry> plugins;
    for (const ManifestCandidate& candidate : candidates) {
        const std::string path = JoinPath(exeDir, candidate.name);
        plugins = LoadManifest(path, exeDir);
        if (!plugins.empty()) {
            manifest = path;
            legacy = candidate.legacy;
            break;
        }
    }

    // The loader's log goes under <exe>\Logs\Plugins\ by default, named
    // <stamp>_dll_loader_64.log with the shared session stamp.  The manifest
    // it selected can move it with a [log] section (LogFolder / DateTime);
    // with no manifest the defaults stand.  The path is resolved before the
    // first log line so every line lands in the session's own file.
    const std::string log_manifest =
        manifest.empty() ? JoinPath(exeDir, kManifestIni) : manifest;
    const wslogpath::Location log_location =
        wslogpath::ReadIniLocation(log_manifest.c_str(), "log");
    const std::string log_path =
        wslogpath::FilePath(log_location, kLogFile);
    wslogpath::EnsureParentDirectory(log_path);
    wslog::Init(log_path);
    wslog::Info("--- VCRUNTIME140_1.dll proxy/loader (x64) v" LOADER_VERSION_STRING " ---");
    wslog::Info("log file: %s", log_path.c_str());
    wslog::Info("host directory: %s", exeDir.c_str());

    // Resolve the real System32\VCRUNTIME140_1.dll now, on this thread, after
    // DllMain has returned and outside the loader lock.  The forwarding stubs
    // call this lazily too; doing it here means the log records whether the
    // system half resolved before the client has a chance to raise an
    // exception through __CxxFrameHandler4.
    std::string proxy_detail;
    if (vcruntime_proxy::Init(&proxy_detail)) {
        wslog::Info("forwarding target: %s", proxy_detail.c_str());
    } else {
        wslog::Error("forwarding target: %s", proxy_detail.c_str());
    }

    // Pin the working directory and the dependent-DLL search path to the game
    // directory.  Without this a plugin that pulls in its own helpers resolves
    // them against whatever directory the client happens to be sitting in,
    // which on Waystone is not the one the executable lives in.
    if (!exeDir.empty()) {
        SetCurrentDirectoryA(exeDir.c_str());
        SetDllDirectoryA(exeDir.c_str());
    }

    if (plugins.empty()) {
        wslog::Info("no plugins listed (looked for %s, %s, %s and %s)",
                    kManifestIni, kManifestTxt, kLegacyManifestIni,
                    kLegacyManifestTxt);
        return 0;
    }

    if (legacy) {
        wslog::Info("no %s/%s manifest; using legacy %s (pre-_64 plugin names)",
                    kManifestIni, kManifestTxt, manifest.c_str());
    }
    wslog::Info("%zu plugin(s) listed in %s", plugins.size(), manifest.c_str());
    for (const PluginEntry& entry : plugins) {
        LoadOne(entry);
    }
    wslog::Info("--- loader finished ---");
    return 0;
}

}  // namespace

BOOL APIENTRY DllMain(HMODULE module, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(module);

        // Nothing here may load a DLL.  Hand the work to a thread that will
        // block on the loader lock until this function has returned.
        if (HANDLE thread = CreateThread(nullptr, 0, PluginLoaderThread, module, 0, nullptr)) {
            CloseHandle(thread);
        }
    }
    return TRUE;
}
