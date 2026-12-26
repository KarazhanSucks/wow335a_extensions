// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// manifest_parser.cpp - plugins.ini parser.
//
// INI format: entries are "key = value" lines inside the [plugins] section,
// read top-to-bottom (the key is a label, the value is the plugin spec).
// Other sections are ignored. Lines accept #, ; and // comments, inline
// comments, quoted values, a UTF-8 BOM, relative/absolute paths and a
// ":EntryPoint" suffix. The loader itself (version.dll) and plugins.ini are
// rejected to prevent self-loading.

#include "manifest_parser.h"
#include <fstream>
#include <algorithm>
#include <cctype>

namespace ManifestParser {

std::string GetExecutableDirectory() {
    char buffer[MAX_PATH];
    DWORD length = GetModuleFileNameA(NULL, buffer, MAX_PATH);
    if (length == 0 || length >= MAX_PATH) {
        return "";
    }
    std::string fullPath(buffer);
    size_t lastSlash = fullPath.find_last_of("\\/");
    if (lastSlash != std::string::npos) {
        return fullPath.substr(0, lastSlash);
    }
    return fullPath;
}

std::string Trim(const std::string& str) {
    // Skip a UTF-8 BOM (Notepad saves .ini/.txt files with one by default)
    size_t bom = 0;
    if (str.size() >= 3 && static_cast<unsigned char>(str[0]) == 0xEF &&
        static_cast<unsigned char>(str[1]) == 0xBB && static_cast<unsigned char>(str[2]) == 0xBF) {
        bom = 3;
    }
    size_t start = bom;
    while (start < str.size() && (std::isspace(static_cast<unsigned char>(str[start])) || str[start] == '\"' || str[start] == '\'')) {
        start++;
    }
    if (start >= str.size()) return "";
    size_t end = str.size() - 1;
    while (end > start && (std::isspace(static_cast<unsigned char>(str[end])) || str[end] == '\"' || str[end] == '\'')) {
        end--;
    }
    return str.substr(start, end - start + 1);
}

bool IsCommentOrEmpty(const std::string& line) {
    std::string trimmed = Trim(line);
    if (trimmed.empty()) return true;
    if (trimmed[0] == '#' || trimmed[0] == ';') return true;
    if (trimmed.size() >= 2 && trimmed[0] == '/' && trimmed[1] == '/') return true;
    return false;
}

std::string StripInlineComment(const std::string& line) {
    bool inQuote = false;
    for (size_t i = 0; i < line.size(); ++i) {
        if (line[i] == '\"' || line[i] == '\'') {
            inQuote = !inQuote;
        } else if (!inQuote) {
            if (line[i] == '#' || line[i] == ';') {
                return line.substr(0, i);
            }
            if (i + 1 < line.size() && line[i] == '/' && line[i + 1] == '/') {
                return line.substr(0, i);
            }
        }
    }
    return line;
}

static std::string Lowercase(const std::string& s) {
    std::string out = s;
    for (char& c : out) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return out;
}

static bool IsSectionHeader(const std::string& line, std::string& section) {
    std::string t = Trim(line);
    if (t.size() < 3 || t.front() != '[' || t.back() != ']') {
        return false;
    }
    section = Lowercase(Trim(t.substr(1, t.size() - 2)));
    return !section.empty();
}

static bool EqualsIgnoreCase(const std::string& a, const std::string& b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) {
        if (std::tolower(static_cast<unsigned char>(a[i])) != std::tolower(static_cast<unsigned char>(b[i]))) {
            return false;
        }
    }
    return true;
}

std::string NormalizePath(const std::string& rawPath, const std::string& baseDir) {
    std::string path = Trim(rawPath);
    if (path.empty()) return "";

    // Convert forward slashes to backslashes
    for (char& c : path) {
        if (c == '/') c = '\\';
    }

    // Check if absolute path: e.g. "C:\..." or "\\..."
    bool isAbsolute = false;
    if (path.size() >= 3 && std::isalpha(static_cast<unsigned char>(path[0])) && path[1] == ':' && path[2] == '\\') {
        isAbsolute = true;
    } else if (path.size() >= 2 && path[0] == '\\' && path[1] == '\\') {
        isAbsolute = true;
    }

    if (isAbsolute) {
        return path;
    }

    if (baseDir.empty()) {
        return path;
    }

    std::string result = baseDir;
    if (result.back() != '\\') {
        result += '\\';
    }
    // Remove leading .\ if present
    if (path.rfind(".\\", 0) == 0) {
        result += path.substr(2);
    } else {
        result += path;
    }
    return result;
}

PluginEntry ParsePluginLine(const std::string& line, const std::string& baseDir) {
    PluginEntry entry;
    std::string cleaned = Trim(StripInlineComment(line));
    if (cleaned.empty()) {
        return entry;
    }

    // Check for explicit entry point delimiter ':' after last directory separator
    size_t lastSlash = cleaned.find_last_of("\\/");
    size_t searchStart = (lastSlash != std::string::npos) ? lastSlash : 0;
    size_t colonPos = cleaned.find(':', searchStart);

    // If no slash, avoid treating drive letter (e.g. C:) as entry point
    if (lastSlash == std::string::npos && colonPos == 1) {
        colonPos = std::string::npos;
    }

    std::string rawPath;
    if (colonPos != std::string::npos) {
        rawPath = cleaned.substr(0, colonPos);
        entry.entryPoint = Trim(cleaned.substr(colonPos + 1));
    } else {
        rawPath = cleaned;
        entry.entryPoint = "";
    }

    rawPath = Trim(rawPath);
    if (rawPath.empty()) {
        return entry;
    }

    // Avoid self-loading proxy dll and the manifest files themselves
    size_t filenamePos = rawPath.find_last_of("\\/");
    std::string fileName = (filenamePos != std::string::npos) ? rawPath.substr(filenamePos + 1) : rawPath;
    if (EqualsIgnoreCase(fileName, "version.dll") ||
        EqualsIgnoreCase(fileName, "plugins.ini")) {
        return entry;
    }

    entry.fullPath = NormalizePath(rawPath, baseDir);
    return entry;
}

std::vector<PluginEntry> LoadManifest(const std::string& manifestPath, const std::string& baseDir) {
    std::vector<PluginEntry> plugins;
    std::ifstream file(manifestPath);
    if (!file.is_open()) {
        return plugins;
    }

    // INI only: entries are "key = value" lines inside the [plugins] section,
    // read top-to-bottom. The key is just a label; the value is the plugin spec.
    std::string currentSection;
    std::string line;
    while (std::getline(file, line)) {
        std::string section;
        if (IsSectionHeader(line, section)) {
            currentSection = section;
            continue;
        }
        if (currentSection != "plugins") {
            continue;
        }

        std::string cleaned = Trim(StripInlineComment(line));
        if (cleaned.empty()) {
            continue;
        }

        size_t eq = cleaned.find('=');
        if (eq == std::string::npos) {
            continue; // INI entries require key = value
        }
        std::string spec = Trim(cleaned.substr(eq + 1));
        if (spec.empty()) {
            continue;
        }

        PluginEntry entry = ParsePluginLine(spec, baseDir);
        if (!entry.fullPath.empty()) {
            plugins.push_back(entry);
        }
    }
    return plugins;
}

} // namespace ManifestParser
