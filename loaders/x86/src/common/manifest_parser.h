// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// manifest_parser.h - interface of the plugins.ini parser.
//
// LoadManifest() returns plugin entries in load order. Each entry holds the
// resolved DLL path and an optional initializer name (empty = auto-detect,
// "none"/"-"/"no_init" = skip initialization). See docs/loaders/x86.md for
// the accepted syntax.

#ifndef MANIFEST_PARSER_H
#define MANIFEST_PARSER_H

#include <windows.h>
#include <string>
#include <vector>

namespace ManifestParser {

struct PluginEntry {
    std::string fullPath;
    std::string entryPoint; // empty = auto-detect common initializers
};

std::string GetExecutableDirectory();
std::string Trim(const std::string& str);
bool IsCommentOrEmpty(const std::string& line);
std::string StripInlineComment(const std::string& line);
std::string NormalizePath(const std::string& rawPath, const std::string& baseDir);
PluginEntry ParsePluginLine(const std::string& line, const std::string& baseDir);
std::vector<PluginEntry> LoadManifest(const std::string& manifestPath, const std::string& baseDir);

} // namespace ManifestParser

#endif // MANIFEST_PARSER_H
