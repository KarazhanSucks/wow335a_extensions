// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// loader_version.h - version of the x64 loader implementation.
//
// Semantic versioning (MAJOR.MINOR.PATCH):
//   MAJOR - incompatible changes to the loader contract (manifest format,
//           initializer discovery semantics, proxy export set, or anything
//           downstream tooling parses from the log).
//   MINOR - backwards-compatible additions (new auto-detected initializer
//           names, new manifest syntax, additional diagnostics).
//   PATCH - fixes with no contract change.
//
// Bump the version here and add a CHANGELOG.md entry in the same change.

#ifndef LOADER_VERSION_H
#define LOADER_VERSION_H

#define LOADER_VERSION_MAJOR 0
#define LOADER_VERSION_MINOR 2
#define LOADER_VERSION_PATCH 0
#define LOADER_VERSION_STRING "0.2.0"

// Version of the plugins_64.ini contract: the [plugins] and [log] sections,
// label = path entries, content-sniffed txt fallback and the path:EntryPoint
// suffix.  Increment on breaking changes.
#define LOADER_MANIFEST_VERSION 1

#endif // LOADER_VERSION_H
