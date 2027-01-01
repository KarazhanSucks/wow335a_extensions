// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// global_wtf_version.h - version of the global_wtf plugin.
//
// Semantic versioning (MAJOR.MINOR.PATCH):
//   MAJOR - incompatible changes to the plugin contract (initializer export
//           name, the log line downstream tooling parses, or the client
//           patch/detour mechanism changing so saved data compatibility
//           breaks).
//   MINOR - backwards-compatible additions (new diagnostics, additional
//           site spellings, new optional behaviour).
//   PATCH - fixes with no contract change.
//
// Bump the version here and add a CHANGELOG.md entry in the same change.

#ifndef GLOBAL_WTF_VERSION_H
#define GLOBAL_WTF_VERSION_H

#define GLOBAL_WTF_VERSION_MAJOR 0
#define GLOBAL_WTF_VERSION_MINOR 2
#define GLOBAL_WTF_VERSION_PATCH 0
#define GLOBAL_WTF_VERSION_STRING "0.2.0"

// Version of the site/model contract this plugin understands: the Waystone and
// WowClient64 account-name copy shapes, the 0x500 limit and the zero-init
// destination check. Increment on breaking changes.
#define GLOBAL_WTF_SITE_FORMAT_VERSION 1

#endif // GLOBAL_WTF_VERSION_H
