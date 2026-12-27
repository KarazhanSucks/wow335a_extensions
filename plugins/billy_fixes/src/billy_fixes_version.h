// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// billy_fixes_version.h - version of the billy_fixes plugin.
//
// Semantic versioning (MAJOR.MINOR.PATCH):
//   MAJOR - incompatible changes to the plugin contract (initializer export
//           name, the log line downstream tooling parses, or the config
//           sections/keys changing incompatibly).
//   MINOR - backwards-compatible additions (new fixes or optional writes,
//           new diagnostics, new optional config keys or behaviour).
//   PATCH - fixes with no contract change.
//
// Bump the version here and add a CHANGELOG.md entry in the same change.

#ifndef BILLY_FIXES_VERSION_H
#define BILLY_FIXES_VERSION_H

#define BILLY_FIXES_VERSION_MAJOR 0
#define BILLY_FIXES_VERSION_MINOR 2
#define BILLY_FIXES_VERSION_PATCH 0
#define BILLY_FIXES_VERSION_STRING "0.2.0"

// Version of the site/model contract this plugin understands: the fix and
// write table (fixes.def / writes.def / anchors.def), the write kinds and
// structural checks, and the ini sections/keys. Increment on breaking changes.
#define BILLY_FIXES_SITE_FORMAT_VERSION 1

#endif // BILLY_FIXES_VERSION_H
