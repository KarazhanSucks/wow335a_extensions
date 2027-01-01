// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// crash_log_version.h - version of the crash_log plugin (both builds).
//
// The 32-bit (crash_log.dll) and 64-bit (crash_log_64.dll) builds share one
// plugin version and one feature set: the same seven [crash_log] keys, the same
// session/crash/dump output files and the same crash-capture pipeline.  They
// are versioned together so a parity check between the two is a comparison of
// one number, not two.
//
// Semantic versioning (MAJOR.MINOR.PATCH):
//   MAJOR - incompatible changes to the plugin contract (initializer export
//           name, the session log line format downstream tooling parses, the
//           crash report/dump file names, or the config keys changing
//           incompatibly).
//   MINOR - backwards-compatible additions (new report sections, new traced
//           events, new optional config keys or behaviour).
//   PATCH - fixes with no contract change.
//
// Bump the version here and add a CHANGELOG.md entry in the same change.

#ifndef CRASH_LOG_VERSION_H
#define CRASH_LOG_VERSION_H

#define CRASH_LOG_VERSION_MAJOR 0
#define CRASH_LOG_VERSION_MINOR 4
#define CRASH_LOG_VERSION_PATCH 0
#define CRASH_LOG_VERSION_STRING "0.4.0"

// Version of the config/site contract this plugin understands: the seven
// [crash_log] keys and their defaults, the session/crash/dump file naming,
// and (x64) the signature set and structural checks in sites.cpp.
// Increment on breaking changes.
#define CRASH_LOG_SITE_FORMAT_VERSION 1

#endif // CRASH_LOG_VERSION_H
