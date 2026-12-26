// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// deep_trace_version.h - version of the deep_trace plugin (both builds).
//
// The 32-bit (deep_trace.dll) and 64-bit (deep_trace_64.dll) builds share one
// plugin version and one feature set: the same 20 configuration keys, the same
// log line formats (adapted per architecture) and the same hook list.  They
// are versioned together so a parity check between the two is a comparison of
// one number, not two.
//
// Semantic versioning (MAJOR.MINOR.PATCH):
//   MAJOR - incompatible changes to the plugin contract (initializer export
//           name, the log line downstream tooling parses, or the config keys
//           and their accepted values changing incompatibly).
//   MINOR - backwards-compatible additions (new diagnostics, new traced
//           events, new optional config keys or behaviour).
//   PATCH - fixes with no contract change.
//
// Bump the version here and add a CHANGELOG.md entry in the same change.

#ifndef DEEP_TRACE_VERSION_H
#define DEEP_TRACE_VERSION_H

#define DEEP_TRACE_VERSION_MAJOR 0
#define DEEP_TRACE_VERSION_MINOR 1
#define DEEP_TRACE_VERSION_PATCH 0
#define DEEP_TRACE_VERSION_STRING "0.1.0"

// Version of the config/site contract this plugin understands: the 20
// [deep_trace] keys and their defaults/clamps, the handler-table and Warden
// sampling layout, the freeze and async-read keys, and (x64) the site
// signatures.  Increment on breaking changes.
#define DEEP_TRACE_SITE_FORMAT_VERSION 1

#endif // DEEP_TRACE_VERSION_H
