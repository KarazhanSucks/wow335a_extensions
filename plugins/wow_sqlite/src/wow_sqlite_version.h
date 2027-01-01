// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// wow_sqlite_version.h - version of the wow_sqlite plugin (both builds).
//
// The 32-bit (wow_sqlite.dll) and 64-bit (wow_sqlite_64.dll) builds share one
// plugin version and one ABI: the same 31-opcode WOWSQLITE_NATIVE bridge
// (ABI 1), the same Lua library contract and the same eight [wow_sqlite]
// configuration keys.  They are versioned together so a parity check between
// the two is a comparison of one number, not two.
//
// Semantic versioning (MAJOR.MINOR.PATCH):
//   MAJOR - incompatible changes to the plugin contract (the opcode ABI, the
//           WOWSQLITE_NATIVE or initializer export name, or the config keys
//           changing incompatibly).
//   MINOR - backwards-compatible additions (new opcodes under the same ABI,
//           new optional config keys or behaviour).
//   PATCH - fixes with no contract change.
//
// Bump the version here and add a CHANGELOG.md entry in the same change.

#ifndef WOW_SQLITE_VERSION_H
#define WOW_SQLITE_VERSION_H

#define WOW_SQLITE_VERSION_MAJOR 0
#define WOW_SQLITE_VERSION_MINOR 4
#define WOW_SQLITE_VERSION_PATCH 0
#define WOW_SQLITE_VERSION_STRING "0.4.0"

// Version of the config/site contract this plugin understands: the eight
// [wow_sqlite] keys and their defaults, the WOWSQLITE_NATIVE global and opcode
// ABI, and (x64) the Lua C API/client-site signature set and structural
// checks in sites.cpp.  Increment on breaking changes.
#define WOW_SQLITE_SITE_FORMAT_VERSION 1

#endif // WOW_SQLITE_VERSION_H
