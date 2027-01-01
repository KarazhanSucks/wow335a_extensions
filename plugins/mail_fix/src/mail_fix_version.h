// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// mail_fix_version.h - version of the mail_fix plugin.
//
// Semantic versioning (MAJOR.MINOR.PATCH):
//   MAJOR - incompatible changes to the plugin contract (initializer export
//           name, the log line downstream tooling parses, or the config keys
//           and their accepted values changing incompatibly).
//   MINOR - backwards-compatible additions (new diagnostics, additional site
//           spellings, new optional config keys or behaviour).
//   PATCH - fixes with no contract change.
//
// Bump the version here and add a CHANGELOG.md entry in the same change.

#ifndef MAIL_FIX_VERSION_H
#define MAIL_FIX_VERSION_H

#define MAIL_FIX_VERSION_MAJOR 0
#define MAIL_FIX_VERSION_MINOR 2
#define MAIL_FIX_VERSION_PATCH 0
#define MAIL_FIX_VERSION_STRING "0.2.0"

// Version of the site/model contract this plugin understands: the 23-byte
// throttle signature, the two adjacent-field stores, the in-flight guard
// shape, the 0xEA60 stock immediate and the 1..600000 CooldownMs range.
// Increment on breaking changes.
#define MAIL_FIX_SITE_FORMAT_VERSION 1

#endif // MAIL_FIX_VERSION_H
