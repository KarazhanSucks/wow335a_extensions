// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// awesome_wotlk_version.h - version of the awesome_wotlk plugin (64-bit only).
//
// awesome_wotlk is the 64-bit port of AwesomeWotLK, the Lua API, nameplate,
// camera, input and rendering extension pack for 3.3.5a.  The upstream
// 32-bit project is github.com/noname08662/awesome_wotlk; the upstream mod
// version this port was made from is 38 (tag v38).  The Lua handshake global
// AwesomeWotlk (added in bridge.cpp) and the upstream addons'
// AwesomeCVar/Constants.lua both carry 38, so the addon side matches.
//
// This 64-bit port is STILL UNDER DEVELOPMENT.  It is a pre-release: features
// are being translated and verified a group at a time, and some parts of the
// upstream surface are not wired to the client yet.  The -dev suffix marks
// that state; drop it only when the port is considered complete.
//
// Versioning: the minor number tracks the upstream mod version the port is
// based on (38 -> 0.38.x), and the major/minor/patch follow semantic
// versioning for the plugin contract:
//   MAJOR - incompatible changes to the plugin contract (initializer export
//           name, the AwesomeWotlk Lua version handshake, config/site format).
//   MINOR - port based on a newer upstream mod version, or backwards-
//           compatible additions to the plugin surface.
//   PATCH - fixes with no contract change.
//
// Bump the version here and add a CHANGELOG.md entry in the same change.

#ifndef AWESOME_WOTLK_VERSION_H
#define AWESOME_WOTLK_VERSION_H

// Under development: pre-release version carrying upstream mod version 38.
#define AWESOME_WOTLK_VERSION_MAJOR 0
#define AWESOME_WOTLK_VERSION_MINOR 38
#define AWESOME_WOTLK_VERSION_PATCH 2
#define AWESOME_WOTLK_VERSION_STRING "0.38.2-dev"

// The upstream AwesomeWotLK mod version this port is based on (v38).  This is
// also the value written to the client's `AwesomeWotlk` Lua global, which
// AwesomeCVar's Constants.lua compares against its ACVar.MOD_VERSION (38).
#define AWESOME_WOTLK_UPSTREAM_MOD_VERSION 38

// Version of the config/site contract this plugin understands: the Lua C API
// and client-site signature sets and their structural checks in src/client.
// Increment on breaking changes.
#define AWESOME_WOTLK_SITE_FORMAT_VERSION 1

#endif // AWESOME_WOTLK_VERSION_H
