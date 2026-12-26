// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// Lua C API and client-site byte signatures, x86-64 Waystone (Lua 5.1) and
// WowClient64 (LuaJIT 2.1 GC64).  Single source of truth: the DLL scans these
// at load and sites.cpp checks the structural invariants of whatever it finds.
// Two spellings of the LuaJIT bodies are listed because two WowClient64
// images differ in instruction selection while keeping the same layout.
#pragma once

#include <cstddef>

namespace wow_sqlite {
namespace sig {

inline constexpr char kJitGetField[] =
    "48 89 5C 24 10 48 89 74 24 18 57 48 83 EC 20 49 8B D8 48 8B F1 E8 ?? ?? ?? ?? 48 8B CB 48 8B"
    " F8 E8 ?? ?? ?? ?? 4C 8B C0 48 8B D3 48 8B CE E8 ?? ?? ?? ?? 48 B9 00 00 00 00 00 80 FD FF 4C"
    " 8D 44 24 30 48 0B C1 48 8B D7 48 8B CE 48 89 44 24 30 E8 ?? ?? ?? ?? 48 85 C0 75 2A 48 8B 56"
    " 28 41 B8 02 00 00 00 48 8B CE 48 8D 42 10 48 89 46 28 E8 ?? ?? ?? ?? 48 8B 4E 28 48 8D 41 E8"
    " 48 89 46 28 48 8D 41 F8 48 8B 00 48 8B 4E 28 48 89 01 48 83 46 28 08 48 8B 46 28 48 3B 46 30"
    " 72 08 48 8B CE E8 ?? ?? ?? ?? 48 8B 5C 24 38 48 8B 74 24 40 48 83 C4 20 5F C3";

inline constexpr char kJitGetTop[] =
    "48 8B 41 28 48 2B 41 20 48 C1 F8 03 C3";

inline constexpr char kJitPushBoolean[] =
    "85 D2 48 B8 FF FF FF FF FF FF FE FF 49 B8 FF FF FF FF FF 7F FF FF 4C 0F 45 C0 48 8B 41 28 4C"
    " 89 00 48 83 41 28 08 48 8B 41 28 48 3B 41 30 0F 83 ?? ?? ?? ?? C3";

inline constexpr char kJitPushCClosure[] =
    "48 89 5C 24 08 48 89 74 24 10 57 48 83 EC 20 48 8B D9 49 63 F8 48 8B 49 10 48 8B F2 48 8B 41"
    " 18 48 39 41 10 72 08 48 8B CB E8 ?? ?? ?? ?? 48 8B 43 20 48 BA FF FF FF FF FF 7F 00 00 48 8B"
    " 48 F0 48 23 CA 80 79 09 08 75 06 4C 8B 41 10 EB 04 4C 8B 43 48 8B D7 48 8B CB E8 ?? ?? ?? ??"
    " 48 8B CF 4C 8B C0 48 C1 E1 03 48 89 70 28 48 29 4B 28 85 FF 74 22 0F 1F 40 00 66 0F 1F 84 00"
    " 00 00 00 00 48 8B 43 28 83 EF 01 48 63 D7 48 8B 0C D0 49 89 4C D0 30 75 EB 48 B8 00 00 00 00"
    " 00 80 FB FF 4C 0B C0 48 8B 43 28 4C 89 00 48 83 43 28 08 48 8B 43 28 48 3B 43 30 72 08 48 8B"
    " CB E8 ?? ?? ?? ?? 48 8B 5C 24 30 48 8B 74 24 38 48 83 C4 20 5F C3";

inline constexpr char kJitPushLString[] =
    "48 89 5C 24 08 48 89 74 24 10 57 48 83 EC 20 4C 8B 49 10 49 8B F8 48 8B F2 48 8B D9 49 8B 41"
    " 18 49 39 41 10 72 05 E8 ?? ?? ?? ?? 4C 8B C7 48 8B D6 48 8B CB E8 ?? ?? ?? ?? 48 B9 00 00 00"
    " 00 00 80 FD FF 48 0B C1 48 8B 4B 28 48 89 01 48 83 43 28 08 48 8B 43 28 48 3B 43 30 72 08 48"
    " 8B CB E8 ?? ?? ?? ?? 48 8B 5C 24 30 48 8B 74 24 38 48 83 C4 20 5F C3";

inline constexpr char kJitPushNil[] =
    "48 8B 41 28 48 C7 00 FF FF FF FF 48 83 41 28 08 48 8B 41 28 48 3B 41 30 0F 83 ?? ?? ?? ?? C3";

inline constexpr char kJitPushNumber[] =
    "48 8B 41 28 F2 0F 11 08 48 8B 41 28 F2 0F 10 00 66 0F 2E C0 7B 0D 48 BA 00 00 00 00 00 00 F8"
    " FF 48 89 10 48 83 41 28 08 48 8B 41 28 48 3B 41 30 0F 83 ?? ?? ?? ?? C3";

inline constexpr char kJitPushString[] =
    "48 89 5C 24 08 57 48 83 EC 20 48 8B FA 48 8B D9 48 85 D2 75 0D 48 8B 41 28 48 C7 00 FF FF FF"
    " FF EB 40 48 8B 49 10 48 8B 41 18 48 39 41 10 72 08 48 8B CB E8 ?? ?? ?? ?? 48 8B CF E8 ?? ??"
    " ?? ?? 4C 8B C0 48 8B D7 48 8B CB E8 ?? ?? ?? ?? 48 B9 00 00 00 00 00 80 FD FF 48 0B C1 48 8B"
    " 4B 28 48 89 01 48 83 43 28 08 48 8B 43 28 48 3B 43 30 72 08 48 8B CB E8 ?? ?? ?? ?? 48 8B 5C"
    " 24 30 48 83 C4 20 5F C3";

inline constexpr char kJitRegisterFunction[] =
    "48 89 5C 24 08 57 48 83 EC 20 48 8B 3D ?? ?? ?? ?? 48 8B D9 48 8B CF 45 33 C0 E8 ?? ?? ?? ??"
    " 4C 8B C3 BA EE D8 FF FF 48 8B CF 48 8B 5C 24 30 48 83 C4 20 5F E9 ?? ?? ?? ??";

inline constexpr char kJitRegisterFunctionDetoured[] =
    "E9 ?? ?? ?? ?? 57 48 83 EC 20 48 8B 3D ?? ?? ?? ?? 48 8B D9 48 8B CF 45 33 C0 E8 ?? ?? ?? ??"
    " 4C 8B C3 BA EE D8 FF FF 48 8B CF 48 8B 5C 24 30 48 83 C4 20 5F E9 ?? ?? ?? ??";

inline constexpr char kJitSetField[] =
    "48 89 5C 24 08 48 89 74 24 10 57 48 83 EC 20 49 8B D8 48 8B F1 E8 ?? ?? ?? ?? 48 8B CB 48 8B"
    " F8 E8 ?? ?? ?? ?? 4C 8B C0 48 8B D3 48 8B CE E8 ?? ?? ?? ?? 48 B9 00 00 00 00 00 80 FD FF 4C"
    " 8D 44 24 48 48 0B C1 48 8B D7 48 8B CE 48 89 44 24 48 E8 ?? ?? ?? ?? 48 8B 56 28 48 85 C0 74"
    " 1E 48 8D 4A F8 48 89 4E 28 48 8B 09 48 89 08 48 8B 5C 24 30 48 8B 74 24 38 48 83 C4 20 5F C3"
    " 48 8B 42 D8 41 B8 01 00 00 00 48 89 42 10 48 8B CE 48 8D 42 18 48 89 46 28 E8 ?? ?? ?? ?? 48"
    " 83 46 28 E8 48 8B 74 24 38 48 8B 5C 24 30 48 83 C4 20 5F C3";

inline constexpr char kJitSetTop[] =
    "48 89 5C 24 08 57 48 83 EC 20 48 63 FA 48 8B D9 85 D2 78 6A 4C 8B 43 20 48 8B 49 28 49 8D 04"
    " F8 48 3B C1 76 4A 48 3B 43 30 72 15 49 2B C8 48 C1 F9 03 2B D1 48 8B CB E8 ?? ?? ?? ?? 0F 1F"
    " 40 00 48 8B 43 28 48 C7 00 FF FF FF FF 48 8B 53 28 48 8B 43 20 48 83 C2 08 48 89 53 28 48 8D"
    " 0C F8 48 3B D1 72 DC 48 8B 5C 24 30 48 83 C4 20 5F C3 48 89 43 28 48 8B 5C 24 30 48 83 C4 20"
    " 5F C3 48 8B 41 28 48 8D 4F 01 48 8D 0C C8 48 89 4B 28 48 8B 5C 24 30 48 83 C4 20 5F C3";

inline constexpr char kJitToLString[] =
    "48 89 5C 24 08 48 89 74 24 10 57 48 83 EC 20 49 8B F8 8B DA 48 8B F1 E8 ?? ?? ?? ?? 48 8B 00"
    " 48 8B C8 48 C1 F9 2F 83 F9 FB 75 0F 48 B9 FF FF FF FF FF 7F 00 00 48 23 C1 EB 46 83 F9 F2 77"
    " 60 48 8B 4E 10 48 8B 41 18 48 39 41 10 72 08 48 8B CE E8 ?? ?? ?? ?? 8B D3 48 8B CE E8 ?? ??"
    " ?? ?? 48 8B D0 48 8B CE 48 8B D8 E8 ?? ?? ?? ?? 48 BA 00 00 00 00 00 80 FD FF 48 8B C8 48 0B"
    " CA 48 89 0B 48 85 FF 74 06 8B 48 14 48 89 0F 48 83 C0 18 48 8B 5C 24 30 48 8B 74 24 38 48 83"
    " C4 20 5F C3 48 85 FF 74 07 48 C7 07 00 00 00 00 48 8B 5C 24 30 33 C0 48 8B 74 24 38 48 83 C4"
    " 20 5F C3";

inline constexpr char kJitToNumber[] =
    "48 83 EC 28 E8 ?? ?? ?? ?? 48 8B 08 48 8B D1 48 C1 FA 2F 83 FA F2 77 09 F2 0F 10 00 48 83 C4"
    " 28 C3 83 FA FB 75 26 48 B8 FF FF FF FF FF 7F 00 00 48 8D 54 24 40 48 23 C8 E8 ?? ?? ?? ?? 85"
    " C0 74 0B F2 0F 10 44 24 40 48 83 C4 28 C3 0F 57 C0 48 83 C4 28 C3";

inline constexpr char kJitType[] =
    "48 83 EC 28 4C 8B D9 E8 ?? ?? ?? ?? 48 8B D0 48 8B 08 48 C1 F9 2F 83 F9 F2 77 0A B8 03 00 00"
    " 00 48 83 C4 28 C3 49 8B 43 10 48 05 F8 00 00 00 48 3B D0 75 0A B8 FF FF FF FF 48 83 C4 28 C3"
    " F7 D1 48 B8 10 21 04 98 06 5A 07 00 C1 E1 02 48 D3 E8 83 E0 0F 48 83 C4 28 C3";

// Second LuaJIT spelling.  It keeps the LuaJIT 2.1 GC64 layout, the
// structural offsets below and the six bodies that match the first spelling
// unchanged (gettop, settop, type, tonumber, tolstring, setfield;
// RegisterFunction too).  Seven bodies differ in instruction selection --
// most visibly the push tail reloads L->top and does reload/add/store instead
// of `add qword [rcx+0x28], 8` -- so they need their own full-body
// signatures.
inline constexpr char kJitGetFieldNew[] =
    "48 89 5C 24 10 48 89 74 24 18 57 48 83 EC 20 49 8B D8 48 8B F1 E8 ?? ?? ?? ?? 48 8B CB 48 8B"
    " F8 E8 ?? ?? ?? ?? 4C 8B C0 48 8B D3 48 8B CE E8 ?? ?? ?? ?? 48 B9 00 00 00 00 00 80 FD FF 4C"
    " 8D 44 24 30 48 0B C1 48 8B D7 48 8B CE 48 89 44 24 30 E8 ?? ?? ?? ?? 48 85 C0 75 2A 48 8B 56"
    " 28 41 B8 02 00 00 00 48 8B CE 48 8D 42 10 48 89 46 28 E8 ?? ?? ?? ?? 48 8B 4E 28 48 8D 41 E8"
    " 48 89 46 28 48 8D 41 F8 48 8B 00 48 8B 4E 28 48 89 01 48 8B 46 28 48 83 C0 08 48 89 46 28 48"
    " 3B 46 30 72 08 48 8B CE E8 ?? ?? ?? ?? 48 8B 5C 24 38 48 8B 74 24 40 48 83 C4 20 5F C3";

inline constexpr char kJitPushBooleanNew[] =
    "85 D2 48 B8 FF FF FF FF FF FF FE FF 49 B8 FF FF FF FF FF 7F FF FF 4C 0F 45 C0 48 8B 41 28 4C"
    " 89 00 48 8B 41 28 48 83 C0 08 48 89 41 28 48 3B 41 30 0F 83 ?? ?? ?? ?? C3";

inline constexpr char kJitPushCClosureNew[] =
    "48 89 5C 24 08 48 89 74 24 10 57 48 83 EC 20 4C 8B 49 10 48 8B F2 49 63 F8 48 8B D9 49 8B 41"
    " 18 49 39 41 10 72 05 E8 ?? ?? ?? ?? 48 8B 43 20 48 8B 48 F0 48 B8 FF FF FF FF FF 7F 00 00 48"
    " 23 C8 80 79 09 08 75 06 4C 8B 41 10 EB 04 4C 8B 43 48 8B D7 48 8B CB E8 ?? ?? ?? ?? 48 8B CF"
    " 4C 8B C0 48 C1 E1 03 48 89 70 28 48 29 4B 28 85 FF 74 15 48 8B 43 28 83 EF 01 48 63 D7 48 8B"
    " 0C D0 49 89 4C D0 30 75 EB 48 B8 00 00 00 00 00 80 FB FF 4C 0B C0 48 8B 43 28 4C 89 00 48 8B"
    " 43 28 48 83 C0 08 48 89 43 28 48 3B 43 30 72 08 48 8B CB E8 ?? ?? ?? ?? 48 8B 5C 24 30 48 8B"
    " 74 24 38 48 83 C4 20 5F C3";

inline constexpr char kJitPushLStringNew[] =
    "48 89 5C 24 08 48 89 74 24 10 57 48 83 EC 20 4C 8B 49 10 49 8B F8 48 8B F2 48 8B D9 49 8B 41"
    " 18 49 39 41 10 72 05 E8 ?? ?? ?? ?? 4C 8B C7 48 8B D6 48 8B CB E8 ?? ?? ?? ?? 48 B9 00 00 00"
    " 00 00 80 FD FF 48 0B C1 48 8B 4B 28 48 89 01 48 8B 43 28 48 83 C0 08 48 89 43 28 48 3B 43 30"
    " 72 08 48 8B CB E8 ?? ?? ?? ?? 48 8B 5C 24 30 48 8B 74 24 38 48 83 C4 20 5F C3";

inline constexpr char kJitPushNilNew[] =
    "48 8B 41 28 48 C7 00 FF FF FF FF 48 8B 41 28 48 83 C0 08 48 89 41 28 48 3B 41 30 0F 83 ?? ??"
    " ?? ?? C3";

inline constexpr char kJitPushNumberNew[] =
    "48 8B 41 28 F2 0F 11 08 48 8B 41 28 F2 0F 10 00 66 0F 2E C0 7B 0D 48 BA 00 00 00 00 00 00 F8"
    " FF 48 89 10 48 8B 41 28 48 83 C0 08 48 89 41 28 48 3B 41 30 0F 83 ?? ?? ?? ?? C3";

inline constexpr char kJitPushStringNew[] =
    "48 89 5C 24 08 57 48 83 EC 20 48 8B FA 48 8B D9 48 85 D2 75 0D 48 8B 41 28 48 C7 00 FF FF FF"
    " FF EB 40 48 8B 49 10 48 8B 41 18 48 39 41 10 72 08 48 8B CB E8 ?? ?? ?? ?? 48 8B CF E8 ?? ??"
    " ?? ?? 4C 8B C0 48 8B D7 48 8B CB E8 ?? ?? ?? ?? 48 B9 00 00 00 00 00 80 FD FF 48 0B C1 48 8B"
    " 4B 28 48 89 01 48 8B 43 28 48 83 C0 08 48 89 43 28 48 3B 43 30 72 08 48 8B CB E8 ?? ?? ?? ??"
    " 48 8B 5C 24 30 48 83 C4 20 5F C3";

inline constexpr char kTlsAnchor[] =
    "E8 ?? ?? ?? ?? 48 85 C0 74 ?? E8 ?? ?? ?? ?? 41 B9 ?? ?? ?? ?? 4C 8D 05 ?? ?? ?? ?? BA 10 00"
    " 00 00 48 8B C8 E8 ?? ?? ?? ??";

inline constexpr char kWayGetField[] =
    "48 89 5C 24 08 48 89 74 24 10 57 48 83 EC 40 49 8B D8 48 8B F1 E8 ?? ?? ?? ?? 48 8B 15 ?? ??"
    " ?? ?? 48 8B CB 48 89 54 24 30 48 8B F8 E8 ?? ?? ?? ?? 4C 8B C0 48 8B D3 48 8B CE E8 ?? ?? ??"
    " ?? 4C 8B 4E 18 4C 8D 44 24 20 48 8B D7 48 89 44 24 20 48 8B CE C7 44 24 28 04 00 00 00 E8 ??"
    " ?? ?? ?? 48 83 46 18 18";

inline constexpr char kWayGetTop[] =
    "48 8B 51 18 48 B8 AB AA AA AA AA AA AA 2A 48 2B 51 20 48 F7 EA 48 C1 FA 02 48 8B C2 48 C1 E8"
    " 3F 48 03 C2 C3";

inline constexpr char kWayIndex2Adr[] =
    "4C 8B C1 85 D2 7E ?? 48 63 C2 48 8D 14 40 48 8B 41 20 48 8D 0D ?? ?? ?? ?? 48 8D 04 D0 48 83"
    " C0 E8 49 3B 40 18 48 0F 43 C1";

inline constexpr char kWayPushBoolean[] =
    "48 8B 05 ?? ?? ?? ?? 4C 8B 41 18 49 89 40 10 33 C0 85 D2 41 C7 40 08 01 00 00 00 0F 95 C0 41"
    " 89 00 48 83 41 18 18 C3";

inline constexpr char kWayPushCClosureNew[] =
    "48 89 5C 24 08 48 89 74 24 10 57 48 83 EC 20 4C 8B 49 28 48 8B F2 49 63 D8 48 8B F9 49 8B 41"
    " 70 49 39 41 78 72 05 E8 ?? ?? ?? ?? 48 8B CF E8 ?? ?? ?? ?? 4C 8B C0 8B D3 E8 ?? ?? ?? ?? 48"
    " 8D 14 5B 4C 8B C0 48 C1 E2 03 48 89 70 30 48 29 57 18 85 DB 74 54 0F 1F 40 00 0F 1F 84 00 00"
    " 00 00 00 48 8B 47 18 48 8D 52 E8 FF CB 0F 10 04 10 41 0F 11 44 10 38 F2 0F 10 4C 10 10 F2 41"
    " 0F 11 4C 10 48 48 8B 4C 10 10 48 85 C9 74 19 83 3D ?? ?? ?? ?? 00 74 10 83 3D ?? ?? ?? ?? 00"
    " 75 07 48 89 0D ?? ?? ?? ?? 85 DB 75 B8 48 8B 4F 18 48 8B 05 ?? ?? ?? ?? 48 8B 5C 24 30 48 8B"
    " 74 24 38 48 89 41 10 4C 89 01 C7 41 08 06 00 00 00 48 83 47 18 18 48 83 C4 20 5F C3";

inline constexpr char kWayPushCClosureOld[] =
    "48 89 5C 24 08 48 89 74 24 10 57 48 83 EC 20 4C 8B 49 28 48 8B F2 49 63 F8 48 8B D9 49 8B 41"
    " 70 49 39 41 78 72 05 E8 ?? ?? ?? ?? 48 8B 43 30 48 3B 43 58 75 09 4C 8B 83 80 00 00 00 EB 0B"
    " 48 8B 40 08 48 8B 08 4C 8B 41 20 8B D7 48 8B CB E8 ?? ?? ?? ?? 48 8D 14 7F 4C 8B C0 48 C1 E2"
    " 03 48 89 70 30 48 29 53 18 85 FF 74 4E 66 0F 1F 44 00 00 48 8B 43 18 48 8D 52 E8 FF CF 0F 10"
    " 04 02 41 0F 11 44 10 38 F2 0F 10 4C 02 10 F2 41 0F 11 4C 10 48 48 8B 4C 02 10 48 85 C9 74 19"
    " 83 3D ?? ?? ?? ?? 00 74 10 83 3D ?? ?? ?? ?? 00 75 07 48 89 0D ?? ?? ?? ?? 85 FF 75 B8 48 8B"
    " 4B 18 48 8B 05 ?? ?? ?? ?? 48 8B 74 24 38 48 89 41 10 4C 89 01 C7 41 08 06 00 00 00 48 83 43"
    " 18 18 48 8B 5C 24 30 48 83 C4 20 5F C3";

inline constexpr char kWayPushLString[] =
    "48 89 5C 24 08 48 89 6C 24 10 48 89 74 24 18 57 48 83 EC 20 4C 8B 49 28 49 8B F0 48 8B EA 48"
    " 8B F9 49 8B 41 70 49 39 41 78 72 05 E8 ?? ?? ?? ?? 48 8B 5F 18 4C 8B C6 48 8B 05 ?? ?? ?? ??"
    " 48 8B D5 48 8B CF 48 89 43 10 E8 ?? ?? ?? ?? 48 8B 6C 24 38 48 8B 74 24 40 48 89 03 C7 43 08"
    " 04 00 00 00 48 83 47 18 18 48 8B 5C 24 30 48 83 C4 20 5F C3";

inline constexpr char kWayPushNil[] =
    "48 8B 51 18 48 8B 05 ?? ?? ?? ?? 48 89 42 10 C7 42 08 00 00 00 00 48 83 41 18 18 C3";

inline constexpr char kWayPushNumber[] =
    "48 8B 51 18 48 8B 05 ?? ?? ?? ?? F2 0F 11 0A 48 89 42 10 C7 42 08 03 00 00 00 48 83 41 18 18"
    " C3";

inline constexpr char kWayPushStringNew[] =
    "48 89 5C 24 08 57 48 83 EC 20 48 8B DA 48 8B F9 48 85 D2 75 ?? 48 8B 5C 24 30 48 83 C4 20 5F"
    " E9 ?? ?? ?? ?? 48 8B CB E8 ?? ?? ?? ?? 4C 8B C0 48 8B D3 48 8B CF 48 8B 5C 24 30 48 83 C4 20"
    " 5F E9 ?? ?? ?? ??";

inline constexpr char kWayPushStringOld[] =
    "48 89 74 24 18 57 48 83 EC 20 48 8B F2 48 8B F9 48 85 D2 75 22 48 8B 51 18 48 8B 05 ?? ?? ??"
    " ?? 48 89 42 10 89 72 08 48 83 41 18 18";

inline constexpr char kWayRegisterFunction[] =
    "48 89 5C 24 08 57 48 83 EC 20 48 8B 3D ?? ?? ?? ?? 48 8B D9 48 8B CF 45 33 C0 E8 ?? ?? ?? ??"
    " 48 8B D3 48 8B CF E8 ?? ?? ?? ?? BA FE FF FF FF";

inline constexpr char kWayRegisterFunctionDetoured[] =
    "E9 ?? ?? ?? ?? 57 48 83 EC 20 48 8B 3D ?? ?? ?? ?? 48 8B D9 48 8B CF 45 33 C0 E8 ?? ?? ?? ??"
    " 48 8B D3 48 8B CF E8 ?? ?? ?? ?? BA FE FF FF FF";

inline constexpr char kWaySetField[] =
    "48 89 5C 24 08 48 89 74 24 10 57 48 83 EC 40 49 8B D8 48 8B F1 E8 ?? ?? ?? ?? 48 8B 15 ?? ??"
    " ?? ?? 48 8B CB 48 89 54 24 30 48 8B F8 E8 ?? ?? ?? ?? 4C 8B C0 48 8B D3 48 8B CE E8 ?? ?? ??"
    " ?? 4C 8B 4E 18 4C 8D 44 24 20 49 83 E9 18 48 89 44 24 20 48 8B D7 C7 44 24 28 04 00 00 00 48"
    " 8B CE E8 ?? ?? ?? ?? 48 83 46 18 E8";

inline constexpr char kWaySetTop[] =
    "48 63 C2 4C 8B C1 85 D2 78 57 48 8D 14 40 4C 8D 0C D5 00 00 00 00 48 8B 51 20 48 8B 49 18 4A"
    " 8D 04 0A 48 3B C8 73 31 45 33 D2 66 0F 1F 44 00 00 48 8D 41 18 49 89 40 18 48 8B 05 ?? ?? ??"
    " ?? 48 89 41 10 44 89 51 08 49 8B 50 20 49 8B 48 18 4A 8D 04 0A 48 3B C8 72 D8 49 8D 04 11 49"
    " 89 40 18 C3 48 FF C0 48 8D 0C 40 49 8B 40 18 48 8D 0C C8 49 89 48 18 C3";

inline constexpr char kWayTlsGetter[] =
    "8B 0D ?? ?? ?? ?? 65 48 8B 04 25 58 00 00 00 BA 10 00 00 00 48 8B 04 C8 48 8B 04 02 C3";

inline constexpr char kWayToLString[] =
    "48 89 5C 24 08 48 89 74 24 10 57 48 83 EC 20 49 8B D8 8B F2 48 8B F9 E8 ?? ?? ?? ?? 4C 8B D0"
    " 83 78 08 04 74 ?? 48 8B D0 48 8B CF E8 ?? ?? ?? ?? 85 C0 75 ?? 48 85 DB 74 ?? 48 C7 03 00 00"
    " 00 00";

inline constexpr char kWayToNumber[] =
    "48 83 EC 48 E8 ?? ?? ?? ?? 83 78 08 03 74 1A 48 8D 54 24 20 48 8B C8 E8 ?? ?? ?? ?? 48 85 C0"
    " 75 08 0F 57 C0 48 83 C4 48 C3 F2 0F 10 00";

inline constexpr char kWayType[] =
    "48 83 EC 28 E8 ?? ?? ?? ?? 48 8D 0D ?? ?? ?? ?? 48 3B C1 75 ?? B8 FF FF FF FF 48 83 C4 28 C3"
    " 8B 40 08 48 83 C4 28 C3";

inline constexpr size_t kWayIndex2AdrNilAt = 0x12;
inline constexpr size_t kWayTypeIndex2AdrAt = 0x4;
inline constexpr size_t kWayTypeNilAt = 0x9;
inline constexpr size_t kWayToLStringI2A1 = 0x17;
inline constexpr size_t kWayToLStringToStringAt = 0x2b;
inline constexpr size_t kWayToLStringI2A2 = 0x6d;
inline constexpr size_t kWayToNumberI2A = 0x4;
inline constexpr size_t kWayGetFieldIndex2AdrAt = 0x15;
inline constexpr size_t kWayGetFieldInternAt = 0x3a;
inline constexpr size_t kWayGetFieldVMAt = 0x5b;
inline constexpr size_t kWaySetFieldIndex2AdrAt = 0x15;
inline constexpr size_t kWaySetFieldInternAt = 0x3a;
inline constexpr size_t kWaySetFieldVMAt = 0x5f;
inline constexpr size_t kWayGetFieldMarkAt = 0x1a;
inline constexpr size_t kWaySetFieldMarkAt = 0x1a;
inline constexpr size_t kWayPushNumberMarkAt = 0x4;
inline constexpr size_t kWayPushNilMarkAt = 0x4;
inline constexpr size_t kWayPushLStringMarkAt = 0x37;
inline constexpr size_t kWayPushCClosureOldMarkAt = 0xbc;
inline constexpr size_t kWayPushCClosureNewMarkAt = 0xac;
inline constexpr size_t kWayPushBooleanMarkAt = 0x0;
inline constexpr size_t kWaySetTopMarkAt = 0x38;
inline constexpr size_t kRegisterStateInstrAt = 0xa;
inline constexpr size_t kRegisterStateDispAt = 0xd;
inline constexpr size_t kWayRegisterPushCClosureCallAt = 0x1a;
inline constexpr size_t kWayRegisterPushStringCallAt = 0x25;
inline constexpr size_t kJitRegisterPushCClosureCallAt = 0x1a;
inline constexpr size_t kJitRegisterSetFieldJumpAt = 0x34;
inline constexpr size_t kJitGetFieldIndex2AdrAt = 0x15;
inline constexpr size_t kJitGetFieldStrlenAt = 0x20;
inline constexpr size_t kJitGetFieldNewStrAt = 0x2e;
inline constexpr size_t kJitGetFieldVMAt = 0x50;
inline constexpr size_t kJitSetFieldIndex2AdrAt = 0x15;
inline constexpr size_t kJitSetFieldStrlenAt = 0x20;
inline constexpr size_t kJitSetFieldNewStrAt = 0x2e;
inline constexpr size_t kJitSetFieldVMAt = 0x50;
inline constexpr size_t kJitPushLStringNewStrAt = 0x34;
inline constexpr size_t kJitPushStringNewStrAt = 0x49;

}  // namespace sig
}  // namespace wow_sqlite
