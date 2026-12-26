# libSkiaSharp.dll — the 64-bit Skia the MSDF resolver needs

This directory holds one vendored binary and no build machinery.

| | |
| --- | --- |
| package | `SkiaSharp.NativeAssets.Win32` 4.154.0 (Skia m154) |
| source | `https://www.nuget.org/api/v2/package/SkiaSharp.NativeAssets.Win32/4.154.0` |
| package SHA-256 | `EC71522D763713F93F7FE7DBA90137C2E433F8AF71650BCF265B93BC0A7E1E97` |
| member | `runtimes/win-x64/native/libSkiaSharp.dll` |
| size | 12,903,776 bytes |
| SHA-256 | `82F9B2EE2B2DC91F738AE4BAA54CD21FDD1181883C0FA207AB7066C708F07108` |
| machine | PE32+ x86-64 |
| license | SkiaSharp MIT; the embedded Skia is BSD-3 |

## Why this package

The MSDF geometry resolver
(`src/third_party/msdfgen/ext/resolve-shape-geometry.cpp`) needs Skia only for
`Simplify`, the path self-intersection and winding pass that turns a glyph
outline into valid geometry. The upstream 32-bit mod uses a 32-bit MSVC
prebuilt, which cannot load beside the x64 client and cannot be linked into a
MinGW GCC/libstdc++ DLL.

SkiaSharp's DLL is a flat C ABI: no C++ types cross the boundary, so the
compiler that produced it does not matter. It imports only system DLLs, and
the plugin's MinGW-w64 x64 compiler links against it directly.

## What is not here

There are no headers. SkiaSharp ships the binary and generated C# bindings;
the C headers live in the pinned mono/skia submodule
(`993e88f35c9d107669824cf5575c002964e4b087`), not in upstream Skia. The
handful of prototypes the plugin calls are transcribed in
`src/third_party/msdfgen/ext/skia_c_api.h`, with that provenance at the top.

## How the plugin uses it

The Makefile links `deps/skiasharp/libSkiaSharp.dll` directly into
`awesome_wotlk_64.dll` (GNU ld reads its export table; no import library is
generated), and copies the DLL to `bin/x64/libSkiaSharp.dll`. It stays a
separate file that must be beside the client executable (the loader's DLL
search path is the game folder), or in another directory on the search path.
Without it the loader fails with error 126 before `ModuleInitialize` runs;
`src/msdf/skia_probe.cpp` checks the ABI at startup once the DLL is loaded.
