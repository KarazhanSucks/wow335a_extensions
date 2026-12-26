// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// version_proxy.cpp - export redirection for the version.dll proxy.
//
// The proxy exports the same 17 functions as the Windows version.dll (see
// version.def). Each export forwards to the function pointer resolved from
// the system DLL; if resolution failed, the export returns the neutral
// failure value (FALSE or 0). The system DLL is loaded from the directory
// returned by GetSystemDirectoryA(), which is SysWOW64 for a 32-bit process
// on 64-bit Windows.

#include "version_proxy.h"
#include <windows.h>
#include <winver.h>

#define EXPORT_API extern "C" __declspec(dllexport)

namespace VersionProxy {

static HMODULE s_OriginalDll = nullptr;

typedef BOOL (WINAPI *Type_GetFileVersionInfoA)(LPCSTR, DWORD, DWORD, LPVOID);
typedef BOOL (WINAPI *Type_GetFileVersionInfoByHandle)(DWORD, HANDLE, LPVOID*, PDWORD);
typedef BOOL (WINAPI *Type_GetFileVersionInfoExA)(DWORD, LPCSTR, DWORD, DWORD, LPVOID);
typedef BOOL (WINAPI *Type_GetFileVersionInfoExW)(DWORD, LPCWSTR, DWORD, DWORD, LPVOID);
typedef DWORD (WINAPI *Type_GetFileVersionInfoSizeA)(LPCSTR, LPDWORD);
typedef DWORD (WINAPI *Type_GetFileVersionInfoSizeExA)(DWORD, LPCSTR, LPDWORD);
typedef DWORD (WINAPI *Type_GetFileVersionInfoSizeExW)(DWORD, LPCWSTR, LPDWORD);
typedef DWORD (WINAPI *Type_GetFileVersionInfoSizeW)(LPCWSTR, LPDWORD);
typedef BOOL (WINAPI *Type_GetFileVersionInfoW)(LPCWSTR, DWORD, DWORD, LPVOID);
typedef DWORD (WINAPI *Type_VerFindFileA)(DWORD, LPSTR, LPSTR, LPSTR, LPSTR, PUINT, LPSTR, PUINT);
typedef DWORD (WINAPI *Type_VerFindFileW)(DWORD, LPWSTR, LPWSTR, LPWSTR, LPWSTR, PUINT, LPWSTR, PUINT);
typedef DWORD (WINAPI *Type_VerInstallFileA)(DWORD, LPSTR, LPSTR, LPSTR, LPSTR, LPSTR, LPSTR, PUINT);
typedef DWORD (WINAPI *Type_VerInstallFileW)(DWORD, LPWSTR, LPWSTR, LPWSTR, LPWSTR, LPWSTR, LPWSTR, PUINT);
typedef DWORD (WINAPI *Type_VerLanguageNameA)(DWORD, LPSTR, DWORD);
typedef DWORD (WINAPI *Type_VerLanguageNameW)(DWORD, LPWSTR, DWORD);
typedef BOOL (WINAPI *Type_VerQueryValueA)(LPCVOID, LPCSTR, LPVOID*, PUINT);
typedef BOOL (WINAPI *Type_VerQueryValueW)(LPCVOID, LPCWSTR, LPVOID*, PUINT);

static Type_GetFileVersionInfoA pGetFileVersionInfoA = nullptr;
static Type_GetFileVersionInfoByHandle pGetFileVersionInfoByHandle = nullptr;
static Type_GetFileVersionInfoExA pGetFileVersionInfoExA = nullptr;
static Type_GetFileVersionInfoExW pGetFileVersionInfoExW = nullptr;
static Type_GetFileVersionInfoSizeA pGetFileVersionInfoSizeA = nullptr;
static Type_GetFileVersionInfoSizeExA pGetFileVersionInfoSizeExA = nullptr;
static Type_GetFileVersionInfoSizeExW pGetFileVersionInfoSizeExW = nullptr;
static Type_GetFileVersionInfoSizeW pGetFileVersionInfoSizeW = nullptr;
static Type_GetFileVersionInfoW pGetFileVersionInfoW = nullptr;
static Type_VerFindFileA pVerFindFileA = nullptr;
static Type_VerFindFileW pVerFindFileW = nullptr;
static Type_VerInstallFileA pVerInstallFileA = nullptr;
static Type_VerInstallFileW pVerInstallFileW = nullptr;
static Type_VerLanguageNameA pVerLanguageNameA = nullptr;
static Type_VerLanguageNameW pVerLanguageNameW = nullptr;
static Type_VerQueryValueA pVerQueryValueA = nullptr;
static Type_VerQueryValueW pVerQueryValueW = nullptr;

template<typename T>
static inline T GetProc(HMODULE hMod, const char* name) {
#if defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wcast-function-type"
#endif
    return reinterpret_cast<T>(GetProcAddress(hMod, name));
#if defined(__GNUC__)
#pragma GCC diagnostic pop
#endif
}

bool Init() {
    if (s_OriginalDll != nullptr) {
        return true;
    }

    char sysPath[MAX_PATH];
    UINT len = GetSystemDirectoryA(sysPath, MAX_PATH);
    if (len == 0 || len >= MAX_PATH) {
        return false;
    }

#if defined(_MSC_VER)
    strcat_s(sysPath, sizeof(sysPath), "\\version.dll");
#else
    strcat(sysPath, "\\version.dll");
#endif
    s_OriginalDll = LoadLibraryA(sysPath);
    if (!s_OriginalDll) {
        return false;
    }

    pGetFileVersionInfoA = GetProc<Type_GetFileVersionInfoA>(s_OriginalDll, "GetFileVersionInfoA");
    pGetFileVersionInfoByHandle = GetProc<Type_GetFileVersionInfoByHandle>(s_OriginalDll, "GetFileVersionInfoByHandle");
    pGetFileVersionInfoExA = GetProc<Type_GetFileVersionInfoExA>(s_OriginalDll, "GetFileVersionInfoExA");
    pGetFileVersionInfoExW = GetProc<Type_GetFileVersionInfoExW>(s_OriginalDll, "GetFileVersionInfoExW");
    pGetFileVersionInfoSizeA = GetProc<Type_GetFileVersionInfoSizeA>(s_OriginalDll, "GetFileVersionInfoSizeA");
    pGetFileVersionInfoSizeExA = GetProc<Type_GetFileVersionInfoSizeExA>(s_OriginalDll, "GetFileVersionInfoSizeExA");
    pGetFileVersionInfoSizeExW = GetProc<Type_GetFileVersionInfoSizeExW>(s_OriginalDll, "GetFileVersionInfoSizeExW");
    pGetFileVersionInfoSizeW = GetProc<Type_GetFileVersionInfoSizeW>(s_OriginalDll, "GetFileVersionInfoSizeW");
    pGetFileVersionInfoW = GetProc<Type_GetFileVersionInfoW>(s_OriginalDll, "GetFileVersionInfoW");
    pVerFindFileA = GetProc<Type_VerFindFileA>(s_OriginalDll, "VerFindFileA");
    pVerFindFileW = GetProc<Type_VerFindFileW>(s_OriginalDll, "VerFindFileW");
    pVerInstallFileA = GetProc<Type_VerInstallFileA>(s_OriginalDll, "VerInstallFileA");
    pVerInstallFileW = GetProc<Type_VerInstallFileW>(s_OriginalDll, "VerInstallFileW");
    pVerLanguageNameA = GetProc<Type_VerLanguageNameA>(s_OriginalDll, "VerLanguageNameA");
    pVerLanguageNameW = GetProc<Type_VerLanguageNameW>(s_OriginalDll, "VerLanguageNameW");
    pVerQueryValueA = GetProc<Type_VerQueryValueA>(s_OriginalDll, "VerQueryValueA");
    pVerQueryValueW = GetProc<Type_VerQueryValueW>(s_OriginalDll, "VerQueryValueW");

    return true;
}

void Shutdown() {
    if (s_OriginalDll) {
        FreeLibrary(s_OriginalDll);
        s_OriginalDll = nullptr;
    }
}

} // namespace VersionProxy

EXPORT_API BOOL WINAPI GetFileVersionInfoA(LPCSTR lptstrFilename, DWORD dwHandle, DWORD dwLen, LPVOID lpData) {
    if (!VersionProxy::pGetFileVersionInfoA) VersionProxy::Init();
    return VersionProxy::pGetFileVersionInfoA ? VersionProxy::pGetFileVersionInfoA(lptstrFilename, dwHandle, dwLen, lpData) : FALSE;
}

EXPORT_API BOOL WINAPI GetFileVersionInfoByHandle(DWORD dwFlags, HANDLE hFile, LPVOID *lplpData, PDWORD pdwLen) {
    if (!VersionProxy::pGetFileVersionInfoByHandle) VersionProxy::Init();
    return VersionProxy::pGetFileVersionInfoByHandle ? VersionProxy::pGetFileVersionInfoByHandle(dwFlags, hFile, lplpData, pdwLen) : FALSE;
}

EXPORT_API BOOL WINAPI GetFileVersionInfoExA(DWORD dwFlags, LPCSTR lpwstrFilename, DWORD dwHandle, DWORD dwLen, LPVOID lpData) {
    if (!VersionProxy::pGetFileVersionInfoExA) VersionProxy::Init();
    return VersionProxy::pGetFileVersionInfoExA ? VersionProxy::pGetFileVersionInfoExA(dwFlags, lpwstrFilename, dwHandle, dwLen, lpData) : FALSE;
}

EXPORT_API BOOL WINAPI GetFileVersionInfoExW(DWORD dwFlags, LPCWSTR lpwstrFilename, DWORD dwHandle, DWORD dwLen, LPVOID lpData) {
    if (!VersionProxy::pGetFileVersionInfoExW) VersionProxy::Init();
    return VersionProxy::pGetFileVersionInfoExW ? VersionProxy::pGetFileVersionInfoExW(dwFlags, lpwstrFilename, dwHandle, dwLen, lpData) : FALSE;
}

EXPORT_API DWORD WINAPI GetFileVersionInfoSizeA(LPCSTR lptstrFilename, LPDWORD lpdwHandle) {
    if (!VersionProxy::pGetFileVersionInfoSizeA) VersionProxy::Init();
    return VersionProxy::pGetFileVersionInfoSizeA ? VersionProxy::pGetFileVersionInfoSizeA(lptstrFilename, lpdwHandle) : 0;
}

EXPORT_API DWORD WINAPI GetFileVersionInfoSizeExA(DWORD dwFlags, LPCSTR lpwstrFilename, LPDWORD lpdwHandle) {
    if (!VersionProxy::pGetFileVersionInfoSizeExA) VersionProxy::Init();
    return VersionProxy::pGetFileVersionInfoSizeExA ? VersionProxy::pGetFileVersionInfoSizeExA(dwFlags, lpwstrFilename, lpdwHandle) : 0;
}

EXPORT_API DWORD WINAPI GetFileVersionInfoSizeExW(DWORD dwFlags, LPCWSTR lpwstrFilename, LPDWORD lpdwHandle) {
    if (!VersionProxy::pGetFileVersionInfoSizeExW) VersionProxy::Init();
    return VersionProxy::pGetFileVersionInfoSizeExW ? VersionProxy::pGetFileVersionInfoSizeExW(dwFlags, lpwstrFilename, lpdwHandle) : 0;
}

EXPORT_API DWORD WINAPI GetFileVersionInfoSizeW(LPCWSTR lptstrFilename, LPDWORD lpdwHandle) {
    if (!VersionProxy::pGetFileVersionInfoSizeW) VersionProxy::Init();
    return VersionProxy::pGetFileVersionInfoSizeW ? VersionProxy::pGetFileVersionInfoSizeW(lptstrFilename, lpdwHandle) : 0;
}

EXPORT_API BOOL WINAPI GetFileVersionInfoW(LPCWSTR lptstrFilename, DWORD dwHandle, DWORD dwLen, LPVOID lpData) {
    if (!VersionProxy::pGetFileVersionInfoW) VersionProxy::Init();
    return VersionProxy::pGetFileVersionInfoW ? VersionProxy::pGetFileVersionInfoW(lptstrFilename, dwHandle, dwLen, lpData) : FALSE;
}

EXPORT_API DWORD WINAPI VerFindFileA(DWORD uFlags, LPSTR szFileName, LPSTR szWinDir, LPSTR szAppDir, LPSTR szCurDir, PUINT lpuCurDirLen, LPSTR szDestDir, PUINT lpuDestDirLen) {
    if (!VersionProxy::pVerFindFileA) VersionProxy::Init();
    return VersionProxy::pVerFindFileA ? VersionProxy::pVerFindFileA(uFlags, szFileName, szWinDir, szAppDir, szCurDir, lpuCurDirLen, szDestDir, lpuDestDirLen) : 0;
}

EXPORT_API DWORD WINAPI VerFindFileW(DWORD uFlags, LPWSTR szFileName, LPWSTR szWinDir, LPWSTR szAppDir, LPWSTR szCurDir, PUINT lpuCurDirLen, LPWSTR szDestDir, PUINT lpuDestDirLen) {
    if (!VersionProxy::pVerFindFileW) VersionProxy::Init();
    return VersionProxy::pVerFindFileW ? VersionProxy::pVerFindFileW(uFlags, szFileName, szWinDir, szAppDir, szCurDir, lpuCurDirLen, szDestDir, lpuDestDirLen) : 0;
}

EXPORT_API DWORD WINAPI VerInstallFileA(DWORD uFlags, LPSTR szSrcFileName, LPSTR szDestFileName, LPSTR szSrcDir, LPSTR szDestDir, LPSTR szCurDir, LPSTR szTmpFile, PUINT lpuTmpFileLen) {
    if (!VersionProxy::pVerInstallFileA) VersionProxy::Init();
    return VersionProxy::pVerInstallFileA ? VersionProxy::pVerInstallFileA(uFlags, szSrcFileName, szDestFileName, szSrcDir, szDestDir, szCurDir, szTmpFile, lpuTmpFileLen) : 0;
}

EXPORT_API DWORD WINAPI VerInstallFileW(DWORD uFlags, LPWSTR szSrcFileName, LPWSTR szDestFileName, LPWSTR szSrcDir, LPWSTR szDestDir, LPWSTR szCurDir, LPWSTR szTmpFile, PUINT lpuTmpFileLen) {
    if (!VersionProxy::pVerInstallFileW) VersionProxy::Init();
    return VersionProxy::pVerInstallFileW ? VersionProxy::pVerInstallFileW(uFlags, szSrcFileName, szDestFileName, szSrcDir, szDestDir, szCurDir, szTmpFile, lpuTmpFileLen) : 0;
}

EXPORT_API DWORD WINAPI VerLanguageNameA(DWORD wLang, LPSTR szLang, DWORD cchLang) {
    if (!VersionProxy::pVerLanguageNameA) VersionProxy::Init();
    return VersionProxy::pVerLanguageNameA ? VersionProxy::pVerLanguageNameA(wLang, szLang, cchLang) : 0;
}

EXPORT_API DWORD WINAPI VerLanguageNameW(DWORD wLang, LPWSTR szLang, DWORD cchLang) {
    if (!VersionProxy::pVerLanguageNameW) VersionProxy::Init();
    return VersionProxy::pVerLanguageNameW ? VersionProxy::pVerLanguageNameW(wLang, szLang, cchLang) : 0;
}

EXPORT_API BOOL WINAPI VerQueryValueA(LPCVOID pBlock, LPCSTR lpSubBlock, LPVOID *lplpBuffer, PUINT puLen) {
    if (!VersionProxy::pVerQueryValueA) VersionProxy::Init();
    return VersionProxy::pVerQueryValueA ? VersionProxy::pVerQueryValueA(pBlock, lpSubBlock, lplpBuffer, puLen) : FALSE;
}

EXPORT_API BOOL WINAPI VerQueryValueW(LPCVOID pBlock, LPCWSTR lpSubBlock, LPVOID *lplpBuffer, PUINT puLen) {
    if (!VersionProxy::pVerQueryValueW) VersionProxy::Init();
    return VersionProxy::pVerQueryValueW ? VersionProxy::pVerQueryValueW(pBlock, lpSubBlock, lplpBuffer, puLen) : FALSE;
}
