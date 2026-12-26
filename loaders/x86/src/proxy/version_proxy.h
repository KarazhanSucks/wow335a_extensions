// SPDX-License-Identifier: LicenseRef-WTFPL-plus
//
// version_proxy.h - forwarding of the system version.dll exports.
//
// Init() loads the real system version.dll (SysWOW64\version.dll for a
// 32-bit process on 64-bit Windows) and caches its 17 export pointers.
// Shutdown() releases it. Each exported proxy function retries Init() lazily
// if the attach-time attempt failed.

#ifndef VERSION_PROXY_H
#define VERSION_PROXY_H

#include <windows.h>

namespace VersionProxy {

bool Init();
void Shutdown();

} // namespace VersionProxy

#endif // VERSION_PROXY_H
