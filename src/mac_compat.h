/*
This file is part of the macOS port of nppcrypt.

Small compatibility shim so the (otherwise unmodified) plugin sources that
were written against the Win32 TCHAR world keep compiling on macOS.

  - TCHAR is a plain `char` on macOS (Nextpad++ menu/text is UTF-8).
  - lstrcpy / lstrlen map to the narrow C-string functions.
  - TEXT(x) is a no-op (strings are already UTF-8 narrow literals).
  - `byte` is exposed as CryptoPP::byte (== unsigned char) for the few
    preferences structs that use a bare `byte`.

This program is free software under the GNU General Public License v2+ — see
the per-file headers of the upstream sources.
*/

#ifndef NPPCRYPT_MAC_COMPAT_H
#define NPPCRYPT_MAC_COMPAT_H

#include <cstring>
#include "cryptopp/config.h"   // CryptoPP::byte

#ifndef _WIN32

#ifndef TCHAR
typedef char TCHAR;
#endif

#ifndef TEXT
#define TEXT(x) x
#endif

// bare `byte` used by a couple of preference structs / loops
using CryptoPP::byte;

#ifndef MAX_PATH
#define MAX_PATH 1024
#endif

static inline TCHAR* lstrcpy(TCHAR* dst, const TCHAR* src) { return std::strcpy(dst, src); }
static inline int    lstrlen(const TCHAR* s)               { return (int)std::strlen(s); }

#endif // !_WIN32

#endif // NPPCRYPT_MAC_COMPAT_H
