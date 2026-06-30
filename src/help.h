/*
This file is part of nppcrypt
(http://www.github.com/jeanpaulrichter/nppcrypt)
a plugin for notepad++ [ Copyright (C)2003 Don HO <don.h@free.fr> ]
(https://notepad-plus-plus.org)

This program is free software; you can redistribute it and/or
modify it under the terms of the GNU General Public License
as published by the Free Software Foundation; either version 2
of the License, or (at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

---------------------------------------------------------------------------
macOS port note:
  This is the macOS replacement for the original Win32 src/help.h. The
  Scintilla / clipboard helpers and the wchar<->utf8 conversions are
  reimplemented with portable C++ / AppKit (see help_mac.mm) instead of the
  Win32 API. Only the parts actually used by the macOS plugin glue and the
  (reused, unmodified) preferences.cpp are kept.
*/

#ifndef HELP_H_DEF
#define HELP_H_DEF

#include <string>
#include "crypt.h"

namespace help
{
    namespace scintilla
    {
        // Returns the active Scintilla handle (uintptr_t). 0 on failure.
        uintptr_t       getCurrent();
        void            replaceSelection(const std::basic_string<nppcrypt::byte>& buffer);
        void            replaceSelection(const char* s, size_t len);
        size_t          getSelectionLength();
        bool            getSelection(const nppcrypt::byte** pdata, size_t* length, size_t* start = NULL, size_t* end = NULL);
    };

    namespace windows
    {
        // wchar_t is 4 bytes on macOS; these convert between UTF-8 and UTF-32 wstring.
        void            wchar_to_utf8(const wchar_t* i, int i_len, std::string& o);
        void            wchar_to_utf8(const wchar_t* i, int i_len, nppcrypt::secure_string& o);
        void            utf8_to_wchar(const char* i, int i_len, std::wstring& o);
        void            utf8_to_wchar(const char* i, int i_len, nppcrypt::secure_wstring& o);
    };
};

#endif
