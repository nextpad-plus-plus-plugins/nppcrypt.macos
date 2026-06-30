/*
This file is part of the macOS port of nppcrypt
(http://www.github.com/jeanpaulrichter/nppcrypt)
a plugin for notepad++ [ Copyright (C)2003 Don HO <don.h@free.fr> ]

macOS replacement for the Win32-specific helpers in the original src/help.cpp:
  - Scintilla selection get/replace via NppData._sendMessage (instead of ::SendMessage)
  - UTF-8 <-> wchar_t (UTF-32 on macOS) conversion (instead of WideCharToMultiByte)

This program is free software; you can redistribute it and/or modify it under
the terms of the GNU General Public License v2 or later.
*/

#include "help.h"
#include "NppPluginInterfaceMac.h"
#include "Scintilla.h"
#import <Foundation/Foundation.h>

extern NppData nppData;     // defined in nppcrypt.mm

// ───────────────────────────── Scintilla helpers ─────────────────────────────

uintptr_t help::scintilla::getCurrent()
{
    int which = -1;
    nppData._sendMessage(nppData._nppHandle, NPPM_GETCURRENTSCINTILLA, 0, (intptr_t)&which);
    if (which == 0) {
        return nppData._scintillaMainHandle;
    } else if (which == 1) {
        return nppData._scintillaSecondHandle;
    }
    return 0;
}

size_t help::scintilla::getSelectionLength()
{
    uintptr_t sci = getCurrent();
    if (!sci) return 0;
    size_t selStart = (size_t)nppData._sendMessage(sci, SCI_GETSELECTIONSTART, 0, 0);
    size_t selEnd   = (size_t)nppData._sendMessage(sci, SCI_GETSELECTIONEND,   0, 0);
    return selEnd - selStart;
}

bool help::scintilla::getSelection(const nppcrypt::byte** pdata, size_t* length, size_t* start, size_t* end)
{
    if (pdata == NULL || length == NULL) {
        return false;
    }
    *pdata = NULL;
    *length = 0;

    uintptr_t sci = getCurrent();
    if (!sci) return false;

    size_t selStart = (size_t)nppData._sendMessage(sci, SCI_GETSELECTIONSTART, 0, 0);
    size_t selEnd   = (size_t)nppData._sendMessage(sci, SCI_GETSELECTIONEND,   0, 0);
    size_t data_length = selEnd - selStart;

    if (start != NULL) { *start = selStart; }
    if (end   != NULL) { *end   = selEnd;   }
    if (selEnd <= selStart) {
        return false;
    }

    *pdata = (const nppcrypt::byte*)nppData._sendMessage(sci, SCI_GETRANGEPOINTER, selStart, (intptr_t)selEnd);
    if (*pdata == NULL) {
        return false;
    }
    *length = data_length;
    return true;
}

void help::scintilla::replaceSelection(const std::basic_string<nppcrypt::byte>& buffer)
{
    uintptr_t sci = getCurrent();
    if (!sci) return;
    size_t selStart = (size_t)nppData._sendMessage(sci, SCI_GETSELECTIONSTART, 0, 0);
    nppData._sendMessage(sci, SCI_BEGINUNDOACTION, 0, 0);
    nppData._sendMessage(sci, SCI_TARGETFROMSELECTION, 0, 0);
    nppData._sendMessage(sci, SCI_REPLACETARGET, buffer.size(), (intptr_t)&buffer[0]);
    nppData._sendMessage(sci, SCI_SETSEL, selStart, (intptr_t)(selStart + buffer.size()));
    nppData._sendMessage(sci, SCI_ENDUNDOACTION, 0, 0);
}

void help::scintilla::replaceSelection(const char* s, size_t len)
{
    uintptr_t sci = getCurrent();
    if (!sci) return;
    size_t selStart = (size_t)nppData._sendMessage(sci, SCI_GETSELECTIONSTART, 0, 0);
    nppData._sendMessage(sci, SCI_BEGINUNDOACTION, 0, 0);
    nppData._sendMessage(sci, SCI_TARGETFROMSELECTION, 0, 0);
    nppData._sendMessage(sci, SCI_REPLACETARGET, len, (intptr_t)s);
    nppData._sendMessage(sci, SCI_SETSEL, selStart, (intptr_t)(selStart + len));
    nppData._sendMessage(sci, SCI_ENDUNDOACTION, 0, 0);
}

// ───────────────────── UTF-8 <-> wchar_t (UTF-32) conversion ─────────────────
// macOS wchar_t is 4 bytes (UTF-32). We go through NSString for correctness.

template <typename WSTR>
static void utf8_to_wide(const char* i, int i_len, WSTR& o)
{
    o.clear();
    if (!i) return;
    NSString* s = (i_len < 0)
        ? [NSString stringWithUTF8String:i]
        : [[NSString alloc] initWithBytes:i length:(NSUInteger)i_len encoding:NSUTF8StringEncoding];
    if (!s) return;
    NSUInteger n = [s length];
    o.reserve(n);
    for (NSUInteger idx = 0; idx < n; ) {
        unichar c = [s characterAtIndex:idx];
        uint32_t cp;
        if (c >= 0xD800 && c <= 0xDBFF && idx + 1 < n) {            // high surrogate
            unichar c2 = [s characterAtIndex:idx + 1];
            cp = 0x10000 + (((uint32_t)c - 0xD800) << 10) + ((uint32_t)c2 - 0xDC00);
            idx += 2;
        } else {
            cp = c;
            idx += 1;
        }
        o.push_back((typename WSTR::value_type)cp);
    }
}

template <typename WCHARPTR, typename STR>
static void wide_to_utf8(WCHARPTR i, int i_len, STR& o)
{
    o.clear();
    if (!i) return;
    size_t count = (i_len < 0) ? 0 : (size_t)i_len;
    if (i_len < 0) { while (i[count] != 0) ++count; }
    for (size_t idx = 0; idx < count; ++idx) {
        uint32_t cp = (uint32_t)i[idx];
        if (cp < 0x80) {
            o.push_back((char)cp);
        } else if (cp < 0x800) {
            o.push_back((char)(0xC0 | (cp >> 6)));
            o.push_back((char)(0x80 | (cp & 0x3F)));
        } else if (cp < 0x10000) {
            o.push_back((char)(0xE0 | (cp >> 12)));
            o.push_back((char)(0x80 | ((cp >> 6) & 0x3F)));
            o.push_back((char)(0x80 | (cp & 0x3F)));
        } else {
            o.push_back((char)(0xF0 | (cp >> 18)));
            o.push_back((char)(0x80 | ((cp >> 12) & 0x3F)));
            o.push_back((char)(0x80 | ((cp >> 6) & 0x3F)));
            o.push_back((char)(0x80 | (cp & 0x3F)));
        }
    }
}

void help::windows::utf8_to_wchar(const char* i, int i_len, std::wstring& o)            { utf8_to_wide(i, i_len, o); }
void help::windows::utf8_to_wchar(const char* i, int i_len, nppcrypt::secure_wstring& o) { utf8_to_wide(i, i_len, o); }
void help::windows::wchar_to_utf8(const wchar_t* i, int i_len, std::string& o)            { wide_to_utf8(i, i_len, o); }
void help::windows::wchar_to_utf8(const wchar_t* i, int i_len, nppcrypt::secure_string& o) { wide_to_utf8(i, i_len, o); }
