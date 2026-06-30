/*
This file is part of the macOS port of nppcrypt
(http://www.github.com/jeanpaulrichter/nppcrypt)
a plugin for notepad++ [ Copyright (C)2003 Don HO <don.h@free.fr> ]
(https://notepad-plus-plus.org)

This program is free software; you can redistribute it and/or modify it under
the terms of the GNU General Public License v2 or later.

---------------------------------------------------------------------------
macOS port of the nppcrypt plugin for Nextpad++.

The cryptographic core (crypt.cpp / crypt_help.cpp / cryptheader.cpp /
exception.cpp) and the bundled Crypto++ 8.1 / scrypt / bcrypt / keccak / tinyxml2
libraries are reused UNMODIFIED so that the on-disk / encoded container format
("<nppcrypt version=...>") stays byte-for-byte compatible with the Windows
plugin: files encrypted on Windows decrypt here and vice-versa.

This file replaces the Win32 plugin glue (nppcrypt.cpp + the dlg_*.cpp Win32
DIALOG templates) with native AppKit:
  - the 5 required Nextpad++ exports + the menu command set
  - a programmatic crypt-options dialog (cipher / mode / key-length / KDF +
    iterations / salt / encoding / HMAC / password+confirm / IV)
  - Preferences and About modal panels
  - text selection ops via SCI_GETSELECTIONSTART/END + SCI_REPLACETARGET
  - whole-file encrypt/decrypt via NSOpenPanel / NSSavePanel + std::fstream
  - config persistence under NPPM_GETPLUGINSCONFIGDIR (same nppcrypt.xml format)
*/

#include "NppPluginInterfaceMac.h"
#include "Scintilla.h"
#import <Cocoa/Cocoa.h>

#include <string>
#include <vector>
#include <fstream>
#include <sstream>
#include <map>

#include "mdef.h"
#include "crypt.h"
#include "crypt_help.h"
#include "cryptheader.h"
#include "preferences.h"
#include "help.h"
#include "exception.h"

// UniMode values (from the host's Parameters.h / the Win plugin's npp/Definitions.h)
enum { uni8Bit = 0, uniUTF8 = 1, uniCookie = 4 };

// ───────────────────────────── globals / state ──────────────────────────────

NppData                 nppData;                 // referenced by help_mac.mm
static const char       PLUGIN_NAME[] = NPPC_NAME;
static FuncItem         funcItem[NPPC_FUNC_COUNT];
static CurrentOptions   current;                 // live options (default-constructed)

// forward declarations of command callbacks
static void cmdEncrypt();
static void cmdDecrypt();
static void cmdEncryptFile();
static void cmdDecryptFile();
static void cmdPreferences();
static void cmdAbout();

// forward declaration of the crypt-options dialog (returns YES on OK)
static bool runCryptDialog(bool decrypt, CryptInfo* crypt, nppcrypt::UserData* iv,
                           NSString* titleFile, bool headerWasFound);

// ───────────────────────────── small helpers ────────────────────────────────

static NSString* NS(const char* s) { return s ? [NSString stringWithUTF8String:s] : @""; }

static void alertInfo(const char* msg, const char* urlCaption = nullptr, const char* url = nullptr)
{
    @autoreleasepool {
        NSAlert* a = [[NSAlert alloc] init];
        a.alertStyle = NSAlertStyleInformational;
        a.messageText = @"nppcrypt";
        a.informativeText = NS(msg);
        [a addButtonWithTitle:@"OK"];
        if (url && urlCaption) { [a addButtonWithTitle:NS(urlCaption)]; }
        NSModalResponse r = [a runModal];
        if (url && urlCaption && r == NSAlertSecondButtonReturn) {
            [[NSWorkspace sharedWorkspace] openURL:[NSURL URLWithString:NS(url)]];
        }
    }
}

static void alertError(const char* msg)
{
    @autoreleasepool {
        NSAlert* a = [[NSAlert alloc] init];
        a.alertStyle = NSAlertStyleCritical;
        a.messageText = @"nppcrypt — error";
        a.informativeText = NS(msg);
        [a addButtonWithTitle:@"OK"];
        [a runModal];
    }
}

// dispatch a thrown plugin exception (mirrors the Win32 catch blocks)
static void reportException()
{
    try { throw; }
    catch (ExcInfo& exc)     { alertInfo(exc.what(), exc.getURLCaption(), exc.getURL()); }
    catch (ExcInvalid& exc)  { alertInfo(exc.what()); }
    catch (ExcError& exc)    { alertError(exc.what()); }
    catch (nppcrypt::Exception& exc) { alertError(exc.what()); }
    catch (std::exception& exc) { alertError(exc.what()); }
    catch (...)              { alertError("unknown exception!"); }
}

static int currentBufferEncoding()
{
    intptr_t id = nppData._sendMessage(nppData._nppHandle, NPPM_GETCURRENTBUFFERID, 0, 0);
    return (int)nppData._sendMessage(nppData._nppHandle, NPPM_GETBUFFERENCODING, (uintptr_t)id, 0);
}

// ───────────────────────── config (nppcrypt.xml) ────────────────────────────

static std::string g_configFile;

static void loadConfig()
{
    char buf[2048]; buf[0] = 0;
    nppData._sendMessage(nppData._nppHandle, NPPM_GETPLUGINSCONFIGDIR, sizeof(buf), (intptr_t)buf);
    std::string dir(buf);
    if (dir.empty()) return;
    g_configFile = dir + "/nppcrypt.xml";
    std::wstring wpath;
    help::windows::utf8_to_wchar(g_configFile.c_str(), -1, wpath);
    preferences.load(wpath, current);
}

static void saveConfig()
{
    if (g_configFile.empty()) return;
    preferences.save(current);
}

// ════════════════════════════ Nextpad++ exports ═════════════════════════════

extern "C" NPP_EXPORT void setInfo(NppData notepadPlusData)
{
    nppData = notepadPlusData;

    auto set = [](int i, const char* name, PFUNCPLUGINCMD fn) {
        strncpy(funcItem[i]._itemName, name, NPP_MENU_ITEM_SIZE - 1);
        funcItem[i]._itemName[NPP_MENU_ITEM_SIZE - 1] = 0;
        funcItem[i]._pFunc = fn;
        funcItem[i]._init2Check = false;
        funcItem[i]._pShKey = nullptr;
    };
    set(0, "Encrypt",      cmdEncrypt);
    set(1, "Decrypt",      cmdDecrypt);
    set(2, "Encrypt File", cmdEncryptFile);
    set(3, "Decrypt File", cmdDecryptFile);
    set(4, "---",          nullptr);
    set(5, "Preferences",  cmdPreferences);
    set(6, "---",          nullptr);
    set(7, "About",        cmdAbout);

    loadConfig();
}

extern "C" NPP_EXPORT const char* getName(void) { return PLUGIN_NAME; }

extern "C" NPP_EXPORT FuncItem* getFuncsArray(int* nbF)
{
    *nbF = NPPC_FUNC_COUNT;
    return funcItem;
}

extern "C" NPP_EXPORT intptr_t messageProc(uint32_t, uintptr_t, intptr_t) { return 1; }

extern "C" NPP_EXPORT void beNotified(SCNotification* notifyCode)
{
    if (!notifyCode) return;
    if (notifyCode->nmhdr.code == NPPN_SHUTDOWN) {
        saveConfig();
    }
}

// ════════════════════════════ menu commands ═════════════════════════════════

// --- Encrypt / Decrypt the current SELECTION (header is inline, like Windows) ---

static void cmdEncrypt()
{
    try {
        const nppcrypt::byte* pData; size_t data_length; size_t sel_start;
        if (!help::scintilla::getSelection(&pData, &data_length, &sel_start)) {
            throwInfo(no_text_selected);
        }
        nppcrypt::InitData initdata;
        if (runCryptDialog(false, &current.crypt, &initdata.iv, nil, false)) {
            std::basic_string<nppcrypt::byte> buffer;
            nppcrypt::encrypt(pData, data_length, buffer, current.crypt.options, current.crypt.password, initdata);

            CryptHeaderWriter header(current.crypt.hmac);
            header.create(current.crypt.options, initdata, &buffer[0], buffer.size());

            uintptr_t sci = help::scintilla::getCurrent();
            nppData._sendMessage(sci, SCI_BEGINUNDOACTION, 0, 0);
            nppData._sendMessage(sci, SCI_TARGETFROMSELECTION, 0, 0);
            nppData._sendMessage(sci, SCI_REPLACETARGET, header.size(), (intptr_t)header.c_str());
            nppData._sendMessage(sci, SCI_SETSEL, sel_start + header.size(), (intptr_t)(sel_start + header.size()));
            nppData._sendMessage(sci, SCI_TARGETFROMSELECTION, 0, 0);
            nppData._sendMessage(sci, SCI_REPLACETARGET, buffer.size(), (intptr_t)&buffer[0]);
            nppData._sendMessage(sci, SCI_SETSEL, sel_start, (intptr_t)(sel_start + header.size() + buffer.size()));
            nppData._sendMessage(sci, SCI_ENDUNDOACTION, 0, 0);

            current.crypt.password.clear();
            saveConfig();
        }
    } catch (...) { reportException(); }
}

static void cmdDecrypt()
{
    try {
        const nppcrypt::byte* pData; size_t data_length; size_t sel_start;
        if (!help::scintilla::getSelection(&pData, &data_length, &sel_start)) {
            throwInfo(no_text_selected);
        }
        nppcrypt::InitData initdata;
        CryptHeaderReader header(current.crypt.hmac);
        bool header_found = header.parse(current.crypt.options, initdata, pData, data_length);

        if (header_found && current.crypt.hmac.enable) {
            if (current.crypt.hmac.keypreset_id < 0) {
                // header has an HMAC but no preset id -> we'd need a key prompt;
                // fall through to the dialog where the user supplies the password.
            } else {
                if (current.crypt.hmac.keypreset_id >= (int)preferences.getKeyNum()) {
                    throwInvalid(invalid_keypreset_id);
                }
                current.crypt.hmac.hash.key.set(preferences.getKey(current.crypt.hmac.keypreset_id), 16);
                if (!header.checkHMAC()) { throwInfo(hmac_auth_failed); }
            }
        }

        if (runCryptDialog(true, &current.crypt, &initdata.iv, nil, !header_found)) {
            std::basic_string<nppcrypt::byte> buffer;
            nppcrypt::decrypt(header.getEncrypted(), header.getEncryptedLength(), buffer,
                              current.crypt.options, current.crypt.password, initdata);
            help::scintilla::replaceSelection(buffer);
            current.crypt.password.clear();
            saveConfig();
        }
    } catch (...) { reportException(); }
}

// --- Encrypt / Decrypt a FILE on disk (NSOpenPanel/NSSavePanel + std::fstream) ---

static bool readFile(const std::string& path, std::basic_string<nppcrypt::byte>& out)
{
    std::ifstream f(path, std::ios::in | std::ios::binary | std::ios::ate);
    if (!f.is_open()) return false;
    std::streamsize n = f.tellg();
    if (n <= 0) { return false; }
    out.resize((size_t)n);
    f.seekg(0, std::ios::beg);
    f.read((char*)&out[0], n);
    return f.good() || f.eof();
}

static bool writeFile(const std::string& path, const nppcrypt::byte* data, size_t len,
                      const char* prefix = nullptr, size_t prefixLen = 0)
{
    std::ofstream f(path, std::ios::out | std::ios::binary | std::ios::trunc);
    if (!f.is_open()) return false;
    if (prefix && prefixLen) f.write(prefix, (std::streamsize)prefixLen);
    if (data && len) f.write((const char*)data, (std::streamsize)len);
    return f.good();
}

static NSString* pickOpenFile()
{
    NSOpenPanel* p = [NSOpenPanel openPanel];
    p.canChooseFiles = YES; p.canChooseDirectories = NO; p.allowsMultipleSelection = NO;
    if ([p runModal] != NSModalResponseOK || p.URLs.count == 0) return nil;
    return [[p.URLs firstObject] path];
}

static NSString* pickSaveFile(NSString* suggested)
{
    NSSavePanel* p = [NSSavePanel savePanel];
    if (suggested) p.nameFieldStringValue = suggested;
    if ([p runModal] != NSModalResponseOK || !p.URL) return nil;
    return [p.URL path];
}

static void cmdEncryptFile()
{
    try {
        @autoreleasepool {
            NSString* in = pickOpenFile();
            if (!in) return;
            std::basic_string<nppcrypt::byte> data;
            if (!readFile(in.UTF8String, data) || data.empty()) { throwInfo(file_empty); }

            nppcrypt::InitData initdata;
            if (!runCryptDialog(false, &current.crypt, &initdata.iv, in.lastPathComponent, false)) return;

            std::basic_string<nppcrypt::byte> buffer;
            nppcrypt::encrypt(data.data(), data.size(), buffer, current.crypt.options, current.crypt.password, initdata);
            CryptHeaderWriter header(current.crypt.hmac);
            header.create(current.crypt.options, initdata, &buffer[0], buffer.size());

            NSString* outName = [in.lastPathComponent stringByAppendingPathExtension:NS(NPPC_DEF_FILE_EXT)];
            NSString* out = pickSaveFile(outName);
            if (!out) return;
            if (!writeFile(out.UTF8String, &buffer[0], buffer.size(), header.c_str(), header.size())) {
                throwError(failed_to_write_file);
            }
            current.crypt.password.clear();
            saveConfig();
            alertInfo("File encrypted successfully.");
        }
    } catch (...) { reportException(); }
}

static void cmdDecryptFile()
{
    try {
        @autoreleasepool {
            NSString* in = pickOpenFile();
            if (!in) return;
            std::basic_string<nppcrypt::byte> data;
            if (!readFile(in.UTF8String, data) || data.empty()) { throwInfo(file_empty); }

            nppcrypt::InitData initdata;
            CryptHeaderReader header(current.crypt.hmac);
            bool header_found = header.parse(current.crypt.options, initdata, data.data(), data.size());

            if (header_found && current.crypt.hmac.enable && current.crypt.hmac.keypreset_id >= 0) {
                if (current.crypt.hmac.keypreset_id >= (int)preferences.getKeyNum()) {
                    throwInvalid(invalid_keypreset_id);
                }
                current.crypt.hmac.hash.key.set(preferences.getKey(current.crypt.hmac.keypreset_id), 16);
                if (!header.checkHMAC()) { throwInfo(hmac_auth_failed); }
            }

            if (!runCryptDialog(true, &current.crypt, &initdata.iv, in.lastPathComponent, !header_found)) return;

            std::basic_string<nppcrypt::byte> buffer;
            nppcrypt::decrypt(header.getEncrypted(), header.getEncryptedLength(), buffer,
                              current.crypt.options, current.crypt.password, initdata);

            NSString* base = in.lastPathComponent;
            if ([[base pathExtension] isEqualToString:NS(NPPC_DEF_FILE_EXT)]) base = [base stringByDeletingPathExtension];
            NSString* out = pickSaveFile(base);
            if (!out) return;
            if (!writeFile(out.UTF8String, buffer.data(), buffer.size())) {
                throwError(failed_to_write_file);
            }
            current.crypt.password.clear();
            saveConfig();
            alertInfo("File decrypted successfully.");
        }
    } catch (...) { reportException(); }
}

static void cmdAbout()
{
    @autoreleasepool {
        std::ostringstream o;
        o << "nppcrypt " << NPPC_ABOUT_VERSION << "  (macOS port)\n\n"
          << "Encryption / decryption, hashing and encoding plugin.\n"
          << "Original Windows plugin by Jean-Paul Richter (GPLv2+).\n\n"
          << "Built with:\n"
          << "  • Crypto++ 8.1\n"
          << "  • scrypt 1.2.1, bcrypt 1.3, keccak, tinyxml2\n\n"
          << "The container format is byte-compatible with the Windows plugin.";
        NSAlert* a = [[NSAlert alloc] init];
        a.messageText = @"About nppcrypt";
        a.informativeText = NS(o.str().c_str());
        [a addButtonWithTitle:@"OK"];
        [a addButtonWithTitle:@"Project page"];
        if ([a runModal] == NSAlertSecondButtonReturn) {
            [[NSWorkspace sharedWorkspace] openURL:[NSURL URLWithString:NS(NPPC_ABOUT_GITHUB)]];
        }
    }
}

#include "nppcrypt_dialogs.mm"
