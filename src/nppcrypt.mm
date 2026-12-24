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
static void cmdHash();
static void cmdConvert();
static void cmdEncryptFile();
static void cmdDecryptFile();
static void cmdPreferences();
static void cmdAbout();

// forward declaration of the crypt-options dialog (returns YES on OK)
static bool runCryptDialog(bool decrypt, CryptInfo* crypt, nppcrypt::UserData* iv,
                           NSString* titleFile, bool headerWasFound);
// HMAC-key prompt (port of dlg_auth); returns YES on OK with the entered key.
static bool runAuthDialog(nppcrypt::secure_string& out);

// ───────────── nppcrypt-FILES state (decrypt-on-open / encrypt-on-save) ──────
// Mirrors the Windows crypt_files map + NppCryptFileSave state machine. The
// four notifications driving it (FILEOPENED, FILEBEFORESAVE, FILESAVED,
// FILEBEFORECLOSE as emitted per buffer) make the whole feature SELF-GATING:
// public hosts <= 1.1.4 emit neither NPPN_FILEOPENED nor NPPN_FILEBEFORESAVE,
// so there the handlers stay dormant and the manual commands remain the only
// surface — no risk of a plaintext save, because nothing ever decrypts the
// tab in place. On hosts >= 1.1.5 the flows light up unchanged.
enum class NppCryptFileSave { DEFAULT, NO_ENCRYPTION, OLD_ENCRYPTION };
typedef std::map<std::string, CryptInfo> cryptfilemap;   // UTF-8 path → options
static cryptfilemap        crypt_files;
static NppCryptFileSave    crypt_file_cursave = NppCryptFileSave::DEFAULT;
static intptr_t            last_known_first_line = 0;
static intptr_t            last_known_pos = 0;
static intptr_t            last_known_anchor = 0;

// Resolve a notification bufferID to (path, filename, lower-case extension
// without dot). Returns false for untitled buffers / stale ids.
static bool bufferPathParts(uintptr_t bufid, std::string& path,
                            std::string& filename, std::string& extLower)
{
    char buf[4096] = {0};
    intptr_t n = nppData._sendMessage(nppData._nppHandle, NPPM_GETFULLPATHFROMBUFFERID,
                                      bufid, (intptr_t)buf);
    if (n <= 0 || !buf[0]) return false;
    path = buf;
    size_t slash = path.find_last_of('/');
    filename = (slash == std::string::npos) ? path : path.substr(slash + 1);
    size_t dot = filename.find_last_of('.');
    extLower = (dot == std::string::npos || dot + 1 >= filename.size())
                   ? std::string() : filename.substr(dot + 1);
    for (char& c : extLower) c = (char)tolower((unsigned char)c);
    return true;
}

// Does this buffer carry the configured nppcrypt extension (default "nppcrypt")?
static bool isCryptFileExt(const std::string& extLower)
{
    if (!preferences.files.enable || extLower.empty()) return false;
    std::string prefExt;
    help::windows::wchar_to_utf8(preferences.files.extension.c_str(),
                                 (int)preferences.files.extension.size(), prefExt);
    if (!prefExt.empty() && prefExt[0] == '.') prefExt.erase(0, 1);
    for (char& c : prefExt) c = (char)tolower((unsigned char)c);
    return !prefExt.empty() && prefExt == extLower;
}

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
    set(2, "Hash",         cmdHash);
    set(3, "Convert",      cmdConvert);
    set(4, "---",          nullptr);
    set(5, "Encrypt File", cmdEncryptFile);
    set(6, "Decrypt File", cmdDecryptFile);
    set(7, "Preferences",  cmdPreferences);
    set(8, "About",        cmdAbout);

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
    switch (notifyCode->nmhdr.code) {

    case NPPN_SHUTDOWN:
        saveConfig();
        break;

    // ── decrypt-on-open for *.nppcrypt files (port of the Windows flow) ──
    case NPPN_FILEOPENED:
    {
        try {
            std::string path, filename, ext;
            if (!bufferPathParts(notifyCode->nmhdr.idFrom, path, filename, ext)) break;
            if (!isCryptFileExt(ext)) break;

            nppData._sendMessage(nppData._nppHandle, NPPM_SWITCHTOFILE, 0, (intptr_t)path.c_str());
            uintptr_t sci = help::scintilla::getCurrent();

            intptr_t data_length = nppData._sendMessage(sci, SCI_GETLENGTH, 0, 0);
            if (data_length <= 0) { throwInfo(file_empty); }
            const nppcrypt::byte* pData =
                (const nppcrypt::byte*)nppData._sendMessage(sci, SCI_GETCHARACTERPOINTER, 0, 0);
            if (!pData) { throwError(no_scintilla_pointer); }

            CryptInfo          crypt;
            nppcrypt::InitData initdata;
            CryptHeaderReader  header(crypt.hmac);
            if (!header.parse(crypt.options, initdata, pData, (size_t)data_length)) {
                throwInvalid(missing_header);
            }

            if (crypt.hmac.enable) {
                if (crypt.hmac.keypreset_id < 0) {
                    nppcrypt::secure_string key;
                    if (!runAuthDialog(key)) break;
                    crypt.hmac.hash.key.set(key.c_str(), key.size(), nppcrypt::Encoding::ascii);
                    if (!header.checkHMAC()) { throwInfo(hmac_auth_failed); }
                } else {
                    if (crypt.hmac.keypreset_id >= (int)preferences.getKeyNum()) {
                        throwInvalid(invalid_keypreset_id);
                    }
                    crypt.hmac.hash.key.set(preferences.getKey(crypt.hmac.keypreset_id), 16);
                    if (!header.checkHMAC()) { throwInfo(hmac_auth_failed); }
                }
            }

            @autoreleasepool {
                if (runCryptDialog(true, &crypt, &initdata.iv, NS(filename.c_str()), false)) {
                    std::basic_string<nppcrypt::byte> buffer;
                    nppcrypt::decrypt(header.getEncrypted(), header.getEncryptedLength(),
                                      buffer, crypt.options, crypt.password, initdata);
                    nppData._sendMessage(sci, SCI_CLEARALL, 0, 0);
                    nppData._sendMessage(sci, SCI_APPENDTEXT, buffer.size(), (intptr_t)buffer.data());
                    nppData._sendMessage(sci, SCI_GOTOPOS, 0, 0);
                    nppData._sendMessage(sci, SCI_EMPTYUNDOBUFFER, 0, 0);
                    nppData._sendMessage(sci, SCI_SETSAVEPOINT, 0, 0);
                    crypt_files[path] = crypt;
                }
            }
        }
        catch (ExcInfo& exc) { if (exc.getID() != ExcInfo::ID::file_empty) alertInfo(exc.what(), exc.getURLCaption(), exc.getURL()); }
        catch (...)          { reportException(); }
        break;
    }

    // ── re-encrypt the buffer right before the host writes it to disk ──
    case NPPN_FILEBEFORESAVE:
    {
        try {
            std::string path, filename, ext;
            if (!bufferPathParts(notifyCode->nmhdr.idFrom, path, filename, ext)) break;
            if (!isCryptFileExt(ext)) break;

            cryptfilemap::iterator fiter = crypt_files.find(path);
            bool old_encryption_available = (fiter != crypt_files.end());
            CryptInfo& crypt = old_encryption_available ? fiter->second : current.crypt;

            nppData._sendMessage(nppData._nppHandle, NPPM_SWITCHTOFILE, 0, (intptr_t)path.c_str());
            uintptr_t sci = help::scintilla::getCurrent();

            last_known_first_line = nppData._sendMessage(sci, SCI_GETFIRSTVISIBLELINE, 0, 0);
            last_known_pos        = nppData._sendMessage(sci, SCI_GETCURRENTPOS, 0, 0);
            last_known_anchor     = nppData._sendMessage(sci, SCI_GETANCHOR, 0, 0);

            intptr_t data_length = nppData._sendMessage(sci, SCI_GETLENGTH, 0, 0);
            if (data_length <= 0) { throwInfo(file_empty); }
            const nppcrypt::byte* pData =
                (const nppcrypt::byte*)nppData._sendMessage(sci, SCI_GETCHARACTERPOINTER, 0, 0);
            if (!pData) { throwError(no_scintilla_pointer); }

            nppcrypt::InitData initdata;
            CryptHeaderWriter  header(crypt.hmac);
            std::basic_string<nppcrypt::byte> buffer;
            bool autoencrypt = false;
            crypt_file_cursave = NppCryptFileSave::DEFAULT;

            if (old_encryption_available) {
                if (preferences.files.askonsave) {
                    @autoreleasepool {
                        NSString* shortName = (filename.size() > 32)
                            ? [NS(filename.substr(0, 32).c_str()) stringByAppendingString:@"…"]
                            : NS(filename.c_str());
                        NSAlert* a = [[NSAlert alloc] init];
                        a.messageText = @"nppcrypt";
                        a.informativeText = [NSString stringWithFormat:
                            @"Change encryption of %@?", shortName];
                        [a addButtonWithTitle:@"Yes"];
                        [a addButtonWithTitle:@"No"];
                        if ([a runModal] != NSAlertFirstButtonReturn) autoencrypt = true;
                    }
                } else {
                    autoencrypt = true;
                }
            }
            if (!autoencrypt) {
                bool ok;
                @autoreleasepool {
                    ok = runCryptDialog(false, &crypt, &initdata.iv, NS(filename.c_str()), false);
                }
                if (!ok) {
                    if (old_encryption_available) {
                        crypt = fiter->second;
                        crypt_file_cursave = NppCryptFileSave::OLD_ENCRYPTION;
                    } else {
                        crypt_file_cursave = NppCryptFileSave::NO_ENCRYPTION;
                        break;   // saved WITHOUT encryption; FILESAVED alerts
                    }
                }
            }

            nppcrypt::encrypt(pData, (size_t)data_length, buffer, crypt.options,
                              crypt.password, initdata);
            header.create(crypt.options, initdata, &buffer[0], buffer.size());
            if (!old_encryption_available) crypt_files[path] = crypt;

            nppData._sendMessage(sci, SCI_BEGINUNDOACTION, 0, 0);
            nppData._sendMessage(sci, SCI_CLEARALL, 0, 0);
            nppData._sendMessage(sci, SCI_APPENDTEXT, header.size(), (intptr_t)header.c_str());
            nppData._sendMessage(sci, SCI_APPENDTEXT, buffer.size(), (intptr_t)buffer.data());
            nppData._sendMessage(sci, SCI_ENDUNDOACTION, 0, 0);
        }
        catch (ExcInfo& exc) { if (exc.getID() != ExcInfo::ID::file_empty) alertInfo(exc.what(), exc.getURLCaption(), exc.getURL()); }
        catch (...)          { reportException(); }
        break;
    }

    // ── after the write: restore the plaintext view (single undo) ──
    case NPPN_FILESAVED:
    {
        try {
            std::string path, filename, ext;
            if (!bufferPathParts(notifyCode->nmhdr.idFrom, path, filename, ext)) break;
            if (!isCryptFileExt(ext)) break;

            if (crypt_file_cursave != NppCryptFileSave::NO_ENCRYPTION) {
                uintptr_t sci = help::scintilla::getCurrent();
                nppData._sendMessage(sci, SCI_UNDO, 0, 0);
                nppData._sendMessage(sci, SCI_SETANCHOR, (uintptr_t)last_known_anchor, 0);
                nppData._sendMessage(sci, SCI_SETCURRENTPOS, (uintptr_t)last_known_pos, 0);
                nppData._sendMessage(sci, SCI_SETFIRSTVISIBLELINE, (uintptr_t)last_known_first_line, 0);
                nppData._sendMessage(sci, SCI_EMPTYUNDOBUFFER, 0, 0);
                nppData._sendMessage(sci, SCI_SETSAVEPOINT, 0, 0);
            }
            if (crypt_file_cursave == NppCryptFileSave::OLD_ENCRYPTION) {
                alertInfo("The file was saved using the old encryption!");
            } else if (crypt_file_cursave == NppCryptFileSave::NO_ENCRYPTION) {
                alertError("The file was saved without encryption!");
            }
            crypt_file_cursave = NppCryptFileSave::DEFAULT;
        }
        catch (...) { reportException(); }
        break;
    }

    case NPPN_FILEBEFORECLOSE:
    {
        std::string path, filename, ext;
        if (bufferPathParts(notifyCode->nmhdr.idFrom, path, filename, ext) &&
            isCryptFileExt(ext)) {
            crypt_files.erase(path);
        }
        break;
    }

    default:
        break;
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
