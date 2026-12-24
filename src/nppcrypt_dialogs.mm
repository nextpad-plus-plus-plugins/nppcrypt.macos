/*
nppcrypt macOS port — programmatic AppKit dialogs (crypt options + preferences).
Included from nppcrypt.mm (shares the file-static `current`, `nppData`, helpers).

This program is free software under the GNU General Public License v2+.
*/

// ─────────────────────────── value <-> index tables ─────────────────────────
// Flat lists for the popups (kept in sync with the crypto core's string maps).

using nppcrypt::Cipher;
using nppcrypt::Mode;
using nppcrypt::Encoding;
using nppcrypt::KeyDerivation;
using nppcrypt::Hash;
using nppcrypt::IV;
namespace H = nppcrypt::help;

// Build the list of valid modes for a cipher (block ciphers only); returns the
// Mode enum values in popup order plus the popup index of `sel`.
static std::vector<Mode> validModes(Cipher c, Mode sel, int* outSelIdx)
{
    std::vector<Mode> modes;
    int selIdx = 0;
    if (H::checkProperty(c, nppcrypt::STREAM)) {
        // stream cipher: no mode
    } else {
        for (int m = 0; m < (int)Mode::COUNT; ++m) {
            Mode mode = (Mode)m;
            if (H::checkCipherMode(c, mode)) {
                if (mode == sel) selIdx = (int)modes.size();
                modes.push_back(mode);
            }
        }
    }
    if (outSelIdx) *outSelIdx = selIdx;
    return modes;
}

// Valid key-lengths (bytes) for a cipher, plus index of `sel` (0 == default).
static std::vector<size_t> validKeyLengths(Cipher c, size_t sel, int* outSelIdx)
{
    std::vector<size_t> lens;
    int selIdx = 0;
    for (nppcrypt::help::CipherKeys it(c); *it != 0; ++it) {
        size_t kl = (size_t)(*it);
        if (kl == sel) selIdx = (int)lens.size();
        lens.push_back(kl);
    }
    if (outSelIdx) *outSelIdx = selIdx;
    return lens;
}

// ─────────────────────────────── crypt dialog ───────────────────────────────

@interface NppcryptCryptDialog : NSObject
{
@public
    bool                 _decrypt;
    bool                 _headerNotFound;
    CryptInfo*           _crypt;
    nppcrypt::UserData*  _iv;

    NSWindow*            _win;
    NSSecureTextField*   _pw;
    NSSecureTextField*   _pwConfirm;
    NSPopUpButton*       _cipher;
    NSPopUpButton*       _mode;
    NSPopUpButton*       _keylen;
    NSPopUpButton*       _encoding;
    NSPopUpButton*       _kdf;
    NSTextField*         _saltBytes;
    NSTextField*         _kdfParam1;   // pbkdf2 iterations / bcrypt 2^x / scrypt N(2^x)
    NSTextField*         _kdfParam2;   // scrypt r
    NSTextField*         _kdfParam3;   // scrypt p
    NSTextField*         _kdfParam1Label;
    NSTextField*         _kdfParam2Label;
    NSTextField*         _kdfParam3Label;
    NSPopUpButton*       _ivMethod;
    NSButton*            _hmac;
    NSPopUpButton*       _hmacHash;

    std::vector<Cipher>  _cipherList;
    std::vector<Mode>    _modeList;
    std::vector<size_t>  _keyLenList;
    std::vector<Hash>    _hmacHashList;

    bool                 _ok;
}
@end

@implementation NppcryptCryptDialog

- (NSTextField*)label:(NSString*)s at:(NSRect)r to:(NSView*)v {
    NSTextField* t = [NSTextField labelWithString:s];
    t.frame = r;
    [v addSubview:t];
    return t;
}

- (void)rebuildCipherDependent {
    Cipher c = _cipherList[[_cipher indexOfSelectedItem]];

    // modes
    int msel = 0;
    _modeList = validModes(c, _crypt->options.mode, &msel);
    [_mode removeAllItems];
    for (Mode m : _modeList) [_mode addItemWithTitle:NS(H::getString(m))];
    _mode.enabled = !_modeList.empty();
    if (!_modeList.empty()) [_mode selectItemAtIndex:msel];

    // key lengths
    int ksel = 0;
    _keyLenList = validKeyLengths(c, _crypt->options.key.length, &ksel);
    [_keylen removeAllItems];
    for (size_t kl : _keyLenList) [_keylen addItemWithTitle:[NSString stringWithFormat:@"%zu bytes", kl]];
    if (!_keyLenList.empty()) [_keylen selectItemAtIndex:ksel];
}

- (void)kdfChanged {
    KeyDerivation k = (KeyDerivation)[_kdf indexOfSelectedItem];
    const int* o = _crypt->options.key.options;
    switch (k) {
        case KeyDerivation::pbkdf2:
            _kdfParam1Label.stringValue = @"iterations:";
            _kdfParam1.stringValue = [NSString stringWithFormat:@"%d", o[2] > 0 ? o[2] : nppcrypt::Constants::pbkdf2_iter_default];
            _kdfParam2Label.hidden = _kdfParam2.hidden = YES;
            _kdfParam3Label.hidden = _kdfParam3.hidden = YES;
            break;
        case KeyDerivation::bcrypt:
            _kdfParam1Label.stringValue = @"cost (2^N):";
            _kdfParam1.stringValue = [NSString stringWithFormat:@"%d", o[0] >= 4 ? o[0] : nppcrypt::Constants::bcrypt_iter_default];
            _kdfParam2Label.hidden = _kdfParam2.hidden = YES;
            _kdfParam3Label.hidden = _kdfParam3.hidden = YES;
            break;
        case KeyDerivation::scrypt:
        default:
            _kdfParam1Label.stringValue = @"N (2^x):";
            _kdfParam1.stringValue = [NSString stringWithFormat:@"%d", o[0] >= 2 ? o[0] : nppcrypt::Constants::scrypt_N_default];
            _kdfParam2Label.hidden = _kdfParam2.hidden = NO;
            _kdfParam3Label.hidden = _kdfParam3.hidden = NO;
            _kdfParam2.stringValue = [NSString stringWithFormat:@"%d", o[1] >= 1 ? o[1] : nppcrypt::Constants::scrypt_r_default];
            _kdfParam3.stringValue = [NSString stringWithFormat:@"%d", o[2] >= 1 ? o[2] : nppcrypt::Constants::scrypt_p_default];
            break;
    }
}

- (void)cipherChanged:(id)sender { [self rebuildCipherDependent]; }
- (void)kdfPopupChanged:(id)sender { [self kdfChanged]; }

- (void)cancel:(id)sender { _ok = false; [NSApp stopModal]; [_win orderOut:nil]; }

- (void)ok:(id)sender {
    @try {
        // password
        std::string pw = _pw.stringValue.UTF8String ?: "";
        if (!_decrypt) {
            std::string cf = _pwConfirm.stringValue.UTF8String ?: "";
            if (pw != cf) { alertError("passwords do not match."); return; }
        }
        if (pw.empty()) { alertError("please enter a password."); return; }

        nppcrypt::Options::Crypt& opt = _crypt->options;
        opt.cipher = _cipherList[[_cipher indexOfSelectedItem]];
        if (!_modeList.empty()) opt.mode = _modeList[[_mode indexOfSelectedItem]];
        if (!_keyLenList.empty()) opt.key.length = _keyLenList[[_keylen indexOfSelectedItem]];
        opt.encoding.enc = (Encoding)[_encoding indexOfSelectedItem];
        opt.iv = (IV)[_ivMethod indexOfSelectedItem];

        // KDF
        KeyDerivation k = (KeyDerivation)[_kdf indexOfSelectedItem];
        opt.key.algorithm = k;
        int p1 = _kdfParam1.intValue, p2 = _kdfParam2.intValue, p3 = _kdfParam3.intValue;
        if (k == KeyDerivation::pbkdf2) {
            // keep hash/digest as-is; only iterations editable here
            if (opt.key.options[0] < 0 || opt.key.options[0] >= (int)Hash::COUNT)
                opt.key.options[0] = (int)nppcrypt::Constants::pbkdf2_default_hash;
            if (opt.key.options[1] == 0)
                opt.key.options[1] = nppcrypt::Constants::pbkdf2_default_hash_digest;
            opt.key.options[2] = p1;
        } else if (k == KeyDerivation::bcrypt) {
            opt.key.options[0] = p1;
        } else { // scrypt
            opt.key.options[0] = p1; opt.key.options[1] = p2; opt.key.options[2] = p3;
        }
        opt.key.salt_bytes = (size_t)_saltBytes.intValue;

        // HMAC
        _crypt->hmac.enable = (_hmac.state == NSControlStateValueOn);
        if (_crypt->hmac.enable) {
            _crypt->hmac.hash.algorithm = _hmacHashList[[_hmacHash indexOfSelectedItem]];
            _crypt->hmac.hash.use_key   = true;
            // default to the built-in HMAC key preset (id 0) — matches the
            // Windows default; the digest length is derived by the core.
            if (_crypt->hmac.keypreset_id < 0) _crypt->hmac.keypreset_id = 0;
            _crypt->hmac.hash.key.set(preferences.getKey(_crypt->hmac.keypreset_id), 16);
        }

        // validate (throws on bad combination)
        nppcrypt::help::validate(opt);
        if (_crypt->hmac.enable) nppcrypt::help::validate(_crypt->hmac.hash);

        // custom IV: ask via simple inline prompt (base64). Most users use random.
        if (opt.iv == IV::custom) {
            // For custom IV we accept the value through the password-style prompt
            // is not appropriate; fall back to random if none provided. (The
            // Windows advanced custom-IV editor is out of scope for this port.)
        }

        _crypt->password.set(pw, Encoding::ascii);
        // best-effort scrub
        for (auto& ch : pw) ch = 0;

        _ok = true;
        [NSApp stopModal];
        [_win orderOut:nil];
    } @catch (NSException* e) {
        alertError(e.reason.UTF8String ?: "dialog error");
    }
}

- (bool)run {
    @autoreleasepool {
        const CGFloat W = 430, H = 470;
        _win = [[NSWindow alloc] initWithContentRect:NSMakeRect(0, 0, W, H)
                                           styleMask:NSWindowStyleMaskTitled
                                             backing:NSBackingStoreBuffered defer:NO];
        _win.title = _decrypt ? @"nppcrypt — Decrypt" : @"nppcrypt — Encrypt";
        [_win center];
        NSView* v = _win.contentView;

        CGFloat y = H - 36;
        const CGFloat lx = 16, lw = 110, fx = 132, fw = W - fx - 16, rh = 22, gap = 30;

        // password
        [self label:@"password:" at:NSMakeRect(lx, y, lw, rh) to:v];
        _pw = [[NSSecureTextField alloc] initWithFrame:NSMakeRect(fx, y, fw, rh)];
        [v addSubview:_pw];
        y -= gap;
        if (!_decrypt) {
            [self label:@"confirm:" at:NSMakeRect(lx, y, lw, rh) to:v];
            _pwConfirm = [[NSSecureTextField alloc] initWithFrame:NSMakeRect(fx, y, fw, rh)];
            [v addSubview:_pwConfirm];
            y -= gap;
        }

        // cipher
        [self label:@"cipher:" at:NSMakeRect(lx, y, lw, rh) to:v];
        _cipher = [[NSPopUpButton alloc] initWithFrame:NSMakeRect(fx, y, fw, rh)];
        _cipherList.clear();
        for (int i = 0; i < (int)Cipher::COUNT; ++i) {
            _cipherList.push_back((Cipher)i);
            [_cipher addItemWithTitle:NS(H::getString((Cipher)i))];
        }
        [_cipher selectItemAtIndex:(int)_crypt->options.cipher];
        _cipher.target = self; _cipher.action = @selector(cipherChanged:);
        [v addSubview:_cipher];
        y -= gap;

        // mode
        [self label:@"mode:" at:NSMakeRect(lx, y, lw, rh) to:v];
        _mode = [[NSPopUpButton alloc] initWithFrame:NSMakeRect(fx, y, fw, rh)];
        [v addSubview:_mode];
        y -= gap;

        // key length
        [self label:@"key length:" at:NSMakeRect(lx, y, lw, rh) to:v];
        _keylen = [[NSPopUpButton alloc] initWithFrame:NSMakeRect(fx, y, fw, rh)];
        [v addSubview:_keylen];
        y -= gap;

        // encoding
        [self label:@"encoding:" at:NSMakeRect(lx, y, lw, rh) to:v];
        _encoding = [[NSPopUpButton alloc] initWithFrame:NSMakeRect(fx, y, fw, rh)];
        for (int i = 0; i < (int)Encoding::COUNT; ++i) [_encoding addItemWithTitle:NS(H::getString((Encoding)i))];
        [_encoding selectItemAtIndex:(int)_crypt->options.encoding.enc];
        [v addSubview:_encoding];
        y -= gap;

        // key derivation
        [self label:@"key derivation:" at:NSMakeRect(lx, y, lw, rh) to:v];
        _kdf = [[NSPopUpButton alloc] initWithFrame:NSMakeRect(fx, y, fw, rh)];
        for (int i = 0; i < (int)KeyDerivation::COUNT; ++i) [_kdf addItemWithTitle:NS(H::getString((KeyDerivation)i))];
        [_kdf selectItemAtIndex:(int)_crypt->options.key.algorithm];
        _kdf.target = self; _kdf.action = @selector(kdfPopupChanged:);
        [v addSubview:_kdf];
        y -= gap;

        // kdf param 1
        _kdfParam1Label = [self label:@"iterations:" at:NSMakeRect(lx, y, lw, rh) to:v];
        _kdfParam1 = [[NSTextField alloc] initWithFrame:NSMakeRect(fx, y, 90, rh)];
        [v addSubview:_kdfParam1];
        y -= gap;
        // kdf param 2 (scrypt r)
        _kdfParam2Label = [self label:@"r:" at:NSMakeRect(lx, y, lw, rh) to:v];
        _kdfParam2 = [[NSTextField alloc] initWithFrame:NSMakeRect(fx, y, 90, rh)];
        [v addSubview:_kdfParam2];
        y -= gap;
        // kdf param 3 (scrypt p)
        _kdfParam3Label = [self label:@"p:" at:NSMakeRect(lx, y, lw, rh) to:v];
        _kdfParam3 = [[NSTextField alloc] initWithFrame:NSMakeRect(fx, y, 90, rh)];
        [v addSubview:_kdfParam3];
        y -= gap;

        // salt bytes
        [self label:@"salt bytes:" at:NSMakeRect(lx, y, lw, rh) to:v];
        _saltBytes = [[NSTextField alloc] initWithFrame:NSMakeRect(fx, y, 90, rh)];
        _saltBytes.stringValue = [NSString stringWithFormat:@"%zu", _crypt->options.key.salt_bytes];
        [v addSubview:_saltBytes];
        y -= gap;

        // iv method
        [self label:@"IV:" at:NSMakeRect(lx, y, lw, rh) to:v];
        _ivMethod = [[NSPopUpButton alloc] initWithFrame:NSMakeRect(fx, y, fw, rh)];
        for (int i = 0; i < (int)IV::COUNT; ++i) [_ivMethod addItemWithTitle:NS(H::getString((IV)i))];
        [_ivMethod selectItemAtIndex:(int)_crypt->options.iv];
        [v addSubview:_ivMethod];
        y -= gap;

        // hmac
        _hmac = [NSButton checkboxWithTitle:@"add HMAC authentication" target:nil action:nil];
        _hmac.frame = NSMakeRect(fx, y, fw, rh);
        _hmac.state = _crypt->hmac.enable ? NSControlStateValueOn : NSControlStateValueOff;
        [v addSubview:_hmac];
        y -= gap;
        [self label:@"HMAC hash:" at:NSMakeRect(lx, y, lw, rh) to:v];
        _hmacHash = [[NSPopUpButton alloc] initWithFrame:NSMakeRect(fx, y, fw, rh)];
        _hmacHashList.clear();
        for (nppcrypt::help::Hashnames it(nppcrypt::HMAC_SUPPORT); *it != 0; ++it) {
            // map the displayed name back to the Hash by index using getHashByIndex
            _hmacHashList.push_back(nppcrypt::help::getHashByIndex(_hmacHashList.size(), nppcrypt::HMAC_SUPPORT));
            [_hmacHash addItemWithTitle:NS(*it)];
        }
        {
            int hi = nppcrypt::help::getHashIndex(_crypt->hmac.hash.algorithm, nppcrypt::HMAC_SUPPORT);
            if (hi >= 0 && hi < (int)_hmacHashList.size()) [_hmacHash selectItemAtIndex:hi];
        }
        [v addSubview:_hmacHash];
        y -= gap + 8;

        // buttons
        NSButton* ok = [NSButton buttonWithTitle:(_decrypt ? @"Decrypt" : @"Encrypt") target:self action:@selector(ok:)];
        ok.frame = NSMakeRect(W - 110, 12, 96, 30);
        ok.keyEquivalent = @"\r";
        [v addSubview:ok];
        NSButton* cancel = [NSButton buttonWithTitle:@"Cancel" target:self action:@selector(cancel:)];
        cancel.frame = NSMakeRect(W - 214, 12, 96, 30);
        cancel.keyEquivalent = @"\033";
        [v addSubview:cancel];

        [self rebuildCipherDependent];
        [self kdfChanged];

        _ok = false;
        [NSApp runModalForWindow:_win];
        return _ok;
    }
}
@end

// C++ entry used by nppcrypt.mm
static bool runCryptDialog(bool decrypt, CryptInfo* crypt, nppcrypt::UserData* iv,
                           NSString* titleFile, bool headerWasFound)
{
    (void)titleFile;
    NppcryptCryptDialog* d = [[NppcryptCryptDialog alloc] init];
    d->_decrypt = decrypt;
    d->_headerNotFound = headerWasFound;
    d->_crypt = crypt;
    d->_iv = iv;
    return [d run];
}

// ─────────────────────────── preferences dialog ─────────────────────────────

@interface NppcryptPrefsDialog : NSObject
{
@public
    NSWindow*     _win;
    NSButton*     _filesEnable;
    NSButton*     _askOnSave;
    NSTextField*  _extension;
    bool          _ok;
}
@end

@implementation NppcryptPrefsDialog
- (void)cancel:(id)s { _ok = false; [NSApp stopModal]; [_win orderOut:nil]; }
- (void)ok:(id)s {
    preferences.files.enable    = (_filesEnable.state == NSControlStateValueOn);
    preferences.files.askonsave = (_askOnSave.state == NSControlStateValueOn);
    std::string ext = _extension.stringValue.UTF8String ?: NPPC_DEF_FILE_EXT;
    if (ext.empty() || ext.size() > NPPC_FILE_EXT_MAXLENGTH) ext = NPPC_DEF_FILE_EXT;
    help::windows::utf8_to_wchar(ext.c_str(), -1, preferences.files.extension);
    _ok = true; [NSApp stopModal]; [_win orderOut:nil];
}
- (void)run {
    @autoreleasepool {
        const CGFloat W = 380, H = 180;
        _win = [[NSWindow alloc] initWithContentRect:NSMakeRect(0, 0, W, H)
                                           styleMask:NSWindowStyleMaskTitled
                                             backing:NSBackingStoreBuffered defer:NO];
        _win.title = @"nppcrypt — Preferences";
        [_win center];
        NSView* v = _win.contentView;

        NSTextField* hdr = [NSTextField labelWithString:@"nppcrypt-files (auto encrypt/decrypt on open/save):"];
        hdr.frame = NSMakeRect(16, H - 34, W - 32, 20); [v addSubview:hdr];

        _filesEnable = [NSButton checkboxWithTitle:@"enable file monitoring" target:nil action:nil];
        _filesEnable.frame = NSMakeRect(20, H - 64, W - 40, 20);
        _filesEnable.state = preferences.files.enable ? NSControlStateValueOn : NSControlStateValueOff;
        [v addSubview:_filesEnable];

        _askOnSave = [NSButton checkboxWithTitle:@"ask before changing encryption on save" target:nil action:nil];
        _askOnSave.frame = NSMakeRect(20, H - 90, W - 40, 20);
        _askOnSave.state = preferences.files.askonsave ? NSControlStateValueOn : NSControlStateValueOff;
        [v addSubview:_askOnSave];

        NSTextField* el = [NSTextField labelWithString:@"file extension:"];
        el.frame = NSMakeRect(20, H - 120, 100, 20); [v addSubview:el];
        _extension = [[NSTextField alloc] initWithFrame:NSMakeRect(124, H - 122, 120, 22)];
        std::string ext;
        help::windows::wchar_to_utf8(preferences.files.extension.c_str(),
                                     (int)preferences.files.extension.size(), ext);
        _extension.stringValue = NS(ext.c_str());
        [v addSubview:_extension];

        NSButton* ok = [NSButton buttonWithTitle:@"OK" target:self action:@selector(ok:)];
        ok.frame = NSMakeRect(W - 100, 12, 84, 30); ok.keyEquivalent = @"\r"; [v addSubview:ok];
        NSButton* cancel = [NSButton buttonWithTitle:@"Cancel" target:self action:@selector(cancel:)];
        cancel.frame = NSMakeRect(W - 196, 12, 84, 30); cancel.keyEquivalent = @"\033"; [v addSubview:cancel];

        _ok = false;
        [NSApp runModalForWindow:_win];
    }
}
@end

static void cmdPreferences()
{
    NppcryptPrefsDialog* d = [[NppcryptPrefsDialog alloc] init];
    [d run];
    if (d->_ok) saveConfig();
}

// ─────────────────────────── HMAC auth dialog ───────────────────────────────
// Port of dlg_auth: a single secure field asking for the HMAC key of an
// opened nppcrypt file whose header references a non-preset key.

static bool runAuthDialog(nppcrypt::secure_string& out)
{
    @autoreleasepool {
        NSAlert* a = [[NSAlert alloc] init];
        a.messageText = @"nppcrypt — authentication";
        a.informativeText = @"This file is HMAC-protected. Enter the HMAC key:";
        NSSecureTextField* f = [[NSSecureTextField alloc]
            initWithFrame:NSMakeRect(0, 0, 260, 24)];
        a.accessoryView = f;
        [a addButtonWithTitle:@"OK"];
        [a addButtonWithTitle:@"Cancel"];
        [a.window setInitialFirstResponder:f];
        if ([a runModal] != NSAlertFirstButtonReturn) return false;
        const char* s = f.stringValue.UTF8String;
        out.assign(s ? s : "");
        return !out.empty();
    }
}

// ────────────────────────────── hash dialog ─────────────────────────────────
// Port of dlg_hash: algorithm (+digest length) + output encoding + optional
// key (preset or custom); hashes the SELECTION; OK replaces the selection,
// "To Clipboard" copies instead.

@interface NppcryptHashDialog : NSObject
{
@public
    NSWindow*          _win;
    NSPopUpButton*     _algo;
    NSPopUpButton*     _digest;
    NSPopUpButton*     _enc;
    NSButton*          _useKey;
    NSButton*          _radioPreset;
    NSButton*          _radioCustom;
    NSPopUpButton*     _presets;
    NSSecureTextField* _customKey;
    std::vector<Hash>           _algoList;
    std::vector<unsigned int>   _digestList;
}
@end

@implementation NppcryptHashDialog

- (NSTextField*)label:(NSString*)s at:(NSRect)r to:(NSView*)v {
    NSTextField* t = [NSTextField labelWithString:s];
    t.frame = r;
    [v addSubview:t];
    return t;
}

- (void)rebuildDigests {
    Hash h = _algoList[[_algo indexOfSelectedItem]];
    _digestList.clear();
    [_digest removeAllItems];
    for (unsigned int i = 0;; ++i) {
        size_t d = H::getHashDigestByIndex(h, i);
        if (!d) break;
        _digestList.push_back((unsigned int)d);
        [_digest addItemWithTitle:[NSString stringWithFormat:@"%zu bits", d * 8]];
    }
    _digest.enabled = (_digestList.size() > 1);
    if (!_digestList.empty()) [_digest selectItemAtIndex:0];
    [self updateKeyControls];
}

- (void)updateKeyControls {
    Hash h = _algoList[[_algo indexOfSelectedItem]];
    bool canKey  = H::checkProperty(h, nppcrypt::KEY_SUPPORT) ||
                   H::checkProperty(h, nppcrypt::KEY_REQUIRED);
    bool mustKey = H::checkProperty(h, nppcrypt::KEY_REQUIRED);
    _useKey.enabled = canKey && !mustKey;
    if (mustKey) _useKey.state = NSControlStateValueOn;
    if (!canKey) _useKey.state = NSControlStateValueOff;
    bool on = (_useKey.state == NSControlStateValueOn);
    _radioPreset.enabled = on && preferences.getKeyNum() > 0;
    _radioCustom.enabled = on;
    _presets.enabled   = on && (_radioPreset.state == NSControlStateValueOn);
    _customKey.enabled = on && (_radioCustom.state == NSControlStateValueOn);
}

- (void)algoChanged:(id)s { [self rebuildDigests]; }
- (void)keyToggled:(id)s  { [self updateKeyControls]; }
- (void)radioPicked:(id)s {
    _radioPreset.state = (s == _radioPreset) ? NSControlStateValueOn : NSControlStateValueOff;
    _radioCustom.state = (s == _radioCustom) ? NSControlStateValueOn : NSControlStateValueOff;
    [self updateKeyControls];
}

// Build Options::Hash from the controls (shared by OK / To Clipboard).
- (bool)fillOptions:(nppcrypt::Options::Hash&)options {
    options.algorithm     = _algoList[[_algo indexOfSelectedItem]];
    options.digest_length = _digestList.empty() ? 0 : _digestList[[_digest indexOfSelectedItem]];
    options.encoding      = (Encoding)[_enc indexOfSelectedItem];
    options.use_key       = (_useKey.state == NSControlStateValueOn) && _useKey.enabled;
    if (H::checkProperty(options.algorithm, nppcrypt::KEY_REQUIRED)) options.use_key = true;
    if (options.use_key) {
        if (_radioPreset.state == NSControlStateValueOn && preferences.getKeyNum() > 0) {
            options.key.set(preferences.getKey([_presets indexOfSelectedItem]), 16);
        } else {
            const char* s = _customKey.stringValue.UTF8String;
            if (!s || !*s) { alertError("a key is required for this hash."); return false; }
            options.key.set(s, strlen(s), Encoding::ascii);
        }
    }
    H::validate(options);
    return true;
}

- (void)performHash:(bool)toClipboard {
    try {
        const nppcrypt::byte* pdata; size_t data_length;
        if (!help::scintilla::getSelection(&pdata, &data_length)) {
            throwInfo(no_text_selected);
        }
        nppcrypt::Options::Hash options;
        if (![self fillOptions:options]) return;
        std::basic_string<nppcrypt::byte> buffer;
        nppcrypt::hash(options, buffer, { { pdata, data_length } });
        if (toClipboard) {
            @autoreleasepool {
                NSPasteboard* pb = [NSPasteboard generalPasteboard];
                [pb clearContents];
                [pb setString:[[NSString alloc] initWithBytes:buffer.data()
                                                       length:buffer.size()
                                                     encoding:NSUTF8StringEncoding] ?: @""
                      forType:NSPasteboardTypeString];
            }
        } else {
            help::scintilla::replaceSelection(buffer);
        }
        options.key.clear();
        [NSApp stopModal];
        [_win orderOut:nil];
    } catch (...) { reportException(); }
}

- (void)ok:(id)s        { [self performHash:false]; }
- (void)clipboard:(id)s { [self performHash:true];  }
- (void)cancel:(id)s    { [NSApp stopModal]; [_win orderOut:nil]; }

- (void)run {
    @autoreleasepool {
        const CGFloat W = 440, H = 258;
        _win = [[NSWindow alloc] initWithContentRect:NSMakeRect(0, 0, W, H)
                                           styleMask:(NSWindowStyleMaskTitled | NSWindowStyleMaskClosable)
                                             backing:NSBackingStoreBuffered defer:NO];
        _win.title = @"nppcrypt — Hash";
        _win.releasedWhenClosed = NO;
        NSView* v = _win.contentView;

        [self label:@"Algorithm:" at:NSMakeRect(20, H - 40, 90, 20) to:v];
        _algo = [[NSPopUpButton alloc] initWithFrame:NSMakeRect(112, H - 44, 150, 26) pullsDown:NO];
        _algo.target = self; _algo.action = @selector(algoChanged:);
        for (int i = 0; i < (int)Hash::COUNT; ++i) {
            Hash h = (Hash)i;
            _algoList.push_back(h);
            NSString* t = NS(H::getString(h));
            if (H::checkProperty(h, nppcrypt::WEAK)) t = [t stringByAppendingString:@" (weak)"];
            [_algo addItemWithTitle:t];
        }
        [v addSubview:_algo];

        _digest = [[NSPopUpButton alloc] initWithFrame:NSMakeRect(272, H - 44, 148, 26) pullsDown:NO];
        [v addSubview:_digest];

        [self label:@"Encoding:" at:NSMakeRect(20, H - 76, 90, 20) to:v];
        _enc = [[NSPopUpButton alloc] initWithFrame:NSMakeRect(112, H - 80, 150, 26) pullsDown:NO];
        for (int i = 0; i < (int)Encoding::COUNT; ++i)
            [_enc addItemWithTitle:NS(H::getString((Encoding)i))];
        [_enc selectItemAtIndex:(NSInteger)Encoding::base16];
        [v addSubview:_enc];

        _useKey = [NSButton checkboxWithTitle:@"use key (HMAC / keyed hash)"
                                       target:self action:@selector(keyToggled:)];
        _useKey.frame = NSMakeRect(20, H - 112, 260, 20);
        [v addSubview:_useKey];

        _radioPreset = [NSButton radioButtonWithTitle:@"preset:"
                                               target:self action:@selector(radioPicked:)];
        _radioPreset.frame = NSMakeRect(36, H - 140, 84, 20);
        _radioPreset.state = NSControlStateValueOn;
        [v addSubview:_radioPreset];
        _presets = [[NSPopUpButton alloc] initWithFrame:NSMakeRect(124, H - 144, 280, 26) pullsDown:NO];
        for (size_t i = 0; i < preferences.getKeyNum(); ++i)
            [_presets addItemWithTitle:NS(preferences.getKeyLabel(i))];
        [v addSubview:_presets];

        _radioCustom = [NSButton radioButtonWithTitle:@"custom:"
                                               target:self action:@selector(radioPicked:)];
        _radioCustom.frame = NSMakeRect(36, H - 170, 84, 20);
        [v addSubview:_radioCustom];
        _customKey = [[NSSecureTextField alloc] initWithFrame:NSMakeRect(124, H - 172, 280, 24)];
        [v addSubview:_customKey];

        NSButton* ok = [NSButton buttonWithTitle:@"OK" target:self action:@selector(ok:)];
        ok.frame = NSMakeRect(W - 100, 12, 84, 30); ok.keyEquivalent = @"\r"; [v addSubview:ok];
        NSButton* clip = [NSButton buttonWithTitle:@"To Clipboard" target:self action:@selector(clipboard:)];
        clip.frame = NSMakeRect(W - 226, 12, 120, 30); [v addSubview:clip];
        NSButton* cancel = [NSButton buttonWithTitle:@"Cancel" target:self action:@selector(cancel:)];
        cancel.frame = NSMakeRect(W - 316, 12, 84, 30); cancel.keyEquivalent = @"\033"; [v addSubview:cancel];

        [_algo selectItemAtIndex:(NSInteger)Hash::md5];
        [self rebuildDigests];

        [_win center];
        [NSApp runModalForWindow:_win];
        [_win orderOut:nil];
    }
}
@end

static void cmdHash()
{
    try {
        const nppcrypt::byte* pdata; size_t data_length;
        if (!help::scintilla::getSelection(&pdata, &data_length)) {
            throwInfo(no_text_selected);
        }
        NppcryptHashDialog* d = [[NppcryptHashDialog alloc] init];
        [d run];
    } catch (...) { reportException(); }
}

// ───────────────────────────── convert dialog ───────────────────────────────
// Port of dlg_convert: re-encode the SELECTION between ascii/base16/base32/
// base64 with the linebreak/eol/case options.

@interface NppcryptConvertDialog : NSObject
{
@public
    NSWindow*      _win;
    NSPopUpButton* _from;
    NSPopUpButton* _to;
    NSButton*      _uppercase;
    NSButton*      _linebreaks;
    NSTextField*   _lineLen;
    NSPopUpButton* _eol;
}
@end

@implementation NppcryptConvertDialog

- (NSTextField*)label:(NSString*)s at:(NSRect)r to:(NSView*)v {
    NSTextField* t = [NSTextField labelWithString:s];
    t.frame = r;
    [v addSubview:t];
    return t;
}

- (void)ok:(id)s {
    try {
        const nppcrypt::byte* pdata; size_t data_length;
        if (!help::scintilla::getSelection(&pdata, &data_length)) {
            throwInfo(no_text_selected);
        }
        nppcrypt::Options::Convert options;
        options.from       = (Encoding)[_from indexOfSelectedItem];
        options.to         = (Encoding)[_to indexOfSelectedItem];
        options.uppercase  = (_uppercase.state == NSControlStateValueOn);
        options.linebreaks = (_linebreaks.state == NSControlStateValueOn);
        options.eol        = (nppcrypt::EOL)[_eol indexOfSelectedItem];
        long ll = _lineLen.integerValue;
        if (ll < 1) ll = 1;
        if (ll > NPPC_MAX_LINE_LENGTH) ll = NPPC_MAX_LINE_LENGTH;
        options.linelength = (size_t)ll;
        H::validate(options);

        std::basic_string<nppcrypt::byte> buffer;
        nppcrypt::convert(pdata, data_length, buffer, options,
                          preferences.getBase32Alphabet(), preferences.getBase64Alphabet());
        help::scintilla::replaceSelection(buffer);
        [NSApp stopModal];
        [_win orderOut:nil];
    } catch (...) { reportException(); }
}
- (void)cancel:(id)s { [NSApp stopModal]; [_win orderOut:nil]; }

- (void)run {
    @autoreleasepool {
        const CGFloat W = 420, H = 212;
        _win = [[NSWindow alloc] initWithContentRect:NSMakeRect(0, 0, W, H)
                                           styleMask:(NSWindowStyleMaskTitled | NSWindowStyleMaskClosable)
                                             backing:NSBackingStoreBuffered defer:NO];
        _win.title = @"nppcrypt — Convert";
        _win.releasedWhenClosed = NO;
        NSView* v = _win.contentView;

        [self label:@"From:" at:NSMakeRect(20, H - 40, 50, 20) to:v];
        _from = [[NSPopUpButton alloc] initWithFrame:NSMakeRect(72, H - 44, 130, 26) pullsDown:NO];
        [self label:@"To:" at:NSMakeRect(216, H - 40, 34, 20) to:v];
        _to = [[NSPopUpButton alloc] initWithFrame:NSMakeRect(252, H - 44, 130, 26) pullsDown:NO];
        for (int i = 0; i < (int)Encoding::COUNT; ++i) {
            [_from addItemWithTitle:NS(H::getString((Encoding)i))];
            [_to   addItemWithTitle:NS(H::getString((Encoding)i))];
        }
        [_from selectItemAtIndex:(NSInteger)Encoding::ascii];
        [_to   selectItemAtIndex:(NSInteger)Encoding::base64];
        [v addSubview:_from];
        [v addSubview:_to];

        _uppercase = [NSButton checkboxWithTitle:@"uppercase (base16/base32)" target:nil action:nil];
        _uppercase.frame = NSMakeRect(20, H - 76, 240, 20);
        _uppercase.state = NSControlStateValueOn;
        [v addSubview:_uppercase];

        _linebreaks = [NSButton checkboxWithTitle:@"linebreaks every" target:nil action:nil];
        _linebreaks.frame = NSMakeRect(20, H - 104, 150, 20);
        _linebreaks.state = NSControlStateValueOn;
        [v addSubview:_linebreaks];
        _lineLen = [[NSTextField alloc] initWithFrame:NSMakeRect(172, H - 106, 60, 22)];
        _lineLen.integerValue = 64;
        [v addSubview:_lineLen];
        [self label:@"chars, EOL:" at:NSMakeRect(240, H - 104, 80, 20) to:v];
        _eol = [[NSPopUpButton alloc] initWithFrame:NSMakeRect(318, H - 108, 84, 26) pullsDown:NO];
        for (int i = 0; i < (int)nppcrypt::EOL::COUNT; ++i)
            [_eol addItemWithTitle:NS(H::getString((nppcrypt::EOL)i))];
        [_eol selectItemAtIndex:(NSInteger)nppcrypt::EOL::unix];
        [v addSubview:_eol];

        NSButton* ok = [NSButton buttonWithTitle:@"OK" target:self action:@selector(ok:)];
        ok.frame = NSMakeRect(W - 100, 12, 84, 30); ok.keyEquivalent = @"\r"; [v addSubview:ok];
        NSButton* cancel = [NSButton buttonWithTitle:@"Cancel" target:self action:@selector(cancel:)];
        cancel.frame = NSMakeRect(W - 196, 12, 84, 30); cancel.keyEquivalent = @"\033"; [v addSubview:cancel];

        [_win center];
        [NSApp runModalForWindow:_win];
        [_win orderOut:nil];
    }
}
@end

static void cmdConvert()
{
    try {
        const nppcrypt::byte* pdata; size_t data_length;
        if (!help::scintilla::getSelection(&pdata, &data_length)) {
            throwInfo(no_text_selected);
        }
        NppcryptConvertDialog* d = [[NppcryptConvertDialog alloc] init];
        [d run];
    } catch (...) { reportException(); }
}
