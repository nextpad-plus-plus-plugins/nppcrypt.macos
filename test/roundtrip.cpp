// Round-trip test for the macOS nppcrypt port.
// Exercises the SAME vendored crypto core + container header writer/reader that
// the plugin uses, proving encrypt->header->parse->decrypt recovers the input
// byte-for-byte, and prints the container header so its format can be eyeballed
// against the Windows plugin's "<nppcrypt version=1016 ...>" container.
//
// Build: see test/build_test.sh

#include <cstdio>
#include <cstring>
#include <string>
#include "crypt.h"
#include "cryptheader.h"
#include "crypt_help.h"

using namespace nppcrypt;

static int g_fail = 0;

static void check(bool ok, const char* what) {
    printf("  [%s] %s\n", ok ? "PASS" : "FAIL", what);
    if (!ok) g_fail = 1;
}

// One encrypt -> header -> parse -> decrypt cycle with the given options.
static void cycle(const char* name, Options::Crypt opt, bool withHmac)
{
    printf("\n=== %s ===\n", name);
    const char* plaintext = "The quick brown fox jumps over the lazy dog. 0123456789 — nppcrypt macOS round-trip.";
    size_t ptlen = strlen(plaintext);

    UserData password("correct horse battery staple", Encoding::ascii);

    // ----- encrypt -----
    InitData enc_init;
    std::basic_string<byte> cipherbuf;
    try {
        encrypt((const byte*)plaintext, ptlen, cipherbuf, opt, password, enc_init);
    } catch (std::exception& e) {
        printf("  encrypt threw: %s\n", e.what()); g_fail = 1; return;
    }
    check(!cipherbuf.empty(), "ciphertext produced");

    // ----- build container header (byte-compatible with Windows) -----
    CryptHeader::HMAC hmac;
    hmac.enable = withHmac;
    if (withHmac) {
        hmac.hash.algorithm = Hash::sha3;
        hmac.hash.use_key = true;
        hmac.hash.digest_length = 32;
        static const unsigned char key[16] = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16};
        hmac.hash.key.set(key, 16);
        hmac.keypreset_id = -1;
    }
    CryptHeaderWriter writer(hmac);
    std::basic_string<byte> full;
    try {
        writer.create(opt, enc_init, &cipherbuf[0], cipherbuf.size());
    } catch (std::exception& e) {
        printf("  header create threw: %s\n", e.what()); g_fail = 1; return;
    }
    // assemble: header + ciphertext (what the plugin writes to the buffer/file)
    std::basic_string<byte> container;
    container.assign((const byte*)writer.c_str(), writer.size());
    container.append(cipherbuf);

    check(container.compare(0, 9, (const byte*)"<nppcrypt", 9) == 0, "container starts with <nppcrypt magic");
    // print the header portion
    printf("  --- header ---\n  %.*s\n  --------------\n", (int)writer.size(), writer.c_str());

    // ----- parse header back -----
    Options::Crypt parsed_opt;
    InitData dec_init;
    CryptHeader::HMAC hmac2;
    hmac2.enable = withHmac;
    if (withHmac) {
        static const unsigned char key[16] = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16};
        hmac2.hash.key.set(key, 16);
    }
    CryptHeaderReader reader(hmac2);
    bool found = false;
    try {
        found = reader.parse(parsed_opt, dec_init, container.data(), container.size());
    } catch (std::exception& e) {
        printf("  parse threw: %s\n", e.what()); g_fail = 1; return;
    }
    check(found, "header parsed");
    check(parsed_opt.cipher == opt.cipher, "cipher round-trips");
    check(parsed_opt.mode   == opt.mode,   "mode round-trips");
    check(parsed_opt.key.algorithm == opt.key.algorithm, "kdf round-trips");
    check(parsed_opt.encoding.enc == opt.encoding.enc, "encoding round-trips");

    if (withHmac) {
        bool hok = reader.checkHMAC();
        check(hok, "HMAC verifies");
    }

    // ----- decrypt -----
    std::basic_string<byte> recovered;
    try {
        decrypt(reader.getEncrypted(), reader.getEncryptedLength(), recovered, parsed_opt, password, dec_init);
    } catch (std::exception& e) {
        printf("  decrypt threw: %s\n", e.what()); g_fail = 1; return;
    }
    bool match = (recovered.size() == ptlen) && (memcmp(recovered.data(), plaintext, ptlen) == 0);
    check(match, "decrypted == original plaintext");
    if (!match) {
        printf("    expected(%zu): %s\n", ptlen, plaintext);
        printf("    got     (%zu): %.*s\n", recovered.size(), (int)recovered.size(), (const char*)recovered.data());
    }
}

int main()
{
    printf("nppcrypt macOS round-trip test\n");

    // 1) Plugin DEFAULT: AES (rijndael) / GCM / scrypt(N=2^14,r=8,p=1) / base64 / random IV, +HMAC-SHA3
    {
        Options::Crypt opt;  // default-constructed == plugin defaults
        cycle("AES-256-GCM + scrypt + base64 + HMAC-SHA3 (plugin default)", opt, true);
    }

    // 2) AES / CBC / pbkdf2 / base16, no HMAC  (exercises pbkdf2 + a block mode)
    {
        Options::Crypt opt;
        opt.cipher = Cipher::rijndael;
        opt.mode = Mode::cbc;
        opt.key.algorithm = KeyDerivation::pbkdf2;
        opt.key.options[0] = (int)Hash::sha2;
        opt.key.options[1] = 32;
        opt.key.options[2] = 4096;
        opt.key.salt_bytes = 16;
        opt.encoding.enc = Encoding::base16;
        cycle("AES-256-CBC + pbkdf2-SHA256 + base16", opt, false);
    }

    // 3) Twofish / EAX / scrypt / ascii  (different cipher family + ascii encoding)
    {
        Options::Crypt opt;
        opt.cipher = Cipher::twofish;
        opt.mode = Mode::eax;
        opt.key.algorithm = KeyDerivation::scrypt;
        opt.encoding.enc = Encoding::ascii;
        cycle("Twofish-EAX + scrypt + ascii", opt, false);
    }

    printf("\n==== %s ====\n", g_fail ? "SOME TESTS FAILED" : "ALL ROUND-TRIP TESTS PASSED");
    return g_fail;
}
