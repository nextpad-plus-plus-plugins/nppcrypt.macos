# nppcrypt.macos

macOS port of the **nppcrypt** plugin for [Nextpad++](https://nextpad.org)
(the macOS port of Notepad++).

nppcrypt encrypts / decrypts the selected text or whole files with a
configurable symmetric cipher, cipher mode, key length, key-derivation function
(PBKDF2 / bcrypt / scrypt), salt, output encoding (ascii / base16 / base32 /
base64) and optional HMAC authentication.

Original Windows plugin: **nppcrypt** by Jean-Paul Richter
(<https://github.com/jeanpaulrichter/nppcrypt>), GPL v2+.

## Compatibility

The cryptographic core and the bundled **Crypto++ 8.1** / scrypt / bcrypt /
keccak / tinyxml2 sources are reused **unmodified**, so the encoded container
format is byte-for-byte identical to the Windows plugin:

```
<nppcrypt version="1016" [hmac-hash=".." hmac=".."]>
<encryption cipher=".." key-length=".." [mode=".." aad=".."] encoding=".." />
<key algorithm=".." ... salt=".." />
<iv value=".." method=".." />[<tag value=".." />]
</nppcrypt>
<encrypted-body>
```

Files encrypted on Windows decrypt on macOS and vice-versa (verified for
AES-GCM, AES-CBC + PBKDF2, and Twofish-EAX + scrypt round-trips on both arm64
and x86_64).

## Commands (Plugins → nppcrypt)

| Command        | What it does                                                   |
|----------------|----------------------------------------------------------------|
| Encrypt        | Encrypt the current **selection** (header written inline).     |
| Decrypt        | Decrypt the current **selection**.                             |
| Encrypt File   | Encrypt a file chosen with an open panel → save panel.         |
| Decrypt File   | Decrypt a file chosen with an open panel → save panel.         |
| Preferences    | nppcrypt-files options (extension, monitoring) — saved to XML. |
| About          | Version / credits.                                             |

The crypt-options dialog exposes: password (+ confirm on encrypt), cipher,
mode, key length, output encoding, key-derivation algorithm with its parameters
(PBKDF2 iterations / bcrypt cost / scrypt N,r,p), salt bytes, IV method, and an
optional HMAC with selectable hash.

Settings are persisted to `nppcrypt.xml` in the plugin config dir
(`NPPM_GETPLUGINSCONFIGDIR`), using the same XML schema as the Windows plugin.

## Build

```sh
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
```

Produces a universal (arm64 + x86_64) `nppcrypt.dylib`. Install to
`~/Library/Application Support/Nextpad++/plugins/nppcrypt/nppcrypt.dylib`.

A standalone round-trip test lives in `test/` (see `test/build_test.sh`).

## License

GPL v2 or later — see the per-file headers and `resources/`. Bundled libraries
retain their own licenses (Crypto++ is public-domain / Boost-style; scrypt &
bcrypt are BSD-style; tinyxml2 is zlib).

## What is NOT ported

The Windows plugin's standalone **Hash**, **Random** and **Convert** dialogs and
the in-editor **nppcrypt-files auto encrypt/decrypt on open/save** hooks are not
wired up in this initial macOS port (the host fires only `NPPN_FILESAVED` /
`NPPN_BUFFERACTIVATED`, not the `NPPN_FILEBEFORESAVE` the Windows flow relies on).
The full crypt-options dialog, text/file encrypt+decrypt, preferences and about
are present; the container format is unchanged so files remain interoperable.
