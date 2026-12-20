# DES, triple DES and RC4: use AES-256 with GCM

**Needs:** nothing new. Each language below has AES with GCM.

## Change

GCM also notices when someone changes the encrypted data. The old methods do not.

| Language | Use |
| --- | --- |
| Go | `cipher.NewGCMWithRandomNonce` (Go 1.24), or `cipher.NewGCM` |
| Java | `Cipher.getInstance("AES/GCM/NoPadding")` |
| Node.js | `createCipheriv('aes-256-gcm', key, nonce)` and `getAuthTag()` |
| Python | `AESGCM` from the package `cryptography` |
| C# | `System.Security.Cryptography.AesGcm` |

Rules that matter:

- **Make a new key** of 32 random bytes. Do not use the old key again.
- **Never use a nonce two times with the same key.** Make 12 new random bytes for each message and store them in front of it. The nonce is not a secret. Take a new key long before 4 billion messages.
- Keep the tag of 16 bytes with the message, and stop when the check of the tag fails.

For data that is stored already: put a version in front of each new value, read old values with the old method, and write them again with the new one. Delete the old key when none are left.

In a TLS or SSH setting, remove the old names and leave the list to the defaults of a current version. `quantum-check fix nginx`, `quantum-check fix apache` and `quantum-check fix openssh` say how.

## Test

1. Encrypt and decrypt a text.
2. Change one byte of the encrypted text. Decrypting it must fail.
3. Read a value that was stored in the old way.
4. `quantum-check code --show-paths .` no longer lists the line.

## Undo

Keep the old key and the old reading code until all stored data is written again. Until then you can go back to the old program, but it cannot read the new values.

## Sources

Read on 20 December 2026.

- [NIST: the standard for triple DES is withdrawn](https://csrc.nist.gov/pubs/sp/800/67/r2/final)
- [RFC 7465: no RC4 in TLS](https://www.rfc-editor.org/rfc/rfc7465.html)
- [NIST SP 800-38D: GCM and its nonces](https://csrc.nist.gov/pubs/sp/800/38/d/final)
- [Go: crypto/cipher](https://pkg.go.dev/crypto/cipher#NewGCMWithRandomNonce)
