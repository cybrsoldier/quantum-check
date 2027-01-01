# MD5 and SHA-1: use SHA-256, or a password hash

**Needs:** nothing new. Every language has SHA-256. NIST advises against SHA-1 wherever it protects something, and does not allow it after 2030. For new signatures it is already not allowed.

## Change

First find out what the hash is for. The line in the report does not say it.

| It is for | Change it to |
| --- | --- |
| A password | A password hash with a new salt for each password: Argon2id, for which RFC 9106 gives good settings, or scrypt, which Python (`hashlib.scrypt`), Node.js (`crypto.scrypt`) and others have without a new library. .NET has neither, so use PBKDF2 there: `Rfc2898DeriveBytes.Pbkdf2` with SHA-256 and at least 600,000 rounds. PHP has Argon2id in `password_hash` with `PASSWORD_ARGON2ID`. If that is missing, turn on the extension `sodium`. Never a plain hash, also not SHA-256 |
| A signature or a certificate | SHA-256 or stronger |
| Checking that a message comes from someone | HMAC with SHA-256 |
| Checking a download that someone could change | SHA-256 |
| A cache key, a file name or an `ETag` | It can stay, because nobody gains by changing it. [Mark it as checked](https://github.com/cybrsoldier/quantum-check#ways-to-use-it). In Python, write `usedforsecurity=False` |
| What another system asks for | Ask the other side first, then mark it with an end date |

For values that are stored already:

1. Store the name of the method beside each new value, such as `sha256:`.
2. Check old values in the old way, and write the new one when you see the plain value again. For passwords this is the next login.
3. Set a day after which old values are no longer taken.

A SHA-256 value is longer: 64 characters in place of 32 or 40. Check the size of the database column first.

## Test

1. A test that makes a new value and checks it, and one that still takes an old stored value.
2. `quantum-check code --show-paths .` no longer lists the line.

## Undo

The old program cannot read the new values. With passwords, everyone who logged in since the change could not log in any more. So go live in two steps: first a version that reads both and still writes the old ones, then one that writes the new ones. Then you can go back to the first step at any time.

Keep the old values in a column of their own until you are sure, and delete them after that. An old password hash that stays is still easy to break.

## Sources

Read on 20 December 2026.

- [NIST: the end of SHA-1](https://www.nist.gov/news-events/news/2022/12/nist-retires-sha-1-cryptographic-algorithm)
- [RFC 6151: MD5 and HMAC-MD5](https://www.rfc-editor.org/rfc/rfc6151.html)
- [RFC 9106: Argon2](https://www.rfc-editor.org/rfc/rfc9106.html)
- [NIST SP 800-63B-4: how to store passwords](https://pages.nist.gov/800-63-4/sp800-63b.html)
- [Python: hashlib](https://docs.python.org/3/library/hashlib.html)
- [OWASP: how to store passwords](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html), read on 23 December 2026
- [PHP: password_hash](https://www.php.net/manual/en/function.password-hash.php), read on 23 December 2026
- [.NET: PBKDF2](https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.rfc2898derivebytes.pbkdf2), read on 23 December 2026
