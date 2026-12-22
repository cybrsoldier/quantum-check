# Rules for the samples and their answers

The samples measure how much cryptography a tool sees, whichever tool it is.

## The files

- Write them as you would at work, for a made up product. 25 to 90 lines each, with real libraries and real functions. The code has to parse.
- Do not write to please a scanner, and do not try to trick one. Take what real projects have: direct calls, a method kept in a constant or read from settings, helper functions, calls over several lines, objects that are used later, older and newer versions of a library.
- No comment gives an answer away or speaks of a scanner or a test.
- No private keys, passwords or tokens, also no made up ones that look real. Use only names under example.com, example.org and example.net.

## The answers

Each folder has one table, `answers.csv`, sorted by file and line. Every line that belongs to one of the kinds has a row, and a line with two methods has two.

| Column | What to write |
| --- | --- |
| `file`, `line` | The path from the folder of the table, and the line, counted from 1. For a call over several lines it is the line with the name of the function |
| `kind` | One of the kinds below |
| `code` | A short piece of that line, word for word |
| `method` | The method that a careful reader can tell from this file. Empty when the file does not show it, for example when the name comes from outside |
| `detail` | Size, curve, version, mode or hash, separated by `;` |
| `note` | A few words where the answer is not obvious |

| Kind | What it is |
| --- | --- |
| `call` | A call of a library that makes or loads a key, signs, checks a signature, encrypts, decrypts, agrees on a key, hashes, derives a key or hashes a password, or that makes the object for one of these |
| `step` | A later step with an object that an earlier line made, such as `key.sign(data)` |
| `setting` | A setting that chooses a TLS version, cipher suite, group, curve, key type or signature method, in code or in a file |
| `name` | A method that is only named, as in a list of allowed names, a comparison or an error text, or one that is turned off, as in `!MD5` |
| `library` | A line in a dependency file for a library whose main purpose is cryptography |
| `material` | A certificate, a public key or a certificate request. The line is where it begins |
| `trap` | It looks like cryptography and is not, such as the word `description` or a hash map. A report here is a false alarm |
| `outside` | A report here is neither right nor wrong |

Use these names for methods: RSA, ECC, DSA, DH, Ed25519, Ed448, X25519, X448, ML-KEM, ML-DSA, SLH-DSA, AES, ChaCha20, 3DES, DES, RC2, RC4, Blowfish, SHA-1, SHA-2, SHA-3, MD5, BLAKE2, HMAC, PBKDF2, HKDF, scrypt, bcrypt, Argon2, TLS, SSH, PGP and JWT. ECC is for ECDSA, ECDH and every key on a NIST, Brainpool or secp256k1 curve.

## Choices we made

- **A signature with a hash**, such as SHA256withRSA, is one row for the signature. The hash is in `detail`. The same holds for HMAC.
- **A cipher suite, or the name of an SSH key exchange**, has one row for each method in it, also for its hash.
- **A login token (JWT)** has the method of its signature. JWT is the method only in dependency files.
- **A constant that another line passes to a call** is `outside`. The call has the answer.
- **Objects that only hold settings** (`tls.Config{`) and calls that only make an empty object (`RSA_new()`) are `outside`. The lines that fill them have the answers.
- **Random numbers, encoding and plain checksums** are `outside`.
- **An import** has a row only when it is the only line that names the method.
