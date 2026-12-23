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
| `callers` | Only in the set with [functions of your own](README.md#functions-of-your-own). The places that lead to this row, as `path:line`, with spaces between them |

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

Use these names for methods: RSA, ECC, DSA, DH, Ed25519, Ed448, X25519, X448, ML-KEM, ML-DSA, SLH-DSA, AES, ChaCha20, XSalsa20, 3DES, DES, RC2, RC4, Blowfish, SHA-1, SHA-2, SHA-3, MD5, BLAKE2, HMAC, PBKDF2, HKDF, scrypt, bcrypt, Argon2, TLS, SSH, PGP and JWT. ECC is for ECDSA, ECDH and every key on a NIST, Brainpool or secp256k1 curve.

For the set with functions of your own, there are four more rules:

- **A careful reader may read the whole project.** So `method` and `detail` have what the callers choose. When they choose different ones, the line of the library call has a row for each, with its own callers. When a choice cannot be known, there is a row for it with that part empty.
- **A caller is the place where the value is written in a call**, also when it goes through another function on its way, or the place that makes the object when the class gets it there. When the caller chooses nothing, it is each place that calls the function directly. Leaving out a value with a default is a choice too.
- **Calls in tests** are no callers, unless the function is in a test as well.
- **The line that calls such a function** has no row of its own. A name that is written there as an argument is `outside`.

## Choices we made

- **A signature with a hash**, such as SHA256withRSA, is one row for the signature. The hash is in `detail`. The same holds for HMAC.
- **A cipher suite, or the name of an SSH key exchange**, has one row for each method in it, also for its hash.
- **A login token (JWT)** has the method of its signature. JWT is the method only in dependency files.
- **A constant that another line passes to a call** is `outside`. The call has the answer.
- **Objects that only hold settings** (`tls.Config{`) and calls that only make an empty object (`RSA_new()`) are `outside`. The lines that fill them have the answers.
- **Random numbers, encoding and plain checksums** are `outside`.
- **An import** has a row only when it is the only line that names the method.
- **No row** for a comparison in constant time, for a line that only gives a size, for a declaration without a value, and for calls that only free memory. The size is in the detail of the line with the method.
- **The work factor** of a password hash is in `note`. It is no size.

## How the program counts

- **One report counts for one answer**, or for one of each method when it names several, as in the name of a cipher suite. When several answers fit, it goes to one that has no report yet.
- **Names.** A tool can use its own names. `secp256r1`, `ECDSA` and `ES256` are all an elliptic curve. "Elliptic curve" for X25519 or Ed25519 is the family, so it counts as `place`, and X25519 for a P-256 key is wrong.
- **A name that is no method**, such as `private-key`, counts as no method.
- **Lines.** A report with the right method may be up to two lines away. For certificates, keys and libraries it may have no line at all.
- **Libraries** need the name of the library, or of its method when the row has one.
- **Wrong names.** A report with a method that is not on its line is a mistake, also when another report on that line is right.
- **Neither right nor wrong** are reports on lines that only bring in a library, on `outside` rows, and about a part of an answer, such as its hash or mode.
- **Size right** needs every size, curve or version in `detail`. A hash is no size, and `secp256k1` is not P-256.
