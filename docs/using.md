# Using Quantum Check

New here? The [quick start](quick-start.md) goes from the first check to a first change. Here, each part stands alone, so open only the one you need. Every option and its default is in [Settings](settings.md). For pull requests, see [GitHub Action](github-action.md) and [GitLab and Azure Pipelines](other-pipelines.md).

- [Make a report to share](#make-a-report-to-share)
- [Make an audit pack](#make-an-audit-pack)
- [Compare with official dates](#compare-with-official-dates)
- [Show a badge in your README](#show-a-badge-in-your-readme)
- [Turn a report into tasks](#turn-a-report-into-tasks)
- [See what changed between two checks](#see-what-changed-between-two-checks)
- [Check only some files, or before each commit](#check-only-some-files-or-before-each-commit)
- [See findings in your editor](#see-findings-in-your-editor)
- [Check C, C++ and PHP code](#check-c-c-and-php-code)
- [Check Python, JavaScript and TypeScript code](#check-python-javascript-and-typescript-code)
- [Check Ruby code](#check-ruby-code)
- [Check Swift code and apps for iPhone and Mac](#check-swift-code-and-apps-for-iphone-and-mac)
- [What a library uses when nothing is set](#what-a-library-uses-when-nothing-is-set)
- [Check code in Vue, Svelte and Blade pages](#check-code-in-vue-svelte-and-blade-pages)
- [Check Kotlin and Android code](#check-kotlin-and-android-code)
- [BLS, FROST and other newer methods](#bls-frost-and-other-newer-methods)
- [Constants and later steps](#constants-and-later-steps)
- [When the code chooses the method](#when-the-code-chooses-the-method)
- [Functions of your own](#functions-of-your-own)
- [Keys in AWS, Google Cloud and Azure](#keys-in-aws-google-cloud-and-azure)
- [Settings for TLS in code](#settings-for-tls-in-code)
- [Settings of servers](#settings-of-servers)
- [Check smart contracts and wallets](#check-smart-contracts-and-wallets)
- [Languages that are not read](#languages-that-are-not-read)
- [Save an inventory file (CBOM)](#save-an-inventory-file-cbom)
- [Change what the report found](#change-what-the-report-found)
- [Use the result in your own scripts (JSON)](#use-the-result-in-your-own-scripts-json)
- [Save a SARIF file for other tools](#save-a-sarif-file-for-other-tools)
- [Stop only on new problems (baseline)](#stop-only-on-new-problems-baseline)
- [Mark a finding you have checked](#mark-a-finding-you-have-checked)
- [Check software without its source code](#check-software-without-its-source-code)
- [Join the lists of your suppliers](#join-the-lists-of-your-suppliers)
- [Use it with Docker](#use-it-with-docker)
- [When newer browsers cannot connect](#when-newer-browsers-cannot-connect)
- [Check an SSH server](#check-an-ssh-server)
- [Check the mail servers of a domain](#check-the-mail-servers-of-a-domain)
- [Check a login system](#check-a-login-system)
- [Check this computer](#check-this-computer)
- [See what your own programs use](#see-what-your-own-programs-use)
- [Read the certificate chain](#read-the-certificate-chain)
- [Check for P-256](#check-for-p-256)
- [Check a very large project](#check-a-very-large-project)
- [Exit codes, for scripts](#exit-codes-for-scripts)
- [Check that your download is really ours](#check-that-your-download-is-really-ours)

## Make a report to share

```sh
quantum-check code --html report.html --picture summary.svg ./my-project
quantum-check web --authorized --html website.html example.com
```

The HTML file is for people who do not read code. It says what was checked and what was not, what is weak today, what a large quantum computer could break, which new methods are named, and what to do next. It is one file. It runs no script, loads nothing from the internet, and can be printed or read on a phone. The picture is a small summary with the same counts.

Neither of them gives a grade, because a check of files says nothing certain about the whole system. File names are hidden unless you add `--show-paths`. The subject of a certificate is shown only with `--certificate-names`. A small line at the end names Quantum Check, and `--no-credit` leaves it out.

## Make an audit pack

```sh
quantum-check code --audit-pack audit-2026-12 ./my-project
```

This saves one folder for the person who has to show what was checked. It works for a website, an SSH server, a mail server and a login system too.

| File | What it holds |
| --- | --- |
| `report.html` | The report to read or print |
| `findings.csv` | Every entry with its place, reason, step and official rule, for a spreadsheet |
| `result.json` | The whole result, to compare with a later check |
| `inventory.cdx.json` | The inventory (CBOM) |
| `checksums.txt` | A checksum of each file, to see if one was changed by accident |

The report says:

- **What to change, in order**, with a date for each kind of work.
- **Official rules.** What NIST, the White House, the IETF, the European Union, the NCSC in the United Kingdom and PCI say about the methods in your code, with the date, a link and the findings that belong to it.
- **Official questions.** The ASD and AUSCERT lists that buyers send to their suppliers. Where this check has evidence, there is a draft answer and a note on what you have to add. The other questions are listed as yours.
- **Findings and everything that was seen**, also the methods that are fine to keep, and the places where a person has to look.
- **What was not checked**: files that could not be read, findings that your team accepted, with their reasons, and what this kind of check can never see.

It never says that you meet a rule. Files alone cannot show that, so a person has to review the report before it goes to anybody. The names of files are in the pack, so look through it first when it leaves your company. Names in certificates are left out unless you add `--certificate-names`.

Keep each pack. With `--baseline audit-2026-12/result.json`, the next one says what is new and what is gone.

## Compare with official dates

NIST, the European Union and others say until when old methods can stay. This shows which of your findings each date is about:

```sh
quantum-check code --show-paths --dates nist ./my-project
```

```text
official dates, as they are on 1 January 2027
  NIST · Cryptographic Algorithm Transitions, RSA, larger elliptic curves and Diffie-Hellman · 2 findings · deprecated from 1 January 2029, in about 2 years
    api/receipts.py:4, web/login.js:4
  Findings with a date that has passed: 0. This compares dates only. It does not say that you meet a rule. We read the texts on 22 December 2026 and 1 January 2027.
```

NIST moved its dates forward on 30 December 2026. Version 0.22.0 and later have the new ones. [What they mean for your code](nist-dates.md) is a page of its own.

| List | Whose dates |
| --- | --- |
| `nist` | NIST in the United States: the tables of December 2026, which replace the dates in SP 800-131A and IR 8547, and the end of DES |
| `us` | Executive Order 14412 of June 2026, and the memorandum M-26-15 that goes with it. From version 0.21.0 on |
| `ietf` | The internet standards that end MD5 in signatures, RC4 in TLS, and TLS 1.0 and 1.1 |
| `eu` | The roadmap of the European Union, which is a recommendation |
| `uk` | The timeline of the NCSC in the United Kingdom |
| `all` | All of these |

**Look at a later day.** Many dates are years away. This shows what the list looks like on the day you plan for:

```sh
quantum-check code --dates nist --dates-on 2028-01-01 ./my-project
```

**Stop a build.** Add `--fail-on-dates`, and the check ends with 1 when a finding that counts has a date that has passed on that day. An `unknown` finding still gives 2, as always, unless you add `--allow-unknown`. Findings in a [baseline](#stop-only-on-new-problems-baseline) do not stop it. Without this option, the dates never change how a check ends.

Good to know:

- It compares dates and nothing more. It never says that you meet a rule, and it does not know if a rule is about your organization.
- "Deprecated" is not the same as "not allowed". It means that there is some risk, and that the owner of the data has to decide about it. It counts as a date that has passed, so these stop a build with `--fail-on-dates` and the list `nist`: P-256, Ed25519, X25519 and other elliptic curves below 384 bits, DSA, and SHA-1, also in HMAC. NIST does not name X25519 and secp256k1. They are there because of their size.
- When the check does not know which elliptic curve is used, the finding is under the later date, and it is an open question for the earlier one. That alone does not stop a build.
- The dates of NIST are for federal agencies of the United States, and for products that are tested to its rules.
- The dates of the European Union are for uses with a high or a medium risk. The check cannot know the risk of a use, so it shows all of them.
- The dates of `us` are for federal agencies of the United States, and first for their most important systems. The order also asks for a rule for companies that sell to them, and `us` does not have that rule. Systems for national security have rules of their own, named CNSA 2.0, which are not in this list.
- A key can be for signatures or for agreeing on another key, and the order has a date for each. When the code does not say which one it is, the finding is under both dates.
- When a text names only a year, the date counts as passed when that year is over.
- An unknown finding is shown as an open question. It has no date until somebody finds out what it is for.
- Today is the day in UTC, so near midnight it can be another day than on your clock. `--dates-on` sets the day.
- The page of `--html` has the same part. An [audit pack](#make-an-audit-pack) lists the rules in a part of its own.
- The JSON report has the same under `official_dates`, with a link to each text.

The rules can change. Each version of Quantum Check has the texts as they were on the day that the report names.

## Show a badge in your README

```sh
quantum-check code --badge quantum-check.svg ./my-project
```

This saves a small picture with the counts and the day, such as "0 weak today · 2 at risk · 23 Dec 2026". When something could not be judged or read, the badge says so too.

From version 0.21.0 on it can also say how far you are, such as "4 of 7 tasks done · 0 weak today · 2 at risk · 23 Dec 2026". Give it the report that you started with:

```sh
quantum-check code --since before.json --badge quantum-check.svg ./my-project
```

[What counts as done](#see-how-much-is-done)

It has no grade, and its color is always the same. A low count can also mean that something was missed, so please do not read it as "safe".

The [GitHub Action](github-action.md#a-badge-that-stays-up-to-date) can keep the badge up to date.

## Turn a report into tasks

A report has a line for each place. A plan has a task for each change:

```sh
quantum-check code --show-paths --format json ./my-project > before.json
quantum-check plan before.json
```

It reads only the saved report, so it needs no internet and not even the project. It comes with version 0.20.0. The reports of older versions work too.

**What becomes one task.** Findings that one change repairs. Three old TLS versions and an old cipher in one `nginx.conf` are one task. A setting has a task for each file, because each file can belong to another server. The same method for the same purpose in one language is one task for the whole project, with all its places.

**What each task says**

- Its priority. `now` is weak today, or a certificate that has expired or ends soon. `next` is a key exchange or encryption, because someone can copy that data today and open it later. `later` is the rest: signatures, and keys where the check cannot see what they are for. From version 0.22.0 on, some of these come sooner, because [NIST ends them first](nist-dates.md): elliptic curves below 384 bits, ones over binary fields such as `sect571r1`, and ones that the check cannot name, are `next`. DSA and curves that are made for pairings are `now`, because agencies of the United States ask to act on them at once. A signature that a blockchain checks stays `later`, because the chain decides.
- The reason, what to do now, and what to do later. For old TLS, now is to turn it off, and later is to let the post quantum key exchange in.
- The suggested replacement and [the guide](#change-what-the-report-found), when there is one.
- Each place, in the words that `quantum-check diff` uses. So you know what must be gone after the change.
- A name such as `QC-d823da28`. The same report always gives the same plan, and a task keeps its name while places come and go. Another project can have a task with the same name.

**Needs review.** Some findings only a person can judge, such as an MD5 that can name a picture or protect a password. They are questions, with what to do when the answer is yes and when it is no.

**Not checked, and in no task.** The end of the plan says what the check could not read, and how many findings are in no task and why, such as those in tests.

| Option | What it does |
| --- | --- |
| `--format json` | The same plan for a script or your own task tool, with every place |
| `--max-places 0` | Shows every place in the text. Without it, each task shows 10 and says how many more there are |
| `--save plan.md` | Saves the plan as a new file. It never writes over an older one |
| `--since before.json` | Says how many tasks of an earlier report are done. See [how much is done](#see-how-much-is-done) |

- A plan shows the names of files only when the report does. Without `--show-paths` it has short codes such as `file-258ea1365593d3fd`, and the tasks have the same names in both.
- It works for reports of code, images, programs, websites, SSH servers, mail servers, login systems and `quantum-check computer`. An inventory (CBOM) does not have all that a plan needs, so `plan` does not take one.
- It says what to look at first in this project. It does not know your partners, your rules or how long your data must stay private, so change the order when you know better.

### See how much is done

Keep the report that you started with. After some changes, make a new one of the same folder and give both to `plan`. This comes with version 0.21.0:

```sh
quantum-check code --show-paths --format json ./my-project > now.json
quantum-check plan --since before.json now.json
```

The plan has what is left to do, and its beginning says how far you are:

> **Progress: 1 of 3 tasks done since 1 December 2026.** 2 still open · 0 of 1 question settled.

A list at the end says what became of each task of the first report.

- A task is done when the new check looked at each of its places again, and each one is gone, repaired or no longer counted. When a place was not read again, the task is not done, and the plan says so.
- The questions for a person are not among the tasks. They are counted as settled when the finding is gone or marked as checked.
- A task that was not in the first report is in the plan, but not in this count. So look at both: 7 of 7 done does not mean that nothing is left.
- It counts your own list. It is no grade, and it does not say that a project is safe.
- Moving does not finish a task. When the same finding is new in another file, the task says `moved`, names the new place, and is still open. A place that does not count, such as an example, is no new place.
- Check the same folder both times. When nothing is where it was, and the files look like those of another folder, the tasks count as not checked again. For a small project the tool cannot always see that, so read the note at the end of the list.
- Checking with other options does not finish a task. When the first check counted the tests and the new one does not, what is still in the tests is still open.

`--since` also works with a check itself. Then the text report, the web page of `--html`, the [badge](#show-a-badge-in-your-readme) and the JSON report, under `progress`, have the same count. When the first report cannot be read, the check says so and goes on without it.

## See what changed between two checks

```sh
quantum-check diff last-month.json today.json
```

Give it two JSON reports, or two CycloneDX inventories. Each finding of the old file is in one of these lists, and what only the new file has is `new`:

| List | What it means |
| --- | --- |
| `gone` | The new check looked there again and does not find it. It read the file, or the file is not there any more |
| `could not recheck` | The new check did not read this place, or the file does not say if it did. So nobody knows |
| `changed` | It is still there, and something about it is different, such as the key size |
| `the same` | Nothing changed. Only the number is shown |

A finding goes to `could not recheck` when its file was too large or could not be read, when the new check got a list of files and this one was not in it, when the check stopped early or found nothing to read, when `--max-findings` cut the report short, or when it came from a file of `--rules` that the new check did not get. Without `--show-paths` a report does not say in which folder a file is. So when the new check left out one more folder, link or program than the old one, everything that is missing goes there. With `--show-paths` the answer is more exact.

**See what became of your tasks.** `quantum-check diff --tasks before.json after.json` also lists each task of [the plan](#turn-a-report-into-tasks) for the old report, with how many of its places are gone, repaired, no longer counted, still there, moved, changed or could not be rechecked. `repaired` means that it is still there, but what was wrong with it is not: a key that was too small, a certificate that ended, or a connection without the new key exchange. The old file has to be a JSON report for this.

`--fail-on-new-risk` ends with exit code 1 when the new file has something at risk that the old one has not, and `--format json` gives the result to a script.

- Two JSON reports give the most exact result. An inventory does not say which findings count, so all of them do.
- A newer version of Quantum Check finds more, so part of what is new can be old code. The result says when the versions differ.
- An inventory says since version 0.20.0 what its check did not read. The inventories of older versions and of other tools do not say it. When the new file is one of those, what it does not have is under `could not recheck` and never under `gone`. Make it again with this version to know more.
- An inventory does not say what is wrong with a certificate, such as an old signature. So a renewed certificate is `changed` there, and `repaired` only between two JSON reports.
- Inventories of other tools are compared by place and method only. Two tools can name one method in two ways, and then it is listed as new, and the old name under `could not recheck`.
- Moving a finding to another file, or giving the file another name, gives one that is gone and one that is new. With `--tasks`, the task says `moved`.
- Check the same folder both times. A check of only a part of the project does not know the other files, so all that was in them looks gone. When nothing at all matches, the result says so.
- A finding that you marked as checked is under `changed`, as one that does not count any more.

## Check only some files, or before each commit

```sh
git diff --relative --name-only -z HEAD | quantum-check code --only-files - .
```

`--only-files` takes a file with one path on each line, or `-` for standard input. Paths are relative to the checked folder. The same rules hold as in a check of the whole folder, with the same ignore file. A file that was deleted is no problem, and a path outside the folder is left out with a note. With a baseline, files that are not in the list are not called gone. Calls of [your own functions](#functions-of-your-own) are seen only when both files are in the list. Quantum Check itself never runs git.

For [pre-commit](https://pre-commit.com), add this to `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/cybrsoldier/quantum-check
    rev: v0.22.0
    hooks:
      - id: quantum-check
```

A commit then stops when one of its files has a finding at risk that counts. That includes old findings in a file you change. To only see them, set `args: [--]` and `verbose: true`. If you set `args` yourself, keep `--` as the last one, so that no file name is read as an option. pre-commit builds the program from source, for which it needs Go.

## See findings in your editor

The [extension for Visual Studio Code](https://marketplace.visualstudio.com/items?itemName=cybrsoldier.quantum-check) shows the findings at risk next to the line, each with a suggested replacement. It uses the program on your computer, so [install that](../README.md#try-it) first. Then press **Install** on the page of the extension, or run:

```sh
code --install-extension cybrsoldier.quantum-check
```

Now open your folder, open the Command Palette and run **Quantum Check: check this folder**. The extension sends nothing anywhere. [Its settings](../editors/vscode/README.md#settings)

![Three findings in the bookshop of the examples, next to the line and in the Problems panel of Visual Studio Code](images/vscode.png)

Does your editor not use this marketplace? In a copy of this repository, make the file of the extension with Node.js and install that:

```sh
node editors/vscode/pack.js quantum-check.vsix
code --install-extension quantum-check.vsix
```

## Check C, C++ and PHP code

A call in C or C++ counts when the file includes a header of its library: OpenSSL, BoringSSL, libsodium, mbedTLS with the PSA functions, wolfSSL and wolfCrypt, GnuTLS, Nettle, libgcrypt, GPGME, Botan, Crypto++, POCO, libssh, libssh2, NSS, liboqs, Qt, the Security library and CommonCrypto of a Mac, the cryptography calls of Windows or those of the Linux kernel. Small libraries such as secp256k1, micro-ecc, BearSSL, Monocypher, TinyCrypt and s2n-tls count too. The header can also come from a header of your own project, such as `#include "common.h"`. The tool looks for that file next to the code, in the folders above it, and in their folders `include` and `src`. When it is in none of them, the tool looks in the whole checked folder and takes the header with that name that is nearest to the code, if it is clear which one that is. Calls that start with `mbedtls_` need no header, because no other library has such names. A header that is not there counts for OpenSSL when `openssl` is in its name, such as `"base/openssl_help.h"`. When no header of a library is found, a well known call is shown as `unknown`, and you decide. A macro that is only a key size, a text or the name of a curve, a hash or a method, such as `#define KEY_BITS 2048`, is read [like a constant](#constants-and-later-steps). Other macros are not followed, and code after `#if 0` is left out, also in such a header.

In C++ the tool reads the classes of Botan and Crypto++, also with `using namespace`, with a short name for a type, and with `make_unique`:

```cpp
using Signer = CryptoPP::RSASS<CryptoPP::PSS, CryptoPP::SHA256>::Signer; // RSA
Botan::ECDSA_PrivateKey key(rng, Botan::EC_Group::from_name("secp256r1")); // P-256
```

Many functions of these libraries take the method as a name, a number or a variable. When the same function says which one it is, the report names it. This also works for a device that keeps the keys (PKCS #11):

```c
CK_MECHANISM mechanism = {CKM_RSA_PKCS, NULL, 0};
functions->C_SignInit(session, &mechanism, key); /* RSA */
```

When the code does not say it, as in `EVP_DigestInit_ex(ctx, md, NULL)` with an `md` that comes from outside, the report lists the call [without a method](#connections-keys-and-certificates-without-a-method). It does not count.

In PHP it reads the `openssl_`, `sodium_`, `hash` and `md5` family of functions, phpseclib 2 and 3, the tokens of `firebase/php-jwt`, the mail of Symfony, the signed addresses of Amazon, and the passwords and encryption of Laravel. It also reads the functions of `mcrypt`, `ssh2` and `gnupg`, connections to `ssl://` and `tls://`, Halite, Defuse, `web-token`, signed XML, passkeys, codes for a second login step, and the helpers of Symfony, Laminas, CakePHP, WordPress and Drupal. A call on a variable, such as `$rsa->sign($text)`, is mostly not read. `openssl_sign` is often `unknown`, because the key decides the method.

It also lists the libraries in `composer.json`, `composer.lock` and `vcpkg.json`.

## Check Python, JavaScript and TypeScript code

The tool knows many common libraries of these languages, and not only their best known calls. A call can name its method in an option or a text, and the report shows it:

```python
key = JsonWebKey.generate_key("EC", "P-256", is_private=True)  # Authlib
session = OAuth1Session(client, signature_method="RSA-SHA1", rsa_key=text)
```

```js
const passkey = await navigator.credentials.create({
  publicKey: { pubKeyCredParams: [{ type: 'public-key', alg: -7 }], ...rest } // ECDSA with P-256
})
const pair = forge.pki.rsa.createKeyPairGenerationState(2048)
```

In Python the library can also come from a module of your own project. When `compat.py` has `from Crypto.PublicKey import RSA`, then `from .compat import RSA` in another file gives the same library. The module has to be in the checked folder.

In JavaScript the library can come from `import`, `require` or `await import`, and in Deno from an address such as `npm:jose` or `https://esm.sh/jose`. The objects `Bun`, `Deno` and `navigator` need no import. When your file has a variable, a class or a function with one of these names, its calls are left out. A parameter with such a name is still read as the object.

When a call leaves the method to the library, the report shows [what the library uses](#what-a-library-uses-when-nothing-is-set). When the method comes from a variable that the tool cannot follow, the report lists the call [without a method](#connections-keys-and-certificates-without-a-method). It does not count.

## Check Ruby code

The tool reads files that end in `.rb`, `.rake` and `.ru`, and files such as `Rakefile`, `Fastfile` and `Vagrantfile`. It knows the OpenSSL and Digest libraries of Ruby, the gems `jwt`, `json-jwt`, `rbnacl`, `bcrypt`, `ed25519`, `scrypt`, `argon2`, `net-ssh` and others, and what Rails adds, such as `has_secure_password`, `ActiveSupport::MessageEncryptor`, `find_signed` and `cookies.encrypted`. It also knows `rotp`, `webauthn`, `jose`, `gpgme`, the logins of Devise, Sorcery and Authlogic, the encrypted columns of Sequel, and TLS for mail, LDAP, FTP and Redis.

It follows a key or a cipher from the line that makes it to the later steps in the same file, also in an instance variable such as `@key` and in a method that gives it back:

```ruby
def key
  @key ||= OpenSSL::PKey::RSA.new(File.read(path))
end

signature = key.sign("SHA256", text)
```

When the method comes from outside, as in `OpenSSL::Cipher.new(ENV["CIPHER"])`, the report lists the call under "used, but the method is not clear from the code". That does not change the exit code. Only a key of a kind that nobody can see, as in `OpenSSL::PKey.read(text)`, is `unknown` and counts. What a program puts together while it runs, as with `send(name)`, `eval` or a class that is opened again elsewhere, is not read. The code in `.erb` and `.haml` pages is not read either.

The libraries come from `Gemfile`, `gems.rb`, `.gemspec` files, `Gemfile.lock` and `gems.locked`.

## Check Swift code and apps for iPhone and Mac

The tool reads files that end in `.swift`. It knows CryptoKit and swift-crypto, the keys, signatures and certificates of Apple's Security library, CommonCrypto, CryptoSwift, the libraries for login tokens (JWTKit, Swift-JWT, JOSESwift), swift-sodium, and the TLS settings of `URLSession`, the Network library and SwiftNIO. It also knows passkeys, App Attest, encrypted archives, code signatures, and SSH with SwiftNIO and Citadel. The functions of a library in C, such as libsodium or OpenSSL, are read [like C](#check-c-c-and-php-code).

It follows a key through constants, properties, `if let`, `guard let` and closures of the same file. The method also comes from the type that you wrote:

```swift
struct Receipts {
    let key: P256.Signing.PrivateKey

    func sign(_ text: Data) throws -> Data {
        try key.signature(for: text).rawRepresentation
    }
}
```

A `SecKey` that comes from outside has no such type. There the method of the call decides, such as `.rsaSignatureMessagePSSSHA256`. When that comes from outside too, the call is `unknown`, and you decide. Objective-C files (`.m` and `.mm`) are read [like C](#check-c-c-and-php-code).

In an `Info.plist` it reads the lowest TLS version that the app allows for a server (`NSExceptionMinimumTLSVersion`), when the file is in the text form.

The libraries come from `Package.swift`, `Package.resolved`, `Podfile`, `Podfile.lock`, `.podspec` files and the files of Carthage. Swift files in the folders `Pods`, `Carthage`, `.build` and `SourcePackages` are copied libraries. They are listed and do not count.

## What a library uses when nothing is set

Some calls name no method, because the library or a setting in another file decides. The report then shows what the library uses when nothing is changed:

| Call | What the report shows |
| --- | --- |
| `Hash::make()` and `bcrypt()` in Laravel | bcrypt |
| `Crypt::encryptString()` in Laravel | AES with 256 bits, in the mode CBC |
| `cookies.encrypted` in Rails | AES with 256 bits, in the mode GCM |
| `new TOTP()` of otpauth and `authenticator.verify()` of otplib in JavaScript, `pyotp.TOTP()` in Python, `new TimeBasedOneTimePasswordGenerator()` in Java, `totp.Validate()` in Go, `ROTP::TOTP.new()` in Ruby, `TOTP::create()` of otphp in PHP and `TOTP(secret:)` of SwiftOTP in Swift, for the codes of a second login step | HMAC with SHA-1 |
| `RNCryptor.encrypt()` in Swift | AES with 256 bits in the mode CBC, HMAC with SHA-256, and SHA-1 for the key that it makes from the password |
| `Fernet(key)` in Python and Ruby | AES with 128 bits in the mode CBC, and HMAC with SHA-256 |
| `new SelfSignedCertificate()` of Netty in Java | A new RSA key with 2048 bits |
| `new HeldCertificate.Builder().build()` of OkHttp in Java and Kotlin | A new key on the curve P-256 |
| `new Totp(secret)` of Otp.NET in C# | HMAC with SHA-1 |
| `Signer(key)` of itsdangerous and `SecureCookieSessionInterface()` of Flask in Python, `cookieSession()` and `new Keygrip(keys)` in JavaScript | HMAC with SHA-1 |
| `OAuth1Session(client)` of requests-oauthlib in Python | HMAC with SHA-1 |
| `make_password(text)` of Django and `generate_password_hash(text)` of Werkzeug in Python | PBKDF2, and scrypt |
| `Bun.password.hash(text)` in JavaScript | Argon2id |

The table goes by the versions of today. An older version of a library can use something else. A method that the call itself names is read. If your project sets another one in a settings file, trust your setting. Some apps for login codes know only SHA-1, so check yours before you change it. You can [mark the line](#mark-a-finding-you-have-checked) when you have checked it.

## Check code in Vue, Svelte and Blade pages

In a `.vue` or `.svelte` file the tool reads what is between `<script>` and `</script>`, as TypeScript. In a `.blade.php` file of Laravel it reads the PHP between `{{ }}`, `{!! !!}` and `@php`, and in the brackets of a directive such as `@if(...)`. The line in the report is the line in the page.

Code in the HTML part of a Vue or Svelte page is not read, such as `@click="sign()"`, nor are Razor pages and scripts in HTML files.

## Check Kotlin and Android code

Files that end in `.kt` or `.kts` are read like Java, because Kotlin uses the same cryptography. The tool knows the short forms of Kotlin:

```kotlin
private const val SIZE = 1024

val keys = KeyPairGenerator.getInstance("RSA").apply { initialize(SIZE) }.generateKeyPair()
```

Here the report says RSA with 1024 bits, which is weak today. A text that is put together from constants of the same file, such as `"$ALGORITHM/$MODE/$PADDING"`, is read too. In `build.gradle.kts` it reads the libraries and the code.

In Java and in Kotlin it also reads what apps for Android use:

- **The Android Keystore.** It knows the names in `KeyProperties`. The size or the curve in a `KeyGenParameterSpec` belongs to the key that is made with it, when both are in the same file.
- **Tink.** It reads which kind of key the code asks for, as in `KeyTemplates.get("ECDSA_P256")` or `PredefinedSignatureParameters.ML_DSA_65`. It does not follow the later calls, such as `aead.encrypt()`.
- **Stored settings and files.** `EncryptedSharedPreferences` and `EncryptedFile` are in the list for a full inventory.
- **OkHttp.** The versions of TLS and the ciphers in a `ConnectionSpec`, and the keys that `HeldCertificate` makes.
- **Ktor.** Its hashes, `sslConnector`, `generateCertificate`, the login tokens of its server and the keys of its sessions.

Of the libraries that were written for Kotlin, it also knows cryptography-kotlin, KotlinCrypto, Krypto and the libsodium of ionspin.

Some things are not read in Kotlin:

- libraries in a version catalog, such as `libs.versions.toml`
- code of a Kotlin app for iPhone that calls the libraries of Apple
- helper functions of a script, in a file that ends in `.kts`. Its own calls are read

## BLS, FROST and other newer methods

Some methods are newer than RSA and ECDSA and still stand on an elliptic curve or on RSA. A large quantum computer breaks them too, so they are at risk. The report names what they stand on:

| Method | In the report | Libraries, for example |
| --- | --- | --- |
| BLS signatures | `ECC` with the curve BLS12-381 | `blst`, CIRCL and gnark-crypto in Go, `py_ecc`, `blspy`, `chia_rs`, `@noble/curves`, `@chainsafe/blst` |
| FROST, where several people sign together | The method whose signature comes out, such as `Ed25519` | The `frost-` crates in Rust, `github.com/bytemare/frost`, `@noble/curves` |
| ristretto255 | `ECC` with the curve ristretto255 | `curve25519-dalek`, `schnorrkel`, `github.com/gtank/ristretto255`, libsodium |
| OPRF, which works on a value without seeing it | `ECC` with the curve of its group, when the code names it | `voprf`, CIRCL, `@cloudflare/voprf-ts` |
| SPAKE2 and OPAQUE, a key agreement from a password | `ECC` with the curve of its group, when the code names it | `spake2` in Python and Rust, `opaque-ke` |
| Blind signatures with RSA | `RSA` with PSS | `blind-rsa-signatures`, CIRCL, `@cloudflare/blindrsa-ts` |

The report suggests a new standard for signatures or key agreements here too. Such a method cannot do everything that these can, for example join many signatures into one. So write down where you use them, and ask the makers of the library or the protocol for their plan.

The curve is in the [JSON report](#use-the-result-in-your-own-scripts-json) and in the [inventory file](#save-an-inventory-file-cbom).

The keys of libsignal are shown as `ECC` with the curve curve25519, because one key signs and also agrees on other keys.

## Constants and later steps

Code often keeps a key size or the name of a method in a constant, and uses it further down. The tool puts the two together:

```python
KEY_SIZE = 1024

class Signer:
    def __init__(self):
        self.key = rsa.generate_private_key(65537, KEY_SIZE)

    def sign(self, data):
        return self.key.sign(data, PADDING, HASH)
```

Here the report puts the key under weak today, because it has only 1024 bits. It also lists the call `self.key.sign`, because the class gives `self.key` only one value.

| What it reads | Where |
| --- | --- |
| Sizes, curves, names of hashes and TLS settings in a constant or a variable of the same file, and short lists of them | Go, JavaScript, TypeScript, Python, Java, Kotlin, C#, Rust, C, C++, PHP, Ruby and Swift |
| The same in a table, a branch, a default or [a constant of another file](#when-the-code-chooses-the-method) | The same languages |
| Later calls on a key or an object, such as `key.sign()`, `mac.update()` or `aead.Seal()`, also when it is kept in a field such as `self.key` | Go, JavaScript, TypeScript, Python, Java, Kotlin, C#, Ruby and Swift. In Rust without fields |
| A size or a curve that is set later, such as `maker.initialize(1024)` or `rsa.KeySize = 1024`. It is shown with the call that made the object | Java, Kotlin and C# |

When a name can have two values, the report has [a finding for each of them](#when-the-code-chooses-the-method). When a function has a parameter of the same name, or when the value comes only from the environment, the report shows the call without a size. A field counts only in its own class. In Java and C#, other files can set one such as `public int bits = 4096`, unless it is `final` or `readonly`. A finding without a size then stands next to the one with it.

A key or an object can change on the way, as in `if old: key = other`. After that the name can hold either of the two. The report then says:

- Two RSA keys of different sizes give RSA without a size.
- When one of the two methods is at risk and the other is not, the report shows the one at risk.
- When both are at risk, or when the tool does not know one of them, it leaves the later call out. The lines that make the keys stay in the report.
- In Java and C# the declared type counts too. `RSA key` in C# is always RSA. A type such as `KeyPairGenerator` in Java does not name the method, so the later call gets the first of two methods at risk, without a size.
- In JavaScript files a later call counts only when the name gets one value.

Some forms are not read. The call then stands in the report without its size or its curve, or it is missing:

- keys and objects that another file makes, such as `from keys import signing_key` and then `signing_key.sign(data)`
- the size as a calculation, such as `1024 * 2`. Ruby and Swift files are read with it
- later calls in C, C++ and PHP, and in Rust those on a field
- later calls on a key that the code tests or passes on first, as in `if key:` or `log(key)`. This works in Go and JavaScript, and for some declared types, such as `RSA key` in C# and `Signature s` in Java

Later calls with AES, HMAC, a current hash or a post quantum method are only in the list for a full inventory. They do not change the exit code.

## When the code chooses the method

Often a line does not say which method it uses, because the code picks one while it runs:

```python
# sizes.py
OLD_SIZE = 1024

# keys.py
SIZES = {"tills": sizes.OLD_SIZE, "partners": 3072}

def make_key(kind):
    return rsa.generate_private_key(65537, SIZES[kind])
```

The report then has a finding for each method or size that the code can choose, and says so:

```text
weak today
  keys.py:4 · RSA   key_generation · classical key generation in supported source syntax · also at risk from quantum · one of several that the code can choose, with 1024 bits

at risk from quantum
  keys.py:4 · RSA   key_generation · classical key generation in supported source syntax · one of several that the code can choose, with 3072 bits
```

| Where the value can come from | For example |
| --- | --- |
| A branch, or a question sign | `size = 1024 if old else 3072`, `switch`, `match`, `when` |
| A table, a list or a loop over one | `CURVES[name]`, `sizes.get(kind, 2048)`, `for size in (1024, 2048)` |
| What is taken when nothing is set | `os.environ.get("BITS", 2048)`, `process.env.BITS ?? 2048`, `def make(bits=2048)` |
| A function of the same file that gives it back | `return ec.SECP256R1() if small else ec.SECP384R1()` |
| An enum, a record or an option of the command line | `kind.bits`, `parser.add_argument("--bits", default=2048)` |
| A constant or a setting in another file | `settings.ALGORITHM`, `Sizes.OLD`, `config('jwt.algo')`, `from sizes import SIZE` |

This works in Go, JavaScript, TypeScript, Python, Java, Kotlin, C#, Rust, C, C++, PHP, Ruby and Swift.

- **The finding stands at the call that uses the method**, when the table has only a name or a number, such as `"md5"` or `1024`. A method that counts at the line where it is written, such as `jwt.SigningMethodRS256` in Go, `EVP_sha1()` in C or the key type for a [cloud service](#keys-in-aws-google-cloud-and-azure), stays there. A call in the same file that has no method of its own then names it, without counting it a second time. The call of a cloud service is then only in the full inventory, without a method.
- **What is not known stays open.** When the code can also get a value from outside, as in `os.environ.get("BITS", 2048)`, the call without a method or a size stays in the report next to the others.
- **A branch that ends the program gives no value.** After `if old: raise ValueError()` the call has only the values of the other branches.
- **A check of the size counts.** After `if size < 2048: raise ValueError()` the call has no smaller size from the table any more. This works in all of these languages except Ruby and Swift, where the smaller sizes stay in the report.
- **It does not know when each one is used.** The tool reads the code and does not run it. So a method in a table counts also when your program never picks it. When you have checked that, [mark the line](#mark-a-finding-you-have-checked).
- **A mark can stand at the call or at the value.** At the call it holds for all of its methods. At a value, such as an entry of the table, it holds for that one only, also in another file. It belongs at the line that the call takes the value from. For `SIZES = {"tills": OLD}` that is the line of the entry, and not the one with `OLD = 1024`. When several lines give the same value to a call, each of them needs a mark, and the one that ends first says until when. When the file of the call has only one value for it, put the mark at the call.
- **A constant of another file has to be clear.** The file has to be named, as with an import, `require_relative` or `sizes.OLD_SIZE`, or only one value of that name may be in the project. When several files have the name, the one in the same program or the same folder counts, and else the call stays open. Product code gets no values from tests. With more than four values of one name, the call stays open too.
- **A constant can change.** When a function, another file or a later `import *` gives it another value, the call has both. When that value is not known, or the settings class can also read it from the environment, as `BaseSettings` does in Python, the call stays open next to the ones with a size.
- **With a [baseline](#stop-only-on-new-problems-baseline)** a size or a method that comes to a table later is a new finding, even if the call is old. A baseline of a version before 0.19.0 knows no such choices. There a call with a known method stays known with every size that it can get, unless a call of your function that is new gives it. One more line with the same text is new. A method is new at a call that had none, such as MD5 in `hashlib.new(NAMES[kind])`.
- **With `--only-files`** the tool still opens the files that a listed one takes its values from. When it does not find such a file, the call stays open, and that is no new finding when the baseline has the call. The finding stands in the file with the call. So when only the file with the size is in your list, a new size does not show. The check of the whole folder has it.
- **`quantum-check diff` calls it a change.** When a size changes in a table or in another file, a check with a baseline counts it as a new finding, and `diff` shows the old and the new size of the same call under what changed.
- **Very many values take time**, because the file is read again for each one. This takes up to a quarter of `--timeout`, and as many bytes for one file as `--max-file-bytes`. The report says when some values were not tried, or when there are too many files to look for constants in all of them.

In the JSON report such a finding has the field `one_of_several`.

## Functions of your own

Many projects call cryptography in one place only, and the rest of the code calls that place:

```python
# keys.py
def make_key(bits=3072):
    return rsa.generate_private_key(65537, bits)

# orders.py
order_key = make_key()

# partners.py
partner_key = make_key(1024)
```

The report has the finding once, at the call of the library, and lists the calls of your function with it. So one helper that is used 200 times stays one finding:

```text
weak today
  keys.py:4 · RSA   key_generation · classical key generation in supported source syntax · also at risk from quantum
    With 1024 bits when called from partners.py:3

at risk from quantum
  keys.py:4 · RSA   key_generation · classical key generation in supported source syntax
    With 3072 bits when called from orders.py:3
```

When the callers give different sizes or methods, there is one finding for each of them. Here you see at once that `partners.py` is the one to change first.

This works in Go, JavaScript, TypeScript, Python and C#, in one file and across files of the checked folder, also when another file passes the function on, as in `export { makeKey } from './keys'`:

| What it follows | For example |
| --- | --- |
| The size, curve, method or TLS version that a call gives | `make_key(1024)`, `makeKey({ curve: 'P-384' })`, `Keys.Make(bits: 2048)` |
| What the function takes when the call leaves it out | `def make_key(bits=3072)`, `method = method or "sha256"`, `options.method ?? 'sha256'`, `if bits == 0 { bits = 3072 }` |
| A class or a Go function that gets the method when an object is made | `new Signer('sha256')`, `sign.New(sha256.New)` |
| A table in the file of the function | `CURVES[name]` |
| Functions that call each other, up to six in a row | `new_customer()` calls `make_key(size)`, and that calls the library |

- **The text report names five calls.** The JSON report and the inventory have them all, up to `--max-callers`, which is 1,000 for each finding. The number of further ones is in the report too.
- **What is not sure stays open.** Sometimes a function can be called in a way that the tool cannot follow, as in `pool.map(make_key, sizes)`. Then the finding without a size stays next to the ones with a size. The same holds when the file that calls `keys.make(bits)` does not say what `keys` is, when a method is picked by a name that is put together, as in `getattr(keys, "make_" + kind)`, and when a decorator in Python can change what your function gets or let a framework call it. An unknown method that counts also stays when all calls give one that is only in the full inventory, such as SHA-256, so that no check passes because of a guess.
- **A constant can change in another file.** With `BITS = 4096` in one file and `keys.BITS = 1024` in another, the finding with 4096 bits stays, and one without a size stands next to it. A third file that uses `keys.BITS` gets both sizes.
- **Tests do not count for product code.** When only a test calls your function with an old method, the finding of the function does not change. Copied libraries are not followed.
- **A mark can stand at the call.** `quantum-check: ignore` on the line of `make_key(1024)` leaves that call out, and so does an entry for its file in `.quantum-check-ignore`. The finding with its size is then listed as marked, with the call that has the mark. When no other call is left, the finding of the function stays, without a size. To accept that one too, mark the line in the function.
- **A new call can be a new finding.** With a [baseline](#stop-only-on-new-problems-baseline), the first `make_key(1024)` in a new file is new, even if `make_key(3072)` was there before. The line in the function itself stays known when its callers go away, or when their size is no longer clear. When it takes the size from a table, and no caller says any more which entry, the other sizes of the table are new.
- **With `--only-files`** only these files are read, so calls from other files are not seen. The same holds for the editor when it checks one file after saving. A folder as the baseline is then read in the same way, so a size can count as new although another file uses it too. A JSON report of the whole project is the better baseline here.

Java and Kotlin work in another way: there each call that gives a method is a finding of its own, and its field `through` has the place of the library call.

When the function itself chooses the method, with `if`, `switch` or a table, the report has [a finding for each one](#when-the-code-chooses-the-method).

Not followed are a key that one file makes and another file uses, and what the caller chooses or takes from elsewhere, as in `make_key(SIZES[kind])`, `make_key(1024 if old else 3072)` or `make_key(sizes.OLD_SIZE)`. The finding then stays as it is, often without a size, and still lists the calls of the function.

Some calls can be missing without a note:

- those in notebooks, Razor pages and scripts in HTML, because these are not read as source code
- those of a framework that gets a whole object and calls its methods by their names, as Fire does in Python
- those in a file that loads your function by a name that is put together, as with `importlib` or `require(name)`

So a list of callers shows what is there, and does not prove that nothing else is.

## Keys in AWS, Google Cloud and Azure

A program can keep its keys in the key service of a cloud and ask that service to sign or to encrypt. Then no library for cryptography is in the code. The tool finds the calls of AWS KMS, Google Cloud KMS and Azure Key Vault in Go, JavaScript, TypeScript, Python, Java, Kotlin, C#, Rust, C, C++ and PHP:

| In the code | In the report |
| --- | --- |
| `kms.create_key(KeySpec="RSA_2048", KeyUsage="SIGN_VERIFY")` | `RSA` for signatures, at risk from quantum |
| `Algorithm: kmspb.CryptoKeyVersion_EC_SIGN_P256_SHA256` | `ECC` for signatures, at risk from quantum |
| `crypto.encrypt("RSA1_5", data)` with the client for keys in Azure | `RSA` for encryption, at risk from quantum |
| `kms.create_key(KeySpec="ML_DSA_65", KeyUsage="SIGN_VERIFY")` | `ML-DSA`, a new method |
| `kms.generate_data_key(KeyId=id, KeySpec="AES_256")` | `AES`, only in the list for a full inventory |
| `kms.sign(KeyId=id, Message=data, SigningAlgorithm=settings.method)` | A signature whose method is not clear from the code. It does not change the exit code |

A name such as `RSA_2048` counts only in a file that uses one of these services, and only where a call or a setting for a call gets it. That also works through a variable, a table or a function in the same file, as in `spec = SPECS[kind]`. In a comparison, or as an argument for a function of your own, it is only named, and that does not change the exit code.

The code often does not say which kind of key it uses. `kms.sign(...)` with a name from the settings looks the same for RSA and for ML-DSA. The key itself is in your cloud account, and the tool does not connect to it. Terraform files often say more. It reads those too.

Not read are the command line tools `aws`, `gcloud` and `az` in scripts, and services that encrypt files or databases with such a key by themselves.

## Settings for TLS in code

Code can say which versions of TLS it takes, which key exchange groups and which ciphers. The tool reads this in Go, JavaScript, TypeScript, Python, Java, Kotlin, C#, Rust, C, C++, PHP, Ruby and Swift:

| In the code | In the report |
| --- | --- |
| `MinVersion: tls.VersionTLS10` | `legacy TLS`, weak today |
| `maxVersion: 'TLSv1.2'`, or a list with TLS 1.2 and without 1.3 | `TLS`, at risk from quantum. The post quantum key exchange needs TLS 1.3 |
| `if (!settings.tls13) options.maxVersion = 'TLSv1.2'` | `TLS`, only in the list for a full inventory. A condition decides if TLS 1.3 is used, so look at the setting behind it |
| `context.set_ecdh_curve("prime256v1")` | `ECC`, at risk from quantum. Only an older key exchange is allowed, so the post quantum one cannot be used |
| `SSL_CTX_set_cipher_list(ctx, "RC4-SHA")` | `RC4`, weak today |
| `minVersion: 'TLSv1.2'` | `TLS`, only in the list for a full inventory. It does not change the exit code |

The newest versions of many libraries choose the post quantum key exchange by themselves. A setting like these can switch it off without anyone noticing.

The tool shows a setting only when the code has the value itself. A value may also stand in [a constant of the same file](#constants-and-later-steps). It can also come from [the call of a function of your own](#functions-of-your-own). It says nothing when the value comes from another file in another way, from the environment or from the result of a function, or when the code leaves the choice to the library. Code can also change a setting again later, so check the running system. For a server that anybody can reach, `quantum-check web` does that.

If a program needs an old version on purpose, for example to test other servers, [mark the line](#mark-a-finding-you-have-checked).

### Connections, keys and certificates without a method

Many lines use cryptography and name no method. The report lists them too, so that your list is full. They do not count as at risk and do not change the exit code:

| In the code | In the report |
| --- | --- |
| A connection with TLS that leaves the version to the library, such as `ssl.create_default_context()` in Python, `SslContextBuilder.forClient()` of Netty, `new SslStream()` in C# or `SSL_new()` in C | `TLS`, only in the list for a full inventory |
| A key or a certificate that is read, such as `context.load_cert_chain()` in Python, `pool.AppendCertsFromPEM()` in Go or `SSL_CTX_use_PrivateKey_file()` in C | A line under `used, but the method is not clear from the code` |
| A question to the keychain of Apple for a key, as in `SecItemCopyMatching()` | The method, when the question names it, as in `kSecAttrKeyTypeRSA`. A key with RSA or an elliptic curve is at risk. Without a kind, a line under `used, but the method is not clear from the code` |

When a line reads a key, look at the key itself. A question for a password in the keychain is not listed.

## Settings of servers

The tool reads the TLS versions, ciphers and key exchange groups that these programs are told to use:

| Program | Files | What it reads |
| --- | --- | --- |
| nginx, Apache | `nginx.conf`, `httpd.conf`, `apache2.conf`, `ssl.conf` and other `.conf` files, and the files in `sites-available` and `sites-enabled` | For example `ssl_protocols`, `ssl_ciphers`, `ssl_ecdh_curve`, `SSLProtocol` and `SSLCipherSuite` |
| HAProxy | `haproxy.cfg` | The versions, ciphers and curves in the `ssl-default-bind-…` and `ssl-default-server-…` settings, and on a `bind` or `server` line |
| Caddy | `Caddyfile`, `Caddyfile.…` and `….caddyfile` | `protocols`, `ciphers`, `curves` and `key_type` in a `tls` block or in a snippet for one, `key_type` at the top, and `tls_curves` |
| lighttpd | `lighttpd.conf` and other `.conf` files | `ssl.openssl.ssl-conf-cmd`, and the older settings such as `ssl.cipher-list` |
| Traefik | YAML and TOML files with any name | `minVersion`, `maxVersion`, `cipherSuites` and `curvePreferences` in `tls.options` and `serversTransports`, and the `keyType` of new certificates |
| Envoy | YAML files with any name | The oldest and the newest version, the ciphers and the curves in `tls_params` |
| Postfix | `main.cf` and `master.cf` | The protocols, ciphers and curves of `smtpd`, `smtp`, `lmtp` and `tlsproxy` |
| Dovecot | `dovecot.conf` and other `.conf` files | `ssl_min_protocol`. The ciphers and curves are not read yet |
| PostgreSQL | `postgresql.conf` | `ssl_min_protocol_version`, `ssl_max_protocol_version`, and old ciphers in `ssl_ciphers`. The groups are not read yet |
| MySQL, MariaDB | `my.cnf` | `tls_version`. The ciphers are not read yet |
| Redis | `redis.conf` and other `.conf` files | `tls-protocols`. The ciphers are not read yet |
| OpenSSH | `sshd_config` of the server, `ssh_config` of the client, and the files in `sshd_config.d` and `ssh_config.d` | Key exchanges, host keys, ciphers and MACs |
| OpenSSL | `openssl.cnf` | Versions, ciphers and groups |

Some programs let you name only the versions to leave out. `smtpd_tls_protocols = !SSLv2, !SSLv3` in Postfix leaves TLS 1.0 and 1.1 in, so the report has `legacy TLS` for them. The settings allow these versions. The TLS library on the server can still refuse them.

What the report says about a version of TLS:

| In the settings | In the report |
| --- | --- |
| TLS 1.0, TLS 1.1 or SSL | `legacy TLS`, weak today |
| TLS 1.2 and TLS 1.3, or TLS 1.2 as the oldest version | `TLS`, only in the list for a full inventory. This is a good setting |
| TLS 1.2 without TLS 1.3, or TLS 1.2 as the newest version | `TLS`, `unknown`. The post quantum key exchange needs TLS 1.3, so find out why it is not allowed |

Up to version 0.19.0, TLS 1.2 and TLS 1.3 were always `unknown` here, also in a good setting.

The tool reads what is in the file. It says nothing about a setting that is not there, because then the program decides, and nothing about a value that comes from another setting. For a server that anybody can reach, `quantum-check web` and `quantum-check mail` show what it does.

## Check smart contracts and wallets

In Solidity files (`.sol`) it finds where a contract checks a signature:

- `ecrecover`, and the hashes `keccak256`, `sha256` and `ripemd160` for the inventory
- the same work at a fixed address of the chain, as in `address(1).staticcall(data)` or `staticcall(gas(), 0x100, ...)` in assembly. The addresses for proofs on the curves BN254 and BLS12-381 are read too
- `ECDSA`, `SignatureChecker`, `P256`, `RSA` and `WebAuthn` of OpenZeppelin and Solady, also after `using ECDSA for bytes32`
- contracts that are built on one that checks signatures, such as `ERC20Permit`, `ERC20Votes` and `SignerECDSA`, and the `ERC20` of Solady and Solmate, which has `permit` in it

A library with one of these names that comes from a file with another name is `unknown`, and you decide. The address for large numbers (`modexp`) is not listed, because it is used for much more than RSA. A contract that asks another contract, as with `permit` on a token, is not read either. The same goes for a call on a fixed address that also sends money or sets a limit, as in `address(1).staticcall{gas: 5000}(data)`.

Files that end in `.t.sol` are tests. In a Foundry project, `lib/<name>/src` and `lib/<name>/contracts` are copied libraries. Both are listed and do not count, unless you ask for them.

For wallets it reads the calls of `ethers`, `viem`, `web3`, `secp256k1` and `@noble/secp256k1` in JavaScript and TypeScript, and of `eth-account`, `eth-keys`, `web3`, `coincurve` and `ecdsa` in Python. It also lists these libraries in dependency files.

A blockchain decides which signatures it can check, so a contract cannot simply change to a new method. What you can do now is in `quantum-check fix signatures`.

## Languages that are not read

When a folder has source code in a language that this version does not read, such as Dart, Scala or Perl, the report says so right after the line `Found`:

```text
Found: nothing
Not read: 12 Dart files and 3 Scala files. This version does not read source code of this kind, so this report says nothing about it.
```

It is a note and no gap, so the exit code stays the same. In the JSON report it is `coverage.not_read`. Files of a container image are not counted this way.

## Save an inventory file (CBOM)

```sh
quantum-check code --cbom inventory.cdx.json ./my-project
```

This makes a CBOM, which is short for cryptography bill of materials. It is a list of the cryptography that was found, in the open CycloneDX 1.7 format, so other tools can read it. Use a new file name each time. The tool never writes over an older file.

Each entry has what the file shows: the kind of method, its mode and padding, its security level, its identifier (OID), the dates of a certificate and the place in your code. A field that the code does not show stays empty, because a guess in an inventory is worse than a gap. When the code does not say which method a call uses, the entry says that too, so that somebody can look there. The report ends with a line that counts how many of the fields that India's CERT-In lists for such an inventory are filled.

The names in certificates can show people and internal servers, so they are left out. `--certificate-names` adds them.

## Change what the report found

`quantum-check fix` lists short guides, and the report says which ones fit your findings. This prints one:

```sh
quantum-check fix nginx
```

[A plan](#turn-a-report-into-tasks) names the right guide for each task. A guide says what to change, which versions it needs, how to test it, how to undo it and where the maker of the software explains it. It works without the internet. You can also [read them here](../fixes).

If you use an AI coding tool, `quantum-check fix --for-ai nginx` prints the same guide as a task, with the rule to change nothing else. Read the change before you accept it. Quantum Check itself never changes your files.

### Turn old TLS off with a patch

From version 0.21.0 on, `quantum-check patch` makes one kind of change ready for you. It prints a patch that turns SSL 2.0, SSL 3.0, TLS 1.0 and TLS 1.1 off:

```sh
quantum-check patch --save old-tls.patch ./my-project
```

```diff
--- a/server/nginx.conf
+++ b/server/nginx.conf
@@ -1,5 +1,5 @@
 server {
   listen 443 ssl;
   server_name books.example;
-  ssl_protocols TLSv1.1 TLSv1.2 TLSv1.3;
+  ssl_protocols TLSv1.2 TLSv1.3;
 }
```

It changes no file. Read the patch first. Then put it in, in the folder that you checked:

```sh
cd my-project
git apply ../old-tls.patch
```

`git apply -R ../old-tls.patch` takes it out again. Without Git, use `patch -p1 < ../old-tls.patch`.

| It does | It does not |
| --- | --- |
| Take old versions out of a list that has TLS 1.2 too | Change keys, signatures, ciphers or the key exchange. The other side must change with them, so [the guides](#change-what-the-report-found) are for that |
| Raise the lowest version to TLS 1.2 | Raise a newest version, or choose a new policy of a cloud service |
| Read each file again with the change in it, before it shows the change. The old version must be gone, and nothing else may be different | Test your program or your server. Do that before you use the change |

It knows the settings that a check finds: servers such as nginx, Apache, HAProxy, Dovecot, PostgreSQL and MySQL, Terraform and other files for the cloud, and code in the languages that the check reads. For CloudFront, which has names of its own, the new value is `TLSv1.2_2021`. A distribution with addresses of its own (`vip`) is left to you, because it knows only some of the names.

What has no clear answer is listed below the patch, with the reason. That is so for a list without TLS 1.2, for a program that asks for one old version or chooses between two, for a version name that the tool does not know well, and when two settings must change together. It is also so for Postfix: a mail server that knows only old versions would then send without any encryption, so that is for you to decide.

**Programs, phones and visitors that know only TLS 1.1 or older can no longer connect afterwards.** Look into your logs before, if you may still have some.

Test code and copied libraries stay as they are. `--include-tests` also changes test code. The exit code is 0, with or without a patch, 3 for a wrong option and 4 when it could not run.

## Use the result in your own scripts (JSON)

`--format json` gives the same result for a computer to read. This counts the `at_risk` findings with [jq](https://jqlang.org):

```sh
quantum-check code --format json ./my-project | jq '[.observations[] | select(.result == "at_risk")] | length'
```

For the bookshop it prints `3`.

## Save a SARIF file for other tools

```sh
quantum-check code --sarif quantum-check.sarif ./my-project
```

SARIF is a format that GitHub and many code editors show beside the code. The file has every `at_risk` finding, and certificates that have expired or end soon. An `at_risk` finding that does not count is in it as suppressed, with the reason. The `unknown` findings stay in the other reports, because they need a question and not a change. A SARIF file needs file names, so this option turns on `--show-paths`. Names that suggest a secret stay hidden.

## Stop only on new problems (baseline)

An older project may have many findings that you already plan to change. Save a report of today's code once:

```sh
quantum-check code --format json ./my-project > quantum-check-baseline.json
```

Later checks that get this file as a baseline count only what is new:

```sh
quantum-check code --baseline quantum-check-baseline.json --fail-on-risk ./my-project
```

Each finding has a `match_key`, which stays the same when lines move or spaces change. When the line itself changes, the finding counts as new. So does a key that gets too small, or a version of TLS that gets older, when its value stands in another line. A library in a dependency file keeps its key when only its version changes. If the baseline has none of the findings of this folder, the report says so, in case it was made from another folder. Findings from the baseline are still in the report, with the words "already in the baseline". If the baseline cannot be read, the tool says so, and every finding counts. Make the file with version 0.7.0 or later.

A new version of Quantum Check can find more in the same code. A finding that the older version did not know counts as new, so make the baseline again after you move to a new version, or give the earlier code as a folder, which is then checked with the same version.

The baseline can also be a folder with an earlier version of the code. Then it is checked first, in the same way:

```sh
git worktree add ../before main
quantum-check code --baseline ../before --fail-on-risk .
```

The report also says how many `at_risk` findings of the baseline are gone.

## Mark a finding you have checked

Write this in a comment on the line, or on its own line just above it:

```python
key = rsa.generate_private_key(65537, 2048)  # quantum-check: ignore: only signs test data
```

The words after the second colon are your reason, and the report shows them. The mark works in the comments of every language the tool reads, in the `{{-- --}}` of Blade, in server settings, and in Terraform and Kubernetes files. A mark inside a string does not count.

A mark can have an end date, written as year, month and day. After that day (UTC) the finding counts again, and the report says that the mark has ended:

```python
key = rsa.generate_private_key(65537, 2048)  # quantum-check: ignore until 2027-06-30: the old tills need it
```

When the date cannot be read, such as `2027-13-45` or `30.6.2027`, the mark does not hold. The finding counts, and the report names the line with the mistake, in the code or in the ignore file. The rest of the check goes on. Up to version 0.19.0, such a mark had no end.

For a library in a dependency file, such as `package.json` or `requirements.txt`, use the ignore file.

For whole folders or files, make a file named `.quantum-check-ignore` at the top of the folder you check. Each line has one pattern, like a `.gitignore` file:

```text
# Made by a code generator
generated/
*.min.js
/scripts/old-deploy.sh
legacy/ # until 2027-06-30: goes away with the old shop
```

A pattern without a slash matches a name anywhere. A pattern that ends with a slash matches folders only. `**` stands for any number of folders. A line that starts with `!` is not supported and is left out, with a note in the report.

A marked finding is never hidden. It is listed under **not counted** with its reason, and the JSON report gives `"ignored": true`.

## Check software without its source code

Much of the software in a company was bought, or only the finished program is left. This looks into it:

```sh
quantum-check program --show-paths app.jar
quantum-check program --show-paths --html report.html ./server
quantum-check image --programs --show-paths shop.tar
```

Give it one file or a folder. Nothing is started and nothing is unpacked to your disk. All reports work as for source code, also `--audit-pack`, `--cbom` and `--rules`.

| Kind of program | What it shows |
| --- | --- |
| Java: `.jar`, `.war`, `.ear`, `.aar` and `.class`, also for Kotlin and Scala | Each call with its source file and line, as in `app.jar/com/acme/Keys.java:13`. Archives in archives are opened too |
| .NET: libraries and programs | Each method with its class, as in `Acme.dll/Acme/Billing/Keys.cs`. A .NET program does not hold line numbers |
| Go, also without its symbols | Each call with its source file and line, and the version of each library |
| C, C++, Rust and others for Windows, Mac and Linux | The functions it takes from OpenSSL, Windows and other libraries, and the version of a library that is part of it. No lines |
| `.whl`, `.nupkg` and `.zip` files | The source code, programs and settings in them |

What to know about the result:

- A compiled program shows less than its source code. In our samples most calls were found, but names that are put together while the program runs are not visible, and neither are calls by reflection.
- These are not read yet: code that was scrambled or packed, native code made ahead of time from Java or .NET, .NET programs in one single file, Android DEX files and compiled Python.
- A program that brings its own cryptography, as many in Rust do, shows its libraries and some known tables, such as those of AES and SHA-256. It does not show where they are used.
- A key size is only given when it is certain. When it can change while the program runs, the finding has no size.
- A library that is a file of its own often does not say its version. OpenSSL says its main number, such as 3.
- Files with a password inside an archive are not read. The other files are, and the report names the gap.
- `--timeout` and `--max-file-bytes` also hold for a program that was made to use up time or memory. What is left out is a gap in the report.
- Libraries that were copied into the software are listed and do not count. `--include-vendored` counts them.
- Read the license of bought software first. Some do not allow you to look inside.

## Join the lists of your suppliers

You can ask suppliers for a list of the cryptography in their software, a CBOM. Some send one, some send only a list of libraries (SBOM), and each tool writes it in its own way. This makes one list of all of them and your own reports:

```sh
quantum-check merge --html all.html --csv all.csv --cbom all.cdx.json lists
```

`lists` is a folder with JSON files. You can also name the files one by one. The name of a file is the name of its supplier, so `Harbor Mail.cdx.json` is Harbor Mail. To give another name, write `"Harbor Mail=list.json"`.

It reads JSON reports of this tool, CycloneDX lists from any tool, and SPDX lists. All of them have to be JSON.

The result says:

- **Which method is in which software**, in one spelling. `SHA256withRSA` in one list and `RSA-2048` in another are both RSA. What is weak today and what a quantum computer could break comes first.
- **Which libraries with cryptography** the lists name, with their versions.
- **When certificates end.**
- **What to ask each supplier**, because the list leaves it out: key sizes, a date, places in the software, or the methods, when it only names libraries.

`--cbom` saves the entries of all lists in one CycloneDX file, below an entry for each supplier. Test code and examples in reports of this tool are left out, because customers do not get them. `--csv` saves a table for a spreadsheet.

A list that cannot be read is named in the result, the others are joined, and the exit code is 2. That is also so for a file in the folder that was cut off or that is a list in another form than JSON, such as `.cdx.xml` or `.spdx`. Other JSON files in the folder, such as `package.json`, are only named.

The result repeats what the lists say. Nobody checks if they are complete or true. To check a supplier's software yourself, [look into the program](#check-software-without-its-source-code).

## Use it with Docker

This checks the folder you are in. The container can only read it, and it has no network:

```sh
docker run --rm --network none -v "$PWD:/src:ro" ghcr.io/cybrsoldier/quantum-check code --show-paths .
```

A website check needs the network and no folder:

```sh
docker run --rm ghcr.io/cybrsoldier/quantum-check web --authorized example.com
```

The image holds the program of the release and nothing else, for Intel, AMD and ARM computers. Use `:0.22.0` at the end of its name to stay on one version. To save a file with `--cbom` or `--sarif`, leave out `:ro`.

## When newer browsers cannot connect

Newer browsers begin a connection with a longer message, because it has a key for the new key exchange in it. It often arrives in two pieces. Some older servers, firewalls and load balancers read only the first one. Your website then fails for these browsers, and works for everybody else.

`quantum-check web --authorized www.example.com` tries this from version 0.16.0 on, and says one of these at the end:

```text
Newer browsers: fine. It answers the longer first message of these browsers, also when that comes in two pieces.
```

```text
Newer browsers: may fail. It answers a short first message, and stays silent after the longer one of these browsers. The cause can be the server, or a firewall or load balancer on the way.
  How to find the cause and change it: quantum-check fix connections
```

For this the check makes two more connections, and up to twelve when some of them fail. A failure is only reported when it happens three times, and the server answers each time after that in the way that worked before.

- The check cannot see which part is the cause. The guide `quantum-check fix connections` shows how to find it.
- It is about the way from your computer to the server. From another network, the way can have other parts.
- `unknown` comes with the reason. When the server stopped answering during the test, try it again later. When there was not enough time, give it more, as in `--timeout 1m`. Some servers take only key exchanges that few browsers offer. Then the test cannot tell anything about the length of the message.
- This is no weakness in the cryptography, so it does not change the exit code. For a script, read `newer_browsers.result` in the JSON report: `works`, `may_fail` or `unknown`. When the server answers none of our first two connections, there is nothing to compare with. Then the line and `newer_browsers` are not there.

## Check an SSH server

Use this only for a server you own or may check. It must have a public address:

```sh
quantum-check ssh --authorized server.example.com
```

The check asks the server which methods it offers and then closes the connection. It agrees no key and does not sign in. The server can write the connection to its log. `--port 2222` checks another port.

`ready` means that the server offers a post quantum key exchange. A connection uses it only when the client knows it too. Older key exchanges that are offered beside it are listed as `at_risk`, because older clients still get them. The same goes for host keys, which are all classical on most servers today. So `--fail-on-risk` ends with 1 for nearly every server.

The list does not say how large the host key is, and the check does not verify whose server it is.

## Check the mail servers of a domain

```sh
quantum-check mail --authorized example.com
```

This looks up the servers that receive mail for the domain, connects to each one on port 25 and asks for an encrypted connection (STARTTLS). It then does the same two TLS checks as for a website. It sends no mail and does not sign in.

- **Many home and office networks block port 25.** The report then says that the servers could not be checked. Try again from a server that may send mail.
- **`unverified` beside the certificate is common.** Mail servers usually send to each other even when a certificate cannot be verified. The key exchange is reported either way.
- A server that offers no encryption at all is `at_risk` and weak today.

Some servers accept only a real name in the greeting. `--mail-name mail.example.com` sets one. The default, `quantum-check.invalid`, says nothing about you.

## Check a login system

[Get the tool](../README.md#try-it) first, if you do not have it yet.

When a person signs in, the login system gives each app a signed note that says who they are, a login token. Someone who can forge that signature can sign in as anyone. This check shows which signatures your login system offers:

```sh
quantum-check login-system --authorized https://login.example.com
```

Use the address that your own apps are set up with. It can be one at a login provider, also one that a provider shares between its customers. Many have a path, as in `https://login.example.com/realms/staff`. It must have a public address and use `https`.

The check reads the two pages that every app reads as well: the settings of the login system (OpenID Connect, or OAuth) and its public keys. It makes three requests at most, and needs no account, password or token. The report names each server it contacted, because the keys can be on another one. It follows no redirect, and gives you the new address in its place.

| Result | What it means |
| --- | --- |
| `at_risk` | It publishes at least one RSA or elliptic curve key for signatures. This is common today. When the keys cannot be read, a list with older methods and without ML-DSA gives the same result, and the report says so |
| `at_risk` and weak today | An RSA key is smaller than 2048 bits, or the page of public keys also shows what looks like the secret part of a key. Have it replaced now |
| `ready` | It publishes only keys for ML-DSA, the new signature for login tokens ([RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html)) |
| `unknown` | It publishes no key for signatures, one of a kind that this check does not know, or only a key for ML-DSA that its list has no method for |

- **The keys decide, and not the list of methods.** OpenID Connect asks every login system to keep RS256 in its list, also one that has moved on.
- **It stays `at_risk` while an older key is there.** An app that accepts the older key could still be fooled. The report says separately whether ML-DSA is offered already.
- **Often you cannot change it yourself.** If a provider runs your login system, only they can. The report has the question to ask them.
- **Test your apps before your provider changes.** Some login libraries stop working when a key of a new kind appears on the page, even if they do not use it. The OpenID Foundation [describes this](https://openid.net/post-quantum-openid-connect/).
- **Connections come first.** They can be recorded today and read later, and a signature cannot. Check the same server with `quantum-check web`.

The pages do not show which signature each app gets or still accepts, how access tokens are signed, whether a key is in use, or whether an app has keys of its own at another address. SAML is not checked.

`--fail-on-risk` ends with 1 for nearly every login system today. A key for encryption, a shared secret (HS256) and a method without a key are listed and do not count.

## Check this computer

A server can be ready, and your own `curl` or Python still asks for the old key exchange. This looks at your side, with one command and no settings. It is part of version 0.16.0 and later.

```sh
quantum-check computer
```

This is a made-up example:

```text
2 of 5 checked programs are ready for the new key exchange.

programs · ready
  openssl · /opt/homebrew/bin/openssl
  Python · /opt/homebrew/bin/python3

programs · at risk from quantum
  curl · /usr/bin/curl
    It does not offer the new key exchange
    It offers: X25519, P-256, P-384, P-521
  Python · /usr/bin/python3 · not the first in PATH
    It does not offer the new key exchange
    It offers: X25519, P-256, P-384
  ssh · /usr/bin/ssh
    It knows the new key exchange and asks for an older one first, so it gets the older one from most servers
    It offers: ecdh-sha2-nistp256, mlkem768x25519-sha256, and 10 more

keys for SSH
  own keys: 1 with Ed25519
  known servers: 5 with Ed25519 · 2 with ECC P-256
```

At the end, it says what to do first, such as which program to update.

`--html report.html` saves the same as a page to share, and `--picture` as a small picture. Both have one box for each program, in up to four groups: to change now, can wait, without an answer, and ready. A program can wait when another one with the same name comes before it in `PATH`. A report names programs of the computer and files with settings, so share it with people you trust and not in public.

**What it looks at:**

| Part | How |
| --- | --- |
| `curl`, `git`, `openssl`, Python, Node.js, PHP, Ruby, Java and .NET | It starts each one that is in a folder of `PATH` with a small fixed command, lets it connect to an address on this computer, and reads what it offers. For Java, it also looks in `JAVA_HOME`, and it starts `keytool`, which comes with Java. A version number alone can mislead: the `curl` of a Mac can be new and still not offer the new key exchange |
| `ssh` | It asks `ssh -G` for its settings. This connects to nobody. `ssh` then runs the commands in lines with `Match exec` of your settings, as it does each time you use it |
| Keys for SSH | It reads the files that end with `.pub`, `authorized_keys` and `known_hosts` in the folder `.ssh` of your home folder, and the known servers for everybody in `/etc/ssh`, and counts the kinds of keys |
| Settings | It reads the lines about TLS in `openssl.cnf`, the settings of an SSH server on this computer, and the files that they include. A list of groups without the new key exchange is a finding, because it holds back every program that follows it. A file that only an administrator can read is a note |

**What it does not do.** It never opens a private key. It asks nobody on the internet: each program connects only to Quantum Check, in an empty folder that is removed again. It changes none of your files or settings. The report does not have the names of your keys and of the servers that you know, unless you add `--show-paths`.

**What it cannot say.** A program of your own can have TLS settings of its own. For those, use `quantum-check watch`, which comes next. It also has an address for browsers and phones, which are not in this list. Another program that is not in `PATH` is not found.

If you do not want any program to be started, add `--no-start`. Then you get only the keys and the settings.

A program that gives no answer is `unknown`, and the exit code is then 2. `--allow-unknown` gives 0 instead. A computer without any of these programs gets a short report and the exit code 0, unless its settings or keys leave a question open. `--fail-on-risk` gives 1 also for a usual key for SSH, even when every program is ready. AI coding tools cannot use this check through the [MCP server](mcp.md).

**Your keys for SSH** are in the list as `at risk from quantum`, and they can wait. They prove who you are at the moment when you sign in, so a connection that is recorded today does not help an attacker later. From version 10.6 on, OpenSSH has a post quantum key for them, `ssh-mldsa44-ed25519`. It works only where the other side is that new too. Where the rules of NIST apply, a key with Ed25519 or P-256 cannot wait longer than 2027, and one on P-384 is a step in between. A DSA key, or an RSA key below 2048 bits, is `weak today` and cannot wait.

## See what your own programs use

A connection gets the new key exchange only when both sides know it. `quantum-check web` looks at your server. This looks at the other side: your program, a script or a tool, while it works. It is part of version 0.16.0 and later.

```sh
quantum-check watch -- node server.js
```

Write your own command after the two dashes. It starts as always, with your rights, and can do all that it normally does. When it ends, or when you press Ctrl C, you get a list of the servers it asked:

```text
1 of 2 connections of this program used the new key exchange. It ended by itself.

ready
  api.example.com · X25519MLKEM768 · TLS 1.3
    The program and the server agreed on the new key exchange

at risk from quantum
  old.example.com · X25519 · TLS 1.3
    The program offered the new key exchange, and the server did not take it
    Who has to change: the server
```

**Who has to change** is the part that matters. When it is the program, a newer version of it or of its language often is enough. When it is the server, tell the people who run it.

**How it works.** The program gets a few settings, such as `HTTPS_PROXY`, that send its connections through Quantum Check on your own computer. There it reads the first message of each side, which is never encrypted, and passes the content on byte for byte. It decrypts nothing, installs no certificate and keeps no content. The way is open only on this computer, needs a password that only your program gets, and closes when the program ends. If `HTTPS_PROXY`, `HTTP_PROXY` or `ALL_PROXY` already names a proxy (http, https or SOCKS 5), the connections go on through it. A proxy that is only in the settings of your system is not used.

**What it does not see:**

- A program that does not follow these settings. The report then says that no connection was seen, and never that all is well. Java, the file functions of PHP, Node.js before the versions 22.21 and 24.5, and many programs with windows are like this. For those, use the address below.
- Connections over QUIC, as in HTTP/3, and those to databases, over FTP and over SSH.
- What a program offers by itself when it leaves the encryption to a proxy, as some older ones do. The report says so.
- What another program does that was running before, such as a service that your command only calls.

The report has the names of the servers and of the program, and not the arguments of your command, because they can hold a password. What your program prints goes to standard error, so `--format json > result.json` saves only the report.

A program that never ends, such as a server, can be stopped after a time with `--for 1m`. The other programs that it started are stopped with it. The exit code follows the [same rules](#exit-codes-for-scripts) as the other checks, whatever your program ended with, so `--fail-on-risk` gives 1 for an old key exchange.

### A phone, a browser or an SSH program

Without a command, you get an address:

```sh
quantum-check watch
```

Open it in a browser, or with any other program on this computer, and each visit says what that program offers. For a phone, a tablet or another computer, use `quantum-check watch --network` and open the address that is shown there. Then every device that can reach your computer can open it until you press Ctrl C. On a rented server without a firewall, that can be the whole internet. It gives out nothing but the result.

The browser warns about the certificate, because nobody knows it. That is expected. The result is already there, so you do not need to go on past the warning.

A program with TLS does not say its name when it connects, so two browsers that offer the same stand on one line, with the number of visits. To tell them apart, start the check once for each browser.

A program can also know the new method and still send a key only for an older one. Many servers then take the older one, because that is faster. The result says so.

For an SSH program, use the port that is shown: `ssh -p 50123 127.0.0.1`. The connection ends at once, and the result says what the program asks for first. That order decides in SSH. A program that knows the new method and asks for an older one first gets the older one from most servers. We saw this on a Mac, where a setting of the system puts `ecdh-sha2-nistp256` first. This line at the top of `.ssh/config` in your home folder changes it:

```text
KexAlgorithms ^mlkem768x25519-sha256
```

AI coding tools cannot use this check through the [MCP server](mcp.md), because it starts programs.

## Read the certificate chain

`web` and `mail` list the certificates up to the trusted root, with the method, the size and the days left of each one. The names in them are left out. `--certificate-names` adds them.

The report has a note when an authority in the chain of a website has a P-256 key. The large browsers stop trusting such public chains on 15 March 2027. The note does not change a result or the exit code. The next part has a check for this alone.

## Check for P-256

```sh
quantum-check p256 ./my-project
quantum-check p256 --authorized www.example.com
quantum-check p256 --authorized --show-paths ./my-project fullchain.pem www.example.com
```

[Chrome](https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o), [Edge](https://blogs.windows.com/msedgedev/2026/12/04/post-quantum-certificate-changes-coming-to-microsoft-edge/), [Firefox](https://groups.google.com/a/mozilla.org/g/dev-security-policy/c/Hz2eddjL68c) and [Apple](https://github.com/apple/apple-root-program/commit/cd39a393402bfaab4c14a982fffab7a03e223b62) stop trusting public certificate authorities with a P-256 key on 15 March 2027. The first part of the result says if a certificate of yours comes from one:

| Answer | What it means |
| --- | --- |
| `YES` | Every chain that was found from the certificate to a public root has an authority with a P-256 key. Get another certificate before that day |
| `NOT SURE` | Something is missing, such as the certificate of the authority, or a site did not answer. The list says what |
| `NOT FOUND` | Certificates were read, and none is known to be affected |
| `NOTHING TO LOOK AT` | There was no certificate of a site in the files |

The second part lists other places with P-256: keys, SSH keys, server settings, Terraform, Kubernetes and code. The browser rule is not about them. The third part says what could not be checked. `quantum-check fix p256` says what to do.

What to know about the result:

- Certificates in all the folders and files that you name are put together to chains. A link to a file is followed when you name it, as in the `live` folder of Certbot. Inside a folder, links are not followed.
- Only certificates for websites get an answer in the first part. One for mail, programs or code signing is in the second part when its public authority has a P-256 key.
- A PKCS#12 file (`.p12` or `.pfx`) is not opened, and the third part says so.
- A certificate alone can still say something. The [rules for public authorities](https://github.com/cabforum/servercert/blob/main/docs/BR.md) allow a signature with ECDSA and SHA-256 only from a P-256 key, so such a certificate is `NOT SURE` until its authority is there.
- The public authorities are those on the list of Mozilla inside this program. The lists of Chrome, Edge and Apple differ a little.
- A certificate authority of your own is counted as private. Chrome says that it does not block those.
- `--show-paths` also shows the name of a file that has a certificate when the name suggests a secret, such as `fullchain.pem`, because a certificate is public. Other files with such a name keep their short code. A file that you name yourself is shown as you wrote it.
- The other checks do not list a server setting that only names P-256. This one does.
- It opens websites on port 443, but no mail server, no SSH server and no container image. Use `mail` and `ssh` for those.
- A finding does not change the exit code, unless you add `--fail-on-affected`. Then `YES` ends with 1. Something that is not sure or was not checked ends with 2, unless you add `--allow-unknown`.

## Check a container image

Save the image to a file, and check that file:

```sh
docker save --output shop.tar shop:1
quantum-check image --show-paths shop.tar
```

It also reads a folder or a tar file in the OCI layout. The image is not started, and nothing of it is written to your disk. The tool joins the layers as the OCI image specification says and then looks for the same things as in a folder: source code, dependency files, server settings, certificates and key files. It also lists cryptographic libraries such as OpenSSL that Debian, Ubuntu or Alpine have installed, with their version.

What to know about the result:

- Findings in folders of the system and of installed packages are listed and do not count. `--include-vendored` counts them.
- The certificate authorities that the system trusts are one line with their number. `--list-authorities` lists each one.
- A `.quantum-check-ignore` file inside the image is not used, because the image can come from somebody else.
- Compiled programs and Java archives (`.jar`) are opened only with `--programs`. This takes more time and memory. [What it can see in them](#check-software-without-its-source-code)
- Layers packed with zstd and the package database of RPM, as in Red Hat and Fedora, cannot be read. The report names them as gaps.
- If the file holds several images, the first one is checked. Choose another with `--select linux/arm64` or its name.

A private key that an image holds is reported as a key file without its content. Everybody who has the image has that key.

## Add rules for your own libraries

Quantum Check can look for calls of a library that it does not know. You describe the calls in a small file, with examples, and no programming is needed. [rules.md](rules.md) shows how.

```sh
quantum-check rules test my-rules.json
quantum-check code --rules my-rules.json ./my-project
```

## Check a very large project

If your project is very large, you can give the tool more time and room:

```sh
quantum-check code --timeout 2m --max-entries 200000 --max-total-bytes 1073741824 ./my-project
```

If the tool reaches a limit, it says what it could not check.

## Exit codes, for scripts

| Code | Meaning |
| --- | --- |
| 0 | Finished |
| 1 | Finished with an `at_risk` result, when you use `--fail-on-risk`, or with an official date that has passed, when you use `--fail-on-dates` |
| 2 | Finished, but a result is `unknown` or part of it could not be checked. A `new_method` alone does not count |
| 3 | A wrong option or input |
| 4 | It could not run or save the report |
| 5 | You did not confirm permission, or the site, server or login system is not public |
| 130 | Stopped by pressing Ctrl C twice |

Only findings that count change the code. Findings under **not counted**, and findings that are already in the baseline, do not.

`--allow-unknown` gives 0 in place of 2, for a pipeline that should go on. `quantum-check diff` uses 0, 3 and 4, and 1 with `--fail-on-new-risk`. `quantum-check plan` uses 0, 3 and 4. How much is in a plan never changes its exit code.

Code 2 comes before code 1. A project with both `unknown` and `at_risk` results gives 2, so read the report, or its JSON form, and do not rely on code 1 alone.

## Check that your download is really ours

Each release has a `SHA256SUMS` file, a list of its parts and a signed record of where it was built. With the [GitHub command line tool](https://cli.github.com):

```sh
gh attestation verify quantum-check_0.22.0_linux_amd64.tar.gz --repo cybrsoldier/quantum-check
```

For the Docker image:

```sh
gh attestation verify oci://ghcr.io/cybrsoldier/quantum-check:0.22.0 --repo cybrsoldier/quantum-check
```

The Mac download is not registered with Apple yet, so macOS may warn you the first time. Homebrew builds the tool on your own computer, which avoids that.
