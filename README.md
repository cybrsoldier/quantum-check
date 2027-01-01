<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/banner-dark.svg">
    <img src="docs/images/banner-light.svg" width="100%" alt="Quantum Check. Find the old locks in your code before a quantum computer can pick them. Free, open source, runs on your computer.">
  </picture>
</p>

<h1 align="center">Post quantum cryptography scanner for code, containers and servers</h1>

<p align="center">
  <a href="https://github.com/cybrsoldier/quantum-check/actions/workflows/test.yml"><img src="https://github.com/cybrsoldier/quantum-check/actions/workflows/test.yml/badge.svg?branch=main" alt="Automatic tests"></a><br>
  <a href="https://github.com/cybrsoldier/quantum-check/releases/latest">Latest version</a> ·
  <a href="LICENSE">Free, Apache 2.0 license</a>
</p>

**Quantum Check finds the cryptography in your code, container images and servers that a large quantum computer could break one day, such as RSA and elliptic curves.** It also finds what is weak today, such as old TLS versions and small RSA keys. You get the file and the line, a short list of tasks, and guides for the common changes that say how to test and undo them. A check of code runs on your computer and sends nothing anywhere.

It is a free **cryptography scanner** for the command line, your editor, GitHub and AI coding tools. It makes a **cryptographic inventory** (CBOM) of the encryption, signatures and hashes you use, and helps you plan the move to **quantum safe** methods.

<p align="center">
  <img src="docs/images/demo.svg" width="100%" alt="Quantum Check in four steps, with the made up bookshop Pebble Books. 1 Find: it finds legacy TLS in server/nginx.conf on line 4, and RSA in api/receipts.py and web/login.js. 2 Plan: quantum-check plan makes three tasks and one question from the list, and old TLS comes first. 3 Change: the guide for nginx says to take TLSv1.1 out of the settings. 4 Check again: the first task is gone, and the others are still there.">
</p>

<p align="center">
  <a href="#try-it">Try it</a> ·
  <a href="docs/quick-start.md">Quick start</a> ·
  <a href="#read-your-report">Read your report</a> ·
  <a href="#fix-what-it-found">Fix it</a> ·
  <a href="#what-it-finds">What it finds</a> ·
  <a href="#ways-to-use-it">Ways to use it</a> ·
  <a href="#check-every-pull-request">GitHub Action</a> ·
  <a href="#how-accurate-is-it">Accuracy</a> ·
  <a href="#questions-people-ask">Questions</a>
</p>

## Why look now?

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/why-now-dark.svg">
  <img src="docs/images/why-now-light.svg" width="100%" alt="Comic in three parts. Today: sealed letters travel along a line, and a masked thief copies them into a sack, saying they can't read them yet but will keep them. One day, nobody knows when: the thief finds a huge master key labelled quantum computer and says at last. The same day: the old letters lie open, a health file, a contract and a design, and the thief says they are still worth reading.">
</picture>

Someone can copy your locked data today and wait for the key. If that data must stay private for many years, such as health records or contracts, the risk starts on the day it is copied. People call this **harvest now, decrypt later**. Changing locks also takes time, so it helps to know early where they are.

**New to this?** Cryptography is the set of locks that protects logins, payments and saved files. Many of those locks use RSA or elliptic curves. They are strong today, but a large quantum computer could open them. Nobody has built one that big yet, and nobody knows when it will happen. New locks, called **post quantum cryptography** or PQC, are ready. To change a lock, you first have to know where it is. That is what this tool is for.

## What it does for you

- **Finds** old cryptography in 12 programming languages, settings, certificates, containers and finished programs
- **Checks** websites, SSH servers, mail servers and login systems that you own
- **Looks at your computer**, and says which of its programs are ready
- **Watches** your own programs, and says if the program or the server has to change
- **Explains** each finding in plain words, and says so when it is not sure
- **Goes on after the list**, with tasks, guides and a second check. The next part shows how
- **Keeps watch** in GitHub, GitLab, Azure Pipelines, your editor and AI coding tools

## More than a list

A list alone changes nothing. So Quantum Check also helps with the steps after it:

| Step | What you get | Command |
| --- | --- | --- |
| **1. Find** | Each place, with the file and the line | `quantum-check code --show-paths --format json . > ../before.json` |
| **2. Plan** | A few tasks, the most urgent first. When one change repairs several places, they are one task. When only a person can know, it is a question | `quantum-check plan ../before.json` |
| **3. Change** | A guide for each common change, with a test and a way back | `quantum-check fix nginx` |
| **4. Check again** | What is gone, what is still there, and what could not be checked again | Step 1 again, into `../after.json`, then `quantum-check diff --tasks ../before.json ../after.json` |
| **5. Keep it that way** | A check that stops only on new problems | [GitHub Action](#check-every-pull-request) or [baseline](docs/using.md#stop-only-on-new-problems-baseline) |
| **6. Show it to others** | One folder for auditors and customers: a report, a table of every place, the inventory (CBOM) and draft answers | `quantum-check code --audit-pack ../audit .` |

The files go beside your project and not into it, because they describe your systems.

**[Go through steps 1 to 4 with a small example](docs/quick-start.md)**

## Try it

**1. Get the tool.** On Mac or Linux with [Homebrew](https://brew.sh):

```sh
brew tap cybrsoldier/quantum-check https://github.com/cybrsoldier/quantum-check
brew install cybrsoldier/quantum-check/quantum-check
```

If you already have Go from Homebrew, this may upgrade it to a newer version. A [download](https://github.com/cybrsoldier/quantum-check/releases) leaves your Go as it is.

On Windows with [Scoop](https://scoop.sh):

```sh
scoop bucket add quantum-check https://github.com/cybrsoldier/quantum-check
scoop install quantum-check/quantum-check
```

<details>
<summary><b>Other ways: a download, Docker or Go</b></summary>

- **Download** the file for your system from [Releases](https://github.com/cybrsoldier/quantum-check/releases). On an Intel Mac this is quicker, because Homebrew builds Go first there, which takes about ten minutes.
- **Docker** needs no installation of Quantum Check. [How to use it](docs/using.md#use-it-with-docker)
- **Go** 1.27.5 or newer: `go install github.com/cybrsoldier/quantum-check/cmd/quantum-check@latest`

</details>

**2. Check a folder of code.** This works without the internet:

```sh
quantum-check code --show-paths ./my-project
```

**3. Read the list from the top.** `weak today` comes first, and the last lines say what to do next.

That is all. There is no account, no key and nothing to set up. The [quick start](docs/quick-start.md) goes on from here to a first change, with a small example. Take the list as a fast first look: the tool [misses a lot](#how-accurate-is-it), so an empty list does not mean that there is nothing to find.

<details>
<summary><b>Want to try it on a small example first?</b></summary>

The download has it inside. Open its folder and run this. On Windows, start with `.\quantum-check.exe`.

```sh
./quantum-check code --show-paths ./examples/pebble-books
```

With Homebrew or Docker, one of these does the same:

```sh
quantum-check code --show-paths "$(brew --prefix)/share/quantum-check/examples/pebble-books"
```

```sh
docker run --rm ghcr.io/cybrsoldier/quantum-check code --show-paths /examples/pebble-books
```

If you have Go, this does too:

```sh
git clone https://github.com/cybrsoldier/quantum-check
cd quantum-check
go run ./cmd/quantum-check code --show-paths ./examples/pebble-books
```

</details>

Nothing installed yet? The [free website scan](https://cybrsoldier.com/quantum/check) on the Cyber Soldier site checks a website in your browser. Our server makes the connections there, not your computer.

## Read your report

Pebble Books is a small online bookshop. Nora buys books for many schools and wants to know if the shop is ready.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/cast-dark.svg">
    <img src="docs/images/cast-light.svg" width="92%" alt="The people in the story. Asha writes the code. Ravi owns the bookshop. Nora is a big customer. The collector copies now and reads later. Quantum Check, a green shield with a magnifying glass, looks for the locks.">
  </picture>
</p>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/story-dark.svg">
  <img src="docs/images/story-light.svg" width="100%" alt="Comic in six parts. Monday, 9:00, the question: Nora asks by email, are you ready for post quantum? Asha and Ravi ask where they even use RSA. 9:10, one command: Asha runs quantum-check on the shop's code, and the shield says, I only read your files, I never run them. 9:11, a short plan: turn off old TLS now, look at two RSA keys later, and ask what MD5 is for. The shield says, start with number one, it is weak today. Later that morning, one change: Asha takes the old TLS out of the settings and tests it. The shield says, the guide shows how, you make the change. After the test, checked again: old TLS is gone, two RSA keys are still there, and Asha looked at the MD5, which only names a picture. The shield says, I read the file again, so I can say gone. Later that week, an honest answer: Ravi shows Nora what they use, what changed and what is left. Nora says, clear, thank you both.">
</picture>

The shop and the people are made up, but the result is real. The shop's code is in [`examples/pebble-books`](examples/pebble-books), and you can run the same check yourself. This is what it says. The long notes are cut here, so it is easier to read.

```text
Quantum Check 0.22.0 · code
Coverage: 4 checked / 4 selected · 8 entries visited · 0 excluded
Found: 3 used in code · 1 in files and settings · 3 for the inventory

ready

weak today
  server/nginx.conf:4 · legacy TLS
    Suggested replacement: TLS 1.3, which post quantum key exchange needs, or TLS 1.2 at least

at risk from quantum
  api/receipts.py:4 · RSA
    Suggested replacement: ML-KEM-768 (FIPS 203) if it encrypts or exchanges keys, or ML-DSA-65 (FIPS 204) if it signs
  web/login.js:4 · RSA
    Suggested replacement: ML-KEM-768 (FIPS 203) if it encrypts or exchanges keys, or ML-DSA-65 (FIPS 204) if it signs

unknown
  web/login.js:7 · MD5
    Suggested replacement: SHA-256 or stronger, or for passwords a password hash such as Argon2id, scrypt or PBKDF2

also used, for a full inventory
  server/nginx.conf:4 · TLS · 1.2
  server/nginx.conf:4 · TLS · 1.3
  tools/checksum.go:7 · SHA-256

next steps
  1. Old settings and hashes: they are weak already, so fix them soon.
  2. RSA and elliptic curve keys: find out what each one protects. Keys that protect data come before keys that only sign.
  3. Unknown: ask someone who knows this code what each one is for.
  How to change these, test it and undo it: quantum-check fix nginx node old-hashes python
  As a list of tasks: save this report with --format json, then quantum-check plan <report>
```

Each line gives the file, the line number and what was found. So `web/login.js:4 · RSA` means: open `login.js`, go to line 4, and you will find RSA.

| Word | What it means | What to do |
| --- | --- | --- |
| 🔴 `weak today` | It can be broken without a quantum computer, such as TLS 1.1 or an RSA key below 2048 bits | Change it soon |
| 🟠 `at risk from quantum` | A large quantum computer could break it, such as RSA or an elliptic curve | Put it on your list to change |
| ⚪ `unknown` | Something was found, but the tool cannot tell if it is a risk | Ask someone who knows that code |
| 🟢 `ready` | A server used or offered a method made to resist quantum computers. Only checks of servers give this, so it is empty for code | Nothing today. Check again after changes |

**It says `unknown`. Now what?** Open the line and ask what it is for. In the bookshop, `web/login.js:7 · MD5` makes a name for a picture, so nothing is wrong. If it protected a password, it would be weak today, and `quantum-check fix old-hashes` says what to use. The tool cannot see that difference, so it asks you. The same goes for RSA in certificates and key files.

[Every word, what counts and what the bookshop does with its list](docs/reading-a-report.md)

## Fix what it found

**First, turn the list into tasks.** `quantum-check plan` reads a saved report. It sends nothing and changes nothing:

```sh
quantum-check code --show-paths --format json ./my-project > before.json
quantum-check plan before.json
```

For the bookshop, the plan begins like this:

> **3 tasks and 1 question for a person.** One task is one kind of change, with every place that needs it. Start at the top.
>
> - [ ] 1. **now** · Turn off old TLS in `server/nginx.conf` · QC-d823da28
> - [ ] 2. **later** · Find out what the RSA key is for in `api/receipts.py` · QC-b55f04ff
> - [ ] 3. **later** · Find out what the RSA key is for in `web/login.js` · QC-d7a14e4f
> - [ ] 4. **review** · What is MD5 for in `web/login.js`? · QC-2c280f5d

Below that, each task says why it has this place in the list, what to do now and later, which guide helps when there is one, and what to look for after the change. It does not say who does it or when, so copy it into the tool where you plan your other work.

**Then make one change.** Each guide says what to change, how to test it and how to undo it:

```sh
quantum-check fix nginx
```

**Old TLS can go with a patch.** `quantum-check patch ./my-project` prints a patch that turns TLS 1.1 and older off in your settings and code. It changes no file: you look at it and put it in with `git apply`. This comes with version 0.21.0. [What it changes and what not](docs/using.md#turn-old-tls-off-with-a-patch)

**Then check again.** Save a new report and compare the two:

```sh
quantum-check code --show-paths --format json ./my-project > after.json
quantum-check diff --tasks before.json after.json
```

| Answer | What it means |
| --- | --- |
| `gone` | The new check looked there again and does not find it any more |
| `still there` | The change did not reach it, or not yet |
| `could not recheck` | The new check did not read the place, for example because a file was left out. So it does not say `gone` |
| `repaired` | It is still there, but what was wrong with it is not, such as a key that was too small |
| `no longer counted` | You marked it as checked, or the setting around it is good now |
| `changed` | It is still there, and something else about it is different |
| `moved` | The same is new in another file, so it is still to do |

**And see how far you are.** `quantum-check plan --since before.json after.json` makes a new plan with what is left, and begins with words such as "1 of 3 tasks done". This comes with version 0.21.0. [What counts as done](docs/using.md#see-how-much-is-done)

Check the same folder both times, or everything looks gone. The [quick start](docs/quick-start.md) shows the first three answers with the bookshop.

There are guides for nginx, Apache, OpenSSH, Go, Java, Kotlin, Node.js, Python, C and C++, C#, Rust, PHP, Ruby, Swift, old ciphers, old hashes, small keys, signatures and P-256. Quantum Check never changes your files. You do, or your AI coding tool does after you say yes.

**With an AI coding tool.** Our skill teaches it to check your project, explain the list, and change one thing at a time. It tells the tool to ask you before each change, to run your tests and to push nothing. In Claude Code:

```sh
claude plugin marketplace add cybrsoldier/quantum-check#v0.22.0 --sparse .claude-plugin skills
claude plugin install quantum-check@quantum-check
```

Then ask: *"Check this project for old cryptography."* [Other tools, and how we keep the skill safe](docs/mcp.md#the-skill)

## What it finds

| Language | How it is read | Guides for changes |
| --- | --- | --- |
| JavaScript and TypeScript | Node.js, Bun, Deno, Web Crypto, `node-forge`, `elliptic`, `@noble/curves`, `openpgp`, login tokens (JWT), passkeys, codes for a second login step, signed cookies, certificates and other common packages, also for wallets. The scripts in Vue and Svelte pages too | `node` |
| Python | `cryptography`, `hashlib`, PyCryptodome, pyOpenSSL, M2Crypto, `paramiko`, `asyncssh`, login tokens, passwords, passkeys, the signed cookies of Django, Flask and Tornado, and others | `python` |
| Java | The cryptography of Java, Bouncy Castle, Spring Security, Tink, login tokens (Nimbus, jose4j, jjwt), Jasypt, password4j, Netty, libsignal, and SSH with JSch, sshj and Apache MINA | `java` |
| Kotlin | The same as in Java, what Android adds, such as its Keystore, OkHttp and Conscrypt, and Ktor and cryptography-kotlin | `kotlin` |
| Go | The standard library, `golang.org/x/crypto`, login tokens (go-jose, golang-jwt), Tink, OpenPGP, CIRCL, gnark-crypto and others | `go` |
| C# | .NET with its signed messages and XML, ASP.NET Core, Bouncy Castle, login tokens (Microsoft, jose-jwt, JWT.NET), SSH.NET, NSec, common packages for passwords and login codes, and the functions of Windows | `csharp` |
| Rust | RustCrypto, dalek, ring, aws-lc-rs, rustls, OpenSSL, crates for SSH, login tokens and wallets, sodiumoxide, `blst` and others | `rust` |
| C and C++ | OpenSSL, BoringSSL, libsodium, mbedTLS with PSA, wolfSSL and wolfCrypt, GnuTLS, Nettle, libgcrypt, Botan, Crypto++, libssh, libssh2, NSS, liboqs, Qt, devices that keep keys (PKCS #11), and the calls of Windows, Mac and the Linux kernel | `c` |
| PHP | OpenSSL, sodium, phpseclib, Halite, Defuse, login tokens, passkeys, signed XML, SSH, and what Symfony, Laravel, Laminas and WordPress add, also in Blade pages | `php` |
| Ruby | OpenSSL, Digest, login tokens (`jwt`, `json-jwt`, `jose`), `rbnacl`, `bcrypt`, `net-ssh`, `rotp`, `webauthn` and other common gems, and what Rails and Devise add | `ruby` |
| Swift | CryptoKit, Apple's Security library, passkeys, CommonCrypto, swift-crypto, CryptoSwift, login tokens, SwiftNIO with TLS and SSH, swift-sodium and others | `swift` |
| Solidity | Signature checks in contracts, OpenZeppelin and Solady | |

The guides `old-hashes`, `small-keys` and `signatures` help in every language. When a folder has a language that is not read yet, such as Dart or Scala, the report says so.

<details>
<summary><b>Everything else it reads: libraries, certificates, settings, cloud files, containers, programs and servers</b></summary>

| Area | What it reads |
| --- | --- |
| **Libraries** | Common dependency files, such as `package.json`, `requirements.txt`, `pom.xml`, `build.gradle`, `go.mod`, `.csproj`, `packages.lock.json`, `Cargo.toml`, `Cargo.lock`, `composer.json`, `Gemfile`, `Podfile` and `Package.swift`. It says which libraries offer post quantum methods |
| **Certificates and keys** | Certificates and public keys: small RSA keys, SHA-1 signatures and dates that have passed or end within 30 days. For a private key it only notes that the file is there |
| **TLS settings in code** | The oldest and newest TLS version, the key exchange groups and the ciphers that code sets, in all languages above except Solidity. It also shows settings that keep the post quantum key exchange out, such as `maxVersion: 'TLSv1.2'` |
| **Constants and later steps** | A key size or a method in a constant, and later calls on a key or an object, such as `key.sign()`. [How it works](docs/using.md#constants-and-later-steps) |
| **Methods that the code chooses** | Each size or method that a table, a branch, a default or a constant of another file can give. [How it works](docs/using.md#when-the-code-chooses-the-method) |
| **Functions of your own** | A size or a method that your code gives to its own function in another file. In Go, JavaScript, TypeScript, Python and C# the report has one finding, with the calls that lead to it. In Java and Kotlin each such call is a finding of its own. [How it works](docs/using.md#functions-of-your-own) |
| **Keys in a cloud, in code** | Calls that make or use a key in AWS KMS, Google Cloud KMS or Azure Key Vault, in all languages above except Ruby, Swift and Solidity. [How it works](docs/using.md#keys-in-aws-google-cloud-and-azure) |
| **Server settings** | Settings of nginx, Apache, HAProxy, Caddy, lighttpd, Traefik, Envoy, Postfix, Dovecot (`dovecot.conf`), PostgreSQL, MySQL and MariaDB (`my.cnf`), Redis (`redis.conf`), OpenSSH (server and client) and OpenSSL. It also sees when a post quantum key exchange is set. [Which files](docs/using.md#settings-of-servers) |
| **Cloud and Kubernetes** | Keys and TLS settings in Terraform, Kubernetes and Helm files. A value that comes from a variable is `unknown` |
| **Container images** | The files inside an image that you saved with `docker save`. Nothing in it is run |
| **Compiled programs** | The calls to known libraries in `.jar`, `.war` and `.class` files, .NET libraries and programs, and Go programs. For programs in C, C++ and Rust, the functions they take from OpenSSL and others, and the libraries they hold. Nothing is run |
| **Websites** | Key exchange, TLS version, the certificate with its chain and last day, and if newer browsers can connect, on port 443 |
| **SSH servers** | The key exchanges, host keys and old ciphers that the server offers. The check ends before any sign in |
| **Mail servers** | The encryption of every server that receives mail for a domain. No mail is sent |
| **Login systems** | The keys and methods that sign login tokens, as the login system publishes them for apps (OpenID Connect and OAuth). Nobody signs in |

</details>

<details>
<summary><b>The methods it looks for</b></summary>

| Kind of method | Names it looks for |
| --- | --- |
| A quantum computer could break these | RSA, Diffie-Hellman, DSA, elliptic curves such as ECDSA and ECDH, Ed25519, X25519 |
| Weak today, for MD5 and SHA-1 when they protect something | MD5, SHA-1, DES, 3DES, RC4, SSL and old TLS versions |
| Also listed | AES, SHA-256, HMAC, PBKDF2 and others |
| New post quantum methods | ML-KEM, ML-DSA and SLH-DSA, with their early drafts Kyber, Dilithium and SPHINCS+. Also LMS (with HSS) and XMSS, which are for signing software and firmware |

</details>

## Ways to use it

### You write code

| You want to | Do this |
| --- | --- |
| Check each commit before it is made | [Use it with pre-commit](docs/using.md#check-only-some-files-or-before-each-commit) |
| See findings in your editor | [Get the extension for Visual Studio Code](https://marketplace.visualstudio.com/items?itemName=cybrsoldier.quantum-check). [More](docs/using.md#see-findings-in-your-editor) |
| Let your AI coding tool run the checks | Add `quantum-check mcp` to its MCP servers. [More](docs/mcp.md) |
| Mark a finding you have checked | [Add a comment, or list the path in an ignore file](docs/using.md#mark-a-finding-you-have-checked) |
| See if the programs on your computer are ready, such as `curl`, `git` and Python | `quantum-check computer` [More](docs/using.md#check-this-computer) |
| See if your own program already uses the new key exchange | `quantum-check watch -- node server.js` [More](docs/using.md#see-what-your-own-programs-use) |
| Find your own methods and libraries | [Write a rule](docs/rules.md). It is a small text file, and no Go is needed |

### You look after a build pipeline

| You want to | Do this |
| --- | --- |
| Check every pull request | [Use the GitHub Action](#check-every-pull-request), or [a template for GitLab or Azure](docs/other-pipelines.md) |
| Stop only on new problems | [Give an earlier report as a baseline](docs/using.md#stop-only-on-new-problems-baseline) |
| Turn a report into a short list of tasks | `quantum-check plan report.json` [More](docs/using.md#turn-a-report-into-tasks) |
| Show how much of that list is done | `quantum-check plan --since old.json new.json` [More](docs/using.md#see-how-much-is-done) |
| Turn old TLS off | `quantum-check patch ./my-project` [More](docs/using.md#turn-old-tls-off-with-a-patch) |
| See what changed since last month | `quantum-check diff old.json new.json` [More](docs/using.md#see-what-changed-between-two-checks) |
| Check a container image | [Save it with `docker save` and check the file](docs/using.md#check-a-container-image) |
| Use the result in a script | [JSON](docs/using.md#use-the-result-in-your-own-scripts-json), [SARIF](docs/using.md#save-a-sarif-file-for-other-tools) and [exit codes](docs/using.md#exit-codes-for-scripts) |

### You look after servers

Check only what you own or may check. That is why each command asks for `--authorized`.

| You want to | Do this |
| --- | --- |
| Check a website, also before and after a change | `quantum-check web --authorized www.example.com` |
| Check an SSH server | `quantum-check ssh --authorized server.example.com` |
| Check the mail servers of a domain | `quantum-check mail --authorized example.com` |
| Check a login system, also one that a provider runs for you | `quantum-check login-system --authorized https://login.example.com` [More](docs/using.md#check-a-login-system) |
| Know if a browser change is about you. From 15 March 2027 on, browsers refuse certificates from public authorities with a P-256 key | `quantum-check p256 --authorized ./my-project www.example.com` [More](docs/using.md#check-for-p-256) |

This is a part of the answer for our own website. The second connection shows that older visitors can still come in the old way, which is common:

```text
TLS profile: hybrid-tls13
  Key establishment: ready · X25519MLKEM768
  Connection: TLS 1.3 · TLS_AES_128_GCM_SHA256 · IPv4

TLS profile: classical-comparison
  Key establishment: at_risk · CurveP384

Newer browsers: fine. It answers the longer first message of these browsers, also when that comes in two pieces.
```

### You answer for security or an audit

| You want to | Do this |
| --- | --- |
| Answer a customer or an auditor | Save one folder with a report, a table of every place, the inventory (CBOM) and draft answers to official questions: `quantum-check code --audit-pack audit ./my-project` [More](docs/using.md#make-an-audit-pack) |
| Know which official dates touch you, from NIST, the United States, the IETF, the European Union and the United Kingdom | `quantum-check code --dates all ./my-project` [More](docs/using.md#compare-with-official-dates) |
| Keep only the inventory (CBOM) | `quantum-check code --cbom inventory.cdx.json ./my-project` [More](docs/using.md#save-an-inventory-file-cbom) |
| Make one list of what you and your suppliers use | `quantum-check merge --html all.html lists` [More](docs/using.md#join-the-lists-of-your-suppliers) |
| Check software you bought | `quantum-check program --show-paths app.jar` [More](docs/using.md#check-software-without-its-source-code) |
| Show the result to someone who does not read code | `quantum-check code --html report.html ./my-project` [More](docs/using.md#make-a-report-to-share) |

You need no settings to start. [Settings](docs/settings.md) explains every option, and a [very large project](docs/using.md#check-a-very-large-project) may need more time. Put any options before the folder or the name.

## Check every pull request

Put this in `.github/workflows/quantum-check.yml`:

```yaml
name: Quantum Check
on: [push, pull_request]
permissions:
  contents: read
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: cybrsoldier/quantum-check@v0.22.0
```

The report is on the page of the run, and up to 10 findings are shown as warnings beside the code. It does not stop anyone unless you ask for that.

**Stop only on what a pull request adds.** Old findings then do not stop anyone, so you can start today and repair them one by one. Write `on: pull_request` for this, because a push has no earlier version to compare with, and there every finding counts:

```yaml
      - uses: cybrsoldier/quantum-check@v0.22.0
        with:
          compare-with-base: true
          fail-on-risk: true
```

It can also write one comment with what is new and what is gone. [All settings of the GitHub Action](docs/github-action.md)

**A badge for your README.** The Action can also draw a small picture with the counts and the day, and keep it up to date. It can also say how much of your list is done, such as "4 of 7 tasks done". It shows counts and no grade, because no scan can say that a project is safe. [How to add it](docs/github-action.md#a-badge-that-stays-up-to-date)

## How accurate is it?

- **The method it names is almost always right.** We checked it on 104 well known open source projects. The last check was for version 0.19.0, with 20 new programs. 7 of 178 findings were wrong: the place was right, but a detail was not, mostly the purpose. None named a wrong method and none was a false alarm.
- **It finds more now, and still misses a lot.** In this check it showed 71% of the calls of a cryptographic library, and version 0.18.0 showed 61% of the same calls. After corrections from what the check taught us, it shows 74% of them, which is no test result. For RSA and elliptic curves the check showed about half. An empty list does not mean that there is nothing to find.
- **Not every place is a call.** Counted with settings, later steps and names in lists, version 0.19.0 showed 31% of all 724 places, and version 0.18.0 showed 27%.
- **A new method in code is not `ready` yet.** If your code uses ML-KEM, the report shows it as `new_method`, because reading code cannot prove that it runs. [`quantum-check watch`](docs/using.md#see-what-your-own-programs-use) starts your program and shows if its connections really use it.
- **A `ready` website is about that one connection.** It says nothing about the servers behind it.
- **It is not a certificate or an audit,** and it is no promise that you are safe from quantum computers.

AI models did the checking, and no independent cryptographer has yet. [Read the results, mistakes included](docs/accuracy.md), see [what it cannot tell you](docs/accuracy.md#what-it-cannot-tell-you), or [measure it yourself](accuracy). [How it works](docs/how-it-works.md) shows each step in pictures.

## Your code and your data

- A code check stays on your computer. Nothing is sent to us, and there is no tracking.
- A check of a website or an SSH server connects to the one you name and looks up its address. A mail check does this for the mail servers of your domain. A check of a login system also connects to the server where that system publishes its keys, which can be another one, and the report names every server it contacted. They contact nobody else, and never an address inside a private network.
- `quantum-check computer` starts programs that you already have, such as `curl`, and lets them connect only to Quantum Check on the same computer. It never opens a private key. `--no-start` starts none of them.
- `quantum-check watch` starts the program that you name. That program talks to its own servers as always, also inside your network. The tool only passes this on and asks nobody else.
- File names are hidden in reports unless you add `--show-paths`.
- An AI coding tool may send what it reads to the company that runs it, and a check in GitHub runs on the computers of GitHub. That is up to those services and not to Quantum Check.
- Keep saved reports private. They describe your systems.

## Questions people ask

<details>
<summary><b>What is post quantum cryptography?</b></summary>

Methods that are made to resist quantum computers and run on normal computers. NIST published the first three standards in 2024: ML-KEM for exchanging keys, and ML-DSA and SLH-DSA for signatures. PQC, quantum resistant, quantum proof and quantum safe encryption are other names for the same idea. We do not promise that anything is safe forever, so we say post quantum.

</details>

<details>
<summary><b>Are ML-KEM and ML-DSA still safe?</b></summary>

Yes, as far as anyone knows today. In November 2026 a new attack on their kind of mathematics was published. A group of 21 cryptographers says it is far from breaking them, and advises to go on with the change. Use a hybrid for key exchange, take the higher level where you can, and keep the method easy to change. [What happened and what to do](docs/new-methods.md)

</details>

<details>
<summary><b>How do I find all the cryptography in my code?</b></summary>

Run `quantum-check code --show-paths ./my-project`. It lists the RSA, elliptic curves, encryption, hashes and TLS settings that it finds, with the file and the line. No scanner finds everything, so read [how accurate it is](#how-accurate-is-it). This list is often called a crypto inventory. It is the first step to crypto agility, which means that you can change a method without much work.

</details>

<details>
<summary><b>Does crypto mean Bitcoin here?</b></summary>

No. Crypto is short for cryptography here: encryption, signatures and hashes in any kind of software. If you do write wallets or smart contracts, it reads those too, in Solidity and in common JavaScript packages.

</details>

<details>
<summary><b>What is a CBOM?</b></summary>

A cryptography bill of materials: a list of the cryptography that your software uses and where it is. It is the cryptography part of a software bill of materials (SBOM). Quantum Check writes one in the open CycloneDX 1.7 format, so other tools can read it. [How to make one](docs/using.md#save-an-inventory-file-cbom)

</details>

<details>
<summary><b>Do I need to know cryptography?</b></summary>

No. You can run it and read the list. For the `unknown` findings, it helps to ask the person who wrote the code.

</details>

<details>
<summary><b>It found RSA. Am I in danger today?</b></summary>

RSA with a good key size is still widely used, and no known quantum computer can break it today. See it as something to plan, not a reason to panic. Start with data that must stay private for many years. An old setting such as TLS 1.1, or an RSA key below 2048 bits, is different: it is weak already, so fix it soon.

</details>

<details>
<summary><b>NIST moved its dates in December 2026. What does that mean for my code?</b></summary>

P-256 and Ed25519 come first now. NIST advises against them today, and does not allow them for new signatures and keys after 2027. For RSA and P-384 it plans the end after 2032. Before, both dates were 2035. The rules are for federal agencies of the United States, and many others follow them. Run `quantum-check code --dates nist ./my-project` with version 0.22.0 or later to see what each date is about in your project. [What to do first](docs/nist-dates.md)

</details>

<details>
<summary><b>Is my website affected by the P-256 change in Chrome, Edge and Firefox?</b></summary>

Only if a public certificate authority above your certificate has a P-256 key. Your own key may be P-256. Run `quantum-check p256 --authorized www.example.com` to find out, and `quantum-check fix p256` for what to do. The day is 15 March 2027.

</details>

<details>
<summary><b>Does it fix my code?</b></summary>

No. It only looks and never changes your files. `quantum-check plan` says what to do first, `quantum-check fix` prints a guide for the common changes, `quantum-check patch` prints a patch for old TLS, and you decide what to change. Afterwards, `quantum-check diff` says if the old place is gone.

</details>

<details>
<summary><b>May I check any website or server?</b></summary>

Please check only those you own or have permission to check. That is why the command asks for `--authorized`.

</details>

<details>
<summary><b>The report ends with "Official questions". What is that?</b></summary>

Some public bodies publish questions to ask a vendor about post quantum cryptography. The note says how many of them a scan can help with, and how many need your own answers or our paid product, Cyber Soldier Quantum. A scan is never the whole answer.

</details>

<details>
<summary><b>Is it really free?</b></summary>

Yes. It is open source under the Apache 2.0 license, and you may use it at work. The same company makes [Cyber Soldier Quantum](https://cybrsoldier.com/quantum/), a paid product for larger organizations that want help planning the changes and proving them. You do not need it to use this tool.

</details>

<details>
<summary><b>What do TLS, key exchange, hash, SARIF, MCP and baseline mean?</b></summary>

- **TLS:** the protection of a connection, such as the lock beside a web address.
- **Key exchange:** how two computers agree on a secret at the start of a connection. `X25519MLKEM768` is one that joins an older method with the new ML-KEM. The report calls that hybrid.
- **Signature:** proof of who made something, such as a certificate, a login token or a program.
- **Hash:** a short fingerprint of some data, such as MD5 or SHA-256.
- **P-256:** a common elliptic curve.
- **SARIF:** a file format that shows findings beside the code, for example on GitHub.
- **MCP:** a common way for AI tools to use other programs.
- **Baseline:** an earlier report. Findings that are in it already do not stop anyone.

</details>

## All guides

| Guide | What is in it |
| --- | --- |
| [Quick start](docs/quick-start.md) | From the first check to a change, with a small example |
| [Using Quantum Check](docs/using.md) | Every task, with examples |
| [Settings](docs/settings.md) | Every option |
| [How to read a report](docs/reading-a-report.md) | Every word, and what counts |
| [GitHub Action](docs/github-action.md) and [other pipelines](docs/other-pipelines.md) | Checks in your pipeline |
| [AI coding tools](docs/mcp.md) | The skill and the MCP server |
| [Your own rules](docs/rules.md) | Find your own methods and libraries |
| [Guides for changes](fixes) | What to change, how to test it, how to undo it |
| [Are the new methods safe?](docs/new-methods.md) | ML-KEM and ML-DSA after the news of November 2026 |
| [How it works](docs/how-it-works.md) and [how it is built](docs/how-it-is-built.md) | Each step in pictures, and the parts inside |
| [Accuracy](docs/accuracy.md) | What it finds, misses and gets wrong |

## Help and contribute

Found something wrong, or missing? That is very useful to us.

- [Report a wrong or missed finding, a bug or an idea](https://github.com/cybrsoldier/quantum-check/issues/new/choose)
- [Report a security problem privately](SECURITY.md)
- [Change the code](CONTRIBUTING.md), and please follow our [code of conduct](CODE_OF_CONDUCT.md). Please use made up keys and names in tests, never real ones
- [Find a first task](https://github.com/cybrsoldier/quantum-check/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22), or see what comes next on the [roadmap](ROADMAP.md)

If Quantum Check helped you, a star helps other people find it.

### Thank you to our contributors

These people made Quantum Check better for everyone:

| Who | What they added |
| --- | --- |
| [@omerdeb](https://github.com/omerdeb) | Support for keys made with fastecdsa in Python ([#69](https://github.com/cybrsoldier/quantum-check/pull/69)), and for MD5 made with blueimp-md5 in JavaScript ([#70](https://github.com/cybrsoldier/quantum-check/pull/70)). No more false alarms for a class of your own named `SSLContext` in Java and Kotlin ([#77](https://github.com/cybrsoldier/quantum-check/pull/77)). MD5 made with ts-md5 in TypeScript ([#90](https://github.com/cybrsoldier/quantum-check/pull/90)), keys made with starkbank-ecdsa in Python ([#91](https://github.com/cybrsoldier/quantum-check/pull/91)), and the TLS versions of Dovecot ([#92](https://github.com/cybrsoldier/quantum-check/pull/92)) and Redis ([#93](https://github.com/cybrsoldier/quantum-check/pull/93)). Keys made with jose4j in Java ([#94](https://github.com/cybrsoldier/quantum-check/pull/94)), the TLS versions of MySQL and MariaDB ([#95](https://github.com/cybrsoldier/quantum-check/pull/95)), the settings of the SSH client ([#96](https://github.com/cybrsoldier/quantum-check/pull/96)), and TLS 1.0 shown only once in Java and Kotlin ([#97](https://github.com/cybrsoldier/quantum-check/pull/97)) |
| [@Nitjsefnie](https://github.com/Nitjsefnie) | The TLS settings of HAProxy in `haproxy.cfg` ([#82](https://github.com/cybrsoldier/quantum-check/pull/82)), and of PostgreSQL in `postgresql.conf` ([#84](https://github.com/cybrsoldier/quantum-check/pull/84)) |
| [@Fr0styBox](https://github.com/Fr0styBox) | Keys made for WireGuard in Go ([#112](https://github.com/cybrsoldier/quantum-check/pull/112)) |
| [@zhll6502-glitch](https://github.com/zhll6502-glitch) | Found the fix for TLS 1.0 that was shown twice in Java and Kotlin ([#68](https://github.com/cybrsoldier/quantum-check/pull/68)) |

Would you like to be here too? [Pick a first task](https://github.com/cybrsoldier/quantum-check/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22). Reports, samples and guides count as much as code.

## Who makes this

| | |
| --- | --- |
| **[Prometheas Technologies](https://prometheastech.com)** | The company behind this tool. It helps organizations renew their systems and build digital products |
| **[Cyber Soldier](https://cybrsoldier.com)** | Its security product. It watches a company's Microsoft 365, shows one clear case when someone breaks in, and locks them out when you say yes |
| **[Cyber Soldier Quantum](https://cybrsoldier.com/quantum/)** | For larger organizations that want help planning the move to post quantum cryptography and proving it |

<sub>© 2026 [Prometheas Technologies Private Limited](https://prometheastech.com) · [Cyber Soldier](https://cybrsoldier.com) · [Apache 2.0 license](LICENSE) · [Third party notices](THIRD_PARTY_NOTICES.md)</sub>
