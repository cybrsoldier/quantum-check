<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/banner-dark.svg">
    <img src="docs/images/banner-light.svg" width="100%" alt="Quantum Check. Find the old locks in your code before a quantum computer can pick them. Free, open source, runs on your computer.">
  </picture>
</p>

<h1 align="center">Post quantum cryptography scanner for code, containers and servers</h1>

<p align="center">
  <a href="https://github.com/cybrsoldier/quantum-check/actions/workflows/test.yml"><img src="https://github.com/cybrsoldier/quantum-check/actions/workflows/test.yml/badge.svg?branch=main" alt="Automatic tests"></a>
</p>

<p align="center">
  <a href="#try-it">Try it</a> ·
  <a href="#read-your-report">Read your report</a> ·
  <a href="#what-it-finds">What it finds</a> ·
  <a href="#ways-to-use-it">Ways to use it</a> ·
  <a href="#check-every-pull-request">GitHub Action</a> ·
  <a href="#how-accurate-is-it">Accuracy</a> ·
  <a href="#questions-people-ask">Questions</a>
</p>

**Quantum Check finds the cryptography in your code, container images and servers that a large quantum computer could break one day, such as RSA and elliptic curves.** It also finds what is weak today, such as old TLS versions and small RSA keys. It is free and open source, and your code never leaves your computer.

```sh
quantum-check code ./my-project
```

- **Reads your code** in JavaScript, TypeScript, Python, Java, C#, Rust, Go, C, C++, PHP and Solidity
- **Looks into software without its source code:** Java archives, .NET libraries, and programs written in Go, C, C++ and Rust
- **Reads what is around it:** dependency files, certificates, keys, server settings, Terraform, Kubernetes and Helm files, and container images
- **Checks your website, SSH server and mail servers** for post quantum key exchange with ML-KEM
- **Checks your login system** for post quantum signatures with ML-DSA, and says what to ask your provider
- **Gives the file, the line and a next step** for what it finds, with guides for common changes
- **Writes a CBOM** (cryptography bill of materials) in the CycloneDX 1.7 format, SARIF and JSON reports, and one HTML report to share
- **Joins the lists of your suppliers** with your own, from any tool that writes CycloneDX or SPDX, and says what to ask them
- **Runs where you work:** GitHub Action, GitLab, Azure Pipelines, pre-commit, Visual Studio Code and [AI coding tools](docs/mcp.md). It can warn only about what is new

## What it is, in one minute

Cryptography is the set of locks that protects almost everything online: logins, payments, saved files, the connection to your bank.

Many of those locks use methods called **RSA** and **elliptic curves**. They are strong today, but a large quantum computer could open them. Nobody has built one that big yet, and nobody knows when it will happen. New locks are ready. They are called **post quantum cryptography**, or PQC for short.

To change a lock, you first have to know where it is. That is the hard part, because old code, settings files and libraries are full of locks nobody remembers. Quantum Check makes that list for you.

## Try it

**1. Get the tool.** It runs on Windows, Mac and Linux.

On Mac or Linux with [Homebrew](https://brew.sh):

```sh
brew tap cybrsoldier/quantum-check https://github.com/cybrsoldier/quantum-check
brew install cybrsoldier/quantum-check/quantum-check
```

On Windows with [Scoop](https://scoop.sh):

```sh
scoop bucket add quantum-check https://github.com/cybrsoldier/quantum-check
scoop install quantum-check/quantum-check
```

With Go 1.27.5 or newer:

```sh
go install github.com/cybrsoldier/quantum-check/cmd/quantum-check@latest
```

You can also download the file for your system from [Releases](https://github.com/cybrsoldier/quantum-check/releases), or [use Docker](docs/using.md#use-it-with-docker) and install nothing. On an Intel Mac the download is quicker, because Homebrew builds Go first there, which takes about ten minutes.

**2. Check a folder of code.** This works without the internet:

```sh
quantum-check code --show-paths ./my-project
```

**3. Check your own website.** Use this only for a site you own or may check:

```sh
quantum-check web --authorized example.com
```

**4. Check your SSH or mail server.** Again, only one you own or may check:

```sh
quantum-check ssh --authorized server.example.com
quantum-check mail --authorized example.com
```

**5. Check your login system.** Give the address that your own apps are set up with, also when a provider runs it for you:

```sh
quantum-check login-system --authorized https://login.example.com
```

It reads two public pages and signs in nowhere. Almost every login system is `at_risk` today, and often only your provider can change that. So the report says what to ask them. [More](docs/using.md#check-a-login-system)

**6. Ask if the browser change of 15 March 2027 is about you.** On that day Chrome, Edge, Firefox and Apple stop trusting public certificate authorities with a P-256 key. This looks at your files and your site together:

```sh
quantum-check p256 --authorized ./my-project www.example.com
```

It answers yes, not sure or not found, and lists where else you use P-256. [More](docs/using.md#check-for-p-256)

That is all. There is no account, no key and nothing to set up. Put any options before the folder or the name.

Nothing installed yet? The [free website scan](https://cybrsoldier.com/quantum/check) on the Cyber Soldier site does the website check in your browser. Our server makes the connections there, not your computer.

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

## Read your report

This is the result for [Pebble Books](examples/pebble-books), a small made up bookshop. The long notes are cut here, so it is easier to read.

```text
Quantum Check 0.11.1 · code
Coverage: 4 checked / 4 selected · 8 entries visited · 0 excluded
Found: 3 used in code · 3 in files and settings · 1 for the inventory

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
  server/nginx.conf:4 · TLS
  server/nginx.conf:4 · TLS
  web/login.js:7 · MD5
    Suggested replacement: SHA-256 or stronger, or for passwords a password hash such as Argon2id, scrypt or PBKDF2

also used, for a full inventory
  tools/checksum.go:7 · SHA-256

next steps
  1. Old settings and hashes: they are weak already, so fix them soon.
  2. RSA and elliptic curve keys: find out what each one protects. Keys that protect data come before keys that only sign.
  3. Unknown: ask someone who knows this code what each one is for.
  How to change these, test it and undo it: quantum-check fix nginx node old-hashes python
```

Each line gives the file, the line number and what was found. So `web/login.js:4 · RSA` means: open `login.js`, go to line 4, and you will find RSA.

| Word | What it means | What to do |
| --- | --- | --- |
| 🟢 `ready` | A server used or offered a method made to resist quantum computers. Only checks of servers give this, so it is empty for code | Nothing today. Check again after changes |
| 🟠 `weak today` | It can be broken without a quantum computer, such as TLS 1.1 or an RSA key below 2048 bits | Change it soon |
| 🔴 `at risk from quantum` | A large quantum computer could break it, such as RSA or an elliptic curve | Put it on your list to change |
| 🔵 `new_method` | Your code or settings name a post quantum method, such as ML-KEM, ML-DSA, SLH-DSA, LMS or XMSS | Check on the running system that it is really in use. For LMS and XMSS, also check that the program that signs never uses a part of its key twice |
| ⚪ `unknown` | Something was found, but the tool cannot tell if it is a risk | Ask someone who knows that code |
| `named, not seen in use` | A list, a setting or a comparison names a method, such as `ssh-rsa`. Nothing shows that it is used, so it does not count | Nothing, unless you know that it is used |
| `also used, for a full inventory` | A call to a method such as AES or SHA-256. It is there so that your list is full, and it does not count | Nothing |
| `used, but the method is not clear from the code` | A call that signs, encrypts or reads a key, where only the key or a value says which method it is. It does not count. Some calls of this kind were `unknown` in earlier versions, such as `Signature.getInstance(name)`. They still are, and they count | For a full list, find out which keys or names this place is given |
| `not counted` | Findings in tests, examples and copied libraries, and those you marked as checked | Nothing, unless one is used for real |

**Please read `unknown` too.** Code is marked `at_risk` only when the file itself brings in a library we know and the call says which method it uses. RSA in certificates and key files is listed under `unknown`, and so is an MD5 or SHA-1 hash in code, because a checksum is not a weakness.

**A suggested replacement is a starting point, not a decision.** It comes from the NIST standards FIPS 203 (ML-KEM) and FIPS 204 (ML-DSA). For signatures that must last many years, such as on firmware, SLH-DSA (FIPS 205) is worth a look too. [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final) explains the official plan for moving to the new methods.

<details>
<summary><b>More about the words, and what counts</b></summary>

- In the JSON report, `weak today` and `at risk from quantum` are both `at_risk`. The field `risks` says which one it is, and it can be both: a small RSA key is weak today and at risk from quantum.
- When a file also uses the name of a method for something else, the finding is `unknown`. An RSA key in a file is `weak today` when it is below 2048 bits.
- Findings in folders such as `test`, `tests`, `examples` and `vendor`, and in files such as `keys_test.go` or `login.test.ts`, are **not counted**. So are findings you [marked as checked](docs/using.md#mark-a-finding-you-have-checked), and Python hashes such as `hashlib.md5(data, usedforsecurity=False)`, because the code itself says they are not for security.
- What is not counted is still in the text and JSON reports. It does not change the exit code, the next steps or the GitHub Action's result. `--include-tests` and `--include-vendored` count the ones in folders again. A file in such a folder that could not be read is still a gap in what was checked.
- The next steps come in the order we suggest, and only those that fit your findings are there.

</details>

<details>
<summary><b>What would the bookshop do with this list?</b></summary>

| Finding | What it means for the shop | A sensible next step |
| --- | --- | --- |
| `legacy TLS` in `nginx.conf` | The server may still accept TLS 1.1, an old way to connect | Remove it from the settings and test |
| `RSA` in `login.js` | The login uses a classic key | Write down what the key protects and plan its change |
| `RSA` in `receipts.py` | Python code makes an RSA key that signs receipts | Ask how long a receipt must stay valid, then plan its change |
| `MD5` in `login.js` | An old method, but here it only names a picture | Make a note. It is not urgent |
| `SHA-256` in `checksum.go` | A common method used to name backup files | Nothing. It is there so that the list is full |
| `TLS` in `nginx.conf`, twice | The settings allow TLS 1.2 and TLS 1.3 | Check the live site with `quantum-check web` |

</details>

## What it finds

| Area | What it reads |
| --- | --- |
| **Code** | JavaScript, TypeScript, Python, Java, C#, Rust, Go, C, C++, PHP and Solidity, with login tokens (JWT) and Web Crypto |
| **Libraries** | Common dependency files, such as `package.json`, `requirements.txt`, `pom.xml`, `build.gradle`, `go.mod`, `.csproj`, `packages.lock.json`, `Cargo.toml`, `Cargo.lock` and `composer.json`. It says which libraries offer post quantum methods |
| **Certificates and keys** | Certificates and public keys: small RSA keys, SHA-1 signatures and dates that have passed or end within 30 days. For a private key it only notes that the file is there |
| **Server settings** | Web, SSH and OpenSSL settings, such as `nginx.conf`, Apache files and `sshd_config`. It also sees when a post quantum key exchange is set |
| **Cloud and Kubernetes** | Keys and TLS settings in Terraform, Kubernetes and Helm files. A value that comes from a variable is `unknown` |
| **Container images** | The files inside an image that you saved with `docker save`. Nothing in it is run |
| **Compiled programs** | The calls to known libraries in `.jar`, `.war` and `.class` files, .NET libraries and programs, and Go programs. For programs in C, C++ and Rust, the functions they take from OpenSSL and others, and the libraries they hold. Nothing is run |
| **Websites** | Key exchange, TLS version, and the certificate with its chain and last day, on port 443 |
| **SSH servers** | The key exchanges, host keys and old ciphers that the server offers. The check ends before any sign in |
| **Mail servers** | The encryption of every server that receives mail for a domain. No mail is sent |
| **Login systems** | The keys and methods that sign login tokens, as the login system publishes them for apps (OpenID Connect and OAuth). Nobody signs in |

| Kind of method | Names it looks for |
| --- | --- |
| A quantum computer could break these | RSA, Diffie-Hellman, DSA, elliptic curves such as ECDSA and ECDH, Ed25519, X25519 |
| Old or weak today | MD5, SHA-1, DES, 3DES, RC4, SSL and old TLS versions |
| Also listed | AES, SHA-256, HMAC, PBKDF2 and others |
| New post quantum methods | ML-KEM, ML-DSA and SLH-DSA, with their early drafts Kyber, Dilithium and SPHINCS+. Also LMS (with HSS) and XMSS, which are for signing software and firmware |

## Ways to use it

| You want to | Do this |
| --- | --- |
| **Answer a customer or an auditor** | Save one folder with a report, a table of every place, an inventory and draft answers to official questions: `quantum-check code --audit-pack audit ./my-project`. [More](docs/using.md#make-an-audit-pack) |
| **Check software you bought** or only have as a program | Give the file or its folder: `quantum-check program --show-paths app.jar`. [More](docs/using.md#check-software-without-its-source-code) |
| **Make one list** of what you and your suppliers use | Put the lists in a folder: `quantum-check merge --html all.html lists`. [More](docs/using.md#join-the-lists-of-your-suppliers) |
| **Plan your move** to post quantum cryptography | Start with `weak today`, go on with `at risk from quantum`, then sort the `unknown` list with your team |
| **Know if browsers will refuse your certificate** from 15 March 2027 on | Run `quantum-check p256 --authorized ./my-project www.example.com`. [More](docs/using.md#check-for-p-256) |
| **Make a change** that the report suggests | Run `quantum-check fix nginx`, or the name the report gives you. [All guides](fixes) |
| **Show the result** to someone who does not read code | Save one page to share: `quantum-check code --html report.html ./my-project`. [More](docs/using.md#make-a-report-to-share) |
| **See what changed** since last month | Compare two reports: `quantum-check diff old.json new.json`. [More](docs/using.md#see-what-changed-between-two-checks) |
| **Check each commit** before it is made | [Use it with pre-commit](docs/using.md#check-only-some-files-or-before-each-commit) |
| **Run it in GitLab or Azure** | [Copy a template](docs/other-pipelines.md) |
| **See it in your editor** | [Try the extension for Visual Studio Code](editors/vscode) |
| **Let an AI coding tool check your code** | Add `quantum-check mcp` to its MCP servers. [More](docs/mcp.md) |
| **Find your own methods and libraries** | [Write a rule](docs/rules.md). It is a small text file, and no Go is needed |
| **Keep an inventory** for security or audit people | Save a CBOM: `quantum-check code --cbom inventory.cdx.json ./my-project`. [More](docs/using.md#save-an-inventory-file-cbom) |
| **See findings beside your code** | [Save a SARIF file](docs/using.md#save-a-sarif-file-for-other-tools), or turn on code scanning in the [GitHub Action](docs/github-action.md) |
| **Stop only on new problems** in a project with known ones | [Give an earlier report as a baseline](docs/using.md#stop-only-on-new-problems-baseline) |
| **Mark a finding you have checked** | [Add a comment, or list the path in an ignore file](docs/using.md#mark-a-finding-you-have-checked) |
| **Use the result in a script** | [JSON](docs/using.md#use-the-result-in-your-own-scripts-json) and [exit codes](docs/using.md#exit-codes-for-scripts) |
| **Run it without installing** | [Use Docker](docs/using.md#use-it-with-docker) |
| **Look at your website** before and after a server change | Run `quantum-check web` both times and compare |

You need no settings to start. [Settings](docs/settings.md) explains every option, and a [very large project](docs/using.md#check-a-very-large-project) may need more time.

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
      - uses: cybrsoldier/quantum-check@v0.11.1
```

The report is on the page of the run, and up to 10 findings are shown as warnings beside the code. It does not stop anyone unless you ask for that. It can also show only what a pull request adds, or write one comment with what is new and what is gone. [All settings of the GitHub Action](docs/github-action.md)

## Why look now?

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/why-now-dark.svg">
  <img src="docs/images/why-now-light.svg" width="100%" alt="Comic in three parts. Today: sealed letters travel along a line, and a masked thief copies them into a sack, saying they can't read them yet but will keep them. One day, nobody knows when: the thief finds a huge master key labelled quantum computer and says at last. The same day: the old letters lie open, a health file, a contract and a design, and the thief says they are still worth reading.">
</picture>

Someone can copy your locked data today and wait for the key. If that data must stay private for many years, such as health records or contracts, the risk starts on the day it is copied. People call this **harvest now, decrypt later**.

Changing locks also takes time. A list is a good first step, and you can have one today.

### A short story

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/cast-dark.svg">
    <img src="docs/images/cast-light.svg" width="92%" alt="The people in the story. Asha writes the code. Ravi owns the bookshop. Nora is a big customer. The collector copies now and reads later. Quantum Check, a green shield with a magnifying glass, looks at every lock.">
  </picture>
</p>

Pebble Books is a small online bookshop. Nora buys books for many schools and wants to know if the shop is ready.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/story-dark.svg">
  <img src="docs/images/story-light.svg" width="100%" alt="Comic in four parts. Monday, 9:00, the question: Nora asks by email, are you ready for post quantum? Asha and Ravi ask where they even use RSA. 9:10, one command: Asha runs quantum-check on the shop's code, and the shield says, I only read your files, I never run them. 9:11, a list, not a guess: at risk 3, unknown 4, and 4 of 4 files checked. The shield says, start with these three, then ask about the rest. Later that week, an honest answer: Ravi shows Nora what they use, what they fix first and what they still do not know. Nora says, clear, thank you both.">
</picture>

The shop and the people are made up, but the result is real. The shop's code is in [`examples/pebble-books`](examples/pebble-books), and you can run the same check yourself.

## How it works

### Checking code

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/how-it-works-dark.svg">
  <img src="docs/images/how-it-works-light.svg" width="100%" alt="Five steps inside a box labelled, your computer, your code stays here. 1 Open your folder, with no internet needed. 2 Choose the files it knows, secrets are skipped. 3 Read each file, never run it. 4 Sort into ready, at risk or unknown. 5 Report as plain text, JSON or an inventory.">
</picture>

1. **Open.** You name a folder. The tool looks only inside it and does not follow links out of it.
2. **Choose.** It picks the files it understands. It skips `node_modules`, `.git` and names that suggest a secret, such as `.env` or a folder `secrets`. Source code with such a word in its name, such as `SecretKey.java`, is read.
3. **Read.** It reads each file as text. It never runs your code or installs anything. For a private key, it only notes that the file is there.
4. **Sort.** It puts each finding under one of the words above. When it is not sure, it says `unknown`.
5. **Report.** It tells you what it found, what to do next, what it checked and what it left out.

### Checking a website

The tool knocks on the front door of your site two times.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/two-knocks-dark.svg">
  <img src="docs/images/two-knocks-light.svg" width="100%" alt="Comic in two parts. First knock: the shield asks a door marked port 443, can you use the new lock, with post quantum methods? Yes means ready. Second knock: would you still take a visitor with only the old lock? Yes means at risk. This is common, because it lets older visitors in.">
</picture>

A well prepared site often answers yes to both. So you can see `ready` and `at_risk` in the same report, and that is normal. The second answer tells you that older visitors can still come in the old way.

It also shows the TLS version and the certificate. It does not open your pages, log in or try passwords. An SSH server is only asked for its list of methods, and a mail server only for an encrypted connection. From a login system the tool reads the two public pages that apps read too.

Want to see the parts inside? [How it is built](docs/how-it-is-built.md)

## How accurate is it?

We checked it on 24 well known open source projects, 12 of them for version 0.9.0. The method it names is almost always right. It misses a lot: in the last check it showed 11% of the places that have to do with cryptography, and calls through a project's own functions are mostly not found. AI models did the checking, and no independent cryptographer has yet. [Read the results, mistakes included](docs/accuracy.md), or [measure it yourself](accuracy)

We would rather say clearly what it cannot tell you than have you find out later:

- **It can miss things.** It knows common patterns, not every way to write code. An empty list does not mean there is nothing to find. [How accurate it is](docs/accuracy.md) shows what it found and missed in 24 open source projects.
- **A compiled program shows less than its source code.** Names that are put together while it runs, scrambled code and native code made from Java or .NET are not visible. [What it can see](docs/using.md#check-software-without-its-source-code)
- **It mostly reads each file by itself.** If one file makes a key and another file uses it, only the first one may be listed. In Java it also follows the name of a method through helper functions, classes and constants in other files of the folder, when it is clear which one is meant.
- **A new method in code is not `ready` yet.** The tool sees that your code names ML-KEM or ML-DSA. It cannot see if that code runs. That is why it has its own part in the report, and why the JSON report and the inventory call it `unknown`.
- **A `ready` website is about that one connection.** It says nothing about the servers behind it.
- **It is not a certificate or an audit,** and it is no promise that you are safe from quantum computers.

<details>
<summary><b>More limits to know</b></summary>

- **It can point at code nobody uses.** It sees the code, not what runs.
- **It does not know if two methods work together.** If a file uses ML-KEM and also X25519 or an elliptic curve key exchange, the older one is listed as `unknown` with the words "possible hybrid". Using both together is a good step, and most systems move that way. Check that they really work together.
- **It does not follow every object.** It lists the calls of a library, such as the one that reads a key. A later call on that key, as in `key.sign()`, is found only in some languages.
- **It does not know every new library.** It knows the new methods in Go, Java and .NET, Bouncy Castle, Node.js, `@noble/post-quantum`, Python's `cryptography` and `oqs`, the Rust crates of RustCrypto, aws-lc-rs, pqcrypto and liboqs, and the main parts of CIRCL.
- **A suggested replacement is a starting point.** It follows the published standards, but it does not know your system, your partners or the rules you must follow.
- **It decides what is test code by names.** A folder named `test` or `examples` that holds real code is not counted. Below `src/main`, and in Java and Kotlin package folders such as `com/example/app`, folder names like these are part of your product, so findings there count. Use `--include-tests` for a project where they still hold real code.
- **An expired certificate is not `at_risk`.** The report gives the date and a next step. Many projects keep old certificates for tests, so you decide which ones matter.

</details>

## Your code and your data

- A code check stays on your computer. Nothing is sent to us, and there is no tracking.
- A check of a website or an SSH server connects to the one you name and looks up its address. A mail check does this for the mail servers of your domain. A check of a login system also connects to the server where that system publishes its keys, which can be another one, and the report names every server it contacted. They contact nobody else, and never an address inside a private network.
- File names are hidden in reports unless you add `--show-paths`. The `match_key` of a finding is a hash, so it does not show the file name or the line either. Someone who could guess a whole line could test the guess against it, which is one more reason to keep reports private.
- Keep saved reports private. They describe your systems.

## Questions people ask

<details>
<summary><b>What is post quantum cryptography?</b></summary>

Methods that are made to resist quantum computers and run on normal computers. NIST published the first three standards in 2024: ML-KEM for exchanging keys, and ML-DSA and SLH-DSA for signatures. PQC, quantum resistant and quantum safe are other names for the same idea. We do not promise that anything is safe forever, so we say post quantum.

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
<summary><b>Is my website affected by the P-256 change in Chrome, Edge and Firefox?</b></summary>

Only if a public certificate authority above your certificate has a P-256 key. Your own key may be P-256. Run `quantum-check p256 --authorized www.example.com` to find out, and `quantum-check fix p256` for what to do. The day is 15 March 2027.

</details>

<details>
<summary><b>Does it fix my code?</b></summary>

No. It only looks and never changes your files. `quantum-check fix` prints a guide for the common changes, and you decide what to change.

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

## Help and contribute

Found something wrong, or missing? That is very useful to us.

- [Report a wrong or missed finding, a bug or an idea](https://github.com/cybrsoldier/quantum-check/issues/new/choose)
- [Report a security problem privately](SECURITY.md)
- [Change the code](CONTRIBUTING.md). Please use made up keys and names in tests, never real ones
- [Find a first task](https://github.com/cybrsoldier/quantum-check/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22), or see what comes next on the [roadmap](ROADMAP.md)

If Quantum Check helped you, a star helps other people find it.

## Who makes this

| | |
| --- | --- |
| **[Prometheas Technologies](https://prometheastech.com)** | The company behind this tool. It helps organizations renew their systems and build digital products |
| **[Cyber Soldier](https://cybrsoldier.com)** | Its security product. It watches a company's Microsoft 365, shows one clear case when someone breaks in, and locks them out when you say yes |
| **[Cyber Soldier Quantum](https://cybrsoldier.com/quantum/)** | For larger organizations that want help planning the move to post quantum cryptography and proving it |

<sub>© 2026 [Prometheas Technologies Private Limited](https://prometheastech.com) · [Cyber Soldier](https://cybrsoldier.com) · [Apache 2.0 license](LICENSE) · [Third party notices](THIRD_PARTY_NOTICES.md)</sub>
