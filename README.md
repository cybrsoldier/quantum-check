<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/banner-dark.svg">
    <img src="docs/images/banner-light.svg" width="100%" alt="Quantum Check. Find the old locks in your code before a quantum computer can pick them. Free, open source, runs on your computer.">
  </picture>
</p>

<p align="center">
  <a href="https://github.com/cybrsoldier/quantum-check/actions/workflows/test.yml"><img src="https://github.com/cybrsoldier/quantum-check/actions/workflows/test.yml/badge.svg?branch=main" alt="Automatic tests"></a>
</p>

<p align="center">
  <a href="#what-it-is-in-one-minute">What it is</a> ·
  <a href="#a-short-story">A short story</a> ·
  <a href="#try-it">Try it</a> ·
  <a href="#read-your-report">Read your report</a> ·
  <a href="#ways-to-use-it">Ways to use it</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#questions-people-ask">Questions</a>
</p>

**Quantum Check shows where your code and your website use cryptography that a large quantum computer could break one day.** It is a small free tool. You run it on your own computer, it makes a list, and your code never leaves your machine.

Made by [Prometheas Technologies](https://prometheastech.com), the company behind [Cyber Soldier](https://cybrsoldier.com).

## What it is, in one minute

Cryptography is the set of locks that protects almost everything online: logins, payments, saved files, the connection to your bank.

Many of those locks use methods called **RSA** and **elliptic curves**. They are strong today. But a large quantum computer could open them. Nobody has built one that big yet, and nobody knows when it will happen. New locks are ready, and they are called **post quantum cryptography**.

To change a lock, you first have to know where it is. That is the hard part, because old code, settings files and libraries are full of locks nobody remembers.

| In a building | In your software |
| --- | --- |
| Walk through and list every lock | Quantum Check reads your folder and makes a list |
| Mark the old ones | It marks what is `at_risk` |
| Ask about the ones you are not sure of | It marks what is `unknown`, and a person decides |
| Knock on the front door to see which lock it uses | It connects to your website twice and tells you |

## Why look now?

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/why-now-dark.svg">
  <img src="docs/images/why-now-light.svg" width="100%" alt="Comic in three parts. Today: sealed letters travel along a line, and a masked thief copies them into a sack, saying they can't read them yet but will keep them. One day, nobody knows when: the thief finds a huge master key labelled quantum computer and says at last. The same day: the old letters lie open, a health file, a contract and a design, and the thief says they are still worth reading.">
</picture>

Someone can copy your locked data today and wait for the key. If that data must stay private for many years, such as health records or contracts, the risk starts on the day it is copied. People call this **harvest now, decrypt later**.

Changing locks also takes time. A list is a good first step, and you can have one today.

## A short story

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

## Try it

**1. Get the tool.** It runs on Windows, Mac and Linux. Use the way that fits you.

On Mac or Linux with [Homebrew](https://brew.sh):

```sh
brew tap cybrsoldier/quantum-check https://github.com/cybrsoldier/quantum-check
brew install cybrsoldier/quantum-check/quantum-check
```

On an Intel Mac this takes about ten minutes, because Homebrew builds Go first. The download below is quicker there.

On Windows with [Scoop](https://scoop.sh):

```sh
scoop bucket add quantum-check https://github.com/cybrsoldier/quantum-check
scoop install quantum-check/quantum-check
```

With neither, download the file for your system from [Releases](https://github.com/cybrsoldier/quantum-check/releases). You can also [use Docker](#ways-to-use-it), or build it with Go 1.27.5 or newer:

```sh
go install github.com/cybrsoldier/quantum-check/cmd/quantum-check@latest
```

**2. Check a folder of code.** This works without the internet:

```sh
quantum-check code ./my-project
```

**3. Check your own website.** Use this only for a site you own or may check:

```sh
quantum-check web --authorized example.com
```

Nothing installed yet? The [free website scan](https://cybrsoldier.com/quantum/check) on the Cyber Soldier site does this check in your browser. Our server makes the connections there, not your computer.

That is all. There is no account, no key and nothing to set up. Put any options before the folder or the site.

<details>
<summary><b>Want to try it on the bookshop first?</b></summary>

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

This is what the tool says about Pebble Books. The long notes at the end of each line and of the report are cut here, so it is easier to read.

```text
Quantum Check 0.8.0 · code
Coverage: 4 checked / 4 selected · 8 entries visited · 0 excluded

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
  tools/checksum.go:7 · SHA-256
  web/login.js:7 · MD5
    Suggested replacement: SHA-256 or stronger, or for passwords a password hash such as Argon2id, scrypt or PBKDF2

next steps
  1. Old settings and hashes: they are weak already, so fix them soon.
  2. RSA and elliptic curve keys: find out what each one protects. Keys that protect data come before keys that only sign.
  3. Unknown: ask someone who knows this code what each one is for.
  How to change these, test it and undo it: quantum-check fix nginx node old-hashes python
```

Each line gives the file, the line number and what was found. So `web/login.js:4 · RSA` means: open `login.js`, go to line 4, and you will find RSA.

Under a finding, the **suggested replacement** names a method to look at for your plan. For keys and signatures it comes from the NIST standards FIPS 203 (ML-KEM) and FIPS 204 (ML-DSA). It is a starting point, not a decision: the right choice depends on your system, your partners and any rules you must follow. For signatures that must last many years, such as on firmware, SLH-DSA (FIPS 205) is worth a look too.

The **next steps** at the end come in the order we suggest, and only those that fit your findings are there. The last line names the [guides](fixes) for them, which say what to change, how to test it and how to undo it. [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final) explains the official plan for moving from the old methods to the new ones.

| Word | What it means | What to do |
| --- | --- | --- |
| 🟢 `ready` | A website connection used a method made to resist quantum computers | Nothing today. Check again after changes |
| 🟠 `weak today` | An old method or setting that can be broken without a quantum computer, such as TLS 1.1 or an RSA key below 2048 bits. You see this part only when there is one | Change it soon |
| 🔴 `at risk from quantum` | A method that a large quantum computer could break, such as RSA or an elliptic curve | Put it on your list to change |
| 🔵 `new_method` | Your code or your server settings name a post quantum method, such as ML-KEM, ML-DSA or SLH-DSA. You see this part only when there is one | Check on the running system that it is really in use |
| ⚪ `unknown` | Something was found, but the tool cannot tell if it is a risk | Ask someone who knows that code |
| `not counted` | Findings in test code, examples and copied libraries, findings you marked as checked, and Python hashes marked `usedforsecurity=False`. You see this part only when there is one | Nothing, unless one of them is used for real |

In the JSON report, `weak today` and `at risk from quantum` are both `at_risk`. The field `risks` says which one it is, and it can be both: a small RSA key is weak today and at risk from quantum.

**Please read `unknown` too.** Code is marked `at_risk` only when the file itself brings in a library we know and the call says which method it uses. When that is less clear, for example because the file also uses the name for something else, the finding is listed under `unknown`. RSA in certificates and key files is listed there too, unless the key is below 2048 bits. That is `weak today`. An MD5 or SHA-1 hash in code stays `unknown` with the words "weak today if it protects something", because a checksum is not a weakness. The `ready` result comes only from website checks, so an empty `ready` part in a code report is normal.

**Some findings do not count.** Findings in folders such as `test`, `tests`, `examples` and `vendor`, and in files such as `keys_test.go` or `login.test.ts`, are listed in their own part, **not counted**. So are findings you [marked as checked](#ways-to-use-it), and Python hashes such as `hashlib.md5(data, usedforsecurity=False)`, because the code itself says they are not for security. They are still in the text and JSON reports, but they do not change the exit code, the next steps or the GitHub Action's result. `--include-tests` and `--include-vendored` count the ones in folders again. A file in such a folder that could not be read is still a gap in what was checked.

<details>
<summary><b>What would Asha do with this list?</b></summary>

| Finding | What it means for the shop | A sensible next step |
| --- | --- | --- |
| `legacy TLS` in `nginx.conf` | The server may still accept TLS 1.1, an old way to connect | Remove it from the settings and test |
| `RSA` in `login.js` | The login uses a classic key | Write down what the key protects and plan its change |
| `RSA` in `receipts.py` | Python code makes an RSA key that signs receipts | Ask how long a receipt must stay valid, then plan its change |
| `MD5` in `login.js` | An old method, but here it only names a picture | Make a note. It is not urgent |
| `SHA-256` in `checksum.go` | A common method used to name backup files | Make a note |
| `TLS` in `nginx.conf`, twice | The settings allow TLS 1.2 and TLS 1.3 | Check the live site with `quantum-check web` |

</details>

## Ways to use it

| You want to | Do this |
| --- | --- |
| **Answer a customer** who asks if you are ready | Check your code and your site, then say what you use, what you will change first and what you do not know yet |
| **Understand an old project** you took over | Run it with `--show-paths` to see the file and line of each finding |
| **Plan your work** for the next year | Start with `weak today`, go on with `at risk from quantum`, then sort the `unknown` list with your team |
| **Look at your website** before and after a server change | Run `quantum-check web` both times and compare |
| **Make a change** that the report suggests | Run `quantum-check fix nginx`, or use the name that the report gives you |
| **Keep a record** for security or audit people | Save an inventory file with `--cbom` |
| **See findings beside your code** | Save a SARIF file, or turn on code scanning in the GitHub Action |
| **Notice new problems early** | Run it each time your code changes, as shown below |
| **Stop only on new problems** in a project with known ones | Save a report today and give it as a baseline, as shown below |
| **Mark a finding you have checked** | Add a comment, or list the path in an ignore file, as shown below |

<details>
<summary><b>Save an inventory file</b></summary>

```sh
quantum-check code --cbom inventory.cdx.json ./my-project
```

This makes a CBOM, which is short for cryptography bill of materials. It is a list of the cryptography that was found, in the open CycloneDX 1.7 format, so other tools can read it. Use a new file name each time. The tool never writes over an older file.

Each entry has what the file shows: the kind of method, its mode and padding, its security level, its identifier (OID), the dates of a certificate and the place in your code. A field that the code does not show stays empty, because a guess in an inventory is worse than a gap. The report ends with a line that counts how many of the fields that India's CERT-In lists for such an inventory are filled.

The names in certificates can show people and internal servers, so they are left out. `--certificate-names` adds them.

</details>

<details>
<summary><b>Change what the report found</b></summary>

`quantum-check fix` lists short guides, and the report says which ones fit your findings. This prints one:

```sh
quantum-check fix nginx
```

A guide says what to change, which versions it needs, how to test it, how to undo it and where the maker of the software explains it. It works without the internet. You can also [read them here](fixes).

If you use an AI coding tool, `quantum-check fix --for-ai nginx` prints the same guide as a task, with the rule to change nothing else. Read the change before you accept it. Quantum Check itself never changes your files.

</details>

<details>
<summary><b>Use the result in your own scripts</b></summary>

`--format json` gives the same result for a computer to read. This counts the `at_risk` findings with [jq](https://jqlang.org):

```sh
quantum-check code --format json ./my-project | jq '[.observations[] | select(.result == "at_risk")] | length'
```

For the bookshop it prints `3`.

</details>

<details>
<summary><b>Save a SARIF file for other tools</b></summary>

```sh
quantum-check code --sarif quantum-check.sarif ./my-project
```

SARIF is a format that GitHub and many code editors show beside the code. The file has every `at_risk` finding, and certificates that have expired or end soon. An `at_risk` finding that does not count is in it as suppressed, with the reason. The `unknown` findings stay in the other reports, because they need a question and not a change. A SARIF file needs file names, so this option turns on `--show-paths`. Names that suggest a secret stay hidden.

</details>

<details>
<summary><b>Stop only on new problems</b></summary>

An older project may have many findings that you already plan to change. Save a report of today's code once:

```sh
quantum-check code --format json ./my-project > quantum-check-baseline.json
```

Later checks that get this file as a baseline count only what is new:

```sh
quantum-check code --baseline quantum-check-baseline.json --fail-on-risk ./my-project
```

Each finding has a `match_key`, which stays the same when lines move or spaces change. When the line itself changes, the finding counts as new. A library in a dependency file keeps its key when only its version changes. If the baseline has none of the findings of this folder, the report says so, in case it was made from another folder. Findings from the baseline are still in the report, with the words "already in the baseline". If the baseline cannot be read, the tool says so, and every finding counts. Make the file with version 0.7.0 or later.

The baseline can also be a folder with an earlier version of the code. Then it is checked first, in the same way:

```sh
git worktree add ../before main
quantum-check code --baseline ../before --fail-on-risk .
```

The report also says how many `at_risk` findings of the baseline are gone.

</details>

<details>
<summary><b>Mark a finding you have checked</b></summary>

Write this in a comment on the line, or on its own line just above it:

```python
key = rsa.generate_private_key(65537, 2048)  # quantum-check: ignore: only signs test data
```

The words after the second colon are your reason, and the report shows them. The mark works in the comments of every language the tool reads and in server settings. A mark inside a string does not count.

A mark can have an end date. After that day (UTC) the finding counts again, and the report says that the mark has ended:

```python
key = rsa.generate_private_key(65537, 2048)  # quantum-check: ignore until 2027-06-30: the old tills need it
```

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

</details>

<details>
<summary><b>Use it with Docker</b></summary>

This checks the folder you are in. The container can only read it, and it has no network:

```sh
docker run --rm --network none -v "$PWD:/src:ro" ghcr.io/cybrsoldier/quantum-check code --show-paths .
```

A website check needs the network and no folder:

```sh
docker run --rm ghcr.io/cybrsoldier/quantum-check web --authorized example.com
```

The image holds the program of the release and nothing else, for Intel, AMD and ARM computers. Use `:0.8.0` at the end of its name to stay on one version. To save a file with `--cbom` or `--sarif`, leave out `:ro`.

</details>

<details>
<summary><b>Run it on every change with GitHub Actions</b></summary>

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
      - uses: cybrsoldier/quantum-check@v0.8.0
```

The report is on the page of the run. In a pull request, up to 10 findings are also shown as warnings beside the code, the most urgent first. All this only tells you and does not stop anyone. You can change that under `with:`.

| Setting | Default | What it does |
| --- | --- | --- |
| `path` | `.` | The folder to check |
| `code-scanning` | `false` | `true` shows the findings beside the code in GitHub code scanning. Add `security-events: write` to the permissions. Private repositories need GitHub Code Security |
| `annotations` | `true` | `false` turns the warnings beside the code off |
| `compare-with-base` | `false` | `true` also checks the version that a pull request starts from. Then only what the pull request adds is shown beside the code and counts. The report still lists the rest, as already in the baseline |
| `comment` | `false` | `true` writes what a pull request adds and removes in one comment, which later runs update. Add `pull-requests: write` to the permissions. A pull request from a fork never has that right, so there you find the report on the page of the run |
| `fail-on-risk` | `false` | `true` stops a change when something that counts is `at_risk`, or when the check could not run |
| `baseline` | | An earlier JSON report in the repository, such as `quantum-check-baseline.json`. Then only new findings stop a change |
| `options` | `--timeout 5m` | More [settings](docs/settings.md) for the check |

This warns only about what each pull request adds, and stops it when that is something at risk:

```yaml
      - uses: cybrsoldier/quantum-check@v0.8.0
        with:
          compare-with-base: true
          fail-on-risk: true
```

On a push there is no version to compare with, so there every finding counts. The same is true when the base version cannot be read, and then the run says so.

Submodules are compared too when the job has them. When a pull request moves a submodule to another version, check it out with its whole history, or what is in it counts as new.

The action downloads the tool from our releases and checks that it is really ours. Your code stays on the GitHub runner, and only the findings go to code scanning when you turn it on.

</details>

## How it works

### Checking code

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/how-it-works-dark.svg">
  <img src="docs/images/how-it-works-light.svg" width="100%" alt="Five steps inside a box labelled, your computer, your code stays here. 1 Open your folder, with no internet needed. 2 Choose the files it knows, secrets are skipped. 3 Read each file, never run it. 4 Sort into ready, at risk or unknown. 5 Report as plain text, JSON or an inventory.">
</picture>

1. **Open.** You name a folder. The tool looks only inside it and does not follow links out of it.
2. **Choose.** It picks the files it understands. It skips `node_modules`, `.git` and names that suggest a secret, such as `.env` or a folder `secrets`. Source code with such a word in its name, such as `SecretKey.java`, is read. It reads test code, examples and copied libraries too, and lists what it finds there apart.
3. **Read.** It reads each file as text. It never runs your code or installs anything. For a private key, it only notes that the file is there.
4. **Sort.** It puts each finding under `ready`, `at_risk` or `unknown`. When it is not sure, it says `unknown`.
5. **Report.** It tells you what it found, what to do next, what it checked and what it left out.

### Checking a website

The tool knocks on the front door of your site two times.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/two-knocks-dark.svg">
  <img src="docs/images/two-knocks-light.svg" width="100%" alt="Comic in two parts. First knock: the shield asks a door marked port 443, can you use the new lock, with post quantum methods? Yes means ready. Second knock: would you still take a visitor with only the old lock? Yes means at risk. This is common, because it lets older visitors in.">
</picture>

A well prepared site often answers yes to both. So you can see `ready` and `at_risk` in the same report, and that is normal. The second answer tells you that older visitors can still come in the old way.

It also shows the TLS version and the certificate. It does not open your pages, log in or try passwords.

### The parts inside

For people who like to see how it is built. Everything inside the large box is on your computer.

```mermaid
flowchart TB
    you["You<br/>one command"]

    subgraph pc[" "]
        files["Your folder"]
        cli["Command<br/>cmd/quantum-check"]
        code["Code check<br/>code"]
        js["JavaScript reader<br/>separate process with a time limit"]
        web["Website check<br/>web"]
        engine["One shared result<br/>engine"]
        report["Text, JSON and SARIF report<br/>report"]
        cbom["Inventory file<br/>cbom"]
    end

    site["Your website<br/>port 443"]

    you --> cli
    files -->|"read only"| code
    cli --> code
    cli --> web
    code <--> js
    web <-->|"two connections"| site
    code --> engine
    web --> engine
    engine --> report
    engine --> cbom

    classDef part fill:#e7f5ef,stroke:#386d60,color:#183d30
    classDef outside fill:#fff4dd,stroke:#9e712f,color:#523917
    classDef folder fill:#eaf1ff,stroke:#4969a8,color:#142848
    class cli,code,js,web,engine,report,cbom part
    class you,site outside
    class files folder
```

| Part | Its job |
| --- | --- |
| [`cmd/quantum-check`](cmd/quantum-check) | Reads your command and options |
| [`code`](code) | Finds cryptography in code, dependency files, certificates and server settings |
| [`web`](web) | Makes the two website connections |
| [`engine`](engine) | Keeps every finding in one shape, with its place and its reason |
| [`report`](report) | Writes the text, JSON and SARIF reports |
| [`cbom`](cbom) | Writes the inventory and checks it against the CycloneDX rules |
| [`fixes`](fixes) | The guides that `quantum-check fix` prints |
| [`examples`](examples) | The made up bookshop |

## What it looks at

| Area | What it reads |
| --- | --- |
| **Code** | JavaScript, TypeScript, Python, Java, C#, Rust and Go |
| **Libraries** | Common dependency files, such as `package.json`, `requirements.txt`, `pom.xml`, `build.gradle`, `go.mod`, `.csproj`, `packages.lock.json`, `Cargo.toml` and `Cargo.lock`. It says which libraries offer post quantum methods |
| **Certificates and keys** | Certificates and public keys: small RSA keys, SHA-1 signatures and dates that have passed or end within 30 days. For a private key it only notes that the file is there |
| **Server settings** | Web, SSH and OpenSSL settings, such as `nginx.conf`, Apache files and `sshd_config`. It also sees when a post quantum key exchange is set |
| **Websites** | Key exchange, TLS version and certificate with its last day, on port 443 |

It looks for names such as RSA, Diffie-Hellman, elliptic curves, Ed25519, X25519, SHA-1, SHA-256, MD5, DES, RC4, AES and old TLS versions, and for the new methods ML-KEM, ML-DSA and SLH-DSA with their early drafts Kyber, Dilithium and SPHINCS+.

## What it cannot tell you

We would rather say this clearly than have you find out later.

- **It can miss things.** It knows common patterns, not every way to write code. An empty list does not mean there is nothing to find. [How accurate it is](docs/accuracy.md) shows what it found and missed in 12 open source projects.
- **It can point at code nobody uses.** It sees the code, not what runs.
- **It reads each file by itself.** If one file makes a key and another file uses it, only the first one may be listed.
- **A new method in code is not `ready` yet.** The tool sees that your code names ML-KEM or ML-DSA. It cannot see if that code runs. That is why it has its own part in the report, and why the JSON report and the inventory call it `unknown`.
- **It does not know if two methods work together.** If a file uses ML-KEM and also X25519 or an elliptic curve key exchange, the older one is listed as `unknown` with the words "possible hybrid". Using both together is a good step, and most systems move that way. Check that they really work together.
- **It does not know every new library.** It knows the new methods in Go, Java and .NET, Bouncy Castle, Node.js, `@noble/post-quantum`, Python's `cryptography` and `oqs`, the Rust crates of RustCrypto, aws-lc-rs, pqcrypto and liboqs, and the main parts of CIRCL.
- **A suggested replacement is a starting point.** It follows the published standards, but it does not know your system, your partners or the rules you must follow.
- **It decides what is test code by names.** A folder named `test` or `examples` that holds real code is not counted. Below `src/main`, and in Java and Kotlin package folders such as `com/example/app`, folder names like these are part of your product, so findings there count. Use `--include-tests` for a project where they still hold real code.
- **An expired certificate is not `at_risk`.** The report gives the date and a next step. Many projects keep old certificates for tests, so you decide which ones matter.
- **A `ready` website is about that one connection.** It says nothing about the servers behind it.
- **It is not a certificate or an audit,** and it is no promise that you are safe from quantum computers.

## Your code and your data

- A code check stays on your computer. Nothing is sent to us, and there is no tracking.
- A website check connects to the site you name and looks up its address. It contacts nobody else.
- File names are hidden in reports unless you add `--show-paths`. The `match_key` of a finding is a hash, so it does not show the file name or the line either. Someone who could guess a whole line could test the guess against it, which is one more reason to keep reports private.
- Keep saved reports private. They describe your systems.

## Settings and exit codes

You do not need any settings to start. If your project is very large, you can give the tool more time and room:

```sh
quantum-check code --timeout 2m --max-entries 200000 --max-total-bytes 1073741824 ./my-project
```

If the tool reaches a limit, it says what it could not check. [Settings](docs/settings.md) explains every option and its default.

<details>
<summary><b>Exit codes, for scripts</b></summary>

| Code | Meaning |
| --- | --- |
| 0 | Finished |
| 1 | Finished with an `at_risk` result, when you use `--fail-on-risk` |
| 2 | Finished, but a result is `unknown` or part of it could not be checked. A `new_method` alone does not count |
| 3 | A wrong option or input |
| 4 | It could not run or save the report |
| 5 | You did not confirm permission, or the site is not public |
| 130 | Stopped by pressing Ctrl C twice |

Only findings that count change the code. Findings under **not counted**, and findings that are already in the baseline, do not.

Code 2 comes before code 1. A project with both `unknown` and `at_risk` results gives 2, so read the report, or its JSON form, and do not rely on code 1 alone.

</details>

<details>
<summary><b>Check that your download is really ours</b></summary>

Each release has a `SHA256SUMS` file, a list of its parts and a signed record of where it was built. With the [GitHub command line tool](https://cli.github.com):

```sh
gh attestation verify quantum-check_0.8.0_linux_amd64.tar.gz --repo cybrsoldier/quantum-check
```

For the Docker image:

```sh
gh attestation verify oci://ghcr.io/cybrsoldier/quantum-check:0.8.0 --repo cybrsoldier/quantum-check
```

The Mac download is not registered with Apple yet, so macOS may warn you the first time. Homebrew builds the tool on your own computer, which avoids that.

</details>

## Questions people ask

<details>
<summary><b>Do I need to know cryptography?</b></summary>

No. You can run it and read the list. For the `unknown` findings, it helps to ask the person who wrote the code.

</details>

<details>
<summary><b>It found RSA. Am I in danger today?</b></summary>

RSA with a good key size is still widely used, and no known quantum computer can break it today. See it as something to plan, not a reason to panic. Start with data that must stay private for many years. An old setting such as TLS 1.1, or an RSA key below 2048 bits, is different: it is weak already, so fix it soon.

</details>

<details>
<summary><b>Does it fix my code?</b></summary>

No. It only looks and never changes your files. `quantum-check fix` prints a guide for the common changes, and you decide what to change.

</details>

<details>
<summary><b>May I check any website?</b></summary>

Please check only sites you own or have permission to check. That is why the command asks for `--authorized`.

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

- [Report a problem or share an idea](https://github.com/cybrsoldier/quantum-check/issues)
- [Report a security problem privately](SECURITY.md)
- [Change the code](CONTRIBUTING.md). Please use made up keys and names in tests, never real ones

If Quantum Check helped you, a star helps other people find it.

## Who makes this

| | |
| --- | --- |
| **[Prometheas Technologies](https://prometheastech.com)** | The company behind this tool. It helps organizations renew their systems and build digital products |
| **[Cyber Soldier](https://cybrsoldier.com)** | Its security product. It watches a company's Microsoft 365, shows one clear case when someone breaks in, and locks them out when you say yes |
| **[Cyber Soldier Quantum](https://cybrsoldier.com/quantum/)** | For larger organizations that want help planning the move to post quantum cryptography and proving it |

<sub>© 2026 [Prometheas Technologies Private Limited](https://prometheastech.com) · [Cyber Soldier](https://cybrsoldier.com) · [Apache 2.0 license](LICENSE) · [Third party notices](THIRD_PARTY_NOTICES.md)</sub>
