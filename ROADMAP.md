# Roadmap

This is what we plan to build next. Plans can change, and there are no dates. To suggest something, [share an idea](https://github.com/cybrsoldier/quantum-check/issues/new?template=4-idea.yml).

## Next

### Step by step guides on the website

Guides that walk through common tasks from start to end, such as reading the report and adding the check to a pipeline. The first one, from a check to a change, is [in this repository already](docs/quick-start.md).

### Advice that fits the place better

The version of a library to update to, and guides for keys in a cloud and for login tokens.

## Done

### The new dates of NIST

NIST moved the end of older cryptography forward on 30 December 2026. `--dates nist` has the new dates, and among tasks of one kind the plan puts P-256, Ed25519 and other curves below 384 bits before RSA. Comparing two reports is more exact too: a small key can no longer hide behind a large one. See [What NIST's new dates mean for your code](docs/nist-dates.md). It is part of version 0.22.0 and later.

### Findings in your editor

The extension for Visual Studio Code shows each finding at risk next to its line. It is in the [marketplace](https://marketplace.visualstudio.com/items?itemName=cybrsoldier.quantum-check) since December 2026. See [See findings in your editor](docs/using.md#see-findings-in-your-editor).

### See how far you are, and turn old TLS off

A check reads many files at the same time, so large projects are done much sooner. `quantum-check plan --since` says how many tasks of an earlier report are done, and `quantum-check patch` prints a patch that turns old TLS off. `--dates us` knows the dates of the United States. See [See how much is done](docs/using.md#see-how-much-is-done) and [Turn old TLS off with a patch](docs/using.md#turn-old-tls-off-with-a-patch). They are part of version 0.21.0 and later.

### From a list to tasks

`quantum-check plan` turns a saved report into a short list of tasks, with a reason, a guide and what to check afterwards. `quantum-check diff --tasks` then says which of them are gone, and what could not be checked again. See [Turn a report into tasks](docs/using.md#turn-a-report-into-tasks). It is part of version 0.20.0 and later.

### Methods that the code chooses

When a table, a branch, a default or a constant of another file decides which method or size is used, the report has a finding for each one. It also knows many more libraries, such as Botan, Crypto++ and those for passkeys. See [When the code chooses the method](docs/using.md#when-the-code-chooses-the-method). It is part of version 0.19.0 and later.

### Ruby and Swift

Quantum Check reads Ruby code, also of Rails apps, and Swift code of apps for iPhone and Mac and of servers. It also reads their dependency files, and there is a guide for changes in each language. See [Check Ruby code](docs/using.md#check-ruby-code) and [Check Swift code](docs/using.md#check-swift-code-and-apps-for-iphone-and-mac). It is part of version 0.18.0 and later.

### The programs on your computer

`quantum-check computer` says which programs on your computer already offer the new key exchange, such as `curl`, `git`, Python and `ssh`, and what to update first. It also looks at your keys for SSH and at the settings of OpenSSL. See [Check this computer](docs/using.md#check-this-computer). It is part of version 0.16.0 and later.

### The connections of your own programs

`quantum-check watch` starts a program of yours and says which key exchange each of its connections gets, and who has to change when it is an old one. Without a program, it gives you an address that says what a phone, a browser or an SSH program offers. See [See what your own programs use](docs/using.md#see-what-your-own-programs-use). It is part of version 0.16.0 and later.

### Connections that break

`quantum-check web` also says if newer browsers can connect. Their first message is longer, and some servers and firewalls cannot take it. See [When newer browsers cannot connect](docs/using.md#when-newer-browsers-cannot-connect). It is part of version 0.16.0 and later.

### More guides for changes

Guides for C#, Rust, PHP, C and C++, and Kotlin with Android, in the same form as [those for other languages](fixes): what to change, how to test it and how to undo it. They are part of version 0.14.0 and later.

### Kotlin

Quantum Check reads Kotlin source code, and in Java and Kotlin the Android Keystore and Tink. See [Check Kotlin and Android code](docs/using.md#check-kotlin-and-android-code). It is part of version 0.14.0 and later.

### A skill for AI coding tools

A text that teaches an AI coding tool to check a project, explain the list and make one change at a time after your yes. See [The skill](docs/mcp.md#the-skill). It is part of version 0.13.0 and later.

### Official dates and a badge

`--dates` compares your findings with the dates that NIST, the IETF, the European Union and the United Kingdom have published, and `--badge` saves a small picture with the counts. Both are part of version 0.13.0 and later.

### A server for AI coding tools

`quantum-check mcp` lets AI coding tools check a folder, explain a finding, compare two reports and look up the guide for a change, while they work. It runs on your computer and sends nothing anywhere. See [Use Quantum Check from an AI coding tool](docs/mcp.md). It is part of version 0.10.0 and later.

## Always welcome

These do not wait for a release, and they are good places to start helping:

- Missing libraries and calls, in any language Quantum Check reads. See [missed findings](https://github.com/cybrsoldier/quantum-check/issues?q=is%3Aissue+is%3Aopen+label%3A%22missed+finding%22).
- Wrong findings, with a small sample that shows them. See [wrong findings](https://github.com/cybrsoldier/quantum-check/issues?q=is%3Aissue+is%3Aopen+label%3A%22false+positive%22).
- Clearer documentation and examples.

Look for the [good first issue](https://github.com/cybrsoldier/quantum-check/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22) label if you are new to the project.
