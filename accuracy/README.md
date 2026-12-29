# Measure a scanner yourself

This folder has small samples of code and settings with the right answers written beside them. One command shows how much of the cryptography in them Quantum Check finds, and what it misses. You can measure other tools with it too.

```sh
go run ./accuracy
```

Add `-list` to see each place that was missed and each wrong report.

## The result for Quantum Check

<!-- The program writes the tables between these two lines. -->

| Kind | Places | Right | Place only | Missed | Size right |
| --- | --- | --- | --- | --- | --- |
| Calls of a library | 359 | 317 (88%) | 26 | 16 | 69 of 104 |
| Later steps with an object | 181 | 86 (48%) | 10 | 85 | 28 of 50 |
| Settings | 178 | 105 (59%) | 0 | 73 | 76 of 79 |
| Methods that are only named | 31 | 5 (16%) | 0 | 26 | 1 of 1 |
| Libraries in dependency files | 61 | 48 (79%) | 0 | 13 | none |
| Certificates and public keys | 23 | 14 (61%) | 0 | 9 | 12 of 12 |
| All | 833 | 575 (69%) | 36 | 222 | 186 of 246 |

Wrong names: 5. False alarms: 0.

| Folder | Places | Right | Place only | Missed | Size right | Wrong names | False alarms |
| --- | --- | --- | --- | --- | --- | --- | --- |
| C and C++ | 54 | 37 (69%) | 1 | 16 | 13 of 14 | 0 | 0 |
| C# | 65 | 38 (58%) | 3 | 24 | 11 of 14 | 0 | 0 |
| Go | 69 | 47 (68%) | 6 | 16 | 10 of 13 | 0 | 0 |
| Java | 84 | 63 (75%) | 8 | 13 | 22 of 34 | 0 | 0 |
| JavaScript and TypeScript | 84 | 67 (80%) | 4 | 13 | 26 of 33 | 0 | 0 |
| Kotlin | 80 | 55 (69%) | 2 | 23 | 17 of 28 | 0 | 0 |
| Certificates and public keys | 19 | 14 (74%) | 0 | 5 | 12 of 12 | 0 | 0 |
| PHP | 42 | 33 (79%) | 2 | 7 | 9 of 10 | 0 | 0 |
| Python | 74 | 56 (76%) | 5 | 13 | 11 of 19 | 5 | 0 |
| Ruby | 48 | 36 (75%) | 1 | 11 | 8 of 10 | 0 | 0 |
| Rust | 54 | 39 (72%) | 2 | 13 | 16 of 19 | 0 | 0 |
| Settings and dependency files | 108 | 48 (44%) | 0 | 60 | 19 of 22 | 0 | 0 |
| Swift | 52 | 42 (81%) | 2 | 8 | 12 of 18 | 0 | 0 |
| All | 833 | 575 (69%) | 36 | 222 | 186 of 246 | 5 | 0 |

This is what the inventory of Quantum Check has (`--cbom`). Compare other tools with these lines, because they are measured the same way:

| Kind | Places | Right | Place only | Missed | Size right |
| --- | --- | --- | --- | --- | --- |
| Calls of a library | 359 | 309 (86%) | 23 | 27 | 68 of 103 |
| Later steps with an object | 181 | 82 (45%) | 9 | 90 | 27 of 49 |
| Settings | 178 | 94 (53%) | 0 | 84 | 68 of 71 |
| Methods that are only named | 31 | 1 (3%) | 0 | 30 | none |
| Libraries in dependency files | 61 | 48 (79%) | 0 | 13 | none |
| Certificates and public keys | 23 | 6 (26%) | 0 | 17 | 0 of 4 |
| All | 833 | 540 (65%) | 32 | 261 | 163 of 227 |

Wrong names: 5. False alarms: 0.

<!-- End of the tables. -->

Four of the five wrong names are in one file, `python/clinic/archive_digest.py`. Its code takes the cipher from a table of two, and a settings file on the server says which one. The answers say that the method is not clear there. The tool names both ciphers of the table. We left the answers as they were.

[results.csv](results.csv) has the result for every single place.

| Column | What it means |
| --- | --- |
| Places | Each method on a line that has to do with cryptography. A line with two methods counts twice |
| Right | The tool shows the place and its method. For a library it shows the name of the library. When the code does not say which method it is, the right result is to show the place and name none |
| Place only | The tool shows the place, with no method, only its family, such as an elliptic curve for X25519, or a wrong one |
| Missed | The tool says nothing about it |
| Size right | Of the places with the right method, those where the size, curve or version is right too |
| Wrong names | Reports with a method that is not on that line, where there is another one |
| False alarms | Reports about lines where there is nothing to find |

One report counts for one answer. A report is neither right nor wrong when it is about a line that only brings in a library, about random numbers, or about a part of an answer such as the hash of a signature. [RULES.md](RULES.md) has all rules.

## What these numbers can tell you

The set has 125 files in 13 folders: thirteen programming languages, settings of servers and clouds, dependency files, certificates and keys.

**Before we corrected Quantum Check with the help of this set**, it had these results. The folders for Kotlin, Ruby and Swift came later, so these are the other 653 places:

| Version | Calls of a library, right | All places, right | All places in the inventory, right | Wrong names | False alarms |
| --- | --- | --- | --- | --- | --- |
| 0.10.0 | 80 of 276 (29%) | 170 of 653 (26%) | 146 of 653 (22%) | 1 | 0 |
| 0.11.0, before the corrections | 148 of 276 (54%) | 239 of 653 (37%) | 210 of 653 (32%) | 1 | 0 |

For Kotlin the first run showed 39 of the 80 places (49%), for Ruby 31 of 48 (65%) and for Swift 40 of 52 (77%), each with no wrong name and no false alarm. Of the calls of a library, it was 20 of 21 for Ruby and 27 of 32 for Swift.

- **We changed how we count after we had seen the first results.** At first 5 names counted as wrong. Then we decided that "elliptic curve" for X25519 is less exact and not wrong, which leaves 1. A review also made the count stricter and corrected 7 lines in the tables of answers. The numbers above are counted with the rules and answers of today. The right ones stayed the same, 170 and 239.
- **The samples are made up.** They look like real projects, and real projects differ. The second measure below uses real code.
- **AI models wrote the samples and the answers.** The writers knew nothing about Quantum Check: not its code, its rules or its results. Another model of the same maker then answered all files except the certificates, without seeing the first answers. It had almost the same rules as those in RULES.md. 634 of the first 697 answers had the same line and method (91%). Most of the others came from gaps in our rules, which we then closed. OpenSSL and `ssh-keygen` confirmed the certificates and keys. We did not build the samples in Java, Kotlin, C#, C and Rust. Only one model has answered the files in Kotlin, Ruby and Swift. No independent cryptographer has checked the answers yet. If you are one and would like to, please open an issue.
- **A higher number later is no proof.** We can see these files, so each correction that we make for them raises the number. Compare two versions or two tools with it. For other code, trust the first figures in [How accurate is Quantum Check?](../docs/accuracy.md) more.

## Keys in a cloud

```sh
go run ./accuracy -cloud
```

This second set has 25 files in nine languages with keys in AWS KMS, Google Cloud KMS and Azure Key Vault. It has 256 places, and [cloud.csv](cloud.csv) has the result for each one. An AI model wrote the files and the answers. It had not seen the rules of Quantum Check for these services, or any result.

| Version | All places, right | Place only | Missed | Wrong names | False alarms |
| --- | --- | --- | --- | --- | --- |
| Without the rules for these services | 31 of 256 (12%) | 3 | 222 | 0 | 0 |
| With the new rules, before the corrections | 121 of 256 (47%) | 25 | 110 | 0 | 0 |
| With the corrections | 182 of 256 (71%) | 23 | 51 | 0 | 0 |

**47% is the figure to trust for other code.** For the last line we had seen what was missed. Nobody has read the answers a second time yet. The numbers are apart from those above, so that you can still compare them with older versions.

## Functions of your own

```sh
go run ./accuracy -helpers
```

This third set has 12 small projects in Go, JavaScript, TypeScript, Python and C#. In most of them the call of the library is in one file, and the size or the method comes from a call in another file. It has 297 places, and [helpers.csv](helpers.csv) has the result for each one. The answers also name the callers of each place, and the column `callers` says if the tool lists all of them and no others. An AI model wrote the files and the answers. It had not seen the code of Quantum Check or any result.

| Version | All places, right | Place only | Missed | Wrong names | False alarms |
| --- | --- | --- | --- | --- | --- |
| Without following such calls | 128 of 297 (43%) | 21 | 148 | 0 | 0 |
| With it, before the corrections | 157 of 297 (53%) | 13 | 127 | 0 | 0 |
| With the corrections | 198 of 297 (67%) | 9 | 90 | 0 | 0 |

**53% is the figure to trust for other code.** For the last line we had seen what was missed. Nobody has read the answers a second time yet. The table has the results of version 0.14.0. The command shows what the current code finds, and that can be more.

## Measure with real projects

```sh
go run ./accuracy -projects ../accuracy-projects
```

This gets 9 open source projects from GitHub with git, each at the commit that was read, into the folder that you name. Nothing of them is run. An AI reader read 56 files of these and one other project, and wrote down the calls before it saw any result.

Quantum Check now shows 39 of the 51 calls and 9 of the 37 later steps. [Our accuracy page](../docs/accuracy.md) has 40 calls, because one report there stands for two calls on one line. Here a report counts once.

The answers for these projects are not complete, because only some files were read. So wrong names and false alarms are not counted.

## Measure another tool

Let the tool check the folder `accuracy/testdata/samples` and save an inventory in the format CycloneDX. Then run:

```sh
go run ./accuracy -list -cbom inventory.cdx.json
```

It needs the file and the line of each entry (`evidence.occurrences`). A tool can use its own names: `secp256r1`, `ECDSA` and `ES256` all count as an elliptic curve. A line may be up to two lines away when the method is right. The program says how many entries it could not use.

An inventory holds less than the report of a tool, and that is so for Quantum Check too. Compare another tool with the table for the inventory of Quantum Check above, and not with the first one.

Check the licence of the other tool before you publish its numbers, and let its makers see them first.

## Add a sample

This is a good first change. You do not have to write Go, but Go has to be installed for steps 3 and 4.

1. Write a small file as you would at work, with made up names, in the folder of its language in `testdata/samples`. Never add private keys, passwords or code that is not yours.
2. Add a line to `answers.csv` in that folder for each place. [RULES.md](RULES.md) says what counts.
3. Run `go run ./accuracy -update`. It writes the new results of all sets.
4. Run `go test ./accuracy`. It checks that each answer is about a line that is there. For a sample in Go, also run `gofmt -w` on it.

Do not run Quantum Check on the file before the answers are written, and do not change the file because of what it finds. **A sample that Quantum Check gets wrong is the most useful one.**

When a change makes the result different, the test asks you to run `go run ./accuracy -update`, so that the reviewer sees what got better or worse. No number has to be reached.
