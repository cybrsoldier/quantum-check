# Measure a scanner yourself

This folder has small samples of code and settings with the right answers written beside them. One command shows how much of the cryptography in them Quantum Check finds, and what it misses. You can measure other tools with it too.

```sh
go run ./accuracy
```

Add `-list` to see each place that was missed or wrong.

## The result for Quantum Check

<!-- The program writes the tables between these two lines. -->

| Kind | Places | Right | Place only | Wrong | Missed | Size right |
| --- | --- | --- | --- | --- | --- | --- |
| Calls of a library | 276 | 148 (54%) | 14 | 2 | 112 | 26 of 65 |
| Later steps with an object | 135 | 15 (11%) | 0 | 3 | 117 | 4 of 8 |
| Settings | 154 | 29 (19%) | 0 | 0 | 125 | 21 of 22 |
| Methods that are only named | 24 | 4 (17%) | 0 | 0 | 20 | 1 of 1 |
| Libraries in dependency files | 42 | 32 (76%) | 0 | 0 | 10 | none |
| Certificates and public keys | 22 | 11 (50%) | 3 | 0 | 8 | 9 of 9 |
| All | 653 | 239 (37%) | 17 | 5 | 392 | 61 of 105 |

| Folder | Places | Right | Place only | Wrong | Missed | Size right | False alarms |
| --- | --- | --- | --- | --- | --- | --- | --- |
| C and C++ | 54 | 13 (24%) | 1 | 0 | 40 | 3 of 5 | 0 |
| C# | 63 | 23 (37%) | 0 | 0 | 40 | 5 of 8 | 0 |
| Go | 69 | 30 (43%) | 3 | 1 | 35 | 5 of 10 | 0 |
| Java | 84 | 24 (29%) | 2 | 4 | 54 | 3 of 15 | 0 |
| JavaScript and TypeScript | 84 | 40 (48%) | 4 | 0 | 40 | 8 of 19 | 0 |
| Certificates and public keys | 19 | 11 (58%) | 3 | 0 | 5 | 9 of 9 | 0 |
| PHP | 43 | 14 (33%) | 2 | 0 | 27 | 4 of 4 | 0 |
| Python | 75 | 33 (44%) | 2 | 0 | 40 | 4 of 11 | 0 |
| Rust | 54 | 12 (22%) | 0 | 0 | 42 | 4 of 7 | 0 |
| Settings and dependency files | 108 | 39 (36%) | 0 | 0 | 69 | 16 of 17 | 0 |
| All | 653 | 239 (37%) | 17 | 5 | 392 | 61 of 105 | 0 |

<!-- End of the tables. -->

[results.csv](results.csv) has the result for every single place.

| Column | What it means |
| --- | --- |
| Places | Lines that have to do with cryptography |
| Right | The tool shows the place and its method. When the code does not say which method it is, the right result is to show the place and name none |
| Place only | The tool shows the place, and not the method that the code shows |
| Wrong | The tool names a method that is not there |
| Missed | The tool says nothing |
| Size right | Of the places with the right method, those where the size, curve or version is right too |
| False alarms | Reports about lines where there is nothing to find |

## What these numbers can tell you

The set has 100 files in 10 folders: ten programming languages, settings of servers and clouds, dependency files, certificates and keys. Most of what it asks for is hard on purpose, such as later steps with an object that was made somewhere else.

**The first measurement**, before we changed anything because of the set:

| Version | Calls of a library, right | All places, right | Wrong | False alarms |
| --- | --- | --- | --- | --- |
| 0.10.0 | 80 of 276 (29%) | 170 of 653 (26%) | 5 | 0 |
| The version after it | 148 of 276 (54%) | 239 of 653 (37%) | 5 | 0 |

- **The samples are made up.** They look like real projects, and real projects differ. The second measure below uses real code.
- **AI models wrote the samples and the answers.** The writers knew nothing about Quantum Check: not its code, its rules or its results. Another model of the same maker then answered all files except the certificates, without seeing the first answers. 634 of the first 697 answers had the same line and method (91%). Most of the others came from gaps in our rules, which we then closed. OpenSSL and `ssh-keygen` confirmed the certificates and keys. No independent cryptographer has checked them yet. If you are one and would like to, please open an issue.
- **A higher number later is no proof.** We can see these files, so each correction that we make for them raises the number. Compare two versions or two tools with it. For other code, trust the first figures in [How accurate is Quantum Check?](../docs/accuracy.md) more.

## Measure with real projects

```sh
go run ./accuracy -projects ../accuracy-projects
```

This gets 10 open source projects from GitHub with git, each at the commit that was read, into the folder that you name. Nothing of them is run. An AI reader wrote down the calls in 56 of their files before it saw any result. The first line of the table, "Calls of a library", is the one in [our accuracy page](../docs/accuracy.md).

The answers for these projects are not complete, because only some files were read. So there are no false alarms in this table.

## Measure another tool

Let the tool check the folder `accuracy/testdata/samples` and save an inventory in the format CycloneDX. Then run:

```sh
go run ./accuracy -list -cbom inventory.cdx.json
```

It needs the file and the line of each entry (`evidence.occurrences`). A tool can use its own names: `secp256r1`, `ECDSA` and `ES256` all count as an elliptic curve. A line may be up to two lines away when the method is right. An entry without a method is not in every inventory, so such a tool can lose the places where the code does not name one.

Check the licence of the other tool before you publish its numbers, and let its makers see them first.

## Add a sample

This is a good first change, and you need no Go for it.

1. Write a small file as you would at work, with made up names, in the folder of its language in `testdata/samples`. Never add private keys, passwords or code that is not yours.
2. Add a line to `answers.csv` in that folder for each place. [RULES.md](RULES.md) says what counts.
3. Run `go run ./accuracy -update`. It writes the new results.
4. Run `go test ./accuracy`. It checks that each answer is about a line that is there.

Do not run Quantum Check on the file before the answers are written, and do not change the file because of what it finds. **A sample that Quantum Check gets wrong is the most useful one.**

When a change makes the result different, the test asks you to run `go run ./accuracy -update`, so that the reviewer sees what got better or worse. No number has to be reached.
