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
| Calls of a library | 276 | 227 (82%) | 20 | 29 | 46 of 67 |
| Later steps with an object | 137 | 60 (44%) | 3 | 74 | 20 of 38 |
| Settings | 152 | 75 (49%) | 0 | 77 | 57 of 60 |
| Methods that are only named | 24 | 5 (21%) | 0 | 19 | 1 of 1 |
| Libraries in dependency files | 42 | 32 (76%) | 0 | 10 | none |
| Certificates and public keys | 22 | 14 (64%) | 0 | 8 | 12 of 12 |
| All | 653 | 413 (63%) | 23 | 217 | 136 of 178 |

Wrong names: 1. False alarms: 0.

| Folder | Places | Right | Place only | Missed | Size right | Wrong names | False alarms |
| --- | --- | --- | --- | --- | --- | --- | --- |
| C and C++ | 54 | 35 (65%) | 1 | 18 | 13 of 14 | 0 | 0 |
| C# | 65 | 36 (55%) | 1 | 28 | 11 of 13 | 0 | 0 |
| Go | 69 | 45 (65%) | 5 | 19 | 10 of 12 | 0 | 0 |
| Java | 84 | 60 (71%) | 7 | 17 | 20 of 32 | 0 | 0 |
| JavaScript and TypeScript | 84 | 64 (76%) | 4 | 16 | 20 of 31 | 0 | 0 |
| Certificates and public keys | 19 | 14 (74%) | 0 | 5 | 12 of 12 | 0 | 0 |
| PHP | 42 | 31 (74%) | 2 | 9 | 9 of 9 | 0 | 0 |
| Python | 74 | 51 (69%) | 3 | 20 | 11 of 19 | 1 | 0 |
| Rust | 54 | 38 (70%) | 0 | 16 | 16 of 19 | 0 | 0 |
| Settings and dependency files | 108 | 39 (36%) | 0 | 69 | 14 of 17 | 0 | 0 |
| All | 653 | 413 (63%) | 23 | 217 | 136 of 178 | 1 | 0 |

This is what the inventory of Quantum Check has (`--cbom`). Compare other tools with these lines, because they are measured the same way:

| Kind | Places | Right | Place only | Missed | Size right |
| --- | --- | --- | --- | --- | --- |
| Calls of a library | 276 | 205 (74%) | 2 | 69 | 45 of 66 |
| Later steps with an object | 137 | 56 (41%) | 3 | 78 | 19 of 37 |
| Settings | 152 | 67 (44%) | 0 | 85 | 51 of 54 |
| Methods that are only named | 24 | 1 (4%) | 0 | 23 | none |
| Libraries in dependency files | 42 | 32 (76%) | 0 | 10 | none |
| Certificates and public keys | 22 | 6 (27%) | 0 | 16 | 0 of 4 |
| All | 653 | 367 (56%) | 5 | 281 | 115 of 161 |

Wrong names: 1. False alarms: 0.

<!-- End of the tables. -->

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

The set has 100 files in 10 folders: ten programming languages, settings of servers and clouds, dependency files, certificates and keys.

**Before we corrected Quantum Check with the help of this set**, it had these results:

| Version | Calls of a library, right | All places, right | All places in the inventory, right | Wrong names | False alarms |
| --- | --- | --- | --- | --- | --- |
| 0.10.0 | 80 of 276 (29%) | 170 of 653 (26%) | 146 of 653 (22%) | 1 | 0 |
| 0.11.0, before the corrections | 148 of 276 (54%) | 239 of 653 (37%) | 210 of 653 (32%) | 1 | 0 |

- **We changed how we count after we had seen the first results.** At first 5 names counted as wrong. Then we decided that "elliptic curve" for X25519 is less exact and not wrong, which leaves 1. A review also made the count stricter and corrected 7 lines in the tables of answers. The numbers above are counted with the rules and answers of today. The right ones stayed the same, 170 and 239.
- **The samples are made up.** They look like real projects, and real projects differ. The second measure below uses real code.
- **AI models wrote the samples and the answers.** The writers knew nothing about Quantum Check: not its code, its rules or its results. Another model of the same maker then answered all files except the certificates, without seeing the first answers. It had almost the same rules as those in RULES.md. 634 of the first 697 answers had the same line and method (91%). Most of the others came from gaps in our rules, which we then closed. OpenSSL and `ssh-keygen` confirmed the certificates and keys. We did not build the samples in Java, C#, C and Rust. No independent cryptographer has checked the answers yet. If you are one and would like to, please open an issue.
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
3. Run `go run ./accuracy -update`. It writes the new results of both sets.
4. Run `go test ./accuracy`. It checks that each answer is about a line that is there. For a sample in Go, also run `gofmt -w` on it.

Do not run Quantum Check on the file before the answers are written, and do not change the file because of what it finds. **A sample that Quantum Check gets wrong is the most useful one.**

When a change makes the result different, the test asks you to run `go run ./accuracy -update`, so that the reviewer sees what got better or worse. No number has to be reached.
