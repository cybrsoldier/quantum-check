# How accurate is Quantum Check?

We ran Quantum Check on well known open source projects and compared the results with the code. We did this six times, each time with projects that were new to the tool. The last check was for version 0.19.0, with 20 programs.

- **What it says is mostly right.** 7 of 178 findings were wrong. All 7 had the right place and a wrong detail, mostly the purpose. None named a wrong method and none was a false alarm. Our goal was at most 2 in 100, and we missed it with 3.9.
- **It still misses a lot.** It showed 71% of the calls of a cryptographic library. Version 0.18.0 showed 61% of the same calls. Our goal was 60%. After corrections from what the check taught us, it shows 74% of them, and [that is no test result](#the-sixth-check-after-the-corrections).
- **It misses more of RSA and elliptic curves,** which matter most here. It showed 51% of these calls.
- **It misses the most of everything else.** Counted together with later steps, settings and names, it showed 31% of all places.
- **It is weakest in C, C# and Swift,** where it showed half of the calls or less.

Use it as a fast first look, not as proof that nothing is left.

## What it cannot tell you

- **It can miss things.** It knows common patterns, not every way to write code. An empty list does not mean there is nothing to find.
- **A compiled program shows less than its source code.** Names that are put together while it runs, scrambled code and native code made from Java or .NET are not visible. [What it can see](using.md#check-software-without-its-source-code)
- **It mostly reads each file by itself.** If one file makes a key and another file uses it, only the first one may be listed. It does know [a key size in a constant of another file](using.md#when-the-code-chooses-the-method), when it is clear which one is meant. It also follows what your code gives to [functions of your own](using.md#functions-of-your-own) in other files, in Go, JavaScript, TypeScript, Python, Java, Kotlin and C#, when it is clear which function is meant.
- **A new method in code is not `ready` yet.** The tool sees that your code names ML-KEM or ML-DSA. It cannot see if that code runs. That is why it has its own part in the report, and why the JSON report and the inventory call it `unknown`.
- **A `ready` website is about that one connection.** It says nothing about the servers behind it.
- **It is not a certificate or an audit,** and it is no promise that you are safe from quantum computers.
- **It can point at code nobody uses.** It sees the code, not what runs. When a table has five methods, it shows all five, although your program may only ever pick one.
- **It sees only clear hybrids.** Most systems move by using ML-KEM together with an older key exchange, which is a good step. A ready-made method that has both, such as X-Wing, is listed as a hybrid. When your own code puts the two secrets into one key inside one function, the older method is listed as a part of a hybrid, too. If a file uses both and the tool does not see that, the older one is `unknown` with the words "possible hybrid". Check then that they really work together. In all cases, the report does not say that a hybrid is made in the right way or that it is in use.
- **It does not follow every object.** It lists the calls of a library, such as the one that reads a key. A later call on that key, as in `key.sign()`, is found in Go, JavaScript, TypeScript, Python, Java, Kotlin, C#, Ruby and Swift, when the key stays in the same file and it is clear which key is meant. A key that a function of your own hands out is followed only in Ruby and Swift, in the same file.
- **It does not know every new library.** It knows the new methods in Go, Java and .NET, Bouncy Castle, Node.js, `@noble/post-quantum`, Python's `cryptography` and `oqs`, Ruby's `openssl`, Apple's CryptoKit, the Rust crates of RustCrypto, aws-lc-rs, pqcrypto and liboqs, and the main parts of CIRCL.
- **A suggested replacement is a starting point.** It follows the published standards, but it does not know your system, your partners or the rules you must follow.
- **It decides what is test code by names, and in Rust also by `#[cfg(test)]` and `#[test]`.** A folder named `test` or `examples` that holds real code is not counted. Below `src/main`, and in Java and Kotlin package folders such as `com/example/app`, folder names like these are part of your product, so findings there count. Use `--include-tests` for a project where they still hold real code.
- **An expired certificate is not `at_risk`.** The report gives the date and a next step. Many projects keep old certificates for tests, so you decide which ones matter.

## Measure it yourself

[The accuracy folder](../accuracy) has 125 small files with 833 places that have to do with cryptography, and the right answer for each one. One command measures Quantum Check, or another tool, and shows every miss:

```sh
go run ./accuracy -list
```

AI models that knew nothing about Quantum Check wrote the files and the answers. Before we corrected the tool with the help of these files, without those in Kotlin, which came later:

| Version | Calls of a library, right | All places, right | Wrong names | False alarms |
| --- | --- | --- | --- | --- |
| 0.10.0 | 80 of 276 (29%) | 170 of 653 (26%) | 1 | 0 |
| 0.11.0, before the corrections | 148 of 276 (54%) | 239 of 653 (37%) | 1 | 0 |

We changed some rules of the count after the first results. [The folder says which](../accuracy#what-these-numbers-can-tell-you).

What it still misses most in these files are later steps with an object, and settings of servers and clouds. The same command can also repeat the count with real projects below: `go run ./accuracy -projects ../accuracy-projects`.

### Settings for TLS in code

Up to version 0.13.0 it missed most settings for TLS in code: 66 of the 77 settings of all kinds in the program files of the accuracy folder. Version 0.14.0 reads them. With this part alone it showed 290 of the 653 places (44%). For version 0.13.0 this was 243 (37%). There is still no wrong name and no false alarm.

We looked at these files to see what was missing, so 44% is no fair measure for other code. We also compared the two versions on real source code: the Go and Python standard libraries, hundreds of Rust and Go packages, and our own projects.

- Every line that 0.13.0 reported is still reported, with the same method.
- We read each new finding that is at risk. Nearly all of them are in tests, which often set an old version on purpose. A separate review with about 80 small samples found more mistakes than these projects did, such as code that takes RC4 out and was read as allowing it. They are corrected, and each one is a test now.
- We had no larger projects in Java, C# and PHP for this. There we have only the made up samples.

### Constants and later steps

The same version also reads constants in the same file and later steps on an object. We counted before and after this change:

| Kind of place | Places | Before | After |
| --- | --- | --- | --- |
| Calls of a library | 276 | 149 (54%) | 153 (55%) |
| Later steps with an object | 137 | 16 (12%) | 51 (37%) |
| Settings | 152 | 75 (49%) | 75 (49%) |
| All places | 653 | 290 (44%) | 329 (50%) |

- For 120 of the 161 places with a size it now shows the right size. Before, this was 101 of 133.
- One name counts as wrong. That line sets a list of ciphers with two methods, and our answers have only one of them. We leave the answers as they are.
- There is still no false alarm.

Again we looked at these files first, so 50% is no fair measure for other code. We compared the two versions on seven folders of real source code, with the same libraries as above and the packages of a website:

- Every finding that is at risk is still reported, with the same method. Four entries of the full inventory are gone. They named AES in the SSH library of Go, where the cipher comes from the caller and can be another one.
- Four separate reviews found more than 40 mistakes that these folders did not show, such as a constant of one class that was used for another class. They are corrected, and the tests now have these cases.
- We also let a script write thousands of small programs with branches, handlers and fields, and compared each later call with the values that are possible there. In the last runs, with more than a million later calls, none had a size or a method that is not possible.
- The check needs between a tenth and a third more processor time. For the packages of a website that is 15 seconds instead of 12.

### Keys in a cloud and more libraries

The same version finds keys in AWS KMS, Google Cloud KMS and Azure Key Vault. It also knows many more calls of the libraries it reads, and some libraries that it did not know. We counted before and after this change:

| Kind of place | Places | Before | After |
| --- | --- | --- | --- |
| Calls of a library | 276 | 153 (55%) | 227 (82%) |
| Later steps with an object | 137 | 51 (37%) | 60 (44%) |
| Settings | 152 | 75 (49%) | 75 (49%) |
| All places | 653 | 329 (50%) | 413 (63%) |

- For 136 of the 178 places with a size it now shows the right size. Before, this was 120 of 161.
- The one name that counts as wrong is still the same one, and there is no false alarm.
- We looked at the missed places in these files to choose what to add, so 63% is no fair measure for other code.

For the keys in a cloud there is a fairer figure. An AI model that had not seen the new rules wrote 25 more files with 256 places. **The new rules showed 121 of them (47%) at the first try**, with no wrong name and no false alarm. Without these rules it was 31 (12%). After corrections it is 182 (71%), but by then we had seen these files. [The second set](../accuracy#keys-in-a-cloud)

We compared the two versions on seven folders of real source code again:

- Every finding is still reported, with the same method. Eleven of them now also name their curve, P-224.
- Nearly all new lines are only in the list for a full inventory, such as AES and SHA-256 in C. 65 new lines count: 37 are keys that golang-jwt reads, 27 are old methods such as Blowfish, RC2 and MD4 in aws-lc, and one is an RSA key made in a test. We read them all, and they are right.
- In the four folders that we timed, the check needed up to 5% more processor time.

### Kotlin and Android

The same version reads Kotlin. A model that knew nothing about Quantum Check wrote nine files with 80 places, together with the answers. Several of them are from apps for Android.

| | Right | Wrong names | False alarms |
| --- | --- | --- | --- |
| First run, before we had read the files | 39 of 80 (49%) | 0 | 0 |
| With the Android Keystore, Tink and build scripts added | 47 of 80 (59%) | 0 | 0 |
| With the calls of more libraries from the section above | 51 of 80 (64%) | 0 | 0 |

- We looked at these files before the second line, so 49% says more about other code than 64%.
- Most of the 29 other places are hashes of passwords, tokens for a login, and later calls on a key of Tink.
- These files are made up. We also ran it on more than 11,000 real files in Kotlin: two large apps for Android, two libraries, and parts of React Native, Expo and other open code. We compared each of the 361 findings in the apps and the two libraries with its line, and none was wrong. Then we searched the same code for direct calls of Java's cryptography without a finding. Two were left, both in tests, in a folder named `credentials`. Such folders were left out then, and now the source code in them is read. This test was before the calls of more libraries were added.
- The apps also showed mistakes, which are corrected: files with a name such as `SecretKeys.kt` were left out, and later steps were lost when a `try` gives a name its value.
- Kotlin is read as Java, so the same program has to give the same result in both. The tests compare such pairs of programs.
- Two separate reviews found many mistakes that these files did not show, such as a size that counted although another one was possible. They are corrected, and the tests now have these cases.
- More than a million broken files, made by a script from these samples, did not stop it, and every finding stayed on its line.

### Source code in folders such as `credentials`

Up to version 0.13.0 a folder with a name that suggests a secret was left out as a whole. Version 0.14.0 reads the source code in it and leaves all other files closed.

- gRPC for Go has its code for TLS in a folder `credentials`. The check of gRPC now shows 156 findings instead of 53. We compared each of the 103 new ones with its line, and they are right.
- We also compared about 14,800 other files from real projects. 166 of them were read for the first time and gave 11 more findings. No finding was lost.
- A test keeps a list of all files that are opened. In such folders these are only files with source code.

### Functions of your own

The same version follows calls of a project's own functions in Go, JavaScript, TypeScript, Python and C#, also in other files. An AI model that had not seen this part wrote 12 small projects with 297 places. In most of them the call of the library is in one file and the size or the method in another.

| Version | All places, right | Sizes, right | Wrong names | False alarms |
| --- | --- | --- | --- | --- |
| Before this part | 128 of 297 (43%) | 17 of 56 | 0 | 0 |
| With it, at the first try | 157 of 297 (53%) | 44 of 73 | 0 | 0 |
| With the corrections | 198 of 297 (67%) | 81 of 108 | 0 | 0 |

- **53% is the figure to trust for other code of this kind.** For the last line we had seen what was missed.
- The right callers and no others are listed for 139 of the 174 places that have callers in the answers. [The third set](../accuracy#functions-of-your-own)
- The first set has nearly no such calls, so its result stays the same: 464 of 733 places. It now shows the right size for 159 of 203 and not 153, because the size in a name such as `aes-256-gcm` is read too.

We compared the two versions on five folders of real source code with about 32,000 files: the libraries of Go and Python themselves, modules of Go, packages of npm and a program of our own. We read everything that was different:

- No finding was lost. The report now lists 4,675 calls for 1,529 of the 6,157 findings.
- 33 findings without a size, a method or a line became 66 findings that have one. We compared each of them with its line, and they are right. 44 more findings count now, and 41 more are at risk.
- **The check takes longer**, because it opens some files again. On a laptop that was busy with other work the library of Go took 9 seconds and not 6, the modules of Go 15 and not 8, the library of Python 13 and not 2, and 12,295 files from npm 52 and not 25. Python takes the most, because nearly every file of its library brings in many others.
- When the time for the check runs out, it stops following calls and says so in the report. The findings themselves are complete by then.
- Separate reviews wrote more than 7,000 small projects to find calls that go missing without a word. They found many, and nearly all are corrected. Some rare ways to load a file are left, such as `require(name)` with a variable or `importlib` in Python. There the size of such a call is missing from the report.

## Sixth check, version 0.19.0

We checked again with 20 programs that the tool had never seen. The tool, the rules and our goals were fixed before the programs were downloaded. Two AI readers read 395 source files without seeing a result, and a third one decided where they differed. That gave 724 places that have to do with cryptography.

### What it shows and what it misses

| Question | Our goal | 0.19.0 | 0.18.0 | 0.15.0 |
| --- | --- | --- | --- | --- |
| Calls of a library that are shown with the right method | 60% | 177 of 251 (**71%**) | 152 (61%) | 105 (42%) |
| Findings that are wrong | at most 2 in 100 | 7 of 178 (3.9 in 100) | not judged | not judged |

- **We met the goal for the calls and missed the one for wrong findings.**
- **Do not compare 71% with the 59% or 52% of the checks before.** Those were other programs, and these are easier. Version 0.18.0 shows 61% here and showed 52% in the fifth check. The fair comparison is 0.18.0 on the same files: 10 points more.
- **One program weighs much.** neon has 37 of the 251 calls and 10 of the 25 that are new. Without it the result is 67%, and 60% for version 0.18.0.
- No call that version 0.18.0 had right is lost.
- By chance alone, the 71% could be anything from 65% to 76%.
- Version 0.19.0 took 74 seconds for all 20 programs, and version 0.18.0 took 41. It follows values through more files. After the corrections it takes 51 seconds, and version 0.18.0 took 28 when both were measured in turn on a less busy computer.

| Kind of place | Places | Right in 0.19.0 | Right in 0.18.0 |
| --- | --- | --- | --- |
| Calls of a library | 251 | 177 (71%) | 152 (61%) |
| Later steps with an object | 103 | 31 (30%) | 25 (24%) |
| Settings | 57 | 12 (21%) | 11 (19%) |
| Methods that are only named | 307 | 5 (2%) | 5 (2%) |
| Certificates and public keys inside code | 6 | 0 | 0 |
| All | 724 | 225 (31%) | 193 (27%) |

### By kind of method

| Method | Calls | Right in 0.19.0 | Right in 0.18.0 |
| --- | --- | --- | --- |
| RSA, elliptic curves, DSA and Diffie-Hellman | 41 | 21 (51%) | 17 (41%) |
| Weak hashes and ciphers, such as MD5, SHA-1 and DES | 37 | 29 (78%) | 29 (78%) |
| TLS and SSH | 30 | 25 (83%) | 14 (47%) |
| Others, such as AES, SHA-256 and password hashes | 119 | 87 (73%) | 84 (71%) |
| The code does not say which | 24 | 15 (62%) | 8 (33%) |

### By language

There are few calls for each language, so this is only a rough hint. The files of the Kotlin program had no call of a library.

| Language | Calls | Right in 0.19.0 | Right in 0.18.0 |
| --- | --- | --- | --- |
| C and C++ | 14 | 6 (43%) | 1 (7%) |
| C# | 42 | 21 (50%) | 16 (38%) |
| Go | 8 | 6 (75%) | 6 (75%) |
| Java | 16 | 9 (56%) | 9 (56%) |
| JavaScript and TypeScript | 29 | 19 (66%) | 18 (62%) |
| PHP | 26 | 23 (88%) | 22 (85%) |
| Python | 21 | 19 (90%) | 18 (86%) |
| Ruby | 30 | 27 (90%) | 27 (90%) |
| Rust | 37 | 33 (89%) | 23 (62%) |
| Swift | 28 | 14 (50%) | 12 (43%) |

### The wrong findings

We took 178 findings by chance, at most 10 from each program. 160 were right. 11 were true but said less than the code shows. 7 had a wrong detail: six of them the purpose, such as "key exchange" where the code loads a key for TLS, and one said that TLS 1.3 is not allowed where only a setting can turn it off. Six of the 7 are the same in version 0.18.0. A second judge looked at 50 of the findings without seeing the first answers, and all 50 answers were the same. None of the 7 was among them.

The files that the readers read have 2 false alarms as well, which were not among the 178. One key was listed twice. And SHA-256 was shown where a program gives its name to a function of its own, which [the tool does on purpose](using.md#functions-of-your-own).

**We corrected the 7 details and the key that was listed twice after the check, and a library behind the project's own files is found more often now.** The check used a build from before these corrections, so all figures above are the ones of that build.

### The sixth check after the corrections

We corrected the tool with what we learned. We also wrote the part anew that follows [the methods that the code chooses](using.md#when-the-code-chooses-the-method). Then we ran it again on the same programs. The version that you get shows 186 of the 251 calls with the right method (74%). No call that was right before is lost. We did not judge its findings again.

**74% is no test result.** We had seen these programs when we corrected the tool. All nine calls that are new are in two of the 20 programs: 7 in nginx, where the library stands behind the project's own headers, and 2 in yt-dlp, where it stands behind a module of the project. On other programs the gain can be smaller. The result of the test stays 71%.

[sixth-check.csv](../accuracy/sixth-check.csv) has each of the 251 calls with its file, its line, a link to the code, and the result of version 0.18.0, of the check and after the corrections.

### What these numbers do not say

- **AI models of one maker wrote the answers and judged the findings.** No cryptographer has checked them.
- 20 well known programs do not stand for all code.
- A place that all readers missed is not counted. So the true share is probably a little lower.
- 95 of the files were picked with a list of known libraries. That can make the result look a little better than it is.

## Fourth and fifth check, version 0.18.0

For version 0.18.0 we checked twice, each time with 20 programs that the tool had never seen. The first time was before the last corrections, the second time after them. We publish both, also because the second result is lower.

The programs have the same shares of languages both times, with three in Ruby and three in Swift. Two AI readers read 411 and 408 source files without seeing a result, and a third one decided where they differed. That gave 1,193 and 1,252 places that have to do with cryptography. No rule was changed between the first run and the count.

### What it shows and what it misses

| Question | Our goal | Fourth check | Fifth check |
| --- | --- | --- | --- |
| Calls of a library that are shown with the right method | 60% | 216 of 367 (**59%**) | 226 of 432 (**52%**) |
| Version 0.15.0 on the same files | | 135 (37%) | 162 (38%) |
| Findings that are wrong | at most 2 in 100 | 7 of 196 (3.6 in 100) | 1 of 195 (0.5 in 100) |

- **We missed the goal of 60% in both checks.** The goal for wrong findings was missed in the fourth check and met in the fifth.
- **Do not compare 59% or 52% with the 46% of the third check.** Those were other programs, and none of them was in Ruby or Swift. The fair comparison is version 0.15.0 on the same files.
- **Most of the gain is in Ruby and Swift,** which version 0.15.0 cannot read. In all other languages together it is 54% in both checks, and version 0.15.0 had 49% and 51%.
- **The fifth check was harder.** The version of the fourth check would show 48% there. One program, openvpn, has 63 of the 432 calls and 50 of the missed ones. Without it the result is 58%.
- By chance alone, the 59% could be anything from 54% to 64%, and the 52% from 48% to 57%.

Other kinds of places are found much less often:

| Kind of place | Fourth check | Fifth check |
| --- | --- | --- |
| Later steps with an object | 84 of 287 (29%) | 67 of 236 (28%) |
| Settings | 7 of 68 (10%) | 12 of 99 (12%) |
| Methods that are only named | 2 of 471 | 3 of 477 (1%) |
| Certificates and public keys inside code | none there | 0 of 8 |
| All kinds with the calls of a library | 309 of 1,193 (26%) | 308 of 1,252 (25%) |

Of the calls that it found and that have a size, a curve or a version, it had the right one for 97 of 101 and for 91 of 110.

### By kind of method

This is for the fifth check. What a quantum computer breaks stands in the first line, and there the tool misses the most after TLS and SSH.

| Method | Calls | Right in 0.18.0 | Right in 0.15.0 |
| --- | --- | --- | --- |
| RSA, elliptic curves, DSA and Diffie-Hellman | 91 | 30 (33%) | 6 (7%) |
| Weak hashes and ciphers, such as MD5, SHA-1 and DES | 58 | 45 (78%) | 34 (59%) |
| TLS and SSH | 37 | 7 (19%) | 5 (14%) |
| Others, such as AES, SHA-256 and password hashes | 206 | 120 (58%) | 96 (47%) |
| The code does not say which | 40 | 24 (60%) | 21 (53%) |

### By language

There are few calls for each language, so this is only a rough hint.

| Language | Fourth check | Fifth check |
| --- | --- | --- |
| C and C++ | 31 of 83 (37%) | 17 of 77 (22%) |
| C# | 10 of 17 (59%) | 15 of 26 (58%) |
| Go | 4 of 14 (29%) | 16 of 17 (94%) |
| Java | 22 of 34 (65%) | 19 of 46 (41%) |
| JavaScript and TypeScript | 23 of 29 (79%) | 19 of 30 (63%) |
| Kotlin | 4 of 4 | 11 of 12 (92%) |
| PHP | 5 of 13 (38%) | 10 of 10 |
| Python | 29 of 50 (58%) | 58 of 91 (64%) |
| Ruby (new) | 47 of 59 (80%) | 27 of 47 (57%) |
| Rust | 21 of 33 (64%) | 9 of 11 (82%) |
| Swift (new) | 20 of 31 (65%) | 25 of 65 (38%) |

### Why calls were missed

| Reason | Fourth check | Fifth check |
| --- | --- | --- |
| It does not know the library or the function, such as Botan in C++ or Go's `go-digest` | 58 | 63 |
| The method comes from a table, a variable or a parameter | 32 | 59 |
| It loads a key or a certificate, and the code does not say which method that is | 31 | 39 |
| It opens a TLS connection without choosing anything | 7 | 21 |
| Another line of the same step is shown, or only one of the methods in a call | 8 | 9 |
| The name or the object comes from another file | 3 | 7 |
| The file was left out because of its name | 6 | 0 |
| The program has its own implementation, or starts another program for it | 6 | 5 |
| The call stands inside a text | 0 | 3 |

### The wrong findings

We took about 200 findings by chance, at most 10 from each program.

| Answer | Fourth check | Fifth check |
| --- | --- | --- |
| Right | 176 | 178 |
| True, but it says less than the code shows | 13 | 16 |
| The method is right, but a detail is wrong | 3 | 0 |
| False alarm | 4 | 1 |
| Wrong method | 0 | 0 |

A second judge looked at 50 of them in each check without seeing the first answers. 47 and 48 answers were the same.

After the fourth check we corrected what it had shown: tests inside Rust files counted as part of the product, `go.sum` was read with versions that the program does not use, files with `secret` in their name were left out in Ruby and Swift, and names with a plus sign were not shown. The false alarm of the fifth check is still there: `attr_encrypted` in Ruby with `if: false` is shown as encryption.

### What these numbers do not say

- **AI models of one maker wrote the answers and judged the findings.** No cryptographer has checked them.
- 40 well known programs do not stand for all code.
- A place that all readers missed is not counted. So the true share is probably a little lower.
- Part of the files, 111 and 108 of them, were picked with a list of known libraries. That can make the result look a little better than it is.
- The fourth check used a build from before the last corrections. The fifth used the code that finds things in version 0.18.0.

## Third check, version 0.14.0

The first two checks used SSH, login token and certificate software. This time we took 20 programs that companies and people run, such as a password manager, a database, a messenger and an online file storage. They hold logins, files, messages or payments. The tool had never seen them, and no rule was changed before the count.

### What it shows and what it misses

Two AI readers read 420 source files without seeing a result, and a third one decided where they differed. That gave 987 places that have to do with cryptography.

| Kind of place | Places | Right in 0.14.0 | Right in 0.13.0 |
| --- | --- | --- | --- |
| Calls of a library | 336 | 156 (46%) | 103 (31%) |
| Later steps with an object | 167 | 31 (19%) | 11 (7%) |
| Settings | 57 | 12 (21%) | 5 (9%) |
| Methods that are only named | 421 | 14 (3%) | 12 (3%) |
| Certificates and public keys inside code | 6 | 0 | 0 |
| All | 987 | 213 (22%) | 131 (13%) |

- For 20 more calls it shows the place, but not the method.
- Of the 52 calls that it found and that have a size, a curve or a version, 40 have the right one.
- 151 of the 421 names are in two files with lists of ciphers. Many others are texts, such as a message about a failed TLS handshake.
- By chance alone, the 46% could be anything from 41% to 52%.

The files come in two groups. We read 300 ordinary files with a word about cryptography first. They had only 89 calls of a library, so we added 120 files that really use one. The tool showed 42% of the calls in the first group and 48% in the second.

The 11% of the second check counted all kinds of places. The number to put beside it is 22%, and only roughly, because the projects are different.

### By language

There are few calls for each language, so this is only a rough hint.

| Language | Calls of a library | Right in 0.14.0 | Right in 0.13.0 |
| --- | --- | --- | --- |
| Rust | 51 | 39 (76%) | 21 (41%) |
| PHP | 36 | 26 (72%) | 20 (56%) |
| Go | 26 | 14 (54%) | 14 (54%) |
| Java | 19 | 9 (47%) | 7 (37%) |
| C and C++ | 60 | 26 (43%) | 8 (13%) |
| JavaScript and TypeScript | 33 | 13 (39%) | 11 (33%) |
| Python | 26 | 9 (35%) | 8 (31%) |
| C# | 62 | 16 (26%) | 14 (23%) |
| Kotlin | 23 | 4 (17%) | 0 |

### Why it missed 160 calls

| Reason | Calls |
| --- | --- |
| It does not know the library, such as jose-jwt in C#, libsignal in Kotlin and Java, or sodiumoxide in Rust | 96 |
| The method comes from a table, a variable or a header of the project | 32 |
| It knows the library, but not this way of calling it | 17 |
| The code is inside a text or a template | 8 |
| The program has its own implementation | 7 |

### How often a finding is wrong

We took 200 findings by chance, 10 from each project.

| Answer | Findings |
| --- | --- |
| Right | 183 |
| True, but it says less than the code shows | 14 |
| The method is right, but the purpose is wrong | 2 |
| False alarm | 1 |
| Wrong method | 0 |

A second judge looked at 50 of them without seeing the first answers. 46 answers were the same, and the other 4 were close calls. The false alarm is one of these.

### What these numbers do not say

- **AI models of one maker wrote the answers and judged the findings.** No cryptographer has checked them.
- 20 well known programs do not stand for all code.
- A place that all readers missed is not counted. So the true share is probably a little lower.
- The 120 added files were picked with a list of known libraries. That can make the result look a little better than it is.
- These numbers are for version 0.14.0. The two checks above are for version 0.18.0.

## Direct calls of libraries, version 0.11.0

Version 0.11.0 lists many more calls of cryptographic libraries in Python, Go, Java, JavaScript and TypeScript. We took 12 projects that the tool had not seen: PyJWT, pyHanko, community.crypto, golang-jwt, cert-manager, age, java-jwt, PDFBox, webauthn4j, ssh2, node-oidc-provider and SimpleWebAuthn. An AI reader that had not seen the results of the tool read 56 files picked at random, and wrote down 51 calls that are made on the name of a library, such as `hashlib.new(name)`.

| Version | Calls shown | Of these, with the name of the method |
| --- | --- | --- |
| 0.10.0 | 12 of 51 | 9 |
| 0.11.0, before any correction | 34 of 51 | 20 |

For the other 14 calls the report says that a person has to look there, because the method is not clear from the code.

- The reader left 34 more places open, such as `padding.PSS()`, because our question did not settle if they count. They are not in these numbers.
- This is a small sample. The Java files in it had no such call, so it says nothing about Java.
- The 51 calls do not include later steps on an object, as in `key.sign(data)`. The new version showed 14 of the 37 that the reader wrote down.
- We added some libraries after this count. The new version now shows 40 of the 51, but it has seen these files, so 34 is the figure to trust.
- The program in [the accuracy folder](../accuracy) is stricter, because one report counts there only once. With it the new version shows 39 of the 51 calls and 9 of the 37 later steps.
- On the 12 projects and 16 others, every line that 0.10.0 reported is still reported with the same method.

## Compiled programs, version 0.11.0

We compiled those files of [the accuracy folder](../accuracy) that need no other library: 28 findings in Go, 8 in Java and 14 in C#. Then we checked the finished programs and compared the result with a check of the source code.

- The check of the programs showed 49 of the 50 findings. The missing one is a setting for TLS in Go, which is only a number in the finished program.
- In C# a program holds no lines, so there we compared the class and the method only.
- This says how much is lost by looking at the program and not at its source code. It does not say how much both of them miss, and the numbers above do.
- It is a small sample of small programs.

## Second check, version 0.9.0

A version just before the release reported 1,346 findings, 662 of them in tests and examples.

| Answer | Findings |
| --- | --- |
| Correct | 1,029 |
| The method is right, but "used" and "only named" are mixed up | 273 |
| The method is right, but the purpose is wrong | 5 |
| The tool cannot name the method, or the code does not settle the answer | 39 |

- 209 of the 273 were only a name, and the tool called them a use. 172 of these are in one project that compares method names in many places. The other 64 were a use that the tool called a name.
- A second reader judged a random sample of 150 findings without seeing the first answers. 149 answers were the same.

### What it missed

Up to 20 source files of each project were read, 216 in all, chosen before the first run. That gave 1,457 places. 838 of them are in one SSH library.

| Kind of place | Places | Shown |
| --- | --- | --- |
| A direct call of a cryptographic library | 325 | 22 |
| A method chosen or named in a list or constant | 689 | 133 |
| A call of the project's own function that uses cryptography elsewhere | 443 | 4 |

Many of the direct calls are further steps with an object that is already reported, or calls of system libraries the tool does not know.

### After the corrections

We corrected the tool with what we learned and ran it again on the same projects. 240 of the 278 mistakes are gone and no correct finding was lost. Of 433 new findings, 4 have a wrong purpose and 1 is unclear. It now shows 192 of the 1,457 places, and 54 of the 325 direct calls.

This is no fair measure, because the tool has now seen these projects. The first figures are the ones to trust.

## First check, version 0.8.0

A version just before 0.8.0 reported 881 findings, 606 of them in tests and examples. This is our own reading of all of them.

| Answer | Findings |
| --- | --- |
| Correct | 855 |
| The tool says it cannot name the method. In 6 of these a reader can | 19 |
| Wrong | 7 |

The 7 wrong ones were two kinds of mistake: Go functions that only give names of TLS versions and ciphers, and RSA keys in C# that were loaded, not made. Both are corrected in 0.8.0.

Then two more reviewers judged the 150 findings of the random sample, without being given our answers:

| Reviewer | Correct | Wrong | Cannot tell |
| --- | --- | --- | --- |
| Second | 135 | 2 | 13 |
| Third, the strictest | 142 | 8 | 0 |

- The 13 are packages. Their names were missing from the list this reviewer got. We then found each one in its file.
- All three call the same 2 findings wrong.
- The third calls 6 more wrong because of the purpose. The method is right, but the line makes or loads a key, or chooses its size, and the tool says "signature" or "key exchange". This is still so in 0.8.0.

### What it missed

In the same projects up to 20 source files each were read, chosen before the first run. That gave a list of 395 places that have to do with cryptography. The tool reported 25 of them, and 0.8.0 reports 31.

- Most of the others are names of methods in lists and constants, or calls of a project's own functions that use cryptography somewhere else. The tool mainly reports direct calls of libraries it knows.
- Of the calls that use a library directly and show the method, it found about half (21 of 41). With a wider meaning of "directly" it is nearer to 1 in 5.
- Many of these projects are SSH, JWT and certificate software. They hold many such lists, so other code may give a different picture.

## How we checked

- The projects, their versions and the files to read were fixed before the first run.
- In the first two checks keys and certificates were compared with OpenSSL and `ssh-keygen`, and packages with their files. Code was always compared by reading it.
- **AI models did the reading, not people.** Since the second check all readers were models of one maker. In the first check the third reader was a model of another maker.
- **No independent cryptographer has checked the answers yet.** If you are one and would like to, please open an issue.
- Many projects of the first two checks are SSH, login token and certificate software, so other code may give a different picture.
- The next check needs other projects again.

Using RSA or an elliptic curve is normal today. Nothing here says that one of these projects is unsafe.

## The projects of the sixth check

| Language | Project | Version | Commit |
| --- | --- | --- | --- |
| Ruby | [Freika/dawarich](https://github.com/Freika/dawarich) | 1.26.6 | `9865dc2c1585` |
| Ruby | [huginn/huginn](https://github.com/huginn/huginn) | v2026.12.26 | `9c25ef50073f` |
| Ruby | [basecamp/kamal](https://github.com/basecamp/kamal) | v2.13.0 | `a0a494d69aa2` |
| Swift | [altstoreio/AltStore](https://github.com/altstoreio/AltStore) | v2.3 | `04311c072d3f` |
| Swift | [Ranchero-Software/NetNewsWire](https://github.com/Ranchero-Software/NetNewsWire) | iOS-7.4.1-7256 | `3b700843c4ff` |
| Swift | [XcodesOrg/XcodesApp](https://github.com/XcodesOrg/XcodesApp) | v4.2.1b43 | `3231e33afdd3` |
| JavaScript and TypeScript | [NginxProxyManager/nginx-proxy-manager](https://github.com/NginxProxyManager/nginx-proxy-manager) | v2.17.1 | `89c43f564422` |
| JavaScript and TypeScript | [Eugeny/tabby](https://github.com/Eugeny/tabby) | v1.0.238 | `54869e108aaa` |
| Python | [yt-dlp/yt-dlp](https://github.com/yt-dlp/yt-dlp) | 2026.12.12 | `86991dfea6bc` |
| Python | [jumpserver/jumpserver](https://github.com/jumpserver/jumpserver) | v5.3.0 | `c49038c07828` |
| C# | [btcpayserver/btcpayserver](https://github.com/btcpayserver/btcpayserver) | v2.5.1 | `d77917cc4dc7` |
| C# | [TechnitiumSoftware/DnsServer](https://github.com/TechnitiumSoftware/DnsServer) | v15.6.2 | `0dd592aad21e` |
| C and C++ | [nginx/nginx](https://github.com/nginx/nginx) | release-1.31.11 | `e9b917e3736f` |
| C and C++ | [redis/redis](https://github.com/redis/redis) | 8.12.2 | `048c952b2e26` |
| Java | [alibaba/nacos](https://github.com/alibaba/nacos) | 3.3.1 | `a82b95acd29f` |
| Java | [jenkinsci/jenkins](https://github.com/jenkinsci/jenkins) | jenkins-2.596 | `d45767a96c55` |
| Go | [traefik/traefik](https://github.com/traefik/traefik) | v3.8.3 | `c2f95b0c0100` |
| Kotlin | [2dust/v2rayNG](https://github.com/2dust/v2rayNG) | 2.3.15 | `57907cf354d9` |
| Rust | [neondatabase/neon](https://github.com/neondatabase/neon) | release-proxy-8853 | `58abce020794` |
| PHP | [FreshRSS/FreshRSS](https://github.com/FreshRSS/FreshRSS) | 1.31.1 | `598b6b66ce5a` |

## The projects of the fifth check

| Language | Project | Version | Commit |
| --- | --- | --- | --- |
| Ruby | [postalserver/postal](https://github.com/postalserver/postal) | 3.5.0 | `7cd8bf8f2def` |
| Ruby | [ubicloud/ubicloud](https://github.com/ubicloud/ubicloud) | state of 2026-12-25 | `8de2139361a2` |
| Ruby | [diaspora/diaspora](https://github.com/diaspora/diaspora) | v0.10.1 | `1378302507f2` |
| Swift | [maxgoedjen/secretive](https://github.com/maxgoedjen/secretive) | v4.1.0 | `9a1ce85edb0e` |
| Swift | [glushchenko/fsnotes](https://github.com/glushchenko/fsnotes) | v7.6.5 | `9ac1c03266d1` |
| Swift | [blinksh/blink](https://github.com/blinksh/blink) | state of 2026-11-05 | `66691814d05f` |
| JavaScript and TypeScript | [Kong/insomnia](https://github.com/Kong/insomnia) | core@13.5.0 | `69daa66f21d7` |
| JavaScript and TypeScript | [louislam/uptime-kuma](https://github.com/louislam/uptime-kuma) | 2.5.13 | `949f45d0deb5` |
| Python | [9001/copyparty](https://github.com/9001/copyparty) | v1.20.29 | `eac435cbaebd` |
| Python | [mitmproxy/mitmproxy](https://github.com/mitmproxy/mitmproxy) | v12.3.2 | `55693767ddd0` |
| C# | [JustArchiNET/ArchiSteamFarm](https://github.com/JustArchiNET/ArchiSteamFarm) | 7.0.0.12 | `8591054ad16c` |
| C# | [2dust/v2rayN](https://github.com/2dust/v2rayN) | 7.25.6 | `1883178b5f1e` |
| C and C++ | [OpenVPN/openvpn](https://github.com/OpenVPN/openvpn) | v2.7.10 | `fa51f369c518` |
| C and C++ | [keepassxreboot/keepassxc](https://github.com/keepassxreboot/keepassxc) | 2.8.0 | `1c2f23ef5914` |
| Java | [apache/rocketmq](https://github.com/apache/rocketmq) | rocketmq-all-5.5.1 | `efa1be59d6fc` |
| Java | [halo-dev/halo](https://github.com/halo-dev/halo) | v2.28.1 | `800cb339e1eb` |
| Go | [rclone/rclone](https://github.com/rclone/rclone) | v1.76.1 | `90b51bb9bccc` |
| Kotlin | [permissionlesstech/bitchat-android](https://github.com/permissionlesstech/bitchat-android) | v2.2.0 | `20501fdfe0d5` |
| Rust | [atuinsh/atuin](https://github.com/atuinsh/atuin) | v18.29.0 | `d57805f70157` |
| PHP | [BookStackApp/BookStack](https://github.com/BookStackApp/BookStack) | v26.12.1 | `e3198608d9f6` |

## The projects of the fourth check

| Language | Project | Version | Commit |
| --- | --- | --- | --- |
| Ruby | [hashicorp/vagrant](https://github.com/hashicorp/vagrant) | v2.4.9 | `97d5ea2501e8` |
| Ruby | [we-promise/sure](https://github.com/we-promise/sure) | v2026.12.9 | `11516da1e529` |
| Ruby | [docusealco/docuseal](https://github.com/docusealco/docuseal) | 3.4.4 | `9147d81883d6` |
| Swift | [apple/container](https://github.com/apple/container) | 1.8.0 | `762220b3d135` |
| Swift | [permissionlesstech/bitchat](https://github.com/permissionlesstech/bitchat) | v2.2.3 | `465d963812bf` |
| Swift | [shadowsocks/ShadowsocksX-NG](https://github.com/shadowsocks/ShadowsocksX-NG) | v2.0.0-rc.1 | `e49963876af6` |
| JavaScript and TypeScript | [usebruno/bruno](https://github.com/usebruno/bruno) | v4.4.0 | `8a7a9148167d` |
| JavaScript and TypeScript | [HeyPuter/puter](https://github.com/HeyPuter/puter) | 26.11 | `efc0ab71267a` |
| Python | [ansible/ansible](https://github.com/ansible/ansible) | v2.22.1 | `80598205eb5e` |
| Python | [paperless-ngx/paperless-ngx](https://github.com/paperless-ngx/paperless-ngx) | v3.6.3 | `53e5bf00b0c1` |
| C# | [shadowsocks/shadowsocks-windows](https://github.com/shadowsocks/shadowsocks-windows) | 4.4.1.0 | `99871884bcb3` |
| C# | [BeyondDimension/SteamTools](https://github.com/BeyondDimension/SteamTools) | 3.4.0 | `8a4a2b32831b` |
| C and C++ | [curl/curl](https://github.com/curl/curl) | curl-8_24_0 | `e84766b62130` |
| C and C++ | [aria2/aria2](https://github.com/aria2/aria2) | release-1.37.0 | `02f2d0d8472b` |
| Java | [conductor-oss/conductor](https://github.com/conductor-oss/conductor) | v3.34.12 | `334a3e572848` |
| Java | [kestra-io/kestra](https://github.com/kestra-io/kestra) | v2.1.2 | `1746798d2ad4` |
| Go | [moby/moby](https://github.com/moby/moby) | docker-v29.10.2 | `d47b47223495` |
| Kotlin | [Kunzisoft/KeePassDX](https://github.com/Kunzisoft/KeePassDX) | 4.6.3 | `e0500775e1d3` |
| Rust | [rustfs/rustfs](https://github.com/rustfs/rustfs) | 1.1.0 | `6fcef9a75995` |
| PHP | [krayin/laravel-crm](https://github.com/krayin/laravel-crm) | v2.2.9 | `3d6dfd5d470b` |

## The projects of the third check

| Language | Project | Version | Commit |
| --- | --- | --- | --- |
| Go | [fatedier/frp](https://github.com/fatedier/frp) | v0.72.1 | `e5b06c767f62` |
| Go | [syncthing/syncthing](https://github.com/syncthing/syncthing) | v2.2.0 | `4c7658921531` |
| JavaScript and TypeScript | [immich-app/immich](https://github.com/immich-app/immich) | v4.0.1 | `276e3c4d6ad2` |
| JavaScript and TypeScript | [hoppscotch/hoppscotch](https://github.com/hoppscotch/hoppscotch) | 2026.11.1 | `f690151d3f26` |
| Python | [home-assistant/core](https://github.com/home-assistant/core) | 2026.12.3 | `88cf139e2cae` |
| Python | [apache/superset](https://github.com/apache/superset) | 6.1.0 | `c83fb2bb1dcf` |
| Java | [dbeaver/dbeaver](https://github.com/dbeaver/dbeaver) | 26.3.1 | `52a24547d728` |
| Java | [keycloak/keycloak](https://github.com/keycloak/keycloak) | 26.8.4 | `25276dfef2cd` |
| Java | [apache/kafka](https://github.com/apache/kafka) | 4.4.0 | `1156b2752aaa` |
| Kotlin | [signalapp/Signal-Android](https://github.com/signalapp/Signal-Android) | v8.39.5 | `6e825c64f557` |
| Kotlin | [thunderbird/thunderbird-android](https://github.com/thunderbird/thunderbird-android) | K9MAIL_26_1 | `070afee2da2e` |
| C# | [PowerShell/PowerShell](https://github.com/PowerShell/PowerShell) | v7.7.1 | `abbce1456961` |
| C# | [bitwarden/server](https://github.com/bitwarden/server) | v2026.11.4 | `36b47626c1d3` |
| C# | [duplicati/duplicati](https://github.com/duplicati/duplicati) | v2.4.1.2_stable_2026-11-30 | `cf0f150878e3` |
| Rust | [rustdesk/rustdesk](https://github.com/rustdesk/rustdesk) | 1.5.5 | `c8fcee54fa30` |
| Rust | [juspay/hyperswitch](https://github.com/juspay/hyperswitch) | v1.132.1 | `b0513870975d` |
| C and C++ | [postgres/postgres](https://github.com/postgres/postgres) | REL_19_0 | `5c839a2a08b9` |
| C and C++ | [telegramdesktop/tdesktop](https://github.com/telegramdesktop/tdesktop) | v7.5.4 | `be80088b699f` |
| PHP | [coollabsio/coolify](https://github.com/coollabsio/coolify) | v4.7.13 | `cd400c4d1364` |
| PHP | [nextcloud/server](https://github.com/nextcloud/server) | v35.0.4 | `35fbfa08a0a6` |

## The projects of the second check

| Language | Project | Version | Commit |
| --- | --- | --- | --- |
| TypeScript | [nextauthjs/next-auth](https://github.com/nextauthjs/next-auth) | next-auth@4.24.15 | `d857eec560fb` |
| Python | [authlib/authlib](https://github.com/authlib/authlib) | v1.9.12 | `6251be8d86fa` |
| Java | [apache/santuario-xml-security-java](https://github.com/apache/santuario-xml-security-java) | xmlsec-4.0.4 | `bec6484bbb17` |
| C# | [openiddict/openiddict-core](https://github.com/openiddict/openiddict-core) | 7.10.1 | `101aeb482264` |
| Go | [go-acme/lego](https://github.com/go-acme/lego) | v5.10.3 | `5a36ab2498a8` |
| Rust | [Eugeny/russh](https://github.com/Eugeny/russh) | v0.66.2 | `783e717f416b` |
| C | [libssh2/libssh2](https://github.com/libssh2/libssh2) | libssh2-1.11.1 | `a312b43325e3` |
| C | [eclipse-mosquitto/mosquitto](https://github.com/eclipse-mosquitto/mosquitto) | v2.1.4 | `d69b6b757d05` |
| PHP | [lcobucci/jwt](https://github.com/lcobucci/jwt) | 5.7.0 | `d7e47accd18c` |
| PHP | [simplesamlphp/saml2](https://github.com/simplesamlphp/saml2) | v6.0.0 | `11a1c44f248a` |
| Terraform | [terraform-aws-modules/terraform-aws-alb](https://github.com/terraform-aws-modules/terraform-aws-alb) | v10.5.1 | `6c6e48c10d45` |
| Helm | [hashicorp/vault-helm](https://github.com/hashicorp/vault-helm) | v0.35.0 | `8b0e2d168de4` |

## The projects of the first check

| Language | Project | Version | Commit |
| --- | --- | --- | --- |
| JavaScript and TypeScript | [auth0/node-jsonwebtoken](https://github.com/auth0/node-jsonwebtoken) | v9.0.3 | `ed59e76ea37a` |
| JavaScript and TypeScript | [nodemailer/nodemailer](https://github.com/nodemailer/nodemailer) | v10.6.8 | `2cef45caddf6` |
| Python | [paramiko/paramiko](https://github.com/paramiko/paramiko) | 5.1.0 | `0e9ccb91e0f9` |
| Python | [certbot/certbot](https://github.com/certbot/certbot) | v5.12.1 | `0e514e5a839a` |
| Java | [jwtk/jjwt](https://github.com/jwtk/jjwt) | 0.13.0 | `a757addce04f` |
| Java | [apache/mina-sshd](https://github.com/apache/mina-sshd) | sshd-2.21.0 | `b8de1e415a70` |
| C# | [sshnet/SSH.NET](https://github.com/sshnet/SSH.NET) | 2026.0.1 | `eaa52dba9555` |
| C# | [jellyfin/jellyfin](https://github.com/jellyfin/jellyfin) | v12.4 | `83d0d0e7f76e` |
| Rust | [Keats/jsonwebtoken](https://github.com/Keats/jsonwebtoken) | v12.0.0 | `3b6f68fcd213` |
| Rust | [dani-garcia/vaultwarden](https://github.com/dani-garcia/vaultwarden) | 1.37.5 | `6ed6921cc2b0` |
| Go | [smallstep/certificates](https://github.com/smallstep/certificates) | v0.31.0 | `ea547ee16821` |
| Go | [caddyserver/caddy](https://github.com/caddyserver/caddy) | v2.11.9 | `0d98caea58f7` |

Found a wrong or missing result? Please [open an issue](https://github.com/cybrsoldier/quantum-check/issues).
