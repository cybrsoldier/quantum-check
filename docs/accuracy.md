# How accurate is Quantum Check?

We ran Quantum Check on 12 well known open source projects and compared the results with the code.

- **The method it names is almost always right.** In a random sample of 150 findings, 1 was not cryptography in use.
- **What the method is used for is wrong now and then.** In the same sample this was 1 to 7 findings, depending on how strictly you read.
- **It misses a lot.** Of 395 places that have to do with cryptography, it reported 25.

Use it as a fast first look, not as proof that nothing is left.

## What it reports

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

## What it misses

In the same projects up to 20 source files each were read, chosen before the first run. That gave a list of 395 places that have to do with cryptography. The tool reported 25 of them, and 0.8.0 reports 31.

- Most of the others are names of methods in lists and constants, or calls of a project's own functions that use cryptography somewhere else. The tool mainly reports direct calls of libraries it knows.
- Of the calls that use a library directly and show the method, it found about half (21 of 41). With a wider meaning of "directly" it is nearer to 1 in 5.
- Many of these projects are SSH, JWT and certificate software. They hold many such lists, so other code may give a different picture.

## How we checked

- The projects, their versions and the files to read were fixed before the first run: two projects for each of six languages.
- Keys and certificates were compared with OpenSSL, packages with their files, and code by reading it.
- **AI models did the reading, not people.** The first reading was our own, so it is not independent. The first two readings used models of the same maker, the third a model of another maker.
- **No independent cryptographer has checked the answers yet.** If you are one and would like to, please open an issue.
- We corrected the tool with what we learned from these projects, so a new result on them says nothing fair about 0.8.0. The next check needs other projects.

Using RSA or an elliptic curve is normal today. Nothing here says that one of these projects is unsafe.

## The projects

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
