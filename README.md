# Quantum Check

Quantum Check shows where your code and your website use cryptography that a large quantum computer could break one day. It is free, it is open source, and it runs on your own machine.

Post quantum cryptography replaces the methods most software uses today, such as RSA and elliptic curves. The first step is to know where you use them. That is what this tool is for.

## Try it

Download the file for your system from [Releases](https://github.com/cybrsoldier/quantum-check/releases), or build it with Go 1.27.5 or newer:

```sh
go install github.com/cybrsoldier/quantum-check/cmd/quantum-check@latest
```

Check a folder of code. This works without a network connection:

```sh
quantum-check code ./my-project
```

Check your own website. Use this only for a site you own or may check:

```sh
quantum-check web --authorized example.com
```

Put the options before the folder or site. `quantum-check code --help` lists them all, and [Settings](docs/settings.md) explains each one.

## What you get

A short report in three parts:

| Part | Meaning |
| --- | --- |
| `ready` | The connection used a method made to resist quantum computers |
| `at_risk` | A method a large quantum computer could break, or an outdated setting |
| `unknown` | Something worth a look, where the tool alone does not tell whether it is a risk |

**Look at `unknown` too.** Only JavaScript code, server settings and website checks can give `at_risk` today. In Python, Java, Go and TypeScript, and in certificates and key files, even RSA is listed under `unknown`, for a person to check.

Every report also says what was checked and what was left out. Add `--format json` for your own tools, or `--cbom inventory.cdx.json` to save an inventory in the CycloneDX 1.7 format. The inventory needs a new file name each time, so it never replaces an older one.

The text report ends with a short note about official lists of questions for vendors. It says how many of them a scan can help with, and how many need our paid product, Cyber Soldier Quantum, or your own answers.

## What it looks at

**Code.** JavaScript, TypeScript, Python, Java and Go, common dependency files, certificates and public keys, and web and SSH server settings. It reads files and never runs them. It skips folders called `node_modules` and `.git`, links, and anything whose name suggests a secret, such as `.env` or a folder called `secrets`.

**Websites.** It opens two TLS connections to port 443 and reports the key exchange, the TLS version and the certificate. The second connection offers only the older methods, on purpose, to see whether the site still accepts them. Many sites do, for older visitors, so expect an `at_risk` line for it even on a well prepared site. It sends no web requests and no passwords.

## What it cannot tell you

- It finds known patterns. It can miss things, and it can point at code that is never used.
- A `ready` website result is about that one connection. It does not cover the rest of the site, or the servers behind it.
- It is not a certificate, an audit or a promise that you are safe from quantum computers.

## Your data

Code checks stay on your machine. Nothing is sent to us and there is no tracking. File names are hidden in reports unless you add `--show-paths`. Keep saved reports private, because they describe your systems.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Finished |
| 1 | Finished with an `at_risk` result, when you use `--fail-on-risk` |
| 2 | Finished, but a result is `unknown` or part of it could not be checked |
| 3 | A wrong option or input |
| 4 | It could not run or save the report |
| 5 | You did not confirm permission, or the site is not public |
| 130 | Stopped by pressing Ctrl C twice |

Code 2 comes before code 1. A project with both `unknown` and `at_risk` results gives 2, so read the report, or its JSON form, and do not rely on code 1 alone.

## Check your download

Each release has a `SHA256SUMS` file, a list of its parts, and a signed record of where it was built. With the [GitHub command line tool](https://cli.github.com):

```sh
gh attestation verify quantum-check_0.1.0_linux_amd64.tar.gz --repo cybrsoldier/quantum-check
```

The Mac download is not registered with Apple yet, so macOS may warn you the first time. Building it with Go avoids that.

## Help and contributing

[Report a problem or suggest something](https://github.com/cybrsoldier/quantum-check/issues) · [Report a security problem privately](SECURITY.md) · [Contribute](CONTRIBUTING.md)

Quantum Check comes from the makers of [Cyber Soldier Quantum](https://cybrsoldier.com/quantum/). It is under the [Apache 2.0 license](LICENSE). [Third party notices](THIRD_PARTY_NOTICES.md)
