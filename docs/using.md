# Using Quantum Check

Each part stands alone, so open only the one you need. Every option and its default is in [Settings](settings.md). For pull requests, see [GitHub Action](github-action.md).

- [Save an inventory file (CBOM)](#save-an-inventory-file-cbom)
- [Change what the report found](#change-what-the-report-found)
- [Use the result in your own scripts (JSON)](#use-the-result-in-your-own-scripts-json)
- [Save a SARIF file for other tools](#save-a-sarif-file-for-other-tools)
- [Stop only on new problems (baseline)](#stop-only-on-new-problems-baseline)
- [Mark a finding you have checked](#mark-a-finding-you-have-checked)
- [Use it with Docker](#use-it-with-docker)
- [Check an SSH server](#check-an-ssh-server)
- [Check the mail servers of a domain](#check-the-mail-servers-of-a-domain)
- [Read the certificate chain](#read-the-certificate-chain)
- [Check a very large project](#check-a-very-large-project)
- [Exit codes, for scripts](#exit-codes-for-scripts)
- [Check that your download is really ours](#check-that-your-download-is-really-ours)

## Save an inventory file (CBOM)

```sh
quantum-check code --cbom inventory.cdx.json ./my-project
```

This makes a CBOM, which is short for cryptography bill of materials. It is a list of the cryptography that was found, in the open CycloneDX 1.7 format, so other tools can read it. Use a new file name each time. The tool never writes over an older file.

Each entry has what the file shows: the kind of method, its mode and padding, its security level, its identifier (OID), the dates of a certificate and the place in your code. A field that the code does not show stays empty, because a guess in an inventory is worse than a gap. The report ends with a line that counts how many of the fields that India's CERT-In lists for such an inventory are filled.

The names in certificates can show people and internal servers, so they are left out. `--certificate-names` adds them.

## Change what the report found

`quantum-check fix` lists short guides, and the report says which ones fit your findings. This prints one:

```sh
quantum-check fix nginx
```

A guide says what to change, which versions it needs, how to test it, how to undo it and where the maker of the software explains it. It works without the internet. You can also [read them here](../fixes).

If you use an AI coding tool, `quantum-check fix --for-ai nginx` prints the same guide as a task, with the rule to change nothing else. Read the change before you accept it. Quantum Check itself never changes your files.

## Use the result in your own scripts (JSON)

`--format json` gives the same result for a computer to read. This counts the `at_risk` findings with [jq](https://jqlang.org):

```sh
quantum-check code --format json ./my-project | jq '[.observations[] | select(.result == "at_risk")] | length'
```

For the bookshop it prints `3`.

## Save a SARIF file for other tools

```sh
quantum-check code --sarif quantum-check.sarif ./my-project
```

SARIF is a format that GitHub and many code editors show beside the code. The file has every `at_risk` finding, and certificates that have expired or end soon. An `at_risk` finding that does not count is in it as suppressed, with the reason. The `unknown` findings stay in the other reports, because they need a question and not a change. A SARIF file needs file names, so this option turns on `--show-paths`. Names that suggest a secret stay hidden.

## Stop only on new problems (baseline)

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

## Mark a finding you have checked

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

## Use it with Docker

This checks the folder you are in. The container can only read it, and it has no network:

```sh
docker run --rm --network none -v "$PWD:/src:ro" ghcr.io/cybrsoldier/quantum-check code --show-paths .
```

A website check needs the network and no folder:

```sh
docker run --rm ghcr.io/cybrsoldier/quantum-check web --authorized example.com
```

The image holds the program of the release and nothing else, for Intel, AMD and ARM computers. Use `:0.8.0` at the end of its name to stay on one version. To save a file with `--cbom` or `--sarif`, leave out `:ro`.

## Check an SSH server

Use this only for a server you own or may check. It must have a public address:

```sh
quantum-check ssh --authorized server.example.com
```

The check asks the server which methods it offers and then closes the connection. It agrees no key and does not sign in. The server can write the connection to its log. `--port 2222` checks another port.

`ready` means that the server offers a post quantum key exchange. A connection uses it only when the client knows it too. Older key exchanges that are offered beside it are listed as `at_risk`, because older clients still get them. The same goes for host keys, which are all classical on most servers today. So `--fail-on-risk` ends with 1 for nearly every server.

The list does not say how large the host key is, and the check does not verify whose server it is.

## Check the mail servers of a domain

```sh
quantum-check mail --authorized example.com
```

This looks up the servers that receive mail for the domain, connects to each one on port 25 and asks for an encrypted connection (STARTTLS). It then does the same two TLS checks as for a website. It sends no mail and does not sign in.

- **Many home and office networks block port 25.** The report then says that the servers could not be checked. Try again from a server that may send mail.
- **`unverified` beside the certificate is common.** Mail servers usually send to each other even when a certificate cannot be verified. The key exchange is reported either way.
- A server that offers no encryption at all is `at_risk` and weak today.

Some servers accept only a real name in the greeting. `--mail-name mail.example.com` sets one. The default, `quantum-check.invalid`, says nothing about you.

## Read the certificate chain

`web` and `mail` list the certificates up to the trusted root, with the method, the size and the days left of each one. The names in them are left out. `--certificate-names` adds them.

The report has a note when an authority in the chain of a website has a P-256 key. [Chrome](https://blog.google/security/keeping-https-connections-safe-in-chrome/) and [Firefox](https://groups.google.com/a/mozilla.org/g/dev-security-policy/c/Hz2eddjL68c) say that they stop trusting such public chains on 15 March 2027. The key of the website itself may stay P-256 for this rule. The note does not change a result or the exit code.

## Check a very large project

If your project is very large, you can give the tool more time and room:

```sh
quantum-check code --timeout 2m --max-entries 200000 --max-total-bytes 1073741824 ./my-project
```

If the tool reaches a limit, it says what it could not check.

## Exit codes, for scripts

| Code | Meaning |
| --- | --- |
| 0 | Finished |
| 1 | Finished with an `at_risk` result, when you use `--fail-on-risk` |
| 2 | Finished, but a result is `unknown` or part of it could not be checked. A `new_method` alone does not count |
| 3 | A wrong option or input |
| 4 | It could not run or save the report |
| 5 | You did not confirm permission, or the site or server is not public |
| 130 | Stopped by pressing Ctrl C twice |

Only findings that count change the code. Findings under **not counted**, and findings that are already in the baseline, do not.

Code 2 comes before code 1. A project with both `unknown` and `at_risk` results gives 2, so read the report, or its JSON form, and do not rely on code 1 alone.

## Check that your download is really ours

Each release has a `SHA256SUMS` file, a list of its parts and a signed record of where it was built. With the [GitHub command line tool](https://cli.github.com):

```sh
gh attestation verify quantum-check_0.8.0_linux_amd64.tar.gz --repo cybrsoldier/quantum-check
```

For the Docker image:

```sh
gh attestation verify oci://ghcr.io/cybrsoldier/quantum-check:0.8.0 --repo cybrsoldier/quantum-check
```

The Mac download is not registered with Apple yet, so macOS may warn you the first time. Homebrew builds the tool on your own computer, which avoids that.
