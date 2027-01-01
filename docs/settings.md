# Quantum Check settings

Set budgets on each CLI command before the folder or site. A malformed or out of range budget prints a diagnostic to standard error and uses the default. Report output remains on standard output. A scan that runs out of time or runs into another coverage limit reports the affected scope as incomplete.

| Setting | Default | What it controls | Who it affects |
| --- | --- | --- | --- |
| `--timeout` | 1 minute for `code` and `login-system`, 2 minutes for `mail`, 15 seconds for a website or an SSH server | Overall scan time. For a site or server the same budget applies to DNS and every connection. The first connection to a website gets half of it at most, so that a server that stays silent leaves time for the others. | All checks |
| `--max-entries` | 20,000 | Directory entries examined. A directory can be skipped when its contents cannot be enumerated within the budget. | Local code checks |
| `--max-file-bytes` | 32 MiB | Maximum bytes for one selected input. It also bounds JavaScript worker requests. | Local code checks |
| `--max-total-bytes` | 512 MiB | Maximum bytes read across the source check. C, C++, PHP, Ruby, Swift, Solidity, Terraform and Kubernetes files are read last, so they never take the room of the others. | Local code checks |
| `--max-site-probe-bytes` | 64 KiB | Initial search for a supported TLS or SSH directive in a site file, and for `apiVersion` in a YAML file. Zero selects the default. | Local code checks covering site configuration and Kubernetes files |
| `--max-depth` | 40 | Maximum directory depth below the selected root. | Local code checks |
| `--max-findings` | 10,000 | Observations retained across a scan. It also bounds findings per JavaScript worker response. | Local code checks |
| `--max-callers` | 1,000 | Calls that are listed with one finding in [a function of your own](using.md#functions-of-your-own). Further ones are counted in `more_callers`. Zero selects the default. | Local code and image checks |
| `--javascript-file-timeout` | 5 seconds | Time allowed per supervised JavaScript file within the overall scan deadline. Zero selects the default. | Local code checks with JavaScript input |
| `--max-ignore-wildcards` | 10,000 | Patterns with a wildcard that are used from `.quantum-check-ignore`. Each one is tried on every file, so a very long list takes time. Patterns without a wildcard are not limited. Further ones are left out with a note. Zero selects the default. | Local code checks with an ignore file |
| `--show-paths` | Off | Include eligible relative source paths in local reports and CBOM exports. | Local code checks |
| `--rules` | None | A file with rules for more libraries, see [rules.md](rules.md). Can be given more than once. A file that cannot be used gives a warning, and the check goes on without it. | Code and image checks |
| `--expiry-days` | 30 | A certificate that ends within this many days is noted in the report. The result of the finding does not change. | All checks |
| `--cbom` | Off | Save the inventory to a new CycloneDX 1.7 file. In a text report, the last line counts the filled fields of the CERT-In list. | All checks |
| `--certificate-names` | Off | Add the subject and the issuer of each certificate to the JSON report and the inventory, up to 1,000 printable characters each. They can show people and internal server names. For a site or mail server, the certificates are those of the connection. | Local code checks with certificates, website and mail checks |
| `--sarif` | Off | Save the at-risk findings and the noted certificates to a new SARIF 2.1.0 file. Turns on `--show-paths`, because the format needs file names. | Local code checks |
| `--annotations` | Off | Save the at-risk findings that count to a new file, as warnings for the log of a GitHub Actions job. Turns on `--show-paths`. | Local code checks and the GitHub Action |
| `--max-annotations` | 10 | Warnings in that file, the most urgent first. One more line says how many are left out. GitHub shows 10 for each step of a job. Zero selects the default. | Users of `--annotations` |
| `--comment` | Off | Save the at-risk findings that count to a new Markdown file for a comment in a pull request, with what is gone since the baseline. Turns on `--show-paths`. | Local code checks and the GitHub Action |
| `--baseline` | Off | An earlier JSON report, or a folder with an earlier version of the code, which is then checked with the same settings and its own `--timeout`. Findings whose `match_key` is in it are marked `"new": false` and do not change the exit code. The JSON field `gone` lists its `at_risk` findings that are no longer there. What is in a file or folder that could not be read is never listed as gone, and the report says how many new findings can be old because the earlier check did not read their files. A baseline that cannot be read gives a warning, and then every finding counts. | Local code checks |
| `--include-tests` | Off | Count findings in test code and example folders, which are otherwise listed under not counted. | Local code checks |
| `--include-vendored` | Off | Count findings in copied library folders, such as `vendor` and `third_party`. | Local code checks |
| `--count-names` | Off | Count methods that a list, a setting or a comparison only names, such as `ssh-rsa` in a list of allowed keys. Their result is `unknown`, so with this option they give exit code 2. | Local code checks |
| `--format` | `text` | `json` prints the same result for a computer to read. | All checks |
| `--fail-on-risk` | Off | End with exit code 1 when a finding that counts is `at_risk`. | All checks |
| `--revision` | Empty | Record the commit that was checked, 7 to 64 hexadecimal characters, in the report. | Local code checks |
| `--scope-digest` | Empty | Record a SHA-256 digest of the approved scope in the JSON report. | All checks |
| `--html` | Off | Save a report to share as one new HTML file. | All checks |
| `--picture` | Off | Save a small summary with counts as a new SVG file. | All checks |
| `--audit-pack` | Off | Save an audit report with its evidence in this folder: `report.html`, `findings.csv`, `result.json`, `inventory.cdx.json` and `checksums.txt`. Turns on `--show-paths`, because a finding without its place is no evidence. When one of these files is there already, the check does not start, so an earlier pack stays as it is. | All checks |
| `--since` | Off | An earlier JSON report of the same kind of check. The report, the web page and the badge then say how many of the tasks that `quantum-check plan` makes from it are done, and the JSON report has it under `progress`. It does not change what counts, or the exit code. When the file cannot be read, the check gives a warning and goes on. See [how much is done](using.md#see-how-much-is-done). | All checks, and the GitHub Action |
| `--badge` | Off | Save the counts at risk and the day as a new SVG file, for a README. See [Show a badge](using.md#show-a-badge-in-your-readme). | Code, image and program checks, and the GitHub Action |
| `--dates` | Off | Compare the findings with the dates in official rules: `nist`, `us`, `ietf`, `eu`, `uk` or `all`, with a comma between them. See [official dates](using.md#compare-with-official-dates). | All checks |
| `--dates-on` | Today, in UTC | The day for `--dates`, as in `2028-01-01`. Without `--dates` it means every list. | Users of `--dates` |
| `--fail-on-dates` | Off | End with exit code 1 when a finding that counts has an official date that has passed on that day. Something unknown still gives 2, unless you add `--allow-unknown`. Without `--dates` it means every list. | Users of `--dates` |
| `--no-credit` | Off | Leave out the line about Quantum Check at the end of the HTML reports and in the picture. | Users of `--html`, `--audit-pack` and `--picture` |
| `--allow-unknown` | Off | End with exit code 0 and not 2 when something is unknown or could not be checked. With `--fail-on-risk`, a finding at risk that counts still gives 1, and so does one with a passed date with `--fail-on-dates`. The report stays the same. | All checks |
| `--only-files` | Off | Check only the files in this list, one path on each line or NUL separated. `-` reads standard input. The JSON report then has `"listed_files_only": true`. | Local code checks |
| `--files-as-arguments` | Off | Check only the files named after the flags, in the folder you are in. Put `--` before the names. | pre-commit and scripts |
| `--authorized` | Off | Say that you own the site or server, or have permission to check it. For a login system, that your own apps use it, or that you have permission. Without it no connection is made. | Website, SSH, mail and login system checks |
| `--port` | 22 | The port of the SSH server. | SSH checks |
| `--connect-timeout` | 5 seconds | Time to reach one address of a server. Zero selects the default. | SSH, mail and login system checks |
| `--answer-timeout` | 15 seconds | Time for what the server then says on one connection. Some mail servers wait several seconds before they greet. Zero selects the default. | SSH, mail and login system checks |
| `--max-mail-servers` | 10 | Servers of one domain that are checked, in the order of DNS. Further ones are a gap in the report. Zero selects the default. | Mail checks |
| `--max-page-bytes` | 5 MiB | Bytes of one page of a login system. A larger page is a gap in the report. Zero selects the default. | Login system checks |
| `--mail-name` | `quantum-check.invalid` | The name that the check gives to the mail servers. | Mail checks |
| `--interrupt-cleanup-timeout` | 50 milliseconds | How long the second interrupt waits for best effort removal of an unfinished temporary CBOM before forced exit. | Local code and website checks writing a CBOM |

These belong to `quantum-check diff`:

| Setting | Default | What it controls |
| --- | --- | --- |
| `--format` | `text` | `json` prints the same result for a computer to read. |
| `--fail-on-new-risk` | Off | End with exit code 1 when something at risk that counts is new, or was not at risk before. |
| `--tasks` | Off | Also say what became of each task that `quantum-check plan` makes from the old report: `gone`, `repaired`, `no longer counted`, `still there`, `moved`, `changed` or `could not recheck`. The old file has to be a JSON report. With `--format json` they are in `tasks`, each with a `result`: `done`, `partly_done`, `still_there`, `changed` or `could_not_recheck`. |

These belong to `quantum-check plan`, which [turns a saved JSON report into tasks](using.md#turn-a-report-into-tasks):

| Setting | Default | What it controls |
| --- | --- | --- |
| `--format` | `markdown` | `json` prints the same plan for a computer to read, with every place. |
| `--max-places` | 10 | Places that the Markdown form shows for one task. It says how many more there are. 0 shows all. |
| `--save` | Off | Save the plan as a new file, and print nothing. |
| `--since` | Off | An earlier JSON report of the same place. The plan then begins with how many of its tasks are done, and ends with what became of each one. With `--format json` they are in `progress`. See [how much is done](using.md#see-how-much-is-done). |

These belong to `quantum-check patch`, which [prints a patch that turns old TLS off](using.md#turn-old-tls-off-with-a-patch):

| Setting | Default | What it controls |
| --- | --- | --- |
| `--save` | Off | Save the patch as a new file, and print only what is in it. |
| `--include-tests` | Off | Also change settings in test code and example folders. |
| `--timeout` | `1m` | Time for the whole run. |
| `--max-file-bytes`, `--max-total-bytes` | As in `quantum-check code` | How much it reads. |

These belong to `quantum-check merge`:

| Setting | Default | What it controls |
| --- | --- | --- |
| `--format` | `text` | `json` prints the same result for a computer to read. |
| `--html` | Off | Save a report to share as one new HTML file. |
| `--cbom` | Off | Save all entries of all lists as one new CycloneDX 1.7 file. A list that does not follow the standard is in it as it is, and a note names it. |
| `--csv` | Off | Save one row for each method, library and certificate of each list as a new file for a spreadsheet. |
| `--no-credit` | Off | Leave out the line about Quantum Check at the end of the HTML report. |

These belong to `quantum-check computer`. It also takes `--format`, `--cbom`, `--html`, `--picture`, `--audit-pack`, `--no-credit`, `--dates`, `--dates-on`, `--fail-on-dates`, `--fail-on-risk` and `--allow-unknown`:

| Setting | Default | What it controls |
| --- | --- | --- |
| `--no-start` | Off | Start no program. The report then has only the keys for SSH and the settings. |
| `--show-paths` | Off | Show the names of the files with public keys and of the known servers, also in an audit pack. |
| `--program-timeout` | 20 seconds | Time for one program to connect, or to give its settings. Zero selects the default. |

With `--format json`, the result is in `computer`:

| Field | What it says |
| --- | --- |
| `system` | `macOS`, `Linux`, `Windows` or the name of another system. |
| `no_program_started` | It is there with `--no-start`. |
| `programs` | One entry for each program, with its name in `program`, its `path`, and `protocol`, which is `tls` or `ssh`. |
| `comes_from`, `homebrew_formula` | `system` or `homebrew`, and its name in Homebrew. They are not there when this check cannot say. |
| `not_first_in_path` | Another one with the same name is found first. |
| `guide` | The guide for programs in this language, for `quantum-check fix`. |
| `offers_post_quantum`, `offered` | Whether the program offers the new key exchange, and all that it offers, in its own order. They are not there when it gave no answer. |
| `key_establishment_result`, `reason` | `ready`, `at_risk` or `unknown`, and why. |
| `ssh_keys` | One entry for each kind of key in one `place`, with `count`. `names` is there with `--show-paths`. |
| `settings_read` | The files with settings that were read. |

These belong to `quantum-check watch`. It also takes `--format`, `--cbom`, `--html`, `--picture`, `--audit-pack`, `--no-credit`, `--dates`, `--dates-on`, `--fail-on-dates`, `--fail-on-risk` and `--allow-unknown`:

| Setting | Default | What it controls |
| --- | --- | --- |
| `--for` | Off | Stop after this time, as in `30s` or `5m`. Without it, the check goes on until the program ends or you press Ctrl C. |
| `--connect-timeout` | 30 seconds | Time to reach a server for the program. Zero selects the default. |
| `--stop-timeout` | 5 seconds | Time that the program has to end after it was asked to. Then it is stopped, with all that it started. Windows has no way to ask, so there it is stopped at once. Zero selects the default. |
| `--port` | Any free one | Without a program: the port of the address to open. |
| `--network` | Off | Without a program: let other devices that can reach this computer open the address too, such as a phone. |
| `--answer-timeout` | 10 seconds | Without a program: time for one visitor of the address. Zero selects the default. |

A visitor that says nothing for 2 seconds gets a greeting for SSH, because many SSH programs wait for one. The address answers 64 visitors at the same time, and the next ones wait for their turn. A program can open as many connections as it likes.

With `--format json`, the connections are in `watch`:

| Field | What it says |
| --- | --- |
| `program`, `program_exit_code`, `program_ended_by`, `stopped` | The name of the program and how it ended. |
| `connections` | One entry for each server and result, with `count` connections. |
| `server` or `visitor` | The server that the program asked, or the kind of visitor and where it came from. |
| `protocol` | `tls`, `ssh`, `http` for one without encryption, or `other`. |
| `tls_version`, `named_group`, `cipher_suite` | What both sides agreed on. |
| `offers_post_quantum`, `offered` | Whether the program offers the new key exchange, and all that it offers. |
| `key_establishment_result`, `reason` | `ready`, `at_risk` or `unknown`, and why. |
| `who_has_to_change` | `program`, `server` or `both`. It is not there when nobody has to, or when this check cannot say. |

These belong to `quantum-check p256`. It also takes `--authorized`, `--format`, `--show-paths`, `--include-tests`, `--include-vendored`, `--allow-unknown`, `--max-entries`, `--max-file-bytes`, `--max-total-bytes`, `--max-depth`, `--max-findings` and `--javascript-file-timeout`, which do the same as above:

| Setting | Default | What it controls |
| --- | --- | --- |
| `--timeout` | 1 minute for a folder or file, 15 seconds for a site | Time for each one that you name. |
| `--fail-on-affected` | Off | End with exit code 1 when a certificate was found that browsers refuse from 15 March 2027 on. |

## Checks of compiled programs

`quantum-check program` takes the settings of a local code check, and these. Some defaults are larger, because programs are larger than source code. Reaching a limit leaves a gap in the report, and the check goes on with what was read.

| Setting | Default | What it controls |
| --- | --- | --- |
| `--max-program-bytes` | 512 MiB | Bytes of one program. Packed files that are in each other share it, because they are in memory together. Zero selects the default. |
| `--timeout` | 10 minutes | Overall time of the check. |
| `--max-entries` | 1,000,000 | Entries examined, with those in packed files. |
| `--max-total-bytes` | 8 GiB | Bytes read across the check. |
| `--max-depth` | 100 | Folder depth, with that in packed files. |
| `--max-findings` | 100,000 | Observations kept in the report. |

## Image checks

`quantum-check image` takes the settings of a local code check, and these. Some defaults are larger, because an image holds a whole system. Reaching a limit leaves a gap in the report, and the check goes on with what was read.

| Setting | Default | What it controls |
| --- | --- | --- |
| `--max-image-bytes` | 64 GiB | Bytes of all layers after unpacking, which also ends a layer that unpacks without end. Zero selects the default. |
| `--max-image-entries` | 1,000,000 | Files, folders and links in all layers together. Zero selects the default. |
| `--select` | The first image | The name, tag or platform of the image to check, such as `shop:1` or `linux/arm64`, when the file holds several. |
| `--list-authorities` | Off | List every certificate authority that the system trusts. Without it the report gives only their number and methods. |
| `--programs` | Off | Also look into compiled programs and Java archives in the image. |
| `--max-program-bytes` | 512 MiB | Bytes of one program, with `--programs`. Zero selects the default. |
| `--timeout` | 10 minutes | Overall time of the check. Layers are read twice. |
| `--max-entries` | 1,000,000 | Entries examined in the joined image. |
| `--max-total-bytes` | 512 MiB, or 4 GiB with `--programs` | Bytes of all files that are kept in memory to be checked. Files that nothing is looked for in are not kept. |
| `--max-depth` | 100 | Folder depth in the image. |
| `--max-findings` | 100,000 | Observations kept in the report. |

## Fixed checks and representation limits

| Control | Bound and reason | Who it affects |
| --- | --- | --- |
| Private JavaScript worker frame | The request uses the configured source byte and findings budgets. The response has 256 bytes for the envelope and 512 bytes per possible finding, with an integer overflow check. This bounds allocation from an untrusted worker and validates a fixed evidence format. Configuring source or findings budgets already scales the allowed response. | Local code CLI and internal worker |
| PEM and OpenSSH label inspection | A PEM file can have text before and between its blocks, and every certificate and public key in it is listed. Reading stops at the first line of a private key and at a block that is not known to be public, so no such body is read. The report says so when a file was left there, except when a private key comes first, as in most key files. A file that ends in `.key` can hold a bare secret, so reading stops at the first character that does not belong to a PEM block. A `.pem` or `.crt` file without any block is read as text, and nothing of its text is reported. An OpenSSH label is bounded at 64 bytes, and all recognized labels fit. | Local code checks on certificate and key inputs |
| DER length representation | The reader supports up to four bytes of extended length for supported containers, a range larger than the default input budget. Changing the accepted representation requires a review of the parser. | Local code checks on DER and PKCS#12 inputs |
| Public hostname grammar and destination | The 63 character label and 253 character full name bounds follow the supported DNS representation. Explicit authorization, public DNS answers, pinned address, HTTPS and port 443 keep the check to the site you named. | Website checks and programs that use the website engine |
| TLS evidence profiles | Two handshakes at one pinned address test the named hybrid and classical comparison profiles. The profiles have fixed meanings in reports. The embedded public trust store, hostname verification and TLS versions define what can count as verified. | Website checks and programs that use the website engine |
| Test for newer browsers | Two more connections to the same address, one of them with the first message in two pieces and half a second between them. So a check makes four connections. A failure counts when it happens three times, with a second in between, and when the server answers each time after that in the way that worked before. For this a check can make up to fourteen connections. No answer counts as silence after two and a half seconds, or four times as long as the server took before. When the first connection still has no answer after five seconds, or a third of `--timeout`, the others start beside it. The result is in `newer_browsers` in the JSON report. It is not in the coverage and does not change the exit code. | Website checks |
| Source path locators | `--show-paths` displays relative paths of up to 240 bytes made of the letters A to Z, digits and the signs `_ . / @ + -`, and excludes recognized sensitive names. A path with another sign, such as a space or a bracket, is shown as its hash. Other file locators use an opaque hash, which limits source names and raw path text retained in evidence. | Local code checks producing reports or CBOM exports |
| Declared dependency versions | Up to 70 bytes of bounded numeric versions, approved prerelease markers and version ranges can appear as declaration evidence. This keeps export limited to structured metadata. Registry tags, remote references, paths and build metadata stay out of reports. | Local code checks and consumers of their evidence |
| CBOM output | CycloneDX 1.7 validation and local schemas keep the evidence interoperable and offline. The destination must be a new file to protect existing evidence. | Local callers exporting a CBOM |
| SARIF output | Levels are warning or note, and severities are below 7, so GitHub code scanning does not stop a change with its default settings. The destination must be a new file. | Local callers saving a SARIF file and users of the GitHub Action |
| Ignore file and marks | `.quantum-check-ignore` is read up to `--max-file-bytes`, and a line of more than 64 KiB ends the reading with a note. A reason is kept up to 200 characters, printable characters only. Patterns starting with `!` are not supported. Of the lines that cannot be used, the first 20 are named in the report and the rest are counted. These keep the report readable and the matching simple. | Local code checks |
| Small RSA keys | Below 2048 bits, following NIST. The size of a key is read from certificates and public key files, and from source code, Terraform and Kubernetes files where it is given as a plain number. | Local code checks on certificate and key inputs |
| Functions of your own | A value is followed through up to 6 functions that call each other. Files over an eighth of `--max-file-bytes` are left out here, because such files are generated or packed. Up to 262,144 calls are kept, and more with a larger `--max-findings`. The report says when one of the last two is reached. When all lists of callers together would be longer than that, each finding lists fewer, and `more_callers` counts the others. The search uses what `--timeout` and `--max-total-bytes` leave, and comes after everything else, so it takes nothing from the rest of the check. | Local code and image checks |
| Methods that the code chooses | Up to 64 values are followed for one place, and up to 16 for a name in Ruby and Swift. A constant of another file is used when its name has at most 4 values. With the default `--max-total-bytes`, 262,144 constants are kept, files with up to 64 MiB of text wait for them, and up to 16,777,216 are compared with the names that are looked for. All three grow with that option. What goes beyond this stays in the report as a call without a method or a size. A file is read again for its values, up to `--max-file-bytes` in all, and an eighth of that in Ruby and Swift. In one file up to `--max-findings` places are looked at, and with the default `--max-file-bytes` up to 2,097,152 words and signs in up to 16,777,216 steps, which grow with that option. All files together take up to a quarter of `--timeout` for this, so that a slow file does not stop the check. When the values of a file do not fit in `--max-findings`, the file keeps its other findings. The report says when one of these limits is reached, except for the 64, 16 and 4 values. | Local code and image checks |
| Text in the HTML report, the picture and `diff` | Everything from the checked code, a server or a given file is written as text and never as markup. `diff` leaves out control characters and cuts a text after 300 characters. | Users of `--html`, `--picture` and `diff` |
| Names in an image | A name of more than 4,096 bytes, one with `..` in it and one that leads through more than 40 links are left out, as Linux would refuse them. The names of all files together can take 512 MiB, and one list of layers 16 MiB. The report says when one of these is reached. This keeps an image from pointing outside itself or filling the memory. | Image checks |
| Text in GitHub warnings and comments | Line ends, `%`, `:` and `,` are escaped as GitHub asks, and characters that mean something in Markdown are replaced. A comment ends at about 60,000 characters, because GitHub takes 65,536. This keeps text from the checked code from becoming a command or a link. | Users of `--annotations` and `--comment` |

More bounds belong to the checks of SSH servers, mail servers and login systems:

| Control | Bound and reason | Who it affects |
| --- | --- | --- |
| SSH answer | A line has up to 255 characters, a packet up to 35,000 bytes and a method name up to 64 characters, as in RFC 4251 and RFC 4253. Up to 64 lines can come before the version and 8 messages before the list. This bounds what an untrusted server can make the check read. | SSH checks |
| Mail answer | A line has up to 4,096 bytes and a reply up to 100 lines, which is more than RFC 5321 asks for. Text that comes after the server agreed to start encryption, and before it starts, ends the check, because anybody on the way could have added it. Port 25 only. | Mail checks |
| Pages of a login system | Three requests at most, over `https` with a certificate that public authorities stand behind, and directly, without a proxy. For each request the name is looked up once, and the same address is then used. It must be a public one, also for the keys. A redirect is not followed. A server that packs its answer without being asked (gzip) is fine, and the limit is for the page after unpacking. Names from the pages are kept up to 200 characters, without spaces. The keys themselves are not kept, only their thumbprint (RFC 7638). This keeps a login system from sending the check into a private network or filling its memory. | Login system checks |

## Terraform, Kubernetes and Helm files

In `.tf`, `.tofu` and `.tf.json` files the tool reads the keys, certificates and TLS settings of the AWS, Azure, Google Cloud and `tls` providers. In YAML files with `apiVersion` and `kind` it reads TLS settings of ingresses, gateways and controllers, and the keys of cert-manager certificates. It reads the same settings in the `values.yaml` files of Helm. A value from a variable or a template is `unknown`, and so is a policy name that this version does not know. A Kubernetes `Secret` and `.tfvars` files are not read.

YAML and TOML files of Traefik and YAML files of Envoy can have any name, so the tool looks at the start of a file for their settings. If `traefik` or `envoy` is in the name, it reads the whole file. Other YAML and TOML files are left out and are not a gap, except lists of libraries such as `Cargo.toml`.

## Findings that do not count

A finding that does not count stays in the text and JSON reports, which say why. SARIF has the `at_risk` findings and the noted certificates, and marks those that do not count as suppressed. It does not change the exit code, the next steps or the at-risk count of the GitHub Action. The CBOM is an inventory, so it lists every finding and does not mark which ones count. A file in such a folder that could not be read is still a gap in coverage, which gives exit code 2.

| Kind | How it is found | JSON fields | In SARIF |
| --- | --- | --- | --- |
| Test code | A folder named `test`, `tests`, `__tests__`, `testdata`, `fixtures` or `spec` at any depth, or one whose name ends in `integration_tests`, `unit_tests` or `_testdata`, also with a `-`, a .NET test project folder such as `MyApp.Tests` or `MyApp.UnitTests`, or a file such as `keys_test.go`, `test_keys.py`, `keys_test.py`, `login.test.ts`, `login.spec.js` or `Vault.t.sol` | `"context": "test"` | Suppressed, kind `external` |
| Examples | A folder named `examples`, `example` or `samples` | `"context": "example"` | Suppressed, kind `external` |
| Copied libraries | A folder named `vendor`, `third_party` or `third-party`, and for Solidity also `lib/<name>/src` and `lib/<name>/contracts` | `"context": "vendored"` | Suppressed, kind `external` |
| System folders of an image | Only in `quantum-check image`: folders that the system or a package manager fills, such as `usr/lib`, `usr/share`, `site-packages` and `.m2/repository` | `"context": "vendored"` | Suppressed, kind `external` |
| Marked in the code | `quantum-check: ignore` in a comment on the line, or on a line with only a comment just above it, in source code, server settings, Terraform and YAML files. Text after a further colon is the reason. Comments inside JSX are not read, and findings in dependency files have no line to mark, so use the ignore file there | `"ignored": true`, `"ignored_by": "comment"`, `"ignore_reason"` | Suppressed, kind `inSource` |
| Marked with an end | `quantum-check: ignore until 2027-06-30: reason` in a comment, or `# until 2027-06-30: reason` at the end of a line in the ignore file. The mark works through the whole day in UTC. After it the finding counts again, with a note. When the date cannot be read, the mark does not hold: the finding counts, and a note names the line to correct. Up to version 0.19.0 such a mark had no end. Version 0.7.0 reads such a comment as a mark without an end, and does not know the form in the ignore file | The same, with `"ignore_until"`. For a date that cannot be read, `"ignore_problem"` says what is wrong | Suppressed until that day |
| Marked by the code | A Python `hashlib` call with `usedforsecurity=False`. The result stays `unknown` | `"ignored": true`, `"ignored_by": "code"`, `"ignore_reason"` | Not in it, because the result is `unknown` |
| Named only | A clear name such as `RS256`, `ssh-rsa` or `SHA256withRSA` in quotes, or a constant such as `SecurityAlgorithms.RsaSha256`, that is only listed, compared or asked about, without a call that uses it. Each name is listed once for each file, and a curve such as `elliptic.P256()` on every line that has it. Short words such as `RSA` are not read. `--count-names` counts them | `"kind": "NAMED"` | Not in it, because the result is `unknown` |
| For the inventory only | A call to a method such as AES, SHA-256, HMAC with SHA-256 or PBKDF2. It is there so that the list is full. The check does not judge its key size, its mode or its use. Up to version 0.10.0, the best known calls to AES and SHA-256 in Go, Java, Python and TypeScript were `unknown` and counted. A signature such as `SHA256withRSA` still counts | `"kind": "INVENTORY"` | Not in it, because the result is `unknown` |
| Method not clear | A call that signs, encrypts, hashes or reads a key, and does not say with which method, such as `crypto.sign(null, data, key)` or `Cipher.getInstance(name)`. The reason says if the key decides it, a value decides it, or the code gives a name that this version does not know. For a full list, a person has to look there. Some calls of this kind are `unknown` as in earlier versions and count, such as `Signature.getInstance(name)`, and `createSign(name)` and `createHash(name)` of Node.js | `"kind": "INVENTORY"` without `algorithm` | Not in it, because the result is `unknown` |
| Listed in `.quantum-check-ignore` | A pattern in that file at the top of the checked folder | `"ignored": true`, `"ignored_by": "file"`, `"ignore_reason"` | Suppressed, kind `external` |

The first folder from the top decides, so `vendor/x/tests` is a copied library. Folder names below `src/main` say nothing, because that is the product. In Java, Kotlin, Scala and Groovy files, neither do the folders after `com`, `org`, `net` or `io`, which are package names as in `com/example/app`. Files in these languages are test code in `src/test`, and in other sets of test sources such as `src/testFixtures/java` and `src/androidTest/kotlin`. The folder you check is not part of the path, so checking `examples/shop` itself counts everything in it.

A finding that is in the baseline stays "already in the baseline" when its mark ends.

## Fields of a finding

These fields are in the JSON report when the file shows them. The inventory carries them in the fields of CycloneDX 1.7, and as properties whose names begin with `quantum-check:`.

| Field | Meaning |
| --- | --- |
| `result` | `ready`, `at_risk` or `unknown` |
| `purpose` | What the call does: `key_generation`, `key_loading` (it reads a key and makes none), `signature`, `key_establishment`, `mac`, or `unknown`. For the inventory only also `hash`, `encryption`, `key_wrap` and `key_derivation` |
| `risks` | For `at_risk`: `weak_today`, `quantum` or both |
| `variant` | A close relative of the named method, such as `SHA-384` for SHA-512 code, or `pre-hash` for that form of ML-DSA |
| `through` | The place of the library call, when the code gives the method to a helper function of its own, as in `Keys.java:12`. Java and Kotlin only |
| `one_of_several` | `true` when [the code chooses between methods or sizes](using.md#when-the-code-chooses-the-method) and this is one of them. The inventory has it as `quantum-check:oneOfSeveral` |
| `callers` | The calls of a function of your own that lead to the finding in it, each with `locator` and `line`. Go, JavaScript, TypeScript, Python and C# |
| `more_callers` | How many more there are than the listed ones |
| `line_key` | When the callers give the size or the method, or the code chooses it: the `match_key` that this line has without them. A baseline is compared with it when it is of an older version, or when the callers of that line are not clear in one of the two checks |
| `source` | How it was found, such as `java_source`. In compiled programs `java_program`, `dotnet_program`, `go_program` or `native_program` |
| `mode`, `padding` | Such as `gcm`, and `oaep` or `pkcs1v15`. RSA-PSS is `other`, because CycloneDX has no word for it |
| `protocol_version` | Such as `1.2` or `SSL 3.0` |
| `key_fingerprint_sha256`, `file_extension` | For a certificate: the SHA-256 of its public key, and the ending of its file |
| `offered_names` | The names of the method in the list of an SSH server, or in the keys or the list of a login system |
| `certificate_subject`, `certificate_issuer` | Only with `--certificate-names` |
| `rule_source` | The name of the rule file that found it, when it was found by `--rules` and not by a rule of Quantum Check |
| `package`, `version`, `relation` | In an image, a cryptographic library of the system with the relation `installed`. In a compiled program, a library that is part of it with `included`, one that it loads when it starts with `loaded`, and one that it only names with `named` |
| `fix` | The name of a guide for `quantum-check fix` |

The JSON report of a login system has `login_system`, with its `signature_result`, the servers in `contacted`, the `id_token_methods`, the `keys`, the `notes`, and `ml_dsa`, which is `offered`, `started` (seen in the list or among the keys, and nothing shows that apps can get it), `not_offered` or `unknown`. A key has `secret_shown` when the page has a value where its secret part would be.

The JSON report of a code or image check ends with `totals`, and the text report has the same numbers in the line `Found`. Each finding is in one of them:

| Field | What it counts |
| --- | --- |
| `used_in_code` | Calls in source code that count |
| `in_files_and_settings` | Certificates, keys, and settings of servers and the cloud |
| `libraries` | Entries of dependency files, and packages in an image |
| `only_named` | Methods that a list or a setting names, without a call. They stay here with `--count-names` |
| `for_the_inventory` | Calls to methods such as AES and SHA-256 that do not count |
| `method_not_in_code` | Calls where the method is not clear from the code. They do not count |
| `not_counted` | Findings in tests, examples and copied libraries, and those that are marked as checked |

The inventory leaves out methods that are only named, and gives their number as `quantum-check:namedOnly`. With `--count-names` they are in it. A call that does not say which method it uses, such as one that loads a key from a file, is an entry with its place and a name that says so. It has the property `quantum-check:methodInCode` with the value `false`, and a `quantum-check:reason`. Their number is in `quantum-check:methodNotInCode`. An HMAC has its full name in the inventory, such as `HMAC-SHA-1`, where the report names the hash and the purpose `mac`.

The inventory also says what its check did not read, so that [a comparison](using.md#see-what-changed-between-two-checks) can tell what is gone from what nobody looked at. Since version 0.20.0 it has these properties:

| Property | Meaning |
| --- | --- |
| `quantum-check:notRead` | The files that were not read, as a JSON list. It is always there. Nothing was left out when it is empty and none of the lines below is there, apart from `ruleFiles` |
| `quantum-check:foldersNotRead` | The same for whole folders and links, which can hold more than one place |
| `quantum-check:readInPart` | The same for programs, packed files and folders that were read in part or not at all |
| `quantum-check:onlyTheseFiles` | The files of `--only-files` or `--files-as-arguments`. All others were not read |
| `quantum-check:stoppedEarly` | `true` when the check ended before it saw every file, found no file to read, or cannot name what is missing |
| `quantum-check:callsLeftOut` | `true` when some calls of your own functions were not followed |
| `quantum-check:listsLeftOut` | `true` when methods that are only named or only for the inventory were left out, because of `--max-findings` |
| `quantum-check:ruleFiles` | The names of the files of `--rules` that were used |

Without `--show-paths` these lists have the same short codes as the rest of the inventory, and no names. The JSON report has the same in `coverage`, `listed_files_only`, `calls_left_out`, `lists_left_out` and `rule_files`.

In the inventory, `classicalSecurityLevel` and `nistQuantumSecurityLevel` come from NIST IR 8547 and SP 800-57 Part 1, and identifiers (OIDs) from the RFC or the register that names them. The sources are beside each value in [`cbom/methods.go`](../cbom/methods.go). A value is left out when the code does not show the size, or when more than one identifier fits. Entries with the property `quantum-check:partOf` are the signature method and the public key of a certificate, and not findings of their own.

Each finding of a code check also has a `match_key`, a SHA-256 hash of its file path, its method and the words of its line, or of its package name in a dependency file, and a `replace_with` suggestion when there is one. SARIF results carry the key as the partial fingerprint `quantumCheck/v1`, followed by the kind of finding and by `:1`, `:2` and so on, which tell identical lines of one file apart. The key does not have the size of a key, because that can stand in another line. `--baseline` and `quantum-check diff` look at the size beside it. SARIF results also have a `baselineState` of `new` or `unchanged` when a baseline was given, and the run property `quantum-check/at-risk`, which counts the results that can stop a job.

## Required input

Choose an explicit readable source root or a supported public website target. An absent or inaccessible root gives no authority to select a different directory. A website check needs explicit authorization. A missing or invalid certificate trust store cannot be replaced with unchecked TLS. The internal JavaScript worker requires valid private framing and process budgets because guessing at malformed frames could desynchronize requests and evidence.

Use the CLI help to correct command grammar. Choose text or JSON explicitly if you set a report format. If you supply a source revision or an approved scope digest, correct invalid values before running again. Silently replacing these inputs would change how consumers read the report or which evidence it describes.
