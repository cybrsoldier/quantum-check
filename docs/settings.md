# Quantum Check settings

Set budgets on each CLI command before the folder or site. A malformed or out of range budget prints a diagnostic to standard error and uses the default. Report output remains on standard output. A scan that runs out of time or runs into another coverage limit reports the affected scope as incomplete.

| Setting | Default | What it controls | Who it affects |
| --- | --- | --- | --- |
| `--timeout` | 15 seconds | Overall scan time. In web mode the same budget applies to DNS and both handshakes. | Local code and website checks |
| `--max-entries` | 20,000 | Directory entries examined. A directory can be skipped when its contents cannot be enumerated within the budget. | Local code checks |
| `--max-file-bytes` | 8 MiB | Maximum bytes for one selected input. It also bounds JavaScript worker requests. | Local code checks |
| `--max-total-bytes` | 128 MiB | Maximum bytes read across the source check. | Local code checks |
| `--max-site-probe-bytes` | 64 KiB | Initial search for a supported TLS or SSH directive in a site file. Zero selects the default. | Local code checks covering site configuration |
| `--max-depth` | 40 | Maximum directory depth below the selected root. | Local code checks |
| `--max-findings` | 10,000 | Observations retained across a scan. It also bounds findings per JavaScript worker response. | Local code checks |
| `--javascript-file-timeout` | 5 seconds | Time allowed per supervised JavaScript file within the overall scan deadline. Zero selects the default. | Local code checks with JavaScript input |
| `--show-paths` | Off | Include eligible relative source paths in local reports and CBOM exports. | Local code checks |
| `--expiry-days` | 30 | A certificate that ends within this many days is noted in the report. The result of the finding does not change. | Local code and website checks |
| `--sarif` | Off | Save the at-risk findings and the noted certificates to a new SARIF 2.1.0 file. Turns on `--show-paths`, because the format needs file names. | Local code checks |
| `--baseline` | Off | An earlier JSON report. Findings whose `match_key` is in it are marked `"new": false` and do not change the exit code. A baseline that cannot be read gives a warning, and then every finding counts. | Local code checks |
| `--include-tests` | Off | Count findings in test code and example folders, which are otherwise listed under not counted. | Local code checks |
| `--include-vendored` | Off | Count findings in copied library folders, such as `vendor` and `third_party`. | Local code checks |
| `--interrupt-cleanup-timeout` | 50 milliseconds | How long the second interrupt waits for best effort removal of an unfinished temporary CBOM before forced exit. | Local code and website checks writing a CBOM |

## Fixed checks and representation limits

| Control | Bound and reason | Who it affects |
| --- | --- | --- |
| Private JavaScript worker frame | The request uses the configured source byte and findings budgets. The response has 256 bytes for the envelope and 512 bytes per possible finding, with an integer overflow check. This bounds allocation from an untrusted worker and validates a fixed evidence format. Configuring source or findings budgets already scales the allowed response. | Local code CLI and internal worker |
| PEM and OpenSSH label inspection | Inspection of the first marker or label is bounded at 64 bytes before deciding whether the scanner can consume the remaining public data. All recognized labels fit. Reading a longer unrecognized header could consume data outside the supported metadata scope. | Local code checks on certificate and key inputs |
| DER length representation | The reader supports up to four bytes of extended length for supported containers, a range larger than the default input budget. Changing the accepted representation requires a review of the parser. | Local code checks on DER and PKCS#12 inputs |
| Public hostname grammar and destination | The 63 character label and 253 character full name bounds follow the supported DNS representation. Explicit authorization, public DNS answers, pinned address, HTTPS and port 443 keep the check to the site you named. | Website checks and programs that use the website engine |
| TLS evidence profiles | Two handshakes at one pinned address test the named hybrid and classical comparison profiles. The profiles have fixed meanings in reports. The embedded public trust store, hostname verification and TLS versions define what can count as verified. | Website checks and programs that use the website engine |
| Source path locators | `--show-paths` displays conventional relative paths of up to 240 bytes and excludes recognized sensitive names. Other file locators use an opaque hash, which limits source names and raw path text retained in evidence. | Local code checks producing reports or CBOM exports |
| Declared dependency versions | Up to 70 bytes of bounded numeric versions, approved prerelease markers and version ranges can appear as declaration evidence. This keeps export limited to structured metadata. Registry tags, remote references, paths and build metadata stay out of reports. | Local code checks and consumers of their evidence |
| CBOM output | CycloneDX 1.7 validation and local schemas keep the evidence interoperable and offline. The destination must be a new file to protect existing evidence. | Local callers exporting a CBOM |
| SARIF output | Levels are warning or note, and severities are below 7, so GitHub code scanning does not stop a change with its default settings. The destination must be a new file. | Local callers saving a SARIF file and users of the GitHub Action |
| Ignore file and marks | `.quantum-check-ignore` is read up to `--max-file-bytes`, and a line of more than 64 KiB ends the reading with a note. A reason is kept up to 200 characters, printable characters only. Patterns starting with `!` are not supported. These keep the report readable and the matching simple. | Local code checks |
| Small RSA keys | Below 2048 bits, following NIST SP 800-131A. The size of a key is read from certificates and public key files, and from source code where the call gives it as a plain number. | Local code checks on certificate and key inputs |

## Findings that do not count

A finding that does not count stays in the text and JSON reports, which say why. SARIF has the `at_risk` findings and the noted certificates, and marks those that do not count as suppressed. It does not change the exit code, the next steps or the at-risk count of the GitHub Action. The CBOM is an inventory, so it lists every finding and does not mark which ones count. A file in such a folder that could not be read is still a gap in coverage, which gives exit code 2.

| Kind | How it is found | JSON fields | In SARIF |
| --- | --- | --- | --- |
| Test code | A folder named `test`, `tests`, `__tests__`, `testdata`, `fixtures` or `spec` at any depth, a .NET test project folder such as `MyApp.Tests` or `MyApp.UnitTests`, or a file such as `keys_test.go`, `test_keys.py`, `keys_test.py`, `login.test.ts` or `login.spec.js` | `"context": "test"` | Suppressed, kind `external` |
| Examples | A folder named `examples`, `example` or `samples` | `"context": "example"` | Suppressed, kind `external` |
| Copied libraries | A folder named `vendor`, `third_party` or `third-party` | `"context": "vendored"` | Suppressed, kind `external` |
| Marked in the code | `quantum-check: ignore` in a comment on the line, or on a line with only a comment just above it, in source code and server settings. Text after a further colon is the reason. Comments inside JSX are not read, and findings in dependency files have no line to mark, so use the ignore file there | `"ignored": true`, `"ignored_by": "comment"`, `"ignore_reason"` | Suppressed, kind `inSource` |
| Marked by the code | A Python `hashlib` call with `usedforsecurity=False`. The result stays `unknown` | `"ignored": true`, `"ignored_by": "code"`, `"ignore_reason"` | Not in it, because the result is `unknown` |
| Listed in `.quantum-check-ignore` | A pattern in that file at the top of the checked folder | `"ignored": true`, `"ignored_by": "file"`, `"ignore_reason"` | Suppressed, kind `external` |

The first folder from the top decides, so `vendor/x/tests` is a copied library. Folder names below `src/main` say nothing, because that is the product. In Java, Kotlin, Scala and Groovy files, neither do the folders after `com`, `org`, `net` or `io`, which are package names as in `com/example/app`. Files in these languages are test code in `src/test`, and in other sets of test sources such as `src/testFixtures/java` and `src/androidTest/kotlin`. The folder you check is not part of the path, so checking `examples/shop` itself counts everything in it.

Each finding of a code check also has a `match_key`, a SHA-256 hash of its file path, its method and the words of its line, or of its package name in a dependency file, and a `replace_with` suggestion when there is one. SARIF results carry the key as the partial fingerprint `quantumCheck/v1`, followed by the kind of finding and by `:1`, `:2` and so on, which tell identical lines of one file apart, a `baselineState` of `new` or `unchanged` when a baseline was given, and the run property `quantum-check/at-risk`, which counts the results that can stop a job.

## Required input

Choose an explicit readable source root or a supported public website target. An absent or inaccessible root gives no authority to select a different directory. A website check needs explicit authorization. A missing or invalid certificate trust store cannot be replaced with unchecked TLS. The internal JavaScript worker requires valid private framing and process budgets because guessing at malformed frames could desynchronize requests and evidence.

Use the CLI help to correct command grammar. Choose text or JSON explicitly if you set a report format. If you supply a source revision or an approved scope digest, correct invalid values before running again. Silently replacing these inputs would change how consumers read the report or which evidence it describes.
