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
| Small RSA keys | Below 2048 bits, following NIST SP 800-131A. The size of a public key is read from certificates and public key files, and not from source code. | Local code checks on certificate and key inputs |

## Required input

Choose an explicit readable source root or a supported public website target. An absent or inaccessible root gives no authority to select a different directory. A website check needs explicit authorization. A missing or invalid certificate trust store cannot be replaced with unchecked TLS. The internal JavaScript worker requires valid private framing and process budgets because guessing at malformed frames could desynchronize requests and evidence.

Use the CLI help to correct command grammar. Choose text or JSON explicitly if you set a report format. If you supply a source revision or an approved scope digest, correct invalid values before running again. Silently replacing these inputs would change how consumers read the report or which evidence it describes.
