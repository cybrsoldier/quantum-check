# Third party notices

| Material | Version and use | Terms |
| --- | --- | --- |
| [Go standard library](https://go.dev/LICENSE) | Go 1.27.5 build and TLS implementation | [BSD 3-Clause](licenses/go.txt) |
| [tdewolff/parse](https://github.com/tdewolff/parse/tree/v2.25.0) | v2.25.0 JavaScript AST parser | [MIT](licenses/tdewolff-parse.txt) |
| [santhosh-tekuri/jsonschema](https://github.com/santhosh-tekuri/jsonschema/tree/v6.0.3) | v6.0.3 offline JSON Schema validation | [Apache 2.0](licenses/santhosh-tekuri-jsonschema.txt) |
| [Go x/text](https://pkg.go.dev/golang.org/x/text@v0.45.0) | v0.45.0, validator dependency | [BSD 3-Clause](licenses/golang-text.txt) |
| [breml/rootcerts](https://github.com/breml/rootcerts/tree/v0.3.9) | v0.3.9 Mozilla roots package | [BSD 2-Clause](licenses/breml-rootcerts.txt) |
| Mozilla root certificate data | Embedded public CA certificate data distributed by rootcerts v0.3.9 | [MPL 2.0](licenses/mozilla-root-certificates.txt); source in [rootcerts embedded data](https://github.com/breml/rootcerts/blob/v0.3.9/embedded/data.go) |
| [CycloneDX specifications](https://github.com/CycloneDX/specification/tree/1.7/schema) | Published 1.7 JSON Schema, including its referenced definitions, shipped verbatim; [pinned SHA-256](cbom/schema/SHA256SUMS) | Apache 2.0 as identified in the schema source. CycloneDX is the OWASP project name. |
| [Post-quantum questions to ask your vendors](https://www.cyber.gov.au/business-government/secure-design/quantum/post-quantum-questions-to-ask-your-vendors) | The questions of ASD, CISA and NSA, shortened and in our own words, in the audit report | CC BY 4.0 |

Module versions and integrity sums are recorded in [go.mod](go.mod) and [go.sum](go.sum). The parser test module resolved by Go is used in upstream development and absent from the shipped binary.
