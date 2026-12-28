# Rules for more libraries

Quantum Check knows the usual cryptographic libraries. If your code uses another one, such as a library of your own company, you can describe it in a small file. No programming is needed.

```sh
quantum-check rules test my-rules.json
quantum-check code --rules my-rules.json ./my-project
```

The first command runs the examples in the file. The second one checks a project with it. `--rules` can be given more than once, and it works with `quantum-check image` too.

## What a file looks like

[`examples/rules/acme-seal.json`](../examples/rules/acme-seal.json) is a complete file for an invented library. One rule of it:

```json
{
  "format": 1,
  "name": "acme-seal",
  "rules": [
    {
      "language": "python",
      "library": "acme_seal",
      "calls": ["acme_seal.keys.new_rsa"],
      "method": "RSA",
      "purpose": "key_generation",
      "result": "at_risk",
      "finds": ["from acme_seal import keys\nkey = keys.new_rsa(3072)\n"],
      "ignores": ["from other_seal import keys\nkey = keys.new_rsa(3072)\n"]
    }
  ]
}
```

| Field | What to write |
| --- | --- |
| `format` | `1` |
| `name` | The name of the file in reports, up to 80 letters, digits, spaces and `. _ @ / -` |
| `language` | `python`, `java`, `csharp`, `rust`, `go`, `javascript` or `typescript`. A rule for one of the last two is used for both, and a rule for `java` is used for Kotlin too. C, C++, PHP, Ruby, Swift and Solidity have no rules from a file yet |
| `library` | The name that the code imports, such as `acme_seal`, `com.acme.seal`, `Acme.Seal`, `example.com/seal` or `@acme/seal` |
| `calls` | The whole name of each call. It begins with the library. In Rust, `::` and `.` mean the same. For a call such as `new Signer()`, write the name of the class |
| `method` | One of the methods below |
| `purpose` | One of the purposes below |
| `result` | `at_risk` or `unknown`. A rule cannot call anything safe |
| `bits` | Only if the call always uses a key of this size |
| `finds` | At least one example that the rule must find |
| `ignores` | At least one example that looks similar and must not be found |

**Methods:** `RSA`, `RSA-PSS`, `DSA`, `DH`, `ECC`, `ECC P-256`, `ECC P-384`, `ECC P-521`, `ECC secp256k1`, `Ed25519`, `Ed448`, `X25519`, `X448`, `MD5`, `SHA-1`, `SHA-256`, `SHA-512`, `DES`, `3DES`, `RC4`, `AES`, and the new methods with or without their size, such as `ML-KEM-768`, `ML-DSA` and `SLH-DSA-SHA2-128s`. `LMS` and `XMSS` have no size here.

**Purposes:** `key_generation`, `key_loading`, `signature`, `key_establishment`, `encryption`, `hash` and `mac`. A purpose that the method does not have is an error.

Only `RSA`, `DSA`, `DH`, the elliptic curves, and `MD5` and `SHA-1` in a signature or a MAC can be `at_risk`. For all others write `unknown`.

## What a rule can and cannot do

- A call counts when the file imports the library and uses its name. The examples above show how. A method called on an object, as in `signer.sign()`, is not followed back to its class.
- A rule file is only data. It has no program code and no search patterns.
- The rules of Quantum Check come first. A file cannot change or switch off one of them, and cannot mark a finding as safe. The one exception is a call that is only listed for the inventory or does not name its method, or is a hash or an old cipher in Python or C#. There a rule of yours is used, because you know better what the call protects. A call that Quantum Check reports as a risk stays a risk.
- If two files describe the same call in different ways, the first one is used, with a note.
- A file that cannot be used gives a warning, and the check goes on without it.
- Every finding says which rule file it is from. In the JSON report that is the field `rule_source`, and in the inventory the property `quantum-check:ruleSource`.

A rule is only as good as the person who wrote it. Read a file from somebody else before you use it.
