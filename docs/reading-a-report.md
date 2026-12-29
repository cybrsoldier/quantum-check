# How to read a report

The [README](../README.md#read-your-report) shows a whole report and its four main words. Here is all of it.

## Every word

| Word | What it means | What to do |
| --- | --- | --- |
| 🟢 `ready` | A server used or offered a method made to resist quantum computers. Only checks of servers, connections and programs give this, so it is empty for code | Nothing today. Check again after changes |
| 🔴 `weak today` | It can be broken without a quantum computer, such as TLS 1.1 or an RSA key below 2048 bits | Change it soon |
| 🟠 `at risk from quantum` | A large quantum computer could break it, such as RSA or an elliptic curve | Put it on your list to change |
| 🔵 `new_method` | Your code or settings name a post quantum method, such as ML-KEM, ML-DSA, SLH-DSA, LMS or XMSS | Check on the running system that it is really in use. For LMS and XMSS, also check that the program that signs never uses a part of its key twice |
| ⚪ `unknown` | Something was found, but the tool cannot tell if it is a risk | Ask someone who knows that code |
| `named, not seen in use` | A list, a setting or a comparison names a method, such as `ssh-rsa`. Nothing shows that it is used, so it does not count | Nothing, unless you know that it is used |
| `also used, for a full inventory` | A call to a method such as AES or SHA-256. It is there so that your list is full, and it does not count | Nothing |
| `used, but the method is not clear from the code` | A call that signs, encrypts or reads a key, where only the key or a value says which method it is. It does not count. Some calls of this kind were `unknown` in earlier versions, such as `Signature.getInstance(name)`. They still are, and they count | For a full list, find out which keys or names this place is given |
| `not counted` | Findings in tests, examples and copied libraries, and those you marked as checked | Nothing, unless one is used for real |

## What counts

- In the JSON report, `weak today` and `at risk from quantum` are both `at_risk`. The field `risks` says which one it is, and it can be both: a small RSA key is weak today and at risk from quantum.
- When a file also uses the name of a method for something else, the finding is `unknown`. An RSA key in a file is `weak today` when it is below 2048 bits.
- Findings in folders such as `test`, `tests`, `examples` and `vendor`, and in files such as `keys_test.go` or `login.test.ts`, are **not counted**. The same goes for the parts of a Rust file that only a test has, after `#[cfg(test)]` or `#[test]`, and for a file that such a part brings in, as `#[cfg(test)] mod checks;` does with `checks.rs`. Also not counted are findings you [marked as checked](using.md#mark-a-finding-you-have-checked), and Python hashes such as `hashlib.md5(data, usedforsecurity=False)`, because the code itself says they are not for security.
- What is not counted is still in the text and JSON reports. It does not change the exit code, the next steps or the GitHub Action's result. `--include-tests` and `--include-vendored` count the ones in tests, examples and copied libraries again. A file in such a folder that could not be read is still a gap in what was checked.
- The next steps come in the order we suggest, and only those that fit your findings are there.

## Which calls lead to a finding

When a function of your own calls cryptography, the finding is at that place, and the calls of your function stand below it:

- `Called from partners.py:3` means that the code there uses this place.
- `With 1024 bits when called from partners.py:3` means that the size comes from there too. Another call can give another size, and then it has a finding of its own.

To change such a finding, start with the calls. When only one of them gives a weak size, only that one has to change. [Functions of your own](using.md#functions-of-your-own) says what is followed.

## The suggested replacement

It is a starting point, not a decision. It comes from the NIST standards FIPS 203 (ML-KEM) and FIPS 204 (ML-DSA). For signatures that must last many years, such as on firmware, SLH-DSA (FIPS 205) is worth a look too. [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final) explains the official plan for moving to the new methods. It does not know your system, your partners or the rules you must follow.

## What would the bookshop do with its list?

[Pebble Books](../examples/pebble-books) is the made up shop from the README.

| Finding | What it means for the shop | A sensible next step |
| --- | --- | --- |
| `legacy TLS` in `nginx.conf` | The server may still accept TLS 1.1, an old way to connect | Remove it from the settings and test |
| `RSA` in `login.js` | The login uses a classic key | Write down what the key protects and plan its change |
| `RSA` in `receipts.py` | Python code makes an RSA key that signs receipts | Ask how long a receipt must stay valid, then plan its change |
| `MD5` in `login.js` | An old method, but here it only names a picture | Write the reason in a comment beside it. Then the next check does not ask again |
| `SHA-256` in `checksum.go` | A common method used to name backup files | Nothing. It is there so that the list is full |
| `TLS` in `nginx.conf`, twice | The settings allow TLS 1.2 and TLS 1.3, which is good. Both are only there so that the list is full | Nothing. To see what the live site does, use `quantum-check web` |

`quantum-check plan` makes three tasks and one question from this list. The [quick start](quick-start.md) goes through them.

## Names in a report

File names are hidden unless you add `--show-paths`. Then a report still has a short code, such as `file-258ea1365593d3fd`, for a name that suggests a secret, such as `server.key`, and for a path with characters that have a meaning in a web page or a table, such as `<`, `|` or a comma. Spaces, brackets and letters of every language are shown. The `match_key` of a finding is a hash, so it does not show the file name or the line either. Someone who could guess a whole line could test the guess against it, which is one more reason to keep reports private.
