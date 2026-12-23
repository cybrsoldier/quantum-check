# Rust: post quantum key exchange in TLS, and ML-KEM for your own data

**Needs:** rustls 0.23.48 or newer with `aws-lc-rs`, which needs a C compiler to build. For programs that use the crate `openssl`, or `native-tls` on Linux, OpenSSL 3.5 or newer.

## Change

Commit or copy `Cargo.toml` and `Cargo.lock` first, so that you can go back.

**TLS.** See which library your program uses. Each command shows who brings it in, or says that nothing matches:

```sh
cargo tree --target all -i rustls
cargo tree --target all -i ring
cargo tree --target all -i native-tls
cargo tree --target all -i openssl
```

If cargo says `ambiguous`, there are two versions. Repeat the command with each name that it shows, such as `rustls@0.21.12`.

| Your program uses | What to do |
| --- | --- |
| `rustls` 0.23 with `aws-lc-rs`, its default | Bring it to 0.23.48 or newer with `cargo update -p rustls`. It then prefers `X25519MLKEM768` by itself, for servers and clients. Versions 0.23.27 to 0.23.47 do so only with the feature `prefer-post-quantum`, and crates such as `reqwest` do not turn it on |
| `rustls` 0.22 or older | It does not have the new method. Move the crate that brings it in to a version with `rustls` 0.23. In `actix-web`, that is the feature `rustls-0_23` |
| `rustls` with `ring` | `ring` does not have the new method. Change to `aws-lc-rs`, see below |
| `openssl`, or a client with `native-tls` on Linux | With OpenSSL 3.5 or newer, it offers the new method by itself. See below which OpenSSL counts |
| A server with `native-tls` on Linux | Its `TlsAcceptor` has no TLS 1.3, so the new method is not possible. Use `rustls` |
| `native-tls` on a Mac | It has no TLS 1.3 there. Use `rustls` |
| `native-tls` on Windows | Bring it to 0.2.16 or newer. Then the TLS of Windows decides, and `quantum-check fix csharp` shows how to look at its list. `rustls` does not depend on it |

`reqwest` uses `rustls` with `aws-lc-rs` from 0.13 on, and `native-tls` before that, unless you chose another one. The step from 0.12 to 0.13 also changes names of features and other defaults, so read its list of changes first.

**From `ring` to `aws-lc-rs`, in a program.** In the lines for `rustls` and `tokio-rustls` in `Cargo.toml`, write `aws-lc-rs` where `ring` stands in the list of features. If only other crates bring `rustls` in, add it yourself:

```toml
rustls = "0.23.48"
```

Often another crate still turns `ring` on. Then `rustls` has both, does not know which one to take, and stops the program with "Could not automatically determine the process-level CryptoProvider". So choose it as the first thing in `main`:

```rust
rustls::crypto::aws_lc_rs::default_provider()
    .install_default()
    .expect("another provider was chosen before");
```

From 0.23.49 on, `rustls` warns about `ClientConfig::builder()` and `ServerConfig::builder()` in your own code. If your build stops at warnings, use `builder_with_provider`, which names the choice directly.

`ureq` 3.0 to 3.5 and `reqwest` 0.12 with `rustls` follow the choice in `main` too. Some crates choose by themselves, so change them in `Cargo.toml`:

| Crate | Change |
| --- | --- |
| `quinn` | `default-features = false`, then the feature `rustls-aws-lc-rs` and those of its default features that you need, without `rustls-ring` |
| `sqlx` | The feature `tls-rustls-aws-lc-rs` in place of `tls-rustls` or one with `ring` in its name |
| `tonic` | The feature `tls-aws-lc` in place of `tls-ring` |
| `ureq` 2 | Move to 3.6 or newer, which uses `aws-lc-rs` |

**In a library,** choose nothing. Take `rustls` with `default-features = false`, turn on neither of the two, and let the program choose. Otherwise a program that uses your library can stop at its start.

**Which OpenSSL counts.** The one on the computer or in the container where the program runs, not where you build it. `openssl version` shows it. With the feature `vendored`, it is built into your program, and `cargo tree --target all -i openssl-src` shows its version after the `+`.

Then look for these, because they can turn the method off:

1. TLS 1.2 as the only or the highest version. The new key exchange needs TLS 1.3. In `rustls` it is `with_protocol_versions(&[&rustls::version::TLS12])`, in `reqwest` `tls_version_max` or the older `max_tls_version`, in `native-tls` `max_protocol_version`, in `openssl` `set_max_proto_version` or `SslOptions::NO_TLSV1_3`.
2. `SslAcceptor::mozilla_intermediate` and `SslAcceptor::mozilla_modern` in `openssl`. Both turn TLS 1.3 off. Take `mozilla_intermediate_v5`. It no longer lets in programs that know only TLS 1.0 or 1.1. `mozilla_modern_v5` lets in only those with TLS 1.3.
3. A list of your own: `kx_groups` in a `CryptoProvider` of `rustls`, `set_groups_list` or `set_tmp_ecdh` in `openssl`. Remove it. If you need a list, put `X25519MLKEM768` first. In `openssl`, write a `/` after it, as in `X25519MLKEM768/X25519:P-256:P-384`. With a `:` there, a server can take the old method although both sides know the new one. An OpenSSL before 3.5 does not know the name and gives an error.
4. For `openssl` and `native-tls` on Linux, a line with `Groups`, `Curves` or `MaxProtocol` in the settings file of OpenSSL. `openssl version -d` shows its folder.

For `openssl` and `native-tls`: on Red Hat 9, AlmaLinux 9 and Rocky Linux 9, the crypto policy of the system leaves the new key exchange out, also with OpenSSL 3.5. `update-crypto-policies --show` tells the policy. As root, set the same one with `:PQ` after it, such as `update-crypto-policies --set DEFAULT:PQ`, and restart the computer. This changes every program that follows the policy.

If your program stands behind nginx or a load balancer, the key exchange with visitors happens there.

This protects what someone records today and wants to read later. The certificate stays as it is. When the other side does not know the new method, the connection normally still works, with the old key exchange. A few old servers and firewalls fail because the first message is larger, so test the ones that you depend on.

**Your own data.** This makes keys and agrees on a secret with `aws-lc-rs`:

```rust
use aws_lc_rs::kem::{Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_768};

let mine = DecapsulationKey::generate(&ML_KEM_768)?;
let public = mine.encapsulation_key()?.key_bytes()?;
let for_others = EncapsulationKey::new(&ML_KEM_768, public.as_ref())?;
let (ciphertext, secret) = for_others.encapsulate()?;
let same = mine.decapsulate(Ciphertext::from(ciphertext.as_ref()))?;
```

Use ML-KEM together with an elliptic curve, as TLS does, and do not invent the way to join them. Ask someone who knows cryptography to look at it. The crate `ml-kem` has the method too, but its own page says that nobody independent has checked it yet. For signatures, `aws-lc-rs` has ML-DSA. See `quantum-check fix signatures`.

## Test

These tests need the program `openssl` 3.5 or newer.

**A server of your own,** with its name and port:

```sh
openssl s_client -connect localhost:8443 -groups X25519MLKEM768 < /dev/null
```

It works when the answer has `Negotiated TLS1.3 group: X25519MLKEM768`. Any other answer, such as `handshake failure` or `TLSv1.2`, means that the server does not take it.

**A program that calls others.** In a new, empty folder, start a server with a throwaway certificate. It takes the new key exchange and the old ones:

```sh
openssl req -x509 -newkey rsa:2048 -nodes -keyout test.key -out test.crt -subj /CN=localhost -addext subjectAltName=DNS:localhost -addext basicConstraints=critical,CA:FALSE -addext extendedKeyUsage=serverAuth -days 1
openssl s_server -accept 8443 -cert test.crt -key test.key -groups X25519MLKEM768:X25519:P-256:P-384
```

Let your program call `https://localhost:8443`, and let it trust `test.crt` for this test only. In `reqwest` 0.13 that is `tls_certs_only`, in `rustls` the `RootCertStore`. The program then waits for an answer that never comes, so stop it. The window of the server shows what it offered:

| Line that starts with `Supported groups:` | Meaning |
| --- | --- |
| `X25519MLKEM768` is first | Your program prefers the new method |
| `X25519MLKEM768` is there, but not first | Many servers will still take the old one. Your `rustls` is older than 0.23.48, or there is a list in your code |
| `X25519MLKEM768` is missing | It is not offered. Look at the list above |
| No such line, but an error with `alert` | Your program ended the connection, most often because it does not trust this `test.crt` |

Remove the folder after it.

**In your own tests,** if your code makes a `ClientConfig` or `ServerConfig` of `rustls`. Here `my_tls_config` stands for your function that makes it:

```rust
#[test]
fn prefers_the_new_key_exchange() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let config = my_tls_config();
    let first = config.crypto_provider().kx_groups[0].name();
    assert_eq!(first, rustls::NamedGroup::X25519MLKEM768);
}
```

This test needs no network, but it does not see a limit to TLS 1.2. In a running program, `negotiated_key_exchange_group` of a connection tells what both sides took.

## Undo

Put the old `Cargo.toml`, the old `Cargo.lock` and the old lines in your code back, and build again.

## Sources

Read on 23 December 2026.

- [rustls: its defaults, with X25519MLKEM768](https://docs.rs/rustls/latest/rustls/manual/_05_defaults/index.html)
- [rustls: releases](https://github.com/rustls/rustls/releases)
- [rustls: choosing the crypto provider](https://docs.rs/rustls/latest/rustls/crypto/struct.CryptoProvider.html)
- [aws-lc-rs: ML-KEM](https://docs.rs/aws-lc-rs/latest/aws_lc_rs/kem/index.html)
- [aws-lc-rs: what it needs to build](https://aws.github.io/aws-lc-rs/requirements/index.html), with more for old and ARM computers with Windows
- [reqwest: changes](https://github.com/seanmonstar/reqwest/blob/master/CHANGELOG.md)
- [ureq: rustls and its provider](https://docs.rs/ureq/latest/ureq/)
- [quinn](https://docs.rs/crate/quinn/latest/features), [sqlx](https://docs.rs/crate/sqlx/latest/features) and [tonic](https://docs.rs/crate/tonic/latest/features): their features
- [native-tls: versions of TLS](https://docs.rs/native-tls/latest/native_tls/enum.Protocol.html)
- [openssl: the presets of Mozilla](https://docs.rs/openssl/latest/openssl/ssl/struct.SslAcceptor.html)
- [OpenSSL: the settings file](https://docs.openssl.org/3.5/man5/config/)
- [ml-kem](https://docs.rs/ml-kem/latest/ml_kem/)
- [Red Hat 9: the groups of the crypto policy](https://gitlab.com/redhat-crypto/fedora-crypto-policies/-/blob/rhel9/tests/outputs/DEFAULT-opensslcnf.txt) and [how to change it](https://gitlab.com/redhat-crypto/fedora-crypto-policies/-/blob/rhel9/update-crypto-policies.8.txt)
