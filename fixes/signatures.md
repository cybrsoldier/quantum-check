# Signatures and certificates: what to do now and what can wait

**Needs:** OpenSSL 3.5 or newer for the commands with ML-DSA.

## Change

A signature protects from the moment someone checks it. A recording of today does not help an attacker later, so key exchange comes first. Signatures that must hold for many years come next.

| What you sign | Now |
| --- | --- |
| A certificate with a SHA-1 signature or an RSA key below 2048 bits | Replace it soon, with SHA-256 and RSA 3072 or P-384 |
| The certificate of a public website | Nothing to buy yet. The rules for public TLS certificates allow only RSA and elliptic curves today. Browsers and certificate authorities plan a new kind, Merkle Tree Certificates, from 2027 on. Make renewal automatic now: a certificate may last 200 days today, 100 days from 15 March 2027 and 47 days from 15 March 2029 |
| Certificates inside your own company | ML-DSA is possible where every program on both sides knows it. Try it apart from the live system first |
| Software, firmware and documents that must be trusted for many years | Plan ML-DSA or SLH-DSA beside the signature of today |
| Software or firmware that you already sign with LMS or XMSS | Keep it if one system does all the signing and counts every signature. Each signature uses up a part of the key, and a part that signs twice can let others forge signatures. NIST asks that the key stays inside a hardware module. Never copy it or restore it from a backup to sign again. For anything else, take ML-DSA or SLH-DSA |
| Short lived things, such as login tokens | Write down where they are made and checked. Wait until your library and your partners have the new method |

A second signature beside the old one breaks nothing: old programs go on with the old one, and new programs check both. This makes one for a file:

```sh
openssl genpkey -algorithm ML-DSA-65 -out sign.key
openssl pkey -in sign.key -pubout -out sign.pub
openssl pkeyutl -sign -inkey sign.key -rawin -in release.tar.gz -out release.tar.gz.sig
```

Keep `sign.key` as safe as your key of today, and publish `sign.pub` where people already trust you.

## Test

```sh
openssl pkeyutl -verify -pubin -inkey sign.pub -rawin -in release.tar.gz -sigfile release.tar.gz.sig
```

It must print `Signature Verified Successfully`. Change one byte of the file and it must fail. The new signature is larger, about 3,300 bytes for ML-DSA-65, so check the size limits of the place that stores it.

## Undo

The old signature was never removed, so stop publishing the second one. For a certificate, keep the old key and certificate until the new one works.

## Sources

Read on 20 December 2026.

- [CA/Browser Forum: rules for public TLS certificates](https://cabforum.org/working-groups/server/baseline-requirements/requirements/)
- [Chrome: the plan for certificates](https://security.googleblog.com/2026/02/cultivating-robust-and-efficient.html)
- [Let's Encrypt: post quantum certificates](https://letsencrypt.org/2026/06/03/pq-certs)
- [RFC 9881: ML-DSA in certificates](https://www.rfc-editor.org/rfc/rfc9881.html)
- [NIST FIPS 204: ML-DSA](https://csrc.nist.gov/pubs/fips/204/final)
- [NIST SP 800-208: LMS and XMSS](https://csrc.nist.gov/pubs/sp/800/208/final), read on 22 December 2026
- [OpenSSL: pkeyutl](https://docs.openssl.org/3.5/man1/openssl-pkeyutl/)
