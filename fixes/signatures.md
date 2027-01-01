# Signatures and certificates: what to do now and what can wait

**Needs:** OpenSSL 3.5 or newer for the commands with ML-DSA.

## Change

A signature protects from the moment someone checks it. A recording of today does not help an attacker later, so key exchange comes first. Signatures that must hold for many years come next.

**Begin with P-256 and Ed25519.** The rules of NIST for federal agencies in the United States advise against elliptic curves below 384 bits since December 2026, and do not allow them for new signatures after 2027. RSA and P-384 have time until the end of 2028 before NIST advises against them. Where the other side cannot read ML-DSA yet, P-384 is a step in between. DSA is not allowed for new signatures any more, so change it first.

| What you sign | Now |
| --- | --- |
| A certificate with a SHA-1 signature or an RSA key below 2048 bits | Replace it soon, with SHA-256 and RSA 3072 or P-384 |
| The certificate of a public website | Nothing to buy yet. The rules for public TLS certificates allow only RSA and elliptic curves today. Browsers and certificate authorities plan a new kind, Merkle Tree Certificates, from 2027 on. Make renewal automatic now: a certificate may last 200 days today, 100 days from 15 March 2027 and 47 days from 15 March 2029 |
| Certificates inside your own company | ML-DSA is possible where every program on both sides knows it. Try it apart from the live system first |
| Software, firmware and documents that must be trusted for many years | Plan ML-DSA or SLH-DSA beside the signature of today |
| Software or firmware that you already sign with LMS or XMSS | Keep it if one system does all the signing and counts every signature. Each signature uses up a part of the key, and a part that signs twice can let others forge signatures. NIST asks that the key stays inside a hardware module. Never copy it or restore it from a backup to sign again. For anything else, take ML-DSA or SLH-DSA |
| Smart contracts and wallets on a blockchain | Nothing to swap yet, because the chain decides which signatures it can check. Ethereum has only drafts for ML-DSA today (EIP-8051 and EIP-8355). Write down which contracts check signatures themselves. In a new contract, keep that check in a part that can be replaced: let the account check it (ERC-1271), or a verifier contract (ERC-7913). Decide who may replace it, because that person could let a false signature pass |
| Short lived things, such as login tokens | Write down where they are made and checked. Change them when your library and your partners have the new method. Where the rules of NIST apply, `ES256` and `EdDSA` with Ed25519 cannot wait longer than 2027, and `ES384` is a step in between |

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
- [NIST: cryptographic algorithm transitions](https://csrc.nist.gov/projects/crypto-transitions/timelines), read on 1 January 2027
- [NIST FIPS 204: ML-DSA](https://csrc.nist.gov/pubs/fips/204/final)
- [NIST SP 800-208: LMS and XMSS](https://csrc.nist.gov/pubs/sp/800/208/final), read on 22 December 2026
- [EIP-8051](https://eips.ethereum.org/EIPS/eip-8051) and [EIP-8355](https://eips.ethereum.org/EIPS/eip-8355): drafts for ML-DSA on Ethereum, read on 22 December 2026
- [ERC-1271](https://eips.ethereum.org/EIPS/eip-1271): signatures of accounts that are contracts, and [ERC-7913](https://eips.ethereum.org/EIPS/eip-7913): verifier contracts, read on 22 December 2026
- [OpenSSL: pkeyutl](https://docs.openssl.org/3.5/man1/openssl-pkeyutl/)
