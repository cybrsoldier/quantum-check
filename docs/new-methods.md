# Are ML-KEM and ML-DSA still safe?

**Yes, as far as anyone knows today. Keep moving to them, and make sure you can change a method again later.**

ML-KEM and ML-DSA are the main standards for post quantum cryptography. ML-KEM is for key exchange, ML-DSA is for signatures. Both rest on the same kind of mathematics, called module lattices.

## What happened in November 2026

Anthropic, an AI company, published a new way for a quantum computer to attack problems of this kind. A group of 21 cryptographers looked at it and wrote on 30 November 2026:

- **It does not break ML-KEM or ML-DSA.** Against the standards it needs far more work than the attacks that were known before, and those were already far out of reach.
- **It needs a large quantum computer.** Anthropic says it found no better attack for the computers of today.
- **It will probably get better.** Nobody knows yet if that will ever matter for the standards.

NIST looked at the research of the last months too, and wrote on 30 December 2026 that it stays confident in its new standards. On the same day it [moved the dates for the end of the old methods forward](nist-dates.md).

RSA and elliptic curves are in a much weaker place. A quantum computer could break them with far less work, so waiting is the bigger risk.

## What to do

1. **Go on with the change.** The group says so too. Key exchange comes first, because someone can record it today and read it later.
2. **Use a hybrid for key exchange.** `X25519MLKEM768` joins an older method with ML-KEM. An attacker then has to break both. It is a published internet standard for TLS 1.3 since August 2026.
3. **Take the higher level where you can.** The group advises the highest level that each use can carry. That is ML-KEM-1024 and ML-DSA-87. They need more space, so test them first. The NCSC in the United Kingdom recommends ML-KEM-768 and ML-DSA-65 for most uses.
4. **For signatures that must hold for many years, look at SLH-DSA.** It is a NIST standard that rests on hash functions, not on lattices. Its signatures are larger and slower to make.
5. **Keep the method in one place.** A setting or one function of your own is easy to change. Fifty copies of a name are not. This is called crypto agility.
6. **Keep your list up to date.** If the advice changes one day, you will want to know where you use ML-KEM and ML-DSA too.

NIST has also chosen HQC as a second method for key exchange. It rests on different mathematics. It is not a finished standard yet, so do not build on it now.

## How Quantum Check helps

- It lists the new methods in your code beside the old ones, so you know where both are.
- It suggests a new method for each old one. Take a higher level when your system can carry it.
- It says `unknown` for a new method in code, because it cannot see if that code runs.

We will change this page when the advice changes.

## Sources

Read on 24 December 2026, and the second one on 1 January 2027.

- [Cryptography Incident Review Group: first look at the results on lattices](https://cirg.org/statements/1/)
- [NIST: why the dates moved](https://csrc.nist.gov/News/2026/accelerating-cryptographic-algorithm-transition)
- [NCSC: getting ready for post quantum cryptography](https://www.ncsc.gov.uk/whitepaper/next-steps-preparing-for-post-quantum-cryptography)
- [RFC 10024: hybrid key exchange for TLS 1.3](https://www.rfc-editor.org/rfc/rfc10024.html)
- [NIST: post quantum cryptography](https://csrc.nist.gov/projects/post-quantum-cryptography), with FIPS 203 for ML-KEM, FIPS 204 for ML-DSA, FIPS 205 for SLH-DSA and the choice of HQC
