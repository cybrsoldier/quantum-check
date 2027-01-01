# What NIST's new dates mean for your code

**P-256 and Ed25519 come first now. RSA has more time, but also less than before.**

NIST is the standards body of the United States. On 30 December 2026 it published new dates for the end of older cryptography. They replace the ones that many plans still have, which were 2030 and 2035.

## The new dates

| Method | Advised against | Not allowed for new signatures and keys |
| --- | --- | --- |
| Elliptic curves below 384 bits, such as P-256, and Ed25519 | **Now** | **After 2027** |
| RSA and Diffie-Hellman from 2048 bits, P-384, P-521 and Ed448 | After 2028 | After 2032, as NIST plans it |
| Elliptic curves over binary fields, such as K-409 and B-571 | Now, also the large ones | After 2032, as NIST plans it |
| DSA, and RSA or Diffie-Hellman below 2048 bits | | Already |
| Diffie-Hellman with older parameters, such as the IKE groups 22 to 24, and RSA with PKCS #1 v1.5 padding for sending keys | | Already |
| SHA-1 where it protects something, such as in HMAC | Now | After 2030. For signatures already |

NIST calls these two steps "deprecated" and "disallowed". Three things stay possible after the end:

- Checking a signature from before, and reading data from before.
- An old method as one part of a hybrid, such as `X25519MLKEM768`, which joins it with ML-KEM.
- An old signature beside a new one, such as ML-DSA.

X25519 and secp256k1 are not in NIST's tables by name. Quantum Check puts them with the first group because of their size. In a hybrid, X25519 can stay. On a blockchain, the chain decides which signatures it can check, so a wallet has nothing to swap yet.

## Is something broken?

We found no public text that says so. NIST gives two reasons: progress with quantum computers, and new mathematics that AI companies in the United States found. Agencies of the United States wrote on 2 December 2026 that they see no immediate and widespread threat. On 30 December they asked companies to act with more urgency.

NIST also looked at the new standards again and stays confident in them. See [Are ML-KEM and ML-DSA still safe?](new-methods.md)

## Who has to follow this?

The rules are for federal agencies of the United States, and for products that are tested to the rules of NIST. Many others follow them, or have a contract that asks for it. Other countries have dates of their own. [Compare with official dates](using.md#compare-with-official-dates) shows some of them.

## What to do

1. **See what you have.** This lists your findings under each date. It is right from version 0.22.0 on, because older versions have the old dates:

   ```sh
   quantum-check code --show-paths --dates nist ./my-project
   ```

2. **Look for DSA, and for curves that are made for pairings,** such as BN254 and BLS12-381. The agencies ask to act on these at once. They also name the IKE groups 22 to 24, which Quantum Check does not look for in the settings of a VPN.
3. **Turn on the new key exchange.** Someone can record a connection today and open it later. The [guides](../fixes) show how for your server or language.
4. **Then plan P-256 and Ed25519.** Write down who signs with them, and who checks it. Move to ML-DSA where both sides can. Where they cannot yet, P-384 is a step in between. It is not advised against before the end of 2028.
5. **RSA comes after that.** Do not move from RSA to P-256 now.

What is weak today, such as an RSA key of 1024 bits, comes before all of this. `quantum-check plan` puts your findings into this order. See [Turn a report into tasks](using.md#turn-a-report-into-tasks).

The browser change of 15 March 2027 is another matter. It is about public certificate authorities with a P-256 key. `quantum-check fix p256` explains it.

## Sources

Read on 1 January 2027.

- [NIST: cryptographic algorithm transitions](https://csrc.nist.gov/projects/crypto-transitions), with [the tables](https://csrc.nist.gov/projects/crypto-transitions/timelines)
- [NIST: why the dates moved](https://csrc.nist.gov/News/2026/accelerating-cryptographic-algorithm-transition)
- [Statement of agencies of the United States, 30 December 2026](https://www.nist.gov/news-events/news/2026/12/usg-follow-joint-statement-post-quantum-cryptography)
- [Statement of 2 December 2026](https://www.whitehouse.gov/wp-content/uploads/2026/12/Encryption-Statement.pdf)
