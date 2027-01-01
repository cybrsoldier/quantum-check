# Small RSA keys: replace keys below 2048 bits

**Needs:** OpenSSL 1.1.1 or newer for the commands.

## Change

An RSA key below 2048 bits is weak today. Replace it soon, and do not wait for post quantum methods.

1. Find out where the key is used: a certificate, a signature, SSH or your own code.
2. Make a new key. 3072 bits is a good size for today:

   ```sh
   openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out new.key
   ```

   In code, change the number in the call, such as `1024` to `3072`.
3. For a certificate, ask for a new one with the new key, install it and have the old one revoked:

   ```sh
   openssl req -new -key new.key -subj /CN=www.example.com -addext subjectAltName=DNS:www.example.com -out new.csr
   ```

   Browsers read only the name in `subjectAltName`. Give all names there, separated by commas: `DNS:www.example.com,DNS:example.com`.

4. For SSH, `ssh-keygen -t ecdsa -b 384` makes a new key on P-384, as OpenSSH 10.7 does by itself. With OpenSSH 10.6 or newer on both sides, `ssh-keygen -t mldsa44-ed25519` makes a post quantum key. Add its public part on the servers first, then remove the old one.
5. Give the new public key to everyone who checks your signatures before you sign with it.

The same is true for DSA and Diffie-Hellman below 2048 bits, and for elliptic curves below 224 bits. In place of such a curve, take P-384. Do not make a new DSA key: NIST no longer allows DSA for new signatures. For Diffie-Hellman in TLS or SSH, use the defaults of a current version.

A larger RSA key helps today. A large quantum computer could still break it, so put this key on your list for ML-KEM or ML-DSA too. NIST moved its dates forward in December 2026: it advises against RSA of every size after 2028, and plans not to allow it after 2032. For elliptic curves below 384 bits, such as P-256, the end is 2027 already. So do not replace a small RSA key with P-256.

## Test

```sh
openssl pkey -in new.key -noout -text | head -1
```

The first line must say 3072 bits. Then connect, or check a signature, with the new key.

## Undo

Keep the old key until everything works with the new one, then delete it. Do not go back to it for new signatures.

## Sources

Read on 20 December 2026.

- [NIST: cryptographic algorithm transitions](https://csrc.nist.gov/projects/crypto-transitions/timelines), read on 1 January 2027
- [NIST FIPS 186-5: signatures](https://csrc.nist.gov/pubs/fips/186-5/final)
- [NIST: statement of 3 December 2026](https://www.nist.gov/pqc/nist-statement-implications-recent-research-cryptographic-security)
- [OpenSSH: changes in each version](https://www.openssh.org/releasenotes.html), read on 1 January 2027
- [OpenSSL: genpkey](https://docs.openssl.org/3.5/man1/openssl-genpkey/)
