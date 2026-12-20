# Node.js: post quantum key exchange in TLS, and ML-KEM for your own data

**Needs:** Node.js 22.20, 24.5 or newer, which come with OpenSSL 3.5. `node -p process.versions.openssl` shows it, also when your system has its own build. ML-KEM in your own code needs Node.js 24.7 or newer.

## Change

**TLS.** With OpenSSL 3.5 or newer, Node.js offers `X25519MLKEM768` by itself, for servers and clients. Two things can turn it off, so look for them:

1. The option `ecdhCurve` in `https.createServer`, `tls.createServer`, `https.request` or an `Agent`, or `tls.DEFAULT_ECDH_CURVE`. Remove it, or put the new name first:

   ```js
   ecdhCurve: 'X25519MLKEM768:X25519:P-384:P-256',
   ```

2. The option `maxVersion: 'TLSv1.2'` or the flag `--tls-max-v1.2`. The new key exchange needs TLS 1.3.

Also remove `minVersion: 'TLSv1'` and `'TLSv1.1'`. The default is TLS 1.2.

**Your own code.** This makes keys and agrees on a secret:

```js
const { generateKeyPairSync, encapsulate, decapsulate } = require('node:crypto');
const { publicKey, privateKey } = generateKeyPairSync('ml-kem-768');
const { sharedKey, ciphertext } = encapsulate(publicKey);
const same = decapsulate(privateKey, ciphertext);
```

Use it together with X25519, as TLS does, and do not invent the way to join them. Ask someone who knows cryptography to look at it.

## Test

This client offers only the new key exchange, so it connects only when the server takes it:

```js
const socket = require('node:tls').connect(
  { host: 'www.example.com', port: 443, servername: 'www.example.com', ecdhCurve: 'X25519MLKEM768' },
  () => { console.log('connected with', socket.getProtocol()); socket.end(); });
socket.on('error', (problem) => console.log('not connected:', problem.code));
```

| Answer | Meaning |
| --- | --- |
| `connected with TLSv1.3` | The server takes the new key exchange |
| A code with `HANDSHAKE_FAILURE` | The server does not take it |
| `DEPTH_ZERO_SELF_SIGNED_CERT`, `UNABLE_TO_VERIFY_LEAF_SIGNATURE` or another code about the certificate | The key exchange worked, but Node.js does not know who made the certificate. For a server of your own, add `ca: fs.readFileSync('your-ca.pem')` |

## Undo

Put the old option back and start the program again.

## Sources

Read on 20 December 2026.

- [Node.js: tls](https://nodejs.org/docs/latest-v24.x/api/tls.html)
- [Node.js: crypto](https://nodejs.org/docs/latest-v24.x/api/crypto.html)
- [Node.js 24: changes in each version](https://github.com/nodejs/node/blob/main/doc/changelogs/CHANGELOG_V24.md)
- [Node.js 22: changes in each version](https://github.com/nodejs/node/blob/main/doc/changelogs/CHANGELOG_V22.md)
