# Python: post quantum key exchange in TLS, and ML-KEM for your own data

**Needs:** a Python that uses OpenSSL 3.5 or newer. `python3 -c "import ssl; print(ssl.OPENSSL_VERSION)"` shows it.

## Change

**TLS.** Python's `ssl` module uses OpenSSL. With OpenSSL 3.5 or newer it offers `X25519MLKEM768` by itself, also in `requests`, `httpx` and other packages that use `ssl`. These can turn it off, so look for them:

1. `context.set_ecdh_curve(...)`. It allows one curve only. Remove the line. From Python 3.15 on, `context.set_groups("X25519MLKEM768/X25519:P-384:P-256")` takes a list, if you need one. The `/` says that the new method is better. With a `:` there, a server can take the old one although both sides know the new one.
2. `context.maximum_version = ssl.TLSVersion.TLSv1_2` or `ssl.PROTOCOL_TLSv1_2`. The new key exchange needs TLS 1.3.

On Red Hat 9, AlmaLinux 9 and Rocky Linux 9, the crypto policy of the system leaves the new key exchange out, also with OpenSSL 3.5. `update-crypto-policies --show` tells the policy. As root, set the same one with `:PQ` after it, such as `update-crypto-policies --set DEFAULT:PQ`, and restart the computer. This changes every program that follows the policy.

Make contexts with `ssl.create_default_context()`, and remove a `minimum_version` of `TLSv1` or `TLSv1_1`.

If your program stands behind nginx, Apache or a load balancer, the key exchange with visitors happens there.

**Your own data.** The package `cryptography` has ML-KEM and ML-DSA from version 48 on:

```python
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
private_key = MLKEM768PrivateKey.generate()
shared_key, ciphertext = private_key.public_key().encapsulate()
same = private_key.decapsulate(ciphertext)
```

Use it together with X25519, as TLS does, and do not invent the way to join them. Ask someone who knows cryptography to look at it.

## Test

Ask a server of your own that offers only the new key exchange. With OpenSSL 3.5 or newer on your computer, this starts one with a throwaway certificate:

```sh
openssl req -x509 -newkey rsa:2048 -nodes -keyout test.key -out test.crt -subj /CN=localhost -days 1
openssl s_server -accept 127.0.0.1:8443 -cert test.crt -key test.key -tls1_3 -groups X25519MLKEM768 -www
```

Then, in another window:

```python
import socket, ssl
context = ssl.create_default_context(cafile="test.crt")
with socket.create_connection(("127.0.0.1", 8443)) as plain:
    with context.wrap_socket(plain, server_hostname="localhost") as secure:
        print("connected with", secure.version())
```

It connects only when Python knows the new key exchange. From Python 3.15 on, `secure.group()` also shows its name. Remove `test.key` and `test.crt` after it.

## Undo

Put the old line back and start the program again.

## Sources

Read on 20 December 2026.

- [Python: ssl](https://docs.python.org/3/library/ssl.html)
- [Python 3.15: what is new in ssl](https://docs.python.org/3/whatsnew/3.15.html)
- [cryptography: ML-KEM](https://cryptography.io/en/latest/hazmat/primitives/asymmetric/mlkem/)
- [cryptography: changes in each version](https://cryptography.io/en/latest/changelog/)
- [Red Hat 9: the groups of the crypto policy](https://gitlab.com/redhat-crypto/fedora-crypto-policies/-/blob/rhel9/tests/outputs/DEFAULT-opensslcnf.txt) and [how to change it](https://gitlab.com/redhat-crypto/fedora-crypto-policies/-/blob/rhel9/update-crypto-policies.8.txt), read on 23 December 2026
