# Apache: post quantum key exchange on, old TLS off

**Needs:** Apache 2.4.36 or newer with OpenSSL 1.1.1 or newer to turn old TLS off and TLS 1.3 on. For the new key exchange, OpenSSL 3.5 or newer. `apachectl -v` shows the version of Apache, and the start of its error log names its OpenSSL.

## Change

Keep a copy of your settings first.

**1. Turn TLS 1.0 and 1.1 off.** Put this line beside your other SSL settings, outside of the `VirtualHost` parts, and remove other lines with the same name:

```apache
SSLProtocol -all +TLSv1.2 +TLSv1.3
```

Without such a line, Apache 2.4 still allows the old ones.

**2. Remove old ciphers.** Take names with `RC4`, `DES`, `3DES`, `MD5` or `NULL` out of `SSLCipherSuite`, or remove the line. Then the defaults of OpenSSL count. Leave names with a `!` in front, such as `!aNULL` and `!MD5`: they are bans.

**3. Let the new key exchange in.** Apache leaves the choice to OpenSSL, and OpenSSL 3.5 or newer offers `X25519MLKEM768` first by itself. Two things turn it off, so remove them: a line `SSLOpenSSLConfCmd Groups` or `SSLOpenSSLConfCmd Curves` with only old names, and the name of a curve at the end of the file in the first `SSLCertificateFile` line. With an older OpenSSL, change nothing here until you can update it.

On Red Hat 9, AlmaLinux 9 and Rocky Linux 9, the crypto policy of the system leaves the new key exchange out, also with OpenSSL 3.5. There, write the list below.

Only there, or if you need a list of your own, and only when the error log shows OpenSSL 3.5 or newer:

```apache
SSLOpenSSLConfCmd Groups X25519MLKEM768/X25519:secp384r1:prime256v1
```

**Take care with steps 2 and 3.** `apachectl configtest` reads the form of your settings and does not try the values that go to OpenSSL. It can say `Syntax OK`, and then the restart stops Apache with all its sites. Try the change on a test server first, and have the copy of your settings ready.

## Test

```sh
apachectl configtest && apachectl graceful
openssl s_client -connect www.example.com:443 -groups X25519MLKEM768 < /dev/null
```

Open your site after the first command, and look at the error log if it does not answer. The second command needs OpenSSL 3.5 or newer on your computer. It works when the answer has `Negotiated TLS1.3 group: X25519MLKEM768`. `quantum-check web --authorized www.example.com` shows the same from outside.

Visitors that know only TLS 1.0 or 1.1 can no longer connect.

## Undo

Put the copy of your settings back, then run `apachectl configtest && apachectl graceful`. If Apache has stopped, start it with `apachectl start`.

## Sources

Read on 20 December 2026.

- [Apache: module mod_ssl](https://httpd.apache.org/docs/2.4/mod/mod_ssl.html)
- [Apache: the program apachectl](https://httpd.apache.org/docs/2.4/programs/apachectl.html)
- [OpenSSL: settings that a server can pass on](https://docs.openssl.org/3.5/man3/SSL_CONF_cmd/)
- [OpenSSL: changes in each version](https://github.com/openssl/openssl/blob/master/CHANGES.md)
- [Red Hat 9: the groups of the crypto policy](https://gitlab.com/redhat-crypto/fedora-crypto-policies/-/blob/rhel9/tests/outputs/DEFAULT-opensslcnf.txt), read on 23 December 2026
