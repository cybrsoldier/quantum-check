# Apache: post quantum key exchange on, old TLS off

**Needs:** Apache 2.4.36 or newer with OpenSSL 1.1.1 or newer to turn old TLS off and TLS 1.3 on. For the new key exchange, OpenSSL 3.5 or newer. `apachectl -v` shows the version of Apache, and the start of its error log names its OpenSSL.

## Change

Keep a copy of your settings first. Put these lines beside your other SSL settings, outside of the `VirtualHost` parts, and remove other lines with the same names:

```apache
SSLProtocol -all +TLSv1.2 +TLSv1.3
SSLOpenSSLConfCmd Groups ?X25519MLKEM768/X25519:secp384r1:prime256v1
```

The first line turns TLS 1.0 and 1.1 off. Without it, Apache 2.4 still allows them.

The second line offers a key exchange that uses ML-KEM and X25519 together, and keeps older ones for visitors that do not know it yet. Without such a line, Apache leaves the choice to OpenSSL, and OpenSSL 3.5 or newer offers the new key exchange by itself. Two things can turn it off: a `Groups` or `Curves` line with only old names, and the name of a curve at the end of the file in the first `SSLCertificateFile` line.

With an older OpenSSL, leave the second line out until you can update. Apache does not start with a setting that OpenSSL does not take.

## Test

```sh
apachectl configtest && apachectl graceful
openssl s_client -connect www.example.com:443 -groups X25519MLKEM768 < /dev/null
```

The second command needs OpenSSL 3.5 or newer on your computer. It works when the answer has `Negotiated TLS1.3 group: X25519MLKEM768`. `quantum-check web --authorized www.example.com` shows the same from outside.

Visitors that know only TLS 1.0 or 1.1 can no longer connect.

## Undo

Put the copy of your settings back, then run `apachectl configtest && apachectl graceful`.

## Sources

Read on 20 December 2026.

- [Apache: module mod_ssl](https://httpd.apache.org/docs/2.4/mod/mod_ssl.html)
- [Apache: the program apachectl](https://httpd.apache.org/docs/2.4/programs/apachectl.html)
- [OpenSSL: settings that a server can pass on](https://docs.openssl.org/3.5/man3/SSL_CONF_cmd/)
- [OpenSSL: changes in each version](https://github.com/openssl/openssl/blob/master/CHANGES.md)
