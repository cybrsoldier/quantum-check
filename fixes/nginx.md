# nginx: post quantum key exchange on, old TLS off

**Needs:** nginx 1.13.0 or newer with OpenSSL 1.1.1 or newer to turn old TLS off. For the new key exchange, OpenSSL 3.5 or newer. `nginx -V` shows both versions.

## Change

Keep a copy of your settings first.

**1. Turn TLS 1.0 and 1.1 off.** Put this line in the `http` part, so that it is the same for every site, and remove other lines with the same name:

```nginx
ssl_protocols TLSv1.2 TLSv1.3;
```

Versions before 1.27.3 still allow the old ones when there is no such line.

**2. Remove old ciphers.** Take names with `RC4`, `DES`, `3DES`, `MD5` or `NULL` out of `ssl_ciphers`, or remove the line. Its default is good. Leave names with a `!` in front, such as `!aNULL` and `!MD5`: they are bans.

**3. Let the new key exchange in.** Look for `ssl_ecdh_curve` in all your files. A line with only old names, such as `X25519:prime256v1`, turns the new key exchange off. With OpenSSL 3.5 or newer, remove the line: nginx then offers `X25519MLKEM768` first, and older ones for visitors that do not know it yet. With an older OpenSSL, change nothing here until you can update it.

On Red Hat 9, AlmaLinux 9 and Rocky Linux 9, the crypto policy of the system leaves the new key exchange out, also with OpenSSL 3.5. There, write the list below.

Only there, or if you need a list of your own, and only with OpenSSL 3.5 or newer:

```nginx
ssl_ecdh_curve X25519MLKEM768/X25519:secp384r1:prime256v1;
```

Do not write a `?` before the first name: OpenSSL 3.3 and 3.4 then take the line without a message and turn X25519 off.

## Test

```sh
nginx -t && nginx -s reload
openssl s_client -connect www.example.com:443 -groups X25519MLKEM768 < /dev/null
```

When the first command shows an error, nginx goes on with the settings from before. Correct them soon, because a restart would fail. The second command needs OpenSSL 3.5 or newer on your computer. It works when the answer has `Negotiated TLS1.3 group: X25519MLKEM768`. `quantum-check web --authorized www.example.com` shows the same from outside.

To see what your visitors use, add `$ssl_protocol` and `$ssl_curve` to your `log_format`. Visitors that know only TLS 1.0 or 1.1 can no longer connect.

## Undo

Put the copy of your settings back, then run `nginx -t && nginx -s reload`.

## Sources

Read on 20 December 2026.

- [nginx: module ngx_http_ssl_module](https://nginx.org/en/docs/http/ngx_http_ssl_module.html)
- [nginx: changes in each version](https://nginx.org/en/CHANGES)
- [nginx: post quantum cryptography](https://blog.nginx.org/blog/pqc-nginx)
- [OpenSSL: the list of groups](https://docs.openssl.org/3.5/man3/SSL_CTX_set1_curves/)
- [Red Hat 9: the groups of the crypto policy](https://gitlab.com/redhat-crypto/fedora-crypto-policies/-/blob/rhel9/tests/outputs/DEFAULT-opensslcnf.txt), read on 23 December 2026
