# nginx: post quantum key exchange on, old TLS off

**Needs:** nginx 1.13.0 or newer with OpenSSL 1.1.1 or newer to turn old TLS off. For the new key exchange, OpenSSL 3.5 or newer. `nginx -V` shows both versions.

## Change

Keep a copy of your settings first. Put these lines in the `http` part, so that they are the same for every site, and remove other lines with the same names:

```nginx
ssl_protocols TLSv1.2 TLSv1.3;
ssl_ecdh_curve ?X25519MLKEM768/X25519:secp384r1:prime256v1;
```

The first line turns TLS 1.0 and 1.1 off. Versions before 1.27.3 still allow them when there is no such line.

The second line offers a key exchange that uses ML-KEM and X25519 together, and keeps older ones for visitors that do not know it yet. With OpenSSL 3.5 or newer, nginx does the same when there is no `ssl_ecdh_curve` line at all. A line with only old names turns the new key exchange off.

With an older OpenSSL, leave the second line out until you can update. nginx does not take it there: a reload keeps the old settings, and a restart fails.

## Test

```sh
nginx -t && nginx -s reload
openssl s_client -connect www.example.com:443 -groups X25519MLKEM768 < /dev/null
```

The second command needs OpenSSL 3.5 or newer on your computer. It works when the answer has `Negotiated TLS1.3 group: X25519MLKEM768`. `quantum-check web --authorized www.example.com` shows the same from outside.

To see what your visitors use, add `$ssl_protocol` and `$ssl_curve` to your `log_format`. Visitors that know only TLS 1.0 or 1.1 can no longer connect.

## Undo

Put the copy of your settings back, then run `nginx -t && nginx -s reload`.

## Sources

Read on 20 December 2026.

- [nginx: module ngx_http_ssl_module](https://nginx.org/en/docs/http/ngx_http_ssl_module.html)
- [nginx: changes in each version](https://nginx.org/en/CHANGES)
- [nginx: post quantum cryptography](https://blog.nginx.org/blog/pqc-nginx)
- [OpenSSL: the list of groups](https://docs.openssl.org/3.5/man3/SSL_CTX_set1_curves/)
