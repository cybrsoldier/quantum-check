# Connections: when newer browsers cannot connect

**Needs:** the right to change the server, firewall or load balancer that is the cause, or someone to ask for it. For the tests: OpenSSL 3.5 or newer on your computer. `openssl version` shows yours.

A newer browser puts a key for `X25519MLKEM768` into its first message. That message then has more than 1,500 bytes in place of a few hundred, often does not fit into one packet, and comes in two pieces. Every part on the way that looks into it has to wait for the whole message. Some do not. Turning the new key exchange off on your server does not help, because the browser sends its message before it knows the server.

## Change

**1. Find the part that fails.** Begin on the server itself. Then ask from a computer in front of the load balancer, and last from another network. Put the address of the part into the first name each time:

```sh
openssl s_client -connect 127.0.0.1:443 -servername www.example.com < /dev/null
openssl s_client -connect 127.0.0.1:443 -servername www.example.com -groups X25519:P-256 < /dev/null
```

The first command sends the long message and the second one a short one. When only the second one shows a certificate, the cause is between here and the server. The last place that works and the first one that fails tell you which part it is.

On a fast network both pieces can arrive together, and then a part with this mistake works. The script on tldr.fail always sends two pieces, and takes the address of a part inside your network with `--addr`.

**2. Update that part.** Several makers of firewalls, load balancers and servers have corrected this since 2024. Look for `ClientHello`, `Kyber` or `ML-KEM` in the list of changes of yours. When there is no new version, send the maker the address of tldr.fail.

**3. If the part is a program of your own,** it reads the first message itself, for example to find the name of the website. One read can give any part of the message. The fourth and the fifth byte have the length of what follows. Go on reading until all of it is there. The message can also go on in the next record (RFC 8446, section 5.1).

**4. If every part is fine,** look at the size of the packets. When a network on the way, such as a VPN, takes only smaller ones, a firewall has to let the ICMP message "fragmentation needed" through. Without it, large packets disappear. Large uploads then fail too.

## Test

```sh
quantum-check web --authorized www.example.com
```

It works when the report says `Newer browsers: fine`. Do this from another network too, and open the website in a current version of Chrome or Firefox.

## Undo

Note the version and keep a copy of the settings before you change a part. If something else stops working, go back to them.

## Sources

Read on 28 December 2026.

- [tldr.fail: the mistake, a test and a list of products](https://tldr.fail/)
- [TLS 1.3: messages in more than one record](https://www.rfc-editor.org/rfc/rfc8446.html#section-5.1)
- [Google: the new key exchange in Chrome 124](https://blog.google/chromium/advancing-our-amazing-bet-on-asymmetric/)
- [Cloudflare: the first message in two packets](https://developers.cloudflare.com/ssl/post-quantum-cryptography/pqc-to-origin/)
- [OpenSSL: the list of groups](https://docs.openssl.org/3.5/man3/SSL_CTX_set1_curves/)
- [RFC 2923: when large packets disappear](https://www.rfc-editor.org/rfc/rfc2923.html)
