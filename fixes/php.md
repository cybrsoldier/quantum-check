# PHP: post quantum key exchange in TLS, and X-Wing for your own data

**Needs:** for TLS, a supported PHP with OpenSSL 3.5 or newer. For your own data, PHP 8.6 or newer with libsodium 1.0.22 or newer.

## Change

**Visitors of your site.** Their connection ends at the web server or the load balancer in front of PHP, so make the change there: `quantum-check fix nginx` or `quantum-check fix apache`. With FrankenPHP or Swoole, PHP itself is the server. Use the first test below to see what yours does.

**Connections that PHP makes,** such as calls to a payment service. PHP uses OpenSSL, and with 3.5 or newer it offers `X25519MLKEM768` by itself. See which one your PHP uses, in the lines `SSL Version` and `OpenSSL Library Version`:

```sh
php --ri curl
php --ri openssl
```

Your website can use another PHP than the command line. For the website, look for the same lines in a page with `phpinfo()`, and delete that page after it.

| PHP runs on | OpenSSL |
| --- | --- |
| Debian 13, Ubuntu 26.04 | 3.5, so it works |
| Debian 12, Ubuntu 24.04 | 3.0, too old. Move to a newer system. A newer PHP alone does not help |
| Red Hat, AlmaLinux and Rocky Linux 9 | Even with 3.5, the crypto policy of the system leaves the new method out. See below |
| The official images `php:8.4`, `php:8.5` and `php:8.6` | 3.5. Those with `bookworm` in their name have 3.0 |
| Windows, with the packages of php.net | PHP 8.6 has 4.0 and PHP 8.5 has 3.5, so they work. PHP 8.4 and older have 3.0 |
| Shared hosting | Ask your provider when PHP gets OpenSSL 3.5 |

On Red Hat 9 and its relatives, a list in your own code is enough for calls with curl: `CURLOPT_SSL_EC_CURVES => 'X25519MLKEM768:X25519:P-256'`. For streams, change the policy. `update-crypto-policies --show` tells the one in use. As root, set the same one with `:PQ` after it, and restart the computer. This changes every program that follows the policy:

```sh
update-crypto-policies --set DEFAULT:PQ
```

Then look for these in your code, because they turn the method off:

1. `STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT` or the older `STREAM_CRYPTO_METHOD_SSLv23_CLIENT`, as `crypto_method` in the `ssl` options of a stream or in `stream_socket_enable_crypto`. Both stop at TLS 1.2, and the new key exchange needs TLS 1.3. Write `STREAM_CRYPTO_METHOD_TLS_CLIENT`.
2. An address that begins with `tlsv1.2://`. Write `tls://`.
3. A highest version below TLS 1.3: `max_proto_version` in the `ssl` options, `CURL_SSLVERSION_MAX_TLSv1_2` for curl, or `crypto_method_max` in Guzzle 8. Remove it.
4. `CURLOPT_SSL_EC_CURVES` with a list of your own. Remove it, or put `X25519MLKEM768` first.
5. An HTTP proxy between PHP and an `https://` address, with `file_get_contents`, other streams or `SoapClient`. There PHP itself stops at TLS 1.2. Use curl, or write `'max_proto_version' => STREAM_CRYPTO_PROTO_TLSv1_3` in the `ssl` options.
6. A line with `Groups` or `Curves` in the settings file of OpenSSL. `php --ri openssl` shows the file in the line `Openssl default config`.

These can stay, because they only set the lowest version: `CURL_SSLVERSION_TLSv1_2` for curl, and `crypto_method` in Symfony HttpClient and in Guzzle with curl, which is the normal case. Those for TLS 1.0 and 1.1 are weak today, so remove them.

The other side must know the method too. A PostgreSQL server does not take it by default: from version 18 on, put `X25519MLKEM768` first in its `ssl_groups`. For SSH, phpseclib has no new key exchange yet.

This protects what someone records today and wants to read later. The certificate stays as it is. When the other side does not know the new method, the connection normally still works, with the old key exchange. A few old servers and firewalls fail because the first message is larger, so test the ones that you depend on.

**Your own data.** Is your RSA or elliptic curve key there to sign? Then see `quantum-check fix signatures`. If it encrypts or agrees on a key, this part is for you.

PHP 8.6 has X-Wing, which joins ML-KEM-768 and X25519. The makers of libsodium recommend it. It replaces `sodium_crypto_box_seal`, `openssl_public_encrypt` and `openssl_seal`, where the sender has only the public key:

```php
<?php
// Once: make the keys. The sender gets only $public.
$keys = sodium_crypto_kem_keypair();
$public = sodium_crypto_kem_publickey($keys);
$private = sodium_crypto_kem_secretkey($keys);

// The sender. Store or send $capsule, $nonce and $sealed. Never store or send $secret.
[$capsule, $secret] = sodium_crypto_kem_enc($public);
$nonce = random_bytes(SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES);
$sealed = sodium_crypto_aead_xchacha20poly1305_ietf_encrypt('the text', $capsule, $nonce, $secret);

// The receiver.
$secret = sodium_crypto_kem_dec($capsule, $private);
$text = sodium_crypto_aead_xchacha20poly1305_ietf_decrypt($sealed, $capsule, $nonce, $secret);
if ($text === false) {
    throw new RuntimeException('changed, or for another key');
}
echo $text, "\n";
```

- **The private key:** keep it where only the receiver can read it, not in the code and not beside the data. Keep a safe copy, because without it nobody can read the data.
- **The public key:** the sender must get it in a way that nobody can change.
- **The values are bytes.** Use binary columns, or `base64_encode`. The public key has 1,216 bytes and the capsule 1,120, with base64 1,624 and 1,496 characters. Check the size of the columns first.
- **Who sent it:** this does not say it, just like `sodium_crypto_box_seal`. `sodium_crypto_box` does. There, keep it as it is, and encrypt its result once more in this way.
- **Several receivers:** do the part of the sender once for each.
- **Large files:** take `$secret` as the key for the functions that begin with `sodium_crypto_secretstream_xchacha20poly1305_`.
- **Errors:** a capsule of the wrong length gives a `SodiumException`, not `false`.

Many systems still have libsodium 1.0.18, also Debian 13, Ubuntu 26.04 and the official image `php:8.6`. PHP 8.6 does not have the functions there. The image `php:8.6-alpine` has them.

With an older PHP, wait for 8.6 if you can. The package `paragonie/sodium_compat` has the same functions from 2.6.0 on, for PHP 8.1 and newer, but its own page says that nobody independent has audited it. Do not write the method yourself.

## Test

These tests need the program `openssl` 3.5 or newer. If PHP runs in a container, do the second one inside it.

**Your site,** as visitors reach it:

```sh
openssl s_client -connect www.example.com:443 -groups X25519MLKEM768 < /dev/null
```

It works when the answer has `Negotiated TLS1.3 group: X25519MLKEM768`.

**Connections that PHP makes.** In a new, empty folder, start a server with a throwaway certificate. It takes the new key exchange and the old ones:

```sh
openssl req -x509 -newkey rsa:2048 -nodes -keyout test.key -out test.crt -subj /CN=localhost -addext subjectAltName=DNS:localhost -addext basicConstraints=critical,CA:FALSE -addext extendedKeyUsage=serverAuth -days 1
openssl s_server -accept 8443 -cert test.crt -key test.key -groups X25519MLKEM768:X25519:P-256:P-384
```

Save this as `test.php` in that folder and start it in another window with `php test.php`. It calls the server once with curl and once with a stream. Put your own options in where you have some:

```php
<?php
$curl = curl_init('https://localhost:8443');
curl_setopt_array($curl, [CURLOPT_CAINFO => 'test.crt', CURLOPT_TIMEOUT => 3, CURLOPT_RETURNTRANSFER => true]);
curl_exec($curl);
$options = ['ssl' => ['cafile' => 'test.crt'], 'http' => ['timeout' => 3]];
@file_get_contents('https://localhost:8443', false, stream_context_create($options));
```

The server never answers, so each call ends after three seconds. Its window shows what each one offered:

| Line that starts with `Supported groups:` | Meaning |
| --- | --- |
| `X25519MLKEM768` is first | PHP prefers the new method |
| `X25519MLKEM768` is there, but not first | Many servers will still take the old one. There is a list in your code or in the settings file |
| `X25519MLKEM768` is missing | The OpenSSL of PHP is too old, or something from the list above turns it off |
| No such line, but an error with `alert` | PHP ended the connection, most often because it does not trust this `test.crt` |

This tests the PHP of the command line. After an update or a change of a settings file, restart PHP-FPM or Apache, and compare the versions with those in `phpinfo()`. Remove the folder after it.

**Your own data.** This says `does not exist` when your PHP does not have the functions:

```sh
php --rf sodium_crypto_kem_keypair
```

## Undo

For TLS, put the old options back. If you changed the policy on Red Hat 9, set the old one again without `:PQ`, and restart the computer.

For your own data, the old program cannot read the new values. So go live in two steps: first a version that reads both and still writes the old ones, then one that writes the new ones. Store the name of the method beside each value.

After that, encrypt the stored old values again, and think of the backups. Keep the old private key until no old value is left. What someone has already copied stays readable with the old key.

## Sources

Read on 23 December 2026.

- [PHP: options for TLS in streams](https://www.php.net/manual/en/context.ssl.php)
- [PHP: stream_socket_enable_crypto](https://www.php.net/manual/en/function.stream-socket-enable-crypto.php)
- [PHP: constants for curl](https://www.php.net/manual/en/curl.constants.php)
- [curl: the versions of TLS](https://curl.se/libcurl/c/CURLOPT_SSLVERSION.html)
- [PHP 8.6: what is new, with X-Wing](https://github.com/php/php-src/blob/PHP-8.6/UPGRADING)
- [libsodium: a secret for the owner of a public key](https://doc.libsodium.org/public-key_cryptography/key_encapsulation)
- [paragonie/sodium_compat](https://github.com/paragonie/sodium_compat)
- [PHP: official images](https://github.com/docker-library/docs/blob/master/php/README.md)
- [PHP for Windows: the libraries of 8.5](https://downloads.php.net/~windows/php-sdk/deps/series/packages-8.5-vs17-x64-stable.txt) and [of 8.4](https://downloads.php.net/~windows/php-sdk/deps/series/packages-8.4-vs17-x64-stable.txt)
- [OpenSSL 3.5: what is new](https://github.com/openssl/openssl/blob/openssl-3.5/NEWS.md)
- [Red Hat 9: the groups of the crypto policy](https://gitlab.com/redhat-crypto/fedora-crypto-policies/-/blob/rhel9/tests/outputs/DEFAULT-opensslcnf.txt) and [how to change it](https://gitlab.com/redhat-crypto/fedora-crypto-policies/-/blob/rhel9/update-crypto-policies.8.txt)
- [PostgreSQL: ssl_groups](https://www.postgresql.org/docs/current/runtime-config-connection.html)
