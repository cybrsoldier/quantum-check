# C and C++: post quantum key exchange in TLS, and X-Wing for your own data

**Needs:** for TLS, OpenSSL 3.5 or newer, or wolfSSL 5.9.6 or newer. For your own data, libsodium 1.0.22 or newer.

## Change

**Found in a finished program?** Then the library that it loads counts. If it uses the OpenSSL of the system, a newer system is enough. If it brings its own, ask its maker for a version with OpenSSL 3.5 or newer. The second test below shows what it offers. For a program in another language, there may be a guide too: `quantum-check fix` lists them.

**TLS.** What to do depends on the library that your program uses:

| Library | What to do |
| --- | --- |
| OpenSSL | With 3.5 or newer it offers `X25519MLKEM768` by itself, for servers and clients. See below |
| wolfSSL | It has the new method, but the usual build leaves out the most common form. See below |
| BoringSSL, AWS-LC, gRPC | Current versions offer it by themselves. Bring yours up to date |
| Mbed TLS | Version 4.3 does not have it yet, and its plan names no date. Where you can, put a program that has it in front, such as nginx. For devices, make sure that you can update them later |
| GnuTLS | It must be built in, and your program must ask for it. When `gnutls-cli --list` shows `GROUP-X25519-MLKEM768`, put it first in your priority string: `NORMAL:-GROUP-ALL:+GROUP-X25519-MLKEM768:+GROUP-X25519:+GROUP-SECP256R1:+GROUP-SECP384R1`. When it is not there, this string gives an error |
| The TLS of Windows (Schannel, WinHTTP) | Windows decides. `quantum-check fix csharp` shows which versions have it and how to turn it on |
| The TLS of the Mac | The Network framework offers it by itself from macOS 26 on. `sec_protocol_options_set_max_tls_protocol_version` with TLS 1.2 turns it off. Secure Transport has no TLS 1.3, so move to the Network framework |

**OpenSSL.** What counts is the one that your program loads where it runs, not the one on the computer that builds it. `OpenSSL_version(OPENSSL_VERSION)` in your program tells it. Debian 13 and Ubuntu 26.04 have 3.5, Debian 12 and Ubuntu 24.04 only 3.0. If OpenSSL is built into your program, raise its version in your build files and build again. `ldd` on Linux and `otool -L` on a Mac then show no `libssl`.

Then look for these in your code, because they turn the method off:

1. A list of your own: `SSL_CTX_set1_groups_list`, `SSL_CTX_set1_groups`, the older names with `curves`, `SSL_CTX_set_tmp_ecdh`, or the same ones that begin with `SSL_set`. Remove the call. If you need one, `DEFAULT` is the good list that is built into OpenSSL from 3.5 on:

   ```c
   if (SSL_CTX_set1_groups_list(ctx, "DEFAULT") != 1) {
       /* This OpenSSL is older than 3.5. The list from before still counts. */
   }
   ```

   In a list of your own, write a `/` after the new method, as in `*X25519MLKEM768/*X25519:P-256:P-384`. It says that the new one is better. With a `:` there, both count as equal, and a server can take the old one although both sides know the new one.

2. TLS 1.2 as the highest version: `SSL_CTX_set_max_proto_version` with `TLS1_2_VERSION`, or `SSL_OP_NO_TLSv1_3`. The new key exchange needs TLS 1.3. Remove it.
3. `TLSv1_2_method` and others with a version in their name. Take `TLS_method`, `TLS_client_method` or `TLS_server_method`. OpenSSL 4.0 no longer has the old ones. For DTLS, OpenSSL has no version with the new method yet, so leave `DTLS_method` as it is.
4. The same in a library on top of OpenSSL. In Boost.Asio, `tlsv12`, `tlsv12_client` and `tlsv12_server` stop at TLS 1.2. Write `tls`, `tls_client` or `tls_server`. In Qt, `QSsl::TlsV1_2` does the same, so write `QSsl::TlsV1_2OrLater`, and look for `setEllipticCurves`. In libcurl, look for `CURL_SSLVERSION_MAX_TLSv1_2` and for `CURLOPT_SSL_EC_CURVES` with old names only.
5. A line with `Groups`, `Curves` or `MaxProtocol` in the settings file of OpenSSL. `openssl version -d` shows its folder, if that program and yours use the same OpenSSL.

On Red Hat 9, AlmaLinux 9 and Rocky Linux 9, the crypto policy of the system leaves the new key exchange out, also with OpenSSL 3.5. There, the call above with `DEFAULT` is enough, because it takes the built in list and not that of the system.

**wolfSSL.** Take the newest version, because older ones had security bugs in the new method. Build it with `--enable-curve25519`. Without that, it has the new method only together with P-256 and P-384, which fewer servers know, and with all others it falls back to the old one. With a `user_settings.h` of your own, define `WOLFSSL_HAVE_MLKEM`, `WOLFSSL_PQC_HYBRIDS`, `WOLFSSL_TLS_NO_MLKEM_STANDALONE`, `HAVE_CURVE25519`, `WOLFSSL_SHA3`, `WOLFSSL_SHAKE128` and `WOLFSSL_SHAKE256`. TLS 1.3 must be in it too, with `WOLFSSL_TLS13`, `HAVE_TLS_EXTENSIONS`, `HAVE_SUPPORTED_CURVES`, `HAVE_HKDF` and `WC_RSA_PSS`. The example `user_settings_pq.h` of wolfSSL 5.9.6 leaves out `WOLFSSL_PQC_HYBRIDS` and `WOLFSSL_TLS_NO_MLKEM_STANDALONE`, so add them there.

In your code, look for calls that name only old groups: `wolfSSL_UseKeyShare`, `wolfSSL_CTX_set_groups`, `wolfSSL_CTX_UseSupportedCurve`, `wolfSSL_CTX_set1_groups_list`, and the same ones without `CTX_`. Remove them. If you need a list, put `WOLFSSL_X25519MLKEM768` first, or `X25519MLKEM768` where the call takes a text. Also replace `wolfTLSv1_2_client_method` and `wolfTLSv1_2_server_method` with `wolfTLS_client_method` and `wolfTLS_server_method`.

**The TLS of Windows.** Look for `SCHANNEL_CRED` in your code. Microsoft calls it outdated, and according to the source code of curl, Windows does not use TLS 1.3 with it. Move to `SCH_CREDENTIALS` and leave `pTlsParameters` empty, so that Windows chooses. Take care when you do fill it: `grbitDisabledProtocols` there lists the versions that are turned **off**. For WinHTTP, `WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2` alone stops at TLS 1.2. Add `WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3`, or remove the option.

If your program stands behind nginx or a load balancer, the key exchange with visitors happens there.

This protects what someone records today and wants to read later. The certificate stays as it is. When the other side does not know the new method, the connection normally still works, with the old key exchange. A few old servers and firewalls fail because the first message is larger, so test the ones that you depend on.

**Your own data.** Is your RSA or elliptic curve key there to sign? Then see `quantum-check fix signatures`. If it encrypts, or agrees on a key for data that you store or send, this part is for you.

Do two programs agree on a key while both are online, with `ECDH_compute_key`, `EVP_PKEY_derive` or `crypto_kx`? Then use TLS 1.3 with the new method in place of your own exchange. Do not swap the call for the example below. With one fixed key pair, someone who gets the private key later can read every recorded talk. If TLS is not possible, ask someone who knows cryptography.

libsodium has X-Wing, which joins ML-KEM-768 and X25519, and its makers recommend it. It replaces `crypto_box_seal`, and RSA encryption such as `RSA_public_encrypt`, `EVP_PKEY_encrypt`, `EVP_SealInit`, `mbedtls_rsa_pkcs1_encrypt` or `wc_RsaPublicEncrypt`, where the sender has only the public key. You can use it beside your other library:

```c
#include <sodium.h>
#include <stdio.h>

int main(void) {
    if (sodium_init() < 0) return 1;

    /* Once: make the keys. The sender gets only pk. */
    unsigned char pk[crypto_kem_PUBLICKEYBYTES], sk[crypto_kem_SECRETKEYBYTES];
    if (crypto_kem_keypair(pk, sk) != 0) return 1;

    /* The sender. Store or send capsule, nonce and box. Never store or send key. */
    const unsigned char text[] = "the text";
    unsigned char capsule[crypto_kem_CIPHERTEXTBYTES], key[crypto_kem_SHAREDSECRETBYTES];
    unsigned char nonce[crypto_secretbox_NONCEBYTES], box[crypto_secretbox_MACBYTES + sizeof text];
    if (crypto_kem_enc(capsule, key, pk) != 0) return 1;
    randombytes_buf(nonce, sizeof nonce);
    if (crypto_secretbox_easy(box, text, sizeof text, nonce, key) != 0) return 1;
    sodium_memzero(key, sizeof key);

    /* The receiver. */
    unsigned char same[crypto_kem_SHAREDSECRETBYTES], out[sizeof text];
    if (crypto_kem_dec(same, capsule, sk) != 0) return 1;
    int wrong = crypto_secretbox_open_easy(out, box, sizeof box, nonce, same);
    sodium_memzero(same, sizeof same);
    if (wrong) {
        fputs("changed, or for another key\n", stderr);
        return 1;
    }
    printf("%s\n", out);
    return 0;
}
```

- **The private key,** `sk`: keep it where only the receiver can read it, not in the code and not beside the data. Keep a safe copy, because without it nobody can read the data.
- **The public key,** `pk`: the sender must get it in a way that nobody can change.
- **Sizes:** the public key has 1,216 bytes and the capsule 1,120. Check your fields and buffers first. When you read a message, check its length before you use it.
- **Who sent it:** this does not say it, just like `crypto_box_seal`. `crypto_box` does. There, keep it as it is, and encrypt its result once more in this way.
- **Several receivers:** do the part of the sender once for each.
- **Large files:** take `key` for the functions that begin with `crypto_secretstream_xchacha20poly1305_`.

Debian 13 and Ubuntu 26.04 still have libsodium 1.0.18. Build a newer one there, and run `sudo ldconfig` after `make install`, or your program does not find it.

If you cannot add libsodium: OpenSSL 3.5, wolfSSL and Windows 11 from 24H2 on have ML-KEM alone. Use it together with an elliptic curve, as TLS does, and do not invent the way to join them. In OpenSSL, the key type `X25519MLKEM768` is made for TLS. It gives two secrets, one after the other, and not a finished key. Ask someone who knows cryptography to look at it. `liboqs` is for research, and its own page says not to rely on it for sensitive data.

## Test

These tests need the program `openssl` from OpenSSL 3.5 or newer. `openssl version` shows yours. A Mac brings LibreSSL, which does not work here.

**A server of your own,** with its name and port:

```sh
openssl s_client -connect localhost:8443 -groups X25519MLKEM768 < /dev/null
```

It works when the answer has `Negotiated TLS1.3 group: X25519MLKEM768`. With `handshake failure` or `TLSv1.2`, the server does not take it. With `Failed to set groups`, your `openssl` is too old.

**A program that calls others.** In a new, empty folder, start a server with a throwaway certificate. It takes the new key exchange and the old ones:

```sh
openssl req -x509 -newkey rsa:2048 -nodes -keyout test.key -out test.crt -subj /CN=localhost -addext subjectAltName=DNS:localhost -addext basicConstraints=critical,CA:FALSE -addext extendedKeyUsage=serverAuth -days 1
openssl s_server -accept 127.0.0.1:8444 -cert test.crt -key test.key -groups X25519MLKEM768:X25519:P-256:P-384
```

Let your program call `localhost` on port 8444, and let it trust `test.crt` for this test only. With OpenSSL and its usual places for certificates, start it with `SSL_CERT_FILE=test.crt` in front. Stop it if it waits for an answer, because the server never gives one. The window of the server shows what it offered:

| Line that starts with `Supported groups:` | Meaning |
| --- | --- |
| `X25519MLKEM768` is first, or only `<NULL>` or a `NID` with a number stands before it | Your program prefers the new method |
| `X25519MLKEM768` is there, but not first | Many servers will still take the old one. There is a list in your code or in the settings file |
| `X25519MLKEM768` is missing | It is not offered. Look at the list above |
| No such line, but `no suitable key share` or `no shared cipher` | It is not offered. Look at the list above |
| No such line, but an error with `alert` | Your program ended the connection, most often because it does not trust this `test.crt` |

Stop the server with Ctrl C, and remove the folder after it.

**In your program,** after the handshake, `SSL_get0_group_name(ssl)` tells what both sides took. It is there from OpenSSL 3.2 on. In wolfSSL it is `wolfSSL_get_curve_name(ssl)`.

**Your own data.** Save the example as `own.c`. It prints `the text`:

```sh
cc own.c $(pkg-config --cflags --libs libsodium) -o own && ./own
```

## Undo

For TLS, put the old lines and the old version of the library back, and build again.

For your own data, the old program cannot read the new values. So go live in two steps: first a version that reads both and still writes the old ones, then one that writes the new ones. Store the name of the method beside each value.

After that, encrypt the stored old values again, and think of the backups. Keep the old private key until no old value is left. What someone has already copied stays readable with the old key.

## Sources

Read on 23 December 2026.

- [OpenSSL 3.5: what is new](https://github.com/openssl/openssl/blob/openssl-3.5/NEWS.md)
- [OpenSSL: the list of groups](https://docs.openssl.org/3.5/man3/SSL_CTX_set1_curves/)
- [OpenSSL: the group of a connection](https://docs.openssl.org/3.5/man3/SSL_get0_group_name/)
- [OpenSSL 4.0: changes, with the old methods that are gone](https://github.com/openssl/openssl/blob/openssl-4.0/CHANGES.md)
- [Boost.Asio: what each version means](https://github.com/boostorg/asio/blob/develop/include/boost/asio/ssl/impl/context.ipp) and [Qt: the same](https://github.com/qt/qtbase/blob/dev/src/plugins/tls/openssl/qsslcontext_openssl.cpp)
- [GnuTLS: the groups that are on by default](https://gitlab.com/gnutls/gnutls/-/blob/3.8.13/lib/priority.c)
- [libsodium: how to install it](https://doc.libsodium.org/installation)
- [libsodium: a secret for the owner of a public key](https://doc.libsodium.org/public-key_cryptography/key_encapsulation)
- [wolfSSL: the groups and how to build them in](https://www.wolfssl.com/documentation/manuals/wolfssl/appendix07.html)
- [wolfSSL: changes](https://github.com/wolfSSL/wolfssl/blob/master/ChangeLog.md)
- [Mbed TLS: changes](https://github.com/Mbed-TLS/mbedtls/blob/development/ChangeLog) and [its plan](https://github.com/Mbed-TLS/mbedtls-docs/blob/main/project/roadmap.md)
- [Microsoft: names of methods, with ML-KEM](https://learn.microsoft.com/en-us/windows/win32/seccng/cng-algorithm-identifiers)
- [Microsoft: SCH_CREDENTIALS](https://learn.microsoft.com/en-us/windows/win32/api/schannel/ns-schannel-sch_credentials) and [TLS_PARAMETERS](https://learn.microsoft.com/en-us/windows/win32/api/schannel/ns-schannel-tls_parameters)
- [curl: SCHANNEL_CRED and TLS 1.3](https://github.com/curl/curl/blob/master/lib/vtls/schannel.c)
- [Apple: the new key exchange in macOS 26](https://support.apple.com/en-us/122756)
- [liboqs: what it is for](https://github.com/open-quantum-safe/liboqs)
- [Red Hat 9: the groups of the crypto policy](https://gitlab.com/redhat-crypto/fedora-crypto-policies/-/blob/rhel9/tests/outputs/DEFAULT-opensslcnf.txt)
