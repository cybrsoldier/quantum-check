# Ruby: post quantum key exchange in TLS, and ML-KEM for your own data

**Needs:** a Ruby that uses OpenSSL 3.5 or newer. `ruby -ropenssl -e 'puts OpenSSL::OPENSSL_LIBRARY_VERSION'` shows it. For your own data, also version 4.1 or newer of the gem `openssl`.

## Change

**Visitors of your site.** In most Rails apps their connection ends in front of Ruby, at nginx, Apache, a load balancer or the proxy of Kamal. Make the change there: `quantum-check fix nginx` or `quantum-check fix apache`. The first test below shows what yours does.

**Connections that Ruby makes,** such as calls to a payment service. `Net::HTTP`, and the gems that use it or the `openssl` gem, get their TLS from OpenSSL. With 3.5 or newer it offers `X25519MLKEM768` by itself.

| Ruby runs on | OpenSSL |
| --- | --- |
| Debian 13, Ubuntu 26.04 | 3.5, so it works |
| Debian 12, Ubuntu 24.04 | 3.0, too old. Move to a newer system. A newer Ruby alone does not help when it uses the OpenSSL of the system |
| Red Hat, AlmaLinux and Rocky Linux 9 | Even with 3.5, the crypto policy of the system leaves the new method out. See below |
| The official images `ruby:4.1` and `ruby:latest` | They are built on Debian 13, so 3.5. Those with `bookworm` in their name have 3.0 |
| A Mac | The Ruby of Homebrew works. The one of Apple, `/usr/bin/ruby`, has an old LibreSSL and does not |
| Windows, rbenv, asdf and others | They can bring an OpenSSL of their own. Look with the command above |

On Red Hat 9 and its relatives, `update-crypto-policies --show` tells the policy. As root, set the same one with `:PQ` after it, such as `update-crypto-policies --set DEFAULT:PQ`, and restart the computer. This changes every program that follows the policy.

Then look for these in your code, because they turn the method off:

1. `ssl_version = :TLSv1_2`, also as `ssl_version` or `version` in the options of HTTParty, Faraday and others. It allows this one version only, and the new key exchange needs TLS 1.3. Remove the line. If you need a lowest version, write `min_version = :TLS1_2`.
2. `max_version = OpenSSL::SSL::TLS1_2_VERSION` or `:TLS1_2`. Remove it.
3. `ecdh_curves = "P-256"`, or `groups =` with version 4.0 or newer of the gem, with a list of your own. Remove it, or put `X25519MLKEM768` first: `"X25519MLKEM768:X25519:P-256"`.

`min_version = :TLS1_2` can stay, because it only sets the lowest version. Those for TLS 1.0 and 1.1 are weak today, so remove them.

The other side must know the method too. This protects what someone records today and wants to read later. The certificate stays as it is. When the other side does not know the new method, the connection normally still works, with the old key exchange. A few old servers and firewalls fail because the first message is larger, so test the ones that you depend on.

**Login tokens and signatures.** Is your RSA or elliptic curve key there to sign? Then see `quantum-check fix signatures`. From version 3.5.0, the gem `jwt` knows `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87`, with OpenSSL 3.5 or newer and version 3.0 or newer of the gem `openssl`. Everyone who checks your tokens must know the method first.

**Your own data.** From version 4.1 on, the gem `openssl` can use ML-KEM. `gem list openssl` shows your version:

```ruby
require "openssl"

# Once: make the key. The sender gets only public_pem.
private_key = OpenSSL::PKey.generate_key("ML-KEM-768")
public_pem = private_key.public_to_pem

# The sender. Send capsule, and never secret.
capsule, secret = OpenSSL::PKey.read(public_pem).encapsulate

# The receiver gets the same secret.
same = private_key.decapsulate(capsule)
```

The secret is the key for a cipher such as AES-256-GCM. Use ML-KEM together with X25519, as TLS does, and do not invent the way to join them. Ask someone who knows cryptography to look at it. When both sides are online at the same time, a TLS 1.3 connection with the new key exchange does all of this for you.

## Test

**Your site,** as visitors reach it. This needs the program `openssl` 3.5 or newer:

```sh
openssl s_client -connect www.example.com:443 -groups X25519MLKEM768 < /dev/null
```

It works when the answer has `Negotiated TLS1.3 group: X25519MLKEM768`.

**Connections that Ruby makes.** Start your own program through Quantum Check. It lists every server that the program asked, the key exchange of each one, and who has to change when it is an old one:

```sh
quantum-check watch -- ruby your_program.rb
quantum-check watch -- bin/rails runner 'YourClient.new.call'
```

If it sees no connection, your HTTP library does not follow the settings of the environment. Then start `quantum-check watch` alone. It shows an address on your own computer. Open that with the same library and the same options as in your program. An error about the certificate is expected, and the result is there all the same.

After an update of OpenSSL, restart Puma, Sidekiq and every other Ruby program, because they keep the old one until then.

## Undo

For TLS, put the old line back and start the program again. If you changed the policy on Red Hat 9, set the old one again without `:PQ`, and restart the computer.

For your own data, the old program cannot read the new values. So go live in two steps: first a version that reads both and still writes the old ones, then one that writes the new ones. Store the name of the method beside each value. Keep the old private key until no old value is left.

## Sources

Read on 28 December 2026.

- [Ruby: SSLContext, with groups and max_version](https://docs.ruby-lang.org/en/master/OpenSSL/SSL/SSLContext.html)
- [Ruby: PKey, with encapsulate and decapsulate](https://docs.ruby-lang.org/en/master/OpenSSL/PKey/PKey.html)
- [The gem openssl: changes in each version](https://github.com/ruby/openssl/blob/master/History.md)
- [Ruby: Net::HTTP](https://docs.ruby-lang.org/en/master/Net/HTTP.html)
- [The gem jwt: its methods](https://github.com/jwt/ruby-jwt/blob/main/README.md) and [its changes in each version](https://github.com/jwt/ruby-jwt/blob/main/CHANGELOG.md)
- [Ruby: official images](https://github.com/docker-library/docs/blob/master/ruby/README.md)
- [Kamal: its proxy](https://kamal-deploy.org/docs/configuration/proxy/)
- [OpenSSL 3.5: what is new](https://github.com/openssl/openssl/blob/openssl-3.5/NEWS.md)
- [Red Hat 9: the groups of the crypto policy](https://gitlab.com/redhat-crypto/fedora-crypto-policies/-/blob/rhel9/tests/outputs/DEFAULT-opensslcnf.txt) and [how to change it](https://gitlab.com/redhat-crypto/fedora-crypto-policies/-/blob/rhel9/update-crypto-policies.8.txt), read on 23 December 2026
