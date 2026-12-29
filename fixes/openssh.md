# OpenSSH: post quantum key exchange on, old methods off

**Needs:** OpenSSH 9.9 or newer on both sides for `mlkem768x25519-sha256`. From 10.0 on it is the first choice without any setting. `ssh -V` shows the version.

## Change

Keep a second connection open while you work, so that you cannot lock yourself out. Keep a copy of `sshd_config` too.

A `KexAlgorithms` line replaces the good defaults. With OpenSSH 10.0 or newer, remove the line. If you need one, or use 9.9, this is a good one:

```text
KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256
```

The first two use a post quantum method together with X25519. The last one is for programs that do not know them yet. OpenSSH 9.0 to 9.8 does not know the first name. Leave it out there, and the second one still protects you.

Then remove these old names from your other lines:

| Line | Remove | Use |
| --- | --- | --- |
| `HostKeyAlgorithms`, `PubkeyAcceptedAlgorithms` | `ssh-rsa`, `ssh-dss` | no line at all, because the defaults are good. A short list of your own locks out everyone with another kind of key, such as ECDSA or a security key |
| `KexAlgorithms` | every name that ends with `-sha1` | the line above |
| `Ciphers` | `3des-cbc`, names with `arcfour`, names that end with `-cbc` | no line at all, because the defaults are good |
| `MACs` | names with `md5` or `sha1` | `MACs -hmac-sha1*`, which takes them out of the defaults |

Settings can also be in files that `sshd_config` includes, such as those in `/etc/ssh/sshd_config.d`. The first line with a name wins, so look there too.

The client has the same lines in `ssh_config` and in `~/.ssh/config`. Remove the old names there too. `ssh -G server.example.com` shows what the client will use, and no service needs a reload.

`ssh-rsa` is the old signature with SHA-1. An RSA key of 2048 bits or more still works with `rsa-sha2-512`.

## Test

```sh
sudo sshd -t
ssh -v you@server.example.com true 2>&1 | grep "kex: algorithm"
```

The first command prints nothing when the settings are right. Then reload the service, for example with `sudo systemctl reload ssh` or `sudo systemctl reload sshd`. The second one must show `mlkem768x25519-sha256`. `sudo sshd -T` shows everything the server will use, also from included files.

Connect with every program that you use, such as backups and deployments, before you close the second connection. From 10.1 on, `ssh` warns by itself when a server has no post quantum key exchange.

## Undo

Put the copy of `sshd_config` back, run `sudo sshd -t` and reload the service.

## Sources

Read on 20 December 2026.

- [OpenSSH: post quantum cryptography](https://www.openssh.org/pq.html)
- [OpenSSH: changes in each version](https://www.openssh.org/releasenotes.html)
- [OpenSSH: sshd_config](https://man.openbsd.org/sshd_config.5)
