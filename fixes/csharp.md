# C# and .NET: post quantum key exchange in TLS, and ML-KEM for your own data

**Needs:** for TLS, Linux with OpenSSL 3.5 or newer, Windows 11 from 24H2 on or Windows Server 2025. For ML-KEM and ML-DSA in your own code, .NET 10 or newer, and a system that has them: `MLKem.IsSupported` tells you.

## Change

**TLS.** .NET uses the TLS of the system it runs on, so most of the change happens there:

| Your program runs on | What to do |
| --- | --- |
| Linux | With OpenSSL 3.5 or newer, .NET offers `X25519MLKEM768` by itself. `openssl version` shows yours |
| Containers | The image counts, not the computer below it. Microsoft's images for .NET 10 use Ubuntu 24.04, whose OpenSSL is too old. Take one with a newer system, such as `aspnet:10.0-resolute` |
| Windows 11 from 24H2 on, Windows Server 2025 | Install the current updates. The method is then there, but turned off. See below |
| Windows 10, Windows 11 before 24H2, Windows Server 2022 or older | It is not there. Move to a newer Windows. For visitors of a server, you can also put one that has it in front, such as nginx |
| Mac | Only for programs that call others, from .NET 10 on, with `DOTNET_SYSTEM_NET_SECURITY_USENETWORKFRAMEWORK=1` in the environment |

On Windows, open PowerShell as administrator. The first line shows the list of today, so write it down. The second turns the method on, and the third shows the new list:

```powershell
Get-TlsEccCurve
Enable-TlsEccCurve -Name x25519_mlkem768 -Position 0
Get-TlsEccCurve
```

The old names must still be there, below the new one. Without them, programs that do not know the new method cannot connect. This changes every program on that computer that uses the TLS of Windows. If your company sets "ECC Curve Order" with a group policy, the policy wins, so change it there.

Then look for these in your code, because they can turn the method off:

1. `SslProtocols.Tls12` alone, or `"SslProtocols": ["Tls12"]` in `appsettings.json`. The new key exchange needs TLS 1.3. Remove the setting, and the system chooses.
2. `ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12`. In .NET 10 it counts only for old classes such as `HttpWebRequest`, and you can remove it. In .NET Framework, first move the program to version 4.8 or newer. If you remove the line in an older one, it may use weaker versions of TLS.
3. A `CipherSuitesPolicy` without the names that start with `TLS_AES_` or `TLS_CHACHA20_`. These belong to TLS 1.3.
4. On Linux, a line with `Groups`, `Curves` or `MaxProtocol` in the settings file of OpenSSL. `openssl version -d` shows its folder.

On Red Hat 9, AlmaLinux 9 and Rocky Linux 9, the crypto policy of the system leaves the new key exchange out, also with OpenSSL 3.5. `update-crypto-policies --show` tells the policy. As root, set the same one with `:PQ` after it, such as `update-crypto-policies --set DEFAULT:PQ`, and restart the computer. This changes every program that follows the policy.

Also remove `SslProtocols.Tls` and `SslProtocols.Tls11`. They are weak today.

If your program stands behind IIS, nginx or a load balancer, the key exchange with visitors happens there.

This protects what someone records today and wants to read later. The certificate stays as it is. When the other side does not know the new method, the connection normally still works, with the old key exchange. A few old servers and firewalls fail because the first message is larger, so test the ones that you depend on.

**Your own data.** This makes keys and agrees on a secret with the classes in `System.Security.Cryptography`:

```csharp
using System.Security.Cryptography;

using MLKem mine = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);
using MLKem forOthers = MLKem.ImportEncapsulationKey(MLKemAlgorithm.MLKem768, mine.ExportEncapsulationKey());
forOthers.Encapsulate(out byte[] ciphertext, out byte[] secret);
byte[] same = mine.Decapsulate(ciphertext);
```

Ask `MLKem.IsSupported` first. It is `false` on a Mac and on older systems. Use ML-KEM together with an elliptic curve, as TLS does, and do not invent the way to join them. Ask someone who knows cryptography to look at it. For signatures, `MLDsa` is there too. See `quantum-check fix signatures`.

## Test

The tests need OpenSSL 3.5 or newer. Windows does not come with it, so run them on Linux or a Mac, or in Git Bash if its OpenSSL is new enough.

For a server of your own, with its name and port:

```sh
openssl s_client -connect localhost:5001 -groups X25519MLKEM768 < /dev/null
```

It works when the answer has `Negotiated TLS1.3 group: X25519MLKEM768`. With `handshake failure`, the server does not take it.

For a program that calls others, make a new, empty folder outside your project. There, start a server that takes only the new key exchange, with a throwaway certificate:

```sh
openssl req -x509 -newkey rsa:2048 -nodes -keyout test.key -out test.crt -subj /CN=localhost -addext subjectAltName=DNS:localhost -days 1
openssl s_server -accept 127.0.0.1:8443 -cert test.crt -key test.key -tls1_3 -groups X25519MLKEM768 -www
```

Then save this as `client.cs` in that folder and start it in another window with `dotnet run client.cs`, which .NET 10 and newer can do. The first start may download packages of .NET:

```csharp
using System.Security.Cryptography.X509Certificates;

var policy = new X509ChainPolicy { TrustMode = X509ChainTrustMode.CustomRootTrust, RevocationMode = X509RevocationMode.NoCheck };
policy.CustomTrustStore.Add(X509CertificateLoader.LoadCertificateFromFile("test.crt"));
using var client = new HttpClient(new SocketsHttpHandler { SslOptions = { CertificateChainPolicy = policy } });
using var answer = await client.GetAsync("https://localhost:8443");
Console.WriteLine($"connected: {answer.StatusCode}");
```

| Answer | Meaning |
| --- | --- |
| `connected: OK` | .NET and the system know the new key exchange |
| An error with `handshake` or `protocol version` | They do not. On a Mac, set the variable from the table above first |
| An error with `UntrustedRoot` | The program does not use the `test.crt` of this server |

Remove the folder after it.

## Undo

Put the old line back and start the program again. On Windows, this turns the method off:

```powershell
Disable-TlsEccCurve -Name x25519_mlkem768
```

Then compare with the list that you wrote down. If the name was in it before, put it back at its old place with `-Position`.

## Sources

Read on 23 December 2026.

- [Microsoft: TLS 1.3 with post quantum key exchange](https://learn.microsoft.com/en-us/security/saf/foundations/tls-1-3)
- [Microsoft: ASP.NET, Kestrel and Schannel with post quantum TLS](https://techcommunity.microsoft.com/blog/post-quantum-crypto-tech-blog/asp-net-kestrel-and-schannel-ga-with-tls-1-3-post-quantum-cryptography/4536649)
- [.NET: cryptography on each system](https://learn.microsoft.com/en-us/dotnet/standard/security/cross-platform-cryptography)
- [.NET: advice for TLS](https://learn.microsoft.com/en-us/dotnet/core/extensions/sslstream-best-practices)
- [.NET Framework: advice for TLS](https://learn.microsoft.com/en-us/dotnet/framework/network-programming/tls)
- [OpenSSL: the settings file](https://docs.openssl.org/3.5/man5/config/)
- [.NET 10: what is new, with TLS 1.3 on a Mac](https://learn.microsoft.com/en-us/dotnet/core/whats-new/dotnet-10/libraries)
- [.NET: container images](https://github.com/dotnet/dotnet-docker/blob/main/documentation/supported-tags.md)
- [Red Hat 9: the groups of the crypto policy](https://gitlab.com/redhat-crypto/fedora-crypto-policies/-/blob/rhel9/tests/outputs/DEFAULT-opensslcnf.txt) and [how to change it](https://gitlab.com/redhat-crypto/fedora-crypto-policies/-/blob/rhel9/update-crypto-policies.8.txt)
