# Swift: post quantum key exchange in TLS, and X-Wing for your own data

**Needs:** in an app, iOS 26, iPadOS 26, macOS 26 or visionOS 26. X-Wing is in watchOS 26 and tvOS 26 as well. On a server, version 2.37.1 or newer of `swift-nio-ssl`. For your own data on Linux, version 4.3.1 or newer of `swift-crypto`.

## Change

**TLS.** What to do depends on what makes the connection:

| Your program | What to do |
| --- | --- |
| An app with `URLSession`, the Network library, or a package that uses them, such as Alamofire | The system makes the connection. From the versions above on, it offers `X25519MLKEM768` by itself, without a change in your app. Older systems stay with the old key exchange |
| An app on Apple TV or Apple Watch | Apple's page about this does not name them. Test it |
| Vapor, or another program with SwiftNIO | `swift-nio-ssl` makes the connection. From 2.37.1 on it offers the new method by itself. Look for its version in `Package.resolved`, and run `swift package update` |
| The server that your app talks to | It has to know the method too, and this is often what is missing. See `quantum-check fix nginx` and the other guides for servers |

Then look for these in your code, because they turn the method off:

1. `tlsMaximumSupportedProtocolVersion = .TLSv12` in a `URLSessionConfiguration`, or the older `tlsMaximumSupportedProtocol`. The new method needs TLS 1.3. Remove the line.
2. `sec_protocol_options_set_max_tls_protocol_version` with `.TLSv12`, for the Network library. Remove it.
3. The functions that begin with `SSL`, such as `SSLCreateContext`. Apple has replaced this old library, which has no TLS 1.3. Use the Network library.
4. With SwiftNIO, `maximumTLSVersion = .tlsv12`, or `curves` with a list of your own. Remove them, or put `.x25519_MLKEM768` first in the list.

`tlsMinimumSupportedProtocolVersion = .TLSv12` can stay, because it only sets the lowest version. So can `NSExceptionMinimumTLSVersion` in `Info.plist` with `TLSv1.2` or `TLSv1.3`. The report still lists that one as `unknown`, as it does for the lowest version in the settings of a server, because the file does not say what a connection really uses. Lower ones are weak today, so remove them.

This protects what someone records today and wants to read later. When the server does not know the new method, the connection normally still works, with the old key exchange. A few old servers and firewalls fail because the first message is larger, so test the ones that you depend on.

**Your own data.** Is your RSA or elliptic curve key there to sign? Then see `quantum-check fix signatures`. CryptoKit has ML-DSA from the same versions on. If your key encrypts, or agrees on a key for data that you store or send, this part is for you.

CryptoKit has X-Wing, which joins ML-KEM-768 and X25519, as a part of HPKE. Where the sender has only the public key, it replaces `SecKeyCreateEncryptedData`, and `P256.KeyAgreement` or `Curve25519.KeyAgreement` with a new key for each message:

```swift
import CryptoKit
import Foundation

let suite = HPKE.Ciphersuite.XWingMLKEM768X25519_SHA256_AES_GCM_256
// Not secret, and the same on both sides.
let purpose = Data("invoice 42".utf8)

// Once: make the key. The sender gets only publicKey.
let privateKey = try XWingMLKEM768X25519.PrivateKey()
let publicKey = privateKey.publicKey

// The sender. Send capsule and sealed.
var sender = try HPKE.Sender(recipientKey: publicKey, ciphersuite: suite, info: purpose)
let capsule = sender.encapsulatedKey
let sealed = try sender.seal(Data("the text".utf8))

// The receiver. A wrong key or changed data gives an error.
var receiver = try HPKE.Recipient(privateKey: privateKey, ciphersuite: suite, info: purpose, encapsulatedKey: capsule)
let text = try receiver.open(sealed)
```

This key is gone when the program ends, so save it. The first value is secret and belongs in the keychain. The second one goes to the sender:

```swift
let secret = privateKey.integrityCheckedRepresentation
let forSender = publicKey.rawRepresentation

// Later: read them again.
let again = try XWingMLKEM768X25519.PrivateKey(integrityCheckedRepresentation: secret)
let theirs = try XWingMLKEM768X25519.PublicKey(rawRepresentation: forSender)
```

- **Older phones and Macs** do not have it. Write `if #available(iOS 26, macOS 26, *)` around it, and keep the old way for the others until you no longer support them.
- **On Linux,** write `import Crypto` and add `swift-crypto`. The names are the same. Versions 4.0.0 to 4.3.0 have a mistake in X-Wing that can give away memory, so take 4.3.1 or newer.
- **Is your key in the Secure Enclave today?** Then it never leaves the chip. The new private key is in the memory of your app while you use it.
- **Sizes:** the public key has 1,216 bytes and the capsule 1,120. Check the size of database columns and messages first.
- **The public key** must reach the sender in a way that nobody can change.
- **Who sent it?** This does not say it. Anyone with the public key can write a valid message. If that matters, let the sender sign it too.
- **Go live in two steps.** First a version that reads both forms and still writes the old one, then one that writes the new form. Users update at different times.
- **What you encrypted before** stays readable only with the old key. Encrypt it again with the new one, and keep the old key until that is done.

An AES key of 256 bits can stay as it is.

## Test

**Your app.** Start this on your Mac. It shows an address:

```sh
quantum-check watch
```

Open that address once with the `URLSession` of your app, with your own configuration. The iPhone Simulator reaches the Mac at the same address. For a real phone, add `--network`, and use the address that is shown then:

```swift
_ = try? await yourSession.data(from: URL(string: "https://127.0.0.1:50123")!)
```

An error about the certificate is expected. The result in the window of `quantum-check` says whether your app offered the new method. Remove the line after the test. A program for the command line or a server can be tested in the same way.

**Your server,** from a Mac with macOS 26 or newer:

```sh
nscurl --tls-diagnostics https://www.example.com
```

It works when the answer has `X25519MLKEM768` in the line `Negotiated TLS key exchange group (name)`.

## Undo

For TLS, put the old line or the old version of the package back. Apple's systems have no switch for this that you need.

For your own data, an old version of your app cannot read the new form. So keep the part that reads the new form when you go back to writing the old one, and keep both private keys until no data in either form is left.

## Sources

Read on 28 December 2026.

- [Apple: prepare your network for quantum secure encryption in TLS](https://support.apple.com/en-us/122756)
- [Apple: quantum secure workflows with CryptoKit](https://developer.apple.com/documentation/cryptokit/enhancing-your-app-s-privacy-and-security-with-quantum-secure-workflows)
- [Apple: X-Wing in CryptoKit](https://developer.apple.com/documentation/cryptokit/xwingmlkem768x25519)
- [Apple: the highest TLS version of URLSession](https://developer.apple.com/documentation/foundation/urlsessionconfiguration/tlsmaximumsupportedprotocolversion)
- [Apple: the lowest TLS version in Info.plist](https://developer.apple.com/documentation/bundleresources/information-property-list/nsexceptionminimumtlsversion)
- [swift-nio-ssl: changes in each version](https://github.com/apple/swift-nio-ssl/releases)
- [swift-crypto: about this package](https://github.com/apple/swift-crypto/blob/main/README.md) and [the mistake in X-Wing](https://github.com/apple/swift-crypto/security/advisories/GHSA-9m44-rr2w-ppp7)
