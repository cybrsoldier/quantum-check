// SPDX-License-Identifier: Apache-2.0

package code

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/cybrsoldier/quantum-check/engine"
)

func TestSwiftCryptoKit(t *testing.T) {
	const kit = "import CryptoKit\n"
	checkBound(t, "input.swift", []boundCase{
		{"new keys", kit + "let a = P256.Signing.PrivateKey()\nlet b = P384.KeyAgreement.PrivateKey(compactRepresentable: false)\nlet c = Curve25519.Signing.PrivateKey()\nlet d = Curve25519.KeyAgreement.PrivateKey()\nlet e = try SecureEnclave.P256.Signing.PrivateKey(accessControl: access)\nlet f = CryptoKit.P521.Signing.PrivateKey()\n",
			[]string{"2 ECC P-256 key_generation at_risk", "3 ECC P-384 key_generation at_risk", "4 Ed25519 key_generation at_risk", "5 X25519 key_generation at_risk", "6 ECC P-256 key_generation at_risk", "7 ECC P-521 key_generation at_risk"}},
		{"keys that are read", kit + "let a = try P256.Signing.PrivateKey(rawRepresentation: data)\nlet b = try? P256.Signing.PublicKey(pemRepresentation: text)\nlet c = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: data)\n",
			[]string{"2 ECC P-256 key_loading at_risk", "3 ECC P-256 key_loading at_risk", "4 X25519 key_loading at_risk"}},
		{"what keys do", kit + "let key = P256.Signing.PrivateKey()\nlet s = try key.signature(for: data)\nlet ok = key.publicKey.isValidSignature(s, for: data)\nlet secret = try mine.sharedSecretFromKeyAgreement(with: other)\nlet k = secret.hkdfDerivedSymmetricKey(using: SHA256.self, salt: salt, sharedInfo: info, outputByteCount: 32)\nlet x = secret.x963DerivedSymmetricKey(using: Insecure.SHA1.self, sharedInfo: info, outputByteCount: 32)\nlet t = try wallet.signature(for: data)\n",
			[]string{"2 ECC P-256 key_generation at_risk", "3 ECC P-256 signature at_risk", "4 ECC P-256 signature at_risk", "5 ECC key_establishment at_risk", "7 SHA-1 key_derivation at_risk", "8 signature unknown", "6 HKDF key_derivation unknown"}},
		{"new methods", kit + "let a = try MLKEM768.PrivateKey()\nlet b = try a.publicKey.encapsulate()\nlet c = try MLKEM1024.PublicKey(rawRepresentation: data)\nlet d = try MLDSA65.PrivateKey()\nlet e = try d.signature(for: data)\nlet f = try XWingMLKEM768X25519.PrivateKey.generate()\nlet g = try SecureEnclave.MLDSA87.PrivateKey()\n",
			[]string{"2 ML-KEM 768 key_generation unknown", "3 ML-KEM 768 key_establishment unknown", "4 ML-KEM 1024 key_loading unknown", "5 ML-DSA 65 key_generation unknown", "6 ML-DSA 65 signature unknown", "7 ML-KEM 768 key_generation unknown", "8 ML-DSA 87 key_generation unknown"}},
		{"HPKE", kit + "var a = try HPKE.Sender(recipientKey: key, ciphersuite: .P256_SHA256_AES_GCM_256, info: info)\nlet suite = HPKE.Ciphersuite.Curve25519_SHA256_ChachaPoly\nvar b = try HPKE.Recipient(privateKey: key, ciphersuite: suite, info: info, encapsulatedKey: e)\nvar c = try HPKE.Sender(recipientKey: key, ciphersuite: other, info: info)\n",
			[]string{"2 ECC P-256 key_establishment at_risk", "4 X25519 key_establishment at_risk", "5 key_establishment unknown"}},
		{"hashes and ciphers", kit + "let a = SHA256.hash(data: data)\nvar b = SHA512()\nb.update(data: data)\nlet c = Insecure.MD5.hash(data: data)\nlet key = SymmetricKey(size: .bits128)\nlet d = try AES.GCM.seal(data, using: key)\nlet e = try ChaChaPoly.open(box, using: key)\nlet f = HMAC<SHA384>.authenticationCode(for: data, using: key)\nlet g = HMAC<Insecure.SHA1>.isValidAuthenticationCode(f, authenticating: data, using: key)\nlet h = HKDF<SHA256>.deriveKey(inputKeyMaterial: key, outputByteCount: 32)\nlet i = try AES.KeyWrap.wrap(key, using: other)\nlet j = SHA3_256.hash(data: data)\n",
			[]string{"5 MD5 unknown unknown", "10 SHA-1 mac at_risk", "2 SHA-256 hash unknown", "3 SHA-512 hash unknown", "7 AES 128 encryption unknown", "8 ChaCha20-Poly1305 encryption unknown", "9 HMAC-SHA-384 mac unknown", "11 HKDF key_derivation unknown", "12 AES key_wrap unknown", "13 SHA3-256 hash unknown"}},
		{"CryptoExtras", "import Crypto\nimport _CryptoExtras\nlet a = try _RSA.Signing.PrivateKey(keySize: .bits2048)\nlet b = try a.signature(for: digest, padding: .insecurePKCS1v1_5)\nlet c = try _RSA.Encryption.PublicKey(pemRepresentation: pem)\nlet d = try c.encrypt(data, padding: .PKCS1_OAEP)\nlet e = try AES._CBC.encrypt(data, using: key, iv: iv)\nlet f = try KDF.Insecure.PBKDF2.deriveKey(from: p, salt: s, using: .sha256, outputByteCount: 32, rounds: 1000)\n",
			[]string{"3 RSA 2048 key_generation at_risk", "4 RSA 2048 signature at_risk", "5 RSA key_loading at_risk", "6 RSA unknown at_risk", "7 AES encryption unknown", "8 PBKDF2 key_derivation unknown"}},
		{"secp256k1", "import P256K\nlet a = try P256K.Signing.PrivateKey()\nlet b = try secp256k1.Schnorr.PrivateKey(dataRepresentation: data)\nlet c = try b.signature(for: digest)\n",
			[]string{"2 ECC secp256k1 key_generation at_risk", "3 ECC secp256k1 key_loading at_risk", "4 ECC secp256k1 signature at_risk"}},
		{"without the import", "let a = SHA256.hash(data: data)\nlet b = P256.Signing.PrivateKey()\n", []string{"2 ECC P-256 key_generation at_risk", "1 SHA-256 hash unknown"}},
		{"the project's own types", kit + "enum SHA256 { static func hash(data: Data) -> Int { 1 } }\nstruct P256 { struct Signing { struct PrivateKey {} } }\nlet a = SHA256.hash(data: data)\nlet b = P256.Signing.PrivateKey()\n", nil},
	})
}

func TestSwiftAppleLibraries(t *testing.T) {
	checkBound(t, "input.swift", []boundCase{
		{"keys of Security", "let a: [String: Any] = [kSecAttrKeyType as String: kSecAttrKeyTypeRSA, kSecAttrKeySizeInBits as String: 2048]\nvar error: Unmanaged<CFError>?\nguard let key = SecKeyCreateRandomKey(a as CFDictionary, &error) else { return }\nlet s = SecKeyCreateSignature(key, .rsaSignatureMessagePSSSHA256, data as CFData, &error)\nlet pub = SecKeyCopyPublicKey(key)!\nSecKeyVerifySignature(pub, .rsaSignatureDigestPKCS1v15SHA1, d, s, nil)\nSecKeyCreateEncryptedData(pub, SecKeyAlgorithm.rsaEncryptionOAEPSHA256, d, nil)\n",
			[]string{"3 RSA 2048 key_generation at_risk", "4 RSA 2048 signature at_risk", "6 RSA 2048 signature at_risk", "6 SHA-1 signature at_risk", "7 RSA 2048 unknown at_risk"}},
		{"elliptic curves of Security", "var q = [CFString: Any]()\nq[kSecAttrKeyType] = kSecAttrKeyTypeECSECPrimeRandom\nq[kSecAttrKeySizeInBits] = NSNumber(value: 384)\nvar pub: SecKey?, priv: SecKey?\nSecKeyGeneratePair(q as CFDictionary, &pub, &priv)\nlet s = SecKeyCreateSignature(priv!, .ecdsaSignatureMessageX962SHA384, d, nil)\nSecKeyCopyKeyExchangeResult(priv!, .ecdhKeyExchangeStandardX963SHA256, other, p as CFDictionary, nil)\nSecKeyCreateEncryptedData(pub!, .eciesEncryptionCofactorVariableIVX963SHA256AESGCM, d, nil)\n",
			[]string{"5 ECC P-384 key_generation at_risk", "6 ECC P-384 signature at_risk", "7 ECC P-384 key_establishment at_risk", "8 ECC P-384 key_establishment at_risk"}},
		{"keys that are read", "let a = SecKeyCreateWithData(d as CFData, [kSecAttrKeyType: kSecAttrKeyTypeRSA, kSecAttrKeyClass: kSecAttrKeyClassPublic] as CFDictionary, nil)\nlet b = SecKeyCreateWithData(d, attributes, nil)\nlet c = SecCertificateCreateWithData(nil, d as CFData)\nSecPKCS12Import(d as CFData, o as CFDictionary, &items)\nSecTrustEvaluateWithError(trust, &error)\n",
			[]string{"1 RSA key_loading at_risk", "2 key_loading unknown", "3 key_loading unknown", "4 key_loading unknown", "5 signature unknown"}},
		{"a method from elsewhere", "func sign(_ data: Data, with key: SecKey, algorithm: SecKeyAlgorithm) -> Data? {\n    SecKeyCreateSignature(key, algorithm, data as CFData, nil) as Data?\n}\nSecKeyCreateSignature(key, usePSS ? .rsaSignatureMessagePSSSHA256 : .ecdsaSignatureMessageX962SHA256, d, nil)\n",
			[]string{"2 signature unknown", "4 RSA signature at_risk", "4 ECC signature at_risk"}},
		{"CommonCrypto", "import CommonCrypto\nCC_MD5(p, CC_LONG(d.count), &out)\nCC_SHA256(p, CC_LONG(d.count), &out)\nCC_SHA1_Init(&context)\nCCHmac(CCHmacAlgorithm(kCCHmacAlgSHA1), k, k.count, p, 1, &out)\nCCHmac(CCHmacAlgorithm(kCCHmacAlgSHA512), k, k.count, p, 1, &out)\nCCCrypt(CCOperation(kCCEncrypt), CCAlgorithm(kCCAlgorithmAES128), CCOptions(kCCOptionPKCS7Padding), k, kCCKeySizeAES256, iv, a, b, c, e, &n)\nCCCrypt(CCOperation(kCCEncrypt), CCAlgorithm(kCCAlgorithmDES), CCOptions(kCCOptionECBMode), k, kCCKeySizeDES, nil, a, b, c, e, &n)\nCCKeyDerivationPBKDF(CCPBKDFAlgorithm(kCCPBKDF2), p, 1, s, 1, CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA1), 1000, &out, 32)\nCCCrypt(operation, algorithm, options, k, k.count, iv, a, b, c, e, &n)\nCCCryptorCreateWithMode(op, CCMode(kCCModeCTR), CCAlgorithm(kCCAlgorithmAES), CCPadding(ccNoPadding), iv, k, 16, nil, 0, 0, 0, &ref)\n",
			[]string{"2 MD5 unknown unknown", "4 SHA-1 unknown unknown", "5 SHA-1 mac at_risk", "8 DES unknown unknown", "9 SHA-1 key_derivation at_risk", "3 SHA-256 hash unknown", "6 HMAC-SHA-512 mac unknown", "7 AES 256 encryption unknown", "10 encryption unknown", "11 AES 128 encryption unknown"}},
		{"OpenSSL", "import OpenSSL\nlet a = RSA_generate_key_ex(rsa, 2048, e, nil)\nEVP_DigestInit_ex(ctx, EVP_sha256(), nil)\n", []string{"2 RSA 2048 key_generation at_risk", "3 SHA-256 hash unknown"}},
		{"such a function without the library", "RSA_generate_key_ex(rsa, 2048, e, nil)\n", nil},
	})
	names := ""
	for _, item := range scanOne(t, "input.swift", "let algorithm: SecKeyAlgorithm = .rsaEncryptionOAEPSHA512\nenum Kind { case a\n  var method: SecKeyAlgorithm { .ecdsaSignatureMessageX962SHA256 }\n}\nlet token = \"RS256\"\n", Defaults()).Observations {
		names += fmt.Sprintln(item.Line, item.Kind, item.Algorithm)
	}
	if want := "1 NAMED RSA\n3 NAMED ECC\n5 NAMED RSA\n"; names != want {
		t.Errorf("only named: got %q, want %q", names, want)
	}
}

func TestSwiftOtherLibraries(t *testing.T) {
	checkBound(t, "input.swift", []boundCase{
		{"CryptoSwift", "import CryptoSwift\nlet a = \"text\".md5()\nlet b = data.sha256().toHexString()\nlet c = Digest.sha1(bytes)\nlet d = try AES(key: key, blockMode: CBC(iv: iv), padding: .pkcs7).encrypt(bytes)\nlet e = try AES(key: \"0123456789abcdef\", iv: \"0123456789abcdef\")\nlet gcm = GCM(iv: iv, mode: .combined)\nlet f = try AES(key: key, blockMode: gcm, padding: .noPadding)\nlet g = try HMAC(key: key, variant: .sha2(.sha256)).authenticate(bytes)\nlet h = try HMAC(key: key).authenticate(bytes)\nlet i = try PKCS5.PBKDF2(password: p, salt: s, iterations: 4096, keyLength: 32, variant: .sha1).calculate()\nlet j = try RSA(keySize: 1024)\nlet k = try j.sign(bytes)\nlet l = try j.encrypt(bytes, variant: .pksc1v15)\nlet m = try ChaCha20(key: key, iv: iv)\nlet n = SHA3(variant: .sha512).calculate(for: bytes)\nlet o = try Blowfish(key: key, padding: .pkcs7)\n",
			[]string{"2 MD5 unknown unknown", "4 SHA-1 unknown unknown", "10 MD5 mac at_risk", "11 SHA-1 key_derivation at_risk", "12 RSA 1024 key_generation at_risk", "13 RSA 1024 signature at_risk", "14 RSA 1024 unknown at_risk", "17 Blowfish unknown unknown",
				"3 SHA-256 hash unknown", "5 AES encryption unknown", "6 AES encryption unknown", "8 AES encryption unknown", "9 HMAC-SHA-256 mac unknown", "15 ChaCha20 encryption unknown", "16 SHA3-512 hash unknown"}},
		{"names of CryptoSwift without it", "let a = \"text\".md5()\nlet b = AES(key: key, iv: iv)\n", nil},
		{"JWTKit", "import JWTKit\nlet keys = JWTKeyCollection()\nawait keys.add(hmac: \"secret\", digestAlgorithm: .sha256)\nlet key = try ES256PrivateKey(pem: pem)\nawait keys.add(ecdsa: key, kid: \"a\")\nawait keys.add(rsa: Insecure.RSA.PrivateKey(pem: pem), digestAlgorithm: .sha256)\nawait keys.add(eddsa: EdDSA.PrivateKey(curve: .ed25519))\nlet token = try await keys.sign(payload)\nlet signers = JWTSigners()\nsigners.use(.rs256(key: .public(pem: pem)))\nsigners.use(.hs512(key: \"secret\"))\nlet s = JWTSigner.es384(key: k)\n",
			[]string{"4 ECC P-256 key_loading at_risk", "5 ECC P-256 signature at_risk", "6 RSA key_loading at_risk", "6 RSA signature at_risk", "7 Ed25519 key_generation at_risk", "7 Ed25519 signature at_risk", "10 RSA signature at_risk", "12 ECC P-384 signature at_risk",
				"3 HMAC-SHA-256 mac unknown", "8 signature unknown", "11 HMAC-SHA-512 mac unknown"}},
		{"Vapor", "import JWT\nimport Vapor\nfunc routes(_ app: Application) async throws {\n    await app.jwt.keys.add(hmac: \"secret\", digestAlgorithm: .sha384)\n    app.get(\"me\") { req async throws -> HTTPStatus in\n        let payload = try await req.jwt.verify(as: Payload.self)\n        return .ok\n    }\n}\n",
			[]string{"4 HMAC-SHA-384 mac unknown", "6 signature unknown"}},
		{"passwords and key lists in Vapor", "import JWT\nimport Vapor\nfunc a(_ app: Application, _ user: User) async throws {\n    try await app.jwt.keys.add(jwksJSON: text)\n    user.hash = try Bcrypt.hash(password, cost: 12)\n    guard try Bcrypt.verify(password, created: user.hash) else { return }\n}\n",
			[]string{"4 key_loading unknown", "5 bcrypt key_derivation unknown", "6 bcrypt key_derivation unknown"}},
		{"Swift-JWT", "import SwiftJWT\nvar jwt = JWT(claims: claims)\nlet signer = JWTSigner.rs256(privateKey: key)\nlet text = try jwt.sign(using: signer)\nlet verifier = JWTVerifier.es256(publicKey: key)\nlet ok = JWT<Claims>.verify(text, using: verifier)\n",
			[]string{"3 RSA signature at_risk", "4 RSA signature at_risk", "5 ECC P-256 signature at_risk", "6 ECC P-256 signature at_risk"}},
		{"JOSESwift", "import JOSESwift\nlet header = JWSHeader(algorithm: .RS256)\nlet signer = Signer(signatureAlgorithm: .RS256, key: key)\nlet encrypter = Encrypter(keyManagementAlgorithm: .RSAOAEP256, contentEncryptionAlgorithm: .A256CBCHS512, encryptionKey: key)\n",
			[]string{"3 RSA signature at_risk", "4 RSA unknown at_risk", "4 AES 256 encryption unknown", "4 HMAC-SHA-512 mac unknown"}},
		{"swift-sodium", "import Sodium\nlet sodium = Sodium()\nlet pair = sodium.box.keyPair()!\nlet a = sodium.box.seal(message: m, recipientPublicKey: p, senderSecretKey: s)\nlet b = sodium.secretBox.seal(message: m, secretKey: k)\nlet c = sodium.sign.signature(message: m, secretKey: s)\nlet d = sodium.pwHash.str(passwd: p, opsLimit: 1, memLimit: 2)\nlet e = sodium.aead.xchacha20poly1305ietf.encrypt(message: m, secretKey: k)\n",
			[]string{"3 X25519 key_generation at_risk", "4 X25519 key_establishment at_risk", "6 Ed25519 signature at_risk", "5 XSalsa20-Poly1305 encryption unknown", "7 Argon2 key_derivation unknown", "8 XChaCha20-Poly1305 encryption unknown"}},
		{"SwiftyRSA", "import SwiftyRSA\nlet pub = try PublicKey(pemEncoded: pem)\nlet sealed = try ClearMessage(string: text, using: .utf8).encrypted(with: pub, padding: .PKCS1)\nlet s = try clear.signed(with: key, digestType: .sha1)\nlet pair = try SwiftyRSA.generateRSAKeyPair(sizeInBits: 2048)\n",
			[]string{"2 RSA key_loading at_risk", "3 RSA unknown at_risk", "4 RSA signature at_risk", "4 SHA-1 signature at_risk", "5 RSA 2048 key_generation at_risk"}},
		{"BlueRSA and BlueECC", "import CryptorRSA\nimport CryptorECC\nlet a = try CryptorRSA.createPrivateKey(withPEM: pem)\nlet b = try text.signed(with: a, algorithm: .sha256)\nlet c = try ECPrivateKey.make(for: .prime256v1)\nlet d = try message.sign(with: c)\n",
			[]string{"3 RSA key_loading at_risk", "4 RSA signature at_risk", "5 ECC P-256 key_generation at_risk", "6 ECC P-256 signature at_risk"}},
		{"certificates", "import X509\nimport NIOSSL\nlet a = try Certificate(version: .v3, serialNumber: n, publicKey: k, notValidBefore: x, notValidAfter: y, issuer: i, subject: s, signatureAlgorithm: .ecdsaWithSHA256, extensions: e, issuerPrivateKey: key)\nlet b = try Certificate(pemEncoded: text)\nlet c = try NIOSSLCertificate.fromPEMFile(path)\nlet d = try NIOSSLPrivateKey(file: path, format: .pem)\n",
			[]string{"3 ECC signature at_risk", "6 key_loading unknown", "4 key_loading unknown", "5 key_loading unknown"}},
		{"BlueCryptor", "import Cryptor\nlet a = Digest(using: .md5).update(string: text)?.final()\nlet b = HMAC(using: .sha256, key: key)\nlet c = try Cryptor(operation: .encrypt, algorithm: .aes, options: .pkcs7Padding, key: key, iv: iv)\n",
			[]string{"2 MD5 unknown unknown", "3 HMAC-SHA-256 mac unknown", "4 AES encryption unknown"}},
	})
}

func TestSwiftTLSSettings(t *testing.T) {
	got := func(source string) (list []string) {
		for _, item := range scanOne(t, "input.swift", source, Defaults()).Observations {
			if item.Purpose == "protocol_configuration" || item.Purpose == "key_establishment" {
				list = append(list, fmt.Sprintf("%d %s %s %s", item.Line, strings.TrimSpace(item.Algorithm+" "+item.ProtocolVersion), item.Kind, item.Result))
			}
		}
		return list
	}
	for _, tc := range []boundCase{
		{"URLSession", "let c = URLSessionConfiguration.default\nc.tlsMinimumSupportedProtocolVersion = .TLSv10\nc.tlsMaximumSupportedProtocolVersion = .TLSv12\nc.tlsMinimumSupportedProtocol = .tlsProtocol11\nc.tlsMinimumSupportedProtocolVersion = tls_protocol_version_t.TLSv12\n",
			[]string{"2 legacy TLS 1.0 CONFIGURED at_risk", "3 TLS 1.2 CONFIGURED at_risk", "4 legacy TLS 1.1 CONFIGURED at_risk", "5 TLS 1.2 INVENTORY unknown"}},
		{"Network", "let options = NWProtocolTLS.Options()\nsec_protocol_options_set_min_tls_protocol_version(options.securityProtocolOptions, .TLSv11)\nsec_protocol_options_set_max_tls_protocol_version(options.securityProtocolOptions, .TLSv12)\nsec_protocol_options_append_tls_ciphersuite(options.securityProtocolOptions, tls_ciphersuite_t(rawValue: TLS_RSA_WITH_AES_128_GCM_SHA256)!)\n",
			[]string{"2 legacy TLS 1.1 CONFIGURED at_risk", "3 TLS 1.2 CONFIGURED at_risk", "4 RSA CONFIGURED at_risk", "1 TLS INVENTORY unknown"}},
		{"Secure Transport", "let context = SSLCreateContext(nil, .clientSide, .streamType)!\nSSLSetProtocolVersionMin(context, .sslProtocol3)\nSSLSetProtocolVersionMax(context, SSLProtocol.tlsProtocol12)\n",
			[]string{"2 legacy TLS SSL 3.0 CONFIGURED at_risk", "3 TLS 1.2 CONFIGURED at_risk", "1 TLS INVENTORY unknown"}},
		{"NIOSSL", "import NIOSSL\nvar c = TLSConfiguration.makeClientConfiguration()\nc.minimumTLSVersion = .tlsv1\nc.maximumTLSVersion = .tlsv12\nc.curves = [.x25519_MLKEM768, .x25519]\nc.cipherSuiteValues = [.TLS_RSA_WITH_AES_128_CBC_SHA]\n",
			[]string{"3 legacy TLS 1.0 CONFIGURED at_risk", "4 TLS 1.2 CONFIGURED at_risk", "5 X25519MLKEM768 CONFIGURED unknown", "6 RSA CONFIGURED at_risk", "5 X25519 NAMED unknown", "2 TLS INVENTORY unknown"}},
		{"one of two", "c.tlsMaximumSupportedProtocolVersion = old ? .TLSv12 : .TLSv13\nc.tlsMaximumSupportedProtocolVersion = version\n", []string{"1 TLS 1.2 CONFIGURED at_risk", "1 TLS 1.3 INVENTORY unknown"}},
		{"nothing about TLS", "chart.curves = [.x25519]\nlet minimumTLSVersion = 3\n", nil},
	} {
		if list := got(tc.source); fmt.Sprint(list) != fmt.Sprint(tc.want) {
			t.Errorf("%s: got %q, want %q", tc.name, list, tc.want)
		}
	}
}

// A name can get its value in many ways, and each of them can also leave it
// open.
func TestWhatASwiftFileKnows(t *testing.T) {
	const kit = "import CryptoKit\n"
	checkBound(t, "input.swift", []boundCase{
		{"a property with its type", kit + "final class A {\n    private let key: P256.Signing.PrivateKey\n    init(key: P256.Signing.PrivateKey) { self.key = key }\n    func go(_ d: Data) throws { _ = try key.signature(for: d) }\n    func other(_ d: Data) throws { _ = try self.key.signature(for: d) }\n}\n",
			[]string{"5 ECC P-256 signature at_risk", "6 ECC P-256 signature at_risk"}},
		{"a property with its value", kit + "struct A {\n    let key = Curve25519.Signing.PrivateKey()\n    func go(_ d: Data) throws -> Data { try key.signature(for: d) }\n}\n", []string{"3 Ed25519 key_generation at_risk", "4 Ed25519 signature at_risk"}},
		{"a property that is worked out", "struct A {\n    var method: SecKeyAlgorithm { .rsaEncryptionOAEPSHA256 }\n    var other: SecKeyAlgorithm {\n        get { return .rsaSignatureMessagePSSSHA256 }\n    }\n    func go() {\n        SecKeyCreateEncryptedData(key, method, d, nil)\n        SecKeyCreateSignature(key, self.other, d, nil)\n    }\n}\n",
			[]string{"7 RSA unknown at_risk", "8 RSA signature at_risk"}},
		{"what a function gives", kit + "class A {\n    func load() throws -> P384.Signing.PrivateKey { try store.read() }\n    func make() -> SecKey? { SecKeyCreateRandomKey([kSecAttrKeyType: kSecAttrKeyTypeRSA] as CFDictionary, nil) }\n    func go() throws {\n        let s = try load().signature(for: d)\n        SecKeyCreateSignature(make()!, method, d, nil)\n    }\n}\n",
			[]string{"4 RSA key_generation at_risk", "6 ECC P-384 signature at_risk", "7 RSA signature at_risk"}},
		{"a constant of a type", "enum Settings {\n    static let bits = 4096\n    enum Method { static let sign: SecKeyAlgorithm = .ecdsaSignatureDigestX962SHA256 }\n}\nlet a = [kSecAttrKeyType: kSecAttrKeyTypeRSA, kSecAttrKeySizeInBits: Settings.bits] as CFDictionary\nSecKeyCreateRandomKey(a, nil)\nSecKeyCreateSignature(k, Settings.Method.sign, d, nil)\n",
			[]string{"6 RSA 4096 key_generation at_risk", "7 ECC signature at_risk"}},
		{"another name for a type", kit + "typealias Signer = P256.Signing\ntypealias Mac = HMAC<SHA512>\nlet a = Signer.PrivateKey()\nlet b = Mac.authenticationCode(for: d, using: k)\n", []string{"4 ECC P-256 key_generation at_risk", "5 HMAC-SHA-512 mac unknown"}},
		{"if let and guard let", kit + "if let key = try? P256.Signing.PrivateKey(pemRepresentation: p), let s = try? key.signature(for: d) {\n    print(key.publicKey.isValidSignature(s, for: d))\n} else if let other = try? P384.Signing.PrivateKey(pemRepresentation: p) {\n    _ = try? other.signature(for: d)\n}\n",
			[]string{"2 ECC P-256 key_loading at_risk", "2 ECC P-256 signature at_risk", "3 ECC P-256 signature at_risk", "4 ECC P-384 key_loading at_risk", "5 ECC P-384 signature at_risk"}},
		{"another value in a part that may not run", "var k = SecKeyCreateRandomKey([kSecAttrKeyType: kSecAttrKeyTypeRSA] as CFDictionary, nil)\nif x { k = SecKeyCreateRandomKey([kSecAttrKeyType: kSecAttrKeyTypeEC] as CFDictionary, nil) }\nSecKeyCreateSignature(k, m, d, nil)\n",
			[]string{"1 RSA key_generation at_risk", "2 ECC key_generation at_risk", "3 RSA signature at_risk", "3 ECC signature at_risk"}},
		{"in closures", kit + "let key = P256.Signing.PrivateKey()\nqueue.async { [weak self] in\n    _ = try? key.signature(for: d)\n}\nitems.map { (key: P521.Signing.PrivateKey, n: Int) -> Data in try! key.signature(for: d) }\nload { result, error in _ = SHA256.hash(data: result) } failure: { _ = SHA512.hash(data: $0) }\n",
			[]string{"2 ECC P-256 key_generation at_risk", "4 ECC P-256 signature at_risk", "6 ECC P-521 signature at_risk", "7 SHA-256 hash unknown", "7 SHA-512 hash unknown"}},
		{"in a switch", kit + "switch kind {\ncase .new where ready: let k = P256.Signing.PrivateKey(); _ = try k.signature(for: d)\ncase .old(let k): _ = Insecure.SHA1.hash(data: k)\ndefault: break\n}\n", []string{"3 ECC P-256 key_generation at_risk", "3 ECC P-256 signature at_risk", "4 SHA-1 unknown unknown"}},
		{"code in a text", kit + "print(\"a \\(SHA256.hash(data: d)) b \\(\"c \\(Insecure.MD5.hash(data: d))\")\")\nlet t = \"\"\"\n  \\(SHA384.hash(data: d))\n  SHA512.hash(data: d)\n  \"\"\"\nlet r = #\"\\(SHA512.hash(data: d))\"#\n", []string{"2 MD5 unknown unknown", "2 SHA-256 hash unknown", "4 SHA-384 hash unknown"}},
		{"over lines", kit + "let s = try P256.Signing\n    .PrivateKey() // new\n    /* a /* comment */ */\n    .signature(\n        for: data\n    )\n", []string{"2 ECC P-256 key_generation at_risk", "5 ECC P-256 signature at_risk"}},
		{"conditions of the build", "#if canImport(CryptoKit)\nimport CryptoKit\n#else\nimport Crypto\n#endif\n@available(iOS 13, *)\npublic final class A { @objc public static func go() { _ = SHA256.hash(data: d) } }\nif #available(iOS 14, *), x < 3, y > 2 { _ = SHA384.hash(data: d) }\n", []string{"7 SHA-256 hash unknown", "8 SHA-384 hash unknown"}},
	})
}

func TestWhatIsNoCallInSwift(t *testing.T) {
	checkBound(t, "input.swift", []boundCase{
		{"comments and texts", "import CryptoKit\n// SHA256.hash(data: d)\n/* P256.Signing.PrivateKey() */\nlet a = \"SHA256.hash(data: d)\"\nlet b = #\"\\(P256.Signing.PrivateKey())\"#\n", nil},
		{"names only", "import CryptoKit\nfunc a(_ key: P256.Signing.PrivateKey, box: AES.GCM.SealedBox) -> SHA256.Digest? { nil }\nif x is P256.Signing.PublicKey { }\nlet n = SHA256.byteCount\nlet same = kind == SHA256.self\nlet k = SymmetricKey(size: .bits256)\n", nil},
		{"other types", "let a = MyKit.P256.Signing.PrivateKey()\nlet b = RSA(keySize: 2048)\nlet c = HMAC(key: k)\nlet d = Digest.md5(x)\nlet e = JWTSigner.rs256(privateKey: k)\n", nil},
		{"methods with such names", "let a = totp.verify(token)\nlet b = invoice.sign(with: name)\nclient.add(rsa: 1)\nsession.jwt.verify()\nx.signature(for: y)\n", nil},
	})
}

func TestOddSwiftSources(t *testing.T) {
	for _, source := range []string{
		"", "\"", "\"\"", "\"\"\"", "\"\\", "\"\\(", "\"\\(\"\\(", "\"\\()", "#", "##", "#\"", "#\"\\#(", "#/", "#/a", "`", "`a", "``", "/*", "/* /* */", "//", "'", "$", "$0", "@", "@A", "@A(", "@A.", "\\", "\\.", "\\.a.", "\xff\xfe", "\xef\xbb\xbfa", "#!/usr/bin/swift",
		")", "]", "}", "(", "[", "{", "{ a, b in", "{ [weak", "{ (a: B", "{ in", "->", ".", ".a", ".a(", ".init", "a.", "a?.", "a!", "a[", "a[1", "a[1] =", "a =", "a.b =", "a +=", "a ? b", "a ? b :", "a as", "a as? ", "a is [", "&a", "-", "try", "try?", "await", "let", "let a", "let a:", "let a: [", "let a: (", "let a: A<", "let a =", "let (", "let (a", "var a: A {", "var a: A { get", "var a: A { get {", "var a, b",
		"import", "import struct", "func", "func a", "func a(", "func a(b", "func a(b:", "func a(b: C =", "func a() ->", "func == (", "func <", "init", "init?(", "init {", "class", "class A", "class A:", "class A<", "class A {", "class func", "struct A.B", "enum A { case", "enum A { case a(", "extension", "extension A.", "protocol", "typealias", "typealias A =", "associatedtype", "case", "case let", "default", "default:",
		"if", "if let", "if let a", "if case", "if a {", "if a {} else", "if a {} else if", "guard", "guard let a = b else", "for", "for a", "for a in", "for a in b where", "while", "switch", "switch a {", "do", "do {", "repeat", "catch", "catch let", "defer", "return", "return case", "throw", "#if", "#if a\n#else", "private", "private(set)", "private(", "static", "unowned(safe) var", "where", "in", "else",
		"P256", "P256.", "P256.Signing.PrivateKey", "P256.Signing.PrivateKey(", "P256.Signing.PrivateKey(,)", "HMAC<", "HMAC<SHA256", "HMAC<SHA256>", "HMAC<SHA256>.", "HMAC<SHA256>.authenticationCode(", "SecKeyCreateSignature(", "SecKeyCreateSignature(,,,)", "SecKeyGeneratePair(a, &b", "CCCrypt(", "CCCrypt(1, 2, 3)", "SymmetricKey(size:", "c.tlsMinimumSupportedProtocolVersion =", "Digest.sha2(", ".sha2(.sha256", "SSLSetEnabledCiphers(a, [",
	} {
		for _, start := range []string{"", "import CryptoKit\n", "import CryptoSwift\nimport JWT\nclass A { let k = P256.Signing.PrivateKey(); func b() { "} {
			if _, _, gap := swiftSource(context.Background())([]byte(start+source), 10); gap != "" {
				t.Errorf("%q: %s", start+source, gap)
			}
		}
	}
}

func TestSwiftLimits(t *testing.T) {
	ten := "import CryptoKit\n" + strings.Repeat("_ = Insecure.MD5.hash(data: d)\n", 11)
	found, overflow, gap := swiftSource(context.Background())([]byte(ten), 10)
	if len(found) != 10 || !overflow || gap != "" {
		t.Errorf("%d findings, %v, %q", len(found), overflow, gap)
	}
	// Deep parts are read as well.
	for _, open := range []string{"a(", "{ ", "[", "if a { "} {
		end := strings.Repeat(map[string]string{"a(": ")", "{ ": "}", "[": "]", "if a { ": "}"}[open], 3000)
		if found, _, _ := swiftSource(context.Background())([]byte("import CryptoKit\n"+strings.Repeat(open, 3000)+"Insecure.MD5.hash(data: d)"+end), 10); len(found) != 1 {
			t.Errorf("%d findings in a deep part of %q", len(found), open)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, gap := swiftSource(ctx)([]byte(ten), 10); gap != sourceDeadlineGap {
		t.Errorf("gap %q", gap)
	}
}

func TestSwiftTakesNoLongTime(t *testing.T) {
	for _, piece := range []string{
		"\"", "\"\"\"", "\"\\(", "\"\\(a", "#\"", "#", "##\"\\##(", "`", "`a", "/*", "*/", "//", "'", "$", "@A ", "@A(", "\\.a", "(", "[", "{", ")", "]", "}", "{ a, b in ", "{ a, ", ".", ".a", ".a(", "a.b(", "a?", "a!", "a[", "a[1] = ", "a = ", "a.b = ", "a ? b : ", "a ? ", "a as B ", "&a ", "- ", "try ", "let a = ", "let a: A<", "let a: [", "let (", "let a: A { ", "var a, ",
		"import A\n", "func a() { ", "func a(b: ", "func a() -> ", "init() { ", "class A { ", "class A<", "class A: ", "extension A { ", "enum A { case a, b\n", "typealias A = B\n", "typealias A = A\n", "case a: ", "case ", "default: ", "if a { ", "if a {} else ", "if let a = b, ", "guard a else { ", "for a in ", "for a in b { ", "while ", "switch a { ", "do { ", "catch ", "return ", "#if a\n", "private ", "private(set) ", "where ", "else ", "a < b ", "A<", "A<B>", "A<B>(", "a, ", "a: ", "x = [a: 1, ", "x[a] = 1\n", "var x = [:]\nx[a] = 1\n", "a\n.b\n", "a { ", "a { } b: { ", "a | ", "SecKeyCreateRandomKey(", "Insecure.MD5.hash(data: d)\n", "P256.Signing.PrivateKey().publicKey", "\"a\" + ", "\\\n", "é", "\x00", "\r", "-> ", "self.a = 1\n", "self.a.", "Self.a.",
	} {
		ctx, cancel := context.WithTimeout(context.Background(), timeFactor*20*time.Second)
		if _, _, gap := swiftSource(ctx)([]byte("import CryptoKit\n"+strings.Repeat(piece, (1<<17)/len(piece))), 1000); gap != "" {
			t.Errorf("%q takes too long", piece)
		}
		cancel()
	}
}

// Lists that hold each other grow fast, so a small file could take minutes.
func TestListsThatGrow(t *testing.T) {
	const apple = "import CommonCrypto\nimport Security\nimport NIOSSL\n"
	uses := "CCCrypt(0, 0, x, k, 16, nil, d, 1, &o, 1, &n)\n_ = SecKeyCreateSignature(key, x, d, nil)\nconf.curves = x\nconf.minimumTLSVersion = x\n"
	for name, source := range map[string]string{
		"itself":     apple + "var x = [1, 2]\n" + strings.Repeat("x = [x, x]\n", 40) + uses,
		"with names": apple + "var x = [\"a\": 1]\n" + strings.Repeat("x = [\"a\": x, \"b\": x]\n", 40) + uses,
		"sum":        apple + "var x = [1, 2]\n" + strings.Repeat("x = x + x\n", 40) + uses,
		"text":       apple + "var x = \"ab\"\n" + strings.Repeat("x = x + x\n", 40) + uses,
		"many":       apple + "let a = [" + strings.Repeat("1, ", 900) + "]\nlet b = [" + strings.Repeat("a, ", 900) + "]\nlet c = [" + strings.Repeat("b, ", 900) + "]\nlet x = [" + strings.Repeat("c, ", 900) + "]\n" + strings.Repeat(uses, 50),
		"append":     apple + "var x = [1, 2]\n" + strings.Repeat("x.append(x)\n", 40) + uses,
	} {
		ctx, cancel := context.WithTimeout(context.Background(), timeFactor*20*time.Second)
		if _, _, gap := swiftSource(ctx)([]byte(source), 1000); gap != "" {
			t.Errorf("Swift, %s: %s", name, gap)
		}
		cancel()
	}
	uses = "OpenSSL::PKey.generate_key('RSA', x)\nctx.min_version = x\nctx.ciphers = x\nJWT.decode(t, k, true, x)\nOpenSSL::Cipher.new(x)\n"
	for name, source := range map[string]string{
		"itself":     "x = [1, 2]\n" + strings.Repeat("x = [x, x]\n", 40) + uses,
		"with names": "x = { a: 1 }\n" + strings.Repeat("x = { a: x, b: x }\n", 40) + uses,
		"merge":      "x = { a: 1 }\n" + strings.Repeat("x = x.merge(b: x)\n", 40) + uses,
		"sum":        "x = [1, 2]\n" + strings.Repeat("x = x + x\n", 40) + uses,
		"text":       "x = 'ab'\n" + strings.Repeat("x = x + x\n", 40) + uses,
		"many":       "a = [" + strings.Repeat("1, ", 900) + "]\nb = [" + strings.Repeat("a, ", 900) + "]\nc = [" + strings.Repeat("b, ", 900) + "]\nx = [" + strings.Repeat("c, ", 900) + "]\n" + strings.Repeat(uses, 50),
		"both names": "x = [1]\ny = x\n" + strings.Repeat("y << x\nx << y\n", 40) + uses,
		"cases":      "x = case a\n" + strings.Repeat("when 1 then { algorithm: 'RS256' }\n", 8000) + "end\n" + uses,
	} {
		ctx, cancel := context.WithTimeout(context.Background(), timeFactor*20*time.Second)
		if _, _, gap := rubySource(ctx)([]byte(source), 1000); gap != "" {
			t.Errorf("Ruby, %s: %s", name, gap)
		}
		cancel()
	}
}

func TestSwiftComments(t *testing.T) {
	source := []byte("let a = \"// no\" // one\n/* two /* three */ */\nlet b = \"\\(c /* four */)\" // five\nlet d = #\"/* no */\"#\n")
	spans, done := commentSpans(context.Background(), source, "swift", nil)
	var got []string
	for _, span := range spans {
		got = append(got, string(source[span[0]:span[1]]))
	}
	if want := "// one|/* two /* three */ */|/* four */|// five"; !done || strings.Join(got, "|") != want {
		t.Errorf("%q", got)
	}
	for name, want := range map[string]string{"App/Vault.swift": "", "AppTests/Vault.swift": "test", "App/VaultTests.swift": "test", "App/LoadTest.swift": "test", "App/Contest.swift": "", "App/Contests.swift": "", "App/Protests.swift": "", "App/Tests.swift": "test", "Pods/CryptoSwift/AES.swift": "vendored", "Tests/AppTests/A.swift": "test"} {
		if got := fileContext(name); got != want {
			t.Errorf("%s is %q, want %q", name, got, want)
		}
	}
}

func FuzzSwift(f *testing.F) {
	for _, seed := range []string{
		"final class A: B<C> { private(set) var key: P256.Signing.PrivateKey? = nil; func a<T: D>(_ b: T, c: Int = 3) throws -> Data { try key!.signature(for: b) } }\n",
		"let x = #\"\\#(a ? .b : .c(1))\"# + \"\"\"\n text \\(HMAC<SHA256>.authenticationCode(for: d, using: k))\n\"\"\"\n",
		"if let a = b as? SecKey, case .c(let d) = e { f { g, h in SecKeyCreateSignature(a, .rsaSignatureRaw, h, nil) } i: { $0 } } else { guard j else { return } }\n",
		"var q: [CFString: Any] = [kSecAttrKeyType: kSecAttrKeyTypeEC]; q[kSecAttrKeySizeInBits] = 256; SecKeyGeneratePair(q as CFDictionary, &a, &b)\n",
		"var a: some View {\n T()\n #if A\n .b { c(P256.Signing.PrivateKey()) }\n #elseif os(iOS) ||\n os(tvOS)\n .d()\n #else\n .e { #if B\n f()\n #endif\n }\n #endif\n .g { h() }\n}\n#endif\n#else\n",
		"func a() { defer { b(key) }; lazy var key = try! RSA(keySize: size); size = 1024; while c { self.d(); #if A\n e() }\n #endif\n }\n",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, source string) {
		found, _, _ := swiftSource(context.Background())([]byte("import CryptoKit; import CryptoSwift; import JWT\n"+source), 50)
		lines := 2 + strings.Count(source, "\n") + strings.Count(source, "\r")
		for _, item := range found {
			if item.Line < 1 || item.Line > lines || item.Kind == "" || item.Result == "" {
				t.Fatalf("%+v", item)
			}
			if item.Result == engine.AtRisk && item.Algorithm == "" {
				t.Fatalf("no name: %+v", item)
			}
		}
		tokens, comments := swiftTokens(&parseWork{ctx: context.Background()}, source)
		last := -1
		for i, token := range tokens {
			if token.start < last || token.pair != 0 && token.pair <= i || token.pair > len(tokens) {
				t.Fatalf("token %d: %+v", i, token)
			}
			last = token.start
		}
		for _, span := range comments {
			if span[0] < 0 || span[1] < span[0] || span[1] > len(source) {
				t.Fatalf("comment %v", span)
			}
		}
	})
}
