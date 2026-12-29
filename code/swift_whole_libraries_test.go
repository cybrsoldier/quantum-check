// SPDX-License-Identifier: Apache-2.0

package code

import (
	"fmt"
	"strings"
	"testing"
)

func TestSwiftWholeLibraries(t *testing.T) {
	checkBound(t, "input.swift", []boundCase{
		{"Security", "import Security\nlet a = SecKeyCreateFromData([kSecAttrKeyType: kSecAttrKeyTypeRSA] as CFDictionary, data, nil)\nSecItemAdd([kSecClass: kSecClassKey, kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom] as CFDictionary, nil)\nSecItemAdd([kSecClass: kSecClassGenericPassword] as CFDictionary, nil)\nSecIdentityCopyPrivateKey(identity, &key)\nSecTrustCreateWithCertificates(list, policy, &trust)\nSecStaticCodeCheckValidity(code, [], nil)\nCMSEncoderAddSigners(encoder, identity)\nCMSEncoderAddRecipients(encoder, certificate)\nCMSDecoderFinalizeMessage(decoder)\nlet i = sec_identity_create(identity)\nSSLHandshake(context)\nSecTrustGetCertificateCount(trust)\n",
			[]string{"2 RSA key_loading at_risk", "3 ECC key_loading at_risk", "5 key_loading unknown", "6 signature unknown", "7 signature unknown", "8 signature unknown", "9 encryption unknown", "10 unknown unknown", "11 key_loading unknown", "12 TLS key_establishment unknown"}},
		{"passkeys", "import AuthenticationServices\nimport DeviceCheck\nlet provider = ASAuthorizationPlatformPublicKeyCredentialProvider(relyingPartyIdentifier: \"example.com\")\nlet one = provider.createCredentialRegistrationRequest(challenge: c, name: n, userID: u)\nlet two = provider.createCredentialAssertionRequest(challenge: c)\nlet p = ASAuthorizationPublicKeyCredentialParameters(algorithm: .ES256)\nlet k = ASAuthorizationSecurityKeyPublicKeyCredentialProvider(relyingPartyIdentifier: \"example.com\")\nlet service = DCAppAttestService.shared\nservice.generateKey { id, error in }\nDCAppAttestService.shared.attestKey(id, clientDataHash: h) { a, e in }\nlet apple = ASAuthorizationAppleIDProvider()\nprovider.name()\nfunc ask(_ from: ASAuthorizationPlatformPublicKeyCredentialProvider) { from.createCredentialAssertionRequest(challenge: c) }\n",
			[]string{"6 ECC P-256 key_generation at_risk", "3 signature unknown", "4 key_generation unknown", "5 signature unknown", "7 signature unknown", "9 key_generation unknown", "10 signature unknown", "13 signature unknown"}},
		{"signatures and boxes", "import CryptoKit\nlet s = try P384.Signing.ECDSASignature(derRepresentation: d)\nlet b = try AES.GCM.SealedBox(combined: d)\nlet c = try ChaChaPoly.SealedBox(combined: d)\nlet n = AES.GCM.Nonce()\n",
			[]string{"2 ECC P-384 signature at_risk", "3 AES encryption unknown", "4 ChaCha20-Poly1305 encryption unknown"}},
		{"TLS", "import NIOSSL\nimport Network\nimport GRPC\nlet c = try NIOSSLContext(configuration: configuration)\nlet h = try NIOSSLClientHandler(context: c, serverHostname: name)\nlet b = try NIOSSLPKCS12Bundle(file: path)\nlet t = TLS()\nlet q = QUIC(alpn: [\"a\"])\nlet g = ClientConnection.usingTLSBackedByNIOSSL(on: group)\nlet p = ClientConnection.insecure(group: group)\nlet u = URLCredential(identity: identity, certificates: nil, persistence: .none)\nlet v = URLCredential(user: a, password: b, persistence: .none)\n",
			[]string{"4 TLS key_establishment unknown", "5 TLS key_establishment unknown", "6 key_loading unknown", "7 TLS key_establishment unknown", "8 TLS key_establishment unknown", "9 TLS key_establishment unknown", "11 key_loading unknown"}},
		{"SSH", "import NIOSSH\nimport Citadel\nlet a = try await SSHClient.connect(host: host, authenticationMethod: m, hostKeyValidator: .acceptAnything(), reconnect: .never)\nlet k = NIOSSHPrivateKey(ed25519Key: stored)\nlet n = NIOSSHPrivateKey(p256Key: P256.Signing.PrivateKey())\nlet h = NIOSSHHandler(role: role, allocator: a, inboundChildChannelInitializer: nil)\nlet p = try NIOSSHPublicKey(openSSHPublicKey: text)\nlet m = SSHAuthenticationMethod.rsa(username: u, privateKey: k)\nlet q = SSHAuthenticationMethod.passwordBased(username: u, password: p)\n",
			[]string{"4 Ed25519 key_loading at_risk", "5 ECC P-256 key_generation at_risk", "8 RSA signature at_risk", "3 SSH key_establishment unknown", "6 SSH key_establishment unknown", "7 key_loading unknown"}},
		{"more of SSH", "import Shout\nimport NMSSH\nlet a = try SSH(host: host)\nlet b = NMSSHSession(host: host, andUsername: user)\nlet c = SSHPassword(text)\n",
			[]string{"3 SSH key_establishment unknown", "4 SSH key_establishment unknown"}},
		{"archives", "import AppleArchive\nlet a = ArchiveEncryptionContext(profile: .hkdf_sha256_aesctr_hmac__ecdhe_p256__ecdsa_p256, compressionAlgorithm: .lzfse)\nlet b = ArchiveEncryptionContext(profile: .hkdf_sha256_aesctr_hmac__symmetric__none, compressionAlgorithm: .lzfse)\nlet c = ArchiveEncryptionContext(profile: profile, compressionAlgorithm: .lzfse)\nlet d = ArchiveHeader.FieldKeySet(\"PAT\")\n",
			[]string{"2 ECC P-256 key_establishment at_risk", "2 ECC P-256 signature at_risk", "2 AES encryption unknown", "2 HMAC-SHA-256 mac unknown", "3 AES encryption unknown", "3 HMAC-SHA-256 mac unknown", "4 encryption unknown"}},
		{"codes", "import SwiftOTP\nlet a = TOTP(secret: data)\nlet b = TOTP(secret: data, digits: 6, timeInterval: 30, algorithm: .sha256)\nlet c = HOTP(secret: data, digits: 6, algorithm: .sha1)\n",
			[]string{"2 SHA-1 mac at_risk", "4 SHA-1 mac at_risk", "3 HMAC-SHA-256 mac unknown"}},
		{"RNCryptor", "import RNCryptor\nlet a = RNCryptor.EncryptorV3(encryptionKey: k, hmacKey: h)\nlet b = RNCryptor.DecryptorV3(password: p)\nlet c = RNCryptor.FormatV3.keySize\n",
			[]string{"3 SHA-1 key_derivation at_risk", "2 AES 256 encryption unknown", "2 HMAC-SHA-256 mac unknown", "3 AES 256 encryption unknown", "3 HMAC-SHA-256 mac unknown"}},
		{"codes of Vapor", "import Vapor\nlet a = TOTP(key: key, digest: .sha512)\nlet b = TOTP(key: key, digest: .sha1)\n",
			[]string{"3 SHA-1 mac at_risk", "2 HMAC-SHA-512 mac unknown"}},
		{"OpenPGP and tokens", "import ObjectivePGP\nimport JOSESwift\nlet k = try ObjectivePGP.readKeys(fromPath: path)\nlet e = try ObjectivePGP.encrypt(d, addSignature: false, using: k, passphraseForKey: nil)\nlet g = KeyGenerator()\nlet r = try RSAPublicKey(publicKey: key)\nlet q = try ECKeyPair.generateWith(.P256)\n",
			[]string{"6 RSA key_loading at_risk", "7 ECC P-256 key_generation at_risk", "3 key_loading unknown", "4 encryption unknown", "5 key_generation unknown"}},
		{"libraries in C", "import CWolf\nimport Foundation\nlet c = secp256k1_context_create(flags)\nsecp256k1_ecdsa_sign(c, &s, m, k, nil, nil)\ncrypto_box_keypair(&p, &s)\nlibssh2_session_handshake(session, socket)\nEVP_DigestInit_ex(ctx, EVP_sha256(), nil)\nRSA_generate_key_ex(key, 2048, e, nil)\nssh_connect(session)\nwc_name()\n",
			[]string{"3 ECC secp256k1 unknown at_risk", "4 ECC secp256k1 signature at_risk", "5 X25519 key_generation at_risk", "6 SSH key_establishment unknown", "7 SHA-256 hash unknown"}},
		{"libssh by its module", "import CLibssh\nlet s = ssh_new()\nssh_connect(s)\nssh_userauth_publickey_auto(s, nil, nil)\nssh_get_error(s)\n",
			[]string{"3 SSH key_establishment unknown", "4 signature unknown"}},
		{"names of the project", "import Foundation\nstruct TLS { }\nclass SSHClient { static func connect(host: String) { } }\nclass Verifier { }\nlet a = TLS()\nSSHClient.connect(host: h)\nlet b = Verifier()\nlet c = TOTP(secret: s)\nlet d = NIOSSLContext(configuration: c)\nlet e = KeyGenerator()\nlet f = JWS(payload: p)\nfunc crypto_box_keypair(_ a: Int) { }\ncrypto_box_keypair(1)\nlet g = SSHConnection(host: h)\nssh_connect(s)\n",
			nil},
	})
}

// A question for a key in the keychain that does not say its kind is only for
// the list, and changes no exit code.
func TestSwiftKeychainWithoutAKind(t *testing.T) {
	const ask = "import Security\nlet query: [String: Any] = [kSecClass as String: %s, kSecAttrApplicationTag as String: tag%s]\nvar item: CFTypeRef?\nlet status = %s(query as CFDictionary, &item)\n"
	for _, one := range []struct {
		name, class, more, call, want string
		exit                          int
	}{
		{"a question", "kSecClassKey", "", "SecItemCopyMatching", "a.swift:4 key_loading unknown", 0},
		{"a new one", "kSecClassKey", "", "SecItemAdd", "a.swift:4 key_loading unknown", 0},
		{"of a kind from outside", "kSecClassKey", ", kSecAttrKeyType as String: kind", "SecItemCopyMatching", "a.swift:4 key_loading unknown", 0},
		{"RSA", "kSecClassKey", ", kSecAttrKeyType as String: kSecAttrKeyTypeRSA", "SecItemCopyMatching", "a.swift:4 RSA key_loading at_risk", 1},
		{"a password", "kSecClassGenericPassword", "", "SecItemCopyMatching", "", 0},
	} {
		files := map[string]string{"a.swift": fmt.Sprintf(ask, one.class, one.more, one.call)}
		if got := strings.Join(shownIn(t, files), ", "); got != one.want {
			t.Errorf("%s gives %q, want %q", one.name, got, one.want)
		}
		if exit := scanFiles(t, files, Defaults()).Status(true); exit != one.exit {
			t.Errorf("%s ends with %d, want %d", one.name, exit, one.exit)
		}
	}
}
