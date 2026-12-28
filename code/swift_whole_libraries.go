// SPDX-License-Identifier: Apache-2.0

package code

import (
	"slices"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

// More libraries of Swift as a whole. The names of Apple's libraries are those
// of its SDK for macOS 27, 29 December 2026. Those of the others were not
// compared with their source.

// swiftWholeParts are in each file that can have one of these calls.
const swiftWholeParts = "SecItem SecIdentity SecKeychainItemImport SecCode SecStaticCode SecSignTransform SecVerifyTransform SecEncryptTransform SecDecryptTransform " +
	"CMSEn CMSDe sec_identity ASAuthorization DCAppAttest LARightStore SSH ssh_ ArchiveEncryptionContext QUIC quic NWProtocol URLCredential OTP OneTimePassword ObjectivePGP " +
	"Ethereum SECP256K1 LibSignalClient EVP_ libssh2_ mbedtls_ OQS_ wolfSSL_ gnutls_ gcry_"

// A swiftCall is a call of a type. The library is one that the file has to
// import, for a type whose name others can have too.
type swiftCall struct {
	library string
	rule    sourceRule
	object  bool // What it gives has the steps of swiftSteps.
}

// swiftWhole has these calls by their path, where init is the type itself.
// swiftSteps are what can be done with an object of such a type.
var swiftWhole, swiftSteps = func() (map[string]swiftCall, map[string]sourceRule) {
	calls, steps := map[string]swiftCall{}, map[string]sourceRule{}
	add := func(library, paths, names string, rule sourceRule) {
		for _, path := range strings.Fields(paths) {
			for _, name := range strings.Fields(names) {
				calls[path+"."+name] = swiftCall{library: library, rule: rule}
			}
		}
	}
	step := func(library, kinds, names string, rule sourceRule) {
		for _, kind := range strings.Fields(kinds) {
			for _, name := range strings.Fields(names) {
				steps[kind+"."+name] = rule
			}
			made := calls[kind+".init"]
			made.library, made.object = library, true
			calls[kind+".init"] = made
		}
	}
	reads, signs, encrypts, makes := byKey(engine.KeyLoading), byKey("signature"), byKey("encryption"), byKey("key_generation")
	ssh := listed("SSH", "key_establishment")

	// Passkeys, and the key that says an app is genuine.
	const passkeys = "ASAuthorizationPlatformPublicKeyCredentialProvider ASAuthorizationSecurityKeyPublicKeyCredentialProvider " +
		"ASAuthorizationWebBrowserPlatformPublicKeyCredentialProvider ASAuthorizationWebBrowserSecurityKeyPublicKeyCredentialProvider"
	add("", passkeys, "init", signs)
	step("", passkeys, "createCredentialRegistrationRequest", makes)
	step("", passkeys, "createCredentialAssertionRequest", signs)
	add("", "DCAppAttestService.shared", "generateKey", makes)
	add("", "DCAppAttestService.shared", "attestKey generateAssertion", signs)
	steps["DCAppAttestService.generateKey"], steps["DCAppAttestService.attestKey"], steps["DCAppAttestService.generateAssertion"] = makes, signs, signs
	add("", "LARightStore.shared", "saveRight", makes) // A right that is kept has a key of its own.

	// TLS.
	add("Network", "TLS QUIC", "init", connectsTLS)
	add("Network", "NWParameters", "quicDatagram", connectsTLS)
	add("NIOSSL", "NIOSSLContext NIOSSLClientHandler NIOSSLServerHandler NIOSSLClientTLSProvider", "init", connectsTLS)
	add("NIOSSL", "NIOSSLPKCS12Bundle", "init", reads)
	add("GRPC", "ClientConnection", "secure usingTLS usingTLSBackedByNIOSSL usingTLSBackedByNetworkFramework usingPlatformAppropriateTLS", connectsTLS)
	add("GRPC", "Server", "usingTLS usingTLSBackedByNIOSSL usingTLSBackedByNetworkFramework", connectsTLS)
	add("GRPC", "GRPCTLSConfiguration", "makeClientDefault makeClientConfigurationBackedByNIOSSL makeServerConfigurationBackedByNIOSSL "+
		"makeClientConfigurationBackedByNetworkFramework makeServerConfigurationBackedByNetworkFramework", connectsTLS)
	add("SSLService", "SSLService SSLService.Configuration", "init", connectsTLS)
	add("X509", "Verifier", "init", signs)
	add("X509", "CMS", "sign isValidSignature", signs)

	// SSH.
	add("NIOSSH", "NIOSSHHandler SSHClientConfiguration SSHServerConfiguration", "init", ssh)
	add("NIOSSH", "NIOSSHPublicKey", "init", reads)
	add("Citadel", "SSHClient", "connect", ssh)
	add("Citadel", "SSHServer", "host", ssh)
	add("Citadel", "SSHAuthenticationMethod", "rsa", cRSASigns)
	add("Citadel", "SSHAuthenticationMethod", "ed25519", cEdSigns)
	for _, size := range []string{"256", "384", "521"} {
		add("Citadel", "SSHAuthenticationMethod", "p"+size, signsOn("p-"+size))
	}
	add("Citadel", "Insecure.RSA.PrivateKey Insecure.RSA.PublicKey", "init", cRSASigns.loading())
	add("Shout", "SSH", "init connect", ssh)
	add("Shout", "SSHKey", "init", reads)
	add("SSHClient", "SSHConnection", "init", ssh)
	add("NMSSH", "NMSSHSession", "init connect", ssh)

	// OpenPGP.
	add("ObjectivePGP", "ObjectivePGP", "readKeys", reads)
	add("ObjectivePGP", "ObjectivePGP", "sign verify verifySignature", signs)
	add("ObjectivePGP", "ObjectivePGP", "encrypt decrypt", encrypts)
	add("ObjectivePGP", "KeyGenerator", "init", makes)

	// JOSESwift, whose keys are for a token.
	add("JOSESwift", "RSAPublicKey RSAPrivateKey RSAKeyPair", "init", cRSA.loading())
	add("JOSESwift", "ECPublicKey ECPrivateKey ECKeyPair", "init", cCurveKnown.loading())

	// Signal, and wallets.
	signal := listed("Signal protocol", "key_establishment")
	add("LibSignalClient", "IdentityKeyPair PrivateKey", "generate", cCurveKey)
	add("LibSignalClient", "PrivateKey PublicKey IdentityKeyPair", "init", cCurveKnown.loading())
	add("LibSignalClient", "PreKeySignalMessage SignalMessage", "init", signal)
	add("Web3", "EthereumPrivateKey EthereumPublicKey", "init", loadsOn("secp256k1"))
	add("web3swift", "SECP256K1", "generatePrivateKey", makesOn("secp256k1"))
	add("web3swift", "SECP256K1", "signForRecovery recoverPublicKey", signsOn("secp256k1"))
	add("web3swift", "SECP256K1", "privateToPublic", loadsOn("secp256k1"))
	return calls, steps
}()

// wholeCall is a call of a type in swiftWhole, or of one whose arguments say
// more.
func (r *swiftReader) wholeCall(on chainValue, name string, list []chainArgument, start int) (chainValue, bool) {
	path, made := on.text, chainValue{start: start}
	if known, found := swiftWhole[path+"."+name]; found && (known.library == "" || r.has(known.library)) {
		r.add(start, known.rule)
		if known.object {
			made = madeObject("library", sourceRule{}, start)
			made.text = path
		}
		return made, true
	}
	if path == "ECKeyPair" && name == "generateWith" && r.has("JOSESwift") && len(list) != 0 {
		rule := cCurveKey
		if curve := swiftCurves[list[0].value.last()]; curve != "" {
			rule = makesOn(curve)
		}
		r.add(start, rule)
		return made, true
	}
	if name != "init" || len(list) == 0 {
		return made, false
	}
	sealed := strings.TrimSuffix(path, ".SealedBox")
	switch {
	case sealed != path && r.has("CryptoKit") && sealed == "AES.GCM":
		r.add(start, listed("AES", "encryption").in("gcm"))
	case sealed != path && r.has("CryptoKit") && sealed == "ChaChaPoly":
		r.add(start, listed("ChaCha20-Poly1305", "encryption"))
	case strings.HasSuffix(path, ".Signing.ECDSASignature") && swiftCurves[path[:strings.IndexByte(path, '.')]] != "":
		r.add(start, signsOn(swiftCurves[path[:strings.IndexByte(path, '.')]]))
	case path == "_RSA.Signing.RSASignature" && r.has("CryptoKit"):
		r.add(start, cRSASigns)
	case path == "NIOSSHPrivateKey" && r.has("NIOSSH"):
		label, inner := list[0].name, list[0].value
		curve, known := map[string]sourceRule{"ed25519Key": cEdSigns, "p256Key": signsOn("p-256"), "p384Key": signsOn("p-384"), "p521Key": signsOn("p-521"),
			"secureEnclaveP256Key": signsOn("p-256")}[label]
		switch {
		case inner.class == "key": // It only holds another one.
			return inner, true
		case known:
			return r.makes(curve, engine.KeyLoading, start), true
		}
		r.add(start, byKey(engine.KeyLoading))
	case path == "ASAuthorizationPublicKeyCredentialParameters":
		if method, _ := argumentAt(list, -1, "algorithm"); method.last() == "ES256" {
			r.add(start, makesOn("p-256"))
		} else {
			r.add(start, byKey("key_generation"))
		}
	case path == "ArchiveEncryptionContext" && r.has("AppleArchive"):
		profile, _ := argumentAt(list, -1, "profile")
		r.archive(profile.last(), start)
	case path == "URLCredential" && list[0].name == "identity":
		r.add(start, byKey(engine.KeyLoading))
	case (path == "TOTP" || path == "HOTP") && r.has("SwiftOTP"):
		r.oneTime(list, "algorithm", "SHA-1", start)
	case (path == "TOTP" || path == "HOTP") && r.has("Vapor"):
		r.oneTime(list, "digest", "", start)
	case path == "Generator" && r.has("OneTimePassword"):
		r.oneTime(list, "algorithm", "", start)
	default:
		return made, false
	}
	return made, true
}

// oneTime shows the MAC of a one-time password.
func (r *swiftReader) oneTime(list []chainArgument, label, usual string, start int) {
	method, given := argumentAt(list, -1, label)
	hash, known := swiftHash(method)
	if !given && usual != "" {
		hash, known = usual, true
	}
	r.mac(hash, known, start)
}

// archive reads a profile of Apple's encrypted archives, such as
// .hkdf_sha256_aesctr_hmac__ecdhe_p256__ecdsa_p256.
func (r *swiftReader) archive(profile string, start int) {
	parts := strings.Split(profile, "__")
	if len(parts) != 3 {
		r.add(start, chosen("encryption"))
		return
	}
	if strings.HasSuffix(parts[1], "_p256") {
		r.add(start, agreesOn("p-256"))
	}
	if strings.HasSuffix(parts[2], "_p256") {
		r.add(start, signsOn("p-256"))
	}
	if strings.Contains(parts[0], "aesctr") {
		r.add(start, listed("AES", "encryption").in("ctr"))
	}
	if parts[1] == "scrypt" {
		r.add(start, listed("scrypt", "key_derivation"))
	}
	r.add(start, listed("HMAC-SHA-256", "mac"))
}

// swiftSecurityNames are the functions of wholeSecurity.
var swiftSecurityNames = wordSet("SecKeyCreateFromData SecKeyCreatePair SecKeyGeneratePairAsync SecIdentityCopyPrivateKey SecIdentityCreateWithCertificate " +
	"SecKeychainItemImport SecSignTransformCreate SecVerifyTransformCreate SecEncryptTransformCreate SecDecryptTransformCreate SecCodeCheckValidity " +
	"SecCodeCheckValidityWithErrors SecStaticCodeCheckValidity SecStaticCodeCheckValidityWithErrors CMSEncoderAddSigners CMSDecoderCopySignerStatus " +
	"CMSEncoderAddRecipients CMSEncodeContent CMSEncoderCreate CMSDecoderCreate CMSDecoderFinalizeMessage SSLHandshake")

// wholeSecurity is a function of Apple's Security library that security does
// not read further.
func (r *swiftReader) wholeSecurity(name string, list []chainArgument, start int) {
	key, _ := argumentAt(list, 0)
	switch name {
	case "SecKeyCreateFromData", "SecKeyCreatePair", "SecKeyGeneratePairAsync":
		purpose := "key_generation"
		if name == "SecKeyCreateFromData" {
			purpose = engine.KeyLoading
		}
		r.makes(attributesOf(key), purpose, start)
	case "SecItemAdd":
		if elementOf(key, chainValue{sort: textValue, text: "kSecClass"}).last() == "kSecClassKey" {
			r.makes(attributesOf(key), engine.KeyLoading, start)
		}
	case "SecIdentityCopyPrivateKey", "SecIdentityCreateWithCertificate", "SecKeychainItemImport", "SecCertificateCreateFromData", "sec_identity_create",
		"sec_identity_create_with_certificates":
		r.add(start, byKey(engine.KeyLoading))
	case "SecSignTransformCreate", "SecVerifyTransformCreate":
		r.add(start, r.use(key, "signature"))
	case "SecEncryptTransformCreate", "SecDecryptTransformCreate":
		r.add(start, r.use(key, "unknown"))
	case "SecCodeCheckValidity", "SecCodeCheckValidityWithErrors", "SecStaticCodeCheckValidity", "SecStaticCodeCheckValidityWithErrors",
		"SecTrustCreateWithCertificates", "CMSEncoderAddSigners", "CMSDecoderCopySignerStatus":
		r.add(start, byKey("signature"))
	case "CMSEncoderAddRecipients":
		r.add(start, byKey("encryption"))
	case "CMSEncodeContent", "CMSEncoderCreate", "CMSDecoderCreate", "CMSDecoderFinalizeMessage":
		r.add(start, byKey("unknown"))
	case "SSLHandshake":
		r.add(start, connectsTLS)
	}
}

// swiftAlone are the starts of names that only a library in C has. An app gets
// such a library from a bridging header, which its other files do not name.
var swiftAlone = strings.Fields("sshkey_ ssh_pki_ crypto_ libssh2_ EVP_ mbedtls_ OQS_ wolfSSL_ gnutls_ gcry_")

// swiftCAlone says if a name has such a start.
func swiftCAlone(name string) bool {
	return slices.ContainsFunc(swiftAlone, func(start string) bool { return strings.HasPrefix(name, start) })
}

// swiftBitcoin are the functions of libsecp256k1.
var swiftBitcoin = func() map[string]sourceRule {
	calls := map[string]sourceRule{}
	for names, rule := range map[string]sourceRule{
		"context_create context_randomize":                                                                 usedOn("secp256k1"),
		"ec_pubkey_create keypair_create":                                                                  makesOn("secp256k1"),
		"ec_pubkey_parse xonly_pubkey_parse ec_seckey_verify":                                              loadsOn("secp256k1"),
		"ecdsa_sign ecdsa_verify ecdsa_sign_recoverable ecdsa_recover schnorrsig_sign32 schnorrsig_verify": signsOn("secp256k1"),
		"ecdh ellswift_xdh": agreesOn("secp256k1"),
	} {
		for _, name := range strings.Fields(names) {
			calls["secp256k1_"+name] = rule
		}
	}
	return calls
}()
