// SPDX-License-Identifier: Apache-2.0

package code

import (
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

// The calls of Swift that this version knows. The names of Apple's libraries
// are those of its SDK for macOS 27, and the others are from the libraries' own
// documentation, 28 December 2026.

// swiftParts are in each file that can have a finding.
var swiftParts = byteParts("Crypto SecKey SecCertificate SecPKCS12 SecTrust SecItemCopy kSecAttrKeyType CC_ CCCrypt CCHmac CCKeyDerivation CCSymmetricKey P256 Curve25519 " +
	"secp256k1 JWT jwt JOSE Bcrypt odium crypto_ SSL TLS tls X509 RSA PBKDF NWParameters sshkey_ ssh_pki_ " + swiftWholeParts)

// A swiftKey is a kind of key that a type is for.
type swiftKey struct {
	rule   sourceRule // What it is used for.
	public bool
}

// swiftCurves are the names of the curves in CryptoKit and in P256K.
var swiftCurves = map[string]string{"P256": "p-256", "P384": "p-384", "P521": "p-521", "secp256k1": "secp256k1", "P256K": "secp256k1"}

// swiftKeyType reads a type such as P256.Signing.PrivateKey, also one in the
// Secure Enclave, or MLKEM768.PublicKey.
func swiftKeyType(path string) (swiftKey, bool) {
	path = strings.TrimPrefix(path, "SecureEnclave.")
	parts := strings.Split(path, ".")
	last := parts[len(parts)-1]
	private, public := strings.HasPrefix(last, "PrivateKey") || last == "OneTimePrivateKey", strings.HasPrefix(last, "PublicKey") || last == "XonlyKey"
	if len(parts) < 2 || !private && !public {
		return swiftKey{}, false
	}
	key := swiftKey{public: public}
	if rule, known := swiftNewMethod(parts[0]); known {
		key.rule = rule
		return key, len(parts) == 2
	}
	if len(parts) != 3 {
		return swiftKey{}, false
	}
	use := parts[1]
	curve := swiftCurves[parts[0]]
	switch {
	case curve != "" && use == "KeyAgreement":
		key.rule = agreesOn(curve)
	case curve != "" && (use == "Signing" || use == "Schnorr" || use == "Recovery" || use == "MuSig"):
		key.rule = signsOn(curve)
	case parts[0] == "Curve25519" && use == "KeyAgreement":
		key.rule = cX25519Agrees
	case parts[0] == "Curve25519" && use == "Signing":
		key.rule = cEdSigns
	case (parts[0] == "_RSA" || parts[0] == "RSA") && (use == "Signing" || use == "BlindSigning"):
		key.rule = cRSASigns
	case (parts[0] == "_RSA" || parts[0] == "RSA") && use == "Encryption":
		key.rule = cRSAEncrypts
	default:
		return swiftKey{}, false
	}
	return key, true
}

// swiftNewMethod reads a type such as MLKEM768. X-Wing is ML-KEM-768 and X25519
// together.
func swiftNewMethod(name string) (sourceRule, bool) {
	if strings.HasPrefix(name, "XWing") {
		return newMethod("ML-KEM", "768", "key_establishment").together(), true
	}
	if !strings.HasPrefix(name, "ML") {
		return sourceRule{}, false
	}
	return postQuantumMethod(name)
}

// swiftOwnKeys are the types of keys in other libraries.
var swiftOwnKeys = map[string]struct {
	library string
	rule    sourceRule
}{
	"RSAKey": {"JWTKit", cRSASigns}, "ECDSAKey": {"JWTKit", cCurveSigns}, "EdDSAKey": {"JWTKit", cCurveSigns},
	"Insecure.RSA.PrivateKey": {"JWTKit", cRSASigns}, "Insecure.RSA.PublicKey": {"JWTKit", cRSASigns},
	"ECDSA.PrivateKey": {"JWTKit", cCurveSigns}, "ECDSA.PublicKey": {"JWTKit", cCurveSigns}, // Its curve is in the type.
	"EdDSA.PrivateKey": {"JWTKit", cEdSigns}, "EdDSA.PublicKey": {"JWTKit", cEdSigns},
	"ES256PrivateKey": {"JWTKit", signsOn("p-256")}, "ES256PublicKey": {"JWTKit", signsOn("p-256")},
	"ES384PrivateKey": {"JWTKit", signsOn("p-384")}, "ES384PublicKey": {"JWTKit", signsOn("p-384")},
	"ES512PrivateKey": {"JWTKit", signsOn("p-521")}, "ES512PublicKey": {"JWTKit", signsOn("p-521")},
	"PrivateKey": {"SwiftyRSA", cRSA}, "PublicKey": {"SwiftyRSA", cRSA},
	"ECPrivateKey": {"CryptorECC", cCurveKnown}, "ECPublicKey": {"CryptorECC", cCurveKnown},
	"OctetKeyPair":      {"JWTKit", cEdSigns},
	"RSA":               {"CryptoSwift", cRSA},
	"NIOSSLPrivateKey":  {"NIOSSL", sourceRule{}},
	"MLDSA44PrivateKey": {"JWTKit", newMethod("ML-DSA", "44", "signature")}, "MLDSA44PublicKey": {"JWTKit", newMethod("ML-DSA", "44", "signature")},
	"MLDSA65PrivateKey": {"JWTKit", newMethod("ML-DSA", "65", "signature")}, "MLDSA65PublicKey": {"JWTKit", newMethod("ML-DSA", "65", "signature")},
	"MLDSA87PrivateKey": {"JWTKit", newMethod("ML-DSA", "87", "signature")}, "MLDSA87PublicKey": {"JWTKit", newMethod("ML-DSA", "87", "signature")},
	"Certificate.PrivateKey": {"X509", sourceRule{}}, "Certificate.PublicKey": {"X509", sourceRule{}},
}

// has says if the file imports a library. JWT of Vapor brings JWTKit along.
func (r *swiftReader) has(library string) bool {
	switch library {
	case "JWTKit":
		return r.imports["JWTKit"] || r.imports["JWT"]
	case "CryptoKit":
		return r.imports["CryptoKit"] || r.imports["Crypto"] || r.imports["CryptoExtras"] || r.imports["_CryptoExtras"]
	case "NIOSSL":
		return r.imports["NIOSSL"] || r.imports["Vapor"]
	case "Sodium":
		return r.imports["Sodium"] || r.imports["Clibsodium"]
	}
	return r.imports[library]
}

// own says if the file has a type of that name itself, which the place sees.
func (r *swiftReader) own(kind chainValue) (own bool) {
	first, _, _ := strings.Cut(kind.text, ".")
	if !kind.outside && first != "" {
		r.places(first, func(key string) bool { own = r.defined[key]; return own })
	}
	return own
}

// typeObject gives what is known of a value from its type. Another type gives
// nothing, but the path of a name is kept for .self.
func (r *swiftReader) typeObject(kind chainValue) chainValue {
	if kind.sort != pathValue || r.own(kind) {
		return chainValue{}
	}
	if key, known := swiftKeyType(kind.text); known {
		return madeObject("key", key.rule, kind.start)
	}
	if key, known := swiftOwnKeys[kind.text]; known && r.has(key.library) {
		return madeObject("key", curveOfType(key.rule, kind), kind.start)
	}
	switch kind.text {
	case "SecKey":
		return secKey(sourceRule{}, kind.start)
	case "SymmetricKey", "SharedSecret":
		return madeObject("secret", sourceRule{}, kind.start)
	case "JWTSigners", "JWTKeyCollection", "JWTSigner", "JWTVerifier":
		return madeObject("tokens", sourceRule{}, kind.start)
	}
	if kind.text == "DCAppAttestService" || swiftWhole[kind.text+".init"].object {
		object := madeObject("library", sourceRule{}, kind.start)
		object.text = kind.text
		return object
	}
	return chainValue{}
}

// curveOfType adds the curve of a type such as ECDSA.PrivateKey<P256>.
func curveOfType(rule sourceRule, kind chainValue) sourceRule {
	if len(kind.types) == 1 && strings.HasPrefix(kind.text, "ECDSA.") && swiftCurves[kind.types[0].last()] != "" {
		return signsOn(swiftCurves[kind.types[0].last()])
	}
	return rule
}

// secKey is a key of Apple's Security library, whose type does not say the kind.
func secKey(rule sourceRule, start int) chainValue {
	key := madeObject("key", rule, start)
	key.text = "SecKey"
	return key
}

// swiftHashTypes are the types of a hash in CryptoKit.
var swiftHashTypes = wordSet("SHA256 SHA384 SHA512 SHA3_256 SHA3_384 SHA3_512 Insecure.MD5 Insecure.SHA1")

// hashType shows a hash that is given on as a type, as in sum(Insecure.MD5.self).
func (r *swiftReader) hashType(value chainValue) {
	if value.sort == pathValue && swiftHashTypes[value.text] && r.has("CryptoKit") && !r.own(value) {
		rule, _, _ := hashOf(value.last())
		r.add(value.start, rule)
	}
}

// without takes out what hashType shows, when the call that gets the hash shows
// what it is for.
func (r *swiftReader) without(value chainValue) {
	if value.sort == pathValue && swiftHashTypes[value.text] {
		rule, _, _ := hashOf(value.last())
		r.remove(value.start, rule)
	}
}

// pathValue is something in a type of a library that is used without a call.
func (r *swiftReader) pathValue(on chainValue, name string) (chainValue, bool) {
	next := r.peek()
	if r.own(on) || next.sign("(") && !next.spaced {
		return chainValue{}, false
	}
	switch {
	case on.text == "NWParameters.tls", on.text == "TLSConfiguration.clientDefault":
		r.add(on.start, connectsTLS)
	case name == "hash" && swiftHashTypes[strings.TrimSuffix(on.text, ".hash")]: // map(SHA256.hash)
		on.text = strings.TrimSuffix(on.text, ".hash")
		r.hashType(on)
	default:
		return chainValue{}, false
	}
	return chainValue{start: on.start}, true
}

// swiftHash reads the hash that a value stands for: SHA256.self, .sha256 or
// .sha2(.sha256).
func swiftHash(value chainValue) (name string, known bool) {
	text := value.last()
	if value.sort == memberValue && len(value.items) != 0 {
		size := value.items[0].value.last()
		if text == "sha3" {
			size = strings.Replace(size, "sha", "sha3-", 1)
		}
		text = size
	}
	if text == "sha3_256" || text == "sha3_384" || text == "sha3_512" {
		text = strings.ToUpper(text)
	}
	for _, start := range []string{"kCCHmacAlg", "kCCPRFHmacAlg", "HMAC", "hmac"} {
		text = strings.TrimPrefix(text, start)
	}
	rule, _, known := hashOf(text)
	return rule.algorithm, known
}

// hashOfTypes is the hash in HMAC<SHA256>.
func hashOfTypes(value chainValue) (string, bool) {
	if len(value.types) == 0 {
		return "", false
	}
	return swiftHash(value.types[0])
}

// mac shows a MAC with a hash, when its name is known.
func (r *swiftReader) mac(name string, known bool, start int) {
	rule := listed("HMAC", "mac")
	if known {
		rule, _ = macOf(name)
	}
	r.add(start, rule)
}

// derives shows a key derivation. An old hash is what counts in it.
func (r *swiftReader) derives(method, hash string, start int) {
	if old := oldHash(hash); old != "" {
		r.add(start, atRisk(old, "", "key_derivation", jsLegacyHash))
		return
	}
	r.add(start, listed(method, "key_derivation"))
}

// swiftKeyUses are what the methods of a key do.
var swiftKeyUses = map[string]string{
	"signature": "signature", "isValidSignature": "signature", "sign": "signature", "verify": "signature", "blindSignature": "signature", "isValid": "signature",
	"sharedSecretFromKeyAgreement": "key_establishment", "encapsulate": "key_establishment", "decapsulate": "key_establishment",
	"encrypt": "unknown", "decrypt": "unknown",
}

// use is the rule for what a key does.
func (r *swiftReader) use(key chainValue, purpose string) sourceRule {
	if key.class != "key" || key.rule.algorithm == "" {
		return anyKey[purpose]
	}
	rule := key.rule
	switch {
	case !engine.NewMethod(rule.algorithm):
		return rule.forUse(purpose)
	case purpose == "key_generation":
		return rule.making()
	case purpose == engine.KeyLoading:
		return rule.loading()
	}
	return rule
}

// makes shows a new key, or one that is read.
func (r *swiftReader) makes(rule sourceRule, purpose string, start int) chainValue {
	key := madeObject("key", rule, start)
	r.add(start, r.use(key, purpose))
	return key
}

// call is value.name(list). The call of a type itself has the name init.
func (r *swiftReader) call(on chainValue, name string, list []chainArgument, start int) chainValue {
	switch on.sort {
	case pathValue:
		if r.own(on) {
			if name == "init" { // Maker(bits: 4096)
				for _, one := range list {
					if one.name != "" {
						r.keep(r.collected.outer, on.text+"."+one.name, one.value)
					}
				}
			}
			r.passes(on.text+"."+name, list)
			r.callsOwn()
			kind := false
			if r.places(on.text, func(key string) bool { kind = r.defined[key]; return kind }); !kind { // A.shared.key.signature(for: d)
				return r.anyCall(chainValue{text: on.last(), start: on.start}, name, list, start)
			}
			return r.result(on.text+"."+name, start)
		}
		return r.classCall(on, name, list, on.start)
	case objectValue:
		return r.objectCall(on, name, list, start)
	case listValue:
		if on.class == eitherOne && len(on.items) == 2 { // (first ? one : two).sign(data)
			if one := r.joined(on.items[0].value, on.items[1].value); one.sort == objectValue {
				return r.objectCall(one, name, list, start)
			}
		}
		if value, known := r.listCall(on, name, list, start); known {
			return value
		}
	case unknownValue:
		if on.text == "self" {
			return r.ownCall(name, list, start)
		}
	}
	if swiftListChanges[name] && on.sort != listValue && on.sort != objectValue { // other.attributes.merge(more) { $1 }, or text.append("a")
		r.alters(on, chainValue{})
	}
	return r.anyCall(on, name, list, start)
}

// Methods of a list that change it.
var swiftListChanges = wordSet("updateValue merge append insert remove removeAll removeFirst removeLast removeValue popFirst popLast reverse sort shuffle swapAt " +
	"replaceSubrange formUnion formIntersection subtract setValue setObject addEntries setDictionary removeObject removeObjects removeAllObjects")

// listCall is a call on a list, or on a list of pairs.
func (r *swiftReader) listCall(on chainValue, name string, list []chainArgument, start int) (chainValue, bool) {
	made := chainValue{start: start}
	switch name {
	case "updateValue", "setValue", "setObject":
		if key, given := argumentAt(list, -1, "forKey"); given && key.last() != "" && len(list) == 2 {
			made = r.with(on, chainArgument{name: key.last(), value: list[0].value})
		}
	case "append":
		if len(list) == 1 && list[0].name == "" {
			made = r.with(on, chainArgument{value: list[0].value})
		}
	case "merge", "merging":
		if len(list) == 0 || list[0].value.sort != listValue {
			break
		}
		pairs := slices.Clone(list[0].value.items)
		for i, one := range pairs { // The closure chooses one of two with the same name.
			for _, before := range on.items {
				if before.name == one.name {
					pairs[i].value = r.joined(before.value, one.value)
				}
			}
		}
		made = r.with(on, pairs...)
	case "first", "last", "randomElement":
		made = r.eachOf(on)
		made.start = start
	case "map", "filter", "compactMap", "forEach", "sorted", "reversed":
	default:
		if !swiftListChanges[name] {
			return made, false
		}
	}
	if swiftListChanges[name] {
		r.alters(on, made)
	}
	return made, true
}

// result is what a function of the file gives.
func (r *swiftReader) result(key string, start int) chainValue {
	for _, known := range []*chainVariable{r.methods[key], r.types[key+"()"]} {
		if known != nil && known.value.sort != unknownValue && known.value.sort != nilValue {
			value := known.value
			value.start = start
			return value
		}
	}
	return chainValue{start: start}
}

// swiftValues are types that only change the form of a value.
var swiftValues = wordSet("CCAlgorithm CCOptions CCHmacAlgorithm CCPseudoRandomAlgorithm CCPBKDFAlgorithm CCMode CCPadding CCModeOptions CCOperation CCWrappingAlgorithm " +
	"Int UInt Int32 UInt32 Int64 UInt64 UInt16 UInt8 size_t String NSNumber NSString CFString tls_ciphersuite_t SSLCipherSuite")

// classCall is a call of a type, or of a function in it.
func (r *swiftReader) classCall(on chainValue, name string, list []chainArgument, start int) chainValue {
	path := on.text
	first, _ := argumentAt(list, 0)
	if swiftValues[path] && name == "init" && len(list) == 1 {
		return list[0].value
	}
	if key, known := swiftKeyType(path); known {
		return r.keyCall(key, name, list, start)
	}
	if value, known := r.wholeCall(on, name, list, start); known {
		return value
	}
	if on.sort == pathValue && r.has("CryptoSwift") {
		if value, known := r.cryptoSwift(path, name, list, start); known {
			return value
		}
	}
	if value, known := r.cryptoKit(on, name, list, start); known {
		return value
	}
	if value, known := r.tokenType(on, name, list, start); known {
		return value
	}
	switch {
	case path == "NWProtocolQUIC.Options" && name == "init", path == "NWParameters" && name == "quic":
		r.add(start, connectsTLS)
	case path == "TLSConfiguration" && (strings.HasPrefix(name, "make") || name == "forClient" || name == "forServer"):
		r.pairs(list)
		r.add(start, connectsTLS)
	case path == "NWProtocolTLS.Options" && name == "init", path == "NWParameters" && name == "init" && len(list) != 0 && list[0].name == "tls" && list[0].value.sort != nilValue:
		r.add(start, connectsTLS)
	case (path == "NWConnection" || path == "NWListener" || path == "NWConnectionGroup") && name == "init":
		using, _ := argumentAt(list, -1, "using")
		if using.sort == memberValue && using.text == "tls" || using.class == initClass && len(using.items) != 0 && using.items[0].name == "tls" && using.items[0].value.sort != nilValue {
			r.add(start, connectsTLS)
		}
	case path == "NIOSSLCertificate" && (name == "init" || name == "fromPEMFile" || name == "fromPEMBytes") && r.has("NIOSSL"):
		r.add(start, byKey(engine.KeyLoading))
	case path == "NIOSSLPrivateKey" && name == "init" && r.has("NIOSSL"):
		return r.makes(sourceRule{}, engine.KeyLoading, start)
	case (path == "Certificate" || path == "CertificateSigningRequest") && name == "init" && r.has("X509"):
		if len(list) < 3 { // Certificate(pemEncoded: text)
			r.add(start, byKey(engine.KeyLoading))
			break
		}
		key, _ := argumentAt(list, -1, "issuerPrivateKey", "privateKey")
		method, given := argumentAt(list, -1, "signatureAlgorithm")
		r.oldSignature(method.last(), start)
		if given && key.rule.algorithm == "" {
			if rule, known := swiftCertificateMethod(method.last()); known {
				r.add(start, rule)
				break
			}
		}
		r.add(start, r.use(key, "signature"))
	case path == "Certificate.PrivateKey" && name == "init" && r.has("X509"):
		if first.class == "key" { // It only holds another one.
			return first
		}
		return r.makes(sourceRule{}, engine.KeyLoading, start)
	case path == "RNCryptor" && (name == "encrypt" || name == "decrypt"),
		(strings.HasPrefix(path, "RNCryptor.Encryptor") || strings.HasPrefix(path, "RNCryptor.Decryptor")) && name == "init":
		// The format of its version 3. The one of version 2 differs in the text that has the HMAC.
		r.add(start, listed("AES", "encryption").in("cbc").sizedAs(256))
		r.add(start, listed("HMAC-SHA-256", "mac"))
		if _, keys := argumentAt(list, -1, "encryptionKey"); !keys {
			r.derives("PBKDF2", "SHA-1", start) // From the password.
		}
	case path == "Bcrypt" && (name == "hash" || name == "verify") && r.has("Vapor"):
		r.add(start, listed("bcrypt", "key_derivation"))
	case path == "Sodium" && name == "init":
		return chainValue{text: "sodium", start: start}
	case name == "init":
		if kind := r.eitherType(path); kind.class == "key" { // Another type in each part of an #if.
			purpose := engine.KeyLoading
			if len(list) == 0 {
				purpose = "key_generation"
			}
			return r.makes(kind.rule, purpose, start)
		}
	default: // KeyStore.shared.key.signature(for: data), with a type of another file.
		if value := r.result(path+"."+name, start); value.sort != unknownValue {
			return value
		}
		return r.anyCall(chainValue{text: on.last(), start: on.start}, name, list, start)
	}
	return chainValue{start: start}
}

// eitherType is what is known of a type that has several meanings, see typealias.
func (r *swiftReader) eitherType(name string) (kind chainValue) {
	r.places(name, func(key string) bool {
		known := r.types["typealias "+key]
		if known != nil {
			kind = known.value
		}
		return known != nil
	})
	return kind
}

// oldSignature shows the hash of a method such as .sha1WithRSAEncryption.
func (r *swiftReader) oldSignature(method string, start int) {
	if strings.HasPrefix(method, "sha1With") || method == "ecdsaWithSHA1" {
		r.add(start, atRisk("SHA-1", "", "signature", jsLegacyHash))
	}
}

// swiftCertificateMethod reads .sha256WithRSAEncryption and .ecdsaWithSHA384.
func swiftCertificateMethod(name string) (sourceRule, bool) {
	switch {
	case strings.HasSuffix(name, "WithRSAEncryption"):
		return cRSASigns.padded(paddingPKCS1), true
	case strings.HasPrefix(name, "ecdsaWithSHA"):
		return cCurveSigns, true
	case name == "ed25519":
		return cEdSigns, true
	}
	return sourceRule{}, false
}

// keyCall makes a key of CryptoKit, or reads one.
func (r *swiftReader) keyCall(key swiftKey, name string, list []chainArgument, start int) chainValue {
	switch name {
	case "generate":
		return r.makes(key.rule, "key_generation", start)
	case "init":
	default:
		return chainValue{start: start}
	}
	purpose := "key_generation"
	for _, one := range list {
		switch one.name {
		case "compactRepresentable", "accessControl", "authenticationContext", "format":
		case "keySize", "unsafeKeySize":
			if key.rule.bits = one.value.number(); one.value.class == "size" { // KeySize(bitCount: 3072)
				key.rule.bits = one.value.rule.bits
			} else if one.value.sort != numberValue {
				key.rule.bits = keySize(strings.TrimPrefix(one.value.last(), "bits"))
			}
		default:
			purpose = engine.KeyLoading
		}
	}
	if key.public {
		purpose = engine.KeyLoading
	}
	return r.makes(key.rule, purpose, start)
}

// cryptoKit is a call of Apple's CryptoKit, or of swift-crypto, which has the
// same names.
func (r *swiftReader) cryptoKit(on chainValue, name string, list []chainArgument, start int) (chainValue, bool) {
	path := on.text
	nothing := chainValue{start: start}
	show := func(rule sourceRule) (chainValue, bool) {
		if !r.has("CryptoKit") {
			rule = rule.doubted()
		}
		r.add(start, rule)
		return nothing, true
	}
	key, _ := argumentAt(list, -1, "using", "key")
	size := 0
	if key.class == "secret" {
		size = key.rule.bits
	}
	switch path {
	case "SymmetricKey":
		if length, _ := argumentAt(list, -1, "size"); name == "init" {
			secret := madeObject("secret", sourceRule{}, start)
			if secret.rule.bits = keySize(strings.TrimPrefix(length.last(), "bits")); length.sort == objectValue {
				secret.rule.bits = length.rule.bits
			}
			return secret, true
		}
	case "SymmetricKeySize", "_RSA.Signing.KeySize", "_RSA.Encryption.KeySize", "_RSA.BlindSigning.KeySize":
		if length, _ := argumentAt(list, -1, "bitCount"); name == "init" {
			return madeObject("size", sourceRule{bits: length.number()}, start), true
		}
	case "SHA256", "SHA384", "SHA512", "SHA3_256", "SHA3_384", "SHA3_512", "Insecure.MD5", "Insecure.SHA1":
		if name == "hash" || name == "init" && len(list) == 0 {
			rule, _, _ := hashOf(on.last())
			return show(rule)
		}
	case "HMAC":
		if name == "init" || name == "authenticationCode" || name == "isValidAuthenticationCode" {
			hash, known := hashOfTypes(on)
			if on.types == nil && !r.has("CryptoKit") {
				return nothing, false // Another library has this name too.
			}
			r.mac(hash, known, start)
			return nothing, true
		}
	case "HKDF":
		if name == "deriveKey" || name == "extract" || name == "expand" {
			hash, _ := hashOfTypes(on)
			r.derives("HKDF", hash, start)
			return madeObject("secret", sourceRule{}, start), true
		}
	case "KDF.Insecure.PBKDF2":
		hash, _ := argumentAt(list, -1, "using")
		if hashed, _ := swiftHash(hash); name == "deriveKey" {
			r.without(hash)
			r.derives("PBKDF2", hashed, start)
			return madeObject("secret", sourceRule{}, start), true
		}
	case "KDF.Scrypt":
		if name == "deriveKey" {
			return show(listed("scrypt", "key_derivation"))
		}
	case "AES.GCM", "AES.GCM._SIV", "AES._GCM_SIV", "ChaChaPoly":
		if name == "seal" || name == "open" {
			if path == "ChaChaPoly" {
				return show(listed("ChaCha20-Poly1305", "encryption"))
			}
			mode := "gcm"
			if path != "AES.GCM" {
				mode = "other"
			}
			return show(listed("AES", "encryption").in(mode).sizedAs(size))
		}
	case "AES._CBC", "AES._CTR", "AES._CFB", "AES.CBC", "AES.CTR", "AES.CFB":
		if name == "encrypt" || name == "decrypt" {
			return show(listed("AES", "encryption").in(strings.ToLower(strings.TrimPrefix(on.last(), "_"))).sizedAs(size))
		}
	case "AES.KeyWrap":
		if name == "wrap" || name == "unwrap" {
			return show(listed("AES", "key_wrap").sizedAs(size))
		}
	case "AES.CMAC", "AES._CMAC":
		return show(listed("CMAC", "mac"))
	case "HPKE.Sender", "HPKE.Recipient":
		if name != "init" {
			break
		}
		for _, one := range list {
			if one.name == "ciphersuite" {
				if rule, known := swiftHPKE(one.value); known {
					return show(rule)
				}
			}
		}
		for _, one := range list {
			if one.value.class == "key" && one.value.rule.algorithm != "" {
				return show(r.use(one.value, "key_establishment"))
			}
		}
		return show(chosen("key_establishment"))
	default:
		if method, known := swiftNewMethod(path); known && name == "generate" {
			return r.makes(method, "key_generation", start), true
		}
	}
	return nothing, false
}

// swiftHPKE reads a name such as P256_SHA256_AES_GCM_256.
func swiftHPKE(value chainValue) (sourceRule, bool) {
	name := value.last()
	if value.class == "suite" {
		return value.rule, true
	}
	kind, _, _ := strings.Cut(name, "_")
	switch {
	case strings.HasPrefix(name, "XWing"):
		return swiftNewMethod(kind)
	case kind == "Curve25519":
		return cX25519Agrees, true
	case swiftCurves[kind] != "":
		return agreesOn(swiftCurves[kind]), true
	}
	return sourceRule{}, false
}

// cryptoSwift is a call of the library CryptoSwift.
func (r *swiftReader) cryptoSwift(path, name string, list []chainArgument, start int) (chainValue, bool) {
	nothing := chainValue{start: start}
	show := func(rule sourceRule) (chainValue, bool) {
		r.add(start, rule)
		return nothing, true
	}
	variant, given := argumentAt(list, -1, "variant")
	made := name == "init"
	switch path {
	case "Digest":
		if strings.HasPrefix(name, "sha") || strings.HasPrefix(name, "md") {
			if (name == "sha2" || name == "sha3") && given {
				name, _ = swiftHash(chainValue{sort: memberValue, text: name, items: []chainArgument{{value: variant}}})
			}
			if rule, _, known := hashOf(name); known {
				return show(rule)
			}
			return show(otherName("hash"))
		}
	case "MD5", "SHA1":
		rule, _, _ := hashOf(path)
		if made {
			return show(rule)
		}
	case "SHA2", "SHA3":
		if hash, known := swiftHash(chainValue{sort: memberValue, text: strings.ToLower(path), items: []chainArgument{{value: variant}}}); made && known {
			rule, _, _ := hashOf(hash)
			return show(rule)
		} else if made {
			return show(chosen("hash"))
		}
	case "HMAC":
		if made && len(list) != 0 {
			hash, known := swiftHash(variant)
			if !given {
				hash, known = "MD5", true
			}
			r.mac(hash, known, start)
			return nothing, true
		}
	case "CMAC", "CBCMAC", "Poly1305":
		if made {
			return show(listed(strings.Replace(path, "CBCMAC", "CBC-MAC", 1), "mac"))
		}
	case "CBC", "ECB", "CFB", "OFB", "CTR", "PCBC", "GCM", "CCM":
		if made {
			return madeObject("mode", sourceRule{mode: strings.ToLower(path)}, start), true
		}
	case "AES", "Blowfish":
		if !made || len(list) == 0 {
			break
		}
		mode, given := argumentAt(list, -1, "blockMode")
		text := strings.ToLower(mode.last()) // .CBC(iv: iv) in older versions.
		if mode.class == "mode" {
			text = mode.rule.mode
		} else if !given {
			text = "cbc"
		}
		switch text {
		case "cbc", "ecb", "cfb", "ofb", "ctr", "gcm", "ccm", "":
		default:
			text = "other"
		}
		if path == "Blowfish" {
			return show(cipherShown("BF-CBC")[0].in(text))
		}
		return show(listed("AES", "encryption").in(text))
	case "ChaCha20", "XChaCha20", "Rabbit":
		if made {
			return show(listed(path, "encryption"))
		}
	case "AEADChaCha20Poly1305", "AEADXChaCha20Poly1305":
		if name == "encrypt" || name == "decrypt" {
			return show(listed(strings.Replace(strings.TrimPrefix(path, "AEAD"), "Poly", "-Poly", 1), "encryption"))
		}
	case "PKCS5.PBKDF2", "PKCS5.PBKDF1", "HKDF":
		if made {
			hash, _ := swiftHash(variant)
			if path == "PKCS5.PBKDF1" && !given {
				hash = "SHA-1"
			}
			r.derives(strings.TrimPrefix(path, "PKCS5."), hash, start)
			return nothing, true
		}
	case "Scrypt":
		if made {
			return show(listed("scrypt", "key_derivation"))
		}
	case "RSA":
		if made {
			rule, purpose := cRSA, engine.KeyLoading
			if size, new := argumentAt(list, -1, "keySize"); new {
				rule.bits, purpose = size.number(), "key_generation"
			}
			return r.makes(rule, purpose, start), true
		}
	}
	return nothing, false
}

// swiftHashCalls are methods that CryptoSwift adds to texts and to data.
var swiftHashCalls = wordSet("md5 sha1 sha224 sha256 sha384 sha512 sha3")

// objectCall is a call on something that a library made.
func (r *swiftReader) objectCall(on chainValue, name string, list []chainArgument, start int) chainValue {
	switch on.class {
	case "key":
		return r.keyUse(on, name, list, start)
	case "secret":
		if name == "hkdfDerivedSymmetricKey" || name == "x963DerivedSymmetricKey" {
			return r.anyCall(on, name, list, start)
		}
	case "tokens":
		return r.tokensCall(on, name, list, start)
	case "library":
		if rule, known := swiftSteps[on.text+"."+name]; known {
			r.add(start, rule)
		}
	case "sodium":
		if rule, known := swiftSodium[on.text+"."+name]; known {
			r.add(start, rule)
		}
	}
	return chainValue{start: start}
}

// property is a value of something that a library made.
func (r *swiftReader) property(on chainValue, name string) chainValue {
	if on.class == "key" {
		switch name {
		case "publicKey", "xonly", "privateKey", "key", "encapsulationKey", "decapsulationKey":
			return on
		}
	}
	return chainValue{text: name, start: on.start}
}

// keyUse is a call on a key.
func (r *swiftReader) keyUse(on chainValue, name string, list []chainArgument, start int) chainValue {
	purpose := swiftKeyUses[name]
	if purpose == "" {
		return chainValue{start: start}
	}
	if (name == "sign" || name == "verify") && on.rule.algorithm == "" {
		return chainValue{start: start} // SecKey has no such method, so it is one of the project.
	}
	rule := r.use(on, purpose)
	if rule.algorithm == "RSA" {
		padding, given := argumentAt(list, -1, "padding", "variant")
		rule.padding = swiftPadding(padding.last(), given, purpose, r.has("CryptoSwift"))
		if name := padding.last(); purpose == "signature" && strings.Contains(name, "_") { // .message_pkcs1v15_SHA1
			if old := oldHash(name[strings.LastIndexByte(name, '_')+1:]); old != "" {
				r.add(start, atRisk(old, "", "signature", jsLegacyHash))
			}
		}
	}
	r.add(start, rule)
	switch name {
	case "sharedSecretFromKeyAgreement":
		return madeObject("secret", sourceRule{}, start)
	}
	return chainValue{start: start}
}

// swiftPadding is the padding of RSA: in CryptoExtras, where a signature has PSS
// when nothing is said, and in CryptoSwift, where it is PKCS #1 v1.5.
func swiftPadding(name string, given bool, purpose string, older bool) string {
	lower := strings.ToLower(name)
	switch {
	case !given && (older || purpose != "signature"), strings.Contains(lower, "pkcs1v1"), strings.Contains(lower, "pkcs_v1_5"), strings.Contains(lower, "pksc1v15"), name == "PKCS1":
		return paddingPKCS1
	case strings.Contains(lower, "oaep"):
		return paddingOAEP
	case strings.HasPrefix(lower, "pss"), strings.Contains(lower, "_pss"), !given:
		return paddingPSS
	}
	return ""
}

// anyCall is a call on something that this file does not explain.
func (r *swiftReader) anyCall(on chainValue, name string, list []chainArgument, start int) chainValue {
	nothing := chainValue{start: start}
	labels := ""
	for _, one := range list {
		if one.name == "" {
			one.name = "_"
		}
		labels += one.name + ":"
	}
	if whole := name + "(" + labels + ")"; r.written[whole] && r.method != name && !strings.HasSuffix(r.method, "."+name) {
		return nothing // A method that the file has itself.
	}
	switch name {
	case "sharedSecretFromKeyAgreement":
		r.add(start, cCurveAgrees)
		return madeObject("secret", sourceRule{}, start)
	case "hkdfDerivedSymmetricKey", "x963DerivedSymmetricKey":
		hash, _ := argumentAt(list, -1, "using")
		hashed, _ := swiftHash(hash)
		r.without(hash)
		r.derives(map[string]string{"hkdfDerivedSymmetricKey": "HKDF", "x963DerivedSymmetricKey": "X9.63 KDF"}[name], hashed, start)
		return madeObject("secret", sourceRule{}, start)
	case "signature", "isValidSignature":
		if _, given := argumentAt(list, -1, "for"); given && r.has("CryptoKit") {
			r.add(start, cKeySigns)
		}
		return nothing
	}
	if r.has("CryptoSwift") {
		switch {
		case swiftHashCalls[name] && (len(list) == 0 || name == "sha3"):
			if name == "sha3" {
				variant, _ := argumentAt(list, 0)
				if hash, known := swiftHash(chainValue{sort: memberValue, text: name, items: []chainArgument{{value: variant}}}); known {
					name = hash
				}
			}
			if rule, _, known := hashOf(name); known {
				r.add(start, rule)
			} else {
				r.add(start, otherName("hash"))
			}
			return nothing
		}
	}
	if r.has("SwiftyRSA") || r.has("CryptorRSA") {
		if value, known := r.rsaText(name, list, start); known {
			return value
		}
	}
	if r.has("CryptorECC") {
		if _, given := argumentAt(list, -1, "with", "using"); given && (name == "sign" || name == "verify" || name == "encrypt" || name == "decrypt") {
			key, _ := argumentAt(list, -1, "with", "using")
			purpose := map[string]string{"sign": "signature", "verify": "signature"}[name]
			if purpose == "" {
				purpose = "key_establishment" // ECIES.
			}
			if rule := r.use(key, purpose); rule.algorithm != "" {
				r.add(start, rule)
				return nothing
			}
			r.add(start, cCurveKnown.forUse(purpose))
			return nothing
		}
	}
	if (on.text == "digest" || name == "digest") && (r.has("Cryptor") || r.has("IDZSwiftCommonCrypto")) {
		if hash, given := argumentAt(list, 0, "using", "algorithm"); given {
			r.namedHash(hash, start)
			return nothing
		}
	}
	if value, known := r.tokenCall(on, name, list, start); known {
		return value
	}
	return nothing
}

func (r *swiftReader) namedHash(value chainValue, start int) {
	name, known := swiftHash(value)
	rule, _, _ := hashOf(name)
	if !known {
		rule = chosen("hash")
	}
	r.add(start, rule)
}

// swiftSodium are the calls of swift-sodium, as in sodium.box.seal(...).
var swiftSodium = func() map[string]sourceRule {
	calls := map[string]sourceRule{}
	add := func(part, names string, rule sourceRule) {
		for _, name := range strings.Fields(names) {
			calls[part+"."+name] = rule
		}
	}
	add("box", "keyPair", cX25519Key)
	add("box", "seal open beforenm", cX25519Agrees)
	add("keyExchange", "keyPair", cX25519Key)
	add("keyExchange", "sessionKeyPair", cX25519Agrees)
	add("sign", "keyPair", cEdKey)
	add("sign", "sign signature verify open", cEdSigns)
	add("secretBox", "seal open", listed("XSalsa20-Poly1305", "encryption"))
	add("stream", "xor", listed("XSalsa20", "encryption"))
	add("xchacha20poly1305ietf", "encrypt decrypt", listed("XChaCha20-Poly1305", "encryption"))
	add("xchacha20poly1305", "initPush initPull", listed("XChaCha20-Poly1305", "encryption"))
	add("pwHash", "hash str strVerify", listed("Argon2", "key_derivation"))
	add("genericHash", "hash hashFinal initStream", listed("BLAKE2b", "hash"))
	add("shortHash", "hash", listed("SipHash", "mac"))
	add("auth", "tag verify", listed("HMAC-SHA-512", "mac"))
	add("keyDerivation", "derive", listed("BLAKE2b", "key_derivation"))
	add("kem", "keyPair", newMethod("ML-KEM", "768", "key_establishment").making())
	add("kem", "encapsulate decapsulate", newMethod("ML-KEM", "768", "key_establishment"))
	return calls
}()

// swiftSodiumParts are the parts of the class Sodium, as in sodium.box.
var swiftSodiumParts = func() map[string]bool {
	parts := map[string]bool{}
	for name := range swiftSodium {
		part, _, _ := strings.Cut(name, ".")
		parts[part] = true
	}
	return parts
}()

// rsaText is a call of SwiftyRSA or BlueRSA on a text, as in
// clear.encrypted(with: publicKey, padding: .OAEP).
func (r *swiftReader) rsaText(name string, list []chainArgument, start int) (chainValue, bool) {
	nothing := chainValue{start: start}
	if _, given := argumentAt(list, -1, "with"); !given {
		return nothing, false
	}
	method, given := argumentAt(list, -1, "digestType", "algorithm")
	switch name {
	case "encrypted", "decrypted":
		rule := cRSAEncrypts
		if padding, padded := argumentAt(list, -1, "padding"); padded {
			rule.padding = swiftPadding(padding.last(), true, "unknown", false)
		} else if strings.HasSuffix(method.last(), "PKCS") {
			rule.padding = paddingPKCS1
		} else {
			rule.padding = paddingOAEP
		}
		r.add(start, rule)
	case "signed", "verify":
		rule := cRSASigns.padded(paddingPKCS1)
		if strings.HasSuffix(method.last(), "PSS") {
			rule.padding = paddingPSS
		}
		r.add(start, rule)
		if hash, _ := swiftHash(method); given && oldHash(hash) != "" {
			r.add(start, atRisk(hash, "", "signature", jsLegacyHash))
		}
	default:
		return nothing, false
	}
	return nothing, true
}

// ownCall is a call of a function without anything before it: one of the file,
// or one of Apple's older libraries.
func (r *swiftReader) ownCall(name string, list []chainArgument, start int) chainValue {
	if r.written[name] {
		r.callsOwn() // It can set a property.
	} else if swiftValues[name] && len(list) == 1 { // size_t(kCCKeySizeAES256)
		return list[0].value
	}
	made, own := chainValue{}, false
	r.places(name, func(key string) bool {
		if own = r.methods[key] != nil || r.types[key+"()"] != nil; own {
			r.passes(key, list)
			made = r.result(key, start)
		}
		return own
	})
	if own {
		return made
	}
	if r.itself.sort == objectValue && !r.written[name] { // In an extension of a type of a library.
		return r.objectCall(r.itself, name, list, start)
	}
	switch {
	case strings.HasPrefix(name, "Sec"):
		r.wholeSecurity(name, list, start)
		return r.security(name, list, start)
	case strings.HasPrefix(name, "CMS"), strings.HasPrefix(name, "sec_identity_"), name == "SSLHandshake":
		r.wholeSecurity(name, list, start)
		return chainValue{start: start}
	case strings.HasPrefix(name, "sec_protocol_options_") || strings.HasPrefix(name, "SSL"):
		if place := swiftTLSCalls[name]; place != noPlace && len(list) > 1 {
			r.setting(place, name, "", r.versions(list[1].value), strings.Contains(name, "append"))
			return chainValue{start: start}
		}
		if name == "SSLCreateContext" {
			r.add(start, connectsTLS)
			return chainValue{start: start}
		}
	}
	r.oldLibrary(name, list, start)
	return chainValue{text: name, start: start}
}

// swiftC are the libraries in C that a file can import, by a part of the name of
// the module, which each package chooses itself.
var swiftC = []struct{ part, library string }{
	{"ssl", "openssl"}, {"sodium", "sodium"}, {"mbedtls", "mbedtls"}, {"oqs", "oqs"}, {"argon2", "argon2"}, {"gcrypt", "gcrypt"}, {"gnutls", "gnutls"},
	{"ssh", "openssh"}, {"ssh", "libssh"}, {"ssh", "libssh2"}, {"wolf", "wolfssl"}, {"wolf", "wolfcrypt"}, {"nettle", "nettle"}, {"blake3", "blake3"},
}

// oldLibrary is a function of CommonCrypto, or of another library in C.
func (r *swiftReader) oldLibrary(name string, list []chainArgument, start int) {
	for _, prefix := range []string{"CNIOBoringSSL_", "CCryptoBoringSSL_"} {
		name = strings.TrimPrefix(name, prefix)
	}
	switch name {
	case "CCKeyDerivationPBKDF":
		hash, given := argumentAt(list, 5)
		hashed, _ := swiftHash(hash)
		if !given {
			hashed = ""
		}
		r.derives("PBKDF2", hashed, start)
		return
	case "CCSymmetricKeyWrap", "CCSymmetricKeyUnwrap":
		r.add(start, listed("AES", "key_wrap"))
		return
	case "CCCryptorCreateWithMode":
		mode, _ := argumentAt(list, 1)
		method, _ := argumentAt(list, 2)
		size, _ := argumentAt(list, 6)
		for _, rule := range r.appleCipher(method, size) {
			text := strings.ToLower(strings.TrimPrefix(mode.last(), "kCCMode"))
			if mode.sort == numberValue {
				text = map[string]string{"1": "ecb", "2": "cbc", "3": "cfb", "4": "ctr", "7": "ofb"}[text]
			}
			if rule.algorithm == "AES" && text != "" {
				rule.mode = text
			}
			r.add(start, rule)
		}
		return
	case "CCCrypt", "CCCryptorCreate", "CCCryptorCreateFromData":
		method, _ := argumentAt(list, 1)
		options, _ := argumentAt(list, 2)
		size, _ := argumentAt(list, 4)
		mode, known := "cbc", true
		for _, one := range r.flatValues(options) {
			number, failed := strconv.ParseInt(one.last(), 0, 32)
			switch {
			case one.last() == "":
				known = false
			case strings.Contains(one.last(), "ECB"), failed == nil && number&2 != 0: // kCCOptionECBMode is 2.
				mode = "ecb"
			case failed != nil && one.last() != "kCCOptionPKCS7Padding" && one.sort != pathValue:
				known = false
			}
		}
		for _, rule := range r.appleCipher(method, size) {
			if rule.algorithm == "AES" && (known || mode == "ecb") {
				rule.mode = mode
			}
			r.add(start, rule)
		}
		return
	}
	if rule, known := swiftBitcoin[name]; known {
		r.add(start, rule)
	}
	known, found := cCalls[name]
	if !found {
		return
	}
	// A bridging header gives an app the functions in C without an import.
	if known.library != "apple" && !swiftCAlone(name) && !r.importsC(known.library) {
		return
	}
	arguments := make([]sourceArgument, 0, len(list))
	for _, one := range list {
		text := one.value.last()
		arguments = append(arguments, sourceArgument{text: text, plain: text != "", quoted: one.value.sort == textValue})
	}
	for _, rule := range known.rules(name, arguments) {
		r.add(start, rule)
	}
}

func (r *swiftReader) importsC(library string) bool {
	for name := range r.imports {
		name = strings.ToLower(name)
		for _, one := range swiftC {
			if one.library == library && strings.Contains(name, one.part) && name != "niossl" {
				return true
			}
		}
	}
	return false
}

// flatValues are the parts of kCCOptionPKCS7Padding | kCCOptionECBMode.
func (r *swiftReader) flatValues(value chainValue) []chainValue {
	if value.sort != listValue {
		return []chainValue{value}
	}
	if r.copies += value.size; r.copies > mostCopies {
		return []chainValue{{start: value.start}}
	}
	var all []chainValue
	for _, one := range value.items {
		if all = append(all, one.value); one.value.sort == listValue {
			all = append(all[:len(all)-1], r.flatValues(one.value)...)
		}
	}
	return all
}

// The numbers of the methods of CommonCrypto.
var appleCiphers = map[string]string{"0": "kCCAlgorithmAES", "1": "kCCAlgorithmDES", "2": "kCCAlgorithm3DES", "3": "kCCAlgorithmCAST", "4": "kCCAlgorithmRC4",
	"5": "kCCAlgorithmRC2", "6": "kCCAlgorithmBlowfish"}

// appleCipher reads a name such as kCCAlgorithmAES128, where the 128 is the size
// of a block, and the length of a key.
func (r *swiftReader) appleCipher(method, size chainValue) []sourceRule {
	if name := appleCiphers[method.last()]; name != "" && method.sort == numberValue {
		method.text = name
	}
	if method.last() == "" {
		return []sourceRule{chosen("encryption")}
	}
	rules := orOtherName(cipherShown(method.last()), "encryption")
	for i := range rules {
		if rules[i].bits = 0; rules[i].algorithm == "AES" {
			rules[i].bits = max(8*size.number(), keySize(strings.TrimPrefix(size.last(), "kCCKeySizeAES")))
		}
	}
	return rules
}

// security is a function of Apple's Security library.
func (r *swiftReader) security(name string, list []chainArgument, start int) chainValue {
	nothing := chainValue{start: start}
	at := func(place int) chainValue {
		value, _ := argumentAt(list, place)
		return value
	}
	switch name {
	case "SecKeyCreateRandomKey":
		return secKey(r.makes(attributesOf(at(0)), "key_generation", start).rule, start)
	case "SecKeyGeneratePair":
		key := r.makes(attributesOf(at(0)), "key_generation", start)
		for _, one := range []chainValue{at(1), at(2)} {
			r.alters(one, secKey(key.rule, start))
		}
	case "SecKeyCreateWithData":
		return secKey(r.makes(attributesOf(at(1)), engine.KeyLoading, start).rule, start)
	case "SecKeyCopyPublicKey":
		if at(0).class == "key" {
			return at(0)
		}
		return secKey(sourceRule{}, start)
	case "SecKeyCreateSignature", "SecKeyVerifySignature", "SecKeyCreateEncryptedData", "SecKeyCreateDecryptedData":
		purpose := "signature"
		if strings.HasSuffix(name, "Data") {
			purpose = "unknown"
		}
		r.keyMethod(at(0), at(1), purpose, start)
	case "SecKeyCopyKeyExchangeResult":
		r.keyMethod(at(0), at(1), "key_establishment", start)
	case "SecKeyRawSign", "SecKeyRawVerify":
		rule := r.use(at(0), "signature")
		if padding := at(1).last(); rule.algorithm == "RSA" || strings.HasPrefix(strings.TrimPrefix(padding, "kSecPadding"), "PKCS1") && rule.algorithm == "" {
			rule = cRSASigns.sizedAs(rule.bits).padded(paddingPKCS1)
		}
		r.add(start, rule)
	case "SecKeyEncrypt", "SecKeyDecrypt":
		padding := strings.TrimPrefix(at(1).last(), "kSecPadding")
		r.add(start, cRSAEncrypts.sizedAs(at(0).rule.bits).padded(swiftPadding(padding, true, "unknown", false)))
	case "SecCertificateCreateWithData", "SecPKCS12Import", "SecItemImport":
		r.add(start, byKey(engine.KeyLoading))
	case "SecCertificateCopyKey", "SecTrustCopyKey", "SecTrustCopyPublicKey", "SecCertificateCopyPublicKey":
		return secKey(sourceRule{}, start)
	case "SecTrustEvaluateWithError", "SecTrustEvaluate", "SecTrustEvaluateAsyncWithError", "SecTrustEvaluateAsync":
		r.add(start, byKey("signature"))
	case "SecItemCopyMatching", "SecItemAdd": // The key in the keychain, when the question says its kind.
		if one := at(1); one.variable != nil {
			found := chainValue{}
			if elementOf(at(0), chainValue{sort: textValue, text: "kSecAttrKeyType"}).last() != "" {
				found = secKey(attributesOf(at(0)), start)
			}
			r.alters(one, found)
		}
		// A password in the keychain is nothing for this list.
		if kind := elementOf(at(0), chainValue{sort: textValue, text: "kSecClass"}).last(); name == "SecItemCopyMatching" &&
			(kind == "kSecClassKey" || kind == "kSecClassIdentity" || kind == "kSecClassCertificate") {
			r.inKeychain(at(0), start)
		}
	}
	return nothing
}

// inKeychain is a question for a key in the keychain, or a key for it. One that
// does not say its kind is only for the list, as a key from a file is.
func (r *swiftReader) inKeychain(list chainValue, start int) {
	if rule := attributesOf(list); rule.algorithm != "" {
		r.makes(rule, engine.KeyLoading, start)
	} else {
		r.add(start, byKey(engine.KeyLoading))
	}
}

// attributesOf reads the kind and the size of a key from a list such as
// [kSecAttrKeyType: kSecAttrKeyTypeRSA, kSecAttrKeySizeInBits: 2048].
func attributesOf(list chainValue) sourceRule {
	find := func(name string) chainValue { return elementOf(list, chainValue{sort: textValue, text: name}) }
	size := find("kSecAttrKeySizeInBits")
	bits := size.number()
	switch kind := find("kSecAttrKeyType").last(); kind {
	case "kSecAttrKeyTypeRSA":
		return cRSA.sizedAs(bits)
	case "kSecAttrKeyTypeEC", "kSecAttrKeyTypeECSECPrimeRandom", "kSecAttrKeyTypeECDSA":
		return swiftCurve(bits)
	case "kSecAttrKeyTypeDSA":
		return cDSASigns.sizedAs(bits)
	}
	if find("kSecAttrTokenID").last() == "kSecAttrTokenIDSecureEnclave" {
		return usedOn("p-256")
	}
	return sourceRule{}
}

func swiftCurve(bits int) sourceRule {
	switch bits {
	case 256, 384, 521:
		return usedOn("p-" + map[int]string{256: "256", 384: "384", 521: "521"}[bits])
	}
	return cCurveKnown
}

// swiftMethods is the name of a SecKeyAlgorithm in both of its forms, without
// its start: rsaSignatureMessagePKCS1v15SHA256 and
// kSecKeyAlgorithmRSASignatureMessagePKCS1v15SHA256.
var swiftMethods = regexp.MustCompile(`^(kSecKeyAlgorithm(?:RSASignature|RSAEncryption|ECDSASignature|ECIESEncryption|ECDHKeyExchange)|rsaSignature|rsaEncryption|` +
	`ecdsaSignature|eciesEncryption|ecdhKeyExchange)(Raw|PKCS1|RFC4754|(?:(?:Digest|Message)(?:PKCS1v15|PSS|X962|RFC4754)|OAEP|Standard|Cofactor)[A-Za-z0-9]*)$`)

// swiftMethod reads such a name.
func swiftMethod(name string) (rule sourceRule, hash string, known bool) {
	parts := swiftMethods.FindStringSubmatch(name)
	if parts == nil {
		return sourceRule{}, "", false
	}
	switch strings.ToLower(strings.TrimPrefix(parts[1], "kSecKeyAlgorithm")) {
	case "rsasignature":
		rule = cRSASigns
	case "rsaencryption":
		rule = cRSAEncrypts
	case "ecdsasignature":
		rule = cCurveSigns
	default:
		rule = cCurveAgrees
	}
	rest := parts[2]
	if rule.algorithm == "RSA" {
		switch {
		case strings.Contains(rest, "PSS"):
			rule.padding = paddingPSS
		case strings.Contains(rest, "OAEP"):
			rule.padding = paddingOAEP
		case strings.Contains(rest, "PKCS1"):
			rule.padding = paddingPKCS1
		}
	}
	if at := strings.LastIndex(rest, "SHA"); at >= 0 && rule.purpose == "signature" {
		hash = oldHash(rest[at:])
	}
	return rule, hash, true
}

// keyMethod is a use of a SecKey with a method.
func (r *swiftReader) keyMethod(key, method chainValue, purpose string, start int) {
	shown := false
	for _, one := range r.flatValues(method) {
		rule, hash, known := swiftMethod(one.last())
		if !known {
			continue
		}
		shown = true
		if one.variable == nil {
			r.remove(one.start, swiftNamed(rule))
		}
		if key.rule.algorithm == rule.algorithm {
			rule.bits, rule.parameter = key.rule.bits, key.rule.parameter
		}
		r.add(start, rule)
		if hash != "" {
			r.add(start, atRisk(hash, "", "signature", jsLegacyHash))
		}
	}
	if !shown {
		r.add(start, r.use(key, purpose))
	}
}

// swiftNamed is a method that only has its name in a place.
func swiftNamed(rule sourceRule) sourceRule {
	rule.result, rule.reason = engine.Unknown, engine.NamedReason
	return rule
}

// alone is a name that is used as a value, as in
// let algorithm: SecKeyAlgorithm = .rsaEncryptionOAEPSHA256.
func (r *swiftReader) alone(value chainValue) {
	if rule, _, known := swiftMethod(value.last()); known {
		r.add(value.start, swiftNamed(rule))
	}
}

// swiftTLSCalls are functions of Apple's libraries for TLS, with the value in
// second place.
var swiftTLSCalls = tlsPlaces(map[tlsPlace]string{
	lowestVersion:  "sec_protocol_options_set_min_tls_protocol_version sec_protocol_options_set_tls_min_version SSLSetProtocolVersionMin",
	highestVersion: "sec_protocol_options_set_max_tls_protocol_version sec_protocol_options_set_tls_max_version SSLSetProtocolVersionMax",
	versionList:    "SSLSetProtocolVersion",
	cipherList:     "sec_protocol_options_append_tls_ciphersuite sec_protocol_options_add_tls_ciphersuite SSLSetEnabledCiphers",
})

// swiftSettings are the names of settings for TLS: in URLSessionConfiguration,
// TLSConfiguration of NIOSSL and others.
var swiftSettings = tlsPlaces(map[tlsPlace]string{
	lowestVersion:  "tlsMinimumSupportedProtocolVersion tlsMinimumSupportedProtocol minimumTLSVersion",
	highestVersion: "tlsMaximumSupportedProtocolVersion tlsMaximumSupportedProtocol maximumTLSVersion",
	cipherList:     "cipherSuites cipherSuiteValues",
	groupList:      "curves",
})

// versions writes the names of Apple as others do: .tlsProtocol12 is
// TLSv12, kSSLProtocol3 is SSLv3, and a suite without its first part gets it.
func (r *swiftReader) versions(value chainValue) chainValue {
	if value.sort == listValue {
		if r.copies += value.size; r.copies > mostCopies {
			return chainValue{start: value.start}
		}
		items := make([]chainArgument, 0, len(value.items))
		for _, one := range value.items {
			items = append(items, chainArgument{name: one.name, value: r.versions(one.value)})
		}
		value.items = items
		return value
	}
	if value.sort != memberValue && value.sort != pathValue {
		return value
	}
	text := strings.TrimPrefix(value.last(), "tls_protocol_version_")
	if version, found := strings.CutPrefix(strings.TrimPrefix(text, "k"), "TLSProtocol"); found {
		text = "TLSv" + version
	} else if version, found = strings.CutPrefix(text, "tlsProtocol"); found {
		text = "TLSv" + version
	} else if version, found = strings.CutPrefix(strings.TrimPrefix(text, "k"), "SSLProtocol"); found {
		text = "SSLv" + version
	} else if version, found = strings.CutPrefix(text, "sslProtocol"); found {
		text = "SSLv" + version
	} else if strings.Contains(text, "_WITH_") && !strings.HasPrefix(text, "TLS_") {
		text = "TLS_" + strings.TrimPrefix(text, "tls_ciphersuite_")
	}
	value.sort, value.text = memberValue, text
	return value
}

// gets is value.name = other. Without a value before it, it is a variable.
func (r *swiftReader) gets(on chainValue, name string, value chainValue, adds bool) {
	place := swiftSettings[name]
	if place == noPlace || on.sort == unknownValue && on.text == "" || (name == "curves" || name == "cipherSuites") && !r.has("NIOSSL") {
		return
	}
	r.setting(place, name, on.last(), r.versions(value), adds)
}

// pairs are the named values of a call that can be settings for TLS.
func (r *swiftReader) pairs(list []chainArgument) {
	for _, one := range list {
		if place := swiftSettings[one.name]; place != noPlace {
			r.setting(place, one.name, "", r.versions(one.value), false)
		}
	}
}

// swiftToken is the name of a method for login tokens in the libraries of
// Swift, such as rs256.
var swiftToken = regexp.MustCompile(`^(?i:hs|rs|ps|es)(?:256|384|512)$`)

// swiftTokens gives the method of such a name.
func swiftTokenMethod(name string) (sourceRule, bool) {
	if !swiftToken.MatchString(name) {
		return sourceRule{}, false
	}
	return tokenMethod(strings.ToUpper(name))
}

// initClass is the class of .init(...), where the place says of which type.
const initClass = "init"

// memberCall is a call such as .hs256(key: secret), where the place says what it
// belongs to.
func (r *swiftReader) memberCall(value chainValue) chainValue {
	if r.has("JWTKit") || r.has("SwiftJWT") {
		if made, known := r.signer(value.text, value.items, value.start); known {
			return made
		}
	}
	switch value.text {
	case "init":
		return chainValue{class: initClass, items: value.items, start: value.start}
	case "makeClientConfiguration", "makeServerConfiguration", "makePreSharedKeyConfiguration", "makeServerConfigurationWithMTLS":
		if r.has("NIOSSL") {
			r.pairs(value.items)
			r.add(value.start, connectsTLS)
		}
		return chainValue{start: value.start}
	}
	value.size = len(value.items)
	return value
}

// signer is JWTSigner.rs256(key: key), or the same without its first part.
func (r *swiftReader) signer(name string, list []chainArgument, start int) (chainValue, bool) {
	rule, known := swiftTokenMethod(name)
	if name == "eddsa" {
		rule, known = cEdSigns, true
	}
	if !known {
		return chainValue{}, false
	}
	r.add(start, rule)
	return madeObject("tokens", rule, start), true
}

// tokenType is a call of a type of a library for login tokens, or of its keys.
func (r *swiftReader) tokenType(on chainValue, name string, list []chainArgument, start int) (chainValue, bool) {
	path, nothing := on.text, chainValue{start: start}
	if key, known := swiftOwnKeys[path]; known && r.has(key.library) && key.library != "X509" && key.library != "NIOSSL" {
		purpose := engine.KeyLoading
		if name == "generate" || name == "make" || name == "init" && (len(list) == 0 || len(list) == 1 && list[0].name == "curve") {
			purpose = "key_generation"
		}
		rule := curveOfType(key.rule, on)
		if curve, given := argumentAt(list, -1, "curve", "for"); given && rule.algorithm == "ECC" {
			if curve := strings.ToLower(curve.last()); curve == "ed25519" {
				rule = cEdSigns
			} else if one := swiftCurves[strings.ToUpper(curve)]; one != "" {
				rule = signsOn(one)
			} else if parameter, _ := namedCurve(curve); parameter != "" {
				rule = signsOn(curve)
			}
		}
		if name == "certificate" {
			purpose = engine.KeyLoading
		}
		return r.makes(rule, purpose, start), true
	}
	switch path {
	case "JWTSigner", "JWTVerifier":
		if name != "init" && (r.has("JWTKit") || r.has("SwiftJWT")) {
			return r.signer(name, list, start)
		}
	case "JWTSigners", "JWTKeyCollection":
		if name == "init" && r.has("JWTKit") {
			return madeObject("tokens", sourceRule{}, start), true
		}
	case "JWT":
		if r.has("SwiftJWT") && (name == "init" || name == "verify") {
			if verifier, given := argumentAt(list, -1, "verifier", "using"); given {
				r.add(start, r.methodOf(verifier))
				return nothing, true
			}
		}
	case "SwiftyRSA":
		if name == "generateRSAKeyPair" && r.has("SwiftyRSA") {
			size, _ := argumentAt(list, -1, "sizeInBits")
			return r.makes(cRSA.sizedAs(size.number()), "key_generation", start), true
		}
	case "ClearMessage", "EncryptedMessage", "Signature":
		return nothing, r.has("SwiftyRSA")
	case "CryptorRSA":
		if !r.has("CryptorRSA") {
			break
		}
		switch {
		case strings.HasPrefix(name, "createPrivateKey"), strings.HasPrefix(name, "createPublicKey"):
			return r.makes(cRSA, engine.KeyLoading, start), true
		case name == "makeKeyPair":
			size, _ := argumentAt(list, 0)
			return r.makes(cRSA.sizedAs(keySize(strings.TrimPrefix(size.last(), "rsaKey"))), "key_generation", start), true
		}
	case "JWSHeader", "Signer", "Verifier", "JWEHeader", "Encrypter", "Decrypter":
		if !r.has("JOSESwift") || name != "init" {
			break
		}
		for _, one := range list {
			switch one.name {
			case "algorithm", "signingAlgorithm", "signatureAlgorithm", "verifyingAlgorithm", "keyManagementAlgorithm", "contentEncryptionAlgorithm", "keyEncryptionAlgorithm",
				"keyDecryptionAlgorithm", "contentDecryptionAlgorithm":
				if path == "JWSHeader" || path == "JWEHeader" {
					continue // The Signer or the Encrypter does it.
				}
				rules, known := joseMethod(swiftJOSE.Replace(one.value.last()))
				if !known {
					rules = []sourceRule{chosen(map[bool]string{true: "signature", false: "unknown"}[strings.Contains(path, "ign") || path == "Verifier"])}
				}
				for _, rule := range rules {
					r.add(start, rule)
				}
			}
		}
		return nothing, true
	case "Digest", "HMAC", "Cryptor", "StreamCryptor", "PBKDF":
		if r.has("IDZSwiftCommonCrypto") || r.has("Cryptor") {
			return nothing, r.blueCryptor(path, name, list, start)
		}
	}
	return nothing, false
}

// swiftJOSE writes the names of JOSESwift as the standard does.
var swiftJOSE = strings.NewReplacer("RSAOAEP256", "RSA-OAEP-256", "RSAOAEP", "RSA-OAEP", "CBCHS", "CBC-HS")

// methodOf is the method of a signer.
func (r *swiftReader) methodOf(signer chainValue) sourceRule {
	if signer.class == "tokens" && signer.rule.reason != "" {
		return signer.rule
	}
	return byKey("signature")
}

// blueCryptor is a call of BlueCryptor or IDZSwiftCommonCrypto.
func (r *swiftReader) blueCryptor(path, name string, list []chainArgument, start int) bool {
	method, given := argumentAt(list, -1, "using", "algorithm")
	switch {
	case path == "PBKDF" && name == "deriveKey":
		hash, _ := argumentAt(list, -1, "prf")
		hashed, _ := swiftHash(hash)
		r.derives("PBKDF2", hashed, start)
	case name != "init" || !given:
		return false
	case path == "Digest":
		r.namedHash(method, start)
	case path == "HMAC":
		hash, known := swiftHash(method)
		r.mac(hash, known, start)
	default:
		for _, rule := range r.appleCipher(method, chainValue{}) {
			r.add(start, rule)
		}
	}
	return true
}

// swiftKeyLabels are what the names in keys.add(ecdsa: key) stand for.
var swiftKeyLabels = map[string]sourceRule{
	"ecdsa": cCurveSigns, "rsa": cRSASigns.padded(paddingPKCS1), "pss": cRSASigns.padded(paddingPSS), "eddsa": cEdSigns, "mldsa": newMethod("ML-DSA", "", "signature"),
}

// tokensCall is a call on a signer, or on a list of them.
func (r *swiftReader) tokensCall(on chainValue, name string, list []chainArgument, start int) chainValue {
	switch name {
	case "add", "use":
		return r.addsKey(on, list, start)
	case "sign", "verify", "unverified":
		if name != "unverified" {
			r.add(start, r.methodOf(on))
		}
	}
	return chainValue{start: start}
}

// addsKey is keys.add(hmac: secret, digestAlgorithm: .sha256).
func (r *swiftReader) addsKey(on chainValue, list []chainArgument, start int) chainValue {
	if len(list) == 0 {
		return on
	}
	switch label := list[0].name; label {
	case "hmac":
		hash, known := argumentAt(list, -1, "digestAlgorithm")
		name, _ := swiftHash(hash)
		r.mac(name, known, start)
	case "ecdsa", "rsa", "pss", "eddsa", "mldsa":
		rule := swiftKeyLabels[label]
		if key := list[0].value; key.class == "key" && key.rule.algorithm == rule.algorithm {
			padding := rule.padding
			rule = r.use(key, "signature").padded(padding)
		}
		r.add(start, rule)
	case "jwk", "jwks", "jwksJSON": // A list of public keys, mostly from another server.
		r.add(start, byKey(engine.KeyLoading))
	}
	return on
}

// tokenCall is a call for login tokens on something that the file does not
// explain, such as app.jwt.keys or request.jwt.
func (r *swiftReader) tokenCall(on chainValue, name string, list []chainArgument, start int) (chainValue, bool) {
	nothing := chainValue{start: start}
	switch {
	case r.has("JWTKit"):
		switch {
		case name == "add" && len(list) != 0 && (list[0].name == "hmac" || strings.HasPrefix(list[0].name, "jwk") || swiftKeyLabels[list[0].name].reason != ""):
			return r.addsKey(on, list, start), true
		case (name == "sign" || name == "verify") && (on.text == "jwt" || on.text == "signers" || on.text == "keys"):
			r.add(start, byKey("signature"))
			return nothing, true
		}
	case r.has("SwiftJWT") && name == "sign":
		if signer, given := argumentAt(list, -1, "using"); given {
			r.add(start, r.methodOf(signer))
			return nothing, true
		}
	}
	return nothing, false
}
