// SPDX-License-Identifier: Apache-2.0

package code

import (
	"slices"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

const (
	signal    = "org.signal.libsignal."
	oldSignal = "org.whispersystems.libsignal."
	jsch      = "com.jcraft.jsch."
	tuweni    = "org.apache.tuweni.crypto."
	teku      = "tech.pegasys.teku.bls."
	blstJava  = "supranational.blst."
	kotlinMPP = "dev.whyoleg.cryptography."
	ionspin   = "com.ionspin.kotlin.crypto."
)

// The keys of Signal are on Curve25519. One key both agrees on other keys and
// signs, so it is neither X25519 nor Ed25519 alone.
func signalKey(purpose, reason string) sourceRule {
	return atRisk("ECC", "curve25519", purpose, reason)
}

// addJavaPackages adds more classes that are made with new. The names here and
// below were compared with the source of each library on 24 December 2026.
func addJavaPackages(add func(place, names string, rule sourceRule)) {
	loads := signalKey(engine.KeyLoading, classicalKeyLoaded)
	signs := signalKey("signature", classicalSignature)
	for _, place := range []string{signal + "protocol.", oldSignal} {
		add(place, "IdentityKeyPair", loads.wrapping()) // new IdentityKeyPair(new IdentityKey(key), secret)
		add(place, "IdentityKey ecc.ECPublicKey ecc.ECPrivateKey", loads)
		add(place, "groups.GroupCipher", signs) // It signs each message for the group.
	}
	// Later versions of the first one also use Kyber when a session starts, so
	// the version says if a session is only as strong as X25519.
	session := listed("Signal protocol", "key_establishment")
	add(signal+"protocol.", "SessionCipher SessionBuilder", session)
	x25519 := atRisk("X25519", "", "key_establishment", classicalAgreement)
	add(oldSignal, "SessionCipher SessionBuilder", x25519)
	add(signal+"metadata.", "SealedSessionCipher", x25519)
	add(signal+"protocol.kem.", "KEMPublicKey KEMSecretKey", newMethod("Kyber", "1024", "key_establishment").loading())
	aes := listed("AES", "encryption").sizedAs(256)
	add(signal+"crypto.", "Aes256GcmEncryption Aes256GcmDecryption", aes.in("gcm"))
	add(signal+"crypto.", "Aes256Ctr32", aes.in("ctr"))
	add(signal+"crypto.", "Aes256GcmSiv", aes.as("GCM-SIV"))
	add(signal+"crypto.", "CryptographicHash CryptographicMac", sourceRule{})

	add(blstJava, "SecretKey P1 P1_Affine P2 P2_Affine", usedOn(curveBLS))
	add(blstJava, "Pairing", signsOn(curveBLS))
	add(teku, "BLSKeyPair", loadsOn(curveBLS).wrapping())

	// KotlinCrypto, whose classes need no new in Kotlin.
	for names, algorithm := range map[string]string{
		"sha2.SHA224": "SHA-224", "sha2.SHA256": "SHA-256", "sha2.SHA384": "SHA-384", "sha2.SHA512": "SHA-512", "sha2.SHA512t": "SHA-512",
		"sha3.SHA3_224": "SHA3-224", "sha3.SHA3_256": "SHA3-256", "sha3.SHA3_384": "SHA3-384", "sha3.SHA3_512": "SHA3-512",
		"sha3.SHAKE128": "SHAKE128", "sha3.SHAKE256": "SHAKE256", "sha3.Keccak256": "Keccak-256", "sha3.Keccak512": "Keccak-512",
		"sha3.Keccak224 sha3.Keccak384": "Keccak", "blake2.BLAKE2b": "BLAKE2b", "blake2.BLAKE2s": "BLAKE2s",
	} {
		add("org.kotlincrypto.hash.", names, listed(algorithm, "hash"))
	}
	add("org.kotlincrypto.hash.", "md.MD5", hashRule("MD5"))
	add("org.kotlincrypto.hash.", "sha1.SHA1", hashRule("SHA-1"))
	const macs = "org.kotlincrypto.macs."
	add(macs, "hmac.md.HmacMD5", atRisk("MD5", "", "mac", jsLegacyHash))
	add(macs, "hmac.sha1.HmacSHA1", atRisk("SHA-1", "", "mac", jsLegacyHash))
	for _, size := range []string{"224", "256", "384", "512"} {
		add(macs, "hmac.sha2.HmacSHA"+size, listed("HMAC-SHA-"+size, "mac"))
		add(macs, "hmac.sha3.HmacSHA3_"+size, listed("HMAC-SHA3-"+size, "mac"))
	}
	add(macs, "blake2.BLAKE2b", listed("BLAKE2b", "mac"))
	add(macs, "blake2.BLAKE2s", listed("BLAKE2s", "mac"))
	for _, place := range []string{"korlibs.crypto.", "com.soywiz.krypto."} {
		add(place, "AES", listed("AES", "encryption"))
		add(place, "MD4", hashRule("MD4"))
		add(place, "MD5", hashRule("MD5"))
		add(place, "SHA1", hashRule("SHA-1"))
		add(place, "SHA256", listed("SHA-256", "hash"))
		add(place, "SHA512", listed("SHA-512", "hash"))
	}
}

// addJavaPackageCalls adds more calls on a class.
func addJavaPackageCalls(add func(class, names string, rule sourceRule)) {
	makes := signalKey("key_generation", jsKeyGeneration)
	loads := signalKey(engine.KeyLoading, classicalKeyLoaded)
	signs := signalKey("signature", classicalSignature)
	makesX25519 := atRisk("X25519", "", "key_generation", jsKeyGeneration)
	makesEd25519 := atRisk("Ed25519", "", "key_generation", jsKeyGeneration)
	x25519 := atRisk("X25519", "", "key_establishment", classicalAgreement)
	ed25519 := atRisk("Ed25519", "", "signature", classicalSignature)
	hkdf := listed("HKDF", "key_derivation")
	for _, place := range []string{signal + "protocol.", oldSignal} {
		add(place+"ecc.Curve", "generateKeyPair", makes)
		add(place+"ecc.Curve", "decodePoint decodePrivatePoint", loads)
		add(place+"ecc.Curve", "calculateAgreement", x25519)
		add(place+"ecc.Curve", "calculateSignature verifySignature calculateVrfSignature verifyVrfSignature", signs)
	}
	add(signal+"protocol.IdentityKeyPair", "generate", makes)
	add(signal+"protocol.ecc.ECKeyPair", "generate", makes)
	add(signal+"protocol.ecc.ECPrivateKey", "generate", makes)
	add(signal+"protocol.ecc.ECPublicKey", "fromPublicKeyBytes", loads)
	add(signal+"protocol.kdf.HKDF", "deriveSecrets", hkdf)
	add(oldSignal+"util.KeyHelper", "generateIdentityKeyPair generatePreKeys generateSignedPreKey generateSenderSigningKey", makes)
	add(oldSignal+"kdf.HKDF", "createFor", hkdf)
	add(signal+"protocol.kem.KEMKeyPair", "generate", sourceRule{})
	add(signal+"svr2.PinHash", "svr1 svr2", listed("Argon2id", "key_derivation"))
	add(signal+"svr2.Pin", "localHash", listed("Argon2i", "key_derivation"))
	add(signal+"svr2.Pin", "verifyLocalHash", listed("Argon2", "key_derivation"))

	add(jsch+"KeyPair", "genKeyPair", sourceRule{})
	add(jsch+"KeyPair", "load", byKey(engine.KeyLoading))

	add(teku+"BLS", "sign verify aggregate aggregateVerify fastAggregateVerify batchVerify prepareBatchVerify completeBatchVerify", signsOn(curveBLS))
	add(teku+"BLSKeyPair", "random", makesOn(curveBLS))
	add(teku+"BLSSecretKey", "fromBytes", loadsOn(curveBLS))
	add(teku+"BLSPublicKey", "fromHexString fromSSZBytes fromBytesCompressed fromBytesCompressedValidate", loadsOn(curveBLS))
	add(teku+"BLSPublicKey", "aggregate", signsOn(curveBLS))
	add(tuweni+"mikuli.BLS12381", "sign verify", signsOn(curveBLS))
	add(tuweni+"mikuli.KeyPair", "random", makesOn(curveBLS))

	wallet := func(purpose, reason string) sourceRule { return onCurve("secp256k1", purpose, reason) }
	add(tuweni+"SECP256K1", "sign signHashed verify verifyHashed", wallet("signature", classicalSignature))
	add(tuweni+"SECP256K1", "calculateKeyAgreement deriveECDHKeyAgreement", wallet("key_establishment", classicalAgreement))
	add(tuweni+"SECP256K1", "encrypt decrypt", wallet("unknown", classicalEncryption))
	add(tuweni+"SECP256K1.KeyPair", "random", wallet("key_generation", jsKeyGeneration))
	add(tuweni+"SECP256K1.KeyPair", "load fromSecretKey", wallet("signature", classicalSignature).loading())
	add(tuweni+"SECP256K1.SecretKey", "load fromBytes fromInteger", wallet("signature", classicalSignature).loading())
	add(tuweni+"SECP256K1.PublicKey", "fromBytes fromInteger fromHexString", wallet("signature", classicalSignature).loading())
	add(tuweni+"Hash", "sha2_256", listed("SHA-256", "hash"))
	add(tuweni+"Hash", "sha2_512_256", listed("SHA-512/256", "hash"))
	add(tuweni+"Hash", "keccak256", listed("Keccak-256", "hash"))
	add(tuweni+"Hash", "keccak512", listed("Keccak-512", "hash"))
	add(tuweni+"Hash", "sha3_256", listed("SHA3-256", "hash"))
	add(tuweni+"Hash", "sha3_512", listed("SHA3-512", "hash"))
	add(tuweni+"sodium.Signature", "sign signDetached verify verifyDetached", ed25519)
	add(tuweni+"sodium.Signature.KeyPair", "random fromSeed", makesEd25519)
	add(tuweni+"sodium.Box", "forKeys encrypt encryptSealed encryptDetached decrypt decryptSealed decryptDetached", x25519)
	add(tuweni+"sodium.Box.KeyPair", "random fromSeed", makesX25519)

	// The bindings of ionspin to libsodium.
	add(ionspin+"signature.Signature", "keypair seedKeypair", makesEd25519)
	add(ionspin+"signature.Signature", "sign open detached verifyDetached finalCreate finalVerify", ed25519)
	add(ionspin+"box.Box", "keypair seedKeypair", makesX25519)
	add(ionspin+"box.Box", "easy openEasy beforeNM detached openDetached seal sealOpen", x25519)
	add(ionspin+"keyexchange.KeyExchange", "keypair seedKeypair", makesX25519)
	add(ionspin+"keyexchange.KeyExchange", "clientSessionKeys serverSessionKeys", x25519)
	add(ionspin+"scalarmult.ScalarMultiplication", "scalarMultiplication scalarMultiplicationBase", x25519)
	kem := newMethod("ML-KEM", "768", "key_establishment")
	add(ionspin+"kem.MlKem768", "keypair seedKeypair", kem.making())
	add(ionspin+"kem.MlKem768", "encapsulate encapsulateDeterministic decapsulate", kem)
	add(ionspin+"secretbox.SecretBox", "easy openEasy detached openDetached", listed("XSalsa20-Poly1305", "encryption"))
	xchacha, chacha := listed("XChaCha20-Poly1305", "encryption"), listed("ChaCha20-Poly1305", "encryption")
	add(ionspin+"secretstream.SecretStream", "xChaCha20Poly1305InitPush xChaCha20Poly1305InitPull", xchacha)
	const aead = ionspin + "aead.AuthenticatedEncryptionWithAssociatedData"
	add(aead, "xChaCha20Poly1305IetfEncrypt xChaCha20Poly1305IetfDecrypt xChaCha20Poly1305IetfEncryptDetached xChaCha20Poly1305IetfDecryptDetached", xchacha)
	add(aead, "chaCha20Poly1305IetfEncrypt chaCha20Poly1305IetfDecrypt chaCha20Poly1305IetfEncryptDetached chaCha20Poly1305IetfDecryptDetached "+
		"chaCha20Poly1305Encrypt chaCha20Poly1305Decrypt chaCha20Poly1305EncryptDetached chaCha20Poly1305DecryptDetached", chacha)
	add(ionspin+"stream.Stream", "chacha20 chacha20Xor chacha20XorIc chacha20IetfXor chacha20IetfXorIc", listed("ChaCha20", "encryption"))
	add(ionspin+"generichash.GenericHash", "genericHash genericHashInit", listed("BLAKE2b", "hash"))
	add(ionspin+"hash.Hash", "sha256 sha256Init", listed("SHA-256", "hash"))
	add(ionspin+"hash.Hash", "sha512 sha512Init", listed("SHA-512", "hash"))
	add(ionspin+"auth.Auth", "auth authVerify", listed("HMAC-SHA-512", "mac"))
	add(ionspin+"auth.Auth", "authHmacSha256 authHmacSha256Verify", listed("HMAC-SHA-256", "mac"))
	add(ionspin+"auth.Auth", "authHmacSha512 authHmacSha512Verify", listed("HMAC-SHA-512", "mac"))
	add(ionspin+"pwhash.PasswordHash", "pwhash str strVerify", listed("Argon2", "key_derivation"))
	add(ionspin+"kdf.Kdf", "deriveFromKey", listed("BLAKE2b", "key_derivation"))

	for _, place := range []string{"korlibs.crypto.", "com.soywiz.krypto."} {
		for _, mode := range []string{"Ecb", "Cbc", "Cfb", "Ofb", "Ctr"} {
			add(place+"AES", "encryptAes"+mode+" decryptAes"+mode, listed("AES", "encryption").in(strings.ToLower(mode)))
		}
		add(place+"AES", "encryptAes128Cbc decryptAes128Cbc", listed("AES", "encryption").in("cbc").sizedAs(128))
		add(place+"AES", "encryptAesPcbc decryptAesPcbc", listed("AES", "encryption").as("PCBC"))
		add(place+"HMAC", "hmacMD5", atRisk("MD5", "", "mac", jsLegacyHash))
		add(place+"HMAC", "hmacSHA1", atRisk("SHA-1", "", "mac", jsLegacyHash))
		add(place+"HMAC", "hmacSHA256", listed("HMAC-SHA-256", "mac"))
		add(place+"HMAC", "hmacSHA512", listed("HMAC-SHA-512", "mac"))
		add(place+"PBKDF2", "pbkdf2 pbkdf2WithHmacSHA1 pbkdf2WithHmacSHA256 pbkdf2WithHmacSHA512", listed("PBKDF2", "key_derivation"))
		for name, rule := range kryptoHashes {
			add(place+name, "digest", rule)
		}
	}
}

// kryptoHashes are the hashes of Krypto by their class: SHA256.digest(data).
// The same in small letters is a function on the data: data.sha256().
var kryptoHashes = map[string]sourceRule{
	"MD4": hashRule("MD4"), "MD5": hashRule("MD5"), "SHA1": hashRule("SHA-1"),
	"SHA256": listed("SHA-256", "hash"), "SHA512": listed("SHA-512", "hash"),
	"SHA3_224": listed("SHA3-224", "hash"), "SHA3_256": listed("SHA3-256", "hash"), "SHA3_384": listed("SHA3-384", "hash"), "SHA3_512": listed("SHA3-512", "hash"),
}

// kotlinExtensions are the functions on data, by their whole name.
var kotlinExtensions = func() map[string]sourceRule {
	list := map[string]sourceRule{}
	for name, rule := range kryptoHashes {
		for _, place := range []string{"korlibs.crypto.", "com.soywiz.krypto."} {
			list[place+strings.ToLower(name)] = rule
		}
	}
	list["io.ktor.network.tls.tls"] = connectsTLS // socket.tls(context)
	return list
}()

// kotlinExtensionNames are their names alone.
var kotlinExtensionNames = func() map[string]bool {
	names := map[string]bool{}
	for name := range kotlinExtensions {
		names[name[strings.LastIndexByte(name, '.')+1:]] = true
	}
	return names
}()

// providerMethods are the methods of cryptography-kotlin, which a provider is
// asked for: provider.get(ECDSA).
var providerMethods = func() map[string]sourceRule {
	list := map[string]sourceRule{}
	add := func(old, name string, rule sourceRule) {
		list[kotlinMPP+"algorithms."+name] = rule
		list[kotlinMPP+"algorithms."+old+"."+name] = rule // Its first versions had more packages.
	}
	add("asymmetric", "ECDSA", atRisk("ECC", "", "signature", classicalSignature))
	add("asymmetric", "ECDH", atRisk("ECC", "", "key_establishment", classicalAgreement))
	add("asymmetric", "EdDSA", atRisk("ECC", "", "signature", classicalSignature))
	add("asymmetric", "XDH", atRisk("ECC", "", "key_establishment", classicalAgreement))
	add("asymmetric", "DSA", atRisk("DSA", "", "signature", classicalSignature))
	add("asymmetric", "DH", diffieHellman(0))
	add("asymmetric", "RSA.OAEP", atRisk("RSA", "", "unknown", classicalEncryption).padded(paddingOAEP))
	add("asymmetric", "RSA.PSS", atRisk("RSA", "", "signature", jsRSASignature).padded(paddingPSS))
	add("asymmetric", "RSA.PKCS1", atRisk("RSA", "", "unknown", classicalRSA).padded(paddingPKCS1))
	add("asymmetric", "RSA.RAW", atRisk("RSA", "", "unknown", classicalRSA).padded("raw"))
	for _, mode := range []string{"GCM", "CCM", "CTR", "CBC", "ECB", "OFB", "CFB"} {
		add("symmetric", "AES."+mode, listed("AES", "encryption").in(strings.ToLower(mode)))
	}
	add("symmetric", "AES.CMAC", listed("CMAC", "mac"))
	add("symmetric", "HMAC", listed("HMAC", "mac"))
	add("symmetric", "ChaCha20Poly1305", listed("ChaCha20-Poly1305", "encryption"))
	add("symmetric", "HKDF", listed("HKDF", "key_derivation"))
	add("symmetric", "PBKDF2", listed("PBKDF2", "key_derivation"))
	add("digest", "MD5", hashRule("MD5"))
	add("digest", "SHA1", hashRule("SHA-1"))
	add("digest", "RIPEMD160", listed("RIPEMD-160", "hash"))
	for _, size := range []string{"224", "256", "384", "512"} {
		add("digest", "SHA"+size, listed("SHA-"+size, "hash"))
		add("digest", "SHA3_"+size, listed("SHA3-"+size, "hash"))
	}
	return list
}()

// javaPackageObject reads the calls above that say their method in an argument.
func (s *boundSource) javaPackageObject(class string, arguments []sourceArgument) []sourceRule {
	argument := func(i int) sourceArgument {
		if i < len(arguments) && arguments[i].plain {
			return arguments[i]
		}
		return sourceArgument{}
	}
	switch class {
	case signal + "protocol.kem.KEMKeyPair.generate": // KEMKeyPair.generate(KEMKeyType.KYBER_1024)
		if rule, known := postQuantumMethod(argument(0).text); known {
			return []sourceRule{rule.making()}
		}
		return []sourceRule{newMethod("Kyber", "", "key_establishment").making()}
	case signal + "crypto.CryptographicHash", signal + "crypto.CryptographicMac":
		owner, purpose := "java.security.MessageDigest", "hash"
		if strings.HasSuffix(class, "Mac") {
			owner, purpose = "javax.crypto.Mac", "mac"
		}
		name, plain := s.javaText(argument(0))
		if !plain {
			return []sourceRule{chosen(purpose)}
		}
		return orOtherName(followedRules(owner, name), purpose)
	case jsch + "KeyPair.genKeyPair": // KeyPair.genKeyPair(jsch, KeyPair.RSA, 2048)
		size := keySize(argument(2).text)
		switch argument(1).text {
		case "RSA", "DSA":
			if len(arguments) == 2 {
				size = 1024 // What it takes without a size.
			}
			return []sourceRule{atRisk(argument(1).text, "", "key_generation", jsKeyGeneration).sizedAs(size)}
		case "ECDSA":
			rule := atRisk("ECC", "", "key_generation", jsKeyGeneration)
			if size != 0 {
				rule = rule.curved("p-" + argument(2).text)
			}
			return []sourceRule{rule}
		case "ED25519":
			return []sourceRule{atRisk("Ed25519", "", "key_generation", jsKeyGeneration)}
		case "ED448":
			return []sourceRule{atRisk("ECC", "ed448", "key_generation", jsKeyGeneration)}
		}
		return []sourceRule{chosen("key_generation")}
	}
	return nil
}

// javaNamedAlone says if a call on an object is found by its own name, because
// the file brings in the library that it belongs to.
func (s *boundSource) javaNamedAlone(name, end string, attribute bool) bool {
	if !attribute && name == end {
		if (javaOwnNames[end] || s.javaFunction(end)) && s.isDeclaration(sourceCall{arguments: s.peek().end}) {
			s.declares(end)
		}
		return false
	}
	switch {
	case end == "addIdentity" || end == "setKnownHosts" || end == "getSession": // On a JSch.
		return slices.Contains(s.resolve("JSch"), jsch+"JSch")
	case signalKeyCalls[end].algorithm != "":
		return s.signal
	case end == "get": // provider.get(ECDSA)
		look := s.sourceCursor
		look.next()
		_, known := s.providerMethod(&look)
		return known
	case kotlinExtensionNames[end]: // data.sha256()
		_, known := s.kotlinExtension(end)
		return known
	}
	return false
}

// javaAloneRules is what such a call shows.
func (s *boundSource) javaAloneRules(call sourceCall, end string) ([]sourceRule, bool) {
	if javaOwnNames[end] && strings.HasPrefix(call.name, "this.") && strings.Count(call.name, ".") == 1 {
		return nil, false
	}
	switch {
	case (end == "addIdentity" || end == "setKnownHosts") && slices.Contains(s.resolve("JSch"), jsch+"JSch"):
		return []sourceRule{byKey(engine.KeyLoading)}, true
	case end == "getSession":
		// request.getSession(true) of a web page is something else, and so is
		// sessions.getSession(request, false).
		arguments := s.callArguments(call.arguments, true)
		last := len(arguments) - 1
		return []sourceRule{listed("SSH", "key_establishment")}, last > 0 && arguments[last].text != "true" && arguments[last].text != "false"
	case signalKeyCalls[end].algorithm != "" && s.signal:
		return []sourceRule{signalKeyCalls[end]}, true
	case end == "get":
		c := s.lookahead(call.arguments)
		defer func() { s.read += uint(argumentBytes - c.left) }()
		rule, known := s.providerMethod(&c)
		if !known {
			return nil, false
		}
		return []sourceRule{kotlinStep(rule, &c)}, true
	case kotlinExtensionNames[end]:
		if rule, known := s.kotlinExtension(end); known {
			return []sourceRule{rule}, true
		}
	}
	return nil, false
}

// signalKeyCalls are the calls on a private key of libsignal. The key mostly
// comes from a store, so they are found by their name in a file that brings in
// the library.
var signalKeyCalls = map[string]sourceRule{
	"calculateSignature": signalKey("signature", classicalSignature), "calculateAgreement": atRisk("X25519", "", "key_establishment", classicalAgreement),
}

func signalLibrary(path string) bool {
	return strings.HasPrefix(path, "org.signal.libsignal.") || strings.HasPrefix(path, "org.whispersystems.libsignal.")
}

// javaOwnNames are the names that are not certain when the file has a method of
// its own with the same name.
var javaOwnNames = wordSet("addIdentity setKnownHosts calculateSignature calculateAgreement")

func (s *boundSource) kotlinExtension(name string) (sourceRule, bool) {
	for _, path := range s.resolve(name) {
		if rule, known := kotlinExtensions[path]; known {
			return rule, true
		}
	}
	return sourceRule{}, false
}

// providerMethod reads the one argument of provider.get(ECDSA), up to its bracket.
func (s *boundSource) providerMethod(c *sourceCursor) (sourceRule, bool) {
	if len(s.names) == 0 && len(s.wildcards) == 0 || c.peek().kind != wordToken {
		return sourceRule{}, false
	}
	name, _, _ := c.dotted(c.next())
	if first, _, _ := strings.Cut(name, "."); !c.accept(')') || s.hidden[first] {
		return sourceRule{}, false
	}
	for _, path := range s.resolve(name) {
		if rule, known := providerMethods[path]; known {
			return rule, true
		}
	}
	return sourceRule{}, false
}

// kotlinStep reads what comes right after provider.get(ECDSA), as in
// .keyPairGenerator(EC.Curve.P256).
func kotlinStep(rule sourceRule, c *sourceCursor) sourceRule {
	if !c.accept('.') || c.peek().kind != wordToken {
		return rule
	}
	_, step, _ := c.dotted(c.next())
	if step != "keyPairGenerator" && step != "publicKeyDecoder" && step != "privateKeyDecoder" || !c.accept('(') {
		return rule
	}
	if rule.algorithm == "ECC" && c.peek().kind == wordToken {
		switch _, curve, _ := c.dotted(c.next()); curve {
		case "P256", "P384", "P521":
			rule = rule.curved("p-" + curve[1:])
		case "Ed25519", "X25519":
			rule.algorithm = curve
		case "Ed448", "X448":
			rule.parameter = strings.ToLower(curve)
		}
	}
	if rule.algorithm == "RSA" && c.peek().kind == wordToken { // keyPairGenerator(3072.bits)
		size, _, _ := c.dotted(c.next())
		size, _ = strings.CutSuffix(size, ".bits")
		rule = rule.sizedAs(keySize(size))
	}
	switch {
	case step != "keyPairGenerator" && rule.purpose == "key_establishment":
		rule.purpose, rule.reason = engine.KeyLoading, classicalKeyLoaded
	case step != "keyPairGenerator":
		rule = rule.loading()
	default:
		rule.purpose, rule.reason = "key_generation", jsKeyGeneration
	}
	return rule
}
