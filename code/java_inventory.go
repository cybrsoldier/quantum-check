// SPDX-License-Identifier: Apache-2.0

package code

import (
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

// javaNamed are the classes of Java whose getInstance takes a name, with what
// a call shows when it does not say the name.
var javaNamed = map[string]sourceRule{
	"java.security.MessageDigest":               chosen("hash"),
	"java.security.AlgorithmParameters":         chosen("unknown"),
	"java.security.AlgorithmParameterGenerator": chosen("unknown"),
	"java.security.KeyFactory":                  byKey(engine.KeyLoading),
	"javax.crypto.Cipher":                       chosen("encryption"),
	"javax.crypto.Mac":                          chosen("mac"),
	"javax.crypto.KeyGenerator":                 chosen("key_generation"),
	"javax.crypto.SecretKeyFactory":             chosen("key_derivation"),
	javaCertificates:                            byKey(engine.KeyLoading),
	javaKeyStore:                                byKey(engine.KeyLoading),
	javaTLS:                                     connectsTLS,
	javaKeyManagers:                             loadsForTLS,
	javaTrustManagers:                           loadsForTLS,
}

const (
	javaCertificates = "java.security.cert.CertificateFactory"
	javaKeyStore     = "java.security.KeyStore"
	javaTLS          = "javax.net.ssl.SSLContext"

	javaKeyManagers   = "javax.net.ssl.KeyManagerFactory"
	javaTrustManagers = "javax.net.ssl.TrustManagerFactory"
)

// javaMade are the classes that are made with new, by their whole name. An
// empty rule is read from the arguments.
var javaMade = func() map[string]sourceRule {
	made := map[string]sourceRule{
		"javax.crypto.spec.SecretKeySpec":           {},
		"java.security.spec.ECGenParameterSpec":     {},
		"java.security.spec.NamedParameterSpec":     {},
		"java.security.spec.RSAKeyGenParameterSpec": {},
	}
	add := func(place, names string, rule sourceRule) {
		for _, name := range strings.Fields(names) {
			made["org.bouncycastle."+place+"."+name] = rule
		}
	}
	for names, algorithm := range map[string]string{
		"SHA224Digest": "SHA-224", "SHA256Digest": "SHA-256", "SHA384Digest": "SHA-384", "SHA512Digest": "SHA-512", "SHA3Digest": "SHA-3",
		"SHAKEDigest": "SHAKE", "Blake2bDigest": "BLAKE2b", "Blake2sDigest": "BLAKE2s", "RIPEMD160Digest": "RIPEMD-160", "KeccakDigest": "Keccak",
	} {
		add("crypto.digests", names, listed(algorithm, "hash"))
	}
	add("crypto.digests", "MD5Digest", hashRule("MD5"))
	add("crypto.digests", "SHA1Digest", hashRule("SHA-1"))
	add("crypto.macs", "HMac", listed("HMAC", "mac"))
	add("crypto.macs", "CMac", listed("CMAC", "mac"))
	add("crypto.macs", "Poly1305", listed("Poly1305", "mac"))
	add("crypto.engines", "AESEngine AESFastEngine AESLightEngine", listed("AES", "encryption"))
	add("crypto.engines", "AESWrapEngine", listed("AES", "key_wrap"))
	add("crypto.engines", "ChaChaEngine ChaCha7539Engine", listed("ChaCha20", "encryption"))
	add("crypto.modes", "ChaCha20Poly1305", listed("ChaCha20-Poly1305", "encryption"))
	add("crypto.engines", "DESEngine", weakCipher("DES"))
	add("crypto.engines", "DESedeEngine", weakCipher("3DES"))
	add("crypto.engines", "RC4Engine", weakCipher("RC4"))
	add("crypto.engines", "BlowfishEngine", weakCipher("Blowfish"))
	add("crypto.modes", "GCMBlockCipher", chosen("encryption").in("gcm").wrapping())
	add("crypto.modes", "CBCBlockCipher", chosen("encryption").in("cbc").wrapping())
	add("crypto.modes", "SICBlockCipher", chosen("encryption").in("ctr").wrapping())
	add("crypto.generators", "Argon2BytesGenerator", listed("Argon2", "key_derivation"))
	add("crypto.generators", "HKDFBytesGenerator", listed("HKDF", "key_derivation"))
	add("crypto.generators", "PKCS5S2ParametersGenerator", listed("PBKDF2", "key_derivation"))

	add("crypto.generators", "RSAKeyPairGenerator", atRisk("RSA", "", "key_generation", jsKeyGeneration))
	add("crypto.generators", "ECKeyPairGenerator", atRisk("ECC", "", "key_generation", jsKeyGeneration))
	add("crypto.generators", "DSAKeyPairGenerator", atRisk("DSA", "", "key_generation", jsKeyGeneration))
	add("crypto.generators", "DHKeyPairGenerator DHBasicKeyPairGenerator", diffieHellman(0))
	add("crypto.generators", "Ed25519KeyPairGenerator", atRisk("Ed25519", "", "key_generation", jsKeyGeneration))
	add("crypto.generators", "X25519KeyPairGenerator", atRisk("X25519", "", "key_generation", jsKeyGeneration))
	add("crypto.engines", "RSAEngine RSABlindedEngine", atRisk("RSA", "", "unknown", classicalRSA))
	add("crypto.encodings", "OAEPEncoding", atRisk("RSA", "", "unknown", classicalEncryption).padded(paddingOAEP))
	add("crypto.encodings", "PKCS1Encoding", atRisk("RSA", "", "unknown", classicalRSA).padded(paddingPKCS1))
	add("crypto.signers", "RSADigestSigner", atRisk("RSA", "", "signature", jsRSASignature))
	add("crypto.signers", "PSSSigner", atRisk("RSA", "", "signature", jsRSASignature).padded(paddingPSS))
	add("crypto.signers", "ECDSASigner", atRisk("ECC", "", "signature", classicalSignature))
	add("crypto.signers", "DSASigner", atRisk("DSA", "", "signature", classicalSignature))
	add("crypto.signers", "Ed25519Signer Ed25519phSigner Ed25519ctxSigner", atRisk("Ed25519", "", "signature", classicalSignature))
	add("crypto.signers", "Ed448Signer", atRisk("ECC", "ed448", "signature", classicalSignature))
	add("crypto.agreement", "ECDHBasicAgreement ECDHCBasicAgreement", atRisk("ECC", "", "key_establishment", classicalAgreement))
	add("crypto.agreement", "X25519Agreement", atRisk("X25519", "", "key_establishment", classicalAgreement))
	add("crypto.agreement", "X448Agreement", atRisk("ECC", "x448", "key_establishment", classicalAgreement))
	add("crypto.agreement", "DHBasicAgreement DHAgreement", diffieHellman(0))

	for _, place := range []string{"crypto", "pqc.crypto.mlkem"} {
		agrees := newMethod("ML-KEM", "", "key_establishment")
		add(place+".generators", "MLKEMKeyPairGenerator", agrees.making())
		add(place+".kems", "MLKEMGenerator MLKEMExtractor", agrees)
		add(place, "MLKEMKeyPairGenerator", agrees.making())
		add(place, "MLKEMGenerator MLKEMExtractor", agrees)
	}
	for _, place := range []string{"crypto", "pqc.crypto.mldsa"} {
		signs := newMethod("ML-DSA", "", "signature")
		add(place+".generators", "MLDSAKeyPairGenerator", signs.making())
		add(place+".signers", "MLDSASigner", signs)
		add(place, "MLDSAKeyPairGenerator", signs.making())
		add(place, "MLDSASigner", signs)
	}
	// LMS and XMSS moved from a package of their own to the usual ones.
	lms, xmss, trees := newMethod("LMS", "", "signature"), newMethod("XMSS", "", "signature"), newMethod("XMSS", "MT", "signature")
	for _, place := range []string{"crypto.generators", "pqc.crypto.lms"} {
		add(place, "LMSKeyPairGenerator HSSKeyPairGenerator", lms.making())
	}
	for _, place := range []string{"crypto.signers", "pqc.crypto.lms"} {
		add(place, "LMSSigner LMSContextBasedSigner HSSSigner", lms)
	}
	for _, place := range []string{"crypto.generators", "pqc.crypto.xmss"} {
		add(place, "XMSSKeyPairGenerator", xmss.making())
		add(place, "XMSSMTKeyPairGenerator", trees.making())
	}
	for _, place := range []string{"crypto.signers", "pqc.crypto.xmss"} {
		add(place, "XMSSSigner", xmss)
		add(place, "XMSSMTSigner", trees)
	}
	prime := listed("NTRU Prime", "key_establishment")
	add("pqc.crypto.ntruprime", "SNTRUPrimeKeyPairGenerator SNTRUPrimeKEMGenerator SNTRUPrimeKEMExtractor", prime)

	add("operator.jcajce", "JcaContentSignerBuilder", sourceRule{})
	addJavaLibraries(made)
	return made
}()

// javaPlaces are the packages of these classes, and javaShort their names.
var javaPlaces, javaShort = func() (places, short map[string]bool) {
	places, short = map[string]bool{}, map[string]bool{}
	keep := func(class string) {
		end := strings.LastIndexByte(class, '.')
		places[class[:end]], short[class[end+1:]] = true, true
	}
	for class := range javaClasses {
		keep(class)
	}
	for class := range javaNamed {
		keep(class)
	}
	for class := range javaMade {
		keep(class)
		wantedCalls["java"][class[1+strings.LastIndexByte(class, '.'):]] = true
	}
	for call := range javaStatic { // Jwts.SIG.ES256.keyPair is a call on the class Jwts.
		class, name := call[:strings.LastIndexByte(call, '.')], call[1+strings.LastIndexByte(call, '.'):]
		wantedCalls["java"][name] = true
		class, _, _ = strings.Cut(class, ".SIG.")
		class, _, _ = strings.Cut(class, ".KEY.")
		keep(class)
		javaStaticClasses[class] = true
	}
	for _, names := range []map[string]sourceRule{providerMethods, kotlinExtensions} {
		for name := range names {
			keep(name)
			javaStaticClasses[name] = true
		}
	}
	return places, short
}()

// javaStaticClasses are the classes of javaStatic.
var javaStaticClasses = map[string]bool{}

func javaLibrary(path string) bool {
	_, named := javaNamed[path]
	_, made := javaMade[path]
	_, static := javaStatic[path] // A function of Kotlin, or one from import static.
	return named || made || static || javaClasses[path] || javaPlaces[path] || javaStaticClasses[path]
}

// javaKnown says if a call has a rule here: X.getInstance, new X or, in later
// versions of Bouncy Castle, X.newInstance.
func javaKnown(path string) bool {
	_, static := javaStatic[path]
	if owner, found := strings.CutSuffix(path, ".getInstance"); found {
		_, named := javaNamed[owner]
		return named || static || javaClasses[owner]
	}
	_, made := javaMade[strings.TrimSuffix(path, ".newInstance")]
	return made || static
}

// javaCall is what a call shows. What counts comes first, and then what is
// there for the list.
func (s *boundSource) javaCall(path string, call sourceCall, arguments []sourceArgument) []sourceRule {
	if rule, known := javaStatic[path]; known {
		if s.declared[call.name] {
			return nil // A function of the file itself, with the name of one from an import.
		}
		if rule.reason == "" {
			return s.javaLibraryObject(path, call) // Its method is in an argument.
		}
		return []sourceRule{rule}
	}
	owner, named := strings.CutSuffix(path, ".getInstance")
	if !named {
		return s.javaObject(strings.TrimSuffix(path, ".newInstance"), call)
	}
	switch owner {
	case javaCertificates, javaKeyStore, javaKeyManagers, javaTrustManagers:
		return []sourceRule{javaNamed[owner]} // Its name is the format, "X.509" or "PKCS12", or "PKIX" for TLS.
	case javaTLS:
		if len(arguments) == 0 || arguments[0].quoted && arguments[0].plain {
			return nil // The name of the version is found where it stands.
		}
		return []sourceRule{javaNamed[owner]}
	}
	if rules := s.javaRules(path, arguments); len(rules) != 0 || len(arguments) == 0 {
		return rules
	}
	open, listed := javaNamed[owner]
	if !listed {
		return nil
	}
	name, plain := s.javaText(arguments[0])
	switch {
	case !plain && arguments[0].quoted && strings.HasSuffix(name, "/"):
		// "AES/" + mode + "/NoPadding"
	case !plain:
		return []sourceRule{open}
	case arguments[0].quoted && cueOwners["java"][owner[1+strings.LastIndexByte(owner, '.'):]] && algorithmName(name) != "":
		return nil // It is found by its name.
	}
	return orOtherName(followedRules(owner, name), open.purpose)
}

// javaText is the text of an argument, or of the constant that it names.
func (s *boundSource) javaText(argument sourceArgument) (string, bool) {
	if argument.quoted {
		return argument.text, argument.plain
	}
	if argument.plain && !argument.dotted {
		value := s.javaValue(argument.text)
		return value, value != ""
	}
	return "", false
}

// javaObject is what new X(...) shows.
func (s *boundSource) javaObject(class string, call sourceCall) []sourceRule {
	rule := javaMade[class]
	if rule.reason != "" {
		if strings.HasPrefix(class, "org.bouncycastle.crypto.params.") {
			rule = s.heldKey(rule, call)
		}
		return []sourceRule{rule}
	}
	if !strings.HasPrefix(class, "java") && !strings.HasPrefix(class, "org.bouncycastle.") {
		return s.javaLibraryObject(class, call)
	}
	arguments := s.callArguments(call.arguments, true)
	if len(arguments) == 0 {
		return s.javaWholeObject(class, call, arguments)
	}
	switch class[1+strings.LastIndexByte(class, '.'):] {
	case "SecretKeySpec": // The name comes last.
		name, plain := s.javaText(arguments[len(arguments)-1])
		if !plain {
			return []sourceRule{chosen(engine.KeyLoading)}
		}
		for _, owner := range []string{"javax.crypto.Mac", "javax.crypto.Cipher"} {
			if rules := followedRules(owner, name); len(rules) != 0 {
				method := rules[0].algorithm
				if owner == "javax.crypto.Mac" && !strings.HasPrefix(method, "HMAC-") {
					method = "HMAC-" + method
				}
				return []sourceRule{listed(method, engine.KeyLoading)} // What is done with the key is found elsewhere.
			}
		}
	case "ECGenParameterSpec":
		name, plain := s.javaText(arguments[0])
		if !plain {
			return []sourceRule{chosen("unknown")}
		}
		return []sourceRule{curveNamed(namedCurve(strings.ToLower(name)))}
	case "RSAKeyGenParameterSpec": // The size. The key is made by KeyPairGenerator.
		return []sourceRule{{algorithm: "RSA", bits: keySize(arguments[0].text), purpose: "unknown", result: engine.Unknown, reason: engine.NamedReason}}
	case "NamedParameterSpec":
		name, plain := s.javaText(arguments[0])
		if !plain {
			return []sourceRule{chosen("unknown")}
		}
		rules := javaKey(strings.ToUpper(name), "unknown", engine.NamedReason)
		for i := range rules {
			rules[i].result, rules[i].reason = engine.Unknown, engine.NamedReason
		}
		return rules
	case "JcaContentSignerBuilder":
		if _, plain := s.javaText(arguments[0]); !plain {
			return []sourceRule{chosen("signature")}
		}
		return s.javaRules("java.security.Signature.getInstance", arguments)
	}
	return s.javaWholeObject(class, call, arguments)
}
