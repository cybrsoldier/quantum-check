// SPDX-License-Identifier: Apache-2.0

package code

import (
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

// addScriptLibraries adds packages for passwords, SSH, certificates and
// OpenPGP. The names were compared with their own documentation on 23 December
// 2026, except those of node-ssh and of the packages of libsodium other than
// libsodium-wrappers, which take the names of libsodium itself.
func addScriptLibraries(add func(place, names string, rule sourceRule)) {
	derives := func(algorithm string) sourceRule { return listed(algorithm, "key_derivation") }
	reads, signs, encrypts := byKey(engine.KeyLoading), byKey("signature"), byKey("encryption")

	add("module:argon2.", "hash verify", derives("Argon2"))
	add("module:@node-rs/argon2.", "hash hashSync hashRaw hashRawSync verify verifySync", derives("Argon2"))
	add("module:@node-rs/bcrypt.", "hash hashSync verify verifySync compare compareSync", derives("bcrypt"))
	for _, module := range []string{"libsodium-wrappers", "libsodium-wrappers-sumo", "libsodium", "sodium-native", "sodium-javascript", "sodium-universal"} {
		for name, rule := range sodiumCalls {
			add("module:"+module+".", "crypto_"+name, rule)
		}
	}

	ssh := listed("SSH", "key_establishment")
	add("module:ssh2.", "Client Server", ssh)
	add("module:", "ssh2-sftp-client", ssh)
	add("module:node-ssh.", "NodeSSH", ssh)
	add("module:ssh2.", "utils.parseKey", reads)
	add("module:ssh2.", "utils.generateKeyPair utils.generateKeyPairSync", sourceRule{})

	add("module:jsonwebtoken.", "sign verify", sourceRule{})

	jsRSA := atRisk("RSA", "", "unknown", classicalRSA)
	add("module:", "jsencrypt jsencrypt.JSEncrypt", sourceRule{})
	const jsrsasign = "module:jsrsasign." // Without KJUR, see scriptPath.
	add(jsrsasign, "KEYUTIL.getKey KEYUTIL.getKeyFromCSRPEM X509.getPublicKeyFromCertPEM", reads)
	add(jsrsasign, "KEYUTIL.generateKeypair jws.JWS.sign crypto.Signature Signature crypto.MessageDigest MessageDigest", sourceRule{})
	add(jsrsasign, "jws.JWS.verify jws.JWS.verifyJWT", signs)
	add(jsrsasign, "crypto.Mac Mac", listed("HMAC", "mac"))
	add(jsrsasign, "RSAKey", jsRSA)

	add("module:openpgp.", "generateKey", sourceRule{})
	add("module:openpgp.", "readKey readKeys readPrivateKey readPrivateKeys", reads)
	add("module:openpgp.", "sign verify", signs)
	add("module:openpgp.", "encrypt decrypt", encrypts)

	// The keys of web push are for the curve P-256 alone.
	add("module:web-push.", "generateVAPIDKeys", atRisk("ECC", "", "key_generation", jsKeyGeneration).curved("p-256"))
	add("module:web-push.", "setVapidDetails getVapidHeaders", atRisk("ECC", "", "signature", classicalSignature).curved("p-256"))
	add("module:web-push.", "sendNotification generateRequestDetails encrypt", sourceRule{})

	// Codes for a second login step. All of them take SHA-1 when nothing is said.
	add("module:otpauth.", "TOTP HOTP TOTP.generate TOTP.validate HOTP.generate HOTP.validate", sourceRule{})
	add("module:otplib.", "generate generateSync verify verifySync TOTP HOTP Authenticator", sourceRule{})
	add("module:speakeasy.", "totp totp.verify totp.verifyDelta time hotp hotp.verify hotp.verifyDelta counter", sourceRule{})
	for _, name := range []string{"authenticator", "totp", "hotp"} { // Until version 12, with settings of their own.
		add("module:otplib."+name+".", "generate check checkDelta verify", sourceRule{})
		add("module:@otplib/preset-default."+name+".", "generate check checkDelta verify", sourceRule{})
	}

	// The system says how Electron encrypts, and Node.js which TLS it offers.
	for _, electron := range []string{"module:electron.", "module:electron/main."} {
		add(electron+"safeStorage.", "encryptString decryptString encryptStringAsync decryptStringAsync", chosen("encryption"))
	}
	for _, node := range []string{"module:", "module:node:"} {
		add(node, "tls.connect tls.createServer tls.createSecureContext tls.TLSSocket https.createServer https.Server http2.createSecureServer", connectsTLS)
	}

	const forge = "module:node-forge."
	add(forge, "pki.certificateFromPem pki.certificateFromAsn1 pki.certificationRequestFromPem pki.certificationRequestFromAsn1 "+
		"pki.encryptedPrivateKeyFromPem pki.decryptPrivateKeyInfo pkcs12.pkcs12FromAsn1", reads)
	add(forge, "aes.createEncryptionCipher aes.createDecryptionCipher", listed("AES", "encryption"))
	add(forge, "des.createEncryptionCipher des.createDecryptionCipher", weakCipher("DES"))
	add(forge, "rc2.createEncryptionCipher rc2.createDecryptionCipher", weakCipher("RC2"))
	addScriptHashes(add)
	addScriptCurves(add)
	addScriptWhole(add)
}

// cryptoFiles are the files of crypto-js that have one name each, as in
// require('crypto-js/sha256'). Version 2 of crypto-es has files with the same
// names, as in import { SHA256 } from 'crypto-es/lib/sha256'.
var cryptoFiles = map[string]string{
	"aes": "AES", "tripledes": "TripleDES", "rc4": "RC4", "rabbit": "Rabbit", "pbkdf2": "PBKDF2",
	"md5": "MD5", "sha1": "SHA1", "sha224": "SHA224", "sha256": "SHA256", "sha384": "SHA384", "sha512": "SHA512", "sha3": "SHA3",
	"hmac-md5": "HmacMD5", "hmac-sha1": "HmacSHA1", "hmac-sha224": "HmacSHA224", "hmac-sha256": "HmacSHA256",
	"hmac-sha384": "HmacSHA384", "hmac-sha512": "HmacSHA512", "index": "", "crypto-js": "", "core": "",
	"ripemd160": "RIPEMD160", "hmac-ripemd160": "HmacRIPEMD160", "hmac-sha3": "HmacSHA3", "evpkdf": "EvpKDF", "blowfish": "Blowfish", "rabbit-legacy": "RabbitLegacy",
}

// cryptoFile is how the table writes a name from one of those files. The
// packages crypto-js and crypto-es have the same names.
func cryptoFile(path string) string {
	rest, found := strings.CutPrefix(path, "module:crypto-js")
	if !found {
		if rest, found = strings.CutPrefix(path, "module:crypto-es"); !found {
			return path
		}
		if file, inside := strings.CutPrefix(rest, "/lib/"); inside {
			file, names, _ := strings.Cut(strings.Replace(file+".", ".js.", ".", 1), ".")
			if _, known := cryptoFiles[file]; !known {
				return path
			}
			return "module:crypto-js" + strings.TrimSuffix("."+names, ".")
		}
	}
	if file, inside := strings.CutPrefix(rest, "/"); inside {
		file, names, _ := strings.Cut(strings.Replace(file+".", ".js.", ".", 1), ".")
		name, known := cryptoFiles[file]
		if !known {
			return path
		}
		rest = strings.TrimSuffix("."+name, ".")
		if names = strings.TrimSuffix(names, "."); names != "" {
			rest += "." + names
		}
	}
	return "module:crypto-js" + rest
}

// libraryArguments reads the calls above that say their method in an argument.
func (s *boundSource) libraryArguments(path string, call sourceCall, arguments []sourceArgument) []sourceRule {
	name, plain, first := "", false, len(arguments) != 0
	if first && arguments[0].quoted {
		name, plain = strings.ToLower(arguments[0].text), arguments[0].plain
	}
	making := func(algorithm string, bits int) []sourceRule {
		return []sourceRule{atRisk(algorithm, "", "key_generation", jsKeyGeneration).sizedAs(bits)}
	}
	curve := func(name string) []sourceRule {
		return []sourceRule{atRisk("ECC", "", "key_generation", jsKeyGeneration).curved(name)}
	}
	switch path {
	case "module:web-push.sendNotification", "module:web-push.generateRequestDetails", "module:web-push.encrypt":
		var rules []sourceRule
		if given := s.callArguments(call.arguments, true); len(given) > 1 && given[1].text != "null" && given[1].text != "undefined" { // Without a message there is nothing to encrypt.
			rules = append(rules, cCurveAgrees.curved("p-256"), listed("AES", "encryption").in("gcm").sizedAs(128))
		}
		if s.callSays(call, "vapidDetails") {
			rules = append(rules, cCurveSigns.curved("p-256"))
		}
		return rules
	case "module:node-forge.pki.rsa.generateKeyPair", "module:node-forge.rsa.generateKeyPair":
		bits := keySize(s.optionAt(call, 0, "bits", false))
		if bits == 0 && first && arguments[0].plain {
			bits = keySize(arguments[0].text)
		}
		return making("RSA", bits)
	case "module:jsonwebtoken.sign", "module:jsonwebtoken.verify":
		if call.inText {
			return s.tokenRules(call, 2, strings.HasSuffix(path, ".sign"))
		}
		switch s.tokenChoice(call) {
		case tokenNamed:
			return nil // The name is found where it stands.
		case tokenOpen:
			return []sourceRule{byKey("signature")}
		}
		if strings.HasSuffix(path, ".sign") {
			return []sourceRule{listed("HMAC-SHA-256", "mac")} // What it takes without another name.
		}
		return []sourceRule{byKey("signature")}
	case "module:ssh2.utils.generateKeyPair", "module:ssh2.utils.generateKeyPairSync":
		switch {
		case !plain:
		case name == "rsa":
			return making("RSA", keySize(s.option(call, "bits", false)))
		case name == "ed25519":
			return making("Ed25519", 0)
		case name == "ecdsa":
			rules := making("ECC", 0)
			if bits := s.option(call, "bits", false); bits == "256" || bits == "384" || bits == "521" {
				rules[0].parameter, rules[0].bits = namedCurve("p-" + bits)
			}
			return rules
		}
		return []sourceRule{chosen("key_generation")}
	case "module:jsencrypt", "module:jsencrypt.JSEncrypt":
		bits := keySize(s.optionAt(call, 0, "default_key_size", false))
		if bits == 0 {
			bits = keySize(s.optionAt(call, 0, "default_key_size", true))
		}
		return []sourceRule{atRisk("RSA", "", "unknown", classicalRSA).sizedAs(bits)}
	case "module:jsrsasign.KEYUTIL.generateKeypair":
		second := ""
		if all := s.callArguments(call.arguments, true); len(all) > 1 && all[1].plain {
			second = all[1].text
		}
		switch {
		case plain && name == "rsa":
			return making("RSA", keySize(second))
		case plain && name == "ec":
			return curve(strings.ToLower(second))
		}
		return []sourceRule{chosen("key_generation")}
	case "module:jsrsasign.jws.JWS.sign":
		if !plain {
			return []sourceRule{byKey("signature")}
		}
		if strings.HasPrefix(arguments[0].text, "HS") {
			return nil // It is found by its name.
		}
		if rule, known := jwtMethod(arguments[0].text); known {
			return []sourceRule{rule}
		}
		return []sourceRule{otherName("signature")}
	case "module:jsrsasign.crypto.Signature", "module:jsrsasign.Signature":
		// new KJUR.crypto.Signature({ alg: 'SHA256withRSA' })
		if rule, known := plainName(s.optionAt(call, 0, "alg", true)); known && rule.purpose == "signature" {
			signs := atRisk(rule.algorithm, rule.parameter, "signature", classicalSignature)
			signs.bits = rule.bits
			return []sourceRule{signs}
		}
		return []sourceRule{chosen("signature")}
	case "module:jsrsasign.crypto.MessageDigest", "module:jsrsasign.MessageDigest":
		if name := s.optionAt(call, 0, "alg", true); name != "" {
			return orOtherName(hashNamed(strings.ToUpper(name)), "hash")
		}
		return []sourceRule{chosen("hash")}
	case "module:openpgp.generateKey":
		return s.openpgpKey(call, making, curve)
	}
	return s.newerArguments(path, call)
}

// openpgpKey reads openpgp.generateKey({ type: 'ecc', curve: 'nistP256' }).
// The types and the curves are those of the versions 5 and 6.
func (s *boundSource) openpgpKey(call sourceCall, making func(string, int) []sourceRule, curve func(string) []sourceRule) []sourceRule {
	kind, name := s.optionAt(call, 0, "type", true), strings.ToLower(s.optionAt(call, 0, "curve", true))
	switch {
	case kind == "" && name == "" && s.callSays(call, "numBits"): // Version 4.
		return making("RSA", keySize(s.optionAt(call, 0, "numBits", false)))
	case kind == "rsa":
		return making("RSA", keySize(s.optionAt(call, 0, "rsaBits", false)))
	case kind == "curve25519", kind == "ecc" || kind == "" && name != "":
		name = strings.TrimSuffix(name, "legacy")
		if kind == "curve25519" || name == "curve25519" || name == "ed25519" {
			return making("Ed25519", 0)
		}
		if size, found := strings.CutPrefix(strings.TrimPrefix(name, "nist"), "p"); found {
			name = "p-" + size
		}
		return curve(name)
	case kind == "curve448":
		return []sourceRule{atRisk("ECC", "ed448", "key_generation", jsKeyGeneration)}
	case kind == "pqc":
		return []sourceRule{newMethod("ML-DSA", "65", "key_generation")}
	}
	return []sourceRule{chosen("key_generation")}
}

// What the options of jwt.sign and jwt.verify say of the method.
const (
	tokenDefault = iota // Nothing.
	tokenNamed          // Its name in quotes, as in { algorithm: 'ES256' }.
	tokenOpen           // The options or the name are in a variable.
)

func (s *boundSource) tokenChoice(call sourceCall) int {
	arguments := s.callArguments(call.arguments, true)
	if len(arguments) > 2 && arguments[2].plain {
		return tokenOpen // jwt.sign(body, key, options)
	}
	c := s.lookahead(call.arguments)
	defer func() { s.read += uint(argumentBytes - c.left) }()
	place := 0
	for depth := 1; depth > 0; {
		token := c.next()
		name, plain := c.literal(token)
		switch token.kind {
		case 0:
			return tokenOpen
		case '(', '[', '{':
			depth++
			continue
		case ')', ']', '}':
			depth--
			continue
		case ',':
			if depth == 1 {
				place++
			}
			continue
		case '.':
			if place == 2 && c.accept('.') && c.accept('.') && depth == 2 {
				return tokenOpen // { ...options }
			}
			continue
		case wordToken:
			name = c.word(token)
		case stringToken:
			if !plain || c.peek().kind != ':' {
				continue
			}
		default:
			continue
		}
		// Also { header: { alg: 'RS256' } }, which goes before the others.
		if place != 2 || name != "algorithm" && name != "algorithms" && name != "alg" {
			continue
		}
		if c.accept(':') {
			c.accept('[')
			if _, plain := c.literal(c.next()); plain {
				return tokenNamed
			}
		}
		return tokenOpen
	}
	return tokenDefault
}
