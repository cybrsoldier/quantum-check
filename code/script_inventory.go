// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"context"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

// nodeCalls are the calls of crypto in Node.js that both readers of scripts
// know. A rule file cannot change these.
var nodeCalls = wordSet("createHash createHmac createSign createVerify createECDH " +
	"createDiffieHellman createDiffieHellmanGroup getDiffieHellman generateKeyPair generateKeyPairSync")

// scriptMade has the other calls of Node.js and those of well known packages.
// An empty rule is read from the arguments. A package is written with module:
// before it, as the reader keeps it.
var scriptMade, scriptPlaces = func() (calls map[string]sourceRule, places map[string]bool) {
	calls, places = map[string]sourceRule{}, map[string]bool{}
	add := func(place, names string, rule sourceRule) {
		for _, name := range strings.Fields(names) {
			calls[place+name] = rule
		}
	}
	derives := func(algorithm string) sourceRule { return listed(algorithm, "key_derivation") }
	making := func(algorithm string) sourceRule {
		return atRisk(algorithm, "", "key_generation", jsKeyGeneration)
	}
	reads, signs := byKey(engine.KeyLoading), byKey("signature")

	add("crypto.", "createCipheriv createDecipheriv createCipher createDecipher generateKey generateKeySync hash", sourceRule{})
	add("crypto.", "pbkdf2 pbkdf2Sync", derives("PBKDF2"))
	add("crypto.", "scrypt scryptSync", derives("scrypt"))
	add("crypto.", "hkdf hkdfSync", derives("HKDF"))
	add("crypto.", "argon2 argon2Sync", derives("Argon2"))
	add("crypto.", "createPrivateKey createPublicKey", reads)
	add("crypto.", "createSecretKey", chosen(engine.KeyLoading))
	add("crypto.", "sign verify", signs)
	add("crypto.", "publicEncrypt privateDecrypt", atRisk("RSA", "", "unknown", classicalEncryption))
	add("crypto.", "privateEncrypt publicDecrypt", atRisk("RSA", "", "signature", jsRSASignature))
	add("crypto.", "diffieHellman encapsulate decapsulate", byKey("key_establishment"))

	const jose = "module:jose."
	add(jose, "importPKCS8 importSPKI importX509 importJWK generateKeyPair generateSecret calculateJwkThumbprint", sourceRule{})
	add(jose, "createRemoteJWKSet createLocalJWKSet", reads)
	add(jose, "jwtVerify compactVerify flattenedVerify generalVerify SignJWT CompactSign FlattenedSign GeneralSign", signs)
	add(jose, "jwtDecrypt compactDecrypt flattenedDecrypt generalDecrypt EncryptJWT CompactEncrypt FlattenedEncrypt GeneralEncrypt", byKey("encryption"))

	const nacl = "module:tweetnacl."
	add(nacl, "sign.keyPair", making("Ed25519"))
	add(nacl, "sign.keyPair.fromSeed sign.keyPair.fromSecretKey", atRisk("Ed25519", "", "", "").loaded())
	add(nacl, "sign sign.open sign.detached sign.detached.verify", atRisk("Ed25519", "", "signature", classicalSignature))
	add(nacl, "box.keyPair", making("X25519"))
	add(nacl, "box box.open box.before scalarMult scalarMult.base", atRisk("X25519", "", "key_establishment", classicalAgreement))
	add(nacl, "secretbox secretbox.open", listed("XSalsa20-Poly1305", "encryption"))
	add(nacl, "hash", listed("SHA-512", "hash"))

	add("module:elliptic.", "ec eddsa", sourceRule{})
	addScriptWallets(add)
	calls["module:node-rsa"] = atRisk("RSA", "", "unknown", classicalRSA)
	for _, module := range []string{"module:bcrypt.", "module:bcryptjs."} {
		add(module, "hash hashSync compare compareSync", derives("bcrypt"))
	}

	add("module:", "bcrypt-pbkdf.pbkdf bcrypt-pbkdf.hash", derives("bcrypt"))

	const cryptoJS = "module:crypto-js."
	add(cryptoJS, "AES.encrypt AES.decrypt", listed("AES", "encryption"))
	add(cryptoJS, "TripleDES.encrypt TripleDES.decrypt", weakCipher("3DES"))
	add(cryptoJS, "DES.encrypt DES.decrypt", weakCipher("DES"))
	add(cryptoJS, "RC4.encrypt RC4.decrypt", weakCipher("RC4"))
	add(cryptoJS, "Rabbit.encrypt Rabbit.decrypt", listed("Rabbit", "encryption"))
	add(cryptoJS, "MD5", hashRule("MD5"))
	add(cryptoJS, "SHA1", hashRule("SHA-1"))
	add(cryptoJS, "SHA3", listed("Keccak", "hash"))
	add(cryptoJS, "PBKDF2", derives("PBKDF2"))
	add(cryptoJS, "HmacMD5", atRisk("MD5", "", "mac", jsLegacyHash))
	add(cryptoJS, "HmacSHA1", atRisk("SHA-1", "", "mac", jsLegacyHash))
	for _, size := range []string{"224", "256", "384", "512"} {
		add(cryptoJS, "SHA"+size, listed("SHA-"+size, "hash"))
		add(cryptoJS, "HmacSHA"+size, listed("HMAC-SHA-"+size, "mac"))
	}

	const forge = "module:node-forge."
	add(forge, "pki.rsa.generateKeyPair rsa.generateKeyPair", sourceRule{})
	add(forge, "pki.privateKeyFromPem pki.publicKeyFromPem pki.privateKeyFromAsn1 pki.publicKeyFromAsn1 pki.decryptRsaPrivateKey pki.setRsaPublicKey", atRisk("RSA", "", "", "").loaded())
	for _, place := range []string{"ed25519.", "pki.ed25519."} {
		add(forge+place, "generateKeyPair", making("Ed25519"))
		add(forge+place, "sign verify", atRisk("Ed25519", "", "signature", classicalSignature))
	}
	add(forge, "md.md5.create", hashRule("MD5"))
	add(forge, "md.sha1.create", hashRule("SHA-1"))
	for _, size := range []string{"256", "384", "512"} {
		add(forge, "md.sha"+size+".create", listed("SHA-"+size, "hash"))
	}
	add(forge, "hmac.create", listed("HMAC", "mac"))
	add(forge, "pkcs5.pbkdf2", derives("PBKDF2"))
	add(forge, "cipher.createCipher cipher.createDecipher", sourceRule{})
	addScriptLibraries(add)

	// The packages of @noble, without the file that a name comes from.
	for names, rule := range map[string]sourceRule{
		"sha224": listed("SHA-224", "hash"), "sha256": listed("SHA-256", "hash"), "sha384": listed("SHA-384", "hash"), "sha512": listed("SHA-512", "hash"),
		"sha3_224": listed("SHA3-224", "hash"), "sha3_256": listed("SHA3-256", "hash"), "sha3_384": listed("SHA3-384", "hash"), "sha3_512": listed("SHA3-512", "hash"),
		"keccak_256": listed("Keccak-256", "hash"), "keccak_512": listed("Keccak-512", "hash"), "shake128": listed("SHAKE128", "hash"), "shake256": listed("SHAKE256", "hash"),
		"blake2b": listed("BLAKE2b", "hash"), "blake2s": listed("BLAKE2s", "hash"), "blake3": listed("BLAKE3", "hash"), "ripemd160": listed("RIPEMD-160", "hash"),
		"md5": hashRule("MD5"), "sha1": hashRule("SHA-1"),
		"hmac": listed("HMAC", "mac"), "hkdf": derives("HKDF"), "pbkdf2 pbkdf2Async": derives("PBKDF2"), "scrypt scryptAsync": derives("scrypt"),
		"argon2id argon2idAsync": derives("Argon2id"), "argon2i": derives("Argon2i"), "argon2d": derives("Argon2d"),
	} {
		add(nobleHashes, names, rule)
		for _, name := range strings.Fields(names) {
			if rule.purpose != "key_derivation" {
				add(nobleHashes, name+".create", rule)
			}
		}
	}
	for names, rule := range map[string]sourceRule{
		"gcm": listed("AES", "encryption").in("gcm"), "cbc": listed("AES", "encryption").in("cbc"), "ctr": listed("AES", "encryption").in("ctr"),
		"ecb": listed("AES", "encryption").in("ecb"), "aeskw aeskwp": listed("AES", "key_wrap"), "gcmsiv siv": listed("AES", "encryption"),
		"chacha20poly1305": listed("ChaCha20-Poly1305", "encryption"), "xchacha20poly1305": listed("XChaCha20-Poly1305", "encryption"),
		"xsalsa20poly1305 secretbox": listed("XSalsa20-Poly1305", "encryption"), "chacha20 xchacha20": listed("ChaCha20", "encryption"),
	} {
		add(nobleCiphers, names, rule)
	}
	for names, curve := range map[string]sourceRule{
		"p256 nist.p256": {algorithm: "ECC", parameter: "P-256", bits: 256}, "p384 nist.p384": {algorithm: "ECC", parameter: "P-384", bits: 384},
		"p521 nist.p521": {algorithm: "ECC", parameter: "P-521", bits: 521}, "secp256k1 schnorr secp256k1.schnorr": {algorithm: "ECC", parameter: "secp256k1", bits: 256},
		"ed25519": {algorithm: "Ed25519"}, "ed448": {algorithm: "ECC", parameter: "ed448"},
		"x25519": {algorithm: "X25519"}, "x448": {algorithm: "ECC", parameter: "x448"},
	} {
		curve.result = engine.AtRisk
		for _, name := range strings.Fields(names) {
			for verbs, use := range nobleUses {
				rule := curve
				rule.purpose, rule.reason = use.purpose, use.reason
				for _, verb := range strings.Fields(verbs) {
					calls[nobleCurves+name+"."+verb] = rule
				}
			}
		}
	}
	for path := range scriptFactories {
		for end := len(path); end > 0; end = strings.LastIndexByte(path[:end], '.') {
			places[path[:end]] = true
		}
	}
	for path := range calls {
		if !strings.HasPrefix(path, "crypto.") || strings.Count(path, ".") > 1 { // Also crypto.ECDH, for its convertKey.
			for end := len(path); end > 0; end = strings.LastIndexByte(path[:end], '.') {
				places[path[:end]] = true
			}
		}
		wantedCalls["typescript"][path[1+strings.LastIndexByte(path, '.'):]] = true
	}
	return calls, places
}()

const (
	nobleHashes  = "module:@noble/hashes."
	nobleCurves  = "module:@noble/curves."
	nobleCiphers = "module:@noble/ciphers."
)

// nobleUses are the calls on a curve of @noble/curves.
var nobleUses = map[string]sourceRule{
	"sign verify signAsync verifyAsync signSync recoverPublicKey recoverPublicKeyAsync":                          {purpose: "signature", reason: classicalSignature},
	"getSharedSecret getSharedSecretAsync":                                                                       {purpose: "key_establishment", reason: classicalAgreement},
	"keygen keygenAsync utils.randomPrivateKey utils.randomSecretKey":                                            {purpose: "key_generation", reason: jsKeyGeneration},
	"getPublicKey getPublicKeyAsync Point.fromHex Point.fromBytes ProjectivePoint.fromHex ExtendedPoint.fromHex": {purpose: engine.KeyLoading, reason: classicalKeyLoaded},
}

// scriptPath is how the table above writes a name of a package:
// @noble/hashes/sha2.js and @noble/hashes/sha256 are both @noble/hashes.
func scriptPath(path string) string {
	if rest, found := strings.CutPrefix(path, "module:jsrsasign.KJUR"); found {
		return "module:jsrsasign" + rest // It has crypto and jws under both names.
	}
	rest, noble := strings.CutPrefix(path, "module:@noble/")
	if !noble {
		return cryptoFile(path)
	}
	rest = strings.Replace(rest+".", ".js.", ".", 1)
	module, names, _ := strings.Cut(rest, ".")
	names = strings.TrimSuffix(names, ".")
	folder, _, _ := strings.Cut(module, "/")
	switch folder {
	case "hashes", "curves", "ciphers":
	case "secp256k1", "ed25519", "ed448", "p256": // A package for one curve.
		names = strings.TrimSuffix(folder+"."+names, ".")
		folder = "curves"
	default:
		return path // @noble/post-quantum has a reader of its own.
	}
	return strings.TrimSuffix("module:@noble/"+folder+"."+names, ".")
}

// scriptLibrary says if a name is one of the packages above or a part of it.
func scriptLibrary(path string) bool {
	path = scriptPath(path)
	return scriptPlaces[path]
}

func scriptKnown(path string) bool {
	_, known := scriptMade[scriptPath(path)]
	return known
}

// scriptMore is what a call shows that the other rules for scripts leave out.
func (s *boundSource) scriptMore(path string, call sourceCall, arguments []sourceArgument) []sourceRule {
	path = scriptPath(path)
	rule, known := scriptMade[path]
	method, node := strings.CutPrefix(path, "crypto.")
	if known && rule.reason != "" {
		if rule.reason == engine.KeyReason && strings.HasPrefix(path, "module:jose.") {
			if call.inText {
				if rules, given := s.tokenInText(call, 2); given {
					return rules
				}
				return []sourceRule{rule}
			}
			if name := s.tokenMethod(call); name != "" {
				if size, mac := strings.CutPrefix(name, "HS"); mac {
					return []sourceRule{listed("HMAC-SHA-"+size, "mac")}
				} else if _, known := jwtMethod(name); known {
					return nil // The name is found where it stands.
				}
			}
		}
		return []sourceRule{rule}
	}
	text := func(place int) (string, bool) {
		if place < len(arguments) && arguments[place].quoted {
			return arguments[place].text, arguments[place].plain
		}
		return "", false
	}
	switch path {
	case "module:jose.importPKCS8", "module:jose.importSPKI", "module:jose.importX509", "module:jose.importJWK", "module:jose.calculateJwkThumbprint":
		arguments = s.callArguments(call.arguments, true) // The others need only the first one.
	}
	name, plain := text(0)
	if node {
		switch method {
		case "createHash", "hash":
			if !plain {
				if method == "hash" {
					return []sourceRule{chosen("hash")}
				}
				return nil // It is found already.
			}
			return orOtherName(hashNamed(strings.TrimPrefix(strings.ToUpper(name), "RSA-")), "hash")
		case "createHmac":
			if !plain {
				return nil
			}
			if rules := hashNamed(strings.ToUpper(name)); len(rules) != 0 {
				return []sourceRule{listed("HMAC-"+rules[0].algorithm, "mac")}
			}
			return []sourceRule{listed("HMAC", "mac")}
		case "createSign", "createVerify":
			if !plain {
				return nil
			}
			return []sourceRule{byKey("signature")} // createSign('SHA256') takes a key of any kind.
		case "generateKey", "generateKeySync":
			switch {
			case !plain:
				return []sourceRule{chosen("key_generation")}
			case strings.EqualFold(name, "hmac"):
				return []sourceRule{listed("HMAC", "key_generation")}
			case strings.EqualFold(name, "aes"):
				return []sourceRule{listed("AES", "key_generation")}
			}
			return nil
		case "createCipheriv", "createDecipheriv", "createCipher", "createDecipher":
			return cipherNamed(name, plain)
		case "ECDH.convertKey": // convertKey(key, 'secp256k1')
			name, _ := argument(s.callArguments(call.arguments, true), "", 1)
			return []sourceRule{atRisk("ECC", "", engine.KeyLoading, classicalKeyLoaded).curved(name)}
		}
		return nil
	}
	switch path {
	case "module:node-forge.cipher.createCipher", "module:node-forge.cipher.createDecipher":
		return cipherNamed(name, plain)
	case "module:elliptic.ec", "module:elliptic.eddsa":
		rule := atRisk("ECC", "", "unknown", classicalCurve)
		rule.parameter, rule.bits = namedCurve(strings.Replace(strings.ToLower(name), "p", "p-", 1))
		if rule.parameter == "" {
			rule.parameter, rule.bits = namedCurve(strings.ToLower(name))
		}
		return []sourceRule{rule}
	case "module:jose.generateKeyPair":
		if !plain {
			return []sourceRule{chosen("key_generation")}
		}
		if rule, known := jwtMethod(name); known && call.inText {
			rule.purpose = "key_generation"
			return []sourceRule{rule}
		}
	case "module:jose.generateSecret":
		if !plain {
			return []sourceRule{chosen("key_generation")}
		}
		if size, mac := strings.CutPrefix(name, "HS"); mac {
			return []sourceRule{listed("HMAC-SHA-"+size, "key_generation")}
		}
		return []sourceRule{listed("AES", "key_generation")}
	case "module:jose.calculateJwkThumbprint":
		if name, plain := text(1); plain {
			return hashNamed(strings.ToUpper(name))
		}
		if len(arguments) > 1 {
			return []sourceRule{chosen("hash")}
		}
		return []sourceRule{listed("SHA-256", "hash")}
	case "module:jose.importPKCS8", "module:jose.importSPKI", "module:jose.importX509", "module:jose.importJWK":
		name, plain := text(1)
		if !plain {
			return []sourceRule{byKey(engine.KeyLoading)}
		}
		if rule, known := jwtMethod(name); known && call.inText {
			rule.purpose = engine.KeyLoading
			return []sourceRule{rule}
		}
	}
	return s.libraryArguments(path, call, arguments)
}

// tokenMethod is the name in new SignJWT(body).setProtectedHeader({ alg: 'ES256' })
// or in jwtVerify(token, key, { algorithms: ['ES256'] }), also on later lines.
func (s *boundSource) tokenMethod(call sourceCall) string {
	c := s.lookahead(call.arguments)
	defer func() { s.read += uint(argumentBytes - c.left) }()
	for depth := 1; ; {
		switch token := c.next(); token.kind {
		case 0, ';':
			return ""
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth--; depth < 0 || depth == 0 && c.peek().kind != '.' {
				return ""
			}
		case wordToken:
			if name := c.word(token); (name == "alg" || name == "algorithms") && c.accept(':') {
				c.accept('[')
				if text, plain := c.literal(c.next()); plain {
					return text
				}
				return ""
			}
		}
	}
}

var cipherSize = regexp.MustCompile(`128|192|256`)

// cipherNamed reads the name of a cipher in OpenSSL, such as aes-256-gcm.
func cipherNamed(name string, plain bool) []sourceRule {
	name = strings.ToLower(name)
	withMode := func(rule sourceRule) []sourceRule {
		_, rest, _ := strings.Cut(name, "-")
		if strings.Contains(rest, "gcm-siv") || strings.Contains(rest, "siv-gcm") {
			return []sourceRule{rule.as("GCM-SIV")}
		}
		for part := range strings.SplitSeq(rest, "-") {
			rule = rule.modeOf(part) // AES-256-CBC, id-aes128-CCM or AES-128-CCM-8
		}
		if size := cipherSize.FindString(name); size != "" && rule.bits == 0 && (rule.algorithm == "AES" || rule.algorithm == "Camellia" || rule.algorithm == "ARIA") {
			rule.bits, _ = strconv.Atoi(size)
		}
		return []sourceRule{rule}
	}
	for _, known := range []struct {
		start string
		rule  sourceRule
	}{
		{"aes", listed("AES", "encryption")}, {"id-aes", listed("AES", "encryption")}, {"chacha20-poly1305", listed("ChaCha20-Poly1305", "encryption")},
		{"chacha20", listed("ChaCha20", "encryption")}, {"camellia", listed("Camellia", "encryption")}, {"aria", listed("ARIA", "encryption")},
		{"des-ede", weakCipher("3DES")}, {"des3", weakCipher("3DES")}, {"3des", weakCipher("3DES")}, {"des", weakCipher("DES")}, {"rc4", weakCipher("RC4")},
		{"rc2", weakCipher("RC2")}, {"bf", weakCipher("Blowfish")}, {"blowfish", weakCipher("Blowfish")}, {"cast", weakCipher("CAST5")}, {"seed", weakCipher("SEED")},
		{"sm4", listed("SM4", "encryption")}, {"idea", weakCipher("IDEA")},
	} {
		if strings.HasPrefix(name, known.start) {
			return withMode(known.rule)
		}
	}
	if plain {
		return withMode(otherName("encryption"))
	}
	return withMode(chosen("encryption"))
}

// webPurpose is what a call of Web Crypto is for, in the list.
func webPurpose(call string) string {
	switch purpose := webCalls[call]; purpose {
	case "digest":
		return "hash"
	case "unknown":
		return "encryption"
	default:
		return purpose
	}
}

type onlyMoreKey struct{}

// scriptHints are texts of which one is in each file that names a package or a
// call that the second reader knows.
var scriptHints = byteTexts(
	"crypto", "jose", "nacl", "elliptic", "rsa", "bcrypt", "forge", "@noble/", "ethers", "viem", "web3", "secp256k1",
	"argon2", "sodium", "ssh", "jsonwebtoken", "jsencrypt", "openpgp", "web-push",
	"md5", "sha1", "js-sha", "sha.js", "hash.js", "hash-wasm", "object-hash", "create-h", "bls", "voprf", "blindrsa", "aws4", "signature-v4", "openid-client", "oauth4webapi", "pkce",
	"otpauth", "otplib", "speakeasy", "safeStorage", "tls", "https'", "https\"", "http2",
	"jwt", "jws", "jwa", "jwks", "sjcl", "webauthn", "fido2", "navigator.credentials", "Bun.", "Deno.", "/olm", "olm'", "olm\"", "ursa", "@stablelib/", "@oslojs/", "sshpk", "browserify", "diffie-hellman", "public-encrypt", "notp", "node-2fa", "totp",
	"cookie-", "keygrip", "express-session", "iron-", "/iron", "iron'", "iron\"", "googleapis", "google-auth", "scrypt", "pbkdf2", "hkdf", "password-hash", "ripemd", "sha256", "blake", "keccak", "sha3", "jssha", "hasha", "jshashes", "secure-password", "oauth-sign",
	"cryptr", "aes-js", "des.js", "selfsigned", "'pem'", "\"pem\"", "acme-client", "x509", "pkijs", "xml-encryption", "25519", "ed2curve", "create-ecdh", "'bun'", "\"bun\"", "ecpair", "bitcoinjs-lib", "bip32", "paseto", "saml",
)

func byteTexts(list ...string) (texts [][]byte) {
	for _, one := range list {
		texts = append(texts, []byte(one))
	}
	return texts
}

// moreScript reads a file of JavaScript once more, for the calls that its own
// reader leaves out.
func moreScript(ctx context.Context, content []byte, limit int) ([]engine.Observation, bool) {
	if !slices.ContainsFunc(scriptHints, func(hint []byte) bool { return bytes.Contains(content, hint) }) {
		return nil, false
	}
	items, overflow, _ := boundedSource(context.WithValue(ctx, onlyMoreKey{}, true), "javascript")(content, limit)
	return items, overflow
}
