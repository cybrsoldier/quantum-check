// SPDX-License-Identifier: Apache-2.0

package code

import (
	"regexp"
	"slices"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

// The types of Botan 2 and 3 and of Crypto++ 5.6 to 8.9, by their public
// documentation on 29 December 2026.

// botanClass finds the types of Botan for keys and for single methods.
var botanClass = regexp.MustCompile(`^(?:([A-Za-z0-9_]+)_(PrivateKey|PublicKey)|(?:SHA_(?:1|160|224|256|384|512|512_256)|SHA_3(?:_\d+)?|SHAKE_(?:128|256)|MD[45]|RIPEMD_160|BLAKE2b|Blake2b|Whirlpool|SM3|AES_(?:128|192|256)|DES|TripleDES|Blowfish|CAST_128|IDEA|SEED|Camellia_(?:128|192|256)|ARIA_(?:128|192|256)|Twofish|Serpent|SM4|ChaCha|Salsa20|RC4|HMAC|CMAC|GMAC|Poly1305|SipHash|HKDF))$`)

// botanTypes are the other types and functions of Botan, and how they are read.
var botanTypes = map[string]string{
	"create_private_key": "makes", "create_ec_private_key": "makes ec",
	"HashFunction.create": "hash", "HashFunction.create_or_throw": "hash", "Hash_Filter": "hash",
	"MessageAuthenticationCode.create": "mac", "MessageAuthenticationCode.create_or_throw": "mac", "MAC_Filter": "mac",
	"BlockCipher.create": "cipher", "BlockCipher.create_or_throw": "cipher", "StreamCipher.create": "cipher", "StreamCipher.create_or_throw": "cipher",
	"Cipher_Mode.create": "cipher", "Cipher_Mode.create_or_throw": "cipher", "AEAD_Mode.create": "cipher", "AEAD_Mode.create_or_throw": "cipher",
	"get_cipher_mode": "cipher", "get_aead": "cipher", "get_cipher": "cipher", "get_block_cipher": "cipher",
	"KDF.create": "derives", "KDF.create_or_throw": "derives", "get_kdf": "derives", "PBKDF.create": "derives", "PBKDF.create_or_throw": "derives", "get_pbkdf": "derives",
	"PasswordHashFamily.create": "derives", "PasswordHashFamily.create_or_throw": "derives",
	"generate_bcrypt": "is bcrypt", "check_bcrypt": "is bcrypt", "argon2_generate_pwhash": "is Argon2", "argon2_check_pwhash": "is Argon2",
	"generate_passhash9": "is PBKDF2", "check_passhash9": "is PBKDF2",
	"EC_Group": "curve", "EC_Group.from_name": "curve", "DL_Group": "group", "DL_Group.from_name": "group",
	"PK_Signer": "signs 2", "PK_Verifier": "signs 1", "PK_Encryptor_EME": "encrypts 2", "PK_Decryptor_EME": "encrypts 2",
	"PK_Key_Agreement": "agrees", "PK_KEM_Encryptor": "agrees", "PK_KEM_Decryptor": "agrees", "ECIES_Encryptor": "ecies", "ECIES_Decryptor": "ecies",
	"X509.create_self_signed_cert": "signs 2", "X509.create_cert_req": "signs 2", "X509_CA": "signs 2",
	"PKCS8.load_key": "loads", "X509.load_key": "loads", "X509_Certificate": "loads",
	"TLS.Client": "tls", "TLS.Server": "tls", "TLS.Stream": "tls",
}

// botanRules is what one place with Botan shows.
func botanRules(use cppUse) []sourceRule {
	key := strings.Join(use.path, ".")
	how, known := botanTypes[key]
	if !known {
		return botanObject(key, use)
	}
	if use.bare && how != "tls" {
		return nil // The value is given to it later.
	}
	how, detail, _ := strings.Cut(how, " ")
	first := use.at(0)
	switch how {
	case "hash", "mac", "cipher", "derives":
		purpose := map[string]string{"hash": "hash", "mac": "mac", "cipher": "encryption", "derives": "key_derivation"}[how]
		if !first.quoted {
			return []sourceRule{chosen(purpose)}
		}
		return botanNamed(first.text, purpose)
	case "is":
		return []sourceRule{listed(detail, "key_derivation")}
	case "makes":
		if detail == "ec" {
			return botanKey(first.text, botanGroupOf(use.at(1)), "key_generation") // The random numbers come last.
		}
		return botanKey(first.text, use.at(2).text, "key_generation")
	case "curve":
		if name := botanCurve(first); name != "" {
			return []sourceRule{cCurveKnown.curved(name)}
		}
		return []sourceRule{cCurveKnown}
	case "group":
		return []sourceRule{botanGroup(first.text)}
	case "signs":
		place := int(detail[0] - '0')
		return botanPadding(use.at(place).text, true)
	case "encrypts":
		return botanPadding(use.at(int(detail[0]-'0')).text, false)
	case "agrees":
		return []sourceRule{byKey("key_establishment")}
	case "ecies":
		return []sourceRule{cCurveAgrees}
	case "loads":
		return []sourceRule{byKey(engine.KeyLoading)}
	case "tls":
		return []sourceRule{connectsTLS}
	}
	return nil
}

// botanObject reads a type for a key or for one method.
func botanObject(name string, use cppUse) []sourceRule {
	parts := botanClass.FindStringSubmatch(name)
	switch {
	case parts == nil:
		return nil
	case parts[2] == "":
		text := strings.NewReplacer("SHA_3", "SHA-3", "_", "-").Replace(name)
		for _, purpose := range []string{"hash", "mac", "key_derivation"} {
			if rules := botanNamed(text, purpose); len(rules) != 0 && rules[0].algorithm != "" {
				if purpose == "mac" && len(use.given) == 1 && use.at(0).inner != "" { // HMAC(HashFunction::create("SHA-256"))
					return botanNamed(text+"("+use.at(0).inner+")", purpose)
				}
				return rules
			}
		}
		return botanNamed(text, "encryption")
	case use.bare:
		return nil // It is filled later.
	case parts[2] == "PublicKey":
		return botanKey(parts[1], "", engine.KeyLoading)
	}
	random := strings.ToLower(use.at(0).name + use.at(0).inner)
	if !strings.Contains(random, "rng") && !strings.Contains(random, "rand") {
		if len(use.given) == 1 && use.at(0).name == "" {
			return botanKey(parts[1], "", "key_generation")
		}
		return botanKey(parts[1], "", engine.KeyLoading)
	}
	parameter := botanGroupOf(use.at(1))
	if len(use.given) > 2 && !strings.HasPrefix(parts[1], "RSA") && !strings.HasPrefix(parts[1], "McEliece") {
		return botanKey(parts[1], parameter, engine.KeyLoading) // The secret number comes as the third.
	}
	return botanKey(parts[1], parameter, "key_generation")
}

// botanKey reads the name of a kind of key, and its size, curve or group.
func botanKey(name, parameter, purpose string) []sourceRule {
	kind := strings.ToUpper(strings.ReplaceAll(name, "_", "-"))
	switch kind {
	case "CURVE25519":
		kind = "X25519"
	case "ECKCDSA", "ECGDSA", "GOST-34.10", "GOST-34.10-2012-256", "GOST-34.10-2012-512", "GOST-3410":
		kind = "ECDSA"
	case "RSA", "DSA", "ECDSA", "ECDH", "ED25519", "ED448", "X25519", "X448", "DH", "ELGAMAL", "SM2":
	case "HSS-LMS":
		kind = "LMS"
	case "SPHINCSPLUS":
		kind = "SPHINCS+"
	case "MCELIECE", "FRODOKEM", "CLASSICMCELIECE", "NEWHOPE":
		return []sourceRule{otherName(purpose)}
	case "":
		return []sourceRule{byKey(purpose)}
	}
	rules := cKey(kind, purpose)
	if len(rules) != 1 {
		return []sourceRule{otherName(purpose)}
	}
	rule := &rules[0]
	switch rule.algorithm {
	case "RSA":
		rule.bits = cNumber(parameter)
	case "DSA", "DH":
		if bits := botanGroup(parameter).bits; bits != 0 {
			rule.bits = bits
		}
	case "ECC":
		if rule.parameter == "" {
			*rule = rule.curved(parameter)
		}
	default:
		if method, known := postQuantumMethod(strings.ReplaceAll(parameter, "_", "-")); known && method.algorithm == rule.algorithm {
			rule.parameter = method.parameter
		}
		if purpose != "" && !engine.NewMethod(rule.algorithm) {
			break
		}
		if purpose == "key_generation" || purpose == engine.KeyLoading {
			rule.purpose = purpose
		}
	}
	return rules
}

// botanGroupOf is the size or the group that a key is made with, as in 3072 or
// Botan::EC_Group("secp256r1").
func botanGroupOf(value cppValue) string {
	if value.inner != "" && !value.quoted {
		return value.inner
	}
	return value.says()
}

func botanCurve(value cppValue) string {
	if value.quoted {
		return value.text
	}
	return value.inner
}

// botanGroup reads modp/ietf/3072, ffdhe/ietf/2048 and the like.
func botanGroup(name string) sourceRule {
	size := name[strings.LastIndexByte(name, '/')+1:]
	if !strings.Contains(name, "/") {
		size = ""
	}
	return diffieHellman(cNumber(size))
}

// botanPadding reads how a signature or an encryption is made, as in
// PSS(SHA-256), EMSA3(SHA-1) or OAEP(SHA-256).
func botanPadding(text string, signs bool) []sourceRule {
	name, inner, _ := strings.Cut(strings.TrimSuffix(text, ")"), "(")
	inner, _, _ = strings.Cut(inner, ",")
	upper := strings.ToUpper(strings.ReplaceAll(name, "_", "-"))
	if !signs {
		switch {
		case strings.Contains(upper, "OAEP"), upper == "EME1":
			return []sourceRule{cRSAEncrypts.padded(paddingOAEP)}
		case strings.Contains(upper, "PKCS1"):
			return []sourceRule{cRSAEncrypts.padded(paddingPKCS1)}
		}
		return []sourceRule{byKey("encryption")}
	}
	rule := byKey("signature")
	switch {
	case strings.Contains(upper, "PKCS1"), upper == "EMSA3":
		rule = cRSASigns.padded(paddingPKCS1)
	case strings.Contains(upper, "PSS"), upper == "EMSA4":
		rule = cRSASigns.padded(paddingPSS)
	case strings.HasPrefix(upper, "ISO-9796"), strings.HasPrefix(upper, "ISO9796"):
		rule = cRSASigns
	}
	if inner == "" {
		inner = name // PK_Signer(key, rng, "SHA-256") for ECDSA
	}
	if old := botanOldHash(inner); old != "" {
		return []sourceRule{rule, atRisk(old, "", "signature", jsLegacyHash)}
	}
	return []sourceRule{rule}
}

func botanOldHash(name string) string {
	switch name {
	case "SHA-160", "SHA-1", "SHA1":
		return "SHA-1"
	case "MD5", "MD4", "MD2":
		return name
	}
	return ""
}

// botanNamed reads the text for a method, as in HMAC(SHA-256), AES-256/GCM or
// PBKDF2(SHA-512).
func botanNamed(text, purpose string) []sourceRule {
	name, inner, _ := strings.Cut(strings.TrimSuffix(text, ")"), "(")
	switch purpose {
	case "hash":
		if old := botanOldHash(name); old != "" {
			return []sourceRule{hashRule(old)}
		}
		switch name {
		case "SHA-3":
			if inner == "" {
				return []sourceRule{listed("SHA-3", "hash")}
			}
			name = "SHA3-" + inner
		case "SHA-512-256":
			name = "SHA-512/256"
		case "SHAKE-128", "SHAKE-256":
			return []sourceRule{listed("SHAKE"+name[6:], "hash")}
		case "Keccak-1600":
			return []sourceRule{listed("Keccak", "hash")}
		}
		if rules := hashNamed(strings.ToUpper(name)); rules != nil {
			return rules
		}
		if strings.HasPrefix(name, "CRC") || strings.HasPrefix(name, "Adler") {
			return nil // It protects from no person.
		}
		return []sourceRule{otherName("hash")}
	case "mac":
		if name == "HMAC" {
			if old := botanOldHash(inner); old != "" {
				return []sourceRule{atRisk(old, "", "mac", jsLegacyHash)}
			}
			if rules := botanNamed(inner+strings.Repeat(")", strings.Count(inner, "(")), "hash"); inner != "" && len(rules) == 1 && rules[0].algorithm != "" {
				return []sourceRule{listed("HMAC-"+rules[0].algorithm, "mac")}
			}
			return []sourceRule{listed("HMAC", "mac")}
		}
		if name == "OMAC" {
			name = "CMAC"
		}
		if rules := otherNamed(strings.ToUpper(name)); rules != nil {
			return rules
		}
		return []sourceRule{otherName("mac")}
	case "key_derivation":
		upper := strings.ToUpper(name)
		switch {
		case strings.HasPrefix(upper, "HKDF"):
			return []sourceRule{listed("HKDF", purpose)}
		case upper == "KDF2":
			return []sourceRule{listed("X9.63 KDF", purpose)} // The same calculation.
		case strings.HasPrefix(upper, "TLS-"):
			return []sourceRule{listed("TLS PRF", purpose)}
		case strings.HasPrefix(upper, "SP800-108"):
			return []sourceRule{listed("KBKDF", purpose)}
		case strings.HasPrefix(upper, "SP800-56"):
			return []sourceRule{listed("Concat KDF", purpose)}
		case strings.HasPrefix(upper, "X9.42"):
			return []sourceRule{listed("X9.42 KDF", purpose)}
		case upper == "BCRYPT-PBKDF", upper == "BCRYPT":
			return []sourceRule{listed("bcrypt", purpose)}
		}
		if rules := otherNamed(upper); rules != nil {
			return rules
		}
		return []sourceRule{otherName(purpose)}
	}
	// A mode can stand around the cipher too, as in CTR-BE(AES-256).
	cipher, mode, _ := strings.Cut(name, "/")
	mode, _, _ = strings.Cut(mode, "/")
	switch name {
	case "CTR", "CTR-BE", "OFB":
		cipher, mode = inner, strings.TrimSuffix(name, "-BE")
	}
	switch cipher {
	case "TripleDES":
		cipher = "3DES"
	case "ChaCha":
		cipher = "ChaCha20"
	case "ChaCha20Poly1305":
		cipher = "ChaCha20-Poly1305"
	}
	rules := cipherShown(cipher)
	if len(rules) != 1 {
		return []sourceRule{otherName("encryption")}
	}
	if mode, _, _ = strings.Cut(mode, "("); mode == "EAX" {
		rules[0] = rules[0].as(mode)
	} else if mode != "" {
		rules[0] = rules[0].modeOf(mode)
	}
	return rules
}

// cryptoppModes are the types that make a mode of a cipher.
var cryptoppModes = map[string]string{
	"CBC_Mode": "cbc", "CBC_CTS_Mode": "cbc", "CTR_Mode": "ctr", "CFB_Mode": "cfb", "CFB_FIPS_Mode": "cfb", "OFB_Mode": "ofb", "ECB_Mode": "ecb",
	"GCM": "gcm", "CCM": "ccm", "EAX": "eax", "XTS": "xts", "XTS_Mode": "xts",
	"CBC_Mode_ExternalCipher": "cbc", "CTR_Mode_ExternalCipher": "ctr", "CFB_Mode_ExternalCipher": "cfb", "OFB_Mode_ExternalCipher": "ofb", "ECB_Mode_ExternalCipher": "ecb",
}

// cryptoppCiphers are the types for one cipher.
var cryptoppCiphers = map[string]sourceRule{
	"AES": listed("AES", "encryption"), "Rijndael": listed("AES", "encryption"), "DES": weakCipher("DES"), "DES_XEX3": weakCipher("DES"),
	"DES_EDE2": weakCipher("3DES"), "DES_EDE3": weakCipher("3DES"), "Blowfish": weakCipher("Blowfish"), "CAST128": weakCipher("CAST5"), "IDEA": weakCipher("IDEA"),
	"RC2": weakCipher("RC2"), "ARC4": weakCipher("RC4"), "MARC4": weakCipher("RC4"), "SEED": weakCipher("SEED"),
	"Camellia": listed("Camellia", "encryption"), "ARIA": listed("ARIA", "encryption"), "Serpent": listed("Serpent", "encryption"), "Twofish": listed("Twofish", "encryption"),
	"SM4": listed("SM4", "encryption"), "Salsa20": listed("Salsa20", "encryption"), "XSalsa20": listed("XSalsa20", "encryption"),
	"ChaCha": listed("ChaCha20", "encryption"), "ChaChaTLS": listed("ChaCha20", "encryption"), "ChaCha20": listed("ChaCha20", "encryption"), "XChaCha20": listed("XChaCha20", "encryption"),
	"ChaCha20Poly1305": listed("ChaCha20-Poly1305", "encryption"), "XChaCha20Poly1305": listed("XChaCha20-Poly1305", "encryption"),
	"CAST256": otherName("encryption"), "RC5": otherName("encryption"), "RC6": otherName("encryption"), "SKIPJACK": otherName("encryption"), "TEA": otherName("encryption"),
	"XTEA": otherName("encryption"), "GOST": otherName("encryption"), "SHACAL2": otherName("encryption"), "SIMON128": otherName("encryption"), "SPECK128": otherName("encryption"),
}

// cryptoppHashes are the types for one hash.
var cryptoppHashes = map[string]sourceRule{
	"SHA": hashRule("SHA-1"), "SHA1": hashRule("SHA-1"), "MD5": hashRule("MD5"), "MD4": hashRule("MD4"), "MD2": hashRule("MD2"),
	"SHA224": listed("SHA-224", "hash"), "SHA256": listed("SHA-256", "hash"), "SHA384": listed("SHA-384", "hash"), "SHA512": listed("SHA-512", "hash"),
	"SHA3_224": listed("SHA3-224", "hash"), "SHA3_256": listed("SHA3-256", "hash"), "SHA3_384": listed("SHA3-384", "hash"), "SHA3_512": listed("SHA3-512", "hash"),
	"Keccak_224": listed("Keccak-224", "hash"), "Keccak_256": listed("Keccak-256", "hash"), "Keccak_384": listed("Keccak-384", "hash"), "Keccak_512": listed("Keccak-512", "hash"),
	"SHAKE128": listed("SHAKE128", "hash"), "SHAKE256": listed("SHAKE256", "hash"), "RIPEMD160": listed("RIPEMD-160", "hash"), "Whirlpool": listed("Whirlpool", "hash"),
	"BLAKE2b": listed("BLAKE2b", "hash"), "BLAKE2s": listed("BLAKE2s", "hash"), "SM3": listed("SM3", "hash"),
	"RIPEMD128": otherName("hash"), "RIPEMD256": otherName("hash"), "RIPEMD320": otherName("hash"), "Tiger": otherName("hash"), "LSH256": otherName("hash"), "LSH512": otherName("hash"),
}

// cryptoppOthers are MACs and ways to make a key.
var cryptoppOthers = map[string]sourceRule{
	"CMAC": listed("CMAC", "mac"), "CBC_MAC": listed("CBC-MAC", "mac"), "Poly1305": listed("Poly1305", "mac"), "Poly1305TLS": listed("Poly1305", "mac"), "SipHash": listed("SipHash", "mac"),
	"DMAC": otherName("mac"), "VMAC": otherName("mac"), "TTMAC": otherName("mac"), "Panama": otherName("mac"),
	"PKCS5_PBKDF2_HMAC": listed("PBKDF2", "key_derivation"), "PKCS5_PBKDF1": listed("PBKDF1", "key_derivation"), "PKCS12_PBKDF": listed("PKCS12 KDF", "key_derivation"),
	"HKDF": listed("HKDF", "key_derivation"), "Scrypt": listed("scrypt", "key_derivation"), "P1363_KDF2": listed("X9.63 KDF", "key_derivation"),
}

// cryptoppSchemes are the types for a method with two keys. The part after it
// says what is done, as in ECDSA<ECP, SHA256>::Signer.
var cryptoppSchemes = map[string]string{
	"RSA": "RSA", "RSA_ISO": "RSA", "RSASS": "RSA", "RSASS_ISO": "RSA", "RSAES": "RSA", "InvertibleRSAFunction": "RSA", "RSAFunction": "RSA",
	"DSA": "DSA", "DSA2": "DSA", "DSA_RFC6979": "DSA", "GDSA": "DSA", "NR": "DSA",
	"ECDSA": "EC", "ECDSA_RFC6979": "EC", "ECNR": "EC", "ECGDSA": "EC", "ECIES": "ECDH", "ECDH": "ECDH", "ECDHC": "ECDH", "ECMQV": "ECDH", "ECHMQV": "ECDH", "ECFHMQV": "ECDH", "ECIES_P1363": "ECDH",
	"ECHMQV160": "ECDH", "ECHMQV256": "ECDH", "ECHMQV384": "ECDH", "ECHMQV512": "ECDH", "ECFHMQV160": "ECDH", "ECFHMQV256": "ECDH", "ECFHMQV384": "ECDH", "ECFHMQV512": "ECDH",
	"DL_GroupParameters_EC": "curve", "DL_PrivateKey_EC": "EC", "DL_PublicKey_EC": "EC",
	"DH": "DH", "DH2": "DH", "MQV": "DH", "HMQV": "DH", "FHMQV": "DH", "DH_Domain": "DH", "ElGamal": "ELGAMAL", "ElGamalKeys": "ELGAMAL", "DLIES": "DH",
	"ed25519": "ED25519", "ed25519Signer": "ED25519", "ed25519Verifier": "ED25519", "ed25519PrivateKey": "ED25519", "ed25519PublicKey": "ED25519", "x25519": "X25519",
}

// cryptoppRSA reads the short names, as in RSASSA_PKCS1v15_SHA_Signer.
var cryptoppRSA = regexp.MustCompile(`^RSA(ES|SSA)_(OAEP|PKCS1v15)(?:_(SHA\d*|MD2|MD5))?_(Encryptor|Decryptor|Signer|Verifier)$`)

func cryptoppType(name string) bool {
	_, cipher := cryptoppCiphers[name]
	_, hash := cryptoppHashes[name]
	_, other := cryptoppOthers[name]
	return cipher || hash || other || cryptoppModes[name] != "" || cryptoppSchemes[name] != "" || name == "HMAC" || cryptoppRSA.MatchString(name)
}

// cryptoppRules is what one place with Crypto++ shows.
func cryptoppRules(use cppUse) []sourceRule {
	if len(use.path) == 0 { // GenerateRandomWithKeySize on something else.
		return []sourceRule{byKey("key_generation")}
	}
	name, part := use.path[0], use.path[len(use.path)-1]
	if len(use.path) == 1 {
		part = ""
	}
	if use.method != "" {
		return cryptoppKey(use, name)
	}
	direction := part == "Encryption" || part == "Decryption"
	if len(use.path) > 2 && !direction {
		return nil // SHA256.BlockCipher.X
	}
	if mode := cryptoppModes[name]; mode != "" {
		if !direction {
			return nil
		}
		rule := chosen("encryption")
		if len(use.types) != 0 {
			if known, found := cryptoppCiphers[use.types[0]]; found {
				rule = known
			}
		}
		if mode == "eax" {
			return []sourceRule{rule.as("EAX")}
		}
		return []sourceRule{rule.modeOf(mode)}
	}
	if rule, found := cryptoppCiphers[name]; found {
		if !direction {
			return nil // AES::BLOCKSIZE
		}
		return []sourceRule{rule}
	}
	if part == "Encryption" || part == "Decryption" {
		return nil
	}
	if rule, found := cryptoppHashes[name]; found && part == "" {
		return []sourceRule{rule}
	}
	if name == "HMAC" && part == "" {
		if len(use.types) != 0 {
			if hash, found := cryptoppHashes[use.types[0]]; found {
				if hash.listed() {
					return []sourceRule{listed(strings.TrimSuffix("HMAC-"+hash.algorithm, "-"), "mac")}
				}
				return []sourceRule{atRisk(hash.algorithm, "", "mac", jsLegacyHash)}
			}
		}
		return []sourceRule{listed("HMAC", "mac")}
	}
	if rule, found := cryptoppOthers[name]; found && part == "" {
		return []sourceRule{rule}
	}
	if parts := cryptoppRSA.FindStringSubmatch(name); parts != nil && part == "" {
		use.types = []string{parts[2], parts[3]}
		name, part = map[string]string{"ES": "RSAES", "SSA": "RSASS"}[parts[1]], parts[4]
	}
	return cryptoppScheme(use, name, part)
}

// cryptoppScheme reads a type for a method with two keys.
func cryptoppScheme(use cppUse, name, part string) []sourceRule {
	kind := cryptoppSchemes[name]
	old := func(rule sourceRule) []sourceRule {
		for _, one := range use.types {
			if hash, found := cryptoppHashes[one]; found && !hash.listed() {
				return []sourceRule{rule, atRisk(hash.algorithm, "", "signature", jsLegacyHash)}
			}
		}
		return []sourceRule{rule}
	}
	switch name {
	case "ed25519Signer", "ed25519Verifier":
		return []sourceRule{cEdSigns}
	case "ed25519PrivateKey", "ed25519PublicKey":
		part = "PrivateKey"
	}
	switch part {
	case "Signer", "Verifier":
		switch kind {
		case "RSA":
			rule := cRSASigns
			if slices.Contains(use.types, "PSS") || slices.Contains(use.types, "PSSR") {
				rule = rule.padded(paddingPSS)
			} else if slices.Contains(use.types, "PKCS1v15") {
				rule = rule.padded(paddingPKCS1)
			}
			return old(rule)
		case "DSA":
			return old(cDSASigns)
		case "EC":
			rule := cCurveSigns
			if curve := cryptoppCurve(use); curve != "" {
				rule = rule.curved(curve)
			}
			return old(rule)
		case "ED25519":
			return []sourceRule{cEdSigns}
		}
	case "Encryptor", "Decryptor":
		switch kind {
		case "RSA":
			rule := cRSAEncrypts
			if slices.Contains(use.types, "OAEP") {
				rule = rule.padded(paddingOAEP)
			} else if slices.Contains(use.types, "PKCS1v15") {
				rule = rule.padded(paddingPKCS1)
			}
			return []sourceRule{rule}
		case "ECDH":
			rule := cCurveAgrees
			if curve := cryptoppCurve(use); curve != "" {
				rule = rule.curved(curve)
			}
			return []sourceRule{rule}
		case "DH":
			return []sourceRule{diffieHellman(0)}
		case "ELGAMAL":
			return []sourceRule{cElGamal}
		}
	case "PrivateKey", "PublicKey":
		if use.bare || len(use.given) == 0 {
			return nil // It is filled later.
		}
		return []sourceRule{cKey(kind, engine.KeyLoading)[0]}
	case "", "Domain":
		switch {
		case name == "x25519":
			return []sourceRule{cX25519Agrees}
		case kind == "curve":
			if curve := cryptoppCurve(use); curve != "" {
				return []sourceRule{cCurveKnown.curved(curve)}
			}
		case kind == "ECDH" && (part == "Domain" || strings.HasPrefix(name, "ECHMQV") || strings.HasPrefix(name, "ECFHMQV")): // ECHMQV256 is a domain itself.
			rule := cCurveAgrees
			if curve := cryptoppCurve(use); curve != "" {
				rule = rule.curved(curve)
			}
			return []sourceRule{rule}
		case kind == "DH":
			return []sourceRule{diffieHellman(0)}
		case (name == "InvertibleRSAFunction" || name == "RSAFunction") && !use.bare:
			return []sourceRule{cKey("RSA", engine.KeyLoading)[0]}
		}
	}
	return nil
}

// cryptoppCurve finds ASN1::secp256r1() in what is given.
func cryptoppCurve(use cppUse) string {
	for _, value := range use.given {
		if name, found := strings.CutPrefix(value.name, "CryptoPP."); found || strings.HasPrefix(value.name, "ASN1.") {
			return strings.ToLower(strings.TrimPrefix(name, "ASN1."))
		}
		if curve, _ := namedCurve(strings.ToLower(value.last())); curve != "" {
			return strings.ToLower(value.last())
		}
	}
	return ""
}

// cryptoppKey reads a function that makes or reads a key.
func cryptoppKey(use cppUse, name string) []sourceRule {
	kind, scheme := cryptoppSchemes[name]
	switch {
	case !scheme || kind == "curve":
		return nil
	case use.method == "GenerateRandomWithKeySize", use.method == "GenerateRandom", use.method == "Initialize" && cryptoppMakes(use):
		switch kind {
		case "ECDH":
			kind = "EC" // The key of ECIES is one on a curve like any other.
		case "DH":
			return []sourceRule{diffieHellman(cNumber(use.at(1).name))}
		}
		rule := cKey(kind, "key_generation")[0]
		switch rule.algorithm {
		case "RSA", "DSA":
			rule.bits = cNumber(use.at(1).name)
		case "ECC":
			if curve := cryptoppCurve(use); curve != "" {
				rule = rule.curved(curve)
			}
		}
		return []sourceRule{rule}
	case use.method == "DEREncode":
		return nil
	case kind == "ECDH":
		kind = "EC"
	}
	return []sourceRule{cKey(kind, engine.KeyLoading)[0]}
}

// cryptoppMakes says if Initialize makes a new key: it starts with a source of
// random numbers, and has a size or a curve after it.
func cryptoppMakes(use cppUse) bool {
	random := strings.ToLower(use.at(0).name)
	return len(use.given) >= 2 && (strings.Contains(random, "rng") || strings.Contains(random, "rand") || strings.Contains(random, "prng") || strings.Contains(random, "pool") ||
		cryptoppCurve(use) != "" && len(use.given) == 2 || cNumber(use.at(1).name) >= 512 && len(use.given) == 2)
}
