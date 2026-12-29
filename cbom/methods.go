// SPDX-License-Identifier: Apache-2.0

package cbom

import (
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

// A strength is the classical security level in bits and the security category
// of NIST. Both are left out where no standard gives them.
type strength struct{ classical, quantum int }

const notStated = -1

// methodOIDs has an identifier for each method whose name alone says which one
// it is in today's standards. The name is the algorithm, with the parameter or
// the variant after a space.
//
// Not here, because the name does not say it: AES and triple DES, whose
// identifiers include the mode, Diffie-Hellman (PKCS #3 and X9.42) and HMAC with
// SHA-1 (RFC 8018 and RFC 3370), which have two, and an elliptic curve key
// without its curve. Drafts and the hybrid groups of TLS have no standard one.
var methodOIDs = map[string]string{
	// RFC 8017, appendix C. The first is for a key and for encryption with
	// PKCS #1 v1.5. A signature of that kind has one for each hash.
	"RSA":      "1.2.840.113549.1.1.1",
	"RSA OAEP": "1.2.840.113549.1.1.7",
	"RSA PSS":  "1.2.840.113549.1.1.10",
	// RFC 3279, section 2.3.2. For a key. A signature has one for each hash.
	"DSA": "1.2.840.10040.4.1",
	// RFC 5480, section 2.1.1.1, and SEC 2 for secp256k1. The curve of the key.
	"ECC P-256":     "1.2.840.10045.3.1.7",
	"ECC P-384":     "1.3.132.0.34",
	"ECC P-521":     "1.3.132.0.35",
	"ECC secp256k1": "1.3.132.0.10",
	// RFC 8410, section 3.
	"X25519":      "1.3.101.110",
	"ECC x25519":  "1.3.101.110",
	"ECC x448":    "1.3.101.111",
	"Ed25519":     "1.3.101.112",
	"ECC ed25519": "1.3.101.112",
	"ECC ed448":   "1.3.101.113",
	// RFC 8017, appendix B.1, and the register of NIST (see below).
	"MD5":         "1.2.840.113549.2.5",
	"SHA-1":       "1.3.14.3.2.26",
	"SHA-224":     "2.16.840.1.101.3.4.2.4",
	"SHA-256":     "2.16.840.1.101.3.4.2.1",
	"SHA-384":     "2.16.840.1.101.3.4.2.2",
	"SHA-512":     "2.16.840.1.101.3.4.2.3",
	"SHA-512/224": "2.16.840.1.101.3.4.2.5",
	"SHA-512/256": "2.16.840.1.101.3.4.2.6",
	// RFC 8018, appendix B.1.
	"HMAC-SHA-256": "1.2.840.113549.2.9",
	// In the arc of RSA Data Security. No RFC has it, but the libraries of
	// Microsoft (szOID_RSA_RC4) and OpenSSL (objects.txt) agree.
	"RC4": "1.2.840.113549.3.4",
	// The register of NIST: csrc.nist.gov/projects/computer-security-objects-register.
	"ML-KEM 512":         "2.16.840.1.101.3.4.4.1",
	"ML-KEM 768":         "2.16.840.1.101.3.4.4.2",
	"ML-KEM 1024":        "2.16.840.1.101.3.4.4.3",
	"ML-DSA 44":          "2.16.840.1.101.3.4.3.17",
	"ML-DSA 65":          "2.16.840.1.101.3.4.3.18",
	"ML-DSA 87":          "2.16.840.1.101.3.4.3.19",
	"SLH-DSA SHA2-128s":  "2.16.840.1.101.3.4.3.20",
	"SLH-DSA SHA2-128f":  "2.16.840.1.101.3.4.3.21",
	"SLH-DSA SHA2-192s":  "2.16.840.1.101.3.4.3.22",
	"SLH-DSA SHA2-192f":  "2.16.840.1.101.3.4.3.23",
	"SLH-DSA SHA2-256s":  "2.16.840.1.101.3.4.3.24",
	"SLH-DSA SHA2-256f":  "2.16.840.1.101.3.4.3.25",
	"SLH-DSA SHAKE-128s": "2.16.840.1.101.3.4.3.26",
	"SLH-DSA SHAKE-128f": "2.16.840.1.101.3.4.3.27",
	"SLH-DSA SHAKE-192s": "2.16.840.1.101.3.4.3.28",
	"SLH-DSA SHAKE-192f": "2.16.840.1.101.3.4.3.29",
	"SLH-DSA SHAKE-256s": "2.16.840.1.101.3.4.3.30",
	"SLH-DSA SHAKE-256f": "2.16.840.1.101.3.4.3.31",
	// RFC 9708, section 4, for HSS and LMS, and RFC 9802, section 4. The hash
	// and the sizes of the trees are in the key, so they have no level here.
	"LMS":     "1.2.840.113549.1.9.16.3.17",
	"XMSS":    "1.3.6.1.5.5.7.6.34",
	"XMSS MT": "1.3.6.1.5.5.7.6.35",
}

// methodStrengths has the methods whose strength does not depend on a size
// that the finding gives apart.
var methodStrengths = map[string]strength{
	// RFC 7748, section 7, and NIST SP 800-186, table 1. None of the
	// categories, because a large quantum computer breaks elliptic curves.
	"X25519":      {128, 0},
	"ECC x25519":  {128, 0},
	"ECC x448":    {224, 0},
	"Ed25519":     {128, 0},
	"ECC ed25519": {128, 0},
	"ECC ed448":   {224, 0},
	// NIST IR 8547 (October 2026), table 8, for collisions. Its "<1" is the 0 of
	// CycloneDX: none of the categories. SHA-1 is broken, so it has no level,
	// and for MD5 no document of NIST gives anything.
	"SHA-1":       {notStated, 0},
	"SHA-224":     {112, 0},
	"SHA-256":     {128, 2},
	"SHA-384":     {192, 4},
	"SHA-512":     {256, 5},
	"SHA-512/224": {112, 0},
	"SHA-512/256": {128, 2},
	// NIST SP 800-57 Part 1 Rev. 5, table 2, for three keys.
	"3DES": {112, notStated},
	// NIST IR 8547 (October 2026), tables 3 and 5. The categories are also in
	// FIPS 203, section 8, FIPS 204, table 1, and FIPS 205, table 2.
	"ML-KEM 512":         {128, 1},
	"ML-KEM 768":         {192, 3},
	"ML-KEM 1024":        {256, 5},
	"ML-DSA 44":          {128, 2},
	"ML-DSA 65":          {192, 3},
	"ML-DSA 87":          {256, 5},
	"SLH-DSA SHA2-128s":  {128, 1},
	"SLH-DSA SHA2-128f":  {128, 1},
	"SLH-DSA SHA2-192s":  {192, 3},
	"SLH-DSA SHA2-192f":  {192, 3},
	"SLH-DSA SHA2-256s":  {256, 5},
	"SLH-DSA SHA2-256f":  {256, 5},
	"SLH-DSA SHAKE-128s": {128, 1},
	"SLH-DSA SHAKE-128f": {128, 1},
	"SLH-DSA SHAKE-192s": {192, 3},
	"SLH-DSA SHAKE-192f": {192, 3},
	"SLH-DSA SHAKE-256s": {256, 5},
	"SLH-DSA SHAKE-256f": {256, 5},
}

// finiteFieldStrengths is for RSA and Diffie-Hellman: NIST SP 800-57 Part 1
// Rev. 5, table 2, and for the sizes between its rows SP 800-56B Rev. 2, table
// 4, and SP 800-56A Rev. 3, tables 25 and 26. Other sizes have no level.
var finiteFieldStrengths = map[int]int{1024: 80, 2048: 112, 3072: 128, 4096: 152, 6144: 176, 7680: 192, 8192: 200, 15360: 256}

// dsaStrengths has the sizes of FIPS 186-4, section 4.2. The level of a larger
// key depends on its second size, which a finding does not have.
var dsaStrengths = map[int]int{1024: 80, 2048: 112, 3072: 128}

// curveStrength is for an elliptic curve: NIST SP 800-57 Part 1 Rev. 5, table 2.
func curveStrength(bits int) int {
	for _, row := range [...]struct{ from, level int }{{512, 256}, {384, 192}, {256, 128}, {224, 112}, {160, 80}} {
		if bits >= row.from {
			return row.level
		}
	}
	return notStated
}

// methodName is how the tables above call the method of a finding.
func methodName(item engine.Observation) string {
	switch {
	case strings.HasPrefix(item.Variant, "SHA-"):
		return item.Variant
	case item.Variant != "":
		return "" // Such as the pre-hash form of ML-DSA, which is another method.
	case item.Parameter != "":
		return item.Algorithm + " " + item.Parameter
	}
	return item.Algorithm
}

// oidOf gives the identifier of a method, or nothing when more than one fits.
func oidOf(item engine.Observation) string {
	if item.Purpose == "mac" && !strings.HasPrefix(item.Algorithm, "HMAC-") {
		return "" // The finding names the hash, but it is used in an HMAC.
	}
	name := methodName(item)
	switch item.Algorithm {
	case "RSA":
		switch {
		case item.Parameter == "rsa-pss", item.Purpose == "signature" && item.Padding == "other":
			name = "RSA PSS"
		case item.Padding == "oaep":
			name = "RSA OAEP"
		case item.Purpose == "key_generation", item.Purpose == engine.KeyLoading, item.Padding == "pkcs1v15" && item.Reason == engine.EncryptionReason:
			name = "RSA"
		default:
			return ""
		}
	case "DSA":
		if item.Purpose != "key_generation" && item.Purpose != engine.KeyLoading {
			return ""
		}
	}
	return methodOIDs[name]
}

func strengthOf(item engine.Observation) strength {
	if item.Purpose == "mac" {
		return strength{notStated, notStated} // It depends on the key.
	}
	if known, found := methodStrengths[methodName(item)]; found {
		return known
	}
	switch item.Algorithm {
	case "RSA", "DSA", "DH":
		levels := finiteFieldStrengths
		if item.Algorithm == "DSA" {
			levels = dsaStrengths
		}
		if level, found := levels[item.Bits]; found {
			return strength{level, 0}
		}
		return strength{notStated, 0}
	case "ECC":
		return strength{curveStrength(item.Bits), 0}
	}
	return strength{notStated, notStated}
}

// primitiveOf gives the kind of method, and unknown when it has more than one
// use and the code does not show which.
func primitiveOf(item engine.Observation) string {
	if item.Purpose == "mac" {
		return "mac"
	}
	switch item.Algorithm {
	case engine.NoEncryption, engine.SecretShown:
		return "other"
	case "MD5", "SHA-1", "SHA-224", "SHA-256", "SHA-384", "SHA-512", "SHA-512/224", "SHA-512/256",
		"SHA3-224", "SHA3-256", "SHA3-384", "SHA3-512", "SHA-3", "BLAKE2b", "BLAKE2s",
		"MD2", "MD4", "RIPEMD-160", "Keccak", "Keccak-256", "Keccak-512", "BLAKE3", "Whirlpool", "SM3",
		"BLAKE2", "MDC-2", "Keccak-224", "Keccak-384", "BLAKE-224", "BLAKE-256", "BLAKE-384", "BLAKE-512":
		if item.Purpose == "key_derivation" {
			return "kdf"
		}
		return "hash"
	case "SHAKE128", "SHAKE256", "SHAKE", "cSHAKE", "cSHAKE128", "cSHAKE256", "TurboSHAKE128", "TurboSHAKE256", "KangarooTwelve",
		"TupleHash128", "TupleHash256", "ParallelHash128", "ParallelHash256":
		return "xof"
	case "HMAC-SHA-1", "HMAC-SHA-256", "HMAC-SHA-384", "HMAC-SHA-512",
		"HMAC", "CMAC", "GMAC", "KMAC", "KMAC128", "KMAC256", "Poly1305", "SipHash", "CBC-MAC", "XCBC-MAC":
		return "mac"
	case "AES", "DES", "DESEDE", "3DES", "RC2", "Blowfish", "CAST5", "IDEA", "SEED",
		"Twofish", "Camellia", "ARIA", "SM4", "Serpent":
		if item.Mode == "gcm" || item.Mode == "ccm" || item.Variant == "GCM-SIV" || item.Variant == "SIV" || item.Variant == "OCB3" || item.Variant == "OCB" {
			return "ae"
		}
		if item.Purpose == "key_wrap" {
			return "key-wrap"
		}
		return "block-cipher"
	case "RC4", "ChaCha20", "Salsa20", "XSalsa20", "XChaCha20", "Rabbit":
		return "stream-cipher"
	case "ChaCha20-Poly1305", "XChaCha20-Poly1305", "XSalsa20-Poly1305":
		return "ae"
	case "PBKDF2", "HKDF", "Concat KDF", "X9.63 KDF", "KBKDF", "scrypt", "bcrypt", "Argon2id", "Argon2", "Argon2i", "Argon2d",
		"PBKDF1", "PKCS12 KDF", "X9.42 KDF", "SSH KDF", "TLS PRF":
		return "kdf"
	case "ML-KEM", "Kyber", "NTRU Prime":
		return "kem"
	case "ML-DSA", "SLH-DSA", "LMS", "XMSS", "Dilithium", "SPHINCS+", "Ed25519", "DSA":
		return "signature"
	case "X25519", "DH":
		return "key-agree"
	case "X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024":
		return "combiner" // As CycloneDX has it in its own example of a hybrid group.
	}
	switch {
	case item.Algorithm == "" && item.Purpose == "hash":
		return "hash"
	case item.Algorithm == "" && item.Purpose == "key_derivation":
		return "kdf"
	case engine.Signs(item):
		return "signature"
	case item.Purpose == "key_establishment", item.Parameter == "x25519", item.Parameter == "x448":
		return "key-agree"
	case item.Padding == "oaep", item.Reason == engine.EncryptionReason:
		return "pke"
	}
	return "unknown"
}

// functionsOf gives what the method can do. For a method with more than one
// use it gives only what the code shows.
func functionsOf(item engine.Observation, primitive string) []string {
	switch primitive {
	case "hash", "xof":
		return []string{"digest"}
	case "kdf":
		return []string{"keyderive"}
	case "mac":
		return []string{"tag"}
	case "signature":
		return []string{"keygen", "sign", "verify"}
	case "kem":
		return []string{"keygen", "encapsulate", "decapsulate"}
	case "key-agree", "combiner":
		return []string{"keygen", "keyderive"}
	case "pke", "block-cipher", "stream-cipher", "key-wrap":
		return []string{"keygen", "encrypt", "decrypt"}
	case "ae":
		return []string{"keygen", "encrypt", "decrypt", "tag"}
	}
	if item.Purpose == "key_generation" {
		return []string{"keygen"}
	}
	return nil
}

// A signatureMethod is how a certificate was signed.
type signatureMethod struct{ algorithm, parameter, oid, padding string }

// signatureMethods is by the name that Go gives the method in a certificate.
// The identifiers are from RFC 8017, appendix C, RFC 3279, section 2.2,
// RFC 5758, section 3, RFC 8410, section 3, and RFC 9881, section 2. All of
// RSASSA-PSS have the same one, and the hash is in its parameters. SHA1-RSA has
// none here, because Go gives that name to two of them.
var signatureMethods = map[string]signatureMethod{
	"MD5-RSA":       {"RSA", "", "1.2.840.113549.1.1.4", "pkcs1v15"},
	"SHA1-RSA":      {"RSA", "", "", "pkcs1v15"},
	"SHA256-RSA":    {"RSA", "", "1.2.840.113549.1.1.11", "pkcs1v15"},
	"SHA384-RSA":    {"RSA", "", "1.2.840.113549.1.1.12", "pkcs1v15"},
	"SHA512-RSA":    {"RSA", "", "1.2.840.113549.1.1.13", "pkcs1v15"},
	"SHA256-RSAPSS": {"RSA", "", "1.2.840.113549.1.1.10", "other"},
	"SHA384-RSAPSS": {"RSA", "", "1.2.840.113549.1.1.10", "other"},
	"SHA512-RSAPSS": {"RSA", "", "1.2.840.113549.1.1.10", "other"},
	"DSA-SHA1":      {"DSA", "", "1.2.840.10040.4.3", ""},
	"DSA-SHA256":    {"DSA", "", "2.16.840.1.101.3.4.3.2", ""},
	"ECDSA-SHA1":    {"ECC", "", "1.2.840.10045.4.1", ""},
	"ECDSA-SHA256":  {"ECC", "", "1.2.840.10045.4.3.2", ""},
	"ECDSA-SHA384":  {"ECC", "", "1.2.840.10045.4.3.3", ""},
	"ECDSA-SHA512":  {"ECC", "", "1.2.840.10045.4.3.4", ""},
	"Ed25519":       {"Ed25519", "", "1.3.101.112", ""},
	"ML-DSA-44":     {"ML-DSA", "44", "2.16.840.1.101.3.4.3.17", ""},
	"ML-DSA-65":     {"ML-DSA", "65", "2.16.840.1.101.3.4.3.18", ""},
	"ML-DSA-87":     {"ML-DSA", "87", "2.16.840.1.101.3.4.3.19", ""},
}
