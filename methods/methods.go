// SPDX-License-Identifier: Apache-2.0

// Package methods knows how tools and libraries write the names of
// cryptographic methods, so that lists of different tools can be compared.
package methods

import (
	"regexp"
	"slices"
	"strings"
)

var tripleDES = regexp.MustCompile(`3des|des3|tdes|triple[ _-]?des|tdea|des[-_]?ede3?|des[-_]?cbc3`)

type form struct {
	method string
	form   *regexp.Regexp
}

// spelling says how tools and libraries write each method. A tool may use any
// of these, so nobody has to follow the names that we use.
var spelling = []form{
	{"RSA", regexp.MustCompile(`rsa|\b[rp]s(256|384|512)\b`)},
	{"ECC", regexp.MustCompile(`ecdsa|ecdh|\bec\b|\becc\b|elliptic|\bp-?(192|224|256|384|521)\b|secp\d|prime256|nistp|brainpool|\bes(256k?|384|512)\b|ecies|ecmqv`)},
	{"DSA", regexp.MustCompile(`(^|[^a-z-]|with)dsa|ssh-dss`)},
	{"DH", regexp.MustCompile(`diffie|\bffdh|\bdh[0-9]*\b|(^|[^c])dhe($|[^a-z])|(^|[^c])dh_|ffdhe|modp`)},
	{"Ed25519", regexp.MustCompile(`ed25519|eddsa`)},
	{"Ed448", regexp.MustCompile(`ed448|eddsa`)},
	{"X25519", regexp.MustCompile(`x25519|curve25519|\bxdh\b`)},
	{"X448", regexp.MustCompile(`x448|curve448|\bxdh\b`)},
	{"ML-KEM", regexp.MustCompile(`ml-?_?kem|kyber|\bx-?wing\b`)},
	{"ML-DSA", regexp.MustCompile(`ml-?_?dsa|dilithium`)},
	{"SLH-DSA", regexp.MustCompile(`slh-?_?dsa|sphincs`)},
	{"NTRU Prime", regexp.MustCompile(`sntrup|ntrulpr|ntru[ _-]?prime`)},
	{"NTRU", regexp.MustCompile(`\bntru`)},
	{"Falcon", regexp.MustCompile(`\bfalcon\b|\bfalcon[-_]?(512|1024)|\bfn-?_?dsa`)},
	{"FrodoKEM", regexp.MustCompile(`frodo`)},
	{"HQC", regexp.MustCompile(`\bhqc`)},
	{"BIKE", regexp.MustCompile(`\bbike\b|\bbike[-_]?l?[135]\b`)},
	{"Classic McEliece", regexp.MustCompile(`mceliece`)},
	{"XMSS", regexp.MustCompile(`xmss`)},
	{"LMS", regexp.MustCompile(`\blms\b|\bhss\b`)},
	{"ElGamal", regexp.MustCompile(`el-?gamal`)},
	{"MQV", regexp.MustCompile(`(^|[^c])mqv`)},
	{"SM2", regexp.MustCompile(`\bsm2`)},
	{"AES", regexp.MustCompile(`aes|rijndael`)},
	{"ChaCha20", regexp.MustCompile(`chacha`)},
	{"XSalsa20", regexp.MustCompile(`xsalsa`)},
	{"3DES", tripleDES},
	{"DES", regexp.MustCompile(`(^|[^a-z0-9])des($|[^a-z0-9])`)},
	{"RC4", regexp.MustCompile(`rc4|arcfour`)},
	{"RC2", regexp.MustCompile(`rc2`)},
	{"Blowfish", regexp.MustCompile(`blowfish`)},
	{"SHA-1", regexp.MustCompile(`sha-?_?1($|[^0-9])|(^|[^a-z0-9])sha($|[^-_a-z0-9])`)},
	{"SHA-2", regexp.MustCompile(`sha-?_?2?[-_]?(224|256|384|512)|\bsha-?2\b`)},
	{"SHA-3", regexp.MustCompile(`sha-?3|shake|keccak`)},
	{"MD5", regexp.MustCompile(`md5`)},
	{"MD4", regexp.MustCompile(`\bmd-?4\b|\bmd4`)},
	{"MD2", regexp.MustCompile(`\bmd-?2\b|\bmd2`)},
	{"BLAKE2", regexp.MustCompile(`blake2`)},
	{"HMAC", regexp.MustCompile(`hmac|\bhs(256|384|512)\b`)},
	{"PBKDF2", regexp.MustCompile(`pbkdf2|pbkdf\b|rfc2898`)},
	{"HKDF", regexp.MustCompile(`hkdf`)},
	{"scrypt", regexp.MustCompile(`scrypt`)},
	{"bcrypt", regexp.MustCompile(`bcrypt`)},
	{"Argon2", regexp.MustCompile(`argon2`)},
	{"TLS", regexp.MustCompile(`tls|ssl`)},
	{"SSH", regexp.MustCompile(`ssh`)},
	{"PGP", regexp.MustCompile(`pgp|gpg`)},
	{"JWT", regexp.MustCompile(`jwt|jws|jwe|jose`)},
}

// Words that have the letters of RSA in them, as in conversationKey. The way
// that they are written tells them from saveRSAKey.
var otherWords = regexp.MustCompile(`[vV]ersa[ltr]|VERSA[LTR]`)

// Says reports if a text, such as "SHA256withRSA", has the name of a method.
func Says(text, method string) bool {
	text = strings.ToLower(otherWords.ReplaceAllString(text, " "))
	if method == "DES" {
		text = tripleDES.ReplaceAllString(text, " triple ")
	}
	for _, one := range spelling {
		if one.method == method {
			return one.form.MatchString(text)
		}
	}
	return Plain(method) != "" && strings.Contains(Plain(text), Plain(method))
}

// curves are other names of the same curve.
var curves = [][]string{{"p-192", "prime192v1", "secp192r1", "nistp192"}, {"p-224", "secp224r1", "nistp224"}, {"p-256", "prime256v1", "secp256r1", "nistp256"},
	{"p-384", "secp384r1", "nistp384"}, {"p-521", "secp521r1", "nistp521"}}

var (
	hashNames  = regexp.MustCompile(`sha-?_?[0-9]*(?:[-_/](?:224|256|384|512))?|md5`)
	curveNames = regexp.MustCompile(`\b(?:secp|sect|prime|brainpoolp|nistp|p-)[0-9]+[a-z]*[0-9]*\b`)
)

// SaysSize reports if a text has a size, a curve or a version of a method.
func SaysSize(text, method, size string) bool {
	text, size = strings.ToLower(text), strings.ToLower(size)
	if !strings.HasPrefix(method, "SHA-") && method != "SLH-DSA" {
		text = hashNames.ReplaceAllString(text, " ") // The 256 of SHA-256 is no size of a key.
	}
	forms := []string{size}
	for _, names := range curves {
		if slices.Contains(names, size) {
			forms = names
		}
	}
	if method == "ECC" {
		found := curveNames.FindAllString(text, -1)
		if len(found) != 0 {
			return slices.ContainsFunc(found, func(name string) bool { return slices.Contains(forms, name) })
		}
		if len(forms) > 1 { // Without another curve, the size alone says which one it is.
			forms = append(slices.Clone(forms), strings.TrimPrefix(forms[0], "p-"))
		}
	}
	return slices.ContainsFunc(forms, func(form string) bool {
		return regexp.MustCompile(`(^|[^0-9.])` + regexp.QuoteMeta(form) + `($|[^0-9.]|\.($|[^0-9]))`).MatchString(text)
	})
}

// Plain keeps the small letters and digits of a name.
func Plain(text string) string {
	return strings.Map(func(letter rune) rune {
		if letter >= 'a' && letter <= 'z' || letter >= '0' && letter <= '9' {
			return letter
		}
		return -1
	}, strings.ToLower(text))
}

// Names are the methods that Says knows.
var Names = func() []string {
	out := make([]string, len(spelling))
	for i, one := range spelling {
		out[i] = one.method
	}
	return out
}()

// The order in which a name is looked at when it has several methods, as in
// SHA256withRSA, which is a signature with RSA.
var first = append([]string{"NTRU Prime", "NTRU", "Classic McEliece"}, strings.Fields("ML-KEM ML-DSA SLH-DSA Falcon FrodoKEM HQC BIKE XMSS LMS Ed25519 Ed448 X25519 X448 RSA ECC DSA DH ElGamal MQV SM2 PBKDF2 HKDF scrypt bcrypt Argon2 3DES AES XSalsa20 ChaCha20 DES RC4 RC2 "+
	"Blowfish HMAC SHA-3 SHA-1 MD5 MD4 MD2 BLAKE2 SHA-2 TLS SSH PGP JWT")...)

// Of gives the method that a name is about, such as RSA for SHA256withRSA. It
// is empty for a name that it does not know.
func Of(text string) string {
	for _, method := range first {
		if Says(text, method) {
			return method
		}
	}
	return ""
}

var (
	bigSizes   = regexp.MustCompile(`(?:^|[^0-9])(512|768|1024|1536|2048|3072|4096|6144|7680|8192|15360|16384)(?:$|[^0-9])`)
	smallSizes = regexp.MustCompile(`(?:^|[^0-9])(128|192|256)(?:$|[^0-9])`)
	hashSizes  = regexp.MustCompile(`(?:^|[^0-9])(224|256|384|512)(?:$|[^0-9])`)
	curveSizes = regexp.MustCompile(`(?:^|[^0-9])(192|224|256|384|521)(?:$|[^0-9])`)
	// The hash of a method, as in RS512 and RSA-OAEP-512.
	hashAfter   = regexp.MustCompile(`(?:\b[rp]s|oaep[-_ ]?|pss[-_ ]?|mgf1[-_ ]?|pkcs1[-_ ]?(?:v?1[._]5[-_ ]?)?)(?:224|256|384|512)\b`)
	tokenCurves = strings.NewReplacer("es256k", "secp256k1", "es256", "p-256", "es384", "p-384", "es512", "p-521")
	newSizes    = regexp.MustCompile(`(?:^|[^0-9])(44|65|87|512|768|1024|128[sf]|192[sf]|256[sf])(?:$|[^0-9a-z])`)
)

// Size gives the size or the curve that a name or a parameter says, in one
// spelling, as in P-256 for secp256r1. It is empty when nothing says it.
func Size(method, text string) string {
	text = strings.ToLower(text)
	switch method {
	case "ECC":
		text = tokenCurves.Replace(text)
		fallthrough
	case "RSA", "DSA", "DH", "ElGamal":
		text = hashAfter.ReplaceAllString(text, " ")
		text = hashNames.ReplaceAllString(text, " ")
	}
	form := bigSizes
	switch method {
	case "ECC":
		for _, names := range curves {
			if slices.ContainsFunc(names, func(name string) bool { return strings.Contains(text, name) }) {
				return strings.ToUpper(names[0])
			}
		}
		if name := curveNames.FindString(text); name != "" {
			return name
		}
		if match := curveSizes.FindStringSubmatch(text); match != nil {
			return match[1]
		}
		return ""
	case "RSA", "DSA", "DH", "ElGamal":
	case "AES":
		form = smallSizes
	case "SHA-2", "SHA-3", "HMAC":
		form = hashSizes
	case "ML-KEM", "ML-DSA", "SLH-DSA":
		form = newSizes
	default:
		return ""
	}
	if match := form.FindStringSubmatch(text); match != nil {
		return match[1]
	}
	return ""
}
