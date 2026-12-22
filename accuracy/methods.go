// SPDX-License-Identifier: Apache-2.0

package main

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
	{"ECC", regexp.MustCompile(`ecdsa|ecdh|\bec\b|\becc\b|elliptic|\bp-?(192|224|256|384|521)\b|secp\d|prime256|nistp|brainpool|\bes(256|384|512)\b|ecies|ecmqv`)},
	{"DSA", regexp.MustCompile(`(^|[^a-z-]|with)dsa|ssh-dss`)},
	{"DH", regexp.MustCompile(`diffie|\bdh\b|(^|[^c])dhe($|[^a-z])|(^|[^c])dh_|ffdhe|modp`)},
	{"Ed25519", regexp.MustCompile(`ed25519|eddsa`)},
	{"Ed448", regexp.MustCompile(`ed448|eddsa`)},
	{"X25519", regexp.MustCompile(`x25519|curve25519|\bxdh\b`)},
	{"X448", regexp.MustCompile(`x448|curve448|\bxdh\b`)},
	{"ML-KEM", regexp.MustCompile(`ml-?_?kem|kyber`)},
	{"ML-DSA", regexp.MustCompile(`ml-?_?dsa|dilithium`)},
	{"SLH-DSA", regexp.MustCompile(`slh-?_?dsa|sphincs`)},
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

// says reports if a text, such as "SHA256withRSA", has the name of a method.
func says(text, method string) bool {
	text = strings.ToLower(text)
	if method == "DES" {
		text = tripleDES.ReplaceAllString(text, " triple ")
	}
	for _, one := range spelling {
		if one.method == method {
			return one.form.MatchString(text)
		}
	}
	return plain(method) != "" && strings.Contains(plain(text), plain(method))
}

// curves are other names of the same curve.
var curves = [][]string{{"p-192", "prime192v1", "secp192r1", "nistp192"}, {"p-224", "secp224r1", "nistp224"}, {"p-256", "prime256v1", "secp256r1", "nistp256"},
	{"p-384", "secp384r1", "nistp384"}, {"p-521", "secp521r1", "nistp521"}}

var (
	hashNames  = regexp.MustCompile(`sha-?_?[0-9]*(?:[-_/](?:224|256|384|512))?|md5`)
	curveNames = regexp.MustCompile(`\b(?:secp|sect|prime|brainpoolp|nistp|p-)[0-9]+[a-z]*[0-9]*\b`)
)

// saysSize reports if a text has a size, a curve or a version of a method.
func saysSize(text, method, size string) bool {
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

func plain(text string) string {
	return strings.Map(func(letter rune) rune {
		if letter >= 'a' && letter <= 'z' || letter >= '0' && letter <= '9' {
			return letter
		}
		return -1
	}, strings.ToLower(text))
}
