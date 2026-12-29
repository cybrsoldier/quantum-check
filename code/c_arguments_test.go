// SPDX-License-Identifier: Apache-2.0

package code

import (
	"strings"
	"testing"
)

func TestArgumentsOfMbedTLSAndMonocypher(t *testing.T) {
	checkLines(t, "mbedtls/ecdsa.h", []cLine{
		{`mbedtls_ecdsa_write_signature_det(&c, hash, 20, sig, &n, MBEDTLS_MD_SHA1)`, "ECC signature at_risk, SHA-1 signature at_risk"},
		{`mbedtls_ecdsa_write_signature_det(&c, hash, 32, sig, &n, MBEDTLS_MD_SHA256)`, "ECC signature at_risk"},
		{`mbedtls_ecdsa_write_signature_restartable(&c, MBEDTLS_MD_SHA1, hash, 20, sig, &n, r, 0, 0)`, "ECC signature at_risk, SHA-1 signature at_risk"},
	})
	checkLines(t, "monocypher.h", []cLine{
		{`crypto_aead_init_ietf(&c, k, nonce)`, "ChaCha20-Poly1305 encryption unknown"},
		{`crypto_aead_init_djb(&c, k, nonce)`, "ChaCha20-Poly1305 encryption unknown"},
		{`crypto_aead_init_x(&c, k, nonce)`, "XChaCha20-Poly1305 encryption unknown"},
		{`crypto_aead_lock(a, m, k, nonce, 0, 0, p, 9)`, "XChaCha20-Poly1305 encryption unknown"},
	})
	checkLines(t, "linux/crypto.h", []cLine{
		{`crypto_alloc_sig("mldsa65", 0, 0)`, "ML-DSA 65 signature unknown"},
		{`crypto_alloc_sig("ecdsa-nist-p384", 0, 0)`, "ECC P-384 signature at_risk"},
		{`crypto_alloc_sig("other", 0, 0)`, "signature unknown"},
	})
}

func TestModesOfTheKernel(t *testing.T) {
	for text, want := range map[string][3]string{
		"xts(aes)": {"AES", "", "XTS"}, "cbc(aes)": {"AES", "cbc", ""}, "cts(cbc(aes))": {"AES", "cbc", ""}, "gcm(aes)": {"AES", "gcm", ""}, "lrw(aes)": {"AES", "", ""},
	} {
		rules := kernelRules(text)
		if len(rules) != 1 || [3]string{rules[0].algorithm, rules[0].mode, rules[0].variant} != want {
			t.Errorf("%s gives %+v, want %q", text, rules, want)
		}
	}
}

// Other projects have headers with the names of those of NSS and Apple.
func TestHeadersWithTheNameOfALibrary(t *testing.T) {
	const context, digest = "void f(void) {\n\tSSLCreateContext(a, b, c);\n}\n", "void f(void) {\n\tHASH_Create(HASH_AlgSHA1);\n}\n"
	for _, one := range []struct{ name, source, want string }{
		{"PAM", "#include <security/pam_appl.h>\n" + context, ""},
		{"users of Linux", "#include <nss.h>\nenum nss_status _nss_own_getpwnam_r(void) { return NSS_STATUS_SUCCESS; }\n" + digest, ""},
		{"Apple", "#include <Security/Security.h>\n" + context, "3 TLS key_establishment unknown"},
		{"Apple, one part", "#include <Security/SecureTransport.h>\n" + context, "3 TLS key_establishment unknown"},
		{"NSS", "#include <nss.h>\n" + digest, "3 SHA-1 unknown unknown"},
		{"NSS in its folder", "#include <nss/nss.h>\n" + digest, "3 SHA-1 unknown unknown"},
	} {
		if got := strings.Join(found(t, "input.c", one.source), ", "); got != one.want {
			t.Errorf("%s gives %q, want %q", one.name, got, one.want)
		}
	}
}

func TestKeysAndClassesInCPP(t *testing.T) {
	const botan, using = "#include <botan/pk_algs.h>\n", "#include <cryptopp/rsa.h>\nusing namespace CryptoPP;\n"
	const made = "2 ECC P-256 key_generation at_risk"
	checkBound(t, "input.cpp", []boundCase{
		{"a key by the name of its method", botan + "void f() { auto k = Botan::create_ec_private_key(\"ECDSA\", Botan::EC_Group::from_name(\"secp256r1\"), rng); }\n", []string{made}},
		{"a key in a pointer", botan + "void f() { auto k = std::make_unique<Botan::ECDSA_PrivateKey>(rng, Botan::EC_Group(\"secp256r1\")); }\n", []string{made}},
		{"a group of a variable", botan + "void f() { auto k = Botan::create_ec_private_key(\"ECDSA\", group, rng); }\n", []string{"2 ECC key_generation at_risk"}},
		{"a group alone", botan + "void f() { auto g = Botan::EC_Group::from_name(\"secp256r1\"); }\n", []string{"2 ECC P-256 unknown at_risk"}},

		{"own classes", using + "namespace app {\nclass DH { public: DH(int); };\nstruct Tiger final { int stripes; };\nstruct Keys : Base { };\nvoid f() { DH handler(3); Tiger t; }\n}\n", nil},
		{"those of the library", using + "class Other { };\nvoid f() { SHA1 h; }\n", []string{"4 SHA-1 unknown unknown"}},
		{"named in full", using + "class SHA1 { };\nvoid f() { CryptoPP::SHA1 h; SHA1 own; }\n", []string{"4 SHA-1 unknown unknown"}},
		{"only said to be there", "#include <cryptopp/rsa.h>\nnamespace CryptoPP { class SHA1; }\nusing namespace CryptoPP;\nvoid f() { SHA1 h; }\n", []string{"4 SHA-1 unknown unknown"}},
	})
}
