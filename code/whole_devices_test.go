// SPDX-License-Identifier: Apache-2.0

package code

import (
	"strings"
	"testing"
	"time"
)

// A security key gets its method in a list that is filled before the call. Only
// what the same method gives counts, and of two lines the later one, unless they
// are in two branches.
func TestMethodOfSecurityKeys(t *testing.T) {
	const head = "#include \"pkcs11.h\"\n"
	rsa, ecc := " RSA signature at_risk", " ECC signature at_risk"
	checkBound(t, "input.cpp", []boundCase{
		{"methods of a class", head + "class Token {\n  void a() {\n    CK_MECHANISM mech = { CKM_RSA_PKCS, 0, 0 };\n    C_SignInit(s, &mech, key);\n  }\n  void b(CK_MECHANISM mech) {\n    C_SignInit(s, &mech, key);\n  }\n};\n",
			[]string{"5" + rsa, "8 signature unknown"}},
		{"a value of the file", head + "static CK_MECHANISM fixed = { CKM_RSA_PKCS, 0, 0 };\nint a() {\n  if (x) {\n    b();\n  }\n  return C_SignInit(s, &fixed, key);\n}\n",
			[]string{"7" + rsa}},
		{"branches", head + "int a(int kind) {\n  CK_MECHANISM mech;\n  if (kind == 1) {\n    mech.mechanism = CKM_RSA_PKCS;\n  } else if (kind == 2) {\n    mech.mechanism = CKM_ECDSA;\n  }\n  C_SignInit(s, &mech, key);\n}\n",
			[]string{"9" + rsa, "9" + ecc}},
		{"cases", head + "int a(int kind) {\n  CK_MECHANISM mech;\n  switch (kind) {\n  case 1: mech.mechanism = CKM_RSA_PKCS; break;\n  default: mech.mechanism = CKM_ECDSA;\n  }\n  C_SignInit(s, &mech, key);\n}\n",
			[]string{"8" + ecc, "8" + rsa}},
		{"another branch between them", head + "int a() {\n  CK_MECHANISM mech;\n  mech.mechanism = CKM_RSA_PKCS;\n  if (b()) { c(); } else { d(); }\n  if (e()) f(); else g();\n  mech.mechanism = CKM_ECDSA;\n  C_SignInit(s, &mech, key);\n}\n",
			[]string{"8" + ecc}},
		{"the call is in the branch", head + "int a() {\n  CK_MECHANISM mech;\n  if (b()) {\n    mech.mechanism = CKM_RSA_PKCS;\n  } else {\n    mech.mechanism = CKM_ECDSA;\n    C_SignInit(s, &mech, key);\n  }\n}\n",
			[]string{"8" + ecc}},
		{"a key and then a signature", head + "int a() {\n  CK_MECHANISM mech = { CKM_RSA_PKCS_KEY_PAIR_GEN, 0, 0 };\n  C_GenerateKeyPair(s, &mech, a, 1, b, 1, &p, &q);\n  if (x) mech.mechanism = CKM_ECDSA;\n  else mech.mechanism = CKM_RSA_PKCS;\n  C_SignInit(s, &mech, key);\n}\n",
			[]string{"4 RSA key_generation at_risk", "7" + ecc, "7" + rsa}},
	})
	checkBound(t, "input.m", []boundCase{
		{"methods of Apple", "#import <Security/Security.h>\n@implementation A\n- (void)one {\n  NSDictionary *a = @{ (id)kSecAttrKeyType: (id)kSecAttrKeyTypeRSA, (id)kSecAttrKeySizeInBits: [NSNumber numberWithInt:2048] };\n  SecKeyCreateRandomKey((__bridge CFDictionaryRef)a, &e);\n}\n- (void)two:(id)a {\n  SecKeyCreateRandomKey((__bridge CFDictionaryRef)a, &e);\n}\n@end\n",
			[]string{"5 RSA 2048 key_generation at_risk", "8 key_generation unknown"}},
	})
}

func TestPlacesOfMethods(t *testing.T) {
	checkLines(t, "pk11pub.h cryptohi.h", []cLine{
		{`SEC_SignData(&r, b, n, key, SEC_OID_PKCS1_SHA256_WITH_RSA_ENCRYPTION)`, "RSA signature at_risk"},
		{`SEC_DerSignData(a, &r, b, n, key, SEC_OID_ANSIX962_ECDSA_SHA256_SIGNATURE)`, "ECC signature at_risk"},
		{`VFY_CreateContext(key, sig, SEC_OID_ANSIX9_DSA_SIGNATURE, cx)`, "DSA signature at_risk"},
		{`SEC_SignData(&r, b, n, key, tag)`, "signature unknown"},
		{`PK11_WrapPrivKey(slot, w, k, CKM_AES_CBC_PAD, p, d, cx)`, "AES key_wrap unknown"},
		{`PK11_UnwrapSymKey(w, CKM_AES_KEY_WRAP, p, d, CKM_AES_GCM, CKA_DECRYPT, 16)`, "AES key_wrap unknown"},
	})
	checkLines(t, "psa/crypto.h mbedtls/md.h mbedtls/ssl_ticket.h", []cLine{
		{`psa_encapsulate(key, PSA_ALG_ML_KEM, a, b, c)`, "ML-KEM key_establishment unknown"},
		{`psa_encapsulate(key, PSA_ALG_ECIES_SEC1, a, b, c)`, "ECC key_establishment at_risk"},
		{`psa_sign_message(key, PSA_ALG_ML_DSA, m, n, s, t, &u)`, "ML-DSA signature unknown"},
		{`psa_sign_message(key, PSA_ALG_DETERMINISTIC_HASH_ML_DSA(PSA_ALG_SHA_256), m, n, s, t, &u)`, "ML-DSA signature unknown"},
		{`psa_mac_compute(key, algorithm, a, b, c, d, &e)`, "mac unknown"},
		{`psa_hash_compute(algorithm, a, b, c, d, &e)`, "hash unknown"},
		{`psa_set_key_algorithm(&attributes, algorithm)`, ""},
		{`mbedtls_md_init_ctx(&ctx, mbedtls_md_info_from_type(MBEDTLS_MD_SHA256))`, "SHA-256 hash unknown"},
		{`mbedtls_md_init_ctx(&ctx, info)`, "hash unknown"},
		{`mbedtls_ssl_ticket_setup(&t, PSA_ALG_GCM, PSA_KEY_TYPE_AES, 256, 60)`, "AES 256 encryption unknown"},
		{`mbedtls_ssl_ticket_setup(&t, algorithm, kind, 256, 60)`, "encryption unknown"},
	})
	checkLines(t, "openssl/rsa.h uECC.h", []cLine{
		{`RSA_encrypt(rsa, &n, out, size, in, count, RSA_PKCS1_OAEP_PADDING)`, "RSA unknown at_risk"},
		{`uECC_valid_public_key(pub, uECC_secp256r1())`, "ECC P-256 key_loading at_risk"},
	})
	checkLines(t, "windows.h wincrypt.h", []cLine{
		{`CryptHashToBeSigned(0, X509_ASN_ENCODING, a, b, c, &d)`, "hash unknown"},
		{`CryptHashCertificate(0, CALG_SHA1, 0, a, b, c, &d)`, "SHA-1 unknown unknown"},
	})
	checkLines(t, "linux/crypto.h crypto/kpp.h", []cLine{
		{`crypto_alloc_kpp("ffdhe2048(dh)", 0, 0)`, "DH 2048 key_establishment at_risk"},
		{`crypto_alloc_skcipher("cts(cbc(aes))", 0, 0)`, "AES encryption unknown"},
		{`crypto_alloc_skcipher("rfc3686(ctr(aes))", 0, 0)`, "AES encryption unknown"},
		{`crypto_alloc_skcipher("adiantum(xchacha12,aes)", 0, 0)`, "encryption unknown"},
		{`crypto_alloc_shash("blake2b-256", 0, 0)`, "BLAKE2b hash unknown"},
		{`crypto_alloc_kpp(name, 0, 0)`, "key_establishment unknown"},
		{`crypto_alloc_akcipher(name, 0, 0)`, "unknown unknown"},
		{`crypto_alloc_sig(name, 0, 0)`, "signature unknown"},
	})
}

func TestClassesOverBotan(t *testing.T) {
	checkBound(t, "input.cpp", []boundCase{
		{"no object is made", "#include <botan/rsa.h>\nclass A final : public Botan::RSA_PrivateKey { int x; };\nstruct B : Other, Botan::SHA_256 { };\n", nil},
		{"an object", "#include <botan/rsa.h>\nvoid f() {\n  ::Botan::RSA_PrivateKey k(rng, 3072);\n  auto h = Botan::SHA_256{};\n  a.Botan::RSA_PrivateKey(1);\n}\n",
			[]string{"3 RSA 3072 key_generation at_risk", "4 SHA-256 hash unknown"}},
		{"Poco", "#include <Poco/Crypto/EVPPKey.h>\nvoid f() {\n  Poco::Crypto::EVPPKey a(\"prime256v1\");\n  Poco::Crypto::EVPPKey b(certificate);\n}\n",
			[]string{"3 ECC P-256 key_generation at_risk", "4 key_loading unknown"}},
	})
}

// Files that repeat a namespace, a short name or a method many times are read
// in a time that grows with their size only.
func TestManyNamesAreQuick(t *testing.T) {
	names, short := strings.Builder{}, strings.Builder{}
	names.WriteString("#include <botan/rsa.h>\n")
	short.WriteString("#include <botan/rsa.h>\nusing A = Botan::RSA_PrivateKey;\n")
	for range 4000 {
		names.WriteString("namespace Botan { class A { void f() { RSA_PrivateKey k(rng, 2048); } }; }\n")
		short.WriteString("using A = A::A;\n")
	}
	methods := "#include \"pkcs11.h\"\nclass A {\n" + strings.Repeat(" void f(CK_MECHANISM m) { if (x) { a(); } else { b(); } C_SignInit(s, &m, key); }\n", 4000) + "};\n"
	for name, text := range map[string]string{"a namespace": names.String(), "a short name": short.String(), "a method": methods} {
		start := time.Now()
		found(t, "input.cpp", text)
		if took := time.Since(start); took > timeFactor*20*time.Second { // It takes far less than one, also on a slow computer.
			t.Errorf("%s: %s", name, took)
		}
	}
}

func TestPatternsAndNewNames(t *testing.T) {
	checkBound(t, "input.rs", []boundCase{
		{"a pattern is no call", "use rustls_pki_types::PrivateKeyDer;\nuse pgp::KeyType;\nfn f(k: PrivateKeyDer) {\n    match k {\n        PrivateKeyDer::Pkcs1(_) => 1,\n        PrivateKeyDer::Sec1(a) => 2,\n        PrivateKeyDer::Pkcs8(a) if a.ok() => 3,\n    };\n    if let KeyType::Rsa(n) = kind { g(n) }\n    matches!(k, PrivateKeyDer::Sec1(_));\n}\n", nil},
		{"a call", "use rustls_pki_types::PrivateKeyDer;\nuse pgp::KeyType;\nfn f() {\n    let a = PrivateKeyDer::Pkcs1(der);\n    let b = KeyType::Rsa(2048);\n    let c = KeyType::Rsa(2048) == kind;\n}\n",
			[]string{"4 RSA key_loading at_risk", "5 RSA 2048 key_generation at_risk", "6 RSA 2048 key_generation at_risk"}},
		{"one entry", "use openssl::hash::{hash, Hasher, MessageDigest};\nuse openssl::pkey::PKey;\nfn f() {\n    hash(MessageDigest::sha256(), d);\n    Hasher::new(MessageDigest::sha1());\n    Hasher::new(digest);\n    PKey::ec_gen(\"prime256v1\");\n    PKey::ec_gen(name);\n}\n",
			[]string{"5 SHA-1 unknown unknown", "7 ECC P-256 key_generation at_risk", "8 ECC key_generation at_risk", "4 SHA-256 hash unknown", "6 hash unknown"}},
		{"keys of josekit", "use josekit::jwk::Jwk;\nuse josekit::jwk::alg::{ec::EcCurve, ed::EdCurve};\nfn f() {\n    Jwk::generate_ec_key(EcCurve::P384);\n    Jwk::generate_ed_key(EdCurve::Ed25519);\n    Jwk::generate_ec_key(curve);\n}\n",
			[]string{"4 ECC P-384 key_generation at_risk", "5 Ed25519 key_generation at_risk", "6 ECC key_generation at_risk"}},
		{"a method in a variable", "use jsonwebtoken::crypto;\nfn f() {\n    crypto::sign(m, &k, header.alg);\n    crypto::sign(m, &k, kind);\n}\n", []string{"3 signature unknown", "4 signature unknown"}},
	})
	checkNames(t, "input.rs", []boundCase{
		{"another name", "use jsonwebtoken::Algorithm as Kind;\nfn f() {\n    let a = Kind::ES256;\n    let b = Other::ES256;\n}\n", []string{"3 ECC P-256 signature"}},
	})
	checkBound(t, "input.go", []boundCase{
		{"the method is inside", "package a\n\nimport (\n\t\"github.com/go-acme/lego/v4/certcrypto\"\n\t\"github.com/miekg/pkcs11\"\n\t\"github.com/tink-crypto/tink-go/v2/keyset\"\n\t\"github.com/tink-crypto/tink-go/v2/signature\"\n)\n\nfunc f() {\n\tkeyset.NewHandle(signature.ECDSAP256KeyTemplate())\n\tkeyset.NewHandle(template)\n\tcertcrypto.GeneratePrivateKey(certcrypto.EC384)\n\tcertcrypto.GeneratePrivateKey(kind)\n\tpkcs11.NewMechanism(pkcs11.CKM_AES_GCM, nil)\n\tpkcs11.NewMechanism(kind, nil)\n}\n",
			[]string{"11 ECC P-256 key_generation at_risk", "13 ECC P-384 key_generation at_risk", "15 AES encryption unknown", "12 key_generation unknown", "14 key_generation unknown"}},
	})
}

// A file can use AES as well. That says nothing about a key with two parts.
func TestKeyBesideAnotherMethod(t *testing.T) {
	const head = "import java.security.*; import java.security.spec.*; import javax.crypto.*;\nclass A {\n"
	checkBound(t, "Input.java", []boundCase{
		{"AES", head + "void f(byte[] b, String name) {\nCipher c = Cipher.getInstance(\"AES/GCM/NoPadding\");\nuse(name, new X509EncodedKeySpec(b));\n}\n}\n",
			[]string{"4 AES encryption unknown", "5 key_loading unknown"}},
		{"RSA", head + "void f(byte[] b, String name) {\nKeyFactory c = KeyFactory.getInstance(\"RSA\");\nuse(c, new X509EncodedKeySpec(b));\n}\n}\n",
			[]string{"4 RSA key_loading at_risk"}},
	})
}
