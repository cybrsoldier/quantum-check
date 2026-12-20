// SPDX-License-Identifier: Apache-2.0

package code

import (
	"context"
	"strings"
	"testing"
)

func TestOpenSSLInC(t *testing.T) {
	const rsa = "#include <openssl/rsa.h>\n"
	const evp = "#include <openssl/evp.h>\n"
	checkBound(t, "input.c", []boundCase{
		{"RSA", rsa + "int f(RSA *k, BIGNUM *e) { return RSA_generate_key_ex(k, 2048, e, NULL); }\n", []string{"2 RSA 2048 key_generation at_risk"}},
		{"RSA over lines", rsa + "int f(RSA *k, BIGNUM *e) {\n  return RSA_generate_key_ex(k, /* bits */ 3072, e,\n    NULL);\n}\n", []string{"3 RSA 3072 key_generation at_risk"}},
		{"a size from a macro", rsa + "#define BITS 2048\nint f(void) { return RSA_generate_key_ex(k, BITS, e, NULL); }\n", []string{"3 RSA key_generation at_risk"}},
		{"a number with its type", rsa + "int f(void) { k = EVP_RSA_gen(4096UL); }\n", []string{"2 RSA 4096 key_generation at_risk"}},
		{"signature with an old hash", rsa + "int f(void) { return RSA_sign(NID_sha1, m, n, s, &l, k) && RSA_verify(NID_sha256, m, n, s, l, k); }\n",
			[]string{"2 RSA signature at_risk", "2 SHA-1 signature at_risk", "2 RSA signature at_risk"}},
		{"encryption", rsa + "void f(void) {\n  RSA_public_encrypt(n, a, b, k, RSA_PKCS1_OAEP_PADDING);\n  RSA_private_encrypt(n, a, b, k, RSA_PKCS1_PADDING);\n}\n",
			[]string{"3 RSA unknown at_risk", "4 RSA unknown at_risk"}},
		{"curves", "#include <openssl/ec.h>\nvoid f(void) {\n  EC_KEY *k = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);\n  EC_KEY_generate_key(k);\n  ECDSA_sign(0, d, 32, s, &l, k);\n  ECDH_compute_key(o, 32, p, k, NULL);\n}\n",
			[]string{"3 ECC P-256 unknown at_risk", "4 ECC key_generation at_risk", "5 ECC signature at_risk", "6 ECC key_establishment at_risk"}},
		{"keys by name", evp + "void f(void) {\n  a = EVP_PKEY_Q_keygen(NULL, NULL, \"RSA\", (size_t)2048);\n  a = EVP_PKEY_Q_keygen(NULL, NULL, \"EC\", \"P-384\");\n  a = EVP_PKEY_Q_keygen(NULL, NULL, \"X25519\");\n}\n",
			[]string{"3 RSA key_generation at_risk", "4 ECC P-384 key_generation at_risk", "5 X25519 key_generation at_risk"}},
		{"contexts", evp + "void f(int id) {\n  EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, NULL);\n  EVP_PKEY_CTX_new_from_name(NULL, \"DH\", NULL);\n  EVP_PKEY_CTX_new_id(id, NULL);\n  EVP_PKEY_CTX_new_id(EVP_PKEY_HMAC, NULL);\n  EVP_PKEY_CTX_set_rsa_keygen_bits(c, 3072);\n}\n",
			[]string{"3 Ed25519 signature at_risk", "4 DH key_establishment at_risk", "5 unknown unknown", "7 RSA 3072 key_generation at_risk"}},
		{"new methods", evp + "void f(void) {\n  EVP_PKEY_Q_keygen(NULL, NULL, \"ML-KEM-768\");\n  EVP_PKEY_CTX_new_from_name(NULL, \"ML-DSA-65\", NULL);\n  EVP_PKEY_CTX_new_id(EVP_PKEY_SLH_DSA_SHA2_128S, NULL);\n  EVP_KEM_fetch(NULL, \"X25519MLKEM768\", NULL);\n  EVP_PKEY_Q_keygen(NULL, NULL, \"X25519\");\n}\n",
			[]string{"3 ML-KEM 768 key_establishment unknown", "4 ML-DSA 65 signature unknown", "5 SLH-DSA SHA2-128s signature unknown", "7 X25519 key_generation unknown"}},
		{"hashes", evp + "void f(void) {\n  EVP_DigestInit_ex(c, EVP_md5(), NULL);\n  EVP_get_digestbyname(\"SHA1\");\n  EVP_get_digestbyname(name);\n  MD5(a, n, o);\n  EVP_DigestInit_ex(c, EVP_sha256(), NULL);\n}\n",
			[]string{"3 MD5 unknown unknown", "4 SHA-1 unknown unknown", "6 MD5 unknown unknown"}},
		{"a hash in a MAC or a signature", evp + "#include <openssl/hmac.h>\nvoid f(void) {\n  HMAC(EVP_sha1(), k, n, d, l, o, NULL);\n  HMAC(EVP_sha256(), k, n, d, l, o, NULL);\n  HMAC_Init_ex(c, k, n, EVP_md5(), NULL);\n  EVP_DigestSignInit(c, NULL, EVP_sha1(), NULL, p);\n}\n",
			[]string{"4 SHA-1 mac at_risk", "6 MD5 mac at_risk", "7 signature unknown", "7 SHA-1 signature at_risk"}},
		{"ciphers", evp + "void f(void) { EVP_des_ede3_cbc(); EVP_rc4(); EVP_get_cipherbyname(\"DES-CBC\"); EVP_aes_256_gcm(); }\n",
			[]string{"2 3DES unknown unknown", "2 RC4 unknown unknown", "2 DES unknown unknown"}},
		{"keys that are read", "#include <openssl/pem.h>\nvoid f(BIO *b) {\n  PEM_read_bio_RSAPrivateKey(b, NULL, NULL, NULL);\n  d2i_ECPrivateKey(NULL, &p, n);\n  EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, p, 32);\n}\n",
			[]string{"3 RSA key_loading at_risk", "4 ECC key_loading at_risk", "5 Ed25519 key_loading at_risk"}},
		{"Diffie-Hellman", "#include <openssl/dh.h>\nvoid f(void) { DH_generate_parameters_ex(d, 2048, 2, NULL); DH_new_by_nid(NID_ffdhe3072); DH_compute_key(o, p, d); }\n",
			[]string{"2 DH 2048 key_establishment at_risk", "2 DH 3072 key_establishment at_risk", "2 DH key_establishment at_risk"}},
		{"the headers of wolfSSL for OpenSSL", "#include <wolfssl/openssl/rsa.h>\nint f(void) { return RSA_generate_key_ex(k, 2048, e, 0); }\n", []string{"2 RSA 2048 key_generation at_risk"}},
	})
}

func TestOtherLibrariesInC(t *testing.T) {
	checkBound(t, "input.cpp", []boundCase{
		{"mbedTLS", "#include \"mbedtls/rsa.h\"\n#include <mbedtls/md.h>\nvoid f() {\n  mbedtls_rsa_gen_key(&r, rng, &c, 2048, 65537);\n  mbedtls_ecp_gen_key(MBEDTLS_ECP_DP_SECP384R1, &k, rng, &c);\n  mbedtls_ecdh_setup(&e, MBEDTLS_ECP_DP_CURVE25519);\n  mbedtls_md_hmac(mbedtls_md_info_from_type(MBEDTLS_MD_SHA1), k, n, i, l, o);\n  mbedtls_md_setup(&m, mbedtls_md_info_from_type(MBEDTLS_MD_MD5), 1);\n  mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);\n}\n",
			[]string{"4 RSA 2048 key_generation at_risk", "5 ECC P-384 key_generation at_risk", "6 X25519 key_establishment at_risk", "7 SHA-1 mac at_risk", "8 MD5 mac at_risk"}},
		{"PSA", "#include <psa/crypto.h>\nvoid f() {\n  psa_set_key_type(&a, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));\n  psa_sign_hash(k, PSA_ALG_RSA_PSS(PSA_ALG_SHA_1), h, n, s, m, &l);\n  psa_raw_key_agreement(PSA_ALG_ECDH, k, p, n, o, m, &l);\n  psa_mac_compute(k, PSA_ALG_HMAC(PSA_ALG_SHA_256), i, n, o, m, &l);\n}\n",
			[]string{"3 ECC unknown at_risk", "4 RSA signature at_risk", "4 SHA-1 signature at_risk", "5 ECC key_establishment at_risk"}},
		{"wolfCrypt", "#include <wolfssl/wolfcrypt/rsa.h>\nvoid f() {\n  wc_MakeRsaKey(&k, 2048, 65537, &r);\n  wc_ecc_make_key(&r, 32, &e);\n  wc_HmacSetKey(&h, WC_SHA, k, n);\n  wc_MlKemKey_Init(&m, WC_ML_KEM_768, NULL, 0);\n}\n",
			[]string{"3 RSA 2048 key_generation at_risk", "4 ECC 256 key_generation at_risk", "5 SHA-1 mac at_risk", "6 ML-KEM 768 key_establishment unknown"}},
		{"liboqs", "#include <oqs/oqs.h>\nvoid f() {\n  OQS_KEM_new(OQS_KEM_alg_ml_kem_768);\n  OQS_SIG_new(\"ML-DSA-65\");\n  OQS_SIG_new(OQS_SIG_alg_sphincs_sha2_128f_simple);\n  OQS_KEM_new(name);\n  OQS_SIG_new(OQS_SIG_alg_falcon_512);\n  OQS_KEM_ml_kem_1024_keypair(p, s);\n}\n",
			[]string{"3 ML-KEM 768 key_establishment unknown", "4 ML-DSA 65 signature unknown", "5 SPHINCS+ SHA2-128f signature unknown", "6 unknown unknown", "8 ML-KEM 1024 key_establishment unknown"}},
		{"libsodium", "#include <sodium.h>\nvoid f() { crypto_sign_keypair(p, s); crypto_box_seal(c, m, n, p); crypto_secretbox_easy(c, m, n, o, k); }\n",
			[]string{"2 Ed25519 key_generation at_risk", "2 X25519 key_establishment at_risk"}},
		{"Windows", "#include <windows.h>\n#include <bcrypt.h>\nvoid f() {\n  BCryptOpenAlgorithmProvider(&h, BCRYPT_RSA_ALGORITHM, NULL, 0);\n  BCryptOpenAlgorithmProvider(&h, L\"ECDSA_P256\", NULL, 0);\n  BCryptOpenAlgorithmProvider(&h, BCRYPT_SHA1_ALGORITHM, NULL, BCRYPT_ALG_HANDLE_HMAC_FLAG);\n  BCryptGenerateKeyPair(BCRYPT_ECDH_P384_ALG_HANDLE, &k, 384, 0);\n  NCryptCreatePersistedKey(p, &k, NCRYPT_RSA_ALGORITHM, NULL, 0, 0);\n  BCryptOpenAlgorithmProvider(&h, BCRYPT_MLKEM_ALGORITHM, NULL, 0);\n  BCryptOpenAlgorithmProvider(&h, BCRYPT_AES_ALGORITHM, NULL, 0);\n}\n",
			[]string{"4 RSA unknown at_risk", "5 ECC P-256 signature at_risk", "6 SHA-1 mac at_risk", "7 ECC P-384 key_generation at_risk", "8 RSA key_generation at_risk", "9 ML-KEM key_establishment unknown"}},
		{"the older calls of Windows", "#include <wincrypt.h>\nvoid f() { CryptGenKey(p, AT_SIGNATURE, 0, &k); CryptGenKey(p, CALG_RSA_KEYX, 0, &k); CryptCreateHash(p, CALG_SHA1, 0, 0, &h); CryptDeriveKey(p, CALG_RC4, h, 0, &k); CryptCreateHash(p, CALG_SHA_256, 0, 0, &h); }\n",
			[]string{"2 key_generation unknown", "2 RSA key_generation at_risk", "2 SHA-1 unknown unknown", "2 RC4 unknown unknown"}},
	})
	checkBound(t, "input.m", []boundCase{
		{"Objective-C", "#import <CommonCrypto/CommonDigest.h>\n- (void)sum { CC_MD5(d.bytes, n, o); CCHmac(kCCHmacAlgSHA1, k, n, d, l, o); }\n", []string{"2 MD5 unknown unknown", "2 SHA-1 mac at_risk"}},
		{"another language with this ending", "% RSA_sign(1)\nx = RSA_sign(y');\n", nil},
	})
}

func TestWhatIsNoCallInC(t *testing.T) {
	const rsa = "#include <openssl/rsa.h>\n"
	checkBound(t, "input.cc", []boundCase{
		{"no header", "int f(void) { return RSA_generate_key_ex(k, 2048, e, NULL) + MD5(a, n, o); }\n", nil},
		{"a header of something else", "#include <company/openssl/rsa.h>\nint f(void) { return RSA_generate_key_ex(k, 2048, e, NULL); }\n", nil},
		{"a header of the project can include it", "#include \"common.h\"\nint f(void) { return RSA_generate_key_ex(k, 2048, e, NULL) + MD5_Init(&c); }\n", []string{"2 RSA unknown unknown"}},
		{"comments and text", rsa + "// RSA_sign(1) \\\nRSA_sign(1);\n/* RSA_sign(1);\n RSA_sign(1); */\nconst char *a = \"RSA_sign(1) \\\" RSA_sign(1)\";\nchar q = '\"'; char r = '\\''; int n = 2'048;\nvoid f() { RSA_generate_key_ex(k, 2'048, e, 0); }\n",
			[]string{"8 RSA 2048 key_generation at_risk"}},
		{"a string over lines", rsa + "const char *a = \"x \\\nRSA_sign(1); \\\n y\"; void f() { RSA_generate_key_ex(k, 1024, e, 0); }\n", []string{"4 RSA 1024 key_generation at_risk"}},
		{"raw strings", rsa + "auto a = R\"(RSA_sign(1); \" \\)\"; auto b = u8R\"x(\n)\" RSA_sign(1);\n)x\"; auto c = LR\"(\")\";\nvoid f() { RSA_generate_key_ex(k, 1024, e, 0); }\n", []string{"5 RSA 1024 key_generation at_risk"}},
		{"macros are not followed", rsa + "#define SIGN(x) \\\n  RSA_sign(x)\n#if FOO /* RSA_sign(1)\n RSA_sign(1) */\n#endif\n#pragma message(\"don't\")\n#error don't\nvoid f() { SIGN(1); }\n", nil},
		{"left out", rsa + "#if 0\nRSA_sign(1); don't\n#ifdef A\n#else\n#endif\nRSA_sign(1);\n#else\nvoid f() { RSA_generate_key_ex(k, 1024, e, 0); }\n#endif\nvoid g() { RSA_generate_key_ex(k, 2048, e, 0); }\n",
			[]string{"9 RSA 1024 key_generation at_risk", "11 RSA 2048 key_generation at_risk"}},
		{"members and other namespaces", rsa + "void f() { a.RSA_sign(1); a->RSA_sign(1); other::RSA_sign(1); x = ::RSA_generate_key_ex(k, 2048, e, 0); }\n", []string{"2 RSA 2048 key_generation at_risk"}},
		{"its own function", rsa + "static int RSA_sign(int a);\nstatic RSA *RSA_generate_key(int bits) { return 0; }\nvoid f() { RSA_generate_key(2048); if (x) RSA_sign(NID_sha256); }\n",
			[]string{"4 RSA 2048 key_generation unknown", "4 RSA signature unknown"}},
		{"its own macro", rsa + "#define RSA_generate_key my_key\nvoid f() { RSA_generate_key(2048); }\n", []string{"3 RSA 2048 key_generation unknown"}},
		{"no declaration", rsa + "int f() {\n  if (a) RSA_sign(0); else RSA_sign(0);\n  (void)RSA_sign(0);\n  x * RSA_size(k);\n  return a * RSA_sign(0);\nend: RSA_sign(0);\n}\n",
			[]string{"3 RSA signature at_risk", "3 RSA signature at_risk", "4 RSA signature at_risk", "6 RSA signature at_risk", "7 RSA signature at_risk"}},
	})
}

// Files that end too early, and odd characters, must not stop the reader.
func TestOddCSources(t *testing.T) {
	for _, source := range []string{
		"", "#", "#include", "#include <", "#include <openssl/rsa.h", "#include \"", "#define", "#define RSA_sign", "#if 0", "#if 0\n#", "#if 0\n\"",
		"R\"", "R\"(", "R\"abc(x)abc", "\"\\", "'\\", "\\", "\\\r\n", "1'", "1'a", "#if 0\n/*", "//\\", "/*", "#define A \\", "#define A \"\\", "\xef\xbb\xbf#include <openssl/rsa.h>\nint x = RSA_sign(",
	} {
		if _, _, gap := boundedSource(context.Background(), "c")([]byte("#include <openssl/rsa.h>\n"+source), 10); gap != "" {
			t.Errorf("%q: %s", source, gap)
		}
		if _, _, gap := boundedSource(context.Background(), "c")([]byte(source), 10); gap != "" {
			t.Errorf("%q: %s", source, gap)
		}
	}
	found, _, _ := boundedSource(context.Background(), "c")([]byte("\xef\xbb\xbf#include <openssl/rsa.h>\nint x = RSA_generate_key(2048);"), 10)
	if len(found) != 1 || found[0].Bits != 2048 {
		t.Errorf("a mark before the first line: %+v", found)
	}
}

func TestCCommentsAndNames(t *testing.T) {
	source := []byte("#define A 1 // one\n#include <x.h> /* two */\nint a; // three \\\nfour\nchar b = '/'; /* five */\n")
	var got []string
	sourceMaskComments(context.Background(), source, "c", func(start, end int) { got = append(got, string(source[start:end])) })
	if want := "// one|/* two */|// three \\\nfour|/* five */"; strings.Join(got, "|") != want {
		t.Errorf("%q", got)
	}
	for name := range cCalls {
		if len(name) >= longestName {
			t.Errorf("%s is too long", name)
		}
	}
}
