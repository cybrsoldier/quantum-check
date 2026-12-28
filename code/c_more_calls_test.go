// SPDX-License-Identifier: Apache-2.0

package code

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"
)

// cLine is one call in C, and what it gives without the number of its line. An
// empty text means that nothing is found.
type cLine struct{ call, want string }

// checkLines puts each call into a file of its own, after the headers.
func checkLines(t *testing.T, headers string, lines []cLine) {
	t.Helper()
	start := ""
	for header := range strings.FieldsSeq(headers) {
		start += "#include <" + header + ">\n"
	}
	for _, line := range lines {
		var got []string
		for _, one := range found(t, "input.c", start+"int f(int n) {\n\treturn "+line.call+";\n}\n") {
			_, one, _ = strings.Cut(one, " ")
			got = append(got, one)
		}
		slices.Sort(got)
		if text := strings.Join(got, ", "); text != line.want {
			t.Errorf("%s\n got  %s\n want %s", line.call, text, line.want)
		}
	}
}

func TestWholeOpenSSL(t *testing.T) {
	checkLines(t, "openssl/evp.h openssl/ssl.h", []cLine{
		{`EVP_PKEY_CTX_set_group_name(c, "P-384")`, "ECC P-384 key_establishment at_risk"},
		{`EVP_PKEY_CTX_set_group_name(c, "ffdhe3072")`, "DH 3072 key_establishment at_risk"},
		{`EVP_PKEY_CTX_set_group_name(c, "MLKEM768")`, "ML-KEM 768 key_establishment unknown"},
		{`EVP_PKEY_CTX_set_group_name(c, name)`, "key_establishment unknown"},
		{`EVP_PKEY_CTX_ctrl_str(c, "rsa_keygen_bits", "3072")`, "RSA 3072 key_generation at_risk"},
		{`EVP_PKEY_CTX_ctrl_str(c, "ec_paramgen_curve", "P-256")`, "ECC P-256 unknown at_risk"},
		{`EVP_PKEY_CTX_ctrl_str(c, "rsa_padding_mode", "oaep")`, "RSA unknown at_risk"},
		{`EVP_PKEY_CTX_ctrl_str(c, "rsa_pss_saltlen", "32")`, ""},
		{`EVP_PKEY_CTX_ctrl_str(c, name, value)`, ""},
		{`OSSL_PARAM_construct_utf8_string("group", "P-521", 0)`, "ECC P-521 unknown at_risk"},
		{`OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, "ffdhe2048", 0)`, "DH 2048 key_establishment at_risk"},
		{`OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, "SHA1", 0)`, "SHA-1 key_derivation at_risk"},
		{`OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_CIPHER, "AES-128-CBC", 0)`, "AES 128 encryption unknown"},
		{`OSSL_PARAM_construct_utf8_string("name", "P-521", 0)`, ""},
		{`OSSL_PARAM_BLD_push_utf8_string(b, "group", "prime256v1", 0)`, "ECC P-256 unknown at_risk"},
		{`EVP_PKEY_set_type(k, EVP_PKEY_RSA)`, "RSA unknown at_risk"},
		{`EVP_PKEY_set1_RSA(k, r)`, "RSA key_loading at_risk"},
		{`EVP_PKEY_assign_EC_KEY(k, r)`, "ECC key_loading at_risk"},
		{`EVP_PKEY_keygen(c, &k)`, "key_generation unknown"},
		{`EVP_PKEY_fromdata(c, &k, EVP_PKEY_KEYPAIR, p)`, "key_loading unknown"},
		{`EVP_KEYMGMT_fetch(NULL, "RSA", NULL)`, "RSA unknown at_risk"},
		{`EVP_PKEY_CTX_set_dh_nid(c, NID_ffdhe4096)`, "DH 4096 key_establishment at_risk"},
		{`PEM_read_bio_DHparams(b, NULL, NULL, NULL)`, "DH key_loading at_risk"},
		{`SSL_CTX_set_dh_auto(c, 1)`, "DH key_establishment at_risk"},
		{`SSL_CTX_set_tmp_ecdh(c, k)`, "ECC key_establishment at_risk"},
		{`SRP_create_verifier(u, p, &s, &v, n, g)`, "DH SRP key_establishment at_risk"},
		{`SSL_CTX_set_dh_auto(c, 0)`, ""},
		{`EVP_Q_mac(NULL, "HMAC", NULL, "SHA1", NULL, k, n, d, m, o, s, &l)`, "SHA-1 mac at_risk"},
		{`EVP_Q_mac(NULL, "HMAC", NULL, "SHA256", NULL, k, n, d, m, o, s, &l)`, "HMAC-SHA-256 mac unknown"},
		{`RSA_X931_generate_key_ex(r, 2048, e, NULL)`, "RSA 2048 key_generation at_risk"},
		{`RSA_padding_check_PKCS1_OAEP(t, l, f, m, n, p, q)`, "RSA unknown at_risk"},
		{`X509_REQ_sign_ctx(x, c)`, "signature unknown"},
		{`PKCS12_create(p, n, k, c, a, 0, 0, 0, 0, 0)`, "encryption unknown"},
		{`EVP_BytesToKey(c, m, s, d, n, 1, k, i)`, "PBKDF1 key_derivation unknown"},
		{`EVP_PKEY_CTX_set_tls1_prf_md(c, EVP_md5_sha1())`, "MD5 unknown unknown, TLS PRF key_derivation unknown"},
		{`EVP_KDF_fetch(NULL, "TLS1-PRF", NULL)`, "TLS PRF key_derivation unknown"},
		{`EVP_KDF_fetch(NULL, "SSHKDF", NULL)`, "SSH KDF key_derivation unknown"},
		{`EVP_PKEY_CTX_new_id(EVP_PKEY_TLS1_PRF, NULL)`, "TLS PRF key_derivation unknown"},
		{`BF_set_key(k, 16, d)`, "Blowfish unknown unknown"},
		{`AES_wrap_key(k, NULL, o, i, 24)`, "AES key_wrap unknown"},
		{`EVP_get_digestbynid(NID_sha1)`, "SHA-1 unknown unknown"},
		{`EVP_get_cipherbynid(NID_aes_256_cbc)`, "AES 256 encryption unknown"},
		{`EVP_DigestInit_ex(c, md, NULL)`, "hash unknown"},
		{`EVP_DigestInit_ex(c, NULL, NULL)`, ""},
		{`EVP_DigestInit_ex(c, get(3), NULL)`, ""},
		{`EVP_EncryptInit_ex(c, s->cipher, NULL, k, i)`, "encryption unknown"},
		{`EVP_EncryptInit_ex(c, NULL, NULL, k, i)`, ""},
		// BoringSSL.
		{`EVP_aead_aes_256_gcm_siv()`, "AES 256 encryption unknown"},
		{`ED25519_sign(o, m, n, k)`, "Ed25519 signature at_risk"},
		{`X25519(o, k, p)`, "X25519 key_establishment at_risk"},
		{`RSA_sign_pss_mgf1(r, &l, o, m, d, n, md, md, 32)`, "RSA signature at_risk"},
		{`MLKEM768_generate_key(p, s, &k)`, "ML-KEM 768 key_generation unknown"},
		// Steps after a choice and names of nothing.
		{`SSL_connect(s)`, ""},
		{`EVP_PKEY_free(k)`, ""},
		{`EVP_PKEY_get0_RSA(k)`, ""},
	})
}

func TestWholeMbedTLS(t *testing.T) {
	checkLines(t, "mbedtls/ecp.h psa/crypto.h", []cLine{
		{`mbedtls_ecp_group_load(&g, MBEDTLS_ECP_DP_SECP256R1)`, "ECC P-256 unknown at_risk"},
		{`mbedtls_ecp_read_key(MBEDTLS_ECP_DP_CURVE25519, &k, b, 32)`, "X25519 key_loading at_risk"},
		{`mbedtls_ecjpake_setup(&c, MBEDTLS_ECJPAKE_CLIENT, MBEDTLS_MD_SHA256, MBEDTLS_ECP_DP_SECP256R1, s, n)`, "ECC P-256 key_establishment at_risk"},
		{`mbedtls_rsa_import(&r, n, p, q, d, e)`, "RSA key_loading at_risk"},
		{`mbedtls_dhm_parse_dhm(&d, b, n)`, "DH key_establishment at_risk"},
		{`mbedtls_x509write_crt_set_md_alg(&c, MBEDTLS_MD_SHA1)`, "SHA-1 signature at_risk"},
		{`mbedtls_x509write_crt_set_md_alg(&c, MBEDTLS_MD_SHA256)`, "SHA-256 hash unknown"},
		{`mbedtls_sha3(MBEDTLS_SHA3_256, i, n, o, 32)`, "SHA3-256 hash unknown"},
		{`mbedtls_cipher_info_from_values(MBEDTLS_CIPHER_ID_AES, 128, MBEDTLS_MODE_CBC)`, "AES 128 encryption unknown"},
		{`mbedtls_cipher_info_from_values(MBEDTLS_CIPHER_ID_3DES, 192, MBEDTLS_MODE_CBC)`, "3DES unknown unknown"},
		{`mbedtls_cipher_info_from_values(id, bits, mode)`, "encryption unknown"},
		{`mbedtls_ssl_ticket_setup(&t, r, &c, MBEDTLS_CIPHER_AES_256_GCM, 60)`, "AES 256 encryption unknown"},
		{`mbedtls_ssl_tls_prf(t, s, n, l, r, m, o, k)`, "TLS PRF key_derivation unknown"},
		{`psa_generate_key(&a, &k)`, "key_generation unknown"},
		{`psa_key_agreement(k, p, n, PSA_ALG_ECDH, &a, &o)`, "ECC key_establishment at_risk"},
		{`psa_aead_encrypt_setup(&o, k, PSA_ALG_GCM)`, "encryption unknown"},
		{`psa_hash_compare(PSA_ALG_SHA_1, i, n, h, l)`, "SHA-1 unknown unknown"},
		{`mbedtls_ecp_group_free(&g)`, ""},
	})
}

func TestWholeWolfSSL(t *testing.T) {
	checkLines(t, "wolfssl/ssl.h wolfssl/wolfcrypt/rsa.h", []cLine{
		{`wc_RsaPublicEncrypt_ex(i, n, o, m, &k, &r, WC_RSA_OAEP_PAD, h, g, l, s)`, "RSA unknown at_risk"},
		{`wc_ecc_set_curve(&k, 32, ECC_SECP256R1)`, "ECC P-256 unknown at_risk"},
		{`wc_DhSetNamedKey(&d, WC_FFDHE_2048)`, "DH 2048 key_loading at_risk"},
		{`wc_KyberKey_Init(KYBER768, &k, NULL, 0)`, "Kyber 768 key_establishment unknown"},
		{`wc_Hash(WC_HASH_TYPE_SHA, i, n, o, m)`, "SHA-1 unknown unknown"},
		{`wc_SignatureGenerate(WC_HASH_TYPE_SHA256, WC_SIGNATURE_TYPE_ECC, d, n, s, &l, k, m, r)`, "ECC signature at_risk"},
		{`wolfSSL_UseKeyShare(s, WOLFSSL_ECC_X25519)`, "X25519 key_establishment at_risk"},
		{`wolfSSL_UseKeyShare(s, WOLFSSL_ML_KEM_768)`, "ML-KEM 768 key_establishment unknown"},
		{`wolfSSL_CTX_SetTmpDH_file(c, f, t)`, "DH key_establishment at_risk"},
		{`wolfSSL_EVP_PKEY_keygen(c, &k)`, "key_generation unknown"},
		{`wolfSSL_RSA_generate_key_ex(r, 2048, e, NULL)`, "RSA 2048 key_generation at_risk"},
		{`wolfSSL_CTX_free(c)`, ""},
	})
}

func TestWholeGnuTLS(t *testing.T) {
	checkLines(t, "gnutls/abstract.h", []cLine{
		{`gnutls_privkey_sign_data2(k, GNUTLS_SIGN_RSA_PSS_SHA256, 0, &d, &s)`, "RSA signature at_risk"},
		{`gnutls_privkey_sign_data2(k, GNUTLS_SIGN_ECDSA_SHA1, 0, &d, &s)`, "ECC signature at_risk, SHA-1 signature at_risk"},
		{`gnutls_privkey_sign_data2(k, algo, 0, &d, &s)`, "signature unknown"},
		{`gnutls_x509_crt_sign2(c, i, k, GNUTLS_DIG_SHA1, 0)`, "SHA-1 signature at_risk, signature unknown"},
		{`gnutls_x509_privkey_generate(k, GNUTLS_PK_EC, GNUTLS_CURVE_TO_BITS(GNUTLS_ECC_CURVE_SECP256R1), 0)`, "ECC P-256 key_generation at_risk"},
		{`gnutls_dh_params_generate2(d, 2048)`, "DH 2048 key_establishment at_risk"},
		{`gnutls_fingerprint(GNUTLS_DIG_SHA1, &d, r, &n)`, "SHA-1 unknown unknown"},
		{`gnutls_prf_rfc5705(s, n, l, m, c, o, b)`, "key_derivation unknown"},
		{`gnutls_privkey_import_x509(k, x, 0)`, "key_loading unknown"},
		{`gnutls_strerror(e)`, ""},
	})
}

func TestWholeLibgcrypt(t *testing.T) {
	checkLines(t, "gcrypt.h", []cLine{
		{`gcry_sexp_build(&s, NULL, "(genkey (rsa (nbits 4:3072)))")`, "RSA 3072 key_generation at_risk"},
		{`gcry_sexp_build(&s, NULL, "(genkey (ecc (curve \"NIST P-256\")))")`, "ECC P-256 key_generation at_risk"},
		{`gcry_sexp_build(&s, NULL, "(genkey (ecc (curve Ed25519)(flags eddsa)))")`, "Ed25519 key_generation at_risk"},
		{`gcry_sexp_build(&s, NULL, "(genkey (rsa " "(nbits 4:4096)))")`, "RSA 4096 key_generation at_risk"},
		{`gcry_sexp_build(&s, NULL, "(genkey (rsa (nbits %d)))", n)`, "RSA key_generation at_risk"},
		{`gcry_sexp_build(&s, NULL, "(public-key (dsa (p%m)(q%m)(g%m)(y%m)))", p, q, g, y)`, "DSA key_loading at_risk"},
		{`gcry_sexp_build(&s, NULL, "(data (flags pss) (hash sha256 %b))", n, h)`, ""},
		{`gcry_kem_encap(GCRY_KEM_MLKEM768, p, n, c, m, s, l, NULL, 0)`, "ML-KEM 768 key_establishment unknown"},
		{`gcry_kem_keypair(GCRY_KEM_RAW_X25519, p, n, s, m)`, "X25519 key_generation at_risk"},
		{`gcry_md_enable(h, GCRY_MD_MD5)`, "MD5 unknown unknown"},
		{`gcry_mpi_ec_new(&c, NULL, "secp256k1")`, "ECC secp256k1 unknown at_risk"},
		{`gcry_sexp_release(s)`, ""},
	})
}

func TestWholeSSHInC(t *testing.T) {
	checkLines(t, "libssh/libssh.h", []cLine{
		{`ssh_pki_generate(SSH_KEYTYPE_RSA, 3072, &k)`, "RSA 3072 key_generation at_risk"},
		{`ssh_pki_generate(SSH_KEYTYPE_ED25519, 0, &k)`, "Ed25519 key_generation at_risk"},
		{`ssh_pki_generate(SSH_KEYTYPE_ECDSA_P384, 0, &k)`, "ECC P-384 key_generation at_risk"},
		{`ssh_pki_generate(type, 0, &k)`, "key_generation unknown"},
		{`ssh_userauth_try_publickey(s, NULL, k)`, "signature unknown"},
		{`ssh_get_publickey_hash(k, SSH_PUBLICKEY_HASH_SHA1, &h, &n)`, "SHA-1 unknown unknown"},
		{`ssh_get_publickey_hash(k, SSH_PUBLICKEY_HASH_SHA256, &h, &n)`, "SHA-256 hash unknown"},
		{`ssh_disconnect(s)`, ""},
	})
	checkLines(t, "libssh2.h", []cLine{
		{`libssh2_hostkey_hash(s, LIBSSH2_HOSTKEY_HASH_MD5)`, "MD5 unknown unknown"},
		{`libssh2_agent_sign(a, i, &s, &n, d, m, t, l)`, "signature unknown"},
	})
	checkLines(t, "sshkey.h", []cLine{
		{`sshkey_generate(KEY_ECDSA, 256, &k)`, "ECC P-256 key_generation at_risk"},
		{`sshkey_fingerprint(k, SSH_DIGEST_SHA256, 0)`, "SHA-256 hash unknown"},
		{`ssh_digest_memory(SSH_DIGEST_MD5, d, n, o, m)`, "MD5 unknown unknown"},
		{`sshkey_certify(k, c, a, NULL, NULL)`, "signature unknown"},
	})
}

func TestWholeSystemsInC(t *testing.T) {
	checkLines(t, "windows.h bcrypt.h wincrypt.h", []cLine{
		{`BCryptGenerateSymmetricKey(BCRYPT_AES_GCM_ALG_HANDLE, &k, NULL, 0, s, 32, 0)`, "AES encryption unknown"},
		{`BCryptGenerateSymmetricKey(alg, &k, NULL, 0, s, 32, 0)`, "encryption unknown"},
		{`CryptSignHashW(h, AT_SIGNATURE, NULL, 0, s, &n)`, "signature unknown"},
		{`CryptHashCertificate(0, CALG_SHA1, 0, b, n, h, &m)`, "SHA-1 unknown unknown"},
		{`BCryptCloseAlgorithmProvider(a, 0)`, ""},
	})
	checkLines(t, "Security/Security.h CommonCrypto/CommonCrypto.h", []cLine{
		{`CCCryptorCreateWithMode(kCCEncrypt, kCCModeCTR, kCCAlgorithmAES, ccNoPadding, i, k, kCCKeySizeAES256, NULL, 0, 0, 0, &c)`, "AES 256 encryption unknown"},
		{`CCCryptorCreateWithMode(kCCEncrypt, kCCModeCBC, kCCAlgorithm3DES, ccNoPadding, i, k, 24, NULL, 0, 0, 0, &c)`, "3DES unknown unknown"},
		{`SecKeyCreateSignature(k, kSecKeyAlgorithmECDSASignatureMessageX962SHA256, d, &e)`, "ECC signature at_risk"},
		{`SecKeyCreateSignature(k, algorithm, d, &e)`, "signature unknown"},
		{`SecKeyRawSign(k, kSecPaddingPKCS1SHA1, d, n, s, &m)`, "RSA signature at_risk, SHA-1 signature at_risk"},
		{`SecKeyEncrypt(k, kSecPaddingOAEP, d, n, s, &m)`, "RSA unknown at_risk"},
		{`SecItemCopyMatching(q, &r)`, ""},
	})
	checkBound(t, "input.m", []boundCase{
		{"the kind of a key in a list", "#import <Security/Security.h>\nvoid f(void) {\n\tNSDictionary *a = @{ (id)kSecAttrKeyType: (id)kSecAttrKeyTypeRSA, (id)kSecAttrKeySizeInBits: @2048 };\n\tSecKeyCreateRandomKey((__bridge CFDictionaryRef)a, &e);\n}\n",
			[]string{"4 RSA 2048 key_generation at_risk"}},
		{"a kind in another function", "#import <Security/Security.h>\nvoid g(void) {\n\tid a = (id)kSecAttrKeyTypeRSA;\n}\nvoid f(CFDictionaryRef a) {\n\tSecKeyCreateRandomKey(a, &e);\n}\n",
			[]string{"6 key_generation unknown"}},
		{"two kinds", "#import <Security/Security.h>\nvoid f(BOOL old) {\n\tid t = old ? (id)kSecAttrKeyTypeRSA : (id)kSecAttrKeyTypeECSECPrimeRandom;\n\tSecKeyCreateRandomKey(make(t), &e);\n}\n",
			[]string{"4 key_generation unknown"}},
	})
	checkLines(t, "crypto/hash.h crypto/skcipher.h", []cLine{
		{`crypto_alloc_shash("sha1", 0, 0)`, "SHA-1 unknown unknown"},
		{`crypto_alloc_shash("hmac(sha256)", 0, 0)`, "HMAC-SHA-256 mac unknown"},
		{`crypto_alloc_skcipher("cbc(des3_ede)", 0, 0)`, "3DES unknown unknown"},
		{`crypto_alloc_skcipher("ecb(arc4)", 0, 0)`, "RC4 unknown unknown"},
		{`crypto_alloc_aead("gcm(aes)", 0, 0)`, "AES encryption unknown"},
		{`crypto_alloc_akcipher("pkcs1pad(rsa,sha1)", 0, 0)`, "RSA unknown at_risk, SHA-1 signature at_risk"},
		{`crypto_alloc_kpp("ecdh-nist-p256", 0, 0)`, "ECC P-256 key_establishment at_risk"},
		{`crypto_alloc_aead("authenc(hmac(sha256),cbc(aes))", 0, 0)`, "AES encryption unknown, HMAC-SHA-256 mac unknown"},
		{`crypto_alloc_shash(name, 0, 0)`, "hash unknown"},
		{`crypto_alloc_shash("crc32c", 0, 0)`, ""},
	})
}

func TestDevicesInC(t *testing.T) {
	const head = "#include \"pkcs11.h\"\n"
	checkBound(t, "input.c", []boundCase{
		{"a mechanism in the line before", head + "int f(void) {\n\tCK_MECHANISM m = { CKM_RSA_PKCS_KEY_PAIR_GEN, NULL_PTR, 0 };\n\tp11->C_GenerateKeyPair(s, &m, a, 1, b, 1, &x, &y);\n}\n",
			[]string{"4 RSA key_generation at_risk"}},
		{"a mechanism that is set", head + "int f(void) {\n\tCK_MECHANISM m;\n\tm.mechanism = CKM_SHA1_RSA_PKCS;\n\tC_SignInit(s, &m, k);\n\tm.mechanism = CKM_AES_CBC_PAD;\n\tC_EncryptInit(s, &m, k);\n}\n",
			[]string{"5 RSA signature at_risk", "5 SHA-1 signature at_risk", "7 AES encryption unknown"}},
		{"through a pointer", head + "int f(CK_MECHANISM *m) {\n\tm->mechanism = CKM_ECDSA;\n\treturn (*list).C_SignInit(s, m, k);\n}\n",
			[]string{"4 ECC signature at_risk"}},
		{"one of two", head + "int f(int old) {\n\tCK_MECHANISM m = { 0 };\n\tif (old) m.mechanism = CKM_DES3_CBC;\n\telse m.mechanism = CKM_AES_GCM;\n\tC_EncryptInit(s, &m, k);\n}\n",
			[]string{"6 3DES unknown unknown", "6 AES encryption unknown"}},
		{"a mechanism from the caller", head + "int f(CK_MECHANISM *m) {\n\treturn C_SignInit(s, m, k);\n}\n", []string{"3 signature unknown"}},
		{"a mechanism in another function", head + "void g(void) {\n\tCK_MECHANISM m = { CKM_RSA_PKCS, NULL, 0 };\n}\nint f(CK_MECHANISM m) {\n\treturn C_SignInit(s, &m, k);\n}\n",
			[]string{"6 signature unknown"}},
		{"derives", head + "int f(void) {\n\tCK_MECHANISM m = { CKM_ECDH1_DERIVE, &p, sizeof p };\n\tC_DeriveKey(s, &m, b, a, 1, &k);\n}\n",
			[]string{"4 ECC key_establishment at_risk"}},
		{"a new method", head + "int f(void) {\n\tCK_MECHANISM m = { CKM_ML_KEM_KEY_PAIR_GEN, NULL, 0 };\n\tC_GenerateKeyPair(s, &m, a, 1, b, 1, &x, &y);\n}\n",
			[]string{"4 ML-KEM key_generation unknown"}},
		{"a function of the project", "int C_SignInit(int s);\nint f(int s) {\n\treturn C_SignInit(s);\n}\n", nil},
	})
	for name, want := range map[string]string{
		"CKM_RSA_X_509": "RSA", "CKM_SHA256_RSA_PKCS_PSS": "RSA", "CKM_DSA_SHA1": "DSA SHA-1", "CKM_EC_EDWARDS_KEY_PAIR_GEN": "ECC", "CKM_EDDSA": "ECC", "CKM_DH_PKCS_DERIVE": "DH",
		"CKM_X9_42_DH_KEY_PAIR_GEN": "DH", "CKM_HASH_ML_DSA_SHA256": "ML-DSA", "CKM_AES_CMAC": "CMAC", "CKM_AES_KEY_WRAP_PAD": "AES", "CKM_DES_CBC": "DES", "CKM_DES2_KEY_GEN": "3DES", "CKM_RC4": "RC4",
		"CKM_CHACHA20_POLY1305": "ChaCha20-Poly1305", "CKM_SHA_1": "SHA-1", "CKM_SHA_1_HMAC": "SHA-1", "CKM_SHA256": "SHA-256", "CKM_SHA3_256": "SHA3-256", "CKM_SHA256_HMAC": "HMAC-SHA-256", "CKM_MD5": "MD5",
		"CKM_PKCS5_PBKD2": "PBKDF2", "CKM_HKDF_DERIVE": "HKDF", "CKM_TLS12_MASTER_KEY_DERIVE": "TLS PRF", "CKM_VENDOR_DEFINED": "", "RSA": "",
	} {
		var got []string
		for _, rule := range mechanismRules(name, "unknown") {
			got = append(got, rule.algorithm)
		}
		if text := strings.Join(got, " "); text != want {
			t.Errorf("%s: %q, want %q", name, text, want)
		}
	}
	checkLines(t, "nss/pk11pub.h", []cLine{
		{`PK11_GenerateKeyPair(s, CKM_EC_KEY_PAIR_GEN, p, &k, 0, 0, c)`, "ECC key_generation at_risk"},
		{`PK11_HashBuf(SEC_OID_SHA1, o, i, n)`, "SHA-1 unknown unknown"},
		{`SGN_NewContext(SEC_OID_PKCS1_SHA1_WITH_RSA_ENCRYPTION, k)`, "RSA signature at_risk, SHA-1 signature at_risk"},
		{`PK11_FreeSymKey(k)`, ""},
	})
}

func TestSmallLibrariesInC(t *testing.T) {
	checkLines(t, "secp256k1.h uECC.h tinycrypt/sha256.h bearssl.h s2n.h jwt.h monocypher.h", []cLine{
		{`secp256k1_ecdsa_sign(c, &s, m, k, NULL, NULL)`, "ECC secp256k1 signature at_risk"},
		{`uECC_make_key(p, k, uECC_secp256r1())`, "ECC P-256 key_generation at_risk"},
		{`tc_sha256_init(&s)`, "SHA-256 hash unknown"},
		{`br_sha1_init(&c)`, "SHA-1 unknown unknown"},
		{`s2n_connection_new(S2N_CLIENT)`, "TLS key_establishment unknown"},
		{`jwt_set_alg(j, JWT_ALG_RS256, k, n)`, "RSA signature at_risk"},
		{`jwt_set_alg(j, JWT_ALG_HS256, k, n)`, "HMAC-SHA-256 mac unknown"},
		{`crypto_x25519(s, k, p)`, "X25519 key_establishment at_risk"},
	})
	checkLines(t, "stdio.h", []cLine{
		{`tc_sha256_init(&s)`, ""}, {`tls_client()`, ""}, {`crypt(k, s)`, ""}, {`br_sha1_init(&c)`, ""}, {`gcry_md_enable(h, GCRY_MD_MD5)`, ""},
	})
}

// A very long function must not make the check slow, because a call looks back
// through its function for the method.
func TestLongFunctionsInC(t *testing.T) {
	for _, tc := range []struct{ head, line string }{
		{"#include <openssl/evp.h>\nvoid f() {\n", "md = x ? EVP_sha256() : EVP_sha1(); EVP_DigestInit_ex(c, md, NULL);\n"},
		{"#include <pkcs11.h>\nvoid f() {\n", "CK_MECHANISM m = {CKM_RSA_PKCS, NULL, 0}; C_SignInit(s, &m, k);\n"},
		{"#include <pk11pub.h>\nvoid f() {\n", "PK11_CreateContextBySymKey(mech, CKA_ENCRYPT, k, p);\n"},
		{"#include <gcrypt.h>\nvoid f() { gcry_sexp_build(&s, 0, ", `"(genkey (rsa (nbits 4:2048)))" `},
		{"#include <cryptopp/aes.h>\n", "CBC_Mode<"},
		{"#include <botan/rsa.h>\nusing A = Botan::RSA_PrivateKey;\n", "A k(rng, 2048); auto s = Botan::PK_Signer(k, rng, \"PSS(SHA-256)\");\n"},
	} {
		started := time.Now()
		_, _, gap := boundedSource(context.Background(), "c")([]byte(tc.head+strings.Repeat(tc.line, 10000)), 50)
		if took := time.Since(started); took > timeFactor*20*time.Second {
			t.Errorf("%q took %s", tc.line, took)
		}
		if gap != "" {
			t.Errorf("%q: %s", tc.line, gap)
		}
	}
}
