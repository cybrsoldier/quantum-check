// SPDX-License-Identifier: Apache-2.0

package code

import (
	"slices"
	"strconv"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

// C and C++ are read as one language. A header says nothing about which of the
// two it is for, and the libraries and the calls are the same.

const (
	loadedKey    = "classical key loaded in supported source syntax"
	methodOfKey  = "the key decides the method of this call, and the call does not show it"
	methodOfData = "the key it reads decides the method, and the call does not show it"
)

// The libraries whose calls are known, by what their headers start with. The
// headers that wolfSSL has for OpenSSL offer the names of OpenSSL.
var cHeaders = []struct{ header, library string }{
	{"openssl/", "openssl"}, {"wolfssl/openssl/", "openssl"},
	{"cnioboringssl.h", "openssl"}, {"cnioboringssl_", "openssl"}, {"ccryptoboringssl.h", "openssl"}, {"ccryptoboringssl_", "openssl"}, // The copies of BoringSSL in Swift packages.
	{"wolfssl/wolfcrypt/", "wolfcrypt"},
	{"mbedtls/", "mbedtls"}, {"psa/", "mbedtls"},
	{"sodium.h", "sodium"}, {"sodium/", "sodium"},
	{"oqs/", "oqs"},
	{"hss.h", "hash-sigs"}, {"hss_verify.h", "hash-sigs"}, {"hss_verify_inc.h", "hash-sigs"}, {"hss_sign_inc.h", "hash-sigs"}, // LMS and HSS by Cisco.
	{"xmss.h", "xmss-reference"}, // The code beside RFC 8391.
	{"bcrypt.h", "windows"}, {"ncrypt.h", "windows"}, {"wincrypt.h", "windows"}, {"windows.h", "windows"},
	{"dpapi.h", "windows"}, {"wintrust.h", "windows"}, {"softpub.h", "windows"}, {"cryptuiapi.h", "windows"},
	{"schannel.h", schannel}, {"schnlsp.h", schannel}, // The TLS of Windows. They bring wincrypt.h too.
	{"commoncrypto/", "apple"},
	{"gcrypt.h", "gcrypt"}, {"gnutls/", "gnutls"}, {"nettle/", "nettle"},
	{"argon2.h", "argon2"}, {"blake3.h", "blake3"},
	{"wolfssl/ssl.h", "wolfssl"},
	{"qc3cci.h", "ibmi"},                               // The cryptographic services of IBM i.
	{"sshkey.h", "openssh"}, {"authfile.h", "openssh"}, // The key functions of OpenSSH, in its own code.
	{"libssh/", "libssh"}, {"libssh2.h", "libssh2"},
	{"pkcs11-helper-1.0/", "pkcs11-helper"},
}

// nettleKeys says which headers of Nettle have the functions that start with a
// word, where a project can have its own, such as rsa_encrypt. Some of them
// include another one.
var nettleKeys = map[string][]string{"rsa": {"rsa"}, "dsa": {"dsa", "ecdsa", "gostdsa"}, "ecdsa": {"ecdsa", "gostdsa"}, "gostdsa": {"gostdsa"},
	"ed25519": {"eddsa"}, "ed448": {"eddsa"}, "curve25519": {"curve25519"}, "curve448": {"curve448"}, "slh": {"slh"}}

// nettleHeader gives nettle rsa for nettle/rsa.h, and the library for others.
func nettleHeader(header string) string {
	name, inside := strings.CutPrefix(strings.ToLower(strings.ReplaceAll(header, "\\", "/")), "nettle/")
	if name, _, _ = strings.Cut(strings.TrimSuffix(name, ".h"), "-"); inside && name != "" { // Also dsa-compat.h and slh-dsa.h.
		return "nettle " + name
	}
	return cLibrary(header)
}

// cLibrary gives the library of a header, or nothing. Windows does not tell
// capitals from small letters.
func cLibrary(header string) string {
	header = strings.ToLower(strings.ReplaceAll(header, "\\", "/"))
	for _, known := range cHeaders {
		if strings.HasSuffix(known.header, ".h") && header == known.header ||
			strings.HasSuffix(known.header, "/") && strings.HasPrefix(header, known.header) ||
			strings.HasSuffix(known.header, "_") && strings.HasPrefix(header, known.header) ||
			known.library == "ibmi" && strings.HasSuffix(header, "/qc3cci") {
			return known.library
		}
	}
	if qtHeader(header) {
		return "qt"
	}
	return ""
}

// A cCall is a function of a library. read says what more its arguments give,
// and place says which argument that is:
//
//	size     a key size in bits
//	bytes    a key size in bytes
//	curve    an elliptic curve, as in NID_secp384r1 or "P-384"
//	key      the kind of a key, as in EVP_PKEY_RSA or "X25519"
//	keygen   the same, with a size or a curve right after it
//	hash     a hash, which is a finding when it is an old one
//	keyed    the same in a hash that can also be a MAC, as the last argument says
//	signing  a hash in a signature whose method comes from the key
//	padding  the padding of RSA
//	cipher   a cipher, which is a finding when it is an old one
//	new      a new method, as in OQS_KEM_alg_ml_kem_768 or "ML-KEM-768"
//	cng      an algorithm of Windows, as in BCRYPT_RSA_ALGORITHM or L"RSA"
//	capi     an algorithm of the older calls of Windows, as in CALG_RSA_SIGN
//	psa      an algorithm of the PSA interface, as in PSA_ALG_ECDH
//	other    a MAC or a key derivation, as in "HKDF" or GCRY_KDF_SCRYPT
//	gcipher  a cipher with its mode right after it, as in libgcrypt
//	cipherkey  a cipher with the key and its size after it
//	short    1 for the shorter hash, such as SHA-224 and not SHA-256
//	package  what a connection of Windows uses, as in UNISP_NAME for TLS
type cCall struct {
	library string
	rule    sourceRule
	read    string
	place   int
}

var (
	cRSAKey        = atRisk("RSA", "", "key_generation", jsKeyGeneration)
	cRSASigns      = atRisk("RSA", "", "signature", jsRSASignature)
	cRSAEncrypts   = atRisk("RSA", "", "unknown", classicalEncryption)
	cRSA           = atRisk("RSA", "", "unknown", classicalRSA)
	cCurveKey      = atRisk("ECC", "", "key_generation", jsKeyGeneration)
	cCurveKnown    = atRisk("ECC", "", "unknown", classicalCurve)
	cCurveSigns    = atRisk("ECC", "", "signature", classicalSignature)
	cCurveAgrees   = atRisk("ECC", "", "key_establishment", classicalAgreement)
	cDSAKey        = atRisk("DSA", "", "key_generation", jsKeyGeneration)
	cDSASigns      = atRisk("DSA", "", "signature", classicalSignature)
	cEdKey         = atRisk("Ed25519", "", "key_generation", jsKeyGeneration)
	cEdSigns       = atRisk("Ed25519", "", "signature", classicalSignature)
	cEd448Key      = atRisk("ECC", "ed448", "key_generation", jsKeyGeneration)
	cEd448Signs    = atRisk("ECC", "ed448", "signature", classicalSignature)
	cX25519Key     = atRisk("X25519", "", "key_generation", jsKeyGeneration)
	cX25519Agrees  = atRisk("X25519", "", "key_establishment", classicalAgreement)
	cX448Key       = atRisk("ECC", "x448", "key_generation", jsKeyGeneration)
	cX448Agrees    = atRisk("ECC", "x448", "key_establishment", classicalAgreement)
	cKeyLoads      = sourceRule{purpose: engine.KeyLoading}
	cKeyMade       = sourceRule{purpose: "key_generation"}
	cMAC           = sourceRule{purpose: "mac"}
	cKeySigns      = sourceRule{purpose: "signature", result: engine.Unknown, reason: methodOfKey}
	cKeyAgrees     = sourceRule{purpose: "key_establishment", result: engine.Unknown, reason: methodOfKey}
	cKeyEncrypts   = sourceRule{purpose: "unknown", result: engine.Unknown, reason: methodOfKey}
	cKeyMadeAs     = sourceRule{purpose: "key_generation", result: engine.Unknown, reason: methodOfKey}
	cKeyReads      = sourceRule{purpose: engine.KeyLoading, result: engine.Unknown, reason: methodOfData}
	cKeyedMAC      = sourceRule{purpose: "mac", result: engine.Unknown, reason: methodOfKey}
	cFromArguments = sourceRule{}
)

// The functions that this reader knows. Each name is in the headers of its
// library. One that a header makes with a macro is known by its name too.
var cCalls = func() map[string]cCall {
	calls := map[string]cCall{}
	add := func(library, names string, rule sourceRule, read string, place int) {
		for _, name := range strings.Fields(names) {
			calls[name] = cCall{library, rule, read, place}
		}
	}

	openssl := func(names string, rule sourceRule, read string, place int) { add("openssl", names, rule, read, place) }
	openssl("RSA_generate_key EVP_RSA_gen", cRSAKey, "size", 0)
	openssl("RSA_generate_key_ex RSA_generate_multi_prime_key EVP_PKEY_CTX_set_rsa_keygen_bits", cRSAKey, "size", 1)
	openssl("RSA_sign RSA_verify", cRSASigns.padded(paddingPKCS1), "hash", 0)
	openssl("RSA_sign_ASN1_OCTET_STRING RSA_verify_ASN1_OCTET_STRING", cRSASigns.padded(paddingPKCS1), "", 0)
	openssl("RSA_padding_add_PKCS1_PSS RSA_padding_add_PKCS1_PSS_mgf1 RSA_verify_PKCS1_PSS RSA_verify_PKCS1_PSS_mgf1",
		cRSASigns.padded(paddingPSS), "", 0)
	openssl("RSA_padding_add_PKCS1_OAEP RSA_padding_add_PKCS1_OAEP_mgf1", cRSAEncrypts.padded(paddingOAEP), "", 0)
	openssl("RSA_public_encrypt RSA_private_decrypt", cRSAEncrypts, "padding", 4)
	openssl("RSA_private_encrypt RSA_public_decrypt", cRSA, "padding", 4)
	openssl("EVP_PKEY_CTX_set_rsa_padding", cRSA, "padding", 1)
	openssl("DSA_generate_key", cDSAKey, "", 0)
	openssl("DSA_generate_parameters", cDSAKey, "size", 0)
	openssl("DSA_generate_parameters_ex EVP_PKEY_CTX_set_dsa_paramgen_bits", cDSAKey, "size", 1)
	openssl("DSA_sign DSA_do_sign DSA_verify DSA_do_verify", cDSASigns, "", 0)
	openssl("DH_generate_key DH_compute_key DH_compute_key_padded", diffieHellman(0), "", 0)
	openssl("SSL_CTX_set_tmp_dh SSL_set_tmp_dh", diffieHellman(0), "", 0)
	openssl("DH_generate_parameters", diffieHellman(0), "size", 0)
	openssl("DH_generate_parameters_ex EVP_PKEY_CTX_set_dh_paramgen_prime_len", diffieHellman(0), "size", 1)
	openssl("DH_get_1024_160", diffieHellman(1024), "", 0)
	openssl("DH_get_2048_224 DH_get_2048_256", diffieHellman(2048), "", 0)
	openssl("DH_new_by_nid", diffieHellman(0), "group", 0)
	openssl("EC_KEY_new_by_curve_name EC_GROUP_new_by_curve_name", cCurveKnown, "curve", 0)
	openssl("EC_KEY_new_by_curve_name_ex EC_GROUP_new_by_curve_name_ex", cCurveKnown, "curve", 2)
	openssl("EC_KEY_generate_key", cCurveKey, "", 0)
	openssl("EVP_EC_gen", cCurveKey, "curve", 0)
	openssl("EVP_PKEY_CTX_set_ec_paramgen_curve_nid", cCurveKnown, "curve", 1)
	openssl("ECDSA_sign ECDSA_sign_ex ECDSA_do_sign ECDSA_do_sign_ex ECDSA_verify ECDSA_do_verify", cCurveSigns, "", 0)
	openssl("ECDH_compute_key", cCurveAgrees, "", 0)
	openssl("EVP_PKEY_Q_keygen", cKeyMade, "keygen", 2)
	openssl("EVP_PKEY_CTX_new_id", cFromArguments, "key", 0)
	openssl("EVP_PKEY_CTX_new_from_name", cFromArguments, "key", 1)
	openssl("EVP_PKEY_new_raw_private_key EVP_PKEY_new_raw_public_key", cKeyLoads, "key", 0)
	openssl("EVP_PKEY_new_raw_private_key_ex EVP_PKEY_new_raw_public_key_ex", cKeyLoads, "key", 1)
	openssl("EVP_KEM_fetch EVP_SIGNATURE_fetch", cFromArguments, "new", 1)
	openssl("EVP_PKEY_sign_init EVP_PKEY_sign_init_ex EVP_PKEY_verify_init EVP_PKEY_verify_init_ex EVP_SignFinal EVP_VerifyFinal", cKeySigns, "", 0)
	openssl("EVP_PKEY_encrypt_init EVP_PKEY_encrypt_init_ex EVP_PKEY_decrypt_init EVP_PKEY_decrypt_init_ex", cKeyEncrypts, "", 0)
	openssl("EVP_SealInit EVP_OpenInit", cRSAEncrypts, "", 0)
	openssl("EVP_PKEY_derive_init", cKeyAgrees, "derives", 0)
	openssl("EVP_DigestSignInit EVP_DigestSignInit_ex EVP_DigestVerifyInit EVP_DigestVerifyInit_ex", cKeySigns, "signing", 2)
	openssl("MD5 MD5_Init EVP_md5 EVP_md5_sha1", hashRule("MD5"), "", 0)
	openssl("SHA1 SHA1_Init EVP_sha1", hashRule("SHA-1"), "", 0)
	openssl("EVP_get_digestbyname", cFromArguments, "hash", 0)
	openssl("EVP_MD_fetch EVP_Q_digest", cFromArguments, "hash", 1)
	openssl("HMAC", cMAC, "hash", 0)
	openssl("HMAC_Init HMAC_Init_ex", cMAC, "hash", 3)
	openssl("DES_set_key DES_set_key_checked DES_set_key_unchecked DES_key_sched DES_ecb_encrypt DES_cbc_encrypt DES_ncbc_encrypt "+
		"EVP_des_cbc EVP_des_ecb EVP_des_ofb EVP_des_cfb1 EVP_des_cfb8 EVP_des_cfb64 EVP_desx_cbc", weakCipher("DES"), "", 0)
	openssl("DES_ecb3_encrypt DES_ede3_cbc_encrypt DES_ede3_cfb64_encrypt DES_ede3_ofb64_encrypt EVP_des_ede3 EVP_des_ede3_cbc "+
		"EVP_des_ede3_ecb EVP_des_ede3_ofb EVP_des_ede3_cfb1 EVP_des_ede3_cfb8 EVP_des_ede3_cfb64 EVP_des_ede3_wrap", weakCipher("3DES"), "", 0)
	openssl("RC4 RC4_set_key EVP_rc4 EVP_rc4_40 EVP_rc4_hmac_md5", weakCipher("RC4"), "", 0)
	openssl("EVP_get_cipherbyname", cFromArguments, "cipher", 0)
	openssl("EVP_CIPHER_fetch", cFromArguments, "cipher", 1)
	for kind, names := range map[string]string{"RSA": "RSAPrivateKey RSAPublicKey RSA_PUBKEY",
		"DSA": "DSAPrivateKey DSA_PUBKEY", "EC": "ECPrivateKey EC_PUBKEY"} {
		for _, name := range strings.Fields(names) {
			openssl("PEM_read_"+name+" PEM_read_bio_"+name+" d2i_"+name, cKey(kind, engine.KeyLoading)[0], "", 0)
		}
	}

	mbed := func(names string, rule sourceRule, read string, place int) { add("mbedtls", names, rule, read, place) }
	mbed("mbedtls_rsa_gen_key", cRSAKey, "size", 3)
	mbed("mbedtls_rsa_pkcs1_sign", cRSASigns, "hash", 3)
	mbed("mbedtls_rsa_pkcs1_verify", cRSASigns, "hash", 1)
	mbed("mbedtls_rsa_rsassa_pkcs1_v15_sign", cRSASigns.padded(paddingPKCS1), "hash", 3)
	mbed("mbedtls_rsa_rsassa_pkcs1_v15_verify", cRSASigns.padded(paddingPKCS1), "hash", 1)
	mbed("mbedtls_rsa_rsassa_pss_sign mbedtls_rsa_rsassa_pss_sign_ext", cRSASigns.padded(paddingPSS), "hash", 3)
	mbed("mbedtls_rsa_rsassa_pss_verify mbedtls_rsa_rsassa_pss_verify_ext", cRSASigns.padded(paddingPSS), "hash", 1)
	mbed("mbedtls_rsa_pkcs1_encrypt mbedtls_rsa_pkcs1_decrypt", cRSAEncrypts, "", 0)
	mbed("mbedtls_rsa_rsaes_pkcs1_v15_encrypt mbedtls_rsa_rsaes_pkcs1_v15_decrypt", cRSAEncrypts.padded(paddingPKCS1), "", 0)
	mbed("mbedtls_rsa_rsaes_oaep_encrypt mbedtls_rsa_rsaes_oaep_decrypt", cRSAEncrypts.padded(paddingOAEP), "", 0)
	mbed("mbedtls_ecp_gen_key", cCurveKey, "curve", 0)
	mbed("mbedtls_ecdsa_genkey", cCurveKey, "curve", 1)
	mbed("mbedtls_ecp_gen_keypair", cCurveKey, "", 0)
	mbed("mbedtls_ecdsa_sign mbedtls_ecdsa_sign_det_ext mbedtls_ecdsa_verify mbedtls_ecdsa_read_signature", cCurveSigns, "", 0)
	mbed("mbedtls_ecdsa_write_signature", cCurveSigns, "hash", 1)
	mbed("mbedtls_ecdh_setup", cCurveAgrees, "curve", 1)
	mbed("mbedtls_ecdh_gen_public mbedtls_ecdh_compute_shared mbedtls_ecdh_make_params mbedtls_ecdh_make_public mbedtls_ecdh_calc_secret",
		cCurveAgrees, "", 0)
	mbed("mbedtls_dhm_make_params mbedtls_dhm_make_public mbedtls_dhm_calc_secret", diffieHellman(0), "", 0)
	mbed("mbedtls_pk_info_from_type", cFromArguments, "key", 0)
	mbed("mbedtls_pk_sign mbedtls_pk_verify", cKeySigns, "signing", 1)
	mbed("mbedtls_pk_sign_ext", cKeySigns, "kindly", 2)
	mbed("mbedtls_pk_verify_ext", cKeySigns, "kindly", 3)
	mbed("mbedtls_md5 mbedtls_md5_ret mbedtls_md5_starts mbedtls_md5_starts_ret", hashRule("MD5"), "", 0)
	mbed("mbedtls_sha1 mbedtls_sha1_ret mbedtls_sha1_starts mbedtls_sha1_starts_ret", hashRule("SHA-1"), "", 0)
	mbed("mbedtls_md_info_from_type mbedtls_md_info_from_string mbedtls_md", cFromArguments, "hash", 0)
	mbed("mbedtls_md_setup", cFromArguments, "keyed", 1)
	mbed("mbedtls_md_hmac", cMAC, "hash", 0)
	mbed("mbedtls_des_setkey_enc mbedtls_des_setkey_dec mbedtls_des_setkey", weakCipher("DES"), "", 0)
	mbed("mbedtls_des3_set2key_enc mbedtls_des3_set2key_dec mbedtls_des3_set3key_enc mbedtls_des3_set3key_dec", weakCipher("3DES"), "", 0)
	mbed("mbedtls_arc4_setup", weakCipher("RC4"), "", 0)
	mbed("psa_set_key_type psa_sign_hash psa_sign_message psa_verify_hash psa_verify_message psa_asymmetric_encrypt "+
		"psa_asymmetric_decrypt psa_hash_setup psa_mac_compute psa_mac_verify psa_set_key_algorithm", cFromArguments, "psa", 1)
	mbed("psa_raw_key_agreement psa_hash_compute", cFromArguments, "psa", 0)
	mbed("psa_mac_sign_setup psa_mac_verify_setup", cFromArguments, "psa", 2)
	mbed("psa_key_derivation_key_agreement", cKeyAgrees, "", 0)
	mbed("mbedtls_pk_parse_key mbedtls_pk_parse_public_key mbedtls_pk_parse_keyfile mbedtls_pk_parse_public_keyfile", cKeyReads, "", 0)
	mbed("mbedtls_pk_encrypt mbedtls_pk_decrypt", cKeyEncrypts, "", 0)

	wolf := func(names string, rule sourceRule, read string, place int) {
		add("wolfcrypt", names, rule, read, place)
	}
	wolf("wc_MakeRsaKey", cRSAKey, "size", 1)
	wolf("wc_RsaSSL_Sign wc_RsaSSL_Verify wc_RsaSSL_VerifyInline", cRSASigns.padded(paddingPKCS1), "", 0)
	wolf("wc_RsaPSS_Sign wc_RsaPSS_Sign_ex wc_RsaPSS_Verify wc_RsaPSS_Verify_ex", cRSASigns.padded(paddingPSS), "hash", 4)
	wolf("wc_RsaPSS_VerifyInline wc_RsaPSS_VerifyInline_ex", cRSASigns.padded(paddingPSS), "hash", 3)
	wolf("wc_RsaPublicEncrypt wc_RsaPrivateDecrypt wc_RsaPrivateDecryptInline", cRSAEncrypts.padded(paddingPKCS1), "", 0)
	wolf("wc_RsaPublicEncrypt_ex", cRSAEncrypts, "padding", 6)
	wolf("wc_RsaPrivateDecrypt_ex", cRSAEncrypts, "padding", 5)
	wolf("wc_RsaPrivateKeyDecode wc_RsaPublicKeyDecode", cKey("RSA", engine.KeyLoading)[0], "", 0)
	wolf("wc_DsaPrivateKeyDecode wc_DsaPublicKeyDecode", cKey("DSA", engine.KeyLoading)[0], "", 0)
	wolf("wc_ecc_make_key", cCurveKey, "bytes", 1)
	wolf("wc_ecc_make_key_ex wc_ecc_make_key_ex2", cCurveKey, "curve", 3)
	wolf("wc_ecc_sign_hash wc_ecc_sign_hash_ex wc_ecc_verify_hash wc_ecc_verify_hash_ex", cCurveSigns, "", 0)
	wolf("wc_ecc_shared_secret wc_ecc_shared_secret_ex", cCurveAgrees, "", 0)
	wolf("wc_ed25519_make_key", cEdKey, "", 0)
	wolf("wc_ed25519_sign_msg wc_ed25519_sign_msg_ex wc_ed25519ctx_sign_msg wc_ed25519ph_sign_msg wc_ed25519ph_sign_hash "+
		"wc_ed25519_verify_msg wc_ed25519_verify_msg_ex wc_ed25519ctx_verify_msg wc_ed25519ph_verify_msg wc_ed25519ph_verify_hash", cEdSigns, "", 0)
	wolf("wc_ed448_make_key", cEd448Key, "", 0)
	wolf("wc_ed448_sign_msg wc_ed448_sign_msg_ex wc_ed448_verify_msg wc_ed448_verify_msg_ex", cEd448Signs, "", 0)
	wolf("wc_curve25519_make_key", cX25519Key, "", 0)
	wolf("wc_curve25519_shared_secret wc_curve25519_shared_secret_ex", cX25519Agrees, "", 0)
	wolf("wc_curve448_make_key", cX448Key, "", 0)
	wolf("wc_curve448_shared_secret wc_curve448_shared_secret_ex", cX448Agrees, "", 0)
	loads := func(kind string) sourceRule { return cKey(kind, engine.KeyLoading)[0] }
	wolf("wc_ed25519_make_public wc_ed25519_import_public wc_ed25519_import_public_ex wc_ed25519_import_private_only "+
		"wc_ed25519_import_private_key wc_ed25519_import_private_key_ex wc_Ed25519PrivateKeyDecode wc_Ed25519PublicKeyDecode", loads("ED25519"), "", 0)
	wolf("wc_ed448_make_public wc_ed448_import_public wc_ed448_import_public_ex wc_ed448_import_private_only "+
		"wc_ed448_import_private_key wc_ed448_import_private_key_ex wc_Ed448PrivateKeyDecode wc_Ed448PublicKeyDecode", loads("ED448"), "", 0)
	wolf("wc_curve25519_make_pub wc_curve25519_make_pub_blind wc_curve25519_import_private wc_curve25519_import_private_ex "+
		"wc_curve25519_import_private_raw wc_curve25519_import_private_raw_ex wc_curve25519_import_public wc_curve25519_import_public_ex", loads("X25519"), "", 0)
	wolf("wc_curve448_make_pub wc_curve448_import_private wc_curve448_import_private_ex "+
		"wc_curve448_import_private_raw wc_curve448_import_private_raw_ex wc_curve448_import_public wc_curve448_import_public_ex", loads("X448"), "", 0)
	wolf("wc_curve25519_make_priv", cX25519Key, "", 0)
	wolf("wc_ecc_make_pub wc_ecc_make_pub_ex wc_ecc_import_x963 wc_ecc_import_private_key", loads("EC"), "", 0)
	wolf("wc_ecc_import_x963_ex", loads("EC"), "curve", 3)
	wolf("wc_ecc_import_raw wc_ecc_import_raw_ex wc_ecc_import_unsigned", loads("EC"), "curve", 4)
	wolf("wc_ecc_import_private_key_ex", loads("EC"), "curve", 5)
	wolf("wc_DhGenerateParams", diffieHellman(0), "size", 1)
	wolf("wc_DhGenerateKeyPair wc_DhGeneratePublic wc_DhAgree wc_DhAgree_ct", diffieHellman(0), "", 0)
	wolf("wc_MakeDsaKey", cDSAKey, "", 0)
	wolf("wc_MakeDsaParameters", cDSAKey, "size", 1)
	wolf("wc_DsaSign wc_DsaSign_ex wc_DsaVerify wc_DsaVerify_ex", cDSASigns, "", 0)
	wolf("wc_InitMd5 wc_InitMd5_ex wc_Md5Hash", hashRule("MD5"), "", 0)
	wolf("wc_InitSha wc_InitSha_ex wc_ShaHash", hashRule("SHA-1"), "", 0)
	wolf("wc_HmacSetKey wc_HmacSetKey_ex", cMAC, "hash", 1)
	wolf("wc_Des_SetKey", weakCipher("DES"), "", 0)
	wolf("wc_Des3_SetKey", weakCipher("3DES"), "", 0)
	wolf("wc_Arc4SetKey", weakCipher("RC4"), "", 0)
	wolf("wc_MlKemKey_Init", newMethod("ML-KEM", "", "key_establishment"), "new", 1)
	wolf("wc_MlKemKey_MakeKey wc_MlKemKey_Encapsulate wc_MlKemKey_Decapsulate", newMethod("ML-KEM", "", "key_establishment"), "", 0)
	wolf("wc_MlDsaKey_MakeKey wc_MlDsaKey_Sign wc_MlDsaKey_Verify", newMethod("ML-DSA", "", "signature"), "", 0)
	wolf("wc_dilithium_make_key wc_dilithium_sign_msg wc_dilithium_sign_ctx_msg wc_dilithium_verify_msg wc_dilithium_verify_ctx_msg",
		newMethod("Dilithium", "", "signature"), "", 0)
	wolf("wc_sphincs_sign_msg wc_sphincs_verify_msg", newMethod("SPHINCS+", "", "signature"), "", 0)

	lms, xmss, trees := newMethod("LMS", "", "signature"), newMethod("XMSS", "", "signature"), newMethod("XMSS", "MT", "signature")
	wolf("wc_LmsKey_MakeKey", lms.making(), "", 0)
	wolf("wc_LmsKey_Reload wc_LmsKey_ImportPubRaw", lms.loading(), "", 0)
	wolf("wc_LmsKey_Sign wc_LmsKey_Verify", lms, "", 0)
	wolf("wc_XmssKey_SetParamStr", xmss, "new", 1)
	wolf("wc_XmssKey_MakeKey", xmss.making(), "", 0)
	wolf("wc_XmssKey_Reload wc_XmssKey_ImportPubRaw wc_XmssKey_ImportPubRaw_ex", xmss.loading(), "", 0)
	wolf("wc_XmssKey_Sign wc_XmssKey_Verify", xmss, "", 0)
	add("mbedtls", "mbedtls_lms_generate_private_key", lms.making(), "", 0)
	add("mbedtls", "mbedtls_lms_import_public_key", lms.loading(), "", 0)
	add("mbedtls", "mbedtls_lms_sign mbedtls_lms_verify", lms, "", 0)
	add("hash-sigs", "hss_generate_private_key", lms.making(), "", 0)
	add("hash-sigs", "hss_load_private_key", lms.loading(), "", 0)
	add("hash-sigs", "hss_generate_signature hss_sign_init hss_validate_signature hss_validate_signature_init", lms, "", 0)
	add("xmss-reference", "xmss_keypair", xmss.making(), "", 0)
	add("xmss-reference", "xmss_sign xmss_sign_open", xmss, "", 0)
	add("xmss-reference", "xmssmt_keypair", trees.making(), "", 0)
	add("xmss-reference", "xmssmt_sign xmssmt_sign_open", trees, "", 0)

	for name, rule := range sodiumCalls {
		add("sodium", "crypto_"+name, rule, "", 0)
	}
	for name := range strings.FieldsSeq(ristrettoCalls) {
		add("sodium", "crypto_"+name, usedOn(curveRistretto), "", 0)
	}

	add("oqs", "OQS_KEM_new OQS_SIG_new OQS_SIG_STFL_new", sourceRule{reason: namedByArgument}, "new", 0)
	for _, size := range []string{"512", "768", "1024"} {
		for _, name := range strings.Fields("new keypair encaps decaps") {
			add("oqs", "OQS_KEM_ml_kem_"+size+"_"+name, newMethod("ML-KEM", size, "key_establishment"), "", 0)
		}
	}
	for _, size := range []string{"44", "65", "87"} {
		for _, name := range strings.Fields("new keypair sign verify") {
			add("oqs", "OQS_SIG_ml_dsa_"+size+"_"+name, newMethod("ML-DSA", size, "signature"), "", 0)
		}
	}

	add("windows", "BCryptOpenAlgorithmProvider", cFromArguments, "cng", 1)
	add("windows", "BCryptGenerateKeyPair BCryptHash BCryptCreateHash", cFromArguments, "cng", 0)
	add("windows", "NCryptCreatePersistedKey", cKeyMade, "cng", 2)
	add("windows", "CryptGenKey CryptDeriveKey CryptCreateHash", cFromArguments, "capi", 1)
	// A handle of Windows comes from BCryptOpenAlgorithmProvider, often in another function.
	add("windows", "BCryptSignHash BCryptVerifySignature NCryptSignHash NCryptVerifySignature", cKeySigns, "", 0)
	add("windows", "BCryptSecretAgreement NCryptSecretAgreement", cKeyAgrees, "", 0)
	add("windows", "BCryptImportKeyPair NCryptImportKey", cKeyReads, "", 0)

	// OpenSSH signs and loads keys of every kind through the same functions.
	add("openssh", "sshkey_sign sshkey_verify", cKeySigns, "", 0)
	add("openssh", "sshkey_generate", cKeyMadeAs, "", 0)
	add("openssh", "sshkey_load_private sshkey_load_private_type sshkey_load_public sshkey_load_cert sshkey_from_blob sshkey_from_private "+
		"sshkey_parse_private_fileblob sshkey_parse_private_fileblob_type sshkey_private_deserialize", cKeyReads, "", 0)
	add("ibmi", "Qc3CalculateSignature Qc3VerifySignature", cKeySigns, "", 0)
	add("ibmi", "Qc3EncryptData Qc3DecryptData", cKeyEncrypts, "", 0)
	add("ibmi", "Qc3CalculateHMAC Qc3CalculateMAC", cKeyedMAC, "", 0)
	add("ibmi", "Qc3GenPKAKeyPair", cKeyMadeAs, "", 0)
	add("ibmi", "Qc3CreateKeyContext", cKeyReads, "", 0)

	add("apple", "CC_MD5 CC_MD5_Init", hashRule("MD5"), "", 0)
	add("apple", "CC_MD4 CC_MD4_Init", hashRule("MD4"), "", 0)
	add("apple", "CC_MD2 CC_MD2_Init", hashRule("MD2"), "", 0)
	add("apple", "CC_SHA1 CC_SHA1_Init", hashRule("SHA-1"), "", 0)
	add("apple", "CCHmac", cMAC, "hash", 0)
	add("apple", "CCHmacInit", cMAC, "hash", 1)
	add("apple", "CCCrypt CCCryptorCreate CCCryptorCreateFromData", cFromArguments, "applecipher", 1)
	addCInventory(calls)
	addMoreC(calls)
	return calls
}()

// sodiumCalls are the functions of libsodium without crypto_. PHP has some of
// them too. Its kem functions without a name use X-Wing, which is
// ML-KEM-768 together with X25519.
var sodiumCalls = func() map[string]sourceRule {
	calls := map[string]sourceRule{}
	for _, part := range []struct {
		names string
		rule  sourceRule
	}{
		{"sign_keypair sign_seed_keypair sign_ed25519_keypair sign_ed25519_seed_keypair", cEdKey},
		{"sign sign_open sign_detached sign_verify_detached sign_final_create sign_final_verify " +
			"sign_ed25519 sign_ed25519_open sign_ed25519_detached sign_ed25519_verify_detached", cEdSigns},
		{"box_keypair box_seed_keypair kx_keypair kx_seed_keypair", cX25519Key},
		{"box box_open box_easy box_open_easy box_detached box_open_detached box_beforenm box_seal box_seal_open " +
			"box_curve25519xchacha20poly1305_easy box_curve25519xchacha20poly1305_open_easy " +
			"box_curve25519xchacha20poly1305_seal box_curve25519xchacha20poly1305_seal_open " +
			"kx_client_session_keys kx_server_session_keys scalarmult scalarmult_base scalarmult_curve25519 scalarmult_curve25519_base", cX25519Agrees},
		{"kem_keypair kem_seed_keypair kem_enc kem_dec kem_xwing_keypair kem_xwing_seed_keypair kem_xwing_enc kem_xwing_dec", newMethod("ML-KEM", "768", "key_establishment").together()},
		{"kem_mlkem768_keypair kem_mlkem768_seed_keypair kem_mlkem768_enc kem_mlkem768_dec", newMethod("ML-KEM", "768", "key_establishment")},
	} {
		for _, name := range strings.Fields(part.names) {
			calls[name] = part.rule
		}
	}
	for names, rule := range sodiumListed {
		for _, name := range strings.Fields(names) {
			calls[name] = rule
		}
	}
	return calls
}()

// cKey is what the kind of a key shows, as in EVP_PKEY_RSA, MBEDTLS_PK_ECKEY
// or "X25519". Without a purpose, the key decides what it is for.
func cKey(name, purpose string) []sourceRule {
	for _, start := range []string{"EVP_PKEY_", "MBEDTLS_PK_", "GNUTLS_PK_", "GCRY_PK_", "NID_"} {
		name = strings.TrimPrefix(name, start)
	}
	var rule sourceRule
	switch strings.ReplaceAll(strings.ToUpper(name), "_", "-") {
	case "RSA", "RSA2", "RSA-ALT", "RSAENCRYPTION":
		rule = cRSA
	case "RSA-OAEP":
		rule = cRSAEncrypts.padded(paddingOAEP)
	case "RSA-PSS", "RSASSAPSS", "RSASSA-PSS":
		rule = atRisk("RSA", "rsa-pss", "signature", jsRSASignature)
	case "EC", "ECKEY":
		rule = cCurveKnown
	case "ECKEY-DH", "ECDH":
		rule = cCurveAgrees
	case "ECDSA":
		rule = cCurveSigns
	case "DSA":
		rule = cDSASigns
	case "DH", "DHX":
		rule = diffieHellman(0)
	case "ELG", "ELG-E", "ELGAMAL":
		rule = cElGamal
	case "SM2":
		rule = atRisk("ECC", "SM2", "unknown", classicalCurve).sizedAs(256)
	case "GOST-01", "GOST-12-256", "GOST-12-512", "GOST2001", "GOST2012-256", "GOST2012-512":
		rule = cCurveSigns
	case "X25519", "ECDH-X25519":
		rule = cX25519Agrees
	case "X448", "ECDH-X448":
		rule = cX448Agrees
	case "ED25519", "EDDSA-ED25519":
		rule = cEdSigns
	case "ED448", "EDDSA-ED448":
		rule = cEd448Signs
	case "X25519MLKEM768", "SECP256R1MLKEM768":
		return []sourceRule{newMethod("ML-KEM", "768", "key_establishment").together()}
	case "SECP384R1MLKEM1024":
		return []sourceRule{newMethod("ML-KEM", "1024", "key_establishment").together()}
	default:
		if method, known := postQuantumMethod(name); known {
			return []sourceRule{method}
		}
		return otherNamed(name) // EVP_PKEY_HKDF
	}
	switch {
	case purpose == engine.KeyLoading && rule.purpose == "signature":
		rule.purpose, rule.reason = purpose, engine.SigningKeyReason
	case purpose == engine.KeyLoading:
		rule.purpose, rule.reason = purpose, loadedKey
	case purpose == "key_generation" && rule.algorithm != "DH": // As in the other languages.
		rule.purpose, rule.reason = purpose, jsKeyGeneration
	}
	return []sourceRule{rule}
}

// curved adds the curve that a name stands for, as in NID_X9_62_prime256v1,
// MBEDTLS_ECP_DP_SECP384R1, ECC_SECP521R1 or "P-256".
func (r sourceRule) curved(name string) sourceRule {
	for _, start := range []string{"NID_X9_62_", "NID_", "MBEDTLS_ECP_DP_", "ECC_", "GNUTLS_ECC_CURVE_", "GCRY_ECC_", "uECC_"} {
		name = strings.TrimPrefix(name, start)
	}
	name = strings.TrimPrefix(strings.ToLower(name), "nist ") // "NIST P-256" in libgcrypt
	switch name {
	case "curve25519", "x25519":
		r.algorithm = "X25519"
	case "curve448", "x448":
		r.parameter = "x448"
	case "ed25519":
		r.algorithm = "Ed25519"
	case "ed448", "sm2":
		r.parameter = map[string]string{"ed448": "ed448", "sm2": "SM2"}[name]
	default:
		r.parameter, r.bits = namedCurve(name)
	}
	return r
}

// oldHash gives MD5 or SHA-1 from the name that a library has for it.
func oldHash(name string) string {
	for _, start := range []string{"EVP_", "NID_", "MBEDTLS_MD_", "WC_HASH_TYPE_", "WC_", "kCCHmacAlg", "PSA_ALG_", "CALG_", "GCRY_MD_", "GNUTLS_DIG_", "GNUTLS_MAC_",
		"SSH_PUBLICKEY_HASH_", "LIBSSH2_HOSTKEY_HASH_", "SSH_DIGEST_", "SEC_OID_", "HASH_Alg"} {
		name = strings.TrimPrefix(name, start)
	}
	switch strings.ToUpper(strings.ReplaceAll(name, "_", "-")) {
	case "MD5", "MD5WITHRSAENCRYPTION", "MD5-SHA1":
		return "MD5"
	case "SHA1", "SHA-1", "SHA", "SHA1WITHRSAENCRYPTION":
		return "SHA-1"
	}
	return ""
}

// oldCipher reads DES-EDE3-CBC, kCCAlgorithm3DES, CALG_RC4 and the like.
func oldCipher(name string) []sourceRule {
	for _, start := range []string{"kCCAlgorithm", "CALG_"} {
		name = strings.TrimPrefix(name, start)
	}
	name = strings.ToUpper(strings.ReplaceAll(name, "_", "-"))
	switch {
	case name == "3DES", name == "3DES-112", strings.HasPrefix(name, "DES-EDE"), name == "DES3":
		return []sourceRule{weakCipher("3DES")}
	case name == "DES", name == "DESX", strings.HasPrefix(name, "DES-"), strings.HasPrefix(name, "DESX-"):
		return []sourceRule{weakCipher("DES")}
	case name == "RC4", strings.HasPrefix(name, "RC4-"):
		return []sourceRule{weakCipher("RC4")}
	}
	return nil
}

// cngRules reads an algorithm of Windows: BCRYPT_RSA_ALGORITHM, L"RSA" or the
// handle BCRYPT_RSA_ALG_HANDLE.
func cngRules(name, purpose string, keyed bool) []sourceRule {
	name = strings.TrimPrefix(strings.TrimPrefix(name, "BCRYPT_"), "NCRYPT_")
	name = strings.TrimSuffix(strings.TrimSuffix(name, "_ALGORITHM"), "_ALG_HANDLE")
	if mac, found := strings.CutPrefix(name, "HMAC_"); found {
		name, keyed = mac, true
	}
	if hash := oldHash(name); hash != "" {
		if keyed {
			return []sourceRule{atRisk(hash, "", "mac", jsLegacyHash)}
		}
		return []sourceRule{hashRule(hash)}
	}
	if newer := newerHash(name); newer != "" {
		if keyed {
			return []sourceRule{listed("HMAC-"+newer, "mac")}
		}
		return []sourceRule{listed(newer, "hash")}
	}
	switch name {
	case "MD2", "MD4":
		if keyed {
			return []sourceRule{atRisk(name, "", "mac", jsLegacyHash)}
		}
		return []sourceRule{hashRule(name)}
	case "XTS_AES":
		return []sourceRule{listed("AES", "encryption").as("XTS")}
	case "CHACHA20_POLY1305":
		return cipherShown(name)
	}
	if other := otherNamed(name[strings.IndexByte(name, '_')+1:]); other != nil { // AES_CMAC
		return other
	}
	if strings.HasPrefix(name, "AES") {
		return cipherShown(name)
	}
	for _, mode := range []string{"_CBC", "_ECB", "_CFB"} {
		name = strings.TrimSuffix(name, mode)
	}
	if old := oldCipher(name); old != nil {
		return old
	}
	kind, size, _ := strings.Cut(name, "_")
	switch kind {
	case "RC2":
		return []sourceRule{weakCipher("RC2")}
	case "RSA":
		if size == "SIGN" && purpose == "" {
			return []sourceRule{cRSASigns}
		}
		return cKey("RSA", purpose)
	case "ECDSA", "ECDH":
		rule := cCurveSigns
		if kind == "ECDH" {
			rule = cCurveAgrees
		}
		if purpose == "key_generation" {
			rule.purpose, rule.reason = purpose, jsKeyGeneration
		}
		if size != "" {
			rule.parameter, rule.bits = namedCurve("p-" + strings.TrimPrefix(size, "P"))
		}
		return []sourceRule{rule}
	case "DSA", "DH":
		return cKey(kind, purpose)
	case "MLKEM", "MLDSA", "SLHDSA":
		name = map[string]string{"MLKEM": "ML-KEM", "MLDSA": "ML-DSA", "SLHDSA": "SLH-DSA"}[kind]
	}
	if method, known := postQuantumMethod(name); known {
		return []sourceRule{method}
	}
	return nil
}

// capiRules reads an algorithm of the older calls of Windows. Which method
// AT_SIGNATURE and AT_KEYEXCHANGE stand for depends on the provider.
func capiRules(name string) []sourceRule {
	switch name {
	case "AT_SIGNATURE", "AT_KEYEXCHANGE":
		return []sourceRule{{purpose: "key_generation", result: engine.Unknown, reason: jsArgumentComputed}}
	case "CALG_RSA_KEYX", "CALG_RSA_SIGN":
		return []sourceRule{cRSAKey}
	case "CALG_DSS_SIGN":
		return []sourceRule{cDSAKey}
	case "CALG_DH_SF", "CALG_DH_EPHEM":
		return []sourceRule{diffieHellman(0)}
	}
	if hash := oldHash(name); hash != "" && strings.HasPrefix(name, "CALG_") {
		return []sourceRule{hashRule(hash)}
	}
	if newer := newerHash(name); newer != "" {
		return []sourceRule{listed(newer, "hash")}
	}
	if name == "CALG_HMAC" {
		return otherNamed(name)
	}
	if !strings.HasPrefix(name, "CALG_") {
		return nil
	}
	return cipherShown(name)
}

// psaOpen is a call of the PSA interface whose algorithm is a variable. A key
// has no use yet when it only gets its algorithm.
func psaOpen(function string) []sourceRule {
	for _, one := range []struct {
		word string
		rule sourceRule
	}{
		{"_sign_hash", byKey("signature")}, {"_verify_hash", byKey("signature")}, {"_sign_message", byKey("signature")}, {"_verify_message", byKey("signature")},
		{"_asymmetric_", byKey("encryption")}, {"_capsulate", byKey("key_establishment")}, {"_key_agreement", byKey("key_establishment")},
		{"_hash_", chosen("hash")}, {"_mac_", chosen("mac")}, {"_aead_", chosen("encryption")}, {"_cipher_", chosen("encryption")}, {"_key_derivation_", chosen("key_derivation")},
	} {
		if strings.Contains(strings.NewReplacer("_encapsulate", "_capsulate", "_decapsulate", "_capsulate").Replace(function), one.word) {
			return []sourceRule{one.rule}
		}
	}
	return nil
}

// psaRules reads an algorithm or a key type of the PSA interface. inner is
// what stands in its brackets, as in PSA_ALG_HMAC(PSA_ALG_SHA_1).
func psaRules(name, inner string) []sourceRule {
	var rules []sourceRule
	switch name {
	case "PSA_KEY_TYPE_RSA_KEY_PAIR", "PSA_KEY_TYPE_RSA_PUBLIC_KEY":
		return []sourceRule{cRSA}
	case "PSA_KEY_TYPE_ECC_KEY_PAIR", "PSA_KEY_TYPE_ECC_PUBLIC_KEY":
		return []sourceRule{cCurveKnown}
	case "PSA_KEY_TYPE_DH_KEY_PAIR", "PSA_KEY_TYPE_DH_PUBLIC_KEY", "PSA_ALG_FFDH":
		return []sourceRule{diffieHellman(0)}
	case "PSA_ALG_ML_KEM", "PSA_KEY_TYPE_ML_KEM_KEY_PAIR", "PSA_KEY_TYPE_ML_KEM_PUBLIC_KEY":
		return []sourceRule{newMethod("ML-KEM", "", "key_establishment")}
	case "PSA_ALG_ML_DSA", "PSA_ALG_DETERMINISTIC_ML_DSA", "PSA_KEY_TYPE_ML_DSA_KEY_PAIR", "PSA_KEY_TYPE_ML_DSA_PUBLIC_KEY":
		return []sourceRule{newMethod("ML-DSA", "", "signature")}
	case "PSA_ALG_HASH_ML_DSA", "PSA_ALG_DETERMINISTIC_HASH_ML_DSA":
		return []sourceRule{newMethod("ML-DSA", "", "signature").as("pre-hash")}
	case "PSA_ALG_SLH_DSA", "PSA_ALG_DETERMINISTIC_SLH_DSA", "PSA_KEY_TYPE_SLH_DSA_KEY_PAIR", "PSA_KEY_TYPE_SLH_DSA_PUBLIC_KEY":
		return []sourceRule{newMethod("SLH-DSA", "", "signature")}
	case "PSA_ALG_HASH_SLH_DSA", "PSA_ALG_DETERMINISTIC_HASH_SLH_DSA":
		return []sourceRule{newMethod("SLH-DSA", "", "signature").as("pre-hash")}
	case "PSA_ALG_LMS", "PSA_ALG_HSS", "PSA_KEY_TYPE_LMS_PUBLIC_KEY", "PSA_KEY_TYPE_HSS_PUBLIC_KEY":
		return []sourceRule{newMethod("LMS", "", "signature")}
	case "PSA_ALG_ECDH", "PSA_ALG_ECIES_SEC1":
		return []sourceRule{cCurveAgrees}
	case "PSA_ALG_RSA_PKCS1V15_SIGN", "PSA_ALG_RSA_PKCS1V15_SIGN_RAW":
		rules = []sourceRule{cRSASigns.padded(paddingPKCS1)}
	case "PSA_ALG_RSA_PSS", "PSA_ALG_RSA_PSS_ANY_SALT":
		rules = []sourceRule{cRSASigns.padded(paddingPSS)}
	case "PSA_ALG_ECDSA", "PSA_ALG_ECDSA_ANY", "PSA_ALG_DETERMINISTIC_ECDSA":
		rules = []sourceRule{cCurveSigns}
	case "PSA_ALG_PURE_EDDSA":
		return []sourceRule{cCurveSigns}
	case "PSA_ALG_RSA_PKCS1V15_CRYPT":
		return []sourceRule{cRSAEncrypts.padded(paddingPKCS1)}
	case "PSA_ALG_RSA_OAEP":
		return []sourceRule{cRSAEncrypts.padded(paddingOAEP)}
	case "PSA_ALG_MD5", "PSA_ALG_SHA_1":
		return []sourceRule{hashRule(oldHash(name))}
	case "PSA_ALG_HMAC":
		return otherNamed("HMAC_" + strings.TrimPrefix(inner, "PSA_ALG_"))
	case "PSA_KEY_TYPE_AES", "PSA_KEY_TYPE_CHACHA20", "PSA_ALG_CHACHA20_POLY1305", "PSA_KEY_TYPE_CAMELLIA", "PSA_KEY_TYPE_ARIA", "PSA_KEY_TYPE_DES":
		return cipherShown(strings.TrimPrefix(name, "PSA_KEY_TYPE_"))
	case "PSA_ALG_GCM", "PSA_ALG_CCM", "PSA_ALG_CTR", "PSA_ALG_CFB", "PSA_ALG_OFB", "PSA_ALG_XTS",
		"PSA_ALG_CBC_NO_PADDING", "PSA_ALG_CBC_PKCS7", "PSA_ALG_ECB_NO_PADDING":
		mode, _, _ := strings.Cut(strings.TrimPrefix(name, "PSA_ALG_"), "_")
		return []sourceRule{byKey("encryption").modeOf(mode)}
	case "PSA_KEY_TYPE_HMAC":
		return []sourceRule{listed("HMAC", engine.KeyLoading)}
	}
	if newer := newerHash(name); newer != "" {
		return []sourceRule{listed(newer, "hash")}
	}
	if len(rules) == 0 {
		return otherNamed(name) // PSA_ALG_HKDF
	}
	if hash := oldHash(inner); hash != "" && len(rules) != 0 {
		rules = append(rules, atRisk(hash, "", "signature", jsLegacyHash))
	}
	return rules
}

// cWaits are the words before a call in a statement, as in return RSA_new().
// Any other word before a name starts a declaration, as in int RSA_new().
var (
	cWaits = wordSet("return throw case sizeof new delete goto co_return co_yield co_await not and or")
	cOpens = wordSet("else do try")
)

// collectC reads the source once, and keeps the libraries that it includes,
// the functions that it declares itself and the calls to judge.
func (s *boundSource) collectC() {
	s.calls, s.hidden, s.closes = nil, map[string]bool{}, map[int]int{}
	before, previous := sourceToken{}, sourceToken{kind: ';'}
	typed, words := true, 0 // The statement has only words and signs of a type so far.
	var last string
	var hashed []string // For each open bracket, how its call reads the hash in it.
	opensHash := ""
	var callers []cCaller // For each open bracket, the name before it.
	var named cCaller
	for {
		token := s.next()
		s.bracket(token)
		switch token.kind {
		case 0:
			s.collectCPP()
			return
		case '#':
			if lineStart(s.text, token.start) && s.cPreprocessor(token) {
				before, previous, last = sourceToken{}, sourceToken{kind: ';'}, ""
				typed, words = true, 0
				continue
			}
			typed = false
		case ';', '{', '}', ':':
			typed, words = true, 0
		case '(', '[':
			hashed, opensHash = append(hashed, opensHash), ""
			if previous.kind != wordToken {
				named = cCaller{}
			}
			callers = append(callers, named)
			typed = false
		case ')', ']':
			closed := cCaller{}
			if len(callers) != 0 {
				closed, callers = callers[len(callers)-1], callers[:len(callers)-1]
			}
			if len(hashed) != 0 {
				hashed = hashed[:len(hashed)-1]
			}
			typed, words = token.kind == ')', 0
			if closed.name == "STACK_OF" { // STACK_OF(X509) *name(...) declares name.
				words = 1
			}
		case '*', '&', '.':
		case stringToken:
			typed = typed && last == "extern"
		case wordToken:
			// A member of a value, or a name of another namespace.
			member := previous.kind == '>' && previous.start > 0 && s.text[previous.start-1] == '-' ||
				previous.kind == '.' && (previous.end-previous.start == 1 || before.kind == wordToken && before.end == previous.start || before.kind == '>')
			word := s.word(token)
			name, end, _ := s.dotted(token)
			called := s.peek().kind == '('
			around := named // As in QCryptographicHash hash{QCryptographicHash::Sha1}.
			if previous.kind != '{' {
				if around = (cCaller{}); len(callers) != 0 {
					around = callers[len(callers)-1]
				}
			}
			if call, found := s.qtValue(name, previous.kind, around); found {
				s.calls = append(s.calls, call)
			} else if called && (member || name != end) && qtTLS[end] && !s.isDeclaration(sourceCall{arguments: s.peek().end}) {
				s.calls = append(s.calls, sourceCall{start: token.start, name: qtCall + "tls"})
			}
			named = cCaller{token.start, name, last, len(callers) == 0 && (previous.kind == ':' || previous.kind == ',')}
			if name != end && strings.HasPrefix(end, "C_") && cCalls[end].library == pkcs11 {
				word, name = end, end // functions.C_SignInit(...)
			}
			call, known := cCalls[word]
			switch {
			case cOpens[word]:
				typed, words = true, 0
			case cWaits[word]:
				typed = false
			case known && called && (!member || call.library == schannel || call.library == pkcs11) && name == end: // functions->InitializeSecurityContext(...)
				switch {
				case typed && words > 0:
					s.hidden[word] = true // The file has its own function of this name.
				case len(hashed) != 0 && hashed[len(hashed)-1] != "" && strings.IndexByte("(,)", previous.kind) >= 0 && s.wholeArgument() &&
					(word == "mbedtls_md_info_from_type" ||
						strings.HasPrefix(word, "EVP_") && (oldHash(word) != "" || hashed[len(hashed)-1] != "signing" && newerHash(word) != "")):
					// HMAC(EVP_sha1(), ...) is one finding. In a choice of two
					// hashes, each one is its own.
				case previous.kind == '(' && last == "" && len(callers) != 0 && opensTLS[callers[len(callers)-1].name] && strings.HasSuffix(word, "_method"):
					// SSL_CTX_new(TLS_client_method()) is one place too.
				default:
					s.calls = append(s.calls, sourceCall{start: token.start, arguments: s.peek().end, name: word})
				}
				if call.read == "hash" || call.read == "keyed" || call.read == "signing" {
					opensHash = call.read
				}
			default:
				words++
			}
			before, previous, last = previous, token, end
			continue
		default:
			typed = false
		}
		before, previous, last = previous, token, ""
	}
}

// wholeArgument says if nothing follows the brackets of a call in its argument.
func (s *boundSource) wholeArgument() bool {
	look := s.sourceCursor
	if !look.accept('(') {
		return false
	}
	if token := look.peek(); token.kind == wordToken {
		look.dotted(look.next())
	}
	if !look.accept(')') {
		return false
	}
	ending := look.peek().kind
	return ending == ',' || ending == ')'
}

// cPreprocessor reads what is included or defined on this line.
func (s *boundSource) cPreprocessor(token sourceToken) bool {
	from, to := cWord(s.text, token.end)
	end := to
	switch string(s.text[from:min(to, from+12)]) {
	case "include", "import", "include_next":
		var header string
		header, end = cIncluded(s.text, to)
		if library := cLibrary(header); library != "" {
			s.headers[library], s.headers[nettleHeader(header)] = true, true
		} else if header != "" {
			if library := moreLibrary(header, s.text[end-1] == '"', s.text); library != "" {
				s.headers[library] = true
			}
			if s.text[end-1] == '"' {
				s.headers[ownHeader] = true
			}
			s.ownHeaders = append(s.ownHeaders, header)
		}
	case "define":
		from, end = cWord(s.text, to)
		if name := shortened(string(s.text[from:end])); cCalls[name].library != "" {
			s.hidden[name] = true
		}
	default:
		return false
	}
	s.pos, s.peeked = max(end, token.end), false
	return true
}

// ownHeader stands for a header of the project, which can include a library.
const ownHeader = "own"

// included says if the file includes the library of a call. Names that start
// with mbedtls_ belong to no other library, so they need no header: the file
// can be a part of another one that has it.
func (s *boundSource) included(name, library string) bool {
	if kind, _, _ := strings.Cut(strings.TrimPrefix(name, "ecc_"), "_"); library == "nettle" && nettleKeys[kind] != nil {
		return slices.ContainsFunc(nettleKeys[kind], func(header string) bool {
			return s.headers["nettle "+header] || s.fromHeaders("nettle "+header)
		})
	}
	if library == "windows" && (s.headers[schannel] || s.fromHeaders(schannel)) {
		return true
	}
	return s.headers[library] || hasOwnPrefix(name) || library == pkcs11 && s.saysPKCS11() || s.fromHeaders(library)
}

// cRules gives what a call shows, when the file includes its library.
func (s *boundSource) cRules(call sourceCall) []sourceRule {
	if value, found := strings.CutPrefix(call.name, qtCall); found {
		if !s.included(call.name, "qt") {
			return nil
		}
		return qtRules(value)
	}
	if place, found := strings.CutPrefix(call.name, cppCall); found {
		if at, err := strconv.Atoi(place); err == nil && at < len(s.cpp) {
			return cppRules(s.cpp[at])
		}
		return nil
	}
	known := cCalls[call.name]
	if !s.included(call.name, known.library) || known.library == schannel && !s.saysSchannel() {
		return nil
	}
	rules := s.cShown(call, known)
	if s.hidden[call.name] {
		for i := range rules {
			rules[i] = rules[i].doubted()
		}
	}
	return rules
}

// cShown is what the call and its arguments say.
func (s *boundSource) cShown(call sourceCall, known cCall) []sourceRule {
	rules := []sourceRule{known.rule}
	if known.read != "" {
		last := known.place
		switch known.read {
		case "keygen", "keyed", "gcipher", "sshkey", "setting", "botan key":
			last++
		case "quick":
			last += 2
		case "cipherkey", "idmode":
			last += 2
		case "modefirst":
			last += 5
		case "cng", "applecipher":
			last += 3 // So the flags before it are read to their end.
		}
		if oldMbedRSA(call.name, known) {
			last = 4
		}
		arguments := s.values(call.arguments, last)
		if known.read == "psa" && known.place < len(arguments) {
			arguments[known.place] = s.innerPSA(arguments[known.place])
			arguments[known.place].variable = s.isVariable(call, arguments[known.place].start)
		}
		if known.read == "sexp" && known.place < len(arguments) {
			arguments[known.place].text = s.joined(arguments[known.place].start)
		}
		if known.read == "variable" && known.place < len(arguments) {
			arguments[known.place].variable = s.isVariable(call, arguments[known.place].start)
		}
		if flags := known.place + 1; known.read == "keyed" && flags < len(arguments) {
			arguments[flags].keyed = s.withFlag(arguments[flags].start, "GCRY_MD_FLAG_HMAC")
		}
		rules = known.rules(call.name, arguments)
		switch known.read {
		case "without":
			if known.place >= len(arguments) || arguments[known.place].text != "NULL" && arguments[known.place].text != "nullptr" {
				return nil
			}
		case "derives":
			rules = s.derivesFrom(call, arguments, known.rule)
		case "attributes":
			rules = s.appleKey(call, rules[0])
		case "mechanism":
			rules = s.deviceRules(call, known, arguments)
		}
	}
	return rules
}

// withFlag says if an argument names a flag, as in A | B.
func (s *boundSource) withFlag(start int, flag string) bool {
	look := s.lookahead(start)
	for range 16 {
		switch token := look.next(); token.kind {
		case 0, ',', ')', ';':
			return false
		case wordToken:
			if look.word(token) == flag {
				return true
			}
		}
	}
	return false
}

// otherMAC is the name of a MAC that is not made with a hash, as in
// GNUTLS_MAC_AES_CMAC_128 or "AESCMAC".
func otherMAC(name string) string {
	if name != strings.ToUpper(name) {
		return ""
	}
	for _, kind := range [][2]string{{"CMAC", "CMAC"}, {"GMAC", "GMAC"}, {"UMAC", "UMAC"}, {"POLY1305", "Poly1305"}, {"SIPHASH", "SipHash"}} {
		if strings.Contains(name, kind[0]) {
			return kind[1]
		}
	}
	return ""
}

// innerPSA gives the algorithm that another one is made of, as in
// PSA_ALG_KEY_AGREEMENT(PSA_ALG_ECDH, PSA_ALG_HKDF(PSA_ALG_SHA_256)).
func (s *boundSource) innerPSA(value sourceArgument) sourceArgument {
	for range 3 {
		switch value.text {
		case "PSA_ALG_KEY_AGREEMENT", "PSA_ALG_TRUNCATED_MAC", "PSA_ALG_AT_LEAST_THIS_LENGTH_MAC":
		default:
			return value
		}
		look := s.lookahead(value.start)
		look.next()
		if !look.accept('(') {
			return value
		}
		inner := s.values(look.pos, 0)
		if len(inner) == 0 {
			return value
		}
		value = inner[0]
	}
	return value
}

// cCue names the method of a call to a library that the file does not include,
// when it includes a header of the project that can do so. The names of hashes
// are left out, because many projects have their own MD5_Init.
func (s *boundSource) cCue(call sourceCall) string {
	known := cCalls[call.name]
	if !s.headers[ownHeader] || s.included(call.name, known.library) || s.hidden[call.name] ||
		!strings.Contains(call.name, "_") && known.library != "windows" || oldHash(known.rule.algorithm) != "" ||
		known.library == "nettle" && !strings.HasPrefix(call.name, "nettle_") { // A project can have its own ecdsa_sign.
		return ""
	}
	for _, rule := range s.cShown(call, known) {
		if rule.algorithm != "" && oldHash(rule.algorithm) == "" && !rule.listed() {
			return rule.algorithm
		}
	}
	return ""
}

// arguments0 is the first argument, when it is one name.
func arguments0(arguments []sourceArgument) string {
	if len(arguments) == 0 || !arguments[0].plain {
		return ""
	}
	return arguments[0].text
}

// oldMbedRSA says if a call can have the form of mbedTLS 2, where the mode
// comes before the hash.
func oldMbedRSA(function string, known cCall) bool {
	return known.read == "hash" && strings.HasPrefix(function, "mbedtls_rsa_")
}

func (known cCall) rules(function string, arguments []sourceArgument) []sourceRule {
	rule := known.rule
	var value sourceArgument
	if known.place < len(arguments) {
		value = arguments[known.place]
	}
	text := value.text
	if !value.plain {
		text = ""
	}
	after := func(places int) string {
		if at := known.place + places; at < len(arguments) && arguments[at].plain {
			return arguments[at].text
		}
		return ""
	}
	if rules, found := known.moreRules(function, arguments); found {
		return rules
	}
	computed := []sourceRule{{purpose: "unknown", result: engine.Unknown, reason: jsArgumentComputed}}
	if rule.purpose != "" {
		computed[0].purpose = rule.purpose
	}
	if rule.open() {
		computed[0] = rule
	}
	if hash, found := strings.CutPrefix(known.read, "with "); found { // The name of the function says it.
		return []sourceRule{rule, atRisk(hash, "", rule.purpose, jsLegacyHash)}
	}
	switch known.read {
	case "size":
		rule.bits = cNumber(text)
	case "bytes":
		if rule.bits = 8 * cNumber(text); rule.algorithm == "ECC" {
			rule.bits = min(rule.bits, 521) // P-521 takes 66 bytes.
		}
	case "group":
		rule.bits = cNumber(text[strings.LastIndexAny(text, "_e")+1:]) // NID_ffdhe2048 and NID_modp_2048
	case "curve":
		rule = rule.curved(text)
	case "padding":
		switch text {
		case "RSA_PKCS1_PADDING", "WC_RSA_PKCSV15_PAD":
			rule.padding = paddingPKCS1
		case "RSA_PKCS1_OAEP_PADDING", "WC_RSA_OAEP_PAD":
			rule = cRSAEncrypts.padded(paddingOAEP)
		case "RSA_PKCS1_PSS_PADDING", "WC_RSA_PSS_PAD":
			rule = cRSASigns.padded(paddingPSS)
		}
	case "key", "keygen":
		if text == "" || !value.quoted && text != strings.ToUpper(text) {
			return computed
		}
		rules := cKey(text, rule.purpose)
		if known.read == "keygen" && len(rules) == 1 {
			switch rules[0].algorithm {
			case "RSA":
				rules[0].bits = cNumber(after(1))
			case "ECC":
				if rules[0].parameter == "" {
					rules[0] = rules[0].curved(after(1))
				}
				if size := known.place + 1; rules[0].parameter == "" && size < len(arguments) { // GNUTLS_CURVE_TO_BITS(GNUTLS_ECC_CURVE_SECP256R1)
					rules[0] = rules[0].curved(arguments[size].inner)
				}
			}
		}
		return rules
	case "kindly":
		// The kind of the key comes first, as in MBEDTLS_PK_RSASSA_PSS.
		rules := cCall{rule: rule, read: "signing", place: known.place}.rules("", arguments)
		switch kind := arguments0(arguments); {
		case kind == "MBEDTLS_PK_RSA":
			rules[0] = cRSASigns.padded(paddingPKCS1)
		case kind == "MBEDTLS_PK_RSASSA_PSS":
			rules[0] = cRSASigns.padded(paddingPSS)
		case kind == "MBEDTLS_PK_ECKEY" || kind == "MBEDTLS_PK_ECDSA":
			rules[0] = cCurveSigns
		}
		return rules
	case "hash", "keyed", "signing":
		if oldMbedRSA(function, known) {
			for _, other := range arguments[min(known.place, len(arguments)):] {
				if other.plain && strings.HasPrefix(other.text, "MBEDTLS_MD_") {
					text = other.text
					break
				}
			}
		}
		if value.inner != "" { // mbedtls_md_info_from_type(MBEDTLS_MD_SHA1)
			text = value.inner
		}
		hash := oldHash(text)
		purpose := rule.purpose
		if known.read == "keyed" && (after(1) == "1" || known.place+1 < len(arguments) && arguments[known.place+1].keyed) {
			purpose = "mac"
		}
		if old := hashNamed(cName(text)); hash == "" && len(old) == 1 && !old[0].listed() {
			hash = old[0].algorithm // MD4
		}
		var rules []sourceRule
		if rule.algorithm != "" || rule.reason != "" {
			rules = append(rules, rule)
		}
		newer := ""
		if hash == "" && known.read != "signing" && len(rules) == 0 {
			newer = newerHash(text)
		}
		switch {
		case newer != "" && purpose == "mac":
			rules = append(rules, listed("HMAC-"+newer, "mac"))
		case newer != "":
			rules = append(rules, listed(newer, "hash"))
		case hash == "" && len(rules) == 0 && purpose == "mac" && otherMAC(text) != "":
			rules = append(rules, listed(otherMAC(text), "mac"))
		case hash == "" && len(rules) == 0 && purpose == "mac":
			rules = append(rules, listed("HMAC", "mac")) // The hash is not named here.
		case hash == "" && len(rules) == 0 && value.inner == "" && value.notNamed():
			rules = append(rules, chosen("hash"))
		case hash == "":
		case purpose == "":
			rules = append(rules, hashRule(hash))
		default:
			rules = append(rules, atRisk(hash, "", purpose, jsLegacyHash))
		}
		return rules
	case "cipher", "gcipher", "cipherkey", "applecipher":
		rules := cipherShown(text)
		if value.notNamed() {
			rules = []sourceRule{chosen("encryption")}
		}
		for i := range rules {
			switch known.read {
			case "gcipher":
				rules[i] = rules[i].modeOf(strings.TrimPrefix(after(1), "GCRY_CIPHER_MODE_"))
			case "applecipher": // The 128 of kCCAlgorithmAES128 is the size of a block.
				rules[i].bits = 0
				if size := after(3); rules[i].algorithm == "AES" {
					rules[i].bits = max(8*cNumber(size), keySize(strings.TrimPrefix(size, "kCCKeySizeAES")))
				}
			case "cipherkey":
				rules[i].mode, rules[i].bits = rule.mode, cNumber(after(2))
			}
		}
		return rules
	case "other":
		return otherNamed(text)
	case "short":
		if text == "1" {
			rule.algorithm = map[string]string{"SHA-256": "SHA-224", "SHA-512": "SHA-384"}[rule.algorithm]
		}
	case "new":
		for _, start := range []string{"OQS_KEM_alg_", "OQS_SIG_alg_", "OQS_SIG_STFL_alg_", "WC_"} {
			text = strings.TrimPrefix(text, start)
		}
		if strings.HasPrefix(text, "sphincs_") {
			text = rustMethodName(strings.ReplaceAll(text, "_", ""))
		}
		if method, named := postQuantumMethod(text); named {
			return []sourceRule{method}
		}
		switch {
		case rule.algorithm != "":
		case rule.reason == namedByArgument && !value.quoted && !strings.HasPrefix(value.text, "OQS_"):
			return computed
		default:
			return nil
		}
	case "cng":
		keyed := known.place+2 < len(arguments) && arguments[known.place+2].keyed
		purpose := rule.purpose
		if function == "BCryptGenerateKeyPair" {
			purpose = "key_generation"
		}
		rules := cngRules(text, purpose, keyed)
		if len(rules) == 0 && rule.reason != "" && value.notNamed() {
			return []sourceRule{rule} // A handle in a variable.
		}
		if function == "BCryptGenerateKeyPair" && len(rules) == 1 && rules[0].result == engine.AtRisk && rules[0].bits == 0 {
			rules[0].bits = cNumber(after(2))
		}
		return rules
	case "capi":
		if value.notNamed() && !strings.HasPrefix(text, "AT_") {
			purpose := map[string]string{"CryptGenKey": "key_generation", "CryptDeriveKey": "key_derivation", "CryptCreateHash": "hash"}[function]
			return []sourceRule{chosen(purpose)}
		}
		return capiRules(text)
	case "package":
		if !windowsPackage(value) {
			return nil
		}
	case "psa":
		name := value.text
		if !value.plain && value.inner == "" {
			name = ""
		}
		rules := psaRules(name, value.inner)
		if len(rules) != 0 || !value.variable {
			return rules
		}
		return psaOpen(function)
	}
	return []sourceRule{rule}
}
