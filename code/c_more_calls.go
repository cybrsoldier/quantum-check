// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"regexp"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

var (
	// A password that both sides know, in a group of Diffie-Hellman.
	cSRP = groupMethod("SRP")
	// ElGamal encrypts with the calculation of Diffie-Hellman.
	cElGamal = groupMethod("ElGamal")
)

// groupMethod is another method on a group of Diffie-Hellman.
func groupMethod(name string) sourceRule {
	rule := diffieHellman(0)
	rule.parameter = name
	return rule
}

// The rest of the public functions of the libraries for C that make a key, use
// one or name a method. The names were compared with the headers of OpenSSL 3.6
// and 4.0, GnuTLS, libgcrypt, libssh, libssh2, NSS and Apple's SDK, and for the
// other libraries with their documentation, on 29 December 2026.
//
// What the arguments say is read as in c_source.go, and in these ways:
//
//	variable  a hash or a cipher, only when it is a variable of the program.
//	          One with a name, as in EVP_sha256(), is a call of its own
//	named     a curve or a group, as in "P-384" or "ffdhe3072"
//	signs     a whole signature, as in GNUTLS_SIGN_RSA_SHA256
//	sshkey    a kind of key and its size, as in SSH_KEYTYPE_RSA, 3072
//	sexp      a text of libgcrypt, as in "(genkey (rsa (nbits 4:3072)))"
//	kem       a KEM of libgcrypt
//	kernel    a text of the Linux kernel, as in "cbc(aes)"
//	setting   the name of a setting with its value after it
//	mechanism a method of PKCS #11, as in CKM_RSA_PKCS
//	security  a method of Apple, as in kSecKeyAlgorithmRSASignatureMessagePSSSHA256
//	idmode    a cipher, its size and its mode, as in mbedTLS
//	modefirst a mode with the cipher after it, as in CommonCrypto
//	sha3      a size of SHA-3 of mbedTLS
//	quick     a MAC with its hash two places after it, as in EVP_Q_mac
//	on        a switch, where 0 turns it off
//	generate  a kind of signature with a hash before it, as in wolfCrypt
//	jwt       the method of a login token, as in JWT_ALG_RS256
//	botan ... a text of Botan, as in "HMAC(SHA-256)" or "AES-128/GCM"
//	attributes a kind of key in the lines before, as in kSecAttrKeyTypeRSA
func addMoreC(calls map[string]cCall) {
	add := func(library, names string, rule sourceRule, read string, place int) {
		for name := range strings.FieldsSeq(names) {
			if _, known := calls[name]; !known {
				calls[name] = cCall{library, rule, read, place}
			}
		}
	}
	reads, signs, encrypts := byKey(engine.KeyLoading), byKey("signature"), byKey("encryption")
	makes, agrees := byKey("key_generation"), byKey("key_establishment")
	loads := func(kind string) sourceRule { return cKey(kind, engine.KeyLoading)[0] }
	derives := func(name string) sourceRule { return listed(name, "key_derivation") }

	openssl := func(names string, rule sourceRule, read string, place int) { add("openssl", names, rule, read, place) }
	// A hash or a cipher that a variable has.
	openssl("EVP_DigestInit EVP_DigestInit_ex EVP_DigestInit_ex2 EVP_SignInit EVP_SignInit_ex EVP_VerifyInit EVP_VerifyInit_ex "+
		"X509_digest X509_pubkey_digest X509_CRL_digest X509_REQ_digest X509_NAME_digest ASN1_digest ASN1_item_digest", chosen("hash"), "variable", 1)
	openssl("EVP_Digest", chosen("hash"), "variable", 4)
	openssl("OCSP_cert_to_id", listed("SHA-1", "hash"), "without", 0) // It takes SHA-1 when no hash is given.
	openssl("EVP_CipherInit EVP_CipherInit_ex EVP_CipherInit_ex2 EVP_CipherInit_SKEY EVP_EncryptInit EVP_EncryptInit_ex EVP_EncryptInit_ex2 "+
		"EVP_DecryptInit EVP_DecryptInit_ex EVP_DecryptInit_ex2 EVP_AEAD_CTX_init", chosen("encryption"), "variable", 1)
	openssl("EVP_get_digestbynid", cFromArguments, "hash", 0)
	openssl("EVP_get_cipherbynid", cFromArguments, "cipher", 0)
	openssl("EVP_get_digestbyobj", chosen("hash"), "", 0)
	openssl("EVP_get_cipherbyobj", chosen("encryption"), "", 0)
	// Keys and their kinds.
	openssl("EVP_PKEY_set_type EVP_PKEY_set_type_str", cFromArguments, "key", 1)
	openssl("EVP_PKEY_assign", cKeyLoads, "key", 1)
	openssl("EVP_KEYEXCH_fetch EVP_ASYM_CIPHER_fetch EVP_KEYMGMT_fetch", cFromArguments, "key", 1)
	openssl("EVP_SKEY_generate EVP_SKEY_import EVP_SKEYMGMT_fetch", cFromArguments, "cipher", 1)
	openssl("OSSL_DECODER_CTX_new_for_pkey", cKeyLoads, "key", 3)
	for kind, names := range map[string]string{
		"RSA": "RSA_set0_key RSA_set0_factors EVP_PKEY_assign_RSA EVP_PKEY_set1_RSA PEM_read_RSA_PUBKEY RSA_private_key_from_bytes RSA_public_key_from_bytes RSA_parse_private_key RSA_parse_public_key",
		"DSA": "DSA_set0_key DSA_set0_pqg EVP_PKEY_assign_DSA EVP_PKEY_set1_DSA PEM_read_DSAparams PEM_read_bio_DSAparams d2i_DSAPublicKey d2i_DSAparams d2i_DSAparams_bio d2i_DSAparams_fp",
		"DH":  "DH_set0_key DH_set0_pqg EVP_PKEY_assign_DH EVP_PKEY_set1_DH PEM_read_DHparams PEM_read_bio_DHparams d2i_DHparams d2i_DHxparams d2i_DHparams_bio d2i_DHparams_fp",
		"EC": "EC_KEY_set_private_key EC_KEY_set_public_key EC_KEY_set_public_key_affine_coordinates EC_KEY_oct2key EC_KEY_oct2priv EVP_PKEY_assign_EC_KEY EVP_PKEY_set1_EC_KEY " +
			"PEM_read_ECPKParameters PEM_read_bio_ECPKParameters d2i_ECParameters d2i_ECPKParameters d2i_ECPKParameters_bio d2i_ECPKParameters_fp o2i_ECPublicKey " +
			"EC_GROUP_new_from_params EC_GROUP_new_from_ecparameters EC_GROUP_new_from_ecpkparameters EC_KEY_parse_private_key EC_KEY_parse_parameters",
	} {
		openssl(names, loads(kind), "", 0)
	}
	for kind, names := range map[string]string{"RSA": "RSAPrivateKey RSAPublicKey RSA_PUBKEY", "DSA": "DSAPrivateKey DSA_PUBKEY", "EC": "ECPrivateKey EC_PUBKEY"} {
		for name := range strings.FieldsSeq(names) {
			openssl("d2i_"+name+"_bio d2i_"+name+"_fp", loads(kind), "", 0)
		}
	}
	openssl("PEM_read_Parameters PEM_read_bio_Parameters PEM_read_bio_Parameters_ex d2i_KeyParams d2i_KeyParams_bio EVP_PKEY_fromdata "+
		"OSSL_STORE_open OSSL_STORE_open_ex OSSL_STORE_attach OSSL_DECODER_from_bio OSSL_DECODER_from_fp OSSL_DECODER_from_data PKCS12_parse_ex", reads, "", 0)
	openssl("EVP_PKEY_keygen EVP_PKEY_generate", makes, "", 0)
	openssl("RSA_X931_generate_key_ex RSA_generate_key_fips", cRSAKey, "size", 1)
	openssl("EC_KEY_generate_key_fips", cCurveKey, "", 0)
	openssl("EC_POINT_mul EC_POINTs_mul", cCurveKnown, "", 0)
	openssl("EVP_PKEY_CTX_set_dh_nid", diffieHellman(0), "group", 1)
	openssl("EVP_PKEY_CTX_set_dh_rfc5114 EVP_PKEY_CTX_set_dhx_rfc5114", oldGroup(0), "", 0)
	openssl("SSL_CTX_set0_tmp_dh_pkey SSL_set0_tmp_dh_pkey "+
		"SSL_CTX_set_tmp_dh_callback SSL_set_tmp_dh_callback", diffieHellman(0), "", 0)
	openssl("SSL_CTX_set_dh_auto SSL_set_dh_auto", diffieHellman(0), "on", 1)
	openssl("SSL_CTX_set_tmp_ecdh SSL_set_tmp_ecdh", cCurveAgrees, "", 0)
	openssl("EVP_PKEY_CTX_set_group_name", cFromArguments, "key group", 1) // For a key that signs too.
	openssl("EVP_PKEY_CTX_ctrl_str", cFromArguments, "setting", 1)
	openssl("OSSL_PARAM_construct_utf8_string OSSL_PARAM_utf8_string", cFromArguments, "setting", 0)
	openssl("OSSL_PARAM_BLD_push_utf8_string", cFromArguments, "setting", 1)
	openssl("EVP_PKEY_derive_init_ex", cKeyAgrees, "derives", 0)
	openssl("EVP_PKEY_sign_init_ex2 EVP_PKEY_sign_message_init EVP_PKEY_verify_init_ex2 EVP_PKEY_verify_message_init EVP_PKEY_verify_recover_init "+
		"EVP_PKEY_verify_recover_init_ex EVP_PKEY_verify_recover_init_ex2", cKeySigns, "", 0)
	openssl("EVP_PKEY_auth_encapsulate_init EVP_PKEY_auth_decapsulate_init OSSL_HPKE_keygen OSSL_HPKE_CTX_new EVP_HPKE_CTX_setup_sender EVP_HPKE_CTX_setup_recipient", agrees, "", 0)
	openssl("RSA_padding_add_PKCS1_type_2 RSA_padding_check_PKCS1_type_2", cRSAEncrypts.padded(paddingPKCS1), "", 0)
	openssl("RSA_padding_add_PKCS1_type_1 RSA_padding_check_PKCS1_type_1", cRSASigns.padded(paddingPKCS1), "", 0)
	openssl("RSA_padding_check_PKCS1_OAEP RSA_padding_check_PKCS1_OAEP_mgf1", cRSAEncrypts.padded(paddingOAEP), "", 0)
	openssl("SRP_create_verifier SRP_create_verifier_ex SRP_create_verifier_BN SRP_create_verifier_BN_ex SRP_Calc_server_key SRP_Calc_client_key SRP_Calc_client_key_ex "+
		"SSL_CTX_set_srp_username SSL_CTX_set_srp_password SSL_CTX_SRP_CTX_init", cSRP, "", 0)
	// Certificates and signed messages.
	openssl("X509_sign_ctx X509_REQ_sign_ctx X509_CRL_sign_ctx X509_CRL_verify X509_REQ_verify_ex X509_ACERT_sign X509_ACERT_sign_ctx X509_ACERT_verify X509_self_signed "+
		"ASN1_item_sign ASN1_item_sign_ex ASN1_item_sign_ctx ASN1_item_verify ASN1_item_verify_ex ASN1_item_verify_ctx ASN1_sign ASN1_verify "+
		"NETSCAPE_SPKI_sign NETSCAPE_SPKI_verify CMS_add1_signer CMS_sign_receipt CMS_SignerInfo_sign CMS_SignerInfo_verify CMS_verify_receipt "+
		"PKCS7_add_signature PKCS7_sign_add_signer PKCS7_signatureVerify PKCS7_dataVerify TS_RESP_create_response TS_RESP_verify_response TS_RESP_verify_signature "+
		"TS_RESP_verify_token SCT_validate SCT_LIST_validate", signs, "", 0)
	openssl("CMS_add1_recipient_cert CMS_add1_recipient CMS_add0_recipient_key CMS_decrypt_set1_pkey CMS_decrypt_set1_pkey_and_peer CMS_EnvelopedData_decrypt PKCS7_add_recipient "+
		"PKCS7_dataDecode", encrypts, "", 0)
	openssl("CMS_EncryptedData_encrypt CMS_EncryptedData_encrypt_ex CMS_EncryptedData_decrypt CMS_EnvelopedData_create CMS_EnvelopedData_create_ex PKCS12_create PKCS12_create_ex "+
		"PKCS12_create_ex2 PKCS8_encrypt PKCS8_encrypt_ex PKCS8_decrypt PKCS8_decrypt_ex PKCS12_decrypt_skey PKCS12_decrypt_skey_ex PKCS12_pbe_crypt PKCS12_pbe_crypt_ex "+
		"PKCS12_pack_p7encdata PKCS12_pack_p7encdata_ex PKCS12_unpack_p7encdata PKCS12_item_decrypt_d2i PKCS12_item_i2d_encrypt", chosen("encryption"), "", 0)
	openssl("PKCS12_set_mac PKCS12_set_pbmac1_pbkdf2 PKCS12_gen_mac PKCS12_verify_mac", chosen("mac"), "", 0)
	// Keys from a password or from another secret.
	openssl("EVP_BytesToKey", derives("PBKDF1"), "", 0)
	openssl("PKCS5_PBE_keyivgen PKCS5_PBE_keyivgen_ex", derives("PBKDF1"), "", 0)
	openssl("PKCS5_v2_PBE_keyivgen PKCS5_v2_PBE_keyivgen_ex PKCS5_pbe2_set PKCS5_pbe2_set_iv PKCS5_pbkdf2_set", derives("PBKDF2"), "", 0)
	openssl("PKCS5_v2_scrypt_keyivgen PKCS5_v2_scrypt_keyivgen_ex PKCS5_pbe2_set_scrypt", derives("scrypt"), "", 0)
	openssl("PKCS12_PBE_keyivgen PKCS12_PBE_keyivgen_ex PKCS12_key_gen_asc PKCS12_key_gen_asc_ex PKCS12_key_gen_uni PKCS12_key_gen_uni_ex PKCS12_key_gen_utf8 PKCS12_key_gen_utf8_ex",
		derives("PKCS12 KDF"), "", 0)
	openssl("EVP_PBE_CipherInit EVP_PBE_CipherInit_ex", chosen("key_derivation"), "", 0)
	openssl("EVP_PKEY_CTX_set_tls1_prf_md CRYPTO_tls1_prf", derives("TLS PRF"), "", 0)
	openssl("SSL_export_keying_material SSL_export_keying_material_early", chosen("key_derivation"), "", 0) // The version of TLS decides it.
	openssl("EVP_PKEY_CTX_set_hkdf_md EVP_PKEY_CTX_hkdf_mode HKDF HKDF_extract HKDF_expand", derives("HKDF"), "", 0)
	openssl("EVP_PKEY_CTX_set_scrypt_N EVP_PKEY_CTX_set1_scrypt_salt", derives("scrypt"), "", 0)
	openssl("ECDH_KDF_X9_62", derives("X9.63 KDF"), "", 0)
	openssl("DH_KDF_X9_42", derives("X9.42 KDF"), "", 0)
	openssl("CMAC_Init EVP_PKEY_new_CMAC_key AES_CMAC", listed("CMAC", "mac"), "", 0)
	openssl("EVP_Q_mac", cFromArguments, "quick", 1)
	// Older functions for one cipher, and those of BoringSSL.
	openssl("BF_set_key", weakCipher("Blowfish"), "", 0)
	openssl("CAST_set_key", weakCipher("CAST5"), "", 0)
	openssl("RC2_set_key", weakCipher("RC2"), "", 0)
	openssl("IDEA_set_encrypt_key IDEA_set_decrypt_key idea_set_encrypt_key idea_set_decrypt_key", weakCipher("IDEA"), "", 0)
	openssl("SEED_set_key", weakCipher("SEED"), "", 0)
	openssl("DES_cfb_encrypt DES_cfb64_encrypt DES_ofb_encrypt DES_ofb64_encrypt DES_pcbc_encrypt DES_xcbc_encrypt DES_cbc_cksum DES_quad_cksum DES_crypt DES_fcrypt "+
		"DES_random_key DES_string_to_key DES_string_to_2keys", weakCipher("DES"), "", 0)
	openssl("DES_ede3_cfb_encrypt DES_ecb2_encrypt DES_ede2_cbc_encrypt DES_ede2_cfb64_encrypt DES_ede2_ofb64_encrypt EVP_des_ede EVP_des_ede_cbc EVP_des_ede_ecb "+
		"EVP_des_ede_cfb EVP_des_ede_cfb64 EVP_des_ede_ofb EVP_des_ede3_cfb EVP_des_ede3_wrap", weakCipher("3DES"), "", 0)
	openssl("EVP_des_cfb", weakCipher("DES"), "", 0)
	openssl("EVP_rc2_64_cbc EVP_rc2_40_cbc", weakCipher("RC2").in("cbc"), "", 0)
	openssl("Camellia_set_key", listed("Camellia", "encryption"), "size", 1)
	openssl("AES_wrap_key AES_unwrap_key AES_wrap_key_padded AES_unwrap_key_padded", listed("AES", "key_wrap"), "", 0)
	openssl("MDC2 MDC2_Init EVP_mdc2", listed("MDC-2", "hash"), "", 0)
	openssl("MD2 MD2_Init EVP_md2", hashRule("MD2"), "", 0)
	openssl("SHA512_256 SHA512_256_Init", listed("SHA-512/256", "hash"), "", 0)
	openssl("BLAKE2B256 BLAKE2B256_Init EVP_blake2b256", listed("BLAKE2b", "hash"), "", 0)
	for _, size := range []string{"128", "192", "256"} {
		aes := listed("AES", "encryption").sizedAs(cNumber(size))
		openssl("EVP_aead_aes_"+size+"_gcm EVP_aead_aes_"+size+"_gcm_tls12 EVP_aead_aes_"+size+"_gcm_tls13 EVP_aead_aes_"+size+"_gcm_randnonce", aes.in("gcm"), "", 0)
		openssl("EVP_aead_aes_"+size+"_gcm_siv", aes.as("GCM-SIV"), "", 0)
		openssl("EVP_aead_aes_"+size+"_ctr_hmac_sha256", aes.in("ctr"), "", 0)
		openssl("EVP_aead_aes_"+size+"_ccm_bluetooth EVP_aead_aes_"+size+"_ccm_bluetooth_8 EVP_aead_aes_"+size+"_ccm_matter", aes.in("ccm"), "", 0)
		openssl("EVP_aead_aes_"+size+"_cbc_sha1_tls EVP_aead_aes_"+size+"_cbc_sha256_tls", aes.in("cbc"), "", 0)
	}
	openssl("EVP_aead_chacha20_poly1305", listed("ChaCha20-Poly1305", "encryption"), "", 0)
	openssl("EVP_aead_xchacha20_poly1305", listed("XChaCha20-Poly1305", "encryption"), "", 0)
	openssl("CRYPTO_chacha_20", listed("ChaCha20", "encryption"), "", 0)
	openssl("CRYPTO_poly1305_init", listed("Poly1305", "mac"), "", 0)
	openssl("SIPHASH_24", listed("SipHash", "mac"), "", 0)
	openssl("RSA_sign_pss_mgf1 RSA_verify_pss_mgf1", cRSASigns.padded(paddingPSS), "", 0)
	openssl("RSA_sign_raw RSA_verify_raw", cRSASigns, "", 0)
	openssl("RSA_encrypt RSA_decrypt", cRSAEncrypts, "padding", 6)
	openssl("ED25519_keypair", cEdKey, "", 0)
	openssl("ED25519_keypair_from_seed", loads("ED25519"), "", 0)
	openssl("ED25519_sign ED25519_verify", cEdSigns, "", 0)
	openssl("X25519_keypair", cX25519Key, "", 0)
	openssl("X25519 X25519_public_from_private EVP_hpke_x25519_hkdf_sha256", cX25519Agrees, "", 0)
	openssl("SPAKE2_CTX_new", agreesOn(curveEdwards), "", 0)
	openssl("EVP_hpke_p256_hkdf_sha256", agreesOn("p-256"), "", 0)
	for size, name := range map[string]string{"512": "MLKEM512", "768": "MLKEM768", "1024": "MLKEM1024"} {
		kem := newMethod("ML-KEM", size, "key_establishment")
		openssl(name+"_generate_key", kem.making(), "", 0)
		openssl(name+"_encap "+name+"_decap", kem, "", 0)
		openssl(name+"_parse_public_key "+name+"_public_from_private "+name+"_private_key_from_seed", kem.loading(), "", 0)
	}
	for _, size := range []string{"44", "65", "87"} {
		dsa, name := newMethod("ML-DSA", size, "signature"), "MLDSA"+size
		openssl(name+"_generate_key", dsa.making(), "", 0)
		openssl(name+"_sign "+name+"_verify", dsa, "", 0)
		openssl(name+"_parse_public_key "+name+"_private_key_from_seed", dsa.loading(), "", 0)
	}
	openssl("SLHDSA_SHA2_128S_generate_key", newMethod("SLH-DSA", "SHA2-128s", "key_generation"), "", 0)
	openssl("SLHDSA_SHA2_128S_sign SLHDSA_SHA2_128S_verify", newMethod("SLH-DSA", "SHA2-128s", "signature"), "", 0)
	add("libtls", "tls_client tls_server", connectsTLS, "", 0) // The simpler interface of LibreSSL.
	add("libtls", "tls_config_set_keypair_file tls_config_set_cert_file tls_config_set_key_file tls_config_set_ca_file tls_config_set_keypair_mem tls_config_set_ca_mem", reads, "", 0)

	addMoreMbed(add, calls)
	addMoreWolf(add)
	addMoreGnu(add, calls)
	addMoreSSH(add, calls)
	addDevices(add)
	addMoreSystems(add)
	addSmallC(add)
	addBotanC(add)

	// wolfSSL has the functions of OpenSSL under names of its own too.
	for name, call := range calls {
		if call.library == "openssl" && !strings.HasPrefix(name, "wolfSSL_") {
			if own := "wolfSSL_" + name; calls[own].library == "" {
				call.library = "wolfssl"
				calls[own] = call
			}
		}
	}
}

// addMoreMbed adds the functions of mbedTLS 2, 3 and 4 and of its PSA part.
func addMoreMbed(add func(library, names string, rule sourceRule, read string, place int), calls map[string]cCall) {
	mbed := func(names string, rule sourceRule, read string, place int) { add("mbedtls", names, rule, read, place) }
	loads := func(kind string) sourceRule { return cKey(kind, engine.KeyLoading)[0] }
	reads, signs := byKey(engine.KeyLoading), byKey("signature")
	mbed("mbedtls_rsa_import mbedtls_rsa_import_raw mbedtls_pk_setup_rsa_alt mbedtls_rsa_parse_key mbedtls_rsa_parse_pubkey", loads("RSA"), "", 0)
	mbed("mbedtls_rsa_public mbedtls_rsa_private", cRSA, "", 0)
	mbed("mbedtls_ecp_group_load", cCurveKnown, "curve", 1)
	mbed("mbedtls_ecp_read_key mbedtls_ecp_set_public_key", loads("EC"), "curve", 0)
	mbed("mbedtls_ecp_read_key_ext mbedtls_ecdsa_from_keypair", loads("EC"), "", 0)
	mbed("mbedtls_ecp_gen_keypair_base mbedtls_ecp_gen_privkey", cCurveKey, "", 0)
	mbed("mbedtls_ecp_mul mbedtls_ecp_mul_restartable mbedtls_ecp_muladd mbedtls_ecp_muladd_restartable", cCurveKnown, "", 0)
	mbed("mbedtls_ecdsa_sign_det mbedtls_ecdsa_sign_det_restartable mbedtls_ecdsa_sign_restartable mbedtls_ecdsa_verify_restartable mbedtls_ecdsa_read_signature_restartable",
		cCurveSigns, "", 0)
	mbed("mbedtls_ecdsa_write_signature_restartable", cCurveSigns, "hash", 1)
	mbed("mbedtls_ecdsa_write_signature_det", cCurveSigns, "hash", 5)
	mbed("mbedtls_ecdh_read_params mbedtls_ecdh_read_public mbedtls_ecdh_get_params mbedtls_ecdh_can_do", cCurveAgrees, "", 0)
	mbed("mbedtls_ecjpake_setup", cCurveAgrees, "curve", 3)
	mbed("mbedtls_ecjpake_write_round_one mbedtls_ecjpake_read_round_one mbedtls_ecjpake_write_round_two mbedtls_ecjpake_read_round_two mbedtls_ecjpake_derive_secret", cCurveAgrees, "", 0)
	mbed("mbedtls_dhm_parse_dhm mbedtls_dhm_parse_dhmfile mbedtls_dhm_set_group mbedtls_dhm_read_params mbedtls_dhm_read_public "+
		"mbedtls_ssl_conf_dh_param mbedtls_ssl_conf_dh_param_bin mbedtls_ssl_conf_dh_param_ctx", diffieHellman(0), "", 0)
	mbed("mbedtls_pk_setup_opaque mbedtls_pk_wrap_as_opaque mbedtls_pk_wrap_psa mbedtls_pk_import_into_psa mbedtls_pk_copy_from_psa mbedtls_pk_copy_public_from_psa mbedtls_pk_parse_subpubkey "+
		"mbedtls_x509_crt_parse_der_nocopy mbedtls_x509_crt_parse_der_with_ext_cb mbedtls_x509_csr_parse_der_with_ext_cb", reads, "", 0)
	mbed("mbedtls_pk_sign_restartable mbedtls_pk_verify_restartable", cKeySigns, "signing", 1)
	mbed("mbedtls_x509write_crt_der mbedtls_x509write_crt_pem mbedtls_x509write_csr_der mbedtls_x509write_csr_pem mbedtls_x509_crt_verify_with_ca_cb "+
		"mbedtls_pkcs7_signed_data_verify mbedtls_pkcs7_signed_hash_verify", signs, "", 0)
	mbed("mbedtls_x509write_crt_set_md_alg mbedtls_x509write_csr_set_md_alg", sourceRule{purpose: "signature"}, "hash", 1)
	mbed("mbedtls_ssl_config_defaults", connectsTLS, "", 0)
	mbed("mbedtls_ssl_tls_prf", listed("TLS PRF", "key_derivation"), "", 0)
	mbed("mbedtls_md_file", chosen("hash"), "variable", 0)
	mbed("mbedtls_md_init_ctx", chosen("hash"), "variable", 1)
	mbed("mbedtls_md2 mbedtls_md2_ret mbedtls_md2_starts mbedtls_md2_starts_ret", hashRule("MD2"), "", 0)
	mbed("mbedtls_md4 mbedtls_md4_ret mbedtls_md4_starts mbedtls_md4_starts_ret", hashRule("MD4"), "", 0)
	mbed("mbedtls_sha3", cFromArguments, "sha3", 0)
	mbed("mbedtls_sha3_starts", cFromArguments, "sha3", 1)
	mbed("mbedtls_cipher_info_from_values", cFromArguments, "idmode", 0)
	mbed("mbedtls_cipher_cmac mbedtls_cipher_cmac_starts mbedtls_aes_cmac_prf_128", listed("CMAC", "mac"), "", 0)
	mbed("mbedtls_poly1305_starts mbedtls_poly1305_mac", listed("Poly1305", "mac"), "", 0)
	mbed("mbedtls_chacha20_crypt", listed("ChaCha20", "encryption"), "", 0)
	mbed("mbedtls_aria_setkey_enc mbedtls_aria_setkey_dec", listed("ARIA", "encryption"), "size", 2)
	mbed("mbedtls_blowfish_setkey", weakCipher("Blowfish"), "", 0)
	mbed("mbedtls_nist_kw_setkey", listed("AES", "key_wrap"), "size", 3)
	mbed("mbedtls_pkcs5_pbes2 mbedtls_pkcs5_pbes2_ext mbedtls_pkcs12_pbe mbedtls_pkcs12_pbe_ext", chosen("encryption"), "", 0)
	mbed("mbedtls_pkcs12_pbe_sha1_rc4_128", weakCipher("RC4"), "", 0)
	mbed("mbedtls_pkcs12_derivation", listed("PKCS12 KDF", "key_derivation"), "", 0)
	mbed("mbedtls_ssl_ticket_setup", cFromArguments, "ticket", 3)
	mbed("mbedtls_lms_calculate_public_key", newMethod("LMS", "", "key_generation"), "", 0)

	mbed("psa_generate_key psa_generate_key_ext psa_generate_key_custom", byKey("key_generation"), "", 0)
	mbed("psa_import_key psa_register_se_key mbedtls_psa_register_se_key", reads, "", 0)
	mbed("psa_encapsulate psa_decapsulate", cFromArguments, "psa", 1)
	mbed("psa_hash_compare", cFromArguments, "psa", 0)
	mbed("psa_sign_hash_start psa_verify_hash_start", cFromArguments, "psa", 2)
	mbed("psa_cipher_encrypt_setup psa_cipher_decrypt_setup psa_aead_decrypt_setup", cFromArguments, "psa", 2)
	calls["psa_aead_encrypt_setup"] = cCall{"mbedtls", cFromArguments, "psa", 2} // The operation and the key come first.
	mbed("psa_key_agreement", cFromArguments, "psa", 3)
	mbed("psa_pake_setup", byKey("key_establishment"), "", 0)
}

// addMoreWolf adds the functions of wolfCrypt and wolfSSL.
func addMoreWolf(add func(library, names string, rule sourceRule, read string, place int)) {
	wolf := func(names string, rule sourceRule, read string, place int) {
		add("wolfcrypt", names, rule, read, place)
	}
	tls := func(names string, rule sourceRule, read string, place int) { add("wolfssl", names, rule, read, place) }
	loads := func(kind string) sourceRule { return cKey(kind, engine.KeyLoading)[0] }
	wolf("wc_RsaSSL_Verify_ex wc_RsaSSL_Verify_ex2", cRSASigns.padded(paddingPKCS1), "", 0)
	wolf("wc_RsaPSS_VerifyCheck wc_RsaPSS_VerifyCheckInline wc_RsaPSS_CheckPadding wc_RsaPSS_CheckPadding_ex", cRSASigns.padded(paddingPSS), "", 0)
	wolf("wc_RsaPrivateDecryptInline_ex", cRSAEncrypts, "padding", 4)
	wolf("wc_RsaDirect", cRSA, "", 0)
	wolf("wc_RsaPublicKeyDecodeRaw wc_RsaPrivateKeyDecodeRaw wc_RsaPublicKeyDecode_ex", loads("RSA"), "", 0)
	wolf("wc_ecc_set_curve", cCurveKnown, "curve", 2)
	wolf("wc_ecc_sign_set_k", cCurveSigns, "", 0)
	wolf("wc_ecc_shared_secret_ssh wc_ecc_shared_secret_gen", cCurveAgrees, "", 0)
	wolf("wc_ecc_encrypt wc_ecc_encrypt_ex wc_ecc_decrypt wc_ecc_ctx_new wc_ecc_ctx_new_ex", cCurveAgrees, "", 0) // ECIES.
	wolf("wc_ecc_mulmod wc_ecc_mulmod_ex wc_ecc_mulmod_ex2", cCurveKnown, "", 0)
	wolf("wc_EccPrivateKeyDecode wc_EccPublicKeyDecode wc_EccPublicKeyDecode_ex", loads("EC"), "", 0)
	wolf("wc_ed25519_verify_msg_init wc_ed25519_verify_msg_final", cEdSigns, "", 0)
	wolf("wc_ed448ph_sign_msg wc_ed448ph_sign_hash wc_ed448ph_verify_msg wc_ed448ph_verify_hash", cEd448Signs, "", 0)
	wolf("wc_curve25519_generic", cX25519Agrees, "", 0)
	wolf("wc_DhKeyDecode wc_DhSetKey wc_DhSetKey_ex wc_DhSetCheckKey wc_DhParamsLoad wc_DhImportKeyPair", loads("DH"), "", 0)
	wolf("wc_DhSetNamedKey", loads("DH"), "group", 1)
	wolf("wc_DsaImportParamsRaw", loads("DSA"), "", 0)
	kyber := newMethod("Kyber", "", "key_establishment")
	wolf("wc_KyberKey_Init", kyber, "new", 0)
	wolf("wc_KyberKey_MakeKey", kyber.making(), "", 0)
	wolf("wc_KyberKey_Encapsulate wc_KyberKey_Decapsulate", kyber, "", 0)
	kem, dsa := newMethod("ML-KEM", "", "key_establishment"), newMethod("ML-DSA", "", "signature")
	wolf("wc_MlKemKey_New", kem, "new", 0)
	wolf("wc_MlKemKey_DecodePrivateKey wc_MlKemKey_DecodePublicKey", kem.loading(), "", 0)
	wolf("wc_MlDsaKey_SignCtx wc_MlDsaKey_VerifyCtx", dsa, "", 0)
	wolf("wc_MlDsaKey_ImportPrivRaw wc_MlDsaKey_ImportPubRaw", dsa.loading(), "", 0)
	wolf("wc_Hash wc_Hash_ex", cFromArguments, "hash", 0)
	wolf("wc_HashInit wc_HashInit_ex", cFromArguments, "hash", 1)
	wolf("wc_InitMd4", hashRule("MD4"), "", 0)
	wolf("wc_InitMd2 wc_Md2Hash", hashRule("MD2"), "", 0)
	wolf("wc_InitBlake2b wc_InitBlake2b_WithKey", listed("BLAKE2b", "hash"), "", 0)
	wolf("wc_InitBlake2s wc_InitBlake2s_WithKey", listed("BLAKE2s", "hash"), "", 0)
	wolf("wc_InitRipeMd", listed("RIPEMD-160", "hash"), "", 0)
	wolf("wc_InitSm3 wc_Sm3Hash", listed("SM3", "hash"), "", 0)
	wolf("wc_InitShake128 wc_Shake128Hash", listed("SHAKE128", "hash"), "", 0)
	wolf("wc_InitShake256 wc_Shake256Hash", listed("SHAKE256", "hash"), "", 0)
	wolf("wc_InitSha512_224 wc_Sha512_224Hash", listed("SHA-512/224", "hash"), "", 0)
	wolf("wc_InitSha512_256 wc_Sha512_256Hash", listed("SHA-512/256", "hash"), "", 0)
	wolf("wc_InitCmac wc_InitCmac_ex wc_AesCmacGenerate wc_AesCmacGenerate_ex wc_AesCmacVerify wc_AesCmacVerify_ex", listed("CMAC", "mac"), "", 0)
	wolf("wc_GmacSetKey wc_Gmac wc_GmacVerify", listed("GMAC", "mac"), "", 0)
	wolf("wc_Poly1305SetKey", listed("Poly1305", "mac"), "", 0)
	wolf("wc_InitSipHash wc_SipHash", listed("SipHash", "mac"), "", 0)
	aes := listed("AES", "encryption")
	wolf("wc_AesCbcEncryptWithKey", aes.in("cbc"), "bytes", 4)
	wolf("wc_AesCbcDecryptWithKey", aes.in("cbc"), "bytes", 4)
	wolf("wc_AesGcmInit wc_AesGcmEncryptInit wc_AesGcmDecryptInit", aes.in("gcm"), "", 0)
	wolf("wc_AesXtsSetKey wc_AesXtsSetKeyNoInit", aes.as("XTS"), "", 0)
	wolf("wc_AesSivEncrypt wc_AesSivDecrypt", aes.as("SIV"), "", 0)
	wolf("wc_AesEaxInit wc_AesEaxEncryptAuth wc_AesEaxDecryptAuth", aes.as("EAX"), "", 0)
	wolf("wc_AesKeyWrap wc_AesKeyWrap_ex wc_AesKeyUnWrap wc_AesKeyUnWrap_ex", listed("AES", "key_wrap"), "", 0)
	wolf("wc_Chacha_SetKey", listed("ChaCha20", "encryption"), "", 0)
	wolf("wc_ChaCha20Poly1305_Init", listed("ChaCha20-Poly1305", "encryption"), "", 0)
	wolf("wc_XChaCha20Poly1305_Init wc_XChaCha20Poly1305_Encrypt wc_XChaCha20Poly1305_Decrypt", listed("XChaCha20-Poly1305", "encryption"), "", 0)
	wolf("wc_CamelliaSetKey", listed("Camellia", "encryption"), "bytes", 2)
	wolf("wc_Sm4SetKey wc_Sm4GcmSetKey", listed("SM4", "encryption"), "", 0)
	wolf("wc_Rc2SetKey", weakCipher("RC2"), "", 0)
	wolf("wc_PBKDF1 wc_PBKDF1_ex", listed("PBKDF1", "key_derivation"), "", 0)
	wolf("wc_PKCS12_PBKDF wc_PKCS12_PBKDF_ex", listed("PKCS12 KDF", "key_derivation"), "", 0)
	wolf("wc_HKDF_ex wc_HKDF_Extract_ex wc_HKDF_Expand_ex wc_Tls13_HKDF_Extract wc_Tls13_HKDF_Expand_Label", listed("HKDF", "key_derivation"), "", 0)
	wolf("wc_PRF wc_PRF_TLS wc_PRF_TLSv1", listed("TLS PRF", "key_derivation"), "", 0)
	wolf("wc_X963_KDF", listed("X9.63 KDF", "key_derivation"), "", 0)
	wolf("wc_SSH_KDF", listed("SSH KDF", "key_derivation"), "", 0)
	wolf("wc_SrpInit wc_SrpInit_ex", cSRP, "", 0)
	wolf("wc_SignatureGenerate wc_SignatureGenerate_ex wc_SignatureGenerateHash wc_SignatureVerify wc_SignatureVerifyHash", byKey("signature"), "generate", 1)
	wolf("wc_SignCert wc_SignCert_ex wc_MakeSelfCert wc_SignCert_cb wc_PKCS7_EncodeSignedData wc_PKCS7_EncodeSignedData_ex wc_PKCS7_VerifySignedData wc_PKCS7_VerifySignedData_ex",
		byKey("signature"), "", 0)
	wolf("wc_PKCS7_EncodeEnvelopedData wc_PKCS7_DecodeEnvelopedData wc_PKCS7_EncodeAuthEnvelopedData wc_PKCS7_DecodeAuthEnvelopedData", byKey("encryption"), "", 0)
	wolf("wc_PKCS7_EncodeEncryptedData wc_PKCS7_DecodeEncryptedData wc_EncryptPKCS8Key wc_DecryptPKCS8Key", chosen("encryption"), "", 0)
	wolf("wc_ParseCert wc_d2i_PKCS12 wc_PKCS12_parse", byKey(engine.KeyLoading), "", 0)
	wolf("wc_HpkeInit wc_HpkeGenerateKeyPair wc_HpkeSealBase wc_HpkeOpenBase", byKey("key_establishment"), "", 0)

	tls("wolfSSL_UseKeyShare wolfSSL_CTX_UseSupportedCurve wolfSSL_UseSupportedCurve", cFromArguments, "named", 1)
	tls("wolfSSL_CTX_SetTmpDH wolfSSL_CTX_SetTmpDH_file wolfSSL_CTX_SetTmpDH_buffer wolfSSL_SetTmpDH wolfSSL_SetTmpDH_file wolfSSL_SetTmpDH_buffer", diffieHellman(0), "", 0)
	tls("wolfSSL_CTX_SetTmpEC_DHE_Sz wolfSSL_SetTmpEC_DHE_Sz", cCurveAgrees, "", 0)
	tls("wolfDTLS_client_method wolfDTLS_server_method wolfSSLv23_method", connectsTLS, "", 0)
	tls("wolfSSL_CTX_trust_peer_cert wolfSSL_CTX_trust_peer_buffer wolfSSL_CertManagerLoadCA wolfSSL_CertManagerLoadCABuffer", byKey(engine.KeyLoading), "", 0)
	tls("wolfSSL_CTX_LoadCRL", readsRevoked, "", 0)
	tls("wolfSSL_CertManagerVerify wolfSSL_CertManagerVerifyBuffer", byKey("signature"), "", 0)
}

// addMoreGnu adds the functions of GnuTLS and of libgcrypt.
func addMoreGnu(add func(library, names string, rule sourceRule, read string, place int), calls map[string]cCall) {
	gnutls := func(names string, rule sourceRule, read string, place int) { add("gnutls", names, rule, read, place) }
	reads, signs, encrypts := byKey(engine.KeyLoading), byKey("signature"), byKey("encryption")
	loads := func(kind string) sourceRule { return cKey(kind, engine.KeyLoading)[0] }
	for name := range strings.FieldsSeq("gnutls_privkey_sign_data2 gnutls_privkey_sign_hash2 gnutls_pubkey_verify_data2 gnutls_pubkey_verify_hash2 gnutls_x509_crt_verify_data2") {
		calls[name] = cCall{"gnutls", signs, "signs", 1}
	}
	gnutls("gnutls_x509_crt_sign2 gnutls_x509_crt_privkey_sign gnutls_x509_crl_sign2 gnutls_x509_crl_privkey_sign", signs, "signing", 3)
	gnutls("gnutls_x509_crq_sign2 gnutls_x509_crq_privkey_sign", signs, "signing", 2)
	gnutls("gnutls_x509_privkey_sign_data", signs, "signing", 1)
	gnutls("gnutls_pkcs7_sign", signs, "signing", 6)
	gnutls("gnutls_x509_crt_sign gnutls_x509_crl_sign gnutls_x509_crq_sign gnutls_x509_crq_verify gnutls_x509_crl_verify gnutls_x509_privkey_sign_hash gnutls_x509_crt_verify_hash "+
		"gnutls_x509_crt_verify_data gnutls_pubkey_verify_data gnutls_pubkey_verify_hash gnutls_ocsp_resp_verify gnutls_ocsp_resp_verify_direct gnutls_pkcs7_verify gnutls_pkcs7_verify_direct "+
		"gnutls_dane_verify_crt gnutls_dane_verify_session_crt", signs, "", 0)
	gnutls("gnutls_pubkey_encrypt_data gnutls_privkey_decrypt_data gnutls_privkey_decrypt_data2 gnutls_pkcs7_encrypt", encrypts, "", 0)
	gnutls("gnutls_privkey_derive_secret", byKey("key_establishment"), "", 0)
	gnutls("gnutls_x509_privkey_generate3 gnutls_pkcs11_privkey_generate gnutls_pkcs11_privkey_generate2 gnutls_pkcs11_privkey_generate3", chosen("key_generation"), "keygen", 1)
	gnutls("gnutls_tpm_privkey_generate", chosen("key_generation"), "keygen", 0)
	gnutls("gnutls_dh_params_generate2 gnutls_dh_set_prime_bits", diffieHellman(0), "size", 1)
	gnutls("gnutls_dh_params_import_pkcs3 gnutls_dh_params_import_raw gnutls_dh_params_import_raw2 gnutls_dh_params_import_raw3 gnutls_dh_params_import_dsa "+
		"gnutls_privkey_import_dh_raw gnutls_pubkey_import_dh_raw gnutls_x509_privkey_import_dh_raw", loads("DH"), "", 0)
	gnutls("gnutls_certificate_set_dh_params gnutls_certificate_set_known_dh_params gnutls_anon_set_server_dh_params gnutls_anon_set_server_known_dh_params "+
		"gnutls_psk_set_server_dh_params gnutls_psk_set_server_known_dh_params gnutls_certificate_set_params_function", diffieHellman(0), "", 0)
	gnutls("gnutls_srp_verifier gnutls_srp_allocate_client_credentials gnutls_srp_allocate_server_credentials gnutls_srp_set_client_credentials gnutls_srp_set_server_credentials_file",
		cSRP, "", 0)
	gnutls("gnutls_x509_privkey_import_rsa_raw2", loads("RSA"), "", 0)
	gnutls("gnutls_pubkey_import_ecc_x962 gnutls_privkey_import_ecc_x962 gnutls_x509_privkey_import_gost_raw gnutls_privkey_import_gost_raw gnutls_pubkey_import_gost_raw", loads("EC"), "", 0)
	gnutls("gnutls_privkey_import_x509 gnutls_privkey_import_pkcs11 gnutls_privkey_import_pkcs11_url gnutls_privkey_import_tpm_raw gnutls_privkey_import_tpm_url gnutls_privkey_import_openpgp "+
		"gnutls_privkey_import_openpgp_raw gnutls_pubkey_import_privkey gnutls_pubkey_import_x509_crq gnutls_pubkey_import_pkcs11 gnutls_pubkey_import_pkcs11_url gnutls_pubkey_import_tpm_raw "+
		"gnutls_pubkey_import_tpm_url gnutls_pubkey_import_openpgp gnutls_pubkey_import_openpgp_raw gnutls_pcert_import_x509 gnutls_pcert_import_x509_list gnutls_pcert_list_import_x509_raw "+
		"gnutls_pcert_list_import_x509_file gnutls_pcert_import_rawpk gnutls_pcert_import_rawpk_raw gnutls_certificate_set_x509_key gnutls_certificate_set_x509_trust "+
		"gnutls_certificate_set_key gnutls_certificate_set_openpgp_key_file gnutls_certificate_set_openpgp_key_mem gnutls_certificate_set_openpgp_keyring_file gnutls_openpgp_crt_import "+
		"gnutls_openpgp_privkey_import gnutls_openpgp_keyring_import gnutls_x509_crt_import_pkcs11 gnutls_x509_crt_import_pkcs11_url "+
		"gnutls_x509_trust_list_add_cas gnutls_pkcs11_obj_import_url gnutls_pkcs11_privkey_import_url gnutls_pkcs12_simple_parse gnutls_x509_privkey_import_url", reads, "", 0)
	gnutls("gnutls_certificate_set_x509_crl gnutls_x509_crl_list_import gnutls_x509_crl_list_import2", readsRevoked, "", 0)
	gnutls("gnutls_fingerprint", cFromArguments, "hash", 0)
	gnutls("gnutls_x509_crt_get_fingerprint", cFromArguments, "hash", 1)
	gnutls("gnutls_hkdf_extract gnutls_hkdf_expand", listed("HKDF", "key_derivation"), "", 0)
	gnutls("gnutls_pbkdf2", listed("PBKDF2", "key_derivation"), "", 0)
	gnutls("gnutls_prf gnutls_prf_raw", listed("TLS PRF", "key_derivation"), "", 0)
	gnutls("gnutls_prf_rfc5705 gnutls_prf_early", chosen("key_derivation"), "", 0)
	gnutls("gnutls_pkcs12_generate_mac", chosen("mac"), "", 0)
	gnutls("gnutls_pkcs12_generate_mac2 gnutls_pkcs12_generate_mac3", cMAC, "hash", 1)
	gnutls("gnutls_pkcs12_verify_mac", chosen("mac"), "", 0)
	gnutls("gnutls_pkcs12_bag_encrypt gnutls_pkcs12_bag_decrypt", chosen("encryption"), "", 0)

	gcrypt := func(names string, rule sourceRule, read string, place int) { add("gcrypt", names, rule, read, place) }
	gcrypt("gcry_md_enable", cFromArguments, "hash", 1)
	gcrypt("gcry_md_map_name", cFromArguments, "hash", 0)
	gcrypt("gcry_md_hash_buffers_ext", cFromArguments, "keyed", 0)
	gcrypt("gcry_mac_map_name", cMAC, "other", 0)
	gcrypt("gcry_pk_map_name", cFromArguments, "key", 0)
	gcrypt("gcry_pk_hash_sign gcry_pk_hash_verify gcry_pk_sign_md gcry_pk_verify_md", signs, "", 0)
	gcrypt("gcry_kdf_open", cFromArguments, "other", 1)
	gcrypt("gcry_kem_keypair gcry_kem_genkey", byKey("key_generation"), "kem", 0)
	gcrypt("gcry_kem_encap gcry_kem_decap", byKey("key_establishment"), "kem", 0)
	gcrypt("gcry_ecc_mul_point", cCurveAgrees, "curve", 0)
	gcrypt("gcry_mpi_ec_new", cCurveKnown, "curve", 2)
	gcrypt("gcry_mpi_ec_mul", cCurveKnown, "", 0)
	gcrypt("gcry_sexp_build gcry_sexp_sscan", cFromArguments, "sexp", 2)
	gcrypt("gcry_sexp_new gcry_sexp_create", cFromArguments, "sexp", 1)
	add("gpgme", "gpgme_op_sign gpgme_op_sign_start gpgme_op_verify gpgme_op_verify_start gpgme_op_encrypt_sign gpgme_op_decrypt_verify gpgme_op_keysign", signs, "", 0)
	add("gpgme", "gpgme_op_encrypt gpgme_op_encrypt_start gpgme_op_encrypt_ext gpgme_op_decrypt gpgme_op_decrypt_start gpgme_op_decrypt_ext", encrypts, "", 0)
	add("gpgme", "gpgme_op_genkey gpgme_op_genkey_start gpgme_op_createkey gpgme_op_createsubkey", byKey("key_generation"), "", 0)
	add("gpgme", "gpgme_op_import gpgme_op_import_keys gpgme_get_key", reads, "", 0)
}

// addMoreSSH adds the functions of libssh, libssh2 and OpenSSH.
func addMoreSSH(add func(library, names string, rule sourceRule, read string, place int), calls map[string]cCall) {
	ssh, signs, reads := listed("SSH", "key_establishment"), byKey("signature"), byKey(engine.KeyLoading)
	add("libssh", "ssh_pki_generate ssh_pki_generate_key", byKey("key_generation"), "sshkey", 0)
	add("libssh", "ssh_handle_key_exchange ssh_accept", ssh, "", 0)
	add("libssh", "ssh_userauth_try_publickey ssh_userauth_autopubkey ssh_userauth_offer_pubkey ssh_userauth_pubkey ssh_userauth_privatekey_file ssh_userauth_agent_pubkey "+
		"sshsig_sign sshsig_verify", signs, "", 0)
	add("libssh", "ssh_get_publickey_hash", cFromArguments, "hash", 1)
	add("libssh", "ssh_get_pubkey_hash", hashRule("MD5"), "", 0)
	add("libssh", "privatekey_from_file publickey_from_file privatekey_from_base64 ssh_sk_resident_keys_load ssh_get_server_publickey ssh_pki_copy_cert_to_privkey", reads, "", 0)
	add("libssh2", "libssh2_userauth_publickey_sk libssh2_agent_sign libssh2_sign_sk", signs, "", 0)
	add("libssh2", "libssh2_hostkey_hash", cFromArguments, "hash", 1)

	calls["sshkey_generate"] = cCall{"openssh", cKeyMadeAs, "sshkey", 0}
	add("openssh", "sshkey_certify sshkey_certify_custom sshsk_sign ssh_agent_sign sshsig_signb sshsig_sign_fd sshsig_verifyb sshsig_verify_fd sshkey_check_cert_sigtype", cKeySigns, "", 0)
	add("openssh", "sshsk_enroll", cKeyMadeAs, "sshkey", 0)
	add("openssh", "sshkey_froms sshkey_parse_pubkey_from_private_fileblob_type sshkey_load_private_type_fd sshkey_load_cert_private sshsk_load_resident", cKeyReads, "", 0)
	add("openssh", "sshkey_fingerprint sshkey_fingerprint_raw", cFromArguments, "hash", 1)
	add("openssh", "ssh_digest_start ssh_digest_memory ssh_digest_buffer", cFromArguments, "hash", 0)
	add("openssh", "ssh_hmac_start", cMAC, "hash", 0)
}

// addMoreSystems adds the functions of Windows, Apple and the Linux kernel.
func addMoreSystems(add func(library, names string, rule sourceRule, read string, place int)) {
	signs, encrypts, reads := byKey("signature"), byKey("encryption"), byKey(engine.KeyLoading)
	// A handle can stand for a method itself, as in BCRYPT_AES_GCM_ALG_HANDLE.
	add("windows", "BCryptGenerateSymmetricKey BCryptImportKey", encrypts, "cng", 0)
	add("windows", "BCryptEncrypt BCryptDecrypt NCryptEncrypt NCryptDecrypt CryptEncrypt CryptDecrypt", encrypts, "", 0)
	add("windows", "BCryptDeriveKey BCryptKeyDerivation NCryptDeriveKey NCryptKeyDerivation BCryptDeriveKeyCapi", chosen("key_derivation"), "", 0)
	add("windows", "BCryptEncapsulate BCryptDecapsulate", byKey("key_establishment"), "", 0)
	add("windows", "CryptSignHashA CryptSignHashW CryptVerifySignatureA CryptVerifySignatureW CertCreateSelfSignCertificate CryptSignAndEncodeCertificate CryptSignCertificate "+
		"CryptVerifyCertificateSignature CryptVerifyCertificateSignatureEx CryptVerifyDetachedMessageSignature CryptDecodeMessage", signs, "", 0)
	add("windows", "CryptEncryptMessage CryptDecryptMessage CryptSignAndEncryptMessage CryptDecryptAndVerifyMessageSignature", encrypts, "", 0)
	add("windows", "CryptHashCertificate CryptHashPublicKeyInfo", cFromArguments, "capi", 1)
	add("windows", "CryptHashToBeSigned", chosen("hash"), "", 0) // The certificate says which one.
	add("windows", "CryptHashCertificate2", cFromArguments, "cng", 0)
	add("windows", "PFXExportCertStore PFXVerifyPassword", chosen("encryption"), "", 0)
	add("windows", "CryptImportPKCS8 CertAddEncodedCertificateToSystemStoreA CertAddEncodedCertificateToSystemStoreW NCryptOpenPrivateKey", reads, "", 0)

	add("apple", "CCCryptorCreateWithMode", cFromArguments, "modefirst", 1)
	add("apple", "CCSymmetricKeyWrap CCSymmetricKeyUnwrap", listed("AES", "key_wrap"), "", 0)
	add("apple", "CCCryptorGCM CCCryptorGCMOneshotEncrypt CCCryptorGCMOneshotDecrypt", listed("AES", "encryption").in("gcm"), "", 0)
	add("apple", "CCRSACryptorGeneratePair", cRSAKey, "size", 0)
	add("apple", "CCRSACryptorSign CCRSACryptorVerify", cRSASigns, "", 0)
	add("apple", "CCRSACryptorEncrypt CCRSACryptorDecrypt", cRSAEncrypts, "", 0)
	add("apple", "CCECCryptorGeneratePair", cCurveKey, "", 0)
	add("apple", "CCECCryptorSignHash CCECCryptorVerifyHash", cCurveSigns, "", 0)
	add("apple", "CCECCryptorComputeSharedSecret", cCurveAgrees, "", 0)

	add("security", "SecKeyCreateRandomKey SecKeyGeneratePair SecKeyGeneratePairAsync", byKey("key_generation"), "attributes", 0)
	add("security", "SecKeyCreateWithData", reads, "attributes", 1)
	add("security", "SecKeyCreateSignature SecKeyVerifySignature", signs, "security", 1)
	add("security", "SecKeyCreateEncryptedData SecKeyCreateDecryptedData", encrypts, "security", 1)
	add("security", "SecKeyCopyKeyExchangeResult", byKey("key_establishment"), "security", 1)
	add("security", "SecKeyRawSign SecKeyRawVerify", signs, "security", 1)
	add("security", "SecKeyEncrypt SecKeyDecrypt", cRSAEncrypts, "security", 1) // Only for RSA.
	add("security", "SecSignTransformCreate SecVerifyTransformCreate SecTrustEvaluate SecTrustEvaluateWithError SecTrustEvaluateAsync SecTrustEvaluateAsyncWithError "+
		"SecCodeCheckValidity SecStaticCodeCheckValidity SecStaticCodeCheckValidityWithErrors CMSEncodeContent CMSEncoderCopyEncodedContent CMSDecoderCopySignerStatus", signs, "", 0)
	add("security", "SecPKCS12Import SecItemImport SecKeychainItemImport SecCertificateCreateWithData SecIdentityCreateWithCertificate SecIdentityCopyPrivateKey SecCertificateCopyKey "+
		"SecKeyCreateFromData", reads, "", 0)
	add("security", "SSLCreateContext SSLNewContext", connectsTLS, "", 0)
	add("security", "SSLSetCertificate SSLSetCertificateAuthorities SSLSetTrustedRoots", reads, "", 0)

	add("kernel", "crypto_alloc_shash crypto_alloc_ahash crypto_alloc_skcipher crypto_alloc_sync_skcipher crypto_alloc_lskcipher crypto_alloc_cipher crypto_alloc_blkcipher "+
		"crypto_alloc_ablkcipher crypto_alloc_aead crypto_alloc_akcipher crypto_alloc_kpp crypto_alloc_sig crypto_alloc_hash", cFromArguments, "kernel", 0)
	add("crypt", "crypt crypt_r crypt_rn crypt_ra crypt_checksalt", chosen("key_derivation"), "", 0)
}

// addSmallC adds libraries with few functions.
func addSmallC(add func(library, names string, rule sourceRule, read string, place int)) {
	bitcoin := func(names string, rule sourceRule) { add("secp256k1", names, rule, "", 0) }
	bitcoin("secp256k1_ec_pubkey_create secp256k1_keypair_create secp256k1_musig_nonce_gen", makesOn("secp256k1"))
	bitcoin("secp256k1_ecdsa_sign secp256k1_ecdsa_verify secp256k1_ecdsa_sign_recoverable secp256k1_ecdsa_recover secp256k1_schnorrsig_sign secp256k1_schnorrsig_sign32 "+
		"secp256k1_schnorrsig_sign_custom secp256k1_schnorrsig_verify secp256k1_musig_partial_sign secp256k1_musig_partial_sig_verify", signsOn("secp256k1"))
	bitcoin("secp256k1_ecdh secp256k1_ellswift_xdh", agreesOn("secp256k1"))
	bitcoin("secp256k1_ec_pubkey_parse secp256k1_xonly_pubkey_parse", onCurve("secp256k1", engine.KeyLoading, loadedKey))
	small := func(names string, rule sourceRule, place int) { add("micro-ecc", names, rule, "curve", place) }
	small("uECC_make_key", cCurveKey, 2)
	small("uECC_sign uECC_verify", cCurveSigns, 4)
	small("uECC_sign_deterministic", cCurveSigns, 5)
	small("uECC_shared_secret", cCurveAgrees, 3)
	small("uECC_compute_public_key", cKey("EC", engine.KeyLoading)[0], 2)
	small("uECC_valid_public_key", cKey("EC", engine.KeyLoading)[0], 1)
	tiny := func(names string, rule sourceRule) { add("tinycrypt", names, rule, "", 0) }
	tiny("tc_sha256_init", listed("SHA-256", "hash"))
	tiny("tc_hmac_set_key", listed("HMAC-SHA-256", "mac"))
	tiny("tc_cmac_setup", listed("CMAC", "mac"))
	tiny("tc_aes128_set_encrypt_key tc_aes128_set_decrypt_key", listed("AES", "encryption").sizedAs(128))
	tiny("tc_ccm_config", listed("AES", "encryption").in("ccm"))
	add("s2n", "s2n_connection_new s2n_config_new", connectsTLS, "", 0)
	add("s2n", "s2n_config_add_cert_chain_and_key s2n_config_add_cert_chain_and_key_to_store s2n_config_set_verification_ca_location s2n_config_add_dhparams s2n_cert_chain_and_key_load_pem", byKey(engine.KeyLoading), "", 0)
	bear := func(names string, rule sourceRule) { add("bearssl", names, rule, "", 0) }
	bear("br_ssl_client_init_full br_ssl_server_init_full_rsa br_ssl_server_init_full_ec br_ssl_server_init_minr2g br_ssl_server_init_mine2g br_ssl_server_init_minf2g", connectsTLS)
	bear("br_md5_init", hashRule("MD5"))
	bear("br_sha1_init", hashRule("SHA-1"))
	bear("br_sha224_init", listed("SHA-224", "hash"))
	bear("br_sha256_init", listed("SHA-256", "hash"))
	bear("br_sha384_init", listed("SHA-384", "hash"))
	bear("br_sha512_init", listed("SHA-512", "hash"))
	bear("br_hmac_key_init", listed("HMAC", "mac"))
	bear("br_hkdf_init", listed("HKDF", "key_derivation"))
	bear("br_rsa_keygen_get_default br_rsa_i31_keygen br_rsa_i15_keygen br_rsa_i62_keygen", cRSAKey)
	bear("br_rsa_pkcs1_sign_get_default br_rsa_pkcs1_vrfy_get_default br_rsa_i31_pkcs1_sign br_rsa_i31_pkcs1_vrfy br_rsa_i15_pkcs1_sign br_rsa_i15_pkcs1_vrfy", cRSASigns.padded(paddingPKCS1))
	bear("br_rsa_pss_sign_get_default br_rsa_pss_vrfy_get_default br_rsa_i31_pss_sign br_rsa_i31_pss_vrfy", cRSASigns.padded(paddingPSS))
	bear("br_rsa_oaep_encrypt_get_default br_rsa_oaep_decrypt_get_default br_rsa_i31_oaep_encrypt br_rsa_i31_oaep_decrypt", cRSAEncrypts.padded(paddingOAEP))
	bear("br_ec_keygen", cCurveKey)
	bear("br_ecdsa_sign_asn1_get_default br_ecdsa_sign_raw_get_default br_ecdsa_vrfy_asn1_get_default br_ecdsa_vrfy_raw_get_default br_ecdsa_i31_sign_asn1 br_ecdsa_i31_sign_raw "+
		"br_ecdsa_i31_vrfy_asn1 br_ecdsa_i31_vrfy_raw", cCurveSigns)
	bear("br_des_ct_cbcenc_init br_des_ct_cbcdec_init br_des_tab_cbcenc_init br_des_tab_cbcdec_init", weakCipher("DES"))
	bear("br_aes_ct_cbcenc_init br_aes_ct_cbcdec_init br_aes_big_cbcenc_init br_aes_big_cbcdec_init br_aes_small_cbcenc_init br_aes_small_cbcdec_init", listed("AES", "encryption").in("cbc"))
	bear("br_aes_ct_ctr_init br_aes_big_ctr_init br_aes_small_ctr_init", listed("AES", "encryption").in("ctr"))
	mono := func(names string, rule sourceRule) { add("monocypher", names, rule, "", 0) }
	mono("crypto_x25519 crypto_x25519_public_key", cX25519Agrees)
	mono("crypto_eddsa_key_pair", cEdKey)
	mono("crypto_eddsa_sign crypto_eddsa_check", cEdSigns)
	mono("crypto_aead_lock crypto_aead_unlock crypto_aead_init_x", listed("XChaCha20-Poly1305", "encryption"))
	mono("crypto_aead_init_djb crypto_aead_init_ietf", listed("ChaCha20-Poly1305", "encryption"))
	mono("crypto_blake2b crypto_blake2b_init crypto_blake2b_keyed", listed("BLAKE2b", "hash"))
	mono("crypto_argon2", listed("Argon2", "key_derivation"))
	add("libjwt", "jwt_set_alg", cFromArguments, "jwt", 1)
	add("libjwt", "jwt_decode jwt_encode_str jwt_sign_str jwt_checker_verify jwt_builder_generate", byKey("signature"), "", 0)
}

// addBotanC adds the interface of Botan for C. Its texts are those of botanNamed.
func addBotanC(add func(library, names string, rule sourceRule, read string, place int)) {
	botan := func(names string, rule sourceRule, read string, place int) { add("botan", names, rule, read, place) }
	loads := func(kind string) sourceRule { return cKey(kind, engine.KeyLoading)[0] }
	botan("botan_privkey_create botan_ec_privkey_create", byKey("key_generation"), "botan key", 1)
	botan("botan_privkey_create_rsa", cRSAKey, "size", 2)
	botan("botan_privkey_create_ecdsa botan_privkey_create_ecdh", cCurveKey, "botan curve", 2)
	botan("botan_privkey_create_dsa", cDSAKey, "size", 2)
	botan("botan_privkey_create_dh", diffieHellman(0), "botan group", 2)
	botan("botan_privkey_create_elgamal", cElGamal, "size", 2)
	for kind, names := range map[string]string{
		"RSA": "rsa rsa_pkcs1", "DSA": "dsa", "DH": "dh", "ELGAMAL": "elgamal", "EC": "ecdsa ecdh sm2 sm2_enc", "ED25519": "ed25519", "ED448": "ed448", "X25519": "x25519", "X448": "x448",
	} {
		for name := range strings.FieldsSeq(names) {
			botan("botan_privkey_load_"+name+" botan_pubkey_load_"+name, loads(kind), "", 0)
		}
	}
	for method, names := range map[string]string{"ML-KEM": "ml_kem", "Kyber": "kyber", "ML-DSA": "ml_dsa", "SLH-DSA": "slh_dsa"} {
		botan("botan_privkey_load_"+names+" botan_pubkey_load_"+names, newMethod(method, "", engine.KeyLoading), "", 0)
	}
	botan("botan_privkey_load botan_pubkey_load botan_x509_cert_load botan_x509_cert_load_file", byKey(engine.KeyLoading), "", 0)
	botan("botan_hash_init", chosen("hash"), "botan hash", 1)
	botan("botan_mac_init", chosen("mac"), "botan mac", 1)
	botan("botan_cipher_init botan_block_cipher_init", chosen("encryption"), "botan encryption", 1)
	botan("botan_kdf botan_pbkdf botan_pbkdf_timed botan_pwdhash botan_pwdhash_timed", chosen("key_derivation"), "botan key_derivation", 0)
	botan("botan_bcrypt_generate botan_bcrypt_is_valid", listed("bcrypt", "key_derivation"), "", 0)
	botan("botan_scrypt", listed("scrypt", "key_derivation"), "", 0)
	botan("botan_key_wrap3394 botan_key_unwrap3394 botan_nist_kw_enc botan_nist_kw_dec", listed("AES", "key_wrap"), "", 0)
	botan("botan_pk_op_sign_create botan_pk_op_verify_create", byKey("signature"), "botan signs", 2)
	botan("botan_pk_op_encrypt_create botan_pk_op_decrypt_create", byKey("encryption"), "botan encrypts", 2)
	botan("botan_pk_op_key_agreement_create botan_pk_op_kem_encrypt_create botan_pk_op_kem_decrypt_create", byKey("key_establishment"), "", 0)
	botan("botan_x509_cert_verify", byKey("signature"), "", 0)
	botan("botan_srp6_client_agree botan_srp6_generate_verifier botan_srp6_server_session_step1 botan_srp6_server_session_step2", cSRP, "", 0)
}

// moreHeaders are the headers of the libraries that are only here. A project
// can have a header of its own with the same name, so it is looked for as well.
var moreHeaders = map[string]string{
	"tls.h": "libtls", "gpgme.h": "gpgme", "crypt.h": "crypt", "uecc.h": "micro-ecc", "s2n.h": "s2n", "bearssl.h": "bearssl", "monocypher.h": "monocypher",
	"tweetnacl.h": "sodium", "jwt.h": "libjwt", "pkcs11.h": pkcs11, "pkcs11t.h": pkcs11, "cryptoki.h": pkcs11,
	"pk11pub.h": "nss", "pk11func.h": "nss", "keyhi.h": "nss", "sechash.h": "nss", "cryptohi.h": "nss", "nss.h": "nss", "secmod.h": "nss",
	"secp256k1.h": "secp256k1",
}

// moreFolders are the folders that such headers stand in.
var moreFolders = []struct{ folder, library string }{
	{"tinycrypt/", "tinycrypt"}, {"bearssl/", "bearssl"}, {"nss/", "nss"}, {"nss3/", "nss"}, {"p11-kit/", pkcs11}, {"pkcs11/", pkcs11},
	{"security/", "security"}, {"botan/", "botan"}, {"cryptopp/", "cryptopp"}, {"crypto++/", "cryptopp"},
}

// systemHeaders count only between < and >, because many projects have a header
// of their own with such a name.
var systemHeaders = wordSet("tls.h crypt.h jwt.h nss.h")

// moreLibrary gives the library of a header that is only here, for a file with
// this text. A nss.h is also a part of the C library of Linux, where it is about
// the names of users, and security/pam_appl.h is not from Apple.
func moreLibrary(header string, quoted bool, text []byte) string {
	written := strings.ReplaceAll(header, "\\", "/")
	header = strings.ToLower(written)
	if header == "nss.h" && (bytes.Contains(text, []byte("nss_status")) || bytes.Contains(text, []byte("NSS_STATUS_"))) {
		return ""
	}
	if name, found := strings.CutPrefix(written, "security/"); found && !strings.HasPrefix(name, "Sec") {
		return ""
	}
	if library, known := moreHeaders[header]; known {
		if quoted && systemHeaders[header] {
			return ""
		}
		return library
	}
	for _, one := range moreFolders {
		if strings.HasPrefix(header, one.folder) {
			return one.library
		}
	}
	return ""
}

// ownPrefixes start names that belong to no other library, so a file needs no
// header for them. It can be a part of another one that has it.
var ownPrefixes = strings.Fields("mbedtls_ pkcs11h_ botan_ secp256k1_ uECC_ sshsk_ ssh_digest_ ssh_hmac_ SecKey crypto_alloc_ PK11_ SECKEY_")

func hasOwnPrefix(name string) bool {
	for _, start := range ownPrefixes {
		if strings.HasPrefix(name, start) {
			return true
		}
	}
	return false
}

var (
	// sexpMethod reads (genkey (ecc (curve "NIST P-256"))) and the like.
	sexpMethod = regexp.MustCompile(`\(\s*(genkey|public-key|private-key|protected-private-key|sig-val|enc-val)\s*\(\s*([a-z0-9-]+)`)
	sexpSize   = regexp.MustCompile(`\(\s*nbits\s+(?:\d+:)?(\d+)`)
	sexpCurve  = regexp.MustCompile(`\(\s*curve\s+(?:\d+:)?\\?"?([A-Za-z][A-Za-z0-9. -]*?)\\?"?\s*\)`)
)

// sexpRules reads a text that libgcrypt takes for a key or a signature.
func sexpRules(text string) []sourceRule {
	parts := sexpMethod.FindStringSubmatch(text)
	if parts == nil {
		return nil
	}
	purpose := map[string]string{"genkey": "key_generation", "public-key": engine.KeyLoading, "private-key": engine.KeyLoading, "protected-private-key": engine.KeyLoading}[parts[1]]
	kind := strings.TrimPrefix(parts[2], "openpgp-")
	var rule sourceRule
	switch {
	case parts[1] == "enc-val" && kind == "rsa":
		return []sourceRule{cRSAEncrypts}
	case parts[1] == "enc-val" && (kind == "ecdh" || kind == "ecc"):
		return []sourceRule{cCurveAgrees}
	case parts[1] == "sig-val" && kind == "rsa":
		return []sourceRule{cRSASigns}
	case parts[1] == "sig-val" && kind == "eddsa":
		return []sourceRule{cCurveSigns}
	case kind == "rsa", kind == "dsa", kind == "ecdsa", kind == "ecdh", kind == "elg":
		if rules := cKey(kind, purpose); len(rules) == 1 {
			rule = rules[0]
		}
	case kind == "ecc", kind == "eddsa":
		if rules := cKey("ec", purpose); len(rules) == 1 {
			rule = rules[0]
		}
	default:
		return nil
	}
	if size := sexpSize.FindStringSubmatch(text); size != nil && rule.algorithm != "ECC" {
		rule.bits = cNumber(size[1])
	}
	if curve := sexpCurve.FindStringSubmatch(text); curve != nil && rule.algorithm == "ECC" {
		rule = rule.curved(curve[1])
	}
	return []sourceRule{rule}
}

// kernelRules reads the name of a method in the Linux kernel, as in
// "hmac(sha256)", "gcm(aes)" or "pkcs1pad(rsa,sha256)".
func kernelRules(text string) []sourceRule {
	name := strings.ToLower(strings.TrimSpace(text))
	outer, inner, nested := strings.Cut(strings.TrimSuffix(name, ")"), "(")
	if !nested {
		for _, start := range [][2]string{{"ecdh-nist-p", "p-"}, {"ecdsa-nist-p", "p-"}} {
			if size, found := strings.CutPrefix(name, start[0]); found {
				if start[0][:4] == "ecdh" {
					return []sourceRule{agreesOn(start[1] + size)}
				}
				return []sourceRule{signsOn(start[1] + size)}
			}
		}
		if rules := hashNamed(strings.ToUpper(name)); rules != nil {
			return rules
		}
		switch name {
		case "rsa", "dsa", "dh", "ecdh", "ecdsa":
			return cKey(name, "")
		case "curve25519":
			return []sourceRule{cX25519Agrees}
		case "ecrdsa", "sm2":
			return []sourceRule{cCurveSigns}
		case "poly1305", "siphash":
			return otherNamed(name)
		case "ecb-des3_ede":
			return []sourceRule{weakCipher("3DES")}
		case "wp512":
			return []sourceRule{listed("Whirlpool", "hash")}
		case "rmd160":
			return []sourceRule{listed("RIPEMD-160", "hash")}
		}
		if _, blake := strings.CutPrefix(name, "blake2"); blake && len(name) > 7 {
			return []sourceRule{listed("BLAKE2"+name[6:7], "hash")} // blake2b-256
		}
		if method, known := postQuantumMethod(name); known { // mldsa65
			return []sourceRule{method}
		}
		return kernelCipher(name, "")
	}
	inner = strings.TrimRight(inner, ")")
	if size, group := strings.CutPrefix(outer, "ffdhe"); group { // ffdhe2048(dh)
		return []sourceRule{diffieHellman(cNumber(size))}
	}
	switch outer {
	case "cts", "rfc3686":
		return kernelRules(inner + ")") // cts(cbc(aes))
	case "hmac":
		return otherNamed("HMAC-" + strings.ToUpper(strings.ReplaceAll(inner, "-", "_")))
	case "cmac", "xcbc", "cbcmac":
		return []sourceRule{listed(map[string]string{"cmac": "CMAC", "xcbc": "XCBC-MAC", "cbcmac": "CBC-MAC"}[outer], "mac")}
	case "pkcs1pad", "pkcs1", "x962", "p1363":
		kind, hash, _ := strings.Cut(inner, ",")
		rules := []sourceRule{cRSA.padded(paddingPKCS1)}
		if outer == "x962" || outer == "p1363" {
			rules = kernelRules(kind)
		}
		if old := oldHash(hash); old != "" {
			rules = append(rules, atRisk(old, "", "signature", jsLegacyHash))
		}
		return rules
	case "rfc7539", "rfc7539esp":
		return []sourceRule{listed("ChaCha20-Poly1305", "encryption")}
	case "authenc", "authencesn", "essiv", "rfc4106", "rfc4309", "rfc4543", "seqiv", "echainiv":
		var rules []sourceRule
		for part := range strings.SplitSeq(inner, ",") {
			if rest, cut := strings.CutSuffix(part, ")"); cut && !strings.Contains(rest, "(") {
				part = rest
			}
			if strings.Contains(part, "(") {
				part += ")"
			}
			rules = append(rules, kernelRules(part)...)
		}
		return rules
	}
	return kernelCipher(inner, outer)
}

func kernelCipher(name, mode string) []sourceRule {
	name = strings.NewReplacer("des3_ede", "des-ede3", "cast5", "cast5", "arc4", "rc4").Replace(name)
	rules := cipherShown(name)
	if len(rules) == 1 && mode != "" {
		rules[0] = rules[0].modeOf(mode)
	}
	return rules
}

// groupRules reads the name of a curve or a group for Diffie-Hellman, as in
// "P-256", "ffdhe2048", WOLFSSL_ECC_X25519 or WOLFSSL_ML_KEM_768.
func groupRules(text, purpose string) []sourceRule {
	name := strings.ToLower(strings.TrimPrefix(strings.TrimPrefix(text, "WOLFSSL_ECC_"), "WOLFSSL_"))
	plain := strings.ReplaceAll(name, "_", "")
	if size, found := strings.CutPrefix(plain, "ffdhe"); found {
		return []sourceRule{diffieHellman(cNumber(size))}
	}
	if size, found := strings.CutPrefix(plain, "modp"); found {
		return []sourceRule{diffieHellman(cNumber(size))}
	}
	if at := strings.Index(plain, "mlkem"); at >= 0 {
		return []sourceRule{newMethod("ML-KEM", strings.TrimRight(plain[at+len("mlkem"):], "abcdefghijklmnopqrstuvwxyz"), "key_establishment")}
	}
	rule := cCurveKnown
	if purpose != "" {
		rule = cCurveAgrees
	}
	if rule = rule.curved(name); rule.parameter != "" || rule.algorithm != "ECC" {
		return []sourceRule{rule}
	}
	return nil
}

// signatureParts are the words in the name of a whole signature.
var signatureParts = regexp.MustCompile(`^(?:GNUTLS_SIGN_|SEC_OID_|WC_SIGNATURE_TYPE_)([A-Z0-9_]+)$`)

// signatureNamed reads GNUTLS_SIGN_RSA_PSS_SHA256 or
// SEC_OID_PKCS1_SHA1_WITH_RSA_ENCRYPTION.
func signatureNamed(text string) []sourceRule {
	parts := signatureParts.FindStringSubmatch(text)
	if parts == nil {
		return nil
	}
	name := parts[1]
	var rule sourceRule
	switch {
	case strings.Contains(name, "ED25519"):
		rule = cEdSigns
	case strings.Contains(name, "ED448"):
		rule = cEd448Signs
	case strings.Contains(name, "ML_DSA"), strings.Contains(name, "MLDSA"), strings.Contains(name, "SLH_DSA"):
		method, known := postQuantumMethod(strings.TrimSuffix(name, "_SIGNATURE"))
		if !known {
			return nil
		}
		return []sourceRule{method}
	case strings.Contains(name, "ECDSA"):
		rule = cCurveSigns
		for _, size := range []string{"256", "384", "521"} {
			if strings.Contains(name, "SECP"+size+"R1") {
				rule = rule.curved("p-" + size)
			}
		}
	case strings.Contains(name, "GOST"):
		return []sourceRule{cCurveSigns}
	case strings.Contains(name, "RSA_PSS"):
		rule = cRSASigns.padded(paddingPSS)
	case strings.Contains(name, "RSA"):
		rule = cRSASigns.padded(paddingPKCS1)
	case strings.Contains(name, "DSA"):
		rule = cDSASigns
	default:
		return nil
	}
	rules := []sourceRule{rule}
	for word := range strings.SplitSeq(name, "_") {
		if old := oldHash(word); old != "" {
			rules = append(rules, atRisk(old, "", "signature", jsLegacyHash))
		}
	}
	return rules
}

// sshKeyKinds are the kinds of keys in libssh and in OpenSSH.
func sshKeyKind(text string) (sourceRule, bool) {
	name, found := strings.CutPrefix(text, "SSH_KEYTYPE_")
	if !found {
		if name, found = strings.CutPrefix(text, "KEY_"); !found {
			return sourceRule{}, false
		}
	}
	name = strings.TrimPrefix(strings.TrimSuffix(strings.TrimSuffix(name, "_CERT01"), "_CERT"), "SK_")
	switch name {
	case "RSA", "RSA1":
		return cRSAKey, true
	case "DSS", "DSA":
		return cDSAKey, true
	case "ED25519", "ED25519_SK":
		return cEdKey, true
	case "ECDSA", "ECDSA_SK":
		return cCurveKey, true
	case "ECDSA_P256", "ECDSA_P384", "ECDSA_P521":
		return cCurveKey.curved("p-" + name[len(name)-3:]), true
	}
	if method, known := postQuantumMethod(name); known {
		return method.making(), true
	}
	return sourceRule{}, false
}

// kemRules reads a KEM of libgcrypt, as in GCRY_KEM_MLKEM768.
func kemRules(text, purpose string) []sourceRule {
	name, found := strings.CutPrefix(text, "GCRY_KEM_")
	if !found {
		return nil
	}
	name = strings.TrimPrefix(strings.TrimPrefix(name, "RAW_"), "DHKEM")
	rule, known := postQuantumMethod(name)
	switch {
	case known:
	case name == "25519", name == "X25519":
		rule = cX25519Agrees
	case name == "448", name == "X448":
		rule = cX448Agrees
	case strings.HasPrefix(name, "BP"):
		rule = cCurveAgrees.curved("brainpoolp" + name[2:] + "r1")
	case name == "P256K1":
		rule = agreesOn("secp256k1")
	case len(name) == 6 && name[0] == 'P' && strings.HasSuffix(name, "R1"):
		rule = agreesOn("p-" + name[1:4])
	default:
		return []sourceRule{otherName("key_establishment")}
	}
	if purpose == "key_generation" {
		if rule.result == engine.AtRisk {
			rule.reason = jsKeyGeneration
		}
		rule.purpose = purpose
	}
	return []sourceRule{rule}
}

// settingRules reads a setting of OpenSSL with its value, as in "group" and
// "P-256", or "rsa_keygen_bits" and "3072".
func settingRules(name, value string) []sourceRule {
	switch name {
	case "group", "OSSL_PKEY_PARAM_GROUP_NAME", "ec_paramgen_curve", "dh_param":
		return groupRules(value, "")
	case "rsa_keygen_bits":
		return []sourceRule{cRSAKey.sizedAs(cNumber(value))}
	case "dsa_paramgen_bits":
		return []sourceRule{cDSAKey.sizedAs(cNumber(value))}
	case "dh_paramgen_prime_len":
		return []sourceRule{diffieHellman(cNumber(value))}
	case "rsa_padding_mode", "OSSL_PKEY_PARAM_PAD_MODE", "OSSL_ASYM_CIPHER_PARAM_PAD_MODE", "OSSL_SIGNATURE_PARAM_PAD_MODE":
		switch value {
		case "oaep":
			return []sourceRule{cRSAEncrypts.padded(paddingOAEP)}
		case "pss":
			return []sourceRule{cRSASigns.padded(paddingPSS)}
		case "pkcs1":
			return []sourceRule{cRSA.padded(paddingPKCS1)}
		}
	case "digest", "OSSL_KDF_PARAM_DIGEST", "OSSL_MAC_PARAM_DIGEST", "OSSL_SIGNATURE_PARAM_DIGEST", "OSSL_PKEY_PARAM_DIGEST", "OSSL_ALG_PARAM_DIGEST":
		if old := oldHash(value); old != "" {
			purpose := map[string]string{"OSSL_KDF_PARAM_DIGEST": "key_derivation", "OSSL_MAC_PARAM_DIGEST": "mac", "OSSL_SIGNATURE_PARAM_DIGEST": "signature"}[name]
			if purpose == "" {
				return []sourceRule{hashRule(old)}
			}
			return []sourceRule{atRisk(old, "", purpose, jsLegacyHash)}
		}
		if newer := newerHash(value); newer != "" {
			return []sourceRule{listed(newer, "hash")}
		}
	case "cipher", "OSSL_MAC_PARAM_CIPHER", "OSSL_KDF_PARAM_CIPHER", "OSSL_ALG_PARAM_CIPHER", "OSSL_PKEY_PARAM_CIPHER":
		return cipherShown(value)
	}
	return nil
}

// joined gives the texts that stand after each other in an argument as one, with
// what stands behind a backslash in them.
func (s *boundSource) joined(start int) string {
	look := s.lookahead(start)
	var text []byte
	for look.peek().kind == stringToken && len(text) < 1<<10 {
		if token := look.next(); token.end-token.start > 2 {
			text = append(text, s.text[token.start+1:token.end-1]...)
		}
	}
	return string(text)
}

// moreRules is what a call says in the ways that this file adds.
func (known cCall) moreRules(function string, arguments []sourceArgument) (rules []sourceRule, found bool) {
	at := func(place int) sourceArgument {
		if place < len(arguments) {
			return arguments[place]
		}
		return sourceArgument{}
	}
	plain := func(place int) string {
		if value := at(place); value.plain {
			return value.text
		}
		return ""
	}
	value, text := at(known.place), plain(known.place)
	or := func(rules []sourceRule) ([]sourceRule, bool) {
		if len(rules) == 0 && known.rule.reason != "" {
			return []sourceRule{known.rule}, true
		}
		return rules, true
	}
	if how, botan := strings.CutPrefix(known.read, "botan "); botan {
		switch {
		case how == "curve":
			return []sourceRule{known.rule.curved(text)}, true
		case how == "group":
			return []sourceRule{botanGroup(text)}, true
		case !value.quoted:
			return []sourceRule{known.rule}, true
		case how == "key":
			return botanKey(text, plain(known.place+1), known.rule.purpose), true
		case how == "signs", how == "encrypts":
			return botanPadding(text, how == "signs"), true
		}
		return botanNamed(text, how), true
	}
	switch known.read {
	case "ticket": // mbedTLS 4 has the algorithm and the kind of key: (&t, PSA_ALG_GCM, PSA_KEY_TYPE_AES, 256, 86400)
		if mode, named := strings.CutPrefix(plain(1), "PSA_ALG_"); named {
			rules := psaRules(plain(2), "")
			if len(rules) != 1 || rules[0].purpose != "encryption" {
				return []sourceRule{chosen("encryption")}, true
			}
			rules[0].bits = cNumber(plain(3))
			return []sourceRule{rules[0].modeOf(mode)}, true
		}
		if rules := cipherShown(text); len(rules) != 0 && !value.notNamed() {
			return rules, true
		}
		return []sourceRule{chosen("encryption")}, true
	case "variable":
		if value.variable {
			return []sourceRule{known.rule}, true
		}
		return nil, true
	case "named":
		if text == "" || value.notNamed() && !strings.HasPrefix(text, "WOLFSSL_") {
			return []sourceRule{chosen("key_establishment")}, true
		}
		return groupRules(text, "key_establishment"), true
	case "key group":
		if text == "" || value.notNamed() {
			return []sourceRule{chosen("unknown")}, true
		}
		return groupRules(text, ""), true
	case "signs":
		return or(signatureNamed(text))
	case "sshkey":
		rule, kind := sshKeyKind(text)
		if !kind {
			return []sourceRule{known.rule}, true
		}
		if rule.algorithm == "RSA" || rule.algorithm == "DSA" {
			rule.bits = cNumber(plain(known.place + 1))
		}
		if size := cNumber(plain(known.place + 1)); rule.algorithm == "ECC" && rule.parameter == "" && size != 0 {
			rule = rule.curved("p-" + plain(known.place+1))
		}
		return []sourceRule{rule}, true
	case "sexp":
		return sexpRules(value.text), true
	case "kem":
		return or(kemRules(text, known.rule.purpose))
	case "kernel":
		purpose := "encryption"
		switch strings.TrimPrefix(function, "crypto_alloc_") {
		case "shash", "ahash", "hash":
			purpose = "hash"
		case "kpp":
			purpose = "key_establishment"
		case "sig":
			purpose = "signature"
		case "akcipher": // It encrypts or signs.
			purpose = "unknown"
		}
		if !value.quoted {
			return []sourceRule{chosen(purpose)}, true
		}
		if rules := kernelRules(value.text); len(rules) != 0 || purpose == "hash" {
			return rules, true // A checksum such as crc32c is no cryptography.
		}
		return []sourceRule{otherName(purpose)}, true
	case "setting":
		if next := at(known.place + 1); next.quoted {
			return settingRules(text, next.text), true
		}
		return nil, true
	case "security":
		if rule, hash, method := swiftMethod(text); method {
			if rules = []sourceRule{rule}; hash != "" {
				rules = append(rules, atRisk(hash, "", "signature", jsLegacyHash))
			}
			return rules, true
		}
		if padding, old := strings.CutPrefix(text, "kSecPadding"); old && padding != "None" {
			rule := cRSA
			if known.rule.purpose == "signature" {
				rule = cRSASigns
			} else {
				rule = cRSAEncrypts
			}
			if rule.padding = paddingPKCS1; padding == "OAEP" {
				rule.padding = paddingOAEP
			}
			if rules = []sourceRule{rule}; oldHash(strings.TrimPrefix(padding, "PKCS1")) != "" {
				rules = append(rules, atRisk(oldHash(strings.TrimPrefix(padding, "PKCS1")), "", "signature", jsLegacyHash))
			}
			return rules, true
		}
		return []sourceRule{known.rule}, true
	case "idmode":
		if rules = cipherShown(text); len(rules) != 1 {
			return []sourceRule{chosen("encryption")}, true
		}
		if size := cNumber(plain(known.place + 1)); !weak(rules[0]) {
			rules[0].bits = size
		}
		rules[0] = rules[0].modeOf(strings.TrimPrefix(plain(known.place+2), "MBEDTLS_MODE_"))
		return rules, true
	case "modefirst":
		if rules = cipherShown(plain(known.place + 1)); len(rules) != 1 {
			return []sourceRule{chosen("encryption")}, true
		}
		rules[0].bits = 0
		if size := plain(known.place + 5); rules[0].algorithm == "AES" {
			rules[0].bits = max(8*cNumber(size), keySize(strings.TrimPrefix(size, "kCCKeySizeAES")))
		}
		rules[0] = rules[0].modeOf(strings.TrimPrefix(text, "kCCMode"))
		return rules, true
	case "sha3":
		if size, named := strings.CutPrefix(text, "MBEDTLS_SHA3_"); named {
			return hashNamed("SHA3-" + size), true
		}
		return []sourceRule{listed("SHA-3", "hash")}, true
	case "quick":
		if hash := plain(known.place + 2); strings.EqualFold(text, "HMAC") && hash != "" {
			return otherNamed("HMAC-" + hash), true
		}
		return otherNamed(text), true
	case "on":
		if text == "0" {
			return nil, true
		}
		return []sourceRule{known.rule}, true
	case "generate":
		switch text {
		case "WC_SIGNATURE_TYPE_ECC":
			rules = []sourceRule{cCurveSigns}
		case "WC_SIGNATURE_TYPE_RSA", "WC_SIGNATURE_TYPE_RSA_W_ENC":
			rules = []sourceRule{cRSASigns.padded(paddingPKCS1)}
		default:
			rules = []sourceRule{known.rule}
		}
		if old := oldHash(plain(0)); old != "" {
			rules = append(rules, atRisk(old, "", "signature", jsLegacyHash))
		}
		return rules, true
	case "jwt":
		name, named := strings.CutPrefix(text, "JWT_ALG_")
		if !named {
			return []sourceRule{chosen("signature")}, true
		}
		if rule, method := jwtMethod(name); method {
			return []sourceRule{rule}, true
		}
		found, _ := joseMethod(name)
		return found, true
	case "attributes", "mechanism":
		return []sourceRule{known.rule}, true
	}
	return nil, false
}

// weak says if a rule is for a cipher that counts.
func weak(rule sourceRule) bool { return !rule.listed() }

// moreDerivations are the names that OpenSSL and PSA have for making keys.
var moreDerivations = map[string]string{
	"TLS1-PRF": "TLS PRF", "TLS12-PRF": "TLS PRF", "TLS12-PSK-TO-MS": "TLS PRF", "TLS12-ECJPAKE-TO-PMS": "TLS PRF", "TLS13-KDF": "HKDF",
	"SSKDF": "Concat KDF", "X963KDF": "X9.63 KDF", "X942KDF-ASN1": "X9.42 KDF", "X942KDF": "X9.42 KDF", "X942KDF-CONCAT": "X9.42 KDF", "KBKDF": "KBKDF", "SSHKDF": "SSH KDF",
	"PKCS12KDF": "PKCS12 KDF", "PBKDF1": "PBKDF1", "SP800-108-COUNTER-HMAC": "KBKDF", "SP800-108-COUNTER-CMAC": "KBKDF",
}

// filled is what follows a variable that gets a method by its function, as in
// md = old ? EVP_sha1() : EVP_sha256().
var filled = regexp.MustCompile(`^\s{0,8}=[^=;][^;]{0,200}?\bEVP_[a-z]\w{0,40}\(\s?\)`)

// isVariable says if an argument is only a variable, a member of one or an
// element of a list, as in ctx->md or digests[i], and nothing before it in the
// function says what is in it.
func (s *boundSource) isVariable(call sourceCall, start int) bool {
	if name := s.variableOf(start); name != "" {
		text := s.functionBefore(call)
		known := false
		eachUse(text, name, func(_, end int) bool {
			known = filled.Match(text[end:])
			return !known
		})
		if known {
			return false
		}
	}
	look := s.lookahead(start)
	depth, words := 0, 0
	var before sourceToken
	for range 24 {
		token := look.next()
		switch token.kind {
		case 0, '(', stringToken:
			return false
		case ',', ')':
			return depth == 0 && words != 0
		case '[':
			depth++
		case ']':
			depth--
		case wordToken:
			word := look.word(token)
			if words++; depth == 0 && (word == "NULL" || word == "nullptr" || word[0] >= '0' && word[0] <= '9') || before.kind == wordToken && depth == 0 {
				return false
			}
		case '.', '-', '>', '&', '*':
		default:
			if depth == 0 {
				return false
			}
		}
		before = token
	}
	return false
}

var (
	appleKeyKinds = regexp.MustCompile(`kSecAttrKeyType(RSA|DSA|ECSECPrimeRandom|ECSecPrimeRandom|ECDSA|EC)\b`)
	appleKeySizes = regexp.MustCompile(`kSecAttrKeySizeInBits\W{1,12}(?:id\)\s{0,4}@?|@|\()?\s{0,4}(?:\[\s{0,4}NSNumber\s{1,4}numberWith\w{3,15}:\s{0,4})?(\d{3,4})\b`)
)

// functionWindow is how far before a call its function is read.
const functionWindow = 6000

var functionEnd = []byte("\n}")

// functionBefore is the part of the function that stands before a call. A bracket at
// the start of a line ends the function before it, and so does the end of
// another method in a class.
func (s *boundSource) functionBefore(call sourceCall) []byte {
	text := s.text[s.functionStart(max(0, call.start-functionWindow), call.start):call.start]
	if at := bytes.LastIndex(text, functionEnd); at >= 0 {
		text = text[at:]
	}
	s.read += uint(len(text))
	return text
}

// functionStart gives where the function around a place starts, or where the
// one before it ends. It reads no further back than from.
func (s *boundSource) functionStart(from, at int) int {
	depth, inside, end := 0, false, 0
	found := func(start int) int {
		if s.function.start, s.function.at = start, at; !inside {
			s.function.at = -1
		}
		return start
	}
	for i := at - 1; i >= from; i-- {
		if i == s.function.at && depth == 0 {
			s.function.at = at // The call before this one is in the same function.
			return max(from, s.function.start)
		}
		if !s.code[i] {
			continue
		}
		switch s.text[i] {
		case '}':
			if depth++; depth == 1 {
				end = i + 1
			}
		case '{':
			if depth > 1 {
				depth--
				continue
			}
			kind := cBlockOf(s.text[max(0, i-300):i])
			switch around := depth == 0; {
			case around && kind == cTypeBlock:
				return found(i + 1)
			case around:
				inside = inside || kind == cFunctionBlock
			case kind != cOtherBlock: // Another function or class before this one.
				return found(end)
			}
			depth = 0
		}
	}
	return from
}

// What a block in { } belongs to.
const (
	cOtherBlock = iota
	cTypeBlock
	cFunctionBlock
)

var (
	cTypeHead    = regexp.MustCompile(`(?:^|[\s>])(?:class|struct|union|enum|namespace|extern)\b`)
	cControlHead = regexp.MustCompile(`(?i)^(?:else|do|try|return|\w*(?:if|for|while|each|loop|switch|catch|synchronized)\w*\s*\()`)
)

// cBlockOf reads what stands before a block: the head of a class, of a
// function, or anything else such as an if or a list of values.
func cBlockOf(before []byte) int {
	head := bytes.TrimSpace(before[1+bytes.LastIndexAny(before, ";{}"):])
	opened, closed := bytes.Count(head, []byte("(")), bytes.Count(head, []byte(")"))
	switch {
	case bytes.IndexByte(head, '=') >= 0 && opened == 0 || opened != closed || cControlHead.Match(head):
		return cOtherBlock
	case opened == 0 && cTypeHead.Match(head):
		return cTypeBlock
	case opened != 0 && !bytes.Contains(head[:bytes.IndexByte(head, '(')], []byte("=")):
		return cFunctionBlock
	}
	return cOtherBlock
}

// appleKey looks for the kind of a key in the list that the lines before a call
// fill, as in kSecAttrKeyType: kSecAttrKeyTypeRSA.
func (s *boundSource) appleKey(call sourceCall, rule sourceRule) []sourceRule {
	to := min(len(s.text), call.arguments+400)
	if end := bytes.IndexByte(s.text[call.arguments:to], ';'); end >= 0 {
		to = call.arguments + end
	}
	s.read += uint(to - call.arguments)
	before := s.functionBefore(call)
	text := s.text[call.start-len(before) : to]
	kinds := map[string]bool{}
	for _, found := range appleKeyKinds.FindAllSubmatch(text, -1) {
		kind := "EC"
		if string(found[1]) == "RSA" || string(found[1]) == "DSA" {
			kind = string(found[1])
		}
		kinds[kind] = true
	}
	if len(kinds) != 1 {
		return []sourceRule{rule}
	}
	for kind := range kinds {
		rule = cKey(kind, rule.purpose)[0]
	}
	if sizes := appleKeySizes.FindAllSubmatch(text, -1); len(sizes) == 1 {
		if rule.bits = cNumber(string(sizes[0][1])); rule.algorithm == "ECC" {
			rule = rule.curved("p-" + string(sizes[0][1]))
		}
	}
	return []sourceRule{rule}
}

// madeContext matches what a variable gets in ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, NULL).
var madeContext = regexp.MustCompile(`^\s*=\s*EVP_PKEY_CTX_new_(?:id\s*\(\s*(?:EVP_PKEY_|NID_)|from_name\s*\([^,()]{0,100},\s*")(\w{1,40})`)

// derivesFrom is the rule for EVP_PKEY_derive_init(ctx). OpenSSL has this call
// both to agree on a key and to make one from another with HKDF. The line that
// makes the context says which.
func (s *boundSource) derivesFrom(call sourceCall, arguments []sourceArgument, rule sourceRule) []sourceRule {
	if len(arguments) == 0 {
		return []sourceRule{rule}
	}
	if name := s.variableOf(arguments[0].start); name != "" {
		text := s.functionBefore(call)
		eachUse(text, name, func(_, end int) bool {
			made := madeContext.FindSubmatch(text[end:])
			if made == nil {
				return true
			}
			if other := otherNamed(string(made[1])); len(other) == 1 && other[0].purpose == "key_derivation" {
				rule = other[0]
			}
			return false
		})
	}
	return []sourceRule{rule}
}
