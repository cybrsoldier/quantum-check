// SPDX-License-Identifier: Apache-2.0

package code

import (
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

// The calls of C and C++ that are listed for a full inventory, such as
// EVP_aes_256_gcm and SHA256, and the libraries GnuTLS, libgcrypt and Argon2.
// The names of the arguments are in the headers of each library.

// sizedAs adds the size of a key that a name gives.
func (r sourceRule) sizedAs(bits int) sourceRule {
	r.bits = bits
	return r
}

// as is the rule with a mode that the list of CycloneDX does not have.
func (r sourceRule) as(variant string) sourceRule {
	r.variant = variant
	return r
}

// modeOf reads the last part of the name of a cipher. A mode outside the list
// of CycloneDX is a variant.
func (r sourceRule) modeOf(name string) sourceRule {
	switch name = strings.ToLower(strings.ReplaceAll(name, "_", "-")); {
	case name == "gcm", name == "cbc", name == "ctr", name == "ecb", name == "ofb", name == "ccm":
		return r.in(name)
	case strings.HasPrefix(name, "cfb"):
		return r.in("cfb")
	case name == "xts", name == "ocb", name == "siv":
		return r.as(strings.ToUpper(name))
	case name == "gcm-siv":
		return r.as("GCM-SIV")
	case name == "wrap", name == "aeswrap":
		r.purpose = "key_wrap"
	case name == "poly1305" && r.algorithm == "ChaCha20": // GCRY_CIPHER_MODE_POLY1305
		r.algorithm = "ChaCha20-Poly1305"
	}
	return r
}

func addCInventory(calls map[string]cCall) {
	add := func(library, names string, rule sourceRule, read string, place int) {
		for _, name := range strings.Fields(names) {
			if _, known := calls[name]; !known {
				calls[name] = cCall{library, rule, read, place}
			}
		}
	}
	aes, derives := listed("AES", "encryption"), func(name string) sourceRule { return listed(name, "key_derivation") }

	openssl := func(names string, rule sourceRule, read string, place int) { add("openssl", names, rule, read, place) }
	for _, size := range []string{"128", "192", "256"} {
		bits := cNumber(size)
		for _, mode := range strings.Fields("ecb cbc cfb cfb1 cfb8 cfb128 ofb ctr gcm ccm ocb xts wrap wrap_pad") {
			name, _, _ := strings.Cut(mode, "_")
			if size == "192" && mode == "xts" {
				continue // There is none.
			}
			openssl("EVP_aes_"+size+"_"+mode, aes.sizedAs(bits).modeOf(name), "", 0)
		}
		if size != "192" {
			openssl("EVP_aes_"+size+"_cbc_hmac_sha1 EVP_aes_"+size+"_cbc_hmac_sha256", aes.sizedAs(bits).in("cbc"), "", 0)
		}
		for _, mode := range strings.Fields("ecb cbc cfb cfb1 cfb8 cfb128 ofb ctr gcm ccm") {
			if mode != "gcm" && mode != "ccm" {
				openssl("EVP_camellia_"+size+"_"+mode, listed("Camellia", "encryption").sizedAs(bits).modeOf(mode), "", 0)
			}
			openssl("EVP_aria_"+size+"_"+mode, listed("ARIA", "encryption").sizedAs(bits).modeOf(mode), "", 0)
		}
	}
	for _, mode := range strings.Fields("ecb cbc cfb cfb64 ofb") {
		openssl("EVP_bf_"+mode, weakCipher("Blowfish").modeOf(mode), "", 0)
		openssl("EVP_cast5_"+mode, weakCipher("CAST5").modeOf(mode), "", 0)
		openssl("EVP_rc2_"+mode, weakCipher("RC2").modeOf(mode), "", 0)
		openssl("EVP_idea_"+mode, weakCipher("IDEA").modeOf(mode), "", 0)
		openssl("EVP_seed_"+strings.Replace(mode, "cfb64", "cfb128", 1), weakCipher("SEED").modeOf(mode), "", 0)
	}
	for _, mode := range strings.Fields("ecb cbc cfb cfb128 ofb ctr") {
		openssl("EVP_sm4_"+mode, listed("SM4", "encryption").modeOf(mode), "", 0)
	}
	openssl("EVP_chacha20_poly1305", listed("ChaCha20-Poly1305", "encryption"), "", 0)
	openssl("EVP_chacha20", listed("ChaCha20", "encryption"), "", 0)
	openssl("AES_set_encrypt_key AES_set_decrypt_key", aes, "size", 1)
	for names, algorithm := range map[string]string{
		"EVP_sha224 SHA224 SHA224_Init": "SHA-224", "EVP_sha256 SHA256 SHA256_Init": "SHA-256", "EVP_sha384 SHA384 SHA384_Init": "SHA-384",
		"EVP_sha512 SHA512 SHA512_Init": "SHA-512", "EVP_sha512_224": "SHA-512/224", "EVP_sha512_256": "SHA-512/256",
		"EVP_sha3_224": "SHA3-224", "EVP_sha3_256": "SHA3-256", "EVP_sha3_384": "SHA3-384", "EVP_sha3_512": "SHA3-512",
		"EVP_shake128": "SHAKE128", "EVP_shake256": "SHAKE256", "EVP_blake2b512": "BLAKE2b", "EVP_blake2s256": "BLAKE2s",
		"EVP_ripemd160 RIPEMD160 RIPEMD160_Init": "RIPEMD-160", "EVP_whirlpool WHIRLPOOL WHIRLPOOL_Init": "Whirlpool", "EVP_sm3": "SM3",
	} {
		openssl(names, listed(algorithm, "hash"), "", 0)
	}
	openssl("EVP_md4 MD4 MD4_Init", hashRule("MD4"), "", 0)
	openssl("PKCS5_PBKDF2_HMAC PKCS5_PBKDF2_HMAC_SHA1", derives("PBKDF2"), "", 0)
	openssl("EVP_PBE_scrypt EVP_PBE_scrypt_ex", derives("scrypt"), "", 0)
	openssl("EVP_KDF_fetch EVP_MAC_fetch", cFromArguments, "other", 1)
	openssl("EVP_PKEY_new_mac_key", cFromArguments, "other", 0)
	openssl("PEM_read_PrivateKey PEM_read_bio_PrivateKey PEM_read_PUBKEY PEM_read_bio_PUBKEY d2i_AutoPrivateKey d2i_PUBKEY d2i_PrivateKey_bio d2i_PUBKEY_bio "+
		"PEM_read_X509 PEM_read_bio_X509 d2i_X509 d2i_X509_bio PEM_read_X509_REQ PEM_read_bio_X509_REQ PKCS12_parse", byKey(engine.KeyLoading), "", 0)
	openssl("X509_sign X509_REQ_sign X509_CRL_sign X509_verify X509_REQ_verify", byKey("signature"), "", 0)
	openssl("EVP_PKEY_encapsulate_init EVP_PKEY_decapsulate_init", byKey("key_establishment"), "", 0)
	openssl("SSL_CTX_new SSL_CTX_new_ex", connectsTLS, "", 0)
	add("wolfssl", "wolfSSL_CTX_new wolfSSL_CTX_new_ex", connectsTLS, "", 0)
	add("mbedtls", "mbedtls_ssl_setup", connectsTLS, "", 0)
	add("gnutls", "gnutls_init", connectsTLS, "", 0)
	addCConnections(add)

	mbed := func(names string, rule sourceRule, read string, place int) { add("mbedtls", names, rule, read, place) }
	mbed("mbedtls_sha256 mbedtls_sha256_ret", listed("SHA-256", "hash"), "short", 3)
	mbed("mbedtls_sha256_starts mbedtls_sha256_starts_ret", listed("SHA-256", "hash"), "short", 1)
	mbed("mbedtls_sha512 mbedtls_sha512_ret", listed("SHA-512", "hash"), "short", 3)
	mbed("mbedtls_sha512_starts mbedtls_sha512_starts_ret", listed("SHA-512", "hash"), "short", 1)
	mbed("mbedtls_ripemd160 mbedtls_ripemd160_ret mbedtls_ripemd160_starts mbedtls_ripemd160_starts_ret", listed("RIPEMD-160", "hash"), "", 0)
	mbed("mbedtls_aes_setkey_enc mbedtls_aes_setkey_dec", aes, "size", 2)
	mbed("mbedtls_aes_xts_setkey_enc mbedtls_aes_xts_setkey_dec", aes.as("XTS"), "", 0)
	mbed("mbedtls_gcm_setkey", listed("", "encryption").in("gcm"), "cipherkey", 1)
	mbed("mbedtls_ccm_setkey", listed("", "encryption").in("ccm"), "cipherkey", 1)
	mbed("mbedtls_cipher_info_from_type mbedtls_cipher_info_from_string", cFromArguments, "cipher", 0)
	mbed("mbedtls_chachapoly_setkey", listed("ChaCha20-Poly1305", "encryption"), "", 0)
	mbed("mbedtls_chacha20_setkey", listed("ChaCha20", "encryption"), "", 0)
	mbed("mbedtls_camellia_setkey_enc mbedtls_camellia_setkey_dec", listed("Camellia", "encryption"), "size", 2)
	mbed("mbedtls_hkdf mbedtls_hkdf_extract mbedtls_hkdf_expand", derives("HKDF"), "", 0)
	mbed("mbedtls_pkcs5_pbkdf2_hmac mbedtls_pkcs5_pbkdf2_hmac_ext", derives("PBKDF2"), "", 0)
	mbed("mbedtls_x509_crt_parse mbedtls_x509_crt_parse_file mbedtls_x509_crt_parse_der mbedtls_x509_csr_parse", byKey(engine.KeyLoading), "", 0)
	mbed("psa_aead_encrypt psa_aead_decrypt psa_aead_encrypt_setup psa_cipher_encrypt psa_cipher_decrypt psa_key_derivation_setup", cFromArguments, "psa", 1)

	wolf := func(names string, rule sourceRule, read string, place int) {
		add("wolfcrypt", names, rule, read, place)
	}
	for _, size := range []string{"224", "256", "384", "512"} {
		wolf("wc_InitSha"+size+" wc_InitSha"+size+"_ex wc_Sha"+size+"Hash", listed("SHA-"+size, "hash"), "", 0)
		wolf("wc_InitSha3_"+size+" wc_Sha3_"+size+"Hash", listed("SHA3-"+size, "hash"), "", 0)
	}
	wolf("wc_AesGcmSetKey", aes.in("gcm"), "bytes", 2)
	wolf("wc_AesCcmSetKey", aes.in("ccm"), "bytes", 2)
	wolf("wc_AesSetKey wc_AesSetKeyDirect", aes, "bytes", 2)
	wolf("wc_Des3_CbcEncrypt wc_Des3_CbcDecrypt", weakCipher("3DES").in("cbc"), "", 0)
	wolf("wc_Des_CbcEncrypt wc_Des_CbcDecrypt", weakCipher("DES").in("cbc"), "", 0)
	wolf("wc_ChaCha20Poly1305_Encrypt wc_ChaCha20Poly1305_Decrypt", listed("ChaCha20-Poly1305", "encryption"), "", 0)
	wolf("wc_PBKDF2 wc_PBKDF2_ex", derives("PBKDF2"), "", 0)
	wolf("wc_HKDF wc_HKDF_Extract wc_HKDF_Expand", derives("HKDF"), "", 0)
	wolf("wc_scrypt", derives("scrypt"), "", 0)

	gcrypt := func(names string, rule sourceRule, read string, place int) { add("gcrypt", names, rule, read, place) }
	gcrypt("gcry_cipher_open", cFromArguments, "gcipher", 1)
	gcrypt("gcry_cipher_map_name", chosen("encryption"), "", 0)
	gcrypt("gcry_md_hash_buffer", cFromArguments, "hash", 0)
	gcrypt("gcry_md_hash_buffers", cFromArguments, "keyed", 0)
	gcrypt("gcry_md_open", cFromArguments, "keyed", 1)
	gcrypt("gcry_mac_open", cMAC, "other", 1)
	gcrypt("gcry_kdf_derive", cFromArguments, "other", 2)
	gcrypt("gcry_pk_sign gcry_pk_verify", byKey("signature"), "", 0)
	gcrypt("gcry_pk_encrypt gcry_pk_decrypt", byKey("encryption"), "", 0)
	gcrypt("gcry_pk_genkey", byKey("key_generation"), "", 0)

	gnutls := func(names string, rule sourceRule, read string, place int) { add("gnutls", names, rule, read, place) }
	gnutls("gnutls_privkey_generate gnutls_privkey_generate2 gnutls_x509_privkey_generate gnutls_x509_privkey_generate2", chosen("key_generation"), "keygen", 1)
	gnutls("gnutls_hash_fast", cFromArguments, "hash", 0)
	gnutls("gnutls_hash_init", cFromArguments, "hash", 1)
	gnutls("gnutls_hmac_fast", cMAC, "hash", 0)
	gnutls("gnutls_hmac_init", cMAC, "hash", 1)
	gnutls("gnutls_cipher_init gnutls_aead_cipher_init", cFromArguments, "cipher", 1)
	gnutls("gnutls_privkey_sign_data gnutls_privkey_sign_data2 gnutls_privkey_sign_hash gnutls_privkey_sign_hash2 gnutls_pubkey_verify_data2 gnutls_pubkey_verify_hash2",
		byKey("signature"), "", 0)
	gnutls("gnutls_x509_privkey_import gnutls_x509_privkey_import2 gnutls_x509_crt_import", byKey(engine.KeyLoading), "", 0)

	addNettle(add)

	for _, kind := range []string{"i", "d", "id"} {
		name := "argon2" + kind
		add("argon2", name+"_hash_raw "+name+"_hash_encoded "+name+"_verify "+name+"_ctx", derives("Argon2"+kind), "", 0)
	}
	add("argon2", "argon2_hash argon2_verify argon2_ctx", derives("Argon2"), "", 0)
	add("blake3", "blake3_hasher_init", listed("BLAKE3", "hash"), "", 0)
	add("blake3", "blake3_hasher_init_keyed", listed("BLAKE3", "mac"), "", 0)
	add("blake3", "blake3_hasher_init_derive_key blake3_hasher_init_derive_key_raw", derives("BLAKE3"), "", 0)

	add("apple", "CC_SHA224 CC_SHA224_Init", listed("SHA-224", "hash"), "", 0)
	add("apple", "CC_SHA256 CC_SHA256_Init", listed("SHA-256", "hash"), "", 0)
	add("apple", "CC_SHA384 CC_SHA384_Init", listed("SHA-384", "hash"), "", 0)
	add("apple", "CC_SHA512 CC_SHA512_Init", listed("SHA-512", "hash"), "", 0)
	add("apple", "CCKeyDerivationPBKDF", derives("PBKDF2"), "", 0)
	add("windows", "BCryptDeriveKeyPBKDF2", derives("PBKDF2"), "", 0)
	add("windows", windowsProtects, chosen("encryption"), "", 0)
	add("windows", windowsSigns, byKey("signature"), "", 0)
	add("windows", "PFXImportCertStore", byKey(engine.KeyLoading), "", 0)
	add("windows", "PFXExportCertStoreEx", chosen("encryption"), "", 0)
}

// addNettle adds the functions of Nettle and of its part Hogweed. Its headers
// give each one a second name that starts with nettle_. The names are those of
// the headers of version 4.0, and a few that only version 3 has.
func addNettle(add func(library, names string, rule sourceRule, read string, place int)) {
	nettle := func(names string, rule sourceRule, read string, place int) {
		for _, name := range strings.Fields(names) {
			add("nettle", name+" nettle_"+name, rule, read, place)
		}
	}
	reads := func(kind string) sourceRule { return cKey(kind, engine.KeyLoading)[0] }
	nettle("ed25519_sha512_public_key", reads("ED25519"), "", 0)
	nettle("ed25519_sha512_sign ed25519_sha512_verify", cEdSigns, "", 0)
	nettle("ed448_shake256_public_key", reads("ED448"), "", 0)
	nettle("ed448_shake256_sign ed448_shake256_verify", cEd448Signs, "", 0)
	nettle("curve25519_mul curve25519_mul_g", cX25519Agrees, "", 0)
	nettle("curve448_mul curve448_mul_g", cX448Agrees, "", 0)
	nettle("ecdsa_generate_keypair", cCurveKey, "", 0)
	nettle("ecdsa_sign ecdsa_verify ecc_ecdsa_sign ecc_ecdsa_verify", cCurveSigns, "", 0)
	nettle("gostdsa_sign gostdsa_verify ecc_gostdsa_sign ecc_gostdsa_verify", cCurveSigns, "", 0) // The GOST signature is on a curve too.
	nettle("gostdsa_vko", cCurveAgrees, "", 0)
	nettle("rsa_generate_keypair", cRSAKey, "size", 6)
	nettle("rsa_keypair_from_der rsa_keypair_from_sexp", reads("RSA"), "", 0)
	nettle("rsa_pkcs1_sign rsa_pkcs1_sign_tr rsa_pkcs1_verify", cRSASigns.padded(paddingPKCS1), "", 0)
	for _, hash := range []string{"md5", "sha1", "sha256", "sha512"} {
		for _, verb := range []string{"sign", "sign_tr", "verify", "sign_digest", "sign_digest_tr", "verify_digest"} {
			nettle("rsa_"+hash+"_"+verb, cRSASigns.padded(paddingPKCS1), map[string]string{"md5": "with MD5", "sha1": "with SHA-1"}[hash], 0)
		}
	}
	for _, hash := range []string{"sha256", "sha384", "sha512"} {
		nettle("rsa_pss_"+hash+"_sign_digest_tr rsa_pss_"+hash+"_verify_digest", cRSASigns.padded(paddingPSS), "", 0)
		nettle("rsa_oaep_"+hash+"_encrypt rsa_oaep_"+hash+"_decrypt", cRSAEncrypts.padded(paddingOAEP), "", 0)
	}
	nettle("rsa_encrypt rsa_decrypt rsa_decrypt_tr rsa_sec_decrypt", cRSAEncrypts.padded(paddingPKCS1), "", 0)
	nettle("dsa_generate_params dsa_generate_keypair", cDSAKey, "", 0)
	nettle("dsa_sign dsa_verify", cDSASigns, "", 0)
	for _, family := range []string{"sha2", "shake"} {
		for _, kind := range []string{"s", "f"} {
			trees, name := newMethod("SLH-DSA", strings.ToUpper(family)+"-128"+kind, "signature"), "slh_dsa_"+family+"_128"+kind
			nettle(name+"_generate_keypair "+name+"_root", trees.making(), "", 0)
			nettle(name+"_sign "+name+"_verify", trees, "", 0)
		}
	}

	nettle("md2_init", hashRule("MD2"), "", 0)
	nettle("md4_init", hashRule("MD4"), "", 0)
	nettle("md5_init", hashRule("MD5"), "", 0)
	nettle("sha1_init", hashRule("SHA-1"), "", 0)
	nettle("hmac_md5_set_key", atRisk("MD5", "", "mac", jsLegacyHash), "", 0)
	nettle("hmac_sha1_set_key", atRisk("SHA-1", "", "mac", jsLegacyHash), "", 0)
	for _, size := range []string{"224", "256", "384", "512"} {
		nettle("sha"+size+"_init", listed("SHA-"+size, "hash"), "", 0)
		nettle("sha3_"+size+"_init", listed("SHA3-"+size, "hash"), "", 0) // Until version 3.
		nettle("hmac_sha"+size+"_set_key", listed("HMAC-SHA-"+size, "mac"), "", 0)
	}
	nettle("sha512_224_init", listed("SHA-512/224", "hash"), "", 0)
	nettle("sha512_256_init", listed("SHA-512/256", "hash"), "", 0)
	nettle("ripemd160_init", listed("RIPEMD-160", "hash"), "", 0)
	nettle("sm3_init", listed("SM3", "hash"), "", 0)
	nettle("poly1305_aes_set_key", listed("Poly1305", "mac"), "", 0)
	nettle("cmac_aes128_set_key cmac_aes256_set_key", listed("CMAC", "mac"), "", 0)

	aes, camellia := listed("AES", "encryption"), listed("Camellia", "encryption")
	for size, bits := range map[string]int{"128": 128, "192": 192, "256": 256} {
		nettle("aes"+size+"_set_encrypt_key aes"+size+"_set_decrypt_key", aes.sizedAs(bits), "", 0)
		nettle("camellia"+size+"_set_encrypt_key camellia"+size+"_set_decrypt_key", camellia.sizedAs(bits), "", 0)
		nettle("gcm_aes"+size+"_set_key", aes.sizedAs(bits).in("gcm"), "", 0)
		nettle("ccm_aes"+size+"_set_key", aes.sizedAs(bits).in("ccm"), "", 0)
		nettle("aes"+size+"_keywrap aes"+size+"_keyunwrap", listed("AES", "key_wrap").sizedAs(bits), "", 0)
	}
	add("nettle", "nettle_camellia_set_encrypt_key nettle_camellia_set_decrypt_key", camellia, "", 0) // What a program has for the ones above.
	nettle("gcm_aes_set_key", aes.in("gcm"), "", 0)
	nettle("aes_set_encrypt_key aes_set_decrypt_key", aes, "", 0) // Until version 3.
	nettle("chacha_poly1305_set_key", listed("ChaCha20-Poly1305", "encryption"), "", 0)
	nettle("chacha_set_key", listed("ChaCha20", "encryption"), "", 0)
	nettle("salsa20_set_key salsa20_128_set_key salsa20_256_set_key", listed("Salsa20", "encryption"), "", 0)
	nettle("twofish_set_key twofish128_set_key twofish192_set_key twofish256_set_key", listed("Twofish", "encryption"), "", 0)
	nettle("serpent_set_key serpent128_set_key serpent192_set_key serpent256_set_key", listed("Serpent", "encryption"), "", 0)
	for names, name := range map[string]string{
		"des_set_key": "DES", "des3_set_key": "3DES", "arcfour_set_key arcfour128_set_key": "RC4", "blowfish_set_key blowfish128_set_key": "Blowfish",
		"cast5_set_key cast128_set_key": "CAST5", "arctwo_set_key arctwo40_set_key arctwo64_set_key arctwo128_set_key": "RC2",
	} {
		nettle(names, weakCipher(name), "", 0)
	}
	nettle("pbkdf2 pbkdf2_hmac_sha1 pbkdf2_hmac_sha256 pbkdf2_hmac_sha384 pbkdf2_hmac_sha512", listed("PBKDF2", "key_derivation"), "", 0)
	nettle("hkdf_extract hkdf_expand", listed("HKDF", "key_derivation"), "", 0)
}

// sodiumListed are the functions of libsodium for a full inventory, without
// crypto_.
var sodiumListed = map[string]sourceRule{
	"secretbox secretbox_open secretbox_easy secretbox_open_easy secretbox_detached secretbox_open_detached": listed("XSalsa20-Poly1305", "encryption"),
	"aead_xchacha20poly1305_ietf_encrypt aead_xchacha20poly1305_ietf_decrypt " +
		"aead_xchacha20poly1305_ietf_encrypt_detached aead_xchacha20poly1305_ietf_decrypt_detached " +
		"secretstream_xchacha20poly1305_init_push secretstream_xchacha20poly1305_init_pull": listed("XChaCha20-Poly1305", "encryption"),
	"aead_chacha20poly1305_encrypt aead_chacha20poly1305_decrypt aead_chacha20poly1305_ietf_encrypt aead_chacha20poly1305_ietf_decrypt " +
		"aead_chacha20poly1305_ietf_encrypt_detached aead_chacha20poly1305_ietf_decrypt_detached": listed("ChaCha20-Poly1305", "encryption"),
	"aead_aes256gcm_encrypt aead_aes256gcm_decrypt aead_aes256gcm_encrypt_detached aead_aes256gcm_decrypt_detached": listed("AES", "encryption").in("gcm").sizedAs(256),
	"generichash generichash_init":      listed("BLAKE2b", "hash"),
	"hash hash_sha512 hash_sha512_init": listed("SHA-512", "hash"), "hash_sha256 hash_sha256_init": listed("SHA-256", "hash"),
	"auth auth_verify auth_hmacsha512256 auth_hmacsha512256_verify auth_hmacsha512 auth_hmacsha512_verify": listed("HMAC-SHA-512", "mac"),
	"auth_hmacsha256 auth_hmacsha256_verify":             listed("HMAC-SHA-256", "mac"),
	"onetimeauth onetimeauth_verify":                     listed("Poly1305", "mac"),
	"shorthash":                                          listed("SipHash", "mac"),
	"pwhash pwhash_str pwhash_str_alg pwhash_str_verify": listed("Argon2", "key_derivation"),
	"pwhash_scryptsalsa208sha256 pwhash_scryptsalsa208sha256_str pwhash_scryptsalsa208sha256_str_verify": listed("scrypt", "key_derivation"),
	"kdf_derive_from_key":                            listed("BLAKE2b", "key_derivation"),
	"kdf_hkdf_sha256_extract kdf_hkdf_sha256_expand": listed("HKDF", "key_derivation"),
	"kdf_hkdf_sha512_extract kdf_hkdf_sha512_expand": listed("HKDF", "key_derivation"),
}

// cNames are the words before a name in the libraries.
var cNames = strings.Fields("EVP_PKEY_ EVP_ NID_ SN_ LN_ MBEDTLS_CIPHER_ID_ MBEDTLS_CIPHER_ MBEDTLS_MD_ WC_HASH_TYPE_ WC_ kCCHmacAlg kCCAlgorithm " +
	"PSA_ALG_ CALG_ GCRY_CIPHER_ GCRY_MD_ GCRY_MAC_ GCRY_KDF_ GNUTLS_DIG_ GNUTLS_MAC_ GNUTLS_CIPHER_ " +
	"SSH_PUBLICKEY_HASH_ LIBSSH2_HOSTKEY_HASH_ SSH_DIGEST_ SEC_OID_ HASH_Alg")

func cName(name string) string {
	for _, start := range cNames {
		if rest, found := strings.CutPrefix(name, start); found {
			name = rest
			break
		}
	}
	return strings.ToUpper(strings.ReplaceAll(name, "_", "-"))
}

// newerHash reads the name of a hash that is there for the list, as in
// NID_sha256, MBEDTLS_MD_SHA384, GCRY_MD_SHA3_256 or "SHA2-256".
func newerHash(name string) string {
	name = strings.TrimPrefix(cName(name), "SHA2-")
	switch {
	case len(name) == 3 && strings.Trim(name, "0123456789") == "": // "SHA2-256" in OpenSSL 3
		name = "SHA" + name
	case name == "RMD160":
		name = "RIPEMD160"
	case strings.HasPrefix(name, "BLAKE2"):
		name = strings.ReplaceAll(name, "-", "")
	}
	if rules := hashNamed(name); len(rules) == 1 && rules[0].listed() {
		return rules[0].algorithm
	}
	return ""
}

// cipherShown reads the name of a cipher, as in kCCAlgorithmAES or
// "AES-256-CBC". What this version does not know gives nothing.
func cipherShown(name string) []sourceRule {
	name = cName(name)
	if old := oldCipher(name); old != nil {
		return old
	}
	kind, _, _ := strings.Cut(name, "-")
	switch {
	case name == "ARCFOUR", strings.HasPrefix(name, "ARCFOUR-"), strings.HasPrefix(name, "ARC4"):
		return []sourceRule{weakCipher("RC4")}
	case strings.HasPrefix(name, "3DES-"):
		return []sourceRule{weakCipher("3DES")}
	case strings.HasPrefix(name, "RFC2268"):
		return []sourceRule{weakCipher("RC2")}
	case strings.HasPrefix(kind, "TWOFISH"):
		return []sourceRule{listed("Twofish", "encryption")}
	case strings.HasPrefix(kind, "SERPENT"):
		return []sourceRule{listed("Serpent", "encryption")}
	case strings.HasPrefix(kind, "SALSA20"):
		return []sourceRule{listed("Salsa20", "encryption")}
	}
	rules := cipherNamed(name, true)
	if rules[0].reason == engine.OtherNameReason {
		return nil
	}
	if size := strings.TrimLeft(strings.TrimLeft(strings.TrimPrefix(name, "ID-"), "ABCDEFGHIJKLMNOPQRSTUVWXYZ"), "-"); rules[0].algorithm == "AES" && len(size) >= 3 {
		rules[0].bits = keySize(size[:3])
	}
	return rules
}

// notNamed says if an argument is a variable or a constant of the project, so
// that the method is not named here. "Nothing" is no name of a method either.
func (value sourceArgument) notNamed() bool {
	if !value.plain || value.text == "" {
		return true
	}
	switch value.text {
	case "NULL", "nullptr", "0", "null":
		return false
	}
	return !value.quoted && cName(value.text) == strings.ToUpper(strings.ReplaceAll(value.text, "_", "-"))
}

// otherNamed reads the name of a MAC or a key derivation, as in "HKDF",
// EVP_PKEY_HMAC, GCRY_KDF_SCRYPT or GCRY_MAC_HMAC_SHA256.
func otherNamed(name string) []sourceRule {
	name = cName(name)
	if hash, found := strings.CutPrefix(name, "HMAC-"); found {
		if old := oldHash(hash); old != "" {
			return []sourceRule{atRisk(old, "", "mac", jsLegacyHash)}
		}
		if newer := newerHash(hash); newer != "" {
			return []sourceRule{listed("HMAC-"+newer, "mac")}
		}
		return []sourceRule{listed("HMAC", "mac")}
	}
	if purpose, known := moreDerivations[name]; known {
		return []sourceRule{listed(purpose, "key_derivation")}
	}
	switch kind, _, _ := strings.Cut(name, "-"); kind {
	case "BLAKE2BMAC", "BLAKE2SMAC":
		return []sourceRule{listed("BLAKE2"+strings.ToLower(kind[6:7]), "mac")}
	case "HMAC", "CMAC", "GMAC", "UMAC", "KMAC", "KMAC128", "KMAC256":
		return []sourceRule{listed(kind, "mac")}
	case "POLY1305", "SIPHASH":
		return []sourceRule{listed(map[string]string{"POLY1305": "Poly1305", "SIPHASH": "SipHash"}[kind], "mac")}
	case "HKDF", "PBKDF2":
		return []sourceRule{listed(kind, "key_derivation")}
	case "SCRYPT", "ARGON2", "ARGON2I", "ARGON2D", "ARGON2ID":
		return []sourceRule{listed(strings.Replace(strings.ToLower(kind), "argon", "Argon", 1), "key_derivation")}
	}
	return nil
}
