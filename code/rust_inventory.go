// SPDX-License-Identifier: Apache-2.0

package code

import (
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

// rustConnections adds the crates for TLS and for a login with OpenID Connect.
// The names are those of their own source, 28 December 2026.
func rustConnections(add func(path, members string, rule sourceRule, read string, place int)) {
	reads, signs := byKey(engine.KeyLoading), byKey("signature")
	for _, crate := range []string{"rustls.", "tokio_rustls.rustls."} {
		for _, side := range []string{"ClientConfig", "ServerConfig", "client.ClientConfig", "server.ServerConfig"} {
			add(crate+side, "builder builder_with_protocol_versions builder_with_provider builder_with_details", connectsTLS, "", 0)
		}
		for _, name := range []string{"ring.default_provider", "aws_lc_rs.default_provider", "default_fips_provider"} {
			add(crate+"crypto."+name, "", connectsTLS, "", 0)
		}
	}
	for _, crate := range []string{"rustls.", "tokio_rustls.rustls."} {
		for _, name := range []string{"ClientConnection", "ServerConnection", "client.ClientConnection", "server.ServerConnection"} {
			add(crate+name, "new", connectsTLS, "", 0)
		}
	}
	for _, crate := range []string{"native_tls.", "tokio_native_tls.native_tls."} {
		add(crate+"TlsConnector", "new builder", connectsTLS, "", 0)
		add(crate+"TlsAcceptor", "new builder", connectsTLS, "", 0)
	}
	for _, crate := range []string{"tokio_rustls.", "tokio_native_tls."} {
		add(crate+"TlsConnector", "from", connectsTLS, "", 0)
		add(crate+"TlsAcceptor", "from", connectsTLS, "", 0)
	}
	add("openssl.ssl.SslConnector", "builder", connectsTLS, "", 0)
	add("openssl.ssl.SslAcceptor", "mozilla_intermediate mozilla_intermediate_v5 mozilla_modern mozilla_modern_v5", connectsTLS, "", 0)
	add("openssl.ssl.SslContext", "builder", connectsTLS, "", 0)
	add("openssl.ssl.SslContextBuilder", "new", connectsTLS, "", 0)
	add("openssl.ssl.Ssl", "new", connectsTLS, "", 0)

	const pem = "from_pem_file from_pem_slice from_pem_reader pem_file_iter pem_slice_iter pem_reader_iter"
	for _, crate := range []string{"rustls_pki_types.", "rustls.pki_types.", "tokio_rustls.rustls.pki_types."} {
		add(crate+"CertificateDer", pem, reads, "", 0)
		add(crate+"CertificateRevocationListDer", pem, readsRevoked, "", 0)
		add(crate+"PrivateKeyDer", pem, reads, "", 0)
		add(crate+"PrivatePkcs8KeyDer", pem, reads, "", 0)
		add(crate+"PrivatePkcs1KeyDer", pem, rustGivenRSA.loading(), "", 0)
		add(crate+"PrivateSec1KeyDer", pem, rustSignature("ECC").loading(), "", 0)
	}
	for _, name := range strings.Fields("certs private_key pkcs8_private_keys csr read_one read_all") {
		add("rustls_pemfile."+name, "", reads, "", 0)
	}
	add("rustls_pemfile.crls", "", readsRevoked, "", 0)
	add("rustls_pemfile.rsa_private_keys", "", rustGivenRSA.loading(), "", 0)
	add("rustls_pemfile.ec_private_keys", "", rustSignature("ECC").loading(), "", 0)
	add("rustls_native_certs.load_native_certs", "", reads, "", 0)
	add("native_tls.Identity", "from_pkcs12 from_pkcs8", reads, "", 0)
	add("native_tls.Certificate", "from_pem from_der stack_from_pem", reads, "", 0)
	for _, module := range []string{"reqwest.", "reqwest.tls."} {
		add(module+"Identity", "from_pem from_pkcs8_pem from_pkcs12_der", reads, "", 0)
		add(module+"Certificate", "from_pem from_der from_pem_bundle", reads, "", 0)
	}

	const openID = "openidconnect."
	for _, name := range []string{"IdTokenVerifier", "core.CoreIdTokenVerifier"} {
		add(openID+name, "new_public_client new_confidential_client", signs, "", 0)
	}
	for _, name := range []string{"JsonWebKeySet", "core.CoreJsonWebKeySet"} {
		add(openID+name, "fetch fetch_async", reads, "", 0)
	}
	for _, name := range []string{"ProviderMetadata", "ProviderMetadataWithLogout", "core.CoreProviderMetadata"} { // It reads the keys too.
		add(openID+name, "discover discover_async", reads, "", 0)
	}
	for _, crate := range []string{openID, "oauth2."} {
		add(crate+"PkceCodeChallenge", "new_random_sha256 new_random_sha256_len from_code_verifier_sha256", listed("SHA-256", "hash"), "", 0)
	}
}

// The calls of Rust that are listed for a full inventory, such as
// Sha256::digest and Aes256Gcm::new, and more crates with keys. The names were
// compared with docs.rs on 23 December 2026, except those of rust-argon2, md4,
// ripemd, cfb-mode, ofb, ccm, des, rc4, blowfish, cast5, camellia and
// aes-gcm-siv.
var rustInventory = func() []rustType {
	types := rustWhole()
	add := func(path, members string, rule sourceRule, read string, place int) {
		types = append(types, rustType{path, members, rule, read, place})
	}
	rustWholeListed(add)
	hash := func(algorithm string) sourceRule { return listed(algorithm, "hash") }
	derives := func(algorithm string) sourceRule { return listed(algorithm, "key_derivation") }

	const hashes = "new new_with_prefix digest default"
	for path, algorithm := range map[string]string{
		"sha2.Sha224": "SHA-224", "sha2.Sha256": "SHA-256", "sha2.Sha384": "SHA-384", "sha2.Sha512": "SHA-512",
		"sha2.Sha512_224": "SHA-512/224", "sha2.Sha512_256": "SHA-512/256",
		"sha3.Sha3_224": "SHA3-224", "sha3.Sha3_256": "SHA3-256", "sha3.Sha3_384": "SHA3-384", "sha3.Sha3_512": "SHA3-512",
		"sha3.Shake128": "SHAKE128", "sha3.Shake256": "SHAKE256", "sha3.Keccak256": "Keccak-256", "sha3.Keccak512": "Keccak-512",
		"blake2.Blake2b512": "BLAKE2b", "blake2.Blake2s256": "BLAKE2s", "ripemd.Ripemd160": "RIPEMD-160",
	} {
		add(path, hashes, hash(algorithm), "", 0)
	}
	add("md4.Md4", hashes, hashRule("MD4"), "", 0)
	for _, name := range strings.Fields("digest try_digest digest_bytes digest_file try_async_digest") {
		add("sha256."+name, "", hash("SHA-256"), "", 0) // The crate sha256.
	}
	add("blake3.Hasher", "new", hash("BLAKE3"), "", 0)
	add("blake3.Hasher", "new_keyed", listed("BLAKE3", "mac"), "", 0)
	add("blake3.Hasher", "new_derive_key", derives("BLAKE3"), "", 0)
	add("blake3.hash", "", hash("BLAKE3"), "", 0)
	add("blake3.keyed_hash", "", listed("BLAKE3", "mac"), "", 0)
	add("blake3.derive_key", "", derives("BLAKE3"), "", 0)
	add("cmac.Cmac", "new new_from_slice", listed("CMAC", "mac"), "", 0)
	add("poly1305.Poly1305", "new new_from_slice", listed("Poly1305", "mac"), "", 0)

	add("hkdf.Hkdf", "new extract from_prk", derives("HKDF"), "", 0)
	add("hkdf.SimpleHkdf", "new extract from_prk", derives("HKDF"), "", 0)
	for _, name := range strings.Fields("pbkdf2 pbkdf2_hmac pbkdf2_hmac_array") {
		add("pbkdf2."+name, "", derives("PBKDF2"), "", 0)
	}
	add("scrypt.scrypt", "", derives("scrypt"), "", 0)
	add("argon2.Argon2", "default new new_with_secret", derives("Argon2"), "", 0)
	for _, name := range strings.Fields("hash verify hash_with_result hash_with_salt") {
		add("bcrypt."+name, "", derives("bcrypt"), "", 0)
	}
	add("argon2.hash_encoded", "", derives("Argon2"), "", 0) // The crate rust-argon2.
	add("argon2.hash_raw", "", derives("Argon2"), "", 0)

	const ciphers = "new new_from_slice generate_key"
	aes := listed("AES", "encryption")
	for size, bits := range map[string]int{"128": 128, "192": 192, "256": 256} {
		add("aes.Aes"+size, ciphers, aes.sizedAs(bits), "", 0)
		if size != "192" {
			add("aes_gcm.Aes"+size+"Gcm", ciphers, aes.sizedAs(bits).in("gcm"), "", 0)
			add("aes_gcm_siv.Aes"+size+"GcmSiv", ciphers, aes.sizedAs(bits).as("GCM-SIV"), "", 0)
		}
		add("camellia.Camellia"+size, ciphers, listed("Camellia", "encryption").sizedAs(bits), "", 0)
	}
	for path, mode := range map[string]string{
		"cbc.Encryptor": "cbc", "cbc.Decryptor": "cbc", "ecb.Encryptor": "ecb", "ecb.Decryptor": "ecb",
		"ctr.Ctr32BE": "ctr", "ctr.Ctr32LE": "ctr", "ctr.Ctr64BE": "ctr", "ctr.Ctr64LE": "ctr", "ctr.Ctr128BE": "ctr", "ctr.Ctr128LE": "ctr",
		"cfb_mode.Encryptor": "cfb", "cfb_mode.Decryptor": "cfb", "ofb.Ofb": "ofb", "ccm.Ccm": "ccm",
		"block_modes.Cbc": "cbc", "block_modes.Ecb": "ecb",
	} {
		add(path, typeMention+" new new_from_slices new_from_slice", chosen("encryption").in(mode), "generic", 0)
	}
	add("chacha20poly1305.ChaCha20Poly1305", ciphers, listed("ChaCha20-Poly1305", "encryption"), "", 0)
	add("chacha20poly1305.XChaCha20Poly1305", ciphers, listed("XChaCha20-Poly1305", "encryption"), "", 0)
	add("chacha20.ChaCha20", "new new_from_slices", listed("ChaCha20", "encryption"), "", 0)
	add("des.Des", ciphers, weakCipher("DES"), "", 0)
	add("des.TdesEde2", ciphers, weakCipher("3DES"), "", 0)
	add("des.TdesEde3", ciphers, weakCipher("3DES"), "", 0)
	add("rc4.Rc4", ciphers, weakCipher("RC4"), "", 0)
	add("blowfish.Blowfish", ciphers, weakCipher("Blowfish"), "", 0)
	add("cast5.Cast5", ciphers, weakCipher("CAST5"), "", 0)

	// A signature that is read is one that will be checked.
	add("rsa.pkcs1v15.Signature", "try_from", rustRSASignature.padded(paddingPKCS1), "", 0)
	add("rsa.pss.Signature", "try_from", rustRSASignature.padded(paddingPSS), "", 0)

	// ring, and aws-lc-rs, which has the same names.
	for _, crate := range []string{"ring", "aws_lc_rs"} {
		add(crate+".aead.UnboundKey", "new", chosen("encryption"), "ring", 0)
		add(crate+".pbkdf2.derive", "", derives("PBKDF2"), "", 0)
		add(crate+".pbkdf2.verify", "", derives("PBKDF2"), "", 0)
		add(crate+".hkdf.Salt", "new", derives("HKDF"), "", 0)
		add(crate+".hkdf.Prk", "new_less_safe", derives("HKDF"), "", 0)
	}

	// OpenSSL.
	for name, algorithm := range map[string]string{
		"sha224": "SHA-224", "sha256": "SHA-256", "sha384": "SHA-384", "sha512": "SHA-512", "sha3_224": "SHA3-224", "sha3_256": "SHA3-256",
		"sha3_384": "SHA3-384", "sha3_512": "SHA3-512", "shake_128": "SHAKE128", "shake_256": "SHAKE256", "ripemd160": "RIPEMD-160", "sm3": "SM3",
	} {
		add("openssl.hash.MessageDigest", name, hash(algorithm), "", 0)
		if len(name) == len("sha256") {
			add("openssl.sha."+name, "", hash(algorithm), "", 0)
			add("openssl.sha.S"+name[1:], "new", hash(algorithm), "", 0)
		}
	}
	add("openssl.hash.MessageDigest", "from_name", chosen("hash"), "hash", 0)
	add("openssl.hash.MessageDigest", "from_nid", chosen("hash"), "nidhash", 0)
	for _, name := range opensslCiphers() {
		rule := cipherShown(name)[0]
		if name == "chacha20_poly1305" || strings.HasPrefix(name, "sm4") || rule.mode == "" {
			rule = rule.modeOf(name[strings.LastIndexByte(name, '_')+1:])
		}
		add("openssl.symm.Cipher", name, rule, "", 0)
		add("openssl.cipher.Cipher", name, rule, "", 0)
	}
	add("openssl.symm.Cipher", "from_nid", chosen("encryption"), "", 0)
	for _, name := range strings.Fields("encrypt decrypt encrypt_aead decrypt_aead Crypter.new") {
		add("openssl.symm."+name, "", chosen("encryption"), "cipher", 0)
	}
	add("openssl.ec.EcGroup", "from_curve_name", curveNamed("", 0), "nid", 0)
	for _, name := range strings.Fields("sign.Signer sign.Verifier") {
		add("openssl."+name, "new new_without_digest", byKey("signature"), "", 0)
	}
	add("openssl.encrypt.Encrypter", "new", byKey("encryption"), "", 0)
	add("openssl.encrypt.Decrypter", "new", byKey("encryption"), "", 0)
	add("openssl.derive.Deriver", "new", byKey("key_establishment"), "", 0)
	add("openssl.pkey.PKey", "private_key_from_pem private_key_from_pem_passphrase private_key_from_pem_callback private_key_from_der private_key_from_pkcs8 "+
		"private_key_from_pkcs8_passphrase public_key_from_pem public_key_from_der", byKey(engine.KeyLoading), "", 0)
	add("openssl.pkey.PKey", "from_rsa", rustGivenRSA.loading().wrapping(), "", 0)
	add("openssl.pkey.PKey", "from_ec_key", atRisk("ECC", "", "unknown", classicalCurve).wrapping(), "", 0)
	add("openssl.pkey.PKey", "from_dsa", rustSignature("DSA").loading().wrapping(), "", 0)
	add("openssl.pkey.PKey", "from_dh", diffieHellman(0).wrapping(), "", 0)
	add("openssl.pkey.PKey", "hmac", listed("HMAC", engine.KeyLoading), "", 0)
	add("openssl.pkcs5.pbkdf2_hmac", "", derives("PBKDF2"), "", 0)
	add("openssl.pkcs5.scrypt", "", derives("scrypt"), "", 0)

	// JSON Web Tokens. Without another name, HS256 is taken.
	add("jsonwebtoken.Header", "default", listed("HMAC-SHA-256", "mac"), "", 0)
	add("jsonwebtoken.Validation", "default", listed("HMAC-SHA-256", "mac"), "", 0)
	add("jsonwebtoken.encode", "", byKey("signature"), "kept", 0) // encode(&header, &claims, &key)
	add("jsonwebtoken.decode", "", byKey("signature"), "kept", 2) // decode::<Claims>(token, &key, &validation)
	rustConnections(add)
	for _, name := range []string{"EncodingKey", "DecodingKey"} {
		add("jsonwebtoken."+name, "from_secret from_base64_secret", listed("HMAC", engine.KeyLoading), "", 0)
	}

	// Certificates and wallets. The curve that rcgen takes has changed.
	add("rcgen.KeyPair", "generate", rustKey("ECC", ""), "rcgen", 0)
	add("rcgen.KeyPair", "generate_rsa_for", rustRSAKey, "", 0)
	add("rcgen.generate_simple_self_signed", "", rustKey("ECC", ""), "", 0)
	add("rcgen.KeyPair", "generate_for", chosen("key_generation"), "rcgen", 0)
	add("rcgen.KeyPair", "from_pem from_der try_from", byKey(engine.KeyLoading), "", 0)
	bitcoin := func(rule sourceRule) sourceRule { return rule.curved("secp256k1") }
	add("secp256k1.SecretKey", "new", bitcoin(rustKey("ECC", "")), "", 0)
	add("secp256k1.generate_keypair", "", bitcoin(rustKey("ECC", "")), "", 0)
	add("secp256k1.SecretKey", "from_slice from_byte_array from_secret_bytes", bitcoin(rustSignature("ECC")), "", 0)
	add("secp256k1.PublicKey", "from_slice from_secret_key", bitcoin(rustSignature("ECC")), "", 0)
	for _, name := range []string{"Keypair", "KeyPair"} {
		add("secp256k1."+name, "new", bitcoin(rustKey("ECC", "")), "", 0)
		add("secp256k1."+name, "from_secret_key from_seckey_slice from_secret_bytes", bitcoin(rustSignature("ECC")), "", 0)
	}
	return types
}()

// opensslCiphers are the names of the methods of openssl::symm::Cipher.
func opensslCiphers() []string {
	names := strings.Fields("aes_128_xts aes_256_xts rc4 rc2_cbc rc2_40_cbc chacha20 chacha20_poly1305 des_cbc des_ecb " +
		"des_ede3 des_ede3_cbc des_ede3_ecb des_ede3_cfb64 des_ede3_cfb8 des_ede3_ofb")
	for kinds, modes := range map[string]string{
		"aes_128 aes_192 aes_256":                "ecb cbc ctr cfb1 cfb128 cfb8 gcm ccm ofb ocb",
		"camellia_128 camellia_192 camellia_256": "cbc ecb ofb cfb128", "cast5": "cbc ecb ofb cfb64", "bf": "cbc ecb cfb64 ofb",
		"seed": "cbc cfb128 ecb ofb", "sm4": "ecb cbc ctr cfb128 ofb",
	} {
		for _, kind := range strings.Fields(kinds) {
			for _, mode := range strings.Fields(modes) {
				names = append(names, kind+"_"+mode)
			}
		}
	}
	return names
}

// rustNid reads a curve from Nid::X9_62_PRIME256V1 or Nid::BRAINPOOL_P256R1.
func rustNid(name string) sourceRule {
	name = strings.ReplaceAll(strings.TrimPrefix(name, "X9_62_"), "BRAINPOOL_", "BRAINPOOL")
	return curveNamed(namedCurve(strings.ToLower(name)))
}

// rcgenKey reads PKCS_ECDSA_P384_SHA384 and the other names of rcgen.
func rcgenKey(name string) []sourceRule {
	name = strings.TrimPrefix(name, "PKCS_")
	switch {
	case strings.HasPrefix(name, "ECDSA_P256"), strings.HasPrefix(name, "ECDSA_P384"), strings.HasPrefix(name, "ECDSA_P521"):
		return []sourceRule{rustKey("ECC", "").curved("p-" + name[len("ECDSA_P"):][:3])}
	case strings.HasPrefix(name, "RSA_"):
		return []sourceRule{rustRSAKey}
	case name == "ED25519":
		return []sourceRule{rustKey("Ed25519", "")}
	}
	if method, known := postQuantumMethod(name); known {
		return []sourceRule{method.making()}
	}
	return nil
}
