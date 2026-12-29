// SPDX-License-Identifier: Apache-2.0

package code

import (
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

// rustWhole has the rest of the public calls of the crates in rustTypes, and
// more crates as a whole. The names of crates at hand were read in their
// source, 29 December 2026. Those of the other crates were not.
func rustWhole() []rustType {
	var types []rustType
	read := func(paths, members string, rule sourceRule, read string, place int) {
		for _, path := range strings.Fields(paths) {
			types = append(types, rustType{path, members, rule, read, place})
		}
	}
	add := func(paths, members string, rule sourceRule) { read(paths, members, rule, "", 0) }
	// A function of a crate or of a module has no type around it.
	functions := func(module, names string, rule sourceRule) {
		for _, name := range strings.Fields(names) {
			read(module+"."+name, "", rule, "", 0)
		}
	}
	rustWholeKeys(add, read, functions)
	rustWholeOpenSSL(add, read, functions)
	rustWholeTLS(add, functions)
	rustWholeSSH(add, read, functions)
	rustWholeTokens(add, read, functions)
	rustWholeSodium(add, functions)
	rustWholeWallets(add, functions)
	rustWholeMessages(add, read, functions)
	return types
}

type (
	rustAdd  func(paths, members string, rule sourceRule)
	rustRead func(paths, members string, rule sourceRule, read string, place int)
)

// rustWholeKeys is the rest of RustCrypto, the dalek crates, ring and
// aws-lc-rs.
func rustWholeKeys(add rustAdd, read rustRead, functions rustAdd) {
	reads, signs := byKey(engine.KeyLoading), byKey("signature")
	encrypts := atRisk("RSA", "", "unknown", classicalEncryption)
	const ders = "from_der from_pem try_from"

	add("rsa.RsaPublicKey", "from", rustGivenRSA)
	read("rsa.RSAPrivateKey", "new new_with_exp", rustRSAKey, "size", 1) // Until version 0.3.
	add("rsa.RSAPrivateKey", "from_components from_pkcs1 from_pkcs8", rustGivenRSA)
	add("rsa.RSAPublicKey", "new from from_pkcs1 from_pkcs8", rustGivenRSA)
	add("rsa.Pkcs1v15Encrypt", typeMention, encrypts.padded(paddingPKCS1))
	add("rsa.pkcs1v15.EncryptingKey rsa.pkcs1v15.DecryptingKey", "new", encrypts.padded(paddingPKCS1))
	add("rsa.oaep.EncryptingKey rsa.oaep.DecryptingKey", "new new_with_label", encrypts.padded(paddingOAEP))
	read("rsa.pkcs1v15.SigningKey", "new_with_prefix random_with_prefix", rustRSASignature.padded(paddingPKCS1), "generic", 0)
	read("rsa.pkcs1v15.VerifyingKey", "new_with_prefix", rustRSASignature.padded(paddingPKCS1), "generic", 0)
	for _, name := range []string{"rsa.PaddingScheme", "rsa.padding.PaddingScheme"} { // Until version 0.8.
		add(name, "new_pkcs1v15_encrypt", encrypts.padded(paddingPKCS1))
		add(name, "new_oaep new_oaep_with_label new_oaep_with_mgf_hash new_oaep_with_mgf_hash_with_label", encrypts.padded(paddingOAEP))
		add(name, "new_pkcs1v15_sign new_pkcs1v15_sign_raw", rustRSASignature.padded(paddingPKCS1))
		add(name, "new_pss new_pss_with_salt new_pss_blinded new_pss_with_salt_blinded", rustRSASignature.padded(paddingPSS))
	}
	add("rsa.pkcs1v15.Signature", "from_bytes from", rustRSASignature.padded(paddingPKCS1))
	add("rsa.pss.Signature", "from_bytes from", rustRSASignature.padded(paddingPSS))

	const signatures = "from_der from_slice from_bytes from_scalars from_str try_from"
	read("ecdsa.SigningKey elliptic_curve.SecretKey", "generate", rustKey("ECC", ""), "generic", 0)
	read("ecdsa.SigningKey", "from try_from read_pkcs8_der_file read_pkcs8_pem_file", rustSignature("ECC"), "generic", 0)
	read("ecdsa.VerifyingKey", "from recover_from_msg recover_from_digest recover_from_prehash try_from", rustSignature("ECC"), "generic", 0)
	read("ecdsa.Signature", signatures, rustSignature("ECC"), "generic", 0)
	known := atRisk("ECC", "", "unknown", classicalCurve)
	read("elliptic_curve.SecretKey", "random", rustKey("ECC", ""), "generic", 0)
	read("elliptic_curve.SecretKey", "from_bytes from_slice from_sec1_der from_sec1_pem from_pkcs8_der from_pkcs8_pem from_jwk_str", known, "generic", 0)
	read("elliptic_curve.PublicKey", "from_sec1_bytes from_encoded_point from_affine from_secret_scalar from_public_key_der from_public_key_pem from_jwk_str", known, "generic", 0)
	add("elliptic_curve.ecdh.diffie_hellman", "", rustAgreement("ECC"))
	for crate, curve := range map[string]rustCurve{
		"p192": {"P-192", 192}, "p224": {"P-224", 224}, "p256": {"P-256", 256}, "p384": {"P-384", 384}, "p521": {"P-521", 521}, "k256": {"secp256k1", 256},
	} {
		on := func(rule sourceRule) sourceRule {
			rule.parameter, rule.bits = curve.name, curve.bits
			return rule
		}
		if crate == "p192" || crate == "p224" {
			add(crate+".ecdsa.SigningKey "+crate+".SecretKey", "random", on(rustKey("ECC", "")))
			add(crate+".ecdsa.SigningKey", "from_bytes from_slice from_pkcs8_der from_pkcs8_pem", on(rustSignature("ECC")))
			add(crate+".ecdsa.VerifyingKey", "from_affine from_encoded_point from_sec1_bytes from_public_key_der from_public_key_pem", on(rustSignature("ECC")))
			add(crate+".SecretKey", "from_bytes from_slice from_sec1_der from_sec1_pem from_pkcs8_der from_pkcs8_pem", on(known))
			add(crate+".PublicKey", "from_sec1_bytes from_encoded_point from_affine from_public_key_der from_public_key_pem", on(known))
			add(crate+".ecdh.EphemeralSecret", "random", on(rustAgreement("ECC")))
			add(crate+".ecdh.diffie_hellman", "", on(rustAgreement("ECC")))
		}
		add(crate+".ecdsa.SigningKey "+crate+".SecretKey", "generate", on(rustKey("ECC", "")))
		add(crate+".ecdsa.SigningKey", "from try_from read_pkcs8_der_file read_pkcs8_pem_file", on(rustSignature("ECC")))
		add(crate+".ecdsa.VerifyingKey", "from try_from recover_from_msg recover_from_digest recover_from_prehash read_public_key_der_file read_public_key_pem_file", on(rustSignature("ECC")))
		add(crate+".ecdsa.Signature "+crate+".ecdsa.DerSignature", signatures, on(rustSignature("ECC")))
		add(crate+".SecretKey", "new from from_jwk read_sec1_der_file read_sec1_pem_file read_pkcs8_der_file read_pkcs8_pem_file", on(known))
		add(crate+".PublicKey", "from try_from from_secret_scalar from_jwk read_public_key_der_file read_public_key_pem_file", on(known))
		add(crate+".NonZeroScalar", "random", on(known))
		if curve.bits >= 256 {
			add(crate+"."+map[string]string{"p256": "NistP256", "p384": "NistP384", "p521": "NistP521", "k256": "Secp256k1"}[crate], "hash_from_bytes encode_from_bytes hash_to_scalar", on(known))
		}
	}
	bitcoin := func(rule sourceRule) sourceRule { return rule.curved("secp256k1") }
	add("k256.schnorr.SigningKey", "random", bitcoin(rustKey("ECC", "")))
	add("k256.schnorr.SigningKey", "from_bytes from_slice from try_from", bitcoin(rustSignature("ECC")))
	add("k256.schnorr.VerifyingKey", "from_bytes from_slice from try_from", bitcoin(rustSignature("ECC")))
	add("k256.schnorr.Signature", "try_from", bitcoin(rustSignature("ECC")))
	for _, crate := range []string{"ed448_goldilocks", "ed448_goldilocks_plus"} {
		add(crate+".SigningKey", "generate", makesOn("ed448"))
		add(crate+".SigningKey", "from_pkcs8_pem from_pkcs8_der", loadsOn("ed448"))
		add(crate+".VerifyingKey", "from_bytes from_public_key_der from_public_key_pem", loadsOn("ed448"))
	}

	edwards := rustSignature("Ed25519")
	add("ed25519_dalek.SigningKey", "from try_from read_pkcs8_der_file read_pkcs8_pem_file", edwards)
	add("ed25519_dalek.VerifyingKey", "from try_from read_public_key_der_file read_public_key_pem_file", edwards)
	add("ed25519_dalek.PublicKey ed25519_dalek.ExpandedSecretKey", "from", edwards)
	add("ed25519_dalek.SecretKey ed25519_dalek.ExpandedSecretKey ed25519_dalek.hazmat.ExpandedSecretKey", "from_bytes", edwards)
	add("ed25519_dalek.hazmat.ExpandedSecretKey", "from_slice", edwards)
	functions("ed25519_dalek", "verify_batch hazmat.raw_sign hazmat.raw_sign_prehashed hazmat.raw_verify hazmat.raw_verify_prehashed", edwards)
	add("ed25519_dalek.Signature ed25519.Signature", "new from_bytes from_slice from_components from_str try_from", edwards)
	for _, name := range []string{"ed25519.KeypairBytes", "ed25519.pkcs8.KeypairBytes"} {
		add(name, "from_bytes from_pkcs8_der from_pkcs8_pem", edwards)
	}
	add("ed25519_compact.KeyPair", "generate", rustKey("Ed25519", ""))
	add("ed25519_compact.KeyPair", "from_seed from_slice from_der from_pem", edwards)
	add("ed25519_compact.SecretKey ed25519_compact.PublicKey ed25519_compact.Signature", "new from_slice from_der from_pem", edwards)
	add("ed25519_compact.x25519.KeyPair", "generate", rustKey("X25519", ""))
	for _, crate := range []string{"ed25519_zebra", "ed25519_consensus"} {
		add(crate+".SigningKey", "new", rustKey("Ed25519", ""))
		add(crate+".SigningKey "+crate+".VerificationKey "+crate+".VerificationKeyBytes", "from try_from", edwards)
		add(crate+".batch.Verifier", "new", edwards)
	}
	add("x25519_dalek.PublicKey", "from", rustAgreement("X25519"))
	functions("x448", "x448", cX448Agrees)
	add("x448.Secret", "new from_bytes", cX448Agrees)
	add("x448.PublicKey", "from from_bytes", cX448Agrees)
	add("dsa.Components", "from_components", rustSignature("DSA"))
	add("dsa.SigningKey dsa.VerifyingKey", "try_from", rustSignature("DSA"))
	add("dsa.Signature", "from_components from_der try_from", rustSignature("DSA"))

	// The box of NaCl.
	add("crypto_box.SecretKey", "generate", rustKey("X25519", ""))
	add("crypto_box.SecretKey crypto_box.PublicKey", "from from_bytes from_slice", rustKey("X25519", "").loading())
	add("crypto_box.SalsaBox crypto_box.ChaChaBox crypto_box.Box", "new", rustAgreement("X25519"))

	// Keys and certificates as they are in a file.
	add("pkcs8.PrivateKeyInfo pkcs8.PrivateKeyInfoRef pkcs8.EncryptedPrivateKeyInfo", ders, reads)
	add("pkcs1.RsaPrivateKey pkcs1.RsaPublicKey", ders, rustGivenRSA.loading())
	add("sec1.EcPrivateKey", ders, rustSignature("ECC").loading())
	add("x509_cert.Certificate x509_cert.certificate.Certificate", "from_der from_pem load_pem_chain", reads)
	add("x509_cert.request.CertReq", "from_der from_pem", reads)
	add("x509_cert.crl.CertificateList", "from_der from_pem", readsRevoked)
	add("x509_cert.builder.CertificateBuilder x509_cert.builder.RequestBuilder", "new", signs)
	add("cms.builder.SignedDataBuilder", "new", signs)
	add("cms.builder.EnvelopedDataBuilder", "new", byKey("encryption"))
	functions("x509_parser", "parse_x509_crl prelude.parse_x509_crl", readsRevoked)
	functions("x509_parser", "parse_x509_certificate pem.parse_x509_pem parse_x509_pem", reads)
	functions("x509_parser.prelude", "parse_x509_certificate parse_x509_pem", reads)
	for _, module := range []string{"certificate", "prelude"} {
		add("x509_parser."+module+".X509Certificate", "from_der", reads)
	}
	add("x509_parser.certification_request.X509CertificationRequest x509_parser.prelude.X509CertificationRequest", "from_der", reads)
	add("x509_certificate.X509Certificate x509_certificate.CapturedX509Certificate", "from_der from_pem", reads)
	add("x509_certificate.InMemorySigningKeyPair", "from_pkcs8_der from_pkcs8_pem", reads)
	add("webpki.EndEntityCert", "try_from from", reads)
	functions("webpki", "anchor_from_trusted_cert extract_trust_anchor trust_anchor_util.cert_der_as_trust_anchor", reads)
	add("webpki.TrustAnchor", "try_from_cert_der", reads)
	add("p12.PFX", "parse", reads)
	add("picky.key.PrivateKey", "from_pem from_pem_str from_pkcs8", reads)
	add("picky.key.PublicKey", "from_pem from_pem_str from_der", reads)
	add("picky.x509.Cert", "from_pem from_pem_str from_der", reads)
	read("picky.key.PrivateKey", "generate_rsa", rustRSAKey, "size", 0)
	const more = "from_pem_and_sign_algo from_pkcs8_pem_and_sign_algo from_der_and_sign_algo from_pkcs8_der_and_sign_algo"
	add("rcgen.KeyPair", more, reads)
	add("rcgen.CertificateParams rcgen.Issuer", "from_ca_cert_pem from_ca_cert_der", reads)
	add("rcgen.CertificateSigningRequestParams rcgen.CertificateSigningRequest", "from_pem from_der", reads)
	add("rcgen.Certificate", "from_params", signs)

	// ring, and aws-lc-rs, which has more.
	for _, crate := range []string{"ring", "aws_lc_rs"} {
		add(crate+".signature.RsaPublicKeyComponents "+crate+".rsa.PublicKeyComponents", "verify", rustRSASignature)
		open := listed("ChaCha20-Poly1305", "encryption")
		add(crate+".aead.chacha20_poly1305_openssh.SealingKey "+crate+".aead.chacha20_poly1305_openssh.OpeningKey", "new", open)
		read(crate+".aead.quic.HeaderProtectionKey", "new", chosen("encryption"), "ring", 0)
		functions(crate, "hmac.sign hmac.verify", listed("HMAC", "mac"))
		add(crate+".hmac.Context", "with_key", listed("HMAC", "mac"))
	}
	read("aws_lc_rs.agreement.PrivateKey", "from_private_key from_private_key_der", rustAgreement("ECC"), "ring", 0)
	add("aws_lc_rs.signature.Ed25519KeyPair", "generate_pkcs8v1", rustKey("Ed25519", ""))
	add("aws_lc_rs.rsa.PrivateDecryptingKey", "from_pkcs8", rustGivenRSA)
	add("aws_lc_rs.rsa.PublicEncryptingKey aws_lc_rs.rsa.PublicKey", "from_der", rustGivenRSA)
	add("aws_lc_rs.rsa.OaepPublicEncryptingKey aws_lc_rs.rsa.OaepPrivateDecryptingKey", "new", encrypts.padded(paddingOAEP))
	add("aws_lc_rs.rsa.Pkcs1PublicEncryptingKey aws_lc_rs.rsa.Pkcs1PrivateDecryptingKey", "new", encrypts.padded(paddingPKCS1))
	add("aws_lc_rs.cmac.Key", "new generate", listed("CMAC", "mac"))
	functions("aws_lc_rs.cmac", "sign verify", listed("CMAC", "mac"))
	read("aws_lc_rs.cipher.UnboundCipherKey", "new", chosen("encryption"), "ring", 0)
	aes := listed("AES", "encryption")
	for member, mode := range map[string]string{
		"ctr less_safe_ctr": "ctr", "cbc cbc_pkcs7 less_safe_cbc_pkcs7 cbc_iso10126": "cbc", "ecb ecb_pkcs7": "ecb",
		"cfb128 cfb8 cfb1 less_safe_cfb128 less_safe_cfb8 less_safe_cfb1": "cfb", "ofb less_safe_ofb": "ofb",
	} {
		for _, name := range strings.Fields("EncryptingKey DecryptingKey PaddedBlockEncryptingKey PaddedBlockDecryptingKey StreamingEncryptingKey StreamingDecryptingKey") {
			add("aws_lc_rs.cipher."+name, member, aes.in(mode))
		}
	}
	read("aws_lc_rs.aead.RandomizedNonceKey", "new", chosen("encryption"), "ring", 0)
	add("aws_lc_rs.aead.TlsRecordSealingKey aws_lc_rs.aead.TlsRecordOpeningKey", "new", chosen("encryption"))
	add("aws_lc_rs.key_wrap.KeyEncryptionKey aws_lc_rs.key_wrap.AesKek", "new", listed("AES", "key_wrap"))
	functions("aws_lc_rs.kdf", "sskdf_hmac sskdf_digest", listed("Concat KDF", "key_derivation"))
	functions("aws_lc_rs.kdf", "kbkdf_ctr_hmac", listed("KBKDF", "key_derivation"))

	// Methods against a quantum computer in more crates.
	for _, size := range strings.Fields("512 768 1024") {
		method := rustNewMethod("ML-KEM-" + size)
		add("ml_kem.MlKem"+size, "generate_keypair", method)
		add("ml_kem.DecapsulationKey"+size+" ml_kem.EncapsulationKey"+size, "from_seed from_bytes new", method.loading())
		add("fips203.ml_kem_"+size+".KG", "try_keygen try_keygen_with_rng keygen_from_seed", method.making())
		functions("libcrux_ml_kem.mlkem"+size, "generate_key_pair", method.making())
		functions("libcrux_ml_kem.mlkem"+size, "encapsulate decapsulate", method)
	}
	for _, size := range strings.Fields("44 65 87") {
		method := rustNewMethod("ML-DSA-" + size)
		add("fips204.ml_dsa_"+size+".KG", "try_keygen try_keygen_with_rng keygen_from_seed", method.making())
		functions("fips204.ml_dsa_"+size, "try_keygen try_keygen_with_rng", method.making())
		functions("libcrux_ml_dsa.ml_dsa_"+size, "generate_key_pair", method.making())
		functions("libcrux_ml_dsa.ml_dsa_"+size, "sign verify", method)
	}
	functions("pqc_kyber", "keypair encapsulate decapsulate", rustNewMethod("Kyber"))
}

// rustWholeOpenSSL is the rest of the crate openssl, the crate boring, which
// has the same names, and the functions of C that Rust programs call.
func rustWholeOpenSSL(add rustAdd, read rustRead, functions rustAdd) {
	reads, signs := byKey(engine.KeyLoading), byKey("signature")
	curve := atRisk("ECC", "", "unknown", classicalCurve)
	add("openssl.rsa.RsaPrivateKeyBuilder", "new", rustGivenRSA.loading())
	read("openssl.ec.EcKey", "from_curve_name", curve, "curve", 0)
	add("openssl.ec.EcKey", "from_group", curve)
	add("openssl.ec.EcKeyBuilder", "new", curve)
	add("openssl.ecdsa.EcdsaSig", "sign from_der from_private_components", rustSignature("ECC"))
	add("openssl.dsa.DsaSig", "sign from_der from_private_components", rustSignature("DSA"))
	read("openssl.pkey.PKey", "ec_gen", rustKey("ECC", ""), "curveText", 0)
	read("openssl.pkey.PKey", "private_key_from_raw_bytes public_key_from_raw_bytes", reads, "id", 1)
	add("openssl.pkey.PKey", "cmac", listed("CMAC", engine.KeyLoading))
	add("openssl.pkey.PKey", "poly1305", listed("Poly1305", engine.KeyLoading))
	add("openssl.pkey.PKey", "siphash", listed("SipHash", engine.KeyLoading))
	add("openssl.pkey_ctx.PkeyCtx", "new", byKey("unknown"))
	read("openssl.pkey_ctx.PkeyCtx", "new_id", byKey("unknown"), "id", 0)
	add("openssl.x509.X509", "from_pem from_der stack_from_pem", reads)
	add("openssl.x509.X509Req", "from_pem from_der", reads)
	add("openssl.x509.X509Crl", "from_pem from_der", readsRevoked)
	add("openssl.x509.X509 openssl.x509.X509Req", "builder", signs)
	add("openssl.x509.X509Builder openssl.x509.X509ReqBuilder openssl.x509.X509StoreContext", "new", signs)
	add("openssl.pkcs12.Pkcs12", "from_der", reads)
	add("openssl.pkcs12.Pkcs12", "builder", byKey("encryption"))
	add("openssl.pkcs7.Pkcs7 openssl.cms.CmsContentInfo", "sign", signs)
	add("openssl.pkcs7.Pkcs7 openssl.cms.CmsContentInfo", "encrypt", byKey("encryption"))
	aes := listed("AES", "encryption")
	add("openssl.aes.AesKey", "new_encrypt new_decrypt", aes)
	functions("openssl.aes", "wrap_key unwrap_key", listed("AES", "key_wrap"))
	functions("openssl.aes", "aes_ige", aes.as("IGE"))
	read("openssl.hash.hash openssl.hash.hash2 openssl.hash.hash_xof", "", chosen("hash"), "kept", 0)
	read("openssl.hash.Hasher", "new", chosen("hash"), "kept", 0)
	for name, algorithm := range map[string]string{
		"sha224": "SHA-224", "sha256": "SHA-256", "sha384": "SHA-384", "sha512": "SHA-512", "sha3_224": "SHA3-224", "sha3_256": "SHA3-256",
		"sha3_384": "SHA3-384", "sha3_512": "SHA3-512", "shake128": "SHAKE128", "shake256": "SHAKE256", "ripemd160": "RIPEMD-160", "sm3": "SM3",
	} {
		add("openssl.md.Md", name, listed(algorithm, "hash"))
	}
	add("openssl.md.Md", "md5", hashRule("MD5"))
	add("openssl.md.Md", "sha1", hashRule("SHA-1"))
	add("openssl.cipher_ctx.CipherCtx openssl.envelope.Seal openssl.envelope.Open", "new", chosen("encryption"))
	add("openssl.ssl.SslStream openssl.ssl.SslStreamBuilder", "new", connectsTLS)
	add("openssl.ssl.SslContext", "from_ptr", connectsTLS)
	functions("openssl.pkcs5", "bytes_to_key", chosen("key_derivation"))
	functions("openssl.kdf", "argon2id", listed("Argon2id", "key_derivation"))

	// The functions of C under the name of the crate that gives them.
	for name, call := range cCalls {
		if call.rule.algorithm == "" && (call.read != "" || !call.rule.open()) {
			continue // The arguments of C are not read here.
		}
		switch call.library {
		case "openssl":
			functions("openssl_sys", name, call.rule)
			functions("boring_sys", name, call.rule)
			functions("aws_lc_sys", name, call.rule)
		case "libssh2":
			functions("libssh2_sys", name, call.rule)
		case "secp256k1":
			functions("secp256k1_sys", name, call.rule)
		}
	}
	for name, rule := range sodiumCalls {
		functions("libsodium_sys", "crypto_"+name, rule)
	}
}

// rustWholeTLS is the rest of rustls and the crates that use a TLS library.
func rustWholeTLS(add rustAdd, functions rustAdd) {
	reads, signs := byKey(engine.KeyLoading), byKey("signature")
	for _, crate := range []string{"rustls.", "tokio_rustls.rustls.", "futures_rustls.rustls.", "quinn.rustls."} {
		if crate == "futures_rustls.rustls." || crate == "quinn.rustls." {
			add(crate+"ClientConfig "+crate+"ServerConfig "+crate+"client.ClientConfig "+crate+"server.ServerConfig",
				"builder builder_with_protocol_versions builder_with_provider builder_with_details", connectsTLS)
		}
		add(crate+"ClientConfig "+crate+"ServerConfig", "new with_platform_verifier", connectsTLS) // new until version 0.19.
		add(crate+"ClientSession "+crate+"ServerSession", "new", connectsTLS)
		add(crate+"Stream "+crate+"StreamOwned", "new", connectsTLS)
		add(crate+"client.UnbufferedClientConnection "+crate+"server.UnbufferedServerConnection", "new new_with_alpn", connectsTLS)
		add(crate+"quic.ClientConnection "+crate+"quic.ServerConnection", "new", connectsTLS)
		add(crate+"server.Acceptor", "default", connectsTLS)
		add(crate+"client.WebPkiServerVerifier "+crate+"server.WebPkiClientVerifier", "builder builder_with_provider", signs)
		add(crate+"server.AllowAnyAuthenticatedClient "+crate+"server.AllowAnyAnonymousOrAuthenticatedClient", "new", signs)
		functions(strings.TrimSuffix(crate, "."), "Certificate PrivateKey", reads) // Until version 0.21.
		add(crate+"sign.CertifiedKey", "new from_der", reads)
		for _, module := range []string{"sign", "crypto.ring.sign", "crypto.aws_lc_rs.sign"} {
			functions(crate+module, "any_supported_type", reads)
			functions(crate+module, "any_ecdsa_type", rustSignature("ECC").loading())
			functions(crate+module, "any_eddsa_type", rustSignature("Ed25519").loading())
			add(crate+module+".RsaSigningKey", "new", rustRSASignature.loading())
		}
	}
	for _, crate := range []string{"rustls_pki_types.", "rustls.pki_types.", "tokio_rustls.rustls.pki_types."} {
		add(crate+"PrivateKeyDer", "try_from from Pkcs8", reads)
		add(crate+"PrivateKeyDer", "Pkcs1", rustGivenRSA.loading())
		add(crate+"PrivateKeyDer", "Sec1", rustSignature("ECC").loading())
		add(crate+"CertificateDer "+crate+"PrivatePkcs8KeyDer", "from from_slice", reads)
		add(crate+"PrivatePkcs1KeyDer", "from", rustGivenRSA.loading())
		add(crate+"PrivateSec1KeyDer", "from", rustSignature("ECC").loading())
	}
	functions("rustls_native_certs", "load_certs_from_paths", reads)
	functions("rustls_post_quantum", "provider", connectsTLS)
	functions("rustls_platform_verifier", "tls_config tls_config_with_provider", connectsTLS)
	add("rustls_platform_verifier.Verifier", "new new_with_extra_roots", signs)
	add("tokio_rustls.LazyConfigAcceptor", "new", connectsTLS)
	add("futures_rustls.TlsConnector futures_rustls.TlsAcceptor async_tls.TlsConnector async_tls.TlsAcceptor", "from", connectsTLS)
	add("async_tls.TlsConnector async_native_tls.TlsConnector", "new default", connectsTLS)
	functions("async_native_tls", "connect accept", connectsTLS)
	functions("tokio_boring", "connect accept", connectsTLS)
	add("tokio_openssl.SslStream", "new", connectsTLS)
	add("hyper_rustls.HttpsConnectorBuilder", "new", connectsTLS)
	add("hyper_rustls.HttpsConnector", "with_native_roots with_webpki_roots from", connectsTLS)
	add("hyper_rustls.TlsAcceptor", "builder new", connectsTLS)
	add("hyper_tls.HttpsConnector", "new new_with_tls_connector from", connectsTLS)
	add("hyper_openssl.HttpsConnector hyper_openssl.client.legacy.HttpsConnector", "new with_connector", connectsTLS)
	const files = "from_config from_der from_der_chain_file from_pem from_pem_file from_pem_chain_file"
	add("axum_server.tls_rustls.RustlsConfig axum_server.tls_openssl.OpenSSLConfig", files, connectsTLS)
	functions("axum_server", "bind_rustls bind_openssl from_tcp_rustls from_tcp_openssl tls_rustls.bind_rustls tls_rustls.from_tcp_rustls tls_openssl.bind_openssl", connectsTLS)
	for _, module := range []string{"tonic.transport.", "tonic.transport.channel.", "tonic.transport.server."} {
		add(module+"ClientTlsConfig "+module+"ServerTlsConfig", "new", connectsTLS)
	}
	add("tonic.transport.Identity tonic.transport.Certificate", "from_pem", reads)
	add("quinn.ClientConfig", "new with_native_roots with_root_certificates with_platform_verifier try_with_platform_verifier", connectsTLS)
	add("quinn.ServerConfig", "with_single_cert with_crypto", connectsTLS)
	add("quinn.crypto.rustls.QuicClientConfig quinn.crypto.rustls.QuicServerConfig", "try_from", connectsTLS)
	add("quinn.Endpoint", "client server", connectsTLS)
	add("s2n_quic.Client s2n_quic.Server", "builder", connectsTLS)
	add("s2n_tls.config.Config", "new builder", connectsTLS)
	add("s2n_tls.config.Builder", "new", connectsTLS)
	add("s2n_tls_tokio.TlsConnector s2n_tls_tokio.TlsAcceptor", "new", connectsTLS)
	functions("quiche", "connect accept Config.new", connectsTLS)
	add("postgres_native_tls.MakeTlsConnector postgres_openssl.MakeTlsConnector", "new", connectsTLS)
	add("tokio_postgres_rustls.MakeRustlsConnect", "new", connectsTLS)
	add("mysql.SslOpts mysql_async.SslOpts", "default", connectsTLS)
	add("rumqttc.Transport", "tls tls_with_config tls_with_default_config", connectsTLS)
	add("rustls_acme.AcmeConfig", "new", connectsTLS)
	add("instant_acme.Account", "create", rustKey("ECC", "P-256").sizedAs(256)) // The key of the account.
	add("schannel.tls_stream.Builder", "new", connectsTLS)
	add("schannel.schannel_cred.SchannelCred", "builder", connectsTLS)
	add("schannel.cert_context.CertContext", "new from_pem", reads)
	add("schannel.cert_store.PfxImportOptions", "new", reads)
	for _, name := range strings.Fields("ClientBuilder ServerBuilder") {
		add("security_framework.secure_transport."+name, "new from_pkcs12", connectsTLS)
	}
	add("security_framework.secure_transport.SslContext", "new", connectsTLS)
	add("security_framework.certificate.SecCertificate", "from_der", reads)
	add("security_framework.import_export.Pkcs12ImportOptions", "new", reads)
	add("security_framework.key.SecKey", "new generate", byKey("key_generation"))

	// Mail, with the signature that a server puts on it.
	add("lettre.SmtpTransport lettre.AsyncSmtpTransport", "relay starttls_relay", connectsTLS)
	const smtp = "lettre.transport.smtp.client."
	add(smtp+"TlsParameters", "new builder new_native new_rustls new_boring", connectsTLS)
	add(smtp+"TlsParametersBuilder", "new", connectsTLS)
	add(smtp+"Certificate", "from_der from_pem", reads)
	add(smtp+"Identity", "from_pem", reads)
	add("lettre.message.dkim.DkimSigningKey", "new", reads)
	add("lettre.message.dkim.DkimConfig", "new default_config", signs)
	functions("lettre.message.dkim", "dkim_sign", signs)
}

// rustWholeSSH has the crates for SSH.
func rustWholeSSH(add rustAdd, read rustRead, functions rustAdd) {
	reads, signs, opens := byKey(engine.KeyLoading), byKey("signature"), listed("SSH", "key_establishment")
	edwards := rustKey("Ed25519", "")
	for _, crate := range []string{"russh.", "thrussh."} {
		functions(crate+"client", "connect connect_stream", opens)
		functions(crate+"server", "run run_stream run_on_socket", opens)
	}
	const files = "load_secret_key decode_secret_key load_public_key parse_public_key_base64 load_openssh_certificate " +
		"decode_openssh decode_pkcs5 pkcs8.decode_pkcs8"
	for _, module := range []string{"russh.keys", "russh_keys", "thrussh_keys"} {
		functions(module, files, reads)
		functions(module, "check_known_hosts check_known_hosts_path known_hosts.check_known_hosts known_hosts.check_known_hosts_path", reads)
		add(module+".key.KeyPair", "generate_ed25519", edwards)
		read(module+".key.KeyPair", "generate_rsa", rustRSAKey, "size", 0)
		add(module+".key.PublicKey", "parse", reads)
	}
	for _, module := range strings.Fields("ssh_key russh.keys russh.keys.ssh_key russh_keys russh_keys.ssh_key") {
		read(module+".PrivateKey "+module+".private.PrivateKey", "random", byKey("key_generation"), "unnamed", 1)
		add(module+".PrivateKey "+module+".private.PrivateKey", "new from from_bytes from_openssh read_openssh_file", reads)
		add(module+".PublicKey "+module+".public.PublicKey", "new from from_bytes from_openssh read_openssh_file", reads)
		add(module+".Certificate "+module+".certificate.Certificate", "from_bytes from_openssh read_file", reads)
		add(module+".certificate.Builder", "new new_with_random_nonce new_with_validity_times", signs)
		add(module+".SshSig", "new sign from_pem", signs)
		add(module+".private.Ed25519Keypair", "from_seed from_bytes", rustSignature("Ed25519"))
	}
	add("ssh2.Session libssh_rs.Session", "new", opens)
	add("async_ssh2_lite.AsyncSession", "new connect", opens)
	add("async_ssh2_tokio.client.Client async_ssh2_tokio.Client", "connect connect_with_config", opens)
	add("async_ssh2_tokio.client.AuthMethod async_ssh2_tokio.AuthMethod", "with_key with_key_file", reads)
	add("openssh.Session", "connect connect_mux", opens)
	add("libssh_rs.SshKey", "from_privkey_file from_privkey_base64", reads)
	add("git2.Cred", "ssh_key ssh_key_from_memory", reads)
	add("sshkeys.PublicKey sshkeys.Certificate", "from_string from_path", reads)
	add("osshkeys.KeyPair osshkeys.PublicKey", "from_keystr", reads)
}

// rustWholeTokens has the crates for signed tokens, logins and passwords.
func rustWholeTokens(add rustAdd, read rustRead, functions rustAdd) {
	reads, signs, encrypts := byKey(engine.KeyLoading), byKey("signature"), byKey("encryption")
	add("jsonwebtoken.DecodingKey", "from_jwk", reads)
	read("jsonwebtoken.crypto.sign", "", signs, "unnamed", 2)
	read("jsonwebtoken.crypto.verify", "", signs, "unnamed", 3)

	// jwt-simple has a type for each method.
	for _, module := range []string{"jwt_simple.algorithms.", "jwt_simple.prelude."} {
		pair := func(name string, made, used sourceRule, more string) {
			read(module+name+"KeyPair", "generate", made, more, 0)
			add(module+name+"KeyPair "+module+name+"PublicKey", "from_bytes from_der from_pem from_components", used)
		}
		pair("ES256", rustKey("ECC", "P-256").sizedAs(256), signsOn("P-256"), "")
		pair("ES256k", rustKey("ECC", "").curved("secp256k1"), signsOn("secp256k1"), "")
		pair("ES384", rustKey("ECC", "P-384").sizedAs(384), signsOn("P-384"), "")
		pair("Ed25519", rustKey("Ed25519", ""), rustSignature("Ed25519"), "")
		for _, size := range []string{"256", "384", "512"} {
			pair("RS"+size, rustRSAKey, rustRSASignature.padded(paddingPKCS1), "size")
			pair("PS"+size, rustRSAKey, rustRSASignature.padded(paddingPSS), "size")
			add(module+"HS"+size+"Key", "generate from_bytes", listed("HMAC-SHA-"+size, "mac"))
		}
	}

	functions("josekit.jwt", "encode_with_signer decode_with_verifier", signs)
	functions("josekit.jwt", "encode_with_encrypter decode_with_decrypter", encrypts)
	functions("josekit.jws", "serialize_compact deserialize_compact serialize_json deserialize_json serialize_flattened_json serialize_general_json", signs)
	functions("josekit.jwe", "serialize_compact deserialize_compact serialize_json deserialize_json serialize_flattened_json serialize_general_json", encrypts)
	read("josekit.jwk.Jwk", "generate_rsa_key", rustRSAKey, "size", 0)
	read("josekit.jwk.Jwk", "generate_ec_key generate_ed_key generate_ecx_key", rustKey("ECC", ""), "curveText", 0)
	add("josekit.jwk.Jwk", "from_bytes", reads)
	add("biscuit.jws.Secret", "rsa_keypair_from_file", rustRSASignature.loading())
	add("biscuit.jws.Secret", "ecdsa_keypair_from_file", rustSignature("ECC").loading())
	add("biscuit.jws.Secret", "public_key_from_file", reads)
	add("biscuit_auth.KeyPair", "new new_with_rng", rustKey("Ed25519", ""))
	add("biscuit_auth.PrivateKey biscuit_auth.PublicKey", "from_bytes from_bytes_hex", reads)
	add("openidconnect.core.CoreRsaPrivateSigningKey", "from_pem", rustRSASignature)
	add("openidconnect.core.CoreEdDsaPrivateSigningKey", "from_ed25519_pem", rustSignature("Ed25519"))
	add("openidconnect.IdToken openidconnect.core.CoreIdToken", "new", signs)
	edwards := rustSignature("Ed25519")
	for _, version := range []string{"version2", "version4"} {
		add("pasetors."+version+".PublicToken", "sign verify", edwards)
	}
	add("pasetors.version3.PublicToken", "sign verify", signsOn("P-384"))
	functions("pasetors.public", "sign verify", edwards)

	for _, name := range []string{"webauthn_rs.WebauthnBuilder", "webauthn_rs.prelude.WebauthnBuilder"} {
		add(name, "new", signs)
	}
	for _, name := range strings.Fields("from_pem from_pem_no_sub from_der from_der_no_sub from_base64 from_base64_no_sub") {
		add("web_push.VapidSignatureBuilder", name, signsOn("P-256"))
	}
	read("totp_rs.TOTP", "new new_unchecked", listed("HMAC", "mac"), "otp", 0)
	read("totp_lite.totp totp_lite.totp_custom", "", listed("HMAC", "mac"), "generic", 0)

	// Passwords.
	argon, scrypt, crypt := listed("Argon2", "key_derivation"), listed("scrypt", "key_derivation"), listed("bcrypt", "key_derivation")
	add("scrypt.Scrypt", typeMention, scrypt)
	add("pbkdf2.Pbkdf2", typeMention, listed("PBKDF2", "key_derivation"))
	functions("scrypt", "scrypt_simple scrypt_check", scrypt)
	functions("pbkdf2", "pbkdf2_simple pbkdf2_check", listed("PBKDF2", "key_derivation"))
	functions("argon2", "verify_encoded verify_encoded_ext verify_raw verify_raw_ext", argon)
	functions("password_auth", "generate_hash", argon)
	functions("password_auth", "verify_password", chosen("key_derivation"))
	add("argonautica.Hasher argonautica.Verifier", "default new fast_but_insecure", argon)
	functions("bcrypt", "bcrypt non_truncating_hash non_truncating_verify hash_bytes verify_bytes", crypt)
	functions("bcrypt_pbkdf", "bcrypt_pbkdf bcrypt_pbkdf_with_memory", crypt)
	functions("pwhash", "bcrypt.hash bcrypt.verify bcrypt.hash_with", crypt)
}

// rustWholeSodium has the crates with the functions of NaCl and libsodium.
func rustWholeSodium(add rustAdd, functions rustAdd) {
	// dryoc has the names of libsodium, each in a module of its own.
	for _, module := range strings.Fields("aead_xchacha20poly1305_ietf auth box generichash hash kdf kx onetimeauth pwhash scalarmult secretbox " +
		"secretstream_xchacha20poly1305 shorthash sign sign_ed25519") {
		for name, rule := range sodiumCalls {
			if name == module || strings.HasPrefix(name, module+"_") {
				functions("dryoc.classic.crypto_"+module, "crypto_"+name, rule)
			}
		}
	}
	functions("dryoc.classic.crypto_core", "crypto_scalarmult crypto_scalarmult_base", rustAgreement("X25519"))
	add("dryoc.dryocbox.DryocBox", "encrypt encrypt_to_vecbox precalc_encrypt precalc_encrypt_to_vecbox seal seal_to_vecbox", rustAgreement("X25519"))
	add("dryoc.dryocsecretbox.DryocSecretBox", "encrypt encrypt_to_vecbox", listed("XSalsa20-Poly1305", "encryption"))
	add("dryoc.dryocstream.DryocStream", "init_push init_pull", listed("XChaCha20-Poly1305", "encryption"))
	add("dryoc.sign.SigningKeyPair", "gen gen_with_defaults generate generate_with_defaults", rustKey("Ed25519", ""))
	add("dryoc.sign.SigningKeyPair", "from_seed from_secret_key from_slices", rustSignature("Ed25519"))
	add("dryoc.pwhash.PwHash", "hash hash_interactive hash_moderate hash_sensitive hash_with_salt hash_with_defaults from_string from_string_with_defaults", listed("Argon2", "key_derivation"))
	add("dryoc.generichash.GenericHash", "new hash new_with_defaults hash_with_defaults hash_with_defaults_to_vec", listed("BLAKE2b", "hash"))
	add("dryoc.auth.Auth", "new compute compute_to_vec compute_and_verify", listed("HMAC-SHA-512", "mac"))

	// orion.
	functions("orion.aead", "seal open", listed("XChaCha20-Poly1305", "encryption"))
	add("orion.aead.streaming.StreamSealer orion.aead.streaming.StreamOpener", "new", listed("XChaCha20-Poly1305", "encryption"))
	functions("orion.auth", "authenticate authenticate_verify", listed("BLAKE2b", "mac"))
	functions("orion.hash", "digest", listed("BLAKE2b", "hash"))
	functions("orion.kdf", "derive_key", listed("Argon2i", "key_derivation"))
	functions("orion.pwhash", "hash_password hash_password_verify", listed("Argon2i", "key_derivation"))
	const hard = "orion.hazardous."
	functions(hard+"ecc.x25519", "key_agreement", rustAgreement("X25519"))
	add(hard+"ecc.x25519.PrivateKey", "generate", rustKey("X25519", ""))
	functions(hard+"aead.chacha20poly1305", "seal open", listed("ChaCha20-Poly1305", "encryption"))
	functions(hard+"aead.xchacha20poly1305", "seal open", listed("XChaCha20-Poly1305", "encryption"))
	functions(hard+"stream.chacha20", "encrypt decrypt", listed("ChaCha20", "encryption"))
	functions(hard+"stream.xchacha20", "encrypt decrypt", listed("XChaCha20", "encryption"))
	for _, size := range []string{"256", "384", "512"} {
		add(hard+"hash.sha2.sha"+size+".Sha"+size, "new digest", listed("SHA-"+size, "hash"))
		add(hard+"hash.sha3.sha3_"+size+".Sha3_"+size, "new digest", listed("SHA3-"+size, "hash"))
		add(hard+"mac.hmac.sha"+size+".HmacSha"+size, "new hmac verify", listed("HMAC-SHA-"+size, "mac"))
		functions(hard+"kdf.hkdf.sha"+size, "extract expand derive_key", listed("HKDF", "key_derivation"))
		functions(hard+"kdf.pbkdf2.sha"+size, "derive_key verify", listed("PBKDF2", "key_derivation"))
	}
	functions(hard+"kdf.argon2i", "derive_key verify", listed("Argon2i", "key_derivation"))
	add(hard+"mac.poly1305.Poly1305", "new poly1305 verify", listed("Poly1305", "mac"))
}

// rustWholeWallets has the crates for wallets and for networks of nodes.
func rustWholeWallets(add rustAdd, functions rustAdd) {
	makes, reads, signs := makesOn("secp256k1"), loadsOn("secp256k1"), signsOn("secp256k1")
	edwards := rustSignature("Ed25519")
	add("secp256k1.Secp256k1", "new signing_only verification_only gen_new", usedOn("secp256k1"))
	add("secp256k1.SecretKey", "from_str from_keypair", reads)
	add("secp256k1.PublicKey", "from_str from_keypair from_byte_array_compressed from_byte_array_uncompressed", reads)
	add("secp256k1.Keypair secp256k1.KeyPair", "from_str from_seckey_str from_seckey_byte_array", reads)
	add("secp256k1.XOnlyPublicKey", "from_slice from_str from_keypair from_byte_array", reads)
	add("secp256k1.ecdsa.Signature secp256k1.ecdsa.RecoverableSignature secp256k1.ecdsa.SerializedSignature", "from_der from_der_lax from_compact from_str", signs)
	add("secp256k1.schnorr.Signature", "from_slice from_byte_array from_str", signs)
	add("secp256k1.ecdh.SharedSecret", "new", agreesOn("secp256k1"))
	functions("secp256k1.ecdh", "shared_secret_point", agreesOn("secp256k1"))
	add("secp256k1.ellswift.ElligatorSwift", "new from_pubkey from_seckey shared_secret", agreesOn("secp256k1"))
	add("libsecp256k1.SecretKey", "random", makes)
	add("libsecp256k1.SecretKey libsecp256k1.PublicKey", "parse parse_slice parse_compressed from_secret_key", reads)
	add("libsecp256k1.Signature", "parse_standard parse_standard_slice parse_overflowing parse_overflowing_slice parse_der parse_der_lax", signs)
	add("libsecp256k1.SharedSecret", "new", agreesOn("secp256k1"))
	functions("libsecp256k1", "sign verify recover", signs)
	add("bitcoin.PrivateKey bitcoin.key.PrivateKey", "generate", makes)
	add("bitcoin.PrivateKey bitcoin.key.PrivateKey", "new from_wif from_slice from_byte_array", reads)
	add("bitcoin.PublicKey bitcoin.key.PublicKey", "from_slice from_private_key", reads)
	add("bitcoin.bip32.Xpriv bitcoin.bip32.ExtendedPrivKey bitcoin.util.bip32.ExtendedPrivKey", "new_master", makes)
	add("bitcoin.bip32.Xpub bitcoin.bip32.ExtendedPubKey bitcoin.util.bip32.ExtendedPubKey", "from_priv", reads)
	for _, module := range strings.Fields("ethers.signers ethers.prelude ethers_signers") {
		add(module+".LocalWallet", "new new_keystore", makes)
		add(module+".LocalWallet", "from_bytes decrypt_keystore from_str", reads)
	}
	for _, module := range strings.Fields("alloy.signers.local alloy_signer_local") {
		add(module+".PrivateKeySigner", "random random_with new_keystore", makes)
		add(module+".PrivateKeySigner", "from_bytes from_slice from_str from_signing_key decrypt_keystore", reads)
	}

	pair := rustKey("Ed25519", "")
	for _, name := range strings.Fields("solana_sdk.signature.Keypair solana_sdk.signer.keypair.Keypair solana_keypair.Keypair") {
		add(name, "new", pair)
		add(name, "from_bytes from_base58_string", edwards)
	}
	for _, module := range strings.Fields("solana_sdk.signature solana_sdk.signer.keypair solana_keypair") {
		functions(module, "read_keypair_file read_keypair keypair_from_seed", edwards.loading())
	}
	for _, crate := range []string{"libp2p.identity", "libp2p_identity"} {
		add(crate+".Keypair", "generate_ed25519", pair)
		add(crate+".Keypair", "generate_secp256k1", makes)
		add(crate+".Keypair", "generate_ecdsa", rustKey("ECC", ""))
		add(crate+".Keypair", "ed25519_from_bytes", edwards.loading())
		add(crate+".Keypair", "rsa_from_pkcs8", rustGivenRSA.loading())
		add(crate+".Keypair", "from_protobuf_encoding", byKey(engine.KeyLoading))
		add(crate+".ed25519.Keypair", "generate", pair)
		add(crate+".ed25519.Keypair", "try_from_bytes", edwards.loading())
		add(crate+".secp256k1.Keypair", "generate", makes)
	}
	add("libp2p.noise.Config libp2p_noise.Config", "new", rustAgreement("X25519"))
	add("libp2p.tls.Config libp2p_tls.Config", "new", connectsTLS)
	for name, rule := range map[string]sourceRule{"sr25519": signsOn(curveRistretto), "ed25519": edwards, "ecdsa": signs} {
		made := rule
		made.purpose, made.reason = "key_generation", jsKeyGeneration
		add("sp_core."+name+".Pair", "generate", made)
		add("sp_core."+name+".Pair", "from_string from_phrase from_seed from_seed_slice from_legacy_string from_string_with_seed", rule.loading())
	}
	for name, algorithm := range map[string]string{"blake2_256": "BLAKE2b", "blake2_128": "BLAKE2b", "blake2_512": "BLAKE2b", "keccak_256": "Keccak-256", "keccak_512": "Keccak-512", "sha2_256": "SHA-256"} {
		functions("sp_core.hashing", name, listed(algorithm, "hash"))
		functions("sp_io.hashing", name, listed(algorithm, "hash"))
	}
}

// rustWholeMessages has the crates for encrypted files, messages and channels.
func rustWholeMessages(add rustAdd, read rustRead, functions rustAdd) {
	reads, signs, encrypts := byKey(engine.KeyLoading), byKey("signature"), byKey("encryption")
	add("snow.Builder", "new with_resolver", agreesOn("")) // Each pattern of Noise has a key exchange on a curve.
	read("age.x25519.Identity", "generate", rustKey("X25519", ""), "", 0)
	add("age.Encryptor", "with_recipients", encrypts)
	add("age.Encryptor", "with_user_passphrase", listed("scrypt", "key_derivation"))
	add("age.Decryptor", "new new_buffered new_async", encrypts)
	functions("age", "encrypt decrypt encrypt_and_armor", encrypts)
	add("age.IdentityFile", "from_file from_buffer from_input_file", reads)
	add("age.ssh.Identity", "from_buffer", reads)
	add("age.scrypt.Recipient age.scrypt.Identity", "new", listed("scrypt", "key_derivation"))

	// OpenPGP, where the key says the method.
	const openPGP = "sequoia_openpgp."
	add(openPGP+"cert.CertBuilder "+openPGP+"cert.prelude.CertBuilder", "new general_purpose", byKey("key_generation"))
	const from = "from_bytes from_file from_reader"
	add(openPGP+"Cert "+openPGP+"cert.Cert "+openPGP+"cert.prelude.Cert "+openPGP+"cert.CertParser", from+" from_packets", reads)
	for _, name := range strings.Fields("VerifierBuilder DetachedVerifierBuilder") {
		add(openPGP+"parse.stream."+name, from, signs)
	}
	add(openPGP+"parse.stream.DecryptorBuilder", from, encrypts)
	add(openPGP+"serialize.stream.Signer", "new with_template", signs)
	add(openPGP+"serialize.stream.Encryptor "+openPGP+"serialize.stream.Encryptor2", "for_recipients with_passwords with_session_key", encrypts)
	add(openPGP+"crypto.KeyPair", "new", reads)
	for _, module := range strings.Fields("pgp pgp.composed pgp.composed.key pgp.composed.signed_key") {
		read(module+".KeyType", "Rsa", rustRSAKey, "size", 0)
		add(module+".SecretKeyParamsBuilder", "default", byKey("key_generation"))
		add(module+".SignedSecretKey "+module+".SignedPublicKey", "from_string from_bytes from_file from_armor_single from_armor_file from_armor_many", reads)
	}
	add("pgp.Message pgp.composed.Message pgp.composed.message.Message", "from_string from_armor_single", byKey("unknown"))
	add("pgp.composed.StandaloneSignature pgp.composed.DetachedSignature", "from_bytes from_string from_armor_single sign_binary_data sign_text_data", signs)
	add("minisign.KeyPair", "generate_unencrypted_keypair generate_encrypted_keypair generate_and_write_encrypted_keypair", rustKey("Ed25519", ""))
	add("minisign.PublicKey minisign.SecretKey", "from_base64 from_file from_box from_bytes", rustSignature("Ed25519"))
	add("minisign_verify.PublicKey", "from_base64 from_file decode", rustSignature("Ed25519").loading())
	functions("minisign", "sign verify", rustSignature("Ed25519"))

	// HPKE.
	for name, rule := range map[string]sourceRule{
		"X25519HkdfSha256": cX25519Key, "DhP256HkdfSha256": makesOn("P-256"), "DhP384HkdfSha384": makesOn("P-384"), "DhP521HkdfSha512": makesOn("P-521"),
	} {
		add("hpke.kem."+name, "gen_keypair derive_keypair", rule)
	}
	functions("hpke", "setup_sender setup_receiver single_shot_seal single_shot_open", chosen("key_establishment"))
	add("hpke_rs.Hpke", "new", chosen("key_establishment"))
	functions("ecies", "encrypt decrypt", atRisk("ECC", "", "unknown", classicalEncryption))
}

// rustWholeListed has more hashes, MACs and ciphers. Some of these crates have
// a plain name, see rustOnlyListed.
func rustWholeListed(add func(path, members string, rule sourceRule, read string, place int)) {
	hash := func(algorithm string) sourceRule { return listed(algorithm, "hash") }
	const hashes = "new new_with_prefix digest default"
	for path, algorithm := range map[string]string{
		"blake2.Blake2b": "BLAKE2b", "blake2.Blake2s": "BLAKE2s", "blake2.Blake2b256": "BLAKE2b", "blake2.Blake2bVar": "BLAKE2b", "blake2.Blake2sVar": "BLAKE2s",
		"sm3.Sm3": "SM3", "whirlpool.Whirlpool": "Whirlpool", "ripemd160.Ripemd160": "RIPEMD-160", "sha3.CShake128": "cSHAKE128", "sha3.CShake256": "cSHAKE256",
		"blake2b_simd.State": "BLAKE2b", "blake2b_simd.Params": "BLAKE2b", "blake2s_simd.State": "BLAKE2s", "blake2s_simd.Params": "BLAKE2s",
		"blake2_rfc.blake2b.Blake2b": "BLAKE2b", "blake2_rfc.blake2s.Blake2s": "BLAKE2s", "hmac_sha256.Hash": "SHA-256", "hmac_sha512.Hash": "SHA-512",
	} {
		add(path, hashes, hash(algorithm), "", 0)
	}
	add("hmac_sha256.Hash", "hash", hash("SHA-256"), "", 0)
	add("hmac_sha512.Hash", "hash", hash("SHA-512"), "", 0)
	add("md2.Md2", hashes, hashRule("MD2"), "", 0)
	add("sha1collisiondetection.Sha1CD", hashes, hashRule("SHA-1"), "", 0)
	for path, algorithm := range map[string]string{
		"blake2b_simd.blake2b": "BLAKE2b", "blake2s_simd.blake2s": "BLAKE2s", "blake2_rfc.blake2b.blake2b": "BLAKE2b", "blake2_rfc.blake2s.blake2s": "BLAKE2s",
		"tiny_keccak.keccak256": "Keccak-256", "tiny_keccak.sha3_256": "SHA3-256", "tiny_keccak.sha3_512": "SHA3-512", "keccak_hash.keccak": "Keccak-256",
	} {
		add(path, "", hash(algorithm), "", 0)
	}
	for member, algorithm := range map[string]string{"v256": "256", "v384": "384", "v512": "512"} {
		if algorithm != "384" {
			add("tiny_keccak.Keccak", member, hash("Keccak-"+algorithm), "", 0)
		}
		add("tiny_keccak.Sha3", member, hash("SHA3-"+algorithm), "", 0)
	}
	add("tiny_keccak.Shake", "v128", hash("SHAKE128"), "", 0)
	add("tiny_keccak.Shake", "v256", hash("SHAKE256"), "", 0)
	add("blake2.Blake2bMac512", "new new_from_slice", listed("BLAKE2b", "mac"), "", 0)
	add("blake2.Blake2sMac256", "new new_from_slice", listed("BLAKE2s", "mac"), "", 0)
	add("blake2.Blake2bMac", "new new_from_slice new_with_salt_and_personal", listed("BLAKE2b", "mac"), "", 0)
	add("blake2.Blake2sMac", "new new_from_slice new_with_salt_and_personal", listed("BLAKE2s", "mac"), "", 0)
	add("hmac_sha256.HMAC", "mac new", listed("HMAC-SHA-256", "mac"), "", 0)
	add("hmac_sha512.HMAC", "mac new", listed("HMAC-SHA-512", "mac"), "", 0)
	add("hmac_sha256.HKDF", "extract expand", listed("HKDF", "key_derivation"), "", 0)
	add("hmac_sha512.HKDF", "extract expand", listed("HKDF", "key_derivation"), "", 0)
	add("hmac_sha1.hmac_sha1", "", atRisk("SHA-1", "", "mac", jsLegacyHash), "", 0)
	add("crypto_hash.digest", "", chosen("hash"), "nidhash", 0)
	add("crypto_hash.hex_digest", "", chosen("hash"), "nidhash", 0)
	add("hkdf.HkdfExtract", "new", listed("HKDF", "key_derivation"), "", 0)
	add("cmac.Cmac", "new_varkey", listed("CMAC", "mac"), "", 0)
	for _, name := range []string{"hmac.Hmac", "hmac.SimpleHmac"} {
		add(name, "new_varkey", sourceRule{}, "generic", 0) // Until version 0.10.
	}

	const ciphers = "new new_from_slice generate_key new_varkey new_var"
	aes := listed("AES", "encryption")
	for size, bits := range map[string]int{"128": 128, "192": 192, "256": 256} {
		add("aes.Aes"+size, "new_varkey", aes.sizedAs(bits), "", 0)
		add("aes.Aes"+size+"Enc", "new new_from_slice", aes.sizedAs(bits), "", 0)
		add("aes.Aes"+size+"Dec", "new new_from_slice", aes.sizedAs(bits), "", 0)
		add("aes.Aes"+size+"Ctr", ciphers, aes.sizedAs(bits).in("ctr"), "", 0)
		add("aes_ctr.Aes"+size+"Ctr", ciphers, aes.sizedAs(bits).in("ctr"), "", 0)
		add("aes_soft.Aes"+size, ciphers, aes.sizedAs(bits), "", 0)
		add("aes_kw.KekAes"+size, "new from new_from_slice", listed("AES", "key_wrap").sizedAs(bits), "", 0)
		add("aria.Aria"+size, ciphers, listed("ARIA", "encryption").sizedAs(bits), "", 0)
		if size != "192" {
			add("aes_gcm.Aes"+size+"Gcm", "new_varkey", aes.sizedAs(bits).in("gcm"), "", 0)
			add("aes_siv.Aes"+size+"SivAead", ciphers, aes.as("SIV"), "", 0)
			add("aes_siv.siv.Aes"+size+"Siv", ciphers, aes.as("SIV"), "", 0)
		}
		add("magic_crypt.MagicCrypt"+size, "new", aes.sizedAs(bits).in("cbc"), "", 0)
	}
	add("magic_crypt.MagicCrypt64", "new", weakCipher("DES"), "", 0)
	add("aes_kw.Kek", "new from", listed("AES", "key_wrap"), "", 0)
	add("fernet.Fernet", "new generate_key", aes.in("cbc").sizedAs(128), "", 0)
	add("sm4.Sm4", ciphers, listed("SM4", "encryption"), "", 0)
	add("serpent.Serpent", ciphers, listed("Serpent", "encryption"), "", 0)
	add("twofish.Twofish", ciphers, listed("Twofish", "encryption"), "", 0)
	add("rc2.Rc2", ciphers, weakCipher("RC2"), "", 0)
	add("des.Des", "new_varkey", weakCipher("DES"), "", 0)
	add("des.TdesEde2", "new_varkey", weakCipher("3DES"), "", 0)
	add("des.TdesEde3", "new_varkey", weakCipher("3DES"), "", 0)
	add("rc4.Rc4", "new_varkey", weakCipher("RC4"), "", 0)
	add("blowfish.Blowfish", "new_varkey", weakCipher("Blowfish"), "", 0)
	const open = typeMention + " new new_from_slice generate_key"
	add("aes_gcm.AesGcm", open, chosen("encryption").in("gcm"), "generic", 0)
	add("aes_gcm_siv.AesGcmSiv", open, chosen("encryption").as("GCM-SIV"), "generic", 0)
	add("eax.Eax", open, chosen("encryption").as("EAX"), "generic", 0)
	add("ocb3.Ocb3", open, chosen("encryption").as("OCB3"), "generic", 0)
	add("xts_mode.Xts128", typeMention+" new", chosen("encryption").as("XTS"), "generic", 0)
	add("cfb8.Encryptor", typeMention+" new new_from_slices", chosen("encryption").in("cfb"), "generic", 0)
	add("cfb8.Decryptor", typeMention+" new new_from_slices", chosen("encryption").in("cfb"), "generic", 0)
	for name, mode := range map[string]string{"Cbc": "cbc", "Ecb": "ecb", "Cfb": "cfb", "Cfb8": "cfb", "Ofb": "ofb"} {
		add("block_modes."+name, "new_var new_fix", chosen("encryption").in(mode), "generic", 0)
	}
	add("ccm.Ccm", "generate_key", chosen("encryption").in("ccm"), "generic", 0)
	for _, crate := range []string{"aead", "chacha20poly1305.aead", "aes_gcm.aead"} {
		for _, name := range strings.Fields("EncryptorBE32 DecryptorBE32 EncryptorLE31 DecryptorLE31") {
			add(crate+".stream."+name, "new from_aead", chosen("encryption"), "generic", 0)
		}
	}
	add("crypto_secretbox.XSalsa20Poly1305", ciphers, listed("XSalsa20-Poly1305", "encryption"), "", 0)
	add("crypto_secretbox.XChaCha20Poly1305", ciphers, listed("XChaCha20-Poly1305", "encryption"), "", 0)
	add("xsalsa20poly1305.XSalsa20Poly1305", ciphers, listed("XSalsa20-Poly1305", "encryption"), "", 0)
	for name, algorithm := range map[string]string{
		"chacha20.XChaCha20": "XChaCha20", "chacha20.ChaCha20Legacy": "ChaCha20", "salsa20.Salsa20": "Salsa20", "salsa20.XSalsa20": "XSalsa20", "rabbit.Rabbit": "Rabbit",
	} {
		add(name, "new new_from_slices new_var", listed(algorithm, "encryption"), "", 0)
	}
	add("chacha20.ChaCha20", "new_var", listed("ChaCha20", "encryption"), "", 0)

	// Keys that a web server signs and encrypts its cookies with.
	for _, path := range strings.Fields("cookie.Key actix_web.cookie.Key axum_extra.extract.cookie.Key tower_cookies.Key") {
		add(path, "generate", chosen("key_generation"), "", 0)
		add(path, "from derive_from", chosen(engine.KeyLoading), "", 0)
	}
	rustOldCrypto(add)
}

// rustOldCrypto has the crate rust-crypto, which a program knows as crypto.
func rustOldCrypto(add func(path, members string, rule sourceRule, read string, place int)) {
	of := func(path, members string, rule sourceRule) { add("crypto."+path, members, rule, "", 0) }
	for _, name := range []string{"224", "256", "384", "512"} {
		of("sha2.Sha"+name, "new", listed("SHA-"+name, "hash"))
		of("sha3.Sha3", "sha3_"+name, listed("SHA3-"+name, "hash"))
	}
	of("sha3.Sha3", "keccak256", listed("Keccak-256", "hash"))
	of("sha3.Sha3", "keccak512", listed("Keccak-512", "hash"))
	of("sha3.Sha3", "shake_128", listed("SHAKE128", "hash"))
	of("sha3.Sha3", "shake_256", listed("SHAKE256", "hash"))
	of("md5.Md5", "new", hashRule("MD5"))
	of("sha1.Sha1", "new", hashRule("SHA-1"))
	of("ripemd160.Ripemd160", "new", listed("RIPEMD-160", "hash"))
	of("whirlpool.Whirlpool", "new", listed("Whirlpool", "hash"))
	of("blake2b.Blake2b", "new blake2b", listed("BLAKE2b", "hash"))
	of("blake2s.Blake2s", "new blake2s", listed("BLAKE2s", "hash"))
	of("blake2b.Blake2b", "new_keyed", listed("BLAKE2b", "mac"))
	of("blake2s.Blake2s", "new_keyed", listed("BLAKE2s", "mac"))
	of("hmac.Hmac", "new", listed("HMAC", "mac"))
	of("poly1305.Poly1305", "new", listed("Poly1305", "mac"))
	aes := listed("AES", "encryption")
	for name, mode := range map[string]string{"cbc": "cbc", "ecb": "ecb"} {
		of("aes."+name+"_encryptor", "", aes.in(mode))
		of("aes."+name+"_decryptor", "", aes.in(mode))
	}
	of("aes.ctr", "", aes.in("ctr"))
	of("aes_gcm.AesGcm", "new", aes.in("gcm"))
	of("aessafe.AesSafe128Encryptor", "new", aes.sizedAs(128))
	of("aessafe.AesSafe256Encryptor", "new", aes.sizedAs(256))
	of("aessafe.AesSafe128Decryptor", "new", aes.sizedAs(128))
	of("aessafe.AesSafe256Decryptor", "new", aes.sizedAs(256))
	of("chacha20.ChaCha20", "new", listed("ChaCha20", "encryption"))
	of("chacha20.ChaCha20", "new_xchacha20", listed("XChaCha20", "encryption"))
	of("chacha20poly1305.ChaCha20Poly1305", "new", listed("ChaCha20-Poly1305", "encryption"))
	of("salsa20.Salsa20", "new", listed("Salsa20", "encryption"))
	of("salsa20.Salsa20", "new_xsalsa20", listed("XSalsa20", "encryption"))
	of("rc4.Rc4", "new", weakCipher("RC4"))
	of("blowfish.Blowfish", "new", weakCipher("Blowfish"))
	for _, name := range strings.Fields("pbkdf2 pbkdf2_simple pbkdf2_check") {
		of("pbkdf2."+name, "", listed("PBKDF2", "key_derivation"))
	}
	for _, name := range strings.Fields("scrypt scrypt_simple scrypt_check") {
		of("scrypt."+name, "", listed("scrypt", "key_derivation"))
	}
	of("bcrypt.bcrypt", "", listed("bcrypt", "key_derivation"))
	of("bcrypt_pbkdf.bcrypt_pbkdf", "", listed("bcrypt", "key_derivation"))
	of("hkdf.hkdf_extract", "", listed("HKDF", "key_derivation"))
	of("hkdf.hkdf_expand", "", listed("HKDF", "key_derivation"))
	of("ed25519.keypair", "", rustKey("Ed25519", ""))
	of("ed25519.signature", "", rustSignature("Ed25519"))
	of("ed25519.verify", "", rustSignature("Ed25519"))
	of("ed25519.exchange", "", rustAgreement("X25519"))
	of("curve25519.curve25519", "", rustAgreement("X25519"))
	of("curve25519.curve25519_base", "", rustAgreement("X25519"))
}
