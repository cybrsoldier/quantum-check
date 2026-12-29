// SPDX-License-Identifier: Apache-2.0

package code

import (
	"regexp"
	"slices"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

// pythonOwnFirst are the libraries of this file whose name a project can also
// have for a package of its own, such as acme or md5. Its own files come first.
var pythonOwnFirst = wordSet("M2Crypto acme asn1crypto blake3 certvalidator crypt django ed25519 ellipticcurve eth_hash eth_utils eventlet fido2 flask flask_bcrypt flask_jwt_extended gevent gpg http_ece httplib itsdangerous josepy " +
	"ldap3 md5 nntplib oauthlib olm oscrypto pyDes py_vapid pyaes requests_oauthlib service_identity sha sha3 signxml six tinyec tlslite tornado truststore twisted urllib urllib2 webauthn werkzeug")

// addPythonWhole adds the rest of the public calls of the common libraries of
// Python. The names are those of their own sources and documentation, 29
// December 2026.
func addPythonWhole(add func(module, names string, rule sourceRule)) {
	reads, signs := byKey(engine.KeyLoading), byKey("signature")
	derives := func(algorithm string) sourceRule { return listed(algorithm, "key_derivation") }
	ssh := listed("SSH", "key_establishment")
	loadsRSA, loadsDSA, loadsCurve := cRSASigns.loaded(), cDSASigns.loaded(), atRisk("ECC", "", engine.KeyLoading, classicalKeyLoaded)
	loadsX25519, loadsX448 := cX25519Agrees.loading(), cX448Agrees.loading()
	loadsX25519.reason, loadsX448.reason = classicalKeyLoaded, classicalKeyLoaded

	// The standard library, also the names of Python 2.
	add("ssl.", "get_server_certificate", connectsTLS)
	add("", "urllib.request.HTTPSHandler urllib2.HTTPSHandler httplib.HTTPSConnection six.moves.http_client.HTTPSConnection nntplib.NNTP_SSL "+
		"http.server.HTTPSServer http.server.ThreadingHTTPSServer", connectsTLS.wrapping())
	add("asyncio.", "open_connection open_unix_connection start_server start_unix_server", sourceRule{})
	add("crypt.", "crypt", chosen("key_derivation"))
	add("", "md5.new md5.md5", hashRule("MD5"))
	add("", "sha.new sha.sha", hashRule("SHA-1"))
	for _, module := range []string{"gevent.ssl.", "eventlet.green.ssl.", "truststore."} {
		add(module, "SSLContext", connectsTLS)
	}
	add("", "gevent.ssl.wrap_socket gevent.ssl.create_default_context eventlet.green.ssl.wrap_socket eventlet.green.ssl.create_default_context eventlet.wrap_ssl", connectsTLS)

	addWholeCryptography(add)

	// pyOpenSSL. What generate_key makes is read in heldRules.
	add("OpenSSL.crypto.", "PKey", chosen("key_generation"))
	add("OpenSSL.crypto.", "load_pkcs7_data PKCS12", reads)
	add("OpenSSL.crypto.", "load_crl", readsRevoked)
	add("OpenSSL.crypto.", "X509 X509Req CRL X509StoreContext NetscapeSPKI", signs)

	// PyCryptodome.
	for _, library := range []string{"Crypto.", "Cryptodome."} {
		add(library+"Protocol.DH.", "import_x25519_public_key import_x25519_private_key", loadsX25519)
		add(library+"Protocol.DH.", "import_x448_public_key import_x448_private_key", loadsX448)
		add(library+"Protocol.HPKE.", "new", cCurveAgrees) // All its groups are curves.
		add(library+"Protocol.KDF.", "argon2 argon2_hash argon2_check", derives("Argon2"))
		add(library+"Protocol.KDF.", "HKDF_expand", derives("HKDF"))
		add(library+"Protocol.KDF.", "SP800_108_Counter", derives("KBKDF"))
		add(library+"Protocol.KDF.", "PBKDF1", derives("PBKDF1"))
		add(library+"Signature.eddsa.", "import_public_key import_private_key", loadsCurve)
		add(library+"IO.PKCS8.", "unwrap", reads)
		add(library+"Hash.", "KangarooTwelve.new", listed("KangarooTwelve", "hash"))
		for _, size := range []string{"128", "256"} {
			for _, name := range []string{"cSHAKE", "TupleHash", "TurboSHAKE"} {
				add(library+"Hash.", name+size+".new", listed(name+size, "hash"))
			}
		}
	}

	addPythonShells(add, ssh)
	addPythonTokens(add)
	addPythonFrameworks(add)

	// PyNaCl and pysodium: the parts of libsodium that the shared list leaves out.
	for _, module := range []string{"nacl.bindings.", "pysodium."} {
		for names, rule := range moreSodium {
			for _, name := range strings.Fields(names) {
				add(module, "crypto_"+name, rule)
			}
		}
	}
	add("nacl.", "public.PrivateKey.from_seed", loadsX25519)
	add("nacl.hash.", "generichash", listed("BLAKE2b", "hash"))
	add("nacl.hash.", "siphash24 siphashx24", listed("SipHash", "mac"))
	add("nacl.hashlib.", "blake2b", listed("BLAKE2b", "hash"))
	add("nacl.hashlib.", "scrypt", derives("scrypt"))
	add("nacl.pwhash.", "verify_scryptsalsa208sha256", derives("scrypt"))

	// The packages ecdsa, rsa and others for one kind of key.
	const loadsSigning = "SigningKey.from_pem SigningKey.from_der SigningKey.from_string SigningKey.from_secret_exponent " +
		"VerifyingKey.from_pem VerifyingKey.from_der VerifyingKey.from_string VerifyingKey.from_public_point"
	add("ecdsa.keys.", "SigningKey.generate", cCurveKey)
	add("ecdsa.keys.", loadsSigning, cCurveSigns.loaded())
	add("ecdsa.keys.", "VerifyingKey.from_public_key_recovery VerifyingKey.from_public_key_recovery_with_digest", cCurveSigns)
	add("ecdsa.", "ecdh.ECDH", cCurveAgrees)
	add("ecdsa.ecdsa.", "Public_key Private_key", cCurveSigns.loaded())
	add("rsa.key.", "newkeys", cRSAKey)
	add("rsa.key.", "PrivateKey PublicKey PrivateKey.load_pkcs1 PublicKey.load_pkcs1 PublicKey.load_pkcs1_openssl_pem PublicKey.load_pkcs1_openssl_der", loadsRSA)
	add("rsa.pkcs1.", "sign verify sign_hash", cRSASigns.padded(paddingPKCS1))
	add("rsa.pkcs1.", "encrypt decrypt", cRSAEncrypts.padded(paddingPKCS1))
	add("rsa.core.", "encrypt_int decrypt_int", cRSA)
	add("", "rsa.compute_hash rsa.pkcs1.compute_hash", chosen("hash"))
	add("ed25519.", "create_keypair", cEdKey)
	add("ed25519.", "SigningKey VerifyingKey", cEdSigns.loading())
	add("tinyec.ec.", "make_keypair", cCurveKey)
	for _, module := range []string{"ellipticcurve.", "ellipticcurve.privateKey."} { // starkbank-ecdsa
		add(module, "PrivateKey", cCurveKey)
		add(module, "PrivateKey.fromPem PrivateKey.fromDer PrivateKey.fromString", cCurveSigns.loaded())
	}
	add("", "ellipticcurve.PublicKey.fromPem ellipticcurve.PublicKey.fromDer ellipticcurve.PublicKey.fromString "+
		"ellipticcurve.publicKey.PublicKey.fromPem ellipticcurve.publicKey.PublicKey.fromDer ellipticcurve.publicKey.PublicKey.fromString", cCurveSigns.loaded())
	add("", "ellipticcurve.Ecdsa.sign ellipticcurve.Ecdsa.verify ellipticcurve.ecdsa.Ecdsa.sign ellipticcurve.ecdsa.Ecdsa.verify", cCurveSigns)

	addM2Crypto(add)

	// oscrypto, asn1crypto and certvalidator.
	const oscrypto = "oscrypto.asymmetric."
	add(oscrypto, "generate_pair", chosen("key_generation"))
	add(oscrypto, "generate_dh_parameters", diffieHellman(0))
	add("oscrypto.", "asymmetric.load_certificate asymmetric.load_public_key asymmetric.load_private_key asymmetric.load_pkcs12 "+
		"keys.parse_certificate keys.parse_public keys.parse_private keys.parse_pkcs12", reads)
	add(oscrypto, "rsa_pkcs1v15_sign rsa_pkcs1v15_verify", cRSASigns.padded(paddingPKCS1))
	add(oscrypto, "rsa_pss_sign rsa_pss_verify", cRSASigns.padded(paddingPSS))
	add(oscrypto, "rsa_pkcs1v15_encrypt rsa_pkcs1v15_decrypt", cRSAEncrypts.padded(paddingPKCS1))
	add(oscrypto, "rsa_oaep_encrypt rsa_oaep_decrypt", cRSAEncrypts.padded(paddingOAEP))
	add(oscrypto, "dsa_sign dsa_verify", cDSASigns)
	add(oscrypto, "ecdsa_sign ecdsa_verify", cCurveSigns)
	add("oscrypto.symmetric.", "aes_cbc_pkcs7_encrypt aes_cbc_pkcs7_decrypt aes_cbc_no_padding_encrypt aes_cbc_no_padding_decrypt", listed("AES", "encryption").in("cbc"))
	add("oscrypto.symmetric.", "tripledes_cbc_pkcs5_encrypt tripledes_cbc_pkcs5_decrypt", weakCipher("3DES"))
	add("oscrypto.symmetric.", "des_cbc_pkcs5_encrypt des_cbc_pkcs5_decrypt", weakCipher("DES"))
	add("oscrypto.symmetric.", "rc4_encrypt rc4_decrypt", weakCipher("RC4"))
	add("oscrypto.symmetric.", "rc2_cbc_pkcs5_encrypt rc2_cbc_pkcs5_decrypt", weakCipher("RC2"))
	add("oscrypto.kdf.", "pbkdf2", derives("PBKDF2"))
	add("oscrypto.kdf.", "pbkdf1", derives("PBKDF1"))
	add("oscrypto.tls.", "TLSSocket TLSSocket.wrap", connectsTLS)
	add("asn1crypto.", "x509.Certificate.load keys.PrivateKeyInfo.load keys.PublicKeyInfo.load keys.EncryptedPrivateKeyInfo.load pkcs12.Pfx.load", reads)
	add("asn1crypto.keys.", "RSAPrivateKey.load RSAPublicKey.load", loadsRSA)
	add("asn1crypto.keys.", "DSAPrivateKey.load", loadsDSA)
	add("asn1crypto.keys.", "ECPrivateKey.load", loadsCurve)
	add("certvalidator.", "CertificateValidator", signs)

	// tlslite-ng.
	add("tlslite.", "TLSConnection HTTPTLSConnection api.TLSConnection api.HTTPTLSConnection tlsconnection.TLSConnection", connectsTLS)
	for _, module := range []string{"tlslite.api.", "tlslite.utils.keyfactory."} {
		add(module, "parsePEMKey parsePrivateKey parseAsPublicKey", reads)
		add(module, "generateRSAKey", cRSAKey)
	}

	// Smaller packages for one method.
	add("pyaes.", "AES", listed("AES", "encryption"))
	for _, mode := range []string{"CBC", "CTR", "ECB", "CFB", "OFB"} {
		add("pyaes.", "AESModeOfOperation"+mode, listed("AES", "encryption").in(strings.ToLower(mode)))
	}
	add("pyDes.", "des", weakCipher("DES"))
	add("pyDes.", "triple_des", weakCipher("3DES"))
	for _, size := range []string{"224", "256", "384", "512"} {
		add("sha3.", "sha3_"+size, listed("SHA3-"+size, "hash"))
		add("sha3.", "keccak_"+size, listed("Keccak-"+size, "hash"))
	}
	add("", "eth_utils.keccak eth_utils.crypto.keccak eth_hash.auto.keccak", listed("Keccak-256", "hash"))
	add("", "blake3.blake3", listed("BLAKE3", "hash"))
	add("http_ece.", "encrypt decrypt", sourceRule{})
	for _, class := range []string{"Vapid", "Vapid01", "Vapid02"} { // Its keys are for the curve P-256 alone.
		add("py_vapid."+class+".", "from_raw from_raw_public from_pem from_der from_file from_string", loadsOn("p-256"))
		add("py_vapid."+class+".", "verify", signsOn("p-256"))
	}
}

// addWholeCryptography adds the rest of the package cryptography.
func addWholeCryptography(add func(module, names string, rule sourceRule)) {
	reads, signs := byKey(engine.KeyLoading), byKey("signature")
	add("cryptography.fernet.", "Fernet.generate_key", listed("AES", "key_generation").in("cbc").sizedAs(128))
	add("cryptography.fernet.", "MultiFernet", listed("AES", "encryption").in("cbc"))

	const loads = "load_pem_private_key load_pem_public_key load_der_private_key load_der_public_key"
	add(pythonPrimitives+"serialization.base.", loads, reads)
	add(pythonPrimitives+"serialization.ssh.", "load_ssh_private_key load_ssh_public_key load_ssh_public_identity", reads)
	add(pythonPrimitives+"serialization.", "load_pem_parameters load_der_parameters base.load_pem_parameters base.load_der_parameters", diffieHellman(0).loading())
	add(pythonPrimitives+"serialization.", "SSHCertificateBuilder ssh.SSHCertificateBuilder", signs)

	const pkcs7 = pythonPrimitives + "serialization.pkcs7."
	add(pkcs7, "load_pem_pkcs7_certificates load_der_pkcs7_certificates", reads)
	add(pkcs7, "PKCS7SignatureBuilder", signs)
	add(pkcs7, "PKCS7EnvelopeBuilder pkcs7_decrypt_der pkcs7_decrypt_pem pkcs7_decrypt_smime", cRSAEncrypts) // It takes RSA keys only.

	add(pythonPrimitives, "hashes.XOFHash hashes.Hash.hash", chosen("hash").wrapping())
	add(pythonPrimitives+"hashes.", "SM3", listed("SM3", "hash"))
	for _, module := range []string{pythonPrimitives, "cryptography.hazmat.decrepit."} {
		add(module+"ciphers.algorithms.", "Camellia", listed("Camellia", "encryption"))
		add(module+"ciphers.algorithms.", "SM4", listed("SM4", "encryption"))
	}
	add(pythonPrimitives+"kdf.", "argon2.Argon2id.verify_phc_encoded", listed("Argon2id", "key_derivation"))
	add(pythonPrimitives+"kdf.", "argon2.Argon2i argon2.Argon2i.verify_phc_encoded", listed("Argon2i", "key_derivation"))
	add(pythonPrimitives+"kdf.", "argon2.Argon2d argon2.Argon2d.verify_phc_encoded", listed("Argon2d", "key_derivation"))
	add(pythonPrimitives+"kdf.", "hkdf.HKDF.extract", listed("HKDF", "key_derivation"))
	add(pythonPrimitives+"hpke.", "Suite", chosen("key_establishment"))
	add(pythonPrimitives+"twofactor.", "totp.TOTP hotp.HOTP", listed("HMAC", "mac"))

	const x509 = "cryptography.x509."
	add(x509+"base.", "load_pem_x509_certificate load_pem_x509_certificates load_der_x509_certificate "+
		"load_pem_x509_csr load_der_x509_csr", reads)
	add(x509, "load_pem_x509_crl load_der_x509_crl base.load_pem_x509_crl base.load_der_x509_crl", readsRevoked)
	add(x509+"ocsp.", "load_der_ocsp_request load_der_ocsp_response", reads)
	add(x509, "base.CertificateBuilder base.CertificateSigningRequestBuilder base.CertificateRevocationListBuilder "+
		"ocsp.OCSPResponseBuilder verification.PolicyBuilder", signs)
	// The hash that names a key in a certificate. It protects nothing.
	add(x509, "SubjectKeyIdentifier.from_public_key AuthorityKeyIdentifier.from_issuer_public_key", listed("SHA-1", "hash"))
}

// addPythonShells adds the libraries for SSH, passkeys and OpenPGP.
func addPythonShells(add func(module, names string, rule sourceRule), ssh sourceRule) {
	reads, signs := byKey(engine.KeyLoading), byKey("signature")
	const keys = ".from_private_key .from_private_key_file"
	for class, rule := range map[string]sourceRule{"rsakey.RSAKey": cRSASigns, "dsskey.DSSKey": cDSASigns, "ecdsakey.ECDSAKey": cCurveSigns, "ed25519key.Ed25519Key": cEdSigns} {
		for _, verb := range append(strings.Fields(keys), "") {
			add("paramiko.", class+verb, rule.loaded())
		}
	}
	add("paramiko.", "DSSKey DSSKey.from_private_key DSSKey.from_private_key_file", cDSASigns.loaded())
	add("paramiko.", "DSSKey.generate dsskey.DSSKey.generate", cDSAKey)
	add("paramiko.", "rsakey.RSAKey.generate", cRSAKey)
	add("paramiko.", "ecdsakey.ECDSAKey.generate", cCurveKey)
	add("paramiko.", "pkey.PKey.from_path pkey.PKey.from_private_key pkey.PKey.from_private_key_file pkey.PKey.from_type_string "+
		"Agent agent.Agent util.load_host_keys", reads)

	add("asyncssh.", "connect_reverse listen_reverse run_client run_server get_server_host_key get_server_auth_methods scp", ssh)
	add("asyncssh.", "import_certificate read_certificate read_private_key_list read_public_key_list read_certificate_list load_keypairs load_public_keys "+
		"load_certificates load_resident_keys load_pkcs11_keys connect_agent import_known_hosts read_known_hosts import_authorized_keys read_authorized_keys", reads)
	add("asyncssh.", "create_sshsig validate_sshsig", signs)
	add("twisted.conch.ssh.keys.", "Key.fromFile Key.fromString", reads)

	add("webauthn.", "generate_registration_options", chosen("key_generation"))
	add("webauthn.", "verify_registration_response verify_authentication_response", signs)
	add("fido2.server.", "Fido2Server", signs)
	for class, rule := range map[string]sourceRule{
		"ES256 ESP256": cCurveSigns.curved("p-256"), "ES384 ESP384": cCurveSigns.curved("p-384"), "ES512 ESP512": cCurveSigns.curved("p-521"),
		"ES256K": cCurveSigns.curved("secp256k1"), "RS256 PS256 RS1": cRSASigns, "Ed25519": cEdSigns, "Ed448": cEd448Signs, "EdDSA": cCurveSigns,
	} {
		for _, name := range strings.Fields(class) {
			add("fido2.cose.", name+".from_cryptography_key", rule.loaded())
		}
	}
	add("gpg.", "Context core.Context", byKey("unknown"))

	// The keys of Olm: Ed25519 for signatures, and X25519 for messages.
	add("olm.", "Account account.Account OutboundGroupSession group_session.OutboundGroupSession", sourceRule{})
	add("olm.", "InboundSession OutboundSession session.InboundSession session.OutboundSession pk.PkEncryption pk.PkDecryption sas.Sas", cX25519Agrees)
	add("olm.", "InboundGroupSession group_session.InboundGroupSession ed25519_verify utility.ed25519_verify pk.PkSigning", cEdSigns)
}

// addPythonTokens adds the libraries for tokens and signed values.
func addPythonTokens(add func(module, names string, rule sourceRule)) {
	reads, signs, encrypts := byKey(engine.KeyLoading), byKey("signature"), byKey("encryption")
	add("jwt.", "PyJWT PyJWS api_jwt.PyJWT api_jws.PyJWS api_jws.encode api_jws.decode api_jws.decode_complete", signs)
	add("jwt.", "api_jwk.PyJWK api_jwk.PyJWK.from_dict api_jwk.PyJWK.from_json api_jwk.PyJWKSet.from_dict api_jwk.PyJWKSet.from_json jwks_client.PyJWKClient", reads)
	add("jwt.algorithms.", "RSAAlgorithm", cRSASigns.padded(paddingPKCS1))
	add("jwt.algorithms.", "RSAPSSAlgorithm", cRSASigns.padded(paddingPSS))
	add("jwt.algorithms.", "RSAPSSAlgorithm.from_jwk", cRSASigns.loaded())
	add("jwt.algorithms.", "ECAlgorithm OKPAlgorithm", cCurveSigns)
	add("jwt.algorithms.", "OKPAlgorithm.from_jwk", cCurveSigns.loaded())
	add("jwt.algorithms.", "HMACAlgorithm", listed("HMAC", "mac"))
	add("jwt.algorithms.", "HMACAlgorithm.from_jwk", listed("HMAC", engine.KeyLoading))

	// python-jose, whose documentation has jwk.construct(key, algorithm).
	add("jose.jwe.", "encrypt decrypt", encrypts)
	add("jose.jwk.", "construct", reads)
	for _, module := range []string{"jose.jwk.", "jose.backends."} {
		add(module, "RSAKey", cRSASigns.loaded())
		add(module, "ECKey", cCurveSigns.loaded())
		add(module, "HMACKey", listed("HMAC", engine.KeyLoading))
	}

	// Authlib and joserfc.
	add("authlib.jose.", "jwt.encode jwt.decode JsonWebSignature JsonWebToken", signs)
	add("authlib.jose.", "JsonWebEncryption", encrypts)
	add("authlib.jose.", "JsonWebKey.import_key JsonWebKey.import_key_set", reads)
	add("authlib.jose.", "JsonWebKey.generate_key", chosen("key_generation"))
	add("joserfc.", "jwt.encode jwt.decode jws.serialize_compact jws.deserialize_compact jws.validate_compact jws.serialize_json jws.deserialize_json", signs)
	add("joserfc.", "jwe.encrypt_compact jwe.decrypt_compact jwe.encrypt_json jwe.decrypt_json", encrypts)
	add("joserfc.jwk.", "import_key JWKRegistry.import_key KeySet.import_key_set", reads)
	add("joserfc.jwk.", "generate_key JWKRegistry.generate_key", chosen("key_generation"))
	add("joserfc.jwk.", "thumbprint thumbprint_uri", sourceRule{})
	for _, module := range []string{"authlib.jose.", "joserfc.jwk."} {
		add(module, "RSAKey.import_key", cRSASigns.loaded())
		add(module, "ECKey.import_key OKPKey.import_key", atRisk("ECC", "", engine.KeyLoading, classicalKeyLoaded))
		add(module, "OctKey.import_key", chosen(engine.KeyLoading))
		add(module, "OctKey.generate_key", chosen("key_generation"))
	}
	add("joserfc.jwk.", "ECKey.derive_key OKPKey.derive_key", cCurveKey)
	add("authlib.oauth2.rfc7636.", "create_s256_code_challenge", listed("SHA-256", "hash"))

	add("jwcrypto.jwk.", "JWK.from_password JWKSet.from_json", reads)
	add("jwcrypto.", "jws.JWS.from_jose_token jws.JWSCore jwt.JWT.from_jose_token", signs)
	add("jwcrypto.", "jwe.JWE.from_jose_token", encrypts)

	// josepy and acme, the libraries of Certbot.
	add("josepy.", "JWK.load jwk.JWK.load", reads)
	add("josepy.", "JWKRSA JWKRSA.load jwk.JWKRSA jwk.JWKRSA.load", cRSASigns.loaded().wrapping())
	add("josepy.", "JWKEC JWKEC.load jwk.JWKEC jwk.JWKEC.load", cCurveSigns.loaded().wrapping())
	add("josepy.", "JWS.sign jws.JWS.sign jws.Signature.sign", signs)
	add("acme.client.", "ClientNetwork", sourceRule{})
	add("acme.crypto_util.", "make_csr gen_ss_cert make_self_signed_cert", signs)
	add("acme.crypto_util.", "probe_sni SSLSocket", connectsTLS)

	// itsdangerous signs with HMAC and SHA-1 when nothing is said.
	for _, name := range []string{"Signer", "TimestampSigner", "Serializer", "TimedSerializer", "URLSafeSerializer", "URLSafeTimedSerializer",
		"signer.Signer", "timed.TimestampSigner", "serializer.Serializer", "timed.TimedSerializer", "url_safe.URLSafeSerializer", "url_safe.URLSafeTimedSerializer"} {
		add("itsdangerous.", name, atRisk("SHA-1", "", "mac", jsLegacyHash))
	}
	add("itsdangerous.", "JSONWebSignatureSerializer TimedJSONWebSignatureSerializer jws.JSONWebSignatureSerializer jws.TimedJSONWebSignatureSerializer", listed("HMAC", "mac"))

	// OAuth 1 signs with HMAC and SHA-1 when nothing is said.
	add("", "requests_oauthlib.OAuth1 requests_oauthlib.OAuth1Session oauthlib.oauth1.Client", atRisk("SHA-1", "", "mac", jsLegacyHash))

	// signxml signs with RSA and SHA-256 when nothing is said.
	add("signxml.", "XMLSigner signer.XMLSigner xades.XAdESSigner", cRSASigns.padded(paddingPKCS1))
	add("signxml.", "XMLVerifier verifier.XMLVerifier xades.XAdESVerifier", signs)
}

// addPythonFrameworks adds the calls of the frameworks for websites and of the
// libraries for connections.
func addPythonFrameworks(add func(module, names string, rule sourceRule)) {
	signs := byKey("signature")
	derives := func(algorithm string) sourceRule { return listed(algorithm, "key_derivation") }

	// Django.
	add("django.core.signing.", "Signer TimestampSigner dumps loads", sourceRule{})
	add("django.contrib.auth.tokens.", "PasswordResetTokenGenerator", listed("HMAC-SHA-256", "mac"))
	add("django.utils.crypto.", "salted_hmac", atRisk("SHA-1", "", "mac", jsLegacyHash))
	add("django.utils.crypto.", "pbkdf2", derives("PBKDF2"))
	const hashers = "django.contrib.auth.hashers."
	add(hashers, "make_password", derives("PBKDF2"))
	add(hashers, "check_password", chosen("key_derivation"))
	add(hashers, "PBKDF2PasswordHasher PBKDF2SHA1PasswordHasher", derives("PBKDF2"))
	add(hashers, "Argon2PasswordHasher", derives("Argon2"))
	add(hashers, "BCryptPasswordHasher BCryptSHA256PasswordHasher", derives("bcrypt"))
	add(hashers, "ScryptPasswordHasher", derives("scrypt"))
	add(hashers, "MD5PasswordHasher UnsaltedMD5PasswordHasher", hashRule("MD5"))
	add(hashers, "SHA1PasswordHasher UnsaltedSHA1PasswordHasher", hashRule("SHA-1"))

	// Flask, Werkzeug and Tornado.
	add("flask.sessions.", "SecureCookieSessionInterface", atRisk("SHA-1", "", "mac", jsLegacyHash))
	add("flask_bcrypt.", "Bcrypt generate_password_hash check_password_hash", derives("bcrypt"))
	add("flask_jwt_extended.", "create_access_token create_refresh_token decode_token", chosen("signature"))
	add("werkzeug.security.", "generate_password_hash", derives("scrypt"))
	add("werkzeug.security.", "check_password_hash", chosen("key_derivation"))
	add("werkzeug.serving.", "make_ssl_devcert", cRSAKey.sizedAs(2048))
	add("tornado.web.", "create_signed_value", listed("HMAC-SHA-256", "mac"))
	add("tornado.web.", "decode_signed_value", listed("HMAC", "mac"))
	add("tornado.", "netutil.ssl_options_to_context netutil.ssl_wrap_socket iostream.SSLIOStream", connectsTLS)

	// Passwords and login codes of passlib.
	for _, name := range []string{"custom_app_context", "django_context", "ldap_context", "ldap_nocrypt_context", "mysql_context", "postgres_context", "phpass_context", "roundup_context"} {
		add("passlib.apps."+name+".", "hash encrypt verify verify_and_update", chosen("key_derivation"))
	}
	add("passlib.totp.", "TOTP TOTP.new TOTP.using", atRisk("SHA-1", "", "mac", jsLegacyHash))
	add("passlib.", "crypto.digest.pbkdf2_hmac utils.pbkdf2.pbkdf2", derives("PBKDF2"))
	add("passlib.", "crypto.digest.pbkdf1 utils.pbkdf2.pbkdf1", derives("PBKDF1"))

	// TLS of the libraries for the web and for mail.
	for _, module := range []string{"urllib3.", "requests.packages.urllib3."} {
		add(module, "util.ssl_.create_urllib3_context util.ssl_.ssl_wrap_socket util.ssl_wrap_socket", connectsTLS)
	}
	add("httpx.", "create_ssl_context", connectsTLS)
	add("twisted.internet.", "ssl.CertificateOptions ssl.optionsForClientTLS ssl.DefaultOpenSSLContextFactory ssl.ClientContextFactory ssl.ContextFactory "+
		"reactor.listenSSL reactor.connectSSL endpoints.SSL4ServerEndpoint endpoints.SSL4ClientEndpoint endpoints.wrapClientTLS", connectsTLS)
	add("twisted.internet.ssl.", "PrivateCertificate.loadPEM Certificate.loadPEM KeyPair.load", byKey(engine.KeyLoading))
	add("twisted.internet.ssl.", "KeyPair.generate", cRSAKey) // Its kind is RSA when nothing is said.
	add("twisted.internet.ssl.", "DiffieHellmanParameters.fromFile", diffieHellman(0))
	add("ldap3.", "Tls", connectsTLS)
	add("service_identity.", "pyopenssl.verify_hostname cryptography.verify_certificate_hostname", signs)
}

// addM2Crypto adds M2Crypto, by its modules.
func addM2Crypto(add func(module, names string, rule sourceRule)) {
	reads, signs := byKey(engine.KeyLoading), byKey("signature")
	const loads = "load_key load_key_bio load_key_string load_pub_key load_pub_key_bio "
	add("M2Crypto.RSA.", "gen_key", cRSAKey)
	add("M2Crypto.RSA.", loads+"new_pub_key", cRSASigns.loaded())
	add("M2Crypto.EC.", "gen_params", cCurveKey)
	add("M2Crypto.EC.", loads+"load_key_string_pubkey pub_key_from_der pub_key_from_params", cCurveSigns.loaded())
	add("M2Crypto.DSA.", "gen_params", cDSAKey)
	add("M2Crypto.DSA.", "load_key load_key_bio load_pub_key load_pub_key_bio load_params load_params_bio set_params pub_key_from_params", cDSASigns.loaded())
	add("M2Crypto.DH.", "gen_params", diffieHellman(0))
	add("M2Crypto.DH.", "load_params load_params_bio set_params", diffieHellman(0).loading())
	add("M2Crypto.EVP.", "load_key load_key_bio load_key_bio_pubkey load_key_pubkey load_key_string load_key_string_pubkey", reads)
	add("M2Crypto.EVP.", "PKey", signs)
	add("M2Crypto.EVP.", "MessageDigest", chosen("hash"))
	add("M2Crypto.EVP.", "HMAC hmac", listed("HMAC", "mac"))
	add("M2Crypto.EVP.", "Cipher", chosen("encryption"))
	add("M2Crypto.EVP.", "pbkdf2", listed("PBKDF2", "key_derivation"))
	add("M2Crypto.", "X509.load_cert X509.load_cert_bio X509.load_cert_string X509.load_request", reads)
	add("M2Crypto.", "X509.load_crl", readsRevoked)
	add("M2Crypto.", "X509.X509 X509.Request SMIME.SMIME", signs)
	add("M2Crypto.", "SSL.Context SSL.Connection httpslib.HTTPSConnection httpslib.ProxyHTTPSConnection", connectsTLS)
}

// moreSodium are functions of libsodium that sodiumCalls does not have.
var moreSodium = map[string]sourceRule{
	"box_easy_afternm box_open_easy_afternm box_afternm box_open_afternm box_detached_afternm box_open_detached_afternm": listed("XSalsa20-Poly1305", "encryption"),
	"sign_ed25519_pk_to_curve25519 sign_ed25519_sk_to_curve25519":                                                        atRisk("X25519", "", engine.KeyLoading, classicalKeyLoaded),
	"sign_ed25519_sk_to_pk sign_ed25519_sk_to_seed":                                                                      cEdSigns.loading(),
	"scalarmult_ed25519 scalarmult_ed25519_base scalarmult_ed25519_noclamp scalarmult_ed25519_base_noclamp " +
		"core_ed25519_is_valid_point core_ed25519_from_uniform core_ed25519_add core_ed25519_sub core_ed25519_scalar_random core_ed25519_scalar_reduce " +
		"core_ed25519_scalar_invert core_ed25519_scalar_negate core_ed25519_scalar_complement core_ed25519_scalar_add core_ed25519_scalar_sub core_ed25519_scalar_mul": usedOn(curveEdwards),
}

// pythonWhole reads the calls above that say their method in an argument.
func (s *boundSource) pythonWhole(path string, call sourceCall, arguments []sourceArgument) ([]sourceRule, bool) {
	says := func(name string) bool {
		return slices.ContainsFunc(arguments, func(one sourceArgument) bool { return one.name == name })
	}
	// open says if the call takes in what cannot be seen, as in f(*names, **options).
	open := slices.ContainsFunc(arguments, func(one sourceArgument) bool { return one.name == "" && one.text == "" && !one.plain && !one.quoted })
	given := func(name string, place int) bool { return open || pythonGiven(arguments, name, place) }
	text := func(name string, place int) (string, bool) {
		value, plain := argument(arguments, name, place)
		return value, plain && value != "None"
	}
	mac := func(name string, place int, otherwise string) []sourceRule {
		value, plain := text(name, place)
		switch {
		case plain:
			return macWith(strings.ReplaceAll(value, "_", "-"))
		case given(name, place):
			return []sourceRule{listed("HMAC", "mac")}
		}
		return macWith(otherwise)
	}
	module, end := path[:max(0, strings.LastIndexByte(path, '.'))], path[1+strings.LastIndexByte(path, '.'):]
	switch module {
	case "asyncio":
		if value, _ := argument(arguments, "ssl", -1); says("ssl") && value != "None" && value != "False" {
			return []sourceRule{connectsTLS}, true
		}
		return nil, true
	case "authlib.jose.jwt", "joserfc.jwt", "joserfc.jws", "joserfc.jwe", "jwt.api_jws", "jose.jwe":
		return s.namedToken(call, pythonCalls[path], jwtCalls[end]), true
	case "olm", "olm.account", "olm.group_session":
		switch end {
		case "Account":
			return []sourceRule{cEdKey, cX25519Key}, true
		case "OutboundGroupSession":
			return []sourceRule{cEdKey}, true
		}
	case "itsdangerous", "itsdangerous.signer", "itsdangerous.timed", "itsdangerous.serializer", "itsdangerous.url_safe":
		switch {
		case strings.HasSuffix(end, "Signer"): // Signer(key, salt, sep, key_derivation, digest_method, algorithm)
			if !given("algorithm", 5) {
				return mac("digest_method", 4, "sha1"), true
			}
			return []sourceRule{listed("HMAC", "mac")}, true
		case strings.HasSuffix(end, "Serializer") && !strings.Contains(end, "JSON"):
			if given("signer", 4) || given("signer_kwargs", 5) {
				return []sourceRule{listed("HMAC", "mac")}, true
			}
		}
	}
	switch path {
	case "authlib.jose.JsonWebToken", "authlib.jose.JsonWebSignature", "authlib.jose.JsonWebEncryption": // JsonWebToken(["RS256"])
		return s.namedToken(call, pythonCalls[path], jwtCalls[end]), true
	case "crypt.crypt": // crypt.crypt(password, crypt.METHOD_SHA512)
		value, plain := argument(arguments, "salt", 1)
		for name, rule := range map[string]sourceRule{
			"METHOD_SHA512": listed("SHA-512", "key_derivation"), "METHOD_SHA256": listed("SHA-256", "key_derivation"),
			"METHOD_BLOWFISH": listed("bcrypt", "key_derivation"), "METHOD_MD5": hashRule("MD5"), "METHOD_CRYPT": weakCipher("DES"),
		} {
			if plain && value == name {
				return []sourceRule{rule}, true
			}
		}
	case "cryptography.fernet.MultiFernet":
		return []sourceRule{listed("AES", "encryption").in("cbc").sizedAs(128), listed("HMAC-SHA-256", "mac")}, true
	case pythonPrimitives + "twofactor.totp.TOTP", pythonPrimitives + "twofactor.hotp.HOTP": // TOTP(key, 6, SHA1(), 30)
		if value, plain := text("algorithm", 2); plain {
			return macWith(value), true
		}
	case pythonPrimitives + "hpke.Suite": // Suite(KEM.X25519, KDF.HKDF_SHA256, AEAD.AES_128_GCM)
		value, plain := text("kem", 0)
		switch {
		case !plain:
		case value == "X25519":
			return []sourceRule{cX25519Agrees}, true
		case value == "P256" || value == "P384" || value == "P521":
			return []sourceRule{cCurveAgrees.curved("p-" + value[1:])}, true
		case strings.HasPrefix(value, "MLKEM"):
			size, _, _ := strings.Cut(value[len("MLKEM"):], "_")
			return []sourceRule{newMethod("ML-KEM", size, "key_establishment")}, true
		}
	case "rsa.compute_hash", "rsa.pkcs1.compute_hash": // compute_hash(message, 'SHA-256')
		if value, plain := text("method_name", 1); plain {
			return orOtherName(hashNamed(strings.ToUpper(value)), "hash"), true
		}
	case "werkzeug.serving.make_ssl_devcert":
		return []sourceRule{pythonCalls[path]}, true
	case "paramiko.ECDSAKey.generate", "paramiko.ecdsakey.ECDSAKey.generate":
		if size, plain := text("bits", 2); plain { // ECDSAKey.generate(bits=384)
			return []sourceRule{cCurveKey.curved("p-" + size)}, true
		}
	case "M2Crypto.DH.gen_params":
		value, _ := text("plen", 0)
		return []sourceRule{diffieHellman(keySize(value))}, true
	case "M2Crypto.EC.gen_params": // gen_params(EC.NID_X9_62_prime256v1)
		value, _ := text("curve", 0)
		return []sourceRule{cCurveKey.curved(strings.ToLower(strings.TrimPrefix(strings.TrimPrefix(value, "NID_"), "X9_62_")))}, true
	case "M2Crypto.EVP.MessageDigest":
		if value, plain := text("algo", 0); plain {
			return orOtherName(hashNamed(strings.ToUpper(value)), "hash"), true
		}
	case "M2Crypto.EVP.HMAC":
		return mac("algo", 1, "sha256"), true
	case "M2Crypto.EVP.hmac":
		return mac("algo", 2, "sha256"), true
	case "M2Crypto.EVP.Cipher": // Cipher('aes_256_cbc', key, iv, op)
		value, plain := text("alg", 0)
		return cipherNamed(strings.ReplaceAll(value, "_", "-"), plain), true
	case "oscrypto.asymmetric.generate_pair": // generate_pair('ec', curve='secp256r1')
		value, plain := text("algorithm", 0)
		size, _ := text("bit_size", 1)
		curve, _ := text("curve", 2)
		switch {
		case !plain:
		case value == "rsa":
			return []sourceRule{cRSAKey.sizedAs(keySize(size))}, true
		case value == "dsa":
			return []sourceRule{cDSAKey.sizedAs(keySize(size))}, true
		case value == "ec":
			return []sourceRule{cCurveKey.curved(strings.ToLower(curve))}, true
		}
	case "oscrypto.asymmetric.generate_dh_parameters":
		value, _ := text("bit_size", 0)
		return []sourceRule{diffieHellman(keySize(value))}, true
	case "authlib.jose.JsonWebKey.generate_key", "joserfc.jwk.generate_key", "joserfc.jwk.JWKRegistry.generate_key": // generate_key("EC", "P-256")
		value, plain := argument(arguments, "kty", 0)
		if strings.HasPrefix(path, "joserfc.") {
			value, plain = argument(arguments, "key_type", 0)
		}
		size, sized := text("crv_or_size", 1)
		switch {
		case !plain:
		case value == "RSA":
			return []sourceRule{cRSAKey.sizedAs(keySize(size))}, true
		case value == "EC":
			return []sourceRule{cCurveKey.curved(strings.ToLower(size))}, true
		case value == "OKP" && sized:
			return pythonEdwardsKey([]sourceArgument{{text: size, quoted: true, plain: true}}), true
		case value == "OKP":
			return []sourceRule{cCurveKey}, true
		}
	case "joserfc.jwk.thumbprint", "joserfc.jwk.thumbprint_uri":
		if value, plain := text("digest_method", 1); plain {
			return orOtherName(hashNamed(strings.ToUpper(value)), "hash"), true
		} else if given("digest_method", 1) {
			return []sourceRule{chosen("hash")}, true
		}
		return []sourceRule{listed("SHA-256", "hash")}, true
	case "jose.jwk.construct": // construct(key, "RS256")
		value, plain := text("algorithm", 1)
		if rule, known := jwtMethod(value); plain && known {
			return []sourceRule{rule.loading()}, true
		} else if size, mac := strings.CutPrefix(value, "HS"); plain && mac {
			return []sourceRule{listed("HMAC-SHA-"+size, engine.KeyLoading)}, true
		}
	case "acme.client.ClientNetwork": // ClientNetwork(key, account, alg=RS256)
		if value, plain := text("alg", 2); plain {
			if rule, known := jwtMethod(value); known {
				return []sourceRule{rule}, true
			}
		} else if !given("alg", 2) && len(arguments) != 0 {
			return []sourceRule{cRSASigns.padded(paddingPKCS1)}, true
		}
		return []sourceRule{byKey("signature")}, true
	case "signxml.XMLSigner", "signxml.signer.XMLSigner", "signxml.xades.XAdESSigner":
		value, plain := text("signature_algorithm", 1)
		switch {
		case plain: // "ecdsa-sha256" or SignatureMethod.ECDSA_SHA256
			return xmlSigns(value), true
		case given("signature_algorithm", 1):
			return []sourceRule{chosen("signature")}, true
		}
	case "requests_oauthlib.OAuth1", "requests_oauthlib.OAuth1Session", "oauthlib.oauth1.Client": // OAuth1(key, signature_method=SIGNATURE_RSA)
		value, plain := text("signature_method", 5)
		kind, hash, _ := strings.Cut(strings.TrimPrefix(strings.ReplaceAll(value, "-", "_"), "SIGNATURE_"), "_")
		switch {
		case !plain && !given("signature_method", 5) || kind == "HMAC" && hash == "":
			return macWith("sha1"), true
		case plain && kind == "HMAC":
			return macWith(hash), true
		case plain && kind == "RSA":
			return []sourceRule{cRSASigns.padded(paddingPKCS1)}, true
		case plain && kind == "PLAINTEXT":
			return nil, true
		}
		return []sourceRule{chosen("signature")}, true
	case "http_ece.encrypt", "http_ece.decrypt":
		rules := []sourceRule{listed("AES", "encryption").in("gcm").sizedAs(128)}
		if pythonGiven(arguments, "dh", -1) || pythonGiven(arguments, "private_key", -1) {
			rules = append([]sourceRule{cCurveAgrees.curved("p-256")}, rules...)
		}
		return rules, true
	case "django.core.signing.Signer", "django.core.signing.TimestampSigner":
		return mac("algorithm", -1, "sha256"), true
	case "tornado.web.create_signed_value":
		return signsCookie(false, arguments), true
	case "django.core.signing.dumps", "django.core.signing.loads":
		return []sourceRule{listed("HMAC-SHA-256", "mac")}, true
	case "django.utils.crypto.salted_hmac": // salted_hmac(salt, value, secret, algorithm='sha1')
		return mac("algorithm", -1, "sha1"), true
	case "django.contrib.auth.hashers.make_password": // make_password(password, None, 'argon2')
		value, plain := text("hasher", 2)
		if rule, known := passwordNames[value]; plain && known {
			return []sourceRule{rule}, true
		} else if name := strings.TrimPrefix(value, "unsalted_"); plain && (name == "md5" || name == "sha1") {
			return hashNamed(strings.ToUpper(name)), true
		} else if given("hasher", 2) {
			return []sourceRule{chosen("key_derivation")}, true
		}
	case "werkzeug.security.generate_password_hash": // generate_password_hash(password, method='pbkdf2:sha256')
		value, plain := text("method", 1)
		switch {
		case plain && strings.HasPrefix(value, "pbkdf2"):
			return []sourceRule{listed("PBKDF2", "key_derivation")}, true
		case plain && !strings.HasPrefix(value, "scrypt"):
			return orOtherName(hashNamed(strings.ToUpper(value)), "key_derivation"), true
		case !plain && given("method", 1):
			return []sourceRule{chosen("key_derivation")}, true
		}
	case "passlib.totp.TOTP", "passlib.totp.TOTP.new", "passlib.totp.TOTP.using":
		return mac("alg", -1, "sha1"), true
	case "twisted.internet.ssl.KeyPair.generate": // KeyPair.generate(crypto.TYPE_RSA, size=2048)
		size, _ := text("size", 1)
		if kind, given := text("kind", 0); given && kind == "TYPE_DSA" {
			return []sourceRule{cDSAKey.sizedAs(keySize(size))}, true
		} else if pythonGiven(arguments, "kind", 0) && kind != "TYPE_RSA" {
			return []sourceRule{chosen("key_generation")}, true
		}
		return []sourceRule{cRSAKey.sizedAs(keySize(size))}, true
	case "webauthn.generate_registration_options":
		if rules := s.passkeyMethods(call); len(rules) != 0 {
			return rules, true
		}
	}
	return nil, false
}

// xmlSigns is a signature of XML by its short name, such as rsa-sha256 or
// SHA256_RSA_MGF1.
func xmlSigns(name string) []sourceRule {
	_, short, found := strings.Cut(name, "#")
	if !found {
		short = name
	}
	switch short = strings.ToLower(strings.ReplaceAll(short, "_", "-")); {
	case strings.HasSuffix(short, "rsa-mgf1"):
		return []sourceRule{cRSASigns.padded(paddingPSS)}
	case strings.HasPrefix(short, "rsa-"):
		return []sourceRule{cRSASigns.padded(paddingPKCS1)}
	case strings.HasPrefix(short, "ecdsa-"):
		return []sourceRule{cCurveSigns}
	case strings.HasPrefix(short, "dsa-"):
		return []sourceRule{cDSASigns}
	case strings.HasPrefix(short, "hmac-"):
		return macWith(short[len("hmac-"):])
	}
	return []sourceRule{chosen("signature")}
}

// namedToken is what a call shows that can take the name of a method of JSON
// Web Tokens, as in {"alg": "ES256"}. found says that the others are found
// where their name stands.
func (s *boundSource) namedToken(call sourceCall, otherwise sourceRule, found bool) []sourceRule {
	for _, text := range s.textsIn(call) {
		rule, known := tokenMethod(text)
		switch {
		case known && (!found || call.inText || rule.listed()):
			return []sourceRule{rule}
		case known:
			return nil
		}
	}
	return []sourceRule{otherwise}
}

// heldCall is a call on an object of ssl or pyOpenSSL that is certain by its
// own name, in a file that imports the library.
func (s *boundSource) heldCall(name, end string) (sourceRule, bool) {
	if s.language != "python" || len(name) == len(end) || strings.HasPrefix(name, "super.") {
		return sourceRule{}, false
	}
	if first, _, _ := strings.Cut(name, "."); !s.secures || len(s.names[first]) != 0 && !s.onlyOwn(first, name) || name == "self."+end {
		return sourceRule{}, false
	}
	switch end {
	case "wrap_socket", "wrap_bio": // context.wrap_socket(connection)
		return connectsTLS, true
	case "load_dh_params", "load_tmp_dh":
		if owner := name[:len(name)-len(end)-1]; s.tlsContexts()[owner] || contextNamed.MatchString(owner) {
			return diffieHellman(0), true
		}
	case "use_privatekey", "use_certificate", "load_client_ca":
		return byKey(engine.KeyLoading), true
	}
	return sourceRule{}, false
}

// The name that a context gets: context: SSLContext = create_default_context()
// or with create_default_context() as context.
var (
	contextBefore = regexp.MustCompile(`([\pL\d_.]+)[ \t]*(?::[ \t]*[\pL\d_.\[\]|"' ]+)?=[ \t(]*$`)
	contextAfter  = regexp.MustCompile(`^[ \t)]*as[ \t]+([\pL\d_.]+)`)

	// contextNamed matches the name of a context that comes from elsewhere:
	// server.ssl_context.
	contextNamed = regexp.MustCompile(`(?i)(?:ctx|context|ssl|tls)[^.]*$`)
)

// wrapsAgain says if the call wraps a connection with a context that this file
// makes. The line of the context is listed already, and it is one connection.
func (s *boundSource) wrapsAgain(call sourceCall) bool {
	name, wraps := strings.CutSuffix(call.name, ".wrap_socket")
	if !wraps {
		name, wraps = strings.CutSuffix(call.name, ".wrap_bio")
	}
	return wraps && s.language == "python" && s.tlsContexts()[name]
}

// tlsContexts are the names that get a context for TLS in this file.
func (s *boundSource) tlsContexts() map[string]bool {
	if s.contexts == nil {
		s.contexts = map[string]bool{}
		for _, one := range s.calls {
			if slices.ContainsFunc(s.resolve(one.name), func(path string) bool { return pythonCalls[path].algorithm == connectsTLS.algorithm }) {
				before, after := s.text[max(0, one.begin-200):one.begin], s.text[min(len(s.text), s.callEnd(one.arguments)):]
				if name := contextBefore.FindSubmatch(before); name != nil {
					s.contexts[string(name[1])] = true
				}
				if name := contextAfter.FindSubmatch(after[:min(len(after), 200)]); name != nil {
					s.contexts[string(name[1])] = true
				}
			}
		}
	}
	return s.contexts
}

// signedCookies are the calls on an object of Tornado or Django that sign a
// cookie or check it.
var signedCookies = wordSet("set_secure_cookie set_signed_cookie get_secure_cookie get_signed_cookie")

// signsCookie is the MAC of Tornado for a cookie. Its version 1 has SHA-1, and
// a cookie that comes back can be of both.
func signsCookie(checks bool, arguments []sourceArgument) []sourceRule {
	version, _ := argument(arguments, "version", -1)
	switch {
	case checks:
		return []sourceRule{listed("HMAC", "mac")}
	case version == "1":
		return macWith("sha1")
	case pythonGiven(arguments, "version", -1) && version != "2":
		return []sourceRule{listed("HMAC", "mac")}
	}
	return []sourceRule{listed("HMAC-SHA-256", "mac")}
}

// heldRules reads a signed cookie, and key.generate_key(crypto.TYPE_RSA, 2048)
// of pyOpenSSL.
func (s *boundSource) heldRules(call sourceCall) ([]sourceRule, bool) {
	arguments := s.callArguments(call.arguments, true)
	if end := call.name[1+strings.LastIndexByte(call.name, '.'):]; signedCookies[end] {
		return signsCookie(strings.HasPrefix(end, "get"), arguments), true
	}
	kind, _ := argument(arguments, "type", 0)
	size, _ := argument(arguments, "bits", 1)
	switch kind {
	case "TYPE_RSA":
		return []sourceRule{cRSAKey.sizedAs(keySize(size))}, true
	case "TYPE_DSA":
		return []sourceRule{cDSAKey.sizedAs(keySize(size))}, true
	}
	return nil, false
}
