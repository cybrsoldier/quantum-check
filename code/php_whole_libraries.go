// SPDX-License-Identifier: Apache-2.0

package code

import (
	"slices"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

// addPHPWhole adds the rest of the functions of PHP itself and more libraries
// as a whole. The functions are those of PHP 8.5, 29 December 2026. Most
// names of the other libraries were not compared with their source.
func addPHPWhole(add func(library, names string, rule sourceRule, read string, place int)) {
	all := func(names string, rule sourceRule) { add("", names, rule, "", 0) }
	// A class that is made with new, or with a method such as create.
	class := func(library, names string, rule sourceRule) { add("new "+library, names, rule, "", 0) }
	reads, signs, encrypts := byKey(engine.KeyLoading), byKey("signature"), byKey("encryption")
	derives := func(name string) sourceRule { return listed(name, "key_derivation") }
	bcrypt, argon, pbkdf2 := derives("bcrypt"), derives("Argon2"), derives("PBKDF2")
	password := chosen("key_derivation") // The hash that is there already says the method.
	ssh := listed("SSH", "key_establishment")
	oldCode := atRisk("SHA-1", "", "mac", jsLegacyHash) // What a one-time password has when nothing is said.

	all("password_verify crypt wp_hash_password wp_check_password", password)
	add("", "wp_hash", atRisk("MD5", "", "mac", jsLegacyHash), "otp", 2)
	add("", "openssl_x509_fingerprint", cFromArguments, "digest", 1)
	all("openssl_pkcs7_sign openssl_pkcs7_verify openssl_cms_sign openssl_cms_verify openssl_x509_verify openssl_x509_checkpurpose openssl_spki_new openssl_spki_verify", signs)
	all("openssl_pkcs7_encrypt openssl_pkcs7_decrypt openssl_cms_encrypt openssl_cms_decrypt", encrypts)
	all("openssl_pkcs7_read openssl_cms_read openssl_csr_get_public_key", reads)
	all("openssl_pkcs12_export openssl_pkcs12_export_to_file", chosen("encryption"))
	add("", "mhash", cFromArguments, "mhash", 0)
	add("", "mcrypt_encrypt mcrypt_decrypt mcrypt_cbc mcrypt_ecb mcrypt_cfb mcrypt_ofb", chosen("encryption"), "mcrypt", 3)
	add("", "mcrypt_module_open", chosen("encryption"), "mcrypt", 2)
	all("ftp_ssl_connect ldap_start_tls", connectsTLS)
	add("", "fsockopen pfsockopen stream_socket_client stream_socket_server", connectsTLS, "scheme", 0)
	add("", "stream_context_create", connectsTLS, "context", 0)

	all("ssh2_connect", ssh)
	all("ssh2_auth_pubkey_file ssh2_auth_pubkey ssh2_auth_agent ssh2_auth_hostbased_file", signs)
	all("ssh2_fingerprint", chosen("hash"))
	all("gnupg_sign gnupg_verify gnupg_addsignkey", signs)
	all("gnupg_encrypt gnupg_encryptsign gnupg_decrypt gnupg_decryptverify gnupg_addencryptkey gnupg_adddecryptkey", encrypts)
	all("gnupg_import", reads)
	class("", "gnupg Crypt_GPG", byKey("unknown"))
	addPHPSodium(add)

	// phpseclib, whose first version has no namespaces.
	class("", "Crypt_RSA", cRSA)
	class("", "Crypt_AES Crypt_Rijndael", listed("AES", "encryption"))
	class("", "Crypt_DES", weakCipher("DES"))
	class("", "Crypt_TripleDES", weakCipher("3DES"))
	class("", "Crypt_RC4", weakCipher("RC4"))
	class("", "Crypt_RC2", weakCipher("RC2"))
	class("", "Crypt_Blowfish", weakCipher("Blowfish"))
	class("", "Crypt_Twofish", listed("Twofish", "encryption"))
	add("new ", "Crypt_Hash", cFromArguments, "digest", 0)
	class("", "Net_SSH2 Net_SFTP Net_SCP Net_SSH1", ssh)
	class("", "File_X509", byKey("unknown")) // It loads, signs and checks certificates.
	class("phpseclib.file.", "X509", byKey("unknown"))
	class("phpseclib3.file.", "X509", byKey("unknown"))
	class(phpseclib3, "Salsa20", listed("Salsa20", "encryption"))
	add(phpseclib3+"dh.", "load loadFormat loadPrivateKey loadPublicKey loadParameters", diffieHellman(0).loading(), "", 0)
	add(phpseclib3+"publickeyloader.", "loadFormat loadPrivateKeyFormat loadPublicKeyFormat loadParametersFormat", reads, "", 0)
	add(phpseclib3+"rsa.", "loadParameters", cRSA.loading(), "", 0)
	add(phpseclib3+"ec.", "loadParameters", cCurveKnown.loading(), "", 0)
	add(phpseclib3+"dsa.", "loadParameters", cDSASigns.loading(), "", 0)

	// Libraries for curves and wallets.
	add("new elliptic.", "EC", cCurveKnown, "named", 0)
	class("elliptic.", "EdDSA", cEdSigns)
	class("kornrunner.", "Secp256k1", signsOn("secp256k1"))
	add("kornrunner.keccak.", "hash", listed("Keccak", "hash"), "keccak", 1)
	add("mdanter.ecc.eccfactory.", "getNistCurves getSecgCurves", cCurveKnown, "", 0)
	class("mdanter.ecc.crypto.signature.", "Signer", cCurveSigns)

	addPHPBoxes(add, class)
	addPHPTokens(add, class)

	// One-time passwords and passkeys.
	for _, name := range []string{"totp.", "hotp."} {
		add("otphp."+name, "create", oldCode, "otp", 2)
		add("otphp."+name, "createFromSecret generate", oldCode, "", 0)
	}
	add("otphp.factory.", "loadFromProvisioningUri", listed("HMAC", "mac"), "", 0)
	class("pragmarx.google2fa.", "Google2FA", oldCode)
	class("pragmarx.google2falaravel.", "Google2FA", oldCode)
	class("sonata.googleauthenticator.", "GoogleAuthenticator", oldCode)
	class("", "PHPGangsta_GoogleAuthenticator", oldCode)
	class("robthree.auth.", "TwoFactorAuth", listed("HMAC", "mac"))
	class("webauthn.", "AuthenticatorAttestationResponseValidator AuthenticatorAssertionResponseValidator", signs)
	add("webauthn.", "AuthenticatorAttestationResponseValidator.create AuthenticatorAssertionResponseValidator.create", signs, "", 0)
	class("lbuchs.webauthn.", "WebAuthn", signs)
	for _, form := range []struct{ start, end string }{{"new ", ""}, {"", ".create"}} {
		add(form.start+"cose.algorithm.signature.", "RSA.RS256"+form.end+" RSA.RS384"+form.end+" RSA.RS512"+form.end, cRSASigns.padded(paddingPKCS1), "", 0)
		add(form.start+"cose.algorithm.signature.", "RSA.PS256"+form.end+" RSA.PS384"+form.end+" RSA.PS512"+form.end, cRSASigns.padded(paddingPSS), "", 0)
		add(form.start+"cose.algorithm.signature.", "ECDSA.ES256"+form.end, signsOn("p-256"), "", 0)
		add(form.start+"cose.algorithm.signature.", "ECDSA.ES256K"+form.end, signsOn("secp256k1"), "", 0)
		add(form.start+"cose.algorithm.signature.", "ECDSA.ES384"+form.end, signsOn("p-384"), "", 0)
		add(form.start+"cose.algorithm.signature.", "ECDSA.ES512"+form.end, signsOn("p-521"), "", 0)
		add(form.start+"cose.algorithm.signature.", "EdDSA.Ed25519"+form.end, cEdSigns, "", 0)
	}

	// Frameworks: Symfony, Laravel, Laminas, CakePHP and Drupal.
	const hashers, encoders = "symfony.component.passwordhasher.hasher.", "symfony.component.security.core.encoder."
	class(hashers, "NativePasswordHasher MessageDigestPasswordHasher PasswordHasherFactory UserPasswordHasher", password)
	class(hashers, "SodiumPasswordHasher", argon)
	class(hashers, "Pbkdf2PasswordHasher", pbkdf2)
	class(encoders, "NativePasswordEncoder MessageDigestPasswordEncoder EncoderFactory", password)
	class(encoders, "BCryptPasswordEncoder", bcrypt)
	class(encoders, "Argon2iPasswordEncoder", derives("Argon2i"))
	class(encoders, "SodiumPasswordEncoder", argon)
	class(encoders, "Pbkdf2PasswordEncoder", pbkdf2)
	class("symfony.component.mime.crypto.", "DkimSigner", cRSASigns)
	class("symfony.component.mime.crypto.", "SMimeSigner", signs)
	class("symfony.component.mime.crypto.", "SMimeEncrypter", encrypts)
	class("symfony.component.httpkernel.", "UriSigner", listed("HMAC-SHA-256", "mac"))
	class("symfony.component.httpfoundation.", "UriSigner", listed("HMAC-SHA-256", "mac"))
	class("", "Swift_Signers_DKIMSigner", cRSASigns)
	class("", "Swift_Signers_SMimeSigner", signs)
	add("new ", "Swift_SmtpTransport", connectsTLS, "secure", 2)
	const facades = phpLaravel + "support.facades."
	for _, start := range []string{facades, ""} {
		add(start+"auth.", "attempt once validate", bcrypt, "", 0)
		add(start+"hash.", "needsRehash", bcrypt, "", 0)
		add(start+"url.", "hasValidSignature", listed("HMAC-SHA-256", "mac"), "", 0)
	}
	add(phpLaravel+"encryption.encrypter.", "generateKey", chosen("key_generation"), "", 0)
	for _, library := range []string{"laminas.crypt.", "zend.crypt."} {
		class(library+"password.", "Bcrypt", bcrypt)
		add(library+"hmac.", "compute", cMAC, "hash", 1)
		add(library+"hash.", "compute", cFromArguments, "hash", 0)
		add(library+"key.derivation.", "Pbkdf2.calc", pbkdf2, "", 0)
		add(library+"key.derivation.", "Scrypt.calc", derives("scrypt"), "", 0)
		add(library+"publickey.", "Rsa.factory", cRSA, "", 0)
		class(library+"publickey.", "Rsa RsaOptions", cRSA)
		class(library+"publickey.", "DiffieHellman", diffieHellman(0))
		add(library+"blockcipher.", "factory", chosen("encryption"), "", 0)
		class(library+"symmetric.", "Openssl Mcrypt", chosen("encryption"))
	}
	add("cake.utility.security.", "encrypt decrypt", listed("AES", "encryption").in("cbc").sizedAs(256), "", 0)
	class("cake.auth.", "DefaultPasswordHasher", password)
	class("authentication.passwordhasher.", "DefaultPasswordHasher", password)
	add("drupal.component.utility.crypt.", "hmacBase64", listed("HMAC-SHA-256", "mac"), "", 0)
	add("drupal.component.utility.crypt.", "hashBase64", listed("SHA-256", "hash"), "", 0)
}

// addPHPSodium adds the rest of the functions of libsodium, and the names that
// they have in the older extension and in sodium_compat.
func addPHPSodium(add func(library, names string, rule sourceRule, read string, place int)) {
	rules := map[string]sourceRule{}
	for name, rule := range sodiumCalls {
		rules[name] = rule
	}
	for names, rule := range map[string]sourceRule{
		"aead_aes256gcm_keygen":                           listed("AES", "encryption").in("gcm").sizedAs(256),
		"aead_chacha20poly1305_keygen":                    listed("ChaCha20-Poly1305", "encryption"),
		"aead_chacha20poly1305_ietf_keygen":               listed("ChaCha20-Poly1305", "encryption"),
		"aead_xchacha20poly1305_ietf_keygen":              listed("XChaCha20-Poly1305", "encryption"),
		"secretstream_xchacha20poly1305_keygen":           listed("XChaCha20-Poly1305", "encryption"),
		"secretbox_keygen":                                listed("XSalsa20-Poly1305", "encryption"),
		"stream stream_xor stream_keygen":                 listed("XSalsa20", "encryption"),
		"stream_xchacha20 stream_xchacha20_xor":           listed("XChaCha20", "encryption"),
		"stream_xchacha20_xor_ic stream_xchacha20_keygen": listed("XChaCha20", "encryption"),
		"auth_keygen":                                     listed("HMAC-SHA-512", "mac"),
		"shorthash_keygen":                                listed("SipHash", "mac"),
		"generichash_keygen":                              listed("BLAKE2b", "hash"),
		"kdf_keygen kdf_derive_from_key":                  listed("BLAKE2b", "key_derivation"),
		"pwhash_str_needs_rehash":                         listed("Argon2", "key_derivation"),
		"box_publickey_from_secretkey":                    cX25519Agrees.loading(),
		"box_keypair_from_secretkey_and_publickey":        cX25519Agrees.loading(),
		"sign_publickey_from_secretkey":                   cEdSigns.loading(),
		"sign_keypair_from_secretkey_and_publickey":       cEdSigns.loading(),
		"sign_ed25519_pk_to_curve25519":                   cX25519Agrees.loading(),
		"sign_ed25519_sk_to_curve25519":                   cX25519Agrees.loading(),
		"aead_aegis128l_encrypt aead_aegis128l_decrypt":   otherName("encryption"),
		"aead_aegis256_encrypt aead_aegis256_decrypt":     otherName("encryption"),
		"aead_aegis128l_keygen aead_aegis256_keygen":      otherName("encryption"),
	} {
		for _, name := range strings.Fields(names) {
			rules[name] = rule
			add("sodium_crypto_", name, rule, "", 0)
		}
	}
	for name, rule := range rules {
		add("sodium.crypto_", name, rule, "", 0) // \Sodium\crypto_box(...)
		add("paragonie_sodium_compat.crypto_", name, rule, "", 0)
	}
}

// addPHPBoxes adds Halite, PASETO and the library of Defuse.
func addPHPBoxes(add func(library, names string, rule sourceRule, read string, place int), class func(library, names string, rule sourceRule)) {
	const halite, keys = "paragonie.halite.", "paragonie.halite.keyfactory."
	add(keys, "generateEncryptionKey generateAuthenticationKey", chosen("key_generation"), "", 0)
	add(keys, "importEncryptionKey importAuthenticationKey loadEncryptionKey loadAuthenticationKey", chosen(engine.KeyLoading), "", 0)
	add(keys, "deriveEncryptionKey deriveAuthenticationKey", listed("Argon2", "key_derivation"), "", 0)
	add(keys, "generateEncryptionKeyPair deriveEncryptionKeyPair", cX25519Key, "", 0)
	add(keys, "importEncryptionKeyPair importEncryptionPublicKey importEncryptionSecretKey loadEncryptionKeyPair loadEncryptionPublicKey loadEncryptionSecretKey",
		cX25519Agrees.loading(), "", 0)
	add(keys, "generateSignatureKeyPair deriveSignatureKeyPair", cEdKey, "", 0)
	add(keys, "importSignatureKeyPair importSignaturePublicKey importSignatureSecretKey loadSignatureKeyPair loadSignaturePublicKey loadSignatureSecretKey",
		cEdSigns.loading(), "", 0)
	add(halite, "Symmetric.Crypto.encrypt Symmetric.Crypto.decrypt File.encrypt File.decrypt", chosen("encryption"), "", 0) // Its version says the cipher.
	add(halite, "Symmetric.Crypto.authenticate Symmetric.Crypto.verify", chosen("mac"), "", 0)
	add(halite, "Asymmetric.Crypto.encrypt Asymmetric.Crypto.decrypt Asymmetric.Crypto.seal Asymmetric.Crypto.unseal File.seal File.unseal", cX25519Agrees, "", 0)
	add(halite, "Asymmetric.Crypto.sign Asymmetric.Crypto.verify Asymmetric.Crypto.signAndEncrypt Asymmetric.Crypto.verifyAndDecrypt File.sign File.verify", cEdSigns, "", 0)
	add(halite, "File.checksum", listed("BLAKE2b", "hash"), "", 0)
	add(halite, "Password.hash Password.verify Password.needsRehash", listed("Argon2", "key_derivation"), "", 0)

	const paseto = "paragonie.paseto.protocol."
	add(paseto, "Version2.sign Version2.verify Version4.sign Version4.verify", cEdSigns, "", 0)
	add(paseto, "Version3.sign Version3.verify", signsOn("p-384"), "", 0)
	add(paseto, "Version1.sign Version1.verify", cRSASigns.padded(paddingPSS), "", 0)
	add("paragonie.paseto.keys.", "AsymmetricSecretKey.generate", byKey("key_generation"), "", 0)

	add("paragonie.easyrsa.keypair.", "generateKeyPair", cRSAKey, "size", 0)
	add("paragonie.easyrsa.easyrsa.", "encrypt decrypt", cRSAEncrypts, "", 0)
	add("paragonie.easyrsa.easyrsa.", "sign verify", cRSASigns, "", 0)
	class("paragonie.easyecc.", "EasyECC", cCurveKnown)
	class("paragonie.ciphersweet.", "CipherSweet", chosen("encryption"))
	class("paragonie.ciphersweet.backend.", "FIPSCrypto", listed("AES", "encryption").in("ctr").sizedAs(256))
	class("paragonie.ciphersweet.backend.", "ModernCrypto", listed("XChaCha20-Poly1305", "encryption"))
	add("spatie.crypto.rsa.", "PrivateKey.fromFile PrivateKey.fromString PublicKey.fromFile PublicKey.fromString", cRSA.loading(), "", 0)
	class("spatie.crypto.rsa.", "KeyPair", cRSAKey)

	const defuse = "defuse.crypto."
	aes := listed("AES", "encryption").sizedAs(256).in("ctr")
	add(defuse, "Crypto.encrypt Crypto.decrypt Crypto.encryptWithPassword Crypto.decryptWithPassword", aes, "", 0)
	add(defuse, "File.encryptFile File.decryptFile File.encryptFileWithPassword File.decryptFileWithPassword File.encryptResource File.decryptResource", aes, "", 0)
	add(defuse, "Crypto.legacyDecrypt", listed("AES", "encryption").sizedAs(128).in("cbc"), "", 0)
	add(defuse, "Key.createNewRandomKey KeyProtectedByPassword.createRandomPasswordProtectedKey", listed("AES", "key_generation").sizedAs(256), "", 0)
	add(defuse, "Key.loadFromAsciiSafeString KeyProtectedByPassword.loadFromAsciiSafeString", listed("AES", engine.KeyLoading).sizedAs(256), "", 0)
}

// addPHPTokens adds the libraries for signed tokens, SAML and web push.
func addPHPTokens(add func(library, names string, rule sourceRule, read string, place int), class func(library, names string, rule sourceRule)) {
	reads, signs, encrypts := byKey(engine.KeyLoading), byKey("signature"), byKey("encryption")
	add(phpTokens+"jwt.", "decode", signs, "decode", 2)
	add(phpTokens+"jwk.", "parseKeySet parseKey", reads, "", 0)
	class(phpTokens, "CachedKeySet", reads)
	add(phpSigners, "Key.InMemory.plainText Key.InMemory.base64Encoded Key.InMemory.file Key.LocalFileReference.file", reads.holding(), "", 0)
	class(phpSigners, "Key", reads.holding())
	class("lcobucci.jwt.validation.constraint.", "SignedWith", signs)

	// web-token has a class for each method.
	const jose = "jose.component."
	add(jose+"keymanagement.jwkfactory.", "createRSAKey", cRSAKey, "size", 0)
	add(jose+"keymanagement.jwkfactory.", "createECKey createOKPKey", cCurveKey, "curve", 0)
	add(jose+"keymanagement.jwkfactory.", "createOctKey", chosen("key_generation"), "", 0)
	add(jose+"keymanagement.jwkfactory.", "createFromKeyFile createFromKey createFromCertificate createFromCertificateFile createFromPKCS12CertificateFile createFromX5C "+
		"createFromX509Resource createFromSecret createFromJsonObject createFromValues", reads, "", 0)
	add(jose+"core.", "JWK.createFromJson JWKSet.createFromJson JWKSet.createFromKeyData", reads, "", 0)
	class(jose+"signature.", "JWSBuilder JWSVerifier", signs)
	class(jose+"encryption.", "JWEBuilder JWEDecrypter", encrypts)
	for name, method := range map[string]string{
		"RS256": "RS256", "RS384": "RS384", "RS512": "RS512", "PS256": "PS256", "PS384": "PS384", "PS512": "PS512", "ES256": "ES256", "ES384": "ES384", "ES512": "ES512",
		"ES256K": "ES256K", "EdDSA": "EdDSA", "HS256": "HS256", "HS384": "HS384", "HS512": "HS512",
	} {
		if rules, known := joseMethod(method); known {
			class(jose+"signature.algorithm.", name, rules[0])
		}
	}
	for name, method := range map[string]string{
		"RSA15": "RSA1_5", "RSAOAEP": "RSA-OAEP", "RSAOAEP256": "RSA-OAEP-256", "ECDHES": "ECDH-ES", "ECDHESA128KW": "ECDH-ES+A128KW", "ECDHESA192KW": "ECDH-ES+A192KW",
		"ECDHESA256KW": "ECDH-ES+A256KW", "A128KW": "A128KW", "A192KW": "A192KW", "A256KW": "A256KW",
	} {
		if rules, known := joseMethod(method); known {
			class(jose+"encryption.algorithm.keyencryption.", name, rules[0])
		}
	}
	for _, name := range strings.Fields("A128GCM A192GCM A256GCM A128CBC-HS256 A192CBC-HS384 A256CBC-HS512") {
		if rules, known := joseMethod(name); known {
			class(jose+"encryption.algorithm.contentencryption.", strings.ReplaceAll(name, "-", ""), rules[0])
		}
	}

	add("new robrichards.xmlseclibs.", "XMLSecurityKey", byKey("unknown"), "xml", 0)
	class("robrichards.xmlseclibs.", "XMLSecurityDSig", signs)
	class("robrichards.xmlseclibs.", "XMLSecEnc", encrypts)
	class("onelogin.saml2.", "Auth Response LogoutRequest LogoutResponse", signs)
	class("", "OneLogin_Saml2_Auth OneLogin_Saml2_Response", signs)
	add("onelogin.saml2.utils.", "validateSign validateBinarySign addSign", signs, "", 0)
	class("league.oauth2.server.", "CryptKey", reads)
	class(jose+"core.", "JWK JWKSet", reads)
	add("jose.easy.", "Build.jws Load.jws", signs, "", 0)
	add("jose.easy.", "Build.jwe Load.jwe", encrypts, "", 0)
	for _, library := range []string{"tymon.", "phpopensourcesaver."} { // A setting says the method.
		add(library+"jwtauth.facades.jwtauth.", "fromUser fromSubject attempt parseToken encode decode", chosen("signature"), "", 0)
	}
	add("reallysimplejwt.token.", "create customPayload validate", listed("HMAC-SHA-256", "mac"), "", 0)
	add("minishlink.webpush.vapid.", "createVapidKeys", makesOn("p-256"), "", 0)
	add("minishlink.webpush.vapid.", "getVapidHeaders", signsOn("p-256"), "", 0)
	class("minishlink.webpush.", "WebPush", usedOn("p-256"))
	class(phpAmazon+"signature.", "S3SignatureV4", phpAmazonSigns)
	class(phpAmazon+"cloudfront.", "UrlSigner CookieSigner Signer", signs)
}

// phpRoots are the first words of the names of these libraries. What use
// imports from another one says nothing here.
var phpRoots = func() map[string]bool {
	roots := map[string]bool{}
	for name := range phpCalls {
		if root, _, long := strings.Cut(strings.TrimPrefix(name, "new "), "."); long {
			roots[root] = true
		}
	}
	return roots
}()

// phpWholeRules reads the arguments of the calls above.
func (s *boundSource) phpWholeRules(known cCall, arguments []sourceArgument, value sourceArgument, given bool) []sourceRule {
	rule, text := known.rule, value.text
	place := func(at int) string {
		if at < len(arguments) && arguments[at].name == "" {
			return arguments[at].text
		}
		return ""
	}
	switch known.read {
	case "scheme": // fsockopen("ssl://example.com", 443)
		scheme, _, found := strings.Cut(text, "://")
		if !found || !value.quoted || !strings.HasPrefix(scheme, "ssl") && !strings.HasPrefix(scheme, "tls") {
			return nil
		}
	case "context": // stream_context_create(['ssl' => [...]])
		options, read := s.phpOptions(value.start)
		if _, secure := options["ssl"]; !given || !read || !secure {
			return nil
		}
	case "secure": // new Swift_SmtpTransport($host, 465, 'ssl')
		if secure := strings.ToLower(text); secure != "ssl" && secure != "tls" {
			return nil
		}
	case "mhash":
		name := strings.TrimPrefix(text, "MHASH_")
		if len(arguments) > 2 {
			return cCall{rule: cMAC, read: "hash"}.rules("", []sourceArgument{{text: name, quoted: true, plain: name != text}})
		}
		return cCall{read: "hash"}.rules("", []sourceArgument{{text: name, quoted: true, plain: name != text}})
	case "mcrypt": // mcrypt_encrypt(MCRYPT_RIJNDAEL_128, $key, $data, MCRYPT_MODE_CBC, $iv)
		cipher := strings.ToUpper(strings.ReplaceAll(strings.TrimPrefix(place(0), "MCRYPT_"), "-", "_"))
		mode := strings.ToLower(strings.TrimPrefix(text, "MCRYPT_MODE_"))
		switch mode {
		case "cbc", "ecb", "cfb", "ofb", "ctr":
		case "ncfb", "nofb":
			mode = mode[1:]
		default:
			mode = ""
		}
		switch cipher {
		case "RIJNDAEL_128":
			return []sourceRule{listed("AES", "encryption").in(mode)}
		case "RIJNDAEL_192", "RIJNDAEL_256", "LOKI97", "GOST", "SAFERPLUS", "XTEA", "CAST_256": // The number is the size of a block, so it is not AES.
			return []sourceRule{otherName("encryption")}
		case "TWOFISH", "SERPENT":
			return []sourceRule{listed(cipher[:1]+strings.ToLower(cipher[1:]), "encryption").in(mode)}
		}
		if name := map[string]string{"DES": "DES", "3DES": "3DES", "TRIPLEDES": "3DES", "BLOWFISH": "Blowfish", "ARCFOUR": "RC4", "RC2": "RC2", "CAST_128": "CAST5"}[cipher]; name != "" {
			return []sourceRule{weakCipher(name)}
		}
	case "decode": // JWT::decode($text, $keys). A new Key(...) or a list of names in the call says the method.
		if given { // Older versions have a list of names here.
			var rules []sourceRule
			for _, name := range s.phpNames(value.start) {
				rules = append(rules, phpToken(name)...)
			}
			return rules
		}
		if !strings.HasPrefix(place(1), "$") {
			return nil
		}
	case "otp": // The hash of a MAC, which has an old one when it is left out.
		if given && value.plain && value.quoted {
			return cCall{rule: cMAC, read: "hash"}.rules("", []sourceArgument{value})
		} else if given || slices.ContainsFunc(arguments, func(one sourceArgument) bool { return s.text[one.start] == '.' }) {
			return []sourceRule{listed("HMAC", "mac")}
		}
	case "named":
		return []sourceRule{rule.curved(text)}
	case "keccak":
		if text == "256" || text == "512" {
			rule.algorithm += "-" + text
		}
	case "xml": // new XMLSecurityKey(XMLSecurityKey::RSA_SHA256, ['type' => 'private'])
		name := text[strings.LastIndexByte(text, '.')+1:]
		switch {
		case strings.HasPrefix(name, "RSA_SHA"):
			rules := []sourceRule{cRSASigns.padded(paddingPKCS1)}
			if name == "RSA_SHA1" {
				rules = append(rules, atRisk("SHA-1", "", "signature", jsLegacyHash))
			}
			return rules
		case strings.HasPrefix(name, "RSA_OAEP"):
			return []sourceRule{cRSAEncrypts.padded(paddingOAEP)}
		case name == "RSA_1_5":
			return []sourceRule{cRSAEncrypts.padded(paddingPKCS1)}
		case name == "HMAC_SHA1":
			return []sourceRule{atRisk("SHA-1", "", "mac", jsLegacyHash)}
		case name == "TRIPLEDES_CBC":
			return []sourceRule{weakCipher("3DES")}
		case strings.HasPrefix(name, "AES"):
			return cipherShown(strings.Replace(name, "AES", "AES_", 1))
		}
	}
	return []sourceRule{rule}
}

// phpNames are the texts in a list such as ['RS256', 'ES256'].
func (s *boundSource) phpNames(position int) (names []string) {
	c := s.lookahead(position)
	defer func() { s.read += uint(argumentBytes - c.left) }()
	if first := c.next(); first.kind == wordToken && strings.EqualFold(c.word(first), "array") {
		if !c.accept('(') {
			return nil
		}
	} else if first.kind != '[' {
		return nil
	}
	for c.peek().kind == stringToken {
		name, _ := c.literal(c.next())
		if names = append(names, name); !c.accept(',') {
			break
		}
	}
	return names
}
