// SPDX-License-Identifier: Apache-2.0

package code

import (
	"slices"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

// addScriptWhole adds the rest of the public calls of Node.js, of the browser
// and of the common packages. The names are those of their own sources and
// documentation, 29 December 2026.
func addScriptWhole(add func(place, names string, rule sourceRule)) {
	reads, signs, encrypts, ask := byKey(engine.KeyLoading), byKey("signature"), byKey("encryption"), sourceRule{}
	loadsRSA, loadsCurve := cRSASigns.loaded(), cCurveSigns.loaded()
	oldMAC := atRisk("SHA-1", "", "mac", jsLegacyHash)

	add("crypto.", "X509Certificate Certificate.exportPublicKey", reads)
	add("crypto.", "KeyObject.from", chosen(engine.KeyLoading))
	add("crypto.", "Certificate.verifySpkac", signs)
	add("crypto.", "ECDH.convertKey", ask)
	add("module:", "create-ecdh", ask)
	for _, node := range []string{"module:", "module:node:"} {
		add(node, "tls.Server tls.SecureContext https.Agent https.request https.get", connectsTLS)
		add(node, "http2.connect", ask)
	}

	addWholeForge(add)
	addScriptTokens(add)
	addWholeHashes(add)
	addScriptCookies(add)
	addScriptCertificates(add)

	// Curves. The package elliptic and the wallets have rules of their own.
	for _, module := range []string{"libsodium-wrappers", "libsodium-wrappers-sumo", "libsodium", "sodium-native", "sodium-javascript", "sodium-universal"} {
		for names, rule := range moreSodium {
			for _, name := range strings.Fields(names) {
				add("module:"+module+".crypto_", name, rule)
			}
		}
		add("module:"+module+".crypto_", "pwhash_async pwhash_str_async pwhash_str_verify_async", listed("Argon2", "key_derivation"))
	}
	add("module:tweetnacl.", "box.after box.open.after", listed("XSalsa20-Poly1305", "encryption"))
	add("module:tweetnacl.", "box.keyPair.fromSecretKey", atRisk("X25519", "", engine.KeyLoading, classicalKeyLoaded))
	const eccrypto = "module:eccrypto." // Its keys are for the curve secp256k1 alone.
	add(eccrypto, "generatePrivate", makesOn("secp256k1"))
	add(eccrypto, "getPublic getPublicCompressed", loadsOn("secp256k1"))
	add(eccrypto, "sign verify", signsOn("secp256k1"))
	add(eccrypto, "derive", agreesOn("secp256k1"))
	add(eccrypto, "encrypt decrypt", usedOn("secp256k1"))
	add("module:@stablelib/ed25519.", "generateKeyPair generateKeyPairFromSeed", cEdKey)
	add("module:@stablelib/ed25519.", "sign verify", cEdSigns)
	add("module:@stablelib/ed25519.", "extractPublicKeyFromSecretKey convertPublicKeyToX25519 convertSecretKeyToX25519", cEdSigns.loading())
	add("module:@stablelib/x25519.", "generateKeyPair generateKeyPairFromSeed", cX25519Key)
	add("module:@stablelib/x25519.", "sharedKey scalarMult scalarMultBase", cX25519Agrees)
	add("module:@stablelib/chacha20poly1305.", "ChaCha20Poly1305", listed("ChaCha20-Poly1305", "encryption"))
	const oslo = "module:@oslojs/crypto/"
	add(oslo+"ecdsa.", "decodeSEC1PublicKey decodePKIXECDSAPublicKey ECDSAPublicKey", loadsCurve)
	add(oslo+"ecdsa.", "verifyECDSASignature", cCurveSigns)
	add(oslo+"rsa.", "decodePKCS1RSAPublicKey decodePKIXRSAPublicKey RSAPublicKey", loadsRSA)
	add(oslo+"rsa.", "verifyRSASSAPKCS1v15Signature", cRSASigns.padded(paddingPKCS1))
	add(oslo+"rsa.", "verifyRSASSAPSSSignature", cRSASigns.padded(paddingPSS))
	add(oslo+"sha1.", "sha1 SHA1", hashRule("SHA-1"))
	for _, size := range []string{"224", "256", "384", "512"} {
		add(oslo+"sha2.", "sha"+size+" SHA"+size, listed("SHA-"+size, "hash"))
	}
	add(oslo+"hmac.", "hmac HMAC", listed("HMAC", "mac"))

	// RSA.
	for _, module := range []string{"module:ursa.", "module:ursa-optional."} {
		add(module, "generatePrivateKey", ask)
		add(module, "createPrivateKey createPublicKey createPrivateKeyFromComponents createPublicKeyFromComponents coerceKey coercePrivateKey coercePublicKey", loadsRSA)
		add(module, "createSigner createVerifier", cRSASigns)
	}

	add("module:ed25519.", "MakeKeypair", cEdKey)
	add("module:ed25519.", "Sign Verify", cEdSigns)
	add("module:curve25519-js.", "generateKeyPair", cX25519Key)
	add("module:curve25519-js.", "sharedKey", cX25519Agrees)
	add("module:curve25519-js.", "sign signMessage verify openMessage", signsOn("curve25519"))
	add("module:ed2curve.", "convertKeyPair convertPublicKey convertSecretKey", atRisk("X25519", "", engine.KeyLoading, classicalKeyLoaded))
	// The wallets of Bitcoin.
	for _, module := range []string{"module:ecpair.", "module:bitcoinjs-lib.ECPair."} {
		add(module, "makeRandom", makesOn("secp256k1"))
		add(module, "fromPrivateKey fromPublicKey fromWIF", loadsOn("secp256k1"))
	}
	for _, module := range []string{"module:bip32.", "module:bitcoinjs-lib.bip32."} {
		add(module, "fromSeed fromBase58 fromPrivateKey fromPublicKey", loadsOn("secp256k1"))
	}

	// SSH.
	ssh := listed("SSH", "key_establishment")
	add("module:", "node-ssh ssh2-promise simple-ssh tunnel-ssh tunnel-ssh.createTunnel ssh2.createServer", ssh)
	add("module:sshpk.", "parseKey parsePrivateKey parseCertificate", reads)
	add("module:sshpk.", "createCertificate createSelfSignedCertificate", signs)
	add("module:sshpk.", "generatePrivateKey", ask)

	// Passkeys.
	add("module:navigator.credentials.", "create get", ask)
	add("module:@github/webauthn-json.", "create", chosen("key_generation"))
	add("module:@github/webauthn-json.", "get", signs)
	add("module:@simplewebauthn/browser.", "startRegistration", chosen("key_generation"))
	add("module:@simplewebauthn/browser.", "startAuthentication", signs)
	add("module:@simplewebauthn/server.", "generateRegistrationOptions", ask)
	add("module:@simplewebauthn/server.", "verifyRegistrationResponse verifyAuthenticationResponse", signs)
	add("module:fido2-lib.", "Fido2Lib", ask)
	add("module:@passwordless-id/webauthn.", "client.register", chosen("key_generation"))
	add("module:@passwordless-id/webauthn.", "client.authenticate server.verifyRegistration server.verifyAuthentication", signs)

	// OpenPGP, and the double ratchet of Matrix.
	add("module:openpgp.", "decryptKey encryptKey encryptSessionKey decryptSessionKeys", encrypts)
	add("module:openpgp.", "generateSessionKey", chosen("key_generation"))
	add("module:openpgp.", "reformatKey revokeKey", signs)
	add("module:openpgp.", "key.read key.readArmored", reads)
	add("module:openpgp.", "key.generate", chosen("key_generation"))
	for _, module := range []string{"module:olm.", "module:@matrix-org/olm."} {
		add(module, "Account OutboundGroupSession", ask)
		add(module, "Session PkEncryption PkDecryption SAS", cX25519Agrees)
		add(module, "InboundGroupSession PkSigning", cEdSigns)
	}

	// Bun and Deno.
	add("module:bun.", "password.hash password.hashSync password.verify password.verifySync CryptoHasher CryptoHasher.hash", ask)
	for name, rule := range map[string]sourceRule{
		"MD4": hashRule("MD4"), "MD5": hashRule("MD5"), "SHA1": hashRule("SHA-1"), "SHA224": listed("SHA-224", "hash"), "SHA256": listed("SHA-256", "hash"),
		"SHA384": listed("SHA-384", "hash"), "SHA512": listed("SHA-512", "hash"), "SHA512_256": listed("SHA-512/256", "hash"),
	} {
		add("module:bun.", name+" "+name+".hash", rule)
	}
	add("module:bun.", "sha", listed("SHA-512/256", "hash"))
	add("module:deno.", "connectTls listenTls startTls", connectsTLS)

	// Codes for a second login step.
	add("module:notp.", "totp.gen totp.verify hotp.gen hotp.verify", oldMAC)
	add("module:node-2fa.", "generateToken verifyToken", oldMAC)
	add("module:", "totp-generator totp-generator.TOTP.generate", ask)
}

// addWholeForge adds the rest of node-forge. It signs certificates and
// messages with RSA alone.
func addWholeForge(add func(place, names string, rule sourceRule)) {
	const forge = "module:node-forge."
	signsRSA, loadsRSA := cRSASigns.padded(paddingPKCS1), cRSASigns.loaded()
	aes := listed("AES", "encryption")
	add(forge, "pki.createCertificate pki.createCertificationRequest pki.verifyCertificateChain pkcs7.createSignedData", signsRSA)
	add(forge, "pki.rsa.encrypt pki.rsa.decrypt rsa.encrypt rsa.decrypt", cRSA)
	add(forge, "pki.rsa.createKeyPairGenerationState rsa.createKeyPairGenerationState", sourceRule{})
	add(forge, "pki.setRsaPrivateKey pki.rsa.setPublicKey pki.rsa.setPrivateKey rsa.setPublicKey rsa.setPrivateKey", loadsRSA)
	add(forge, "pki.createCaStore", byKey(engine.KeyLoading))
	add(forge, "pki.encryptRsaPrivateKey pki.encryptPrivateKeyInfo pkcs12.toPkcs12Asn1", sourceRule{})
	add(forge, "pki.getPublicKeyFingerprint ssh.getPublicKeyFingerprint", sourceRule{})
	for _, place := range []string{"ed25519.", "pki.ed25519."} {
		add(forge+place, "privateKeyFromAsn1 publicKeyFromAsn1 publicKeyFromPrivateKey", cEdSigns.loaded())
	}
	for name, rule := range map[string]sourceRule{
		"md5": hashRule("MD5"), "sha1": hashRule("SHA-1"), "sha256": listed("SHA-256", "hash"), "sha384": listed("SHA-384", "hash"), "sha512": listed("SHA-512", "hash"),
	} {
		add(forge, "md.algorithms."+name+".create", rule)
		if name != "sha384" {
			add(forge, name+".create", rule)
		}
	}
	add(forge, "md.sha512.sha384.create", listed("SHA-384", "hash"))
	add(forge, "md.sha512.sha256.create", listed("SHA-512/256", "hash"))
	add(forge, "md.sha512.sha224.create", listed("SHA-512/224", "hash"))
	add(forge, "aes.startEncrypting aes.startDecrypting", aes)
	add(forge, "des.startEncrypting des.startDecrypting", weakCipher("DES"))
	add(forge, "rc2.startEncrypting rc2.startDecrypting", weakCipher("RC2"))
	add(forge, "pbkdf2", listed("PBKDF2", "key_derivation"))
	add(forge, "pkcs1.encode_rsa_oaep pkcs1.decode_rsa_oaep", cRSAEncrypts.padded(paddingOAEP))
	add(forge, "pss.create", cRSASigns.padded(paddingPSS))
	add(forge, "kem.rsa.create", cRSAEncrypts)
	add(forge, "pkcs7.createEnvelopedData pkcs7.createEncryptedData", sourceRule{})
	add(forge, "pkcs7.messageFromPem pkcs7.messageFromAsn1", byKey("unknown"))
	add(forge, "tls.createConnection tls.wrapSocket", connectsTLS)
}

// addScriptTokens adds the rest of the packages for JSON Web Tokens.
func addScriptTokens(add func(place, names string, rule sourceRule)) {
	reads, signs, ask := byKey(engine.KeyLoading), byKey("signature"), sourceRule{}
	add("module:jose.", "calculateJwkThumbprintUri", ask)
	add("module:jose.", "EmbeddedJWK", reads)
	// The first two versions of jose, and node-jose.
	add("module:jose.", "JWK.asKey JWKS.asKeyStore", reads)
	add("module:jose.", "JWK.generate JWK.generateSync", ask)
	add("module:jose.", "JWT.sign JWT.verify JWS.sign JWS.verify JWS.sign.flattened JWS.sign.general", signs)
	add("module:jose.", "JWE.encrypt JWE.decrypt JWE.encrypt.flattened JWE.encrypt.general", byKey("encryption"))
	add("module:node-jose.", "JWK.createKey", ask)
	add("module:node-jose.", "JWK.asKey JWK.asKeyStore", reads)
	add("module:node-jose.", "JWS.createSign JWS.createVerify", signs)
	add("module:node-jose.", "JWE.createEncrypt JWE.createDecrypt", byKey("encryption"))

	add("module:", "jws.sign jws.verify jws.createSign jws.createVerify fast-jwt.createSigner fast-jwt.createVerifier passport-jwt.Strategy "+
		"express-jwt express-jwt.expressjwt koa-jwt @nestjs/jwt.JwtService @nestjs/jwt.JwtModule.register jwt-simple.decode djwt.create djwt.verify", ask)
	add("module:", "jwa jwt-simple.encode njwt.create njwt.verify hono/jwt.sign hono/jwt.verify hono/jwt.jwt", ask)
	add("module:", "jwks-rsa jwks-rsa.JwksClient jwks-rsa.expressJwtSecret jwks-rsa.passportJwtSecret jwks-rsa.koaJwtSecret jwks-rsa.hapiJwt2Key jwks-rsa.hapiJwt2KeyAsync hono/jwt.jwk", reads)
	add("module:", "google-auth-library.JWT googleapis.google.auth.JWT", cRSASigns.padded(paddingPKCS1))
	add("module:", "oauth4webapi.generateKeyPair", ask)
	for version, rule := range map[string]sourceRule{"V1": cRSASigns.padded(paddingPSS), "V2": cEdSigns, "V3": signsOn("p-384"), "V4": cEdSigns} {
		add("module:paseto.", version+".sign "+version+".verify", rule)
		add("module:paseto.", version+".generateKey", ask)
	}
	add("module:paseto.", "V1.encrypt V1.decrypt V3.encrypt V3.decrypt", listed("AES", "encryption").in("ctr").sizedAs(256))
	add("module:paseto.", "V2.encrypt V2.decrypt", listed("XChaCha20-Poly1305", "encryption"))
}

// addScriptCookies adds packages that sign or lock cookies and passwords.
func addScriptCookies(add func(place, names string, rule sourceRule)) {
	derives := func(algorithm string) sourceRule { return listed(algorithm, "key_derivation") }
	signed := listed("HMAC-SHA-256", "mac")
	add("module:cookie-signature.", "sign unsign", signed)
	add("module:", "express-session cookie-parser cookie-session keygrip", sourceRule{})
	add("module:iron-session.", "getIronSession sealData unsealData", chosen("encryption"))
	add("module:iron-webcrypto.", "seal unseal", chosen("encryption"))
	add("module:", "@hapi/iron.seal @hapi/iron.unseal iron.seal iron.unseal", sourceRule{})

	add("module:", "bcrypt-nodejs.hash bcrypt-nodejs.hashSync bcrypt-nodejs.compare bcrypt-nodejs.compareSync "+
		"bcrypt-ts.hash bcrypt-ts.hashSync bcrypt-ts.compare bcrypt-ts.compareSync", derives("bcrypt"))
	add("module:argon2-browser.", "hash verify", derives("Argon2"))
	add("module:", "scrypt-js scrypt-js.scrypt scrypt-js.syncScrypt scryptsy scryptsy.async scrypt-kdf.kdf scrypt-kdf.verify", derives("scrypt"))
	add("module:", "pbkdf2.pbkdf2 pbkdf2.pbkdf2Sync", derives("PBKDF2"))
	add("module:", "futoin-hkdf @stablelib/hkdf.HKDF", derives("HKDF"))
	add("module:password-hash.", "generate", sourceRule{})
	add("module:password-hash.", "verify", listed("HMAC", "mac"))
	add("module:", "secure-password", derives("Argon2id"))
	add("module:oauth-sign.", "hmacsign", atRisk("SHA-1", "", "mac", jsLegacyHash))
	add("module:oauth-sign.", "hmacsign256", signed)
	add("module:oauth-sign.", "rsasign", cRSASigns.padded(paddingPKCS1))
	add("module:oauth-sign.", "sign", chosen("signature"))
}

// addWholeHashes adds packages for hashes and ciphers.
func addWholeHashes(add func(place, names string, rule sourceRule)) {
	const cryptoJS = "module:crypto-js."
	add(cryptoJS, "RIPEMD160 algo.RIPEMD160.create", listed("RIPEMD-160", "hash"))
	add(cryptoJS, "HmacRIPEMD160 HmacSHA3 algo.HMAC.create", listed("HMAC", "mac"))
	add(cryptoJS, "EvpKDF algo.EvpKDF.create", chosen("key_derivation"))
	add(cryptoJS, "algo.PBKDF2.create", listed("PBKDF2", "key_derivation"))
	add(cryptoJS, "RC4Drop.encrypt RC4Drop.decrypt", weakCipher("RC4"))
	add(cryptoJS, "RabbitLegacy.encrypt RabbitLegacy.decrypt", listed("Rabbit", "encryption"))
	add(cryptoJS, "Blowfish.encrypt Blowfish.decrypt", weakCipher("Blowfish"))
	for name, rule := range map[string]sourceRule{
		"AES": listed("AES", "encryption"), "DES": weakCipher("DES"), "TripleDES": weakCipher("3DES"), "RC4": weakCipher("RC4"), "Rabbit": listed("Rabbit", "encryption"),
	} {
		add(cryptoJS, "algo."+name+".createEncryptor algo."+name+".createDecryptor", rule)
	}
	for name, rule := range map[string]sourceRule{
		"MD5": hashRule("MD5"), "SHA1": hashRule("SHA-1"), "SHA224": listed("SHA-224", "hash"), "SHA256": listed("SHA-256", "hash"),
		"SHA384": listed("SHA-384", "hash"), "SHA512": listed("SHA-512", "hash"), "SHA3": listed("Keccak", "hash"),
	} {
		add(cryptoJS, "algo."+name+".create", rule)
	}

	const sjcl = "module:sjcl."
	add(sjcl, "encrypt decrypt json.encrypt json.decrypt misc.hmac ecc.ecdsa.generateKeys ecc.elGamal.generateKeys", sourceRule{})
	add(sjcl, "misc.pbkdf2 misc.cachedPbkdf2", listed("PBKDF2", "key_derivation"))
	add(sjcl, "misc.hkdf", listed("HKDF", "key_derivation"))
	add(sjcl, "misc.scrypt", listed("scrypt", "key_derivation"))
	add(sjcl, "cipher.aes", listed("AES", "encryption"))
	for _, mode := range []string{"gcm", "ccm", "cbc", "ctr"} {
		add(sjcl, "mode."+mode+".encrypt mode."+mode+".decrypt", listed("AES", "encryption").in(mode))
	}
	for name, rule := range map[string]sourceRule{
		"sha1": hashRule("SHA-1"), "sha256": listed("SHA-256", "hash"), "sha512": listed("SHA-512", "hash"), "ripemd160": listed("RIPEMD-160", "hash"),
	} {
		add(sjcl, "hash."+name+" hash."+name+".hash", rule)
	}
	add(sjcl, "ecc.ecdsa.publicKey ecc.ecdsa.secretKey ecc.elGamal.publicKey ecc.elGamal.secretKey", cCurveSigns.loaded())

	// More of @noble.
	for names, rule := range map[string]sourceRule{
		"sha512_224": listed("SHA-512/224", "hash"), "sha512_256": listed("SHA-512/256", "hash"),
		"keccak_224": listed("Keccak-224", "hash"), "keccak_384": listed("Keccak-384", "hash"), "k12": listed("KangarooTwelve", "hash"),
		"cshake128": listed("cSHAKE128", "hash"), "cshake256": listed("cSHAKE256", "hash"), "turboshake128": listed("TurboSHAKE128", "hash"), "turboshake256": listed("TurboSHAKE256", "hash"),
		"tuplehash128 tuplehash128xof": listed("TupleHash128", "hash"), "tuplehash256 tuplehash256xof": listed("TupleHash256", "hash"),
		"parallelhash128 parallelhash128xof": listed("ParallelHash128", "hash"), "parallelhash256 parallelhash256xof": listed("ParallelHash256", "hash"),
		"kmac128 kmac128xof": listed("KMAC128", "mac"), "kmac256 kmac256xof": listed("KMAC256", "mac"),
		"blake224": listed("BLAKE-224", "hash"), "blake256": listed("BLAKE-256", "hash"), "blake384": listed("BLAKE-384", "hash"), "blake512": listed("BLAKE-512", "hash"),
		"extract expand": listed("HKDF", "key_derivation"), "argon2iAsync": listed("Argon2i", "key_derivation"), "argon2dAsync": listed("Argon2d", "key_derivation"),
	} {
		for _, name := range strings.Fields(names) {
			add(nobleHashes, name, rule)
			if rule.purpose != "key_derivation" {
				add(nobleHashes, name+".create", rule)
			}
		}
	}
	for names, rule := range map[string]sourceRule{
		"cfb": listed("AES", "encryption").in("cfb"), "chacha8 chacha12 chacha20orig": listed("ChaCha20", "encryption"),
		"salsa20": listed("Salsa20", "encryption"), "xsalsa20": listed("XSalsa20", "encryption"), "poly1305": listed("Poly1305", "mac"), "FF1 BinaryFF1": listed("AES", "encryption").as("FF1"),
	} {
		add(nobleCiphers, names, rule)
	}

	// Packages with one hash or one cipher each.
	for names, rule := range map[string]sourceRule{
		"ripemd160": listed("RIPEMD-160", "hash"), "md5.js md5-hex ts-md5.Md5 ts-md5.Md5.hashStr ts-md5.Md5.hashAsciiStr jshashes.MD5": hashRule("MD5"),
		"crypto-hash.sha1 jshashes.SHA1": hashRule("SHA-1"), "crypto-hash.sha256 sha256 sha256.x2 fast-sha256 fast-sha256.hash fast-sha256.Hash jshashes.SHA256 @stablelib/sha256.hash @stablelib/sha256.SHA256": listed("SHA-256", "hash"),
		"crypto-hash.sha384": listed("SHA-384", "hash"), "crypto-hash.sha512 jshashes.SHA512 @stablelib/sha512.hash @stablelib/sha512.SHA512": listed("SHA-512", "hash"),
		"fast-sha256.hmac fast-sha256.HMAC": listed("HMAC-SHA-256", "mac"), "@stablelib/hmac.hmac @stablelib/hmac.HMAC": listed("HMAC", "mac"),
		"fast-sha256.pbkdf2": listed("PBKDF2", "key_derivation"), "fast-sha256.hkdf": listed("HKDF", "key_derivation"),
		"blakejs.blake2b blakejs.blake2bHex blakejs.blake2bInit blake2b": listed("BLAKE2b", "hash"), "blakejs.blake2s blakejs.blake2sHex blakejs.blake2sInit": listed("BLAKE2s", "hash"),
		"blake3.hash blake3.createHash": listed("BLAKE3", "hash"), "blake3.keyedHash blake3.createKeyed": listed("BLAKE3", "mac"), "blake3.deriveKey": listed("BLAKE3", "key_derivation"), "keccak256": listed("Keccak-256", "hash"),
		"cryptr": listed("AES", "encryption").sizedAs(256), "aes-js.AES": listed("AES", "encryption"), "des.js.DES.create": weakCipher("DES"), "des.js.EDE.create": weakCipher("3DES"),
	} {
		add("module:", names, rule)
	}
	for _, mode := range []string{"cbc", "ctr", "ecb", "cfb", "ofb"} {
		add("module:aes-js.", "ModeOfOperation."+mode, listed("AES", "encryption").in(mode))
	}
	add("module:", "keccak sha3.SHA3 sha3.Keccak sha3.SHAKE jssha hasha hasha.hash hasha.hashSync hasha.hashFile hasha.hashFileSync hasha.async hasha.fromFile hasha.fromFileSync "+
		"@aws-crypto/sha256-js.Sha256 @aws-crypto/sha256-browser.Sha256", sourceRule{})
}

// addScriptCertificates adds packages for certificates and signed XML.
func addScriptCertificates(add func(place, names string, rule sourceRule)) {
	reads, signs, ask := byKey(engine.KeyLoading), byKey("signature"), sourceRule{}
	add("module:selfsigned.", "generate", ask)
	add("module:pem.", "createPrivateKey createDhparam createEcparam", ask)
	add("module:pem.", "createCSR createCertificate", signs)
	add("module:pem.", "getPublicKey readPkcs12 readCertificateInfo", reads)

	const acme = "module:acme-client."
	add(acme, "crypto.createPrivateKey crypto.createPrivateRsaKey crypto.createPrivateEcdsaKey forge.createPrivateKey", ask)
	add(acme, "Client crypto.createCsr crypto.createAlpnCertificate forge.createCsr", signs)
	add(acme, "crypto.getPublicKey crypto.readCertificateInfo crypto.readCsrDomains forge.readCertificateInfo", reads)

	const x509 = "module:@peculiar/x509."
	add(x509, "X509Certificate X509Certificates Pkcs10CertificateRequest PublicKey", reads)
	add(x509, "X509Crl", readsRevoked)
	add(x509, "X509CertificateGenerator.create X509CertificateGenerator.createSelfSigned Pkcs10CertificateRequestGenerator.create X509CrlGenerator.create X509ChainBuilder", signs)
	add(x509, "SubjectKeyIdentifierExtension.create AuthorityKeyIdentifierExtension.create", listed("SHA-1", "hash")) // It names a key and protects nothing.
	const pkijs = "module:pkijs."
	add(pkijs, "Certificate.fromBER PrivateKeyInfo PrivateKeyInfo.fromBER PublicKeyInfo PublicKeyInfo.fromBER PFX PFX.fromBER", reads)
	add(pkijs, "Certificate CertificationRequest CertificateRevocationList CertificateChainValidationEngine SignedData BasicOCSPResponse", signs)
	add(pkijs, "EnvelopedData EncryptedData", byKey("encryption"))
	add(pkijs, "RSAPublicKey RSAPrivateKey", cRSASigns.loaded())
	add(pkijs, "ECPublicKey ECPrivateKey", cCurveSigns.loaded())

	add("module:xml-crypto.", "SignedXml", ask)
	add("module:", "@node-saml/node-saml.SAML @node-saml/passport-saml.Strategy @node-saml/passport-saml.MultiSamlStrategy passport-saml.SAML passport-saml.Strategy passport-saml.MultiSamlStrategy "+
		"saml2-js.ServiceProvider saml2-js.IdentityProvider samlify.ServiceProvider samlify.IdentityProvider", signs)
	add("module:xml-encryption.", "encrypt decrypt", cRSAEncrypts) // Its keys are locked with RSA alone.

	const jsrsasign = "module:jsrsasign."
	add(jsrsasign, "KEYUTIL.getKeyFromCSRHex KEYUTIL.getKeyFromPlainPrivatePKCS8PEM KEYUTIL.getKeyFromPlainPrivatePKCS8Hex KEYUTIL.getKeyFromEncryptedPKCS8PEM "+
		"KEYUTIL.getRSAKeyFromEncryptedPKCS5PEM X509 X509.getPublicKeyFromCertHex", reads)
	add(jsrsasign, "asn1.x509.Certificate asn1.x509.X509Util.newCertPEM asn1.csr.CertificationRequest asn1.csr.CSRUtil.newCSRPEM asn1.csr.CSRUtil.verifySignature asn1.cms.SignedData", signs)
	add(jsrsasign, "crypto.ECDSA", ask)
	add(jsrsasign, "crypto.DSA", cDSASigns)
	add(jsrsasign, "crypto.Util.md5", hashRule("MD5"))
	add(jsrsasign, "crypto.Util.sha1", hashRule("SHA-1"))
	add(jsrsasign, "crypto.Util.sha256", listed("SHA-256", "hash"))
	add(jsrsasign, "crypto.Util.sha512", listed("SHA-512", "hash"))
	add(jsrsasign, "crypto.Util.ripemd160", listed("RIPEMD-160", "hash"))
	add(jsrsasign, "crypto.Util.hashString crypto.Util.hashHex", ask)
}

// optionOr reads the option of this name from an argument that is an object,
// or gives what the call takes without it. seen is false when a variable has it.
func (s *boundSource) optionOr(call sourceCall, place int, name, otherwise string) (value string, seen bool) {
	if value = s.optionAt(call, place, name, true); value != "" {
		return value, true
	}
	arguments := s.callArguments(call.arguments, true)
	if len(arguments) <= place {
		return otherwise, true
	}
	if arguments[place].text != "" || s.callSays(call, name) || s.spreads(call) {
		return "", false
	}
	return otherwise, true
}

// spreads says if a call takes in another object, as in { ...options }.
func (s *boundSource) spreads(call sourceCall) bool {
	c := s.lookahead(call.arguments)
	defer func() { s.read += uint(argumentBytes - c.left) }()
	for depth := 1; depth > 0; {
		switch c.next().kind {
		case 0:
			return true
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case '.':
			if c.accept('.') && c.accept('.') {
				return true
			}
		}
	}
	return false
}

// wholeArguments reads the calls above that say their method in an argument.
func (s *boundSource) wholeArguments(path string, call sourceCall, arguments []sourceArgument) []sourceRule {
	at := func(place int) (one sourceArgument) {
		if place < len(arguments) {
			one = arguments[place]
		}
		return one
	}
	one := func(rule sourceRule) []sourceRule { return []sourceRule{rule} }
	hash := func(name string, seen bool) []sourceRule {
		if !seen {
			return one(chosen("hash"))
		}
		return orOtherName(hashNamed(strings.ToUpper(name)), "hash")
	}
	mac := func(name string, seen bool) []sourceRule {
		if !seen {
			return one(listed("HMAC", "mac"))
		}
		return macWith(name)
	}
	// named is an argument with a name in quotes, or what the call takes without it.
	named := func(place int, otherwise string) (string, bool) {
		if len(arguments) <= place {
			return otherwise, true
		}
		return at(place).text, at(place).quoted && at(place).plain
	}
	number := func(place int) int {
		if at(place).plain {
			return keySize(at(place).text)
		}
		return 0
	}
	curveKey := func(name string) []sourceRule { return one(cCurveKey.curved(strings.ToLower(name))) }
	first := at(0)
	module, end := path, ""
	if dot := strings.IndexByte(path[strings.LastIndexByte(path, '/')+1:], '.'); dot > 0 {
		dot += strings.LastIndexByte(path, '/') + 1
		module, end = path[:dot], path[dot+1:]
	}
	switch module {
	case "module:jws", "module:fast-jwt", "module:passport-jwt", "module:express-jwt", "module:koa-jwt", "module:@nestjs/jwt":
		return s.namedToken(call, byKey("signature"), jwtCalls[end])
	case "module:djwt", "module:njwt", "module:hono/jwt", "module:jwt-simple":
		if (module == "module:njwt" || module == "module:hono/jwt") && end == "sign" || end == "create" && module == "module:njwt" || end == "encode" {
			if len(arguments) == 2 && !s.spreads(call) {
				return one(listed("HMAC-SHA-256", "mac")) // What they take without another name.
			}
		}
		return s.namedToken(call, byKey("signature"), false)
	case "module:olm", "module:@matrix-org/olm":
		if end == "Account" {
			return []sourceRule{cEdKey, cX25519Key}
		}
		return one(cEdKey)
	case "module:@hapi/iron", "module:iron":
		if at(2).text == "defaults" {
			return []sourceRule{listed("AES", "encryption").in("cbc").sizedAs(256), listed("HMAC-SHA-256", "mac")}
		}
		return one(chosen("encryption"))
	case "module:hasha":
		return hash(s.optionOr(call, 1, "algorithm", "sha512"))
	case "module:totp-generator":
		return mac(s.optionOr(call, 1, "algorithm", "sha1"))
	case "module:@aws-crypto/sha256-js", "module:@aws-crypto/sha256-browser":
		if len(arguments) != 0 {
			return one(listed("HMAC-SHA-256", "mac")) // new Sha256(secret)
		}
		return one(listed("SHA-256", "hash"))
	}
	switch path {
	case "module:paseto.V1.generateKey", "module:paseto.V2.generateKey", "module:paseto.V3.generateKey", "module:paseto.V4.generateKey":
		if !first.quoted || !first.plain || first.text != "public" {
			if first.text == "local" && path != "module:paseto.V4.generateKey" {
				return one(listed(map[bool]string{true: "XChaCha20-Poly1305", false: "AES"}[path == "module:paseto.V2.generateKey"], "key_generation").sizedAs(256))
			}
			return one(chosen("key_generation"))
		}
		return one(map[string]sourceRule{"V1": cRSAKey.sizedAs(2048), "V2": cEdKey, "V3": makesOn("p-384"), "V4": cEdKey}[path[len("module:paseto."):][:2]])
	case "module:create-ecdh":
		return one(cCurveAgrees.curved(strings.ToLower(first.text)))
	case "module:http2.connect", "module:node:http2.connect":
		if first.quoted && strings.HasPrefix(first.text, "https:") {
			return one(connectsTLS)
		}
	case "module:node-forge.pki.rsa.createKeyPairGenerationState", "module:node-forge.rsa.createKeyPairGenerationState", "module:ursa.generatePrivateKey", "module:ursa-optional.generatePrivateKey":
		return one(cRSAKey.sizedAs(number(0)))
	case "module:node-forge.pki.encryptRsaPrivateKey", "module:node-forge.pki.encryptPrivateKeyInfo", "module:node-forge.pkcs12.toPkcs12Asn1":
		options := 2 // After the key and the password.
		if strings.HasSuffix(path, "Asn1") {
			options = 3
		}
		if len(arguments) > options && (at(options).text != "" || s.callSays(call, "algorithm") || s.spreads(call)) {
			return one(chosen("encryption"))
		}
		return one(listed("AES", "encryption").in("cbc").sizedAs(128))
	case "module:node-forge.pki.getPublicKeyFingerprint", "module:node-forge.ssh.getPublicKeyFingerprint":
		if s.callSays(call, "md") {
			return nil // { md: md.sha256.create() } is found where that hash is made.
		} else if s.spreads(call) || at(1).text != "" {
			return one(chosen("hash"))
		}
		return one(hashRule(map[bool]string{true: "MD5", false: "SHA-1"}[strings.Contains(path, ".ssh.")]))
	case "module:node-forge.pkcs7.createEnvelopedData":
		return []sourceRule{cRSAEncrypts.padded(paddingPKCS1), listed("AES", "encryption").in("cbc").sizedAs(256)}
	case "module:node-forge.pkcs7.createEncryptedData":
		return one(listed("AES", "encryption").in("cbc").sizedAs(256))
	case "module:jose.calculateJwkThumbprintUri":
		return hash(named(1, "sha256"))
	case "module:jose.JWK.generate", "module:jose.JWK.generateSync", "module:node-jose.JWK.createKey": // generateSync('EC', 'P-256')
		size := at(1).text
		switch kind := strings.ToUpper(first.text); {
		case !first.quoted || !first.plain:
		case kind == "RSA":
			return one(cRSAKey.sizedAs(number(1)))
		case kind == "EC":
			return curveKey(size)
		case kind == "OKP" && (size == "Ed25519" || size == ""):
			return one(cEdKey)
		case kind == "OKP":
			return curveKey(size)
		}
		return one(chosen("key_generation"))
	case "module:jwa": // jwa('RS256')
		if rule, known := tokenMethod(first.text); known && first.quoted && first.plain {
			return one(rule)
		}
		return one(chosen("signature"))
	case "module:oauth4webapi.generateKeyPair":
		if rule, known := jwtMethod(first.text); known && first.quoted && first.plain {
			return one(rule.making())
		}
		return one(chosen("key_generation"))
	case "module:express-session":
		return one(listed("HMAC-SHA-256", "mac"))
	case "module:cookie-parser":
		if len(arguments) != 0 && first.text != "undefined" {
			return one(listed("HMAC-SHA-256", "mac"))
		}
	case "module:cookie-session":
		if s.optionAt(call, 0, "signed", false) == "false" {
			return nil
		}
		if first.text != "" || s.callSays(call, "signed") || s.callSays(call, "Keygrip") || s.spreads(call) {
			return one(listed("HMAC", "mac"))
		}
		return macWith("sha1")
	case "module:keygrip": // new Keygrip(keys, 'sha256')
		return mac(named(1, "sha1"))
	case "module:password-hash.generate":
		return mac(s.optionOr(call, 1, "algorithm", "sha1"))
	case "module:sjcl.encrypt", "module:sjcl.decrypt", "module:sjcl.json.encrypt", "module:sjcl.json.decrypt":
		if len(arguments) > 2 || strings.HasSuffix(path, "decrypt") {
			return one(listed("AES", "encryption"))
		}
		return []sourceRule{listed("AES", "encryption").in("ccm").sizedAs(128), listed("PBKDF2", "key_derivation")}
	case "module:sjcl.misc.hmac": // new sjcl.misc.hmac(key, sjcl.hash.sha256)
		if len(arguments) < 2 {
			return macWith("sha256")
		}
		return macWith(at(1).text)
	case "module:sjcl.ecc.ecdsa.generateKeys", "module:sjcl.ecc.elGamal.generateKeys":
		return curveKey("p-" + first.text)
	case "module:keccak": // createKeccakHash('keccak256')
		name := strings.ToUpper(first.text)
		if size, found := strings.CutPrefix(name, "KECCAK"); found && first.quoted && keySize(size) != 0 {
			return one(listed("Keccak-"+size, "hash"))
		}
		return hash(first.text, first.quoted && first.plain)
	case "module:sha3.SHA3", "module:sha3.Keccak", "module:sha3.SHAKE":
		size, kind := first.text, map[string]string{"SHA3": "SHA3-", "Keccak": "Keccak-", "SHAKE": "SHAKE"}[end]
		if len(arguments) == 0 {
			size = map[bool]string{true: "256", false: "512"}[end == "SHAKE"]
		} else if !first.plain || keySize(size) == 0 {
			return one(chosen("hash"))
		}
		return one(listed(kind+size, "hash"))
	case "module:jssha": // new jsSHA('SHA-512', 'TEXT', { hmacKey: { value: key, format: 'TEXT' } })
		if name := strings.ToUpper(first.text); s.callSays(call, "hmacKey") {
			return mac(name, first.quoted && first.plain)
		} else if first.quoted && strings.HasPrefix(name, "KMAC") {
			return one(listed(name, "mac"))
		} else if first.quoted && strings.HasPrefix(name, "CSHAKE") {
			return one(listed("c"+name[1:], "hash"))
		}
		return hash(first.text, first.quoted && first.plain)
	case "module:jsrsasign.crypto.Util.hashString", "module:jsrsasign.crypto.Util.hashHex":
		return hash(at(1).text, at(1).quoted && at(1).plain)
	case "module:jsrsasign.crypto.ECDSA": // new KJUR.crypto.ECDSA({ curve: 'secp256r1' })
		return one(cCurveKnown.curved(strings.ToLower(s.optionAt(call, 0, "curve", true))))
	case "module:selfsigned.generate": // generate(attributes, { keyType: 'ec', curve: 'P-256' })
		switch kind, seen := s.optionOr(call, 1, "keyType", "rsa"); {
		case !seen:
			return one(chosen("key_generation"))
		case kind == "ec":
			name, _ := s.optionOr(call, 1, "curve", "P-256")
			return curveKey(name)
		}
		return one(cRSAKey.sizedAs(keySize(s.optionAt(call, 1, "keySize", false))))
	case "module:pem.createPrivateKey", "module:acme-client.crypto.createPrivateKey", "module:acme-client.crypto.createPrivateRsaKey", "module:acme-client.forge.createPrivateKey":
		return one(cRSAKey.sizedAs(number(0)))
	case "module:pem.createDhparam":
		return one(diffieHellman(number(0)))
	case "module:pem.createEcparam":
		return curveKey(first.text)
	case "module:acme-client.crypto.createPrivateEcdsaKey":
		name, _ := named(0, "P-256")
		return curveKey(name)
	case "module:sshpk.generatePrivateKey": // generatePrivateKey('ecdsa', { curve: 'nistp384' })
		switch {
		case !first.quoted || !first.plain:
		case first.text == "ed25519":
			return one(cEdKey)
		case first.text == "ecdsa":
			name, _ := s.optionOr(call, 1, "curve", "nistp256")
			return curveKey(strings.Replace(name, "nistp", "p-", 1))
		}
		return one(chosen("key_generation"))
	case "module:xml-crypto.SignedXml":
		if name := s.optionAt(call, 0, "signatureAlgorithm", true); name != "" {
			return xmlSigns(name)
		}
		return one(byKey("signature"))
	case "module:navigator.credentials.create", "module:navigator.credentials.get":
		switch {
		case !s.callSays(call, "publicKey"):
			return nil // It can be a password.
		case strings.HasSuffix(path, ".get"):
			return one(byKey("signature"))
		}
		return s.newPasskey(call)
	case "module:@simplewebauthn/server.generateRegistrationOptions", "module:fido2-lib.Fido2Lib":
		return s.newPasskey(call)
	case "module:bun.password.hash", "module:bun.password.hashSync", "module:bun.password.verify", "module:bun.password.verifySync":
		// password.hash(text, { algorithm: 'bcrypt' }) and password.verify(text, hash)
		if strings.Contains(path, ".verify") {
			return one(chosen("key_derivation"))
		}
		name, seen := at(1).text, at(1).quoted && at(1).plain
		if !seen {
			name, seen = s.optionOr(call, 1, "algorithm", "argon2id")
		}
		for text, algorithm := range map[string]string{"bcrypt": "bcrypt", "argon2id": "Argon2id", "argon2i": "Argon2i", "argon2d": "Argon2d"} {
			if seen && name == text {
				return one(listed(algorithm, "key_derivation"))
			}
		}
		return one(chosen("key_derivation"))
	case "module:bun.CryptoHasher", "module:bun.CryptoHasher.hash":
		if end == "CryptoHasher" && len(arguments) > 1 {
			return mac(first.text, first.quoted && first.plain) // new Bun.CryptoHasher('sha256', key)
		}
		return hash(first.text, first.quoted && first.plain)
	}
	return nil
}

// newPasskey is what a call shows that asks for a new passkey.
func (s *boundSource) newPasskey(call sourceCall) []sourceRule {
	if rules := s.passkeyMethods(call); len(rules) != 0 {
		return rules
	}
	return []sourceRule{chosen("key_generation")}
}

// plainModule is the name of a package that Deno or a browser gets by its
// address, as in npm:jose@5 or https://esm.sh/jose@5.2.0.
func plainModule(module string) string {
	for _, start := range []string{"npm:", "https://esm.sh/", "https://deno.land/x/"} {
		rest, found := strings.CutPrefix(module, start)
		if !found {
			continue
		}
		scope, name := "", strings.TrimPrefix(rest, "/")
		if strings.HasPrefix(name, "@") {
			scope, name, _ = strings.Cut(name, "/")
			scope += "/"
		}
		name, _, _ = strings.Cut(name, "?")
		name, file, inside := strings.Cut(name, "/")
		name, _, _ = strings.Cut(name, "@")
		if inside && start != "https://deno.land/x/" {
			name += "/" + file
		}
		return scope + name
	}
	return module
}

// isGlobal says if a call can be one of globalRules.
func (s *boundSource) isGlobal(name, end string) bool {
	switch s.language {
	case "python":
		return len(name) != len(end) && (s.secures && end == "generate_key" || s.cookies && signedCookies[end])
	case "typescript":
		return s.wanted[end] && s.globalPath(name) != "" || s.heldToken(name, end)
	}
	return false
}

// heldToken says if a call is one on the object for tokens that NestJS or
// Fastify gives, as in this.jwtService.sign(body) or request.jwtVerify().
func (s *boundSource) heldToken(name, end string) bool {
	if !s.tokens || len(name) == len(end) {
		return false
	}
	if first, _, _ := strings.Cut(name, "."); len(s.names[first]) != 0 {
		return false
	}
	switch end {
	case "jwtSign", "jwtVerify":
		return true
	case "sign", "signAsync", "verify", "verifyAsync":
		owner := name[:len(name)-len(end)-1]
		return strings.Contains(strings.ToLower(owner[1+strings.LastIndexByte(owner, '.'):]), "jwt")
	}
	return false
}

// cryptoGlobals are the objects with calls for cryptography that a browser, Bun
// and Deno give to every script.
var cryptoGlobals = wordSet("navigator Bun Deno")

// globalPath is how the tables write a call on one of them.
func (s *boundSource) globalPath(name string) string {
	for _, whole := range []string{"window.", "globalThis.", "self."} {
		name = strings.TrimPrefix(name, whole)
	}
	first, rest, _ := strings.Cut(name, ".")
	if cryptoGlobals[first] && !s.hidden[first] {
		if path := "module:" + strings.ToLower(first) + "." + rest; scriptKnown(path) {
			return path
		}
	}
	return ""
}

// globalRules is what a call shows that needs no import, or that is certain by
// its arguments.
func (s *boundSource) globalRules(call sourceCall) ([]sourceRule, bool) {
	end := call.name[1+strings.LastIndexByte(call.name, '.'):]
	switch {
	case !s.isGlobal(call.name, end):
		return nil, false
	case s.language == "python":
		return s.heldRules(call)
	case s.heldToken(call.name, end):
		return s.namedToken(call, byKey("signature"), jwtCalls[end]), true
	}
	return s.scriptMore(s.globalPath(call.name), call, s.callArguments(call.arguments, false)), true
}

// passkeyIDs are the numbers of COSE for the methods of passkeys, without
// their sign, and the names that py_webauthn gives them.
var passkeyIDs = map[string]sourceRule{
	"7": cCurveKey.curved("p-256"), "35": cCurveKey.curved("p-384"), "36": cCurveKey.curved("p-521"), "8": cEdKey,
	"257": cRSAKey, "258": cRSAKey, "259": cRSAKey, "37": cRSAKey, "38": cRSAKey, "39": cRSAKey,
	"ECDSA_SHA_256": cCurveKey.curved("p-256"), "ECDSA_SHA_512": cCurveKey.curved("p-521"), "EDDSA": cEdKey,
	"RSASSA_PSS_SHA_256": cRSAKey, "RSASSA_PSS_SHA_384": cRSAKey, "RSASSA_PSS_SHA_512": cRSAKey,
	"RSASSA_PKCS1_v1_5_SHA_256": cRSAKey, "RSASSA_PKCS1_v1_5_SHA_384": cRSAKey, "RSASSA_PKCS1_v1_5_SHA_512": cRSAKey,
}

// passkeyLists are the options that name the methods a new passkey can have.
var passkeyLists = wordSet("pubKeyCredParams supportedAlgorithmIDs supported_pub_key_algs cryptoParams")

// passkeyMethods reads the methods that a call allows for a new passkey, as in
// create({ publicKey: { pubKeyCredParams: [{ type: 'public-key', alg: -7 }] } }).
func (s *boundSource) passkeyMethods(call sourceCall) []sourceRule {
	c := s.lookahead(call.arguments)
	defer func() { s.read += uint(argumentBytes - c.left) }()
	var rules []sourceRule
	list, minus := 0, false
	for depth := 1; depth > 0; {
		token := c.next()
		negative := minus
		minus = token.kind == '-'
		switch token.kind {
		case 0:
			return rules
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth--; depth == list {
				return rules
			}
		case wordToken:
			word := c.word(token)
			if list == 0 {
				if passkeyLists[word] && (c.accept(':') || c.accept('=')) && c.peek().kind == '[' {
					list = depth
				}
				continue
			}
			rule, known := passkeyIDs[word]
			if number := word[0] >= '0' && word[0] <= '9'; known && number == negative && !slices.Contains(rules, rule) {
				rules = append(rules, rule)
			}
		}
	}
	return rules
}
