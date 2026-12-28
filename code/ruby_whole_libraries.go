// SPDX-License-Identifier: Apache-2.0

package code

import (
	"slices"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

// More libraries of Ruby as a whole. The names of its own libraries are those of
// Ruby 4.0, 29 December 2026. Those of the gems were not compared with their
// source.

// rubyWholeParts are in each file that can have one of these calls.
const rubyWholeParts = " EllipticCurve Dkim ROTP AES HKDF RC4 PBKDF2 GPGME Acme JOSE JWK Paseto Branca Macaroon U2F WebAuthn Bitcoin MoneyTree Eth Keccak Blake2b Secp256k1 Schnorr " +
	"Gibberish Encrypt encrypt UnixCrypt BCryptPbkdf Argon2id devise Devise valid_password? sorcery acts_as_authentic Authlogic has_one_time_password " +
	"secure_password blind_index sgid signed_global_id presigned_ Presigner UrlSigner CookieSigner Saml XMLSecurity Xmldsig starttls start_tls " +
	"MiniSSL SSLEnable SSLEndpoint SSLSocket SSLServer Credentials token_generator key_generator generates_token_for _http_digest authenticate_by Crypt::"

// addRubyWhole adds the calls that always show the same.
func addRubyWhole(add func(classes, methods string, rule sourceRule, class string)) {
	reads, signs, encrypts := byKey(engine.KeyLoading), byKey("signature"), byKey("encryption")
	derives := func(name string) sourceRule { return listed(name, "key_derivation") }
	aes := listed("AES", "encryption")

	// Ruby's own library.
	add("OpenSSL.PKCS12", "create", chosen("encryption"), "bundle")
	add("OpenSSL.PKCS7.SignerInfo OpenSSL.PKCS7.Signer", "new", signs, "")
	add("OpenSSL.PKCS7.RecipientInfo", "new", encrypts, "")
	add("OpenSSL.Netscape.SPKI", "new", reads, "certificate")
	add("OpenSSL.Timestamp.Factory OpenSSL.Timestamp.Response OpenSSL.OCSP.Request OpenSSL.OCSP.BasicResponse", "new", sourceRule{}, "signed")
	add("OpenSSL.X509.StoreContext", "new", sourceRule{}, "store")
	add("OpenSSL.PKey.EC.Point", "new", cCurveKnown.loading(), "")
	add("Net.SSH.Gateway", "new", listed("SSH", "key_establishment"), "")
	add("Net.SSH.Multi", "start", listed("SSH", "key_establishment"), "")
	add("Net.SSH.Transport.Session", "new", listed("SSH", "key_establishment"), "")
	add("Net.SSH.KeyFactory", "load_private_key load_public_key load_data_private_key load_data_public_key", reads, "key")

	// Tokens.
	add("JWT.JWK.Set JSON.JWK JSON.JWK.Set", "new", reads, "")
	add("JSON.JWK.Set.Fetcher", "fetch", reads, "")
	add("JWT.JWK.RSA", "new import create_from", cRSASigns.loading(), "")
	add("JWT.JWK.EC", "new import create_from", cCurveSigns.loading(), "")
	add("JOSE.JWK", "from_pem from_pem_file from_map from_file from_binary from_key from_der from_der_file", reads, "")
	add("Paseto.V4.Public", "generate", cEdKey, "key")
	add("Paseto.V4.Public", "new", cEdSigns.loading(), "key")
	add("Paseto.V3.Public", "generate", makesOn("p-384"), "key")
	add("Paseto.V3.Public", "new", loadsOn("p-384"), "key")
	add("Paseto.V4.Local", "generate new", listed("XChaCha20", "encryption"), "")
	add("Paseto.V3.Local", "generate new", aes.in("ctr").sizedAs(256), "")
	add("Branca", "encode decode", listed("XChaCha20-Poly1305", "encryption"), "")
	add("Macaroon", "new", listed("HMAC-SHA-256", "mac"), "")
	add("OneLogin.RubySaml.Response OneLogin.RubySaml.Logoutresponse OneLogin.RubySaml.SloLogoutrequest", "new", signs, "")
	add("XMLSecurity.SignedDocument Xmldsig.SignedDocument", "new", signs, "")
	add("Acme.Client Acme.Client.CertificateRequest", "new", signs, "")

	// Passkeys.
	add("WebAuthn.Credential", "options_for_create", byKey("key_generation"), "")
	add("WebAuthn.Credential", "options_for_get from_create from_get", signs, "signed")
	add("WebAuthn.AuthenticatorAttestationResponse WebAuthn.AuthenticatorAssertionResponse", "new", signs, "signed")
	add("U2F.U2F", "new", signsOn("p-256"), "")
	add("EllipticCurve.Ecdsa", "sign verify", cCurveSigns, "")
	add("EllipticCurve.PrivateKey", "new", cCurveKey, "")
	add("EllipticCurve.PrivateKey EllipticCurve.PublicKey", "fromPem fromDer fromString", cCurveSigns.loading(), "")
	add("Dkim", "sign", cRSASigns.padded(paddingPKCS1), "")
	add("Dkim.SignedMail", "new", cRSASigns.padded(paddingPKCS1), "")

	// Passwords.
	add("BCryptPbkdf", "key", derives("bcrypt"), "")
	add("Argon2id.Password", "create new", derives("Argon2id"), "")
	add("Devise.Encryptor", "digest compare", derives("bcrypt"), "")
	add("Devise.TokenGenerator", "new", listed("HMAC-SHA-256", "mac"), "")
	add("Authlogic.CryptoProviders.BCrypt", "encrypt matches?", derives("bcrypt"), "")
	add("Authlogic.CryptoProviders.SCrypt", "encrypt matches?", derives("scrypt"), "")
	add("Authlogic.CryptoProviders.Sha512", "encrypt matches?", listed("SHA-512", "hash"), "")
	add("Authlogic.CryptoProviders.Sha1", "encrypt matches?", hashRule("SHA-1"), "")
	add("Authlogic.CryptoProviders.MD5", "encrypt matches?", hashRule("MD5"), "")
	add("UnixCrypt", "valid?", chosen("key_derivation"), "")
	add("UnixCrypt.SHA512", "build", derives("SHA-512"), "")
	add("UnixCrypt.SHA256", "build", derives("SHA-256"), "")
	add("UnixCrypt.DES", "build", weakCipher("DES"), "")
	add("UnixCrypt.MD5", "build", hashRule("MD5"), "")
	add("RbNaCl.PasswordHash.SCrypt", "new", derives("scrypt"), "")
	add("RbNaCl.PasswordHash.Argon2", "new", derives("Argon2"), "")
	add("PBKDF2", "new", derives("PBKDF2"), "")

	// Encryption for records, files and texts.
	add("ActiveSupport.EncryptedFile ActiveSupport.EncryptedConfiguration", "new", aes.in("gcm").sizedAs(128), "")
	add("ActiveRecord.Encryption.Encryptor ActiveRecord.Encryption.Cipher.Aes256Gcm", "new", aes.in("gcm").sizedAs(256), "")
	add("ActiveRecord.Encryption.DerivedSecretKeyProvider", "new", derives("PBKDF2"), "")
	add("ActiveSupport.Digest", "hexdigest", chosen("hash"), "")
	add("Lockbox", "generate_key", chosen("key_generation"), "")
	add("Lockbox", "generate_key_pair", cX25519Key, "")
	add("SymmetricEncryption", "encrypt decrypt", chosen("encryption"), "")
	add("SymmetricEncryption.Reader SymmetricEncryption.Writer", "open", chosen("encryption"), "")
	add("AES", "encrypt decrypt", aes, "")
	add("Gibberish.AES", "new", aes.sizedAs(256), "")
	add("Gibberish.RSA", "new", cRSA.loading(), "")
	add("Gibberish", "MD5", hashRule("MD5"), "")
	add("Gibberish", "SHA1", hashRule("SHA-1"), "")
	add("Gibberish", "SHA256", listed("SHA-256", "hash"), "")
	add("Gibberish", "SHA512", listed("SHA-512", "hash"), "")
	add("Gibberish", "HMAC256", listed("HMAC-SHA-256", "mac"), "")
	add("Crypt.Blowfish", "new", weakCipher("Blowfish"), "")
	add("Crypt.Rijndael", "new", aes, "")
	add("RC4", "new", weakCipher("RC4"), "")
	add("Blake2b", "hex bytes", listed("BLAKE2b", "hash"), "")
	add("Digest.Keccak", "new digest hexdigest", listed("Keccak", "hash"), "")

	// OpenPGP.
	add("GPGME.Crypto GPGME.Ctx", "new", sourceRule{}, "gpg")
	add("GPGME", "encrypt decrypt", encrypts, "")
	add("GPGME", "sign verify clearsign detach_sign", signs, "")
	add("GPGME.Key", "import", reads, "")

	// Wallets.
	add("Bitcoin.Key", "generate", makesOn("secp256k1"), "key")
	add("Bitcoin.Key", "new from_wif from_base58", loadsOn("secp256k1"), "key")
	add("Bitcoin", "generate_key", makesOn("secp256k1"), "")
	add("Bitcoin", "sign_data verify_signature", signsOn("secp256k1"), "")
	add("MoneyTree.Master", "new", usedOn("secp256k1"), "")
	add("MoneyTree.Node", "from_bip32", loadsOn("secp256k1"), "")
	add("Eth.Key", "decrypt", loadsOn("secp256k1"), "key")
	add("Eth.Signature", "recover personal_recover verify", signsOn("secp256k1"), "")
	add("Eth.Util", "keccak256", listed("Keccak-256", "hash"), "")
	add("Secp256k1.PrivateKey Secp256k1.PublicKey", "new from_data", loadsOn("secp256k1"), "")
	add("Secp256k1.Context", "new create", usedOn("secp256k1"), "")
	add("Schnorr", "sign valid_sig?", signsOn("secp256k1"), "")

	// TLS, and the requests to Amazon's services.
	add("Puma.MiniSSL.Context GRPC.Core.ChannelCredentials GRPC.Core.ServerCredentials Async.IO.SSLEndpoint IO.Endpoint.SSLEndpoint Celluloid.IO.SSLSocket Celluloid.IO.SSLServer",
		"new", connectsTLS, "")
	add("Async.IO.Endpoint", "ssl", connectsTLS, "")
	add("Aws.S3.Presigner", "new", listed("HMAC-SHA-256", "mac"), "")
	add("Aws.S3.Encryption.Client Aws.S3.EncryptionV2.Client", "new", chosen("encryption"), "")
	add("Aws.CloudFront.UrlSigner Aws.CloudFront.CookieSigner", "new", signs, "")
}

// rubySteps are the steps of what the calls above made.
var rubySteps = map[string]sourceRule{
	"signed.create_timestamp": byKey("signature"), "signed.sign": byKey("signature"), "signed.verify": byKey("signature"),
	"gpg.sign": byKey("signature"), "gpg.verify": byKey("signature"), "gpg.clearsign": byKey("signature"), "gpg.detach_sign": byKey("signature"),
	"gpg.encrypt": byKey("encryption"), "gpg.decrypt": byKey("encryption"), "gpg.genkey": byKey("key_generation"), "gpg.generate_key": byKey("key_generation"),
	"gpg.import": byKey(engine.KeyLoading), "gpg.import_keys": byKey(engine.KeyLoading),
	"message.add_signer": byKey("signature"), "message.add_recipient": byKey("encryption"),
}

// wholeCall is a call whose arguments say more. It is false for any other.
func (r *rubyReader) wholeCall(path, name string, list []chainArgument, start int) (chainValue, bool) {
	made := chainValue{start: start}
	first, given := argumentAt(list, 0)
	usual := func(value chainValue, given bool, hash string) chainValue {
		if given {
			return value
		}
		return chainValue{sort: textValue, text: hash}
	}
	secure := func(names ...string) bool {
		value, given := argumentAt(optionsAt(list, 1), -1, names...)
		return given && value.sort != nilValue && value.text != "false"
	}
	switch path + "." + name {
	case "ROTP.TOTP.new", "ROTP.HOTP.new":
		digest, known := argumentAt(list, -1, "digest")
		if _, options := argumentAt(list, 1); options && !known {
			r.mac(chainValue{sort: unknownValue}, start) // ROTP::TOTP.new(secret, options)
			break
		}
		r.mac(usual(digest, known, "SHA1"), start)
	case "Digest.HMAC.new":
		digest, _ := argumentAt(list, 1)
		r.mac(digest, start)
	case "Digest.HMAC.digest", "Digest.HMAC.hexdigest":
		digest, _ := argumentAt(list, 2)
		r.mac(digest, start)
	case "HKDF.new":
		digest, known := argumentAt(list, -1, "algorithm")
		r.derives("HKDF", usual(digest, known, "SHA256"), start)
	case "OpenSSL.OCSP.CertificateId.new":
		if len(list) < 2 {
			return made, true // Read from its bytes.
		}
		if _, known := argumentAt(list, 2); !known {
			r.add(start, hashRule("SHA-1")) // Any other one has its own finding.
		}
	case "JOSE.JWK.generate_key":
		if first.sort != listValue || len(first.items) == 0 {
			r.shows(path, start, byKey("key_generation"))
			break
		}
		kind, more := first.items[0].value.last(), chainValue{}
		if len(first.items) > 1 {
			more = first.items[1].value
		}
		switch rules := cKey(more.last(), "key_generation"); {
		case kind == "rsa":
			r.shows(path, start, cRSAKey.sizedAs(more.number()))
		case kind == "ec" && curveText(more.last()):
			r.shows(path, start, makesOn(strings.ToLower(more.last())))
		case kind == "ec":
			r.shows(path, start, cCurveKey)
		case kind == "okp" && len(rules) == 1:
			r.shows(path, start, rules[0])
		case kind == "oct":
			r.shows(path, start, chosen("key_generation"))
		default:
			r.shows(path, start, byKey("key_generation"))
		}
	case "JOSE.JWS.sign", "JOSE.JWT.sign", "JOSE.JWK.sign", "JOSE.JWS.verify", "JOSE.JWT.verify", "JOSE.JWK.verify", "JOSE.JWS.verify_strict", "JOSE.JWT.verify_strict", "JOSE.JWK.verify_strict":
		if method, known := argumentAt(slices.Concat(list, givenPairs(list)), -1, "alg"); known {
			r.tokenMethods(path, method, start)
		} else {
			r.shows(path, start, byKey("signature"))
		}
	case "JOSE.JWE.block_encrypt", "JOSE.JWE.block_decrypt", "JOSE.JWK.block_encrypt", "JOSE.JWK.block_decrypt", "JOSE.JWT.encrypt", "JOSE.JWT.decrypt",
		"JOSE.JWK.box_encrypt", "JOSE.JWK.box_decrypt":
		r.shows(path, start, byKey("encryption"))
	case "Eth.Key.new":
		rule := makesOn("secp256k1")
		if given || len(list) != 0 {
			rule = loadsOn("secp256k1")
		}
		r.shows(path, start, rule)
		return madeObject("key", usedOn("secp256k1"), start), true
	case "Gibberish.RSA.generate_keypair", "RSA.KeyPair.generate":
		r.shows(path, start, cRSAKey.sizedAs(first.number()))
	case "SymmetricEncryption.Cipher.new":
		cipher, known := argumentAt(list, -1, "cipher_name")
		return r.cipher(usual(cipher, known, "aes-256-cbc"), start), true
	case "Encryptor.encrypt", "Encryptor.decrypt": // Others have a class of this name too.
		if _, known := argumentAt(list, -1, "key"); !known {
			return made, false
		}
		if _, known := argumentAt(list, -1, "value"); !known {
			return made, false
		}
		cipher, known := argumentAt(list, -1, "algorithm")
		return r.cipher(usual(cipher, known, "aes-256-gcm"), start), true
	case "Net.IMAP.new", "Net.FTP.new", "Net.FTP.open", "Redis.new":
		if secure("ssl") {
			r.add(start, connectsTLS)
		}
	case "Net.SMTP.start":
		if secure("tls", "starttls") {
			r.add(start, connectsTLS)
		}
	case "Net.LDAP.new", "Net.LDAP.open":
		if secure("encryption") {
			r.add(start, connectsTLS)
		}
	case "WEBrick.HTTPServer.new":
		if secure("SSLEnable") {
			r.add(start, connectsTLS)
		}
	default:
		return made, false
	}
	return made, true
}

// wholeRails is a method that these libraries give to records and to others.
func (r *rubyReader) wholeRails(owner, name string, list []chainArgument, start int) {
	bcrypt, mac := listed("bcrypt", "key_derivation"), listed("HMAC", "mac")
	first, _ := argumentAt(list, 0)
	switch name {
	case "devise":
		if owner == "" && slices.ContainsFunc(list, func(one chainArgument) bool { return one.value.symbol && one.value.text == "database_authenticatable" }) {
			r.add(start, bcrypt)
		}
	case "authenticates_with_sorcery!":
		r.add(start, bcrypt)
	case "authenticate_by":
		if _, given := argumentAt(list, -1, "password"); given {
			r.add(start, bcrypt)
		}
	case "valid_password?":
		if len(list) == 1 {
			r.add(start, chosen("key_derivation"))
		}
	case "acts_as_authentic":
		r.add(start, chosen("key_derivation"))
	case "has_one_time_password":
		rule, _ := macOf("SHA1")
		r.add(start, rule)
	case "plugin": // Of Sequel.
		switch {
		case first.symbol && first.text == "column_encryption":
			r.add(start, listed("AES", "encryption").in("gcm").sizedAs(256))
		case first.symbol && first.text == "secure_password":
			r.add(start, bcrypt)
		}
	case "blind_index":
		if _, given := argumentAt(list, -1, "algorithm"); first.symbol && given {
			r.add(start, chosen("key_derivation"))
		} else if first.symbol {
			r.add(start, listed("Argon2id", "key_derivation"))
		}
	case "encrypts_attached":
		if first.symbol {
			r.add(start, listed("AES", "encryption").in("gcm").sizedAs(256))
		}
	case "generates_token_for":
		if first.symbol {
			r.add(start, mac)
		}
	case "to_sgid", "to_sgid_param", "to_signed_global_id", "locate_signed":
		r.add(start, mac)
	case "encrypt_and_sign", "decrypt_and_verify":
		r.add(start, listed("AES", "encryption"))
	case "digest", "generate":
		if owner == "token_generator" && len(list) != 0 {
			r.add(start, listed("HMAC-SHA-256", "mac"))
		}
	case "generate_key":
		if owner == "key_generator" && len(list) != 0 {
			r.add(start, listed("PBKDF2", "key_derivation"))
		}
	case "authenticate_or_request_with_http_digest", "authenticate_with_http_digest":
		r.add(start, hashRule("MD5"))
	case "presigned_url", "presigned_post":
		if first.symbol {
			r.add(start, listed("HMAC-SHA-256", "mac"))
		}
	case "enable_starttls", "enable_starttls_auto", "enable_tls", "enable_ssl", "starttls", "start_tls":
		r.add(start, connectsTLS)
	case "ssl_bind": // In the settings of Puma.
		if owner == "" && len(list) > 1 {
			r.add(start, connectsTLS)
		}
	}
}
