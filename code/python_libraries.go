// SPDX-License-Identifier: Apache-2.0

package code

import (
	"slices"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

// passwordNames are the methods for passwords of passlib that we know, with
// what each of them is.
var passwordNames = func() map[string]sourceRule {
	names := map[string]sourceRule{}
	for list, rule := range map[string]sourceRule{
		"argon2": listed("Argon2", "key_derivation"), "bcrypt bcrypt_sha256 django_bcrypt": listed("bcrypt", "key_derivation"),
		"scrypt": listed("scrypt", "key_derivation"), "pbkdf2_sha256 pbkdf2_sha512 pbkdf2_sha1 django_pbkdf2_sha256": listed("PBKDF2", "key_derivation"),
		"sha256_crypt": listed("SHA-256", "key_derivation"), "sha512_crypt": listed("SHA-512", "key_derivation"),
		"md5_crypt apr_md5_crypt hex_md5 ldap_md5 ldap_salted_md5 django_salted_md5": hashRule("MD5"),
		"hex_sha1 ldap_sha1 ldap_salted_sha1 sha1_crypt django_salted_sha1":          hashRule("SHA-1"),
		"hex_md4 nthash": hashRule("MD4"), "des_crypt bsdi_crypt": weakCipher("DES"),
		// The other names of its registry whose method is certain.
		"django_argon2": listed("Argon2", "key_derivation"), "django_bcrypt_sha256 ldap_bcrypt": listed("bcrypt", "key_derivation"),
		"django_pbkdf2_sha1 ldap_pbkdf2_sha1 ldap_pbkdf2_sha256 ldap_pbkdf2_sha512 atlassian_pbkdf2_sha1 cta_pbkdf2_sha1 dlitz_pbkdf2_sha1 grub_pbkdf2_sha512": listed("PBKDF2", "key_derivation"),
		"hex_sha256 ldap_salted_sha256 ldap_sha256_crypt": listed("SHA-256", "key_derivation"), "hex_sha512 ldap_salted_sha512 ldap_sha512_crypt": listed("SHA-512", "key_derivation"),
		"ldap_md5_crypt ldap_hex_md5 postgres_md5 htdigest sun_md5_crypt": hashRule("MD5"), "ldap_hex_sha1 ldap_sha1_crypt mysql41 mssql2000 mssql2005 oracle11": hashRule("SHA-1"),
		"django_des_crypt ldap_des_crypt ldap_bsdi_crypt bigcrypt crypt16 lmhash": weakCipher("DES"),
	} {
		for _, name := range strings.Fields(list) {
			names[name] = rule
		}
	}
	return names
}()

// addPythonLibraries adds libraries for passwords, SSH, certificates and
// tokens. The names are those of their own documentation, 23 December 2026.
func addPythonLibraries(calls map[string]sourceRule, add func(module, names string, rule sourceRule)) {
	derives := func(algorithm string) sourceRule { return listed(algorithm, "key_derivation") }
	reads, signs := byKey(engine.KeyLoading), byKey("signature")

	add("argon2.", "PasswordHasher PasswordHasher.from_parameters low_level.hash_secret low_level.hash_secret_raw low_level.verify_secret", derives("Argon2"))
	add("argon2.", "hash_password hash_password_raw verify_password", derives("Argon2i"))
	for name, rule := range passwordNames {
		add("passlib.hash."+name+".", "hash verify encrypt using", rule)
	}
	add("passlib.context.", "CryptContext", chosen("key_derivation"))
	for name, rule := range sodiumCalls {
		add("nacl.bindings.", "crypto_"+name, rule)
	}
	add("nacl.pwhash.", "argon2id.kdf argon2id.str argon2id.verify", derives("Argon2id"))
	add("nacl.pwhash.", "argon2i.kdf argon2i.str argon2i.verify", derives("Argon2i"))
	add("nacl.pwhash.", "str verify", derives("Argon2"))
	add("nacl.pwhash.", "scrypt.kdf scrypt.str scrypt.verify kdf_scryptsalsa208sha256 scryptsalsa208sha256_str", derives("scrypt"))

	ssh := listed("SSH", "key_establishment")
	add("paramiko.", "SSHClient Transport client.SSHClient transport.Transport", ssh)
	add("asyncssh.", "connect listen create_connection create_server SSHClientConnection", ssh)
	add("asyncssh.", "read_private_key import_private_key read_public_key import_public_key", reads)
	add("asyncssh.", "generate_private_key", chosen("key_generation"))
	add("fabric.", "Connection", ssh)

	add("cryptography.x509.", "load_pem_x509_certificate load_pem_x509_certificates load_der_x509_certificate "+
		"load_pem_x509_csr load_der_x509_csr", reads)
	add("cryptography.x509.", "load_pem_x509_crl load_der_x509_crl", readsRevoked)
	add("cryptography.x509.", "CertificateBuilder CertificateSigningRequestBuilder CertificateRevocationListBuilder", signs)
	add("OpenSSL.crypto.", "load_certificate load_certificate_request", reads)

	add("jwt.", "encode decode", signs)
	add("jose.jwt.", "encode decode", signs)
	add("jose.jws.", "sign verify", signs)
	add("jwcrypto.jwk.", "JWK JWK.from_pem JWK.from_json JWK.from_pyca", reads)
	add("jwcrypto.jwk.", "JWK.generate", chosen("key_generation"))
	add("jwcrypto.", "jws.JWS jwt.JWT", signs)
	add("jwcrypto.", "jwe.JWE", byKey("encryption"))
	add("fastecdsa.keys.", "gen_keypair gen_private_key", atRisk("ECC", "", "key_generation", jsKeyGeneration))
	add("fastecdsa.ecdsa.", "sign verify", atRisk("ECC", "", "signature", classicalSignature))
	add("fastecdsa.keys.", "import_key get_public_key get_public_keys_from_sig", atRisk("ECC", "", engine.KeyLoading, classicalKeyLoaded))
	add("pysftp.", "Connection", ssh)

	for _, library := range []string{"Crypto.", "Cryptodome."} {
		add(library+"Protocol.KDF.", "bcrypt bcrypt_check", derives("bcrypt"))
		add(library+"PublicKey.", "ElGamal.generate", cElGamal.making())
		add(library+"PublicKey.", "ElGamal.construct", cElGamal)
		add(library+"Hash.", "RIPEMD160.new RIPEMD.new", listed("RIPEMD-160", "hash"))
		add(library+"Hash.", "MD4.new", hashRule("MD4"))
		add(library+"Hash.", "MD2.new", hashRule("MD2"))
		add(library+"Hash.", "keccak.new", listed("Keccak", "hash"))
		add(library+"Hash.", "KMAC128.new", listed("KMAC128", "mac"))
		add(library+"Hash.", "KMAC256.new", listed("KMAC256", "mac"))
		add(library+"Cipher.", "Salsa20.new", listed("Salsa20", "encryption"))
	}
	addPythonNewer(add)
}

// pythonNamed reads the calls above that say their method in an argument.
func (s *boundSource) pythonNamed(path string, call sourceCall, arguments []sourceArgument) ([]sourceRule, bool) {
	switch path {
	case "passlib.context.CryptContext":
		// CryptContext(schemes=["argon2", "bcrypt"])
		var rules []sourceRule
		names, whole := s.textsOf(call, "schemes", 0)
		for _, name := range names {
			rule, known := passwordNames[name]
			if known && !slices.ContainsFunc(rules, func(other sourceRule) bool { return other.algorithm == rule.algorithm }) {
				rules = append(rules, rule)
			}
		}
		if len(rules) == 0 && len(names) != 0 && whole {
			return []sourceRule{otherName("key_derivation")}, true
		}
		return rules, len(rules) != 0
	case "asyncssh.generate_private_key":
		if text, plain := argument(arguments, "alg_name", 0); plain {
			if name, known := plainNames[strings.ToLower(text)]; known && name.purpose == "signature" {
				rule := atRisk(name.algorithm, name.parameter, "key_generation", jsKeyGeneration)
				if rule.bits = name.bits; rule.algorithm == "RSA" {
					size, _ := argument(arguments, "key_size", -1)
					rule.bits = keySize(size)
				}
				return []sourceRule{rule}, true
			}
		}
	case "jwcrypto.jwk.JWK":
		if slices.ContainsFunc(arguments, func(one sourceArgument) bool { return one.name == "generate" }) {
			return jwkMade(arguments, "generate"), true
		}
	case "jwcrypto.jwk.JWK.generate":
		return jwkMade(arguments, "kty"), true
	case "jwt.encode", "jwt.decode", "jwt.decode_complete", "jwt.api_jwt.encode", "jwt.api_jwt.decode", "jwt.api_jwt.decode_complete", "jose.jwt.encode", "jose.jwt.decode", "jose.jws.sign", "jose.jws.verify":
		name, place := "algorithm", 2
		if path == "jose.jws.sign" {
			place = 3 // After its headers.
		}
		if strings.Contains(path, ".decode") || strings.HasSuffix(path, "verify") {
			name = "algorithms"
		}
		if call.inText {
			return s.tokenRules(call, place, name == "algorithm"), true
		}
		given := false
		for i, one := range arguments {
			given = given || one.name == name || one.name == "" && i == place
		}
		for _, text := range s.textsIn(call) {
			if _, known := jwtMethod(text); known || strings.HasPrefix(text, "HS") && len(text) == 5 {
				return nil, true // The name is found where it stands.
			}
		}
		if !given && name == "algorithm" {
			return []sourceRule{listed("HMAC-SHA-256", "mac")}, true // What they take without another name.
		}
	}
	if rules, known := pythonNewer(path, arguments); known {
		return rules, true
	}
	return s.pythonWhole(path, call, arguments)
}

// jwkMade reads JWK.generate(kty='EC', crv='P-256') and the older form
// JWK(generate='RSA', size=2048). All arguments have names.
func jwkMade(arguments []sourceArgument, name string) []sourceRule {
	rule := atRisk("ECC", "", "key_generation", jsKeyGeneration)
	kind, _ := argument(arguments, name, -1)
	switch kind {
	case "RSA":
		rule.algorithm, rule.bits = "RSA", 2048
		if slices.ContainsFunc(arguments, func(one sourceArgument) bool { return one.name == "size" }) {
			size, _ := argument(arguments, "size", -1)
			rule.bits = keySize(size)
		}
	case "EC":
		if text, plain := argument(arguments, "crv", -1); plain {
			rule.parameter, rule.bits = pythonCurve(text)
		}
	case "OKP":
		return pythonEdwardsKey(slices.DeleteFunc(slices.Clone(arguments), func(one sourceArgument) bool { return one.name != "crv" }))
	default:
		return []sourceRule{chosen("key_generation")}
	}
	return []sourceRule{rule}
}

// textsOf gives the texts in quotes in one argument of a call, by its name or
// its place, and says if there is nothing else in it.
func (s *boundSource) textsOf(call sourceCall, name string, place int) (texts []string, whole bool) {
	c := s.lookahead(call.arguments)
	defer func() { s.read += uint(argumentBytes - c.left) }()
	whole = true
	start, inside := true, false
	for depth := 1; depth > 0; {
		if start {
			start, inside = false, place == 0
			if look := c; look.peek().kind == wordToken {
				if word := look.word(look.next()); look.accept('=') && look.peek().kind != '=' {
					c, inside = look, word == name
				}
			}
		}
		token := c.next()
		switch token.kind {
		case 0:
			return texts, false
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case ',':
			if depth == 1 {
				place--
				start = true
			}
		default:
			text, plain := c.literal(token)
			if inside && plain {
				texts = append(texts, text)
			} else if inside {
				whole = false
			}
		}
	}
	return texts, whole
}

// textsIn gives the texts in quotes in the brackets of a call.
func (s *boundSource) textsIn(call sourceCall) []string {
	c := s.lookahead(call.arguments)
	defer func() { s.read += uint(argumentBytes - c.left) }()
	var texts []string
	for depth := 1; depth > 0; {
		switch token := c.next(); token.kind {
		case 0:
			return texts
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case stringToken:
			if text, plain := c.literal(token); plain {
				texts = append(texts, text)
			}
		}
	}
	return texts
}
