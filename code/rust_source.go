// SPDX-License-Identifier: Apache-2.0

package code

import (
	"slices"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

const classicalCurve = "classical elliptic curve key for a signature or a key agreement in supported source syntax"

// typeMention stands for a type that is named and not called, as in
// type HmacSha1 = Hmac<Sha1>;.
const typeMention = "<type>"

// A rustType is a type, a module or a function of a Rust crate, with the
// members whose calls name a method. An empty member is the function itself.
// read says what more a call gives:
//
//	size      a key size, in the argument at place
//	keySize   a key size from KeySize::Rsa2048 in aws-lc-rs
//	dsaSize   a key size from KeySize::DSA_2048_256, in the argument at place
//	dh        the size of a Diffie-Hellman group
//	ring      a method from a constant of ring or aws-lc-rs, as in &agreement::X25519
//	generic   a type between < and >, as in Hmac::<Sha1>
//	named     a method from the first argument, as in Kem::new(Algorithm::MlKem768)
//	jwt       the method of a JSON Web Token, as in Header::new(Algorithm::RS256)
//	hash      a hash by its name, as in MessageDigest::from_name("SHA256")
//	nid       a curve of OpenSSL, as in Nid::SECP384R1
//	group     a group on a curve, as in OprfClient::<Ristretto255>
//	rcgen     the kind of a key, as in &PKCS_ECDSA_P384_SHA384
//	kept      nothing, when the argument at place says the method by itself
//	unnamed   nothing, when the argument at place is a constant such as Algorithm::Ed25519
//	curve     the curve of a key, as in EcKey::from_curve_name(Nid::SECP384R1)
//	id        the kind of a key of OpenSSL, as in Id::X25519, in the argument at place
//	otp       the hash of a one-time password, as in Algorithm::SHA1
type rustType struct {
	path, members string
	rule          sourceRule
	read          string
	place         int
}

var (
	rustRSAKey       = atRisk("RSA", "", "key_generation", jsKeyGeneration)
	rustGivenRSA     = atRisk("RSA", "", "unknown", classicalRSA)
	rustRSASignature = atRisk("RSA", "", "signature", jsRSASignature)
	rustComputed     = sourceRule{purpose: "unknown", result: engine.Unknown, reason: jsArgumentComputed}
)

func rustKey(algorithm, parameter string) sourceRule {
	return atRisk(algorithm, parameter, "key_generation", jsKeyGeneration)
}

func rustSignature(algorithm string) sourceRule {
	return atRisk(algorithm, "", "signature", classicalSignature)
}

func rustAgreement(algorithm string) sourceRule {
	return atRisk(algorithm, "", "key_establishment", classicalAgreement)
}

func rustNewMethod(name string) sourceRule {
	rule, _ := postQuantumMethod(name)
	return rule
}

// The modules of the pqcrypto crates, one for each parameter set.
var pqcryptoModules = map[string]string{
	"pqcrypto_mlkem": "mlkem512 mlkem768 mlkem1024", "pqcrypto_kyber": "kyber512 kyber768 kyber1024",
	"pqcrypto_mldsa": "mldsa44 mldsa65 mldsa87", "pqcrypto_dilithium": "dilithium2 dilithium3 dilithium5",
	"pqcrypto_sphincsplus": "sphincssha2128fsimple sphincssha2128ssimple sphincssha2192fsimple sphincssha2192ssimple " +
		"sphincssha2256fsimple sphincssha2256ssimple sphincsshake128fsimple sphincsshake128ssimple " +
		"sphincsshake192fsimple sphincsshake192ssimple sphincsshake256fsimple sphincsshake256ssimple",
}

var rustTypes = func() []rustType {
	types := []rustType{
		// RustCrypto.
		{"rsa.RsaPrivateKey", "new new_with_exp", rustRSAKey, "size", 1},
		{"rsa.RsaPrivateKey", "from_components from_p_q from_primes from_pkcs1_der from_pkcs1_pem from_pkcs8_der from_pkcs8_pem " +
			"from_pkcs8_encrypted_der from_pkcs8_encrypted_pem read_pkcs1_der_file read_pkcs1_pem_file read_pkcs8_der_file read_pkcs8_pem_file", rustGivenRSA, "", 0},
		{"rsa.RsaPublicKey", "new new_unchecked new_with_max_size from_pkcs1_der from_pkcs1_pem from_public_key_der from_public_key_pem " +
			"read_pkcs1_der_file read_pkcs1_pem_file read_public_key_der_file read_public_key_pem_file", rustGivenRSA, "", 0},
		{"rsa.pkcs1v15.SigningKey", "new new_unprefixed random random_unprefixed", rustRSASignature.padded(paddingPKCS1), "generic", 0},
		{"rsa.pkcs1v15.VerifyingKey", "new new_unprefixed", rustRSASignature.padded(paddingPKCS1), "generic", 0},
		{"rsa.pss.SigningKey", "new new_with_salt_len random random_with_salt_len", rustRSASignature.padded(paddingPSS), "generic", 0},
		{"rsa.pss.BlindedSigningKey", "new new_with_salt_len random random_with_salt_len", rustRSASignature.padded(paddingPSS), "generic", 0},
		{"rsa.pss.VerifyingKey", "new new_with_salt_len", rustRSASignature.padded(paddingPSS), "generic", 0},
		{"rsa.Pkcs1v15Sign", "new new_unprefixed", rustRSASignature.padded(paddingPKCS1), "generic", 0},
		{"rsa.Pss", "new new_with_salt new_blinded new_blinded_with_salt", rustRSASignature.padded(paddingPSS), "generic", 0},
		{"rsa.Oaep", "new new_with_label new_with_mgf_hash", atRisk("RSA", "", "unknown", classicalEncryption).padded(paddingOAEP), "", 0},
		{"ecdsa.SigningKey", "random", rustKey("ECC", ""), "generic", 0},
		{"elliptic_curve.ecdh.EphemeralSecret", "random generate_from_rng try_generate_from_rng", rustAgreement("ECC"), "generic", 0},
		{"ssh_key.private.RsaKeypair", "random", rustRSAKey, "size", 1},
		{"ssh_key.private.Ed25519Keypair", "random", rustKey("Ed25519", ""), "", 0},
		{"ssh_key.private.EcdsaKeypair", "random", rustKey("ECC", ""), "sshCurve", 1},
		{"ecdsa.SigningKey", "from_bytes from_slice from_pkcs8_der from_pkcs8_pem from_sec1_der from_sec1_pem", rustSignature("ECC"), "generic", 0},
		{"ecdsa.VerifyingKey", "from_sec1_bytes from_encoded_point from_affine from_public_key_der from_public_key_pem", rustSignature("ECC"), "generic", 0},
		{"ed25519_dalek.SigningKey", "generate", rustKey("Ed25519", ""), "", 0},
		{"ed25519_dalek.SigningKey", "from_bytes from_keypair_bytes from_pkcs8_der from_pkcs8_pem", rustSignature("Ed25519"), "", 0},
		{"ed25519_dalek.VerifyingKey", "from_bytes from_public_key_der from_public_key_pem", rustSignature("Ed25519"), "", 0},
		{"ed25519_dalek.Keypair", "generate", rustKey("Ed25519", ""), "", 0},
		{"ed25519_dalek.Keypair", "from_bytes", rustSignature("Ed25519"), "", 0},
		{"ed25519_dalek.SecretKey", "generate", rustKey("Ed25519", ""), "", 0},
		{"ed25519_dalek.PublicKey", "from_bytes", rustSignature("Ed25519"), "", 0},
		{"x25519_dalek.EphemeralSecret", "new random random_from_rng", rustAgreement("X25519"), "", 0},
		{"x25519_dalek.ReusableSecret", "new random random_from_rng", rustAgreement("X25519"), "", 0},
		{"x25519_dalek.StaticSecret", "new random random_from_rng from", rustAgreement("X25519"), "", 0},
		{"x25519_dalek.x25519", "", rustAgreement("X25519"), "", 0},
		{"dsa.Components", "generate", rustKey("DSA", ""), "dsaSize", 1},
		{"dsa.SigningKey", "generate", rustKey("DSA", ""), "", 0},
		{"dsa.SigningKey", "from_components from_pkcs8_der from_pkcs8_pem", rustSignature("DSA"), "", 0},
		{"dsa.VerifyingKey", "from_components from_public_key_der from_public_key_pem", rustSignature("DSA"), "", 0},
		{"md5.compute", "", hashRule("MD5"), "", 0},
		{"md5.Context", "new", hashRule("MD5"), "", 0},
		{"md5.Md5", "new new_with_prefix digest default", hashRule("MD5"), "", 0},
		{"sha1.Sha1", "new new_with_prefix digest default from", hashRule("SHA-1"), "", 0},
		{"sha1_smol.Sha1", "new from", hashRule("SHA-1"), "", 0},
		{"hmac.Hmac", typeMention + " new new_from_slice", sourceRule{}, "generic", 0},
		{"hmac.SimpleHmac", typeMention + " new new_from_slice", sourceRule{}, "generic", 0},
		{"ml_kem.MlKem512", "generate generate_deterministic from_seed", rustNewMethod("ML-KEM-512"), "", 0},
		{"ml_kem.MlKem768", "generate generate_deterministic from_seed", rustNewMethod("ML-KEM-768"), "", 0},
		{"ml_kem.MlKem1024", "generate generate_deterministic from_seed", rustNewMethod("ML-KEM-1024"), "", 0},
		{"ml_dsa.MlDsa44", "key_gen key_gen_internal from_seed", rustNewMethod("ML-DSA-44"), "", 0},
		{"ml_dsa.MlDsa65", "key_gen key_gen_internal from_seed", rustNewMethod("ML-DSA-65"), "", 0},
		{"ml_dsa.MlDsa87", "key_gen key_gen_internal from_seed", rustNewMethod("ML-DSA-87"), "", 0},
		{"slh_dsa.SigningKey", "new new_from_slice slh_keygen_internal", rustNewMethod("SLH-DSA"), "generic", 0},
		{"slh_dsa.VerifyingKey", "new try_from", rustNewMethod("SLH-DSA"), "generic", 0},
		{"lms_signature.lms.SigningKey", "new new_from_seed try_from", rustNewMethod("LMS"), "", 0},
		{"lms_signature.lms.VerifyingKey", "new try_from", rustNewMethod("LMS"), "", 0},
		{"hbs_lms.keygen", "", rustNewMethod("LMS"), "", 0},
		{"hbs_lms.sign", "", rustNewMethod("LMS"), "", 0},
		{"hbs_lms.sign_mut", "", rustNewMethod("LMS"), "", 0},
		{"hbs_lms.verify", "", rustNewMethod("LMS"), "", 0},
		{"hbs_lms.SigningKey", "from_bytes", rustNewMethod("LMS"), "", 0},
		{"hbs_lms.VerifyingKey", "from_bytes", rustNewMethod("LMS"), "", 0},
		{"xmss.KeyPair", "generate from_seed", rustNewMethod("XMSS"), "generic", 0},
		{"xmss.SigningKey", "try_from", rustNewMethod("XMSS"), "generic", 0},
		{"xmss.VerifyingKey", "try_from", rustNewMethod("XMSS"), "generic", 0},

		// OpenSSL.
		{"openssl.rsa.Rsa", "generate generate_with_e", rustRSAKey, "size", 0},
		{"openssl.rsa.Rsa", "private_key_from_pem private_key_from_pem_passphrase private_key_from_pem_callback private_key_from_der " +
			"public_key_from_pem public_key_from_pem_pkcs1 public_key_from_der public_key_from_der_pkcs1 from_public_components from_private_components", rustGivenRSA, "", 0},
		{"openssl.ec.EcKey", "generate", rustKey("ECC", ""), "", 0},
		{"openssl.ec.EcKey", "from_private_components from_public_key from_public_key_affine_coordinates private_key_from_pem private_key_from_der " +
			"public_key_from_pem public_key_from_der", atRisk("ECC", "", "unknown", classicalCurve), "", 0},
		{"openssl.dsa.Dsa", "generate generate_params", rustKey("DSA", ""), "size", 0},
		{"openssl.dsa.Dsa", "from_private_components from_public_components private_key_from_pem private_key_from_der public_key_from_pem public_key_from_der", rustSignature("DSA"), "", 0},
		{"openssl.pkey.PKey", "generate_ed25519", rustKey("Ed25519", ""), "", 0},
		{"openssl.pkey.PKey", "generate_ed448", rustKey("ECC", "ed448"), "", 0},
		{"openssl.pkey.PKey", "generate_x25519", rustKey("X25519", ""), "", 0},
		{"openssl.pkey.PKey", "generate_x448", rustKey("ECC", "x448"), "", 0},
		{"openssl.dh.Dh", "get_1024_160 get_2048_224 get_2048_256 generate_params from_pqg from_params params_from_pem params_from_der", diffieHellman(0), "dh", 0},
		{"openssl.hash.MessageDigest", "md5", hashRule("MD5"), "", 0},
		{"openssl.hash.MessageDigest", "sha1", hashRule("SHA-1"), "", 0},
		{"openssl.sha.sha1", "", hashRule("SHA-1"), "", 0},
		{"openssl.sha.Sha1", "new", hashRule("SHA-1"), "", 0},

		// aws-lc-rs only.
		{"aws_lc_rs.signature.RsaKeyPair", "generate generate_fips", rustRSAKey, "keySize", 0},
		{"aws_lc_rs.rsa.KeyPair", "generate generate_fips", rustRSAKey, "keySize", 0},
		{"aws_lc_rs.rsa.PrivateDecryptingKey", "generate generate_fips", rustRSAKey, "keySize", 0},
		{"aws_lc_rs.kem.DecapsulationKey", "generate new", byArgument, "ring", 0},
		{"aws_lc_rs.kem.EncapsulationKey", "new", byArgument, "ring", 0},
		{"aws_lc_rs.signature.PqdsaKeyPair", "generate from_pkcs8 from_raw_private_key from_seed", byArgument, "ring", 0},
		{"aws_lc_rs.unstable.signature.PqdsaKeyPair", "generate from_pkcs8 from_raw_private_key from_seed", byArgument, "ring", 0},

		// liboqs and JSON Web Tokens.
		{"oqs.kem.Kem", "new", byArgument, "named", 0},
		{"oqs.sig.Sig", "new", byArgument, "named", 0},
		{"jsonwebtoken.EncodingKey", "from_rsa_pem from_rsa_der from_rsa_raw_components", rustRSASignature, "", 0},
		{"jsonwebtoken.EncodingKey", "from_ec_pem from_ec_der", rustSignature("ECC"), "", 0},
		{"jsonwebtoken.EncodingKey", "from_ed_pem from_ed_der", rustSignature("Ed25519"), "", 0},
		{"jsonwebtoken.DecodingKey", "from_rsa_pem from_rsa_der from_rsa_components from_rsa_raw_components", rustRSASignature, "", 0},
		{"jsonwebtoken.DecodingKey", "from_ec_pem from_ec_der from_ec_components", rustSignature("ECC"), "", 0},
		{"jsonwebtoken.DecodingKey", "from_ed_pem from_ed_der from_ed_components", rustSignature("Ed25519"), "", 0},
		{"jsonwebtoken.Header", "new", byArgument, "jwt", 0},
		{"jsonwebtoken.Validation", "new", byArgument, "jwt", 0},
	}
	// The NIST curves and secp256k1 of RustCrypto.
	for crate, curve := range map[string]rustCurve{"p256": {"P-256", 256}, "p384": {"P-384", 384}, "p521": {"P-521", 521}, "k256": {"secp256k1", 256}} {
		key := func(rule sourceRule) sourceRule {
			rule.parameter, rule.bits = curve.name, curve.bits
			return rule
		}
		types = append(types,
			rustType{crate + ".ecdsa.SigningKey", "random", key(rustKey("ECC", "")), "", 0},
			rustType{crate + ".ecdsa.SigningKey", "from_bytes from_slice from_pkcs8_der from_pkcs8_pem from_sec1_der from_sec1_pem", key(rustSignature("ECC")), "", 0},
			rustType{crate + ".ecdsa.VerifyingKey", "from_sec1_bytes from_encoded_point from_affine from_public_key_der from_public_key_pem", key(rustSignature("ECC")), "", 0},
			rustType{crate + ".SecretKey", "random", key(rustKey("ECC", "")), "", 0},
			rustType{crate + ".SecretKey", "from_bytes from_slice from_sec1_der from_sec1_pem from_pkcs8_der from_pkcs8_pem from_jwk_str", key(atRisk("ECC", "", "unknown", classicalCurve)), "", 0},
			rustType{crate + ".PublicKey", "from_sec1_bytes from_encoded_point from_affine from_public_key_der from_public_key_pem from_jwk_str", key(atRisk("ECC", "", "unknown", classicalCurve)), "", 0},
			rustType{crate + ".ecdh.EphemeralSecret", "random generate_from_rng try_generate_from_rng", key(rustAgreement("ECC")), "", 0},
			rustType{crate + ".ecdh.diffie_hellman", "", key(rustAgreement("ECC")), "", 0},
		)
	}
	// ring, and aws-lc-rs, which has the same names.
	for _, crate := range []string{"ring", "aws_lc_rs"} {
		types = append(types,
			rustType{crate + ".signature.RsaKeyPair", "from_pkcs8 from_der from_components", rustRSASignature, "", 0},
			rustType{crate + ".signature.EcdsaKeyPair", "generate_pkcs8 generate", rustKey("ECC", ""), "ring", 0},
			rustType{crate + ".signature.EcdsaKeyPair", "from_pkcs8 from_pkcs8_maybe_unchecked from_private_key_and_public_key from_private_key_der", rustSignature("ECC"), "ring", 0},
			rustType{crate + ".signature.Ed25519KeyPair", "generate_pkcs8 generate", rustKey("Ed25519", ""), "", 0},
			rustType{crate + ".signature.Ed25519KeyPair", "from_pkcs8 from_pkcs8_maybe_unchecked from_seed_unchecked from_seed_and_public_key", rustSignature("Ed25519"), "", 0},
			rustType{crate + ".signature.UnparsedPublicKey", "new", byArgument, "ring", 0},
			rustType{crate + ".signature.ParsedPublicKey", "new", byArgument, "ring", 0},
			rustType{crate + ".agreement.EphemeralPrivateKey", "generate", byArgument, "ring", 0},
			rustType{crate + ".agreement.PrivateKey", "generate", byArgument, "ring", 0},
			rustType{crate + ".agreement.UnparsedPublicKey", "new", byArgument, "ring", 0},
			rustType{crate + ".digest.digest", "", byArgument, "ring", 0},
			rustType{crate + ".digest.Context", "new", byArgument, "ring", 0},
			rustType{crate + ".hmac.Key", "new generate", byArgument, "ring", 0},
		)
	}
	// pqcrypto_mlkem::mlkem768::keypair(), also as pqcrypto::kem::mlkem768.
	for crate, modules := range pqcryptoModules {
		for _, module := range strings.Fields(modules) {
			rule := rustNewMethod(rustMethodName(module))
			umbrella := "pqcrypto.sign."
			if rule.purpose == "key_establishment" {
				umbrella = "pqcrypto.kem."
			}
			for _, path := range []string{crate + "." + module, umbrella + module} {
				types = append(types, rustType{path, "keypair encapsulate decapsulate sign open detached_sign verify_detached_signature", rule, "", 0})
			}
		}
	}
	return append(append(types, rustLibraries()...), rustInventory...)
}()

type rustCurve struct {
	name string
	bits int
}

// rustCalls is every call above by its whole name, such as
// rsa.RsaPrivateKey.new, and rustCrates the crates they belong to.
var rustCalls, rustCrates = func() (map[string]rustType, map[string]bool) {
	calls, crates, wanted := map[string]rustType{}, map[string]bool{}, map[string]bool{}
	all := slices.Clone(rustTypes)
	for _, item := range rustTypes {
		if rest, found := strings.CutPrefix(item.path, "openssl."); found {
			item.path = "boring." + rest // It has the names of the crate openssl.
			all = append(all, item)
		}
	}
	for _, item := range all {
		crate, _, _ := strings.Cut(item.path, ".")
		crates[crate] = true
		if item.members == "" {
			calls[item.path] = item
			wanted[item.path[strings.LastIndexByte(item.path, '.')+1:]] = true
			continue
		}
		for _, member := range strings.Fields(item.members) {
			calls[item.path+"."+member] = item
			wanted[member] = true
		}
	}
	wantedCalls["rust"] = wanted
	return calls, crates
}()

// rustOnlyListed are the crates that only the list of rust_inventory.go is
// about. Some of them have a plain name, such as des or bcrypt, that a project
// also gives a module of its own.
var rustOnlyListed = func() map[string]bool {
	crates := map[string]bool{}
	for i, item := range rustTypes {
		crate, _, _ := strings.Cut(item.path, ".")
		if i < len(rustTypes)-len(rustInventory) {
			crates[crate] = false
		} else if _, before := crates[crate]; !before {
			crates[crate] = true
		}
	}
	return crates
}()

// rustModules is every crate, module and type that holds one of the calls.
var rustModules = func() map[string]bool {
	modules := map[string]bool{}
	for path := range rustCalls {
		for end := strings.LastIndexByte(path, '.'); end > 0; end = strings.LastIndexByte(path[:end], '.') {
			modules[path[:end]] = true
		}
	}
	return modules
}()

// The types whose name alone is a cue without a use declaration.
var rustCues = map[string]string{
	"Rsa.generate": "RSA", "RsaPrivateKey.new": "RSA",
	"Md5.new": "MD5", "Md5.digest": "MD5", "Sha1.new": "SHA-1", "Sha1.digest": "SHA-1",
}

// rustLibrary says if a path is in a crate above. Since the 2018 edition a
// crate is known by its name in every file, without a use declaration.
func rustLibrary(path string) bool {
	crate, _, _ := strings.Cut(path, ".")
	return rustCrates[crate]
}

// crate says if a name is a crate that a rule is about.
func (s *boundSource) crate(name string) bool { return rustCrates[name] || s.more.roots[name] }

// rustBind keeps a name from a use declaration. A name of a crate, or of a
// cue, that stands for something else gives the file a second meaning.
func (s *boundSource) rustBind(name, path string) {
	if name == "_" {
		return // use sha1::Digest as _;
	}
	if !s.library(path) && (s.crate(name) || cueOwners["rust"][name]) {
		s.hidden[name] = true
	}
	s.bind(name, path)
}

// The deepest use tree that is read, as in use a::{b::{c, d}};.
const rustUseDepth = 8

// rustUse reads a use declaration: use rsa::RsaPrivateKey;, use ring::{rand,
// signature::{self, KeyPair}}; or use openssl::rsa::Rsa as OpenSslRsa;.
func (s *boundSource) rustUse() bool {
	look := s.sourceCursor
	look.pathSeparator() // use ::rsa::RsaPrivateKey;
	if crates, after, name := s.renamedCrate(look); len(crates) != 0 {
		end := after
		for _, crate := range crates {
			c := after
			switch {
			case c.accept(';'):
				s.rustBind(name, crate) // use super::ring_like;
			case c.acceptWord("as"):
				if c.peek().kind != wordToken {
					return false
				}
				s.rustBind(c.word(c.next()), crate)
				if !c.accept(';') {
					return false
				}
			case !c.pathSeparator() || !s.rustTree(&c, crate, name, 0) || !c.accept(';'):
				return false
			}
			end = c
		}
		s.sourceCursor = end
		return true
	}
	if !s.rustTree(&look, "", "", 0) || !look.accept(';') {
		return false
	}
	s.sourceCursor = look
	return true
}

// renamedCrate reads the start of a path that names a known crate by another
// name: use ring_like::signature; after use ring as ring_like;, or
// use super::ring_like::signature; where the module above gives that name.
// It gives the crates and the cursor after the name.
func (s *boundSource) renamedCrate(c sourceCursor) ([]string, sourceCursor, string) {
	up, root := 0, false
	for c.peek().kind == wordToken {
		switch c.word(c.peek()) {
		case "super":
			up++
		case "crate":
			root = true
		case "self":
		default:
			name := c.word(c.next())
			if s.hidden[name] {
				return nil, c, ""
			}
			var crates []string
			for _, path := range s.names[name] {
				if !strings.Contains(path, ".") && rustCrates[path] && path != name {
					crates = append(crates, path) // A name that this file gives.
				}
			}
			if len(crates) == 0 && (up != 0 || root) {
				crates = s.moduleCrates(name, up, root)
			}
			return crates, c, name
		}
		c.next()
		if !c.pathSeparator() {
			return nil, c, ""
		}
	}
	return nil, c, ""
}

// rustTree reads one branch of the tree. last is the last word of the path so
// far, which self stands for.
func (s *boundSource) rustTree(c *sourceCursor, path, last string, depth int) bool {
	for {
		token := c.peek()
		switch token.kind {
		case '*':
			c.next()
			s.bindAll(path)
			return true
		case '{':
			if depth == rustUseDepth {
				return false
			}
			c.next()
			for !c.accept('}') {
				if !s.rustTree(c, path, last, depth+1) {
					return false
				}
				if !c.accept(',') {
					return c.accept('}')
				}
			}
			return true
		case wordToken:
			c.next()
			word := c.word(token)
			name := word
			if word == "self" && path != "" {
				name = last // use ring::signature::{self};
			} else {
				if path != "" && !s.rustOffers(path, word) {
					path = within(path, word)
				} else {
					path = word
				}
				if last = word; c.pathSeparator() {
					continue
				}
			}
			if c.acceptWord("as") {
				alias := c.peek()
				if alias.kind != wordToken {
					return false
				}
				c.next()
				name = c.word(alias)
			}
			s.rustBind(name, path)
			return true
		default:
			return false
		}
	}
}

// rustExtern reads extern crate openssl; and extern crate md5 as digest;.
func (s *boundSource) rustExtern() bool {
	look := s.sourceCursor
	if !look.acceptWord("crate") || look.peek().kind != wordToken {
		return false
	}
	crate := look.word(look.next())
	name := crate
	if look.acceptWord("as") {
		if look.peek().kind != wordToken {
			return false
		}
		name = look.word(look.next())
	}
	if !look.accept(';') {
		return false
	}
	s.sourceCursor = look
	s.rustBind(name, crate)
	return true
}

// rustWrappers are the types that a hash or a cipher makes a method of.
var rustWrappers = func() map[string]bool {
	wrappers := map[string]bool{}
	for _, item := range rustTypes {
		if strings.HasPrefix(item.members, typeMention) {
			wrappers[item.path[strings.LastIndexByte(item.path, '.')+1:]] = true
		}
	}
	return wrappers
}()

// rustAlias keeps the hash of type HmacSha1 = Hmac<Sha1>;. The calls made
// with the alias do not name it again.
func (s *boundSource) rustAlias() {
	look := s.sourceCursor
	if look.peek().kind != wordToken {
		return
	}
	look.next()
	if look.peek().kind == '<' {
		if _, ok := look.rustGeneric(); !ok {
			return
		}
	}
	if !look.assigns(look.peek()) {
		return
	}
	look.next()
	look.pathSeparator()
	if look.peek().kind != wordToken {
		return
	}
	token := look.next()
	name, last, _ := look.dotted(token)
	if !rustWrappers[last] || look.peek().kind != '<' {
		return
	}
	if generic, ok := look.rustGeneric(); ok && generic != "" {
		s.calls = append(s.calls, sourceCall{start: token.start, arguments: look.pos, name: name + "." + typeMention, generic: generic})
	}
}

// rustNames follows the items that a file declares. A local variable does not
// count, since a path such as rsa::RsaPrivateKey cannot stand for one.
type rustNames struct{}

func (rustNames) see(s *boundSource, token sourceToken, at place) {
	if token.kind != wordToken {
		return
	}
	switch at.last {
	case "fn", "const", "static":
		// A function sign is not the module sign, and both can be used.
		called := slices.ContainsFunc(s.names[at.word], func(path string) bool { _, known := rustCalls[path]; return known })
		if called || len(s.names[at.word]) == 0 && s.imported(at.word) || cueOwners["rust"][at.word] {
			s.hidden[at.word] = true
		}
	case "mod", "struct", "enum", "union", "trait", "type":
		if s.imported(at.word) || s.crate(at.word) || cueOwners["rust"][at.word] {
			s.hidden[at.word] = true
		}
	}
}

// The tokens read for the type arguments of one name. Hmac::<sha1::Sha1> needs
// five, and a name with more is read without them.
const rustGenericTokens = 16

// rustGeneric reads the type arguments that start here, as in <Sha1> or
// <sha1::Sha1, Other>, and gives the first one.
func (c *sourceCursor) rustGeneric() (string, bool) {
	if !c.accept('<') {
		return "", false
	}
	first := ""
	if c.peek().kind == wordToken {
		first, _, _ = c.dotted(c.next())
	}
	depth := 1
	for range rustGenericTokens {
		token := c.next()
		switch token.kind {
		case 0, ';', '{', '}':
			return "", false
		case '<':
			depth++
		case '>':
			if token.start > 0 && c.text[token.start-1] == '-' {
				continue // fn() -> T
			}
			if depth--; depth == 0 {
				return first, true
			}
		}
	}
	return "", false
}

// rustPath reads the rest of a name such as rsa::pkcs1v15::SigningKey::<Sha1>::new.
// It gives what dotted gives, and the first type argument.
func (c *sourceCursor) rustPath(first sourceToken) (name, last string, owner int, generic string) {
	last, owner = c.word(first), first.start
	parts := []string{last}
	end := first.start
	for {
		look := *c
		if !look.pathSeparator() {
			break
		}
		if look.peek().kind == '<' {
			found, ok := look.rustGeneric()
			if !ok {
				break
			}
			if generic == "" {
				generic = found
			}
			*c = look
			continue
		}
		if look.peek().kind != wordToken {
			break
		}
		token := look.next()
		last, owner, end = look.word(token), end, token.start
		*c = look
		parts = append(parts, last)
	}
	return strings.Join(parts, "."), last, owner, generic
}

// rustConstant gives the name in an argument such as &agreement::X25519,
// Algorithm::RS256 or ECDSA_P256_SHA256_ASN1_SIGNING. A variable is no name.
func (s *boundSource) rustConstant(value sourceArgument) (string, bool) {
	if !value.plain || value.quoted || value.text == "" || s.hidden[value.text] {
		return "", false
	}
	return value.text, value.dotted || len(s.names[value.text]) != 0 || strings.ToUpper(value.text) == value.text
}

// rustMakes are the members that make a key. The ones that read a key start
// with the words of rustReads.
var (
	rustMakes = wordSet("random random_unprefixed random_with_salt_len generate generate_fips generate_pkcs8 generate_deterministic " +
		"key_gen key_gen_internal slh_keygen_internal keypair")
	rustReads = []string{"from_", "private_key_from_", "public_key_from_", "read_"}

	// rustIds are the kinds of a key in openssl::pkey::Id.
	rustIds = map[string]sourceRule{
		"RSA": rustGivenRSA, "RSA_PSS": rustGivenRSA, "EC": atRisk("ECC", "", "unknown", classicalCurve), "DSA": rustSignature("DSA"), "DH": diffieHellman(0),
		"X25519": rustAgreement("X25519"), "X448": cX448Agrees, "ED25519": rustSignature("Ed25519"), "ED448": signsOn("ed448"),
		"HMAC": listed("HMAC", engine.KeyLoading), "HKDF": listed("HKDF", "key_derivation"),
	}
)

// rustPurpose tells a call that makes or reads a key from one that uses it. A
// classical key exchange stays one, since that is all its keys are for.
func rustPurpose(path string, rules []sourceRule) []sourceRule {
	owner, member := path[:strings.LastIndexByte(path, '.')], path[strings.LastIndexByte(path, '.')+1:]
	makes, reads := rustMakes[member], member == "from" || member == "try_from"
	for _, start := range rustReads {
		reads = reads || strings.HasPrefix(member, start)
	}
	switch owner {
	case "slh_dsa.SigningKey", "lms_signature.lms.SigningKey":
		makes = makes || member == "new"
		reads = reads || member == "new_from_seed" || member == "try_from"
	case "hbs_lms":
		makes = makes || member == "keygen"
	case "xmss.SigningKey", "xmss.VerifyingKey", "lms_signature.lms.VerifyingKey", "slh_dsa.VerifyingKey", "aws_lc_rs.kem.DecapsulationKey", "aws_lc_rs.kem.EncapsulationKey":
		reads = reads || member == "new" || member == "try_from"
	}
	if crate, _, _ := strings.Cut(path, "."); rustArithmetic[crate] || strings.HasSuffix(owner, "Signature") || strings.HasSuffix(owner, "SignatureShare") || strings.HasSuffix(owner, "Sig") {
		return rules
	}
	reads = reads || path == "slh_dsa.SigningKey.new_from_slice"
	for i, rule := range rules {
		exchange := rule.purpose == "key_establishment" && !engine.NewMethod(rule.algorithm) && rule.algorithm != "Kyber"
		switch rule.algorithm {
		case "", "MD5", "SHA-1", "DH":
			continue
		}
		if rule.listed() || rule.reason == engine.NamedReason {
			continue
		}
		if exchange {
			continue
		}
		if makes {
			rules[i] = rule.making()
		} else if reads {
			rules[i] = rule.loading()
		}
	}
	return rules
}

func (s *boundSource) rustRules(path string, call sourceCall, arguments []sourceArgument) []sourceRule {
	return rustPurpose(path, s.rustFound(path, call, arguments))
}

func (s *boundSource) rustFound(path string, call sourceCall, arguments []sourceArgument) []sourceRule {
	item, known := rustCalls[path]
	if !known {
		return nil
	}
	rule := item.rule
	first := sourceArgument{}
	if len(arguments) != 0 {
		first = arguments[0]
	}
	switch item.read {
	case "size":
		if text, plain := argument(arguments, "", item.place); plain {
			rule.bits = rustNumber(text)
		}
	case "keySize":
		if first.plain {
			rule.bits = keySize(strings.TrimPrefix(first.text, "Rsa"))
		}
	case "dsaSize":
		if text, plain := argument(arguments, "", item.place); plain {
			if size, _, found := strings.Cut(strings.TrimPrefix(text, "DSA_"), "_"); found {
				rule.bits = keySize(size)
			}
		}
	case "dh":
		method := path[strings.LastIndexByte(path, '.')+1:]
		if size, found := strings.CutPrefix(method, "get_"); found {
			size, _, _ = strings.Cut(size, "_")
			rule.bits, rule.reason = keySize(size), engine.OldGroupReason
		} else if method == "generate_params" && first.plain {
			rule.bits = rustNumber(first.text)
		}
	case "sshCurve":
		if item.place < len(arguments) && arguments[item.place].plain {
			rule.parameter, rule.bits = sshKeyCurve("EcdsaCurve", arguments[item.place].text)
		}
	case "ring":
		return s.ringRules(path, rule, first)
	case "named":
		name, named := s.rustConstant(first)
		if !named {
			return []sourceRule{rustComputed}
		}
		if method, known := postQuantumMethod(rustMethodName(name)); known {
			return []sourceRule{method}
		}
		return nil
	case "jwt":
		return s.rustToken(first)
	case "kept":
		if item.place >= len(arguments) || !arguments[item.place].plain || arguments[item.place].text == "default" {
			return nil // Header::new(Algorithm::HS512) in the call has the name of its method.
		}
		if _, named := rustCalls["openssl.hash.MessageDigest."+arguments[item.place].text]; named && arguments[item.place].dotted {
			return nil // So has Hasher::new(MessageDigest::sha256()).
		}
	case "hash":
		if first.quoted && first.plain {
			return orOtherName(hashNamed(strings.ToUpper(first.text)), "hash")
		}
	case "cipher":
		if _, named := rustCalls["openssl.symm.Cipher."+first.text]; named && first.dotted {
			return nil // encrypt(Cipher::aes_128_cbc(), ...) has the name of its method.
		}
	case "unnamed":
		if item.place < len(arguments) && (arguments[item.place].dotted || !arguments[item.place].plain) && !startsSmall(arguments[item.place].text) {
			return nil // The name Algorithm::Ed25519 is found by itself, and header.alg is a variable.
		}
	case "curve":
		if name, named := s.rustConstant(first); named {
			curve := rustNid(name)
			rule.parameter, rule.bits = curve.parameter, curve.bits
		}
	case "curveText": // PKey::ec_gen("prime256v1") and Jwk::generate_ec_key(EcCurve::P256)
		text, plain := first.text, first.plain && first.quoted
		if name, named := s.rustConstant(first); named {
			text, plain = strings.NewReplacer("P2", "p-2", "P3", "p-3", "P5", "p-5").Replace(name), true
		}
		switch {
		case plain && (text == "Ed25519" || text == "X25519"):
			rule.algorithm = text
		case plain:
			rule = rule.curved(strings.ToLower(text))
		}
	case "id":
		if item.place < len(arguments) {
			if name, named := s.rustConstant(arguments[item.place]); named && rustIds[name].reason != "" {
				return []sourceRule{rustIds[name]}
			}
		}
	case "otp":
		if name, named := s.rustConstant(first); named && name == "SHA1" {
			return []sourceRule{atRisk("SHA-1", "", "mac", jsLegacyHash)}
		} else if named && (name == "SHA256" || name == "SHA512") {
			return []sourceRule{listed("HMAC-SHA-"+name[3:], "mac")}
		}
	case "nid":
		if name, named := s.rustConstant(first); named {
			return []sourceRule{rustNid(name)}
		}
		return []sourceRule{chosen("unknown")}
	case "rcgen":
		if name, named := s.rustConstant(first); named {
			if rules := rcgenKey(name); len(rules) != 0 {
				return rules
			}
		}
		if len(arguments) != 0 {
			return []sourceRule{chosen("key_generation")}
		}
	case "nidhash":
		if name, named := s.rustConstant(first); named {
			return orOtherName(hashNamed(name), "hash")
		}
	case "generic":
		return s.rustGenericRules(path, rule, call.generic)
	case "group":
		if curve := rustGroups[call.generic[strings.LastIndexByte(call.generic, '.')+1:]]; curve != "" {
			return []sourceRule{onCurve(curve, rule.purpose, rule.reason)}
		}
	}
	return []sourceRule{rule}
}

// ringRules reads a constant of ring or aws-lc-rs. When the type already says
// the method, the constant can still give the curve.
func (s *boundSource) ringRules(path string, rule sourceRule, first sourceArgument) []sourceRule {
	name, named := s.rustConstant(first)
	var found []sourceRule
	if named {
		found = ringMethod(name)
	}
	switch {
	case rule.algorithm != "":
		if len(found) != 0 && found[0].algorithm == rule.algorithm {
			rule.parameter, rule.bits = found[0].parameter, found[0].bits
		}
		return []sourceRule{rule}
	case len(found) != 0:
		return found
	case strings.Contains(path, ".digest."):
		return []sourceRule{chosen("hash")}
	case strings.Contains(path, ".hmac."):
		return []sourceRule{listed("HMAC", "mac")} // The hash is not named here.
	case rule.open():
		return []sourceRule{rule}
	}
	return []sourceRule{rustComputed} // A variable, or a constant of the project.
}

// ringMethod reads names such as X25519, ECDH_P384, ECDSA_P256_SHA256_ASN1,
// RSA_PKCS1_2048_8192_SHA256 and ML_KEM_768.
func ringMethod(name string) []sourceRule {
	curve := func(rule sourceRule) []sourceRule {
		for _, size := range []struct{ name, curve string }{{"P256K1", "secp256k1"}, {"P256", "P-256"}, {"P384", "P-384"}, {"P521", "P-521"}} {
			if strings.Contains(name, "_"+size.name+"_") || strings.HasSuffix(name, "_"+size.name) {
				rule.parameter, rule.bits = size.curve, keySize(size.name[1:4])
				break
			}
		}
		return []sourceRule{rule}
	}
	switch {
	case name == "X25519":
		return []sourceRule{rustAgreement("X25519")}
	case strings.HasPrefix(name, "ECDH_"):
		return curve(rustAgreement("ECC"))
	case strings.HasPrefix(name, "ECDSA_"):
		return curve(rustSignature("ECC"))
	case name == "ED25519":
		return []sourceRule{rustSignature("Ed25519")}
	case strings.HasPrefix(name, "RSA_PKCS1_"), strings.HasPrefix(name, "RSA_PSS_"):
		rule := rustRSASignature.padded(paddingPKCS1)
		if strings.HasPrefix(name, "RSA_PSS_") {
			rule.padding = paddingPSS
		}
		if strings.Contains(name, "_SHA1") {
			return []sourceRule{rule, atRisk("SHA-1", "", "signature", jsLegacyHash)}
		}
		return []sourceRule{rule}
	case name == "SHA1_FOR_LEGACY_USE_ONLY":
		return []sourceRule{hashRule("SHA-1")}
	case name == "HMAC_SHA1_FOR_LEGACY_USE_ONLY":
		return []sourceRule{atRisk("SHA-1", "", "mac", jsLegacyHash)}
	case strings.HasPrefix(name, "HMAC_"):
		return otherNamed(name)
	case strings.HasPrefix(name, "SHA"):
		return hashNamed(strings.ReplaceAll(name, "_", "-"))
	case strings.HasPrefix(name, "AES_"), strings.HasPrefix(name, "CHACHA20_"):
		return cipherShown(name)
	}
	if method, known := postQuantumMethod(strings.TrimSuffix(name, "_SIGNING")); known {
		return []sourceRule{method}
	}
	return nil
}

// rustToken reads the method of a JSON Web Token.
func (s *boundSource) rustToken(first sourceArgument) []sourceRule {
	name, named := s.rustConstant(first)
	if !named {
		return nil
	}
	switch name {
	case "RS256", "RS384", "RS512":
		return []sourceRule{rustRSASignature.padded(paddingPKCS1)}
	case "PS256", "PS384", "PS512":
		return []sourceRule{rustRSASignature.padded(paddingPSS)}
	case "ES256", "ES384":
		return ringMethod("ECDSA_P" + name[2:])
	case "EdDSA":
		return []sourceRule{rustSignature("Ed25519")}
	case "HS256", "HS384", "HS512":
		return []sourceRule{listed("HMAC-SHA-"+name[2:], "mac")}
	}
	return nil
}

// rustGenericRules reads the type in Hmac::<Sha1>, SigningKey::<Sha1>,
// slh_dsa::SigningKey::<Shake128f> and ecdsa::SigningKey::<NistP256>.
func (s *boundSource) rustGenericRules(path string, rule sourceRule, generic string) []sourceRule {
	name := generic[strings.LastIndexByte(generic, '.')+1:]
	switch {
	case strings.HasPrefix(path, "hmac."), strings.HasPrefix(path, "totp_lite."):
		if hash := s.rustHash(generic); hash != "" {
			return []sourceRule{atRisk(hash, "", "mac", jsLegacyHash)}
		}
		if rules := s.rustListed(generic); len(rules) == 1 && rules[0].purpose == "hash" {
			return []sourceRule{listed("HMAC-"+rules[0].algorithm, "mac")}
		}
		return []sourceRule{listed("HMAC", "mac")}
	case rule.open():
		// cbc::Encryptor::<aes::Aes256>::new(key, iv)
		if rules := s.rustListed(generic); len(rules) == 1 && (rules[0].purpose == "encryption" || !rules[0].listed()) {
			rules[0].mode = rule.mode
			if rule.variant != "" {
				rules[0].variant = rule.variant
			}
			return rules
		}
		return []sourceRule{rule}
	case strings.HasPrefix(path, "slh_dsa."):
		if method, known := postQuantumMethod(slhName(name)); known {
			return []sourceRule{method}
		}
		return []sourceRule{rule}
	case strings.HasPrefix(path, "xmss."): // KeyPair::<XmssmtSha2_20_2_256>
		if strings.HasPrefix(name, "Xmssmt") {
			rule.parameter = "MT"
		}
		return []sourceRule{rule}
	case strings.HasPrefix(path, "ecdsa."), strings.HasPrefix(path, "elliptic_curve."):
		curve, known := map[string]rustCurve{"NistP256": {"P-256", 256}, "NistP384": {"P-384", 384}, "NistP521": {"P-521", 521}, "Secp256k1": {"secp256k1", 256}}[name]
		if known {
			rule.parameter, rule.bits = curve.name, curve.bits
		}
		return []sourceRule{rule}
	}
	if hash := s.rustHash(generic); hash != "" {
		return []sourceRule{rule, atRisk(hash, "", "signature", jsLegacyHash)} // SigningKey::<Sha1>
	}
	return []sourceRule{rule}
}

// rustListed gives what a type argument such as Sha256 or aes::Aes256 shows.
func (s *boundSource) rustListed(generic string) []sourceRule {
	first, _, _ := strings.Cut(generic, ".")
	if generic == "" || s.hidden[first] {
		return nil
	}
	for _, path := range s.resolve(generic) {
		if item, known := rustCalls[path+".new"]; known && item.read == "" && (item.rule.listed() || item.rule.result == engine.Unknown) {
			return []sourceRule{item.rule}
		}
	}
	return nil
}

// rustHash says if a type argument is MD5 or SHA-1 of RustCrypto.
func (s *boundSource) rustHash(generic string) string {
	first, _, _ := strings.Cut(generic, ".")
	if generic == "" || s.hidden[first] {
		return ""
	}
	for _, path := range s.resolve(generic) {
		switch path {
		case "sha1.Sha1", "sha1_smol.Sha1":
			return "SHA-1"
		case "md5.Md5":
			return "MD5"
		}
	}
	return ""
}

// slhName gives the usual name of a parameter set of the slh-dsa crate:
// Sha2_128s is SLH-DSA-SHA2-128s and Shake256f is SLH-DSA-SHAKE-256f.
func slhName(name string) string {
	family := "SHA2"
	rest, found := strings.CutPrefix(name, "Sha2_")
	if !found {
		rest, found = strings.CutPrefix(name, "Shake")
		rest, family = strings.TrimPrefix(rest, "_"), "SHAKE"
	}
	if !found || len(rest) != 4 {
		return ""
	}
	return "SLH-DSA-" + family + "-" + rest
}

// rustMethodName writes sphincssha2128fsimple and SphincsSha2128fSimple as
// SPHINCS+-SHA2-128f-simple. Other names stay as they are.
func rustMethodName(name string) string {
	rest, found := strings.CutPrefix(strings.ToLower(name), "sphincs")
	if !found {
		return name
	}
	family := "SHA2"
	if size, shake := strings.CutPrefix(rest, "shake"); shake {
		family, rest = "SHAKE", size
	} else if rest, found = strings.CutPrefix(rest, "sha2"); !found {
		return name
	}
	rest = strings.TrimSuffix(rest, "simple")
	if len(rest) != 4 {
		return name
	}
	return "SPHINCS+-" + family + "-" + rest + "-simple"
}

// rustNumber reads a size such as 2048, 2_048 or 2048usize.
func rustNumber(text string) int {
	for _, suffix := range []string{"usize", "isize", "u128", "i128", "u64", "i64", "u32", "i32", "u16", "i16"} {
		if number, found := strings.CutSuffix(text, suffix); found {
			return keySize(number)
		}
	}
	return keySize(text)
}

// startsSmall says if a name in Rust starts like a variable or a field.
func startsSmall(name string) bool {
	return name != "" && name[0] >= 'a' && name[0] <= 'z'
}

// isPattern says if a name with brackets is no call, but one side of a
// comparison: match key { PrivateKeyDer::Pkcs1(_) => ... } or if let
// KeyType::Rsa(size) = kind.
func (s *boundSource) isPattern(call sourceCall) bool {
	c := s.lookahead(call.arguments)
	defer func() { s.read += uint(argumentBytes - c.left) }()
	if first := c.peek(); first.kind == wordToken && c.word(first) == "_" || first.kind == '.' {
		return true // Neither _ nor .. can be a value.
	}
	for depth := 1; depth > 0; {
		switch c.next().kind {
		case 0:
			return false
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		}
	}
	for c.accept(')') { // Some(PrivateKeyDer::Pkcs1(key)) =>
	}
	switch next := c.next(); next.kind {
	case '=':
		return !c.follows(next, '=')
	case '|':
		return !c.follows(next, '|')
	case wordToken:
		return c.word(next) == "if"
	}
	return false
}
