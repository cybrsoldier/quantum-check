// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"strings"
)

// rustLibraries has the calls of more crates: sodiumoxide, and the ones for
// the newer methods on elliptic curves. The names are those of their own
// source or of docs.rs, 24 December 2026.
func rustLibraries() []rustType {
	var types []rustType
	add := func(path, members string, rule sourceRule) {
		types = append(types, rustType{path, members, rule, "", 0})
	}
	// Functions of a module are found with the module as their owner.
	grouped := func(path, members string, rule sourceRule) {
		types = append(types, rustType{path, members, rule, "group", 0})
	}

	// sodiumoxide. Each module has its default method, and one module for
	// each method by its own name.
	sodium := func(module, method, members string, rule sourceRule) {
		add("sodiumoxide.crypto."+module, members, rule)
		add("sodiumoxide.crypto."+module+"."+method, members, rule)
	}
	const pairs = "gen_keypair keypair_from_seed"
	const keys = "PublicKey SecretKey PublicKey.from_slice SecretKey.from_slice"
	const boxes = "seal seal_detached open open_detached"
	sodium("sign", "ed25519", pairs, rustKey("Ed25519", ""))
	sodium("sign", "ed25519", "sign verify sign_detached verify_detached State.init", rustSignature("Ed25519"))
	sodium("sign", "ed25519", keys, rustSignature("Ed25519").loading())
	const box = "curve25519xsalsa20poly1305"
	sodium("box_", box, pairs, rustKey("X25519", ""))
	sodium("box_", box, boxes+" precompute", rustAgreement("X25519"))
	sodium("box_", box, keys, atRisk("X25519", "", "key_loading", classicalKeyLoaded))
	sodium("box_", box, "seal_precomputed seal_detached_precomputed open_precomputed open_detached_precomputed", listed("XSalsa20-Poly1305", "encryption"))
	sodium("sealedbox", "curve25519blake2bxsalsa20poly1305", "seal open", rustAgreement("X25519"))
	sodium("kx", "x25519blake2b", pairs, rustKey("X25519", ""))
	sodium("kx", "x25519blake2b", "server_session_keys client_session_keys", rustAgreement("X25519"))
	sodium("kx", "x25519blake2b", keys, atRisk("X25519", "", "key_loading", classicalKeyLoaded))
	sodium("scalarmult", "curve25519", "scalarmult scalarmult_base", rustAgreement("X25519"))
	sodium("secretbox", "xsalsa20poly1305", boxes+" gen_key", listed("XSalsa20-Poly1305", "encryption"))
	sodium("aead", "xchacha20poly1305_ietf", boxes+" gen_key", listed("XChaCha20-Poly1305", "encryption"))
	for _, module := range []string{"chacha20poly1305", "chacha20poly1305_ietf"} {
		add("sodiumoxide.crypto.aead."+module, boxes+" gen_key", listed("ChaCha20-Poly1305", "encryption"))
	}
	add("sodiumoxide.crypto.aead.aes256gcm.Aes256Gcm", "new", listed("AES", "encryption").in("gcm").sizedAs(256))
	sodium("secretstream", "xchacha20poly1305", "gen_key Stream.init_push Stream.init_pull", listed("XChaCha20-Poly1305", "encryption"))
	sodium("stream", "xsalsa20", "stream stream_xor stream_xor_inplace gen_key", listed("XSalsa20", "encryption"))
	for module, algorithm := range map[string]string{"chacha20": "ChaCha20", "xchacha20": "XChaCha20", "salsa20": "Salsa20"} {
		add("sodiumoxide.crypto.stream."+module, "stream stream_xor stream_xor_inplace gen_key", listed(algorithm, "encryption"))
	}
	const passwords = "derive_key pwhash pwhash_verify"
	sodium("pwhash", "scryptsalsa208sha256", passwords+" derive_key_interactive derive_key_sensitive pwhash_interactive pwhash_sensitive", listed("scrypt", "key_derivation"))
	add("sodiumoxide.crypto.pwhash.argon2id13", passwords, listed("Argon2id", "key_derivation"))
	add("sodiumoxide.crypto.pwhash.argon2i13", passwords, listed("Argon2i", "key_derivation"))
	sodium("auth", "hmacsha512256", "authenticate verify gen_key", listed("HMAC-SHA-512", "mac"))
	add("sodiumoxide.crypto.auth.hmacsha512", "authenticate verify gen_key", listed("HMAC-SHA-512", "mac"))
	add("sodiumoxide.crypto.auth.hmacsha256", "authenticate verify gen_key", listed("HMAC-SHA-256", "mac"))
	sodium("onetimeauth", "poly1305", "authenticate verify", listed("Poly1305", "mac"))
	sodium("hash", "sha512", "hash State.new", listed("SHA-512", "hash"))
	add("sodiumoxide.crypto.hash.sha256", "hash State.new", listed("SHA-256", "hash"))
	add("sodiumoxide.crypto.generichash", "hash State.new", listed("BLAKE2b", "hash"))
	sodium("kdf", "blake2b", "derive_from_key", listed("BLAKE2b", "key_derivation"))

	// BLS signatures.
	bls, blsKey, blsRead := signsOn(curveBLS), makesOn(curveBLS), loadsOn(curveBLS)
	for _, module := range []string{"blst.min_pk.", "blst.min_sig."} {
		add(module+"SecretKey", "key_gen key_gen_v3 key_gen_v4_5 key_gen_v5 derive_master_eip2333", blsKey)
		add(module+"SecretKey", "from_bytes deserialize", blsRead)
		add(module+"PublicKey", "from_bytes deserialize uncompress key_validate", blsRead)
		add(module+"Signature", "from_bytes deserialize uncompress sig_validate verify_multiple_aggregate_signatures", bls)
		add(module+"AggregateSignature", "aggregate aggregate_with_randomness aggregate_serialized from_signature", bls)
		add(module+"AggregatePublicKey", "aggregate aggregate_with_randomness aggregate_serialized from_public_key", bls)
	}
	add("blst.blst_keygen", "", blsKey)
	for _, name := range strings.Fields("blst_sign_pk_in_g1 blst_sign_pk_in_g2 blst_core_verify_pk_in_g1 blst_core_verify_pk_in_g2") {
		add("blst."+name, "", bls)
	}
	add("blst.Pairing", "new", usedOn(curveBLS))
	add("bls_signatures.PrivateKey", "new generate", blsKey)
	add("bls_signatures.PrivateKey", "from_string from_bytes", blsRead)
	add("bls_signatures.PublicKey", "from_bytes", blsRead)
	add("bls_signatures.Signature", "from_bytes", bls)
	for _, name := range []string{"aggregate", "verify", "verify_messages"} {
		add("bls_signatures."+name, "", bls)
	}
	add("threshold_crypto.SecretKey", "random", blsKey)
	add("threshold_crypto.SecretKeySet", "random try_random", blsKey)
	add("threshold_crypto.PublicKey", "from_bytes", usedOn(curveBLS).loading()) // It also encrypts.
	add("threshold_crypto.PublicKeyShare", "from_bytes", usedOn(curveBLS).loading())
	add("threshold_crypto.Signature", "from_bytes", bls)
	add("threshold_crypto.SignatureShare", "from_bytes", bls)

	// Work with the curve itself.
	for _, crate := range []string{"bls12_381", "bls12_381_plus", "blstrs"} {
		add(crate+".pairing", "", usedOn(curveBLS))
		add(crate+".Bls12", "pairing multi_miller_loop", usedOn(curveBLS))
		if crate != "blstrs" {
			add(crate+".multi_miller_loop", "", usedOn(curveBLS))
		}
		for _, group := range []string{"G1", "G2"} {
			add(crate+"."+group+"Affine", "generator from_compressed from_uncompressed", usedOn(curveBLS))
			add(crate+"."+group+"Projective", "generator random hash_to_curve encode_to_curve", usedOn(curveBLS))
		}
	}
	for crate, curve := range map[string]string{"ark_bls12_381": curveBLS, "ark_bn254": "BN254"} {
		add(crate+"."+map[string]string{curveBLS: "Bls12_381", "BN254": "Bn254"}[curve], "pairing multi_pairing miller_loop multi_miller_loop", usedOn(curve))
		for _, group := range strings.Fields("G1Affine G2Affine G1Projective G2Projective") {
			add(crate+"."+group, "generator rand", usedOn(curve))
		}
	}
	ristretto := usedOn(curveRistretto)
	for _, module := range []string{"curve25519_dalek.", "curve25519_dalek.ristretto."} {
		add(module+"RistrettoPoint", "random from_hash hash_from_bytes from_uniform_bytes mul_base multiscalar_mul optional_multiscalar_mul "+
			"vartime_multiscalar_mul vartime_double_scalar_mul_basepoint", ristretto)
	}
	add("curve25519_dalek.ristretto.CompressedRistretto", "from_slice", ristretto)
	add("curve25519_dalek.ristretto.CompressedRistretto", "", ristretto)
	for _, module := range []string{"curve25519_dalek.", "curve25519_dalek.edwards."} {
		add(module+"EdwardsPoint", "mul_base mul_base_clamped multiscalar_mul vartime_multiscalar_mul vartime_double_scalar_mul_basepoint", usedOn(curveEdwards))
	}
	for _, module := range []string{"curve25519_dalek.", "curve25519_dalek.montgomery."} {
		add(module+"MontgomeryPoint", "mul_base mul_base_clamped", rustAgreement("X25519"))
	}
	for name, rule := range map[string]sourceRule{
		"RISTRETTO_BASEPOINT_POINT": ristretto, "RISTRETTO_BASEPOINT_TABLE": ristretto, "RISTRETTO_BASEPOINT_COMPRESSED": ristretto,
		"ED25519_BASEPOINT_POINT": usedOn(curveEdwards), "ED25519_BASEPOINT_TABLE": usedOn(curveEdwards), "X25519_BASEPOINT": rustAgreement("X25519"),
	} {
		add("curve25519_dalek.constants."+name, typeMention, rule)
	}

	// FROST makes the signatures of another method.
	for crate, rule := range map[string]sourceRule{
		"frost_ed25519": rustSignature("Ed25519"), "frost_ed448": signsOn("ed448"), "frost_ristretto255": signsOn(curveRistretto),
		"frost_p256": signsOn("P-256"), "frost_secp256k1": signsOn("secp256k1"), "frost_secp256k1_tr": signsOn("secp256k1"),
	} {
		made := rule
		made.purpose, made.reason = "key_generation", jsKeyGeneration
		for _, name := range strings.Fields("keys.generate_with_dealer keys.dkg.part1 keys.dkg.part2 keys.dkg.part3") {
			add(crate+"."+name, "", made)
		}
		add(crate+".SigningKey", "new", made)
		add(crate+".SigningKey", "deserialize", rule.loading())
		add(crate+".VerifyingKey", "deserialize", rule.loading())
		add(crate+".keys.split", "", rule.loading())
		add(crate+".keys.reconstruct", "", rule.loading())
		names := "round1.commit round2.sign aggregate"
		if crate == "frost_secp256k1_tr" {
			names += " round2.sign_with_tweak aggregate_with_tweak"
		}
		for _, name := range strings.Fields(names) {
			add(crate+"."+name, "", rule)
		}
	}

	// sr25519, the signatures of Polkadot.
	for _, module := range []string{"schnorrkel.", "schnorrkel.keys."} {
		add(module+"MiniSecretKey", "generate generate_with", makesOn(curveRistretto))
		add(module+"SecretKey", "generate generate_with", makesOn(curveRistretto))
		add(module+"Keypair", "generate generate_with", makesOn(curveRistretto))
		add(module+"MiniSecretKey", "from_bytes", loadsOn(curveRistretto))
		add(module+"SecretKey", "from_bytes from_ed25519_bytes", loadsOn(curveRistretto))
		add(module+"Keypair", "from_bytes from_half_ed25519_bytes", loadsOn(curveRistretto))
		add(module+"PublicKey", "from_bytes from_compressed from_point", loadsOn(curveRistretto))
	}
	for _, name := range strings.Fields("signing_context context.signing_context verify_batch") {
		add("schnorrkel."+name, "", signsOn(curveRistretto))
	}

	// OPRF, SPAKE2 and OPAQUE. The group is often a type of the project.
	for _, name := range strings.Fields("OprfClient VoprfClient PoprfClient") {
		grouped("voprf."+name, "blind", usedOn(""))
	}
	for _, name := range strings.Fields("OprfServer VoprfServer PoprfServer") {
		grouped("voprf."+name, "new new_from_seed new_with_key", usedOn(""))
	}
	grouped("spake2.Spake2", "start_a start_b start_symmetric start_a_with_rng start_b_with_rng start_symmetric_with_rng", agreesOn(""))
	add("opaque_ke.ServerSetup", "new", agreesOn(""))
	for _, name := range strings.Fields("ClientRegistration ServerRegistration ClientLogin ServerLogin") {
		add("opaque_ke."+name, "start", agreesOn(""))
	}

	// Blind signatures with RSA. Newer versions have a type for each variant.
	for _, variant := range strings.Fields("- Sha384PSSRandomized Sha384PSSZeroRandomized Sha384PSSDeterministic Sha384PSSZeroDeterministic") {
		variant = strings.TrimPrefix(variant, "-")
		types = append(types, rustType{"blind_rsa_signatures.KeyPair" + variant, "generate", rustRSAKey, "size", 1})
		add("blind_rsa_signatures.PublicKey"+variant, "new from_der from_pem from_spki", blindRSA().loading())
		add("blind_rsa_signatures.SecretKey"+variant, "new from_der from_pem", blindRSA().loading())
	}

	// ring has the key of its signatures under this name too.
	add("ring.rsa.KeyPair", "from_pkcs8 from_der from_components", rustRSASignature)
	add("aws_lc_rs.rsa.KeyPair", "from_pkcs8 from_der from_components", rustRSASignature)
	return types
}

// rustGroups are the types that stand for a group on a curve, as in
// OprfClient::<Ristretto255> and Spake2::<Ed25519Group>.
var rustGroups = map[string]string{
	"Ristretto255": curveRistretto, "Decaf448": curveDecaf, "Ed25519Group": curveEdwards,
	"NistP256": "P-256", "NistP384": "P-384", "NistP521": "P-521",
}

// rustArithmetic are the crates for work with a curve. A point that they read
// or make at random is no key.
var rustArithmetic = wordSet("curve25519_dalek bls12_381 bls12_381_plus blstrs ark_bls12_381 ark_bn254 voprf")

// rustConstants are the constants that show a method where they stand, as in
// secret * RISTRETTO_BASEPOINT_TABLE and key.encrypt(rng, Pkcs1v15Encrypt, data).
var rustConstants = func() map[string]bool {
	names := map[string]bool{}
	for _, item := range rustTypes {
		if module, name, found := strings.Cut(item.path, ".constants."); found && module == "curve25519_dalek" {
			names[name] = true
		} else if item.members == typeMention {
			names[item.path[strings.LastIndexByte(item.path, '.')+1:]] = true // As Scrypt in Scrypt.hash_password(...).
		}
	}
	return names
}()

// rustOffered are crates that another crate often gives on, as in
// use common::sodiumoxide;. What is called in them has to be known as well. A
// name such as p256 is not here, because a project can have a module of it.
var rustOffered = wordSet("sodiumoxide sha2 sha3 ed25519_dalek x25519_dalek curve25519_dalek schnorrkel blst")

// rustOffers says if a crate in a longer path is that crate, given on by
// another one. A module of the project can be anything.
func (s *boundSource) rustOffers(path, name string) bool {
	first, _, _ := strings.Cut(path, ".")
	if !rustOffered[name] && !(name == "secp256k1" && path[strings.LastIndexByte(path, '.')+1:] == "bitcoin") {
		return false
	}
	switch first {
	case "", "crate", "self", "super", "Self":
		return false
	}
	return !s.rustModule(first)
}

// rustModule says if the file has mod name; or mod name { ... }.
func (s *boundSource) rustModule(name string) bool {
	if s.modules == nil {
		s.modules = map[string]bool{}
		for from := 0; ; {
			at := bytes.Index(s.text[from:], []byte("mod "))
			if at < 0 {
				break
			}
			at += from
			from = at + 4
			rest := s.text[from:min(len(s.text), from+longestName)]
			if end := bytes.IndexAny(rest, ";{ \r\n"); end > 0 && s.code[at] {
				s.modules[string(rest[:end])] = true
			}
		}
	}
	return s.modules[name]
}

// rustNamed is rustPath for a name in the code. It leaves out the crate that
// gives another one on, and keeps the calls that have another form: a constant
// that is only named, and <Sha256 as Digest>::digest(data).
func (s *boundSource) rustNamed(token, previous sourceToken) (name, last string, owner int, generic string) {
	name, last, owner, generic = s.rustPath(token)
	for end := strings.LastIndexByte(name, '.'); end > 0; {
		start := strings.LastIndexByte(name[:end], '.')
		if start > 0 && s.rustOffers(name[:start], name[start+1:end]) {
			name = name[start+1:]
			break
		}
		end = start
	}
	if rustConstants[last] && s.peek().kind != '(' {
		s.calls = append(s.calls, sourceCall{start: token.start, arguments: s.pos, name: name + "." + typeMention, begin: token.start})
	}
	if previous.kind == '<' {
		s.rustCast(token, name)
	}
	return name, last, owner, generic
}

// rustCast keeps the call of <Sha256 as Digest>::digest(data).
func (s *boundSource) rustCast(first sourceToken, name string) {
	look := s.sourceCursor
	if !look.acceptWord("as") || look.peek().kind != wordToken {
		return
	}
	look.rustPath(look.next())
	if look.peek().kind == '<' {
		if _, ok := look.rustGeneric(); !ok {
			return
		}
	}
	if !look.accept('>') || !look.pathSeparator() || look.peek().kind != wordToken {
		return
	}
	member := look.word(look.next())
	if look.peek().kind != '(' {
		return
	}
	name += "." + member
	if owner, _, _ := strings.Cut(name, "."); s.judged(name, owner, member, false, "") {
		s.calls = append(s.calls, sourceCall{start: first.start, arguments: look.peek().end, name: name, begin: first.start})
	}
}
