// SPDX-License-Identifier: Apache-2.0

package code

import (
	"testing"
)

func TestMoreLibrariesInRust(t *testing.T) {
	checkBound(t, "input.rs", []boundCase{
		{"sodiumoxide", "use sodiumoxide::crypto::{box_, secretbox, sign};\nfn f() {\n    let (pk, sk) = sign::gen_keypair();\n    sign::sign(m, &sk);\n    sign::verify_detached(&s, m, &sign::PublicKey(b));\n    box_::seal(m, &n, &p, &k);\n    secretbox::seal(m, &n, &k);\n}\n",
			[]string{"3 Ed25519 key_generation at_risk", "4 Ed25519 signature at_risk", "5 Ed25519 signature at_risk", "5 Ed25519 key_loading at_risk", "6 X25519 key_establishment at_risk", "7 XSalsa20-Poly1305 encryption unknown"}},
		{"more of sodiumoxide", "use sodiumoxide::crypto::{aead, auth, generichash, hash, kx, pwhash, sealedbox};\nfn f() {\n    sealedbox::seal(m, &p);\n    kx::client_session_keys(&a, &b, &c);\n    aead::seal(m, None, &n, &k);\n    aead::chacha20poly1305_ietf::seal(m, None, &n, &k);\n    pwhash::pwhash_verify(&h, p);\n    pwhash::argon2id13::derive_key(k, p, &s, a, b);\n    auth::authenticate(m, &k);\n    hash::hash(m);\n    hash::sha256::hash(m);\n    generichash::hash(m, None, None);\n}\n",
			[]string{"3 X25519 key_establishment at_risk", "4 X25519 key_establishment at_risk", "5 XChaCha20-Poly1305 encryption unknown", "6 ChaCha20-Poly1305 encryption unknown", "7 scrypt key_derivation unknown",
				"8 Argon2id key_derivation unknown", "9 HMAC-SHA-512 mac unknown", "10 SHA-512 hash unknown", "11 SHA-256 hash unknown", "12 BLAKE2b hash unknown"}},
		{"everything in a module", "use sodiumoxide::crypto::sign::*;\nfn f() {\n    let (a, b) = gen_keypair();\n    sign_detached(m, &b);\n}\n", []string{"3 Ed25519 key_generation at_risk", "4 Ed25519 signature at_risk"}},
		{"a crate that another one gives on", "use shop_common::{log, sodiumoxide};\nuse sodiumoxide::crypto::sign;\nfn f() {\n    sign::gen_keypair();\n    shop_common::sodiumoxide::crypto::box_::gen_keypair();\n}\n",
			[]string{"4 Ed25519 key_generation at_risk", "5 X25519 key_generation at_risk"}},
		{"given on in one line", "use shop_common::sodiumoxide::crypto::sign;\nuse shop_common::sha2::{Digest, Sha256};\nfn f() {\n    sign::verify(m, &p);\n    Sha256::digest(b);\n}\n",
			[]string{"4 Ed25519 signature at_risk", "5 SHA-256 hash unknown"}},
		{"a function with the name of a module", "use sodiumoxide::crypto::sign;\nfn sign(m: &[u8]) {\n    sign::sign(m, &k);\n}\n", []string{"3 Ed25519 signature at_risk"}},
		{"modules of the project", "use crate::sodiumoxide::crypto::sign;\nuse super::crypto::secretbox;\nmod sha256;\nfn f() {\n    sign::gen_keypair();\n    secretbox::seal(m, n, k);\n    sha256::digest(b);\n    // sodiumoxide::crypto::sign::gen_keypair()\n}\n", nil},
		{"the crate sha256", "use sha256::{digest, try_digest};\nfn f() {\n    digest(a);\n    try_digest(p);\n    sha256::digest(b);\n}\n", []string{"3 SHA-256 hash unknown", "4 SHA-256 hash unknown", "5 SHA-256 hash unknown"}},
		{"a digest of the project", "use crate::text::digest;\nfn f() {\n    digest(a);\n}\n", nil},
		{"use in a function", "fn f() {\n    use sha2::{Digest, Sha256};\n    let a = Sha256::digest(b);\n    let c = <Sha256 as Digest>::digest(d);\n}\n", []string{"3 SHA-256 hash unknown", "4 SHA-256 hash unknown"}},
		{"a cast to something else", "use crate::Sha256;\nfn f() {\n    <Sha256 as Name>::digest(b);\n    let x = <u8 as Into<u32>>::into(1);\n}\n", nil},
		{"RSA keys of ring", "use ring::signature::{self, RsaKeyPair};\nfn f() {\n    let k = RsaKeyPair::from_pkcs8(b)?;\n    k.sign(&signature::RSA_PKCS1_SHA256, &rng, m, &mut s)?;\n    ring::rsa::KeyPair::from_der(b)?;\n}\n",
			[]string{"3 RSA key_loading at_risk", "4 RSA signature at_risk", "5 RSA key_loading at_risk"}},

		{"blst", "use blst::min_pk::*;\nfn f() {\n    let sk = SecretKey::key_gen(&ikm, &[]).unwrap();\n    let sig = sk.sign(m, d, &[]);\n    let s = Signature::from_bytes(b).unwrap();\n    s.fast_aggregate_verify(true, m, d, &keys);\n    AggregateSignature::aggregate(&all, true);\n    blst::min_sig::PublicKey::uncompress(b);\n}\n",
			[]string{"3 ECC BLS12-381 key_generation at_risk", "4 ECC BLS12-381 signature at_risk", "5 ECC BLS12-381 signature at_risk", "6 ECC BLS12-381 signature at_risk", "7 ECC BLS12-381 signature at_risk", "8 ECC BLS12-381 key_loading at_risk"}},
		{"BLS in other crates", "use bls_signatures::{verify_messages, PrivateKey};\nuse ark_bls12_381::Bls12_381;\nfn f() {\n    PrivateKey::generate(&mut rng);\n    verify_messages(&s, &m, &k);\n    threshold_crypto::SecretKeySet::random(3, &mut rng);\n    bls12_381::pairing(&a, &b);\n    bls12_381_plus::G1Projective::random(&mut rng);\n    <Bls12_381 as Pairing>::pairing(a, b);\n    ark_bn254::Bn254::pairing(a, b);\n}\n",
			[]string{"4 ECC BLS12-381 key_generation at_risk", "5 ECC BLS12-381 signature at_risk", "6 ECC BLS12-381 key_generation at_risk", "7 ECC BLS12-381 unknown at_risk", "8 ECC BLS12-381 unknown at_risk", "9 ECC BLS12-381 unknown at_risk", "10 ECC BN254 unknown at_risk"}},
		{"FROST", "use frost_secp256k1_tr as frost;\nfn f() {\n    frost::keys::generate_with_dealer(5, 3, list, &mut rng)?;\n    frost::round1::commit(k, &mut rng);\n    frost::round2::sign(&p, n, k)?;\n    frost::aggregate(&p, &s, &k)?;\n    frost_ed25519::round2::sign(&p, n, k)?;\n    frost_ristretto255::keys::dkg::part1(i, 5, 3, r)?;\n}\n",
			[]string{"3 ECC secp256k1 key_generation at_risk", "4 ECC secp256k1 signature at_risk", "5 ECC secp256k1 signature at_risk", "6 ECC secp256k1 signature at_risk", "7 Ed25519 signature at_risk", "8 ECC ristretto255 key_generation at_risk"}},
		{"ristretto255", "use curve25519_dalek::{constants::RISTRETTO_BASEPOINT_TABLE, ristretto::{CompressedRistretto, RistrettoPoint}};\nfn f() {\n    let p = &s * RISTRETTO_BASEPOINT_TABLE;\n    let q = RistrettoPoint::from_uniform_bytes(&b);\n    let r = CompressedRistretto(b).decompress();\n    let z = s * curve25519_dalek::constants::ED25519_BASEPOINT_POINT;\n}\n",
			[]string{"3 ECC ristretto255 unknown at_risk", "4 ECC ristretto255 unknown at_risk", "5 ECC ristretto255 unknown at_risk", "6 ECC edwards25519 unknown at_risk"}},
		{"sr25519", "use schnorrkel::{signing_context, Keypair};\nfn f() {\n    let k = Keypair::generate();\n    k.sign_simple(c, m);\n    schnorrkel::PublicKey::from_bytes(b)?;\n    signing_context(b);\n}\n",
			[]string{"3 ECC ristretto255 key_generation at_risk", "4 ECC ristretto255 signature at_risk", "5 ECC ristretto255 key_loading at_risk", "6 ECC ristretto255 signature at_risk"}},
		{"OPRF, SPAKE2 and OPAQUE", "use spake2::{Ed25519Group, Spake2};\nuse voprf::{OprfClient, OprfServer, Ristretto255};\nfn f() {\n    OprfClient::<Ristretto255>::blind(b, &mut r)?;\n    OprfServer::<Suite>::new(&mut r)?;\n    voprf::VoprfServer::<p256::NistP256>::new_with_key(b)?;\n    Spake2::<Ed25519Group>::start_a(&p, &a, &b);\n    opaque_ke::ClientLogin::<Suite>::start(&mut r, p)?;\n}\n",
			[]string{"4 ECC ristretto255 unknown at_risk", "5 ECC unknown at_risk", "6 ECC P-256 unknown at_risk", "7 ECC edwards25519 key_establishment at_risk", "8 ECC key_establishment at_risk"}},
		{"blind RSA", "use blind_rsa_signatures::{KeyPair, KeyPairSha384PSSDeterministic, SecretKey};\nfn f() {\n    KeyPair::generate(&mut rng, 2048)?;\n    KeyPairSha384PSSDeterministic::generate(&mut rng, 3072)?;\n    let k = SecretKey::from_pem(b).unwrap();\n    k.blind_sign(m);\n}\n",
			[]string{"3 RSA 2048 key_generation at_risk", "4 RSA 3072 key_generation at_risk", "5 RSA key_loading at_risk", "6 RSA signature at_risk"}},
		{"names that are no library", "use crate::frost::aggregate;\nuse crate::keys::{Keypair, SecretKey, OprfClient, Spake2};\nconst RISTRETTO_BASEPOINT_TABLE: u8 = 1;\nstruct RistrettoPoint;\nfn f() {\n    aggregate(&p, &s, &k);\n    Keypair::generate();\n    SecretKey::key_gen(&ikm, &[]);\n    OprfClient::<Ristretto255>::blind(b, r);\n    Spake2::<Ed25519Group>::start_a(&p, &a, &b);\n    RistrettoPoint::random(&mut r);\n    let a = RISTRETTO_BASEPOINT_TABLE;\n    let s = \"blst::min_pk::SecretKey::key_gen(a)\";\n}\n", nil},
	})
}

func TestMoreLibrariesInGo(t *testing.T) {
	const circl = "github.com/cloudflare/circl/"
	in := func(path, body string) string {
		return "package a\nimport \"" + path + "\"\nfunc f() {\n" + body + "}\n"
	}
	checkBound(t, "input.go", []boundCase{
		{"BLS of CIRCL", in(circl+"sign/bls", "\tk, _ := bls.KeyGen[bls.KeyG1SigG2](i, nil, nil)\n\tbls.Sign(k, m)\n\tbls.Verify[bls.G1](p, m, s)\n"),
			[]string{"4 ECC BLS12-381 key_generation at_risk", "5 ECC BLS12-381 signature at_risk", "6 ECC BLS12-381 signature at_risk"}},
		{"pairings", in(circl+"ecc/bls12381", "\tbls12381.Pair(p, q)\n"), []string{"4 ECC BLS12-381 unknown at_risk"}},
		{"gnark-crypto", in("github.com/consensys/gnark-crypto/ecc/bls12-381", "\tbls12381.PairingCheck(a, b)\n"), []string{"4 ECC BLS12-381 unknown at_risk"}},
		{"signatures of gnark-crypto", in("github.com/consensys/gnark-crypto/ecc/bn254/ecdsa", "\tk, _ := ecdsa.GenerateKey(r)\n\tk.Sign(m, h)\n\tvar p ecdsa.PublicKey\n\tp.Verify(s, m, h)\n"),
			[]string{"4 ECC BN254 key_generation at_risk", "5 ECC BN254 signature at_risk", "7 ECC BN254 signature at_risk"}},
		{"BLS of herumi", in("github.com/herumi/bls-eth-go-binary/bls", "\tvar k bls.SecretKey\n\tk.SetByCSPRNG()\n\tk.SignByte(m)\n\tvar s bls.Sign\n\ts.VerifyByte(p, m)\n"),
			[]string{"5 ECC BLS12-381 key_generation at_risk", "6 ECC BLS12-381 signature at_risk", "8 ECC BLS12-381 signature at_risk"}},
		{"blst", "package a\nimport blst \"github.com/supranational/blst/bindings/go\"\ntype Signature = blst.P2Affine\nfunc f() {\n\tk := blst.KeyGen(i)\n\ts := new(Signature).Sign(k, m, d)\n\tvar t blst.P1Affine\n\tt.FastAggregateVerify(true, p, m, d)\n}\n",
			[]string{"5 ECC BLS12-381 key_generation at_risk", "6 ECC BLS12-381 signature at_risk", "8 ECC BLS12-381 signature at_risk"}},
		{"kilic", in("github.com/kilic/bls12-381", "\tbls12381.NewEngine()\n"), []string{"4 ECC BLS12-381 unknown at_risk"}},
		{"OPRF", in(circl+"oprf", "\tk, _ := oprf.GenerateKey(oprf.SuiteP256, r)\n\tsuite := oprf.SuiteRistretto255\n\toprf.NewServer(suite, k)\n\tif suite == oprf.SuiteP521 {\n\t}\n"),
			[]string{"4 ECC P-256 key_generation at_risk", "5 ECC ristretto255 unknown at_risk", "6 ECC unknown at_risk"}},
		{"groups", in(circl+"group", "\tg := group.Ristretto255\n\tgroup.P256.HashToElement(a, b)\n\tswitch g {\n\tcase group.P384:\n\t}\n"), []string{"4 ECC ristretto255 unknown at_risk", "5 ECC P-256 unknown at_risk"}},
		{"blind RSA", in(circl+"blindsign/blindrsa", "\tblindrsa.NewClient(blindrsa.SHA384PSSDeterministic, p)\n\tblindrsa.NewSigner(k)\n"), []string{"4 RSA signature at_risk", "5 RSA signature at_risk"}},
		{"blind RSA, later steps", in(circl+"blindsign/blindrsa", "\tc, err := blindrsa.NewClient(blindrsa.SHA384PSSDeterministic, p)\n\tm, s, err := c.Blind(r, m)\n\tc.Finalize(s, m)\n\tblindrsa.NewSigner(k).BlindSign(m)\n\tother.Blind(r, m)\n"),
			[]string{"4 RSA signature at_risk", "5 RSA signature at_risk", "6 RSA signature at_risk", "7 RSA signature at_risk"}},
		{"RSA in shares", in(circl+"tss/rsa", "\trsa.GenerateKey(r, 2048)\n\trsa.Deal(r, 5, 3, k, false)\n"), []string{"4 RSA 2048 key_generation at_risk", "5 RSA signature at_risk"}},
		{"other packages of CIRCL", "package a\nimport (\"" + circl + "dh/x448\"; \"" + circl + "sign/ed448\"; \"" + circl + "sign/ed25519\"; \"" + circl + "sign/eddilithium3\")\nfunc f() {\n\tx448.Shared(&z, &s, &p)\n\ted448.GenerateKey(r)\n\ted25519.SignPh(k, m, c)\n\teddilithium3.GenerateKey(r)\n}\n",
			[]string{"4 ECC x448 key_establishment at_risk", "5 ECC ed448 key_generation at_risk", "6 Ed25519 signature at_risk", "7 Dilithium 3 key_generation unknown"}},
		{"FROST", in("github.com/bytemare/frost", "\ts := frost.Default\n\tfrost.VerifySignature(frost.Ed25519, m, g, p)\n\tfrost.NewKeyShare(frost.P256, 1, a, b, c)\n"),
			[]string{"4 ECC ristretto255 signature at_risk", "5 Ed25519 signature at_risk", "6 ECC P-256 key_loading at_risk"}},
		{"FROST with Ed25519", in("github.com/taurusgroup/frost-ed25519/pkg/frost", "\tfrost.NewKeygenState(a, b, c, 0)\n\tfrost.NewSignState(a, b, c, m, 0)\n"), []string{"4 Ed25519 key_generation at_risk", "5 Ed25519 signature at_risk"}},
		{"ristretto255", in("github.com/gtank/ristretto255", "\te := ristretto255.NewElement()\n\te.ScalarBaseMult(s)\n\tristretto255.NewScalar()\n"), []string{"4 ECC ristretto255 unknown at_risk", "5 ECC ristretto255 unknown at_risk"}},
		{"go-ristretto", in("github.com/bwesterb/go-ristretto", "\tvar p ristretto.Point\n\tp.ScalarMultBase(&s)\n"), []string{"5 ECC ristretto255 unknown at_risk"}},
		{"edwards25519", in("filippo.io/edwards25519", "\tnew(edwards25519.Point).ScalarBaseMult(s)\n\tedwards25519.NewGeneratorPoint()\n"), []string{"4 ECC edwards25519 unknown at_risk", "5 ECC edwards25519 unknown at_risk"}},
		{"keys from a password", "package a\nimport (\"github.com/bytemare/opaque\"; \"salsa.debian.org/vasudev/gospake2\")\nfunc f() {\n\topaque.DefaultConfiguration()\n\tc := &opaque.Configuration{OPRF: opaque.P256Sha256}\n\tgospake2.SPAKE2A(p, a, b)\n}\n",
			[]string{"4 ECC ristretto255 key_establishment at_risk", "5 ECC P-256 key_establishment at_risk", "6 ECC edwards25519 key_establishment at_risk"}},
		{"AES-SIV", in("github.com/miscreant/miscreant.go", "\tmiscreant.NewAEAD(\"AES-SIV\", k, 16)\n"), []string{"4 AES encryption unknown"}},
		{"QUIC and LDAP", "package a\nimport (\"github.com/quic-go/quic-go\"; \"github.com/go-ldap/ldap/v3\")\nfunc f() {\n\tquic.ListenAddr(a, t, nil)\n\tldap.DialTLS(\"tcp\", a, t)\n\tldap.DialURL(a)\n}\n", []string{"4 TLS unknown unknown", "5 TLS unknown unknown"}},

		{"a point of the standard library", in("crypto/elliptic", "\tc := elliptic.P384()\n\tc.ScalarMult(x, y, k)\n"), nil},
		{"names that are no library", "package a\nimport (\"example.com/bls\"; \"example.com/group\"; \"example.com/frost\"; \"example.com/quic\"; \"example.com/oprf\")\ntype SecretKey struct{}\nfunc f() {\n\tbls.KeyGen[bls.G1](i, nil, nil)\n\tvar k bls.SecretKey\n\tk.SignByte(m)\n\tvar o SecretKey\n\to.SetByCSPRNG()\n\tgroup.P256.HashToElement(a, b)\n\tfrost.VerifySignature(frost.Ed25519, m, g, p)\n\tquic.Dial(a, b)\n\toprf.NewServer(oprf.SuiteP256, k)\n}\n", nil},
	})
}

// The name of the package is not always the last part of its path.
func TestMoreGoPackageNames(t *testing.T) {
	for path, want := range map[string]string{
		"github.com/consensys/gnark-crypto/ecc/bw6-761": "bw6761", "github.com/kilic/bls12-381": "bls12381", "github.com/supranational/blst/bindings/go": "blst",
		"github.com/miscreant/miscreant.go": "miscreant", "github.com/go-ldap/ldap/v3": "ldap", "example.com/bls12-381": "bls12-381",
	} {
		if got := goPackageName(path); got != want {
			t.Errorf("%s gave %s, want %s", path, got, want)
		}
	}
}

func TestMoreRustAndGoPackages(t *testing.T) {
	for _, name := range []string{"sodiumoxide", "bls12-381", "bls12_381_plus", "frost-secp256k1-tr", "curve25519_dalek", "opaque-ke"} {
		if _, known := cargoPackage(name); !known {
			t.Errorf("the crate %s is not known", name)
		}
	}
	for _, name := range []string{"frost", "bls", "sha2-extra"} {
		if _, known := cargoPackage(name); known {
			t.Errorf("the crate %s is no library that we know", name)
		}
	}
	items, _, _ := scanGoManifest("go_mod")([]byte("module example.com/shop\n\nrequire (\n\tgithub.com/supranational/blst v0.3.14\n\tgithub.com/gtank/ristretto255 v0.1.2\n\tgithub.com/quic-go/quic-go v0.50.0\n\texample.com/blst v1.0.0\n)\n"), 10)
	if len(items) != 2 || items[0].Package != "github.com/supranational/blst" || items[1].Package != "github.com/gtank/ristretto255" {
		t.Errorf("got %+v", items)
	}
}
