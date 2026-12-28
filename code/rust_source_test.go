// SPDX-License-Identifier: Apache-2.0

package code

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cybrsoldier/quantum-check/engine"
)

func TestRustImportedLibraries(t *testing.T) {
	const rng = "fn main() {\n"
	checkBound(t, "input.rs", []boundCase{
		{"RSA", "use rsa::RsaPrivateKey;\n" + rng + "let key = RsaPrivateKey::new(&mut rng, 3072)?; }\n", []string{"3 RSA 3072 key_generation at_risk"}},
		{"small RSA key", "use rsa::RsaPrivateKey;\n" + rng + "let key = RsaPrivateKey::new(&mut OsRng, 1_024usize).unwrap(); }\n", []string{"3 RSA 1024 key_generation at_risk"}},
		{"size in a variable", "use rsa::RsaPrivateKey;\n" + rng + "let key = RsaPrivateKey::new(&mut rng, bits)?; }\n", []string{"3 RSA key_generation at_risk"}},
		{"crate by its name", rng + "let key = rsa::RsaPrivateKey::new(&mut rng, 2048)?;\nlet other = ::rsa::RsaPublicKey::from_public_key_pem(pem)?; }\n",
			[]string{"2 RSA 2048 key_generation at_risk", "3 RSA key_loading at_risk"}},
		{"given a key", "use rsa::{RsaPublicKey, pkcs8::DecodePublicKey};\n" + rng + "let key = RsaPublicKey::from_public_key_pem(pem)?; }\n", []string{"3 RSA key_loading at_risk"}},
		{"use trees", "use ring::{rand, signature::{self, KeyPair as _}, agreement as ag};\n" + rng +
			"let a = signature::Ed25519KeyPair::generate_pkcs8(&rng)?;\nlet b = ag::EphemeralPrivateKey::generate(&ag::ECDH_P256, &rng)?; }\n",
			[]string{"3 Ed25519 key_generation at_risk", "4 ECC P-256 key_establishment at_risk"}},
		{"ring constants", "use ring::signature;\nuse ring::signature::ECDSA_P384_SHA384_FIXED_SIGNING;\n" + rng +
			"let a = signature::EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, &rng)?;\n" +
			"let b = signature::UnparsedPublicKey::new(&signature::RSA_PKCS1_2048_8192_SHA1_FOR_LEGACY_USE_ONLY, key);\n" +
			"let c = signature::UnparsedPublicKey::new(&signature::ED25519, key);\nlet d = signature::UnparsedPublicKey::new(algorithm, key);\n" +
			"let e = signature::UnparsedPublicKey::new(&CHOSEN, key); }\n",
			[]string{"4 ECC P-384 key_generation at_risk", "5 RSA signature at_risk", "5 SHA-1 signature at_risk", "6 Ed25519 signature at_risk", "7 unknown unknown", "8 unknown unknown"}},
		{"ring hashes", "use ring::{digest, hmac};\n" + rng + "let a = digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, data);\n" +
			"let b = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, key);\nlet c = digest::digest(&digest::SHA256, data);\nlet d = hmac::Key::new(algorithm, key); }\n",
			[]string{"3 SHA-1 unknown unknown", "4 SHA-1 mac at_risk", "5 SHA-256 hash unknown", "6 HMAC mac unknown"}},
		{"aws-lc-rs", "use aws_lc_rs::{kem, rsa::{KeyPair, KeySize}, unstable::signature::{PqdsaKeyPair, ML_DSA_65_SIGNING}};\n" + rng +
			"let a = kem::DecapsulationKey::generate(&kem::ML_KEM_1024)?;\nlet b = KeyPair::generate(KeySize::Rsa3072)?;\nlet c = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING)?; }\n",
			[]string{"3 ML-KEM 1024 key_generation unknown", "4 RSA 3072 key_generation at_risk", "5 ML-DSA 65 key_generation unknown"}},
		{"curves", "use p384::ecdsa::SigningKey;\nuse k256::SecretKey;\n" + rng +
			"let a = SigningKey::random(&mut OsRng);\nlet b = SecretKey::from_slice(bytes)?;\nlet c = p256::ecdh::EphemeralSecret::random(&mut OsRng); }\n",
			[]string{"4 ECC P-384 key_generation at_risk", "5 ECC secp256k1 key_loading at_risk", "6 ECC P-256 key_establishment at_risk"}},
		{"ecdsa with a curve", "use ecdsa::SigningKey;\nuse p521::NistP521;\n" + rng + "let a = SigningKey::<NistP521>::random(&mut OsRng); }\n",
			[]string{"4 ECC P-521 key_generation at_risk"}},
		{"dalek", "use ed25519_dalek::SigningKey;\nuse x25519_dalek::{EphemeralSecret, PublicKey};\n" + rng +
			"let a = SigningKey::generate(&mut csprng);\nlet b = EphemeralSecret::random_from_rng(OsRng);\nlet c = PublicKey::from(&b); }\n",
			[]string{"4 Ed25519 key_generation at_risk", "5 X25519 key_establishment at_risk", "6 X25519 key_establishment at_risk"}},
		{"OpenSSL", "use openssl::{rsa::Rsa, dh::Dh, dsa::Dsa, pkey::PKey, hash::MessageDigest};\n" + rng +
			"let a = Rsa::generate(4096)?;\nlet b = Dh::get_1024_160()?;\nlet c = Dsa::generate(2048)?;\nlet d = PKey::generate_x448()?;\nlet e = MessageDigest::md5(); }\n",
			[]string{"3 RSA 4096 key_generation at_risk", "4 DH 1024 key_establishment at_risk", "5 DSA 2048 key_generation at_risk",
				"6 ECC x448 key_generation at_risk", "7 MD5 unknown unknown"}},
		{"hashes stay unknown", "use sha1::{Sha1, Digest};\nuse md5::Md5;\n" + rng + "let a = Sha1::digest(data);\nlet b = Md5::new();\nlet c = md5::compute(data); }\n",
			[]string{"4 SHA-1 unknown unknown", "5 MD5 unknown unknown", "6 MD5 unknown unknown"}},
		{"old hashes in a MAC", "use hmac::{Hmac, Mac};\nuse sha1::Sha1;\nuse sha2::Sha256;\ntype HmacSha1 = Hmac<Sha1>;\npub type HmacSha256 = Hmac<Sha256>;\n" + rng +
			"let a = HmacSha1::new_from_slice(key)?;\nlet b = Hmac::<md5::Md5>::new_from_slice(key)?;\nlet c = Hmac::<Sha256>::new_from_slice(key)?; }\n",
			[]string{"4 SHA-1 mac at_risk", "8 MD5 mac at_risk", "5 HMAC-SHA-256 mac unknown", "9 HMAC-SHA-256 mac unknown"}},
		{"old hash in a signature", "use rsa::pkcs1v15::SigningKey;\nuse rsa::{Oaep, Pss};\nuse sha1::Sha1;\nuse sha2::Sha256;\n" + rng +
			"let a = SigningKey::<Sha1>::new(key);\nlet b = SigningKey::<Sha256>::new(key);\nlet c = Oaep::new::<Sha256>();\nlet d = Pss::new::<Sha1>(); }\n",
			[]string{"6 RSA signature at_risk", "6 SHA-1 signature at_risk", "7 RSA signature at_risk", "8 RSA unknown at_risk", "9 RSA signature at_risk", "9 SHA-1 signature at_risk"}},
		{"new methods", "use ml_kem::{MlKem1024, KemCore};\nuse slh_dsa::{SigningKey, Shake128f, Sha2_256s};\nuse oqs::kem::{Kem, Algorithm};\n" + rng +
			"let a = MlKem1024::generate(&mut rng);\nlet b = ml_dsa::MlDsa44::key_gen(&mut rng);\nlet c = SigningKey::<Shake128f>::new(&mut rng);\n" +
			"let d = slh_dsa::SigningKey::<Sha2_256s>::new(&mut rng);\nlet e = Kem::new(Algorithm::MlKem512)?;\nlet f = oqs::sig::Sig::new(oqs::sig::Algorithm::SphincsSha2128fSimple)?;\n" +
			"let g = pqcrypto_kyber::kyber768::keypair();\nlet h = pqcrypto::sign::sphincsshake256ssimple::keypair();\nlet i = Kem::new(chosen)?; }\n",
			[]string{"5 ML-KEM 1024 key_generation unknown", "6 ML-DSA 44 key_generation unknown", "7 SLH-DSA SHAKE-128f key_generation unknown",
				"8 SLH-DSA SHA2-256s key_generation unknown", "9 ML-KEM 512 key_establishment unknown", "10 SPHINCS+ SHA2-128f signature unknown",
				"11 Kyber 768 key_generation unknown", "12 SPHINCS+ SHAKE-256s key_generation unknown", "13 unknown unknown"}},
		{"beside ML-KEM", "use x25519_dalek::StaticSecret;\n" + rng + "let a = StaticSecret::random_from_rng(OsRng);\nlet b = ml_kem::MlKem768::generate(&mut rng);\nlet c = k256::ecdh::EphemeralSecret::random(&mut rng); }\n",
			[]string{"3 X25519 key_establishment unknown", "4 ML-KEM 768 key_generation unknown", "5 ECC secp256k1 key_establishment at_risk"}},
		{"JSON Web Tokens", "use jsonwebtoken::{encode, Algorithm, EncodingKey, Header, Validation};\n" + rng +
			"let a = Header::new(Algorithm::PS256);\nlet b = EncodingKey::from_ec_pem(pem)?;\nlet c = Validation::new(Algorithm::HS256);\nlet d = Validation::new(Algorithm::EdDSA); }\n",
			[]string{"3 RSA signature at_risk", "4 ECC key_loading at_risk", "6 Ed25519 signature at_risk", "5 HMAC-SHA-256 mac unknown"}},
		{"DSA crate", "use dsa::{Components, KeySize, SigningKey};\n" + rng + "let c = Components::generate(&mut rng, KeySize::DSA_1024_160);\nlet k = SigningKey::generate(&mut rng, c); }\n",
			[]string{"3 DSA 1024 key_generation at_risk", "4 DSA key_generation at_risk"}},
		{"use after the code", rng + "let a = Rsa::generate(2048)?; }\nuse openssl::rsa::Rsa;\n", []string{"2 RSA 2048 key_generation at_risk"}},
		{"use in a block", rng + "use openssl::rsa::Rsa as R;\nlet a = R::generate(2048)?; }\n", []string{"3 RSA 2048 key_generation at_risk"}},
		{"use everything", "use openssl::rsa::*;\npub(crate) use md5::*;\n" + rng + "let a = Rsa::generate(2048)?;\nlet b = compute(data); }\n",
			[]string{"4 RSA 2048 key_generation at_risk", "5 MD5 unknown unknown"}},
		{"extern crate", "extern crate openssl as ssl;\n" + rng + "let a = ssl::rsa::Rsa::generate(2048)?; }\n", []string{"3 RSA 2048 key_generation at_risk"}},
		{"spread over lines", "use rsa::RsaPrivateKey;\n" + rng + "let key = RsaPrivateKey\n    ::new(\n        &mut rng, // the random source\n        2048,\n    )?; }\n",
			[]string{"3 RSA 2048 key_generation at_risk"}},

		{"no use", rng + "let a = Rsa::generate(2048)?;\nlet b = RsaPrivateKey::new(&mut rng, 2048)?;\nlet c = Sha1::new(); }\n",
			[]string{"2 RSA unknown unknown", "3 RSA unknown unknown", "4 SHA-1 unknown unknown"}},
		{"its own type", "struct Rsa;\nimpl Rsa { fn generate(bits: u32) -> Self { Rsa } }\n" + rng + "let a = Rsa::generate(2048); }\n", nil},
		{"its own module", "mod rsa;\n" + rng + "let a = rsa::RsaPrivateKey::new(&mut rng, 2048)?; }\n", []string{"3 RSA 2048 key_generation unknown"}},
		{"a module of the project", "use crate::keys::Rsa;\nuse self::rsa::RsaPrivateKey;\n" + rng + "let a = Rsa::generate(2048)?;\nlet b = RsaPrivateKey::new(&mut rng, 2048)?; }\n", nil},
		{"two crates, one name", "use rsa::pkcs1v15::SigningKey;\nuse p256::ecdsa::SigningKey;\n" + rng + "let a = SigningKey::random(&mut rng, 2048)?; }\n",
			[]string{"4 RSA key_generation unknown", "4 ECC P-256 key_generation unknown"}},
		{"methods on values", "use openssl::rsa::Rsa;\n" + rng + "let rsa = load();\nlet a = rsa.generate(2048);\nlet b = self.rsa::new();\nlet c = keys.md5::compute(data); }\n", nil},
		{"a function of its own", "use md5::compute;\nfn compute(data: &[u8]) -> u32 { 0 }\n" + rng + "let a = compute(data); }\n",
			[]string{"4 MD5 unknown unknown"}},
		{"comments, strings and lifetimes", "use openssl::rsa::Rsa;\n/* Rsa::generate(1) /* Rsa::generate(2) */ Rsa::generate(3) */\n" +
			"/// Rsa::generate(4)\nfn make<'a>(text: &'a str) -> &'a str {\n    let a = \"Rsa::generate(5)\\\"\";\n    let b = r#\"Rsa::generate(6) \" still\"#;\n" +
			"    let c = 'x'; let d = '\"'; let e = b'\\''; let f = '\\u{1F512}';\n    let g = \"two\nRsa::generate(7)\";\n    'outer: loop { break 'outer; }\n" +
			"    let h = br\"C:\\keys\\\"; let i = Rsa::generate(2048); text }\n",
			[]string{"11 RSA 2048 key_generation at_risk"}},
	})
}

func TestCargoPackages(t *testing.T) {
	folder := t.TempDir()
	write := func(name, content string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(filepath.Join(folder, name)), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(folder, name), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("shop/Cargo.toml", `[package]
name = "shop"
description = """
[dependencies]
fake-rsa = "1"
"""

[dependencies]
rsa = { version = "0.9.6", features = ["sha2"] } # the main one
"ring" = "0.17"
sha = { package = "sha1", version = "=0.10.6" }
serde = "1"
ml_kem = "0.2"
Openssl = "0.10"
x25519-dalek = { git = "https://example.com/dalek" }

[dependencies.p256]
version = ">=0.13, <0.14"
features = [
  "ecdh",
]

[dev-dependencies]
hmac.version = "0.12"
md-5 = "0.10"

[target.'cfg(unix)'.dependencies]
aws-lc-rs = { workspace = true }

[target."x86_64-pc-windows-msvc".build-dependencies]
rcgen = "0.13"

[[bin]]
name = "rsa"

[features]
ring = []
`)
	write("Cargo.toml", `[workspace]
members = ["shop"]

[workspace.dependencies]
aws-lc-rs = "1.13"
oqs = { version = "0.10", default-features = false }
`)
	write("Cargo.lock", `version = 4

[[package]]
name = "rsa"
version = "0.9.6"
source = "registry+https://github.com/rust-lang/crates.io-index"
dependencies = [
 "sha1",
]

[[package]]
name = "serde"
version = "1.0.210"

[[package]]
name = "sha1"
version = "0.10.6"

[[package]]
name = "sha1"
version = "0.6.1"

[metadata]
name = "rsa"
`)
	run := engine.NewRun("code", "synthetic", "test")
	options := Defaults()
	options.ShowPaths = true
	if err := Scan(context.Background(), folder, options, run); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, item := range run.Observations {
		got = append(got, strings.Join(strings.Fields(fmt.Sprintf("%s %s %s %s %s %s", item.Locator, item.Source, item.Package, item.Version, item.Relation, item.Result)), " "))
	}
	slices.Sort(got)
	want := []string{
		"Cargo.lock cargo_lockfile rsa 0.9.6 lockfile_recorded unknown",
		"Cargo.lock cargo_lockfile sha1 0.10.6 lockfile_recorded unknown",
		"Cargo.lock cargo_lockfile sha1 0.6.1 lockfile_recorded unknown",
		"Cargo.toml cargo_manifest aws-lc-rs 1.13 declared unknown",
		"Cargo.toml cargo_manifest oqs 0.10 declared unknown",
		"shop/Cargo.toml cargo_manifest aws-lc-rs declared unknown",
		"shop/Cargo.toml cargo_manifest hmac 0.12 declared_development unknown",
		"shop/Cargo.toml cargo_manifest md-5 0.10 declared_development unknown",
		"shop/Cargo.toml cargo_manifest ml-kem 0.2 declared unknown",
		"shop/Cargo.toml cargo_manifest openssl 0.10 declared unknown",
		"shop/Cargo.toml cargo_manifest p256 >=0.13, <0.14 declared unknown",
		"shop/Cargo.toml cargo_manifest rcgen 0.13 declared unknown",
		"shop/Cargo.toml cargo_manifest ring 0.17 declared unknown",
		"shop/Cargo.toml cargo_manifest rsa 0.9.6 declared unknown",
		"shop/Cargo.toml cargo_manifest sha1 =0.10.6 declared unknown",
		"shop/Cargo.toml cargo_manifest x25519-dalek declared unknown",
	}
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if len(run.Coverage.Skipped) != 0 {
		t.Errorf("skipped: %+v", run.Coverage.Skipped)
	}
}

func TestRustNames(t *testing.T) {
	for text, want := range map[string]string{
		"sphincssha2128fsimple": "SPHINCS+-SHA2-128f-simple", "SphincsShake256sSimple": "SPHINCS+-SHAKE-256s-simple",
		"sphincsharaka128f": "sphincsharaka128f", "MlKem768": "MlKem768",
	} {
		if got := rustMethodName(text); got != want {
			t.Errorf("%s gave %s, want %s", text, got, want)
		}
	}
	for text, want := range map[string]string{"Sha2_128s": "SLH-DSA-SHA2-128s", "Shake256f": "SLH-DSA-SHAKE-256f", "Shake_192s": "SLH-DSA-SHAKE-192s", "Haraka128f": ""} {
		if got := slhName(text); got != want {
			t.Errorf("%s gave %s, want %s", text, got, want)
		}
	}
	for text, want := range map[string]int{"2048": 2048, "4_096": 4096, "2048usize": 2048, "3072_u32": 3072, "bits": 0, "0x800": 0} {
		if got := rustNumber(text); got != want {
			t.Errorf("%s gave %d, want %d", text, got, want)
		}
	}
}
