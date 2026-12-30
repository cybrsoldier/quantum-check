// SPDX-License-Identifier: Apache-2.0

package code

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/cybrsoldier/quantum-check/engine"
)

type hybridCase struct{ name, file, source string }

// olderIn gives the reasons of the older half in a file.
func olderIn(t *testing.T, tc hybridCase) (reasons []string) {
	t.Helper()
	for _, item := range scanOne(t, tc.file, tc.source, Defaults()).Observations {
		if (item.Algorithm == "X25519" || item.Algorithm == "ECC") && item.Kind != engine.Inventory && item.Kind != engine.Named {
			reasons = append(reasons, item.Reason)
			if item.Result != engine.Unknown {
				t.Errorf("%s: line %d is %s", tc.name, item.Line, item.Result)
			}
		}
	}
	if len(reasons) == 0 {
		t.Errorf("%s: no older method found", tc.name)
	}
	return reasons
}

func TestHybridsMadeByHand(t *testing.T) {
	for _, tc := range []hybridCase{
		{"Python", "a.py", `import oqs
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes

def agree(peer_x, peer_kem):
    mine = X25519PrivateKey.generate()
    first = mine.exchange(peer_x)
    kem = oqs.KeyEncapsulation("ML-KEM-768")
    ciphertext, second = kem.encap_secret(peer_kem)
    return ciphertext, HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"x").derive(first + second)
`},
		{"fields and a hash in Python", "two.py", `import hashlib
from cryptography.hazmat.primitives.asymmetric import x25519, mlkem

class Client:
    def __init__(self):
        self.x = x25519.X25519PrivateKey.generate()
        self.kem = mlkem.MLKEM768PrivateKey.generate()

    def finish(self, peer, ciphertext):
        first = self.x.exchange(peer)
        second = self.kem.decapsulate(ciphertext)
        h = hashlib.sha3_256()
        h.update(first)
        h.update(second)
        return h.digest()
`},
		{"Go", "a.go", `package a

import (
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
)

func agree(peer *ecdh.PublicKey, ek *mlkem.EncapsulationKey768) ([]byte, []byte) {
	mine, _ := ecdh.X25519().GenerateKey(rand.Reader)
	first, _ := mine.ECDH(peer)
	second, ciphertext := ek.Encapsulate()
	joined := append(first, second...)
	key, _ := hkdf.Key(sha256.New, joined, nil, "x", 32)
	return key, ciphertext
}
`},
		{"TypeScript", "a.ts", `import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { XWing } from '@noble/post-quantum/hybrid.js';
import { x25519 } from '@noble/curves/ed25519.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
export function agree(sk, pk, kemPk) {
  const { cipherText, sharedSecret } = ml_kem768.encapsulate(kemPk);
  const old = x25519.getSharedSecret(sk, pk);
  return hkdf(sha256, new Uint8Array([...old, ...sharedSecret]), undefined, 'x', 32);
}
export const w = XWing.keygen();
`},
		{"the browser", "web.ts", `export async function agree(peer: CryptoKey, kemPeer: CryptoKey) {
  const mine = await crypto.subtle.generateKey({ name: 'X25519' }, false, ['deriveBits']);
  const first = await crypto.subtle.deriveBits({ name: 'X25519', public: peer }, mine.privateKey, 256);
  const { sharedKey: pq, ciphertext } = await crypto.subtle.encapsulateBits({ name: 'ML-KEM-768' }, kemPeer);
  const joined = new Uint8Array([...new Uint8Array(first), ...new Uint8Array(pq)]);
  return { ciphertext, key: await crypto.subtle.digest('SHA-256', joined) };
}
`},
		{"Java", "A.java", `import javax.crypto.*;
import java.security.*;
class A {
  byte[] agree(PublicKey kem, PublicKey peer, PrivateKey mine) throws Exception {
    KEM.Encapsulated e = KEM.getInstance("ML-KEM-768").newEncapsulator(kem).encapsulate();
    KeyAgreement ka = KeyAgreement.getInstance("X25519");
    ka.init(mine); ka.doPhase(peer, true);
    byte[] first = ka.generateSecret();
    MessageDigest md = MessageDigest.getInstance("SHA-256");
    md.update(first);
    md.update(e.key().getEncoded());
    return md.digest();
  }
}
`},
		{"Kotlin", "a.kt", `import java.security.*
import javax.crypto.*
class A {
  fun agree(kem: PublicKey, peer: PublicKey, mine: PrivateKey): ByteArray {
    val ka = KeyAgreement.getInstance("X25519")
    ka.init(mine)
    ka.doPhase(peer, true)
    val classical = ka.generateSecret()
    val sent = KEM.getInstance("ML-KEM-768").newEncapsulator(kem).encapsulate()
    val md = MessageDigest.getInstance("SHA-256")
    md.update(classical)
    md.update(sent.key().encoded)
    return md.digest()
  }
}
`},
		{"C#", "a.cs", `using System.Security.Cryptography;
class A {
  byte[] Agree(ECDiffieHellmanPublicKey peer, MLKem kem, byte[] ciphertext) {
    using var mine = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
    byte[] first = mine.DeriveRawSecretAgreement(peer);
    using MLKem own = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);
    byte[] second = own.Decapsulate(ciphertext);
    byte[] ikm = new byte[first.Length + second.Length];
    Buffer.BlockCopy(first, 0, ikm, 0, first.Length);
    Buffer.BlockCopy(second, 0, ikm, first.Length, second.Length);
    return HKDF.DeriveKey(HashAlgorithmName.SHA256, ikm, 32);
  }
}
`},
		{"Rust", "a.rs", `use ml_kem::{MlKem768, KemCore, kem::{Encapsulate, Decapsulate}};
use x25519_dalek::{EphemeralSecret, PublicKey};
use sha2::Sha256;
use hkdf::Hkdf;
fn agree(peer: &PublicKey) -> [u8; 32] {
    let (dk, ek) = MlKem768::generate(&mut rng());
    let mine = EphemeralSecret::random_from_rng(&mut rng());
    let first = mine.diffie_hellman(peer);
    let (ct, second) = ek.encapsulate(&mut rng()).unwrap();
    let mut ikm = Vec::new();
    ikm.extend_from_slice(first.as_bytes());
    ikm.extend_from_slice(&second);
    let hk = Hkdf::<Sha256>::new(None, &ikm);
    let mut out = [0u8; 32];
    hk.expand(b"x", &mut out).unwrap();
    out
}
`},
		{"Swift", "a.swift", `import CryptoKit
func f(peer: Curve25519.KeyAgreement.PublicKey, kemPeer: MLKEM768.PublicKey) throws -> SymmetricKey {
  let mine = Curve25519.KeyAgreement.PrivateKey()
  let first = try mine.sharedSecretFromKeyAgreement(with: peer)
  let own = try MLKEM768.PrivateKey()
  let result = try own.publicKey.encapsulate()
  var ikm = first.withUnsafeBytes { Data($0) }
  ikm.append(result.sharedSecret.withUnsafeBytes { Data($0) })
  return HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: ikm), outputByteCount: 32)
}
`},
		{"Ruby", "a.rb", `require 'openssl'
def agree(peer, kem_peer)
  mine = OpenSSL::PKey.generate_key('X25519')
  first = mine.derive(peer)
  kem = OpenSSL::PKey.generate_key('ML-KEM-768')
  second = kem.decapsulate(kem_peer)
  OpenSSL::KDF.hkdf(first + second, salt: '', info: 'x', length: 32, hash: 'SHA256')
end
`},
		{"C with OpenSSL and liboqs", "a.c", `#include <openssl/evp.h>
#include <oqs/oqs.h>
#include <string.h>
int agree(EVP_PKEY *mine, EVP_PKEY *peer, const uint8_t *kem_pk, uint8_t *ct, unsigned char *out) {
  unsigned char ss1[32], ss2[32], both[64];
  size_t len = 32;
  EVP_PKEY *k = EVP_PKEY_Q_keygen(NULL, NULL, "X25519");
  EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(k, NULL);
  EVP_PKEY_derive_init(ctx);
  EVP_PKEY_derive_set_peer(ctx, peer);
  EVP_PKEY_derive(ctx, ss1, &len);
  OQS_KEM *kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_768);
  OQS_KEM_encaps(kem, ct, ss2, kem_pk);
  memcpy(both, ss1, 32);
  memcpy(both + 32, ss2, 32);
  SHA256(both, 64, out);
  return 0;
}
`},
		{"C with libsodium", "sodium.c", `#include <sodium.h>
void f(unsigned char *out, const unsigned char *sk, const unsigned char *pk, const unsigned char *kpk, unsigned char *ct) {
  unsigned char ss_x[32], ss_k[32];
  crypto_scalarmult(ss_x, sk, pk);
  crypto_kem_mlkem768_enc(ct, ss_k, kpk);
  crypto_generichash_state st;
  crypto_generichash_init(&st, NULL, 0, 32);
  crypto_generichash_update(&st, ss_x, 32);
  crypto_generichash_update(&st, ss_k, 32);
  crypto_generichash_final(&st, out, 32);
}
`},
	} {
		for _, reason := range olderIn(t, tc) {
			if reason != hybridJoined {
				t.Errorf("%s: %s", tc.name, reason)
			}
		}
	}
}

func TestNotSurelyAHybrid(t *testing.T) {
	for _, tc := range []hybridCase{
		{"two keys, each on its own", "send.go", `package a

import (
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/sha256"
	"fmt"
	"net"
)

// Two keys, each on its own.
func two(k *ecdh.PrivateKey, p *ecdh.PublicKey, dk *mlkem.DecapsulationKey768, ct []byte) ([]byte, []byte) {
	_ = ecdh.X25519()
	a, _ := k.ECDH(p)
	b, _ := dk.Decapsulate(ct)
	one, _ := hkdf.Key(sha256.New, a, nil, "x", 32)
	other, _ := hkdf.Key(sha256.New, b, nil, "x", 32)
	return one, other
}
`},
		{"the text for the other side is no secret", "cipher.go", `package a

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/sha256"
)

// The text for the other side is no secret.
func three(k *ecdh.PrivateKey, p *ecdh.PublicKey, ek *mlkem.EncapsulationKey768) []byte {
	c := ecdh.X25519()
	_ = c
	a, _ := k.ECDH(p)
	_, ct := ek.Encapsulate()
	h := sha256.New()
	h.Write(a)
	h.Write(ct)
	return h.Sum(nil)
}
`},
		{"both sent, shown, compared or chosen", "send.py", `import hashlib, hmac
from cryptography.hazmat.primitives.asymmetric import x25519, mlkem

def send(sock, peer, ct, kem):
    mine = x25519.X25519PrivateKey.generate()
    first = mine.exchange(peer)
    own = mlkem.MLKEM768PrivateKey.generate()
    second = own.decapsulate(ct)
    sock.send(first + second)
    print(hashlib.sha256(first + second).hexdigest())
    assert hashlib.sha256(first).digest() != hashlib.sha256(second).digest()
    return hashlib.sha256(first).digest(), hashlib.sha256(second).digest()

def other(first, second):
    return hashlib.sha256(first + second).digest()

def pick(new, peer, ct):
    mine = x25519.X25519PrivateKey.generate()
    own = mlkem.MLKEM768PrivateKey.generate()
    if new:
        secret = own.decapsulate(ct)
    else:
        secret = mine.exchange(peer)
    return hashlib.sha256(secret).digest()
`},
		{"one of the two, and only their sizes", "pick.js", `const { x25519 } = require('@noble/curves/ed25519');
const { ml_kem768 } = require('@noble/post-quantum/ml-kem');
const { sha256 } = require('@noble/hashes/sha2');
function pick(isNew, sk, pk, ct) {
  let secret;
  if (isNew) {
    secret = ml_kem768.decapsulate(ct, sk);
  } else {
    secret = x25519.getSharedSecret(sk, pk);
  }
  return sha256(secret);
}
function lens(sk, pk, ct) {
  const a = x25519.getSharedSecret(sk, pk);
  const b = ml_kem768.decapsulate(ct, sk);
  return sha256(new Uint8Array(a.length + b.length));
}
`},
		{"one object for two keys", "A.java", `import java.security.*;
import javax.crypto.*;
class A {
  byte[][] each(PrivateKey a, PublicKey b, PrivateKey c, byte[] ct) throws Exception {
    KeyAgreement ka = KeyAgreement.getInstance("X25519");
    ka.init(a);
    ka.doPhase(b, true);
    byte[] first = ka.generateSecret();
    byte[] second = KEM.getInstance("ML-KEM-768").newDecapsulator(c).decapsulate(ct).getEncoded();
    MessageDigest md = MessageDigest.getInstance("SHA-256");
    byte[] x = md.digest(first);
    byte[] y = md.digest(second);
    return new byte[][] { x, y };
  }
}
`},
		{"an object that starts again", "again.java", `import java.security.*;
import javax.crypto.*;
class B {
  void each(PublicKey peer, PrivateKey mine, PrivateKey own, byte[] ct) throws Exception {
    KeyAgreement ka = KeyAgreement.getInstance("X25519");
    byte[] first = ka.generateSecret();
    byte[] second = KEM.getInstance("ML-KEM-768").newDecapsulator(own).decapsulate(ct).getEncoded();
    MessageDigest md = MessageDigest.getInstance("SHA-256");
    md.update(first);
    byte[] x = md.digest();
    md.update(second);
    byte[] y = md.digest();
  }
}
`},
		{"names of another function", "other.py", `import hashlib
from cryptography.hazmat.primitives.asymmetric import x25519, mlkem

def one(peer, ct):
    first = x25519.X25519PrivateKey.generate().exchange(peer)
    second = mlkem.MLKEM768PrivateKey.generate().decapsulate(ct)
    return first, second

def other(first, second):
    return hashlib.sha256(first + second).digest()
`},
		{"in a comment", "comment.py", `import hashlib
from cryptography.hazmat.primitives.asymmetric import x25519, mlkem

def one(peer, ct):
    first = x25519.X25519PrivateKey.generate().exchange(peer)
    second = mlkem.MLKEM768PrivateKey.generate().decapsulate(ct)
    # return hashlib.sha256(first + second).digest()
    return hashlib.sha256(first).digest()
`},
	} {
		for _, reason := range olderIn(t, tc) {
			if reason != classicalWithNew {
				t.Errorf("%s: %s", tc.name, reason)
			}
		}
	}
}

// Only the exchange that goes into the key is a part of the hybrid.
func TestAHybridAndAnExchangeAlone(t *testing.T) {
	run := scanOne(t, "a.py", `import hashlib
from cryptography.hazmat.primitives.asymmetric import x25519, mlkem

def new(peer, ct):
    first = x25519.X25519PrivateKey.generate().exchange(peer)
    second = mlkem.MLKEM768PrivateKey.generate().decapsulate(ct)
    return hashlib.sha256(first + second).digest()

def old(peer):
    mine = x25519.X25519PrivateKey.generate()
    return hashlib.sha256(mine.exchange(peer)).digest()
`, Defaults())
	reasons := map[int]string{}
	for _, item := range run.Observations {
		if item.Algorithm == "X25519" {
			reasons[item.Line] = item.Reason
		}
	}
	if reasons[5] != hybridJoined || reasons[10] != classicalWithNew || reasons[11] != classicalWithNew {
		t.Error(reasons)
	}
}

func TestReadyMadeHybrids(t *testing.T) {
	for _, tc := range []hybridCase{
		{"noble", "a.js", "import { XWing } from '@noble/post-quantum/hybrid.js';\nconst w = XWing.keygen();\n"},
		{"Go", "a.go", "package a\nimport \"crypto/hpke\"\nvar k = hpke.MLKEM768X25519()\n"},
		{"CIRCL", "b.go", "package a\nimport \"github.com/cloudflare/circl/kem/xwing\"\nfunc f() { xwing.GenerateKeyPair(nil) }\n"},
		{"CryptoKit", "a.swift", "import CryptoKit\nlet k = try XWingMLKEM768X25519.PrivateKey()\n"},
		{"libsodium", "a.c", "#include <sodium.h>\nvoid f(unsigned char *p, unsigned char *s) { crypto_kem_xwing_keypair(p, s); }\n"},
	} {
		found := false
		for _, item := range scanOne(t, tc.file, tc.source, Defaults()).Observations {
			found = found || item.Algorithm == "ML-KEM" && item.Parameter == "768" && item.Reason == hybridNamed && engine.NamesNewMethod(item)
		}
		if !found {
			t.Errorf("%s: not found as a hybrid", tc.name)
		}
	}
	for _, tc := range []hybridCase{
		{"ML-KEM alone in Go", "a.go", "package a\nimport \"crypto/hpke\"\nvar k = hpke.MLKEM768()\n"},
		{"ML-KEM alone in noble", "a.js", "import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';\nconst w = ml_kem768.keygen();\n"},
	} {
		for _, item := range scanOne(t, tc.file, tc.source, Defaults()).Observations {
			if item.Algorithm == "ML-KEM" && item.Reason != newMethodNamed {
				t.Errorf("%s: %s", tc.name, item.Reason)
			}
		}
	}
}

// Broken code, and very long or deep code, must not stop the reader or make it slow.
func TestHybridReaderWithBrokenCode(t *testing.T) {
	old := []engine.Observation{{Algorithm: "X25519", Line: 1, Reason: classicalWithNew}, {Algorithm: "ML-KEM", Line: 1, Reason: newMethodNamed}}
	for _, language := range []string{"python", "typescript", "java", "c", "rust", "swift", "ruby", "csharp", "php", "go"} {
		for _, text := range []string{"", "(", ")", "}", "{", "=", "a =", "= a", ">.(", "a>(", "<>", "a.b.(c", "x = f(a", "{ a, } = (", "f(,,)", ") = {", "\xff\xfe = (",
			strings.Repeat("(", 200_000), strings.Repeat("{", 200_000), strings.Repeat("a(", 100_000), strings.Repeat("}", 200_000), strings.Repeat("a>", 100_000),
			strings.Repeat("a = secret(a).derive(a);\n", 20_000), strings.Repeat("x.", 100_000) + "update(a)", strings.Repeat("a,", 100_000) + "= exchange(b)"} {
			began := time.Now()
			joinHybrids(context.Background(), []byte(text), language, append([]engine.Observation(nil), old...), nil)
			if took := time.Since(began); took > 5*time.Second {
				t.Errorf("%s: %.20q took %s", language, text, took)
			}
		}
	}
}

// ML-KEM somewhere in the file does not excuse a setting for TLS that has only
// older methods.
func TestTLSWithOlderMethodsBesideMLKEM(t *testing.T) {
	for _, tc := range []hybridCase{
		{"Go", "a.go", "package a\nimport (\n\"crypto/mlkem\"\n\"crypto/tls\"\n)\nfunc f() { mlkem.GenerateKey768() }\nvar c = tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}}\n"},
		{"Node.js", "a.js", "import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';\nimport tls from 'node:tls';\nml_kem768.keygen();\ntls.createServer({ ecdhCurve: 'X25519' });\n"},
	} {
		found := false
		for _, item := range scanOne(t, tc.file, tc.source, Defaults()).Observations {
			found = found || item.Algorithm == "X25519" && item.Result == engine.AtRisk
		}
		if !found {
			t.Errorf("%s: the setting is no risk", tc.name)
		}
	}
}
