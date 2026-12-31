// SPDX-License-Identifier: Apache-2.0

package code

import (
	"testing"

	"github.com/cybrsoldier/quantum-check/engine"
)

type hybridCase struct{ name, file, source string }

// The code of a program does not say surely that two secrets always go into one
// key. So the older one stays a question for a person.
func TestHybridsMadeByHandAreAQuestion(t *testing.T) {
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
	} {
		found := 0
		for _, item := range scanOne(t, tc.file, tc.source, Defaults()).Observations {
			if item.Algorithm == "X25519" && item.Kind != engine.Inventory && item.Kind != engine.Named {
				found++
				if item.Result != engine.Unknown || item.Reason != engine.HybridReason {
					t.Errorf("%s: line %d is %s: %s", tc.name, item.Line, item.Result, item.Reason)
				}
			}
		}
		if found == 0 {
			t.Errorf("%s: no older method found", tc.name)
		}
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
