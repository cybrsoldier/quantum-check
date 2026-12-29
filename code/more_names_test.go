// SPDX-License-Identifier: Apache-2.0

package code

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// Names that a project has for something of its own are no library.
func TestOwnNamesAreNoLibrary(t *testing.T) {
	checkBound(t, "Input.cs", []boundCase{
		{"own extension methods", "static class Own {\n public static X AddDeveloperSigningCredential(this X b) { return b; }\n public static X AddDataProtection(this X b, string s) => b;\n public static X AddJwtBearer(this X b, string s) { return b; }\n}\n" +
			"class A { void B() {\n ids.AddDeveloperSigningCredential(); } }\n", []string{"7 RSA 2048 key_generation unknown"}},
		{"an own method with a type", "static class Own {\n public static X AddDeveloperSigningCredential<T>(this X s) { return s; }\n}\nclass A { void B() {\n y.AddDeveloperSigningCredential(); } }\n", []string{"5 RSA 2048 key_generation unknown"}},
		{"a wrapper with the same name", "class Startup {\n static X AddDeveloperSigningCredential(X ids, bool dev) { return dev ? ids.AddDeveloperSigningCredential() : ids; }\n void Go() { AddDeveloperSigningCredential(ids, true); }\n}\n",
			[]string{"2 RSA 2048 key_generation at_risk"}},
		{"those of the library", "class A { void B() {\n ids.AddDeveloperSigningCredential(); } }\n", []string{"2 RSA 2048 key_generation at_risk"}},
	})
	checkBound(t, "Input.java", []boundCase{
		{"own agreement", "import org.signal.libsignal.protocol.IdentityKey;\nclass Deal {\n Money calculateAgreement(Party p) { return null; }\n void a() {\n d.calculateAgreement(p);\n this.calculateAgreement(p); }\n}\n", []string{"5 X25519 key_establishment unknown"}},
		{"a wrapper", "import org.signal.libsignal.protocol.ecc.ECPrivateKey;\nclass Keys {\n byte[] calculateAgreement(ECPublicKey p) { return key.calculateAgreement(p); }\n byte[] sign(byte[] m) { return this.key.calculateSignature(m); }\n}\n",
			[]string{"3 X25519 key_establishment unknown", "4 ECC curve25519 signature at_risk"}},
		{"wrappers around the class of the library", "import org.whispersystems.libsignal.ecc.Curve;\nclass K {\n byte[] calculateAgreement(ECPublicKey p) { return Curve.calculateAgreement(p, k); }\n byte[] calculateSignature(byte[] m) throws InvalidKeyException { return Curve.calculateSignature(k, m); }\n}\n",
			[]string{"3 X25519 key_establishment at_risk", "4 ECC curve25519 signature at_risk"}},
		{"a call without an object", "import org.signal.libsignal.protocol.ecc.ECPrivateKey;\nclass A { void a() {\n calculateAgreement(1);\n key.calculateAgreement(p); } }\n", []string{"4 X25519 key_establishment at_risk"}},
		{"SSH key without a size", "import com.jcraft.jsch.*;\nclass A { Object a = KeyPair.genKeyPair(jsch, KeyPair.RSA);\n Object b = KeyPair.genKeyPair(jsch, KeyPair.RSA, bits); }\n",
			[]string{"2 RSA 1024 key_generation at_risk", "3 RSA key_generation at_risk"}},
	})
	checkBound(t, "main.rs", []boundCase{
		{"own modules", "mod curves;\nmod hashes {}\nuse curves::p256::SecretKey;\nuse other::k256::ecdsa::SigningKey;\nfn f() {\n    SecretKey::random(&mut rng);\n    SigningKey::random(&mut rng);\n    hashes::sodiumoxide::crypto::sign::gen_keypair();\n}\n", nil},
		{"a module in a text", "const S: &str = \"mod common {\";\nuse common::sodiumoxide::crypto::sign;\nfn f() {\n    sign::gen_keypair();\n}\n", []string{"4 Ed25519 key_generation at_risk"}},
		{"bitcoin in another crate", "use bdk::bitcoin::secp256k1::SecretKey;\nfn f() {\n    SecretKey::new(&mut r);\n}\n", []string{"3 ECC secp256k1 key_generation at_risk"}},
		{"a crate that bitcoin gives on", "fn f() {\n    bitcoin::secp256k1::SecretKey::new(&mut rng);\n}\n", []string{"2 ECC secp256k1 key_generation at_risk"}},
	})
	checkBound(t, "main.go", []boundCase{
		{"a name with two meanings", "package main\n\nimport \"github.com/cloudflare/circl/group\"\n\nfunc f(group G) { use(group.P256) }\n", []string{"5 ECC P-256 unknown unknown"}},
		{"a group", "package main\n\nimport \"github.com/cloudflare/circl/group\"\n\nfunc f() { use(group.P256) }\n", []string{"5 ECC P-256 unknown at_risk"}},
	})
	checkBound(t, "input.c", []boundCase{
		{"ristretto255", "#include <sodium.h>\nvoid f(void) {\n  crypto_core_ristretto255_random(p);\n  crypto_scalarmult_ristretto255_base(q, n);\n}\n",
			[]string{"3 ECC ristretto255 unknown at_risk", "4 ECC ristretto255 unknown at_risk"}},
	})
	checkBound(t, "input.php", []boundCase{
		{"ristretto255", "<?php\n$p = sodium_crypto_core_ristretto255_random();\n", []string{"2 ECC ristretto255 unknown at_risk"}},
	})
}

// A login token is often made inside a text.
func TestTokensInTexts(t *testing.T) {
	checkBound(t, "input.py", []boundCase{
		{"PyJWT", "import jwt\nh = f\"Bearer {jwt.encode(p, k, algorithm='RS256')}\"\nh = f\"Bearer {jwt.encode(p, k, algorithm='HS512')}\"\nh = f\"{jwt.decode(t, k, algorithms=['ES256'])}\"\nh = f\"{jwt.encode(p, k)}\"\n",
			[]string{"2 RSA signature at_risk", "4 ECC P-256 signature at_risk", "3 HMAC-SHA-512 mac unknown", "5 HMAC-SHA-256 mac unknown"}},
		{"names in other places", "import jwt\na = f\"{jwt.encode({'note': 'RS256'}, k, algorithm='HS256')}\"\nb = f\"{jwt.encode({'kid': 'ES256'}, keys['ES256'], algorithm='RS256')}\"\nc = f\"{jwt.encode({'note': 'RS256'}, k, algorithm=ALG)}\"\n" +
			"d = f\"{jwt.encode({'note': 'RS256'}, k)}\"\ne = f\"{jwt.encode({'note': 'RS256'}, k, algorithm='none')}\"\n",
			[]string{"3 RSA signature at_risk", "2 HMAC-SHA-256 mac unknown", "5 HMAC-SHA-256 mac unknown", "4 signature unknown"}},
		{"more than one", "import jwt\na = f\"{jwt.decode(t, k, algorithms=['HS256', 'RS256'])}\"\nb = f\"{jwt.decode(t, k, ['RS256', 'ES384'])}\"\nc = f\"{jwt.encode(algorithm='RS256', payload=p, key=k)}\"\n",
			[]string{"2 RSA signature at_risk", "3 RSA signature at_risk", "3 ECC P-384 signature at_risk", "4 RSA signature at_risk", "2 HMAC-SHA-256 mac unknown"}},
		{"one of two", "import jwt\na = f\"{jwt.encode(p, k, algorithm='HS256' if env == 'dev' else 'RS256')}\"\nb = f\"{jwt.encode(p, k, 'RS256' if env == 'prod' else 'ES256')}\"\n",
			[]string{"2 RSA signature at_risk", "3 RSA signature at_risk", "3 ECC P-256 signature at_risk", "2 HMAC-SHA-256 mac unknown", "2 signature unknown", "3 signature unknown"}},
		{"a long call", "import jwt\na = f\"{jwt.encode({" + strings.Repeat("'claim': value, ", 200) + "}, k, algorithm='RS256')}\"\n", []string{"2 signature unknown"}},
		{"only a text", "import jwt\nh = \"Bearer {jwt.encode(p, k, algorithm='RS256')}\"\n", nil},
	})
	checkBound(t, "input.ts", []boundCase{
		{"jsonwebtoken", "import jwt from 'jsonwebtoken';\nconst h = `Bearer ${jwt.sign(p, k, { algorithm: 'RS256' })}`;\n", []string{"2 RSA signature at_risk"}},
		{"jsonwebtoken, other places", "import jwt from 'jsonwebtoken';\na = `${jwt.sign({ note: 'RS256' }, k, { algorithm: 'HS256' })}`;\nb = `${jwt.verify(t, k, { algorithms: ['HS256', 'RS256'] })}`;\nc = `${jwt.sign(p, k, options)}`;\nd = `${jwt.sign(p, k, { expiresIn: '1h', algorithm: 'PS256' as Algorithm })}`;\n",
			[]string{"3 RSA signature at_risk", "5 RSA signature at_risk", "2 HMAC-SHA-256 mac unknown", "3 HMAC-SHA-256 mac unknown", "4 signature unknown"}},
		{"one of two", "import jwt from 'jsonwebtoken';\na = `${jwt.sign(p, k, { algorithm: dev ? 'RS256' : 'ES256' })}`;\n", []string{"2 RSA signature at_risk", "2 ECC P-256 signature at_risk", "2 signature unknown"}},
		{"jose, keys", "import { importPKCS8, generateKeyPair } from 'jose';\nconst d = `${await importPKCS8(pem, 'RS256')}`;\nconst g = `${await generateKeyPair('ES256')}`;\n", []string{"2 RSA key_loading at_risk", "3 ECC P-256 key_generation at_risk"}},
		{"jose, other places", "import { SignJWT } from 'jose';\nconst h = `${await new SignJWT({ note: 'ES384' }).setProtectedHeader({ alg: 'RS256' }).setIssuer('x').sign(k)}`;\n", []string{"2 RSA signature at_risk"}},
		{"jose", "import { SignJWT } from 'jose';\nconst h = `Bearer ${await new SignJWT(p).setProtectedHeader({ alg: 'ES256' }).sign(k)}`;\n", []string{"2 ECC P-256 signature at_risk"}},
	})
}

// The imports of a file are not read again for each call.
func TestManyImportsAndCalls(t *testing.T) {
	var source strings.Builder
	for i := range 20000 {
		fmt.Fprintf(&source, "import hashlib as a%d\na%d.starttls()\n", i, i)
	}
	start := time.Now()
	scanFiles(t, map[string]string{"input.py": source.String()}, Defaults())
	if took := time.Since(start); took > timeFactor*20*time.Second {
		t.Errorf("it took %s", took)
	}
}
