// SPDX-License-Identifier: Apache-2.0

package code

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/cybrsoldier/quantum-check/engine"
)

// brief gives the findings that count, and the reasons why a file was left out.
func brief(run *engine.Run) string {
	var list []string
	for _, item := range run.Observations {
		if run.Counts(item) {
			list = append(list, fmt.Sprintf("%d %s %s", item.Line, item.Algorithm, item.Result))
		}
	}
	for _, skip := range run.Coverage.Skipped {
		list = append(list, skip.Reason)
	}
	return strings.Join(list, ", ")
}

// The list takes no room from the findings, and no finding is left out
// without a word.
func TestTheListLeavesRoomForFindings(t *testing.T) {
	const full = "observation budget reached, observation budget reached, no supported source, manifest, settings or public metadata inputs were checked"
	for _, tc := range []struct {
		name, file, source string
		room               int
		want               string
	}{
		{"Web Crypto", "a.ts", strings.Repeat("await crypto.subtle.digest('SHA-256', a);\n", 3) + "await crypto.subtle.sign('Ed25519', k, c);\n", 2, "4 Ed25519 at_risk"},
		{"many of them", "a.ts", strings.Repeat("await crypto.subtle.digest('SHA-256', a);\n", 10_001) + "await crypto.subtle.sign('Ed25519', k, c);\n", 10_000, "10002 Ed25519 at_risk"},
		{"too many in JavaScript", "a.js", "const crypto = require('crypto');\n" + strings.Repeat("crypto.publicEncrypt(k, d);\n", 3), 1, "2 RSA at_risk, " + full},
		{"as many as there is room for", "a.js", "const crypto = require('crypto');\n" + strings.Repeat("crypto.publicEncrypt(k, d);\n", 2), 2, "2 RSA at_risk, 3 RSA at_risk"},
		{"calls that name no method", "A.cs", "using Microsoft.IdentityModel.Tokens;\nclass A {\n" + strings.Repeat("object a = new X509SecurityKey(c);\n", 3) + "object b = new RsaSecurityKey(p); }\n", 2, "6 RSA at_risk"},
		{"too many around others", "A.cs", "using Microsoft.IdentityModel.Tokens;\nclass A {\n" + strings.Repeat("object b = new RsaSecurityKey(p);\n", 3) + "}\n", 2, "3 RSA at_risk, 4 RSA at_risk, " + full},
	} {
		options := Defaults()
		options.MaxFindings = tc.room
		if got := brief(scanned(t, tc.file, tc.source, options)); got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestWhatTheReviewOfTheFullerListFound(t *testing.T) {
	checkBound(t, "A.cs", []boundCase{
		{"a hash inside is not the key", "using Microsoft.IdentityModel.Tokens;\nusing System.Security.Cryptography;\nclass A { object a = new RsaSecurityKey(Load(SHA256.HashData(seed))); }\n",
			[]string{"3 RSA key_loading at_risk", "3 SHA-256 hash unknown"}},
	})
	checkBound(t, "a.py", []boundCase{
		{"a curve of a parameter", "from cryptography.hazmat.primitives.asymmetric import ec\ndef f(ec):\n    return ec.SECP256R1()\n", nil},
		{"keys that are read", "import nacl.signing, nacl.public\na = nacl.signing.SigningKey(seed)\nb = nacl.public.PrivateKey(raw)\n", []string{"2 Ed25519 key_loading at_risk", "3 X25519 key_loading at_risk"}},
		{"parameters are made", "from cryptography.hazmat.primitives.asymmetric import dsa\na = dsa.generate_parameters(2048)\n", []string{"2 DSA 2048 key_generation at_risk"}},
		{"names of hashes", "import hashlib\nhashlib.new('sha512_256')\nhashlib.new('whirlpool')\nhashlib.new('mine')\n", []string{"2 SHA-512/256 hash unknown", "3 Whirlpool hash unknown", "4 hash unknown"}},
	})
	checkBound(t, "A.java", []boundCase{
		{"a curve of its own class", "import java.security.spec.*;\nclass ECGenParameterSpec { }\nclass A { Object a = new ECGenParameterSpec(\"secp256r1\"); }\n", nil},
		{"one cipher", "import org.bouncycastle.crypto.engines.*;\nimport org.bouncycastle.crypto.modes.*;\nclass A { Object a = new GCMBlockCipher(new AESEngine());\n Object b = new GCMBlockCipher(engine); }\n",
			[]string{"3 AES encryption unknown", "4 encryption unknown"}},
		{"one RSA key", "import java.security.*;\nimport java.security.spec.*;\nclass A { void f() { KeyPairGenerator r = KeyPairGenerator.getInstance(\"RSA\");\n r.initialize(new RSAKeyGenParameterSpec(3072, e)); } }\n",
			[]string{"3 RSA 3072 key_generation at_risk"}},
	})
	checkBound(t, "a.go", []boundCase{
		{"HPKE with a curve", "package a\nimport (\"crypto/ecdh\"; \"crypto/hpke\")\nvar a = hpke.DHKEM(ecdh.X25519())\nvar b = hpke.DHKEM(ecdh.P256())\nvar c = hpke.DHKEM(curve)\n",
			[]string{"3 X25519 key_establishment at_risk", "4 ECC P-256 key_establishment at_risk", "5 ECC key_establishment at_risk"}},
		{"AES with a mode", "package a\nimport (\"crypto/aes\"; \"crypto/cipher\")\nfunc f() { b, _ := aes.NewCipher(k)\n g, _ := cipher.NewGCM(b)\n b = other()\n g, _ = cipher.NewGCM(b) }\n",
			[]string{"3 AES encryption unknown", "4 AES encryption unknown", "6 encryption unknown"}},
		{"a key with its curve", "package a\nimport (\"crypto/ecdsa\"; \"crypto/elliptic\")\nvar a, _ = ecdsa.ParseRawPrivateKey(elliptic.P256(), d)\n", []string{"3 ECC P-256 key_loading at_risk"}},
	})
	checkNames(t, "b.go", []boundCase{
		{"a curve in a call without a finding", "package a\nimport \"crypto/elliptic\"\nvar x, y = elliptic.Unmarshal(elliptic.P384(), d)\n", []string{"3 named ECC P-384 unknown"}},
	})
	scripts := []boundCase{
		{"a possible hybrid", "import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';\nimport { x25519 } from '@noble/curves/ed25519.js';\nconst s = ml_kem768.encapsulate(pk);\nconst t = x25519.getSharedSecret(a, b);\n",
			[]string{"3 ML-KEM 768 key_establishment unknown", "4 X25519 key_establishment unknown"}},
		{"a token over lines", "import { SignJWT, jwtVerify } from 'jose';\nconst a = await new SignJWT({ a: 1 })\n  .setProtectedHeader({ alg: 'ES256' })\n  .sign(key);\nawait jwtVerify(token, key, {\n  algorithms: ['PS256'] });\nnew SignJWT(b).setProtectedHeader({ alg: 'HS256' });\nnew SignJWT(c).setProtectedHeader({ alg });\n",
			[]string{"3 ECC P-256 signature at_risk", "6 RSA signature at_risk", "7 HMAC-SHA-256 mac unknown", "8 signature unknown"}},
		{"two calls on a line", "import crypto from 'crypto'; import jwt from 'jsonwebtoken';\ncrypto.createPrivateKey(pem); jwt.sign(a, k, { algorithm: 'ES256' });\n", []string{"2 ECC P-256 signature at_risk", "2 key_loading unknown"}},
		{"other names", "import crypto from 'crypto';\ncrypto.createCipheriv('sm4-cbc', k, iv);\ncrypto.createHash('blake2b512');\ncrypto.createHash('sha512-256');\ncrypto.createCipheriv('mine', k, iv);\n",
			[]string{"2 SM4 encryption unknown", "3 BLAKE2b hash unknown", "4 SHA-512/256 hash unknown", "5 encryption unknown"}},
	}
	checkBound(t, "a.ts", scripts)
	checkBound(t, "a.js", scripts)
}

// The reason must be true: a name that is there is not chosen later.
func TestReasonOfAnotherName(t *testing.T) {
	run := scanned(t, "a.js", "const crypto = require('crypto');\ncrypto.createCipheriv('mine', k, iv);\n", Defaults())
	if len(run.Observations) != 1 || run.Observations[0].Reason != engine.OtherNameReason || run.Status(true) != 0 {
		t.Errorf("%+v", run.Observations)
	}
}

// A rule file cannot make a risk smaller, and it can describe a class with the
// name of one that is known.
func TestRuleFilesAndTheFullerList(t *testing.T) {
	file, err := ReadRules([]byte(`{"format":1,"name":"mine","rules":[
{"language":"python","library":"rsa","calls":["rsa.sign"],"method":"RSA","purpose":"signature","result":"unknown","finds":["x"],"ignores":["x"]},
{"language":"javascript","library":"tweetnacl","calls":["tweetnacl.sign.detached"],"method":"Ed25519","purpose":"signature","result":"unknown","finds":["x"],"ignores":["x"]},
{"language":"go","library":"crypto/x509","calls":["crypto/x509.ParsePKCS1PrivateKey"],"method":"RSA","purpose":"key_loading","result":"unknown","finds":["x"],"ignores":["x"]},
{"language":"java","library":"com.acme.seal","calls":["com.acme.seal.ECDSASigner"],"method":"ECC","purpose":"signature","result":"at_risk","finds":["x"],"ignores":["x"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	options := Defaults()
	var notes []string
	options.Rules, notes = NewRules(file)
	if len(notes) != 1 || !strings.Contains(notes[0], "names 3 calls that Quantum Check knows already") {
		t.Errorf("notes: %q", notes)
	}
	for name, source := range map[string]string{
		"a.py":   "import rsa\nrsa.sign(a, b, c)\n",
		"a.js":   "const nacl = require('tweetnacl');\nnacl.sign.detached(m, k);\n",
		"a.go":   "package a\nimport \"crypto/x509\"\nvar a, _ = x509.ParsePKCS1PrivateKey(d)\n",
		"A.java": "import com.acme.seal.ECDSASigner;\nclass A { Object a = new ECDSASigner(); }\n",
	} {
		run := scanned(t, name, source, options)
		if !slices.ContainsFunc(run.Observations, func(item engine.Observation) bool { return item.Result == engine.AtRisk }) {
			t.Errorf("%s: %+v", name, run.Observations)
		}
	}
}
