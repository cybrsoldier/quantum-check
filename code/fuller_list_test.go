// SPDX-License-Identifier: Apache-2.0

package code

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cybrsoldier/quantum-check/engine"
)

func TestScriptsFullerList(t *testing.T) {
	const node = "const crypto = require('node:crypto');\n"
	cases := []boundCase{
		{"ciphers", node + "crypto.createCipheriv('aes-256-gcm', k, iv);\ncrypto.createDecipheriv('des-ede3-cbc', k, iv);\ncrypto.createCipheriv('chacha20-poly1305', k, iv);\ncrypto.createCipheriv(name, k, iv);\n",
			[]string{"3 3DES unknown unknown", "2 AES 256 encryption unknown", "4 ChaCha20-Poly1305 encryption unknown", "5 encryption unknown"}},
		{"keys from passwords", "import { pbkdf2Sync, scrypt as slow, hkdfSync } from 'crypto';\npbkdf2Sync(p, s, 1, 32, 'sha256');\nslow(p, s, 32, done);\nhkdfSync('sha256', k, s, i, 32);\n",
			[]string{"2 PBKDF2 key_derivation unknown", "3 scrypt key_derivation unknown", "4 HKDF key_derivation unknown"}},
		{"the key says it", node + "crypto.sign('sha256', d, key);\ncrypto.createPrivateKey(pem);\ncrypto.createSign('SHA256');\n",
			[]string{"2 signature unknown", "3 key_loading unknown", "4 signature unknown"}},
		{"RSA only", node + "crypto.publicEncrypt(key, d);\ncrypto.createSign('RSA-SHA256');\n", []string{"2 RSA unknown at_risk", "3 RSA signature at_risk"}},
		{"MACs and hashes", node + "crypto.createHmac('sha256', k);\ncrypto.createHmac('sha1', k);\ncrypto.createHash('sha384');\n",
			[]string{"3 SHA-1 mac at_risk", "2 HMAC-SHA-256 mac unknown", "4 SHA-384 hash unknown"}},
		{"no method at all", node + "crypto.randomBytes(32);\ncrypto.timingSafeEqual(a, b);\ncrypto.randomUUID();\n", nil},
		{"another crypto", "const crypto = require('./crypto');\ncrypto.createCipheriv('aes-256-gcm', k, iv);\ncrypto.publicEncrypt(k, d);\n", nil},
		{"a name of its own", "import { scryptSync } from 'crypto';\nfunction a(scryptSync) { return scryptSync(1, 2, 3); }\nfunction b(publicEncrypt) { publicEncrypt(k, d); }\n", []string{"2 scrypt key_derivation unknown"}},
		{"text and comments", node + "// crypto.publicEncrypt(k, d)\nconst a = 'crypto.scryptSync(p, s, 32)';\n", nil},

		{"jose", "import { importPKCS8, SignJWT, generateSecret } from 'jose';\nimportPKCS8(pem, 'ES256');\nimportPKCS8(pem, alg);\nnew SignJWT(body);\ngenerateSecret('HS256');\n",
			[]string{"2 ECC P-256 key_loading at_risk", "5 HMAC-SHA-256 key_generation unknown", "3 key_loading unknown", "4 signature unknown"}},
		{"tweetnacl", "const nacl = require('tweetnacl');\nnacl.sign.detached(m, k);\nnacl.box.keyPair();\nnacl.secretbox(m, n, k);\nnacl.randomBytes(24);\n",
			[]string{"2 Ed25519 signature at_risk", "3 X25519 key_generation at_risk", "4 XSalsa20-Poly1305 encryption unknown"}},
		{"elliptic", "const EC = require('elliptic').ec;\nconst a = new EC('secp256k1');\nconst b = new EC('p256');\n", []string{"2 ECC secp256k1 unknown at_risk", "3 ECC P-256 unknown at_risk"}},
		{"noble", "import { p256 } from '@noble/curves/nist.js';\nimport { ed25519 } from '@noble/curves/ed25519';\nimport { sha256 } from '@noble/hashes/sha2.js';\np256.sign(m, k);\ned25519.getPublicKey(k);\nsha256(m);\n",
			[]string{"4 ECC P-256 signature at_risk", "5 Ed25519 key_loading at_risk", "6 SHA-256 hash unknown"}},
		{"bcrypt and crypto-js", "const bcrypt = require('bcryptjs');\nconst CryptoJS = require('crypto-js');\nbcrypt.hash(p, 12);\nCryptoJS.AES.encrypt(m, k);\nCryptoJS.HmacSHA1(m, k);\n",
			[]string{"5 SHA-1 mac at_risk", "3 bcrypt key_derivation unknown", "4 AES encryption unknown"}},
		{"node-forge and node-rsa", "const forge = require('node-forge');\nconst NodeRSA = require('node-rsa');\nforge.pki.rsa.generateKeyPair(2048);\nnew NodeRSA(pem);\nforge.md.sha256.create();\n",
			[]string{"3 RSA 2048 key_generation at_risk", "4 RSA unknown at_risk", "5 SHA-256 hash unknown"}},
		{"a part of a module", "const slow = require('bcrypt-pbkdf').pbkdf;\nslow(p, 1, s, 1, k, 1, 9);\n", []string{"2 bcrypt key_derivation unknown"}},
		{"other packages", "import { p256 } from './curves.js';\nimport { hash } from 'object-hash';\nimport { sha256 } from '@company/hashes';\np256.sign(m, k); hash(x); sha256(y);\n", nil},
		{"imported and not used", "import { sha256 } from '@noble/hashes/sha2.js';\nconst nacl = require('tweetnacl');\n", nil},

		{"Web Crypto", "await crypto.subtle.sign(alg, key, d);\nawait crypto.subtle.deriveBits({ name: 'PBKDF2', salt }, key, 256);\nawait crypto.subtle.sign('HMAC', key, d);\n",
			[]string{"1 signature unknown", "2 PBKDF2 key_derivation unknown", "3 HMAC mac unknown"}},
		{"another subtle", "store.subtleSign(alg, key); store.digest('SHA-256', d);\n", nil},
	}
	checkBound(t, "input.ts", cases)
	checkBound(t, "input.js", cases)
}

func TestGoFullerList(t *testing.T) {
	head := func(imports ...string) string {
		return "package a\nimport (\"" + strings.Join(imports, "\"; \"") + "\")\n"
	}
	checkBound(t, "a.go", []boundCase{
		{"ciphers and MACs", head("crypto/aes", "crypto/cipher", "crypto/hmac", "crypto/sha256") + "var a, _ = aes.NewCipher(k)\nvar b = hmac.New(sha256.New, k)\nvar c = hmac.Equal(x, y)\n",
			[]string{"3 AES encryption unknown", "4 HMAC-SHA-256 mac unknown"}},
		{"keys of any kind", head("crypto/x509") + "var a, _ = x509.ParsePKCS8PrivateKey(d)\nvar b, _ = x509.ParsePKCS1PrivateKey(d)\nvar c, _ = x509.ParseECPrivateKey(d)\n",
			[]string{"4 RSA key_loading at_risk", "5 ECC key_loading at_risk", "3 key_loading unknown"}},
		{"HPKE", head("filippo.io/hpke") + "var a = hpke.MLKEM768P256()\nvar b, c, d = hpke.NewSender(k, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), n)\n",
			[]string{"3 ML-KEM 768 key_establishment unknown", "4 encryption unknown", "4 HKDF key_derivation unknown", "4 ChaCha20-Poly1305 encryption unknown"}},
		{"other packages of the same name", head("example.com/x509", "example.com/hmac") + "var a, _ = x509.ParsePKCS1PrivateKey(d)\nvar b = hmac.New(h, k)\n", nil},
		{"a name of its own", head("crypto/x509") + "func f(x509 parser) { x509.ParsePKCS1PrivateKey(d) }\nvar _ = x509.NewCertPool\n", []string{"3 RSA key_loading unknown"}},
	})
	checkNames(t, "a.go", []boundCase{
		{"a curve by itself", head("crypto/elliptic") + "var a = elliptic.P384()\n", []string{"3 named ECC P-384 unknown"}},
		{"a curve in a call", head("crypto/elliptic", "crypto/ecdsa") + "var a, _ = ecdsa.GenerateKey(elliptic.P256(), r)\n", []string{"3 ECC P-256 key_generation"}},
	})
}

func TestJavaFullerList(t *testing.T) {
	checkBound(t, "A.java", []boundCase{
		{"names chosen later", "import java.security.*;\nimport javax.crypto.*;\nclass A { void f(String n) {\n Signature.getInstance(n);\n Cipher.getInstance(n);\n KeyFactory.getInstance(n); } }\n",
			[]string{"4 signature unknown", "5 encryption unknown", "6 key_loading unknown"}},
		{"keys of a known kind", "import javax.crypto.spec.SecretKeySpec;\nclass A { Object a = new SecretKeySpec(b, \"AES\");\n Object c = new SecretKeySpec(b, \"HmacSHA256\"); }\n",
			[]string{"2 AES key_loading unknown", "3 HMAC-SHA-256 key_loading unknown"}},
		{"classes of its own", "import com.fake.Signature;\nclass A { void f(String n) { Signature.getInstance(n); new SecretKeySpec(b, \"AES\"); } }\n", nil},
		{"a type and no call", "import javax.crypto.spec.SecretKeySpec;\nclass A { SecretKeySpec a; void f(SecretKeySpec b) { } }\n", nil},
	})
	const curve = "import java.security.spec.ECGenParameterSpec;\nclass A { Object a = new ECGenParameterSpec(\"secp384r1\"); }\n"
	checkNames(t, "A.java", []boundCase{{"a curve by itself", curve, []string{"2 named ECC P-384 unknown"}}})
}

// A name after final is the type, and not a name of the method.
func TestJavaFollowsAfterFinal(t *testing.T) {
	folder := t.TempDir()
	for name, content := range map[string]string{
		"a/Names.java": "package a;\npublic class Names { public static final String KIND = \"DSA\"; }\n",
		"b/Use.java":   "package b;\nimport a.Names;\nimport java.security.*;\nclass Use { void f() {\n final KeyFactory one = KeyFactory.getInstance(Names.KIND);\n final KeyFactory two;\n two = KeyFactory.getInstance(Names.KIND); } }\n",
	} {
		file := filepath.Join(folder, name)
		if err := os.MkdirAll(filepath.Dir(file), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	run := engine.NewRun("code", "synthetic", "test")
	if err := Scan(context.Background(), folder, Defaults(), run); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, item := range run.Observations {
		got = append(got, fmt.Sprint(item.Line, item.Algorithm, item.Purpose))
	}
	if want := "[5DSAkey_loading 7DSAkey_loading]"; fmt.Sprint(got) != want {
		t.Errorf("got %v, want %s", got, want)
	}
}

func TestPythonFullerList(t *testing.T) {
	const from = "from cryptography.hazmat.primitives import "
	checkBound(t, "a.py", []boundCase{
		{"keys of any kind", from + "serialization\na = serialization.load_pem_private_key(d, None)\nb = serialization.load_der_public_key(d)\n",
			[]string{"2 key_loading unknown", "3 key_loading unknown"}},
		{"hashes by name", "import hashlib\na = hashlib.new('sha256', d)\nb = hashlib.new('md5', d)\nc = hashlib.new(kind, d)\nd = hashlib.file_digest(f, 'sha256')\n",
			[]string{"3 MD5 unknown unknown", "2 SHA-256 hash unknown", "5 SHA-256 hash unknown", "4 hash unknown"}},
		{"PyNaCl", "from nacl.signing import SigningKey\na = SigningKey.generate()\n", []string{"2 Ed25519 key_generation at_risk"}},
		{"paramiko", "import paramiko\na = paramiko.RSAKey.from_private_key_file(f)\n", []string{"2 RSA key_loading at_risk"}},
		{"other modules", "from company import serialization\nfrom shop.signing import SigningKey\nserialization.load_pem_private_key(d)\nSigningKey.generate()\n", nil},
	})
	checkNames(t, "a.py", []boundCase{
		{"a curve picked first", from + "asymmetric\nfrom cryptography.hazmat.primitives.asymmetric import ec\ncurve = ec.SECP384R1()\nkey = ec.generate_private_key(curve)\n", []string{"4 ECC P-384 key_generation", "3 named ECC P-384 unknown"}},
	})
}

func TestCSharpFullerList(t *testing.T) {
	const using = "using Microsoft.IdentityModel.Tokens;\nusing System.Security.Cryptography;\n"
	checkBound(t, "A.cs", []boundCase{
		{"keys for tokens", using + "class A { object a = new RsaSecurityKey(p);\n object b = new RsaSecurityKey(RSA.Create(2048));\n object c = new SymmetricSecurityKey(d); }\n",
			[]string{"3 RSA key_loading at_risk", "4 RSA 2048 key_generation at_risk", "5 HMAC key_loading unknown"}},
		{"its own class", "class RsaSecurityKey { }\nclass A { object a = new RsaSecurityKey(p); }\n", nil},
	})
}

// Calls that name no method never change the exit code, and they say why.
func TestOpenCallsNeverCount(t *testing.T) {
	run := scanned(t, "a.js", "const crypto = require('crypto');\ncrypto.sign(null, d, key);\ncrypto.createCipheriv(name, k, iv);\n", Defaults())
	if len(run.Observations) != 2 || run.Status(true) != 0 || run.Totals().Open != 2 {
		t.Fatalf("status %d, %+v", run.Status(true), run.Observations)
	}
	for i, want := range []string{engine.KeyReason, engine.ChosenReason} {
		if got := run.Observations[i]; got.Reason != want || !engine.MethodNotNamed(got) {
			t.Errorf("got %+v, want %q", got, want)
		}
	}
}

// Many calls in one file take no longer than their number.
func TestFullerListStaysQuick(t *testing.T) {
	const node = "const crypto = require('crypto');\n"
	for name, content := range map[string]string{
		"a.js":   node + strings.Repeat("crypto.sign(a, b, c);\n", 20_000),
		"b.ts":   node + strings.Repeat("crypto.createCipheriv(a, b, c);", 20_000),
		"c.go":   "package a\nimport \"crypto/x509\"\n" + strings.Repeat("var _, _ = x509.ParsePKCS8PrivateKey(d)\n", 20_000),
		"D.java": "import java.security.*;\nclass D { void f(String n) {\n" + strings.Repeat("Signature.getInstance(n);\n", 20_000) + "} }\n",
		"e.py":   "import hashlib\n" + strings.Repeat("hashlib.new(n)\n", 20_000),
	} {
		start := time.Now()
		scanned(t, name, content, Defaults())
		if took := time.Since(start); took > timeFactor*20*time.Second {
			t.Errorf("%s took %v", name, took)
		} else {
			t.Logf("%s took %v", name, took)
		}
	}
}
