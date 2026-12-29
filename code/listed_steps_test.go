// SPDX-License-Identifier: Apache-2.0

package code

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cybrsoldier/quantum-check/engine"
)

func TestLaterStepsOfListedMethods(t *testing.T) {
	checkBound(t, "input.py", []boundCase{
		{"a hash", "import hashlib\nh = hashlib.sha256()\nh.update(d)\nprint(h.hexdigest())\nh.copy()\n",
			[]string{"2 SHA-256 hash unknown", "3 SHA-256 hash unknown", "4 SHA-256 hash unknown"}},
		{"an old hash is one finding", "import hashlib\nh = hashlib.md5()\nh.update(d)\nh.hexdigest()\n", []string{"2 MD5 unknown unknown"}},
		{"a cipher and its two objects", "from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes\nc = Cipher(algorithms.AES(k), modes.CBC(iv))\ne = c.encryptor()\nx = e.update(d)\nx += e.finalize()\n",
			[]string{"2 AES encryption unknown", "4 AES encryption unknown", "5 AES encryption unknown"}},
		{"in a field", "from cryptography.hazmat.primitives.ciphers.aead import AESGCM\nclass A:\n    def __init__(self, k):\n        self.box = AESGCM(k)\n    def f(self, d):\n        return self.box.encrypt(n, d, None)\n",
			[]string{"4 AES encryption unknown", "6 AES encryption unknown"}},
		{"in a field of the class", "from cryptography.hazmat.primitives.asymmetric import rsa\nclass A:\n    key = rsa.generate_private_key(65537, 2048)\n\n    def f(self, d):\n        return self.key.sign(d, p, h)\n",
			[]string{"3 RSA 2048 key_generation at_risk", "6 RSA 2048 signature at_risk"}},
		{"a name of a function is no field", "from cryptography.hazmat.primitives.asymmetric import rsa\nclass A:\n    def g(self):\n        key = rsa.generate_private_key(65537, 2048)\n    def f(self, d):\n        return self.key.sign(d, p, h)\n",
			[]string{"4 RSA 2048 key_generation at_risk"}},
		{"after the class", "from cryptography.hazmat.primitives.asymmetric import rsa\nclass A:\n    x = 1\nif y:\n    key = rsa.generate_private_key(65537, 2048)\n    def f(self, d):\n        return self.key.sign(d, p, h)\n",
			[]string{"5 RSA 2048 key_generation at_risk"}},
		{"a field with two values", "from cryptography.hazmat.primitives.asymmetric import rsa\nclass A:\n    def __init__(self, key=None):\n        self.key = rsa.generate_private_key(65537, 2048)\n    def set(self, key):\n        self.key = key\n    def f(self, d):\n        return self.key.sign(d, p, h)\n",
			[]string{"4 RSA 2048 key_generation at_risk"}},
		{"a field with two values, the known one last", "from cryptography.hazmat.primitives.asymmetric import rsa\nclass A:\n    def set(self, key):\n        self.key = key\n    def make(self):\n        self.key = rsa.generate_private_key(65537, 2048)\n    def f(self, d):\n        return self.key.sign(d, p, h)\n",
			[]string{"6 RSA 2048 key_generation at_risk"}},
		{"two on one line", "import hashlib\nh = hashlib.sha256()\nh.update(a); h.update(b)\n", []string{"2 SHA-256 hash unknown", "3 SHA-256 hash unknown"}},
		{"with a name after as", "import oqs\nwith oqs.Signature('ML-DSA-65') as v:\n    v.verify(d, s, k)\n", []string{"2 ML-DSA 65 signature unknown", "3 ML-DSA 65 signature unknown"}},
		{"with", "from cryptography.hazmat.primitives import hmac, hashes\nwith open(p) as f:\n    f.update(x)\nm = hmac.HMAC(k, hashes.SHA256())\nm.update(d)\nm.verify(s)\n",
			[]string{"4 HMAC mac unknown", "4 SHA-256 hash unknown", "5 HMAC mac unknown", "6 HMAC mac unknown"}},
		{"a call that does not fit", "import hashlib\nh = hashlib.sha256()\nh.encrypt(d)\nh.sign(d)\n", []string{"2 SHA-256 hash unknown"}},
	})
	checkBound(t, "A.java", []boundCase{
		{"AES", "import javax.crypto.Cipher;\nclass A {\n  byte[] f(Key k) throws Exception {\n    Cipher c = Cipher.getInstance(\"AES/GCM/NoPadding\");\n    c.init(1, k);\n    c.updateAAD(a);\n    return c.doFinal(d);\n  }\n  void g(Other c) { c.init(1, k); }\n}\n",
			[]string{"4 AES encryption unknown", "5 AES encryption unknown", "6 AES encryption unknown", "7 AES encryption unknown"}},
		{"a field that the constructor sets", "import java.security.Signature;\nclass A {\n  private final Signature s;\n  A() throws Exception { this.s = Signature.getInstance(\"SHA256withRSA\"); }\n  void f() throws Exception {\n    s.initSign(k);\n    this.s.update(d);\n  }\n}\n",
			[]string{"4 RSA signature at_risk", "6 RSA signature at_risk", "7 RSA signature at_risk"}},
		{"a field and a parameter of its name", "import java.security.Signature;\nclass A {\n  private Mine s;\n  A() throws Exception { this.s = Signature.getInstance(\"SHA256withRSA\"); }\n  void f(Mine s) throws Exception {\n    s.initSign(k);\n  }\n}\n",
			[]string{"4 RSA signature at_risk"}},
		{"a field and another name of a method", "import java.security.Signature;\nclass A extends B {\n  A() throws Exception { this.s = Signature.getInstance(\"SHA256withRSA\"); }\n  void f() throws Exception {\n    Other s = other();\n    s.initSign(k);\n  }\n}\n",
			[]string{"3 RSA signature at_risk"}},
		{"a size later", "import java.security.KeyPairGenerator;\nclass A {\n  void f() throws Exception {\n    KeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\");\n    g.initialize(1024, random);\n    g.generateKeyPair();\n  }\n}\n",
			[]string{"4 RSA 1024 key_generation at_risk", "6 RSA 1024 key_generation at_risk"}},
		{"two sizes later", "import java.security.KeyPairGenerator;\nclass A {\n  void f() throws Exception {\n    KeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\");\n    if (old) g.initialize(1024);\n    else g.initialize(3072);\n  }\n}\n",
			[]string{"4 RSA key_generation at_risk", "5 RSA 1024 key_generation at_risk", "6 RSA 3072 key_generation at_risk"}},
		{"a size that is not known", "import java.security.KeyPairGenerator;\nclass A {\n  void f(int bits) throws Exception {\n    KeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\");\n    g.initialize(bits);\n    g.initialize(Math.max(1024, bits));\n  }\n}\n",
			[]string{"4 RSA key_generation at_risk"}},
		{"a curve later", "import java.security.KeyPairGenerator;\nclass A {\n  void f() throws Exception {\n    KeyPairGenerator g = KeyPairGenerator.getInstance(\"EC\");\n    g.initialize(new ECGenParameterSpec(\"secp384r1\"));\n    g.generateKeyPair();\n  }\n}\n",
			[]string{"4 ECC P-384 key_generation at_risk", "6 ECC P-384 key_generation at_risk"}},
		{"a parameter set later", "import java.security.KeyPairGenerator;\nclass A {\n  void f() throws Exception {\n    KeyPairGenerator g = KeyPairGenerator.getInstance(\"ML-KEM\");\n    g.initialize(NamedParameterSpec.ML_KEM_768);\n  }\n}\n",
			[]string{"4 ML-KEM 768 key_generation unknown", "5 ML-KEM 768 key_generation unknown"}},
	})
	checkBound(t, "F.cs", []boundCase{
		{"a field", "using System.Security.Cryptography;\nclass F {\n  private readonly AesGcm _box;\n  F(byte[] k) { _box = new AesGcm(k, 16); }\n  void E() { _box.Encrypt(n, p, c, t); }\n}\n",
			[]string{"4 AES encryption unknown", "5 AES encryption unknown"}},
		{"a size and a mode later", "using System.Security.Cryptography;\nclass F {\n  void E() {\n    var a = Aes.Create();\n    a.KeySize = 128;\n    a.Mode = CipherMode.ECB;\n    var e = a.CreateEncryptor();\n    var r = new RSACng();\n    r.KeySize = 1024;\n    r.SignData(d, h, p);\n  }\n}\n",
			[]string{"8 RSA 1024 key_generation at_risk", "10 RSA 1024 signature at_risk", "4 AES encryption unknown", "5 AES 128 encryption unknown", "6 AES 128 encryption unknown", "7 AES 128 encryption unknown"}},
		{"a size of a parameter", "using System.Security.Cryptography;\nclass F {\n  void E(RSA r) {\n    r.KeySize = 1024;\n  }\n}\n", []string{"4 RSA 1024 key_loading at_risk"}},
	})
	script := "import crypto from 'node:crypto';\n"
	checkBound(t, "a.ts", []boundCase{
		{"AES", script + "const c = crypto.createCipheriv('aes-256-gcm', k, iv);\nc.update(d);\nc.final();\nconst t = c.getAuthTag();\n",
			[]string{"2 AES 256 encryption unknown", "3 AES 256 encryption unknown", "4 AES 256 encryption unknown", "5 AES 256 encryption unknown"}},
		{"fields", script + "class A {\n  private readonly h = crypto.createHmac('sha256', K);\n  private s;\n  constructor() {\n    this.s = crypto.createSign('RSA-SHA256');\n  }\n  f(d) {\n    this.h.update(d);\n    return this.s.sign(k);\n  }\n}\n",
			[]string{"6 RSA signature at_risk", "10 RSA signature at_risk", "3 HMAC-SHA-256 mac unknown", "9 HMAC-SHA-256 mac unknown"}},
	})
	checkBound(t, "a.js", []boundCase{
		{"a field", script + "class A {\n  constructor() {\n    this.s = crypto.createSign('RSA-SHA256');\n  }\n  f() {\n    return this.s.sign(k);\n  }\n}\n",
			[]string{"4 RSA signature at_risk", "7 RSA signature at_risk"}},
		{"a field that is used first", script + "class A {\n  f() {\n    return this.s.sign(k);\n  }\n  make() {\n    this.s = crypto.createSign('RSA-SHA256');\n  }\n}\n",
			[]string{"4 RSA signature at_risk", "7 RSA signature at_risk"}},
		{"a field with two values", script + "class A {\n  constructor(s) {\n    this.s = crypto.createSign('RSA-SHA256');\n    if (s) this.s = s;\n  }\n  f() {\n    return this.s.sign(k);\n  }\n}\n",
			[]string{"4 RSA signature at_risk"}},
		{"a field of another object", script + "this.s = crypto.createSign('RSA-SHA256');\nother.s.sign(k);\n", []string{"2 RSA signature at_risk"}},
	})
}

func TestLaterStepsInGo(t *testing.T) {
	head := "package a\nimport (\"crypto/aes\"; \"crypto/cipher\"; \"crypto/ecdh\"; \"crypto/ecdsa\"; \"crypto/elliptic\"; \"crypto/hmac\"; \"crypto/mlkem\"; \"crypto/rand\"; \"crypto/rsa\"; \"crypto/sha1\"; \"crypto/sha256\")\n"
	checkBound(t, "a.go", []boundCase{
		{"a MAC", head + "func f() {\n m := hmac.New(sha256.New, k)\n m.Write(d)\n x := m.Sum(nil)\n}", []string{"4 HMAC-SHA-256 mac unknown", "5 HMAC-SHA-256 mac unknown", "6 HMAC-SHA-256 mac unknown"}},
		{"an old hash is one finding", head + "func f() {\n h := sha1.New()\n h.Write(d)\n h.Sum(nil)\n}", []string{"4 SHA-1 unknown unknown"}},
		{"a key", head + "func f() {\n key, err := rsa.GenerateKey(rand.Reader, 1024)\n if err != nil { return }\n key.Sign(rand.Reader, d, h)\n key.Decrypt(rand.Reader, d, nil)\n}", []string{"4 RSA 1024 key_generation at_risk", "6 RSA 1024 signature at_risk", "7 RSA 1024 unknown at_risk"}},
		{"another function", head + "func f() {\n key, _ := rsa.GenerateKey(rand.Reader, 2048)\n}\nfunc g(key crypto.Signer) {\n key.Sign(rand.Reader, d, h)\n}", []string{"4 RSA 2048 key_generation at_risk"}},
		{"the type of a parameter", head + "func g(key *ecdsa.PrivateKey) {\n key.Sign(rand.Reader, d, h)\n}", []string{"4 ECC signature at_risk"}},
		{"a type that is asked for", head + "func g(key any) {\n k, ok := key.(*rsa.PrivateKey)\n k.Sign(rand.Reader, d, h)\n}", []string{"5 RSA signature at_risk"}},
		{"a field with its type", head + "type a struct { dk *mlkem.DecapsulationKey768 }\nfunc (x *a) f() {\n x.dk.Decapsulate(c)\n}", []string{"5 ML-KEM 768 key_establishment unknown"}},
		{"a field that gets its value once", head + "type a struct { box cipher.AEAD }\nfunc n() *a {\n b, _ := aes.NewCipher(k)\n g, _ := cipher.NewGCM(b)\n return &a{box: g}\n}\nfunc (x *a) f() {\n x.box.Seal(nil, n, d, nil)\n}",
			[]string{"5 AES encryption unknown", "6 AES encryption unknown", "10 AES encryption unknown"}},
		{"two structs with a field of one name", head + "type a struct { key *rsa.PrivateKey }\ntype b struct { key Other }\nfunc (x *b) f() {\n x.key.Sign(r, d, h)\n}", nil},
		{"a field with two values", head + "type a struct { key crypto.Signer }\nfunc n(k crypto.Signer) *a { return &a{key: k} }\nfunc m() *a {\n k, _ := rsa.GenerateKey(rand.Reader, 2048)\n return &a{key: k}\n}\nfunc (x *a) f() {\n x.key.Sign(r, d, h)\n}",
			[]string{"6 RSA 2048 key_generation at_risk"}},
		{"a field with two values, the known one first", head + "type a struct { key crypto.Signer }\nfunc m() *a {\n k, _ := rsa.GenerateKey(rand.Reader, 2048)\n return &a{key: k}\n}\nfunc n(k crypto.Signer) *a { return &a{key: k} }\nfunc (x *a) f() {\n x.key.Sign(r, d, h)\n}",
			[]string{"5 RSA 2048 key_generation at_risk"}},
		{"two structs, and one gets a value", head + "type a struct { key crypto.Signer }\ntype b struct { key crypto.Signer }\nfunc m() *a {\n k, _ := rsa.GenerateKey(rand.Reader, 2048)\n return &a{key: k}\n}\nfunc (x *b) f() {\n x.key.Sign(r, d, h)\n}",
			[]string{"6 RSA 2048 key_generation at_risk"}},
		{"a type that stays", head + "func g(key *rsa.PrivateKey) {\n key = load()\n key.Sign(rand.Reader, d, h)\n}", []string{"5 RSA signature at_risk"}},
		{"a package whose name has another meaning", head + "func g(key *rsa.PrivateKey) {\n key.Sign(rand.Reader, d, h)\n}\nfunc h() { rsa := 1 }", nil},
		{"two on one line", head + "func g(key *rsa.PrivateKey) {\n key.Sign(rand.Reader, d, h); key.Sign(rand.Reader, e, h)\n}", []string{"4 RSA signature at_risk"}},
		{"one of two methods", head + "func f() {\n var s crypto.Signer\n s, _ = rsa.GenerateKey(rand.Reader, 2048)\n if y {\n  s, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)\n }\n s.Sign(rand.Reader, d, h)\n}",
			[]string{"5 RSA 2048 key_generation at_risk", "7 ECC P-256 key_generation at_risk"}},
		{"a name in a block of its own", head + "func f() {\n s, _ := rsa.GenerateKey(rand.Reader, 2048)\n if y {\n  s := other()\n  s.Sign(rand.Reader, d, h)\n }\n s.Sign(rand.Reader, d, h)\n}",
			[]string{"4 RSA 2048 key_generation at_risk", "9 RSA 2048 signature at_risk"}},
		{"a loop", head + "func f() {\n s, _ := rsa.GenerateKey(rand.Reader, 2048)\n for _, s := range list {\n  s.Sign(rand.Reader, d, h)\n }\n}", []string{"4 RSA 2048 key_generation at_risk"}},
		{"through its curve", "package a\nimport (\"crypto/ecdh\"; \"crypto/rand\")\nfunc f() {\n k, err := ecdh.P256().GenerateKey(rand.Reader)\n k.ECDH(peer)\n}", []string{"4 ECC P-256 key_establishment at_risk", "5 ECC P-256 key_establishment at_risk"}},
		{"a cipher of another function", head + "func f() {\n c, _ := aes.NewCipher(k)\n}\nfunc g(c cipher.Block) {\n cipher.NewCBCDecrypter(c, iv)\n}", []string{"4 AES encryption unknown", "7 encryption unknown"}},
	})
}

// None of the entries for later steps can change the exit code.
func TestLaterStepsDoNotCount(t *testing.T) {
	for name, source := range map[string]string{
		"a.py":   "import hashlib\nh = hashlib.sha256()\nh.update(d)\nh.digest()\n",
		"a.js":   "const crypto = require('crypto');\nconst c = crypto.createCipheriv('aes-256-gcm', k, iv);\nc.update(d);\nc.final();\n",
		"a.ts":   "import crypto from 'crypto';\nconst c = crypto.createHmac('sha256', k);\nc.update(d);\nc.digest();\n",
		"A.java": "import javax.crypto.Mac;\nclass A { void f() { Mac m = Mac.getInstance(\"HmacSHA256\");\n m.init(k);\n m.update(d);\n m.doFinal(); } }\n",
		"a.go":   "package a\nimport (\"crypto/hmac\"; \"crypto/sha256\")\nfunc f() {\n m := hmac.New(sha256.New, k)\n m.Write(d)\n m.Sum(nil)\n}\n",
	} {
		run := scanFiles(t, map[string]string{name: source}, Defaults())
		if len(run.Observations) < 3 {
			t.Errorf("%s gives only %d entries", name, len(run.Observations))
		}
		for _, item := range run.Observations {
			if item.Kind != engine.Inventory {
				t.Errorf("%s: line %d counts: %s %s", name, item.Line, item.Algorithm, item.Reason)
			}
		}
	}
}

// Many steps take a time that grows with the file.
func TestLaterStepsStayQuick(t *testing.T) {
	for name, source := range map[string]string{
		"a.py":   "import hashlib\n" + strings.Repeat("h = hashlib.sha256()\nh.update(x)\nself.a = hashlib.sha256()\nself.a.update(x)\n", 20000),
		"A.java": "import java.security.KeyPairGenerator;\nclass A { void f() {\n" + strings.Repeat("KeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\");\ng.initialize(", 20000) + "}}",
		"F.cs":   "using System.Security.Cryptography;\nclass F { void E() {\nvar a = Aes.Create();\n" + strings.Repeat("a.KeySize = 128; a.Mode = \n", 40000) + "}}",
		"a.go":   "package a\nimport (\"crypto/hmac\"; \"crypto/sha256\")\nfunc f() {\n m := hmac.New(sha256.New, k)\n" + strings.Repeat(" m.Write(d)\n x.m.Write(d)\n x.m = m\n", 40000) + "}\n",
		"a.js":   "const crypto = require('crypto');\n" + strings.Repeat("this.s = crypto.createHmac('sha256', k);\nthis.s.update(d);\n", 20000),
	} {
		start := time.Now()
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(source), 0o600); err != nil {
			t.Fatal(err)
		}
		run := engine.NewRun("code", "x", "y")
		if err := Scan(context.Background(), dir, Defaults(), run); err != nil {
			t.Fatal(err)
		}
		if took := time.Since(start); took > timeFactor*20*time.Second {
			t.Errorf("%s takes %s", name, took)
		}
	}
}

func writeFile(t *testing.T, folder, name, source string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(folder, name), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
}
