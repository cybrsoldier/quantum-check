// SPDX-License-Identifier: Apache-2.0

package code

import (
	"context"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cybrsoldier/quantum-check/engine"
)

// A later call counts only when it is clear which object it is made on.
func TestLaterStepsOfOtherObjects(t *testing.T) {
	rsa := "from cryptography.hazmat.primitives.asymmetric import rsa\n"
	deep := ""
	for i := range 80 {
		deep += strings.Repeat(" ", i) + "if x:\n"
	}
	box := rsa + "class Box:\n    def __init__(self):\n        self.key = rsa.generate_private_key(65537, 2048)\n"
	made := []string{"4 RSA 2048 key_generation at_risk"}
	checkBound(t, "input.py", []boundCase{
		{"a name that is no field", box + "def check(d):\n    key = load_ed25519()\n    return key.sign(d)\n", made},
		{"a parameter that is no field", box + "def check(key, d):\n    return key.sign(d)\n", made},
		{"a loop after the class", rsa + "class Box:\n    key = rsa.generate_private_key(65537, 2048)\nfor key in keys:\n    key.sign(d)\n", []string{"3 RSA 2048 key_generation at_risk"}},
		{"the field of another class", box + "class Other(Base):\n    def f(self, d):\n        return self.key.sign(d)\n", made},
		{"a field with a type", box + "    def set(self, key):\n        self.key: Signer = key\n    def f(self, d):\n        return self.key.sign(d)\n", made},
		{"a pair", box + "    def set(self, pair):\n        self.key, self.cert = pair\n    def f(self, d):\n        return self.key.sign(d)\n", made},
		{"the second of a pair", box + "    def set(self, pair):\n        self.cert, self.key = pair\n    def f(self, d):\n        return self.key.sign(d)\n", made},
		{"setattr", box + "    def set(self, k, v):\n        setattr(self, k, v)\n    def f(self, d):\n        return self.key.sign(d)\n", made},
		{"set from outside", box + "    def f(self, d):\n        return self.key.sign(d)\nb = Box()\nb.key = other\n", made},
		{"one of two", rsa + "class Box:\n    def __init__(self, key=None):\n        self.key = rsa.generate_private_key(65537, 2048) if key is None else key\n    def f(self, d):\n        return self.key.sign(d)\n", made},
		{"nothing at first", rsa + "class Box:\n    key = None\n    def __init__(self):\n        self.key = None\n    def make(self):\n        self.key = rsa.generate_private_key(65537, 2048)\n    def f(self, d):\n        return self.key.sign(d)\n",
			[]string{"7 RSA 2048 key_generation at_risk", "9 RSA 2048 signature at_risk"}},
		{"nothing in one case", box + "    def set(self, key):\n        self.key = None if key is None else key\n    def f(self, d):\n        return self.key.sign(d)\n", made},
		{"a name of another function", rsa + "def f():\n    key = rsa.generate_private_key(65537, 2048)\n    key.sign(d)\ndef g():\n    key.sign(d)\n", []string{"3 RSA 2048 key_generation at_risk", "4 RSA 2048 signature at_risk"}},
		{"one of two methods", "from cryptography.hazmat.primitives.asymmetric import ed25519, rsa\nif old:\n    key = rsa.generate_private_key(65537, 2048)\nelse:\n    key = ed25519.Ed25519PrivateKey.generate()\nkey.sign(d)\n",
			[]string{"3 RSA 2048 key_generation at_risk", "5 Ed25519 key_generation at_risk"}},
		{"one of two methods in a row", "from cryptography.hazmat.primitives.asymmetric import ed25519, rsa\nkey = rsa.generate_private_key(65537, 2048)\nif new: key = ed25519.Ed25519PrivateKey.generate()\nkey.sign(d)\n",
			[]string{"2 RSA 2048 key_generation at_risk", "3 Ed25519 key_generation at_risk"}},
		{"a decorator", rsa + "class Box:\n    def __init__(self):\n        self._key = rsa.generate_private_key(65537, 2048)\n    @property\n    def key(self):\n        return self._key\n    @key.setter\n    def key(self, value):\n        self._key = value\n    def f(self, d):\n        return self._key.sign(d)\n", made},
		{"after a decorator", rsa + "class Box:\n    @property\n    def x(self): ...\n    ...\n    def __init__(self):\n        a = 1; self._key = rsa.generate_private_key(65537, 2048)\n    def f(self, d):\n        return self._key.sign(d)\n",
			[]string{"7 RSA 2048 key_generation at_risk", "9 RSA 2048 signature at_risk"}},
		{"after with", rsa + "def f(d):\n    with open(p) as file:\n        key = rsa.generate_private_key(65537, 2048)\n    return key.sign(d)\n", []string{"4 RSA 2048 key_generation at_risk", "5 RSA 2048 signature at_risk"}},
		{"after try", rsa + "def f(d):\n    key = None\n    try:\n        key = rsa.generate_private_key(65537, 2048)\n    except ValueError:\n        raise\n    return key.sign(d)\n", []string{"5 RSA 2048 key_generation at_risk", "8 RSA 2048 signature at_risk"}},
		{"after async with", rsa + "async def f(d):\n    async with lock:\n        key = rsa.generate_private_key(65537, 2048)\n    return key.sign(d)\n", []string{"4 RSA 2048 key_generation at_risk", "5 RSA 2048 signature at_risk"}},
		{"a size for each case", rsa + "def f(d):\n    if old:\n        key = rsa.generate_private_key(65537, 1024)\n    else:\n        key = rsa.generate_private_key(65537, 4096)\n    return key.sign(d)\n", []string{"4 RSA 1024 key_generation at_risk", "6 RSA 4096 key_generation at_risk", "7 RSA signature at_risk"}},
		{"another key in one case", rsa + "def f(d):\n    key = rsa.generate_private_key(65537, 2048)\n    if old:\n        key = load()\n    return key.sign(d)\n", []string{"3 RSA 2048 key_generation at_risk"}},
		{"another key in the first case", rsa + "def f(d):\n    if old:\n        key = load()\n    else:\n        key = rsa.generate_private_key(65537, 2048)\n    return key.sign(d)\n", []string{"6 RSA 2048 key_generation at_risk"}},
		{"another key at first", rsa + "def f(d):\n    key = load()\n    if not key:\n        key = rsa.generate_private_key(65537, 2048)\n    return key.sign(d)\n", []string{"5 RSA 2048 key_generation at_risk"}},
		{"a key from the caller", rsa + "def f(d, key=None):\n    if key is None:\n        key = rsa.generate_private_key(65537, 2048)\n    return key.sign(d)\n", []string{"4 RSA 2048 key_generation at_risk"}},
		{"a key from the caller, over two lines", rsa + "def f(d,\n      key=None):\n    if key is None:\n        key = rsa.generate_private_key(65537, 2048)\n    return key.sign(d)\n", []string{"5 RSA 2048 key_generation at_risk"}},
		{"a key from another file", rsa + "from keys import key\nif old:\n    key = rsa.generate_private_key(65537, 2048)\nkey.sign(d)\n", []string{"4 RSA 2048 key_generation at_risk"}},
		{"a parameter with the name of a key", rsa + "key = rsa.generate_private_key(65537, 2048)\ndef f(d, key):\n    return key.sign(d)\nkey.sign(d)\n", []string{"2 RSA 2048 key_generation at_risk", "5 RSA 2048 signature at_risk"}},
		{"each key of a list", rsa + "def f(d):\n    key = rsa.generate_private_key(65537, 2048)\n    for key in keys:\n        key.sign(d)\n    key.sign(d)\n", []string{"3 RSA 2048 key_generation at_risk"}},
		{"in more blocks than are followed", rsa + deep + strings.Repeat(" ", 80) + "key = rsa.generate_private_key(65537, 2048)\n" + strings.Repeat(" ", 80) + "key.sign(d)\nkey = rsa.generate_private_key(65537, 4096)\nkey.sign(d)\n",
			[]string{"82 RSA 2048 key_generation at_risk", "83 RSA 2048 signature at_risk", "84 RSA 4096 key_generation at_risk", "85 RSA 4096 signature at_risk"}},
		{"a new method in the same name", "from cryptography.hazmat.primitives.asymmetric import rsa\nfrom cryptography.hazmat.primitives.ciphers.aead import AESGCM\nkey = AESGCM(k)\nkey.encrypt(n, d, None)\nkey = rsa.generate_private_key(65537, 2048)\nkey.sign(d)\n",
			[]string{"5 RSA 2048 key_generation at_risk", "6 RSA 2048 signature at_risk", "3 AES encryption unknown", "4 AES encryption unknown"}},
		{"a name of a function that the file has too", "from cryptography.hazmat.primitives.asymmetric import rsa\nfrom cryptography.hazmat.primitives.ciphers.aead import AESGCM\nkey = AESGCM(k)\ndef f(d):\n    key = rsa.generate_private_key(65537, 2048)\n    key.sign(d)\nkey.sign(d)\n",
			[]string{"5 RSA 2048 key_generation at_risk", "6 RSA 2048 signature at_risk", "3 AES encryption unknown"}},
		{"read only", box + "    def f(self, d):\n        log(self.key, d)\n        return self.key.sign(d)\n", append(made, "7 RSA 2048 signature at_risk")},
		{"two classes", box + "    def f(self, d):\n        return self.key.sign(d)\nclass Other:\n    def __init__(self):\n        self.key = rsa.generate_private_key(65537, 4096)\n    def f(self, d):\n        return self.key.sign(d)\n",
			[]string{"4 RSA 2048 key_generation at_risk", "6 RSA 2048 signature at_risk", "9 RSA 4096 key_generation at_risk", "11 RSA 4096 signature at_risk"}},
		{"two with one with", "import oqs\nwith oqs.Signature('ML-DSA-65') as signer, oqs.Signature('ML-DSA-44') as verifier:\n    signer.sign(d)\n    verifier.verify(d, s, k)\n",
			[]string{"2 ML-DSA 65 signature unknown", "2 ML-DSA 44 signature unknown", "3 ML-DSA 65 signature unknown", "4 ML-DSA 44 signature unknown"}},
		{"with two arguments", "import oqs\nwith oqs.Signature('ML-DSA-65', key) as signer:\n    signer.sign(d)\n", []string{"2 ML-DSA 65 signature unknown", "3 ML-DSA 65 signature unknown"}},
		{"two with one with, in brackets", "import oqs\nwith (\n    oqs.KeyEncapsulation('ML-KEM-512') as a,\n    oqs.KeyEncapsulation('ML-KEM-768') as b,\n):\n    b.generate_keypair()\n",
			[]string{"3 ML-KEM 512 key_establishment unknown", "4 ML-KEM 768 key_establishment unknown", "6 ML-KEM 768 key_generation unknown"}},
	})
	script := "import { createSign } from 'node:crypto';\nclass A {\n  private s;\n  constructor() { this.s = createSign('RSA-SHA256'); }\n"
	first := []string{"4 RSA signature at_risk"}
	checkBound(t, "a.ts", []boundCase{
		{"declared before", script + "  f() { return this.s.sign(k); }\n}\n", append(first, "5 RSA signature at_risk")},
		{"a name that is no field", script + "}\nfunction check(s) { return s.sign(k); }\n", first},
		{"the field of another class", script + "}\nclass B {\n  constructor(private readonly s: Signer) {}\n  f() { return this.s.sign(k); }\n}\n", first},
		{"a field that the parameters set", "import { createSign } from 'node:crypto';\nclass B {\n  constructor(private s: Signer) { if (!s) this.s = createSign('RSA-SHA256'); }\n  f() { return this.s.sign(k); }\n}\n", []string{"3 RSA signature at_risk"}},
		{"a field with a value of its own", "import { createSign } from 'node:crypto';\nclass B {\n  s = makeOther();\n  g() { this.s = createSign('RSA-SHA256'); }\n  f() { return this.s.sign(k); }\n}\n", []string{"4 RSA signature at_risk"}},
		{"nothing at first", "import { createSign } from 'node:crypto';\nclass B {\n  private s: Signer | null = null;\n  g() { this.s = createSign('RSA-SHA256'); }\n  f() { return this.s.sign(k); }\n}\n", []string{"4 RSA signature at_risk", "5 RSA signature at_risk"}},
		{"taken apart", script + "  g(o) { [this.s] = o; }\n  f() { return this.s.sign(k); }\n}\n", first},
		{"taken apart by name", script + "  g(o) { ({ s: this.s } = o); }\n  f() { return this.s.sign(k); }\n}\n", first},
		{"assign", script + "  g(o) { Object.assign(this, o); }\n  f() { return this.s.sign(k); }\n}\n", first},
		{"by its name in a text", script + "  g(k, v) { this[k] = v; }\n  f() { return this.s.sign(k); }\n}\n", first},
	})
	plain := "const crypto = require('crypto');\nclass A {\n  constructor() { this.s = crypto.createSign('RSA-SHA256'); }\n"
	first = []string{"3 RSA signature at_risk"}
	checkBound(t, "a.js", []boundCase{
		{"a field", plain + "  f() { return this.s.sign(k); }\n}\n", append(first, "4 RSA signature at_risk")},
		{"the field of another class", plain + "}\nclass B extends C {\n  f() { return this.s.sign(k); }\n}\n", first},
		{"a class that builds on it", plain + "  f() { return this.s.sign(k); }\n}\nclass B extends A {\n  constructor(s) { super(); this.s = s; }\n}\n", first},
		{"taken apart", plain + "  g(o) { [this.s] = o; }\n  f() { return this.s.sign(k); }\n}\n", first},
		{"assign", plain + "  g(o) { Object.assign(this, o); }\n  f() { return this.s.sign(k); }\n}\n", first},
		{"in a function", "const crypto = require('crypto');\nfunction A() { this.s = crypto.createSign('RSA-SHA256'); }\nfunction B() {}\nB.prototype.f = function () { return this.s.sign(k); };\n", []string{"2 RSA signature at_risk"}},
	})
	java := "import java.security.Signature;\nclass A {\n  private Signature s;\n  A() throws Exception { this.s = Signature.getInstance(\"SHA256withRSA\"); }\n"
	first = []string{"4 RSA signature at_risk"}
	checkBound(t, "A.java", []boundCase{
		{"the field of another class", java + "}\nclass B extends Base {\n  void f() throws Exception { this.t.update(d); t.update(d); }\n}\n", first},
		{"a class that inherits", "import java.security.Signature;\nclass A {\n  private final Object s;\n  A() throws Exception { this.s = Signature.getInstance(\"SHA256withRSA\"); }\n}\nclass B extends Base {\n  void f() throws Exception { this.s.initSign(k); s.update(d); }\n}\n", first},
		{"in more blocks than are followed", "import java.security.*;\nclass A { void f() {\n  KeyPairGenerator g = KeyPairGenerator.getInstance(\"EC\");\n" + strings.Repeat("if (x) {", 80) + "\n  g = KeyPairGenerator.getInstance(\"RSA\");\n  g.genKeyPair();\n" + strings.Repeat("}", 80) + "\n  g.genKeyPair(); } }\n",
			[]string{"3 ECC key_generation at_risk", "5 RSA key_generation at_risk", "6 ECC key_generation at_risk", "8 ECC key_generation at_risk"}},
		{"a field that methods fill in two ways", "import java.security.*;\nclass A {\n  private KeyPairGenerator g;\n  A() throws Exception { g = KeyPairGenerator.getInstance(\"RSA\"); g.initialize(1024); }\n  A(KeyPairGenerator other) { this.g = other; }\n  Object f() { return g.generateKeyPair(); }\n}\n",
			[]string{"4 RSA 1024 key_generation at_risk", "6 RSA key_generation at_risk"}},
		{"a method for each case", "import java.security.*;\nclass A { Object f() throws Exception {\n  KeyPairGenerator g;\n  switch (alg) {\n    case \"RSA\": g = KeyPairGenerator.getInstance(\"RSA\"); g.initialize(2048); break;\n    default:\n      g = KeyPairGenerator.getInstance(\"EC\");\n      g.initialize(256);\n      g.genKeyPair();\n  }\n  return g.generateKeyPair(); } }\n",
			[]string{"5 RSA 2048 key_generation at_risk", "7 ECC 256 key_generation at_risk", "9 ECC 256 key_generation at_risk", "11 RSA key_generation at_risk"}},
		{"the other order", "import java.security.*;\nclass A { Object f() throws Exception {\n  KeyPairGenerator g = null;\n  if (x) { g = KeyPairGenerator.getInstance(\"EC\"); g.initialize(256); }\n  else { g = KeyPairGenerator.getInstance(\"RSA\"); g.initialize(2048); }\n  return g.generateKeyPair(); } }\n",
			[]string{"4 ECC 256 key_generation at_risk", "5 RSA 2048 key_generation at_risk", "6 ECC key_generation at_risk"}},
		{"without a size, then with one", "import java.security.*;\nclass A { Object f() throws Exception {\n  KeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\");\n  g.generateKeyPair();\n  g = KeyPairGenerator.getInstance(\"EC\");\n  g.initialize(256);\n  return g.generateKeyPair(); } }\n",
			[]string{"3 RSA key_generation at_risk", "4 RSA key_generation at_risk", "5 ECC 256 key_generation at_risk", "7 ECC 256 key_generation at_risk"}},
		{"a size for each case", "import java.security.*;\nclass A { Object f() throws Exception {\n  KeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\");\n  if (strong) { g.initialize(4096); }\n  else { g.initialize(1024); }\n  return g.generateKeyPair(); } }\n",
			[]string{"3 RSA key_generation at_risk", "4 RSA 4096 key_generation at_risk", "5 RSA 1024 key_generation at_risk", "6 RSA key_generation at_risk"}},
		{"a size for each case without a block", "import java.security.*;\nclass A { Object f() throws Exception {\n  KeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\");\n  if (strong) g.initialize(4096);\n  else g.initialize(1024);\n  return g.generateKeyPair(); } }\n",
			[]string{"3 RSA key_generation at_risk", "4 RSA 4096 key_generation at_risk", "5 RSA 1024 key_generation at_risk", "6 RSA key_generation at_risk"}},
		{"a size after try", "import java.security.*;\nclass A { Object f() {\n  KeyPairGenerator g = null;\n  try {\n    g = KeyPairGenerator.getInstance(\"RSA\");\n    g.initialize(3072);\n  } catch (Exception e) { throw new Error(e); }\n  return g.generateKeyPair(); } }\n",
			[]string{"5 RSA 3072 key_generation at_risk", "8 RSA 3072 key_generation at_risk"}},
		{"a size in a try of its own", "import java.security.*;\nclass A { Object f() throws Exception {\n  KeyPairGenerator g = KeyPairGenerator.getInstance(\"EC\");\n  try { g.initialize(new ECGenParameterSpec(\"secp256r1\")); }\n  catch (Exception e) { throw new Error(e); }\n  return g.generateKeyPair(); } }\n",
			[]string{"3 ECC P-256 key_generation at_risk", "6 ECC P-256 key_generation at_risk"}},
		{"a cipher, then another one", "import javax.crypto.Cipher;\nclass A { byte[] f() throws Exception {\n  Cipher c = Cipher.getInstance(\"AES/GCM/NoPadding\");\n  c.doFinal(d);\n  c = Cipher.getInstance(\"RSA/ECB/OAEPWithSHA-256AndMGF1Padding\");\n  return c.doFinal(k); } }\n",
			[]string{"5 RSA unknown at_risk", "6 RSA unknown at_risk", "3 AES encryption unknown", "4 AES encryption unknown"}},
		{"nothing at first", "import java.security.Signature;\nclass A {\n  private Object s = null;\n  A() throws Exception { this.s = Signature.getInstance(\"SHA256withRSA\"); }\n  void f() throws Exception { this.s.initSign(k); }\n}\n", []string{"4 RSA signature at_risk", "5 RSA signature at_risk"}},
		{"a field with a value of its own", "import java.security.Signature;\nclass A {\n  private Object s = other();\n  A() throws Exception { this.s = Signature.getInstance(\"SHA256withRSA\"); }\n  void f() throws Exception { this.s.initSign(k); }\n}\n", []string{"4 RSA signature at_risk"}},
		{"a loop", "import java.security.Signature;\nclass A extends Base {\n  A() throws Exception { this.s = Signature.getInstance(\"SHA256withRSA\"); }\n  void f() throws Exception { for (Mine s : all) s.update(d); }\n}\n", []string{"3 RSA signature at_risk"}},
	})
	checkBound(t, "F.cs", []boundCase{
		{"a class that inherits", "using System.Security.Cryptography;\nclass A {\n  private object _k;\n  A() { _k = RSA.Create(2048); }\n}\nclass B : Base {\n  void F() { _k.SignData(d, h, p); }\n}\n", []string{"4 RSA 2048 key_generation at_risk"}},
		{"a parameter of another method", "using System.Security.Cryptography;\nclass A {\n  void F(RSA k) {\n    k.SignData(d, h, p);\n  }\n  void G() { k.SignData(d, h, p); }\n}\n", []string{"4 RSA signature at_risk"}},
		{"a field from outside too", "using System.Security.Cryptography;\nclass A {\n  private readonly RSA _k;\n  A() { _k = RSA.Create(1024); }\n  A(RSA k) { _k = k; }\n  object F() { return _k.SignData(d, h, p); }\n}\n", []string{"4 RSA 1024 key_generation at_risk", "6 RSA signature at_risk"}},
		{"a field from outside too, used first", "using System.Security.Cryptography;\nclass A {\n  private readonly RSA _k;\n  A() { _k = RSA.Create(1024); }\n  object F() { return _k.SignData(d, h, p); }\n  A(RSA k) { _k = k; }\n}\n", []string{"4 RSA 1024 key_generation at_risk", "5 RSA signature at_risk"}},
		{"a field of the constructor", "using System.Security.Cryptography;\nclass A {\n  private readonly RSA _k;\n  A() { _k = RSA.Create(1024); }\n  object F() { return _k.SignData(d, h, p); }\n}\n", []string{"4 RSA 1024 key_generation at_risk", "5 RSA 1024 signature at_risk"}},
		{"another key after", "using System.Security.Cryptography;\nclass A { void F() {\n  RSA a = RSA.Create(2048);\n  a = cert.GetRSAPrivateKey();\n  a.SignData(d, h, p); } }\n", []string{"3 RSA 2048 key_generation at_risk", "5 RSA signature at_risk"}},
		{"two in a row with using", "using System.Security.Cryptography;\nclass A { void F() {\n  using (var alg = Aes.Create()) { alg.CreateEncryptor(); }\n  using (var alg = RSA.Create(2048)) { alg.SignData(d, h, p); }\n} }\n", []string{"4 RSA 2048 key_generation at_risk", "4 RSA 2048 signature at_risk", "3 AES encryption unknown"}},
		{"a size in using", "using System.Security.Cryptography;\nclass A { void F() {\n  using (var r = new RSACng()) { r.KeySize = 1024; r.SignData(d, h, p); }\n} }\n", []string{"3 RSA 1024 key_generation at_risk", "3 RSA 1024 signature at_risk"}},
		{"a name of a method that a field has too", "using System.Security.Cryptography;\nclass A {\n  private readonly Aes alg = Aes.Create();\n  void F() { var alg = RSA.Create(2048); alg.SignData(d, h, p); }\n  void G() { alg.CreateEncryptor(); }\n}\n", []string{"4 RSA 2048 key_generation at_risk", "4 RSA 2048 signature at_risk", "3 AES encryption unknown", "5 AES encryption unknown"}},
		{"a size for each case", "using System.Security.Cryptography;\nclass A { void F() {\n  var a = Aes.Create();\n  switch (x) {\n    case 1: a.KeySize = 128; break;\n    default: a.KeySize = 256; break;\n  }\n  RSA r = new RSACng();\n  if (old) r.KeySize = 1024;\n  r.SignData(d, h, p); } }\n",
			[]string{"8 RSA key_generation at_risk", "9 RSA 1024 key_generation at_risk", "10 RSA signature at_risk", "3 AES encryption unknown", "5 AES 128 encryption unknown", "6 AES 256 encryption unknown"}},
		{"a lambda", "using System.Security.Cryptography;\nclass A {\n  private object _h = SHA256.Create();\n  void F() { list.ForEach(_h => _h.ComputeHash(d)); }\n}\n", []string{"3 SHA-256 hash unknown"}},
		{"declared in two ways", "using System.Security.Cryptography;\nclass A {\n#if NEW\n  private Mine _k;\n#else\n  private Other _k;\n#endif\n  A() { _k = RSA.Create(2048); }\n  void F() { _k.SignData(d, h, p); }\n}\n", []string{"8 RSA 2048 key_generation at_risk"}},
		{"out", "using System.Security.Cryptography;\nclass A {\n  private object _k = RSA.Create(2048);\n  void G() { Load(out _k); }\n  void F() { _k.SignData(d, h, p); }\n}\n", []string{"3 RSA 2048 key_generation at_risk"}},
	})
	head := "package a\nimport (\"crypto/hmac\"; \"crypto/rand\"; \"crypto/rsa\"; \"crypto/sha256\")\n"
	checkBound(t, "a.go", []boundCase{
		{"a name in an interface", head + "type store interface { Put(key *rsa.PrivateKey) error }\nfunc f() { key.Sign(r, d, h) }", nil},
		{"a name in the type of a function", head + "func f(key crypto.Signer) {\n var cb func(key *rsa.PrivateKey) error\n key.Sign(r, d, h)\n cb(nil)\n}", nil},
		{"a field of another struct", head + "type rsaSigner struct{ key *rsa.PrivateKey }\nfunc f(cfg *Config) { cfg.key.Sign(r, d, h) }", nil},
		{"a field of this struct", head + "type rsaSigner struct{ key *rsa.PrivateKey }\nfunc f(cfg *rsaSigner) { cfg.key.Sign(r, d, h) }", []string{"4 RSA signature at_risk"}},
		{"a field of a struct in a struct", head + "type rsaSigner struct{ key *rsa.PrivateKey }\ntype app struct{ signer *rsaSigner }\nfunc (a *app) f() { a.signer.key.Sign(r, d, h) }", []string{"5 RSA signature at_risk"}},
		{"one of two, the known one last", head + "func f() {\n var s crypto.Signer\n if hsm { s = openHSM() } else { s, _ = rsa.GenerateKey(rand.Reader, 2048) }\n s.Sign(r, d, h)\n}", []string{"5 RSA 2048 key_generation at_risk"}},
		{"one of two, the known one first", head + "func f() {\n var s crypto.Signer\n if hsm { s, _ = rsa.GenerateKey(rand.Reader, 2048) } else { s = openHSM() }\n s.Sign(r, d, h)\n}", []string{"5 RSA 2048 key_generation at_risk"}},
		{"only when there is none", head + "func f(s crypto.Signer) {\n if s == nil { s, _ = rsa.GenerateKey(rand.Reader, 2048) }\n s.Sign(r, d, h)\n}", []string{"4 RSA 2048 key_generation at_risk"}},
		{"declared first", head + "func f() {\n var s crypto.Signer\n var err error\n s, err = rsa.GenerateKey(rand.Reader, 2048)\n s.Sign(r, d, h)\n}", []string{"6 RSA 2048 key_generation at_risk", "7 RSA 2048 signature at_risk"}},
		{"another value in its place", head + "func f(s crypto.Signer) {\n s, _ = rsa.GenerateKey(rand.Reader, 2048)\n s.Sign(r, d, h)\n}", []string{"4 RSA 2048 key_generation at_risk", "5 RSA 2048 signature at_risk"}},
		{"a value without the name of the field", head + "type box struct { mac hash.Hash }\nfunc n() *box { return &box{hmac.New(sha256.New, k)} }\nfunc m(o hash.Hash) *box { return &box{mac: o} }\nfunc (b *box) f() { b.mac.Write(d) }", []string{"4 HMAC-SHA-256 mac unknown"}},
		{"a size for each case", head + "func f() {\n var key *rsa.PrivateKey\n if weak { key, _ = rsa.GenerateKey(rand.Reader, 1024) } else { key, _ = rsa.GenerateKey(rand.Reader, 4096) }\n key.Sign(r, d, h)\n}", []string{"5 RSA 1024 key_generation at_risk", "5 RSA 4096 key_generation at_risk", "6 RSA signature at_risk"}},
		{"a size for each case, without a type", head + "func f() {\n key, _ := rsa.GenerateKey(rand.Reader, 1024)\n if strong {\n  key, _ = rsa.GenerateKey(rand.Reader, 4096)\n }\n key.Sign(r, d, h)\n}", []string{"4 RSA 1024 key_generation at_risk", "6 RSA 4096 key_generation at_risk", "8 RSA signature at_risk"}},
		{"another key after", head + "func f() {\n var key *rsa.PrivateKey\n key, _ = rsa.GenerateKey(rand.Reader, 1024)\n key = load()\n key.Sign(r, d, h)\n}", []string{"5 RSA 1024 key_generation at_risk", "7 RSA signature at_risk"}},
		{"one size after the other", head + "func f() {\n key, _ := rsa.GenerateKey(rand.Reader, 1024)\n key, _ = rsa.GenerateKey(rand.Reader, 4096)\n key.Sign(r, d, h)\n}", []string{"4 RSA 1024 key_generation at_risk", "5 RSA 4096 key_generation at_risk", "6 RSA 4096 signature at_risk"}},
		{"a value without the name of the field, alone", head + "type box struct { n int; mac hash.Hash }\nfunc n() *box { return &box{1, hmac.New(sha256.New, k)} }\nfunc (b *box) f() { b.mac.Write(d) }", []string{"4 HMAC-SHA-256 mac unknown", "5 HMAC-SHA-256 mac unknown"}},
		{"another value without the name of the field", head + "type box struct { n int; mac hash.Hash }\nfunc n() *box { return &box{mac: hmac.New(sha256.New, k)} }\nfunc m(o hash.Hash) *box { return &box{1, o} }\nfunc (b *box) f() { b.mac.Write(d) }", []string{"4 HMAC-SHA-256 mac unknown"}},
		{"a field set on an object that is not known", head + "type box struct { mac hash.Hash }\nfunc n() *box { return &box{mac: hmac.New(sha256.New, k)} }\nfunc (b *box) f() {\n load().mac = other\n b.mac.Write(d)\n}", []string{"4 HMAC-SHA-256 mac unknown"}},
	})
}

// A size counts only when it is the whole value.
func TestSizesSetLater(t *testing.T) {
	java := func(steps string) string {
		return "import java.security.KeyPairGenerator;\nclass A { void f() throws Exception {\n KeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\");\n " + steps + " } }\n"
	}
	curve := func(steps string) string { return strings.ReplaceAll(java(steps), "\"RSA\"", "\"EC\"") }
	open := []string{"3 RSA key_generation at_risk"}
	one := []string{"3 RSA key_generation at_risk", "3 RSA 4096 key_generation at_risk"} // The other one is not known.
	checkBound(t, "A.java", []boundCase{
		{"a size", java("g.initialize(1024, random);"), []string{"3 RSA 1024 key_generation at_risk"}},
		{"a calculation", java("g.initialize(1024 * 2);"), open},
		{"moved", java("g.initialize(512 << 2, r);"), open},
		{"added", java("g.initialize(1024 + n);"), open},
		{"a choice", java("g.initialize((1024 > n) ? n : 4096);"), one},
		{"a choice without brackets", java("g.initialize(1024 > n ? n : 4096);"), one},
		{"the greater one", java("g.initialize(Math.max(1024, n));"), open},
		{"in a specification", java("g.initialize(new RSAKeyGenParameterSpec(1024, F4));"), []string{"3 RSA 1024 key_generation at_risk"}},
		{"a curve", curve("g.initialize(new ECGenParameterSpec(\"secp256r1\"), random);"), []string{"3 ECC P-256 key_generation at_risk"}},
		{"a part of a curve", curve("g.initialize(new ECGenParameterSpec(\"secp256r1\" + suffix));"), []string{"3 ECC key_generation at_risk"}},
		{"a curve and more", curve("g.initialize(new ECGenParameterSpec(\"secp256r1\").or(other));"), []string{"3 ECC key_generation at_risk"}},
		{"a curve by its name", curve("g.initialize(Curves.secp256r1);"), []string{"3 ECC P-256 key_generation at_risk"}},
		{"a choice by a curve", curve("g.initialize(Curves.secp256r1 == c ? a : b);"), []string{"3 ECC key_generation at_risk"}},
		{"a size after a curve", curve("g.initialize(new ECGenParameterSpec(\"secp256r1\"));\n g.initialize(2048);"), []string{"3 ECC P-256 key_generation at_risk"}},
		{"an object that is not known", "import java.security.KeyPairGenerator;\nclass A { void setup(KeyPairGenerator g) throws Exception { g.initialize(2048); } }\n", nil},
	})
	csharp := func(steps string) string {
		return "using System.Security.Cryptography;\nclass A { void F(int n) {\n var r = new RSACng();\n " + steps + " } }\n"
	}
	open = []string{"3 RSA key_generation at_risk"}
	checkBound(t, "F.cs", []boundCase{
		{"a size", csharp("r.KeySize = 1024;"), []string{"3 RSA 1024 key_generation at_risk"}},
		{"a calculation", csharp("r.KeySize = 1024 * 4;"), open},
		{"a choice", csharp("r.KeySize = (1024 > n) ? n : 4096;"), one},
		{"a mode of something else", "using System.Security.Cryptography;\nclass A { void F() {\n var a = Aes.Create();\n a.Mode = settings.ECB; } }\n", []string{"3 AES encryption unknown", "4 AES encryption unknown"}},
	})
}

// A mode counts only with the name of the class that has it.
func TestModesSetLater(t *testing.T) {
	for mode, want := range map[string]string{"CipherMode.ECB": "ecb", "System.Security.Cryptography.CipherMode.ECB": "ecb", "settings.ECB": "", "ECB": "", "CipherMode.ECB | more": ""} {
		dir := t.TempDir()
		writeFile(t, dir, "F.cs", "using System.Security.Cryptography;\nclass A { void F() {\n var a = Aes.Create();\n a.Mode = "+mode+"; } }\n")
		run := engine.NewRun("code", "x", "y")
		if err := Scan(context.Background(), dir, Defaults(), run); err != nil {
			t.Fatal(err)
		}
		got := ""
		for _, item := range run.Observations {
			if item.Mode == "ecb" {
				got = item.Mode
			}
		}
		if got != want {
			t.Errorf("%s gives the mode %q, want %q", mode, got, want)
		}
	}
}

// What looks for later steps takes time and memory that grow with the file,
// and stops when the time is over.
func TestLaterStepsOfHostileFiles(t *testing.T) {
	names := func(line string, times int) string {
		var out strings.Builder
		for i := range times {
			out.WriteString(strings.ReplaceAll(line, "#", strconv.Itoa(i)))
		}
		return out.String()
	}
	var blocks strings.Builder
	for i := range 900 {
		blocks.WriteString(strings.Repeat(" ", i) + "if x:\n")
	}
	for name, source := range map[string]string{
		"a.py":     "import hashlib\n" + names("h#=hashlib.sha256();h#.update(d)\n", 50000),
		"a.ts":     "import crypto from 'crypto';\nfunction f() {\n" + names("const h# = crypto.createHash('sha256'); { h#.update(d); }\n", 30000) + "}\n",
		"b.ts":     "import crypto from 'crypto';\nconst a = 'md5';\nx = " + strings.Repeat("[", 20000) + strings.Repeat("a,", 100000) + strings.Repeat("]", 20000) + ";\nuse(a);\n",
		"c.ts":     "import crypto from 'crypto';\nconst a = 'md5';\nx = " + strings.Repeat("[a,", 60000) + strings.Repeat("]", 60000) + ";\nuse(a);\n",
		"A.java":   "import java.security.*;\nclass A { void f() throws Exception {\n" + names("KeyPairGenerator g# = KeyPairGenerator.getInstance(\"RSA\"); { g#.initialize(2048); }\n", 20000) + "} }\n",
		"B.java":   "import java.security.*;\n" + strings.Repeat("class A { static final int BITS = 1024; Signature s = Signature.getInstance(\"MD5withRSA\"); void f() { use(BITS); s.update(d); }\n", 15000),
		"C.java":   "import java.security.*;\nclass A { void f() {\n" + names("Signature a#;", 9500) + strings.Repeat("if (x) {", 3000) + names("a# = z; a#.sign();", 9500) + strings.Repeat("}", 3000) + "} }\n",
		"b.py":     "from cryptography.hazmat.primitives.asymmetric import rsa\nk = rsa.generate_private_key(3, 1024)\n" + blocks.String() + strings.Repeat(" ", 900) + names("a#=1;a#.sign(d);", 80000) + "\nk.sign(d)\n",
		"F.cs":     "using System.Security.Cryptography;\nclass F { void E() {\n" + names("var a# = Aes.Create(); { a#.KeySize = 128; }\n", 40000) + "} }\n",
		"deep.go":  "package a\nimport \"crypto/hmac\"\nfunc f() {\nh := hmac.New(n, k)\n" + strings.Repeat("{", 9000) + strings.Repeat("h=h\n", 100000) + strings.Repeat("}", 9000) + "}\n",
		"chain.go": "package a\nimport \"crypto/rsa\"\nfunc f(k *rsa.PrivateKey) {\n" + strings.Repeat("k"+strings.Repeat(".Public()", 1000)+"\n", 100) + "k" + strings.Repeat(".Public()", 15000) + "\n}\n",
		"names.go": "package a\nimport \"crypto/hmac\"\nfunc f() {\n" + names("h# := hmac.New(n, k); h#.Write(d)\n", 40000) + "}\n",
	} {
		dir := t.TempDir()
		writeFile(t, dir, name, source)
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		start := time.Now()
		run := engine.NewRun("code", "x", "y")
		if err := Scan(context.Background(), dir, Defaults(), run); err != nil {
			t.Fatal(err)
		}
		took := time.Since(start)
		runtime.ReadMemStats(&after)
		used := (after.TotalAlloc - before.TotalAlloc) >> 20
		t.Logf("%s: %d KB, %s, %d MB in all", name, len(source)>>10, took, used)
		if took > timeFactor*8*time.Second || used > timeFactor*2000 { // The race check makes memory again that is else used twice.
			t.Errorf("%s takes %s and %d MB", name, took, used)
		}
	}
}
