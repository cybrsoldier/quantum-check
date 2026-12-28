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

	"github.com/cybrsoldier/quantum-check/cbom"
	"github.com/cybrsoldier/quantum-check/engine"
	"github.com/cybrsoldier/quantum-check/report"
)

// found scans one file as the command does, and gives each finding in short:
// the line, the method with its size or curve, the purpose and the result.
func found(t *testing.T, file, source string) []string {
	t.Helper()
	folder := t.TempDir()
	if err := os.WriteFile(filepath.Join(folder, file), []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	run := engine.NewRun("code", "synthetic", "test")
	if err := Scan(context.Background(), folder, Defaults(), run); err != nil {
		t.Fatal(err)
	}
	if _, err := cbom.Build(run); err != nil {
		t.Errorf("no valid inventory: %v", err)
	}
	list := []string{}
	for _, item := range run.Observations {
		if item.Kind == engine.Named {
			continue // See names_test.go.
		}
		detail := strings.TrimSpace(item.Parameter)
		if detail == "" && item.Bits != 0 {
			detail = fmt.Sprint(item.Bits)
		}
		list = append(list, strings.Join(strings.Fields(fmt.Sprintf("%d %s %s %s %s", item.Line, item.Algorithm, detail, item.Purpose, item.Result)), " "))
	}
	return list
}

type boundCase struct {
	name, source string
	want         []string
}

func checkBound(t *testing.T, file string, cases []boundCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for name, source := range map[string]string{"as it is": tc.source, "Windows lines": strings.ReplaceAll(tc.source, "\n", "\r\n")} {
				if got := found(t, file, source); !slices.Equal(got, append([]string{}, tc.want...)) {
					t.Errorf("%s: got %q, want %q", name, got, tc.want)
				}
			}
		})
	}
}

func TestPythonImportedLibraries(t *testing.T) {
	const from = "from cryptography.hazmat.primitives.asymmetric import "
	checkBound(t, "input.py", []boundCase{
		{"RSA with names", from + "rsa\nkey = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n", []string{"2 RSA 2048 key_generation at_risk"}},
		{"RSA by place", from + "rsa\nkey = rsa.generate_private_key(65537, 4_096, default_backend())\n", []string{"2 RSA 4096 key_generation at_risk"}},
		{"RSA over lines", from + "rsa\nkey = rsa.generate_private_key(\n    public_exponent=65537,  # usual\n    key_size=3072,\n)\n", []string{"2 RSA 3072 key_generation at_risk"}},
		{"size from a setting", from + "rsa\nkey = rsa.generate_private_key(65537, settings.BITS)\n", []string{"2 RSA key_generation at_risk"}},
		{"curve", from + "ec\nkey = ec.generate_private_key(ec.SECP384R1())\n", []string{"2 ECC P-384 key_generation at_risk"}},
		{"curve by name", from + "ec\nkey = ec.generate_private_key(curve=ec.SECP256K1(), backend=None)\n", []string{"2 ECC secp256k1 key_generation at_risk"}},
		{"many names", from + "(\n    ec,  # curves\n    ed25519,\n    padding as pad,\n)\na = ed25519.Ed25519PrivateKey.generate()\nb = key.sign(data, pad.PSS(mgf=m, salt_length=1), h)\nc = key.sign(data, ec.ECDSA(h))\nd = key.exchange(ec.ECDH(), other)\n",
			[]string{"6 Ed25519 key_generation at_risk", "7 RSA signature at_risk", "8 ECC signature at_risk", "9 ECC key_establishment at_risk"}},
		{"the function itself", from[:len(from)-8] + ".rsa import generate_private_key as make\nkey = make(65537, 2048)\n", []string{"2 RSA 2048 key_generation at_risk"}},
		{"everything", from[:len(from)-8] + ".rsa import *\nkey = generate_private_key(65537, 2048)\n", []string{"2 RSA 2048 key_generation at_risk"}},
		{"full path", "import cryptography.hazmat.primitives.asymmetric.rsa\nkey = cryptography.hazmat.primitives.asymmetric.rsa.generate_private_key(65537, 2048)\n", []string{"2 RSA 2048 key_generation at_risk"}},
		{"module alias", "import cryptography.hazmat.primitives.asymmetric.x25519 as x\nkey = x.X25519PrivateKey.generate()\n", []string{"2 X25519 key_generation at_risk"}},
		{"encryption", from + "padding\nc = key.encrypt(data, padding.OAEP(mgf=m, algorithm=h, label=None))\n", []string{"2 RSA unknown at_risk"}},
		{"two libraries, one method", "try:\n    from Cryptodome.PublicKey import RSA\nexcept ImportError:\n    from Crypto.PublicKey import RSA\nkey = RSA.generate(2048)\n", []string{"5 RSA 2048 key_generation at_risk"}},
		{"library may be missing", "try:\n    " + from + "rsa\nexcept ImportError:\n    rsa = None\nkey = rsa.generate_private_key(65537, 2048)\n", []string{"5 RSA 2048 key_generation at_risk"}},
		{"import inside a function", "def make():\n    " + from + "rsa; return rsa.generate_private_key(65537, 2048)\n", []string{"2 RSA 2048 key_generation at_risk"}},
		{"curve in PyCryptodome", "from Crypto.PublicKey import ECC\nkey = ECC.generate(curve='P-256')\n", []string{"2 ECC P-256 key_generation at_risk"}},
		{"spread over a chain", from + "rsa\nkey = (\n    rsa\n    .generate_private_key(65537, 2048)\n)\n", []string{"3 RSA 2048 key_generation at_risk"}},

		{"no import", "key = rsa.generate_private_key(65537, 2048)\n", []string{"1 asymmetric key unknown unknown"}},
		{"own module", "from .keys import rsa\nkey = rsa.generate_private_key(65537, 2048)\n", []string{"2 asymmetric key unknown unknown"}},
		{"other module", "from company.keys import rsa\nkey = rsa.generate_private_key(65537, 2048)\n", []string{"2 asymmetric key unknown unknown"}},
		{"two meanings", "from company import rsa\n" + from + "rsa\nkey = rsa.generate_private_key(65537, 2048)\n", []string{"3 RSA 2048 key_generation unknown"}},
		{"name used again", from + "rsa\nrsa = Fake()\nkey = rsa.generate_private_key(65537, 2048)\n", []string{"3 RSA 2048 key_generation unknown"}},
		{"a parameter", from + "rsa\ndef make(size, rsa):\n    return rsa.generate_private_key(65537, size)\n", []string{"3 RSA key_generation unknown"}},
		{"a loop", from + "rsa\nfor rsa in fakes:\n    rsa.generate_private_key(65537, 2048)\n", []string{"3 RSA 2048 key_generation unknown"}},
		{"part of another object", from + "rsa\nkey = fake().rsa.generate_private_key(65537, 2048)\n", []string{"2 asymmetric key unknown unknown"}},
		{"a keyword is no new meaning", from + "rsa\nuse(rsa=rsa)\nif rsa == None: pass\nkey = rsa.generate_private_key(65537, 2048)\n", []string{"4 RSA 2048 key_generation at_risk"}},
		{"comment and text", from + "rsa\n# rsa.generate_private_key(65537, 2048)\nnote = 'rsa.generate_private_key(65537, 2048)'\ndoc = \"\"\"\nrsa.generate_private_key(65537, 2048)\n\"\"\"\n", nil},
		{"import in text", "note = '''\n" + from + "rsa\n'''\nkey = rsa.generate_private_key(65537, 2048)\n", []string{"4 asymmetric key unknown unknown"}},
		{"other words", from + "rsa\nyield from rsa\nx = rsa.rsa_crt_iqmp(p, q)\ngenerate(2048)\n", nil},
		{"two names get a value", from + "rsa\nrsa, other = load()\nrsa.generate_private_key(65537, 2048)\n", []string{"3 RSA 2048 key_generation unknown"}},
		{"names in brackets get a value", from + "rsa\n(other, rsa) = load()\nrsa.generate_private_key(65537, 2048)\n", []string{"3 RSA 2048 key_generation unknown"}},
		{"a value with a type", from + "rsa\nrsa: Any = Fake()\nrsa.generate_private_key(65537, 2048)\n", []string{"3 RSA 2048 key_generation unknown"}},
		{"a value on the way", from + "rsa\nif (rsa := fake()): rsa.generate_private_key(65537, 2048)\n", []string{"2 RSA 2048 key_generation unknown"}},
		{"a loop with two names", from + "rsa\nfor i, rsa in enumerate(fakes): rsa.generate_private_key(65537, 2048)\n", []string{"2 RSA 2048 key_generation unknown"}},
		{"a short function", from + "rsa\nf = lambda n, rsa: rsa.generate_private_key(65537, n)\n", []string{"2 RSA key_generation unknown"}},
		{"with two names", from + "rsa\nwith a() as (rsa, b): rsa.generate_private_key(65537, 2048)\n", []string{"2 RSA 2048 key_generation unknown"}},
		{"with one name", from + "rsa\nwith a() as rsa:\n  rsa.generate_private_key(65537, 2048)\n", []string{"3 RSA 2048 key_generation unknown"}},
		{"a class and a function", from + "rsa, ec\nclass rsa: pass\nasync def ec(): pass\nrsa.generate_private_key(65537, 2048)\nec.generate_private_key(c)\n", []string{"4 RSA 2048 key_generation unknown", "5 ECC key_generation unknown"}},
		{"a parameter before the import", "def t(rsa):\n    rsa.generate_private_key(65537, 2048)\ndef u():\n    " + from + "rsa\n    rsa.generate_private_key(65537, 4096)\n", []string{"2 RSA 2048 key_generation unknown", "5 RSA 4096 key_generation unknown"}},
		{"a name in a list of kinds", "from Crypto.PublicKey import RSA\nclass Kind(Enum):\n    RSA = 'rsa'\nkey = RSA.generate(2048)\n", []string{"4 RSA 2048 key_generation unknown"}},
		{"a parameter named padding", from + "padding\ndef encrypt(data, key, padding): return key.encrypt(data, padding)\nencrypt(d, k, padding.OAEP(mgf=m, algorithm=h, label=None))\n", []string{"3 RSA unknown unknown"}},
		{"types and places", from + "rsa\nfrom cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey\npair: Ed25519PrivateKey = Ed25519PrivateKey.generate()\nself.k: Optional[Ed25519PrivateKey] = None\nsizes[rsa] = 1; use(rsa).x = 2\nrsa.generate_private_key(65537, 2048)\n", []string{"3 Ed25519 key_generation at_risk", "6 RSA 2048 key_generation at_risk"}},
		{"a property", from + "rsa\nclass A:\n  def rsa(self): return rsa.generate_private_key(65537, 2048)\n  def b(self, rsa_size): pass\n", []string{"3 RSA 2048 key_generation at_risk"}},
		{"a pattern", from + "rsa\nmatch x:\n  case {'k': rsa}: rsa.generate_private_key(65537, 2048)\n", []string{"3 RSA 2048 key_generation unknown"}},
		{"everything, then one of them again", "from Crypto.PublicKey.RSA import *\nfrom mykeys import generate\ngenerate(2048)\n", []string{"3 RSA 2048 key_generation unknown"}},
		{"everything, then a function", "from Crypto.PublicKey.RSA import *\ndef generate(n): pass\ngenerate(2048)\n", []string{"3 RSA 2048 key_generation unknown"}},
		{"far away", from + "rsa\nrsa.generate_private_key(public_exponent=65537, backend=make(" + strings.Repeat("1, ", 220) + "1), key_size=2048)\n", []string{"2 RSA 2048 key_generation at_risk"}},
		{"several libraries may be missing", "try:\n    " + from + "rsa, padding\nexcept ImportError:\n    rsa = padding = None  # not there\nrsa.generate_private_key(65537, 2048)\n", []string{"5 RSA 2048 key_generation at_risk"}},
		{"used as a value", from + "rsa\nuse(rsa)\nkeep = rsa\nif rsa is None: stop()\nkinds = {'rsa': rsa, 'n': [rsa]}\ndef f(x=rsa, *, y): pass\nrsa.generate_private_key(65537, 2048)\n", []string{"7 RSA 2048 key_generation at_risk"}},
		{"a method of that name", "from Crypto.PublicKey.RSA import *\nclass A:\n  def generate(self, n): pass\nkey = generate(2048)\n", []string{"4 RSA 2048 key_generation at_risk"}},
		{"two methods under one name", "try:\n    from Crypto.PublicKey import RSA as K\nexcept ImportError:\n    from Crypto.PublicKey import DSA as K\nK.generate(2048)\n", []string{"5 RSA 2048 key_generation unknown", "5 DSA 2048 key_generation unknown"}},
		{"a mark before the first word", "\ufeff" + from + "rsa\nrsa.generate_private_key(65537, 2048)\n", []string{"2 RSA 2048 key_generation at_risk"}},
		{"a long comment", from + "rsa\nkey = rsa.generate_private_key(\n  # " + strings.Repeat("why ", 600) + "\n  65537, 2048)\nhashlib.new( # " + strings.Repeat("why ", 600) + "\n 'md5')\n", []string{"2 RSA 2048 key_generation at_risk", "5 MD5 unknown unknown"}},
		{"other libraries", "import rsa, ecdsa, paramiko\nfrom Crypto.Signature import pkcs1_15, PKCS1_v1_5 as old, pss\nfrom Crypto.Cipher import PKCS1_OAEP\nrsa.newkeys(1024)\necdsa.SigningKey.generate(curve=ecdsa.NIST256p)\nparamiko.RSAKey.generate(bits=3072)\npkcs1_15.new(k); old.new(k); pss.new(k)\nPKCS1_OAEP.new(k)\n",
			[]string{"4 RSA 1024 key_generation at_risk", "5 ECC P-256 key_generation at_risk", "6 RSA 3072 key_generation at_risk", "7 RSA signature at_risk", "7 RSA signature at_risk", "7 RSA signature at_risk", "8 RSA unknown at_risk"}},
		{"curve names", "from Crypto.PublicKey import ECC\nECC.generate(curve='NIST P-256'); ECC.generate(curve='p384'); ECC.generate(curve='Ed25519')\n", []string{"2 ECC P-256 key_generation at_risk", "2 ECC P-384 key_generation at_risk", "2 ECC ed25519 key_generation at_risk"}},
		{"hashes stay unknown", "import hashlib as h, hashlib\nh.md5(x)\nhashlib.md5(x)\nhashlib.new('sha1')\nhashlib.new(name)\n", []string{"2 MD5 unknown unknown", "3 MD5 unknown unknown", "4 SHA-1 unknown unknown", "5 hash unknown"}},
	})
}

func TestJavaImportedLibraries(t *testing.T) {
	checkBound(t, "Input.java", []boundCase{
		{"RSA", "import java.security.KeyPairGenerator;\nclass A { void k() throws Exception {\n KeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\");\n g.initialize(2048); } }\n", []string{"3 RSA 2048 key_generation at_risk"}},
		{"all of java.security", "package a;\nimport java.security.*;\nclass A { Object a = KeyPairGenerator.getInstance(\"EC\", \"BC\");\n Object b = Signature.getInstance(\"SHA256withECDSA\"); }\n", []string{"3 ECC key_generation at_risk", "4 ECC signature at_risk"}},
		{"full name", "class A { Object a = java.security.KeyPairGenerator.getInstance(\"Ed25519\"); }\n", []string{"1 Ed25519 key_generation at_risk"}},
		{"old hash in a signature", "import java.security.Signature;\nclass A { Object a = Signature.getInstance(\"SHA1withRSA\");\n Object b = Signature.getInstance(\"SHA256withRSA/PSS\"); }\n", []string{"2 RSA signature at_risk", "2 SHA-1 signature at_risk", "3 RSA signature at_risk"}},
		{"agreement", "import javax.crypto.KeyAgreement;\nclass A { Object a = KeyAgreement.getInstance(\"ECDH\");\n Object b = KeyAgreement.getInstance(\"X25519\"); }\n", []string{"2 ECC key_establishment at_risk", "3 X25519 key_establishment at_risk"}},
		{"encryption", "import javax.crypto.Cipher;\nclass A { Object a = Cipher.getInstance(\"RSA/ECB/OAEPWithSHA-256AndMGF1Padding\");\n Object b = Cipher.getInstance(\"AES/GCM/NoPadding\"); }\n", []string{"2 RSA unknown at_risk", "3 AES encryption unknown"}},
		{"a constant", "import java.security.KeyPairGenerator;\nclass A {\n private static final String KIND = \"RSA\";\n Object a = KeyPairGenerator.getInstance(KIND); }\n", []string{"4 RSA key_generation at_risk"}},
		{"a constant further down", "import java.security.KeyPairGenerator;\nclass A {\n Object a = KeyPairGenerator.getInstance(KIND);\n public final static String KIND = \"EC\"; }\n", []string{"3 ECC key_generation at_risk"}},
		{"spread over lines", "import java.security.KeyPairGenerator;\nclass A { Object a = KeyPairGenerator\n  .getInstance( /* kind */\n    \"RSA\"); }\n", []string{"2 RSA key_generation at_risk"}},

		{"names without rest", "import java.security.*;\nclass A { Object a = Signature.getInstance(\"RSASSA-PSS\"); Object b = Signature.getInstance(\"SHA256withDSA\"); Object c = Signature.getInstance(\"MD5andSHA1withRSA\"); }\n", []string{"2 RSA signature at_risk", "2 DSA signature at_risk", "2 RSA signature at_risk", "2 MD5 signature at_risk", "2 SHA-1 signature at_risk"}},
		{"RSA and more", "import java.security.*; import javax.crypto.Cipher;\nclass A { Object a = KeyPairGenerator.getInstance(\"RSA\" + x);\n Object b = Cipher.getInstance(\"RSA/ECB/\" + x); Object c = Signature.getInstance(\"SHA256withRSA\" + x); }\n", []string{"2 RSA key_generation unknown", "3 RSA unknown at_risk", "3 SHA-256 signature unknown"}},
		{"a long comment", "import java.security.*;\nclass A { Object a = KeyPairGenerator.getInstance(/* " + strings.Repeat("why ", 600) + " */ \"RSA\"); }\n", []string{"2 RSA key_generation at_risk"}},
		{"a variable and other uses of its name", "import java.security.*;\nclass Keys {\n KeyPair rsa() { final String algorithm = \"RSA\"; return KeyPairGenerator.getInstance(algorithm).generateKeyPair(); }\n KeyPair make(String algorithm) { return KeyPairGenerator.getInstance(algorithm).generateKeyPair(); }\n}\n", []string{"3 RSA key_generation at_risk", "4 key_generation unknown"}},
		{"a constant and a parameter", "import java.security.*;\nclass Keys {\n KeyPair make(String kind) { return KeyPairGenerator.getInstance(kind).generateKeyPair(); }\n static final String kind = \"RSA\";\n Object a = KeyPairGenerator.getInstance(kind); }\n", []string{"3 key_generation unknown", "5 RSA key_generation at_risk"}},
		{"a constant and a loop", "import java.security.*;\nclass Keys { static final String kind = \"RSA\";\n void a() { for (String kind : kinds) KeyPairGenerator.getInstance(kind); } }\n", []string{"3 key_generation unknown"}},
		{"a constant and an arrow", "import java.security.*;\nclass Keys { static final String kind = \"RSA\";\n void a() { kinds.forEach(kind -> KeyPairGenerator.getInstance(kind)); } }\n", []string{"3 key_generation unknown"}},
		{"a constant and other variables", "import java.security.*;\nclass Keys { static final String K = \"RSA\";\n void a() { String a = \"x\", K = \"EC\"; KeyPairGenerator.getInstance(K); } }\n", []string{"3 ECC key_generation at_risk"}},
		{"a constant used as a value", "import java.security.*;\nclass Keys { public static final String K = \"RSA\";\n Object a = f(() -> K); int b = c > K.length() ? 1 : g(K);\n String d(Kind k) { return switch (k) { case A -> K; case B -> KeyPairGenerator.getInstance(K).x(); }; } }\n", []string{"4 RSA key_generation at_risk"}},
		{"a constant of each class", "import java.security.KeyPairGenerator;\nclass A { static final String K = \"RSA\"; }\nclass B { static final String K = \"EC\"; Object a = KeyPairGenerator.getInstance(K); }\n", []string{"3 ECC key_generation at_risk"}},
		{"a method that is not known", "import java.security.KeyPairGenerator;\nclass A { Object k(String kind) { return KeyPairGenerator.getInstance(kind); }\n Object a = KeyPairGenerator.getInstance(\"R\" + \"SA\"); }\n", []string{"2 key_generation unknown", "3 key_generation unknown"}},
		{"new methods", "import java.security.*;\nclass A { Object a = KeyPairGenerator.getInstance(\"ML-KEM\"); Object b = Signature.getInstance(\"ML-DSA\"); }\n", []string{"2 ML-KEM key_generation unknown", "2 ML-DSA signature unknown"}},
		{"no import", "class A { Object a = KeyPairGenerator.getInstance(\"RSA\"); }\n", []string{"1 RSA unknown unknown"}},
		{"another class", "import com.company.KeyPairGenerator;\nclass A { Object a = KeyPairGenerator.getInstance(\"RSA\"); }\n", []string{"2 RSA unknown unknown"}},
		{"its own class", "import java.security.*;\nclass KeyPairGenerator {}\nclass A { Object a = KeyPairGenerator.getInstance(\"RSA\"); }\n", []string{"3 RSA key_generation unknown"}},
		{"a class of another package first", "import java.security.*; import com.company.KeyPairGenerator;\nclass A { Object a = KeyPairGenerator.getInstance(\"RSA\"); }\n", []string{"2 RSA key_generation unknown"}},
		{"comment and text", "import java.security.*;\nclass A { // KeyPairGenerator.getInstance(\"RSA\");\n String a = \"KeyPairGenerator.getInstance(\\\"RSA\\\")\"; }\n", nil},
		{"hashes stay unknown", "import java.security.*;\nclass A { Object a = MessageDigest.getInstance(\"MD5\"); }\n", []string{"2 MD5 unknown unknown"}},
	})
}

func TestTypeScriptImportedLibraries(t *testing.T) {
	cases := []boundCase{
		{"named import", "import { generateKeyPairSync } from \"crypto\";\nconst k = generateKeyPairSync(\"rsa\", { modulusLength: 2048 });\n", []string{"2 RSA 2048 key_generation at_risk"}},
		{"renamed import", "import { createSign as sign, type KeyObject, createHash } from 'node:crypto'\nsign('RSA-SHA256').update(x)\n", []string{"2 RSA signature at_risk"}},
		{"whole module", "import * as c from 'node:crypto';\nc.generateKeyPair('ec', { namedCurve: 'P-256' }, (e: Error | null) => {});\n", []string{"2 ECC P-256 key_generation at_risk"}},
		{"default and named", "import crypto, { createECDH } from 'crypto';\ncreateECDH('secp384r1');\ncrypto.generateKeyPairSync('ed25519');\n", []string{"2 ECC P-384 key_establishment at_risk", "3 ECC ed25519 key_generation at_risk"}},
		{"import with require", "import crypto = require('crypto');\ncrypto.generateKeyPairSync('rsa', { publicKeyEncoding: { type: 'spki', format: 'pem' }, modulusLength: 4096 });\n", []string{"2 RSA 4096 key_generation at_risk"}},
		{"require", "const { generateKeyPairSync: make } = require('crypto');\nmake('rsa-pss', { modulusLength: BITS });\n", []string{"2 RSA rsa-pss key_generation at_risk"}},
		{"typed code around it", "import { generateKeyPairSync } from 'crypto';\nexport class Keys<T extends object> {\n  private make(size: number): string {\n    const { privateKey } = generateKeyPairSync('rsa', { modulusLength: size, ...rest }); return `${privateKey}`;\n  }\n}\n", []string{"4 RSA key_generation at_risk"}},
		{"old hash in a signature", "import * as crypto from 'crypto';\ncrypto.createVerify('RSA-SHA1');\ncrypto.createHmac('sha1', key);\n", []string{"2 RSA signature at_risk", "2 SHA-1 signature at_risk", "3 SHA-1 mac at_risk"}},
		{"a type on the value", "import crypto from 'crypto';\ncrypto.generateKeyPairSync('rsa' as const, { modulusLength: 2048 });\n", []string{"2 RSA 2048 key_generation at_risk"}},
		{"optional call", "import crypto from 'crypto';\ncrypto?.generateKeyPairSync('rsa');\n", []string{"2 RSA key_generation at_risk"}},

		{"a method that is not known", "import { generateKeyPairSync } from 'crypto';\ngenerateKeyPairSync(kind);\ngenerateKeyPairSync('r' + 'sa');\ngenerateKeyPairSync();\n", []string{"2 unknown unknown", "3 unknown unknown", "4 unknown unknown"}},
		{"no import", "crypto.generateKeyPairSync('rsa');\ngenerateKeyPairSync('rsa');\n", []string{"1 RSA unknown unknown"}},
		{"another module", "import crypto, { generateKeyPairSync } from './crypto';\ncrypto.generateKeyPairSync('rsa');\ngenerateKeyPairSync('rsa');\n", []string{"2 RSA unknown unknown"}},
		{"only a type", "import type crypto from 'crypto';\ncrypto.generateKeyPairSync('rsa');\n", []string{"2 RSA unknown unknown"}},
		{"name used again", "import crypto from 'crypto';\nfunction f(crypto: Fake) { crypto.generateKeyPairSync('rsa'); }\n", []string{"2 RSA key_generation unknown"}},
		{"name used again, in an object", "import crypto from 'crypto';\nfunction f({ crypto }: Deps) { crypto.generateKeyPairSync('rsa'); }\n", []string{"2 RSA key_generation unknown"}},
		{"name used again, an arrow", "import crypto from 'crypto';\nconst f = crypto => crypto.generateKeyPairSync('rsa');\n", []string{"2 RSA key_generation unknown"}},
		{"name used again, an arrow with brackets", "import crypto from 'crypto';\nconst f = (crypto) => crypto.generateKeyPairSync('rsa');\n", []string{"2 RSA key_generation unknown"}},
		{"name used again, an arrow with two", "import crypto from 'crypto';\nconst f = (i, crypto) => crypto.generateKeyPairSync('rsa');\n", []string{"2 RSA key_generation unknown"}},
		{"name used again, without a type", "import crypto from 'crypto';\nfunction f(a, crypto) { crypto.generateKeyPairSync('rsa'); }\n", []string{"2 RSA key_generation unknown"}},
		{"name used again, may be missing", "import crypto from 'crypto';\nfunction f(crypto?: Fake) { crypto.generateKeyPairSync('rsa'); }\n", []string{"2 RSA key_generation unknown"}},
		{"name used again, with a default", "import crypto from 'crypto';\nfunction f(a = [1], crypto = fake) { crypto.generateKeyPairSync('rsa'); }\n", []string{"2 RSA key_generation unknown"}},
		{"name used again, part of the class", "import crypto from 'crypto';\nclass A { constructor(private readonly crypto: X) { crypto.generateKeyPairSync('rsa'); } }\n", []string{"2 RSA key_generation unknown"}},
		{"name used again, taken out of an object", "import crypto from 'crypto';\nlet { crypto } = deps; crypto.generateKeyPairSync('rsa');\n", []string{"2 RSA key_generation unknown"}},
		{"name used again, taken out with others", "import crypto from 'crypto';\nconst { a = 1, b: { crypto } } = deps; crypto.generateKeyPairSync('rsa');\n", []string{"2 RSA key_generation unknown"}},
		{"name used again, the second of two", "import crypto from 'crypto';\nconst a = 1, crypto = 2; crypto.generateKeyPairSync('rsa');\n", []string{"2 RSA key_generation unknown"}},
		{"name used again, in a loop", "import crypto from 'crypto';\nfor (const { crypto } of all) crypto.generateKeyPairSync('rsa');\n", []string{"2 RSA key_generation unknown"}},
		{"name used again, an error", "import crypto from 'crypto';\ntry { a() } catch (crypto) { crypto.generateKeyPairSync('rsa'); }\n", []string{"2 RSA key_generation unknown"}},
		{"name used again, with a type", "import crypto from 'crypto';\nconst a = 1, crypto: Fake = fake(); crypto.generateKeyPairSync('rsa');\n", []string{"2 RSA key_generation unknown"}},
		{"name used again, under a new name", "import crypto from 'crypto';\nconst { node: crypto } = deps; crypto.generateKeyPairSync('rsa');\n", []string{"2 RSA key_generation unknown"}},
		{"name used again, in a function in a value", "import crypto from 'crypto';\nconst f = use((crypto) => crypto.generateKeyPairSync('rsa'));\n", []string{"2 RSA key_generation unknown"}},
		{"a function used again", "import { generateKeyPairSync } from 'crypto';\nfunction make({ generateKeyPairSync }: Deps) { generateKeyPairSync('rsa'); }\n", []string{"2 RSA key_generation unknown"}},
		{"used as a value", "import crypto, { generateKeyPairSync } from 'crypto';\nconst all = [crypto], deps = { fs, crypto: crypto }; use(crypto); if (crypto) { on(); }\nconst make = promisify(generateKeyPairSync);\nexport { crypto };\ncrypto.createSign('RSA-SHA256'); crypto.createECDH('prime256v1'); generateKeyPairSync('rsa');\n", []string{"5 RSA signature at_risk", "5 ECC P-256 key_establishment at_risk", "5 RSA key_generation at_risk"}},
		{"in choices, types and first values", "import crypto, { createHash, generateKeyPair } from 'crypto';\nconst a = ok ? load(crypto) : null, b = x ? promisify(generateKeyPair) : y;\nfunction make(size = 2048, lib = crypto) {}\nfunction kind(lib: typeof crypto, o: { crypto: X }) {}\nclass A { private crypto = crypto; constructor(private readonly hash = createHash) {} }\nconst { lib = crypto } = opts, { crypto: other } = deps;\ncrypto.generateKeyPairSync('rsa');\n", []string{"7 RSA key_generation at_risk"}},
		{"taken out of the module", "import * as crypto from 'crypto';\nconst { generateKeyPairSync, createSign: sign } = crypto;\ngenerateKeyPairSync('rsa'); sign('RSA-SHA256');\n", []string{"3 RSA key_generation at_risk", "3 RSA signature at_risk"}},
		{"no calls but declarations", "import { createHash, generateKeyPairSync } from 'crypto';\ninterface H { createHash(data: string): string; generateKeyPairSync(kind?: string): void }\nabstract class A { abstract createHash(): string;\n  createHash(data) { return 1; }\n  createHash({ a, b }: Opts): string {}\n  createHash(...a: string[]): string {}\n  createHash(@Body() a: string) {}\n  createHash(a): string {} }\n", nil},
		{"a choice as a value", "import { generateKeyPairSync } from 'crypto';\ngenerateKeyPairSync(on ? 'rsa' : 'ec');\nconst k = on ? generateKeyPairSync(kind) : null;\n", []string{"2 RSA key_generation at_risk", "2 ECC key_generation at_risk", "3 unknown unknown"}},
		{"a call in a choice", "import { generateKeyPairSync } from 'crypto';\nconst k = on ? generateKeyPairSync('rsa') : null;\n", []string{"2 RSA key_generation at_risk"}},
		{"a type without a line end", "import { generateKeyPairSync } from 'crypto'\nconst o = { modulusLength: 2048 } as const\ngenerateKeyPairSync('rsa', o)\n", []string{"3 RSA key_generation at_risk"}},
		{"RSA and more", "import crypto from 'crypto';\ncrypto.generateKeyPairSync('rsa' + x);\ncrypto.createHash('md5' + x);\n", []string{"2 RSA unknown unknown", "3 MD5 unknown unknown"}},
		{"a long comment", "import crypto from 'crypto';\ncrypto.createHash(/* " + strings.Repeat("why ", 600) + " */ 'md5');\n", []string{"2 MD5 unknown unknown"}},
		{"other ways to say crypto", "this.$crypto.createHash('md5');\nthis.state\n  .crypto.createHash('sha1');\n", []string{"1 MD5 unknown unknown", "3 SHA-1 unknown unknown"}},
		{"a named hash", "import { createHash } from 'node:crypto';\ncreateHash('md5'); createHash('sha256'); createHash(kind);\n", []string{"2 MD5 unknown unknown", "2 unknown unknown", "2 SHA-256 hash unknown"}},
		{"comment and text", "import { generateKeyPairSync } from 'crypto';\n// generateKeyPairSync('rsa')\nconst a = \"generateKeyPairSync('rsa')\", b = `generateKeyPairSync('rsa')`;\n", nil},
		{"import in text", "const a = `import { generateKeyPairSync } from 'crypto'`;\ngenerateKeyPairSync('rsa');\n", nil},
		{"hashes stay unknown", "import crypto from 'crypto';\ncrypto.createHash('md5');\n", []string{"2 MD5 unknown unknown"}},
	}
	checkBound(t, "input.ts", cases)
	var plain []boundCase // The same without types.
	for _, tc := range cases {
		if !strings.Contains(tc.source, ": ") && !strings.Contains(tc.source, " as ") {
			plain = append(plain, tc)
		}
	}
	checkBound(t, "input.jsx", plain)
	checkBound(t, "input.tsx", append(cases, boundCase{"beside a page", "import { generateKeyPairSync } from 'crypto';\nconst page = <main>It's a <b>generateKeyPairSync('rsa')</b></main>;\ngenerateKeyPairSync('rsa');\n", []string{"3 RSA key_generation at_risk"}}))
}

func TestGoImportedLibraries(t *testing.T) {
	file := func(imports, body string) string {
		return "package a\nimport (" + imports + ")\nfunc f() {\n" + body + "\n}\n"
	}
	checkBound(t, "input.go", []boundCase{
		{"RSA", file(`"crypto/rand"; "crypto/rsa"`, "rsa.GenerateKey(rand.Reader, 2048)"), []string{"4 RSA 2048 key_generation at_risk"}},
		{"renamed", file(`r "crypto/rsa"`, "r.SignPSS(nil, key, h, d, nil); r.EncryptOAEP(h, nil, pub, m, nil)"), []string{"4 RSA signature at_risk", "4 RSA unknown at_risk"}},
		{"curve", file(`"crypto/ecdsa"; "crypto/elliptic"`, "ecdsa.GenerateKey(elliptic.P384(), nil)"), []string{"4 ECC P-384 key_generation at_risk"}},
		{"Ed25519 and DSA", file(`"crypto/ed25519"; "crypto/dsa"`, "ed25519.Sign(key, m); dsa.GenerateKey(k, nil)"), []string{"4 Ed25519 signature at_risk", "4 DSA key_generation at_risk"}},
		{"agreement", file(`"crypto/ecdh"`, "ecdh.X25519().GenerateKey(nil); ecdh.P256()"), []string{"4 X25519 key_establishment at_risk", "4 ECC P-256 key_establishment at_risk"}},
		{"together with ML-KEM", file(`"crypto/ecdh"; "crypto/mlkem"; "crypto/rsa"`, "ecdh.X25519(); mlkem.GenerateKey768(); rsa.GenerateKey(nil, size)"), []string{"4 X25519 key_establishment unknown", "4 ML-KEM 768 key_generation unknown", "4 RSA key_generation at_risk"}},
		{"not a method", file(`"crypto/rsa"; "crypto/tls"; "crypto/sha256"`, "rsa.Other(); tls.Dial(n, a, c); sha256.New()"), []string{"4 RSA unknown unknown", "4 TLS unknown unknown", "4 SHA-256 hash unknown"}},
		{"another package", file(`"company/crypto/rsa"`, "rsa.GenerateKey(nil, 2048)"), nil},
		{"name used again", file(`"crypto/rsa"`, "rsa := fake(); rsa.GenerateKey(nil, 2048)"), []string{"4 RSA 2048 key_generation unknown"}},
		{"a parameter", "package a\nimport \"crypto/rsa\"\nfunc f(rsa fake) { rsa.GenerateKey(nil, 2048) }\n", []string{"3 RSA 2048 key_generation unknown"}},
		{"a loop, a variable and a method", "package a\nimport \"crypto/ecdh\"\nimport \"crypto/rsa\"\nimport e \"crypto/ed25519\"\nfunc f() { for _, rsa := range fakes { rsa.GenerateKey(nil, 2048) } }\nfunc (ecdh fake) g() { ecdh.X25519() }\nvar e = fake{}\nvar k = e.Sign(a, b)\n",
			[]string{"5 RSA 2048 key_generation unknown", "6 X25519 key_establishment unknown", "8 Ed25519 signature unknown"}},
		{"curve25519", file(`"golang.org/x/crypto/curve25519"`, "curve25519.ScalarBaseMult(a, b); curve25519.X25519(a, b)"), []string{"4 X25519 key_establishment at_risk", "4 X25519 key_establishment at_risk"}},
		{"comment and text", file(`"crypto/rsa"`, "// rsa.GenerateKey(nil, 2048)\n_ = `rsa.GenerateKey(nil, 2048)`"), nil},
	})
}

// A .js file that the JavaScript reader cannot parse gives the same cues as before.
func TestJavaScriptFallbackStaysACue(t *testing.T) {
	source := "import { generateKeyPairSync } from 'crypto';\nimport crypto from 'crypto';\nlet broken = 'x\ngenerateKeyPairSync('rsa');\ncrypto.generateKeyPairSync('rsa');\n"
	items, _, gap := scanJavaScript([]byte(source), 10)
	if gap != jsSyntaxGap || len(items) != 1 || items[0].Result != engine.Unknown || items[0].Line != 5 {
		t.Fatalf("a file with broken syntax: %+v, %q", items, gap)
	}
	source = "const page = <main>x</main>;\ncrypto?.createHash('sha1');\nthis.$crypto.createHash('md5');\nthis.state\n  .crypto.createHash('md5');\n"
	items, _, gap = scanJavaScript([]byte(source), 10)
	if gap != jsSyntaxGap || len(items) != 2 || items[0].Line != 3 || items[1].Line != 5 || items[1].Reason != sourceCue("", "", 0).Reason {
		t.Fatalf("a file with a page: %+v, %q", items, gap)
	}
}

// Sources made to be slow: many calls inside calls, long names, open brackets
// and imports that never end.
func numbered(part string, times int) string {
	var all strings.Builder
	for i := range times {
		fmt.Fprintf(&all, part, i)
	}
	return all.String()
}

func TestBoundSourceStaysQuick(t *testing.T) {
	const size = 2_000_000
	fill := func(part string) string { return strings.Repeat(part, size/len(part)) }
	const python = "from cryptography.hazmat.primitives.asymmetric import rsa\n"
	for name, sample := range map[string][2]string{
		"calls in calls":           {"a.py", python + fill("rsa.generate_private_key(")},
		"curves in calls":          {"a.py", python + fill("rsa.generate_private_key([{(")},
		"one long name":            {"a.py", python + "x = rsa" + fill(".generate_private_key") + "("},
		"many names":               {"a.py", fill("import a.b.c as d, e\n")},
		"import without end":       {"a.py", "from a import (" + fill("b as c, ")},
		"same name again":          {"a.py", fill("from a import rsa\n")},
		"open strings":             {"a.py", python + fill("rsa.generate_private_key('''")},
		"blank space":              {"a.py", python + "rsa." + fill(" ") + "generate_private_key(1, 2)"},
		"TypeScript calls":         {"a.ts", "import c from 'crypto';" + fill("c.generateKeyPairSync('rsa',{")},
		"TypeScript constant":      {"a.ts", fill("const {a, ")},
		"TypeScript import":        {"a.ts", fill("import {a as b, ")},
		"Java constants":           {"A.java", "import java.security.*;" + fill("final String A = \"x\"; KeyPairGenerator.getInstance(A);")},
		"Java imports, many calls": {"A.java", strings.Repeat("import a.*;", size/22) + strings.Repeat("A.getInstance(\"x\");", size/40)},
		"many modules":             {"a.ts", numbered("import x from 'a%d';", size/22)},
		"many Python modules":      {"a.py", numbered("from a%d import x\n", size/36) + strings.Repeat("x()\n", size/8)},
		"short calls":              {"a.py", "import a\n" + fill("a(")},
		"short library calls":      {"a.py", "from Crypto.PublicKey import RSA as a\n" + fill("a(")},
		"calls of no use":          {"a.py", "from Crypto.PublicKey import RSA as a\n" + fill("a.generate_private_key(")},
		"hash calls in calls":      {"a.py", fill("hashlib.new(")},
		"Java calls in calls":      {"A.java", fill("MessageDigest.getInstance(")},
		"a comment after calls":    {"a.py", python + strings.Repeat(strings.Repeat("hashlib.new(", 60)+"\n"+strings.Repeat("# note\n", 2000), size/15000)},
		"brackets":                 {"a.ts", "import crypto from 'crypto';" + fill("({[crypto,")},
		"brackets that close":      {"a.ts", "import crypto from 'crypto';" + strings.Repeat("{crypto,", size/18) + strings.Repeat("}", size/18)},
		"Java words":               {"A.java", "import java.security.*; class A { " + fill("static ") + " final String A = \"RSA\"; }"},
		"more Java words":          {"A.java", fill("private static final ")},
		"a call in a value":        {"a.ts", "import { createSign as a } from 'crypto';" + fill("a('x',")},
		"choices":                  {"a.ts", "import crypto from 'crypto';" + fill("a ? (crypto) : ")},
		"many constants":           {"A.java", numbered("static final String A%d = \"RSA\";", size/34)},
		"Java imports":             {"A.java", fill("import a.*;") + "class A { Object a = KeyPairGenerator.getInstance(\"RSA\"); }"},
		"C# usings":                {"A.cs", fill("using a.b;") + "class A { object a = RSA.Create(); }"},
		"C# aliases":               {"A.cs", numbered("using A%d = B.C;", size/16) + strings.Repeat("A1.Create();", size/12)},
		"C# usings without end":    {"A.cs", fill("using a.b.c.d ")},
		"C# calls in calls":        {"A.cs", "using System.Security.Cryptography;" + fill("RSA.Create(")},
		"C# classes in calls":      {"A.cs", "using System.Security.Cryptography;" + fill("new RSACng(")},
		"C# verbatim strings":      {"A.cs", fill("@\"a\"\"b\" ")},
		"C# raw strings":           {"A.cs", "string a = \"\"\"\"" + fill("\"\"\" ")},
		"C# open raw strings":      {"A.cs", fill("\"\"\"\n")},
		"C# directives":            {"A.cs", fill("#if A\n") + fill(" #")},
		"Rust uses":                {"a.rs", fill("use a::b;") + "fn f() { let a = Rsa::generate(2048); }"},
		"Rust use trees":           {"a.rs", fill("use a::{b, c::{d as e, self}};")},
		"Rust open use trees":      {"a.rs", fill("use a::{b, ") + fill("use a::{")},
		"Rust aliases":             {"a.rs", numbered("use openssl::rsa::Rsa as R%d;", size/32) + strings.Repeat("R1::generate(1);", size/16)},
		"Rust long paths":          {"a.rs", fill("a::") + "b(" + fill("c::d::")},
		"Rust open generics":       {"a.rs", "use hmac::Hmac;" + fill("Hmac::<A::<B, ")},
		"Rust open type aliases":   {"a.rs", fill("type A = Hmac<B<")},
		"Rust calls in calls":      {"a.rs", "use openssl::rsa::Rsa;" + fill("Rsa::generate(")},
		"Rust raw strings":         {"a.rs", fill("r#\"a\"# ") + fill("r##\"\"#")},
		"Rust hashes":              {"a.rs", fill(strings.Repeat("#", 300) + "\"")},
		"Rust characters":          {"a.rs", fill("'a '\\ '\\u{1 ")},
		"Rust nested comments":     {"a.rs", fill("/*") + fill("*/")},
		"C calls in calls":         {"a.c", "#include <openssl/rsa.h>\n" + fill("RSA_sign(")},
		"C calls with places":      {"a.c", "#include <openssl/evp.h>\n" + fill("EVP_MD_fetch(a,")},
		"C short calls in calls":   {"a.c", "#include <openssl/hmac.h>\n" + fill("HMAC(")},
		"C late places":            {"a.c", "#include <openssl/hmac.h>\n" + fill("HMAC_Init(")},
		"C includes":               {"a.c", fill("#include <openssl/rsa.h>\n")},
		"C open includes":          {"a.c", fill("#include <")},
		"C one long include":       {"a.c", "#include <openssl/" + fill("a") + ">\n"},
		"C defines":                {"a.c", fill("#define RSA_sign \\\n")},
		"C one long define":        {"a.c", "#define A " + fill("a \\\n\"b\" 'c' ")},
		"C open conditions":        {"a.c", fill("#if 0\n")},
		"C closed conditions":      {"a.c", fill("#if 0\n#endif\n")},
		"C conditions with text":   {"a.c", fill("#if 0\n\"a\n#else\n'")},
		"C raw strings":            {"a.cc", fill("R\"abcdefgh(") + fill(")abcdefgi\"")},
		"C closed raw strings":     {"a.cc", fill("u8R\"a(b)a\" ")},
		"C joined lines":           {"a.c", "//" + fill("\\\n") + fill("\"\\\n")},
		"C numbers":                {"a.c", fill("1'2'3") + " " + fill("1'")},
		"C declarations":           {"a.c", "#include <openssl/rsa.h>\n" + fill("int RSA_sign(int a);")},
		"C names":                  {"a.cc", fill("a::b::") + "c();" + fill("::")},
		"C blanks before signs":    {"a.c", fill("                    #\n")},
		"PHP pages":                {"a.php", fill("<?php a(); ?> b ")},
		"PHP page without code":    {"a.php", fill("<?ph ")},
		"PHP long texts":           {"a.php", "<?php " + fill("<<<A\nb\nA;\n")},
		"PHP open long texts":      {"a.php", "<?php " + fill("<<<A ") + "\n" + fill("<<<AB\nA ")},
		"PHP one long text name":   {"a.php", "<?php " + fill("<<<") + fill("A") + "\n" + fill("A\n")},
		"PHP uses":                 {"a.php", "<?php " + numbered("use phpseclib3\\A%d;", size/24) + strings.Repeat("A1::createKey();", size/32)},
		"PHP open uses":            {"a.php", "<?php " + fill("use a\\{b, ")},
		"PHP one long use":         {"a.php", "<?php use phpseclib3" + fill("\\a") + "\\{" + fill("b,") + "};"},
		"PHP calls in calls":       {"a.php", "<?php " + fill("openssl_sign(")},
		"PHP hashes in hashes":     {"a.php", "<?php " + fill("hash(")},
		"PHP late places":          {"a.php", "<?php use Firebase\\JWT\\JWT; " + fill("JWT::encode(")},
		"PHP closed late places":   {"a.php", "<?php use Firebase\\JWT\\JWT; " + fill("JWT::encode(") + fill(")")},
		"C closed late places":     {"a.c", "#include <openssl/hmac.h>\n" + fill("HMAC_Init(") + fill(")")},
		"PHP options":              {"a.php", "<?php " + fill("openssl_pkey_new(['a'=>[")},
		"PHP short calls":          {"a.php", "<?php " + fill("md5(")},
		"PHP classes":              {"a.php", "<?php " + fill("class A{") + fill("}")},
		"PHP namespaces":           {"a.php", "<?php " + fill("namespace a;use phpseclib3\\Crypt\\RSA;")},
		"Solidity nested calls":    {"a.sol", "import \"a/ECDSA.sol\"; using ECDSA for bytes32; " + fill("ecrecover(") + fill("h.recover(")},
		"Solidity assembly":        {"a.sol", "assembly { " + fill("staticcall(gas(), 1, ")},
		"Solidity blocks":          {"a.sol", fill("assembly {") + fill("}")},
		"Solidity contracts":       {"a.sol", numbered("contract A%d is ERC20Permit(1), ERC20Votes {}\n", size/48)},
		"Solidity own libraries":   {"a.sol", fill("library ECDSA { function recover() { ECDSA.recover(h); } }\n")},
		"Solidity using for":       {"a.sol", numbered("using A%d.ECDSA for bytes32;", size/64) + fill("h.recover(s);")},
		"Solidity constants":       {"a.sol", fill("constant ") + numbered("constant A%d = 1;", size/32) + fill("address(A1).call(")},
		"Solidity open imports":    {"a.sol", fill("import {a, b as c, ")},
		"PHP joined texts":         {"a.php", "<?php " + fill("'a'.\"b\".")},
	} {
		t.Run(name, func(t *testing.T) {
			folder := t.TempDir()
			if err := os.WriteFile(filepath.Join(folder, sample[0]), []byte(sample[1]), 0600); err != nil {
				t.Fatal(err)
			}
			quick(t, func() {
				run := engine.NewRun("code", "synthetic", "test")
				if err := Scan(context.Background(), folder, Defaults(), run); err != nil {
					t.Fatal(err)
				}
			})
		})
	}
}

func FuzzBoundSource(f *testing.F) {
	for _, seed := range []string{
		"from a import (b as c,\n d)\nc.generate(1, x='y', *z)", "import a.b as c; c.d(e.f(), [1, 2], {'a': 1})",
		"import {a as b, type c} from 'crypto'; b('rsa', {modulusLength: 1, ...x})", "const {a: b} = require('crypto'); b?.c('rsa' as any)",
		"const a = await import('jose'), { b: c } = crypto; const d = util.promisify(crypto.scrypt); d(1); require('md5')(a); require('a').b.c(", "context = ssl.SSLContext()\nself.context.wrap_socket(s, **a)\nself.set_secure_cookie('a', b, version=1)",
		"import java.security.*; final String A = \"RSA\"; KeyPairGenerator.getInstance(A)", "x = '''\nrsa.generate_private_key(", "\\\n\\", "a?.?.b(",
		"using System.Security.Cryptography;\n#if A\nvar a = @\"x\"\"\"; var b = \"\"\"\n\"\"\"; RSA.Create(2048);", "using K = System.Security.Cryptography.RSA; K.Create(x)",
		"use ring::{signature::{self, KeyPair as _}};\n/* /* */ */ let a: &'a str = r#\"\"#; signature::EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)",
		"#include <openssl/rsa.h>\n#if 0\n'\n#endif\n#define A \\\n1\nint f() { return ::RSA_sign(NID_sha1, R\"x(\n)x\", 1'0, L\"RSA\", f(a)); }",
		"#include <botan/rsa.h>\n#include <cryptopp/rsa.h>\nusing namespace CryptoPP; namespace B = Botan; using T = RSASS<PSS, SHA256>; T::Signer s(k); auto k = std::make_unique<B::RSA_PrivateKey>(*rng, 2048); CBC_Mode<AES>::Encryption e{k, 16, iv}; B::PK_Signer(k, rng, \"PSS(SHA-256)\");",
		"#include <pkcs11.h>\n#include <gcrypt.h>\nint f() { CK_MECHANISM m = {CKM_RSA_PKCS, 0, 0}; m.mechanism = x ? CKM_ECDSA : y; p11->C_SignInit(s, &m, k); gcry_sexp_build(&p, 0, \"(genkey (rsa (nbits \" \"4:2048)))\"); crypto_alloc_skcipher(\"cbc(aes)\", 0, 0); }",
		"a <?php use function a\\{b, c as d}; use phpseclib3\\Crypt\\RSA; new \\A(<<<'B'\n x\n B, c: 1); RSA::createKey(1) ?> b <?= openssl_pkey_new(['a' => [1], 'b' => \\C]);",
		"import {ECDSA as E} from \"a/ECDSA.sol\"; library P256 { using E for *; } contract A is ERC20Permit(1), B { uint constant X = address(1); assembly (\"a\") { staticcall(gas(), X, 1) } h.recover(s); address(6).call(x) }",
		"type H = Hmac<Sha1>; Hmac::<md5::Md5>::new_from_slice(k); RsaPrivateKey::new(&mut rng, 2048usize); b'\\''",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, source string) {
		lines := 1 + strings.Count(source, "\n") + strings.Count(source, "\r")
		for _, language := range []string{"python", "java", "typescript", "javascript", "csharp", "rust", "c", "php", "solidity"} {
			items, _, gap := boundedSource(context.Background(), language)([]byte(source), 50)
			if gap != "" {
				t.Fatalf("%s: %s", language, gap)
			}
			for _, item := range items {
				if item.Line < 1 || item.Line > lines || item.Result != engine.AtRisk && item.Result != engine.Unknown {
					t.Fatalf("%s: %+v", language, item)
				}
			}
		}
	})
}

// The inventory says that these are signatures, and the report does not print
// "unknown" in the at_risk part.
func TestNewFindingsInTheInventoryAndReport(t *testing.T) {
	run := engine.NewRun("code", "synthetic", "test")
	for _, algorithm := range []string{"RSA", "ECC", "Ed25519", "DSA"} {
		run.Add(atRisk(algorithm, "", "signature", classicalSignature).observation("java", 1))
	}
	run.Add(atRisk("SHA-1", "", "signature", jsLegacyHash).observation("java", 2))
	run.Add(atRisk("RSA", "", "unknown", classicalEncryption).observation("java", 3))
	raw, err := cbom.Build(run)
	if err != nil || strings.Count(string(raw), `"primitive": "signature"`) != 4 || strings.Count(string(raw), `"primitive": "hash"`) != 1 {
		t.Fatalf("%v %s", err, raw)
	}
	var text strings.Builder
	if err := report.Write(&text, run, "text"); err != nil {
		t.Fatal(err)
	}
	risky, _, _ := strings.Cut(text.String(), "\nunknown\n")
	if strings.Contains(risky, "unknown") || !strings.Contains(risky, classicalEncryption) {
		t.Fatal(risky)
	}
}
