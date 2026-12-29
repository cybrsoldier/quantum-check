// SPDX-License-Identifier: Apache-2.0

package code

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// What a function takes when the call leaves its method out.
func TestValuesThatACallLeavesOut(t *testing.T) {
	const python = "== a.py\nimport hashlib\ndef digest(data, method=None):\n    %s\n    return hashlib.new(method, data)\n== b.py\nimport a\na.digest(b'')\na.digest(b'', 'md5')\na.digest(b'', None)\n"
	const script = "== a.js\nconst crypto = require('crypto');\nfunction digest(data, method) {\n  %s\n  return crypto.createHash(method).update(data).digest();\n}\nmodule.exports = { digest };\n== b.js\nconst a = require('./a');\na.digest(x);\na.digest(x, 'md5');\n"
	const both, scripts = "a.py:4 MD5 <- b.py:3\na.py:4 SHA-256 <- b.py:2 b.py:4", "a.js:4 MD5 <- b.js:3\na.js:4 SHA-256 <- b.js:2"
	checkCalled(t, []calledCase{
		{"Python, if it is None", fmt.Sprintf(python, "if method is None: method = 'sha256'"), both},
		{"Python, if not", fmt.Sprintf(python, "if not method: method = 'sha256'  # The usual one."), both},
		{"Python, or", fmt.Sprintf(python, "method = method or 'sha256'"), both},
		{"Python, in the call", "== a.py\nimport hashlib\ndef digest(data, method=None):\n    return hashlib.new(method or 'sha256', data)\n== b.py\nimport a\na.digest(b'')\na.digest(b'', 'md5')\n",
			"a.py:3 MD5 <- b.py:3\na.py:3 SHA-256 <- b.py:2"},
		{"Python, in a field", "== a.py\nimport hashlib\nclass Signer:\n    def __init__(self, method=None):\n        self.method = method or 'sha256'\n    def sign(self, data):\n        return hashlib.new(self.method, data)\n== b.py\nimport a\na.Signer().sign(b'')\na.Signer('sha1').sign(b'')\n",
			"a.py:6 SHA-1 <- b.py:3\na.py:6 SHA-256 <- b.py:2"},
		{"JavaScript, if not", fmt.Sprintf(script, "if (!method) { method = 'sha256'; }"), scripts},
		{"JavaScript, if it is undefined", fmt.Sprintf(script, "if (method === undefined) method = 'sha256';"), scripts},
		{"JavaScript, ||", fmt.Sprintf(script, "method = method || 'sha256';"), scripts},
		{"JavaScript, ??=", fmt.Sprintf(script, "method ??= 'sha256';"), scripts},
		{"JavaScript, a comparison", "== a.js\nconst crypto = require('crypto');\nfunction digest(data, method) {\n  if (method === 'md5' || method == 'md4') console.warn(method);\n  return crypto.createHash(method).update(data).digest();\n}\ndigest(x, 'md5');\n",
			"a.js:4 MD5 <- a.js:6"},
		{"JavaScript, a constant", "== a.js\nconst crypto = require('crypto');\nconst USUAL = 'sha256';\nexports.digest = (data, options) => crypto.createHash(options?.method ?? USUAL).update(data).digest();\n== b.js\nconst a = require('./a');\na.digest(x);\na.digest(x, { method: 'md5' });\na.digest(x, {});\n",
			"a.js:3 MD5 <- b.js:3\na.js:3 SHA-256 <- b.js:2 b.js:4"},
		{"Go", "== go.mod\nmodule a.example\n== keys/keys.go\npackage keys\nimport (\n\t\"crypto/rand\"\n\t\"crypto/rsa\"\n)\nfunc New(bits int) (*rsa.PrivateKey, error) {\n\tif bits == 0 {\n\t\tbits = 3072\n\t}\n\treturn rsa.GenerateKey(rand.Reader, bits)\n}\n== main.go\npackage main\nimport \"a.example/keys\"\nfunc main() {\n\tkeys.New(0)\n\tkeys.New(1024)\n}\n",
			"keys/keys.go:10 RSA 1024 <- main.go:5\nkeys/keys.go:10 RSA 3072 <- main.go:4"},
		{"C#", "== A.cs\nusing System.Security.Cryptography;\npublic static class A {\n    public static byte[] Hash(byte[] d, HashAlgorithmName? name = null) {\n        using var hash = IncrementalHash.CreateHash(name ?? HashAlgorithmName.SHA256);\n        return hash.GetHashAndReset();\n    }\n}\n== B.cs\nusing System.Security.Cryptography;\nclass B { void F() {\n    A.Hash(null);\n    A.Hash(null, HashAlgorithmName.MD5);\n} }\n",
			"A.cs:4 MD5 <- B.cs:4\nA.cs:4 SHA-256 <- B.cs:3\nA.cs:5 SHA-256 <- B.cs:3"},
		{"through another function", "== a.py\nimport hashlib\ndef digest(method=None):\n    return hashlib.new(method or 'sha256')\ndef other(method=None):\n    return digest(method or 'sha1')\ndef third(method=None):\n    return digest(method)\nother()\nother('md5')\nthird()\n",
			"a.py:3 MD5 <- a.py:9\na.py:3 SHA-1 <- a.py:8\na.py:3 SHA-256 <- a.py:10"},

		{"empty and of no interest", "== a.py\nimport hashlib\ndef digest(method, path):\n    return hashlib.new(method, open(path or 'x').read())\ndef load(path, other):\n    return digest('md5', path)\nload('', 'a')\n",
			"a.py:3 MD5 <- a.py:5"},
		{"a value that nobody knows", "== a.py\nimport hashlib, os\ndef digest(method=None):\n    return hashlib.new(method or 'sha256')\ndigest(os.environ['METHOD'])\n",
			"a.py:3 ? <- a.py:4\na.py:3 SHA-256 <- a.py:4"},
		{"two of them", "== a.py\nimport hashlib\ndef digest(method=None, old=False):\n    if not method: method = 'sha256'\n    if old: method = 'md5'\n    return hashlib.new(method)\ndigest('sha1')\n",
			"a.py:5 ? <- a.py:6\na.py:5 MD5 <- a.py:6\na.py:5 SHA-256 <- a.py:6"},
		{"another name", "== a.py\nimport hashlib\ndef digest(method, usual=None):\n    if usual is None: method = 'sha256'\n    return hashlib.new(method)\ndigest('sha1')\n",
			"a.py:4 ? <- a.py:5\na.py:4 SHA-256 <- a.py:5"},
	})
}

// Options are often in an object.
func TestOptionsOfACall(t *testing.T) {
	const taken = "== a.js\nconst crypto = require('crypto');\nfunction sign(data, options = {}) {\n  const { method = 'sha256', encoding } = options;\n  return crypto.createHmac(method, 'k').update(data).digest(encoding);\n}\nmodule.exports = { sign };\n"
	const cipher = "== a.ts\nimport { createCipheriv } from 'node:crypto';\nexport interface Options { cipher?: string }\nexport class Box {\n  readonly #cipher: string;\n  constructor(private key: Buffer, { cipher = 'aes-256-gcm' }: Options = {}) { this.#cipher = cipher; }\n  close(iv: Buffer) { return createCipheriv(this.#cipher, this.key, iv); }\n}\n"
	checkCalled(t, []calledCase{
		{"taken apart in the function", taken + "== b.js\nconst { sign } = require('./a');\nsign(x);\nsign(x, { method: 'sha512' });\nsign(x, { encoding: 'hex' });\nsign(x, { method: 'md5', encoding: 'hex' });\n",
			"a.js:4 HMAC-SHA-256 <- b.js:2 b.js:4\na.js:4 HMAC-SHA-512 <- b.js:3\na.js:4 MD5 <- b.js:5"},
		{"in a constant of the caller", taken + "== b.js\nconst { sign } = require('./a');\nconst OLD = { method: 'md5' };\nsign(x, OLD);\n", "a.js:4 MD5 <- b.js:3"},
		{"in a constant with a type", "== a.ts\nimport { createHash } from 'crypto';\nexport interface Options { method?: string }\nexport const digest = (d: Buffer, options: Options = {}) => createHash(options.method ?? 'sha256').update(d);\n== b.ts\nimport { digest, Options } from './a';\nconst old: Options = { method: 'sha1' };\ndigest(x, old);\ndigest(x);\n",
			"a.ts:3 SHA-1 <- b.ts:3\na.ts:3 SHA-256 <- b.ts:4"},
		{"a constant that changes", taken + "== b.js\nconst { sign } = require('./a');\nconst OLD = { method: 'md5' };\nOLD.method = process.env.METHOD;\nsign(x, OLD);\n", "a.js:4 ? <- b.js:4\na.js:4 HMAC-SHA-256 <- b.js:4"},
		{"handed on", taken + "== b.js\nconst { sign } = require('./a');\nconst send = (data, how) => sign(data, how);\nconst post = (data, { method } = {}) => sign(data, { method });\nsend(x, { method: 'sha512' });\npost(x, { method: 'md5' });\n",
			"a.js:4 HMAC-SHA-512 <- b.js:4\na.js:4 MD5 <- b.js:5"},
		{"a private field", cipher + "== b.ts\nimport { Box } from './a';\nnew Box(k).close(iv);\nnew Box(k, { cipher: 'aes-128-cbc' }).close(iv);\n",
			"a.ts:6 AES 128 <- b.ts:3\na.ts:6 AES 256 <- b.ts:2"},
		{"in Go", "== go.mod\nmodule a.example\n== keys/keys.go\npackage keys\nimport (\n\t\"crypto/rand\"\n\t\"crypto/rsa\"\n)\ntype Options struct{ Bits int }\nfunc New(o Options) (*rsa.PrivateKey, error) {\n\tif o.Bits == 0 {\n\t\to.Bits = 3072\n\t}\n\treturn rsa.GenerateKey(rand.Reader, o.Bits)\n}\n== main.go\npackage main\nimport \"a.example/keys\"\nfunc main() {\n\tkeys.New(keys.Options{Bits: 1024})\n\tkeys.New(keys.Options{})\n}\n",
			"keys/keys.go:11 RSA 1024 <- main.go:4\nkeys/keys.go:11 RSA 3072 <- main.go:5"},
		{"in C#", "== A.cs\nusing System.Security.Cryptography;\npublic class Options { public int Bits { get; init; } }\npublic static class A { public static RSA Make(Options o) => RSA.Create(o.Bits); }\n== B.cs\nclass B { object F() => A.Make(new Options { Bits = 1024 }); }\n",
			"A.cs:3 RSA 1024 <- B.cs:1"},
		{"more that nobody knows", taken + "== b.js\nconst { sign } = require('./a');\nsign(x, { ...usual, encoding: 'hex' });\n", "a.js:4 ? <- b.js:2\na.js:4 HMAC-SHA-256 <- b.js:2"},
	})
}

// A table of the file turns the name that a caller gives into a method.
func TestTablesOfAFile(t *testing.T) {
	const python = "== a.py\nfrom cryptography.hazmat.primitives.asymmetric import ec\nCURVES = {\n    'small': ec.SECP256R1(),  # The usual one.\n    'large': ec.SECP384R1(),\n}\ndef make(name='small'):\n    return ec.generate_private_key(CURVES[name])\n"
	checkCalled(t, []calledCase{
		{"Python", python + "make()\nmake('large')\n", "a.py:7 ECC P-256 <- a.py:8\na.py:7 ECC P-384 <- a.py:9"},
		{"Python, get", "== a.py\nimport hashlib\nMETHODS = {'old': 'md5', 'new': 'sha256'}\ndef digest(kind):\n    return hashlib.new(METHODS.get(kind, 'sha512'))\ndigest('old')\n", "a.py:4 MD5 <- a.py:5"},
		{"Python, TLS", "== a.py\nimport ssl\nVERSIONS = {'1.0': ssl.TLSVersion.TLSv1, '1.3': ssl.TLSVersion.TLSv1_3}\ndef context(lowest='1.3'):\n    context = ssl.create_default_context()\n    context.minimum_version = VERSIONS[lowest]\n    return context\ncontext('1.0')\ncontext()\n",
			"a.py:4 TLS <- a.py:7 a.py:8\na.py:5 TLS <- a.py:8\na.py:5 legacy TLS <- a.py:7"},
		{"JavaScript", "== a.js\nconst crypto = require('crypto');\nconst CURVES = { small: 'prime256v1', 'large': 'secp384r1' };\nconst make = (size) => crypto.generateKeyPairSync('ec', { namedCurve: CURVES[size] });\nmake('small');\nmake('large');\n",
			"a.js:3 ECC P-256 <- a.js:4\na.js:3 ECC P-384 <- a.js:5"},
		{"Go", "== a.go\npackage a\nimport (\n\t\"crypto/ecdsa\"\n\t\"crypto/elliptic\"\n\t\"crypto/rand\"\n)\nvar curves = map[string]elliptic.Curve{\"large\": elliptic.P384()}\nfunc make(name string) (*ecdsa.PrivateKey, error) {\n\treturn ecdsa.GenerateKey(curves[name], rand.Reader)\n}\nvar key, _ = make(\"large\")\n",
			"a.go:9 ECC P-384 <- a.go:11"},
		{"C#", "== A.cs\nusing System.Collections.Generic;\nusing System.Security.Cryptography;\nclass A {\n    static readonly Dictionary<string, ECCurve> Curves = new() { [\"large\"] = ECCurve.NamedCurves.nistP384 };\n    static ECDsa Make(string name) => ECDsa.Create(Curves[name]);\n    object f = Make(\"large\");\n}\n",
			"A.cs:5 ECC P-384 <- A.cs:6"},
		{"a key that is not in it", python + "make('other')\n", "a.py:7 ECC P-256 <- a.py:8\na.py:7 ECC P-384 <- a.py:8"},
		{"a key that is there twice", "== a.py\nimport hashlib\nMETHODS = {'a': 'md5', 'b': 'sha256', 'a': 'sha1'}\ndef digest(kind):\n    return hashlib.new(METHODS[kind])\ndigest('a')\ndigest('b')\n", "a.py:4 SHA-1 <- a.py:5\na.py:4 SHA-256 <- a.py:6"},
		{"a table with others in it", "== a.js\nconst { createHash } = require('crypto');\nconst METHODS = { a: 'md5', ...others };\nconst digest = (kind) => createHash(METHODS[kind]);\ndigest('a');\n", "a.js:3 ? <- a.js:4\na.js:3 MD5 <- a.js:4"},
		{"two tables of one name", "== a.py\nimport hashlib\nMETHODS = {'a': 'md5'}\nMETHODS = {'a': 'sha1'}\ndef digest(kind):\n    return hashlib.new(METHODS[kind])\ndigest('a')\n", "a.py:5 SHA-1 <- a.py:6"},
		{"a table in the function", "== a.py\nimport hashlib\nMETHODS = {'a': 'md5'}\ndef digest(kind, METHODS):\n    return hashlib.new(METHODS[kind])\ndigest('a', x)\n", "a.py:4 ? <- a.py:5"},
	})
}

// In Go, a function such as NewSigner fills the fields of an object.
func TestGoFunctionsThatMakeAnObject(t *testing.T) {
	const signer = "== go.mod\nmodule a.example\n== sign/sign.go\npackage sign\nimport (\n\t\"crypto/hmac\"\n\t\"hash\"\n)\ntype Signer struct {\n\tmethod func() hash.Hash\n\tkey []byte\n}\nfunc New(method func() hash.Hash, key []byte) *Signer {\n\treturn &Signer{method: method, key: key}\n}\nfunc (s *Signer) Sign(data []byte) []byte {\n\tmac := hmac.New(s.method, s.key)\n\treturn mac.Sum(data)\n}\n"
	const use = "== main.go\npackage main\nimport (\n\t\"crypto/md5\"\n\t\"crypto/sha512\"\n\t\"a.example/sign\"\n)\nfunc main() {\n\tsign.New(md5.New, nil).Sign(nil)\n\ts := sign.New(sha512.New, nil)\n\ts.Sign(nil)\n}\n"
	checkCalled(t, []calledCase{
		{"its callers give the method", signer + use, "sign/sign.go:14 HMAC-SHA-512 <- main.go:9\nsign/sign.go:14 MD5 <- main.go:8\nsign/sign.go:15 HMAC-SHA-512 <- main.go:9\nsign/sign.go:15 MD5 <- main.go:8"},
		{"a field that changes", signer + "func (s *Signer) Use(method func() hash.Hash) { s.method = method }\n" + use, "sign/sign.go:14 HMAC <- main.go:8 main.go:10\nsign/sign.go:15 HMAC <- main.go:8 main.go:10"},
		{"two functions that make it", signer + "func NewOther(method func() hash.Hash) *Signer { return &Signer{method: method} }\n" + use, "sign/sign.go:14 HMAC <- main.go:8 main.go:10\nsign/sign.go:15 HMAC <- main.go:8 main.go:10"},
	})
}

// The part for options has its own work, which grows with the file.
func TestOptionsOfHostileFiles(t *testing.T) {
	const python = "import hashlib\ndef digest(method=None):\n"
	for name, files := range map[string]map[string]string{
		"many fallbacks":           {"a.py": python + strings.Repeat("    method = method or 'sha256'\n", 20_000) + "    return hashlib.new(method)\n" + strings.Repeat("digest()\n", 20_000)},
		"many of a kind":           {"a.js": "const c = require('crypto');\nfunction d(o) {\n" + many(5_000, "  if (!o.a%d) o.a%[1]d = 'md5';\n") + "  return c.createHash(o.a1);\n}\n" + many(5_000, "d({ b%d: 1 });\n")},
		"a long choice":            {"a.js": "const c = require('crypto');\nfunction d(o) { return c.createHash(o.a || " + strings.Repeat("o.a || ", 50_000) + "'md5'); }\nd({});\n"},
		"a large table":            {"a.py": "import hashlib\nT = {\n" + many(50_000, "  'k%d': 'md5',\n") + "}\ndef digest(kind):\n    return hashlib.new(T[kind])\n" + many(5_000, "digest('k%d')\n")},
		"many tables":              {"a.js": "const c = require('crypto');\n" + many(20_000, "const T%d = { a: 'md5' };\n") + "function d(k) { return c.createHash(T1[k]); }\nd('a');\n"},
		"an open table":            {"a.py": "import hashlib\ndef digest(k):\n    return hashlib.new(T[k])\ndigest('a')\nT = {" + strings.Repeat("'b': (", 50_000)},
		"many private names":       {"a.js": "const c = require('crypto');\nclass A {\n" + many(20_000, "  #a%d;\n") + "  constructor(m) { this.#a1 = m; }\n  f() { return c.createHash(this.#a1); }\n}\nnew A('md5').f();\n"},
		"many settings":            {"a.js": "const c = require('crypto');\nfunction t(v) { return [" + strings.Repeat("{ minVersion: v }, ", 20_000) + "]; }\nt('TLSv1');\n"},
		"many calls with one part": {"a.js": "const c = require('crypto');\nfunction d(o) {\n" + many(5_000, "  if (!o.a%d) o.a%[1]d = 'md5';\n") + "  return c.createHash(o.a1);\n}\n" + many(5_000, "d({ a%d: 1 });\n")},
		"many objects in Go":       {"a.go": "package a\nimport \"crypto/hmac\"\ntype S struct{ m func() hash.Hash }\nfunc New(m func() hash.Hash) *S { return &S{m: m} }\n" + many(5_000, "func (s *S) F%d() { hmac.New(s.m, nil) }\n") + "var x = New(md5.New)\n"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			begin := time.Now()
			scanFiles(t, files, Defaults())
			took := time.Since(begin)
			t.Logf("%s: %v", name, took)
			if took > timeFactor*20*time.Second {
				t.Errorf("it took %v", took)
			}
		})
	}
}

// many writes a line with each number up to n.
func many(n int, line string) string {
	var out strings.Builder
	for i := range n {
		fmt.Fprintf(&out, line, i)
	}
	return out.String()
}
