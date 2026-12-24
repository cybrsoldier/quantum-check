// SPDX-License-Identifier: Apache-2.0

package code

import (
	"cmp"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/cybrsoldier/quantum-check/engine"
)

func init() { panicsEndScan = true }

// calledFiles reads some files from one text. Each begins with "== name".
func calledFiles(text string) map[string]string {
	files := map[string]string{}
	for part := range strings.SplitSeq("\n"+strings.TrimPrefix(text, "\n"), "\n== ") {
		if name, content, found := strings.Cut(part, "\n"); found && name != "" {
			files[name] = content + "\n"
		}
	}
	return files
}

// calledList writes each finding with its callers, as in
// "keys.py:3 RSA 1024 <- views.py:4 views.py:9".
func calledList(run *engine.Run) []string {
	list := []string{}
	items := slices.Clone(run.Observations)
	slices.SortStableFunc(items, func(a, b engine.Observation) int {
		return cmp.Or(cmp.Compare(a.Locator, b.Locator), cmp.Compare(a.Line, b.Line), cmp.Compare(a.Algorithm, b.Algorithm), cmp.Compare(a.Parameter, b.Parameter), cmp.Compare(a.Bits, b.Bits))
	})
	for _, item := range items {
		words := []string{fmt.Sprintf("%s:%d", item.Locator, item.Line), cmp.Or(item.Algorithm, "?")}
		if item.Parameter != "" {
			words = append(words, item.Parameter)
		} else if item.Bits != 0 {
			words = append(words, fmt.Sprint(item.Bits))
		}
		if item.Kind == engine.Named {
			words = append(words, "named")
		}
		if item.Ignored {
			words = append(words, "ignored")
		}
		if len(item.Callers) != 0 {
			words = append(words, "<-")
		}
		for _, caller := range item.Callers {
			words = append(words, fmt.Sprintf("%s:%d", caller.Locator, caller.Line))
		}
		if item.MoreCallers != 0 {
			words = append(words, fmt.Sprintf("+%d", item.MoreCallers))
		}
		list = append(list, strings.Join(words, " "))
	}
	return list
}

type calledCase struct{ name, files, want string }

func checkCalled(t *testing.T, cases []calledCase) {
	t.Helper()
	for _, one := range cases {
		t.Run(one.name, func(t *testing.T) {
			t.Parallel()
			options := Defaults()
			options.ShowPaths = true
			for _, options.openBytes = range []int{0, 1, 2000} { // With little room, files are closed and opened again.
				got := strings.Join(calledList(scanFiles(t, calledFiles(one.files), options)), "\n")
				if want := strings.TrimSpace(one.want); got != want {
					t.Errorf("room %d: got\n%s\n\nwant\n%s", options.openBytes, got, want)
				}
			}
		})
	}
}

// Each file in testdata/called and testdata/followed has small projects of one
// language where it is hard to say what a function is given, or who calls it.
// After === comes a name, after == a file, and after -> a finding. When a value
// is not sure, the finding is there without it. A name with a + stands for files
// that more than one project has.
func TestCallsThatAreHardToFollow(t *testing.T) {
	for _, folder := range []string{"called", "followed"} {
		for _, language := range []string{"csharp", "go", "python", "typescript"} {
			data, err := os.ReadFile(filepath.Join("testdata", folder, language+".txt"))
			if err != nil {
				t.Fatal(err)
			}
			var cases []calledCase
			shared := map[string]string{}
			for part := range strings.SplitSeq("\n"+string(data), "\n=== ") {
				name, text, _ := strings.Cut(part, "\n")
				if strings.HasPrefix(name, "+ ") {
					shared[name] = strings.TrimSpace(text)
				}
				if name == "" || shared[name] != "" {
					continue
				}
				files, want, _ := strings.Cut(text, "\n-> ")
				if first, rest, _ := strings.Cut(files, "\n"); strings.HasPrefix(first, "== + ") {
					files = shared[strings.TrimPrefix(first, "== ")] + "\n" + rest
				}
				cases = append(cases, calledCase{language + ", " + name, files, strings.ReplaceAll(want, "\n-> ", "\n")})
			}
			if len(cases) < 10 {
				t.Errorf("only %d projects for %s", len(cases), language)
			}
			checkCalled(t, cases)
		}
	}
}

func TestPythonFollowsHelpers(t *testing.T) {
	const keys = `
== shop/__init__.py
== shop/keys.py
from cryptography.hazmat.primitives.asymmetric import ec, rsa
def make_key(bits):
    return rsa.generate_private_key(public_exponent=65537, key_size=bits)
def make_curve(curve=ec.SECP256R1()):
    return ec.generate_private_key(curve)
`
	checkCalled(t, []calledCase{
		{"an import of the function", keys + "== shop/app.py\nfrom shop.keys import make_key\na = make_key(1024)\nb = make_key(4096)\nc = make_key(1024)\n",
			"shop/keys.py:3 RSA 1024 <- shop/app.py:2 shop/app.py:4\nshop/keys.py:3 RSA 4096 <- shop/app.py:3\nshop/keys.py:4 ECC P-256 named\nshop/keys.py:5 ECC"},
		{"an import of the file", keys + "== shop/app.py\nfrom . import keys\nfrom shop import keys as other\nimport shop.keys\na = keys.make_key(1024)\nb = other.make_key(bits=2048)\nc = shop.keys.make_key(4096)\n",
			"shop/keys.py:3 RSA 1024 <- shop/app.py:4\nshop/keys.py:3 RSA 2048 <- shop/app.py:5\nshop/keys.py:3 RSA 4096 <- shop/app.py:6\nshop/keys.py:4 ECC P-256 named\nshop/keys.py:5 ECC"},
		{"another name", keys + "== shop/app.py\nfrom .keys import make_key as build\na = build(1024)\n",
			"shop/keys.py:3 RSA 1024 <- shop/app.py:2\nshop/keys.py:4 ECC P-256 named\nshop/keys.py:5 ECC"},
		{"a default value", keys + "== shop/app.py\nfrom .keys import make_curve\nfrom cryptography.hazmat.primitives.asymmetric import ec\na = make_curve()\nb = make_curve(ec.SECP384R1())\n",
			"shop/keys.py:3 RSA\nshop/keys.py:5 ECC P-256 <- shop/app.py:3\nshop/keys.py:5 ECC P-384 <- shop/app.py:4"},
		{"a constant of the caller", keys + "== shop/app.py\nfrom .keys import make_key\nSIZE = 1024\na = make_key(SIZE)\n",
			"shop/keys.py:3 RSA 1024 <- shop/app.py:3\nshop/keys.py:4 ECC P-256 named\nshop/keys.py:5 ECC"},
		{"a value that nobody knows", keys + "== shop/app.py\nimport os\nfrom .keys import make_key\na = make_key(int(os.environ['BITS']))\n",
			"shop/keys.py:3 RSA <- shop/app.py:3\nshop/keys.py:4 ECC P-256 named\nshop/keys.py:5 ECC"},
		{"known and not known", keys + "== shop/app.py\nimport os\nfrom .keys import make_key\na = make_key(int(os.environ['BITS']))\nb = make_key(1024)\n",
			"shop/keys.py:3 RSA <- shop/app.py:3\nshop/keys.py:3 RSA 1024 <- shop/app.py:4\nshop/keys.py:4 ECC P-256 named\nshop/keys.py:5 ECC"},
		{"a function between", keys + "== shop/app.py\nfrom .keys import make_key\ndef customer_key(size):\n    return make_key(size)\n== shop/web.py\nfrom .app import customer_key\na = customer_key(1024)\nb = customer_key(size=4096)\n",
			"shop/keys.py:3 RSA 1024 <- shop/web.py:2\nshop/keys.py:3 RSA 4096 <- shop/web.py:3\nshop/keys.py:4 ECC P-256 named\nshop/keys.py:5 ECC"},
		{"in the same file", "== a.py\nimport hashlib\ndef digest(name, data):\n    return hashlib.new(name, data)\ndigest('md5', b'')\n",
			"a.py:3 MD5 <- a.py:4"},
		{"a class", "== signer.py\nimport hashlib\nclass Signer:\n    def __init__(self, method):\n        self.method = method\n    def sign(self, data):\n        return hashlib.new(self.method, data)\n== app.py\nfrom signer import Signer\nold = Signer('sha1')\nold.sign(b'')\n",
			"signer.py:6 SHA-1 <- app.py:2"},
		{"a method that gets nothing", "== signer.py\nimport hashlib\nclass Signer:\n    def sign(self, data):\n        return hashlib.sha1(data)\n== app.py\nfrom signer import Signer\nold = Signer()\nold.sign(b'')\nold.sign(b'')\n",
			"signer.py:4 SHA-1 <- app.py:3 app.py:4"},
		{"a class below another", "== signer.py\nimport hashlib\nclass Signer:\n    def __init__(self, method):\n        self.method = method\n    def sign(self, data):\n        return hashlib.new(self.method, data)\n== app.py\nfrom signer import Signer\nclass Old(Signer):\n    def __init__(self):\n        super().__init__('md5')\n",
			"signer.py:6 MD5 <- app.py:4"},

		{"one value from several callers", keys + "== shop/app.py\nfrom cryptography.hazmat.primitives.asymmetric import ec\nfrom shop.keys import make_curve\na = make_curve(ec.SECP384R1())\nb = make_curve(ec.SECP384R1())\n",
			"shop/keys.py:3 RSA\nshop/keys.py:4 ECC P-256 named\nshop/keys.py:5 ECC P-384 <- shop/app.py:3 shop/app.py:4"},
		{"a function of that name somewhere else", keys + "== shop/app.py\nfrom furniture import make_key\na = make_key(1024)\n", "shop/keys.py:3 RSA\nshop/keys.py:4 ECC P-256 named\nshop/keys.py:5 ECC"},
		{"a variable of that name", keys + "== shop/app.py\ndef run(make_key):\n    make_key(1024)\n", "shop/keys.py:3 RSA\nshop/keys.py:4 ECC P-256 named\nshop/keys.py:5 ECC"},
		{"a parameter that changes", "== a.py\nfrom cryptography.hazmat.primitives.asymmetric import rsa\ndef make(bits):\n    bits = bits * 2\n    return rsa.generate_private_key(65537, bits)\nmake(1024)\n",
			"a.py:4 RSA <- a.py:5"},
		{"a parameter that goes nowhere", "== a.py\nimport hashlib\ndef digest(name, data):\n    print(name)\n    return hashlib.sha256(data)\ndigest('md5', b'')\n",
			"a.py:4 SHA-256 <- a.py:5"},
		{"a comparison", "== a.py\nimport hashlib\ndef digest(name, data):\n    if name == 'sha1':\n        raise ValueError(name)\n    return hashlib.sha256(data)\ndigest('sha512', b'')\n",
			"a.py:5 SHA-256 <- a.py:6"},
		{"many values", "== a.py\nimport hashlib\ndef digest(*names):\n    return hashlib.new(names[0])\ndigest('md5')\ndef other(**names):\n    return hashlib.new(names['x'])\nother(x='md5')\n",
			"a.py:3 ? <- a.py:4\na.py:6 ? <- a.py:7"},
		{"a function that calls itself", "== a.py\nimport hashlib\ndef digest(name, n):\n    if n: return digest(name, n - 1)\n    return hashlib.new(name)\ndigest('md5', 3)\n",
			"a.py:4 MD5 <- a.py:5"},
		{"two functions that call each other", "== a.py\nimport hashlib\ndef one(name):\n    two(name)\n    return hashlib.new(name)\ndef two(name):\n    return one(name)\ntwo('md5')\n",
			"a.py:4 MD5 <- a.py:7"},
	})
}

func TestScriptFollowsHelpers(t *testing.T) {
	const keys = `
== src/keys.ts
import * as crypto from 'node:crypto';
export function makeKey(bits: number) {
  return crypto.generateKeyPairSync('rsa', { modulusLength: bits });
}
export const digest = (name: string, data: Buffer) => crypto.createHash(name).update(data).digest();
`
	const rest = "\nsrc/keys.ts:5 ?"
	checkCalled(t, []calledCase{
		{"an import", keys + "== src/app.ts\nimport { makeKey, digest } from './keys';\nmakeKey(1024);\nmakeKey(4096);\ndigest('md5', x);\n",
			"src/keys.ts:3 RSA 1024 <- src/app.ts:2\nsrc/keys.ts:3 RSA 4096 <- src/app.ts:3\nsrc/keys.ts:5 MD5 <- src/app.ts:4"},
		{"another name", keys + "== src/app.ts\nimport { makeKey as build } from './keys.js';\nbuild(1024);\n",
			"src/keys.ts:3 RSA 1024 <- src/app.ts:2" + rest},
		{"the whole file", keys + "== src/app.ts\nimport * as keys from './keys';\nkeys.makeKey(1024);\n",
			"src/keys.ts:3 RSA 1024 <- src/app.ts:2" + rest},
		{"a file that passes it on", keys + "== src/index.ts\nexport * from './keys';\n== web/app.ts\nimport { makeKey } from '../src';\nmakeKey(1024);\n",
			"src/keys.ts:3 RSA 1024 <- web/app.ts:2" + rest},
		{"require", "== keys.js\nconst crypto = require('crypto');\nfunction digest(name, data) {\n  return crypto.createHash(name).update(data).digest('hex');\n}\nmodule.exports = { digest };\n== app.js\nconst { digest } = require('./keys');\nconst keys = require('./keys');\ndigest('md5', x);\nkeys.digest('sha1', x);\n",
			"keys.js:3 MD5 <- app.js:3\nkeys.js:3 SHA-1 <- app.js:4"},
		{"the function that a file is", "== digest.js\nconst crypto = require('crypto');\nmodule.exports = function (name) {\n  return crypto.createHash(name);\n};\n== app.js\nconst make = require('./digest');\nmake('md5');\n",
			"digest.js:3 MD5 <- app.js:2"},
		{"a default export", "== digest.mjs\nimport crypto from 'crypto';\nexport default function (name) {\n  return crypto.createHash(name);\n}\n== app.mjs\nimport make from './digest.mjs';\nmake('md5');\n",
			"digest.mjs:3 MD5 <- app.mjs:2"},
		{"an object with options", "== keys.ts\nimport crypto from 'crypto';\nexport function make({ bits = 2048, label }: { bits?: number; label: string }) {\n  return crypto.generateKeyPairSync('rsa', { modulusLength: bits });\n}\n== app.ts\nimport { make } from './keys';\nmake({ bits: 1024, label: 'a' });\nmake({ label: 'b' });\n",
			"keys.ts:3 RSA 1024 <- app.ts:2\nkeys.ts:3 RSA 2048 <- app.ts:3"},
		{"options that are not all known", "== keys.ts\nimport crypto from 'crypto';\nexport function make({ bits = 2048 } = {}) {\n  return crypto.generateKeyPairSync('rsa', { modulusLength: bits });\n}\n== app.ts\nimport { make } from './keys';\nmake({ bits: Number(process.env.BITS) });\nmake({ ...more });\nmake(options);\nmake();\n",
			"keys.ts:3 RSA <- app.ts:2 app.ts:3 app.ts:4\nkeys.ts:3 RSA 2048 <- app.ts:5"},
		{"a class", "== signer.ts\nimport crypto from 'crypto';\nexport class Signer {\n  constructor(private readonly method: string) {}\n  sign(data: Buffer) {\n    return crypto.createHash(this.method).update(data);\n  }\n}\n== app.ts\nimport { Signer } from './signer';\nnew Signer('md5').sign(x);\n",
			"signer.ts:5 MD5 <- app.ts:2"},
		{"a package of that name", keys + "== src/app.ts\nimport { makeKey } from 'other-keys';\nmakeKey(1024);\n",
			"src/keys.ts:3 RSA" + rest},
		{"a comparison", "== a.js\nconst crypto = require('crypto');\nfunction digest(name) {\n  if (name === 'md5' || ['sha1'].includes(name)) throw new Error(name);\n  return crypto.createHash('sha256');\n}\ndigest('sha512');\n",
			"a.js:4 SHA-256 <- a.js:6"},
	})
}

func TestGoFollowsHelpers(t *testing.T) {
	const keys = `
== go.mod
module example.com/shop

go 1.26
== keys/keys.go
package keys
import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
)
func Make(bits int) (*rsa.PrivateKey, error) { return rsa.GenerateKey(rand.Reader, bits) }
func MakeCurve(curve elliptic.Curve) (*ecdsa.PrivateKey, error) { return ecdsa.GenerateKey(curve, rand.Reader) }
`
	const imports = "== web/web.go\npackage web\nimport (\n\t\"crypto/elliptic\"\n\t\"example.com/shop/keys\"\n)\n"
	checkCalled(t, []calledCase{
		{"another package", keys + imports + "func a() { keys.Make(1024); keys.MakeCurve(elliptic.P256()) }\nfunc b() { keys.Make(4096) }\n",
			"keys/keys.go:8 RSA 1024 <- web/web.go:6\nkeys/keys.go:8 RSA 4096 <- web/web.go:7\nkeys/keys.go:9 ECC P-256 <- web/web.go:6"},
		{"one value from several callers", keys + imports + "func a() { keys.MakeCurve(elliptic.P384()) }\nfunc b() { keys.MakeCurve(elliptic.P384()) }\n",
			"keys/keys.go:8 RSA\nkeys/keys.go:9 ECC P-384 <- web/web.go:6 web/web.go:7"},
		{"a constant of the caller", keys + imports + "const size = 1024\nfunc a() { keys.Make(size); _ = elliptic.P256 }\n",
			"keys/keys.go:8 RSA 1024 <- web/web.go:7\nkeys/keys.go:9 ECC"},
		{"a function between", keys + imports + "func a(n int) { keys.Make(n) }\n== web/more.go\npackage web\nfunc b() { a(1024) }\n",
			"keys/keys.go:8 RSA 1024 <- web/more.go:2\nkeys/keys.go:9 ECC"},
		{"another package of that name", keys + "== web/web.go\npackage web\nimport \"example.org/other/keys\"\nfunc a() { keys.Make(1024) }\n",
			"keys/keys.go:8 RSA\nkeys/keys.go:9 ECC"},
		{"a hash", "== a.go\npackage a\nimport (\n\t\"crypto/hmac\"\n\t\"crypto/md5\"\n\t\"hash\"\n)\nfunc sum(h func() hash.Hash, key []byte) hash.Hash { return hmac.New(h, key) }\nfunc use() { sum(md5.New, nil) }\n",
			"a.go:7 MD5 <- a.go:8"},
		{"only the size of a hash", "== a.go\npackage a\nimport (\n\t\"crypto/sha1\"\n\t\"hash\"\n)\nfunc size(h func() hash.Hash) int { return h().Size() }\nfunc use() { size(sha1.New) }\n",
			""},
		{"a comparison", "== a.go\npackage a\nimport \"crypto/sha256\"\ntype Method string\nfunc sum(method Method, other string, data []byte) [32]byte {\n\tif other != string(method) { panic(other) }\n\treturn sha256.Sum256(data)\n}\nfunc use() { sum(\"SHA-1\", \"\", nil) }\n",
			"a.go:6 SHA-256 <- a.go:8"},
		{"a method", keys + "== store/store.go\npackage store\nimport \"example.com/shop/keys\"\ntype Store struct{ bits int }\nfunc (s *Store) New(bits int) { keys.Make(bits) }\n== web/web.go\npackage web\nimport \"example.com/shop/store\"\ntype server struct{ store *store.Store }\nfunc (s *server) a() { s.store.New(1024) }\n",
			"keys/keys.go:8 RSA 1024 <- web/web.go:4\nkeys/keys.go:9 ECC"},
	})
}

func TestCSharpFollowsHelpers(t *testing.T) {
	const keys = `
== Crypto/Keys.cs
using System.Security.Cryptography;
namespace Shop.Crypto;
public static class Keys
{
    public static RSA Make(int bits = 2048) => RSA.Create(bits);
    public static byte[] Digest(HashAlgorithmName name, byte[] data) { using var hash = IncrementalHash.CreateHash(name); return data; }
}
`
	const rest = "\nCrypto/Keys.cs:6 ?"
	checkCalled(t, []calledCase{
		{"using the namespace", keys + "== Web/App.cs\nusing Shop.Crypto;\nnamespace Shop.Web;\nclass App\n{\n    void A() { Keys.Make(1024); Keys.Make(); }\n    void B() => Keys.Make(bits: 4096);\n}\n",
			"Crypto/Keys.cs:5 RSA 1024 <- Web/App.cs:5\nCrypto/Keys.cs:5 RSA 2048 <- Web/App.cs:5\nCrypto/Keys.cs:5 RSA 4096 <- Web/App.cs:6" + rest},
		{"the namespace above", keys + "== Crypto/App.cs\nnamespace Shop.Crypto.Web { class App { void A() { Keys.Make(1024); } } }\n",
			"Crypto/Keys.cs:5 RSA 1024 <- Crypto/App.cs:1" + rest},
		{"another namespace", keys + "== Web/App.cs\nusing Other.Crypto;\nnamespace Web;\nclass App { void A() { Keys.Make(1024); } }\n",
			"Crypto/Keys.cs:5 RSA" + rest},
		{"an interface", "== A.cs\nusing System.Security.Cryptography;\nnamespace Shop;\ninterface IKeys { RSA Make(int bits); }\nclass RsaKeys : IKeys { public RSA Make(int bits) => RSA.Create(bits); }\n== B.cs\nnamespace Shop;\nclass Service\n{\n    private readonly IKeys _keys;\n    public Service(IKeys keys) { _keys = keys; }\n    void Run() { _keys.Make(1024); }\n}\n",
			"A.cs:4 RSA 1024 <- B.cs:6"},
		{"a constructor", "== A.cs\nusing System.Security.Cryptography;\nnamespace Shop;\nclass Signer\n{\n    private readonly int _bits;\n    public Signer(int bits) { _bits = bits; }\n    public RSA Make() => RSA.Create(_bits);\n}\nclass Use { Signer a = new Signer(1024); Signer b = new(4096); }\n",
			"A.cs:7 RSA 1024 <- A.cs:9\nA.cs:7 RSA 4096 <- A.cs:9"},
	})
}

// A call in a test says nothing about the product, and a mark at a call says
// that somebody looked at it.
func TestCallersThatDoNotCount(t *testing.T) {
	const keys = "== keys.py\nfrom cryptography.hazmat.primitives.asymmetric import rsa\ndef make(bits):\n    return rsa.generate_private_key(65537, bits)\n"
	checkCalled(t, []calledCase{
		{"in a test", keys + "== tests/test_keys.py\nfrom keys import make\nmake(512)\n== app.py\nfrom keys import make\nmake(4096)\n", "keys.py:3 RSA 4096 <- app.py:2"},
		{"only in a test", keys + "== tests/test_keys.py\nfrom keys import make\nmake(512)\n", "keys.py:3 RSA"},
		{"a helper of the tests", "== tests/keys.py\nfrom cryptography.hazmat.primitives.asymmetric import rsa\ndef make(bits):\n    return rsa.generate_private_key(65537, bits)\n== tests/test_keys.py\nfrom tests.keys import make\nmake(512)\n", "tests/keys.py:3 RSA 512 <- tests/test_keys.py:2"},
		{"in a copied library", keys + "== vendor/lib/app.py\nfrom keys import make\nmake(512)\n", "keys.py:3 RSA"},
		{"one with a mark", keys + "== app.py\nfrom keys import make\nmake(1024) # quantum-check:ignore only for a demo\nmake(4096)\n", "keys.py:3 RSA 1024 ignored <- app.py:2\nkeys.py:3 RSA 4096 <- app.py:3"},
		{"all with a mark", keys + "== app.py\nfrom keys import make\nmake(1024) # quantum-check:ignore only for a demo\n", "keys.py:3 RSA\nkeys.py:3 RSA 1024 ignored <- app.py:2"},
		{"a mark at the function", "== keys.py\nfrom cryptography.hazmat.primitives.asymmetric import rsa\ndef make(bits):\n    return rsa.generate_private_key(65537, bits) # quantum-check:ignore checked by Sam\n== app.py\nfrom keys import make\nmake(1024)\n", "keys.py:3 RSA 1024 ignored <- app.py:2"},
	})
}

// A finding that a file of ignored places hides says so, and who calls it.
func TestIgnoredCallersAreNamed(t *testing.T) {
	run := scanFiles(t, calledFiles("== .quantum-check-ignore\nlegacy/\n== keys.py\nfrom cryptography.hazmat.primitives.asymmetric import rsa\ndef make(bits):\n    return rsa.generate_private_key(65537, bits)\n"+
		"== legacy/a.py\nfrom keys import make\nmake(1024)\n"), Defaults())
	if len(run.Observations) != 2 || run.Observations[0].Ignored || run.Observations[0].Bits != 0 {
		t.Fatalf("the finding itself has to stay: %q", calledList(run))
	}
	if item := run.Observations[1]; !item.Ignored || item.IgnoredBy != "file" || item.IgnoreReason != "matches line 1 of .quantum-check-ignore" || len(item.Callers) != 1 {
		t.Errorf("got %+v", item)
	}
}

// With no room for more findings, what is there stays there.
func TestCalledFindingsWithoutRoom(t *testing.T) {
	const files = "== keys.py\nfrom cryptography.hazmat.primitives.asymmetric import rsa\ndef make(bits):\n    return rsa.generate_private_key(65537, bits)\n== app.py\nfrom keys import make\nmake(1024)\nmake(4096)\n"
	options := Defaults()
	options.ShowPaths, options.MaxFindings = true, 1
	run := scanFiles(t, calledFiles(files), options)
	if got := strings.Join(calledList(run), "; "); got != "keys.py:3 RSA" {
		t.Errorf("got %s", got)
	}
	if !slices.ContainsFunc(run.Limitations, func(text string) bool {
		return strings.HasPrefix(text, "2 findings that the calls of functions of the project show were left out") && strings.Contains(text, "--max-findings")
	}) {
		t.Errorf("no note: %q", run.Limitations)
	}
}

// Many findings with the same many callers share one list of them.
func TestManyFindingsWithManyCallers(t *testing.T) {
	var keys, app strings.Builder
	keys.WriteString("import hashlib\ndef all(data):\n")
	app.WriteString("from keys import all\n")
	for range 1_000 {
		keys.WriteString("    hashlib.md5(data)\n")
	}
	for range 3_000 {
		app.WriteString("all(b'')\n")
	}
	options := Defaults()
	options.MaxFindings, options.MaxCallers = 1_000, 1_000
	run := scanFiles(t, map[string]string{"keys.py": keys.String(), "app.py": app.String()}, options)
	listed := 0
	for _, item := range run.Observations {
		if listed += len(item.Callers); len(item.Callers)+item.MoreCallers != 3_000 || len(item.Callers) == 0 {
			t.Fatalf("%d callers and %d more", len(item.Callers), item.MoreCallers)
		}
	}
	if len(run.Observations) != 1_000 || listed > followedUses {
		t.Errorf("%d findings with %d callers", len(run.Observations), listed)
	}
}

// The number of callers in the report is a setting, and the rest is counted.
func TestCallersAreLimitedByASetting(t *testing.T) {
	files := map[string]string{"keys.py": "import hashlib\ndef digest(data):\n    return hashlib.md5(data)\n",
		"app.py": "from keys import digest\n" + strings.Repeat("digest(b'')\n", 7)}
	for _, one := range []struct {
		most, listed, more int
	}{{3, 3, 4}, {7, 7, 0}, {0, 7, 0}} {
		options := Defaults()
		options.MaxCallers = one.most
		run := scanFiles(t, files, options)
		if len(run.Observations) != 1 || len(run.Observations[0].Callers) != one.listed || run.Observations[0].MoreCallers != one.more {
			t.Errorf("with %d callers got %q", one.most, calledList(run))
		}
	}
}

// The findings keep their order and have their numbers after some came and went.
func TestCalledFindingsAreNumbered(t *testing.T) {
	run := scanFiles(t, calledFiles("== a.py\nimport hashlib\nhashlib.md5()\n== b.py\nimport hashlib\ndef digest(name):\n    return hashlib.new(name)\n== c.py\nimport hashlib\nfrom b import digest\ndigest('md5')\ndigest('sha1')\nhashlib.md5()\n"), Defaults())
	if len(run.Observations) != 4 {
		t.Fatalf("got %q", calledList(run))
	}
	for i, item := range run.Observations {
		if item.ID != fmt.Sprintf("observation-%06d", i+1) || item.MatchKey == "" || item.ObservedAt.IsZero() {
			t.Errorf("finding %d is %+v", i, item)
		}
	}
}

// Whatever a project looks like, the search ends, says what it left out and
// needs about as much time as the size of the project asks for.
func TestCallsOfHostileProjects(t *testing.T) {
	const helper = "import hashlib\ndef digest(name):\n    return hashlib.new(name)\n"
	chain, wide, cycle := map[string]string{"f0.py": "import hashlib\ndef f0(name):\n    return hashlib.new(name)\n"}, map[string]string{"keys.py": helper}, map[string]string{"keys.py": helper}
	for i := 1; i < 60; i++ {
		chain[fmt.Sprintf("f%d.py", i)] = fmt.Sprintf("from f%d import f%d\ndef f%d(name):\n    f%d(name); f%d(name)\n", i-1, i-1, i, i-1, i-1)
	}
	for i := range 40 {
		wide[fmt.Sprintf("app%d.py", i)] = "from keys import digest\n" + strings.Repeat("digest('md5')\ndef run(name): digest(name)\nrun('sha1')\n", 200)
		cycle[fmt.Sprintf("m%d.py", i)] = fmt.Sprintf("from m%d import *\nfrom keys import *\ndigest('md5')\n", (i+1)%40)
	}
	for _, one := range []struct {
		name  string
		files map[string]string
	}{
		{"a long chain", chain},
		{"many calls", wide},
		{"files that bring in each other", cycle},
		{"a long line", map[string]string{"a.py": helper + strings.Repeat("digest('md5');", 40_000) + "\n"}},
		{"deep brackets", map[string]string{"a.py": helper + "digest(" + strings.Repeat("(", 100_000) + "\n", "b.js": "const c = require('crypto');\nfunction d(n) { return c.createHash(n); }\nd(" + strings.Repeat("[{a:(", 50_000) + "\n",
			"C.cs": "using System.Security.Cryptography; class C { static object D(int n) => RSA.Create(n); object e = D(" + strings.Repeat("(", 100_000) + "\n"}},
		{"many functions of one name", map[string]string{"a.py": helper + strings.Repeat("def digest(name):\n    return hashlib.new(name)\n", 5_000) + "digest('md5')\n"}},
		{"many parameters", map[string]string{"a.py": "import hashlib\ndef digest(" + strings.Repeat("a,", 50_000) + "name):\n    return hashlib.new(name)\ndigest(" + strings.Repeat("1,", 50_000) + "'md5')\n"}},
		{"many classes", map[string]string{"a.py": "import hashlib\nclass A0:\n    def f(self, n): return hashlib.new(n)\n" + func() string {
			var out strings.Builder
			for i := 1; i < 3_000; i++ {
				fmt.Fprintf(&out, "class A%d(A%d): pass\n", i, i-1)
			}
			return out.String()
		}() + "A2999().f('md5')\n"}},
		{"one letter for everything", map[string]string{"a.js": "const { createHash } = require('crypto');\nfunction e(t) { return createHash(t); }\nfunction n(t) { return createHash(t); }\n" +
			strings.Repeat("function r(e, t) { e = e || {}; var n = e, i = () => { n = t; }; return u(e, t, n, [e, n]), e(t); }\n", 20_000)}},
		{"a class that is its own parent", map[string]string{"a.py": "import hashlib\nclass A(B):\n    pass\nclass B(A):\n    def g(self): return hashlib.md5()\nA().f()\nB().g()\n"}},
	} {
		t.Run(one.name, func(t *testing.T) {
			t.Parallel()
			begin := time.Now()
			scanFiles(t, one.files, Defaults())
			if took := time.Since(begin); took > 20*time.Second {
				t.Errorf("it took %v", took)
			}
		})
	}
}

// The search stops with the check, and the report says so.
func TestFollowingStopsInTime(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	s := &scanner{ctx: ctx, run: engine.NewRun("code", "synthetic", "test"), options: Defaults(), project: newProjectIndex()}
	s.project.files = append(s.project.files, indexedFile{name: "a.py", language: "python"})
	cancel()
	s.followCalls()
	if len(s.run.Observations) != 0 {
		t.Error("it went on")
	}
}

// A file can call the same function of Node more than once.
func TestCallsOfNodeWithTheSameName(t *testing.T) {
	const source = `const { createHash, createCipheriv } = require('crypto');
// createHash(x)
const digest = (algorithm, data) =>
  createHash(algorithm).update(data).digest('hex');
const nested = (algorithm, data) => createHash(
  algorithm).update(createHash('sha512').update(data).digest()).digest('hex');
class Box {
  run(data) { do { createHash(this.name); } while (data); return ` + "`${createHash(data)}`" + `; }
}
function seal(mode, key, iv) { return createCipheriv(mode, key, iv); }
function open(mode, key, iv) { return createCipheriv(mode, key, iv); }
seal('des-ede3-cbc', k, i);
open('aes-256-gcm', k, i);
digest('md5', x);
nested('sha1', x);
`
	run := scanFiles(t, map[string]string{"a.js": source}, Defaults())
	var got []string
	for _, item := range run.Observations {
		line := fmt.Sprint(item.Line, " ", item.Algorithm)
		for _, caller := range item.Callers {
			line += fmt.Sprint(" ", caller.Line)
		}
		got = append(got, line)
	}
	slices.Sort(got)
	// The one in a text has no line, and nothing around it is followed.
	want := []string{"0 ", "10 3DES 12", "11 AES 13", "4 MD5 14", "6 SHA-1 15", "6 SHA-512", "8 "}
	if !slices.Equal(got, want) || len(run.Coverage.Skipped) != 0 {
		t.Errorf("got %q, want %q, gaps %v", got, want, run.Coverage.Skipped)
	}
}

// A file can pass on what another one has, under the same name or a new one.
func TestFunctionsThatArePassedOn(t *testing.T) {
	const (
		script = "import { createHash } from 'crypto';\nexport function digest(alg) { return createHash(alg).update('x').digest('hex'); }\n"
		python = "import hashlib\ndef digest(name):\n    return hashlib.new(name)\n"
	)
	for name, files := range map[string]map[string]string{
		"a list":                 {"a.js": script, "lib.js": "export { digest } from './a.js';\n", "app.js": "import { digest } from './lib.js';\ndigest('md5');\n"},
		"a list of a folder":     {"keys/a.js": script, "keys/index.js": "export { digest as sign } from './a.js';\n", "app.js": "import { sign } from './keys';\nsign('md5');\n"},
		"everything":             {"a.js": script, "index.js": "export * from './a.js';\n", "app.js": "import { digest } from './index.js';\ndigest('md5');\n"},
		"two steps":              {"a.js": script, "index.js": "export * from './a.js';\n", "lib.js": "export { digest } from '.';\n", "app.js": "import { digest } from './lib.js';\ndigest('md5');\n"},
		"a module of Python":     {"a.py": python, "lib.py": "from a import digest\n", "app.py": "import lib\nlib.digest('md5')\n"},
		"everything in Python":   {"a.py": python, "lib.py": "from a import *\n", "app.py": "import lib as l\nl.digest('md5')\n"},
		"a package in Python":    {"keys/a.py": python, "keys/__init__.py": "from .a import digest\n", "app.py": "import keys\nkeys.digest('md5')\n"},
		"a package in a package": {"acme/keys/a.py": python, "acme/keys/__init__.py": "from .a import digest\n", "acme/__init__.py": "from .keys import digest as make\n", "app.py": "import acme\nacme.make('md5')\n"},
	} {
		t.Run(name, func(t *testing.T) {
			run := scanFiles(t, files, Defaults())
			if len(run.Observations) != 1 || run.Observations[0].Algorithm != "MD5" || len(run.Observations[0].Callers) != 1 || run.Observations[0].Callers[0].Line != 2 {
				t.Errorf("got %+v", run.Observations)
			}
		})
	}
}

// No name is too long for a check, whatever stands around it.
func TestLongNamesWithASign(t *testing.T) {
	t.Parallel()
	for _, size := range []int{136, 137, 199, 200, 201, 300, 736, 737, 799, 800, 801, 900, 1700} {
		long := strings.Repeat("n", size)
		tree := fstest.MapFS{"go.mod": &fstest.MapFile{Data: []byte("module example.com/app\n")}}
		for i, form := range []string{"LONG = b\n", "LONG=b\n", "LONG" + strings.Repeat(" ", 63) + "= b\n", "LONG **= b\n", "a.LONG = b;\n", "exports.LONG = LONG;\n",
			"export const LONG = make;\n", "const LONG = make;\nexport { LONG };\n", "var LONG = make\n", "type LONG = LONG\n", "// LONG = b\n", "x['LONG'] = b\n", "LONG as LONG\n",
			"require('./keys').LONG(1)\n", "&LONG = b\n", "LONG{a: b}\n", "interface {LONG(a)}\n", "class LONG(LONG): pass\n", "class LONG extends LONG {}\n", "class LONG : LONG {}\n"} {
			for _, end := range []string{"py", "js", "ts", "go", "cs"} {
				tree[fmt.Sprintf("a%d/a.%s", i, end)] = &fstest.MapFile{Data: []byte(strings.ReplaceAll(form, "LONG", long))}
			}
		}
		run := engine.NewRun("code", "synthetic", "test")
		if err := ScanFS(t.Context(), tree, Defaults(), run); err != nil {
			t.Fatal(err)
		}
		if slices.Contains(run.Limitations, engine.CallsFailed) {
			t.Errorf("a name of %d letters gives an error", size)
		}
	}
}

// A broken file, or a part of one, leaves the calls in the others as they are.
func TestCallsBesideBrokenFiles(t *testing.T) {
	t.Parallel()
	for name, tree := range map[string]fstest.MapFS{
		"starts with a sign":     {"a.go": {Data: []byte("=")}, "a.py": {Data: []byte("=")}, "a.js": {Data: []byte("=")}, "b.cs": {Data: []byte("= b")}, "b.go": {Data: []byte("= b\n")}},
		"no class around it":     {"S.cs": {Data: []byte("using System.Security.Cryptography;\npublic static RSA Make(this object o, int bits) { return RSA.Create(bits); }\n")}, "U.cs": {Data: []byte("class U { void R(object x) { x.Make(1024); } }\n")}},
		"a function in its head": {"S.cs": {Data: []byte("this(A this(this){RSA.Create(")}},
		"no text":                {"K.py": {Data: []byte("def \xc3(rsa.generate_private_key(\xa9.\xc3\nlambda ;:")}},
	} {
		tree["keys.py"] = &fstest.MapFile{Data: []byte("import hashlib\ndef digest(name):\n    return hashlib.new(name)\n")}
		tree["use.py"] = &fstest.MapFile{Data: []byte("from keys import digest\ndigest(\"md5\")\n")}
		run := engine.NewRun("code", "synthetic", "test")
		options := Defaults()
		options.ShowPaths = true
		if err := ScanFS(t.Context(), tree, options, run); err != nil {
			t.Fatal(err)
		}
		if got := calledList(run); !slices.Contains(got, "keys.py:3 MD5 <- use.py:2") {
			t.Errorf("%s: %q", name, got)
		}
	}
}

// One line of JavaScript can hold a whole program. What stands far from a path
// is no part of it.
func TestPathsInOneLongLine(t *testing.T) {
	t.Parallel()
	script := "const path=require('path');const k=require(path.join(__dirname,'../lib/keys'));" + strings.Repeat("a=a+1;", 100) + "log('done');k.make(1024);\n"
	run := engine.NewRun("code", "synthetic", "test")
	options := Defaults()
	options.ShowPaths = true
	if err := ScanFS(t.Context(), fstest.MapFS{
		"lib/package.json": &fstest.MapFile{Data: []byte(`{"name": "lib"}`)}, "app/package.json": &fstest.MapFile{Data: []byte(`{"name": "app"}`)},
		"lib/keys.js": &fstest.MapFile{Data: []byte("import crypto from 'crypto';\nexport function make(bits) { return crypto.generateKeyPairSync('rsa', { modulusLength: bits }); }\n")},
		"lib/ok.js":   &fstest.MapFile{Data: []byte("import {make} from './keys';\nmake(4096);\n")},
		"app/use.js":  &fstest.MapFile{Data: []byte(script)},
	}, options, run); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(calledList(run), "; "); !strings.Contains(got, "lib/keys.js:2 RSA 4096 <- lib/ok.js:2") || len(run.Observations) != 2 {
		t.Errorf("the call that nobody can follow is lost: %s", got)
	}
}

// The length of a name must not stop the other calls from being followed.
func TestCallsOfLongNames(t *testing.T) {
	t.Parallel()
	for _, one := range []struct{ language, files, want string }{
		{"python alone", `
== keys.py
from cryptography.hazmat.primitives.asymmetric import rsa
def LONG(bits):
    return rsa.generate_private_key(65537, bits)
LONG(1024)
`, `keys.py:3 RSA 1024 <- keys.py:4`},
		{"python other file", `
== keys.py
from cryptography.hazmat.primitives.asymmetric import rsa
def LONG(bits):
    return rsa.generate_private_key(65537, bits)
== use.py
from keys import LONG
LONG(1024)
== other.py
from keys import LONG as build
build(4096)
`, `
keys.py:3 RSA 1024 <- use.py:2
keys.py:3 RSA 4096 <- other.py:2`},
		{"javascript alone", `
== keys.js
const crypto = require('crypto');
function LONG(bits) { return crypto.generateKeyPairSync('rsa', { modulusLength: bits }); }
LONG(1024);
`, `keys.js:2 RSA 1024 <- keys.js:3`},
		{"javascript handed on", `
== keys.js
const crypto = require('crypto');
exports.LONG = function LONG(bits) { return crypto.generateKeyPairSync('rsa', { modulusLength: bits }); };
== use.js
exports.build = require('./keys').LONG;
== app.js
const { build } = require('./use');
build(1024);
`, `keys.js:2 RSA 1024 <- app.js:2`},
		{"javascript other file", `
== keys.ts
import crypto from 'crypto';
export function LONG(bits) { return crypto.generateKeyPairSync('rsa', { modulusLength: bits }); }
== use.ts
import { LONG } from './keys';
LONG(1024);
== other.ts
import { LONG as build } from './keys';
build(4096);
== whole.ts
import * as keys from './keys';
keys.LONG(2048);
`, `
keys.ts:2 RSA 1024 <- use.ts:2
keys.ts:2 RSA 2048 <- whole.ts:2
keys.ts:2 RSA 4096 <- other.ts:2`},
		{"csharp alone", `
== Keys.cs
using System.Security.Cryptography;
static class Keys {
  public static RSA LONG(int bits) { return RSA.Create(bits); }
}
== Use.cs
class Use { void Run() { Keys.LONG(1024); } }
`, `Keys.cs:3 RSA 1024 <- Use.cs:1`},
		{"go alone", `
== go.mod
module example.com/app
== keys/keys.go
package keys
import ("crypto/rand"; "crypto/rsa")
func LONG(bits int) { rsa.GenerateKey(rand.Reader, bits) }
== keys/same.go
package keys
func run() { LONG(3072) }
== use.go
package main
import "example.com/app/keys"
func main() { keys.LONG(1024) }
`, `
keys/keys.go:3 RSA 1024 <- use.go:3
keys/keys.go:3 RSA 3072 <- keys/same.go:2`},
		{"python", `
== keys.py
from cryptography.hazmat.primitives.asymmetric import rsa
def make(bits):
    return rsa.generate_private_key(65537, bits)
def LONG(bits):
    return rsa.generate_private_key(65537, bits)
== use.py
import keys
from keys import make, LONG
make(1024)
LONG(3072)
keys.LONG(4096)
`, `
keys.py:3 RSA 1024 <- use.py:3
keys.py:5 RSA 3072 <- use.py:4
keys.py:5 RSA 4096 <- use.py:5`},
		{"javascript", `
== keys.js
const crypto = require('crypto');
function make(bits) { return crypto.generateKeyPairSync('rsa', { modulusLength: bits }); }
function LONG(bits) { return crypto.generateKeyPairSync('rsa', { modulusLength: bits }); }
module.exports = { make, LONG };
== use.js
const { make, LONG } = require('./keys');
make(1024);
LONG(3072);
`, `
keys.js:2 RSA 1024 <- use.js:2
keys.js:3 RSA 3072 <- use.js:3`},
		{"csharp", `
== Keys.cs
using System.Security.Cryptography;
static class Keys {
  public static RSA Make(int bits) { return RSA.Create(bits); }
  public static RSA LONG(int bits) { return RSA.Create(bits); }
}
== Use.cs
class Use {
  void Run() {
    Keys.Make(1024);
    Keys.LONG(3072);
    LONG(1);
  }
}
`, `
Keys.cs:3 RSA 1024 <- Use.cs:3
Keys.cs:4 RSA 3072 <- Use.cs:4`},
		{"go", `
== go.mod
module example.com/app
== keys/keys.go
package keys
import ("crypto/rand"; "crypto/rsa")
func Make(bits int) { rsa.GenerateKey(rand.Reader, bits) }
func LONG(bits int) { rsa.GenerateKey(rand.Reader, bits) }
== use.go
package main
import "example.com/app/keys"
func main() {
	keys.Make(1024)
	keys.LONG(3072)
}
`, `
keys/keys.go:3 RSA 1024 <- use.go:4
keys/keys.go:4 RSA 3072 <- use.go:5`},
	} {
		for _, size := range []int{20, 199, 200, 201, 301, 790, 800} {
			t.Run(fmt.Sprint(one.language, size), func(t *testing.T) {
				t.Parallel()
				options := Defaults()
				options.ShowPaths = true
				files := calledFiles(strings.ReplaceAll(one.files, "LONG", "L"+strings.Repeat("n", size-1)))
				got := strings.Join(calledList(scanFiles(t, files, options)), "\n")
				if want := strings.TrimSpace(one.want); got != want {
					t.Errorf("got\n%s\n\nwant\n%s", got, want)
				}
			})
		}
	}
}
