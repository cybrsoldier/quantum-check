// SPDX-License-Identifier: Apache-2.0

package code

import (
	"fmt"
	"maps"
	"testing"
)

// Here the size is a constant that is written beside the function.
const (
	pythonLimit = "from cryptography.hazmat.primitives.asymmetric import rsa\nBITS = 4096\ndef make():\n    return rsa.generate_private_key(65537, BITS)\n"
	pythonField = "from cryptography.hazmat.primitives.asymmetric import rsa\nclass Keys:\n    bits = 4096\n    def make(self):\n        return rsa.generate_private_key(65537, self.bits)\n"
	goLimit     = "package keys\n\nimport (\n\t\"crypto/rand\"\n\t\"crypto/rsa\"\n)\n\nvar Bits = 4096\n\nfunc Make() (*rsa.PrivateKey, error) { return rsa.GenerateKey(rand.Reader, Bits) }\n"
	nodeStatic  = "const crypto = require('crypto');\nclass Keys {\n  static bits = 4096;\n  static make() { return crypto.generateKeyPairSync('rsa', { modulusLength: this.bits }); }\n}\nmodule.exports = { Keys };\n"
	sharpConst  = "using System.Security.Cryptography;\nnamespace Acme;\npublic static class Keys {\n  public const int Bits = 4096;\n  public static RSA Make() { return RSA.Create(Bits); }\n}\n"
)

// A sizeCase is a small project with what sizesOf gives for it.
type sizeCase struct {
	name, want string
	files      map[string]string
}

// checkSizes scans each project together with the files that all of them have.
func checkSizes(t *testing.T, group string, all map[string]string, cases []sizeCase) {
	t.Helper()
	for _, one := range cases {
		t.Run(group+", "+one.name, func(t *testing.T) {
			t.Parallel()
			files := maps.Clone(all)
			maps.Copy(files, one.files)
			if got := sizesOf(t, files); got != one.want {
				t.Errorf("got %q, want %q", got, one.want)
			}
		})
	}
}

// A constant that another file changes has a finding without a size beside the
// one with the size, and the callers are there. One that nobody changes has
// only its size.
func TestConstantsThatOtherFilesChange(t *testing.T) {
	const module = "module acme.io/shop\n"
	checkSizes(t, "python class", map[string]string{"keys.py": pythonField, "ok.py": "from keys import Keys\nKeys().make()\n"}, []sizeCase{
		{"a class made from it", "4096, ? ok.py:2 old.py:4", map[string]string{"old.py": "from keys import Keys\nclass Old(Keys):\n    bits = 1024\nOld().make()\n"}},
		{"two classes below", "4096, ? ok.py:2 old.py:4", map[string]string{"mid.py": "from keys import Keys\nclass Mid(Keys):\n    pass\n", "old.py": "from mid import Mid\nclass Old(Mid):\n    bits = 1024\nOld().make()\n"}},
		{"set on the class", "4096, ? app.py:3 ok.py:2", map[string]string{"app.py": "from keys import Keys\nKeys.bits = 1024\nKeys().make()\n"}},
		{"set through the module", "4096, ? app.py:3 ok.py:2", map[string]string{"app.py": "import keys\nkeys.Keys.bits = 1024\nkeys.Keys().make()\n"}},
		{"set on an object", "4096, ? app.py:4 ok.py:2", map[string]string{"app.py": "from keys import Keys\none = Keys()\none.bits = 1024\none.make()\n"}},
		{"set in the class below", "4096, ? ok.py:2 old.py:5", map[string]string{"old.py": "from keys import Keys\nclass Old(Keys):\n    def __init__(self):\n        self.bits = 1024\nOld().make()\n"}},
		{"set by a class method", "4096, ? ok.py:2 old.py:7", map[string]string{"old.py": "from keys import Keys\nclass Old(Keys):\n    @classmethod\n    def weak(cls):\n        cls.bits = 1024\nOld.weak()\nOld().make()\n"}},

		{"nobody changes it", "4096 ok.py:2", nil},
		{"another class", "4096 ok.py:2", map[string]string{"other.py": "class Other:\n    bits = 1024\nOther.bits = 512\n"}},
		{"another class of that name", "4096 ok.py:2", map[string]string{"other.py": "class Keys:\n    bits = 1024\nKeys.bits = 512\nclass Old(Keys):\n    bits = 768\n"}},
		{"a local name", "4096 ok.py:2", map[string]string{"app.py": "from keys import Keys\nbits = 1024\ndef run():\n    bits = 512\n    return bits\n"}},
		{"only read", "4096 ok.py:2", map[string]string{"app.py": "from keys import Keys\nif Keys.bits == 1024:\n    print(Keys.bits)\n"}},
		{"another field", "4096 ok.py:2", map[string]string{"old.py": "from keys import Keys\nclass Old(Keys):\n    small_bits = 1024\nKeys.other = 1024\n"}},
		{"in a test", "4096 ok.py:2", map[string]string{"tests/test_keys.py": "from keys import Keys\nKeys.bits = 1024\n"}},
	})
	checkSizes(t, "python module", map[string]string{"keys.py": pythonLimit, "ok.py": "from keys import make\nmake()\n"}, []sizeCase{
		{"set from outside", "4096, ? app.py:3 ok.py:2", map[string]string{"app.py": "import keys\nkeys.BITS = 1024\nkeys.make()\n"}},
		{"by another name", "4096, ? ok.py:2", map[string]string{"app.py": "import keys as rsa_keys\nrsa_keys.BITS = 1024\n"}},
		{"in a function", "4096, ? ok.py:2", map[string]string{"app.py": "import keys\ndef setup(small):\n    if small:\n        keys.BITS = 1024\n"}},
		{"divided", "4096, ? ok.py:2", map[string]string{"app.py": "import keys\nkeys.BITS //= 4\n"}},
		{"one of two", "4096, ? ok.py:2", map[string]string{"app.py": "import keys\nother, keys.BITS = 1, 1024\n"}},
		{"in a package", "4096, ? shop/app.py:3", map[string]string{"keys.py": "", "ok.py": "", "shop/keys.py": pythonLimit, "shop/app.py": "from . import keys\nkeys.BITS = 1024\nkeys.make()\n"}},

		{"nobody changes it", "4096 ok.py:2", nil},
		{"another module", "4096 ok.py:2", map[string]string{"other.py": "BITS = 2048\n", "app.py": "import keys\nimport other\nother.BITS = 1024\n"}},
		{"a name of its own", "4096 ok.py:2", map[string]string{"app.py": "from keys import BITS\nBITS = 1024\n"}},
		{"a local name", "4096 ok.py:2", map[string]string{"app.py": "import keys\ndef run():\n    BITS = 1024\n    return BITS\n"}},
		{"a field of an object", "4096 ok.py:2", map[string]string{"app.py": "import keys\nclass App:\n    def __init__(self):\n        self.BITS = 1024\n"}},
		{"only read", "4096 ok.py:2", map[string]string{"app.py": "import keys\nsmall = keys.BITS == 1024\nrun(BITS=keys.BITS)\n"}},
	})
	checkSizes(t, "go", map[string]string{"go.mod": module, "keys/keys.go": goLimit, "ok/ok.go": "package ok\n\nimport \"acme.io/shop/keys\"\n\nvar key, _ = keys.Make()\n"}, []sizeCase{
		{"another package", "4096, ? app/app.go:7 ok/ok.go:5", map[string]string{"app/app.go": "package app\n\nimport \"acme.io/shop/keys\"\n\nfunc Go() {\n\tkeys.Bits = 1024\n\tkeys.Make()\n}\n"}},
		{"another name for the package", "4096, ? ok/ok.go:5", map[string]string{"app/app.go": "package app\n\nimport other \"acme.io/shop/keys\"\n\nfunc init() { other.Bits = 1024 }\n"}},
		{"another file of the package", "4096, ? ok/ok.go:5", map[string]string{"keys/small.go": "package keys\n\nfunc init() { Bits = 1024 }\n"}},
		{"divided", "4096, ? ok/ok.go:5", map[string]string{"keys/small.go": "package keys\n\nfunc Small() { Bits /= 4 }\n"}},
		{"one of two", "4096, ? ok/ok.go:5", map[string]string{"keys/small.go": "package keys\n\nvar other int\n\nfunc init() { Bits, other = 1024, 1 }\n"}},
		{"a flag", "4096, ? ok/ok.go:5", map[string]string{"main.go": "package main\n\nimport (\n\t\"flag\"\n\n\t\"acme.io/shop/keys\"\n)\n\nfunc main() {\n\tflag.IntVar(&keys.Bits, \"bits\", 1024, \"size\")\n\tflag.Parse()\n}\n"}},
		{"a flag in the package", "4096, ? ok/ok.go:5", map[string]string{"keys/flags.go": "package keys\n\nimport \"flag\"\n\nfunc init() { flag.IntVar(&Bits, \"bits\", 1024, \"size\") }\n"}},

		{"nobody changes it", "4096 ok/ok.go:5", nil},
		{"a const", "4096 ok/ok.go:5", map[string]string{"keys/keys.go": "package keys\n\nimport (\n\t\"crypto/rand\"\n\t\"crypto/rsa\"\n)\n\nconst Bits = 4096\n\nfunc Make() (*rsa.PrivateKey, error) { return rsa.GenerateKey(rand.Reader, Bits) }\n",
			"app/app.go": "package app\n\nimport \"acme.io/shop/keys\"\n\nvar Bits = keys.Bits\n\nfunc init() { Bits = 1024 }\n"}},
		{"a variable of another package", "4096 ok/ok.go:5", map[string]string{"other/other.go": "package other\n\nvar Bits = 2048\n", "app/app.go": "package app\n\nimport (\n\t\"acme.io/shop/keys\"\n\t\"acme.io/shop/other\"\n)\n\nfunc init() { other.Bits = min(1024, keys.Bits) }\n"}},
		{"a new local name", "4096 ok/ok.go:5", map[string]string{"keys/small.go": "package keys\n\nfunc small() int {\n\tBits := 512\n\tBits = 1024\n\treturn Bits\n}\n"}},
		{"a parameter", "4096 ok/ok.go:5", map[string]string{"keys/small.go": "package keys\n\nfunc small(Bits int) int {\n\tBits = 1024\n\treturn Bits\n}\n"}},
		{"a field", "4096 ok/ok.go:5", map[string]string{"keys/small.go": "package keys\n\ntype limits struct{ Bits int }\n\nfunc (l *limits) set() { l.Bits = 1024 }\n"}},
		{"a comparison", "4096 ok/ok.go:5", map[string]string{"keys/small.go": "package keys\n\nfunc small() bool { return Bits == 1024 }\n"}},
		{"in a test", "4096 ok/ok.go:5", map[string]string{"keys/keys_test.go": "package keys\n\nfunc init() { Bits = 1024 }\n"}},
	})
	checkSizes(t, "javascript", map[string]string{"keys.js": nodeStatic, "ok.js": "const { Keys } = require('./keys');\nKeys.make();\n"}, []sizeCase{
		{"set on the class", "4096, ? app.js:3 ok.js:2", map[string]string{"app.js": "const { Keys } = require('./keys');\nKeys.bits = 1024;\nKeys.make();\n"}},
		{"set through the module", "4096, ? ok.js:2", map[string]string{"app.js": "const keys = require('./keys');\nkeys.Keys.bits = 1024;\n"}},
		{"in brackets", "4096, ? ok.js:2", map[string]string{"app.js": "const { Keys } = require('./keys');\nKeys['bits'] = 1024;\n"}},
		{"a class made from it", "4096, ? ok.js:2 old.js:3", map[string]string{"old.js": "const { Keys } = require('./keys');\nclass Old extends Keys { static bits = 1024; }\nOld.make();\n"}},
		{"a class made from it in TypeScript", "4096, ? ok.js:2", map[string]string{"old.ts": "import { Keys } from './keys';\nexport class Old extends Keys {\n  static override readonly bits = 1024;\n}\n"}},
		{"set on a class made from it", "4096, ? ok.js:2 old.js:4", map[string]string{"old.js": "const { Keys } = require('./keys');\nclass Old extends Keys {}\nOld.bits = 1024;\nOld.make();\n"}},
		{"set in the class below", "4096, ? ok.js:2", map[string]string{"old.js": "const { Keys } = require('./keys');\nclass Old extends Keys {\n  static weak() { this.bits = 1024; }\n}\nOld.weak();\n"}},

		{"nobody changes it", "4096 ok.js:2", nil},
		{"another class", "4096 ok.js:2", map[string]string{"other.js": "class Other { static bits = 1024; }\nOther.bits = 512;\nmodule.exports = { Other };\n"}},
		{"another class of that name", "4096 ok.js:2", map[string]string{"other.js": "class Keys { static bits = 1024; }\nKeys.bits = 512;\nclass Old extends Keys { static bits = 768; }\n"}},
		{"a local name", "4096 ok.js:2", map[string]string{"app.js": "const { Keys } = require('./keys');\nlet bits = 1024;\nbits = 512;\nrun({ bits: 768 });\n"}},
		{"only read", "4096 ok.js:2", map[string]string{"app.js": "const { Keys } = require('./keys');\nif (Keys.bits === 1024) console.log(Keys.bits);\n"}},
	})
	const sharpStatic = "using System.Security.Cryptography;\nnamespace Acme;\npublic static class Keys {\n  public static %sint Bits = 4096;\n  public static RSA Make() { return RSA.Create(Bits); }\n}\n"
	checkSizes(t, "csharp", map[string]string{"Keys.cs": sharpConst, "Ok.cs": "namespace Acme;\nclass Ok { object Go() { return Keys.Make(); } }\n"}, []sizeCase{
		{"a const", "4096 Ok.cs:2", map[string]string{"App.cs": "namespace Acme;\nclass Other { public static int Bits = 2048; }\nclass App { void Go() { Other.Bits = 1024; } }\n"}},
		{"a field that is set", "4096 Ok.cs:2, ? Ok.cs:2", map[string]string{"Keys.cs": fmt.Sprintf(sharpStatic, ""), "App.cs": "namespace Acme;\nclass App { void Go() { Keys.Bits = 1024; } }\n"}},
		{"a field that nobody can set", "4096 Ok.cs:2", map[string]string{"Keys.cs": fmt.Sprintf(sharpStatic, "readonly ")}},
	})
}

// A field that some other code fills has no size that is sure. One of another
// object with the same name says nothing.
func TestFieldsThatOthersFill(t *testing.T) {
	const program = "package main\n\nimport (\n\t\"encoding/json\"\n\t\"flag\"\n\n\t\"acme.io/shop/keys\"\n)\n\ntype order struct{ Bits int }\n\nfunc run(data []byte, from *json.Decoder) {\n\ts, o, bits := keys.New(2048), order{}, 0\n\t_, _ = o, bits\n\t%s\n\ts.Make()\n}\n"
	fills := func(line string) map[string]string { return map[string]string{"main.go": fmt.Sprintf(program, line)} }
	const open, sure = "? main.go:16 ok/ok.go:5", "2048 main.go:13, 4096 ok/ok.go:5"
	checkSizes(t, "go", map[string]string{"go.mod": "module acme.io/shop\n", "keys/keys.go": goSigner, "ok/ok.go": "package ok\n\nimport \"acme.io/shop/keys\"\n\nvar key, _ = keys.New(4096).Make()\n"}, []sizeCase{
		{"a flag", open, fills(`flag.IntVar(&s.Bits, "bits", 1024, "size")`)},
		{"JSON", open, fills(`json.Unmarshal(data, s)`)},
		{"JSON with its address", open, fills(`json.Unmarshal(data, &s)`)},
		{"JSON from a reader", open, fills(`from.Decode(s)`)},
		{"a pointer to the field", open, fills(`p := &s.Bits; *p = 1024`)},

		{"nothing", sure, fills(`// Nothing.`)},
		{"a flag of another object", sure, fills(`flag.IntVar(&o.Bits, "bits", 1024, "size")`)},
		{"a flag of its own", sure, fills(`flag.IntVar(&bits, "bits", 1024, "size")`)},
		{"JSON for another object", sure, fills(`json.Unmarshal(data, &o)`)},
		{"another object is set", sure, fills(`o.Bits = 1024`)},
	})
	const made = "import { Keys } from './keys';\nconst one = new Keys(2048);\none.make();\n"
	checkSizes(t, "typescript", map[string]string{"keys.ts": scriptClass, "ok.ts": "import { Keys } from './keys';\nnew Keys(4096).make();\n"}, []sizeCase{
		{"Object.assign", "? ok.ts:2", map[string]string{"app.ts": "import { Keys } from './keys';\nObject.assign(new Keys(2048), { bits: 1024 }).make();\n"}},
		{"Object.assign and a name", "? ok.ts:2", map[string]string{"app.ts": "import { Keys } from './keys';\nconst one = Object.assign(new Keys(2048), { bits: 1024 });\none.make();\n"}},
		{"a function with its type", "? app.ts:3 ok.ts:2", map[string]string{"app.ts": made, "weak.ts": "import { Keys } from './keys';\nexport function weaken(one: Keys) { one.bits = 1024; }\n"}},
		{"a function without a type", "? app.ts:3 ok.ts:2", map[string]string{"app.ts": made, "weak.ts": "import { Keys } from './keys';\nexport const old = new Keys(2048);\nexport function weaken(one: any) { one.bits = 1024; }\n"}},

		{"Object.assign for an empty object", "2048 app.ts:2, 4096 ok.ts:2", map[string]string{"app.ts": made, "weak.ts": "import { Keys } from './keys';\nexport const settings = Object.assign({}, { bits: 1024 });\n"}},
		{"Object.assign for another class", "2048 app.ts:2, 4096 ok.ts:2", map[string]string{"app.ts": made, "weak.ts": "import { Keys } from './keys';\nclass Other { bits = 1; }\nexport const other = Object.assign(new Other(), { bits: 1024 });\n"}},
		{"an object of a library", "2048 app.ts:2, 4096 ok.ts:2", map[string]string{"app.ts": made, "weak.ts": "import { Keys } from './keys';\nimport cakes from 'acme-cakes';\ncakes.bits = 1024;\nJSON.bits = 512;\n"}},
		{"another class", "2048 app.ts:2, 4096 ok.ts:2", map[string]string{"app.ts": made, "weak.ts": "import { Keys } from './keys';\nclass Other {\n  bits = 1;\n  set() { this.bits = 1024; }\n}\nexport function weaken(one: Other) { one.bits = 1024; }\n"}},
	})
}
