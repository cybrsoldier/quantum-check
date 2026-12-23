// SPDX-License-Identifier: Apache-2.0

package code

import (
	"fmt"
	"maps"
	"path"
	"strings"
	"testing"
)

// The classes keep the size in a field, and the functions take it as it is.
const (
	pythonClass = "from cryptography.hazmat.primitives.asymmetric import rsa\ndef make(bits):\n    return rsa.generate_private_key(65537, bits)\n"
	pythonKept  = "from cryptography.hazmat.primitives.asymmetric import rsa\nclass Keys:\n    def __init__(self, bits):\n        self.bits = bits\n    def new(self):\n        return rsa.generate_private_key(65537, self.bits)\n"
	scriptClass = "import crypto from 'crypto';\nexport class Keys {\n  constructor(public bits: number) {}\n  make() { return crypto.generateKeyPairSync('rsa', { modulusLength: this.bits }); }\n}\n"
	sharpClass  = "using System.Security.Cryptography;\nnamespace Acme;\npublic class Keys {\n  int bits;\n  public Keys(int bits) { this.bits = bits; }\n  public int Bits { get { return bits; } set { bits = value; } }\n  public RSA Make() { return RSA.Create(bits); }\n}\n"
	sharpPlain  = "using System.Security.Cryptography;\nnamespace Acme;\npublic class Keys {\n  readonly int bits;\n  public Keys(int bits) { this.bits = bits; }\n  public RSA Make() { return RSA.Create(bits); }\n}\n"
	goSigner    = "package keys\n\nimport (\n\t\"crypto/rand\"\n\t\"crypto/rsa\"\n)\n\ntype Signer struct{ Bits int }\n\nfunc New(bits int) *Signer { return &Signer{Bits: bits} }\n\nfunc (s *Signer) Make() (*rsa.PrivateKey, error) { return rsa.GenerateKey(rand.Reader, s.Bits) }\n"
)

// Every use of a function that is no call which is followed keeps the finding
// without a size, whatever form it has. The ones that do nothing with it do not.
func TestUsesThatAreNoCalls(t *testing.T) {
	type use struct{ name, file, text string }
	for _, group := range []struct {
		name  string
		files map[string]string // They have a call with 4096.
		open  []use
		done  []use
	}{
		{"python", map[string]string{"keys.py": pythonClass, "ok.py": "from keys import make\nmake(4096)\n"}, []use{
			{"a list", "app.py", "from keys import make\nALL = [make]\n"},
			{"an argument", "app.py", "from keys import make\nregister('rsa', make)\n"},
			{"a longer name", "app.py", "from keys import make\nmake.delay(1024)\n"},
			{"one of two", "app.py", "from keys import make\nbuild = make if big else other\nbuild(1024)\n"},
			{"an attribute of a class", "app.py", "import keys\nclass App:\n    build = keys.make\n    def go(self):\n        self.build(1024)\n"},
			{"a lambda", "app.py", "from keys import make\npick = lambda: make\npick()(1024)\n"},
			{"a text on more lines", "app.py", "from keys import make\nprint(f'''\n  one\n  {make(1024)}\n''')\n"},
			{"the whole module", "app.py", "import keys\nsetup(keys)\n"},
			{"the whole module by another name", "app.py", "import keys as other\nKINDS = {\n    'rsa': other,\n}\n"},
			{"partial", "app.py", "import functools\nimport keys\nsmall = functools.partial(keys.make, 1024)\n"},
			{"given by a function", "pick.py", "from keys import make\ndef pick(kind):\n    if kind:\n        return make\n    return None\n"},
		}, []use{
			{"brought in", "app.py", "from keys import make as build\n"},
			{"a comment and a text", "app.py", "from keys import make\n# make a key with make\nprint('make')\n"},
			{"taken away", "app.py", "from keys import make\ndel make\n"},
			{"a list for others", "app.py", "from keys import make\n__all__ = ['make']\n"},
			{"another make", "app.py", "from tools import make\nregister(make)\n"},
			{"a module that is brought in", "app.py", "from . import (\n    keys,\n    users,\n)\nsetup(users)\n"},
		}},
		{"python class", map[string]string{"keys.py": pythonKept, "ok.py": "from keys import Keys\nKeys(4096).new()\n"}, []use{
			{"an attribute of a class", "app.py", "from keys import Keys\nclass App:\n    keys_class = Keys\n"},
			{"its own type", "app.py", "from keys import Keys\nclass Weak(Keys):\n    def copy(self):\n        return type(self)(1024)\n"},
			{"its own class", "app.py", "from keys import Keys\nclass Weak(Keys):\n    def copy(self):\n        return self.__class__(1024)\n"},
		}, []use{
			{"a type", "app.py", "from keys import Keys\ndef go(keys: Keys) -> Keys:\n    return keys\n"},
			{"a question", "app.py", "from keys import Keys\nif isinstance(one, Keys): pass\n"},
			{"a list of types", "app.py", "from keys import Keys\ndef go(all: list[Keys]): pass\n"},
		}},
		{"javascript", map[string]string{"keys.js": nodeKeys + "module.exports = { make };\n"}, []use{
			{"a list", "app.js", "const { make } = require('./keys');\nconst all = [make];\n"},
			{"an argument", "app.js", "const { make } = require('./keys');\npool.map(make, sizes);\n"},
			{"a table", "app.js", "const keys = require('./keys');\nconst kinds = { rsa: keys.make };\n"},
			{"an entry of a table", "app.js", "const { make } = require('./keys');\nkinds['rsa'] = make;\n"},
			{"a name put together", "app.js", "const keys = require('./keys');\nkeys['ma' + ke](1024);\n"},
			{"a name in backquotes", "app.js", "const keys = require('./keys');\nkeys[`${kind}Key`](1024);\n"},
			{"a name in a variable", "app.js", "const keys = require('./keys');\nkeys[kind](1024);\n"},
			{"one of two", "app.js", "const { make } = require('./keys');\nlet build = other;\nif (rsa) build = make;\nbuild(1024);\n"},
			{"set in a function", "app.js", "const { make } = require('./keys');\nlet build = null;\nfunction init() { build = make; }\nfunction go() { return build(1024); }\n"},
			{"an arrow", "app.js", "const { make } = require('./keys');\nconst pick = kind => make;\n"},
			{"a field", "app.js", "const { make } = require('./keys');\nclass App { build = make; go() { return this.build(1024); } }\n"},
			{"this of a function", "app.js", "const keys = require('./keys');\nfunction App() { this.keys = keys; }\nApp.prototype.go = function () { return this.keys.make(1024); };\n"},
			{"the whole module", "app.js", "const keys = require('./keys');\nrequire('./setup')(keys);\n"},
			{"a name on more lines", "app.js", "const keys = require('./keys');\nrun(\n  keys\n    .make\n);\n"},
			{"a text on more lines", "app.js", "const { make } = require('./keys');\nconsole.log(`\n  one\n  ${make(1024)}\n`);\n"},
			{"an element of a page", "app.jsx", "import { make } from './keys';\nexport const Page = () => (\n  <div>\n    <button onClick={() => make(1024)}>New</button>\n  </div>\n);\n"},
			{"one case", "pick.js", "const { make } = require('./keys');\nexports.pick = kind => { switch (kind) { case 'rsa': return make; } };\n"},
			{"a module without a name", "app.js", "require('$lib/keys')[kind](1024);\nregister(require('./keys').make);\n"},
		}, []use{
			{"for others", "app.js", "const { make } = require('./keys');\nmodule.exports = { make };\n"},
			{"for others by name", "app.js", "export { make } from './keys';\n"},
			{"for others by itself", "app.js", "const { make } = require('./keys');\nexports.make = make;\n"},
			{"a question", "app.js", "const { make } = require('./keys');\nif (typeof make === 'function') {}\n"},
			{"another make", "app.js", "const { make } = require('./tools');\nregister(make);\n"},
			{"a key", "app.js", "const keys = require('./keys');\nconst settings = { make: true };\n"},
			{"words of a page", "app.jsx", "import { make } from './keys';\nexport const Page = () => <p title=\"make\">make a key</p>;\n"},
		}},
		{"typescript class", map[string]string{"keys.ts": scriptClass, "ok.ts": "import { Keys } from './keys';\nnew Keys(4096).make();\n"}, []use{
			{"a class without a name", "app.ts", "import { Keys } from './keys';\nexport default class extends Keys {}\n"},
			{"its own class", "app.ts", "import { Keys } from './keys';\nclass Weak extends Keys { copy() { return new this.constructor(1024); } }\n"},
			{"a list", "app.ts", "import { Keys } from './keys';\nexport const all = [Keys];\n"},
			{"a namespace", "app.ts", "import { Keys } from './keys';\nnamespace App { export const Kind = Keys; }\nnew App.Kind(1024);\n"},
		}, []use{
			{"a type", "app.ts", "import { Keys } from './keys';\nexport function go(keys: Keys): Keys { return keys; }\n"},
			{"a field with a type", "app.ts", "import { Keys } from './keys';\nclass App { keys?: Keys; all: Keys[] = []; }\n"},
			{"a question", "app.ts", "import { Keys } from './keys';\nif (one instanceof Keys) {}\n"},
		}},
		{"csharp", map[string]string{"Keys.cs": sharpPlain, "Ok.cs": "namespace Acme;\nclass Ok { RSA Go() { return new Keys(4096).Make(); } }\n"}, []use{
			{"an answer", "App.cs", "namespace Acme;\nclass App { object Go() { return Use(keys: new(1024)); } }\n"},
			{"an argument", "App.cs", "namespace Acme;\nclass App { void Go() { Use(new(1024)); } }\n"},
			{"one of two", "App.cs", "namespace Acme;\nclass App { void Go(Keys one) { Use(one ?? new(1024)); } }\n"},
		}, []use{
			{"a type", "App.cs", "namespace Acme;\nclass App { Keys keys; Keys Go(Keys one) { return one; } }\n"},
			{"another new", "App.cs", "namespace Acme;\nclass App { void Go() { Use(new(1024, 5, 6)); } }\n"},
		}},
		{"csharp function", map[string]string{"Keys.cs": sharpKeys}, []use{
			{"an argument", "App.cs", "namespace Acme;\nclass App { void Go() { Run(Keys.Make); } }\n"},
			{"a delegate", "App.cs", "namespace Acme;\nclass App { static Func<int, RSA> make = Keys.Make; }\n"},
			{"a text", "App.cs", "namespace Acme;\nclass App { string Go() { return $\"one {Keys.Make(1024)}\"; } }\n"},
		}, []use{
			{"its name", "App.cs", "namespace Acme;\nclass App { string Go() { return nameof(Keys.Make); } }\n"},
		}},
		{"go", map[string]string{"go.mod": "module acme.io/shop\n", "keys/keys.go": goKeys}, []use{
			{"a table", "app/app.go", "package app\n\nimport \"acme.io/shop/keys\"\n\nvar kinds = map[string]any{\"rsa\": keys.Make}\n"},
			{"an argument", "app/app.go", "package app\n\nimport \"acme.io/shop/keys\"\n\nfunc Go() { run(keys.Make) }\n"},
			{"a channel", "app/app.go", "package app\n\nimport \"acme.io/shop/keys\"\n\nfunc Go(all chan any) { all <- keys.Make }\n"},
			{"a field", "app/app.go", "package app\n\nimport \"acme.io/shop/keys\"\n\nfunc Go(app *App) { app.make = keys.Make }\n"},
		}, []use{
			{"another make", "app/app.go", "package app\n\nimport \"acme.io/shop/tools\"\n\nfunc Go() { run(tools.Make) }\n"},
		}},
		{"go type", map[string]string{"go.mod": "module acme.io/shop\n", "keys/keys.go": goSigner, "ok/ok.go": "package ok\n\nimport \"acme.io/shop/keys\"\n\nvar key, _ = keys.New(4096).Make()\n"}, []use{
			{"made in the package", "keys/more.go", "package keys\n\nfunc Weak() *Signer { return &Signer{Bits: 1024} }\n"},
			{"made without names", "keys/more.go", "package keys\n\nfunc Weak() *Signer { return &Signer{1024} }\n"},
			{"made in another package", "app/app.go", "package app\n\nimport \"acme.io/shop/keys\"\n\nvar weak = &keys.Signer{Bits: 1024}\n"},
			{"made in a list", "keys/more.go", "package keys\n\nvar all = []Signer{{Bits: 1024}}\n"},
			{"made in a table", "keys/more.go", "package keys\n\nvar all = map[string]*Signer{\"weak\": {Bits: 1024}}\n"},
		}, []use{
			{"made empty", "keys/more.go", "package keys\n\nfunc Empty() *Signer { return &Signer{} }\n"},
			{"a type", "app/app.go", "package app\n\nimport \"acme.io/shop/keys\"\n\nfunc Go(one *keys.Signer) { one.Make() }\n"},
		}},
	} {
		for i, list := range [][]use{group.open, group.done} {
			want := []string{"4096, ?", "4096"}[i]
			for _, one := range list {
				t.Run(group.name+", "+one.name, func(t *testing.T) {
					t.Parallel()
					files := maps.Clone(group.files)
					files[one.file] = one.text
					if strings.HasPrefix(path.Base(one.file), "pick") { // The file that calls it does not name the function.
						files["use"+path.Ext(one.file)] = map[string]string{".py": "from pick import pick\npick('rsa')(1024)\n", ".js": "const { pick } = require('./pick');\npick('rsa')(1024);\n"}[path.Ext(one.file)]
					}
					if got := withoutPlaces(sizesOf(t, files)); got != want {
						t.Errorf("got %q, want %q", got, want)
					}
				})
			}
		}
	}
}

// withoutPlaces leaves the callers out.
func withoutPlaces(sizes string) string {
	list := strings.Split(sizes, ", ")
	for i, one := range list {
		list[i], _, _ = strings.Cut(one, " ")
	}
	return strings.Join(list, ", ")
}

// A field that gets another value in some other place does not have the one
// that the object was made with.
func TestFieldsThatChangeElsewhere(t *testing.T) {
	for _, test := range []struct {
		name, want string
		files      map[string]string
	}{
		{"a method in another file in Go", "?", map[string]string{"go.mod": "module acme.io/shop\n", "keys/keys.go": goSigner, "keys/up.go": "package keys\n\nfunc (s *Signer) Up() { s.Bits = 4096 }\n",
			"app/app.go": "package app\n\nimport \"acme.io/shop/keys\"\n\nfunc Go() {\n\ts := keys.New(1024)\n\ts.Up()\n\ts.Make()\n}\n"}},
		{"a property in C#", "?", map[string]string{"Keys.cs": sharpClass, "App.cs": "namespace Acme;\nclass App { void Go() { var k = new Keys(4096); k.Bits = 1024; k.Make(); } }\n"}},
		{"a property with an arrow in C#", "?", map[string]string{"Keys.cs": strings.Replace(sharpClass, "set { bits = value; }", "set => bits = value;", 1), "App.cs": "namespace Acme;\nclass App { void Go() { new Keys(4096).Make(); } }\n"}},
		{"a property that only gives in C#", "4096", map[string]string{"Keys.cs": strings.Replace(sharpClass, "set { bits = value; }", "", 1), "App.cs": "namespace Acme;\nclass App { void Go() { new Keys(4096).Make(); } }\n"}},
		{"a field with a value in C#", "4096", map[string]string{"Keys.cs": strings.Replace(sharpPlain, "int bits;", "int bits = 2048;", 1), "App.cs": "namespace Acme;\nclass App { void Go() { new Keys(4096).Make(); } }\n"}},
		{"a class in a class in C#", "1024, 4096", map[string]string{"Keys.cs": strings.Replace(sharpPlain, "  public RSA Make", "  class Small {\n    int bits = 1024;\n    RSA Make() { return RSA.Create(bits); }\n  }\n  public RSA Make", 1),
			"App.cs": "namespace Acme;\nclass App { void Go() { new Keys(4096).Make(); } }\n"}},
		{"a small function in a field in C#", "4096, ?, ?", map[string]string{"Keys.cs": strings.Replace(sharpPlain, "  public RSA Make", "  static Func<int, RSA> a = bits => RSA.Create(bits);\n  static Func<int, RSA> b = (int bits) => { return RSA.Create(bits); };\n  public RSA Make", 1),
			"App.cs": "namespace Acme;\nclass App { void Go() { new Keys(4096).Make(); } }\n"}},
		{"a record in C#", "4096", map[string]string{"Keys.cs": "using System.Security.Cryptography;\nnamespace Acme;\npublic record Keys(int Bits) {\n  public RSA Make() => RSA.Create(Bits);\n}\n", "App.cs": "namespace Acme;\nclass App { void Go() { new Keys(4096).Make(); } }\n"}},
		{"a record with another value in C#", "?", map[string]string{"Keys.cs": "using System.Security.Cryptography;\nnamespace Acme;\npublic record Keys(int Bits) {\n  public RSA Make() => RSA.Create(Bits);\n}\n",
			"App.cs": "namespace Acme;\nclass App { void Go() { var k = new Keys(4096) with { Bits = 1024 }; k.Make(); } }\n"}},
		{"values after the brackets in C#", "?", map[string]string{"Keys.cs": "using System.Security.Cryptography;\nnamespace Acme;\npublic class Keys {\n  public int Bits;\n  public Keys(int bits) { Bits = bits; }\n  public RSA Make() { return RSA.Create(Bits); }\n}\n",
			"App.cs": "namespace Acme;\nclass App { void Go() { new Keys(4096) { Bits = 1024 }.Make(); } }\n"}},
		{"Object.assign", "?", map[string]string{"keys.ts": scriptClass, "app.ts": "import { Keys } from './keys';\nconst k = new Keys(4096);\nObject.assign(k, { bits: 1024 });\nk.make();\n"}},
		{"a name in brackets", "?", map[string]string{"keys.ts": scriptClass, "app.ts": "import { Keys } from './keys';\nconst k = new Keys(4096);\nk['bits'] = 1024;\nk.make();\n"}},
		{"a field of a class made from it in TypeScript", "?", map[string]string{"keys.ts": scriptClass, "app.ts": "import { Keys } from './keys';\nclass Weak extends Keys { bits = 1024; }\nnew Weak(4096).make();\n"}},
		{"setattr", "?", map[string]string{"keys.py": pythonKept, "app.py": "from keys import Keys\nk = Keys(4096)\nsetattr(k, 'bits', 1024)\nk.new()\n"}},
		{"a field of a class made from it in Python", "?", map[string]string{"keys.py": pythonKept, "app.py": "from keys import Keys\nclass Weak(Keys):\n    bits = 1024\nWeak(4096).new()\n"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			if got := withoutPlaces(sizesOf(t, test.files)); got != test.want {
				t.Errorf("got %q, want %q", got, test.want)
			}
		})
	}
}

// A call through an interface, or through the class that others are made from,
// is found or keeps the finding. Its file does not name the class behind it.
func TestCallsOfWhatIsBehind(t *testing.T) {
	const typed = "export interface Maker { make(bits: number): unknown }\n"
	const keys = "import crypto from 'crypto';\nimport { Maker } from './types';\nexport class Keys implements Maker {\n  make(bits: number) { return crypto.generateKeyPairSync('rsa', { modulusLength: bits }); }\n}\nnew Keys().make(4096);\n"
	const app = "import { Maker } from './types';\nexport class App {\n  constructor(private maker: Maker) {}\n  run() { return this.maker.make(1024); }\n}\n"
	const python = "from cryptography.hazmat.primitives.asymmetric import rsa\nfrom base import Maker\nclass Keys(Maker):\n    def make(self, bits):\n        return rsa.generate_private_key(65537, bits)\nKeys().make(4096)\n"
	for _, test := range []struct {
		name, want string
		files      map[string]string
	}{
		{"an interface with one class", "1024 app.ts:4, 4096", map[string]string{"types.ts": typed, "keys.ts": keys, "app.ts": app}},
		{"an interface with two", "4096, ?", map[string]string{"types.ts": typed, "keys.ts": keys, "app.ts": app, "other.ts": "import { Maker } from './types';\nexport class Other implements Maker { make(bits: number) { return bits; } }\n"}},
		{"an abstract class", "4096, ?", map[string]string{"types.ts": "export abstract class Maker { abstract make(bits: number): unknown; }\n", "keys.ts": strings.Replace(keys, "implements", "extends", 1), "app.ts": app}},
		{"a call in the class above", "4096, ?", map[string]string{"types.ts": "export abstract class Maker {\n  run() { return this.make(1024); }\n  abstract make(bits: number): unknown;\n}\n", "keys.ts": strings.Replace(keys, "implements", "extends", 1)}},
		{"a class above in Python", "4096, ?", map[string]string{"base.py": "class Maker:\n    def make(self, bits):\n        raise NotImplementedError\n", "keys.py": python, "app.py": "from base import Maker\ndef run(maker: Maker):\n    return maker.make(1024)\n"}},
		{"a call in the class above in Python", "4096, ?", map[string]string{"base.py": "class Maker:\n    def run(self):\n        return self.make(1024)\n", "keys.py": python}},
		{"the class above itself", "4096", map[string]string{"base.py": "class Maker:\n    def make(self, bits):\n        return None\n", "keys.py": python, "app.py": "from base import Maker\nclass Other(Maker):\n    def make(self, bits):\n        return super().make(1024)\n"}},
		{"a call in the class above in C#", "4096, ?", map[string]string{"Maker.cs": "namespace Acme;\npublic abstract class Maker {\n  public object Run() { return Make(1024); }\n  protected abstract object Make(int bits);\n}\n",
			"Keys.cs": "using System.Security.Cryptography;\nnamespace Acme;\npublic class Keys : Maker {\n  protected override object Make(int bits) { return RSA.Create(bits); }\n  public object Own() { return Make(4096); }\n}\n"}},
		{"an interface of Go", "4096 app/app.go:5, ?", map[string]string{"go.mod": "module acme.io/shop\n", "keys/keys.go": goMaker, "app/app.go": "package app\n\nimport \"acme.io/shop/keys\"\n\nfunc Go(one *keys.Maker) { one.Make(4096) }\n",
			"run/run.go": "package run\n\ntype maker interface {\n\tMake(bits int) (any, error)\n}\n\nfunc Go(one maker) { one.Make(1024) }\n"}},
		{"another interface of Go", "4096 app/app.go:5", map[string]string{"go.mod": "module acme.io/shop\n", "keys/keys.go": goMaker, "app/app.go": "package app\n\nimport \"acme.io/shop/keys\"\n\nfunc Go(one *keys.Maker) { one.Make(4096) }\n",
			"run/run.go": "package run\n\ntype maker interface {\n\tBuild(bits int) (any, error)\n}\n\nfunc Go(one maker) { one.Build(1024) }\n"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			if got := sizesOf(t, test.files); got != test.want {
				t.Errorf("got %q, want %q", got, test.want)
			}
		})
	}
}

// A function that only hands a method on is no use of a library. The method has
// its finding where the caller writes it, and one is enough.
func TestMethodsThatAreOnlyHandedOn(t *testing.T) {
	const library = "package jose\n\ntype SignatureAlgorithm string\n\nconst RS256 = SignatureAlgorithm(\"RS256\")\n\nfunc ParseSigned(text string, methods []SignatureAlgorithm) error {\n\treturn parse(text, methods)\n}\n\n" +
		"func parse(text string, methods []SignatureAlgorithm) error { return nil }\n"
	files := map[string]string{
		"go.mod":      "module github.com/go-jose/go-jose/v4\n",
		"jws.go":      library,
		"jws_test.go": "package jose\n\nimport \"testing\"\n\nfunc TestParse(t *testing.T) { ParseSigned(\"text\", []SignatureAlgorithm{\"RS256\"}) }\n",
		"cmd/main.go": "package main\n\nimport \"github.com/go-jose/go-jose/v4\"\n\nvar all = []jose.SignatureAlgorithm{\n\tjose.RS256,\n}\n\nfunc main() { jose.ParseSigned(\"text\", all) }\n",
	}
	options := Defaults()
	options.ShowPaths = true
	var found []string
	for _, item := range scanFiles(t, files, options).Observations {
		found = append(found, fmt.Sprintf("%s:%d %s", item.Locator, item.Line, item.Algorithm))
	}
	if got, want := strings.Join(found, ", "), "cmd/main.go:6 RSA, jws.go:5 RSA, jws_test.go:5 RSA"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}
