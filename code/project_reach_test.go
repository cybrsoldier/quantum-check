// SPDX-License-Identifier: Apache-2.0

package code

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// These functions make a key with the size that a caller gives. Each calls
// itself with 4096 bits, so a size of another file must not go missing.
const (
	scriptKeys = "import crypto from 'crypto';\nexport function make(bits) { return crypto.generateKeyPairSync('rsa', { modulusLength: bits }); }\nmake(4096);\n"
	nodeKeys   = "const crypto = require('crypto');\nfunction make(bits) { return crypto.generateKeyPairSync('rsa', { modulusLength: bits }); }\nmake(4096);\n"
	pythonKeys = "from cryptography.hazmat.primitives.asymmetric import rsa\ndef make(bits):\n    return rsa.generate_private_key(65537, bits)\nmake(4096)\n"
	goKeys     = "package keys\n\nimport (\n\t\"crypto/rand\"\n\t\"crypto/rsa\"\n)\n\nfunc Make(bits int) (*rsa.PrivateKey, error) { return rsa.GenerateKey(rand.Reader, bits) }\n\nvar own, _ = Make(4096)\n"
	goMaker    = "package keys\n\nimport (\n\t\"crypto/rand\"\n\t\"crypto/rsa\"\n)\n\ntype Maker struct{}\n\nfunc (m *Maker) Make(bits int) (*rsa.PrivateKey, error) { return rsa.GenerateKey(rand.Reader, bits) }\n"
	sharpKeys  = "using System.Security.Cryptography;\nnamespace Acme;\npublic static class Keys {\n  public static RSA Make(int bits) { return RSA.Create(bits); }\n  public static RSA Own() { return Make(4096); }\n}\n"
)

// sizesOf gives the sizes that a scan shows with their callers. A ? is a
// finding without a size.
func sizesOf(t *testing.T, files map[string]string) string {
	t.Helper()
	var list []string
	options := Defaults()
	options.ShowPaths = true
	for _, item := range scanFiles(t, files, options).Observations {
		one := "?"
		if item.Bits != 0 {
			one = fmt.Sprint(item.Bits)
		} else if item.Algorithm != "RSA" {
			one = item.Algorithm
		}
		for _, caller := range item.Callers {
			if caller.Locator != item.Locator {
				one += fmt.Sprintf(" %s:%d", caller.Locator, caller.Line)
			}
		}
		list = append(list, one)
	}
	slices.Sort(list)
	return strings.Join(list, ", ")
}

func TestWaysFromFileToFile(t *testing.T) {
	const found, open = "1024 %s, 4096", "4096, ?"
	module := "module acme.io/shop\n"
	for _, test := range []struct {
		name, want string
		files      map[string]string
	}{
		{"four files", "app.js:2", map[string]string{"crypto/keys.js": scriptKeys, "crypto/index.js": "export * from './keys';\n", "services/index.js": "export * from '../crypto';\n", "shared/index.js": "export * from '../services';\n",
			"app.js": "import { make } from './shared';\nmake(1024);\n"}},
		{"modules of Node in a row", "app.js:2", map[string]string{"keys.js": nodeKeys + "module.exports = { make };\n", "a.js": "module.exports = require('./keys');\n", "b.js": "module.exports = { ...require('./a'), other };\n",
			"app.js": "const { make } = require('./b');\nmake(1024);\n"}},
		{"a wrapper around the file", "app.js:1", map[string]string{"keys.js": "(function () {\n" + nodeKeys + "module.exports = { make: make };\n})();\n", "app.js": "require('./keys').make(1024);\n"}},
		{"a file name with a dot", "src/app.ts:2", map[string]string{"src/lib/keys.service.ts": scriptKeys, "src/app.ts": "import { make } from 'src/lib/keys.service';\nmake(1024);\n"}},
		{"another name", "app.js:2", map[string]string{"keys.js": nodeKeys + "module.exports = { make };\n", "lib/index.js": "exports.build = require('../keys').make;\n",
			"app.js": "const { build: weak } = require('./lib');\nweak(1024);\n"}},
		{"a default with another name", "app.js:2", map[string]string{"keys.js": strings.Replace(scriptKeys, "export function", "export default function", 1), "lib/index.js": "export { default as rsaKey } from '../keys';\n",
			"app.js": "import { rsaKey } from './lib';\nrsaKey(1024);\n"}},
		{"a default that is passed on", "src/app.js:2", map[string]string{"src/lib/keys.js": strings.Replace(scriptKeys, "export function", "function", 1) + "export default make;\n", "src/lib/index.js": "export { default } from './keys';\n",
			"src/app.js": "import rsaKey from '@/lib';\nrsaKey(1024);\n"}},
		{"the file of the whole folder", "src/deep/app.js:2", map[string]string{"src/index.js": strings.Replace(scriptKeys, "export function", "export default function", 1), "src/deep/app.js": "import rsaKey from '@/';\nrsaKey(1024);\n"}},
		{"what stands around a path", "app.js:2", map[string]string{"keys.js": scriptKeys, "app.js": "const { make } = await import(/* webpackChunkName: \"keys\" */ './keys');\nmake(1024);\n"}},
		{"types in types", "app.ts:2", map[string]string{"keys.ts": scriptKeys, "lib/index.ts": "export * from '../keys';\n", "app.ts": "import { make } from './lib';\nmake<Map<string, Array<number>>>(1024);\n"}},
		{"import with an equals sign", "app.ts:2", map[string]string{"keys.ts": scriptKeys, "app.ts": "import keys = require('./keys');\nkeys.make(1024);\n"}},
		{"other endings", "app.mts:2", map[string]string{"keys.mts": scriptKeys, "app.mts": "import { make } from './keys.mjs';\nmake(1024);\n"}},
		{"a folder from a setting", "src/app.ts:2", map[string]string{"src/shared/keys.ts": scriptKeys, "src/app.ts": "import { make } from 'shared/keys';\nmake(1024);\n"}},
		{"get as a name", "app.js:2", map[string]string{"keys.js": strings.ReplaceAll(scriptKeys, "make", "get"), "app.js": "import { get } from './keys';\nget(1024);\n"}},
		{"what a call gives", "app.js:3", map[string]string{"keys.js": scriptKeys, "app.js": "import { make } from './keys';\nfunction get() { return make; }\nget()(1024);\n"}},

		{"a package that only has a name", "", map[string]string{"packages/keys/src/index.js": scriptKeys, "packages/app/main.js": "import { make } from '@acme/keys';\nmake(1024);\n"}},
		{"what a function gives back", "", map[string]string{"keys.js": "module.exports = () => {\n" + nodeKeys + "return { make };\n};\n", "app.js": "const { make } = require('./keys')();\nmake(1024);\n"}},
		{"a name in a text", "", map[string]string{"keys.js": scriptKeys, "app.js": "import * as keys from './keys';\nkeys['make'](1024);\n"}},
		{"only when it is there", "", map[string]string{"keys.js": scriptKeys, "app.js": "import * as keys from './keys';\nkeys.make?.(1024);\n"}},
		{"one of several", "", map[string]string{"keys.js": scriptKeys, "lib.js": "export * from './keys';\n", "app.js": "import * as keys from './lib';\nconst build = small ? keys.make : other;\nbuild(1024);\n"}},
		{"a function by its name in a text", "", map[string]string{"keys.js": scriptKeys, "app.js": "import * as keys from './keys';\nconst build = keys['make'];\nbuild(1024);\n"}},
		{"an object without a name", "", map[string]string{"keys.js": scriptKeys, "app.js": "import * as keys from './keys';\nconst all = [keys];\nall[0].make(1024);\n"}},
		{"a path that is put together", "", map[string]string{"keys.js": nodeKeys + "exports.make = make;\n", "app.js": "const keys = require(path.join(__dirname, 'keys'));\nkeys.make(1024);\n"}},
		{"another value later", "", map[string]string{"keys.js": nodeKeys + "let build = make;\nexports.use = (other) => { build = other; };\nexports.run = () => build(1024);\n"}},
		{"given to a function", "", map[string]string{"keys.js": scriptKeys, "lib/index.js": "export * from '../keys';\n", "app.js": "import { make } from './lib';\n[1024].map(make);\n"}},

		{"three files of Python", "app.py:2", map[string]string{"keys.py": pythonKeys, "a.py": "from keys import *\n", "b.py": "from a import *\n", "app.py": "from b import *\nmake(1024)\n"}},
		{"a function in a function", "app.py:2", map[string]string{"keys.py": "def factory():\n    " + strings.ReplaceAll(strings.TrimSpace(pythonKeys), "\n", "\n    ") + "\n    return make\n", "built.py": "from keys import factory\nmake = factory()\n",
			"app.py": "from built import make\nmake(1024)\n"}},
		{"more on one line", "app.py:3", map[string]string{"keys.py": pythonKeys, "app.py": "import os; import keys\n\nkeys.make(1024)\n"}},
		{"another root folder", "web/app.py:2", map[string]string{"auth/acme/__init__.py": "", "auth/acme/keys.py": pythonKeys, "web/app.py": "from acme.keys import make\nmake(1024)\n"}},
		{"a list of names that is put together", "app.py:2", map[string]string{"keys.py": "__all__ = ['other'] + ['make']\n" + pythonKeys, "app.py": "from keys import *\nmake(1024)\n"}},
		{"a list with one name", "app.py:2", map[string]string{"keys.py": "__all__ = ['make']\n" + pythonKeys, "app.py": "from keys import *\nmake(1024)\n"}},
		{"given to a function in Python", "", map[string]string{"keys.py": pythonKeys, "app.py": "from keys import make\npool.map(make, sizes)\n"}},
		{"in a table in Python", "", map[string]string{"keys.py": pythonKeys, "app.py": "import keys\nKINDS = {'rsa': keys.make}\nKINDS['rsa'](1024)\n"}},
		{"in a field in Python", "", map[string]string{"keys.py": pythonKeys, "app.py": "import keys\nclass App:\n    def __init__(self):\n        self.build = keys.make\n    def run(self):\n        self.build(1024)\n"}},
		{"set for the whole file", "", map[string]string{"keys.py": pythonKeys, "app.py": "import keys\nbuild = None\ndef setup():\n    global build\n    build = keys.make\nsetup()\nbuild(1024)\n"}},

		{"a module in a module", "app/app.go:5", map[string]string{"go.mod": module, "keys/go.mod": "module acme.io/keys/v2\n", "keys/keys.go": goKeys, "app/app.go": "package app\n\nimport \"acme.io/keys/v2\"\n\nvar key, _ = keys.Make(1024)\n"}},
		{"an import with a dot", "app/app.go:5", map[string]string{"go.mod": module, "keys/keys.go": goKeys, "app/app.go": "package app\n\nimport . \"acme.io/shop/keys\"\n\nvar key, _ = Make(1024)\n"}},
		{"a variable of another package", "app/app.go:5", map[string]string{"go.mod": module, "keys/keys.go": goKeys, "lib/lib.go": "package lib\n\nimport \"acme.io/shop/keys\"\n\nvar New = keys.Make\n",
			"app/app.go": "package app\n\nimport \"acme.io/shop/lib\"\n\nvar key, _ = lib.New(1024)\n"}},
		{"given to a function in Go", "", map[string]string{"go.mod": module, "keys/keys.go": goKeys, "app/app.go": "package app\n\nimport \"acme.io/shop/keys\"\n\nvar key = try(keys.Make, 1024)\n"}},
		{"in a field in Go", "", map[string]string{"go.mod": module, "keys/keys.go": goKeys, "app/app.go": "package app\n\nimport \"acme.io/shop/keys\"\n\nvar maker = Maker{Make: keys.Make}\n"}},

		{"types in types in C#", "App.cs:2", map[string]string{"Keys.cs": sharpKeys, "App.cs": "using Acme;\nclass App { void Run() { Keys.Make<List<int>>(1024); } }\n"}},
		{"given to a function in C#", "", map[string]string{"Keys.cs": sharpKeys, "App.cs": "using Acme;\nclass App { void Run() { sizes.Select(Keys.Make); } }\n"}},
		{"in a field in C#", "", map[string]string{"Keys.cs": sharpKeys, "App.cs": "using Acme;\nclass App { static readonly Func<int, RSA> Build = Keys.Make; }\n"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			want := open
			if test.want != "" {
				want = fmt.Sprintf(found, test.want)
			}
			if got := sizesOf(t, test.files); got != want {
				t.Errorf("got %q, want %q", got, want)
			}
		})
	}
	for name, files := range map[string]map[string]string{
		"a name for a type":   {"lib/lib.go": "package lib\n\nimport \"acme.io/shop/keys\"\n\ntype M = keys.Maker\n", "app/app.go": "package app\n\nimport \"acme.io/shop/lib\"\n\nfunc Run(m *lib.M) { m.Make(1024) }\n"},
		"an object in a type": {"lib/lib.go": "package lib\n\nimport \"acme.io/shop/keys\"\n\ntype A struct{ Maker *keys.Maker }\n", "app/app.go": "package app\n\nimport \"acme.io/shop/lib\"\n\nfunc Run(a *lib.A) { a.Maker.Make(1024) }\n"},
	} {
		t.Run(name, func(t *testing.T) {
			files["go.mod"], files["keys/keys.go"] = module, goMaker
			if got := sizesOf(t, files); got != "1024 app/app.go:5" {
				t.Errorf("got %q", got)
			}
		})
	}
}

// new("MD5") has its type in front of the name.
func TestObjectsMadeWithoutTheirType(t *testing.T) {
	const hasher = "using System.Security.Cryptography;\nnamespace Acme;\npublic class Hasher {\n  readonly string name;\n  public Hasher(string name) { this.name = name; }\n" +
		"  public byte[] Sign(byte[] data) { return HashAlgorithm.Create(name).ComputeHash(data); }\n}\n"
	for name, app := range map[string]string{
		"a field":    "using Acme;\nclass App { private readonly Hasher one = new(\"MD5\"); }\n",
		"a property": "using Acme;\nclass App { public Hasher One { get; } = new(\"MD5\"); }\n",
	} {
		if got := sizesOf(t, map[string]string{"Hasher.cs": hasher, "App.cs": app}); got != "MD5 App.cs:2" {
			t.Errorf("%s: got %q", name, got)
		}
	}
}

// The field can have the same name as the parameter that it gets.
func TestFieldsWithTheNameOfAParameter(t *testing.T) {
	const app = "using Acme;\nclass App { readonly Keys one = new Keys(1024); }\n"
	for method, want := range map[string]string{
		"RSA Make() { return RSA.Create(bits); }":                                            "1024 App.cs:2",
		"RSA Make() => RSA.Create(this.bits);":                                               "1024 App.cs:2",
		"RSA Make(int bits) { return RSA.Create(bits); }":                                    "?",
		"RSA Make() { var bits = Pick(); return RSA.Create(bits); }":                         "?",
		"void Set(int other) { bits = other; }\n  RSA Make() { return RSA.Create(bits); }":   "?",
		"Keys(string bits) { this.bits = 2048; }\n  RSA Make() { return RSA.Create(bits); }": "2048, ?",
	} {
		keys := "using System.Security.Cryptography;\nnamespace Acme;\npublic class Keys {\n  int bits;\n  public Keys(int bits) { this.bits = bits; }\n  public " + method + "\n}\n"
		if got := sizesOf(t, map[string]string{"Keys.cs": keys, "App.cs": app}); got != want {
			t.Errorf("%s: got %q, want %q", method, got, want)
		}
	}
}

// When a file with a call cannot be opened again, the finding without a size
// has to stay.
func TestCallsInAFileThatIsTooLarge(t *testing.T) {
	options := Defaults()
	options.MaxFileBytes = 8 << 10
	files := map[string]string{"keys.py": pythonKeys, "app.py": "from keys import make\nmake(1024)\n" + strings.Repeat("# more text\n", 200)}
	var open bool
	for _, item := range scanFiles(t, files, options).Observations {
		open = open || item.Bits == 0
	}
	if !open {
		t.Error("the size of the large file is missing without a word")
	}
}

// Every file has a function with the same name, and a call that could be of any.
func TestSameNameInEveryFile(t *testing.T) {
	const many = 3000
	files := map[string]string{}
	for i := range many {
		files[fmt.Sprintf("m%d.py", i)] = fmt.Sprintf("from cryptography.hazmat.primitives.asymmetric import rsa\nimport m%d\nclass M%d:\n    def make(self, bits):\n        return rsa.generate_private_key(65537, bits)\ndef run(x):\n    x.make(1024)\n", (i+1)%many, i)
	}
	options := Defaults()
	start := time.Now()
	run := scanFiles(t, files, options)
	if len(run.Observations) != many {
		t.Errorf("got %d findings", len(run.Observations))
	}
	t.Log(time.Since(start))
}

// A package of the project is brought in by the name that its package.json has,
// and a module of Go by the folder that go.mod puts in its place.
func TestPackagesOfTheProject(t *testing.T) {
	const about = `{"name": "@acme/keys", "main": "src/main.js"}`
	for _, test := range []struct {
		name, want string
		files      map[string]string
	}{
		{"its main file", "1024 packages/app/app.js:2, 4096", map[string]string{"packages/keys/package.json": about, "packages/keys/src/main.js": nodeKeys + "module.exports = { make };\n",
			"packages/app/app.js": "const { make } = require('@acme/keys');\nmake(1024);\n"}},
		{"another file of it", "1024 packages/app/app.js:2, 4096", map[string]string{"packages/keys/package.json": about, "packages/keys/lib/rsa.js": nodeKeys + "module.exports = { make };\n",
			"packages/app/app.js": "const { make } = require('@acme/keys/lib/rsa');\nmake(1024);\n"}},
		{"a package and a file of one name", "4096", map[string]string{"node/react/package.json": `{"name": "react"}`, "node/react/index.js": "exports.make = () => {};\n", "lib/react.js": nodeKeys + "module.exports = { make };\n",
			"app.js": "const { make } = require('react');\nmake(1024);\n"}},
		{"what Node has itself", "4096", map[string]string{"lib/events.js": nodeKeys + "module.exports = { make };\n", "app.js": "const events = require('events');\nevents.make(1024);\n"}},
		{"another module of Go", "1024 app/main.go:5, 4096", map[string]string{"app/go.mod": "module acme.io/app\n\nreplace acme.io/keys => ../keys\n", "keys/go.mod": "module acme.io/keys\n", "keys/keys.go": goKeys,
			"app/main.go": "package main\n\nimport \"acme.io/keys\"\n\nfunc main() { keys.Make(1024) }\n"}},
		{"another module without a replace", "1024 app/main.go:5, 4096", map[string]string{"app/go.mod": "module acme.io/app\n", "keys/go.mod": "module acme.io/keys\n", "keys/keys.go": goKeys,
			"app/main.go": "package main\n\nimport \"acme.io/keys\"\n\nfunc main() { keys.Make(1024) }\n"}},
		{"a folder in the place of a module", "1024 app/main.go:5, 4096", map[string]string{"app/go.mod": "module acme.io/app\n\nreplace acme.io/other => ../keys\n", "keys/go.mod": "module acme.io/keys\n", "keys/keys.go": goKeys,
			"app/main.go": "package main\n\nimport \"acme.io/other\"\n\nfunc main() { keys.Make(1024) }\n"}},
		{"a folder with another name than its package", "1024 main.go:5, 4096", map[string]string{"go.mod": "module acme.io/app\n", "go-keys/keys.go": "/*\npackage other makes keys\n*/\n" + goKeys,
			"main.go": "package main\n\nimport \"acme.io/app/go-keys\"\n\nfunc main() { keys.Make(1024) }\n"}},
		{"a tool in that folder", "1024 app/main.go:5, 4096", map[string]string{"go.mod": "module acme.io/go-keys\n", "gen.go": "//go:build ignore\n\npackage main\n\nfunc main() {}\n", "keys.go": goKeys,
			"app/main.go": "package main\n\nimport \"acme.io/go-keys\"\n\nfunc main() { keys.Make(1024) }\n"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			if got := sizesOf(t, test.files); got != test.want {
				t.Errorf("got %q, want %q", got, test.want)
			}
		})
	}
}

// A comment does not make a file one that calls a function, and a text with
// values in it does.
func TestNamesInComments(t *testing.T) {
	names := func(language, text string) (list []string) {
		words := allWords(t.Context(), []byte(text), language)
		for _, one := range []string{"make", "keys", "$"} {
			if slices.Contains(words, wordHash([]byte(one))) {
				list = append(list, one)
			}
		}
		return list
	}
	for _, test := range []struct{ language, text, want string }{
		{"typescript", "// make a key\nkeys();\n", "keys"},
		{"typescript", "/**\n * make a key\n */\nkeys();\n", "keys"},
		{"typescript", "  /* make */ keys();\n", "keys"},
		{"typescript", "const text = `\n  // ${make(1024)}\n`;\n", "make"},
		{"typescript", "const text = `\n  /*\n  ${make(1024)}\n  */`;\n", "make"},
		{"typescript", "/* one\nmake(1024);\n", "make"},
		{"typescript", "const text = `${keys}`;\n", "keys"},
		{"typescript", "$(keys);\n", "keys $"},
		{"typescript", "const url = 'https://acme.io'; make(1024);\n", "make"},
		{"python", "# make a key\nkeys()\n", "keys"},
		{"python", "text = f\"\"\"\n# {make(1024)}\n\"\"\"\n", "make"},
		{"go", "// Make and make\nvar a = keys()\n", "keys"},
	} {
		if got := strings.Join(names(test.language, test.text), " "); got != test.want {
			t.Errorf("%s %q: got %q, want %q", test.language, test.text, got, test.want)
		}
	}
}

// In a file that a tool made, one letter stands for many things. Then nothing
// is followed by its other names, and the finding without a size stays.
func TestFunctionsWithTooManyNames(t *testing.T) {
	files := map[string]string{"keys.js": nodeKeys + "module.exports = { make };\n", "app.js": "const { make } = require('./keys');\nmake(1024);\n"}
	for i := range otherNames + 5 {
		files[fmt.Sprintf("a%d.js", i)] = fmt.Sprintf("export { make as make%d } from './keys';\n", i)
	}
	if got, want := sizesOf(t, files), "1024 app.js:2, 4096, ?"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

// What a file can use through a class ends at that class. The file of the class
// can bring in much more, and that is not for it.
func TestClassesLeadNoFurther(t *testing.T) {
	files := map[string]string{
		"base.py":  "class Maker:\n    def make(self, bits):\n        raise NotImplementedError\n",
		"keys.py":  "from base import Maker\nfrom other import build\nclass Keys(Maker):\n    def make(self, bits):\n        return build(bits)\n",
		"other.py": strings.ReplaceAll(pythonKeys, "make", "build"),
		"app.py":   "from base import Maker\ndef go(one: Maker):\n    one.make(1024)\n",
	}
	run := scanFiles(t, files, Defaults())
	if len(run.Observations) == 0 {
		t.Fatal("nothing was found")
	}
	index := newProjectIndex()
	for _, name := range []string{"base.py", "keys.py", "other.py", "app.py"} {
		index.add(t.Context(), name, "python", "", []byte(files[name]))
	}
	reach := projectReach{index: index, more: func() bool { return true }}
	set := reach.usable(3)
	for at, want := range []bool{true, true, false, true} {
		if got := set.has(at); got != want {
			t.Errorf("app.py can use %s: got %t, want %t", index.files[at].name, got, want)
		}
	}
}

// Thousands of files with classes of the same names take about as long as as
// many files without any.
func TestManyClassesOfOneName(t *testing.T) {
	const count = 1500
	files := map[string]string{"base.py": "class Base:\n    def make(self, bits):\n        pass\n"}
	for i := range count {
		text := "from cryptography.hazmat.primitives.asymmetric import rsa\nfrom base import Base\n"
		for step := range 20 {
			text += fmt.Sprintf("import m%d\n", (i*(step+3)+step)%count)
		}
		files[fmt.Sprintf("m%d.py", i)] = text + "class Keys(Base):\n    def make(self, bits):\n        return rsa.generate_private_key(65537, bits)\nKeys().make(2048)\n"
	}
	options := Defaults()
	start := time.Now()
	run := scanFiles(t, files, options)
	t.Log(time.Since(start))
	if len(run.Observations) != count {
		t.Errorf("got %d findings, want %d", len(run.Observations), count)
	}
}
