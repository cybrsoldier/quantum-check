// SPDX-License-Identifier: Apache-2.0

package code

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
)

// In these files the function that makes a key is a method, so its callers need
// an object that has it.
const (
	pythonMaker = "from cryptography.hazmat.primitives.asymmetric import rsa\nclass Keys:\n    def make(self, bits):\n        return rsa.generate_private_key(65537, bits)\n"
	scriptMaker = "import crypto from 'crypto';\nexport class Keys {\n  make(bits: number) { return crypto.generateKeyPairSync('rsa', { modulusLength: bits }); }\n}\n"
	sharpMaker  = "using System.Security.Cryptography;\nnamespace Acme;\npublic interface IKeys { RSA Make(int bits); }\npublic class Keys : IKeys {\n  public RSA Make(int bits) { return RSA.Create(bits); }\n}\n"
	sharpHash   = "using System.Security.Cryptography;\nnamespace Acme.Text;\npublic static class Hashes {\n  public static byte[] Hash(this string text, string name) { return HashAlgorithm.Create(name).ComputeHash(Encoding.UTF8.GetBytes(text)); }\n}\n"
)

// An object can come from another place: a parameter, a factory or a container.
// With its type the call is found. Without it, the finding without a size stays
// beside the others, and a call on something else adds nothing.
func TestCallsOnObjectsFromElsewhere(t *testing.T) {
	py := func(text string) map[string]string { return map[string]string{"app.py": text} }
	checkSizes(t, "python", map[string]string{"keys.py": pythonMaker, "ok.py": "from keys import Keys\nKeys().make(4096)\n"}, []sizeCase{
		{"a constructor with a type", "1024 app.py:6, 4096 ok.py:2", py("from keys import Keys\nclass Orders:\n    def __init__(self, keys: Keys):\n        self.keys = keys\n    def create(self):\n        return self.keys.make(1024)\n")},
		{"a constructor without a type", "4096 ok.py:2, ?", py("class Orders:\n    def __init__(self, keys):\n        self.keys = keys\n    def create(self):\n        return self.keys.make(1024)\n")},
		{"a constructor beside the import", "4096 ok.py:2, ?", py("from keys import Keys\nclass Orders:\n    def __init__(self, keys):\n        self.keys = keys\n    def create(self):\n        return self.keys.make(1024)\nOrders(Keys()).create()\n")},
		{"a function with a type", "1024 app.py:3, 4096 ok.py:2", py("from keys import Keys\ndef create(keys: 'Keys'):\n    return keys.make(1024)\n")},
		{"a function without a type", "4096 ok.py:2, ?", py("def create(keys):\n    return keys.make(1024)\n")},
		{"a small function", "4096 ok.py:2, ?", py("create = lambda keys: keys.make(1024)\n")},
		{"a field of a data class", "1024 app.py:7, 4096 ok.py:2", py("from dataclasses import dataclass\nfrom keys import Keys\n@dataclass\nclass Orders:\n    keys: Keys\n    def create(self):\n        return self.keys.make(1024)\n")},
		{"a factory", "1024 app.py:3, 4096 ok.py:2", map[string]string{"built.py": "from keys import Keys\ndef get_keys():\n    return Keys()\n", "app.py": "from built import get_keys\none = get_keys()\none.make(1024)\n"}},
		{"a factory with a type", "1024 app.py:4, 4096 ok.py:2", py("from keys import Keys\ndef get_keys() -> Keys:\n    return load('keys')\nget_keys().make(1024)\n")},
		{"a table of services", "4096 ok.py:2, ?", py("def create(services):\n    keys = services['keys']\n    return keys.make(1024)\n")},
		{"a container", "4096 ok.py:2, ?", py("from acme_inject import Injector\nInjector().get('keys').make(1024)\n")},
		{"what a web server keeps", "4096 ok.py:2, ?", py("def create(request):\n    return request.app.state.keys.make(1024)\n")},
		{"one after the other", "4096 ok.py:2, ?", py("def create(all):\n    for keys in all:\n        keys.make(1024)\n")},
		{"other arguments", "4096 ok.py:2, ?", py("def create(keys, sizes):\n    keys.make(*sizes)\n")},

		{"another class", "4096 ok.py:2", py("class Oven:\n    def make(self, size):\n        return size\nclass Shop:\n    def __init__(self, oven: Oven):\n        self.oven = oven\n    def run(self):\n        self.oven.make(1024)\n        Oven().make(512)\n")},
		{"an object of a library", "4096 ok.py:2", py("import acme_cakes\nfrom acme_cakes import Oven\nacme_cakes.make(512)\nOven().make(1024)\n")},
		{"a plain value", "4096 ok.py:2", py("def create(text: str, size: int):\n    return text.make(1024)\n")},
		{"another method", "4096 ok.py:2", py("def create(keys):\n    return keys.build(1024)\n")},
		{"in a test", "4096 ok.py:2", map[string]string{"tests/test_app.py": "def create(keys):\n    return keys.make(1024)\n"}},
	})
	ts := func(text string) map[string]string { return map[string]string{"app.ts": text} }
	const nest = "import { Inject, Injectable } from '@nestjs/common';\nimport { Keys } from './keys';\n@Injectable()\nexport class Orders {\n  constructor(%s) {}\n  create() { return this.keys.make(1024); }\n}\n"
	checkSizes(t, "typescript", map[string]string{"keys.ts": scriptMaker, "ok.ts": "import { Keys } from './keys';\nnew Keys().make(4096);\n"}, []sizeCase{
		{"a service of NestJS", "1024 app.ts:6, 4096 ok.ts:2", ts(fmt.Sprintf(nest, "private readonly keys: Keys, private readonly log: Logger"))},
		{"a service of NestJS without a type", "4096 ok.ts:2, ?", ts(fmt.Sprintf(nest, "@Inject('KEYS') private readonly keys: any"))},
		{"one that can be missing", "1024 app.ts:4, 4096 ok.ts:2", ts("import { Keys } from './keys';\nexport class Orders {\n  constructor(private keys?: Keys) {}\n  create() { return this.keys?.make(1024); }\n}\n")},
		{"a constructor of JavaScript", "4096 ok.ts:2, ?", map[string]string{"app.js": "class Orders {\n  constructor(keys) { this.keys = keys; }\n  create() { return this.keys.make(1024); }\n}\nmodule.exports = { Orders };\n"}},
		{"a function with a type", "1024 app.ts:2, 4096 ok.ts:2", ts("import { Keys } from './keys';\nexport function create(keys: Keys) { return keys.make(1024); }\n")},
		{"a function without a type", "4096 ok.ts:2, ?", ts("export function create(keys: any) { return keys.make(1024); }\n")},
		{"an object that is taken apart", "4096 ok.ts:2, ?", ts("export function create({ keys }) { return keys.make(1024); }\n")},
		{"only its method", "4096 ok.ts:2, ?", ts("export function create({ make }) { return make(1024); }\n")},
		{"an arrow function", "4096 ok.ts:2, ?", map[string]string{"app.js": "exports.create = (all) => all.map((keys) => keys.make(1024));\n"}},
		{"a factory", "1024 app.ts:3, 4096 ok.ts:2", ts("import { Keys } from './keys';\nconst getKeys = () => new Keys();\ngetKeys().make(1024);\n")},
		{"a factory with a type", "1024 app.ts:3, 4096 ok.ts:2", ts("import { Keys } from './keys';\nfunction getKeys(): Keys { return load('keys'); }\ngetKeys().make(1024);\n")},
		{"a container", "4096 ok.ts:2, ?", ts("import { container } from 'tsyringe';\nconst keys = container.resolve('keys');\nkeys.make(1024);\n")},
		{"what a web server keeps", "4096 ok.ts:2, ?", map[string]string{"app.js": "exports.create = (req, res) => res.json(req.app.locals.keys.make(1024));\n"}},
		{"what comes later", "4096 ok.ts:2, ?", ts("export async function create(pool) {\n  const keys = await pool.get();\n  return keys.make(1024);\n}\n")},

		{"another class", "4096 ok.ts:2", ts("class Oven { make(size: number) { return size; } }\nclass Shop {\n  constructor(private oven: Oven) {}\n  run() { return this.oven.make(1024); }\n}\nnew Oven().make(512);\n")},
		{"an object of a library", "4096 ok.ts:2", ts("import cakes, { Oven } from 'acme-cakes';\ncakes.make(512);\nnew Oven().make(1024);\n")},
		{"a plain value", "4096 ok.ts:2", ts("JSON.make(512);\nexport function create(text: string) { return text.make(1024); }\n")},
	})
	const uses, shape = "package app\n\nimport \"acme.io/shop/keys\"\n\n", "package app\n\ntype maker interface {\n\tMake(bits int) (any, error)\n}\n\n"
	app := func(text string) map[string]string { return map[string]string{"app/app.go": text} }
	checkSizes(t, "go", map[string]string{"go.mod": "module acme.io/shop\n", "keys/keys.go": goMaker, "ok/ok.go": "package ok\n\nimport \"acme.io/shop/keys\"\n\nfunc Go(one *keys.Maker) { one.Make(4096) }\n"}, []sizeCase{
		{"a constructor", "1024 app/app.go:8, 4096 ok/ok.go:5", app(uses + "type Orders struct{ keys *keys.Maker }\n\nfunc New(one *keys.Maker) *Orders { return &Orders{keys: one} }\nfunc (o *Orders) Create() { o.keys.Make(1024) }\n")},
		{"a constructor with an interface", "4096 ok/ok.go:5, ?", app(shape + "type Orders struct{ keys maker }\n\nfunc New(one maker) *Orders { return &Orders{keys: one} }\nfunc (o *Orders) Create() { o.keys.Make(1024) }\n")},
		{"a function with an interface", "4096 ok/ok.go:5, ?", app(shape + "func Create(one maker) { one.Make(1024) }\n")},
		{"an interface without a name", "4096 ok/ok.go:5, ?", app("package app\n\nfunc Create(one interface{ Make(bits int) (any, error) }) { one.Make(1024) }\n")},
		{"a factory", "1024 app/app.go:7, 4096 ok/ok.go:5", app(uses + "func build() *keys.Maker { return &keys.Maker{} }\n\nfunc Create() { build().Make(1024) }\n")},
		{"a factory with an interface", "4096 ok/ok.go:5, ?", app(shape + "func build() maker { return load() }\n\nfunc Create() { build().Make(1024) }\n")},
		{"what stands in a context", "1024 app/app.go:11, 4096 ok/ok.go:5", app("package app\n\nimport (\n\t\"context\"\n\n\t\"acme.io/shop/keys\"\n)\n\nfunc Create(ctx context.Context) {\n\tone, _ := ctx.Value(\"keys\").(*keys.Maker)\n\tone.Make(1024)\n}\n")},
		{"a table", "4096 ok/ok.go:5, ?", app(shape + "var all = map[string]maker{}\n\nfunc Create(name string) { all[name].Make(1024) }\n")},
		{"a container", "4096 ok/ok.go:5, ?", app(strings.Replace(shape, "\n\n", "\n\nimport \"github.com/acme/inject\"\n\n", 1) + "func Create(from *inject.Injector) { inject.Must[maker](from).Make(1024) }\n")},

		{"another type", "4096 ok/ok.go:5", app("package app\n\ntype oven struct{}\n\nfunc (oven) Make(size int) int { return size }\n\ntype shop struct{ oven oven }\n\nfunc (s *shop) run() { s.oven.Make(1024) }\n")},
		{"a function of a library", "4096 ok/ok.go:5", app("package app\n\nimport \"github.com/acme/cakes\"\n\nfunc run() { cakes.Make(1024) }\n")},
		{"a type of a library", "4096 ok/ok.go:5", app("package app\n\nimport \"strings\"\n\nfunc run(one *strings.Builder) { one.Make(1024) }\n")},
	})
	cs := func(text string) map[string]string { return map[string]string{"App.cs": "namespace Acme;\n" + text} }
	checkSizes(t, "csharp", map[string]string{"Keys.cs": sharpMaker, "Ok.cs": "namespace Acme;\nclass Ok { object Go() { return new Keys().Make(4096); } }\n"}, []sizeCase{
		{"a constructor", "1024 App.cs:5, 4096 Ok.cs:2", cs("class Orders {\n  readonly IKeys keys;\n  public Orders(IKeys keys) { this.keys = keys; }\n  object Go() { return keys.Make(1024); }\n}\n")},
		{"a constructor beside the name", "1024 App.cs:3, 4096 Ok.cs:2", cs("class Orders(IKeys keys) {\n  object Go() { return keys.Make(1024); }\n}\n")},
		{"a function", "1024 App.cs:2, 4096 Ok.cs:2", cs("class App { object Go(Keys keys) { return keys.Make(1024); } }\n")},
		{"a function without a type", "4096 Ok.cs:2, ?", cs("class App { object Go(dynamic keys) { return keys.Make(1024); } }\n")},
		{"a factory", "1024 App.cs:4, 4096 Ok.cs:2", cs("class App {\n  static IKeys Load() { return new Keys(); }\n  object Go() { return Load().Make(1024); }\n}\n")},
		{"a container", "4096 Ok.cs:2, ?", cs("class App { object Go(IServiceProvider all) { var keys = all.GetRequiredService<IKeys>(); return keys.Make(1024); } }\n")},
		{"a container and a type", "1024 App.cs:2, 4096 Ok.cs:2", cs("class App { object Go(IServiceProvider all) { IKeys keys = all.GetRequiredService<IKeys>(); return keys.Make(1024); } }\n")},
		{"a table", "4096 Ok.cs:2, ?", cs("class App { void Go(Dictionary<string, IKeys> all) { all.TryGetValue(\"a\", out var keys); keys.Make(1024); } }\n")},

		{"another class", "4096 Ok.cs:2", cs("class Oven { public int Make(int size) { return size; } }\nclass Shop(Oven oven) {\n  void Go() { oven.Make(1024); new Oven().Make(512); }\n}\n")},
		{"an object of a library", "4096 Ok.cs:2", cs("class App { void Go(HttpClient client) { client.Make(1024); } }\n")},
		{"a plain value", "4096 Ok.cs:2", cs("class App { void Go(string text) { text.Make(1024); } }\n")},
	})
}

// A decorator can give a function other arguments than the call does. Then the
// call has no size that is sure.
func TestDecoratorsOfAFunction(t *testing.T) {
	const rsa, make = "from cryptography.hazmat.primitives.asymmetric import rsa\n", "def make(bits, label=None):\n    return rsa.generate_private_key(65537, bits)\n"
	const session = "def make(session, bits=2048):\n    return rsa.generate_private_key(65537, bits)\n"
	const wraps = "import functools\ndef logged(function):\n    @functools.wraps(function)\n    def inner(*args, **kwargs):\n        print('make')\n        return function(%s*args, **kwargs)\n    return inner\n"
	const sure = "1024 app.py:2, 4096 app.py:3"
	keys := func(text string) map[string]string { return map[string]string{"keys.py": rsa + text} }
	checkSizes(t, "python", map[string]string{"app.py": "from keys import make\nmake(1024)\nmake(4096)\n", "tools.py": fmt.Sprintf(wraps, ""), "db.py": fmt.Sprintf(wraps, "connect(), ")}, []sizeCase{
		{"one that adds a session", "2048 app.py:2 app.py:3, ? app.py:2 app.py:3", keys("from db import logged\n@logged\n" + session)},
		{"one of the same file", "2048 app.py:2 app.py:3, ? app.py:2 app.py:3", keys(fmt.Sprintf(wraps, "connect(), ") + "@logged\n" + session)},
		{"one that nobody knows", "2048 app.py:2 app.py:3, ? app.py:2 app.py:3", keys("from acme_db import provide_session\n@provide_session\n" + session)},
		{"one of click", "2048 app.py:2 app.py:3, ? app.py:2 app.py:3", keys("import click\n@click.pass_context\n" + session)},
		{"a task of Celery", "?", keys("from celery import shared_task\n@shared_task(bind=True)\ndef make(self, bits):\n    return rsa.generate_private_key(65537, bits)\n")},
		{"a task that waits", "?", map[string]string{"keys.py": rsa + "from celery import shared_task\n@shared_task(bind=True)\ndef make(self, bits):\n    return rsa.generate_private_key(65537, bits)\n", "app.py": "from keys import make\nmake.delay(1024)\n"}},

		{"none", sure, keys(make)},
		{"lru_cache", sure, keys("from functools import lru_cache\n@lru_cache\n" + make)},
		{"lru_cache with a size", sure, keys("import functools\n@functools.lru_cache(maxsize=None)\n" + make)},
		{"contextmanager", sure, keys("from contextlib import contextmanager\n@contextmanager\n" + make)},
		{"one that hands all on", sure, keys("from tools import logged\n@logged\n" + make)},
		{"one of the same file that hands all on", sure, keys(fmt.Sprintf(wraps, "") + "@logged\n" + make)},
		{"one with a setting that hands all on", sure, map[string]string{"keys.py": rsa + "from more import named\n@named('make')\n" + make,
			"more.py": "import functools\ndef named(name):\n    def outer(function):\n        @functools.wraps(function)\n        def inner(*args, **kwargs):\n            print(name)\n            return function(*args, **kwargs)\n        return inner\n    return outer\n"}},
		{"staticmethod", sure, map[string]string{"keys.py": rsa + "class Keys:\n    @staticmethod\n    def make(bits):\n        return rsa.generate_private_key(65537, bits)\n", "app.py": "from keys import Keys\nKeys.make(1024)\nKeys().make(4096)\n"}},
		{"classmethod", sure, map[string]string{"keys.py": rsa + "class Keys:\n    @classmethod\n    def make(cls, bits):\n        return rsa.generate_private_key(65537, bits)\n", "app.py": "from keys import Keys\nKeys.make(1024)\nKeys().make(4096)\n"}},
	})
}

// Python can say what an object has without its class, and can hand on or set
// anything by its name.
func TestObjectsOfPythonThatStandForOthers(t *testing.T) {
	const protocol = "from typing import Protocol\nclass Maker(Protocol):\n    def %s(self, bits): ...\n"
	app := func(text string) map[string]string { return map[string]string{"app.py": text} }
	checkSizes(t, "method", map[string]string{"keys.py": pythonMaker, "ok.py": "from keys import Keys\nKeys().make(4096)\n"}, []sizeCase{
		{"a protocol", "4096 ok.py:2, ?", app(fmt.Sprintf(protocol, "make") + "def run(one: Maker):\n    return one.make(1024)\n")},
		{"a protocol of another file", "4096 ok.py:2, ?", map[string]string{"shapes.py": "import typing\nclass Maker(typing.Protocol):\n    def make(self, bits): ...\n", "app.py": "from shapes import Maker\nclass App:\n    def __init__(self, one: Maker):\n        self.one = one\n    def run(self):\n        return self.one.make(1024)\n"}},
		{"a class that hands all names on", "4096 ok.py:2, ?", app("class Proxy:\n    def __init__(self, inner):\n        self.inner = inner\n    def __getattr__(self, name):\n        return getattr(self.inner, name)\ndef run(inner):\n    Proxy(inner).make(1024)\n")},

		{"a protocol with another method", "4096 ok.py:2", app(fmt.Sprintf(protocol, "build") + "def run(one: Maker):\n    return one.build(1024)\n")},
		{"a class that hands nothing on", "4096 ok.py:2", app("class Oven:\n    def __init__(self, inner):\n        self.inner = inner\n    def make(self, size):\n        return size\ndef run(inner):\n    Oven(inner).make(1024)\n")},
	})
	checkSizes(t, "setattr", map[string]string{"keys.py": strings.Replace(pythonKept, "new", "make", 1), "ok.py": "from keys import Keys\nKeys(4096).make()\n"}, []sizeCase{
		{"a field", "? app.py:4 ok.py:2", app("from keys import Keys\none = Keys(2048)\nsetattr(one, 'bits', 1024)\none.make()\n")},
		{"any field", "? app.py:5 ok.py:2", app("from keys import Keys\none = Keys(2048)\nfor name, value in settings.items():\n    setattr(one, name, value)\none.make()\n")},
		{"in a class made from it", "? ok.py:2", app("from keys import Keys\nclass Old(Keys):\n    def load(self, values):\n        for name, value in values.items():\n            setattr(self, name, value)\n")},

		{"nothing", "2048 app.py:2, 4096 ok.py:2", app("from keys import Keys\none = Keys(2048)\none.make()\n")},
		{"a library", "2048 app.py:4, 4096 ok.py:2", app("import acme_cakes\nfrom keys import Keys\nacme_cakes.bits = 1024\none = Keys(2048)\none.make()\n")},
		{"another object", "2048 app.py:6, 4096 ok.py:2", app("from keys import Keys\nclass App:\n    pass\nother = App()\nsetattr(other, 'bits', 1024)\none = Keys(2048)\none.make()\n")},
	})
}

// Which type stands behind an interface of Go is not known, and a method can be
// a value.
func TestInterfacesAndMethodsOfGo(t *testing.T) {
	const uses, shape = "package app\n\nimport \"acme.io/shop/keys\"\n\n", "package app\n\ntype maker interface {\n\tMake(bits int) (any, error)\n}\n\n"
	const types = "package types\n\ntype Maker interface {\n\tMake(bits int) (any, error)\n}\n"
	app := func(text string) map[string]string { return map[string]string{"app/app.go": text} }
	named := func(text string) map[string]string {
		return map[string]string{"types/types.go": types, "app/app.go": "package app\n\nimport \"acme.io/shop/types\"\n\n" + text}
	}
	const open, sure = "4096 ok/ok.go:5, ?", "4096 ok/ok.go:5"
	checkSizes(t, "go", map[string]string{"go.mod": "module acme.io/shop\n", "keys/keys.go": goMaker, "ok/ok.go": "package ok\n\nimport \"acme.io/shop/keys\"\n\nfunc Go(one *keys.Maker) { one.Make(4096) }\n"}, []sizeCase{
		{"two types behind an interface", "4096 ok/ok.go:5, ?, ?", map[string]string{"weak/weak.go": strings.Replace(goMaker, "package keys", "package weak", 1), "app/app.go": shape + "func Create(one maker) { one.Make(1024) }\n"}},
		{"an interface in a struct", open, app(shape + "type server struct{ maker }\n\nfunc (s *server) run() { s.Make(1024) }\n")},
		{"an interface in a struct by its name", open, app(shape + "type server struct{ maker }\n\nfunc (s *server) run() { s.maker.Make(1024) }\n")},
		{"an interface in an interface", open, app(shape + "type closer interface {\n\tmaker\n\tClose() error\n}\n\nfunc run(one closer) { one.Make(1024) }\n")},
		{"an interface of another package", open, named("func run(one types.Maker) { one.Make(1024) }\n")},
		{"another name for it", open, named("type maker = types.Maker\n\nfunc run(one maker) { one.Make(1024) }\n")},
		{"a new type like it", open, named("type maker types.Maker\n\nfunc run(one maker) { one.Make(1024) }\n")},
		{"a type parameter", open, named("func run[T types.Maker](one T) { one.Make(1024) }\n")},
		{"a method as a value", "1024 app/app.go:7, 4096 ok/ok.go:5", app(uses + "func run(one *keys.Maker) {\n\tbuild := one.Make\n\tbuild(1024)\n}\n")},
		{"a method of a struct inside", "1024 app/app.go:9, 4096 ok/ok.go:5", app(uses + "type server struct{ *keys.Maker }\n\nfunc (s *server) run() {\n\tbuild := s.Make\n\tbuild(1024)\n}\n")},
		{"a method that is handed on", open, app(uses + "func run(one *keys.Maker) { try(one.Make) }\n")},
		{"a method in a field", open, app(uses + "type server struct{ build func(int) (any, error) }\n\nfunc New(one *keys.Maker) *server { return &server{build: one.Make} }\n")},

		{"an interface with another method", sure, app(strings.Replace(shape, "Make(", "Build(", 1) + "func run(one maker) { one.Build(1024) }\n")},
		{"another type in a struct", sure, app("package app\n\ntype oven struct{}\n\nfunc (oven) Make(size int) int { return size }\n\ntype server struct{ oven }\n\nfunc (s *server) run() {\n\tbuild := s.Make\n\tbuild(512)\n\ts.Make(1024)\n}\n")},
		{"its own method", sure, app(uses + "type server struct{ *keys.Maker }\n\nfunc (s *server) Make(size int) int { return size }\n\nfunc (s *server) run() { s.Make(1024) }\n")},
		{"a function of a library that is handed on", sure, app("package app\n\nimport \"github.com/acme/cakes\"\n\nfunc run() { try(cakes.Make) }\n")},
		{"another method that is handed on", sure, app(uses + "type oven struct{ keys *keys.Maker }\n\nfunc (oven) Bake(size int) int { return size }\n\nfunc run(one oven) { try(one.Bake) }\n")},
	})
}

// C# calls a method such as Hash(this string text, string name) on the text.
func TestMethodsOfCSharpOutsideTheirClass(t *testing.T) {
	app := func(text string) map[string]string {
		return map[string]string{"App.cs": "using Acme.Text;\n" + text}
	}
	const found, open, sure = "MD5 App.cs:2, SHA-1 Ok.cs:2", ", SHA-1 Ok.cs:2", "SHA-1 Ok.cs:2"
	checkSizes(t, "csharp", map[string]string{"Hashes.cs": sharpHash, "Ok.cs": "using Acme.Text;\nclass Ok { object Go() { return Hashes.Hash(\"a\", \"SHA1\"); } }\n"}, []sizeCase{
		{"a parameter", found, app("class App { object Go(string word) { return word.Hash(\"MD5\"); } }\n")},
		{"a field", found, app("class App { readonly String word = Load(); object Go() { return word.Hash(\"MD5\"); } }\n")},
		{"a property", "MD5 App.cs:3, SHA-1 Ok.cs:2", app("class User { public string Word { get; set; } }\nclass App { object Go(User one) { return one.Word.Hash(\"MD5\"); } }\n")},
		{"called as a function", found, app("class App { object Go(string word) { return Hashes.Hash(word, \"MD5\"); } }\n")},
		{"a text of a library", open, app("class App { object Go(Request one) { var word = one.Read(); return word.Hash(\"MD5\"); } }\n")},
		{"a text that may be missing", open, app("class App { object Go(Request one) { return one.Word?.Hash(\"MD5\"); } }\n")},

		{"a method of its own", sure, app("class Oven { public object Hash(string name) { return name; } }\nclass App { object Go(Oven one) { return one.Hash(\"MD5\"); } }\n")},
		{"without the namespace", sure, map[string]string{"App.cs": "class App { object Go(string word) { return word.Hash(\"MD5\"); } }\n"}},
		{"another method", sure, app("class App { object Go(string word) { return word.Trim(\"MD5\"); } }\n")},
	})
}

// When there is no room to read all callers, the finding without a size stays,
// so that none goes missing without a word. With enough room it is not there.
func TestCallersThatCannotAllBeRead(t *testing.T) {
	long := func(mark, text string) string { return strings.Repeat(mark+" more text\n", 40) + text }
	for name, files := range map[string]map[string]string{
		"python":     {"keys.py": pythonClass, "one.py": long("#", "from keys import make\nmake(1024)\n"), "two.py": long("#", "from keys import make\nmake(2048)\n")},
		"javascript": {"keys.js": strings.Replace(scriptKeys, "make(4096);\n", "", 1), "one.js": long("//", "import { make } from './keys';\nmake(1024);\n"), "two.js": long("//", "import { make } from './keys';\nmake(2048);\n")},
		"go": {"go.mod": "module acme.io/shop\n", "keys/keys.go": goMaker, "one/one.go": long("//", "\npackage one\n\nimport \"acme.io/shop/keys\"\n\nfunc Go(one *keys.Maker) { one.Make(1024) }\n"),
			"two/two.go": long("//", "\npackage two\n\nimport \"acme.io/shop/keys\"\n\nfunc Go(one *keys.Maker) { one.Make(2048) }\n")},
		"csharp": {"Keys.cs": sharpMaker, "One.cs": long("//", "namespace Acme;\nclass One { void Go(IKeys keys) { keys.Make(1024); } }\n"), "Two.cs": long("//", "namespace Acme;\nclass Two { void Go(IKeys keys) { keys.Make(2048); } }\n")},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			total := 0
			for text := range maps.Values(files) {
				total += len(text)
			}
			part, whole := false, false
			for room := total + 8; room < 4*total; room += total / 8 {
				options := Defaults()
				options.MaxTotalBytes = int64(room)
				run := scanFiles(t, files, options)
				var sizes []int
				for _, item := range run.Observations {
					sizes = append(sizes, item.Bits)
				}
				slices.Sort(sizes)
				switch got := fmt.Sprint(sizes); {
				case got == "[1024 2048]":
					whole = true
				case whole || !slices.Contains(sizes, 0):
					t.Errorf("with room for %d of %d bytes got %s", room, total, got)
				case got == "[0 1024]" || got == "[0 2048]":
					part = true
					if !run.CallsLeft || !slices.ContainsFunc(run.Limitations, func(text string) bool { return strings.Contains(text, "--max-total-bytes") }) {
						t.Errorf("with room for %d of %d bytes there is no note: %q", room, total, run.Limitations)
					}
				}
			}
			if !part || !whole {
				t.Errorf("one of two callers was read: %t, and both: %t", part, whole)
			}
		})
	}
}
