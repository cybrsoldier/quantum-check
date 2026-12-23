// SPDX-License-Identifier: Apache-2.0

package code

import (
	"fmt"
	"strings"
	"testing"
)

// The settings of a project give names to its files and packages. An import by
// such a name leads to the file, and one of a library that is listed does not.
func TestNamesThatSettingsGive(t *testing.T) {
	const found, open, sure = "1024 app/main.ts:2, 4096", "4096, ?", "4096"
	const app = "import { make } from '%s';\nmake(1024);\n"
	paths := func(settings, name string) map[string]string {
		return map[string]string{"tsconfig.json": settings, "libs/crypto/src/keys.ts": scriptKeys, "app/main.ts": fmt.Sprintf(app, name)}
	}
	checkSizes(t, "tsconfig", map[string]string{}, []sizeCase{
		{"a name", found, paths(`{ "compilerOptions": { "baseUrl": ".", "paths": { "@acme/crypto": ["libs/crypto/src/keys.ts"] } } }`, "@acme/crypto")},
		{"without a base", found, paths(`{ "compilerOptions": { "paths": { "@acme/crypto": ["./libs/crypto/src/keys"] } } }`, "@acme/crypto")},
		{"comments and commas", found, paths("// Our names.\n{\n  /* \"paths\": {}, */\n  \"$schema\": \"https://acme.io/tsconfig\",\n  \"compilerOptions\": {\n    \"baseUrl\": \".\", // The root.\n    \"paths\": {\n      \"@acme/crypto\": [\"libs/crypto/src/keys.ts\",], /* one */\n    },\n  },\n}\n", "@acme/crypto")},
		{"a star in a folder", found, paths(`{ "compilerOptions": { "baseUrl": ".", "paths": { "@acme/*": ["libs/*/src/keys.ts"] } } }`, "@acme/crypto")},
		{"a star at the end", found, paths(`{ "compilerOptions": { "baseUrl": "libs", "paths": { "#lib/*": ["crypto/src/*"] } } }`, "#lib/keys")},
		{"extends", found, map[string]string{"tsconfig.base.json": `{ "compilerOptions": { "paths": { "@acme/crypto": ["./libs/crypto/src/keys.ts"], }, }, }`, "app/tsconfig.json": `{ "extends": "../tsconfig.base.json" }`,
			"libs/crypto/src/keys.ts": scriptKeys, "app/main.ts": fmt.Sprintf(app, "@acme/crypto")}},
		{"jsconfig", "1024 app/main.js:2, 4096", map[string]string{"jsconfig.json": `{ "compilerOptions": { "paths": { "@acme/crypto": ["./libs/keys.js"] } } }`, "libs/keys.js": scriptKeys, "app/main.js": fmt.Sprintf(app, "@acme/crypto")}},
		{"the settings of its own folder", "1024 one/main.ts:2, 4096", map[string]string{"one/tsconfig.json": `{ "compilerOptions": { "paths": { "@keys": ["./keys.ts"] } } }`, "two/tsconfig.json": `{ "compilerOptions": { "paths": { "@keys": ["./cakes.ts"] } } }`,
			"one/keys.ts": scriptKeys, "two/cakes.ts": "export function make(size) { return size; }\n", "one/main.ts": fmt.Sprintf(app, "@keys"), "two/main.ts": fmt.Sprintf(app, "@keys")}},

		{"the name of another file", sure, map[string]string{"tsconfig.json": `{ "compilerOptions": { "paths": { "@acme/cakes": ["./libs/cakes.ts"], "@acme/crypto": ["./libs/keys.ts"] } } }`, "libs/keys.ts": scriptKeys, "libs/cakes.ts": "export function make(size) { return size; }\n",
			"app/main.ts": fmt.Sprintf(app, "@acme/cakes")}},
	})
	checkSizes(t, "package.json", map[string]string{"src/lib/keys.js": scriptKeys}, []sizeCase{
		{"imports", "1024 src/app.js:2, 4096", map[string]string{"package.json": `{ "name": "shop", "imports": { "#crypto": "./src/lib/keys.js" } }`, "src/app.js": fmt.Sprintf(app, "#crypto")}},
		{"imports for Node", "1024 src/app.js:2, 4096", map[string]string{"package.json": `{ "name": "shop", "imports": { "#crypto": { "node": "./src/lib/keys.js", "default": "./src/lib/other.js" } } }`, "src/app.js": fmt.Sprintf(app, "#crypto")}},
		{"imports with a star", "1024 src/app.js:2, 4096", map[string]string{"package.json": `{ "name": "shop", "imports": { "#lib/*": "./src/lib/*.js" } }`, "src/app.js": fmt.Sprintf(app, "#lib/keys")}},
		{"a package that is not listed", open, map[string]string{"package.json": `{ "name": "shop", "dependencies": { "express": "5.0.0" } }`, "src/app.js": fmt.Sprintf(app, "acme-keys")}},
		{"one with a scope that is not listed", open, map[string]string{"package.json": `{ "name": "shop", "dependencies": { "express": "5.0.0" } }`, "src/app.js": fmt.Sprintf(app, "@acme/security")}},

		{"a package that is listed", sure, map[string]string{"package.json": `{ "name": "shop", "dependencies": { "acme-keys": "5.0.0" } }`, "src/app.js": fmt.Sprintf(app, "acme-keys")}},
		{"one with a scope that is listed", sure, map[string]string{"package.json": `{ "name": "shop", "devDependencies": { "@acme/security": "5.0.0" } }`, "src/app.js": fmt.Sprintf(app, "@acme/security/rsa")}},
	})
	const about = `{ "name": "@acme/security", "type": "module", %s }`
	pack := func(settings, file, name string) map[string]string {
		return map[string]string{"packages/security/package.json": fmt.Sprintf(about, settings), "packages/security/" + file: scriptKeys, "packages/api/main.js": fmt.Sprintf(app, name)}
	}
	const inside = "1024 packages/api/main.js:2, 4096"
	checkSizes(t, "workspaces", map[string]string{"package.json": `{ "private": true, "workspaces": ["packages/*"] }`, "packages/api/package.json": `{ "name": "@acme/api", "dependencies": { "@acme/security": "workspace:*" } }`}, []sizeCase{
		{"exports", inside, pack(`"exports": { ".": "./source/keys.js" }`, "source/keys.js", "@acme/security")},
		{"exports for import and require", inside, pack(`"exports": { ".": { "types": "./source/keys.d.ts", "import": "./source/keys.js", "require": "./source/keys.cjs" } }`, "source/keys.js", "@acme/security")},
		{"exports of a part", inside, pack(`"exports": { "./rsa": "./source/keys.js" }`, "source/keys.js", "@acme/security/rsa")},
		{"exports with a star", inside, pack(`"exports": { "./*": "./source/*.js" }`, "source/keys.js", "@acme/security/keys")},
		{"exports that are built", inside, pack(`"exports": { "./rsa": "./dist/keys.js" }`, "src/keys.ts", "@acme/security/rsa")},
		{"a main file that is built", inside, pack(`"main": "./dist/cjs/index.js"`, "src/index.ts", "@acme/security")},
		{"no main file", inside, pack(`"version": "1.0.0"`, "index.js", "@acme/security")},
		{"a file below it", inside, pack(`"version": "1.0.0"`, "src/keys.js", "@acme/security/keys")},
		{"a built file below it", inside, pack(`"version": "1.0.0"`, "src/keys.ts", "@acme/security/dist/keys")},

		{"another package", sure, map[string]string{"packages/security/package.json": fmt.Sprintf(about, `"main": "keys.js"`), "packages/security/keys.js": scriptKeys, "packages/cakes/package.json": `{ "name": "@acme/cakes", "main": "cakes.js" }`,
			"packages/cakes/cakes.js": "export function make(size) { return size; }\n", "packages/api/main.js": fmt.Sprintf(app, "@acme/cakes")}},
	})
	const tool = "const { make } = require('%s');\nmake(1024);\n"
	checkSizes(t, "dist", map[string]string{"package.json": `{ "name": "keytool", "main": "dist/index.js" }`, "src/index.ts": "export * from './keys';\n", "src/keys.ts": scriptKeys}, []sizeCase{
		{"the folder", "1024 bin/cli.js:2, 4096", map[string]string{"bin/cli.js": fmt.Sprintf(tool, "../dist")}},
		{"a file", "1024 bin/cli.js:2, 4096", map[string]string{"bin/cli.js": fmt.Sprintf(tool, "../dist/keys.js")}},
		{"its own name", "1024 bin/cli.js:2, 4096", map[string]string{"bin/cli.js": fmt.Sprintf(tool, "keytool")}},
		{"another folder", sure, map[string]string{"cakes/index.js": "exports.make = (size) => size;\n", "bin/cli.js": fmt.Sprintf(tool, "../cakes")}},
	})
	const module = "import { Module } from '@nestjs/common';\nimport { make } from './keys';\n@Module({\n  %s,\n})\nexport class App {}\n"
	checkSizes(t, "decorator", map[string]string{"keys.ts": scriptKeys}, []sizeCase{
		{"a value", "1024 app.ts:4, 4096", map[string]string{"app.ts": fmt.Sprintf(module, "providers: [{ provide: 'KEY', useValue: make(1024) }]")}},
		{"a factory", "1024 app.ts:4, 4096", map[string]string{"app.ts": fmt.Sprintf(module, "providers: [{ provide: 'KEY', useFactory: () => make(1024) }]")}},
		{"a call in a call", "1024 app.ts:4, 4096", map[string]string{"app.ts": fmt.Sprintf(module, "imports: [KeysModule.register({ key: make(1024) })]")}},
		{"of a field", "1024 app.ts:3, 4096", map[string]string{"app.ts": "import { make } from './keys';\nexport class App {\n  @Input({ key: make(1024) }) key: unknown;\n}\n"}},
		{"the function itself", open, map[string]string{"app.ts": fmt.Sprintf(module, "providers: [{ provide: 'KEY', useFactory: make }]")}},
		{"another function", sure, map[string]string{"app.ts": fmt.Sprintf(module, "providers: [{ provide: 'CAKE', useValue: bake(1024) }]")}},
	})
}

// In C# a class is known by its namespace, which a file, another file or a
// setting of the project brings in.
func TestNamespacesOfCSharp(t *testing.T) {
	const project = "<Project Sdk=\"Microsoft.NET.Sdk\">\n  <ItemGroup>\n    %s\n  </ItemGroup>\n</Project>\n"
	const keys, app = "using System.Security.Cryptography;\nnamespace Acme.%s;\npublic class Keys {\n  public RSA Make(int bits) { return RSA.Create(bits); }\n}\n", "class App { object Go() { return new %s().Make(1024); } }\n"
	const first, second, sure = "1024 App.cs:1, 4096 Ok.cs:2", "1024 App.cs:2, 4096 Ok.cs:2", "4096 Ok.cs:2"
	with := func(name, text, class string) map[string]string {
		return map[string]string{name: text, "App.cs": fmt.Sprintf(app, class)}
	}
	set := func(name, using, class string) map[string]string {
		return with(name, fmt.Sprintf(project, using), class)
	}
	own := func(using, class string) map[string]string {
		return map[string]string{"App.cs": using + "\n" + fmt.Sprintf(app, class)}
	}
	checkSizes(t, "using", map[string]string{"Keys.cs": fmt.Sprintf(keys, "Security"), "Ok.cs": "using Acme.Security;\nclass Ok { object Go() { return new Keys().Make(4096); } }\n"}, []sizeCase{
		{"a namespace", second, own("using Acme.Security;", "Keys")},
		{"another name for the class", second, own("using RsaKeys = Acme.Security.Keys;", "RsaKeys")},
		{"another name for the namespace", second, own("using Sec = Acme.Security;", "Sec.Keys")},
		{"its whole name", second, own("", "Acme.Security.Keys")},
		{"global", first, with("Usings.cs", "global using Acme.Security;\n", "Keys")},
		{"global with another name", first, with("Usings.cs", "global using RsaKeys = Acme.Security.Keys;\n", "RsaKeys")},
		{"in the project", first, set("App.csproj", `<Using Include="Acme.Security" />`, "Keys")},
		{"in the project with another name", first, set("App.csproj", `<Using Include="Acme.Security.Keys" Alias="RsaKeys" />`, "RsaKeys")},
		{"for all projects", first, set("Directory.Build.props", `<Using Include="Acme.Security" />`, "Keys")},
		{"for all projects with another name", first, set("Directory.Build.props", `<Using Alias="RsaKeys" Include="Acme.Security.Keys" />`, "RsaKeys")},

		{"none", sure, own("", "Keys")},
		{"another namespace", sure, own("using Acme.Cakes;", "Keys")},
		{"another namespace in the project", sure, set("App.csproj", `<Using Include="Acme.Cakes" />`, "Keys")},
		{"another class by that name", sure, map[string]string{"Oven.cs": "namespace Acme.Cakes;\npublic class Oven { public int Make(int size) { return size; } }\n", "App.cs": "using Keys = Acme.Cakes.Oven;\n" + fmt.Sprintf(app, "Keys")}},
	})
	checkSizes(t, "two classes", map[string]string{"One.cs": fmt.Sprintf(keys, "One"), "Two.cs": fmt.Sprintf(keys, "Two")}, []sizeCase{
		{"each with its using", "1024 App.cs:2, 4096 Ok.cs:2", map[string]string{"App.cs": "using Acme.One;\n" + fmt.Sprintf(app, "Keys"), "Ok.cs": "using Acme.Two;\nclass Ok { object Go() { return new Keys().Make(4096); } }\n"}},
		{"with their whole names", "1024 App.cs:1, 4096 Ok.cs:1", map[string]string{"App.cs": fmt.Sprintf(app, "Acme.One.Keys"), "Ok.cs": "class Ok { object Go() { return new Acme.Two.Keys().Make(4096); } }\n"}},
		{"in the namespace of one", "1024 App.cs:2, ?", map[string]string{"App.cs": "namespace Acme.One;\n" + fmt.Sprintf(app, "Keys")}},
		{"in a namespace below one", "1024 App.cs:2, ?", map[string]string{"App.cs": "namespace Acme.One.Web;\n" + fmt.Sprintf(app, "Keys")}},
		{"both can be meant", "?, ?", map[string]string{"App.cs": "using Acme.One;\nusing Acme.Two;\nclass App { object Go(Keys keys) { return keys.Make(1024); } }\n"}},
	})
	base := strings.Replace(fmt.Sprintf(keys, "Shop"), "public class Keys {\n  public RSA Make(int bits)", "public class Keys(int bits) {\n  public RSA Make()", 1)
	below := func(text string) map[string]string {
		return map[string]string{"Weak.cs": "namespace Acme.Shop;\n" + text}
	}
	checkSizes(t, "a class made from it", map[string]string{"Keys.cs": base, "Ok.cs": "namespace Acme.Shop;\nclass Ok { object Go() { return new Keys(4096).Make(); } }\n"}, []sizeCase{
		{"with a size", "1024 Weak.cs:2, 4096 Ok.cs:2", below("class Weak() : Keys(1024) { }\n")},
		{"without a body", "1024 Weak.cs:2, 4096 Ok.cs:2", below("class Weak(string name) : Keys(1024);\n")},
		{"that hands its size on", "1024 Weak.cs:3, 4096 Ok.cs:2", below("class Sized(int size) : Keys(size) { }\nclass App { object Go() { return new Sized(1024).Make(); } }\n")},
		{"another class", "4096 Ok.cs:2", below("class Oven(int size) { }\nclass Small() : Oven(1024) { }\n")},
	})
}

// Some editors put a mark at the start of a file, or end its lines in another way.
func TestMarksAndLineEndings(t *testing.T) {
	const mark = "\ufeff"
	const program = "package main\n\nimport \"acme.io/shop/keys\"\n\n/* The size. */ var size = 1024\n\nfunc main() { keys.Make(size) }\n"
	goFiles := func(text string) map[string]string {
		return map[string]string{"go.mod": "module acme.io/shop\n", "keys/keys.go": strings.Replace(goLimit, "func Make() (*rsa.PrivateKey, error) { return rsa.GenerateKey(rand.Reader, Bits) }", "func Make(bits int) (*rsa.PrivateKey, error) { return rsa.GenerateKey(rand.Reader, bits) }\n\nfunc Good() { Make(4096) }", 1), "main.go": text}
	}
	checkSizes(t, "Go", map[string]string{}, []sizeCase{
		{"plain", "1024 main.go:7, 4096", goFiles(program)},
		{"a mark", "1024 main.go:7, 4096", goFiles(mark + program)},
		{"lines of Windows", "1024 main.go:7, 4096", goFiles(strings.ReplaceAll(program, "\n", "\r\n"))},
	})
	const settings = `{ "name": "shop", "imports": { "#crypto": "./src/lib/keys.js" } }`
	const app = "import { make } from '#crypto';\nmake(1024);\n"
	checkSizes(t, "JavaScript", map[string]string{"src/lib/keys.js": scriptKeys}, []sizeCase{
		{"a mark in the settings", "1024 src/app.js:2, 4096", map[string]string{"package.json": mark + settings, "src/app.js": app}},
		{"a mark in the file", "1024 src/app.js:2, 4096", map[string]string{"package.json": settings, "src/app.js": mark + app}},
		{"lines of Windows", "1024 src/app.js:2, 4096", map[string]string{"package.json": settings, "src/app.js": strings.ReplaceAll(app, "\n", "\r\n")}},
	})
	const python = "from cryptography.hazmat.primitives.asymmetric import rsa\ndef make(bits):\n    return rsa.generate_private_key(65537, bits)\nmake(4096)\n"
	checkSizes(t, "Python", map[string]string{"keys.py": python}, []sizeCase{
		{"a mark", "1024 app.py:2, 4096", map[string]string{"app.py": mark + "from keys import make\nmake(1024)\n"}},
		{"lines of Windows", "1024 app.py:2, 4096", map[string]string{"app.py": "from keys import make\r\nmake(1024)\r\n"}},
	})
}
