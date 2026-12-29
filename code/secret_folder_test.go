// SPDX-License-Identifier: Apache-2.0

package code

import (
	"context"
	"io/fs"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/cybrsoldier/quantum-check/engine"
)

// openedFiles remembers which files were opened.
type openedFiles struct {
	fstest.MapFS
	names []string
}

func (o *openedFiles) Open(name string) (fs.File, error) {
	file, err := o.MapFS.Open(name)
	if err == nil {
		if info, failed := file.Stat(); failed == nil && !info.IsDir() {
			o.names = append(o.names, name)
		}
	}
	return file, err
}

// In a folder such as credentials only source code is opened. The report has
// one line for all other files in it, and none when there are no others.
func TestFoldersOfSecrets(t *testing.T) {
	const python, script = "import hashlib\nhashlib.md5(b'')\n", "const c = require('crypto'); c.createHash('md5');\n"
	const ruby, swift = "require 'digest'\nDigest::MD5.hexdigest('')\n", "import CryptoKit\nlet a = Insecure.MD5.hash(data: Data())\n"
	code := map[string]string{
		"app/credentials/store.py":        python,
		"app/credentials/web/secrets.ts":  script,
		"only/client-secret/a.py":         python,
		"only/client-secret/b/c.py":       python,
		"secrets/next.js/a.js":            script,
		"id_rsa/tool.py":                  python,
		"app/credentials/add_secret.rb":   ruby,
		"app/credentials/Rakefile":        ruby,
		"app/credentials/web/Vault.swift": swift,
	}
	others := map[string]string{
		"app/credentials/prod.json":           `{"password": "x"}`,
		"app/credentials/web/.env":            "KEY=x",
		"app/credentials/web/deep/token":      "x",
		"app/credentials/package.json":        `{"dependencies": {"node-forge": "1.3.1"}}`,
		"app/credentials/main.tf":             syntheticKey,
		"app/credentials/config.key.js":       script,
		"app/credentials/.env/lib/a.py":       python,
		"app/credentials/node_modules/x/a.js": script,
		"app/credentials/secrets.yml.erb":     "key: <%= Digest::MD5.hexdigest('') %>",
		"app/credentials/production.key.rb":   ruby,
		"app/credentials/Secrets.plist":       "x",
		"secrets/server.crt":                  "x",
		"secrets/server.pem":                  "x",
		"secrets/next.js/server.crt":          "x",
		"secrets/sites-enabled/default":       "server { listen 443 ssl; ssl_protocols TLSv1; }",
		"secrets/values.yaml":                 "a: b",
		"private-keys/one.txt":                "x",
		"private-keys/two.txt":                "x",
		".env/lib/b.py":                       python,
		"keys.pem/c.py":                       python,
	}
	files := &openedFiles{MapFS: fstest.MapFS{"secrets/link.py": {Data: []byte("../a.py"), Mode: fs.ModeSymlink}}}
	for _, list := range []map[string]string{code, others} {
		for name, text := range list {
			files.MapFS[name] = &fstest.MapFile{Data: []byte(text)}
		}
	}
	options := Defaults()
	options.ShowPaths = true
	run := engine.NewRun("code", "synthetic", "test")
	if err := ScanFS(context.Background(), files, options, run); err != nil {
		t.Fatal(err)
	}
	var want, found, gaps, locators []string
	for name := range code {
		want = append(want, name)
	}
	for _, item := range run.Observations {
		if item.Algorithm == "MD5" {
			found = append(found, item.Locator)
		}
	}
	for _, name := range []string{".env", "app/credentials", "keys.pem", "private-keys", "secrets"} {
		locators = append(locators, engine.Locator(name, true)+" sensitive input name excluded")
	}
	locators = append(locators, engine.Locator("secrets/link.py", false)+" symbolic link skipped")
	for _, gap := range run.Coverage.Skipped {
		gaps = append(gaps, gap.Locator+" "+gap.Reason)
	}
	for _, list := range [][]string{want, found, gaps, locators, files.names} {
		slices.Sort(list)
	}
	if !slices.Equal(found, want) {
		t.Errorf("findings in %q, want %q", found, want)
	}
	if opened := slices.Compact(files.names); !slices.Equal(opened, want) {
		t.Errorf("opened %q, want %q", opened, want)
	}
	if !slices.Equal(gaps, locators) {
		t.Errorf("gaps %q, want %q", gaps, locators)
	}
	for name := range files.MapFS { // What a check of a container keeps.
		if _, wanted := code[name]; name != "secrets/link.py" && Reads(name, options) != wanted {
			t.Errorf("%s: Reads gives %t", name, !wanted)
		}
	}
	for _, gap := range gaps {
		if strings.Contains(gap, "secret") || strings.Contains(gap, "credentials") {
			t.Errorf("a name is shown: %s", gap)
		}
	}
}

// In the folders of a system these places are counted together.
func TestFoldersOfSecretsInASystem(t *testing.T) {
	options := Defaults()
	options.System = true
	run := engine.NewRun("container", "synthetic", "test")
	if err := ScanFS(context.Background(), fstest.MapFS{
		"usr/lib/python3/dist-packages/google/credentials/a.json": {Data: []byte("{}")},
		"usr/lib/python3/dist-packages/google/credentials/b.json": {Data: []byte("{}")},
		"usr/lib/python3/dist-packages/other/secrets/a.py":        {Data: []byte("import hashlib\nhashlib.md5(b'')\n")},
	}, options, run); err != nil {
		t.Fatal(err)
	}
	if len(run.Coverage.Skipped) != 0 || len(run.Observations) != 1 || !slices.ContainsFunc(run.Limitations, func(line string) bool {
		return strings.HasPrefix(line, "1 files or folders in system folders")
	}) {
		t.Errorf("%+v %+v %q", run.Coverage, run.Observations, run.Limitations)
	}
}
