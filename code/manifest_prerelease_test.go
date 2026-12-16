// SPDX-License-Identifier: Apache-2.0

package code_test

import (
	"context"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cybrsoldier/quantum-check/cbom"
	"github.com/cybrsoldier/quantum-check/code"
	"github.com/cybrsoldier/quantum-check/engine"
)

func TestDeclaredPrereleasesInCBOM(t *testing.T) {
	fixtures := map[string]string{
		"package.json": `{
			"dependencies": {
				"@noble/post-quantum": "^6.1.0-beta.2",
				"@noble/ciphers": ">=6.1.0-beta.2 <7.0.0 || ~7.1.0",
				"@noble/curves": "1.2.x",
				"@noble/hashes": "6.1.0-2",
				"bcrypt": "file:../synthetic-path",
				"crypto-js": "https://fixture.invalid/synthetic-module",
				"jose": "latest",
				"node-forge": "1.8 - 2.0",
				"elliptic": "6.1.0-beta.synthetic-qualifier",
				"jsrsasign": "6.1.0-beta.2+synthetic-build",
				"tweetnacl": ">=6.1.0-beta.2 latest"
			}
		}`,
		"requirements.txt": `cryptography==45.0.0rc1
pyjwt>=2.12.0b1, <3
pyopenssl~=25.0.0rc1
bcrypt==4.4.0pre1
pycryptodome==3.23.0rc1-synthetic-note
pycryptodomex==3.23.0rc1+synthetic-pip-build
pynacl @ https://fixture.invalid/synthetic-wheel.whl
passlib==1.7.4
`,
		"pom.xml": `<project><dependencies><dependency><groupId>org.bouncycastle</groupId>
			<artifactId>bcprov-jdk18on</artifactId><version>1.80-beta1</version>
			</dependency></dependencies></project>`,
		"go.mod": `module fixture.invalid/example
require github.com/cloudflare/circl v1.6.0-rc.1
`,
	}
	root := t.TempDir()
	for name, content := range fixtures {
		if err := os.WriteFile(filepath.Join(root, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	run := engine.NewRun("code", "fixture", "dependency-versions")
	if err := code.Scan(context.Background(), root, code.Defaults(), run); err != nil {
		t.Fatal(err)
	}
	if run.Coverage.Checked != len(fixtures) || len(run.Coverage.Skipped) != 0 {
		t.Fatalf("unexpected coverage %+v", run.Coverage)
	}
	encoded, err := cbom.Build(run)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{
		"synthetic-path", "synthetic-module", "latest", "synthetic-qualifier",
		"synthetic-build", "synthetic-note", "synthetic-pip-build", "synthetic-wheel",
	} {
		if strings.Contains(string(encoded), value) {
			t.Errorf("CBOM contains unapproved dependency text %q", value)
		}
	}

	var document struct {
		Components []struct {
			Name       string
			Version    string
			Properties []struct{ Name, Value string }
		}
	}
	if err := json.Unmarshal(encoded, &document); err != nil {
		t.Fatal(err)
	}
	got := make(map[string]string)
	for _, component := range document.Components {
		if component.Version != "" {
			t.Errorf("%s exported a declaration as installed version %q", component.Name, component.Version)
		}
		for _, property := range component.Properties {
			if property.Name == "quantum-check:declaredVersion" {
				got[component.Name] = property.Value
			}
		}
	}
	want := map[string]string{
		"@noble/post-quantum":             "^6.1.0-beta.2",
		"@noble/ciphers":                  ">=6.1.0-beta.2 <7.0.0 || ~7.1.0",
		"@noble/curves":                   "1.2.x",
		"@noble/hashes":                   "6.1.0-2",
		"node-forge":                      "1.8 - 2.0",
		"cryptography":                    "45.0.0rc1",
		"pyjwt":                           ">=2.12.0b1, <3",
		"pyopenssl":                       "~=25.0.0rc1",
		"bcrypt":                          "4.4.0pre1",
		"passlib":                         "1.7.4",
		"org.bouncycastle:bcprov-jdk18on": "1.80-beta1",
		"github.com/cloudflare/circl":     "v1.6.0-rc.1",
	}
	if !maps.Equal(got, want) {
		t.Errorf("CBOM declared versions = %v, want %v", got, want)
	}
}
