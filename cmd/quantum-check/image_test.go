// SPDX-License-Identifier: Apache-2.0

package main

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cybrsoldier/quantum-check/engine"
)

func runCLI(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var active activeRun
	var output, diagnostics bytes.Buffer
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	status := run(context.Background(), args, &output, &diagnostics, executable, &active)
	return status, output.String(), diagnostics.String()
}

func tarFile(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var out bytes.Buffer
	archive := tar.NewWriter(&out)
	for name, text := range files {
		if err := archive.WriteHeader(&tar.Header{Name: name, Size: int64(len(text)), Mode: 0o644}); err != nil {
			t.Fatal(err)
		}
		if _, err := archive.Write([]byte(text)); err != nil {
			t.Fatal(err)
		}
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func TestImageAndRulesCommands(t *testing.T) {
	folder := t.TempDir()
	save := func(name string, data []byte) string {
		name = filepath.Join(folder, name)
		if err := os.WriteFile(name, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return name
	}
	layer := tarFile(t, map[string]string{
		"app/a.py":             "import hashlib, acme_seal\nhashlib.md5(b'x')\nacme_seal.keys.new_rsa(3072)\n",
		"app/b.js":             "const seal = require('@acme/seal');\nseal.sign(x);\nconst c = require('crypto');\nc.createHash('md5');\n",
		"usr/lib/python3/l.py": "import hashlib\nhashlib.md5(b'x')\n",
		"lib/apk/db/installed": "P:libssl3\nV:3.5.4-r0\n",
	})
	image := save("image.tar", tarFile(t, map[string]string{"l.tar": string(layer), "manifest.json": `[{"RepoTags":["shop:1"],"Layers":["l.tar"]}]`}))
	broken := save("broken.json", []byte("{"))
	inventory, findings := filepath.Join(folder, "cbom.json"), filepath.Join(folder, "out.sarif")
	const rules = "../../examples/rules/acme-seal.json"

	status, output, diagnostics := runCLI(t, "image", "--format", "json", "--cbom", inventory, "--sarif", findings, "--rules", broken, "--rules", rules, image)
	if status != 0 && status != 2 {
		t.Fatalf("status %d: %s", status, diagnostics)
	}
	if !strings.Contains(diagnostics, "broken.json was not used") {
		t.Errorf("diagnostics %q", diagnostics)
	}
	var result engine.Run
	if err := json.Unmarshal([]byte(output), &result); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, item := range result.Observations {
		got = append(got, strings.Join([]string{item.Locator, item.Algorithm + item.Package, item.Context, item.RuleSource}, " "))
	}
	slices.Sort(got)
	want := []string{"app/a.py MD5  ", "app/a.py RSA  acme-seal", "app/b.js ECC  acme-seal", "app/b.js MD5  ", "lib/apk/db/installed libssl3  ", "usr/lib/python3/l.py MD5 vendored "}
	if result.Mode != "image" || !slices.Equal(got, want) {
		t.Errorf("mode %s, found %q, want %q", result.Mode, got, want)
	}
	if !slices.Equal(result.RuleFiles, []string{"acme-seal"}) {
		t.Errorf("rule files %q", result.RuleFiles)
	}
	if notes := strings.Join(result.Limitations, "\n"); !strings.Contains(notes, "Rule file 1 of 2 was not used") || strings.Contains(notes, folder) {
		t.Errorf("notes %s", notes)
	}
	for path, part := range map[string]string{inventory: `"quantum-check:ruleSource"`, findings: "Found by the rule file acme-seal, not by a rule of Quantum Check"} {
		if data, err := os.ReadFile(path); err != nil || !strings.Contains(string(data), part) {
			t.Errorf("%s has no %q (%v)", path, part, err)
		}
	}

	if _, output, _ = runCLI(t, "image", "--show-paths", "--rules", rules, image); !strings.Contains(output, "found by the rule file acme-seal") || !strings.Contains(output, "app/a.py") {
		t.Errorf("text report:\n%s", output)
	}
	for _, sample := range []struct {
		status int
		part   string
		args   []string
	}{
		{0, "all examples of 3 rules", []string{"rules", "test", rules}},
		{1, "not in the format", []string{"rules", "test", rules, broken}},
		{1, "could not be read", []string{"rules", "test", filepath.Join(folder, "none")}},
		{3, "Usage", []string{"rules"}},
		{3, "Usage", []string{"rules", "check", rules}},
		{3, "docker save", []string{"image"}},
		{4, "no saved container image", []string{"image", broken}},
		{4, "shop:1", []string{"image", "--select", "other", image}},
	} {
		if status, output, diagnostics := runCLI(t, sample.args...); status != sample.status || !strings.Contains(output+diagnostics, sample.part) {
			t.Errorf("%q gave %d: %s%s", sample.args, status, output, diagnostics)
		}
	}
}
