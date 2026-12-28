// SPDX-License-Identifier: Apache-2.0

package code

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cybrsoldier/quantum-check/engine"
)

func TestJavaScriptRules(t *testing.T) {
	source := []byte("import * as crypt from 'node:crypto';\n" +
		"import {createHmac as mac} from 'crypto';\n" +
		"crypt.generateKeyPairSync('rsa', {modulusLength:3072});\n" +
		"crypt.createECDH('secp384r1');\n" +
		"mac('sha1', 'SYNTHETIC_PRIVATE_VALUE');\n" +
		"const {createHash: hash} = require('node:crypto');\n" +
		"hash('md5').update('test');\n" +
		"hash(algorithm);\n" +
		"function local(crypt) { crypt.createHmac('md5', 'not-the-crypto-module'); }\n" +
		"// crypt.createHmac('md5', 'comment')\n" +
		"const text = \"crypt.createHmac('md5', 'literal')\";")
	found, overflow, reason := scanJavaScript(source, 20)
	if overflow || reason != "" || len(found) != 5 {
		t.Fatalf("observations=%+v overflow=%v reason=%q", found, overflow, reason)
	}
	expect := []struct {
		algorithm string
		bits      int
		result    string
	}{
		{"RSA", 3072, engine.AtRisk},
		{"ECC", 384, engine.AtRisk},
		{"SHA-1", 0, engine.AtRisk},
		{"MD5", 0, engine.Unknown},
		{"", 0, engine.Unknown},
	}
	for i, want := range expect {
		got := found[i]
		if got.Algorithm != want.algorithm || got.Bits != want.bits || got.Result != want.result {
			t.Errorf("observation %d = %+v, expected %+v", i, got, want)
		}
	}
	if found[0].Line != 3 {
		t.Errorf("RSA observation line = %d, want 3", found[0].Line)
	}
	data, _ := json.Marshal(found)
	if strings.Contains(string(data), "SYNTHETIC_PRIVATE_VALUE") {
		t.Fatal("source secret appeared in observation")
	}
}

func TestNPMDeclaresAndResolvesSeparately(t *testing.T) {
	declared, _, reason := scanManifest([]byte(`{"dependencies":{"jose":"^6.0.0","crypto-js":"https://example.invalid/token"}}`), 10)
	if reason != "" || len(declared) != 2 || declared[0].Version != "" || declared[1].Version != "^6.0.0" {
		t.Fatalf("declared=%+v reason=%q", declared, reason)
	}
	resolved, _, reason := scanLock([]byte(`{"lockfileVersion":3,"packages":{"":{"dependencies":{"jose":"^6.0.0"}},"node_modules/jose":{"version":"6.0.1"},"node_modules/other/node_modules/hash.js":{"version":"1.1.7"}}}`), 10)
	if reason != "" || len(resolved) != 2 || resolved[0].Relation != "lockfile_direct" || resolved[1].Relation != "lockfile_nonroot" || resolved[0].Version != "6.0.1" {
		t.Fatalf("resolved=%+v reason=%q", resolved, reason)
	}
	aliases, _, reason := scanLock([]byte(`{"lockfileVersion":3,"packages":{"":{},"node_modules/jose":{"name":"other","version":"6.0.1"}}}`), 10)
	if reason != "" || len(aliases) != 1 || aliases[0].Relation != "lockfile_alias" || aliases[0].Version != "" {
		t.Fatalf("aliases=%+v reason=%q", aliases, reason)
	}
	if _, _, reason := scanLock([]byte(`{"lockfileVersion":1,"dependencies":{}}`), 10); reason == "" {
		t.Fatal("old format was treated as supported")
	}
}

func TestScanCoverageAndIsolation(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "root")
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	write := func(dir, name, data string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(parent, "external.js", "const c = require('crypto'); c.createHmac('md5', 'OUTSIDE_SCOPE');")
	write(root, "ordinary.cjs", "const c = require('crypto'); c.createHmac('sha1', 'SYNTHETIC_VALUE');")
	write(root, ".env", "SECRET=SYNTHETIC_VALUE")
	write(root, "broken.js", "const !!! SYNTHETIC_VALUE")
	write(root, "unhandled.vue", "export const a: number = 1")
	write(root, "package.json", `{"scripts":{"prepare":"touch SENTINEL_MUST_NOT_EXIST"},"main":"http://example.invalid/"}`)
	if err := os.Symlink(filepath.Join(parent, "external.js"), filepath.Join(root, "linked.js")); err != nil {
		t.Logf("symlink fixture unavailable: %v", err)
	}
	snapshot := engine.NewRun("code", "local source tree", "fixture")
	if err := Scan(context.Background(), root, Defaults(), snapshot); err != nil {
		t.Fatal(err)
	}
	if len(snapshot.Observations) != 1 || snapshot.Observations[0].Algorithm != "SHA-1" || snapshot.Status(false) != 2 {
		t.Fatalf("unexpected report %+v", snapshot)
	}
	if _, err := os.Stat(filepath.Join(root, "SENTINEL_MUST_NOT_EXIST")); !os.IsNotExist(err) {
		t.Fatal("unexpected script side effect")
	}
	data, _ := json.Marshal(snapshot)
	for _, needle := range []string{"SYNTHETIC_VALUE", "OUTSIDE_SCOPE", parent, "ordinary.cjs"} {
		if strings.Contains(string(data), needle) {
			t.Errorf("report disclosed %q", needle)
		}
	}
}

func TestEntryAndObservationBudgets(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"a.js", "b.js"} {
		if err := os.WriteFile(filepath.Join(root, name), []byte("const c=require('crypto'); c.createHmac('sha1','test'); c.createHmac('md5','test');"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	settings := Defaults()
	settings.MaxEntries = 1
	a := engine.NewRun("code", "fixture", "test")
	if err := Scan(context.Background(), root, settings, a); err != nil {
		t.Fatal(err)
	}
	if a.Coverage.Checked != 0 || a.Status(false) != 2 {
		t.Fatalf("entry budget not visible: %+v", a.Coverage)
	}
	settings = Defaults()
	settings.MaxFindings = 1
	b := engine.NewRun("code", "fixture", "test")
	if err := Scan(context.Background(), root, settings, b); err != nil {
		t.Fatal(err)
	}
	if len(b.Observations) != 1 || b.Status(false) != 2 {
		t.Fatalf("finding budget not visible: %+v", b)
	}
}

func TestUnsafeKeySizeInferenceIsOmitted(t *testing.T) {
	items, _, reason := scanJavaScript([]byte("const c=require('node:crypto'); "+
		"c.generateKeyPairSync('rsa',{namedCurve:'secp384r1'}); "+
		"c.generateKeyPairSync('rsa',{modulusLength:3072,...options}); "+
		"c.generateKeyPairSync('ec',{namedCurve:'secp384r1',namedCurve:actualCurve});"), 10)
	if reason != "" || len(items) != 3 {
		t.Fatalf("items=%+v reason=%q", items, reason)
	}
	for _, item := range items {
		if item.Bits != 0 || item.Parameter != "" {
			t.Fatalf("unsupported size inferred: %+v", item)
		}
	}
}

func TestDependencyInventoryDoesNotMaskPolicyFinding(t *testing.T) {
	snapshot := engine.NewRun("code", "source", "fixture")
	items, _, reason := scanManifest([]byte(`{"dependencies":{"jose":"^6.0.0"}}`), 5)
	if reason != "" || len(items) != 1 {
		t.Fatalf("items=%+v reason=%q", items, reason)
	}
	snapshot.Add(items[0])
	snapshot.Add(engine.Observation{Result: engine.AtRisk})
	if got := snapshot.Status(true); got != 1 {
		t.Fatalf("status=%d, expected completed at-risk status", got)
	}
}

// failingEntry stands for a mistake in a reader. It panics by itself: on Windows
// a nil pointer needs more room on the stack than a test may have left.
type failingEntry struct{ os.DirEntry }

func (failingEntry) Name() string { panic("a mistake in a reader") }

// A mistake in a reader costs one file, and the report says which.
func TestFailedReader(t *testing.T) {
	defer func(before bool) { panicsEndScan = before }(panicsEndScan)
	panicsEndScan = false
	run := engine.NewRun("code", "synthetic", "test")
	s := &scanner{ctx: context.Background(), options: Defaults(), run: run, last: true}
	s.file("shop/a.swift", failingEntry{})
	if len(run.Coverage.Skipped) != 1 || run.Coverage.Skipped[0].Reason != readerFailed || run.Status(false) != 2 {
		t.Errorf("%+v", run.Coverage.Skipped)
	}
}
