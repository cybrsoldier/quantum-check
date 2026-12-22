// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cybrsoldier/quantum-check/cbom"
	"github.com/cybrsoldier/quantum-check/engine"
)

func TestAuditPack(t *testing.T) {
	root, pack := t.TempDir(), filepath.Join(t.TempDir(), "new", "audit")
	source := "from cryptography.hazmat.primitives.asymmetric import rsa\nkey = rsa.generate_private_key(65537, 2048)\n"
	if err := os.WriteFile(filepath.Join(root, "a.py"), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	check := func(want int, args ...string) (string, string) {
		t.Helper()
		var output, diagnostics bytes.Buffer
		if got := run(context.Background(), args, &output, &diagnostics, "", nil); got != want {
			t.Errorf("%q gave %d and not %d: %s", args, got, want, diagnostics.String())
		}
		return output.String(), diagnostics.String()
	}
	// The pack changes nothing about how the check ends.
	check(1, "code", "--fail-on-risk", "--audit-pack", pack, root)

	sums, err := os.ReadFile(filepath.Join(pack, auditSums))
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{auditReport: "a.py:2", auditTable: "a.py,2,RSA", auditResult: `"locator": "a.py"`, auditInventory: `"specVersion"`} {
		data, err := os.ReadFile(filepath.Join(pack, name))
		if err != nil || !strings.Contains(string(data), want) {
			t.Errorf("%s does not have %q: %v", name, want, err)
		}
		if !strings.Contains(string(sums), fmt.Sprintf("%x  %s\n", sha256.Sum256(data), name)) {
			t.Errorf("the checksum of %s is wrong or missing", name)
		}
	}
	entries, _ := os.ReadDir(pack)
	if len(entries) != 5 {
		t.Errorf("%d files in the pack", len(entries))
	}

	// An earlier pack stays as it is, and the check says so before it starts.
	output, why := check(3, "code", "--audit-pack", pack, root)
	if output != "" || !strings.Contains(why, "choose a new folder") {
		t.Errorf("%q %q", output, why)
	}
	// What cannot work is said before the check too.
	check(3, "code", "--audit-pack", filepath.Join(root, "a.py"), root)
	fresh := filepath.Join(t.TempDir(), "fresh")
	check(3, "code", "--audit-pack", fresh, "--cbom", filepath.Join(fresh, auditInventory), root)
	// The earlier result is a baseline for the next pack.
	next := filepath.Join(t.TempDir(), "next")
	check(0, "code", "--fail-on-risk", "--audit-pack", next, "--baseline", filepath.Join(pack, auditResult), root)
	if data, _ := os.ReadFile(filepath.Join(next, auditReport)); !strings.Contains(string(data), "0 findings at risk are new.") {
		t.Error("the report does not compare with the earlier pack")
	}
}

// A pack without an inventory is better than none, and it says what is missing.
func TestAuditPackWithoutInventory(t *testing.T) {
	folder := t.TempDir()
	run := engine.NewRun("code", "local source tree", "test")
	run.Add(engine.Observation{Kind: "OBSERVED", Source: "pem_certificate", Algorithm: "RSA", Purpose: "key_material", Locator: "a.pem", Result: engine.AtRisk, NotAfter: "no date", NotBefore: "no date"})
	if _, err := cbom.Build(run); err == nil {
		t.Skip("this result has an inventory now")
	}
	var publisher cbom.Publisher
	var said bytes.Buffer
	if err := (&summaryOutput{auditFolder: folder}).saveAuditPack(run, &publisher, &said); err != nil {
		t.Fatal(err)
	}
	page, err := os.ReadFile(filepath.Join(folder, auditReport))
	if err != nil || !strings.Contains(string(page), "could not be made in this run") || strings.Contains(string(page), "<dt>"+auditInventory) || said.Len() == 0 {
		t.Errorf("%v %q", err, said.String())
	}
	if _, err := os.Stat(filepath.Join(folder, auditInventory)); err == nil {
		t.Error("there is an inventory")
	}
}

// Half a pack looks like a whole one, so a pack that cannot be finished is
// taken away again.
func TestHalfAnAuditPackIsRemoved(t *testing.T) {
	folder := t.TempDir()
	other := filepath.Join(folder, auditSums) // It came after the check began.
	if err := os.WriteFile(other, []byte("mine"), 0o600); err != nil {
		t.Fatal(err)
	}
	var publisher cbom.Publisher
	if err := (&summaryOutput{auditFolder: folder}).saveAuditPack(engine.NewRun("code", "x", "test"), &publisher, &bytes.Buffer{}); err == nil {
		t.Fatal("the pack took the place of a file")
	}
	entries, _ := os.ReadDir(folder)
	if data, _ := os.ReadFile(other); len(entries) != 1 || string(data) != "mine" {
		t.Errorf("%v %q", entries, data)
	}
}
