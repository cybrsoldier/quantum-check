// SPDX-License-Identifier: Apache-2.0

package cbom

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/cybrsoldier/quantum-check/engine"
)

func TestExportDeterminismAndRefs(t *testing.T) {
	run := engine.NewRun("web", "www.example.com", "fixture")
	run.Add(engine.Observation{Source: "tls", Purpose: "key_establishment", Algorithm: "X25519MLKEM768", Locator: "hybrid", Result: engine.Ready})
	run.TLS = []engine.TLSObservation{{Profile: "hybrid", PeerStatus: "verified", Version: "TLS 1.3", PublicKey: "ECDSA", Fingerprint: "synthetic-identifier"}}
	first, err := Build(run)
	if err != nil {
		t.Fatal(err)
	}
	second, err := Build(run)
	if err != nil || !bytes.Equal(first, second) {
		t.Fatal("same snapshot produced different output")
	}
	if !bytes.Contains(first, []byte("certificate-000001")) || !bytes.Contains(first, []byte("dependsOn")) {
		t.Fatal("missing evidence relationship")
	}
	broken := bytes.ReplaceAll(first, []byte(`"ref": "protocol-000001"`), []byte(`"ref": "missing"`))
	if err := Validate(broken); err == nil {
		t.Fatal("missing dependency reference was accepted")
	}
	broken = bytes.ReplaceAll(first, []byte(`"specVersion": "1.7"`), []byte(`"specVersion": "0.0"`))
	if err := Validate(broken); err == nil {
		t.Fatal("invalid interchange version was accepted")
	}
}

func TestSaveDoesNotOverwrite(t *testing.T) {
	out := filepath.Join(t.TempDir(), "inventory.json")
	if err := Save(out, []byte("first")); err != nil {
		t.Fatal(err)
	}
	if err := Save(out, []byte("second")); !os.IsExist(err) {
		t.Fatalf("expected no-clobber failure, got %v", err)
	}
	content, err := os.ReadFile(out)
	if err != nil || string(content) != "first" {
		t.Fatalf("saved artifact changed: %q %v", content, err)
	}
}
