// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cybrsoldier/quantum-check/engine"
)

func TestSARIFOption(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "api", "server"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "api", "server", "nginx.conf"), []byte("\nssl_protocols TLSv1;\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(root)
	saved := filepath.Join(t.TempDir(), "report.sarif")
	check := func(args ...string) (int, string, string) {
		var output, diagnostics bytes.Buffer
		status := run(context.Background(), append([]string{"code"}, args...), &output, &diagnostics, "", nil)
		return status, output.String(), diagnostics.String()
	}
	if status, output, diagnostics := check("--sarif", saved, "api"); status != 0 || !strings.Contains(output, "server/nginx.conf:2") || diagnostics != "" {
		t.Fatal(status, output, diagnostics)
	}
	data, err := os.ReadFile(saved)
	if err != nil || !bytes.Contains(data, []byte(`"uri": "api/server/nginx.conf"`)) {
		t.Fatal(err, string(data))
	}
	if status, _, _ := check("--sarif", saved, "api"); status != 4 {
		t.Fatalf("an older report was written over: %d", status)
	}
	var snapshot engine.Run
	if _, output, _ := check("--format", "json", "--expiry-days", "90", "api"); json.Unmarshal([]byte(output), &snapshot) != nil || snapshot.Budgets["certificate_notice_days"] != 90 {
		t.Fatal(output)
	}
	if status, output, diagnostics := check("--expiry-days", "0", "api"); status != 0 || !strings.Contains(diagnostics, "using the default 30") {
		t.Fatal(status, output, diagnostics)
	}
}
