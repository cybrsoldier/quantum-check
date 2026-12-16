// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/cybrsoldier/quantum-check/code"
	"github.com/cybrsoldier/quantum-check/engine"
)

func TestCLIStatusesAndOutput(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	path := filepath.Join(root, "input.js")
	if err := os.WriteFile(path, []byte("const c = require('node:crypto'); c.createHmac('sha1', 'synthetic');"), 0600); err != nil {
		t.Fatal(err)
	}
	cbomPath := filepath.Join(t.TempDir(), "cbom.json")
	cases := []struct {
		args   []string
		expect int
	}{
		{[]string{"code", "--format", "json", root}, 0},
		{[]string{"code", "--format", "json", "--fail-on-risk", "--cbom", cbomPath, root}, 1},
		{[]string{"code", "--format", "json", "--max-file-bytes", "1", root}, 2},
		{[]string{"web", "http://www.example.com"}, 3},
		{[]string{"code", "--cbom", cbomPath, root}, 4},
		{[]string{"web", "www.example.com"}, 5},
	}
	for _, tc := range cases {
		var output, diagnostics bytes.Buffer
		got := run(context.Background(), tc.args, &output, &diagnostics, executable, nil)
		if got != tc.expect {
			t.Errorf("%v gave %d, expected %d (%s)", tc.args, got, tc.expect, diagnostics.String())
		}
		if got <= 2 {
			var snap engine.Run
			if err := json.Unmarshal(output.Bytes(), &snap); err != nil {
				t.Errorf("invalid report: %v", err)
			}
		}
	}
}

func TestCLIZeroUsesBudgetDefaults(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "input.go"), []byte("package input\nconst label = \"fixture\"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, test := range []string{
		"max-site-probe-bytes",
		"javascript-file-timeout",
	} {
		t.Run(test, func(t *testing.T) {
			var output, diagnostics bytes.Buffer
			status := run(context.Background(), []string{"code", "--format", "json", "--" + test, "0", root}, &output, &diagnostics, "", nil)
			if status != 0 || diagnostics.Len() != 0 {
				t.Fatalf("zero default returned %d: %s %s", status, diagnostics.String(), output.String())
			}
			var snapshot engine.Run
			if err := json.Unmarshal(output.Bytes(), &snapshot); err != nil {
				t.Fatal(err)
			}
			if got := snapshot.Budgets["site_probe_bytes"]; got != code.Defaults().MaxSiteProbeBytes {
				t.Errorf("site probe budget = %d", got)
			}
			if got := snapshot.Budgets["javascript_file_ms"]; got != 5000 {
				t.Errorf("JavaScript file budget = %d ms", got)
			}
		})
	}
}
