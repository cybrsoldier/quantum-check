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
	"time"

	"github.com/cybrsoldier/quantum-check/code"
	"github.com/cybrsoldier/quantum-check/engine"
)

func TestInterruptCleanupSetting(t *testing.T) {
	root := fixtureSourceRoot(t)
	for _, tc := range []struct {
		name string
		args []string
		ms   int64
	}{
		{name: "default", ms: 50},
		{name: "override", args: []string{"--interrupt-cleanup-timeout", "125ms"}, ms: 125},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var active activeRun
			var output, diagnostics bytes.Buffer
			args := append([]string{"code", "--format", "json"}, tc.args...)
			status := run(context.Background(), append(args, root), &output, &diagnostics, "", &active)
			if status != 0 || diagnostics.Len() != 0 {
				t.Fatalf("code returned %d with diagnostics %q", status, diagnostics.String())
			}
			var snapshot engine.Run
			if err := json.Unmarshal(output.Bytes(), &snapshot); err != nil {
				t.Fatal(err)
			}
			if got := snapshot.Budgets["interrupt_cleanup_ms"]; got != tc.ms {
				t.Fatalf("reported interrupt cleanup deadline = %d ms, want %d ms", got, tc.ms)
			}
		})
	}
}

func TestBudgetFallback(t *testing.T) {
	root := fixtureSourceRoot(t)
	defaults := code.Defaults()
	for _, tc := range []struct {
		flag, invalid string
		key           string
		want          int64
	}{
		{"timeout", "0s", "deadline_ms", (15 * time.Second).Milliseconds()},
		{"max-entries", "fixture-not-a-number", "entries", int64(defaults.MaxEntries)},
		{"max-file-bytes", "-1", "file_bytes", defaults.MaxFileBytes},
		{"max-total-bytes", "0", "total_bytes", defaults.MaxTotalBytes},
		{"max-depth", "-2", "depth", int64(defaults.MaxDepth)},
		{"max-findings", "12345678901234567890123456789", "observations", int64(defaults.MaxFindings)},
		{"max-site-probe-bytes", "-1", "site_probe_bytes", defaults.MaxSiteProbeBytes},
		{"javascript-file-timeout", "-1ms", "javascript_file_ms", (5 * time.Second).Milliseconds()},
		{"interrupt-cleanup-timeout", "-1ns", "interrupt_cleanup_ms", 50},
	} {
		t.Run(tc.flag, func(t *testing.T) {
			var output, diagnostics bytes.Buffer
			status := run(context.Background(), []string{"code", "--format", "json", "--" + tc.flag, tc.invalid, root}, &output, &diagnostics, "", nil)
			if status != 0 {
				t.Fatalf("code returned %d with diagnostics %q", status, diagnostics.String())
			}
			if message := diagnostics.String(); !strings.Contains(message, "invalid --"+tc.flag) ||
				!strings.Contains(message, "using the default") || !strings.Contains(message, "--help") {
				t.Fatalf("expected actionable fallback diagnostic, got %q", message)
			}
			var snapshot engine.Run
			if err := json.Unmarshal(output.Bytes(), &snapshot); err != nil {
				t.Fatal(err)
			}
			if got := snapshot.Budgets[tc.key]; got != tc.want {
				t.Fatalf("effective %s = %d, want %d", tc.key, got, tc.want)
			}
		})
	}
}

func TestNoFallbackForIndeterminateScopeOrOutput(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		want int
		fix  string
	}{
		{"root", []string{"code", filepath.Join(t.TempDir(), "missing")}, 4, "choose a readable directory"},
		{"format", []string{"code", "--format", "typo", "."}, 3, "--format text or --format json"},
		{"revision", []string{"code", "--revision", "typo", "."}, 3, "a hexadecimal commit ID"},
		{"approval digest", []string{"code", "--scope-digest", "typo", "."}, 3, "a 64-character hexadecimal SHA-256 digest"},
		{"authorization", []string{"web", "www.example.com"}, 5, "--authorized"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var output, diagnostics bytes.Buffer
			status := run(context.Background(), tc.args, &output, &diagnostics, "", nil)
			if status != tc.want || output.Len() != 0 || !strings.Contains(diagnostics.String(), tc.fix) {
				t.Fatalf("code returned %d with output %q and diagnostics %q", status, output.String(), diagnostics.String())
			}
		})
	}
}

func fixtureSourceRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "input.go"), []byte("package input; const label = \"fixture\""), 0600); err != nil {
		t.Fatal(err)
	}
	return root
}
