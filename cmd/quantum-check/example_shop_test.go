// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"github.com/cybrsoldier/quantum-check/engine"
)

// The README and its drawings show this result. Change them together.
func TestExampleShopMatchesREADME(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	output, err := exec.Command(executable, testCLIMarker, "code", "--show-paths", "--timeout", "2m",
		"--javascript-file-timeout", "1m", "--format", "json", "../../examples/pebble-books").Output()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 2 {
		t.Fatalf("expected a finished check with unknown results, got %v", err)
	}
	var result struct {
		Coverage     struct{ Visited, Selected, Checked, Excluded int }
		Observations []struct {
			Result, Locator, Algorithm string
			Line                       int
		}
	}
	if err := json.Unmarshal(output, &result); err != nil {
		t.Fatal(err)
	}
	got := map[string][]string{}
	for _, item := range result.Observations {
		got[item.Result] = append(got[item.Result], fmt.Sprintf("%s:%d %s", item.Locator, item.Line, item.Algorithm))
	}
	want := map[string][]string{
		engine.AtRisk: {"api/receipts.py:4 RSA", "server/nginx.conf:4 legacy TLS", "web/login.js:4 RSA"},
		engine.Unknown: {"server/nginx.conf:4 TLS", "server/nginx.conf:4 TLS",
			"tools/checksum.go:7 SHA-256", "web/login.js:7 MD5"}, // Only MD5 is a question. The others are for the inventory.
	}
	for verdict, lines := range want {
		slices.Sort(got[verdict])
		if !slices.Equal(got[verdict], lines) {
			t.Errorf("%s: got %q, want %q", verdict, got[verdict], lines)
		}
	}
	if len(got) != len(want) || fmt.Sprint(result.Coverage) != "{8 4 4 0}" {
		t.Errorf("results %v, coverage %+v", got, result.Coverage)
	}
}

// The README also shows what the report says to do next.
func TestExampleShopNextStepsMatchREADME(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	output, _ := exec.Command(executable, testCLIMarker, "code", "--timeout", "2m", "--javascript-file-timeout", "1m", "../../examples/pebble-books").Output()
	readme, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	_, steps, found := strings.Cut(string(output), "\nnext steps\n")
	steps, _, _ = strings.Cut(steps, "\n\n")
	text := strings.ReplaceAll(string(readme), "\r\n", "\n")
	if !found || !strings.Contains(text, "\nnext steps\n"+steps+"\n```") {
		t.Fatalf("the README does not show these steps:\n%s", steps)
	}
}
