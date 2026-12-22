// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

// No case here makes a connection: each one ends before it.
func TestServerCommands(t *testing.T) {
	for _, tc := range []struct {
		args   string
		status int
		says   string
	}{
		{"ssh example.com", 5, "--authorized"},
		{"mail example.com", 5, "--authorized"},
		{"ssh --authorized example.com:22", 3, "without a scheme, port or path"},
		{"ssh --authorized 10.0.0.1", 3, "public DNS name"},
		{"ssh --authorized --port 70000 example.com", 3, "--port"},
		{"mail --authorized --mail-name a_b example.com", 3, "--mail-name"},
		{"mail --connect-timeout nonsense example.com", 5, "using the default 5s"},
		{"web --port 22 example.com", 3, "flags are invalid"},
		{"ssh --revision abcdef1 example.com", 3, "only with code"},
		{"login-system https://login.example.com/realms/staff", 5, "if your own apps use this login system, or you have permission to check it, rerun"},
		{"login-system --authorized http://login.example.com", 3, "enter the https address"},
		{"login-system --authorized https://10.0.0.1", 3, "with its public name"},
		{"login-system --authorized https://user:word@login.example.com", 3, "without a user name"},
		{"login-system --max-page-bytes nonsense login.example.com", 5, "using the default 5242880"},
		{"login-system --certificate-names login.example.com", 3, "flags are invalid"},
		{"login-system", 3, "provide one"},
	} {
		var output, diagnostics bytes.Buffer
		if got := run(context.Background(), strings.Fields(tc.args), &output, &diagnostics, "", nil); got != tc.status || !strings.Contains(diagnostics.String(), tc.says) || output.Len() != 0 {
			t.Errorf("%s: %d %q %q", tc.args, got, output.String(), diagnostics.String())
		}
	}
	// A check that has ended before it began asks no server, and its report
	// shows which check it was.
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	var output, diagnostics bytes.Buffer
	if got := run(ended, strings.Fields("login-system --authorized https://login.example.com/a?b=SECRET"), &output, &diagnostics, "", nil); got != 2 ||
		!strings.Contains(output.String(), "Login system: https://login.example.com/a\n") || !strings.Contains(output.String(), "login.example.com, without a connection (settings)") || strings.Contains(output.String(), "SECRET") {
		t.Errorf("%d %q %q", got, output.String(), diagnostics.String())
	}
	output.Reset()
	run(ended, strings.Fields("login-system --authorized --format json --max-page-bytes 1234 --connect-timeout 3s --answer-timeout 4s https://login.example.com"), &output, &diagnostics, "", nil)
	for _, want := range []string{`"page_bytes": 1234`, `"connect_ms": 3000`, `"answer_ms": 4000`} {
		if !strings.Contains(output.String(), want) {
			t.Errorf("no %s in %s", want, output.String())
		}
	}
	for mode, want := range map[string][]string{
		"ssh":  {"-port", "-connect-timeout", "default 15s"},
		"mail": {"-max-mail-servers", "-certificate-names", "default 2m0s", "quantum-check.invalid"},

		"login-system": {"-max-page-bytes", "-connect-timeout", "default 1m0s", "your own apps use this login system"},
	} {
		var output bytes.Buffer
		if run(context.Background(), []string{mode, "--help"}, &output, &output, "", nil) != 0 {
			t.Error(output.String())
		}
		for _, text := range want {
			if !strings.Contains(output.String(), text) {
				t.Errorf("%s --help does not say %s", mode, text)
			}
		}
	}
}
