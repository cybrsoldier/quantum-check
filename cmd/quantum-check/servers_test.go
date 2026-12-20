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
	} {
		var output, diagnostics bytes.Buffer
		if got := run(context.Background(), strings.Fields(tc.args), &output, &diagnostics, "", nil); got != tc.status || !strings.Contains(diagnostics.String(), tc.says) || output.Len() != 0 {
			t.Errorf("%s: %d %q %q", tc.args, got, output.String(), diagnostics.String())
		}
	}
	for mode, want := range map[string][]string{
		"ssh":  {"-port", "-connect-timeout", "default 15s"},
		"mail": {"-max-mail-servers", "-certificate-names", "default 2m0s", "quantum-check.invalid"},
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
