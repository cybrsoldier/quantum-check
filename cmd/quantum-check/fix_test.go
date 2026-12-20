// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/cybrsoldier/quantum-check/fixes"
)

func TestFixCommand(t *testing.T) {
	for _, tc := range []struct {
		args   []string
		status int
		output []string
		errors string
	}{
		{[]string{"fix"}, 0, append([]string{"quantum-check fix <name>"}, fixes.Names()...), ""},
		{[]string{"fix", "--help"}, 0, []string{"Usage: quantum-check fix", "-for-ai"}, ""},
		{[]string{"fix", "nginx"}, 0, []string{fixes.Guide("nginx")}, ""},
		{[]string{"fix", "nginx", "openssh"}, 0, []string{fixes.Guide("nginx") + "\n" + fixes.Guide("openssh")}, ""},
		{[]string{"fix", "--for-ai", "go", "node"}, 0, []string{fixes.ForAI + fixes.Guide("go") + "\n" + fixes.Guide("node"), "Change nothing else."}, ""},
		{[]string{"fix", "nginx", "--for-ai", "Go"}, 0, []string{fixes.ForAI + fixes.Guide("nginx") + "\n" + fixes.Guide("go")}, ""},
		{[]string{"fix", "nginx", "--write"}, 3, nil, "use quantum-check fix --help"},
		{[]string{"fix", "nothing"}, 3, nil, "there is no guide with the name \"nothing\"; choose from: apache, "},
		{[]string{"fix", "nginx", "nothing"}, 3, nil, "there is no guide"},
		{[]string{"fix", "--write", "nginx"}, 3, nil, "use quantum-check fix --help"},
	} {
		var output, diagnostics bytes.Buffer
		status := run(context.Background(), tc.args, &output, &diagnostics, "", nil)
		if status != tc.status || (tc.output == nil && output.Len() != 0) || !strings.Contains(diagnostics.String(), tc.errors) || (tc.errors == "" && diagnostics.Len() != 0) {
			t.Errorf("%v: %d %q", tc.args, status, diagnostics.String())
		}
		for _, want := range tc.output {
			if !strings.Contains(output.String(), want) {
				t.Errorf("%v: no %q", tc.args, want)
			}
		}
	}
}
