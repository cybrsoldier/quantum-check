// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/cybrsoldier/quantum-check/code"
)

func TestParseDiagnosticsAreActionableAndRedacted(t *testing.T) {
	const canary = "fixture-do-not-echo"
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"unknown flag", []string{"code", "--unknown=" + canary, "."}, "command flags are invalid"},
		{"invalid flag value", []string{"web", "--authorized=" + canary, "www.example.com"}, "command flags are invalid"},
		{"missing flag value", []string{"code", "--format"}, "missing a value"},
		{"missing target", []string{"code", "--format", "json"}, "provide one folder or site"},
		{"extra target", []string{"code", ".", canary}, "provide one folder or site"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var output, diagnostics bytes.Buffer
			status := run(context.Background(), tc.args, &output, &diagnostics, "", nil)
			if status != 3 || output.Len() != 0 || !strings.Contains(diagnostics.String(), tc.want) ||
				!strings.Contains(diagnostics.String(), "--help") || strings.Contains(diagnostics.String(), canary) {
				t.Fatalf("CLI returned %d with output %q and diagnostics %q", status, output.String(), diagnostics.String())
			}
		})
	}
}

func TestPrivateWorkerDiagnostic(t *testing.T) {
	const canary = "fixture-do-not-echo"
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		args []string
		body string
	}{
		{"missing bounds", nil, ""},
		{"malformed bounds", []string{canary, "10"}, ""},
		{"truncated private frame", []string{"1024", "10"}, "redact-me"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := append([]string{testCLIMarker, code.JavaScriptWorkerCommand}, tc.args...)
			command := exec.Command(executable, args...)
			command.Stdin = strings.NewReader(tc.body)
			var output, diagnostics bytes.Buffer
			command.Stdout, command.Stderr = &output, &diagnostics
			err := command.Run()
			var exitError *exec.ExitError
			if !errors.As(err, &exitError) || exitError.ExitCode() != 4 || output.Len() != 0 ||
				!strings.Contains(diagnostics.String(), "run quantum-check code") || strings.Contains(diagnostics.String(), canary) ||
				(tc.body != "" && strings.Contains(diagnostics.String(), tc.body)) {
				t.Fatalf("worker returned %v with output %q and diagnostics %q", err, output.String(), diagnostics.String())
			}
		})
	}
}
