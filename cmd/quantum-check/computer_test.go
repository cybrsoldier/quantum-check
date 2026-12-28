// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cybrsoldier/quantum-check/engine"
)

func TestComputerCommand(t *testing.T) {
	// A computer where none of the programs is there, and with one key.
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("ProgramData", home)
	t.Setenv("PATH", home)
	t.Setenv("JAVA_HOME", "")
	t.Setenv("OPENSSL_CONF", "")
	if err := os.Mkdir(filepath.Join(home, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	key := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA ann@SECRET\n"
	if err := os.WriteFile(filepath.Join(home, ".ssh", "SECRET.pub"), []byte(key), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		args   []string
		status int
		out    string
		errors string
	}{
		{nil, 0, "None of the programs that this check knows was found", ""},
		{[]string{"--fail-on-risk"}, 1, "own keys: 1 with Ed25519", ""},
		{[]string{"--no-start"}, 0, "No program was started.", ""},
		{[]string{"--program-timeout", "nonsense"}, 0, "", "using the default 20s"},
		{[]string{"--help"}, 0, "quantum-check computer --no-start", ""},
		{[]string{"--format", "xml"}, 3, "", "--format"},
		{[]string{"./folder"}, 3, "", "quantum-check code"},
		{[]string{"--authorized"}, 3, "", "computer --help"},
	} {
		var output, diagnostics bytes.Buffer
		// The settings in /etc of the computer of the test can hold a question.
		got := run(context.Background(), append([]string{"computer", "--allow-unknown"}, tc.args...), &output, &diagnostics, "", nil)
		if got != tc.status || !strings.Contains(output.String(), tc.out) || !strings.Contains(diagnostics.String(), tc.errors) {
			t.Errorf("%q: %d %q %q", tc.args, got, output.String(), diagnostics.String())
		}
		if strings.Contains(output.String(), "SECRET") {
			t.Errorf("%q: the report has the name of a key", tc.args)
		}
	}

	folder := t.TempDir()
	var output, diagnostics bytes.Buffer
	args := []string{"computer", "--format", "json", "--cbom", filepath.Join(folder, "a.cdx.json"), "--html", filepath.Join(folder, "a.html"),
		"--allow-unknown", "--picture", filepath.Join(folder, "a.svg"), "--audit-pack", filepath.Join(folder, "pack"), "--dates", "all"}
	if got := run(context.Background(), args, &output, &diagnostics, "", nil); got != 0 {
		t.Fatalf("got %d: %s", got, diagnostics.String())
	}
	var result engine.Run
	if err := json.Unmarshal(output.Bytes(), &result); err != nil || result.Computer == nil || len(result.Observations) == 0 {
		t.Fatalf("got %+v and %v", result, err)
	}
	// The computer of the test can have a list of known servers for everybody.
	own := slices.DeleteFunc(result.Computer.Keys, func(one engine.ComputerKeys) bool { return one.Place != engine.KeysOwn })
	if len(own) != 1 || own[0].Count != 1 {
		t.Fatalf("got the keys %+v", own)
	}
	for _, name := range []string{"a.cdx.json", "a.html", "a.svg", "pack/report.html", "pack/result.json", "pack/findings.csv"} {
		data, err := os.ReadFile(filepath.Join(folder, name))
		if err != nil || len(data) == 0 || bytes.Contains(data, []byte("SECRET")) {
			t.Errorf("%s: %d bytes, %v", name, len(data), err)
		}
	}
	output.Reset()
	if got := run(context.Background(), []string{"computer", "--show-paths", "--allow-unknown"}, &output, &diagnostics, "", nil); got != 0 || !strings.Contains(output.String(), "SECRET.pub") {
		t.Errorf("got %d %q", got, output.String())
	}
}
