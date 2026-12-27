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
	"github.com/cybrsoldier/quantum-check/watch"
)

func TestWatchCommand(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	watched := []string{"--", self, testCLIMarker, "version", "SECRET"} // It ends with code 3 and connects to nobody.
	for _, tc := range []struct {
		args   []string
		status int
		out    string
		errors string
	}{
		{append([]string{"watch"}, watched...), 2, "No connection of this program was seen. It ended with code 3", "version takes no arguments"},
		{append([]string{"watch", "--allow-unknown"}, watched...), 0, "start quantum-check watch without a program", ""},
		{append([]string{"watch", "--connect-timeout", "nonsense"}, watched...), 2, "", "using the default 30s"},
		{[]string{"watch", "--for", "1ms"}, 2, "No program opened the address.", "https://127.0.0.1:"},
		{[]string{"watch", "--help"}, 0, "quantum-check watch [flags] -- <program>", ""},
		{[]string{"watch", "--", "quantum-check-no-such-program"}, 4, "", "could not be started"},
		{append([]string{"watch", "--network"}, watched...), 3, "", "without a program"},
		{append([]string{"watch", "--format", "xml"}, watched...), 3, "", "--format"},
		{append([]string{"watch", "--for", "-1s"}, watched...), 3, "", "--for"},
		{[]string{"watch", "--port", "70000"}, 3, "", "--port"},
		{[]string{"watch", "--authorized"}, 3, "", "watch --help"},
	} {
		var output, diagnostics bytes.Buffer
		got := run(context.Background(), tc.args, &output, &diagnostics, "", nil)
		if got != tc.status || !strings.Contains(output.String(), tc.out) || !strings.Contains(diagnostics.String(), tc.errors) {
			t.Errorf("%q: %d %q %q", tc.args, got, output.String(), diagnostics.String())
		}
		if strings.Contains(output.String(), "SECRET") {
			t.Errorf("%q: the report has an argument of the program", tc.args)
		}
	}
}

func TestWatchFiles(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	folder := t.TempDir()
	var output, diagnostics bytes.Buffer
	got := run(context.Background(), []string{"watch", "--format", "json", "--cbom", filepath.Join(folder, "a.cdx.json"), "--html", filepath.Join(folder, "a.html"),
		"--picture", filepath.Join(folder, "a.svg"), "--audit-pack", filepath.Join(folder, "pack"), "--", self, testCLIMarker, "version"}, &output, &diagnostics, "", nil)
	var report engine.Run
	if err := json.Unmarshal(output.Bytes(), &report); err != nil || got != 2 {
		t.Fatalf("%d %v %q %q", got, err, output.String(), diagnostics.String())
	}
	if report.Mode != "watch" || report.Watch == nil || report.Watch.ExitCode == nil || *report.Watch.ExitCode != 0 || report.Target != watch.ProgramName(self) || strings.Contains(report.Target, string(filepath.Separator)) {
		t.Fatalf("got %+v", report)
	}
	for _, name := range []string{"a.cdx.json", "a.html", "a.svg", "pack/report.html", "pack/result.json"} {
		if _, err := os.Stat(filepath.Join(folder, name)); err != nil {
			t.Error(err)
		}
	}
	// A file that is there already is never replaced, and the result is still shown.
	output.Reset()
	if got := run(context.Background(), []string{"watch", "--html", filepath.Join(folder, "a.html"), "--", self, testCLIMarker, "version"}, &output, &diagnostics, "", nil); got != 4 || output.Len() == 0 {
		t.Fatalf("%d %q", got, output.String())
	}
}
