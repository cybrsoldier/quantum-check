// SPDX-License-Identifier: Apache-2.0

package code

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cybrsoldier/quantum-check/engine"
)

func TestSiteScopeDoesNotInheritDirectoriesOutsideTheRoot(t *testing.T) {
	for _, site := range []string{"sites-enabled", "sites-available"} {
		t.Run(site, func(t *testing.T) {
			folder := filepath.Join(t.TempDir(), site, "application")
			if err := os.MkdirAll(folder, 0o700); err != nil {
				t.Fatal(err)
			}
			m7Write(t, folder, "outside.example", "ssl_protocols TLSv1;\n")
			if err := os.Mkdir(filepath.Join(folder, site), 0o700); err != nil {
				t.Fatal(err)
			}
			selected := site + "/inside.example"
			m7Write(t, folder, selected, "ssl_protocols TLSv1.3;\n")
			options := Defaults()
			options.ShowPaths = true
			run := engine.NewRun("code", "fixture", "test")
			if err := Scan(t.Context(), folder, options, run); err != nil {
				t.Fatal(err)
			}
			if run.Coverage.Checked != 1 || run.Coverage.Excluded != 1 || len(run.Observations) != 1 || run.Observations[0].Locator != selected {
				t.Fatalf("site matching escaped the selected root: coverage=%+v observations=%d", run.Coverage, len(run.Observations))
			}
		})
	}
}

func TestUnrecognizedOrBinarySiteFilesAreScopeExclusions(t *testing.T) {
	for _, fixture := range []struct{ name, content string }{
		{"binary.example", "\x00ordinary fixture\n"},
		{"non-text.example", strings.Repeat("\x03\x04\xff", 40)},
		{"unknown.example", strings.Repeat("# ordinary fixture\n", 10)},
		{"unknown.conf", "# no settings in this fixture\n"},
		{"oversize.example", strings.Repeat("# ordinary fixture\n", 64)},
		{"binary-oversize.example", "\x00" + strings.Repeat("ordinary fixture\n", 64)},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			folder, s := m7FixtureScanner(t)
			m7Write(t, folder, "sites-available/"+fixture.name, fixture.content)
			m7Write(t, folder, "sites-available/valid.example", "ssl_protocols TLSv1;\n")
			s.options.MaxSiteProbeBytes = 64
			s.options.MaxFileBytes = 512
			if err := Scan(t.Context(), folder, s.options, s.run); err != nil {
				t.Fatal(err)
			}
			part := 0 // A long file can have a setting after the part that was read.
			if len(fixture.content) > 64 && !strings.ContainsAny(fixture.content, "\x00\x03") {
				part = 1
			}
			if len(s.run.Coverage.PartOnly) != part || strings.Contains(strings.Join(s.run.Limitations, " "), "--max-site-probe-bytes") != (part != 0) {
				t.Errorf("read in part: %q, notes %q", s.run.Coverage.PartOnly, s.run.Limitations)
			}
			if s.run.Coverage.Selected != 1 || s.run.Coverage.Checked != 1 || s.run.Coverage.Excluded != 1 ||
				len(s.run.Coverage.Skipped) != 0 || s.run.Status(false) != 0 {
				t.Fatalf("out-of-scope input changed scan status: coverage=%+v status=%d", s.run.Coverage, s.run.Status(false))
			}
			if !strings.Contains(strings.Join(s.run.Limitations, "\n"), "outside settings coverage") {
				t.Fatal("site exclusions were not explained in scope limitations")
			}
		})
	}
}

func TestPreservesSettingsCoverageGaps(t *testing.T) {
	for _, fixture := range []struct {
		name, content, want string
		budget              int64
	}{
		{"confirmed oversize", "ssl_protocols TLSv1.3;\n" + strings.Repeat("# ordinary fixture\n", 64), "file exceeds available byte budget", 512},
		{"probe budget unavailable", strings.Repeat("# ordinary fixture\n", 64), "file exceeds available byte budget", 32},
		{"protected", "wpa_psk=PLACEHOLDER-NOT-A-CREDENTIAL\n", protectedSettingsGap, 512},
		{"protected with non-text prefix", "\x00\nwpa_psk=PLACEHOLDER-NOT-A-CREDENTIAL\n", protectedSettingsGap, 512},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			folder, s := m7FixtureScanner(t)
			m7Write(t, folder, "sites-available/file.example", fixture.content)
			m7Write(t, folder, "ssl.conf", "ssl_protocols TLSv1.3;\n")
			s.options.MaxSiteProbeBytes = 64
			s.options.MaxFileBytes = fixture.budget
			if err := Scan(t.Context(), folder, s.options, s.run); err != nil {
				t.Fatal(err)
			}
			if len(s.run.Coverage.Skipped) != 1 || s.run.Coverage.Skipped[0].Reason != fixture.want || s.run.Status(false) != 2 {
				t.Fatalf("incomplete settings coverage lost its gap: %+v", s.run.Coverage)
			}
		})
	}
}

func TestPrematureBinaryProbeEOFKeepsReadError(t *testing.T) {
	input := &io.LimitedReader{R: strings.NewReader("\x00ordinary fixture"), N: 128}
	_, _, _, err := readSiteSettings(t.Context(), input, 128, 64)
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("partial read was treated as a scope decision: %v", err)
	}
}
