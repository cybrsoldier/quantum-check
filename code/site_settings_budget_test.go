// SPDX-License-Identifier: Apache-2.0

package code

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cybrsoldier/quantum-check/engine"
)

func TestNonSettingsLeaveByteBudgetForRealSettings(t *testing.T) {
	for _, fixture := range []struct {
		name string
		line string
	}{
		{"banner.png", "fixture image\x00"},
		{"identity.ppk", "PuTTY-User-Key-File-3: symbolic-fixture-only\n"},
		{"bundle.map", "fixture source map\n"},
		{"module.wasm", "\x00asm fixture"},
		{"settings.conf.bak", "ssl_protocols TLSv1;\n"},
		{"store.jks", "fixture keystore"},
		{"message.asc", "-----BEGIN PGP MESSAGE-----\nfixture only\n"},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			folder, s := m7FixtureScanner(t)
			m7Write(t, folder, "sites-available/"+fixture.name, strings.Repeat(fixture.line, 6000))
			m7Write(t, folder, "z.conf", "ssl_protocols TLSv1.3;\n")
			s.directory(".", 0)
			if s.readBytes != int64(len("ssl_protocols TLSv1.3;\n")) || len(s.run.Observations) != 1 ||
				s.run.Observations[0].Locator != "z.conf" {
				t.Fatalf("excluded input consumed settings budget or supplied evidence: bytes=%d coverage=%+v", s.readBytes, s.run.Coverage)
			}
		})
	}
}

func TestCapsUnknownSiteContent(t *testing.T) {
	for _, fixture := range []struct {
		name   string
		prefix string
	}{
		{"site.example", "# ordinary comment\n"},
		{"site.conf", "# ordinary comment\n"},
		{"site", "# ordinary comment\n"},
		{"site.example", "\x00"},
		{"site.example", "\xff\x03\x04"},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			folder, s := m7FixtureScanner(t)
			m7Write(t, folder, "sites-available/"+fixture.name, strings.Repeat(fixture.prefix, (80<<10)/len(fixture.prefix))+
				"\nssl_protocols TLSv1;\n")
			m7Write(t, folder, "z.conf", "ssl_protocols TLSv1.3;\n")
			s.directory(".", 0)
			if s.readBytes > (64<<10)+int64(len("ssl_protocols TLSv1.3;\n")) || len(s.run.Observations) != 1 ||
				s.run.Observations[0].Locator != "z.conf" {
				t.Fatalf("unrecognized site input was read past its prefix or supplied evidence: bytes=%d coverage=%+v", s.readBytes, s.run.Coverage)
			}
		})
	}
}

func TestSettingsSecretAssignmentsStopRetention(t *testing.T) {
	const before = "ssl_protocols TLSv1.3;\n"
	for _, marker := range []string{
		"password=", "private_key_passwd=", "sae_password=", "wep_key0=", "wep_key1=", "wep_key2=", "wep_key3=",
		"wpa_passphrase=", "wpa_psk=", "auth_server_shared_secret=", "pin =",
	} {
		t.Run(marker, func(t *testing.T) {
			const after = "PLACEHOLDER-NOT-A-CREDENTIAL\nssl_protocols TLSv1;\n"
			content, protected, err := readSettingsPrefix(t.Context(), strings.NewReader(before+"\t"+marker+after))
			if err != nil || !protected || string(content) != before {
				t.Fatalf("protected assignment retained content: protected=%v bytes=%d err=%v", protected, len(content), err)
			}
		})
	}
}

func TestUsesConfiguredSiteProbeBudget(t *testing.T) {
	for _, fixture := range []struct {
		name   string
		budget int64
		found  bool
	}{
		{"short", 64, false},
		{"extended", 128, true},
		{"legacy options", 0, true},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			folder, s := m7FixtureScanner(t)
			body := "# " + strings.Repeat("a", 68) + "\nssl_protocols TLSv1.3;\n" + strings.Repeat("# ordinary comment\n", 10)
			m7Write(t, folder, "sites-available/demo.example", body)
			s.options.MaxSiteProbeBytes = fixture.budget
			if err := Scan(t.Context(), folder, s.options, s.run); err != nil {
				t.Fatal(err)
			}
			if (len(s.run.Observations) == 1) != fixture.found {
				t.Fatalf("unexpected coverage for configured prefix: %+v", s.run.Coverage)
			}
			wantBudget := fixture.budget
			if wantBudget == 0 {
				wantBudget = 64 << 10
			}
			if s.run.Budgets["site_probe_bytes"] != wantBudget {
				t.Fatalf("reported site probe limit is %d, want %d", s.run.Budgets["site_probe_bytes"], wantBudget)
			}
		})
	}
}

func TestContinuesRecognizedSiteWithoutPassingTheMarker(t *testing.T) {
	folder, s := m7FixtureScanner(t)
	const firstDirective = "ssl_protocols TLSv1.3;\n"
	prefix := firstDirective + "# " + strings.Repeat("a", 97) + "\n"
	body := prefix + "wpa_psk=PLACEHOLDER-NOT-A-CREDENTIAL\nssl_protocols TLSv1;\n" + strings.Repeat("# ordinary comment\n", 400)
	s.options.MaxSiteProbeBytes = int64(len(prefix) + len("wpa_p"))
	m7Write(t, folder, "sites-available/demo.example", body)
	s.directory(".", 0)
	if s.readBytes > s.options.MaxSiteProbeBytes+settingsReadBlockSize || len(s.run.Observations) != 1 ||
		len(s.run.Coverage.Skipped) == 0 || s.run.Coverage.Skipped[0].Reason != protectedSettingsGap {
		t.Fatalf("site marker or read-ahead limit was lost: bytes=%d coverage=%+v", s.readBytes, s.run.Coverage)
	}
}

func m7FixtureScanner(t *testing.T) (string, *scanner) {
	t.Helper()
	folder := t.TempDir()
	if err := os.Mkdir(filepath.Join(folder, "sites-available"), 0o700); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(folder)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	options := Defaults()
	options.ShowPaths = true
	options.MaxTotalBytes = 512 << 10
	return folder, &scanner{ctx: context.Background(), root: root, options: options, run: engine.NewRun("code", "fixture", "test")}
}

func m7Write(t *testing.T, folder, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(folder, filepath.FromSlash(name)), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestProbeRecognizesASelectedSiteRoot(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "sites-enabled")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config.example"), []byte("ssl_protocols TLSv1.3;\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	run := engine.NewRun("code", "fixture", "site-root")
	if err := Scan(context.Background(), dir, Defaults(), run); err != nil {
		t.Fatal(err)
	}
	if run.Coverage.Checked != 1 || len(run.Observations) != 1 || run.Observations[0].Source != "server_settings" {
		t.Fatalf("selected site-settings directory lost its probe: %+v", run.Coverage)
	}
}
