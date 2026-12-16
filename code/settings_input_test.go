// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cybrsoldier/quantum-check/cbom"
	"github.com/cybrsoldier/quantum-check/engine"
	"github.com/cybrsoldier/quantum-check/report"
)

type countedSettingsReader struct {
	*strings.Reader
	calls int
}

func (r *countedSettingsReader) Read(p []byte) (int, error) {
	r.calls++
	return r.Reader.Read(p)
}

func TestL8SettingsBufferStopsAfterBoundedReadAhead(t *testing.T) {
	before := strings.Repeat("# fixture\n", 800) + "ssl_protocols TLSv1.3;\n"
	after := "SYNTHETIC-UNPUBLISHED-VALUE\n" + strings.Repeat("# remainder\n", 2000)
	marker := "\tPrivateKey="
	input := &countedSettingsReader{Reader: strings.NewReader(before + marker + after)}
	content, protected, err := readSettingsPrefix(context.Background(), input)
	if err != nil || !protected || string(content) != before {
		t.Fatalf("buffered settings returned the wrong prefix: protected=%v bytes=%d err=%v", protected, len(content), err)
	}
	if input.calls > 3 || input.Len() >= len(after) || len(after)-input.Len() >= 4096 {
		t.Fatalf("want three bounded reads and at most one block of lookahead, got %d reads and %d read-ahead bytes", input.calls, len(after)-input.Len())
	}
	if cap(content) != len(content) {
		t.Fatal("the returned prefix exposes capacity after the protected boundary")
	}
}

func TestL8SettingsSharedSecretMarkersRedactOutput(t *testing.T) {
	const canary = "SYNTHETIC-UNPUBLISHED-VALUE"
	for _, tc := range []struct {
		name, marker string
	}{
		{"strongSwan assignment", "\tSeCrEt \t  = "},
		{"legacy IPsec selector PSK", "2001:db8::1 peer.example\t :  PSK \""},
		{"legacy IPsec no selector PSK", ": psk \""},
		{"wpa_supplicant PSK", "\tpsk="},
		{"NetworkManager section", "[vpn-secrets]\r\npassword="},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			body := "ssl_protocols TLSv1.3;\n" + tc.marker + canary + "\nssl_protocols SSLv3;\n"
			if err := os.WriteFile(filepath.Join(dir, "fixture.conf"), []byte(body), 0600); err != nil {
				t.Fatal(err)
			}
			run := engine.NewRun("code", "fixture", "settings-markers")
			if err := Scan(context.Background(), dir, Defaults(), run); err != nil {
				t.Fatal(err)
			}
			var protectedGaps int
			for _, gap := range run.Coverage.Skipped {
				if gap.Reason == protectedSettingsGap {
					protectedGaps++
				}
			}
			if len(run.Observations) != 1 || run.Observations[0].Algorithm != "TLS" || run.Observations[0].Line != 1 ||
				protectedGaps != 1 ||
				run.Coverage.Selected != 1 || run.Coverage.Checked != 0 {
				t.Fatalf("protected settings did not preserve just prior evidence: coverage=%+v findings=%+v", run.Coverage, run.Observations)
			}
			wire, err := cbom.Build(run)
			if err != nil {
				t.Fatal(err)
			}
			outputs := [][]byte{wire}
			for _, format := range []string{"text", "json"} {
				var out bytes.Buffer
				if err := report.Write(&out, run, format); err != nil {
					t.Fatal(err)
				}
				outputs = append(outputs, out.Bytes())
			}
			for _, output := range outputs {
				if bytes.Contains(output, []byte(canary)) || bytes.Contains(output, []byte(tc.marker)) {
					t.Fatal("result contains the marker or its value")
				}
			}
		})
	}
}

func TestL8SettingsMarkerAcrossReadBlocks(t *testing.T) {
	// The first read ends partway through the legacy key marker.
	before := "#" + strings.Repeat("x", 4085) + "\n"
	marker := "peer : PSK "
	body := before + marker + "SYNTHETIC-UNPUBLISHED-VALUE\n"
	content, protected, err := readSettingsPrefix(context.Background(), strings.NewReader(body))
	if err != nil || !protected || string(content) != before {
		t.Fatalf("did not recognize a marker split across read blocks: protected=%v len=%d err=%v", protected, len(content), err)
	}
}

func TestL8SettingsProtectedNamesRequireBoundaries(t *testing.T) {
	const body = "secret_file=/fixture\n" +
		"psk_mode=manual\nsecret word\npsk text\n" +
		"peer : PSKLabel fixture\n" +
		"set $note \"peer : PSK fixture\";\n" +
		"ssl_protocols TLSv1.3; # peer : PSK fixture\n"
	content, protected, err := readSettingsPrefix(context.Background(), strings.NewReader(body))
	if err != nil || protected || string(content) != body {
		t.Fatal("ordinary settings text caused a false protected-material gap")
	}
}

func TestL8DomainNamedSiteSettings(t *testing.T) {
	dir := t.TempDir()
	fixtures := map[string]string{
		"nginx/sites-enabled/example.com":           "server { ssl_protocols TLSv1.3; }\n",
		"nginx/sites-available/Svc-01.Example.NET":  "HostKeyAlgorithms +ssh-rsa\n",
		"nginx/sites-enabled/quiet.example.com":     "set $note \"ssl_protocols SSLv3;\";\n",
		"nginx/sites-enabled/example_.com":          "ssl_protocols SSLv3;\n",
		"nginx/sites-enabled/-example.com":          "ssl_protocols SSLv3;\n",
		"nginx/sites-enabled/192.0.2.1":             "ssl_protocols SSLv3;\n",
		"nginx/sites-enabled/notes.txt":             "ssl_protocols SSLv3;\n",
		"nginx/sites-enabled/backup.example.com.gz": "ssl_protocols SSLv3;\n",
		"nginx/unrelated/example.com":               "ssl_protocols SSLv3;\n",
	}
	for name, content := range fixtures {
		fullName := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(fullName), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(fullName, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	run := engine.NewRun("code", "fixture", "domain-settings")
	options := Defaults()
	options.ShowPaths = true
	if err := Scan(context.Background(), dir, options, run); err != nil {
		t.Fatal(err)
	}
	if run.Coverage.Selected != 2 || run.Coverage.Checked != 2 || len(run.Observations) != 2 ||
		run.Observations[0].Locator != "nginx/sites-available/Svc-01.Example.NET" || run.Observations[0].Algorithm != "SHA-1" ||
		run.Observations[1].Locator != "nginx/sites-enabled/example.com" || run.Observations[1].Algorithm != "TLS" {
		t.Fatalf("domain site selection was incorrect: coverage=%+v findings=%+v", run.Coverage, run.Observations)
	}
}

func TestL8SiteDirectoryPreservesManifestCoverage(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "sites-enabled"), 0o700); err != nil {
		t.Fatal(err)
	}
	body := []byte("module fixture.test\nrequire golang.org/x/crypto v0.44.0\n")
	if err := os.WriteFile(filepath.Join(dir, "sites-enabled", "go.mod"), body, 0o600); err != nil {
		t.Fatal(err)
	}
	run := engine.NewRun("code", "fixture", "manifest-in-site-directory")
	if err := Scan(context.Background(), dir, Defaults(), run); err != nil {
		t.Fatal(err)
	}
	if run.Coverage.Checked != 1 || len(run.Observations) != 1 ||
		run.Observations[0].Source != "go_mod" || run.Observations[0].Package != "golang.org/x/crypto" {
		t.Fatalf("known manifest lost its parser: coverage=%+v", run.Coverage)
	}
}
