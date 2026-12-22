// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cybrsoldier/quantum-check/engine"
	"github.com/cybrsoldier/quantum-check/p256"
	"github.com/cybrsoldier/quantum-check/web"
)

func TestP256Command(t *testing.T) {
	folder := t.TempDir()
	clean := filepath.Join(folder, "clean")
	source := filepath.Join(folder, "a.py")
	if err := os.Mkdir(clean, 0o755); err != nil {
		t.Fatal(err)
	}
	for place, content := range map[string]string{
		source:                         "from cryptography.hazmat.primitives.asymmetric import ec\nkey = ec.generate_private_key(ec.SECP256R1())\n",
		filepath.Join(clean, "app.py"): "print('hello')\n",
	} {
		if err := os.WriteFile(place, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	small := func(ctx context.Context, host string, _ time.Duration, run *engine.Run) error {
		if _, limited := ctx.Deadline(); !limited || host != "www.example.com" {
			t.Errorf("%q, with a deadline: %v", host, limited)
		}
		link := engine.CertificateLink{Parameter: "P-256", NotAfter: "2027-05-01T00:00:00Z"}
		run.TLS = append(run.TLS, engine.TLSObservation{PeerStatus: "verified", Result: engine.Ready, VerifiedChain: []engine.CertificateLink{link, link}})
		return nil
	}
	inside := func(_ context.Context, host string, _ time.Duration, run *engine.Run) error {
		run.Skip(host, "not public")
		return web.ErrScope
	}
	for _, tc := range []struct {
		name   string
		args   []string
		scan   func(context.Context, string, time.Duration, *engine.Run) error
		status int
		output string
		errors string
	}{
		{"help", []string{"--help"}, nil, 0, "Am I affected?", ""},
		{"nothing named", nil, nil, 3, "", "name a folder"},
		{"unknown option", []string{"--grade", clean}, nil, 3, "", "p256 --help"},
		{"format", []string{"--format", "xml", clean}, nil, 3, "", "--format json"},
		{"typing mistake", []string{filepath.Join(folder, "missing")}, nil, 3, "", "no folder or file here"},
		{"site without a yes", []string{clean, "www.example.com"}, nil, 5, "", "rerun with --authorized"},
		{"clean folder", []string{clean}, nil, 0, "NOTHING TO LOOK AT", ""},
		{"wrong time", []string{"--timeout", "soon", clean}, nil, 0, "NOTHING TO LOOK AT", "using the defaults"},
		{"one file", []string{source}, nil, 0, "a.py:2 · makes a P-256 key", ""},
		{"site", []string{"--authorized", "https://www.example.com/"}, small, 0, "YES, 1 certificate", ""},
		{"site and exit code", []string{"www.example.com", clean, "--authorized", "--fail-on-affected"}, small, 1, "YES, 1 certificate", ""},
		{"private address", []string{"--authorized", "www.example.com"}, inside, 5, "NOT SURE", "public addresses"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			scan := tc.scan
			if scan == nil {
				scan = func(context.Context, string, time.Duration, *engine.Run) error {
					t.Error("a site was checked")
					return nil
				}
			}
			var output, diagnostics bytes.Buffer
			status := runWithWebsiteScanner(context.Background(), append([]string{"p256"}, tc.args...), &output, &diagnostics, "", nil, scan)
			if status != tc.status || !strings.Contains(output.String(), tc.output) || (tc.output == "") != (output.Len() == 0) ||
				!strings.Contains(diagnostics.String(), tc.errors) || (tc.errors == "") != (diagnostics.Len() == 0) {
				t.Errorf("%d %q %q", status, output.String(), diagnostics.String())
			}
		})
	}
}

// A file that somebody names is read whatever its name is, also through a link.
func TestP256NamedFile(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(1, 0, 0)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	folder := t.TempDir()
	plain, link := filepath.Join(folder, "made up"), filepath.Join(folder, "live.pem")
	if err := os.WriteFile(plain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
	places := []string{plain}
	if os.Symlink(plain, link) == nil { // Windows does not always allow it.
		places = append(places, link)
	}
	for _, place := range places {
		var output, diagnostics bytes.Buffer
		status := run(context.Background(), []string{"p256", place}, &output, &diagnostics, "", nil)
		if status != 0 || !strings.Contains(output.String(), "Private or self signed: 1") || !strings.Contains(output.String(), place+" · its own key is P-256") {
			t.Errorf("%s: %d %s %s", place, status, output.String(), diagnostics.String())
		}
	}
	empty := filepath.Join(folder, "notes.txt")
	if err := os.WriteFile(empty, []byte("hello\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var output, diagnostics bytes.Buffer
	if status := run(context.Background(), []string{"p256", empty}, &output, &diagnostics, "", nil); status != 2 || !strings.Contains(output.String(), "what was not checked") {
		t.Errorf("%d %s", status, output.String())
	}
}

// Something that could not be decided ends with 2, unless the caller allows it.
func TestP256Unclear(t *testing.T) {
	folder := t.TempDir()
	if err := os.WriteFile(filepath.Join(folder, "own.key"), []byte("-----BEGIN PRIVATE KEY-----\nmade up\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		args   []string
		status int
	}{{[]string{"p256", "--format", "json", folder}, 2}, {[]string{"p256", "--format", "json", "--allow-unknown", folder}, 0}} {
		var output, diagnostics bytes.Buffer
		status := run(context.Background(), tc.args, &output, &diagnostics, "", nil)
		var answer p256.Answer
		if err := json.Unmarshal(output.Bytes(), &answer); err != nil || status != tc.status || len(answer.Gaps) != 1 || strings.Contains(output.String(), "own.key") {
			t.Errorf("%d %v %s", status, err, output.String())
		}
	}
}
