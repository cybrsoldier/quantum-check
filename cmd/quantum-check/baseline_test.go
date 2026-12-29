// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cybrsoldier/quantum-check/engine"
)

func TestBaselineAndFolders(t *testing.T) {
	root := t.TempDir()
	write := func(name, content string) {
		t.Helper()
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	const key = "from cryptography.hazmat.primitives.asymmetric import rsa\nkey = rsa.generate_private_key(65537, 2048)\n"
	write("src/a.py", key)
	write("tests/test_a.py", key)
	check := func(args ...string) (int, string, string) {
		var output, diagnostics bytes.Buffer
		status := run(context.Background(), append([]string{"code"}, args...), &output, &diagnostics, "", nil)
		return status, output.String(), diagnostics.String()
	}

	if status, _, _ := check("--fail-on-risk", root); status != 1 {
		t.Fatalf("status %d", status)
	}
	write("src/a.py", "")
	if status, output, _ := check("--fail-on-risk", root); status != 0 || !strings.Contains(output, "at_risk, in test code") {
		t.Fatalf("a finding in tests alone must not fail: %d\n%s", status, output)
	}
	if status, _, _ := check("--fail-on-risk", "--include-tests", root); status != 1 {
		t.Fatalf("--include-tests must count it: %d", status)
	}

	// A baseline from the same code: nothing is new. A new line is.
	write("src/a.py", key)
	baseline := filepath.Join(t.TempDir(), "baseline.json")
	status, output, _ := check("--format", "json", root)
	if status != 0 || os.WriteFile(baseline, []byte(output), 0o600) != nil {
		t.Fatal(status)
	}
	write("src/a.py", "\n\n"+key)
	if status, output, diagnostics := check("--fail-on-risk", "--baseline", baseline, root); status != 0 || diagnostics != "" ||
		!strings.Contains(output, "already in the baseline") || !strings.Contains(output, "Compared with a baseline: 2 of 2 findings were already in it.") {
		t.Fatalf("moved lines are not new: %d %q\n%s", status, diagnostics, output)
	}
	write("src/a.py", key+"other = rsa.generate_private_key(65537, 3072)\n")
	if status, _, _ := check("--fail-on-risk", "--baseline", baseline, root); status != 1 {
		t.Fatalf("a new finding must fail: %d", status)
	}

	// A baseline that cannot be used: a warning, and every finding counts.
	for name, content := range map[string]string{"missing": "", "broken": "{", "old": `{"observations": [{"id": "observation-000001"}]}`,
		"empty object": "{}", "SARIF": `{"version": "2.1.0", "runs": []}`} {
		file := filepath.Join(t.TempDir(), name+".json")
		if name != "missing" {
			if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		status, output, diagnostics := check("--fail-on-risk", "--baseline", file, root)
		if status != 1 || !strings.Contains(diagnostics, "so every finding counts") || !strings.Contains(output, "so every finding counts") {
			t.Errorf("%s: %d %q", name, status, diagnostics)
		}
	}
	// A baseline of another folder matches nothing; the report says so.
	other := filepath.Join(t.TempDir(), "other.json")
	if os.WriteFile(other, []byte(`{"observations": [{"match_key": "not-from-here"}]}`), 0o600) != nil {
		t.Fatal("write")
	}
	if status, output, diagnostics := check("--fail-on-risk", "--baseline", other, root); status != 1 ||
		!strings.Contains(diagnostics, "made from another folder") || !strings.Contains(output, "made from another folder") {
		t.Errorf("another folder: %d %q", status, diagnostics)
	}
	var output2, diagnostics2 bytes.Buffer
	if status := run(context.Background(), []string{"web", "--authorized", "--baseline", baseline, "example.com"}, &output2, &diagnostics2, "", nil); status != 3 {
		t.Errorf("--baseline is only for code: %d", status)
	}
}

// The baseline can be a folder with an earlier version of the code. It is
// checked with the same settings, and only the check itself writes files.
func TestFolderAsBaseline(t *testing.T) {
	const key = "from cryptography.hazmat.primitives.asymmetric import rsa\nkey = rsa.generate_private_key(65537, 2048)\n"
	before, after, files := t.TempDir(), t.TempDir(), t.TempDir()
	for name, content := range map[string]string{before + "/a.py": key, before + "/gone.py": key, after + "/a.py": "\n" + key, after + "/new.py": key} {
		if err := os.WriteFile(name, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	check := func(args ...string) (int, string, string) {
		var output, diagnostics bytes.Buffer
		status := run(context.Background(), append([]string{"code", "--fail-on-risk"}, args...), &output, &diagnostics, "", nil)
		return status, output.String(), diagnostics.String()
	}
	status, output, diagnostics := check("--baseline", before, "--annotations", files+"/a.txt", "--comment", files+"/c.md", "--cbom", files+"/c.json", "--sarif", files+"/s.json", after)
	if status != 1 || diagnostics != "" || !strings.Contains(output, "Compared with a baseline: 1 of 2 findings were already in it. At risk there and gone now: 1.") {
		t.Fatalf("%d %q\n%s", status, diagnostics, output)
	}
	warnings, _ := os.ReadFile(files + "/a.txt")
	if strings.Count(string(warnings), "\n") != 1 || !strings.Contains(string(warnings), "new.py,line=2,") {
		t.Errorf("%s", warnings)
	}
	comment, _ := os.ReadFile(files + "/c.md")
	if !strings.Contains(string(comment), "adds 1 finding at risk and removes 1.") || !strings.Contains(string(comment), "gone.py:2") {
		t.Errorf("%s", comment)
	}
	if status, output, _ := check("--format", "json", "--show-paths", "--baseline", before, after); status != 1 || !strings.Contains(output, `"gone": [`) {
		t.Errorf("%d\n%s", status, output)
	}
	if err := os.Remove(after + "/new.py"); err != nil {
		t.Fatal(err)
	}
	if status, _, diagnostics := check("--baseline", before, after); status != 0 || diagnostics != "" {
		t.Errorf("%d %q", status, diagnostics)
	}
	if status, _, diagnostics := check("--annotations", files+"/a.txt", after); status != 4 || !strings.Contains(diagnostics, "choose a new file") {
		t.Errorf("a file that is there stays as it is: %d %q", status, diagnostics)
	}
}

// What was not checked in one of the two folders is said, and is not gone.
func TestFolderAsBaselineWithGaps(t *testing.T) {
	const key = "from cryptography.hazmat.primitives.asymmetric import rsa\nkey = rsa.generate_private_key(65537, 2048)\n"
	folder := t.TempDir()
	write := func(name, content string) {
		t.Helper()
		path := filepath.Join(folder, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("before/a/b/old.py", key)
	write("before/one.py", key)
	write("after/a/b/old.py", key)
	check := func(args ...string) string {
		t.Helper()
		var output, diagnostics bytes.Buffer
		run(context.Background(), append([]string{"code", "--fail-on-risk"}, args...), &output, &diagnostics, "", nil)
		return output.String() + diagnostics.String()
	}
	before, after := filepath.Join(folder, "before"), filepath.Join(folder, "after")
	report := filepath.Join(folder, "report.json")
	var hidden bytes.Buffer // As the README makes it, without names.
	run(context.Background(), []string{"code", "--format", "json", before}, &hidden, &bytes.Buffer{}, "", nil)
	if err := os.WriteFile(report, hidden.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, baseline := range []string{before, report} {
		if output := check("--show-paths", "--max-depth", "1", "--baseline", baseline, after); strings.Contains(output, "gone now: 2") {
			t.Errorf("a file below a folder that was not read is not gone:\n%s", output)
		}
	}
	if output := check("--show-paths", "--max-depth", "1", "--baseline", before, after); !strings.Contains(output, "gone now: 1.") {
		t.Errorf("one.py is gone:\n%s", output)
	}

	// The earlier check did not get to the file, so nobody knows if it is new.
	var short bytes.Buffer
	run(context.Background(), []string{"code", "--format", "json", "--show-paths", "--max-depth", "1", before}, &short, &bytes.Buffer{}, "", nil)
	if err := os.WriteFile(report, short.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	if output := check("--show-paths", "--baseline", report, after); strings.Count(output, "The baseline did not read the files of 1 findings that count as new, so they can be old.") != 2 {
		t.Errorf("%s", output)
	}

	if err := os.WriteFile(report, []byte(`{"observations": [], "coverage": {"skipped": [{"locator": "source tree", "reason": "scan deadline reached"}]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if output := check("--baseline", report, after); strings.Count(output, "The check that made the baseline stopped early, so an old finding can count as new.") != 2 {
		t.Errorf("%s", output)
	}
	write("after/.quantum-check-ignore", "x*/\ny*/\n")
	if output := check("--max-ignore-wildcards", "1", after); !strings.Contains(output, "1 lines with wildcards in .quantum-check-ignore were not used, because only 1 are tried.") {
		t.Errorf("%s", output)
	}
	if output := check("--baseline", filepath.Join(folder, "nothing"), after); strings.Count(output, "The baseline could not be read, so every finding counts.") != 2 {
		t.Errorf("%s", output)
	}
	if err := os.Chmod(before, 0); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(before, 0o700)
	if _, err := os.ReadDir(before); err == nil {
		return // Windows, or a user who may read everything.
	}
	if output := check("--baseline", before, after); !strings.Contains(output, "The baseline ") || !strings.Contains(output, "so every finding counts.") {
		t.Errorf("%s", output)
	}
}

// The line about the inventory names an option only where it changes something.
func TestNamesLine(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now(), NotAfter: time.Now().Add(1000 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	folder, files := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(folder, "a.crt"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, args := range map[string][]string{"without": nil, "with": {"--certificate-names"}} {
		var output, diagnostics bytes.Buffer
		run(context.Background(), append(append([]string{"code", "--cbom", filepath.Join(files, name)}, args...), folder), &output, &diagnostics, "", nil)
		if !strings.Contains(output.String(), "Inventory file: ") || strings.Contains(output.String(), "--certificate-names adds them") != (args == nil) {
			t.Errorf("%s: %s%s", name, output.String(), diagnostics.String())
		}
	}
	// The check of a website does not have the option.
	site := func(_ context.Context, _ string, _ time.Duration, run *engine.Run) error {
		run.TLS = []engine.TLSObservation{{Profile: "hybrid_x25519mlkem768", PeerStatus: "verified", PublicKey: "ECDSA", PublicKeyBits: 256, Signature: "ECDSA-SHA256",
			NotBefore: "2026-12-01T00:00:00Z", NotAfter: "2027-03-01T00:00:00Z", Fingerprint: strings.Repeat("ab", 32), Result: engine.Unknown}}
		return nil
	}
	var output, diagnostics bytes.Buffer
	runWithWebsiteScanner(context.Background(), []string{"web", "--authorized", "--cbom", filepath.Join(files, "site"), "www.example.com"}, &output, &diagnostics, "", nil, site)
	if !strings.Contains(output.String(), "Inventory file: ") || strings.Contains(output.String(), "--certificate-names") {
		t.Errorf("%s%s", output.String(), diagnostics.String())
	}
}

// A baseline made by 0.7.0 still knows every finding, so an update does not
// turn old findings into new ones.
func TestBaselineFromVersion070(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	output, _ := exec.Command(executable, testCLIMarker, "code", "--fail-on-risk", "--timeout", "2m", "--javascript-file-timeout", "1m",
		"--baseline", "testdata/baseline-0.7.0.json", "../../examples/pebble-books").Output()
	// It has seven, and SHA-256 and the two good versions of TLS are only for the inventory now.
	if !strings.Contains(string(output), "Compared with a baseline: 4 of 4 findings were already in it.") {
		t.Fatalf("%s", output)
	}
}

// Methods for the inventory are no findings to compare.
func TestBaselineWithoutTheInventory(t *testing.T) {
	root, baseline := t.TempDir(), filepath.Join(t.TempDir(), "baseline.json")
	source := filepath.Join(root, "a.py")
	check := func(args ...string) (string, string) {
		var output, diagnostics bytes.Buffer
		run(context.Background(), append([]string{"code"}, args...), &output, &diagnostics, "", nil)
		return output.String(), diagnostics.String()
	}
	const key = "from cryptography.hazmat.primitives.asymmetric import rsa\nkey = rsa.generate_private_key(65537, 2048)\n"
	const hash = "from cryptography.hazmat.primitives import hashes\nh = hashes.SHA256()\n"
	if err := os.WriteFile(source, []byte(key+hash), 0o600); err != nil {
		t.Fatal(err)
	}
	report, _ := check("--format", "json", root)
	if err := os.WriteFile(baseline, []byte(report), 0o600); err != nil {
		t.Fatal(err)
	}
	if output, _ := check("--baseline", baseline, root); !strings.Contains(output, "1 of 1 findings were already in it") {
		t.Errorf("the inventory is in the count:\n%s", output)
	}
	if err := os.WriteFile(source, []byte(hash), 0o600); err != nil {
		t.Fatal(err)
	}
	if output, diagnostics := check("--baseline", baseline, root); strings.Contains(output+diagnostics, "No finding of the baseline was found again") {
		t.Errorf("a fix looks like a wrong folder: %s", diagnostics)
	}
}
