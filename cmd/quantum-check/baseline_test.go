// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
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

// A baseline made by 0.7.0 still knows every finding, so an update does not
// turn old findings into new ones.
func TestBaselineFromVersion070(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	output, _ := exec.Command(executable, testCLIMarker, "code", "--fail-on-risk", "--timeout", "2m", "--javascript-file-timeout", "1m",
		"--baseline", "testdata/baseline-0.7.0.json", "../../examples/pebble-books").Output()
	if !strings.Contains(string(output), "Compared with a baseline: 7 of 7 findings were already in it.") {
		t.Fatalf("%s", output)
	}
}
