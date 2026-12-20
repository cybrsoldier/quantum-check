// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestListsSummariesAndDiff(t *testing.T) {
	root, out := t.TempDir(), t.TempDir()
	write := func(path, content string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	const key = "from cryptography.hazmat.primitives.asymmetric import rsa\nkey = rsa.generate_private_key(65537, 2048)\n"
	write(filepath.Join(root, "a.py"), key)
	write(filepath.Join(root, "b.go"), "package b\n\nimport \"crypto/sha256\"\n\nvar x = sha256.Sum256(nil)\n")
	check := func(want int, args ...string) string {
		t.Helper()
		var output, diagnostics bytes.Buffer
		if got := run(context.Background(), args, &output, &diagnostics, "", nil); got != want {
			t.Errorf("%q gave %d and not %d: %s", args, got, want, diagnostics.String())
		}
		return output.String()
	}

	// The open question gives 2, unless it is allowed. A risk still gives 1.
	check(2, "code", "--fail-on-risk", root)
	check(1, "code", "--fail-on-risk", "--allow-unknown", root)
	check(0, "code", "--allow-unknown", root)

	list := filepath.Join(out, "list")
	write(list, "b.go\nREADME.md\n")
	check(0, "code", "--fail-on-risk", "--allow-unknown", "--only-files", list, root)
	write(list, "a.py\x00")
	check(1, "code", "--fail-on-risk", "--only-files", list, root)
	// PowerShell can write the list in UTF-16.
	wide := []byte{0xff, 0xfe}
	names, err := os.ReadFile(list)
	if err != nil {
		t.Fatal(err)
	}
	for _, letter := range names {
		wide = append(wide, letter, 0)
	}
	other := filepath.Join(out, "wide.txt")
	if err := os.WriteFile(other, wide, 0o600); err != nil {
		t.Fatal(err)
	}
	check(1, "code", "--fail-on-risk", "--only-files", other, root)
	check(3, "code", "--only-files", filepath.Join(out, "none"), root)
	check(3, "code", "--only-files", list, "--files-as-arguments", "a.py")
	t.Chdir(root)
	check(1, "code", "--fail-on-risk", "--files-as-arguments", "--", "a.py", "deleted.py")
	check(0, "code", "--fail-on-risk", "--files-as-arguments")

	old, fresh := filepath.Join(out, "old.json"), filepath.Join(out, "new.json")
	write(old, check(2, "code", "--format", "json", "--show-paths", root))
	write(filepath.Join(root, "c.py"), key)
	write(fresh, check(2, "code", "--format", "json", "--show-paths", root))
	if text := check(0, "diff", old, fresh); !strings.Contains(text, "new: 1\n  c.py:2 · RSA 2048 bits") || !strings.Contains(text, "gone: 0") {
		t.Errorf("diff:\n%s", text)
	}
	check(1, "diff", "--fail-on-new-risk", old, fresh)
	check(0, "diff", "--fail-on-new-risk", "--format", "json", fresh, old)
	check(3, "diff", old)
	check(3, "diff", "--format", "xml", old, fresh)
	check(4, "diff", old, filepath.Join(out, "none"))
	check(4, "diff", old, list)
	check(0, "diff", "--help")

	// The report to share keeps names hidden, and never takes the place of a file.
	page, picture := filepath.Join(out, "report.html"), filepath.Join(out, "report.svg")
	check(0, "code", "--allow-unknown", "--html", page, "--picture", picture, root)
	data, err := os.ReadFile(page)
	if err != nil || strings.Contains(string(data), "a.py") || !strings.Contains(string(data), "RSA, 2048 bits") {
		t.Errorf("%v\n%s", err, data)
	}
	if data, err = os.ReadFile(picture); err != nil || !strings.HasPrefix(string(data), "<svg ") {
		t.Errorf("%v\n%s", err, data)
	}
	check(4, "code", "--html", page, root)
}
