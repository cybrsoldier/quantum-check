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
	write(filepath.Join(root, "b.go"), "package b\n\nimport \"crypto/md5\"\n\nvar x = md5.Sum(nil)\n")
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

func TestDatesAndBadge(t *testing.T) {
	root, badge := t.TempDir(), filepath.Join(t.TempDir(), "badge.svg")
	if err := os.WriteFile(filepath.Join(root, "a.py"), []byte("from cryptography.hazmat.primitives.asymmetric import rsa\nkey = rsa.generate_private_key(65537, 2048)\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	check := func(want int, args ...string) string {
		t.Helper()
		var output, diagnostics bytes.Buffer
		if got := run(context.Background(), append(append([]string{"code"}, args...), root), &output, &diagnostics, "", nil); got != want {
			t.Errorf("%q gave %d and not %d: %s", args, got, want, diagnostics.String())
		}
		return output.String()
	}
	if text := check(0); strings.Contains(text, "official dates") {
		t.Error("the dates are there without being asked for")
	}
	// A day alone means every list, and dates alone never change how it ends.
	if text := check(0, "--dates-on", "2040-01-01"); !strings.Contains(text, "official dates, as they are on 1 January 2040\n  NIST · Cryptographic Algorithm Transitions, ") || !strings.Contains(text, "European Union") {
		t.Error(text)
	}
	check(0, "--dates", "nist", "--fail-on-dates", "--dates-on", "2028-12-31")
	check(1, "--dates", "nist", "--fail-on-dates", "--dates-on", "2029-01-01")
	check(1, "--fail-on-dates", "--dates-on", "2029-01-01")
	check(3, "--dates", "mars")
	check(3, "--dates-on", "2031")
	if text := check(0, "--format", "json", "--dates", "nist", "--dates-on", "2031-01-01"); !strings.Contains(text, `"findings_with_a_passed_date": 1`) {
		t.Error(text)
	}
	// An open question still gives 2, unless it is allowed.
	if err := os.WriteFile(filepath.Join(root, "b.py"), []byte("import hashlib\nhashlib.md5(b'x')\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	check(2, "--fail-on-dates", "--dates-on", "2031-01-01")
	check(1, "--fail-on-dates", "--dates-on", "2031-01-01", "--allow-unknown")
	check(0, "--fail-on-dates", "--dates-on", "2028-01-01", "--allow-unknown")

	check(2, "--badge", badge)
	if data, err := os.ReadFile(badge); err != nil || !strings.Contains(string(data), "0 weak today · 1 at risk · 1 unknown · ") {
		t.Errorf("%v\n%s", err, data)
	}
	check(4, "--badge", badge) // It never takes the place of a file.
}

func TestProgressSinceAReport(t *testing.T) {
	root, saved := t.TempDir(), t.TempDir()
	write := func(place, text string) {
		t.Helper()
		if err := os.WriteFile(place, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	check := func(want int, says string, args ...string) string {
		t.Helper()
		var output, diagnostics bytes.Buffer
		if got := run(context.Background(), args, &output, &diagnostics, "", nil); got != want || !strings.Contains(diagnostics.String(), says) {
			t.Errorf("%q gave %d and not %d: %s", args, got, want, diagnostics.String())
		}
		return output.String()
	}
	source, before, now, badge := filepath.Join(root, "a.py"), filepath.Join(saved, "before.json"), filepath.Join(saved, "now.json"), filepath.Join(saved, "badge.svg")
	write(source, "from cryptography.hazmat.primitives.asymmetric import rsa\nkey = rsa.generate_private_key(65537, 1024)\n")
	write(before, check(0, "", "code", "--format", "json", root))
	write(source, "from cryptography.hazmat.primitives.asymmetric import rsa\nkey = rsa.generate_private_key(65537, 3072)\n")
	write(now, check(0, "", "code", "--format", "json", "--since", before, "--badge", badge, root))
	for place, want := range map[string]string{now: `"done": 1`, badge: "1 of 1 task done · 0 weak today · 1 at risk · "} {
		if data, err := os.ReadFile(place); err != nil || !strings.Contains(string(data), want) {
			t.Errorf("%v\n%s", err, data)
		}
	}
	if text := check(0, "", "plan", "--since", before, now); !strings.Contains(text, "- [x] **done** · Replace the small RSA key in ") {
		t.Error(text)
	}
	// A check goes on without a report that cannot be used. A plan has only this to say.
	missing := filepath.Join(saved, "missing.json")
	if text := check(0, "so the progress is not shown", "code", "--since", missing, root); strings.Contains(text, "Progress:") || !strings.Contains(text, "used in code") {
		t.Error(text)
	}
	check(0, "so the progress is not shown", "code", "--since", source, root)
	check(4, "the earlier report could not be read", "plan", "--since", missing, now)
	check(4, "the earlier report is no JSON report", "plan", "--since", source, now)
}
