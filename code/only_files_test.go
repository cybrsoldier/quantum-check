// SPDX-License-Identifier: Apache-2.0

package code

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cybrsoldier/quantum-check/engine"
)

func TestFileList(t *testing.T) {
	for text, want := range map[string][]string{
		"": {}, "a.go\nb c.py\r\n\n": {"a.go", "b c.py"}, "a\nb.go\x00c.go\x00": {"a\nb.go", "c.go"},
	} {
		if got := FileList(text); got == nil || !slices.Equal(got, want) {
			t.Errorf("%q gave %q", text, got)
		}
	}
}

func TestOnlyListedFiles(t *testing.T) {
	root := t.TempDir()
	const key = "from cryptography.hazmat.primitives.asymmetric import rsa\nkey = rsa.generate_private_key(65537, 2048)\n"
	for _, name := range []string{"src/a.py", "src/b.py", "src/skip/c.py", "tests/test_d.py", "node_modules/e.py", "notes.txt", "secret/f.py", "secret/f.json"} {
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(key), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, IgnoreFile), []byte("skip/\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	check := func(list ...string) *engine.Run {
		t.Helper()
		options := Defaults()
		options.ShowPaths, options.OnlyFiles = true, append([]string{}, list...)
		run := engine.NewRun("code", "x", "test")
		if err := Scan(context.Background(), root, options, run); err != nil {
			t.Fatal(err)
		}
		return run
	}
	places := func(run *engine.Run) (list []string) {
		for _, item := range run.Observations {
			list = append(list, item.Locator)
		}
		return list
	}
	if got := places(check("src/a.py", "./src/a.py", filepath.Join(root, "src", "a.py"))); !slices.Equal(got, []string{"src/a.py"}) {
		t.Errorf("one file, named in three ways, gave %v", got)
	}
	run := check("src/skip/c.py", "tests/test_d.py", "node_modules/e.py")
	if got := places(run); !slices.Equal(got, []string{"src/skip/c.py", "tests/test_d.py"}) || !run.Observations[0].Ignored || run.Observations[1].Context != "test" {
		t.Errorf("the rules of the whole folder must hold: %+v", run.Observations)
	}
	// Outside, gone, a folder, and files that are not read by this tool.
	run = check("../other/a.py", "/etc/passwd", ".", "src", "src/deleted.py", "gone/x/y.py", "notes.txt")
	notes := strings.Join(run.Limitations, "\n")
	if len(run.Observations) != 0 || run.Status(true) != 0 || !strings.Contains(notes, "not inside the checked folder and were left out: 3.") ||
		!strings.Contains(notes, "not there, such as deleted ones: 2.") || !strings.Contains(notes, "None of the listed files") {
		t.Errorf("status %d, %v\n%s", run.Status(true), run.Coverage, notes)
	}
	if run = check(); run.Status(true) != 0 || run.Coverage.Visited != 0 {
		t.Errorf("an empty list gave %+v", run.Coverage)
	}
	if run = check("secret/f.json"); len(run.Observations) != 0 || run.Status(false) != 2 {
		t.Errorf("a sensitive name must stay a gap: %+v", run.Coverage)
	}
	if run = check("secret/f.py"); !slices.Equal(places(run), []string{"secret/f.py"}) || len(run.Coverage.Skipped) != 0 {
		t.Errorf("source code in such a folder was not read: %+v", run.Coverage)
	}

	// A link to a folder outside stays a link, and nothing behind it is read.
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "a.py"), []byte(key), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "link")); err != nil {
		t.Skip("no symbolic links here")
	}
	if run = check("link/a.py"); len(run.Observations) != 0 {
		t.Errorf("a file behind a link was read: %v", places(run))
	}
}

// What was not on the list is not gone.
func TestOnlyListedFilesWithABaseline(t *testing.T) {
	item := func(place, key string) engine.Observation {
		return engine.Observation{Locator: place, Algorithm: "RSA", Result: engine.AtRisk, MatchKey: key}
	}
	baseline := engine.BaselineOf([]engine.Observation{item("a.py", "1"), item("b.py", "2"), item(engine.Locator("c.py", false), "3")}, engine.Coverage{})
	run := engine.NewRun("code", "x", "test")
	run.ListedOnly, run.Listed = true, []string{"a.py", "c.py"}
	run.CompareWith(baseline)
	if len(run.Gone) != 2 || run.Gone[0].Locator != "a.py" {
		t.Errorf("gone: %+v", run.Gone)
	}
}
