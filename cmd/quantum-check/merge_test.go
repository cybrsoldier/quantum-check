// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestListsThatCannotBeRead(t *testing.T) {
	folder := t.TempDir()
	merge := func(files map[string]string) (int, string) {
		t.Helper()
		lists, err := os.MkdirTemp(folder, "")
		if err != nil {
			t.Fatal(err)
		}
		files["Good.json"] = `{"bomFormat":"CycloneDX","components":[]}`
		for name, content := range files {
			if err := os.WriteFile(filepath.Join(lists, name), []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		var output, diagnostics bytes.Buffer
		return run(context.Background(), []string{"merge", lists}, &output, &diagnostics, "", new(activeRun)), output.String()
	}
	if code, text := merge(map[string]string{"package.json": `{"name":"x"}`, "pom.xml": "<x/>"}); code != 0 || strings.Contains(text, "pom.xml") {
		t.Errorf("%d %s", code, text)
	}
	for name, want := range map[string]string{"Cut.cdx.json": "may have been cut off", "Old.cdx.xml": "in JSON only", "Tags.spdx": "in JSON only"} {
		if code, text := merge(map[string]string{name: `{"bomFormat":"Cyc`}); code != 2 || !strings.Contains(text, name+" is not in the result") || !strings.Contains(text, want) {
			t.Errorf("%s: %d %s", name, code, text)
		}
	}
	if runtime.GOOS != "windows" {
		if _, text := merge(map[string]string{"a\x1b[31m.json": `{}`}); strings.Contains(text, "\x1b") {
			t.Errorf("%q", text)
		}
	}
}

func TestProgramAndMerge(t *testing.T) {
	root := t.TempDir()
	write := func(name, content string) string {
		t.Helper()
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	check := func(want int, args ...string) (string, string) {
		t.Helper()
		var output, diagnostics bytes.Buffer
		if got := run(context.Background(), args, &output, &diagnostics, "", new(activeRun)); got != want {
			t.Errorf("%q gave %d and not %d: %s", args, got, want, diagnostics.String())
		}
		return output.String(), diagnostics.String()
	}

	// This test is a compiled program too.
	program, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	report, _ := check(2, "program", "--format", "json", "--show-paths", "--include-vendored", program)
	if !strings.Contains(report, `"go_program"`) || !strings.Contains(report, `"compiled software"`) {
		t.Errorf("%.2000s", report)
	}
	check(3, "program")
	check(4, "program", filepath.Join(root, "none"))
	check(2, "program", "--max-program-bytes", "10", program)

	write("lists/Our app.json", report)
	write("lists/Harbor Mail.cdx.json", `{"bomFormat":"CycloneDX","components":[{"type":"library","name":"openssl","version":"3.0.2","purl":"pkg:deb/ubuntu/openssl@3.0.2"}]}`)
	write("lists/package.json", `{"name":"x"}`)
	write("lists/notes.txt", "x")
	lists := filepath.Join(root, "lists")
	page, table, joined := filepath.Join(root, "o.html"), filepath.Join(root, "o.csv"), filepath.Join(root, "o.cdx.json")
	text, _ := check(0, "merge", "--html", page, "--csv", table, "--cbom", joined, lists)
	for _, want := range []string{"2 lists joined", "Harbor Mail\n", "openssl 3.0.2: Harbor Mail", "package.json is not in the result"} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q in\n%.3000s", want, text)
		}
	}
	for _, path := range []string{page, table, joined} {
		if info, err := os.Stat(path); err != nil || info.Size() < 200 {
			t.Error(path, err)
		}
	}
	check(4, "merge", "--html", page, lists) // It replaces no file.
	if text, _ := check(0, "merge", "Tide Ltd="+filepath.Join(lists, "Harbor Mail.cdx.json")); !strings.Contains(text, "Tide Ltd\n") {
		t.Errorf("the name is missing:\n%s", text)
	}
	if text, _ := check(0, "merge", joined); !strings.Contains(text, "openssl 3.0.2: o\n") {
		t.Errorf("the joined file is no list:\n%.1000s", text)
	}
	// A list that the person named and that cannot be read is a gap.
	check(2, "merge", lists, filepath.Join(root, "none.json"))
	check(2, "merge", filepath.Join(lists, "Harbor Mail.cdx.json"), filepath.Join(lists, "package.json"))
	check(4, "merge", filepath.Join(lists, "package.json"))
	check(3, "merge")
	check(3, "merge", "--format", "xml", lists)
	if text, _ := check(0, "merge", "--help"); !strings.Contains(text, "SPDX") {
		t.Error(text)
	}
	if text, _ := check(0, "merge", "--format", "json", lists); !strings.HasPrefix(text, "{") {
		t.Errorf("%.200s", text)
	}
}
