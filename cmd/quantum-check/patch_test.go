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

func TestPatchCommand(t *testing.T) {
	folder, other := t.TempDir(), t.TempDir()
	setting := "http {\n  ssl_protocols TLSv1 TLSv1.2;\n}\n"
	for name, text := range map[string]string{"nginx.conf": setting, "a.js": "require('tls').connect({ secureProtocol: 'TLSv1_method' });\n", "test/nginx.conf": setting} {
		place := filepath.Join(folder, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(place), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(place, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	saved := filepath.Join(other, "tls.patch")
	patched := "--- a/nginx.conf\n+++ b/nginx.conf\n@@ -1,3 +1,3 @@\n http {\n-  ssl_protocols TLSv1 TLSv1.2;\n+  ssl_protocols TLSv1.2;\n }\n"
	for _, tc := range []struct {
		args   []string
		status int
		output string
		errors []string
	}{
		{[]string{"patch", folder}, 0, patched, []string{"1 change in 1 file. No file was changed.", "git apply FILE", "1 setting for a person:\n- a.js:1: "}},
		{[]string{"patch", "--include-tests", folder}, 0, patched + strings.ReplaceAll(patched, "/nginx", "/test/nginx"), []string{"2 changes in 2 files."}},
		{[]string{"patch", "--save", saved, folder}, 0, "", []string{"git apply " + saved, "git apply -R " + saved}},
		{[]string{"patch", "--save", saved, folder}, 4, "", nil}, // It is there already.
		{[]string{"patch", other}, 0, "", []string{"so there is no patch"}},
		{[]string{"patch", filepath.Join(folder, "nothing")}, 4, "", []string{"could not open"}},
		{[]string{"patch"}, 3, "", []string{"provide one folder"}},
		{[]string{"patch", "--write", folder}, 3, "", []string{"use quantum-check patch --help"}},
	} {
		var output, diagnostics bytes.Buffer
		status := run(context.Background(), tc.args, &output, &diagnostics, "", nil)
		if status != tc.status || output.String() != tc.output {
			t.Errorf("%v: %d %q %q", tc.args, status, output.String(), diagnostics.String())
		}
		for _, want := range tc.errors {
			if !strings.Contains(diagnostics.String(), want) {
				t.Errorf("%v: no %q in %q", tc.args, want, diagnostics.String())
			}
		}
	}
	// A name without its folder is written in full, because the next command runs
	// in the folder that was checked.
	t.Chdir(other)
	var said, printed bytes.Buffer
	if status := run(context.Background(), []string{"patch", "--save", "here.patch", folder}, &printed, &said, "", nil); status != 0 || !strings.Contains(said.String(), string(filepath.Separator)+"here.patch") {
		t.Errorf("%d %q", status, said.String())
	}
	if text, _ := os.ReadFile(saved); string(text) != patched {
		t.Errorf("saved %q", text)
	}
	if text, _ := os.ReadFile(filepath.Join(folder, "nginx.conf")); string(text) != setting {
		t.Error("the file was changed")
	}
	var output, diagnostics bytes.Buffer
	if status := run(context.Background(), []string{"patch", "--help"}, &output, &diagnostics, "", nil); status != 0 || !strings.Contains(output.String(), "It changes no file.") {
		t.Errorf("%d %q", status, output.String())
	}
}

func TestNameInACommand(t *testing.T) {
	for _, tc := range []struct {
		name    string
		windows bool
		want    string
	}{
		{"/home/me/old-tls.patch", false, "/home/me/old-tls.patch"},
		{"/home/me/été/a~1.patch", false, "/home/me/été/a~1.patch"},
		{"/home/me/my files/a.patch", false, "'/home/me/my files/a.patch'"},
		{"/home/it's $HOME/a.patch", false, `'/home/it'\''s $HOME/a.patch'`},
		{`/home/a\b.patch`, false, `'/home/a\b.patch'`},
		{`C:\Users\RUNNER~1\old-tls.patch`, true, `C:\Users\RUNNER~1\old-tls.patch`},
		{`C:\Users\Me And You\old-tls.patch`, true, `"C:\Users\Me And You\old-tls.patch"`},
	} {
		if got := inShell(tc.name, tc.windows); got != tc.want {
			t.Errorf("%s: %s and not %s", tc.name, got, tc.want)
		}
	}
}

// The patch in the document is the one for the bookshop, and the plan names it.
func TestPatchInTheDocument(t *testing.T) {
	shop := filepath.Join("..", "..", "examples", "pebble-books")
	document, err := os.ReadFile(filepath.Join("..", "..", "docs", "using.md"))
	if err != nil {
		t.Fatal(err)
	}
	var output, diagnostics bytes.Buffer
	if status := run(context.Background(), []string{"patch", shop}, &output, &diagnostics, "", nil); status != 0 || !bytes.Contains(document, append([]byte("```diff\n"), append(output.Bytes(), "```\n"...)...)) {
		t.Errorf("%d: docs/using.md does not have this patch:\n%s", status, output.String())
	}
	output.Reset()
	run(context.Background(), []string{"code", "--show-paths", "--format", "json", shop}, &output, &diagnostics, "", nil)
	saved := filepath.Join(t.TempDir(), "report.json")
	if err := os.WriteFile(saved, output.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	output.Reset()
	if status := run(context.Background(), []string{"plan", saved}, &output, &diagnostics, "", nil); status != 0 || strings.Count(output.String(), "`quantum-check patch`") != 1 {
		t.Errorf("%d: the plan does not name the patch once:\n%s", status, output.String())
	}
}
