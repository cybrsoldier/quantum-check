// SPDX-License-Identifier: Apache-2.0

package code

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cybrsoldier/quantum-check/engine"
)

// The files in testdata/choices are small projects whose method or size comes
// from a branch, a table, a function or another file, and what is found in
// them. Run this test with -update to write the results anew.
func TestChoices(t *testing.T) {
	names, err := filepath.Glob("testdata/choices/*.txt")
	if err != nil || len(names) < 10 {
		t.Fatalf("only %d files, %v", len(names), err)
	}
	shown := Defaults()
	shown.ShowPaths = true
	for _, name := range names {
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		var out strings.Builder
		for part := range strings.SplitSeq("\n"+string(data), "\n=== ") {
			title, text, _ := strings.Cut(part, "\n")
			if title == "" {
				continue
			}
			project, want, _ := strings.Cut("\n"+strings.TrimSpace(text)+"\n", "\n-> ")
			files := map[string]string{}
			for file := range strings.SplitSeq(project, "\n== ") {
				if name, content, found := strings.Cut(file, "\n"); found && name != "" {
					files[name] = strings.TrimSuffix(content, "\n") + "\n"
				}
			}
			got := choicesOf(scanFiles(t, files, shown))
			fmt.Fprintf(&out, "=== %s\n%s\n", title, strings.Trim(project, "\n"))
			for _, line := range got {
				fmt.Fprintf(&out, "-> %s\n", line)
			}
			out.WriteString("\n")
			if want := strings.Split(strings.TrimSpace(want), "\n-> "); !*updateForms && !slices.Equal(got, slices.DeleteFunc(want, func(line string) bool { return line == "" })) {
				t.Errorf("%s, %s:\ngot  %s\nwant %s", filepath.Base(name), title, strings.Join(got, "\n     "), strings.Join(want, "\n     "))
			}
		}
		if *updateForms {
			if err := os.WriteFile(name, []byte(strings.TrimSuffix(out.String(), "\n")), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// choicesOf writes the findings of a project: the place, the method and its size,
// whether it counts, and if it is one of several.
func choicesOf(run *engine.Run) []string {
	var out []string
	for _, item := range run.Observations {
		line := fmt.Sprintf("%s:%d %s", item.Locator, item.Line, item.Algorithm)
		if item.Algorithm == "" {
			line += "?"
		}
		if item.Parameter != "" {
			line += " " + item.Parameter
		} else if item.Bits != 0 {
			line += fmt.Sprintf(" %d", item.Bits)
		}
		if item.Mode != "" {
			line += " " + item.Mode
		}
		if item.ProtocolVersion != "" {
			line += " " + item.ProtocolVersion
		}
		if item.Result == engine.AtRisk {
			line += ", at risk"
		}
		if item.Kind == engine.Named {
			line += ", only named"
		}
		if item.OneOfSeveral {
			line += ", one of several"
		}
		out = append(out, line)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// A file whose calls have more values than there is room for keeps its findings
// without them, and the other files are still read.
func TestChoicesTakeNoRoomFromOthers(t *testing.T) {
	for name, content := range map[string]string{
		"a.py": "from cryptography.hazmat.primitives.asymmetric import rsa\nSIZES = [1024, 2048, 3072]\ndef f(kind):\n" + strings.Repeat("    rsa.generate_private_key(65537, SIZES[kind])\n", 5),
		"a.rb": "require 'openssl'\ndef f(kind)\n  size = kind ? 1024 : 2048\n" + strings.Repeat("  OpenSSL::PKey::RSA.new(size)\n", 5) + "end\n",
	} {
		options := Defaults()
		options.MaxFindings = 8
		run := scanUntil(t, context.Background(), map[string]string{name: content, "b.py": "import hashlib\nhashlib.md5(b'')\n"}, options)
		var got []string // The files of Ruby come after the others.
		for _, item := range run.Observations {
			got = append(got, fmt.Sprintf("%s %s %d %t", item.Locator, item.Algorithm, item.Bits, item.OneOfSeveral))
		}
		note := "In 1 file, the methods that the code chooses from were left out"
		if want := append(slices.Repeat([]string{name + " RSA 0 false"}, 5), "b.py MD5 0 false"); !slices.Equal(slices.Sorted(slices.Values(got)), want) || len(run.Coverage.Skipped) != 0 || !strings.Contains(strings.Join(run.Limitations, "\n"), note) {
			t.Errorf("%s: %q\n%+v\n%q", name, got, run.Coverage, run.Limitations)
		}
		options.MaxFindings = 100
		run = scanUntil(t, context.Background(), map[string]string{name: content}, options)
		if len(run.Observations) < 10 || !run.Observations[0].OneOfSeveral || strings.Contains(strings.Join(run.Limitations, "\n"), "the methods that the code") {
			t.Errorf("%s with more room: %d, %q", name, len(run.Observations), run.Limitations)
		}
	}
}

// Files that are made to be slow are read in a short time, also with thousands
// of values for one name.
func TestHostileChoices(t *testing.T) {
	many := func(count int, line func(int) string) string {
		var out strings.Builder
		for i := range count {
			out.WriteString(line(i))
		}
		return out.String()
	}
	python := "from cryptography.hazmat.primitives.asymmetric import rsa\n"
	for name, one := range map[string][2]string{
		"values of one name": {"a.py", python + "def f(kind):\n    size = 1024\n" + many(20000, func(i int) string { return fmt.Sprintf("    if kind == %d:\n        size = %d\n", i, 1024+i) }) +
			many(2000, func(int) string { return "    rsa.generate_private_key(65537, size)\n" })},
		"a large table": {"a.py", python + "SIZES = {\n" + many(60000, func(i int) string { return fmt.Sprintf("    'k%d': %d,\n", i, 1024+i%5) }) + "}\ndef f(kind):\n" +
			many(1000, func(int) string { return "    rsa.generate_private_key(65537, SIZES[kind])\n" })},
		"conditions in conditions": {"a.js", "const crypto = require('crypto');\nmodule.exports = (a) => crypto.createHash(" + strings.Repeat("a ? 'md5' : ", 90) + "'sha1');\n"},
		"brackets in conditions":   {"a.js", "const crypto = require('crypto');\nmodule.exports = (a) => crypto.createHash(" + strings.Repeat("(a ? 'md5' : ", 60) + "'sha1'" + strings.Repeat(")", 60) + ");\n"},
		"functions that call each other": {"a.php", "<?php\n" + many(4000, func(i int) string {
			return fmt.Sprintf("function f%d($a) { if ($a) { return f%d($a); } return f%d(!$a); }\n", i, (i+1)%4000, (i+2)%4000)
		}) + many(200, func(i int) string { return fmt.Sprintf("hash(f%d(1), $x);\n", i) })},
		"functions that call each other twice": {"a.js", "const crypto = require('crypto');\n" + many(3000, func(i int) string {
			return fmt.Sprintf("function f%d(a) { return a ? f%d(a) : f%d(!a); }\n", i, i+1, i+2)
		}) + "function f3000() { return 'md5'; }\nfunction f3001() { return 'sha1'; }\n" + many(300, func(i int) string { return fmt.Sprintf("crypto.createHash(f%d(1));\n", i) })},
		"callers of one function": {"a.c", "#include <openssl/evp.h>\nstatic void f(EVP_PKEY_CTX *c, int bits) { EVP_PKEY_CTX_set_rsa_keygen_bits(c, bits); }\nvoid g(EVP_PKEY_CTX *c) {\n" +
			many(20000, func(i int) string { return fmt.Sprintf("f(c, %d);\n", 1024+i) }) + "}\n"},
		"parameters that lead to parameters": {"a.c", "#include <openssl/evp.h>\nstatic void f0(EVP_PKEY_CTX *c, int b) { EVP_PKEY_CTX_set_rsa_keygen_bits(c, b); }\n" +
			many(5000, func(i int) string {
				return fmt.Sprintf("static void f%d(EVP_PKEY_CTX *c, int b) { f%d(c, b); f%d(c, b); }\n", i+1, i, i)
			})},
		"cases": {"A.java", "class A { java.security.MessageDigest f(int k) throws Exception { String n = switch (k) {\n" + many(20000, func(i int) string { return fmt.Sprintf("case %d -> \"SHA-%d\";\n", i, i%600) }) +
			"default -> \"MD5\"; };\nreturn java.security.MessageDigest.getInstance(n); } }\n"},
		"arms": {"a.rs", "use rsa::RsaPrivateKey;\nfn f(k: u32) { let bits = match k {\n" + many(20000, func(i int) string { return fmt.Sprintf("%d => %d,\n", i, 1024+i) }) + "_ => 2048 };\nRsaPrivateKey::new(&mut rng, bits); }\n"},
		"loops in loops": {"a.go", "package a\nimport \"crypto/rsa\"\nfunc f() {\n" + many(90, func(i int) string { return fmt.Sprintf("for _, s%d := range []int{1024, 2048, s%d} {\n", i+1, i) }) +
			"rsa.GenerateKey(nil, s90)\n" + strings.Repeat("}\n", 90) + "}\n"},
		"enums": {"a.cs", "enum Size { " + many(30000, func(i int) string { return fmt.Sprintf("S%d = %d, ", i, 1024+i) }) + "}\nclass A { void F(Size s) { " +
			many(2000, func(int) string { return "System.Security.Cryptography.RSA.Create((int)s);\n" }) + "} }\n"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx, stop := context.WithTimeout(t.Context(), timeFactor*40*time.Second)
			defer stop()
			start := time.Now()
			run := scanUntil(t, ctx, map[string]string{one[0]: one[1]}, Defaults())
			if ctx.Err() != nil {
				t.Fatal("it takes too long")
			}
			t.Log(time.Since(start).Round(time.Millisecond), len(run.Observations))
			if run.Coverage.Checked == 0 {
				t.Errorf("it was not read: %+v", run.Coverage)
			}
		})
	}
}

// Whatever a file has in it, looking for its choices ends, and each text that is
// read for them has its lines where the file has them.
func FuzzChoices(f *testing.F) {
	names, err := filepath.Glob("testdata/choices/*.txt")
	if err != nil || len(names) == 0 {
		f.Fatal(names, err)
	}
	for _, name := range names {
		data, err := os.ReadFile(name)
		if err != nil {
			f.Fatal(err)
		}
		for part := range strings.SplitSeq(string(data), "\n== ") {
			if _, content, found := strings.Cut(part, "\n"); found {
				content, _, _ = strings.Cut(content, "\n-> ")
				f.Add(content)
			}
		}
	}
	f.Fuzz(func(t *testing.T, source string) {
		content := []byte(source)
		for _, language := range []string{"python", "java", "typescript", "javascript", "csharp", "rust", "c", "php", "go"} {
			bounds := Defaults().choiceBounds()
			bounds.bytes, bounds.places = 1<<16, 1000
			choices := readChoices(context.Background(), content, language, bounds)
			if choices == nil {
				continue
			}
			end := 0
			for _, site := range choices.sites {
				if site.start < end || site.end <= site.start || site.end > len(content) || len(site.values) == 0 {
					t.Fatalf("%s: a place from %d to %d with %d values", language, site.start, site.end, len(site.values))
				}
				end = site.end
			}
			choices.plan()
			for i := range choices.tracks {
				for turn := range choices.tracks[i].turns {
					text := choices.text(choices.put(&choices.tracks[i], turn))
					if strings.Count(string(text), "\n") != strings.Count(source, "\n") {
						t.Fatalf("%s: the lines of %q are not those of %q", language, text, source)
					}
				}
			}
		}
	})
}
