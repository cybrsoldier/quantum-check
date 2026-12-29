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

const (
	makesKey = "from cryptography.hazmat.primitives.asymmetric import rsa\nimport sizes\n\ndef make():\n    return rsa.generate_private_key(65537, sizes.SIZE)\n"
	hasSize  = "SIZE = 1024\n"
)

func scanUntil(t *testing.T, ctx context.Context, files map[string]string, options Options) *engine.Run {
	t.Helper()
	folder := t.TempDir()
	for name, content := range files {
		place := filepath.Join(folder, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(place), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(place, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	options.ShowPaths = true
	run := engine.NewRun("code", "fixture", "test")
	if err := Scan(ctx, folder, options, run); err != nil {
		t.Fatal(err)
	}
	return run
}

func keySizes(run *engine.Run, name string) (sizes []int) {
	for _, item := range run.Observations {
		if item.Locator == name && item.Algorithm == "RSA" {
			sizes = append(sizes, item.Bits)
		}
	}
	return sizes
}

// A file that was read in time and waits for the others keeps what was found in
// it when the time is over, or when there is no room for more files.
func TestWaitingFilesKeepTheirFindings(t *testing.T) {
	files := map[string]string{"a.py": makesKey, "b.py": strings.Repeat("name = 'example'\n", 300), "sizes.py": hasSize}
	later := 0
	for polls := 0; polls < 400; polls += 3 {
		run := scanUntil(t, &lexerPollContext{Context: context.Background(), remaining: polls}, files, Defaults())
		skipped := slices.ContainsFunc(run.Coverage.Skipped, func(gap engine.Skip) bool { return gap.Locator == "a.py" })
		found := keySizes(run, "a.py")
		switch {
		case len(found) > 1:
			t.Fatalf("after %d polls: %v", polls, found)
		case len(found) == 0 && !skipped && run.Coverage.Checked != 0:
			t.Fatalf("after %d polls the finding is gone: %+v", polls, run.Coverage)
		case len(found) == 1 && found[0] == 0 && !skipped:
			later++
		}
	}
	if later == 0 {
		t.Error("the time was never over while the file has waited")
	}

	if got := keySizes(scanUntil(t, context.Background(), files, Defaults()), "a.py"); !slices.Equal(got, []int{1024}) {
		t.Errorf("with time for all files: %v", got)
	}
	options := Defaults()
	options.MaxFindings = 1
	if got := keySizes(scanUntil(t, context.Background(), files, options), "a.py"); !slices.Equal(got, []int{1024}) {
		t.Errorf("with room for one finding: %v", got)
	}

	files["b.py"] = "import hashlib\nhashlib.md5(b'')\n"
	files["c.py"] = makesKey
	var order []string
	for i, item := range scanUntil(t, context.Background(), files, Defaults()).Observations {
		if order = append(order, item.Locator); item.ID != fmt.Sprintf("observation-%06d", i+1) {
			t.Errorf("number %d is %s", i+1, item.ID)
		}
	}
	if !slices.Equal(order, []string{"a.py", "b.py", "c.py"}) {
		t.Errorf("the files that have waited are not in their place: %v", order)
	}
}

// Files that are made to be slow are read in a short time, and the size of
// another file is still found or the call stays as it is.
func TestHostileConstants(t *testing.T) {
	many := func(count int, line func(int) string) string {
		var out strings.Builder
		for i := range count {
			out.WriteString(line(i))
		}
		return out.String()
	}
	for _, one := range []struct {
		name  string
		files func() map[string]string
		sizes []int // Of the first key. Zero is not known.
	}{
		{"many names", func() map[string]string {
			return map[string]string{"sizes.py": hasSize + many(200000, func(i int) string { return fmt.Sprintf("SIZE_%d = %d\n", i, 1024+i%7) })}
		}, []int{1024}},
		{"more names than are kept", func() map[string]string {
			return map[string]string{"m.py": many(300000, func(i int) string { return fmt.Sprintf("N%d = 2048\n", i) }), "sizes.py": hasSize}
		}, []int{0}},
		{"one name in many files", func() map[string]string {
			files := map[string]string{"sizes.py": hasSize}
			for i := range 1500 {
				files[fmt.Sprintf("p%d/other.py", i)] = many(100, func(int) string { return "SIZE = 2048\n" })
			}
			for i := range 400 {
				files[fmt.Sprintf("q%d/a.py", i)] = makesKey
			}
			return files
		}, []int{1024}},
		{"deep blocks", func() map[string]string {
			return map[string]string{"sizes.py": hasSize + many(3000, func(i int) string { return strings.Repeat(" ", i) + "class C" + fmt.Sprint(i) + ":\n" }) + strings.Repeat(" ", 3000) + "SIZE = 4096\n"}
		}, []int{1024}},
		{"one long line", func() map[string]string {
			return map[string]string{"sizes.py": hasSize + "X = [" + strings.Repeat("'a', ", 900000) + "]\n" + "Y = " + strings.Repeat("(", 900000) + "\n"}
		}, []int{1024}},
		{"signs only", func() map[string]string {
			return map[string]string{"sizes.py": hasSize + strings.Repeat("= : { } ( ) ' \" ", 200000) + "\n" + strings.Repeat("= : {\n", 200000)}
		}, nil},
		{"many calls", func() map[string]string {
			return map[string]string{"sizes.py": hasSize, "z.py": "from cryptography.hazmat.primitives.asymmetric import rsa\nimport sizes\n" +
				many(20000, func(i int) string { return fmt.Sprintf("k%d = rsa.generate_private_key(65537, sizes.SIZE)\n", i) })}
		}, []int{1024}},
		{"names that lead to names", func() map[string]string {
			return map[string]string{"sizes.py": "SIZE = S0\n" + many(50000, func(i int) string { return fmt.Sprintf("S%d = S%d\n", i, i+1) })}
		}, []int{0}},
	} {
		t.Run(one.name, func(t *testing.T) {
			t.Parallel()
			files := one.files()
			files["a.py"] = makesKey
			ctx, stop := context.WithTimeout(t.Context(), timeFactor*40*time.Second)
			defer stop()
			start := time.Now()
			run := scanUntil(t, ctx, files, Defaults())
			if ctx.Err() != nil {
				t.Fatal("it takes too long")
			}
			t.Log(time.Since(start).Round(time.Millisecond), keySizes(run, "a.py"))
			if got := keySizes(run, "a.py"); one.sizes != nil && !slices.Equal(got, one.sizes) {
				t.Errorf("got %v, want %v", got, one.sizes)
			}
		})
	}
}

// Whatever a file has in it, reading its constants and looking for them ends,
// and a value is a short text of that file.
func FuzzConstants(f *testing.F) {
	for _, seed := range []string{
		"class Keys:\n    SIZE = 1024\n    ALG = os.getenv('ALG', 'RS256')\nkeys.SIZE = 2048\n",
		"package sizes\n\nconst (\n\tSize = 1024 // small\n\tAlg  = \"RS256\"\n)\nvar Size = 2048\n",
		"export const keys = { SIZE: 1024, alg: { SIZE: 'RS256' } };\nmodule.exports = { SIZE };\n",
		"public static final class A { static final int SIZE = 1_024; }\nenum B { SIZE(2048), ALG(\"RS256\") }\n",
		"#define SIZE 1024\nenum { SIZE = 2048 };\nstatic const char *ALG = \"sha1\";\n",
		"<?php return ['size' => 1024, 'keys' => ['SIZE' => env('X', 'RS256')]];\n",
		"module Keys\n  SIZE = 1024\nend\npub const SIZE: usize = 2048;\nstatic let size = 1024\n",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, source string) {
		for _, language := range []string{"python", "go", "javascript", "java", "csharp", "c", "php", "rust", "ruby", "swift"} {
			c := &sharedConstants{}
			c.read(context.Background(), "keys/sizes", language, "", []byte(source))
			c.ready = true
			names := &outsideNames{shared: c, family: sharedFamily(language), file: "a", text: []byte(source)}
			for _, parts := range [][]string{{"SIZE"}, {"Keys", "SIZE"}, {"keys", "alg", "SIZE"}} {
				for _, use := range []nameUse{usedByName, usedAsKey, usedByCall} {
					values, _ := names.values(parts, use)
					for _, value := range values {
						if value.text == "" || len(value.text) > 200 || value.line == 0 || !strings.Contains(source, strings.Trim(value.text, `"'`)) {
							t.Fatalf("%s: %+v", language, value)
						}
					}
				}
			}
		}
	})
}
