// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// kotlinKeepsLines says if the file in Java has as many lines as the one in
// Kotlin.
func kotlinKeepsLines(t testing.TB, source []byte, name string) {
	t.Helper()
	java := kotlinAsJava(context.Background(), source, name)
	if want, got := len(sourceLineBreaks(context.Background(), source)), len(sourceLineBreaks(context.Background(), java)); got != want {
		t.Fatalf("%d lines became %d:\n%s\n---\n%s", want, got, source, java)
	}
}

func kotlinSamples(t testing.TB) map[string][]byte {
	t.Helper()
	files, err := filepath.Glob("../accuracy/testdata/samples/kotlin/*/*.kt*")
	if err != nil || len(files) < 5 {
		t.Fatalf("no samples: %v", err)
	}
	list := map[string][]byte{}
	for _, file := range files {
		content, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		list[file] = content
	}
	return list
}

// A file that ends in the middle, or has a piece missing, is still read, and
// each finding stays on its line.
func TestKotlinInPieces(t *testing.T) {
	for name, content := range kotlinSamples(t) {
		kotlinKeepsLines(t, content, name)
		for at := 0; at < len(content); at += 7 {
			kotlinKeepsLines(t, content[:at], name)
			kotlinKeepsLines(t, content[at:], name)
			kotlinKeepsLines(t, append(bytes.Clone(content[:at]), content[min(len(content), at+5):]...), name)
		}
	}
}

func FuzzKotlin(f *testing.F) {
	for _, content := range kotlinSamples(f) {
		f.Add(content)
	}
	f.Add([]byte("val a = b?.let { it } ?: return\r\nfun <T> T.x() where T : A = when { a -> b; else -> c }"))
	f.Add([]byte("\"${\"${`a b`}\"}\" + '\\'' /* /* */ */ \"\"\"$a\n\"\"\"\"\""))
	f.Fuzz(func(t *testing.T, content []byte) {
		if len(content) > 1<<14 {
			return
		}
		kotlinKeepsLines(t, content, "A.kt")
		kotlinKeepsLines(t, content, "a.kts")
	})
}

func TestKotlinTakesNoLongTime(t *testing.T) {
	const size = 1 << 18
	fill := func(piece string) string { return strings.Repeat(piece, size/len(piece)) }
	const start = "import java.security.*\nimport android.security.keystore.*\nimport com.google.crypto.tink.*\n"
	for name, source := range map[string]string{
		"brackets":           fill("("),
		"blocks":             fill("{ "),
		"blocks that close":  strings.Repeat("{ ", size/4) + strings.Repeat("} ", size/4),
		"closing brackets":   fill(")}]"),
		"types":              "val a: " + fill("A<"),
		"types of functions": "val a: " + fill("(A) -> "),
		"smaller than":       "val a = b" + fill(" < c"),
		"templates":          "val a = " + fill("\"${"),
		"texts together":     "val a = \"b\"" + fill(" + \"c\""),
		"names and texts":    "const val A = \"b\"\nval a = A" + fill(" + A + \"c\""),
		"a chain":            "val a = b" + fill(".c()"),
		"scopes":             "val a = KeyPairGenerator.getInstance(\"RSA\")" + fill(".also { it.initialize(1024) }"),
		"scopes in scopes":   "val a = b" + fill(".let { it.c()"),
		"or":                 "val a = b" + fill(" ?: c"),
		"or, after let":      "val a = b" + fill("?.let { it } ?: b"),
		"if":                 "val a = " + fill("if (a) b else "),
		"if in if":           "val a = " + fill("if ("),
		"when":               "val a = " + fill("when (a) { 1 -> "),
		"assignments":        "fun f() { " + fill("a = "),
		"modifiers":          fill("private "),
		"annotations":        fill("@A "),
		"annotations open":   fill("@A("),
		"labels":             fill("a@ "),
		"arrows":             "val a = { " + fill("a, "),
		"properties":         fill("val a "),
		"functions":          fill("fun a"),
		"functions of a":     "fun " + fill("a."),
		"objects":            "val a = " + fill("object : A("),
		"classes":            fill("class A : B, "),
		"imports":            fill("import a.b as c\n"),
		"constants":          fill("const val A = B\n"),
		"many constants": func() string {
			var out strings.Builder
			for i := 0; out.Len() < size; i++ {
				out.WriteString("const val A" + strings.Repeat("b", i%50) + "Z = \"$B/SHA-1\"\n")
			}
			return out.String()
		}(),
		"constants and functions": func() string {
			var out strings.Builder
			for i := range 1 << 10 {
				out.WriteString("const val A" + strconv.Itoa(i) + " = \"MD5\"\n")
			}
			return out.String() + fill("fun f(a: A) { val b = a }\n")
		}(),
		"comments":          fill("/* "),
		"raw":               "val a = \"\"\"" + fill("\"\" "),
		"signs":             fill("::"),
		"builders":          "val a = " + fill("KeyGenParameterSpec.Builder("),
		"more of them":      fill("val b = KeyGenParameterSpec.Builder(a).setKeySize(1024)\nb.setKeySize(2)\n"),
		"templates of keys": fill("KeyTemplates.get(\"AES256_GCM\") "),
		"a very long name": func() string {
			long := strings.Repeat("a", size/4)
			return "fun f() { " + long + ".let { " + strings.Repeat("it;", 5000) + " } }\n" +
				"fun g() { val " + long + " = when { " + strings.Repeat("a -> 1\n", 5000) + " } }\n" +
				"fun h() { " + long + ".enabledProtocols = when { " + strings.Repeat("a -> 1\n", 5000) + " } }\n" +
				"fun i() { " + long + ".apply { " + strings.Repeat("init();", 5000) + " } }\n"
		}(),
		"a long name":           "import a." + strings.Repeat("b", 190) + " as B\n" + fill("B.c\n"),
		"a long text":           "const val C = \"" + strings.Repeat("a", 250) + "\"\nval d = \"\"" + fill(" + C"),
		"many signs":            "val a = " + fill("$") + "\"a\"",
		"many calls":            "fun a() = 1\nfun b() { " + fill("a();") + " }",
		"else and if":           "val a = if (a) b" + fill(" else if (a) b"),
		"keys of it":            "fun f() { " + fill("x.apply a@{ this@b.init();"),
		"lists of names":        fill("val a = { b, c -> d }\n"),
		"properties of Android": fill("KeyProperties.KEY_ALGORITHM_RSA + "),
	} {
		t.Run(name, func(t *testing.T) {
			content := []byte(start + source)
			before := time.Now()
			ctx, stop := context.WithTimeout(context.Background(), timeFactor*20*time.Second)
			defer stop()
			java := kotlinAsJava(ctx, content, "A.kt")
			if len(java) > 8*len(content) {
				t.Errorf("%d bytes became %d", len(content), len(java))
			}
			scanFiles(t, map[string]string{"A.kt": string(content)}, Defaults())
			if ctx.Err() != nil {
				t.Errorf("it took %v", time.Since(before))
			}
		})
	}
}
