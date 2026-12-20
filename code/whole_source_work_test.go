// SPDX-License-Identifier: Apache-2.0

package code

import (
	"cmp"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cybrsoldier/quantum-check/engine"
)

func TestWholeSourceScanWorkBound(t *testing.T) {
	const large = 1_600_000
	const maxUnitsPerByte = 9 // One unit per file byte, plus the existing eight-unit processing bound.
	const fixedUnits = 32
	const scriptPrefix = "import * as crypto from 'node:crypto'; "
	const scriptSuffix = " crypto.createHash('sha256');"
	const javaSuffix = " static Object digest() throws Exception { return MessageDigest.getInstance(\"SHA-256\"); } }"
	const paragraph = "        The synthetic inventory digest is still awaiting review.\n"
	javaDocumentation := strings.Repeat(paragraph, 30)
	for _, tc := range []struct {
		file, prefix, suffix string
		part                 func(int) string
		regexp, jsx, java    bool
		multiline            bool
		algorithm            string // Of the one call, SHA-256 when it is empty.
	}{
		{
			file: "Sample.ts", prefix: scriptPrefix, suffix: scriptSuffix,
			part:   func(int) string { return "{ const valid: boolean = /^[a-z ]+$/i.test('inventory sample'); } " },
			regexp: true,
		},
		{
			file: "Sample.tsx", prefix: scriptPrefix, suffix: scriptSuffix,
			part: func(int) string {
				return "{ const valid: boolean = /^[a-z ]+$/i.test('inventory'); " +
					"<article aria-label='Inventory'><p>crypto.createHash('md5')</p></article>; } "
			},
			regexp: true, jsx: true,
		},
		{
			file: "Sample.jsx", prefix: scriptPrefix, suffix: scriptSuffix,
			part: func(int) string {
				return "{ const short = /inv(?:entory)?/.test('inventory'); " +
					"<section aria-label='Preview'><span>crypto.createHash('sha1')</span></section>; } "
			},
			regexp: true, jsx: true,
		},
		{
			file: "Sample.java", prefix: "import java.security.MessageDigest; class Sample { ",
			suffix: javaSuffix,
			part: func(index int) string {
				return fmt.Sprintf("static String label%05d(boolean signed) { String word = \"inventory sample\"; "+
					"return signed ? word + \" signed\" : word + \" pending\"; } ", index)
			},
			java: true,
		},
		{
			file: "TextBlocks.java", prefix: "import java.security.MessageDigest; class TextBlocks { ",
			suffix: javaSuffix,
			part: func(index int) string {
				return fmt.Sprintf("static String label%05d() { return \"\"\"\n%s"+
					"        Example: MessageDigest.getInstance(\"MD5\")\n        \"\"\"; }\n", index, javaDocumentation)
			},
			java: true, multiline: true,
		},
		{
			file: "sample.cc", prefix: "#include <openssl/evp.h>\n", suffix: " auto digest = EVP_sha1(); ",
			part: func(index int) string {
				return fmt.Sprintf("#define LABEL%05d \"inventory\"\nstatic int label%05d(bool ready) { const char *word = \"inventory sample\"; // pending\n"+
					"  return ready ? 1'000 : strlen(R\"(signed)\"); /* done */ }\n", index, index)
			},
			multiline: true, algorithm: "SHA-1",
		},
		{
			file: "sample.php", prefix: "<?php\n", suffix: " $digest = sha1($text); ",
			part: func(index int) string {
				return fmt.Sprintf("function label%05d($ready) { $word = \"inventory sample\"; # pending\n"+
					"  return $ready ? <<<TEXT\n  inventory\n  TEXT : 'signed'; /* done */ }\n?><p>It's inventory</p><?php\n", index)
			},
			multiline: true, algorithm: "SHA-1",
		},
	} {
		t.Run(tc.file, func(t *testing.T) {
			var smallUnits uint
			algorithm := cmp.Or(tc.algorithm, "SHA-256")
			for _, size := range []int{large / 2, large} {
				source := sizedSourceFixture(size, tc.prefix, tc.part, tc.suffix)
				if len(source) != size || strings.ContainsAny(source, "\r\n") != tc.multiline {
					t.Fatalf("unexpected line structure or size for the %d-byte fixture", size)
				}
				dir := t.TempDir()
				if err := os.WriteFile(filepath.Join(dir, tc.file), []byte(source), 0o600); err != nil {
					t.Fatal(err)
				}
				var measured sourceScanWork
				ctx := context.WithValue(context.Background(), sourceScanWorkKey{}, &measured)
				run := engine.NewRun("code", "fixture", "whole-source-work")
				if err := Scan(ctx, dir, Defaults(), run); err != nil {
					t.Fatal(err)
				}
				// The real cue is in the suffix, after any literal example.
				line := strings.Count(source[:len(source)-len(tc.suffix)], "\n") + 1
				if run.Coverage.Checked != 1 || len(run.Coverage.Skipped) != 0 ||
					len(run.Observations) != 1 || run.Observations[0].Algorithm != algorithm ||
					run.Observations[0].Line != line {
					t.Fatalf("unexpected scan result: coverage=%+v observations=%+v", run.Coverage, run.Observations)
				}
				minHits := uint(size / 300)
				minJavaHits := minHits
				if tc.multiline {
					minJavaHits = uint(size / 4096)
				}
				if tc.regexp && measured.regexpLiterals < minHits || !tc.regexp && measured.regexpLiterals != 0 ||
					tc.jsx && measured.jsxElements < minHits || !tc.jsx && measured.jsxElements != 0 ||
					tc.java && measured.javaStrings < minJavaHits || !tc.java && measured.javaStrings != 0 ||
					tc.java && tc.multiline && measured.javaTextBlocks < minJavaHits || !(tc.java && tc.multiline) && measured.javaTextBlocks != 0 {
					t.Fatalf("wrong parser paths for %s: %+v", tc.file, measured)
				}
				if measured.traversal == 0 || measured.fileBytes != uint(size) || measured.buffers != 2*uint(size) || measured.lexer == 0 ||
					measured.searches < uint(size) || measured.lines != uint(size) || measured.findings != 1 {
					t.Fatalf("missing work from a scan phase: %+v", measured)
				}
				total := measured.total()
				t.Logf("%d bytes, %d work units (%+v)", size, total, measured)
				if limit := uint(maxUnitsPerByte*size + fixedUnits); total > limit {
					t.Fatalf("whole scan used %d work units, more than the %d-unit bound", total, limit)
				}
				if size == large/2 {
					smallUnits = total
				} else if total > 2*smallUnits+1024 {
					t.Fatalf("doubling the fixture increased work from %d to %d units", smallUnits, total)
				}
			}
		})
	}
}

func sizedSourceFixture(size int, prefix string, part func(int) string, suffix string) string {
	var content strings.Builder
	content.Grow(size)
	content.WriteString(prefix)
	for index := 0; ; index++ {
		next := part(index)
		if content.Len()+len(next)+len(suffix) > size {
			break
		}
		content.WriteString(next)
	}
	content.WriteString(strings.Repeat(" ", size-content.Len()-len(suffix)))
	content.WriteString(suffix)
	return content.String()
}
