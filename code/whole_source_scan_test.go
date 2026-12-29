// SPDX-License-Identifier: Apache-2.0

package code

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cybrsoldier/quantum-check/engine"
)

func TestWholeScanOrdinaryLargeSource(t *testing.T) {
	// One normal construct per file, with a large block of plain editorial
	// text. The JSX samples enter element masking independently of the regex.
	const textBytes = 1600000
	const phrase = "Synthetic inventory notes for the lab. "
	words := strings.Repeat(phrase, textBytes/len(phrase)+1)[:textBytes]
	for _, sample := range []struct {
		file, first, last string
	}{
		{"sample.ts", "const sample = /inventory/i; /* ", " */\ncrypto.createHash('sha256');\n"},
		{"sample.tsx", "const example: JSX.Element = <article><p>", "</p></article>;\ncrypto.createHash('sha256');\n"},
		{"sample.jsx", "const example = <section aria-label=\"Inventory\"><p>", "</p></section>;\ncrypto.createHash('sha256');\n"},
		{"Sample.java", "class Sample { String description = \"\"\"\n", "\n\"\"\"; Object digest() throws Exception { return MessageDigest.getInstance(\"SHA-256\"); }}\n"},
	} {
		t.Run(sample.file, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, sample.file), []byte(sample.first+words+sample.last), 0o600); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), timeFactor*5*time.Second)
			defer cancel()
			run := engine.NewRun("code", "fixture", "whole-source")
			if err := Scan(ctx, dir, Defaults(), run); err != nil {
				t.Fatal(err)
			}
			if ctx.Err() != nil || run.Coverage.Checked != 1 || len(run.Coverage.Skipped) != 0 ||
				len(run.Observations) != 1 || run.Observations[0].Algorithm != "SHA-256" {
				t.Fatalf("unexpected whole-file scan coverage: %+v", run.Coverage)
			}
		})
	}
}
