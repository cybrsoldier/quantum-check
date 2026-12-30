// SPDX-License-Identifier: Apache-2.0

package code

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/cybrsoldier/quantum-check/engine"
)

type lexerPollContext struct {
	context.Context
	lock      sync.Mutex // Several helpers can ask at the same time.
	remaining int
}

func (c *lexerPollContext) Err() error {
	c.lock.Lock()
	defer c.lock.Unlock()
	if c.remaining == 0 {
		return context.Canceled
	}
	c.remaining--
	return nil
}

// Count cooperative checks so machine speed does not affect this fixture.
func TestSourceDeadlineReportsPartialCoverage(t *testing.T) {
	for _, fixture := range []struct{ file, line string }{
		{"sample.ts", "const sample: number = 2;\n"},
		{"sample.tsx", "const sample = <span>example</span>;\n"},
		{"sample.jsx", "const sample = <span>example</span>;\n"},
		{"Sample.java", "final String sample = \"example\";\n"},
		{"sample.py", "sample = 'example'\n"},
		{"nginx.conf", "ssl_protocols TLSv1.3;\n"},
		{"requirements.txt", "demo==1.2.3\n"},
	} {
		t.Run(fixture.file, func(t *testing.T) {
			folder := t.TempDir()
			if err := os.WriteFile(filepath.Join(folder, fixture.file), []byte(strings.Repeat(fixture.line, 10000)), 0o600); err != nil {
				t.Fatal(err)
			}
			ctx := &lexerPollContext{Context: context.Background(), remaining: 48}
			run := engine.NewRun("code", "fixture", "test")
			options := Defaults()
			options.MaxFindings = 20000
			if err := Scan(ctx, folder, options, run); err != nil {
				t.Fatal(err)
			}
			for _, gap := range run.Coverage.Skipped {
				if run.Coverage.Checked == 0 && strings.Contains(gap.Reason, "deadline reached") {
					return
				}
			}
			t.Fatalf("cancellation inside parser was not reported: checked=%d, gaps=%v", run.Coverage.Checked, run.Coverage.Skipped)
		})
	}
}
