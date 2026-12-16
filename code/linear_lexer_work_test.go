// SPDX-License-Identifier: Apache-2.0

package code

import (
	"context"
	"strings"
	"testing"
)

func TestLexerStopsAtTheTokenBoundary(t *testing.T) {
	ctx := context.Background()
	// One ordinary expression followed by harmless whitespace.
	const regexp = "/sample/i"
	script := []byte(regexp + ";" + strings.Repeat(" ", 8000))
	for _, extension := range []string{".ts", ".tsx"} {
		t.Run(extension, func(t *testing.T) {
			work := parseWork{ctx: ctx}
			if end := regexpEnd(&work, script, 0); end != len(regexp) || work.steps > 32 {
				t.Fatalf("regular expression end = %d, inspected %d bytes", end, work.steps)
			}
		})
	}
	t.Run(".java", func(t *testing.T) {
		work := parseWork{ctx: ctx}
		tail := []byte("nextToken" + strings.Repeat(" ", 8000))
		if javaTextBlock(&work, tail) || work.steps > 4 {
			t.Fatalf("text block decision read beyond the first disqualifying byte, work = %d", work.steps)
		}
	})
}
