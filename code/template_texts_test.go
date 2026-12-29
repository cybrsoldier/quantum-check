// SPDX-License-Identifier: Apache-2.0

package code

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"
)

// What stands after a text with code in it is found, whatever that code is.
func TestCodeAfterTextsInScripts(t *testing.T) {
	const after = "\nexport const tag = (a) => createHash('md5').update(a).digest('hex');\nexport const other = `x`;\n"
	for name, text := range map[string]string{
		"a value that is not empty":     "const a = (size) => `${(size! / 1024).toFixed(1)} of ${total! / 2}`;",
		"a counter":                     "const a = () => `${done++ / total} and ${left-- / total}`;",
		"a counter first":               "const a = () => `${++done / total}`;",
		"the opposite of a match":       "const a = (b) => `${!/[`'}]/.test(b)}`;",
		"a match after a word":          "const a = (b) => `${b.filter((c) => { return /[\"'`}]/.test(c) }).length}`;",
		"elements":                      "const a = () => `<!DOCTYPE html>${render(<Html>{b}</Html>)}`;",
		"an apostrophe in an element":   "const a = () => `${render(<b>don't</b>)} items`;",
		"an address in an element":      "const a = () => `${render(<b>https://example.com</b>)} items`;",
		"quotes of a shell":             "const quote = (word) => `'${word.replace(/'/g, `'\\\\''`)}'`;\nconst run = (b) => `cd ${quote(b)}`;",
		"a backtick in a match":         "const a = (b) => `${b.replace(/`/g, '')} one`;\nconst c = (b) => `${b.replace(/`/g, '')} two`;",
		"a backtick in a string":        "const a = (b) => `${b.split(\"`\").join('')} one`;",
		"a quote in a comment":          "const a = (b) => `${b ? 1 : /* it's `odd` */ 2} items`;",
		"a division after a text":       "const a = (b) => size! / 2; const c = b++ / 2;",
		"a text without an end in code": "const a = (b) => `${c(`${d}`)}`;",
	} {
		content := "import { createHash } from 'node:crypto';\n" + text + after
		line := strings.Count(content, "\n") - 1
		for _, file := range []string{"a.ts", "a.tsx"} {
			if got := shownIn(t, map[string]string{file: content}); len(got) != 1 || !strings.HasPrefix(got[0], file+":"+string(rune('0'+line))+" MD5") {
				t.Errorf("%s in %s: %q", name, file, got)
			}
		}
	}
}

// A call in a text and one after it are both found, also with a quote that is
// no string in front of them.
func TestCallsInTextsAfterQuotes(t *testing.T) {
	got := shownIn(t, map[string]string{"a.ts": "import { createHash } from 'node:crypto';\n" +
		"const quote = (word: string) => `'${word.replace(/'/g, `'\\''`)}'`;\n" +
		"const tag = (a: string) => `h1:${createHash('sha1').update(`${a}:1`).digest('hex')}`;\n" +
		"const one = (a: string) => `${createHash('md5').update(a.replace(/[`')]/g, '')).digest('hex')}`;\n" +
		"const run = (a: string) => `cd ${quote(a)}`;\nconst last = (a: string) => createHash('md5').update(a);\n"})
	if want := []string{"a.ts:3 SHA-1 unknown unknown", "a.ts:4 MD5 unknown unknown", "a.ts:6 MD5 unknown unknown"}; !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestLongLinesOfTexts(t *testing.T) {
	for _, part := range []string{"${=/[}", "`${=/[}`", "`${'}`", "`${a(`", "`${\"'/`", "`${a(b)}`", "\\'"} {
		ctx, stop := context.WithTimeout(t.Context(), timeFactor*20*time.Second)
		text := []byte("import { createHash } from 'node:crypto'; `" + strings.Repeat(part, 1<<19/len(part)))
		boundedSource(ctx, "typescript")(text, 100)
		if ctx.Err() != nil {
			t.Errorf("a line of %q takes too long", part)
		}
		stop()
	}
}
