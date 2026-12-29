// SPDX-License-Identifier: Apache-2.0

package code

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cybrsoldier/quantum-check/engine"
)

// The values of a place are kept for the next call that leads to it. They are
// the same, whichever of the calls comes first, also when functions call each
// other.
func TestKeptValuesOfAPlace(t *testing.T) {
	one := "static void one(int n) {\n\tEVP_get_digestbyname(names[n]);\n\tif (n) two(n);\n}\n"
	two := "static void two(int n) {\n\tone(n);\n\tEVP_get_digestbyname(names[n]);\n}\n"
	const head = "#include <openssl/evp.h>\nstatic const char *names[] = {\"MD5\", \"SHA256\", \"SHA1\"};\nstatic void two(int n);\nstatic void one(int n);\n"
	methods := func(source string) (out []string) {
		for _, line := range shownIn(t, map[string]string{"a.c": source}) {
			_, method, _ := strings.Cut(line, " ")
			out = append(out, method)
		}
		slices.Sort(out)
		return out
	}
	first := methods(head + one + two + "void a(void) {\n\tone(0);\n\ttwo(2);\n}\n")
	if len(first) < 4 || !strings.Contains(strings.Join(first, "\n"), "MD5") || !strings.Contains(strings.Join(first, "\n"), "SHA-1") {
		t.Errorf("got %q", first)
	}
	if other := methods(head + two + one + "void a(void) {\n\ttwo(2);\n\tone(0);\n}\n"); !slices.Equal(first, other) {
		t.Errorf("got %q, and %q in another order", first, other)
	}
}

// Words that name no method show nothing in a call, so one of them stands for
// all. The methods beside them are still tried, each one.
func TestWordsThatNameNoMethod(t *testing.T) {
	const source = "import hashlib\nNAMES = {%s}\ndef f(kind, data):\n    return %s(NAMES[kind], data)\n"
	const words = "'a': 'left', 'b': 'right', 'c': 'md5', 'd': 'below', 'e': 'sha1'"
	for _, want := range []struct {
		names, call string
		readings    int
		found       string
	}{
		{"'a': 'left', 'b': 'right', 'c': 'above', 'd': 'below'", "make_key", 0, ""},
		{words, "make_key", 3, ""},
		{words, "hashlib.new", 5, "MD5 SHA-1"}, // Without a method, the call is shown as an open one, so each word says something.
	} {
		names := want.names + want.call
		content := fmt.Appendf(nil, source, want.names, want.call)
		choices := readChoices(t.Context(), content, "python", Defaults().choiceBounds())
		if choices == nil {
			if want.readings != 0 {
				t.Errorf("%s: no place", names)
			}
			continue
		}
		readings := 0
		again := func(content []byte) []engine.Observation {
			readings++
			found, _, _ := boundedSource(t.Context(), "python")(content, 100)
			return found
		}
		out := choices.read(again(content), false, again)
		var found []string
		for _, item := range out.added {
			if item.Algorithm != "" {
				found = append(found, item.Algorithm)
			}
		}
		slices.Sort(found)
		if got := strings.Join(found, " "); got != want.found || readings-1 != want.readings {
			t.Errorf("%s: got %q with %d readings, want %q with %d", names, got, readings-1, want.found, want.readings)
		}
	}
	for text, want := range map[string]bool{
		"left": true, "none of them": true, "md5": false, "P-256": false, "RSA": false, "secret_v2": false, "${name}": false,
	} {
		choices := readChoices(t.Context(), fmt.Appendf(nil, source, "'a': 'sha1', 'b': '"+text+"'", "hashlib.new"), "python", Defaults().choiceBounds())
		if choices == nil || len(choices.sites) != 1 || len(choices.sites[0].values) != 2 {
			t.Errorf("%s: the place is not there", text)
		} else if got := choices.sites[0].values; got[0].dull || got[1].dull != want {
			t.Errorf("%s: got %t", text, got[1].dull)
		}
	}
}

// A list of messages has thousands of entries, and packed code asks for them
// thousands of times. It is read once, and the last of two entries with the
// same name counts.
func TestLargeTableOfEntries(t *testing.T) {
	var source strings.Builder
	source.WriteString("const c = require('crypto');\nconst TEXTS = {\n")
	for i := range 20_000 {
		fmt.Fprintf(&source, "\tm%d: %d,\n", i, i)
	}
	source.WriteString("\told: 'sha256',\n\told: 'md5',\n\tother: 'sha1',\n};\n")
	for i := range 3000 {
		fmt.Fprintf(&source, "show(TEXTS.m%d);\n", i*6)
	}
	source.WriteString("function f(on) {\n\treturn c.createHash(on ? TEXTS.old : TEXTS.other);\n}\n")
	start := time.Now()
	choices := readChoices(t.Context(), []byte(source.String()), "javascript", Defaults().choiceBounds())
	if took := time.Since(start); took > timeFactor*20*time.Second {
		t.Errorf("it took %s", took)
	}
	if choices == nil || choices.gap != noGap {
		t.Fatal("the search did not get to the end")
	}
	last := choices.sites[len(choices.sites)-1]
	if got := strings.Join(last.known(), " "); got != "'md5' 'sha1'" {
		t.Errorf("got %s", got)
	}
}

// The search has room for a file with some megabytes, also when a check takes
// only small files.
func TestStepsOfTheSearch(t *testing.T) {
	for size, want := range map[int64]int{1000: 500, 1 << 20: 1 << 19, 8 << 20: 4 << 20, 32 << 20: 4 << 20, 128 << 20: 16 << 20} {
		options := Defaults()
		options.MaxFileBytes = size
		if got := options.choiceBounds().steps; got != want {
			t.Errorf("%d bytes: %d steps, want %d", size, got, want)
		}
	}
}
