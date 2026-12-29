// SPDX-License-Identifier: Apache-2.0

package code

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// A value for one function has nothing to do with the choices of another one.
func TestChoicesThatAreNear(t *testing.T) {
	const source = "import hashlib\nNAME = 'sha1' if OLD else 'sha256'\nhashlib.new(NAME)\ndef f(old):\n    hashlib.new('md5' if old else 'sha512')\ndef g(old):\n    hashlib.new('sha384' if old else 'sha224')\n"
	choices := readChoices(context.Background(), []byte(source), "python", Defaults().choiceBounds())
	if choices == nil {
		t.Fatal("there are no choices")
	}
	all := len(choices.sites)
	lines := func(list []choiceSite) (lines []int) {
		for _, site := range list {
			lines = append(lines, 1+strings.Count(source[:site.start], "\n"))
		}
		return slices.Compact(lines)
	}
	near := choices.only(nearFunction{inside: func(line int) bool { return line >= 4 && line <= 5 }})
	if got := lines(near.sites); !slices.Contains(got, 5) || slices.Contains(got, 7) || !slices.ContainsFunc(got, func(line int) bool { return line < 4 }) {
		t.Errorf("near: %v", got)
	}
	if got := choices.only(nearFunction{}); len(got.sites) != all || len(choices.sites) != all {
		t.Errorf("all: %d and %d, want %d", len(got.sites), len(choices.sites), all)
	}
}

// In a packed script all functions are in one line. The curly brackets before a
// place say which one it belongs to, also when the text before it has changed.
func TestChoicesThatAreNearInOneLine(t *testing.T) {
	const source = "const c=require('crypto');function f(on){return c.createHash(on?'md5':'sha512')}function g(on){return c.createHash(on?'sha384':'sha224')}"
	all := curlyIn([]byte(source))
	near := nearFunction{func(line int) bool { return line == 1 }, [][2]int{{curlyIn([]byte(source[:strings.Index(source, "function g")])), all}}, all}
	for name, one := range map[string]struct {
		source string
		want   int
	}{
		"as it is":              {source, 1},
		"a longer value before": {strings.Replace(source, "'crypto'", "'node:crypto'", 1), 1},
		"another bracket":       {strings.Replace(source, "'crypto')", "'crypto',{})", 1), 2},
	} {
		choices := readChoices(context.Background(), []byte(one.source), "javascript", Defaults().choiceBounds())
		if choices == nil || len(choices.sites) != 2 {
			t.Fatalf("%s: %v", name, choices)
		}
		if got := choices.only(near).sites; len(got) != one.want || !strings.Contains(one.source[got[len(got)-1].start:], "sha384") {
			t.Errorf("%s: %d places, want %d", name, len(got), one.want)
		}
	}
}

// In a packed script the choices of each function stay when it gets a value.
func TestGivenValuesInOneLine(t *testing.T) {
	const source = "const c=require('crypto');function one(name,data){return c.createHash(name).update(data)}function two(old,data){return c.createHash(old?'md5':'sha512').update(data)}" +
		"function three(name,old,data){c.createHash(old?'sha384':'sha224').update(data);return c.createHash(name).update(data)}one('sha1','');two(true,'');three('sha256',false,'');"
	got := shownIn(t, map[string]string{"a.js": source})
	for _, want := range []string{"MD5", "SHA-512", "SHA-384", "SHA-224"} {
		if !slices.ContainsFunc(got, func(line string) bool { return strings.HasPrefix(line, "a.js:1 "+want+" ") }) {
			t.Errorf("%s is not there: %q", want, got)
		}
	}
}

// Each function keeps its own choices when another file gives it a value.
func TestChoicesAndGivenValues(t *testing.T) {
	const helper = "import hashlib\n\ndef one(name, data):\n    return hashlib.new(name, data)\n\ndef two(old, data):\n    return hashlib.new('md5' if old else 'sha512', data)\n\n" +
		"def three(name, old, data):\n    hashlib.new('sha384' if old else 'sha224', data)\n    return hashlib.new(name, data)\n"
	got := shownIn(t, map[string]string{
		"helper.py": helper,
		"main.py":   "from helper import one, two, three\none('sha1', b'')\ntwo(True, b'')\nthree('sha256', False, b'')\n",
	})
	for _, want := range []string{"helper.py:4 SHA-1", "helper.py:7 MD5", "helper.py:7 SHA-512", "helper.py:10 SHA-384", "helper.py:10 SHA-224", "helper.py:11 SHA-256"} {
		if !slices.ContainsFunc(got, func(line string) bool { return strings.HasPrefix(line, want+" ") }) {
			t.Errorf("%s is not there: %q", want, got)
		}
	}
	if len(got) != 6 {
		t.Errorf("got %q", got)
	}
}

// Many functions with a choice of their own, and two values for each.
func TestManyFunctionsWithChoices(t *testing.T) {
	var helper, main strings.Builder
	helper.WriteString("import hashlib\n")
	main.WriteString("import helper\n")
	const functions = 60
	for i := range functions {
		fmt.Fprintf(&helper, "def f%d(name, old, data):\n    hashlib.new('sha384' if old else 'sha224', data)\n    return hashlib.new(name, data)\n", i)
		fmt.Fprintf(&main, "helper.f%d('sha1', True, b'')\nhelper.f%d('sha256', True, b'')\n", i, i)
	}
	got := shownIn(t, map[string]string{"helper.py": helper.String(), "main.py": main.String()})
	for i := range functions {
		for _, want := range []string{fmt.Sprintf("helper.py:%d SHA-384", 3*i+3), fmt.Sprintf("helper.py:%d SHA-224", 3*i+3), fmt.Sprintf("helper.py:%d SHA-1", 3*i+4), fmt.Sprintf("helper.py:%d SHA-256", 3*i+4)} {
			if !slices.ContainsFunc(got, func(line string) bool { return strings.HasPrefix(line, want+" ") }) {
				t.Fatalf("%s is not there", want)
			}
		}
	}
}
