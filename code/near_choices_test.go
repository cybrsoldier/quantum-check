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
	near := choices.only(func(line int) bool { return line >= 4 && line <= 5 })
	if got := lines(near.sites); !slices.Contains(got, 5) || slices.Contains(got, 7) || !slices.ContainsFunc(got, func(line int) bool { return line < 4 }) {
		t.Errorf("near: %v", got)
	}
	if got := choices.only(nil); len(got.sites) != all || len(choices.sites) != all {
		t.Errorf("all: %d and %d, want %d", len(got.sites), len(choices.sites), all)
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
