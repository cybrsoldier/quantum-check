// SPDX-License-Identifier: Apache-2.0

package fixes

import (
	"regexp"
	"slices"
	"strings"
	"testing"
)

// Every guide has the same parts in the same order, so people and programs
// find what they need.
func TestGuides(t *testing.T) {
	parts := []string{"# ", "**Needs:** ", "## Change", "## Test", "## Undo", "## Sources"}
	source := regexp.MustCompile(`(?m)^- \[[^\]]+\]\(https://[^)\s]+\)`)
	address := regexp.MustCompile(`\(https://[^)\s]+\)`) // A name in an address is no promise.
	for _, name := range Names() {
		text := Guide(name)
		if !strings.HasPrefix(text, "# ") || !strings.HasSuffix(text, "\n") || strings.Contains(text, "\r") {
			t.Errorf("%s: bad start or end", name)
		}
		last := -1
		for _, part := range parts {
			at := strings.Index("\n"+text, "\n"+part)
			if at <= last {
				t.Errorf("%s: %q is missing or out of order", name, part)
			}
			last = at
		}
		if strings.Count(text, "\n## ") != 4 {
			t.Errorf("%s has other parts", name)
		}
		if strings.Count(text, "```")%2 != 0 {
			t.Errorf("%s: a code block has no end", name)
		}
		_, sources, _ := strings.Cut(text, "## Sources")
		if len(source.FindAllString(sources, -1)) < 2 || !strings.Contains(sources, "Read on ") {
			t.Errorf("%s: give at least two sources and the day they were read", name)
		}
		for _, claim := range []string{"quantum safe", "quantum-safe", "quantum proof", "unbreakable", "compliant"} {
			if strings.Contains(strings.ToLower(address.ReplaceAllString(text, "")), claim) {
				t.Errorf("%s promises %q", name, claim)
			}
		}
		if Title(name) == "" || len(Title(name)) > 80 {
			t.Errorf("%s: title %q", name, Title(name))
		}
	}
}

func TestNames(t *testing.T) {
	want := []string{"apache", "c", "connections", "csharp", "go", "java", "kotlin", "nginx", "node", "old-ciphers", "old-hashes", "openssh", "p256", "php", "python", "ruby", "rust", "signatures", "small-keys", "swift"}
	if got := Names(); !slices.Equal(got, want) {
		t.Errorf("%q", got)
	}
	for _, name := range []string{"", "x", "../fixes", "nginx.md", `..\nginx`, "/nginx"} {
		if Guide(name) != "" || Title(name) != "" {
			t.Errorf("%q gives a guide", name)
		}
	}
}
