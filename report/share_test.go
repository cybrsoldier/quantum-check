// SPDX-License-Identifier: Apache-2.0

package report

import (
	"encoding/xml"
	"io"
	"regexp"
	"strings"
	"testing"

	"github.com/cybrsoldier/quantum-check/engine"
)

const hostile = `"><script>alert(1)</script><img src=x onerror=alert(1)>{{.Title}}]]>&lt;` + "\u202e"

func sharedRun() *engine.Run {
	run := engine.NewRun("code", "local source tree", "test")
	run.Coverage = engine.Coverage{Visited: 5, Selected: 3, Checked: 2, Excluded: 2}
	run.Add(engine.Observation{Source: "python_source", Algorithm: "RSA", Bits: 1024, Purpose: "key_generation", Locator: "a.py", Line: 2, Result: engine.AtRisk, Reason: "small"})
	run.Add(engine.Observation{Source: "go_source", Algorithm: "ECC", Purpose: "signature", Locator: "b.go", Line: 3, Result: engine.AtRisk, Reason: "curve"})
	run.Add(engine.Observation{Source: "go_source", Algorithm: "ECC", Purpose: "signature", Locator: "c.go", Line: 4, Result: engine.AtRisk, Reason: "curve"})
	run.Add(engine.Observation{Source: "go_source", Algorithm: "ML-KEM", Purpose: "key_establishment", Locator: "d.go", Result: engine.Unknown, Reason: engine.NewMethodReason})
	run.Add(engine.Observation{Source: "go_source", Algorithm: "RSA", Purpose: "signature", Locator: "tests/e.go", Context: "test", Result: engine.AtRisk, Reason: "curve"})
	run.Add(engine.Observation{Source: "go_source", Algorithm: "RSA", Purpose: "signature", Locator: "f.go", Kind: engine.Named, Result: engine.AtRisk, Reason: engine.NamedReason})
	return run
}

func TestShareCountsWhatCounts(t *testing.T) {
	run := sharedRun()
	data, err := HTML(run, true)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, want := range []string{
		"1 place uses a method that is weak already today, and 2 places use methods that a large quantum computer could break.",
		"b.go:3", "c.go:4", "1 finding is in tests", "1 method is only named", "2 of 3 selected files", "Made with", "https://cybrsoldier.com/quantum/",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the report does not have %q", want)
		}
	}
	if strings.Contains(text, "tests/e.go") || strings.Contains(text, "ZgotmplZ") {
		t.Error("a finding that does not count is in a part, or a value was not safe for its place")
	}
	for _, word := range []string{"quantum safe", "quantum-safe", "quantum proof", "score", "compliant", "certified"} {
		if strings.Contains(strings.ToLower(text), word) {
			t.Errorf("the report says %q", word)
		}
	}
	picture, err := Picture(run, true)
	if err != nil || !strings.Contains(string(picture), ">2</text>") || !strings.Contains(string(picture), "Quantum Check</text>") {
		t.Errorf("picture: %v\n%s", err, picture)
	}
	without, _ := HTML(run, false)
	picture, _ = Picture(run, false)
	if strings.Contains(string(without), "Made with") || strings.Contains(string(picture), "Quantum Check</text>") {
		t.Error("the credit is still there")
	}
}

func TestShareWithNothing(t *testing.T) {
	run := engine.NewRun("code", "local source tree", "test")
	run.Skip("source tree", "stopped")
	for _, make := range []func(*engine.Run, bool) ([]byte, error){HTML, Picture} {
		data, err := make(run, true)
		if err != nil || !strings.Contains(string(data), "Nothing at risk was found in what was checked.") ||
			!strings.Contains(string(data), "1 part could not be checked, so this report is not complete.") {
			t.Errorf("%v\n%s", err, data)
		}
	}
}

func TestShareForAWebsite(t *testing.T) {
	run := engine.NewRun("web", "example.com", "test")
	run.Profiles = []string{"hybrid-tls13"}
	run.Coverage = engine.Coverage{Visited: 1, Selected: 1, Checked: 1}
	run.TLS = []engine.TLSObservation{{Profile: "hybrid-tls13", Group: "X25519MLKEM768", Result: engine.Ready, Reason: "seen", PublicKey: "RSA",
		PublicKeyBits: 2048, Signature: "SHA256-RSA", NotAfter: "2030-01-02T00:00:00Z"}}
	data, err := HTML(run, true)
	if err != nil || !strings.Contains(string(data), "agreed on a key with a post quantum method") || !strings.Contains(string(data), "valid until 2030-01-02") {
		t.Fatalf("%v\n%s", err, data)
	}
	run.TLS[0].Group, run.TLS[0].Result = "X25519", engine.AtRisk
	if data, _ = HTML(run, true); !strings.Contains(string(data), "did not agree on a key with a post quantum method") {
		t.Errorf("%s", data)
	}
	if picture, err := Picture(run, true); err != nil || !strings.Contains(string(picture), "X25519") {
		t.Errorf("%v\n%s", err, picture)
	}
}

// Text from a checked project or a server must stay text.
func TestShareKeepsTextAsText(t *testing.T) {
	code := engine.NewRun("code", hostile, hostile)
	code.SourceRevision = hostile
	code.Limitations = []string{hostile}
	code.Skip(hostile, hostile)
	code.Add(engine.Observation{Source: hostile, Algorithm: hostile, Parameter: hostile, Package: hostile, Version: hostile, Purpose: hostile, Locator: hostile,
		Subject: hostile, NotAfter: hostile, Expiry: "soon", Result: engine.AtRisk, Reason: hostile, ReplaceWith: hostile, Fix: hostile})
	site := engine.NewRun("web", hostile, hostile)
	site.Profiles = []string{"x"}
	site.TLS = []engine.TLSObservation{{Profile: hostile, Group: hostile, Reason: hostile, PublicKey: hostile, Signature: hostile, NotAfter: hostile}}
	active := regexp.MustCompile(`(?i)<(script|img|iframe|object|embed|link|base|form)\b|\son[a-z]+\s*=\s*["'a-z][^<>]*>|javascript:`)
	loads := regexp.MustCompile(`(?i)<[^<>]*\s(?:src|srcset|data|poster)\s*=|url\(|@import`)
	for _, run := range []*engine.Run{code, site} {
		page, err := HTML(run, true)
		if err != nil || active.Match(page) {
			t.Errorf("the page holds markup from outside: %v %q", err, active.Find(page))
		}
		if found := loads.Find(page); found != nil {
			t.Errorf("the page loads something: %q", found)
		}
		picture, err := Picture(run, true)
		if err != nil || active.Match(picture) {
			t.Errorf("the picture holds markup from outside: %v", err)
		}
		for reader := xml.NewDecoder(strings.NewReader(string(picture))); ; {
			if _, err := reader.Token(); err == io.EOF {
				break
			} else if err != nil {
				t.Fatalf("the picture is not XML: %v", err)
			}
		}
	}
}
