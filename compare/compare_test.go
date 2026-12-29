// SPDX-License-Identifier: Apache-2.0

package compare

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/cybrsoldier/quantum-check/cbom"
	"github.com/cybrsoldier/quantum-check/engine"
)

func runWith(items ...engine.Observation) *engine.Run {
	run := engine.NewRun("code", "local source tree", "test")
	run.Coverage.Checked, run.Coverage.Selected = 1, 1
	for _, item := range items {
		run.Add(item)
	}
	return run
}

func rsa(place string, line, bits int, key string) engine.Observation {
	return engine.Observation{Source: "python_source", Kind: "INFERRED", Algorithm: "RSA", Bits: bits, Purpose: "key_generation",
		Locator: place, Line: line, Result: engine.AtRisk, Reason: "x", MatchKey: key}
}

func report(t *testing.T, run *engine.Run) *Side {
	t.Helper()
	data, err := json.Marshal(run)
	if err != nil {
		t.Fatal(err)
	}
	side, err := Read(data)
	if err != nil {
		t.Fatal(err)
	}
	return side
}

func inventory(t *testing.T, run *engine.Run) *Side {
	t.Helper()
	data, err := cbom.Build(run)
	if err != nil {
		t.Fatal(err)
	}
	side, err := Read(data)
	if err != nil {
		t.Fatal(err)
	}
	return side
}

func expect(t *testing.T, result *Result, added, changed, gone, same, risks int) {
	t.Helper()
	if len(result.Added) != added || len(result.Changed) != changed || len(result.Gone) != gone || result.Same != same || result.NewRisks != risks {
		t.Errorf("new %d, changed %d, gone %d, same %d, risks %d\n%+v", len(result.Added), len(result.Changed), len(result.Gone), result.Same, result.NewRisks, result)
	}
}

func TestCompare(t *testing.T) {
	old := runWith(rsa("a.py", 1, 2048, "1"), rsa("b.py", 5, 2048, "2"), rsa("c.py", 7, 2048, "3"))
	// The first moved, the second has a larger key, the third is gone and one is new.
	fresh := runWith(rsa("a.py", 9, 2048, "1"), rsa("b.py", 5, 3072, "2x"), rsa("d.py", 1, 2048, "4"))
	for name, read := range map[string]func(*testing.T, *engine.Run) *Side{"report": report, "inventory": inventory} {
		t.Run(name, func(t *testing.T) {
			result := Compare(read(t, old), read(t, fresh))
			expect(t, result, 1, 1, 1, 1, 1)
			if what := strings.Join(result.Changed[0].What, ""); what != "key size: 2048 bits to 3072 bits" {
				t.Errorf("changed: %q", what)
			}
			var text strings.Builder
			if err := result.Write(&text); err != nil || !strings.Contains(text.String(), "d.py:1 · RSA 2048 bits · key_generation · at_risk") {
				t.Errorf("%v\n%s", err, text.String())
			}
		})
	}
	expect(t, Compare(report(t, old), inventory(t, old)), 0, 0, 0, 3, 0) // One of each kind.
	expect(t, Compare(report(t, old), report(t, old)), 0, 0, 0, 3, 0)
	expect(t, Compare(report(t, runWith()), report(t, old)), 3, 0, 0, 0, 3)
}

func TestCompareHiddenAndUnread(t *testing.T) {
	hidden := rsa(engine.Locator("src/a.py", false), 1, 2048, "")
	expect(t, Compare(inventory(t, runWith(hidden)), inventory(t, runWith(rsa("src/a.py", 1, 2048, "")))), 0, 0, 0, 1, 0)

	old, fresh := runWith(rsa("a.py", 1, 2048, "1")), runWith()
	fresh.Skip("a.py", "file could not be opened")
	result := Compare(report(t, old), report(t, fresh))
	expect(t, result, 0, 0, 0, 0, 0)
	if !strings.Contains(strings.Join(result.Notes, " "), "not listed as gone") {
		t.Errorf("notes: %q", result.Notes)
	}
	fresh = runWith()
	fresh.ListedOnly, fresh.Listed = true, []string{"b.py"}
	expect(t, Compare(report(t, old), report(t, fresh)), 0, 0, 0, 0, 0)
}

func TestCompareWhatCounts(t *testing.T) {
	ignored := rsa("a.py", 1, 2048, "1")
	ignored.Ignored = true
	test := rsa("tests/b.py", 1, 2048, "2")
	test.Context = "test"
	expect(t, Compare(report(t, runWith()), report(t, runWith(ignored, test))), 2, 0, 0, 0, 0)
	// A mark that went away makes an old finding count.
	expect(t, Compare(report(t, runWith(ignored)), report(t, runWith(rsa("a.py", 1, 2048, "1")))), 0, 1, 0, 0, 1)
	// Another purpose alone, from a newer tool, is no change.
	other := rsa("a.py", 1, 2048, "1")
	other.Purpose = engine.KeyLoading
	fresh := runWith(other)
	fresh.Rules = "later"
	result := Compare(report(t, runWith(rsa("a.py", 1, 2048, "1"))), report(t, fresh))
	expect(t, result, 0, 0, 0, 1, 0)
	if notes := strings.Join(result.Notes, " "); !strings.Contains(notes, "another purpose") || !strings.Contains(notes, "A newer version finds more") {
		t.Errorf("notes: %q", notes)
	}
}

// An older version has one finding for a function, and this one has one for each
// size that its callers give.
func TestCompareWithTheValuesOfCallers(t *testing.T) {
	called := func(bits int, key string) engine.Observation {
		item := rsa("keys.py", 3, bits, key)
		item.LineKey, item.Callers = "line", []engine.Caller{{Locator: "app.py", Line: 2}}
		return item
	}
	old, fresh := runWith(rsa("keys.py", 3, 0, "line")), runWith(called(1024, "a"), called(4096, "b"), rsa("other.py", 3, 1024, "c"))
	old.Rules = "earlier"
	expect(t, Compare(report(t, old), report(t, fresh)), 1, 2, 0, 0, 1)
	// The same version sees that there is one more size.
	old.Rules = fresh.Rules
	expect(t, Compare(report(t, old), report(t, fresh)), 2, 1, 0, 0, 2)
}

func TestCompareWebsites(t *testing.T) {
	site := func(group, result, until string) *engine.Run {
		run := engine.NewRun("web", "example.com", "test")
		run.Coverage.Checked, run.Coverage.Selected = 1, 1
		run.Add(engine.Observation{Source: "tls", Kind: "OBSERVED", Purpose: "key_establishment", Algorithm: group, Locator: "hybrid-tls13", Result: result})
		run.TLS = []engine.TLSObservation{{Profile: "hybrid-tls13", PeerStatus: "verified", Group: group, Version: "TLS 1.3", PublicKey: "RSA", PublicKeyBits: 2048,
			Signature: "SHA256-RSA", Fingerprint: strings.Repeat("ab", 32), NotBefore: "2026-01-01T00:00:00Z", NotAfter: until}}
		return run
	}
	old := site("X25519", engine.AtRisk, "2027-01-01T00:00:00Z")
	fresh := site("X25519MLKEM768", engine.Ready, "2028-01-01T00:00:00Z")
	expect(t, Compare(report(t, old), report(t, fresh)), 0, 2, 0, 0, 0)
	expect(t, Compare(inventory(t, old), inventory(t, fresh)), 0, 2, 0, 0, 0)
	expect(t, Compare(report(t, old), inventory(t, old)), 0, 0, 0, 2, 0)
	expect(t, Compare(report(t, fresh), report(t, old)), 0, 2, 0, 0, 1)
}

// What a team wants to see after its provider has changed.
func TestCompareLoginSystems(t *testing.T) {
	system := func(items ...engine.Observation) *engine.Run {
		run := engine.NewRun("login-system", "https://login.example.com", "test")
		run.Coverage.Checked, run.Coverage.Selected = 2, 2
		for _, item := range items {
			item.Source, item.Kind, item.Purpose, item.Locator = "login_system", "OBSERVED", "signature", run.Target
			run.Add(item)
		}
		return run
	}
	older := engine.Observation{Algorithm: "RSA", Bits: 2048, Result: engine.AtRisk, Reason: "x", OfferedNames: []string{"RS256"}}
	added := engine.Observation{Algorithm: "ML-DSA", Parameter: "65", Result: engine.Ready, Reason: "x", OfferedNames: []string{"ML-DSA-65"}}
	old, both, fresh := system(older), system(older, added), system(added)
	for name, side := range map[string]func(*testing.T, *engine.Run) *Side{"report": report, "inventory": inventory} {
		t.Run(name, func(t *testing.T) {
			expect(t, Compare(side(t, old), side(t, both)), 1, 0, 0, 1, 0)
			expect(t, Compare(side(t, both), side(t, fresh)), 0, 0, 1, 1, 0)
			expect(t, Compare(side(t, fresh), side(t, both)), 1, 0, 0, 1, 1)
			expect(t, Compare(side(t, both), side(t, both)), 0, 0, 0, 2, 0)
		})
	}
	expect(t, Compare(report(t, both), inventory(t, both)), 0, 0, 0, 2, 0)
}

func TestCompareAnotherTool(t *testing.T) {
	doc := func(method string) []byte {
		return []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"tools":[{"name":"other","version":"2"}]},"components":[
			{"type":"library","name":"left-pad"},
			{"type":"application","name":"app","components":[{"type":"cryptographic-asset","name":"` + method + `","cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"parameterSetIdentifier":"2048"}},
			"evidence":{"occurrences":[{"location":"a.c","line":3},{"location":"b.c"}]}}]}]}`)
	}
	read := func(data []byte) *Side {
		side, err := Read(data)
		if err != nil {
			t.Fatal(err)
		}
		return side
	}
	expect(t, Compare(read(doc("RSA")), read(doc("RSA"))), 0, 0, 0, 2, 0)
	result := Compare(read(doc("RSA")), read(doc("EC")))
	expect(t, result, 2, 0, 0, 0, 0) // It does not say which files it read, so nothing is gone for sure.
	if len(result.NotRechecked) != 2 || !strings.Contains(strings.Join(result.Notes, " "), "does not say which places were read") {
		t.Errorf("%+v", result)
	}
	if result.Old.Tool != "other 2" || !strings.Contains(result.Notes[0], "another tool") {
		t.Errorf("%+v", result)
	}
}

func TestReadOtherFiles(t *testing.T) {
	for _, text := range []string{"", "{}", "[]", "null", `{"observations":3}`, `{"bomFormat":"SPDX"}`, "\x00", `{"observations":[{"line":"x"}]}`} {
		if _, err := Read([]byte(text)); err == nil {
			t.Errorf("%q was read", text)
		}
	}
	// Text from a file cannot add lines or colors to the result.
	side, err := Read([]byte(`{"observations":[{"locator":"a\n\u001b[31mnew: 0","algorithm":"` + strings.Repeat("x", 5000) + `","result":"at_risk"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	var text strings.Builder
	_ = Compare(&Side{Format: "report", reads: func(string) bool { return true }}, side).Write(&text)
	if strings.ContainsAny(text.String(), "\x1b") || strings.Contains(text.String(), "\nnew: 0") || len(text.String()) > 2000 {
		t.Errorf("%q", text.String())
	}
}

// PowerShell writes UTF-16, and some tools leave the zone out of a time.
func TestReadOtherForms(t *testing.T) {
	const other = `{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"timestamp":"2026-03-04T05:06:07"},"components":[{"type":"cryptographic-asset","name":"RSA-2048","cryptoProperties":{"assetType":"algorithm"}}]}`
	wide := []byte{0xff, 0xfe}
	for _, letter := range []byte(other) {
		wide = append(wide, letter, 0)
	}
	for _, data := range [][]byte{[]byte(other), []byte("\xef\xbb\xbf" + other), wide} {
		side, err := Read(data)
		if err != nil {
			t.Fatal(err)
		}
		if side.Made.Year() != 2026 || len(side.found) != 1 {
			t.Errorf("made %s with %d findings", side.Made, len(side.found))
		}
	}
}

// An inventory has no entry for a finding without a method.
func TestCompareWithoutAMethod(t *testing.T) {
	run := runWith(rsa("a.py", 3, 2048, "k1"), engine.Observation{Source: "c_source", Kind: "INFERRED", Purpose: "signature", Locator: "b.c", Line: 4, Result: engine.Unknown, Reason: "x", MatchKey: "k2"},
		engine.Observation{Source: "go_source", Kind: engine.Named, Algorithm: "RSA", Purpose: "signature", Locator: "c.go", Line: 5, Result: engine.Unknown, Reason: "x", MatchKey: "k3"})
	for _, sides := range [][2]*Side{{report(t, run), inventory(t, run)}, {inventory(t, run), report(t, run)}} {
		result := Compare(sides[0], sides[1])
		expect(t, result, 0, 0, 0, 1, 0)
		if !strings.Contains(strings.Join(result.Notes, " "), "2 findings have no method") {
			t.Errorf("notes are %q", result.Notes)
		}
	}
	expect(t, Compare(report(t, run), report(t, run)), 0, 0, 0, 3, 0)
}

// Older inventories only count the calls without a method, and they name only
// the hash of an HMAC. Neither is a change of the code.
func TestCompareWithAnOlderInventory(t *testing.T) {
	run := runWith(rsa("a.py", 3, 2048, "k1"),
		engine.Observation{Source: "python_source", Kind: "INFERRED", Algorithm: "SHA-1", Purpose: "mac", Locator: "a.py", Line: 5, Result: engine.AtRisk, Reason: "x", MatchKey: "k2"},
		engine.Observation{Source: "python_source", Kind: engine.Inventory, Purpose: engine.KeyLoading, Locator: "a.py", Line: 9, Result: engine.Unknown, Reason: engine.KeyReason, MatchKey: "k3"})
	data, err := cbom.Build(run)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	doc["components"] = doc["components"].([]any)[:2]
	data, err = json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	older, err := Read([]byte(strings.Replace(string(data), "HMAC-SHA-1", "SHA-1", 1)))
	if err != nil {
		t.Fatal(err)
	}
	expect(t, Compare(older, inventory(t, run)), 0, 0, 0, 2, 0)
	expect(t, Compare(inventory(t, run), older), 0, 0, 0, 2, 0)
	expect(t, Compare(older, report(t, run)), 0, 0, 0, 2, 0)
	expect(t, Compare(inventory(t, run), report(t, run)), 0, 0, 0, 2, 0)
	expect(t, Compare(inventory(t, run), inventory(t, run)), 0, 0, 0, 3, 0)
	more := runWith(append(run.Observations, engine.Observation{Source: "python_source", Kind: engine.Inventory, Purpose: engine.KeyLoading, Locator: "b.py", Line: 9, Result: engine.Unknown, Reason: engine.KeyReason})...)
	expect(t, Compare(inventory(t, run), inventory(t, more)), 1, 0, 0, 3, 0)
}

// What nobody looked for is not gone, in both kinds of files.
func TestCompareWhatWasNotRead(t *testing.T) {
	old := runWith(rsa("src/a.py", 1, 2048, "1"), rsa("lib/b.py", 2, 2048, "2"))
	old.Observations[1].Callers = []engine.Caller{{Locator: "app/c.py", Line: 7}}
	for name, one := range map[string]struct {
		change       func(*engine.Run)
		gone, missed int
	}{
		"everything was read":        {func(*engine.Run) {}, 2, 0},
		"a file":                     {func(run *engine.Run) { run.Skip("src/a.py", "file exceeds available byte budget") }, 1, 1},
		"a file with a hidden name":  {func(run *engine.Run) { run.Skip(engine.Locator("src/a.py", false), "file could not be opened") }, 1, 1},
		"a folder":                   {func(run *engine.Run) { run.Skip("src", "directory depth budget exceeded") }, 1, 1},
		"a file with a call":         {func(run *engine.Run) { run.Skip("app/c.py", "file could not be opened") }, 1, 1},
		"another file":               {func(run *engine.Run) { run.Skip("src/z.py", "file could not be opened") }, 2, 0},
		"the check ended early":      {func(run *engine.Run) { run.Skip(engine.WholeTree, "observation budget reached") }, 0, 2},
		"nothing is left to check":   {func(run *engine.Run) { run.Skip(engine.WholeTree, engine.NothingToCheck) }, 2, 0},
		"only one file":              {func(run *engine.Run) { run.ListedOnly, run.Listed = true, []string{"src/a.py"} }, 1, 1},
		"a list without the call":    {func(run *engine.Run) { run.ListedOnly, run.Listed = true, []string{"src/a.py", "lib/b.py"} }, 1, 1},
		"a list with all of them":    {func(run *engine.Run) { run.ListedOnly, run.Listed = true, []string{"src/a.py", "lib/b.py", "app/c.py"} }, 2, 0},
		"an empty list":              {func(run *engine.Run) { run.ListedOnly, run.Listed = true, []string{} }, 0, 2},
		"calls were not followed":    {func(run *engine.Run) { run.CallsLeft = true }, 1, 1},
		"a part of an image":         {func(run *engine.Run) { run.Mode = "image"; run.Skip("layer 2 of 3", "it cannot be read") }, 0, 2},
		"a server that did not help": {func(run *engine.Run) { run.Mode = "web"; run.Skip("www.example.com", "no answer") }, 0, 2},
	} {
		for kind, read := range map[string]func(*testing.T, *engine.Run) *Side{"report": report, "inventory": inventory} {
			t.Run(name+", "+kind, func(t *testing.T) {
				fresh := runWith()
				one.change(fresh)
				result := Compare(read(t, old), read(t, fresh))
				expect(t, result, 0, 0, one.gone, 0, 0)
				if len(result.NotRechecked) != one.missed {
					t.Errorf("not rechecked: %+v", result.NotRechecked)
				}
				var text strings.Builder
				_ = result.Write(&text)
				if !strings.Contains(text.String(), fmt.Sprintf("\ncould not recheck: %d\n", one.missed)) {
					t.Error(text.String())
				}
			})
		}
	}
}

// An inventory that does not say what was read, or says it in a way that makes
// no sense, proves nothing.
func TestCompareWithAnInventoryThatSaysTooLittle(t *testing.T) {
	old, fresh := runWith(rsa("a.py", 1, 2048, "1")), runWith()
	fresh.ListedOnly, fresh.Listed = true, []string{"a.py"}
	data, err := cbom.Build(fresh)
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string][2]string{
		"an older version": {`"quantum-check:notRead"`, `"quantum-check:other"`},
		"no list":          {`"value": "[]"`, `"value": "none"`},
		"a broken list":    {`"value": "[\"a.py\"]"`, `"value": "[\"a.py"`},
	} {
		text := strings.Replace(string(data), change[0], change[1], 1)
		if text == string(data) {
			t.Fatalf("%s: nothing was replaced in %s", name, data)
		}
		side, err := Read([]byte(text))
		if err != nil {
			t.Fatal(err)
		}
		if result := Compare(inventory(t, old), side); len(result.Gone) != 0 || len(result.NotRechecked) != 1 {
			t.Errorf("%s: %+v", name, result)
		}
	}
	expect(t, Compare(inventory(t, old), inventory(t, fresh)), 0, 0, 1, 0, 0)
}
