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

func inventoryOf(t *testing.T, files int, items ...engine.Observation) *Side {
	run := runWith(items...)
	run.Coverage = engine.Coverage{Visited: files, Selected: files, Checked: files}
	return inventory(t, run)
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
	_ = Compare(&Side{Format: "report"}, side).Write(&text)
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
		"everything was read":       {func(*engine.Run) {}, 2, 0},
		"a file":                    {func(run *engine.Run) { run.Skip("src/a.py", "file exceeds available byte budget") }, 1, 1},
		"a file with a hidden name": {func(run *engine.Run) { run.Skip(engine.Locator("src/a.py", false), "file could not be opened") }, 1, 1},
		"a folder":                  {func(run *engine.Run) { run.Skip("src", "directory depth budget exceeded") }, 1, 1},
		"a file with a call":        {func(run *engine.Run) { run.Skip("app/c.py", "file could not be opened") }, 1, 1},
		"another file":              {func(run *engine.Run) { run.Skip("src/z.py", "file could not be opened") }, 2, 0},
		"the check ended early":     {func(run *engine.Run) { run.Skip(engine.WholeTree, "observation budget reached") }, 0, 2},
		"nothing to read":           {func(run *engine.Run) { run.Skip(engine.WholeTree, engine.NothingToCheck) }, 0, 2}, // It can be the wrong folder.
		"the listed files are gone": {func(run *engine.Run) {
			run.ListedOnly, run.Listed = true, []string{"src/a.py", "lib/b.py", "app/c.py"}
			run.Skip(engine.WholeTree, engine.NothingToCheck)
		}, 2, 0},
		"a link in place of a folder": {func(run *engine.Run) { run.Skip("src", "symbolic link skipped") }, 1, 1},
		"other images in the file":    {func(run *engine.Run) { run.Mode = "image"; run.Skip("other images in the file", "the first") }, 0, 2},
		"a link without its file":     {func(run *engine.Run) { run.Mode = "image"; run.Skip("1 hard links in the layers", "not there") }, 0, 2},
		"a long file of a site":       {func(run *engine.Run) { run.Coverage.PartOnly = []string{"src/a.py"} }, 1, 1},
		"only one file":               {func(run *engine.Run) { run.ListedOnly, run.Listed = true, []string{"src/a.py"} }, 1, 1},
		"a list without the call":     {func(run *engine.Run) { run.ListedOnly, run.Listed = true, []string{"src/a.py", "lib/b.py"} }, 1, 1},
		"a list with all of them":     {func(run *engine.Run) { run.ListedOnly, run.Listed = true, []string{"src/a.py", "lib/b.py", "app/c.py"} }, 2, 0},
		"an empty list":               {func(run *engine.Run) { run.ListedOnly, run.Listed = true, []string{} }, 0, 2},
		"calls were not followed":     {func(run *engine.Run) { run.CallsLeft = true }, 1, 1},
		"a part of an image":          {func(run *engine.Run) { run.Mode = "image"; run.Skip("layer 2 of 3", "it cannot be read") }, 0, 2},
		"a server that did not help":  {func(run *engine.Run) { run.Mode = "web"; run.Skip("www.example.com", "no answer") }, 0, 2},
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

// A hidden name does not show its folder, so it can be in any that the new check
// did not read. One that the old check did not read either cannot have it.
func TestCompareHiddenNamesInFolders(t *testing.T) {
	const link = "symbolic link skipped"
	for _, one := range []struct {
		name, mode     string
		before, now    [][2]string
		gone, unknowns int
	}{
		{"a link in place of a folder", "code", nil, [][2]string{{"lib", link}}, 0, 1},
		{"a program that was read in part before", "program", [][2]string{{"tool.zip", "a name twice"}}, [][2]string{{"tool.zip", "not a zip file"}}, 0, 1},
		{"the same link in both", "code", [][2]string{{"lib", link}}, [][2]string{{"lib", link}}, 1, 0},
		{"the same link with a hidden name", "code", [][2]string{{"lib", link}}, [][2]string{{engine.Locator("lib", false), link}}, 1, 0},
		{"one link more", "code", [][2]string{{"lib", link}}, [][2]string{{"lib", link}, {"src", link}}, 0, 1},
		{"a program", "program", nil, [][2]string{{"app", "program is larger than --max-program-bytes"}}, 0, 1},
		{"a file of the code", "code", nil, [][2]string{{"src/z.py", "file could not be opened"}}, 1, 0},
	} {
		for kind, read := range map[string]func(*testing.T, *engine.Run) *Side{"report": report, "inventory": inventory} {
			t.Run(one.name+", "+kind, func(t *testing.T) {
				old, fresh := runWith(rsa(engine.Locator("app/main.go", false), 3, 2048, "1")), runWith()
				for run, gaps := range map[*engine.Run][][2]string{old: one.before, fresh: one.now} {
					run.Mode = one.mode
					for _, gap := range gaps {
						run.Skip(gap[0], gap[1])
					}
				}
				result := Compare(read(t, old), read(t, fresh))
				if len(result.Gone) != one.gone || len(result.NotRechecked) != one.unknowns {
					t.Errorf("gone %+v, not rechecked %+v", result.Gone, result.NotRechecked)
				}
			})
		}
	}
}

// Methods that a full report has no room for, and those that only a rule file
// of the user finds, are not gone either.
func TestCompareWhatNobodyLookedFor(t *testing.T) {
	old := runWith(rsa("a.py", 1, 2048, "1"), rsa("b.py", 2, 2048, "2"), rsa("c.py", 3, 0, "3"))
	old.Observations[1].RuleSource, old.Observations[2].Kind = "our own rules", engine.Inventory
	for name, one := range map[string]struct {
		change func(*engine.Run)
		gone   int
	}{
		"without the rule file": {func(*engine.Run) {}, 2},
		"with another one":      {func(run *engine.Run) { run.RuleFiles = []string{"others"} }, 2},
		"with the rule file":    {func(run *engine.Run) { run.RuleFiles = []string{"our own rules"} }, 3},
		"with a full report":    {func(run *engine.Run) { run.RuleFiles, run.ListsLeft = []string{"our own rules"}, true }, 2},
	} {
		for kind, read := range map[string]func(*testing.T, *engine.Run) *Side{"report": report, "inventory": inventory} {
			fresh := runWith()
			one.change(fresh)
			if result := Compare(read(t, old), read(t, fresh)); len(result.Gone) != one.gone || len(result.NotRechecked) != 3-one.gone {
				t.Errorf("%s, %s: gone %+v, not rechecked %+v", name, kind, result.Gone, result.NotRechecked)
			}
		}
	}
}

// A larger key, a renewed certificate and a connection with the new method are
// what a task asks for. Another change can be anything.
func TestCompareWhatWasRepaired(t *testing.T) {
	certificate := func(expiry, until string) engine.Observation {
		return engine.Observation{Source: "pem_certificate", Algorithm: "RSA", Bits: 2048, Purpose: "key_material", Locator: "a.pem", Result: engine.Unknown, Expiry: expiry, NotAfter: until}
	}
	connection := func(group, result string) engine.Observation {
		return engine.Observation{Source: "tls", Algorithm: group, Purpose: "key_establishment", Locator: "standard", Result: result}
	}
	for name, one := range map[string]struct {
		before, now engine.Observation
		want        string
	}{
		"a larger key":            {rsa("a.py", 1, 1024, "1"), rsa("a.py", 1, 3072, "1"), Repaired},
		"still too small":         {rsa("a.py", 1, 1024, "1"), rsa("a.py", 1, 1536, "1"), Differs},
		"a size nobody knows":     {rsa("a.py", 1, 1024, "1"), rsa("a.py", 1, 0, "1"), Differs},
		"good before":             {rsa("a.py", 1, 2048, "1"), rsa("a.py", 1, 3072, "1"), Differs},
		"a renewed certificate":   {certificate(engine.EndsSoon, "2027-01-02T00:00:00Z"), certificate("", "2027-12-02T00:00:00Z"), Repaired},
		"renewed for a few days":  {certificate(engine.EndsSoon, "2027-01-02T00:00:00Z"), certificate(engine.EndsSoon, "2027-01-09T00:00:00Z"), Differs},
		"its last day has passed": {certificate("", "2027-01-02T00:00:00Z"), certificate(engine.Expired, "2027-01-02T00:00:00Z"), Differs},
		"the new key exchange":    {connection("X25519", engine.AtRisk), connection("X25519MLKEM768", engine.Ready), Repaired},
		"another classical curve": {connection("X25519", engine.AtRisk), connection("CurveP256", engine.AtRisk), Differs},
	} {
		old, fresh := runWith(one.before), runWith(one.now)
		if one.before.Source == "tls" {
			old.Mode, fresh.Mode = "web", "web"
		}
		if got := Compare(report(t, old), report(t, fresh)).Became(0); got.State != one.want {
			t.Errorf("%s: %+v, want %s", name, got, one.want)
		}
	}
}

// A folder with a new name repairs nothing, and a check of another folder did
// not look at the old places.
func TestCompareWhatWasMoved(t *testing.T) {
	at := func(files int, items ...engine.Observation) *Side {
		run := runWith(items...)
		run.Coverage = engine.Coverage{Visited: files, Selected: files, Checked: files}
		return report(t, run)
	}
	stays := rsa("web/z.py", 9, 1024, "9")
	certificate := func(place, fingerprint string) engine.Observation {
		return engine.Observation{Source: "pem_certificate", Kind: "OBSERVED", Algorithm: "RSA", Bits: 2048, Purpose: "key_material", Locator: place, Result: engine.Unknown, MatchKey: place, Fingerprint: fingerprint}
	}
	test := func(item engine.Observation) engine.Observation {
		item.Context = "test"
		return item
	}
	withTests := at(9, test(rsa("tests/k.py", 4, 1024, "1")), stays)
	withTests.counted, withTests.found[0].Counts = []string{"test"}, true
	for _, tc := range []struct {
		name       string
		old, fresh *Side
		want       string
	}{
		{"another folder name", at(9, rsa("a/k.py", 4, 1024, "1"), stays), at(9, rsa("b/k.py", 4, 1024, "2"), stays), Moved},
		{"and another line", at(9, rsa("a/k.py", 4, 1024, "1"), stays), at(9, rsa("b/k.py", 7, 1024, "2"), stays), Moved},
		{"another file name", at(9, rsa("a/k.py", 4, 1024, "1"), stays), at(9, rsa("a/keys.py", 4, 1024, "2"), stays), Moved},
		{"another file name and another line", at(9, rsa("a/k.py", 4, 1024, "1"), stays), at(9, rsa("b/keys.py", 8, 1024, "2"), stays), Moved},
		{"all in a new folder", at(9, rsa("a/k.py", 4, 1024, "1")), at(9, rsa("app/a/k.py", 4, 1024, "2")), Moved},
		{"moved, and nothing else is left", at(9, rsa("a/k.py", 4, 1024, "1"), rsa("a/z.py", 6, 1536, "2")), at(8, rsa("a/keys.py", 4, 1024, "3")), Moved},
		{"gone, and another one moved", at(9, rsa("a/z.py", 6, 1536, "2"), rsa("a/k.py", 4, 1024, "1")), at(8, rsa("a/keys.py", 4, 1024, "3")), Gone},
		{"not in the part that was read", at(9, rsa("b/z.py", 6, 1536, "2"), rsa("a/k.py", 4, 1024, "1")), at(4, rsa("k.py", 4, 1024, "3")), NotRechecked},
		{"gone in the part that was read", at(9, rsa("a/z.py", 6, 1536, "2"), rsa("a/k.py", 4, 1024, "1")), at(4, rsa("k.py", 4, 1024, "3")), Gone},
		{"a certificate", at(9, certificate("certs/c.pem", "f1"), stays), at(9, certificate("tls/c.pem", "f1"), stays), Moved},
		{"another certificate", at(9, certificate("certs/c.pem", "f1"), stays), at(9, certificate("tls/c.pem", "f2"), stays), Gone},
		{"a copy in a test comes first", at(9, rsa("k.py", 4, 1024, "1"), stays), at(9, test(rsa("examples/k.py", 4, 1024, "2")), rsa("lib/k.py", 4, 1024, "3"), stays), Moved},
		{"only a copy in a test is left", at(9, rsa("k.py", 4, 1024, "1"), stays), at(9, test(rsa("examples/k.py", 4, 1024, "2")), stays), Gone},
		{"moved, and tests do not count now", withTests, at(9, test(rsa("tests/sub/k.py", 4, 1024, "2")), stays), Moved},
		{"moved, in an inventory", at(9, rsa("k.py", 4, 1024, "1"), stays), inventoryOf(t, 9, rsa("lib/k.py", 4, 1024, "2"), stays), Moved},
		{"something else is new", at(9, rsa("a/k.py", 4, 1024, "1"), stays), at(9, rsa("b/k.py", 4, 1536, "2"), stays), Gone},
		{"only a part of the project", at(9, rsa("a/k.py", 4, 1024, "1")), at(3, rsa("k.py", 4, 1024, "2")), Moved},
		{"another project", at(40, rsa("a/k.py", 4, 1024, "1")), at(3), NotRechecked},
		{"the last one is repaired", at(40, rsa("a/k.py", 4, 1024, "1")), at(39), Gone},
		{"the last one in a small project", at(3, rsa("a/k.py", 4, 1024, "1")), at(1), Gone},
	} {
		result := Compare(tc.old, tc.fresh)
		if got := result.Became(0); got.State != tc.want {
			t.Errorf("%s: %+v, want %s", tc.name, got, tc.want)
		}
		if nothing := result.Same == 0; nothing && len(result.Notes) == 0 {
			t.Errorf("%s: no note", tc.name)
		}
	}
}

// An inventory that does not say what was read, or says it in a way that makes
// no sense, proves nothing.
// "Repaired" needs a second look too: at the call that gave the size, and at
// what else stands in the same place.
func TestCompareWhatCanStillBeThere(t *testing.T) {
	called := rsa("lib.py", 1, 1024, "1")
	called.Callers = []engine.Caller{{Locator: "x.py", Line: 7}}
	other := rsa("lib.py", 1, 3072, "2")
	other.Callers = []engine.Caller{{Locator: "y.py", Line: 7}}
	for name, one := range map[string]struct {
		before engine.Observation
		now    []engine.Observation
		change func(*engine.Run)
		want   string
	}{
		"the call was changed":       {called, []engine.Observation{other}, func(*engine.Run) {}, Repaired},
		"the call was not read":      {called, []engine.Observation{other}, func(run *engine.Run) { run.Skip("x.py", "file could not be opened") }, NotRechecked},
		"the call is not listed":     {called, []engine.Observation{other}, func(run *engine.Run) { run.ListedOnly, run.Listed = true, []string{"lib.py", "y.py"} }, NotRechecked},
		"nobody knows another size":  {rsa("a.py", 1, 1024, "1"), []engine.Observation{rsa("a.py", 1, 3072, "2"), rsa("a.py", 5, 0, "3")}, func(*engine.Run) {}, Differs},
		"another small key is there": {rsa("a.py", 1, 1024, "1"), []engine.Observation{rsa("a.py", 1, 3072, "2"), rsa("a.py", 5, 1536, "3")}, func(*engine.Run) {}, Differs},
		"another good key is there":  {rsa("a.py", 1, 1024, "1"), []engine.Observation{rsa("a.py", 1, 3072, "2"), rsa("a.py", 5, 4096, "3")}, func(*engine.Run) {}, Repaired},
	} {
		fresh := runWith(one.now...)
		one.change(fresh)
		result := Compare(report(t, runWith(one.before)), report(t, fresh))
		if got := result.Became(0); got.State != one.want || len(result.Gone) != 0 || (len(result.NotRechecked) != 0) != (one.want == NotRechecked) {
			t.Errorf("%s: %+v, %+v, want %s", name, got, result, one.want)
		}
	}
}

// The servers of a mail address come in any order, and one of them may not
// answer. An inventory does not say what is wrong with a certificate.
func TestCompareCertificatesOfServers(t *testing.T) {
	entry := func(server string, bits int) engine.TLSObservation {
		return engine.TLSObservation{
			Server: server, Profile: "mail", PeerStatus: "verified", Version: "TLS 1.3", Group: "X25519MLKEM768", Result: engine.Ready,
			PublicKey: "RSA", PublicKeyBits: bits, Signature: "SHA256-RSA", Fingerprint: server, NotAfter: "2027-12-02T00:00:00Z",
		}
	}
	mail := func(entries ...engine.TLSObservation) *engine.Run {
		run := runWith()
		run.Mode, run.TLS = "mail", entries
		return run
	}
	small, good := entry("mx1.example", 1024), entry("mx2.example", 3072)
	for kind, read := range map[string]func(*testing.T, *engine.Run) *Side{"report": report, "inventory": inventory} {
		old := read(t, mail(small, good))
		if result := Compare(old, read(t, mail(good, small))); len(result.Changed)+len(result.Gone)+len(result.Added) != 0 {
			t.Errorf("%s, another order: %+v", kind, result)
		}
		result := Compare(old, read(t, mail(good)))
		if len(result.Changed)+len(result.Added) != 0 {
			t.Errorf("%s, without an answer: %+v", kind, result)
		}
		result = Compare(old, read(t, mail(entry("mx1.example", 3072), good)))
		if len(result.Changed) != 1 || result.Changed[0].Old.Bits != 1024 {
			t.Fatalf("%s, a new certificate: %+v", kind, result)
		}
		want := map[string]string{"report": Repaired, "inventory": Differs}[kind]
		if got := result.Became(result.Changed[0].Old.at); got.State != want {
			t.Errorf("%s, a new certificate: %+v", kind, got)
		}
	}
}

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
