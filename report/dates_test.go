// SPDX-License-Identifier: Apache-2.0

package report

import (
	"bytes"
	"encoding/xml"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cybrsoldier/quantum-check/engine"
)

func datesRun() *engine.Run {
	run := engine.NewRun("code", "local source tree", "test")
	run.Coverage.Selected, run.Coverage.Checked = 3, 3
	old := false
	run.Add(engine.Observation{Kind: "OBSERVED", Algorithm: "RSA", Bits: 2048, Purpose: "key_generation", Locator: "a.go", Line: 3, Result: engine.AtRisk})
	run.Add(engine.Observation{Kind: "OBSERVED", Algorithm: "RSA", Bits: 1024, Purpose: "key_generation", Locator: "b.go", Line: 4, Result: engine.AtRisk})
	run.Add(engine.Observation{Kind: "OBSERVED", Algorithm: "ECC", Purpose: "signature", Locator: "c.go", Line: 5, Result: engine.AtRisk, New: &old})
	run.Add(engine.Observation{Kind: "OBSERVED", Algorithm: "RSA", Bits: 2048, Purpose: "key_generation", Locator: "t.go", Line: 6, Result: engine.AtRisk, Context: "test"})
	return run
}

func datesOn(t *testing.T, run *engine.Run, lists, on string) *engine.OfficialDates {
	t.Helper()
	names, err := DateLists(lists)
	if err != nil {
		t.Fatal(err)
	}
	day, err := Day(on)
	if err != nil {
		t.Fatal(err)
	}
	return OfficialDates(run, names, day)
}

func TestOfficialDates(t *testing.T) {
	run := datesRun()
	for _, test := range []struct {
		lists, on string
		passed    int
		words     []string
	}{
		// The small key is not allowed today. The others have years left.
		{"nist", "2026-12-23", 1, []string{"1 finding · not allowed for new signatures and for agreeing on keys\n    b.go:4", "2 findings · deprecated from 1 January 2029, in about 2 years\n    a.go:3, c.go:5"}},
		// The last day before the change, and the day itself.
		{"nist", "2028-12-30", 1, []string{"deprecated from 1 January 2029, in 2 days"}},
		{"nist", "2028-12-31", 1, []string{"deprecated from 1 January 2029, in 1 day"}},
		{"nist", "2029-01-01", 2, []string{"deprecated since 1 January 2029 · not allowed from 1 January 2033, in about 4 years"}},
		{"nist", "2033-01-01", 2, []string{"2 findings · not allowed since 1 January 2033\n"}},
		{"eu", "2026-12-23", 0, []string{"goal for 31 December 2030, in about 4 years: uses with a high risk have moved"}},
		{"EU, uk", "2032-01-01", 2, []string{"the goal for 31 December 2030 has passed: uses with a high risk have moved · goal for 31 December 2035", "the goal for 31 December 2031 has passed: the most important changes are made"}},
		// A key can be for both uses. A signature has the later date.
		{"us", "2026-12-31", 0, []string{"section 4(b)(ii) · 2 findings · goal for 31 December 2030, in about 4 years: the most important systems of federal agencies agree on keys with new methods\n    a.go:3, b.go:4\n", "section 4(b)(iii) · 3 findings · goal for 31 December 2031", "We read the texts on 30 December 2026."}},
		{"us", "2031-01-01", 2, []string{"the goal for 31 December 2030 has passed"}},
		{"nist,us", "2026-12-31", 1, []string{"We read the texts on 22 December 2026, 30 December 2026 and 1 January 2027."}},
		{"ietf", "2026-12-23", 0, []string{"Nothing that was found belongs to these rules."}},
	} {
		run.OfficialDates = datesOn(t, run, test.lists, test.on)
		if got := run.OfficialDates.Passed; got != test.passed { // The baseline has c.go, and test code does not count.
			t.Errorf("%s on %s: %d passed, want %d", test.lists, test.on, got, test.passed)
		}
		var out bytes.Buffer
		if err := Write(&out, run, "text"); err != nil {
			t.Fatal(err)
		}
		_, part, _ := strings.Cut(out.String(), "\nofficial dates, as they are on ")
		part, _, _ = strings.Cut(part, "Scope note")
		for _, words := range append(test.words, "It does not say that you meet a rule.") {
			if !strings.Contains(part, words) {
				t.Errorf("%s on %s has no %q:\n%s", test.lists, test.on, words, part)
			}
		}
		if strings.Contains(part, "t.go") {
			t.Error("test code is in the dates")
		}
	}
}

func TestOfficialDatesNameOpenQuestions(t *testing.T) {
	run := engine.NewRun("code", "local source tree", "test")
	run.Add(engine.Observation{Kind: "OBSERVED", Algorithm: "MD5", Purpose: engine.Unknown, Locator: "a.py", Line: 2, Result: engine.Unknown})
	dates := datesOn(t, run, "", "2026-12-23")
	if dates.Passed != 0 || len(dates.Rules) != 1 || dates.Rules[0].Open != 1 || len(dates.Rules[0].Findings) != 0 {
		t.Errorf("%+v", dates)
	}
}

// NIST ends elliptic curves below 384 bits before the larger ones and RSA.
func TestOfficialDatesKnowCurves(t *testing.T) {
	for _, test := range []struct {
		item         engine.Observation
		code         string
		now, in2028  int
		openForSmall bool
	}{
		{engine.Observation{Algorithm: "ECC", Parameter: "P-256", Bits: 256}, "nist-curves", 1, 1, false},
		{engine.Observation{Algorithm: "ECC", Parameter: "P-256"}, "nist-curves", 1, 1, false}, // As the name of an SSH key gives it.
		{engine.Observation{Algorithm: "ECC", Parameter: "secp256k1", Bits: 256}, "nist-curves", 1, 1, false},
		{engine.Observation{Algorithm: "Ed25519"}, "nist-curves", 1, 1, false},
		{engine.Observation{Algorithm: "X25519", Source: "tls"}, "nist-curves", 1, 1, false},
		{engine.Observation{Algorithm: "CurveP256", Source: "tls"}, "nist-curves", 1, 1, false}, // As a connection names it.
		{engine.Observation{Algorithm: "CurveP384", Source: "tls"}, "quantum-nist", 0, 0, false},
		{engine.Observation{Algorithm: "ECC", Parameter: "P-384", Bits: 384}, "quantum-nist", 0, 0, false},
		{engine.Observation{Algorithm: "ECC", Parameter: "ed448"}, "quantum-nist", 0, 0, false},
		{engine.Observation{Algorithm: "ECC"}, "quantum-nist", 0, 0, true}, // Nobody knows which curve, so it stops no build.
		{engine.Observation{Algorithm: "RSA", Bits: 4096}, "quantum-nist", 0, 0, false},
		{engine.Observation{Algorithm: "DH"}, "quantum-nist", 0, 0, false},
		{engine.Observation{Algorithm: "DSA", Bits: 3072}, "dsa", 1, 1, false},
		{engine.Observation{Algorithm: "ECC", Parameter: "sect571r1", Bits: 571}, "nist-binary-curves", 1, 1, false},
		{engine.Observation{Algorithm: "ECC", Parameter: "K-283", Bits: 283}, "nist-curves", 1, 1, false},
		{engine.Observation{Algorithm: "ECC", Parameter: "curveSM2"}, "nist-curves", 1, 1, false},
		{engine.Observation{Algorithm: "DH", Bits: 2048, Reason: engine.OldGroupReason}, "old-groups", 1, 1, false},
		{engine.Observation{Algorithm: "RSA", Padding: "pkcs1v15", Purpose: "key_wrap"}, "rsa-transport", 1, 1, false},
		{engine.Observation{Algorithm: "RSA", Padding: "pkcs1v15", Purpose: "signature"}, "quantum-nist", 0, 0, false},
		{engine.Observation{Algorithm: "ECC", Parameter: "STARK curve"}, "nist-curves", 1, 1, false},
		{engine.Observation{Algorithm: "ECC", Parameter: "P-192", Bits: 192}, "small-keys", 1, 1, false},
		{engine.Observation{Algorithm: "HMAC-SHA-1", Purpose: "mac"}, "sha1", 1, 1, false},
	} {
		run := engine.NewRun("code", "local source tree", "test")
		test.item.Result, test.item.Kind = engine.AtRisk, "OBSERVED"
		run.Add(test.item)
		for day, want := range map[string]int{"2027-01-01": test.now, "2028-01-01": test.in2028} {
			dates := datesOn(t, run, "nist", day)
			var codes []string
			open := false
			for _, rule := range dates.Rules {
				if len(rule.Findings) != 0 {
					codes = append(codes, rule.Code)
				}
				open = open || rule.Code == "nist-curves" && rule.Open == 1
			}
			if dates.Passed != want || !slices.Equal(codes, []string{test.code}) || open != test.openForSmall {
				t.Errorf("%s %s on %s: %d passed in %q, open %v", test.item.Algorithm, test.item.Parameter, day, dates.Passed, codes, open)
			}
		}
	}
	// A key that nobody has explained yet is an open question, for its own rule only.
	for parameter, want := range map[string]string{"P-256": "nist-curves", "P-384": "quantum-nist", "": "nist-curves quantum-nist"} {
		run := engine.NewRun("code", "local source tree", "test")
		run.Add(engine.Observation{Kind: "OBSERVED", Algorithm: "ECC", Parameter: parameter, Purpose: "key_material", Result: engine.Unknown})
		var codes []string
		for _, rule := range datesOn(t, run, "nist", "2027-01-01").Rules {
			codes = append(codes, rule.Code)
		}
		if strings.Join(codes, " ") != want {
			t.Errorf("a key on %q: %q", parameter, codes)
		}
	}
}

// A setting without TLS 1.3 is an open question: the newest version can also
// come from another place.
func TestOfficialDatesKnowTLS13(t *testing.T) {
	run := engine.NewRun("code", "local source tree", "test")
	run.Add(engine.Observation{Kind: "OBSERVED", Algorithm: "TLS", ProtocolVersion: "1.2", Purpose: "protocol_configuration", Source: "server_settings", Locator: "nginx.conf", Line: 1, Result: engine.Unknown, Reason: engine.NoTLS13 + "; more words"})
	run.Add(engine.Observation{Kind: "OBSERVED", Algorithm: "TLS", ProtocolVersion: "1.3", Purpose: "protocol_configuration", Source: "server_settings", Locator: "nginx.conf", Line: 2, Result: engine.Unknown})
	for day, words := range map[string]string{"2030-01-02": "goal for 2 January 2030, today: federal agencies support TLS 1.3", "2030-01-03": "the goal for 2 January 2030 has passed"} {
		dates := datesOn(t, run, "us", day)
		if dates.Passed != 0 || len(dates.Rules) != 1 || dates.Rules[0].Code != "us-tls13" || dates.Rules[0].Open != 1 {
			t.Fatalf("%s: %+v", day, dates)
		}
		if got := ruleWords(day, dates.Rules[0]); !strings.Contains(got, words) {
			t.Errorf("%s: %q", day, got)
		}
	}
}

// The oldest protocol must not pass where a newer old one stops.
func TestOfficialDatesKnowSSL(t *testing.T) {
	for version, code := range map[string]string{"SSL 3.0": "old-ssl", "1.0": "old-tls", "1.1": "old-tls"} {
		run := engine.NewRun("code", "local source tree", "test")
		run.Add(engine.Observation{Kind: "OBSERVED", Algorithm: "legacy TLS", ProtocolVersion: version, Purpose: "protocol_configuration", Source: "server_settings", Locator: "nginx.conf", Line: 1, Result: engine.AtRisk})
		dates := datesOn(t, run, "ietf", "2026-12-23")
		if dates.Passed != 1 || len(dates.Rules) != 1 || dates.Rules[0].Code != code {
			t.Errorf("%s: %+v", version, dates)
		}
	}
}

// The page to share has the dates only when somebody asked for them, and
// escapes what comes from the project.
func TestSharedPageHasOfficialDates(t *testing.T) {
	run := datesRun()
	run.Add(engine.Observation{Kind: "OBSERVED", Algorithm: "RSA", Bits: 2048, Purpose: "key_generation", Locator: "<script>.go", Line: 1, Result: engine.AtRisk})
	page := func() string {
		out, err := HTML(run, true)
		if err != nil {
			t.Fatal(err)
		}
		return string(out)
	}
	if strings.Contains(page(), "Official dates") {
		t.Error("dates without --dates")
	}
	run.OfficialDates = datesOn(t, run, "nist", "2031-01-01")
	for _, words := range []string{"Official dates, as they are on 1 January 2031", "deprecated since 1 January 2029", "https://csrc.nist.gov/projects/crypto-transitions/timelines", "&lt;script&gt;.go:1", datesNote} {
		if !strings.Contains(page(), words) {
			t.Errorf("no %q", words)
		}
	}
	if strings.Contains(page(), "<script") {
		t.Error("a name of the project became a part of the page")
	}
}

// Every rule with a date is in one of the lists, and its dates are in order.
func TestOfficialStepsAreWhole(t *testing.T) {
	for _, rule := range officialRules {
		if (len(rule.steps) == 0) != (rule.about == nil) {
			t.Errorf("%s has %d dates", rule.Code, len(rule.steps))
		}
		if !slices.ContainsFunc(officialLists, func(list struct{ name, who string }) bool { return list.who == rule.Who }) && len(rule.steps) != 0 {
			t.Errorf("no list has %s", rule.Code)
		}
		last := ""
		for i, step := range rule.steps {
			if _, err := time.Parse(dayForm, step.After); step.State == "" || i > 0 && step.After <= last || err != nil && (step.After != "" || i != 0) {
				t.Errorf("%s: %+v", rule.Code, step)
			}
			if year, _, _ := strings.Cut(step.After, "-"); !strings.Contains(rule.When, year) {
				t.Errorf("%s says %q and has %s", rule.Code, rule.When, step.After)
			}
			if strings.HasPrefix(rule.When, "Since ") && len(strings.Fields(rule.When)) == 4 && rule.When != "Since "+longDay(nextDay(step.After)) {
				t.Errorf("%s says %q and holds from %s", rule.Code, rule.When, longDay(nextDay(step.After)))
			}
			last = step.After
		}
	}
	for _, wrong := range []string{"nis", "nist,", "nist eu"} {
		if _, err := DateLists(wrong); err == nil {
			t.Errorf("%q is a list", wrong)
		}
	}
	for _, wrong := range []string{"2031", "31-12-2030", "2031-02-30"} {
		if _, err := Day(wrong); err == nil {
			t.Errorf("%q is a day", wrong)
		}
	}
}

func TestBadge(t *testing.T) {
	words := func(run *engine.Run) string {
		run.StartedAt = time.Date(2026, 12, 23, 9, 0, 0, 0, time.UTC)
		data, err := Badge(run, true)
		if err != nil {
			t.Fatal(err)
		}
		var picture struct {
			Label string `xml:"aria-label,attr"`
			Title string `xml:"title"`
		}
		if err := xml.Unmarshal(data, &picture); err != nil || picture.Label != picture.Title {
			t.Fatalf("%v\n%s", err, data)
		}
		return picture.Label
	}
	run := datesRun()
	if got := words(run); got != "quantum check: 1 weak today · 2 at risk · 23 Dec 2026" {
		t.Error(got)
	}
	run.Add(engine.Observation{Kind: "OBSERVED", Algorithm: "MD5", Locator: "d.go", Result: engine.Unknown})
	run.Skip("e.go", "too large")
	if got := words(run); got != "quantum check: 1 weak today · 2 at risk · 1 unknown · partly checked · 23 Dec 2026" {
		t.Error(got)
	}
	// Nothing found because nothing was read must not look like a good result.
	if got := words(engine.NewRun("code", "local source tree", "test")); got != "quantum check: nothing was checked · 23 Dec 2026" {
		t.Error(got)
	}
	clean := engine.NewRun("code", "local source tree", "test")
	clean.Coverage.Selected, clean.Coverage.Checked = 1, 1
	if got := words(clean); got != "quantum check: 0 weak today · 0 at risk · 23 Dec 2026" {
		t.Error(got)
	}
}
