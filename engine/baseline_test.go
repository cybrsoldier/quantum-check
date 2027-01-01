// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestGone(t *testing.T) {
	was := func(key string, change func(*Observation)) Observation {
		item := Observation{MatchKey: key, Locator: "src/a.go", Line: 3, Algorithm: "RSA", Result: AtRisk}
		change(&item)
		return item
	}
	none := func(*Observation) {}
	earlier := []Observation{
		was("a", func(o *Observation) { o.Line = 1 }), was("a", func(o *Observation) { o.Line = 2 }), was("a", none), // Three lines that are the same.
		was("b", func(o *Observation) { o.Result = Unknown }),
		was("c", func(o *Observation) { o.Ignored = true }),
		was("d", func(o *Observation) { o.Context = "test" }),
		was("e", func(o *Observation) { o.Locator = "src/large.go" }),
		was("f", func(o *Observation) { o.Parameter, o.Bits = "1024", 1024 }),
		was("g", func(o *Observation) { o.Locator, o.Algorithm, o.Line = "a\n::error::b", "R|A\n", 5 }),
	}
	check := func() *Run {
		run := NewRun("code", "synthetic", "test")
		run.Add(Observation{MatchKey: "a", Result: AtRisk})
		run.Skip("src/large.go", "too large")
		return run
	}
	run := check()
	if known, _ := run.CompareWith(BaselineOf(earlier, Coverage{})); known != 1 || len(run.Gone) != 4 {
		t.Fatalf("%d known, %+v", known, run.Gone)
	}
	for i, want := range []Gone{{"src/a.go", 2, "RSA", ""}, {"src/a.go", 3, "RSA", ""}, {"src/a.go", 3, "RSA", "1024"}, {"unknown", 0, "unknown", ""}} {
		if run.Gone[i] != want {
			t.Errorf("%+v, want %+v", run.Gone[i], want)
		}
	}
	counted := check()
	counted.Counted = []string{"test"}
	if counted.CompareWith(BaselineOf(earlier, Coverage{})); len(counted.Gone) != 5 {
		t.Errorf("%+v", counted.Gone)
	}
	// A check that stopped early cannot say what is gone.
	stopped := check()
	stopped.Skip(WholeTree, "time limit")
	if stopped.CompareWith(BaselineOf(earlier, Coverage{})); len(stopped.Gone) != 0 {
		t.Errorf("%+v", stopped.Gone)
	}
	// One without any file left can.
	empty := NewRun("code", "synthetic", "test")
	empty.Skip(WholeTree, NothingToCheck)
	if empty.CompareWith(BaselineOf(earlier[:3], Coverage{})); len(empty.Gone) != 3 {
		t.Errorf("%+v", empty.Gone)
	}
}

// What was not read is not gone, and what the earlier check did not read can be
// old. Either report can hide the names that the other one shows.
// The same line can be in a test and in the product of one file.
func TestBaselineOfTests(t *testing.T) {
	line := func(context string) Observation { return Observation{MatchKey: "a", Result: AtRisk, Context: context} }
	for name, tc := range map[string]struct {
		before, after, counted []string
		fresh, gone            int
	}{
		"one more in the product":         {[]string{"test"}, []string{"", "test"}, nil, 1, 0},
		"it moved to the product":         {[]string{"test"}, []string{""}, nil, 1, 0},
		"it moved to a test":              {[]string{""}, []string{"test"}, nil, 0, 0},
		"both stay":                       {[]string{"", "test"}, []string{"test", ""}, nil, 0, 0},
		"only the test stays":             {[]string{"", "test"}, []string{"test"}, nil, 0, 1},
		"a test comes before it":          {[]string{""}, []string{"test", ""}, nil, 0, 0},
		"a test comes after it":           {[]string{""}, []string{"", "test"}, nil, 0, 0},
		"two tests, one more product":     {[]string{"", "test"}, []string{"test", "", "test", ""}, nil, 1, 0},
		"tests count, so nothing changed": {[]string{"test"}, []string{""}, []string{"test"}, 0, 0},
	} {
		var before []Observation
		for _, context := range tc.before {
			before = append(before, line(context))
		}
		run := NewRun("code", "synthetic", "test")
		for _, context := range tc.after {
			run.Add(line(context))
		}
		run.Counted = tc.counted
		run.CompareWith(BaselineOf(before, Coverage{}))
		fresh := 0
		for _, item := range run.Observations {
			if run.Gates(item) {
				fresh++
			}
		}
		if fresh != tc.fresh || len(run.Gone) != tc.gone {
			t.Errorf("%s: %d new, %d gone", name, fresh, len(run.Gone))
		}
	}
}

func TestUnreadPlaces(t *testing.T) {
	const folder, file = "directory depth budget exceeded", "metadata file is unavailable or exceeds the read budget"
	for _, tc := range []struct {
		gap, reason, locator string
		unread               bool
	}{
		{"src", folder, "src/deep/a.go", true},
		{"src", folder, "src2/a.go", false},
		{".", "entry budget is too small to enumerate this directory deterministically", "a.go", true},
		{"src/a.go", file, "src/a.go", true},
		{"src/a.go", file, "src/b.go", false},
		{Locator("src", false), folder, "src/deep/a.go", true},
		{Locator("src/a.go", false), file, "src/a.go", true},
		{"src/a.go", file, Locator("src/a.go", false), true},
		{"src/a.go", file, Locator("src/b.go", false), false},
		{"src", folder, Locator("src2/a.go", false), true}, // Nobody can say where this one is.
		{"src", "entry budget is too small to enumerate this directory deterministically", Locator("src/a.go", false), true},
		{"src", folder, strings.Repeat("src/", 100) + "a.go", false},
		{"src", folder, "/", false},
		{"lib", "symbolic link skipped", "lib/a.py", true}, // It was a folder before.
		{"lib", "symbolic link skipped", Locator("lib/a.py", false), true},
	} {
		coverage := Coverage{Skipped: []Skip{{tc.gap, tc.reason}}}
		item := Observation{MatchKey: "a", Locator: tc.locator, Algorithm: "RSA", Result: AtRisk}
		run := NewRun("code", "synthetic", "test")
		run.Coverage = coverage
		if run.CompareWith(BaselineOf([]Observation{item}, Coverage{})); (len(run.Gone) == 0) != tc.unread {
			t.Errorf("%+v: gone %+v", tc, run.Gone)
		}
		run = NewRun("code", "synthetic", "test")
		run.Add(item)
		if known, unsure := run.CompareWith(BaselineOf(nil, coverage)); known != 0 || (unsure == 1) != tc.unread {
			t.Errorf("%+v: %d unsure", tc, unsure)
		}
		run.Observations[0].Ignored = true
		if _, unsure := run.CompareWith(BaselineOf(nil, coverage)); unsure != 0 {
			t.Errorf("%+v: an ignored finding does not count", tc)
		}
	}
}

// Version 0.21.0 had all curves that code seldom names as one finding of a line.
func TestBaselineWithoutNamesOfCurves(t *testing.T) {
	line := Observation{Source: "python_source", Kind: "INFERRED", Algorithm: "ECC", Locator: "a.py", Line: 3, Result: AtRisk, Reason: "x", MatchKey: "line", LineKey: "line"}
	with := func(name string) Observation {
		item := line
		item.Parameter, item.Bits = RareCurve(name)
		item.MatchKey = GivenBy(item)
		return item
	}
	for rules, want := range map[string]int{"version-three.28": 2, RuleVersion: 0} {
		data, err := json.Marshal(map[string]any{"mode": "code", "rules": rules, "observations": []Observation{line}})
		if err != nil {
			t.Fatal(err)
		}
		baseline, err := ReadBaseline(data)
		if err != nil {
			t.Fatal(err)
		}
		run := NewRun("code", "local source tree", "test")
		for _, item := range []Observation{with("sect283r1"), with("sect163k1")} {
			run.Add(item)
		}
		if known, _ := run.CompareWith(baseline); known != want {
			t.Errorf("%s: %d known, want %d: %+v", rules, known, want, run.Observations)
		}
	}
	name := Observation{Source: "ruby_source", Algorithm: "ECC", Parameter: "brainpoolP320r1", Bits: 320}
	if old := (Observation{Source: "ruby_source", Algorithm: "ECC", Parameter: "other"}); MatchKey(name, "a.rb", "x") == MatchKey(old, "a.rb", "x") {
		t.Error("Ruby had names before")
	}
}

// Many keys with the same first line, all with another size now.
func TestBaselineWithManySizes(t *testing.T) {
	const many = 20000
	sizes := func(from int) []Observation {
		var out []Observation
		for i := range many {
			out = append(out, Observation{Source: "javascript_source", Kind: "INFERRED", Algorithm: "RSA", Bits: from + 2*i, Locator: "a.js", Line: i + 1, Result: AtRisk, Reason: "x", MatchKey: "same"})
		}
		return out
	}
	run := &Run{Observations: sizes(1)}
	start := time.Now()
	if known, _ := run.CompareWith(BaselineOf(sizes(0), Coverage{})); known != many || len(run.Gone) != 0 {
		t.Errorf("%d known, %d gone", known, len(run.Gone))
	}
	if took := time.Since(start); took > 10*time.Second {
		t.Errorf("it took %s", took)
	}
}

func TestReadBaseline(t *testing.T) {
	for text, want := range map[string]error{"{": ErrNoReport, "{}": ErrNoReport, `{"observations": [{"id": "a"}]}`: ErrNoKeys, `{"observations": []}`: nil,
		`{"observations": [{"match_key": "a"}]}`: nil} {
		if _, err := ReadBaseline([]byte(text)); !errors.Is(err, want) {
			t.Errorf("%s: %v", text, err)
		}
	}
	for reason, partial := range map[string]bool{"time limit": true, NothingToCheck: false} {
		got, err := ReadBaseline([]byte(`{"observations": [], "coverage": {"skipped": [{"locator": "source tree", "reason": "` + reason + `"}]}}`))
		if err != nil || got.Partial != partial || !got.Empty() {
			t.Errorf("%s: %+v %v", reason, got, err)
		}
	}
	if got := plainly(strings.Repeat("a", 61)); got != "unknown" {
		t.Error(got)
	}
}
