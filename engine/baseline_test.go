// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"errors"
	"strings"
	"testing"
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
	if known := run.CompareWith(BaselineOf(earlier, Coverage{})); known != 1 || len(run.Gone) != 4 {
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
