// SPDX-License-Identifier: Apache-2.0

package report

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/cybrsoldier/quantum-check/engine"
)

// progressRun has the same places each time. What stands in them differs.
func progressRun(day int, change func(run *engine.Run), items ...engine.Observation) *engine.Run {
	run := engine.NewRun("code", "local source tree", "test")
	run.StartedAt = time.Date(2026, 12, day, 9, 0, 0, 0, time.UTC)
	run.Coverage = engine.Coverage{Visited: 9, Selected: 9, Checked: 9}
	for _, item := range items {
		run.Add(item)
	}
	if change != nil {
		change(run)
	}
	return run
}

func TestProgress(t *testing.T) {
	old := engine.Observation{Source: "server_settings", Kind: "CONFIGURED", Purpose: "protocol_configuration", Algorithm: "legacy TLS", ProtocolVersion: "1.1", Locator: "nginx.conf", Line: 4, Result: engine.AtRisk, Fix: "nginx", MatchKey: "a"}
	small := engine.Observation{Source: "python_source", Kind: "INFERRED", Purpose: "key_generation", Algorithm: "RSA", Bits: 1024, Locator: "keys.py", Line: 7, Result: engine.AtRisk, MatchKey: "b"}
	one := engine.Observation{Source: "go_source", Kind: "INFERRED", Purpose: "signature", Algorithm: "RSA", Locator: "a.go", Line: 1, Result: engine.AtRisk, MatchKey: "c"}
	two := one
	two.Locator, two.MatchKey = "b.go", "d"
	hash := engine.Observation{Source: "javascript", Kind: "INFERRED", Purpose: "unknown", Algorithm: "MD5", Locator: "login.js", Line: 7, Result: engine.Unknown, MatchKey: "e"}
	settled := hash
	settled.Ignored, settled.IgnoreReason = true, "names a picture"
	large := small
	large.Bits = 3072
	unread := func(names ...string) func(run *engine.Run) {
		return func(run *engine.Run) {
			for _, name := range names {
				run.Coverage.Checked--
				run.Skip(name, "the file could not be read")
			}
		}
	}
	first := progressRun(1, nil, old, small, one, two, hash)
	for _, tc := range []struct {
		name string
		now  *engine.Run
		line string
		tick int // Tasks and questions with a tick.
	}{
		{"nothing is done", progressRun(30, nil, old, small, one, two, hash), "0 of 3 tasks done since 1 December 2026 · 3 still open · 0 of 1 question settled", 0},
		{"a setting and a half", progressRun(30, nil, small, two, hash), "1 of 3 tasks done since 1 December 2026 · 1 partly done · 1 still open · 0 of 1 question settled", 1},
		{"a larger key and an answer", progressRun(30, nil, old, large, one, two, settled), "1 of 3 tasks done since 1 December 2026 · 2 still open · 1 of 1 question settled", 2},
		{"all", progressRun(30, nil), "3 of 3 tasks done since 1 December 2026 · 1 of 1 question settled", 4},
		{"one file was not read", progressRun(30, unread("a.go"), two), "2 of 3 tasks done since 1 December 2026 · 1 still open · 1 of 1 question settled", 3},
		{"and the other is repaired", progressRun(30, unread("a.go")), "2 of 3 tasks done since 1 December 2026 · 1 partly done · 1 of 1 question settled", 3},
		{"two files were not read", progressRun(30, unread("a.go", "b.go")), "2 of 3 tasks done since 1 December 2026 · 1 could not be checked again · 1 of 1 question settled", 3},
	} {
		plan := MakePlan(tc.now, "now.json")
		plan.Progress = ProgressSince(first, tc.now, "before.json")
		tc.now.Progress = &plan.Progress.Progress
		var text bytes.Buffer
		if err := Write(&text, tc.now, "text"); err != nil || !strings.Contains(text.String(), "\nProgress: "+tc.line+"\n") {
			t.Errorf("%s: %v\n%s", tc.name, err, text.String())
		}
		short, _, _ := strings.Cut(tc.line, " since")
		if badge, err := Badge(tc.now, false); err != nil || !strings.Contains(string(badge), "quantum check: "+short+" · ") {
			t.Errorf("%s: %v\n%s", tc.name, err, badge)
		}
		if page, err := HTML(tc.now, false); err != nil || !strings.Contains(string(page), "<b>"+short+" since 1 December 2026</b> · ") {
			t.Errorf("%s: %v", tc.name, err)
		}
		words := string(plan.Markdown(0))
		if !strings.Contains(words, "**Progress: "+short+" since 1 December 2026.** ") || strings.Count(words, "\n- [x] ") != tc.tick {
			t.Errorf("%s:\n%s", tc.name, words)
		}
	}
	if text := MakePlan(first, "").Markdown(0); strings.Contains(string(text), "Progress") {
		t.Errorf("a plan alone speaks of progress:\n%s", text)
	}
}

// Other options of the second check must not look like work that was done.
func TestProgressIsNotMadeByOptions(t *testing.T) {
	inTest := engine.Observation{Source: "go_source", Kind: "INFERRED", Purpose: "signature", Algorithm: "RSA", Locator: "a_test.go", Line: 1, Result: engine.AtRisk, MatchKey: "c", Context: "test"}
	named := engine.Observation{Source: "go_source", Kind: engine.Named, Purpose: "signature", Algorithm: "ECC", Locator: "b.go", Line: 1, Result: engine.AtRisk, MatchKey: "d"}
	first := progressRun(1, func(run *engine.Run) { run.Counted, run.CountNames = []string{"test", "example"}, true }, inTest, named)
	if got := ProgressSince(first, progressRun(30, nil, inTest, named), ""); got.Tasks != 2 || got.Open != 2 {
		t.Errorf("%+v", got)
	}
	inTest.Ignored = true
	if got := ProgressSince(first, progressRun(30, nil, inTest, named), ""); got.Done != 1 || got.Open != 1 {
		t.Errorf("%+v", got)
	}
}

// A finding that moved is still to do, and the plan names its new place.
func TestProgressOfWhatWasMoved(t *testing.T) {
	old := engine.Observation{Source: "server_settings", Kind: "CONFIGURED", Purpose: "protocol_configuration", Algorithm: "legacy TLS", ProtocolVersion: "1.1", Locator: "server/nginx.conf", Line: 4, Result: engine.AtRisk, Fix: "nginx", MatchKey: "a"}
	other := engine.Observation{Source: "go_source", Kind: "INFERRED", Purpose: "signature", Algorithm: "RSA", Locator: "a.go", Line: 1, Result: engine.AtRisk, MatchKey: "c"}
	now := old
	now.Locator, now.MatchKey = "conf/nginx.conf", "b"
	run := progressRun(30, nil, now, other)
	plan := MakePlan(run, "")
	plan.Progress = ProgressSince(progressRun(1, nil, old, other), run, "")
	if text := string(plan.Markdown(0)); plan.Progress.Done != 0 || plan.Progress.Open != 2 || !strings.Contains(text, " · 1 moved\n  - left: `server/nginx.conf:4 · legacy TLS 1.1 · now in conf/nginx.conf:4`\n") {
		t.Errorf("%+v\n%s", plan.Progress, text)
	}
	if text := WriteOutcomes(plan.Progress.Outcomes); !strings.Contains(text, "\n    moved: server/nginx.conf:4 · ") {
		t.Error(text)
	}
}

// The words of a mistake in a report can have text of that report in them.
func TestReportWithTextInItsMistake(t *testing.T) {
	_, err := ReadRun([]byte("{\"observations\": [], \"budgets\": {\"a\\n```\\n::error::x\\u001b[31m\": \"x\"}}"))
	if err == nil || strings.ContainsAny(err.Error(), "\n\x1b`") || strings.Contains(err.Error(), "::error") {
		t.Errorf("%q", err)
	}
}

func TestProgressSaysWhatIsOdd(t *testing.T) {
	one := engine.Observation{Source: "go_source", Kind: "INFERRED", Purpose: "signature", Algorithm: "RSA", Locator: "a.go", Line: 1, Result: engine.AtRisk, MatchKey: "c"}
	mixed := ProgressSince(progressRun(30, nil), progressRun(1, nil, one), "")
	if len(mixed.Notes) == 0 || !strings.Contains(mixed.Notes[len(mixed.Notes)-1], "newer") {
		t.Errorf("%q", mixed.Notes)
	}
	run := progressRun(2, nil, one)
	run.Progress = &mixed.Progress
	if badge, err := Badge(run, false); err != nil || strings.Contains(string(badge), "tasks") {
		t.Errorf("%v\n%s", err, badge)
	}
	var text bytes.Buffer
	if err := Write(&text, run, "text"); err != nil || !strings.Contains(text.String(), "Progress: no tasks in the report of 30 December 2026\n") {
		t.Errorf("%v\n%s", err, text.String())
	}
	plan := MakePlan(run, "")
	if err := plan.Since([]byte(`{"mode":"code","observations":[]}`), []byte(`{"mode":"web","observations":[]}`), ""); err == nil {
		t.Error("a report of a website went with one of code")
	}
	if err := plan.Since([]byte(`{"mode":"code","observations":[]}`), []byte(`{}`), ""); err == nil {
		t.Error("a file without findings was a report")
	}
}
