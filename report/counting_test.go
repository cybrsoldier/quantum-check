// SPDX-License-Identifier: Apache-2.0

package report

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/cybrsoldier/quantum-check/engine"
)

// countingRun has a finding of each kind that does not count, and one that is
// in the baseline.
func countingRun() *engine.Run {
	no, yes := false, true
	run := engine.NewRun("code", "synthetic", "test")
	for _, item := range []engine.Observation{
		{Locator: "src/a.py", Line: 2, Algorithm: "RSA", Purpose: "signature", Result: engine.AtRisk, Reason: "signs", ReplaceWith: "ML-DSA-65 (FIPS 204)", MatchKey: "k1", New: &yes},
		{Locator: "src/b.py", Line: 3, Algorithm: "RSA", Purpose: "signature", Result: engine.AtRisk, Reason: "signs", MatchKey: "k2", New: &no},
		{Locator: "tests/c.py", Line: 4, Algorithm: "RSA", Purpose: "signature", Result: engine.AtRisk, Reason: "signs", Context: "test", MatchKey: "k3", New: &yes},
		{Locator: "vendor/d.py", Line: 5, Algorithm: "MD5", Purpose: "unknown", Result: engine.Unknown, Reason: "hash", Context: "vendored", MatchKey: "k4", New: &yes},
		{Locator: "src/e.py", Line: 6, Algorithm: "RSA", Purpose: "signature", Result: engine.AtRisk, Reason: "signs", Ignored: true, IgnoredBy: "comment", IgnoreReason: "test vector", MatchKey: "k5", New: &yes},
		{Locator: "gen/f.py", Line: 7, Algorithm: "RSA", Purpose: "signature", Result: engine.AtRisk, Reason: "signs", Ignored: true, IgnoredBy: "file", IgnoreReason: "matches line 1 of .quantum-check-ignore", MatchKey: "k6", New: &yes},
	} {
		run.Add(item)
	}
	return run
}

func TestNotCountedText(t *testing.T) {
	run := countingRun()
	var text strings.Builder
	if err := Write(&text, run, "text"); err != nil {
		t.Fatal(err)
	}
	output := text.String()
	risk, notCounted := strings.Index(output, "\nat risk from quantum\n"), strings.Index(output, "\nnot counted\n")
	if risk < 0 || notCounted < risk || strings.Index(output, "\nunknown\n") > notCounted {
		t.Fatalf("parts out of order:\n%s", output)
	}
	counted, rest := output[risk:notCounted], output[notCounted:]
	for _, want := range []string{"src/a.py:2", "Suggested replacement: ML-DSA-65 (FIPS 204)", "src/b.py:3 · RSA   signature · signs · already in the baseline"} {
		if !strings.Contains(counted, want) {
			t.Errorf("%q is missing from the counted parts:\n%s", want, counted)
		}
	}
	for _, want := range []string{
		"--include-tests and --include-vendored count the ones in tests, examples and copied libraries again",
		"tests/c.py:4 · RSA   signature · signs · at_risk, in test code",
		"vendor/d.py:5 · MD5   unknown · hash · unknown, in a copied library folder",
		"src/e.py:6 · RSA   signature · signs · at_risk, ignored: test vector",
		"gen/f.py:7 · RSA   signature · signs · at_risk, ignored: matches line 1 of .quantum-check-ignore",
	} {
		if !strings.Contains(rest, want) {
			t.Errorf("%q is missing from the part that does not count:\n%s", want, rest)
		}
	}
	// The next steps follow what counts: the unknown hash is only in a copied library.
	if strings.Contains(output, stepText("unknown")) || !strings.Contains(output, stepText("signature")) {
		t.Errorf("wrong next steps:\n%s", output)
	}

	run.Counted = []string{"test", "example", "vendored"}
	text.Reset()
	if err := Write(&text, run, "text"); err != nil {
		t.Fatal(err)
	}
	if output := text.String(); !strings.Contains(output, "Remove the mark or the line in .quantum-check-ignore") || strings.Contains(output, "in test code") {
		t.Errorf("with every folder counted:\n%s", output)
	}

	clean := engine.NewRun("code", "synthetic", "test")
	clean.Add(engine.Observation{Locator: "a.py", Algorithm: "RSA", Result: engine.AtRisk})
	text.Reset()
	if err := Write(&text, clean, "text"); err != nil || strings.Contains(text.String(), "not counted") {
		t.Errorf("a run where all counts has no such part:\n%s", text.String())
	}
}

func TestSARIFCounting(t *testing.T) {
	data, err := SARIF(countingRun(), "")
	if err != nil {
		t.Fatal(err)
	}
	var file struct{ Runs []sarifRun }
	if err := json.Unmarshal(data, &file); err != nil {
		t.Fatal(err)
	}
	out := file.Runs[0]
	if got := out.Properties[AtRiskProperty]; got != 1 {
		t.Errorf("%d at risk, want 1: only src/a.py is new and counts", got)
	}
	var got []string
	for _, result := range out.Results {
		line := result.Locations[0].Physical.Artifact.URI + " " + result.BaselineState
		for _, suppression := range result.Suppressions {
			line += " " + suppression.Kind + ":" + suppression.Justification
		}
		if !strings.HasPrefix(result.Fingerprints["quantumCheck/v1"], "k") {
			t.Errorf("%s has no fingerprint", line)
		}
		got = append(got, line)
	}
	want := []string{
		"src/a.py new",
		"src/b.py unchanged",
		"tests/c.py new external:Not counted: in test code",
		"src/e.py new inSource:Ignored in the code: test vector",
		"gen/f.py new external:Ignored: matches line 1 of .quantum-check-ignore",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if !strings.Contains(out.Results[0].Message.Text, "Suggested replacement: ML-DSA-65 (FIPS 204).") {
		t.Error(out.Results[0].Message.Text)
	}

	// Without a baseline there is no baseline state.
	plain := engine.NewRun("code", "synthetic", "test")
	plain.Add(engine.Observation{Locator: "a.py", Algorithm: "RSA", Purpose: "signature", Result: engine.AtRisk})
	data, _ = SARIF(plain, "")
	if strings.Contains(string(data), "baselineState") || !strings.Contains(string(data), `"quantum-check/at-risk": 1`) {
		t.Error(string(data))
	}

	// Two identical lines in one file keep two fingerprints, so that a code
	// scanning service does not merge them into one alert.
	twice := engine.NewRun("code", "synthetic", "test")
	for line := range 2 {
		twice.Add(engine.Observation{Locator: "a.py", Line: line + 1, Algorithm: "RSA", Purpose: "signature", Result: engine.AtRisk, MatchKey: "same"})
	}
	data, _ = SARIF(twice, "")
	if err := json.Unmarshal(data, &file); err != nil {
		t.Fatal(err)
	}
	first, second := file.Runs[0].Results[0].Fingerprints["quantumCheck/v1"], file.Runs[0].Results[1].Fingerprints["quantumCheck/v1"]
	if first != "same/signature:1" || second != "same/signature:2" {
		t.Errorf("fingerprints %q and %q", first, second)
	}
}
