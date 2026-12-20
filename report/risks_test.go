// SPDX-License-Identifier: Apache-2.0

package report

import (
	"strings"
	"testing"

	"github.com/cybrsoldier/quantum-check/engine"
)

// What is weak today stands before what a quantum computer could break, and a
// finding with both is listed once.
func TestWeakTodayText(t *testing.T) {
	no := false
	run := engine.NewRun("code", "synthetic", "test")
	for _, item := range []engine.Observation{
		{Locator: "a.py", Line: 1, Algorithm: "RSA", Purpose: "signature", Result: engine.AtRisk, Reason: "signs"},
		{Locator: "small.crt", Algorithm: "RSA", Purpose: "certificate", Bits: 1024, Result: engine.AtRisk, Reason: "small", New: &no},
		{Locator: "nginx.conf", Line: 4, Algorithm: "legacy TLS", Purpose: "protocol_configuration", Result: engine.AtRisk, Reason: "TLS 1.0"},
		{Locator: "b.py", Line: 2, Algorithm: "MD5", Purpose: "unknown", Result: engine.Unknown, Reason: "hash"},
		{Locator: "c.py", Line: 3, Algorithm: "SHA-256", Purpose: "unknown", Result: engine.Unknown, Reason: "hash"},
		{Locator: "d.py", Line: 5, Algorithm: "RSA", Purpose: "signature", Result: engine.AtRisk, Reason: "signs", IgnoreUntil: "2026-06-30"},
		{Locator: "e.py", Line: 6, Algorithm: "RSA", Purpose: "signature", Result: engine.AtRisk, Reason: "signs", Ignored: true, IgnoredBy: "comment", IgnoreReason: "old tills", IgnoreUntil: "2027-06-30"},
	} {
		run.Add(item)
	}
	var text strings.Builder
	if err := Write(&text, run, "text"); err != nil {
		t.Fatal(err)
	}
	output := text.String()
	parts := map[string]string{}
	last := -1
	for _, head := range []string{"ready", "weak today", "at risk from quantum", "unknown", "not counted"} {
		start := strings.Index(output, "\n"+head+"\n")
		if start < last || start < 0 {
			t.Fatalf("%q is missing or out of order:\n%s", head, output)
		}
		last = start
		parts[head], _, _ = strings.Cut(output[start+1:], "\n\n")
	}
	for _, want := range [][2]string{
		{"weak today", "small.crt · RSA   certificate · small · also at risk from quantum · already in the baseline"},
		{"weak today", "nginx.conf:4 · legacy TLS   protocol_configuration · TLS 1.0\n"},
		{"at risk from quantum", "a.py:1 · RSA   signature · signs\n"},
		{"at risk from quantum", "d.py:5 · RSA   signature · signs · the ignore mark ended on 2026-06-30"},
		{"unknown", "b.py:2 · MD5   unknown · hash · weak today if it protects something"},
		{"unknown", "c.py:3 · SHA-256   unknown · hash"},
		{"not counted", "e.py:6 · RSA   signature · signs · at_risk, ignored until 2027-06-30: old tills"},
	} {
		line := strings.TrimSuffix(want[1], "\n")
		if !strings.Contains(parts[want[0]]+"\n", want[1]) || strings.Count(output, line) != 1 {
			t.Errorf("%q is not once in %q:\n%s", want[1], want[0], output)
		}
	}
	data, err := SARIF(run, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"The ignore mark ended on 2026-06-30", "Ignored in the code until 2027-06-30: old tills"} {
		if strings.Count(string(data), want) != 1 {
			t.Errorf("%q is missing from the SARIF file", want)
		}
	}
	if strings.Count(string(data), `"suppressions"`) != 1 {
		t.Error("a mark that ended must not close an alert")
	}

	// Without anything weak there is no such part.
	plain := engine.NewRun("code", "synthetic", "test")
	text.Reset()
	if err := Write(&text, plain, "text"); err != nil || strings.Contains(text.String(), "weak today") {
		t.Error(err, text.String())
	}
}
