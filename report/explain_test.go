// SPDX-License-Identifier: Apache-2.0

package report

import (
	"strings"
	"testing"

	"github.com/cybrsoldier/quantum-check/engine"
)

func TestExplain(t *testing.T) {
	for _, test := range []struct {
		name    string
		item    engine.Observation
		finding string
		want    []string
	}{
		{"small RSA key", engine.Observation{Algorithm: "RSA", Bits: 1024, Purpose: "key_generation", Locator: "a.py", Line: 3, Result: engine.AtRisk, Reason: "a call.", Fix: "python"},
			"a.py:3: RSA, 1024 bits, key generation, at risk", []string{"weak already today", "quantum computer could break it", "How it was found: a call.", "Small keys"}},
		{"old hash", engine.Observation{Algorithm: "MD5", Purpose: "hash", Locator: "b.go", Result: engine.AtRisk},
			"b.go: MD5, hash, at risk", []string{"weak already today", "Old settings and hashes"}},
		{"unknown", engine.Observation{Algorithm: "TLS", Purpose: "unknown", Locator: "nginx.conf", Result: engine.Unknown},
			"nginx.conf: TLS, unknown", []string{"could not tell", "ask someone who knows this code"}},
		{"library", engine.Observation{Algorithm: "RSA", Package: "node-rsa", Version: "1.1.1", Locator: "package.json", Result: engine.AtRisk, Ignored: true, IgnoreReason: "only tests"},
			"package.json: RSA node-rsa 1.1.1, at risk", []string{"marked as checked: only tests."}},
	} {
		t.Run(test.name, func(t *testing.T) {
			got := Explain(test.item)
			if got.Finding != test.finding {
				t.Errorf("finding %q, want %q", got.Finding, test.finding)
			}
			all := strings.Join(append(got.Why, got.NextSteps...), "\n")
			for _, want := range test.want {
				if !strings.Contains(all, want) {
					t.Errorf("%q is missing from:\n%s", want, all)
				}
			}
		})
	}
	if got := Explain(engine.Observation{Algorithm: "RSA", Result: engine.AtRisk, Fix: "python"}); got.Guide != "python" || got.GuideName == "" {
		t.Errorf("guide %+v", got)
	}
	if got := Explain(engine.Observation{Algorithm: "RSA", Result: engine.AtRisk, Fix: "../x"}); got.Guide != "" {
		t.Errorf("an unknown guide was named: %+v", got)
	}
}

func TestExplainWithoutAPlace(t *testing.T) {
	if got := Explain(engine.Observation{Algorithm: "RSA", Result: engine.AtRisk}).Finding; got != "RSA, at risk" {
		t.Errorf("finding %q", got)
	}
}

// What does not count needs no step.
func TestExplainWhatDoesNotCount(t *testing.T) {
	open := Explain(engine.Observation{Purpose: "signature", Kind: engine.Inventory, Reason: engine.KeyReason, Result: engine.Unknown, Locator: "a.py"})
	if why := strings.Join(open.Why, " "); len(open.NextSteps) != 0 || !strings.Contains(why, "not clear which one") || strings.Contains(why, "nothing to do") {
		t.Errorf("open: %+v", open)
	}
	for kind, want := range map[string]string{engine.Inventory: "nothing to do", engine.Named: "only names it"} {
		got := Explain(engine.Observation{Algorithm: "SHA-256", Kind: kind, Result: engine.Unknown, Locator: "a.py"})
		if len(got.NextSteps) != 0 || !strings.Contains(strings.Join(got.Why, " "), want) || strings.Contains(strings.Join(got.Why, " "), "should decide") {
			t.Errorf("%s: %+v", kind, got)
		}
	}
}
