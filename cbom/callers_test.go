// SPDX-License-Identifier: Apache-2.0

package cbom

import (
	"strings"
	"testing"

	"github.com/cybrsoldier/quantum-check/engine"
)

// The callers are one entry, because a reader can refuse a name that is there twice.
func TestCallersInTheInventory(t *testing.T) {
	run := engine.NewRun("code", "synthetic", "test")
	run.Add(engine.Observation{Source: "python_source", Locator: "keys.py", Line: 3, Algorithm: "RSA", Bits: 1024, Purpose: "key_generation", Kind: "INFERRED", Result: engine.AtRisk,
		Callers: []engine.Caller{{Locator: "app.py", Line: 4}, {Locator: "web.py", Line: 9}}, MoreCallers: 3})
	data, err := Build(run)
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Join(strings.Fields(string(data)), " ")
	if !strings.Contains(text, `"name": "quantum-check:callers", "value": "app.py:4,web.py:9"`) || !strings.Contains(text, `"name": "quantum-check:moreCallers", "value": "3"`) {
		t.Error(text)
	}
}
