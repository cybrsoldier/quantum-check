// SPDX-License-Identifier: Apache-2.0

package cbom

import (
	"strings"
	"testing"

	"github.com/cybrsoldier/quantum-check/engine"
)

func TestOneOfSeveralInTheInventory(t *testing.T) {
	run := engine.NewRun("code", "synthetic", "test")
	item := engine.Observation{Source: "python_source", Locator: "keys.py", Line: 3, Algorithm: "RSA", Bits: 1024, Purpose: "key_generation", Kind: "INFERRED", Result: engine.AtRisk, OneOfSeveral: true}
	run.Add(item)
	item.Bits, item.Line, item.OneOfSeveral = 2048, 9, false
	run.Add(item)
	data, err := Build(run)
	if err != nil {
		t.Fatal(err)
	}
	if text := strings.Join(strings.Fields(string(data)), " "); strings.Count(text, `"name": "quantum-check:oneOfSeveral", "value": "true"`) != 1 {
		t.Error(text)
	}
}
