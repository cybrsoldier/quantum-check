// SPDX-License-Identifier: Apache-2.0

package report

import (
	"bytes"
	"os"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/cybrsoldier/quantum-check/engine"
)

// The official schema is not part of this repository. The tests on GitHub
// fetch it and give its place in SARIF_SCHEMA.
func TestSARIFSchema(t *testing.T) {
	place := os.Getenv("SARIF_SCHEMA")
	if place == "" {
		t.Skip("SARIF_SCHEMA does not name the official schema")
	}
	raw, err := os.ReadFile(place)
	if err != nil {
		t.Fatal(err)
	}
	document, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	compiler := jsonschema.NewCompiler()
	const name = "https://example.test/sarif.json"
	if err := compiler.AddResource(name, document); err != nil {
		t.Fatal(err)
	}
	schema, err := compiler.Compile(name)
	if err != nil {
		t.Fatal(err)
	}
	run := riskRun()
	for i := range run.Observations {
		fresh := i%2 == 0
		run.Observations[i].New, run.Observations[i].MatchKey = &fresh, "key"
	}
	run.Observations[5].IgnoredBy, run.Observations[3].Expiry, run.Observations[3].NotAfter = "comment", "expired", "2026-01-01T00:00:00Z"
	run.Skip("a.go", "too large")
	for _, one := range []*engine.Run{run, engine.NewRun("code", "synthetic", "test")} {
		data, err := SARIF(one, "shop")
		if err != nil {
			t.Fatal(err)
		}
		value, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		if err := schema.Validate(value); err != nil {
			t.Errorf("%v\n%s", err, data)
		}
	}
	broken, _ := jsonschema.UnmarshalJSON(bytes.NewReader([]byte(`{"version": "2.1.0"}`)))
	if schema.Validate(broken) == nil {
		t.Error("the schema accepts a file without runs")
	}
}
