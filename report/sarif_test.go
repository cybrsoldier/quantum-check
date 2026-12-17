// SPDX-License-Identifier: Apache-2.0

package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/cybrsoldier/quantum-check/engine"
)

func TestSARIF(t *testing.T) {
	run := engine.NewRun("code", "synthetic", "1.2.3")
	for _, item := range []engine.Observation{
		{Locator: "old@1.conf", Line: 4, Algorithm: "legacy TLS", Result: engine.AtRisk},
		{Locator: "small.crt", Algorithm: "RSA", Bits: 1024, Result: engine.AtRisk, NotAfter: "2020-01-01T00:00:00Z"},
		{Locator: "a.go", Line: 9, Algorithm: "RSA", Purpose: "signature", Result: engine.AtRisk},
		{Locator: "b.go", Line: 1, Algorithm: "SHA-256", Result: engine.Unknown},
		{Locator: "c.go", Line: 1, Algorithm: "ML-KEM", Result: engine.Unknown, Reason: engine.NewMethodReason},
	} {
		run.Add(item)
	}
	run.MarkExpiry(30)
	run.Skip("d.go", "too large")
	data, err := SARIF(run, "my api")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Version string
		Runs    []sarifRun
	}
	if err := json.Unmarshal(data, &file); err != nil || file.Version != "2.1.0" || len(file.Runs) != 1 {
		t.Fatal(err, string(data))
	}
	out := file.Runs[0]
	var got []string
	for _, result := range out.Results {
		rule := out.Tool.Driver.Rules[result.RuleIndex]
		if rule.ID != result.Rule || rule.Help.Text == "" || result.Message.Text == "" || result.Level == "error" || rule.Properties.Severity >= "7" {
			t.Errorf("%+v", result)
		}
		place := result.Locations[0].Physical
		if place.Region.StartLine < 1 {
			t.Error("a place needs a line")
		}
		got = append(got, result.Rule+" "+place.Artifact.URI)
	}
	want := "weak-method my%20api/old@1.conf,small-rsa-key my%20api/small.crt,certificate-expiry my%20api/small.crt,classical-signature my%20api/a.go"
	if strings.Join(got, ",") != want {
		t.Fatalf("got %s\nwant %s", strings.Join(got, ","), want)
	}
	if len(out.Invocations[0].Notices) != 1 {
		t.Error("what could not be checked is missing")
	}
	data, _ = SARIF(engine.NewRun("code", "synthetic", "1.2.3"), "")
	if !bytes.Contains(data, []byte(`"results": []`)) {
		t.Error("a clean run needs an empty list, so that old findings close")
	}
}

func TestCertificateDates(t *testing.T) {
	now := time.Date(2030, 1, 10, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct{ end, expiry, note string }{
		{"2030-01-10T11:59:59Z", engine.Expired, "Expired on 2030-01-10"},
		{"2030-01-10T13:00:00Z", engine.EndsSoon, "Ends in less than a day, on 2030-01-10"},
		{"2030-01-11T13:00:00Z", engine.EndsSoon, "Ends in 1 day, on 2030-01-11"},
		{"2030-02-09T11:00:00Z", engine.EndsSoon, "Ends in 29 days, on 2030-02-09"},
		{"2030-02-09T13:00:00Z", "", ""},
		{"", "", ""},
	} {
		run := engine.NewRun("code", "synthetic", "test")
		run.StartedAt = now
		run.Add(engine.Observation{Algorithm: "RSA", NotBefore: "x", NotAfter: tc.end, Result: engine.Unknown})
		run.TLS = []engine.TLSObservation{{NotAfter: tc.end}}
		run.MarkExpiry(30)
		if item := run.Observations[0]; item.Expiry != tc.expiry || item.Result != engine.Unknown || run.TLS[0].Expiry != tc.expiry {
			t.Errorf("%s: %+v", tc.end, item)
		}
		var text strings.Builder
		if err := Write(&text, run, "text"); err != nil {
			t.Fatal(err)
		}
		if tc.note != "" && strings.Count(text.String(), tc.note) != 2 {
			t.Errorf("%q is missing:\n%s", tc.note, text.String())
		}
		if (tc.note != "") != strings.Contains(text.String(), stepText("expiry")) {
			t.Error("wrong next step")
		}
	}
}
