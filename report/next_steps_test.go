// SPDX-License-Identifier: Apache-2.0

package report

import (
	"slices"
	"strings"
	"testing"

	"github.com/cybrsoldier/quantum-check/engine"
)

func TestNextSteps(t *testing.T) {
	risk := func(algorithm, parameter, purpose string) engine.Observation {
		return engine.Observation{Algorithm: algorithm, Parameter: parameter, Purpose: purpose, Result: engine.AtRisk}
	}
	for _, tc := range []struct {
		item engine.Observation
		want string
	}{
		{risk("DH", "", "key_establishment"), "agreement"},
		{risk("X25519", "", "key_generation"), "agreement"},
		{risk("ECC", "x25519", "key_generation"), "agreement"},
		{risk("ECC", "P-256", "key_establishment"), "agreement"},
		{risk("RSA", "", "key_generation"), "key"},
		{risk("RSA", "", "unknown"), "key"}, // Encryption, or either of the two.
		{risk("ECC", "P-256", "key_generation"), "key"},
		{risk("RSA", "", "signature"), "signature"},
		{risk("RSA", "rsa-pss", "key_generation"), "signature"},
		{risk("ECC", "ed448", "key_generation"), "signature"},
		{risk("Ed25519", "", "key_generation"), "signature"},
		{risk("DSA", "", "key_generation"), "signature"},
		{engine.Observation{Source: "solidity_source", Algorithm: "ECC", Parameter: "secp256k1", Purpose: "signature", Result: engine.AtRisk}, "contract"},
		{engine.Observation{Algorithm: "ECC", Parameter: "BN254", Purpose: "unknown", Result: engine.AtRisk, Reason: engine.PairingReason}, "proof"},
		{risk("SHA-1", "", "signature"), "old"},
		{risk("legacy TLS", "", "protocol_configuration"), "old"},
		{risk("TLS", "", "protocol_configuration"), "agreement"}, // TLS 1.3 is not allowed, and the new key exchange needs it.
		{engine.Observation{Algorithm: "TLS", ProtocolVersion: "1.2", Result: engine.Unknown, Reason: engine.NoTLS13 + "; more words"}, "agreement"},
		{risk(engine.SecretShown, "", "protocol_configuration"), "secret"},
		{engine.Observation{Algorithm: "SHA-256", Purpose: "unknown", Result: engine.Unknown}, "unknown"},
		{engine.Observation{Algorithm: "ML-KEM", Result: engine.Unknown, Reason: engine.NewMethodReason}, ""},
		{engine.Observation{Algorithm: "Kyber", Result: engine.Unknown, Reason: engine.DraftReason}, ""},
		{engine.Observation{Algorithm: "X25519", Result: engine.Unknown, Reason: engine.HybridReason}, ""},
		{engine.Observation{Package: "jose", Purpose: "dependency_inventory", Result: engine.Unknown}, ""},
	} {
		if got := stepFor(tc.item); got != tc.want {
			t.Errorf("%+v: got %q, want %q", tc.item, got, tc.want)
		}
		if tc.want != "" && !slices.ContainsFunc(steps, func(s struct{ kind, text string }) bool { return s.kind == tc.want }) {
			t.Errorf("%q has no words", tc.want)
		}
	}
	run := engine.NewRun("code", "synthetic", "test")
	for range 3 {
		run.Add(risk("RSA", "", "key_generation"))
		run.Add(risk("MD5", "", "mac"))
	}
	run.Limitations = []string{"a note"}
	write := func() string {
		var text strings.Builder
		if err := Write(&text, run, "text"); err != nil {
			t.Fatal(err)
		}
		return text.String()
	}
	// Each step once, the most urgent first, and apart from the notes.
	if want := "\nnext steps\n  1. " + stepText("old") + "\n  2. " + stepText("key") + "\n  As a list of tasks: save this report with --format json, then quantum-check plan <report>\n\n  Scope note: a note\n"; !strings.Contains(write(), want) {
		t.Fatal(write())
	}
	// A curve that NIST ends first has a line of its own, after the key exchange.
	for _, tc := range []struct {
		item engine.Observation
		want bool
	}{{risk("ECC", "P-256", "signature"), true}, {risk("Ed25519", "", "signature"), true}, {risk("ECC", "P-384", "signature"), false}, {risk("ECC", "", "signature"), false}, {with(risk("ECC", "P-192", "signature"), func(o *engine.Observation) { o.Bits = 192 }), false}} {
		run.Observations = nil
		run.Add(risk("DH", "", "key_establishment"))
		run.Add(tc.item)
		text := write()
		if got := strings.Contains(text, stepText("agreement")+"\n  2. "+stepText("curves")); got != tc.want {
			t.Errorf("%s %s: %v\n%s", tc.item.Algorithm, tc.item.Parameter, got, text)
		}
	}
	run.Observations = nil
	if strings.Contains(write(), "next steps") {
		t.Fatal("steps without a finding")
	}
	run.Add(risk("RSA", "", "signature"))
	run.Mode = "web"
	if strings.Contains(write(), "next steps") {
		t.Fatal("steps for a website check")
	}
}
