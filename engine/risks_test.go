// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func TestRisks(t *testing.T) {
	weak, quantum, both := []string{WeakToday}, []string{Quantum}, []string{WeakToday, Quantum}
	for _, tc := range []struct {
		algorithm string
		bits      int
		result    string
		want      []string
	}{
		{"MD5", 0, AtRisk, weak},
		{"SHA-1", 0, AtRisk, weak},
		{"HMAC-SHA-1", 0, AtRisk, weak},
		{"DES", 0, AtRisk, weak},
		{"3DES", 0, AtRisk, weak},
		{"RC4", 0, AtRisk, weak},
		{"legacy TLS", 0, AtRisk, weak},
		{"RSA", 1024, AtRisk, both},
		{"RSA", 2047, AtRisk, both},
		{"RSA", 2048, AtRisk, quantum},
		{"RSA", 0, AtRisk, quantum}, // Without a size nobody can say that it is small.
		{"DSA", 1024, AtRisk, both},
		{"DH", 1024, AtRisk, both},
		{"DH", 2048, AtRisk, quantum},
		{"ECC", 192, AtRisk, both},
		{"ECC", 224, AtRisk, quantum},
		{"ECC", 256, AtRisk, quantum},
		{"X25519", 0, AtRisk, quantum},
		{"Ed25519", 0, AtRisk, quantum},
		{"MD5", 0, Unknown, nil}, // Nobody knows yet if it protects something.
		{"RSA", 1024, Unknown, nil},
		{"X25519MLKEM768", 0, Ready, nil},
	} {
		run := NewRun("code", "synthetic", "test")
		run.Add(Observation{Algorithm: tc.algorithm, Bits: tc.bits, Result: tc.result})
		if got := run.Observations[0].Risks; !slices.Equal(got, tc.want) {
			t.Errorf("%s %d %s: %v, want %v", tc.algorithm, tc.bits, tc.result, got, tc.want)
		}
		data, _ := json.Marshal(run.Observations[0])
		if strings.Contains(string(data), `"risks"`) != (tc.want != nil) {
			t.Errorf("%s", data)
		}
	}
}
