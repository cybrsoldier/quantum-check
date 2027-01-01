// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func TestCurveBits(t *testing.T) {
	for _, tc := range []struct {
		algorithm, parameter string
		given, bits          int
		curve, small         bool
	}{
		{"ECC", "P-256", 256, 256, true, true},
		{"ECC", "P-256", 0, 256, true, true},
		{"ECC", "P-224", 0, 224, true, true},
		{"ECC", "P-384", 0, 384, true, false},
		{"ECC", "P-521", 0, 521, true, false},
		{"ECC", "secp256k1", 0, 256, true, true},
		{"ECC", "brainpoolP384r1", 0, 384, true, false},
		{"ECC", "BN254", 0, 254, true, true},
		{"ECC", "BLS12-381", 0, 381, true, true},
		{"ECC", "SM2", 0, 256, true, true},
		{"ECC", "curve25519", 0, 255, true, true},
		{"ECC", "ed448", 0, 448, true, false},
		{"ECC", "x448", 0, 448, true, false},
		{"ECC", "", 0, 0, true, false},
		{"ECC", "", 256, 256, true, true},
		{"Ed25519", "", 0, 255, true, true},
		{"X25519", "", 0, 255, true, true},
		{"CurveP256", "", 0, 256, true, true},
		{"CurveP384", "", 0, 384, true, false},
		{"CurveP521", "", 0, 521, true, false},
		{"X25519MLKEM768", "", 0, 0, false, false},
		{"RSA", "", 256, 0, false, false},
		{"DH", "", 0, 0, false, false},
		{"", "", 0, 0, false, false},
	} {
		item := Observation{Algorithm: tc.algorithm, Parameter: tc.parameter, Bits: tc.given}
		if bits, curve := CurveBits(item); bits != tc.bits || curve != tc.curve || SmallCurve(item) != tc.small {
			t.Errorf("%s %s: %d, %v, small %v", tc.algorithm, tc.parameter, bits, curve, SmallCurve(item))
		}
	}
}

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
