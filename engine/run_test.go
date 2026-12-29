// SPDX-License-Identifier: Apache-2.0

package engine

import "testing"

func TestReplacement(t *testing.T) {
	for _, tc := range []struct {
		item Observation
		want string
	}{
		{Observation{Algorithm: "RSA", Purpose: "signature", Result: AtRisk}, "ML-DSA-65 (FIPS 204)"},
		{Observation{Algorithm: "RSA", Parameter: "rsa-pss", Result: AtRisk}, "ML-DSA-65 (FIPS 204)"},
		{Observation{Algorithm: "RSA", Bits: 4096, Purpose: "key_establishment", Result: AtRisk}, "ML-KEM-768 (FIPS 203), or a hybrid such as X25519MLKEM768 in TLS 1.3"},
		{Observation{Algorithm: "RSA", Bits: 4096, Result: AtRisk}, "ML-KEM-768 (FIPS 203) if it encrypts or exchanges keys, or ML-DSA-65 (FIPS 204) if it signs"},
		// A key that is weak today gets a larger key first.
		{Observation{Algorithm: "RSA", Bits: 2048, Reason: EncryptionReason, Result: AtRisk}, "ML-KEM-768 (FIPS 203) with AES-256-GCM, as in HPKE"},
		{Observation{Source: "terraform", Algorithm: "RSA", Bits: 1024, Purpose: "key_generation", Reason: EncryptionKey + " created by this configuration", Result: AtRisk}, "an RSA key of 3072 bits or more as a stopgap, then ML-KEM-768 (FIPS 203) with AES-256-GCM, as in HPKE"},
		{Observation{Algorithm: "SHA-1", Purpose: "signature", Result: AtRisk}, "SHA-256 or stronger"},
		{Observation{Algorithm: "MD5", Purpose: "mac", Result: AtRisk}, "HMAC-SHA-256"},
		{Observation{Algorithm: "RSA", Bits: 1024, Result: AtRisk}, "an RSA key of 3072 bits or more as a stopgap, then ML-KEM-768 (FIPS 203) if it encrypts or exchanges keys, or ML-DSA-65 (FIPS 204) if it signs"},
		{Observation{Algorithm: "RSA", Bits: 1024, Purpose: "signature", Result: AtRisk}, "an RSA key of 3072 bits or more as a stopgap, then ML-DSA-65 (FIPS 204)"},
		{Observation{Algorithm: "ECC", Parameter: "p-256", Bits: 256, Purpose: "signature", Result: AtRisk}, "ML-DSA-65 (FIPS 204)"},
		{Observation{Algorithm: "ECC", Parameter: "p-384", Bits: 384, Purpose: "signature", Result: AtRisk}, "ML-DSA-65 (FIPS 204)"},
		{Observation{Algorithm: "ECC", Parameter: "p-521", Bits: 521, Purpose: "signature", Result: AtRisk}, "ML-DSA-87 (FIPS 204)"},
		{Observation{Algorithm: "ECC", Bits: 521, Purpose: "key_establishment", Result: AtRisk}, "ML-KEM-1024 (FIPS 203)"},
		{Observation{Algorithm: "ECC", Parameter: "x448", Result: AtRisk}, "ML-KEM-1024 (FIPS 203)"},
		{Observation{Algorithm: "ECC", Parameter: "ed448", Result: AtRisk}, "ML-DSA-87 (FIPS 204)"},
		{Observation{Algorithm: "X25519", Result: AtRisk}, "ML-KEM-768 (FIPS 203), or a hybrid such as X25519MLKEM768 in TLS 1.3"},
		{Observation{Algorithm: "DH", Result: AtRisk}, "ML-KEM-768 (FIPS 203), or a hybrid such as X25519MLKEM768 in TLS 1.3"},
		{Observation{Algorithm: "Ed25519", Result: AtRisk}, "ML-DSA-65 (FIPS 204)"},
		{Observation{Algorithm: "DSA", Result: AtRisk}, "ML-DSA-65 (FIPS 204)"},
		{Observation{Algorithm: "ECC", Purpose: "unknown", Result: Unknown}, "ML-KEM-768 (FIPS 203) if it encrypts or exchanges keys, or ML-DSA-65 (FIPS 204) if it signs"},
		{Observation{Algorithm: "MD5", Result: Unknown}, "SHA-256 or stronger, or for passwords a password hash such as Argon2id, scrypt or PBKDF2"},
		{Observation{Algorithm: "SHA-1", Source: "certificate_signature", Purpose: "signature", Result: AtRisk}, "a new certificate signed with SHA-256 or stronger"},
		{Observation{Algorithm: "HMAC-SHA-1", Result: AtRisk}, "HMAC-SHA-256"},
		{Observation{Algorithm: "3DES", Result: AtRisk}, "AES-256-GCM"},
		{Observation{Algorithm: "RC4", Result: AtRisk}, "AES-256-GCM"},
		{Observation{Algorithm: "legacy TLS", Reason: "TLS 1.0 selected by the configured directive", Result: AtRisk}, "TLS 1.3, which post quantum key exchange needs, or TLS 1.2 at least"},
		{Observation{Source: "server_settings", Algorithm: "legacy TLS", Reason: "export-grade cipher option configured", Result: AtRisk}, "remove it, and use cipher suites with AES-GCM or ChaCha20-Poly1305"},
		// Options in server settings. The reasons are those of a real scan.
		{Observation{Source: "server_settings", Purpose: "protocol_configuration", Algorithm: "RC4", Reason: "RC4 cipher option configured; build support", Result: AtRisk}, "remove it, and use cipher suites with AES-GCM or ChaCha20-Poly1305"},
		{Observation{Source: "server_settings", Purpose: "mac", Algorithm: "MD5", Reason: "MD5 option configured; build support", Result: AtRisk}, "HMAC-SHA-256"},
		{Observation{Source: "server_settings", Purpose: "protocol_configuration", Algorithm: "SHA-1", Reason: "SHA-1 based SSH option configured; build support", Result: AtRisk}, "remove it, and use SSH methods with SHA-256 or stronger"},
		// A blockchain decides which signatures it can check.
		{Observation{Source: "java_source", Algorithm: "ECC", Parameter: "secp256k1", Bits: 256, Purpose: "signature", Result: AtRisk}, "ML-DSA-65 (FIPS 204), or on a blockchain the method that it moves to"},
		{Observation{Source: "solidity_source", Algorithm: "ECC", Parameter: "P-256", Bits: 256, Purpose: "signature", Result: AtRisk}, "the method that your blockchain moves to; until then, keep this check in a part that can be replaced"},
		{Observation{Source: "java_source", Algorithm: "ECC", Parameter: "secp256k1", Bits: 256, Purpose: "key_generation", Result: AtRisk}, "ML-KEM-768 (FIPS 203) if it encrypts or exchanges keys, or ML-DSA-65 (FIPS 204) if it signs"},
		// Nothing to replace.
		{Observation{Source: "solidity_source", Algorithm: "ECC", Parameter: "BN254", Purpose: "unknown", Reason: PairingReason, Result: AtRisk}, ""},
		{Observation{Algorithm: "ML-KEM", Result: Unknown, Reason: NewMethodReason}, ""},
		{Observation{Algorithm: "Kyber", Result: Unknown, Reason: DraftReason}, ""},
		{Observation{Algorithm: "X25519", Result: Unknown, Reason: HybridReason}, ""},
		{Observation{Algorithm: "MD5", Result: Ready}, ""},
		{Observation{Algorithm: "AES", Result: Unknown}, ""},
		{Observation{Package: "node-rsa", Purpose: "dependency_inventory", Result: Unknown}, ""},
	} {
		if got := Replacement(tc.item); got != tc.want {
			t.Errorf("%+v: got %q, want %q", tc.item, got, tc.want)
		}
	}
}

func TestWhatCounts(t *testing.T) {
	no, yes := false, true
	risk := Observation{Algorithm: "RSA", Result: AtRisk, Reason: "x"}
	question := Observation{Algorithm: "MD5", Result: Unknown, Purpose: "unknown"}
	for _, tc := range []struct {
		name    string
		item    Observation
		counted []string
		status  int // With --fail-on-risk.
	}{
		{"at risk", risk, nil, 1},
		{"unknown", question, nil, 2},
		{"ignored", with(risk, func(o *Observation) { o.Ignored = true }), nil, 0},
		{"ignored unknown", with(question, func(o *Observation) { o.Ignored = true }), nil, 0},
		{"test", with(risk, func(o *Observation) { o.Context = "test" }), nil, 0},
		{"test, counted", with(risk, func(o *Observation) { o.Context = "test" }), []string{"test", "example"}, 1},
		{"vendored, tests counted", with(risk, func(o *Observation) { o.Context = "vendored" }), []string{"test", "example"}, 0},
		{"vendored, counted", with(question, func(o *Observation) { o.Context = "vendored" }), []string{"vendored"}, 2},
		{"in the baseline", with(risk, func(o *Observation) { o.New = &no }), nil, 0},
		{"unknown in the baseline", with(question, func(o *Observation) { o.New = &no }), nil, 0},
		{"new", with(risk, func(o *Observation) { o.New = &yes }), nil, 1},
		{"ignored in a counted folder", with(risk, func(o *Observation) { o.Context = "test"; o.Ignored = true }), []string{"test"}, 0},
	} {
		run := NewRun("code", "synthetic", "test")
		run.Counted = tc.counted
		run.Add(tc.item)
		if got := run.Status(true); got != tc.status {
			t.Errorf("%s: status %d, want %d", tc.name, got, tc.status)
		}
		if tc.status == 1 && run.Status(false) != 0 {
			t.Errorf("%s: at risk without --fail-on-risk must give 0", tc.name)
		}
	}
	run := NewRun("code", "synthetic", "test")
	run.Add(with(risk, func(o *Observation) { o.Ignored = true }))
	run.Skip("a.go", "too large")
	if run.Status(true) != 2 {
		t.Error("what could not be checked still gives 2")
	}
}

func TestCompareWith(t *testing.T) {
	run := NewRun("code", "synthetic", "test")
	for _, key := range []string{"a", "a", "b", "c", ""} {
		run.Add(Observation{MatchKey: key, Result: AtRisk})
	}
	var earlier []Observation
	for _, key := range []string{"a", "c", "c", "c", "z"} {
		earlier = append(earlier, Observation{MatchKey: key})
	}
	baseline := BaselineOf(earlier, Coverage{})
	if known, _ := run.CompareWith(baseline); known != 2 {
		t.Errorf("%d known", known)
	}
	var got []bool
	for _, item := range run.Observations {
		got = append(got, *item.New)
	}
	if want := []bool{false, true, true, false, true}; !equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	again := NewRun("code", "synthetic", "test")
	again.Add(Observation{MatchKey: "a"})
	if known, _ := again.CompareWith(baseline); known != 1 || len(baseline.found) != 5 {
		t.Error("the baseline itself must not change")
	}
}

func TestMatchKey(t *testing.T) {
	item := Observation{Source: "python_source", Algorithm: "RSA"}
	key := MatchKey(item, "a.py", "line")
	if len(key) != 64 || key == MatchKey(item, "b.py", "line") || key == MatchKey(item, "a.py", "other") {
		t.Error("the key must depend on the path and the line")
	}
	other := item
	other.Line, other.Reason, other.Result = 9, "another reason", Unknown
	if MatchKey(other, "a.py", "line") != key {
		t.Error("the line number, reason and result must not change the key")
	}
	// The parts are kept apart, so "ab" + "c" is not "a" + "bc".
	if MatchKey(Observation{Source: "ab", Algorithm: "c"}, "", "") == MatchKey(Observation{Source: "a", Algorithm: "bc"}, "", "") {
		t.Error("parts run together")
	}
}

func with(item Observation, change func(*Observation)) Observation {
	change(&item)
	return item
}

func equal(a, b []bool) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
