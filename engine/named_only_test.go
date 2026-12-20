// SPDX-License-Identifier: Apache-2.0

package engine

import "testing"

// The purpose is no part of the key, so a baseline made before a purpose was
// corrected still matches.
func TestMatchKeyWithoutPurpose(t *testing.T) {
	item := Observation{Source: "rust_source", Algorithm: "RSA", Purpose: "signature", Reason: "classical RSA signature in supported source syntax"}
	before := MatchKey(item, "a.rs", "line")
	item.Purpose, item.Reason = KeyLoading, SigningKeyReason
	if MatchKey(item, "a.rs", "line") != before {
		t.Error("an old baseline no longer matches after a corrected purpose")
	}
}

// A name alone never changes the exit code, unless it is asked for.
func TestNamesCountOnlyWhenAsked(t *testing.T) {
	run := NewRun("code", "synthetic", "test")
	run.Add(Observation{Kind: Named, Algorithm: "RSA", Purpose: "signature", Result: Unknown, Reason: NamedReason})
	if run.Status(true) != 0 {
		t.Error("a name changes the exit code")
	}
	run.CountNames = true
	if run.Status(true) != 2 {
		t.Error("a name does not count when asked for")
	}
}

// A baseline that has only the name does not hide the use that comes later.
func TestNameInBaselineIsNoUse(t *testing.T) {
	name := Observation{Kind: Named, Algorithm: "RSA", MatchKey: "a", Result: Unknown}
	use := Observation{Algorithm: "RSA", MatchKey: "a", Result: AtRisk}
	for _, tc := range []struct {
		before, now Observation
		known       int
	}{{name, use, 0}, {name, name, 1}, {use, use, 1}, {use, name, 1}} {
		run := NewRun("code", "synthetic", "test")
		run.Add(tc.now)
		if known, _ := run.CompareWith(BaselineOf([]Observation{tc.before}, Coverage{})); known != tc.known || *run.Observations[0].New != (tc.known == 0) {
			t.Errorf("%q to %q: %d known", tc.before.Kind, tc.now.Kind, known)
		}
	}
}
