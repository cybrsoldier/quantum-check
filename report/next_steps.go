// SPDX-License-Identifier: Apache-2.0

package report

import "github.com/cybrsoldier/quantum-check/engine"

// What to do about a kind of finding. The order is the order to do it in.
var steps = []struct{ kind, text string }{
	{"old", "Old settings and hashes: they are weak already, so fix them soon."},
	{"agreement", "Key exchange: start here if the data must stay private for many years. It can be recorded today and read later."},
	{"key", "RSA and elliptic curve keys: find out what each one protects. Keys that protect data come before keys that only sign."},
	{"signature", "Signatures: plan the move to ML-DSA or SLH-DSA. Begin with what must be trusted for many years, such as signed software."},
	{"unknown", "Unknown: ask someone who knows this code what each one is for."},
}

// stepFor gives the kind of a finding. One whose own line says what to do has
// none, such as a new method or a draft.
func stepFor(item engine.Observation) string {
	if item.Result == engine.Unknown {
		if item.Purpose == "dependency_inventory" || item.Reason == engine.NewMethodReason || item.Reason == engine.DraftReason || item.Reason == engine.HybridReason {
			return ""
		}
		return "unknown"
	}
	if item.Result != engine.AtRisk {
		return ""
	}
	switch item.Algorithm {
	case "X25519", "DH":
		return "agreement"
	case "DSA", "Ed25519":
		return "signature"
	case "RSA", "ECC":
	default:
		return "old"
	}
	switch {
	case item.Purpose == "key_establishment" || item.Parameter == "x25519" || item.Parameter == "x448":
		return "agreement"
	case item.Purpose == "signature" || item.Parameter == "rsa-pss" || item.Parameter == "ed25519" || item.Parameter == "ed448":
		return "signature"
	}
	return "key"
}

// nextSteps lists each step once, however many findings need it.
func nextSteps(run *engine.Run) []string {
	found := map[string]bool{}
	for _, item := range run.Observations {
		found[stepFor(item)] = true
	}
	var list []string
	for _, step := range steps {
		if found[step.kind] {
			list = append(list, step.text)
		}
	}
	return list
}
