// SPDX-License-Identifier: Apache-2.0

package report

import (
	"slices"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

// What to do about a kind of finding. The order is the order to do it in.
var steps = []struct{ kind, text string }{
	{"secret", "Published secret keys: anyone who sees one can use it, so have a new key made today and the old one taken away."},
	{"old", "Old settings and hashes: they are weak already, so fix them soon."},
	{"small", "Small keys: RSA, DSA or Diffie-Hellman below 2048 bits is weak already, so replace the ones in use soon."},
	{"expiry", "Certificates that have expired or end soon: renew the ones in use. Old ones kept for tests can stay."},
	{"agreement", "Key exchange: start here if the data must stay private for many years. It can be recorded today and read later."},
	{"key", "RSA and elliptic curve keys: find out what each one protects. Keys that protect data come before keys that only sign."},
	{"signature", "Signatures: plan the move to ML-DSA or SLH-DSA. Begin with what must be trusted for many years, such as signed software."},
	{"contract", "Smart contracts: the blockchain decides which signatures it can check. List the contracts that check one, and keep that check in a part that can be replaced."},
	{"proof", "Proofs on elliptic curves, as in a zk-SNARK: ask the makers of the proof system for their plan. Proofs that use only hashes, such as STARKs, do not have this weakness."},
	{"unknown", "Unknown: ask someone who knows this code what each one is for."},
}

// stepFor gives the kind of a finding. One whose own line says what to do has
// none, such as a new method or a draft.
func stepFor(item engine.Observation) string {
	if strings.HasPrefix(item.Reason, engine.NoTLS13) {
		return "agreement" // Without TLS 1.3 there is no post quantum key exchange.
	}
	if item.Result == engine.Unknown {
		if item.Purpose == "dependency_inventory" || engine.NamesNewMethod(item) || item.Reason == engine.DraftReason || item.Reason == engine.HybridReason {
			return ""
		}
		return "unknown"
	}
	if item.Result != engine.AtRisk {
		return ""
	}
	if engine.WeakKey(item) {
		return "small"
	}
	switch item.Algorithm {
	case engine.SecretShown:
		return "secret"
	case "X25519", "DH", "TLS":
		return "agreement"
	case "DSA", "Ed25519":
		return "signature"
	case "RSA", "ECC":
	default:
		return "old"
	}
	switch {
	case item.Reason == engine.PairingReason:
		return "proof"
	case item.Purpose == "key_establishment" || item.Parameter == "x25519" || item.Parameter == "x448":
		return "agreement"
	case engine.Signs(item) && item.Source == "solidity_source":
		return "contract"
	case engine.Signs(item):
		return "signature"
	}
	return "key"
}

// stepsFor adds the step for the dates of a certificate.
func stepsFor(item engine.Observation) []string {
	kinds := []string{stepFor(item)}
	if item.Expiry != "" {
		kinds = append(kinds, "expiry")
	}
	return kinds
}

func stepText(kind string) string {
	for _, step := range steps {
		if step.kind == kind {
			return step.text
		}
	}
	return ""
}

// nextSteps lists each step once, however many findings need it.
func nextSteps(run *engine.Run) []string {
	found := map[string]bool{}
	for _, item := range run.Observations {
		if !run.Counts(item) {
			continue
		}
		for _, kind := range stepsFor(item) {
			found[kind] = true
		}
	}
	var list []string
	for _, step := range steps {
		if found[step.kind] {
			list = append(list, step.text)
		}
	}
	return list
}

// guides names the guides for the findings that count, each once.
func guides(run *engine.Run) []string {
	var names []string
	for _, item := range run.Observations {
		if item.Fix != "" && run.Counts(item) && !slices.Contains(names, item.Fix) {
			names = append(names, item.Fix)
		}
	}
	slices.Sort(names)
	return names
}
