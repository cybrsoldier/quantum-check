// SPDX-License-Identifier: Apache-2.0

package code

import (
	"context"
	"regexp"
	"slices"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

const (
	newMethodNamed = engine.NewMethodReason
	draftNamed     = engine.DraftReason
	statefulNamed  = engine.StatefulReason
)

// The published standards and the drafts before them. Names are compared in
// capitals and with dashes: ml_kem768, ML-KEM-768 and Kyber768.
var postQuantumNames = []struct {
	pattern   *regexp.Regexp
	algorithm string
	purpose   string
}{
	{regexp.MustCompile(`^ML-?KEM(?:-?(512|768|1024))?$`), "ML-KEM", "key_establishment"},
	{regexp.MustCompile(`^ML-?DSA(?:-?(44|65|87))?(?:-?WITH-?SHA512)?$`), "ML-DSA", "signature"},
	{regexp.MustCompile(`^SLH-?DSA(?:-PURE)?(?:-(SHA2|SHAKE)-(128|192|256)([SF]))?(?:-?WITH-?SHA[A-Z0-9]{3,6})?$`), "SLH-DSA", "signature"},
	{regexp.MustCompile(`^KYBER(?:-?(512|768|1024))?$`), "Kyber", "key_establishment"},
	{regexp.MustCompile(`^DILITHIUM(?:-?([235]))?$`), "Dilithium", "signature"},
	{regexp.MustCompile(`^SPHINCS(?:\+|PLUS)(?:-(SHA2|SHAKE)-(128|192|256)([SF])(?:-SIMPLE)?)?$`), "SPHINCS+", "signature"},
	// HSS puts several trees of LMS together, and a library often has one name
	// for both. The rest of a name is the hash and the sizes of the trees.
	{regexp.MustCompile(`^(?:HSS|(?:HSS[/-])?LMS(?:-(?:SHA256|SHAKE|SHAKE256)(?:-[NMHW]?[0-9]{1,3})*)?)$`), "LMS", "signature"},
	{regexp.MustCompile(`^(?:SHA(?:256|512|KE128|KE256)WITH)?XMSS(?:[\^-]?(MT))?(?:-(?:SHA2|SHA256|SHA512|SHAKE|SHAKE128|SHAKE256)(?:[-/]H?[0-9]{1,3})*)?$`), "XMSS", "signature"},
}

// postQuantumMethod reads the name that a library uses for a new method.
func postQuantumMethod(text string) (sourceRule, bool) {
	if len(text) < 3 || len(text) > 48 {
		return sourceRule{}, false
	}
	name := strings.ToUpper(strings.ReplaceAll(text, "_", "-"))
	switch name[:2] { // Most other names end here.
	case "ML", "SL", "KY", "DI", "SP", "LM", "HS", "XM":
	case "SH": // SHA256withXMSS, and not every name of a hash.
		if !strings.Contains(name, "WITHXMSS") {
			return sourceRule{}, false
		}
	default:
		return sourceRule{}, false
	}
	for _, method := range postQuantumNames {
		parts := method.pattern.FindStringSubmatch(name)
		if parts == nil {
			continue
		}
		parameter := ""
		if len(parts) > 1 {
			parameter = parts[1]
		}
		if len(parts) == 4 && parameter != "" {
			parameter += "-" + parts[2] + strings.ToLower(parts[3])
		}
		rule := newMethod(method.algorithm, parameter, method.purpose)
		if strings.Contains(name, "WITH") {
			rule.variant = "pre-hash"
		}
		return rule, true
	}
	return sourceRule{}, false
}

// making is the rule for a call that makes a key.
func (r sourceRule) making() sourceRule {
	r.purpose = "key_generation"
	return r
}

// loading is the rule for a call that reads a key and makes none. Of a key
// that is only for signatures, the reason still says so.
func (r sourceRule) loading() sourceRule {
	if r.purpose == "signature" && r.result == engine.AtRisk {
		r.reason = engine.SigningKeyReason
	}
	r.purpose = engine.KeyLoading
	return r
}

func newMethod(algorithm, parameter, purpose string) sourceRule {
	reason := draftNamed
	switch {
	case engine.Stateful(algorithm):
		reason = statefulNamed
	case engine.NewMethod(algorithm):
		reason = newMethodNamed
	}
	return sourceRule{algorithm: algorithm, parameter: parameter, purpose: purpose, result: engine.Unknown, reason: reason}
}

func diffieHellman(bits int) sourceRule {
	rule := atRisk("DH", "", "key_establishment", classicalAgreement)
	rule.bits = bits
	return rule
}

// oldGroup is Diffie-Hellman with a group of RFC 5114.
func oldGroup(bits int) sourceRule {
	rule := diffieHellman(bits)
	rule.reason = engine.OldGroupReason
	return rule
}

// The sizes of the groups that Node.js knows by name.
var modpGroups = map[string]int{"modp1": 768, "modp2": 1024, "modp5": 1536, "modp14": 2048,
	"modp15": 3072, "modp16": 4096, "modp17": 6144, "modp18": 8192}

// hybridNamed is for a ready-made method that has an older one in it, too.
const hybridNamed = engine.HybridMethodReason

// namesNew says if a reason belongs to a new method, alone or in a hybrid.
func namesNew(reason string) bool { return reason == newMethodNamed || reason == hybridNamed }

// together is the rule for a method that has an older one in it, such as
// X-Wing. A draft stays a draft.
func (r sourceRule) together() sourceRule {
	if r.reason == newMethodNamed {
		r.reason = hybridNamed
	}
	return r
}

// usesNewAgreement says if the file surely uses ML-KEM or its draft.
func usesNewAgreement(items []engine.Observation) bool {
	for _, item := range items {
		if (item.Algorithm == "ML-KEM" || item.Algorithm == "Kyber") && (namesNew(item.Reason) || item.Reason == draftNamed) {
			return true
		}
	}
	return false
}

// besideNewMethod keeps a classical key exchange from being called a risk when
// the same file also uses ML-KEM, because both together is how most systems
// move. That is done with X25519, X448 and the NIST curves. Diffie-Hellman in
// a finite field and other curves stay at risk.
func besideNewMethod(items []engine.Observation) {
	for i, item := range items {
		partner := item.Algorithm == "X25519" || item.Parameter == "x25519" || item.Parameter == "x448" ||
			item.Algorithm == "ECC" && item.Purpose == "key_establishment" && item.Parameter != "secp256k1"
		if item.Result == engine.AtRisk && partner {
			items[i].Result, items[i].Reason = engine.Unknown, classicalWithNew
		}
	}
}

// besideInScript does the same for the calls of a script when all findings of the
// file are known. The name of ML-KEM can be in the settings of a call, as in
// encapsulateBits({ name: 'ML-KEM-768' }, key), which another reader finds. A
// setting for TLS that has only older methods stays a risk.
func besideInScript(items []engine.Observation) {
	if !usesNewAgreement(items) {
		return
	}
	for i, item := range items {
		if item.Reason == classicalAgreement || item.Reason == jsKeyGeneration || item.Reason == jsECDH {
			besideNewMethod(items[i : i+1])
		}
	}
}

// besideInRust does the same for a file that can have tests in it. What only a
// test uses says nothing about the product.
func besideInRust(ctx context.Context, content []byte, items []engine.Observation) {
	parts := rustTests(ctx, content)
	inTest := func(item engine.Observation) bool { return inParts(parts, item.Line) }
	if usesNewAgreement(slices.DeleteFunc(slices.Clone(items), inTest)) {
		besideNewMethod(items)
		return
	}
	for i, item := range items {
		if inTest(item) {
			besideNewMethod(items[i : i+1])
		}
	}
}

// nobleMethod reads a name that a script imports from @noble/post-quantum.
func nobleMethod(module, name string) (sourceRule, bool) {
	part, found := strings.CutPrefix(module, "@noble/post-quantum/")
	switch strings.TrimSuffix(part, ".js") {
	case "ml-kem", "ml-dsa", "slh-dsa", "webcrypto":
	case "hybrid":
		if name == "XWing" {
			name = "ml_kem768"
		}
		name = strings.TrimPrefix(strings.TrimPrefix(name, "QSF_"), "KitchenSink_")
		name, _, _ = strings.Cut(strings.Replace(name, "ml_kem", "ml-kem", 1), "_")
	default:
		return sourceRule{}, false
	}
	rule, known := postQuantumMethod(name)
	if strings.TrimSuffix(part, ".js") == "hybrid" {
		rule = rule.together()
	}
	return rule, found && known
}

// nobleName is how the readers keep such a name: noble:ML-KEM-768.
const nobleName = "noble:"

// nobleModule is the same for import * as kem from '@noble/post-quantum/ml-kem.js'.
const nobleModule = "noble module:"

func nobleBinding(module, name string) string {
	if name == "" || name == namespace {
		if strings.HasPrefix(module, "@noble/post-quantum/") {
			return nobleModule + module
		}
		return ""
	}
	rule, known := nobleMethod(module, name)
	if !known {
		return ""
	}
	start := nobleName
	if rule.reason == hybridNamed {
		start += nobleHybrid
	}
	return strings.TrimSuffix(start+rule.algorithm+"-"+rule.parameter, "-")
}

// nobleHybrid stands before the name when an older method is in it, too.
const nobleHybrid = "hybrid:"

// nobleRule reads what nobleBinding keeps, without nobleName.
func nobleRule(kept string) (sourceRule, bool) {
	name, hybrid := strings.CutPrefix(kept, nobleHybrid)
	rule, known := postQuantumMethod(name)
	if hybrid {
		rule = rule.together()
	}
	return rule, known
}

var nobleCalls = wordSet("keygen encapsulate decapsulate sign verify")
