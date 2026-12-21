// SPDX-License-Identifier: Apache-2.0

package code

import (
	"slices"
	"sort"

	"github.com/cybrsoldier/quantum-check/engine"
)

// A key or an object that a known call makes is often kept in a name and used
// a few lines later, as in key = rsa.generate_private_key(...) and then
// key.sign(...). Such a later call is found too, while the name keeps that
// value: in the same block, and until the name gets another value.

const furtherCall = "a further call on a key or object that a known call above made, in the same block"

// derived marks a method that gives another key of the same pair, as in
// pub = key.public_key(). The name it is given holds the same method.
const derived = "derived"

// furtherVerbs are the methods that use a key or an object, by language, with
// the purpose that they show. An empty purpose keeps the one of the object, as
// in update on a signature or a MAC.
var furtherVerbs = map[string]map[string]string{
	"python": {"sign": "signature", "verify": "signature", "exchange": "key_establishment", "encrypt": "encryption", "decrypt": "encryption",
		"public_key": derived},
	"java": {
		"sign": "signature", "verify": "signature", "initSign": "signature", "initVerify": "signature",
		"update": "", "doFinal": "", "init": "",
		"generateKeyPair": "key_generation", "genKeyPair": "key_generation",
		"generateSecret": "key_establishment", "doPhase": "key_establishment",
		"generatePublic": engine.KeyLoading, "generatePrivate": engine.KeyLoading,
		"getPublic": derived, "getPrivate": derived,
	},
	"csharp": {
		"SignData": "signature", "SignHash": "signature", "TrySignData": "signature", "TrySignHash": "signature", "CreateSignature": "signature",
		"VerifyData": "signature", "VerifyHash": "signature", "VerifySignature": "signature",
		"Encrypt": "encryption", "Decrypt": "encryption", "TryEncrypt": "encryption", "TryDecrypt": "encryption",
		"DeriveKeyMaterial": "key_establishment", "DeriveKeyFromHash": "key_establishment", "DeriveKeyFromHmac": "key_establishment",
		"DeriveRawSecretAgreement": "key_establishment",
		"ComputeHash":              "", "TryComputeHash": "", "TransformBlock": "", "TransformFinalBlock": "",
	},
	"rust": {
		"sign": "signature", "try_sign": "signature", "sign_digest": "signature",
		"verify": "signature", "verify_strict": "signature", "verify_digest": "signature",
		"diffie_hellman": "key_establishment", "encrypt": "encryption", "decrypt": "encryption",
		"public_key": derived, "verifying_key": derived, "to_public_key": derived,
	},
	"typescript": {
		"sign": "signature", "verify": "signature", "computeSecret": "key_establishment", "generateKeys": "key_generation",
		"update": "", "final": "",
	},
}

// assignment is a name that gets a value: name = value.
type assignment struct {
	name       string
	start, end int // From the name to the end of the = sign.
}

// bareWord is a name alone, as a parameter, a loop variable or an argument.
// After it, the name may hold something else, so what it held is forgotten.
type bareWord struct {
	name  string
	start int
}

// furtherUse is a call of a method on a name, as in key.sign(data).
type furtherUse struct {
	name, verb string
	start      int
}

// noteAssignment and noteUse keep what collect sees, for further.
func (s *boundSource) noteAssignment(name string, start int, previous byte) {
	s.bare = append(s.bare, bareWord{name, start})
	if previous == '(' || previous == ',' || previous == '[' {
		return // A parameter or a named argument, as in f(key=value): what it held is forgotten.
	}
	if next := s.peek(); s.assigns(next) {
		s.assigned = append(s.assigned, assignment{name, start, next.end})
	}
}

func (s *boundSource) noteUse(name, verb string, start int) {
	if _, known := furtherVerbs[s.language][verb]; known {
		s.uses = append(s.uses, furtherUse{name, verb, start})
	}
}

// receiver is the name before the dot at this place, as in key of key.sign,
// when it is a name alone and not part of a longer one.
func (s *boundSource) receiver(dot int) (string, int) {
	end := dot
	for end > 0 && s.blank(end-1, true) {
		end--
	}
	start := end
	for start > 0 && wordByte(s.text[start-1]) {
		start--
	}
	if start == end {
		return "", 0
	}
	before := start
	for before > 0 && s.blank(before-1, true) {
		before--
	}
	if before > 0 && (s.text[before-1] == '.' || s.text[before-1] == ':') {
		return "", 0
	}
	return string(s.text[start:end]), start
}

func wordByte(c byte) bool {
	return c == '_' || c == '$' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= 0x80
}

// valueStart is where the value after an = sign starts, past new and await.
func (s *boundSource) valueStart(position int) int {
	for {
		for position < len(s.text) && s.blank(position, true) {
			position++
		}
		end := position
		for end < len(s.text) && wordByte(s.text[end]) {
			end++
		}
		switch string(s.text[position:end]) {
		case "new", "await":
			position = end
		default:
			return position
		}
	}
}

// indentation is the width of the blanks that start a line of code, or -1 for
// a line without code.
func (s *boundSource) indentation(start int) int {
	width := 0
	for position := start; position < len(s.text); position++ {
		switch c := s.text[position]; {
		case c == '\n' || c == '\r':
			return -1
		case c == ' ' || c == '\t':
			width++
		case !s.code[position]:
			return -1
		default:
			return width
		}
	}
	return -1
}

// asymmetric are the methods whose keys sign, agree or encrypt.
var asymmetric = wordSet("RSA DSA DH ECC Ed25519 X25519")

// furtherRule is what a method shows on the value of a rule, if anything.
func furtherRule(rule sourceRule, purpose string) (sourceRule, bool) {
	agrees := rule.algorithm == "X25519" || rule.algorithm == "DH" || rule.parameter == "x448"
	signs := rule.algorithm == "DSA" || rule.algorithm == "Ed25519" || rule.parameter == "ed448" || rule.parameter == "rsa-pss"
	switch {
	case purpose == "":
		if rule.purpose == "key_generation" || rule.purpose == engine.KeyLoading || rule.result != engine.AtRisk && rule.purpose == "unknown" {
			return sourceRule{}, false // A key is not updated, and a hash alone says little.
		}
		purpose = rule.purpose
	case !asymmetric[rule.algorithm]:
		return sourceRule{}, false
	case purpose == "signature" && agrees, purpose == "key_establishment" && (signs || rule.algorithm == "RSA"),
		purpose == "encryption" && (signs || agrees):
		return sourceRule{}, false
	case purpose == "encryption":
		purpose = "unknown"
	}
	further := sourceRule{algorithm: rule.algorithm, parameter: rule.parameter, bits: rule.bits, purpose: purpose,
		result: rule.result, reason: furtherCall, source: rule.source}
	if purpose == rule.purpose {
		further.variant, further.mode, further.padding = rule.variant, rule.mode, rule.padding
	}
	if rule.result == engine.Unknown && rule.reason == twoMeanings {
		further.reason = twoMeanings
	}
	return further, true
}

// further finds the calls on names that hold what a known call made. made
// gives the rule of each such call by where its whole name starts.
func (s *boundSource) further(made map[int]sourceRule, breaks []int) []struct {
	rule  sourceRule
	start int
} {
	if len(s.uses) == 0 || len(made) == 0 {
		return nil
	}
	const (
		assigned = iota
		opens
		closes
		used
		line
		alone
	)
	type event struct{ position, kind, index int }
	var events []event
	for i, item := range s.assigned {
		events = append(events, event{item.start, assigned, i})
	}
	for i, item := range s.uses {
		events = append(events, event{item.start, used, i})
	}
	python := s.language == "python"
	if python {
		events = append(events, event{0, line, 0})
		for _, at := range breaks {
			events = append(events, event{at + 1, line, 0})
		}
	} else {
		for _, at := range s.braces {
			kind := opens
			if s.text[at] == '}' {
				kind = closes
			}
			events = append(events, event{at, kind, 0})
		}
	}
	starts := map[int]bool{}
	for _, item := range s.assigned {
		starts[item.start] = true
	}
	later := map[string][]int{} // Where each name stands alone, to look ahead on a line.
	for i, item := range s.bare {
		if !starts[item.start] {
			events = append(events, event{item.start, alone, i})
			later[item.name] = append(later[item.name], item.start)
		}
	}
	sort.SliceStable(events, func(i, j int) bool {
		if events[i].position != events[j].position {
			return events[i].position < events[j].position
		}
		return events[i].kind == line && events[j].kind != line // A new line first, then what is on it.
	})
	// aloneLater says if the name stands alone later on the line of this place,
	// as in [key.sign(d) for key in keys].
	aloneLater := func(name string, position int) bool {
		list := later[name]
		i := sort.SearchInts(list, position+1)
		end := len(s.text)
		if j := sort.SearchInts(breaks, position); j < len(breaks) {
			end = breaks[j]
		}
		return i < len(list) && list[i] <= end
	}

	type binding struct {
		rule          sourceRule
		depth, indent int
	}
	held := map[string]binding{}
	usedAt := map[int]furtherUse{}
	for _, item := range s.uses {
		usedAt[item.start] = item
	}
	depth, indent := 0, 0
	var found []struct {
		rule  sourceRule
		start int
	}
	for _, at := range events {
		switch at.kind {
		case line:
			if width := s.indentation(at.position); width >= 0 {
				indent = width
				for name, value := range held {
					if value.indent > width {
						delete(held, name)
					}
				}
			}
		case alone:
			delete(held, s.bare[at.index].name)
		case opens:
			depth++
		case closes:
			depth = max(0, depth-1)
			for name, value := range held {
				if value.depth > depth {
					delete(held, name)
				}
			}
		case assigned:
			item := s.assigned[at.index]
			value := s.valueStart(item.end)
			rule, known := made[value]
			if from, use := usedAt[value]; !known && use && furtherVerbs[s.language][from.verb] == derived {
				var source binding
				source, known = held[from.name]
				rule = source.rule
			}
			if before, holds := held[item.name]; holds && known && before.rule.algorithm != rule.algorithm {
				known = false // Two values in a row, as in if and else: which one is used is not clear.
			}
			if known {
				held[item.name] = binding{rule, depth, indent}
			} else {
				delete(held, item.name)
			}
		case used:
			item := s.uses[at.index]
			value, known := held[item.name]
			if !known || furtherVerbs[s.language][item.verb] == derived || aloneLater(item.name, item.start) {
				continue
			}
			if rule, shown := furtherRule(value.rule, furtherVerbs[s.language][item.verb]); shown {
				found = append(found, struct {
					rule  sourceRule
					start int
				}{rule, item.start})
			}
		}
	}
	return found
}

// sameFinding says if the same finding is on the line already.
func sameFinding(found []engine.Observation, item engine.Observation) bool {
	return slices.ContainsFunc(found, func(other engine.Observation) bool {
		return other.Line == item.Line && other.Algorithm == item.Algorithm && other.Purpose == item.Purpose &&
			other.Parameter == item.Parameter && other.Bits == item.Bits && other.Result == item.Result
	})
}
