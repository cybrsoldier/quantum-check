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

// declaredCall is the reason for a call on a name whose declared type gives
// the method, as in a field private readonly RSA key; and later key.SignData.
const declaredCall = "a call on a key or object whose declared type gives the method"

// derived marks a method that gives another key of the same pair, as in
// pub = key.public_key(). The name it is given holds the same method.
const derived = "derived"

// furtherVerbs are the methods that use a key or an object, by language, with
// the purpose that they show. An empty purpose keeps the one of the object, as
// in update on a signature or a MAC.
var furtherVerbs = map[string]map[string]string{
	"python": {"sign": "signature", "verify": "signature", "exchange": "key_establishment", "encrypt": "encryption", "decrypt": "encryption",
		"public_key": derived,
		// The packages ecdsa, eth-account, eth-keys and coincurve.
		"sign_deterministic": "signature", "sign_digest": "signature", "sign_digest_deterministic": "signature", "verify_digest": "signature",
		"sign_message": "signature", "sign_transaction": "signature", "sign_typed_data": "signature", "sign_authorization": "signature", "unsafe_sign_hash": "signature",
		"sign_msg": "signature", "sign_msg_hash": "signature", "sign_msg_non_recoverable": "signature", "sign_msg_hash_non_recoverable": "signature",
		"verify_msg": "signature", "verify_msg_hash": "signature", "sign_recoverable": "signature", "sign_schnorr": "signature",
		"ecdh": "key_establishment", "generate_sharedsecret": "key_establishment", "generate_sharedsecret_bytes": "key_establishment",
		"get_verifying_key": derived,
	},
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
		// Wallets of ethers and accounts of viem.
		"signMessage": "signature", "signMessageSync": "signature", "signTransaction": "signature", "signTypedData": "signature", "_signTypedData": "signature",
		"signAuthorization": "signature", "authorize": "signature", "authorizeSync": "signature", "signDigest": "signature",
		"computeSharedSecret": "key_establishment",
	},
}

// assignment is a name that gets a value: name = value.
type assignment struct {
	name       string
	start, end int  // From the name to the end of the = sign.
	declared   bool // A type or var comes before the name.
}

// bareWord is a name alone, as a parameter, a loop variable or an argument.
// After it, the name may hold something else, so what it held is forgotten.
// declared says that a type or a word such as var comes right before it, so
// it starts a new name.
type bareWord struct {
	name     string
	start    int
	declared bool
}

// typedName is a name declared with a type that gives the method, in C# and
// Java. Its type stays when it gets another value. A parameter lasts until
// the end of the block that follows it.
type typedName struct {
	name      string
	start     int
	rule      sourceRule
	parameter bool
}

// notDeclaring are words before a name that do not declare it.
var notDeclaring = wordSet("return throw case await yield else in is as out ref typeof nameof sizeof not and or when new assert final")

// declaring says if a token before a name declares the name.
func (s *boundSource) declaring(previous sourceToken) bool {
	switch previous.kind {
	case wordToken:
		return !notDeclaring[s.word(previous)]
	case '>', ']', '?':
		return true
	}
	return false
}

// furtherUse is a call of a method on a name, as in key.sign(data).
type furtherUse struct {
	name, verb string
	start      int
}

// noteAssignment and noteUse keep what collect sees, for further.
func (s *boundSource) noteAssignment(name string, start int, previous sourceToken) {
	declared := s.declaring(previous)
	s.bare = append(s.bare, bareWord{name, start, declared})
	if previous.kind == '(' || previous.kind == ',' || previous.kind == '[' {
		return // A parameter or a named argument, as in f(key=value): what it held is forgotten.
	}
	if next := s.peek(); s.assigns(next) {
		s.assigned = append(s.assigned, assignment{name, start, next.end, declared})
	}
}

// noteTyped keeps a declaration such as RSA key; or Signature s = ..., when
// the type word is one whose method is known.
func (s *boundSource) noteTyped(typeName string) {
	rule, known := s.declaredType(typeName)
	if !known {
		return
	}
	look := s.sourceCursor
	if s.language == "csharp" {
		look.accept('?') // RSA? key
	}
	if look.peek().kind != wordToken {
		return
	}
	token := look.next()
	switch look.peek().kind {
	case ';', '=', '{':
		s.typed = append(s.typed, typedName{look.word(token), token.start, rule, false})
	case ',', ')':
		if withBody(look) {
			s.typed = append(s.typed, typedName{look.word(token), token.start, rule, true})
		}
	}
}

// withBody says if the parameter list goes on to a body in { }. A method with
// none, such as void M(RSA key) => Use(key); or an abstract one, has no block
// that the parameter could last to.
func withBody(c sourceCursor) bool {
	for depth := 0; ; {
		switch c.next().kind {
		case 0:
			return false
		case '(':
			depth++
		case ')':
			if depth--; depth < 0 {
				for c.peek().kind == wordToken || c.peek().kind == '.' || c.peek().kind == ',' {
					c.next() // throws GeneralSecurityException, IOException
				}
				return c.peek().kind == '{'
			}
		}
	}
}

// declaredTypes are the types whose name gives the method, by language.
var declaredTypes = map[string]map[string]sourceRule{
	"csharp": {
		"RSA": atRisk("RSA", "", engine.KeyLoading, classicalRSA), "RSACng": atRisk("RSA", "", engine.KeyLoading, classicalRSA),
		"RSACryptoServiceProvider": atRisk("RSA", "", engine.KeyLoading, classicalRSA), "RSAOpenSsl": atRisk("RSA", "", engine.KeyLoading, classicalRSA),
		"ECDsa": atRisk("ECC", "", engine.KeyLoading, classicalSignature), "ECDsaCng": atRisk("ECC", "", engine.KeyLoading, classicalSignature),
		"ECDsaOpenSsl":    atRisk("ECC", "", engine.KeyLoading, classicalSignature),
		"ECDiffieHellman": atRisk("ECC", "", engine.KeyLoading, classicalAgreement), "ECDiffieHellmanCng": atRisk("ECC", "", engine.KeyLoading, classicalAgreement),
		"ECDiffieHellmanOpenSsl": atRisk("ECC", "", engine.KeyLoading, classicalAgreement),
		"DSA":                    atRisk("DSA", "", engine.KeyLoading, classicalSignature), "DSACng": atRisk("DSA", "", engine.KeyLoading, classicalSignature),
		"DSACryptoServiceProvider": atRisk("DSA", "", engine.KeyLoading, classicalSignature), "DSAOpenSsl": atRisk("DSA", "", engine.KeyLoading, classicalSignature),
	},
	"java": {
		"Signature":        {purpose: "signature", result: engine.Unknown, reason: jsArgumentComputed},
		"KeyAgreement":     {purpose: "key_establishment", result: engine.Unknown, reason: jsArgumentComputed},
		"KeyPairGenerator": {purpose: "key_generation", result: engine.Unknown, reason: jsArgumentComputed},
	},
}

// declaredType gives the rule of a type, when the file imports it from the
// library we know and gives the name no other meaning.
func (s *boundSource) declaredType(name string) (sourceRule, bool) {
	rule, known := declaredTypes[s.language][name]
	if !known || s.hidden[name] {
		return sourceRule{}, false
	}
	for _, path := range s.resolve(name) {
		switch {
		case s.language == "csharp" && path == dotnet+"."+name,
			s.language == "java" && (path == "java.security."+name || path == "javax.crypto."+name) && javaClasses[path]:
			return rule, true
		}
	}
	return sourceRule{}, false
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
	agrees := rule.algorithm == "X25519" || rule.algorithm == "DH" || rule.parameter == "x448" ||
		rule.purpose == "key_establishment" || rule.reason == classicalAgreement
	signs := rule.algorithm == "DSA" || rule.algorithm == "Ed25519" || rule.parameter == "ed448" || rule.parameter == "rsa-pss" ||
		rule.purpose == "signature" || rule.reason == classicalSignature
	switch {
	case rule.algorithm == "":
		// An object of a known kind and an unknown method, as in
		// Signature.getInstance(name): only calls of that kind count.
		if rule.purpose == "unknown" || rule.purpose == "" || purpose != "" && purpose != rule.purpose ||
			purpose == "" && (rule.purpose == "key_generation" || rule.purpose == engine.KeyLoading) {
			return sourceRule{}, false
		}
		purpose = rule.purpose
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
	if len(s.uses) == 0 || len(made) == 0 && len(s.typed) == 0 {
		return nil
	}
	const (
		typed = iota
		assigned
		opens
		closes
		used
		line
		alone
	)
	type event struct{ position, kind, index int }
	var events []event
	for i, item := range s.typed {
		events = append(events, event{item.start, typed, i})
	}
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
	for _, item := range s.typed {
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
		// A new line first, then what is on it, and a type before the value.
		return events[i].kind == line && events[j].kind != line || events[i].kind == typed && events[j].kind == assigned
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
		typed         int  // Where the declaration with a type is, plus one, or 0.
		fromType      bool // The rule is the one of the type.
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
		case typed:
			item := s.typed[at.index]
			bound := binding{item.rule, depth, indent, item.start + 1, true}
			if item.parameter {
				bound.depth++ // Until the block of the method ends.
			}
			held[item.name] = bound
		case alone:
			item := s.bare[at.index]
			if value := held[item.name]; value.typed == 0 || item.declared {
				delete(held, item.name) // Unless its type stays.
			}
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
			before, holds := held[item.name]
			if holds && before.typed != 0 && (!item.declared || before.typed == item.start+1) {
				if known && (before.rule.algorithm == "" || rule.algorithm == before.rule.algorithm) {
					before.rule, before.fromType = rule, false // The type stays, and the value can say more.
				}
				held[item.name] = before
				continue
			}
			if holds && known && before.rule.algorithm != rule.algorithm {
				known = false // Two values in a row, as in if and else: which one is used is not clear.
			}
			if known {
				held[item.name] = binding{rule, depth, indent, 0, false}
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
				if value.fromType && rule.reason == furtherCall {
					rule.reason = declaredCall
				}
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
