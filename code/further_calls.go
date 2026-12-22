// SPDX-License-Identifier: Apache-2.0

package code

import (
	"slices"
	"sort"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

// A key or an object that a known call makes is often kept in a name and used
// a few lines later, as in key = rsa.generate_private_key(...) and then
// key.sign(...). Such a later call is found too, while the name keeps that
// value: in the same block, and until the name gets another value. A field, as
// in self.key, counts in its whole class when it gets one value there.

const furtherCall = "a further call on a key or object that a known call in this file made"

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
	"go": {"Sign": "signature", "SignASN1": "signature", "Verify": "signature", "VerifyASN1": "signature", "Decrypt": "encryption", "ECDH": "key_establishment", "Write": "", "Sum": ""},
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
	arguments  int // Where they begin, or the value that a property gets.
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
	if s.usesObject(verb) {
		s.uses = append(s.uses, furtherUse{name, verb, start, s.peek().end})
	}
}

func (s *boundSource) usesObject(verb string) bool {
	_, known := furtherVerbs[s.language][verb]
	return known || objectVerbs[s.language][verb] != "" || setLater[s.language][verb]
}

// noteMember looks at a longer name, such as key.sign( or self.key = value.
func (s *boundSource) noteMember(first, rest string, start int, called bool) {
	field, method, longer := strings.Cut(rest, ".")
	own := first == "this" && s.language != "python" || first == "self" && s.language == "python"
	typed := s.language == "csharp" || s.language == "java"
	switch next := s.peek(); {
	case called && !longer:
		s.noteUse(first, rest, start)
	case called && own && !strings.Contains(method, "."):
		if typed {
			s.noteUse(field, method, start) // this.key.SignData(...) is key.SignData(...) on a field.
		} else if s.usesObject(method) {
			s.fieldUses = append(s.fieldUses, furtherUse{field, method, start, next.end})
		}
	case called || !s.assigns(next):
	case setLater[s.language][rest] && !longer:
		s.noteUse(first, rest, start) // rsa.KeySize = 1024;
	case own && setLater[s.language][method]:
		s.noteUse(field, method, start)
	}
}

// knownFields finds the fields that get one value in their class, when a known
// call makes it, as in self.key = make() in one function and
// self.key.sign(data) in another one.
func (s *boundSource) knownFields(made map[int]sourceRule) *valueReader {
	typed := s.language == "csharp" || s.language == "java"
	if len(made) == 0 || len(s.fieldUses) == 0 && !(typed && len(s.uses) != 0) || s.language == "rust" {
		return nil
	}
	cursor := s.sourceCursor
	cursor.pos, cursor.depth, cursor.peeked = 0, 0, false
	fields := newValueReader(cursor, s.text)
	some := false
	fields.makes = func(c *sourceCursor) (int, bool) {
		start, whole := fields.wholeCall(c)
		if whole {
			_, whole = made[start]
			some = some || whole
		}
		return start, whole
	}
	fields.collect()
	s.read += uint(len(s.text))
	if !some {
		return nil
	}
	fields.sourceCursor = cursor
	fields.follow()
	s.read += uint(len(s.text))
	return fields
}

// field gives where the value of the field is made that is used here.
func (v *valueReader) field(at int) (int, bool) {
	if v == nil || v.reads[at] == nil || v.reads[at].shared {
		return 0, false
	}
	return v.reads[at].made, true
}

// wholeCall reads new Name(...).more(), and says if the value is nothing else,
// as in make() if old else other.
func (v *valueReader) wholeCall(c *sourceCursor) (int, bool) {
	look := *c
	look.limited, look.left = true, argumentBytes
	for look.acceptWord("new") || look.acceptWord("await") {
	}
	first := look.next()
	if first.kind != wordToken {
		return 0, false
	}
	skip := func(open, close byte) bool {
		if !look.accept(open) {
			return false
		}
		for depth := 1; depth > 0; {
			switch look.next().kind {
			case 0:
				return false
			case open:
				depth++
			case close:
				depth--
			}
		}
		return true
	}
	look.dotted(first)
	if !skip('(', ')') {
		return 0, false
	}
	for look.accept('.') {
		if look.peek().kind != wordToken {
			return 0, false
		}
		look.dotted(look.next())
		skip('(', ')')
	}
	if v.language == "csharp" {
		skip('{', '}') // new RSACng() { KeySize = 2048 }
	}
	if v.language == "typescript" && look.acceptWord("as") && look.peek().kind == wordToken {
		look.dotted(look.next())
	}
	return first.start, v.ends(&look) && look.left > 0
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

type furtherFinding struct {
	rule  sourceRule
	start int
}

// further finds the calls on names that hold what a known call made. made
// gives the rule of each such call by where its whole name starts. A size that
// is set later, as in generator.initialize(1024), belongs to the call that made
// the object, so refine adds it there, when that call has none yet.
func (s *boundSource) further(made map[int]sourceRule, breaks []int, refine func(start int, rule sourceRule) bool) []furtherFinding {
	if len(s.uses) == 0 && len(s.fieldUses) == 0 || len(made) == 0 && len(s.typed) == 0 {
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
		for _, at := range s.lines {
			events = append(events, event{at, line, 0})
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
		rule     sourceRule
		width    int  // Of the block that it is in.
		typed    int  // Where the declaration with a type is, plus one, or 0.
		made     int  // Where the call that made it starts, plus one, or 0.
		fromType bool // The rule is the one of the type.
	}
	held := map[string]binding{}
	// The names of each block, so that the end of one does not look at all.
	type block struct {
		width int
		names []string
	}
	var blocks []block
	hold := func(name string, value binding) {
		held[name] = value
		at := len(blocks)
		for at > 0 && blocks[at-1].width > value.width {
			at-- // Only the parameters of a function are further in.
		}
		if at == 0 || blocks[at-1].width != value.width {
			blocks = slices.Insert(blocks, at, block{width: value.width})
			at++
		}
		blocks[at-1].names = append(blocks[at-1].names, name)
	}
	leave := func(width int) {
		for len(blocks) != 0 && blocks[len(blocks)-1].width > width {
			for _, name := range blocks[len(blocks)-1].names {
				if held[name].width > width {
					delete(held, name)
				}
			}
			blocks = blocks[:len(blocks)-1]
		}
	}
	fields := s.knownFields(made)
	usedAt := map[int]furtherUse{}
	for _, item := range s.uses {
		usedAt[item.start] = item
	}
	width := 0 // In Python, how far the line is moved in. Otherwise, how many { are open.
	var found []furtherFinding
	show := func(value binding, use furtherUse) {
		purpose, known := furtherVerbs[s.language][use.verb]
		shown := false
		var rule sourceRule
		if known && !value.rule.listed() {
			rule, shown = furtherRule(value.rule, purpose)
		}
		if !shown {
			if rule, shown = objectUse(s.language, value.rule, use.verb); !shown {
				return
			}
		}
		if value.fromType && rule.reason == furtherCall {
			rule.reason = declaredCall
		}
		found = append(found, furtherFinding{rule, use.start})
	}
	for _, at := range events {
		if !s.work.more() {
			return nil
		}
		switch at.kind {
		case line:
			if indent := s.indentation(at.position); indent >= 0 {
				width = indent
				leave(width)
			}
		case typed:
			item := s.typed[at.index]
			bound := binding{rule: item.rule, width: width, typed: item.start + 1, fromType: true}
			if item.parameter {
				bound.width++ // Until the block of the method ends.
			}
			hold(item.name, bound)
		case alone:
			item := s.bare[at.index]
			if value := held[item.name]; value.typed == 0 || item.declared {
				delete(held, item.name) // Unless its type stays.
			}
		case opens:
			width++
		case closes:
			width = max(0, width-1)
			leave(width)
		case assigned:
			item := s.assigned[at.index]
			value := s.valueStart(item.end)
			rule, known := made[value]
			if from, use := usedAt[value]; !known && use && s.derives(from.verb) {
				var source binding
				source, known = held[from.name]
				rule = source.rule
			}
			before, holds := held[item.name]
			if holds && before.typed != 0 && (!item.declared || before.typed == item.start+1) {
				if known && (before.rule.algorithm == "" || rule.algorithm == before.rule.algorithm) {
					before.rule, before.fromType, before.made = rule, false, value+1 // The type stays, and the value can say more.
				}
				held[item.name] = before
				continue
			}
			if holds && known && before.rule.algorithm != rule.algorithm {
				known = false // Two values in a row, as in if and else: which one is used is not clear.
			}
			if known {
				hold(item.name, binding{rule: rule, width: width, made: value + 1})
			} else {
				delete(held, item.name)
			}
		case used:
			item := s.uses[at.index]
			value, known := held[item.name]
			if start, one := fields.field(item.start); one && (!known || value.fromType && value.rule.algorithm == "") {
				value, known = binding{rule: made[start], made: start + 1}, true
			}
			if !known || s.derives(item.verb) || aloneLater(item.name, item.start) {
				continue
			}
			if setLater[s.language][item.verb] {
				if rule, clear := s.setValue(value.rule, item); clear {
					first := value.made != 0 && refine(value.made-1, rule)
					if value.rule = rule; held[item.name].made == value.made {
						held[item.name] = value
					}
					if rule.follows() {
						show(value, item)
					} else if !first && rule.reason != twoMeanings && rule.algorithm != "" {
						if rule.reason = furtherCall; value.fromType {
							rule.reason = declaredCall
						}
						found = append(found, furtherFinding{rule, item.start})
					}
					continue
				}
			}
			show(value, item)
		}
	}
	for _, use := range s.fieldUses {
		if start, one := fields.field(use.start); one && !s.derives(use.verb) {
			show(binding{rule: made[start]}, use)
		}
	}
	return found
}

// derives says if a call gives another key or object of the same method.
func (s *boundSource) derives(verb string) bool {
	return furtherVerbs[s.language][verb] == derived || strings.Contains(objectVerbs[s.language][verb], derived)
}

// A lineEntry is what makes two entries for the inventory the same.
type lineEntry struct {
	line, bits                          int
	algorithm, parameter, purpose, mode string
}

func sameEntry(item engine.Observation) lineEntry {
	return lineEntry{item.Line, item.Bits, item.Algorithm, item.Parameter, item.Purpose, item.Mode}
}

// countingEntry is what makes two findings on a line the same.
func countingEntry(item engine.Observation) lineEntry {
	return lineEntry{item.Line, item.Bits, item.Algorithm, item.Parameter, item.Purpose, item.Result}
}

// sameFinding says if the same finding is on the line already.
func sameFinding(found []engine.Observation, item engine.Observation) bool {
	return slices.ContainsFunc(found, func(other engine.Observation) bool {
		return other.Line == item.Line && other.Algorithm == item.Algorithm && other.Purpose == item.Purpose &&
			other.Parameter == item.Parameter && other.Bits == item.Bits && other.Result == item.Result
	})
}
