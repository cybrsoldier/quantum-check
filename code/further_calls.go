// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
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
		// The keys of paramiko and PyCryptodome, the parameters of cryptography and the certificates of asyncssh.
		"sign_ssh_data": "signature", "verify_ssh_sig": "signature",
		"generate_private_key": "key_generation", "recover_data_from_signature": "signature", "publickey": derived,
		"generate_user_certificate": "signature", "generate_host_certificate": "signature", "generate_x509_user_certificate": "signature",
		"generate_x509_host_certificate": "signature", "generate_x509_ca_certificate": "signature",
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
		// BLS, sr25519 and blind RSA.
		"aggregate_verify": "signature", "fast_aggregate_verify": "signature", "sign_simple": "signature", "verify_simple": "signature", "blind_sign": "signature",
		"sk_to_pk": derived,
	},
	"typescript": {
		"sign": "signature", "verify": "signature", "computeSecret": "key_establishment", "generateKeys": "key_generation",
		"update": "", "final": "",
		// Wallets of ethers and accounts of viem.
		"signMessage": "signature", "signMessageSync": "signature", "signTransaction": "signature", "signTypedData": "signature", "_signTypedData": "signature",
		"signAuthorization": "signature", "authorize": "signature", "authorizeSync": "signature", "signDigest": "signature",
		"computeSharedSecret": "key_establishment",
		// The packages elliptic, node-rsa and jsencrypt.
		"genKeyPair": "key_generation", "keyFromPrivate": engine.KeyLoading, "keyFromPublic": engine.KeyLoading, "keyFromSecret": engine.KeyLoading,
		"derive": "key_establishment", "recoverPubKey": "signature", "generateKeyPair": "key_generation", "importKey": engine.KeyLoading,
		"encrypt": "encryption", "decrypt": "encryption", "encryptPrivate": "signature", "decryptPublic": "signature",
		"setPublicKey": engine.KeyLoading, "setPrivateKey": engine.KeyLoading,
	},
	"go": {"Sign": "signature", "SignASN1": "signature", "Verify": "signature", "VerifyASN1": "signature", "Decrypt": "encryption", "ECDH": "key_establishment", "Write": "", "Sum": "",
		// BLS, and work with a point.
		"SetByCSPRNG": "key_generation", "SignByte": "signature", "SignHash": "signature", "VerifyByte": "signature", "VerifyHash": "signature",
		"AggregateVerify": "signature", "FastAggregateVerify": "signature", "VerifyAggregateHashes": "signature", "VerifyCompressed": "signature",
		"ScalarMult": "", "ScalarBaseMult": "", "ScalarMultBase": "", "PublicScalarMult": "", "PublicScalarMultBase": "", "MultiScalarMult": "",
		"VarTimeMultiScalarMult": "", "VarTimeDoubleScalarBaseMult": "",
		// OPRF and blind signatures.
		"Blind": "", "BlindSign": "signature", "Evaluate": "", "FullEvaluate": "", "Finalize": "",
	},
}

// givesKey are the methods above whose result is a key of the same method, as
// in key = curve.genKeyPair().
var givesKey = map[string]map[string]bool{
	"python":     wordSet("generate_private_key"),
	"typescript": wordSet("genKeyPair keyFromPrivate keyFromPublic keyFromSecret"),
}

// assignment is a name that gets a value: name = value.
type assignment struct {
	name       string
	start, end int  // From the name to the end of the = sign.
	declared   bool // A type or var comes before the name.
	own        bool // this.key = value in Java and C#.
}

// bareWord is a name alone, as a parameter, a loop variable or an argument.
// After it, the name may hold something else, so what it held is forgotten.
// declared says that a type or a word such as var comes right before it, so
// it starts a new name, and empty that it has no value yet, as in Mac mac;.
type bareWord struct {
	name     string
	start    int
	declared bool
	empty    bool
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
	if _, arrow := s.afterArrow(start); arrow {
		declared = false // () -> key = other
	}
	s.bare = append(s.bare, bareWord{name, start, declared, declared && s.peek().kind == ';'})
	if previous.kind == '(' || previous.kind == ',' || previous.kind == '[' {
		return // A parameter or a named argument, as in f(key=value): what it held is forgotten.
	}
	next := s.peek()
	if s.assigns(next) {
		s.assigned = append(s.assigned, assignment{name, start, next.end, declared, false})
	} else if end, found := s.typedValue(next, previous); found {
		s.assigned = append(s.assigned, assignment{name, start, end, declared, false})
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
		if s.withBody(look) {
			s.typed = append(s.typed, typedName{look.word(token), token.start, rule, true})
		}
	}
}

// A parameterList is one whose end was looked for.
type parameterList struct {
	start, end int
	body       bool
}

// withBody says if the parameter list goes on to a body in { }. A method with
// none, such as void M(RSA key) => Use(key); or an abstract one, has no block
// that the parameter could last to, and RSA one, two; is no such list. The end
// of a list is looked for once, together with those of the brackets in it.
func (s *boundSource) withBody(c sourceCursor) bool {
	known := s.lists[s.depth]
	if i := sort.Search(len(known), func(i int) bool { return known[i].end > c.pos }); i < len(known) && known[i].start <= c.pos {
		return known[i].body
	}
	open := []int{c.pos}
	body := false
	over := func(end int) {
		depth, last := s.depth+len(open)-1, len(open)-1
		s.lists[depth] = append(s.lists[depth], parameterList{open[last], end, body})
		open = open[:last]
	}
	for len(open) != 0 {
		token := c.next()
		body = false
		switch token.kind {
		case 0:
			for len(open) != 0 {
				over(len(s.text))
			}
		case ';', '{':
			if len(open) == 1 {
				over(token.end)
			} else if token.kind == '{' {
				open = append(open, token.end)
			}
		case '(', '[':
			open = append(open, token.end)
		case ']', '}':
			over(token.end)
		case ')':
			look := c
			for look.peek().kind == wordToken || look.peek().kind == '.' || look.peek().kind == ',' {
				look.next() // throws GeneralSecurityException, IOException
			}
			body = look.peek().kind == '{'
			over(token.end)
		}
	}
	return body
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
	case own && typed && !longer:
		s.assigned = append(s.assigned, assignment{rest, start, next.end, false, true})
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
		return fields // It still knows the classes.
	}
	fields.sourceCursor = cursor
	fields.follow()
	s.read += uint(len(s.text))
	return fields
}

// isClass says if the body of a class starts here.
func (v *valueReader) isClass(at int) bool {
	if v == nil {
		return false
	}
	i, found := slices.BinarySearchFunc(v.bodies, at, func(body classBody, at int) int { return body.from - at })
	return found && i < len(v.bodies)
}

// ownField says if a use is one of this.name.
func (s *boundSource) ownField(use furtherUse) bool {
	return use.name != "this" && bytes.HasPrefix(s.text[use.start:], []byte("this")) && !wordByte(s.text[use.start+4])
}

// nothing says if the value that starts here is null or the like.
func (s *boundSource) nothing(start int) bool {
	end := start
	for end < len(s.text) && end-start < 10 && wordByte(s.text[end]) {
		end++
	}
	return holdsNothing[string(s.text[start:end])]
}

// sometimes says if a statement without a block of its own runs only when
// something is true, as in if (old) key = other; and else key = other;.
func (s *boundSource) sometimes(start int) bool {
	if s.language == "python" {
		for start > 0 && s.blank(start-1, false) {
			start--
		}
		return start > 0 && s.text[start-1] == ':' // if old: key = other
	}
	if end, arrow := s.afterArrow(start); arrow {
		return !s.caseArrow(end) // () -> key = other
	}
	sign, word := s.before(start)
	return sign == ')' || word == "else" || sign == '|' && s.language == "rust" // || key = other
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

// firstWord gives the word that a statement of Python starts with, without the
// async of async def.
func (s *boundSource) firstWord(start int) string {
	for {
		end := start
		for end < len(s.text) && end-start < longestName && wordByte(s.text[end]) {
			end++
		}
		word := string(s.text[start:end])
		if word != "async" {
			return word
		}
		for start = end; start < len(s.text) && s.text[start] == ' '; {
			start++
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
		cut
		used
		line
		alone
	)
	type event struct{ position, kind, index int }
	var events []event
	names := map[string]bool{} // Only the names with a call on them are followed.
	for i, item := range s.uses {
		events = append(events, event{item.start, used, i})
		names[item.name] = true
	}
	for i, item := range s.typed {
		if names[item.name] {
			events = append(events, event{item.start, typed, i})
		}
	}
	for i, item := range s.assigned {
		if names[item.name] {
			events = append(events, event{item.start, assigned, i})
		}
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
		for i, one := range s.cuts {
			events = append(events, event{one.start, cut, i})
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
		if names[item.name] && !starts[item.start] {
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
	// as in [key.sign(d) for key in keys]. Only Python has the name last.
	aloneLater := func(name string, position int) bool {
		if !python {
			return false
		}
		list := later[name]
		i := sort.SearchInts(list, position+1)
		end := len(s.text)
		if j := sort.SearchInts(breaks, position); j < len(breaks) {
			end = breaks[j]
		}
		return i < len(list) && list[i] <= end
	}

	fields := s.knownFields(made)
	usedAt := map[int]furtherUse{}
	for _, item := range s.uses {
		usedAt[item.start] = item
	}
	all := newHeldNames(python)
	all.classes = fields != nil
	tried := s.tried()
	width := 0   // In Python, how far the line is moved in. Otherwise, how many { are open.
	first := ""  // In Python, the word that the line before starts with.
	firstAt := 0 // Where this line is.
	body := -1   // Where the body of a def starts that is on the same line.
	var parameters []string
	caseEnd := -1                                 // Where the last block ended that comes after case 1:
	sets, settled := map[int]int{}, map[int]int{} // How often a method changes the size of a field, and how often this is clear.
	for _, use := range slices.Concat(s.uses, s.fieldUses) {
		if start, one := fields.field(use.start); one && setLater[s.language][use.verb] {
			sets[start]++
		}
	}
	ofField := func(start int) heldValue {
		value := heldValue{rule: made[start], known: true, made: start + 1}
		if sets[start] != settled[start] {
			value.rule = value.rule.common(sourceRule{})
		}
		return value
	}
	// value is what a name holds where it is used.
	value := func(use furtherUse) (held *heldName, value heldValue) {
		if held = all.find(use.name); s.ownField(use) {
			held = all.field(use.name)
		}
		start := held != nil && held.field && held.typed != 0 && !held.local // No other value in this method yet.
		if start {
			value = held.ofMethods()
		} else if held != nil {
			value = held.now()
		}
		if made, one := fields.field(use.start); one && (start || !value.known || value.fromType && (held == nil || held.field || value.rule.algorithm == "")) {
			return held, ofField(made)
		}
		return held, value
	}
	var found []furtherFinding
	show := func(value heldValue, use furtherUse) {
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
	// statement gives a statement that runs only sometimes a block of its own,
	// as in if (old) key = other; else key = another;.
	statement := func(start, end int, do func()) {
		if !s.sometimes(start) {
			do()
			return
		}
		all.enter(heldBlock{width: width + 1, opener: first, choice: s.chained(start)}, start)
		do()
		after, ends := s.afterStatement(end)
		branch, last, more := s.otherBranch(after)
		if more = more && ends && !python; !more {
			all.leave(width, false)
			return
		}
		all.leave(width, true)
		all.starts, all.last = branch, last
	}
	for _, at := range events {
		if !s.work.more() {
			return nil
		}
		if all.choice != nil && !python && at.position > all.starts { // The else gives none of the names a value.
			all.settle(all.choice)
			all.choice = nil
		}
		if body >= 0 && at.position >= body && at.kind != line {
			width++
			all.enter(heldBlock{width: width, opener: first, function: true}, body)
			for _, name := range parameters {
				all.declare(name, heldName{})
			}
			first, parameters, body = "", nil, -1
		}
		switch at.kind {
		case line:
			if indent := s.indentation(at.position); indent >= 0 {
				width = indent
				word := s.firstWord(at.position + width)
				if all.choice != nil && width <= all.top().width { // An else without a block.
					all.settle(all.choice)
					all.choice = nil
				}
				more, last := word == "elif" || word == "else" && all.openedBy(width, "if", "elif", "except") != nil, false
				switch word {
				case "case":
					more, last = all.openedBy(width, "case") != nil, s.anyCase(at.position+width)
				case "except":
					if try := all.openedBy(width, "try"); try != nil {
						try.tries, more = true, true
					}
					more = more || all.openedBy(width, "except") != nil
					last = more
				}
				if all.leave(width, more); more {
					all.last = last
				}
				if width > all.top().width {
					all.enter(heldBlock{width: width, opener: first, function: first == "def", class: first == "class", straight: first == "with" && !s.suppresses(firstAt) || first == "match" || alwaysRuns[first], leaves: tried.leaves[firstAt]}, at.position)
				}
				if first == "def" && all.top().function {
					for _, name := range parameters {
						all.declare(name, heldName{})
					}
				}
				first, firstAt, parameters, body = word, at.position, nil, -1
				if word == "def" {
					body = s.bodyOnLine(at.position + width)
				}
			}
		case typed:
			item := s.typed[at.index]
			held := heldName{typed: item.start + 1, ofType: heldValue{rule: item.rule, known: true, fromType: true}}
			if item.parameter {
				if !all.top().waits {
					all.enter(heldBlock{width: width + 1, waits: true}, at.position)
				}
				held.value = held.ofType
			} else {
				held.value.empty = true
			}
			all.declare(item.name, held)
		case alone:
			item := s.bare[at.index]
			switch held := all.find(item.name); {
			case python && first == "def":
				parameters = append(parameters, item.name)
			case python:
				if all.give(item.name, held, heldValue{}); first == "global" || first == "nonlocal" {
					all.find(item.name).covers = true
				}
			case item.empty && len(all.blocks) > 1 && !all.top().class && (held == nil || held.typed == 0): // A try or an if gives it a value.
				all.declare(item.name, heldName{value: heldValue{empty: true}})
			case held == nil || held.ofType.known && !item.declared:
			case item.declared && held.typed != 0 && held.field && all.top().class: // The parameter of a method, which comes before its {.
				all.enter(heldBlock{width: width + 1, waits: true}, at.position)
				all.declare(item.name, heldName{})
			case item.declared && held.typed != 0:
				all.declare(item.name, heldName{})
			default:
				all.give(item.name, held, heldValue{})
			}
		case opens:
			width++
			block := heldBlock{width: width, class: fields.isClass(at.position), straight: s.straight[at.position] && !tried.partly[at.position], leaves: tried.leaves[at.position], choice: s.chained(at.position)}
			if sign, _ := s.before(at.position); block.straight && sign == ':' {
				block.opener = ":"
			}
			all.enter(block, at.position)
		case closes:
			if all.top().width == width && all.top().opener == ":" {
				caseEnd = at.position
			}
			width = max(0, width-1)
			start, last, more := s.otherBranch(at.position + 1)
			if handler, found := s.handlerAfter(at.position + 1); found && handler >= 0 {
				if try := all.top(); try.width > width && try.choice == nil {
					try.tries = true
				}
				start, last, more = handler, true, true
			}
			if all.leave(width, more); more {
				all.starts, all.last = start, last
			}
		case cut:
			if all.top().width == width && len(all.blocks) > 1 && !all.top().class {
				one := s.cuts[at.index]
				all.otherCase(at.position, s.goesOn(one, caseEnd), one.other)
			}
		case assigned:
			item := s.assigned[at.index]
			start := s.valueStart(item.end)
			rule, known := made[start]
			if from, use := usedAt[start]; !known && use && (s.derives(from.verb) || givesKey[s.language][from.verb]) {
				_, source := value(from)
				rule, known = source.rule, source.known
			}
			given := heldValue{rule: rule, known: known, made: start + 1, empty: !known && s.nothing(start)}
			held := all.find(item.name)
			if item.own {
				if held = all.field(item.name); held == nil {
					continue
				}
			}
			for from := start; known && given.known; {
				other, two := s.oneOfTwo(from)
				if !two {
					break
				}
				rule, also := made[other]
				given = (&heldName{}).common(given, heldValue{rule: rule, known: also, made: other + 1})
				from = other
			}
			if item.declared && all.top().class && !all.top().waits && (held == nil || held.typed != item.start+1) {
				all.declare(item.name, heldName{typed: item.start + 1}) // A field whose type says nothing.
				held = all.find(item.name)
			}
			if item.declared && (held == nil || held.typed != item.start+1) {
				all.declare(item.name, heldName{value: given})
				continue
			}
			if held != nil && held.typed == item.start+1 && !known && !given.empty {
				given = held.ofType
			}
			statement(item.start, item.end, func() { all.give(item.name, held, given) })
		case used:
			item := s.uses[at.index]
			held, holds := value(item)
			if !holds.known || s.derives(item.verb) || aloneLater(item.name, item.start) {
				continue
			}
			if setLater[s.language][item.verb] || s.language == "java" && item.verb == "init" && holds.rule.purpose == "key_generation" && holds.rule.listed() { // KeyGenerator
				statement(item.start, item.arguments, func() {
					rule, before := holds.rule, holds.rule
					if !holds.mixed {
						rule = s.setValue(rule, item)
					}
					// The size belongs to the call that made the object, when
					// both are in the same block.
					first := rule != before && holds.made > all.top().since && holds.made <= item.start && refine(holds.made-1, rule)
					if first {
						made[holds.made-1] = rule
					}
					if first || rule == before {
						settled[holds.made-1]++
					}
					if holds.rule = rule; held != nil {
						all.change(held, holds)
					}
					switch {
					case rule == before || rule.follows() || rule.bits == 0 && rule.parameter == "":
						show(holds, item)
					case !first && rule.reason != twoMeanings && rule.algorithm != "":
						if rule.reason = furtherCall; holds.fromType {
							rule.reason = declaredCall
						}
						found = append(found, furtherFinding{rule, item.start})
					}
				})
				continue
			}
			show(holds, item)
		}
	}
	for _, use := range s.fieldUses {
		if start, one := fields.field(use.start); one && !s.derives(use.verb) {
			show(ofField(start), use)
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
