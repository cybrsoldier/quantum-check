// SPDX-License-Identifier: Apache-2.0

package code

import (
	"slices"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

var javaClasses = wordSet("java.security.KeyPairGenerator java.security.KeyFactory java.security.Signature javax.crypto.KeyAgreement javax.crypto.KEM javax.crypto.KeyGenerator javax.crypto.Cipher")

func (s *boundSource) javaImport() bool {
	static := s.acceptWord("static")
	if s.peek().kind != wordToken {
		return true
	}
	path, name, _ := s.dotted(s.next())
	if static {
		if _, known := javaStatic[path]; known {
			s.bind(name, path)
		} else if javaStaticClasses[path] && s.accept('.') && s.accept('*') {
			s.bindAll(path)
		}
		return true
	}
	if rest, old := strings.CutPrefix(path, "org.spongycastle."); old { // Bouncy Castle for old versions of Android.
		path = bouncyJava + rest
	}
	if look := s.sourceCursor; look.accept('.') && look.accept('*') {
		s.bindAll(path)
		return true
	}
	// This class comes before one from import java.security.*.
	if !javaLibrary(path) && !s.library(path) && javaShort[name] {
		s.hidden[name] = true
	}
	s.bind(name, path)
	return true
}

// A javaConstant is static final String NAME = "text". It counts when the file
// declares nothing else with this name.
type javaConstant struct {
	value string
	start int
	local bool // A name in a method, which lasts to the end of its block.
}

// javaValue gives the text of a constant that a call at this place can see.
func (s *boundSource) javaValue(name string) string {
	known := s.constants[name]
	if known.local && (s.callAt < known.start || s.callAt > s.blockEnd(known.start)) {
		return "" // A name of another method, or a field of a class above.
	}
	return known.value
}

var javaModifiers = wordSet("static final private public protected")

func (s *boundSource) javaConstant(word, last string) {
	if word == "String" && last != "." && last != "new" {
		s.javaLocal() // String name = "text"; in a method.
		return
	}
	if !javaModifiers[word] || javaModifiers[last] {
		return // Only the first of them, so a row of them is read once.
	}
	look := s.sourceCursor
	static, final := false, false
	for modifier := word; ; {
		switch modifier {
		case "static":
			static = true
		case "final":
			final = true
		case "private", "public", "protected":
		default:
			return
		}
		if look.peek().kind != wordToken {
			return
		}
		if modifier = look.word(look.next()); modifier == "String" {
			break
		}
	}
	if !static || !final || look.peek().kind != wordToken {
		return
	}
	token := look.next()
	if known, again := s.constants[look.word(token)]; again && known.start == token.start || !look.accept('=') {
		return
	}
	value, plain := look.literal(look.next())
	if _, again := s.constants[look.word(token)]; again || !plain || look.peek().kind != ';' {
		value = ""
	}
	s.constants[look.word(token)] = javaConstant{value: value, start: token.start}
	s.again = true
}

// javaLocal reads String name = "text"; and final String name = "text";
// inside a method. Like a constant, it counts only when the file gives the
// name no other value and declares it nowhere else.
func (s *boundSource) javaLocal() {
	look := s.sourceCursor
	if look.peek().kind != wordToken {
		return
	}
	token := look.next()
	name := look.word(token)
	if known, again := s.constants[name]; again && known.start == token.start || !look.accept('=') {
		return
	}
	value, plain := look.literal(look.next())
	if _, again := s.constants[name]; again || !plain || look.peek().kind != ';' {
		value = ""
	}
	s.constants[name] = javaConstant{value, token.start, true}
	s.again = true
}

// javaNames follows the classes and the variables that a file declares.
type javaNames struct{}

func (javaNames) see(s *boundSource, token sourceToken, at place) {
	if token.kind != wordToken {
		return
	}
	switch at.last {
	case "class", "interface", "enum", "record":
		if javaShort[at.word] {
			s.hidden[at.word] = true
		}
	}
	known, constant := s.constants[at.word]
	if !constant || known.start == token.start {
		return
	}
	next := s.peek()
	declared := at.previous == ']' || at.previous == '.' || at.previous == '>' && !at.arrow ||
		next.kind == '-' && s.follows(next, '>') && at.last != "case" || s.assigns(next) ||
		(at.previous == '(' || at.previous == ',') && s.lambdaName()
	switch at.last {
	case "", "return", "case", "throw", "new", "assert", "else", "yield":
	default:
		declared = true
	}
	if declared && at.alone {
		s.constants[at.word] = javaConstant{start: known.start}
	}
}

// lambdaName says if the name that was just read is one of (a, b) -> ...
func (s *boundSource) lambdaName() bool {
	look := s.sourceCursor
	for range lambdaNames {
		switch look.next().kind {
		case ')':
			next := look.next()
			return next.kind == '-' && look.follows(next, '>')
		case ',':
			if look.next().kind != wordToken {
				return false
			}
		default:
			return false
		}
	}
	return false
}

// lambdaNames is how many names of (a, b) -> ... are read.
const lambdaNames = 16

func (s *boundSource) javaRules(path string, arguments []sourceArgument) []sourceRule {
	owner, known := strings.CutSuffix(path, ".getInstance")
	if !known || len(arguments) == 0 {
		return nil
	}
	name, plain := arguments[0].text, arguments[0].plain && arguments[0].quoted
	if !plain && arguments[0].plain && !arguments[0].dotted {
		name = s.javaValue(name)
		plain = name != ""
	}
	name = strings.ToUpper(name)
	var rules []sourceRule
	switch owner {
	case "java.security.KeyPairGenerator":
		rules = javaKey(name, "key_generation", jsKeyGeneration)
	case "java.security.KeyFactory": // It reads a key. One chosen while the program runs says nothing.
		if !plain {
			return nil
		}
		purpose, reason := "unknown", classicalCurve
		switch {
		case strings.HasPrefix(name, "RSA"):
			reason = classicalRSA
		case name == "DSA" || strings.HasPrefix(name, "ED") || name == "ECDSA":
			purpose, reason = "signature", classicalSignature
		}
		rules = javaKey(name, purpose, reason)
		for i, rule := range rules {
			rules[i] = rule.loading()
		}
	case "java.security.Signature":
		digest, key, with := strings.Cut(name, "WITH")
		switch {
		case with && strings.HasPrefix(key, "RSA"), name == "RSASSA-PSS":
			rules = []sourceRule{atRisk("RSA", "", "signature", jsRSASignature)}
		case with && strings.Contains(key, "ECDSA"):
			rules = []sourceRule{atRisk("ECC", "", "signature", classicalSignature)}
		case with && strings.HasPrefix(key, "DSA"), name == "DSA":
			rules = []sourceRule{atRisk("DSA", "", "signature", classicalSignature)}
		case strings.HasPrefix(name, "ED"):
			rules = javaKey(name, "signature", classicalSignature)
		default:
			if method, known := postQuantumMethod(name); known {
				rules = []sourceRule{method}
			}
		}
		for _, part := range strings.Split(digest, "AND") {
			if old := algorithmName(part); len(rules) != 0 && (old == "MD5" || old == "SHA-1") {
				rules = append(rules, atRisk(old, "", "signature", jsLegacyHash))
			}
		}
	case "javax.crypto.KeyAgreement":
		// X25519withSHA256KDF, ECDHCwithSHA1KDF and DHUwithSHA512CKDF.
		if base, _, with := strings.Cut(name, "WITH"); with {
			name = strings.TrimSuffix(base, "U")
		}
		if strings.HasPrefix(name, "ECDH") || name == "ECMQV" {
			name = "ECDH"
		}
		if name == "ECDH" || name == "DH" || name == "DIFFIEHELLMAN" || strings.HasPrefix(name, "X") {
			rules = javaKey(name, "key_establishment", classicalAgreement)
		}
	case "javax.crypto.KeyGenerator":
		if method, known := postQuantumMethod(name); known { // Bouncy Castle uses it for a KEM.
			rules = []sourceRule{method}
		}
	case "javax.crypto.KEM":
		if name == "DHKEM" { // It works with elliptic curves.
			rules = []sourceRule{atRisk("ECC", "", "key_establishment", classicalAgreement)}
		} else if method, known := postQuantumMethod(name); known {
			rules = []sourceRule{method}
		}
	case "javax.crypto.Cipher":
		if plain && name == "RSA" || (plain || arguments[0].quoted) && strings.HasPrefix(name, "RSA/") {
			_, padding := javaCipher(name)
			return []sourceRule{atRisk("RSA", "", "unknown", classicalEncryption).padded(padding)}
		}
		return nil
	default:
		return nil
	}
	if !plain {
		if owner == "javax.crypto.KeyGenerator" {
			return nil // Most of these make a key for AES.
		}
		// "RSA" + x keeps its name, and so does KeyUtils.RSA_ALGORITHM.
		if !arguments[0].quoted && arguments[0].plain {
			name = javaConstantMethod(arguments[0].text)
		}
		// The class still says what kind of call it is, as in Signature.
		purpose := "unknown"
		switch owner {
		case "java.security.Signature":
			purpose = "signature"
		case "javax.crypto.KeyAgreement", "javax.crypto.KEM":
			purpose = "key_establishment"
		case "java.security.KeyPairGenerator":
			purpose = "key_generation"
		}
		return []sourceRule{{algorithm: algorithmName(name), purpose: purpose, result: engine.Unknown, reason: jsArgumentComputed}}
	}
	return rules
}

// javaConstantMethod is the method in the name of a constant from another file,
// such as RSA in RSA_ALGORITHM or ALGORITHM_RSA. Any other name gives nothing.
func javaConstantMethod(name string) string {
	method := ""
	for _, part := range strings.Split(strings.ToUpper(name), "_") {
		switch part {
		case "ALGORITHM", "ALGO", "ALG", "NAME", "KEY", "TYPE", "DEFAULT", "SIGNATURE", "CIPHER", "KEYPAIR", "GENERATOR":
			continue
		}
		if method != "" {
			method += "-"
		}
		method += part
	}
	return method
}

// javaCipher reads the mode and the padding in a name such as
// AES/GCM/NoPadding. RSA has no mode, so its ECB means nothing.
func javaCipher(text string) (mode, padding string) {
	parts := strings.Split(strings.ToUpper(text), "/")
	if len(parts) != 3 {
		return "", ""
	}
	rsa := parts[0] == "RSA"
	switch parts[1] {
	case "CBC", "ECB", "CCM", "GCM", "CFB", "OFB", "CTR":
		if !rsa {
			mode = strings.ToLower(parts[1])
		}
	}
	switch name := parts[2]; {
	case rsa && name == "PKCS1PADDING":
		padding = paddingPKCS1
	case rsa && strings.HasPrefix(name, "OAEP"):
		padding = paddingOAEP
	case rsa && name == "NOPADDING":
		padding = "raw"
	case !rsa && name == "PKCS5PADDING":
		padding = "pkcs5"
	case !rsa && name == "PKCS7PADDING":
		padding = "pkcs7"
	}
	return mode, padding
}

func javaKey(name, purpose, reason string) []sourceRule {
	algorithm, parameter := "", ""
	switch name {
	case "RSA":
		algorithm = "RSA"
	case "RSASSA-PSS":
		algorithm, parameter = "RSA", "rsa-pss"
	case "EC", "ECDSA", "EDDSA":
		algorithm = "ECC"
	case "ECDH", "XDH":
		// These keys only agree on other keys.
		algorithm, purpose, reason = "ECC", "key_establishment", classicalAgreement
	case "DH", "DIFFIEHELLMAN":
		return []sourceRule{diffieHellman(0)}
	case "DSA":
		algorithm = "DSA"
	case "ED25519":
		algorithm = "Ed25519"
	case "X25519":
		algorithm = "X25519"
	case "ED448", "X448":
		algorithm, parameter = "ECC", strings.ToLower(name)
	default:
		method, known := postQuantumMethod(name)
		if !known {
			return nil
		}
		if purpose == "key_generation" {
			method = method.making()
		}
		return []sourceRule{method}
	}
	return []sourceRule{atRisk(algorithm, parameter, purpose, reason)}
}

// blockEnd gives where the block in { } that holds this place ends, or the end
// of the file. The ends of all blocks are found once, in one pass.
func (s *boundSource) blockEnd(at int) int {
	if s.blockEnds == nil {
		s.blockEnds = make([]int, len(s.braces))
		closing := make([]int, len(s.braces))
		holder := make([]int, len(s.braces))
		var open []int
		for i, brace := range s.braces {
			if s.text[brace] == '{' {
				open = append(open, i)
				closing[i] = len(s.text)
			} else if len(open) != 0 {
				closing[open[len(open)-1]] = brace
				open = open[:len(open)-1]
			}
			holder[i] = -1
			if len(open) != 0 {
				holder[i] = open[len(open)-1]
			}
		}
		for i := range s.braces {
			s.blockEnds[i] = len(s.text)
			if holder[i] >= 0 {
				s.blockEnds[i] = closing[holder[i]]
			}
		}
	}
	i, _ := slices.BinarySearch(s.braces, at)
	if i == 0 {
		return len(s.text)
	}
	return s.blockEnds[i-1]
}
