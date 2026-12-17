// SPDX-License-Identifier: Apache-2.0

package code

import (
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

var javaClasses = wordSet("java.security.KeyPairGenerator java.security.Signature javax.crypto.KeyAgreement javax.crypto.Cipher")

func (s *boundSource) javaImport() bool {
	if s.acceptWord("static") || s.peek().kind != wordToken {
		return true
	}
	path, name, _ := s.dotted(s.next())
	if look := s.sourceCursor; look.accept('.') && look.accept('*') {
		s.bindAll(path)
		return true
	}
	// This class comes before one from import java.security.*.
	if !javaClasses[path] && (javaClasses["java.security."+name] || javaClasses["javax.crypto."+name]) {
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
}

var javaModifiers = wordSet("static final private public protected")

func (s *boundSource) javaConstant(word, last string) {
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
	s.constants[look.word(token)] = javaConstant{value, token.start}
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
		if javaClasses["java.security."+at.word] || javaClasses["javax.crypto."+at.word] {
			s.hidden[at.word] = true
		}
	}
	known, constant := s.constants[at.word]
	if !constant || known.start == token.start {
		return
	}
	next := s.peek()
	declared := at.previous == ']' || at.previous == '.' || at.previous == '>' && !at.arrow ||
		next.kind == '-' && s.follows(next, '>') && at.last != "case" || s.assigns(next)
	switch at.last {
	case "", "return", "case", "throw", "new", "assert", "else", "yield":
	default:
		declared = true
	}
	if declared && at.alone {
		s.constants[at.word] = javaConstant{start: known.start}
	}
}

func (s *boundSource) javaRules(path string, arguments []sourceArgument) []sourceRule {
	owner, known := strings.CutSuffix(path, ".getInstance")
	if !known || len(arguments) == 0 {
		return nil
	}
	name, plain := arguments[0].text, arguments[0].plain && arguments[0].quoted
	if !plain && arguments[0].plain && !arguments[0].dotted {
		name = s.constants[name].value
		plain = name != ""
	}
	name = strings.ToUpper(name)
	var rules []sourceRule
	switch owner {
	case "java.security.KeyPairGenerator":
		rules = javaKey(name, "key_generation", jsKeyGeneration)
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
		}
		for _, part := range strings.Split(digest, "AND") {
			if old := algorithmName(part); len(rules) != 0 && (old == "MD5" || old == "SHA-1") {
				rules = append(rules, atRisk(old, "", "signature", jsLegacyHash))
			}
		}
	case "javax.crypto.KeyAgreement":
		if strings.HasPrefix(name, "ECDH") {
			name = "ECDH"
		}
		if name == "ECDH" || strings.HasPrefix(name, "X") {
			rules = javaKey(name, "key_establishment", classicalAgreement)
		}
	case "javax.crypto.Cipher":
		if plain && name == "RSA" || (plain || arguments[0].quoted) && strings.HasPrefix(name, "RSA/") {
			return []sourceRule{atRisk("RSA", "", "unknown", classicalEncryption)}
		}
		return nil
	default:
		return nil
	}
	if !plain && algorithmName(name) != "" {
		return nil // "RSA" + x keeps its name as a cue.
	}
	if !plain {
		return []sourceRule{{purpose: "unknown", result: engine.Unknown, reason: jsArgumentComputed}}
	}
	return rules
}

func javaKey(name, purpose, reason string) []sourceRule {
	algorithm, parameter := "", ""
	switch name {
	case "RSA":
		algorithm = "RSA"
	case "RSASSA-PSS":
		algorithm, parameter = "RSA", "rsa-pss"
	case "EC", "ECDSA", "ECDH", "EDDSA", "XDH":
		algorithm = "ECC"
	case "DSA":
		algorithm = "DSA"
	case "ED25519":
		algorithm = "Ed25519"
	case "X25519":
		algorithm = "X25519"
	case "ED448", "X448":
		algorithm, parameter = "ECC", strings.ToLower(name)
	default:
		return nil
	}
	return []sourceRule{atRisk(algorithm, parameter, purpose, reason)}
}
