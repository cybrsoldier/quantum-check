// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"regexp"

	"github.com/cybrsoldier/quantum-check/engine"
)

// heldKey is the rule for an object that holds a key, such as
// new Ed25519PrivateKeyParameters(bytes, 0). The key is new when it is made of
// random numbers.
func (s *boundSource) heldKey(rule sourceRule, call sourceCall) sourceRule {
	if rule.purpose == engine.KeyLoading && s.takesRandom(call) {
		rule.purpose, rule.reason = "key_generation", jsKeyGeneration
	}
	return rule
}

// randomSource matches RandomNumberGenerator.GetBytes( and new SecureRandom(,
// and otherwise the name of a variable that stands alone.
var randomSource = regexp.MustCompile(`^\s*(?:(?:new\s+)?(?:\w{1,60}\.){0,8}(?:SecureRandom|RandomNumberGenerator|RNGCryptoServiceProvider)\b|([A-Za-z_]\w{0,100})\s*[,)])`)

// takesRandom says if the first argument of a call is a source of random numbers.
func (s *boundSource) takesRandom(call sourceCall) bool {
	text := s.text[call.arguments:min(len(s.text), call.arguments+600)]
	found := randomSource.FindSubmatch(text)
	if found == nil {
		return false
	}
	name := found[1]
	if name == nil {
		return true
	}
	for rest := s.text; ; { // SecureRandom random = ..., or a parameter.
		at := bytes.Index(rest, []byte("SecureRandom"))
		if at < 0 {
			return false
		}
		rest = rest[at+len("SecureRandom"):]
		declared := bytes.TrimLeft(rest, " \t\r\n")
		if len(declared) < len(rest) && bytes.HasPrefix(declared, name) && (len(declared) == len(name) || !wordByte(declared[len(name)])) {
			return true
		}
	}
}
