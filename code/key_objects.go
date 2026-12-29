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

var (
	// randomSource matches RandomNumberGenerator.GetBytes( and new SecureRandom(,
	// and otherwise the name of a variable that stands alone.
	randomSource = regexp.MustCompile(`^\s*(?:(?:new\s+)?(?:\w{1,60}\s*\.\s*){0,8}(?:(?:SecureRandom|RandomNumberGenerator|RNGCryptoServiceProvider)\b|getSecureRandom\s*\()|(?:this\s*\.\s*)?([A-Za-z_]\w{0,100})\s*[,)])`)

	// randomNamed matches SecureRandom random = ..., a parameter, and
	// var random = new SecureRandom().
	randomNamed = regexp.MustCompile(`\bSecureRandom\s+([A-Za-z_]\w{0,100})|\b([A-Za-z_]\w{0,100})\s*=\s*(?:new\s+)?(?:\w{1,60}\s*\.\s*){0,8}(?:SecureRandom\b|getSecureRandom\s*\()`)
)

// takesRandom says if the first argument of a call is a source of random numbers.
func (s *boundSource) takesRandom(call sourceCall) bool {
	found := randomSource.FindSubmatch(s.text[call.arguments:min(len(s.text), call.arguments+600)])
	return found != nil && (found[1] == nil || s.randomNames()[string(found[1])])
}

// randomNames are the names of the file for a source of random numbers. It is
// read once for them.
func (s *boundSource) randomNames() map[string]bool {
	if s.randoms == nil {
		s.randoms = map[string]bool{}
		if bytes.Contains(s.text, []byte("SecureRandom")) {
			for _, name := range randomNamed.FindAllSubmatch(s.text, -1) {
				s.randoms[string(name[1])+string(name[2])] = true
			}
		}
	}
	return s.randoms
}
