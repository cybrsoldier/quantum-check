// SPDX-License-Identifier: Apache-2.0

package code

import (
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

// objectVerbs are the calls on an object whose method is only listed, such as
// AES, HMAC or ML-KEM, with the purposes of the objects that have such a call.
// They give entries for the inventory and never a finding that counts.
// derived marks a call that gives another object of the same method.
var objectVerbs = func() map[string]map[string]string {
	verbs := map[string]map[string]string{}
	for language, groups := range map[string]map[string]string{
		"python": {
			"encryption": "encrypt decrypt encrypt_and_digest decrypt_and_verify encrypt_and_tag update update_into finalize finalize_with_tag authenticate_additional_data " +
				"encrypt_at_time decrypt_at_time rotate encrypt_into decrypt_into",
			"hash":      "update finalize digest hexdigest",
			"mac":       "update finalize digest hexdigest verify hexverify sign unsign dumps loads sign_object unsign_object make_token check_token generate",
			"signature": "sign verify", "key_establishment": "encapsulate decapsulate encap_secret decap_secret",
			"key_derivation": "derive verify hash check_needs_rehash generate_password_hash check_password_hash", "key_generation": "generate_keypair",
			derived: "encryptor decryptor public_key",
		},
		"java": {
			"encryption": "init update updateAAD doFinal wrap unwrap processByte processBytes processBlock processAADBytes",
			"key_wrap":   "init wrap unwrap",
			"hash":       "update digest doFinal", "mac": "init update doFinal",
			"signature": "initSign initVerify update sign verify init generateSignature verifySignature", "key_establishment": "newEncapsulator newDecapsulator init doPhase generateSecret getSession",
			"key_derivation": "generateSecret init generateBytes", "key_generation": "initialize init generateKeyPair genKeyPair generateKey",
			engine.KeyLoading: "init", // A key manager for TLS gets its keys after it is made.
			derived:           "getPublic getPrivate",
		},
		"csharp": {
			"encryption": "Encrypt Decrypt CreateEncryptor CreateDecryptor EncryptCbc DecryptCbc EncryptEcb DecryptEcb EncryptCfb DecryptCfb TryEncryptCbc TryDecryptCbc TryEncryptEcb TryDecryptEcb " +
				"EncryptKeyWrapPadded DecryptKeyWrapPadded GenerateKey GenerateIV TransformBlock TransformFinalBlock Init ProcessBytes ProcessBlock ProcessAadBytes DoFinal KeySize Mode",
			"hash":      "ComputeHash ComputeHashAsync TryComputeHash TransformBlock TransformFinalBlock AppendData GetHashAndReset TryGetHashAndReset GetCurrentHash BlockUpdate DoFinal",
			"mac":       "ComputeHash ComputeHashAsync TryComputeHash TransformBlock TransformFinalBlock AppendData GetHashAndReset TryGetHashAndReset GetCurrentHash Init BlockUpdate DoFinal",
			"signature": "SignData VerifyData SignHash VerifyHash SignPreHash VerifyPreHash SignMu VerifyMu Init BlockUpdate GenerateSignature VerifySignature", "key_establishment": "Encapsulate Decapsulate",
			"key_derivation": "GetBytes", "key_generation": "Init GenerateKeyPair",
		},
		"rust": {
			"encryption": "encrypt decrypt encrypt_in_place decrypt_in_place encrypt_in_place_detached decrypt_in_place_detached seal_in_place_append_tag seal_in_place_separate_tag open_in_place " +
				"apply_keystream encrypt_block decrypt_block encrypt_padded_mut decrypt_padded_mut",
			"hash": "update chain_update finalize finalize_reset finalize_fixed finalize_xof finish", "mac": "update chain_update finalize finalize_reset verify verify_slice",
			"signature": "sign try_sign verify", "key_establishment": "encapsulate decapsulate", "key_derivation": "expand expand_multi_info hash_password verify_password",
			derived: "encapsulation_key verifying_key public_key",
		},
		"typescript": {
			"encryption": "update final setAAD getAuthTag setAuthTag setAutoPadding encrypt decrypt start finish",
			"hash":       "update digest digestInto copy", "mac": "update digest digestInto",
			"signature": "sign verify", "key_establishment": "encapsulate decapsulate",
		},
		"go": {
			"encryption": "Seal Open Encrypt Decrypt CryptBlocks XORKeyStream", "hash": "Write Sum Sum32", "mac": "Write Sum",
			"signature": "Sign SignDeterministic Verify", "key_establishment": "Encapsulate Decapsulate", "key_derivation": "Read",
			derived: "GenerateKey NewPrivateKey NewPublicKey Public PublicKey EncapsulationKey",
		},
	} {
		verbs[language] = map[string]string{}
		for purpose, names := range groups {
			for _, name := range strings.Fields(names) {
				verbs[language][name] += purpose + " "
			}
		}
	}
	return verbs
}()

// objectUse is what a call shows on an object whose method is only listed, or
// is one of the new methods.
func objectUse(language string, rule sourceRule, verb string) (sourceRule, bool) {
	purposes := objectVerbs[language][verb]
	if purposes == "" || !rule.follows() {
		return sourceRule{}, false
	}
	purpose := rule.purpose
	making := purpose == "key_generation" && strings.Contains(purposes, "key_generation")
	if engine.NewMethod(rule.algorithm) && !making { // A key pair gives keys for its method.
		if purpose = "signature"; strings.Contains(rule.algorithm, "KEM") {
			purpose = "key_establishment"
			making = strings.Contains(purposes, "key_generation")
		} else if !engine.Stateful(rule.algorithm) {
			making = strings.Contains(purposes, "key_generation") && !strings.Contains(purposes, purpose)
		}
		if making {
			purpose = "key_generation"
		}
	}
	if !strings.Contains(purposes, purpose+" ") {
		return sourceRule{}, false
	}
	use := listed(rule.algorithm, purpose)
	use.parameter, use.bits, use.variant, use.mode, use.padding, use.unsure = rule.parameter, rule.bits, rule.variant, rule.mode, rule.padding, rule.unsure
	return use, true
}

// follows says if later calls on what this rule stands for are looked for,
// though the method is only listed or new.
func (r sourceRule) follows() bool {
	return r.algorithm != "" && (r.listed() && !r.open() || engine.NewMethod(r.algorithm)) && r.source == ""
}

// setLater are the calls and properties that choose the size, the curve or the
// mode of an object after it is made.
var setLater = map[string]map[string]bool{
	"java":   wordSet("initialize"),
	"csharp": wordSet("KeySize Mode"),
}

// setValue reads such a call or property, as in generator.initialize(1024),
// generator.initialize(new ECGenParameterSpec("secp384r1")) or
// aes.Mode = CipherMode.ECB, and gives what the object is afterwards. The
// value counts only when nothing else belongs to it, unlike 1024 * factor.
// Otherwise the size, the curve or the mode from before is over too.
func (s *boundSource) setValue(rule sourceRule, use furtherUse) sourceRule {
	if key, found := s.setKey(rule, use); found {
		return key
	}
	c := s.lookahead(use.arguments)
	defer func() { s.read += uint(argumentBytes - c.left) }()
	ends := func() bool {
		kind := c.peek().kind
		return kind == ';' || kind == ',' || kind == ')'
	}
	open := rule // When the value is not clear.
	if open.mode = ""; use.verb != "Mode" {
		open = rule
		open.bits, open.parameter = 0, ""
	}
	when := func(clear bool, rule sourceRule) sourceRule {
		if clear {
			return rule
		}
		return open
	}
	inside := false // new ECGenParameterSpec(
	for {
		c.acceptWord("new")
		token := c.next()
		if token.kind == stringToken {
			text, plain := c.literal(token)
			set, fits := rule.set(text)
			return when(fits && inside && plain && ends() && c.closesValue(), set)
		}
		if token.kind != wordToken {
			return open
		}
		if word := c.word(token); word[0] >= '0' && word[0] <= '9' {
			sized := rule.algorithm == "" || asymmetric[rule.algorithm] || rule.listed()
			rule.bits = keySize(strings.TrimRight(word, "uUlL"))
			return when(sized && rule.parameter == "" && ends() && (!inside || c.closesValue()), rule)
		}
		name, last, _ := c.dotted(token)
		if use.verb == "Mode" {
			if rule.mode = ""; strings.HasSuffix(name, "CipherMode."+last) && rule.algorithm != "" {
				rule.mode = map[string]string{"CBC": "cbc", "ECB": "ecb", "CFB": "cfb", "OFB": "ofb"}[last]
			}
			return when(ends(), rule)
		}
		if !inside && c.peek().kind == '(' && (strings.Contains(last, "Spec") || strings.Contains(last, "Curve")) {
			c.next()
			inside = true
			continue
		}
		set, fits := rule.set(last)
		return when(fits && ends() && (!inside || c.closesValue()), set)
	}
}

// closesValue says if the bracket that is open ends, and the value with it.
func (c *sourceCursor) closesValue() bool {
	for depth := 1; depth > 0; {
		switch c.next().kind {
		case 0:
			return false
		case '(':
			depth++
		case ')':
			depth--
		}
	}
	kind := c.peek().kind
	return kind == ';' || kind == ',' || kind == ')'
}

// set gives the rule with the curve or the parameter set that a name stands
// for, when it fits.
func (r sourceRule) set(name string) (sourceRule, bool) {
	if method, known := postQuantumMethod(name); known {
		if r.algorithm == "" || r.algorithm == method.algorithm {
			method.purpose = r.purpose
			return method, true
		}
		return r, false
	}
	if curve, bits := namedCurve(strings.ToLower(name)); curve != "" && r.algorithm == "ECC" {
		r.parameter, r.bits = curve, bits
		return r, true
	}
	return r, false
}
