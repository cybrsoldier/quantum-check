// SPDX-License-Identifier: Apache-2.0

package code

import (
	"slices"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

const pythonAsymmetric = "cryptography.hazmat.primitives.asymmetric."

// namedByArgument marks a call whose first argument is the name of a method.
const namedByArgument = "method named by the first argument"

// Calls that name a method, by the full name of the call.
// pythonJudged has the calls that do not come from the inventory lists.
var pythonCalls, pythonJudged = func() (map[string]sourceRule, map[string]bool) {
	calls := map[string]sourceRule{
		"cryptography.hazmat.primitives.hashes.MD5":             hashRule("MD5"),
		"cryptography.hazmat.primitives.hashes.SHA1":            hashRule("SHA-1"),
		pythonAsymmetric + "rsa.generate_private_key":           atRisk("RSA", "", "key_generation", jsKeyGeneration),
		pythonAsymmetric + "ec.generate_private_key":            atRisk("ECC", "", "key_generation", jsKeyGeneration),
		pythonAsymmetric + "dsa.generate_private_key":           atRisk("DSA", "", "key_generation", jsKeyGeneration),
		pythonAsymmetric + "ed25519.Ed25519PrivateKey.generate": atRisk("Ed25519", "", "key_generation", jsKeyGeneration),
		pythonAsymmetric + "ed448.Ed448PrivateKey.generate":     atRisk("ECC", "ed448", "key_generation", jsKeyGeneration),
		pythonAsymmetric + "x25519.X25519PrivateKey.generate":   atRisk("X25519", "", "key_generation", jsKeyGeneration),
		pythonAsymmetric + "x448.X448PrivateKey.generate":       atRisk("ECC", "x448", "key_generation", jsKeyGeneration),
		pythonAsymmetric + "ec.ECDSA":                           atRisk("ECC", "", "signature", classicalSignature),
		pythonAsymmetric + "ec.ECDH":                            atRisk("ECC", "", "key_establishment", classicalAgreement),
		pythonAsymmetric + "padding.PSS":                        atRisk("RSA", "", "signature", jsRSASignature).padded(paddingPSS),
		pythonAsymmetric + "padding.OAEP":                       atRisk("RSA", "", "unknown", classicalEncryption).padded(paddingOAEP),
		pythonAsymmetric + "padding.PKCS1v15":                   atRisk("RSA", "", "unknown", classicalRSA).padded(paddingPKCS1),
		pythonAsymmetric + "dh.generate_parameters":             diffieHellman(0),
		pythonAsymmetric + "dh.DHParameterNumbers":              diffieHellman(0),
		"hmac.new":                   atRisk("", "", "mac", jsLegacyHash),
		"hmac.HMAC":                  atRisk("", "", "mac", jsLegacyHash),
		"hmac.digest":                atRisk("", "", "mac", jsLegacyHash),
		"oqs.KeyEncapsulation":       {reason: namedByArgument},
		"oqs.Signature":              {reason: namedByArgument},
		"oqs.StatefulSignature":      {reason: namedByArgument},
		"rsa.newkeys":                atRisk("RSA", "", "key_generation", jsKeyGeneration),
		"ecdsa.SigningKey.generate":  atRisk("ECC", "", "key_generation", jsKeyGeneration),
		"paramiko.RSAKey.generate":   atRisk("RSA", "", "key_generation", jsKeyGeneration),
		"paramiko.ECDSAKey.generate": atRisk("ECC", "", "key_generation", jsKeyGeneration),
	}
	for _, module := range []string{"authlib.jose.", "authlib.jose.jwk.", "joserfc.jwk."} {
		calls[module+"RSAKey.generate_key"] = atRisk("RSA", "", "key_generation", jsKeyGeneration)
		calls[module+"ECKey.generate_key"] = atRisk("ECC", "", "key_generation", jsKeyGeneration)
		calls[module+"OKPKey.generate_key"] = sourceRule{purpose: "key_generation", reason: namedByArgument}
	}
	for module, sizes := range map[string][]string{"mlkem.MLKEM": {"768", "1024"}, "mldsa.MLDSA": {"44", "65", "87"}} {
		for _, size := range sizes {
			rule, _ := postQuantumMethod(module[strings.IndexByte(module, '.')+1:] + size)
			calls[pythonAsymmetric+module+size+"PrivateKey.generate"] = rule.making()
			calls[pythonAsymmetric+module+size+"PrivateKey.from_seed_bytes"] = rule.loading()
			calls[pythonAsymmetric+module+size+"PublicKey.from_public_bytes"] = rule.loading()
		}
	}
	lms := newMethod("LMS", "", "signature")
	for _, call := range []string{"hsslms.LMS_Priv", "hsslms.HSS_Priv", "hsslms.PersHSS_Priv", "pyhsslms.LmsPrivateKey", "pyhsslms.HssPrivateKey", "pyhsslms.HssLmsPrivateKey.genkey"} {
		calls[call] = lms.making()
	}
	for _, call := range []string{"hsslms.LMS_Pub", "hsslms.HSS_Pub", "pyhsslms.LmsPublicKey", "pyhsslms.HssPublicKey", "pyhsslms.HssLmsPrivateKey", "pyhsslms.HssLmsPublicKey"} {
		calls[call] = lms.loading()
	}
	for _, library := range []string{"Crypto.", "Cryptodome."} {
		// Its Diffie-Hellman works with elliptic curves only.
		calls[library+"Protocol.DH.key_agreement"] = atRisk("ECC", "", "key_establishment", classicalAgreement)
		calls[library+"PublicKey.RSA.generate"] = atRisk("RSA", "", "key_generation", jsKeyGeneration)
		calls[library+"PublicKey.ECC.generate"] = atRisk("ECC", "", "key_generation", jsKeyGeneration)
		calls[library+"PublicKey.DSA.generate"] = atRisk("DSA", "", "key_generation", jsKeyGeneration)
		calls[library+"Signature.pkcs1_15.new"] = atRisk("RSA", "", "signature", jsRSASignature).padded(paddingPKCS1)
		calls[library+"Signature.pss.new"] = atRisk("RSA", "", "signature", jsRSASignature).padded(paddingPSS)
		calls[library+"Signature.PKCS1_v1_5.new"] = atRisk("RSA", "", "signature", jsRSASignature).padded(paddingPKCS1)
		calls[library+"Signature.PKCS1_PSS.new"] = atRisk("RSA", "", "signature", jsRSASignature).padded(paddingPSS)
		calls[library+"Cipher.PKCS1_OAEP.new"] = atRisk("RSA", "", "unknown", classicalEncryption).padded(paddingOAEP)
		calls[library+"Cipher.PKCS1_v1_5.new"] = atRisk("RSA", "", "unknown", classicalEncryption).padded(paddingPKCS1)
	}
	judged := map[string]bool{}
	for name := range calls {
		judged[name] = true
	}
	addPythonInventory(calls)
	for name := range calls {
		wantedCalls["python"][name[1+strings.LastIndexByte(name, '.'):]] = true
	}
	return calls, judged
}()

// Every module on the way to one of these calls, and the calls themselves.
var pythonModules = func() map[string]bool {
	modules := map[string]bool{}
	for path := range pythonCalls {
		for ; path != ""; path = path[:max(0, strings.LastIndexByte(path, '.'))] {
			modules[path] = true
		}
	}
	return modules
}()

// foundByName are the calls that the match by text finds, as in hashlib.md5(x).
var foundByName = wordSet("hashlib.md5 hashlib.sha1 hashlib.sha256 hashlib.sha512")

// pythonCurvePlace is where these calls take their curve.
var pythonCurvePlace = map[string]int{
	pythonAsymmetric + "ec.EllipticCurvePublicKey.from_encoded_point": 0,
	pythonAsymmetric + "ec.derive_private_key":                        1,
	pythonAsymmetric + "ec.EllipticCurvePublicNumbers":                2,
	"ecdsa.VerifyingKey.from_public_key_recovery":                     2,
	"ecdsa.VerifyingKey.from_public_key_recovery_with_digest":         2,
	"ecdsa.ECDH": 0, "ecdsa.ecdh.ECDH": 0,
	"ecdsa.SigningKey.from_string": 1, "ecdsa.SigningKey.from_secret_exponent": 1, "ecdsa.VerifyingKey.from_string": 1, "ecdsa.VerifyingKey.from_public_point": 1,
	"ecdsa.keys.SigningKey.from_string": 1, "ecdsa.keys.SigningKey.from_secret_exponent": 1, "ecdsa.keys.VerifyingKey.from_string": 1, "ecdsa.keys.VerifyingKey.from_public_point": 1,
}

func pythonRules(path string, arguments []sourceArgument) []sourceRule {
	rule, known := pythonCalls[path]
	if !known {
		return nil
	}
	if strings.HasSuffix(path, ".OKPKey.generate_key") {
		return pythonEdwardsKey(arguments)
	}
	if rule.reason == namedByArgument {
		if len(arguments) == 0 || !arguments[0].quoted || !arguments[0].plain {
			return []sourceRule{{purpose: "unknown", result: engine.Unknown, reason: jsArgumentComputed}}
		}
		if rule, known = postQuantumMethod(arguments[0].text); !known {
			return nil
		}
	}
	if strings.HasPrefix(path, "hashlib.") && rule.open() {
		// hashlib.new("sha3_256", data), and hashlib.file_digest(file, "sha256").
		name, place := "name", 0
		if path == "hashlib.file_digest" {
			name, place = "digest", 1
		}
		text, plain := argument(arguments, name, place)
		if quoted := slices.ContainsFunc(arguments, func(one sourceArgument) bool { return one.quoted && one.text == text }); !plain || !quoted && !strings.HasPrefix(text, "hashlib.") {
			return []sourceRule{rule}
		}
		return orOtherName(hashNamed(strings.ToUpper(strings.ReplaceAll(strings.TrimPrefix(text, "hashlib."), "_", "-"))), "hash")
	}
	if place, takes := pythonCurvePlace[path]; takes {
		if text, plain := argument(arguments, "curve", place); plain {
			rule.parameter, rule.bits = pythonCurve(text)
		}
	}
	if len(arguments) == 0 && (path == "coincurve.PrivateKey" || path == "coincurve.keys.PrivateKey") {
		return []sourceRule{walletMade} // Without a value it makes a new key.
	}
	if path == "ellipticcurve.PrivateKey" || path == "ellipticcurve.privateKey.PrivateKey" {
		// PrivateKey(curve=secp256k1, secret=None) makes a new key without a secret.
		if secret, plain := argument(arguments, "secret", 1); secret == "" && !plain || secret == "None" {
			rule = walletMade
		}
		if slices.ContainsFunc(arguments, func(one sourceArgument) bool { return one.name != "secret" }) {
			curve, _ := argument(arguments, "curve", 0)
			rule.parameter, rule.bits = pythonCurve(curve)
		}
		return []sourceRule{rule}
	}
	if strings.HasPrefix(path, "hmac.") {
		// The hash is a name in quotes, hashlib.sha1 or sha1. Only an old one counts.
		name := "digestmod"
		if path == "hmac.digest" {
			name = "digest"
		}
		text, plain := argument(arguments, name, 2)
		rule.algorithm = map[string]string{"md5": "MD5", "sha1": "SHA-1", "sha-1": "SHA-1"}[strings.ToLower(text)]
		if plain && rule.algorithm != "" {
			return []sourceRule{rule}
		}
		if hash := hmacHashes[strings.ToLower(text)]; plain && hash != "" {
			return []sourceRule{listed("HMAC-"+hash, "mac")}
		}
		return []sourceRule{listed("HMAC", "mac")} // The hash is not named here.
	}
	if strings.HasSuffix(path, ".Cipher.AES.new") {
		text, _ := argument(arguments, "mode", 1)
		rule.mode = modeNamed(text)
	}
	if strings.HasSuffix(path, ".dh.generate_parameters") {
		if text, plain := argument(arguments, "key_size", 1); plain {
			rule.bits = keySize(text)
		}
	}
	if rule.purpose != "key_generation" {
		return []sourceRule{rule}
	}
	// Where the size or the curve is, when the call says it.
	name, place := "", 0
	switch {
	case strings.HasSuffix(path, ".rsa.generate_private_key"):
		name, place = "key_size", 1
	case strings.HasSuffix(path, ".dsa.generate_private_key"):
		name = "key_size"
	case strings.HasSuffix(path, ".RSAKey.generate_key"):
		if text, plain := given(arguments, "key_size", "2048"); plain {
			rule.bits = keySize(text)
		}
		return []sourceRule{rule}
	case strings.HasSuffix(path, ".ECKey.generate_key"):
		if text, plain := given(arguments, "crv", "P-256"); plain {
			rule.parameter, rule.bits = pythonCurve(text)
		}
		return []sourceRule{rule}
	case strings.HasPrefix(path, "rsa."):
		name = "nbits"
	case rule.algorithm == "RSA" || rule.algorithm == "DSA":
		name = "bits"
	case rule.algorithm == "ECC" && rule.parameter == "":
		name = "curve"
	default:
		return []sourceRule{rule}
	}
	if text, plain := argument(arguments, name, place); plain {
		if name == "curve" {
			rule.parameter, rule.bits = pythonCurve(text)
		} else {
			rule.bits = keySize(text)
		}
	}
	return []sourceRule{rule}
}

// given is the argument of this name or place, and what the library takes when
// the call does not have it.
func given(arguments []sourceArgument, name, otherwise string) (string, bool) {
	for i, value := range arguments {
		if value.name == name || value.name == "" && i == 0 {
			return value.text, value.plain
		}
	}
	return otherwise, true
}

// pythonEdwardsKey reads what OKPKey.generate_key makes.
func pythonEdwardsKey(arguments []sourceArgument) []sourceRule {
	if text, plain := given(arguments, "crv", "Ed25519"); plain && (strings.HasPrefix(text, "Ed") || strings.HasPrefix(text, "X")) {
		if rule, known := webMethod("generateKey", text, 0); known {
			return []sourceRule{rule}
		}
	}
	return []sourceRule{{purpose: "key_generation", result: engine.Unknown, reason: jsArgumentComputed}}
}

// pythonCurve reads the names that the Python libraries use for a curve.
func pythonCurve(text string) (string, int) {
	name := strings.TrimPrefix(strings.ToLower(text), "nist ")
	switch name {
	case "nist256p", "p256":
		name = "p-256"
	case "nist384p", "p384":
		name = "p-384"
	case "nist521p", "p521":
		name = "p-521"
	case "ed25519", "ed448":
		return name, 0
	}
	return namedCurve(name)
}

// pythonNames follows what the file gives a value or a parameter.
type pythonNames struct {
	targets    []string // Imported names in this statement.
	assigned   int      // How many of them stand before an = sign.
	value      byte     // What follows the last = sign: 0, '=', 'N' for None, or '*'.
	first      bool     // The next word starts the statement.
	compound   bool     // It is an if, a with and so on, which ends with a colon.
	parameters int      // Depth inside the brackets of def, and zero outside.
	group      int      // The same for "as (a, b)".
	lambda     int      // Depth of a lambda plus one, before its colon.
	loop       bool     // Between for and in.
	typed      bool     // After the colon of "key: Type = value".
	index      int      // Depth inside the brackets of a[b] or a(b), and zero outside.
	capture    bool     // In "case pattern:", where a name gets a value.
}

var pythonCompound = wordSet("if elif else try except finally with for while def class async match case")

func (p *pythonNames) see(s *boundSource, token sourceToken, at place) {
	ends := at.depth == 0 && (token.kind == 0 || token.kind == lineToken || token.kind == ';' || token.kind == ':' && p.compound && p.lambda == 0)
	if ends || token.kind == 0 {
		// rsa = None is the usual way to say that the library is missing.
		if p.value != 'N' {
			for _, name := range p.targets[:p.assigned] {
				s.hide(name)
			}
		}
		*p = pythonNames{targets: p.targets[:0], first: true}
		return
	}
	switch {
	case p.value == '=' && at.word == "None":
		p.value = 'N'
	case p.value != 0:
		p.value = '*'
	}
	switch token.kind {
	case '=':
		if at.depth == 0 && s.assigns(token) {
			p.assigned, p.value, p.typed = len(p.targets), '=', false
		}
	case ':':
		if p.lambda == at.depth+1 {
			p.lambda = 0
		} else if at.depth == 0 {
			p.typed = true
		}
	case '(', '[':
		if p.index == 0 && (at.previous == wordToken || at.previous == ')' || at.previous == ']') {
			p.index = at.depth
		}
	case ')', ']':
		if at.depth < p.index {
			p.index = 0
		}
		if at.depth < p.parameters {
			p.parameters = 0
		}
		if at.depth < p.group {
			p.group = 0
		}
	case wordToken:
		p.word(s, at)
	}
}

func (p *pythonNames) word(s *boundSource, at place) {
	if p.first {
		p.first, p.compound = false, pythonCompound[at.word]
		next := s.peek().kind
		p.capture = at.word == "case" && next != '=' && next != '.' && next != ':'
	}
	switch at.word {
	case "def":
		p.parameters = at.depth + 1
	case "lambda":
		p.lambda = at.depth + 1
	case "for":
		p.loop = true
	case "in":
		p.loop = false
	case "as":
		if s.peek().kind == '(' {
			p.group = at.depth + 1
		}
	}
	next := s.peek()
	starts := at.previous == '(' || at.previous == ',' || at.previous == '*'
	switch {
	case at.last == "def" || at.last == "class":
		// A method is always reached through its object.
		if look := s.sourceCursor; at.last == "class" || !look.accept('(') || !look.acceptWord("self") && !look.acceptWord("cls") {
			s.hide(at.word)
		}
	case !at.bare:
	case p.capture || at.last == "as" || at.last == "lambda" || p.loop || p.group != 0 && at.depth >= p.group,
		p.parameters != 0 && at.depth == p.parameters && starts,
		p.lambda != 0 && at.depth == p.lambda-1 && starts,
		next.kind == ':' && s.follows(next, '='):
		s.hide(at.word)
	case !p.typed && p.index == 0:
		p.targets = append(p.targets, at.word)
	}
}

// pythonImport reads "import a.b as c" or "from a.b import c as d, e".
func (s *boundSource) pythonImport(word string) bool {
	switch word {
	case "import":
		for s.peek().kind == wordToken {
			first := s.next()
			path, _, _ := s.dotted(first)
			if s.acceptWord("as") {
				if s.peek().kind == wordToken {
					if local, whole := s.word(s.next()), s.ownFirst(path); s.library(whole) || !s.bindOwn(local, moduleImport{module: path}) {
						s.bind(local, whole)
					}
				}
			} else {
				s.bind(s.word(first), s.ownFirst(s.word(first)))
			}
			if !s.accept(',') {
				break
			}
		}
	case "from":
		module, dots := "", 0
		for s.accept('.') {
			module = "."
			dots++
		}
		if s.peek().kind == wordToken {
			if token := s.peek(); s.word(token) != "import" {
				path, _, _ := s.dotted(s.next())
				module += path
			}
		}
		if dots == 0 {
			module = s.ownFirst(module)
		}
		if !s.acceptWord("import") {
			return true
		}
		if s.accept('*') {
			s.bindAll(module)
			if !s.library(module) {
				s.bindAllOwn(moduleImport{dots: dots, module: strings.TrimPrefix(module, ".")})
			}
			return true
		}
		s.accept('(')
		for s.peek().kind == wordToken {
			token := s.next()
			name := s.word(token)
			local := name
			if s.acceptWord("as") && s.peek().kind == wordToken {
				local = s.word(s.next())
			}
			s.bare = append(s.bare, bareWord{name: local, start: token.start}) // from keys import key
			if whole := within(module, name); s.library(whole) || !s.bindOwn(local, moduleImport{dots, strings.TrimPrefix(module, "."), name}) {
				s.bind(local, whole)
			}
			if !s.accept(',') {
				break
			}
		}
	default:
		return false
	}
	return true
}
