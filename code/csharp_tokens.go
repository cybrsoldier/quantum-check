// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"maps"
	"slices"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

const (
	joseTokens     = "Jose"
	dataProtection = "Microsoft.AspNetCore.DataProtection"
	nsec           = "NSec.Cryptography"
	sodiumCore     = "Sodium"
)

// csharpPackages has the classes of jose-jwt, ASP.NET Core data protection,
// NSec and Sodium.Core. The names were compared with the source of each on
// 24 December 2026.
var csharpPackages = func() []csharpClass {
	x25519 := atRisk("X25519", "", "key_establishment", classicalAgreement)
	ed25519 := atRisk("Ed25519", "", "signature", classicalSignature)
	makesX25519 := atRisk("X25519", "", "key_generation", jsKeyGeneration)
	makesEd25519 := atRisk("Ed25519", "", "key_generation", jsKeyGeneration)

	list := []csharpClass{
		{joseTokens, "JWT", "Encode EncodeBytes Decode DecodeBytes Verify VerifyBytes Decrypt DecryptBytes", byArgument},
		{joseTokens, "Jwk", " FromJson FromDictionary", byArgument},
		{joseTokens, "JwkSet", "FromJson FromDictionary", byKey(engine.KeyLoading)},

		{dataProtection, "DataProtectionProvider", "Create", byArgument},

		// Windows chooses the method, and its documentation names none.
		{dotnet, "ProtectedData", "Protect Unprotect", chosen("encryption")},
		{dotnet, "ProtectedMemory", "Protect Unprotect", chosen("encryption")},

		{nsec, "Key", "Create Import TryImport", byArgument},
		{nsec, "PublicKey", "Import TryImport", byArgument},

		{sodiumCore, "PublicKeyAuth", "GenerateKeyPair", makesEd25519},
		{sodiumCore, "PublicKeyAuth", "Sign SignDetached Verify VerifyDetached", ed25519},
		{sodiumCore, "PublicKeyBox", "GenerateKeyPair GenerateSeededKeyPair", makesX25519},
		{sodiumCore, "PublicKeyBox", "Create CreateDetached Open OpenDetached", x25519},
		{sodiumCore, "SealedPublicKeyBox", "Create Open", x25519},
		{sodiumCore, "ScalarMult", "Base Mult", x25519},
		{sodiumCore, "SecretBox", "Create CreateDetached Open OpenDetached", listed("XSalsa20-Poly1305", "encryption")},
		{sodiumCore, "SecretAead", "Encrypt Decrypt", listed("ChaCha20-Poly1305", "encryption")},
		{sodiumCore, "SecretAeadChaCha20Poly1305", "Encrypt Decrypt", listed("ChaCha20-Poly1305", "encryption")},
		{sodiumCore, "SecretAeadChaCha20Poly1305IETF", "Encrypt Decrypt", listed("ChaCha20-Poly1305", "encryption")},
		{sodiumCore, "SecretAeadXChaCha20Poly1305", "Encrypt Decrypt", listed("XChaCha20-Poly1305", "encryption")},
		{sodiumCore, "SecretAeadAes", "Encrypt Decrypt", listed("AES", "encryption").in("gcm").sizedAs(256)},
		{sodiumCore, "StreamEncryption", "Encrypt Decrypt", listed("XSalsa20", "encryption")},
		{sodiumCore, "StreamEncryption", "EncryptChaCha20 DecryptChaCha20 EncryptChaCha20Ietf DecryptChaCha20Ietf", listed("ChaCha20", "encryption")},
		{sodiumCore, "StreamEncryption", "EncryptXChaCha20 DecryptXChaCha20", listed("XChaCha20", "encryption")},
		{sodiumCore, "GenericHash", "Hash HashSaltPersonal", listed("BLAKE2b", "hash")},
		{sodiumCore, "CryptoHash", "Hash Sha512", listed("SHA-512", "hash")},
		{sodiumCore, "CryptoHash", "Sha256", listed("SHA-256", "hash")},
		{sodiumCore, "PasswordHash", "ArgonHashString ArgonHashBinary ArgonHashStringVerify", listed("Argon2", "key_derivation")},
		{sodiumCore, "PasswordHash", "ScryptHashString ScryptHashBinary ScryptHashStringVerify", listed("scrypt", "key_derivation")},
		{sodiumCore, "SecretKeyAuth", "Sign Verify", listed("HMAC-SHA-512", "mac")},
		{sodiumCore, "SecretKeyAuth", "SignHmacSha256 VerifyHmacSha256", listed("HMAC-SHA-256", "mac")},
		{sodiumCore, "SecretKeyAuth", "SignHmacSha512 VerifyHmacSha512", listed("HMAC-SHA-512", "mac")},
		{sodiumCore, "OneTimeAuth", "Sign Verify", listed("Poly1305", "mac")},
	}
	// SignatureAlgorithm.Ed25519.Sign(key, data)
	calls := map[string]string{
		"SignatureAlgorithm": "Sign Verify", "KeyAgreementAlgorithm": "Agree", "AeadAlgorithm": "Encrypt Decrypt", "HashAlgorithm": "Hash Verify",
		"MacAlgorithm": "Mac Verify", "KeyDerivationAlgorithm": "DeriveBytes DeriveKey Extract Expand ExpandKey",
	}
	for name, rule := range nsecMethods {
		owner, _, _ := strings.Cut(name, ".")
		list = append(list, csharpClass{nsec, name, calls[owner], rule})
	}
	return list
}()

// nsecMethods are the properties of NSec that stand for a method.
var nsecMethods = map[string]sourceRule{
	"SignatureAlgorithm.Ed25519":        atRisk("Ed25519", "", "signature", classicalSignature),
	"SignatureAlgorithm.Ed25519ph":      atRisk("Ed25519", "", "signature", classicalSignature),
	"KeyAgreementAlgorithm.X25519":      atRisk("X25519", "", "key_establishment", classicalAgreement),
	"AeadAlgorithm.Aes256Gcm":           listed("AES", "encryption").in("gcm").sizedAs(256),
	"AeadAlgorithm.ChaCha20Poly1305":    listed("ChaCha20-Poly1305", "encryption"),
	"AeadAlgorithm.XChaCha20Poly1305":   listed("XChaCha20-Poly1305", "encryption"),
	"AeadAlgorithm.Aegis128L":           otherName("encryption"),
	"AeadAlgorithm.Aegis256":            otherName("encryption"),
	"HashAlgorithm.Blake2b_256":         listed("BLAKE2b", "hash"),
	"HashAlgorithm.Blake2b_512":         listed("BLAKE2b", "hash"),
	"HashAlgorithm.Sha256":              listed("SHA-256", "hash"),
	"HashAlgorithm.Sha512":              listed("SHA-512", "hash"),
	"HashAlgorithm.Sha512_256":          listed("SHA-512", "hash"), // The first half of it, and not SHA-512/256.
	"HashAlgorithm.Sha3_256":            listed("SHA3-256", "hash"),
	"HashAlgorithm.Sha3_512":            listed("SHA3-512", "hash"),
	"MacAlgorithm.Blake2b_128":          listed("BLAKE2b", "mac"),
	"MacAlgorithm.Blake2b_256":          listed("BLAKE2b", "mac"),
	"MacAlgorithm.Blake2b_512":          listed("BLAKE2b", "mac"),
	"MacAlgorithm.HmacSha256":           listed("HMAC-SHA-256", "mac"),
	"MacAlgorithm.HmacSha256_128":       listed("HMAC-SHA-256", "mac"),
	"MacAlgorithm.HmacSha512":           listed("HMAC-SHA-512", "mac"),
	"MacAlgorithm.HmacSha512_256":       listed("HMAC-SHA-512", "mac"),
	"KeyDerivationAlgorithm.HkdfSha256": listed("HKDF", "key_derivation"),
	"KeyDerivationAlgorithm.HkdfSha512": listed("HKDF", "key_derivation"),
}

// csharpPackage reads the classes above whose method is in an argument.
func (s *boundSource) csharpPackage(path string, call sourceCall) []sourceRule {
	method := path[strings.LastIndexByte(path, '.')+1:]
	arguments := s.callArguments(call.arguments, true)
	switch {
	case strings.HasPrefix(path, joseTokens+".JWT."):
		return s.joseCall(method, arguments)
	case strings.HasPrefix(path, joseTokens+".Jwk"): // new Jwk("P-256", x, y)
		if len(arguments) > 2 && arguments[0].quoted {
			if curve, _ := namedCurve(strings.ToLower(arguments[0].text)); curve != "" {
				return []sourceRule{atRisk("ECC", "", engine.KeyLoading, classicalKeyLoaded).curved(arguments[0].text)}
			}
		}
		return []sourceRule{byKey(engine.KeyLoading)}
	case strings.HasPrefix(path, nsec+"."):
		purpose := engine.KeyLoading
		if method == "Create" {
			purpose = "key_generation"
		}
		var rule sourceRule
		if c := s.lookahead(call.arguments); c.peek().kind == wordToken {
			name, _, _ := c.dotted(c.next())
			if ends := c.peek().kind; ends == ',' || ends == ')' {
				parts := strings.Split(name, ".")
				rule = nsecMethods[strings.Join(parts[max(0, len(parts)-2):], ".")]
			}
		}
		switch {
		case rule.result == "" && purpose == "key_generation":
			return []sourceRule{chosen(purpose)}
		case rule.result == "":
			return []sourceRule{byKey(purpose)}
		case rule.listed():
			rule.purpose = purpose
		case purpose == "key_generation":
			rule.purpose, rule.reason = purpose, jsKeyGeneration
		case rule.purpose == "signature":
			rule = rule.loading()
		default:
			rule.purpose, rule.reason = purpose, classicalKeyLoaded
		}
		return []sourceRule{rule}
	case strings.HasPrefix(path, dataProtection+"."):
		return s.protectionDefault()
	}
	return nil
}

// joseCall reads JWT.Encode(payload, key, JweAlgorithm.RSA_OAEP_256, JweEncryption.A256GCM)
// and the like. The names of classical methods are found where they stand, in
// names.go, unless the file has no using directive for this library.
func (s *boundSource) joseCall(method string, arguments []sourceArgument) []sourceRule {
	var rules []sourceRule
	named := false
	for i, argument := range arguments {
		if !argument.plain || !argument.dotted && (!argument.quoted || i < 2) {
			continue // The token and the key can be any text.
		}
		found, known := joseMethod(argument.text)
		named = named || known
		for _, rule := range found {
			if argument.quoted || rule.result != engine.AtRisk || !slices.Contains(s.wildcards, joseTokens) {
				rules = append(rules, rule)
			}
		}
	}
	switch {
	case named:
		return rules
	case strings.HasPrefix(method, "Encode"):
		return []sourceRule{chosen("unknown")}
	case strings.HasPrefix(method, "Verify"):
		return []sourceRule{byKey("signature")}
	case strings.HasPrefix(method, "Decrypt"):
		return []sourceRule{byKey("encryption")}
	}
	return []sourceRule{byKey("unknown")}
}

// joseMethod reads a name of JwsAlgorithm, JweAlgorithm or JweEncryption, or
// the same in a text: ECDH_ES_A128KW is ECDH-ES+A128KW.
func joseMethod(text string) (rules []sourceRule, known bool) {
	name := strings.NewReplacer("-", "_", "+", "_").Replace(text)
	if name == "DIR" || name == "dir" || name == "none" {
		return nil, true
	}
	if method, hash, mac := strings.Cut(name, "CBC_HS"); mac && keySize(hash) != 0 { // A256CBC_HS512
		size := keySize(strings.TrimPrefix(method, "A"))
		return []sourceRule{listed("AES", "encryption").in("cbc").sizedAs(size), listed("HMAC-SHA-"+hash, "mac")}, true
	}
	if hash, mac := strings.CutPrefix(name, "HS"); mac && keySize(hash) != 0 {
		return []sourceRule{listed("HMAC-SHA-"+hash, "mac")}, true
	}
	if rest, password := strings.CutPrefix(name, "PBES2_HS"); password && len(rest) > 4 {
		rules = append(rules, listed("PBKDF2", "key_derivation"))
		name = rest[4:]
	}
	if wrap, agrees := strings.CutPrefix(name, "ECDH_ES_"); agrees {
		rules = append(rules, atRisk("ECC", "", "key_establishment", classicalAgreement))
		name = wrap
	}
	if len(name) > 4 && name[0] == 'A' && keySize(name[1:4]) != 0 {
		aes := listed("AES", "key_wrap").sizedAs(keySize(name[1:4]))
		switch name[4:] {
		case "KW":
			return append(rules, aes), true
		case "GCMKW":
			return append(rules, aes.in("gcm")), true
		case "GCM":
			aes.purpose = "encryption"
			return append(rules, aes.in("gcm")), true
		}
	}
	if rule, found := jwtConstant("JwsAlgorithm", name); found {
		return append(rules, rule), true
	}
	if rule, found := postQuantumMethod(name); found {
		return append(rules, rule), true
	}
	return rules, len(rules) != 0
}

// csharpNamedAlone are extension methods and other calls on an object that are
// found by their own name, since the namespace often comes from an implicit
// using directive. No other well known library has a method of such a name.
var csharpNamedAlone = func() map[string]sourceRule {
	list := maps.Clone(csharpExtensions)
	maps.Copy(list, windowsAlone)
	maps.Copy(list, csharpExtended)
	return list
}()

var csharpExtensions = map[string]sourceRule{
	"AddDataProtection":                   byArgument,
	"UseCryptographicAlgorithms":          byArgument,
	"UseCustomCryptographicAlgorithms":    chosen("encryption"),
	"CreateProtector":                     chosen("encryption"), // Only in a file with a using directive.
	"ProtectKeysWithCertificate":          byKey("key_wrap"),
	"AuthenticatedEncryptorConfiguration": byArgument, // new AuthenticatedEncryptorConfiguration { ... }
	"AddJwtBearer":                        byKey("signature"),
	"AddSigningCredential":                byArgument,
	// It makes a key with RSA.Create(2048), or reads the one of the last time.
	"AddDeveloperSigningCredential": atRisk("RSA", "", "key_generation", jsKeyGeneration).sizedAs(2048),
	"Export":                        byArgument, // Of a certificate with its key.
	"ExportPkcs12":                  byArgument,
	"AddTokenProvider":              byArgument,
	"AddDefaultTokenProviders":      chosen("encryption"),
}

// namedAlone says if collect has to keep a call that is found by its own name,
// such as those above.
func (s *boundSource) namedAlone(name, end string, attribute bool, last string) bool {
	if s.language == "java" {
		return s.javaNamedAlone(name, end, attribute)
	}
	if _, known := csharpNamedAlone[end]; !known || s.language != "csharp" {
		return false
	}
	if _, windows := windowsAlone[end]; windows {
		return attribute || name != end || startsCall(last)
	}
	switch end {
	case "Export", "ExportPkcs12":
		return attribute || name != end
	case "AuthenticatedEncryptorConfiguration":
		return last == "new"
	case "CreateProtector":
		return (attribute || name != end) && slices.Contains(s.wildcards, dataProtection)
	case "UseCryptographicAlgorithms", "UseCustomCryptographicAlgorithms":
		s.protects = true
	}
	if !attribute && name == end {
		look := s.sourceCursor
		if start, typed := s.afterTypes(); typed {
			look.pos, look.peeked = start, false
		} else if !look.accept('(') {
			return false
		}
		if look.acceptWord("this") {
			s.declares(end) // static X AddJwtBearer(this X builder, ...)
		}
	}
	return attribute || name != end
}

// aloneRules is what such a call shows.
func (s *boundSource) aloneRules(call sourceCall) ([]sourceRule, bool) {
	rules, known := s.aloneMethods(call)
	if !s.declared[call.name[strings.LastIndexByte(call.name, '.')+1:]] {
		return rules, known
	}
	if s.language == "java" && slices.ContainsFunc(s.resolve(call.name), s.known) {
		return nil, false // Curve.calculateAgreement, with the class of the library.
	}
	// The call can be one of the method in this file. A wrapper often has the
	// name of what it calls, so the finding stays and is not certain.
	rules = slices.Clone(rules)
	for i := range rules {
		if rules[i].unsure = true; rules[i].result == engine.AtRisk {
			rules[i].result, rules[i].reason = engine.Unknown, twoMeanings
		}
	}
	return rules, known
}

func (s *boundSource) aloneMethods(call sourceCall) ([]sourceRule, bool) {
	owner, end := "", call.name
	if dot := strings.LastIndexByte(end, '.'); dot >= 0 {
		owner, end = end[:dot], end[dot+1:]
	}
	if s.language == "java" {
		return s.javaAloneRules(call, end)
	}
	rule, known := csharpNamedAlone[end]
	if !known || s.language != "csharp" || slices.ContainsFunc(s.resolve(call.name), func(path string) bool { return s.more.calls[path].source != "" }) {
		return nil, false
	}
	if end != "AuthenticatedEncryptorConfiguration" && (owner == "this" || owner == "base" || s.isDeclaration(call) || owner == "" && s.typeBefore(call.begin)) {
		return nil, true
	}
	switch end {
	case "AddDataProtection":
		return s.protectionDefault(), true
	case "UseCryptographicAlgorithms":
		return s.protectionChosen(call), true
	case "AuthenticatedEncryptorConfiguration":
		before, _ := bytes.CutSuffix(bytes.TrimRight(s.text[max(0, call.begin-60):call.begin], " \t\r\n"), []byte("new"))
		if bytes.HasSuffix(bytes.TrimRight(before, " \t\r\n"), []byte("(")) {
			return nil, true // The call around it says the same.
		}
		return s.protectionChosen(call), true
	case "AddSigningCredential":
		return s.signingCredential(call), true
	case "Export":
		return s.exported(call), true
	case "ExportPkcs12":
		return s.exportedWith(call), true
	case "AddTokenProvider":
		return s.tokenProvider(call), true
	}
	return []sourceRule{rule}, true
}

// protectionDefault is what data protection uses when nothing else is set.
// https://learn.microsoft.com/aspnet/core/security/data-protection/configuration/default-settings
func (s *boundSource) protectionDefault() []sourceRule {
	if s.protects {
		return nil // The call that sets it says it.
	}
	return protectionMethods("AES_256_CBC", "HMACSHA256")
}

func protectionMethods(cipher, mac string) []sourceRule {
	parts := strings.Split(cipher, "_")
	if len(parts) != 3 || parts[0] != "AES" {
		return []sourceRule{otherName("encryption")}
	}
	rules := []sourceRule{listed("AES", "encryption").in(strings.ToLower(parts[2])).sizedAs(keySize(parts[1]))}
	if parts[2] != "GCM" { // With GCM the other setting is ignored.
		rules = append(rules, listed("HMAC-SHA-"+strings.TrimPrefix(mac, "HMACSHA"), "mac"))
	}
	return rules
}

// protectionChosen reads UseCryptographicAlgorithms(new
// AuthenticatedEncryptorConfiguration { EncryptionAlgorithm = EncryptionAlgorithm.AES_256_GCM }).
func (s *boundSource) protectionChosen(call sourceCall) []sourceRule {
	cipher, mac := "AES_256_CBC", "HMACSHA256"
	made := strings.HasSuffix(call.name, "AuthenticatedEncryptorConfiguration")
	open := false
	whole := s.eachName(call, func(owner, name string, plain bool) {
		switch {
		case name == "new":
			made = true
		case owner == "EncryptionAlgorithm" && plain:
			cipher = name
		case owner == "ValidationAlgorithm" && plain:
			mac = name
		case name != "EncryptionAlgorithm" && name != "ValidationAlgorithm" && name != "AuthenticatedEncryptorConfiguration":
			open = true // EncryptionAlgorithm = settings.Cipher
		}
	})
	if !made || !whole || open {
		return []sourceRule{chosen("encryption")}
	}
	return protectionMethods(cipher, mac)
}

// signingCredential reads AddSigningCredential(key, IdentityServerConstants.RsaSigningAlgorithm.PS256).
func (s *boundSource) signingCredential(call sourceCall) []sourceRule {
	rules := []sourceRule{byKey("signature")}
	s.eachName(call, func(owner, name string, _ bool) {
		if owner == "RsaSigningAlgorithm" || owner == "ECDsaSigningAlgorithm" {
			if rule, known := jwtMethod(name); known {
				rules = []sourceRule{rule}
			}
		} else if _, known := jwtConstant(owner, name); known {
			rules = nil // names.go finds it where it stands.
		}
	})
	return rules
}

// eachName gives the names in the arguments of a call and in the { } after it,
// with the word before each. plain says that nothing else belongs to the
// value. It says if it came to the end.
func (s *boundSource) eachName(call sourceCall, see func(owner, name string, plain bool)) bool {
	c := s.lookahead(call.arguments)
	defer func() { s.read += uint(argumentBytes - c.left) }()
	for depth := 1; depth > 0; {
		token := c.next()
		switch token.kind {
		case 0:
			return false
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth--; depth == 0 && token.kind == ')' && c.accept('{') {
				depth = 1
			}
		case wordToken:
			name, end, _ := c.dotted(token)
			next := c.peek().kind
			see(plainOwner(name), end, next == ',' || next == '}' || next == ')')
		}
	}
	return true
}

// declares keeps that the file has a method of its own with this name.
func (s *boundSource) declares(name string) {
	if s.declared == nil {
		s.declared = map[string]bool{}
	}
	s.declared[name] = true
}

// isDeclaration says if a file makes a method of this name here, and calls none:
// RSA IKeys.GetRSAPrivateKey() { ... }.
func (s *boundSource) isDeclaration(call sourceCall) bool {
	c := s.lookahead(call.arguments)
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
	next := c.next()
	return next.kind == '{' || next.kind == '=' && c.follows(next, '>') || s.language == "java" && next.kind == wordToken && c.word(next) == "throws"
}

// typeArguments is how many words and signs of <Type> are read.
const typeArguments = 64

// afterTypes gives where the arguments start in JWT.Decode<Claims>(token, key).
func (s *boundSource) afterTypes() (int, bool) {
	c := s.sourceCursor
	depth := 0
	for range typeArguments {
		switch token := c.next(); token.kind {
		case '<':
			depth++
		case '>':
			if depth--; depth == 0 {
				next := c.peek()
				return next.end, next.kind == '('
			}
		case wordToken, ',', '.', '?', '[', ']':
		default:
			return 0, false
		}
	}
	return 0, false
}
