// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"context"
	"slices"
	"sort"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

// This reader finds methods that a file gives by name: in a call for a login
// token (JSON Web Token), in a call of Web Crypto, or only in a list or a
// setting. The first two are uses like any other. A name alone proves no use,
// so it gets the kind NAMED and counts only when asked for. Only names that are
// clear on their own are read. A word such as RSA is not.

// jwtMethod reads the name of a method in a JSON Web Token (RFC 7518, RFC 8037
// RFC 8812 and RFC 9864).
func jwtMethod(name string) (sourceRule, bool) {
	curve := func(parameter string, bits int) (sourceRule, bool) {
		rule := atRisk("ECC", parameter, "signature", classicalSignature)
		rule.bits = bits
		return rule, true
	}
	switch name {
	case "RS256", "RS384", "RS512":
		return atRisk("RSA", "", "signature", jsRSASignature).padded(paddingPKCS1), true
	case "PS256", "PS384", "PS512":
		return atRisk("RSA", "", "signature", jsRSASignature).padded(paddingPSS), true
	case "ES256":
		return curve("P-256", 256)
	case "ES384":
		return curve("P-384", 384)
	case "ES512":
		return curve("P-521", 521)
	case "ES256K":
		return curve("secp256k1", 256)
	case "EdDSA": // It can be Ed25519 or Ed448.
		return curve("", 0)
	case "Ed25519": // RFC 9864 has a name for each.
		return atRisk("Ed25519", "", "signature", classicalSignature), true
	case "Ed448":
		return curve("ed448", 0)
	case "RSA1_5":
		return atRisk("RSA", "", "unknown", classicalEncryption).padded(paddingPKCS1), true
	case "RSA-OAEP", "RSA-OAEP-256", "RSA-OAEP-384", "RSA-OAEP-512":
		return atRisk("RSA", "", "unknown", classicalEncryption).padded(paddingOAEP), true
	case "ECDH-ES", "ECDH-ES+A128KW", "ECDH-ES+A192KW", "ECDH-ES+A256KW":
		return atRisk("ECC", "", "key_establishment", classicalAgreement), true
	case "ML-DSA-44", "ML-DSA-65", "ML-DSA-87":
		return postQuantumMethod(name)
	}
	return sourceRule{}, false
}

// jwtConstant reads the constant that a library has for such a method:
// jwt.SigningMethodRS256, SecurityAlgorithms.RsaSha256, Algorithm.RSA256,
// SignatureAlgorithm.RS256, jose.RSA_OAEP or Algorithm::RS256.
func jwtConstant(owner, name string) (sourceRule, bool) {
	if !jwtOwners[owner] {
		return sourceRule{}, false
	}
	switch name {
	case "SigningMethodEdDSA": // This library has only Ed25519 under the name.
		return jwtMethod("Ed25519")
	case "RsaPKCS1":
		return jwtMethod("RSA1_5")
	case "RsaOAEP":
		return jwtMethod("RSA-OAEP")
	case "ECDSA_USING_P256_CURVE_AND_SHA256":
		return jwtMethod("ES256")
	case "ECDSA_USING_P384_CURVE_AND_SHA384":
		return jwtMethod("ES384")
	case "ECDSA_USING_P521_CURVE_AND_SHA512":
		return jwtMethod("ES512")
	case "ECDSA_USING_SECP256K1_CURVE_AND_SHA256":
		return jwtMethod("ES256K")
	}
	name = strings.TrimSuffix(strings.TrimPrefix(name, "SigningMethod"), "Signature")
	for _, family := range [...]struct{ long, short string }{
		{"RsaSsaPssSha", "PS"}, {"RsaSha", "RS"}, {"EcdsaSha", "ES"}, {"RSA_USING_SHA", "RS"}, {"RSA_PSS_USING_SHA", "PS"}, {"RSA", "RS"}, {"ECDSA", "ES"},
	} {
		if size, found := strings.CutPrefix(name, family.long); found && (size == "256" || size == "384" || size == "512") {
			name = family.short + size
			break
		}
	}
	if rule, known := jwtMethod(name); known {
		return rule, true
	}
	if size, found := strings.CutPrefix(name, "RSA_OAEP"); found {
		return jwtMethod("RSA-OAEP" + strings.ReplaceAll(size, "_", "-"))
	}
	if wrap, found := strings.CutPrefix(name, "ECDH_ES"); found {
		return jwtMethod("ECDH-ES" + strings.ReplaceAll(wrap, "_", "+"))
	}
	return sourceRule{}, false
}

var (
	jwtOwners = wordSet("Algorithm Algorithms ALGORITHMS SignatureAlgorithm JWSAlgorithm JWEAlgorithm AlgorithmIdentifiers SecurityAlgorithms JwsAlgorithm JwsAlgorithms JweAlgorithm " +
		"SIG KEY jwt jose jwa")

	// The calls of these libraries that take the name of a method.
	jwtCalls = wordSet("sign signAsync verify verifyAsync decode encode setProtectedHeader generateKeyPair importPKCS8 importSPKI importX509 importJWK " +
		"jwtVerify compactVerify createSign createVerify createSigner createVerifier expressjwt jwt JWSHeader SigningCredentials NewWithClaims WithValidMethods NewSigner " +
		"signWith ParseSigned setAlgorithmHeaderValue")
	// The calls that only ask about a method or compare it.
	askCalls = wordSet("IsSupportedAlgorithm Contains contains includes Equal equal Equals equals assertEqual assertEquals assertIn " +
		"InlineData DataRow TestCase expect toBe toEqual toStrictEqual toContain strictEqual deepEqual isEqualTo EqualTo AreEqual AreNotEqual " +
		"NotEqual assertNotEqual assertNotEquals Be assert_eq assert_ne debug_assert_eq matches")
	listCalls = wordSet("of asList listOf Array from") // Set.of(X) is a list and no use by itself.
	jwtMakes  = wordSet("generateKeyPair generateKey")
	jwtReads  = wordSet("importPKCS8 importSPKI importX509 importJWK")

	// The packages, by what their name starts with.
	jwtScripts  = wordSet("jsonwebtoken jose fast-jwt express-jwt koa-jwt jws passport-jwt jwks-rsa @nestjs/jwt @fastify/jwt fastify-jwt jose-node-cjs-runtime")
	jwtPackages = map[string][]string{
		"python": {"jwt", "jose", "authlib", "joserfc", "jwcrypto", "flask_jwt_extended", "rest_framework_simplejwt"},
		"java":   {"io.jsonwebtoken", "com.auth0.jwt", "com.nimbusds.jose", "org.jose4j", "org.springframework.security.oauth2.jose"},
		"csharp": {"Microsoft.IdentityModel", "System.IdentityModel.Tokens", "Jose", "JWT"},
		"rust":   {"jsonwebtoken", "josekit", "jwt_simple"},
		"go":     {"github.com/golang-jwt/jwt", "github.com/dgrijalva/jwt-go", "github.com/go-jose/go-jose", "gopkg.in/square/go-jose", "gopkg.in/go-jose/go-jose", "github.com/lestrrat-go/jwx"},
	}
)

func jwtPackage(language, path string) bool {
	if language == "typescript" {
		path = plainModule(path)
		return jwtScripts[path] || strings.HasPrefix(path, "jose/")
	}
	for _, name := range jwtPackages[language] {
		if rest, found := strings.CutPrefix(path, name); found && (rest == "" || rest[0] == '.' || rest[0] == '/') {
			return true
		}
	}
	return false
}

// webCalls are the calls of Web Crypto (crypto.subtle) and what they are for.
var webCalls = map[string]string{
	"generateKey": "key_generation", "importKey": engine.KeyLoading, "unwrapKey": engine.KeyLoading,
	"sign": "signature", "verify": "signature", "encrypt": "unknown", "decrypt": "unknown", "wrapKey": "unknown",
	"deriveKey": "key_establishment", "deriveBits": "key_establishment", "digest": "digest",
	"encapsulateKey": "key_establishment", "encapsulateBits": "key_establishment", "decapsulateKey": "key_establishment", "decapsulateBits": "key_establishment",
}

// webMethod reads the name of a method of Web Crypto, which takes it in any
// case. The number is that of the argument, from zero.
func webMethod(call, text string, argument int) (sourceRule, bool) {
	if call == "unwrapKey" && argument == 3 {
		call = "decrypt" // This one opens the key. The next one says what the key is for.
	}
	purpose, name := webCalls[call], strings.ToUpper(text)
	rule := sourceRule{}
	switch name {
	case "RSASSA-PKCS1-V1_5":
		rule = atRisk("RSA", "", "signature", jsRSASignature).padded(paddingPKCS1)
	case "RSA-PSS":
		rule = atRisk("RSA", "rsa-pss", "signature", jsRSASignature).padded(paddingPSS)
	case "RSA-OAEP":
		rule = atRisk("RSA", "", "unknown", classicalEncryption).padded(paddingOAEP)
	case "ECDSA":
		rule = atRisk("ECC", "", "signature", classicalSignature)
	case "ECDH":
		rule = atRisk("ECC", "", "key_establishment", classicalAgreement)
	case "ED25519":
		rule = atRisk("Ed25519", "", "signature", classicalSignature)
	case "ED448":
		rule = atRisk("ECC", "ed448", "signature", classicalSignature)
	case "X25519":
		rule = atRisk("X25519", "", "key_establishment", classicalAgreement)
	case "X448":
		rule = atRisk("ECC", "x448", "key_establishment", classicalAgreement)
	case "SHA-256", "SHA-384", "SHA-512", "SHA3-256", "SHA3-384", "SHA3-512", "CSHAKE128", "CSHAKE256", "TURBOSHAKE128", "TURBOSHAKE256":
		return listed(name, "hash"), purpose == "digest"
	case "AES-GCM", "AES-CBC", "AES-CTR", "AES-OCB", "AES-KW":
		rule = listed("AES", "encryption").in(strings.ToLower(name[4:]))
		if name == "AES-KW" {
			rule = listed("AES", "key_wrap")
		}
		return webListed(rule, purpose), purpose != "digest"
	case "CHACHA20-POLY1305":
		return webListed(listed("ChaCha20-Poly1305", "encryption"), purpose), purpose != "digest"
	case "HMAC":
		return webListed(listed("HMAC", "mac"), purpose), purpose != "digest"
	case "PBKDF2", "HKDF":
		return webListed(listed(name, "key_derivation"), purpose), purpose != "digest"
	case "SHA-1":
		switch {
		case purpose == "digest":
			return hashRule("SHA-1"), true
		case purpose == "signature":
			return atRisk("SHA-1", "", "signature", jsLegacyHash), true
		}
		return sourceRule{}, false
	default:
		var known bool
		if rule, known = postQuantumMethod(name); !known {
			return sourceRule{}, false
		}
	}
	switch purpose {
	case "digest":
		return sourceRule{}, false
	case "key_generation":
		if rule.result == engine.AtRisk {
			rule.reason = jsKeyGeneration
		}
		return rule.making(), true
	case engine.KeyLoading:
		return rule.loading(), true
	}
	return rule, true
}

// webListed gives a method of the list the purpose of a call that makes or
// reads a key.
func webListed(rule sourceRule, purpose string) sourceRule {
	if purpose == "key_generation" || purpose == engine.KeyLoading {
		rule.purpose = purpose
	}
	return rule
}

// plainNames are the names that say by themselves which method they mean. They
// are compared in small letters.
var plainNames = func() map[string]sourceRule {
	names := map[string]sourceRule{}
	add := func(algorithm, parameter, purpose string, bits int, list string) {
		for _, name := range strings.Fields(list) {
			names[name] = sourceRule{algorithm: algorithm, parameter: parameter, purpose: purpose, bits: bits}
		}
	}
	// SSH: RFC 4253, 4419, 5656, 8268, 8308, 8332, 8709 and 8731.
	add("RSA", "", "signature", 0, "ssh-rsa rsa-sha2-256 rsa-sha2-512")
	add("DSA", "", "signature", 0, "ssh-dss")
	add("Ed25519", "", "signature", 0, "ssh-ed25519 sk-ssh-ed25519@openssh.com")
	add("ECC", "ed448", "signature", 0, "ssh-ed448")
	add("X25519", "", "key_establishment", 0, "curve25519-sha256 curve25519-sha256@libssh.org")
	add("DH", "", "key_establishment", 0, "diffie-hellman-group-exchange-sha1 diffie-hellman-group-exchange-sha256")
	add("DH", "", "key_establishment", 1024, "diffie-hellman-group1-sha1")
	add("DH", "", "key_establishment", 2048, "diffie-hellman-group14-sha1 diffie-hellman-group14-sha256")
	add("DH", "", "key_establishment", 3072, "diffie-hellman-group15-sha512")
	add("DH", "", "key_establishment", 4096, "diffie-hellman-group16-sha512")
	add("DH", "", "key_establishment", 6144, "diffie-hellman-group17-sha512")
	add("DH", "", "key_establishment", 8192, "diffie-hellman-group18-sha512")
	for size, bits := range map[string]int{"256": 256, "384": 384, "521": 521} {
		add("ECC", "P-"+size, "signature", bits, "ecdsa-sha2-nistp"+size)
		add("ECC", "P-"+size, "key_establishment", bits, "ecdh-sha2-nistp"+size)
	}
	add("ML-KEM", "768", "key_establishment", 0, "mlkem768x25519-sha256 mlkem768nistp256-sha256")
	add("ML-KEM", "1024", "key_establishment", 0, "mlkem1024nistp384-sha384")
	add("NTRU Prime", "", "key_establishment", 0, "sntrup761x25519-sha512 sntrup761x25519-sha512@openssh.com")
	add("HMAC-SHA-1", "", "mac", 0, "hmac-sha1 hmacsha1 hmac-sha1-etm@openssh.com")
	// TLS groups.
	add("X25519MLKEM768", "", "key_establishment", 0, "x25519mlkem768")
	add("SecP256r1MLKEM768", "", "key_establishment", 0, "secp256r1mlkem768")
	add("SecP384r1MLKEM1024", "", "key_establishment", 0, "secp384r1mlkem1024")
	// Signatures by the names of Java, OpenSSL, XML and Web Crypto.
	for _, hash := range []string{"md5", "sha1", "sha224", "sha256", "sha384", "sha512"} {
		add("RSA", "", "signature", 0, hash+"withrsa "+hash+"withrsaencryption rsa-"+hash+" "+hash+"withrsaandmgf1")
		add("ECC", "", "signature", 0, hash+"withecdsa ecdsa-with-"+hash+" ecdsa-"+hash)
		add("DSA", "", "signature", 0, hash+"withdsa dsa-with-"+hash+" dsa-"+hash)
		add("RSA", "", "signature", 0, hash+"-rsa-mgf1")
	}
	add("Ed25519", "", "signature", 0, "eddsa-ed25519")
	add("ECC", "ed448", "signature", 0, "eddsa-ed448")
	add("RSA", "", "signature", 0, "rsassa-pss rsassa-pkcs1-v1_5 rsa-pss")
	add("RSA", "", "unknown", 0, "rsa-oaep rsa-oaep-mgf1p rsa1_5 rsa/ecb/pkcs1padding")
	// The MACs of JSON Web Tokens. No quantum computer is known to break them.
	for _, size := range []string{"256", "384", "512"} {
		add("HMAC-SHA-"+size, "", "mac", 0, "hs"+size)
	}
	return names
}()

// plainName reads such a name in a text.
func plainName(text string) (sourceRule, bool) {
	if len(text) < 5 || len(text) > 80 {
		return sourceRule{}, false
	}
	if uri, found := strings.CutPrefix(text, "http://www.w3.org/"); found {
		_, text, _ = strings.Cut(uri, "#") // http://www.w3.org/2001/04/xmldsig-more#rsa-sha256
	}
	rule, known := jwtMethod(text)
	if !known {
		rule, known = plainNames[strings.TrimSuffix(strings.ToLower(text), "-cert-v01@openssh.com")]
	}
	if !known {
		rule, known = postQuantumMethod(text)
	}
	return rule, known
}

// A namedMethod is one name in the file.
type namedMethod struct {
	start int
	text  string
	rule  sourceRule
	token bool // It is a use when the file has a library for login tokens.
	used  bool // It is a use without one.
	each  bool // It is a method with a shared key at such a place. It stays a name, and each place is shown.
	apart bool // It is outside of a call, as in ALGORITHM = "RS256".
}

// A nameBracket is what an open bracket belongs to.
type nameBracket struct {
	call     string // The call of Web Crypto or of a token library that it is in.
	web      bool
	argument int    // Which one of that call, from zero.
	key      string // The name before the = or : that the value belongs to.
	list     string // The same for each value of a list.
	types    bool   // It says which values are allowed, as in an interface of TypeScript.
	given    bool   // This one is after =, so it is a value even there.
	choices  int    // Question marks that still have no colon.
	first    int    // The first method of a call of Web Crypto, plus one.
	curve    string
	bits     int
	mac      bool // The call of Web Crypto makes a MAC.
	asks     bool // It is in a call that only asks about a method.
	choosing bool // In a switch of C# or a match of Rust, from this word to its bracket.
	arms     bool // This bracket holds the arms, as in X => Y.
	pattern  bool // What an arm is for comes before its =>, and the values of a case before its colon.
	maps     bool // The pattern of this arm names a method, so the arm only gives it another name.
	makes    bool // PrivateKey::random of the crate ssh-key makes a key.
	signs    bool // newSignatureMethod of Java's XML signatures.
	hash     int  // The SHA-1 in it, plus one.
	opened   int  // Where the name of a call of Web Crypto is, plus one.
	before   int  // How many methods were there before it.
}

// startsStatement are words that no type has in it, so a type that had no
// bracket is over.
var startsStatement = wordSet("const let var export function class return import if for while")

// typeEnded says if a word starts a new statement after a type that has no
// semicolon, as TypeScript allows: the word is on a new line, and the type did
// not stop at a sign that needs more.
func typeEnded(text []byte, previous, token sourceToken, name string) bool {
	if name == "extends" || name == "implements" || !bytes.Contains(text[previous.end:token.start], []byte("\n")) {
		return false
	}
	arrow := previous.kind == '>' && previous.start > 0 && text[previous.start-1] == '='
	return !arrow && strings.IndexByte("=|&:,<?(", previous.kind) < 0
}

// compares says if a name is only compared with something, so that it is no
// use: x == X, and x is X or Y in C#. A case and an arm of a switch are
// followed by their brackets.
func (c *sourceCursor) compares(previous sourceToken, last string) bool {
	if previous.kind == wordToken && (c.language == "csharp" && csharpPatterns[last] || c.language == "python" && (last == "is" || last == "in")) {
		return true
	}
	if before := previous.start - 1; before >= 0 && previous.kind == '=' && (c.text[before] == '=' || c.text[before] == '!') {
		return true
	}
	look := *c
	next := look.next()
	switch next.kind {
	case '=', '!':
		return look.follows(next, '=')
	case wordToken:
		return c.language == "csharp" && csharpPatterns[look.word(next)]
	}
	return false
}

var csharpPatterns = wordSet("is or and not")

// longestPattern is the most words and signs that are read to find the => of an
// arm. A longer one is taken for a value.
const longestPattern = 1 << 10

// startsArm says if a pattern and its => come next. The comma before them can
// also stand between two types, as in Create<A, B>(x).
func (c *sourceCursor) startsArm() bool {
	look, nested := *c, 0
	for range longestPattern {
		token := look.next()
		switch token.kind {
		case 0:
			return false
		case wordToken:
			if nested == 0 && look.word(token) == "else" {
				return false
			}
		case '(', '[', '{':
			nested++
		case ')', ']', '}':
			if nested--; nested < 0 {
				return false
			}
		case ',', ';':
			if nested == 0 {
				return false
			}
		case '=':
			if nested == 0 && look.follows(token, '>') {
				return true
			}
		}
	}
	return false
}

// startsCase says if the word case starts the values of a case. In Python it
// is also a common name.
func startsCase(language string, previous sourceToken, open int, next sourceToken) bool {
	if language == "python" {
		return previous.kind == lineToken && open == 1 && strings.IndexByte("=,.)", next.kind) < 0
	}
	return language != "rust"
}

// ownCode says if a bracket starts code of its own, so that what asks about a
// method around it does not ask about the names in it: the body of a function,
// and a call such as issue<Token>(x), list[0](x) and make()(x).
func (c *sourceCursor) ownCode(token, previous sourceToken, last string) bool {
	arrow := previous.kind == '>' && previous.start > 0 && strings.IndexByte("=-", c.text[previous.start-1]) >= 0
	switch token.kind {
	case '(':
		return strings.IndexByte(">)].", previous.kind) >= 0
	case '{':
		return arrow || previous.kind == ')' && c.language != "csharp" || previous.kind == wordToken && startsBlock[last]
	}
	return false
}

var startsBlock = wordSet("else do try finally catch loop unsafe async move")

// only says if a name at this place is one that something is compared with, or
// one that an arm of a switch gives for the same method in another form.
func (b *nameBracket) only() bool {
	return b.asks || b.pattern || b.arms && b.maps && b.call == ""
}

// sshKeyCurve reads the curve in Algorithm::Ecdsa { curve: EcdsaCurve::NistP256 }.
func sshKeyCurve(owner, name string) (string, int) {
	curve := map[string]rustCurve{"NistP256": {"P-256", 256}, "NistP384": {"P-384", 384}, "NistP521": {"P-521", 521}}[name]
	if owner != "EcdsaCurve" {
		return "", 0
	}
	return curve.name, curve.bits
}

// sshKeyMethod reads what PrivateKey::random of the crate ssh-key is given.
func sshKeyMethod(owner, name string) (sourceRule, bool) {
	if owner != "Algorithm" {
		return sourceRule{}, false
	}
	algorithm := map[string]string{"Ed25519": "Ed25519", "SkEd25519": "Ed25519", "Rsa": "RSA", "Ecdsa": "ECC", "SkEcdsaSha2NistP256": "ECC", "Dsa": "DSA"}[name]
	return atRisk(algorithm, "", "key_generation", jsKeyGeneration), algorithm != ""
}

// xmlSignature reads what newSignatureMethod of Java is given: the address of
// the method, or a constant such as SignatureMethod.RSA_SHA256.
func xmlSignature(text string) (sourceRule, bool) {
	rule, known := plainName(text)
	if !known {
		for _, family := range [...]struct{ part, name string }{{"ECDSA_", "ecdsa-sha256"}, {"DSA_", "dsa-with-sha256"}, {"RSA_", "rsa-sha256"}} {
			if strings.Contains(text, family.part) {
				rule, known = plainNames[family.name]
				break
			}
		}
	}
	if !known || rule.purpose != "signature" || engine.NewMethod(rule.algorithm) {
		return rule, known && rule.purpose == "signature"
	}
	use := atRisk(rule.algorithm, "", "signature", classicalSignature)
	if rule.algorithm == "RSA" {
		use.reason = jsRSASignature
	}
	return use, true
}

// appendXMLSignature adds what newSignatureMethod is given. An old hash in it
// is a finding of its own, as in SHA1withRSA.
func appendXMLSignature(found []namedMethod, start int, text string) []namedMethod {
	rule, known := xmlSignature(text)
	if !known {
		return found
	}
	found = append(found, namedMethod{start: start, text: text, rule: rule, used: true})
	for part, hash := range map[string]string{"SHA1": "SHA-1", "MD5": "MD5"} {
		if strings.Contains(strings.ToUpper(text), part) {
			found = append(found, namedMethod{start: start, text: text, rule: atRisk(hash, "", "signature", jsLegacyHash), used: true})
		}
	}
	return found
}

// More brackets than this in each other are not followed.
const nameBrackets = 1 << 10

// methodKey says if a setting of this name takes a method, as in algorithm=,
// algorithms: or JWT_ALG =.
func methodKey(key string) bool {
	if len(key) > longestName {
		return false
	}
	key = strings.ToLower(key)
	return strings.Contains(key, "algorithm") || key == "alg" || key == "algs" || strings.HasSuffix(key, "_alg") || strings.HasSuffix(key, "_algs")
}

// Every name above has one of these parts.
var nameParts = func() (parts [][]byte) {
	for _, part := range strings.Fields("256 384 512 224 25519 448 sha1 SHA1 sha-1 SHA-1 md5 MD5 dsa DSA Dsa rsa RSA kem KEM Kem yber YBER ilithium ILITHIUM phincs PHINCS ecdh ECDH dss diffie sntrup OAEP Rsa subtle") {
		parts = append(parts, []byte(part))
	}
	return parts
}()

// sharedConstant is like jwtConstant for a method with a shared key, as in
// jwt.SigningMethodHS256, SignatureAlgorithm.HS256 or SecurityAlgorithms.HmacSha256.
func sharedConstant(owner, name string) (sourceRule, bool) {
	if !jwtOwners[owner] {
		return sourceRule{}, false
	}
	size := strings.TrimPrefix(name, "SigningMethod")
	for _, before := range [...]string{"HMAC_SHA", "HmacSha", "HS"} { // AlgorithmIdentifiers.HMAC_SHA256
		if rest, found := strings.CutPrefix(size, before); found {
			if rest = strings.TrimSuffix(rest, "Signature"); rest == "256" || rest == "384" || rest == "512" {
				return listed("HMAC-SHA-"+rest, "mac"), true
			}
		}
	}
	return sourceRule{}, false
}

// namedMethods reads the names in a source file. The findings of the other
// rules are given, so that no line shows one method twice. The uses come
// first, and then each other name once.
func namedMethods(ctx context.Context, content []byte, language string, known []engine.Observation, limit int) (uses, names []engine.Observation) {
	found, library := readNames(ctx, content, language, limit)
	return finishNames(ctx, content, language, found, library, known)
}

// namedMethodsAnd does the same, and then it reads the file with its constants
// in the places that use them, as in jwt.encode(claims, key, algorithm=ALGORITHM).
// When the constant counts where it gets its value, such a call only names it.
func namedMethodsAnd(ctx context.Context, content, values []byte, language string, known []engine.Observation, limit int) (uses, names []engine.Observation) {
	found, library := readNames(ctx, content, language, limit)
	uses, names = finishNames(ctx, content, language, found, library, known)
	if len(found) == 0 || ctx.Err() != nil || bytes.Equal(content, values) {
		return uses, names
	}
	counted := map[string]bool{}
	for _, item := range found {
		counted[item.text] = counted[item.text] || item.token && library && item.apart
	}
	type place struct {
		line      int
		algorithm string
	}
	seen := map[place]bool{}
	for _, item := range slices.Concat(uses, names) {
		seen[place{item.Line, item.Algorithm}] = true
	}
	later, library := readNames(ctx, values, language, limit)
	var twice []namedMethod // They count at the constant.
	later = slices.DeleteFunc(later, func(item namedMethod) bool {
		if item.token && library && counted[item.text] {
			item.token, item.each = false, true
			twice = append(twice, item)
			return true
		}
		return !item.used && !item.token && !item.each
	})
	first := slices.Concat(known, uses)
	more, again := finishNames(ctx, values, language, later, library, first)
	_, called := finishNames(ctx, values, language, twice, library, slices.Concat(first, more))
	uses = withoutOpen(uses, more) // With the constant in its place, the call names its method.
	for _, item := range more {
		if !seen[place{item.Line, item.Algorithm}] {
			uses = append(uses, item)
		}
	}
	for _, item := range slices.Concat(again, called) {
		if !seen[place{item.Line, item.Algorithm}] {
			names = append(names, item)
		}
	}
	return uses, names
}

func readNames(ctx context.Context, content []byte, language string, limit int) (found []namedMethod, library bool) {
	if !slices.ContainsFunc(nameParts, func(part []byte) bool { return bytes.Contains(content, part) }) {
		return nil, false // Most files, and quicker than reading them again.
	}
	masked, starts := sourceMask(ctx, content, language)
	if ctx.Err() != nil || masked == nil {
		return nil, false
	}
	if language == "javascript" {
		language = "typescript"
	}
	c := sourceCursor{text: masked, code: starts, language: language, optional: language == "typescript", work: &parseWork{ctx: ctx}, long: map[int]int{}}
	open := []nameBracket{{}}
	more, opens := 0, 0
	last, lastWhole, before := "", "", ""
	renamed := map[string]string{} // As in use jsonwebtoken::Algorithm as Kind.
	importing, declares, looping := false, false, false
	sshKeys := language == "rust" && (bytes.Contains(content, []byte("ssh_key")) || bytes.Contains(content, []byte("russh")))
	previous := sourceToken{kind: lineToken}
	for {
		token := c.next()
		here := &open[len(open)-1]
		switch token.kind {
		case 0:
			if measured := sourceWork(ctx); measured != nil {
				measured.searches += uint(len(masked))
			}
			return found, library
		case wordToken:
			name, end, _ := c.dotted(token)
			switch {
			case name == "assert" && language == "python" && len(open) == 1:
				here.asks = true // Up to the end of the line.
			case name == "for" && language == "python":
				looping = true
			case name == "case" && startsCase(language, previous, len(open), c.peek()):
				here.pattern = true
			case name == "match" && language == "rust" || name == "switch" && language == "csharp" && c.peek().kind == '{':
				here.choosing = true
			}
			afterImport := last == "import" || last == "from" || last == "using" || last == "use"
			if importing = afterImport || importing && previous.kind != lineToken; !library && (afterImport || importing && previous.kind == ',') {
				library = language != "typescript" && jwtPackage(language, name) // import os, jwt
			}
			if language == "typescript" && previous.kind == wordToken && (last == "interface" || last == "type") && name != "of" && name != "in" {
				declares = true // Up to its bracket.
			}
			declares = declares && !startsStatement[name] && !typeEnded(c.text, previous, token, name)
			if here.web && here.key == "modulusLength" {
				here.bits = keySize(end)
				applyWeb(found, here)
			}
			if importing && last == "as" && jwtOwners[before] {
				renamed[name] = before
			}
			if name != end {
				owner := plainOwner(name)
				if first := renamed[owner]; first != "" {
					owner = first
				}
				whole, _, _ := strings.Cut(name, ".")
				library = library || language == "rust" && jwtPackage(language, whole)
				if made, is := sshKeyMethod(owner, end); is && here.makes {
					found = append(found, namedMethod{start: token.start, text: end, rule: made, used: true})
				} else if rule, is := jwtConstant(owner, end); is {
					here.maps = here.maps || here.arms && here.pattern
					use := !here.only() && !c.compares(previous, last)
					found = append(found, namedMethod{start: token.start, text: end, rule: rule, token: use, apart: here.call == ""})
				} else if rule, is := sharedConstant(owner, end); is && !here.only() && !c.compares(previous, last) {
					found = append(found, namedMethod{start: token.start, text: end, rule: rule, token: true, apart: here.call == ""})
				} else if parameter, bits := sshKeyCurve(owner, end); here.makes && parameter != "" && len(found) != 0 && found[len(found)-1].rule.algorithm == "ECC" {
					found[len(found)-1].rule.parameter, found[len(found)-1].rule.bits = parameter, bits
				} else if rule, is := postQuantumMethod(end); is && language == "go" && owner == "mldsa" {
					found = append(found, namedMethod{start: token.start, text: end, rule: rule}) // case mldsa.MLDSA65():
				}
			}
			if here.signs {
				found = appendXMLSignature(found, token.start, end)
			}
			before, last, lastWhole = last, end, name
			previous = token
			continue
		case stringToken:
			text, plain := c.literal(token)
			if !plain && c.text[token.start] == '`' && token.end-token.start > 2 && language == "go" {
				text, plain = string(c.text[token.start+1:token.end-1]), true
			}
			if !plain {
				break
			}
			switch {
			case language == "go":
				library = library || jwtPackage(language, text)
			case language == "typescript" && (last == "from" || last == "import" || last == "require"):
				library = library || jwtPackage(language, text)
			}
			if here.web && here.key == "namedCurve" {
				here.curve = text
				applyWeb(found, here)
			}
			choice := previous.kind == '|' || c.peek().kind == '|'
			if here.web && (here.key == "" || here.key == "name" || here.key == "hash") {
				if here.mac = here.mac || strings.EqualFold(text, "HMAC"); here.mac && here.hash != 0 {
					found[here.hash-1].rule.purpose = "mac"
				}
				if rule, is := webMethod(here.call, text, here.argument); is {
					if rule.algorithm == "SHA-1" && rule.purpose == "signature" {
						if here.hash = len(found) + 1; here.mac {
							rule.purpose = "mac"
						}
					}
					found = append(found, namedMethod{start: token.start, text: text, rule: rule, used: true})
					if here.first == 0 && rule.algorithm != "SHA-1" && !rule.listed() {
						here.first = len(found)
						applyWeb(found, here)
					}
					last, previous = text, token
					continue
				}
			}
			if signature := appendXMLSignature(found, token.start, text); here.signs && len(signature) != len(found) {
				found = signature
			} else if rule, is := plainName(text); is {
				use, each := false, false
				if method, jwt := jwtMethod(text); !choice && !declares && (!here.types || here.given) {
					use = (here.call != "" && !here.web || jwt && methodKey(here.key)) &&
						!here.only() && !c.compares(previous, last)
					if _, shared := sharedConstant("jwt", text); !jwt {
						use, each = false, use && shared
					} else {
						rule = method
					}
					switch {
					case jwtMakes[here.call]:
						rule = rule.making()
					case jwtReads[here.call]:
						rule = rule.loading()
					}
				}
				here.maps = here.maps || here.arms && here.pattern
				found = append(found, namedMethod{start: token.start, text: text, rule: rule, token: use, each: each, apart: here.call == ""})
			}
			last, previous = text, token
			continue
		case '(', '[', '{':
			if len(open) == nameBrackets {
				more++
				break
			}
			next := nameBracket{call: here.call, web: here.web, argument: here.argument, types: here.types && !here.given || declares && token.kind == '{', asks: here.asks || here.pattern, makes: here.makes}
			if here.choosing && token.kind == '{' {
				next.arms, next.pattern, next.asks = true, true, false
				here.choosing = false
			}
			declares = declares && token.kind != '{'
			if token.kind != '{' || previous.kind == ']' { // new[] { "RS256" }
				next.key = here.key
			}
			macro := language == "rust" && previous.kind == '!'
			if macro {
				next.asks = askCalls[last] || last == "vec" && here.only()
			}
			if c.ownCode(token, previous, last) {
				next.asks = false
			}
			if token.kind == '(' && previous.kind == wordToken {
				next.key, next.argument = "", 0
				next.types = language == "typescript" && (last == "function" || before == "function")
				next.asks = askCalls[last] || listCalls[last] && here.asks || language == "rust" && (last == "Ok" || last == "Some") && here.only()
				next.makes = sshKeys && last == "random" && plainOwner(lastWhole) == "PrivateKey"
				next.signs = language == "java" && last == "newSignatureMethod"
				switch {
				case language == "typescript" && webCalls[last] != "" && strings.HasSuffix(strings.TrimSuffix(lastWhole, "."+last), "subtle"):
					next.call, next.web = last, true
					next.opened, next.before = previous.start+1, len(found)
				case jwtCalls[last]:
					next.call, next.web = last, false
				default:
					next.key = here.key // algorithms = List.of("RS256")
				}
			}
			if language == "python" && previous.kind == wordToken && last == "in" {
				next.asks = next.asks || !looping // if alg in ("RS256", "ES256")
				looping = false
			}
			next.list = next.key
			open = append(open, next)
		case ')', ']', '}':
			if more != 0 {
				more--
			} else if len(open) > 1 {
				inner := open[len(open)-1]
				open = open[:len(open)-1]
				if inner.opened != 0 && len(found) == inner.before && opens <= limit {
					opens++
					// The method is a variable: subtle.sign(algorithm, key, data).
					found = append(found, namedMethod{start: inner.opened - 1, rule: chosen(webPurpose(inner.call)), used: true})
				}
				if outer := &open[len(open)-1]; outer.arms && token.kind == '}' && language == "rust" && c.startsArm() {
					outer.pattern, outer.maps = true, false // An arm that is a block needs no comma.
				}
				if next := c.peek().kind; inner.types && token.kind == '}' && (next == '|' || next == '&') {
					declares = language == "typescript" // The next part of the same type.
				}
				if outer := &open[len(open)-1]; inner.web && outer.web && outer.first == 0 {
					outer.first, outer.curve, outer.bits = inner.first, inner.curve, inner.bits
				}
			}
		case ',', ';', lineToken:
			here.key, here.choices, here.given = here.list, 0, false
			if token.kind == ',' && len(open) > 1 && open[len(open)-2].call != here.call {
				here.argument++
			}
			if token.kind == ';' {
				declares = false
			}
			if token.kind == ',' && here.arms && c.startsArm() {
				here.pattern, here.maps = true, false
			} else if token.kind != ',' {
				here.pattern = false
			}
			if token.kind != ',' && len(open) == 1 {
				here.asks, looping = false, false
			}
		case '?':
			if next := c.peek().kind; previous.kind != '?' && strings.IndexByte("?.:),=;", next) < 0 {
				here.choices++
			}
		case '-':
			if c.follows(token, '>') {
				here.pattern = false // case X -> Y;
			}
		case ':', '=':
			if !here.arms || c.follows(token, '>') {
				here.pattern = false
			}
			if token.kind == '=' && !c.assigns(token) {
				break
			}
			if token.kind == ':' && here.choices > 0 {
				here.choices-- // prod ? 'RS256' : 'ES256'
				break
			}
			here.given = token.kind == '='
			if token.kind == ':' || !methodKey(here.key) || methodKey(last) {
				here.key = last
			}
		}
		previous = token
	}
}

// applyWeb adds the curve and the size that a call of Web Crypto gives beside
// the method, in any order.
func applyWeb(found []namedMethod, at *nameBracket) {
	if at.first == 0 {
		return
	}
	rule := &found[at.first-1].rule
	switch rule.algorithm {
	case "RSA":
		rule.bits = at.bits
	case "ECC":
		if parameter, bits := namedCurve(strings.ToLower(at.curve)); parameter != "" {
			rule.parameter, rule.bits = parameter, bits
		}
	}
}

func finishNames(ctx context.Context, content []byte, language string, found []namedMethod, library bool, known []engine.Observation) (uses, names []engine.Observation) {
	if len(found) == 0 || ctx.Err() != nil {
		return nil, nil
	}
	type method struct {
		line      int
		algorithm string
	}
	// A line can read a key and sign with it, so these are kept apart.
	seen, keys := map[method]bool{}, map[method]bool{}
	for _, item := range known {
		if item.Purpose == engine.KeyLoading || item.Purpose == "key_generation" {
			keys[method{item.Line, item.Algorithm}] = true
		} else {
			seen[method{item.Line, item.Algorithm}] = true
		}
	}
	type usedMethod struct {
		line int
		rule sourceRule
	}
	listed := map[usedMethod]bool{} // Two of one kind on a line are one finding.
	breaks := sourceLineBreaks(ctx, content)
	for i, item := range found {
		if i%1024 == 0 && ctx.Err() != nil {
			return uses, nil
		}
		if item.used || item.token && library {
			line := 1 + sort.SearchInts(breaks, item.start)
			if seen[method{line, item.rule.algorithm}] || item.rule.purpose != "signature" && keys[method{line, item.rule.algorithm}] || item.text == "EdDSA" && seen[method{line, "Ed25519"}] {
				continue
			}
			if use := (usedMethod{line, item.rule}); !listed[use] {
				listed[use] = true
				uses = append(uses, item.rule.observation(language, line))
			}
		}
	}
	// HMAC with SHA-1 is one method and not two.
	old := map[int]bool{}
	for _, item := range uses {
		old[item.Line] = old[item.Line] || item.Purpose == "mac" && item.Algorithm == "SHA-1"
	}
	uses = slices.DeleteFunc(uses, func(item engine.Observation) bool { return item.Algorithm == "HMAC" && old[item.Line] })
	for _, item := range uses {
		seen[method{item.Line, item.Algorithm}] = true
	}
	once := map[string]bool{}
	lines := map[int]bool{} // A line with a finding says already what its names mean.
	for _, item := range known {
		lines[item.Line] = true
	}
	var tests []lineRange
	if language == "rust" {
		tests = rustTests(ctx, content)
	}
	if len(tests) != 0 { // The product comes first, so that a name in a test does not take the place of one in it.
		inTest := func(item namedMethod) bool { return inParts(tests, 1+sort.SearchInts(breaks, item.start)) }
		product := slices.DeleteFunc(slices.Clone(found), inTest)
		found = append(product, slices.DeleteFunc(slices.Clone(found), func(item namedMethod) bool { return !inTest(item) })...)
	}
	for _, item := range found {
		line, text := 1+sort.SearchInts(breaks, item.start), strings.ToLower(item.text)
		if item.used || item.token && library || once[text] && !(item.each && library) || lines[line] && !item.each || seen[method{line, item.rule.algorithm}] {
			continue
		}
		if once[text] = true; item.each {
			seen[method{line, item.rule.algorithm}] = true
		}
		named := item.rule.observation(language, line)
		named.Kind, named.Confidence, named.Result, named.Reason = engine.Named, "POSSIBLE", engine.Unknown, engine.NamedReason
		names = append(names, named)
	}
	if len(tests) != 0 {
		slices.SortStableFunc(names, func(a, b engine.Observation) int { return a.Line - b.Line })
	}
	return uses, names
}
