// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"context"
	"regexp"
	"sort"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

// Tink, a library from Google, names a whole kind of key at once, as in
// ECDSA_P256. The place with the name counts as the one that makes the key.

// tinkPlaces are the classes whose constants name a kind of key, in Tink and in
// androidx.security.crypto, which is built on it.
var tinkPlaces = wordSet("AeadKeyTemplates DeterministicAeadKeyTemplates StreamingAeadKeyTemplates MacKeyTemplates SignatureKeyTemplates HybridKeyTemplates PrfKeyTemplates " +
	"PredefinedAeadParameters PredefinedDeterministicAeadParameters PredefinedStreamingAeadParameters PredefinedMacParameters PredefinedSignatureParameters PredefinedHybridParameters PredefinedPrfParameters " +
	"KeyScheme PrefKeyEncryptionScheme PrefValueEncryptionScheme FileEncryptionScheme MasterKeys")

// tinkNames reads a name such as ECDSA_P256, or ecdsaP256Template without its
// last word, once it has no signs in it.
var (
	tinkSigns = regexp.MustCompile(`^(?:RAW)?(?:(ECDSA)P(256|384|521)|(ED25519)|(RSASSA)(?:PKCS1|PSS)([0-9]{4})|RSA([0-9]{4})(?:SSAPKCS1|PSS))`)
	tinkHides = regexp.MustCompile(`^(?:RAW)?(?:ECIES|HPKE|DHKEM)P(256|384|521)(?:HKDF|COMPRESSED)`)
	tinkAES   = regexp.MustCompile(`^(?:RAW)?X?AES(128|256)?(GCMSIV|GCM|EAX|CTR|SIV)`)
	tinkMAC   = regexp.MustCompile(`^(?:RAW)?(?:HMACSHA|(?:JWT)?HS)(1|224|256|384|512)`)
	tinkJWT   = regexp.MustCompile(`^(?:JWT)?(ES|RS|PS)(256|384|512)([0-9]{4})?`)
	tinkCMAC  = regexp.MustCompile(`^AES(?:128|256)?CMAC`)
	tinkMakes = regexp.MustCompile(`^create(Ecdsa|Ecies|RsaSsa|AesGcm|AesEax)[A-Za-z0-9]*KeyTemplate$`)
	tinkCurve = regexp.MustCompile(`\bNIST_P(256|384|521)\b`)
	tinkMaker = regexp.MustCompile(`^(X?Aes|X?ChaCha|Hmac|Ed25519|Ecdsa|RsaSsa|MlDsa|SlhDsa|Ecies|Hpke|Jwt|Hkdf|Kms)[A-Za-z0-9]*KeyManager$`)
)

// tinkRule is what the name of a kind of key says.
func tinkRule(name string) (sourceRule, bool) {
	name = strings.TrimPrefix(strings.ReplaceAll(strings.ToUpper(strings.TrimSuffix(name, "Template")), "_", ""), "RAW")
	curve := func(purpose, reason, size string) (sourceRule, bool) {
		return atRisk("ECC", "", purpose, reason).set("secp" + size + "r1")
	}
	if parts := tinkSigns.FindStringSubmatch(name); parts != nil {
		switch {
		case parts[1] != "":
			return curve("key_generation", classicalSignature, parts[2])
		case parts[3] != "":
			return atRisk("Ed25519", "", "key_generation", classicalSignature), true
		}
		rule := atRisk("RSA", "", "key_generation", jsKeyGeneration)
		rule.bits = keySize(parts[5] + parts[6])
		return rule, true
	}
	if parts := tinkHides.FindStringSubmatch(name); parts != nil {
		return curve("key_generation", classicalAgreement, parts[1])
	}
	if parts := tinkJWT.FindStringSubmatch(name); parts != nil { // Tokens, as in JWT_ES256.
		if parts[1] == "ES" {
			return curve("key_generation", classicalSignature, map[string]string{"256": "256", "384": "384", "512": "521"}[parts[2]])
		}
		rule := atRisk("RSA", "", "key_generation", jsKeyGeneration)
		rule.bits = keySize(parts[3])
		return rule, true
	}
	if tinkCMAC.MatchString(name) {
		return listed("CMAC", "mac"), true
	}
	if parts := tinkAES.FindStringSubmatch(name); parts != nil && (parts[1] != "" || strings.HasPrefix(name, "XAESGCM")) {
		rule := listed("AES", "encryption")
		if rule.bits = 256; parts[1] != "" {
			rule.bits = keySize(parts[1])
		}
		if mode := strings.ToLower(parts[2]); mode == "gcm" || mode == "ctr" {
			rule.mode = mode
		}
		return rule, true
	}
	if parts := tinkMAC.FindStringSubmatch(name); parts != nil {
		return listed("HMAC-SHA-"+parts[1], "mac"), true
	}
	switch {
	case strings.HasPrefix(name, "HPKEXWING"), strings.HasPrefix(name, "DHKEMXWING"): // ML-KEM and X25519 together.
		return newMethod("ML-KEM", "768", "key_establishment").making().together(), true
	case strings.HasPrefix(name, "HPKEX25519"), strings.HasPrefix(name, "DHKEMX25519"):
		return atRisk("X25519", "", "key_generation", classicalAgreement), true
	case strings.HasPrefix(name, "HKDFSHA"):
		return listed("HKDF", "key_derivation"), true
	case strings.HasPrefix(name, "MLDSA44"):
		return newMethod("ML-DSA", "44", "signature").making(), true
	case strings.HasPrefix(name, "MLDSA65"):
		return newMethod("ML-DSA", "65", "signature").making(), true
	case strings.HasPrefix(name, "MLDSA87"):
		return newMethod("ML-DSA", "87", "signature").making(), true
	case strings.HasPrefix(name, "SLHDSASHA2128S"):
		return newMethod("SLH-DSA", "SHA2-128s", "signature").making(), true
	case strings.HasPrefix(name, "XCHACHA20POLY1305"), strings.HasPrefix(name, "CHACHA20POLY1305"):
		return listed("ChaCha20-Poly1305", "encryption"), true
	}
	return sourceRule{}, false
}

// tinkFile is what a file has from Tink.
type tinkFile struct {
	imports  map[string]string // Its own names for classes and constants, with the whole name.
	wild     bool              // All classes of a package.
	static   string            // A class for its constants, as in import static ...SignatureKeyTemplates.*.
	declares map[string]bool   // Classes of the file itself, and names of its own.
	inside   bool              // The file is a part of Tink.
}

// tinkClass says if a class is known by its name alone.
func tinkClass(name string) bool {
	switch name {
	case "KeyTemplates", "KeysetHandle", "MasterKey", "EncryptedSharedPreferences", "EncryptedFile":
		return true
	case "KeyScheme", "PrefKeyEncryptionScheme", "PrefValueEncryptionScheme", "FileEncryptionScheme":
		return false // These are inside of others.
	}
	return tinkPlaces[name] || tinkMaker.MatchString(name)
}

func tinkPath(path string) bool {
	return strings.HasPrefix(path+".", "com.google.crypto.tink.") || strings.HasPrefix(path+".", "androidx.security.crypto.")
}

// whole gives the name with its class, when it is one of Tink.
func (f *tinkFile) whole(name string) string {
	first, rest, long := strings.Cut(name, ".")
	switch path := f.imports[first]; {
	case tinkPath(name):
		return name
	case path != "" && !tinkPath(path), f.declares[first]:
		return ""
	case path != "" && long:
		return path + "." + rest
	case path != "":
		return path
	case !long:
		if f.static != "" {
			return f.static + "." + name
		}
	case f.inside || f.wild && tinkClass(first):
		return name
	}
	return ""
}

// tinkKeys finds the kinds of keys that a file asks Tink for.
func tinkKeys(ctx context.Context, content []byte, limit int) []engine.Observation {
	if !bytes.Contains(content, []byte("com.google.crypto.tink")) && !bytes.Contains(content, []byte("androidx.security.crypto")) {
		return nil
	}
	masked, starts := sourceMask(ctx, content, "java")
	if ctx.Err() != nil || masked == nil {
		return nil
	}
	c := sourceCursor{text: masked, code: starts, language: "java", work: &parseWork{ctx: ctx}, long: map[int]int{}}
	breaks := sourceLineBreaks(ctx, content)
	file := tinkFile{imports: map[string]string{}, declares: map[string]bool{}}
	word := ""
	for look, enum, depth := c, false, 0; ; { // The names of the file can stand below their use.
		token := look.next()
		if token.kind == 0 {
			break
		}
		before := word
		word = ""
		switch token.kind {
		case '(', '{':
			depth++
		case ')':
			depth--
		case '}', ';':
			depth, enum = 0, false
		case wordToken:
			word = look.word(token)
			switch next := look.peek().kind; {
			case androidClass[word] && next == wordToken:
				if name := look.word(look.next()); before != "import" {
					file.declares[name] = true
					enum, depth = word == "enum", 0
				}
			case enum && depth == 1, before != "" && !notDeclaring[before] && before != "import" && before != "static" && before != "package" && (next == '=' || next == ';' || next == ',' || next == ')'):
				file.declares[word] = true // enum Kind { ED25519 } and String ED25519 = "..."
			}
		}
	}
	var found []engine.Observation
	var calls []string // The names before the ( around.
	last, called := "", ""
	for previous := (sourceToken{}); len(found) <= limit; {
		token := c.next()
		if token.kind == 0 {
			break
		}
		before, word := previous, last
		switch previous, last = token, ""; token.kind {
		case '(':
			calls = append(calls, called)
		case ')':
			calls = calls[:max(0, len(calls)-1)]
		}
		if called = ""; token.kind != wordToken {
			continue
		}
		switch last = c.word(token); last {
		case "import":
			c.acceptWord("static")
			path, name, _ := c.dotted(c.next())
			if !c.accept('.') {
				file.imports[name] = path
			} else if tinkPath(path) {
				if tinkPlaces[name] || name == "KeyTemplates" {
					file.static = path
				} else {
					file.wild = true
				}
			}
			continue
		case "package":
			path, _, _ := c.dotted(c.next())
			file.inside = tinkPath(path)
			continue
		}
		name, short, start := c.dotted(token)
		called = short
		previous.end = max(token.end, start)
		if before.kind == '.' {
			continue // It belongs to an object.
		}
		whole := file.whole(name)
		if whole == "" {
			continue
		}
		owner := plainOwner(whole)
		short = whole[strings.LastIndexByte(whole, '.')+1:]
		var rule sourceRule
		known := false
		switch look := c; {
		case look.accept('('):
			switch {
			case owner == "KeyTemplates" && short == "get", owner == "KeysetHandle" && short == "generateEntryFromParametersName":
				if text, plain := look.literal(look.next()); plain {
					rule, known = tinkRule(text)
				}
			case strings.HasSuffix(owner, "KeyManager") && strings.HasSuffix(short, "Template"):
				rule, known = tinkRule(short)
			case strings.HasSuffix(owner, "KeyTemplates") && tinkMakes.MatchString(short): // createEcdsaKeyTemplate(...)
				rule, known = tinkTemplate(tinkMakes.FindStringSubmatch(short)[1], look), true
			case owner == "EncryptedSharedPreferences" && short == "create", owner == "EncryptedFile" && short == "Builder":
				rule, known = listed("AES", "encryption"), true // Both have no other choice.
				rule.bits = 256
			}
		case tinkPlaces[owner] && !c.compares(before, word) && word != "case" && (len(calls) == 0 || !tinkOnly[calls[len(calls)-1]]):
			rule, known = tinkRule(short)
		}
		if known {
			found = append(found, rule.observation("java", 1+sort.SearchInts(breaks, start)))
		}
	}
	if measured := sourceWork(ctx); measured != nil {
		measured.searches += 2 * uint(len(masked))
	}
	return found
}

// tinkOnly are methods that compare or list kinds of keys, and make none.
var tinkOnly = wordSet("equals contains containsKey containsAll of asList copyOf listOf setOf arrayOf")

// tinkTemplate reads createEcdsaKeyTemplate(HashType.SHA256,
// EllipticCurveType.NIST_P384, ...) and its like.
func tinkTemplate(kind string, look sourceCursor) sourceRule {
	look.limited, look.left = true, argumentBytes
	first := look.next()
	size := 0
	if first.kind == wordToken && look.peek().kind == ',' || look.peek().kind == ')' {
		size = keySize(look.word(first))
	}
	switch kind {
	case "AesGcm", "AesEax":
		rule := listed("AES", "encryption")
		if rule.bits = 8 * size; kind == "AesGcm" {
			rule.mode = "gcm"
		}
		return rule
	case "RsaSsa":
		rule := atRisk("RSA", "", "key_generation", jsKeyGeneration)
		for look.peek().kind == '.' || look.peek().kind == wordToken {
			look.next() // HashType.SHA256
		}
		if look.accept(',') {
			if number := look.next(); number.kind == wordToken && look.peek().kind == ',' {
				rule.bits = keySize(look.word(number))
			}
		}
		return rule
	}
	rule := atRisk("ECC", "", "key_generation", classicalSignature)
	if kind == "Ecies" {
		rule.reason = classicalAgreement
	}
	end := bytes.IndexByte(look.text[first.start:min(len(look.text), first.start+argumentBytes)], ')')
	if curve := tinkCurve.FindSubmatch(look.text[first.start : first.start+max(0, end)]); curve != nil {
		if named, known := rule.set("secp" + string(curve[1]) + "r1"); known {
			return named
		}
	}
	return rule
}

// javaSource reads a file of Java, with what the libraries for Android add.
func javaSource(ctx context.Context) func([]byte, int) ([]engine.Observation, bool, string) {
	scan := boundedSource(ctx, "java")
	return func(content []byte, limit int) ([]engine.Observation, bool, string) {
		found, overflow, gap := scan(content, limit)
		if overflow || gap != "" {
			return found, overflow, gap
		}
		counted := 0
		for _, item := range found {
			if item.Kind != engine.Inventory && item.Kind != engine.Named {
				counted++
			}
		}
		for _, item := range tinkKeys(ctx, content, limit) {
			if item.Kind != engine.Inventory {
				if counted++; counted > limit {
					return found, true, ""
				}
			}
			found = append(found, item)
		}
		return found, false, ""
	}
}
