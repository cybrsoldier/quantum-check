// SPDX-License-Identifier: Apache-2.0

package code

import (
	"context"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

// phpState is what a PHP file says about names. The names of functions and
// classes are kept in small letters, since PHP does not tell them apart.
type phpState struct {
	classes    map[string]string // The class or namespace behind a name, from use.
	functions  map[string]string // The same for use function.
	twice      map[string]bool   // Names that stand for more than one class.
	namespaced bool              // So a class without use belongs to the project.
	amazon     bool              // It uses the library for Amazon's services.
	laravel    bool              // It uses a class of Laravel.
}

const (
	phpseclib3 = "phpseclib3.crypt."
	phpseclib2 = "phpseclib.crypt."
	phpTokens  = "firebase.jwt."
	phpSigners = "lcobucci.jwt.signer."
	phpMail    = "symfony.component.mailer.transport.smtp."
	phpAmazon  = "aws."
	phpLaravel = "illuminate."

	phpPresigned = "->createPresignedRequest" // On any object.
)

// The functions of PHP, the static methods and, after "new ", the classes that
// this reader knows. read says what more a call gives, as for cCall, and:
//
//	options   the kind of a key from the options of openssl_pkey_new
//	init      a hash that HASH_HMAC makes a MAC
//	digest    a hash that is SHA-1 when it is left out
//	algorithm the method of openssl_sign, which is SHA-1 when it is left out
//	token     the method of a JSON Web Token, as in 'RS256'
//	password  a password hash, as in PASSWORD_ARGON2ID
//	mode      the mode of a cipher, as in 'gcm'
//	encrypter a cipher that is AES-128-CBC when it is left out
//
// phpWholeRules has more of them.
var phpCalls = func() map[string]cCall {
	calls := map[string]cCall{}
	add := func(library, names string, rule sourceRule, read string, place int) {
		for _, name := range strings.Fields(names) {
			calls[library+strings.ToLower(name)] = cCall{"php", rule, read, place}
		}
	}
	add("", "md5 md5_file", hashRule("MD5"), "", 0)
	add("", "sha1 sha1_file", hashRule("SHA-1"), "", 0)
	add("", "hash hash_file hash_pbkdf2", cFromArguments, "hash", 0)
	add("", "hash_init", cFromArguments, "init", 0)
	add("", "hash_hmac hash_hmac_file", cMAC, "hash", 0)
	add("", "openssl_digest", cFromArguments, "hash", 1)
	add("", "openssl_pbkdf2", cFromArguments, "digest", 4)
	add("", "openssl_pkey_new", cKeyMade, "options", 0)
	add("", "openssl_sign openssl_verify", cKeySigns, "algorithm", 3)
	add("", "openssl_public_encrypt openssl_private_decrypt", cRSAEncrypts, "padding", 3)
	add("", "openssl_private_encrypt openssl_public_decrypt", cRSA, "padding", 3)
	add("", "openssl_seal openssl_open", cRSAEncrypts, "", 0)
	add("", "openssl_dh_compute_key", diffieHellman(0), "", 0)
	add("", "openssl_pkey_derive", cKeyAgrees, "", 0)
	add("", "openssl_pkey_get_private openssl_pkey_get_public openssl_get_privatekey openssl_get_publickey", cKeyReads, "", 0)
	add("", "openssl_encrypt openssl_decrypt", cFromArguments, "cipher", 1)
	for _, name := range strings.Fields("sign_keypair sign_seed_keypair sign sign_open sign_detached sign_verify_detached " +
		"box_keypair box_seed_keypair box box_open box_seal box_seal_open kx_keypair kx_seed_keypair " +
		"kx_client_session_keys kx_server_session_keys scalarmult scalarmult_base") {
		add("sodium_crypto_", name, sodiumCalls[name], "", 0)
	}
	for name := range strings.FieldsSeq(ristrettoCalls) {
		add("sodium_crypto_", name, usedOn(curveRistretto), "", 0)
	}

	const loads = " load loadPrivateKey loadPublicKey loadFormat loadPrivateKeyFormat loadPublicKeyFormat"
	for class, kind := range map[string]string{"rsa.": "RSA", "ec.": "EC", "dsa.": "DSA"} {
		add(phpseclib3+class, loads, cKey(kind, engine.KeyLoading)[0], "", 0)
	}
	add(phpseclib3+"rsa.", "createKey", cRSAKey, "size", 0)
	add(phpseclib3+"ec.", "createKey", cCurveKey, "curve", 0)
	add(phpseclib3+"dsa.", "createKey", cDSAKey, "", 0)
	add(phpseclib3+"dsa.", "createParameters", cDSAKey, "size", 0)
	add(phpseclib3+"dh.", "createKey computeSecret", diffieHellman(0), "", 0)
	add(phpseclib3+"dh.", "createParameters", diffieHellman(0), "size", 0)
	add("new "+phpseclib2, "RSA", cRSA, "", 0)
	add("new "+phpseclib3, "Hash", cFromArguments, "hash", 0)
	add("new "+phpseclib2, "Hash", cFromArguments, "digest", 0)
	for _, library := range []string{phpseclib2, phpseclib3} {
		add("new "+library, "DES", weakCipher("DES"), "", 0)
		add("new "+library, "TripleDES", weakCipher("3DES"), "", 0)
		add("new "+library, "RC4", weakCipher("RC4"), "", 0)
	}
	add(phpseclib3+"publickeyloader.", "load loadPrivateKey loadPublicKey loadParameters",
		sourceRule{purpose: engine.KeyLoading, result: engine.Unknown, reason: methodOfKey}, "", 0)
	add(phpTokens+"jwt.", "encode sign", cFromArguments, "token", 2)
	add("new "+phpTokens, "Key", cFromArguments, "token", 1)
	addPHPInventory(add)
	addPHPWhole(add)
	calls[phpPresigned] = cCall{library: "php", rule: phpAmazonSigns}
	return calls
}()

// addPHPInventory adds what is listed for a full inventory, and the signers of
// lcobucci/jwt.
func addPHPInventory(add func(library, names string, rule sourceRule, read string, place int)) {
	derives := func(name string) sourceRule { return listed(name, "key_derivation") }
	add("", "hash_hkdf", derives("HKDF"), "", 0)
	add("", "password_hash password_needs_rehash", derives("bcrypt"), "password", 1)
	add("", "openssl_x509_read openssl_x509_parse openssl_pkcs12_read", byKey(engine.KeyLoading), "", 0)
	add("", "stream_socket_enable_crypto", connectsTLS, "stream", 2)
	add("", "openssl_csr_new openssl_csr_sign", byKey("signature"), "", 0)
	for names, rule := range sodiumListed {
		for _, name := range strings.Fields(names) {
			add("sodium_crypto_", name, rule, "", 0)
		}
	}

	add("new "+phpseclib3, "ChaCha20", listed("ChaCha20", "encryption"), "", 0)
	for _, library := range []string{phpseclib2, phpseclib3} {
		add("new "+library, "AES Rijndael", listed("AES", "encryption"), "mode", 0)
		add("new "+library, "Blowfish", weakCipher("Blowfish"), "", 0)
		add("new "+library, "RC2", weakCipher("RC2"), "", 0)
		add("new "+library, "Twofish", listed("Twofish", "encryption"), "", 0)
	}
	for _, library := range []string{"phpseclib3.net.", "phpseclib.net."} {
		add("new "+library, "SSH2 SFTP SCP", listed("SSH", "key_establishment"), "", 0)
	}

	// Mail goes over TLS when the server offers it, also when nothing asks for it.
	add("new "+phpMail, "EsmtpTransport", connectsTLS, "", 0)
	add("new "+phpAmazon+"signature.", "SignatureV4", phpAmazonSigns, "", 0)

	for size, curve := range map[string]string{"256": "p-256", "384": "p-384", "512": "p-521"} {
		add("new "+phpSigners, "Rsa.Sha"+size, cRSASigns.padded(paddingPKCS1), "", 0)
		add("new "+phpSigners, "Ecdsa.Sha"+size, cCurveSigns.curved(curve), "", 0)
		add(phpSigners, "Ecdsa.Sha"+size+".create", cCurveSigns.curved(curve), "", 0)
		add("new "+phpSigners, "Hmac.Sha"+size, listed("HMAC-SHA-"+size, "mac"), "", 0)
	}
	add("new "+phpSigners, "Eddsa", cEdSigns, "", 0)
	add("new "+phpSigners, "Blake2b", listed("BLAKE2b", "mac"), "", 0)
	addLaravel(add)
}

// addLaravel adds the passwords, the encryption and the signed addresses of
// Laravel. The settings of an application can name another method for the first
// two. This is what they use when nothing is changed.
func addLaravel(add func(library, names string, rule sourceRule, read string, place int)) {
	bcrypt := listed("bcrypt", "key_derivation")
	encrypts := listed("AES", "encryption").in("cbc").sizedAs(256)
	const facades = phpLaravel + "support.facades."
	add(facades+"hash.", "make check", bcrypt, "", 0)
	add(facades+"hash.", "driver", bcrypt, "password", 0)
	add(facades+"crypt.", "encrypt encryptString decrypt decryptString", encrypts, "", 0)
	add(facades+"url.", "signedRoute temporarySignedRoute", listed("HMAC-SHA-256", "mac"), "", 0)
	add("", "hash.make hash.check bcrypt", bcrypt, "", 0) // The short names that it gives them, as in use Hash;
	add("", "crypt.encryptString crypt.decryptString crypt.encrypt crypt.decrypt encrypt decrypt", encrypts, "", 0)
	add("", "url.signedRoute url.temporarySignedRoute", listed("HMAC-SHA-256", "mac"), "", 0)
	add("new "+phpLaravel, "Encryption.Encrypter", cFromArguments, "encrypter", 1)
	add("new "+phpLaravel, "Hashing.BcryptHasher", bcrypt, "", 0)
	add("new "+phpLaravel, "Hashing.ArgonHasher", listed("Argon2i", "key_derivation"), "", 0)
	add("new "+phpLaravel, "Hashing.Argon2IdHasher", listed("Argon2id", "key_derivation"), "", 0)
}

// phpLaravelShort are short names that others use too. They count only in a file
// that uses a class of Laravel, and in its pages.
var phpLaravelShort = wordSet("encrypt decrypt crypt.encrypt crypt.decrypt hash.check hash.needsrehash auth.attempt auth.once auth.validate url.hasvalidsignature")

type bladeKey struct{}

// withPage notes that a file is a page of Laravel.
func withPage(ctx context.Context, name string) context.Context {
	if strings.HasSuffix(strings.ToLower(name), ".blade.php") {
		return context.WithValue(ctx, bladeKey{}, true)
	}
	return ctx
}

// phpAmazonSigns is how requests to Amazon's services are signed.
var phpAmazonSigns = listed("HMAC-SHA-256", "mac")

// phpArguments are the names that the arguments above have, for a call that
// gives them by name.
var phpArguments = map[string]string{
	"hash": "algo", "hash_file": "algo", "hash_init": "algo", "hash_pbkdf2": "algo", "hash_hmac": "algo", "hash_hmac_file": "algo",
	"openssl_digest": "digest_algo", "openssl_pbkdf2": "digest_algo", "openssl_sign": "algorithm", "openssl_verify": "algorithm",
	"openssl_public_encrypt": "padding", "openssl_private_decrypt": "padding", "openssl_private_encrypt": "padding",
	"openssl_public_decrypt": "padding", "openssl_encrypt": "cipher_algo", "openssl_decrypt": "cipher_algo",
	"openssl_pkey_new": "options", "stream_socket_enable_crypto": "crypto_method",
	"password_hash": "algo", "password_needs_rehash": "algo",
	"new " + phpLaravel + "encryption.encrypter": "cipher", phpLaravel + "support.facades.hash.driver": "driver",
	"otphp.totp.create": "digest", "otphp.hotp.create": "digest", "wp_hash": "algo",
	phpTokens + "jwt.encode": "alg", phpTokens + "jwt.sign": "alg", "new " + phpTokens + "key": "algorithm",
}

// collectPHP reads the source once, and keeps what use imports, the functions
// that the file has itself and the calls to judge.
func (s *boundSource) collectPHP() {
	s.calls, s.hidden, s.closes = nil, map[string]bool{}, map[int]int{}
	s.php = phpState{classes: map[string]string{}, functions: map[string]string{}, twice: map[string]bool{}, laravel: s.work.ctx.Value(bladeKey{}) != nil}
	previous, last := sourceToken{kind: ';'}, ""
	var classes []bool // For each open brace, if it holds a class.
	class := false
	for {
		token := s.next()
		s.bracket(token)
		switch token.kind {
		case 0:
			return
		case '{':
			classes, class = append(classes, class), false
		case '}':
			if len(classes) != 0 {
				classes = classes[:len(classes)-1]
			}
		}
		if token.kind != wordToken {
			if token.kind != '&' && (token.kind != '.' || token.end-token.start == 2) {
				last = "" // It stays in function &name() and in new \Name().
			}
			previous = token
			continue
		}
		inClass := len(classes) != 0 && classes[len(classes)-1]
		starts := previous.kind == ';' || previous.kind == '{' || previous.kind == '}'
		member := previous.kind == '>' && previous.start > 0 && s.text[previous.start-1] == '-' ||
			previous.kind == '.' && previous.end-previous.start == 2
		word := s.word(token)
		if len(word) <= len("namespace") && !member && previous.kind != '.' {
			switch strings.ToLower(word) {
			case "use":
				if starts && !inClass {
					s.phpUse()
					previous, last = sourceToken{kind: ';'}, ""
					continue
				}
			case "namespace":
				if starts {
					clear(s.php.classes)
					clear(s.php.functions)
					s.php.namespaced = s.peek().kind == wordToken
				}
			case "class", "interface", "trait", "enum":
				class = class || s.peek().kind == wordToken || last == "new"
			}
		}
		name, end, _ := s.dotted(token)
		made, called := last == "new", s.peek().kind == '('
		switch {
		case member:
			if called && s.php.amazon && len(end) == len("createPresignedRequest") && strings.EqualFold(end, "createPresignedRequest") {
				s.calls = append(s.calls, sourceCall{start: token.start, arguments: s.peek().end, name: phpPresigned})
			}
		case last == "function" || last == "fn":
			if _, known := phpCalls[phpLower(name)]; known && !inClass {
				s.hidden[phpLower(name)] = true
			}
		case made || called:
			if name = s.phpName(name, previous.kind == '.', made); name != "" && (s.php.laravel || !phpLaravelShort[name]) {
				call := sourceCall{start: token.start, arguments: -1, name: name}
				if called {
					call.arguments = s.peek().end
				}
				s.calls = append(s.calls, call)
			}
		}
		previous, last = token, phpLower(end)
	}
}

// phpLower gives a name in small letters, and only the start of a long one.
func phpLower(name string) string { return strings.ToLower(shortened(name)) }

// phpName gives the full name of something that is called or made, when the
// rules have it. whole says that the name started with a backslash.
func (s *boundSource) phpName(name string, whole, made bool) string {
	name = phpLower(name)
	first, rest, long := strings.Cut(name, ".")
	doubt := false
	switch {
	case whole:
	case !long && !made:
		if path, found := s.php.functions[name]; found {
			name = path
		}
	default:
		if path, found := s.php.classes[first]; found {
			name, doubt = path, s.php.twice[first]
			if long {
				name += "." + rest
			}
		} else if s.php.namespaced {
			return ""
		}
	}
	if made {
		name = "new " + name
	}
	if _, known := phpCalls[name]; !known {
		return ""
	}
	if doubt {
		s.hidden[name] = true
	}
	return name
}

// phpUse reads use a\b, c\d as e; and use function a\{b, c as d};.
func (s *boundSource) phpUse() {
	kind := ""
	accept := func() {
		if token := s.peek(); token.kind == wordToken {
			if word := phpLower(s.word(token)); word == "function" || word == "const" {
				s.next()
				kind = word
			}
		}
	}
	accept()
	outer, group := kind, ""
	for {
		s.accept('.')
		if s.peek().kind != wordToken {
			return
		}
		path, alias, _ := s.dotted(s.next())
		if s.accept('.') {
			if !s.accept('{') {
				return
			}
			group = path
			accept()
			continue
		}
		if group != "" {
			path = within(group, path)
		}
		if token := s.peek(); token.kind == wordToken && strings.EqualFold(shortened(s.word(token)), "as") {
			s.next()
			if s.peek().kind != wordToken {
				return
			}
			alias = s.word(s.next())
		}
		s.phpBind(kind, phpLower(alias), phpLower(path))
		if s.accept('}') {
			group = ""
		}
		if !s.accept(',') {
			return
		}
		if kind = outer; group != "" {
			accept()
		}
	}
}

// phpBind keeps an imported name that matters to the rules.
func (s *boundSource) phpBind(kind, alias, path string) {
	switch kind {
	case "const":
		return
	case "function":
		_, known := phpCalls[path]
		if _, other := phpCalls[alias]; known || other {
			s.php.functions[alias] = path
		}
		return
	}
	root, _, _ := strings.Cut(path, ".")
	known := phpRoots[root] || alias == "hash" || alias == "crypt" || alias == "url" || alias == "auth" // Another class with such a name is not the one of Laravel.
	s.php.amazon = s.php.amazon || strings.HasPrefix(path, phpAmazon)
	s.php.laravel = s.php.laravel || strings.HasPrefix(path, phpLaravel) || path == "hash" || path == "crypt" || path == "url" || path == "auth"
	if old, found := s.php.classes[alias]; found && old != path {
		s.php.twice[alias] = true
	}
	if known {
		s.php.classes[alias] = path
	}
}

func (s *boundSource) phpRules(call sourceCall) []sourceRule {
	known := phpCalls[call.name]
	rules := []sourceRule{known.rule}
	if known.read != "" {
		last := known.place
		switch known.read {
		case "init":
			last++
		case "otp", "mhash": // An argument after it can say more.
			last += 9
		}
		var arguments []sourceArgument
		if call.arguments >= 0 {
			arguments = s.values(call.arguments, last)
		}
		rules = phpDerived(call.name, s.phpArgumentRules(call, known, arguments))
	}
	if s.hidden[call.name] {
		for i := range rules {
			rules[i] = rules[i].doubted()
		}
	}
	return rules
}

// phpArgument finds an argument by its place or its name.
func phpArgument(list []sourceArgument, name string, place int) (sourceArgument, bool) {
	for i, value := range list {
		if value.name == "" && i == place || value.name != "" && value.name == name {
			return value, true
		}
	}
	return sourceArgument{}, false
}

func (s *boundSource) phpArgumentRules(call sourceCall, known cCall, arguments []sourceArgument) []sourceRule {
	value, given := phpArgument(arguments, phpArguments[call.name], known.place)
	// An argument that could stand anywhere says that nothing was left out.
	named := len(arguments) != 0 && arguments[len(arguments)-1].name != "" && !given
	rule, text := known.rule, value.text
	if !value.plain || strings.HasPrefix(text, "$") {
		text = ""
	}
	switch known.read {
	case "options":
		return s.phpKey(value, given)
	case "init":
		purpose := ""
		if flag, _ := phpArgument(arguments, "flags", 1); flag.text == "HASH_HMAC" {
			purpose = "mac"
		}
		return cCall{rule: sourceRule{purpose: purpose}, read: "hash"}.rules("", []sourceArgument{value})
	case "digest":
		if !given && !named {
			return []sourceRule{hashRule("SHA-1")}
		}
		return cCall{read: "hash"}.rules("", []sourceArgument{value})
	case "algorithm":
		if !given && !named {
			text = "OPENSSL_ALGO_SHA1"
		}
		if value.quoted && strings.Contains(strings.ToUpper(text), "RSA") {
			rule = cRSASigns // 'sha256WithRSAEncryption' and 'RSA-SHA256'
		}
		rules := []sourceRule{rule}
		hash := strings.TrimPrefix(strings.TrimPrefix(strings.ToUpper(text), "OPENSSL_ALGO_"), "RSA-")
		if hash = oldHash(hash); hash != "" {
			rules = append(rules, atRisk(hash, "", "signature", jsLegacyHash))
		}
		return rules
	case "padding":
		if !given && !named {
			text = "OPENSSL_PKCS1_PADDING"
		}
		switch text {
		case "OPENSSL_PKCS1_PADDING":
			rule.padding = paddingPKCS1
		case "OPENSSL_PKCS1_OAEP_PADDING":
			rule.padding = paddingOAEP
		}
	case "curve":
		return []sourceRule{phpCurve(rule, text)}
	case "token":
		if given && (text == "" || !value.quoted) {
			return []sourceRule{{purpose: "signature", result: engine.Unknown, reason: jsArgumentComputed}}
		}
		return phpToken(text)
	case "stream": // stream_socket_enable_crypto($stream, true, STREAM_CRYPTO_METHOD_TLS_CLIENT)
		if on, _ := phpArgument(arguments, "enable", 1); strings.EqualFold(on.text, "false") || namesVersion(value) {
			return nil // It ends TLS, or the settings for TLS show the version.
		}
	case "size":
		rule.bits = cNumber(text)
	case "mode":
		rule = rule.modeOf(text)
	case "password":
		switch strings.ToLower(text) { // PASSWORD_DEFAULT is bcrypt.
		case "password_argon2id", "argon2id":
			rule.algorithm = "Argon2id"
		case "password_argon2i", "argon2i", "argon":
			rule.algorithm = "Argon2i"
		case "password_default", "password_bcrypt", "bcrypt", "2y", "1", "null":
		default:
			return []sourceRule{chosen(rule.purpose)}
		}
	case "encrypter":
		if !given && !named {
			value = sourceArgument{text: "aes-128-cbc", quoted: true, plain: true}
		}
		value.plain = value.plain && value.quoted
		return cCall{read: "cipher"}.rules("", []sourceArgument{value})
	case "scheme", "context", "secure", "mhash", "mcrypt", "decode", "otp", "named", "keccak", "xml":
		return s.phpWholeRules(known, arguments, value, given)
	default: // hash and cipher
		value.plain = value.plain && value.quoted // $name, and a constant of the project
		return known.rules("", append(make([]sourceArgument, known.place), value))
	}
	return []sourceRule{rule}
}

// phpDerived says that hash_pbkdf2 and openssl_pbkdf2 derive a key, and do not
// only make a hash. An old hash stays what the finding is about.
func phpDerived(name string, rules []sourceRule) []sourceRule {
	if !strings.HasSuffix(name, "_pbkdf2") || len(rules) != 1 || !rules[0].listed() {
		return rules
	}
	return []sourceRule{listed("PBKDF2", "key_derivation")}
}

// phpCurve adds the curve from a name such as 'nistp256' or 'Ed25519'.
func phpCurve(rule sourceRule, name string) sourceRule {
	switch name = strings.ToLower(name); name {
	case "ed25519":
		return cEdKey
	case "ed448":
		return cEd448Key
	case "nistp256", "nistp384", "nistp521":
		name = "p-" + name[len("nistp"):]
	}
	return rule.curved(name)
}

// phpToken reads the method of a JSON Web Token. A MAC such as HS256 is fine.
func phpToken(name string) []sourceRule {
	switch name {
	case "RS256", "RS384", "RS512":
		return []sourceRule{cRSASigns.padded(paddingPKCS1)}
	case "ES256", "ES384":
		return []sourceRule{cCurveSigns.curved("p-" + name[2:])}
	case "ES256K":
		return []sourceRule{cCurveSigns.curved("secp256k1")}
	case "EdDSA":
		return []sourceRule{cEdSigns}
	case "HS256", "HS384", "HS512":
		return []sourceRule{listed("HMAC-SHA-"+name[2:], "mac")}
	}
	return nil
}

// phpKey reads the options of openssl_pkey_new. Without a kind, PHP makes a
// key for RSA.
func (s *boundSource) phpKey(value sourceArgument, given bool) []sourceRule {
	if !given {
		return []sourceRule{cRSAKey}
	}
	options, listed := s.phpOptions(value.start)
	if !listed {
		return []sourceRule{{purpose: "key_generation", result: engine.Unknown, reason: jsArgumentComputed}}
	}
	for _, kind := range []string{"rsa", "dsa", "ed25519", "ed448", "x25519", "x448"} {
		if _, numbers := options[kind]; numbers {
			return cKey(kind, engine.KeyLoading) // The numbers of a key that exists.
		}
	}
	kind, chosen := options["private_key_type"]
	if _, open := options[phpOpen]; open && !chosen {
		return []sourceRule{{purpose: "key_generation", result: engine.Unknown, reason: jsArgumentComputed}}
	}
	for _, other := range []string{"dh", "ec"} {
		if _, numbers := options[other]; numbers && !chosen {
			kind, chosen = other, true
		}
	}
	kind = strings.TrimPrefix(kind, "OPENSSL_KEYTYPE_")
	if !chosen {
		kind = "RSA"
	}
	rules := cKey(kind, "key_generation")
	if len(rules) == 0 || strings.HasPrefix(kind, "$") {
		return []sourceRule{{purpose: "key_generation", result: engine.Unknown, reason: jsArgumentComputed}}
	}
	switch strings.ToUpper(kind) {
	case "EC":
		rules[0] = rules[0].curved(options["curve_name"])
	case "RSA", "DSA", "DH":
		rules[0].bits = cNumber(options["private_key_bits"])
	}
	return rules
}

// phpOpen stands for entries of an array that the source does not name.
const phpOpen = "..."

// phpOptions reads an array in the source, as in ['private_key_bits' => 2048].
// A value that is not plain is empty. It gives false for anything else.
func (s *boundSource) phpOptions(position int) (map[string]string, bool) {
	c := s.lookahead(position)
	defer func() { s.read += uint(argumentBytes - c.left) }()
	if first := c.next(); first.kind == wordToken && strings.EqualFold(c.word(first), "array") {
		if !c.accept('(') {
			return nil, false
		}
	} else if first.kind != '[' {
		return nil, false
	}
	options := map[string]string{}
	for c.peek().kind != 0 && c.peek().kind != ']' && c.peek().kind != ')' {
		key, quoted := c.literal(c.next())
		if quoted && c.accept('=') && c.accept('>') {
			c.accept('.') // \OPENSSL_KEYTYPE_EC
			token, text := c.peek(), ""
			switch token.kind {
			case wordToken:
				text = c.word(c.next())
			case stringToken:
				text, _ = c.literal(c.next())
			}
			if ending := c.peek().kind; ending != ',' && ending != ']' && ending != ')' {
				text = ""
			}
			options[strings.ToLower(key)] = text
		} else {
			options[phpOpen] = "" // ...$more or $name => $value
		}
		for nested := 0; c.peek().kind != 0; {
			kind := c.peek().kind
			if nested == 0 && (kind == ',' || kind == ']' || kind == ')') {
				break
			}
			switch kind {
			case '(', '[', '{':
				nested++
			case ')', ']', '}':
				nested--
			}
			c.next()
		}
		if !c.accept(',') {
			break
		}
	}
	return options, true
}
