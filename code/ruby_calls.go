// SPDX-License-Identifier: Apache-2.0

package code

import (
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

// The calls of Ruby that this version knows. Names of a library are written
// with dots inside, so OpenSSL::PKey::RSA is OpenSSL.PKey.RSA. The names are
// those of the libraries' own documentation, 28 December 2026.

// rubyParts are in each file that can have a finding.
var rubyParts = byteParts("OpenSSL PKey SSLContext Digest JWT JWE RbNaCl BCrypt SCrypt Argon2 Ed25519 X25519 SSH SFTP SCP Fernet ECDSA Lockbox Sigv4 " +
	"Message message_verifier KeyGenerator has_secure_password has_encrypted attr_encrypted encrypts ssl tls ciphers _version SSLVersion SSLCiphers " +
	"WebPush Webpush HexaPDF signed_id find_signed cookies" + rubyWholeParts)

func byteParts(names string) (parts [][]byte) {
	for _, name := range strings.Fields(names) {
		parts = append(parts, []byte(name))
	}
	return parts
}

// rubyInside are the names that include makes known without the first part.
var rubyInside = wordSet("OpenSSL.PKey OpenSSL.Digest OpenSSL.HMAC OpenSSL.Cipher OpenSSL.KDF OpenSSL.PKCS5 OpenSSL.PKCS7 OpenSSL.PKCS12 OpenSSL.X509 OpenSSL.SSL " +
	"OpenSSL.PKey.RSA OpenSSL.PKey.EC OpenSSL.PKey.DSA OpenSSL.PKey.DH OpenSSL.SSL.SSLContext OpenSSL.X509.Certificate BCrypt.Password")

var rubyIncluded = func() map[string]bool {
	libraries := map[string]bool{}
	for name := range rubyInside {
		libraries[name[:strings.LastIndexByte(name, '.')]] = true
	}
	return libraries
}()

// A rubyCall is a call that always shows the same, and what it gives.
type rubyCall struct {
	rule  sourceRule
	class string
}

var rubyCalls = func() map[string]rubyCall {
	calls := map[string]rubyCall{}
	add := func(classes, methods string, rule sourceRule, class string) {
		for _, name := range strings.Fields(classes) {
			for _, method := range strings.Fields(methods) {
				calls[name+"."+method] = rubyCall{rule, class}
			}
		}
	}
	derives := func(name string) sourceRule { return listed(name, "key_derivation") }

	add("OpenSSL.X509.Certificate OpenSSL.X509.Request", "new", byKey(engine.KeyLoading), "certificate")
	add("OpenSSL.X509.CRL", "new", readsRevoked, "certificate")
	add("OpenSSL.X509.Certificate", "load load_file", byKey(engine.KeyLoading), "certificate")
	add("OpenSSL.PKCS12", "new", byKey(engine.KeyLoading), "bundle")
	add("OpenSSL.PKCS7", "sign", byKey("signature"), "")
	add("OpenSSL.PKCS7", "encrypt", byKey("unknown"), "")
	add("OpenSSL.PKCS7", "new read_smime", sourceRule{}, "message")
	add("OpenSSL.SSL.SSLContext", "new", connectsTLS, "context")
	add("OpenSSL.PKCS5", "pbkdf2_hmac_sha1", atRisk("SHA-1", "", "key_derivation", jsLegacyHash), "")
	add("OpenSSL.KDF", "scrypt", derives("scrypt"), "")

	add("BCrypt.Password", "create new", derives("bcrypt"), "")
	add("BCrypt.Engine", "hash_secret generate_salt", derives("bcrypt"), "")
	add("SCrypt.Password", "create new", derives("scrypt"), "")
	add("SCrypt.Engine", "hash_secret scrypt", derives("scrypt"), "")
	add("Argon2.Password", "new create verify_password", derives("Argon2"), "argon2")
	add("Lockbox", "new", listed("AES", "encryption").in("gcm").sizedAs(256), "")
	add("Lockbox", "attribute_key", derives("HKDF"), "")
	add("Aws.Sigv4.Signer", "new", listed("HMAC-SHA-256", "mac"), "")
	add("Fernet", "generate verifier", listed("AES", "encryption").in("cbc").sizedAs(128), "") // It has an HMAC too, see known.
	add("Digest.UUID", "uuid_v3", hashRule("MD5"), "")
	add("Digest.UUID", "uuid_v5", hashRule("SHA-1"), "")
	add("Net.SSH Net.SFTP Net.SCP", "start", listed("SSH", "key_establishment"), "")
	add("Net.SCP", "upload! download!", listed("SSH", "key_establishment"), "")
	add("OpenSSL.SSL.SSLServer", "new", connectsTLS, "")
	add("OpenSSL.SSL.SSLSocket", "new open", connectsTLS, "store")
	add("ActiveSupport.MessageVerifier", "new", listed("HMAC", "mac"), "")
	add("ActiveSupport.KeyGenerator", "new", derives("PBKDF2"), "")

	// Messages for browsers, in the gem web-push and the older webpush. Its keys
	// are for the curve P-256 alone.
	add("WebPush Webpush", "generate_key", cCurveKey.curved("p-256"), "")
	add("WebPush.VapidKey Webpush.VapidKey", "new", cCurveKey.curved("p-256"), "")
	add("WebPush.VapidKey Webpush.VapidKey", "from_keys from_pem", cCurveSigns.curved("p-256").loading(), "")
	add("HexaPDF.Document", "new open", sourceRule{}, "pdf")

	// The gems ed25519 and x25519.
	add("Ed25519.SigningKey", "generate", cEdKey, "key")
	add("Ed25519.SigningKey", "new from_keypair", cEdSigns.loading(), "key")
	add("Ed25519.VerifyKey", "new", cEdSigns.loading(), "key")
	add("X25519.Scalar", "generate", cX25519Key, "key")
	add("X25519.Scalar", "new", cX25519Agrees.forUse(engine.KeyLoading), "key")
	add("X25519.MontgomeryU", "new", cX25519Agrees.forUse(engine.KeyLoading), "key")
	add("X25519", "diffie_hellman calculate_public_key", cX25519Agrees, "")

	// RbNaCl, which has libsodium inside.
	nacl := func(classes, methods string, rule sourceRule, class string) {
		for _, name := range strings.Fields(classes) {
			add("RbNaCl."+name, methods, rule, class)
		}
	}
	box := listed("XSalsa20-Poly1305", "encryption")
	nacl("SecretBox SecretBoxes.XSalsa20Poly1305", "new", box, "")
	nacl("SimpleBox", "from_secret_key", box, "")
	nacl("SimpleBox", "from_keypair", cX25519Agrees, "")
	nacl("Box Boxes.Curve25519XSalsa20Poly1305", "new", cX25519Agrees, "")
	nacl("Boxes.Sealed", "new from_public_key from_private_key", cX25519Agrees, "")
	private, public := "PrivateKey Boxes.Curve25519XSalsa20Poly1305.PrivateKey", "PublicKey Boxes.Curve25519XSalsa20Poly1305.PublicKey"
	nacl(private, "generate", cX25519Key, "key")
	nacl(private+" "+public, "new", cX25519Agrees.forUse(engine.KeyLoading), "key")
	nacl("SigningKey Signatures.Ed25519.SigningKey", "generate", cEdKey, "key")
	nacl("SigningKey Signatures.Ed25519.SigningKey VerifyKey Signatures.Ed25519.VerifyKey", "new", cEdSigns.loading(), "key")
	nacl("AEAD.ChaCha20Poly1305IETF AEAD.ChaCha20Poly1305Legacy", "new", listed("ChaCha20-Poly1305", "encryption"), "")
	nacl("AEAD.XChaCha20Poly1305IETF", "new", listed("XChaCha20-Poly1305", "encryption"), "")
	for name, algorithm := range map[string]string{"SHA256": "SHA-256", "SHA512": "SHA-512", "SHA512256": "SHA-512"} {
		nacl("HMAC."+name, "new auth verify", listed("HMAC-"+algorithm, "mac"), "")
	}
	nacl("Hash", "sha256", listed("SHA-256", "hash"), "")
	nacl("Hash", "sha512", listed("SHA-512", "hash"), "")
	nacl("Hash", "blake2b", listed("BLAKE2b", "hash"), "")
	nacl("Hash.Blake2b", "digest new", listed("BLAKE2b", "hash"), "")
	nacl("PasswordHash", "scrypt", derives("scrypt"), "")
	nacl("PasswordHash", "argon2 argon2i argon2id argon2_str argon2_valid?", derives("Argon2"), "")
	nacl("GroupElement GroupElements.Curve25519", "new base", cX25519Agrees, "key")
	nacl("OneTimeAuth OneTimeAuths.Poly1305", "new auth verify", listed("Poly1305", "mac"), "")
	addRubyWhole(add)
	return calls
}()

// Calls that belong to nothing, as in class User; has_secure_password.
var rubyAlone = map[string]sourceRule{
	"has_secure_password": listed("bcrypt", "key_derivation"),
	"has_encrypted":       listed("AES", "encryption").in("gcm").sizedAs(256), // Lockbox.
	"attr_encrypted":      listed("AES", "encryption").in("gcm").sizedAs(256),
	"encrypts":            listed("AES", "encryption").in("gcm").sizedAs(256), // Active Record.
}

// rubyKeeps are methods that leave a text, or a value, as it is.
var rubyKeeps = wordSet("freeze to_s to_sym to_str dup clone strip chomp itself presence to_a to_h compact uniq flatten with_indifferent_access symbolize_keys " +
	"deep_dup stringify_keys")

// rubyChecks are methods that only look which class something is.
var rubyChecks = wordSet("is_a? kind_of? instance_of? eql? equal? instance_of be_a be_an be_kind_of be_an_instance_of be_instance_of expect allow describe eq be " +
	"raise_error include? respond_to? assert_kind_of assert_instance_of")

// rubyWaits are calls that keep their block, which can run at any time.
var rubyWaits = wordSet("lambda proc define_method at_exit")

// rubySettings are the names of settings for TLS: in OpenSSL::SSL::SSLContext,
// Net::HTTP, Faraday, HTTParty, Excon, RestClient, Savon, Puma and others.
var rubySettings = tlsPlaces(map[tlsPlace]string{
	lowestVersion:  "min_version ssl_min_version sslversion tls_min_version",
	highestVersion: "max_version ssl_max_version tls_max_version",
	versionList:    "ssl_version tls_version tls_protocol SSLVersion",
	groupList:      "ecdh_curves groups",
	cipherList:     "ciphers ssl_ciphers ssl_cipher_list ssl_cipher_filter ciphersuites SSLCiphers",
	optionList:     "options ssl_options",
})

// rubyTLS are the settings that need no other word to be about TLS. The others
// can be about something else when they stand alone.
var rubyTLS = wordSet("ssl_version ssl_min_version ssl_max_version ciphers ssl_ciphers")

// alone is a class that is used as a value, as in
// hash_digest_class = OpenSSL::Digest::SHA256.
func (r *rubyReader) alone(value chainValue) {
	if rule, known := rubyHash(value.text); known && r.at > 1 && !r.peek().sign("<") {
		r.add(value.start, rule)
	}
}

// rubyHash reads a class such as OpenSSL::Digest::SHA256 or Digest::MD5.
func rubyHash(path string) (sourceRule, bool) {
	name, found := strings.CutPrefix(path, "OpenSSL.Digest.")
	if !found {
		if name, found = strings.CutPrefix(path, "Digest."); !found {
			return sourceRule{}, false
		}
	}
	switch name {
	case "SHA2":
		return listed("SHA-256", "hash"), true
	case "Digest", "Instance", "Base", "Class":
		return sourceRule{}, false
	case "SHA3":
		return listed("SHA3-512", "hash"), true
	case "RMD160":
		name = "RIPEMD160"
	}
	rule, _, known := hashOf(name)
	return rule, known
}

// digestOf reads the hash that a value stands for: a class, an object or its
// name.
func digestOf(value chainValue) (name string, known bool) {
	switch {
	case value.class == "digest":
		return value.rule.algorithm, true
	case value.sort == pathValue:
		rule, found := rubyHash(value.text)
		return rule.algorithm, found
	case value.sort == textValue:
		rule, _, found := hashOf(value.text)
		return rule.algorithm, found
	}
	return "", false
}

// without takes out the finding of a hash that is only a part of this call, as
// in OpenSSL::HMAC.digest(OpenSSL::Digest.new("sha1"), key, data).
func (r *rubyReader) without(value chainValue) {
	if value.variable == nil && (value.class == "digest" || value.sort == pathValue) {
		rule := value.rule
		if value.sort == pathValue {
			rule, _ = rubyHash(value.text)
		}
		r.remove(value.start, rule)
	}
}

// mac shows a MAC with the hash of a value.
func (r *rubyReader) mac(value chainValue, start int) {
	r.without(value)
	name, known := digestOf(value)
	rule := listed("HMAC", "mac")
	if known {
		rule, _ = macOf(name)
	}
	r.add(start, rule)
}

// derives shows a key derivation. An old hash is what counts in it.
func (r *rubyReader) derives(name string, value chainValue, start int) {
	r.without(value)
	if hash, known := digestOf(value); known && oldHash(hash) != "" {
		r.add(start, atRisk(hash, "", "key_derivation", jsLegacyHash))
		return
	}
	r.add(start, listed(name, "key_derivation"))
}

// shows adds a finding, with a doubt when the file has a class of that name and
// does not say with :: that it means the one outside.
func (r *rubyReader) shows(path string, start int, rule sourceRule) {
	if first, _, _ := strings.Cut(path, "."); r.defined[first] && first != "OpenSSL" && first != "Digest" && !strings.HasSuffix(r.source[:start], "::") {
		rule = rule.doubted()
	}
	r.add(start, rule)
}

// call is value.name(list).
func (r *rubyReader) call(on chainValue, name string, list []chainArgument, start int) chainValue {
	if rubyChecks[name] {
		for _, one := range list {
			r.without(one.value)
		}
	}
	r.lends(name, list)
	r.sends(name, list)
	switch name {
	case "tap":
		r.yields, r.taps = on, true
		return on
	case "then", "yield_self":
		r.yields = on
		return chainValue{}
	case "class_eval", "class_exec", "module_eval", "module_exec":
		if on.sort == pathValue {
			r.opens = r.classFrom(r.class, on)
			return on
		}
	}
	switch on.sort {
	case pathValue:
		if name == "new" {
			r.passes(r.classFrom(r.class, on)+"#initialize", list)
		} else {
			r.passes(r.classFrom(r.class, on)+"#"+name, list)
		}
		if known := r.methodOf(r.classFrom(r.class, on), name); known != nil && !(rubyMakers[on.text] && name == "new") {
			return known.gives(on.start)
		}
		if on.text == "ENV" && name == "fetch" && len(list) == 2 { // ENV.fetch("BITS", "1024")
			return r.either(chainValue{start: on.start}, list[1].value)
		}
		return r.classCall(on.text, name, list, on.start)
	case objectValue:
		return r.objectCall(on, name, list, start)
	case textValue, numberValue:
		switch {
		case name == "to_i":
			return asNumber(on)
		case rubyChangesIt(name): // alg.sub!("RS", "ES")
			if on.variable != nil {
				r.change(on.variable, chainValue{})
			}
		case rubyKeeps[name]:
			return on
		case on.sort == textValue && name == "upcase":
			on.text = strings.ToUpper(on.text)
			return on
		case on.sort == textValue && name == "downcase":
			on.text = strings.ToLower(on.text)
			return on
		}
		return chainValue{start: start}
	case listValue:
		if value, known := r.listCall(on, name, list, start); known || !hasPair(on, otherPairs) {
			return value
		}
		on = chainValue{start: on.start}
	case unknownValue:
		if on.text == "self" && on.class == "" {
			return r.ownCall(name, list, start)
		}
		if rubyChangesIt(name) && !strings.Contains(name, "merge") && !strings.Contains(name, "defaults") && name != "update" {
			if on.variable != nil {
				r.change(on.variable, chainValue{text: on.variable.value.text}) // Also when it is not known now, so that each time notes the same.
			} else {
				r.changesPart(on)
			}
		}
	}
	return r.anyCall(on, name, list, start)
}

// asNumber is a value that is made a number.
func asNumber(value chainValue) chainValue {
	if value.sides != nil {
		sides := make([]chainValue, len(value.sides))
		for i, one := range value.sides {
			sides[i] = asNumber(one)
		}
		value.sides = nil
		value = asNumber(value)
		value.sides = sides
		return value
	}
	if value.sort != numberValue && (value.sort != textValue || keySize(value.text) == 0) {
		value.text = ""
	}
	return chainValue{sort: numberValue, text: value.text, start: value.start}
}

// rubyChangesIt says if a method changes the list or the text that it belongs to.
func rubyChangesIt(name string) bool {
	return rubyListChanges[name] || strings.HasSuffix(name, "!") && !rubyKeeps[strings.TrimSuffix(name, "!")] && !strings.HasSuffix(name, "_keys!")
}

// Methods of a list that change it.
var rubyListChanges = wordSet("delete delete_at delete_if reject! select! filter! keep_if clear replace concat unshift prepend insert pop shift map! collect! " +
	"transform_keys! fill append push update store")

// listCall is a call on a list, or on a list of pairs.
func (r *rubyReader) listCall(on chainValue, name string, list []chainArgument, start int) (chainValue, bool) {
	made, known := chainValue{start: start}, true
	switch name {
	case "fetch", "dig":
		if len(list) == 0 || name == "dig" && len(list) != 1 {
			return made, true
		}
		key := list[0].value
		made = r.valueAt(on, key)
		if next := r.peek(); len(list) == 1 && name == "fetch" && !hasPair(on, key.last()) && !next.breaks && next.pair != 0 && (next.sign("{") || next.text == "do") {
			made = r.either(made, chainValue{}) // fetch(kind) { 1024 }
		}
		if len(list) > 1 && !hasPair(on, key.last()) {
			switch {
			case reaches(on, key):
			case key.last() == "" || key.sort == unknownValue: // It can be there or not.
				made = r.either(made, list[1].value)
			case made.sort == unknownValue && (hasPair(on, otherPairs) || hasPair(on, otherItems)):
				made = r.either(chainValue{}, list[1].value)
			case made.sort == unknownValue:
				made = list[1].value
			}
		}
		made.start = start
		return made, true
	case "to_h":
		if next := r.peek(); next.sign("{") || next.kind == wordChain && next.text == "do" && next.pair != 0 {
			return listOf(start, []chainArgument{{name: otherPairs}}), true
		}
		return r.pairsIn(on, start), true
	case "max", "min", "sum":
		if len(list) == 0 && slices.ContainsFunc(on.items, func(one chainArgument) bool { return one.value.sort == numberValue }) {
			made.sort = numberValue
		}
		return made, true
	case "first", "last", "sample", "each", "each_value", "map", "flat_map", "find", "detect":
		if made = r.eachOf(on); strings.HasPrefix(name, "each") || name == "map" || name == "flat_map" {
			if r.yields = made; on.variable != nil {
				r.yields.partOf = on.variable
			}
			made = chainValue{}
		} else if len(on.items) != 0 && len(list) == 0 && name == "first" && on.items[0].name == "" {
			made = on.items[0].value
		} else if len(on.items) != 0 && len(list) == 0 && name == "last" && on.items[len(on.items)-1].name == "" {
			made = on.items[len(on.items)-1].value
		} else if len(list) != 0 {
			made = chainValue{}
		}
		made.start = start
		return made, true
	case "join":
		return joinedText(on, list, on.start), true
	case "merge", "deep_merge", "merge!", "deep_merge!", "update":
		made = r.with(on, pairsOf(list)...)
	case "store":
		made = chainValue{start: start}
		if len(list) == 2 && list[0].value.last() != "" {
			made = r.with(on, chainArgument{name: list[0].value.last(), value: list[1].value})
		}
	case "reverse_merge", "with_defaults", "reverse_merge!", "with_defaults!":
		made = r.with(listOf(start, nil), append(pairsOf(list), on.items...)...)
	case "push", "append":
		pushed := make([]chainArgument, 0, len(list))
		for _, one := range list {
			pushed = append(pushed, chainArgument{value: one.value})
		}
		made = r.with(on, pushed...)
	default:
		if rubyKeeps[name] {
			if name != "freeze" && name != "itself" && name != "presence" {
				on.variable = nil // Another list with the same values.
			}
			return on, true
		}
		known = false
	}
	switch {
	case !rubyChangesIt(name):
	case on.variable != nil:
		r.change(on.variable, made)
	default:
		r.changesPart(on)
	}
	return made, known
}

// pairsIn makes a list of pairs, as in [[:algorithm, "RS256"]].to_h.
func (r *rubyReader) pairsIn(on chainValue, start int) chainValue {
	made := listOf(start, nil)
	for _, one := range on.items {
		switch pair := one.value.items; {
		case one.name == otherItems:
			made = r.with(made, chainArgument{name: otherPairs})
		case one.name != "":
			made = r.with(made, one)
		case one.value.sort == listValue && len(pair) == 2 && pair[0].name == "" && pair[1].name == "" && pair[0].value.last() != "" && pair[0].value.sort != unknownValue:
			made = r.with(made, chainArgument{name: pair[0].value.last(), value: pair[1].value})
		default:
			made = r.with(made, chainArgument{name: otherPairs})
		}
	}
	return made
}

// joinedText is the text of the values in a list, as in %w[a b].join(":").
func joinedText(on chainValue, list []chainArgument, start int) chainValue {
	between := ""
	if len(list) != 0 {
		if between = list[0].value.text; list[0].value.sort != textValue {
			return chainValue{start: start}
		}
	}
	var text strings.Builder
	for i, one := range on.items {
		if one.name != "" || one.value.sort != textValue && one.value.sort != numberValue || one.value.text == "" || text.Len() > 1<<14 {
			return chainValue{start: start}
		}
		if i != 0 {
			text.WriteString(between)
		}
		text.WriteString(one.value.text)
	}
	return chainValue{sort: textValue, text: text.String(), start: start}
}

// pairsOf are the pairs that a call gets, also those in a list. Pairs that the
// file does not show can have any name.
func pairsOf(list []chainArgument) (pairs []chainArgument) {
	for _, one := range list {
		switch {
		case one.name == otherItems:
			pairs = append(pairs, chainArgument{name: otherPairs})
		case one.name != "":
			pairs = append(pairs, one)
		case one.value.sort == listValue:
			pairs = append(pairs, one.value.items...)
		default:
			pairs = append(pairs, chainArgument{name: otherPairs})
		}
	}
	return pairs
}

// anyCall is a call on something that this file does not explain.
func (r *rubyReader) anyCall(on chainValue, name string, list []chainArgument, start int) chainValue {
	r.rails(on.text, name, list, start)
	switch name {
	case "to_i":
		if on.sides != nil {
			return asNumber(on)
		}
		return chainValue{sort: numberValue, start: start}
	case "to_s", "to_sym", "to_str", "freeze", "strip", "dup", "presence":
		return on
	case "fetch", "dig": // options.fetch(:bits, 2048)
		if len(list) != 0 {
			key := chainValue{text: list[0].value.last(), start: start}
			if len(list) == 2 && name == "fetch" {
				key = r.either(key, list[1].value)
			}
			return key
		}
	case "merge", "deep_merge", "merge!", "deep_merge!", "update", "reverse_merge", "with_defaults", "reverse_merge!":
		pairs := pairsOf(list)
		if len(pairs) == 0 || !slices.ContainsFunc(pairs, func(one chainArgument) bool { return one.name != otherPairs && one.name != "" }) {
			break
		}
		made := listOf(start, []chainArgument{{name: otherPairs}})
		if strings.HasPrefix(name, "reverse") || name == "with_defaults" {
			for i := range pairs { // Only when the others do not have them.
				pairs[i].value = chainValue{}
			}
		}
		if made = r.with(made, pairs...); !strings.HasSuffix(name, "!") && name != "update" {
			return made
		}
		if on.variable != nil {
			r.change(on.variable, made)
		} else {
			r.changesPart(on)
		}
		return made
	case "message_verifier": // Rails.application.message_verifier(:name)
		if rule, _ := macOf("SHA1"); on.text == "application" && len(list) != 0 {
			r.add(start, rule)
		}
	case "pkcs5_keyivgen":
		r.keyFromPassword(list, start)
	case "sign_pss", "verify_pss":
		r.add(start, cRSASigns.padded(paddingPSS))
	case "public_encrypt", "private_decrypt":
		r.add(start, rubyPadded(cRSAEncrypts, list))
	case "private_encrypt", "public_decrypt":
		r.add(start, rubyPadded(cRSA, list))
	case "dsa_sign_asn1", "dsa_verify_asn1":
		r.add(start, cCurveSigns)
	case "dh_compute_key":
		r.add(start, cCurveAgrees)
	case "sign", "verify":
		if names := (chainValue{items: list}); name == "sign" && hasPair(names, "certificate") && hasPair(names, "key") {
			r.signsPDF(list, start)
			break
		}
		if len(list) < 2 {
			break
		}
		if _, known := digestOf(list[0].value); known { // key.sign(digest, data)
			r.add(start, cKeySigns)
			r.signsWith(list[0].value, start)
		} else if _, known = digestOf(list[1].value); known && isKey(list[0].value) { // certificate.sign(key, digest)
			r.objectCall(chainValue{class: "certificate"}, name, list, start)
		}
	}
	if name == "self" {
		name = ""
	}
	return chainValue{text: name, start: start}
}

// isKey says if a value is a key, or has the name of one.
func isKey(value chainValue) bool {
	return value.class == "key" || value.sort == unknownValue && hasWord(value.text, "key", "rsa", "ecdsa")
}

// signsWith shows the hash of a signature when it is an old one and only its
// name says it. An object has a finding of its own.
func (r *rubyReader) signsWith(digest chainValue, start int) {
	if name, known := digestOf(digest); known && digest.sort == textValue && oldHash(name) != "" {
		r.add(start, atRisk(name, "", "signature", jsLegacyHash))
	}
}

// keyFromPassword is cipher.pkcs5_keyivgen(password, salt, 2048, "md5"), where
// MD5 is used when nothing is said.
func (r *rubyReader) keyFromPassword(list []chainArgument, start int) {
	digest, given := argumentAt(list, 3)
	if !given {
		digest = chainValue{sort: textValue, text: "MD5"}
	}
	r.without(digest)
	if name, known := digestOf(digest); known && oldHash(name) != "" {
		r.add(start, atRisk(name, "", "key_derivation", jsLegacyHash))
	}
}

// methodOf finds a method of a class, or one of those that the class comes from.
func (r *rubyReader) methodOf(class, name string) *chainVariable {
	known := r.methods[class+"#"+name]
	if known == nil {
		for _, base := range r.from(class) {
			if known = r.methods[base+"#"+name]; known != nil {
				break
			}
		}
	}
	if known != nil {
		r.stand(known.value.sides)
	}
	return known
}

// ownCall is a call of a method without anything before it.
func (r *rubyReader) ownCall(name string, list []chainArgument, start int) chainValue {
	if r.written[name] {
		r.callsOwn() // It can set a property.
	}
	r.lends(name, list)
	r.sends(name, list)
	r.passes(r.class+"#"+name, list)
	if known := r.methodOf(r.class, name); known != nil {
		return known.gives(start)
	}
	if rubyChecks[name] {
		for _, one := range list {
			r.without(one.value)
		}
	}
	r.waits = rubyWaits[name]
	r.rails("", name, list, start)
	switch name {
	case "raise", "fail", "exit", "abort", "throw": // Nothing comes after it.
		return chainValue{sort: nilValue, start: start}
	case "attr_reader", "attr_accessor", "attr_writer":
		r.accessors(name, list)
	case "define_method", "alias_method":
		if len(list) > 1 && name == "alias_method" {
			r.renames(list[0].value.last(), list[1].value.last())
		} else if len(list) != 0 {
			r.renames(list[0].value.last(), "")
		}
	case "yield", "instance_eval", "instance_exec":
		if name != "yield" || slices.ContainsFunc(list, func(one chainArgument) bool { return one.value.text == "self" && one.value.sort == unknownValue }) {
			r.callsOwn() // The block can set the properties that others can set.
			r.keep(r.collected.outer, "yield "+r.class, chainValue{})
		}
	case "include", "extend", "prepend":
		for _, one := range list {
			if one.value.sort == pathValue && r.class != "" && r.method == "" {
				base := r.classFrom(r.class, one.value)
				if r.comesFrom(r.class, base); name == "prepend" { // Its methods come before those of the class.
					r.comesFrom(base, r.class)
				}
			}
			if one.value.sort == pathValue && rubyIncluded[one.value.text] && !slices.Contains(r.included, one.value.text) {
				r.included = append(r.included, one.value.text)
			}
		}
	case "lambda", "proc", "private", "public", "protected", "module_function", "private_class_method":
	default:
		if rule, known := rubyAlone[name]; known && (name == "has_secure_password" || len(list) != 0 && list[0].value.symbol) {
			if turned, given := argumentAt(list, -1, "if"); given && turned.text == "false" {
				break // It is turned off.
			}
			if method, given := argumentAt(list, -1, "algorithm"); given && name == "has_encrypted" {
				rule = lockboxMethod(method, rule)
			} else if given && name == "attr_encrypted" {
				rule = chosen("encryption")
				if rules := cipherShown(method.last()); len(rules) == 1 {
					rule = rules[0]
				}
			}
			r.add(start, rule)
			break
		}
		if place := rubySettings[name]; rubyTLS[name] && len(list) != 0 { // HTTParty has ssl_version :TLSv1_2
			r.setting(place, name, "", chainValue{sort: listValue, items: list}, false)
		}
	}
	return chainValue{text: name, start: start}
}

// rubySends are methods that call another one by its name.
var rubySends = wordSet("send __send__ public_send method try")

// sends is for send(:name), which can set a property as name can.
func (r *rubyReader) sends(name string, list []chainArgument) {
	if rubySends[name] && len(list) != 0 && (list[0].value.sort != textValue || r.written[list[0].value.text]) {
		r.callsOwn()
	}
}

// accessors is attr_reader :key, which gives a property a method.
func (r *rubyReader) accessors(kind string, list []chainArgument) {
	for _, one := range list {
		name := one.value.last()
		if name == "" || one.value.sort != textValue {
			continue
		}
		field := r.class + "@" + name
		if known := r.fields[field]; known != nil && kind != "attr_writer" {
			r.keep(r.collected.methods, r.class+"#"+name, known.value)
		}
		for _, name := range []string{"=" + name, "yield " + r.class} {
			if set := r.outer[name]; set != nil && kind != "attr_reader" {
				r.keep(r.collected.fields, field, set.value)
			}
		}
	}
}

// lockboxMethod is the method of the gem lockbox for a name such as :hybrid.
func lockboxMethod(name chainValue, usual sourceRule) sourceRule {
	switch name.last() {
	case "aes-gcm":
		return usual
	case "xchacha20":
		return listed("XChaCha20-Poly1305", "encryption")
	case "xsalsa20":
		return listed("XSalsa20-Poly1305", "encryption")
	case "hybrid":
		return cX25519Agrees
	}
	return chosen("encryption")
}

// rubyContext says if a name is one for the settings of TLS.
func rubyContext(name string) bool { return hasWord(name, "ctx", "context", "ssl", "tls") }

// gets is value.name = other. Without a value before it, it is a variable.
func (r *rubyReader) gets(on chainValue, name string, value chainValue, adds bool, start int) {
	owner := on.last()
	if on.sort == unknownValue || on.sort == objectValue || on.sort == listValue {
		owner = on.text
	}
	switch {
	case name == "groups" && on.class != "context" && !rubyContext(owner): // As in user.groups.
	case name == "version" && (owner == "ssl" || owner == "tls"): // conn.ssl.version = :TLSv1_2
		r.setting(versionList, owner, "", value, adds)
	case name == "use_ssl":
		if value.sort != nilValue && value.text != "false" {
			r.add(start, connectsTLS)
		}
	default:
		r.setting(rubySettings[name], name, owner, value, adds)
	}
}

// pair is name: value in a call or in a list of pairs.
func (r *rubyReader) pair(one chainArgument, start int) {
	switch one.name {
	case "":
	case "use_ssl":
		if one.value.sort != nilValue && one.value.text != "false" {
			r.add(start, connectsTLS)
		}
	case "ssl", "tls": // Faraday.new(ssl: { version: :TLSv1_2 })
		for _, inner := range one.value.items {
			if inner.name == "version" {
				r.setting(versionList, one.name, "", inner.value, false)
			}
		}
	case "enable_starttls_auto", "enable_starttls": // The settings for mail in Rails.
		if one.value.sort == boolValue && one.value.text == "true" {
			r.add(start, connectsTLS)
		}
	case "hmac", "kex", "host_key", "encryption": // Net::SSH.start(host, user, kex: [...])
	default:
		r.setting(rubySettings[one.name], one.name, "", one.value, false)
	}
}

// rubyMakers are the classes whose objects are classes.
var rubyMakers = wordSet("Class Module Struct Data")

// makes is for Class.new(Other), whose block has the methods of the new class.
func (r *rubyReader) makes(path string, list []chainArgument, start int) chainValue {
	class := r.naming
	if r.naming = ""; class == "" {
		class = "class " + strconv.Itoa(start)
	}
	if _, known := r.collected.bases[class]; !known {
		r.collected.bases[class] = nil
	}
	if first, given := argumentAt(list, 0); given && path == "Class" && first.sort == pathValue {
		r.comesFrom(class, r.classFrom(r.class, first))
	}
	r.opens = class
	return chainValue{sort: pathValue, text: class, start: start}
}

// gives is what a method of the file gives to a call of it.
func (v *chainVariable) gives(start int) chainValue {
	value := v.value
	value.start, value.variable, value.partOf = start, v, nil
	return value
}

// classCall is a call on a class, such as OpenSSL::PKey::RSA.new(2048).
func (r *rubyReader) classCall(path, name string, list []chainArgument, start int) chainValue {
	if rubyMakers[path] && (name == "new" || name == "define") { // Class.new(Other) do
		return r.makes(path, list, start)
	}
	if r.ownFirst(path, start) {
		return chainValue{start: start}
	}
	first, _ := argumentAt(list, 0)
	if known, found := rubyCalls[path+"."+name]; found {
		return r.known(path, name, known, list, start)
	}
	if rule, found := rubyHash(path); found {
		return r.hash(path, name, rule, list, start)
	}
	if value, found := r.wholeCall(path, name, list, start); found {
		return value
	}
	switch path {
	case "OpenSSL.PKey.RSA", "OpenSSL.PKey.DSA", "OpenSSL.PKey.DH", "OpenSSL.PKey.EC", "OpenSSL.PKey", "OpenSSL.PKey.PKey":
		return r.keyCall(path, name, list, start)
	case "OpenSSL.PKey.EC.Group":
		if curve := first.last(); name == "new" && first.sort == textValue {
			rule := usedOn(strings.ToLower(curve))
			if curveText(curve) {
				rule.result, rule.reason = engine.Unknown, engine.NamedReason
				r.add(start, rule)
				return madeObject("group", rule, start)
			}
		}
	case "OpenSSL.Digest", "OpenSSL.Digest.Digest":
		if name == "new" || name == "()" || name == "digest" || name == "hexdigest" || name == "base64digest" {
			return r.namedHash(first, start)
		}
	case "Digest":
		if name == "()" { // Digest(:MD5)
			return r.namedHash(first, start)
		}
	case "OpenSSL":
		if name == "Digest" { // OpenSSL::Digest("SHA256")
			return r.namedHash(first, start)
		}
	case "OpenSSL.HMAC":
		digest := first
		switch name {
		case "new":
			digest, _ = argumentAt(list, 1)
		case "digest", "hexdigest", "base64digest":
		default:
			return chainValue{}
		}
		r.mac(digest, start)
	case "OpenSSL.Cipher", "OpenSSL.Cipher.Cipher":
		if name == "new" || name == "()" {
			return r.cipher(first, start)
		}
	case "OpenSSL.KDF":
		if name == "pbkdf2_hmac" || name == "hkdf" {
			digest, _ := argumentAt(list, -1, "hash")
			r.derives(map[string]string{"pbkdf2_hmac": "PBKDF2", "hkdf": "HKDF"}[name], digest, start)
		}
	case "OpenSSL.PKCS5":
		if name == "pbkdf2_hmac" {
			digest, _ := argumentAt(list, 4)
			r.derives("PBKDF2", digest, start)
		}
	case "OpenSSL.X509.Store":
		return chainValue{sort: objectValue, class: "store", start: start}
	case "ActiveSupport.MessageEncryptor":
		if name == "new" {
			cipher, given := argumentAt(list, -1, "cipher")
			if rules := cipherShown(cipher.last()); given && len(rules) == 1 {
				r.add(start, rules[0])
			} else {
				r.add(start, listed("AES", "encryption"))
			}
		}
	case "JWT", "JWT.Token", "JWT.EncodedToken", "JWT.JWK", "JSON.JWT", "JWE":
		return r.tokenCall(path, name, list, start)
	case "SSHKey":
		return r.sshKey(name, list, start)
	case "ECDSA":
		if name == "sign" || name == "valid_signature?" || name == "check_signature!" || name == "recover_public_key" {
			rule := cCurveSigns
			if curve, found := strings.CutPrefix(first.text, "ECDSA.Group."); found {
				rule = signsOn(strings.ToLower(curve))
			}
			r.shows(path, start, rule)
		}
	case "WebPush", "Webpush", "WebPush.Encryption", "Webpush.Encryption":
		_, message := argumentAt(list, -1, "message", otherPairs)
		_, signed := argumentAt(list, -1, "vapid")
		if name == "encrypt" || name == "payload_send" && message { // The key of the browser is on P-256.
			r.shows(path, start, cCurveAgrees.curved("p-256"))
			r.shows(path, start, listed("AES", "encryption").in("gcm").sizedAs(128))
		}
		if name == "payload_send" && signed {
			r.shows(path, start, cCurveSigns.curved("p-256"))
		}
	default:
		r.rails(path, name, list, start)
		if kind, found := strings.CutPrefix(path, "OpenSSL.Cipher."); found && name == "new" { // AES.new(256, :CBC) and AES256.new(:CBC)
			parts := []string{kind}
			for _, one := range list {
				if part := one.value.last(); part != "" {
					parts = append(parts, part)
				}
			}
			whole := chainValue{sort: textValue, text: strings.Join(parts, "-"), start: start}
			if whole.text == "BF" {
				whole.text = "BF-CBC"
			}
			return r.cipher(whole, start)
		}
	}
	if name == "new" || name == "()" {
		return chainValue{start: start}
	}
	return chainValue{text: name, start: start} // As in Settings.key_size.
}

// rails shows what Rails signs and encrypts for records and cookies, as in
// User.find_signed(id, purpose: :reset) and cookies.encrypted[:user]. The files
// of Active Storage have a signature whose hash is set in another place, as
// signed cookies do.
func (r *rubyReader) rails(owner, name string, list []chainArgument, start int) {
	r.wholeRails(owner, name, list, start)
	signs := listed("HMAC-SHA-256", "mac")
	if hasWord(owner, "blob", "activestorage", "attach", "avatar", "file", "document", "image", "photo", "picture", "logo", "upload", "video") {
		signs = listed("HMAC", "mac")
	}
	switch name {
	case "find_signed", "find_signed!":
		if len(list) != 0 {
			r.add(start, signs)
		}
	case "signed_id":
		if _, given := argumentAt(list, -1, "purpose", "expires_in", "expires_at"); given {
			r.add(start, signs)
		}
	case "generate", "verify", "verified":
		if owner == "signed_id_verifier" {
			r.add(start, signs)
		}
	case "encrypted", "signed":
		if len(list) != 0 || owner != "cookies" && owner != "permanent" && owner != "cookie_jar" {
			break
		}
		if name == "encrypted" {
			r.add(start, listed("AES", "encryption").in("gcm").sizedAs(256))
		} else {
			r.add(start, listed("HMAC", "mac"))
		}
	}
}

// signsPDF is document.sign(file, certificate: one, key: other) of HexaPDF.
func (r *rubyReader) signsPDF(list []chainArgument, start int) {
	if key, _ := argumentAt(list, -1, "key"); key.class == "key" && key.rule.algorithm != "" {
		r.add(start, key.rule.forUse("signature"))
		return
	}
	r.add(start, byKey("signature"))
}

// known is a call from the table. Its arguments can say more.
func (r *rubyReader) known(path, name string, known rubyCall, list []chainArgument, start int) chainValue {
	rule := known.rule
	switch path {
	case "OpenSSL.X509.Certificate", "OpenSSL.X509.Request", "OpenSSL.X509.CRL", "OpenSSL.PKCS12", "OpenSSL.Netscape.SPKI":
		if len(list) == 0 {
			rule = sourceRule{} // An empty one, to be filled.
		}
	case "OpenSSL.PKCS7":
		if key, _ := argumentAt(list, 1); name == "sign" && key.class == "key" {
			rule = key.rule.forUse("signature")
		}
	case "OpenSSL.SSL.SSLContext":
		if len(list) != 0 {
			r.setting(versionList, "SSLContext", "", chainValue{sort: listValue, items: list}, false)
		}
	case "ActiveSupport.MessageVerifier":
		if digest, given := argumentAt(optionsAt(list, 1), -1, "digest"); !given {
			rule, _ = macOf("SHA1") // What Rails takes when nothing is said.
		} else if hash, found := digestOf(digest); found {
			r.without(digest)
			rule, _ = macOf(hash)
		}
	case "ActiveSupport.KeyGenerator":
		digest, _ := argumentAt(list, -1, "hash_digest_class")
		r.derives("PBKDF2", digest, start)
		return chainValue{}
	case "Lockbox":
		if method, given := argumentAt(list, -1, "algorithm"); given {
			rule = lockboxMethod(method, rule)
		}
	case "Fernet":
		r.shows(path, start, listed("HMAC-SHA-256", "mac"))
	}
	r.shows(path, start, rule)
	if known.class == "" {
		return chainValue{start: start}
	}
	return madeObject(known.class, rule, start)
}

// hash is a call on the class of a hash.
func (r *rubyReader) hash(path, name string, rule sourceRule, list []chainArgument, start int) chainValue {
	switch name {
	case "new", "digest", "hexdigest", "base64digest", "file", "bubblebabble", "hexdigest!", "base64digest!":
	default:
		return chainValue{}
	}
	if size, given := argumentAt(list, 0); given && name == "new" && (path == "Digest.SHA2" || path == "Digest.SHA3") {
		if sized, _, known := hashOf(map[string]string{"Digest.SHA2": "SHA", "Digest.SHA3": "SHA3-"}[path] + size.last()); known && size.last() != "" {
			rule = sized
		} else {
			rule = listed(map[string]string{"Digest.SHA2": "SHA-2", "Digest.SHA3": "SHA-3"}[path], "hash")
		}
	}
	r.add(start, rule)
	if name == "new" || name == "file" {
		return madeObject("digest", rule, start)
	}
	return chainValue{start: start}
}

// namedHash is a hash whose name is a value, as in OpenSSL::Digest.new("SHA256").
func (r *rubyReader) namedHash(value chainValue, start int) chainValue {
	rule, _, known := hashOf(value.last())
	if value.class == "digest" {
		rule, known = value.rule, true
	}
	if !known {
		if rule = chosen("hash"); value.sort == textValue {
			rule = otherName("hash")
		}
		r.add(start, rule)
		return chainValue{start: start}
	}
	r.add(start, rule)
	return madeObject("digest", rule, start)
}

func (r *rubyReader) cipher(value chainValue, start int) chainValue {
	rules := cipherShown(value.last())
	if value.sort != textValue {
		rules = []sourceRule{chosen("encryption")}
	}
	for _, rule := range orOtherName(rules, "encryption") {
		r.add(start, rule)
	}
	return chainValue{sort: objectValue, class: "cipher", start: start}
}

// rubyPadded adds the padding of RSA, which is PKCS #1 v1.5 when none is given.
func rubyPadded(rule sourceRule, list []chainArgument) sourceRule {
	padding, given := argumentAt(list, 1)
	name := padding.last()
	if options, known := paddingOption(list); known {
		name, given = options, true
	}
	switch {
	case !given, name == "PKCS1_PADDING", name == "pkcs1":
		return rule.padded(paddingPKCS1)
	case name == "PKCS1_OAEP_PADDING", name == "oaep":
		return rule.padded(paddingOAEP)
	}
	return rule
}

// paddingOption reads rsa_padding_mode: "pss". It is empty when the file does not
// show which one it is.
func paddingOption(list []chainArgument) (name string, given bool) {
	for _, one := range slices.Concat(list, givenPairs(list)) {
		if one.name == "rsa_padding_mode" {
			return strings.ToLower(one.value.last()), true
		}
	}
	return "", hasPair(chainValue{items: slices.Concat(list, givenPairs(list))}, otherPairs)
}

// Names of a variable that holds the size of a key, or of one with a curve.
func sizeName(name string) bool {
	return hasWord(name, "size", "bits", "length", "strength", "modulus") && !textName(name)
}
func curveName(name string) bool { return hasWord(name, "curve", "group") && !textName(name) }

// curveText says if a text is the name of a curve. Any other text can be a key,
// and no part of it may get into a report.
func curveText(text string) bool { return curveTexts.MatchString(text) }

var curveTexts = regexp.MustCompile(`(?i)^(?:(?:sec[pt]|prime)[0-9]{3}[krv][0-9]|c2[pt]nb[0-9]{3}[vw][0-9]|brainpoolp[0-9]{3}[rt]1|wap-wsg-idm-ecid-wtls[0-9]{1,2}|oakley-ec2n-[34]|sm2|[pkb]-[0-9]{3}|p[0-9]{3}|ed25519|ed448|x25519|x448)$`)

// textName is for a name such as group_key_pem.
func textName(name string) bool { return strings.HasSuffix(strings.ToLower(name), "_pem") }

func hasWord(name string, words ...string) bool {
	name = strings.ToLower(name)
	return slices.ContainsFunc(words, func(word string) bool { return strings.Contains(name, word) })
}

// keyCall is a call on a class of OpenSSL::PKey.
func (r *rubyReader) keyCall(path, name string, list []chainArgument, start int) chainValue {
	first, given := argumentAt(list, 0)
	kind := path[strings.LastIndexByte(path, '.')+1:]
	var key sourceRule
	switch kind {
	case "RSA":
		key = cRSA
	case "DSA":
		key = cDSASigns
	case "DH":
		key = diffieHellman(0)
	case "EC":
		key = cCurveKnown
	default:
		return r.genericKey(name, first, list, start)
	}
	word := first.text
	if first.sort == pathValue {
		word = first.last()
	}
	switch name {
	case "new":
		switch {
		case !given:
			return madeObject("key", key, start) // An empty one, to be filled.
		case kind == "EC" && first.class == "group":
			key.parameter, key.bits = first.rule.parameter, first.rule.bits
			r.add(start, key)
		case kind == "EC" && first.sort == textValue:
			if !curveText(first.text) { // It is the text of a key.
				r.add(start, key.forUse(engine.KeyLoading))
				break
			}
			key = usedOn(strings.ToLower(first.text))
			r.add(start, key)
		case kind == "EC" && first.class == "key" && first.rule.algorithm != "":
			key = first.rule
		case kind == "EC" && first.sort != objectValue && curveName(word):
			r.add(start, key)
		case first.sort == numberValue || kind != "EC" && first.sort != textValue && first.sort != objectValue && sizeName(word):
			key.bits = first.number()
			r.add(start, key.forUse("key_generation"))
		default:
			r.add(start, key.forUse(engine.KeyLoading))
		}
	case "generate", "generate_key":
		if key.bits = first.number(); kind == "EC" {
			if key = cCurveKnown; first.sort == textValue && curveText(first.text) {
				key = usedOn(strings.ToLower(first.text))
			} else if first.class == "group" {
				key.parameter, key.bits = first.rule.parameter, first.rule.bits
			}
		}
		r.add(start, key.forUse("key_generation"))
	default:
		return chainValue{}
	}
	return madeObject("key", key, start)
}

// genericKey is a call on OpenSSL::PKey, where the data or a name say the kind.
func (r *rubyReader) genericKey(name string, first chainValue, list []chainArgument, start int) chainValue {
	switch name {
	case "read", "load":
		r.add(start, cKeyReads)
		return madeObject("key", cKeyReads, start)
	case "generate_key", "generate_parameters", "new_raw_private_key", "new_raw_public_key":
		if first.class == "key" { // Made with the parameters of another.
			r.add(start, first.rule.forUse("key_generation"))
			return first
		}
		purpose := "key_generation"
		if strings.HasPrefix(name, "new_raw") {
			purpose = engine.KeyLoading
		}
		rules := cKey(first.last(), "")
		if first.sort != textValue || len(rules) != 1 {
			r.add(start, anyKey[purpose])
			return madeObject("key", anyKey[purpose], start)
		}
		rule := rules[0]
		for _, one := range slices.Concat(list, givenPairs(list)) {
			switch strings.ToLower(one.name) {
			case "rsa_keygen_bits", "dsa_paramgen_bits", "dh_paramgen_prime_len":
				if rule.bits = one.value.number(); one.value.sort == textValue {
					rule.bits = keySize(one.value.text)
				}
			case "ec_paramgen_curve":
				if rule = cCurveKnown; curveText(one.value.last()) {
					rule = usedOn(strings.ToLower(one.value.last()))
				}
			}
		}
		if engine.NewMethod(rule.algorithm) {
			made := rule.making()
			if purpose == engine.KeyLoading {
				made = rule.loading()
			}
			r.add(start, made)
		} else {
			r.add(start, rule.forUse(purpose))
		}
		return madeObject("key", rule, start)
	}
	return chainValue{}
}

// givenPairs are the pairs in the lists that a call gets.
func givenPairs(list []chainArgument) (pairs []chainArgument) {
	for _, one := range list {
		if one.name == "" && one.value.sort == listValue && len(pairs) < longestValues {
			pairs = append(pairs, one.value.items...)
		}
	}
	return pairs
}

// optionsAt are the pairs that a call gets, by themselves or in the list at a
// place. What is there can have any names when the file does not show it.
func optionsAt(list []chainArgument, place int) []chainArgument {
	pairs := append(slices.Clip(list), givenPairs(list)...)
	if options, given := argumentAt(list, place); given && options.sort != listValue && options.sort != nilValue {
		pairs = append(pairs, chainArgument{name: otherPairs})
	}
	return pairs
}

// What the methods of a key do.
var rubyKeyUses = func() map[string]string {
	uses := map[string]string{}
	for purpose, names := range map[string]string{
		"signature": "sign verify sign_pss verify_pss sign_raw verify_raw verify_recover syssign sysverify dsa_sign_asn1 dsa_verify_asn1 " +
			"sign_attached verify_attached verify!",
		"unknown":           "public_encrypt private_decrypt encrypt decrypt private_encrypt public_decrypt",
		"key_establishment": "dh_compute_key compute_key derive diffie_hellman multiply encapsulate decapsulate",
		"key_generation":    "generate_key generate_key!",
	} {
		for _, name := range strings.Fields(names) {
			uses[name] = purpose
		}
	}
	return uses
}()

// objectCall is a call on something that a library made.
func (r *rubyReader) objectCall(on chainValue, name string, list []chainArgument, start int) chainValue {
	first, _ := argumentAt(list, 0)
	if rule, known := rubySteps[on.class+"."+name]; known {
		r.add(start, rule)
	}
	switch on.class {
	case "key":
		switch name {
		case "public_key", "verify_key", "group", "freeze", "dup", "itself":
			return on
		}
		purpose := rubyKeyUses[name]
		if purpose == "" {
			return chainValue{}
		}
		rule := anyKey[purpose]
		if on.rule.algorithm != "" {
			rule = on.rule.forUse(purpose)
		}
		switch {
		case strings.HasSuffix(name, "_pss"):
			rule = cRSASigns.sizedAs(on.rule.bits).padded(paddingPSS)
		case strings.HasPrefix(name, "private_") || strings.HasPrefix(name, "public_"):
			if rule = cRSAEncrypts; name == "private_encrypt" || name == "public_decrypt" {
				rule = cRSA
			}
			rule = rubyPadded(rule.sizedAs(on.rule.bits), list)
		case rule.algorithm == "RSA" && purpose == "signature":
			padding, given := paddingOption(list)
			if options, more := argumentAt(list, map[bool]int{true: 3, false: 2}[strings.HasPrefix(name, "verify")]); more && options.sort != listValue && options.sort != nilValue {
				padding, given = "", true // The file does not show what is in it.
			}
			switch {
			case padding == "pss":
				rule = rule.padded(paddingPSS)
			case !given || padding == "pkcs1":
				rule = rule.padded(paddingPKCS1)
			}
		}
		r.shows("", start, rule)
		if purpose == "signature" && len(list) > 1 {
			r.signsWith(list[0].value, start)
		}
		if purpose == "key_generation" {
			return on
		}
	case "certificate":
		switch name {
		case "public_key":
			return madeObject("key", cKeyReads, start)
		case "sign", "verify":
			if rule := byKey("signature"); first.class != "key" || first.rule.algorithm == "" {
				r.add(start, rule)
			} else {
				r.add(start, first.rule.forUse("signature"))
			}
			if digest, given := argumentAt(list, 1); given {
				r.signsWith(digest, start)
			}
		}
	case "bundle":
		switch name {
		case "key":
			return madeObject("key", cKeyReads, start)
		case "certificate":
			return madeObject("certificate", sourceRule{}, start)
		}
	case "message":
		switch name {
		case "verify":
			r.add(start, byKey("signature"))
		case "decrypt":
			r.add(start, byKey("unknown"))
		}
	case "store":
		switch name {
		case "verify":
			r.add(start, byKey("signature"))
		case "set_default_paths", "add_file", "add_path":
			r.add(start, byKey(engine.KeyLoading))
		}
	case "token":
		return r.tokenObject(on, name, list, start)
	case "argon2":
		if name == "create" || name == "hash" {
			r.add(start, on.rule)
		}
	case "pdf":
		if name == "sign" {
			r.signsPDF(list, start)
		}
	case "cipher":
		if name == "pkcs5_keyivgen" {
			r.keyFromPassword(list, start)
		}
	case "digest":
		if rubyKeeps[name] || name == "update" || name == "<<" || name == "reset" || name == "file" {
			return on
		}
	}
	return chainValue{}
}

// tokenCall is a call on a class for login tokens.
func (r *rubyReader) tokenCall(path, name string, list []chainArgument, start int) chainValue {
	pairs := append(slices.Clip(list), givenPairs(list)...)
	switch path + "." + name {
	case "JWT.encode": // JWT.encode(payload, key, "RS256")
		method, given := argumentAt(list, 2)
		if !given || method.sort == listValue {
			method = chainValue{sort: textValue, text: "HS256"}
		}
		r.tokenMethods(path, method, start)
	case "JWT.decode", "JWT.decode!":
		if check, given := argumentAt(list, 2); given && check.text == "false" && check.sort == boolValue {
			return chainValue{} // It does not look at the signature.
		}
		method, given := argumentAt(pairs, -1, "algorithms", "algorithm")
		switch options, more := argumentAt(list, 3); {
		case given:
		case more && options.sort != listValue:
			method = chainValue{}
		default:
			method = chainValue{sort: textValue, text: "HS256"}
		}
		r.tokenMethods(path, method, start)
	case "JWT.Token.new", "JWT.EncodedToken.new", "JSON.JWT.new":
		return chainValue{sort: objectValue, class: "token", text: path, start: start}
	case "JSON.JWT.decode":
		key, given := argumentAt(list, 1)
		if !given || key.text == "skip_verification" {
			return chainValue{}
		}
		if method, known := argumentAt(list, 2); known && method.sort != nilValue { // JSON::JWT.decode(text, key, :RS256)
			r.tokenMethods(path, method, start)
			return chainValue{}
		}
		r.shows(path, start, byKey("signature"))
	case "JWT.JWK.new", "JWT.JWK.import", "JWT.JWK.create_from":
		key, _ := argumentAt(list, 0)
		if key.class != "key" { // Of a key that the file has already, nothing new comes.
			r.shows(path, start, cKeyReads)
		}
	case "JWE.encrypt", "JWE.decrypt":
		if name == "decrypt" {
			r.shows(path, start, byKey("unknown"))
			return chainValue{}
		}
		pairs = optionsAt(list, 2)
		method, given := argumentAt(pairs, -1, "alg")
		if !given {
			method = chainValue{sort: textValue, text: "RSA-OAEP"}
		}
		r.tokenMethods(path, method, start)
		if method, given = argumentAt(pairs, -1, "enc"); !given {
			method = chainValue{sort: textValue, text: "A128GCM"}
		}
		r.tokenMethods(path, method, start)
	}
	return chainValue{}
}

// tokenMethods shows the methods of a login token that a value names.
func (r *rubyReader) tokenMethods(path string, value chainValue, start int) {
	values := []chainArgument{{value: value}}
	if value.sort == listValue {
		values = value.items
	}
	for _, one := range values {
		if one.value.sort != textValue {
			r.shows(path, start, chosen("signature"))
			continue
		}
		rules, known := joseMethod(one.value.text)
		if rule, found := tokenMethod(one.value.text); found {
			rules, known = []sourceRule{rule}, true
		}
		if strings.EqualFold(one.value.text, "ED25519") { // Its name in older versions of the gem jwt.
			rules, known = []sourceRule{cEdSigns}, true
		}
		if !known {
			rules = []sourceRule{otherName("signature")}
		}
		for _, rule := range rules {
			r.shows(path, start, rule)
		}
	}
}

// tokenObject is a call on a token of the gems jwt and json-jwt.
func (r *rubyReader) tokenObject(on chainValue, name string, list []chainArgument, start int) chainValue {
	pairs := slices.Clip(list)
	if options, given := argumentAt(list, -1, "signature"); given { // verify!(signature: { algorithm: "RS256", key: key })
		pairs = append(pairs, options.items...)
	}
	switch name {
	case "sign!", "verify_signature!", "valid_signature?", "verify!", "valid?":
		if method, given := argumentAt(pairs, -1, "algorithm", "algorithms"); given {
			r.tokenMethods(on.text, method, start)
		} else if name != "valid?" {
			r.shows(on.text, start, byKey("signature"))
		}
	case "sign": // JSON::JWT.new(claims).sign(key, :RS256)
		method, given := argumentAt(list, 1)
		key, _ := argumentAt(list, 0)
		switch {
		case given && method.text != "autodetect":
			r.tokenMethods(on.text, method, start)
		case key.class == "key" && key.rule.algorithm != "":
			r.shows(on.text, start, key.rule.forUse("signature"))
		case key.sort == textValue:
			r.shows(on.text, start, listed("HMAC-SHA-256", "mac"))
		default:
			r.shows(on.text, start, byKey("signature"))
		}
		return on
	case "encrypt":
		if on.text != "JSON.JWT" {
			break
		}
		for place, usual := range []string{1: "RSA1_5", 2: "A128CBC-HS256"} {
			if method, given := argumentAt(list, place); given && place > 0 {
				r.tokenMethods(on.text, method, start)
			} else if usual != "" {
				r.tokenMethods(on.text, chainValue{sort: textValue, text: usual}, start)
			}
		}
	}
	return chainValue{}
}

// sshKey is a call on the class of the gem sshkey.
func (r *rubyReader) sshKey(name string, list []chainArgument, start int) chainValue {
	switch name {
	case "generate":
		pairs := optionsAt(list, 0)
		kind, given := argumentAt(pairs, -1, "type")
		if !given {
			kind = chainValue{sort: textValue, text: "RSA"}
		}
		rule := anyKey["key_generation"]
		if rules := cKey(kind.last(), "key_generation"); kind.sort == textValue && len(rules) == 1 {
			rule = rules[0]
		}
		if size, sized := argumentAt(pairs, -1, "bits"); sized && rule.algorithm == "RSA" {
			rule.bits = size.number()
		}
		r.shows("SSHKey", start, rule)
	case "new":
		if _, given := argumentAt(list, 0); given { // Without one, it is a class of the program itself.
			r.shows("SSHKey", start, cKeyReads)
		}
	}
	return chainValue{}
}
