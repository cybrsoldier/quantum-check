// SPDX-License-Identifier: Apache-2.0

package code

import (
	"slices"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

// The calls of Ruby that this version knows. Names of a library are written
// with dots inside, so OpenSSL::PKey::RSA is OpenSSL.PKey.RSA. The names are
// those of the libraries' own documentation, 28 December 2026.

// rubyParts are in each file that can have a finding.
var rubyParts = byteParts("OpenSSL PKey SSLContext Digest JWT JWE RbNaCl BCrypt SCrypt Argon2 Ed25519 X25519 SSH SFTP SCP Fernet ECDSA Lockbox Sigv4 " +
	"Message KeyGenerator has_secure_password has_encrypted attr_encrypted encrypts ssl tls ciphers _version")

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

	add("OpenSSL.X509.Certificate OpenSSL.X509.Request OpenSSL.X509.CRL", "new", byKey(engine.KeyLoading), "certificate")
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
	add("Fernet", "generate verifier", listed("AES", "encryption").in("cbc").sizedAs(128), "")
	add("Digest.UUID", "uuid_v3", hashRule("MD5"), "")
	add("Digest.UUID", "uuid_v5", hashRule("SHA-1"), "")
	add("Net.SSH Net.SFTP Net.SCP", "start", listed("SSH", "key_establishment"), "")
	add("Net.SCP", "upload! download!", listed("SSH", "key_establishment"), "")
	add("OpenSSL.SSL.SSLServer", "new", connectsTLS, "")
	add("ActiveSupport.MessageVerifier", "new", listed("HMAC", "mac"), "")
	add("ActiveSupport.KeyGenerator", "new", derives("PBKDF2"), "")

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
	versionList:    "ssl_version tls_version tls_protocol",
	groupList:      "ecdh_curves groups",
	cipherList:     "ciphers ssl_ciphers ssl_cipher_list ssl_cipher_filter ciphersuites",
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
	switch name {
	case "tap":
		r.yields = on
		return on
	case "then", "yield_self":
		r.yields = on
		return chainValue{}
	}
	switch on.sort {
	case pathValue:
		return r.classCall(on.text, name, list, on.start)
	case objectValue:
		return r.objectCall(on, name, list, start)
	case textValue, numberValue:
		switch {
		case name == "to_i":
			return asNumber(on)
		case strings.HasSuffix(name, "!") || rubyListChanges[name]: // alg.sub!("RS", "ES")
			if on.variable != nil {
				r.put(on.variable, chainValue{})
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
		if on.variable != nil && rubyListChanges[name] && !strings.Contains(name, "merge") && !strings.Contains(name, "defaults") && name != "update" {
			r.put(on.variable, chainValue{text: on.variable.value.text}) // Also when it is not known now, so that each time notes the same.
		}
	}
	return r.anyCall(on, name, list, start)
}

// asNumber is a value that is made a number.
func asNumber(value chainValue) chainValue {
	if value.sort != numberValue && (value.sort != textValue || keySize(value.text) == 0) {
		value.text = ""
	}
	return chainValue{sort: numberValue, text: value.text, start: value.start}
}

// Methods of a list that change it.
var rubyListChanges = wordSet("delete delete_at delete_if reject! select! filter! keep_if clear replace concat unshift prepend insert pop shift map! collect! " +
	"transform_values! transform_keys! slice! compact! uniq! sort! reverse! shuffle! fill append push merge! update store deep_merge! reverse_merge! with_defaults!")

// listCall is a call on a list, or on a list of pairs.
func (r *rubyReader) listCall(on chainValue, name string, list []chainArgument, start int) (chainValue, bool) {
	made, known := chainValue{start: start}, true
	switch name {
	case "fetch", "dig":
		if len(list) == 0 || name == "dig" && len(list) != 1 {
			return made, true
		}
		key := list[0].value
		if made = elementOf(on, key); made.sort == unknownValue && len(list) > 1 && !hasPair(on, key.last()) {
			if made = list[1].value; hasPair(on, otherPairs) {
				made = r.either(chainValue{}, made)
			}
		}
		made.start = start
		return made, true
	case "first", "last", "sample", "each", "each_value", "map", "flat_map", "find", "detect":
		if made = r.eachOf(on); strings.HasPrefix(name, "each") || name == "map" || name == "flat_map" {
			r.yields = made
			made = chainValue{}
		} else if len(on.items) != 0 && len(list) == 0 && name == "first" && on.items[0].name == "" {
			made = on.items[0].value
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
	if rubyListChanges[name] && on.variable != nil {
		r.change(on.variable, made)
	}
	return made, known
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
	switch name {
	case "to_i":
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
		if made = r.with(made, pairs...); on.variable != nil && (strings.HasSuffix(name, "!") || name == "update") {
			r.put(on.variable, made)
		}
		return made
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
		if len(list) < 2 {
			break
		}
		if _, known := digestOf(list[0].value); known { // key.sign(digest, data)
			r.add(start, cKeySigns)
			r.signsWith(list[0].value, start)
		} else if _, known = digestOf(list[1].value); known && list[0].value.sort != textValue { // certificate.sign(key, digest)
			r.objectCall(chainValue{class: "certificate"}, name, list, start)
		}
	}
	if name == "self" {
		name = ""
	}
	return chainValue{text: name, start: start}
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
	if known := r.methods[class+"#"+name]; known != nil {
		return known
	}
	for _, base := range r.from(class) {
		if known := r.methods[base+"#"+name]; known != nil {
			return known
		}
	}
	return nil
}

// ownCall is a call of a method without anything before it.
func (r *rubyReader) ownCall(name string, list []chainArgument, start int) chainValue {
	if r.written[name] {
		r.called++ // It can set a property.
	}
	if known := r.methodOf(r.class, name); known != nil {
		value := known.value
		value.start = start
		return value
	}
	if rubyChecks[name] {
		for _, one := range list {
			r.without(one.value)
		}
	}
	r.waits = rubyWaits[name]
	switch name {
	case "raise", "fail", "exit", "abort", "throw": // Nothing comes after it.
		return chainValue{sort: nilValue, start: start}
	case "attr_reader", "attr_accessor", "attr_writer":
		r.accessors(name, list)
	case "include", "extend", "prepend":
		for _, one := range list {
			if one.value.sort == pathValue && r.class != "" && r.method == "" {
				base := r.classNamed(r.class, one.value.text)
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
		if set := r.outer["="+name]; set != nil && kind != "attr_reader" {
			r.keep(r.collected.fields, field, set.value)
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
	if on.sort == unknownValue && on.text != "" { // self.key = value, or the property of another object.
		r.keep(r.collected.outer, "="+name, value)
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
	case "hmac", "kex", "host_key", "encryption": // Net::SSH.start(host, user, kex: [...])
	default:
		r.setting(rubySettings[one.name], one.name, "", one.value, false)
	}
}

// classCall is a call on a class, such as OpenSSL::PKey::RSA.new(2048).
func (r *rubyReader) classCall(path, name string, list []chainArgument, start int) chainValue {
	if known := r.methodOf(path, name); known != nil {
		value := known.value
		value.start = start
		return value
	}
	first, _ := argumentAt(list, 0)
	if known, found := rubyCalls[path+"."+name]; found {
		return r.known(path, name, known, list, start)
	}
	if rule, found := rubyHash(path); found {
		return r.hash(path, name, rule, list, start)
	}
	switch path {
	case "OpenSSL.PKey.RSA", "OpenSSL.PKey.DSA", "OpenSSL.PKey.DH", "OpenSSL.PKey.EC", "OpenSSL.PKey", "OpenSSL.PKey.PKey":
		return r.keyCall(path, name, list, start)
	case "OpenSSL.PKey.EC.Group":
		if curve := first.last(); name == "new" && first.sort == textValue {
			rule := usedOn(strings.ToLower(curve))
			if rule.bits != 0 || strings.HasPrefix(strings.ToLower(curve), "secp") {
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
	case "OpenSSL.X509.Store", "OpenSSL.SSL.SSLSocket":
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
	default:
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
	return chainValue{}
}

// known is a call from the table. Its arguments can say more.
func (r *rubyReader) known(path, name string, known rubyCall, list []chainArgument, start int) chainValue {
	rule := known.rule
	switch path {
	case "OpenSSL.X509.Certificate", "OpenSSL.X509.Request", "OpenSSL.X509.CRL", "OpenSSL.PKCS12":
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
		if digest, given := argumentAt(list, -1, "digest"); !given {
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
	return hasWord(name, "size", "bits", "length", "strength", "modulus")
}
func curveName(name string) bool { return hasWord(name, "curve", "group") }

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
			curve := usedOn(strings.ToLower(first.text))
			if curve.parameter == "" || strings.ContainsAny(first.text, " \n") {
				r.add(start, key.forUse(engine.KeyLoading))
				break
			}
			key = curve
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
			if key = cCurveKnown; first.sort == textValue {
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
				rule = usedOn(strings.ToLower(one.value.last()))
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
		if name == "verify" {
			r.add(start, byKey("signature"))
		}
	case "token":
		return r.tokenObject(on, name, list, start)
	case "argon2":
		if name == "create" || name == "hash" {
			r.add(start, on.rule)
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
		pairs := append(slices.Clip(list), givenPairs(list)...)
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
		r.shows("SSHKey", start, cKeyReads)
	}
	return chainValue{}
}
