// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"context"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

// This reader finds the settings for TLS that code makes, as in
// MinVersion: tls.VersionTLS10 or SSL_CTX_set_cipher_list(ctx, "RC4-SHA").
//
// A setting counts only when two things are clear: the place, which is a key,
// a property or a function that TLS libraries have, and the value, which is a
// name that they have. A variable gives nothing. What such code leaves out
// gives nothing either, because then the library decides.
//
// Old versions, old ciphers, and settings that keep the post quantum key
// exchange out are findings. The other settings are listed for the inventory.

const (
	withoutTLS13   = "TLS 1.3 is not allowed here, and the post quantum key exchange needs it" + configuredUnseen
	clientsWithout = "a client made with this does not use TLS 1.3, and the post quantum key exchange needs it" + configuredUnseen
	olderGroups    = "only older key exchange methods are allowed here, so the post quantum one cannot be used" + configuredUnseen
	switchedOff    = "the post quantum key exchange is switched off here" + configuredUnseen
	rsaExchange    = "cipher suites with the RSA key exchange are allowed" + configuredUnseen
)

// A tlsPlace is what a setting is for.
type tlsPlace byte

const (
	noPlace        tlsPlace = iota
	lowestVersion           // The oldest version that is allowed.
	highestVersion          // The newest one.
	versionList             // Only these versions.
	versionAsked            // The version of an SSLContext in Java, which limits its clients.
	curlVersion             // One value of curl says the oldest or the newest version.
	groupList               // The key exchange groups.
	cipherList              // Cipher suites, by the names of the standard or of OpenSSL.
	optionList              // Options such as OP_NO_TLSv1_3.
)

func tlsPlaces(lists map[tlsPlace]string) map[string]tlsPlace {
	places := map[string]tlsPlace{}
	for place, names := range lists {
		for _, name := range strings.Fields(names) {
			places[name] = place
		}
	}
	return places
}

// tlsKeys are the names that get a value with = or a colon.
var tlsKeys = map[string]map[string]tlsPlace{
	"go": tlsPlaces(map[tlsPlace]string{
		lowestVersion: "MinVersion MinTLSVersion", highestVersion: "MaxVersion", groupList: "CurvePreferences", cipherList: "CipherSuites",
	}),
	"typescript": tlsPlaces(map[tlsPlace]string{
		lowestVersion: "minVersion DEFAULT_MIN_VERSION", highestVersion: "maxVersion DEFAULT_MAX_VERSION", versionList: "secureProtocol",
		groupList: "ecdhCurve DEFAULT_ECDH_CURVE", cipherList: "ciphers DEFAULT_CIPHERS", optionList: "secureOptions",
	}),
	"python": tlsPlaces(map[tlsPlace]string{
		lowestVersion:  "minimum_version ssl_minimum_version ssl_min_version ssl_min_protocol_version raiseMinimumTo insecurelyLowerMinimumTo",
		highestVersion: "maximum_version ssl_maximum_version ssl_max_version ssl_max_protocol_version lowerMaximumSecurityTo",
		versionList:    "ssl_version tls_version tls_versions", cipherList: "ciphers ssl_ciphers DEFAULT_CIPHERS", optionList: "options",
	}),
	"csharp": tlsPlaces(map[tlsPlace]string{
		versionList: "SslProtocols sslProtocols EnabledSslProtocols enabledSslProtocols SecurityProtocol",
	}),
	"rust": tlsPlaces(map[tlsPlace]string{groupList: "kx_groups", cipherList: "cipher_suites"}),
	"php": tlsPlaces(map[tlsPlace]string{
		versionList: "crypto_method", lowestVersion: "min_proto_version", highestVersion: "max_proto_version", cipherList: "ciphers CURLOPT_SSL_CIPHER_LIST CURLOPT_TLS13_CIPHERS",
		curlVersion: "CURLOPT_SSLVERSION", groupList: "CURLOPT_SSL_EC_CURVES",
	}),
}

// tlsCalls are the functions that take such a value.
var tlsCalls = map[string]map[string]tlsPlace{
	"python": tlsPlaces(map[tlsPlace]string{
		versionList: "SSLContext Context", lowestVersion: "set_min_proto_version", highestVersion: "set_max_proto_version",
		groupList: "set_ecdh_curve set_groups", cipherList: "set_ciphers set_cipher_list", optionList: "set_options",
	}),
	"java": tlsPlaces(map[tlsPlace]string{
		versionList:  "setEnabledProtocols setProtocols protocols tlsVersions setTlsVersions setIncludeProtocols setEnabledSecureTransportProtocols SSLConnectionSocketFactory",
		versionAsked: "getInstance setProtocol useProtocol useSslProtocol", groupList: "setNamedGroups",
		cipherList: "setEnabledCipherSuites setCipherSuites cipherSuites ciphers setIncludeCipherSuites",
	}),
	"csharp": tlsPlaces(map[tlsPlace]string{
		versionList: "AuthenticateAsClient AuthenticateAsClientAsync AuthenticateAsServer AuthenticateAsServerAsync", cipherList: "CipherSuitesPolicy",
	}),
	"rust": tlsPlaces(map[tlsPlace]string{
		versionList: "with_protocol_versions builder_with_protocol_versions", lowestVersion: "min_protocol_version set_min_proto_version min_tls_version tls_version_min",
		highestVersion: "max_protocol_version set_max_proto_version max_tls_version tls_version_max", groupList: "set_groups_list set_curves_list",
		cipherList: "set_cipher_list set_ciphersuites", optionList: "set_options",
	}),
	"c": tlsPlaces(map[tlsPlace]string{
		lowestVersion: "SSL_CTX_set_min_proto_version SSL_set_min_proto_version mbedtls_ssl_conf_min_tls_version mbedtls_ssl_conf_min_version " +
			"wolfSSL_CTX_SetMinVersion wolfSSL_SetMinVersion wolfSSL_CTX_set_min_proto_version wolfSSL_set_min_proto_version",
		highestVersion: "SSL_CTX_set_max_proto_version SSL_set_max_proto_version mbedtls_ssl_conf_max_tls_version mbedtls_ssl_conf_max_version " +
			"wolfSSL_CTX_set_max_proto_version wolfSSL_set_max_proto_version",
		groupList: "SSL_CTX_set1_groups_list SSL_set1_groups_list SSL_CTX_set1_curves_list SSL_set1_curves_list wolfSSL_CTX_set1_groups_list wolfSSL_set1_groups_list " +
			"wolfSSL_CTX_set1_curves_list wolfSSL_set1_curves_list",
		cipherList: "SSL_CTX_set_cipher_list SSL_set_cipher_list SSL_CTX_set_ciphersuites SSL_set_ciphersuites wolfSSL_CTX_set_cipher_list wolfSSL_set_cipher_list",
		optionList: "set_options SSL_CTX_set_options SSL_set_options wolfSSL_CTX_set_options wolfSSL_set_options",
	}),
	"php": tlsPlaces(map[tlsPlace]string{versionList: "stream_socket_enable_crypto"}),
}

// tlsArguments are the arguments, from zero, that count in a call that takes
// other things as well.
var tlsArguments = map[string][]tlsArgument{
	"SSLConnectionSocketFactory":  {{1, versionList}, {2, cipherList}},
	"stream_socket_enable_crypto": {{2, versionList}},
}

type tlsArgument struct {
	number int
	place  tlsPlace
}

// A tlsOption is a call where one argument says what another one is for.
type tlsOption struct {
	name, value int // The numbers of the two arguments, from zero.
	places      map[string]tlsPlace
}

// tlsOptions are such calls: the options of curl, those of streams in PHP, and
// the properties of Java, Java Mail and Kafka.
var tlsOptions = func() map[string]map[string]tlsOption {
	curl := tlsPlaces(map[tlsPlace]string{
		curlVersion: "CURLOPT_SSLVERSION", cipherList: "CURLOPT_SSL_CIPHER_LIST CURLOPT_TLS13_CIPHERS", groupList: "CURLOPT_SSL_EC_CURVES",
	})
	java := tlsPlaces(map[tlsPlace]string{
		versionList: "https.protocols jdk.tls.client.protocols jdk.tls.server.protocols mail.smtp.ssl.protocols mail.smtps.ssl.protocols " +
			"mail.imap.ssl.protocols mail.imaps.ssl.protocols ssl.enabled.protocols SSL_ENABLED_PROTOCOLS_CONFIG",
		groupList:  "jdk.tls.namedGroups",
		cipherList: "https.cipherSuites jdk.tls.client.cipherSuites jdk.tls.server.cipherSuites ssl.cipher.suites",
	})
	stream := tlsPlaces(map[tlsPlace]string{versionList: "crypto_method", cipherList: "ciphers"})
	return map[string]map[string]tlsOption{
		"c":    {"curl_easy_setopt": {1, 2, curl}},
		"php":  {"curl_setopt": {1, 2, curl}, "stream_context_set_option": {2, 3, stream}},
		"java": {"setProperty": {0, 1, java}, "put": {0, 1, java}},
	}
}()

// argumentKeys count only as the name of an argument or in a list of keys. As
// the name of a variable they often hold a table of versions.
var argumentKeys = wordSet("tls_version tls_versions")

// Each file with a setting for TLS has one of these parts.
var tlsParts = [][]byte{[]byte("TLS"), []byte("tls"), []byte("Tls"), []byte("SSL"), []byte("ssl"), []byte("Ssl"), []byte("https"), []byte("ecdhCurve"), []byte("SecurityProtocol")}

// tlsNames are the names of the places for each language.
var tlsNames = func() map[string][][]byte {
	names := map[string][][]byte{"go": {[]byte("tlsmlkem=0")}, "c": {[]byte("SSLv3_"), []byte("TLSv1_"), []byte("context")}}
	for language, options := range tlsOptions {
		for name := range options {
			names[language] = append(names[language], []byte(name))
		}
	}
	for _, places := range []map[string]map[string]tlsPlace{tlsKeys, tlsCalls} {
		for language, list := range places {
			for name := range list {
				names[language] = append(names[language], []byte(name))
			}
		}
	}
	return names
}()

// A tlsValue is one word or text in the value of a setting.
type tlsValue struct {
	text, owner string
	quoted      bool
	start       int
	argument    int  // Which one of the call, from zero.
	unclear     bool // It is compared with something, taken out, or made by a call.
}

// This many words and signs of one value are read.
const longestTLSValue = 1 << 11

// Settings in each other are read up to this depth.
const deepestTLSValue = 32

type tlsReader struct {
	around conditionText
	sourceCursor
	method     string // The language as the report names it.
	keys       map[string]tlsPlace
	calls      map[string]tlsPlace
	options    map[string]tlsOption
	content    []byte
	breaks     []int // Found when the first setting is.
	known      map[tlsFinding]bool
	at         map[tlsFinding]int // Where a finding is in found.
	found      []engine.Observation
	counted    int // Of them, those that are not only listed or named.
	limit      int
	depth      int
	key        string // The property that is judged now, and what it belongs to.
	owner      string
	only       []tlsOnly
	added      map[[2]string]bool // The properties that get more versions elsewhere.
	sslContext javaSSLContext     // What an unqualified SSLContext refers to in Java.
}

type javaSSLContext struct {
	importedJDK   bool // import javax.net.ssl.SSLContext;
	wildcardJDK   bool // import javax.net.ssl.*; or import module java.base;
	importedOther bool // import <other>.SSLContext;
	declaredLocal bool // class/interface/enum/record SSLContext in this file.
	otherScope    bool // package <other>; or import <other>.*;
}

// A tlsOnly is a finding that says that a property allows no TLS 1.3.
type tlsOnly struct {
	place      int // In found.
	key, owner string
}

// A tlsFinding is what makes two findings the same.
type tlsFinding struct {
	line                                 int
	algorithm, parameter, version, about string
}

// tlsSettings reads the settings for TLS in a source file. The findings of the
// other rules are given, so that no line shows one method twice.
func tlsSettings(ctx context.Context, content []byte, language string, known []engine.Observation, limit int) []engine.Observation {
	syntax := language
	if syntax == "javascript" {
		syntax = "typescript"
	}
	here := func(part []byte) bool { return bytes.Contains(content, part) }
	if !slices.ContainsFunc(tlsParts, here) || !slices.ContainsFunc(tlsNames[syntax], here) {
		return nil // Most files, and quicker than reading them again.
	}
	masked, starts := sourceMask(ctx, content, language)
	if ctx.Err() != nil || masked == nil {
		return nil
	}
	r := tlsReader{
		sourceCursor: sourceCursor{text: masked, code: starts, language: syntax, optional: syntax == "typescript", work: &parseWork{ctx: ctx}, long: map[int]int{}},
		method:       language, content: content, limit: limit, keys: tlsKeys[syntax], calls: tlsCalls[syntax], options: tlsOptions[syntax],
		known: map[tlsFinding]bool{}, at: map[tlsFinding]int{}, added: map[[2]string]bool{},
	}
	for _, item := range known {
		r.known[findingKey(item)] = true
	}
	if language == "go" {
		r.goDebug()
	}
	if syntax == "java" && bytes.Contains(content, []byte("SSLContext")) {
		r.scanJavaSSLContext()
	}
	r.read()
	if measured := sourceWork(ctx); measured != nil {
		measured.searches += uint(len(masked))
	}
	r.settle()
	return r.found
}

// settle looks at the settings that allow no TLS 1.3 when all are read.
func (r *tlsReader) settle() {
	for _, one := range r.only {
		// Another line allows more. In new Handler { SslProtocols = x } the object has no name yet.
		if r.added[[2]string{one.key, one.owner}] || one.owner == "" && r.added[[2]string{one.key, ""}] {
			item := &r.found[one.place]
			item.Kind, item.Result, item.Reason = engine.Inventory, engine.Unknown, allowedHere(item.ProtocolVersion)
		}
	}
}

// read goes through the file and judges each setting.
func (r *tlsReader) read() {
	var key string                   // The word or text just before.
	var before, previous sourceToken // What is before that, and the last token.
	var arrays []bool                // In PHP, if an open bracket holds the options "ssl" of a stream.
	stream, inStream := false, false // If the next bracket does, and if the last one did.
	owner, pair := "", false         // What the word belongs to, and if a text and a comma come before it.
	for r.counted <= r.limit {
		token := r.next()
		switch token.kind {
		case 0:
			return
		case wordToken:
			whole, name, _ := r.dotted(token)
			if r.language == "c" && !pair && plainOwner(whole) == "context" && key != "case" && key != "return" && !r.compares(previous, key) {
				r.boost(name, token.start)
			}
			if r.peek().kind == '(' && r.call(whole, name, token.start, previous, key) {
				key, before, previous = "", sourceToken{}, sourceToken{}
				continue
			}
			key, owner, before = name, plainOwner(whole), previous
			stream, inStream = stream && name == "array", false
			if r.language == "csharp" && r.keys[name] != noPlace {
				r.skipAccessors()
			}
		case stringToken:
			key, owner, before, stream, inStream = "", "", previous, false, false
			if r.language != "go" { // Where a text before a colon is a case of a switch.
				key, _ = r.literal(token)
			}
		case ':', '=':
			if place := r.setting(key, token, before); place != noPlace {
				if key == "crypto_method" && !inStream && (len(arrays) == 0 || !arrays[len(arrays)-1]) {
					place = lowestVersion // As the HTTP clients of PHP take it.
				}
				values := r.values(false, token.kind == ':')
				r.key, r.owner = key, owner
				r.judge(place, values, false)
			} else if place := r.keys[key]; place != noPlace && token.kind == '=' && token.start > 0 && !r.follows(token, '=') {
				if sign := r.text[token.start-1]; sign == '|' || sign == '+' {
					values := r.values(false, false)
					r.key, r.owner = key, owner
					r.judge(place, values, true) // It adds to what is there.
				}
			} else if r.language == "php" && token.kind == '=' && r.follows(token, '>') {
				r.next()
				stream = key == "ssl"
			}
			key = ""
		case '(', '[', '{':
			if r.language == "php" {
				arrays = append(arrays, stream)
			}
			key = ""
			stream = false
		case ')', ']', '}':
			if inStream = false; len(arrays) != 0 {
				inStream, arrays = arrays[len(arrays)-1], arrays[:len(arrays)-1]
			}
			if token.kind == ']' && previous.kind == stringToken && before.kind == '[' {
				stream = key == "ssl" // As in $options['ssl']['crypto_method'] = x, and the key stays.
			} else {
				key, stream = "", false
			}
		case '|', '+': // They can be the first half of |= and +=.
		default:
			key, stream = "", false
		}
		pair = token.kind == ',' && previous.kind == stringToken
		previous = token
	}
}

// setting says what the value after a colon or = is for, and moves past the
// sign => of PHP. before is what comes before the key.
func (r *tlsReader) setting(key string, sign, before sourceToken) tlsPlace {
	place := r.keys[key]
	if place == noPlace {
		return noPlace
	}
	listed := before.kind == '{' || before.kind == ',' || before.kind == '(' || before.kind == '['
	switch {
	case sign.kind == ':':
		// In a list of keys and not in a choice such as x ? minVersion : y.
		if !listed || before.kind == '[' {
			return noPlace
		}
	case r.language == "php" && r.follows(sign, '>'):
		r.next()
	case !r.assigns(sign) || argumentKeys[key] && !listed:
		return noPlace
	}
	if r.peek().kind == '[' && (place == optionList || place == lowestVersion || place == highestVersion) {
		return noPlace // A list of choices. The setting takes one value.
	}
	return place
}

// skipAccessors moves to the = in SslProtocols SslProtocols { get; set; } = x.
func (r *tlsReader) skipAccessors() {
	look := r.sourceCursor
	if !look.accept('{') || !look.acceptWord("get") {
		return
	}
	for range 16 {
		if look.next().kind == '}' {
			if look.peek().kind == '=' {
				r.sourceCursor = look
			}
			return
		}
	}
}

// boost reads one version of TLS in Boost, as in ssl::context::tlsv12.
func (r *tlsReader) boost(name string, start int) {
	if parts := boostVersion.FindStringSubmatch(name); parts != nil {
		r.key, r.owner = "", ""
		r.judge(versionList, []tlsValue{{text: parts[1], start: start}}, false)
	}
}

var boostVersion = regexp.MustCompile(`^((?:sslv[23]|tlsv1[123]?))(?:_client|_server)?$`)

// goDebug finds the line that switches the new key exchange off in Go. It is a
// comment of its own before the word package.
func (r *tlsReader) goDebug() {
	look := r.sourceCursor
	first := look.next()
	head := r.content[:min(first.start, len(r.content))]
	if first.kind == 0 || !bytes.Contains(head, []byte("tlsmlkem=0")) {
		return
	}
	for start := 0; start < len(head); {
		rest := head[start:]
		end := len(rest)
		switch {
		case bytes.HasPrefix(rest, []byte("/*")):
			if at := bytes.Index(rest, []byte("*/")); at >= 0 {
				end = at + 2
			}
		case bytes.HasPrefix(rest, []byte("//")):
			if at := bytes.IndexByte(rest, '\n'); at >= 0 {
				end = at
			}
			words := strings.Fields(string(rest[:min(end, 256)]))
			if len(words) == 2 && words[0] == "//go:debug" && words[1] == "tlsmlkem=0" && (start == 0 || head[start-1] == '\n') {
				r.add(start, "", atRisk("TLS", "", "key_establishment", switchedOff))
				return
			}
		default:
			end = 1
		}
		start += end
	}
}

// scanJavaSSLContext notes Java package, imports and local type declarations
// that decide whether an unqualified SSLContext is javax.net.ssl.SSLContext.
func (r *tlsReader) scanJavaSSLContext() {
	look := r.sourceCursor
	prevDot := false
	for {
		token := look.next()
		if token.kind == 0 {
			return
		}
		if token.kind != wordToken || prevDot {
			prevDot = token.kind == '.'
			continue
		}
		prevDot = false
		switch look.word(token) {
		case "package":
			if look.peek().kind == wordToken {
				path, _, _ := look.dotted(look.next())
				if path != "javax.net.ssl" {
					r.sslContext.otherScope = true
				}
			}
		case "import":
			if look.acceptWord("static") || look.peek().kind != wordToken {
				continue
			}
			path, name, _ := look.dotted(look.next())
			if path == "module" && look.peek().kind == wordToken {
				r.sslContext.wildcardJDK = true
				continue
			}
			if look.accept('.') && look.accept('*') {
				if path == "javax.net.ssl" {
					r.sslContext.wildcardJDK = true
				} else {
					r.sslContext.otherScope = true
				}
				continue
			}
			if name == "SSLContext" {
				if path == "javax.net.ssl.SSLContext" {
					r.sslContext.importedJDK = true
				} else {
					r.sslContext.importedOther = true
				}
			}
		case "class", "interface", "enum", "record":
			if look.peek().kind == wordToken && look.word(look.next()) == "SSLContext" {
				r.sslContext.declaredLocal = true
			}
		}
	}
}

func (r *tlsReader) isJavaSSLContext(whole string) bool {
	if plainOwner(whole) != "SSLContext" {
		return false
	}
	owner := strings.TrimSuffix(whole, ".getInstance")
	if strings.Contains(owner, ".") {
		return owner == "javax.net.ssl.SSLContext"
	}
	if r.sslContext.importedJDK {
		return true
	}
	if r.sslContext.importedOther || r.sslContext.declaredLocal {
		return false
	}
	return r.sslContext.wildcardJDK || !r.sslContext.otherScope
}

// oldMethods are the functions of OpenSSL and wolfSSL for one version.
var oldMethods = regexp.MustCompile(`^(?:wolf)?((?:SSLv3|TLSv1(?:_[123])?)_(?:client_|server_)?method)$`)

// call reads a call whose name was read. It says if it moved past it. previous
// and last are the sign and the word before it.
func (r *tlsReader) call(whole, name string, start int, previous sourceToken, last string) bool {
	if r.language == "c" {
		if parts := oldMethods.FindStringSubmatch(name); parts != nil {
			look := r.sourceCursor
			look.next()
			// And no declaration, as in TLSv1_method(void), and no function that only gives it.
			if look.accept(')') && look.peek().kind != '{' && !(previous.kind == wordToken && last == "return") && !look.compares(previous, last) {
				r.key, r.owner = "", ""
				r.judge(versionList, []tlsValue{{text: parts[1], start: start}}, false)
			}
			return false
		}
	}
	arguments := tlsArguments[name]
	if option, known := r.options[name]; known {
		arguments = []tlsArgument{{option.value, r.option(option)}}
	} else if len(arguments) == 0 || r.calls[name] == noPlace {
		arguments = []tlsArgument{{-1, r.calls[name]}}
	}
	if arguments[0].place == noPlace || name == "getInstance" && !r.isJavaSSLContext(whole) {
		return false
	}
	r.next()
	values := r.values(true, false)
	r.key, r.owner = "", ""
	for _, one := range arguments {
		var here []tlsValue
		for _, value := range values {
			if one.number >= 0 && value.argument != one.number {
				continue
			}
			if one.number < 0 && r.language == "java" {
				value.argument = 0 // All of them are one list.
			}
			here = append(here, value)
		}
		r.judge(one.place, here, false)
	}
	return true
}

// option says what a call such as curl_setopt is for. It reads the arguments
// up to the one that names the option and moves nowhere.
func (r *tlsReader) option(option tlsOption) tlsPlace {
	look := r.sourceCursor
	look.next()
	for nested, argument, read := 0, 0, 0; read < 64; read++ {
		token := look.next()
		switch token.kind {
		case 0:
			return noPlace
		case '(', '[', '{':
			nested++
		case ')', ']', '}':
			if nested--; nested < 0 {
				return noPlace
			}
		case ',':
			if nested == 0 {
				argument++
			}
		case wordToken, stringToken:
			if nested != 0 || argument != option.name {
				continue
			}
			name, quoted := "", true
			if token.kind == stringToken {
				name, quoted = look.literal(token)
			} else {
				_, name, _ = look.dotted(token)
			}
			if quoted && look.peek().kind == ',' {
				return option.places[name]
			}
			return noPlace
		}
	}
	return noPlace
}

// A tlsBracket is an open bracket in a value.
type tlsBracket struct {
	skipped bool // What is in it is no part of the value, as in choose("TLSv1").
	out     bool // It is taken out, as in ~(Ssl3 | Tls).
	from    int  // Where the part of the value starts that it belongs to.
	making  bool // It comes after new.
}

// Words that hold a list or a value and say nothing by themselves.
var tlsFillers = wordSet("new vec Some None nil null of asList listOf singletonList singleton array list tuple set frozenset " +
	"append join implode array_merge concat newHashSet newArrayList freeze stream String static mut const as u16 uint16 0 SSLv2Hello")

// These calls on a value leave it as it is. Others, such as filter and
// replace, can take a part of it out.
var tlsKeeps = wordSet("split join concat toArray toString to_string trim strip encode c_str getBytes unwrap into to_vec clone iter into_iter stream copied collect toList")

// After these words a brace holds code.
var tlsCode = wordSet("func function lambda match switch if")

// values reads the value of a setting up to its end, or the arguments of a
// call up to the bracket that closes it.
func (r *tlsReader) values(call, keyed bool) []tlsValue {
	var list []tlsValue
	var open []tlsBracket
	var here tlsBracket
	var before, previous sourceToken // The last two signs or words.
	argument, from, last := 0, 0, ""
	making, code, out := false, false, false // After new, after a word such as switch, and after &.
	unclear := func(start int) { list = append(list, tlsValue{start: start, argument: argument, unclear: true}) }
	for range longestTLSValue {
		token := r.peek()
		switch token.kind {
		case 0:
			return list
		case ')', ']', '}':
			if len(open) == 0 {
				if call {
					r.next()
				}
				return list
			}
			from = here.from
			making = here.making && token.kind == ')' && previous.kind == '(' // As in new List<X>() { y }.
			open = open[:len(open)-1]
			if here = (tlsBracket{}); len(open) != 0 {
				here = open[len(open)-1]
			}
		case '(', '[', '{':
			inner, hides := r.bracket(token.kind, previous, last, making, code)
			if inner.skipped && hides && !here.skipped {
				unclear(token.start)
			}
			inner.skipped, inner.from, inner.making = inner.skipped || here.skipped, from, making
			inner.out = here.out || out || previous.kind == '~' || previous.kind == '^'
			open, here = append(open, inner), inner
			making, out, from = false, false, len(list)
		case ',', ';', lineToken:
			if len(open) == 0 && !call {
				return list
			}
			if len(open) == 0 {
				argument++
			}
			making, code, out, from = false, false, false, len(list)
		case '|':
			// A type in TypeScript, as in minVersion: 'TLSv1.2' | 'TLSv1.3'.
			if keyed && r.language == "typescript" && previous.kind != '|' && !r.follows(token, '|') {
				look := r.sourceCursor
				if look.next(); previous.kind == stringToken || look.peek().kind == stringToken {
					return nil
				}
			}
			from = len(list)
		case '+', '?', ':', '=', '!':
			from = len(list)
		case '&', '-': // Not in &x, x && y and x->y.
			from = len(list)
			switch previous.kind {
			case wordToken, stringToken, ')', ']':
				out = !r.follows(token, '&') && !r.follows(token, '>')
			}
		case wordToken, stringToken:
			if len(open) == 0 && !call && r.lineEnded(previous, token) {
				return list
			}
			r.next()
			value := tlsValue{start: token.start, argument: argument}
			var whole string
			if token.kind == stringToken {
				value.text, value.quoted = r.literal(token)
				value.unclear = !value.quoted
			} else {
				whole, value.text, _ = r.dotted(token)
				value.owner = plainOwner(whole)
			}
			next := r.peek()
			if r.depth < deepestTLSValue && r.inner(whole, value, next, previous, last) {
				if !here.skipped {
					unclear(token.start)
				}
				before, previous, last = sourceToken{}, sourceToken{}, ""
				continue
			}
			if here.skipped {
				before, previous, last = previous, token, value.text
				continue
			}
			if token.kind == wordToken {
				if previous.kind == '.' && next.kind == '(' { // A call on the value before it.
					if !tlsKeeps[value.text] {
						list = list[:min(from, len(list))]
						unclear(token.start)
					}
					before, previous, last = previous, token, value.text
					continue
				}
				if previous.kind == '.' { // As in require('constants').SSL_OP_ALL, where the last name counts.
					list = list[:min(from, len(list))]
				}
				if call && len(open) == 0 && (previous.kind == 0 || previous.kind == ',') &&
					(r.language == "python" && r.assigns(next) || r.language == "csharp" && next.kind == ':') {
					before, previous, last = previous, token, value.text // The name of an argument.
					continue
				}
				code = code || tlsCode[value.text]
				making = making || value.text == "new"
				cast := next.kind == ')' && previous.kind == '(' && (value.text == "SecurityProtocolType" || value.text == "SslProtocols")
				if next.kind == '{' || making || cast || tlsFillers[value.text] {
					before, previous, last = previous, token, value.text // The name of a type, or of a list.
					continue
				}
				value.unclear = next.kind == '('
			}
			value.unclear = value.unclear || next.kind == '[' || here.out || out || previous.kind == '~' && !(value.quoted && r.language == "php") || previous.kind == '^' ||
				r.compares(previous, last) || r.measured(before, previous, next)
			if !(value.unclear && next.kind == '(') { // The bracket says it.
				list = append(list, value)
			}
			before, previous, last, out = previous, token, value.text, false
			continue
		}
		r.next()
		before, previous = previous, token
	}
	return append(list, tlsValue{unclear: true, argument: argument}) // There is more than was read.
}

// inner judges a setting inside another value, as in f(new Options { MinVersion = x }).
func (r *tlsReader) inner(whole string, value tlsValue, next, previous sourceToken, last string) bool {
	r.depth++
	defer func() { r.depth-- }()
	switch {
	case next.kind == '(' && !value.quoted:
		return r.call(whole, value.text, value.start, previous, last)
	case (next.kind == ':' || next.kind == '=') && r.keys[value.text] != noPlace && !(value.quoted && r.language == "go"):
		look := r.sourceCursor
		r.next()
		place := r.setting(value.text, next, previous)
		if place == noPlace {
			r.sourceCursor = look
			return false
		}
		values := r.values(false, next.kind == ':')
		r.key, r.owner = value.text, value.owner
		r.judge(place, values, false)
		return true
	}
	return false
}

// bracket says how to read what is in a bracket. hides says that a skipped one
// can hold any value.
func (r *tlsReader) bracket(kind byte, previous sourceToken, last string, making, code bool) (inner tlsBracket, hides bool) {
	after := previous.kind == wordToken
	switch kind {
	case '(':
		switch {
		case making || !after && previous.kind != ')' && previous.kind != ']':
			return tlsBracket{}, false
		case after && tlsFillers[last]:
			return tlsBracket{}, false
		case after && tlsKeeps[last]:
			return tlsBracket{skipped: true}, false
		}
		return tlsBracket{skipped: true}, true
	case '[':
		if making || after && tlsFillers[last] || !after && previous.kind != ')' && previous.kind != ']' && previous.kind != stringToken {
			return tlsBracket{}, false
		}
		return tlsBracket{skipped: true}, true
	}
	if !code && (r.language == "go" || (r.language == "java" || r.language == "csharp") && (making || previous.kind == ']')) {
		return tlsBracket{}, false
	}
	return tlsBracket{skipped: true}, true
}

// measured says if a value is compared by its size, as in version >= TLS1_2_VERSION.
func (r *tlsReader) measured(before, previous, next sourceToken) bool {
	if next.kind == '<' || next.kind == '>' {
		return true
	}
	if previous.kind == '=' { // As in <= and >=.
		return before.kind == '<' || before.kind == '>'
	}
	return previous.kind == '<' || previous.kind == '>' && before.kind != '=' && before.kind != '-'
}

// lineEnded says if a value is over because the next word is on another line,
// in a language that needs no sign for that.
func (r *tlsReader) lineEnded(previous, token sourceToken) bool {
	switch previous.kind {
	case wordToken, stringToken, ')', ']', '}':
		return bytes.IndexByte(r.text[previous.end:token.start], '\n') >= 0
	}
	return false
}

// judge adds what a setting shows.
func (r *tlsReader) judge(place tlsPlace, values []tlsValue, adds bool) {
	if len(values) == 0 {
		return
	}
	switch place {
	case groupList:
		r.groups(values, adds)
	case cipherList:
		r.ciphers(values)
	case optionList:
		for _, value := range values {
			if !value.unclear && !value.quoted && noTLS13[value.text] {
				r.add(value.start, "1.2", atRisk("TLS", "", "protocol_configuration", withoutTLS13))
				return
			}
		}
	default:
		r.versions(place, values, adds)
	}
}

var noTLS13 = wordSet("OP_NO_TLSv1_3 SSL_OP_NO_TLSv1_3 WOLFSSL_OP_NO_TLSv1_3 NO_TLSV1_3 no_tlsv1_3")

// codeVersions are the ways to write a version of TLS in code: TLSv1.2,
// VersionTLS12, TLSv1_2, Tls12, TLS1_2_VERSION, TLS_1_2, PROTOCOL_TLSv1_2 and so on.
var codeVersions = regexp.MustCompile(`(?i)^(?:VERSION|CURL_SSLVERSION_(?:MAX_)?|STREAM_CRYPTO_(?:METHOD|PROTO)_|MBEDTLS_SSL_VERSION_|WOLFSSL_|PROTOCOL_)?` +
	`(SSL|TLS)_?V?_?([1-3])(?:[._]?([0-3]))?(?:_VERSION|(?:_CLIENT|_SERVER)?_METHOD|_CLIENT|_SERVER)?$`)

// These programs have numbers for the versions, and code uses them where an old
// library does not have the name.
var (
	curlNumbers    = map[string]string{"1": "1.0", "2": "SSL 2.0", "3": "SSL 3.0", "4": "1.0", "5": "1.1", "6": "1.2", "7": "1.3"}
	windowsNumbers = map[string]string{"48": "SSL 3.0", "192": "1.0", "768": "1.1", "3072": "1.2", "12288": "1.3"}
)

// number reads 3072, 0xC00 and 6L as a version.
func number(text string, versions map[string]string) string {
	if versions == nil || text == "" || text[0] < '0' || text[0] > '9' || len(text) > 8 {
		return ""
	}
	value, err := strconv.ParseInt(strings.TrimRight(text, "lL"), 0, 32)
	if err != nil {
		return ""
	}
	return versions[strconv.FormatInt(value, 10)]
}

// tlsOrder has the versions from old to new.
var tlsOrder = []string{"SSL 2.0", "SSL 3.0", "1.0", "1.1", "1.2", "1.3"}

func (v tlsValue) version() string {
	switch {
	case v.unclear || len(v.text) > 48:
		return ""
	case (v.text == "Tls" || v.text == "Default") && !v.quoted && (v.owner == "SslProtocols" || v.owner == "SecurityProtocolType"):
		return "1.0" // Default is SSL 3.0 and TLS 1.0.
	case strings.HasPrefix(v.text, "MBEDTLS_SSL_MINOR_VERSION_"):
		minor, err := strconv.Atoi(v.text[len("MBEDTLS_SSL_MINOR_VERSION_"):])
		if err != nil || minor < 0 || minor > 4 {
			return ""
		}
		return tlsOrder[minor+1]
	}
	text := v.text
	if v.owner == "TLS" { // TLS.V_1_2 of the HttpClient of Apache.
		text = "TLS" + text
	}
	parts := codeVersions.FindStringSubmatch(text)
	if parts == nil {
		return ""
	}
	major, minor := parts[2], parts[3]
	if strings.EqualFold(parts[1], "SSL") {
		if major == "1" || minor != "" && minor != "0" { // SSLv23 stands for all versions.
			return ""
		}
		return "SSL " + major + ".0"
	}
	if major != "1" {
		return ""
	}
	return "1." + max(minor, "0")
}

// parts are the versions in one value, as in "TLSv1.2,TLSv1.3". known says if
// it holds nothing else. A text that does is a sentence or a pattern, and none
// of it counts.
func (v tlsValue) parts(numbers map[string]string) (texts, versions []string, known bool) {
	if v.unclear {
		return nil, nil, false
	}
	if !v.quoted {
		version := v.version()
		if version == "" {
			version = number(v.text, numbers)
		}
		if version == "" {
			return nil, nil, false
		}
		return []string{v.text}, []string{version}, true
	}
	for _, text := range strings.FieldsFunc(v.text, func(sign rune) bool { return strings.ContainsRune(", +:", sign) }) {
		one := v
		one.text = text
		version := one.version()
		if version == "" && text != "SSLv2Hello" {
			return nil, nil, false
		}
		if version != "" {
			texts, versions = append(texts, text), append(versions, version)
		}
	}
	return texts, versions, true
}

func allowedHere(version string) string { return "TLS " + version + " is allowed" + configuredUnseen }

// versions judges the versions that a setting allows.
func (r *tlsReader) versions(place tlsPlace, values []tlsValue, adds bool) {
	type allowed struct {
		version string
		place   tlsPlace
		start   int
	}
	var numbers map[string]string
	switch {
	case place == curlVersion:
		numbers = curlNumbers
	case r.language == "csharp":
		numbers = windowsNumbers
	}
	var list []allowed
	arguments, unclear := map[int]bool{}, map[int]bool{}
	for _, value := range values {
		texts, versions, known := value.parts(numbers)
		if !known {
			unclear[value.argument] = true
			continue
		}
		arguments[value.argument] = arguments[value.argument] || len(versions) != 0
		for i, version := range versions {
			here := place
			if place == curlVersion {
				if here = lowestVersion; strings.HasPrefix(texts[i], "CURL_SSLVERSION_MAX_") {
					here = highestVersion
				}
			}
			if !slices.ContainsFunc(list, func(other allowed) bool { return other.version == version && other.place == here }) {
				list = append(list, allowed{version, here, value.start})
			}
		}
	}
	newest, open := -1, false
	for _, one := range list {
		newest = max(newest, slices.Index(tlsOrder, one.version))
	}
	for argument, has := range arguments {
		open = open || has && unclear[argument] // Another value beside them can allow more.
	}
	if adds && r.key != "" && (open || len(list) == 0 || newest == len(tlsOrder)-1) {
		r.added[[2]string{r.key, r.owner}], r.added[[2]string{r.key, ""}] = true, true
	}
	for _, one := range list {
		rule := lowestTLS(one.version)[0].sourceRule
		only := false
		if rule.result != engine.AtRisk {
			rule.reason = allowedHere(one.version)
			switch {
			case one.version == "1.3":
			case one.place == highestVersion:
				rule = atRisk("TLS", "", "protocol_configuration", withoutTLS13)
			case one.place == versionList && !open && !adds && tlsOrder[newest] == one.version:
				rule, only = atRisk("TLS", "", "protocol_configuration", withoutTLS13), true
			case one.place == versionAsked:
				rule = atRisk("TLS", "", "protocol_configuration", clientsWithout)
			}
			if one.place == lowestVersion {
				rule.reason = "TLS " + one.version + " is the oldest version allowed" + configuredUnseen
			}
		}
		if place := r.add(one.start, one.version, rule); only && place >= 0 && r.key != "" {
			r.only = append(r.only, tlsOnly{place, r.key, r.owner})
		}
	}
}

// tlsGroups are the names of the older groups, without signs, in small letters.
var tlsGroups = func() map[string]sourceRule {
	groups := map[string]sourceRule{
		"x25519": {algorithm: "X25519"}, "x448": {algorithm: "ECC", parameter: "x448"},
	}
	for size, names := range map[int]string{256: "p256 secp256r1 prime256v1", 384: "p384 secp384r1", 521: "p521 secp521r1"} {
		for _, name := range strings.Fields(names) {
			groups[name] = sourceRule{algorithm: "ECC", parameter: "P-" + strconv.Itoa(size), bits: size}
		}
	}
	for _, size := range []int{256, 384, 512} {
		for _, ending := range []string{"r1", "r1tls13"} {
			groups["brainpoolp"+strconv.Itoa(size)+ending] = sourceRule{algorithm: "ECC", bits: size}
		}
	}
	for _, size := range []int{2048, 3072, 4096, 6144, 8192} {
		groups["ffdhe"+strconv.Itoa(size)] = sourceRule{algorithm: "DH", bits: size}
	}
	return groups
}()

var (
	tlsGroupStart = regexp.MustCompile(`^(?:mbedtls_ssl_iana_tls_group_|nid_x9_62_|nid_|ssl_group_|ssl_curve_|curve)`)
	tlsGroupSigns = strings.NewReplacer("-", "", "_", "")
)

// tlsGroup reads the name of a key exchange group. new says that it is a post
// quantum one.
func tlsGroup(text string) (rule sourceRule, new, known bool) {
	if len(text) > 64 {
		return sourceRule{}, false, false
	}
	name := tlsGroupSigns.Replace(tlsGroupStart.ReplaceAllString(strings.ToLower(text), ""))
	for _, hybrid := range []string{"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"} {
		if strings.EqualFold(name, hybrid) {
			return hybridFinding(hybrid).sourceRule, true, true
		}
	}
	switch name {
	case "mlkem512", "mlkem768", "mlkem1024":
		return newMethod("ML-KEM", name[len("mlkem"):], "key_establishment"), true, true
	case "x25519kyber768draft00":
		// The draft is no longer in use, so it is only named.
		return sourceRule{algorithm: "Kyber", parameter: "768", purpose: "key_establishment", result: engine.Unknown, reason: engine.NamedReason}, true, true
	}
	rule, known = tlsGroups[name]
	rule.purpose = "key_establishment"
	return rule, false, known
}

// groups judges the key exchange groups that a setting allows.
func (r *tlsReader) groups(values []tlsValue, open bool) {
	type allowed struct {
		rule  sourceRule
		start int
	}
	var older, newer []allowed
	arguments, unclear := map[int]bool{}, map[int]bool{}
	for _, value := range values {
		texts := []string{value.text}
		if value.quoted {
			texts = strings.FieldsFunc(value.text, func(sign rune) bool { return strings.ContainsRune(":,/", sign) })
		}
		for i := range texts {
			texts[i] = strings.TrimSpace(texts[i])
		}
		if slices.ContainsFunc(texts, func(text string) bool { return strings.Contains(text, " ") }) {
			unclear[value.argument] = true // A sentence.
			continue
		}
		for _, text := range texts {
			if value.quoted && (text == "" || text[0] == '-' || text[0] == '!') {
				continue // It takes a group out.
			}
			rule, new, known := tlsGroup(strings.Trim(text, "*?+"))
			if value.unclear || !known {
				unclear[value.argument] = true
				continue
			}
			arguments[value.argument] = true
			list := &older
			if new {
				list = &newer
			}
			if !slices.ContainsFunc(*list, func(other allowed) bool { return other.rule == rule }) {
				*list = append(*list, allowed{rule, value.start})
			}
		}
	}
	for argument := range arguments {
		open = open || unclear[argument]
	}
	for _, one := range newer {
		r.add(one.start, "", one.rule)
	}
	for _, one := range older {
		rule := atRisk(one.rule.algorithm, one.rule.parameter, one.rule.purpose, olderGroups)
		if rule.bits = one.rule.bits; open || len(newer) != 0 {
			rule.result, rule.reason = engine.Unknown, engine.NamedReason
		}
		r.add(one.start, "", rule)
	}
}

var (
	// Suites of OpenSSL whose name has no key exchange use that of RSA.
	rsaSuite = regexp.MustCompile(`^(?:(?:MBEDTLS_)?(?:TLS|SSL)_RSA_WITH_.*|(?:AES(?:128|256)(?:-GCM|-CCM8?)?|CAMELLIA(?:128|256)|DES-CBC3|RC4|SEED|IDEA-CBC|NULL)-(?:SHA|SHA256|SHA384|MD5)|(?:.*\+)?K?RSA(?:\+.*)?)$`)
	aesSuite = regexp.MustCompile(`AES[-_]?(128|192|256)?(?:[-_]?(GCM|CCM|CBC|CTR))?`)

	// The names of suites as the standards and OpenSSL write them.
	suiteConstant = regexp.MustCompile(`^(?:MBEDTLS_)?(?:TLS|SSL|TLS13)_(?:(?:[A-Z0-9]+_)+(?:anon_|anon_EXPORT_)?WITH_[A-Z0-9_]+|(?:AES|CHACHA20|SM4)_[A-Z0-9_]+|[A-Z_]+_SCSV)$`)
	suiteName     = regexp.MustCompile(`^(?:[A-Z0-9]+-)+(?:SHA|SHA256|SHA384|MD5|POLY1305|CCM8?|SM3)$`)
)

// suiteSelectors are the words of OpenSSL that stand for many suites.
var suiteSelectors = wordSet("ALL COMPLEMENTOFALL COMPLEMENTOFDEFAULT DEFAULT HIGH MEDIUM LOW EXP EXPORT EXPORT40 EXPORT56 NULL eNULL aNULL FIPS " +
	"RSA kRSA aRSA DH kDH kDHr kDHd kDHE kEDH DHE EDH aDSS DSS ADH ECDH kECDH kECDHe kECDHr kECDHE kEECDH ECDHE EECDH aECDH aECDSA ECDSA AECDH " +
	"AES AES128 AES256 AESGCM AESCCM AESCCM8 CHACHA20 ARIA ARIA128 ARIA256 ARIAGCM CAMELLIA CAMELLIA128 CAMELLIA256 3DES DES RC4 RC2 IDEA SEED " +
	"KRB5 kKRB5 aKRB5 kGOST kGOST18 aGOST aGOST01 aGOST12 GOST89MAC GOST94 GOST12 MD5 SHA SHA1 SHA256 SHA384 PSK kPSK aPSK kRSAPSK kDHEPSK kECDHEPSK SRP SUITEB128 SUITEB128ONLY SUITEB192 TLSv1 TLSv1.0 TLSv1.2 TLSv1.3 SSLv3 SSLv2")

// suite says if a part of a cipher list is one that TLS libraries know.
func suite(text string) bool {
	if suiteConstant.MatchString(text) || suiteName.MatchString(text) {
		return true
	}
	for _, part := range strings.Split(text, "+") {
		if !suiteSelectors[part] {
			return false
		}
	}
	return true
}

// suitesOf are the parts of a cipher list, with their signs. In a text with an
// ordinary word there is none, because it is a sentence with these names. A
// part that is only unknown is left out.
func (r *tlsReader) suitesOf(text string) (parts []string) {
	for name := range settingValues(r.work, strings.Map(func(sign rune) rune {
		if strings.ContainsRune("[]|", sign) { // Suites of one rank in BoringSSL.
			return ':'
		}
		return sign
	}, text)) {
		if at := strings.IndexByte(name, '@'); at >= 0 { // As in HIGH@SECLEVEL=0.
			name = name[:at]
		}
		plain := strings.TrimLeft(name, "!-+")
		switch {
		case plain == "":
		case suite(plain):
			parts = append(parts, strings.ToUpper(name))
		case len(plain) == len(name) && strings.ToUpper(plain) != plain:
			return nil
		}
	}
	return parts
}

// removedBy says which suites a selector such as !RC4 takes out.
var removedBy = map[string]*regexp.Regexp{
	"RC4": regexp.MustCompile(`RC4`), "3DES": regexp.MustCompile(`3DES|DES-CBC3`), "SEED": regexp.MustCompile(`SEED`), "IDEA": regexp.MustCompile(`IDEA`),
	"AES": regexp.MustCompile(`AES`), "AES128": regexp.MustCompile(`AES_?128`), "AES256": regexp.MustCompile(`AES_?256`),
	"AESGCM": regexp.MustCompile(`AES.*GCM`), "CAMELLIA": regexp.MustCompile(`CAMELLIA`), "CHACHA20": regexp.MustCompile(`CHACHA20`),
	"MD5": regexp.MustCompile(`[-_]MD5$`), "SHA": regexp.MustCompile(`[-_]SHA$`), "SHA1": regexp.MustCompile(`[-_]SHA$`), "NULL": regexp.MustCompile(`NULL`), "ENULL": regexp.MustCompile(`NULL`),
	"KRSA": rsaSuite, "RSA": rsaSuite,
}

// ciphers judges a list of cipher suites.
func (r *tlsReader) ciphers(values []tlsValue) {
	type part struct {
		name  string
		start int
	}
	var suites []part
	var list []string
	removed := map[string]bool{}
	var removers []*regexp.Regexp
	sign := ""
	for _, value := range values {
		if value.unclear || !value.quoted && !suiteConstant.MatchString(value.text) {
			sign = ""
			continue // A variable gives nothing.
		}
		text := sign + value.text // As in "HIGH:!" + "RC4-SHA".
		if sign = ""; value.quoted && strings.HasSuffix(text, "!") {
			sign = "!"
		}
		for _, name := range r.suitesOf(text) {
			list = append(list, name)
			switch name[0] {
			case '!', '-':
				if name = name[1:]; !removed[name] {
					removed[name] = true
					if pattern := removedBy[name]; pattern != nil {
						removers = append(removers, pattern)
					}
				}
			case '+':
			default:
				suites = append(suites, part{name, value.start})
			}
		}
	}
	suites = slices.DeleteFunc(suites, func(one part) bool {
		return removed[one.name] || slices.ContainsFunc(removers, func(pattern *regexp.Regexp) bool { return pattern.MatchString(one.name) })
	})
	risks := openSSLRisks(r.work, strings.Join(list, ":"))
	seen := map[sourceRule]bool{}
	for _, one := range suites {
		if !r.work.more() {
			return
		}
		var rules []sourceRule
		here := cipherNameRisks(one.name) & risks
		for _, kind := range cipherKinds {
			if here&kind.bit != 0 {
				rules = append(rules, atRisk(kind.algorithm, "", "protocol_configuration", kind.reason+configuredUnseen))
			}
		}
		if rsaSuite.MatchString(one.name) {
			rules = append(rules, atRisk("RSA", "", "key_establishment", rsaExchange))
		}
		if found := aesSuite.FindStringSubmatch(one.name); found != nil {
			rule := listed("AES", "encryption").in(strings.ToLower(found[2]))
			rule.bits, _ = strconv.Atoi(found[1])
			rules = append(rules, rule)
		}
		if strings.Contains(one.name, "CHACHA20") {
			rules = append(rules, listed("ChaCha20-Poly1305", "encryption"))
		}
		if hash := one.name[max(0, len(one.name)-len("SHA256")):]; hash == "SHA256" || hash == "SHA384" {
			rules = append(rules, listed("SHA-"+hash[3:], "hash"))
		}
		for _, rule := range rules {
			if !seen[rule] {
				seen[rule] = true
				r.add(one.start, "", rule)
			}
		}
	}
}

func findingKey(item engine.Observation) tlsFinding {
	about := item.Purpose + " " + item.Mode + " " + strconv.Itoa(item.Bits)
	if item.Algorithm == "legacy TLS" && item.ProtocolVersion == "" {
		about += item.Reason // Null encryption, no sign in and export ciphers.
	}
	return tlsFinding{item.Line, item.Algorithm, item.Parameter, item.ProtocolVersion, about}
}

// add keeps a finding, unless the line has it already. It gives its place in
// found, or -1.
func (r *tlsReader) add(start int, version string, rule sourceRule) int {
	if (rule.reason == withoutTLS13 || rule.reason == clientsWithout) && r.conditional(start) {
		rule.result, rule.reason = engine.Unknown, dependsOnTLS13
	}
	if r.breaks == nil {
		r.breaks = append(sourceLineBreaks(r.work.ctx, r.content), len(r.content))
	}
	item := rule.observation(r.method, 1+sort.SearchInts(r.breaks, start))
	item.ProtocolVersion = version
	counts := false
	switch {
	case item.Kind == engine.Named || item.Kind == engine.Inventory:
	case rule.algorithm == "TLS" && rule.result == engine.Unknown:
		item.Kind = engine.Inventory // A normal setting.
	default:
		item.Kind, counts = "CONFIGURED", true
	}
	key := findingKey(item)
	if r.known[key] {
		return -1
	}
	if place, again := r.at[key]; again {
		if kind := r.found[place].Kind; !counts || kind != engine.Named && kind != engine.Inventory {
			return -1
		}
		r.found[place] = item // It counts, and the one before was only listed.
		r.counted++
		return place
	}
	if counts {
		r.counted++
	} else if len(r.found)-r.counted > r.limit {
		return -1 // The report says that the list is not complete.
	}
	r.at[key] = len(r.found)
	r.found = append(r.found, item)
	return len(r.found) - 1
}
