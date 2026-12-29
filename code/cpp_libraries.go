// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

// Libraries for C++ choose a method with a type, as in
// CryptoPP::RSASS<PSS, SHA256>::Signer signer(key), or with a text, as in
// Botan::HashFunction::create("SHA-256"). This reader goes through a file once
// more and looks for the types of Botan, Crypto++, Boost.Asio, Poco, jwt-cpp,
// cpp-httplib and gRPC. Such a name counts where an object is made: a variable,
// new, a value of its own or a function of the class. A parameter, a pointer
// and a function that gives back such a type choose nothing.

// cppCall starts the name of such a place in the list of calls. The number
// after it says which of cppUses it is.
const cppCall = "cpp "

// A cppUse is one object that is made or one function of a library.
type cppUse struct {
	library string
	path    []string // The names after the namespace, as in RSASS and Signer.
	types   []string // The last names of the types in <>, as in PSS and SHA256.
	method  string   // A function of an object, as in GenerateRandomWithKeySize.
	given   []cppValue
	bare    bool // A variable without values, as in SHA256 hash;
}

// A cppValue is what is given to a call.
type cppValue struct {
	name   string // The whole name or the number, as in ASN1.secp256r1.
	text   string // An ordinary text.
	inner  string // The first text or number in its brackets, as in EC_Group("secp256r1").
	quoted bool
}

// last is the last part of a name.
func (v cppValue) last() string { return v.name[strings.LastIndexByte(v.name, '.')+1:] }

// says is the text, or the last name when there is none.
func (v cppValue) says() string {
	if v.quoted {
		return v.text
	}
	return v.last()
}

func (u cppUse) at(place int) cppValue {
	if place < len(u.given) {
		return u.given[place]
	}
	return cppValue{}
}

// cppSpaces are the namespaces that no other library has.
var cppSpaces = map[string]string{
	"Botan": "botan", "CryptoPP": "cryptopp", "Poco": "poco", "httplib": "httplib", "grpc": "grpc", "jwt": "jwt",
	"boost.asio.ssl": "asio", "asio.ssl": "asio", "boost.asio": "asio-", "asio": "asio-", "boost": "boost-",
}

var cppWords = [][]byte{
	[]byte("Botan"), []byte("CryptoPP"), []byte("Poco"), []byte("httplib"), []byte("SslCredentials"), []byte("SslServerCredentials"), []byte("asio"), []byte("jwt::"),
}

// cppReader keeps what the names in a file stand for.
type cppReader struct {
	s       *boundSource
	spaces  map[string]string  // What a namespace is, as in namespace ssl = boost::asio::ssl.
	open    []string           // As in using namespace CryptoPP.
	names   map[string]cppName // As in using Botan::RSA_PrivateKey or typedef.
	objects map[string]cppName // The type of each variable.
	own     map[string]bool    // The classes that the file has itself.
}

// A cppName is a type or a function with its library.
type cppName struct {
	library     string
	path, types []string
}

func (n cppName) key() string { return strings.Join(n.path, ".") }

// cppFar is how many tokens of one name or one list are read.
const cppFar = 96

// collectCPP adds the places of these libraries to the calls.
func (s *boundSource) collectCPP() {
	s.cpp = nil
	known := false
	for _, word := range cppWords {
		known = known || bytes.Contains(s.text, word)
	}
	if !known {
		return
	}
	r := &cppReader{s: s, spaces: map[string]string{}, names: map[string]cppName{}, objects: map[string]cppName{}, own: map[string]bool{}}
	c := s.sourceCursor
	c.pos, c.depth, c.peeked = 0, 0, false
	var previous sourceToken
	last := ""
	inside := 0            // How many round brackets are open.
	heading := false       // It is between the word class and the block of the class.
	var before sourceToken // The one before the previous.
	covered := 0           // Where the call ends that shows its curve or group itself.
	for {
		token := c.next()
		switch token.kind {
		case 0:
			slices.SortStableFunc(s.calls, func(a, b sourceCall) int { return a.start - b.start })
			return
		case '#':
			if lineStart(s.text, token.start) {
				end := bytes.IndexByte(s.text[token.end:], '\n')
				if end < 0 {
					return
				}
				c.pos, c.peeked = token.end+end, false
				continue
			}
		case '(':
			inside++
			heading = false
		case ')':
			inside = max(0, inside-1)
			heading = false
		case '=':
			heading = false
		case ';', '{', '}':
			inside = 0
			heading = false
		case wordToken:
			word := c.word(token)
			heading = heading || word == "class" || word == "struct"
			if next := c.peek(); (last == "class" || last == "struct") && (next.kind == '{' || next.kind == ':' || next.kind == wordToken && c.word(next) == "final") {
				r.own[word] = true // Also after using namespace CryptoPP.
			}
			global := previous.kind == '.' && previous.end-previous.start == 2 && (before.end != previous.start || before.kind != wordToken && before.kind != '>') // ::Botan::RSA_PrivateKey
			switch {
			case previous.kind == '.' && !global || previous.kind == '>' && previous.start > 0 && s.text[previous.start-1] == '-':
				r.method(c, word, token, previous)
			case word == "using" || word == "namespace" || word == "typedef":
				if at := r.declares(c, word); at != 0 {
					c.pos, c.peeked = at, false
				}
			default:
				if end := r.place(c, token, last, inside, heading, &covered); end != 0 {
					c.pos, c.peeked = end, false
				}
			}
			before, previous, last = previous, token, word
			continue
		}
		before, previous, last = previous, token, ""
	}
}

func (r *cppReader) add(start int, use cppUse) {
	r.s.calls = append(r.s.calls, sourceCall{start: start, arguments: start, name: cppCall + strconv.Itoa(len(r.s.cpp))})
	r.s.cpp = append(r.s.cpp, use)
}

// path reads a name with its namespaces and types from its first word on.
func (r *cppReader) path(c *sourceCursor, first sourceToken) (path, types []string) {
	path = append(path, c.word(first))
	for range cppFar {
		switch {
		case c.peek().kind == '.' && c.peek().end-c.peek().start == 2:
			look := *c
			look.next()
			if look.peek().kind != wordToken {
				return path, types
			}
			path = append(path, look.word(look.next()))
			*c = look
		case c.peek().kind == '<' && !c.follows(c.peek(), '<') && !c.follows(c.peek(), '='):
			if _, known := r.resolve(path, nil); !known && !cppMakers[path[len(path)-1]] {
				return path, types // A comparison, or a type of no library here.
			}
			look := *c
			found, closed := cppTypes(&look)
			if !closed {
				return path, types
			}
			types = append(types, found...)
			*c = look
		default:
			return path, types
		}
	}
	return path, types
}

// cppTypes reads <CBC_Mode<AES>, 16> and gives the last name of each type.
func cppTypes(c *sourceCursor) (types []string, closed bool) {
	depth := 0
	for range cppFar {
		switch token := c.next(); token.kind {
		case '<':
			depth++
		case '>':
			if depth--; depth == 0 {
				return types, true
			}
		case wordToken:
			_, last, _ := c.dotted(token)
			types = append(types, last)
		case ',', '*', '&', '(', ')', ':', '.':
		default:
			return nil, false
		}
	}
	return nil, false
}

// resolve gives the library of a name, and its path without the namespace.
func (r *cppReader) resolve(path, types []string) (cppName, bool) {
	if known, found := r.names[path[0]]; found {
		if len(known.path)+len(path)+len(known.types)+len(types) > cppFar {
			return cppName{}, false // No library has such a long name.
		}
		return cppName{known.library, append(append([]string{}, known.path...), path[1:]...), append(append([]string{}, known.types...), types...)}, true
	}
	if space, found := r.spaces[path[0]]; found {
		path = append(strings.Split(space, "."), path[1:]...)
	}
	if library, rest := cppSpace(path); library != "" {
		if len(rest) == 0 {
			return cppName{}, false
		}
		return cppName{library, rest, types}, true
	}
	if r.own[path[0]] {
		return cppName{}, false
	}
	for _, space := range r.open {
		if library, rest := cppSpace(append(strings.Split(space, "."), path...)); library != "" && len(rest) != 0 {
			if name := (cppName{library, rest, types}); cppKnown(name) {
				return name, true
			}
		}
	}
	return cppName{}, false
}

// cppSpace takes the namespace of a library off the start of a path.
func cppSpace(path []string) (string, []string) {
	for size := min(3, len(path)); size > 0; size-- {
		if library := cppSpaces[strings.Join(path[:size], ".")]; library != "" && !strings.HasSuffix(library, "-") {
			rest := path[size:]
			for library == "cryptopp" && len(rest) != 0 && (rest[0] == "Weak" || rest[0] == "Weak1" || rest[0] == "donna") {
				rest = rest[1:]
			}
			return library, rest
		}
	}
	return "", nil
}

// declares reads using, namespace and typedef. It gives where to go on.
func (r *cppReader) declares(c sourceCursor, word string) int {
	switch word {
	case "namespace":
		// namespace ssl = boost::asio::ssl;
		if c.peek().kind != wordToken {
			return 0
		}
		first := c.next()
		if c.peek().kind == '=' {
			c.next()
			if c.peek().kind == wordToken {
				path, _ := r.path(&c, c.next())
				if space, known := r.spaces[path[0]]; known {
					path = append(strings.Split(space, "."), path[1:]...)
				}
				r.spaces[c.word(first)] = strings.Join(path, ".")
			}
			return c.pos0()
		}
		if path, _ := r.path(&c, first); c.peek().kind == '{' {
			if library, _ := cppSpace(path); library != "" { // The library itself, or a part of a program in it.
				r.opens(path)
			}
		}
		return 0
	case "using":
		if c.acceptWord("namespace") {
			if c.peek().kind == wordToken {
				path, _ := r.path(&c, c.next())
				if space, known := r.spaces[path[0]]; known {
					path = append(strings.Split(space, "."), path[1:]...)
				}
				r.opens(path)
			}
			return c.pos0()
		}
		if c.peek().kind != wordToken {
			return 0
		}
		first := c.next()
		if c.peek().kind == '=' { // using Encryption = CBC_Mode<AES>::Encryption;
			c.next()
			if c.peek().kind != wordToken {
				return 0
			}
			path, types := r.path(&c, c.next())
			r.alias(&c, c.word(first), path, types)
			return c.pos0()
		}
		path, types := r.path(&c, first)
		if name, found := r.resolve(path, types); found {
			r.names[path[len(path)-1]] = name
		}
		return c.pos0()
	}
	c.acceptWord("typename")
	if c.peek().kind != wordToken {
		return 0
	}
	path, types := r.path(&c, c.next())
	if c.peek().kind == wordToken {
		r.alias(&c, c.word(c.next()), path, types)
	}
	return c.pos0()
}

// opens keeps a namespace whose names can stand alone from here on. Only the
// libraries themselves and their own parts matter, so the list stays short.
func (r *cppReader) opens(path []string) {
	library, rest := cppSpace(path)
	switch name := strings.Join(path, "."); {
	case library == "" && cppSpaces[name] == "":
		return
	case len(rest) != 0 && !cppParts[rest[0]]:
		path = path[:len(path)-len(rest)]
	case len(rest) > 1:
		path = path[:len(path)-len(rest)+1]
	}
	if name := strings.Join(path, "."); !slices.Contains(r.open, name) {
		r.open = append(r.open, name)
	}
}

// cppParts are the parts of these libraries that have types with rules here.
var cppParts = func() map[string]bool {
	parts := map[string]bool{"algorithm": true}
	for _, name := range slices.Concat(slices.Collect(maps.Keys(botanTypes)), slices.Collect(maps.Keys(pocoTypes))) {
		if first, _, more := strings.Cut(name, "."); more {
			parts[first] = true
		}
	}
	return parts
}()

// alias keeps a name for a type, when nothing else than the type is there.
func (r *cppReader) alias(c *sourceCursor, short string, path, types []string) {
	if name, found := r.resolve(path, types); found && c.peek().kind == ';' {
		r.names[short] = name
	}
}

// pos0 is where the next token starts.
func (c *sourceCursor) pos0() int {
	if c.peeked {
		return c.ahead.start
	}
	return c.pos
}

// cppMakers are the functions that make an object of the type in <>.
var cppMakers = wordSet("make_unique make_shared make_unique_for_overwrite")

// place looks at a name that can start a type or a function. last is the word
// before it, and heading says that a class stands before it, as in class Key :
// public Botan::RSA_PrivateKey. It gives where to go on, or 0 for right after
// the name.
func (r *cppReader) place(c sourceCursor, token sourceToken, last string, inside int, heading bool, covered *int) int {
	path, types := r.path(&c, token)
	made := path[len(path)-1]
	if cppMakers[made] && len(types) != 0 {
		// The path of the type itself is needed, so it is read again.
		look := r.s.lookahead(token.end)
		for look.peek().kind != '<' && look.peek().kind != 0 {
			look.next()
		}
		if look.accept('<') && look.peek().kind == wordToken {
			inner := look.next()
			start := inner.start
			path, types = r.path(&look, inner)
			if name, found := r.resolve(path, types); found && c.peek().kind == '(' {
				open := c.next()
				if cppMakesKey(name) {
					*covered = max(*covered, r.closing(open.end))
				}
				r.add(start, cppUse{library: name.library, path: name.path, types: name.types, given: r.values(open.end)})
				return c.pos0()
			}
		}
		return 0
	}
	name, found := r.resolve(path, types)
	if !found {
		return 0
	}
	use := cppUse{library: name.library, path: name.path, types: name.types}
	end := c.pos0()
	if token.start < *covered && (cppGroup(name) || name.library == "cryptopp" && name.path[0] == "ASN1") {
		return end // It is a part of the call around it, which shows it.
	}
	switch next := c.peek(); next.kind {
	case '(', '{':
		if next.kind == '{' && (heading || last == "class" || last == "struct" || last == "enum" || last == "namespace") {
			return end
		}
		if use.given = r.values(next.end); cppMakesKey(name) {
			*covered = max(*covered, r.closing(next.end))
		}
		r.add(token.start, use)
	case ')', ',', ';', '>':
		if last == "new" { // new SHA256
			use.bare = true
			r.add(token.start, use)
		}
	case '*', '&':
		c.next()
		for c.accept('*') || c.accept('&') || c.acceptWord("const") {
		}
		if c.peek().kind == wordToken {
			r.objects[c.word(c.next())] = name
		}
	case wordToken:
		if last == "friend" || last == "class" || last == "struct" || last == "return" || last == "operator" {
			return end
		}
		variable := c.word(c.next())
		if variable == "const" || c.peek().kind == '.' { // Botan::SHA_256 Maker::make()
			return end
		}
		r.objects[variable] = name
		switch after := c.peek(); after.kind {
		case ';', '[':
			if inside == 0 {
				use.bare = true
				r.add(token.start, use)
			}
		case ',', ')', '=':
			if inside == 0 && after.kind == ',' {
				use.bare = true
				r.add(token.start, use)
			}
		case '(', '{':
			if after.kind == '(' && r.isFunction(after.end) {
				return end
			}
			if use.given = r.values(after.end); cppMakesKey(name) {
				*covered = max(*covered, r.closing(after.end))
			}
			use.bare = len(use.given) == 0
			r.add(token.start, use)
		}
	}
	return end
}

// closing is where the brackets end that were opened right before a position.
func (r *cppReader) closing(position int) int {
	c := r.s.lookahead(position)
	for depth := 1; ; {
		switch token := c.next(); token.kind {
		case 0:
			return position
		case '(', '{', '[':
			depth++
		case ')', '}', ']':
			if depth--; depth == 0 {
				r.s.read += uint(token.end - position)
				return token.end
			}
		}
	}
}

// isFunction tells Type name(Other &value) from Type name(value): the first one
// only declares a function. Empty brackets do so as well.
func (r *cppReader) isFunction(position int) bool {
	c := r.s.lookahead(position)
	defer func() { r.s.read += uint(argumentBytes - c.left) }()
	if c.peek().kind == ')' {
		return true
	}
	depth := 1
	var previous sourceToken
	for depth > 0 {
		token := c.next()
		switch token.kind {
		case 0:
			return true
		case '(', '{', '[':
			depth++
		case ')', '}', ']':
			depth--
			if depth == 0 && (previous.kind == '&' || previous.kind == '*') {
				return true // make(const Key &)
			}
		case wordToken:
			if word := c.word(token); depth == 1 && (word == "const" || previous.kind == wordToken && string(c.text[previous.start:previous.end]) != "new") {
				return true // make(int size)
			}
			if depth == 1 && previous.kind == '>' && c.text[previous.end-1] == '>' && previous.start > 0 && c.text[previous.start-1] != '-' {
				return true // make(std::vector<int> all)
			}
			if depth == 1 && (previous.kind == '&' || previous.kind == '*') && r.typeBefore(previous.start) {
				return true // make(Key &key)
			}
		}
		previous = token
	}
	return c.peek().kind == '{' || c.peek().kind == wordToken
}

// typeBefore says if a & or a * belongs to a type, as in Key &key. Between two
// values there is a blank on both sides of it.
func (r *cppReader) typeBefore(sign int) bool {
	text := r.s.text
	if sign == 0 || sign+1 >= len(text) {
		return false
	}
	before, after := text[sign-1], text[sign+1]
	return sourceWord(before) && !sourceWord(after) || before == ' ' && sourceWord(after) && sign > 1 && sourceWord(text[sign-2])
}

// values reads what is given to a call.
func (r *cppReader) values(position int) (list []cppValue) {
	c := r.s.lookahead(position)
	defer func() { r.s.read += uint(argumentBytes - c.left) }()
	for len(list) < 12 {
		kind := c.peek().kind
		if kind == 0 || kind == ')' || kind == '}' {
			return list
		}
		var value cppValue
		depth := 0
		for c.accept('*') || c.accept('&') {
		}
		for first := true; ; first = false {
			next := c.peek().kind
			if next == 0 || depth == 0 && (next == ',' || next == ')' || next == '}') {
				break
			}
			switch token := c.next(); token.kind {
			case '(', '[', '{':
				depth++
			case ')', ']', '}':
				depth--
			case wordToken:
				name, last, _ := c.dotted(token)
				if first {
					value.name = name
				} else if value.inner == "" && depth != 0 {
					value.inner = last
				}
			case stringToken:
				text, _ := c.literal(token)
				if first && (c.peek().kind == ',' || c.peek().kind == ')' || c.peek().kind == '}') {
					value.text, value.quoted = text, text != ""
				} else if value.inner == "" {
					value.inner = text
				}
			}
		}
		list = append(list, value)
		if !c.accept(',') {
			return list
		}
	}
	return list
}

// cppMethods are the functions that make or read a key in Crypto++.
var cppMethods = wordSet("GenerateRandomWithKeySize GenerateRandom Initialize Load LoadPrivateKey BERDecode BERDecodePrivateKey BERDecodePublicKey AssignFrom DEREncode")

// method looks at a function of an object, as in key.Initialize(random, 2048).
func (r *cppReader) method(c sourceCursor, word string, token, previous sourceToken) {
	if !cppMethods[word] || c.peek().kind != '(' {
		return
	}
	at := previous.start
	if previous.kind == '>' {
		at--
	}
	object, start := r.objectBefore(at)
	name, known := r.objects[object]
	if !known && word != "GenerateRandomWithKeySize" || known && name.library != "cryptopp" {
		return
	}
	open := c.next()
	r.add(start, cppUse{library: "cryptopp", path: name.path, types: name.types, method: word, given: r.values(open.end)})
}

// objectBefore is the first name of what a function is called on, as key in
// key.AccessKey().Initialize(...).
func (r *cppReader) objectBefore(at int) (string, int) {
	text := r.s.text
	name, start := "", at
	for steps := 0; steps < 4 && at > 0; steps++ {
		for at > 0 && (text[at-1] == ' ' || text[at-1] == '\n' || text[at-1] == '\r' || text[at-1] == '\t') {
			at--
		}
		if at > 1 && text[at-1] == ')' && text[at-2] == '(' {
			at -= 2
		}
		end := at
		for at > 0 && sourceWord(text[at-1]) {
			at--
		}
		if at == end {
			break
		}
		name, start = string(text[at:end]), at
		switch {
		case at > 0 && text[at-1] == '.':
			at--
		case at > 1 && text[at-1] == '>' && text[at-2] == '-':
			at -= 2
		default:
			return shortened(name), start
		}
	}
	return shortened(name), start
}

// cppRules is what one of these places shows.
func cppRules(use cppUse) []sourceRule {
	switch use.library {
	case "botan":
		return botanRules(use)
	case "cryptopp":
		return cryptoppRules(use)
	case "asio":
		if use.path[0] == "context" && len(use.path) == 1 {
			return []sourceRule{connectsTLS}
		}
	case "httplib":
		if len(use.path) == 1 && (use.path[0] == "SSLClient" || use.path[0] == "SSLServer") {
			return []sourceRule{connectsTLS}
		}
	case "grpc":
		if last := use.path[len(use.path)-1]; last == "SslCredentials" || last == "SslServerCredentials" || last == "TlsCredentials" || last == "TlsServerCredentials" {
			return []sourceRule{connectsTLS}
		}
	case "jwt":
		if len(use.path) == 2 && use.path[0] == "algorithm" {
			name := strings.ToUpper(use.path[1])
			switch {
			case name == "ED25519", name == "ED448", name == "ES256K":
				name = map[string]string{"ED25519": "Ed25519", "ED448": "Ed448", "ES256K": "ES256K"}[name]
			}
			if rule, known := jwtMethod(name); known {
				return []sourceRule{rule}
			}
			rules, _ := joseMethod(name)
			return rules
		}
	case "poco":
		return pocoRules(use)
	}
	return nil
}

// cppKnown says if a library has a type or a function of this name, so that
// using namespace can stand for it.
func cppKnown(name cppName) bool {
	switch name.library {
	case "botan":
		_, known := botanTypes[name.key()]
		return known || botanClass.MatchString(name.key())
	case "cryptopp":
		return name.path[0] == "ASN1" || cryptoppType(name.path[0])
	case "asio":
		return name.key() == "context"
	case "httplib":
		return strings.HasPrefix(name.key(), "SSL")
	case "poco":
		_, known := pocoTypes[name.key()]
		return known
	case "grpc":
		return strings.HasSuffix(name.key(), "Credentials")
	case "jwt":
		return name.path[0] == "algorithm"
	}
	return false
}

// cppGroup says if a type is only a curve or a group.
func cppGroup(name cppName) bool {
	return name.library == "botan" && (name.path[0] == "EC_Group" || name.path[0] == "DL_Group")
}

// cppMakesKey says if a type shows the curve or the group that it is given.
func cppMakesKey(name cppName) bool {
	return name.library == "botan" && (strings.HasSuffix(name.path[0], "Key") || name.path[0] == "create_ec_private_key") || name.library == "cryptopp"
}

// pocoTypes are the classes of Poco.
var pocoTypes = map[string][]sourceRule{
	"Net.Context": {connectsTLS}, "Net.HTTPSClientSession": {connectsTLS}, "Net.SecureStreamSocket": {connectsTLS}, "Net.SecureServerSocket": {connectsTLS},
	"Net.SecureSMTPClientSession": {connectsTLS}, "Net.FTPSClientSession": {connectsTLS},
	"Crypto.RSAKey": {cKey("RSA", engine.KeyLoading)[0]}, "Crypto.ECKey": {cKey("EC", engine.KeyLoading)[0]}, "Crypto.EVPPKey": nil,
	"Crypto.RSADigestEngine": {cRSASigns.padded(paddingPKCS1)}, "Crypto.ECDSADigestEngine": {cCurveSigns}, "Crypto.X509Certificate": {byKey(engine.KeyLoading)},
	"Crypto.CipherKey": nil, "Crypto.DigestEngine": nil,
	"MD4Engine": {hashRule("MD4")}, "MD5Engine": {hashRule("MD5")}, "SHA1Engine": {hashRule("SHA-1")}, "SHA2Engine": {listed("SHA-256", "hash")},
	"SHA2Engine224": {listed("SHA-224", "hash")}, "SHA2Engine256": {listed("SHA-256", "hash")}, "SHA2Engine384": {listed("SHA-384", "hash")}, "SHA2Engine512": {listed("SHA-512", "hash")},
	"HMACEngine": nil, "PBKDF2Engine": {listed("PBKDF2", "key_derivation")},
}

func pocoRules(use cppUse) []sourceRule {
	if use.path[len(use.path)-1] == "EVPPKey" { // EVPPKey("prime256v1") makes a key, and EVPPKey(certificate) reads one.
		if len(use.given) == 1 && use.given[0].quoted {
			return []sourceRule{cCurveKey.curved(use.given[0].text)}
		}
		return []sourceRule{byKey(engine.KeyLoading)}
	}
	rules, known := pocoTypes[strings.Join(use.path, ".")]
	if !known || use.bare && strings.HasSuffix(use.path[0], "Net") {
		return nil
	}
	rules = append([]sourceRule{}, rules...)
	first := use.at(0)
	switch use.path[len(use.path)-1] {
	case "RSAKey": // RSAKey(RSAKey::KL_2048, RSAKey::EXP_LARGE)
		if size, makes := strings.CutPrefix(first.last(), "KL_"); makes {
			return []sourceRule{cRSAKey.sizedAs(cNumber(size))}
		}
	case "ECKey":
		if first.quoted && len(use.given) == 1 {
			return []sourceRule{cCurveKey.curved(first.text)}
		}
	case "RSADigestEngine", "ECDSADigestEngine":
		if old := oldHash(use.at(1).text); old != "" {
			rules = append(rules, atRisk(old, "", "signature", jsLegacyHash))
		}
	case "CipherKey":
		if first.quoted {
			return cipherShown(first.text)
		}
		return []sourceRule{chosen("encryption")}
	case "DigestEngine":
		if !first.quoted {
			return []sourceRule{chosen("hash")}
		}
		if old := oldHash(first.text); old != "" {
			return []sourceRule{hashRule(old)}
		}
		if newer := newerHash(first.text); newer != "" {
			return []sourceRule{listed(newer, "hash")}
		}
	case "SHA2Engine":
		if newer := newerHash(first.last()); newer != "" { // SHA2Engine(SHA2Engine::SHA_512)
			return []sourceRule{listed(newer, "hash")}
		}
	case "HMACEngine":
		if len(use.types) != 0 {
			return otherNamed("HMAC-" + strings.ToUpper(strings.TrimSuffix(use.types[0], "Engine")))
		}
		return []sourceRule{listed("HMAC", "mac")}
	}
	return rules
}
