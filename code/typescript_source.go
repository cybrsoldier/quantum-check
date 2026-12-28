// SPDX-License-Identifier: Apache-2.0

package code

import (
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

type scriptImportName struct{ local, name string }

// bindModule keeps what names from a module stand for. An empty name is the
// module itself.
func (s *boundSource) bindModule(module string, names []scriptImportName) {
	module = plainModule(module)
	if strings.HasPrefix(module, "jose/") {
		module = "jose" // import { SignJWT } from 'jose/jwt/sign'
	}
	path := "module:" + module
	if isNodeCrypto(module) {
		path = "crypto"
	}
	for _, one := range names {
		if noble := nobleBinding(module, one.name); noble != "" {
			s.bind(one.local, noble)
			continue
		}
		if one.name == "" || one.name == "default" {
			s.bind(one.local, path)
		} else {
			s.bind(one.local, within(path, one.name))
		}
	}
}

// importNames reads { a, b as c }, { a, b: c } or { a: { b } } after its
// opening bracket. In the last one the name of b is a.b.
func (c *sourceCursor) importNames(list []scriptImportName, types bool) ([]scriptImportName, bool) {
	for !c.accept('}') {
		token := c.next()
		name, plain := c.literal(token)
		if token.kind == wordToken {
			name, plain = c.word(token), true
		}
		if !plain {
			return list, false
		}
		onlyType := types
		if look := *c; name == "type" && look.peek().kind == wordToken && !look.acceptWord("as") {
			onlyType = true
			name = c.word(c.next())
		}
		local := name
		if c.acceptWord("as") || c.accept(':') {
			if c.accept('{') {
				// Each of them needs its own bracket, so this ends with the text.
				inner, whole := c.importNames(nil, onlyType)
				if !whole || len(name) >= longestName {
					return list, false
				}
				for _, one := range inner {
					list = append(list, scriptImportName{one.local, shortened(name + "." + one.name)})
				}
				if !c.accept(',') && c.peek().kind != '}' {
					return list, false
				}
				continue
			}
			if c.peek().kind != wordToken {
				return list, false
			}
			local = c.word(c.next())
		}
		if !onlyType {
			list = append(list, scriptImportName{local, name})
		}
		if !c.accept(',') && c.peek().kind != '}' {
			return list, false
		}
	}
	return list, true
}

func (s *boundSource) scriptImport() bool {
	look := s.sourceCursor
	var names []scriptImportName
	types := false
	if after := look; after.acceptWord("type") && !after.acceptWord("from") && after.peek().kind != ',' && after.peek().kind != '=' {
		look, types = after, true
	}
	if token := look.peek(); token.kind == wordToken {
		look.next()
		names = append(names, scriptImportName{local: look.word(token)})
		if look.accept('=') {
			module, plain := look.required()
			if plain {
				s.bindModule(module, names)
				s.sourceCursor = look
			}
			return plain
		}
		look.accept(',')
	}
	switch look.peek().kind {
	case '*':
		look.next()
		if look.acceptWord("as") && look.peek().kind == wordToken {
			names = append(names, scriptImportName{local: look.word(look.next())})
		}
	case '{':
		look.next()
		var whole bool
		if names, whole = look.importNames(names, types); !whole {
			return false
		}
	}
	if !look.acceptWord("from") {
		return false
	}
	module, plain := look.literal(look.next())
	if !plain {
		return false
	}
	if !types {
		s.bindModule(module, names)
	}
	s.sourceCursor = look
	return true
}

// required reads require('module').
func (c *sourceCursor) required() (string, bool) {
	if !c.acceptWord("require") || !c.accept('(') {
		return "", false
	}
	module, plain := c.literal(c.next())
	return module, plain && c.accept(')')
}

// awaited reads await import('module'), or require('module').
func (c *sourceCursor) awaited() (string, bool) {
	if !c.acceptWord("await") {
		return c.required()
	}
	if !c.acceptWord("import") || !c.accept('(') {
		return "", false
	}
	module, plain := c.literal(c.next())
	return module, plain && c.accept(')')
}

// requiredCall reads the rest of require('crypto').createHash( up to the
// bracket, and gives the name of the call. The name require then stands for
// the module, and require:md5 for another package that we know.
func (s *boundSource) requiredCall() (sourceToken, string, bool) {
	look := s.sourceCursor
	if !look.accept('(') {
		return sourceToken{}, "", false
	}
	module, plain := look.literal(look.next())
	method := look.next()
	if !plain || method.kind != ')' {
		return sourceToken{}, "", false
	}
	if !isNodeCrypto(module) {
		module = plainModule(module)
		name, path := "require:"+strings.ReplaceAll(module, ".", "_"), "module:"+module
		holds, parts := path, ""
		for look.accept('.') {
			if method = look.next(); method.kind != wordToken || len(path) >= longestName {
				return sourceToken{}, "", false
			}
			parts += "." + look.word(method)
			path = holds + parts
		}
		if look.peek().kind != '(' || !scriptKnown(path) {
			return sourceToken{}, "", false
		}
		s.sourceCursor = look
		if len(s.names[name]) == 0 {
			s.bind(name, holds)
		}
		return method, name + parts, true
	}
	if !look.accept('.') {
		return sourceToken{}, "", false
	}
	method = look.next()
	if method.kind != wordToken || !(nodeCalls[look.word(method)] || scriptKnown("crypto."+look.word(method))) || look.peek().kind != '(' {
		return sourceToken{}, "", false
	}
	s.sourceCursor = look
	if len(s.names["require"]) == 0 {
		s.bind("require", "crypto")
	}
	return method, "require." + s.word(method), true
}

// scriptConstant reads const a = require('b'), const a = await import('b'),
// const { a, b: c } = require('d'), const a = promisify(b.c)
// and const { a } = crypto or const { md, pki } = forge, when that name is an
// imported module or a part of one.
func (s *boundSource) scriptConstant() bool {
	look := s.sourceCursor
	var names []scriptImportName
	switch token := look.next(); token.kind {
	case wordToken:
		names = append(names, scriptImportName{local: look.word(token)})
		if look.accept(':') { // const ECPair: ECPairAPI = ECPairFactory(ecc)
			if kind := look.next(); kind.kind != wordToken {
				return false
			} else {
				look.dotted(kind)
			}
		}
	case '{':
		var whole bool
		if names, whole = look.importNames(nil, false); !whole {
			return false
		}
	default:
		return false
	}
	if !look.accept('=') {
		return false
	}
	if path, found := look.promised(s); found && len(names) == 1 && names[0].name == "" {
		if len(s.names[names[0].local]) == 0 {
			s.partOf(names[0].local)
		}
		s.bind(names[0].local, path)
		s.sourceCursor = look
		return true
	}
	module, plain := "", false
	if token := look.peek(); token.kind == wordToken && look.word(token) != "require" && look.word(token) != "await" {
		look.next()
		bound := s.names[look.word(token)]
		next := look.peek().kind
		if part, found := strings.CutPrefix(strings.Join(bound, " "), "module:"); found && len(bound) == 1 && !s.hidden[look.word(token)] {
			return s.scriptPart(look, names, part)
		}
		module, plain = "crypto", len(bound) == 1 && bound[0] == "crypto" && !s.hidden[look.word(token)] &&
			(next == wordToken || strings.IndexByte("\x00;,)}", next) >= 0)
	} else {
		single := token.kind == wordToken && len(names) == 1 && names[0].name == ""
		module, plain = look.awaited()
		// const EC = require('elliptic').ec
		for plain && single && len(names[0].name) < longestName && look.accept('.') {
			part := look.next()
			if part.kind != wordToken {
				return false
			}
			names[0].name = strings.TrimPrefix(names[0].name+"."+look.word(part), ".")
		}
	}
	if next := look.peek().kind; !plain || strings.IndexByte(".(?[", next) >= 0 {
		return false
	}
	s.bindModule(module, names)
	s.sourceCursor = look
	return true
}

// promised reads promisify(crypto.scrypt) or util.promisify(jwt.sign), and
// gives the call that it stands for. It moves only when it finds one.
func (c *sourceCursor) promised(s *boundSource) (string, bool) {
	look := *c
	if look.acceptWord("util") && !look.accept('.') || !look.acceptWord("promisify") {
		return "", false
	}
	path, _, _, found := look.promisedCall(s)
	if !found || strings.IndexByte(".(?[", look.peek().kind) >= 0 {
		return "", false
	}
	*c = look
	return path, true
}

// promisedCall reads the call in the brackets of promisify, by its whole path
// and by its name in the file, and where its last word is.
func (c *sourceCursor) promisedCall(s *boundSource) (path, name string, method sourceToken, found bool) {
	if !c.accept('(') {
		return "", "", method, false
	}
	method = c.next()
	name = c.word(method)
	if method.kind != wordToken || s.hidden[name] || len(s.names[name]) != 1 {
		return "", "", method, false
	}
	path = s.names[name][0]
	for c.accept('.') {
		if method = c.next(); method.kind != wordToken || len(path) >= longestName {
			return "", "", method, false
		}
		path += "." + c.word(method)
		name += "." + c.word(method)
	}
	node, _ := strings.CutPrefix(path, "crypto.")
	return path, name, method, c.accept(')') && (scriptKnown(path) || nodeCalls[node])
}

// promisedAt reads promisify(crypto.generateKeyPair)('rsa', options), which
// makes the call at once. word is the first one of it.
func (s *boundSource) promisedAt(word string) (method sourceToken, name string, found bool) {
	look := s.sourceCursor
	if word == "util" && !(look.accept('.') && look.acceptWord("promisify")) {
		return method, "", false
	}
	_, name, method, found = look.promisedCall(s)
	if !found || look.peek().kind != '(' {
		return method, "", false
	}
	s.sourceCursor = look
	return method, name, true
}

// scriptFactories are calls that give the calls of a package.
var scriptFactories = map[string]string{
	"module:ecpair": "module:ecpair", "module:ecpair.ECPairFactory": "module:ecpair", "module:ecpair.default": "module:ecpair",
	"module:bip32": "module:bip32", "module:bip32.BIP32Factory": "module:bip32", "module:bip32.default": "module:bip32",
}

// partOf keeps that a name got its value from a part of a package.
func (s *boundSource) partOf(name string) {
	if s.parts == nil {
		s.parts = map[string]bool{}
	}
	s.parts[name] = true
}

// scriptPart reads the rest of const { md, pki } = forge or const pki =
// forge.pki, after the first name behind the sign. It keeps only parts of the
// packages that we know, and leaves anything else to the reader.
func (s *boundSource) scriptPart(look sourceCursor, names []scriptImportName, module string) bool {
	path := "module:" + module
	for look.accept('.') {
		part := look.next()
		if part.kind != wordToken || len(path) >= longestName {
			return false
		}
		path += "." + look.word(part)
	}
	if made := scriptFactories[path]; made != "" && look.peek().kind == '(' && len(names) == 1 && names[0].name == "" {
		path = made // const ECPair = ECPairFactory(ecc)
	} else if next := look.peek().kind; next != wordToken && strings.IndexByte("\x00;,)}", next) < 0 || !scriptLibrary(path) {
		return false
	}
	for _, one := range names {
		if len(s.names[one.local]) == 0 {
			s.partOf(one.local)
		}
		if one.name == "" {
			s.bind(one.local, path)
		} else {
			s.bind(one.local, within(path, one.name))
		}
	}
	s.sourceCursor = look
	return true
}

// scriptNames follows what the file gives a value or a parameter. An imported
// name in brackets is a parameter when a body, an arrow or a type follows
// them, and a variable when = follows or const comes before.
type scriptNames struct {
	open  []scriptBracket // The first one is the file itself.
	names []string        // Imported names in the open brackets.
	more  int             // Brackets beyond the limit, which are only counted.
}

type scriptBracket struct {
	kind     byte
	names    int  // How many names were there before.
	call     int  // The call it belongs to, plus one.
	control  bool // It belongs to an if, a while and so on.
	declare  bool // It comes right after const, let or var.
	variable bool // This statement started with const, let or var.
	value    bool // After an = sign, up to the next comma.
	typed    bool // After a colon, up to the next comma or = sign.
	choices  int  // a ? b : c, before the colon.
}

const scriptBrackets = 1 << 16

var scriptModifiers = wordSet("private public protected readonly static declare override accessor")

func (f *scriptNames) see(s *boundSource, token sourceToken, at place) {
	if len(f.open) == 0 {
		f.open = append(f.open, scriptBracket{})
	}
	here := &f.open[len(f.open)-1]
	switch token.kind {
	case '(', '[', '{':
		if len(f.open) == scriptBrackets {
			f.more++
			return
		}
		bracket := scriptBracket{kind: token.kind, names: len(f.names)}
		switch at.last {
		case "if", "while", "switch", "with":
			bracket.control = true
		case "const", "let", "var":
			bracket.declare = true
		}
		if n := len(s.calls); n != 0 && s.calls[n-1].arguments == token.end {
			bracket.call = n
		}
		f.open = append(f.open, bracket)
	case ')', ']', '}':
		if f.more != 0 {
			f.more--
		} else if len(f.open) > 1 {
			f.close(s, token)
		}
	case ',':
		here.value, here.typed = false, false
	case ';':
		here.value, here.typed, here.variable, here.choices = false, false, false, 0
	case '=':
		if s.assigns(token) {
			here.value, here.typed = true, false
		}
	case '?':
		// Not a?: b, a ?? b or a?.b.
		if at.previous != '?' && !s.follows(token, ':') && !s.follows(token, '?') && !s.follows(token, '.') {
			here.choices++
		}
	case ':':
		if here.choices > 0 {
			here.choices--
		} else if here.kind == '(' {
			here.typed = true
		}
	case wordToken:
		f.word(s, at, here)
	}
}

func (f *scriptNames) close(s *boundSource, token sourceToken) {
	bracket, next := f.open[len(f.open)-1], s.peek()
	f.open = f.open[:len(f.open)-1]
	outside := f.open[len(f.open)-1]
	arrow := next.kind == '=' && s.follows(next, '>')
	declares := bracket.declare || s.assigns(next)
	if token.kind == ')' {
		typed := next.kind == ':' && outside.choices == 0
		declares = !bracket.control && (arrow || next.kind == '{' || typed)
		if bracket.call != 0 && (next.kind == '{' || typed) {
			s.calls[bracket.call-1].after = next.kind
		}
	}
	if declares {
		for _, name := range f.names[bracket.names:] {
			s.hide(name)
		}
	}
	if declares || token.kind == ')' || outside.value || outside.typed {
		f.names = f.names[:bracket.names]
	}
}

func (f *scriptNames) word(s *boundSource, at place, here *scriptBracket) {
	switch at.word {
	case "const", "let", "var":
		here.variable = here.variable || at.last != "as"
	}
	switch at.last {
	case "const", "let", "var", "function", "class", "enum", "namespace":
		s.hide(at.word)
		return
	}
	if !at.bare || at.last == "typeof" {
		return
	}
	next := s.peek()
	switch {
	case next.kind == '=' && !s.follows(next, '='): // crypto = x and crypto => x
		if here.kind != '{' || !scriptModifiers[at.last] {
			s.hide(at.word)
		}
	case next.kind == ':' && at.previous == ',' && here.variable:
		s.hide(at.word) // const a = 1, crypto: Type = x
	case here.value || here.typed || next.kind == ':' && here.kind == '{':
		// A default value, a type or the key of an object.
	case len(f.open) > 1:
		f.names = append(f.names, at.word)
	}
}

func (s *boundSource) scriptRules(path string, call sourceCall, arguments []sourceArgument) []sourceRule {
	if rest, found := strings.CutPrefix(path, nobleModule); found {
		// kem.ml_kem768.keygen(), where the module is kem.
		module, call, _ := strings.Cut(strings.Replace(rest, ".js.", ".", 1), ".")
		name, method, _ := strings.Cut(call, ".")
		noble := nobleBinding(module, name)
		if name == "" || noble == "" {
			return nil
		}
		path = noble + "." + method
	}
	if noble, found := strings.CutPrefix(path, nobleName); found {
		name, method, _ := strings.Cut(noble, ".")
		rule, known := postQuantumMethod(name)
		if !known || !nobleCalls[method] {
			return nil
		}
		if method == "keygen" {
			rule = rule.making()
		}
		return []sourceRule{rule}
	}
	method := strings.TrimPrefix(path, "crypto.")
	switch method {
	case "createDiffieHellman", "createDiffieHellmanGroup", "getDiffieHellman":
		text := ""
		if len(arguments) != 0 && arguments[0].plain {
			text = arguments[0].text
		}
		return []sourceRule{nodeGroup(method, text)}
	}
	if len(arguments) == 0 {
		return []sourceRule{{purpose: "unknown", result: engine.Unknown, reason: jsArgumentMissing}}
	}
	if arguments[0].quoted && !arguments[0].plain {
		if rule, known := nodeStartRule(method, arguments[0].text); known {
			return []sourceRule{rule}
		}
	}
	named := algorithmName(arguments[0].text)
	if arguments[0].quoted && named != "" && (!arguments[0].plain || method == "createHash") {
		reason := jsHashUncertain
		if !arguments[0].plain {
			reason = jsArgumentComputed
		}
		if arguments[0].plain && ofToday[named] != "" {
			return nil // createHash('sha256') is for the inventory.
		}
		return []sourceRule{{algorithm: named, purpose: "unknown", result: engine.Unknown, reason: reason}}
	}
	if !arguments[0].quoted || !arguments[0].plain {
		return []sourceRule{{purpose: "unknown", result: engine.Unknown, reason: jsArgumentComputed}}
	}
	name := strings.ToLower(arguments[0].text)
	switch method {
	case "createHmac", "createSign", "createVerify":
		return nodeHashRules(method, name)
	case "generateKeyPair", "generateKeyPairSync":
		rule, known := nodeKeyRule(name)
		if !known {
			return nil
		}
		switch name {
		case "rsa", "rsa-pss", "dsa":
			rule.bits = keySize(s.option(call, "modulusLength", false))
		case "ec":
			rule.parameter, rule.bits = namedCurve(strings.ToLower(s.option(call, "namedCurve", true)))
		}
		return []sourceRule{rule}
	case "createECDH":
		rule := atRisk("ECC", "", "key_establishment", jsECDH)
		rule.parameter, rule.bits = namedCurve(name)
		return []sourceRule{rule}
	}
	return nil
}

// option reads a plain value from the object that is the second argument. Two
// values, or an object that takes in another one, give none.
func (s *boundSource) option(call sourceCall, name string, quoted bool) string {
	return s.optionAt(call, 1, name, quoted)
}

// optionAt reads it from the first argument, or from the second one.
func (s *boundSource) optionAt(call sourceCall, place int, name string, quoted bool) string {
	c := s.lookahead(call.arguments)
	defer func() { s.read += uint(c.pos - call.arguments) }()
	if place == 1 {
		c.next()
		if c.acceptWord("as") {
			for c.peek().kind != ',' && c.peek().kind != 0 {
				c.next()
			}
		}
		if !c.accept(',') {
			return ""
		}
	}
	if !c.accept('{') {
		return ""
	}
	value, nested := "", 0
	for first := true; ; {
		token := c.next()
		switch token.kind {
		case 0:
			return ""
		case '(', '[', '{':
			nested++
		case ')', ']', '}':
			if nested == 0 {
				return value
			}
			nested--
		case ',':
			first = nested == 0
			continue
		case '.':
			if first && nested == 0 {
				return ""
			}
		case wordToken, stringToken:
			key, plain := c.literal(token)
			if token.kind == wordToken {
				key, plain = c.word(token), true
			}
			if !first || nested != 0 || !plain || key != name || !c.accept(':') {
				break
			}
			if value != "" {
				return ""
			}
			found := c.next()
			if text, plain := c.literal(found); quoted && plain {
				value = text
			} else if !quoted && found.kind == wordToken {
				value = c.word(found)
			}
			if c.peek().kind != ',' && c.peek().kind != '}' || value == "" {
				return ""
			}
		}
		first = false
	}
}
