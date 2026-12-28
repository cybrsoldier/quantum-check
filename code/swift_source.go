// SPDX-License-Identifier: Apache-2.0

package code

import (
	"context"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

// swiftReader follows the calls of a Swift file, see chainReader.
type swiftReader struct {
	chainReader
	imports map[string]bool
	types   map[string]*chainVariable // What the type of a property, or of the result of a function, says.
	method  string                    // The function that this place is in.
	header  bool                      // In a condition, where a { starts the next part and is no closure.
	loose   bool                      // Not in a function, so that a name is known in the whole file.
}

func swiftSource(ctx context.Context) func([]byte, int) ([]engine.Observation, bool, string) {
	return func(content []byte, limit int) ([]engine.Observation, bool, string) {
		if !hasAny(content, swiftParts) && !hasAny(content, nameParts) {
			return nil, false, ""
		}
		r := &swiftReader{chainReader: newChainReader(ctx, content, "swift", limit), imports: map[string]bool{}, types: map[string]*chainVariable{}}
		tokens, _ := swiftTokens(r.work, r.source)
		r.breaks = sourceLineBreaks(ctx, content)
		for _, quiet := range []bool{true, false} {
			r.tokens, r.at, r.end, r.quiet, r.class, r.method, r.depth = tokens, 0, len(tokens), quiet, "", "", 0
			r.scopes, r.changed, r.marks, r.header, r.loose = nil, nil, nil, false, true
			r.open(true)
			r.statements()
			r.deeper(func() { r.header, r.loose = false, false; r.statements() })
		}
		if ctx.Err() != nil {
			return nil, false, sourceDeadlineGap
		}
		return r.finish(ctx)
	}
}

// Words before a declaration. Some are also names, so another word follows.
var swiftModifiers = wordSet("public private fileprivate internal open package static final override mutating nonmutating convenience required lazy weak unowned " +
	"indirect dynamic optional nonisolated isolated distributed prefix postfix infix async borrowing consuming")

// Words that start another part, so an expression is over.
var swiftStops = wordSet("in else where case default catch while for if guard return throw break continue fallthrough do repeat switch let var func import " +
	"class struct enum extension protocol typealias defer")

// Signs between two values. = and the ? of a ? b : c are read elsewhere.
var swiftBetween = wordSet("+ - * / % == != === !== > < >= <= && || ?? | & ^ << ... ..< &+ &- &* &+= &-= &*=")

// Signs that change the value of a name.
var swiftChanges = wordSet("+= -= *= /= %= |= &= ^=")

// statements reads up to the end of this part, and gives the value of the last
// statement.
func (r *swiftReader) statements() chainValue {
	var last chainValue
	for r.at < r.end && r.work.more() && !r.overflow {
		at := r.at
		if r.accept(";") {
			continue
		}
		if last = r.statement(); r.at == at {
			r.at++
		}
	}
	return last
}

func (r *swiftReader) statement() chainValue {
	r.depth++
	defer func() { r.depth-- }()
	if r.tooDeep() {
		return chainValue{}
	}
	token := r.peek()
	switch {
	case token.sign("@"):
		r.attribute()
		return chainValue{}
	case token.kind != wordChain:
		return r.expression()
	case token.text[0] == '#':
		switch token.text {
		case "#if", "#elseif", "#else", "#endif", "#sourceLocation", "#error", "#warning":
			for r.at++; r.at < r.end && !r.peek().breaks; {
				r.at++
			}
			return chainValue{}
		}
		return r.expression()
	case swiftModifiers[token.text] || token.text == "class" && (r.after(1).text == "func" || r.after(1).text == "var"):
		next := r.after(1)
		if next.sign("(") && next.pair > 0 && next.pair+1 < r.end && r.tokens[next.pair+1].kind == wordChain && !r.tokens[next.pair+1].breaks { // private(set) var
			r.at = next.pair + 1
			return chainValue{}
		}
		if next.kind == wordChain && !next.breaks {
			r.at++
			return chainValue{}
		}
		return r.expression()
	}
	return r.part(token)
}

// part reads a statement that starts with a word.
func (r *swiftReader) part(token chainToken) chainValue {
	next := r.after(1)
	named := next.kind == wordChain && !next.breaks
	switch token.text {
	case "import":
		r.at++
		for next = r.peek(); next.kind == wordChain && !next.breaks; next = r.peek() { // import struct CryptoKit.SHA256
			r.at++
			r.imports[next.text] = true
			if after := r.peek(); after.sign(".") {
				r.at += 2
				break
			}
		}
	case "let", "var":
		r.at++
		r.binding(false)
	case "func", "init", "subscript", "deinit":
		if token.text == "func" || r.loose && (next.sign("(") || next.sign("?") || next.sign("!") || next.sign("<") || next.sign("{")) {
			r.at++
			r.function(token.text)
			return chainValue{}
		}
		return r.expression()
	case "class", "struct", "enum", "actor", "extension", "protocol":
		if named {
			r.at++
			r.typeOf(token.text)
			return chainValue{}
		}
		return r.expression()
	case "typealias":
		r.at++
		name := r.next()
		if r.peek().sign("<") {
			r.generics()
		}
		if r.accept("=") && name.kind == wordChain {
			r.keep(r.fields, r.inClass(name.text), r.typed())
		}
	case "associatedtype":
		r.at = min(r.at+2, r.end)
	case "case":
		r.at++
		r.turn()
		for r.at < r.end && r.work.more() {
			r.expression()
			if next = r.peek(); next.kind == wordChain && next.text == "where" {
				r.at++
				r.expression()
			}
			if !r.accept(",") {
				break
			}
		}
		r.accept(":")
	case "default":
		if !next.sign(":") {
			return r.expression()
		}
		r.at += 2
		r.turn()
	case "if", "while", "switch":
		return r.condition()
	case "guard":
		r.at++
		r.conditions()
		if other := r.peek(); other.kind == wordChain && other.text == "else" {
			r.at++
			r.body(func() { r.maybe(func() { r.statements() }) })
		}
	case "for":
		r.at++
		r.open(false)
		for next = r.peek(); next.kind != endChain && !(next.kind == wordChain && next.text == "in") && !next.sign("{") && r.work.more(); next = r.peek() {
			if r.at++; next.kind == wordChain {
				r.declare(next.text, chainValue{})
			}
		}
		if next.kind == wordChain && next.text == "in" {
			r.at++
			r.conditions()
			if next = r.peek(); next.kind == wordChain && next.text == "where" {
				r.at++
				r.conditions()
			}
		}
		r.body(func() { r.maybe(func() { r.statements() }) })
		r.close()
	case "do", "defer", "repeat":
		if r.at++; r.peek().kind == wordChain && r.peek().text == "throws" {
			r.at++
			if open := r.peek(); open.sign("(") {
				r.at = min(open.pair+1, r.end)
			}
		}
		r.open(false)
		r.body(func() { r.statements() })
		r.close()
	case "catch":
		r.at++
		r.open(false)
		r.declare("error", chainValue{})
		if !r.peek().sign("{") {
			r.conditions()
		}
		r.body(func() { r.maybe(func() { r.statements() }) })
		r.close()
	case "else":
		r.at++
		r.turn()
	case "return", "throw", "yield":
		if r.at++; next.breaks || next.closes() || next.sign(";") || next.kind == wordChain && next.text == "case" {
			return chainValue{}
		}
		value := r.expression()
		if token.text == "return" {
			r.gives(value)
		}
		return value
	case "where":
		for r.at++; r.at < r.end && !r.peek().sign("{") && !r.peek().breaks; {
			r.at++
		}
	case "break", "continue", "fallthrough", "in":
		r.at++
	default:
		return r.expression()
	}
	return chainValue{}
}

// attribute reads @Name(...).
func (r *swiftReader) attribute() {
	r.at++
	for r.peek().kind == wordChain && !r.peek().spaced {
		if r.at++; !r.peek().sign(".") {
			break
		}
		r.at++
	}
	if open := r.peek(); open.sign("(") && !open.spaced && !open.breaks {
		r.at = min(open.pair+1, r.end)
	}
}

// body reads { ... }.
func (r *swiftReader) body(read func()) bool {
	open := r.peek()
	if !open.sign("{") {
		return false
	}
	r.at++
	header := r.header
	r.header = false
	r.inside(open, read)
	r.header = header
	return true
}

// condition reads if, while and switch, with all their parts. Those can also
// give a value.
func (r *swiftReader) condition() chainValue {
	mark := len(r.changed)
	for r.work.more() {
		word := r.next()
		r.open(false)
		r.conditions()
		found := r.body(func() { r.maybe(func() { r.statements() }) })
		r.close()
		if other := r.peek(); word.text != "if" || !found || other.kind != wordChain || other.text != "else" {
			break
		}
		if r.at++; r.peek().kind == wordChain && r.peek().text == "if" {
			continue
		}
		r.open(false)
		r.body(func() { r.maybe(func() { r.statements() }) })
		r.close()
		break
	}
	r.leave(mark)
	return chainValue{}
}

// conditions reads what stands before the {.
func (r *swiftReader) conditions() {
	header := r.header
	r.header = true
	for r.at < r.end && r.work.more() {
		at, token := r.at, r.peek()
		switch {
		case token.kind == wordChain && (token.text == "let" || token.text == "var"):
			r.at++
			r.binding(true)
		case token.kind == wordChain && token.text == "case":
			r.at++
			r.expression()
			if r.accept("=") {
				r.expression()
			}
		case token.kind == wordChain && token.text == "where":
			r.at++
			r.expression()
		case token.sign("{"):
		default:
			r.expression()
		}
		if !r.accept(",") || r.at == at {
			break
		}
	}
	r.header = header
}

// binding reads what comes after let or var. In a condition there is one name.
func (r *swiftReader) binding(once bool) {
	for r.at < r.end && r.work.more() {
		token := r.next()
		var names []string
		switch {
		case token.sign("("): // let (a, b) = c
			r.inside(token, func() {
				for r.at < r.end {
					if one := r.next(); one.kind == wordChain {
						names = append(names, one.text)
					}
				}
			})
		case token.kind == wordChain:
			names = append(names, token.text)
		case token.sign("."): // let .some(a) in a pattern
			r.at--
			r.expression()
		default:
			return
		}
		var kind, value chainValue
		typed := r.accept(":")
		if typed {
			kind = r.typeObject(r.typed())
		}
		given := r.accept("=")
		if given {
			value = r.expression()
		}
		switch {
		case len(names) > 1:
			value, kind = chainValue{}, chainValue{}
		case given && value.sort == unknownValue || !given:
			if value = kind; !given && !typed && once { // if let key { ... }
				value = r.held(names[0]).valueOf()
			}
		case value.sort == objectValue && value.rule == sourceRule{} && kind.rule.algorithm != "":
			value = kind
		}
		loose := r.loose && !once
		for _, name := range names {
			if !loose || r.class == "" {
				r.declare(name, value)
			}
			if loose {
				r.field(name, value, kind, given)
			}
		}
		if open := r.peek(); !once && len(names) == 1 && open.sign("{") && (typed || !open.breaks) {
			r.accessors(names[0], !given)
		}
		if once || !r.accept(",") {
			return
		}
	}
}

// valueOf is what a name holds, if it is known.
func (v *chainVariable) valueOf() chainValue {
	if v == nil {
		return chainValue{}
	}
	return v.value
}

// field keeps what a property, or a name of the whole file, holds. Its type can
// say less than its value.
func (r *swiftReader) field(name string, value, kind chainValue, given bool) {
	key := r.inClass(name)
	if kind.sort != unknownValue && r.quiet {
		r.types[key] = &chainVariable{value: kind}
	}
	if given {
		r.keep(r.fields, key, value)
	}
}

func (r *swiftReader) inClass(name string) string {
	return strings.TrimPrefix(within(r.class, name), ".")
}

// accessors reads the { ... } after a property. alone says that it has no value
// of its own, so the part works it out.
func (r *swiftReader) accessors(name string, alone bool) {
	method, loose := r.method, r.loose
	r.method, r.loose = "", false
	if alone {
		r.method = r.inClass(name)
	}
	r.open(false)
	r.body(func() {
		first := r.peek()
		if first.kind == wordChain && swiftAccessors[first.text] && (r.after(1).sign("{") || r.after(1).sign("(") || r.after(1).kind == wordChain) {
			for r.at < r.end && r.work.more() {
				token := r.next()
				if token.sign("(") {
					r.at = min(token.pair+1, r.end)
				}
				if !token.sign("{") {
					continue
				}
				r.at--
				if first.text != "get" {
					r.method = ""
				}
				r.open(false)
				r.body(func() { r.gives(r.statements()) })
				r.close()
				first = r.peek()
			}
			return
		}
		r.gives(r.statements())
	})
	r.close()
	r.method, r.loose = method, loose
}

var swiftAccessors = wordSet("get set willSet didSet _read _modify unsafeAddress unsafeMutableAddress mutating nonmutating")

// gives keeps what a function gives.
func (r *swiftReader) gives(value chainValue) {
	if r.method != "" && value.sort != unknownValue {
		r.keep(r.methods, r.method, value)
	}
}

// typeOf reads a class or another type with what is in it.
func (r *swiftReader) typeOf(kind string) {
	name := r.next().text
	for r.peek().sign(".") && r.after(1).kind == wordChain {
		name = within(name, r.after(1).text)
		r.at += 2
	}
	if kind != "extension" && r.quiet {
		first, _, _ := strings.Cut(r.inClass(name), ".")
		r.defined[first] = true
		r.defined[r.inClass(name)] = true
	}
	for r.at < r.end && !r.peek().sign("{") && r.work.more() { // <T: A>, : B, where C == D
		if token := r.peek(); token.kind == wordChain && token.breaks && token.text != "where" {
			return
		}
		r.at++
	}
	class, method, loose := r.class, r.method, r.loose
	if r.class = r.inClass(name); kind == "extension" {
		r.class = name
	}
	r.method, r.loose = "", true
	r.open(true)
	r.body(func() { r.statements() })
	r.close()
	r.class, r.method, r.loose = class, method, loose
}

// function reads what comes after func or init.
func (r *swiftReader) function(word string) {
	name := word
	if word == "func" {
		name = r.next().text
		for r.at < r.end && !r.peek().sign("(") && !r.peek().sign("<") && r.peek().kind == signChain && !r.peek().sign("{") {
			r.at++ // An operator of its own.
		}
	}
	for r.peek().sign("?") || r.peek().sign("!") { // init?
		r.at++
	}
	if r.peek().sign("<") {
		r.generics()
	}
	method, loose := r.method, r.loose
	r.method, r.loose = r.inClass(name), false
	r.open(false)
	if open := r.peek(); open.sign("(") {
		r.at++
		r.inside(open, r.parameters)
	}
	var kind chainValue
	for r.at < r.end && !r.peek().sign("{") && r.work.more() {
		token := r.peek()
		if token.breaks && !(token.kind == wordChain && token.text == "where") {
			break
		}
		if r.at++; token.sign("->") {
			if kind = r.typeObject(r.typed()); kind.sort != unknownValue && r.quiet {
				r.types[r.method+"()"] = &chainVariable{value: kind}
			}
		}
	}
	mark := len(r.changed)
	r.body(func() { r.gives(r.statements()) })
	r.close()
	r.method, r.loose, r.changed = method, loose, r.changed[:min(mark, len(r.changed))]
}

// parameters reads the names that a function gets, such as (with key: SecKey).
func (r *swiftReader) parameters() {
	name := ""
	for r.at < r.end && r.work.more() {
		token := r.next()
		switch {
		case token.sign("@"):
			r.at--
			r.attribute()
		case token.kind == wordChain:
			name = token.text
		case token.sign(":"):
			kind := r.typeObject(r.typed())
			if r.accept("=") {
				if usual := r.expression(); usual.sort != unknownValue && kind.sort == unknownValue {
					usual = chainValue{} // The caller can give another one.
				}
			}
			if name != "" && name != "_" {
				r.declare(name, kind)
			}
			name = ""
		}
	}
}

// typed reads a type. A name such as P256.Signing.PrivateKey gives its path.
func (r *swiftReader) typed() chainValue {
	r.depth++
	defer func() { r.depth-- }()
	if r.tooDeep() {
		return chainValue{}
	}
	for r.work.more() {
		if token := r.peek(); token.sign("@") {
			r.attribute()
		} else if token.kind == wordChain && swiftTypeWords[token.text] && r.after(1).kind == wordChain {
			r.at++
		} else {
			break
		}
	}
	token := r.peek()
	value := chainValue{start: token.start}
	switch {
	case token.sign("["), token.sign("("):
		r.at++
		r.inside(token, func() {
			for r.at < r.end && r.work.more() {
				at := r.at
				if r.after(1).sign(":") && token.sign("(") { // (name: Type)
					r.at += 2
				}
				if inner := r.typed(); token.sign("(") && r.at == r.end && at == 0 {
					value = inner
				}
				if !r.accept(",") && !r.accept(":") && r.at == at {
					r.at++
				}
			}
		})
	case token.kind == wordChain:
		r.at++
		value.sort, value.text = pathValue, token.text
		for r.work.more() {
			if r.peek().sign("<") {
				value.types = r.generics()
				continue
			}
			if name := r.after(1); !r.peek().sign(".") || name.kind != wordChain || name.breaks {
				break
			}
			if name := r.after(1).text; name != "Type" && name != "Protocol" {
				value.text = within(value.text, name)
			}
			r.at += 2
		}
		value = r.resolve(value)
	default:
		return value
	}
	for next := r.peek(); (next.sign("?") || next.sign("!") || next.sign("...")) && !next.spaced; next = r.peek() {
		r.at++
	}
	for next := r.peek(); next.kind == wordChain && !next.breaks && (next.text == "async" || next.text == "throws" || next.text == "rethrows"); next = r.peek() {
		r.at++
	}
	if r.peek().sign("->") || r.peek().sign("&") {
		r.at++
		r.typed()
		return chainValue{start: value.start}
	}
	return value
}

var swiftTypeWords = wordSet("inout some any borrowing consuming sending isolated __owned __shared repeat each")

// generics reads the types in <...>, as in HMAC<SHA256>.
func (r *swiftReader) generics() []chainValue {
	var types []chainValue
	r.at++
	for r.at < r.end && r.work.more() {
		at, token := r.at, r.peek()
		if token.closes() || token.sign("{") || token.sign(";") {
			break
		}
		if r.accept(">") {
			break
		}
		if one := r.typed(); one.sort == pathValue && len(types) < longestValues {
			types = append(types, one)
		}
		if r.at == at {
			r.at++
		}
	}
	return types
}

// listsTypes says if the < after a name starts a list of types, and is not the
// sign for smaller than.
func (r *swiftReader) listsTypes() bool {
	if token := r.peek(); !token.sign("<") || token.spaced || token.breaks {
		return false
	}
	depth := 0
	for number := range 64 {
		token := r.after(number)
		if token.kind == wordChain || token.kind == signChain && (token.text == "." || token.text == "," || token.text == "?" || token.text == "[" ||
			token.text == "]" || token.text == ":" || token.text == "(" || token.text == ")" || token.text == "->" || token.text == "&") {
			continue
		}
		switch {
		case token.sign("<"):
			depth++
		case token.sign(">"):
			depth--
		default:
			return false
		}
		if depth == 0 {
			next := r.after(number + 1)
			return next.breaks || next.closes() || next.sign("(") || next.sign(".") || next.sign(",") || next.sign("{") || next.sign("?") || next.sign(";") || next.sign(":")
		}
	}
	return false
}

// expression reads one value, with the calls on it and what stands between it
// and others.
func (r *swiftReader) expression() chainValue {
	r.depth++
	defer func() { r.depth-- }()
	if r.tooDeep() {
		return chainValue{}
	}
	value := r.operand()
	for r.work.more() {
		token := r.peek()
		if token.breaks {
			break
		}
		if token.kind == wordChain && (token.text == "as" || token.text == "is") {
			if r.at++; r.peek().sign("?") || r.peek().sign("!") {
				r.at++
			}
			kind := r.typeObject(r.typed())
			if token.text == "is" {
				value = chainValue{start: value.start}
			} else if value.sort == unknownValue && kind.sort != unknownValue {
				kind.start = value.start
				value = kind
			}
			continue
		}
		if token.kind != signChain {
			break
		}
		if token.text == "?" {
			r.at++
			first := r.expression()
			if !r.accept(":") {
				break
			}
			if value = r.expression(); !first.same(value) {
				value = chainValue{sort: listValue, class: eitherOne, items: []chainArgument{{value: first}, {value: value}}, start: first.start}
			}
			break
		}
		if !swiftBetween[token.text] {
			break
		}
		r.at++
		other := r.operand()
		switch {
		case token.text == "|" || token.text == "+" && value.sort != textValue: // kCCOptionPKCS7Padding | kCCOptionECBMode
			value = chainValue{sort: listValue, items: []chainArgument{{value: value}, {value: other}}, start: value.start}
		case token.text == "??":
			if value.sort == unknownValue {
				value = other
			}
		default:
			value = chainValue{start: value.start}
		}
	}
	return value
}

func (r *swiftReader) operand() chainValue {
	changed := false
	for r.work.more() {
		token := r.peek()
		if token.kind == wordChain && (token.text == "try" || token.text == "await" || token.text == "unsafe" && r.after(1).kind == wordChain) {
			if r.at++; (r.peek().sign("?") || r.peek().sign("!")) && !r.peek().spaced {
				r.at++
			}
			continue
		}
		if token.kind == wordChain && (token.text == "let" || token.text == "var") { // In a pattern, as in case .rsa(let bits)
			if r.at++; r.peek().kind == wordChain {
				r.declare(r.next().text, chainValue{})
			}
			return chainValue{}
		}
		if token.kind != signChain || token.text == "(" || token.text == "[" || token.text == "{" || token.text == "." {
			break
		}
		if token.closes() || token.text == "," || token.text == ";" || token.text == ":" {
			return chainValue{}
		}
		if r.at++; token.text == `\` { // A path such as \.name
			for next := r.peek(); (next.sign(".") || next.kind == wordChain || next.sign("?")) && !next.spaced && !next.breaks; next = r.peek() {
				r.at++
			}
			return chainValue{}
		}
		changed = changed || token.text != "&"
	}
	value := r.calls(r.primary())
	if changed {
		return chainValue{start: value.start}
	}
	return value
}

// primary reads a value without the calls on it.
func (r *swiftReader) primary() chainValue {
	token := r.peek()
	switch token.kind {
	case endChain:
		return chainValue{}
	case textChain:
		r.at++
		r.inText(token, func() { r.statements() })
		if !token.plain {
			return chainValue{start: token.start}
		}
		r.named(token.start, token.text)
		return chainValue{sort: textValue, text: token.text, start: token.start}
	case numberChain:
		r.at++
		return chainValue{sort: numberValue, text: token.text, start: token.start}
	case wordChain:
		if token.text == "if" || token.text == "switch" {
			return r.condition()
		}
		if swiftStops[token.text] {
			return chainValue{}
		}
		r.at++
		return r.name(token)
	}
	switch token.text {
	case "{":
		return r.closure()
	case "(":
		r.at++
		var list []chainArgument
		r.inside(token, func() { list = r.list(true) })
		if len(list) == 1 && list[0].name == "" {
			return list[0].value
		}
		return chainValue{start: token.start}
	case "[":
		r.at++
		value := chainValue{sort: listValue, start: token.start}
		r.inside(token, func() { value.items = r.list(false) })
		return value
	case ".": // .sha256, where the place says what it belongs to.
		name := r.after(1)
		if name.kind != wordChain {
			r.at++
			return chainValue{}
		}
		r.at += 2
		value := chainValue{sort: memberValue, text: name.text, start: name.start}
		if open := r.peek(); open.sign("(") && !open.spaced && !open.breaks {
			value.items = r.given()
			return r.memberCall(value)
		}
		r.alone(value)
		return value
	}
	r.at++
	return chainValue{}
}

// closure reads { a, b in ... }.
func (r *swiftReader) closure() chainValue {
	open := r.next()
	loose, header, method := r.loose, r.header, r.method
	r.loose, r.header, r.method = false, false, ""
	r.open(false)
	r.inside(open, func() {
		if to := r.closureNames(); to > 0 {
			r.within(r.at, to, func() {
				for r.at < r.end && r.work.more() {
					token := r.next()
					switch {
					case token.kind == wordChain:
						r.declare(token.text, chainValue{})
						if r.accept(":") {
							r.declare(token.text, r.typeObject(r.typed()))
						}
					case token.sign("->"):
						r.at = r.end
					}
				}
			})
			r.accept("in")
		}
		r.maybe(func() { r.statements() })
	})
	r.close()
	r.loose, r.header, r.method = loose, header, method
	return chainValue{start: open.start}
}

// closureNames finds the word in after the names that a closure gets.
func (r *swiftReader) closureNames() int {
	for number := 0; number < 64; {
		token := r.after(number)
		switch {
		case token.kind == endChain, token.kind == textChain, token.kind == numberChain, number > 0 && token.breaks:
			return 0
		case token.kind == wordChain && token.text == "in":
			return r.at + number
		case token.kind == wordChain && swiftStops[token.text]:
			return 0
		case token.kind == signChain:
			switch token.text {
			case "(", "[":
				number = token.pair - r.at + 1
				continue
			case ",", ":", "->", ".", "?", "@", "<", ">":
			default:
				return 0
			}
		}
		number++
	}
	return 0
}

// list reads the values in a bracket. In that of a call they can have names, as
// in (key: a, 2). In a list of pairs the name is a value of its own.
func (r *swiftReader) list(call bool) []chainArgument {
	var list []chainArgument
	header := r.header
	r.header = false
	for r.at < r.end && r.work.more() {
		token, at := r.peek(), r.at
		var one chainArgument
		switch {
		case token.sign(","):
			r.at++
			continue
		case call && token.kind == wordChain && r.after(1).sign(":"):
			r.at += 2
			one = chainArgument{token.text, r.expression()}
		default:
			if one.value = r.expression(); !call && r.accept(":") {
				one = chainArgument{one.value.last(), r.expression()}
				r.pair(one, token.start)
			}
		}
		if len(list) < longestValues {
			list = append(list, one)
		}
		if r.at == at {
			r.at++
		}
	}
	r.header = header
	return list
}

// given reads the values in ( ).
func (r *swiftReader) given() (list []chainArgument) {
	open := r.next()
	r.inside(open, func() { list = r.list(true) })
	return list
}

// swiftTypeName says if a name is one of a type, a library or a constant of
// Apple's older libraries.
func swiftTypeName(name string) bool {
	first := strings.TrimLeft(name, "_")
	return first != "" && first[0] >= 'A' && first[0] <= 'Z' || name == "secp256k1" || strings.HasPrefix(name, "kSec") || strings.HasPrefix(name, "kCC") ||
		strings.HasPrefix(name, "kTLS") || strings.HasPrefix(name, "kSSL") || strings.HasPrefix(name, "tls_")
}

// swiftFunction says if a name with a capital letter is one of a function, as in
// Apple's older libraries and in OpenSSL.
func swiftFunction(name string) bool {
	return !swiftValues[name] && (strings.HasPrefix(name, "SecKeyCre") || strings.HasPrefix(name, "SecKeyCo") || strings.HasPrefix(name, "SecKeyR") ||
		strings.HasPrefix(name, "SecTrust") || strings.HasPrefix(name, "SecCertificateC") || strings.HasPrefix(name, "SecItem") || strings.HasPrefix(name, "SSLSet") ||
		swiftOldNames[name] || strings.Contains(name, "_"))
}

var swiftOldNames = wordSet("SecKeyGeneratePair SecKeyVerifySignature SecKeyEncrypt SecKeyDecrypt SecPKCS12Import SSLCreateContext CCCrypt CCCryptorCreate " +
	"CCCryptorCreateWithMode CCHmac CCHmacInit CCKeyDerivationPBKDF CCSymmetricKeyWrap CCSymmetricKeyUnwrap")

// name reads a variable, a type, or a call of a function.
func (r *swiftReader) name(token chainToken) chainValue {
	if value, done := r.changes(token.text); done {
		return value
	}
	var types []chainValue
	typed := swiftTypeName(token.text)
	if typed && r.listsTypes() {
		types = r.generics()
	}
	open := r.peek()
	call := open.sign("(") && !open.spaced && !open.breaks
	switch token.text {
	case "self":
		return chainValue{text: "self", start: token.start}
	case "Self":
		return chainValue{sort: pathValue, text: r.class, start: token.start}
	case "nil":
		return chainValue{sort: nilValue, start: token.start}
	case "true", "false":
		return chainValue{sort: boolValue, text: token.text, start: token.start}
	}
	if known := r.held(token.text); known != nil && !call {
		value := known.value
		if value.start = token.start; value.sort == unknownValue {
			value.text = token.text
		}
		if value.sort != pathValue || value.text != token.text {
			value.variable = known
		}
		return value
	}
	switch {
	case typed && call && types == nil && swiftFunction(token.text):
		return r.ownCall(token.text, r.given(), token.start)
	case typed:
		value := r.resolve(chainValue{sort: pathValue, text: token.text, types: types, start: token.start})
		if !call && !r.peek().sign(".") {
			r.alone(value)
		}
		return value
	case call:
		return r.ownCall(token.text, r.given(), token.start)
	}
	return chainValue{text: token.text, start: token.start}
}

// changes reads name = value.
func (r *swiftReader) changes(name string) (chainValue, bool) {
	next := r.peek()
	if next.kind != signChain || next.breaks || !(next.text == "=" || swiftChanges[next.text]) {
		return chainValue{}, false
	}
	r.at++
	value := r.expression()
	if next.text != "=" {
		value = chainValue{}
	}
	r.assign(name, value)
	r.gets(chainValue{}, name, value, next.text != "=")
	return value, true
}

// assign gives a name its value: a variable of this place, or a property.
func (r *swiftReader) assign(name string, value chainValue) {
	if value.sort == unknownValue {
		value.text = ""
	}
	if r.variable(name) != nil {
		r.set(name, value)
		return
	}
	if key, _ := r.fieldOf(name); key != "" {
		r.keep(r.fields, key, value)
	}
}

// held finds what a name holds.
func (r *swiftReader) held(name string) *chainVariable {
	if known := r.variable(name); known != nil {
		return known
	}
	_, known := r.fieldOf(name)
	return known
}

// fieldOf finds a property, from the type of this place outwards. The value is
// better known than its type, but there can be several values.
func (r *swiftReader) fieldOf(name string) (key string, known *chainVariable) {
	for class := r.class; ; {
		key = strings.TrimPrefix(within(class, name), ".")
		if known = r.fields[key]; known != nil && known.value.sort != unknownValue && known.value.sort != nilValue {
			return key, known
		}
		if made := r.methods[key]; made != nil && made.value.sort != unknownValue && !strings.HasSuffix(key, ")") {
			return key, made // It is worked out.
		}
		if kind := r.types[key]; kind != nil {
			return key, kind
		}
		if known != nil {
			return key, known
		}
		if class == "" {
			return "", nil
		}
		class = class[:max(0, strings.LastIndexByte(class, '.'))]
	}
}

// Libraries whose name can stand before the name of a type.
var swiftModules = wordSet("CryptoKit Crypto CryptoSwift CryptoExtras _CryptoExtras JWTKit NIOSSL X509 Security CommonCrypto Foundation Swift JOSESwift SwiftyRSA")

// resolve gives the whole path of a type, after typealias Key = P256.Signing.PrivateKey.
func (r *swiftReader) resolve(value chainValue) chainValue {
	first, rest, more := strings.Cut(value.text, ".")
	if more && swiftModules[first] && !r.defined[first] {
		value.text = rest
		first, rest, more = strings.Cut(rest, ".")
	}
	if key, known := r.fieldOf(first); known != nil && known.value.sort == pathValue && known.value.text != "" && key != known.value.text {
		text := known.value.text
		if value.types == nil {
			value.types = known.value.types
		}
		if more {
			text += "." + rest
		}
		if len(text) <= longestName {
			value.text = text
		}
	}
	return value
}

// calls reads the calls on a value, one after the other.
func (r *swiftReader) calls(value chainValue) chainValue {
	for r.work.more() {
		token := r.peek()
		if token.kind != signChain {
			return value
		}
		switch {
		case (token.text == "?" || token.text == "!") && !token.spaced && !token.breaks:
			r.at++
		case token.text == ".":
			name := r.after(1)
			if name.kind == numberChain {
				r.at += 2
				value = chainValue{start: value.start}
				continue
			}
			if name.kind != wordChain {
				r.at++
				return chainValue{}
			}
			r.at += 2
			value = r.member(value, name)
		case token.text == "(" && !token.spaced && !token.breaks:
			list := r.given()
			if value.sort == pathValue {
				value = r.call(value, "init", list, value.start)
			} else {
				value = chainValue{start: value.start}
			}
		case token.text == "[" && !token.spaced && !token.breaks:
			value = r.element(value)
		case token.text == "{" && !token.breaks && !r.header:
			r.closure()
			for r.peek().kind == wordChain && r.after(1).sign(":") && r.after(2).sign("{") && !r.peek().breaks { // completion: { ... }
				r.at += 2
				r.closure()
			}
		default:
			return value
		}
	}
	return value
}

// member reads what comes after a dot: a call, a property, or one that is set.
func (r *swiftReader) member(on chainValue, name chainToken) chainValue {
	next := r.peek()
	if next.kind == signChain && !next.breaks && (next.text == "=" || swiftChanges[next.text]) {
		r.at++
		value := r.expression()
		if next.text != "=" {
			value = chainValue{}
		}
		if on.text == "self" && on.sort == unknownValue {
			key := r.inClass(name.text)
			if r.keep(r.fields, key, value); value.sort != unknownValue && r.method != "" {
				r.declare("self."+name.text, value) // Until the end of this function.
			}
		}
		r.gets(on, name.text, value, next.text != "=")
		return value
	}
	var types []chainValue
	if swiftTypeName(name.text) && r.listsTypes() {
		types = r.generics()
		next = r.peek()
	}
	if next.sign("(") && !next.spaced && !next.breaks {
		if on.sort == pathValue && swiftTypeName(name.text) { // The next one is the call of a type.
			on.text, on.types = within(on.text, name.text), types
			return r.resolve(on)
		}
		return r.call(on, name.text, r.given(), name.start)
	}
	switch {
	case name.text == "self" || name.text == "rawValue":
		return on
	case on.sort == unknownValue && on.text == "self":
		if known := r.variable("self." + name.text); known != nil {
			value := known.value
			value.variable = known
			return value
		}
		if _, known := r.fieldOf(name.text); known != nil {
			value := known.value
			value.variable = known
			if value.start = name.start; value.sort == unknownValue {
				value.text = name.text
			}
			return value
		}
	case on.sort == pathValue:
		if len(on.text)+len(name.text) > longestName {
			return chainValue{}
		}
		on.text = within(on.text, name.text)
		if types != nil {
			on.types = types
		}
		if _, known := r.fieldOf(on.text); known != nil && known.value.sort != unknownValue { // Constants.algorithm
			value := known.value
			value.start, value.variable = name.start, known
			return value
		}
		if on = r.resolve(on); !r.peek().sign(".") && !r.peek().sign("(") {
			r.alone(on)
		}
		return on
	case on.sort == objectValue:
		return r.property(on, name.text)
	}
	return chainValue{text: name.text, start: name.start}
}

// element reads value[key], and value[key] = other.
func (r *swiftReader) element(on chainValue) chainValue {
	open := r.next()
	var list []chainArgument
	r.inside(open, func() { list = r.list(true) })
	if len(list) != 1 {
		return chainValue{}
	}
	key := list[0].value
	next := r.peek()
	if !next.sign("=") || next.breaks {
		return elementOf(on, key)
	}
	r.at++
	one := chainArgument{key.last(), r.expression()}
	if one.name == "" {
		return one.value
	}
	r.pair(one, open.start)
	if on.variable != nil && (on.sort == listValue || on.sort == nilValue || on.sort == unknownValue) && len(on.items) < longestValues {
		changed := chainValue{sort: listValue, start: on.start, items: append(append([]chainArgument{}, on.items...), one)}
		r.changed = append(r.changed, chainChange{on.variable, on.variable.value, true})
		on.variable.value = changed
	}
	return one.value
}
