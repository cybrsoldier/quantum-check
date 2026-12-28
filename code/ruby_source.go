// SPDX-License-Identifier: Apache-2.0

package code

import (
	"context"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

// rubyReader follows the calls of a Ruby file, see chainReader.
type rubyReader struct {
	chainReader
	included []string   // Libraries whose names are known without the first part, from include.
	method   string     // The method that this place is in.
	several  bool       // The statement gives values to several names.
	yields   chainValue // What the last call gives to its block.
}

func rubySource(ctx context.Context) func([]byte, int) ([]engine.Observation, bool, string) {
	return func(content []byte, limit int) ([]engine.Observation, bool, string) {
		if !hasAny(content, rubyParts) && !hasAny(content, nameParts) {
			return nil, false, ""
		}
		r := &rubyReader{chainReader: newChainReader(ctx, content, "ruby", limit)}
		tokens, _ := rubyTokens(r.work, r.source)
		r.breaks = sourceLineBreaks(ctx, content)
		for _, quiet := range []bool{true, false} {
			r.tokens, r.at, r.end, r.quiet, r.class, r.method, r.depth = tokens, 0, len(tokens), quiet, "", "", 0
			r.scopes, r.changed, r.marks, r.included = nil, nil, nil, nil
			r.open(true)
			r.statements()
			r.deeper(func() { r.statements() })
		}
		if ctx.Err() != nil {
			return nil, false, sourceDeadlineGap
		}
		return r.finish(ctx)
	}
}

// Words that end an argument, or start another statement.
var rubyStops = wordSet("if unless while until and or then do rescue in end else elsif when ensure")

// Signs between two values.
var rubyBetween = wordSet("+ - * / % ** == != > < >= <= <=> === =~ !~ && || | & ^ << >> .. ... ? :")

// Signs that change the value of a name.
var rubyChanges = wordSet("+= -= *= /= %= **= |= &= ^= <<= >>=")

// statements reads up to the end of this part and gives the value of the last
// statement.
func (r *rubyReader) statements() chainValue {
	var last chainValue
	for r.at < r.end && r.work.more() && !r.overflow {
		at := r.at
		if token := r.peek(); token.sign(";") || token.sign(",") {
			r.at++
			continue
		}
		if last = r.statement(); r.at == at {
			r.at++
		}
	}
	return last
}

func (r *rubyReader) statement() chainValue {
	mark := len(r.changed)
	value := r.expression()
	for r.peek().sign(",") && !r.peek().breaks { // a, b = c, d
		r.at++
		r.several = true
		r.expression()
		value = chainValue{}
	}
	r.several = false
	if token := r.peek(); token.kind == wordChain && !token.breaks {
		switch token.text {
		case "if", "unless", "while", "until", "rescue":
			r.at++
			r.expression()
			r.leave(mark)
			return chainValue{}
		case "and", "or", "in":
			r.at++
			return chainValue{}
		}
	}
	return value
}

// expression reads one value, with the calls on it and what stands between it
// and others.
func (r *rubyReader) expression() chainValue {
	r.depth++
	defer func() { r.depth-- }()
	if r.tooDeep() {
		return chainValue{}
	}
	value := r.operand()
	for r.work.more() {
		token := r.peek()
		if token.breaks || token.kind != signChain || !rubyBetween[token.text] {
			break
		}
		r.at++
		other := r.operand()
		if token.text == "|" { // OP_NO_SSLv3 | OP_NO_TLSv1_3
			value = chainValue{sort: listValue, items: []chainArgument{{value: value}, {value: other}}, start: value.start}
			continue
		}
		value = chainValue{start: value.start}
	}
	return value
}

func (r *rubyReader) operand() chainValue {
	changed := false
	for r.work.more() {
		token := r.peek()
		if token.kind == wordChain && (token.text == "not" || token.text == "defined?") {
			changed = true
			r.at++
			continue
		}
		if token.kind != signChain || token.text == "(" || token.text == "[" || token.text == "{" || token.text == "->" {
			break
		}
		if token.closes() || token.text == "," || token.text == ";" {
			return chainValue{}
		}
		if changed = changed || !(token.text == "&" || token.text == "*" || token.text == "**" || token.text == "::"); r.next().kind == endChain {
			return chainValue{}
		}
	}
	value := r.calls(r.primary())
	if changed {
		return chainValue{start: value.start}
	}
	return value
}

// primary reads a value without the calls on it.
func (r *rubyReader) primary() chainValue {
	token := r.peek()
	switch token.kind {
	case endChain:
		return chainValue{}
	case textChain, symbolChain:
		return r.textValue()
	case numberChain:
		r.at++
		return chainValue{sort: numberValue, text: token.text, start: token.start}
	case labelChain: // As in { a: 1 } where a block can stand.
		r.at++
		return chainValue{}
	case wordChain:
		return r.word()
	}
	r.at++
	value := chainValue{start: token.start}
	switch token.text {
	case "[", "{":
		value.sort = listValue
		r.inside(token, func() { value.items = r.list(true) })
	case "(":
		r.inside(token, func() { value = r.statements() })
	case "->":
		r.open(false)
		if open := r.peek(); open.sign("(") {
			r.at++
			r.inside(open, r.parameters)
		} else {
			for next := r.peek(); next.kind == wordChain && next.pair == 0 || next.sign(","); next = r.peek() { // -> a, b { }
				if r.at++; next.kind == wordChain {
					r.declare(next.text, chainValue{})
				}
			}
		}
		r.yields = chainValue{}
		r.block()
		r.close()
	}
	return value
}

// inside reads what is between a bracket, or a word such as do, and its end.
func (r *rubyReader) inside(open chainToken, read func()) {
	r.within(r.at, open.pair, read)
	r.at = min(r.at+1, r.end)
}

// textValue reads a text, and the ones right after it, which belong to it.
func (r *rubyReader) textValue() chainValue {
	token := r.next()
	value := chainValue{sort: textValue, text: token.text, symbol: token.kind == symbolChain, start: token.start}
	r.inText(token, func() { r.statements() })
	if token.plain {
		r.named(token.start, token.text)
	} else {
		value = chainValue{start: token.start}
	}
	for token.kind == textChain && r.peek().kind == textChain && !r.peek().breaks && r.work.more() {
		r.inText(r.next(), func() { r.statements() })
		value = chainValue{start: token.start}
	}
	return value
}

func (r *rubyReader) word() chainValue {
	token := r.next()
	nothing := chainValue{start: token.start}
	if token.pair != 0 {
		return r.part(token)
	}
	switch token.text {
	case "else", "elsif", "when", "in":
		r.turn()
		return nothing
	case "def": // def name = value
		r.defines(token)
		return nothing
	case "return", "next", "break":
		if next := r.peek(); next.breaks || next.closes() || next.sign(";") || next.kind == wordChain && next.pair == 0 && rubyStops[next.text] {
			return nothing
		}
		value := r.expression()
		if token.text == "return" {
			r.gives(value)
		}
		return value
	case "nil":
		nothing.sort = nilValue
		return nothing
	case "true", "false":
		nothing.sort, nothing.text = boolValue, token.text
		return nothing
	case "self":
		nothing.text = "self"
		return nothing
	case "alias", "undef":
		r.at = min(r.at+2, r.end)
		return nothing
	case "BEGIN", "END":
		return nothing
	}
	switch first := token.text[0]; {
	case rubyStops[token.text]:
		return nothing
	case first >= 'A' && first <= 'Z':
		return r.constant(token)
	}
	return r.name(token)
}

// part reads what is between a word such as def or if and its end.
func (r *rubyReader) part(token chainToken) chainValue {
	value := chainValue{start: token.start}
	switch token.text {
	case "def":
		r.defines(token)
	case "class", "module":
		r.classOf(token)
	case "do":
		r.at--
		r.yields = chainValue{}
		r.block()
	case "begin":
		r.inside(token, func() { r.maybe(func() { value = r.statements() }) })
	default:
		r.inside(token, func() { r.maybe(func() { r.statements() }) })
	}
	return value
}

func (r *rubyReader) classOf(token chainToken) {
	outer, method := r.class, r.method
	r.inside(token, func() {
		if r.accept("<<") { // class << self
			r.expression()
		} else {
			name := ""
			for next := r.peek(); next.kind == wordChain || next.sign("::"); next = r.peek() {
				if r.at++; next.kind == wordChain {
					name = within(name, next.text)
					if after := r.peek(); after.breaks || !after.sign("::") {
						break
					}
				}
			}
			name = strings.TrimPrefix(name, ".")
			if first, _, _ := strings.Cut(name, "."); token.text == "class" && r.quiet {
				r.defined[first] = true
			}
			r.class = strings.TrimPrefix(within(r.class, name), ".")
			if r.accept("<") {
				r.expression()
			}
		}
		r.open(true)
		r.method = ""
		r.statements()
		r.close()
	})
	r.class, r.method = outer, method
}

// defines reads a method, with or without its own end.
func (r *rubyReader) defines(token chainToken) {
	name := r.next()
	key := r.class + "#" + name.text
	if r.peek().sign(".") { // def self.name
		r.at++
		key = r.class + "#" + r.next().text
	}
	outer, mark := r.method, len(r.changed)
	r.method = key
	r.open(true)
	if open := r.peek(); open.sign("(") && !open.breaks {
		r.at++
		r.inside(open, r.parameters)
	} else if token.pair != 0 {
		to := r.at
		for to < r.end && !r.tokens[to].breaks && !r.tokens[to].sign(";") {
			to++
		}
		r.within(r.at, to, r.parameters)
	}
	switch {
	case token.pair != 0:
		r.inside(token, func() { r.gives(r.statements()) })
	case r.accept("="):
		r.gives(r.expression())
	}
	r.close()
	r.method, r.changed = outer, r.changed[:min(mark, len(r.changed))]
}

// gives keeps what a method gives.
func (r *rubyReader) gives(value chainValue) {
	if r.method != "" {
		r.keep(r.methods, r.method, value)
	}
}

// parameters reads the names that a method or a block gets.
func (r *rubyReader) parameters() {
	for r.at < r.end && r.work.more() {
		token := r.next()
		switch token.kind {
		case labelChain:
			r.declare(token.text, chainValue{text: token.text})
			if next := r.peek(); !next.sign(",") && next.kind != endChain {
				r.expression()
			}
		case wordChain:
			r.declare(token.text, chainValue{text: token.text})
			if r.accept("=") {
				r.expression()
			}
		}
	}
}

// block reads { |name| ... } or do |name| ... end.
func (r *rubyReader) block() {
	token := r.peek()
	if !token.sign("{") && !(token.kind == wordChain && token.text == "do" && token.pair != 0) {
		return
	}
	r.at++
	first := r.yields
	r.open(false)
	r.inside(token, func() {
		if r.accept("|") {
			to := r.at
			for to < r.end && !r.tokens[to].sign("|") && r.work.more() {
				to++
			}
			name := r.peek()
			r.within(r.at, to, r.parameters)
			r.accept("|")
			if name.kind == wordChain {
				r.declare(name.text, first)
			}
		}
		r.maybe(func() { r.statements() })
	})
	r.close()
}

// list reads the values in a bracket, or those after a call without one.
func (r *rubyReader) list(bracket bool) []chainArgument {
	var list []chainArgument
	add := func(one chainArgument) {
		if len(list) < longestValues {
			list = append(list, one)
		}
	}
	for r.at < r.end && r.work.more() {
		token, at := r.peek(), r.at
		var one chainArgument
		switch {
		case token.sign(","):
			r.at++
			continue
		case token.sign("*") || token.sign("**"):
			r.at++
			if value := r.expression(); value.sort == listValue {
				for _, item := range value.items {
					add(item)
				}
			} else {
				add(chainArgument{})
			}
		case token.kind == labelChain:
			r.at++
			r.inText(token, func() { r.statements() })
			one.name = token.text
			if next := r.peek(); next.sign(",") || next.closes() || next.breaks && !bracket { // key: for key: key
				if known := r.variable(token.text); known != nil {
					one.value = known.value
				}
			} else {
				one.value = r.expression()
			}
			r.pair(one, token.start)
			add(one)
		default:
			one.value = r.expression()
			if r.accept("=>") {
				one.name = one.value.last()
				one.value = r.expression()
				r.pair(one, token.start)
			}
			add(one)
		}
		if !bracket && !(r.peek().sign(",") && !r.peek().breaks) {
			break
		}
		if r.at == at {
			r.at++
		}
	}
	return list
}

// given reads the values that a call gets. A name that holds a value gets none.
func (r *rubyReader) given() []chainArgument {
	next := r.peek()
	switch {
	case next.sign("(") && !next.spaced:
		r.at++
		var list []chainArgument
		r.inside(next, func() { list = r.list(true) })
		return list
	case r.startsValue(next):
		return r.list(false)
	}
	return nil
}

// startsValue says if a value for a call without brackets comes next.
func (r *rubyReader) startsValue(next chainToken) bool {
	if next.breaks || !next.spaced {
		return false
	}
	switch next.kind {
	case textChain, symbolChain, numberChain, labelChain:
		return true
	case wordChain:
		return !rubyStops[next.text]
	case signChain:
		switch next.text {
		case "[", "->", "(", "!":
			return true
		case "*", "**", "&", "-", "::":
			return !r.after(1).spaced
		}
	}
	return false
}

// name reads a variable, or a call of a method that belongs to nothing.
func (r *rubyReader) name(token chainToken) chainValue {
	next := r.peek()
	if next.kind == signChain && !next.breaks {
		switch {
		case next.text == "=":
			r.at++
			value := r.expression()
			if r.several {
				value = chainValue{}
			}
			r.assign(token.text, value)
			r.gets(chainValue{}, token.text, value, false, token.start)
			return value
		case next.text == "||=" || next.text == "&&=":
			r.at++
			value := r.expression()
			if known := r.held(token.text); known == nil || known.value.sort == unknownValue || known.value.sort == nilValue {
				r.assign(token.text, value)
			}
			return value
		case rubyChanges[next.text]:
			r.at++
			r.expression()
			r.assign(token.text, chainValue{})
			return chainValue{}
		}
	}
	if known := r.held(token.text); known != nil {
		value := known.value
		if value.start = token.start; value.sort == unknownValue && value.text == "" {
			value.text = token.text
		}
		value.variable = known
		return value
	}
	list := r.given()
	r.yields = chainValue{}
	return r.ownCall(token.text, list, token.start)
}

// held finds what a name holds. One with an @ holds it for the whole object.
func (r *rubyReader) held(name string) *chainVariable {
	if known := r.variable(name); known != nil {
		return known
	}
	if name[0] == '@' || name[0] == '$' {
		return r.fields[r.class+name]
	}
	return nil
}

func (r *rubyReader) assign(name string, value chainValue) {
	if value.sort == unknownValue {
		value.text = ""
	}
	r.set(name, value)
	if name[0] == '@' || name[0] == '$' {
		r.keep(r.fields, r.class+name, value)
	}
}

// constant reads a name such as OpenSSL::PKey::RSA or ALGORITHM.
func (r *rubyReader) constant(token chainToken) chainValue {
	path := token.text
	for r.peek().sign("::") && !r.peek().spaced {
		name := r.after(1)
		if name.kind != wordChain || name.text[0] < 'A' || name.text[0] > 'Z' {
			break
		}
		if open := r.after(2); open.sign("(") && !open.spaced {
			break // A method with such a name.
		}
		r.at += 2
		path = within(path, name.text)
	}
	next := r.peek()
	if (next.sign("=") || next.sign("||=")) && !next.breaks {
		r.at++
		value := r.expression()
		if r.several {
			value = chainValue{}
		}
		r.keep(r.fields, strings.TrimPrefix(within(r.class, path), "."), value)
		return value
	}
	if value, found := r.constantValue(path); found {
		value.start = token.start
		return value
	}
	value := chainValue{sort: pathValue, text: r.whole(path), start: token.start}
	if next.sign("(") && !next.spaced { // String(name)
		list := r.given()
		if len(list) == 1 && (path == "String" || path == "Integer" || path == "Array") {
			return list[0].value
		}
		return r.call(value, "()", list, token.start)
	}
	if !next.sign(".") && !next.sign("&.") && !next.sign("::") {
		r.alone(value)
	}
	return value
}

// constantValue finds a constant of the file, from the class of this place
// outwards.
func (r *rubyReader) constantValue(path string) (chainValue, bool) {
	for class := r.class; ; {
		if known := r.fields[strings.TrimPrefix(within(class, path), ".")]; known != nil {
			return known.value, true
		}
		if class == "" {
			return chainValue{}, false
		}
		class = class[:max(0, strings.LastIndexByte(class, '.'))]
	}
}

// whole gives the name of a library with its first part, after include OpenSSL.
func (r *rubyReader) whole(path string) string {
	for _, library := range r.included {
		if first, _, _ := strings.Cut(path, "."); rubyInside[library+"."+first] {
			return library + "." + path
		}
	}
	return path
}

// calls reads the calls on a value, one after the other.
func (r *rubyReader) calls(value chainValue) chainValue {
	for r.work.more() {
		token := r.peek()
		switch {
		case token.sign(".") || token.sign("&.") || token.sign("::") && !token.spaced:
			r.at++
			name := r.peek()
			switch {
			case name.sign("("): // name.(value)
				r.at++
				r.inside(name, func() { r.list(true) })
				value = chainValue{}
				continue
			case name.kind != wordChain && name.kind != labelChain:
				return chainValue{}
			}
			r.at++
			value = r.member(value, name)
		case token.sign("[") && !token.spaced && !token.breaks:
			value = r.element(value)
		case (token.sign("{") || token.kind == wordChain && token.text == "do" && token.pair != 0) && !token.breaks:
			if last := r.tokens[r.at-1]; last.kind != wordChain && !last.sign(")") && last.kind != labelChain && token.sign("{") {
				return value
			}
			r.block()
		default:
			return value
		}
	}
	return value
}

// member reads what comes after a dot: a call, or a value that is set.
func (r *rubyReader) member(on chainValue, name chainToken) chainValue {
	if next := r.peek(); next.kind == signChain && !next.breaks && name.kind == wordChain {
		if adds := rubyChanges[next.text]; adds || next.text == "=" || next.text == "||=" {
			r.at++
			value := r.expression()
			if r.several {
				value = chainValue{}
			}
			r.gets(on, name.text, value, adds, name.start)
			return value
		}
	}
	list := r.given()
	r.yields = chainValue{}
	return r.call(on, name.text, list, name.start)
}

// element reads value[key], and value[key] = other.
func (r *rubyReader) element(on chainValue) chainValue {
	open := r.next()
	var list []chainArgument
	r.inside(open, func() { list = r.list(true) })
	if len(list) != 1 {
		return chainValue{}
	}
	key := list[0].value
	if next := r.peek(); (next.sign("=") || next.sign("||=")) && !next.breaks {
		r.at++
		one := chainArgument{name: key.last(), value: r.expression()}
		if one.name == "" {
			return one.value
		}
		r.pair(one, open.start)
		if on.variable != nil && (on.sort == listValue || on.sort == nilValue) && len(on.items) < longestValues {
			changed := chainValue{sort: listValue, start: on.start, items: append(append([]chainArgument{}, on.items...), one)}
			r.changed = append(r.changed, chainChange{on.variable, on.variable.value, true})
			on.variable.value = changed
		}
		return one.value
	}
	return elementOf(on, key)
}

// elementOf finds the value for a key, or the one at a place.
func elementOf(on, key chainValue) chainValue {
	if on.sort != listValue {
		return chainValue{}
	}
	if name := key.last(); key.sort != numberValue && name != "" {
		for i := len(on.items) - 1; i >= 0; i-- {
			if on.items[i].name == name {
				return on.items[i].value
			}
		}
		return chainValue{}
	}
	if place := key.number(); key.text == "0" || place > 0 {
		if place < len(on.items) && on.items[place].name == "" {
			return on.items[place].value
		}
	}
	return chainValue{}
}
