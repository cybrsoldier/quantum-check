// SPDX-License-Identifier: Apache-2.0

package code

import (
	"context"
	"slices"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

// rubyReader follows the calls of a Ruby file, see chainReader.
type rubyReader struct {
	chainReader
	included []string                 // Libraries whose names are known without the first part, from include.
	method   string                   // The method that this place is in.
	defining string                   // The method whose parameters come next.
	stands   int                      // Where the statement starts.
	yields   chainValue               // What the last call gives to its block.
	waits    bool                     // The last call keeps its block for later.
	taps     bool                     // The last call gives what its block has made of that value,
	tapped   chainValue               // which is this.
	opens    string                   // The class that the methods in the block of the last call belong to.
	naming   string                   // The name that a class gets which the next call makes.
	outmost  bool                     // A :: is before this place.
	begins   chainToken               // The part around this place that a retry runs again.
	looped   int                      // Where the begin starts whose while or until is being read.
	lists    map[int][]*chainVariable // Names that hold the same list, or a part of it.
}

func rubySource(ctx context.Context) func([]byte, int) ([]engine.Observation, bool, string) {
	return func(content []byte, limit int) ([]engine.Observation, bool, string) {
		if !hasAny(content, rubyParts) && !hasAny(content, nameParts) {
			return nil, false, ""
		}
		said := map[string]bool{}
		return withSides(ctx, content, "ruby", limit, func(turn int) (*chainReader, []engine.Observation, bool, string) {
			r := &rubyReader{chainReader: newChainReader(ctx, content, "ruby", limit)}
			r.turnOf, r.said = turn, said
			tokens, _ := rubyTokens(r.work, r.source)
			r.breaks = sourceLineBreaks(ctx, content)
			read := func() { r.statements() }
			ready := func() {
				r.method, r.included, r.begins, r.lists = "", nil, chainToken{}, map[int][]*chainVariable{}
				r.fresh()
			}
			r.readAll(tokens, ready, read, read)
			if ctx.Err() != nil {
				return nil, nil, false, sourceDeadlineGap
			}
			found, overflow, reason := r.finish(ctx)
			return &r.chainReader, found, overflow, reason
		})
	}
}

// Words that end an argument, or start another statement.
var rubyStops = wordSet("if unless while until and or then do rescue in end else elsif when ensure")

// rubyLevels are the signs between two values. Those with a higher number come
// first, so that a + b * c is a + (b * c).
var rubyLevels = signLevels("?", ".. ...", "||", "&&", "<=> == === != =~ !~", "< <= > >=", "| ^", "&", "<< >>", "+ -", "* / %", "**")

// Signs that change the value of a name.
var rubyChanges = wordSet("+= -= *= /= %= **= |= &= ^= <<= >>=")

// Words that start another part of an if, a case, a begin or a method.
var rubyParting = wordSet("else elsif when in rescue ensure")

var rubyTurns = map[string]chainTurn{"else": elseTurn, "elsif": partTurn, "when": caseTurn, "in": caseTurn}

// statements reads up to the end of this part and gives the value of the last
// statement. With an else and the like, each of the parts can give it.
func (r *rubyReader) statements() chainValue {
	var value, last chainValue
	parts, ensured, rescued := 0, false, false
	over := func() {
		switch {
		case ensured:
		case parts == 0:
			value = last
		default:
			value = r.parted(value, last)
		}
		parts++
		last = chainValue{sort: nilValue}
	}
	for r.at < r.end && r.work.more() && !r.overflow {
		at, token := r.at, r.peek()
		if token.sign(";") || token.sign(",") || token.kind == wordChain && token.pair == 0 && (token.text == "then" || token.text == "do") {
			r.at++
			continue
		}
		if token.kind == wordChain && token.pair == 0 && rubyParting[token.text] {
			r.at++
			if parts == 0 && (token.text == "when" || token.text == "in") {
				last = chainValue{sort: nilValue}
			}
			over()
			switch {
			case token.text == "rescue":
				r.rescues()
				rescued = true
			case token.text == "ensure":
				r.ensures()
			case rescued && token.text == "else":
				r.rescuedElse()
			default:
				r.turn(rubyTurns[token.text])
			}
			switch token.text {
			case "elsif":
				r.expression()
			case "when":
				r.choices()
			case "in":
				r.forgets(r.lineEnd())
			case "rescue":
				r.errors()
			case "ensure":
				ensured = true
			}
			continue
		}
		if last = r.one(r.statement); r.at == at {
			r.at++
		}
	}
	over()
	return value
}

// lineEnd is where the line of this place ends, or the word then or a ; comes.
func (r *rubyReader) lineEnd() int {
	to := r.at
	for to < r.end && !r.tokens[to].breaks && !r.tokens[to].sign(";") && !(r.tokens[to].kind == wordChain && r.tokens[to].text == "then") {
		to++
	}
	return to
}

// choices reads the values after when.
func (r *rubyReader) choices() {
	for r.at < r.end && r.work.more() {
		if r.without(r.expression()); !r.accept(",") {
			return
		}
	}
}

// errors reads what is after rescue: the names of errors, and a name for the
// one that comes.
func (r *rubyReader) errors() {
	for to := r.lineEnd(); r.at < to && r.work.more(); {
		at := r.at
		if r.accept("=>") {
			r.forgets(to)
			return
		}
		if r.accept(",") {
			continue
		}
		if r.expression(); r.at == at {
			r.at++
		}
	}
}

// forgets takes the values from all names up to a place, since they get others.
// A name that is new hides a method of the class.
func (r *rubyReader) forgets(to int) {
	for ; r.at < to && r.work.more(); r.at++ {
		token := r.peek()
		if token.kind != wordChain && token.kind != labelChain || token.text == "" || token.text[0] >= 'A' && token.text[0] <= 'Z' {
			continue
		}
		if r.at > 0 && (r.tokens[r.at-1].sign(".") || r.tokens[r.at-1].sign("&.")) {
			r.keep(r.collected.outer, "="+token.text, chainValue{}) // self.name, other = 1, 2
			continue
		}
		if r.at > 0 && r.tokens[r.at-1].sign("^") { // In a pattern, it stands for what it has.
			continue
		}
		r.assign(token.text, chainValue{})
	}
}

func (r *rubyReader) statement() (value chainValue) {
	first := r.peek()
	to, runs := r.loops[first.start]
	switch {
	case !runs || first.text == "begin" && first.pair != 0 && to <= r.ends(first): // Only a retry in it.
		return r.plainStatement()
	case first.text == "begin" && first.pair != 0: // begin ... end while
		r.once(to, true, func() {
			r.looped = first.start
			value = r.plainStatement()
		})
	default:
		r.again(to, func() { value = r.plainStatement() })
	}
	return value
}

// plainStatement reads a statement with the words after it, such as if or while.
func (r *rubyReader) plainStatement() chainValue {
	mark, first := len(r.changed), r.peek()
	var value chainValue
	leaving := first.kind == wordChain && first.pair == 0 && rubyEndings[first.text] && !r.after(1).sign("=") && !r.after(1).sign(".")
	defer func() {
		if leaving {
			r.leaves()
		}
	}()
	if equals := r.targets(); equals > 0 {
		r.shares(equals)
	} else {
		r.stands = r.at
		value = r.expression()
		for r.peek().sign(",") && !r.peek().breaks && r.work.more() {
			r.at++
			r.expression()
			value = chainValue{}
		}
		if next := r.peek(); next.sign("=>") && !next.breaks { // settings => { alg: }, or 2048 => bits
			r.at++
			if name, to := r.peek(), r.lineEnd(); name.kind == wordChain && r.at+1 == to {
				r.at++
				r.assign(name.text, value)
			} else {
				r.forgets(to)
			}
			return chainValue{}
		}
	}
	for r.work.more() {
		token := r.peek()
		if token.kind != wordChain || token.breaks {
			break
		}
		switch leaving = leaving && !rubyStops[token.text]; token.text {
		case "if", "unless", "while", "until":
			r.at++
			r.expression()
			r.mayHold(mark)
			loops := token.text == "while" || token.text == "until"
			if !loops || first.text != "begin" || first.pair == 0 { // That runs at least once.
				r.leave(mark)
			}
			if loops {
				r.collected.loops[first.start] = r.peek().start
			}
		case "rescue":
			r.at++
			value = r.joined(value, r.expression())
			r.leave(mark)
		case "and", "or":
			r.at++
			r.maybe(func() { r.expression() })
			value = chainValue{start: first.start}
		case "in":
			r.at++
			r.forgets(r.lineEnd())
			return chainValue{}
		default:
			return value
		}
	}
	return value
}

// rubyEndings are the words after which nothing more of a part runs.
var rubyEndings = wordSet("return next break redo retry raise fail exit exit! abort throw")

// targets finds the = of a, b = c, where several names get a value. Zero is
// none.
func (r *rubyReader) targets() int {
	several, word := false, false
	for at := r.at; at < r.end; at++ {
		token := r.tokens[at]
		if at > r.at && token.breaks {
			return 0
		}
		switch {
		case token.kind == wordChain && token.pair == 0 && !word:
			word = true
			continue
		case token.kind != signChain:
			return 0
		case token.text == "=":
			if several {
				return at
			}
			return 0
		case token.text == ",":
			several = true
		case token.text == "(" && at == r.at, token.text == "(" && r.tokens[at-1].sign(","), token.text == "[" && !token.spaced:
			if token.pair <= at || token.pair >= r.end {
				return 0
			}
			at = token.pair
		case token.text == "*" || token.text == "." || token.text == "&." || token.text == "::":
		default:
			return 0
		}
		word = false
	}
	return 0
}

// shares reads a, b = c, d.
func (r *rubyReader) shares(equals int) {
	var names []string
	exact := true
	r.within(r.at, equals, func() {
		for r.at < r.end {
			token, after := r.peek(), r.after(1)
			if token.kind == wordChain && (after.sign(",") || after.kind == endChain) {
				names = append(names, token.text)
				r.at++
			} else {
				exact = exact && !token.sign("*")
				names = append(names, "")
				to := r.at
				for to < r.end && !r.tokens[to].sign(",") {
					to = max(to, r.tokens[to].pair) + 1
				}
				r.forgets(min(to, r.end))
			}
			r.accept(",")
		}
	})
	r.at = min(equals+1, r.end)
	value := r.expression()
	items := []chainArgument{{value: value}}
	for r.peek().sign(",") && !r.peek().breaks && r.work.more() {
		r.at++
		exact = exact && !r.peek().sign("*")
		if one := r.expression(); len(items) < longestValues {
			items = append(items, chainArgument{value: one})
		}
	}
	if len(items) == 1 {
		items = value.items
	}
	for i, name := range names {
		var one chainValue
		if exact && i < len(items) && items[i].name == "" {
			one = items[i].value
		}
		switch {
		case name == "":
		case name[0] >= 'A' && name[0] <= 'Z':
			r.keep(r.collected.fields, strings.TrimPrefix(within(r.class, name), "."), one)
		default:
			r.assign(name, one)
		}
	}
}

// assigned reads what comes after a =. At the start of a statement that can be
// several values, which make a list.
func (r *rubyReader) assigned(first bool) chainValue {
	value := r.expression()
	if first && r.peek().sign(",") && !r.peek().breaks {
		items := []chainArgument{{value: value}}
		for r.peek().sign(",") && !r.peek().breaks && r.work.more() {
			r.at++
			if one := r.expression(); len(items) < longestValues {
				items = append(items, chainArgument{value: one})
			}
		}
		value = listOf(value.start, items)
	}
	if next := r.peek(); next.kind == wordChain && next.text == "rescue" && !next.breaks {
		r.at++
		value = r.joined(value, r.expression())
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
	return r.between(1)
}

// between reads values with signs between them, as far as the signs have this
// level or a higher one.
func (r *rubyReader) between(least int) chainValue {
	first := r.peek()
	value := r.operand()
	for r.work.more() {
		token := r.peek()
		level := rubyLevels[token.text]
		if token.breaks || token.kind != signChain || level < max(least, 1) {
			break
		}
		r.at++
		if token.text == "?" {
			value = r.choice()
			continue
		}
		mark := len(r.changed)
		other := r.between(level + 1)
		switch token.text {
		case "|": // OP_NO_SSLv3 | OP_NO_TLSv1_3
			value = listOf(value.start, []chainArgument{{value: value}, {value: other}})
		case "+", "-", "*", "/", "**", "<<":
			switch {
			case token.text == "<<" && value.sort == listValue:
				made := r.with(value, chainArgument{value: other})
				if value.variable != nil {
					r.change(value.variable, made)
				} else {
					r.changesPart(value)
				}
				value = made
			case token.text == "<<" && value.sort == objectValue: // digest << data
			case token.text == "<<" && value.sort != numberValue:
				if value.variable != nil { // Also when it is not known now, so that each time notes the same.
					r.change(value.variable, chainValue{text: value.variable.value.text})
				} else {
					r.changesPart(value)
				}
				value = chainValue{start: value.start}
			default:
				value = calculated(value, token.text, other)
			}
		case "||":
			r.leave(mark)
			if value.sort == nilValue {
				value = other
			} else {
				value = r.either(value, other)
			}
		case "&&":
			r.leave(mark)
			value = chainValue{start: value.start}
		case "..", "...":
			value = chainValue{class: rangeClass, start: value.start}
		case "==", "!=", "===":
			r.without(value)
			r.without(other)
			value = chainValue{start: value.start}
		case "=~":
			if first.kind == textChain {
				r.matches(first.text)
			}
			value = chainValue{start: value.start}
		default:
			value = chainValue{start: value.start}
		}
	}
	return value
}

// rangeClass is the class of a value such as 1..3, of which nothing else is known.
const rangeClass = "range"

// choice reads what comes after a ?, which is one value or the other. In place of
// the other one, there can be another condition with its values.
func (r *rubyReader) choice() chainValue {
	made := chainValue{sort: nilValue}
	for {
		mark := len(r.changed)
		one := r.expression()
		r.leave(mark)
		if next := r.peek(); !r.accept(":") && (next.kind != symbolChain || next.breaks) { // As in a ? 1 :two.
			return chainValue{start: one.start}
		}
		made = r.either(made, one)
		mark = len(r.changed)
		other := r.between(rubyLevels["?"] + 1)
		r.leave(mark)
		if next := r.peek(); !next.sign("?") || next.breaks || !r.work.more() {
			return r.either(made, other)
		}
		r.at++
	}
}

// matches is for a pattern that gives values to names, as in
// /(?<alg>\w+)/ =~ text.
func (r *rubyReader) matches(pattern string) {
	for {
		_, rest, found := strings.Cut(pattern, "(?<")
		if !found {
			return
		}
		name, _, _ := strings.Cut(rest[:min(len(rest), longestName)], ">")
		if name != "" && r.variable(name) != nil {
			r.assign(name, chainValue{})
		}
		pattern = rest
	}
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
		r.outmost = token.text == "::"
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
		r.inside(token, func() { value = listOf(token.start, r.list(true)) })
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
		r.fresh()
		r.waits = true
		r.blockOf()
		r.close()
	}
	return value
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
	case "else", "elsif", "when", "in", "rescue", "ensure": // The next part comes.
		r.at--
		return nothing
	case "def": // def name = value
		r.defines(token)
		return nothing
	case "return", "next", "break":
		if token.text != "return" {
			r.leavesLoop(token.text == "next")
		}
		if next := r.peek(); next.breaks || next.closes() || next.sign(";") || next.kind == wordChain && next.pair == 0 && rubyStops[next.text] {
			if nothing.sort = nilValue; token.text == "return" {
				r.gives(nothing)
			}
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
	case "retry": // Nothing comes after it.
		r.collected.loops[r.begins.start] = r.ends(r.begins)
		nothing.sort = nilValue
		return nothing
	case "alias":
		r.renames(r.next().text, r.next().text)
		return nothing
	case "undef":
		r.at = min(r.at+1, r.end)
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
		r.fresh()
		r.blockOf()
	case "begin":
		r.inside(token, func() {
			r.maybe(func() {
				r.surely()
				r.repeats(token, func() { value = r.statements() })
			})
		})
	case "if", "unless", "case":
		r.inside(token, func() {
			r.maybe(func() {
				if !r.peek().breaks {
					r.statement() // The condition.
				}
				r.always()
				value = r.statements()
			})
		})
	case "while", "until":
		if word, next := r.peek(), r.after(1); word.kind == wordChain && word.text == map[string]string{"while": "true", "until": "false"}[token.text] && (next.breaks || next.sign(";") || next.text == "do") {
			r.inside(token, func() { r.once(r.ends(token), false, func() { r.statement(); r.statements() }) })
			break
		}
		r.inside(token, func() { r.maybe(func() { r.again(r.ends(token), func() { r.statement(); r.statements() }) }) })
	case "for":
		r.inside(token, func() { r.maybe(func() { r.again(r.ends(token), r.forEach) }) })
	default:
		r.inside(token, func() { r.maybe(func() { r.statements() }) })
	}
	return value
}

// repeats reads a part that a retry in it can run again.
func (r *rubyReader) repeats(token chainToken, read func()) {
	outer := r.begins
	r.begins = token
	if _, runs := r.loops[token.start]; runs && r.looped != token.start {
		out, loop := r.out, r.loop
		r.again(r.ends(token), func() {
			if len(r.marks) != 0 {
				r.marks[len(r.marks)-1].loop = r.loop
			}
			if out != nil && out.loop == loop { // A break in it is for the loop around it.
				out.loop = r.loop
			}
			read()
		})
		if out != nil && out.loop > loop {
			out.loop = loop
		}
	} else {
		read()
	}
	r.begins = outer
}

// renames is for alias_method :name, :old. A method that has the name already
// can give the one or the other.
func (r *rubyReader) renames(name, old string) {
	value := chainValue{text: name}
	if known := r.methodOf(r.class, old); known != nil {
		value = known.value
	}
	if name != "" {
		r.collected.written[name] = true
		r.keep(r.collected.methods, r.class+"#"+name, value)
	}
}

// forEach reads what is after for.
func (r *rubyReader) forEach() {
	to := r.at
	for to < r.end && !(r.tokens[to].kind == wordChain && r.tokens[to].text == "in") {
		to++
	}
	from := r.at
	r.at = min(to+1, r.end)
	each := r.eachOf(r.expression())
	next := r.at
	if r.at = from; to == from+1 && r.peek().kind == wordChain {
		r.assign(r.next().text, each)
	}
	r.forgets(to)
	r.at = next
	r.statements()
}

// classNamed gives the whole name of a class of the file, such as Outer.Inner for
// Inner, as the class of a place sees it.
func (r *rubyReader) classNamed(class, name string) string {
	for ; class != ""; class = class[:max(0, strings.LastIndexByte(class, '.'))] {
		if _, known := r.bases[within(class, name)]; known {
			return within(class, name)
		}
	}
	return name
}

// classFrom is classNamed for a value, which can have :: before it.
func (r *rubyReader) classFrom(class string, value chainValue) string {
	if value.outside {
		return value.text
	}
	return r.classNamed(class, value.text)
}

func (r *rubyReader) classOf(token chainToken) {
	outer, method, included := r.class, r.method, r.included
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
			if _, known := r.collected.bases[r.class]; !known {
				r.collected.bases[r.class] = nil
			}
			if r.accept("<") {
				if base := r.expression(); base.sort == pathValue {
					r.comesFrom(r.class, r.classFrom(outer, base))
				}
			}
		}
		r.method = ""
		r.apart(func() {
			r.open(true)
			r.statements()
			r.close()
		})
	})
	r.class, r.method, r.included = outer, method, included
}

// defines reads a method, with or without its own end.
func (r *rubyReader) defines(token chainToken) {
	name := r.next()
	key := r.class + "#" + name.text
	if r.peek().sign(".") { // def self.name
		r.at++
		key = r.class + "#" + r.next().text
	}
	outer := r.method
	r.defining = key
	r.method, r.collected.written[key[strings.IndexByte(key, '#')+1:]] = key, true
	r.apart(func() {
		r.open(true)
		if open := r.peek(); open.sign("(") && !open.breaks {
			r.at++
			r.inside(open, r.parameters)
		} else if token.pair != 0 {
			r.within(r.at, r.lineEnd(), r.parameters)
		}
		r.defining = ""
		for _, known := range r.scopes[len(r.scopes)-1].names {
			known.given = key[strings.IndexByte(key, '#')+1:]
		}
		switch {
		case token.pair != 0:
			r.inside(token, func() { r.maybe(func() { r.repeats(token, func() { r.gives(r.statements()) }) }) })
		case r.accept("="):
			r.gives(r.expression())
		}
		r.close()
	})
	r.method = outer
}

// gives keeps what a method gives.
func (r *rubyReader) gives(value chainValue) {
	if r.method != "" {
		r.keep(r.collected.methods, r.method, value)
	}
}

// parameters reads the names that a method or a block gets.
func (r *rubyReader) parameters() {
	function := r.defining
	r.defining = ""
	for place := 0; r.at < r.end && r.work.more(); {
		token := r.next()
		switch token.kind {
		case labelChain:
			known := r.declare(token.text, chainValue{text: token.text})
			if next := r.peek(); !next.sign(",") && next.kind != endChain {
				r.usual(known, r.expression())
			}
			r.getsPassed(known, function, -1, token.text)
		case wordChain:
			known := r.declare(token.text, chainValue{text: token.text})
			if r.accept("=") {
				r.usual(known, r.expression())
			}
			r.getsPassed(known, function, place, "")
			place++
		}
	}
}

// blockOf reads { |name| ... } or do |name| ... end.
func (r *rubyReader) blockOf() {
	token := r.peek()
	if !token.sign("{") && !(token.kind == wordChain && token.text == "do" && token.pair != 0) {
		return
	}
	r.at++
	first, waits, opens := r.yields, r.waits, r.opens
	place, class, method := r.chainPlace, r.class, r.method
	endless := r.at > 1 && r.tokens[r.at-2].kind == wordChain && r.tokens[r.at-2].text == "loop" && !(r.at > 2 && r.tokens[r.at-3].sign("."))
	r.tapped = first
	var names []*chainVariable
	gets := func(name string) {
		known := r.declare(name, first)
		if names = append(names, known); first.sort == listValue && first.variable != nil {
			r.sharesList(known, first.variable, false)
		} else if first.sort == listValue && first.partOf != nil {
			r.sharesList(known, first.partOf, true)
		}
	}
	if r.fresh(); opens != "" {
		r.class, r.method = opens, ""
	}
	read := func() {
		if r.accept("|") {
			to := r.at
			for to < r.end && !r.tokens[to].sign("|") && r.work.more() {
				to++
			}
			name := r.peek()
			r.within(r.at, to, r.parameters)
			r.accept("|")
			if name.kind == wordChain {
				gets(name.text)
			}
		} else if first.sort != unknownValue {
			gets("it")
			gets("_1")
		}
		r.statements()
		for _, one := range names {
			if one.changes {
				r.tapped = one.value
			}
		}
	}
	r.open(false)
	if waits {
		r.apart(func() { r.inside(token, read) })
	} else {
		r.block = r.number()
		if endless {
			r.inside(token, func() { r.once(r.ends(token), false, read) })
		} else {
			r.inside(token, func() { r.maybe(func() { r.again(r.ends(token), read) }) })
		}
		r.chainPlace = place
	}
	r.close()
	r.class, r.method = class, method
}

// fresh forgets what the call before has said about its block.
func (r *rubyReader) fresh() {
	r.yields, r.waits, r.taps, r.opens = chainValue{}, false, false, ""
}

// list reads the values in a bracket, or those after a call without one.
func (r *rubyReader) list(bracket bool) []chainArgument {
	var list []chainArgument
	add := func(one chainArgument) {
		if one.name != "" {
			if at := slices.IndexFunc(list, func(before chainArgument) bool { return before.name == one.name }); at >= 0 {
				list[at] = one
				return
			}
		}
		switch {
		case len(list) < longestValues:
			list = append(list, one)
		case one.name != "":
			list[longestValues-1] = chainArgument{name: otherPairs}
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
			switch value := r.expression(); {
			case value.sort == listValue:
				for _, item := range value.items {
					add(item)
				}
			case token.text == "**": // It can have any of the pairs before it.
				for i := range list {
					if list[i].name != "" {
						list[i].value = chainValue{}
					}
				}
				add(chainArgument{name: otherPairs})
			default:
				add(chainArgument{name: otherItems})
			}
		case token.sign("...") && r.after(1).closes(): // All that the method around it got.
			r.at++
			add(chainArgument{name: otherItems})
		case token.sign("&"): // A block.
			if r.at++; !r.peek().closes() {
				r.expression()
			}
		case token.kind == labelChain:
			r.at++
			r.inText(token, func() { r.statements() })
			one.name = token.text
			if next := r.peek(); next.sign(",") || next.closes() || next.breaks && !bracket { // key: for key: key
				one.value = r.holds(r.held(token.text))
			} else {
				one.value = r.expression()
			}
			r.pair(one, token.start)
			add(r.beside(list, one))
		default:
			one.value = r.expression()
			if r.accept("=>") {
				one.quoted = one.value.sort == textValue && !one.value.symbol
				if one.name = one.value.last(); one.name == "" {
					one.name = otherPairs // Any name.
				}
				if one.value = r.expression(); one.name != otherPairs {
					r.pair(one, token.start)
				} else {
					one.value = chainValue{}
				}
				one = r.beside(list, one)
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

// beside is for a pair in a list that has one with the same name already, but a
// text for a symbol or the other way round. { "a" => 1, a: 2 } has two pairs,
// and a call can use the one or the other.
func (r *rubyReader) beside(list []chainArgument, one chainArgument) chainArgument {
	if one.name == "" || one.name == otherPairs {
		return one
	}
	if at := slices.IndexFunc(list, func(before chainArgument) bool { return before.name == one.name }); at >= 0 && list[at].quoted != one.quoted {
		one.value = r.either(list[at].value, one.value)
	}
	return one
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
	next, first := r.peek(), r.at-1 == r.stands
	if next.kind == signChain && !next.breaks {
		switch {
		case next.text == "=":
			r.at++
			value := r.assigned(first)
			r.assign(token.text, value)
			r.gets(chainValue{}, token.text, value, false, token.start)
			return value
		case next.text == "||=":
			r.at++
			return r.usually(token.text, r.assigned(false))
		case next.text == "&&=":
			r.at++
			value := r.assigned(false)
			r.assign(token.text, value)
			return value
		case rubyChanges[next.text]:
			r.at++
			value := calculated(r.holds(r.held(token.text)), strings.TrimSuffix(next.text, "="), r.expression())
			r.assign(token.text, value)
			return value
		}
	}
	if known := r.held(token.text); known != nil {
		value := r.holds(known)
		if value.start = token.start; value.sort == unknownValue && value.text == "" {
			value.text = token.text
		}
		value.variable = known
		return value
	}
	list := r.given()
	r.fresh()
	return r.ownCall(token.text, list, token.start)
}

// usually is name ||= value, which counts only when the name has nothing yet.
func (r *rubyReader) usually(name string, value chainValue) chainValue {
	known := r.held(name)
	held := r.holds(known)
	if known == nil || known.empty || held.sort == nilValue {
		r.assign(name, value)
		return value
	}
	if rubyObject(name) {
		r.keep(r.collected.fields, r.fieldOf(name), value)
	}
	if value = r.either(held, value); !known.kept {
		r.put(known, value)
	}
	return value
}

// rubyObject says if a name is one of a whole object, or of the whole program.
func rubyObject(name string) bool { return name != "" && (name[0] == '@' || name[0] == '$') }

func (r *rubyReader) fieldOf(name string) string {
	if name[0] == '$' {
		return name
	}
	return r.class + name
}

// held finds what a name holds.
func (r *rubyReader) held(name string) *chainVariable {
	if !rubyObject(name) {
		return r.variable(name)
	}
	known := r.fieldAt(r.fieldOf(name))
	if known == nil && name[0] == '@' {
		for _, base := range r.from(r.class) {
			if known = r.fields[base+name]; known != nil {
				break
			}
		}
	}
	return known
}

func (r *rubyReader) assign(name string, value chainValue) {
	if value.sort == unknownValue {
		value.text = ""
	}
	if rubyObject(name) {
		r.setField(r.fieldOf(name), value)
		r.holdsList(r.variable(here+r.fieldOf(name)), value)
		return
	}
	r.set(name, value)
	r.holdsList(r.variable(name), value)
}

// holdsList remembers where a list comes from that a name has got.
func (r *rubyReader) holdsList(known *chainVariable, value chainValue) {
	if known == nil {
		return
	}
	part := 0
	if known.left = 0; len(r.marks) != 0 {
		part = r.marks[len(r.marks)-1].part
	}
	if known.list != 0 && part <= known.listPart { // It is not the list that it had before.
		r.lists[known.list] = slices.DeleteFunc(r.lists[known.list], func(one *chainVariable) bool { return one == known })
		known.left, known.list, known.loose = known.list, 0, false
	}
	if known.list == 0 {
		known.listPart = part
	}
	switch {
	case value.sort != listValue || value.variable == known:
	case value.variable != nil:
		r.sharesList(known, value.variable, false)
	case value.partOf != nil:
		r.sharesList(known, value.partOf, true)
	}
}

// mayHold is for a statement with an if after it. The names that got a value in
// it can still hold the lists that they had.
func (r *rubyReader) mayHold(mark int) {
	for _, change := range r.changed[min(mark, len(r.changed)):] {
		if known := change.variable; known.left != 0 && len(r.lists[known.left]) != 0 {
			r.sharesList(known, r.lists[known.left][0], true)
			known.left = 0
		}
	}
}

// sharesList is for a name that gets the list of another one, or a list that is
// in it.
func (r *rubyReader) sharesList(known, from *chainVariable, loose bool) {
	for _, one := range []*chainVariable{known, from} {
		if len(r.lists[one.list]) == 0 {
			one.list = r.number()
			r.lists[one.list] = []*chainVariable{one}
		}
	}
	if known.list == from.list {
		return
	}
	mine, others := r.lists[known.list], r.lists[from.list]
	if len(mine)+len(others) > mostNames {
		others = slices.DeleteFunc(others, func(one *chainVariable) bool { return one != from && !one.kept && r.variable(one.name.name) != one })
	}
	if len(mine)+len(others) > mostNames {
		r.put(known, chainValue{})
		return
	}
	known.loose = loose || len(mine) > 1 // It can still be the list that it had before.
	delete(r.lists, known.list)
	for _, one := range mine {
		one.list = from.list
	}
	r.lists[from.list] = append(others, mine...)
}

// mostNames is how many names of one list are followed.
const mostNames = 32

// change is for a list or a text that changes. All names that hold it then have
// another value.
func (r *rubyReader) change(known *chainVariable, made chainValue) {
	before := known.value
	if known.given != "" {
		r.collected.alters[known.given] = true
	}
	r.replace(known, made)
	if known.list == 0 {
		return
	}
	for _, other := range r.lists[known.list] {
		switch {
		case other == known:
		case other.value.sort != listValue:
			r.replace(other, chainValue{text: other.value.text})
		case known.loose || other.loose || !other.value.same(before):
			r.replace(other, r.with(other.value, chainArgument{name: otherPairs}))
		default:
			r.replace(other, made)
		}
	}
}

// replace is put, also for what a method of the file gives.
func (r *rubyReader) replace(known *chainVariable, made chainValue) {
	if field, found := strings.CutPrefix(known.name.name, here); found {
		r.setField(field, made)
		return
	}
	class, name, method := strings.Cut(known.field, "#")
	if !method || !known.kept {
		r.put(known, made)
		return
	}
	r.keep(r.collected.methods, known.field, made)
	if r.fields[class+"@"+name] != nil { // After attr_reader :name.
		r.keep(r.collected.fields, class+"@"+name, made)
	}
}

// lends is for a call that gets lists. A method of the file can change them.
func (r *rubyReader) lends(name string, list []chainArgument) {
	if !r.alters[name] {
		return
	}
	for _, one := range list {
		switch known := one.value.variable; {
		case known == nil:
		case one.value.sort == listValue:
			r.change(known, r.with(one.value, chainArgument{name: otherPairs}))
		case one.value.sort == unknownValue:
			r.change(known, chainValue{text: known.value.text})
		}
	}
}

// constant reads a name such as OpenSSL::PKey::RSA or ALGORITHM.
func (r *rubyReader) constant(token chainToken) chainValue {
	path, first, outmost := token.text, r.at-1 == r.stands, r.outmost
	r.outmost = false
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
		if rubyMakers[r.peek().text] && r.after(1).sign(".") { // Name = Class.new(Other) do
			r.naming = strings.TrimPrefix(within(r.class, path), ".")
		}
		value := r.assigned(first)
		r.naming = ""
		r.keep(r.collected.fields, strings.TrimPrefix(within(r.class, path), "."), value)
		return value
	}
	if value, found := r.constantValue(path, outmost); found {
		value.start = token.start
		return value
	}
	if value, found := r.elsewhere(path, token.start); found {
		return value
	}
	value := chainValue{sort: pathValue, text: r.whole(r.longName(path)), outside: outmost, start: token.start}
	if next.sign("(") && !next.spaced { // String(name)
		list := r.given()
		if len(list) == 1 && (path == "String" || path == "Integer" || path == "Array") {
			made := list[0].value
			if path == "Integer" {
				made = asNumber(made)
			}
			return made
		}
		return r.call(value, "()", list, token.start)
	}
	if !next.sign(".") && !next.sign("&.") && !next.sign("::") {
		r.alone(value)
	}
	return value
}

// constantValue finds a constant of the file, from the class of this place
// outwards. With :: before it, it is one of no class.
func (r *rubyReader) constantValue(path string, outmost bool) (chainValue, bool) {
	find := func(name string) (chainValue, bool) {
		known := r.fields[name]
		if known == nil {
			return chainValue{}, false
		}
		r.stand(known.value.sides)
		value := known.value
		value.variable = known
		return value, true
	}
	if outmost {
		return find(path)
	}
	for class := r.class; class != ""; class = class[:max(0, strings.LastIndexByte(class, '.'))] {
		if value, found := find(within(class, path)); found {
			return value, true
		}
	}
	for _, base := range r.from(r.class) {
		if value, found := find(within(base, path)); found {
			return value, true
		}
	}
	return find(path)
}

// longName gives OpenSSL::SSL::SSLContext for TLS::SSLContext, after
// TLS = OpenSSL::SSL.
func (r *rubyReader) longName(path string) string {
	for end := strings.LastIndexByte(path, '.'); end > 0; end = strings.LastIndexByte(path[:end], '.') {
		if value, found := r.constantValue(path[:end], false); found {
			if value.sort == pathValue && value.text != path[:end] {
				return value.text + path[end:]
			}
			return path
		}
	}
	return path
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
			if value.sort == pathValue && token.sign("::") && name.kind == wordChain && name.text[0] >= 'A' && name.text[0] <= 'Z' && !r.peek().sign("(") {
				value = chainValue{sort: pathValue, text: within(value.text, name.text), start: value.start} // keys::RSA, after keys = OpenSSL::PKey.
				continue
			}
			value = r.member(value, name)
		case token.sign("[") && !token.spaced && !token.breaks:
			value = r.element(value)
		case (token.sign("{") || token.kind == wordChain && token.text == "do" && token.pair != 0) && !token.breaks:
			if last := r.tokens[r.at-1]; last.kind != wordChain && !last.sign(")") && last.kind != labelChain && token.sign("{") {
				return value
			}
			taps := r.taps
			if r.blockOf(); taps {
				value = r.tapped
			}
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
			value := r.assigned(false)
			if on.sort == pathValue || on.sort == unknownValue { // self.key = value, or the property of another object.
				r.keep(r.collected.outer, "="+name.text, value)
			}
			r.gets(on, name.text, value, adds, name.start)
			return value
		}
	}
	list := r.given()
	r.fresh()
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
	next := r.peek()
	if !next.sign("=") && !next.sign("||=") || next.breaks {
		value := r.valueAt(on, key)
		if value.start = open.start; value.sort == unknownValue && key.last() != "self" {
			value.text = key.last()
		}
		return value
	}
	r.at++
	one := r.beside(on.items, chainArgument{name: key.last(), value: r.assigned(false), quoted: key.sort == textValue && !key.symbol})
	if next.sign("||=") && (on.sort != listValue || hasPair(on, one.name) || hasPair(on, otherPairs)) {
		one.value = r.either(r.valueAt(on, key), one.value)
	}
	if one.name == "" || key.sort == numberValue {
		one = chainArgument{name: otherPairs}
	} else if r.pair(one, open.start); one.name == "version" && on.sort == unknownValue { // conn.ssl[:version] = :TLSv1_2
		r.gets(on, one.name, one.value, false, open.start)
	}
	switch {
	case on.variable != nil && on.sort == listValue:
		r.change(on.variable, r.with(on, one))
	case on.variable != nil && (on.sort == nilValue || on.sort == unknownValue):
		r.change(on.variable, r.with(listOf(on.start, []chainArgument{{name: otherPairs}}), one))
	case on.variable != nil && on.sort == textValue: // name["RS"] = "ES"
		r.change(on.variable, chainValue{})
	default:
		r.changesPart(on)
	}
	return one.value
}

// changesPart is for a change in a list that is in another one, as in
// options[:jwt][:algorithm] = other.
func (r *rubyReader) changesPart(on chainValue) {
	if known := on.partOf; known != nil && on.variable == nil {
		if value := known.value; value.sort == listValue {
			r.change(known, r.with(value, chainArgument{name: otherPairs}))
		} else {
			r.change(known, chainValue{text: value.text})
		}
	}
}

// valueAt finds the value for a key, or the one at a place. When the key is not
// known, it is what is known of each value.
func (r *rubyReader) valueAt(on, key chainValue) chainValue {
	value := elementOf(on, key)
	if on.sort == listValue && value.sort == unknownValue && key.class != rangeClass && (key.last() == "" || key.sort == unknownValue) &&
		len(on.items) != 0 && len(on.items) <= mostNames && !hasPair(on, otherPairs) && !hasPair(on, otherItems) {
		value = on.items[0].value
		for _, one := range on.items[1:] {
			value = r.either(value, one.value)
		}
	}
	if value.variable = nil; on.variable != nil {
		value.partOf = on.variable
	} else {
		value.partOf = on.partOf
	}
	return value
}

func hasPair(list chainValue, name string) bool {
	return slices.ContainsFunc(list.items, func(one chainArgument) bool { return one.name == name })
}

// reaches says if a list has something at the place that this number says.
func reaches(list, key chainValue) bool {
	place := key.number()
	return list.sort == listValue && key.sort == numberValue && (key.text == "0" || place > 0) && place < len(list.items) &&
		!slices.ContainsFunc(list.items[:place+1], func(one chainArgument) bool { return one.name != "" })
}

// elementOf finds the value for a key, or the one at a place.
func elementOf(on, key chainValue) chainValue {
	if on.sort != listValue {
		return chainValue{}
	}
	name := key.last()
	if name == "" {
		return chainValue{}
	}
	for i := len(on.items) - 1; i >= 0; i-- {
		if on.items[i].name == name {
			return on.items[i].value
		}
	}
	if reaches(on, key) {
		return on.items[key.number()].value
	}
	return chainValue{}
}
