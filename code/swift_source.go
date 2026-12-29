// SPDX-License-Identifier: Apache-2.0

package code

import (
	"context"
	"slices"
	"strconv"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

// swiftReader follows the calls of a Swift file, see chainReader.
type swiftReader struct {
	chainReader
	imports  map[string]bool
	method   string           // The function that this place is in.
	header   bool             // In a condition, where a { starts the next part and is no closure.
	loose    bool             // Not in a function, so that a name is known in the whole file.
	itself   chainValue       // What self is in an extension of a type of a library.
	wanted   chainValue       // The type that this function gives.
	choices  int              // How many #if this place is in.
	floor    int              // How many marks there were when this part started. Its #endif ends none of them.
	lastBody bodyPlace        // What bodyEnd found last.
	lent     []*chainVariable // Those that a call gets with an &, so it can change them.
	wrapped  bool             // After an attribute such as @State, which can change a property.
	lazy     bool             // After the word lazy.
	extended chainValue       // The type of a library that this extension is for.
}

func swiftSource(ctx context.Context) func([]byte, int) ([]engine.Observation, bool, string) {
	return func(content []byte, limit int) ([]engine.Observation, bool, string) {
		if !hasAny(content, swiftParts) && !hasAny(content, nameParts) {
			return nil, false, ""
		}
		said := map[string]bool{}
		return withSides(ctx, content, "swift", limit, func(turn int) (*chainReader, []engine.Observation, bool, string) {
			r := &swiftReader{chainReader: newChainReader(ctx, content, "swift", limit), imports: map[string]bool{}}
			r.turnOf, r.said = turn, said
			tokens, _ := swiftTokens(r.work, r.source)
			r.breaks = sourceLineBreaks(ctx, content)
			ready := func() {
				r.method, r.header, r.loose, r.itself, r.lent, r.choices, r.floor = "", false, true, chainValue{}, nil, 0, 0
				r.wanted, r.wrapped, r.extended = chainValue{}, false, chainValue{}
			}
			r.readAll(tokens, ready, func() { r.statements() }, func() { r.header, r.loose = false, false; r.statements() })
			if ctx.Err() != nil {
				return nil, nil, false, sourceDeadlineGap
			}
			found, overflow, reason := r.finish(ctx)
			return &r.chainReader, found, overflow, reason
		})
	}
}

// Words before a declaration. Some are also names, so another word follows.
var swiftModifiers = wordSet("public private fileprivate internal open package static final override mutating nonmutating convenience required lazy weak unowned " +
	"indirect dynamic optional nonisolated isolated distributed prefix postfix infix async borrowing consuming")

// Words that start another part, so an expression is over.
var swiftStops = wordSet("in else where case default catch while for if guard return throw break continue fallthrough do repeat switch let var func import " +
	"class struct enum extension protocol typealias defer")

// swiftLevels are the signs between two values. Those with a higher number come
// first. The words as and is stand between the signs of a range and ??.
var swiftLevels = signLevels("?", "||", "&&", "== != === !== > < >= <=", "??", "", "... ..<", "+ - | ^ &+ &-", "* / % & &*", "<<")

const swiftCasts = 6 // The level of as and is.

// Signs that change the value of a name.
var swiftChanges = wordSet("+= -= *= /= %= |= &= ^= <<= >>= &+= &-= &*= &<<= &>>=")

// nothing is what a statement gives that is no value.
var nothing = chainValue{sort: nilValue}

// statements reads up to the end of this part. It gives a value when that is a
// single one. In a switch, each of its parts can give it.
func (r *swiftReader) statements() chainValue {
	value, last := nothing, nothing
	depth, floor, count, cases := len(r.marks), r.floor, 0, 0
	r.floor = depth
	over := func() {
		if count == 1 {
			value = r.parted(value, last)
			if cases == 0 || value.sort != unknownValue {
				value.start = last.start
			}
		}
		count = 0
	}
	for r.at < r.end && r.work.more() && !r.overflow {
		at, token := r.at, r.peek()
		if r.accept(";") {
			continue
		}
		if token.kind == wordChain && (token.text == "case" && !(r.loose && r.class != "") || token.text == "default" && r.after(1).sign(":")) {
			over()
			if cases++; cases > 1 {
				r.close()
			}
			r.open(false)
			if r.turn(caseTurn); len(r.marks) != 0 {
				r.marks[len(r.marks)-1].covers = true
			}
			if r.at++; token.text == "case" {
				r.patterns()
			}
			r.accept(":")
			continue
		}
		count++
		if last = r.one(r.statement); r.at == at {
			r.at++
		}
	}
	over()
	if cases != 0 {
		r.close()
	}
	if len(r.marks) > depth { // An #if without its end.
		r.endOf(r.marks[depth])
		r.choices -= len(r.marks) - depth
		r.marks = r.marks[:depth]
	}
	r.floor = floor
	return value
}

// patterns reads what a case can be, up to the : or the = after it.
func (r *swiftReader) patterns() {
	for r.at < r.end && r.work.more() {
		r.pattern(false, chainValue{})
		if next := r.peek(); next.kind == wordChain && next.text == "where" {
			r.at++
			r.expression()
		}
		if !r.accept(",") {
			return
		}
	}
}

// pattern reads one, such as let .rsa(key, size). bound says that its names are
// new ones, and kind what is known of the value. Nothing in it is a use.
func (r *swiftReader) pattern(bound bool, kind chainValue) {
	r.depth++
	defer func() { r.depth-- }()
	if r.tooDeep() {
		return
	}
	name := ""
	var made *chainVariable
	for first := r.at; r.at < r.end && r.work.more(); {
		token := r.peek()
		if r.at > first && token.breaks {
			return
		}
		switch token.kind {
		case textChain:
			r.primary()
			continue
		case wordChain:
			r.at++
			next := r.peek()
			switch {
			case token.text == "where" || token.text == "in":
				r.at--
				return
			case token.text == "let" || token.text == "var":
				bound = true
			case token.text == "as" || token.text == "is":
				if r.accept("?"); token.text == "as" && made != nil {
					made.value = r.typeObject(r.typed())
					made.kind = made.value
				} else {
					r.typed()
				}
			case bound && token.text != "_" && !next.sign(".") && !next.sign("("):
				made = r.declare(token.text, kind)
				made.kind = kind
			default:
				name = token.text
			}
			continue
		case signChain:
			switch token.text {
			case ",", ":", "=", "{", ";", ")", "]", "}":
				return
			case ".":
				if r.at++; r.peek().kind == wordChain {
					name = r.next().text
				}
				continue
			case "(", "[":
				r.at++
				r.inside(token, func() {
					for place := 0; r.at < r.end && r.work.more(); place++ {
						at := r.at
						if r.peek().kind == wordChain && r.after(1).sign(":") {
							r.at += 2
						}
						inner := chainValue{}
						if known := r.types[casePart(name, place)]; known != nil && token.sign("(") {
							inner = known.value
						}
						if r.pattern(bound, inner); !r.accept(",") && r.at == at {
							r.at++
						}
					}
				})
				continue
			}
		}
		r.at++
	}
}

// casePart is the name of what case p256(P256.Signing.PrivateKey) holds at a
// place.
func casePart(name string, place int) string { return "case " + name + " " + strconv.Itoa(place) }

// enumCase reads case a, b(P256.Signing.PrivateKey), c = 4096 in an enum.
func (r *swiftReader) enumCase() {
	for r.at < r.end && r.work.more() {
		name := r.next()
		if open := r.peek(); open.sign("(") && !open.breaks {
			r.at++
			r.inside(open, func() {
				for place := 0; r.at < r.end && r.work.more(); place++ {
					at := r.at
					for r.peek().kind == wordChain && (r.after(1).sign(":") || r.after(1).kind == wordChain && r.after(2).sign(":")) {
						if r.at++; r.accept(":") {
							break
						}
					}
					r.keep(r.collected.types, casePart(name.text, place), r.typeObject(r.typed()))
					if r.accept("=") {
						r.expression()
					}
					if !r.accept(",") && r.at == at {
						r.at++
					}
				}
			})
		}
		if r.accept("=") {
			key := r.inClass(name.text) + ".rawValue"
			r.keep(r.collected.fields, key, r.expression())
			r.collected.fixed[key] = true
		}
		if !r.accept(",") {
			return
		}
	}
}

// goesOn says if the line after an #if goes on when this is its last sign.
func (r *swiftReader) goesOn(last chainToken) bool {
	return last.sign("&&") || last.sign("||") || last.sign("(") || last.sign("!")
}

func (r *swiftReader) statement() chainValue {
	r.depth++
	defer func() { r.depth-- }()
	if r.tooDeep() {
		return chainValue{}
	}
	if value, known := r.givenAs(r.wanted); known {
		return value
	}
	token, wrapped := r.peek(), r.wrapped
	r.wrapped = false
	switch {
	case token.sign("@"):
		r.wrapped = r.attribute() || wrapped
		return nothing
	case token.kind != wordChain:
		return r.expression()
	case token.text[0] == '#':
		switch token.text {
		case "#if", "#elseif", "#else", "#endif", "#sourceLocation", "#error", "#warning":
			for r.at++; r.at < r.end && !r.peek().breaks && !(r.peek().first && !r.goesOn(r.tokens[r.at-1])); {
				r.at++
			}
			switch token.text {
			case "#if":
				r.marks = append(r.marks, chainMark{at: len(r.changed), from: len(r.changed), part: r.number(), loop: r.loop})
				r.choices++
			case "#elseif", "#else":
				if turn := partTurn; len(r.marks) > r.floor {
					if token.text == "#else" {
						turn = elseTurn
					}
					r.turn(turn)
				}
			case "#endif":
				if len(r.marks) > r.floor {
					r.choices--
					r.endOf(r.marks[len(r.marks)-1])
					r.marks = r.marks[:len(r.marks)-1]
				}
			}
			return nothing
		}
		return r.expression()
	case swiftModifiers[token.text] || token.text == "class" && (r.after(1).text == "func" || r.after(1).text == "var"):
		next := r.after(1)
		r.wrapped = wrapped
		if next.sign("(") && next.pair > 0 && next.pair+1 < r.end && r.tokens[next.pair+1].kind == wordChain && !r.tokens[next.pair+1].breaks { // private(set) var
			r.at = next.pair + 1
			return nothing
		}
		if next.kind == wordChain && !next.breaks {
			r.at++
			return nothing
		}
		return r.expression()
	}
	r.wrapped = wrapped && (token.text == "let" || token.text == "var")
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
		r.lazy = r.at > 0 && r.tokens[r.at-1].kind == wordChain && r.tokens[r.at-1].text == "lazy"
		r.at++
		r.binding(token.text == "let", false)
	case "func", "init", "subscript", "deinit":
		if token.text == "func" || r.loose && (next.sign("(") || next.sign("?") || next.sign("!") || next.sign("<") || next.sign("{")) {
			r.at++
			r.functionOf(token.text)
			return nothing
		}
		return r.expression()
	case "class", "struct", "enum", "actor", "extension", "protocol":
		if named {
			r.at++
			r.typeOf(token.text)
			return nothing
		}
		return r.expression()
	case "typealias":
		r.at++
		name := r.next()
		if r.peek().sign("<") {
			r.generics()
		}
		if r.accept("=") && name.kind == wordChain {
			key, kind := r.inClass(name.text), r.typed()
			r.keep(r.collected.fields, key, kind)
			if r.collected.fixed[key] = true; r.choices > 0 { // There can be another one for it.
				r.keep(r.collected.types, "typealias "+key, r.typeObject(kind))
				r.hashType(kind)
			}
		}
	case "associatedtype":
		r.at = min(r.at+2, r.end)
	case "case": // Those of a switch are read elsewhere.
		r.at++
		r.enumCase()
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
		r.again(r.bodyEnd(), r.forEach)
	case "do", "defer", "repeat":
		if r.at++; r.peek().kind == wordChain && r.peek().text == "throws" {
			r.at++
			if open := r.peek(); open.sign("(") {
				r.at = min(open.pair+1, r.end)
			}
		}
		read := func() { r.statements() }
		if label := r.at - 3; token.text == "do" && label >= 0 && r.tokens[label+1].sign(":") && r.tokens[label].kind == wordChain && r.tokens[label].breaks && r.tokens[label].text != "default" {
			read = func() { r.maybe(func() { r.statements() }) } // break can leave it.
		} else if pair := r.peek().pair; token.text == "defer" { // It runs at the end of the part around it.
			read = func() { r.afterwards(func() { r.statements() }) }
		} else if pair > 0 && pair+1 < r.end && r.tokens[pair+1].kind == wordChain && r.tokens[pair+1].text == "catch" {
			r.maybe(func() {
				r.surely()
				r.open(false)
				r.body(read)
				for r.close(); r.peek().kind == wordChain && r.peek().text == "catch" && r.work.more(); {
					r.rescues()
					r.catch(read)
				}
			})
			break
		}
		r.open(false)
		if token.text == "repeat" {
			r.once(r.bodyEnd(), true, func() { r.body(read) })
		} else {
			r.body(read)
		}
		r.close()
	case "catch":
		r.catch(func() { r.maybe(func() { r.statements() }) })
	case "else":
		r.at++
		r.turn(stopsTurn)
	case "return", "throw", "yield":
		if token.text != "yield" {
			defer r.leaves()
		}
		if r.at++; next.breaks || next.closes() || next.sign(";") || next.kind == wordChain && next.text == "case" {
			return nothing
		}
		value := r.givenFor(r.wanted)
		if token.text == "return" {
			r.gives(value)
		}
	case "where":
		for r.at++; r.at < r.end && !r.peek().sign("{") && !r.peek().breaks; {
			r.at++
		}
	case "break", "continue", "fallthrough", "in":
		r.at++
		if labeled := next.kind == wordChain && !next.breaks && next.pair == 0; labeled && token.text != "fallthrough" && token.text != "in" {
			for out := r.out; out != nil; out = out.outer {
				out.over = true
			}
		} else if r.out != nil && (token.text == "continue" || token.text == "break" && r.out.cases == 0) {
			if r.leavesLoop(token.text == "continue"); token.text == "break" && r.out.loop == r.loop {
				r.leaves()
			}
		}
		if token.text == "continue" {
			r.leaves()
		} else if token.text == "fallthrough" && len(r.marks) != 0 {
			top := &r.marks[len(r.marks)-1]
			top.falls = top.begun
		}
	case "fatalError", "preconditionFailure", "exit", "abort":
		value := r.expression()
		if next.sign("(") {
			r.leaves()
		}
		return value
	default:
		return r.expression()
	}
	return nothing
}

// catch reads one with the part after it.
func (r *swiftReader) catch(read func()) {
	r.at++
	r.open(false)
	r.declare("error", chainValue{})
	if !r.peek().sign("{") {
		header := r.header
		r.header = true
		r.patterns()
		r.header = header
	}
	r.body(read)
	r.close()
}

// A bodyPlace is where the next { is, for every place from one to it.
type bodyPlace struct {
	of              *chainToken // The first token, as code in a text has its own.
	from, open, end int
}

// bodyEnd is where the next { ... } ends.
func (r *swiftReader) bodyEnd() int {
	if r.at >= r.end {
		return len(r.source)
	}
	last := &r.lastBody
	if last.of != &r.tokens[0] || last.end != r.end || r.at < last.from || r.at > last.open { // Loops without a body all look for the same one.
		last.of, last.from, last.open, last.end = &r.tokens[0], r.at, r.at, r.end
		for ; last.open < r.end && !r.tokens[last.open].sign("{"); last.open++ {
			if token := r.tokens[last.open]; token.sign("(") || token.sign("[") {
				last.open = max(last.open, token.pair)
			}
		}
	}
	if last.open >= r.end {
		return len(r.source)
	}
	return r.ends(r.tokens[last.open])
}

// forEach reads what is after for.
func (r *swiftReader) forEach() {
	r.open(false)
	var names []string
	next := r.peek()
	if next.kind == wordChain && next.text == "case" {
		r.at++
		r.pattern(false, chainValue{})
	}
	for next = r.peek(); next.kind != endChain && !(next.kind == wordChain && next.text == "in") && !next.sign("{") && r.work.more(); next = r.peek() {
		if r.at++; next.kind == wordChain {
			names = append(names, next.text)
		}
	}
	if next.kind == wordChain && next.text == "in" {
		r.at++
		header := r.header
		r.header = true
		each := r.eachOf(r.expression())
		for _, name := range names {
			if len(names) > 1 {
				each = chainValue{}
			}
			r.declare(name, each)
		}
		if next = r.peek(); next.kind == wordChain && next.text == "where" {
			r.at++
			r.expression()
		}
		r.header = header
	}
	r.body(func() { r.maybeAgain(func() { r.statements() }) })
	r.close()
}

// Attributes with a capital letter that leave a property as it is. The others,
// such as @State and @AppStorage, can give it another value.
var swiftPlainAttributes = wordSet("MainActor NSManaged NSCopying IBOutlet IBAction IBDesignable GKInspectable Sendable ObservationIgnored ObservationTracked " +
	"UIApplicationMain NSApplicationMain ViewBuilder Test Suite")

// attribute reads @Name(...). It says if this is one that can change a property.
func (r *swiftReader) attribute() (wraps bool) {
	r.at++
	first := r.peek()
	wraps = first.kind == wordChain && first.text[0] >= 'A' && first.text[0] <= 'Z' && !swiftPlainAttributes[first.text]
	for r.peek().kind == wordChain && !r.peek().spaced {
		if r.at++; !r.peek().sign(".") {
			break
		}
		r.at++
	}
	if open := r.peek(); open.sign("(") && !open.spaced && !open.breaks {
		r.at = min(open.pair+1, r.end)
	}
	return wraps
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
	value := nothing
	if r.peek().text == "while" {
		r.at++
		r.open(false)
		if r.peek().text == "true" && r.after(1).sign("{") {
			r.at++
			r.once(r.bodyEnd(), false, func() { r.body(func() { r.statements() }) })
			r.close()
			return value
		}
		r.again(r.bodyEnd(), func() {
			r.conditions()
			r.body(func() { r.maybeAgain(func() { r.statements() }) })
		})
		r.close()
		return value
	}
	r.maybe(func() {
		for first := true; r.work.more(); first = false {
			word := r.next()
			r.open(false)
			if r.conditions(); first {
				r.always()
			}
			if word.text == "switch" && r.out != nil {
				r.out.cases++
			}
			found := r.body(func() { value = r.parted(value, r.statements()) })
			if word.text == "switch" && r.out != nil {
				r.out.cases--
			}
			r.close()
			if other := r.peek(); word.text != "if" || !found || other.kind != wordChain || other.text != "else" {
				return
			}
			if r.at++; r.peek().kind == wordChain && r.peek().text == "if" {
				r.turn(partTurn)
				continue
			}
			r.turn(elseTurn)
			r.open(false)
			r.body(func() { value = r.parted(value, r.statements()) })
			r.close()
			return
		}
	})
	return value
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
			r.binding(true, true)
		case token.kind == wordChain && token.text == "case":
			r.at++
			r.pattern(false, chainValue{})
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
func (r *swiftReader) binding(fixed, once bool) {
	wrapped, lazy := r.wrapped, r.lazy
	r.wrapped, r.lazy = false, false
	for r.at < r.end && r.work.more() {
		token := r.next()
		var names []string
		switch {
		case token.sign("("): // let (a, b) = c
			r.inside(token, func() {
				for r.at < r.end {
					if one := r.next(); one.kind == wordChain && !r.peek().sign(":") {
						names = append(names, one.text)
					}
				}
			})
		case token.kind == wordChain:
			names = append(names, token.text)
		default:
			return
		}
		var kind, wanted, value chainValue
		typed := r.accept(":")
		if typed {
			wanted = r.typed()
			kind = r.typeObject(wanted)
		}
		given := r.accept("=")
		if len(names) > 1 || token.sign("(") {
			values := []chainArgument(nil)
			if given {
				values = r.tuple()
			}
			for i, name := range names {
				var one chainValue
				if len(values) == len(names) {
					one = values[i].value
				}
				if name != "_" {
					r.binds(name, one, chainValue{}, fixed, once, given)
				}
			}
		} else {
			if given {
				if lazy && !r.loose { // It is made when it is used first.
					r.apart(func() { value = r.givenFor(wanted) })
				} else {
					value = r.givenFor(wanted)
				}
				if wrapped {
					value = swiftKind(value)
				}
			}
			switch {
			case given && value.sort == unknownValue || !given:
				if value.sides != nil && kind.sort == unknownValue || value.text == "self" || value.class == closureClass { // guard let me = self
					break
				}
				if value = kind; !given && !typed && once { // if let key { ... }
					value = r.holds(r.held(names[0]))
				}
			case value.sort == objectValue && value.rule == sourceRule{} && kind.rule.algorithm != "":
				value = kind
			}
			lives := swiftLives(wanted.text) || given && swiftLives(r.tokens[r.at-1].text)
			if lives && r.loose && !once {
				value = chainValue{}
			}
			r.binds(names[0], value, kind, fixed, once, given)
			if made := r.scopes[len(r.scopes)-1].names[names[0]]; made != nil {
				made.lives, made.typed = lives, wanted
			}
			if key := r.inClass(names[0]); r.loose && !once && r.class != "" {
				if wanted.sort == pathValue {
					r.keep(r.collected.types, "type of "+key, wanted)
				}
				if swiftSodiumParts[names[0]] {
					r.collected.written["."+names[0]] = true
				}
			}
			if open := r.peek(); !once && open.sign("{") && (typed || !open.breaks) {
				before := r.wanted
				r.wanted = wanted
				r.accessors(names[0], !given)
				r.wanted = before
			}
		}
		if once || !r.accept(",") {
			return
		}
	}
}

// binds gives a new name its value. Outside of a function it is known in the
// whole file.
func (r *swiftReader) binds(name string, value, kind chainValue, fixed, once, given bool) {
	if name == "self" { // guard let self
		return
	}
	value = r.apartFrom(value)
	loose, key := r.loose && !once, r.inClass(name)
	if !loose || r.class == "" {
		before := r.scopes[len(r.scopes)-1].names[name]
		made := r.declare(name, value)
		if made.kind = kind; loose {
			made.field = key
			if set := r.outer[key]; set != nil { // A function of a class can change it.
				r.mixed[made.name] = r.joined(made.value, set.value)
				made.value = r.mixed[made.name]
			}
		}
		if before != nil && r.choices > 0 { // Two that depend on an #if.
			made.value = r.joined(before.value, made.value)
		}
		if made.value.sort == unknownValue && made.value.text != "self" && made.value.class != closureClass {
			made.value = kind
		}
		made.empty = !given && !once
	}
	if loose {
		r.field(key, value, kind, given)
		if fixed && given {
			r.collected.fixed[key] = true
		}
	}
}

// tuple reads the values of (a, b), when there is nothing more.
func (r *swiftReader) tuple() []chainArgument {
	open := r.peek()
	if !open.sign("(") || open.pair+1 < r.end && !r.tokens[open.pair+1].breaks && !r.tokens[open.pair+1].closes() && !r.tokens[open.pair+1].sign(";") {
		r.expression()
		return nil
	}
	return r.given("")
}

// givenFor reads a value for a type, which .init(...) and .generate() can leave
// out.
func (r *swiftReader) givenFor(kind chainValue) chainValue {
	if value, known := r.givenAs(kind); known {
		return value
	}
	return r.expression()
}

func (r *swiftReader) givenAs(kind chainValue) (chainValue, bool) {
	if kind.sort != pathValue {
		return chainValue{}, false
	}
	at := 0
	for word := r.peek(); word.kind == wordChain && (word.text == "try" || word.text == "await"); word = r.after(at) {
		if at++; r.after(at).sign("!") || r.after(at).sign("?") {
			at++
		}
	}
	name := r.after(at + 1)
	if !r.after(at).sign(".") || name.kind != wordChain || !r.after(at+2).sign("(") ||
		name.text != "init" && name.text != "generate" && !strings.HasPrefix(name.text, "make") {
		return chainValue{}, false
	}
	r.at += at
	kind.start = name.start
	return r.calls(kind), true
}

// typeOfName is the type of a variable or a property, when the next value leaves
// it out, as in key = .init().
func (r *swiftReader) typeOfName(name string) (kind chainValue) {
	if next := r.peek(); !next.sign(".") && !(next.kind == wordChain && (next.text == "try" || next.text == "await")) {
		return kind
	}
	return r.typeWritten(name)
}

// typeWritten is the type that the file writes for a variable or a property.
func (r *swiftReader) typeWritten(name string) (kind chainValue) {
	if known := r.variable(name); known != nil && known.typed.sort == pathValue {
		return known.typed
	}
	r.places(name, func(key string) bool {
		known := r.types["type of "+key]
		if known != nil {
			kind = known.value
		}
		return known != nil
	})
	return kind
}

// field keeps what a property, or a name of the whole file, holds. Its type can
// say less than its value.
func (r *swiftReader) field(key string, value, kind chainValue, given bool) {
	if !given || kind.sort != unknownValue {
		r.keep(r.collected.types, key, kind)
	}
	if given {
		r.keep(r.collected.fields, key, value)
	}
}

func (r *swiftReader) inClass(name string) string {
	return strings.TrimPrefix(within(r.class, name), ".")
}

// swiftLives says if a type is one of a list that is the same one under each of
// its names.
func swiftLives(name string) bool {
	return strings.HasPrefix(name, "NSMutable") || strings.HasPrefix(name, "CFMutable")
}

// apartFrom is for a value that gets another name. When both names are then for
// the same list, which can change under each of them, nothing of it is known.
func (r *swiftReader) apartFrom(value chainValue) chainValue {
	if value.variable == nil || !value.variable.lives {
		return value
	}
	r.put(value.variable, chainValue{})
	return chainValue{start: value.start}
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
	r.apart(func() { r.body(func() { r.accessor() }) })
	r.close()
	r.method, r.loose = method, loose
}

func (r *swiftReader) accessor() {
	first := r.peek()
	if first.kind != wordChain || !swiftAccessors[first.text] || !r.after(1).sign("{") && !r.after(1).sign("(") && r.after(1).kind != wordChain {
		r.gives(r.statements())
		return
	}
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
		r.apart(func() { r.body(func() { r.gives(r.statements()) }) })
		r.close()
		first = r.peek()
	}
}

var swiftAccessors = wordSet("get set willSet didSet _read _modify unsafeAddress unsafeMutableAddress mutating nonmutating")

// gives keeps what a function gives.
func (r *swiftReader) gives(value chainValue) {
	if r.method != "" {
		r.keep(r.collected.methods, r.method, value)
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
		r.defined[r.inClass(name)] = true
	}
	class, method, loose, itself, extended := r.class, r.method, r.loose, r.itself, r.extended
	own := r.inClass(name)
	if kind == "extension" {
		own = name
	}
	if !r.origins(own) {
		return
	}
	r.class, r.itself, r.extended = own, chainValue{}, chainValue{}
	if kind == "extension" {
		r.extended = r.resolve(chainValue{sort: pathValue, text: name})
		r.itself = r.typeObject(r.extended)
	}
	r.method, r.loose = "", true
	r.open(true)
	r.apart(func() { r.body(func() { r.statements() }) })
	r.close()
	r.class, r.method, r.loose, r.itself, r.extended = class, method, loose, itself, extended
}

// origins reads what comes after the name of a type: <T: A>, : B, C where D == E.
// It keeps what the type comes from, and says if its { } follows.
func (r *swiftReader) origins(name string) bool {
	depth, next := 0, false
	for r.at < r.end && !r.peek().sign("{") && r.work.more() {
		token := r.next()
		switch {
		case token.kind == wordChain && token.breaks && token.text != "where":
			r.at--
			return false
		case token.kind == wordChain && token.text == "where":
			depth = 1 // Nothing that comes now is one of them.
		case token.sign("<"):
			depth++
		case token.sign(">"):
			depth--
		case token.sign("@") && r.peek().kind == wordChain: // @unchecked Sendable
			r.at++
		case depth == 0 && token.kind == signChain:
			next = token.text == ":" || token.text == ","
		case depth == 0 && next && token.kind == wordChain:
			base := token.text
			for r.peek().sign(".") && r.after(1).kind == wordChain {
				base = within(base, r.after(1).text)
				r.at += 2
			}
			next = false
			r.comesFrom(name, r.typeNamed(base))
		}
	}
	return true
}

// typeNamed gives the whole name of a type of the file, such as Outer.Inner for
// Inner, as this place sees it.
func (r *swiftReader) typeNamed(name string) string {
	for class := r.class; class != ""; class = class[:max(0, strings.LastIndexByte(class, '.'))] {
		if whole := within(class, name); r.defined[whole] {
			return whole
		}
	}
	return name
}

// functionOf reads what comes after func or init.
func (r *swiftReader) functionOf(word string) {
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
	method, loose, wanted := r.method, r.loose, r.wanted
	r.method, r.loose, r.wanted = r.inClass(name), false, chainValue{}
	r.open(false)
	labels := ""
	if open := r.peek(); open.sign("(") {
		r.at++
		r.inside(open, func() { labels = r.parameters() })
	}
	r.collected.written[name], r.collected.written[name+"("+labels+")"] = true, true
	for r.at < r.end && !r.peek().sign("{") && r.work.more() {
		token := r.peek()
		if token.breaks && !(token.kind == wordChain && token.text == "where") {
			break
		}
		if r.at++; token.sign("->") {
			r.wanted = r.typed()
			r.keep(r.collected.types, r.method+"()", r.typeObject(r.wanted))
		}
	}
	r.apart(func() {
		r.open(false)
		r.body(func() { r.gives(r.statements()) })
		r.close()
	})
	r.close()
	r.method, r.loose, r.wanted = method, loose, wanted
}

// parameters reads the names that a function gets, such as (with key: SecKey),
// and gives those for a caller, as in with:.
func (r *swiftReader) parameters() (labels string) {
	name, label, place := "", "", 0
	for r.at < r.end && r.work.more() {
		token := r.next()
		switch {
		case token.sign("@"):
			r.at--
			r.attribute()
		case token.kind == wordChain:
			if name = token.text; label == "" {
				label = name
			}
		case token.sign(":"):
			labels += label + ":"
			outside := label
			label = ""
			path := r.typed()
			kind := r.typeObject(path)
			var usually chainValue
			if r.accept("=") {
				usually = r.expression()
				if usual := usually; usual.sort != unknownValue && kind.sort == unknownValue {
					usual = chainValue{} // The caller can give another one.
				}
			}
			if name != "" && name != "_" {
				known := r.declare(name, kind)
				if known.kind = kind; r.own(path) {
					known.typed = path
				}
				r.usual(known, usually)
				r.getsPassed(known, r.method, place, outside)
			}
			name = ""
			place++
		}
	}
	return labels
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
		first := r.at
		r.inside(token, func() {
			for r.at < r.end && r.work.more() {
				at := r.at
				if r.after(1).sign(":") && token.sign("(") { // (name: Type)
					r.at += 2
				}
				if inner := r.typed(); token.sign("(") && r.at == r.end && at == first {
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
	return r.between(1)
}

// between reads values with signs between them, as far as the signs have this
// level or a higher one.
func (r *swiftReader) between(least int) chainValue {
	value := r.operand()
	for r.work.more() {
		token := r.peek()
		if token.breaks {
			break
		}
		if token.kind == wordChain && (token.text == "as" || token.text == "is") {
			if least > swiftCasts {
				break
			}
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
		mark, level := len(r.changed), swiftLevels[token.text]
		if level < max(least, 1) {
			break
		}
		if token.text == "?" {
			r.at++
			first := r.expression()
			r.leave(mark)
			if !r.accept(":") {
				break
			}
			second := r.expression()
			value = second
			if r.leave(mark); !first.same(second) {
				if value = r.joined(first, second); value.sides == nil || r.turnOf == 0 {
					sides := value.sides
					value = listOf(first.start, []chainArgument{{value: first}, {value: second}})
					value.class, value.sides = eitherOne, sides
				}
			}
			break
		}
		r.at++
		other := r.between(level + 1)
		switch token.text {
		case "+", "-", "*", "/", "<<":
			if token.text == "+" && (value.sort == listValue || value.sort == pathValue || other.sort == listValue || other.sort == pathValue) {
				value = listOf(value.start, []chainArgument{{value: value}, {value: other}})
				break
			}
			value = calculated(value, token.text, other)
		case "|": // kCCOptionPKCS7Padding | kCCOptionECBMode
			value = listOf(value.start, []chainArgument{{value: value}, {value: other}})
		case "??":
			r.leave(mark)
			switch value.sort {
			case nilValue:
				value = other
			case unknownValue:
				kind, both := swiftKind(other), r.either(value, other)
				if value = both; both.sort == unknownValue && !both.constant() {
					value, value.sides = kind, both.sides
				}
			default:
				value = r.either(value, other)
			}
		case "&&", "||":
			r.leave(mark)
			value = chainValue{start: value.start}
		default:
			value = chainValue{start: value.start}
		}
	}
	return value
}

// swiftKind is what stays of a value when only its type is known.
func swiftKind(value chainValue) chainValue {
	switch {
	case value.sort == numberValue:
		value.text = ""
	case value.sort != objectValue:
		return chainValue{start: value.start}
	case value.text == "SecKey":
		value.rule = sourceRule{}
	case value.rule.algorithm == "RSA" || value.class != "key":
		value.rule.bits = 0
	}
	return value
}

func (r *swiftReader) operand() chainValue {
	changed, lends := false, false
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
		changed, lends = changed || token.text != "&", token.text == "&"
	}
	value := r.calls(r.primary())
	switch {
	case !lends:
	case value.variable != nil:
		r.lent = append(r.lent, value.variable)
	default:
		r.alters(value, chainValue{})
	}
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
		from := r.at
		r.inside(token, func() { list = r.list(true) })
		if len(list) == 1 && list[0].name == "" {
			return list[0].value
		}
		if next := r.peek(); next.sign("=") && !next.breaks { // (a, b) = (c, d)
			r.at++
			r.shares(from, r.tuple())
		}
		return chainValue{start: token.start}
	case "[":
		r.at++
		var value chainValue
		r.inside(token, func() { value = listOf(token.start, r.list(false)) })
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
			value.items = r.given("")
			return r.memberCall(value)
		}
		r.alone(value)
		return value
	}
	r.at++
	return chainValue{}
}

// shares gives the names of a tuple their values.
func (r *swiftReader) shares(from int, values []chainArgument) {
	at := r.at
	r.within(from, r.tokens[from-1].pair, func() {
		var names []string
		for r.at < r.end {
			if token := r.next(); token.kind == wordChain && !r.peek().sign(":") {
				names = append(names, token.text)
			}
		}
		for i, name := range names {
			var one chainValue
			if len(values) == len(names) {
				one = values[i].value
			}
			if name != "_" && name != "self" {
				r.assign(name, one)
			}
		}
	})
	r.at = at
}

// closure reads { a, b in ... }.
func (r *swiftReader) closure() chainValue {
	open := r.next()
	loose, header, method, wanted := r.loose, r.header, r.method, r.wanted
	key := "closure " + strconv.Itoa(open.start)
	r.loose, r.header, r.method, r.wanted = false, false, key, chainValue{}
	r.open(false)
	r.inside(open, func() {
		if to := r.closureNames(); to > 0 {
			r.within(r.at, to, func() {
				if first := r.peek(); first.sign("[") {
					r.at++
					r.inside(first, r.captures)
				}
				for r.at < r.end && r.work.more() {
					token := r.next()
					switch {
					case token.kind == wordChain:
						made := r.declare(token.text, chainValue{})
						if r.accept(":") {
							made.kind = r.typeObject(r.typed())
							made.value = made.kind
						}
					case token.sign("->"):
						r.wanted = r.typed()
						r.at = r.end
					}
				}
			})
			r.at++ // The word in.
		}
		r.apart(func() {
			r.open(false)
			r.gives(r.statements())
			r.close()
		})
	})
	r.close()
	r.loose, r.header, r.method, r.wanted = loose, header, method, wanted
	made := chainValue{class: closureClass, start: open.start}
	if known := r.methods[key]; known != nil {
		made.items = []chainArgument{{value: known.value}}
	}
	return made
}

// closureClass is the class of a closure. Its only item is what it gives.
const closureClass = "closure"

// resultOf is what the call of a closure gives.
func resultOf(closure chainValue, start int) chainValue {
	if closure.class != closureClass || len(closure.items) == 0 || closure.items[0].value.sort == nilValue {
		return chainValue{start: start}
	}
	value := closure.items[0].value
	value.start = start
	return value
}

// captures reads the names in the [ ] of a closure. They have the values of this
// place.
func (r *swiftReader) captures() {
	for r.at < r.end && r.work.more() {
		token := r.next()
		if token.kind != wordChain {
			continue
		}
		if (token.text == "weak" || token.text == "unowned") && !r.peek().sign(",") && r.peek().kind != endChain {
			if open := r.peek(); open.sign("(") {
				r.at = min(open.pair+1, r.end)
			}
			continue
		}
		value := chainValue{text: "self"}
		if token.text != "self" {
			value = r.holds(r.held(token.text))
		}
		if r.accept("=") {
			value = r.expression()
		}
		r.declare(token.text, value)
	}
}

// closureNames finds the word in after the names that a closure gets.
func (r *swiftReader) closureNames() int {
	for number := 0; number < 64; {
		token := r.after(number)
		switch {
		case token.kind == endChain, token.kind == textChain, token.kind == numberChain,
			number > 0 && token.breaks && !(r.peek().sign("[") && r.at+number == r.peek().pair+1): // { [weak self] and then the names on the next line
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
			one = chainArgument{name: token.text, value: r.expression()}
		default:
			if one.value = r.expression(); !call && r.accept(":") {
				if one = (chainArgument{name: one.value.last(), value: r.expression()}); one.name == "" {
					one = chainArgument{name: otherPairs}
				}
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

// given reads the values in ( ) for a call. The call can change those with an &.
func (r *swiftReader) given(name string) (list []chainArgument) {
	open, before := r.next(), r.lent
	r.lent = nil
	r.inside(open, func() { list = r.list(true) })
	if !swiftFills[name] {
		for _, one := range r.lent {
			r.put(one, chainValue{})
		}
		for _, one := range list {
			if one.value.variable != nil && one.value.variable.lives && !strings.HasPrefix(name, "Sec") {
				r.put(one.value.variable, chainValue{})
			}
		}
	}
	r.lent = before
	return list
}

// swiftFills are functions that put a key into what they get with an &.
var swiftFills = wordSet("SecKeyGeneratePair SecItemCopyMatching SecItemAdd")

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
		swiftOldNames[name] || swiftSecurityNames[name] || strings.Contains(name, "_"))
}

var swiftOldNames = wordSet("SecKeyGeneratePair SecKeyVerifySignature SecKeyEncrypt SecKeyDecrypt SecPKCS12Import SSLCreateContext CCCrypt CCCryptorCreate " +
	"CCCryptorCreateWithMode CCHmac CCHmacInit CCKeyDerivationPBKDF CCSymmetricKeyWrap CCSymmetricKeyUnwrap")

// name reads a variable, a type, or a call of a function.
func (r *swiftReader) name(token chainToken) chainValue {
	if len(token.text) > 1 && token.text[0] == '$' && !(token.text[1] >= '0' && token.text[1] <= '9') {
		return r.bound(token.text[1:])
	}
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
		if known := r.variable("self"); known != nil && known.value.text != "self" {
			break
		}
		if r.itself.sort != unknownValue {
			if r.peek().sign(".") && r.after(1).text == "init" { // self.init(rawRepresentation: data)
				value := r.extended
				value.start = token.start
				return value
			}
			value := r.itself
			value.start = token.start
			return value
		}
		return chainValue{text: "self", start: token.start}
	case "Self":
		return chainValue{sort: pathValue, text: r.class, start: token.start}
	case "nil":
		return chainValue{sort: nilValue, start: token.start}
	case "true", "false":
		return chainValue{sort: boolValue, text: token.text, start: token.start}
	}
	if known := r.held(token.text); known != nil && known.value.class == closureClass && call {
		r.given("")
		return resultOf(r.holds(known), token.start)
	} else if known != nil && !call {
		value := r.holds(known)
		if value.start = token.start; value.sort == unknownValue && value.text != "self" {
			value.text = token.text
		}
		if value.sort != pathValue || value.text != token.text {
			value.variable = known
		}
		return value
	}
	switch {
	case typed && call && types == nil && swiftFunction(token.text):
		return r.ownCall(token.text, r.given(token.text), token.start)
	case typed:
		value := r.resolve(chainValue{sort: pathValue, text: token.text, types: types, start: token.start})
		if !call && !r.peek().sign(".") {
			r.alone(value)
		}
		return value
	case call:
		return r.ownCall(token.text, r.given(token.text), token.start)
	}
	return chainValue{text: token.text, start: token.start}
}

// bound reads $bits and $model.bits, which give something else the place where a
// value is, as in Stepper("Size", value: $bits).
func (r *swiftReader) bound(name string) chainValue {
	if known := r.held(name); known != nil {
		r.assign(name, swiftKind(r.holds(known)))
	}
	for r.peek().sign(".") && r.after(1).kind == wordChain && !r.after(2).sign("(") {
		r.keep(r.collected.outer, "."+r.after(1).text, chainValue{})
		r.at += 2
	}
	return chainValue{}
}

// changes reads name = value.
func (r *swiftReader) changes(name string) (chainValue, bool) {
	next := r.peek()
	if next.kind != signChain || next.breaks || !(next.text == "=" || swiftChanges[next.text]) {
		return chainValue{}, false
	}
	r.at++
	value := r.givenFor(r.typeOfName(name))
	if next.text != "=" {
		value = calculated(r.holds(r.held(name)), strings.TrimSuffix(next.text, "="), value)
	}
	r.assign(name, value)
	r.gets(chainValue{}, name, value, next.text != "=")
	return value, true
}

// assign gives a name its value: a variable of this place, or a property.
func (r *swiftReader) assign(name string, value chainValue) {
	if value = r.apartFrom(value); value.sort == unknownValue {
		value.text = ""
	}
	if known := r.variable(name); known != nil {
		r.put(known, value)
		return
	}
	key, known := r.fieldOf(name)
	if known == nil {
		return
	}
	if !strings.Contains(key, ".") {
		r.keep(r.collected.outer, key, value) // A name of the whole file, from a function.
	}
	r.setField(key, value)
}

// held finds what a name holds.
func (r *swiftReader) held(name string) *chainVariable {
	if known := r.variable(name); known != nil && (known.field == "" || known.function == r.function) {
		return known
	}
	_, known := r.fieldOf(name)
	return known
}

// places gives the whole names that a name can stand for at this place: in this
// type, in the ones that it comes from, and in those around it.
func (r *swiftReader) places(name string, found func(key string) bool) {
	for class := r.class; ; {
		if found(strings.TrimPrefix(within(class, name), ".")) {
			return
		}
		for _, base := range r.from(class) {
			if found(within(base, name)) {
				return
			}
		}
		if class == "" {
			return
		}
		class = class[:max(0, strings.LastIndexByte(class, '.'))]
	}
}

// fieldOf finds a property. The value is better known than its type, but there
// can be several values.
func (r *swiftReader) fieldOf(name string) (key string, known *chainVariable) {
	knows := func(one *chainVariable) bool {
		return one != nil && one.value.sort != nilValue && (one.value.sort != unknownValue || one.value.class == closureClass)
	}
	r.places(name, func(place string) bool {
		at, made, kind := r.fieldAt(place), r.methods[place], r.types[place]
		switch {
		case knows(at):
			known = at
		case knows(made) && !strings.HasSuffix(place, ")"): // It is worked out.
			known = made
		case kind != nil:
			known = kind
		default:
			known = at
		}
		key = place
		return known != nil
	})
	if known == nil {
		return "", nil
	}
	r.stand(known.value.sides)
	return key, known
}

// Libraries whose name can stand before the name of a type.
var swiftModules = wordSet("CryptoKit Crypto CryptoSwift CryptoExtras _CryptoExtras JWTKit NIOSSL X509 Security CommonCrypto Foundation Swift JOSESwift SwiftyRSA")

// resolve gives the whole path of a type, after typealias Key = P256.Signing.PrivateKey.
func (r *swiftReader) resolve(value chainValue) chainValue {
	first, rest, more := strings.Cut(value.text, ".")
	if more && swiftModules[first] && !r.defined[first] {
		value.text, value.outside = rest, true
		first, rest, more = strings.Cut(rest, ".")
	}
	if value.outside {
		return value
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
			list := r.given("")
			switch {
			case value.sort == pathValue && value.text == "Int" && len(list) == 1 && list[0].name == "" && list[0].value.sides != nil:
				start := value.start // Int(environment["BITS"] ?? "1024")
				value = asNumber(list[0].value)
				value.start = start
			case value.sort == pathValue:
				value = r.call(value, "init", list, value.start)
			case value.class == closureClass:
				value = resultOf(value, value.start)
			default:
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
		wanted := chainValue{}
		if on.text == "self" && on.sort == unknownValue {
			wanted = r.typeOfName(name.text)
		}
		value := r.givenFor(wanted)
		if next.text != "=" {
			value = chainValue{}
		}
		switch {
		case on.text == "self" && on.sort == unknownValue:
			key, known := r.fieldOf(name.text)
			if known == nil {
				key = r.inClass(name.text)
			}
			r.setField(key, value)
		case on.sort == pathValue: // Maker.bits = 4096
			key, known := r.fieldOf(within(on.text, name.text))
			if known == nil {
				key = within(on.text, name.text)
			}
			r.keep(r.collected.outer, key, value)
		default:
			r.keep(r.collected.outer, "."+name.text, value)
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
		if on.sort == pathValue && (on.text == "Security" || on.text == "CommonCrypto") && !r.defined[on.text] { // Security.SecKeyCreateRandomKey(...)
			return r.ownCall(name.text, r.given(name.text), name.start)
		}
		if on.sort == pathValue && swiftTypeName(name.text) { // The next one is the call of a type.
			on.text, on.types = within(on.text, name.text), types
			return r.resolve(on)
		}
		return r.call(on, name.text, r.given(""), name.start)
	}
	if next.sign("{") && !next.breaks && !r.header && (on.class == "library" || on.sort == pathValue && swiftWhole[on.text+"."+name.text].rule.reason != "") {
		return r.call(on, name.text, nil, name.start) // service.generateKey { id, error in ... }
	}
	switch {
	case name.text == "rawValue" && on.sort == pathValue:
		if _, known := r.fieldOf(on.text + ".rawValue"); known != nil {
			value := known.value
			value.start = name.start
			return value
		}
		return on
	case name.text == "self" || name.text == "rawValue":
		if name.text == "self" && !r.compared() { // sum(Insecure.MD5.self)
			r.hashType(on)
		}
		return on
	case on.sort == unknownValue && on.text == "self":
		if _, known := r.fieldOf(name.text); known != nil {
			value := r.holds(known)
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
		if known, more := r.pathValue(on, name.text); more {
			return known
		}
		if _, known := r.fieldOf(on.text); !on.outside && known != nil && known.value.sort != unknownValue { // Constants.algorithm
			value := known.value
			value.start, value.variable = name.start, known
			return value
		}
		if value, found := r.elsewhere(on.text, name.start); found && !r.own(on) {
			return value
		}
		if on = r.resolve(on); !r.peek().sign(".") && !r.peek().sign("(") {
			r.alone(on)
		}
		return on
	case on.sort == objectValue:
		return r.property(on, name.text)
	case on.sort == listValue && (name.text == "first" || name.text == "last"):
		value := r.eachOf(on)
		value.start = name.start
		return value
	case on.sort == unknownValue && swiftSodiumParts[name.text] && r.has("Sodium") &&
		(!r.written["."+name.text] || strings.Contains(strings.ToLower(on.text), "sodium")): // sodium.box
		return chainValue{sort: objectValue, class: "sodium", text: name.text, start: name.start}
	case on.sort == unknownValue && on.text != "": // kind.algorithm, where the file says what a Kind has.
		if path := r.typeWritten(on.text); path.sort == pathValue && r.own(path) {
			if _, known := r.fieldOf(within(path.text, name.text)); known != nil {
				value := known.value
				if value.start, value.variable = name.start, nil; value.sort == unknownValue && value.text == "" {
					value.text = name.text
				}
				return value
			}
		}
	}
	return chainValue{text: name.text, start: name.start}
}

// longestPath is how many words and dots the path of a type has at most.
const longestPath = 16

// compared says if the path of a type that ends here, as in kind == SHA256.self,
// is only compared with another one.
func (r *swiftReader) compared() bool {
	if next := r.peek(); next.sign("==") || next.sign("!=") {
		return true
	}
	at := r.at - 1
	for first := max(at-longestPath, 0); at > first && (r.tokens[at].kind == wordChain || r.tokens[at].sign(".")); {
		at--
	}
	return r.tokens[at].sign("==") || r.tokens[at].sign("!=")
}

// element reads value[key], and value[key] = other.
func (r *swiftReader) element(on chainValue) chainValue {
	open := r.next()
	var list []chainArgument
	r.inside(open, func() { list = r.list(true) })
	at, key := r.at, chainValue{}
	if len(list) != 0 {
		key = list[0].value
	}
	for next := r.peek(); (next.sign("!") || next.sign("?")) && !next.spaced && !next.breaks; next = r.peek() { // value[key]! = other
		r.at++
	}
	next := r.peek()
	if next.breaks || !next.sign("=") && !(next.kind == signChain && swiftChanges[next.text]) {
		r.at = at
		value := chainValue{}
		if len(list) == 1 || len(list) == 2 && list[1].name == "default" {
			if value = elementOf(on, key); len(list) == 2 {
				value = r.joined(value, list[1].value)
			}
		}
		if value.variable, value.partOf = nil, on.variable; on.variable == nil {
			value.partOf = on.partOf
		}
		return value
	}
	r.at++
	value := r.expression()
	if next.text != "=" || len(list) != 1 {
		value = chainValue{start: value.start}
	}
	one := chainArgument{name: key.last(), value: value}
	switch place := key.number(); {
	case on.sort == listValue && on.class == "" && key.sort == numberValue && place < len(on.items) && (place > 0 || key.text == "0") && on.items[place].name == "":
		items := slices.Clone(on.items)
		value.variable, value.partOf = nil, nil
		items[place].value = value
		r.alters(on, r.copied(on.start, items))
		return value
	case one.name == "" || key.sort == numberValue:
		one = chainArgument{name: otherPairs}
	}
	if on.sort != listValue || on.class != "" {
		on.items = []chainArgument{{name: otherPairs}}
	}
	r.alters(on, r.with(on, one))
	return value
}

// alters gives a list another value where it is kept. When it is a part of
// another one, or is one of something else, nothing is known of that any more.
func (r *swiftReader) alters(on, made chainValue) {
	switch {
	case on.variable != nil:
		r.put(on.variable, made)
	case on.partOf != nil:
		r.put(on.partOf, chainValue{})
	case on.sort == unknownValue && on.text != "" && on.text != "self": // other.attributes[key] = value
		r.keep(r.collected.outer, "."+on.text, chainValue{})
	}
}
