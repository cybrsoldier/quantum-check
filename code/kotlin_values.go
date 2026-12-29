// SPDX-License-Identifier: Apache-2.0

package code

import (
	"slices"
	"strings"
)

// This part writes the expressions of Kotlin as Java. An if, a when, a try or
// a block that gives a value gives it to the name before it in each of its
// branches, as Java does.

// A kotlinPart is a piece of a chain such as Cipher.getInstance(name).apply { }.
type kotlinPart struct {
	kind byte // n for a name, s for a text, c for ::name, or the sign that opens the piece.
	at   int
	safe bool // With ?. before it.
}

var (
	// These run their block once. The first ones give the block its object as
	// it or by name, the others as this. The value is the object after also and
	// apply, and the end of the block after the others.
	kotlinGiven    = wordSet("also let use")
	kotlinOwn      = wordSet("apply run with")
	kotlinKeeps    = wordSet("also apply")
	kotlinOnce     = wordSet("run runBlocking withContext synchronized coroutineScope supervisorScope runCatching withLock measureTimeMillis")
	kotlinWithout  = wordSet("run runBlocking withContext synchronized coroutineScope supervisorScope runCatching withLock launch async thread lazy remember LaunchedEffect") // Their block has no it.
	kotlinLists    = wordSet("listOf setOf mutableListOf mutableSetOf arrayListOf listOfNotNull setOfNotNull hashSetOf linkedSetOf")
	kotlinKeywords = wordSet("if when try object fun return throw break continue as is in for while do val var class interface")
)

// kotlinCalls are the methods that the reader for Java looks at on an object.
var kotlinCalls = func() map[string]bool {
	calls := map[string]bool{}
	for verb := range furtherVerbs["java"] {
		calls[verb] = true
	}
	for verb := range objectVerbs["java"] {
		calls[verb] = true
	}
	for verb := range setLater["java"] {
		calls[verb] = true
	}
	for verb := range tlsCalls["java"] {
		calls[verb] = true
	}
	delete(calls, "getInstance")
	return calls
}()

// kotlinBuilds are the methods of a builder that can say more about a key.
var kotlinBuilds = wordSet("setKeySize setAlgorithmParameterSpec setBlockModes build")

// kotlinProperty gives the method behind a property, as getPrivate for
// pair.private and setEnabledProtocols for engine.enabledProtocols = list.
func kotlinProperty(start, name string) string {
	if name == "" || name[0] < 'a' || name[0] > 'z' {
		return ""
	}
	if method := start + strings.ToUpper(name[:1]) + name[1:]; kotlinCalls[method] {
		return method
	}
	return ""
}

// parts splits the chain that starts here, and gives where it ends.
func (k *kotlinReader) parts(i, end int) ([]kotlinPart, int) {
	var list []kotlinPart
	token := k.token(i)
	switch {
	case token.kind == wordToken:
		if kotlinKeywords[token.text] || token.text == "else" {
			return nil, i
		}
		list = append(list, kotlinPart{kind: 'n', at: i})
	case token.kind == stringToken:
		list = append(list, kotlinPart{kind: 's', at: i})
	case token.text == "(":
		list = append(list, kotlinPart{kind: 'g', at: i})
		i = k.pair(i)
	case token.text == "::" && k.word(i+1):
		i++
		list = append(list, kotlinPart{kind: 'c', at: i})
	default:
		return nil, i
	}
	for i++; i < end && k.work.more(); {
		token, last := k.tokens[i], list[len(list)-1].kind
		if token.kind != 0 {
			break
		}
		switch text := token.text; {
		case (text == "." || text == "?.") && k.word(i+1):
			list = append(list, kotlinPart{kind: 'n', at: i + 1, safe: text == "?."})
			i += 2
			continue
		case text == "::" && k.word(i+1):
			list = append(list, kotlinPart{kind: 'c', at: i + 1})
			i += 2
			continue
		case text == "!!":
			i++
			continue
		case token.breaks && !(text == "{" && last == 'n' && len(list) > 1 && (kotlinGiven[k.token(i-1).text] || kotlinOwn[k.token(i-1).text])):
		case text == "(" || text == "[" || text == "{" && (last == 'n' || last == '(' || last == '<'):
			list = append(list, kotlinPart{kind: text[0], at: i})
			i = k.pair(i) + 1
			continue
		case text == "<" && last == 'n':
			if to := k.generic(i); to != i && (k.is(to, "(") || k.is(to, "{")) && !k.token(to).breaks {
				list = append(list, kotlinPart{kind: '<', at: i})
				i = to
				continue
			}
		}
		break
	}
	return list, min(i, end)
}

func (k *kotlinReader) text(part kotlinPart) string { return k.token(part.at).text }

// action reads a loop, an assignment or an expression.
func (k *kotlinReader) action(end int) (value kotlinValue) {
	start := k.out.Len()
	if token := k.token(k.i); token.label != "" && (token.text == "for" || token.text == "while" || token.text == "do") && !k.stopsAt(k.i+1) { // outer@ for (...)
		k.at(k.i)
		k.put(token.label + ":")
	}
	switch token := k.token(k.i); {
	case token.kind != wordToken:
	case (token.text == "break" || token.text == "continue") && token.label != "": // break@outer
		k.write(token.text)
		k.put(token.label)
		k.closed()
		return
	case token.text == "for" && k.is(k.i+1, "("):
		to := k.pair(k.i + 1)
		defer k.back(len(k.before))
		k.write("for")
		k.write("(")
		for sign := "var "; k.more(to) && !k.is(k.i, "in"); k.i++ {
			if k.word(k.i) && !k.word(k.i-1) && !k.is(k.i-1, ":") {
				k.call(k.token(k.i).text, "")
				k.at(k.i)
				k.put(sign + k.token(k.i).text)
				sign = ", var "
			}
		}
		if k.is(k.i, "in") {
			k.write(":")
		}
		k.expression(to, "", true)
		k.i = to
		k.write(")")
		k.branch(end)
		return
	case token.text == "while" && k.is(k.i+1, "("):
		k.condition()
		if k.is(k.i, ";") {
			k.write(";")
			return
		}
		k.branch(end)
		return
	case token.text == "do" && !k.stopsAt(k.i+1):
		k.write("do")
		k.branch(end)
		if k.is(k.i, "while") && k.is(k.i+1, "(") {
			k.condition()
			k.put(";")
		}
		return
	case token.text == "return" || token.text == "throw":
		if k.i++; k.i >= end || k.stops() || k.token(k.i).breaks {
			k.at(k.i - 1)
			k.put(token.text)
		} else {
			k.at(k.i - 1)
			k.give(k.expression(end, "", false), start, "", token.text+" ")
		}
		k.closed()
		return
	}
	if parts, to := k.parts(k.i, end); len(parts) != 0 && k.is(to, "=") && !k.token(to).breaks && to < end {
		name, plain := "", true
		for i, part := range parts {
			switch {
			case part.kind != 'n':
				plain = false
			case i == 0:
				name = k.named(part.at)
				if method := kotlinProperty("set", name); len(parts) == 1 && method != "" && k.names[name] == "" {
					if owner := k.owner(method); owner != "" {
						name = owner + "." + name
					} else if _, tls := tlsCalls["java"][method]; tls && !k.declared[name] {
						name = "this." + name // The block of a library, as in sslConnector { enabledProtocols = ... }.
					}
				}
			default:
				name += "." + k.text(part)
			}
		}
		k.at(k.i)
		if last := len(parts) - 1; !plain && last > 0 && parts[last].kind == 'n' {
			if method := kotlinProperty("set", k.text(parts[last])); method != "" { // (socket as SSLSocket).enabledProtocols = list
				k.pieces(parts, 0, last)
				k.at(parts[last].at)
				k.put("." + method + "(")
				k.i = to + 1
				k.expression(end, "", true)
				k.put(")")
				k.closed()
				return
			}
		}
		if !plain { // list[0] = value
			k.pieces(parts, 0, len(parts))
			k.i = to + 1
			k.put("=")
			k.expression(end, "", false)
			k.closed()
			return
		}
		k.i = to + 1
		if dot := strings.LastIndexByte(name, '.'); dot > 0 {
			if method := kotlinProperty("set", name[dot+1:]); method != "" {
				if given := k.expression(end, "", false); given.inside && len(given.ends) == len(given.places) && len(name) < longestName {
					for i, place := range given.places {
						if k.grown() {
							break
						}
						k.insert(place, name[:dot+1]+method+"(")
						k.insert(given.ends[i], ")")
					}
				} else if given.inside {
					k.give(given, start, "", name+" = ")
				} else {
					k.give(given, start, "", name[:dot+1]+method+"(")
					k.put(")")
				}
				k.closed()
				return
			}
		}
		k.give(k.expression(end, name, false), start, "", name+" = ")
		k.closed()
		return
	}
	if value = k.expression(end, "", false); !value.inside && len(value.places) == 1 {
		value.ends = []int{k.out.Len()}
	}
	k.closed()
	return value
}

// stopsAt says if a word is used as a name, as in x.do.
func (k *kotlinReader) stopsAt(i int) bool { return k.is(i, ".") || k.is(i, "=") || k.is(i, ")") }

// condition reads if (...) and while (...).
func (k *kotlinReader) condition() {
	k.write(k.token(k.i).text)
	to := k.pair(k.i)
	k.write("(")
	k.expression(to, "", true)
	k.rest(to)
	k.write(")")
}

// rest writes what an expression left over up to the end of its bracket.
func (k *kotlinReader) rest(end int) {
	for k.more(end) {
		from := k.i
		if k.stops() {
			k.write(k.sign(k.i))
			continue
		}
		if k.expression(end, "", true); k.i == from {
			k.write(k.sign(k.i))
		}
	}
	k.i = end
}

// branch reads the block of an if, a loop or a case, or its one statement.
func (k *kotlinReader) branch(end int) (value kotlinValue) {
	if k.is(k.i, "{") && k.arrow(k.i) < 0 {
		return k.block(k.i, nil)
	}
	k.at(k.i)
	k.put("{")
	if k.i < end && !k.stops() {
		if !k.deeper(end) {
			return
		}
		value = k.action(end)
		k.depth--
	}
	k.closed()
	k.put("}")
	value.inside = true
	return value
}

// chooses reads an if, a when or a try.
func (k *kotlinReader) chooses(end int) (value kotlinValue) {
	value.inside = true
	add := value.also
	switch k.token(k.i).text {
	case "if":
		for k.work.more() {
			k.condition()
			add(k.branch(end))
			i := k.i
			for k.is(i, ";") {
				i++
			}
			if i >= end || !k.is(i, "else") || k.is(i+1, "->") {
				break
			}
			k.i = i
			if k.write("else"); !k.is(k.i, "if") || !k.is(k.i+1, "(") {
				add(k.branch(end))
				break
			}
		}
	case "try":
		k.write("try")
		add(k.branch(end))
		for k.is(k.i, "catch") && k.is(k.i+1, "(") {
			k.write("catch")
			k.parameters(k.i, ",")
			add(k.branch(end))
		}
		if k.is(k.i, "finally") && k.is(k.i+1, "{") {
			k.write("finally")
			k.block(k.i, nil)
		}
	case "when":
		k.when(add)
	}
	return value
}

// when reads when (value) { ... } as a switch, and one without a value as a
// chain of if and else.
func (k *kotlinReader) when(add func(kotlinValue)) {
	place := k.i
	defer k.back(len(k.before))
	chosen := k.is(k.i+1, "(")
	if k.i++; chosen {
		to := k.pair(k.i)
		k.i++
		name := ""
		if k.is(k.i, "val") && k.word(k.i+1) { // when (val size = key.size)
			name = k.token(k.i + 1).text
			k.call(name, "")
			if k.i += 2; k.is(k.i, ":") {
				_, k.i = k.typeAt(k.i + 1)
			}
			k.i++
			k.at(place)
			start := k.out.Len()
			k.give(k.expression(to, name, false), start, "final var ", name+" = ")
			k.closed()
			k.put("switch (" + name)
		} else {
			k.at(place)
			k.put("switch (")
			k.expression(to, "", true)
		}
		k.rest(to)
		k.write(")")
	}
	if !k.is(k.i, "{") {
		return
	}
	to := k.pair(k.i)
	if k.i++; chosen {
		k.put("{")
	}
	for first := true; k.more(to); first = false {
		for k.is(k.i, ";") || k.is(k.i, ",") {
			k.i++
		}
		if k.i >= to {
			break
		}
		from := k.i
		other := k.is(k.i, "else")
		switch {
		case chosen && other:
			k.write("default")
		case chosen:
			k.at(k.i)
			k.put("case")
		case !other && first:
			k.at(k.i)
			k.put("if (")
		case !other:
			k.at(k.i)
			k.put("else if (")
		case !first:
			k.write("else")
		}
		if other && k.is(k.i, "else") {
			k.i++
		}
		for k.more(to) && !k.is(k.i, "->") {
			before := k.i
			switch {
			case k.is(k.i, "!") && (k.is(k.i+1, "in") || k.is(k.i+1, "is")):
				k.i += 2
			case k.is(k.i, "in") || k.is(k.i, "is"):
				k.i++
			case k.is(k.i, "if"): // is Name if name.isOld ->
				k.write("&&")
			case k.is(k.i, ","):
				k.write(",")
			default:
				k.expression(to, "", true)
			}
			if k.i == before {
				k.write(k.sign(k.i))
			}
		}
		if chosen {
			k.put("->")
		} else if !other {
			k.put(")")
		}
		if k.is(k.i, "->") {
			k.i++
			add(k.branch(to))
		}
		if k.i == from {
			k.i++
		}
	}
	k.i = to
	if k.at(to); chosen {
		k.put("}")
	}
	k.i = min(len(k.tokens), to+1)
}

// expression reads one expression. want is the name that gets it, if any. In
// the brackets of a call or a condition, it is nested.
func (k *kotlinReader) expression(end int, want string, nested bool) (value kotlinValue) {
	start := k.out.Len()
	value.places = []int{start}
	if !k.deeper(end) {
		return
	}
	defer func() { k.depth-- }()
	last := start // Where the last chain starts, which a cast is for.
	for first := true; k.more(end) && !k.stops() && (first || !k.newLine(k.i)); first = false {
		from := k.i
		if !k.is(k.i, "as") {
			last = k.out.Len()
		}
		token := k.token(k.i)
		switch text := token.text; {
		case token.kind != wordToken:
			switch text {
			case "{":
				k.lambda(k.i, nil)
			case "[": // A list in an annotation.
				to := k.pair(k.i)
				k.write("{")
				k.rest(to)
				k.write("}")
			case "@":
				k.annotation(false)
			case "*":
				if k.i++; !first {
					k.put("*")
				}
			case "?:":
				if jumps := k.token(k.i + 1).text; !nested && !value.inside && (jumps == "return" || jumps == "throw" || jumps == "error" || jumps == "continue" || jumps == "break") {
					k.put("; if (null == null)") // The value is the one before.
					k.i++
					k.action(end)
					return value
				}
				k.write(k.sign(k.i))
			default:
				if parts, to := k.parts(k.i, end); len(parts) != 0 {
					value = k.chain(parts, to, end, want, nested, first, value)
					break
				}
				k.write(k.sign(k.i))
			}
		case (text == "if" && k.is(k.i+1, "(")) || (text == "when" && (k.is(k.i+1, "(") || k.is(k.i+1, "{"))) || (text == "try" && k.is(k.i+1, "{")):
			if one := k.chooses(end); first && k.over(end) {
				return one
			}
		case text == "object" && (k.is(k.i+1, ":") || k.is(k.i+1, "{")):
			k.object()
		case text == "fun" && k.is(k.i+1, "("):
			mark := len(k.before)
			k.i++
			k.parameters(k.i, ",")
			k.put("->")
			k.body(end)
			k.back(mark)
		case text == "as":
			if k.i++; k.is(k.i, "?") {
				k.i++
			}
			var kind string
			if kind, k.i = k.typeAt(k.i); !value.inside && value.kind == "" && kind != "Object" && len(kind) < longestName {
				if len(value.places) == 1 && value.places[0] > last {
					last = value.places[0]
				}
				k.inserts = append(k.inserts, kotlinInsert{at: last, text: "(" + kind + ") ", last: true})
				k.room -= len(kind)
				value.kind = kind
			}
		case text == "is" && !first:
			k.at(k.i)
			var kind string
			kind, k.i = k.typeAt(k.i + 1)
			k.put("instanceof " + kind)
		case !first && kotlinInfix[text] != "" && !k.is(k.i+1, "(") && !k.is(k.i+1, "."), text == "in":
			k.write(kotlinInfix[text])
		case kotlinKeywords[text]:
			k.write(text)
		default:
			parts, to := k.parts(k.i, end)
			value = k.chain(parts, to, end, want, nested, first, value)
		}
		if k.i == from {
			k.write(k.sign(k.i))
		}
		if first && value.inside && !k.over(end) {
			if k.is(k.i, "?:") && !nested { // key?.let { ... } ?: other
				k.i++
				k.put("else")
				value.also(k.branch(end))
				return value
			}
			value = kotlinValue{}
		}
	}
	return value
}

// object reads object : Name() { ... }, which Java writes as new Name() { }.
func (k *kotlinReader) object() {
	k.at(k.i)
	k.put("new")
	name := "Object"
	open := -1
	if k.i++; k.is(k.i, ":") {
		for first := true; first && k.is(k.i, ":") || k.is(k.i, ","); first = false {
			above, after := k.typeAt(k.i + 1)
			if first {
				name = above
			}
			if k.i = after; k.is(k.i, "(") {
				if first {
					open = k.i
				}
				k.i = min(len(k.tokens), k.pair(k.i)+1)
			}
		}
	}
	after := k.i
	if k.put(name); open >= 0 {
		k.arguments(open)
	} else {
		k.put("()")
	}
	if k.i = max(k.i, after); !k.is(k.i, "{") {
		return
	}
	to, static, owners, given := k.pair(k.i), k.static, k.owners, k.given
	mark := len(k.before)
	k.static, k.owners, k.given = false, nil, nil // Its functions see everything around it.
	k.write("{")
	k.members(to, true)
	k.static, k.owners, k.given = static, owners, given
	k.back(mark)
	k.i = to
	k.write("}")
}

// chain writes a chain. value is the one of the expression so far.
func (k *kotlinReader) chain(parts []kotlinPart, to, end int, want string, nested, first bool, value kotlinValue) kotlinValue {
	next := k.i
	k.i = to
	whole := first && !nested && k.over(end)
	k.i = next
	if one := len(parts) - 1; whole && one > 0 && parts[one].kind == '{' && (one == 1 || one == 2 && parts[1].kind == '(') && parts[0].kind == 'n' && kotlinOnce[k.text(parts[0])] {
		if one == 2 && !k.is(parts[1].at+1, ")") {
			k.i = parts[1].at
			k.arguments(k.i)
			k.put(";")
		}
		catches := k.text(parts[0]) == "runCatching"
		if catches {
			k.put("try")
		}
		if value = k.block(parts[one].at, nil); catches {
			k.put("catch (Exception e) {}")
		}
		k.i = to
		return value
	}
	if first && !nested && len(parts) == 1 && parts[0].kind == 'g' && (whole || k.is(to, "?:")) { // (make() as Maker)
		k.i = parts[0].at + 1
		inner := k.pair(parts[0].at)
		value = k.expression(inner, want, false)
		k.rest(inner)
		k.i = to
		return value
	}
	current, from := "", 0
	made := 0              // Where the object was written that gets the wanted name.
	class := k.kind(parts) // Of the object, as long as it is the same.
	for i := 0; i+1 < len(parts); i++ {
		if parts[i].kind != 'n' {
			continue
		}
		word := k.text(parts[i])
		with := i == 0 && word == "with" && parts[1].kind == '(' && len(parts) > 2 && parts[2].kind == '{'
		if !with && (i == 0 || word == "with" || parts[i+1].kind != '{' || !kotlinGiven[word] && !kotlinOwn[word]) {
			continue
		}
		block := parts[i+1].at
		start := k.out.Len()
		switch {
		case with:
			block = parts[2].at
			if k.word(parts[1].at+1) && k.is(parts[1].at+2, ")") {
				current = k.named(parts[1].at + 1)
			} else {
				current = k.other()
				k.at(k.i)
				k.put("var " + current + " =")
				inner := k.pair(parts[1].at)
				k.i = parts[1].at + 1
				k.expression(inner, "", true)
				k.i = inner + 1
				k.put(";")
			}
			class = ""
			if inner, _ := k.parts(parts[1].at+1, k.pair(parts[1].at)); len(inner) != 0 {
				if class = k.kind(inner); class == "" && len(inner) == 1 && inner[0].kind == 'n' {
					class = k.kinds[k.text(inner[0])]
				}
			}
			i = 1
		case i == 1 && from == 0 && parts[0].kind == 'n' && k.text(parts[0]) != "this":
			current = k.named(parts[0].at)
		case i > from:
			name := k.other()
			if whole && from == 0 && want != "" && !strings.Contains(want, ".") && k.keeps(parts[i:]) {
				name, made = want, start
			} else {
				k.at(k.i)
				k.put("var " + name + " =")
				if from != 0 {
					k.put(current)
				}
			}
			if parts[from].kind == 'g' && from == 0 && i == 1 { // (key as Key).apply { }
				k.i = parts[0].at + 1
				inner := k.pair(parts[0].at)
				k.expression(inner, "", true)
				k.rest(inner)
			} else {
				k.pieces(parts, from, i)
			}
			k.put(";")
			current = name
		}
		body := k.out.Len()
		k.i = block
		safe := parts[i].safe && !(i > 1 && k.text(parts[i-2]) == "getInstance") // Which never gives null.
		if safe {
			k.put("if (null != " + current + ")")
		}
		kind := class
		if i == 1 && kind == "" && parts[0].kind == 'n' {
			kind = k.kinds[k.text(parts[0])]
		}
		result := k.scope(block, word, current, kind)
		from = i + 2
		i++
		if !kotlinKeeps[word] {
			if from >= len(parts) {
				if k.i = to; k.is(to, "?:") && !nested && !safe {
					k.insert(body, "if (null != "+current+") ")
				}
				return result
			}
			current, class = k.other(), result.kind
			k.insert(body, "var "+current+"; ")
			for _, place := range result.places {
				k.insert(place, current+" = ")
			}
		} else if from >= len(parts) && current == want && want != "" {
			k.i = to
			return kotlinValue{places: []int{made}, kind: class}
		}
	}
	if from != 0 {
		if place := k.out.Len(); first {
			value = kotlinValue{places: []int{place}}
			if from >= len(parts) {
				value.kind = class
			}
		}
		k.put(current)
	} else if first {
		value.kind = class
	}
	k.pieces(parts, from, len(parts))
	k.i = to
	return value
}

// keeps says if only also and apply come, so that the value stays the object.
func (k *kotlinReader) keeps(parts []kotlinPart) bool {
	for i := 0; i < len(parts); i += 2 {
		if parts[i].kind != 'n' || !kotlinKeeps[k.text(parts[i])] || i+1 >= len(parts) || parts[i+1].kind != '{' {
			return false
		}
	}
	return true
}

// kind is the class of the object that a chain makes, as in
// Signature.getInstance(name), or nothing. What also and apply do comes after.
func (k *kotlinReader) kind(parts []kotlinPart) string {
	for i := 1; i < len(parts); i++ {
		if parts[i].kind != '(' {
			continue
		}
		name := parts[i-1]
		if name.kind == 'n' && k.text(name) == "getInstance" && i > 1 && parts[i-2].kind == 'n' {
			name = parts[i-2]
		} else if !k.makes(parts[:i+1]) {
			return ""
		}
		if !k.keeps(parts[i+1:]) {
			return ""
		}
		class := k.text(name)
		if i == 1 || name.at == parts[0].at {
			class = k.named(name.at)
		}
		class = class[strings.LastIndexByte(class, '.')+1:]
		if class == "" || class[0] < 'A' || class[0] > 'Z' || len(class) > longestName {
			return ""
		}
		return class
	}
	return ""
}

// scope reads the block of apply, let and the like. The object has a name, and
// perhaps a class that is known.
func (k *kotlinReader) scope(open int, word, name, class string) kotlinValue {
	names := map[string]string{}
	owners := k.owners
	defer func() { k.owners = owners }()
	from := open
	if len(name) > longestName {
		name = "" // It would be in too many places.
	}
	if arrow := k.arrow(open); arrow >= 0 {
		if k.word(open + 1) {
			names[k.token(open+1).text] = name
		}
		from = arrow
	} else if kotlinGiven[word] {
		names["it"] = name
	}
	if kotlinOwn[word] && name != "" {
		if label := k.token(open).label; label != "" {
			word = label
		}
		k.owners = append(slices.Clip(owners), kotlinOwner{name, word, class})
	}
	end := k.pair(open)
	k.i = open
	k.write("{")
	k.i = from + 1
	value, _ := k.within(end, names)
	k.closed()
	k.i = end
	k.write("}")
	value.inside = true
	return value
}

// arrow gives the place of the -> after the parameters of a lambda, or -1.
func (k *kotlinReader) arrow(open int) int {
	end := k.pair(open)
	for i := open + 1; i < end && i-open < 64; i++ {
		token := k.tokens[i]
		if token.kind == wordToken {
			if token.breaks && k.word(i-1) {
				return -1
			}
			continue
		}
		switch token.text {
		case "->":
			return i
		case "(":
			i = k.pair(i)
		case ",", ":", ".", "<", ">", "?", "*":
		default:
			return -1
		}
	}
	return -1
}

// lambda reads { a, b -> ... } as (a, b) -> { ... }.
func (k *kotlinReader) lambda(open int, call map[string]string) {
	end := k.pair(open)
	names := map[string]string{}
	k.at(open)
	k.put("(")
	from := open
	if arrow := k.arrow(open); arrow >= 0 {
		first := true
		for i := open + 1; i < arrow; i++ {
			if !k.word(i) || k.is(i, "_") {
				continue
			}
			names[k.token(i).text] = ""
			kind := ""
			name := i
			if k.is(i+1, ":") {
				kind, i = k.typeAt(i + 2)
				kind += " "
				i--
			}
			if !first {
				k.put(", ")
			}
			first = false
			k.at(name)
			k.put(kind + k.token(name).text)
		}
		from = arrow
	} else if call == nil {
		names["it"] = ""
	}
	k.put(") -> {")
	k.i = from + 1
	k.within(end, names)
	k.closed()
	k.i = end
	k.write("}")
}

// pieces writes the parts of a chain from one place to another.
func (k *kotlinReader) pieces(parts []kotlinPart, from, to int) {
	for i := from; i < to; i++ {
		part := parts[i]
		next := byte(0)
		if i+1 < to {
			if next = parts[i+1].kind; next == '<' && i+2 < to {
				next = parts[i+2].kind
			}
		}
		text := k.text(part)
		switch part.kind {
		case 's':
			k.at(part.at)
			k.put(text)
		case 'n':
			if i != 0 {
				if next == 'n' && k.companions[text] {
					continue // Keys.Companion.NAME
				}
				k.at(part.at)
				if method := kotlinProperty("get", text); method != "" && next != '(' {
					text = method + "()"
				} else if i > 1 && parts[i-1].kind == 'c' && k.text(parts[i-1]) == "class" {
					continue // Name::class.java
				} else if text == "toTypedArray" {
					text = "toArray"
				}
				k.put("." + text)
				continue
			}
			k.at(part.at)
			name := k.named(part.at)
			switch {
			case next == '(' && len(k.owners) != 0 && (kotlinCalls[text] || kotlinBuilds[text] || k.methods[text]) && k.names[text] == "" && k.owner(text) != "":
				name = k.owner(text) + "." + name
			case next == '(' && k.calls[text] && k.names[text] == "":
				name += ".invoke" // It is no function of this name, but a value that holds one.
			case next == 'n' && k.companions[text] && k.names[text] == "":
				name = k.class
			case next == '(' && (text == "arrayOf" || kotlinLists[text]) && k.names[text] == "":
				open := i + 1
				if parts[open].kind == '<' {
					open++
				}
				opens, closes := "List.of(", ")"
				if text == "arrayOf" {
					opens, closes = "new String[] {", "}"
				}
				k.put(opens)
				k.list(parts[open].at)
				k.put(closes)
				i = open
				continue
			case k.makes(parts[:to]):
				k.put("new")
			}
			k.put(name)
		case 'c':
			if k.at(part.at); text == "class" {
				k.put(".class")
			} else {
				k.put("::" + text)
			}
		case 'g':
			k.i = part.at
			end := k.pair(k.i)
			k.write("(")
			k.rest(end)
			k.write(")")
		case '[':
			k.i = part.at
			end := k.pair(k.i)
			k.write("[")
			k.rest(end)
			k.write("]")
		case '(':
			if next != '{' {
				k.arguments(part.at)
				continue
			}
			k.i = part.at
			k.put("(")
			if k.list(part.at); !k.is(part.at+1, ")") {
				k.put(", ")
			}
			k.lambda(parts[i+1].at, k.without(parts, i))
			k.put(")")
			i++
		case '{':
			k.put("(")
			k.lambda(part.at, k.without(parts, i))
			k.put(")")
		}
	}
}

// without says if the block of a call has no it of its own.
func (k *kotlinReader) without(parts []kotlinPart, i int) map[string]string {
	for i--; i >= 0; i-- {
		if parts[i].kind == 'n' {
			if kotlinWithout[k.text(parts[i])] {
				return k.names
			}
			break
		}
	}
	return nil
}

// makes says if a chain starts with a call of a class, as in
// KeyGenParameterSpec.Builder(name, purposes).
func (k *kotlinReader) makes(parts []kotlinPart) bool {
	for i, part := range parts {
		switch part.kind {
		case 'n':
			continue
		case '(', '<':
			name := k.text(parts[i-1])
			return name[0] >= 'A' && name[0] <= 'Z' && (part.kind == '(' || i+1 < len(parts) && parts[i+1].kind == '(')
		}
		break
	}
	return false
}

// arguments reads (value, name = value). Only a function of Kotlin can be
// called with names, and they can be in any order.
func (k *kotlinReader) arguments(open int) {
	k.at(open)
	k.put("(")
	k.list(open)
	k.put(")")
}

// list reads what is in the brackets.
func (k *kotlinReader) list(open int) {
	end := k.pair(open)
	for k.i = open + 1; k.more(end); {
		if k.is(k.i, ",") && k.i+1 >= end { // Kotlin allows one at the end.
			k.i++
			break
		}
		if k.word(k.i) && k.is(k.i+1, "=") {
			if called := k.token(open - 1).text; called != "getInstance" && called != "initialize" {
				k.write(k.token(k.i).text)
				k.put(":")
				k.i++
			} else {
				k.i += 2
			}
		}
		from := k.i
		if k.expression(end, "", true); k.i == from && k.i < end {
			k.write(k.sign(k.i))
		}
	}
	k.at(end)
	k.i = min(len(k.tokens), end+1)
}
