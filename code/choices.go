// SPDX-License-Identifier: Apache-2.0

package code

import (
	"context"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// A call can get its method from a branch, a table, a loop, a small function
// of the file or what a function takes when its caller gives nothing:
//
//	CURVES = {"small": ec.SECP256R1(), "large": ec.SECP384R1()}
//	key = ec.generate_private_key(CURVES[name])
//
// This part finds which values such a place can have. The file is then read
// once with each of them in the place, so each reader knows them without a
// rule of its own. What is found this way is one of several that the code can
// choose. When not all of them are known, the call also stays as it is.

// A codePiece is one of the values that a place can have.
type codePiece struct {
	from, to int
	text     string      // When it does not stand in the file like this.
	mark     commentMark // Of its line, when that is in another file.
	label    string      // What has to be so that the place has this value.
	near     int         // One more than the place where this file takes it from another one.
}

// pieces are all the values that are known for a place.
type pieces struct {
	list  []codePiece
	whole bool // There are no others.
	moved bool // They stand at another place, or the place chooses one of them.
}

func (p *pieces) add(other pieces, label string) {
	p.whole = p.whole && other.whole
	for _, one := range other.list {
		if len(p.list) == mostPieces {
			p.whole = false
			return
		}
		one.label = label + one.label
		p.list = append(p.list, one)
	}
}

// full says that nothing else can change these values: there is no room, and
// they are known not to be all.
func (p *pieces) full() bool { return len(p.list) == mostPieces && !p.whole }

// addTo adds the values of an expression.
func (r *choiceReader) addTo(p *pieces, from, to, depth int, label string) {
	if !p.full() {
		p.add(r.expand(from, to, depth), label)
	}
}

const (
	deepestChoice = 12 // Names that lead to names.
	mostPieces    = 64 // Values of one place. With more, the call also stays as it is.
	mostTracks    = 8  // Choices of one function that do not depend on each other.
)

// expand finds the values of an expression.
func (r *choiceReader) expand(from, to, depth int) pieces {
	from, to = r.trim(from, to)
	r.looks++
	if from >= to || depth > deepestChoice || r.over() || !r.work.more() {
		return pieces{list: []codePiece{{from: from, to: to}}, whole: true}
	}
	place := [3]int{from, to, depth}
	found, known := r.knownAt(place)
	if !known { // Many calls can lead to the same place.
		before := len(r.asks)
		found = r.expandOnce(from, to, depth)
		found.list = slices.Clip(found.list)
		r.remember(place, found, before)
	}
	return found
}

func (r *choiceReader) expandOnce(from, to, depth int) pieces {
	self := pieces{list: []codePiece{{from: from, to: to}}, whole: true}
	if to-from == 1 {
		if r.kind(from) == wordToken {
			if r.brought(strings.TrimPrefix(r.word(from), "$")) { // const { SIZE } = require('./sizes')
				if found := r.elsewhere(from, to); found.moved {
					return found
				}
			}
			if found := r.named(from, depth); found.moved {
				return found
			}
			if found := r.elsewhere(from, to); found.moved {
				return found
			}
		}
		return self
	}
	if found := r.either(from, to, depth); found.moved {
		return found
	}
	if r.before(to) != from {
		return self
	}
	found := self
	switch last := to - 1; r.kind(last) {
	case ']':
		if open := r.other(last); open > from {
			found = r.indexed([2]int{from, open}, [2]int{open + 1, last}, depth)
		}
	case ')':
		if open := r.other(last); open > from {
			if found = r.called(from, open, last, depth); found.moved { // config.get("BITS", 2048)
				if other := r.elsewhere(from, to); other.moved && !other.whole {
					other.add(found, "")
					return other
				} else if other.moved {
					return other
				}
			}
		}
	case wordToken:
		if r.kind(last-1) == '.' {
			found = r.field(from, last-1, r.word(last), last, depth)
		}
	}
	if found.moved {
		return found
	}
	if found = r.elsewhere(from, to); found.moved {
		return found
	}
	return self
}

// elsewhere finds the constant of another file: KEY_SIZE, Names.SIZE,
// settings.ALGORITHM, config["ALGORITHM"] and config('jwt.algo').
func (r *choiceReader) elsewhere(from, to int) pieces {
	found := r.elsewhereIn(from, to)
	for i := range found.list {
		found.list[i].near = from + 1
	}
	return found
}

func (r *choiceReader) elsewhereIn(from, to int) pieces {
	if r.outside == nil || to-from > 24 {
		return pieces{}
	}
	end, key := to, ""
	if last := r.kind(to - 1); last == ']' || last == ')' {
		open := r.other(to - 1)
		args := r.split(open+1, to-1)
		if open <= from || len(args) == 0 || args[0][1]-args[0][0] != 1 || r.kind(args[0][0]) != stringToken {
			return pieces{}
		}
		if key = r.keyText(args[0][0], args[0][1]); key == "" || len(key) > longestName {
			return pieces{}
		}
		if end = open; last == ')' {
			name := r.word(open - 1)
			switch {
			case name == "config" && r.language == "php" && open-1 == from:
				return r.shared(strings.Split(key, "."), usedByCall)
			case strings.HasPrefix(name, "get") && r.kind(open-2) == '.' && configLike.MatchString(r.word(open-3)):
				if end = open - 2; strings.Contains(key, ".") {
					return r.shared(strings.Split(key, "."), usedAsKey)
				}
			default:
				return pieces{}
			}
		}
	}
	var parts []string
	for i := from; i < end; i++ {
		if word := r.word(i); word != "" {
			parts = append(parts, strings.TrimPrefix(word, "$"))
		} else if r.kind(i) != '.' {
			return pieces{}
		}
	}
	if len(parts) == 0 || ownWords[parts[0]] && key == "" {
		return pieces{}
	}
	use := usedByName
	if key != "" {
		use = usedAsKey
		if len(parts) > 1 && configLike.MatchString(parts[len(parts)-1]) { // app.config["ALGORITHM"]
			parts = parts[len(parts)-1:]
		}
		parts = append(parts, key)
	}
	gives, whole := r.reach(parts[0], from, strings.HasPrefix(r.word(from), "$"))
	if len(gives) != 0 && !slices.ContainsFunc(gives, func(one codeGive) bool { return !r.isImport(one) }) {
		out := pieces{whole: whole || len(gives) == 1}
		for i, one := range gives {
			names := r.outside
			if from, known := r.importOf(one); known {
				names = names.with(parts[0], from)
			}
			found := r.sharedBy(names, parts, use)
			if out.add(found, "import"+strconv.Itoa(i)+"\x00"); found.moved {
				out.moved = true
			}
		}
		return out
	}
	if len(gives) != 0 { // It is one of this file.
		class := ""
		if len(gives) == 1 && len(parts) > 1 {
			class = r.typeName(gives[0])
		}
		if class == "" || !r.brought(class) && r.language != "java" && r.language != "csharp" {
			return pieces{}
		}
		parts[0] = class
	}
	if len(parts) == 1 && (r.language == "java" || r.language == "csharp") {
		var around []string
		for class := r.classOf(int(r.in[from])); class != 0; class = r.classOf(r.blocks[class].parent) {
			around = append(around, r.blocks[class].name)
		}
		r.outside.around = around
		defer func() { r.outside.around = nil }()
	}
	return r.shared(parts, use)
}

// isImport says if a name gets its value from an import, and not as a parameter:
// const { SIZE } = require('./sizes').
func (r *choiceReader) isImport(one codeGive) bool {
	if one.how == givesImport {
		return true
	}
	_, known := r.importOf(one)
	return known
}

// importOf reads the import that gives a name, as two functions of a file can
// each have their own. Of import a.b, which gives a, it says nothing.
func (r *choiceReader) importOf(one codeGive) (from fileImport, known bool) {
	requires := func(at int) (module string, end int) {
		if r.word(at) == "await" {
			at++
		}
		if word := r.word(at); (word == "require" || word == "import") && r.kind(at+1) == '(' && r.kind(at+2) == stringToken && r.kind(at+3) == ')' {
			return r.keyText(at+2, at+3), at + 4
		}
		return "", 0
	}
	switch {
	case r.language == "python" && one.how == givesImport:
		at, named := one.at, one.at
		if r.word(at-1) == "as" {
			named = at - 2
		}
		for at--; at > 0 && r.word(at) != "import"; at-- {
			if r.looks++; r.kind(at) != wordToken && r.kind(at) != ',' && r.kind(at) != '(' && r.kind(at) != '.' {
				return from, false
			}
		}
		first := at - 1
		for first > 0 && r.word(first) != "from" && (r.kind(first) == wordToken || r.kind(first) == '.') {
			first--
		}
		if first >= 0 && r.word(first) == "from" {
			return fileImport{strings.ReplaceAll(r.written(first+1, at), " ", ""), r.word(named)}, true
		} else if named == one.at {
			return from, false
		}
		start := named
		for start-2 > at && r.kind(start-1) == '.' {
			start -= 2
		}
		return fileImport{module: strings.ReplaceAll(r.written(start, named+1), " ", "")}, true
	case r.language == "typescript" && one.how == givesValue:
		module, end := requires(one.from)
		if module == "" {
			return from, false
		} else if one.to == end+2 && r.kind(end) == '.' {
			return fileImport{module, r.word(end + 1)}, true
		}
		return fileImport{module, givenByFile}, one.to == end
	case r.language == "typescript" && one.how == givesParameter:
		at := one.at
		for at < len(r.tokens) && (r.kind(at) == wordToken || r.kind(at) == ',' || r.kind(at) == ':') {
			at++
			r.looks++
		}
		if r.kind(at) != '}' || at+2 >= len(r.tokens) || !r.assigns(at+1) {
			return from, false
		}
		module, _ := requires(at + 2)
		name := r.word(one.at)
		if r.kind(one.at-1) == ':' {
			name = r.word(one.at - 2)
		}
		return fileImport{module, name}, module != ""
	}
	return from, false
}

// brought says if the file takes a name from another one.
func (r *choiceReader) brought(name string) bool {
	if r.outside == nil {
		return false
	}
	imports := r.outside.imports()
	_, known := imports.names[name]
	return known || imports.whole[name]
}

var configLike = regexp.MustCompile(`(?i)conf|setting|cfg|option`)

func (r *choiceReader) shared(parts []string, use nameUse) pieces {
	return r.sharedBy(r.outside, parts, use)
}

func (r *choiceReader) sharedBy(names *outsideNames, parts []string, use nameUse) pieces {
	values, whole := names.values(parts, use)
	if len(values) == 0 {
		return pieces{}
	}
	out := pieces{whole: whole, moved: true}
	for _, value := range values {
		out.list = append(out.list, codePiece{from: len(r.tokens), to: len(r.tokens), text: value.text, mark: value.mark, label: "outside\x00" + strings.Join(parts, ".") + "\x00"})
	}
	return out
}

// trim leaves out brackets and signs around an expression that change nothing.
func (r *choiceReader) trim(from, to int) (int, int) {
	if r.language == "go" && r.kind(from) == '*' && to-from == 2 {
		from++ // *bits, for an option of the command line.
	}
	for from < to {
		switch kind := r.kind(from); {
		case kind == '(' && r.other(from) == to-1 && !(r.language == "python" && (r.commaIn(from+1, to-1) || to-from == 2)):
			from, to = from+1, to-1
		case kind == '&' && (r.language == "rust" || r.language == "go" || r.language == "c"), kind == '*' && r.language == "rust":
			from++
		case kind == '(' && (r.language == "c" || r.language == "java" || r.language == "csharp" || r.language == "php") && r.castTo(from, to):
			from = r.closing(from, to) + 1
		case r.word(from) == "await" || r.word(from) == "mut" && r.language == "rust":
			from++
		default:
			return from, to
		}
	}
	return from, to
}

// castTo says if a bracket holds only a type, as in (const char *)name.
func (r *choiceReader) castTo(open, to int) bool {
	end := r.closing(open, to)
	if end+1 >= to || r.kind(end+1) != wordToken && r.kind(end+1) != stringToken || end == open+1 {
		return false
	}
	for i := open + 1; i < end; i++ {
		if strings.IndexByte("w*&<>[]", r.kind(i)) < 0 {
			return false
		}
	}
	return true
}

func (r *choiceReader) commaIn(from, to int) bool {
	for i := from; i < to; i++ {
		if kind := r.kind(i); kind == ',' {
			return true
		} else if opensBracket(kind) {
			i = r.closing(i, to)
		}
	}
	return false
}

// top finds a token of an expression that is in none of its brackets.
func (r *choiceReader) top(from, to int, wanted func(i int) bool) int {
	for i := from; i < to && r.work.more(); i++ {
		if wanted(i) {
			return i
		}
		if opensBracket(r.kind(i)) {
			i = r.closing(i, to)
		}
	}
	return -1
}

// written is the text of some tokens, for a label.
func (r *choiceReader) written(from, to int) string {
	if from >= to || to > len(r.tokens) {
		return ""
	}
	return strings.Join(strings.Fields(string(r.text[r.tokens[from].start:r.tokens[to-1].end])), " ")
}

// either reads an expression that chooses between others.
func (r *choiceReader) either(from, to, depth int) pieces {
	out := pieces{whole: true, moved: true}
	switch word := r.word(from); {
	case r.language == "python":
		at := r.top(from, to, func(i int) bool { return r.word(i) == "if" })
		if at > from {
			other := r.top(at, to, func(i int) bool { return r.word(i) == "else" })
			if other < 0 {
				return pieces{}
			}
			asked := r.written(at+1, other)
			r.addTo(&out, from, at, depth+1, asked+"\x00yes")
			r.addTo(&out, other+1, to, depth+1, asked+"\x00no")
			return out
		}
	case r.language == "rust" && (word == "if" || word == "match"), r.language == "java" && word == "if": // Java has the second one from Kotlin.
		return r.rustChoice(from, to, depth)
	case word == "switch" && r.language == "java" || word == "match" && r.language == "php":
		if r.kind(from+1) == '(' {
			if open := r.closing(from+1, to) + 1; r.kind(open) == '{' && r.closing(open, to) == to-1 {
				return r.arms(open+1, to-1, r.written(from+1, open), depth)
			}
		}
		return pieces{}
	case r.language == "csharp":
		if at := r.top(from, to, func(i int) bool { return r.word(i) == "switch" }); at > from && r.kind(at+1) == '{' && r.closing(at+1, to) == to-1 {
			return r.arms(at+2, to-1, r.written(from, at), depth)
		}
	}
	if r.language != "python" && r.language != "rust" && r.language != "go" {
		ask := r.top(from, to, func(i int) bool {
			return r.kind(i) == '?' && !r.joined(i, '?', '?') && !r.joined(i-1, '?', '?') && !r.joined(i, '?', ':')
		})
		if ask > from {
			nested := 0
			other := r.top(ask+1, to, func(i int) bool {
				if r.kind(i) == '?' && !r.joined(i, '?', '?') && !r.joined(i-1, '?', '?') {
					nested++
				}
				if r.kind(i) == ':' {
					nested--
				}
				return nested < 0
			})
			if other < 0 {
				return pieces{}
			}
			asked := r.written(from, ask)
			first := r.expand(ask+1, other, depth+1)
			if r.language == "java" && other == ask+2 && r.word(ask+1) == "null" { // names[kind] ?: "MD5" of Kotlin.
				if value := r.expand(from, ask, depth+1); value.moved {
					first = value
				}
			}
			out.add(first, asked+"\x00yes")
			r.addTo(&out, other+1, to, depth+1, asked+"\x00no")
			return out
		}
	}
	width := 2
	at := r.top(from, to, func(i int) bool {
		switch r.language {
		case "typescript":
			return r.joined(i, '|', '|') || r.joined(i, '?', '?')
		case "csharp":
			return r.joined(i, '?', '?')
		case "php":
			return r.joined(i, '?', '?') || r.joined(i, '?', ':')
		case "python":
			width = 1
			return r.word(i) == "or"
		}
		return false
	})
	if at <= from {
		return pieces{}
	}
	r.addTo(&out, from, at, depth+1, "or\x00")
	r.addTo(&out, at+width, to, depth+1, "or\x00")
	return out
}

// arms reads the branches of a switch that is a value: "a" => x, _ => y in C#
// and PHP, and case "a" -> x; default -> y in Java.
func (r *choiceReader) arms(from, to int, asked string, depth int) pieces {
	out := pieces{whole: true, moved: true}
	for i := from; i < to; {
		arrow := r.top(i, to, r.arrow)
		if arrow < 0 {
			break
		}
		end := r.valueEnd(arrow+2, to)
		if !r.throws(arrow + 2) {
			value := [2]int{arrow + 2, end}
			if r.kind(arrow+2) == '{' && r.language == "java" { // -> { yield "RSA"; }
				end = r.closing(arrow+2, to)
				if !r.has(arrow+3, end, "yield") { // Of Kotlin: -> { "RSA"; }
					last := r.beforeEnd(arrow+3, end)
					if start := r.lastStart(arrow+3, last); start < last && !r.throws(start) {
						r.addTo(&out, start, last, depth+1, asked+"\x00"+r.written(i, arrow)+"\x00")
					}
					i = end + 1
					continue
				}
				for inner := arrow + 3; inner < end; inner++ {
					if r.word(inner) == "yield" {
						r.addTo(&out, inner+1, r.valueEnd(inner+1, end), depth+1, asked+"\x00"+r.written(i, arrow)+"\x00"+strconv.Itoa(inner)+"\x00")
					} else if next := r.word(inner); (next == "switch" || r.kind(inner) == '>' && r.kind(inner+1) == '{') && r.kind(inner+1) == '{' {
						inner = r.closing(inner+1, end) // The yields of another switch.
					}
				}
				i = end + 1
				continue
			}
			r.addTo(&out, value[0], value[1], depth+1, asked+"\x00"+r.written(i, arrow)+"\x00")
		}
		i = end + 1
	}
	return out
}

// throws says if a value is none, because the program does not go on there.
func (r *choiceReader) throws(i int) bool {
	switch r.word(i) {
	case "throw", "raise", "panic", "unreachable", "unimplemented", "todo", "return", "die", "exit", "abort", "bail", "continue", "break":
		return true
	}
	return false
}

// rustChoice reads if a { x } else { y } and match a { b => x, c => y }. The if
// of Kotlin comes here as if(a){x;}else{y;}.
func (r *choiceReader) rustChoice(from, to, depth int) pieces {
	out := pieces{whole: true, moved: true}
	open := r.top(from+1, to, func(i int) bool { return r.kind(i) == '{' })
	if open < 0 {
		return pieces{}
	}
	asked := r.written(from+1, open)
	block := func(open int, label string) {
		end := r.closing(open, to)
		if r.language == "java" {
			end = r.beforeEnd(open+1, end)
		}
		if start := r.lastStart(open+1, end); start < end && !r.throws(start) {
			r.addTo(&out, start, end, depth+1, label)
		}
	}
	if r.word(from) == "match" {
		if r.closing(open, to) != to-1 {
			return pieces{}
		}
		for i := open + 1; i < to-1; {
			arrow := r.top(i, to-1, func(i int) bool { return r.joined(i, '=', '>') })
			if arrow < 0 {
				break
			}
			label, end := asked+"\x00"+r.written(i, arrow)+"\x00", 0
			if r.kind(arrow+2) == '{' {
				block(arrow+2, label)
				end = r.closing(arrow+2, to-1) + 1
			} else {
				if end = r.valueEnd(arrow+2, to-1); !r.throws(arrow + 2) {
					r.addTo(&out, arrow+2, end, depth+1, label)
				}
			}
			if i = end; r.kind(i) == ',' {
				i++
			}
		}
		return out
	}
	for branch := 0; ; branch++ {
		block(open, asked+"\x00"+strconv.Itoa(branch)+"\x00")
		next := r.closing(open, to) + 1
		if next >= to || r.word(next) != "else" {
			return out
		}
		if open = r.top(next+1, to, func(i int) bool { return r.kind(i) == '{' }); open < 0 {
			return pieces{}
		}
	}
}

// named finds what a name can hold at a place.
func (r *choiceReader) named(at, depth int) pieces {
	name := r.word(at)
	if noValueName[name] || usedAfter[name] || ownWords[name] || name[0] >= '0' && name[0] <= '9' {
		return pieces{}
	}
	if r.language == "php" && r.setsNames(at) {
		return pieces{}
	}
	gives, whole := r.reach(strings.TrimPrefix(name, "$"), at, strings.HasPrefix(name, "$"))
	return r.checked(at, r.given(gives, whole && !r.isTouched(strings.TrimPrefix(name, "$"), at), depth), depth)
}

// given joins the values that a name gets at several places.
func (r *choiceReader) given(gives []codeGive, whole bool, depth int) pieces {
	out := pieces{whole: whole, moved: true}
	slices.SortStableFunc(gives, func(a, b codeGive) int { return a.at - b.at })
	for _, one := range gives {
		label := "in" + strconv.Itoa(one.block) + "\x00"
		switch one.how {
		case givesUnknown:
			out.whole = false
		case givesImport:
			found := pieces{}
			if from, known := r.importOf(one); r.outside != nil && known {
				found = r.sharedBy(r.outside.with(r.word(one.at), from), []string{r.word(one.at)}, usedByName)
			} else if r.outside != nil {
				found = r.shared([]string{r.word(one.at)}, usedByName)
			}
			for i := range found.list {
				found.list[i].near = one.at + 1
			}
			out.add(found, label) // Without a value it is not whole.
		case givesParameter:
			if values := r.enumValues(one, depth); len(values.list) != 0 {
				out.add(values, label)
				continue
			}
			if !out.full() {
				out.add(r.callers(one, depth), label)
			}
			if one.from < one.to {
				r.addTo(&out, one.from, one.to, depth+1, label)
			}
		case givesValue:
			if to := one.to - 1; one.from == to && noValueName[r.word(to)] {
				continue // None, until it gets a value.
			}
			r.addTo(&out, one.from, one.to, depth+1, label)
		case givesEach:
			each := r.each(one, depth)
			if len(each.list) == 0 {
				out.whole = false
			}
			out.add(each, label)
		}
	}
	if len(out.list) == 0 {
		return pieces{}
	}
	return out
}

// under says if a block is in another one, with no function or class between
// them. It gives the block below that one on the way.
func (r *choiceReader) under(block, outer int) (child int, inside bool) {
	for ; block != outer; block = r.blocks[block].parent {
		r.looks++
		if kind := r.blocks[block].kind; block == 0 || kind == functionBlock || kind == classBlock {
			return 0, false
		}
		child = block
	}
	return child, true
}

// inherits says if a name can be a field that a class has from another one of
// the file.
func (r *choiceReader) inherits(name string, block int) bool {
	class := r.classOf(block)
	if class == 0 || r.language != "java" && r.language != "csharp" && r.language != "c" {
		return false
	}
	base, others := false, false
	for i := r.blocks[class].from - 2; i > 0 && i > r.blocks[class].from-32 && strings.IndexByte(";{}", r.kind(i)) < 0; i-- {
		base = base || r.word(i) == "extends" || r.kind(i) == ':'
	}
	for _, one := range r.gives[name] {
		if one.block == class {
			return false
		}
		others = others || r.blocks[one.block].kind == classBlock && r.classOf(r.blocks[one.block].parent) != class && !r.around(one.block, class)
	}
	return base && others
}

// around says if a block is in another one, however deep.
func (r *choiceReader) around(outer, block int) bool {
	for ; block > 0; block = r.blocks[block].parent {
		if block == outer {
			return true
		}
	}
	return outer == 0
}

func (r *choiceReader) branchesOf(chain int) []int {
	if r.members == nil {
		r.members = map[int][]int{}
		for i, one := range r.blocks {
			if one.chain != 0 {
				r.members[one.chain] = append(r.members[one.chain], i)
			}
		}
	}
	return r.members[chain]
}

func (r *choiceReader) classOf(block int) int {
	for ; block > 0; block = r.blocks[block].parent {
		if r.blocks[block].kind == classBlock {
			return block
		}
	}
	return 0
}

// own finds the values of self.bits, this.bits and self::BITS. Below zero the
// place is not in the class.
func (r *choiceReader) own(name string, class, at, depth int) pieces {
	if r.language == "go" || r.language == "rust" || class == 0 || r.language == "python" && r.setsAny(class) {
		return pieces{}
	}
	name = strings.TrimPrefix(name, "$")
	if at >= 0 && len(r.gives["."+name]) != 0 { // The function around the place gives it one before.
		one := r.codeName("."+name, "")
		if state := r.statesOf(one, r.aroundToken(at), 0, at).at[at]; state.live && !state.first && len(state.gives) != 0 {
			var found []codeGive
			around, first := r.aroundToken(at), r.firstOf(one, state.gives)
			for _, i := range append(slices.Clone(state.gives), r.fromCalls(one, around, 0, first, at)...) {
				found = append(found, *one.give(i))
			}
			if len(r.gives[name]) != 0 && (r.language == "java" || r.language == "csharp" || r.language == "c") { // bits = 1024, for the same field
				plain := r.codeName(name, "")
				for _, i := range r.fromCalls(plain, around, class, first, at) {
					found = append(found, *plain.give(i))
				}
			}
			return r.given(found, true, depth)
		}
	}
	var found []codeGive
	whole := true
	own := r.gives["."+name]
	for i, one := range own {
		if r.classOf(one.block) == class && !r.replaced(one, own[i+1:]) {
			found = append(found, one)
		}
	}
	gone := r.setByMakers(class, name)
	for _, one := range r.gives[name] {
		if _, inside := r.under(one.block, class); inside && one.how != givesParameter && !gone {
			whole = whole && (one.closed || r.language == "python" || r.language == "typescript")
			found = append(found, one)
		}
	}
	out := r.given(found, whole, depth)
	for _, later := range r.later[r.blocks[class].name] { // Keys.bits = 4096
		if later.key == name && r.blocks[class].name != "" {
			out.moved = true
			r.addTo(&out, later.from, later.to, depth+1, "later"+strconv.Itoa(later.at)+"\x00")
		}
	}
	for _, set := range r.settersOf(name) { // keys.bits = 4096, for an object of the class.
		if r.isObjectOf(set, class) {
			out.moved = true
			r.addTo(&out, set.from, set.to, depth+1, "later"+strconv.Itoa(set.at)+"\x00")
		}
	}
	out.whole = out.whole && !r.changedBelow(class, name) && r.word(r.blocks[class].from-3) != "trait"
	return out
}

// settersOf gives the places where a part of an object gets a value, by the name
// of the part.
func (r *choiceReader) settersOf(key string) []laterOwner {
	if r.setters == nil {
		r.setters = map[string][]laterOwner{}
		for owner, entries := range r.later {
			for _, later := range entries {
				r.setters[later.key] = append(r.setters[later.key], laterOwner{owner, later.at, later.from, later.to})
			}
		}
		for _, list := range r.setters {
			slices.SortFunc(list, func(a, b laterOwner) int { return a.at - b.at })
		}
	}
	return r.setters[key]
}

// isObjectOf says if the name that a value is set on holds an object of a class.
func (r *choiceReader) isObjectOf(set laterOwner, class int) bool {
	name := r.blocks[class].name
	if name == "" || set.name == name || ownWords[set.name] {
		return false
	}
	gives, _ := r.reachOf(r.codeName(set.name, ""), set.at)
	return slices.ContainsFunc(gives, func(give codeGive) bool {
		r.looks++
		if give.typed > 0 && r.word(give.typed) == name {
			return true
		}
		from := give.from
		if r.word(from) == "new" {
			from++
		}
		return give.how == givesValue && r.word(from) == name && r.kind(from+1) == '(' && r.closing(from+1, len(r.tokens)) == give.to-1
	})
}

// setByMakers says if each way to make an object of a class gives a field another
// value than the one that the class has for it.
func (r *choiceReader) setByMakers(class int, name string) bool {
	id := homeName{name, class}
	answer, known := r.replacing[id]
	if known {
		return answer
	}
	if r.replacing == nil {
		r.replacing = map[homeName]bool{}
	}
	r.replacing[id] = false
	if len(r.blocks[class].name) == 0 || len(r.gives[name]) == 0 {
		return false
	}
	for _, maker := range []string{"__init__", "constructor", "__construct", r.blocks[class].name} {
		for _, function := range r.functions[maker] {
			if r.classOf(r.blocks[function].parent) != class || r.word(r.blocks[function].params[0]-2) == "static" {
				continue
			}
			if r.looks++; !r.setsAlways(function, "."+name, 0) && !r.setsAlways(function, name, class) {
				return false
			}
			answer = true
		}
	}
	r.replacing[id] = answer
	return answer
}

// setsAlways says if a function gives a name a value on each way through it.
func (r *choiceReader) setsAlways(function int, name string, home int) bool {
	if len(r.gives[name]) == 0 {
		return false
	}
	end := r.statesOf(r.codeName(name, ""), function, home, -1).end
	return end.live && !end.first && len(end.gives) != 0
}

// othersAfter says if a list in brackets has all of another one after this place, as
// in { bits: 4096, ...options }.
func (r *choiceReader) othersAfter(at int) bool {
	if r.language == "rust" {
		return false // There the others count only for what is not written.
	}
	for r.kind(at) == ',' {
		if at++; r.kind(at) == '.' && r.kind(at+1) == '.' || r.kind(at) == '*' && r.language == "python" {
			return true
		}
		at = r.valueEnd(at, len(r.tokens))
	}
	return false
}

// replaced says if a value of a field is gone before anything can use it.
func (r *choiceReader) replaced(one codeGive, later []codeGive) bool {
	risky := r.codeWays().risky
	for _, other := range later {
		if other.block == one.block {
			return risky[min(one.after(), len(risky)-1)] == risky[min(other.after(), len(risky)-1)]
		}
	}
	return false
}

// changedBelow says if a class of the file that comes from this one has another
// value for a field.
func (r *choiceReader) changedBelow(class int, name string) bool {
	for _, gives := range [][]codeGive{r.gives[name], r.gives["."+name]} {
		for _, one := range gives {
			if other := r.classOf(one.block); other != 0 && other != class && one.how != givesParameter && r.comesFrom(other, r.blocks[class].name) {
				return true
			}
		}
	}
	return false
}

// comesFrom says if the head of a class names another one.
func (r *choiceReader) comesFrom(class int, name string) bool {
	if name == "" {
		return false
	}
	from := r.blocks[class].from
	for i := from - 1; i > 0 && i > from-32; i-- {
		if word := r.word(i); word == name {
			return r.word(i-1) != "class"
		} else if word == "class" || word == "struct" || strings.IndexByte(";{}", r.kind(i)) >= 0 && i < from-1 {
			break
		}
	}
	return false
}

// dead says if the code never gets to a place, because it returns before.
func (r *choiceReader) dead(at int) bool {
	w := r.codeWays()
	around := r.aroundToken(at)
	if len(w.labels[around]) != 0 {
		return false
	}
	for block := int(r.in[at]); ; block = r.blocks[block].parent {
		if first, known := w.stops[block]; known && first <= at && len(w.groups[block]) == 0 {
			return true
		}
		for _, i := range w.in[block] {
			if r.looks++; r.jumps[i].at < at && r.jumps[i].kind != labelPlace && len(w.groups[block]) == 0 {
				return true
			}
		}
		if block == around || block == 0 {
			return false
		}
	}
}

// overridden says if a class of the file that comes from the one of a method has
// another one with this name.
func (r *choiceReader) overridden(function int) bool {
	class := r.classOf(r.blocks[function].parent)
	if class != 0 && r.outside != nil && r.outside.overrides(r.blocks[class].name, r.blocks[function].name) {
		return true
	}
	return class != 0 && slices.ContainsFunc(r.functions[r.blocks[function].name], func(other int) bool {
		around := r.classOf(r.blocks[other].parent)
		return other != function && around != 0 && around != class && r.comesFrom(around, r.blocks[class].name)
	})
}

// setsAny says if a class of Python fills its fields in a way that is not
// followed: self.__dict__.update(options).
func (r *choiceReader) setsAny(class int) bool {
	answer, known := r.open[class]
	if !known {
		for i := r.blocks[class].from; i < r.blocks[class].to && !answer; i++ {
			word := r.word(i)
			answer = word == "__dict__" || (word == "setattr" || word == "vars") && r.kind(i+1) == '('
		}
		if r.open == nil {
			r.open = map[int]bool{}
		}
		r.open[class] = answer
	}
	return answer
}

// An entry is one of a list, a table or an object.
type codeEntry struct {
	key      string // Without its quotes, or "".
	from, to int
	plain    bool // The key is a name, and no text.
}

// someKey comes before a key that is not known, as in names[kind] = "a", or in a
// list in another order.
const someKey = "\x00"

// otherOrder are calls that give a list in another order.
var otherOrder = wordSet("sorted reversed set frozenset setOf Set")

// Calls that give the same list again, maybe in another order.
var sameList = wordSet("iter into_iter iter_mut copied cloned to_vec stream parallelStream toList ToList ToArray slice reverse reversed distinct Distinct sorted")

// These give a list or a table with the same entries as what they are given.
var wrapsEntries = wordSet("dict OrderedDict MappingProxyType freeze Map Set from ofEntries list tuple set frozenset sorted iter reversed defaultdict " +
	"listOf asList setOf arrayOf mapOf of array unmodifiableMap unmodifiableList ImmutableList ImmutableMap copyOf Array vec entries values keys items enumerate linkedMapOf hashMapOf mutableMapOf mutableListOf")

// entries reads the parts of a table, a list or an object. When some are not
// known, whole is false.
func (r *choiceReader) entries(piece codePiece, depth int) (list []codeEntry, whole, known bool) {
	from, to := r.trim(piece.from, piece.to)
	if piece.text != "" || from >= to || depth > deepestChoice {
		return nil, false, false
	}
	open, last := r.other(to-1), to-1
	if open < from {
		return nil, false, false
	}
	pairs, flat, before := false, false, open
	switch r.kind(last) {
	case ']':
		if open != from && !(r.language == "rust" && r.kind(open-1) == '!') {
			return nil, false, false
		}
	case ')':
		if open == from {
			break // A tuple.
		}
		name := r.word(open - 1)
		if r.kind(open-1) == '>' { // new Dictionary<string, int>(...)
			return nil, false, false
		}
		if !wrapsEntries[name] {
			return r.madeRow(open, last)
		}
		switch parts := r.split(open+1, last); {
		case len(parts) == 0:
			if r.kind(open-2) == '.' && (name == "items" || name == "values" || name == "keys" || name == "entries" || name == "iter") {
				return r.entries(codePiece{from: from, to: open - 2}, depth+1) // table.items()
			}
			return nil, false, false
		case name == "of" && strings.HasSuffix(r.word(open-3), "Map"):
			flat = true
		case name == "mapOf" || name == "linkedMapOf" || name == "hashMapOf" || name == "mutableMapOf" || name == "ofEntries":
			pairs = true
		case len(parts) == 1 && name != "of" && name != "listOf" && name != "asList" && name != "setOf" && name != "array" && name != "arrayOf" &&
			r.top(parts[0][0], parts[0][1], r.assigns) < 0:
			inner := r.expand(parts[0][0], parts[0][1], depth+1)
			if len(inner.list) != 1 {
				return nil, false, false
			}
			list, whole, known = r.entries(inner.list[0], depth+1)
			if name == "Map" || name == "from" || name == "OrderedDict" { // new Map([["a", 1]])
				list = slices.Clone(list)
				for i, one := range list {
					if row, _, pair := r.entries(codePiece{from: one.from, to: one.to}, depth+1); pair && len(row) == 2 && one.key == "" {
						list[i] = codeEntry{key: r.keyText(row[0].from, row[0].to), from: row[1].from, to: row[1].to}
					}
				}
			}
			if otherOrder[name] {
				list = slices.Clone(list)
				for i := range list {
					list[i].key = someKey + strconv.Itoa(i)
				}
			}
			return list, whole && inner.whole, known
		}
	case '}':
		if open == from {
			break
		}
		for before > from && r.kind(before-1) != '{' { // map[string]int{, new Dictionary<string, int> {, Suite{
			before--
		}
		if first := r.kind(from); first != '[' && r.word(from) != "map" && r.word(from) != "new" && !(r.kind(open-1) == wordToken && (r.language == "go" || r.language == "rust")) {
			return nil, false, false
		}
		pairs = strings.Contains(r.written(from, open), "Dictionary<")
	default:
		return nil, false, false
	}
	table := [2]int{from, open}
	if made, read := r.tables[table]; read { // Many places look into the same one.
		return made.list, made.whole, len(made.list) != 0
	}
	whole = true
	parts := r.split(open+1, last)
	if flat {
		if len(parts)%2 != 0 {
			return nil, false, false
		}
		for i := 0; i < len(parts); i += 2 {
			list = append(list, codeEntry{key: r.keyText(parts[i][0], parts[i][1]), from: parts[i+1][0], to: parts[i+1][1]})
		}
		return list, true, true
	}
	for _, part := range parts {
		from, to := part[0], part[1]
		if r.kind(from) == '.' && r.kind(from+1) == '.' || r.kind(from) == '*' && r.language == "python" {
			whole = false // ...others
			continue
		}
		if pairs {
			if at := r.top(from, to, func(i int) bool { return r.kind(i) == '+' }); at > from { // "a" to "RSA" in Kotlin
				list = append(list, codeEntry{r.keyText(from, at), at + 1, to, r.kind(from) != stringToken})
				continue
			}
			if end := r.closing(to-1, to); r.kind(to-1) == ')' || r.kind(from) == '{' && end >= from { // entry("a", "RSA"), and {"a", 1}
				if start := r.other(to - 1); start >= from {
					if row := r.split(start+1, to-1); len(row) == 2 {
						list = append(list, codeEntry{r.keyText(row[0][0], row[0][1]), row[1][0], row[1][1], r.kind(row[0][0]) != stringToken})
						continue
					}
				}
			}
		}
		sign := r.top(from, to, func(i int) bool {
			switch r.language {
			case "python", "typescript", "go", "rust":
				return r.kind(i) == ':' && r.kind(i+1) != '=' || r.kind(i) == '=' && r.assigns(i) || r.word(i) == "lambda"
			case "php":
				return r.joined(i, '=', '>')
			}
			return r.assigns(i)
		})
		if sign >= 0 && r.word(sign) == "lambda" {
			sign = -1
		}
		if ask := r.top(from, to, func(i int) bool { return r.kind(i) == '?' }); ask >= 0 && ask < sign {
			sign = -1
		}
		if sign > from {
			value := sign + 1
			if r.language == "php" {
				value++
			}
			key := r.keyText(from, sign)
			plain := r.kind(from) != stringToken && (r.language != "typescript" || strings.Contains(key, ".")) && r.kind(sign-1) != ')'
			list = append(list, codeEntry{key, value, to, plain})
			continue
		}
		key := ""
		if to-from == 1 && r.kind(from) == wordToken && r.language == "typescript" && r.kind(open) == '{' {
			key = r.word(from) // { bits }
		}
		list = append(list, codeEntry{key: key, from: from, to: to})
	}
	places := make(map[string]int, len(list))
	for i, one := range list {
		places[one.key] = i
	}
	last = 0
	for i, one := range list { // Of two entries with the same key, the last one counts.
		if one.key == "" || places[one.key] == i {
			list[last] = one
			last++
		}
	}
	if r.looks += len(list); r.looks > r.bounds.steps {
		return nil, false, false
	}
	list = slices.Clip(list[:last])
	if r.tables == nil {
		r.tables = map[[2]int]codeTable{}
	}
	r.tables[table] = codeTable{list, whole}
	return list, whole, len(list) != 0
}

// withLater adds what a table gets after it is made, as far as it is there at
// this place. What an entry had before is gone then.
func (r *choiceReader) withLater(at int, list []codeEntry) []codeEntry {
	name := strings.TrimPrefix(r.word(at), "$")
	if len(r.later[name]) == 0 {
		return list
	}
	if r.kind(at-1) == '.' {
		return r.withLaterOfOwn(name, at, list)
	}
	var keys []string
	for _, later := range r.later[name] {
		key := later.key
		if !later.same {
			key = someKey
		}
		if r.looks++; !slices.Contains(keys, key) && len(keys) < mostLinks {
			keys = append(keys, key)
		}
	}
	for _, key := range keys {
		gives, _ := r.reachOf(r.codeName(name, key), at)
		if key != someKey && len(gives) != 0 && !slices.ContainsFunc(gives, func(one codeGive) bool { return !one.entry }) {
			list = slices.DeleteFunc(slices.Clone(list), func(other codeEntry) bool { return other.key == key })
		}
		for _, one := range gives {
			if one.entry && one.guarded == (key == someKey) {
				list = append(slices.Clip(list), codeEntry{key: key, from: one.from, to: one.to})
			}
		}
	}
	return list
}

// withLaterOfOwn does the same for a table of this object: this.sizes["a"] = 1.
func (r *choiceReader) withLaterOfOwn(name string, at int, list []codeEntry) []codeEntry {
	class := r.classOf(int(r.in[at]))
	if !ownWords[strings.TrimPrefix(r.word(at-2), "$")] {
		return list // The one of another object.
	}
	for _, later := range r.later[name] {
		if r.scopeOf(name, later.at) != class {
			continue // Another function has such a name for itself.
		}
		one := later.codeEntry
		if !later.same {
			one.key = someKey + one.key
		}
		list = append(slices.Clip(list), one)
	}
	return list
}

// A codeShare says where what a name holds goes to other code: the first place in
// each function.
type codeShare struct {
	calls map[int]int // A method of it is called.
	given map[int]int // It is given to a function, or gets a second name.
	fills map[int]int // And the function changes it.
}

func (r *choiceReader) shareOf(one *codeName, home int) *codeShare {
	id := homeName{one.name, home}
	if known := r.shares[id]; known != nil {
		return known
	}
	w := r.codeWays()
	out := &codeShare{calls: map[int]int{}, given: map[int]int{}, fills: map[int]int{}}
	if r.shares == nil {
		r.shares = map[homeName]*codeShare{}
	}
	r.shares[id] = out
	note := func(list map[int]int, use int) {
		if first, known := list[r.aroundToken(use)]; !known || use < first {
			list[r.aroundToken(use)] = use
		}
	}
	uses := w.uses[one.name]
	if home != 0 { // It is only used in this block.
		first, _ := slices.BinarySearch(uses, r.blocks[home].from-longestForm)
		last, _ := slices.BinarySearch(uses, r.blocks[home].to)
		uses = uses[min(first, last):last]
	}
	for _, use := range uses {
		if r.looks++; w.made[use] || r.kind(use-1) == '.' || r.homeOf(one, int(r.in[use]), use) != home {
			continue
		}
		switch r.kind(use + 1) {
		case '.':
			if r.kind(use+2) == wordToken && r.kind(use+3) == '(' {
				note(out.calls, use)
			}
			continue
		case '[', ':', '=':
			continue
		}
		open := r.bracketAround(use)
		if name := r.word(open - 1); name == "sizeof" || name == "ARRAY_SIZE" || name == "len" || name == "count" {
			continue
		}
		note(out.given, use)
		if open < 1 || r.kind(open) != '(' || r.kind(open-1) != wordToken {
			continue
		}
		called := r.functions[r.word(open-1)]
		if !fillsFirst[r.word(open-1)] && len(called) == 0 {
			continue
		}
		for i, part := range r.split(open+1, r.closing(open, len(r.tokens))) {
			if part[0] > use {
				break
			}
			if use >= part[1] {
				continue
			}
			if i == 0 && fillsFirst[r.word(open-1)] {
				note(out.fills, use)
			}
			for _, function := range called[:min(len(called), mostLinks)] {
				params := r.blocks[function].params
				if params[0] < 1 {
					continue
				}
				if parts := r.split(params[0]+1, params[1]); i < len(parts) {
					if to := r.parameterName(parts[i][0], parts[i][1]); to >= 0 && r.changed[strings.TrimPrefix(r.word(to), "$")] {
						note(out.fills, use)
					}
				}
			}
		}
	}
	return out
}

type homeName struct {
	name string
	home int
}

// changedElsewhere says if what a name holds can change in a way that is not
// followed: by a method of it, or by a function that gets it. The key is the part
// that is asked for.
func (r *choiceReader) changedElsewhere(name, key string, at int) bool {
	if name == "" || r.changed[name] {
		return r.changed[name]
	}
	one := r.codeName(name, "")
	home, around := r.homeOf(one, int(r.in[at]), at), r.aroundToken(at)
	share, before := r.shareOf(one, home), at
	for block := int(r.in[at]); block != around; block = r.blocks[block].parent {
		if r.blocks[block].kind == loopBlock {
			before = r.blocks[block].to // What comes later in a loop comes before the next round.
		}
	}
	there := func(list map[int]int) bool {
		first, known := list[around]
		return known && first < before || len(list) > 1 || !known && len(list) != 0
	}
	if there(share.fills) {
		return true
	}
	calls := key != "" && there(share.calls)
	if key == "" || !calls && !there(share.given) {
		return false
	}
	if calls {
		for _, give := range r.gives["."+key] {
			if function := r.functionOf(give.block); function >= 0 && !r.isMaker(function) {
				return true
			}
		}
	}
	for _, set := range r.settersOf(key) {
		owner := r.codeName(set.name, "")
		if r.looks++; set.name == name && r.homeOf(owner, int(r.in[set.at]), set.at) == home {
			continue
		}
		gives, _ := r.reachOf(owner, set.at)
		if len(gives) == 0 {
			return true
		}
		for _, give := range gives {
			if r.looks++; give.how != givesValue && give.how != givesNothing || give.to == give.from+1 && strings.TrimPrefix(r.word(give.from), "$") == name {
				return true
			}
		}
	}
	return false
}

// A laterOwner is the name before a dot that gets a value, as options.bits = 1.
type laterOwner struct {
	name     string
	at       int
	from, to int
}

// fillsFirst are calls that change the first thing they get.
var fillsFirst = wordSet("assign merge extend defaults defaultsDeep setattr vars update defineProperty setProperty mergeWith")

// isMaker says if a function makes an object of its class.
func (r *choiceReader) isMaker(function int) bool {
	one := r.blocks[function]
	return one.name == "__init__" || one.name == "constructor" || one.name == "__construct" || one.name != "" && one.name == r.blocks[r.classOf(function)].name
}

// isTouched says if a name gets another value in a way that is not followed, as
// with i++ and &size.
func (r *choiceReader) isTouched(name string, at int) bool {
	places := r.touched[name]
	if len(places) == 0 {
		return false
	}
	one := r.codeName(name, "")
	if one.touched == nil {
		one.touched = map[int]bool{}
		for _, place := range places {
			r.looks++
			one.touched[r.homeOf(one, int(r.in[place]), place)] = true
		}
	}
	return one.touched[r.homeOf(one, int(r.in[at]), at)]
}

// scopeOf gives the block that a name belongs to, at a place.
func (r *choiceReader) scopeOf(name string, at int) int {
	return r.homeOf(r.codeName(name, ""), int(r.in[at]), at)
}

// keyText is a key without its quotes and brackets: "a", ["a"], .bits and
// Kind.A.
func (r *choiceReader) keyText(from, to int) string {
	if r.kind(from) == '[' && r.other(from) == to-1 {
		from, to = from+1, to-1
	}
	if r.kind(from) == '.' {
		from++
	}
	text := r.written(from, to)
	if to-from == 1 && len(text) > 1 && r.kind(from) == stringToken {
		return text[1 : len(text)-1]
	}
	return text
}

// madeRow reads what a class is given: Suite("a", hashes.SHA1(), 1024).
func (r *choiceReader) madeRow(open, last int) (list []codeEntry, whole, known bool) {
	if r.kind(open-1) != wordToken {
		return nil, false, false
	}
	fields := r.fieldsOf(r.word(open - 1))
	for i, part := range r.split(open+1, last) {
		one := codeEntry{from: part[0], to: part[1]}
		if sign := r.top(part[0], part[1], func(i int) bool { return r.assigns(i) || r.kind(i) == ':' }); sign == part[0]+1 {
			one.key, one.from = r.word(part[0]), sign+1
			for _, names := range fields { // The field can have another name than the parameter.
				if slices.Contains(names, one.key) {
					for _, name := range names {
						if name != one.key {
							list = append(list, codeEntry{key: name, from: one.from, to: one.to})
						}
					}
				}
			}
		} else if i < len(fields) {
			for _, name := range fields[i][1:] {
				list = append(list, codeEntry{key: name, from: one.from, to: one.to})
			}
			one.key = fields[i][0]
		} else {
			return nil, false, false
		}
		list = append(list, one)
	}
	return list, true, len(list) != 0
}

// fieldsOf gives the names that a class takes when it is made, in order. With
// each one are the fields that get it.
func (r *choiceReader) fieldsOf(class string) [][]string {
	if fields, known := r.fields[class]; known {
		return fields
	}
	var fields [][]string
	for _, name := range []string{"__init__", "constructor", "__construct", class} {
		for _, function := range r.functions[name] {
			if around := r.classOf(r.blocks[function].parent); len(fields) != 0 || around == 0 || r.blocks[around].name != class {
				continue
			}
			params := r.blocks[function].params
			for i, part := range r.split(params[0]+1, params[1]) {
				at := r.parameterName(part[0], part[1])
				if i == 0 && at >= 0 && r.word(at) == "self" {
					continue
				}
				if at < 0 {
					break
				}
				fields = append(fields, []string{strings.TrimPrefix(r.word(at), "$")})
			}
			if r.ownNames == nil {
				r.ownNames = []string{}
				for name := range r.gives {
					if strings.HasPrefix(name, ".") {
						r.ownNames = append(r.ownNames, name)
					}
				}
				slices.Sort(r.ownNames)
			}
			for _, name := range r.ownNames {
				for _, one := range r.gives[name] {
					if one.how != givesValue || one.to-one.from != 1 || one.block != function {
						continue
					}
					given := strings.TrimPrefix(r.word(one.from), "$")
					if at := slices.IndexFunc(fields, func(names []string) bool { return names[0] == given }); at >= 0 && !slices.Contains(fields[at], name[1:]) {
						fields[at] = append(fields[at], name[1:])
					}
				}
			}
		}
	}
	if len(fields) == 0 {
		for _, name := range r.recordFields(class) {
			fields = append(fields, []string{name})
		}
	}
	if r.fields == nil {
		r.fields = map[string][][]string{}
	}
	r.fields[class] = fields
	return fields
}

// recordFields reads the names of a dataclass or a namedtuple of Python, and
// of a record.
func (r *choiceReader) recordFields(class string) (fields []string) {
	for i := range r.blocks {
		one := &r.blocks[i]
		if r.language != "python" {
			break
		} else if one.kind != classBlock || one.name != class {
			continue
		}
		for at := one.from; at < one.to; at++ { // name: str
			if int(r.in[at]) == i && r.kind(at) == wordToken && r.kind(at+1) == ':' && (r.kind(at-1) == lineToken || at == one.from) {
				fields = append(fields, r.word(at))
			}
		}
		return fields
	}
	if r.records == nil {
		r.records = map[string]int{}
		for i := 0; i+3 < len(r.tokens) && r.work.more(); i++ {
			switch name := r.word(i); {
			case name == "record" && r.kind(i+2) == '(':
				r.records[r.word(i+1)] = i + 2
			case name == "namedtuple" && r.kind(i+1) == '(':
				if at := i - 1; r.kind(at) == '=' || r.kind(at) == '.' && r.kind(at-2) == '=' {
					r.records[r.word(at-map[bool]int{true: 1, false: 3}[r.kind(at) == '='])] = i + 1
				}
			}
		}
	}
	open, known := r.records[class]
	if !known {
		return nil
	}
	parts := r.split(open+1, r.closing(open, len(r.tokens)))
	if r.word(open-1) != "namedtuple" {
		for _, part := range parts {
			if at := r.parameterName(part[0], part[1]); at >= 0 {
				fields = append(fields, r.word(at))
			}
		}
		return fields
	}
	if len(parts) < 2 {
		return nil
	}
	return strings.FieldsFunc(r.written(parts[1][0], parts[1][1]), func(c rune) bool { return strings.ContainsRune(` ,"'[]()`, c) })
}

// each gives what a name of a loop holds.
func (r *choiceReader) each(one codeGive, depth int) pieces {
	from, to := one.from, one.to
	column := one.column
	for r.kind(to-1) == ')' && r.other(to-1) == to-2 && to-5 >= from && r.kind(to-4) == '.' && sameList[r.word(to-3)] { // sizes.iter()
		to -= 4
	}
	if r.kind(to-1) == ')' && r.other(to-1) > from { // enumerate(names), Object.entries(table), table.items()
		open := r.other(to - 1)
		switch name := r.word(open - 1); {
		case name == "enumerate":
			if column--; column < 0 {
				column = -1
			}
			from, to = open+1, to-1
		case name == "items" || name == "entries" || name == "values" || name == "keys":
			if open+1 == to-1 {
				to = open - 2
			} else {
				from, to = open+1, to-1
			}
			if name == "values" {
				column = -1
			} else if name == "keys" {
				column = 0
			}
			if column >= 0 {
				column += keyColumn
			}
		}
	} else if r.language == "go" || r.language == "php" && column >= 0 {
		column += keyColumn
	} else if r.language == "python" && column < 0 {
		column = nameColumn
	}
	out := pieces{whole: true, moved: true}
	lists := r.expand(from, to, depth+1)
	out.whole = lists.whole && !r.changedElsewhere(strings.TrimPrefix(r.word(from), "$"), "", from)
	for _, list := range lists.list {
		entries, whole, known := r.entries(list, depth+1)
		if !known {
			return pieces{}
		}
		entries = r.withLater(from, entries)
		out.whole = out.whole && whole
		for i, entry := range entries {
			if strings.HasPrefix(entry.key, someKey) {
				if entry.key = ""; column == keyColumn || column == nameColumn {
					out.whole = false
				}
			}
			label := "each" + strconv.Itoa(one.block) + "\x00" + strconv.Itoa(i) + "\x00"
			switch {
			case column == keyColumn || column == nameColumn && entry.key != "":
				if entry.key != "" {
					out.add(pieces{list: []codePiece{{from: entry.from, to: entry.to, text: strconv.Quote(entry.key)}}, whole: true}, label)
				}
			case column < 0 || column == nameColumn || column == keyColumn+1:
				r.addTo(&out, entry.from, entry.to, depth+1, label)
			default:
				row := r.expand(entry.from, entry.to, depth+1)
				for _, part := range row.list {
					cells, _, known := r.entries(part, depth+1)
					if !known || column >= len(cells) {
						out.whole = false
						continue
					}
					r.addTo(&out, cells[column].from, cells[column].to, depth+1, label)
				}
			}
		}
	}
	return out
}

// Columns of a loop over a table with keys. The first is the key and the next
// one the value.
const (
	keyColumn  = 1 << 10
	nameColumn = keyColumn - 1 // for name in table, which gives the keys.
)

// indexed reads names[kind].
func (r *choiceReader) indexed(base, key [2]int, depth int) pieces {
	tables := r.expand(base[0], base[1], depth+1)
	out := pieces{whole: tables.whole, moved: true}
	keys := r.expand(key[0], key[1], depth+1)
	asked := r.written(key[0], key[1])
	wanted := map[string]bool{}
	for _, one := range keys.list {
		if from, to := r.trim(one.from, one.to); one.text != "" {
			wanted[strings.Trim(one.text, `"`)] = true
		} else if kind := r.kind(from); to-from == 1 && (kind == stringToken || kind == wordToken && r.word(from)[0] >= '0' && r.word(from)[0] <= '9') {
			wanted[r.keyText(from, to)] = true
		} else {
			wanted = nil
			break
		}
	}
	if !keys.whole {
		wanted = nil
	}
	for _, table := range tables.list {
		entries, whole, known := r.entries(table, depth+1)
		if !known {
			return pieces{}
		}
		entries = r.withLater(base[1]-1, entries)
		out.whole = out.whole && whole
		some := false
		wanted := wanted
		if wanted == nil && slices.ContainsFunc(entries, func(entry codeEntry) bool { return entry.plain && entry.key == asked }) {
			wanted = map[string]bool{asked: true} // sizes[Kind.OLD]
		}
		for i, entry := range entries {
			name := entry.key
			if name == "" {
				name = strconv.Itoa(i)
			}
			if wanted == nil || wanted[name] || strings.HasPrefix(name, someKey) {
				some = true
				r.addTo(&out, entry.from, entry.to, depth+1, table.label+asked+"\x00"+name+"\x00")
			}
		}
		if !some && len(tables.list) == 1 {
			return pieces{}
		}
	}
	out.whole = out.whole && !r.changedElsewhere(strings.TrimPrefix(r.word(base[1]-1), "$"), "", base[1]-1)
	if out.whole && r.language == "c" && base[1] == base[0]+1 && r.kind(base[0]) == wordToken {
		out.whole = !r.filled(base[0])
	}
	return out
}

// filled says if a function gets a list of C before this place that is not
// const, and so can fill it.
func (r *choiceReader) filled(at int) bool {
	one := r.codeName(r.word(at), "")
	home := r.homeOf(one, int(r.in[at]), at)
	first, given := r.shareOf(one, home).given[r.aroundToken(at)]
	if !given || first > at {
		return false
	}
	gives, _ := r.reachOf(one, at)
	return slices.ContainsFunc(gives, func(give codeGive) bool {
		for i := give.at - 1; i >= 0 && i > give.at-6 && strings.IndexByte(";{}", r.kind(i)) < 0; i-- {
			if r.word(i) == "const" {
				return false
			}
		}
		return true
	})
}

// field reads the part of each row that has this name.
func (r *choiceReader) field(from, to int, name string, at, depth int) pieces {
	if to-from == 1 && ownWords[strings.TrimPrefix(r.word(from), "$")] {
		return r.own(name, r.classOf(int(r.in[at])), from, depth)
	}
	if to-from == 1 && r.language == "java" && strings.HasSuffix(r.word(from), "Kt") { // What is in no class of a Kotlin file.
		for i, class := range r.blocks {
			if class.kind == classBlock && class.name == r.word(from) {
				return r.own(name, i, -1, depth)
			}
		}
	}
	if to-from == 1 && r.kind(from) == wordToken && len(r.gives[strings.TrimPrefix(r.word(from), "$")]) == 0 {
		return r.fromOutside(from, name, depth)
	}
	var rows pieces
	var sets *pieces // What options.bits = 1 gives it.
	if owner := strings.TrimPrefix(r.word(from), "$"); to-from == 1 && slices.ContainsFunc(r.later[owner], func(one laterEntry) bool { return one.key == name || !one.same }) {
		gives, whole := r.reachOf(r.codeName(owner, name), from)
		var objects, entries []codeGive
		for _, one := range gives {
			if one.entry {
				entries = append(entries, one)
			} else {
				objects = append(objects, one)
			}
		}
		if rows = r.given(objects, whole && !r.isTouched(owner, from), depth); len(entries) != 0 {
			found := r.given(entries, true, depth)
			if found.whole = found.whole && len(found.list) != 0; len(objects) != 0 && len(rows.list) == 0 {
				found.whole = false
			} else if len(objects) == 0 {
				found.whole, rows.whole = found.whole && whole && !r.isTouched(owner, from), true
			}
			if sets = &found; len(found.list) == 0 && len(rows.list) == 0 {
				return pieces{}
			}
		}
	} else {
		rows = r.expand(from, to, depth+1)
	}
	if name == "value" && rows.moved && (r.language == "python" || r.language == "php") {
		return rows // Of an enum.
	}
	out := pieces{whole: rows.whole && (sets == nil || sets.whole), moved: true}
	if sets != nil {
		out.add(*sets, "")
	}
	for _, row := range rows.list {
		entries, _, known := r.entries(row, depth+1)
		if !known {
			if sets != nil {
				out.whole = false
				continue
			}
			if to-from == 1 && len(rows.list) == 1 {
				return r.fromOutside(from, name, depth)
			}
			return pieces{}
		}
		found, some := false, false
		for i, entry := range entries {
			if entry.key == name || entry.key == "" && r.column(name, len(entries)) == i {
				r.addTo(&out, entry.from, entry.to, depth+1, row.label)
				found = row.text != "" || !r.othersAfter(entry.to)
				some = true
				break
			}
		}
		if !some && len(rows.list) == 1 && sets == nil {
			return pieces{}
		}
		out.whole = out.whole && found
	}
	if to-from == 1 && out.whole && r.kind(from) == wordToken {
		out.whole = !r.changedElsewhere(strings.TrimPrefix(r.word(from), "$"), name, from)
	}
	return out
}

// column finds which place a field has in the structs of a file.
func (r *choiceReader) column(name string, count int) int {
	if r.language != "c" && r.language != "go" {
		return -1
	}
	if r.structs == nil {
		r.structs = [][]string{}
		for i := range r.tokens {
			if r.word(i) != "struct" {
				continue
			}
			open := i + 1
			if r.kind(open) == wordToken {
				open++
			}
			if r.kind(open) == '{' {
				r.structs = append(r.structs, r.structFields(open+1, r.closing(open, len(r.tokens))))
			}
		}
	}
	found := -1
	for _, fields := range r.structs {
		if at := slices.Index(fields, name); at >= 0 && len(fields) >= count {
			if found >= 0 && found != at {
				return -1
			}
			found = at
		}
	}
	return found
}

func (r *choiceReader) structFields(from, to int) (fields []string) {
	if r.language == "go" {
		for i := from; i < to && r.work.more(); { // name, other string
			for r.kind(i) == wordToken {
				fields = append(fields, r.word(i))
				if i++; r.kind(i) != ',' {
					break
				}
				i++
			}
			for i++; i < to && r.kind(i) != ';' && !r.breaks(i); i++ {
				if opensBracket(r.kind(i)) {
					i = r.closing(i, to)
				}
			}
			if r.kind(i) == ';' {
				i++
			}
		}
		return fields
	}
	for i := from; i < to && r.work.more(); { // const char *name, *other;
		end := i
		for ; end < to && r.kind(end) != ';'; end++ {
			if opensBracket(r.kind(end)) {
				end = r.closing(end, to)
			}
		}
		for _, part := range r.split(i, min(end, to)) {
			name := ""
			for at := part[0]; at < part[1]; at++ {
				if r.kind(at) == '(' && r.kind(at+1) == '*' && r.kind(at+2) == wordToken { // const EVP_MD *(*make)(void)
					name = r.word(at + 2)
					break
				}
				if r.kind(at) == ':' || r.kind(at) == '[' {
					break
				}
				if word := r.word(at); word != "" {
					name = word
				}
			}
			fields = append(fields, name)
		}
		i = end + 1
	}
	return fields
}

// numberCalls make a number of a text.
var numberCalls = wordSet("int parseInt Number intval Integer valueOf Parse ToInt32 atoi")

// numbers gives the values of a text as numbers: int(os.environ.get("BITS", "1024")).
func (r *choiceReader) numbers(from, to, depth int) pieces {
	texts := r.expand(from, to, depth+1)
	if !texts.moved {
		return pieces{}
	}
	out := pieces{whole: texts.whole, moved: true}
	for _, one := range texts.list {
		text := strings.Trim(one.text, `"'`)
		if from, to := r.trim(one.from, one.to); one.text == "" && to-from == 1 {
			if text = r.keyText(from, to); r.kind(from) != stringToken {
				text = r.written(from, to)
			}
		}
		if !sharedNumber.MatchString(text) {
			out.whole = false
			continue
		}
		one.text = text
		out.add(pieces{list: []codePiece{one}, whole: true}, "")
	}
	if len(out.list) == 0 {
		return pieces{}
	}
	return out
}

// called reads table.get(name), getattr(module, name) and the functions of the
// file.
func (r *choiceReader) called(from, open, last, depth int) pieces {
	name := r.word(open - 1)
	args := r.split(open+1, last)
	switch {
	case name == "getattr" && open-1 == from && r.language == "python" && len(args) >= 2:
		out := pieces{moved: true, whole: true}
		names := r.expand(args[1][0], args[1][1], depth+1)
		out.whole = names.whole
		owner := r.written(args[0][0], args[0][1])
		for _, one := range names.list {
			text := strings.Trim(one.text, `"`)
			if at, to := r.trim(one.from, one.to); text == "" && to-at == 1 && r.kind(at) == stringToken {
				text = r.keyText(at, to)
			}
			if !oneWord.MatchString(text) {
				out.whole = false
				continue
			}
			one.text = owner + "." + text
			out.add(pieces{list: []codePiece{one}, whole: true}, "")
		}
		if len(out.list) == 0 {
			return pieces{}
		}
		return out
	case len(args) != 0 && defaultCalls[name] != 0 && r.defaultOf(from, open, args) != [2]int{}:
		value := r.defaultOf(from, open, args)
		out := pieces{moved: true} // From the settings, or this.
		if r.addTo(&out, value[0], value[1], depth+1, "or\x00"); name == "get" && r.kind(open-2) == '.' {
			if table := r.indexed([2]int{from, open - 2}, args[0], depth); table.moved {
				table.add(out, "")
				table.whole = false
				return table
			}
		}
		return out
	case r.kind(open-2) == '.' && (name == "get" || name == "getOrDefault" || name == "fetch" || name == "at" || name == "GetValueOrDefault") && len(args) != 0:
		out := r.indexed([2]int{from, open - 2}, args[0], depth)
		if out.moved && len(args) == 2 {
			r.addTo(&out, args[1][0], args[1][1], depth+1, "or\x00")
		}
		return out
	case len(args) == 0 && r.kind(open-2) == '.' && (name == "to_string" || name == "into" || name == "clone" || name == "to_owned" || name == "toString" || name == "as_str"):
		return r.expand(from, open-2, depth+1)
	case numberCalls[name] && (len(args) == 1 || len(args) == 2 && name == "parseInt"):
		return r.numbers(args[0][0], args[0][1], depth)
	case len(args) == 0 && r.kind(open-2) == '.' && name == "toInt":
		return r.numbers(from, open-2, depth)
	}
	own := slices.DeleteFunc(slices.Clone(r.functions[name]), func(function int) bool {
		yes, _ := r.callsIt(function, open-1)
		return !yes
	})
	if len(own) == 0 && len(args) == 0 && r.language == "java" && r.kind(open-2) == '.' && open-2 > from { // kind.title(), of a record
		if found := r.field(from, open-2, name, open-1, depth); found.moved && len(r.records) != 0 {
			return found
		}
	}
	if len(own) != 1 || r.kind(open-1) != wordToken {
		return pieces{}
	}
	if open-1 != from && !(open-3 == from && ownWords[strings.TrimPrefix(r.word(from), "$")]) {
		return pieces{}
	}
	function := r.blocks[own[0]]
	out := pieces{whole: !r.overridden(own[0]), moved: true}
	for i, value := range function.returns {
		if r.dead(value[0]) || value[0]+1 == value[1] && noValueName[r.word(value[0])] || r.throws(value[0]) {
			continue
		}
		parts := r.split(value[0], value[1])
		if len(parts) > 1 {
			if r.language != "go" {
				return pieces{}
			}
			last := parts[len(parts)-1]
			value = parts[0] // return elliptic.P256(), nil
			if noValueName[r.word(value[0])] || value[1] == value[0]+1 && r.word(value[0]) == "0" && !(last[1] == last[0]+1 && r.word(last[0]) == "nil") {
				continue // return 0, err
			}
		}
		r.addTo(&out, value[0], value[1], depth+1, "from"+strconv.Itoa(own[0])+"\x00"+strconv.Itoa(i)+"\x00")
	}
	if len(out.list) == 0 {
		return pieces{}
	}
	return out
}

var oneWord = regexp.MustCompile(`^[A-Za-z_]\w*$`)

// newChoices reads a file with the values of its constants in it.
func newChoices(ctx context.Context, content []byte, language string, bounds choiceBounds) (r *choiceReader, gap choiceGap) {
	if !hasValueHint(content, language) {
		return nil, noGap
	} else if bounds.late() {
		return nil, choicesLate
	}
	masked, starts := sourceMask(ctx, content, language)
	if ctx.Err() != nil || masked == nil {
		return nil, noGap
	}
	syntax := language
	if syntax == "javascript" {
		syntax = "typescript"
	}
	cursor := sourceCursor{text: masked, code: starts, language: syntax, optional: syntax == "typescript", work: &parseWork{ctx: ctx}, long: map[int]int{}}
	if r = newChoiceReader(newValueReader(cursor, content), syntax, bounds); r == nil {
		return nil, choicesCut
	}
	return r, noGap
}
