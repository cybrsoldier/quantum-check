// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"go/ast"
	"go/token"
	"regexp"
	"slices"
	"strings"
)

// This part notes where the names of a file get a value: bits *= 8,
// [bits, label] = entry, options.bits = 4096 and SIZES.update(others). What a
// caller gives says nothing about a name that gets another value on the way.

type projectWrite struct {
	at       int
	in       *projectFunction // The innermost function around it.
	declares bool             // The name is a new one here: const bits = 1, and bits => bits.
	list     bool             // It is one of [bits, label], or what catch (error) gives.
	outward  bool             // nonlocal bits
	own      bool             // For a field: the object is self or this.
	object   string           // The name of the object otherwise.
	by       string           // The function that gets the object and can fill it: json.Unmarshal(data, &keys).
}

// writes gives these places by name: bits, options.bits, options.* when any
// part of it can change, options. for all of these parts together, and .bits
// for a field of any object.
func (file *projectFile) writes() map[string][]projectWrite {
	if file.written != nil {
		return file.written
	}
	file.written = map[string][]projectWrite{}
	r := writeReader{file: file}
	if file.language == "go" {
		r.goFile()
	} else {
		r.sourceCursor = file.cursor(file.ctx, 0)
		r.read()
	}
	slices.SortStableFunc(r.found, func(a, b foundWrite) int { return a.at - b.at })
	for _, one := range r.found {
		one.in = file.functionAt(one.at)
		file.written[one.name] = append(file.written[one.name], one.projectWrite)
	}
	return file.written
}

type foundWrite struct {
	name string
	projectWrite
}

// declares says if a name is a new one in this function.
func (function *projectFunction) declares(name string) bool {
	if slices.ContainsFunc(function.parameters, func(one projectParameter) bool {
		return one.name == name || slices.ContainsFunc(one.parts, func(part projectParameter) bool { return part.name == name })
	}) || function.file.language == "python" && function.names[name] != nil {
		return true
	}
	file := function.file
	if written := file.writes(); file.declared == nil {
		file.declared = map[nameInFunction]bool{}
		for name, list := range written {
			for _, one := range list {
				if one.declares {
					file.declared[nameInFunction{one.in, name}] = true
				}
			}
		}
	}
	return file.declared[nameInFunction{function, name}]
}

type nameInFunction struct {
	function *projectFunction
	name     string
}

// changes says if a name, or a part of it as in options.bits, gets a value in
// the function that no caller gives.
func (function *projectFunction) changes(name string) bool {
	own, _, part := strings.Cut(name, ".")
	if times := function.changed[own]; times != 0 {
		if _, known := function.instead()[own]; !known || times > 1 {
			return true
		}
	}
	names := []string{own, own + ".*"}
	if part {
		names = append(names, name)
	}
	start, end, whole := function.body, function.to, false
	if whole = function.builds && start == end && function.class != nil; whole { // class Keys(int bits) { ... }
		end = function.class.to
	}
	written := function.file.writes()
	for _, name := range names {
		instead, known := function.instead()[name]
		for _, one := range written[name] {
			if one.at < start || one.at >= end || known && instead.from == one.at || !one.reaches(function, own, name != own, whole) ||
				slices.ContainsFunc(function.patterns, func(pattern [2]int) bool { return one.at >= pattern[0] && one.at < pattern[1] }) {
				continue
			}
			return true
		}
	}
	return false
}

// reaches says if a name that gets a value is the one of this function, and
// not a new one in a function inside it.
func (w projectWrite) reaches(function *projectFunction, name string, part, whole bool) bool {
	for in := w.in; in != function; in = in.outer {
		if in == nil || in == in.file.top {
			return whole && in != nil
		}
		if !w.outward && (in.file.language == "python" && !part || in.declares(name)) {
			return false
		}
	}
	return true
}

// steady says if a name at the top of the file, or in this function, keeps the
// table or the object that it gets at one place.
func (file *projectFile) steady(name string, at int, function *projectFunction) bool {
	if len(file.writes()[name+"."]) != 0 {
		return false
	}
	for _, one := range file.writes()[name] {
		local := one.in != file.top && (one.declares || file.language == "python" && !one.outward)
		if one.at != at {
			if !local {
				return false
			}
			continue
		}
		if !local {
			continue
		}
		in := function
		for in != nil && in != one.in {
			in = in.outer
		}
		if in == nil {
			return false // A table of another function.
		}
	}
	return true
}

// A writeWord is a name that a list on the left of = can hold.
type writeWord struct {
	name    string
	at, end int
}

type writeBracket struct {
	kind     byte
	first    int // Of the words in it.
	head     string
	owner    writeWord // options in options["bits"].
	index    bool
	call     bool
	declares bool // const [
	changes  bool // Object.assign(
	makes    bool // new Key(
	fills    bool // The { in new Key(4096) { Bits = 1024 }, and after with.
	loop     bool // for (, before of.
	value    bool // After = in it.
	typing   bool // After a colon.
	parts    int  // Tokens in an index.
	key      string
}

// A writeList is what stands between for and in, or lambda and its colon.
type writeList struct {
	depth, first int
	word         string // The one that ends it. Without one it is a colon.
}

type writeReader struct {
	sourceCursor
	file     *projectFile
	found    []foundWrite
	open     []writeBracket
	deep     int // Brackets that are too deep.
	words    []writeWord
	name     writeWord // The name that was read last.
	lists    []writeList
	previous sourceToken
	last     string
	closed   writeBracket // The bracket that ended last, and where.
	closedAt int
	starts   bool // A statement starts.
	led      bool // It started with a word such as if.
	brings   bool // from sizes import bits
	outward  bool // nonlocal bits
	makes    int  // Where the new ends in Object.assign(new
}

var (
	assignments = wordSet("= += -= *= /= %= &= |= ^= **= //= <<= >>= >>>= &&= ||= ??= := @=")
	// changers are the methods that change the object that they are called on.
	changers = wordSet("update setdefault pop popitem clear append extend insert remove set delete push unshift splice shift sort reverse Add TryAdd Remove Clear Insert AddRange")
	// partChangers are functions that change what they get first.
	partChangers   = wordSet("Object.assign Object.defineProperty Object.defineProperties Reflect.set Reflect.deleteProperty _.assign _.merge _.set _.defaults _.defaultsDeep _.extend _.unset lodash.merge setattr delattr")
	pythonKeywords = wordSet("and or not in is if elif else while for return yield await assert raise with except lambda del as from import async try finally pass None True False class def global nonlocal break continue")
	// controls are the words before a ( whose { opens no function.
	controls = wordSet("if for while switch with return await")
)

func (r *writeReader) add(name string, one projectWrite) {
	r.found = append(r.found, foundWrite{name, one})
}

// write notes that a name such as options.bits gets a value.
func (r *writeReader) write(word writeWord, one projectWrite) {
	one.at = word.at
	first, rest, dotted := strings.Cut(word.name, ".")
	if !dotted {
		r.add(first, one)
		return
	}
	part, _, _ := strings.Cut(rest, ".")
	if first != "" {
		r.add(first+"."+part, one)
		r.add(first+".", one)
	}
	if last := rest[strings.LastIndexByte(rest, '.')+1:]; last != "*" {
		one.object = strings.TrimSuffix(word.name, "."+last)
		one.own = one.object == ownObject[r.file.language]
		r.add("."+last, one)
	}
}

func (r *writeReader) writeAll(first int, one projectWrite) {
	first = min(first, len(r.words)) // In a broken file, a list can end before its bracket.
	for _, word := range r.words[first:] {
		r.write(word, one)
	}
	r.words = r.words[:first]
}

// assignment gives where the thing ends that gets a value from this =.
func (r *writeReader) assignment(token sourceToken) (int, bool) {
	if r.follows(token, '=') || r.follows(token, '>') {
		return 0, false
	}
	at := token.start
	for at > 0 && token.start-at < 3 && strings.IndexByte("+-*/%&|^<>?:@!=~", r.text[at-1]) >= 0 {
		at--
	}
	sign := string(r.text[at:token.end])
	if r.language == "typescript" && len(sign) == 2 && sign[0] == '!' && token.start-at == 1 {
		return 0, false // a != b
	}
	if !assignments[sign] {
		return 0, false
	}
	for at > 0 && r.blank(at-1, r.language != "python" || r.depth > 0) {
		at--
	}
	if at > 1 && r.text[at-1] == '!' { // this.key! = x
		at--
	}
	return at, true
}

func (r *writeReader) read() {
	r.open = []writeBracket{{}}
	r.starts, r.previous = true, sourceToken{kind: ';'}
	for {
		token := r.next()
		if token.kind == 0 {
			return
		}
		r.previous = r.token(token)
		if token.kind != wordToken {
			r.last = ""
		}
	}
}

func (r *writeReader) statement() {
	here := &r.open[len(r.open)-1]
	r.words = r.words[:min(len(r.words), here.first)]
	here.value, here.typing = false, false
	if len(r.open) == 1 {
		r.starts, r.led, r.brings, r.outward, r.lists = true, false, false, false, nil
	}
}

// token reads one token, and gives it with the whole name that it starts.
func (r *writeReader) token(token sourceToken) sourceToken {
	here := &r.open[len(r.open)-1]
	python := r.language == "python"
	if here.index && token.kind != ']' {
		here.parts++
	}
	switch token.kind {
	case ';':
		r.statement()
	case lineToken:
		if len(r.open) == 1 {
			r.statement()
		}
	case ',':
		here.value, here.typing = false, false
	case ':':
		if python && r.follows(token, '=') {
			break // bits := 2048
		}
		if n := len(r.lists); n != 0 && r.lists[n-1].word == "" && r.lists[n-1].depth == len(r.open) {
			r.writeAll(r.lists[n-1].first, projectWrite{declares: true, list: true})
			r.lists, here.value = r.lists[:n-1], false
			if len(r.open) == 1 && r.led {
				r.statement()
			}
			return token
		}
		switch {
		case python && len(r.open) == 1:
			if r.led || len(r.words) != 1 || r.words[0].end != r.previous.end {
				r.statement() // if a: b = c
			}
		case here.kind == '{' && len(r.words) > here.first && r.words[len(r.words)-1].end == r.previous.end:
			r.words = r.words[:len(r.words)-1] // The key in { key: name }.
		case here.kind == '(':
			here.typing = true
		}
	case '=':
		end, assigns := r.assignment(token)
		if !assigns {
			break
		}
		switch n := len(r.words); {
		case python && r.previous.kind == ':' && r.previous.end == token.start: // (bits := 2048)
			if r.name.end == end {
				r.write(r.name, projectWrite{})
			}
		case python && len(r.open) == 1:
			r.writeAll(0, projectWrite{})
			r.led = true
		case python: // f(bits=2048)
			if n > here.first {
				if len(r.lists) == 0 {
					r.words = r.words[:n-1]
				}
			}
			here.value = true
		case r.closedAt == end && end != 0 && !r.closed.call && !r.closed.index:
			r.writeAll(min(n, r.closed.first), projectWrite{declares: r.closed.declares, list: !r.closed.declares || r.closed.kind == '['})
			here.value = here.kind == '(' || here.kind == '['
		case r.name.end == end && end != 0:
			if here.fills && !strings.Contains(r.name.name, ".") { // new Key(4096) { Bits = 1024 }
				r.write(writeWord{name: "." + r.name.name, at: r.name.at}, projectWrite{})
				break
			}
			r.write(r.name, projectWrite{})
			here.value = here.kind != 0
		}
	case '(', '[', '{':
		r.opens(token)
	case ')', ']', '}':
		r.closes(token)
	case wordToken:
		return r.wordOf(token)
	case stringToken:
		if text, plain := r.literal(token); here.index && plain {
			here.key = text
		}
	}
	if token.kind != ';' && token.kind != lineToken {
		r.starts = false
	}
	return token
}

func (r *writeReader) opens(token sourceToken) {
	block := writeBracket{kind: token.kind, first: len(r.words), head: r.last}
	named := r.previous.kind == wordToken && !r.keyword(r.last)
	if r.language == "csharp" {
		block.makes = token.kind == '(' && r.made(r.name, token)
		block.fills = token.kind == '{' && (r.last == "with" || r.previous.kind == ')' && r.closed.makes && r.closedAt == r.previous.end || r.previous.kind != ')' && r.made(r.name, token))
	}
	switch {
	case r.last == "const" || r.last == "let" || r.last == "var":
		block.declares = true
	case r.last == "for" || r.last == "foreach":
		block.loop = true
	case token.kind == '[' && (named || r.previous.kind == ')' || r.previous.kind == ']' || r.previous.kind == '?' && r.language == "typescript" && r.previous.end == token.start):
		block.index = true
		if r.name.end == r.previous.end {
			block.owner = r.name
		}
	case token.kind == '(' && (named || r.previous.kind == ')' || r.previous.kind == ']' || r.previous.kind == '>'):
		block.call = true
		word := r.name
		if word.end != r.previous.end {
			break
		}
		block.changes = partChangers[word.name]
		if owner, method := word.name, word.name[strings.LastIndexByte(word.name, '.')+1:]; changers[method] && owner != method {
			r.write(writeWord{name: strings.TrimSuffix(owner, "."+method) + ".*", at: word.at}, projectWrite{})
		}
	}
	if len(r.open) == projectBrackets {
		r.deep++
		return
	}
	r.open = append(r.open, block)
}

// made says if a bracket comes after new Key, or only new.
func (r *writeReader) made(name writeWord, token sourceToken) bool {
	before := r.text[:token.start]
	if name.end != 0 && name.end == r.previous.end && r.last != "new" {
		before = r.text[:name.at]
	}
	before = bytes.TrimRight(before[max(0, len(before)-longestName):], " \t\r\n")
	return bytes.HasSuffix(before, []byte("new")) && (len(before) == 3 || !sourceWord(before[len(before)-4]))
}

// keyword says if a word before a bracket is no name.
func (r *writeReader) keyword(word string) bool {
	return notCalled[r.language][word] || word == "const" || word == "let" || word == "var" || r.language == "csharp" && notTypes[word] && word != "this"
}

func (r *writeReader) closes(token sourceToken) {
	if len(r.open) == 1 || r.deep != 0 {
		r.deep = max(0, r.deep-1)
		return
	}
	block := r.open[len(r.open)-1]
	r.open = r.open[:len(r.open)-1]
	for n := len(r.lists); n != 0 && r.lists[n-1].depth > len(r.open); n-- {
		r.lists = r.lists[:n-1]
	}
	r.closed, r.closedAt = block, token.end
	block.first = min(block.first, len(r.words))
	next := r.peek()
	arrow := next.kind == '=' && r.follows(next, '>')
	switch {
	case r.language == "python":
	case token.kind == ')' && (arrow || block.head == "catch" ||
		next.kind == '{' && r.language == "typescript" && !controls[block.head]):
		r.writeAll(block.first, projectWrite{declares: true, list: true}) // (bits, [label]) => {
		return
	}
	switch {
	case len(r.lists) != 0: // case Key(bits):
	case block.index:
		r.words = r.words[:block.first]
		if block.owner.name != "" {
			if n := len(r.words); n != 0 && r.words[n-1] == block.owner {
				r.words = r.words[:n-1]
			}
			part := "*"
			if block.parts == 1 && block.key != "" && !strings.Contains(block.key, ".") {
				part = block.key
			}
			r.name = writeWord{name: block.owner.name + "." + part, at: block.owner.at, end: token.end}
			r.words = append(r.words, r.name)
		}
	case block.call, token.kind == '}' && r.language == "csharp":
		r.words = r.words[:block.first]
	}
}

func (r *writeReader) wordOf(token sourceToken) sourceToken {
	word, last := r.word(token), r.last
	if word == "" { // There is no more time.
		return token
	}
	here := &r.open[len(r.open)-1]
	python := r.language == "python"
	starts := r.starts
	r.last, r.starts = word, false
	spread := r.previous.kind == '.' && r.previous.start > 0 && r.text[r.previous.start-1] == '.'
	attribute := r.previous.kind == '.' && !spread
	if word[0] >= '0' && word[0] <= '9' {
		return token
	}
	if attribute { // make().bits = 2048
		whole, _, _ := r.dotted(token)
		r.name = writeWord{name: "." + whole, at: token.start, end: r.wordEnd(token)}
		r.last = ""
		return sourceToken{kind: wordToken, start: token.start, end: r.name.end}
	}
	if python {
		if starts && word == "case" {
			if next := r.peek().kind; next != '=' && next != '.' && next != ':' && next != ',' && next != lineToken {
				r.led = true
				r.lists = append(r.lists, writeList{depth: len(r.open), first: len(r.words)})
				return token
			}
		}
		switch word {
		case "for", "lambda":
			end := ""
			if word == "for" {
				end = "in"
			}
			r.led = r.led || starts
			r.lists = append(r.lists, writeList{depth: len(r.open), first: len(r.words), word: end})
			return token
		case "in":
			if n := len(r.lists); n != 0 && r.lists[n-1].word == "in" && r.lists[n-1].depth == len(r.open) {
				r.writeAll(r.lists[n-1].first, projectWrite{declares: true, list: true})
				r.lists = r.lists[:n-1]
			}
			return token
		case "import":
			r.brings, r.led = len(r.open) == 1, true
			return token
		case "global", "nonlocal":
			r.outward = starts
			return token
		}
		if pythonKeywords[word] {
			r.led = r.led || starts
			return token
		}
	} else {
		switch word {
		case "of", "in":
			if here.loop {
				r.writeAll(here.first, projectWrite{declares: here.declares, list: true})
				here.loop = false
				return token
			}
			if word == "in" {
				return token
			}
		case "const", "let", "var":
			here.declares = here.loop
			return token
		}
		if next := r.peek(); r.keyword(word) && word != "this" && word != "base" && !(next.kind == '=' && !r.follows(next, '=')) && next.kind != ',' && next.kind != ')' && next.kind != '.' {
			if word == "new" && here.changes && r.previous.kind == '(' {
				r.makes = token.end
			}
			return token
		}
	}
	typed := r.previous
	name, _, _ := r.dotted(token)
	one := writeWord{name: name, at: token.start, end: r.wordEnd(token)}
	next := r.peek()
	switch {
	case python:
		if last == "as" || last == "del" || r.outward || r.brings && (len(r.open) == 1 || len(r.open) == 2) && !(next.kind == wordToken && r.word(next) == "as") {
			if r.brings {
				one.name, _, _ = strings.Cut(name, ".") // import sizes.small
			}
			r.write(one, projectWrite{outward: r.outward})
		}
	case next.kind == '=' && r.follows(next, '>'): // bits => ...
		r.write(one, projectWrite{declares: true, list: true})
		return token
	case last == "const" || last == "let" || last == "var" || last == "from" && r.language == "csharp":
		r.write(one, projectWrite{declares: true})
	case last == "delete" && r.language == "typescript", (last == "ref" || last == "out") && r.language == "csharp",
		next.kind == '+' && r.follows(next, '+'), next.kind == '-' && r.follows(next, '-'),
		(typed.kind == '+' || typed.kind == '-') && typed.start > 0 && r.text[typed.start-1] == typed.kind && typed.end == token.start:
		r.write(one, projectWrite{})
	case r.language == "csharp" && name == word && (typed.kind == wordToken && last != "" && !notTypes[last] && !notCalled["csharp"][last] ||
		(typed.kind == ']' || typed.kind == '>' && r.text[max(0, typed.start-1)] != '=' || typed.kind == '?') && typed.end < token.start && typed.start > 0 && !r.blank(typed.start-1, true) &&
			(next.kind == '=' && !r.follows(next, '=') || next.kind == ';' || next.kind == ',' || next.kind == ')')):
		r.write(one, projectWrite{declares: true}) // string bits, and is string bits
	}
	if here.changes && last == "new" && r.makes == r.previous.end {
		r.add("*", projectWrite{at: token.start, object: name + "()"}) // Object.assign(new Keys(4096), { bits: 1024 })
	}
	if here.changes && r.previous.kind == '(' {
		r.write(writeWord{name: name + ".*", at: token.start}, projectWrite{})
		r.add("*", projectWrite{at: token.start, object: name})
	}
	if python { // vars(key).update(...) and key.__dict__.update(...)
		if of, rest, found := strings.Cut(name, ".__dict__"); found && (rest == ".update" || next.kind == '[' || next.kind == '=') {
			r.add("*", projectWrite{at: token.start, object: of})
		} else if name == "vars" && next.kind == '(' {
			look := r.sourceCursor
			look.next()
			if of := look.next(); of.kind == wordToken {
				all, _, _ := look.dotted(of)
				if look.accept(')') && (look.peek().kind == '.' || look.peek().kind == '[') {
					r.add("*", projectWrite{at: token.start, object: all})
				}
			}
		}
	}
	if r.name = one; len(r.lists) != 0 || !here.value && !here.typing {
		r.words = append(r.words, one)
	}
	r.last = name[strings.LastIndexByte(name, '.')+1:]
	return sourceToken{kind: wordToken, start: token.start, end: one.end}
}

// wordEnd is where the name ends that was read last.
func (r *writeReader) wordEnd(token sourceToken) int {
	end := r.pos
	if r.peeked {
		end = r.ahead.start
	}
	for end > token.end && r.blank(end-1, true) {
		end--
	}
	return max(end, token.end)
}

// goFillers give the fields of an object the values that a file or the
// surroundings have, also when they get a name and no address.
var goFillers = wordSet("Unmarshal UnmarshalStrict UnmarshalExact UnmarshalKey Decode DecodeStrict DecodeFile Process Scan StructScan ReadConfig ReadEnv Parse " +
	"Bind BindJSON BindQuery ShouldBind ShouldBindJSON ShouldBindQuery ShouldBindUri BodyParser QueryParser First Find Last Take Get Select Merge MergeWithOverwrite Copy Populate Load Fill Apply")

// goReads finds functions that only look at what they get.
var goReads = regexp.MustCompile(`^(?:.*\.)?(?:(?:F|S)?[Pp]rint|Errorf|Fatal|Panic|Log|Info|Debug|Warn|Error|Marshal|Encode|Equal|DeepEqual|Write|append|len|cap|Add$|Wait|Store|Push|Append|String|Size|Sizeof|Hash|Sum|Sign|Verify)`)

// goFile notes the same in Go.
func (r *writeReader) goFile() {
	var target func(one ast.Expr) (string, bool)
	target = func(one ast.Expr) (string, bool) {
		switch one := one.(type) {
		case *ast.Ident:
			return one.Name, one.Name != "_"
		case *ast.ParenExpr:
			return target(one.X)
		case *ast.StarExpr:
			name, known := target(one.X)
			return name + ".*", known
		case *ast.IndexExpr:
			name, known := target(one.X)
			return name + ".*", known
		case *ast.SelectorExpr:
			name, _ := target(one.X)
			return name + "." + one.Sel.Name, true
		}
		return "", false
	}
	type method struct{ object, name string }
	calls := map[method][]int{}
	changing := map[string]bool{}                        // The methods that change their object.
	fills := func(call ast.Expr, arguments []ast.Expr) { // json.Unmarshal(data, &keys)
		by := goCallee(call, 0)
		last := by[strings.LastIndexByte(by, '.')+1:]
		if by == "" || goReads.MatchString(by) {
			return
		}
		for _, given := range arguments {
			one, address := given.(*ast.UnaryExpr)
			if address = address && one.Op == token.AND; address {
				given = one.X
			}
			if name, known := target(given); known && (address || goFillers[last]) {
				r.add("*", projectWrite{at: int(given.Pos()) - r.file.base, object: name, by: by})
			}
		}
	}
	read := func(function *projectFunction, body ast.Node) {
		steps := 0
		write := func(one ast.Expr, declares bool) {
			if one == nil {
				return
			}
			if name, known := target(one); known {
				r.write(writeWord{name: name, at: int(one.Pos()) - r.file.base}, projectWrite{declares: declares})
				if own, field, dotted := strings.Cut(name, "."); dotted && own == function.receiver {
					changing[function.name] = true
					last := &r.found[len(r.found)-1]
					last.own = last.object == own && !strings.Contains(field, ".")
				}
			}
		}
		ast.Inspect(body, func(node ast.Node) bool {
			if steps++; steps%1024 == 0 && r.file.ctx.Err() != nil {
				return false
			}
			switch one := node.(type) {
			case *ast.AssignStmt:
				for _, left := range one.Lhs {
					write(left, one.Tok == token.DEFINE)
					if whole, is := left.(*ast.StarExpr); is { // *keys = other
						if name, known := target(whole.X); known {
							r.add("*", projectWrite{at: int(left.Pos()) - r.file.base, object: name})
						}
					}
				}
			case *ast.IncDecStmt:
				write(one.X, false)
			case *ast.UnaryExpr:
				if one.Op == token.AND {
					write(one.X, false)
				}
			case *ast.RangeStmt:
				write(one.Key, one.Tok == token.DEFINE)
				write(one.Value, one.Tok == token.DEFINE)
			case *ast.ValueSpec:
				for _, name := range one.Names {
					write(name, true)
				}
			case *ast.FuncLit:
				for _, field := range one.Type.Params.List {
					for _, name := range field.Names {
						write(name, true)
					}
				}
			case *ast.CallExpr:
				fills(one.Fun, one.Args)
				switch called := one.Fun.(type) {
				case *ast.Ident:
					if (called.Name == "delete" || called.Name == "clear") && len(one.Args) != 0 {
						write(&ast.StarExpr{Star: one.Args[0].Pos(), X: one.Args[0]}, false)
					}
				case *ast.SelectorExpr:
					if object, plain := called.X.(*ast.Ident); plain {
						key := method{object.Name, called.Sel.Name}
						calls[key] = append(calls[key], int(object.Pos())-r.file.base)
						if object.Name == "maps" && called.Sel.Name == "Copy" && len(one.Args) != 0 {
							write(&ast.StarExpr{Star: one.Args[0].Pos(), X: one.Args[0]}, false)
						}
					}
				}
			}
			return true
		})
	}
	for _, function := range r.file.functions {
		read(function, function.node.Body)
	}
	for _, declared := range r.file.goDeclared { // var run = func() { keys.Bits = 1024 }
		if one, plain := declared.(*ast.GenDecl); plain && one.Tok == token.VAR {
			before := len(r.found)
			read(r.file.top, one)
			own := map[string]bool{}
			for _, write := range r.found[before:] {
				own[write.name] = own[write.name] || write.declares
			}
			r.found = append(r.found[:before], slices.DeleteFunc(slices.Clone(r.found[before:]), func(write foundWrite) bool {
				first, _, _ := strings.Cut(write.name, ".")
				return first != "" && own[first] // Such a name is no name of the file.
			})...)
		}
	}
	// options.setDefaults() changes the options when that method does.
	for call, places := range calls {
		if changing[call.name] {
			for _, at := range places {
				r.add(call.object+".*", projectWrite{at: at})
			}
		}
	}
}
