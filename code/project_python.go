// SPDX-License-Identifier: Apache-2.0

package code

import (
	"slices"
	"strings"
)

// notCalled are the words of Python that can stand before a bracket.
var notCalled = map[string]map[string]bool{
	"python": wordSet("and or not in is if elif else while for return yield await assert raise with except lambda del print from import as match case global nonlocal"),
	"typescript": wordSet("if while for switch catch return typeof instanceof in of void delete yield await new case do else throw function async " +
		"import extends"),
	"csharp": wordSet("if while for foreach switch catch return typeof sizeof nameof default checked unchecked lock using fixed when is as in await new case do else throw where and or not " +
		"yield stackalloc"),
}

// own is where a name goes that gets a value here, and the function it is in.
func (r *projectReader) own() (map[string]*projectName, *projectFunction) {
	if r.language == "python" {
		if last := r.blocks[len(r.blocks)-1]; last.class != nil && last.function == last.class.function {
			return last.class.names, nil
		}
	}
	function := r.around()
	return function.names, function
}

// assigned keeps what a name gets, which can be a field such as self.key.
func (r *projectReader) assigned(name string, what projectName) {
	names, function := r.own()
	first, rest, dotted := strings.Cut(name, ".")
	if dotted {
		if class := classAround(function); class != nil && first == ownObject[r.language] && !strings.Contains(rest, ".") {
			if what.holds != "" {
				what.in = function
			}
			give(class.names, rest, what)
		}
		return
	}
	if function != nil {
		if function.changed == nil {
			function.changed = map[string]int{}
		}
		function.changed[name]++
	}
	give(names, name, what)
}

// ownObject is the name of the object in its own methods.
var ownObject = map[string]string{"python": "self", "typescript": "this", "csharp": "this"}

// classAround is the class whose method this is, or the one around it.
func classAround(function *projectFunction) *projectClass {
	for ; function != nil; function = function.outer {
		if function.class != nil {
			return function.class
		}
	}
	return nil
}

// targetOf is the same for a value that is read next.
func (r *projectReader) targetOf(name, typed string) projectTarget {
	names, function := r.own()
	first, rest, dotted := strings.Cut(name, ".")
	if dotted {
		class := classAround(function)
		if class == nil || first != ownObject[r.language] || strings.Contains(rest, ".") {
			return projectTarget{}
		}
		return projectTarget{names: class.names, name: rest, typed: typed, class: class, in: function}
	}
	if function != nil {
		if function.changed == nil {
			function.changed = map[string]int{}
		}
		function.changed[name]++
	}
	return projectTarget{names: names, name: name, typed: typed, free: r.language == "python"}
}

func (r *projectReader) python(token sourceToken) (sourceToken, bool) {
	if r.starts && len(r.open) == 1 && token.kind != lineToken {
		r.starts, r.first = false, true
		r.lineOfPython(token)
	}
	first := r.first
	if token.kind != lineToken {
		r.first = false
	}
	switch token.kind {
	case lineToken, ';':
		if len(r.open) == 1 {
			r.starts, r.first, r.targets, r.loop = token.kind == lineToken, true, nil, false
		}
	case '@':
		if first && r.peek().kind == wordToken {
			look := r.sourceCursor
			whole, last, _ := look.dotted(look.next())
			r.decorators, r.decorated = append(r.decorators, last), append(r.decorated, whole)
			r.starts = false
		}
	case ':':
		if len(r.open) != 1 {
			break
		}
		if r.name != "" && r.nameEnd == r.previous.end && len(r.targets) == 1 && r.targets[0] == r.name {
			r.annotated()
			return r.previous, true
		}
		r.first = true // if a: b = c()
	case '.':
		return token, false
	case '=':
		if len(r.open) == 1 && r.assigns(token) && len(r.targets) != 0 {
			if len(r.targets) > 1 {
				for _, name := range r.targets {
					r.assigned(name, projectName{unclear: true})
				}
				r.targets = nil
				break
			}
			r.target = r.targetOf(r.targets[0], "")
			r.targets, r.first = nil, false
			if look := r.sourceCursor; look.acceptWord("None") && strings.IndexByte(";n\x00", look.peek().kind) >= 0 {
				r.target = projectTarget{} // It gets its value later.
			}
			if next := r.peek().kind; next != wordToken {
				r.target.give(projectName{unclear: true})
			}
			return token, true
		}
		if r.compound(token) { // bits += 1, and (bits := 2048)
			r.assigned(r.name, projectName{unclear: true})
		}
	case '(', '[', '{':
		if block, again := r.calledAgain(token); again {
			r.push(block)
			break
		}
		r.push(projectBracket{kind: token.kind, start: token.start, call: -1})
	case ')', ']', '}':
		if block, open := r.pop(token); open {
			r.afterCall(block)
			return token, false
		}
	case wordToken:
		return r.pythonWord(token, first)
	}
	r.chain = ""
	return token, false
}

// lineOfPython closes the blocks that end before a line, and opens the one that
// starts with it.
func (r *projectReader) lineOfPython(token sourceToken) {
	width := r.values.width(token.start)
	for len(r.blocks) > 1 && width < r.blocks[len(r.blocks)-1].indent {
		block := r.blocks[len(r.blocks)-1]
		r.blocks = r.blocks[:len(r.blocks)-1]
		if block.own {
			block.ends(token.start)
		}
	}
	last := &r.blocks[len(r.blocks)-1]
	switch {
	case r.pending != nil && width > last.indent:
		r.pending.indent = width
		r.blocks = append(r.blocks, *r.pending)
	case r.pending != nil:
		r.pending.ends(token.start)
	case width > last.indent:
		r.blocks = append(r.blocks, projectBlock{indent: width, function: last.function, class: last.class})
	}
	r.pending = nil
}

func (block *projectBlock) ends(at int) {
	if block.function != nil && (block.class == nil || block.function != block.class.function) {
		block.function.to = at
	} else if block.class != nil {
		block.class.to = at
	}
}

// annotated reads the type in signer: Signer = make().
func (r *projectReader) annotated() {
	name := r.name
	typed := ""
	for depth := 0; ; {
		next := r.peek()
		if next.kind == 0 || depth == 0 && (next.kind == lineToken || next.kind == ';' || next.kind == '=') {
			break
		}
		r.next()
		switch next.kind {
		case '(', '[', '{':
			depth++
			typed = "\x00"
		case ')', ']', '}':
			depth--
		case wordToken:
			if whole, _, _ := r.dotted(next); typed == "" {
				typed = whole
			} else {
				typed = "\x00" // Signer | None
			}
		case stringToken:
			if text, plain := r.literal(next); plain && typed == "" {
				typed = text
			}
		}
	}
	what := projectName{typed: typed}
	if typed == "\x00" || typed == "" {
		what = projectName{unclear: true}
	}
	r.assigned(name, what)
	if r.accept('=') {
		r.target = projectTarget{}
	}
	r.targets = nil
}

func (r *projectReader) pythonWord(token sourceToken, first bool) (sourceToken, bool) {
	word := r.word(token)
	attribute := r.previous.kind == '.' && r.previous.end-r.previous.start == 1
	last := r.last
	r.last = word
	if !attribute {
		if first {
			switch word {
			case "import", "from":
				r.pythonImports(word)
				r.first = false
				return sourceToken{kind: ';', start: token.start, end: token.end}, false
			case "async":
				r.first = true
				return token, false
			case "def":
				r.pythonFunction(token)
				return token, false
			case "class":
				r.pythonClass(token)
				return token, false
			case "global", "nonlocal":
				names, _ := r.own()
				for r.peek().kind == wordToken {
					name := r.word(r.next())
					if names[name] == nil {
						names[name] = &projectName{unclear: true}
					}
					r.accept(',')
				}
				return token, false
			}
			r.decorators, r.decorated = nil, nil
		}
		switch word {
		case "for":
			r.loop = true
			return token, false
		case "in":
			r.loop = false
			return token, false
		case "lambda", "None", "True", "False", "if", "else", "elif", "not", "and", "or", "is", "try", "finally", "pass", "del", "with", "while", "return", "yield", "raise", "assert", "except":
			if word == "try" || word == "finally" || word == "else" {
				r.name = ""
			} else if _, function := r.own(); word == "lambda" && function != nil && function != r.file.top && r.previous.kind == '=' && r.target.class == nil {
				r.target.give(projectName{unclear: true}) // make = lambda bits: ... is another one than that of the file.
			}
			return token, false
		}
		if last == "return" {
			r.target = r.returned()
		}
		if word == "await" {
			return token, true
		}
	}
	name, _, _ := r.dotted(token)
	end := r.pos
	if r.peeked {
		end = r.ahead.start
		for end > token.start && r.blank(end-1, true) {
			end--
		}
	}
	whole := sourceToken{kind: wordToken, start: token.start, end: end}
	next := r.peek()
	target := r.target
	if attribute {
		if r.chain == "" || r.before.kind != ')' {
			r.chain = ""
			if next.kind == '(' && r.before.kind != stringToken { // ", ".join(names)
				r.unnamedCall(name, token)
			}
			return whole, false
		}
		name, target = r.chain+"."+name, r.chainTarget
		r.chain = ""
	}
	if next.kind == '(' && !notCalled["python"][word] {
		block := r.call(name, whole, target, false)
		r.next()
		r.push(block)
		return next, false
	}
	switch {
	case attribute:
		target.give(projectName{unclear: true})
	case last == "as", r.loop:
		r.assigned(name, projectName{unclear: true})
	case target.names != nil:
		if r.valueEnds() {
			target.give(projectName{holds: name})
		} else {
			target.give(projectName{unclear: true})
		}
	case len(r.open) == 1 && (first || r.previous.kind == ',' && len(r.targets) != 0 || r.previous.kind == '='):
		if next.kind == '=' || next.kind == ',' || next.kind == ':' || strings.IndexByte("+-*/|&%^", next.kind) >= 0 && r.follows(next, '=') {
			r.targets = append(r.targets, name)
		}
	}
	r.name, r.nameEnd = name, whole.end
	return whole, false
}

// unnamed is the owner of a function that is called on something without a
// name, as in keys[0].make(1024) and (first or second).make(1024).
const unnamed = "*"

// unnamedCall opens the bracket of a call on such a thing.
func (r *projectReader) unnamedCall(name string, token sourceToken) {
	block := r.call(unnamed+"."+name, token, projectTarget{}, false)
	open := r.next()
	r.push(block)
	r.previous = open
}

// calledAgain gives the bracket of a call of what a call gives: get()(1024).
func (r *projectReader) calledAgain(token sourceToken) (projectBracket, bool) {
	if token.kind != '(' || r.previous.kind != ')' || r.chain == "" || len(r.chain) > longestCallee {
		return projectBracket{}, false
	}
	block := projectBracket{kind: '(', start: token.start, callee: r.chain, call: len(r.file.calls), target: r.chainTarget}
	r.file.calls = append(r.file.calls, projectCall{callee: r.chain, function: r.around(), class: r.classHere(), start: token.start, open: token.end})
	r.chain = ""
	return block, true
}

// pythonImports reads "import a.b as c" and "from ..a import b as c, d".
func (r *projectReader) pythonImports(word string) {
	names, _ := r.own()
	if word == "import" {
		for r.peek().kind == wordToken {
			path, _, _ := r.dotted(r.next())
			local := path
			if r.acceptWord("as") && r.peek().kind == wordToken {
				local = r.word(r.next())
			}
			give(names, local, projectName{path: path, name: "*"})
			if !r.accept(',') {
				break
			}
		}
		return
	}
	path := ""
	for r.accept('.') {
		path += "."
	}
	if next := r.peek(); next.kind == wordToken && r.word(next) != "import" {
		whole, _, _ := r.dotted(r.next())
		path += whole
	}
	if !r.acceptWord("import") {
		return
	}
	if r.accept('*') {
		r.file.wild = append(r.file.wild, path)
		return
	}
	brackets := r.accept('(')
	for r.peek().kind == wordToken {
		name := r.word(r.next())
		local := name
		if r.acceptWord("as") && r.peek().kind == wordToken {
			local = r.word(r.next())
		}
		give(names, local, projectName{path: path, name: name})
		if !r.accept(',') {
			break
		}
	}
	if brackets {
		r.accept(')')
	}
}

// pythonFunction reads def name(a, b=2) -> Type: up to its colon.
func (r *projectReader) pythonFunction(token sourceToken) {
	decorators, decorated := r.decorators, r.decorated
	r.decorators, r.decorated = nil, nil
	if r.peek().kind != wordToken {
		return
	}
	name := r.word(r.next())
	block := r.blocks[len(r.blocks)-1]
	class := block.class
	if class != nil && block.function != class.function {
		class = nil // A function in a method.
	}
	function := r.newFunction(name, class, token.start)
	for i, one := range decorators {
		if !itsOwnDecorators[one] {
			function.decorators = append(function.decorators, decorated[i])
		}
	}
	function.property = slices.ContainsFunc(decorators, func(one string) bool { return one == "property" || one == "cached_property" })
	if r.accept('(') {
		list, _ := r.parameterList(&r.sourceCursor)
		if class != nil && !slices.Contains(decorators, "staticmethod") && len(list) != 0 {
			list, function.bound = list[1:], !slices.Contains(decorators, "classmethod")
		}
		function.takes(list)
	}
	for depth := 0; ; {
		next := r.peek()
		if next.kind == 0 || next.kind == lineToken && depth == 0 {
			return
		}
		r.next()
		if next.kind == ':' && depth == 0 {
			break
		}
		switch next.kind {
		case '(', '[', '{':
			depth++
			function.gives = ""
		case ')', ']', '}':
			depth--
		case wordToken:
			if depth == 0 {
				function.gives, _, _ = r.dotted(next)
			}
		case stringToken:
			if text, plain := r.literal(next); plain && depth == 0 {
				function.gives = text
			}
		case '|':
			function.gives = ""
		}
	}
	function.body = r.pos
	if r.peeked {
		function.body = r.ahead.start
	}
	function.builds = class != nil && name == "__init__"
	switch {
	case slices.Contains(decorators, "overload") || slices.Contains(decorators, "setter") || slices.Contains(decorators, "deleter"):
	case class != nil:
		class.methods[name] = append(class.methods[name], function)
	default:
		names, _ := r.own()
		give(names, name, projectName{function: function})
	}
	r.pending = &projectBlock{function: function, class: class, own: true}
	r.first = true
}

// plainDecorators leave the arguments of a function as they are, when they come
// from a library. Others, such as route, let a framework call the function.
var plainDecorators = wordSet("cached_property cache lru_cache cached wraps contextmanager asynccontextmanager singledispatch " +
	"deprecated typechecked beartype no_type_check njit jit login_required permission_required require_http_methods csrf_exempt csrf_protect never_cache " +
	"skip skipif xfail usefixtures mark atomic retry computed_field override final overload")

// itsOwnDecorators are those of Python itself.
var itsOwnDecorators = wordSet("staticmethod classmethod property abstractmethod setter getter deleter")

// makingWords are the decorators that write the function that makes an object.
var makingWords = wordSet("dataclass define frozen attrs s")

// pythonClass reads class Name(Base): up to its colon.
func (r *projectReader) pythonClass(token sourceToken) {
	made := slices.ContainsFunc(r.decorators, func(one string) bool { return makingWords[one] })
	r.decorators, r.decorated = nil, nil
	if r.peek().kind != wordToken {
		return
	}
	name := r.word(r.next())
	block := r.blocks[len(r.blocks)-1]
	class := r.newClass(name, token.start)
	if block.class != nil && block.function == block.class.function {
		class.outer = block.class
	}
	if made {
		class.names["__init__"] = &projectName{unclear: true}
	}
	if r.accept('(') {
		for depth := 1; depth > 0; {
			next := r.next()
			switch next.kind {
			case 0:
				return
			case '(', '[', '{':
				depth++
			case ')', ']', '}':
				depth--
			case wordToken:
				base, _, _ := r.dotted(next)
				if r.peek().kind == '(' {
					base = unnamed // class App(with_metaclass(Meta, Keys)):
				}
				if depth == 1 && r.peek().kind != '=' && len(class.bases) < projectBases {
					class.bases = append(class.bases, base)
				}
			}
		}
	}
	if !r.accept(':') {
		return
	}
	names, _ := r.own()
	give(names, name, projectName{class: class})
	r.pending = &projectBlock{function: class.function, class: class, own: true}
	r.first = true
}
