// SPDX-License-Identifier: Apache-2.0

package code

import (
	"strings"
)

// The part of the reader for JavaScript and TypeScript.

var memberModifiers = wordSet("public private protected static readonly override abstract async get set accessor declare")

// defaultName is what a module gives when no name is asked for. No other name
// can be the same word.
const defaultName = "default"

// callingDecorators let a framework call a function with values of its own.
var callingDecorators = wordSet("Get Post Put Patch Delete All Head Options Sse MessagePattern EventPattern GrpcMethod GrpcStreamMethod SubscribeMessage OnEvent Process OnQueueEvent OnWorkerEvent " +
	"Query Mutation Subscription ResolveField FieldResolver HostListener Command SubCommand Option EventHandler On")

func (r *projectReader) script(token sourceToken) (sourceToken, bool) {
	top := r.top()
	if n := len(top.inline); n != 0 && token.kind == wordToken && r.newLine(token) && endsValue(r.previous.kind) && !continues[r.word(token)] {
		r.ended(token.start) // const f = (x) => g(x), without a ; at its end.
	}
	switch token.kind {
	case ';':
		r.ended(token.start)
		r.pendingFunction, r.declares, r.exporting = nil, false, false
	case ',':
		r.ended(token.start)
	case '.':
		return token, false
	case '@':
		if r.peek().kind == wordToken { // A decorator is no call of what it stands before.
			if whole, _, _ := r.dotted(r.next()); top.direct {
				r.decorated = append(r.decorated, whole)
			}
			if next := r.peek(); next.kind == '(' {
				r.next()
				r.push(projectBracket{kind: '(', start: next.start, call: -1, marks: true})
				return next, false
			}
			return sourceToken{kind: ';', start: token.start, end: token.end}, false
		}
	case ':':
		if top.direct {
			r.decorated = nil // They are those of a field.
		}
		if r.nameEnd == r.previous.end && r.previous.kind == wordToken || r.previous.kind == '?' && r.nameEnd == r.previous.start {
			switch {
			case top.object:
				r.target = projectTarget{}
				if r.previous.kind == wordToken && !strings.Contains(r.name, ".") {
					r.target = projectTarget{names: top.class.names, name: r.name}
				}
				return token, r.scriptValue()
			case top.direct || r.declares && r.before.kind != '?': // const pick = first ? make : null
				return r.typedName(token)
			}
		}
	case '=':
		if r.follows(token, '>') {
			r.next()
			r.arrow(token)
			return token, true
		}
		if top.pattern {
			if r.nameEnd == r.previous.end && r.name != "" && r.assigns(token) {
				top.changes = append(top.changes, r.name)
			}
			break
		}
		if r.assigns(token) && r.nameEnd == r.previous.end && r.previous.kind == wordToken {
			r.target = r.scriptTarget(r.name, "")
			return token, r.scriptValue()
		}
		if r.compound(token) {
			r.assigned(r.name, projectName{unclear: true})
		}
	case '(':
		block, again := r.calledAgain(token)
		if !again {
			block = projectBracket{kind: '(', start: token.start, call: -1, heads: true, named: r.target, pattern: true}
		}
		r.push(block)
	case '[':
		r.push(projectBracket{kind: '[', start: token.start, call: -1, pattern: r.inPattern()})
	case '{':
		r.scriptBrace(token)
	case ')', ']', '}':
		block, open := r.pop(token)
		if !open {
			break
		}
		if block.marks {
			token.kind = ';'
			break
		}
		if token.kind == ')' {
			if r.scriptHead(block, token) {
				return token, false
			}
			for _, name := range block.changes {
				r.assigned(name, projectName{unclear: true}) // while ((match = next()))
			}
			r.afterCall(block)
			return token, false
		}
		r.closes(block, token)
		if outer := r.top(); block.pattern && outer.pattern {
			outer.changes = append(outer.changes, block.changes...)
		}
		if token.kind == '}' && !block.object {
			token.kind = ';'
		}
	case wordToken:
		return r.scriptWord(token)
	}
	r.chain = ""
	return token, false
}

// inPattern says if a bracket that opens here can be a part of the parameters
// of a function, as in ({ bits = 2048 }) => ...
func (r *projectReader) inPattern() bool {
	return r.top().pattern && strings.IndexByte("(,:[{.", r.previous.kind) >= 0
}

// These words go on with the value of the line before.
var continues = wordSet("instanceof in of as satisfies")

// endsValue says if a value can end with this token.
func endsValue(kind byte) bool {
	return kind == wordToken || kind == stringToken || kind == ')' || kind == ']' || kind == '}' || kind == ';'
}

// scriptValue says if a value comes that a name can stand for. Any other one
// makes the name unclear.
func (r *projectReader) scriptValue() bool {
	switch next := r.peek(); next.kind {
	case wordToken, '(', '{':
		return true
	default:
		r.target.give(projectName{unclear: true})
	}
	return false
}

// closes ends the function or the class of a { } that was open.
func (r *projectReader) closes(block projectBracket, token sourceToken) {
	if token.kind != '}' {
		return
	}
	if block.function != nil && block.head == "\x00function" {
		block.function.to = token.end
	}
	if block.class != nil && block.direct {
		block.class.to = token.end
	}
}

// skipBracket moves past the ) of the bracket that was opened last.
func (r *projectReader) skipBracket() {
	for depth := 1; depth > 0; {
		switch r.next().kind {
		case 0:
			return
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		}
	}
}

// scriptTarget gives where the value after name = goes.
func (r *projectReader) scriptTarget(name, typed string) projectTarget {
	if rest, module := strings.CutPrefix(name, "module.exports"); module && (rest == "" || rest[0] == '.') || strings.HasPrefix(name, "exports.") {
		outside := strings.TrimPrefix(strings.TrimPrefix(name, "module."), "exports")
		outside = strings.TrimPrefix(outside, ".")
		if strings.Contains(outside, ".") {
			return projectTarget{}
		}
		local := "exports " + outside
		if outside == "" {
			outside, local = defaultName, defaultName
		}
		r.file.exports[outside] = local
		return projectTarget{names: r.file.top.names, name: local}
	}
	top := r.top()
	if top.direct && !strings.Contains(name, ".") {
		return projectTarget{names: top.class.names, name: name, typed: typed}
	}
	if r.declares {
		r.exports(name)
	}
	return r.targetOf(name, typed)
}

// exports notes a name that others can use.
func (r *projectReader) exports(name string) {
	if r.exporting && len(r.open) == 1 {
		r.file.exports[name] = name
	}
}

// typedName reads the type after a name, as in const signer: Signer = make().
func (r *projectReader) typedName(token sourceToken) (sourceToken, bool) {
	name := r.name
	typed := r.scriptType()
	if typed == "any" || typed == "unknown" || typed == "object" {
		typed = "" // Its value says more.
	}
	what := projectName{typed: typed, unclear: typed == ""}
	next := r.peek()
	if look := r.sourceCursor; next.kind == '=' && r.assigns(next) {
		if look.next(); look.accept('{') {
			what.object = look.pos // const strong: Options = { bits: 4096 }
		}
	}
	if next.kind == '=' && r.assigns(next) {
		if typed != "" {
			r.scriptTarget(name, typed) // It counts as changed, too.
			r.scriptTarget(name, "").give(what)
			r.next()
			r.target = projectTarget{}
			if r.peek().kind == '(' || r.peek().kind == wordToken && r.isFunction() {
				r.target = projectTarget{name: name, typed: typed, names: map[string]*projectName{}}
			}
			return next, true
		}
		r.next()
		r.target = r.scriptTarget(name, "")
		return next, r.scriptValue()
	}
	r.scriptTarget(name, "").give(what)
	return token, false
}

// isFunction says if async or function comes.
func (r *projectReader) isFunction() bool {
	word := r.word(r.peek())
	return word == "async" || word == "function"
}

// scriptType moves past a type and gives its name, when it is one plain name.
func (r *projectReader) scriptType() string {
	typed, parts, depth := "", 0, 0
	promised := false // Inside Promise<Signer>, which await opens.
	value := true     // A type can start here, so a { belongs to it.
	for {
		next := r.peek()
		switch next.kind {
		case 0, ';':
			return ""
		case ',', ')', ']', '}':
			if depth == 0 {
				return onlyIf(parts == 1, typed)
			}
		case '=':
			if depth == 0 && !r.follows(next, '>') {
				return onlyIf(parts == 1, typed)
			}
			if depth == 0 && r.previous.kind != ')' {
				return onlyIf(parts == 1, typed)
			}
		case '{':
			if depth == 0 && !value {
				return onlyIf(parts == 1, typed)
			}
		case wordToken:
			if depth == 0 && !value && r.newLine(next) {
				return onlyIf(parts == 1, typed)
			}
		}
		r.next()
		value = false
		switch next.kind {
		case '(', '[', '{', '<':
			depth++
			parts += 2
			value = true
		case ')', ']', '}':
			depth--
		case '>':
			if r.text[max(0, next.start-1)] == '=' {
				value = true
			} else if depth == 0 && promised {
				promised = false
			} else {
				depth = max(0, depth-1)
			}
		case '|', '&', '=', ':', ',', '?':
			parts += 2
			value = true
		case wordToken:
			name, _, _ := r.dotted(next)
			if depth == 0 && name == "Promise" && !promised && r.accept('<') {
				promised, value = true, true
				continue
			}
			if depth == 0 {
				typed = name
				parts++
			}
			value = name == "readonly" || name == "keyof" || name == "typeof" || name == "is" || name == "asserts"
		case stringToken:
			parts += 2
		}
		r.previous = next
	}
}

func onlyIf(condition bool, text string) string {
	if condition {
		return text
	}
	return ""
}

// arrow starts the function of a => after its parameters.
func (r *projectReader) arrow(token sourceToken) {
	function := r.pendingFunction
	r.pendingFunction = nil
	if function == nil {
		if r.previous.kind != wordToken { // The type of a function.
			return
		}
		target := r.target
		function = r.newFunction("", nil, r.previous.start)
		function.takes([]projectParameter{{name: r.word(r.previous)}})
		r.names(function, target)
	}
	if next := r.peek(); next.kind == '{' {
		function.body = next.end
		r.pendingFunction = function
	} else {
		function.body = next.start
		top := r.top()
		top.inline = append(top.inline, function)
		r.target = r.returned()
		return
	}
	r.target = projectTarget{}
}

// names gives a function the name that it is assigned to.
func (r *projectReader) names(function *projectFunction, target projectTarget) {
	if target.names == nil {
		return
	}
	function.name = target.name
	if class := r.top().class; class != nil && r.top().direct {
		function.class = class
		class.methods[target.name] = append(class.methods[target.name], function)
		return
	}
	if target.typed == "" {
		give(target.names, target.name, projectName{function: function})
		return
	}
	names, _ := r.own() // const make: Maker = (bits) => ...
	names[target.name] = &projectName{function: function}
}

// scriptHead looks at what follows a ), and says if it was the end of the
// parameters of a function.
func (r *projectReader) scriptHead(block projectBracket, token sourceToken) bool {
	if !block.heads {
		return false
	}
	next := r.peek()
	arrow := next.kind == '=' && r.follows(next, '>')
	body := next.kind == '{' && block.method
	gives := ""
	if next.kind == ':' && !arrow && !body {
		look := *r
		look.next()
		look.previous = next
		gives = look.scriptType()
		after := look.peek()
		arrow = after.kind == '=' && look.follows(after, '>')
		body = after.kind == '{' && block.method
		if !arrow && !body {
			return block.method // It has no body.
		}
		r.sourceCursor = look.sourceCursor
	}
	if !arrow && !body {
		return block.method
	}
	if block.call >= 0 {
		r.file.calls[block.call].callee = ""
	}
	var class *projectClass
	if top := r.top(); block.method && top.direct {
		class = top.class
	}
	function := r.newFunction(block.head, class, block.start)
	function.gives = gives
	look := r.sourceCursor
	look.pos, look.peeked, look.depth = block.start+1, false, 1
	list, _ := r.parameterList(&look)
	function.takes(list)
	switch {
	case class != nil:
		function.builds = block.head == "constructor"
		class.methods[block.head] = append(class.methods[block.head], function)
		function.decorators, r.decorated = r.decorated, nil
		for _, one := range list {
			if one.field {
				give(class.names, one.name, projectName{typed: one.typed, unclear: one.typed == ""})
			}
		}
	case block.named.names != nil:
		r.names(function, block.named)
	case block.head != "" && block.method:
		names, _ := r.own()
		give(names, block.head, projectName{function: function})
	}
	r.pendingFunction = function
	if body {
		function.body = r.peek().end
	}
	return true
}

func (r *projectReader) scriptBrace(token sourceToken) {
	top := r.top()
	block := projectBracket{kind: '{', start: token.start, call: -1}
	switch {
	case r.pendingClass != nil:
		block.class, block.direct = r.pendingClass, true
		r.pendingClass = nil
	case r.pendingFunction != nil:
		block.function, block.head = r.pendingFunction, "\x00function"
		r.pendingFunction = nil
	case r.target.names != nil && r.target.typed == "":
		class := r.newClass("", token.start)
		block.class, block.direct, block.object = class, true, true
		r.target.give(projectName{class: class, object: token.end})
	case r.previous.kind == '=' || r.previous.kind == '(' || r.previous.kind == ',' || r.previous.kind == '[' || r.previous.kind == '?' ||
		r.last == "return" || r.previous.kind == ':' && !r.isCase() || top.object:
		block.kind, block.pattern = '[', r.inPattern()
	}
	r.exporting = false
	r.push(block)
	if block.kind == '{' {
		r.top().declares = false
	}
}

// isCase says if the : before this place ends a case or a label.
func (r *projectReader) isCase() bool {
	return len(r.open) != 0 && r.top().kind == '{' && !r.top().object
}

func (r *projectReader) scriptWord(token sourceToken) (sourceToken, bool) {
	word, last, top := r.word(token), r.last, r.top()
	spread := r.previous.kind == '.' && r.previous.end >= 3 && string(r.text[r.previous.end-3:r.previous.end]) == "..."
	attribute := r.previous.kind == '.' && !spread
	next := r.peek()
	r.last = word
	if !attribute && (next.kind != ':' || !top.object) {
		switch word {
		case "import":
			if len(r.open) == 1 && next.kind != '(' && next.kind != '.' {
				r.scriptImports()
				r.last = ""
				return sourceToken{kind: ';', start: token.start, end: token.end}, false
			}
		case "export":
			if len(r.open) == 1 && r.scriptExports() {
				r.last = ""
				return sourceToken{kind: ';', start: token.start, end: token.end}, true
			}
			return token, true
		case "const", "let", "var":
			r.declares = true
			if next.kind == '{' {
				r.scriptPattern()
				return token, false
			}
			return token, false
		case "new", "async", "await":
			if !(top.direct && next.kind == '(') {
				if last == "return" {
					r.target = r.returned()
				}
				return token, true
			}
		case "class":
			if next.kind == wordToken || next.kind == '{' {
				r.scriptClass(token)
				return token, false
			}
		case "interface":
			if next.kind == wordToken && r.newStatement(token, last) {
				r.scriptClass(token)
				if r.pendingClass != nil {
					r.pendingClass.shape = true
				}
				return token, false
			}
		case "type", "enum", "namespace":
			if next.kind == wordToken && word == "type" && r.newStatement(token, last) {
				r.next()
				if r.accept('<') {
					for depth := 1; depth > 0; {
						switch r.next().kind {
						case 0:
							return token, false
						case '<':
							depth++
						case '>':
							depth--
						}
					}
				}
				if r.accept('=') {
					r.previous = sourceToken{kind: '='}
					r.scriptType()
				}
				return sourceToken{kind: ';', start: token.start, end: token.end}, false
			}
		case "function":
			return r.scriptFunction(token)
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
	next = r.peek()
	if last == "return" && !attribute {
		r.target = r.returned()
	}
	target := r.target
	if attribute {
		if r.chain == "" || r.before.kind != ')' {
			r.chain = ""
			if next.kind == '(' && r.before.kind != stringToken {
				r.unnamedCall(name, whole)
			}
			r.name, r.nameEnd = "\x00.", 0
			return whole, false
		}
		name, target = r.chain+"."+name, r.chainTarget
		r.chain = ""
	} else if module, path := r.required(word, next); module != "" {
		name, next = module, r.peek()
		whole.end = path
		if next.kind == '.' {
			r.next()
			if r.peek().kind != wordToken {
				return whole, false
			}
			rest, _, _ := r.dotted(r.next())
			name, next = name+"."+rest, r.peek()
		}
	} else if (name == "require" || name == "import") && next.kind == '(' {
		target.give(projectName{unclear: true})
	}
	if spread && top.object && top.class != nil {
		if top.class.spread = append(top.class.spread, name); next.kind != ',' && next.kind != '}' {
			top.class.spread[len(top.class.spread)-1] = ""
		}
	}
	generic := false
	if next.kind == '<' && r.typeArguments() {
		next, generic = r.peek(), true
	}
	starts := r.previous.kind == '{' || r.previous.kind == '}' || r.previous.kind == ';' || r.previous.kind == ',' || r.previous.kind == '*' || r.previous.kind == '['
	method := top.direct && !attribute && name == word && (starts || memberModifiers[last] || r.newLine(token))
	if next.kind == '(' && (method || generic || !notCalled["typescript"][word] || name != word) {
		block := projectBracket{kind: '(', start: next.start, call: -1}
		if !method {
			block = r.call(name, whole, target, last == "new")
		}
		block.head, block.method, block.heads, block.pattern = name, method, method, method
		r.next()
		r.push(block)
		return next, false
	}
	switch {
	case attribute:
		target.give(projectName{unclear: true})
	case target.names != nil && name != "async" && !(next.kind == '=' && r.follows(next, '>')):
		if r.valueEnds() {
			target.give(projectName{holds: name})
		} else {
			target.give(projectName{unclear: true})
		}
	case target.names != nil:
		r.name, r.nameEnd = name, whole.end
		return whole, true // name => ...
	case top.object && (next.kind == ',' || next.kind == '}') && name == word && (r.previous.kind == '{' || r.previous.kind == ','):
		give(top.class.names, name, projectName{holds: name}) // { make }
	case last == "of" || last == "in":
	case r.declares && (last == "const" || last == "let" || last == "var" || r.previous.kind == ',') && next.kind != '=' && next.kind != ':':
		r.assigned(name, projectName{unclear: true}) // for (const key of keys)
	}
	r.name, r.nameEnd = name, whole.end
	return whole, false
}

// newStatement says if a word can start a statement.
func (r *projectReader) newStatement(token sourceToken, last string) bool {
	return r.previous.kind == ';' || r.previous.kind == '{' || r.previous.kind == '}' || last == "export" || last == "declare" || last == defaultName || r.newLine(token)
}

// typeArguments moves past the <Type> of a call.
func (r *projectReader) typeArguments() bool {
	look := r.sourceCursor
	look.limited, look.left = true, 1<<8
	depth := 0
	for {
		token := look.next()
		switch token.kind {
		case '<':
			depth++
		case '>':
			if look.text[max(0, token.start-1)] == '=' {
				return false
			}
			if depth--; depth == 0 {
				if look.peek().kind != '(' {
					return false
				}
				look.limited, look.left = false, 0
				r.sourceCursor = look
				return true
			}
		case wordToken, ',', '.', '[', ']', '|', '&', '?', stringToken, '{', '}', ':':
		default:
			return false
		}
	}
}

// required reads require('./keys') and import('./keys'). It gives a name for
// the module, and where the call ends.
func (r *projectReader) required(word string, next sourceToken) (string, int) {
	if word != "require" && word != "import" || next.kind != '(' {
		return "", 0
	}
	look := r.sourceCursor
	look.next()
	path, plain := look.literal(look.next())
	if !plain || look.peek().kind != ')' {
		return "", 0
	}
	end := look.next().end
	r.sourceCursor = look
	name := r.made()
	r.file.top.names[name] = &projectName{path: path, name: "*"}
	return name, end
}

// scriptFunction reads function name( up to the bracket.
func (r *projectReader) scriptFunction(token sourceToken) (sourceToken, bool) {
	r.accept('*')
	name, named := "", r.target
	if r.peek().kind == wordToken {
		name = r.word(r.next())
		if named.names == nil {
			r.exports(name)
			if r.exporting && r.last == defaultName {
				name = defaultName
			}
		}
	}
	if r.peek().kind == '<' {
		r.typeArguments()
	}
	next := r.peek()
	if next.kind != '(' {
		return token, false
	}
	r.next()
	r.push(projectBracket{kind: '(', start: next.start, call: -1, head: name, heads: true, method: true, named: named, pattern: true})
	r.top().direct = false
	r.exporting = false
	return next, false
}

// scriptClass reads class Name extends Base implements Shape up to its {.
func (r *projectReader) scriptClass(token sourceToken) {
	name, target := "", r.target
	if next := r.peek(); next.kind == wordToken && r.word(next) != "extends" && r.word(next) != "implements" {
		name = r.word(r.next())
	}
	class := r.newClass(name, token.start)
	depth, names := 0, false
	for {
		next := r.peek()
		if next.kind == 0 || next.kind == ';' {
			return
		}
		if next.kind == '{' && depth == 0 {
			break
		}
		r.next()
		switch next.kind {
		case '<', '(', '{', '[':
			depth++
		case '>', ')', '}', ']':
			depth--
		case wordToken:
			if word := r.word(next); word == "extends" || word == "implements" {
				names = depth == 0
				continue
			}
			base, _, _ := r.dotted(next)
			if r.peek().kind == '(' {
				base = unnamed // class App extends Logged(Keys)
			}
			if depth == 0 && names && len(class.bases) < projectBases {
				class.bases = append(class.bases, base)
			}
		}
	}
	r.pendingClass = class
	if target.names != nil {
		target.give(projectName{class: class})
	}
	if name != "" && target.names == nil {
		names, _ := r.own()
		give(names, name, projectName{class: class})
		r.exports(name)
	}
	r.exporting = false
}

// scriptPattern reads { make, hash: digest } = keys after const.
func (r *projectReader) scriptPattern() {
	look := r.sourceCursor
	look.limited, look.left = true, parameterBytes
	start := look.next().start
	var list []projectParameter
	for !look.accept('}') {
		one, ending := r.part(&look)
		if ending == 0 {
			return
		}
		if one.name != "" {
			list = append(list, one)
		}
		if ending == '}' {
			break
		}
	}
	names, function := r.own()
	from := ""
	path := ""
	end := look.pos
	if after := look; after.accept('=') {
		after.acceptWord("await")
		if token := after.next(); token.kind == wordToken {
			whole, _, _ := after.dotted(token)
			switch {
			case whole == "new" || whole == "function" || whole == "async" || whole == "class": // const { make } = new Keys()
			case (whole == "require" || whole == "import") && after.accept('('):
				if text, plain := after.literal(after.next()); plain && after.accept(')') {
					from, path = "", text
				}
			case after.peek().kind == ';' || after.peek().kind == wordToken || after.peek().kind == 0 || after.peek().kind == '}':
				from = whole
			case after.accept('('): // const { make } = useKeys()
				for depth := 1; depth > 0; {
					switch after.next().kind {
					case 0:
						depth = -1
					case '(', '[', '{':
						depth++
					case ')', ']', '}':
						depth--
					}
				}
				if next := after.peek().kind; next == ';' || next == wordToken || next == 0 || next == '}' {
					from = whole + "()"
				}
			}
		}
	}
	look.limited, look.left = false, 0
	r.sourceCursor = look
	if function != nil && from != "" {
		for i := range function.parameters {
			if one := &function.parameters[i]; one.name == from && one.parts == nil {
				one.taken = append(one.taken, list...)
				function.patterns = append(function.patterns, [2]int{start, end})
			}
		}
	}
	for _, one := range list {
		what := projectName{unclear: true}
		switch {
		case one.rest:
		case path != "":
			what = projectName{path: path, name: one.outside}
		case from != "":
			what = projectName{holds: from + "." + one.outside}
		}
		give(names, one.name, what)
		r.exports(one.name)
	}
	r.name, r.nameEnd = "", -1
}

// scriptNames reads { a, b as c, type D }.
func (r *projectReader) scriptNames(each func(outside, local string)) {
	for r.peek().kind == wordToken || r.peek().kind == stringToken {
		outside := strings.Trim(r.word(r.next()), `"'`)
		if next := r.peek(); outside == "type" && next.kind == wordToken && r.word(next) != "as" {
			outside = r.word(r.next())
		}
		local := outside
		if r.acceptWord("as") {
			if next := r.peek(); next.kind == wordToken || next.kind == stringToken {
				local = strings.Trim(r.word(r.next()), `"'`)
			}
		}
		each(outside, local)
		if !r.accept(',') {
			break
		}
	}
	r.accept('}')
}

// scriptImports reads import a, { b as c } from './d', and all other forms.
func (r *projectReader) scriptImports() {
	names := r.file.top.names
	type one struct{ outside, local string }
	var list []one
	if next := r.peek(); next.kind == wordToken && r.word(next) == "type" {
		if look := r.sourceCursor; true {
			look.next()
			if after := look.peek(); after.kind == '{' || after.kind == '*' || after.kind == wordToken && look.word(after) != "from" {
				r.sourceCursor = look
			}
		}
	}
	for {
		next := r.peek()
		switch next.kind {
		case wordToken:
			if word := r.word(r.next()); word != "from" {
				list = append(list, one{defaultName, word})
				continue
			}
			if path, plain := r.literal(r.peek()); plain {
				r.next()
				for _, item := range list {
					give(names, item.local, projectName{path: path, name: item.outside})
				}
			}
			return
		case '*':
			r.next()
			if r.acceptWord("as") && r.peek().kind == wordToken {
				list = append(list, one{"*", r.word(r.next())})
			}
		case '{':
			r.next()
			r.scriptNames(func(outside, local string) { list = append(list, one{outside, local}) })
		case ',':
			r.next()
		case '=': // import keys = require('./keys')
			r.next()
			if token := r.next(); len(list) == 1 && token.kind == wordToken {
				if module, _ := r.required(r.word(token), r.peek()); module != "" {
					give(names, list[0].local, projectName{path: names[module].path, name: "*"})
				}
			}
			return
		default:
			return
		}
	}
}

// scriptExports reads what follows export, when it is a list or a default. It
// says if the statement ends or a value follows.
func (r *projectReader) scriptExports() bool {
	r.exporting = true
	next := r.peek()
	switch {
	case next.kind == '*':
		r.next()
		outside := ""
		if r.acceptWord("as") && r.peek().kind == wordToken {
			outside = r.word(r.next())
		}
		if !r.acceptWord("from") {
			return false
		}
		path, plain := r.literal(r.next())
		if !plain {
			return true
		}
		if outside == "" {
			r.file.wild = append(r.file.wild, path)
			return true
		}
		local := r.made()
		r.file.top.names[local] = &projectName{path: path, name: "*"}
		r.file.exports[outside] = local
		return true
	case next.kind == '{':
		r.next()
		type one struct{ inside, outside string }
		var list []one
		r.scriptNames(func(inside, outside string) { list = append(list, one{inside, outside}) })
		path := ""
		if r.acceptWord("from") {
			path, _ = r.literal(r.next())
		}
		for _, item := range list {
			local := item.inside
			if path != "" {
				local = r.made()
				r.file.top.names[local] = &projectName{path: path, name: item.inside}
			}
			r.file.exports[item.outside] = local
		}
		r.exporting = false
		return true
	case next.kind == wordToken && r.word(next) == defaultName:
		r.next()
		r.file.exports[defaultName] = defaultName
		r.target = projectTarget{names: r.file.top.names, name: defaultName}
		r.exporting = false
		if after := r.peek(); after.kind == wordToken {
			// A function or a class can have a name of its own too.
			look := r.sourceCursor
			look.next()
			if word := r.word(after); word == "async" || word == "abstract" {
				look.next()
			}
			if word := r.word(after); (word == "function" || word == "class" || word == "async" || word == "abstract") && look.peek().kind == wordToken {
				if name := look.word(look.peek()); name != "extends" {
					r.file.exports[defaultName] = name
					r.target = projectTarget{}
				}
			}
		}
		return true
	}
	return false
}
