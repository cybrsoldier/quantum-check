// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"slices"
	"strings"
)

// The part of the reader for C#.

// notTypes are words that stand before a name and are not its type.
var notTypes = wordSet("return new await throw in is as out ref else case goto yield using var not and or when where select from join orderby group by into let on equals async static public " +
	"private protected internal readonly const sealed override virtual abstract partial extern unsafe volatile required do lock checked unchecked event delegate operator implicit explicit scoped fixed params this namespace")

func (r *projectReader) csharp(token sourceToken) (sourceToken, bool) {
	top := r.top()
	switch token.kind {
	case ';':
		r.ended(token.start)
		r.pendingFunction, r.pendingPack = nil, ""
		r.starting = 0
	case ',':
	case '.':
		return token, false
	case '=':
		if top.heads {
			break // int bits = 2048
		}
		if r.follows(token, '>') {
			r.next()
			if function := r.pendingFunction; function != nil {
				r.pendingFunction = nil
				function.body = r.peek().start
				top.inline = append(top.inline, function)
			} else if top.direct && r.starting != 0 { // Func<int, RSA> make = bits => RSA.Create(bits);
				from := r.previous.start
				if r.previous.kind == ')' {
					from = r.closed
				}
				function := r.newFunction("", top.class, from)
				for _, name := range plainWords.FindAll(r.text[from:token.start], -1) {
					give(function.names, string(name), projectName{unclear: true})
				}
				function.body = r.peek().start
				top.inline = append(top.inline, function)
			} else if r.previous.kind == wordToken && !top.direct { // key => ...
				give(r.around().names, r.word(r.previous), projectName{unclear: true})
			}
			return sourceToken{kind: '=', start: token.start, end: token.end + 1}, false
		}
		if r.assigns(token) && r.nameEnd == r.previous.end && (r.previous.kind == wordToken || r.previous.kind == '}') {
			if r.target = r.csharpTarget(); top.direct {
				r.starting = token.end
			}
			if next := r.peek().kind; next != wordToken {
				r.target.give(projectName{unclear: true})
			}
			return token, true
		}
		if r.compound(token) && !top.direct {
			r.assigned(r.name, projectName{unclear: true})
		}
	case '(':
		block, again := r.calledAgain(token)
		if !again {
			block = projectBracket{kind: '(', start: token.start, call: -1}
		}
		r.push(block)
	case '[':
		if top.direct && (r.previous.kind == ';' || r.previous.kind == '{' || r.previous.kind == ']') || len(r.open) == 1 {
			r.skipBracket() // An attribute.
			return sourceToken{kind: ';', start: token.start, end: token.end}, false
		}
		r.push(projectBracket{kind: '[', start: token.start, call: -1})
	case '{':
		block := projectBracket{kind: '{', start: token.start, call: -1}
		if top.direct && r.nameEnd == r.previous.end {
			block.head = r.name // Of a property.
		}
		switch {
		case r.pendingClass != nil:
			block.class, block.direct = r.pendingClass, true
			block.pack = r.pendingClass.pack
			r.pendingClass = nil
		case r.pendingFunction != nil:
			block.function, block.head = r.pendingFunction, "\x00function"
			r.pendingFunction = nil
		case r.pendingPack != "":
			block.pack = r.pendingPack
			r.pendingPack = ""
		}
		r.push(block)
	case ')', ']', '}':
		block, open := r.pop(token)
		if !open {
			break
		}
		if token.kind == ')' {
			if !r.csharpHead(block) {
				r.afterCall(block)
			}
			return token, false
		}
		r.closes(block, token)
		if token.kind == '}' && block.kind == '{' {
			if top := r.top(); top.direct && r.peek().kind == '=' { // { get; } = new Signer();
				r.name, r.nameEnd = block.head, token.end
				return token, false
			}
			token.kind = ';'
		}
	case wordToken:
		return r.csharpWord(token)
	}
	r.chain = ""
	return token, false
}

// csharpTarget gives where the value after name = goes.
func (r *projectReader) csharpTarget() projectTarget {
	name := r.name
	if top := r.top(); top.direct {
		known := top.class.names[name]
		if known == nil || known.typed != "" || strings.Contains(name, ".") {
			return projectTarget{names: map[string]*projectName{}, name: name, typed: typeOf(known)}
		}
		return projectTarget{names: top.class.names, name: name}
	}
	function := r.around()
	if strings.Contains(name, ".") {
		return r.targetOf(name, "")
	}
	for scope := function; scope != nil; scope = scope.outer {
		if known := scope.names[name]; known != nil {
			if known.typed != "" || known.unclear {
				if slices.ContainsFunc(scope.parameters, func(one projectParameter) bool { return one.name == name }) {
					r.targetOf(name, "") // It changes.
				}
				return projectTarget{names: map[string]*projectName{}, name: name, typed: known.typed}
			}
			return r.targetOf(name, "")
		}
	}
	if class := classAround(function); class != nil {
		if known := class.names[name]; known != nil { // A field, without this.
			return projectTarget{names: map[string]*projectName{}, name: name, typed: known.typed, class: class, in: function}
		}
	}
	return r.targetOf(name, "")
}

func typeOf(name *projectName) string {
	if name == nil {
		return ""
	}
	return name.typed
}

// csharpHead looks at what follows a ), and says if it was the end of the
// parameters of a method.
func (r *projectReader) csharpHead(block projectBracket) bool {
	if !block.heads {
		return false
	}
	next := r.peek()
	top := r.top()
	body := next.kind == '{' || next.kind == '=' && r.follows(next, '>') || top.direct && (next.kind == ':' || next.kind == wordToken && r.word(next) == "where")
	if !body {
		if top.direct && block.call >= 0 {
			r.file.calls[block.call].callee = "" // Without a body, as in an interface.
		}
		return top.direct
	}
	if block.call >= 0 {
		r.file.calls[block.call].callee = ""
	}
	var class *projectClass
	if top.direct {
		class = top.class
	}
	function := r.newFunction(block.head, class, block.start)
	function.gives = block.gives
	look := r.sourceCursor
	look.pos, look.peeked, look.depth = block.start+1, false, 1
	if first := look; class != nil && first.acceptWord("this") {
		function.extends = true
	}
	list, _ := r.parameterList(&look)
	function.takes(list)
	switch {
	case class != nil:
		function.builds = block.head == class.name
		class.methods[block.head] = append(class.methods[block.head], function)
	default:
		names, _ := r.own()
		give(names, block.head, projectName{function: function})
	}
	r.pendingFunction = function
	function.body = next.start
	return true
}

func (r *projectReader) csharpWord(token sourceToken) (sourceToken, bool) {
	word, last, top := r.word(token), r.last, r.top()
	attribute := r.previous.kind == '.'
	next := r.peek()
	r.last = word
	outside := !top.direct && r.around() == r.file.top
	if !attribute {
		switch word {
		case "global":
			if outside && next.kind == wordToken {
				return sourceToken{kind: ';', start: token.start, end: token.end}, false
			}
		case "using":
			if outside && next.kind == wordToken {
				r.csharpUsings()
				return sourceToken{kind: ';', start: token.start, end: token.end}, false
			}
		case "namespace":
			if outside && next.kind == wordToken {
				name, _, _ := r.dotted(r.next())
				if top.pack != "" {
					name = top.pack + "." + name
				}
				if r.peek().kind == ';' {
					top.pack = name
				} else {
					r.pendingPack = name
				}
				return token, false
			}
		case "class", "struct", "record", "interface", "enum":
			if (outside || top.direct) && next.kind == wordToken && r.previous.kind != ':' && r.previous.kind != ',' {
				r.csharpClass(token, word)
				return token, false
			}
		case "new", "await":
			if word == "new" && next.kind == '(' && r.target.typed != "" { // Signer signer = new("RS256");
				block := r.call(r.target.typed, token, projectTarget{}, true)
				r.next()
				r.push(block)
				return next, false
			} else if word == "new" && next.kind == '(' { // Use(new(1024))
				block := r.call("new", token, projectTarget{}, true)
				r.next()
				r.push(block)
				return next, false
			}
			return token, true
		case "ref", "out", "in", "params", "readonly", "static", "const":
			return token, false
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
	target := r.target
	if (word == "Task" || word == "ValueTask") && r.peek().kind == '<' {
		if look := r.sourceCursor; look.accept('<') && look.peek().kind == wordToken {
			of, _, _ := look.dotted(look.next())
			if look.peek().kind == '>' {
				r.task, r.taskEnd = of, look.peek().end
			}
		}
	}
	generic := r.peek().kind == '<' && r.csharpGeneric()
	next = r.peek()
	if attribute {
		if r.chain == "" || r.before.kind != ')' {
			r.chain = ""
			if next.kind == '(' {
				r.unnamedCall(name, whole)
			}
			r.name, r.nameEnd = "\x00.", 0
			return whole, false
		}
		name, target = r.chain+"."+name, r.chainTarget
		r.chain = ""
	}
	// A type stands before a name that is declared here.
	typed, declared := "", false
	if !attribute && !top.heads && name == word && !(word[0] >= '0' && word[0] <= '9') {
		switch r.previous.kind {
		case wordToken:
			if declared = r.nameEnd == r.previous.end && !notTypes[last] && !notCalled["csharp"][last]; declared {
				typed = r.name
			} else if last == "var" {
				declared = true
			}
		case '?':
			if declared = r.nameEnd == r.previous.start && next.kind != ':' && next.kind != '.'; declared {
				typed = r.name
			}
		case ']', '>':
			declared = r.previous.kind == ']' && next.kind != wordToken && top.direct || r.previous.kind == '>'
			if declared && r.previous.end == r.taskEnd {
				typed = r.task // Task<Signer> MakeAsync()
			}
		}
	}
	if next.kind == '(' && (generic || !notCalled["csharp"][word] || name != word) {
		block := projectBracket{kind: '(', start: next.start, call: -1}
		block = r.call(name, whole, target, last == "new")
		block.head, block.gives = name, typed
		block.heads = !attribute && name == word && (declared || top.direct && name == top.class.name)
		r.next()
		r.push(block)
		return next, false
	}
	switch {
	case attribute:
		target.give(projectName{unclear: true})
	case declared && strings.IndexByte("=;,){", next.kind) >= 0 || declared && next.kind == wordToken && r.word(next) == "in":
		what := projectName{typed: typed, unclear: typed == ""}
		if last == "var" && next.kind == '=' {
			what = projectName{} // Its value says it.
		}
		if top.direct {
			if what != (projectName{}) {
				give(top.class.names, name, what)
			}
		} else if what != (projectName{}) {
			names, _ := r.own()
			give(names, name, what)
		}
	case target.names != nil:
		if r.valueEnds() {
			target.give(projectName{holds: name})
		} else {
			target.give(projectName{unclear: true})
		}
	}
	r.name, r.nameEnd = name, whole.end
	return whole, false
}

// csharpGeneric moves past the <Type> of a name.
func (r *projectReader) csharpGeneric() bool {
	look := r.sourceCursor
	look.limited, look.left = true, 1<<8
	depth := 0
	for {
		token := look.next()
		switch token.kind {
		case '<':
			depth++
		case '>':
			if depth--; depth == 0 {
				if next := look.peek().kind; next != '(' {
					return false
				}
				look.limited, look.left = false, 0
				r.sourceCursor = look
				return true
			}
		case wordToken, ',', '.', '[', ']', '?', '(', ')':
		default:
			return false
		}
	}
}

// csharpUsings reads using System.Text; using static Acme.Keys; and
// using Keys = Acme.Keys;.
func (r *projectReader) csharpUsings() {
	static := r.acceptWord("static")
	if r.peek().kind != wordToken {
		return
	}
	name, _, _ := r.dotted(r.next())
	switch {
	case static:
		r.file.statics = append(r.file.statics, name)
	case r.accept('='):
		if r.peek().kind == wordToken {
			path, _, _ := r.dotted(r.next())
			give(r.file.top.names, name, projectName{typed: path, name: "*"})
		}
	default:
		r.file.usings = append(r.file.usings, name)
	}
}

// csharpClass reads class Name(int bits) : Base, IShape up to its {.
func (r *projectReader) csharpClass(token sourceToken, kind string) {
	if kind == "record" && (r.acceptWord("struct") || r.acceptWord("class")) && r.peek().kind != wordToken {
		return
	}
	name := r.word(r.next())
	top := r.top()
	class := r.newClass(name, token.start)
	class.pack, class.shape = top.pack, kind == "interface"
	if top.direct {
		class.outer = top.class
	}
	if r.peek().kind == '<' {
		for depth := 0; ; {
			next := r.next()
			if next.kind == '<' {
				depth++
			} else if next.kind == '>' {
				depth--
			}
			if depth == 0 || next.kind == 0 {
				break
			}
		}
	}
	if open := r.peek(); open.kind == '(' && kind != "enum" { // Its constructor.
		r.next()
		list, known := r.parameterList(&r.sourceCursor)
		if !known {
			return
		}
		function := r.newFunction(name, class, open.start)
		function.takes(list)
		function.builds, function.body = true, r.peek().start
		function.to = function.body // Its body is the class.
		class.methods[name] = append(class.methods[name], function)
		for _, one := range list {
			give(class.names, one.name, projectName{typed: one.typed, unclear: one.typed == ""})
		}
	}
	class.bases = r.csharpBases(class)
	if end := r.peek(); end.kind != '{' {
		class.to = end.end
		for _, function := range class.methods[name] {
			function.to = end.start
		}
		return
	}
	r.pendingClass = class
}

func (r *projectReader) csharpBases(class *projectClass) (bases []string) {
	if !r.accept(':') {
		return nil
	}
	for depth := 0; ; {
		next := r.peek()
		if next.kind == 0 || next.kind == ';' || next.kind == '{' && depth == 0 {
			return bases
		}
		r.next()
		switch next.kind {
		case '<', '(', '{', '[':
			depth++
		case '>', ')', '}', ']':
			depth--
		case wordToken:
			name, _, _ := r.dotted(next)
			if name == "where" && depth == 0 {
				depth = 1 << 10 // where T : class
				for r.peek().kind != '{' && r.peek().kind != ';' && r.peek().kind != 0 {
					r.next()
				}
				return bases
			}
			if depth == 0 && len(bases) < 2*projectBases {
				bases = append(bases, name)
				if r.peek().kind == '<' { // Keys<string>(1024)
					look := *r
					for inner := 0; ; {
						if next := look.next().kind; next == '<' {
							inner++
						} else if next == '>' {
							inner--
						} else if next == 0 || next == '{' || next == ';' {
							break
						}
						if inner == 0 {
							if look.peek().kind == '(' {
								r.sourceCursor = look.sourceCursor
							}
							break
						}
					}
				}
				if open := r.peek(); open.kind == '(' && class != nil { // class Weak() : Keys(1024)
					function := r.file.top
					if list := class.methods[class.name]; len(list) != 0 {
						function = list[0]
					}
					r.file.calls = append(r.file.calls, projectCall{callee: name, made: true, function: function, class: class, start: next.start, open: open.end})
				}
			}
		}
	}
}

// usingsForAll gives the namespaces that a file lets all others see:
// global using Acme.Keys;
func usingsForAll(content []byte) (list []string) {
	if bytes.Contains(content, []byte("global using ")) {
		for _, match := range globalUsings.FindAllSubmatch(content, -1) {
			if len(match[1]) == 0 {
				list = append(list, string(match[2]))
			}
		}
	}
	return list
}
