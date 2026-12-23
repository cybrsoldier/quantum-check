// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"cmp"
	"context"
	"go/ast"
	"go/token"
	"maps"
	"regexp"
	"slices"
	"strings"
)

// This part reads what a call gives to a function, and writes such values into
// the function, so that the readers of each language see them there.

// A givenValue is what a call gives for one parameter: a plain value, or a
// parameter of the function that holds the call.
type givenValue struct {
	name  string // The parameter, or options.bits for a part of one.
	text  string
	from  int // The file that it is written in.
	line  int
	by    *projectFunction // The function whose parameter it is, if it is one.
	of    string           // The name of that parameter, or options.bits.
	known bool             // It has a text.
	raw   bool             // The text says nothing about a method, but can be the key of a table.
	then  valueFallback    // What the function that holds the call takes instead of nothing.

	outer   *callerPlace // The call further out that gives it, for a value that is handed on.
	ignored callerMark   // Of that call.
}

// ownName is the name of a function without what the reader puts before it.
func ownName(name string) string { return strings.TrimPrefix(name, "exports ") }

// constructor finds the one function that makes an object of a class and has a
// parameter with this name that keeps its value.
func (class *projectClass) constructor(name string) (found *projectFunction) {
	for _, list := range class.methods {
		for _, function := range list {
			if !function.builds || function.changes(name) || !slices.ContainsFunc(function.parameters, func(one projectParameter) bool { return one.name == name }) {
				continue
			}
			if found != nil {
				return nil
			}
			found = function
		}
	}
	return found
}

// parameterOf says which parameter a name stands for at a place in the file.
func (file *projectFile) parameterOf(scope *projectFunction, class *projectClass, name string) (by *projectFunction, of string, then valueFallback) {
	for step := 0; step < 4; step++ {
		own, field, dotted := strings.Cut(name, ".")
		if dotted {
			if strings.Contains(field, ".") {
				return nil, "", then
			}
			if own == ownObject[file.language] || file.language == "go" && scope != nil && own == scope.receiver {
				if class != nil {
					if by, of = class.fieldFrom(field); by != nil && file.setElsewhere(class, field) {
						by, of = nil, ""
					}
				}
				return by, of, then
			}
			for ; scope != nil && scope != file.top; scope = scope.outer { // options.bits
				if scope.names[own] == nil {
					continue
				}
				if scope.name == "" || scope.changes(name) || !slices.ContainsFunc(scope.parameters, func(one projectParameter) bool { return one.name == own }) {
					break
				}
				if other, found := scope.instead()[name]; found {
					then = other
				}
				return scope, name, then
			}
			return nil, "", then
		}
		var what *projectName
		for ; scope != nil && scope != file.top; scope = scope.outer {
			if what = scope.names[name]; what != nil {
				break
			}
		}
		if what == nil {
			if class != nil && file.language == "csharp" {
				if by, of = class.fieldFrom(name); by != nil && file.setElsewhere(class, name) {
					by, of = nil, ""
				}
			}
			return by, of, then
		}
		isParameter := slices.ContainsFunc(scope.parameters, func(one projectParameter) bool {
			return one.name == name || slices.ContainsFunc(one.parts, func(part projectParameter) bool { return part.name == name })
		})
		if isParameter {
			if scope.changes(name) || scope.name == "" || scope.builds && scope.body == scope.to && class != nil && file.setElsewhere(class, name) { // record Keys(int Bits)
				return nil, "", then
			}
			if other, found := scope.instead()[name]; found {
				then = other
			}
			return scope, name, then
		}
		if what.holds == "" || strings.Contains(what.holds, "(") {
			return nil, "", then
		}
		for _, one := range scope.parameters { // const { bits = 2048 } = options
			for _, part := range one.taken {
				if part.name == name && part.value+part.raw != "" {
					then = valueFallback{name: name, text: part.value + part.raw, at: part.valueAt}
				}
			}
		}
		name = what.holds // size = bits
	}
	return nil, "", then
}

// setElsewhere says if a field gets a value in another place, too, so that
// nobody knows what it has.
func (file *projectFile) setElsewhere(class *projectClass, field string) bool {
	return file.elsewhere != nil && file.elsewhere(class, field)
}

// fieldFrom finds the parameter that gives a field its value.
func (class *projectClass) fieldFrom(field string) (*projectFunction, string) {
	source, set := class.sets[field]
	if class.file.language == "go" {
		if source == "" || class.maker.changes(source) {
			return nil, ""
		}
		return class.maker, source
	}
	if !set {
		source = field // constructor(private bits: number), or class Keys(int bits)
	}
	if source == "" {
		return nil, ""
	}
	function := class.constructor(source)
	if function == nil {
		return nil, ""
	}
	if !set && !slices.ContainsFunc(function.parameters, func(one projectParameter) bool {
		return one.name == source && (one.field || function.to == function.body && class.file.language == "csharp")
	}) {
		return nil, ""
	}
	return function, source
}

// counts says how many values a call gives, and if that fits a function.
func (function *projectFunction) fits(given int, names []string) bool {
	least, most := 0, len(function.parameters)
	more := false // **options
	for i, one := range function.parameters {
		if one.rest {
			most, more = 1<<20, function.file.language == "python"
		} else if !one.optional && function.file.language != "typescript" {
			least = i + 1
		}
	}
	if function.extends && given < least {
		given++ // data.Hash(name)
	}
	for _, name := range names {
		if name != "" && !more && !slices.ContainsFunc(function.parameters, func(one projectParameter) bool { return one.name == name }) {
			return false
		}
	}
	return given >= least && (given <= most || function.file.language == "typescript")
}

// A writtenArgument is one argument of a call, as it stands in the file.
type writtenArgument struct {
	name  string // Its keyword.
	start int
	end   int
	node  ast.Expr // In Go.
}

// arguments gives those of a call. It gives false when some could not be read.
func (file *projectFile) arguments(ctx context.Context, at int) ([]writtenArgument, bool) {
	call := file.calls[at]
	if file.language == "go" {
		node := file.nodes[at]
		list := make([]writtenArgument, len(node.Args))
		for i, one := range node.Args {
			list[i] = writtenArgument{start: int(one.Pos()) - file.base, end: int(one.End()) - file.base, node: one}
		}
		return list, !node.Ellipsis.IsValid()
	}
	c := file.cursor(ctx, call.open)
	c.depth, c.limited, c.left = 1, true, 4*argumentBytes
	var list []writtenArgument
	for {
		first := c.peek()
		if first.kind == 0 {
			return list, false
		}
		if first.kind == ')' {
			return list, true
		}
		if first.kind == '*' || first.kind == '.' {
			return list, false // Some more that are in a list.
		}
		one := writtenArgument{start: first.start}
		if first.kind == wordToken && c.language != "typescript" {
			look := c
			look.next()
			if sign := look.peek(); c.language == "python" && sign.kind == '=' && look.assigns(sign) || c.language == "csharp" && sign.kind == ':' {
				look.next()
				one.name, one.start = c.word(first), look.peek().start
				c = look
			}
		}
		for depth := 0; ; c.next() {
			next := c.peek().kind
			if next == 0 {
				return list, false
			}
			if depth == 0 && (next == ',' || next == ')') {
				one.end = c.peek().start
				break
			}
			if next == '(' || next == '[' || next == '{' {
				depth++
			} else if next == ')' || next == ']' || next == '}' {
				depth--
			}
		}
		list = append(list, one)
		c.accept(',')
	}
}

// given reads what stands at a place where a value is expected.
func (file *projectFile) given(ctx context.Context, call projectCall, argument writtenArgument, name string) (givenValue, bool) {
	value := givenValue{name: name, from: file.at, line: file.line(argument.start)}
	written := func(text string, raw bool) (givenValue, bool) {
		value.text, value.known, value.raw = text, true, raw
		return value, text != "" && !strings.ContainsAny(text, "\r\n")
	}
	if file.language == "go" {
		reader := goValueReader{content: file.text, base: file.base}
		if text, known := reader.simple(argument.node, false); known {
			return written(text, false)
		}
		if goEmpty(argument.node) {
			return written(leftOut, false)
		}
		if text, plain := argument.node.(*ast.BasicLit); plain && text.Kind == token.STRING && len(text.Value) <= longestKey {
			return written(text.Value, true)
		}
		if name := goCallee(argument.node, 0); name != "" && !strings.Contains(name, "(") {
			value.by, value.of, value.then = file.parameterOf(call.function, call.class, name)
		}
		return value, value.by != nil
	}
	c := file.cursor(ctx, argument.start)
	c.depth, c.limited, c.left = 1, true, argumentBytes
	ends := func(c *sourceCursor) bool { return strings.IndexByte(",)}", c.peek().kind) >= 0 }
	if look := c; true {
		text, known := file.values().value(&look)
		for known && file.language == "csharp" && look.accept('|') { // SslProtocols.Tls12 | SslProtocols.Tls13
			other, more := file.values().value(&look)
			text, known = text+" | "+other, more
		}
		if known && ends(&look) {
			return written(text, false)
		}
	}
	if look := c; emptyValue(&look) && ends(&look) {
		return written(leftOut, false)
	}
	if look := c; look.peek().kind == stringToken {
		if text := rawText(&look); text != "" && ends(&look) {
			return written(text, true)
		}
		return value, false // "sha" + size
	}
	token := c.next()
	if token.kind != wordToken {
		return value, false
	}
	whole, _, _ := c.dotted(token)
	start, end, choice := 0, 0, false
	if !ends(&c) {
		if start, end, choice = file.insteadOf(c); !choice { // bits || 2048
			return value, false
		}
	}
	value.by, value.of, value.then = file.parameterOf(call.function, call.class, whole)
	if text := string(file.text[start:end]); choice && value.then.text == "" && plainFallback.FindString(text) == text {
		value.then = valueFallback{text: text, at: start}
	}
	return value, value.by != nil
}

// values gives the reader for plain values.
func (file *projectFile) values() *valueReader {
	if file.reader == nil {
		file.reader = newValueReader(file.cursor(context.Background(), 0), file.text)
	}
	return file.reader
}

// objectOf finds the object that a name in a call stands for, as in
// const strong = { bits: 4096 }. It gives the place of its {.
func (file *projectFile) objectOf(ctx context.Context, call projectCall, start int) (int, bool) {
	c := file.cursor(ctx, start)
	c.depth = 1
	token := c.next()
	if file.language != "typescript" || token.kind != wordToken || strings.IndexByte(",)", c.peek().kind) < 0 {
		return 0, false
	}
	name := c.word(token)
	for scope := call.function; scope != nil; scope = scope.outer {
		if what := scope.names[name]; what != nil {
			return what.object - 1, what.object > 0 && !what.unclear && scope.changed[name] < 3 && len(file.writes()[name+"."]) == 0
		}
	}
	return 0, false
}

// parts reads the names in { bits: 2048, curve }. It says if it read them all.
// What stands before ...others can have another value there.
func (file *projectFile) parts(ctx context.Context, start int, found func(name string, at int)) (whole bool) {
	c := file.cursor(ctx, start)
	c.limited, c.left = true, argumentBytes
	type part struct {
		name string
		at   int
	}
	var list []part
	each := func(name string, at int) { list = append(list, part{name, at}) }
	defer func() {
		for _, one := range list {
			found(one.name, one.at)
		}
	}()
	past := func() bool {
		for depth := 0; ; c.next() {
			next := c.peek().kind
			if next == 0 {
				return false
			}
			if depth == 0 && (next == ',' || next == '}') {
				return true
			}
			if next == '(' || next == '[' || next == '{' {
				depth++
			} else if next == ')' || next == ']' || next == '}' {
				depth--
			}
		}
	}
	if file.language == "csharp" {
		file.fieldsOf(c, each)
		return false // The others have the values of their class.
	}
	if file.language != "typescript" || !c.accept('{') {
		return false
	}
	all := true
	for {
		first := c.next()
		if first.kind == '}' {
			return all
		}
		if first.kind == '.' || first.kind == '[' { // ...others, and [name]: value
			list, all = nil, false
			if first.kind == '[' {
				for depth := 1; depth > 0; {
					switch c.next().kind {
					case 0:
						return false
					case '(', '[', '{':
						depth++
					case ')', ']', '}':
						depth--
					}
				}
			}
			if !past() {
				return false
			}
		} else {
			if first.kind != wordToken && first.kind != stringToken {
				list = nil
				return false
			}
			name := strings.Trim(c.word(first), `"'`)
			switch next := c.peek(); next.kind {
			case ',', '}':
				each(name, first.start)
			case ':':
				c.next()
				if each(name, c.peek().start); !past() {
					list = nil
					return false
				}
			default: // make() {}
				list = nil
				return false
			}
		}
		if !c.accept(',') {
			return all && c.peek().kind == '}'
		}
	}
}

// fieldsOf reads the names in new KeyOptions { Bits = 2048 }.
func (file *projectFile) fieldsOf(c sourceCursor, each func(name string, at int)) {
	if !c.acceptWord("new") {
		return
	}
	if c.peek().kind == wordToken {
		c.dotted(c.next())
	}
	if c.accept('(') && !c.accept(')') || !c.accept('{') {
		return
	}
	for {
		first := c.next()
		if first.kind != wordToken || !c.accept('=') {
			return
		}
		each(c.word(first), c.peek().start)
		for depth := 0; depth > 0 || c.peek().kind != ',' && c.peek().kind != '}'; {
			switch c.next().kind {
			case 0:
				return
			case '(', '[', '{':
				depth++
			case ')', ']', '}':
				depth--
			}
		}
		if !c.accept(',') {
			return
		}
	}
}

// givenTo reads what a call gives to the parameters of a function.
func (file *projectFile) givenTo(ctx context.Context, at int, function *projectFunction, arguments []writtenArgument, whole bool) (list []givenValue) {
	call := file.calls[at]
	parameters := function.parameters
	if function.extends && len(arguments) < len(parameters) && !strings.HasPrefix(call.callee, function.class.name+".") {
		parameters = parameters[1:] // data.Hash(name)
	}
	seen, unread := make([]bool, len(parameters)), make([]bool, len(parameters))
	named := map[string]bool{} // The parts that the call has.
	rest := slices.IndexFunc(parameters, func(one projectParameter) bool { return one.rest })
	for i, argument := range arguments {
		place := i
		if rest >= 0 && i >= rest { // def sign(*parts, method="sha256")
			place = rest
		}
		if argument.name != "" {
			place = slices.IndexFunc(parameters, func(one projectParameter) bool { return one.name == argument.name })
		}
		if place < 0 || place >= len(parameters) || parameters[place].rest {
			continue
		}
		seen[place] = true
		one := parameters[place]
		if one.parts == nil {
			if value, known := file.given(ctx, call, argument, one.name); known && one.name != "" {
				list = append(list, value)
				continue
			}
		}
		if file.language == "python" || one.name == "" && one.parts == nil {
			continue
		}
		names := ""
		if file.language == "go" {
			fields, all := goParts(argument.node)
			for _, field := range fields {
				name := field.Key.(*ast.Ident).Name
				names += name + ","
				if value, known := file.given(ctx, call, writtenArgument{start: int(field.Value.Pos()) - file.base, node: field.Value}, one.name+"."+name); known {
					list = append(list, value)
				}
			}
			if all {
				list = append(list, file.nothing(one.name, names, argument.start))
			}
			continue
		}
		start, scope := argument.start, call
		if object, found := file.objectOf(ctx, call, start); found {
			start, scope = object, projectCall{function: file.top}
		}
		unread[place] = !file.parts(ctx, start, func(name string, at int) {
			names += name + ","
			local := one.name + "." + name
			if one.parts != nil {
				part := slices.IndexFunc(one.parts, func(part projectParameter) bool { return part.outside == name })
				if part < 0 {
					return
				}
				local = one.parts[part].name
				named[local] = true
			}
			if value, known := file.given(ctx, scope, writtenArgument{start: at}, local); known {
				list = append(list, value)
			}
		})
		if !unread[place] && one.parts == nil {
			list = append(list, file.nothing(one.name, names, argument.start))
		}
	}
	if !whole {
		return list
	}
	for i, one := range parameters {
		if value, known := function.file.without(one); known && !seen[i] && !one.rest {
			list = append(list, value)
		}
		for _, part := range one.parts {
			if value, known := function.file.without(part); known && !named[part.name] && !unread[i] && !part.rest && (seen[i] || !one.optional || one.empty) {
				list = append(list, value)
			}
		}
	}
	return list
}

// nothing is the value of what a call leaves out, but for these parts.
func (file *projectFile) nothing(name, parts string, at int) givenValue {
	return givenValue{name: name, text: leftOut + parts, from: file.at, line: file.line(at), known: true}
}

// without is what a parameter is when the call does not give it.
func (file *projectFile) without(one projectParameter) (givenValue, bool) {
	switch {
	case one.name == "":
		return givenValue{}, false
	case one.value != "":
		return givenValue{name: one.name, text: one.value, from: file.at, line: file.line(one.valueAt), known: true}, true
	case one.raw != "":
		return givenValue{name: one.name, text: one.raw, from: file.at, line: file.line(one.valueAt), known: true, raw: true}, true
	case one.empty || one.valueAt == 0 && file.language == "typescript":
		return file.nothing(one.name, "", one.valueAt), true
	}
	return givenValue{}, false
}

var (
	quotedParts = regexp.MustCompile("\"[^\"]*\"|'[^']*'|`[^`]*`")
	firstNames  = regexp.MustCompile(`(?:^|[^\w.])([A-Za-z_]\w*)`)
	packageLine = regexp.MustCompile(`(?m)^package[ \t]+\w+`)
)

// brings gives the lines that a value needs in the file of a function, for the
// names in it: import { curves } from '...'. It gives false when such a name
// is something else there.
func (file *projectFile) brings(text string, from *projectFile) (string, bool) {
	if file == from {
		return "", true
	}
	lines, seen := "", map[string]bool{}
	for _, match := range firstNames.FindAllStringSubmatch(quotedParts.ReplaceAllString(text, " "), -1) {
		name := match[1]
		if seen[name] {
			continue
		}
		seen[name] = true
		what, known := from.top.names[name], file.top.names[name]
		if file.language == "csharp" {
			if what != nil && what.name == "*" && known == nil {
				lines += "using " + name + " = " + what.typed + "; "
			}
			for _, one := range from.usings {
				if !slices.Contains(file.usings, one) && !seen["using "+one] {
					seen["using "+one] = true
					lines += "using " + one + "; "
				}
			}
			continue
		}
		if what == nil || what.path == "" || strings.HasPrefix(what.path, ".") {
			if what != nil && known == nil {
				return "", false // Something of that file, which means nothing here.
			}
			continue
		}
		if known != nil {
			if known.path != what.path || known.name != what.name {
				return "", false
			}
			continue
		}
		switch file.language {
		case "go":
			lines += "; import " + name + ` "` + what.path + `"`
		case "python":
			switch {
			case what.name == "*" && what.path == name:
				lines += "import " + name + "; "
			case what.name == "*" && strings.HasPrefix(what.path, name+"."):
				lines += "import " + what.path + "; "
			case what.name == "*":
				lines += "import " + what.path + " as " + name + "; "
			default:
				lines += "from " + what.path + " import " + what.name + " as " + name + "; "
			}
		default:
			switch what.name {
			case "*":
				lines += "import * as " + name + " from '" + what.path + "'; "
			case defaultName:
				lines += "import " + name + " from '" + what.path + "'; "
			default:
				lines += "import { " + what.name + " as " + name + " } from '" + what.path + "'; "
			}
		}
	}
	return lines, true
}

// with gives the text of the file with these values in the places where the
// function uses its parameters. Lines stay where they are.
func (file *projectFile) usesWith(ctx context.Context, function *projectFunction, class *projectClass, values []givenValue, open func(int) *projectFile) []valueUse {
	texts, lines := map[string]*fileValue{}, ""
	for _, one := range values {
		if one.raw {
			texts[leftOut+one.name] = &fileValue{text: one.text}
			continue
		}
		if isLeftOut(one.text) {
			if texts[one.name] == nil {
				texts[one.name] = &fileValue{text: one.text}
			}
			continue
		}
		from := open(one.from)
		if from == nil {
			continue
		}
		more, fits := file.brings(one.text, from)
		if !fits {
			continue
		}
		if !strings.Contains(lines, more) {
			lines += more
		}
		texts[one.name] = &fileValue{text: one.text}
	}
	if len(texts) == 0 {
		return nil
	}
	var uses []valueUse
	if file.language == "go" {
		uses = file.goUses(function, texts)
	} else {
		uses = file.placesOf(ctx, function, class, texts)
	}
	if len(uses) == 0 {
		return nil
	}
	if lines != "" {
		at := 0
		if file.language == "go" {
			place := packageLine.FindIndex(file.text)
			if place == nil {
				return nil
			}
			at = place[1]
		} else if bytes.HasPrefix(file.text, []byte("#!")) {
			at = bytes.IndexByte(file.text, '\n') + 1
		} else if bytes.HasPrefix(file.text, []byte(settingsBOM)) {
			at = len(settingsBOM)
		}
		uses = slices.Insert(uses, 0, valueUse{start: at, end: at, value: &fileValue{text: lines}})
	}
	return uses
}

// goUses finds the places in Go. They can be in the methods of the object that
// the function makes, too.
func (file *projectFile) goUses(function *projectFunction, texts map[string]*fileValue) (uses []valueUse) {
	plain := func(name string) *fileValue {
		if value := texts[name]; value != nil && !isLeftOut(value.text) {
			return value
		}
		return nil
	}
	in := func(body ast.Node, known func(name string) *fileValue, key func(name string) *fileValue) {
		sizes := map[ast.Expr]bool{} // newHash().Size() uses no hash.
		write := func(list ...ast.Expr) {
			for _, one := range list {
				var value *fileValue
				switch one := one.(type) {
				case *ast.Ident, *ast.SelectorExpr:
					value = known(goCallee(one, 0))
				case *ast.IndexExpr: // curves[name]
					table, simple := one.X.(*ast.Ident)
					if given := key(goCallee(one.Index, 0)); simple && given != nil {
						if text, found := file.goEntry(function, table.Name, given.text); found {
							value = &fileValue{text: text}
						}
					}
				}
				if value != nil {
					uses = append(uses, valueUse{start: int(one.Pos()) - file.base, end: int(one.End()) - file.base, value: value})
				}
			}
		}
		ast.Inspect(body, func(node ast.Node) bool {
			switch one := node.(type) {
			case *ast.SelectorExpr:
				if one.Sel.Name == "Size" || one.Sel.Name == "BlockSize" {
					sizes[one.X] = true
				}
			case *ast.CallExpr:
				if name, simple := one.Fun.(*ast.Ident); simple && name.Name == "string" {
					break // Only another type for the name.
				}
				if value := known(goCallee(one.Fun, 0)); value != nil && !sizes[one] && strings.Contains(value.text, ".") { // newHash()
					write(one.Fun)
				}
				write(one.Args...)
			case *ast.CompositeLit:
				write(one.Elts...)
			case *ast.KeyValueExpr:
				write(one.Value)
			case *ast.AssignStmt:
				write(one.Rhs...)
			case *ast.ValueSpec:
				write(one.Values...)
			case *ast.ReturnStmt:
				write(one.Results...)
			}
			return true
		})
	}
	key := func(name string) *fileValue {
		if value := texts[leftOut+name]; value != nil {
			return value
		}
		return plain(name)
	}
	in(function.node.Body, plain, key)
	for _, class := range file.classes {
		if class.maker != function {
			continue
		}
		for _, method := range sortedMethods(class) {
			from := func(name string) string {
				own, field, dotted := strings.Cut(name, ".")
				if !dotted || own != method.receiver || class.sets[field] == "" || file.setElsewhere(class, field) {
					return ""
				}
				return class.sets[field]
			}
			in(method.node.Body, func(name string) *fileValue { return plain(from(name)) }, func(name string) *fileValue { return key(from(name)) })
		}
	}
	slices.SortFunc(uses, func(a, b valueUse) int { return a.start - b.start })
	return uses
}

func sortedMethods(class *projectClass) (list []*projectFunction) {
	for _, methods := range class.methods {
		list = append(list, methods...)
	}
	slices.SortFunc(list, func(a, b *projectFunction) int { return a.from - b.from })
	return list
}

// placesOf finds the places where a function uses its parameters as a value.
func (file *projectFile) placesOf(ctx context.Context, function *projectFunction, class *projectClass, texts map[string]*fileValue) (uses []valueUse) {
	start, end := function.body, function.to
	fields := map[string]bool{} // In TypeScript, this.bits too.
	alike := map[string]bool{}  // In C#, this.bits = bits, and then bits in a method.
	if function.builds && class != nil {
		for _, one := range function.parameters {
			if one.field && texts[one.name] != nil {
				if _, changed := class.sets[one.name]; !changed && !file.setElsewhere(class, one.name) {
					fields[one.name] = true
				}
			} else if file.language == "csharp" && texts[one.name] != nil && class.sets[one.name] == one.name && !file.setElsewhere(class, one.name) {
				fields[one.name], alike[one.name] = true, true
			}
		}
		if end == start && file.language == "csharp" {
			texts = maps.Clone(texts)
			maps.DeleteFunc(texts, func(name string, _ *fileValue) bool { return file.setElsewhere(class, name) }) // record Keys(int Bits), and keys with { Bits = 1024 }
		}
		if end == start || len(fields) != 0 {
			start, end = class.from, class.to
		}
	}
	out := file.outline()
	hidden := func(name string, at int) bool {
		if (at < function.body || function.to > function.body && at >= function.to) && !alike[name] {
			return true
		}
		if alike[name] {
			if inner := file.classAt(at); inner != nil && inner != class && inner.names[name] != nil { // A class in this one, with a field of its own.
				return true
			}
		}
		// A function in this one can have a name of its own like it.
		return slices.ContainsFunc(out.inFunctions.touching(at, at), func(i int) bool {
			other := out.functions[i]
			return other != function && other.from >= start && other.from < end && at < other.to && (other.names[name] != nil || other.declares(name))
		})
	}
	pick := func(name string) *fileValue { // For the key of a table.
		own, field, dotted := strings.Cut(name, ".")
		if dotted && own == ownObject[file.language] {
			if name = field; !fields[name] {
				return nil
			}
		}
		if value := texts[leftOut+name]; value != nil {
			return value
		}
		return texts[name]
	}
	c := file.cursor(ctx, start)
	var open []byte
	before, last, whole, typed := sourceToken{kind: ';'}, "", "", ""
	skip := func(to int) {
		for c.peek().kind != 0 && c.peek().start < to {
			before = c.next()
		}
	}
	target := "" // The field that gets the value: this.bits = bits
	field := func(name string) string {
		own, field, dotted := strings.Cut(name, ".")
		switch {
		case class == nil || !function.builds:
			return ""
		case dotted && own == ownObject[file.language]:
			return field
		case !dotted && file.language == "csharp" && class.names[name] != nil && !hidden(name, function.body) && function.names[name] == nil:
			return name
		}
		return ""
	}
	accepts := func(previous sourceToken, word string) bool {
		return strings.IndexByte("(,=[{:&?", previous.kind) >= 0 || word == "return" || word == "await" || word == "in"
	}
	for {
		token := c.next()
		if token.kind == 0 || token.start >= end {
			return uses
		}
		previous, word := before, last
		before, last = token, ""
		switch {
		case token.kind == '=' && previous.kind == wordToken && c.assigns(token):
			target, typed = field(cmp.Or(typed, whole)), ""
		case token.kind == ':' && previous.kind == wordToken: // self.bits: int = bits
			typed = whole
		case token.kind == ';' || token.kind == lineToken:
			typed = ""
		case token.kind != wordToken || previous.kind != '=':
			target = ""
		}
		switch token.kind {
		case '(', '[', '{':
			open = append(open, token.kind)
		case ')', ']', '}':
			open = open[:max(0, len(open)-1)]
		}
		if token.kind != wordToken {
			continue
		}
		name := c.word(token)
		last = name
		from := token.start
		if previous.kind == '.' {
			whole += "." + name
			continue
		}
		whole = name
		if target != "" && file.setElsewhere(class, target) {
			target = ""
			continue
		}
		if texts[name] == nil && function.names[name] == nil && accepts(previous, word) {
			if text, stop, found := file.looksUp(ctx, function, name, c, pick); found {
				uses = append(uses, valueUse{start: from, end: stop, value: &fileValue{text: text}})
				skip(stop)
				continue
			}
		}
		if slices.ContainsFunc(function.patterns, func(one [2]int) bool { return from >= one[0] && from < one[1] }) {
			continue
		}
		if name == "this" && len(fields) != 0 {
			look := c
			if look.accept('.') && look.peek().kind == wordToken && fields[look.word(look.peek())] {
				c = look
				token = c.next()
				name = c.word(token)
				before = token
			} else {
				continue
			}
		} else if hidden(name, token.start) {
			continue
		} else if look := c; texts[name] == nil || isLeftOut(texts[name].text) { // options.bits
			if c.language == "typescript" {
				look.accept('?')
			}
			if look.accept('.') && look.peek().kind == wordToken {
				part := look.word(look.peek())
				if whole := texts[name]; texts[name+"."+part] == nil && whole != nil && !hasPart(whole.text, part) && !function.changes(name+"."+part) {
					texts[name+"."+part] = &fileValue{text: leftOut}
				}
				if texts[name+"."+part] == nil {
					continue
				}
				c = look
				token = c.next()
				name += "." + part
				before = token
			}
		}
		value := texts[name]
		if value == nil {
			continue
		}
		next := c.peek()
		if !accepts(previous, word) {
			continue
		}
		if start, stop, found := file.insteadOf(c); found { // method || 'sha256'
			if isLeftOut(value.text) {
				uses = append(uses, valueUse{start: from, end: start, value: &fileValue{}})
				skip(start)
				before, last = previous, word
			} else {
				uses = append(uses, valueUse{start: from, end: stop, value: value})
				skip(stop)
			}
			continue
		}
		if isLeftOut(value.text) {
			continue
		}
		switch {
		case strings.IndexByte(",)]};", next.kind) >= 0 || next.kind == lineToken || next.kind == 0:
		case (next.kind == '.' || next.kind == '(') && sourceWord(value.text[0]) && strings.Contains(value.text, "."):
		case next.kind == wordToken && c.language == "typescript": // Without a ; at the end.
		default:
			continue
		}
		key := ""
		if c.language == "typescript" && len(open) != 0 && open[len(open)-1] == '{' && (previous.kind == '{' || previous.kind == ',') && (next.kind == ',' || next.kind == '}') {
			key = name + ": "
		}
		uses = append(uses, valueUse{start: from, end: token.end, value: value, key: key})
	}
}
