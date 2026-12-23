// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"context"
	"go/ast"
	"go/token"
	"regexp"
	"slices"
	"strings"
)

// This part knows how a function gets its method when the call does not write
// it out: with a value for what the caller leaves out, as in
//
//	method = method or "sha256"
//
// from an options object that is taken apart in the function, and from a table
// of the file, as in CURVES[name].

// leftOut is the text of a value that a call does not give. After it stand the
// names of the parts that it does give, each before a comma.
const leftOut = "\x00"

func isLeftOut(text string) bool { return strings.HasPrefix(text, leftOut) }

// hasPart says if a value that is left out has this part after all.
func hasPart(text, name string) bool {
	return strings.Contains(","+strings.TrimPrefix(text, leftOut), ","+name+",")
}

// A valueFallback is what a function takes when the caller gives nothing.
type valueFallback struct {
	name string // bits, or options.bits.
	text string
	at   int // Where the text is written.
	from int // Where the name gets it.

	start int // Where its statement starts.
}

var (
	// if bits is None: bits = 2048, and if (!bits) { bits = 2048; }. It ends before the 2048.
	fallbackBranch = regexp.MustCompile(`^if\s*\(?\s*(?:(?:!|not\s+)([A-Za-z_][\w.]*)|([A-Za-z_][\w.]*)\s*(?:={2,3}\s*(?:null|undefined|0|""|''|None)|is\s+(?:None|null)))\s*\)?\s*[:{]?\s*([A-Za-z_][\w.]*)\s*=\s*`)
	// A value that says the same at another place of the file: 2048, "sha256" or hashes.SHA256().
	plainFallback = regexp.MustCompile(`^(?:[\w.]+(?:\(\))?|"[^"\\]*"|'[^'\\]*')`)

	tableStart = regexp.MustCompile(`(?m)^[ \t]*(?:export[ \t]+)?(?:(?:const|let|var|(?:(?:public|private|internal|protected|static|readonly)[ \t]+)+[\w.<>, \t]*?[>\w])[ \t]+)?(\w+)[ \t]*(?::[^=\r\n]{0,200})?=[ \t]*(?:Object\.freeze\(|new(?:[ \t]*\([^()\r\n]{0,80}\)|[ \t]+[\w.<>, \t]{1,80}(?:\([^()\r\n]{0,80}\))?)?\s*)?\{`)
	tableValue = regexp.MustCompile(`^(?:[\w.]+(?:\([\w.,= ]*\))?|"[^"\\]*"|'[^'\\]*'|new[ \t]+[\w.]+\([\w.,= ]*\))$`)
)

// fallbacks gives what the functions of a file take instead of nothing.
func (file *projectFile) fallbacks() []valueFallback {
	if file.instead != nil {
		return file.instead
	}
	if file.language == "go" { // There they are read with the syntax.
		return nil
	}
	file.instead = []valueFallback{}
	text := file.masked
	add := func(name []byte, at, from, start int) {
		plain := plainFallback.Find(text[at:])
		if len(plain) == 0 || !file.starts[from] {
			return
		}
		rest := bytes.TrimLeft(text[at+len(plain):], " \t")
		if len(rest) == 0 || strings.IndexByte("};\r\n", rest[0]) >= 0 || rest[0] == '#' && file.language == "python" {
			file.instead = append(file.instead, valueFallback{name: string(name), text: string(plain), at: at, from: from, start: start})
		}
	}
	each := func(sign string, use func(at int)) {
		for at := 0; ; at += len(sign) {
			next := bytes.Index(text[at:], []byte(sign))
			if next < 0 {
				return
			}
			at += next
			use(at)
		}
	}
	each("if", func(at int) {
		if at > 0 && sourceWord(text[at-1]) || at+2 < len(text) && sourceWord(text[at+2]) {
			return
		}
		if match := fallbackBranch.FindSubmatchIndex(text[at:]); match != nil {
			name, asked := text[at+match[6]:at+match[7]], max(match[2], match[4])
			if bytes.Equal(name, text[at+asked:at+max(match[3], match[5])]) {
				add(name, at+match[1], at+match[6], at)
			}
		}
	})
	signs := []string{"||", "??"} // bits = bits || 2048, and bits ??= 2048
	if file.language == "python" {
		signs = []string{"or"}
	}
	for _, sign := range signs {
		each(sign, func(at int) {
			end := at + len(sign)
			if sign == "or" && (at == 0 || sourceWord(text[at-1]) || end < len(text) && sourceWord(text[end])) {
				return
			}
			from, name := nameBefore(text, at)
			if end < len(text) && text[end] == '=' {
				end++
			} else {
				before := bytes.TrimRight(text[:from], " \t\r\n")
				if len(before) == 0 || before[len(before)-1] != '=' {
					return
				}
				start, same := nameBefore(text, len(before)-1)
				if !bytes.Equal(name, same) {
					return
				}
				from = start
			}
			for end < len(text) && strings.IndexByte(" \t\r\n", text[end]) >= 0 {
				end++
			}
			if len(name) != 0 {
				add(name, end, from, from)
			}
		})
	}
	slices.SortStableFunc(file.instead, func(a, b valueFallback) int { return a.from - b.from })
	return file.instead
}

// nameBefore reads the name that ends before a place, as options.bits.
func nameBefore(text []byte, at int) (int, []byte) {
	for at > 0 && strings.IndexByte(" \t\r\n", text[at-1]) >= 0 {
		at--
	}
	start := at
	for start > 0 && (sourceWord(text[start-1]) || text[start-1] == '.') {
		if start--; at-start > longestName {
			return at, nil
		}
	}
	return start, text[start:at]
}

// always says if a statement in a function runs each time, and not only in a
// branch of it or in another function.
func (function *projectFunction) always(at int) bool {
	file := function.file
	switch file.language {
	case "go":
		return true // Only such ones are kept.
	case "python":
		first := function.body
		for first < function.to && (file.text[first] == ' ' || file.text[first] == '\t' || file.text[first] == '\r' || file.text[first] == '\n' || !file.starts[first]) {
			first++
		}
		line := bytes.LastIndexByte(file.masked[:at], '\n') + 1
		return len(bytes.TrimSpace(file.masked[line:at])) == 0 && file.values().width(at) == file.values().width(first)
	}
	body := function.body
	if body < len(file.masked) && file.masked[body] == '{' {
		body++
	}
	if file.depthAt(at) != file.depthAt(body) {
		return false
	}
	before := at
	for before > 0 && strings.IndexByte(" \t\r\n", file.masked[before-1]) >= 0 {
		before--
	}
	if before == 0 || strings.IndexByte(";{}", file.masked[before-1]) >= 0 {
		return true
	}
	if bytes.IndexByte(file.masked[before:at], '\n') < 0 || before > 3 && string(file.masked[before-4:before]) == "else" {
		return false
	}
	if file.masked[before-1] != ')' {
		return true // Without a ; at the end of the line before.
	}
	for depth, start := 0, before-1; start >= max(0, before-longestName); start-- { // if (legacy)
		switch file.masked[start] {
		case ')':
			depth++
		case '(':
			if depth--; depth == 0 {
				_, word := nameBefore(file.masked, start)
				return !controls[string(word)]
			}
		}
	}
	return false
}

// depthAt says how many { are open at a place.
func (file *projectFile) depthAt(at int) int {
	if file.braces == nil {
		file.braces = [][2]int{{-1, 0}}
		for i, c := range file.masked {
			if (c == '{' || c == '}') && file.starts[i] {
				depth := file.braces[len(file.braces)-1][1] + 1
				if c == '}' {
					depth -= 2
				}
				file.braces = append(file.braces, [2]int{i, depth})
			}
		}
	}
	next, _ := slices.BinarySearchFunc(file.braces, at, func(one [2]int, at int) int { return one[0] - at })
	return file.braces[next-1][1]
}

// instead gives what this function takes instead of nothing, by name. A name
// with two of them is left out.
func (function *projectFunction) instead() map[string]valueFallback {
	if function.takesInstead != nil {
		return function.takesInstead
	}
	function.takesInstead = map[string]valueFallback{}
	twice := map[string]bool{}
	list := function.file.fallbacks()
	first, _ := slices.BinarySearchFunc(list, function.body, func(one valueFallback, at int) int { return one.from - at })
	for _, one := range list[first:] {
		if one.from >= function.to {
			break
		}
		if !function.always(one.start) {
			continue
		}
		if _, known := function.takesInstead[one.name]; known {
			twice[one.name] = true
		}
		function.takesInstead[one.name] = one
	}
	for name := range twice {
		delete(function.takesInstead, name)
	}
	return function.takesInstead
}

// emptyValue moves past a value that is the same as none.
func emptyValue(c *sourceCursor) bool {
	switch token := c.next(); token.kind {
	case wordToken:
		switch c.word(token) {
		case "None", "null", "undefined", "nil", "0", "default":
			return true
		}
	case stringToken:
		return token.end-token.start == 2
	case '{':
		return c.language != "csharp" && c.accept('}')
	}
	return false
}

// instead reads what stands after a name when it can be empty: the "sha256" in
// method || "sha256". It gives where that starts and ends.
func (file *projectFile) insteadOf(c sourceCursor) (start, end int, found bool) {
	switch sign := c.next(); {
	case c.language == "python":
		if sign.kind != wordToken || c.word(sign) != "or" {
			return 0, 0, false
		}
	case sign.kind == '?' && c.follows(sign, '?') || sign.kind == '|' && c.follows(sign, '|') && c.language == "typescript":
		c.next()
	default:
		return 0, 0, false
	}
	start = c.peek().start
	for depth := 0; ; {
		token := c.peek()
		if token.kind == 0 || depth == 0 && (strings.IndexByte(",)]};:", token.kind) >= 0 || token.kind == lineToken) {
			break
		}
		if end != 0 && bytes.IndexByte(file.text[end:token.start], '\n') >= 0 {
			if depth != 0 {
				return 0, 0, false
			}
			break // Without a ; at the end.
		}
		c.next()
		switch end = token.end; token.kind {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case wordToken, stringToken, '.', '|', '?', ',':
		default:
			if depth == 0 {
				return 0, 0, false
			}
		}
	}
	return start, end, end > start
}

// table finds where the entries of a table of the file start, when it has the
// same ones all the time.
func (file *projectFile) table(name string, function *projectFunction) (int, bool) {
	if file.tables == nil {
		file.tables = map[string]int{}
		file.tableAt = map[string]int{}
		for _, match := range tableStart.FindAllSubmatchIndex(file.masked, -1) {
			if !file.starts[match[2]] {
				continue
			}
			name := string(file.masked[match[2]:match[3]])
			if _, twice := file.tables[name]; twice {
				file.tables[name] = -1
			} else {
				file.tables[name], file.tableAt[name] = match[1], match[2]
			}
		}
	}
	at, found := file.tables[name]
	return at, found && at >= 0 && file.steady(name, file.tableAt[name], function)
}

// entry gives what a table has under a key, which is a text such as "P-256" or
// a name such as Curve.P256.
func (file *projectFile) entry(ctx context.Context, table, key string, at int) (string, bool) {
	entries, known := file.entries[table]
	if !known {
		entries = file.entriesAt(ctx, at)
		file.keepEntries(table, entries)
	}
	value := entries[tableKey(key)]
	return value, value != ""
}

func (file *projectFile) keepEntries(table string, entries map[string]string) {
	if file.entries == nil {
		file.entries = map[string]map[string]string{}
	}
	file.entries[table] = entries
}

// tableKey writes 'P-256' as "P-256".
func tableKey(text string) string {
	if len(text) > 1 && text[0] == '\'' {
		return `"` + text[1:len(text)-1] + `"`
	}
	return text
}

// entriesAt reads a table from its first entry on. An entry whose value says
// no method, or a key that is there twice, has an empty value.
func (file *projectFile) entriesAt(ctx context.Context, at int) map[string]string {
	entries := map[string]string{}
	c := file.cursor(ctx, at)
	c.depth = 1
	for {
		token := c.next()
		wrapped := false
		if c.language == "csharp" && (token.kind == '[' || token.kind == '{') { // ["P-256"] = ..., and { "P-256", ... }
			wrapped = token.kind == '{'
			token = c.next()
		}
		if token.kind == '.' || token.kind == '*' || token.kind == '[' {
			return nil // ...others can give every key another value, and [name] too.
		}
		if token.kind != wordToken && token.kind != stringToken {
			return entries
		}
		text := c.word(token)
		if token.kind == wordToken {
			if text, _, _ = c.dotted(token); c.language == "typescript" {
				text = `"` + text + `"`
			}
		}
		if c.language == "csharp" && !wrapped {
			if !c.accept(']') || !c.accept('=') {
				return entries
			}
		} else if !c.accept(':') && !(wrapped && c.accept(',')) {
			return entries
		}
		start, end := c.peek().start, 0
		for depth := 0; ; {
			next := c.peek()
			if next.kind == 0 {
				return entries
			}
			if depth == 0 && (next.kind == ',' || next.kind == '}') {
				break
			}
			c.next()
			if next.kind != lineToken {
				end = next.end
			}
			switch next.kind {
			case '(', '[', '{':
				depth++
			case ')', ']', '}':
				depth--
			}
		}
		value := ""
		if end > start && end-start <= longestName && tableValue.Match(file.text[start:end]) {
			value = string(file.text[start:end])
		}
		if _, twice := entries[tableKey(text)]; twice {
			value = ""
		}
		entries[tableKey(text)] = value
		if wrapped {
			c.accept('}')
		}
		if !c.accept(',') {
			return entries
		}
	}
}

// looksUp reads [name] or .get(name) after the name of a table, and gives the
// entry when the caller gives its key.
func (file *projectFile) looksUp(ctx context.Context, function *projectFunction, table string, c sourceCursor, pick func(name string) *fileValue) (string, int, bool) {
	if next := c.peek().kind; next != '[' && next != '.' {
		return "", 0, false
	}
	closing := byte(']')
	if !c.accept('[') {
		if !c.accept('.') || !c.acceptWord("get") || !c.accept('(') {
			return "", 0, false
		}
		closing = ')'
	}
	token := c.next()
	if token.kind != wordToken {
		return "", 0, false
	}
	name, _, _ := c.dotted(token)
	value := pick(name)
	if value == nil || isLeftOut(value.text) {
		return "", 0, false
	}
	if closing == ')' && c.peek().kind == ',' { // CURVES.get(name, DEFAULT)
		for depth := 0; depth > 0 || c.peek().kind != ')'; {
			switch c.next().kind {
			case 0:
				return "", 0, false
			case '(', '[', '{':
				depth++
			case ')', ']', '}':
				depth--
			}
		}
	}
	end := c.peek().end
	if !c.accept(closing) {
		return "", 0, false
	}
	at, found := file.table(table, function)
	if !found {
		return "", 0, false
	}
	text, found := file.entry(ctx, table, value.text, at)
	return text, end, found
}

// givenTexts gives the values that a function can use, with those that it takes
// instead of nothing.
func (file *projectFile) givenTexts(function *projectFunction, values []givenValue) (list []givenValue) {
	for _, one := range values {
		if function.changes(one.name) {
			continue
		}
		list = append(list, one)
		if !isLeftOut(one.text) {
			continue
		}
		for name, other := range function.instead() {
			if part, inside := strings.CutPrefix(name, one.name+"."); (name == one.name || inside && !hasPart(one.text, part)) && !function.changes(name) {
				list = append(list, givenValue{name: name, text: other.text, from: file.at, line: file.line(other.at), known: true})
			}
		}
	}
	for _, one := range function.parameters {
		for _, part := range one.taken { // const { bits = 2048 } = options
			if function.changes(part.name) || part.rest {
				continue
			}
			value, known := handedOn(list, one.name+"."+part.outside)
			if known && isLeftOut(value.text) {
				value, known = file.without(part)
			}
			if known {
				value.name = part.name
				list = append(list, value)
			}
		}
	}
	return list
}

// handedOn finds what a call gives for a name such as bits or options.bits.
func handedOn(values []givenValue, of string) (givenValue, bool) {
	whole, part, dotted := strings.Cut(of, ".")
	for _, one := range slices.Backward(values) {
		if one.name == of {
			return one, true
		}
	}
	if dotted {
		for _, one := range values {
			if one.name == whole && isLeftOut(one.text) && !hasPart(one.text, part) {
				one.text = leftOut
				return one, true
			}
		}
	}
	return givenValue{}, false
}

// goFallback notes if bits == 0 { bits = 2048 }.
func (r *goProjectReader) goFallback(one *ast.IfStmt, excused map[ast.Node]bool) {
	check, plain := one.Cond.(*ast.BinaryExpr)
	if !plain || check.Op != token.EQL || one.Else != nil || len(one.Body.List) != 1 {
		return
	}
	change, plain := one.Body.List[0].(*ast.AssignStmt)
	if !plain || change.Tok != token.ASSIGN || len(change.Lhs) != 1 || len(change.Rhs) != 1 || !goEmpty(check.Y) {
		return
	}
	name := goCallee(change.Lhs[0], 0)
	if name == "" || strings.Contains(name, "(") || name != goCallee(check.X, 0) {
		return
	}
	start, end := r.at(change.Rhs[0].Pos()), r.at(change.Rhs[0].End())
	text := string(r.file.text[start:end])
	if plainFallback.FindString(text) != text {
		return
	}
	excused[change] = true
	r.file.instead = append(r.file.instead, valueFallback{name: name, text: text, at: start, from: r.at(change.Pos())})
}

// goEmpty says if a value is the same as none in Go.
func goEmpty(value ast.Expr) bool {
	switch one := value.(type) {
	case *ast.Ident:
		return one.Name == "nil"
	case *ast.BasicLit:
		return one.Value == "0" || one.Value == `""`
	}
	return false
}

// goMaker notes a function such as NewSigner that puts what it is given into
// the fields of the object that it makes: &Signer{hash: hash}.
func (r *goProjectReader) goMaker(function *projectFunction) {
	ast.Inspect(function.node.Body, func(node ast.Node) bool {
		made, plain := node.(*ast.CompositeLit)
		if !plain {
			return true
		}
		of, plain := made.Type.(*ast.Ident)
		if !plain || function.names[of.Name] != nil {
			return true
		}
		for _, element := range made.Elts {
			pair, plain := element.(*ast.KeyValueExpr)
			if !plain {
				break
			}
			field, plain := pair.Key.(*ast.Ident)
			if !plain {
				break
			}
			class := r.class(of.Name)
			if class.sets == nil {
				class.sets = map[string]string{}
			}
			if _, twice := class.sets[field.Name]; twice {
				class.sets[field.Name] = ""
				continue
			}
			class.sets[field.Name] = ""
			name, plain := pair.Value.(*ast.Ident)
			if !plain || !slices.ContainsFunc(function.parameters, func(one projectParameter) bool { return one.name == name.Name }) {
				continue
			}
			if class.maker == nil || class.maker == function {
				class.maker, class.sets[field.Name] = function, name.Name
			}
		}
		return true
	})
}

// goParts reads the fields in keys.Options{Bits: 2048}.
func goParts(value ast.Expr) (fields []*ast.KeyValueExpr, whole bool) {
	if pointer, plain := value.(*ast.UnaryExpr); plain && pointer.Op == token.AND {
		value = pointer.X
	}
	made, plain := value.(*ast.CompositeLit)
	if !plain {
		return nil, false
	}
	switch made.Type.(type) {
	case *ast.Ident, *ast.SelectorExpr:
	default:
		return nil, false
	}
	for _, element := range made.Elts {
		pair, plain := element.(*ast.KeyValueExpr)
		if !plain {
			return nil, false
		}
		if _, plain := pair.Key.(*ast.Ident); !plain {
			return nil, false
		}
		fields = append(fields, pair)
	}
	return fields, true
}

// goEntry gives what a table has under a key: map[string]elliptic.Curve{"P-256": elliptic.P256()}.
func (file *projectFile) goEntry(function *projectFunction, table, key string) (string, bool) {
	if function.names[table] != nil || len(file.writes()[table])+len(file.writes()[table+"."]) != 0 {
		return "", false
	}
	entries, known := file.entries[table]
	if list := file.goTables[table]; list != nil && !known {
		entries = map[string]string{}
		for _, element := range list.Elts {
			pair, plain := element.(*ast.KeyValueExpr)
			if !plain {
				break
			}
			value := file.text[int(pair.Value.Pos())-file.base : int(pair.Value.End())-file.base]
			if len(value) > longestName || !tableValue.Match(value) {
				value = nil
			}
			entries[string(file.text[int(pair.Key.Pos())-file.base:int(pair.Key.End())-file.base])] = string(value)
		}
		file.keepEntries(table, entries)
	}
	value := entries[key]
	return value, value != ""
}

// settingNames are the settings that take a version of TLS. A function that
// sets one to what it is given has no finding of its own to start from.
var settingNames = [][]byte{[]byte("minVersion"), []byte("MinVersion"), []byte("maxVersion"), []byte("MaxVersion"), []byte("minimum_version"),
	[]byte("maximum_version"), []byte("ssl_version"), []byte("secureProtocol"), []byte("SslProtocols"), []byte("set_ciphers")}

// settingLines gives the lines that set one of them to a name.
func settingLines(content []byte) (lines []int) {
	var places []int
	for _, name := range settingNames {
		for at := 0; ; {
			next := bytes.Index(content[at:], name)
			if next < 0 {
				break
			}
			start := at + next
			at = start + len(name)
			rest := bytes.TrimLeft(content[at:min(len(content), at+64)], " \t")
			if len(rest) == 0 || strings.IndexByte("=:(,}", rest[0]) < 0 {
				continue
			}
			if rest[0] != ',' && rest[0] != '}' { // { minVersion } gives a name, too.
				if rest = bytes.TrimLeft(rest[1:], " \t"); len(rest) == 0 || !sourceWord(rest[0]) || rest[0] >= '0' && rest[0] <= '9' {
					continue
				}
			}
			places = append(places, start)
		}
	}
	slices.Sort(places)
	line, last := 1, 0
	for _, place := range places {
		line, last = line+bytes.Count(content[last:place], []byte("\n")), place
		lines = append(lines, line)
	}
	return slices.Compact(lines)
}
