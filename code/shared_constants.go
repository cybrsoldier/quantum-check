// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"cmp"
	"context"
	"regexp"
	"slices"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

// A size or a method can stand in one file, and the call that uses it in
// another one: rsa.generate_private_key(65537, KEY_SIZE), or
// jwt.encode(claims, key, settings.ALGORITHM). Each file adds its constants
// here when it is read. A file with a call whose method is not clear waits
// until all others are read, and looks here then.

// An outsideConstant is a name with a value that other files can use.
type outsideConstant struct {
	file   string // Its name in the folder.
	owner  string // The class, enum or table it stands in, or "".
	root   string // The outermost one of those.
	value  string // As it is written there, or "" when that says nothing.
	open   bool   // It can also have another value, as in getenv("ALG", "RS256").
	put    bool   // Another line gives it this value: sizes.LARGE = 1024.
	fixed  bool   // Nothing can give it another one.
	sure   bool   // It counts in any case, and not in one branch only.
	gone   bool   // #undef BITS
	handed bool   // It stands in what a script hands on: exports.BITS = 1024.
	test   bool
	line   int
	mark   commentMark // Of that line.
}

type sharedConstants struct {
	scan  *scanner
	named map[string][]outsideConstant // By the language and the name.
	count int

	changing map[string][]outsideConstant // What gives a constant another value, by the same.
	changed  int
	heirs    map[string][]string // The classes that come from one, by the language and its name.
	settings map[string]bool     // Those that come from BaseSettings.
	owned    map[string]bool     // What these have: the language, the class and the name.
	classes  int

	usings []string // The namespaces that all files of C# see, once all are read.

	ready bool // All files are read.
	looks int
	left  map[choiceGap]map[string]bool // Files with values that are not in the report.

	files    map[string]*sharedFile
	order    []string            // The same in the order in which they were read.
	byStem   map[string][]string // By their name without the folder and the ending.
	index    *projectIndex       // To find what an import names.
	listed   bool                // Files that the check was not asked for are there too.
	programs map[string]bool     // Folders with a program of their own.
}

// total is what all files may have together. What is looked at for the constants
// goes with it.
func (c *sharedConstants) total() int {
	if c.scan == nil {
		return int(Defaults().MaxTotalBytes)
	}
	return int(min(c.scan.options.MaxTotalBytes, 1<<50))
}

// mostLooks is how many constants are compared with the names that are looked
// for, in all files together. Only a folder that is made for it has so many of
// the same name.
func (c *sharedConstants) mostLooks() int { return c.total() / 32 }

// full says if there are more constants than are kept. Those of the files that
// come last are not known then, and their calls stay as they are.
func (c *sharedConstants) full(count int) bool { return count >= c.total()/2048 }

// waitingRoom is how many bytes the files may have that wait together. The
// others do not wait.
func (c *sharedConstants) waitingRoom() int64 { return int64(c.total() / 8) }

// A waitingFile has a call whose value can stand in a file that is not read yet.
type waitingFile struct {
	name   string
	look   func(s *scanner) // Reads it again. A helper can do that, too. It is nil for a file that only this scanner can read.
	finish func()
	job    *sideJob
	usings []string // In C#: global using Acme.Keys;
}

// waits says if the file is worth another look when all files are read.
func (s *scanner) waits(name, language string, content, text, values []byte) bool {
	size := len(content)
	if !sameText(text, content) {
		size += len(text)
	}
	if !sameText(values, text) {
		size += len(values)
	}
	if s.shared.ready || s.only != "" || sharedFamily(language) == "" {
		return false
	}
	if s.waitingBytes+int64(size) > s.shared.waitingRoom() {
		s.shared.leaves(name, choicesOutside)
		return false
	}
	s.waitingBytes += int64(size)
	return true
}

// finishWaiting goes on with the files that have waited.
func (s *scanner) finishWaiting() {
	s.shared.ready, s.waited = true, len(s.waiting) != 0
	s.shared.isSettings("python", "BaseSettings") // It is found out once.
	s.shared.usings = slices.Clone(s.project.usings)
	for _, one := range s.waiting {
		s.shared.usings = append(s.shared.usings, one.usings...)
	}
	if s.listed != nil { // Then more files are read when one needs them.
		s.crew.end()
		s.crew = nil
	}
	s.crew.allRead(s)
	started := 0
	for i := range s.waiting {
		for ; s.crew != nil && started < min(i+s.crew.ahead(), len(s.waiting)); started++ {
			if look := s.waiting[started].look; look != nil {
				s.waiting[started].job = s.aside(look)
			}
		}
		s.finishOne(s.waiting[i])
		s.waiting[i] = waitingFile{} // It can go from memory.
	}
	s.waiting = nil
}

// comes notes that something can be found in a file, in the order of the files.
func (s *scanner) comes(locator string) {
	if s.order == nil {
		s.order = map[string]int{}
	}
	if s.order[locator] == 0 {
		s.order[locator] = len(s.order) + 1
	}
}

// inOrder puts what was found in the order of the files again, because those
// that have waited came last.
func (s *scanner) inOrder() {
	if !s.waited {
		return
	}
	for _, list := range [][]engine.Observation{s.run.Observations, s.names, s.inventory} {
		type placed struct {
			at   int
			item engine.Observation
		}
		all, at := make([]placed, len(list)), 0
		for i, item := range list {
			if order := s.order[item.Locator]; order != 0 {
				at = order
			}
			all[i] = placed{at, item}
		}
		slices.SortStableFunc(all, func(a, b placed) int { return cmp.Compare(a.at, b.at) })
		for i, one := range all {
			list[i] = one.item
		}
	}
	s.run.Number()
}

func (s *scanner) finishOne(one waitingFile) {
	if !panicsEndScan {
		defer func() {
			if recover() != nil {
				s.run.Skip(s.locator(one.name), readerFailed)
			}
		}()
	}
	if one.job != nil {
		s.finishJob(one.job)
	}
	one.finish()
}

// sharedFamily joins the languages whose files use each other.
func sharedFamily(language string) string {
	switch language {
	case "javascript", "typescript":
		return "script"
	case "java", "kotlin":
		return "java"
	case "python", "go", "csharp", "c", "php", "rust", "ruby", "swift":
		return language
	}
	return ""
}

// A sharedBlock is what a line is in: a class, a table, or a function.
type sharedBlock struct {
	indent int
	name   string
	kind   byte // c for a class, e for an enum, t for a table, f for a function, v for var ( in Go.
	at     int  // Its line.
	body   int  // How far its first line is moved in.
	test   bool
	open   bool // The settings of the machine can give all of it another value.
	heir   bool // It comes from another class.
}

var (
	sharedClasses = wordSet("class struct enum interface object module namespace extension trait record")
	sharedFixed   = wordSet("const final readonly val constexpr static")
	sharedOpens   = regexp.MustCompile(`(?i)env|config|setting|option|flag|param|input`)
	sharedNumber  = regexp.MustCompile(`^[0-9][0-9_]{1,8}(?:[uUlL]{1,3}|[ui](?:8|16|32|64|size))?$`)
	sharedText    = regexp.MustCompile(`^(?:"[\w\-+./:@ ]{1,60}"|'[\w\-+./:@ ]{1,60}')$`)
	sharedPath    = regexp.MustCompile(`^[A-Za-z_]\w*(?:(?:\.|::)[A-Za-z_]\w*){0,5}(?:\(\))?$`)
	sharedBase    = regexp.MustCompile(`^(?:Number\.)?(?:parseInt|int|Integer\.(?:parseInt|valueOf|decode))\((.*),\s*(?:base\s*=\s*)?(?:2|8|10|16)\s*\)$`)
	sharedCount   = regexp.MustCompile(`^(?:(?:Number\.)?parseInt|Number|int|Int|Integer|Integer\.(?:parseInt|valueOf|decode)|int\.Parse|Convert\.ToInt32|intval)\s*\(`)
	sharedNamed   = regexp.MustCompile(`(?:\bdefault\w*\s*[=:]\s*|\|\||\?\?|\bor\s)\s*["'\w\-+./:]+\s*\)*$`)
	sharedDefault = regexp.MustCompile(`(?:[(,:=]|\|\||\?\?|\bor)\s*("[\w\-+./:]{1,60}"|'[\w\-+./:]{1,60}'|[0-9][0-9_]{1,8})\s*\)*$`)
)

// read keeps the constants of a file. It looks at each line alone, and at how
// far the line is moved in to know what it is a part of.
func (c *sharedConstants) read(ctx context.Context, name, language, where string, content []byte) {
	family := sharedFamily(language)
	if family == "" || where == "vendored" {
		return
	}
	file := c.about(name, family, where, content)
	if file.read = true; c.full(c.count) {
		c.leaves(name, choicesOutside)
		return
	}
	var blocks []sharedBlock
	marks := commentMarks(ctx, content, language)
	lines, start, checked := 0, 0, false
	var code []bool // Where code is, in a file that can have constants in a comment.
	isCode := func() bool {
		if !checked {
			if checked = true; hides(content, family) {
				_, code = codeOnly(ctx, content, family)
			}
		}
		return start >= len(code) || code[start]
	}
	var changes []nameChange     // In this file.
	globals := map[string]bool{} // In Python, the names of the module that a function sets.
	var keys []nameChange        // The constants that it has.
	branches := 0                // #if, in C
	testNext := false            // The next line is for tests only.
	keep := func(key, value string, open, fixed, sure bool) {
		if !isCode() {
			return
		}
		one := outsideConstant{file: name, open: open, test: where != "" || testNext, value: value, line: lines, mark: marks[lines], fixed: fixed, sure: sure}
		owner, last, dotted := cutLast(key)
		for _, block := range blocks {
			if block.kind == 'f' && !dotted {
				return
			}
			one.test, one.open = one.test || block.test, one.open || block.open
			if one.handed = one.handed || block.kind == 't' && block.name == ""; block.name != "" {
				if one.root == "" {
					one.root = block.name
				}
				one.owner = block.name
			}
		}
		if dotted { // keys.BITS = 1024, from any place
			if family == "script" && (owner == "exports" || owner == "module.exports" || owner == "global" || owner == "globalThis" || owner == "window") {
				owner, one.handed = "", true
			}
			one.owner, one.root, key = owner, owner, last
		}
		if c.named == nil {
			c.named = map[string][]outsideConstant{}
		}
		list := c.named[family+"\x00"+key]
		for i := len(list) - 1; i >= max(0, len(list)-2*mostOutside) && list[i].file == name; i-- {
			switch other := &list[i]; {
			case other.owner != one.owner || other.root != one.root:
			case sure && family != "c": // The value before it is gone.
				list = slices.Delete(list, i, i+1)
			case other.value == one.value && other.open == one.open && other.test == one.test:
				other.mark = bothMarks(other.mark, one.mark)
				return
			}
		}
		if one.gone = family == "c" && value == "" && !open; one.handed && value == key && family == "script" { // exports.BITS = BITS
			return
		}
		if !c.full(c.count) {
			c.count++
			keys = append(keys, nameChange{name: family + "\x00" + key, line: lines})
			c.named[family+"\x00"+strings.Clone(key)] = append(list, one)
		}
	}
	next := 0
	for line := range bytes.Lines(content) {
		if lines++; lines%4096 == 0 && ctx.Err() != nil {
			return
		}
		text := bytes.TrimLeft(line, " \t")
		indent := len(line) - len(text)
		start, next = next+indent, next+len(line)
		text = bytes.TrimRight(text, " \t\r\n")
		if len(text) == 0 {
			continue
		}
		for len(blocks) != 0 && blocks[len(blocks)-1].indent >= indent && !(len(text) == 1 && text[0] == '{') {
			if blocks[len(blocks)-1].kind == 'f' {
				clear(globals)
			}
			blocks = blocks[:len(blocks)-1]
		}
		if len(text) > 400 {
			continue
		}
		perhaps := false
		if family == "python" {
			text, perhaps = afterColon(text)
		}
		if text[0] == '#' && family == "c" {
			rest := bytes.TrimLeft(text[1:], " \t")
			word := rest[:len(rest)-len(bytes.TrimLeft(rest, "abcdefghijklmnopqrstuvwxyz"))]
			switch rest = bytes.TrimSpace(rest[len(word):]); string(word) {
			case "if", "ifdef", "ifndef":
				branches++
			case "endif":
				branches--
			case "define":
				if end := bytes.IndexAny(rest, " \t"); end > 0 && canBeName(rest[:end]) {
					value, open := sharedValue(string(rest[end:]), family)
					keep(string(rest[:end]), value, open, true, branches == 0)
				}
			case "undef":
				if canBeName(rest) {
					keep(string(rest), "", false, true, branches == 0)
				}
			}
			continue
		}
		if text[0] == '}' || text[0] == ')' || text[0] == ']' {
			continue
		}
		if family == "rust" && text[0] == '#' { // #[cfg(test)], for what comes next.
			testNext = testNext || bytes.Contains(text, []byte("test")) && !bytes.Contains(text, []byte("not(test"))
			continue
		}
		around := sharedBlock{}
		if len(blocks) != 0 {
			if around = blocks[len(blocks)-1]; around.body == 0 {
				blocks[len(blocks)-1].body, around.body = indent, indent
			}
		}
		if around.heir && around.kind != 'f' {
			c.hasOwn(family, around.name, text)
		}
		if family == "python" {
			if rest, found := bytes.CutPrefix(text, []byte("global ")); found {
				for one := range strings.SplitSeq(string(rest), ",") {
					globals[strings.TrimSpace(one)] = true
				}
				continue
			}
			if bytes.HasPrefix(text, []byte("from ")) || bytes.HasPrefix(text, []byte("import ")) {
				file.later = true
				continue
			}
			if bytes.HasPrefix(text, []byte("if __name__")) { // Only when the file is the program.
				blocks = append(blocks, sharedBlock{indent: indent, kind: 'f', at: lines})
				continue
			}
		}
		if len(text) == 1 && text[0] == '{' { // Below the name of a class or a function.
			if len(blocks) == 0 || blocks[len(blocks)-1].indent != indent {
				blocks = append(blocks, sharedBlock{indent: indent, kind: 'f', at: lines})
			}
			continue
		}
		if rest, block, found := sharedHead(text, indent, family); found {
			block.at, block.test = lines, testNext
			if testNext = false; block.kind == 'c' && block.name != "" {
				if bases := basesOf(text, block.name, family); len(bases) != 0 {
					block.heir, block.open = true, slices.Contains(bases, "BaseSettings")
					c.inherits(family, block.name, bases)
				}
			}
			if block.kind == 'c' && len(rest) != 0 { // class Names { const HASH = 'sha1'; }
				blocks = append(blocks, block)
				for part := range bytes.SplitSeq(bytes.TrimRight(rest, "} "), []byte(";")) {
					part = bytes.TrimSpace(part)
					if block.heir && len(part) != 0 {
						c.hasOwn(family, block.name, part)
					}
					if key, value, open, known := sharedLine(part, family, block); known {
						keep(key, value, open, staysFixed(part, family, block), false)
					}
				}
				blocks = blocks[:len(blocks)-1]
				if isCode() {
					c.changes(name, family, string(rest), lines, false, marks[lines], func(change nameChange, _ bool) { changes = append(changes, change) })
				}
				continue
			}
			blocks = append(blocks, block)
			continue
		}
		if around.kind == 't' && (bytes.HasPrefix(text, []byte("...")) || bytes.HasPrefix(text, []byte("**"))) { // It can have the same names.
			for i := len(keys) - 1; i >= 0 && keys[i].line > around.at; i-- {
				for list, at := c.named[keys[i].name], 0; at < len(list); at++ {
					if list[at].file == name && list[at].line == keys[i].line {
						list[at].open = true
					}
				}
			}
			continue
		}
		if (family == "python" || family == "script" || family == "ruby") && bytes.IndexByte(text, '(') > 0 && isCode() {
			c.loosens(name, family, text, lines, marks[lines])
		}
		direct := !perhaps && (indent == 0 || around.kind == 'c' && indent == around.body)
		if around.kind != 't' && bytes.IndexByte(text, '=') >= 0 && isCode() && c.changes(name, family, string(text), lines, around.kind == 'f', marks[lines], func(change nameChange, adds bool) {
			if change.class != "" { // self.bits = 1024
				change.class = ""
				for _, block := range blocks {
					if block.kind == 'c' {
						change.class = block.name
					}
				}
				if change.class != "" {
					changes = append(changes, change)
				}
			} else if family != "python" || globals[change.name] || adds && around.kind != 'f' {
				changes = append(changes, change)
			}
		}) || around.kind == 'f' {
			testNext = false
			continue
		}
		if key, value, open, known := sharedLine(text, family, around); known {
			keep(key, value, open, staysFixed(text, family, around), direct && family == "python")
		}
		testNext = false
	}
	for _, change := range changes {
		c.changesOwn(family, name, change, marks[change.line])
	}
}

func cutLast(name string) (before, last string, found bool) {
	at := strings.LastIndexAny(name, ".:")
	if at < 0 {
		return "", name, false
	}
	return strings.TrimRight(name[:at], ":"), name[at+1:], true
}

// sharedHead reads a line that starts a class, a table or a function. rest is
// what comes after the { on the same line.
func sharedHead(text []byte, indent int, family string) (rest []byte, block sharedBlock, found bool) {
	last := text[len(text)-1]
	head, open := text, bytes.IndexByte(text, '{')
	if open >= 0 {
		head = text[:open]
	}
	words := bytes.FieldsFunc(head, func(c rune) bool {
		return !(c == '_' || c == '$' || c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z')
	})
	if family == "python" {
		if last != ':' && last != '{' && last != '(' && last != '[' {
			return nil, block, false
		}
		if len(words) != 0 && (string(words[0]) == "def" || string(words[0]) == "async") {
			return nil, sharedBlock{indent: indent, kind: 'f'}, true
		}
	}
	equals := bytes.IndexByte(head, '=')
	for i, word := range words {
		if i > 5 || equals >= 0 {
			break
		}
		if family == "java" && string(word) == "object" && i+1 == len(words) && equals < 0 && last == '{' { // companion object {
			return nil, sharedBlock{indent: indent, kind: 'c'}, true
		}
		if sharedClasses[string(word)] && i+1 < len(words) && !bytes.ContainsAny(head[:bytes.Index(head, word)], `"'(*/#`) {
			next := words[i+1]
			if string(word) == "enum" && (string(next) == "class" || string(next) == "struct") && i+2 < len(words) {
				next = words[i+2]
			}
			block = sharedBlock{indent: indent, name: string(next), kind: 'c'}
			if string(word) == "enum" || bytes.Contains(head, []byte("Enum")) {
				block.kind = 'e'
			}
			if open >= 0 && open+1 < len(text) && last == '}' {
				if block.kind == 'e' {
					return nil, block, true
				}
				return text[open+1:], block, true
			}
			return nil, block, true
		}
		if string(word) == "impl" || string(word) == "mod" && family == "rust" {
			return nil, sharedBlock{indent: indent, name: string(words[len(words)-1]), kind: 'c'}, true
		}
	}
	if last == '{' || last == '[' || last == '(' && (family == "python" || family == "php" || family == "go") {
		inside := bytes.TrimRight(text[:len(text)-1], " \t(")
		inside = bytes.TrimSuffix(bytes.TrimSuffix(inside, []byte("Object.freeze")), []byte("dict"))
		inside = bytes.TrimRight(inside, " \t")
		if name, table := bytes.CutSuffix(inside, []byte("=>")); table { // 'jwt' => [
			return nil, sharedBlock{indent: indent, name: lastName(name), kind: 't'}, true
		}
		if name, table := bytes.CutSuffix(inside, []byte("=")); table && !bytes.HasSuffix(name, []byte("=")) {
			if at := bytes.IndexByte(name, ':'); at > 0 && family != "php" { // const config: Config = {
				name = name[:at]
			}
			if given := lastName(name); given != "exports" {
				return nil, sharedBlock{indent: indent, name: given, kind: 't'}, true
			}
			return nil, sharedBlock{indent: indent, kind: 't'}, true
		}
		if name, table := bytes.CutSuffix(inside, []byte(":")); table && family != "go" { // jwt: {
			return nil, sharedBlock{indent: indent, name: lastName(name), kind: 't'}, true
		}
		if string(inside) == "return" && family == "php" || string(inside) == "export default" {
			return nil, sharedBlock{indent: indent, kind: 't'}, true
		}
		if family == "go" && string(inside) == "var" {
			return nil, sharedBlock{indent: indent, kind: 'v'}, true
		}
		if last == '(' && family != "python" {
			return nil, block, false
		}
		if last == '{' && family != "python" {
			return nil, sharedBlock{indent: indent, kind: 'f'}, true
		}
	}
	if family == "ruby" && len(words) != 0 && string(words[0]) == "def" && equals < 0 {
		return nil, sharedBlock{indent: indent, kind: 'f'}, true
	}
	return nil, block, false
}

// lastName is the last word of a text, also of one in quotes.
func lastName(text []byte) string {
	text = bytes.TrimRight(text, " \t\"'")
	at := len(text)
	for at > 0 && (sourceWord(text[at-1]) || text[at-1] == '$') {
		at--
	}
	return strings.TrimPrefix(string(text[at:]), "$")
}

// sharedLine reads one constant: NAME = value, NAME: Type = value, and in a
// table also name: value and 'name' => value.
func sharedLine(text []byte, family string, in sharedBlock) (name, value string, open, known bool) {
	if len(text) == 0 {
		return "", "", false, false
	}
	table, right := false, []byte(nil)
	left := text
	equals := bytes.IndexByte(text, '=')
	if in.kind == 't' {
		sign := bytes.IndexByte(text, ':')
		if family == "php" {
			sign = bytes.Index(text, []byte("=>")) + 1
		}
		if sign <= 0 {
			return "", "", false, false
		}
		table, left, right = true, bytes.TrimRight(text[:sign], " \t="), text[sign+1:]
		if quoted := bytes.Trim(left, `"'`); len(left)-len(quoted) == 2 {
			left = quoted
		}
		if !canBeName(left) {
			return "", "", false, false
		}
		name = string(left)
	} else {
		if equals <= 0 || equals+1 >= len(text) || text[equals+1] == '=' || text[equals+1] == '>' || text[equals+1] == '~' || bytes.IndexByte([]byte("=!<>+-*/%&|^:~?"), text[equals-1]) >= 0 {
			return "", "", false, false
		}
		left, right = bytes.TrimRight(text[:equals], " \t"), text[equals+1:]
		typed := false
		for i, c := range left {
			if c == ':' && family != "php" && family != "csharp" && family != "c" && !(i+1 < len(left) && left[i+1] == ':') && !(i > 0 && left[i-1] == ':') { // NAME: Type
				left, typed = bytes.TrimRight(left[:i], " \t"), true
				break
			}
			if !sourceWord(c) && bytes.IndexByte([]byte("$ \t<>[],.*?@:"), c) < 0 {
				return "", "", false, false
			}
		}
		words := strings.Fields(string(left))
		if len(words) == 0 || len(words) > 7 {
			return "", "", false, false
		}
		name = words[len(words)-1]
		changes := in.kind == 'v'
		if family == "go" {
			for len(words) > 1 && (words[0] == "const" || words[0] == "var") {
				changes = changes || words[0] == "var"
				words = words[1:]
			}
			name = words[0]
		}
		defer func() { open = open || changes }()
		name = strings.TrimPrefix(strings.TrimRight(name, "[]"), "$")
		_, last, _ := cutLast(name)
		if !canBeName([]byte(last)) {
			return "", "", false, false
		}
		fixed := constantName(last) || in.kind == 'e' || in.kind == 'c' && family == "python" && (typed || len(words) == 1) || family == "go" && (in.kind == 0 || in.kind == 'v')
		for _, word := range words[:len(words)-1] {
			if fixed = fixed || sharedFixed[word]; word == "private" || word == "fileprivate" {
				return "", "", false, false // No other file can use it.
			}
		}
		if !fixed || last != name && !constantName(last) {
			return "", "", false, false
		}
	}
	value, open = sharedValue(string(right), family)
	if table && value == "" {
		return "", "", false, false
	}
	return name, value, open, true
}

// constantName says if a name is written like that of a constant: KEY_SIZE.
func constantName(name string) bool {
	return len(name) > 1 && strings.ToUpper(name) == name && strings.ToLower(name) != name
}

// sharedValue gives a value that can stand in another file as it is written. Of
// one from the settings of the machine it gives what is used without them.
func sharedValue(text, family string) (value string, open bool) {
	text = strings.TrimSpace(text)
	marks := []string{"//", "/*"}
	if family == "python" || family == "ruby" {
		marks = []string{" #"}
	}
	for _, mark := range marks {
		if at := strings.Index(text, mark); at >= 0 {
			text = strings.TrimSpace(text[:at])
		}
	}
	text = strings.TrimSpace(strings.TrimRight(text, ",;"))
	for _, ending := range []string{".freeze", " as const", ".to_string()", ".into()"} {
		text = strings.TrimSuffix(text, ending)
	}
	if family == "c" && strings.HasPrefix(text, "(") && strings.HasSuffix(text, ")") {
		text = strings.TrimSpace(text[1 : len(text)-1])
	}
	switch {
	case sharedNumber.MatchString(text), sharedText.MatchString(text):
		return text, false
	case sharedPath.MatchString(text) && text != "nil" && text != "null" && text != "None" && text != "true" && text != "false" && text != "True" && text != "False":
		return text, false
	case sharedOpens.MatchString(text):
		number := sharedCount.MatchString(text)
		if match := sharedBase.FindStringSubmatch(text); match != nil {
			text = strings.TrimSpace(match[1]) // The 10 of parseInt(value, 10) is no size.
		}
		if match := sharedDefault.FindStringSubmatch(text); match != nil {
			if inside := strings.Trim(match[1], `"'`); strings.Count(text[strings.LastIndexByte(text, '(')+1:], ",") > 1 && !sharedNamed.MatchString(text) { // get_param("size", 1024, 30)
				return "", true
			} else if number && sharedNumber.MatchString(inside) {
				return inside, true
			}
			return match[1], true
		}
	}
	return "", false
}

type outsideKey struct{}

// withOutside gives the readers a way to look into the other files.
func withOutside(ctx context.Context, names *outsideNames) context.Context {
	return context.WithValue(ctx, outsideKey{}, names)
}

func outsideOf(ctx context.Context) *outsideNames {
	names, _ := ctx.Value(outsideKey{}).(*outsideNames)
	if names == nil || !names.shared.ready || names.shared.count == 0 && names.shared.classes == 0 && (names.shared.scan == nil || names.shared.scan.listed == nil) {
		return nil
	}
	return names
}

// mostOutside is how many values a name can have in the other files.
const mostOutside = 4
