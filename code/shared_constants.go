// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"cmp"
	"context"
	"path"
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
	file  string // Its name in the folder.
	owner string // The class, enum or table it stands in, or "".
	root  string // The outermost one of those.
	value string // As it is written there, or "" when that says nothing.
	open  bool   // It can also have another value, as in getenv("ALG", "RS256").
	test  bool
}

type sharedConstants struct {
	named map[string][]outsideConstant // By the language and the name.
	count int
	ready bool // All files are read.
	looks int
	left  map[string]bool // Files with more values than there is room for.
}

// leaves notes that the values of a file are left out.
func (c *sharedConstants) leaves(file string) {
	if c.left == nil {
		c.left = map[string]bool{}
	}
	c.left[file] = true
}

// mostSharedLooks is how many constants are compared with the names that are
// looked for, in all files together. Only a folder that is made for it has so
// many of the same name.
const mostSharedLooks = 1 << 24

// mostShared is how many constants are kept. With more, those of the files that
// come last are not known, and their calls stay as they are.
const mostShared = 1 << 18

// waitingRoom is how many bytes the files may have that wait together. The
// others do not wait.
const waitingRoom = 1 << 26

// A waitingFile has a call whose value can stand in a file that is not read yet.
type waitingFile struct {
	name   string
	finish func()
}

// waits says if the file is worth another look when all files are read.
func (s *scanner) waits(language string, content, text, values []byte) bool {
	size := len(content)
	if !sameText(text, content) {
		size += len(text)
	}
	if !sameText(values, text) {
		size += len(values)
	}
	if s.shared.ready || s.only != "" || sharedFamily(language) == "" || s.waitingBytes+int64(size) > waitingRoom {
		return false
	}
	s.waitingBytes += int64(size)
	return true
}

// finishWaiting goes on with the files that have waited.
func (s *scanner) finishWaiting() {
	s.shared.ready, s.waited = true, len(s.waiting) != 0
	for _, one := range s.waiting {
		s.finishOne(one)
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
}

var (
	sharedClasses = wordSet("class struct enum interface object module namespace extension trait record")
	sharedFixed   = wordSet("const final readonly val constexpr static")
	sharedOpens   = regexp.MustCompile(`(?i)env|config|setting|option|flag|param|input`)
	sharedNumber  = regexp.MustCompile(`^[0-9][0-9_]{1,8}(?:[uUlL]{1,3}|[ui](?:8|16|32|64|size))?$`)
	sharedText    = regexp.MustCompile(`^(?:"[\w\-+./:@ ]{1,60}"|'[\w\-+./:@ ]{1,60}')$`)
	sharedPath    = regexp.MustCompile(`^[A-Za-z_]\w*(?:(?:\.|::)[A-Za-z_]\w*){0,5}(?:\(\))?$`)
	sharedDefault = regexp.MustCompile(`(?:[(,:=]|\|\||\?\?|\bor)\s*("[\w\-+./:]{1,60}"|'[\w\-+./:]{1,60}'|[0-9][0-9_]{1,8})\s*\)*$`)
)

// read keeps the constants of a file. It looks at each line alone, and at how
// far the line is moved in to know what it is a part of.
func (c *sharedConstants) read(ctx context.Context, name, language, where string, content []byte) {
	family := sharedFamily(language)
	if family == "" || where == "vendored" || c.count >= mostShared {
		return
	}
	var blocks []sharedBlock
	keep := func(key, value string, open bool) {
		one := outsideConstant{file: name, open: open, test: where != "", value: value}
		owner, last, dotted := cutLast(key)
		for _, block := range blocks {
			if block.kind == 'f' && !dotted {
				return
			}
			if block.name != "" {
				if one.root == "" {
					one.root = block.name
				}
				one.owner = block.name
			}
		}
		if dotted { // keys.BITS = 1024, from any place
			if family == "script" && (owner == "exports" || owner == "module.exports" || owner == "global" || owner == "globalThis" || owner == "window") {
				owner = ""
			}
			one.owner, one.root, key = owner, owner, last
		}
		if c.named == nil {
			c.named = map[string][]outsideConstant{}
		}
		list := c.named[family+"\x00"+key]
		for i := len(list) - 1; i >= max(0, len(list)-mostOutside) && list[i].file == name; i-- {
			if list[i] == one {
				return
			}
		}
		if c.count < mostShared {
			c.count++
			c.named[family+"\x00"+strings.Clone(key)] = append(list, one)
		}
	}
	lines := 0
	for line := range bytes.Lines(content) {
		if lines++; lines%4096 == 0 && ctx.Err() != nil {
			return
		}
		text := bytes.TrimLeft(line, " \t")
		indent := len(line) - len(text)
		text = bytes.TrimRight(text, " \t\r\n")
		if len(text) == 0 {
			continue
		}
		for len(blocks) != 0 && blocks[len(blocks)-1].indent >= indent && !(len(text) == 1 && text[0] == '{') {
			blocks = blocks[:len(blocks)-1]
		}
		if len(text) > 400 {
			continue
		}
		if text[0] == '#' && family == "c" {
			if rest, found := bytes.CutPrefix(bytes.TrimLeft(text[1:], " \t"), []byte("define ")); found {
				rest = bytes.TrimSpace(rest)
				if end := bytes.IndexAny(rest, " \t"); end > 0 && canBeName(rest[:end]) {
					value, open := sharedValue(string(rest[end:]), family)
					keep(string(rest[:end]), value, open)
				}
			}
			continue
		}
		if text[0] == '}' || text[0] == ')' || text[0] == ']' {
			continue
		}
		if len(text) == 1 && text[0] == '{' { // Below the name of a class or a function.
			if len(blocks) == 0 || blocks[len(blocks)-1].indent != indent {
				blocks = append(blocks, sharedBlock{indent, "", 'f'})
			}
			continue
		}
		if rest, block, found := sharedHead(text, indent, family); found {
			if block.kind == 'c' && len(rest) != 0 { // class Names { const HASH = 'sha1'; }
				blocks = append(blocks, block)
				for part := range bytes.SplitSeq(bytes.TrimRight(rest, "} "), []byte(";")) {
					if key, value, open, known := sharedLine(bytes.TrimSpace(part), family, block); known {
						keep(key, value, open)
					}
				}
				blocks = blocks[:len(blocks)-1]
				continue
			}
			blocks = append(blocks, block)
			continue
		}
		around := sharedBlock{}
		if len(blocks) != 0 {
			around = blocks[len(blocks)-1]
		}
		if around.kind == 'f' && !changesOther(text) {
			continue
		}
		if key, value, open, known := sharedLine(text, family, around); known {
			keep(key, value, open)
		}
	}
}

// changesOther says if a line in a function can give a constant of something else
// another value: keys.BITS = 1024.
func changesOther(text []byte) bool {
	equals := bytes.IndexByte(text, '=')
	if equals <= 0 || equals+1 >= len(text) || text[equals+1] == '=' {
		return false
	}
	name := bytes.TrimRight(text[:equals], " \t")
	at := len(name)
	for at > 0 && (name[at-1] == '_' || name[at-1] >= 'A' && name[at-1] <= 'Z' || name[at-1] >= '0' && name[at-1] <= '9') {
		at--
	}
	return at > 0 && at < len(name) && name[at-1] == '.'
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
			return nil, sharedBlock{indent, "", 'f'}, true
		}
	}
	equals := bytes.IndexByte(head, '=')
	for i, word := range words {
		if i > 5 || equals >= 0 {
			break
		}
		if family == "java" && string(word) == "object" && i+1 == len(words) && equals < 0 && last == '{' { // companion object {
			return nil, sharedBlock{indent, "", 'c'}, true
		}
		if sharedClasses[string(word)] && i+1 < len(words) && !bytes.ContainsAny(head[:bytes.Index(head, word)], `"'(*/#`) {
			next := words[i+1]
			if string(word) == "enum" && (string(next) == "class" || string(next) == "struct") && i+2 < len(words) {
				next = words[i+2]
			}
			block = sharedBlock{indent, string(next), 'c'}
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
			return nil, sharedBlock{indent, string(words[len(words)-1]), 'c'}, true
		}
	}
	if last == '{' || last == '[' || last == '(' && (family == "python" || family == "php" || family == "go") {
		inside := bytes.TrimRight(text[:len(text)-1], " \t(")
		inside = bytes.TrimSuffix(bytes.TrimSuffix(inside, []byte("Object.freeze")), []byte("dict"))
		inside = bytes.TrimRight(inside, " \t")
		if name, table := bytes.CutSuffix(inside, []byte("=>")); table { // 'jwt' => [
			return nil, sharedBlock{indent, lastName(name), 't'}, true
		}
		if name, table := bytes.CutSuffix(inside, []byte("=")); table && !bytes.HasSuffix(name, []byte("=")) {
			if at := bytes.IndexByte(name, ':'); at > 0 && family != "php" { // const config: Config = {
				name = name[:at]
			}
			if given := lastName(name); given != "exports" {
				return nil, sharedBlock{indent, given, 't'}, true
			}
			return nil, sharedBlock{indent, "", 't'}, true
		}
		if name, table := bytes.CutSuffix(inside, []byte(":")); table && family != "go" { // jwt: {
			return nil, sharedBlock{indent, lastName(name), 't'}, true
		}
		if string(inside) == "return" && family == "php" || string(inside) == "export default" {
			return nil, sharedBlock{indent, "", 't'}, true
		}
		if family == "go" && string(inside) == "var" {
			return nil, sharedBlock{indent, "", 'v'}, true
		}
		if last == '(' && family != "python" {
			return nil, block, false
		}
		if last == '{' && family != "python" {
			return nil, sharedBlock{indent, "", 'f'}, true
		}
	}
	if family == "ruby" && len(words) != 0 && string(words[0]) == "def" && equals < 0 {
		return nil, sharedBlock{indent, "", 'f'}, true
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
		if match := sharedDefault.FindStringSubmatch(text); match != nil {
			return match[1], true
		}
	}
	return "", false
}

// An outsideNames finds what the names of one file have in another one.
type outsideNames struct {
	shared   *sharedConstants
	family   string
	file     string
	test     bool
	text     []byte
	modules  map[string]sharedImport // By the name in this file.
	imported bool                    // modules is there.
	found    map[string]outsideFound // What was looked for already.
}

type outsideFound struct {
	values []string
	whole  bool
}

type sharedImport struct{ module, name string }

type outsideKey struct{}

// withOutside gives the readers a way to look into the other files.
func withOutside(ctx context.Context, names *outsideNames) context.Context {
	return context.WithValue(ctx, outsideKey{}, names)
}

func outsideOf(ctx context.Context) *outsideNames {
	names, _ := ctx.Value(outsideKey{}).(*outsideNames)
	if names == nil || !names.shared.ready || names.shared.count == 0 {
		return nil
	}
	return names
}

// mostOutside is how many values a name can have in the other files.
const mostOutside = 4

// values gives what a name such as KEY_SIZE, Names.SIZE or config.jwt.algorithm
// has in another file. With whole, it can have nothing else.
func (o *outsideNames) values(parts []string) (values []string, whole bool) {
	if len(parts) == 0 || len(parts) > 6 {
		return nil, false
	}
	name := strings.Join(parts, ".")
	known, before := o.found[name]
	if !before {
		if o.found == nil {
			o.found = map[string]outsideFound{}
		}
		known.values, known.whole = o.look(parts)
		o.found[name] = known
	}
	return known.values, known.whole
}

func (o *outsideNames) look(parts []string) (values []string, whole bool) {
	name := parts[len(parts)-1]
	way := parts[:len(parts)-1]
	for len(way) > 0 && (way[0] == "crate" || way[0] == "super" || way[0] == "self" || way[0] == "global") {
		way = way[1:]
	}
	var from sharedImport
	known := false
	if len(way) == 0 {
		if from, known = o.imports()[name]; known && from.name != "" {
			name = from.name
		}
	} else if from, known = o.imports()[way[0]]; known && len(way) > 1 {
		from.name = ""
	}
	fits := func(one outsideConstant) (sure, may bool) {
		if one.file == o.file || one.test && !o.test {
			return false, false
		}
		stem := strings.ToLower(strings.TrimSuffix(path.Base(one.file), path.Ext(one.file)))
		folder := strings.ToLower(path.Base(path.Dir(one.file)))
		place := func(name string) bool { return name != "" && (sameOwner(name, stem) || sameOwner(name, folder)) }
		if len(way) == 0 {
			switch {
			case o.family == "go":
				return path.Dir(one.file) == path.Dir(o.file), false
			case o.family == "java" && known:
				return sameOwner(one.owner, from.module) || one.owner == "" && place(from.module), false
			case o.family == "java":
				return one.owner == "" && path.Dir(one.file) == path.Dir(o.file), false
			case o.family == "c", o.family == "php", o.family == "ruby", o.family == "swift":
				return one.owner == "", false
			case !known:
				return false, one.owner == "" // From a star import, or global.
			}
			// Without the same name of the file, it can be brought on from the folder.
			return one.owner == "" && place(from.module), one.owner == "" && slices.ContainsFunc(strings.Split(path.Dir(one.file), "/"), func(folder string) bool { return sameOwner(folder, from.module) })
		}
		last := way[len(way)-1]
		names := []string{last}
		if len(way) == 1 {
			names = append(names, from.name, from.module)
		}
		in := false
		for _, other := range names {
			in = in || other != "" && (sameOwner(other, one.owner) || one.owner == "" && place(other))
		}
		if !in {
			return false, false
		}
		if constantName(name) || len(way) == 1 && (one.owner == "" || one.owner == one.root) {
			return true, true
		}
		first := way[0]
		return sameOwner(first, one.root) && len(way) > 1 || place(first) || place(from.module), false
	}
	for _, wanted := range []bool{true, false} {
		values, whole = nil, true
		for _, one := range o.shared.named[o.family+"\x00"+name] {
			if o.shared.looks++; o.shared.looks > mostSharedLooks {
				return nil, false
			}
			sure, may := fits(one)
			if wanted && !sure || !wanted && !may {
				continue
			}
			value, open := one.value, one.open
			if value != "" && sharedPath.MatchString(value) && !strings.ContainsAny(value, ".:(") && !(value[0] >= '0' && value[0] <= '9') {
				value, open = o.beside(one, value)
			}
			if whole = whole && !open && value != ""; value == "" || slices.Contains(values, value) {
				continue
			}
			if values = append(values, value); len(values) > mostOutside {
				return nil, false
			}
		}
		if len(values) != 0 && (wanted || len(values) == 1 && whole) {
			return values, whole
		}
	}
	return nil, false
}

// beside follows one step more: SIZE = LARGE, where the same file has LARGE.
func (o *outsideNames) beside(one outsideConstant, name string) (value string, open bool) {
	for _, other := range o.shared.named[o.family+"\x00"+name] {
		if other.file == one.file && (other.owner == one.owner || other.owner == "") {
			if value != "" && value != other.value || sharedPath.MatchString(other.value) && !strings.ContainsAny(other.value, ".:(") {
				return "", false
			}
			value, open = other.value, one.open || other.open
		}
	}
	if value == "" && (o.family == "c" || o.family == "swift") {
		return name, one.open // NID_secp384r1, from a library.
	}
	return value, open
}

// inFile says if the file has such a constant too, which its reader knows then.
func (o *outsideNames) inFile(path string) bool {
	return slices.ContainsFunc(o.shared.named[o.family+"\x00"+path[strings.LastIndexByte(path, '.')+1:]], func(one outsideConstant) bool { return one.file == o.file })
}

// sameOwner compares names of classes, files and objects: settings is an object
// of Settings, and jwtConfig stands in jwt_config.py.
func sameOwner(one, other string) bool {
	if one == "" || other == "" {
		return false
	}
	return strings.EqualFold(one, other) || strings.EqualFold(strings.NewReplacer("_", "", "-", "").Replace(one), strings.NewReplacer("_", "", "-", "").Replace(other))
}

var (
	pythonFrom    = regexp.MustCompile(`(?m)^[ \t]*from[ \t]+([\w.]+)[ \t]+import[ \t]+(\([^)]*\)|[^\n(]+)`)
	pythonWhole   = regexp.MustCompile(`(?m)^[ \t]*import[ \t]+([\w.]+)[ \t]+as[ \t]+(\w+)`)
	scriptFrom    = regexp.MustCompile(`\bimport\s+([^;'"()]+?)\s+from\s+['"]([^'"\n]{1,200})['"]`)
	scriptRequire = regexp.MustCompile(`\b(?:const|let|var)\s+(\{[^}]*\}|[\w$]+)\s*=\s*(?:await\s+import|require)\(\s*['"]([^'"\n]{1,200})['"]`)
	rustUse       = regexp.MustCompile(`\buse\s+([\w:]+)::(\{[^}]*\}|\w+(?:\s+as\s+\w+)?)\s*;`)
	goAlias       = regexp.MustCompile(`(?m)^[ \t]*(?:import[ \t]+)?(\w+)[ \t]+"([^"\n]{1,200})"`)
	javaImport    = regexp.MustCompile(`(?m)^[ \t]*import[ \t]+(?:static[ \t]+)?([\w.]+)\.(\w+)(?:[ \t]+as[ \t]+(\w+))?`)
	phpUse        = regexp.MustCompile(`(?m)^[ \t]*use[ \t]+([\w\\]+?)(?:[ \t]+as[ \t]+(\w+))?;`)
)

// imports gives the names that the file takes from others.
func (o *outsideNames) imports() map[string]sharedImport {
	if o.imported {
		return o.modules
	}
	o.imported, o.modules = true, map[string]sharedImport{}
	last := func(module string) string {
		module = strings.TrimRight(module, "/.")
		base := module[strings.LastIndexAny(module, "/.:\\")+1:]
		if at := strings.LastIndexByte(module, '/'); at >= 0 { // ./names.js
			base = module[at+1:]
			if dot := strings.IndexByte(base, '.'); dot > 0 {
				base = base[:dot]
			}
		}
		if base == "index" || base == "mod" {
			return folderName(module)
		}
		return base
	}
	names := func(list, module string) {
		for one := range strings.SplitSeq(strings.Trim(list, "(){} \t\n"), ",") {
			words := strings.FieldsFunc(one, func(c rune) bool {
				return c == ' ' || c == ':' || c == '\t' || c == '\n' || c == '\r' || c == '{' || c == '}'
			})
			words = slices.DeleteFunc(words, func(word string) bool { return word == "as" || word == "type" || word == "*" })
			if len(words) != 0 && len(words) < 4 {
				o.modules[words[len(words)-1]] = sharedImport{last(module), words[0]}
			}
		}
	}
	switch o.family {
	case "python":
		for _, one := range pythonFrom.FindAllSubmatch(o.text, 1000) {
			names(string(one[2]), string(one[1]))
		}
		for _, one := range pythonWhole.FindAllSubmatch(o.text, 1000) {
			o.modules[string(one[2])] = sharedImport{module: last(string(one[1]))}
		}
	case "script":
		for _, one := range scriptFrom.FindAllSubmatch(o.text, 1000) {
			names(string(one[1]), string(one[2]))
		}
		for _, one := range scriptRequire.FindAllSubmatch(o.text, 1000) {
			names(string(one[1]), string(one[2]))
		}
	case "rust":
		for _, one := range rustUse.FindAllSubmatch(o.text, 1000) {
			names(string(one[2]), string(one[1]))
		}
	case "go":
		for _, one := range goAlias.FindAllSubmatch(o.text, 1000) {
			o.modules[string(one[1])] = sharedImport{module: last(string(one[2]))}
		}
	case "java":
		for _, one := range javaImport.FindAllSubmatch(o.text, 1000) {
			name := string(one[2])
			from := sharedImport{last(string(one[1])), name}
			o.modules[name], o.modules[cmp.Or(string(one[3]), name)] = from, from // Kotlin is read with the first name.
		}
	case "php":
		for _, one := range phpUse.FindAllSubmatch(o.text, 1000) {
			class := last(string(one[1]))
			if name := string(one[2]); name != "" {
				o.modules[name] = sharedImport{module: class, name: class}
			}
		}
	}
	return o.modules
}

// folderName is the folder of an index file.
func folderName(module string) string {
	parts := strings.FieldsFunc(module, func(c rune) bool { return c == '/' || c == ':' || c == '.' })
	if len(parts) < 2 {
		return ""
	}
	return parts[len(parts)-2]
}
