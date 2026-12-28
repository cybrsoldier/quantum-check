// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"context"
	"math"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"
)

// Rust keeps tests beside the code they test, in a module or a function after
// #[cfg(test)] or #[test]. The compiler leaves these out of the product, so
// what is found there is in test code, as in a file of a folder tests.
//
// When it is not clear where such a part ends, its lines count as product code.

// lineRange is from one line to another, both with it.
type lineRange struct{ from, to int }

// inParts says if a line is in one of these parts, which are in their order.
func inParts(parts []lineRange, line int) bool {
	at := sort.Search(len(parts), func(i int) bool { return parts[i].to >= line })
	return at < len(parts) && parts[at].from <= line
}

// rustTests gives the lines of a Rust file that only a test has.
func rustTests(ctx context.Context, content []byte) []lineRange {
	if !bytes.Contains(content, []byte("test")) {
		return nil
	}
	code, parts := rustTestParts(ctx, content)
	if len(parts) == 1 && parts[0] == [2]int{0, math.MaxInt} {
		return []lineRange{{1, math.MaxInt}}
	}
	return linesOf(content, code, parts)
}

// rustTestParts gives the same as places in the code, which is the file
// without its texts and comments. The whole file is from 0 to MaxInt.
func rustTestParts(ctx context.Context, content []byte) (code []byte, parts [][2]int) {
	if bytes.HasPrefix(content, []byte(settingsBOM)) {
		content = append([]byte("   "), content[len(settingsBOM):]...)
	}
	masked, starts := sourceMask(ctx, content, "rust") // Both are empty when time ran out.
	code = bytes.Clone(masked)
	for i := range code {
		if !starts[i] && code[i] != '\r' && code[i] != '\n' {
			code[i] = ' ' // Part of a text, where a bracket closes nothing.
		}
	}
	if !bytes.Contains(content, []byte("test")) {
		return code, nil
	}
	first := true // No code came yet, so #![cfg(test)] is about the whole file.
	for i := 0; i < len(code); i++ {
		if code[i] != '#' {
			first = first && blank(code[i])
			continue
		}
		text, end, inner := rustAttribute(code, i)
		switch {
		case end == 0:
			first = false
			continue
		case end < 0:
			return code, parts // It has no end, so the rest is not clear.
		case !rustTestAttribute(text):
			i = end - 1
			continue
		case inner && first:
			return code, [][2]int{{0, math.MaxInt}}
		case inner:
			i = end - 1
			continue
		}
		first = false
		stop := rustItemEnd(code, end)
		if stop < 0 {
			return code, parts
		}
		parts = append(parts, [2]int{i, stop})
		i = stop - 1
	}
	return code, parts
}

func blank(c byte) bool { return c == ' ' || c == '\t' || c == '\r' || c == '\n' }

// linesOf gives the lines of these parts. A line that also has other code is
// not one of them.
func linesOf(content, code []byte, parts [][2]int) []lineRange {
	if len(parts) == 0 {
		return nil
	}
	lines := lineSpans(content, loneReturns("rust"))
	var ranges []lineRange
	line := 0
	seen, last := 0, -1 // The last place with code, of those before seen.
	next := 0           // The next place with code that a line can not end with.
	for _, part := range parts {
		for line+1 < len(lines) && lines[line+1][0] <= part[0] {
			line++
		}
		from := line
		for line+1 < len(lines) && lines[line+1][0] < part[1] {
			line++
		}
		to := line
		for ; seen < part[0]; seen++ {
			if !blank(code[seen]) {
				last = seen
			}
		}
		if last >= lines[from][0] {
			from++
		}
		for next = max(next, part[1]); next < len(code) && strings.IndexByte(" \t\r\n,;)}", code[next]) >= 0; next++ {
		}
		if next < lines[to][1] {
			to--
		}
		if from <= to {
			ranges = append(ranges, lineRange{from + 1, to + 1})
		}
	}
	return ranges
}

// rustAttribute reads #[text] or #![text] and says where it ends. The end is 0
// when there is none here, and below 0 when nothing closes it.
func rustAttribute(code []byte, at int) (text []byte, end int, inner bool) {
	i := at + 1
	for i < len(code) && blank(code[i]) {
		i++
	}
	if i < len(code) && code[i] == '!' {
		inner = true
		for i++; i < len(code) && blank(code[i]); i++ {
		}
	}
	if i >= len(code) || code[i] != '[' {
		return nil, 0, false
	}
	start, open := i+1, 0
	for ; i < len(code); i++ {
		switch code[i] {
		case '[':
			open++
		case ']':
			if open--; open == 0 {
				return code[start:i], i + 1, inner
			}
		}
	}
	return nil, -1, inner
}

// rustTestAttribute says if what follows this attribute is only there in a
// test, as after test, tokio::test, cfg(test) and cfg(all(test, unix)). The
// product can have what follows cfg(any(test, unix)).
func rustTestAttribute(text []byte) bool {
	kind, rest, _ := strings.Cut(string(text), "(")
	if kind = strings.Join(strings.Fields(kind), ""); kind != "cfg" {
		return kind == "test" || strings.HasSuffix(kind, "::test")
	}
	// Each open bracket has its word, and if what is in it needs a test.
	type group struct {
		word        string
		needs, some bool
	}
	open := []group{{word: "all"}}
	add := func(needs bool) {
		top := &open[len(open)-1]
		switch {
		case top.word == "any":
			top.needs = needs && (top.needs || !top.some)
		case top.word == "all":
			top.needs = top.needs || needs
		}
		top.some = true
	}
	start, closed := 0, false // closed: the last thing was a bracket, which counted already.
	for i, c := range rest {
		if c != '(' && c != ')' && c != ',' {
			continue
		}
		word := strings.TrimSpace(rest[start:i])
		start = i + 1
		if c == '(' {
			open, closed = append(open, group{word: word}), false
			continue
		}
		if !closed && word != "" {
			add(word == "test")
		}
		closed = false
		if c == ')' {
			if len(open) == 1 {
				break
			}
			needs := open[len(open)-1].needs
			open = open[:len(open)-1]
			add(needs)
			closed = true
		}
	}
	return open[0].needs
}

// rustItemEnd is where the item after an attribute ends: after the block or
// the ; that closes it, or before the bracket that closes what it is in. It is
// below 0 when the file ends first.
func rustItemEnd(code []byte, i int) int {
	for { // More attributes of the same item.
		for i < len(code) && blank(code[i]) {
			i++
		}
		if i < len(code) && code[i] == '$' {
			end, attributes := macroPartEnd(code, i)
			if !attributes {
				return end
			}
			i = end
			continue
		}
		if i == len(code) || code[i] != '#' {
			break
		}
		_, end, _ := rustAttribute(code, i)
		if end < 0 {
			return -1
		}
		if end == 0 {
			break
		}
		i = end
	}
	kind := rustItemKind(code[i:])
	angles := 0
	for open := 0; i < len(code); i++ {
		switch code[i] {
		case '$':
			if open != 0 || kind != rustBlock && kind != rustPart {
				break
			}
			end, last := macroBlockEnd(code, i)
			if end < 0 || last {
				return end
			}
			i = end - 1
		case '(', '[', '{':
			open++
		case ')', ']', '}':
			if open == 0 {
				return i
			}
			if open--; open == 0 && code[i] == '}' && kind != rustStatement && kind != rustConstant {
				return i + 1
			}
		case ';':
			if open == 0 {
				return i + 1
			}
		case ',':
			if open == 0 && (kind == rustPart || kind == rustConstant && angles == 0) {
				return i + 1
			}
		case '|':
			if open == 0 && kind == rustPart {
				return i // It closes |a, #[cfg(test)] b| { }, and the product has the block.
			}
		case '<':
			if open == 0 {
				angles++
			}
		case '>':
			if open != 0 || code[i-1] == '-' || code[i-1] == '=' {
				break
			}
			if angles == 0 && (kind == rustPart || kind == rustConstant) {
				return i // It closes fn a<#[cfg(test)] T>(), and what follows is there without a test too.
			}
			angles--
		}
	}
	return -1
}

// macroPartEnd is where a part of a macro such as $item or $($test)* ends. What
// it stands for can be a whole item, so nothing after it counts as a test,
// except after attributes such as $(#[$attribute])*. The end is below 0 when
// there is none.
func macroPartEnd(code []byte, i int) (end int, attributes bool) {
	if i++; i < len(code) && code[i] == '(' {
		start := i + 1
		for open := 0; i < len(code); i++ {
			if code[i] == '(' {
				open++
			} else if code[i] == ')' {
				if open--; open == 0 {
					break
				}
			}
		}
		if i == len(code) {
			return -1, false
		}
		attributes = bytes.HasPrefix(bytes.TrimSpace(code[start:i]), []byte("#"))
		if i++; i < len(code) && strings.IndexByte("*+?", code[i]) >= 0 {
			i++
		}
		return i, attributes
	}
	for i < len(code) && sourceWord(code[i]) {
		i++
	}
	return i, false
}

// macroBlockEnd is where a part of a macro ends that comes later in an item.
// It can be the block of the item, as $body is in fn a() $body. Then it is the
// last thing, and what follows starts like something new.
func macroBlockEnd(code []byte, i int) (end int, last bool) {
	before := i
	for before > 0 && blank(code[before-1]) {
		before--
	}
	from := before
	for from > 0 && sourceWord(code[from-1]) {
		from--
	}
	end, _ = macroPartEnd(code, i)
	next := max(end, 0)
	for next < len(code) && blank(code[next]) {
		next++
	}
	if next == len(code) || code[next] != '#' && code[next] != '$' && !sourceWord(code[next]) {
		return end, false
	}
	to := next
	for to < len(code) && sourceWord(code[to]) {
		to++
	}
	switch string(code[next:to]) {
	case "for", "where", "as", "in", "if":
		return end, false
	}
	switch string(code[from:before]) {
	case "fn", "mod", "impl", "trait", "struct", "enum", "for", "where", "dyn", "as":
		return end, false // It is a name or a type.
	case "":
		if before > 0 && (strings.IndexByte(":<,+&=", code[before-1]) >= 0 || before > 1 && string(code[before-2:before]) == "->") {
			return end, false
		}
	}
	return end, true
}

type rustKind int

const (
	rustPart      rustKind = iota // A field, an argument, an arm of a match, a call or a macro. A block or a comma ends it.
	rustBlock                     // As in fn a<T, U>() {}. A block ends it.
	rustStatement                 // As in let a = B { c: 1 };.
	rustConstant                  // The same, and it can also be an argument, as in fn a<const N: usize>().
)

var rustItemStart = regexp.MustCompile(`^(?:pub(?:\s*\([^)]*\))?\s+)?(?:(?:default|async|unsafe|safe|extern|const)\s+)*(fn|mod|impl|trait|struct|enum)\b|^(?:pub(?:\s*\([^)]*\))?\s+)?(const|static|let|type|use)\b`)

func rustItemKind(code []byte) rustKind {
	match := rustItemStart.FindSubmatchIndex(code[:min(len(code), 400)])
	switch {
	case match == nil:
		return rustPart
	case match[2] >= 0:
		return rustBlock
	case string(code[match[4]:match[5]]) == "const":
		if rest := bytes.TrimLeft(code[match[5]:], " \t\r\n"); len(rest) != 0 && rest[0] == '{' {
			return rustPart // const { } is a block.
		}
		return rustConstant
	}
	return rustStatement
}

// rustBrings are the ways in which a Rust file brings other files. Names that
// the product has are in small letters, as some disks do not tell them apart.
type rustBrings struct {
	product   map[string]bool // Modules such as mod keys; that the product can have.
	tests     map[string]bool // Those that only a test has.
	paths     []rustPath      // The files that the product can have by their name, as in include!("keys.rs").
	testPaths []string        // Those that only a test has.
	unclear   bool            // The product has more files, and their names are not known.
	program   bool            // It has a main, so nobody else has to bring it.
}

// A rustPath is the name of a file as another one has it.
type rustPath struct {
	name string
	ends bool // Only the end of the path is known.
}

// A rustSign is a word of Rust with what has to follow it. A search for the
// word alone is much quicker than one for a pattern.
type rustSign struct {
	word string
	rest *regexp.Regexp
}

var (
	moduleOfFile   = rustSign{"mod", regexp.MustCompile(`^mod\s+(?:r#)?([\pL_][\pL\pN_]*)\s*;`)}
	moduleWithCode = rustSign{"mod", regexp.MustCompile(`^mod\s+(?:r#)?([\pL_][\pL\pN_]*)\s*\{`)}
	pathOfFile     = rustSign{"path", regexp.MustCompile(`^path\s*=`)} // Also in cfg_attr.
	includedFile   = rustSign{"include", regexp.MustCompile(`^include\s*!\s*[({\[]`)}
	mainOfFile     = rustSign{"fn", regexp.MustCompile(`^fn\s+main\s*[(<]`)}
	// Modules that a macro names, and include! with another name.
	unclearFiles = []rustSign{{"mod", regexp.MustCompile(`^mod\s+\$`)}, {"include", regexp.MustCompile(`^include\s+as\b`)}, {"automod", regexp.MustCompile(`^automod\s*::`)}}
)

// in gives where the sign is, and where the name in it is.
func (s rustSign) in(code []byte) (found [][]int) {
	for at := 0; ; at += len(s.word) {
		next := bytes.Index(code[at:], []byte(s.word))
		if next < 0 {
			return found
		}
		if at += next; at > 0 && sourceWord(code[at-1]) {
			continue
		}
		if match := s.rest.FindSubmatchIndex(code[at:]); match != nil {
			for i := range match {
				match[i] += at
			}
			found = append(found, match)
		}
	}
}

const (
	rustNameBytes = 2000 // The most of include!( ) that is read for a name.
	rustDeep      = 40   // The most modules in modules of one file whose names are followed.
)

// rustModulesIn reads them. What is not clear is something that the product has.
func rustModulesIn(ctx context.Context, content []byte) *rustBrings {
	found := &rustBrings{product: map[string]bool{}, tests: map[string]bool{}}
	if !slices.ContainsFunc([]string{"mod", "include", "main"}, func(word string) bool { return bytes.Contains(content, []byte(word)) }) {
		return found
	}
	code, parts := rustTestParts(ctx, content)
	if len(code) != len(content) {
		found.unclear = true // Time ran out.
		return found
	}
	inTest := func(at int) bool {
		i := sort.Search(len(parts), func(i int) bool { return parts[i][1] > at })
		return i < len(parts) && parts[i][0] <= at
	}
	inProduct := func(sign rustSign) bool {
		return slices.ContainsFunc(sign.in(code), func(match []int) bool { return !inTest(match[0]) })
	}
	found.program, found.unclear = inProduct(mainOfFile), slices.ContainsFunc(unclearFiles, inProduct)
	opens := moduleWithCode.in(code)
	places := rustPlaces{code: code, opens: opens}
	type namedFile struct {
		at   int
		file rustPath
		what rustNameKind
	}
	var files []namedFile
	names := append(pathOfFile.in(code), includedFile.in(code)...)
	slices.SortFunc(names, func(a, b []int) int { return a[0] - b[0] })
	for _, match := range names {
		file, what := rustFileName(content, code, match[0], match[1])
		if what != rustNoName {
			files = append(files, namedFile{match[0], file, what})
		}
	}
	var marks [][2]int // The attributes of the modules that only a test has.
	seen := 0
	for _, match := range moduleOfFile.in(code) {
		from := attributesBefore(code, seen, match[0])
		seen = match[0]
		depth, around, known := places.at(match[0])
		name := string(code[match[2]:match[3]])
		if !inTest(match[0]) {
			found.product[strings.ToLower(name)] = true
			if !known {
				found.unclear = true
			} else if around != "" { // As in mod util { mod keys; }, which is util/keys.rs.
				found.paths = append(found.paths, rustPath{name: around + "/" + name + ".rs"}, rustPath{name: around + "/" + name + "/mod.rs"})
			}
			continue
		}
		marks = append(marks, [2]int{from, match[0]})
		if depth > 0 {
			continue // Its file is in the folder of the module around it.
		}
		its := files[sort.Search(len(files), func(i int) bool { return files[i].at >= from }):]
		if len(its) != 0 && its[0].at < match[0] {
			for ; len(its) != 0 && its[0].at < match[0]; its = its[1:] {
				if its[0].what == rustClearName {
					found.testPaths = append(found.testPaths, its[0].file.name)
				}
			}
		} else if !bytes.Contains(content[from:match[0]], []byte("path")) {
			found.tests[name] = true
		}
	}
	places = rustPlaces{code: code, opens: opens}
	for _, one := range files {
		for len(marks) != 0 && marks[0][1] <= one.at {
			marks = marks[1:]
		}
		if inTest(one.at) || len(marks) != 0 && one.at >= marks[0][0] {
			continue
		}
		if one.what == rustUnclearName {
			found.unclear = true
			continue
		}
		if _, around, known := places.at(one.at); around != "" || !known {
			one.file.ends = true // It starts in the folder of that module.
		}
		found.paths = append(found.paths, one.file)
	}
	return found
}

// rustPlaces says which modules are around a place. Ask for places in their order.
type rustPlaces struct {
	code  []byte
	opens [][]int // Where mod a { is, with its name.
	seen  int
	open  []bool // The brackets around the place, and if they are of a module.
	names []string
}

func (p *rustPlaces) at(place int) (depth int, around string, known bool) {
	for ; p.seen < place; p.seen++ {
		switch p.code[p.seen] {
		case '(', '[', '{':
			for len(p.opens) != 0 && p.opens[0][1] <= p.seen {
				p.opens = p.opens[1:]
			}
			module := len(p.opens) != 0 && p.opens[0][1] == p.seen+1
			if module {
				p.names = append(p.names, string(p.code[p.opens[0][2]:p.opens[0][3]]))
			}
			p.open = append(p.open, module)
		case ')', ']', '}':
			if last := len(p.open) - 1; last >= 0 {
				if p.open[last] {
					p.names = p.names[:len(p.names)-1]
				}
				p.open = p.open[:last]
			}
		}
	}
	if len(p.names) > rustDeep {
		return len(p.open), "", false
	}
	return len(p.open), strings.Join(p.names, "/"), true
}

type rustNameKind int

const (
	rustNoName      rustNameKind = iota // Not the name of a Rust file.
	rustClearName                       // The name, or its end from a / on.
	rustUnclearName                     // It can be any file.
)

// rustFileName reads the name after path = or include!(. The place to is after
// that sign.
func rustFileName(content, code []byte, from, to int) (rustPath, rustNameKind) {
	if code[to-1] == '=' {
		rest := content[to:min(len(content), to+rustNameBytes)]
		text, plain, end := rustText(rest, rustGap(rest))
		if end < 0 {
			if start := to + rustGap(rest); start < len(code) && code[start] == '$' && rustInAttribute(code, from) {
				return rustPath{}, rustUnclearName
			}
			return rustPath{}, rustNoName
		}
		return rustNamed(text, plain, false)
	}
	limit, end := min(len(code), to+rustNameBytes), -1
	for i, open := to, 1; i < limit; i++ {
		switch code[i] {
		case '(', '[', '{':
			open++
		case ')', ']', '}':
			if open--; open == 0 {
				end = i
			}
		}
		if end >= 0 {
			break
		}
	}
	if end < 0 {
		return rustPath{}, rustUnclearName
	}
	// The texts of concat!( ) after the last thing that is not known.
	name, plain, ends := "", true, false
	for i := to; i < end; {
		i += rustGap(content[i:end])
		if i >= end {
			break
		}
		if text, clear, after := rustText(content[i:end], 0); after >= 0 {
			name, plain = name+text, plain && clear
			i += after
			continue
		}
		if word := rustMacroWord.Find(code[i:end]); len(word) != 0 && bytes.HasPrefix(word, []byte("concat")) {
			i += len(word)
			continue
		} else if len(word) != 0 { // Another macro, such as env!("OUT_DIR").
			name, plain, ends = "", true, true
			i += len(word)
			for open := 1; i < end && open > 0; i++ {
				switch code[i] {
				case '(', '[', '{':
					open++
				case ')', ']', '}':
					open--
				}
			}
			continue
		}
		if strings.IndexByte(",()[]{}", code[i]) < 0 {
			name, plain, ends = "", true, true
		}
		i++
	}
	return rustNamed(name, plain, ends)
}

var rustMacroWord = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_:]*\s*!\s*[({\[]`)

// rustInAttribute says if a place is the first thing in #[ ].
func rustInAttribute(code []byte, at int) bool {
	for _, sign := range []byte("[#") {
		for at > 0 && blank(code[at-1]) {
			at--
		}
		if at == 0 || code[at-1] != sign {
			return false
		}
		at--
	}
	return true
}

func rustNamed(name string, plain, ends bool) (rustPath, rustNameKind) {
	name = strings.ReplaceAll(name, "\\", "/")
	if small := strings.ToLower(name); !plain || strings.HasSuffix(".rs", small) {
		return rustPath{}, rustUnclearName
	} else if !strings.HasSuffix(small, ".rs") {
		return rustPath{}, rustNoName
	}
	if slash := strings.IndexByte(name, '/'); ends && slash < 0 {
		return rustPath{}, rustUnclearName // It can be the end of a longer name.
	} else if ends {
		name = name[slash:]
	}
	return rustPath{name, ends || strings.HasPrefix(name, "/")}, rustClearName
}

// rustGap is how long the spaces and comments at the start are.
func rustGap(text []byte) int {
	i := 0
	for i < len(text) {
		switch {
		case blank(text[i]):
			i++
		case bytes.HasPrefix(text[i:], []byte("//")):
			i += lineLength(string(text[i:min(len(text), i+rustNameBytes)]))
		case bytes.HasPrefix(text[i:], []byte("/*")):
			open := 0
			for ; i < len(text); i++ {
				if bytes.HasPrefix(text[i:], []byte("/*")) {
					open++
					i++
				} else if bytes.HasPrefix(text[i:], []byte("*/")) {
					i++
					if open--; open == 0 {
						i++
						break
					}
				}
			}
		default:
			return i
		}
	}
	return len(text)
}

// rustText reads "keys.rs" or r#"keys.rs"# and says where it ends, which is
// below 0 when there is none. It is not plain when a \ stands for something else.
func rustText(text []byte, i int) (value string, plain bool, end int) {
	raw := i < len(text) && text[i] == 'r'
	if raw {
		i++
	}
	signs := 0
	for ; raw && i < len(text) && text[i] == '#'; i++ {
		signs++
	}
	if i >= len(text) || text[i] != '"' {
		return "", false, -1
	}
	i++
	plain = true
	for start := i; i < len(text); i++ {
		switch {
		case raw && text[i] == '"' && bytes.HasPrefix(text[i+1:], bytes.Repeat([]byte("#"), signs)):
			return string(text[start:i]), true, i + 1 + signs
		case raw:
		case text[i] == '"':
			return string(text[start:i]), plain, i + 1
		case text[i] == '\\':
			if i++; i < len(text) && text[i] != '\\' {
				plain = false
			}
		}
	}
	return "", false, -1
}

// attributesBefore is where the attributes of an item begin that is here. It
// looks no further back than from.
func attributesBefore(code []byte, from, at int) int {
	back := func(i int) int {
		for i > from && blank(code[i-1]) {
			i--
		}
		return i
	}
	closed := func(i int, start, end byte) int { // Where the bracket that ends before i starts, or i.
		open := 0
		for j := i - 1; j >= from; j-- {
			if code[j] == end {
				open++
			} else if code[j] == start {
				if open--; open == 0 {
					return j
				}
			}
		}
		return i
	}
	i := back(at)
	if i > from && code[i-1] == ')' {
		i = back(closed(i, '(', ')'))
	}
	if i-3 >= from && string(code[i-3:i]) == "pub" {
		i -= 3
	}
	for {
		end := back(i)
		if end == from || code[end-1] != ']' {
			return i
		}
		start := back(closed(end, '[', ']'))
		if start == end || start == from || code[start-1] != '#' {
			return i
		}
		i = start - 1
	}
}

// see keeps what a file says about others while it is read for its findings.
func (m *crateModules) see(name string, content []byte, context string) {
	if context == "test" || context == "example" {
		m.modules[name] = &rustBrings{} // The product has nothing because of it.
		return
	}
	m.keep(name, rustModulesIn(m.ctx, content))
}

func (m *crateModules) keep(name string, its *rustBrings) {
	m.modules[name] = its
	if its.unclear {
		folder := crateFolder(name)
		m.unclear[folder] = append(m.unclear[folder], name)
	}
	for _, file := range its.paths {
		if m.keepExact(name, file) {
			continue
		}
		end := strings.ToLower(path.Clean("/" + file.name)) // Without .. at the start.
		if users := m.paths[end]; len(users) == 0 || users[len(users)-1] != name {
			m.paths[end] = append(users, name)
		}
	}
	for _, file := range its.testPaths {
		m.testPaths[path.Join(path.Dir(name), file)] = true
	}
}

// keepExact keeps the use of a file that is where its path says, seen from the
// folder of the file that names it or from the folder of its modules.
func (m *crateModules) keepExact(name string, file rustPath) bool {
	if file.ends {
		return false
	}
	found := false
	for _, folder := range []string{path.Dir(name), strings.TrimSuffix(name, ".rs")} {
		place := path.Join(folder, file.name)
		if strings.HasPrefix(place, "../") || !slices.ContainsFunc(m.files(path.Dir(place)), func(base string) bool { return strings.EqualFold(base, path.Base(place)) }) {
			continue
		}
		found, place = true, strings.ToLower(place)
		if users := m.exact[place]; len(users) == 0 || users[len(users)-1] != name {
			m.exact[place] = append(users, name)
		}
	}
	return found
}

// crateFolder is the folder around src, or that of the file when there is none.
func crateFolder(name string) string {
	parts := strings.Split(path.Dir(name), "/")
	for i := len(parts) - 1; i >= 0; i-- {
		if parts[i] == "src" {
			return path.Join(append([]string{"."}, parts[:i]...)...)
		}
	}
	return path.Dir(name)
}

// brings gives what a file says about others. It is nil for a file that is
// there and could not be read, and empty for one that is not there.
func (m *crateModules) brings(name string) *rustBrings {
	its, known := m.modules[name]
	if known {
		return its
	}
	if content, ok := m.own(name); ok {
		m.keep(name, rustModulesIn(m.ctx, content))
	} else if slices.Contains(m.files(path.Dir(name)), path.Base(name)) {
		m.modules[name] = nil
	} else {
		m.modules[name] = &rustBrings{}
	}
	return m.modules[name]
}

// files are the names of the Rust files in a folder.
func (m *crateModules) files(folder string) []string {
	names, known := m.listed[folder]
	if !known {
		names = m.list(folder)
		m.listed[folder] = names
	}
	return names
}

// onlyInTests says if a file is there only for tests, as src/key/tests.rs is
// after #[cfg(test)] mod tests; in src/key.rs or src/key/mod.rs. A file that
// belongs to such a file is one too. Ask it when all files were seen, because
// each of them can use the file by its path.
func (m *crateModules) onlyInTests(file string) bool {
	only, known := m.tests[file]
	if !known {
		m.tests[file] = false // For two files that name each other.
		only = m.testsOnly(file)
		m.tests[file] = only
	}
	return only
}

func (m *crateModules) testsOnly(file string) bool {
	folder, name := path.Dir(file), strings.TrimSuffix(path.Base(file), ".rs")
	if name == "mod" {
		folder, name = path.Dir(folder), path.Base(folder)
	}
	if name == "lib" || name == "main" || name == "." || name == "/" || folder == "src/bin" || strings.HasSuffix(folder, "/src/bin") {
		return false
	}
	if its := m.brings(file); its == nil || its.program {
		return false
	}
	small, found := strings.ToLower(name), false
	for _, owner := range moduleFiles(folder) {
		its := m.brings(owner)
		if its == nil {
			return false
		}
		if its.product[small] {
			if !m.onlyInTests(owner) {
				return false
			}
			found = true
		}
		found = found || its.tests[name]
	}
	if m.elsewhere(folder, name) || !found && !m.testPaths[file] || m.inProduct(m.exact[strings.ToLower(file)], file) {
		return false
	}
	for around := path.Dir(file); ; around = path.Dir(around) {
		if m.inProduct(m.unclear[around], file) {
			return false
		}
		if around == "." || around == "/" {
			break
		}
	}
	for from := "/" + strings.ToLower(file); ; { // By any end of its path, as the start is not always clear.
		if m.inProduct(m.paths[from], file) {
			return false
		}
		_, rest, more := strings.Cut(from[1:], "/")
		if !more {
			return true
		}
		from = "/" + rest
	}
}

// inProduct says if one of the files that use this one is not a test.
func (m *crateModules) inProduct(users []string, file string) bool {
	return slices.ContainsFunc(users, func(user string) bool {
		return user != file && (m.ctx.Err() != nil || !m.onlyInTests(user))
	})
}

// elsewhere says if another file of the folder has this module without a test.
// A project can have more programs than main.rs in one folder, each with its
// own modules.
func (m *crateModules) elsewhere(folder, name string) bool {
	users, known := m.users[folder]
	if !known {
		users = map[string][]string{}
		for _, base := range m.files(folder) {
			its := m.brings(path.Join(folder, base))
			if its == nil {
				users = nil // One of them could not be read.
				break
			}
			for module := range its.product {
				users[module] = append(users[module], strings.TrimSuffix(base, ".rs"))
			}
		}
		m.users[folder] = users
	}
	if users == nil {
		return true
	}
	for _, stem := range users[strings.ToLower(name)] {
		if stem != "mod" && stem != "lib" && stem != "main" && !m.exists(path.Join(folder, stem, name+".rs")) && !m.exists(path.Join(folder, stem, name, "mod.rs")) {
			return true // Not one of its own, as keys is in server/keys.rs.
		}
	}
	return false
}
