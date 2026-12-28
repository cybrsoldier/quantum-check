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

// rustBrings are the ways in which a Rust file brings other files.
type rustBrings struct {
	product   map[string]bool // Modules such as mod keys; that the product can have.
	tests     map[string]bool // Those that only a test has.
	paths     []string        // The files that the product can have by their name, as in include!("keys.rs").
	testPaths []string        // Those that only a test has.
}

var (
	moduleOfFile = regexp.MustCompile(`\bmod\s+(?:r#)?([\pL_][\pL\pN_]*)\s*;`)
	// path = "keys.rs" can also be in cfg_attr, and the text for include! in concat!.
	fileOfModule = regexp.MustCompile(`(?:\bpath\s*=\s*|\binclude!\s*[({\[][^;]{0,200}?)r?#*"([^"\n]*\.rs)"`)
)

// rustModulesIn reads them. What is not clear is something that the product has.
func rustModulesIn(ctx context.Context, content []byte) *rustBrings {
	found := &rustBrings{product: map[string]bool{}, tests: map[string]bool{}}
	if !bytes.Contains(content, []byte("mod")) && !bytes.Contains(content, []byte("include!")) {
		return found
	}
	code, parts := rustTestParts(ctx, content)
	inTest := func(at int) bool { // The places come in their order.
		for len(parts) != 0 && parts[0][1] <= at {
			parts = parts[1:]
		}
		return len(parts) != 0 && parts[0][0] <= at
	}
	all := parts
	var marks [][2]int // The attributes of the modules that only a test has.
	depth, seen := 0, 0
	for _, match := range moduleOfFile.FindAllSubmatchIndex(code, -1) {
		from := attributesBefore(code, seen, match[0])
		for ; seen < match[0]; seen++ {
			switch code[seen] {
			case '(', '[', '{':
				depth++
			case ')', ']', '}':
				depth--
			}
		}
		name := string(code[match[2]:match[3]])
		if !inTest(match[0]) {
			found.product[name] = true
			continue
		}
		marks = append(marks, [2]int{from, match[0]})
		if depth > 0 {
			continue // Its file is in the folder of the module around it.
		}
		if files := fileOfModule.FindAllSubmatch(content[from:match[0]], -1); len(files) != 0 {
			for _, file := range files {
				found.testPaths = append(found.testPaths, string(file[1]))
			}
		} else if !bytes.Contains(content[from:match[0]], []byte("path")) {
			found.tests[name] = true
		}
	}
	parts = all
	for _, match := range fileOfModule.FindAllSubmatchIndex(content, -1) {
		for len(marks) != 0 && marks[0][1] <= match[0] {
			marks = marks[1:]
		}
		if match[0] < len(code) && !blank(code[match[0]]) && !inTest(match[0]) && (len(marks) == 0 || match[0] < marks[0][0]) {
			found.paths = append(found.paths, string(content[match[2]:match[3]]))
		}
	}
	return found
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
	for _, file := range its.paths {
		file = path.Clean("/" + strings.ReplaceAll(file, "\\", "/")) // Without .. at the start.
		m.paths[file] = append(m.paths[file], name)
	}
	for _, file := range its.testPaths {
		m.testPaths[path.Join(path.Dir(name), file)] = true
	}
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
	if name == "lib" || name == "main" || name == "." || name == "/" {
		return false
	}
	found := false
	for _, owner := range moduleFiles(folder) {
		its := m.brings(owner)
		if its == nil {
			return false
		}
		if its.product[name] {
			if !m.onlyInTests(owner) {
				return false
			}
			found = true
		}
		found = found || its.tests[name]
	}
	if m.elsewhere(folder, name) || !found && !m.testPaths[file] {
		return false
	}
	for from := "/" + file; from != "/"; { // By any end of its path, as the start is not always clear.
		for _, user := range m.paths[from] {
			if user != file && !m.onlyInTests(user) {
				return false
			}
		}
		_, rest, more := strings.Cut(from[1:], "/")
		if !more {
			break
		}
		from = "/" + rest
	}
	return true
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
	for _, stem := range users[name] {
		if stem != "mod" && stem != "lib" && stem != "main" && !m.exists(path.Join(folder, stem, name+".rs")) && !m.exists(path.Join(folder, stem, name, "mod.rs")) {
			return true // Not one of its own, as keys is in server/keys.rs.
		}
	}
	return false
}
