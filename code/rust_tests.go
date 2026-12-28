// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"context"
	"math"
	"path"
	"regexp"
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
	if bytes.HasPrefix(content, []byte(settingsBOM)) {
		content = append([]byte("   "), content[len(settingsBOM):]...)
	}
	masked, starts := sourceMask(ctx, content, "rust") // Both are empty when time ran out.
	code := bytes.Clone(masked)
	for i := range code {
		if !starts[i] && code[i] != '\r' && code[i] != '\n' {
			code[i] = ' ' // Part of a text, where a bracket closes nothing.
		}
	}
	var parts [][2]int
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
			return linesOf(content, code, parts) // It has no end, so the rest is not clear.
		case !rustTestAttribute(text):
			i = end - 1
			continue
		case inner && first:
			return []lineRange{{1, math.MaxInt}}
		case inner:
			i = end - 1
			continue
		}
		first = false
		stop := rustItemEnd(code, end)
		if stop < 0 {
			return linesOf(content, code, parts)
		}
		parts = append(parts, [2]int{i, stop})
		i = stop - 1
	}
	return linesOf(content, code, parts)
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
	if i < len(code) && code[i] == '$' {
		return macroPartEnd(code, i)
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
// except after attributes such as $(#[$attribute])*.
func macroPartEnd(code []byte, i int) int {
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
			return -1
		}
		attributes := bytes.HasPrefix(bytes.TrimSpace(code[start:i]), []byte("#"))
		if i++; i < len(code) && strings.IndexByte("*+?", code[i]) >= 0 {
			i++
		}
		if attributes {
			return rustItemEnd(code, i)
		}
		return i
	}
	for i < len(code) && sourceWord(code[i]) {
		i++
	}
	return i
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
		return rustConstant
	}
	return rustStatement
}

// moduleOfFile is a line such as mod tests; that puts another file here, with
// the attributes before it.
var (
	moduleOfFile = regexp.MustCompile(`(?m)^[ \t]*((?:#\[[^\]\n]*\]\s*(?://[^\n]*\s*)*)*)(?:pub(?:\([^)\n]*\))?[ \t]+)?mod[ \t]+([A-Za-z_][A-Za-z0-9_]*)[ \t]*;`)
	modulePath   = regexp.MustCompile(`#\[[ \t]*path[ \t]*=[ \t]*"([^"\n]*)"`)
	noAttribute  = regexp.MustCompile(`"[^"\n]*"|//[^\n]*`)
)

// rustModulesIn says for each module that a file puts in another file if only
// a test has it. One with #[path = "keys.rs"] is there under that path.
func rustModulesIn(content []byte) map[string]bool {
	found := map[string]bool{}
	for _, match := range moduleOfFile.FindAllSubmatch(content, -1) {
		only, marks, name := false, noAttribute.ReplaceAll(match[1], nil), string(match[2])
		for i := 0; i < len(marks); i++ {
			if marks[i] != '#' {
				continue
			}
			if text, end, _ := rustAttribute(marks, i); end > 0 {
				only, i = only || rustTestAttribute(text), end-1
			}
		}
		if place := modulePath.FindSubmatch(match[1]); place != nil {
			name = path.Clean(string(place[1]))
		}
		if before, known := found[name]; known {
			only = only && before
		}
		found[name] = only
	}
	return found
}

// onlyInTests says if a file is there only for tests, as src/key/tests.rs is
// after #[cfg(test)] mod tests; in src/key.rs or src/key/mod.rs. A file that
// belongs to such a file is one too.
func (m *crateModules) onlyInTests(file string) bool {
	only, known := m.tests[file]
	if !known {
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
		m.facts(owner)
		if test, known := m.modules[owner][name]; known {
			if !test && !m.onlyInTests(owner) {
				return false
			}
			found = true
		}
	}
	return found && !m.elsewhere(folder, name) && !m.elsewhere(folder, strings.TrimPrefix(file, folder+"/"))
}

// elsewhere says if another file of the folder has this module without a test.
// A project can have more programs than main.rs in one folder, each with its
// own modules.
func (m *crateModules) elsewhere(folder, name string) bool {
	users, known := m.users[folder]
	if !known {
		users = map[string][]string{}
		for _, base := range m.list(folder) {
			other := path.Join(folder, base)
			m.facts(other)
			for module, test := range m.modules[other] {
				if !test {
					users[module] = append(users[module], strings.TrimSuffix(base, ".rs"))
				}
			}
		}
		m.users[folder] = users
	}
	for _, stem := range users[name] {
		if strings.HasSuffix(name, ".rs") { // By its path.
			return true
		}
		if stem != "mod" && stem != "lib" && stem != "main" && !m.exists(path.Join(folder, stem, name+".rs")) && !m.exists(path.Join(folder, stem, name, "mod.rs")) {
			return true // Not one of its own, as keys is in server/keys.rs.
		}
	}
	return false
}
