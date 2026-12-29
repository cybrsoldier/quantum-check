// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"path"
	"regexp"
	"slices"
	"strings"
)

// A constant does not always keep the value of its first line. The same file or
// another one can change it, a class that comes from another one can have its
// own, and a file that is imported below it can bring one with the same name.

// A laterStar is from local_settings import * below the constants of a file.
type laterStar struct {
	line   int
	module string
	sure   bool // It runs in any case.
}

// A nameChange is a line that gives something of its own file another value.
type nameChange struct {
	name, value string
	line        int
}

// changesName reads what gives a name another value: KEY_SIZE = 4096, or
// sizes.KEY_SIZE *= 2. There is no word before it, such as let or int. adds says
// that the value it has counts too.
func changesName(text []byte) (name string, right []byte, adds, found bool) {
	equals := bytes.IndexByte(text, '=')
	if equals <= 0 || equals+1 >= len(text) || bytes.IndexByte([]byte("=>~"), text[equals+1]) >= 0 || bytes.IndexByte([]byte("=!<>~:"), text[equals-1]) >= 0 {
		return "", nil, false, false
	}
	left := bytes.TrimRight(text[:equals], " \t")
	if without := bytes.TrimRight(left, "+-*/%&|^?"); len(without) != len(left) {
		left, adds = bytes.TrimRight(without, " \t"), true
	}
	if len(left) == 0 || len(left) > 120 || bytes.ContainsAny(left, " \t([,") {
		return "", nil, false, false
	}
	name = strings.TrimPrefix(string(left), "$")
	if strings.ContainsAny(name, "$:-") {
		name = strings.NewReplacer("::$", ".", "::", ".", "->", ".").Replace(name)
	}
	for part := range strings.SplitSeq(name, ".") {
		if !canBeName([]byte(part)) {
			return "", nil, false, false
		}
	}
	return name, text[equals+1:], adds, true
}

// changesOwn adds a value that a constant of the same file gets.
func (c *sharedConstants) changesOwn(family, file string, change nameChange, mark commentMark) {
	at := family + "\x00" + change.name
	list := c.named[at]
	for i := len(list) - 1; i >= 0 && list[i].file == file; i-- {
		if one := list[i]; !one.fixed && (one.value != change.value || change.value == "") && !c.full(c.count) {
			one.value, one.line, one.mark, one.open = change.value, change.line, mark, false
			c.count++
			c.named[at] = append(list, one)
			return
		}
	}
}

// afterIf leaves out if (...) before a statement.
func afterIf(text []byte) []byte {
	text = bytes.TrimPrefix(text, []byte("else "))
	rest, found := bytes.CutPrefix(text, []byte("if"))
	if rest = bytes.TrimLeft(rest, " \t"); !found || len(rest) == 0 || rest[0] != '(' {
		return text
	}
	depth := 0
	for i, c := range rest {
		if c == '(' {
			depth++
		} else if c == ')' {
			if depth--; depth == 0 {
				return bytes.TrimSpace(rest[i+1:])
			}
		}
	}
	return text
}

// changes reads what a line gives another value. own is for the names of its own
// file or class. It says if the line is no constant itself.
func (c *sharedConstants) changes(name, family, text string, line int, inside bool, mark commentMark, own func(change nameChange, adds bool)) (whole bool) {
	if family == "go" || family == "rust" || strings.IndexByte(text, '=') < 0 {
		return inside
	}
	parts := []string{text}
	if family != "python" && family != "ruby" && strings.ContainsAny(text, "{};") {
		parts = strings.FieldsFunc(text, func(c rune) bool { return c == '{' || c == '}' || c == ';' })
	}
	for i, part := range parts {
		key, right, adds, found := changesName(afterIf(bytes.TrimSpace([]byte(part))))
		if !found {
			continue
		}
		value := ""
		if !adds {
			value, _ = sharedValue(string(right), family)
		}
		owner, last, dotted := cutLast(key)
		first, _, _ := strings.Cut(owner, ".")
		switch {
		case !dotted:
			if inside || adds || i > 0 {
				own(nameChange{last, value, line}, adds)
				whole = true
			}
		case first == "this" || first == "self" && family != "php" || first == "parent" || first == "super":
			whole = true
		case first == "cls" || first == "static" || first == "Self" || first == "self":
			own(nameChange{last, value, line}, adds)
			whole = true
		case family == "script" && (owner == "exports" || owner == "module.exports" || owner == "global" || owner == "globalThis" || owner == "window"):
			if inside || adds {
				own(nameChange{last, value, line}, adds)
				whole = true
			}
		default:
			_, class, _ := cutLast(owner)
			whole = true
			if at := family + "\x00" + last; !c.full(c.changed) {
				c.changed++
				if c.changing == nil {
					c.changing = map[string][]outsideConstant{}
				}
				c.changing[strings.Clone(at)] = append(c.changing[at], outsideConstant{file: name, owner: strings.Clone(class), root: strings.Clone(first), value: strings.Clone(value), line: line, mark: mark, put: true})
			}
		}
	}
	return whole || inside
}

var (
	keptWords = wordSet("const final readonly val constexpr")
	baseName  = regexp.MustCompile(`[A-Za-z_][\w.\\]*`)
	notBase   = wordSet("public private protected virtual implements extends where with by")
)

// staysFixed says if nothing can give a constant another value.
func staysFixed(text []byte, family string, in sharedBlock) bool {
	switch {
	case in.kind == 't' || family == "python":
		return false
	case in.kind == 'e' || family == "ruby" || family == "rust" || family == "go" || text[0] == '#':
		return true
	}
	left, _, _ := bytes.Cut(text, []byte("="))
	for word := range strings.FieldsSeq(string(left)) {
		if keptWords[word] || word == "let" && family == "swift" {
			return true
		}
	}
	return false
}

// basesOf gives the classes that the class of this line comes from.
func basesOf(text []byte, class, family string) (bases []string) {
	at := bytes.Index(text, []byte(class))
	if at < 0 {
		return nil
	}
	rest := text[at+len(class):]
	if end := bytes.IndexByte(rest, '{'); end >= 0 {
		rest = rest[:end]
	}
	start := -1
	switch family {
	case "python":
		start = bytes.IndexByte(rest, '(') + 1
	case "ruby":
		start = bytes.IndexByte(rest, '<') + 1
	case "script", "php", "java":
		for _, word := range []string{"extends ", "implements "} {
			if at := bytes.Index(rest, []byte(word)); at >= 0 && (start < 0 || at < start) {
				start = at
			}
		}
		if start < 0 && family == "java" {
			start = bytes.LastIndexByte(rest, ':') + 1 // Kotlin.
		}
	case "csharp", "swift", "c":
		start = bytes.IndexByte(rest, ':') + 1
	}
	if start < 0 || start == 0 && !bytes.HasPrefix(bytes.TrimLeft(rest, " "), []byte("extends")) && !bytes.HasPrefix(bytes.TrimLeft(rest, " "), []byte("implements")) {
		return nil
	}
	for _, name := range baseName.FindAll(rest[start:], 8) {
		one := string(name)
		if at := strings.LastIndexAny(one, ".\\"); at >= 0 {
			one = one[at+1:]
		}
		if one != "" && !notBase[one] && one != class {
			bases = append(bases, one)
		}
	}
	return bases
}

// inherits notes which classes a class comes from.
func (c *sharedConstants) inherits(family, class string, bases []string) {
	if c.heirs == nil {
		c.heirs = map[string][]string{}
	}
	for _, base := range bases {
		if at := family + "\x00" + base; !c.full(c.classes) && !slices.Contains(c.heirs[at], class) {
			c.classes++
			c.heirs[at] = append(c.heirs[at], class)
		}
	}
}

// hasOwn notes that a class that comes from another one has something of this
// name: alg() { or alg = "md5".
func (c *sharedConstants) hasOwn(family, class string, text []byte) {
	if family == "python" {
		text = bytes.TrimPrefix(bytes.TrimPrefix(text, []byte("async ")), []byte("def "))
	}
	if end := bytes.IndexAny(text, "({=:;"); end > 0 {
		if name := lastName(text[:end]); name != "" && !c.full(c.classes) {
			if c.owned == nil {
				c.owned = map[string]bool{}
			}
			if at := family + "\x00" + class + "\x00" + name; !c.owned[at] {
				c.classes++
				c.owned[at] = true
			}
		}
	}
}

// heirsOf gives the classes that come from one, also through others.
func (c *sharedConstants) heirsOf(family, class string) (all []string) {
	const most = 200
	for list := []string{class}; len(list) != 0 && len(all) < most; list = list[1:] {
		for _, heir := range c.heirs[family+"\x00"+list[0]] {
			if c.looks++; heir != class && !slices.Contains(all, heir) && len(all) < most {
				all, list = append(all, heir), append(list, heir)
			}
		}
	}
	return all
}

// overrides says if a class of another file that comes from this one can have a
// method of the same name.
func (o *outsideNames) overrides(class, method string) bool {
	return slices.ContainsFunc(o.shared.heirsOf(o.family, class), func(heir string) bool { return o.shared.owned[o.family+"\x00"+heir+"\x00"+method] })
}

// withHeirs adds what the classes that come from a class of settings have, when
// the code does not say which one is used.
func (o *outsideNames) withHeirs(found []outsideConstant, name string) []outsideConstant {
	for _, class := range found {
		if class.owner == "" {
			continue
		}
		heirs := o.shared.heirsOf(o.family, class.owner)
		if len(heirs) == 0 {
			continue
		}
		for _, one := range o.shared.named[o.family+"\x00"+name] {
			if o.shared.looks++; o.shared.looks > o.shared.mostLooks() || len(found) > mostOutside {
				return found
			}
			if slices.Contains(heirs, one.owner) && !(one.test && !o.test) && o.sameProgram(one.file) && !slices.Contains(found, one) {
				found = append(found, one)
			}
		}
	}
	return found
}

// gives says if a line of any file gives what stands in a file another value:
// sizes.KEY_SIZE = 4096, or config.bits = 4096 for an object of that file.
func (o *outsideNames) gives(one outsideConstant, file string, way []string) bool {
	if one.file == file {
		return len(way) != 0 && one.owner == way[len(way)-1]
	}
	other := o.of(one.file)
	if len(way) == 0 {
		return other.module(one.root) == file
	}
	from, known := other.imports().names[one.root]
	if !known || one.owner != way[len(way)-1] && one.owner != one.root {
		return false
	}
	given := o.shared.importsOf(file).given
	if from.name != way[0] && !((from.name == givenByFile || from.name == "") && (one.root == way[0] || given == way[0])) {
		return false
	}
	return o.family == "python" && file == other.pythonFile(from.module) || o.family == "script" && file == other.scriptFile(from.module)
}

// changedLater adds the other values that something of a file gets.
func (o *outsideNames) changedLater(found []outsideConstant, file string, way []string, name string) []outsideConstant {
	if len(found) == 0 || !slices.ContainsFunc(found, func(one outsideConstant) bool { return !one.fixed }) {
		return found
	}
	for _, one := range o.shared.changing[o.family+"\x00"+name] {
		if o.shared.looks++; o.shared.looks > o.shared.mostLooks() || len(found) > 2*mostOutside {
			return found
		}
		if (o.test || !one.test) && !(o.shared.files[one.file].test && !o.test) && o.gives(one, file, way) {
			found = append(found, one)
		}
	}
	return found
}

// changedClass is the same for languages where the name of a class says enough:
// Sizes.bits = 4096.
func (o *outsideNames) changedClass(found []outsideConstant, name string) []outsideConstant {
	if len(found) == 0 || found[0].fixed || found[0].owner == "" {
		return found
	}
	owner := found[0].owner
	for _, one := range o.shared.changing[o.family+"\x00"+name] {
		if o.shared.looks++; o.shared.looks > o.shared.mostLooks() || len(found) > 2*mostOutside {
			return found
		}
		if one.owner == owner && (o.test || !o.shared.files[one.file].test) && o.sameProgram(one.file) {
			found = append(found, one)
		}
	}
	return found
}

// broughtLater is for from local_settings import * below a constant, which can
// bring another value for it.
func (o *outsideNames) broughtLater(found []outsideConstant, file, name string) []outsideConstant {
	at := o.shared.files[file]
	if at == nil || len(at.later) == 0 || len(found) == 0 {
		return found
	}
	other := o.of(file)
	for _, star := range at.later {
		if !slices.ContainsFunc(found, func(one outsideConstant) bool { return one.file == file && one.line < star.line }) {
			continue
		}
		from := other.pythonFile(star.module)
		if from == "" {
			if strings.HasPrefix(star.module, ".") || configLike.MatchString(star.module) || strings.Contains(star.module, "local") { // It is not in the folder.
				for i := range found {
					found[i].open = true
				}
			}
			continue
		}
		more := o.in(from, nil, name)
		if len(more) != 0 && star.sure {
			found = nil
		}
		found = append(found, more...)
	}
	return found
}

// clear gives the constants that are meant when several files of the project
// have one that fits. When that is not clear, there are none.
func (o *outsideNames) clear(all, near []outsideConstant) []outsideConstant {
	differ := func(list []outsideConstant) bool {
		return slices.ContainsFunc(list, func(one outsideConstant) bool {
			return path.Dir(one.file) != path.Dir(list[0].file) && one.value != list[0].value
		})
	}
	if len(all) == 0 || !differ(all) {
		return near
	}
	narrower := func(fits func(one outsideConstant) bool) bool {
		if less := slices.DeleteFunc(slices.Clone(all), func(one outsideConstant) bool { return !fits(one) }); len(less) != 0 {
			all = less
		}
		return !differ(all)
	}
	if o.family == "ruby" {
		named := map[string]bool{}
		for _, place := range o.imports().stars {
			named[strings.TrimSuffix(path.Join(path.Dir(o.file), place), ".rb")+".rb"] = true
		}
		if narrower(func(one outsideConstant) bool { return named[one.file] }) {
			return all
		}
	}
	if o.family == "ruby" || o.family == "swift" {
		around := map[string]bool{}
		for _, match := range moduleAround.FindAllSubmatch(o.text, 200) {
			around[string(match[1])] = true
		}
		if narrower(func(one outsideConstant) bool { return one.root != one.owner && around[one.root] }) {
			return all
		}
	}
	own := o.program(o.file)
	if narrower(func(one outsideConstant) bool { return o.program(one.file) == own }) {
		return all
	}
	folder := path.Dir(o.file) + "/"
	if narrower(func(one outsideConstant) bool { // In the folder of this file, or in one around it.
		return path.Dir(one.file) != "." && strings.HasPrefix(folder, path.Dir(one.file)+"/") || strings.HasPrefix(path.Dir(one.file)+"/", folder)
	}) {
		return all
	}
	return nil
}

var moduleAround = regexp.MustCompile(`(?m)^[ \t]*(?:module|class|enum|struct|extension)[ \t]+(\w+)`)
