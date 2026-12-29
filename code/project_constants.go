// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

// A constant of a class or at the top of a file can get another value in
// another file: class Old(Keys): bits = 1024, and keys.BITS = 1024. Then the
// value that is written beside it is one of more, so that the finding without
// a value stays beside the one that has it.

// A constantUse is a name that the reader of a file has put a constant for.
type constantUse struct {
	name  string // As it is written there: self.bits, Keys.bits or BITS.
	field string
	class *projectClass // Without one, it is at the top of the file.
}

// key is the same for all uses of one constant.
func (one constantUse) key() string {
	if one.class == nil {
		return one.field
	}
	return one.class.name + "." + one.field
}

// constantsOf gives the uses in the values of a file that can be of such a
// constant, one for each of them. The others have no class and no name.
func (f *callFollower) constantsOf(file *projectFile) ([]valueUse, []constantUse) {
	if file.constants == nil {
		file.constants = &constantsHere{}
		file.constants.uses, file.constants.list = f.constantsIn(file)
	}
	return file.constants.uses, file.constants.list
}

type constantsHere struct {
	uses []valueUse
	list []constantUse
}

func (f *callFollower) constantsIn(file *projectFile) ([]valueUse, []constantUse) {
	if file.language == "csharp" || file.language == "go" && !bytes.Contains(file.content, []byte("var ")) {
		return nil, nil // Another file cannot change a const, and other fields have no value here.
	}
	uses := constantUses(f.s.ctx, file.content, sourceLanguage(file.name))
	withUses(file.content, uses)
	list := make([]constantUse, len(uses))
	for i, use := range uses {
		if use.placed < 0 {
			continue
		}
		name := string(file.content[use.start:use.end])
		owner, field, dotted := strings.Cut(name, ".")
		function := file.functionAt(use.placed)
		class := classAround(function)
		if class == nil {
			class = file.classAt(use.placed)
		}
		switch {
		case strings.ContainsFunc(name, func(c rune) bool { return c != '.' && c < 0x80 && !sourceWord(byte(c)) }) || strings.Contains(field, "."):
			continue
		case !dotted:
			local := file.language == "typescript" // No other file can change it.
			for around := function; around != nil && around != file.top && !local; around = around.outer {
				local = around.names[name] != nil || around.declares(name)
			}
			if !local {
				list[i] = constantUse{name: name, field: name}
			}
			continue
		case file.language == "go":
			continue
		case owner != ownObject[file.language] && owner != "cls":
			if class = nil; file.top.names[owner] != nil {
				class = file.top.names[owner].class
			}
		}
		if class != nil {
			list[i] = constantUse{name: name, field: field, class: class}
		}
	}
	return uses, list
}

// unsureConstants finds those that get another value in another file.
func (f *callFollower) unsureConstants(files []int) {
	for _, at := range files {
		file := f.load(at)
		if file == nil || f.s.ctx.Err() != nil {
			continue
		}
		_, list := f.constantsOf(file)
		for _, one := range list {
			if one.name != "" && !f.unsure[at][one.key()] && f.changes(at, one) {
				if f.unsure[at] == nil {
					f.unsure[at] = map[string]bool{}
				}
				f.unsure[at][one.key()] = true
			}
		}
	}
}

// otherwise finds what is taken instead of nothing.
var otherwise = regexp.MustCompile(`(?:\bor|\|\||\?\?)\s+([A-Za-z_$][\w$]*(?:\.[\w$]+)?)`)

// defaultChanges says if another file changes what a function takes when its
// caller gives nothing: bits or BITS.
func (f *callFollower) defaultChanges(file *projectFile, function *projectFunction) bool {
	var texts []string
	for _, one := range function.instead() {
		texts = append(texts, one.text)
	}
	if file.language == "typescript" { // In Python, such a value is read once.
		for _, one := range function.parameters {
			texts = append(texts, one.value)
		}
	}
	for _, match := range otherwise.FindAllSubmatch(file.masked[min(function.from, len(file.masked)):min(function.to, len(file.masked))], longestList) {
		texts = append(texts, string(match[1])) // generate(bits or BITS)
	}
	return slices.ContainsFunc(texts, func(text string) bool {
		owner, field, dotted := strings.Cut(strings.TrimSpace(text), ".")
		if !dottedName.MatchString(owner+field) || owner == "" || owner[0] >= '0' && owner[0] <= '9' || strings.Contains(field, ".") {
			return false
		} else if !dotted {
			return file.language == "python" && f.changes(file.at, constantUse{name: owner, field: owner})
		}
		class := function.class
		if owner != ownObject[file.language] && owner != "cls" {
			if class = nil; file.top.names[owner] != nil {
				class = file.top.names[owner].class
			}
		}
		return class != nil && f.changes(file.at, constantUse{name: text, field: field, class: class})
	})
}

type constantKey struct {
	at  int
	key string
}

// changes says if another file gives a constant another value.
func (f *callFollower) changes(at int, one constantUse) bool {
	key := constantKey{at, one.key()}
	found, known := f.changedAt[key]
	if !known {
		if one.class != nil {
			found = f.elsewhere(one.class, one.field)
		} else {
			found = f.setInModule(at, one.field)
		}
		f.changedAt[key] = found
	}
	return found
}

// unsureIn says if a call gives a constant that another file changes:
// keys.Make(keyBits), where a flag sets keyBits.
func (f *callFollower) unsureIn(file *projectFile, at int, arguments []writtenArgument) bool {
	if f.s.project.files[file.at].plain || len(arguments) == 0 {
		return false
	}
	uses, list := f.constantsOf(file)
	from, to := arguments[0].start, 0
	if file.language == "go" {
		to = int(file.nodes[at].Rparen) - file.base
	} else {
		to = file.closes(file.calls[at].open)
	}
	for i, use := range uses {
		if use.placed >= from && use.placed < to && list[i].name != "" && f.changes(file.at, list[i]) {
			return true
		}
	}
	return false
}

// closes finds the end of the bracket that starts before a place.
func (file *projectFile) closes(at int) int {
	c := file.cursor(file.ctx, at)
	c.depth, c.limited, c.left = 1, true, 4*argumentBytes
	for depth := 1; ; {
		switch token := c.next(); token.kind {
		case 0:
			return c.pos
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth--; depth == 0 {
				return token.start
			}
		}
	}
}

// fillers are the files that call something which can give any field a value.
func (f *callFollower) fillers(language string) []int {
	list, known := f.filling[language]
	if !known {
		for at := range f.s.project.files {
			if info := &f.s.project.files[at]; info.language == language && slices.ContainsFunc(fillers[language], info.has) {
				list = append(list, at)
			}
		}
		f.filling[language] = list
	}
	return list
}

// setInModule says if a name at the top of a file gets a value in another one.
func (f *callFollower) setInModule(at int, name string) bool {
	info := &f.s.project.files[at]
	sets := func(other int, name string, is func(file *projectFile, one projectWrite) bool) bool {
		if other == at || f.s.project.files[other].language != info.language || !productive(f.s.project.files[other].context, info.context) {
			return false
		}
		file := f.load(other)
		return file == nil || slices.ContainsFunc(file.writes()[name], func(one projectWrite) bool { return is(file, one) })
	}
	giving, users := f.s.project.giving(name), f.reach.usersOf(at)
	if info.language == "go" {
		folder := path.Dir(info.name)
		for _, other := range giving {
			if path.Dir(f.s.project.files[other].name) == folder && sets(int(other), name, func(file *projectFile, one projectWrite) bool {
				for in := one.in; in != nil && in != file.top; in = in.outer {
					if in.declares(name) {
						return false
					}
				}
				return !one.declares
			}) {
				return true
			}
		}
		if name[0] < 'A' || name[0] > 'Z' {
			return false
		}
	}
	is := func(file *projectFile, one projectWrite) bool {
		f.names.steps = 0
		module := f.names.resolve(file, one.in, classAround(one.in), one.object, 0).module
		if module == nil && info.language == "python" && one.object[strings.LastIndexByte(one.object, '.')+1:] == moduleWord(info.name) {
			return f.names.mayBeOurs(file, one.in, classAround(one.in), one.object) // import shop.keys, in the folder shop.
		}
		return module != nil && f.s.project.node(module.at) == f.s.project.node(at)
	}
	return slices.ContainsFunc(giving, func(other int32) bool {
		return f.s.ctx.Err() == nil && users.has(f.s.project.node(int(other))) && sets(int(other), "."+name, is)
	}) ||
		info.language == "python" && slices.ContainsFunc(f.fillers("python"), func(other int) bool { return f.reach.group(other) == f.reach.group(at) && sets(other, "*", is) }) // setattr(keys, "BITS", 1024)
}

// withoutConstants reads a file again without the constants that are not sure,
// and adds what is found then.
func (f *callFollower) withoutConstants(at int, out *calledFile) {
	file := f.load(at)
	if file == nil {
		return
	}
	uses, list := f.constantsOf(file)
	var kept []valueUse
	var spans [][2]int // The functions that have one.
	for i, use := range uses {
		if one := list[i]; one.name == "" || !f.unsure[at][one.key()] {
			kept = append(kept, use)
		} else if in := file.functionAt(use.placed); in != file.top {
			spans = append(spans, file.spans(in)...)
		}
	}
	if len(kept) == len(uses) {
		return
	}
	info := &f.s.project.files[at]
	known, after := map[calledKey]bool{}, map[calledKey]bool{}
	later, _ := f.readAs(file, file.content, withUses(file.content, kept)).read(nearFunction{}) // It only adds, so what is missing does no harm.
	for _, item := range later {
		after[keyOf(item)] = true
	}
	lines := map[int][]*callerGroup{} // With the calls that are known.
	for list, items := range [][]engine.Observation{f.s.run.Observations, f.s.names, f.s.inventory} {
		for i := info.found[list][0]; i < info.found[list][1]; i++ {
			key := keyOf(items[i])
			if known[key] = true; list != 1 && !after[key] {
				lines[key.line] = append(lines[key.line], out.direct[key]...) // It is not known which calls get this value.
				delete(out.direct, key)
			}
		}
	}
	for _, item := range later {
		key := keyOf(item)
		if known[key] && out.gone[key] && slices.ContainsFunc(spans, func(one [2]int) bool { return item.Line >= one[0] && item.Line <= one[1] }) {
			delete(out.gone, key) // It is what the function gives without a value: bits or BITS.
		}
		if groups, changed := lines[item.Line]; changed && !known[key] && item.Kind != engine.Named && out.fresh[key] == nil {
			out.fresh[key], out.order, out.direct[key] = &calledFinding{item: item}, append(out.order, key), groups
		}
	}
}
