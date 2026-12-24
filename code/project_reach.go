// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"encoding/json"
	"iter"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"
)

// This part says which files of a project a file can use: those that it brings
// in, and what these bring in in turn. Only such a file is opened again when it
// has a call with the name of a function that is followed.
//
// While the files are read, only hashes are kept of what each one brings in. A
// hash is one of a place in the project, or of the end of a path, as in
// import '@/lib/keys' and import shop.keys. That two files are named the same
// way does no harm: then one more file is opened. In C# a file sees everything.

const (
	importedPath = "\x01" // A place in the project: require('./keys') and from . import keys.
	importedName = "\x02" // A path that can start in another folder. In Go it is whole.
	importedPack = "\x08" // A package of JavaScript by the name that it has in package.json: require('@acme/keys').
	importedWord = "\x0c" // The same name, for a file that is called like it: require('keys').

	mostWalked = 1 << 28 // From file to file, for all functions together. After that, a file counts as one that can use every other.
)

// knownAs calls each for the hashes that a file is brought in with.
func (p *projectIndex) knownAs(at int, each func(word uint32)) {
	info := &p.files[at]
	ends := func(place string, from func(folder string) bool) {
		for folder, rest := ".", place; ; {
			if from(folder) {
				each(wordHash([]byte(importedName + rest)))
			}
			first, after, more := strings.Cut(rest, "/")
			if !more {
				return
			}
			folder, rest = path.Join(folder, first), after
		}
	}
	switch info.language {
	case "typescript":
		place := scriptPlace(info.name)
		each(wordHash([]byte(importedPath + place)))
		each(wordHash([]byte(importedWord + path.Base(place))))
		ends(place, func(string) bool { return true })
		if folder, last := path.Split(place); place != withoutEnding(info.name) && (last == "src" || last == "lib" || last == "dist") && folder != "" {
			each(wordHash([]byte(importedName + path.Base(folder)))) // packages/keys/src/index.ts for @acme/keys
			each(wordHash([]byte(importedWord + path.Base(folder))))
		}
		for folder, below := path.Dir(info.name), path.Base(info.name); ; folder, below = path.Dir(folder), path.Join(path.Base(folder), below) {
			if of, found := p.packages[folder]; found {
				if entry, known := p.entry(of); !known || entry == at {
					each(wordHash([]byte(importedPack + of.name)))
				}
				each(wordHash([]byte(importedPack + of.name + "/" + scriptPlace(below))))
				if first, rest, _ := strings.Cut(scriptPlace(below), "/"); rest != "" && (first == "src" || first == "lib" || first == "source" || first == "dist") {
					each(wordHash([]byte(importedPack + of.name + "/" + rest)))
				}
				break
			}
			if folder == "." || folder == "/" {
				break
			}
		}
		for alias := range p.aliasesOf(p.aliasAt, place) {
			if name, found := alias.nameOf(place); found {
				each(wordHash([]byte(importedPack + name)))
			}
		}
	case "python":
		place := strings.TrimSuffix(strings.TrimSuffix(info.name, ".py"), "/__init__")
		each(wordHash([]byte(importedPath + place)))
		packed := func(folder string) bool {
			_, found := p.byName[path.Join(folder, "__init__.py")]
			return found
		}
		ends(place, func(folder string) bool {
			return !packed(folder) || path.Base(folder) == "src" && !packed(path.Dir(folder))
		})
	case "go":
		folder, within := path.Dir(info.name), false
		for _, module := range p.modules {
			if folder == module.folder {
				each(wordHash([]byte(importedName + module.path)))
				within = true
			} else if rest, inside := strings.CutPrefix(folder, module.folder+"/"); inside || module.folder == "." {
				each(wordHash([]byte(importedName + module.path + "/" + rest)))
				within = true
			}
		}
		if !within { // Nobody says how its import starts, see goNear.
			each(wordHash([]byte(importedName + "/" + path.Base(folder))))
		}
	}
}

// named gives the files that can be brought in with this hash.
func (p *projectIndex) named(word uint32) []int32 {
	if p.known == nil {
		p.known = map[uint32][]int32{}
		for at := range p.files {
			if p.files[at].context != "vendored" && p.node(at) == at {
				p.knownAs(at, func(word uint32) { p.known[word] = append(p.known[word], int32(at)) })
			}
		}
	}
	return p.known[word]
}

// ending gives the files of a language whose place ends like this, such as
// services/auth/acme/keys.py for acme/keys. It can start in any folder that a
// project puts on its path.
func (p *projectIndex) ending(place, language string) (list []int) {
	for _, at := range p.named(wordHash([]byte(importedName + place))) {
		if info := &p.files[at]; info.language == language {
			if own := strings.TrimSuffix(strings.TrimSuffix(scriptPlace(info.name), ".py"), "/__init__"); own == place || strings.HasSuffix(own, "/"+place) {
				list = append(list, int(at))
			}
		}
	}
	return list
}

// onlyEnding gives such a file when there is one only, and the place has more
// than one part.
func (p *projectIndex) onlyEnding(place, language string) (int, bool) {
	if !strings.Contains(place, "/") {
		return 0, false
	}
	if list := p.ending(place, language); len(list) == 1 {
		return list[0], true
	}
	return 0, false
}

// node is the first file of the folder in Go, which stands for all of them, and
// the file itself in other languages.
func (p *projectIndex) node(at int) int {
	if info := &p.files[at]; info.language == "go" {
		return p.folders[path.Dir(info.name)][0]
	}
	return at
}

// A reachSet is the files that a file can use, or those that can use it.
type reachSet struct {
	from  int
	round uint32
	in    []uint32 // The round in which a file was found, and one more for the second kind of ways.
	nodes []int32
	all   bool
	near  fileSet // In place of the rounds, for a set that is made from the links of all files.
	wide  fileSet
	many  int
	most  int // The steps for this set and others like it, see walked.
	steps *int
}

func (r *reachSet) has(node int) bool {
	if r.wide != nil {
		return r.wide.has(node)
	}
	return r.all || r.in[node]-r.round <= 1
}

// first says if a file was found with the first kind of ways.
func (r *reachSet) first(node int) bool {
	if r.wide != nil {
		return r.near.has(node)
	}
	return r.in[node] == r.round
}

func (r *reachSet) len() int {
	if r.wide != nil {
		return r.many
	}
	return len(r.nodes)
}

func (r *reachSet) each(do func(node int) bool) {
	if r.wide != nil {
		r.wide.each(do)
		return
	}
	for _, node := range r.nodes {
		if !do(int(node)) {
			return
		}
	}
}

// A projectReach has the ways from file to file, see node.
type projectReach struct {
	index  *projectIndex
	more   func() bool // It says if there is time.
	uses   [][]int32   // What each file brings in. It is nil until it was asked for.
	packed map[uint32]uint32
	below  map[int][]int32 // The files with a class that is made from one in this file.
	over   map[int][]int32 // The files with one that a class in this file is made from.
	users  [][]int32
	ahead  reachSet
	back   reachSet
	above  reachSet
	groups []int // See group.
	walked int
	linked bool        // The links were looked for.
	links  *reachLinks // Nil when there was no room or no time for them.
}

// broughtIn gives the files that one brings in itself.
func (r *projectReach) broughtIn(node int) []int32 {
	if r.uses == nil {
		r.uses = make([][]int32, len(r.index.files))
	}
	if r.uses[node] != nil {
		return r.uses[node]
	}
	info := &r.index.files[node]
	list := []int32{}
	add := func(at int) {
		var not []uint32 // A package of the project is no file that is called like it.
		for _, word := range r.index.files[at].brings {
			if other, found := r.packs()[word]; found {
				not = append(not, other)
			}
		}
		for _, word := range r.index.files[at].brings {
			if slices.Contains(not, word) {
				continue
			}
			for _, other := range r.index.named(word) {
				if int(other) != node && r.index.files[other].language == info.language {
					list = append(list, other)
				}
			}
		}
	}
	if info.language == "go" {
		for _, at := range r.index.folders[path.Dir(info.name)] {
			add(at)
		}
	} else {
		add(node)
	}
	slices.Sort(list)
	r.uses[node] = slices.Clip(slices.Compact(list))
	return r.uses[node]
}

// packs gives, for each package of the project, what a file could be called for
// the same import.
func (r *projectReach) packs() map[uint32]uint32 {
	if r.packed == nil {
		r.packed = map[uint32]uint32{}
		for name := range r.index.packed {
			scope, inner, found := strings.Cut(name, "/")
			if !found {
				inner = scope
			}
			r.packed[wordHash([]byte(importedPack+name))] = wordHash([]byte(importedWord + scriptPlace(inner)))
		}
	}
	return r.packed
}

// madeFrom gives the files with a class that is made from one in this file, and
// that can use this file. A call of maker.make() here can be one of theirs, for
// class Keys(Maker).
func (r *projectReach) madeFrom(node int) []int32 {
	if r.below == nil {
		r.link() // It asks for these, too.
	}
	if r.below != nil {
		return r.below[node]
	}
	r.below, r.over = map[int][]int32{}, map[int][]int32{}
	type base struct{ name, other string } // The name of a class, and the one that it has where another is made from it.
	from := map[int][]base{}
	has := func(list []int, at int) bool {
		_, found := slices.BinarySearch(list, at)
		return found
	}
	for name := range r.index.declared {
		for _, other := range r.index.namesOf(name, nil) {
			for _, made := range r.index.bases[other] {
				if !has(r.index.declared[other], made) { // Else it has a class of that name itself.
					from[made] = append(from[made], base{name, other})
				}
			}
		}
	}
	for _, made := range slices.Sorted(maps.Keys(from)) {
		add := func(at int) {
			if list := r.below[at]; at != made && r.index.files[at].language == r.index.files[made].language && (len(list) == 0 || int(list[len(list)-1]) != made) {
				r.below[at], r.over[made] = append(list, int32(made)), append(r.over[made], int32(at))
			}
		}
		var above *reachSet
		if r.links != nil {
			near := r.links.nearOf(made)
			above = &reachSet{near: near, wide: near, many: near.len()}
		} else {
			above = r.spread(&r.above, made, r.broughtIn, nil)
		}
		names := map[string][]string{}
		for _, base := range from[made] {
			declaring := r.index.declared[base.name]
			if above.all { // There was no time to look further.
				if len(declaring) <= sameClassNames {
					for _, at := range declaring {
						add(at)
					}
					continue
				}
				for _, at := range r.broughtIn(made) {
					if has(declaring, int(at)) {
						add(int(at))
					}
				}
				continue
			}
			if base.name != base.other && names[base.name] == nil {
				names[base.name] = r.index.namesOf(base.name, above.has)
			}
			if base.name != base.other && !slices.Contains(names[base.name], base.other) {
				continue
			}
			if len(declaring) <= above.len() {
				for _, at := range declaring {
					if above.has(at) {
						add(at)
					}
				}
				continue
			}
			above.each(func(at int) bool {
				if has(declaring, at) {
					add(at)
				}
				return true
			})
		}
	}
	return r.below[node]
}

// sameClassNames is how many files can have a class of one name before the ones
// that are made from it need to bring in its file themselves. It counts only
// when there are too many ways to follow.
const sameClassNames = 8

// brings says if a file brings in another one itself.
func (r *projectReach) brings(at, other int) (found bool) {
	r.index.knownAs(other, func(word uint32) {
		if !found {
			_, found = slices.BinarySearch(r.index.files[at].brings, word)
		}
	})
	return found
}

// broughtBy gives the files that bring in this one.
func (r *projectReach) broughtBy(node int) []int32 {
	if r.users == nil {
		r.users = make([][]int32, len(r.index.files))
		for at := range r.index.files {
			if at%256 == 0 && !r.more() {
				break
			}
			if r.index.node(at) == at {
				for _, other := range r.broughtIn(at) {
					r.users[other] = append(r.users[other], int32(at))
				}
			}
		}
	}
	return r.users[node]
}

// usable gives the files that a file can use: what it brings in, and what is
// brought in there, and then the classes that are made from one of these. What
// their files bring in is not for it.
func (r *projectReach) usable(at int) *reachSet {
	links := r.link()
	if links == nil {
		return r.spread(&r.ahead, at, r.broughtIn, r.madeFrom)
	}
	if node, set := r.index.node(at), &r.ahead; set.wide == nil || set.from != node {
		set.from, set.wide = node, links.wideOf(node, r.madeFrom)
		set.near = links.nearOf(node) // After madeFrom, which asks for others.
		set.many = set.wide.len()
	}
	return &r.ahead
}

// calls says if a file of this set can call something with one of these words
// that is in another one. For a class that is only made from one it can use,
// that one must have the word, too.
func (r *projectReach) calls(set *reachSet, node int, words []uint32) bool {
	if !set.has(node) || set.all || set.first(node) {
		return set.has(node)
	}
	list := []int32{int32(node)}
	for i := 0; i < len(list); i++ {
		for _, over := range r.over[int(list[i])] {
			if !set.has(int(over)) || slices.Contains(list, over) {
				continue
			}
			if slices.ContainsFunc(words, r.index.files[over].has) {
				return true
			}
			list = append(list, over)
		}
	}
	return false
}

// group gives a number that is the same for files that can get objects from each
// other: those that are linked in any way, and those of one package.
func (r *projectReach) group(at int) int {
	if r.groups == nil {
		r.groups = make([]int, len(r.index.files))
		for i := range r.groups {
			r.groups[i] = i
		}
		first := map[string]int{}
		for i := range r.index.files {
			language := r.index.files[i].language
			place := language
			switch language {
			case "typescript":
				place += r.index.packageOf(path.Dir(r.index.files[i].name))
			case "go":
				place += r.index.moduleOf(path.Dir(r.index.files[i].name))
			case "csharp":
				continue
			}
			if other, known := first[place]; known {
				r.join(i, other)
			} else {
				first[place] = i
			}
		}
		for i := range r.index.files {
			if language := r.index.files[i].language; language == "typescript" || language == "go" && r.index.node(i) == i {
				for _, other := range r.broughtIn(i) {
					r.join(i, int(other))
				}
			}
		}
		for i := range r.groups {
			r.groups[i] = r.root(i)
		}
	}
	return r.groups[at]
}

func (r *projectReach) join(a, b int) { r.groups[r.root(a)] = r.root(b) }

func (r *projectReach) root(at int) int {
	for r.groups[at] != at {
		r.groups[at] = r.groups[r.groups[at]]
		at = r.groups[at]
	}
	return at
}

// isOver says if a file has a class that one in the other file is made from, or
// is that file itself. Only then cls(1024) can make it.
func (r *projectReach) isOver(at, node int) bool {
	r.madeFrom(node)
	list := []int32{int32(node)}
	for i := 0; i < len(list); i++ {
		if int(list[i]) == at {
			return true
		}
		for _, over := range r.over[int(list[i])] {
			if !slices.Contains(list, over) {
				list = append(list, over)
			}
		}
	}
	return false
}

// usersOf gives the files that can use a file.
func (r *projectReach) usersOf(at int) *reachSet {
	r.madeFrom(at)
	return r.spread(&r.back, at, func(node int) []int32 { return r.over[node] }, r.broughtBy)
}

// spread follows the first kind of ways as far as they go, and from all of
// these files the second kind.
func (r *projectReach) spread(set *reachSet, at int, first, then func(node int) []int32) *reachSet {
	from := r.index.node(at)
	if set.in != nil && set.from == from {
		return set
	}
	if set.in == nil {
		set.in = make([]uint32, len(r.index.files))
		set.most, set.steps = mostWalked, &r.walked
		if set == &r.above {
			set.most, set.steps = mostWalked/4, new(int)
		}
	}
	set.from, set.nodes = from, append(set.nodes[:0], int32(from))
	set.round += 2
	set.in[from] = set.round
	for kind, next := range []func(node int) []int32{first, then} {
		for i := 0; next != nil && i < len(set.nodes) && !set.all; i++ {
			list := next(int(set.nodes[i]))
			for _, other := range list {
				if set.in[other]-set.round > 1 {
					set.in[other] = set.round + uint32(kind)
					set.nodes = append(set.nodes, other)
				}
			}
			*set.steps += 1 + len(list)
			set.all = *set.steps > set.most || i%1024 == 1023 && !r.more()
		}
	}
	return set
}

// pythonBrings gives what the lines of a file of Python that import bring in.
func pythonBrings(name string, content []byte, given func(name, module string)) (brings []uint32) {
	place := func(module string) (string, bool) {
		rest := strings.TrimLeft(module, ".")
		up := len(module) - len(rest)
		if rest = strings.ReplaceAll(rest, ".", "/"); up == 0 {
			return importedName + rest, rest != ""
		}
		folder := path.Dir(name)
		for ; up > 1; up-- {
			folder = path.Dir(folder)
		}
		return importedPath + path.Join(folder, rest), true
	}
	add := func(place string) {
		brings = append(brings, wordHash([]byte(place)))
		if whole, outside := strings.CutPrefix(place, importedName); outside { // from shop.keys import make, when the folder shop is looked at.
			if _, below, deeper := strings.Cut(whole, "/"); deeper {
				brings = append(brings, wordHash([]byte(importedPath+below)))
			}
		}
	}
	blank := func(rest []byte) bool { return len(rest) != 0 && (rest[0] == ' ' || rest[0] == '\t') }
	linesWith(content, "import", "#", func(rest []byte) {
		if !blank(rest) {
			return
		}
		rest, _, _ = bytes.Cut(rest, []byte("#"))
		rest, _, _ = bytes.Cut(rest, []byte(";"))
		for part := range bytes.SplitSeq(rest, []byte(",")) {
			if fields := bytes.Fields(part); len(fields) != 0 {
				if whole, fits := place(string(fields[0])); fits {
					add(whole)
				}
				name := string(fields[0])
				given(string(fields[len(fields)-1]), name[strings.LastIndexByte(name, '.')+1:]) // import shop.keys as keys
			}
		}
	})
	linesWith(content, "from", "#", func(rest []byte) {
		module, names, found := bytes.Cut(rest, []byte("import"))
		if !found || !blank(rest) {
			return
		}
		whole, fits := place(string(bytes.TrimSpace(module)))
		if !fits {
			return
		}
		add(whole)
		for line := range bytes.SplitSeq(names, []byte("\n")) {
			line, _, _ = bytes.Cut(line, []byte("#"))
			found := plainWords.FindAll(line, longestList)
			for i, word := range found {
				if len(word) <= longestWord {
					add(path.Join(whole, string(word))) // from shop import keys
					if given(string(word), string(word)); i > 1 && string(found[i-1]) == "as" {
						given(string(word), string(found[i-2]))
					}
				}
			}
		}
	})
	return brings
}

// scriptBrings gives what a file of JavaScript brings in. It calls rename for
// other names that a function gets with it.
func scriptBrings(name string, content []byte, rename func(name, other []byte)) (brings []uint32) {
	folder := path.Dir(name)
	for _, before := range []string{"from", "require(", "import("} {
		for at := 0; ; {
			next := bytes.Index(content[at:], []byte(before))
			if next < 0 {
				break
			}
			start := at + next
			at = start + len(before)
			if start > 0 && sourceWord(content[start-1]) {
				continue
			}
			near := min(len(content), at+2*longestName)
			rest := afterBlanks(content[at:near])
			if len(rest) == 0 || rest[0] != '\'' && rest[0] != '"' && rest[0] != '`' {
				if before != "from" { // require(path.join(__dirname, 'keys'))
					line, _, _ := bytes.Cut(rest, []byte("\n"))
					if parts := pathParts.FindAll(line, 8); len(parts) != 0 {
						addPathEnd(&brings, parts[len(parts)-1])
					}
				}
				continue
			}
			end := bytes.IndexByte(rest[1:], rest[0])
			if end < 0 {
				continue
			}
			module := string(rest[1 : 1+end])
			if rest[0] == '`' && strings.Contains(module, "$") { // require(`${folder}/keys`)
				addPathEnd(&brings, rest[1:1+end])
				continue
			}
			word := addScriptPlace(&brings, folder, module)
			if word == "" {
				continue
			}
			part := []byte(word)
			if before == "require(" { // require('./keys').make, and require('./keys')(1024)
				after := content[near-len(rest)+2+end:]
				after = bytes.TrimLeft(after[:min(len(after), longestWord+len(" ). "))], " \t)")
				stop := bytes.IndexFunc(after, func(c rune) bool { return c >= 0x80 || c != '.' && !sourceWord(byte(c)) })
				if stop < 0 { // The file ends here, or the name is too long.
					stop = len(after)
				}
				if stop > 1 && stop <= longestWord+1 && after[0] == '.' {
					part = after[bytes.LastIndexByte(after[:stop], '.')+1 : stop]
				}
			}
			givenNames(content[max(0, start-2*longestWord):start], []byte(moduleWord(name)), part, rename)
		}
	}
	return brings
}

var pathParts = regexp.MustCompile("['\"`][^'\"`]+['\"`]")

// addPathEnd notes the last part of a path that is put together.
func addPathEnd(brings *[]uint32, part []byte) {
	if name := moduleWord(string(bytes.Trim(part, "'\"`"))); name != "" && !strings.ContainsAny(name, "${}") {
		*brings = append(*brings, wordHash([]byte(importedName+name)))
	}
}

// nodeModules are in Node itself, so they are never a file of the project.
var nodeModules = wordSet("assert async_hooks buffer child_process cluster console constants crypto dgram diagnostics_channel dns domain events fs http http2 https inspector module net os path perf_hooks " +
	"process punycode querystring readline repl stream string_decoder timers tls trace_events tty url util v8 vm wasi worker_threads zlib")

// addScriptPlace notes a module that is brought in, if it can be of the
// project, and gives the name of its file.
func addScriptPlace(brings *[]uint32, folder, module string) string {
	place := importedPath
	switch {
	case strings.HasPrefix(module, "."):
		whole := withoutEnding(path.Join(folder, module))
		if place += scriptPlace(whole); path.Base(whole) == "index" {
			*brings = append(*brings, wordHash([]byte(importedPath+whole))) // ./index is a folder with this name, too.
		}
		for _, other := range builtFrom(whole) {
			*brings = append(*brings, wordHash([]byte(importedPath+scriptPlace(other))))
		}
	default:
		rest, _, own := sourcePlace(module)
		if scope, inner, found := strings.Cut(module, "/"); !own && found && strings.HasPrefix(scope, "@") {
			rest = inner // @acme/keys
		} else if !own && !found {
			rest = strings.TrimLeft(module, "@#~$") // '#keys' can be a name for a file, and 'keys' a package of the project.
		} else if !own {
			rest = strings.TrimLeft(module, "#$") // '$lib/keys' can be src/lib/keys.
		}
		*brings = append(*brings, wordHash([]byte(importedPack+module)))
		if plain := scriptPlace(module); plain != module { // @acme/keys/rsa.js
			*brings = append(*brings, wordHash([]byte(importedPack+plain)))
		}
		for _, other := range builtFrom(module) {
			*brings = append(*brings, wordHash([]byte(importedPack+scriptPlace(other))))
		}
		if nodeModules[module] {
			return moduleWord(module)
		}
		if place = importedName + scriptPlace(rest); !own && !strings.Contains(rest, "/") {
			place = importedWord + scriptPlace(rest)
		} else if own && (rest == "" || scriptPlace(rest) == ".") { // '@/' and '@/index'
			place, module = importedName+"src", "src"
		}
	}
	*brings = append(*brings, wordHash([]byte(place)))
	return moduleWord(module)
}

// givenNames reads what stands before from './keys' and require('./keys'): the
// names in brackets, and the one that the whole gets.
func givenNames(before, own, whole []byte, rename func(name, other []byte)) {
	before = bytes.TrimRight(before, " \t\r\n")
	before = bytes.TrimRight(bytes.TrimSuffix(before, []byte("await")), " \t\r\n")
	before = bytes.TrimRight(bytes.TrimRight(before, "=:"), " \t\r\n") // rsaKey: require('./keys')
	if len(before) == 0 {
		return
	}
	if before[len(before)-1] == '}' {
		start := bytes.LastIndexByte(before, '{')
		passed := start >= 0 && bytes.HasSuffix(bytes.TrimRight(before[:start], " \t"), []byte("export"))
		for part := range bytes.SplitSeq(before[start+1:len(before)-1], []byte(",")) {
			words := plainWords.FindAll(part, 4)
			if len(words) == 0 {
				continue
			}
			first, last := words[0], words[len(words)-1]
			if len(words) == 1 {
				if passed && string(first) == defaultName { // export { default } from './keys'
					rename(whole, own)
				}
				continue
			}
			if string(first) == defaultName {
				first = whole // export { default as make } from './keys'
			}
			if passed && string(last) == defaultName {
				last = own // export { make as default } from './keys'
			}
			rename(first, last)
		}
		if start < 0 {
			return
		}
		before = bytes.TrimRight(before[:start], " \t\r\n,")
	}
	start := len(before)
	for start > 0 && sourceWord(before[start-1]) {
		start--
	}
	switch word := before[start:]; string(word) {
	case "", "import", "export", "const", "let", "var", "type", "return":
	case "exports": // module.exports = require('./keys')
		rename(whole, own)
	default:
		if string(word) != defaultName {
			rename(whole, word) // import build from './keys'
		}
	}
}

// afterBlanks leaves out spaces, ends of lines and comments at the start.
func afterBlanks(text []byte) []byte {
	for {
		text = bytes.TrimLeft(text, " \t\r\n")
		if !bytes.HasPrefix(text, []byte("/*")) {
			return text
		}
		end := bytes.Index(text, []byte("*/"))
		if end < 0 {
			return nil
		}
		text = text[end+2:]
	}
}

// A scriptAlias is a name for files that a setting gives: "paths" in
// tsconfig.json, and "imports" and "exports" in package.json. A * in it stands
// for the same text in the place.
type scriptAlias struct {
	folder       string // Only files in it know the name.
	name, after  string // What is before and after the *.
	place, below string // The same for the file, without its ending.
	wild         bool
	either       bool // Who brings it in decides about the file: one for browsers, and one for Node.
}

// nameOf gives the name of a file, as scriptPlace gives its place.
func (a scriptAlias) nameOf(place string) (string, bool) {
	if !a.wild {
		return a.name, place == a.place
	}
	if len(place) < len(a.place)+len(a.below) || !strings.HasPrefix(place, a.place) || !strings.HasSuffix(place, a.below) {
		return "", false
	}
	return a.name + place[len(a.place):len(place)-len(a.below)] + a.after, true
}

// placeOf gives the place that a name stands for in a file.
func (a scriptAlias) placeOf(from, name string) (string, bool) {
	if a.folder != "." && !strings.HasPrefix(from, a.folder+"/") {
		return "", false
	}
	if !a.wild {
		return a.place, name == a.name
	}
	if len(name) < len(a.name)+len(a.after) || !strings.HasPrefix(name, a.name) || !strings.HasSuffix(name, a.after) {
		return "", false
	}
	return a.place + name[len(a.name):len(name)-len(a.after)] + a.below, true
}

// alias keeps such a name. A place that is built from the source counts for the
// source, too.
func (p *projectIndex) alias(folder, valid, name, place string, either bool) {
	if path.IsAbs(place) {
		return
	}
	before, after, wild := strings.Cut(name, "*")
	place = path.Join(folder, place)
	if strings.HasPrefix(place, "..") || strings.Count(place, "*") != strings.Count(name, "*") || strings.Count(name, "*") > 1 {
		return
	}
	for _, one := range append([]string{place}, builtFrom(place)...) {
		one = withoutEnding(one)
		of := scriptAlias{folder: valid, name: name, place: scriptPlace(one)}
		if wild {
			start, below, _ := strings.Cut(one, "*")
			of = scriptAlias{folder: valid, name: before, after: after, place: start, below: below, wild: true}
		}
		of.either = either
		p.aliasAt[of.key(of.place)] = append(p.aliasAt[of.key(of.place)], of)
		p.aliasBy[of.key(of.name)] = append(p.aliasBy[of.key(of.name)], of)
	}
}

// key is what a name or a place is kept under: itself or, with a * in it, the
// folders before that.
func (a scriptAlias) key(name string) string {
	if a.wild {
		return name[:strings.LastIndexByte(name, '/')+1]
	}
	return name
}

// aliasesOf gives those that can be meant by a name or a place.
func (p *projectIndex) aliasesOf(list map[string][]scriptAlias, name string) iter.Seq[scriptAlias] {
	return func(yield func(scriptAlias) bool) {
		for key := name; len(list) != 0; key = key[:strings.LastIndexByte(key[:len(key)-1], '/')+1] {
			for _, one := range list[key] {
				if !yield(one) {
					return
				}
			}
			if key == "" {
				return
			}
			if key == name && !strings.HasSuffix(key, "/") {
				key += "/"
			}
		}
	}
}

// builtFolders hold what is made from the source, which is mostly not kept with
// it.
var builtFolders = wordSet("dist build out lib esm cjs output")

// builtFrom gives the places that a file in such a folder can be made from:
// src/keys and keys for dist/esm/keys.
func builtFrom(place string) []string {
	parts := strings.Split(place, "/")
	first := slices.IndexFunc(parts, func(part string) bool { return builtFolders[part] })
	if first < 0 {
		return nil
	}
	last := first + 1
	for last < len(parts) && (builtFolders[parts[last]] || parts[last] == "src") {
		last++
	}
	rest := parts[last:]
	if len(rest) == 0 {
		rest = []string{"index"}
	}
	var list []string
	for _, folder := range []string{"src", "."} {
		list = append(list, path.Join(path.Join(parts[:first]...), folder, path.Join(rest...)))
	}
	return list
}

// settings reads the names for files in tsconfig.json and jsconfig.json.
func (p *projectIndex) settings(name string, content []byte) {
	var about struct {
		CompilerOptions struct {
			BaseURL string `json:"baseUrl"`
			Paths   map[string][]string
		}
	}
	if json.Unmarshal(plainJSON(content), &about) != nil {
		return
	}
	folder := path.Dir(name)
	for _, given := range slices.Sorted(maps.Keys(about.CompilerOptions.Paths)) {
		for _, place := range about.CompilerOptions.Paths[given] {
			p.alias(path.Join(folder, about.CompilerOptions.BaseURL), folder, given, place, false)
		}
	}
}

// plainJSON takes away comments and the comma after the last item, which these
// files can have.
func plainJSON(content []byte) []byte {
	out := make([]byte, 0, len(content))
	for i := 0; i < len(content); i++ {
		switch c := content[i]; {
		case c == '"':
			start := i
			for i++; i < len(content) && content[i] != '"' && content[i] != '\n'; i++ {
				if content[i] == '\\' {
					i++
				}
			}
			out = append(out, content[start:min(i+1, len(content))]...)
		case bytes.HasPrefix(content[i:], []byte("//")):
			for i < len(content) && content[i] != '\n' {
				i++
			}
		case bytes.HasPrefix(content[i:], []byte("/*")):
			end := bytes.Index(content[i+2:], []byte("*/"))
			if end < 0 {
				return out
			}
			i += end + 3
		case c == '}' || c == ']':
			out = append(bytes.TrimSuffix(bytes.TrimRight(out, " \t\r\n"), []byte(",")), c)
		default:
			out = append(out, c)
		}
	}
	return out
}

// oneOf reads what package.json says about a name: a place, or some with the
// conditions for each.
func (p *projectIndex) oneOf(value any, folder, valid, name string) {
	places := map[string]bool{}
	placesOf(value, func(place string) { places[place] = true }, 0)
	placesOf(value, func(place string) { p.alias(folder, valid, name, place, len(places) > 1) }, 0)
}

// placesIn gives the places in the exports or the imports of package.json, each
// with its name: { "./keys": { "import": "./src/keys.js" } }.
func placesOf(value any, each func(place string), depth int) {
	switch value := value.(type) {
	case string:
		each(value)
	case []any:
		for _, one := range value {
			if depth < 8 {
				placesOf(one, each, depth+1)
			}
		}
	case map[string]any:
		for _, name := range slices.Sorted(maps.Keys(value)) {
			if name != "types" && depth < 8 {
				placesOf(value[name], each, depth+1)
			}
		}
	}
}
