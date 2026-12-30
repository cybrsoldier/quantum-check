// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"iter"
	"maps"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

// A projectIndex is what stays of the files of a project while they are read:
// which names each one has. With it, only the files that can call a function
// need to be opened again, see project_calls.go.
type projectIndex struct {
	files    []indexedFile
	byName   map[string]int
	folders  map[string][]int      // The Go files of a folder.
	classes  map[string][]int      // In C#, the files that have a class, by its name.
	bases    map[string][]int      // In C# and TypeScript, the files with a class : Name.
	usings   []string              // global using Acme.Keys;
	others   map[string][]usedName // global using Keys = Acme.Security.Keys;
	statics  []usedName            // global using static Acme.Security.Keys;
	projects map[string]bool       // The folders with a project file of C#.
	depends  map[string]bool       // The packages that package.json names, when there is one.
	near     map[string]bool       // Those of them that are in another folder.
	modules  []goModule

	declared map[string][]int         // The files of Python and JavaScript with a class of this name.
	packages map[string]scriptPackage // Those of JavaScript, by their folder.
	packed   map[string]scriptPackage // And by their name.
	aliasAt  map[string][]scriptAlias // Names for files of JavaScript, by the file.
	aliasBy  map[string][]scriptAlias // The same by the name.
	packs    map[string]string        // The names of the packages of Go, by their folder.
	imports  map[pythonImport]int     // The files that pythonFile found, or -1.
	known    map[uint32][]int32       // The files that a hash brings in, see named.
	setIn    map[uint32][]int32       // The files that give a field a value, see giving.
	renamed  map[string][]givenName   // Other names of a function or a class: export { make as build }, and class Strong(Signer).
}

// A goModule is a module of the project. From is the folder of the go.mod that
// says so: that of the module, or one that puts a folder in its place.
type goModule struct{ path, folder, from string }

// A scriptPackage is what package.json says about a part of the project.
type scriptPackage struct{ name, folder, main string }

type indexedFile struct {
	name, language string
	context        string
	size           int
	plain          bool                 // It uses no constant of its own that matters here.
	chooses        bool                 // A call in it gets one of several methods, see choices.go.
	moved          []engine.Observation // What stands in such a call now, and not where the value is written.
	words          []uint32             // Hashes of all names in it, and of some with their use, in order.
	sets           []uint32             // Hashes of the fields, and in Go of the names, that get a value in it.
	brings         []uint32             // Hashes of what it brings in, see project_reach.go.
	settings       []int                // The lines that set a version of TLS to a name.
	found          [3][2]int            // Where its findings are, among those that count, that are named and that are listed.
}

func newProjectIndex() *projectIndex {
	return &projectIndex{byName: map[string]int{}, imports: map[pythonImport]int{}, folders: map[string][]int{}, classes: map[string][]int{}, bases: map[string][]int{}, renamed: map[string][]givenName{},
		declared: map[string][]int{}, packages: map[string]scriptPackage{}, packed: map[string]scriptPackage{}, packs: map[string]string{}, aliasAt: map[string][]scriptAlias{}, aliasBy: map[string][]scriptAlias{}, others: map[string][]usedName{}, projects: map[string]bool{}, depends: map[string]bool{}, near: map[string]bool{}}
}

// projectLanguage is the language of a file whose calls are followed here, as
// the reader of tokens names it.
func projectLanguage(name string) string {
	switch language := sourceLanguage(name); language {
	case "go", "python", "typescript", "csharp":
		return language
	case "javascript":
		return "typescript"
	}
	return ""
}

func wordHash(word []byte) uint32 {
	hash := uint32(2166136261)
	for _, c := range word {
		hash = (hash ^ uint32(c)) * 16777619
	}
	return hash
}

// These say what a hash is for, when it is not just a name. There are
// more of them in project_reach.go.
const (
	declaredType = "\x03" // type Signer struct, and in Python class Signer(Base):
	declaredName = "\x04" // In Go, func Make( and var signer at the top of a file.
	typeMade     = "\x06" // In Go, Signer{method: ...}
	calledWord   = "\x0a" // A word that stands for a class, when it is called: cls(1024).
	shapeHas     = "\x09" // In Go, a method that an interface has.
	moduleGiven  = "\x0b" // In Python, a module that is handed on: setup(keys).
)

var (
	declaredClasses = regexp.MustCompile(`^(?:class|struct|record|interface)\s+(?:struct\s+|class\s+)?([\w\p{L}\p{N}]+)([^{;]{0,400})`)
	implementers    = regexp.MustCompile(`^(?:class\s+\w+[^{;(]{0,200}?\bimplements|interface\s+\w+[^{;(]{0,200}?\bextends)\s+([^{;(]{0,200})`)
	extenders       = regexp.MustCompile(`^class\s+([\w\p{L}\p{N}]+)\s*(?:<[^{;(]{0,200}?)?\bextends\s+([\w.]+)(\([^{};]{0,200}\))?`)
	scriptClasses   = regexp.MustCompile(`^(?:class|interface)\s+([\w\p{L}\p{N}]+)`)
	pythonBases     = regexp.MustCompile(`(?m)^[ \t]*class[ \t]+([\w\p{L}\p{N}]+)[ \t]*\(((?:[^()]|\([^()]*\))+)\)`)
	projectUsings   = regexp.MustCompile(`<Using\s[^>]{0,400}>(?:\s*<(?:Alias|Static)>[^<>]{0,200}</(?:Alias|Static)>)?`)
	projectUsing    = regexp.MustCompile(`(\w+)\s*=\s*"([\w.]*)"`)
	usingNames      = regexp.MustCompile(`(?m)^\s*(?:global\s+)?using\s+(\w+)\s*=\s*([\w.]+)\s*;`)
	globalUsings    = regexp.MustCompile(`(?m)^\s*global\s+using\s+(static\s+)?([\w.]+)\s*;`)
	goModuleLine    = regexp.MustCompile(`(?m)^module\s+"?([^\s"]+)`)
	goPackLine      = regexp.MustCompile(`(?m)^package[ \t]+(\w+)[ \t\r]*(?:;|//|/\*|$)`)
	goReplaceLine   = regexp.MustCompile(`(?m)^(?:replace\s+|\s+)([^\s/][^\s]*)(?:\s+v\S+)?\s+=>\s+(\.{1,2}/\S*)`)
	plainWords      = regexp.MustCompile(`[\w\p{L}\p{N}]+`)
)

// add keeps what a file calls.
func (p *projectIndex) add(ctx context.Context, name, language, context string, content []byte) {
	at := len(p.files)
	p.byName[name] = at
	content = bytes.TrimPrefix(content, []byte(settingsBOM)) // No place in it is kept.
	words, brings := allWords(ctx, content, language), []uint32(nil)
	sets := assignedWords(ctx, content, language, p.rename)
	add := func(list map[string][]int, key string) {
		if files := list[key]; len(files) == 0 || files[len(files)-1] != at {
			list[key] = append(files, at)
		}
	}
	switch language {
	case "go":
		folder := path.Dir(name)
		p.folders[folder] = append(p.folders[folder], at)
		words, brings = goWords(content, words)
		sets = goAddresses(content, sets)
		if match := goPackLine.FindSubmatch(content); match != nil && context == "" && p.packs[folder] == "" && string(match[1]) != "main" { // Such as a tool that go run starts.
			p.packs[folder] = string(match[1])
		}
	case "python":
		words = pythonWords(content, words, func(name []byte) { add(p.declared, string(name)) })
		modules := map[string]string{} // import keys as other
		brings = pythonBrings(name, content, func(name, module string) { modules[name] = module })
		words = givenModules(content, modules, words)
		words = pickedNames(content, words)
		otherNamesIn(content, p.rename)
		if bytes.Contains(content, []byte("class ")) {
			for _, match := range pythonBases.FindAllSubmatch(content, -1) {
				for _, base := range plainWords.FindAll(match[2], 2*projectBases) {
					p.rename(base, match[1])
					add(p.bases, string(base))
				}
			}
		}
	case "csharp":
		if bytes.Contains(content, []byte("using ")) {
			for _, match := range usingNames.FindAllSubmatch(content, -1) {
				p.rename(match[2][bytes.LastIndexByte(match[2], '.')+1:], match[1])
			}
		}
		for text := range classHeads(content, "class", "struct", "record", "interface") {
			match := declaredClasses.FindSubmatch(text)
			if match == nil {
				continue
			}
			add(p.classes, string(match[1]))
			if _, bases, found := bytes.Cut(match[2], []byte(":")); found {
				for _, base := range plainWords.FindAll(bases, 2*projectBases) {
					add(p.bases, string(base))
				}
			}
		}
		if bytes.Contains(content, []byte("global using ")) {
			for _, match := range globalUsings.FindAllSubmatch(content, -1) {
				if len(match[1]) != 0 {
					p.statics = append(p.statics, usedName{path.Dir(name), string(match[2])})
					continue
				}
				p.usings = append(p.usings, string(match[2]))
			}
			for _, match := range usingNames.FindAllSubmatch(content, -1) {
				if bytes.HasPrefix(bytes.TrimSpace(match[0]), []byte("global")) {
					p.others[string(match[1])] = append(p.others[string(match[1])], usedName{path.Dir(name), string(match[2])})
				}
			}
		}
	case "typescript":
		for text := range classHeads(content, "class", "interface") {
			if match := scriptClasses.FindSubmatch(text); match != nil {
				add(p.declared, string(match[1]))
			}
			if match := extenders.FindSubmatch(text); match != nil {
				base := match[2][bytes.LastIndexByte(match[2], '.')+1:]
				p.rename(base, match[1])
				add(p.bases, string(base))
				for _, base := range plainWords.FindAll(match[3], 2*projectBases) { // class App extends Logged(Keys)
					p.rename(base, match[1])
					add(p.bases, string(base))
				}
			}
			if match := implementers.FindSubmatch(text); match != nil {
				for _, base := range plainWords.FindAll(match[1], 2*projectBases) {
					add(p.bases, string(base))
				}
			}
		}
		if bytes.Contains(content, []byte("](")) {
			words = append(words, calledByIndex)
		}
		brings = scriptBrings(name, content, p.rename)
		otherNamesIn(content, p.rename)
		exportedNames(content, []byte(moduleWord(name)), p.rename)
		laterExports(content, p.rename)
	}
	ordered := func(list []uint32) []uint32 {
		slices.Sort(list)
		return slices.Clip(slices.Compact(list))
	}
	p.files = append(p.files, indexedFile{name: name, language: language, context: context, size: len(content), settings: settingLines(content), words: ordered(words), sets: ordered(sets), brings: ordered(brings)})
}

// classHeads gives the text from each word that starts a class or the like, as
// far as its first line can go.
func classHeads(content []byte, words ...string) iter.Seq[[]byte] {
	return func(yield func([]byte) bool) {
		for _, word := range words {
			for at := 0; ; at += len(word) {
				next := bytes.Index(content[at:], []byte(word))
				if next < 0 {
					break
				}
				at += next
				if at > 0 && sourceWord(content[at-1]) || at+len(word) == len(content) || content[at+len(word)] > ' ' {
					continue
				}
				if !yield(content[at:min(len(content), at+longestHead)]) {
					return
				}
			}
		}
	}
}

const longestHead = 1 << 10

// withoutMark puts blanks in place of a byte order mark. In Python, where these
// would count, it is an empty statement.
func withoutMark(content []byte, language string) []byte {
	rest, marked := bytes.CutPrefix(content, []byte(settingsBOM))
	if !marked {
		return content
	}
	blanks := "   "
	if language == "python" {
		blanks = "\f\f\f"
	}
	return append([]byte(blanks), rest...)
}

// giving gives the files that set a field with this name, and in Go also a name.
func (p *projectIndex) giving(field string) []int32 {
	if p.setIn == nil {
		p.setIn = map[uint32][]int32{}
		for at := range p.files {
			for _, word := range p.files[at].sets {
				p.setIn[word] = append(p.setIn[word], int32(at))
			}
		}
	}
	return p.setIn[wordHash([]byte(field))]
}

// A givenName is one that a file gives something.
type givenName struct {
	name string
	at   int32
}

// longestWord is the longest name of a function that is followed under each of
// its names, see projectNames.resolve.
const longestWord = 4 * longestCallee

// longestLine has room for two of them, as in const build = make.
const longestLine = 3 * longestWord

// rename keeps that a function or a class has another name, too. It is for the
// file that is added now.
func (p *projectIndex) rename(name, other []byte) {
	if len(name)+len(other) > 2*longestWord || bytes.Equal(name, other) || !canBeName(name) || !canBeName(other) {
		return
	}
	at, known := int32(len(p.files)), p.renamed[string(name)]
	for i := len(known) - 1; i >= 0 && known[i].at == at; i-- {
		if known[i].name == string(other) {
			return
		}
	}
	p.renamed[string(name)] = append(known, givenName{string(other), at})
}

// canBeName says if a function can have this name, or the file that stands for
// one: rsa-keys.
func canBeName(name []byte) bool {
	return len(name) != 0 && sourceWord(name[0]) && (name[0] < '0' || name[0] > '9') && !plainValues[string(name)] && !slices.ContainsFunc(name, func(c byte) bool { return !sourceWord(c) && c != '-' })
}

// otherNames is how many a function can have. Those with more are in files that
// a tool made, where one letter stands for many things.
const otherNames = 64

// namesOf gives a name with all of its other ones, from the files that in says
// yes to. Without in, these are all files.
func (p *projectIndex) namesOf(name string, in func(at int) bool) []string {
	list := []string{name}
	for i := 0; i < len(list); i++ {
		for _, other := range p.renamed[list[i]] {
			if len(list) == otherNames {
				return list
			}
			if (in == nil || in(int(other.at))) && !slices.Contains(list, other.name) {
				list = append(list, other.name)
			}
		}
	}
	return list
}

// allWords gives each name in a file. A function that a file can call has its
// name somewhere in it, whatever stands around the name. Lines that are only a
// comment do not count.
func allWords(ctx context.Context, content []byte, language string) (words []uint32) {
	var near [1 << 12]uint32 // Most names come again soon.
	for at, steps := afterComment(content, 0, language), 0; at < len(content); at++ {
		if !sourceWord(content[at]) {
			if content[at] == '\n' {
				at = afterComment(content, at+1, language) - 1
			}
			continue
		}
		if steps++; steps%4096 == 0 && ctx.Err() != nil {
			break
		}
		start, hash := at, uint32(2166136261)
		for ; at < len(content) && sourceWord(content[at]); at++ {
			hash = (hash ^ uint32(content[at])) * 16777619
		}
		if at < len(content) && content[at] == '(' && at-start >= 3 && at-start <= 11 {
			switch word := string(content[start:at]); word {
			case "cls", "__class__", "this", "new":
				words = append(words, wordHash([]byte(calledWord+word)))
			case "constructor": // new this.constructor(1024)
				if start > 0 && content[start-1] == '.' {
					words = append(words, wordHash([]byte(calledWord+word)))
				}
			}
		}
		if content[start] == '$' && at-start == 1 && at < len(content) && content[at] == '{' { // `${make(1024)}`
			continue
		}
		if content[start] >= '0' && content[start] <= '9' || near[hash%uint32(len(near))] == hash {
			continue
		}
		near[hash%uint32(len(near))] = hash
		words = append(words, hash)
	}
	return words
}

// afterComment gives the place after a comment that starts a line, or the one
// it was given. What may be a part of a text with values in it is no comment:
//
//	// ${make(1024)}
func afterComment(content []byte, at int, language string) int {
	start := at
	for start < len(content) && (content[start] == ' ' || content[start] == '\t') {
		start++
	}
	rest := content[start:]
	line := rest
	if end := bytes.IndexByte(rest, '\n'); end >= 0 {
		line = rest[:end]
	}
	switch {
	case language == "python":
		if len(line) == 0 || line[0] != '#' || bytes.IndexByte(line, '{') >= 0 {
			return at
		}
	case bytes.HasPrefix(line, []byte("//")):
		if bytes.IndexByte(line, '{') >= 0 {
			return at
		}
	case bytes.HasPrefix(line, []byte("/*")):
		for from := 2; ; { // Each line of it starts with a star.
			part := rest[from:]
			if next := bytes.IndexByte(part, '\n'); next >= 0 {
				part = part[:next]
			}
			if end := bytes.Index(part, []byte("*/")); end >= 0 {
				return start + from + end + 2
			}
			from += len(part) + 1
			if bytes.IndexByte(part, '{') >= 0 || from >= len(rest) || !bytes.HasPrefix(bytes.TrimLeft(rest[from:min(len(rest), from+128)], " \t"), []byte("*")) {
				return at
			}
		}
	default:
		return at
	}
	return start + len(line)
}

// givenModules adds the modules that a file in Python hands on as a whole, as
// in setup(keys). Such a file need not have the name of a function.
func givenModules(content []byte, modules map[string]string, words []uint32) []uint32 {
	if len(modules) == 0 {
		return words
	}
	space := func(c byte) bool { return c == ' ' || c == '\t' || c == '\r' || c == '\n' }
	before := byte(0)
	for at := 0; at < len(content); at++ {
		if c := content[at]; !sourceWord(c) {
			if !space(c) {
				before = c
			}
			continue
		}
		start, was := at, before
		for at < len(content) && sourceWord(content[at]) {
			at++
		}
		before = 'w'
		if at-start == len("import") && string(content[start:at]) == "import" { // from shop import (keys, users)
			end := byte('\n')
			if rest := bytes.TrimLeft(content[at:min(len(content), at+64)], " \t"); len(rest) != 0 && rest[0] == '(' {
				end = ')'
			}
			if next := bytes.IndexByte(content[at:], end); next >= 0 {
				at += next
			}
			continue
		}
		after := at
		for after < len(content) && after-at < 64 && (content[after] == ' ' || content[after] == '\t') {
			after++
		}
		if strings.IndexByte("=(,[:{", was) >= 0 && (after == len(content) || strings.IndexByte(",)]};#\r\n", content[after]) >= 0) {
			if module := modules[string(content[start:at])]; module != "" {
				words = append(words, wordHash([]byte(moduleGiven+module)))
			}
		}
		at-- // The next byte is not looked at yet.
	}
	return words
}

// otherNamesIn finds the functions that a file gives another name.
func otherNamesIn(content []byte, rename func(name, other []byte)) {
	for at := 0; ; at++ { // import make as build
		next := bytes.Index(content[at:], []byte(" as "))
		if next < 0 {
			return
		}
		at += next
		start, end := at, at+4
		for start > 0 && at-start < longestWord && sourceWord(content[start-1]) {
			start--
		}
		for end < len(content) && end-at < longestWord && sourceWord(content[end]) {
			end++
		}
		// In a comment such as "used as text" there are other words around it.
		before := bytes.TrimRight(content[max(0, start-64):start], " \t")
		if after := bytes.TrimLeft(content[end:min(len(content), end+64)], " \t"); (len(after) == 0 || strings.IndexByte(",;)}\r\n#/", after[0]) >= 0) &&
			(len(before) == 0 || strings.IndexByte(",;({.\r\n/", before[len(before)-1]) >= 0 || bytes.HasSuffix(before, []byte("import")) || bytes.HasSuffix(before, []byte("type"))) {
			rename(content[start:at], content[at+4:end])
		}
	}
}

// calledByIndex says that a file calls something out of a table:
// keys[kind](1024).
var calledByIndex = wordHash([]byte("\x07"))

// pickedNames adds the names of what a file of Python picks by its name, as in
// getattr(keys, "make")(1024). For a name that it puts together, as in
// getattr(keys, "make_" + kind), that can be any function.
func pickedNames(content []byte, words []uint32) []uint32 {
	open := false
	for _, one := range []struct {
		word string
		skip int // The arguments before the name.
	}{{"getattr(", 1}, {"attrgetter(", 0}, {"methodcaller(", 0}} {
		for at := 0; ; {
			next := bytes.Index(content[at:], []byte(one.word))
			if next < 0 {
				break
			}
			start := at + next
			at = start + len(one.word)
			if start > 0 && sourceWord(content[start-1]) { // setattr and hasattr have other names.
				continue
			}
			name, plain := literalArgument(content[at:min(len(content), at+4*longestName)], one.skip)
			if plain {
				words = append(words, wordHash(name[bytes.LastIndexByte(name, '.')+1:]))
			}
			open = open || !plain
		}
	}
	for _, one := range []string{"globals()", "locals()", "vars(", "__dict__"} {
		for at := 0; !open; {
			next := bytes.Index(content[at:], []byte(one))
			if next < 0 {
				break
			}
			at += next + len(one)
			rest := content[at:min(len(content), at+4*longestName)]
			if one == "vars(" {
				_, rest, _ = bytes.Cut(rest, []byte(")"))
			}
			rest = bytes.TrimLeft(rest, " \t")
			open = bytes.HasPrefix(rest, []byte("[")) || bytes.HasPrefix(rest, []byte(".get(")) || bytes.HasPrefix(rest, []byte("\n")) || bytes.HasPrefix(rest, []byte("\r"))
		}
	}
	if open {
		words = append(words, calledByIndex)
	}
	return words
}

// literalArgument gives the argument after some others if it is a plain text.
func literalArgument(text []byte, skip int) (name []byte, plain bool) {
	for depth := 0; skip > 0; text = text[1:] {
		if len(text) == 0 || depth < 0 {
			return nil, false
		}
		switch text[0] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case ',':
			if depth == 0 {
				skip--
			}
		}
	}
	text = bytes.TrimLeft(text, " \t\r\n")
	if len(text) < 2 || text[0] != '"' && text[0] != '\'' {
		return nil, false
	}
	end := bytes.IndexByte(text[1:], text[0])
	if end <= 0 {
		return nil, false
	}
	rest := bytes.TrimLeft(text[end+2:], " \t\r\n")
	return text[1 : end+1], len(rest) != 0 && (rest[0] == ',' || rest[0] == ')')
}

// setTogether gives the fields in a list of names at the end of a text.
func setTogether(text []byte, all bool) (words []uint32) {
	from := len(text)
	for from > 0 && (sourceWord(text[from-1]) || strings.IndexByte("., \t()[]*", text[from-1]) >= 0) {
		from--
	}
	if text = text[from:]; !bytes.Contains(text, []byte(",")) {
		return nil
	}
	for part := range bytes.SplitSeq(text, []byte(",")) {
		if part = bytes.Trim(part, " \t()[]*"); bytes.IndexByte(part, '.') > 0 {
			words = append(words, wordHash(part[bytes.LastIndexByte(part, '.')+1:]))
		} else if all && len(part) != 0 {
			words = append(words, wordHash(part))
		}
	}
	return words
}

// assignedWords adds the fields that get a value, as in signer.method = method
// and new Signer { Method = method }, and finds the other names in
// build = keys.make.
func assignedWords(ctx context.Context, content []byte, language string, rename func(name, other []byte)) (words []uint32) {
	blank := func(c byte) bool { return c == ' ' || c == '\t' }
	for at, steps := 0, 0; ; at++ {
		next := bytes.IndexByte(content[at:], '=')
		if next < 0 {
			return words
		}
		if steps++; steps%4096 == 0 && ctx.Err() != nil {
			return words
		}
		at += next
		if at+1 < len(content) && (content[at+1] == '=' || content[at+1] == '>') {
			at++
			continue
		}
		end := at
		for end > 0 && at-end < 3 && strings.IndexByte("+-*/%&|^<>?:", content[end-1]) >= 0 {
			end--
		}
		for end > 0 && at-end < 64 && blank(content[end-1]) {
			end--
		}
		start := end
		for start > 0 && end-start < longestWord && sourceWord(content[start-1]) {
			start--
		}
		if start > 0 && language != "csharp" && (start == end && (content[end-1] == ')' || content[end-1] == ']') || strings.IndexByte(", \t", content[start-1]) >= 0) { // keys.BITS, other = 1024, 1
			words = append(words, setTogether(content[max(0, start-longestWord):end], language == "go" && content[at-1] != ':')...)
		}
		dotted := start > 0 && content[start-1] == '.'
		if start == end && end > 2 && content[end-1] == ']' && (content[end-2] == '\'' || content[end-2] == '"') { // key['bits'] = 1024
			for end, start = end-2, end-2; start > 0 && end-start < longestWord && sourceWord(content[start-1]); {
				start--
			}
			dotted = true
		}
		if start != end && (dotted || language == "csharp" || language == "go" && content[at-1] != ':') {
			words = append(words, wordHash(content[start:end]))
			if start > 0 && content[start-1] == '*' && language == "go" { // *keys = other
				words = append(words, wordHash([]byte("*")))
			}
		}
		from := at + 1
		for from < len(content) && from-at < 64 && blank(content[from]) {
			from++
		}
		to := from
		for to < len(content) && to-from < longestWord && (sourceWord(content[to]) || content[to] == '.') {
			to++
		}
		if to == from || content[from] >= '0' && content[from] <= '9' {
			continue
		}
		after := to
		for after < len(content) && after-to < 64 && blank(content[after]) {
			after++
		}
		if after < len(content) && strings.IndexByte(";\r\n", content[after]) < 0 {
			continue
		}
		name := content[from+bytes.LastIndexByte(content[from:to], '.')+1 : to]
		if plainValues[string(name)] {
			continue
		}
		// exports.build = make, export const build = make, and build = make at the top of a file.
		near := max(0, start-longestWord)
		if line := near + bytes.LastIndexByte(content[near:start], '\n') + 1; start != end && (line > near || near == 0) {
			before := string(bytes.TrimSpace(content[line:start]))
			if before == "" && (language == "python" || language == "go") && start == line || language == "typescript" && (strings.HasSuffix(before, "exports.") ||
				strings.HasPrefix(before, "export ")) || language == "go" && (before == "var" || before == "type") {
				rename(name, content[start:end])
			}
		}
	}
}

// plainValues are values and types that are written as a name.
// nearVersion says that a package comes from another folder of the project.
var nearVersion = regexp.MustCompile(`^(?:workspace|file|link|portal):`)

var plainValues = wordSet("None True False null undefined true false nil this self string number boolean any unknown never void const require class function return import")

// exportedNames adds the other names in module.exports = { build: make }.
func exportedNames(content, own []byte, rename func(name, other []byte)) {
	for _, start := range []string{"module.exports", "export default"} {
		at := bytes.Index(content, []byte(start))
		if at < 0 {
			continue
		}
		rest := bytes.TrimLeft(content[at+len(start):], " \t=")
		if word := plainWords.Find(rest[:min(len(rest), longestWord)]); len(word) != 0 && sourceWord(rest[0]) && !notCalled["typescript"][string(word)] {
			rename(word, own) // export default make
		}
		if len(rest) == 0 || rest[0] != '{' {
			continue
		}
		end := bytes.IndexByte(rest, '}')
		for part := range bytes.SplitSeq(rest[1:max(1, end)], []byte(",")) {
			if other, name, found := bytes.Cut(part, []byte(":")); found {
				if name = bytes.TrimSpace(name); dottedName.Match(name) {
					rename(name[bytes.LastIndexByte(name, '.')+1:], bytes.Trim(other, " \t\r\n\"'"))
				}
			}
		}
	}
}

// laterExports adds the names in const build = make; export { build }.
func laterExports(content []byte, rename func(name, other []byte)) {
	away := map[string]bool{}
	for at := 0; ; {
		next := bytes.Index(content[at:], []byte("export"))
		if next < 0 {
			break
		}
		start := at + next
		at = start + len("export")
		if start > 0 && sourceWord(content[start-1]) {
			continue
		}
		rest := content[at:min(len(content), at+longestLine)]
		if one := bytes.TrimPrefix(rest, []byte("s")); len(one) != len(rest) { // exports.build = make, and module.exports = { build }
			end := 0
			for end < len(one) && (one[end] == '.' || sourceWord(one[end])) {
				end++
			}
			if rest = bytes.TrimLeft(one[end:], " \t"); len(rest) == 0 || rest[0] != '=' {
				continue
			}
			rest = rest[1:]
		} else if one := bytes.TrimLeft(rest, " \t"); bytes.HasPrefix(one, []byte(defaultName)) {
			rest = one[len(defaultName):]
		} else if len(one) == 0 || one[0] != '{' {
			continue
		}
		if rest = bytes.TrimLeft(rest, " \t\r\n"); len(rest) == 0 {
			continue
		} else if rest[0] != '{' {
			if word := plainWords.Find(rest); sourceWord(rest[0]) {
				away[string(word)] = true
			}
			continue
		}
		rest = content[at+bytes.IndexByte(content[at:], '{'):]
		if end := bytes.IndexByte(rest, '}'); end > 0 {
			for _, word := range plainWords.FindAll(rest[:end], longestList) {
				away[string(word)] = true
			}
		}
	}
	for line := range bytes.SplitSeq(content, []byte("\n")) {
		if len(away) == 0 {
			return
		}
		if line = bytes.TrimLeft(line, " \t"); len(line) > longestLine || !bytes.HasPrefix(line, []byte("const ")) && !bytes.HasPrefix(line, []byte("let ")) && !bytes.HasPrefix(line, []byte("var ")) {
			continue
		}
		if match := secondNames.FindSubmatch(line); match != nil && away[string(match[1])] {
			if name := match[2][bytes.LastIndexByte(match[2], '.')+1:]; !plainValues[string(name)] {
				rename(name, match[1])
			}
		}
	}
}

var secondNames = regexp.MustCompile(`^(?:const|let|var)\s+(\w+)\s*(?::[^=]{0,200})?=\s*([A-Za-z_$][\w.$]*)[ \t]*;?[ \t]*(?://.*)?\r?$`)

var dottedName = regexp.MustCompile(`^[\w.]+$`)

// linesWith calls each for every line that starts with this word, with what
// follows it: a whole group when the line opens one with a bracket. A comment
// in the group starts with mark, and its bracket ends nothing.
func linesWith(content []byte, word, mark string, each func(rest []byte)) {
	open := true // There are more brackets that close.
	for at := 0; ; {
		next := bytes.Index(content[at:], []byte(word))
		if next < 0 {
			return
		}
		start := at + next
		at = start + len(word)
		for start > 0 && (content[start-1] == ' ' || content[start-1] == '\t') {
			start--
		}
		if start > 0 && content[start-1] != '\n' && content[start-1] != '\r' && (mark != "#" || content[start-1] != ':' && content[start-1] != ';') { // try: import keys
			continue
		}
		rest := content[at:]
		end := bytes.IndexAny(rest, "\r\n")
		if end < 0 {
			end = len(rest)
		}
		if first := rest[:end]; open && bytes.IndexByte(first, '(') >= 0 && !closes(first, mark) {
			for from := end; ; {
				if from >= len(rest) {
					open = false // No other group can end.
					break
				}
				line := rest[from+1:]
				if stop := bytes.IndexByte(line, '\n'); stop >= 0 {
					line = line[:stop]
				}
				from += 1 + len(line)
				if closes(line, mark) {
					end = min(from, len(rest))
					break
				}
			}
		}
		for mark == "#" && end < len(rest) && end > 0 && rest[end-1] == '\\' { // The line goes on below.
			more := bytes.IndexByte(rest[end+1:], '\n')
			if more < 0 {
				end = len(rest)
				break
			}
			end += 1 + more
		}
		each(rest[:end])
		if next := bytes.IndexByte(rest[:end], ';'); next >= 0 && mark == "#" { // import os; import keys
			end = next
		}
		at += end
	}
}

// closes says if a line has a ) that is not in a comment.
func closes(line []byte, mark string) bool {
	place := bytes.IndexByte(line, ')')
	if place < 0 {
		return false
	}
	comment := bytes.Index(line, []byte(mark))
	return comment < 0 || place < comment
}

// goAddresses adds the names whose address goes somewhere, as in
// flag.IntVar(&keys.Bits, "bits", 2048, "").
func goAddresses(content []byte, sets []uint32) []uint32 {
	for at := 0; ; at++ {
		next := bytes.IndexByte(content[at:], '&')
		if next < 0 {
			return sets
		}
		at += next
		end := at + 1
		for end < len(content) && end-at < longestWord && (sourceWord(content[end]) || content[end] == '.') {
			end++
		}
		if name := content[at+1 : end]; len(name) != 0 && (end == len(content) || content[end] != '{') {
			sets = append(sets, wordHash(name[bytes.LastIndexByte(name, '.')+1:]), wordHash([]byte("&")))
		}
	}
}

// goWords adds the types that a file of Go has, and gives what it brings in.
func goWords(content []byte, words []uint32) (all, brings []uint32) {
	each := func(kind string) func(rest []byte) {
		return func(rest []byte) {
			for line := range bytes.SplitSeq(rest, []byte("\n")) {
				if name := plainWords.Find(line[:min(len(line), longestWord)]); name != nil {
					words = append(words, wordHash(append([]byte(kind), name...)))
				}
			}
		}
	}
	goEdges(content, "type ", each(declaredType))
	goEdges(content, "var ", each(declaredName))
	goEdges(content, "func ", func(rest []byte) {
		if len(rest) != 0 && rest[0] != '(' { // Methods are found by their type.
			each(declaredName)(rest)
		}
	})
	for at := 0; ; at++ { // Signer{method: sha256.New}
		next := bytes.IndexByte(content[at:], '{')
		if next < 0 {
			break
		}
		at += next
		start := at
		for start > 0 && at-start < longestWord && sourceWord(content[start-1]) {
			start--
		}
		if start != at {
			words = append(words, wordHash(append([]byte(typeMade), content[start:at]...)))
		} else if before := bytes.TrimRight(content[max(0, at-64):at], " \t\r\n"); len(before) != 0 && strings.IndexByte("{,:", before[len(before)-1]) >= 0 { // Makers{{Bits: 1024}}
			words = append(words, wordHash([]byte(typeMade)))
		}
	}
	left := 16 * len(content) // One can stand in another, and that in one more.
	for at := 0; left > 0; {  // type Maker interface { Make(bits int) error }
		next := bytes.Index(content[at:], []byte("interface"))
		if next < 0 {
			break
		}
		at += next + len("interface")
		inside, open := bytes.CutPrefix(bytes.TrimLeft(content[at:], " \t"), []byte("{"))
		if !open {
			continue
		}
		depth, name := 0, 0
		for i := 0; i < len(inside) && depth >= 0 && left > 0; i, left = i+1, left-1 {
			switch c := inside[i]; {
			case c == '(' && depth == 0 && name != i && i-name <= longestWord:
				words = append(words, wordHash(append([]byte(shapeHas), inside[name:i]...)))
				depth++
			case c == '(' || c == '{' || c == '[':
				depth++
			case c == ')' || c == '}' || c == ']':
				depth--
			}
			if !sourceWord(inside[i]) {
				name = i + 1
			}
		}
	}
	goEdges(content, "import", func(rest []byte) {
		for part := range bytes.SplitSeq(rest, []byte("\n")) {
			for { // import "fmt"; import "acme.io/keys"
				start := bytes.IndexAny(part, "\"`")
				if start < 0 {
					break
				}
				name, after, found := bytes.Cut(part[start+1:], part[start:start+1])
				if !found {
					break
				}
				brings = append(brings, wordHash([]byte(importedName+string(name))))
				if end := bytes.LastIndexByte(name, '/'); end >= 0 {
					brings = append(brings, wordHash([]byte(importedName+string(name[end:]))))
				}
				part = after
			}
		}
	})
	return words, brings
}

// goEdges is linesWith for what stands at the left edge of a file of Go. A
// group ends with a ) at that edge, so it can have others in it.
func goEdges(content []byte, word string, each func(rest []byte)) {
	open := true
	for at := 0; ; {
		next := bytes.Index(content[at:], []byte(word))
		if next < 0 {
			return
		}
		start := at + next
		at = start + len(word)
		if start > 0 && content[start-1] != '\n' {
			continue
		}
		rest := content[at:]
		end := bytes.IndexByte(rest, '\n')
		if end < 0 {
			end = len(rest)
		}
		if open && bytes.HasPrefix(bytes.TrimLeft(rest[:end], " \t"), []byte("(")) && word != "func " {
			if group := bytes.Index(rest, []byte("\n)")); group >= 0 {
				end = max(end, group)
			} else {
				open = false
			}
		}
		each(rest[:end])
		at += end
	}
}

// pythonWords adds the classes of a file of Python, and those they are made from.
func pythonWords(content []byte, words []uint32, class func(name []byte)) []uint32 {
	linesWith(content, "class ", "#", func(rest []byte) { // class Signer(Base):
		for i, word := range plainWords.FindAll(rest, 2*projectBases) {
			if i == 0 {
				class(word)
			}
			words = append(words, wordHash(append([]byte(declaredType), word...)))
		}
	})
	return words
}

// withoutEnding is the place of a file without .js and the like.
func withoutEnding(place string) string {
	switch ending := path.Ext(place); ending {
	case ".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs", ".mts", ".cts":
		return strings.TrimSuffix(place, ending)
	}
	return place
}

// moduleWord is the name of a file that a path stands for: keys for ./keys.js
// and for ./keys/index.js.
func moduleWord(name string) string {
	base := path.Base(name)
	if stem, _, _ := strings.Cut(base, "."); stem == "index" {
		base = path.Base(path.Dir(name))
	}
	if base == "." {
		return "index" // The first folder.
	}
	stem, _, _ := strings.Cut(base, ".")
	return stem
}

// A usedName is a name that the files of a project of C# do not have to bring in.
type usedName struct{ folder, of string }

// holds says if it counts for a file: one of the same project, or of a project
// in a folder below when it is in Directory.Build.props.
func (p *projectIndex) holds(one usedName, name string) bool {
	project := one.folder
	for !p.projects[project] && project != "." && project != "/" {
		project = path.Dir(project)
	}
	if !p.projects[project] {
		project = one.folder
		if slices.ContainsFunc(p.files, func(file indexedFile) bool { return file.name == name }) && !strings.HasPrefix(name, project+"/") && project != "." {
			return len(p.projects) == 0 // It is not known which files belong together.
		}
		return true
	}
	return project == "." || strings.HasPrefix(name, project+"/")
}

func (p *projectIndex) module(name string, content []byte) {
	folder := path.Dir(name)
	if nugetProject(path.Base(name)) {
		if strings.HasSuffix(strings.ToLower(name), "proj") {
			p.projects[folder] = true
		}
		for _, match := range projectUsings.FindAll(content, -1) { // <Using Include="Shop.Security.Keys" Alias="Keys" />
			about := map[string]string{}
			for _, one := range projectUsing.FindAllSubmatch(match, -1) {
				about[strings.ToLower(string(one[1]))] = string(one[2])
			}
			if _, inside, found := bytes.Cut(match, []byte(">")); found && len(inside) != 0 { // <Using Include="Shop.Security.Keys"><Alias>Keys</Alias>
				inside = bytes.TrimSpace(inside)[1:]
				name, rest, _ := bytes.Cut(inside, []byte(">"))
				value, _, _ := bytes.Cut(rest, []byte("<"))
				about[strings.ToLower(string(name))] = string(bytes.TrimSpace(value))
			}
			if alias := about["alias"]; alias != "" {
				p.others[alias] = append(p.others[alias], usedName{folder, about["include"]})
			} else if strings.EqualFold(about["static"], "true") {
				p.statics = append(p.statics, usedName{folder, about["include"]})
			} else if of := about["include"]; of != "" {
				p.usings = append(p.usings, of)
			}
		}
		return
	}
	if path.Base(name) == "package.json" {
		var about struct {
			Name, Main, Module, Source string
			Imports                    map[string]any
			Exports                    any
		}
		parts := map[string]json.RawMessage{}
		if json.Unmarshal(bytes.TrimPrefix(content, []byte(settingsBOM)), &parts) != nil { // One that cannot be read is named elsewhere.
			return
		}
		for name, into := range map[string]any{"name": &about.Name, "main": &about.Main, "module": &about.Module, "source": &about.Source, "imports": &about.Imports, "exports": &about.Exports} {
			_ = json.Unmarshal(parts[name], into) // What is written in another way says nothing.
		}
		for _, name := range []string{"dependencies", "devDependencies", "optionalDependencies", "peerDependencies"} {
			var group map[string]any
			_ = json.Unmarshal(parts[name], &group)
			for of, version := range group {
				p.depends[of] = true
				if from, _ := version.(string); nearVersion.MatchString(from) {
					p.near[of] = true
				}
			}
		}
		for _, given := range slices.Sorted(maps.Keys(about.Imports)) {
			p.oneOf(about.Imports[given], folder, folder, given)
		}
		if about.Name == "" {
			return
		}
		if ways, many := about.Exports.(map[string]any); many {
			for _, given := range slices.Sorted(maps.Keys(ways)) {
				if strings.HasPrefix(given, ".") {
					p.oneOf(ways[given], folder, ".", path.Join(about.Name, given))
				}
			}
		}
		of := scriptPackage{about.Name, folder, cmp.Or(about.Source, about.Main, about.Module)}
		p.packages[folder] = of
		if _, twice := p.packed[of.name]; !twice {
			p.packed[of.name] = of
		}
		return
	}
	if match := goModuleLine.FindSubmatch(content); match != nil {
		p.modules = append(p.modules, goModule{string(match[1]), folder, folder})
	}
	for _, match := range goReplaceLine.FindAllSubmatch(content, -1) { // replace acme.io/keys => ../keys
		if place := path.Join(folder, string(match[2])); !strings.HasPrefix(place, "..") {
			p.modules = append(p.modules, goModule{string(match[1]), place, folder})
		}
	}
}

// has says if a file can have this word.
func (f *indexedFile) has(word uint32) bool {
	_, found := slices.BinarySearch(f.words, word)
	return found
}

// gives says if a file can give a field with this name a value.
func (f *indexedFile) gives(field string) bool {
	_, found := slices.BinarySearch(f.sets, wordHash([]byte(field)))
	return found
}

// goPack gives the name of a package of the project: package keys can be in the
// folder go-keys.
func (p *projectIndex) goPack(from, place string) string {
	folder, found := p.goFolder(from, place)
	if !found {
		return ""
	}
	return p.packs[folder]
}

// goNear says if an import can be a package of the project. Without a go.mod
// around the file, a folder with the same end can be it.
func (p *projectIndex) goNear(from, name string) bool {
	if _, found := p.goFolder(from, name); found {
		return true
	}
	first, _, _ := strings.Cut(name, "/")
	if !strings.Contains(first, ".") && !strings.Contains(name, "/") {
		return false
	}
	around := 0
	for _, module := range p.modules {
		if name == module.path || strings.HasPrefix(name, module.path+"/") {
			return true // Two folders say that they are this module.
		}
		if module.from == "." || strings.HasPrefix(from, module.from+"/") {
			around = 1
		}
	}
	if around == 1 {
		return false
	}
	for end := name; ; {
		if len(p.folders[end]) != 0 {
			return true
		}
		_, rest, more := strings.Cut(end, "/")
		if !more {
			return false
		}
		end = rest
	}
}

// oneStem says if such a name can stand for index.mjs and for index.cjs.
func (p *projectIndex) oneStem(at int, from, name string) bool {
	if !p.eitherOf(from, name) {
		return false
	}
	stem, many := withoutEnding(p.files[at].name), 0
	for _, ending := range []string{".ts", ".js", ".mjs", ".cjs", ".mts", ".cts"} {
		if _, found := p.byName[stem+ending]; found {
			many++
		}
	}
	return many > 1
}

// eitherOf says if package.json gives a name to more than one file. Then who
// brings it in decides which one that is.
func (p *projectIndex) eitherOf(from, name string) bool {
	for alias := range p.aliasesOf(p.aliasBy, name) {
		if _, found := alias.placeOf(from, name); found && alias.either {
			return true
		}
	}
	return false
}

// goFolder gives the folder of a package of the project, as a file names it.
// When two modules have the same name, it is the one that the file is in.
func (p *projectIndex) goFolder(from, name string) (string, bool) {
	best, near, folder, twice := -1, -1, "", false
	for _, module := range p.modules {
		rest, inside := strings.CutPrefix(name, module.path)
		if !inside || rest != "" && rest[0] != '/' || len(module.path) < best {
			continue
		}
		around := -1
		if module.from == "." {
			around = 0
		} else if strings.HasPrefix(from, module.from+"/") {
			around = len(module.from)
		}
		place := path.Join(module.folder, "."+rest)
		if len(module.path) == best && around <= near {
			twice = twice || around == near && place != folder
			continue
		}
		best, near, twice, folder = len(module.path), around, false, place
	}
	return folder, best >= 0 && !twice && len(p.folders[folder]) != 0
}

var scriptEndings = []string{"", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".mts", ".cts", "/index.ts", "/index.tsx", "/index.js", "/index.jsx", "/index.mjs", "/index.cjs"}

var typedEndings = map[string][]string{".js": {".ts", ".tsx"}, ".jsx": {".tsx"}, ".mjs": {".mts"}, ".cjs": {".cts"}}

// scriptAt finds a file by its place, with an ending or without one.
func (p *projectIndex) scriptAt(place string) (int, bool) {
	for _, ending := range scriptEndings {
		if at, found := p.byName[place+ending]; found {
			return at, true
		}
	}
	for _, ending := range typedEndings[path.Ext(place)] { // TypeScript writes ./keys.js for ./keys.ts.
		if at, found := p.byName[strings.TrimSuffix(place, path.Ext(place))+ending]; found {
			return at, true
		}
	}
	return 0, false
}

// pack finds the package of the project that a name such as @acme/keys/rsa
// stands for, and what is below it.
func (p *projectIndex) pack(name string) (of scriptPackage, below string, found bool) {
	parts := strings.SplitN(name, "/", 3)
	if strings.HasPrefix(name, "@") && len(parts) > 1 {
		parts = append([]string{parts[0] + "/" + parts[1]}, parts[2:]...)
	}
	of, found = p.packed[parts[0]]
	return of, strings.Join(parts[1:], "/"), found
}

// packageOf gives the folder with the package.json that a folder is in.
func (p *projectIndex) packageOf(folder string) string {
	for ; folder != "."; folder = path.Dir(folder) {
		if _, found := p.packages[folder]; found {
			return folder
		}
	}
	return folder
}

func (p *projectIndex) folderOf(at int) string { return path.Dir(p.files[at].name) }

// moduleOf gives the folder with the go.mod that a folder is in.
func (p *projectIndex) moduleOf(folder string) string {
	best := ""
	for _, module := range p.modules {
		if module.folder == module.from && len(module.folder) > len(best) && (folder == module.folder || strings.HasPrefix(folder, module.folder+"/")) {
			best = module.folder
		}
	}
	return best
}

// entry finds the file that others get from a package.
func (p *projectIndex) entry(of scriptPackage) (int, bool) {
	for _, place := range append(append([]string{of.main}, builtFrom(of.main)...), "index", "src/index", "lib/index") {
		if place != "" && !strings.HasPrefix(place, "..") {
			if at, found := p.scriptAt(path.Join(of.folder, place)); found {
				return at, true
			}
		}
	}
	return 0, false
}

// scriptFile finds the file of import './keys'.
func (p *projectIndex) scriptFile(from, name string) (int, bool) {
	try := p.scriptAt
	if strings.HasPrefix(name, ".") {
		place := path.Join(path.Dir(from), name)
		if strings.HasPrefix(place, "..") {
			return 0, false
		}
		if place == "." {
			place = "index"
		}
		if at, found := try(place); found {
			return at, true
		}
		for _, other := range builtFrom(withoutEnding(place)) { // require('../dist')
			if at, found := try(other); found {
				return at, true
			}
		}
		return 0, false
	}
	best, long, twice := -1, -1, false
	for alias := range p.aliasesOf(p.aliasBy, name) {
		size := len(alias.name) + len(alias.folder)
		if place, found := alias.placeOf(from, name); found && (size > long || size == long && alias.either) {
			if at, found := try(place); found && size > long {
				best, long, twice = at, size, false
			} else if found && at != best {
				twice = true
			}
		}
	}
	if best >= 0 {
		return best, !twice && !p.oneStem(best, from, name)
	}
	if of, below, found := p.pack(name); found {
		if below == "" {
			return p.entry(of)
		}
		for _, folder := range []string{of.folder, path.Join(of.folder, "src"), path.Join(of.folder, "lib"), path.Join(of.folder, "source")} {
			for _, place := range append([]string{below}, builtFrom(below)...) { // @acme/keys/dist/rsa
				if at, found := try(path.Join(folder, place)); found {
					return at, true
				}
			}
		}
	}
	name, inSource, own := sourcePlace(name)
	if !own {
		if strings.HasPrefix(name, "@") {
			return 0, false
		}
		return p.onlyEnding(scriptPlace(name), "typescript") // shared/keys, with a folder that a setting names.
	}
	for folder := path.Dir(from); ; folder = path.Dir(folder) {
		for _, below := range []string{"src", "."} {
			if at, found := try(path.Join(folder, below, name)); found && (inSource || below == ".") {
				return at, true
			}
		}
		if folder == "." || folder == "/" {
			return 0, false
		}
	}
}

// sourcePlace gives the place of a module like @/lib/keys, which is below the
// folder with the source or, without a sign before it, below any folder. Other
// names are those of packages, and own is false.
func sourcePlace(name string) (place string, inSource, own bool) {
	for _, start := range []string{"@/", "~/", "#/", "$lib/"} {
		if rest, found := strings.CutPrefix(name, start); found {
			name, inSource = rest, true
		}
	}
	return name, inSource, inSource || strings.HasPrefix(name, "src/") || strings.HasPrefix(name, "app/") || strings.HasPrefix(name, "lib/")
}

// pythonFile finds the file of import a.b or from ..a import b.
func (p *projectIndex) pythonFile(from, name string) (int, bool) {
	place := pythonImport{path.Dir(from), name}
	found, known := p.imports[place]
	if !known {
		var one bool
		if found, one = p.findPython(from, name); !one {
			found = -1
		}
		p.imports[place] = found
	}
	return max(found, 0), found >= 0
}

// A pythonImport is a name that is brought in, and the folder of the file that
// does it. Its files bring in the same ones over and over.
type pythonImport struct{ folder, name string }

func (p *projectIndex) findPython(from, name string) (int, bool) {
	try := func(folder, module string) (int, bool) {
		place := path.Join(folder, strings.ReplaceAll(module, ".", "/"))
		if strings.HasPrefix(place, "..") {
			return 0, false
		}
		if at, found := p.byName[place+".py"]; found && module != "" {
			return at, true
		}
		at, found := p.byName[path.Join(place, "__init__.py")]
		return at, found
	}
	folder := path.Dir(from)
	if strings.HasPrefix(name, ".") {
		for name = name[1:]; strings.HasPrefix(name, "."); name = name[1:] {
			if folder == "." {
				return 0, false
			}
			folder = path.Dir(folder)
		}
		return try(folder, name)
	}
	if first, _, _ := strings.Cut(name, "."); pythonModules[first] && !pythonOwnFirst[first] {
		return 0, false // A library that we know, even with a file of this name beside it.
	}
	for ; ; folder = path.Dir(folder) {
		if _, inPackage := p.byName[path.Join(folder, "__init__.py")]; !inPackage {
			for _, place := range []string{folder, path.Join(folder, "src")} {
				if at, found := try(place, name); found {
					return at, true
				}
			}
		}
		if folder == "." || folder == "/" {
			return p.onlyEnding(strings.ReplaceAll(name, ".", "/"), "python")
		}
	}
}

// sameText says if two texts are the same one in memory.
func sameText(a, b []byte) bool { return len(a) == len(b) && (len(a) == 0 || &a[0] == &b[0]) }

// indexed keeps what a file calls, and which findings are its own.
func (s *scanner) indexed(name string, content, values []byte, context string, ahead *aheadFile, before [3]int) {
	if s.unindexed {
		return
	}
	if !panicsEndScan {
		defer func() { // Without this file the calls would lead to the wrong places.
			s.unindexed = recover() != nil
		}()
	}
	if base := path.Base(name); base == "go.mod" || (base == "package.json" || nugetProject(base)) && context != "vendored" && len(s.inside) == 0 {
		s.project.module(name, content)
	}
	language := projectLanguage(name)
	if language == "" || len(s.inside) != 0 || s.ctx.Err() != nil {
		return
	}
	if ahead != nil && ahead.index != nil {
		s.project.join(ahead.index)
	} else {
		s.project.add(s.ctx, name, language, context, content)
	}
	file := &s.project.files[len(s.project.files)-1]
	file.chooses, file.moved = s.chooses, s.moved
	file.plain = sameText(content, values) && hasValueHint(content, sourceLanguage(name))
	for i, after := range []int{len(s.run.Observations), len(s.names), len(s.inventory)} {
		file.found[i] = [2]int{before[i], after}
	}
}

// scriptNames reads the names for files in tsconfig.json, tsconfig.base.json
// and jsconfig.json. It finds nothing in them itself.
func (s *scanner) scriptNames(name string, entry os.DirEntry) {
	base := path.Base(name)
	if !strings.HasPrefix(base, "tsconfig") && base != "jsconfig.json" || path.Ext(base) != ".json" ||
		s.probe != nil || len(s.inside) != 0 || !entry.Type().IsRegular() || fileContext(name) == "vendored" {
		return
	}
	left := min(s.options.MaxFileBytes, s.options.MaxTotalBytes-s.readBytes)
	if left <= 0 {
		return
	}
	if content, gap := s.readFile(name, left, false, false); gap == "" {
		s.project.settings(name, content)
	}
}
