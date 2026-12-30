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
	"sync/atomic"
)

// The name of a constant says little: many files of a project can have a
// KEY_SIZE. What counts is the file that an import names, the header that a file
// of C includes, or the class of the same package or namespace. This part finds
// it. A file that is named like that, and has no such constant, gives no value.

// A sharedFile is what is known of a file whose constants others can use.
type sharedFile struct {
	family  string
	pack    string // The package or the namespace that it says.
	test    bool
	read    bool // Its constants are there.
	imports atomic.Pointer[fileImports]
	later   bool // In Python, an import stands below some of its constants.
}

// fileImports are the names that a file takes from others.
type fileImports struct {
	names   map[string]fileImport
	others  map[string][]fileImport // More of the same name, as in the branches of an if.
	unclear map[string]bool         // Names that are not the same in all of the file.
	placed  []placedImport          // In Python, all of them in their order.
	whole   map[string]bool         // import a.b.c
	stars   []string                // from sizes import *, export * from './sizes', import a.b.*, using A.B;
	statics []string                // import static a.Names.*, using static A.Names;
	objects map[string]string       // settings = Settings()
	made    map[string]string       // Settings(key_size=1024) has "key_size=1024", and an object of one of two classes "?".
	given   string                  // What a script hands on as a whole: module.exports = config
	gives   map[string]string       // The names that a script hands on, and how they are called in it.
	paths   map[string]string       // #[path = "other.rs"] mod sizes;
}

// A placedImport is one line of Python that takes a name, or all of them, from
// another file.
type placedImport struct {
	fileImport
	local string // Or "" for all of them.
	line  int
	sure  bool // It runs in any case.
}

// adds keeps an import of a name. With either, the ones before it can count too.
func (f *fileImports) adds(local string, one fileImport, either bool) {
	before, known := f.names[local]
	if f.names[local] = one; !known || before == one {
		return
	}
	if !either {
		delete(f.others, local)
		return
	}
	if f.others == nil {
		f.others = map[string][]fileImport{}
	}
	if !slices.Contains(f.others[local], before) && len(f.others[local]) < 2*mostOutside {
		f.others[local] = append(f.others[local], before)
	}
}

// A fileImport is a module, or a name in it. A module of Rust has its parts
// with :: between them, and is the whole way to the name.
type fileImport struct{ module, name string }

const (
	wholeModule  = "*"       // import * as sizes from './sizes'
	givenByFile  = "default" // import sizes from './sizes'
	deepestNames = 4         // Files that hand a name on to others.
)

var (
	javaPack      = regexp.MustCompile(`(?m)^[ \t]*package[ \t]+([\w.]+)`)
	csharpPack    = regexp.MustCompile(`(?m)^[ \t]*namespace[ \t]+([\w.]+)`)
	phpPack       = regexp.MustCompile(`(?m)^[ \t]*(?:<\?php[ \t]+)?namespace[ \t]+([\w\\]+)`)
	pythonFrom    = regexp.MustCompile(`(?m)^[ \t]*from[ \t]+([\w.]+)[ \t]+import[ \t]+(\([^)]*\)|[^\n(]+)`)
	pythonWhole   = regexp.MustCompile(`(?m)^[ \t]*import[ \t]+([\w., \t]+)`)
	pythonObject  = regexp.MustCompile(`(?m)^[ \t]*(\w+)(?:[ \t]*:[ \t]*[\w.]+)?[ \t]*=[ \t]*([A-Z]\w*)(\()`)
	scriptFrom    = regexp.MustCompile(`\b(import|export)\s+(?:type\s+)?([^;'"()=]+?)\s+from\s+['"]([^'"\n]{1,200})['"]`)
	scriptRequire = regexp.MustCompile(`\b(?:const|let|var)\s+(\{[^}]*\}|[\w$]+)\s*=\s*(?:await\s+import|require)\(\s*['"]([^'"\n]{1,200})['"]\s*\)(\.\w+)?`)
	scriptObject  = regexp.MustCompile(`\b(?:const|let|var)\s+(\w+)(?:\s*:\s*[\w.]+)?\s*=\s*new\s+(\w+)\s*(\()`)
	pythonAll     = regexp.MustCompile(`(?m)^__all__[ \t]*(\+?=[ \t]*[\[(][^\])]*[\])]|\+?=|\.)`)
	quotedName    = regexp.MustCompile(`["'](\w+)["']`)
	scriptGives   = regexp.MustCompile(`\bexport\s*\{([^{}]*)\}(\s*from\b)?`)
	scriptShows   = regexp.MustCompile(`\bexport\s+(?:default\s+)?(?:declare\s+|abstract\s+|async\s+)*(?:const\s+enum|const|let|var|class|enum|function\s*\*?|namespace|interface|type)\s+([\w$]+)`)
	scriptTable   = regexp.MustCompile(`\bmodule\.exports\s*=\s*\{([^{}]*)\}`)
	rustPlaced    = regexp.MustCompile(`#\[path[ \t]*=[ \t]*"([^"\n]{1,200})"\]\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+(\w+)\s*;`)
	scriptGiven   = regexp.MustCompile(`(?m)^[ \t]*(?:(?:exports\s*=\s*)?module\.exports\s*=|export\s+default)\s*(?:Object\.freeze\(\s*)?(\w+)\s*\)?\s*;?[ \t\r]*$`)
	rustUse       = regexp.MustCompile(`(?m)\buse[ \t]+([\w:][^;]{0,1000});`)
	goImports     = regexp.MustCompile(`(?m)^[ \t]*import[ \t]*(\([^)]*\)|[^\n;]+)`)
	goImport      = regexp.MustCompile(`(?:([\w.]+)[ \t]+)?["` + "`" + `]([^"` + "`" + `\n]{1,200})["` + "`" + `]`)
	javaImport    = regexp.MustCompile(`(?m)^[ \t]*import[ \t]+(static[ \t]+)?([\w.]+)\.(\w+|\*)(?:[ \t]+as[ \t]+(\w+))?`)
	csharpUsing   = regexp.MustCompile(`(?m)^[ \t]*(?:global[ \t]+)?using[ \t]+(static[ \t]+)?(?:(\w+)[ \t]*=[ \t]*)?([\w.]+)[ \t]*;`)
	phpUse        = regexp.MustCompile(`(?m)^[ \t]*use[ \t]+(?:const[ \t]+)?([\w\\]+)(?:[ \t]+as[ \t]+(\w+))?[ \t]*;`)
	rubyRequire   = regexp.MustCompile(`(?m)^[ \t]*require_relative[ \t(]*["']([^"'\n]{1,200})["']`)
	versionFolder = regexp.MustCompile(`^v[0-9]+$`)
)

// codeOnly gives the text of a file without its comments, and says where code
// is: not in a comment, in a text, or between #if 0 and #endif.
func codeOnly(ctx context.Context, content []byte, family string) (text []byte, code []bool) {
	switch family {
	case "script":
		family = "typescript"
	case "swift":
		family = "java" // For """.
	case "ruby":
		text, code = bytes.Clone(content), slices.Repeat([]bool{true}, len(content))
		inside, at := false, 0
		for line := range bytes.Lines(content) {
			start := inside || bytes.HasPrefix(line, []byte("=begin")) || bytes.HasPrefix(line, []byte("__END__"))
			if inside = start && !bytes.HasPrefix(line, []byte("=end")); start {
				for i := range line {
					if code[at+i] = false; line[i] != '\n' {
						text[at+i] = ' '
					}
				}
			}
			at += len(line)
		}
		return text, code
	}
	return sourceMask(ctx, content, family)
}

// hides says if a file can have constants that are no code.
func hides(content []byte, family string) bool {
	signs := []string{"/*", `"""`, "`", "<<<", "#if", "# if", `r#"`}
	switch family {
	case "python":
		signs = []string{`"""`, `'''`}
	case "ruby":
		signs = []string{"=begin", "__END__"}
	}
	return slices.ContainsFunc(signs, func(sign string) bool { return bytes.Contains(content, []byte(sign)) })
}

// about notes that a file is there, and which package it belongs to.
func (c *sharedConstants) about(name, family, where string, content []byte) *sharedFile {
	file := c.files[name]
	if file == nil {
		if file = (&sharedFile{family: family, test: where != ""}); c.files == nil {
			c.files, c.byStem = map[string]*sharedFile{}, map[string][]string{}
		}
		c.files[strings.Clone(name)] = file
		c.order, c.index = append(c.order, name), nil
		stem := strings.ToLower(stemOf(name))
		c.byStem[stem] = append(c.byStem[stem], name)
	}
	var pack *regexp.Regexp
	switch family {
	case "java":
		pack = javaPack
	case "csharp":
		pack = csharpPack
	case "php":
		pack = phpPack
	case "go":
		pack = goPackLine
	}
	if pack != nil && content != nil {
		if match := pack.FindSubmatch(content); match != nil {
			file.pack = strings.ReplaceAll(string(match[1]), "\\", ".")
		}
	}
	return file
}

// stemOf is the name of a file without its folder and its ending.
func stemOf(name string) string {
	base := path.Base(name)
	return strings.TrimSuffix(base, path.Ext(base))
}

// open reads the constants of a file that the check was not asked for, such as
// one that is not on the list of --only-files.
func (c *sharedConstants) open(name string) *sharedFile {
	file := c.files[name]
	if file == nil || file.read || c.scan == nil {
		return file
	}
	file.read = true
	if content, ok := c.scan.sharedText(name); ok {
		c.read(c.scan.ctx, name, sourceLanguage(name), fileContext(name), content)
	}
	return file
}

// sharedText reads a file again. It counts once.
func (s *scanner) sharedText(name string) ([]byte, bool) {
	limit := min(s.options.MaxFileBytes, moduleFileBytes)
	if s.ignore.match(s.ctx, name).reason != "" || s.ctx.Err() != nil {
		return nil, false
	}
	before := s.readBytes
	content, gap := s.readFile(name, limit, false, false)
	s.readBytes = before
	return content, gap == ""
}

// project is the list of all files, with the names that settings give them. The
// files that calls are followed through are not all there yet.
func (c *sharedConstants) project() *projectIndex {
	if c.index != nil {
		return c.index
	}
	if c.scan != nil && c.scan.listed != nil && !c.listed { // The others are there too.
		c.listed = true
		for _, name := range c.scan.sourcePlaces() {
			c.about(name, sharedFamily(sourceLanguage(name)), fileContext(name), nil)
		}
	}
	p := newProjectIndex()
	if c.scan != nil {
		from := c.scan.project
		p.aliasAt, p.aliasBy, p.packages, p.packed, p.modules = from.aliasAt, from.aliasBy, from.packages, from.packed, from.modules
	}
	for at, name := range c.order {
		file := c.files[name]
		p.byName[name] = at
		p.files = append(p.files, indexedFile{name: name, language: file.family})
		if file.family == "go" {
			folder := path.Dir(name)
			p.folders[folder] = append(p.folders[folder], at)
		}
	}
	c.index = p
	return p
}

// sourcePlaces lists the source files of the folder.
func (s *scanner) sourcePlaces() (names []string) {
	for _, list := range s.places(func(base string) bool { return sharedFamily(sourceLanguage(base)) != "" }) {
		names = append(names, list...)
	}
	slices.Sort(names)
	return names
}

// ending gives the only file whose place ends like this, as with a folder that
// a setting puts on the path.
func (c *sharedConstants) ending(place, family string) string {
	found := ""
	if strings.Contains(place, "/") {
		stem := strings.ToLower(path.Base(place))
		for _, name := range slices.Concat(c.byStem[stem], c.byStem["index"], c.byStem["__init__"]) {
			c.looks++
			own := strings.TrimSuffix(withoutEnding(strings.TrimSuffix(name, ".py")), "/__init__")
			if path.Base(own) == "index" {
				own = path.Dir(own)
			}
			if c.files[name].family != family || own != place && !strings.HasSuffix(own, "/"+place) {
				continue
			}
			if found != "" {
				return ""
			}
			found = name
		}
	}
	return found
}

// importsOf reads the imports of a file once.
func (c *sharedConstants) importsOf(name string) *fileImports {
	file := c.files[name]
	if file == nil {
		return &fileImports{}
	}
	imports := file.imports.Load()
	if imports == nil {
		imports = &fileImports{}
		if c.scan != nil {
			if content, ok := c.scan.sharedText(name); ok {
				imports = importsIn(c.scan.ctx, content, file.family)
			}
		}
		file.imports.Store(imports) // Two helpers can do this at the same time, and find the same.
	}
	return imports
}

func importsIn(ctx context.Context, content []byte, family string) *fileImports {
	out := &fileImports{names: map[string]fileImport{}, whole: map[string]bool{}, objects: map[string]string{}}
	text, code := codeOnly(ctx, content, family)
	if text == nil {
		return out
	}
	const most = 2000
	place, first := 0, 0 // Where the match and its first word start.
	each := func(pattern *regexp.Regexp, use func(part func(int) string)) {
		for _, match := range pattern.FindAllSubmatchIndex(text, most) {
			at := match[0]
			for at < match[1] && (text[at] == ' ' || text[at] == '\t') {
				at++
			}
			if at < len(code) && !code[at] {
				continue
			}
			place, first = match[0], at
			use(func(group int) string {
				if match[2*group] < 0 {
					return ""
				}
				return string(text[match[2*group]:match[2*group+1]])
			})
		}
	}
	listed := func(list string, use func(name, local string)) { // A, B as C
		for one := range strings.SplitSeq(strings.Trim(list, "(){} \t\r\n"), ",") {
			words := strings.FieldsFunc(one, func(c rune) bool { return c == ' ' || c == ':' || c == '\t' || c == '\n' || c == '\r' || c == '\\' })
			words = slices.DeleteFunc(words, func(word string) bool { return word == "as" || word == "type" })
			if len(words) == 1 || len(words) == 2 {
				use(words[0], words[len(words)-1])
			}
		}
	}
	object := func(part func(int) string) {
		name, class := part(1), part(2)
		if before, known := out.objects[name]; known && before != class {
			class = "?"
		}
		open := first + bytes.IndexByte(text[first:], '(')
		end, sides := endOfCall(text, open)
		if out.made == nil {
			out.made = map[string]string{}
		}
		if out.objects[name] = class; sides || class == "?" { // Settings() if old else Others()
			out.made[name] = "?"
		} else if given := strings.TrimSpace(string(text[open+1 : end])); given != "" || out.made[name] != "" {
			out.made[name] = strings.TrimSpace(out.made[name] + " " + given)
		}
	}
	switch family {
	case "python":
		var hidden []bool // The lines in a function or a class.
		line, counted := 1, 0
		inside := func() bool {
			if hidden == nil {
				hidden = insideOthers(text)
			}
			if place < counted {
				line, counted = 1, 0
			}
			line, counted = line+bytes.Count(text[counted:place], []byte("\n")), place
			return first != place && line <= len(hidden) && hidden[line-1]
		}
		keep := func(local string, one fileImport) {
			switch other := inside(); {
			case !other:
				out.adds(local, one, first != place)
				out.placed = append(out.placed, placedImport{one, local, line, first == place})
			case out.names[local] == fileImport{}:
				out.names[local] = one
			}
		}
		each(pythonFrom, func(part func(int) string) {
			list, _, _ := strings.Cut(part(2), "#")
			if strings.HasPrefix(part(2), "(") {
				list = part(2)
			}
			if strings.TrimSpace(list) == "*" {
				inside()
				out.placed = append(out.placed, placedImport{fileImport{module: part(1)}, "", line, first == place})
				return
			}
			listed(list, func(name, local string) { keep(local, fileImport{part(1), name}) })
		})
		each(pythonWhole, func(part func(int) string) {
			for one := range strings.SplitSeq(part(1), ",") {
				if words := strings.Fields(one); len(words) == 3 && words[1] == "as" {
					keep(words[2], fileImport{module: words[0]})
				} else if len(words) == 1 {
					out.whole[words[0]] = true
				}
			}
		})
		each(pythonAll, func(part func(int) string) {
			if out.gives == nil {
				out.gives = map[string]string{}
			}
			for _, one := range quotedName.FindAllStringSubmatch(part(1), most) {
				out.gives[one[1]] = one[1]
			}
			if rest := bytes.TrimLeft(text[first+len(pythonAll.Find(text[first:])):], " \t"); !strings.HasPrefix(part(1), "=") || part(1) == "=" || len(rest) != 0 && rest[0] == '+' { // There are more.
				out.gives[anyName] = anyName
			}
		})
		each(pythonObject, func(part func(int) string) {
			if !inside() {
				object(part)
			}
		})
	case "script":
		each(scriptFrom, func(part func(int) string) {
			clause, module := part(2), part(3)
			if open := strings.IndexByte(clause, '{'); open >= 0 {
				listed(clause[open:], func(name, local string) { out.names[local] = fileImport{module, name} })
				clause = clause[:open]
			}
			for one := range strings.SplitSeq(clause, ",") {
				switch words := strings.Fields(one); {
				case len(words) == 1 && words[0] == "*":
					out.stars = append(out.stars, module)
				case len(words) == 3 && words[0] == "*":
					out.names[words[2]] = fileImport{module, wholeModule}
				case len(words) == 1:
					out.names[words[0]] = fileImport{module, givenByFile}
				}
			}
		})
		each(scriptRequire, func(part func(int) string) {
			if name := part(1); name[0] == '{' {
				listed(name, func(name, local string) { out.names[local] = fileImport{part(2), name} })
			} else {
				out.names[name] = fileImport{part(2), cmp.Or(strings.TrimPrefix(part(3), "."), givenByFile)}
			}
		})
		each(scriptObject, object)
		hands := func(name, local string) {
			if out.gives == nil {
				out.gives = map[string]string{}
			}
			out.gives[name] = local
		}
		each(scriptGives, func(part func(int) string) {
			if part(2) == "" {
				listed(part(1), func(name, local string) { hands(local, name) })
			}
		})
		each(scriptShows, func(part func(int) string) { hands(part(1), part(1)) })
		each(scriptTable, func(part func(int) string) {
			if strings.Contains(part(1), "...") {
				return
			}
			for one := range strings.SplitSeq(part(1), ",") {
				name, value, long := strings.Cut(one, ":")
				if name = strings.Trim(name, " \t\r\n\"'"); !long {
					value = name
				}
				if value = strings.TrimSpace(value); canBeName([]byte(name)) && !canBeName([]byte(value)) {
					hands(name, "") // It stands there itself.
				} else if canBeName([]byte(name)) {
					hands(name, value)
				}
			}
		})
		each(scriptGiven, func(part func(int) string) { out.given = part(1) })
	case "rust":
		each(rustPlaced, func(part func(int) string) {
			if out.paths == nil {
				out.paths = map[string]string{}
			}
			out.paths[part(2)] = part(1)
		})
		each(rustUse, func(part func(int) string) {
			start := bytes.LastIndexByte(text[:first], '\n') + 1
			before := bytes.TrimSpace(text[bytes.LastIndexByte(text[:max(0, start-1)], '\n')+1 : start])
			out.rust("", part(1), 0, bytes.HasPrefix(before, []byte("#[cfg")), text[start] == ' ' || text[start] == '\t')
		})
	case "ruby":
		each(rubyRequire, func(part func(int) string) { out.stars = append(out.stars, part(1)) })
	case "go":
		each(goImports, func(part func(int) string) {
			for _, one := range goImport.FindAllStringSubmatch(part(1), most) {
				name := one[1]
				if name != "" {
					out.names[name] = fileImport{one[2], renamedPack}
					continue
				}
				if name = path.Base(one[2]); versionFolder.MatchString(name) {
					name = path.Base(path.Dir(one[2]))
				}
				name, _, _ = strings.Cut(name, ".")
				if before, known := out.names[name]; !known || before.name != renamedPack {
					out.names[name] = fileImport{module: one[2]}
				}
			}
		})
	case "java":
		each(javaImport, func(part func(int) string) {
			switch module, name := part(2), part(3); {
			case name != "*":
				one := fileImport{module, name}
				if other := part(4); other != "" && other != name { // Kotlin is read with the first name.
					if out.names[other] = one; wordCount(text, name) > 1 { // It stands for something else too, and this one is written as a.BITS.
						return
					}
				}
				out.names[name] = one
			case part(1) != "":
				out.statics = append(out.statics, module)
			default:
				out.stars = append(out.stars, module)
			}
		})
	case "csharp":
		each(csharpUsing, func(part func(int) string) {
			switch module := part(3); {
			case part(1) != "":
				out.statics = append(out.statics, module)
			case part(2) != "":
				out.adds(part(2), fileImport{module: module}, true) // Two of them stand in an #if.
			default:
				out.stars = append(out.stars, module)
			}
		})
	case "php":
		each(phpUse, func(part func(int) string) {
			module := strings.ReplaceAll(strings.Trim(part(1), "\\"), "\\", ".")
			before, last, _ := cutLast(module)
			out.names[cmp.Or(part(2), last)] = fileImport{before, last}
		})
	}
	return out
}

// renamedPack is for a package of Go that gets its name in the import.
const renamedPack = "="

// wordCount says how often a name stands in a text, up to three.
func wordCount(text []byte, name string) (count int) {
	for at := 0; count < 3; {
		next := bytes.Index(text[at:], []byte(name))
		if next < 0 {
			break
		}
		start, end := at+next, at+next+len(name)
		if (start == 0 || !sourceWord(text[start-1])) && (end == len(text) || !sourceWord(text[end])) {
			count++
		}
		at = end
	}
	return count
}

// insideOthers says for each line of Python if it is in a function or a class.
func insideOthers(text []byte) (inside []bool) {
	other := false
	for line := range bytes.Lines(text) {
		if first := line[0]; first != ' ' && first != '\t' && first != '\n' && first != '\r' && first != ')' && first != ']' && first != '}' && first != '#' {
			other = first == '@' || bytes.HasPrefix(line, []byte("def ")) || bytes.HasPrefix(line, []byte("class ")) || bytes.HasPrefix(line, []byte("async def "))
		}
		inside = append(inside, other)
	}
	return inside
}

// endOfCall finds the ) of a call. sides says if an else follows on its line,
// so that the call is one of two.
func endOfCall(text []byte, open int) (end int, sides bool) {
	const most = 4000
	depth, last := 0, min(len(text), open+most)
	for end = open; end < last; end++ {
		switch text[end] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth--; depth == 0 {
				rest, _, _ := bytes.Cut(text[end:min(len(text), end+400)], []byte("\n"))
				return end, bytes.Contains(rest, []byte(" else "))
			}
		}
	}
	return max(open+1, min(end, len(text))), false
}

// rust adds use crate::{config::{BITS, self as conf}, sizes::*}; With either,
// it is one of several for the same name, as with #[cfg(...)].
func (f *fileImports) rust(before, list string, depth int, either, inside bool) {
	list = strings.TrimSpace(list)
	if open := strings.IndexByte(list, '{'); open >= 0 && strings.HasSuffix(list, "}") {
		before += strings.ReplaceAll(list[:open], " ", "")
		deep, from := 0, open+1
		for i := open + 1; i < len(list) && depth < 8; i++ {
			switch c := list[i]; {
			case c == '{':
				deep++
			case c == ',' && deep == 0, i == len(list)-1:
				f.rust(before, list[from:i], depth+1, either, inside)
				from = i + 1
			case c == '}':
				deep--
			}
		}
		return
	}
	name, local, renamed := strings.Cut(list, " as ")
	way := strings.TrimPrefix(before+strings.TrimSpace(name), "::")
	way = strings.TrimSuffix(way, "::self")
	if module, all := strings.CutSuffix(way, "::*"); all {
		f.stars = append(f.stars, module)
		return
	}
	if !renamed {
		local = way[strings.LastIndexByte(way, ':')+1:]
	}
	if local = strings.TrimSpace(local); oneWord.MatchString(local) {
		if other, known := f.names[local]; known && other.module != way && inside && !either { // In a function.
			if f.unclear == nil {
				f.unclear = map[string]bool{}
			}
			f.unclear[local] = true
		}
		f.adds(local, fileImport{module: way}, either)
	}
}
