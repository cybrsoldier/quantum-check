// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"context"
	"maps"
	"path"
	"slices"
	"strconv"
	"strings"
)

// A Python file often gets a library from a module of its own project, as in
// from .compat import AES, where compat.py has from Crypto.Cipher import AES.
// pythonFiles looks for that module in the folder of the scan and reads its
// imports, once per scan.

type pythonFilesKey struct{}

// pythonFileKey holds the path of the Python file that is read.
type pythonFileKey struct{}

// pythonFiles is shared by the Python files of one scan.
type pythonFiles struct {
	read    func(name string) ([]byte, bool)            // A file of the scan, by its path in the folder.
	list    func(folder string) (map[string]bool, bool) // The Python files in a folder.
	folders map[string]map[string]bool
	unread  map[string]bool           // Folders that could not be listed.
	where   map[[2]string]string      // The file of a module, by the folder that looks for it and its name.
	first   map[[2]string]string      // The same for the names in pythonOwnFirst.
	known   map[[2]string]modulesName // What meansIn found, by the file and the name.
	files   map[string]*pythonModule
	marks   []string // The modules that a name stands for as a whole, see ownModule.
	marked  map[string]string
}

// A pythonModule has the names that a module gives to others.
type pythonModule struct {
	given map[string][]moduleImport
	all   []moduleImport  // from x import *
	other map[string]bool // What the module defines itself.
}

// A moduleImport is what an import names: import module, or from module import
// name. A module of the same package has dots in front.
type moduleImport struct {
	dots         int
	module, name string
}

// A modulesName is what a name in a module stands for.
type modulesName struct {
	libraries      []string
	unclear, known bool
}

// So many names can lead to one name.
const pythonNameSteps = 64

// ownModule starts what a name stands for when it is a module of the project
// and not a library. The number of the module in marks follows.
const ownModule = "./"

func newPythonFiles(read func(string) ([]byte, bool), list func(string) (map[string]bool, bool)) *pythonFiles {
	return &pythonFiles{read: read, list: list, folders: map[string]map[string]bool{}, unread: map[string]bool{}, where: map[[2]string]string{}, first: map[[2]string]string{}, known: map[[2]string]modulesName{}, files: map[string]*pythonModule{}, marked: map[string]string{}}
}

func withPythonFile(ctx context.Context, files *pythonFiles, name string) context.Context {
	return context.WithValue(context.WithValue(ctx, pythonFilesKey{}, files), pythonFileKey{}, name)
}

// pythonNames lists the Python files in a folder of the scan. Everything else in
// it can be a folder and has a / behind its name.
func (s *scanner) pythonNames(folder string) (map[string]bool, bool) {
	return s.namesIn(folder, func(name string) (string, bool) {
		if strings.HasSuffix(name, ".py") {
			return name, true
		}
		return name + "/", true
	})
}

// has says if a Python file is there.
func (p *pythonFiles) has(name string) bool {
	folder, base := path.Split(name)
	names, _ := p.namesIn(path.Clean(folder))
	return names[base]
}

// namesIn lists each folder once, and only when the one above it has it: most of
// the folders that an import could mean are not there. sure is false when a
// folder could not be read.
func (p *pythonFiles) namesIn(folder string) (names map[string]bool, sure bool) {
	if known, listed := p.folders[folder]; listed {
		return known, !p.unread[folder]
	}
	if above := path.Dir(folder); above != folder {
		around, sure := p.namesIn(above)
		if base := path.Base(folder); sure && !around[base] && !around[base+"/"] {
			p.folders[folder] = nil
			return nil, true
		}
	}
	names, sure = p.list(folder)
	p.folders[folder], p.unread[folder] = names, !sure
	return names, sure
}

// file finds the file of a module that a Python file names, or nothing.
func (p *pythonFiles) file(from string, dots int, module string) string {
	folder := path.Dir(from)
	key := [2]string{folder, strings.Repeat(".", dots) + module}
	if known, looked := p.where[key]; looked {
		return known
	}
	inside := strings.ReplaceAll(module, ".", "/")
	at := func(folder string) string {
		for _, name := range []string{path.Join(folder, inside) + ".py", path.Join(folder, inside, "__init__.py")} {
			if (inside != "" || path.Base(name) == "__init__.py") && !strings.HasPrefix(name, "../") && p.has(name) {
				return name
			}
		}
		return ""
	}
	if dots != 0 {
		for range dots - 1 {
			if folder == "." {
				return "" // It is outside of the folder of the scan.
			}
			folder = path.Dir(folder)
		}
		p.where[key] = at(folder)
		return p.where[key]
	}
	found := cmpOr(at(folder), func() string { return at(path.Join(folder, "src")) })
	if above := path.Dir(folder); found == "" && above != folder {
		found = p.file(folder, 0, module) // The folder as if it were a file, to go one up.
	}
	p.where[key] = found
	return found
}

// ownFirst says if a module with the name of a library is a file of the project,
// which Python takes first: import ed25519 with an ed25519.py beside it. A
// folder in a package is not where Python looks.
func (p *pythonFiles) ownFirst(from, module string) bool {
	first, _, _ := strings.Cut(module, ".")
	if !pythonOwnFirst[first] {
		return false
	}
	folder := path.Dir(from)
	key := [2]string{folder, first}
	own, looked := p.first[key]
	for in := folder; !looked && own == ""; in = path.Dir(in) {
		if !p.has(path.Join(in, "__init__.py")) {
			for _, place := range []string{path.Join(in, "src", first), path.Join(in, first)} {
				for _, file := range []string{path.Join(place, "__init__.py"), place + ".py"} {
					if p.has(file) {
						own = file
					}
				}
			}
		}
		if in == "." || in == "/" {
			break
		}
	}
	p.first[key] = own
	return own != "" && own != from
}

func cmpOr(one string, other func() string) string {
	if one != "" {
		return one
	}
	return other()
}

// module reads the imports of a file once.
func (p *pythonFiles) module(name string) *pythonModule {
	if known, read := p.files[name]; read {
		return known
	}
	found := &pythonModule{given: map[string][]moduleImport{}, other: map[string]bool{}}
	p.files[name] = found
	content, ok := p.read(name)
	if !ok || !bytes.Contains(content, []byte("import")) {
		return found
	}
	inside := false // Of a function or a class, whose imports are its own.
	for at := 0; at < len(content); {
		start := at
		line := content[at:]
		if end := bytes.IndexByte(line, '\n'); end >= 0 {
			line = line[:end]
		}
		at += len(line) + 1
		text := bytes.TrimLeft(line, " \t")
		if len(text) == 0 || text[0] == '#' || text[0] == '\r' {
			continue
		}
		top := len(text) == len(line)
		isImport := bytes.HasPrefix(text, []byte("from ")) || bytes.HasPrefix(text, []byte("import "))
		if top {
			word, _, _ := strings.Cut(string(text[:min(len(text), 8)]), " ")
			inside = word == "def" || word == "class" || word == "async"
		}
		switch {
		case isImport && !(inside && !top):
			at = start + len(line) - len(text) + found.imports(content[start+len(line)-len(text):])
		case top:
			found.defines(text)
		}
	}
	return found
}

// imports reads one import and gives where it ends.
func (m *pythonModule) imports(text []byte) int {
	end := 0
	for depth := 0; end < len(text); end++ { // To the end of the line, or of the brackets.
		switch text[end] {
		case '(':
			depth++
			continue
		case ')':
			depth--
			continue
		case '#':
			if stop := bytes.IndexByte(text[end:], '\n'); stop >= 0 {
				end += stop - 1
			} else {
				end = len(text) - 1
			}
			continue
		case '\n':
			if depth > 0 || end > 0 && text[end-1] == '\\' || end > 1 && text[end-2] == '\\' && text[end-1] == '\r' {
				continue
			}
		case ';':
		default:
			continue
		}
		break
	}
	words := importWords(text[:end])
	if len(words) < 2 {
		return end + 1
	}
	add := func(local string, name moduleImport) {
		if len(m.given[local]) <= sameName {
			m.given[local] = append(m.given[local], name)
		}
	}
	from, names := moduleImport{}, words[1:]
	if words[0] == "from" {
		from.module = strings.TrimLeft(words[1], ".")
		from.dots = len(words[1]) - len(from.module)
		if len(words) < 4 || words[2] != "import" {
			return end + 1
		}
		if names = words[3:]; names[0] == "*" {
			m.all = append(m.all, from)
			return end + 1
		}
	}
	for i := 0; i < len(names); i++ {
		name, local := names[i], names[i]
		if name == "," {
			continue
		}
		renamed := i+2 < len(names) && names[i+1] == "as"
		if renamed {
			local = names[i+2]
			i += 2
		}
		switch {
		case words[0] == "from":
			add(local, moduleImport{from.dots, from.module, name})
		case renamed:
			add(local, moduleImport{module: name})
		default:
			first, _, _ := strings.Cut(name, ".")
			add(first, moduleImport{module: first})
		}
	}
	return end + 1
}

// importWords gives the words of an import, without comments and brackets.
func importWords(text []byte) (words []string) {
	for len(text) != 0 {
		switch c := text[0]; {
		case c == '#':
			end := bytes.IndexByte(text, '\n')
			if end < 0 {
				return words
			}
			text = text[end:]
		case c == ',' || c == '*':
			words, text = append(words, string(c)), text[1:]
		case wordByte(c) || c == '.':
			end := 1
			for end < len(text) && (wordByte(text[end]) || text[end] == '.') {
				end++
			}
			words, text = append(words, shortened(string(text[:end]))), text[end:]
		default:
			text = text[1:]
		}
	}
	return words
}

// defines keeps a name that the module gives another meaning, as in def md5(
// or md5 = own_md5. A name with None is one that an import can still give.
func (m *pythonModule) defines(line []byte) {
	for _, word := range []string{"async ", "def ", "class "} {
		if rest, found := bytes.CutPrefix(line, []byte(word)); found && word != "async " {
			if end := bytes.IndexFunc(rest, func(r rune) bool { return r > 127 || !wordByte(byte(r)) }); end > 0 && end < longestName {
				m.other[string(rest[:end])] = true
			}
			return
		} else if found {
			line = rest
		}
	}
	parts := bytes.Split(line[:min(len(line), 400)], []byte("="))
	value := bytes.TrimSpace(parts[len(parts)-1])
	if len(parts) == 1 || bytes.HasPrefix(value, []byte("None")) {
		return
	}
	for _, part := range parts[:len(parts)-1] {
		name := string(bytes.TrimSpace(part))
		if strings.IndexFunc(name, func(r rune) bool { return r > 127 || !wordByte(byte(r)) }) >= 0 || name == "" {
			return // a.b = x, a == b and the like.
		}
		m.other[name] = true
	}
}

// means gives the libraries that an import in a file of the project stands for,
// and says if it can be something else too.
func (p *pythonFiles) means(from string, name moduleImport, library func(string) bool, steps *int) (libraries []string, unclear bool) {
	if *steps++; *steps > pythonNameSteps {
		return nil, true
	}
	whole := name.module
	if name.name != "" {
		whole = within(name.module, name.name)
	}
	if name.dots == 0 && library(whole) && !p.ownFirst(from, whole) {
		return []string{whole}, false
	}
	file := ""
	if name.name == "" {
		file = p.file(from, name.dots, name.module)
	} else {
		if module := p.file(from, name.dots, name.module); module != "" && module != from {
			if libraries, unclear, known := p.meansIn(module, name.name, library, steps); known {
				return libraries, unclear
			}
		}
		// It can be a module, as in from . import compat.
		file = p.file(from, name.dots, strings.TrimPrefix(name.module+"."+name.name, "."))
	}
	if file == "" || !p.hasLibrary(file, library) {
		return nil, false
	}
	mark, known := p.marked[file]
	if !known {
		mark = ownModule + strconv.Itoa(len(p.marks))
		p.marks, p.marked[file] = append(p.marks, file), mark
	}
	return []string{mark}, false
}

// meansIn does it for a name in a module of the project. It is not known when
// the module does not say it.
func (p *pythonFiles) meansIn(file, name string, library func(string) bool, steps *int) (libraries []string, unclear, known bool) {
	key := [2]string{file, name}
	if again, asked := p.known[key]; asked {
		return again.libraries, again.unclear, again.known
	}
	if *steps == 1 { // Further on, some of the steps are used up.
		defer func() { p.known[key] = modulesName{libraries, unclear, known} }()
	}
	module := p.module(file)
	unclear = module.other[name]
	names := module.given[name]
	if len(names) == 0 && !unclear {
		for _, all := range module.all {
			names = append(names, moduleImport{all.dots, all.module, name})
		}
	}
	for _, next := range names {
		more, doubt := p.means(file, next, library, steps)
		unclear = unclear || doubt || len(more) == 0
		for _, one := range more {
			if !slices.Contains(libraries, one) {
				libraries = append(libraries, one)
			}
		}
	}
	known = len(module.given[name]) != 0 || module.other[name] || len(libraries) != 0
	return libraries, unclear, known
}

// hasLibrary says if a module imports a library itself.
func (p *pythonFiles) hasLibrary(file string, library func(string) bool) bool {
	for _, names := range p.module(file).given {
		for _, name := range names {
			if name.dots == 0 && !p.ownFirst(file, name.module) && (library(name.module) || name.name != "" && library(within(name.module, name.name))) {
				return true
			}
		}
	}
	return false
}

// ownNames gives the shared files and the path of the file that is read.
func (s *boundSource) ownNames() (*pythonFiles, string) {
	files, _ := s.work.ctx.Value(pythonFilesKey{}).(*pythonFiles)
	file, _ := s.work.ctx.Value(pythonFileKey{}).(string)
	if files == nil || file == "" {
		return nil, ""
	}
	return files, file
}

// bindOwn binds a name that an import gets from a module of the project, when
// that one has it from a library. It says if it did.
func (s *boundSource) bindOwn(local string, name moduleImport) bool {
	files, file := s.ownNames()
	if files == nil {
		return false
	}
	steps := 0
	libraries, unclear := files.means(file, name, s.library, &steps)
	for _, library := range libraries {
		s.bind(local, library)
	}
	if len(libraries) != 0 && unclear {
		s.hide(local)
	}
	return len(libraries) != 0
}

// bindAllOwn does it for from .compat import *.
func (s *boundSource) bindAllOwn(from moduleImport) {
	files, file := s.ownNames()
	if files == nil {
		return
	}
	if place := files.file(file, from.dots, from.module); place != "" {
		module := files.module(place)
		for _, name := range slices.Sorted(maps.Keys(module.given)) {
			if !strings.HasPrefix(name, "_") {
				s.bindOwn(name, moduleImport{from.dots, from.module, name})
			}
		}
		for _, all := range module.all {
			if all.dots == 0 && s.library(all.module) {
				s.bindAll(all.module)
			}
		}
	}
}

// onlyOwn says if a name is in a module of the project that has no library for
// it, as in helpers.context.wrap_socket(connection).
func (s *boundSource) onlyOwn(first, name string) bool {
	return !slices.ContainsFunc(s.names[first], func(path string) bool { return !strings.HasPrefix(path, ownModule) }) && len(s.resolve(name)) == 0
}

// ownFirst puts a dot before the name of a module that is a file of the project
// and not the library with this name.
func (s *boundSource) ownFirst(module string) string {
	if files, file := s.ownNames(); files != nil && !s.more.modules[module] && files.ownFirst(file, module) {
		return "." + module
	}
	return module
}

// inOwnModule gives what a name in a module of the project stands for, as in
// compat.AES.new. It starts with the mark of the module.
func (s *boundSource) inOwnModule(marked string) []string {
	files, _ := s.ownNames()
	for range 4 { // A module in a module.
		mark, rest, long := strings.Cut(strings.TrimPrefix(marked, ownModule), ".")
		at, err := strconv.Atoi(mark)
		if files == nil || !long || err != nil || at >= len(files.marks) {
			return nil
		}
		name, more, dotted := strings.Cut(rest, ".")
		steps := 1
		found, _, _ := files.meansIn(files.marks[at], name, s.library, &steps)
		libraries := slices.Clone(found)
		if dotted {
			for i := range libraries {
				libraries[i] += "." + more
			}
		}
		if len(libraries) != 1 || !strings.HasPrefix(libraries[0], ownModule) {
			return slices.DeleteFunc(libraries, func(one string) bool { return strings.HasPrefix(one, ownModule) })
		}
		marked = libraries[0]
	}
	return nil
}
