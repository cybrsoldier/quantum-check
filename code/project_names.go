// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"
)

// This part finds out which function of the project a name such as
// self.signer.sign stands for. When more than one is possible, it is none.

// A projectThing is what a name stands for. Without any of these it is unknown.
type projectThing struct {
	module    *projectFile // In Go, any file of the package.
	functions []*projectFunction
	class     *projectClass
	object    bool   // An object of the class, and not the class.
	path      string // In C#, a namespace.
}

func (t projectThing) unknown() bool {
	return t.module == nil && t.functions == nil && t.class == nil && t.path == ""
}

// projectNames opens the files of the project when a name leads to them.
type projectNames struct {
	vendors map[string]bool         // See elsewhereNamed.
	spread  map[string][]classPlace // See classesNamed.
	index   *projectIndex
	load    func(at int) *projectFile // Nil when the file cannot be read.
	steps   int                       // Names looked up for the call that is resolved now.
	shape   bool                      // An interface led to the function, and it can have other defaults.
}

const (
	namesDeep  = 12  // Names that stand for names.
	namesSteps = 400 // For one call.
)

// called gives the functions that a call can mean. There can be more with the
// same name: in one class, in the classes that it is made from, and in files of
// Go for other systems. whichTake picks among them.
func (n *projectNames) called(file *projectFile, call projectCall) []*projectFunction {
	n.steps, n.shape = 0, false
	thing := n.resolve(file, call.function, call.class, call.callee, 0)
	switch {
	case file.language == "python" && len(thing.functions) != 0 && thing.functions[0].class != nil && slices.ContainsFunc(thing.functions[0].class.bases, isProtocol):
		return nil // Any class with this method can be meant.
	case thing.functions != nil:
		return thing.functions
	case thing.class != nil && !thing.object:
		return n.builders(thing.class)
	case thing.module != nil && thing.module.language == "typescript":
		if main := n.exported(thing.module, defaultName, 0); main.functions != nil {
			return main.functions // module.exports = function () {}
		} else if main.class != nil && !main.object {
			return n.builders(main.class)
		}
	}
	return nil
}

// whichTake gives those of the functions that a call can mean which take what it
// gives. The names are the keywords of its arguments.
func whichTake(functions []*projectFunction, given int, names []string) []*projectFunction {
	fitting := slices.DeleteFunc(slices.Clone(functions), func(one *projectFunction) bool { return !one.fits(given, names) })
	if len(fitting) < 2 {
		return fitting
	}
	first := fitting[0]
	for _, other := range fitting[1:] {
		switch first.file.language {
		case "go":
			if other.file.at == first.file.at {
				return nil
			}
		case "csharp": // The class itself comes first, and then those that it is made from.
			if oneClass(first.class, other.class) || !slices.EqualFunc(first.parameters, other.parameters, func(a, b projectParameter) bool { return a.typed == b.typed }) {
				return nil
			}
		default:
			return nil
		}
	}
	if first.file.language == "go" {
		return fitting
	}
	return fitting[:1]
}

// unbound says if a method is called through its class, with the object as the
// first argument: Signer.sign(signer, data).
func (n *projectNames) unbound(file *projectFile, call projectCall, function *projectFunction) bool {
	end := strings.LastIndexByte(call.callee, '.')
	if end < 0 || !function.bound || call.callee[end+1:] != function.name {
		return false
	}
	n.steps = 0
	thing := n.resolve(file, call.function, call.class, call.callee[:end], 0)
	return thing.class != nil && !thing.object
}

// nothingYet are values of a name that gets another one later.
var nothingYet = wordSet("None null undefined nil")

// lookup finds a name from inside a function. It is hidden when something that
// is not known has the same name there: ([make]) => make().
func (n *projectNames) lookup(file *projectFile, scope *projectFunction, class *projectClass, name string) (what *projectName, in *projectFunction, hidden bool) {
	for ; scope != nil; scope = scope.outer {
		if scope == file.top && class != nil && file.language == "csharp" {
			break
		}
		if what := scope.names[name]; what != nil {
			return what, scope, file.replaced(scope, name, what)
		}
		if scope != file.top && scope.declares(name) {
			return nil, scope, true
		}
	}
	if file.language == "csharp" {
		for around := class; around != nil; around = around.outer {
			if what := around.names[name]; what != nil {
				return what, nil, false
			}
		}
	}
	return nil, nil, false
}

// replaced says if a function inside gives a name another value.
func (file *projectFile) replaced(scope *projectFunction, name string, what *projectName) bool {
	if what.typed != "" || file.language == "go" && what.holds == "" {
		return false
	}
	again, known := file.again[name]
	if !known {
		again = map[*projectFunction]bool{}
		for _, one := range file.writes()[name] {
			if one.declares {
				continue
			}
			for in := one.in; in != nil && in != file.top && (one.outward || file.language != "python" && !in.declares(name)); {
				if in = in.outer; in == nil || again[in] && !one.outward {
					break // What is around that one is known.
				}
				again[in] = true
			}
		}
		if file.again == nil {
			file.again = map[string]map[*projectFunction]bool{}
		}
		file.again[name] = again
	}
	return again[scope]
}

// atTop gives what a name at the top of a file stands for.
func (n *projectNames) atTop(file *projectFile, name string, what *projectName, depth int) projectThing {
	if file.replaced(file.top, name, what) {
		return projectThing{}
	}
	return n.meaning(file, file.top, nil, what, depth)
}

// builders gives the functions that make an object of a class.
func (n *projectNames) builders(class *projectClass) []*projectFunction {
	switch class.file.language {
	case "python":
		return n.method(class, "__init__", 0).functions
	case "typescript":
		return n.method(class, "constructor", 0).functions
	case "csharp":
		var all []*projectFunction
		for _, part := range n.parts(class, "") {
			for _, function := range part.methods[class.name] {
				if function.builds {
					all = append(all, function)
				}
			}
		}
		return all
	}
	return nil
}

// resolve reads a whole name from its start.
func (n *projectNames) resolve(file *projectFile, scope *projectFunction, class *projectClass, name string, depth int) projectThing {
	if n.steps++; depth > namesDeep || n.steps > namesSteps {
		return projectThing{}
	}
	if file.language == "python" { // import shop.keys
		for end := len(name); end > 0 && strings.Contains(name, "."); end = strings.LastIndexByte(name[:end], '.') {
			for around := scope; around != nil; around = around.outer {
				if what := around.names[name[:end]]; what != nil && strings.Contains(what.path, ".") {
					thing := n.meaning(file, scope, class, what, depth)
					if end == len(name) {
						return thing
					}
					for part := range strings.SplitSeq(name[end+1:], ".") {
						plain := strings.TrimRight(part, "()")
						if thing = n.member(thing, plain, depth); plain != part {
							thing = n.result(thing, depth)
						}
					}
					return thing
				}
			}
		}
	}
	if file.language == "typescript" { // exports.make(1024)
		own := strings.TrimPrefix(name, "module.")
		if rest, inside := strings.CutPrefix(own, "exports."); inside && file.exports[rest] != "" {
			return n.exported(file, rest, depth+1)
		} else if own == "exports" && own != name {
			return n.exported(file, defaultName, depth+1)
		}
	}
	first, rest, more := strings.Cut(name, ".")
	plain := strings.TrimRight(first, "()")
	thing := n.first(file, scope, class, plain, more || plain != first, depth)
	if thing.unknown() && file.language == "csharp" && more && plain == first {
		return n.spaced(file, scope, class, name, depth) // Acme.Keys.Signer.Make
	}
	for calls := (len(first) - len(plain)) / 2; calls > 0; calls-- {
		thing = n.result(thing, depth)
	}
	for more && !thing.unknown() {
		var part string
		part, rest, more = strings.Cut(rest, ".")
		plain = strings.TrimRight(part, "()")
		thing = n.member(thing, plain, depth)
		for calls := (len(part) - len(plain)) / 2; calls > 0; calls-- {
			thing = n.result(thing, depth)
		}
	}
	return thing
}

// spaced finds a class of C# that is named with its namespace.
func (n *projectNames) spaced(file *projectFile, scope *projectFunction, class *projectClass, name string, depth int) projectThing {
	parts := strings.Split(name, ".")
	for i := 1; i < len(parts); i++ {
		plain := strings.TrimRight(parts[i], "()")
		if len(n.index.classes[plain]) == 0 {
			continue
		}
		pack := strings.Join(parts[:i], ".")
		found := n.csharpClass(plain, func(one *classPlace) bool {
			return one.outer == "" && (one.pack == pack || strings.HasSuffix(one.pack, "."+pack))
		}, nil)
		if found == nil {
			continue
		}
		thing := projectThing{class: found}
		if plain != parts[i] {
			thing = n.result(thing, depth)
		}
		for _, part := range parts[i+1:] {
			plain := strings.TrimRight(part, "()")
			if thing = n.member(thing, plain, depth); plain != part {
				thing = n.result(thing, depth)
			}
		}
		return thing
	}
	return projectThing{}
}

// first finds what the first word of a name stands for. With more, something
// of it is used, as in super.sign().
func (n *projectNames) first(file *projectFile, scope *projectFunction, class *projectClass, name string, more bool, depth int) projectThing {
	switch {
	case name == "":
		return projectThing{}
	case file.language == "python" && class != nil && (name == "self" || name == "cls"):
		return projectThing{class: class, object: name == "self"}
	case class != nil && name == "this" && file.language != "python" && file.language != "go":
		return projectThing{class: class, object: more}
	case class != nil && (name == "super" && file.language != "csharp" || name == "base" && file.language == "csharp"):
		if len(class.bases) == 0 {
			return projectThing{}
		}
		if file.language == "python" { // super().sign()
			if base := n.base(class, 0, depth); base != nil {
				return projectThing{functions: []*projectFunction{{file: file, builds: true, class: base}}}
			}
			return projectThing{}
		}
		for i := range class.bases {
			if base := n.base(class, i, depth); base != nil && !base.shape {
				return projectThing{class: base, object: more}
			}
		}
		return projectThing{}
	}
	for ; scope != nil; scope = scope.outer {
		if scope == file.top && class != nil && file.language == "csharp" {
			break
		}
		if what := scope.names[name]; what != nil {
			if file.replaced(scope, name, what) {
				return projectThing{}
			}
			return n.meaning(file, scope, class, what, depth)
		}
		if scope != file.top && scope.declares(name) {
			return projectThing{}
		}
	}
	switch file.language {
	case "csharp":
		for around := class; around != nil; around = around.outer {
			if found := n.inClass(around, name, depth); !found.unknown() {
				return found
			}
		}
		if what := n.usedAs(file, name); what != nil {
			if what.name != "*" {
				return n.meaning(file, file.top, class, what, depth)
			}
			if found := n.spaced(file, scope, class, "global."+what.typed, depth); !found.unknown() {
				return found
			}
			if of := n.typeNamed(file, class, what.typed, depth+1); of != nil { // using ShopKeys = Shop.Security.Keys;
				return projectThing{class: of}
			}
			return projectThing{path: what.typed}
		}
		if found := n.typeNamed(file, class, name, depth); found != nil {
			return projectThing{class: found}
		}
		for _, static := range n.staticsOf(file) {
			if found := n.resolve(file, nil, nil, static, depth+1); found.class != nil {
				if found = n.inClass(found.class, name, depth); !found.unknown() {
					return found
				}
			}
		}
	case "go":
		found := n.inPackage(file, name, depth)
		if what := file.top.names["."]; found.unknown() && what != nil && !what.unclear { // import . "acme.io/shop/keys"
			if from := n.imported(file, what, depth); from.module != nil && from.module != file {
				return n.inPackage(from.module, name, depth+1)
			}
		}
		return found
	case "python":
		for _, path := range slices.Backward(file.wild) {
			if at, found := n.index.pythonFile(file.name, path); found {
				if from := n.load(at); from != nil && from != file && from.offers(name) {
					if found := n.inModule(from, name, depth+1); !found.unknown() {
						return found
					}
				}
			}
		}
	}
	return projectThing{}
}

// meaning gives what the name of a scope stands for.
func (n *projectNames) meaning(file *projectFile, scope *projectFunction, class *projectClass, what *projectName, depth int) projectThing {
	if n.steps++; n.steps > namesSteps || depth > namesDeep {
		return projectThing{}
	}
	switch {
	case what.unclear:
	case what.function != nil:
		return projectThing{functions: []*projectFunction{what.function}}
	case what.class != nil:
		return projectThing{class: what.class}
	case what.path != "":
		return n.imported(file, what, depth)
	case what.typed != "":
		if of := n.typeNamed(file, class, what.typed, depth); of != nil {
			return projectThing{class: of, object: true}
		}
	case what.holds != "":
		return n.resolve(file, scope, class, what.holds, depth+1)
	}
	return projectThing{}
}

// imported gives what a name from another file stands for.
func (n *projectNames) imported(file *projectFile, what *projectName, depth int) projectThing {
	switch file.language {
	case "go":
		if folder, found := n.index.goFolder(file.name, what.path); found {
			for _, at := range n.index.folders[folder] {
				if n.index.files[at].context == "" {
					if from := n.load(at); from != nil && from.pack != "main" { // Such as a tool that go run starts.
						return projectThing{module: from}
					}
				}
			}
		}
	case "typescript":
		at, found := n.index.scriptFile(file.name, what.path)
		if !found {
			return projectThing{}
		}
		from := n.load(at)
		if from == nil {
			return projectThing{}
		}
		if what.name == "*" {
			return projectThing{module: from}
		}
		if thing := n.exported(from, what.name, depth+1); !thing.unknown() {
			return thing
		}
		if what.name == defaultName && from.exports[defaultName] == "" {
			return projectThing{module: from} // import keys from './keys', for exports.make
		}
		if whole := n.exported(from, defaultName, depth+1); whole.class != nil || whole.module != nil && whole.module != from {
			return n.member(whole, what.name, depth+1) // module.exports = { make }, and module.exports = require('./keys')
		}
	case "python":
		if at, found := n.index.pythonFile(file.name, what.path); found {
			if from := n.load(at); from != nil {
				if what.name == "*" {
					return projectThing{module: from}
				}
				if from != file {
					if thing := n.inModule(from, what.name, depth+1); !thing.unknown() {
						return thing
					}
				}
			}
		}
		if what.name == "*" {
			return projectThing{}
		}
		path := what.path + "." + what.name
		if strings.HasSuffix(what.path, ".") {
			path = what.path + what.name
		}
		if at, found := n.index.pythonFile(file.name, path); found { // from . import keys
			if from := n.load(at); from != nil {
				return projectThing{module: from}
			}
		}
	}
	return projectThing{}
}

// inModule finds a name at the top of a file of Python.
func (n *projectNames) inModule(file *projectFile, name string, depth int) projectThing {
	if n.steps++; depth > namesDeep || n.steps > namesSteps {
		return projectThing{}
	}
	if what := file.top.names[name]; what != nil {
		return n.atTop(file, name, what, depth)
	}
	return n.first(file, nil, nil, name, false, depth+1)
}

var offeredNames = regexp.MustCompile(`(?m)^__all__[^=+\r\n]{0,80}=\s*[\[(]([^\[\]()]*)[\])][ \t]*(?:#.*)?(?:\r?\n|$)`)

// offers says if from ... import * gives this name of a file of Python.
func (file *projectFile) offers(name string) bool {
	if file.offered == nil {
		file.offered = []byte{}
		if times := bytes.Count(file.text, []byte("__all__")); times != 0 {
			file.offered = []byte("+") // A list that is put together can have every name.
			if match := offeredNames.FindSubmatch(file.text); match != nil && times == 1 {
				file.offered = append([]byte(nil), match[0]...)
			}
		}
	}
	if len(file.offered) == 1 {
		return true
	}
	if len(file.offered) != 0 {
		return bytes.Contains(file.offered, []byte(`"`+name+`"`)) || bytes.Contains(file.offered, []byte("'"+name+"'"))
	}
	return !strings.HasPrefix(name, "_")
}

// exported finds what a file of JavaScript gives to others under a name.
func (n *projectNames) exported(file *projectFile, name string, depth int) projectThing {
	if n.steps++; depth > namesDeep || n.steps > namesSteps {
		return projectThing{}
	}
	if local := file.exports[name]; local != "" {
		if what := file.top.names[local]; what != nil {
			return n.atTop(file, local, what, depth)
		}
		return projectThing{}
	}
	if name == defaultName {
		return projectThing{}
	}
	for _, path := range file.wild {
		if at, found := n.index.scriptFile(file.name, path); found {
			if from := n.load(at); from != nil && from != file {
				if thing := n.exported(from, name, depth+1); !thing.unknown() {
					return thing
				}
			}
		}
	}
	return projectThing{}
}

// inPackage finds a name of a package of Go, in the file itself or in another
// one of its folder. A function can be there once for each system.
func (n *projectNames) inPackage(file *projectFile, name string, depth int) projectThing {
	in := func(file *projectFile) projectThing {
		if what := file.top.names[name]; what != nil && what.path == "" {
			return n.atTop(file, name, what, depth)
		}
		for _, class := range file.classes {
			if class.name == name && class.to != 0 {
				return projectThing{class: class}
			}
		}
		return projectThing{}
	}
	found := in(file)
	if !found.unknown() && found.functions == nil {
		return found
	}
	declared, kind := wordHash([]byte(declaredName+name)), wordHash([]byte(declaredType+name))
	for _, at := range n.index.folders[path.Dir(file.name)] {
		other := &n.index.files[at]
		if other.name == file.name || !other.has(declared) && !other.has(kind) || other.context == "test" && n.index.files[file.at].context != "test" {
			continue
		}
		from := n.load(at)
		if from == nil || from.pack != file.pack {
			continue
		}
		switch more := in(from); {
		case found.unknown():
			if found = more; !found.unknown() && found.functions == nil {
				return found
			}
		case more.functions != nil:
			found.functions = append(slices.Clip(found.functions), more.functions...)
		}
	}
	return found
}

// member finds a name after a dot.
func (n *projectNames) member(thing projectThing, name string, depth int) projectThing {
	if n.steps++; depth > namesDeep || n.steps > namesSteps {
		return projectThing{}
	}
	switch {
	case thing.class != nil:
		return n.inClass(thing.class, name, depth)
	case thing.path != "":
		return projectThing{class: n.csharpClass(name, func(one *classPlace) bool { return one.pack == thing.path && one.outer == "" }, nil)}
	case thing.module == nil:
	case thing.module.language == "go":
		return n.inPackage(thing.module, name, depth)
	case thing.module.language == "python":
		if found := n.inModule(thing.module, name, depth); !found.unknown() {
			return found
		}
		if strings.HasSuffix(thing.module.name, "__init__.py") { // import acme; acme.keys.make()
			if at, found := n.index.pythonFile(thing.module.name, "."+name); found {
				if from := n.load(at); from != nil {
					return projectThing{module: from}
				}
			}
		}
	default:
		if found := n.exported(thing.module, name, depth); !found.unknown() {
			return found
		}
		if whole := n.exported(thing.module, defaultName, depth); whole.class != nil {
			return n.inClass(whole.class, name, depth)
		} else if whole.module != nil && whole.module != thing.module {
			return n.member(whole, name, depth+1)
		}
	}
	return projectThing{}
}

// result gives what a call gives back.
func (n *projectNames) result(thing projectThing, depth int) projectThing {
	if n.steps++; depth > namesDeep || n.steps > namesSteps {
		return projectThing{}
	}
	if thing.class != nil && !thing.object {
		return projectThing{class: thing.class, object: true}
	}
	if thing.module != nil && thing.module.language == "typescript" {
		if thing = n.exported(thing.module, defaultName, depth); thing.class != nil && !thing.object { // new Keys(), after Keys = require('./keys')
			return projectThing{class: thing.class, object: true}
		}
	}
	if len(thing.functions) == 0 {
		return projectThing{}
	}
	function := thing.functions[0]
	if function.builds && function.class != nil {
		return projectThing{class: function.class, object: true}
	}
	for _, other := range thing.functions[1:] {
		if other.gives != function.gives && (function.class == nil || oneClass(function.class, other.class)) {
			return projectThing{}
		}
	}
	if function.gives != "" {
		if function.gives == "Self" && function.class != nil {
			return projectThing{class: function.class, object: true}
		}
		if of := n.typeNamed(function.file, function.class, function.gives, depth); of != nil {
			return projectThing{class: of, object: true}
		}
		return projectThing{}
	}
	if what := function.results[""]; what != nil && len(thing.functions) == 1 {
		return n.meaning(function.file, function, function.class, what, depth+1)
	}
	return projectThing{}
}

// typeNamed finds the class that a type stands for. For an interface with only
// one class behind it, it is that class.
func (n *projectNames) typeNamed(file *projectFile, class *projectClass, name string, depth int) *projectClass {
	found := n.plainType(file, class, name, depth)
	if found != nil && found.shape {
		if behind := n.behind(found, depth); behind != nil {
			n.shape = true
			return behind
		}
	}
	return found
}

// plainType is the same for the interface itself.
func (n *projectNames) plainType(file *projectFile, class *projectClass, name string, depth int) *projectClass {
	if n.steps++; depth > namesDeep || n.steps > namesSteps {
		return nil
	}
	if file.language != "csharp" {
		return n.resolve(file, file.top, class, name, depth+1).class
	}
	switch last := name[strings.LastIndexByte(name, '.')+1:]; {
	case len(n.index.classes[last]) == 0:
		return nil
	case last != name:
		return n.resolve(file, nil, class, name, depth+1).class
	}
	return n.visible(file, class, name)
}

// visible finds a class of C# by its own name, from inside a file.
func (n *projectNames) visible(file *projectFile, class *projectClass, name string) *projectClass {
	for around := class; around != nil; around = around.outer {
		if around.name == name {
			return around
		}
		inside := around
		if found := n.csharpClass(name, inside.around, func(one *projectClass) bool { return oneClass(one.outer, inside) }); found != nil {
			return found
		}
	}
	near, packs := n.spaces(file)
	if found := n.csharpClass(name, func(one *classPlace) bool { return one.outer == "" && near[one.pack] }, nil); found != nil {
		return found
	}
	return n.csharpClass(name, func(one *classPlace) bool { return one.outer == "" && packs[one.pack] }, nil)
}

// passesOn is a decorator that gives a function what it gets.
var passesOn = regexp.MustCompile(`\(\s*((?:\w+\s*,\s*){0,3})\*\w+\s*,\s*\*\*\w+\s*,?\s*\)`)

// argumentsChange finds a decorator that changes them first.
var argumentsChange = regexp.MustCompile(`\bk?w?args\s*(\[[^\]\n]*\]\s*)?[-+*/|]?=[^=]|\bk?w?args\.(update|setdefault|pop|popitem|clear)\(|\bdel\s+k?w?args\b`)

// wrapped says if a decorator of Python can give a function other arguments
// than those of the call, as with one that adds a session.
func (n *projectNames) wrapped(function *projectFunction) bool {
	if len(function.decorators) == 0 {
		return false
	}
	if function.isWrapped == nil {
		wrapped := slices.ContainsFunc(function.decorators, func(name string) bool {
			n.steps = 0
			thing := n.resolve(function.file, function.outer, function.class, name, 0)
			if last := name[strings.LastIndexByte(name, '.')+1:]; thing.unknown() && (function.file.language == "typescript" && !callingDecorators[last] || plainDecorators[last]) {
				return false
			}
			if len(thing.functions) != 1 || function.file.language == "typescript" {
				return true
			}
			by := thing.functions[0]
			text := by.file.text[by.body:max(by.body, min(by.to, len(by.file.text)))]
			// def inner(*args, **kwargs): return function(*args, **kwargs)
			gives := passesOn.FindAllSubmatch(text, -1)
			return argumentsChange.Match(text) || len(gives) < 2 || bytes.Count(text, []byte("**")) != len(gives) ||
				slices.ContainsFunc(gives, func(one [][]byte) bool {
					return !slices.EqualFunc(bytes.Fields(one[1]), bytes.Fields(gives[0][1]), bytes.Equal)
				}) // function(self, *args, **kwargs)
		})
		function.isWrapped = &wrapped
	}
	return *function.isWrapped
}

func isProtocol(base string) bool { return base == "Protocol" || strings.HasSuffix(base, ".Protocol") }

// usedAs gives what a file, or a setting for all of them, says about a name:
// using Keys = Shop.Security.Keys;
func (n *projectNames) usedAs(file *projectFile, name string) *projectName {
	if what := file.top.names[name]; what != nil {
		return what
	}
	if file.language != "csharp" {
		return nil
	}
	var found *usedName
	for i, one := range n.index.others[name] {
		if n.index.holds(one, file.name) && (found == nil || len(one.folder) > len(found.folder)) {
			found = &n.index.others[name][i]
		}
	}
	if found == nil {
		return nil
	}
	return &projectName{typed: found.of, name: "*"}
}

// spaces gives the namespaces of a file of C#, and all whose classes it can
// name.
func (n *projectNames) spaces(file *projectFile) (near, packs map[string]bool) {
	if file.spacesSeen != nil {
		return file.spacesSeen[0], file.spacesSeen[1]
	}
	near, packs = map[string]bool{}, map[string]bool{"": true}
	for _, one := range file.classes {
		near[one.pack] = true
		for pack := one.pack; pack != ""; pack = pack[:max(0, strings.LastIndexByte(pack, '.'))] {
			packs[pack] = true
		}
	}
	above := slices.Sorted(maps.Keys(packs))
	for _, list := range [][]string{file.usings, n.index.usings} {
		for _, pack := range list {
			for _, one := range above {
				packs[strings.TrimPrefix(one+"."+pack, ".")] = true // In namespace Shop.Web, using Security; can be Shop.Security.
			}
		}
	}
	file.spacesSeen = &[2]map[string]bool{near, packs}
	return near, packs
}

// staticsOf are the classes whose functions a file of C# can call by their name.
func (n *projectNames) staticsOf(file *projectFile) []string {
	statics := file.statics
	for _, one := range n.index.statics {
		if n.index.holds(one, file.name) {
			statics = append(statics[:len(statics):len(statics)], one.of)
		}
	}
	return statics
}

// canName says if a file of C# can mean a class of the project with a name.
func (n *projectNames) canName(file *projectFile, name string) bool {
	if len(n.index.classes[name]) == 0 {
		return false
	}
	_, packs := n.spaces(file)
	return slices.ContainsFunc(n.classesNamed(name), func(one classPlace) bool { return one.unread || one.outer != "" || packs[one.pack] })
}

func oneClass(a, b *projectClass) bool {
	for ; a != nil && b != nil; a, b = a.outer, b.outer {
		if a.name != b.name || a.pack != b.pack {
			return false
		}
	}
	return a == nil && b == nil
}

// sameProjectClass says if two classes are one. In C# it can be in more files.
func sameProjectClass(a, b *projectClass) bool {
	if a.file.language == "csharp" {
		return oneClass(a, b)
	}
	if a.file.language == "go" { // Its methods can be in more files of the package.
		return a.name == b.name && a.file.pack == b.file.pack && path.Dir(a.file.name) == path.Dir(b.file.name)
	}
	return a.file.at == b.file.at && a.from == b.from && a.name == b.name
}

// csharpClass finds the one class with this name that fits.
func (n *projectNames) csharpClass(name string, may func(*classPlace) bool, fits func(*projectClass) bool) (found *projectClass) {
	list := n.classesNamed(name)
	for i := range list {
		if list[i].unread || i > 0 && list[i-1].at == list[i].at && !list[i-1].unread && may(&list[i-1]) || !may(&list[i]) {
			continue // The classes of a file are looked at together.
		}
		file := n.load(list[i].at)
		if file == nil {
			continue
		}
		for _, one := range file.classes {
			if one.name != name || !may(placeOf(one)) || fits != nil && !fits(one) {
				continue
			}
			if found != nil && !oneClass(found, one) {
				return nil
			}
			if found == nil {
				found = one
			}
		}
	}
	return found
}

// A classPlace says where a class of C# is, without its file.
type classPlace struct {
	at          int
	pack, outer string
	unread      bool // The file cannot be read.
}

func placeOf(class *projectClass) *classPlace {
	place := &classPlace{at: class.file.at, pack: class.pack}
	if class.outer != nil {
		place.outer = class.outer.name
	}
	return place
}

// around says if a class can be one that is inside this one.
func (class *projectClass) around(one *classPlace) bool {
	return one.outer == class.name && one.pack == class.pack
}

// classesNamed gives the places of the classes of C# with a name. Many projects
// have the same one in each of their parts.
func (n *projectNames) classesNamed(name string) []classPlace {
	list, known := n.spread[name]
	if known {
		return list
	}
	for _, at := range n.index.classes[name] {
		file := n.load(at)
		if file == nil {
			list = append(list, classPlace{at: at, unread: true})
			continue
		}
		for _, one := range file.classes {
			if one.name == name {
				place := placeOf(one)
				place.pack, place.outer = strings.Clone(place.pack), strings.Clone(place.outer)
				list = append(list, *place)
			}
		}
	}
	if n.spread == nil {
		n.spread = map[string][]classPlace{}
	}
	n.spread[name] = list
	return list
}

// behind gives the one class of the project that has this interface, itself or
// through another interface that is made from it.
func (n *projectNames) behind(shape *projectClass, depth int) (found *projectClass) {
	shapes := []*projectClass{shape}
	for i := 0; i < len(shapes); i++ {
		for _, at := range n.index.bases[shapes[i].name] {
			if n.index.files[at].context == "test" {
				continue // A stand-in for tests.
			}
			file := n.load(at)
			if file == nil {
				continue
			}
			for _, one := range file.classes {
				which := slices.IndexFunc(one.bases, func(base string) bool { return base[strings.LastIndexByte(base, '.')+1:] == shapes[i].name })
				if which < 0 {
					continue
				}
				switch base := n.base(one, which, depth+1); {
				case base == nil:
					return nil // It can be this one.
				case !sameProjectClass(base, shapes[i]):
				case one.shape:
					if len(shapes) == namesDeep {
						return nil
					}
					if !slices.ContainsFunc(shapes, func(known *projectClass) bool { return sameProjectClass(known, one) }) {
						shapes = append(shapes, one)
					}
				case found != nil && !sameProjectClass(found, one):
					return nil
				default:
					found = one
				}
			}
		}
	}
	return found
}

// base gives a class or an interface that this one is made from.
func (n *projectNames) base(class *projectClass, which, depth int) *projectClass {
	if which >= len(class.bases) {
		return nil
	}
	name := class.bases[which]
	if class.file.language == "csharp" {
		return n.plainType(class.file, class.outer, name, depth+1)
	}
	found := n.resolve(class.file, class.function, class.outer, name, depth+1)
	if found.object {
		return nil
	}
	return found.class
}

// parts gives the pieces of a class: those of a partial class in C#, and in Go
// the files that have a method with this name.
func (n *projectNames) parts(class *projectClass, name string) []*projectClass {
	list := []*projectClass{class}
	switch class.file.language {
	case "csharp":
		own, last := placeOf(class), -1
		for _, place := range n.classesNamed(class.name) {
			if place.at == class.file.at || place.at == last || place.unread || place.pack != own.pack || place.outer != own.outer {
				continue
			}
			last = place.at
			if file := n.load(place.at); file != nil {
				for _, one := range file.classes {
					if one.name == class.name && oneClass(one, class) {
						list = append(list, one)
					}
				}
			}
		}
	case "go":
		word := wordHash([]byte(name))
		kind := wordHash([]byte(declaredType + class.name))
		for _, at := range n.index.folders[path.Dir(class.file.name)] {
			other := &n.index.files[at]
			if at == class.file.at || !other.has(word) && !other.has(kind) || other.context == "test" {
				continue
			}
			if file := n.load(at); file != nil && file.pack == class.file.pack {
				for _, one := range file.classes {
					if one.name == class.name {
						list = append(list, one)
					}
				}
			}
		}
	}
	return list
}

// method finds the functions of a class with this name, its own or those of a
// class that it is made from.
func (n *projectNames) method(class *projectClass, name string, depth int) projectThing {
	if n.steps++; depth > namesDeep || n.steps > namesSteps {
		return projectThing{}
	}
	switch class.file.language {
	case "python":
		for _, one := range n.order(class, depth) {
			if one.class == nil {
				return projectThing{} // It can come from a library.
			}
			if own := one.class.methods[name]; own != nil {
				return projectThing{functions: own}
			}
			if one.class.names[name] != nil {
				return projectThing{}
			}
		}
		return projectThing{}
	case "go":
		return n.goMethod(class, name, depth)
	}
	var found []*projectFunction
	for i := 0; i < len(class.bases) && class.shape && len(class.methods[name]) == 0; i++ { // interface IWeak : IMaker { RSA Weak() => Make(1024); }
		if base := n.base(class, i, depth); base != nil && base.shape && !sameProjectClass(base, class) {
			if behind := n.behind(base, depth+1); behind != nil {
				if of := n.method(behind, name, depth+1); !of.unknown() {
					n.shape = true
					return of
				}
			}
			if of := n.method(base, name, depth+1); !of.unknown() {
				return of
			}
		}
	}
	for level := 0; class != nil && level < namesDeep; level++ {
		var next *projectClass
		for _, part := range n.parts(class, name) {
			found = append(found, part.methods[name]...)
			for i := 0; i < len(part.bases) && next == nil; i++ {
				if base := n.base(part, i, depth); base != nil && !base.shape && !sameProjectClass(base, class) {
					next = base
				}
			}
		}
		if found != nil && class.file.language != "csharp" {
			break
		}
		class = next
	}
	if found == nil {
		return projectThing{}
	}
	return projectThing{functions: found}
}

// goMethod finds a method of a type of Go, or of the nearest one inside it.
func (n *projectNames) goMethod(class *projectClass, name string, depth int) projectThing {
	unknown := namesDeep // How deep a type of a library is.
	for level, list := 0, []*projectClass{class}; level < namesDeep && len(list) != 0; level++ {
		var next []*projectClass
		var found []*projectFunction
		types := 0
		for _, one := range list {
			parts, own := n.parts(one, name), len(found)
			for _, part := range parts {
				found = append(found, part.methods[name]...)
			}
			if len(found) != own {
				types++
				continue
			}
			for _, part := range parts {
				for i := range part.bases {
					if base := n.base(part, i, depth); base == nil || base.shape {
						unknown = min(unknown, level+1)
					} else if len(next) < namesDeep {
						next = append(next, base)
					}
				}
			}
		}
		if types != 0 {
			if types > 1 || unknown < level {
				break
			}
			return projectThing{functions: found}
		}
		list = next
	}
	return projectThing{}
}

// A projectOrder is one class that Python looks through. Without a class it is
// one of a library.
type projectOrder struct {
	class *projectClass
	name  string
}

var plainBases = wordSet("object ABC Generic Protocol Exception")

// order gives the classes that Python looks through for a method.
func (n *projectNames) order(class *projectClass, depth int) (list []projectOrder) {
	var walk func(one *projectClass, depth int)
	walk = func(one *projectClass, depth int) {
		if n.steps++; depth > namesDeep || n.steps > namesSteps {
			list = append(list, projectOrder{})
			return
		}
		list = append(list, projectOrder{class: one})
		for i, name := range one.bases {
			if base := n.base(one, i, depth+1); base != nil {
				walk(base, depth+1)
			} else if name = name[strings.LastIndexByte(name, '.')+1:]; !plainBases[name] {
				list = append(list, projectOrder{name: name})
			}
		}
	}
	walk(class, depth)
	// A class that more than one is made from comes after all of them.
	for i := 0; i < len(list); i++ {
		if one := list[i]; slices.ContainsFunc(list[i+1:], func(later projectOrder) bool {
			return one.class == nil && later.class == nil && one.name == later.name || one.class != nil && later.class != nil && sameProjectClass(one.class, later.class)
		}) {
			list = slices.Delete(list, i, i+1)
			i--
		}
	}
	return list
}

// inClass finds a method, a field or a class in a class.
func (n *projectNames) inClass(class *projectClass, name string, depth int) projectThing {
	if found := n.method(class, name, depth); !found.unknown() {
		return found
	}
	if len(class.spread) != 0 && class.names[name] == nil {
		for _, other := range slices.Backward(class.spread) {
			if found := n.member(n.resolve(class.file, class.function, class.outer, other, depth+1), name, depth+1); !found.unknown() {
				return found
			}
		}
	}
	for level := 0; class != nil && level < projectBases; level++ {
		var next *projectClass
		for _, part := range n.parts(class, name) {
			if what := part.names[name]; what != nil {
				in := part.function
				if what.in != nil { // self.keys = keys
					in = what.in
				}
				return n.meaning(part.file, in, part, what, depth+1)
			}
			if next == nil {
				next = n.base(part, 0, depth)
			}
		}
		if class.file.language == "csharp" {
			outer := class
			if found := n.csharpClass(name, outer.around, func(one *projectClass) bool { return oneClass(one.outer, outer) }); found != nil {
				return projectThing{class: found}
			}
		}
		class = next
	}
	return projectThing{}
}
