// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"cmp"
	"context"
	"fmt"
	"maps"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/cybrsoldier/quantum-check/engine"
)

// This part follows the calls of functions of the project itself. In
//
//	def make_key(bits):
//	    return rsa.generate_private_key(65537, bits)
//
// the size is in another place, such as make_key(1024) in another file. The
// finding stays one, at the call of the library, and the calls of make_key are
// listed with it. When the callers give different methods or sizes, there is
// one finding for each of them, with the callers that give it.
//
// To see what a value changes, the file of the function is read once more with
// the value in place of the parameter, by the same readers.

const (
	helperSteps  = 6        // Functions that hand a value on to the next one.
	followedPart = 8        // Of the largest file that is read, this part is still followed. Larger ones are generated or packed code.
	followedUses = 1 << 18  // Calls that are kept. With a larger --max-findings there are more.
	openFiles    = 80 << 20 // The memory for files that stay open at the same time.
	mostAgain    = 512      // Files that are opened again to see what they do with the result of one function.
)

type functionPlace struct{ file, from int }

type callerPlace struct{ file, line int }

// A callerMark says that a call is ignored, and by a comment or a file.
type callerMark struct {
	commentMark
	by string
}

// A projectHelper is a function of the project whose calls are looked for.
type projectHelper struct {
	place  functionPlace
	node   int      // See projectIndex.node.
	builds bool     // It makes an object.
	names  []string // The own ones come first, and then words such as super.
	words  []uint32 // Of its names before a bracket.
	sure   []uint32 // In JavaScript, a file that brings in this one can call it by any name. This is what it can bring in.
	inner  bool     // It is a function in another one, and only its own file can call it.
	calls  []helperCall
	reads  bool            // It holds a finding, or a method is given to it.
	loose  bool            // There can be calls that were not found, such as those of a function that is given to another one.
	asked  bool            // Its calls are looked for.
	old    bool            // They were looked for in an earlier step.
	method bool            // It is one of a type in Go, so that a call can be that of an interface.
	member bool            // A file can get it, or an object that has it, in a way that is not seen.
	extra  string          // In C#, the type of what it is called on, when it is outside its class: this string text.
	made   bool            // Its class is made from another one.
	turns  map[string]bool // Parameters that it gives itself with another value: Make(bits / 2).
	sets   []givenSet
	known  bool // Its sets were made.
	busy   bool
}

type helperCall struct {
	at      callerPlace
	values  []helperValue
	context string
	ignored callerMark
}

type helperValue struct {
	name  string
	text  string
	from  int
	line  int
	by    *projectHelper // The function that hands on what it is given.
	of    string
	known bool
	raw   bool
	then  string // What that function takes instead of nothing, and where.
	place callerPlace
}

// A givenSet is what one call gives in the end, after all steps.
type givenSet struct {
	values  []givenValue
	call    *helperCall
	at      callerPlace // Where the value is written.
	ignored callerMark
	open    bool // It stands for calls that were not found, of the function that hands on a value.
}

type callFollower struct {
	s       *scanner
	names   projectNames
	open    map[int]*projectFile
	order   openOrder
	ahead   map[int]*openingFile // Files that are read before their turn.
	turn    int                  // The file that is looked at now. It is not closed.
	seen    map[int]bool         // Files that were opened, and can be closed again.
	memory  int                  // For open files.
	picks   map[int]bool         // Files that were read, and if they pick a function of the project by its name.
	held    int
	helpers map[functionPlace]*projectHelper
	list    []*projectHelper // In the order they were found.
	uses    int
	most    int                         // How many calls are kept. More findings are allowed, more calls are.
	tried   int                         // Values that were written into functions.
	left    bool                        // Something was not followed.
	large   int                         // Files that are too large for it.
	wanted  map[uint32][]*projectHelper // The functions that are looked for now, by their words.
	opens   map[int]bool                // If a file can call one of them.
	kept    map[functionPlace]bool      // See keptResult.
	away    map[functionPlace]bool      // If a file that is not opened now has the name of a function.

	over     map[string]map[classKey][]*projectHelper // See madeOver. By language and name.
	overSeen map[seenClass]bool                       // Calls of a method of this class were seen.
	steady   map[int]bool                             // Files without Object.assign(key, ...) and the like.
	shapes   map[string][]int                         // See shaped.
	more     map[functionPlace]bool                   // Functions of Go whose object is made in other places, too.
	others   map[fieldPlace]bool                      // Fields that get a value in another place, too.

	writtenAt map[callerPlace][]*callerGroup // Where values are written that show a finding.
	callers   [][]callerPlace                // Of the findings.
	reach     projectReach
	room      int64                    // How much of other files can be read for calls on objects.
	filling   map[string][]int         // See fillers.
	changedAt map[constantKey]bool     // See changes.
	unsure    map[int]map[string]bool  // Constants of a file that get another value in another one, too.
	settled   map[listedFor]bool       // Lists whose methods all have a finding without a value.
	byFile    map[int][]*projectHelper // By the first file of the folder in Go, see projectReach.
}

type fieldPlace struct {
	class functionPlace
	field string
}

// load opens a file that another one uses. It is nil when there is no room or
// no time for it.
func (f *callFollower) load(at int) *projectFile {
	f.order.asked(at)
	return f.visit(at)
}

// weight is about how much memory an open file takes.
func (f *indexedFile) weight() int {
	if f.language == "go" {
		return 16 * f.size // With its whole syntax.
	}
	return 6 * f.size
}

// helper keeps a function whose calls are to be found. It gives nil for one
// that has no name to look for.
func (f *callFollower) helper(function *projectFunction) *projectHelper {
	place := functionPlace{function.file.at, function.from}
	if known := f.helpers[place]; known != nil {
		return known
	}
	name := ownName(function.name)
	helper := &projectHelper{place: place, node: f.s.project.node(place.file), builds: function.builds && function.class != nil}
	var others []string // Words that stand for the class in itself, or in one that is made from it.
	switch {
	case helper.builds:
		name = function.class.name
		others = map[string][]string{"python": {"__init__", "cls", "__class__"}, "typescript": {"super", "this", "constructor"}, "csharp": {"base", "this", "new"}}[function.file.language]
	case name == "" || name == defaultName:
		name = moduleWord(function.file.name)
	}
	if name == "" {
		return nil
	}
	helper.names = f.namesOf(name, function.file)
	many := len(helper.names) == otherNames
	if function.file.language == "typescript" {
		f.s.project.knownAs(function.file.at, func(word uint32) { helper.sure = append(helper.sure, word) })
		main := function.file.exports[defaultName]
		what := function.file.top.names[main]
		if main != "" && (name == main || what != nil && what.holds == name || name == moduleWord(function.file.name)) { // Others can give it any name.
			others := f.namesOf(moduleWord(function.file.name), function.file)
			if many = many || len(others) == otherNames; many {
				others = nil
			}
			for _, other := range append(others, defaultName) {
				if !slices.Contains(helper.names, other) {
					helper.names = append(helper.names, other)
				}
			}
		}
	}
	if many { // The finding without a value stays.
		helper.names = []string{name}
	}
	if around := function.outer; function.class == nil && around != nil && around != function.file.top && !strings.Contains(function.name, ".") {
		helper.inner = !function.file.givesAway(name)
	}
	for _, one := range helper.names {
		helper.words = append(helper.words, wordHash([]byte(one)))
		if helper.builds && function.file.language == "python" {
			helper.words = append(helper.words, wordHash([]byte(declaredType+one))) // super().__init__()
		}
	}
	if (function.file.language == "typescript" || function.file.language == "python") && !helper.builds {
		helper.words = append(helper.words, calledByIndex)
	}
	if function.file.language == "python" && function.class == nil {
		if file := function.file.name; path.Base(file) == "__init__.py" {
			helper.words = append(helper.words, wordHash([]byte(moduleGiven+path.Base(path.Dir(file)))))
		} else {
			helper.words = append(helper.words, wordHash([]byte(moduleGiven+moduleWord(file))))
		}
	}
	for _, one := range others {
		helper.names = append(helper.names, one)
		helper.words = append(helper.words, wordHash([]byte(calledWord+one)))
	}
	helper.loose = f.more[place] || many
	if function.extends && len(function.parameters) != 0 {
		helper.extra = function.parameters[0].typed
	}
	helper.member = !helper.inner && len(function.parameters) != 0 && function.file.language != "csharp" && (function.file.language != "go" || function.class != nil)
	if function.class != nil && !helper.builds {
		helper.method, helper.made = function.file.language == "go", function.file.language != "go" && len(function.class.bases) != 0
	}
	f.helpers[place] = helper
	f.list = append(f.list, helper)
	f.byFile[f.s.project.node(place.file)] = append(f.byFile[f.s.project.node(place.file)], helper)
	return helper
}

// namesOf gives the names that something in a file has there and in the files
// that can use it.
func (f *callFollower) namesOf(name string, file *projectFile) []string {
	if file.language == "csharp" {
		return f.s.project.namesOf(name, nil)
	}
	return f.s.project.namesOf(name, func(at int) bool { return f.reach.usersOf(file.at).has(f.s.project.node(at)) })
}

// givesAway says if a file uses the name of a function without a bracket after
// it, as in return make and module.exports = { make }.
func (file *projectFile) givesAway(name string) bool {
	if away, known := file.away[name]; known {
		return away
	}
	away := false
	for at := 0; !away; {
		next := bytes.Index(file.text[at:], []byte(name))
		if next < 0 {
			break
		}
		start := at + next
		at = start + len(name)
		if start > 0 && sourceWord(file.text[start-1]) || at < len(file.text) && sourceWord(file.text[at]) {
			continue
		}
		rest := bytes.TrimLeft(file.text[at:min(len(file.text), at+longestName)], " \t\r\n")
		away = len(rest) == 0 || rest[0] != '(' && (rest[0] != '=' || bytes.HasPrefix(rest, []byte("==")))
	}
	if file.away == nil {
		file.away = map[string]bool{}
	}
	file.away[name] = away
	return away
}

// itselfNames are what a class has for itself, or for one that is made from it.
var itselfNames, itselfWords = wordSet("cls __class__ constructor"), map[uint32]bool{wordHash([]byte(calledWord + "cls")): true, wordHash([]byte(calledWord + "__class__")): true, wordHash([]byte(calledWord + "constructor")): true}

// callable says if a file can call one of these functions.
func (f *callFollower) callable(at int, helpers map[uint32][]*projectHelper) (found bool) {
	info := &f.s.project.files[at]
	try := func(word uint32, list []*projectHelper) bool {
		if len(list) != 0 {
			f.within(at, list, true, func(helper *projectHelper) bool { return slices.Contains(helper.words, word) }, func(helper *projectHelper) bool {
				if itselfWords[word] && helper.builds && info.language != "csharp" && !f.reach.isOver(at, helper.place.file) {
					return true
				}
				found = true
				return false
			})
		}
		return found
	}
	if len(helpers) < len(info.words)/4 {
		for word, list := range helpers {
			if info.has(word) && try(word, list) {
				return true
			}
		}
	} else {
		for _, word := range info.words {
			if try(word, helpers[word]) {
				return true
			}
		}
	}
	return slices.ContainsFunc(info.brings, func(word uint32) bool {
		return slices.ContainsFunc(helpers[word], func(helper *projectHelper) bool {
			if !slices.Contains(helper.sure, word) {
				return false
			}
			_, brings := slices.BinarySearch(f.reach.broughtIn(at), int32(helper.place.file))
			return brings || at == helper.place.file
		})
	})
}

// possible says if a file can call one of these on an object that it got from
// elsewhere, and if that would be new.
func (f *callFollower) possible(at int, list []*projectHelper) bool {
	info := &f.s.project.files[at]
	if info.language == "csharp" || len(list) == 0 {
		return false
	}
	key := listedFor{&list[0], info.language, info.context, f.reach.group(at)}
	if f.settled[key] {
		return false
	}
	if slices.ContainsFunc(list, func(helper *projectHelper) bool { return f.waits(helper, at) }) {
		return true
	}
	f.settled[key] = true
	return false
}

// A listedFor stands for a list of functions, by where it is in memory, and the
// files that are of one kind.
type listedFor struct {
	list              **projectHelper
	language, context string
	group             int
}

// waits says if a method keeps no finding without a value yet, and gets one
// when a call in this file is not clear.
func (f *callFollower) waits(helper *projectHelper, at int) bool {
	info, its := &f.s.project.files[at], &f.s.project.files[helper.place.file]
	return helper.member && !helper.loose && its.language == info.language && productive(info.context, its.context) && f.reach.group(at) == f.reach.group(helper.place.file)
}

// objects looks for calls on objects that a file got from elsewhere. When these
// files are too many, the finding without a value stays.
func (f *callFollower) objects(files []int, names map[string]map[string][]*projectHelper) {
	if f.room == 0 {
		f.room = (f.s.options.MaxTotalBytes - f.s.readBytes) / followedPart
	}
	for _, at := range files {
		if f.s.ctx.Err() != nil {
			return
		}
		info := &f.s.project.files[at]
		var words []uint32
		for _, word := range info.words {
			if f.possible(at, f.wanted[word]) {
				words = append(words, word)
			}
		}
		if len(words) == 0 || f.room > 0 && len(words) == 1 && words[0] == calledByIndex { // What it picks from a table is no name.
			continue
		}
		var file *projectFile
		if f.room > 0 {
			f.room -= int64(info.size)
			file = f.turnOf(at)
		}
		if file == nil {
			for _, word := range words {
				f.stays(at, f.wanted[word], func(*projectHelper) bool { return true })
			}
			continue
		}
		for _, call := range file.calls {
			which := slices.Index(words, wordHash([]byte(call.callee[strings.LastIndexByte(call.callee, '.')+1:])))
			if held := f.behindName(file, call); which < 0 && held != "" {
				call.callee, which = held, slices.Index(words, wordHash([]byte(held[strings.LastIndexByte(held, '.')+1:])))
			}
			if which >= 0 && info.language == "python" && call.class != nil && strings.HasPrefix(call.callee, "self.") {
				f.besides(call.class, call.callee[len("self."):], f.wanted[words[which]])
			}
			if which < 0 || len(f.names.called(file, call)) != 0 || !f.names.open(file, call) {
				continue
			}
			f.stays(at, f.wanted[words[which]], func(*projectHelper) bool { return true })
			if words = slices.Delete(words, which, which+1); len(words) == 0 {
				break
			}
		}
		if len(words) == 0 {
			continue
		}
		file.handed(names[info.language], func(string, string, int) bool { return false }, func(use projectUse) { // pool.map(keys.make, sizes)
			end := strings.LastIndexByte(use.name, '.')
			if !use.any && end <= 0 {
				return
			}
			which := slices.Index(words, wordHash([]byte(use.name[end+1:])))
			if which < 0 {
				return
			}
			if in := file.functionAt(use.at); !use.any {
				f.names.steps = 0
				if !f.names.resolve(file, in, classAround(in), use.name, 0).unknown() || !f.names.mayBeOurs(file, in, classAround(in), use.name) {
					return
				}
			}
			f.stays(at, f.wanted[words[which]], func(*projectHelper) bool { return true })
			words = slices.Delete(words, which, which+1)
		})
	}
}

// behindName gives what a plain name that is called stands for, when that is a part of
// something: const { make: build } = context.keys.
func (f *callFollower) behindName(file *projectFile, call projectCall) string {
	if call.callee == "" || file.language == "csharp" || strings.ContainsAny(call.callee, ".()") {
		return ""
	}
	what, _, hidden := f.names.lookup(file, call.function, call.class, call.callee)
	if what == nil || hidden || what.unclear || !strings.Contains(what.holds, ".") {
		return ""
	}
	holds := strings.TrimSuffix(strings.TrimSuffix(what.holds, ".bind()"), ".bind")
	if strings.HasSuffix(holds, ")") {
		return ""
	}
	return holds
}

// stays keeps the finding without a value for methods that a file can call.
func (f *callFollower) stays(at int, helpers []*projectHelper, is func(helper *projectHelper) bool) {
	if !f.possible(at, helpers) {
		return
	}
	for _, helper := range helpers {
		if f.waits(helper, at) && is(helper) {
			helper.loose = true
		}
	}
}

// within calls each for those functions of a list that a file can use, until it
// gives false. When the list is the longer way to find them, is says for the
// functions of a file if they are on it. Without loose, those that are loose
// are left out.
func (f *callFollower) within(at int, list []*projectHelper, loose bool, is, each func(helper *projectHelper) bool) {
	info := &f.s.project.files[at]
	can := func(helper *projectHelper) bool {
		return (loose || !helper.loose) && f.s.project.files[helper.place.file].language == info.language && (!helper.inner || helper.place.file == at)
	}
	if info.language == "csharp" {
		for i, helper := range list {
			if i%4096 == 4095 && f.s.ctx.Err() != nil || can(helper) && !each(helper) {
				return
			}
		}
		return
	}
	files := f.reach.usable(at)
	shaped := info.language == "go" && slices.ContainsFunc(list, func(helper *projectHelper) bool { return helper.method && len(f.shaped(helper.names[0])) != 0 })
	if files.all || shaped || len(list) <= files.len() {
		name, through := "", false // If the file can use an interface with this method.
		for _, helper := range list {
			if shaped && helper.method && helper.names[0] != name {
				name = helper.names[0]
				through = slices.ContainsFunc(f.shaped(name), files.has)
			}
			if can(helper) && (f.reach.calls(files, helper.node, helper.words) || helper.method && through) && !each(helper) {
				return
			}
		}
		return
	}
	files.each(func(node int) bool {
		for _, helper := range f.byFile[node] {
			if !helper.old && can(helper) && is(helper) && f.reach.calls(files, node, helper.words) && !each(helper) {
				return false
			}
		}
		return true
	})
}

// scriptPlace is how a file of JavaScript is named by others: a/keys for
// a/keys.js and for a/keys/index.js.
func scriptPlace(name string) string {
	place := withoutEnding(name)
	if path.Base(place) == "index" {
		return path.Dir(place)
	}
	return place
}

// around gives the functions with a name that a line is in, the innermost
// first, and those that make the object whose method it is.
func (file *projectFile) around(line int) (list []*projectFunction) {
	if line < 1 {
		return nil // Some findings are about the whole file.
	}
	start, end := 0, len(file.text)
	if line > 1 && line-2 < len(file.breaks) {
		start = file.breaks[line-2] + 1
	}
	if line-1 < len(file.breaks) {
		end = file.breaks[line-1]
	}
	out := file.outline()
	for _, i := range out.inFunctions.touching(start, end) {
		function := out.functions[i]
		if function.name == "" {
			continue
		}
		if len(list) != 0 {
			inside := false
			for outer := list[len(list)-1].outer; outer != nil; outer = outer.outer {
				inside = inside || outer == function
			}
			if !inside {
				if list[len(list)-1].from > function.from && file.line(list[len(list)-1].from) == file.line(function.from) {
					return nil // Two functions on one line.
				}
				continue
			}
		}
		list = append(list, function)
	}
	slices.SortStableFunc(list, func(a, b *projectFunction) int { return b.from - a.from })
	for _, i := range out.inClasses.touching(start, end) {
		for _, function := range out.makers[i] {
			if !slices.Contains(list, function) {
				list = append(list, function)
			}
		}
	}
	for _, function := range list {
		if class := function.class; class != nil && class.maker != nil && !slices.Contains(list, class.maker) {
			list = append(list, class.maker)
		}
	}
	return list
}

// spans gives the first and the last line of a function, and in further pairs
// those of the methods that use what it puts into its object.
func (file *projectFile) spans(function *projectFunction) [][2]int {
	list := file.pieces(function)
	for i, part := range list {
		list[i] = [2]int{file.line(part[0]), file.line(max(part[0], part[1]-1))}
	}
	return list
}

// pieces gives where the text of a function starts and ends.
func (file *projectFile) pieces(function *projectFunction) [][2]int {
	if function.builds && function.class != nil {
		return [][2]int{{function.class.from, function.class.to}}
	}
	list := [][2]int{{function.from, function.to}}
	for _, class := range file.classes {
		if class.maker == function {
			for _, method := range sortedMethods(class) {
				list = append(list, [2]int{method.from, method.to})
			}
		}
	}
	return list
}

// near gives where the choices of a function are.
func (file *projectFile) near(function *projectFunction, inside func(line int) bool) nearFunction {
	curly := func(end int) int { return curlyIn(file.text[:min(end, len(file.text))]) }
	near := nearFunction{inside: inside, all: curlyIn(file.text)}
	for _, part := range file.pieces(function) {
		near.curly = append(near.curly, [2]int{curly(part[0]), curly(part[1])})
	}
	return near
}

// valueUses says what a function can do with a value that names no method.
type valueUses struct {
	function *projectFunction

	text    []byte
	takes   map[string]bool
	choices bool // It takes something else instead of nothing, as in method || 'sha256'.
	tables  bool // In Go, the file has one.
	known   map[string]bool
}

func (file *projectFile) usesOf(function *projectFunction) *valueUses {
	start, end := function.from, function.to
	if function.builds && function.class != nil {
		start, end = function.class.from, function.class.to
	}
	taken := slices.ContainsFunc(function.parameters, func(one projectParameter) bool { return one.taken != nil })
	uses := &valueUses{function: function, choices: taken || len(function.instead()) != 0, text: file.text[start:max(start, end)],
		known: map[string]bool{}, takes: map[string]bool{}, tables: len(file.goTables) != 0}
	for _, sign := range []string{"||", "??", " or "} {
		uses.choices = uses.choices || bytes.Contains(uses.text, []byte(sign))
	}
	return uses
}

// parts keeps the names of the parts that the function has, too.
func (u *valueUses) parts(text string) string {
	kept := leftOut
	for name := range strings.SplitSeq(strings.TrimPrefix(text, leftOut), ",") {
		if name != "" && bytes.Contains(u.text, []byte(name)) {
			kept += name + ","
		}
	}
	return kept
}

// choice says if the function takes something else when it gets nothing for a
// name: method || 'sha256'.
func (u *valueUses) choice(name string) bool {
	if !u.choices {
		return false
	}
	found, known := u.takes[name]
	if known {
		return found
	}
	for other := range u.function.instead() {
		found = found || other == name || strings.HasPrefix(other, name+".")
	}
	for _, one := range u.function.parameters {
		found = found || one.name == name && one.taken != nil
	}
	for at := 0; !found; {
		next := bytes.Index(u.text[at:], []byte(name))
		if next < 0 {
			break
		}
		start := at + next
		at = start + len(name)
		if start > 0 && sourceWord(u.text[start-1]) {
			continue
		}
		rest := u.text[at:min(len(u.text), at+longestName)]
		rest = bytes.TrimLeft(bytes.TrimLeftFunc(rest, func(c rune) bool {
			return c == '.' || c == '?' && !bytes.HasPrefix(rest, []byte("??")) || c < 0x80 && sourceWord(byte(c))
		}), " \t\r\n")
		found = bytes.HasPrefix(rest, []byte("||")) || bytes.HasPrefix(rest, []byte("??")) || bytes.HasPrefix(rest, []byte("or "))
	}
	u.takes[name] = found
	return found
}

// keys says if a name can be the key of a table: CURVES[name].
func (u *valueUses) keys(name string) bool {
	found, known := u.known[name]
	if !known {
		found = u.tables || slices.ContainsFunc([]string{"[" + name + "]", "." + name + "]", ".get(" + name, "." + name + ")"}, func(text string) bool {
			return bytes.Contains(u.text, []byte(text))
		})
		u.known[name] = found
	}
	return found
}

// productive says if a file with calls counts for a function in another one.
// Calls in tests say nothing about the product.
func productive(caller, helper string) bool { return caller == "" || caller == helper }

// followCalls adds what the calls of functions of the project show.
func (s *scanner) followCalls() {
	if s.unindexed {
		s.callsFailed()
		return
	}
	if len(s.project.files) == 0 || s.ctx.Err() != nil {
		return
	}
	if s.work != nil { // This work is measured apart from the scan of the files.
		var own sourceScanWork
		scan := s.ctx
		s.ctx = context.WithValue(scan, sourceScanWorkKey{}, &own)
		defer func() { s.ctx, s.work.followed = scan, own.total() }()
	}
	f := &callFollower{s: s, open: map[int]*projectFile{}, order: openOrder{times: map[int]int{}}, ahead: map[int]*openingFile{}, turn: -1, seen: map[int]bool{}, memory: cmp.Or(s.options.openBytes, openFiles), picks: map[int]bool{}, helpers: map[functionPlace]*projectHelper{}, byFile: map[int][]*projectHelper{}, others: map[fieldPlace]bool{}, more: map[functionPlace]bool{}, shapes: map[string][]int{}, steady: map[int]bool{}, unsure: map[int]map[string]bool{}, filling: map[string][]int{}, changedAt: map[constantKey]bool{}, writtenAt: map[callerPlace][]*callerGroup{},
		most: max(followedUses, followedCalls*s.options.MaxFindings)}
	if !panicsEndScan {
		defer func() { // What was found without the calls is still there.
			if recover() == nil {
				return
			}
			for _, list := range [][]engine.Observation{s.run.Observations, s.inventory, s.names} {
				for i := range list {
					list[i].MoreCallers = max(0, list[i].MoreCallers)
				}
			}
			s.callsFailed()
		}()
	}
	defer f.stopAhead()
	f.names = projectNames{index: s.project, load: f.load}
	f.reach = projectReach{index: s.project, more: func() bool { return s.ctx.Err() == nil }}
	f.start()
	for step := 0; step < helperSteps && f.findCalls(); step++ {
	}
	f.read()
	if f.large != 0 {
		s.run.Limitations = append(s.run.Limitations, fmt.Sprintf("In %d large files the calls of functions of the project were not followed. They are over an eighth of --max-file-bytes.", f.large))
	}
	if f.left && len(f.list) != 0 {
		s.run.CallsLeft = true
		s.run.Limitations = append(s.run.Limitations, "Some calls of functions of the project were not followed, because there was no room or no time for them. --max-total-bytes, --timeout and --max-findings set how much there is.")
	}
}

// callsFailed says that no calls were followed.
func (s *scanner) callsFailed() {
	s.run.CallsLeft = true
	s.run.Limitations = append(s.run.Limitations, engine.CallsFailed)
}

// panicsEndScan is for the tests, where an error must be seen.
var panicsEndScan = false

// start finds the functions that hold a finding, and those that a line with
// the name of a method calls.
func (f *callFollower) start() {
	var constants []int
	defer func() { f.unsureConstants(constants) }()
	for at := range f.s.project.files {
		info := &f.s.project.files[at]
		if info.context == "vendored" {
			continue
		}
		lines := map[int]bool{}
		for i := info.found[0][0]; i < info.found[0][1]; i++ {
			lines[f.s.run.Observations[i].Line] = true
		}
		for i := info.found[2][0]; i < info.found[2][1]; i++ {
			lines[f.s.inventory[i].Line] = true
		}
		for _, line := range info.settings {
			lines[line] = true
		}
		named := map[int]bool{}
		for i := info.found[1][0]; i < info.found[1][1]; i++ {
			named[f.s.names[i].Line] = true
		}
		if len(lines)+len(named) == 0 {
			continue
		}
		file := f.turnOf(at)
		if file == nil {
			continue
		}
		if !info.plain && len(lines) != 0 {
			constants = append(constants, at)
		}
		for i, line := range sortedLines(lines) {
			if i%256 == 0 && f.s.ctx.Err() != nil {
				f.left = true
				return
			}
			for _, function := range file.around(line) {
				if helper := f.helper(function); helper != nil {
					helper.reads = true
				}
			}
		}
		if len(named) == 0 {
			continue
		}
		for i, call := range file.calls {
			line := file.line(call.start)
			near := false
			for below := 0; below < 8 && !near; below++ { // The value can be some lines below the name.
				near = named[line+below]
			}
			if !near || call.callee == "" {
				continue
			}
			for _, function := range f.names.called(file, call) {
				if arguments, whole := file.arguments(f.s.ctx, i); function.file != file || slices.ContainsFunc(file.givenTo(f.s.ctx, i, function, arguments, whole), func(value givenValue) bool { return named[value.line] }) {
					if helper := f.helper(function); helper != nil && f.s.project.files[function.file.at].context != "vendored" {
						helper.reads = true
					}
				}
			}
		}
	}
}

func sortedLines(lines map[int]bool) []int {
	list := make([]int, 0, len(lines))
	for line := range lines {
		list = append(list, line)
	}
	slices.Sort(list)
	return list
}

// findCalls looks for the calls of the functions that are new. It says if there
// were any.
func (f *callFollower) findCalls() bool {
	wanted, names := map[uint32][]*projectHelper{}, map[string]map[string][]*projectHelper{}
	fresh := map[*projectHelper]bool{}
	for _, helper := range f.list {
		if helper.asked {
			helper.old = true
			continue
		}
		helper.asked, fresh[helper] = true, true
		language := f.s.project.files[helper.place.file].language
		if names[language] == nil {
			names[language] = map[string][]*projectHelper{}
		}
		for _, word := range helper.words {
			wanted[word] = append(wanted[word], helper)
		}
		for _, word := range helper.sure {
			wanted[word] = append(wanted[word], helper)
		}
		for _, name := range helper.names {
			names[language][name] = append(names[language][name], helper)
		}
	}
	if len(fresh) == 0 {
		return false
	}
	f.wanted, f.opens, f.away = wanted, map[int]bool{}, map[functionPlace]bool{}
	f.settled = map[listedFor]bool{}
	f.over, f.overSeen = map[string]map[classKey][]*projectHelper{}, map[seenClass]bool{}
	below := map[int]bool{} // Files with a class that is made from another one.
	for helper := range fresh {
		if helper.builds {
			for _, at := range f.s.project.bases[helper.names[0]] {
				below[at] = true
			}
		}
	}
	var others []int
	read := func(at int) {
		info := &f.s.project.files[at]
		file := f.turnOf(at)
		if file == nil { // Its calls are not known.
			for _, word := range info.words {
				if list := wanted[word]; len(list) != 0 {
					f.unclear(at, list, func(helper *projectHelper) bool { return slices.Contains(helper.words, word) })
				}
			}
		} else {
			done := map[string]bool{} // The same name can be there many times.
			missed := func(name string) {
				if !done[name] {
					done[name] = true
					itself := itselfNames[name] && info.language != "csharp"
					f.unclear(at, names[info.language][name], func(helper *projectHelper) bool {
						return slices.Contains(helper.names, name) && (!itself || !helper.builds || f.reach.isOver(at, helper.place.file))
					})
				}
			}
			f.callsIn(file, names[info.language], fresh, missed)
			if _, known := f.picks[at]; !known {
				f.picks[at] = false
			}
			file.handed(names[info.language], func(name, other string, at int) bool { return f.follows(file, name, other, at) },
				func(use projectUse) { f.handedOver(file, use, missed) })
		}
	}
	var turns []int
	for at := range f.s.project.files {
		info := &f.s.project.files[at]
		if info.context == "vendored" || names[info.language] == nil || onlyDeclares(info.name) {
			continue
		}
		if !below[at] && !f.opened(at) {
			others = append(others, at)
			continue
		}
		if picks, known := f.picks[at]; known && !picks && !below[at] && f.onlyPicks(info) {
			continue
		}
		turns = append(turns, at)
	}
	for i, at := range turns {
		if f.s.ctx.Err() != nil || f.uses >= f.most {
			f.left = true
			return false
		}
		f.readAhead(turns[i:])
		read(at)
	}
	f.objects(others, names)
	return true
}

// onlyDeclares says if a file has types and no calls: keys.d.ts.
func onlyDeclares(name string) bool {
	return strings.HasSuffix(name, ".d.ts") || strings.HasSuffix(name, ".d.mts") || strings.HasSuffix(name, ".d.cts")
}

func (f *callFollower) callsIn(file *projectFile, names map[string][]*projectHelper, fresh map[*projectHelper]bool, missedName func(name string)) {
	info := &f.s.project.files[file.at]
	var marks map[int]commentMark
	marked := false
	for i, call := range file.calls {
		if call.callee == "" || f.uses >= f.most {
			continue
		}
		if i%256 == 0 && f.s.ctx.Err() != nil {
			return
		}
		last := call.callee[strings.LastIndexByte(call.callee, '.')+1:]
		if call.callee == "type()" && file.language == "python" { // type(self)(1024)
			missedName("cls")
			continue
		}
		if names[last] == nil && !f.renames(file, call) {
			continue
		}
		missed := func() { missedName(last) }
		if last == "new" && file.language == "csharp" { // Of an object whose type is not said here: Use(new(1024)).
			f.anyNew(file, i, call, names[last])
			continue
		} else if last == "constructor" || last == "__class__" { // new this.constructor(1024)
			missed()
			continue
		}
		functions := f.names.called(file, call)
		if held := f.behindName(file, call); len(functions) == 0 && names[last] == nil && held != "" { // build := one.Make, where one is an interface.
			call.callee, last = held, held[strings.LastIndexByte(held, '.')+1:]
			if names[last] == nil {
				continue
			}
			functions = f.names.called(file, call)
		}
		shape := f.names.shape
		f.madeAgain(file, call, functions, names[last])
		if len(functions) == 0 && file.language == "csharp" {
			open := false
			if functions, open = f.extension(file, call, names[last]); open {
				missed()
				continue
			}
		}
		if len(functions) == 0 {
			if names[last] != nil && f.names.open(file, call) {
				missed()
			} else if module := file.wholeModule(call.callee); module != nil && file.language == "typescript" { // require('$lib/keys')(1024)
				var brings []uint32
				addScriptPlace(&brings, path.Dir(file.name), module.path)
				its := slices.DeleteFunc(slices.Clone(names[defaultName]), func(helper *projectHelper) bool {
					return !slices.ContainsFunc(helper.sure, func(word uint32) bool { return slices.Contains(brings, word) })
				})
				f.unclear(file.at, its, func(helper *projectHelper) bool { return slices.Contains(its, helper) })
			} else if names[last] == nil { // let build = make, and a function gives it another value.
				if what, _, hidden := f.names.lookup(file, call.function, call.class, call.callee); hidden && what != nil {
					missedName(what.holds[strings.LastIndexByte(what.holds, '.')+1:])
				}
			}
			continue
		}
		helperOf := func(function *projectFunction) *projectHelper {
			helper := f.helpers[functionPlace{function.file.at, function.from}]
			if helper == nil || !fresh[helper] || !productive(info.context, f.s.project.files[helper.place.file].context) {
				return nil
			}
			return helper
		}
		if !slices.ContainsFunc(functions, func(one *projectFunction) bool { return helperOf(one) != nil }) {
			continue
		}
		arguments, whole := file.arguments(f.s.ctx, i)
		if f.names.unbound(file, call, functions[0]) {
			if len(arguments) == 0 {
				missed()
				continue
			}
			arguments = arguments[1:]
		}
		if whole {
			given := make([]string, len(arguments))
			for i, one := range arguments {
				given[i] = one.name
			}
			functions = whichTake(functions, len(arguments), given)
		} else if len(functions) > 1 && file.language != "go" {
			functions = nil
		}
		if len(functions) == 0 {
			missed()
			continue
		}
		if !marked {
			marks, marked = commentMarks(f.s.ctx, file.content, sourceLanguage(file.name)), true
		}
		for _, function := range functions {
			helper := helperOf(function)
			if helper == nil {
				continue
			}
			one := helperCall{at: callerPlace{file.at, file.line(call.start)}, context: info.context}
			one.ignored = f.mark(marks, file.name, one.at.line)
			plain, other := false, false
			wrapped := f.names.wrapped(function)
			if wrapped && productive(info.context, f.s.project.files[helper.place.file].context) {
				helper.loose = true
			}
			if f.unsureIn(file, i, arguments) {
				helper.loose = true
			}
			for _, value := range file.givenTo(f.s.ctx, i, function, arguments, whole && !shape && !wrapped) {
				kept := helperValue{name: value.name, text: value.text, from: value.from, line: value.line, of: value.of, known: value.known, raw: value.raw}
				if value.then.text != "" {
					kept.then, kept.place = value.then.text, callerPlace{file.at, file.line(value.then.at)}
				}
				if value.by != nil {
					if value.by == function {
						other = other || value.of != value.name
						continue // It calls itself.
					}
					if kept.by = f.helper(value.by); kept.by == nil {
						continue
					}
				}
				plain = plain || value.known && !isLeftOut(value.text)
				if one.ignored.reason == "" && value.known && value.from == file.at && !isLeftOut(value.text) {
					one.ignored = f.mark(marks, file.name, value.line)
				}
				one.values = append(one.values, kept)
			}
			if call.function == function {
				for name := range changedIn(file, function, arguments) {
					if helper.turns == nil {
						helper.turns = map[string]bool{}
					}
					helper.turns[name] = true
				}
			}
			if call.function == function && !plain {
				helper.loose = helper.loose || other || len(one.values) != 0 // func Make(bits int) { Make(bits / 2) }
				continue                                                     // Nothing else comes from there.
			}
			helper.calls = append(helper.calls, one)
			f.uses += 1 + len(one.values)
		}
	}
}

// changedIn gives the parameters that a function calculates with when it calls
// itself: func Make(bits int) { Make(bits / 2) }.
func changedIn(file *projectFile, function *projectFunction, arguments []writtenArgument) map[string]bool {
	names := map[string]bool{}
	for _, one := range arguments {
		text := bytes.TrimSpace(file.text[one.start:one.end])
		if len(text) > longestName {
			continue
		}
		for _, parameter := range function.parameters {
			if name := parameter.name; name != "" && string(text) != name && slices.ContainsFunc(plainWords.FindAll(text, longestList), func(word []byte) bool { return string(word) == name }) {
				names[name] = true
			}
		}
	}
	return names
}

// turned says if one of the values that are given is one that the function
// changes for itself.
func (helper *projectHelper) turned(sets []givenSet) bool {
	return len(helper.turns) != 0 && slices.ContainsFunc(sets, func(set givenSet) bool {
		return slices.ContainsFunc(set.values, func(one givenValue) bool { return helper.turns[one.name] })
	})
}

// anyNew notes that a new object in C# can be one of these classes.
func (f *callFollower) anyNew(file *projectFile, at int, call projectCall, helpers []*projectHelper) {
	arguments, _ := file.arguments(f.s.ctx, at)
	context := f.s.project.files[file.at].context
	for _, helper := range helpers {
		if helper.loose || !productive(context, f.s.project.files[helper.place.file].context) {
			continue
		}
		f.names.steps = 0
		thing := f.names.resolve(file, call.function, call.class, helper.names[0], 0)
		if thing.class == nil || !slices.ContainsFunc(f.names.builders(thing.class), func(one *projectFunction) bool {
			return functionPlace{one.file.at, one.from} == helper.place && one.fits(len(arguments), nil)
		}) {
			continue
		}
		helper.loose = true
	}
}

// shaped gives the packages of Go that have an interface with this method.
func (f *callFollower) shaped(name string) []int {
	list, known := f.shapes[name]
	if !known {
		word := wordHash([]byte(shapeHas + name))
		for at := range f.s.project.files {
			if info := &f.s.project.files[at]; info.language == "go" && info.has(word) {
				if node := f.s.project.node(at); !slices.Contains(list, node) {
					list = append(list, node)
				}
			}
		}
		f.shapes[name] = list
	}
	return list
}

// madeAgain notes that a call of a method can be one of a class that is made
// from its class: self.make(1024), when class Keys(Maker) has its own make.
func (f *callFollower) madeAgain(file *projectFile, call projectCall, functions []*projectFunction, helpers []*projectHelper) {
	first, _, _ := strings.Cut(call.callee, ".")
	if file.language == "go" || len(helpers) == 0 || first == "super()" || first == "super" || first == "base" {
		return
	}
	last := call.callee[strings.LastIndexByte(call.callee, '.')+1:]
	if file.language == "python" && call.class != nil && (first == "self" || first == "cls") {
		f.besides(call.class, last, helpers)
	}
	over := f.madeOver(file.language, last, helpers)
	if len(over) == 0 {
		return
	}
	var classes []*projectClass
	for _, one := range functions {
		if one.class != nil && !one.builds {
			classes = append(classes, one.class)
		}
	}
	if end := strings.LastIndexByte(call.callee, '.'); len(functions) == 0 && (end < 0 && file.language == "csharp" || end > 0 && call.callee[:end] == ownObject[file.language]) {
		classes = append(classes, call.class)
		for i := 0; i < len(classes) && classes[i] != nil && classes[i].shape && len(classes) < projectBases; i++ { // What is behind an interface above it.
			for at := range classes[i].bases {
				if base := f.names.base(classes[i], at, 0); base != nil && !slices.Contains(classes, base) {
					classes = append(classes, base)
				}
			}
		}
	} else if len(functions) == 0 && end > 0 { // abstract make(bits: number): Key, which has no body
		f.names.steps = 0
		if thing := f.names.resolve(file, call.function, call.class, call.callee[:end], 0); thing.object {
			classes = append(classes, thing.class)
		}
	}
	context := f.s.project.files[file.at].context
	for _, class := range classes {
		if class == nil || class.file.language != file.language {
			continue
		}
		for _, key := range []classKey{keyOfClass(class), {at: -1, name: class.name}} {
			seen := seenClass{last, key, context}
			if f.overSeen[seen] {
				continue
			}
			whole := true
			for _, helper := range over[key] {
				switch {
				case slices.ContainsFunc(functions, func(one *projectFunction) bool { return functionPlace{one.file.at, one.from} == helper.place }):
					whole = false // It is the one that is called.
				case productive(context, f.s.project.files[helper.place.file].context):
					helper.loose = true
				}
			}
			f.overSeen[seen] = whole
		}
	}
}

// A classKey stands for a class while its file is not open. One that could not
// be found has only a name, and at is -1.
type classKey struct {
	at, from   int
	name, pack string
}

type seenClass struct {
	method  string
	class   classKey
	context string
}

func keyOfClass(class *projectClass) classKey {
	if class.file.language == "csharp" { // It can be in more files.
		key := classKey{name: class.name, pack: class.pack}
		for outer := class.outer; outer != nil; outer = outer.outer {
			key.pack += "." + outer.name
		}
		return key
	}
	return classKey{at: class.file.at, from: class.from, name: class.name}
}

// besides keeps the finding without a value for a method that comes before the
// one of this class where both are parts of another one: class App(Keys, Rotate),
// where Rotate calls self.make.
func (f *callFollower) besides(class *projectClass, name string, helpers []*projectHelper) {
	key := seenClass{name, keyOfClass(class), "\x00besides"}
	if f.overSeen[key] {
		return
	}
	f.overSeen[key] = true
	for i, at := range f.s.project.bases[class.name] {
		other := f.load(at)
		if other == nil || i == mostShapes {
			return
		}
		for _, one := range other.classes {
			if len(one.bases) < 2 || !slices.ContainsFunc(one.bases, func(base string) bool { return base[strings.LastIndexByte(base, '.')+1:] == class.name }) {
				continue
			}
			f.names.steps = 0
			for _, function := range f.names.method(one, name, 0).functions {
				if helper := f.helpers[functionPlace{function.file.at, function.from}]; helper != nil && slices.Contains(helpers, helper) && function.class != nil && !sameProjectClass(function.class, class) {
					helper.loose = true
				}
			}
		}
	}
}

// madeOver gives the methods of one name by the classes that their class is
// made from, and by that class itself.
func (f *callFollower) madeOver(language, name string, helpers []*projectHelper) map[classKey][]*projectHelper {
	if known, found := f.over[language+" "+name]; found {
		return known
	}
	over := map[classKey][]*projectHelper{}
	f.over[language+" "+name] = over
	for _, helper := range helpers {
		if !helper.made {
			continue
		}
		own := f.load(helper.place.file)
		if own == nil {
			continue
		}
		which := slices.IndexFunc(own.functions, func(one *projectFunction) bool { return one.from == helper.place.from })
		if which < 0 || own.functions[which].class == nil {
			continue
		}
		list := []*projectClass{own.functions[which].class}
		add := func(key classKey) {
			if known := over[key]; len(known) == 0 || known[len(known)-1] != helper {
				over[key] = append(known, helper)
			}
		}
		for i := 0; i < len(list) && i < namesDeep; i++ {
			f.names.steps = 0
			add(keyOfClass(list[i]))
			for at, base := range list[i].bases {
				if found := f.names.base(list[i], at, 0); found != nil {
					list = append(list, found)
				} else {
					add(classKey{at: -1, name: base[strings.LastIndexByte(base, '.')+1:]})
				}
			}
		}
	}
	return over
}

// unclear notes that a file can have calls of these functions which are not
// known.
func (f *callFollower) unclear(at int, helpers []*projectHelper, is func(helper *projectHelper) bool) {
	context := f.s.project.files[at].context
	f.within(at, helpers, false, is, func(helper *projectHelper) bool {
		helper.loose = helper.loose || productive(context, f.s.project.files[helper.place.file].context)
		return true
	})
	f.stays(at, helpers, is)
}

// extension finds the methods that C# calls on an object of another class:
// password.Hash("MD5"). When it is not clear which one a call is, open is true.
func (f *callFollower) extension(file *projectFile, call projectCall, helpers []*projectHelper) (functions []*projectFunction, open bool) {
	end := strings.LastIndexByte(call.callee, '.')
	if end < 0 || !slices.ContainsFunc(helpers, func(helper *projectHelper) bool { return helper.extra != "" }) {
		return nil, false
	}
	f.names.steps = 0
	object := f.names.origin(file, call.function, call.class, call.callee[:end], false, 0)
	typed := object.name
	if object.thing.class != nil {
		typed = object.thing.class.name
	} else if object.kind != theirs {
		typed = ""
	}
	_, packs := f.names.spaces(file)
	statics := f.names.staticsOf(file)
	for _, helper := range helpers {
		if helper.extra == "" {
			continue
		}
		from := f.load(helper.place.file)
		if from == nil {
			return nil, true
		}
		for _, function := range from.functions {
			if function.from != helper.place.from || !packs[function.class.pack] && !slices.ContainsFunc(statics, func(static string) bool { // using static Shop.Extensions;
				return static == function.class.name || strings.HasSuffix(static, "."+function.class.name)
			}) {
				continue
			}
			if typed == "" || !strings.EqualFold(helper.extra[strings.LastIndexByte(helper.extra, '.')+1:], typed[strings.LastIndexByte(typed, '.')+1:]) ||
				len(functions) != 0 && !oneClass(functions[0].class, function.class) {
				return nil, true
			}
			functions = append(functions, function)
		}
	}
	return functions, false
}

// renames says if a call uses another name of a function, as after
// const { make: build } = keys.
func (f *callFollower) renames(file *projectFile, call projectCall) bool {
	if strings.HasSuffix(call.callee, "()") || call.callee == "new" && file.language == "csharp" { // get()(1024)
		return true
	}
	if strings.Contains(call.callee, ".") {
		return false
	}
	what, _, _ := f.names.lookup(file, call.function, call.class, strings.TrimRight(call.callee, "()"))
	return what != nil && (what.holds != "" || what.path != "" && (what.name != call.callee && what.name != "*" || file.language == "typescript" && what.name == "*"))
}

// handedOver notes that a function is used in a way that can call it with
// anything.
func (f *callFollower) handedOver(file *projectFile, use projectUse, missed func(name string)) {
	name := use.name
	last := name[strings.LastIndexByte(name, '.')+1:]
	if name == "sys.modules" {
		f.picks[file.at] = true
		f.inModule(file, file) // globals()["make_" + kind](1024)
		return
	}
	if use.any && use.kind == '[' {
		return
	}
	if use.any {
		missed(last)
		return
	}
	function := file.functionAt(use.at)
	f.names.steps, f.names.shape = 0, false
	if use.whole != "" && !f.names.resolve(file, function, classAround(function), use.whole, 0).unknown() {
		return // A function that belongs to this one: make.fast(1024).
	}
	thing := f.names.resolve(file, function, classAround(function), name, 0)
	if use.kind == '[' || use.kind == 'm' {
		if thing.module != nil {
			f.picks[file.at] = true
			f.inModule(file, thing.module)
		} else if thing.class != nil && use.kind == '[' {
			f.picks[file.at] = true
			f.inClass(file, thing.class, use.start)
		}
		return
	}
	list := thing.functions
	if thing.unknown() && file.language == "python" && len(name) == len(last) { // create = partialmethod(make, 1024), in a class.
		if class := file.classAt(use.at); class != nil {
			list = class.methods[name]
		}
	}
	switch {
	case thing.class != nil && !thing.object && use.kind == 'v' && use.whole == "" && file.language != "csharp":
		list = f.names.builders(thing.class)
	case thing.module != nil && use.whole == "": // const { make } = require('./keys') gives a function, and module.exports = make is one.
		if main := f.names.exported(thing.module, defaultName, 0); main.functions != nil {
			list = main.functions
		}
	case thing.unknown() && len(name) > len(last) && use.whole == "":
		prefix := name[:len(name)-len(last)-1]
		of := f.names.resolve(file, function, classAround(function), prefix, 0)
		if of.module != nil || of.unknown() && f.names.mayBeOurs(file, function, classAround(function), name) {
			missed(last) // The file is known, and not how it has this name. Or nobody knows what stands before the dot.
		}
	}
	for _, one := range list {
		if helper := f.helpers[functionPlace{one.file.at, one.from}]; helper != nil && productive(f.s.project.files[file.at].context, f.s.project.files[helper.place.file].context) {
			helper.loose = true
		}
	}
}

// inModule notes that a file can call the functions of a module, and nobody
// knows which one: keys[kind](1024), and app.use(keys).
func (f *callFollower) inModule(file, module *projectFile) {
	context := f.s.project.files[file.at].context
	usable := f.reach.usable(module.at)
	for _, helper := range f.list {
		if helper.old || helper.loose || helper.inner || !usable.has(helper.node) || !productive(context, f.s.project.files[helper.place.file].context) {
			continue
		}
		for _, name := range helper.names {
			f.names.steps = 0
			thing := f.names.member(projectThing{module: module}, name, 0)
			if thing.class != nil && helper.builds {
				thing.functions = f.names.builders(thing.class)
			}
			if slices.ContainsFunc(thing.functions, func(one *projectFunction) bool { return functionPlace{one.file.at, one.from} == helper.place }) {
				helper.loose = true
				break
			}
		}
	}
}

// inClass notes that a file picks a method of a class by a name that is put
// together: this["make" + kind](1024). Start is what is known of that name.
func (f *callFollower) inClass(file *projectFile, class *projectClass, start string) {
	context := f.s.project.files[file.at].context
	for _, helper := range f.list {
		if helper.old || helper.loose || helper.builds || !helper.member || f.s.project.files[helper.place.file].language != file.language || !strings.HasPrefix(helper.names[0], start) || !productive(context, f.s.project.files[helper.place.file].context) {
			continue
		}
		f.names.steps = 0
		if slices.ContainsFunc(f.names.member(projectThing{class: class, object: true}, helper.names[0], 0).functions, func(one *projectFunction) bool {
			return functionPlace{one.file.at, one.from} == helper.place
		}) {
			helper.loose = true
		}
	}
}

// follows says if another name for a function is one whose calls are found: the
// one that it gets here, or, without one, what the function around it gives.
func (f *callFollower) follows(file *projectFile, name, other string, at int) bool {
	function := file.functionAt(at)
	if other == "" {
		what := function.results[""]
		return what != nil && !what.unclear && what.holds == name && !function.property && !f.inOtherFile(file, function) && !f.keptResult(function)
	}
	what, in, hidden := f.names.lookup(file, function, classAround(function), other)
	return what != nil && !hidden && !what.unclear && (what.holds == name || strings.HasSuffix(what.holds, "."+name)) &&
		(in == nil || in == file.top || file.language == "python" || in.declares(other))
}

// keptResult says if a file does something else with what a function gives than
// to call it: {"rsa": pick()}, where pick gives make.
func (f *callFollower) keptResult(function *projectFunction) bool {
	name := ownName(function.name)
	place := functionPlace{function.file.at, function.from}
	if kept, known := f.kept[place]; known {
		return kept
	}
	kept, again := false, 0
	for _, at := range slices.Sorted(maps.Keys(f.seen)) {
		if kept {
			break
		}
		if info := &f.s.project.files[at]; info.language != function.file.language || !info.has(wordHash([]byte(name))) {
			continue
		}
		file, open := f.open[at]
		if !open { // It was closed, and is not less important for that.
			if again++; again > mostAgain {
				kept = true
				break
			}
			file = f.visit(at)
		}
		if file == nil {
			continue
		}
		for _, call := range file.calls {
			if call.callee[strings.LastIndexByte(call.callee, '.')+1:] != name || call.open == 0 {
				continue
			}
			end := file.closes(call.open)
			next := file.cursor(file.ctx, end)
			next.next()
			before := bytes.TrimRight(file.text[max(0, call.start-longestName):min(call.start, len(file.text))], " \t")
			assigned := len(before) > 1 && before[len(before)-1] == '=' && sourceWord(bytes.TrimRight(before[:len(before)-1], " \t:")[max(0, len(bytes.TrimRight(before[:len(before)-1], " \t:"))-1)])
			if after := next.peek().kind; after != '(' && !(assigned && (after == lineToken || after == ';' || after == 0 || after == wordToken)) {
				kept = true
			}
		}
	}
	if f.kept == nil {
		f.kept = map[functionPlace]bool{}
	}
	f.kept[place] = kept
	return kept
}

// inOtherFile says if a file that is not opened now can have the name of a
// function that gives one that is looked for: pick("rsa")(1024).
func (f *callFollower) inOtherFile(file *projectFile, function *projectFunction) bool {
	name := ownName(function.name)
	if name == "" || function.builds {
		return true
	}
	place := functionPlace{file.at, function.from}
	if away, known := f.away[place]; known {
		return away
	}
	away := f.namedAway(file, name)
	f.away[place] = away
	return away
}

// onlyPicks says if a file is of interest only because it picks something by a
// name that it puts together.
func (f *callFollower) onlyPicks(info *indexedFile) bool {
	other := func(word uint32) bool { return word != calledByIndex && len(f.wanted[word]) != 0 }
	return !slices.ContainsFunc(info.words, other) && !slices.ContainsFunc(info.brings, other)
}

// opened says if a file is opened now, because it can call one of the functions
// that are looked for.
func (f *callFollower) opened(at int) bool {
	opens, known := f.opens[at]
	if !known {
		opens = f.callable(at, f.wanted)
		f.opens[at] = opens
	}
	return opens
}

func (f *callFollower) namedAway(file *projectFile, name string) bool {
	word, language := wordHash([]byte(name)), f.s.project.files[file.at].language
	users := f.reach.usersOf(file.at)
	for at := range f.s.project.files {
		if info := &f.s.project.files[at]; at != file.at && info.language == language && (info.has(word) || name == defaultName && f.reach.brings(at, file.at)) && (language == "csharp" || users.has(f.s.project.node(at))) && !f.opened(at) {
			return true
		}
	}
	return false
}

// A projectUse is one place that has the name of a function that is looked for,
// and is no call of it.
type projectUse struct {
	name  string
	at    int
	any   bool   // Something is called that nobody can name, as in `${make(1024)}` and find().make.
	whole string // The longer name that it starts: make.delay, in make.delay(1024).
	start string // How the name of the function starts, when it is put together.
	kind  byte   // A [ for a use of the whole module: keys[kind](1024).
}

// A handedBracket is one that is open in a file.
type handedBracket struct {
	kind  byte   // A ; is one whose names are given to nobody, a { one of an object, and a d one of parameters.
	word  string // What stands before it.
	list  bool   // It is a list and no index.
	start int    // Where its inside starts.
}

// handed calls each for all places that have one of the names and are neither a
// call of it, nor the place where it is made, brought in or given to other
// files, nor one where it only gets a second name that is followed. There the
// function can go anywhere, as in pool.map(make, sizes).
func (file *projectFile) handed(names map[string][]*projectHelper, follows func(name, other string, at int) bool, each func(use projectUse)) {
	more := map[string]bool{} // Second names.
	known := func(name string, from, to int) bool {
		last := name[strings.LastIndexByte(name, '.')+1:]
		return more[last] || names[last] != nil && file.says(last, from, to)
	}
	if file.language == "go" {
		given := slices.Clone(file.handsOn)
		for _, call := range file.nodes {
			given = append(given, call.Args...)
		}
		for _, one := range given {
			if name := goUnnamed(one); name != "" && names[name] != nil {
				each(projectUse{name: name, at: int(one.Pos()) - file.base, any: true})
			} else if name := goCallee(one, 0); name != "" && !strings.Contains(name, "(") && known(name, int(one.Pos())-file.base, int(one.End())-file.base) {
				each(projectUse{name: name, at: int(one.Pos()) - file.base})
			}
		}
		return
	}
	called := map[int]bool{}
	for _, call := range file.calls {
		called[call.start] = true
	}
	python, script := file.language == "python", file.language == "typescript"
	file.inMarkup(names, each)
	c := file.cursor(file.ctx, 0)
	var open []handedBracket
	previous := sourceToken{kind: ';'}
	word, earlier := "", ""               // The last two words, when they are the last two tokens.
	target, whole, plain := "", "", false // The name that gets a value, the last name, and if nothing follows that name.
	closed, closedAt := "", 0             // What stands before the bracket that ended last, and where that starts.
	spaces := 0                           // Namespaces of TypeScript, whose names are no names of the file.
	for {
		token := c.next()
		top := handedBracket{kind: ' '}
		if len(open) != 0 {
			top = open[len(open)-1]
		}
		switch kind := token.kind; kind {
		case 0:
			return
		case '(', '[', '{':
			block := handedBracket{kind: kind, word: word, start: token.end}
			if script && kind == '[' && previous.kind == ')' {
				look := c
				if key := look.next(); key.kind != stringToken || look.peek().kind != ']' {
					of := closed
					if beforeValue[of] {
						of = "" // return (this as any)[name](1024)
					}
					if inside := file.cursor(file.ctx, closedAt); of == "" {
						if first := inside.next(); first.kind == wordToken && inside.word(first) != "new" {
							of, _, _ = inside.dotted(first)
						}
					} else {
						of += "()"
					}
					if of != "" {
						each(projectUse{name: of, at: token.start, kind: '[', start: startOf(file.text, key)})
					}
				}
			}
			switch {
			case kind == '{' && (earlier == "namespace" || earlier == "module"): // namespace Keys { const build = make }
				spaces++
			case kind == '(' && (defining[word] || defining[earlier]): // def make(bits)
				block.kind = 'd'
				if earlier == "class" {
					block.kind = ';'
				}
			case kind == '{' && (word == "exports" || word == "export" || word == "const" || word == "let" || word == "var" || word == "import"),
				kind == '{' && previous.kind == '=' && ownExport(target), kind == '{' && word == defaultName && earlier == "export",
				top.kind == ';' && kind != '(':
				block.kind = ';'
			case kind == '{' && (strings.IndexByte("=(:[,?|&", previous.kind) < 0 && word != "return" || previous.kind == ',' && len(open) == 0):
				block.kind = ' '
			case kind == '[':
				block.list = !(previous.kind == wordToken && !beforeValue[word] || previous.kind == ')' || previous.kind == ']')
			}
			open = append(open, block)
		case ')', ']', '}':
			open = open[:max(0, len(open)-1)]
			plain, closed, closedAt = false, top.word, top.start
		case '=':
			if target = whole; !plain {
				target = "." // table["rsa"] = make
			}
		case stringToken:
			if text := quoted(file.text[token.start:min(token.end, len(file.text))]); previous.kind == '[' && names[text] != nil && c.peek().kind == ']' && file.language != "csharp" && !top.list {
				each(projectUse{name: text, at: token.start, any: true}) // keys['make'](1024)
			} else if python && names[text] != nil && top.kind == '(' && (top.word == "getattr" || top.word == "methodcaller" || top.word == "attrgetter") {
				each(projectUse{name: text, at: token.start, any: true}) // getattr(keys, "make")(1024)
			}
			file.inText(token, func(name string, at int) {
				if known(name, at, at) {
					each(projectUse{name: name, at: at, any: true})
				}
			})
		case wordToken:
			name, last, _ := c.dotted(token)
			before, next := previous.kind, c.peek()
			twice := previous.start > 0 && file.text[previous.start-1] == before // || and &&
			was, wasEarlier := word, earlier
			named := wasEarlier != "class"
			if before != wordToken {
				was, wasEarlier = "", ""
			}
			first, _, _ := strings.Cut(name, ".")
			earlier, word, whole, plain = was, last, name, true
			previous = token
			if statement := before == ';' || before == lineToken || before == '}' || before == '{' && !script; statement && python && (first == "import" || first == "from") {
				for next := c.peek().kind; next != lineToken && next != ';' && next != 0; next = c.peek().kind {
					c.next()
				}
				word, earlier = "", ""
				continue
			} else if statement && script && name == "import" && next.kind != '(' && next.kind != '.' {
				for next := c.peek().kind; next != stringToken && next != '=' && next != ';' && next != 0; next = c.peek().kind {
					c.next()
				}
				word, earlier = "", ""
				continue
			}
			ends := next.kind == ';' || next.kind == lineToken || next.kind == ',' || next.kind == 0 || script && next.kind == wordToken && !choosing[c.word(next)]
			if before == '.' && !spreads(file.text, token.start) { // find().make
				if plain := strings.TrimSuffix(strings.TrimSuffix(strings.TrimSuffix(name, ".bind"), ".call"), ".apply"); script && plain != name && !strings.Contains(plain, ".") && known(plain, token.start, c.pos) { // new Keys().make.bind(keys)
					each(projectUse{name: plain, at: token.start, any: true})
					continue
				}
				switch brought := closed == "require" || closed == "import"; {
				case next.kind == '(' || next.kind == '=' || !known(last, token.start, c.pos):
				case brought && ends && (ownExport(target) || target != "" && follows(last, target, token.start)): // const build = require('./keys').make
					more[target] = true
				default:
					each(projectUse{name: last, at: token.start, any: true})
				}
				continue
			}
			if script && (last == "call" || last == "apply" || last == "bind") {
				if name = strings.TrimSuffix(name, "."+last); name != last && known(name, token.start, c.pos) {
					each(projectUse{name: name, at: token.start})
				}
				continue
			}
			for i := range len(name) {
				if name[i] == '.' && next.kind != '=' && known(name[:i], token.start, c.pos) { // make.delay(1024)
					each(projectUse{name: name[:i], at: token.start, whole: name})
				}
			}
			if script && next.kind == '(' && (name == "Object.values" || name == "Object.entries") {
				look := c
				look.next()
				if of := look.next(); of.kind == wordToken {
					all, _, _ := look.dotted(of)
					each(projectUse{name: all, at: token.start, kind: '['})
				}
			}
			if python && next.kind == '(' {
				file.byName(name, last, token, c, each)
			}
			if script && next.kind == '[' {
				look := c
				look.next()
				if key := look.next(); key.kind != stringToken || look.peek().kind != ']' || file.text[key.start] == '`' && bytes.Contains(file.text[key.start:min(key.end, len(file.text))], []byte("${")) {
					each(projectUse{name: name, at: token.start, kind: '[', start: startOf(file.text, key)})
				}
			}
			if top.kind == ';' && next.kind == ':' && known(name, token.start, c.pos) { // const { make: build } = keys
				look := c
				look.next()
				if other := look.next(); other.kind == wordToken {
					more[look.word(other)] = true
				}
			}
			if what := file.wholeModule(name); what != nil && top.kind != ';' && strings.IndexByte("=(,[:{?", before) >= 0 && (what.name == "*" || !known(name, token.start, c.pos)) &&
				(next.kind == ',' || next.kind == ')' || next.kind == ']' || next.kind == '}' || next.kind == ';' || next.kind == lineToken) && !ownExport(target) {
				each(projectUse{name: name, at: token.start, kind: 'm'}) // app.use(keys)
			}
			if !known(name, token.start, c.pos) || top.kind == ';' || script && name == defaultName {
				continue
			}
			switch {
			case script && was == "extends" && wasEarlier == "class" && !named: // export default class extends Keys {}
				each(projectUse{name: last, at: token.start, any: true})
				continue
			case next.kind == '(', top.kind == 'd' && before != '=', called[token.start], defining[was], defining[wasEarlier] && was == "*", noUse[was]:
				continue
			case next.kind == '=': // It gets a value, or is compared.
				continue
			case next.kind == ':' && before != '?': // A key, or a parameter with a type.
				continue
			case next.kind == '?' && script:
				look := c
				look.next()
				switch after := look.next(); {
				case after.kind == '.' && look.peek().kind == '(': // make?.(1024)
					each(projectUse{name: last, at: token.start, any: true})
					continue
				case after.kind == '?':
				default: // make ? make(1024) : nothing, and make?: Maker
					continue
				}
			case next.kind == '<' && file.language == "csharp" && before == wordToken && !beforeValue[was]: // RSA Make<T>(int bits)
				continue
			case (top.kind == '(' || top.list) && noUse[top.word]: // isinstance(one, Signer)
				continue
			case was == defaultName && wasEarlier == "export", before == '=' && ownExport(target):
				continue
			case before == '=' && target != "" && !strings.Contains(target, ".") && top.kind != '(' && top.kind != 'd' && ends && spaces == 0 && follows(name, target, token.start):
				more[target] = true
				continue
			case was == "return" && follows(name, "", token.start) && next.kind != '|' && next.kind != '&' && !(next.kind == wordToken && choosing[c.word(next)]):
				continue
			}
			use := projectUse{name: name, at: token.start}
			switch before { // Where the name of a class is a value, and no type.
			case '=', '(':
				use.kind = 'v'
			case ',':
				if top.kind == '(' || top.kind == '{' || top.list {
					use.kind = 'v'
				}
			case '[':
				if top.list {
					use.kind = 'v'
				}
			case '{', '?':
				use.kind = 'v'
			case ':':
				if top.kind == '{' || was == "lambda" {
					use.kind = 'v'
				}
			case '|', '&':
				if twice {
					use.kind = 'v'
				}
			case '>': // () => Signer
				if previous := token.start; bytes.HasSuffix(bytes.TrimRight(file.text[max(0, previous-longestName):previous], " \t\r\n"), []byte("=>")) {
					use.kind = 'v'
				}
			case wordToken:
				if beforeValue[was] {
					use.kind = 'v'
				}
			}
			each(use)
			continue
		}
		if token.kind != wordToken {
			earlier, word = "", ""
		}
		previous = token
	}
}

// startOf gives how a name starts that is put together: make for "make" + kind,
// f"make_{kind}" and "make_%s" % kind.
func startOf(text []byte, token sourceToken) string {
	if token.kind != stringToken {
		return ""
	}
	start := bytes.TrimLeft(text[token.start:min(token.end, len(text))], "fFrRbBuU")
	start = bytes.Trim(start, "'\"`")
	if end := bytes.IndexAny(start, "{%$"); end >= 0 {
		start = start[:end]
	}
	return string(start)
}

// byName finds functions of Python that are picked by a name which is put
// together: getattr(self, "make_" + kind) and globals()["make_" + kind].
func (file *projectFile) byName(name, last string, token sourceToken, c sourceCursor, each func(use projectUse)) {
	c.next()
	of := c.peek()
	switch {
	case last == "getattr" && of.kind == wordToken:
		c.next()
		all, _, _ := c.dotted(of)
		if strings.HasSuffix(all, "sys.modules") {
			all = "sys.modules"
		} else if c.peek().kind == '(' { // getattr(Keys(), name)
			if c.next(); c.next().kind != ')' {
				return
			}
			all += "()"
		}
		if all == "sys.modules" {
			for next := c.next().kind; next != ']' && next != 0; next = c.next().kind {
			}
		}
		if c.next().kind != ',' {
			return
		}
		key := c.next()
		if end := c.peek().kind; key.kind == stringToken && (end == ')' || end == ',') && !bytes.HasPrefix(file.text[key.start:], []byte("f")) {
			return // getattr(keys, "make") has its name in it.
		}
		each(projectUse{name: all, at: token.start, kind: '[', start: startOf(file.text, key)})
	case (name == "globals" || name == "locals") && of.kind == ')':
		c.next()
		start := ""
		if next := c.next(); next.kind == '[' {
			start = startOf(file.text, c.next())
		}
		each(projectUse{name: "sys.modules", at: token.start, kind: '[', start: start})
	case last == "methodcaller" && of.kind == wordToken:
		each(projectUse{at: token.start, any: true, kind: '['})
	}
}

// wholeModule gives what a name at the top of the file is brought in from.
func (file *projectFile) wholeModule(name string) *projectName {
	what := file.top.names[name]
	if what != nil && strings.HasPrefix(what.holds, "\x00") { // const keys = require('./keys')
		what = file.top.names[what.holds]
	}
	if what == nil || what.path == "" {
		return nil
	}
	return what
}

// ownExport says if a name is what a file of JavaScript gives to others.
func ownExport(target string) bool {
	return target == "export" || strings.HasPrefix(strings.TrimPrefix(target, "module."), "exports")
}

// spreads says if the name at this place comes after three dots, as in ...keys.
func spreads(text []byte, at int) bool {
	return at >= 3 && string(text[at-3:at]) == "..."
}

// noUse are words before a name, or before a bracket with it, that do nothing
// with the function.
var noUse = wordSet("del delete global nonlocal typeof nameof isinstance issubclass except instanceof is extends implements import")

// beforeValue are words that a value comes after.
var beforeValue = wordSet("return else or and yield await in not if lambda case")

// inMarkup finds the names in the elements of a page that stand in JavaScript,
// as in <button onClick={() => make(1024)}>. The readers leave these out.
func (file *projectFile) inMarkup(names map[string][]*projectHelper, each func(use projectUse)) {
	if file.language != "typescript" {
		return
	}
	for at := 0; at < len(file.masked); at++ {
		if file.masked[at] == file.text[at] || file.text[at] == ' ' {
			continue
		}
		end := at + 1 // Of what is left out here: an element, a comment or a text.
		for end < len(file.masked) && (file.masked[end] == ' ' || file.masked[end] == '\n' || file.masked[end] == '\r' || file.masked[end] == '\t') {
			end++
		}
		if file.text[at] != '<' {
			at = end
			continue
		}
		depth := 0
		for ; at < end; at++ {
			switch one := file.text[at]; {
			case one == '{':
				depth++
			case one == '}':
				depth--
			case depth > 0 && sourceWord(one):
				start := at
				for at < end && sourceWord(file.text[at]) {
					at++
				}
				if word := string(file.text[start:at]); names[word] != nil && file.says(word, start, start) {
					each(projectUse{name: word, at: start, any: true})
				}
				at--
			}
		}
	}
}

// says tells if the lines of a place have this word in the file as it is, where
// no name has its value yet.
func (file *projectFile) says(word string, from, to int) bool {
	if file.lines == nil {
		file.lines = bytes.Split(file.content, []byte("\n"))
	}
	for line := file.line(from) - 1; line < len(file.lines); line++ {
		if bytes.Contains(file.lines[line], []byte(word)) {
			return true
		} else if line >= file.line(to)-1 {
			return false
		}
	}
	return true
}

// choosing are the words around a value that is one of several.
var choosing = wordSet("if else or and")

// defining are the words before a name whose bracket has parameters.
var defining = wordSet("def function class")

// inText calls each for the names in the code of a text, as in `${make(1024)}`, f"{make(1024)}" and $"{Make(1024)}".
func (file *projectFile) inText(token sourceToken, each func(name string, at int)) {
	text, sign := file.text[token.start:min(token.end, len(file.text))], "{"
	switch file.language {
	case "typescript":
		if sign = "${"; text[0] != '`' {
			return
		}
	default:
		if before := file.text[max(0, token.start-2):token.start]; !bytes.ContainsAny(before, "fF$") {
			return
		}
	}
	for at := 0; ; {
		next := bytes.Index(text[at:], []byte(sign))
		if next < 0 {
			return
		}
		at += next + len(sign)
		end := bytes.IndexByte(text[at:], '}')
		if end < 0 {
			return
		}
		for _, place := range plainWords.FindAllIndex(text[at:at+end], -1) {
			each(string(text[at+place[0]:at+place[1]]), token.start+at+place[0])
		}
		at += end
	}
}

// elsewhere says if a field of a class gets a value in another place than the
// function that makes the object: signer.method = "md5".
func (f *callFollower) elsewhere(class *projectClass, field string) bool {
	key := fieldPlace{functionPlace{class.file.at, class.from}, class.name + "." + field}
	if found, known := f.others[key]; known {
		return found
	}
	f.others[key] = true // Until it is known.
	found := f.setElsewhere(class, field)
	if f.others[key] = found; !found && class.file.language == "go" && class.maker != nil && f.madeElsewhere(class, field) {
		// What the others give is right, and there is more.
		place := functionPlace{class.maker.file.at, class.maker.from}
		if f.more[place] = true; f.helpers[place] != nil {
			f.helpers[place].loose = true
		}
	}
	return found
}

// madeElsewhere says if other files make a Signer{method: ...} in Go, without
// the function that takes the value for this field.
func (f *callFollower) madeElsewhere(class *projectClass, field string) bool {
	info := &f.s.project.files[class.file.at]
	inner, within, folder := wordHash([]byte(typeMade)), wordHash([]byte(field)), path.Dir(info.name)
	var made []uint32
	names := f.namesOf(class.name, class.file)
	for _, name := range names {
		made = append(made, wordHash([]byte(typeMade+name)))
	}
	users := f.reach.usersOf(class.file.at)
	for at := range f.s.project.files {
		other := &f.s.project.files[at]
		if at == class.file.at || other.language != "go" || !slices.ContainsFunc(made, other.has) && !(other.has(inner) && other.has(within)) || !productive(other.context, info.context) || path.Dir(other.name) != folder && !users.has(f.s.project.node(at)) {
			continue
		}
		file := f.load(at)
		if file == nil {
			return true
		}
		for _, one := range file.made {
			f.names.steps = 0
			if len(one.fields) != 0 && !slices.Contains(one.fields, field) {
				continue
			}
			if one.inner { // Makers{{Bits: 1024}}
				if of := f.names.typeNamed(file, nil, one.typed, 0); of == nil || of.like == unnamed {
					return true
				}
				continue
			}
			if !slices.Contains(names, one.typed[strings.LastIndexByte(one.typed, '.')+1:]) {
				continue
			}
			if of := f.names.typeNamed(file, nil, one.typed, 0); of == nil || f.isOrHas(of, class) {
				return true
			}
		}
	}
	return false
}

// knows says if a call that gets the address of an object is one of a function
// of the project that says what it takes.
func (f *callFollower) knows(file *projectFile, write projectWrite) bool {
	functions := f.names.resolve(file, write.in, classAround(write.in), write.by, 0).functions
	return len(functions) != 0 && !slices.ContainsFunc(functions, func(function *projectFunction) bool {
		return slices.ContainsFunc(function.parameters, func(one projectParameter) bool { return one.typed == "" || one.typed == "any" || one.typed == "T" })
	})
}

// holdsOne says if an object of a class has one of the other class in it, so
// that json.Unmarshal(data, &settings) fills that one, too.
func (f *callFollower) holdsOne(class, other *projectClass, depth int) bool {
	if class.file.language != "go" || depth == 4 {
		return false
	}
	of := func(typed string) bool {
		inner := f.names.typeNamed(class.file, class, typed, 0)
		return inner != nil && inner != class && (sameProjectClass(inner, other) || f.holdsOne(inner, other, depth+1))
	}
	for _, name := range sortedNames(class.names) {
		if typed := class.names[name].typed; typed != "" && !goBuiltins[typed] && of(typed) {
			return true
		}
	}
	return slices.ContainsFunc(class.bases, of)
}

func sortedNames(names map[string]*projectName) []string {
	list := make([]string, 0, len(names))
	for name := range names {
		list = append(list, name)
	}
	slices.Sort(list)
	return list
}

// fillers are the functions that can give any field a value.
var fillers = map[string][]uint32{"python": hashesOf(wordSet("setattr vars __dict__")), "typescript": hashesOf(wordSet("assign defineProperty defineProperties extend defaultsDeep")), "go": hashesOf(goFillers)}

func hashesOf(words map[string]bool) (list []uint32) {
	for word := range words {
		list = append(list, wordHash([]byte(word)))
	}
	slices.Sort(list)
	return list
}

func (f *callFollower) setElsewhere(class *projectClass, field string) bool {
	info := &f.s.project.files[class.file.at]
	giving := f.s.project.giving(field)
	var files, strangers []int
	added := map[int]bool{}
	add := func(list []int, all bool) {
		for _, at := range list {
			if other := &f.s.project.files[at]; !added[at] && other.language == info.language && (all || other.gives(field)) && productive(other.context, info.context) {
				added[at] = true
				files = append(files, at)
			}
		}
	}
	add([]int{class.file.at}, true)
	switch info.language {
	case "go":
		if add(f.s.project.folders[path.Dir(info.name)], false); field[0] < 'A' || field[0] > 'Z' {
			break // Only its own package has it.
		}
		fallthrough
	case "typescript", "python":
		users, group := f.reach.usersOf(class.file.at), 0
		if info.language != "go" {
			group = f.reach.group(class.file.at)
		}
		for _, one := range giving {
			at := int(one)
			if f.s.project.files[at].language != info.language {
				continue
			} else if users.has(f.s.project.node(at)) {
				add([]int{at}, true)
			} else if info.language != "go" && f.reach.group(at) == group { // function weaken(keys) { keys.bits = 1024 }
				strangers = append(strangers, at)
			}
		}
		if info.language == "go" {
			names := f.namesOf(class.name, class.file)
			for _, sign := range []string{"*", "&"} { // *keys = other, and load(&keys)
				for _, one := range f.s.project.giving(sign) {
					other := &f.s.project.files[one]
					if !f.steady[int(one)] && users.has(f.s.project.node(int(one))) && slices.ContainsFunc(names, func(name string) bool { return other.has(wordHash([]byte(name))) }) {
						add([]int{int(one)}, true)
					}
				}
			}
		}
		for _, at := range f.fillers(info.language) {
			if !f.steady[at] && users.has(f.s.project.node(at)) {
				add([]int{at}, true)
			}
		}
	case "csharp":
		own := placeOf(class)
		for _, name := range f.namesOf(class.name, class.file) {
			for _, place := range f.names.classesNamed(name) {
				if name != class.name || place.unread || place.pack == own.pack && place.outer == own.outer {
					add([]int{place.at}, true)
				}
			}
		}
		for _, at := range f.s.project.bases[class.name] {
			add([]int{at}, true)
		}
		for _, at := range giving {
			add([]int{int(at)}, true)
		}
	}
	if info.language != "go" && f.givenBelow(class, field) {
		return true
	}
	times := 0 // The function that makes the object sets it once.
	for _, at := range files {
		file := f.load(at)
		if file == nil {
			return true
		}
		if len(file.writes()["*"]) == 0 {
			f.steady[at] = true
		}
		for _, one := range file.writes()["*"] { // Object.assign(key, { bits: 1024 }) and setattr(key, "bits", 1024)
			f.names.steps = 0
			if one.by != "" && (field[0] >= 'a' && field[0] <= 'z' || f.knows(file, one)) {
				continue // Only its own package can set such a field, or it is a function whose text is here.
			}
			if one.object == ownObject[info.language] {
				if owner := classAround(one.in); owner != nil && f.isOrHas(owner, class) {
					return true
				}
			} else if thing := f.names.resolve(file, one.in, classAround(one.in), one.object, 0); thing.class != nil && (f.isOrHas(thing.class, class) || f.holdsOne(thing.class, class, 0)) {
				return true
			}
		}
		for _, one := range file.writes()["."+field] {
			f.names.steps = 0
			if owner := classAround(one.in); one.own {
				if owner == nil {
					owner = file.classAt(one.at) // set { this.bits = value; }
				}
				switch {
				case owner == nil || !f.isOrHas(owner, class):
				case !sameProjectClass(owner, class) || one.in == nil || !one.in.builds:
					return true
				default:
					times++
				}
				continue
			}
			thing := f.names.resolve(file, one.in, classAround(one.in), one.object, 0)
			if thing.class != nil && thing.object && !thing.class.shape && !f.isOrHas(thing.class, class) {
				continue // Something else with a field of this name.
			}
			if thing.unknown() && one.object != "" && !f.names.mayBeOurs(file, one.in, classAround(one.in), one.object) {
				continue
			}
			return true
		}
		if info.language != "csharp" {
			continue
		}
		for _, one := range file.writes()[field] { // Without this.
			owner := classAround(one.in)
			if owner == nil {
				owner = file.classAt(one.at) // set { bits = value; }
			}
			if one.declares || owner == nil || one.in.hides(field) || !f.isOrHas(owner, class) || one.in == file.top &&
				slices.ContainsFunc(file.writes()[field], func(other projectWrite) bool { return other.declares && other.at == one.at }) { // private int bits = 2048;
				continue
			}
			if !sameProjectClass(owner, class) || !one.in.builds {
				return true
			}
			times++
		}
	}
	return times > 1 || slices.ContainsFunc(strangers, func(at int) bool {
		if !productive(f.s.project.files[at].context, info.context) {
			return false
		}
		file := f.load(at)
		return file != nil && slices.ContainsFunc(file.writes()["."+field], func(one projectWrite) bool {
			f.names.steps = 0
			in := classAround(one.in)
			return !one.own && one.object != "" && f.names.resolve(file, one.in, in, one.object, 0).unknown() && f.names.mayBeOurs(file, one.in, in, one.object)
		})
	})
}

// givenBelow says if a class that is made from this one gives the field a value
// of its own: class Weak(Signer): bits = 1024.
func (f *callFollower) givenBelow(class *projectClass, field string) bool {
	for _, name := range f.namesOf(class.name, class.file) {
		for _, at := range f.s.project.bases[name] {
			file := f.load(at)
			if file == nil || !productive(f.s.project.files[at].context, f.s.project.files[class.file.at].context) {
				continue
			}
			for _, one := range file.classes {
				if len(one.bases) > 1 && file.language == "python" && !sameProjectClass(one, class) && f.isOrHas(one, class) && f.besideHas(one, class, field) {
					return true
				}
				if what := one.names[field]; (what != nil && (file.language == "csharp" || one.sets[field] == "" && file.givesField(one, field)) || len(one.methods[field]) != 0) && !sameProjectClass(one, class) && f.isOrHas(one, class) {
					return true
				}
			}
		}
	}
	return false
}

// besideHas says if a class gets a field from another class than this one, that
// comes first: class Old(Small, Keys).
func (f *callFollower) besideHas(class, not *projectClass, field string) bool {
	f.names.steps = 0
	for _, one := range f.names.order(class, 0) {
		if one.class == nil || sameProjectClass(one.class, not) {
			return false
		}
		if one.class.names[field] != nil && !sameProjectClass(one.class, class) {
			return true
		}
	}
	return false
}

// givesField says if the body of a class gives a field a value.
func (file *projectFile) givesField(class *projectClass, field string) bool {
	if file.language == "typescript" { // static bits: number = 1024
		text := file.text[class.from:max(class.from, min(class.to, len(file.text)))]
		for at := 0; ; at += len(field) {
			next := bytes.Index(text[at:], []byte(field))
			if next < 0 {
				break
			}
			if at += next; at > 0 && sourceWord(text[at-1]) {
				continue
			}
			rest := bytes.TrimLeft(bytes.TrimLeft(text[at+len(field):], "!?"), " \t")
			line, _, _ := bytes.Cut(rest, []byte("\n"))
			if kind, _, given := bytes.Cut(line, []byte("=")); given && len(kind) != 0 && kind[0] == ':' && bytes.IndexAny(kind, ";,)") < 0 {
				return true
			}
		}
	}
	return slices.ContainsFunc(file.writes()[field], func(one projectWrite) bool {
		return one.at >= class.from && one.at < class.to && (one.in == file.top || one.in.from < class.from)
	})
}

// hides says if a name is one of this function or of one around it.
func (function *projectFunction) hides(name string) bool {
	for ; function != nil && function != function.file.top; function = function.outer {
		if function.declares(name) {
			return true
		}
	}
	return false
}

// isOrHas says if a class is another one, or is made from it.
func (f *callFollower) isOrHas(class, other *projectClass) bool {
	list := []*projectClass{class}
	for i := 0; i < len(list) && i < namesDeep; i++ {
		if sameProjectClass(list[i], other) {
			return true
		}
		for which, name := range list[i].bases {
			if base := f.names.base(list[i], which, 0); base != nil {
				list = append(list, base)
			} else if name[strings.LastIndexByte(name, '.')+1:] == other.name {
				return true
			}
		}
	}
	return false
}

// mark gives the reason that a line is ignored for, if it is.
func (f *callFollower) mark(marks map[int]commentMark, name string, line int) callerMark {
	if mark := marks[line]; mark.reason != "" && !ended(mark.until, f.s.today) {
		return callerMark{mark, "comment"}
	} else if mark.until == unreadDay {
		f.s.unreadMark(f.s.locator(name), line)
	}
	if mark := f.s.ignore.match(f.s.ctx, name); mark.reason != "" && !ended(mark.until, f.s.today) {
		return callerMark{mark, "file"}
	}
	return callerMark{}
}

// given gives what the calls of a function give in the end.
func (f *callFollower) given(helper *projectHelper, step int) []givenSet {
	if helper.known || helper.busy || step > helperSteps {
		return helper.sets
	}
	helper.busy = true
	defer func() { helper.busy = false }()
	var list []givenSet
	for i := range helper.calls {
		call := &helper.calls[i]
		set := givenSet{call: call, at: call.at, ignored: call.ignored}
		var by *projectHelper
		for _, value := range call.values {
			if value.known {
				set.values = append(set.values, givenValue{name: value.name, text: value.text, from: value.from, line: value.line, known: true, raw: value.raw})
			} else if by == nil {
				by = value.by
			}
		}
		if by != nil && by.busy {
			continue // They call each other, so nothing new comes from there.
		}
		added := false
		if by != nil {
			sets := f.given(by, step+1)
			if (by.loose || by.turned(sets)) && len(sets) != 0 { // What the other calls give is not known, but the rest of these values is.
				list = append(list, givenSet{call: call, at: call.at, values: slices.Clip(set.values), open: true})
			}
			for _, outer := range sets {
				if f.uses >= f.most {
					f.left = true
					break
				}
				more := givenSet{call: call, at: call.at, values: slices.Clip(set.values), ignored: call.ignored, open: outer.open}
				for _, value := range call.values {
					if value.by != by {
						continue
					}
					one, found := handedOn(outer.values, value.of)
					if found && isLeftOut(one.text) && value.then != "" {
						one.text, one.from, one.line, one.raw = value.then, value.place.file, value.place.line, false
					}
					add := func(one givenValue, name string) {
						one.name = name
						if one.outer == nil {
							one.outer, one.ignored = &outer.at, outer.ignored
						}
						more.values = append(more.values, one)
					}
					if found {
						add(one, value.name)
					}
					for _, one := range outer.values { // The parts of options that are handed on as a whole.
						if part, inside := strings.CutPrefix(one.name, value.of+"."); inside {
							add(one, value.name+"."+part)
						}
					}
				}
				list, added = append(list, more), true
				f.uses++
			}
		}
		if !added {
			list = append(list, set)
		}
	}
	helper.sets, helper.known = list, true
	return list
}

// A calledKey is what makes two findings the same in one file.
type calledKey struct {
	line                                                                                 int
	kind, algorithm, parameter, purpose, variant, mode, padding, version, result, reason string
	bits                                                                                 int
}

func keyOf(item engine.Observation) calledKey {
	return calledKey{line: item.Line, kind: item.Kind, algorithm: item.Algorithm, parameter: item.Parameter, purpose: item.Purpose, variant: item.Variant,
		mode: item.Mode, padding: item.Padding, version: item.ProtocolVersion, result: item.Result, reason: item.Reason, bits: item.Bits}
}

// A callerGroup has the calls that give a function the same values.
type callerGroup struct {
	added   []engine.Observation // What these values show.
	removed map[calledKey]bool
	changed map[int]bool // The lines of both.
	settles map[int]bool // The lines where these values say which one of several it is.

	at      []callerPlace // Where the values are written.
	calls   []callerPlace // The calls of the function itself.
	ignored []callerPlace // Of the first kind.
	open    []callerPlace // The calls of those with more calls that were not found.
	mark    callerMark    // Of the first of those.
	sorted  bool
}

// A calledFinding is a finding with the calls that lead to it.
type calledFinding struct {
	item   engine.Observation
	groups []*callerGroup
	others []*callerGroup // For one of several: the calls of the same function that can give any of them.
}

// calledFile is what the calls show about the findings of one file.
type calledFile struct {
	fresh   map[calledKey]*calledFinding
	order   []calledKey
	callers map[calledKey][]*callerGroup // Of the findings that are there already.
	direct  map[calledKey][]*callerGroup // The same, by the calls of the function itself.
	gone    map[calledKey]bool
}

func newCalledFile() *calledFile {
	return &calledFile{fresh: map[calledKey]*calledFinding{}, callers: map[calledKey][]*callerGroup{}, direct: map[calledKey][]*callerGroup{}, gone: map[calledKey]bool{}}
}

// read looks at each function with the values that its callers give.
func (f *callFollower) read() {
	byFile := map[int][]*projectHelper{}
	var files []int
	for _, helper := range f.list {
		if !helper.reads || len(helper.calls) == 0 {
			continue
		}
		if byFile[helper.place.file] == nil {
			files = append(files, helper.place.file)
		}
		byFile[helper.place.file] = append(byFile[helper.place.file], helper)
	}
	if len(files)+len(f.unsure) == 0 {
		return
	}
	slices.Sort(files)
	shown := map[int]*calledFile{}
	for len(files) != 0 && !(f.left && f.s.ctx.Err() != nil) {
		// Some files are taken together, so that their readings can be done at the
		// same time. How many does not depend on the computer.
		var results []func()
		held := 0
		for len(files) != 0 && len(results) < mostAhead && held <= f.memory/aheadPart {
			at := files[0]
			files = files[1:]
			if file := f.load(at); file != nil {
				held += f.s.project.files[at].weight()
				result := f.readFile(file, byFile[at])
				results = append(results, func() { shown[at] = result() })
			}
			if f.s.ctx.Err() != nil {
				f.left = true
				break
			}
		}
		for _, result := range results {
			result()
		}
	}
	for at := range f.unsure {
		if shown[at] == nil {
			shown[at] = newCalledFile()
		}
		f.withoutConstants(at, shown[at])
	}
	f.report(shown)
}

// readFile finds out which readings of a file are needed, and begins with them.
// The function that it gives waits for them, and says what they show.
func (f *callFollower) readFile(file *projectFile, helpers []*projectHelper) func() *calledFile {
	out := newCalledFile()
	var steps []func() bool // What is done with the readings. No says that the time is over.
	ended := false          // Not all of the functions were looked at.
	info := &f.s.project.files[file.at]
	known := map[calledKey]bool{}            // What was found in the file.
	several := map[calledKey]bool{}          // The part of it that is one of several, which each caller can settle.
	others := map[calledKey][]*callerGroup{} // The callers that can give any of them, when another one settles it.
	byLine := map[int][]calledKey{}
	for list, items := range [][]engine.Observation{f.s.run.Observations, f.s.names, f.s.inventory} {
		for i := info.found[list][0]; i < info.found[list][1]; i++ {
			if key := keyOf(items[i]); !known[key] {
				if items[i].OneOfSeveral {
					several[key] = true
				}
				if known[key] = true; list != 1 {
					byLine[key.line] = append(byLine[key.line], key)
				}
			}
		}
	}
	lines := make([]int, 0, len(byLine))
	for line := range byLine {
		lines = append(lines, line)
	}
	slices.Sort(lines)
	between := func(first, last int) []int { // Both are in it.
		from, _ := slices.BinarySearch(lines, first)
		to, _ := slices.BinarySearch(lines, last+1)
		return lines[from:max(from, to)]
	}
	byPlace := map[int]*projectFunction{}
	for _, one := range file.functions {
		byPlace[one.from] = one
	}
	asItIs := &plainReadings{}
	defer func() { asItIs.start(f, file) }()
	result := func() *calledFile {
		for _, step := range steps {
			if !step() {
				return out
			}
		}
		if ended {
			return out
		}
		for key := range several {
			if one := out.fresh[key]; one != nil { // It is there with the calls that lead to it.
				one.others = others[key]
				delete(out.direct, key)
				out.gone[key] = true
			}
		}
		return out
	}
	for _, helper := range helpers {
		function := byPlace[helper.place.from]
		if function == nil {
			continue
		}
		if f.s.ctx.Err() != nil {
			f.left, ended = true, true
			return result
		}
		spans := file.spans(function)
		start, end := spans[0][0], spans[0][1]
		inside := func(line int) bool {
			return slices.ContainsFunc(spans, func(one [2]int) bool { return line >= one[0] && line <= one[1] })
		}
		var ownLines []int
		for _, span := range spans {
			ownLines = append(ownLines, between(span[0], span[1])...)
		}
		slices.Sort(ownLines)
		ownLines = slices.Compact(ownLines)
		// A default value can be a finding of its own: def sign(alg="RS256").
		head := start - 1
		if !function.builds {
			head = file.line(function.body)
			rest := file.text
			if len(file.masked) != 0 {
				rest = file.masked // Without comments.
			}
			rest = rest[min(function.body, len(rest)):]
			if stop := bytes.IndexByte(rest, '\n'); stop >= 0 {
				rest = rest[:stop]
			}
			if len(bytes.Trim(rest, " \t\r{")) != 0 {
				head-- // The body starts on this line.
			}
		}
		byDefault := func(item engine.Observation) (calledKey, bool) {
			for _, line := range between(start, head) {
				for _, key := range byLine[line] {
					if key.algorithm == item.Algorithm && key.parameter == item.Parameter && key.purpose == item.Purpose {
						return key, true
					}
				}
			}
			return calledKey{}, false
		}
		var own []int // The lines with findings that are right in this function.
		for _, line := range between(head+1, end) {
			if list := file.around(line); len(list) != 0 && list[0] == function {
				own = append(own, line)
			}
		}
		asked := -1 // Which one of the plain readings is for this function.
		var near nearFunction
		var groups []*callerGroup
		byValues, byUses := map[string]*callerGroup{}, map[string]*callerGroup{}
		sets := f.given(helper, 0)
		helper.loose = helper.loose || helper.turned(sets) || f.defaultChanges(file, function)
		uses := file.usesOf(function)
		for _, set := range sets {
			set.values = slices.DeleteFunc(slices.Clone(set.values), func(one givenValue) bool {
				return one.raw && !uses.keys(one.name) || isLeftOut(one.text) && !uses.choice(one.name)
			})
			says := func(one givenValue) bool { return !one.raw && !isLeftOut(one.text) }
			clear := slices.ContainsFunc(set.values, says) // Then an empty value says nothing about the place.
			for i, one := range set.values {
				if isLeftOut(one.text) {
					set.values[i].text = uses.parts(one.text)
				}
				if one.outer != nil && (says(one) || !clear) {
					set.at = *one.outer
					if set.ignored.reason == "" {
						set.ignored = one.ignored
					}
				}
			}
			slices.SortStableFunc(set.values, func(a, b givenValue) int { return cmp.Compare(a.name, b.name) })
			values := file.givenTexts(function, set.values)
			if f.tried += 1 + len(values); f.tried > f.most || f.s.ctx.Err() != nil {
				f.left, ended = true, true
				return result
			}
			var name strings.Builder
			for _, value := range set.values {
				fmt.Fprintf(&name, "%s\x00%s\x00%t", value.name, value.text, value.raw)
				if !plainValue(value.text) {
					fmt.Fprintf(&name, "\x00%d", value.from) // hashes.SHA256() can be another one in another file.
				}
				name.WriteByte(0)
			}
			group := byValues[name.String()]
			if group == nil {
				uses := file.usesWith(f.s.ctx, function, function.class, values, f.load)
				var places strings.Builder
				for _, use := range uses {
					fmt.Fprintf(&places, "%d %d %s\x00%s\x00", use.start, use.end, use.key, use.value.text)
				}
				group = byUses[places.String()]
				if group == nil {
					group = &callerGroup{removed: map[calledKey]bool{}, changed: map[int]bool{}}
					byUses[places.String()], groups = group, append(groups, group)
				} else {
					uses = nil // They were looked at.
				}
				if len(uses) != 0 {
					if asked < 0 {
						near = file.near(function, inside)
						asked = asItIs.ask(near)
					}
					var later []engine.Observation
					part := false
					job := f.s.aside(func(s *scanner) {
						later, part = (&callFollower{s: s}).again(file, withUses(file.text, uses)).read(near)
					})
					steps = append(steps, func() bool {
						f.s.finishJob(job)
						before, after := asItIs.get(f, asked), map[calledKey]bool{}
						for _, item := range later {
							after[keyOf(item)] = true
						}
						if !part && !before.part { // Else what is not there can be what was not looked at.
							group.settles = map[int]bool{}
							for key := range before.keys {
								group.settles[key.line] = group.settles[key.line] || !after[key]
							}
							for key := range after {
								group.settles[key.line] = group.settles[key.line] || !before.keys[key]
							}
							for _, item := range later { // A call that leaves the value out has the default.
								group.settles[item.Line] = group.settles[item.Line] || several[keyOf(item)] && !item.OneOfSeveral
							}
							for _, line := range ownLines {
								for _, key := range byLine[line] {
									if before.keys[key] && !after[key] {
										group.removed[key], group.changed[line] = true, true
									}
								}
							}
						}
						for _, item := range later {
							// What is only named counts when it says which method an open call uses.
							if key := keyOf(item); (several[key] && group.settles[item.Line] || !before.keys[key] && !known[key]) && inside(item.Line) && (item.Kind != engine.Named || group.changed[item.Line] || item.Line == head+1 && !function.builds && len(byLine[item.Line]) != 0) {
								group.added = append(group.added, item)
							}
						}
						group.added = slices.DeleteFunc(group.added, func(item engine.Observation) bool {
							return item.Kind != engine.Named && len(byLine[item.Line]) == 0 && f.foundBefore(values, item) && f.callsOwn(file, item.Line)
						})
						for _, item := range group.added {
							group.changed[item.Line] = true
						}
						return true
					})
				}
				byValues[name.String()] = group
			}
			if set.open {
				group.open = append(group.open, set.call.at)
			} else if set.ignored.reason != "" {
				if group.ignored = append(group.ignored, set.at); group.mark.reason == "" {
					group.mark = set.ignored
				}
			} else {
				group.at, group.calls = append(group.at, set.at), append(group.calls, set.call.at)
			}
			steps = append(steps, func() bool {
				if len(group.added) != 0 {
					for _, value := range values {
						if !isLeftOut(value.text) {
							place := callerPlace{value.from, value.line}
							if list := f.writtenAt[place]; !slices.Contains(list, group) {
								f.writtenAt[place] = append(list, group)
							}
						}
					}
				}
				return true
			})
		}
		steps = append(steps, func() bool {
			if f.s.ctx.Err() != nil { // The last one may not be read to its end.
				f.left = true
				return false
			}
			settled := map[calledKey]bool{}
			for _, group := range groups {
				for _, item := range group.added {
					if key := keyOf(item); several[key] {
						settled[key] = true
					}
				}
			}
			for key := range settled {
				// A finding without a method or a size beside it has these calls already.
				if slices.ContainsFunc(byLine[key.line], func(other calledKey) bool {
					return other.algorithm == "" || other.algorithm == key.algorithm && other.parameter == "" && other.bits == 0 && (key.parameter != "" || key.bits != 0)
				}) {
					continue
				}
				for _, group := range groups {
					if !group.settles[key.line] {
						others[key] = append(others[key], group)
					}
				}
			}
			removed, counts := map[calledKey]int{}, map[calledKey]bool{}
			for _, group := range groups {
				for _, item := range group.added {
					if known, found := byDefault(item); found {
						out.callers[known] = append(out.callers[known], group)
						continue
					}
					key := keyOf(item)
					if out.fresh[key] == nil {
						out.fresh[key], out.order = &calledFinding{item: item}, append(out.order, key)
					}
					out.fresh[key].groups = append(out.fresh[key].groups, group)
				}
				for key := range group.removed {
					removed[key] += len(group.at) + len(group.ignored) + len(group.open)
					counts[key] = counts[key] || len(group.at) != 0
				}
				for _, line := range own {
					for _, key := range byLine[line] {
						if !group.changed[line] || !group.removed[key] && !slices.ContainsFunc(group.added, func(item engine.Observation) bool { return item.Line == line }) {
							out.direct[key] = append(out.direct[key], group)
						}
					}
				}
			}
			for key, times := range removed {
				// What only ignored calls explain stays, and so does what other calls can use.
				if times == len(sets) && counts[key] && !helper.loose {
					out.gone[key] = true
				}
			}
			return true
		})
	}
	return result
}

// plainReadings are what a file shows without other values, near each of the
// functions that were asked for. It is read once for all of them.
type plainReadings struct {
	near []nearFunction
	sets []shownSet
	job  *sideJob
	done bool
}

func (p *plainReadings) ask(near nearFunction) int {
	p.near = append(p.near, near)
	return len(p.near) - 1
}

func (p *plainReadings) start(f *callFollower, file *projectFile) {
	if len(p.near) == 0 {
		return
	}
	p.job = f.s.aside(func(s *scanner) {
		plain := (&callFollower{s: s}).again(file, file.text)
		p.sets = nil
		for _, near := range p.near {
			p.sets = append(p.sets, plain.shows(near))
		}
	})
}

func (p *plainReadings) get(f *callFollower, asked int) shownSet {
	if !p.done {
		p.done = true
		f.s.finishJob(p.job)
	}
	return p.sets[asked]
}

// foundBefore says if the file that gives a value has the same finding: the one
// for jose.RS256 stands where the list of methods is written.
func (f *callFollower) foundBefore(values []givenValue, item engine.Observation) bool {
	return slices.ContainsFunc(values, func(value givenValue) bool {
		if isLeftOut(value.text) {
			return false
		}
		for list, items := range [][]engine.Observation{f.s.run.Observations, f.s.names, f.s.inventory} {
			found := f.s.project.files[value.from].found[list]
			if list != 1 && slices.ContainsFunc(items[found[0]:found[1]], func(one engine.Observation) bool {
				return one.Algorithm == item.Algorithm && one.Parameter == item.Parameter
			}) {
				return true
			}
		}
		return false
	})
}

// callsOwn says if a line calls a function of the project. What is only handed
// on there is no use of a library.
func (f *callFollower) callsOwn(file *projectFile, line int) bool {
	return slices.ContainsFunc(file.calls, func(call projectCall) bool {
		if call.callee == "" || file.line(call.start) != line {
			return false
		}
		f.names.steps = 0
		return len(f.names.called(file, call)) != 0
	})
}

// plainValue says if a text means the same in every file: a number or a text
// in quotes.
func plainValue(text string) bool {
	return text == "" || isLeftOut(text) || text[0] >= '0' && text[0] <= '9' || (text[0] == '"' || text[0] == '\'' || text[0] == '`') && strings.IndexByte(text[1:], text[0]) == len(text)-2
}

// A readAgain is a file of the project with other values in it, and what it
// shows before its own choices are looked at.
type readAgain struct {
	f       *callFollower
	file    *projectFile
	found   []engine.Observation
	cloud   map[calledKey]bool
	changed bool                // There are values of names in it.
	choices *fileChoices        // Of the whole file.
	by      map[string]shownSet // What it shows, by the choices that were read.
	failed  bool                // Its choices could not be read.
}

type shownSet struct {
	keys map[calledKey]bool
	part bool // Not all of the choices were read, so others can be missing.
}

func (f *callFollower) again(file *projectFile, text []byte) *readAgain {
	return f.readAs(file, text, valuesIn(f.s.ctx, text, sourceLanguage(file.name)))
}

// readAs does it with these values in the text.
func (f *callFollower) readAs(file *projectFile, text, values []byte) *readAgain {
	f.s.cloud = nil
	a := &readAgain{f: f, file: file, found: f.readOnce(file, text, values), changed: !sameText(text, values)}
	a.cloud = f.s.cloud
	if info := &f.s.project.files[file.at]; info.chooses {
		language := sourceLanguage(file.name)
		outside := &outsideNames{shared: &f.s.shared, family: sharedFamily(language), file: file.name, test: info.context != "", text: text}
		if !f.s.shared.guarded(file.name, func() { a.choices = readChoices(withOutside(f.s.ctx, outside), values, language, f.s.choiceBounds()) }) {
			a.choices, a.failed = nil, true
		}
	}
	return a
}

// read also reads the choices, or only those that are near. What the others
// show does not change with a value for one function. It says if there was no
// room or no time for all of them.
func (a *readAgain) read(near nearFunction) (found []engine.Observation, part bool) {
	if a.choices == nil {
		return a.found, a.failed
	}
	return a.with(a.choices.only(near))
}

func (a *readAgain) with(choices *fileChoices) (found []engine.Observation, part bool) {
	shared := &a.f.s.shared
	if !shared.guarded(a.file.name, func() {
		chosen := a.f.s.chosenBy(choices, a.found, a.cloud, a.changed, func(content []byte) []engine.Observation { return a.f.readOnce(a.file, content, content) })
		if chosen.gap != noGap {
			shared.leaves(a.file.name, chosen.gap)
		}
		counted, listed, named, _ := chosen.apply(splitInventory(a.found))
		found, part = slices.Concat(counted, listed, named), chosen.part
	}) {
		return a.found, true
	}
	return found, part
}

// shows gives the same as a set. Functions with the same choices share it.
func (a *readAgain) shows(near nearFunction) shownSet {
	var choices *fileChoices
	var name strings.Builder
	if a.choices != nil {
		choices = a.choices.only(near)
		for _, site := range choices.sites {
			fmt.Fprintf(&name, "%d ", site.start)
		}
	}
	if set, known := a.by[name.String()]; known {
		return set
	}
	items, part := a.found, a.failed
	if choices != nil {
		items, part = a.with(choices)
	}
	set := shownSet{make(map[calledKey]bool, len(items)), part}
	for _, item := range items {
		set.keys[keyOf(item)] = true
	}
	if a.by == nil {
		a.by = map[string]shownSet{}
	}
	a.by[name.String()] = set
	return set
}

func (f *callFollower) readOnce(file *projectFile, text, values []byte) []engine.Observation {
	s, language := f.s, sourceLanguage(file.name)
	limit := s.options.MaxFindings
	var found, more []engine.Observation
	switch {
	case language == "go":
		found, _, _ = scanGoSource(s.ctx, values, limit)
	case language == "javascript" && !strings.HasSuffix(strings.ToLower(file.name), ".jsx"):
		found, _, _ = s.scanScript(values, limit)
		found, _ = s.withMoreScript(values, found, limit)
		more = s.options.Rules.scan(s.ctx, "javascript", values, limit)
	case language == "python":
		found, _, _ = boundedSource(withPythonFile(s.ctx, s.python, file.name), language)(values, limit)
	default:
		found, _, _ = boundedSource(s.ctx, language)(values, limit)
	}
	observations, inventory, curves := splitInventory(found)
	observations, inventory, named, _ := s.withNames(text, values, language, observations, inventory, curves, limit)
	return slices.Concat(observations, more, inventory, named)
}

// report puts what the calls show into the lists of the scanner.
func (f *callFollower) report(shown map[int]*calledFile) {
	s := f.s
	var counted, listed, named []engine.Observation
	countedAt, listedAt := 0, 0
	left := 0
	settled := map[int]bool{} // Names of a choice that are there with the calls that lead to them.
	for at := range s.project.files {
		info, file := &s.project.files[at], shown[at]
		if file == nil {
			continue
		}
		for i := info.found[1][0]; i < info.found[1][1]; i++ {
			settled[i] = s.names[i].OneOfSeveral && file.gone[keyOf(s.names[i])]
		}
		counted = append(counted, s.run.Observations[countedAt:info.found[0][0]]...)
		listed = append(listed, s.inventory[listedAt:info.found[2][0]]...)
		countedAt, listedAt = info.found[0][1], info.found[2][1]
		first, firstListed := len(counted), len(listed)

		var fresh []engine.Observation
		more := 0 // Of those that count.
		for _, key := range file.order {
			one := file.fresh[key]
			item := one.item
			item.Locator = s.locator(info.name)
			callers := placesIn(one.groups, func(group *callerGroup) *[]callerPlace { return &group.at })
			if len(callers) == 0 {
				callers = placesIn(one.groups, func(group *callerGroup) *[]callerPlace { return &group.open })
			}
			// When a mark takes out all of these, others can still give this one.
			if len(callers) == 0 {
				callers = placesIn(one.others, func(group *callerGroup) *[]callerPlace { return &group.calls })
			}
			if len(callers) == 0 {
				callers = placesIn(one.others, func(group *callerGroup) *[]callerPlace { return &group.open })
			}
			if len(callers) != 0 {
				f.lists(&item, callers)
			} else if len(one.groups) == 0 {
				f.lists(&item, placesIn(file.direct[key], func(group *callerGroup) *[]callerPlace { return &group.calls }))
			} else {
				f.lists(&item, placesIn(slices.Concat(one.groups, one.others), func(group *callerGroup) *[]callerPlace { return &group.ignored }))
				if mark := one.groups[0].mark; !item.Ignored {
					item.Ignored, item.IgnoredBy, item.IgnoreReason, item.IgnoreUntil = true, mark.by, mark.reason, mark.until
				}
			}
			if fresh = append(fresh, item); item.Kind != engine.Inventory && item.Kind != engine.Named {
				more++
			}
		}
		if len(fresh) != 0 {
			if source := f.load(at); source != nil {
				where := s.facts(info.name)
				where.read(s.ctx, source.content, false, fresh)
				for i := range fresh {
					chosen := fresh[i].Choice != nil
					where.annotate(&fresh[i])
					if len(file.fresh[file.order[i]].groups) == 0 {
						continue // It is one of the line itself.
					}
					if !chosen { // Else it is there already.
						fresh[i].MatchKey = engine.GivenBy(fresh[i])
					}
					for _, list := range [][]engine.Observation{s.run.Observations[info.found[0][0]:info.found[0][1]], s.inventory[info.found[2][0]:info.found[2][1]]} {
						for _, item := range list { // What the line shows without the callers.
							if item.Line == fresh[i].Line && (fresh[i].LineKey == "" || item.Algorithm == fresh[i].Algorithm) {
								fresh[i].LineKey = cmp.Or(item.LineKey, item.MatchKey)
							}
						}
					}
				}
			}
		}
		keep := func(items []engine.Observation, counts, all bool) (kept []engine.Observation) {
			for _, item := range items {
				key := keyOf(item)
				if !all && file.gone[key] && !(counts && item.Result == engine.Unknown && !slices.ContainsFunc(fresh, func(one engine.Observation) bool {
					return one.Line == item.Line && one.Kind != engine.Inventory
				})) {
					continue
				}
				callers := slices.Concat(placesIn(file.callers[key], func(group *callerGroup) *[]callerPlace { return &group.at }),
					placesIn(file.direct[key], func(group *callerGroup) *[]callerPlace { return &group.calls }))
				f.lists(&item, callers)
				kept = append(kept, item)
			}
			return kept
		}
		found := s.run.Observations[info.found[0][0]:info.found[0][1]]
		kept := keep(found, true, false)
		room := s.options.MaxFindings - len(counted) - len(s.run.Observations) + countedAt
		if len(kept)+more > room { // Then nothing goes away that has no place for what it becomes.
			kept = keep(found, true, true)
		}
		counted = append(counted, kept...)
		listed = append(listed, keep(s.inventory[info.found[2][0]:info.found[2][1]], false, false)...)
		for _, item := range fresh {
			switch item.Kind {
			case engine.Inventory:
				listed = append(listed, item)
				continue
			case engine.Named:
				named = append(named, item)
				continue
			}
			if len(counted)+len(s.run.Observations)-countedAt >= s.options.MaxFindings {
				left++
				continue
			}
			item.ObservedAt, item.Risks = time.Now().UTC(), engine.Risks(item)
			counted = append(counted, item)
		}
		for _, item := range info.moved { // When no call of the project leads to it, it stays where it was.
			same := func(one engine.Observation) bool {
				return one.Algorithm == item.Algorithm && one.Parameter == item.Parameter && one.Bits == item.Bits
			}
			switch {
			case slices.ContainsFunc(counted[first:], same) || slices.ContainsFunc(listed[firstListed:], same):
			case item.Kind == engine.Inventory:
				listed = append(listed, item)
			case item.Kind == engine.Named:
				named = append(named, item)
			case len(counted)+len(s.run.Observations)-countedAt >= s.options.MaxFindings:
				left++
			default:
				item.ObservedAt, item.Risks = time.Now().UTC(), engine.Risks(item)
				counted = append(counted, item)
			}
		}
		byLine := func(a, b engine.Observation) int { return cmp.Compare(a.Line, b.Line) }
		slices.SortStableFunc(counted[first:], byLine)
		slices.SortStableFunc(listed[firstListed:], byLine)
	}
	s.run.Observations = append(counted, s.run.Observations[countedAt:]...)
	s.inventory = append(listed, s.inventory[listedAt:]...)
	s.run.Number()
	if left != 0 {
		s.run.Limitations = append(s.run.Limitations, fmt.Sprintf("%d findings that the calls of functions of the project show were left out, because the observations budget was reached. Set it with --max-findings.", left))
	}
	// A name that a function is given is used, and not only named.
	spots := map[string][]*callerGroup{}
	for place, groups := range f.writtenAt {
		spots[placeOfLine(s.locator(s.project.files[place.file].name), place.line)] = groups
	}
	kept := s.names[:0]
	for i, item := range s.names {
		used := item.Line > 0 && slices.ContainsFunc(spots[placeOfLine(item.Locator, item.Line)], func(group *callerGroup) bool {
			return slices.ContainsFunc(group.added, func(one engine.Observation) bool {
				return one.Algorithm == item.Algorithm && one.Parameter == item.Parameter && (item.Purpose == "unknown" || item.Purpose == one.Purpose)
			})
		})
		if !settled[i] && !used {
			kept = append(kept, item)
		}
	}
	s.names = append(kept, named...)
	f.listCallers()
}

// placesIn gives the places of these groups in order, each once.
func placesIn(groups []*callerGroup, of func(group *callerGroup) *[]callerPlace) []callerPlace {
	inOrder := func(list []callerPlace) []callerPlace {
		slices.SortFunc(list, func(a, b callerPlace) int { return cmp.Or(a.file-b.file, a.line-b.line) })
		return slices.Compact(list)
	}
	for _, group := range groups {
		if !group.sorted {
			group.at, group.calls, group.ignored, group.open, group.sorted = inOrder(group.at), inOrder(group.calls), inOrder(group.ignored), inOrder(group.open), true
		}
	}
	switch len(groups) {
	case 0:
		return nil
	case 1:
		return *of(groups[0])
	}
	var all []callerPlace
	for _, group := range groups {
		all = append(all, *of(group)...)
	}
	return inOrder(all)
}

// lists keeps the callers of a finding until it is known how many there are.
func (f *callFollower) lists(item *engine.Observation, callers []callerPlace) {
	if len(callers) != 0 {
		f.callers = append(f.callers, callers)
		item.MoreCallers = -len(f.callers)
	}
}

// listCallers writes the callers into the findings. When they are very many in
// all, fewer are listed with each, and the others are counted.
func (f *callFollower) listCallers() {
	most := f.s.options.MaxCallers
	if most <= 0 {
		most = Defaults().MaxCallers
	}
	for most > 1 {
		all := 0
		for _, callers := range f.callers {
			all += min(len(callers), most)
		}
		if all <= f.most {
			break
		}
		most = most / 2
	}
	written := map[*callerPlace][]engine.Caller{} // Findings with the same callers share them.
	for _, list := range [][]engine.Observation{f.s.run.Observations, f.s.inventory, f.s.names} {
		for i := range list {
			item := &list[i]
			if item.MoreCallers >= 0 {
				continue
			}
			callers := f.callers[-item.MoreCallers-1]
			item.MoreCallers = max(0, len(callers)-most)
			callers = callers[:min(len(callers), most)]
			out := written[&callers[0]]
			if len(out) != len(callers) {
				out = make([]engine.Caller, len(callers))
				for i, caller := range callers {
					out[i] = engine.Caller{Locator: f.s.locator(f.s.project.files[caller.file].name), Line: caller.line}
				}
				written[&callers[0]] = out
			}
			item.Callers = out
		}
	}
}
