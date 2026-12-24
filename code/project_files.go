// SPDX-License-Identifier: Apache-2.0

package code

import (
	"cmp"
	"context"
	"go/ast"
	"slices"
	"sort"
	"strings"
)

// This part reads what a file says about the functions of the project itself:
// which ones it has, what it brings in from other files, and what it calls.
// project_calls.go follows the calls from file to file.
//
// It knows Go, Python, JavaScript, TypeScript and C#. Java has a reader of its
// own, see follow_java.go. A name counts only when it is clear what it stands
// for: one that gets two values stands for nothing here.

type projectFile struct {
	name     string
	at       int    // Its place in the index.
	language string // As the token reader names it, so typescript for JavaScript too.
	text     []byte // With the constants of the file in the places that use them.
	masked   []byte
	starts   []bool
	breaks   []int
	where    fileFacts

	top        *projectFunction // The file itself, with the names at its top.
	functions  []*projectFunction
	classes    []*projectClass
	calls      []projectCall
	nodes      []*ast.CallExpr     // In Go, the calls themselves.
	made       []goLiteral         // In Go, Signer{method: sha256.New}.
	handsOn    []ast.Expr          // In Go, names in a list, a return or the value of a field.
	broken     bool                // It cannot be read, as in the middle of a change.
	constants  *constantsHere      // See constantsOf.
	spacesSeen *[2]map[string]bool // See projectNames.spaces.
	goDeclared []ast.Decl          // All that is declared in a file of Go.
	base       int                 // In Go, what the first place in the file counts as.
	content    []byte              // The file as it is.
	lines      [][]byte            // Of the content.
	offered    []byte              // The names in __all__ in Python. It is empty without them, and nil until it was read.
	reader     *valueReader
	exports    map[string]string // In JavaScript: the name for others, and the one in this file.
	wild       []string          // from sizes import * and export * from './sizes'
	pack       string            // The package in Go.
	usings     []string          // The namespaces in C#.
	statics    []string          // The classes of using static.
	instead    []valueFallback   // What functions take for what the caller leaves out.
	tables     map[string]int    // Where the entries of a table start, by its name.
	tableAt    map[string]int    // Where that name stands.
	goTables   map[string]*ast.CompositeLit
	entries    map[string]map[string]string // What these tables have.
	outlined   *projectOutline
	braces     [][2]int                                     // Where a { or a } is, and how many are open after it.
	written    map[string][]projectWrite                    // Where its names get a value, see project_writes.go.
	declared   map[nameInFunction]bool                      // The names that are new in a function.
	again      map[string]map[*projectFunction]bool         // The functions in which a name gets another value further inside.
	away       map[string]bool                              // Which functions it gives away, see givesAway.
	ctx        context.Context                              // Of the scan, for what is read when it is asked for.
	elsewhere  func(class *projectClass, field string) bool // Says if a field gets a value in another place, too. It can be nil.
}

type projectClass struct {
	name     string // Its own name only.
	pack     string // The namespace in C#.
	file     *projectFile
	outer    *projectClass
	function *projectFunction // The function that it is in, or the file.
	bases    []string
	names    map[string]*projectName // Its fields.
	sets     map[string]string       // The name that gives a field its value, as in self.bits = bits.
	maker    *projectFunction        // In Go, the function that fills these fields.
	methods  map[string][]*projectFunction
	from, to int
	shape    bool     // An interface.
	spread   []string // In an object of JavaScript, what it takes over: { ...keys }. It is empty for something without a name.
	like     string   // In Go, the type that this one is written like.
}

type projectFunction struct {
	name       string // Empty for one without a name.
	file       *projectFile
	class      *projectClass
	outer      *projectFunction
	parameters []projectParameter
	names      map[string]*projectName
	changed    map[string]int // How often its names get a value in its body, as in bits = 4096.
	from, body int            // Where it starts, and where its body does.
	to         int
	gives      string                  // The type of what it gives back.
	results    map[string]*projectName // What it returns, under the empty name.
	node       *ast.FuncDecl           // In Go.
	builds     bool                    // It makes an object of its class.
	bound      bool                    // In Python and Go, it needs an object of its class.
	extends    bool                    // In C#, the object is its first parameter: this byte[] data.
	receiver   string                  // In Go, the name of the object.
	decorators []string                // In Python, those that can give it other arguments than the caller does.
	isWrapped  *bool                   // See projectNames.wrapped.
	property   bool                    // In Python, it is used without a call.
	patterns   [][2]int                // In JavaScript, where it takes an object apart.

	takesInstead map[string]valueFallback
}

type projectParameter struct {
	name     string
	outside  string // In { bits: size }, the name for the caller.
	typed    string
	value    string // What it is without an argument, when that is plain.
	valueAt  int    // Where it is written.
	raw      string // The same for a text that says nothing about a method on its own.
	empty    bool   // Without an argument it is None, null or {}.
	optional bool
	rest     bool               // It takes all that are left.
	parts    []projectParameter // { bits, curve }
	field    bool               // In TypeScript it is a field too: private bits: number
	taken    []projectParameter // const { bits, curve } = options, in the function.
}

// A projectName is what a name stands for. Only one of its parts is set.
type projectName struct {
	path, name string // It comes from this module. The name * is the module itself.
	holds      string // A call such as Signer(), or another name.
	typed      string
	function   *projectFunction
	class      *projectClass
	in         *projectFunction // Where a field gets what it holds: self.keys = keys.
	unclear    bool
	object     int // In JavaScript, the place after the { of an object that it is.
}

type projectCall struct {
	callee   string // Such as keys.make, or Signer().sign.
	made     bool   // new Signer()
	function *projectFunction
	class    *projectClass // The class that it is in.
	start    int           // Where the last word of its name is.
	open     int           // Where its arguments start.
}

const (
	projectBrackets = 1 << 10 // Brackets in brackets. In deeper ones no name is followed.
	longestCallee   = 200     // Of what comes before the last name. The name itself can be longer.
	projectBases    = 32      // Classes that one is made from, and those above them.
	parameterBytes  = 1 << 13
	longestKey      = 40
)

func (file *projectFile) line(at int) int { return 1 + sort.SearchInts(file.breaks, at) }

// A nesting finds the parts of a file that a place is in, such as functions.
type nesting struct {
	spans [][2]int // By their start.
	up    []int    // The one around each, or -1.
}

func newNesting(spans [][2]int) nesting {
	list := nesting{spans, make([]int, len(spans))}
	var open []int
	for i, span := range spans {
		for len(open) != 0 && spans[open[len(open)-1]][1] <= span[0] {
			open = open[:len(open)-1]
		}
		if list.up[i] = -1; len(open) != 0 {
			list.up[i] = open[len(open)-1]
		}
		open = append(open, i)
	}
	return list
}

// touching gives those with something between two places, the last ones first.
func (n nesting) touching(from, to int) (list []int) {
	i := sort.Search(len(n.spans), func(i int) bool { return n.spans[i][0] > to }) - 1
	for ; i >= 0 && n.spans[i][0] >= from; i-- {
		list = append(list, i)
	}
	for ; i >= 0; i = n.up[i] {
		if n.spans[i][1] > from {
			list = append(list, i)
		}
	}
	return list
}

// A projectOutline has the functions and classes of a file by their start.
type projectOutline struct {
	functions              []*projectFunction
	classes                []*projectClass
	makers                 [][]*projectFunction // Of each class, those that make an object.
	inFunctions, inClasses nesting
}

func (file *projectFile) outline() *projectOutline {
	if file.outlined == nil {
		out := &projectOutline{functions: slices.Clone(file.functions)}
		for _, class := range file.classes {
			if class.to != 0 {
				out.classes = append(out.classes, class)
			}
		}
		slices.SortStableFunc(out.functions, func(a, b *projectFunction) int { return cmp.Or(a.from-b.from, b.to-a.to) })
		slices.SortStableFunc(out.classes, func(a, b *projectClass) int { return cmp.Or(a.from-b.from, b.to-a.to) })
		spans := make([][2]int, len(out.functions))
		for i, one := range out.functions {
			spans[i] = [2]int{one.from, one.to}
		}
		out.inFunctions = newNesting(spans)
		spans = make([][2]int, len(out.classes))
		for i, one := range out.classes {
			spans[i] = [2]int{one.from, one.to}
			out.makers = append(out.makers, slices.DeleteFunc(sortedMethods(one), func(function *projectFunction) bool { return !function.builds }))
		}
		out.inClasses = newNesting(spans)
		file.outlined = out
	}
	return file.outlined
}

// between gives the functions that start between two places.
func (o *projectOutline) between(from, to int) []*projectFunction {
	first := sort.Search(len(o.functions), func(i int) bool { return o.functions[i].from >= from })
	last := sort.Search(len(o.functions), func(i int) bool { return o.functions[i].from >= to })
	return o.functions[first:max(first, last)]
}

// functionAt gives the innermost function around a place.
func (file *projectFile) functionAt(at int) *projectFunction {
	out := file.outline()
	if list := out.inFunctions.touching(at, at); len(list) != 0 {
		return out.functions[list[0]]
	}
	return file.top
}

// classAt gives the innermost class around a place.
func (file *projectFile) classAt(at int) *projectClass {
	out := file.outline()
	if list := out.inClasses.touching(at, at); len(list) != 0 {
		return out.classes[list[0]]
	}
	return nil
}

// give keeps what a name stands for. A second meaning takes the first one away.
func give(names map[string]*projectName, name string, what projectName) {
	known := names[name]
	same := known != nil && *known == what
	if known != nil && known.in != what.in { // The same call in another method gives the same.
		other := what
		other.in = known.in
		same = *known == other && strings.Contains(what.holds, "(")
	}
	switch {
	case known == nil:
		names[name] = &what
	case same || known.typed != "" && what.holds != "": // Its type stays.
	case known.holds != "" && what.typed != "":
		*known = what
	default:
		*known = projectName{unclear: true}
	}
}

func newProjectFunction(file *projectFile, name string, outer *projectFunction, class *projectClass, from int) *projectFunction {
	return &projectFunction{name: name, file: file, outer: outer, class: class, from: from, body: from, to: len(file.text), names: map[string]*projectName{}}
}

// readProjectFile reads one file. It gives nothing when the time is over. In Go,
// packs gives the name of a package, which its folder does not have to have.
func readProjectFile(ctx context.Context, name, language string, text []byte, packs func(place string) string) *projectFile {
	file := &projectFile{name: name, language: language, text: text, exports: map[string]string{}, ctx: ctx}
	file.breaks = sourceLineBreaks(ctx, text)
	file.top = newProjectFunction(file, "", nil, nil, 0)
	if language == "go" {
		file.readGo(ctx, packs)
	} else {
		file.masked, file.starts = sourceMask(ctx, text, language)
		if file.masked == nil {
			return nil
		}
		reader := projectReader{sourceCursor: file.cursor(ctx, 0), file: file}
		reader.values = newValueReader(reader.sourceCursor, text)
		reader.read()
	}
	if ctx.Err() != nil {
		return nil
	}
	return file
}

func (file *projectFile) cursor(ctx context.Context, at int) sourceCursor {
	return sourceCursor{text: file.masked, code: file.starts, language: file.language, optional: file.language == "typescript", pos: at,
		work: &parseWork{ctx: ctx}, long: map[int]int{}}
}

// A projectTarget is the name that gets the value that comes next.
type projectTarget struct {
	free  bool                    // It has no type that lasts, whatever stood there.
	names map[string]*projectName // Nil for nothing.
	name  string
	typed string
	class *projectClass // Whose field it is.
	in    *projectFunction
}

func (t projectTarget) give(what projectName) {
	if t.class != nil {
		holds := what.holds
		if _, twice := t.class.sets[t.name]; twice || strings.ContainsAny(holds, "().") {
			holds = "" // Nothing that a caller gives.
		}
		if t.class.sets == nil {
			t.class.sets = map[string]string{}
		}
		t.class.sets[t.name] = holds
	}
	if t.names == nil || t.typed != "" {
		return
	}
	if known := t.names[t.name]; t.free && known != nil && known.typed != "" && what.holds != known.typed+"()" {
		what = projectName{unclear: true}
	}
	if what.holds != "" && t.class != nil {
		what.in = t.in
	}
	give(t.names, t.name, what)
}

// A projectBracket is one that is open, with what is around the text in it.
type projectBracket struct {
	kind     byte
	start    int
	callee   string // Of the call whose arguments it holds.
	call     int    // The place of that call in the list, or -1.
	target   projectTarget
	function *projectFunction
	class    *projectClass
	pack     string
	direct   bool               // Members of the class stand right in it.
	object   bool               // It is an object such as { make() {} }.
	inline   []*projectFunction // Arrow functions without { that started here.
	head     string             // What can be a function, by its name.
	heads    bool
	method   bool
	static   bool
	gives    string
	named    projectTarget // The name that gets the function.
	pattern  bool          // It can hold the parameters of an arrow function.
	changes  []string      // The names in it that get a value, when it does not.
	declares bool          // What r.declares was.
	marks    bool          // It belongs to a decorator: @Module({ ... }).
}

// A projectBlock is a block of Python.
type projectBlock struct {
	indent   int
	function *projectFunction
	class    *projectClass
	own      bool // The block is the whole body of this function or class.
}

type projectReader struct {
	sourceCursor
	file   *projectFile
	values *valueReader

	open             []projectBracket
	before, previous sourceToken
	last             string // The word before this token, or nothing.
	name             string // The whole name that ended last, as in self.key.
	nameEnd          int
	target           projectTarget // What gets the value that starts here.
	chain            string        // The call that ended last: Signer().
	chainTarget      projectTarget
	pendingClass     *projectClass
	pendingFunction  *projectFunction
	pendingPack      string
	declares         bool // After const, let and var.
	exporting        bool
	hidden           int // Names that the reader made up.
	starting         int // In C#, where the value of a field starts, or 0.
	closed           int // Where the bracket started that ended last.
	task             string
	taskEnd          int

	// In Python.
	blocks     []projectBlock
	pending    *projectBlock
	starts     bool // A new line comes.
	first      bool // The next token starts a statement.
	targets    []string
	decorators []string
	decorated  []string // The same with all of their names.
	loop       bool
}

func (r *projectReader) read() {
	r.open = []projectBracket{{call: -1, function: r.file.top}}
	r.blocks = []projectBlock{{function: r.file.top}}
	r.starts, r.first = true, true
	r.previous = sourceToken{kind: ';'}
	for {
		token := r.next()
		if token.kind == 0 {
			break
		}
		keep := false // The value of the target goes on.
		switch r.language {
		case "python":
			token, keep = r.python(token)
		case "csharp":
			token, keep = r.csharp(token)
		default:
			token, keep = r.script(token)
		}
		if !keep {
			r.target = projectTarget{}
		}
		if token.kind != wordToken {
			r.last = ""
		}
		r.before, r.previous = r.previous, token
	}
}

func (r *projectReader) top() *projectBracket { return &r.open[len(r.open)-1] }

// around is the function that the reader is in now.
func (r *projectReader) around() *projectFunction {
	if r.language == "python" {
		if r.pending != nil && !r.starts && r.pending.function != nil {
			return r.pending.function
		}
		return r.blocks[len(r.blocks)-1].function
	}
	top := r.top()
	if n := len(top.inline); n != 0 {
		return top.inline[n-1]
	}
	if r.pendingFunction != nil {
		return r.pendingFunction // : base(bits)
	}
	return top.function
}

// call notes a call whose ( comes next, and opens the bracket.
func (r *projectReader) call(callee string, token sourceToken, target projectTarget, made bool) projectBracket {
	open := r.peek()
	block := projectBracket{kind: '(', start: open.start, callee: callee, call: -1, target: target}
	if last := strings.LastIndexByte(callee, '.'); last > longestCallee { // services.AddKeys().With(...) and so on.
		callee = unnamed + callee[last:]
	}
	if callee != "" {
		block.call = len(r.file.calls)
		r.file.calls = append(r.file.calls, projectCall{callee: callee, made: made, function: r.around(), class: r.classHere(), start: token.start, open: open.end})
	}
	return block
}

// classHere is the class that the reader is in now.
func (r *projectReader) classHere() *projectClass {
	if r.language != "python" {
		return r.top().class
	}
	if last := r.blocks[len(r.blocks)-1]; last.class != nil {
		return last.class
	}
	return classAround(r.around())
}

// push opens a bracket. What is inside it is in the same function and class.
func (r *projectReader) push(block projectBracket) {
	top := r.top()
	if block.function == nil {
		if block.function = top.function; len(top.inline) != 0 {
			block.function = top.inline[len(top.inline)-1]
		}
		if r.language == "python" {
			block.function = r.around()
		}
	}
	if block.class == nil {
		block.class = top.class
	}
	if block.pack == "" {
		block.pack = top.pack
	}
	block.declares, r.declares = r.declares, false
	r.open = append(r.open, block)
}

// ended closes the arrow functions that have no brackets of their own.
func (r *projectReader) ended(at int) {
	top := r.top()
	for _, function := range top.inline {
		function.to = at
	}
	top.inline = nil
}

// pop closes a bracket and gives it.
func (r *projectReader) pop(token sourceToken) (projectBracket, bool) {
	if len(r.open) == 1 {
		return projectBracket{}, false
	}
	r.ended(token.start)
	block := r.open[len(r.open)-1]
	r.open = r.open[:len(r.open)-1]
	r.declares, r.closed = block.declares, block.start
	return block, true
}

// afterCall is what follows a call whose ) was read: more of the name, or the
// end of the value.
func (r *projectReader) afterCall(block projectBracket) {
	r.chain = ""
	if block.callee == "" {
		return
	}
	if next := r.peek(); next.kind == '.' || next.kind == '(' {
		r.chain, r.chainTarget = block.callee+"()", block.target
	} else if block.target.names != nil {
		if r.valueEnds() {
			block.target.give(projectName{holds: block.callee + "()"})
		} else {
			block.target.give(projectName{unclear: true})
		}
	}
}

// valueEnds says if nothing more belongs to the value before this place.
func (r *projectReader) valueEnds() bool {
	next := r.peek()
	switch next.kind {
	case 0, ';', ',', ')', ']', '}', lineToken:
		return true
	case wordToken:
		return r.language == "typescript" && r.newLine(next)
	}
	return false
}

// compound says if this = ends a sign such as *= after the name before it.
func (r *projectReader) compound(token sourceToken) bool {
	at := token.start
	for at > 0 && token.start-at < 3 && strings.IndexByte("+-*/%&|^<>?@:", r.text[at-1]) >= 0 {
		at--
	}
	if at == token.start || !assignments[string(r.text[at:token.end])] || r.follows(token, '=') || r.follows(token, '>') {
		return false
	}
	for at > 0 && r.blank(at-1, true) {
		at--
	}
	return r.name != "" && r.nameEnd == at
}

// newLine says if a token is on another line than the end of the one before,
// which can be the one that is read now.
func (r *projectReader) newLine(token sourceToken) bool {
	for at := token.start - 1; at >= 0 && r.blank(at, true); at-- {
		if r.text[at] == '\n' || r.text[at] == '\r' {
			return true
		}
	}
	return false
}

// newFunction starts a function in what is around it now.
func (r *projectReader) newFunction(name string, class *projectClass, from int) *projectFunction {
	outer := r.around()
	function := newProjectFunction(r.file, name, outer, class, from)
	r.file.functions = append(r.file.functions, function)
	return function
}

// returned is where the value after return goes.
func (r *projectReader) returned() projectTarget {
	function := r.around()
	if function == r.file.top {
		return projectTarget{}
	}
	if function.results == nil {
		function.results = map[string]*projectName{}
	}
	return projectTarget{names: function.results}
}

// takes keeps the parameters of a function as names of its own.
func (function *projectFunction) takes(list []projectParameter) {
	function.parameters = list
	for _, one := range list {
		if one.name != "" {
			give(function.names, one.name, projectName{typed: one.typed, unclear: one.typed == ""})
		}
		for _, part := range one.parts {
			give(function.names, part.name, projectName{unclear: true})
		}
	}
}

func (r *projectReader) newClass(name string, from int) *projectClass {
	class := &projectClass{name: name, file: r.file, function: r.around(), from: from, to: len(r.text),
		names: map[string]*projectName{}, methods: map[string][]*projectFunction{}}
	r.file.classes = append(r.file.classes, class)
	return class
}

// made gives a name that no code can have, for what has none.
func (r *projectReader) made() string {
	r.hidden++
	return "\x00" + strings.Repeat("+", r.hidden%64) + string(rune('0'+r.hidden/64%1000))
}

// parameterList reads what is between the brackets of a function, and moves
// past its ).
func (r *projectReader) parameterList(c *sourceCursor) ([]projectParameter, bool) {
	limited, left := c.limited, c.left
	c.limited, c.left = true, parameterBytes
	defer func() { c.limited, c.left = limited, left }()
	var list []projectParameter
	for {
		if c.accept(')') {
			return list, true
		}
		one, ending := r.parameter(c, ")")
		if ending == 0 {
			return nil, false
		}
		if (one.name != "" || one.parts != nil) && !(one.name == "this" && c.language == "typescript") { // this: void
			list = append(list, one)
		}
		if ending == ')' {
			return list, true
		}
	}
}

var parameterWords = map[string]map[string]bool{
	"typescript": wordSet("public private protected readonly override"),
	"csharp":     wordSet("this ref out in params scoped readonly"),
	"python":     {},
}

// parameter reads one parameter and the sign after it.
func (r *projectReader) parameter(c *sourceCursor, closing string) (one projectParameter, ending byte) {
	typed, words, depth := "", 0, 0
	inType := false
	for {
		token := c.next()
		if depth == 0 {
			if token.kind == ',' || token.kind == closing[0] {
				return one, token.kind
			}
			switch {
			case token.kind == '=' && c.assigns(token):
				one.optional = true
				r.defaultOf(&one, *c, closing[0])
				inType = true // Nothing more says something about it.
				continue
			case token.kind == ':' && c.language != "csharp":
				if c.language == "typescript" && one.name == "" && one.parts == nil {
					return one, 0
				}
				inType = true
				look := *c
				if type_ := look.next(); type_.kind == wordToken {
					name, _, _ := look.dotted(type_)
					if next := look.peek().kind; next == ',' || next == closing[0] || next == '=' {
						one.typed = name
					}
				} else if text, quoted := look.literal(type_); quoted {
					one.typed = text // key: "Signer" in Python
				}
				continue
			case inType:
			case token.kind == '?':
				one.optional = true
				continue
			case token.kind == '*' || token.kind == '.' && c.language == "typescript":
				one.rest = true
				continue
			case token.kind == '{' && c.language == "typescript" && one.name == "":
				for {
					if c.accept('}') {
						break
					}
					part, end := r.part(c)
					if end == 0 {
						return one, 0
					}
					if part.name != "" {
						one.parts = append(one.parts, part)
					}
					if end == '}' {
						break
					}
				}
				if one.parts == nil {
					one.parts = []projectParameter{}
				}
				continue
			case token.kind == wordToken:
				word := c.word(token)
				if parameterWords[c.language][word] && c.peek().kind != ',' && c.peek().kind != closing[0] && c.peek().kind != ':' {
					one.field = c.language == "typescript"
					one.rest = one.rest || word == "params"
					continue
				}
				if c.language == "csharp" {
					name, _, _ := c.dotted(token)
					if words++; words > 1 {
						one.typed = typed
					}
					one.name, typed = name, name
				} else if one.name == "" {
					one.name = word
				}
				continue
			}
		}
		switch token.kind {
		case 0:
			return one, 0
		case ';':
			if depth == 0 { // Not in { bits: number; label: string }.
				return one, 0
			}
		case '(', '[', '{':
			if depth++; c.language == "csharp" && token.kind == '[' {
				typed = ""
			}
		case ')', ']', '}':
			depth--
		case '<':
			if c.language != "python" && inType || c.language == "csharp" {
				depth++
			}
			typed = ""
		case '>':
			if depth > 0 && (c.language != "python" && inType || c.language == "csharp") && c.text[max(0, token.start-1)] != '=' {
				depth--
			}
		}
		if depth < 0 {
			return one, 0
		}
	}
}

// defaultOf reads the value that a parameter has without an argument.
func (r *projectReader) defaultOf(one *projectParameter, c sourceCursor, closing byte) {
	ends := func(c *sourceCursor) bool { return c.peek().kind == ',' || c.peek().kind == closing }
	one.valueAt = c.peek().start
	if look := c; true {
		if text, known := r.values.value(&look); known && ends(&look) {
			one.value = text
			return
		}
	}
	if look := c; emptyValue(&look) && ends(&look) {
		one.empty = true
		return
	}
	one.raw = rawText(&c)
	if !ends(&c) {
		one.raw = ""
	}
}

// rawText reads a short text such as "1.2", which can be the key of a table.
func rawText(c *sourceCursor) string {
	token := c.next()
	if text, plain := c.literal(token); plain && len(text) <= longestKey {
		return c.word(token)
	}
	return ""
}

// part reads one name in { bits, curve: name = 'P-256', ...others }.
func (r *projectReader) part(c *sourceCursor) (one projectParameter, ending byte) {
	first := c.next()
	for first.kind == '.' {
		first, one.rest = c.next(), true
	}
	if first.kind != wordToken && first.kind != stringToken {
		return one, 0
	}
	one.outside = strings.Trim(c.word(first), `"'`)
	one.name = one.outside
	if c.accept(':') {
		if c.peek().kind != wordToken { // { key: { bits } }
			depth := 0
			for {
				token := c.next()
				switch token.kind {
				case 0:
					return one, 0
				case '(', '[', '{':
					depth++
				case ')', ']', '}':
					if depth--; depth < 0 {
						return projectParameter{}, token.kind
					}
				case ',':
					if depth == 0 {
						return projectParameter{}, ','
					}
				}
			}
		}
		one.name = c.word(c.next())
	}
	if next := c.peek(); next.kind == '=' && c.assigns(next) {
		c.next()
		one.optional = true
		r.defaultOf(&one, *c, '}')
	}
	for depth := 0; ; {
		switch token := c.next(); token.kind {
		case 0:
			return one, 0
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth--; depth < 0 {
				return one, token.kind
			}
		case ',':
			if depth == 0 {
				return one, ','
			}
		}
	}
}
