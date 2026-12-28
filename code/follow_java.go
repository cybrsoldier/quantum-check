// SPDX-License-Identifier: Apache-2.0

package code

import (
	"context"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

// Many Java projects have one class that makes every cipher and signature,
// as in Keys.signature(String name) { return Signature.getInstance(name); },
// and name the method somewhere else, as in Keys.signature("Ed25519").
//
// Each Java file is read once more while the scan goes through the folder, and
// only small facts of it are kept: its classes, its text constants, and the
// calls with a text or a plain name. At the end the calls are followed: a
// parameter that reaches getInstance makes its method a helper, and a call of
// a helper with a method that is written out is a finding.
//
// A name is followed only when it is clear what it stands for. An object whose
// type is not known, two classes of one name, or a parameter that gets another
// value ends it.

const (
	followedCalls  = 20 // Calls that are kept for each finding there is room for.
	followedRounds = 6  // Helpers that call helpers, and so on.
	followedKinds  = 4  // Library calls that one parameter can reach.
	followedDepth  = 16 // Brackets in brackets in an argument.
	followedNames  = 8  // Classes above a class, and classes around it.
	followedSame   = 64 // Methods of one name in a class.
)

const constructor = "<init>"

// javaSinks are the classes whose getInstance takes the name of a method.
var javaSinks = func() map[string]bool {
	sinks := wordSet("java.security.MessageDigest javax.crypto.Mac javax.crypto.SecretKeyFactory")
	for class := range javaClasses {
		sinks[class] = true
	}
	return sinks
}()

type javaFile struct {
	locator  string
	kotlin   bool // It was written as Java first.
	where    fileFacts
	pack     string
	imports  map[string]string // Class by its short name.
	statics  map[string]string // Class by the name of a static member.
	wild     []string          // Packages, and classes for their static members.
	declares map[string]bool   // Short names of its classes.
}

type javaType struct {
	name      string // With its package and the classes around it.
	above     string // The class it extends, as it is written.
	file      *javaFile
	outer     *javaType
	depth     int // Classes around it.
	enum      bool
	whole     bool // It stands for a file of Kotlin, with the functions outside of its classes.
	open      bool // A second class of this name was found.
	constants map[string]string
	fields    map[string]*javaField
	methods   map[string][]*javaMethod
	holds     map[string]bool // Names of its fields.
	start     *javaMethod     // What is declared where the class gives its fields a value.
}

// A javaField can hold what a constructor is given.
type javaField struct {
	from  []javaParameter
	other bool // It also gets another value.
}

type javaParameter struct {
	method *javaMethod
	place  int
}

type javaMethod struct {
	class  *javaType
	names  []string
	text   []bool          // The parameter is a String.
	spare  []bool          // It has a value when the call gives none, in Kotlin.
	other  map[string]bool // Names that it declares, or that get another value.
	inner  map[string]bool // Methods that are declared inside it.
	reach  map[int][]javaReach
	builds bool // It is a constructor.
	hidden bool // It is private.
	object bool // In Kotlin, the first parameter is the object that it is called on.
}

// A javaReach is a call of the library that a parameter gets to.
type javaReach struct{ class, place string }

type javaArgument struct {
	text  string
	plain bool   // A text in quotes.
	name  bool   // A name such as algorithm, this.algorithm or Names.RSA.
	of    string // In Kotlin, the parameter that it names.
}

type javaCall struct {
	file      *javaFile
	class     *javaType
	method    *javaMethod
	callee    string
	arguments []javaArgument
	line      int
}

// javaFollower holds the facts of one scan.
type javaFollower struct {
	types map[string]*javaType
	alone map[string]*javaType // The class of a function of Kotlin that is in no class, by its name with the package.
	loose map[string]*javaType // The same for constants.
	named map[string]bool      // Methods of classes that take a text.
	calls []javaCall
	room  int
	full  bool
}

// methodWords are in the names that Java has for methods.
var methodWords = strings.Fields("RSA DSA DH EC ED X25519 X448 XDH DIFFIE SHA MD5 AES DES RC2 RC4 HMAC CHACHA POLY KEM KYBER DILITHIUM SPHINCS LMS HSS XMSS ML- FALCON BLOWFISH PBKDF RIJNDAEL")

func namesMethod(text string) bool {
	if len(text) > 64 {
		return false
	}
	text = strings.ToUpper(text)
	return slices.ContainsFunc(methodWords, func(word string) bool { return strings.Contains(text, word) })
}

// A javaScope is a pair of { }.
type javaScope struct {
	class  *javaType
	method *javaMethod
	body   bool // Right inside it are the members of the class.
}

type javaReader struct {
	sourceCursor
	follower *javaFollower
	file     *javaFile
	content  []byte
	breaks   []int // Of the lines, once there is a call to keep.
	scopes   []javaScope
	next     *javaScope // What the next { opens.
	group    []string   // The names alone in a ( ), as in (a, b) -> ...

	static, final, private, given bool // In a member: its modifiers, and if it has a value.
}

// read keeps the facts of one file. where is called only when there is a call
// that could become a finding.
func (f *javaFollower) read(ctx context.Context, content []byte, locator string, kotlin bool, where func(lines []int) fileFacts) {
	masked, starts := sourceMask(ctx, content, "java")
	if ctx.Err() != nil || masked == nil {
		return
	}
	r := javaReader{
		sourceCursor: sourceCursor{text: masked, code: starts, language: "java", work: &parseWork{ctx: ctx}, long: map[int]int{}},
		follower:     f, content: content,
		file: &javaFile{locator: locator, kotlin: kotlin, imports: map[string]string{}, statics: map[string]string{}, declares: map[string]bool{}},
	}
	first := len(f.calls)
	r.walk()
	if len(f.calls) == first {
		return
	}
	var lines []int
	for _, call := range f.calls[first:] {
		lines = append(lines, call.line)
	}
	r.file.where = where(lines)
}

func (r *javaReader) top() javaScope {
	if len(r.scopes) == 0 {
		return javaScope{}
	}
	return r.scopes[len(r.scopes)-1]
}

func (r *javaReader) member() {
	r.static, r.final, r.private, r.given, r.next = false, false, false, false, nil
}

func (r *javaReader) walk() {
	previous := sourceToken{kind: ';'}
	last := ""
	for {
		token := r.sourceCursor.next()
		word := ""
		switch token.kind {
		case 0:
			return
		case '@':
			r.annotation()
			continue // The word before it still comes before what follows.
		case '{':
			scope := r.top()
			scope.body = false
			if r.next != nil {
				scope = *r.next
			}
			r.scopes = append(r.scopes, scope)
			r.member()
		case '}':
			r.scopes = r.scopes[:max(0, len(r.scopes)-1)]
			r.member()
		case ';':
			r.member()
		case '=':
			r.given = r.given || r.assigns(token)
		case '(':
			r.group = nil
		case ')':
			if next := r.peek(); len(r.group) != 0 && next.kind == '-' && r.follows(next, '>') {
				for _, name := range r.group {
					r.top().around().other[name] = true
				}
			}
			r.group = nil
		case wordToken:
			word = r.word(token)
			token = r.see(token, word, last, previous)
		}
		previous, last = token, word
	}
}

// around is the method that a place is in, or the start of its class.
func (s javaScope) around() *javaMethod {
	switch {
	case s.method != nil:
		return s.method
	case s.class == nil:
		return &javaMethod{other: map[string]bool{}, inner: map[string]bool{}}
	case s.class.start == nil:
		s.class.start = &javaMethod{other: map[string]bool{}, inner: map[string]bool{}}
	}
	return s.class.start
}

// near looks at what follows, but not far, so that a file with nothing but open
// brackets is still quick to read.
func (r *javaReader) near() sourceCursor {
	look := r.sourceCursor
	look.limited, look.left = true, 4*argumentBytes
	return look
}

// take goes on from where a look ahead ended.
func (r *javaReader) take(look sourceCursor) {
	look.limited, look.left = false, 0
	r.sourceCursor = look
}

// annotation moves past @Name(...), whose texts say nothing about calls.
func (r *javaReader) annotation() {
	if look := r.sourceCursor; look.acceptWord("interface") || r.peek().kind != wordToken {
		return
	}
	r.dotted(r.sourceCursor.next())
	if r.accept('(') {
		for depth := 1; depth > 0; {
			switch r.sourceCursor.next().kind {
			case 0:
				return
			case '(':
				depth++
			case ')':
				depth--
			}
		}
	}
}

func (r *javaReader) see(token sourceToken, word, last string, previous sourceToken) sourceToken {
	scope := r.top()
	if scope.class == nil {
		switch {
		case word == "package" && r.peek().kind == wordToken:
			r.file.pack, _, _ = r.dotted(r.sourceCursor.next())
			return token
		case word == "import":
			r.imported()
			return token
		}
	}
	if previous.kind != '.' && (word == "class" || word == "interface" || word == "enum" || word == "record") && r.declared(word) {
		return token
	}
	if scope.class == nil {
		return token
	}
	if scope.body && !r.given {
		switch word {
		case "static":
			r.static = true
		case "final":
			r.final = true
		case "private":
			r.private = true
		case "String":
			r.constant(scope.class)
		default:
			switch next := r.peek().kind; {
			case next == '(' && previous.kind != '.':
				r.signature(scope.class, token, word, last)
			case (next == ';' || next == '=' || next == ',') && (previous.kind == wordToken || previous.kind == '>' || previous.kind == ']' || previous.kind == ','):
				if scope.class.holds == nil {
					scope.class.holds = map[string]bool{}
				}
				scope.class.holds[word] = true
			}
		}
		return token
	}
	name, _, owner := r.dotted(token)
	next := r.peek()
	declares := name == word && (previous.kind == wordToken && !notDeclaring[last] && last != "instanceof" || previous.kind == '>' || previous.kind == ']')
	switch {
	case next.kind == '(' && declares && r.hasBody():
		scope.around().inner[name] = true // A method in a method, or of new Name() { ... }.
	case next.kind == '(' && previous.kind != '.':
		if last == "new" {
			name = "new " + name
		}
		r.call(scope, name, owner)
	case previous.kind == '.':
	case scope.method != nil && r.assigns(next):
		r.assignment(scope, name, last, previous)
	case declares || next.kind == '-' && r.follows(next, '>'):
		scope.around().other[name] = true // It declares a name of its own.
	case name == word && (previous.kind == '(' || previous.kind == ',') && (next.kind == ',' || next.kind == ')'):
		r.group = append(r.group, name)
	}
	return sourceToken{kind: wordToken, start: token.start, end: next.start}
}

// hasBody says if the { of a method comes after the brackets that are next.
func (r *javaReader) hasBody() bool {
	look := r.near()
	look.next()
	for depth := 1; depth > 0; {
		switch look.next().kind {
		case 0:
			return false
		case '(':
			depth++
		case ')':
			depth--
		}
	}
	return look.peek().kind == '{' || look.acceptWord("throws")
}

func (r *javaReader) imported() {
	static := r.acceptWord("static")
	if r.peek().kind != wordToken {
		return
	}
	path, name, _ := r.dotted(r.sourceCursor.next())
	switch all := r.accept('.') && r.accept('*'); {
	case all:
		r.file.wild = append(r.file.wild, path)
	case static:
		r.file.statics[name] = strings.TrimSuffix(path, "."+name)
	default:
		r.file.imports[name] = path
	}
}

// declared reads class Name extends Other up to its {.
func (r *javaReader) declared(kind string) bool {
	look := r.near()
	if look.peek().kind != wordToken {
		return false
	}
	name := look.word(look.next())
	if next := look.peek().kind; kind == "record" && next != '(' && next != '<' {
		return false // A name such as record is allowed for anything else.
	}
	above := ""
	for depth := 0; look.peek().kind != '{' || depth > 0; {
		token := look.next()
		switch token.kind {
		case 0, ';', '=', '}':
			return false
		case '(', '<':
			depth++
		case ')', '>':
			depth--
		case wordToken:
			word := look.word(token)
			if word == "class" {
				return false
			}
			if depth == 0 && word == "extends" && kind == "class" && look.peek().kind == wordToken {
				above, _, _ = look.dotted(look.next())
			}
		}
	}
	r.take(look)
	outer := r.top()
	class := &javaType{name: name, above: above, file: r.file, outer: outer.class, enum: kind == "enum",
		constants: map[string]string{}, fields: map[string]*javaField{}, methods: map[string][]*javaMethod{}}
	if outer.class != nil {
		class.depth = outer.class.depth + 1
	}
	switch {
	case class.depth > followedNames: // Its whole name would be very long.
	case outer.class != nil:
		class.name = outer.class.name + "." + name
		if outer.class.whole {
			class.name = strings.TrimPrefix(r.file.pack+"."+name, ".") // In Kotlin it stands beside the functions.
		}
		if !outer.body {
			class.name += " " // A class inside a method has no name for others.
		}
	case r.file.pack != "":
		class.name = r.file.pack + "." + name
	}
	class.whole = r.file.kotlin && outer.class == nil
	r.file.declares[name] = true
	if kind == "interface" {
		class.constants[""] = "" // All its fields are constants.
	}
	if class.depth > followedNames {
		class.open = true
	} else if known := r.follower.types[class.name]; known != nil {
		known.open, class.open = true, true
	} else {
		r.follower.types[class.name] = class
	}
	r.next = &javaScope{class: class, body: true}
	return true
}

// constant reads String NAME = "text"; as a member of a class.
func (r *javaReader) constant(class *javaType) {
	look := r.sourceCursor
	if look.peek().kind != wordToken {
		return
	}
	name := look.word(look.next())
	if !look.accept('=') {
		return
	}
	value, plain := look.literal(look.next())
	_, all := class.constants[""]
	if plain && look.peek().kind == ';' && (r.static && r.final || all) {
		if class.constants[name] = value; class.whole && !r.private {
			r.follower.beside(r.follower.loose, r.file.pack, name, class)
		}
		return
	}
	class.field(name).other = true
}

func (t *javaType) field(name string) *javaField {
	if t.fields[name] == nil {
		t.fields[name] = &javaField{}
	}
	return t.fields[name]
}

// signature reads name(Type a, Type b) of a method up to its {. In an enum it
// can also be a value such as RSA("ssh-rsa"), which calls the constructor.
func (r *javaReader) signature(class *javaType, token sourceToken, name, last string) {
	look := r.near()
	look.next()
	method := &javaMethod{class: class, other: map[string]bool{}, inner: map[string]bool{}, reach: map[int][]javaReach{}, hidden: r.private}
	words, depth, text, spare := 0, 0, false, false
	word := ""
	for done := false; !done; {
		part := look.next()
		switch part.kind {
		case 0, stringToken, ';', '{', '(': // It is no list of parameters.
			if class.enum {
				r.call(javaScope{class: class}, "new "+class.name[1+strings.LastIndexByte(class.name, '.'):], token.start)
			}
			return
		case '@':
			if look.peek().kind == wordToken {
				name, _, _ := look.dotted(look.next())
				spare = spare || name == kotlinSpare
				if look.accept('(') {
					for open := 1; open > 0; {
						switch look.next().kind {
						case 0:
							return
						case '(':
							open++
						case ')':
							open--
						}
					}
				}
			}
		case '<', '[':
			depth++
		case '>', ']':
			depth--
		case wordToken:
			if depth == 0 {
				before := word
				if word = look.word(part); word != "final" {
					words++
					text = before == "String" && look.peek().kind != '.'
				}
			}
		case ',', ')':
			if depth > 0 {
				continue
			}
			if words != 0 {
				method.names, method.text, method.spare = append(method.names, word), append(method.text, text), append(method.spare, spare)
			}
			words, word, text, spare, done = 0, "", false, false, part.kind == ')'
		}
	}
	for look.peek().kind == wordToken || look.peek().kind == '.' || look.peek().kind == ',' {
		look.next() // throws GeneralSecurityException, IOException
	}
	if look.peek().kind != '{' {
		if class.enum && look.peek().kind == ';' && last == "" {
			r.call(javaScope{class: class}, "new "+class.name[1+strings.LastIndexByte(class.name, '.'):], token.start)
		} else if last != "" && len(method.names) != 0 {
			class.methods[name] = append(class.methods[name], method) // abstract void sign(String name);
		}
		return
	}
	if class.name == name || strings.HasSuffix(class.name, "."+name) {
		name, method.builds = constructor, true
	}
	class.methods[name] = append(class.methods[name], method)
	method.object = r.file.kotlin && len(method.names) != 0 && strings.HasPrefix(method.names[0], kotlinObject)
	if !class.whole && slices.Contains(method.text, true) {
		r.follower.named[name] = true
	}
	if class.whole && !r.private {
		r.follower.beside(r.follower.alone, r.file.pack, name, class)
	}
	r.take(look)
	r.next = &javaScope{class: class, method: method}
}

// assignment keeps what a constructor gives a field, and which parameters get
// another value.
func (r *javaReader) assignment(scope javaScope, name, last string, previous sourceToken) {
	method := scope.method
	field, own := strings.CutPrefix(name, "this.")
	if strings.Contains(field, ".") {
		return
	}
	if !own {
		if previous.kind == wordToken && !notDeclaring[last] || previous.kind == '>' || previous.kind == ']' || slices.Contains(method.names, name) {
			method.other[name] = true
			return
		}
	}
	look := r.sourceCursor
	look.next()
	if value := look.next(); value.kind == wordToken && method.builds && look.peek().kind == ';' {
		if place := slices.Index(method.names, look.word(value)); place >= 0 && method.text[place] {
			scope.class.field(field).from = append(scope.class.field(field).from, javaParameter{method, place})
			return
		}
	}
	scope.class.field(field).other = true
	if !own {
		method.other[name] = true // It can be declared further up, as in String a, name;
	}
}

func (r *javaReader) line(start int) int {
	if r.breaks == nil {
		r.breaks = append(sourceLineBreaks(r.work.ctx, r.content), len(r.content))
	}
	return 1 + sort.SearchInts(r.breaks, start)
}

// library says if a call is of a class of Java that this file imports.
func (r *javaReader) library(callee string) bool {
	class, found := strings.CutSuffix(callee, ".getInstance")
	return found && !r.file.declares[class] && (javaSinks[class] || javaSinks[r.file.imports[class]] ||
		r.file.imports[class] == "" && slices.ContainsFunc(r.file.wild, func(pack string) bool { return javaSinks[pack+"."+class] }))
}

// call keeps a call with an argument that can be followed.
func (r *javaReader) call(scope javaScope, callee string, start int) {
	look := r.sourceCursor
	look.limited, look.left, look.peeked = true, argumentBytes, false
	look.pos = r.peek().end
	var arguments []javaArgument
	useful := false
	for look.peek().kind != ')' {
		var value javaArgument
		token := look.next()
		switch token.kind {
		case 0:
			return // Too long to know how many there are.
		case stringToken:
			value.text, value.plain = look.literal(token)
			value.plain = value.plain && namesMethod(value.text)
		case wordToken:
			value.text, _, _ = look.dotted(token)
			value.name = true
			if r.file.kotlin && look.accept(':') { // make(algorithm: "RSA")
				of := value.text
				if value, token = (javaArgument{}), look.next(); token.kind == stringToken {
					value.text, value.plain = look.literal(token)
					value.plain = value.plain && namesMethod(value.text)
				} else if token.kind == wordToken {
					value.text, _, _ = look.dotted(token)
					value.name = true
				}
				value.of = of
			}
		}
		depth := 0
		if strings.IndexByte("([{", token.kind) >= 0 {
			depth = 1
		}
		for ending := look.peek().kind; depth > 0 || ending != ',' && ending != ')'; ending = look.peek().kind {
			value = javaArgument{of: value.of} // More than one word, such as "SHA" + size.
			switch look.next().kind {
			case 0:
				return
			case '(', '[', '{':
				if depth++; depth > followedDepth {
					return
				}
			case ')', ']', '}':
				depth--
			}
		}
		useful = useful || value.plain || value.name && value.text != "null" && value.text != "this"
		arguments = append(arguments, value)
		look.accept(',')
	}
	if !useful || arguments[0].plain && r.library(callee) {
		return // Signature.getInstance("Ed25519") is found where it stands.
	}
	if len(r.follower.calls) >= r.follower.room {
		r.follower.full = true
		return
	}
	r.follower.calls = append(r.follower.calls, javaCall{r.file, scope.class, scope.method, callee, arguments, r.line(start)})
}

// class gives the class of this scan, or the whole name of one of the library,
// that a name stands for in a file.
func (f *javaFollower) class(file *javaFile, inside *javaType, name string) (*javaType, string) {
	if name == "" {
		return nil, ""
	}
	first, rest, long := strings.Cut(name, ".")
	if long {
		rest = "." + rest
	}
	for step := 0; inside != nil && step < followedNames; inside, step = inside.outer, step+1 {
		if known := f.types[inside.name+"."+first+rest]; known != nil {
			return known.clear(), ""
		}
		if strings.HasSuffix(inside.name, "."+first) || inside.name == first {
			if known := f.types[inside.name+rest]; known != nil {
				return known.clear(), ""
			}
		}
	}
	if path := file.imports[first]; path != "" {
		if known := f.types[path+rest]; known != nil {
			return known.clear(), ""
		}
		return nil, path + rest
	}
	whole := first + rest
	if file.pack != "" {
		whole = file.pack + "." + whole
	}
	if known := f.types[whole]; known != nil {
		return known.clear(), ""
	}
	if file.declares[first] {
		return nil, ""
	}
	var found *javaType
	library := ""
	for _, pack := range file.wild {
		if known := f.types[pack+"."+name]; known != nil {
			if found != nil || library != "" {
				return nil, "" // Two packages have it.
			}
			found = known.clear()
		} else if javaSinks[pack+"."+name] {
			if found != nil {
				return nil, ""
			}
			library = pack + "." + name
		}
	}
	if found != nil || library != "" {
		return found, library
	}
	if known := f.types[name]; known != nil && long {
		return known.clear(), ""
	}
	if long {
		return nil, name
	}
	return nil, ""
}

// clear is the class, unless there are two of its name.
func (t *javaType) clear() *javaType {
	if t.open {
		return nil
	}
	return t
}

// over is the class that a class extends.
func (f *javaFollower) over(class *javaType) *javaType {
	above, _ := f.class(class.file, class.outer, class.above)
	return above
}

// place gives the parameter that an argument is for, or -1 when the call does
// not fit to the method.
func (m *javaMethod) place(arguments []javaArgument, argument int, kotlin bool) int {
	object := 0
	if kotlin && m.object {
		object = 1 // It stands before the call, or is this.
	}
	if len(arguments)+object > len(m.names) {
		return -1
	}
	given, place := make([]bool, len(m.names)), -1
	if object != 0 {
		given[0] = true
	}
	for i, value := range arguments {
		at := i + object
		if value.of != "" {
			at = slices.Index(m.names, value.of)
		}
		if at < 0 || given[at] {
			return -1
		}
		if given[at] = true; i == argument {
			place = at
		}
	}
	for i := range given {
		if !given[i] && !m.spare[i] {
			return -1
		}
	}
	return place
}

// method gives the one method that a call can mean, when it has a String for
// this argument, and the place of that parameter.
func (f *javaFollower) method(class *javaType, name string, arguments []javaArgument, argument int, kotlin bool) (*javaMethod, int) {
	for step := 0; class != nil && step < followedNames; step++ {
		var found *javaMethod
		any, at := false, 0
		if len(class.methods[name]) > followedSame {
			return nil, 0
		}
		for _, method := range class.methods[name] {
			place := method.place(arguments, argument, kotlin)
			if place < 0 || method.hidden && step > 0 {
				continue
			}
			any = true
			if method.text[place] {
				if found != nil {
					return nil, 0 // Two of them take a text there.
				}
				found, at = method, place
			}
		}
		if any || name == constructor {
			return found, at
		}
		class = f.over(class)
	}
	return nil, 0
}

// target gives what an argument of a call reaches: calls of the library, or
// the method of this scan that takes it.
func (f *javaFollower) target(call *javaCall, argument int) (method *javaMethod, place int, library string) {
	in := func(class *javaType, name string) (*javaMethod, int, string) {
		method, place := f.method(class, name, call.arguments, argument, call.file.kotlin)
		return method, place, ""
	}
	if name, made := strings.CutPrefix(call.callee, "new "); made {
		class, _ := f.class(call.file, call.class, name)
		return in(class, constructor)
	}
	switch call.callee {
	case "this":
		return in(call.class, constructor)
	case "super":
		return in(f.over(call.class), constructor)
	}
	dot := strings.LastIndexByte(call.callee, '.')
	name := call.callee[dot+1:]
	if dot < 0 {
		if call.around().inner[name] {
			return nil, 0, ""
		}
		for class, step := call.class, 0; class != nil && step < followedNames; class, step = class.outer, step+1 {
			if found, _, _ := in(class, name); found != nil || len(class.methods[name]) != 0 {
				return in(class, name)
			}
		}
		if owner := call.file.statics[name]; owner != "" {
			return in(f.types[owner], name)
		}
		for _, owner := range call.file.wild {
			if class := f.types[owner]; class != nil {
				if found, _, _ := in(class.clear(), name); found != nil {
					return in(class.clear(), name)
				}
			}
		}
		if call.file.kotlin {
			if path := call.file.imports[name]; path != "" && f.alone[path] == nil { // import com.example.Keys.make
				if class := f.types[strings.TrimSuffix(path, "."+name)]; class != nil {
					return in(class.clear(), name)
				}
			}
			return in(f.without(f.alone, call.file, name), name)
		}
		return nil, 0, ""
	}
	switch owner := call.callee[:dot]; owner {
	case "this":
		return in(call.class, name)
	case "super":
		return in(f.over(call.class), name)
	default:
		if method, place := f.onObject(call, name, argument); method != nil {
			return method, place, ""
		}
		if first, _, _ := strings.Cut(owner, "."); call.hides(first) {
			return nil, 0, "" // A name of the method itself.
		}
		if outer, own := strings.CutSuffix(owner, ".this"); own { // Keys.this.make("RSA")
			owner = outer
		}
		class, library := f.class(call.file, call.class, owner)
		if class == nil && !call.file.kotlin { // Java has these names for an object of Kotlin.
			if object, of := strings.CutSuffix(strings.TrimSuffix(owner, ".Companion"), ".INSTANCE"); of || object != owner {
				class, _ = f.class(call.file, call.class, object)
			}
		}
		if whole := call.class.top(); whole.whole && (whole.name == owner || strings.HasSuffix(whole.name, "."+owner)) {
			class = whole // Another folder can have a file of the same name.
		}
		if name == "getInstance" && javaSinks[library] && argument == 0 && len(call.arguments) <= 2 {
			return nil, 0, library
		}
		return in(class, name)
	}
}

// onObject gives the function of Kotlin that a call of a value can mean, as in
// data.hash("MD5") for fun ByteArray.hash(name: String). When a class of this
// scan has such a method too, it can be that one.
func (f *javaFollower) onObject(call *javaCall, name string, argument int) (*javaMethod, int) {
	if !call.file.kotlin || f.named[name] {
		return nil, 0
	}
	class := call.class.top()
	if len(class.methods[name]) == 0 {
		class = f.without(f.alone, call.file, name)
	}
	if class == nil || len(class.methods[name]) > followedSame {
		return nil, 0
	}
	var found *javaMethod
	at := 0
	for _, method := range class.methods[name] {
		if place := method.place(call.arguments, argument, true); method.object && place >= 0 && method.text[place] {
			if found != nil {
				return nil, 0
			}
			found, at = method, place
		}
	}
	return found, at
}

// top is the class that is in no other one.
func (t *javaType) top() *javaType {
	for t.outer != nil {
		t = t.outer
	}
	return t
}

// around is the method of a call, or the start of its class.
func (c *javaCall) around() *javaMethod { return javaScope{class: c.class, method: c.method}.around() }

// hides says if a name is one of the method around.
func (c *javaCall) hides(name string) bool {
	method := c.around()
	return method.other[name] || slices.Contains(method.names, name)
}

// beside keeps the class of something in Kotlin that is in no class.
func (f *javaFollower) beside(list map[string]*javaType, pack, name string, class *javaType) {
	path := strings.TrimPrefix(pack+"."+name, ".")
	if known, some := list[path]; some && known != class {
		class = nil // Two files have it.
	}
	list[path] = class
}

// without gives the class of something in Kotlin that is in no class.
func (f *javaFollower) without(list map[string]*javaType, file *javaFile, name string) *javaType {
	if path := file.imports[name]; path != "" {
		return list[path]
	}
	if class, some := list[strings.TrimPrefix(file.pack+"."+name, ".")]; some {
		return class
	}
	var found *javaType
	for _, pack := range file.wild {
		if class := list[pack+"."+name]; class != nil {
			if found != nil {
				return nil
			}
			found = class
		}
	}
	return found
}

// value gives the text of a constant.
func (f *javaFollower) value(call *javaCall, name string) string {
	dot := strings.LastIndexByte(name, '.')
	if dot >= 0 {
		if first, _, _ := strings.Cut(name, "."); call.hides(first) {
			return ""
		}
		if whole := call.class.top(); whole.whole && (whole.name == name[:dot] || strings.HasSuffix(whole.name, "."+name[:dot])) {
			return whole.constants[name[dot+1:]]
		}
		class, _ := f.class(call.file, call.class, name[:dot])
		return f.constant(class, name[dot+1:])
	}
	if call.hides(name) {
		return ""
	}
	for class, step := call.class, 0; class != nil && step < followedNames; class, step = class.outer, step+1 {
		if value, known := f.member(class, name); known {
			return value
		}
	}
	if owner := call.file.statics[name]; owner != "" {
		return f.constant(f.types[owner], name)
	}
	for _, owner := range call.file.wild {
		if value := f.constant(f.types[owner], name); value != "" {
			return value
		}
	}
	if call.file.kotlin {
		if class := f.without(f.loose, call.file, name); class != nil {
			return class.constants[name]
		}
	}
	return ""
}

func (f *javaFollower) constant(class *javaType, name string) string {
	if class == nil || class.open {
		return ""
	}
	value, _ := f.member(class, name)
	return value
}

// member gives the text of a constant in a class or in one above it, and says
// if there is something of this name.
func (f *javaFollower) member(class *javaType, name string) (value string, known bool) {
	for step := 0; class != nil && step < followedNames && name != ""; step++ {
		if value := class.constants[name]; value != "" || class.fields[name] != nil || class.holds[name] {
			return value, true
		}
		class = f.over(class)
	}
	return "", false
}

// sources are the parameters that an argument of a call can come from: one of
// the method around it, or what the constructors give a field.
func (f *javaFollower) sources(call *javaCall, name string) []javaParameter {
	field, own := strings.CutPrefix(name, "this.")
	if !own && call.method != nil {
		if place := slices.Index(call.method.names, name); place >= 0 {
			if call.method.other[name] || !call.method.text[place] {
				return nil
			}
			return []javaParameter{{call.method, place}}
		}
	}
	if !own && call.hides(name) {
		return nil
	}
	if known := call.class.fields[field]; known != nil && !known.other {
		return known.from
	}
	return nil
}

func (m *javaMethod) reaches(place int, reach javaReach) bool {
	list := m.reach[place]
	if len(list) == followedKinds || slices.ContainsFunc(list, func(known javaReach) bool { return known.class == reach.class }) {
		return false
	}
	m.reach[place] = append(list, reach)
	return true
}

// A javaUse is a method that is written out in a call of a helper, or in a
// constant that a call of the library takes.
type javaUse struct {
	call   *javaCall
	value  string
	reach  javaReach
	direct bool
}

// follow gives the uses, in the order of the scan.
func (f *javaFollower) follow(ctx context.Context) []javaUse {
	type step struct {
		call   *javaCall
		given  int // Which argument it is,
		place  int // and for which parameter.
		method *javaMethod
		class  string
	}
	var steps []step
	for i := range f.calls {
		if i%1024 == 0 && ctx.Err() != nil {
			return nil
		}
		call := &f.calls[i]
		for place, value := range call.arguments {
			if !value.plain && !value.name {
				continue
			}
			if method, at, class := f.target(call, place); method != nil || class != "" {
				steps = append(steps, step{call, place, at, method, class})
			}
		}
	}
	reached := func(item step) []javaReach {
		if item.method != nil {
			return item.method.reach[item.place]
		}
		return []javaReach{{item.class, placeOfLine(item.call.file.locator, item.call.line)}}
	}
	for round, more := 0, true; more && round < followedRounds && ctx.Err() == nil; round++ {
		more = false
		for _, item := range steps {
			if value := item.call.arguments[item.given]; value.name {
				for _, from := range f.sources(item.call, value.text) {
					for _, reach := range reached(item) {
						more = from.method.reaches(from.place, reach) || more
					}
				}
			}
		}
	}
	var uses []javaUse
	for _, item := range steps {
		value := item.call.arguments[item.given]
		text := value.text
		if value.name {
			text = f.value(item.call, text)
		} else if item.class != "" {
			continue // Signature.getInstance("Ed25519") is found where it stands.
		}
		if text == "" {
			continue
		}
		for _, reach := range reached(item) {
			uses = append(uses, javaUse{item.call, text, reach, item.class != ""})
		}
	}
	return uses
}

// followedRules is what a method shows at a call of the library.
func followedRules(class, value string) []sourceRule {
	name := strings.ToUpper(value)
	switch class {
	case "java.security.MessageDigest":
		return hashNamed(name)
	case "javax.crypto.Mac":
		hash, isHMAC := strings.CutPrefix(name, "HMAC")
		if !isHMAC {
			return nil
		}
		rules := hashNamed(strings.TrimPrefix(hash, "-"))
		for i := range rules {
			rules[i].purpose = "mac"
			if rules[i].algorithm != "MD5" {
				rules[i].algorithm = "HMAC-" + rules[i].algorithm
			}
		}
		return rules
	case "javax.crypto.SecretKeyFactory":
		switch {
		case strings.HasPrefix(name, "PBKDF2"):
			return []sourceRule{listed("PBKDF2", "key_derivation")}
		case strings.HasPrefix(name, "PBE"):
			return []sourceRule{listed("PBE", "key_derivation")}
		}
		return nil
	case "javax.crypto.KeyGenerator":
		if owner := map[bool]string{true: "javax.crypto.Mac", false: "javax.crypto.Cipher"}[strings.HasPrefix(name, "HMAC")]; name != "RSA" {
			if rules := followedRules(owner, value); len(rules) != 0 {
				rules[0].purpose = "key_generation"
				return rules[:1]
			}
		}
	case "java.security.AlgorithmParameters", "java.security.AlgorithmParameterGenerator":
		switch name {
		case "EC":
			return []sourceRule{curveNamed("", 0)}
		case "AES", "GCM":
			return []sourceRule{listed("AES", "encryption").in(strings.ToLower(strings.TrimPrefix(name, "AES")))}
		}
		return nil
	case "javax.crypto.Cipher":
		method, _, _ := strings.Cut(name, "/")
		mode, padding := javaCipher(name)
		switch method {
		case "RSA":
		case "AES", "RIJNDAEL", "AES_128", "AES_192", "AES_256":
			return []sourceRule{listed("AES", "encryption").in(mode).padded(padding)}
		case "CHACHA20-POLY1305":
			return []sourceRule{listed("ChaCha20-Poly1305", "encryption")}
		case "CHACHA20", "CHACHA":
			return []sourceRule{listed("ChaCha20", "encryption")}
		case "DES":
			return []sourceRule{weakCipher("DES").in(mode).padded(padding)}
		case "DESEDE", "TRIPLEDES":
			return []sourceRule{weakCipher("3DES").in(mode).padded(padding)}
		case "RC4", "ARCFOUR", "ARC4":
			return []sourceRule{weakCipher("RC4")}
		case "RC2", "BLOWFISH":
			return []sourceRule{weakCipher(map[string]string{"RC2": "RC2", "BLOWFISH": "Blowfish"}[method])}
		default:
			return nil
		}
	}
	return (&boundSource{}).javaRules(class+".getInstance", []sourceArgument{{text: value, quoted: true, plain: true}})
}

// hashNamed reads SHA-256, SHA256, SHA-512/256 and SHA3-256.
func hashNamed(name string) []sourceRule {
	switch plain := strings.ReplaceAll(name, "-", ""); plain {
	case "MD5":
		return []sourceRule{hashRule("MD5")}
	case "SHA", "SHA1":
		return []sourceRule{hashRule("SHA-1")}
	case "SHA224", "SHA256", "SHA384", "SHA512", "SHA512/224", "SHA512/256":
		return []sourceRule{listed("SHA-"+plain[3:], "hash")}
	case "SHA3224", "SHA3256", "SHA3384", "SHA3512":
		return []sourceRule{listed("SHA3-"+plain[4:], "hash")}
	case "SHAKE128", "SHAKE256", "RIPEMD160":
		return []sourceRule{listed(map[string]string{"SHAKE128": "SHAKE128", "SHAKE256": "SHAKE256", "RIPEMD160": "RIPEMD-160"}[plain], "hash")}
	case "SHA512224", "SHA512256": // In Node.js and Python.
		return []sourceRule{listed("SHA-512/"+plain[6:], "hash")}
	case "SM3", "WHIRLPOOL":
		return []sourceRule{listed(map[string]string{"SM3": "SM3", "WHIRLPOOL": "Whirlpool"}[plain], "hash")}
	case "BLAKE2B512", "BLAKE2S256":
		return []sourceRule{listed("BLAKE2"+strings.ToLower(plain[6:7]), "hash")}
	case "BLAKE2B", "BLAKE2S":
		return []sourceRule{listed("BLAKE2"+strings.ToLower(plain[6:]), "hash")}
	case "MD2", "MD4":
		return []sourceRule{hashRule(plain)}
	}
	return nil
}

// followed adds what the calls of helpers show. A finding that there was no
// room for is a note and no gap, because its file was read.
func (s *scanner) followed() (finish func()) {
	type spot struct {
		locator string
		line    int
	}
	at, byFile := map[spot][]int{}, map[string][]engine.Observation{}
	for i, item := range s.run.Observations {
		if javaOrKotlin(item) {
			at[spot{item.Locator, item.Line}] = append(at[spot{item.Locator, item.Line}], i)
			byFile[item.Locator] = append(byFile[item.Locator], item)
		}
	}
	type shown struct {
		engine.Observation
		use javaUse
	}
	var items []shown
	for _, use := range s.java.follow(s.ctx) {
		for _, rule := range followedRules(use.reach.class, use.value) {
			item := rule.observation("java", use.call.line)
			if item.Locator = use.call.file.locator; use.call.file.kotlin {
				item.Source = "kotlin_source"
			}
			if !use.direct {
				item.Through = use.reach.place
			}
			items = append(items, shown{item, use})
			byFile[item.Locator] = append(byFile[item.Locator], item)
		}
	}
	left, named, directly := 0, map[spot]map[string]bool{}, map[spot]bool{}
	listedAt := map[spot]map[string]bool{}
	for _, item := range s.inventory {
		where := spot{item.Locator, item.Line}
		if listedAt[where] == nil {
			listedAt[where] = map[string]bool{}
		}
		listedAt[where][item.Algorithm] = true
	}
	for _, shown := range items {
		item, direct := shown.Observation, shown.use.direct
		where := spot{item.Locator, item.Line}
		known := at[where]
		of := func(same func(engine.Observation) bool) int {
			return slices.IndexFunc(known, func(i int) bool { return same(s.run.Observations[i]) })
		}
		if usesNewAgreement(byFile[item.Locator]) {
			beside := []engine.Observation{item}
			besideNewMethod(beside)
			item = beside[0]
		}
		// The same call was found, but its file does not say the method.
		computed := -1
		if direct {
			computed = of(func(other engine.Observation) bool { return other.Reason == jsArgumentComputed })
		}
		if computed >= 0 && item.Kind == engine.Inventory {
			cue := sourceCue("java", item.Algorithm, item.Line) // As when it is written in the call.
			cue.Locator, cue.Source, cue.Mode, cue.Padding = item.Locator, item.Source, item.Mode, item.Padding
			item = cue
		}
		shown.use.call.file.where.annotate(&item)
		switch {
		case item.Kind == engine.Inventory:
			if of(func(other engine.Observation) bool { return other.Algorithm == item.Algorithm }) >= 0 || listedAt[where][item.Algorithm] {
				continue
			}
			s.inventory = append(s.inventory, item)
		case of(func(other engine.Observation) bool { return sameFinding([]engine.Observation{other}, item) }) >= 0:
			continue
		case direct && item.Bits == 0 && of(func(other engine.Observation) bool { return other.Algorithm == item.Algorithm && other.Bits != 0 }) >= 0:
			continue // The size that the call gets from another file is known, too.
		case computed >= 0:
			old := &s.run.Observations[known[computed]]
			item.ID, item.ObservedAt, item.Risks = old.ID, old.ObservedAt, engine.Risks(item)
			*old = item
		case len(s.run.Observations) >= s.options.MaxFindings:
			left++
			continue
		default:
			at[where] = append(known, len(s.run.Observations))
			s.run.Add(item)
		}
		if named[where] == nil {
			named[where] = map[string]bool{}
		}
		named[where][item.Algorithm] = true
		directly[where] = directly[where] || direct
	}
	if left != 0 || s.java.full {
		s.run.Limitations = append(s.run.Limitations, "Some calls of helper functions in Java and Kotlin were not followed, because there are too many. --max-findings sets how many findings there is room for.")
	}
	return func() {
		// A name that a helper is given is used, and not only named.
		s.names = slices.DeleteFunc(s.names, func(item engine.Observation) bool {
			return javaOrKotlin(item) && named[spot{item.Locator, item.Line}][item.Algorithm]
		})
		// Nor is a method open when the constant that names it was found.
		s.inventory = slices.DeleteFunc(s.inventory, func(item engine.Observation) bool {
			return javaOrKotlin(item) && item.Algorithm == "" && directly[spot{item.Locator, item.Line}]
		})
	}
}

func javaOrKotlin(item engine.Observation) bool {
	return item.Source == "java_source" || item.Source == "kotlin_source"
}

// placeOfLine is how a place is written, as in Keys.java:12.
func placeOfLine(locator string, line int) string { return locator + ":" + strconv.Itoa(line) }
