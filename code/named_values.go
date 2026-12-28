// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"regexp"
	"slices"
	"strings"
)

// This part finds the names in a file that hold one value, for all languages
// but Go. It serves constants, see values.go, and the fields that hold a key,
// see further_calls.go.
//
// collect finds the names that get a value. follow then looks at every place
// that has such a name. The name counts only when each of these places is
// clear: a place that can give the name another meaning takes it away for the
// whole file, or for the whole class when it is a field.

// A fileValue is a name that gets a value.
type fileValue struct {
	text     string
	start    int // Where the name stands when it gets the value, or -1.
	declared int // Where a field is declared, or -1.
	made     int // Where the call that makes the value starts, for a field.
	from, to int // The part of the file that can see it.
	class    int // The class that it belongs to, or 0.
	list     bool
	fixed    bool // It cannot get another value.
	shared   bool // It has another meaning too, so it does not count.
	passed   int  // How many calls it is given to.
}

// A fileName is a name with all that the file keeps in it.
type fileName struct {
	plain   *fileValue
	members map[int]*fileValue // By class.
	open    bool               // Some object gets another value for it.
}

// A classBody is the body of a class. In Rust it is the one of an impl.
type classBody struct {
	name     string
	from, to int
	parent   int      // The class around it, or 0.
	depth    int      // How many classes are around it.
	bases    []string // The names after the one of the class.
	open     bool     // Its fields get values in a way that is not followed, as with setattr.
}

const (
	classDepth = 32 // Classes in classes. Deeper ones are not told apart.
	classBases = 4
	sameClass  = 8 // Bodies of one name, as with impl in Rust.
)

var classWords = map[string]map[string]bool{
	"python": wordSet("class"), "typescript": wordSet("class interface"), "java": wordSet("class interface enum record"),
	"csharp": wordSet("class struct interface record"), "c": wordSet("class struct union"), "rust": wordSet("impl trait"), "php": wordSet("class interface trait enum"),
}

// These words come before the name that they declare.
var (
	scriptDeclares = wordSet("const let var static readonly private")
	scriptFields   = wordSet("static readonly private protected public declare override")
	fixedWords     = wordSet("const final readonly constexpr")
	openWords      = wordSet("public protected internal extern volatile")
	// After these words a name is used and not declared.
	usedAfter = wordSet("return in and or not if elif else is yield await assert raise while case when throw print echo instanceof typeof of new sizeof default")
	ownWords  = wordSet("self cls this Self static")
	// A bracket after these words holds new names.
	bindingWords = map[string]map[string]bool{
		"typescript": wordSet("const let var catch"), "csharp": wordSet("var"), "c": wordSet("auto"), "python": wordSet("as"), "php": wordSet("list"),
	}
	holdsNothing = wordSet("None null undefined")
	controlWords = wordSet("if while switch for foreach with elseif match using lock")
	// What only reads a list.
	readsList = wordSet("length Length size join includes contains Contains indexOf map filter forEach slice some every find stream iter len to_vec clone copy count Count " +
		"index ToArray ToList Select Where Any All First")
	// These functions of PHP change the names that they are given.
	phpChanges = wordSet("preg_match preg_match_all parse_str mb_parse_str sscanf exec settype sort rsort usort uasort uksort asort arsort ksort krsort shuffle " +
		"array_push array_pop array_shift array_unshift array_splice array_walk array_multisort unset end reset next prev each getmxrr headers_sent is_callable")
)

// valueReader finds the names of a file that hold one value.
type valueReader struct {
	sourceCursor
	content []byte
	names   map[string]*fileName
	bodies  []classBody
	classes map[string][]int // By name.
	words   seenWords

	interest map[string]bool
	uses     []valueUse

	// For fields. makes gives where the call starts that makes a value, when
	// it is a known one. reads are the places that read such a field.
	makes    func(c *sourceCursor) (int, bool)
	reads    map[int]*fileValue
	changers map[string]bool // The functions of a PHP file that change what they are given.
	allNames int             // Where the last from sizes import * is.
	empty    map[int]bool    // The places that give a field nothing, as in self.key = None.
}

func newValueReader(cursor sourceCursor, content []byte) *valueReader {
	return &valueReader{sourceCursor: cursor, content: content, names: map[string]*fileName{}, classes: map[string][]int{}, interest: map[string]bool{}}
}

// typed says if a type comes before each new name, and a field is reached by
// its name alone.
func (v *valueReader) typed() bool {
	return v.language == "java" || v.language == "csharp" || v.language == "c"
}

func (v *valueReader) name(name string) *fileName {
	known := v.names[name]
	if known == nil {
		known = &fileName{}
		v.names[name] = known
	}
	return known
}

func (v *valueReader) member(name string, class int) *fileValue {
	of := v.name(name)
	value := of.members[class]
	if value == nil {
		if of.members == nil {
			of.members = map[int]*fileValue{}
		}
		value = &fileValue{class: class, start: -1, declared: -1}
		of.members[class] = value
	}
	return value
}

// declare keeps where a field is declared.
func (value *fileValue) declare(at int) {
	if value.declared >= 0 && value.declared != at {
		value.shared = true
	}
	value.declared = at
}

// A statementWord is a word of the statement so far.
type statementWord struct {
	text   string
	start  int
	before byte // The kind of the token before it.
}

// A collectBlock is a bracket that is open, or a block of Python.
type collectBlock struct {
	kind   byte
	from   int
	indent int
	class  int  // The class that this place is in, or 0.
	direct bool // It is the body of that class.
	clear  bool // Its names count after it too, as with namespace { } in C++.
	names  []*fileValue
}

// A classHead is class A(B) or class A extends B, up to its body.
type classHead struct {
	on, named bool
	name      string
	bases     []string
	depth     int // Of the brackets around it.
	generic   int
}

// declareName keeps a name with its value. A second one of the same name takes
// the meaning away.
func (v *valueReader) declareName(block *collectBlock, name string, value fileValue) {
	of := v.name(name)
	if of.plain != nil {
		of.plain.shared = true
		return
	}
	value.declared = -1
	of.plain = &value
	block.names = append(block.names, of.plain)
}

// opens starts the body of a class.
func (v *valueReader) opens(block *collectBlock, head classHead) {
	depth := 0
	if block.class != 0 {
		depth = v.bodies[block.class-1].depth + 1
	}
	if depth == classDepth {
		v.bodies[block.class-1].open = true
		return
	}
	v.bodies = append(v.bodies, classBody{name: head.name, from: block.from, to: len(v.text), parent: block.class, depth: depth, bases: head.bases})
	block.class, block.direct = len(v.bodies), true
	if list := v.classes[head.name]; len(list) < sameClass {
		v.classes[head.name] = append(list, block.class)
	}
}

// close ends what the names of a block can be seen in.
func (v *valueReader) close(block *collectBlock, end int) {
	for _, value := range block.names {
		if value.to == 0 {
			value.to = end
		}
	}
	if block.direct {
		v.bodies[block.class-1].to = end
	}
}

// collect finds the names that get a value.
func (v *valueReader) collect() {
	python, script, typed := v.language == "python", v.language == "typescript", v.typed()
	open, indents := []collectBlock{{}}, []collectBlock{{}} // In Python, the blocks by their width.
	var words []statementWord
	var head classHead
	var previous sourceToken
	colon := -1              // The word before a colon, as in BITS: int = 1024.
	marked := false          // An annotation comes first.
	called := false          // The statement has a ( in it, so it declares no field.
	assigned := false        // It has a value already.
	starts := true           // In Python, a new line.
	block := 0               // How many brackets are around more.
	var more []statementWord // const, in const A = 1, B = 2;
	reset := func() {
		more = nil
		words, colon, marked, called, assigned = words[:0], -1, false, false, false
	}
	for {
		token := v.next()
		if python && starts && len(open) == 1 && token.kind != lineToken && token.kind != 0 {
			starts = false
			width := v.width(token.start)
			for len(indents) > 1 && indents[len(indents)-1].indent > width {
				v.close(&indents[len(indents)-1], token.start)
				indents = indents[:len(indents)-1]
			}
			if last := indents[len(indents)-1]; width > last.indent {
				block := collectBlock{indent: width, from: token.start, class: last.class}
				if head.on {
					v.opens(&block, head)
				}
				indents = append(indents, block)
			}
			head = classHead{}
		}
		here := &open[len(open)-1]
		if python && len(open) == 1 {
			here = &indents[len(indents)-1]
		}
		switch token.kind {
		case 0:
			for _, list := range [][]collectBlock{open, indents} {
				for i := range list {
					v.close(&list[i], len(v.text))
				}
			}
			return
		case '#':
			if v.language == "c" && lineStart(v.text, token.start) {
				v.directive(token.start)
				v.skipLine(token.start)
				reset()
			}
		case '@':
			marked = true
		case wordToken:
			if script && here.direct && len(words) != 0 && v.newLine(previous, token) {
				reset() // A field needs no sign at its end.
			}
			word := v.word(token)
			v.words.see(word)
			switch next := v.peek(); {
			case classWords[v.language][word] && previous.kind != '.' && previous.kind != ':' && previous.kind != ',' &&
				(next.kind == wordToken || next.kind == '<' && word == "impl" || next.kind == '{' && (script || v.language == "php")):
				head = classHead{on: true, depth: len(open)}
			case !head.on || head.generic != 0:
			case word == "extends" || word == "implements":
				head.named = true
			case word == "for" && v.language == "rust": // impl Sizes for Old
				head.bases = append(head.bases, head.name)
				head.named, head.name = false, ""
			case !head.named:
				head.named, head.name = true, word
			case previous.kind != '.' && len(head.bases) < classBases:
				head.bases = append(head.bases, word)
			}
			if v.language == "php" && len(words) == 0 && strings.EqualFold(word, "define") {
				v.phpDefine(token.start, &open[0])
			}
			if len(words) < 16 {
				words = append(words, statementWord{word, token.start, previous.kind})
			}
			if script && here.direct && v.declaresField(words, token) {
				v.member(word, here.class).declare(token.start)
			}
		case '<':
			if head.on {
				head.generic++
			}
		case '>':
			head.generic = max(0, head.generic-1)
		case ':':
			if typed && here.kind != '(' {
				reset() // public: and default: say nothing about what follows.
			} else if colon < 0 && previous.kind == wordToken && len(words) != 0 {
				colon = len(words) - 1
			}
		case '=':
			if v.assigns(token) {
				var before []statementWord
				if at := len(words) - 1; at >= 0 && len(words) < 16 && (here.kind == 0 || here.kind == '{') {
					if colon >= 0 {
						at = colon
					} else if previous.kind != wordToken {
						at = -1
					}
					if at >= 0 {
						v.assigned(here, words, at, colon >= 0, marked)
						if at > 0 && !python && slices.ContainsFunc(words[:at], func(word statementWord) bool { return fixedWords[word.text] }) {
							before, block = slices.Clone(words[:at]), len(open)
						}
					}
				}
				if len(open) == head.depth && head.generic == 0 {
					head = classHead{}
				}
				reset()
				more, assigned = before, true
			}
		case '(', '[', '{':
			if look := v.sourceCursor; token.kind == '[' && v.language == "c" && previous.kind == wordToken && look.accept(']') &&
				slices.ContainsFunc(words, func(word statementWord) bool { return fixedWords[word.text] }) {
				v.next()
				continue // const char name[] = "RC4-SHA";
			}
			block := collectBlock{kind: token.kind, from: token.start, class: here.class}
			switch {
			case token.kind == '[' && len(words) == 0 && v.language == "csharp":
				marked = true // [Option("bits")]
			case token.kind == '{' && head.on && !python && len(open) == head.depth:
				v.opens(&block, head)
				head = classHead{}
			case token.kind == '{' && here.direct && !called && len(words) > 1 && previous.kind == wordToken && v.onlyGets():
				v.member(words[len(words)-1].text, here.class).declare(words[len(words)-1].start)
			}
			if token.kind == '(' {
				called = true
				if v.language == "c" {
					head = classHead{}
				}
			} else if token.kind == '{' {
				block.clear = v.language == "c" && len(words) != 0 && !assigned && !called &&
					(previous.kind == wordToken && words[len(words)-1].text == "namespace" || previous.kind == stringToken && words[0].text == "extern")
				reset()
			}
			if len(open) < scriptBrackets {
				open = append(open, block)
			}
		case ')', ']', '}':
			if len(open) > 1 {
				if last := &open[len(open)-1]; last.clear {
					open[len(open)-2].names, last.names = append(open[len(open)-2].names, last.names...), nil
				}
				v.close(&open[len(open)-1], token.start)
				open = open[:len(open)-1]
			}
			if head.on && len(open) < head.depth {
				head = classHead{}
			}
			if token.kind == '}' {
				reset()
			}
		case ',':
			if assigned && len(more) != 0 && len(open) == block {
				words, colon = append(words[:0], more...), -1
			}
		case ';', lineToken:
			if typed && here.direct && !called && !assigned && len(words) > 1 && previous.kind == wordToken {
				v.member(words[len(words)-1].text, here.class).declare(words[len(words)-1].start) // private final Signature signer;
			}
			if token.kind == ';' {
				head = classHead{}
			}
			starts = token.kind == lineToken
			reset()
		}
		previous = token
	}
}

// newLine says if a token starts a line, after one that can end a statement.
func (v *valueReader) newLine(previous, token sourceToken) bool {
	return strings.IndexByte("ws)]}>!", previous.kind) >= 0 && bytes.IndexByte(v.text[previous.end:token.start], '\n') >= 0
}

// declaresField says if the last word is the name of a field, as in
// private readonly key: Key;.
func (v *valueReader) declaresField(words []statementWord, token sourceToken) bool {
	for _, word := range words[:len(words)-1] {
		if !scriptFields[word.text] {
			return false
		}
	}
	if words[len(words)-1].before == '#' || words[len(words)-1].before == '.' {
		return false
	}
	next := v.peek()
	return strings.IndexByte(";:?!=}", next.kind) >= 0 || next.kind == wordToken && v.newLine(token, next)
}

// onlyGets says if a property of C# goes on with { get; }.
func (v *valueReader) onlyGets() bool {
	look := v.sourceCursor
	return v.language == "csharp" && look.acceptWord("get") && look.accept(';') && look.accept('}')
}

// width is how far a line of Python is moved in.
func (v *valueReader) width(at int) int {
	width := 0
	for at--; at >= 0 && (v.text[at] == ' ' || v.text[at] == '\t'); at-- {
		width++
	}
	return width
}

// assigned looks at a name that gets a value: words are those of the
// statement up to the = sign, and at is the place of the name in them.
func (v *valueReader) assigned(here *collectBlock, words []statementWord, at int, annotated, marked bool) {
	name := words[at]
	has := func(set map[string]bool) bool {
		return slices.ContainsFunc(words[:at], func(word statementWord) bool { return set[word.text] })
	}
	own := at == 1 && name.before == '.' && (words[0].text == "this" && v.language != "python" || words[0].text == "self" && v.language == "python")
	member, declares, fixed := own, false, false
	if name.before == '#' || name.before == '.' && !own {
		return
	}
	switch v.language {
	case "python":
		if at != 0 && !own {
			return
		}
		if here.direct && !own {
			if annotated && !slices.ContainsFunc(words[at+1:], func(word statementWord) bool { return word.text == "Final" || word.text == "ClassVar" }) {
				return // In a data class each object has its own.
			}
			member = true
		}
		fixed = here.indent == 0
	case "typescript":
		switch {
		case own:
		case here.direct:
			member, declares = true, true
			if v.makes == nil && (at == 0 || !scriptDeclares[words[at-1].text]) {
				return // Others can change it.
			}
		case at == 0 || !scriptDeclares[words[at-1].text]:
			return
		}
		fixed = has(fixedWords)
	case "rust":
		if at == 0 || words[at-1].text != "const" && words[at-1].text != "static" && words[at-1].text != "let" {
			return
		}
		member, fixed = here.direct, words[at-1].text != "let"
	case "php":
		dollar := strings.HasPrefix(name.text, "$")
		if own || dollar && at != 0 || !dollar && !slices.Contains([]string{words[max(0, at-1)].text, words[max(0, at-2)].text}, "const") {
			return
		}
		member, fixed = here.direct, !dollar
	case "java", "csharp", "c":
		fixed = has(fixedWords)
		switch {
		case own:
		case at == 0:
			if member = here.class != 0; !member {
				return
			}
		case usedAfter[words[at-1].text], has(openWords) && !fixed && v.makes == nil, marked && !fixed:
			return
		case v.language == "java" && here.direct && !fixed && v.makes == nil && !has(wordSet("private")):
			return // Another class of its package can change it.
		case here.direct:
			if member, declares = true, true; v.language == "c" && !has(wordSet("static constexpr")) {
				return // Each object can get another one.
			}
		}
	}
	if member && here.class == 0 || v.makes != nil && !member {
		return
	}
	value := fileValue{start: name.start}
	look := v.sourceCursor
	known := false
	if v.makes != nil {
		value.made, known = v.makes(&look)
	} else {
		first := look.peek().kind
		value.text, known = v.value(&look)
		known = known && v.ends(&look)
		value.list = value.text != "" && (first == '[' || first == '{' || first == '(' || strings.HasSuffix(value.text, "}") || strings.HasSuffix(value.text, "]"))
	}
	switch {
	case known:
	case v.makes == nil || !member:
		return // Where the names are followed, this place takes the meaning away.
	default:
		look = v.sourceCursor
		of := v.member(name.text, here.class)
		if first := look.next(); first.kind == wordToken && holdsNothing[look.word(first)] && v.ends(&look) {
			if v.empty == nil {
				v.empty = map[int]bool{}
			}
			if v.empty[name.start] = true; declares {
				of.declare(name.start)
			}
		} else if declares {
			of.shared = true
		}
		return
	}
	value.fixed = fixed
	if !member {
		if value.from = name.start; fixed {
			value.from = here.from // It can be used above its place, but not outside its block.
		}
		v.declareName(here, name.text, value)
		return
	}
	of := v.member(name.text, here.class)
	if of.start >= 0 {
		of.shared = true
		return
	}
	of.text, of.start, of.made, of.list, of.fixed = value.text, value.start, value.made, value.list, value.fixed
	if declares || !v.typed() && of.declared < 0 && !own {
		of.declare(name.start)
	}
}

// skipLine goes on after a line for the preprocessor.
func (v *valueReader) skipLine(at int) {
	if end := bytes.IndexByte(v.text[at:], '\n'); end >= 0 {
		v.pos = at + end
	} else {
		v.pos = len(v.text)
	}
	v.peeked = false
}

// directive reads #define BITS 1024. The mask leaves the value out, so it
// comes from the file itself.
func (v *valueReader) directive(at int) {
	line := v.content[at:min(len(v.content), at+longestValue)]
	if end := bytes.IndexByte(line, '\n'); end >= 0 {
		line = line[:end+1]
	}
	named := cDefines.FindSubmatchIndex(line)
	if named == nil {
		return
	}
	value := fileValue{start: at + named[2], to: len(v.text), shared: true, fixed: true}
	if parts := cDefine.FindSubmatchIndex(line); parts != nil {
		text, known := string(line[parts[4]:parts[5]]), false
		if text[0] >= '0' && text[0] <= '9' {
			text, known = valueNumber(text)
		} else {
			known = (text[0] == '"' || fixedName(text)) && valueOfInterest.MatchString(text)
		}
		value.text, value.shared = text, !known
	}
	name := string(line[named[2]:named[3]])
	v.words.see(name) // The rest of the line is not read.
	v.declareName(&collectBlock{}, name, value)
}

// fixedName says if a name in C or PHP is the one of a constant and not of a
// variable. Most have only capitals.
func fixedName(name string) bool {
	return strings.ToUpper(name) == name || slices.ContainsFunc([]string{"EVP_", "NID_", "OQS_", "SSL_", "SN_", "CURL_"}, func(start string) bool { return strings.HasPrefix(name, start) })
}

// phpByReference matches function load(string &$name.
var phpByReference = regexp.MustCompile(`function\s+&?\s*(\w+)\s*\([^(){}]*&\s*\$`)

var (
	cDefines = regexp.MustCompile(`^#[ \t]*define[ \t]+(\w+)`)
	cUndef   = regexp.MustCompile(`(?m)^[ \t]*#[ \t]*undef[ \t]+(\w+)`)
	cDefine  = regexp.MustCompile(`^#[ \t]*define[ \t]+(\w+)[ \t]+(?:\([ \t]*)?("[^"\\\r\n]*"|[0-9]\w*|[A-Za-z_]\w*(?:\(\))?)(?:[ \t]*\))?[ \t]*(?:/[/*][^\r\n]*)?\r?(?:\n|$)`)
)

// phpDefine reads define('BITS', 1024).
func (v *valueReader) phpDefine(start int, file *collectBlock) {
	look := v.sourceCursor
	if !look.accept('(') {
		return
	}
	name, plain := look.literal(look.next())
	if !plain || name == "" || !look.accept(',') {
		return
	}
	text, known := v.value(&look)
	v.words.see(name) // Here it is a text.
	v.declareName(file, name, fileValue{text: text, start: start, to: len(v.text), fixed: true, shared: !known || !look.accept(')')})
}

// A readBracket is a bracket that is open while the names are followed.
type readBracket struct {
	kind      byte
	start     int
	from      int    // Where its names start in the list of names seen.
	function  int    // Where the function starts that it is in.
	callee    string // The name of the call that it belongs to.
	call      bool   // It holds the arguments of a call, or an index.
	attribute bool   // In Rust, #[...].
	params    bool   // These are the parameters of a function.
	control   bool   // It belongs to an if, a while and so on.
	binds     bool   // It takes a value apart, as in const { bits } = sizes.
	object    bool   // In JavaScript, the entries of an object.
	arm       bool   // In Rust, what follows => in a match.
	value     bool   // After an = sign, up to the next comma.
	choices   int    // In JavaScript, a ? b : c that are open.
}

// A namePlace is one of the names somewhere in the file.
type namePlace struct {
	word, last, owner             string
	token, next, before, previous sourceToken
	ownerAt                       int
	class                         int
	member, arrow, direct         bool
	first                         string // The first word of the statement.
	newNames                      bool   // The words here are new names, as in for a, b in list.
	here                          *readBracket
	inLambda                      bool
}

// follow looks at each place that has one of the names. It finds the places
// that use the value, and the names that have another meaning too.
func (v *valueReader) follow() {
	if v.language == "php" && bytes.Contains(v.content, []byte("&")) {
		v.changers = map[string]bool{}
		for _, function := range phpByReference.FindAllSubmatch(v.content, -1) {
			v.changers[string(function[1])] = true
		}
	}
	python, script, rust, php := v.language == "python", v.language == "typescript", v.language == "rust", v.language == "php"
	open := []readBracket{{}}
	var seen []*fileValue // The names in the brackets that are open, which can turn out to be new names.
	share := func(from int) {
		for _, value := range seen[from:] {
			value.shared = true
		}
		seen = seen[:from]
	}
	at := namePlace{ownerAt: -1}
	class, bodies := 0, 0
	function, body, control := false, false, 0 // The next bracket has parameters. The next { is a function. The next ( belongs to an if.
	lambda, attribute := -1, false
	loop, loopDepth, pattern, closure, impl := false, 0, false, false, false
	statement := func() {
		at.first, loop, pattern, closure, impl, function, body, lambda = "", false, false, false, false, false, false, -1
	}
	for {
		token := v.next()
		for class != 0 && token.start >= v.bodies[class-1].to {
			class = v.bodies[class-1].parent
		}
		for bodies < len(v.bodies) && token.start >= v.bodies[bodies].from {
			bodies++
			class = bodies
		}
		here, next := &open[len(open)-1], v.peek()
		at.arrow = (next.kind == '=' || next.kind == '-') && v.follows(next, '>')
		word := ""
		switch token.kind {
		case 0:
			v.settle()
			return
		case wordToken:
			word = v.word(token)
			at.member = at.previous.kind == '.' && !(at.before.kind == '.' && at.before.end == at.previous.start) ||
				at.previous.kind == '>' && at.previous.start > 0 && v.text[at.previous.start-1] == '-' && (v.language == "c" || php)
			if at.first == "" {
				if at.first = word; script && word == "import" && (next.kind == '(' || next.kind == '.') {
					at.first = "-"
				}
			}
			switch {
			case at.member:
			case word == "def" || word == "function" || word == "fn":
				function = true
			case word == "lambda":
				lambda = len(open)
			case word == "impl":
				impl = true
			case word == "for" && (python || rust && !impl && next.kind != '<'):
				loop, loopDepth = true, 0
			case word == "as" && php:
				loop, loopDepth = true, len(open)
			case word == "in":
				loop = false
			case word == "let" && rust:
				pattern = true
			case controlWords[word]:
				control = 2
			case class != 0 && (python && (word == "setattr" || word == "__dict__" || word == "__setattr__" || word == "vars") ||
				script && word == "this" && (next.kind == '[' || at.previous.kind == '(' && (here.callee == "assign" || here.callee == "defineProperty" || here.callee == "defineProperties"))):
				v.bodies[class-1].open = true
			}
			if python && at.member && (word == "__dict__" || word == "__setattr__") && class != 0 {
				v.bodies[class-1].open = true
			}
			if of := v.names[word]; of != nil {
				at.word, at.token, at.next, at.class, at.here = word, token, next, class, here
				at.direct = class != 0 && (here.kind == '{' && v.bodies[class-1].from == here.start || python && at.first == word && v.directLine(class, token.start))
				at.newNames = loop || pattern || closure
				at.inLambda = lambda >= 0 && len(open) >= lambda
				seen = v.place(of, at, seen)
			}
			if at.member && at.previous.kind == '.' && at.before.kind != wordToken {
				at.owner, at.ownerAt = "", -1
			} else if at.member {
				at.owner, at.ownerAt = "."+word, -1 // Part of a longer name.
			} else {
				at.owner, at.ownerAt = word, token.start
			}
		case stringToken:
			if script && at.first == "import" {
				at.first = "-" // The import ends here.
			}
		case '#':
			if v.language == "c" && lineStart(v.text, token.start) {
				v.skipLine(token.start)
				statement()
			}
			attribute = rust && next.kind == '['
		case '(', '[', '{':
			block := readBracket{attribute: attribute, kind: token.kind, start: token.start, from: len(seen), function: here.function, control: control > 0}
			joined := at.previous.kind == wordToken && !usedAfter[at.last] && !bindingWords[v.language][at.last]
			block.call = token.kind != '{' && (joined || at.previous.kind == ')' || at.previous.kind == ']')
			block.binds = at.previous.kind == wordToken && bindingWords[v.language][at.last]
			switch token.kind {
			case '(':
				if block.params = function; block.call && at.previous.kind == wordToken {
					block.callee = at.last
				}
				function = false
			case '{':
				block.object = script && (strings.IndexByte("(,=:[?", at.previous.kind) >= 0 || at.last == "return" || at.last == "default")
				block.arm = rust && at.previous.kind == '>' && at.previous.start > 0 && v.text[at.previous.start-1] == '='
				if body {
					block.function = token.start
				}
				if !python && at.first != "import" && at.first != "use" && !pattern && !closure && !(rust && loop) { // for Conf { bits } in list
					statement()
				}
			}
			attribute = false
			if len(open) < scriptBrackets {
				open = append(open, block)
			}
		case ')', ']', '}':
			if len(open) == 1 {
				break
			}
			block := open[len(open)-1]
			open = open[:len(open)-1]
			outer := &open[len(open)-1]
			switch {
			case v.newNames(block, *outer, token, next, at.arrow):
				share(block.from)
			case outer.value, block.call && !rust, token.kind == '}' && !block.object && !python && (!rust || block.arm):
				seen = seen[:min(len(seen), block.from)]
			}
			if block.arm {
				outer.value = false
			}
			if block.params {
				body = true
			}
			if block.attribute {
				statement() // #[cfg(test)] use crate::sizes::BITS;
			}
			if loop && php && len(open) < loopDepth {
				loop = false
			}
			if token.kind == '}' && !python && at.first != "import" && at.first != "use" && !loop && !pattern && !closure {
				statement()
			}
		case ',':
			here.value = false
		case ':':
			if lambda == len(open) {
				lambda = -1
			} else if python && len(open) == 1 {
				seen, at.first = seen[:0], "" // def f(self): self.bits: int = 4096
			}
			here.choices = max(0, here.choices-1)
		case '?':
			if script && at.previous.kind != '?' && strings.IndexByte(".?:),", next.kind) < 0 {
				here.choices++
			}
		case '|':
			if rust {
				if closure {
					closure = false
				} else if strings.IndexByte("(,={;>[\x00", at.previous.kind) >= 0 || at.last == "move" || at.last == "return" {
					closure = true
				}
			}
		case '=':
			if v.assigns(token) {
				if pattern = false; python && len(open) == 1 {
					share(0)
				}
				here.value = true
			} else if rust && v.follows(token, '>') {
				share(min(here.from, len(seen)))
				here.value = true
			}
		case ';', lineToken:
			here.value, here.choices = false, 0
			if here.kind != '(' {
				seen = seen[:min(here.from, len(seen))]
			}
			if token.kind == ';' || len(open) == 1 {
				statement()
			}
		}
		if python && token.kind == '*' && at.last == "import" {
			v.allNames = token.start
		}
		if token.kind != wordToken && token.kind != '.' && token.kind != '?' {
			at.owner, at.ownerAt = "", -1
		}
		if control > 0 {
			control--
		}
		at.before, at.previous, at.last = at.previous, token, word
	}
}

// directLine says if a line of Python that starts here is in the body of the
// class and in none of its functions. It can be in an if or the like.
func (v *valueReader) directLine(class, at int) bool {
	width, body := v.width(at), v.width(v.bodies[class-1].from)
	for from := max(0, at-classLine); width > body; {
		end := bytes.LastIndexByte(v.text[from:at], '\n')
		if end < 0 {
			return false
		}
		start := from + bytes.LastIndexByte(v.text[from:from+end], '\n') + 1
		word := start
		for word < from+end && (v.text[word] == ' ' || v.text[word] == '\t') {
			word++
		}
		if at = start; word == from+end || v.text[word] == '\r' || !v.code[word] || word-start >= width {
			continue
		}
		width = word - start
		if text := v.text[word:]; bytes.HasPrefix(text, []byte("def ")) || bytes.HasPrefix(text, []byte("async ")) || bytes.HasPrefix(text, []byte("class ")) {
			return false
		}
	}
	return width == body
}

// classLine is how far back the lines around such a line are looked for.
const classLine = 4096

// newNames says if the words in a bracket that closes are new names, as the
// parameters of a function are, or [a, b] in [a, b] = list.
func (v *valueReader) newNames(block, outer readBracket, token, next sourceToken, arrow bool) bool {
	switch {
	case block.params, block.binds, !block.call && next.kind == '=' && v.assigns(next):
		return true
	case arrow && v.language != "rust" && v.language != "python" && !(next.kind == '-' && (v.language == "c" || v.language == "php")):
		return v.language != "php"
	case v.language == "typescript" && token.kind == ')' && !block.control:
		return next.kind == '{' || next.kind == ':' && !(block.call && outer.choices > 0)
	case v.language == "typescript" && !block.call && next.kind == wordToken:
		word := v.word(next)
		return word == "of" || word == "in"
	case v.language == "c" && token.kind == ']' && !block.call:
		return next.kind == ':' || next.kind == '='
	}
	return false
}

// settle takes the meaning away from the names that turned out to be unclear.
func (v *valueReader) settle() {
	byReference := v.language == "c" && (bytes.Contains(v.text, []byte("::")) || bytes.Contains(v.text, []byte("class ")) || bytes.Contains(v.text, []byte("namespace")) || bytes.Contains(v.text, []byte("template")))
	loose := v.language == "php" && (bytes.Contains(v.content, []byte("$GLOBALS")) || bytes.Contains(v.content, []byte("extract(")) || bytes.Contains(v.content, []byte("$$")))
	if v.language == "c" && bytes.Contains(v.content, []byte("undef")) {
		for _, line := range cUndef.FindAllSubmatch(v.content, -1) { // The mask leaves these lines out.
			if of := v.names[string(line[1])]; of != nil && of.plain != nil {
				of.plain.shared = true
			}
		}
	}
	if v.language == "csharp" && bytes.Contains(v.content, []byte("partial")) {
		for _, bodies := range v.classes {
			for _, class := range bodies {
				if len(bodies) > 1 {
					v.bodies[class-1].open = true // The other part can change its fields.
				}
			}
		}
	}
	for name, of := range v.names {
		if value := of.plain; value != nil && value.start < v.allNames {
			value.shared = true
		}
		if value := of.plain; value != nil && (byReference && !value.fixed && value.passed > 1 || loose && strings.HasPrefix(name, "$")) {
			value.shared = true
		}
		for class, value := range of.members {
			if of.open || v.bodies[class-1].open || value.start < 0 || v.typed() && value.declared < 0 {
				value.shared = true
			}
			if len(of.members) > 1 { // A class that builds on another one can change what that one has.
				v.shareBases(of, class)
			}
		}
	}
}

// shareBases takes the meaning away from this name in the classes that the
// class builds on.
func (v *valueReader) shareBases(of *fileName, class int) {
	for steps, list := 0, []int{class}; len(list) != 0 && steps < 32 && v.work.more(); steps++ {
		class, list = list[0], list[1:]
		for _, base := range v.bodies[class-1].bases {
			for _, one := range v.classes[base] {
				if value := of.members[one]; value != nil && one != class {
					value.shared = true
				}
				if len(list) < 32 {
					list = append(list, one)
				}
			}
		}
	}
}

// changes says if a sign after a name gives it another value.
func (v *valueReader) changes(next sourceToken) bool {
	c := v.sourceCursor
	c.next()
	after := c.peek()
	close := after.start == next.end
	switch next.kind {
	case '=':
		return !close || after.kind != '=' && after.kind != '>'
	case '+', '-':
		return close && (after.kind == next.kind || after.kind == '=')
	case '*', '/', '%', '&', '|', '^', '~', ':', '?':
		return close && (after.kind == '=' && !v.follows(after, '=') || after.kind == next.kind && v.follows(after, '=')) // **= and ??=
	case '<', '>':
		return close && after.kind == next.kind && (v.follows(after, '=') || v.follows(after, '>') && after.end+1 < len(v.text) && v.text[after.end+1] == '=')
	}
	return false
}

// place decides if a place uses the value of a name or gives the name another
// meaning. It gives the list of the names that are seen in the brackets.
func (v *valueReader) place(of *fileName, at namePlace, seen []*fileValue) []*fileValue {
	next, previous := at.next.kind, at.previous.kind
	changed := v.changes(at.next) || (previous == '+' || previous == '-') && at.before.kind == previous && v.language != "python" // ++bits
	if v.empty[at.token.start] {
		return seen
	}
	if at.member && v.language == "rust" && at.first == "use" {
		if of.plain != nil && at.owner != "super" && at.owner != ".super" {
			of.plain.shared = true // use crate::sizes::BITS; beside a constant that is there for tests only.
		}
		return seen
	}
	if at.member {
		return v.memberPlace(of, at, seen, changed)
	}
	if previous == '#' {
		return seen // this.#bits is another field than this.bits.
	}
	// All that this name can stand for here: a name of the file or the
	// function, and in Java and C# a field too.
	var holds [classDepth + 2]*fileValue
	many := 0
	var field *fileValue
	if of.plain != nil {
		holds[0], many = of.plain, 1
	}
	if v.typed() {
		inherits := false
		for class := at.class; class != 0; class = v.bodies[class-1].parent {
			if value := of.members[class]; value != nil {
				if holds[many] = value; field == nil && !inherits {
					field = value
				}
				many++
			}
			inherits = inherits || len(v.bodies[class-1].bases) != 0
		}
	} else if at.direct || v.language == "typescript" && at.here.kind == '(' && scriptFields[at.last] { // constructor(private readonly key: Key)
		if value := of.members[at.class]; value != nil {
			holds[many] = value
			many++
		}
	}
	if many == 0 {
		return seen
	}
	bound := v.bound(at, changed)
	for _, value := range holds[:many] {
		switch {
		case at.token.start == value.start || at.token.start == value.declared:
		case bound, value.list && (next == '[' || next == '.' && !v.readsOnly()):
			value.shared = true
		case !at.here.value && !(v.language == "rust" && upper(at.word)):
			seen = append(seen, value)
		}
	}
	if bound {
		return seen
	}
	use := of.plain
	if use == nil || at.token.start < use.from || use.to != 0 && at.token.start >= use.to {
		use = field
	}
	if use == nil || at.token.start == use.start || at.token.start == use.declared {
		return seen
	}
	if v.language == "php" && strings.HasPrefix(at.word, "$") {
		if use.start < at.here.function {
			return seen // A function does not see the names outside it.
		}
		if at.here.kind == '(' && (phpChanges[at.here.callee] || v.changers[at.here.callee]) {
			use.shared = true
			return seen
		}
	}
	if at.here.kind == '(' && at.here.call {
		use.passed++
	}
	key := ""
	if v.language == "typescript" && at.here.kind == '{' && (previous == '{' || previous == ',') && (next == ',' || next == '}') {
		if !at.here.object {
			return seen
		}
		key = at.word + ": " // { bits } stands for { bits: bits }.
	}
	if previous == '>' && v.text[max(0, at.previous.start-1)] != '=' {
		return seen
	}
	v.use(use, at, at.token.start, previous, at.last, key)
	return seen
}

func upper(word string) bool { return strings.ToUpper(word) == word }

// memberPlace is place for self.bits, this.bits and Sizes.BITS.
func (v *valueReader) memberPlace(of *fileName, at namePlace, seen []*fileValue, changed bool) []*fileValue {
	var use *fileValue
	known := at.ownerAt >= 0
	switch {
	case !known:
	case ownWords[at.owner]:
		if at.class != 0 {
			use = of.members[at.class]
		}
	default:
		found := 0
		for _, class := range v.classes[at.owner] {
			if value := of.members[class]; value != nil {
				use = value
				found++
			}
		}
		if known = found == 1; !known {
			use = nil
		}
	}
	first, word := byte(0), ""
	if at.ownerAt >= 0 {
		first, word = v.before(at.ownerAt)
	}
	next := at.next.kind
	changed = changed || at.newNames || next == '(' || word == "as" || word == "del" || word == "out" || word == "ref" ||
		v.language == "python" && next == ':' && at.here.kind == 0 && at.first == at.owner
	if use == nil {
		if changed && next != '(' {
			if of.open = of.open || !known; known && at.class != 0 && len(of.members) != 0 {
				v.shareBases(of, at.class)
			}
		}
		return seen
	}
	if at.token.start == use.start || at.token.start == use.declared {
		return seen
	}
	if changed || use.list && (next == '[' || next == '.' && !v.readsOnly()) {
		use.shared = true
		return seen
	}
	if !at.here.value {
		seen = append(seen, use)
	}
	v.use(use, at, at.ownerAt, first, word, "")
	return seen
}

// readsOnly says if the call on a list only reads it, as in names.join(":").
func (v *valueReader) readsOnly() bool {
	look := v.sourceCursor
	look.next()
	word := look.next()
	return word.kind == wordToken && readsList[look.word(word)]
}

// bound says if this place gives a name that stands alone another meaning.
func (v *valueReader) bound(at namePlace, changed bool) bool {
	next, previous := at.next.kind, at.previous.kind
	if changed {
		// A named argument in Python, as in f(bits=bits), is no value of the name.
		return !(v.language == "python" && next == '=' && at.here.kind == '(' && !at.here.params && !at.inLambda)
	}
	if at.last != "" && !usedAfter[at.last] || next == '(' {
		return true
	}
	fixed := v.language == "rust" && upper(at.word) // In a pattern, it stands for its value.
	if at.newNames && !fixed || at.arrow && !fixed && v.language != "php" && !(v.language == "c" && next == '-') {
		return true
	}
	dots := previous == '.' && at.before.kind == '.'
	switch v.language {
	case "python":
		return at.inLambda && (previous == ',' || previous == '*') || at.first == "from" || at.first == "import" || at.first == "case" ||
			next == ':' && at.here.kind == 0 && (previous == lineToken || previous == ';' || previous == 0)
	case "typescript":
		return at.first == "import" || next == wordToken && (string(v.text[at.next.start:at.next.end]) == "of" || at.here.control && string(v.text[at.next.start:at.next.end]) == "in")
	case "rust":
		return at.first == "use"
	case "php":
		return previous == '&' || at.first == "use"
	}
	if dots || v.language == "c" && next == '{' {
		return true
	}
	// List<String> names, int[] sizes, int *bits, and int? bits. Beside a value
	// these signs compare or calculate.
	sign := previous == '>' && v.text[max(0, at.previous.start-1)] != '=' && v.text[max(0, at.previous.start-1)] != '-' || previous == ']' || previous == '*' || previous == '&' || previous == '?'
	number := at.before.kind == wordToken && v.text[at.before.start] >= '0' && v.text[at.before.start] <= '9'
	return sign && !number && !at.here.control && (strings.IndexByte(";=,){[", next) >= 0 || next == ':' && previous != '?')
}

// use keeps a place that can get the value.
func (v *valueReader) use(value *fileValue, at namePlace, start int, first byte, word, key string) {
	if v.makes != nil {
		if v.reads == nil {
			v.reads = map[int]*fileValue{}
		}
		v.reads[start], v.reads[at.token.start] = value, value
		return
	}
	next := at.next.kind
	if first == wordToken && word != "return" || strings.IndexByte("(,=:[{>|&w", first) < 0 || strings.IndexByte(",)]};nw\x00", next) < 0 {
		return // The value is only a part of something here.
	}
	if next == wordToken && !v.ends(&v.sourceCursor) || bytes.ContainsAny(v.content[start:at.token.end], "\r\n") {
		return
	}
	v.uses = append(v.uses, valueUse{start: start, end: at.token.end, value: value, key: key})
}

// before gives the sign or the word before a name that starts here.
func (c *sourceCursor) before(at int) (byte, string) {
	for at > 0 && c.blank(at-1, true) {
		at--
	}
	if at == 0 {
		return 0, ""
	}
	if !sourceWord(c.text[at-1]) {
		return c.text[at-1], ""
	}
	start := at
	for start > 0 && at-start < longestName && sourceWord(c.text[start-1]) {
		start--
	}
	return wordToken, string(c.text[start:at])
}
