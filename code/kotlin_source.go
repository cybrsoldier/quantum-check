// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"context"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

// Kotlin uses the cryptography of Java, so a file of Kotlin is written the way
// Java says the same, and the reader for Java does the rest:
//
//	val maker = KeyPairGenerator.getInstance("RSA").apply { initialize(1024) }
//
// becomes
//
//	final var maker = KeyPairGenerator.getInstance("RSA"); { maker.initialize(1024); }
//
// Everything stays on its line. The result is for that reader only: Java would
// not compile all of it, and what says nothing about cryptography can look odd.

// kotlinDepth is how many brackets and blocks can be in each other. What is
// deeper is copied as it is.
const kotlinDepth = 100

// kotlinTypes is how much of a type is read.
const kotlinTypes = 256

type kotlinReader struct {
	tokens  []kotlinToken
	i       int
	out     bytes.Buffer
	line    int
	depth   int
	made    int // Names that this file does not have.
	inserts []kotlinInsert
	work    *parseWork

	names  map[string]string // What a name stands for here, as it in { it.sign() }.
	before []kotlinName      // What the names stood for until now, to go back at the end of a block.
	owners []kotlinOwner     // The objects of apply { } and the like, whose methods need no name before them.
	static bool              // The members of an object belong to no value of a class.
	open   bool              // Another class can be made from this one.
	loose  bool              // This is an interface, whose members can all be changed.
	class  string
	room   int // How long the Java text can get with names that this reader adds.

	whole      string                     // The class for the file.
	methods    map[string]bool            // Names of all functions of the file.
	declared   map[string]bool            // Names of all its properties and parameters.
	companions map[string]bool            // Names of companion objects.
	calls      map[string]bool            // Names of properties and parameters that hold a function.
	kinds      map[string]string          // The class that a name has, or nothing when it has two.
	classes    map[string]map[string]bool // The functions of each class.
	above      map[string]bool            // Classes that have others above them.
	takes      []kotlinTakes              // The parameters that were read last.
	given      []string                   // Those of the class around that are no properties.
	fills      [][2]string                // Properties that only hold one of these.
}

// kotlinOnly is behind the name of a parameter that only the start of its class
// can use, as in class Hash(name: String). It is no property.
const kotlinOnly = "$given"

type kotlinTakes struct {
	kind, name string
	spare      bool // It has a value when the call gives none.
	held       bool // It is a property too.
	changes    bool // One that can get another value.
}

// kotlinSpare marks a parameter with a value of its own.
const kotlinSpare = "Spare"

type kotlinName struct{ name, other string }

type kotlinOwner struct {
	name, label string
	class       string // Or nothing when it is not known.
}

// A kotlinInsert goes before what was written at a place, as return before the
// last value of a block.
type kotlinInsert struct {
	at   int
	text string
	last bool // It comes after others for the same place.
}

// kotlinAsJava writes a file of Kotlin as Java. The name is that of the file.
func kotlinAsJava(ctx context.Context, content []byte, name string) []byte {
	work := &parseWork{ctx: ctx}
	tokens := kotlinTexts(work, content, kotlinTokens(work, content, func(int, int) {}))
	k := &kotlinReader{tokens: tokens, line: 1, work: work, names: map[string]string{}, static: true, room: 4*len(content) + 1<<16}
	k.out.Grow(len(content) + len(content)/4)
	k.file(strings.TrimSuffix(path.Base(name), path.Ext(name))+"Kt", strings.EqualFold(path.Ext(name), ".kts"))
	if measured := sourceWork(ctx); measured != nil {
		measured.lexer += work.steps
	}
	for lines := 1 + len(sourceLineBreaks(ctx, content)); k.line < lines; k.line++ {
		k.out.WriteByte('\n')
	}
	if len(k.inserts) == 0 {
		return k.out.Bytes()
	}
	slices.SortStableFunc(k.inserts, func(a, b kotlinInsert) int {
		if a.at == b.at && a.last != b.last {
			if a.last {
				return 1
			}
			return -1
		}
		return a.at - b.at
	})
	var out bytes.Buffer
	written, at := k.out.Bytes(), 0
	for _, insert := range k.inserts {
		out.Write(written[at:insert.at])
		if out.Len() != 0 && sourceWord(out.Bytes()[out.Len()-1]) {
			out.WriteByte(' ')
		}
		out.WriteString(insert.text)
		at = insert.at
	}
	out.Write(written[at:])
	return out.Bytes()
}

// fromKotlin says for each finding that it is from a Kotlin file.
func fromKotlin(lists ...[]engine.Observation) {
	for _, list := range lists {
		for i := range list {
			if list[i].Source == "java_source" {
				list[i].Source = "kotlin_source"
			}
		}
	}
}

// put writes a piece of Java.
func (k *kotlinReader) put(text string) {
	if text == "" {
		return
	}
	if so := k.out.Bytes(); len(so) != 0 && sourceWord(text[0]) && sourceWord(so[len(so)-1]) {
		k.out.WriteByte(' ')
	}
	k.out.WriteString(text)
}

// at moves to the line of a token.
func (k *kotlinReader) at(i int) {
	if i < len(k.tokens) {
		for ; k.line < k.tokens[i].line; k.line++ {
			k.out.WriteByte('\n')
		}
	}
}

// write writes a token, or another text in its place, and goes on.
func (k *kotlinReader) write(text string) {
	k.at(k.i)
	k.put(text)
	k.i++
}

func (k *kotlinReader) insert(at int, text string) {
	k.inserts = append(k.inserts, kotlinInsert{at: at, text: text})
	k.room -= len(text)
}

// grown says if the names that this reader adds have made the text very long.
// From then on names stay as they are.
func (k *kotlinReader) grown() bool { return k.out.Len() > k.room }

// call gives a name another meaning, or none, up to the end of the block.
func (k *kotlinReader) call(name, other string) {
	if now := k.names[name]; now != other {
		k.before = append(k.before, kotlinName{name, now})
		if k.names[name] = other; other == "" {
			delete(k.names, name)
		}
	}
}

// back takes the names back to what they were at a mark.
func (k *kotlinReader) back(mark int) {
	for len(k.before) > mark {
		last := k.before[len(k.before)-1]
		k.before = k.before[:len(k.before)-1]
		if k.names[last.name] = last.other; last.other == "" {
			delete(k.names, last.name)
		}
	}
}

func (k *kotlinReader) token(i int) kotlinToken {
	if i < 0 || i >= len(k.tokens) {
		return kotlinToken{}
	}
	return k.tokens[i]
}

func (k *kotlinReader) is(i int, text string) bool {
	return i >= 0 && i < len(k.tokens) && k.tokens[i].text == text
}

func (k *kotlinReader) word(i int) bool { return k.token(i).kind == wordToken }

// pair is where the bracket at i closes.
func (k *kotlinReader) pair(i int) int { return min(k.tokens[i].pair, len(k.tokens)) }

func (k *kotlinReader) more(end int) bool { return k.i < end && k.work.more() }

// deeper counts the brackets around. Too deep, it copies the rest.
func (k *kotlinReader) deeper(end int) bool {
	if k.depth < kotlinDepth {
		k.depth++
		return true
	}
	for k.more(end) {
		if k.token(k.i).breaks {
			k.put(";")
		}
		k.write(k.sign(k.i))
	}
	return false
}

// sign is what Java has for a sign of Kotlin.
func (k *kotlinReader) sign(i int) string {
	token := k.token(i)
	if token.kind != 0 {
		return token.text
	}
	switch token.text {
	case "===":
		return "=="
	case "!==":
		return "!="
	case "..", "..<":
		return "+"
	case "?:":
		return "? null :"
	case "?.":
		return "."
	case "!!", "@", "#", "\\":
		return ""
	}
	return token.text
}

// These signs and words go on in the next line.
var (
	kotlinOpen  = wordSet("= . ?. ?: :: -> .. ..< == != === !== <= >= && || + - * / % += -= *= /= %= , ( [ { < : in is as and or xor shl shr ushr to until downTo step by ! &")
	kotlinGoes  = wordSet(". ?. ?: :: && || as")
	kotlinInfix = map[string]string{"and": "&", "or": "|", "xor": "^", "shl": "<<", "shr": ">>", "ushr": ">>>", "to": "+", "until": "+", "downTo": "+", "step": "+", "in": "==", "is": "instanceof"}
)

// stops says if a sign ends an expression.
func (k *kotlinReader) stops() bool {
	token := k.token(k.i)
	if token.kind == wordToken {
		return token.text == "else"
	}
	switch token.text {
	case ")", "]", "}", ",", ";", "->":
		return token.kind == 0
	}
	return false
}

// newLine says if the next token starts another statement.
func (k *kotlinReader) newLine(i int) bool {
	token, last := k.token(i), k.token(i-1)
	return token.breaks && !(last.kind != stringToken && kotlinOpen[last.text]) && !(token.kind != stringToken && kotlinGoes[token.text])
}

func (k *kotlinReader) over(end int) bool { return k.i >= end || k.stops() || k.newLine(k.i) }

// file reads a whole file. What is outside of a class is static in a class for
// the file, and a script is one method.
func (k *kotlinReader) file(name string, script bool) {
	end := len(k.tokens)
	k.class = strings.Map(func(r rune) rune {
		if r < 0x80 && !sourceWord(byte(r)) {
			return '_'
		}
		return r
	}, name)
	k.whole = k.class
	k.imports()
	k.look(script)
	if !script {
		k.constants()
	}
	for k.more(end) {
		switch {
		case k.is(k.i, ";"):
			k.i++
			continue
		case k.is(k.i, "@") && k.is(k.i+1, "file"):
			k.annotation(false)
			continue
		case k.is(k.i, "package"):
			k.write("package")
			k.path()
			k.put(";")
			continue
		case k.is(k.i, "import") && k.word(k.i+1):
			k.at(k.i)
			written := k.out.Len()
			k.write("import")
			k.path()
			if k.is(k.i, "as") && !k.newLine(k.i) {
				whole := k.names[k.token(k.i+1).text]
				if k.i += 2; hidesKnown(whole) {
					k.out.Truncate(written) // Its short name stands for the known class here.
					continue
				}
			}
			k.put(";")
			continue
		}
		break
	}
	k.at(k.i)
	if k.put("class " + k.class + " {"); script {
		k.put("void main() {")
	}
	for k.more(end) {
		if k.members(end, !script); k.i < end {
			k.i++ // A bracket that nothing opened.
		}
	}
	if k.put("}"); script {
		k.put("}")
	}
}

// hidesKnown says if an import of this class in Java would hide a class that
// the rules know. In Kotlin it does not when the import gives it another name.
func hidesKnown(whole string) bool {
	end := strings.LastIndexByte(whole, '.')
	return end >= 0 && !javaLibrary(whole) && (javaShort[whole[end+1:]] || whole[end+1:] == "SSLContext")
}

// path copies a name such as java.security.*.
func (k *kotlinReader) path() {
	for first := true; k.i < len(k.tokens) && (first || !k.token(k.i).breaks); first = false {
		if text := k.token(k.i).text; !k.word(k.i) && text != "." && text != "*" || text == "as" && !k.is(k.i-1, ".") {
			return
		}
		k.write(k.token(k.i).text)
	}
}

// imports finds the classes that get another name, as in import
// java.security.MessageDigest as Digest.
func (k *kotlinReader) imports() {
	others := map[string]string{}
	imported := map[string]bool{}
	seen := map[string]int{}
	for i := 0; i < len(k.tokens) && k.work.more(); i++ {
		if k.word(i) && !k.is(i-1, ".") && !k.is(i-1, "?.") {
			seen[k.tokens[i].text]++
		}
		if k.is(i, "typealias") && k.word(i+1) && k.is(i+2, "=") && k.word(i+3) {
			if kind, after := k.typeAt(i + 3); after >= len(k.tokens) || k.tokens[after].breaks || k.is(after, ";") {
				others[k.tokens[i+1].text] = kind
			}
			i += 2
			continue
		}
		if !k.is(i, "import") || i != 0 && !k.tokens[i].breaks && !k.is(i-1, ";") {
			continue
		}
		var parts []string
		for i++; k.word(i) && len(parts) < 32; i += 2 {
			if parts = append(parts, k.tokens[i].text); !k.is(i+1, ".") {
				i++
				break
			}
		}
		if len(parts) == 0 {
			continue
		}
		if k.is(i, "as") && k.word(i+1) && !k.tokens[i].breaks {
			others[k.tokens[i+1].text] = strings.Join(parts, ".")
			imported[k.tokens[i+1].text] = true
			i++
		} else if i--; len(parts) != 0 {
			seen[parts[len(parts)-1]]++
		}
	}
	for name, whole := range others {
		if len(whole) > longestName {
			continue
		}
		short := whole[strings.LastIndexByte(whole, '.')+1:]
		if seen[short] != 0 || !imported[name] {
			short = whole // The file has another class of this name, or no import of this one.
		}
		k.names[name] = short
	}
}

// look goes through the file once for the names that it declares.
func (k *kotlinReader) look(script bool) {
	k.methods, k.declared, k.companions = map[string]bool{}, map[string]bool{}, map[string]bool{"Companion": true}
	k.calls, k.kinds, k.classes, k.above = map[string]bool{}, map[string]string{}, map[string]map[string]bool{}, map[string]bool{}
	type around struct {
		name string
		end  int
	}
	var open []around
	for i := 0; i < len(k.tokens) && k.work.more(); i++ {
		token := k.tokens[i]
		for len(open) != 0 && open[len(open)-1].end < i {
			open = open[:len(open)-1]
		}
		switch {
		case token.kind != wordToken:
		case (token.text == "class" || token.text == "interface" || token.text == "object") && k.word(i+1):
			name := k.tokens[i+1].text
			body, above := k.bodyOf(i + 2)
			if k.above[name] = k.above[name] || above; k.classes[name] == nil {
				k.classes[name] = map[string]bool{}
			}
			if body >= 0 {
				open = append(open, around{name, k.pair(body)})
			}
			if token.text == "object" && k.is(i-1, "companion") {
				k.companions[name] = true
			}
		case token.text == "fun" && !k.is(i-1, "."):
			at := i + 1
			if k.is(at, "<") {
				at = k.generic(at)
			}
			for k.word(at) && (k.is(at+1, ".") || k.is(at+1, "?") || k.is(at+1, "<")) && at-i < 64 {
				if at++; k.is(at, "<") {
					at = k.generic(at)
				}
				for k.is(at, "?") || k.is(at, ".") || k.is(at, "?.") {
					at++
				}
			}
			if name := k.token(at).text; k.word(at) {
				k.methods[name] = true
				if len(open) != 0 {
					k.classes[open[len(open)-1].name][name] = true
				}
			}
		case k.is(i-1, "val") || k.is(i-1, "var") || k.is(i+1, ":"):
			k.declared[token.text] = true
			kind := ""
			if k.is(i+1, ":") {
				after := i + 2
				kind, after = k.typeAt(after)
				for j := i + 2; j < after; j++ {
					k.calls[token.text] = k.calls[token.text] || k.is(j, "->") // hash: (String) -> String
				}
			} else if k.is(i+1, "=") {
				k.calls[token.text] = k.calls[token.text] || k.is(i+2, "{") || k.is(i+2, "fun") || k.is(i+2, "::")
				if k.word(i+2) && k.is(i+3, "(") {
					kind = k.tokens[i+2].text
				}
			}
			if known, some := k.kinds[token.text]; some && known != kind {
				kind = ""
			}
			k.kinds[token.text] = kind
		}
	}
}

// bodyOf gives the { of a class after its name, or -1, and says if there are
// classes above it.
func (k *kotlinReader) bodyOf(i int) (open int, above bool) {
	for steps := 0; i < len(k.tokens) && steps < kotlinTypes; steps++ {
		switch token := k.tokens[i]; {
		case k.is(i, "{"):
			return i, above
		case k.is(i, ":"):
			above = true
		case token.breaks && !kotlinOpen[k.token(i-1).text]:
			return -1, above
		case k.is(i, "("):
			i = k.pair(i)
		case k.is(i, "<"):
			if to := k.generic(i); to != i {
				i = to - 1
			}
		case token.kind != wordToken && !k.is(i, ",") && !k.is(i, ".") && !k.is(i, "@"):
			return -1, above
		}
		i++
	}
	return -1, above
}

// constants finds const val NAME outside of every class. Where it is used, it
// gets the name of the file, as in KeysKt.NAME. So it stays clear in a class
// that has another one above it, where NAME alone could be a name of that one.
func (k *kotlinReader) constants() {
	const some = 1 << 10
	first := map[string]bool{}
	for i := 0; i < len(k.tokens) && len(first) < some && k.work.more(); i++ {
		switch token := k.tokens[i]; {
		case token.kind != 0:
			if token.text == "val" && k.word(i+1) && token.kind == wordToken && (k.is(i-1, "const") || fixedName(k.tokens[i+1].text)) {
				first[k.tokens[i+1].text] = true
			}
		case token.pair > i:
			i = token.pair
		}
	}
	declared := map[string]int{}
	for i := range k.tokens {
		if name := k.tokens[i].text; first[name] && k.tokens[i].kind == wordToken && (k.is(i-1, "val") || k.is(i-1, "var") || k.is(i-1, "object") || k.is(i-1, "class") || k.is(i+1, ":") || k.is(i+1, "->")) {
			declared[name]++
		}
	}
	for name := range first {
		if declared[name] == 1 && k.names[name] == "" {
			k.names[name] = k.whole + "." + name
		}
	}
}

// A kotlinValue is where the value of an expression was written. A block or an
// if has one for each way through it.
type kotlinValue struct {
	places []int
	ends   []int  // Where they end, when that is known.
	inside bool   // They are in blocks of their own.
	kind   string // Its class, when that is known.
}

// also adds the value of another branch.
func (v *kotlinValue) also(other kotlinValue) {
	v.places, v.ends = append(v.places, other.places...), append(v.ends, other.ends...)
	if v.kind == "" {
		v.kind = other.kind
	}
}

// give puts the start of a statement before a value, as in final var key =. A
// value in blocks needs the name first: final var key; { key = ...; }.
func (k *kotlinReader) give(value kotlinValue, start int, declares, name string) {
	if len(value.places) == 0 {
		value.places = []int{start}
	}
	if !value.inside {
		k.insert(value.places[0], declares+name)
		return
	}
	if declares != "" {
		if value.kind != "" && strings.HasSuffix(declares, "var ") {
			declares = strings.TrimSuffix(declares, "var ") + value.kind + " "
		}
		k.insert(start, declares+strings.TrimSuffix(name, " = ")+"; ")
	}
	for _, place := range value.places {
		if len(name) > 2*longestName || k.grown() {
			return
		}
		k.insert(place, name)
	}
}

// members reads statements, or what a class has in it, up to end or to a
// bracket that closes. It gives the value of the last one.
func (k *kotlinReader) members(end int, class bool) (value kotlinValue, count int) {
	if !k.deeper(end) {
		return
	}
	defer func() { k.depth-- }()
	for k.more(end) {
		if k.token(k.i).kind == 0 {
			switch k.token(k.i).text {
			case ";", ",":
				k.i++
				continue
			case ")", "]", "}":
				return
			}
		}
		from := k.i
		value = k.statement(end, class)
		count++
		if k.i == from {
			k.write(k.sign(k.i))
		}
	}
	return
}

// closed ends a statement.
func (k *kotlinReader) closed() {
	if so := k.out.Bytes(); len(so) != 0 && so[len(so)-1] != ';' && so[len(so)-1] != '}' {
		k.put(";")
	}
}

// block reads { ... } with the names that it adds.
func (k *kotlinReader) block(from int, names map[string]string) (value kotlinValue) {
	end := k.pair(from)
	k.i = from
	k.write("{")
	value, _ = k.within(end, names)
	k.closed()
	k.i = end
	k.write("}")
	if value.inside = true; len(value.places) == 0 {
		value.places = nil
	}
	return value
}

// within reads the statements up to end with these names.
func (k *kotlinReader) within(end int, names map[string]string) (kotlinValue, int) {
	mark := len(k.before)
	for name, now := range names {
		k.call(name, now)
	}
	value, count := k.members(end, false)
	k.back(mark)
	return value, count
}

var kotlinModifiers = wordSet("public private protected internal open final abstract sealed data inner enum annotation value inline noinline crossinline tailrec external suspend " +
	"override lateinit const operator infix expect actual vararg reified companion fun")

// statement reads one statement. Only an expression has a value.
func (k *kotlinReader) statement(end int, class bool) (value kotlinValue) {
	start := k.out.Len()
	has := map[string]bool{}
	i := k.i
	for i < end && k.work.more() {
		if k.is(i, "@") {
			k.i = i
			if k.annotation(true); k.i == i {
				break
			}
			i = k.i
			continue
		}
		text := k.token(i).text
		if !k.word(i) || !kotlinModifiers[text] || !(k.word(i+1) || k.is(i+1, "@")) || text == "fun" && !k.is(i+1, "interface") || kotlinInfix[k.token(i+1).text] != "" {
			break
		}
		has[text] = true
		i++
	}
	declares := true
	next := k.token(i + 1)
	switch k.token(i).text {
	case "val", "var":
		declares = next.kind == wordToken || next.text == "(" || next.text == "<"
	case "fun":
		declares = next.kind == wordToken || next.text == "<" || next.text == "(" && k.is(k.pair(i+1)+1, ".")
	case "class", "interface", "typealias":
		declares = next.kind == wordToken
	case "object":
		declares = next.kind == wordToken || has["companion"]
	case "init":
		declares = class && next.text == "{"
	case "constructor":
		declares = class && next.text == "("
	default:
		declares = false
	}
	if !declares || k.token(i).kind != wordToken {
		return k.action(end)
	}
	if has["expect"] { // Code for several platforms declares it once more, with what it does.
		written, line, inserts := k.out.Len(), k.line, len(k.inserts)
		defer func() {
			k.out.Truncate(written)
			k.line, k.inserts = line, k.inserts[:inserts]
		}()
	}
	shown := ""
	switch {
	case has["private"]:
		shown = "private "
	case has["protected"] && !has["open"]:
		shown = "protected "
	}
	k.i = i
	switch k.token(i).text {
	case "val", "var":
		change := class && !has["final"] && !has["private"] && (has["open"] || k.open && (has["override"] || k.loose))
		k.property(end, start, class, shown, change)
	case "fun":
		k.function(end, class, shown)
	case "class", "interface":
		open, loose := k.open, k.loose
		k.loose = k.is(i, "interface")
		k.open = k.loose || has["open"] || has["abstract"] || has["sealed"]
		k.classBody(end, has["enum"])
		k.open, k.loose = open, loose
	case "object":
		if has["companion"] {
			k.companion(end)
		} else {
			k.classBody(end, false)
		}
	case "typealias":
		for k.i++; !k.over(end) || k.is(k.i, "->"); {
			if k.token(k.i).text == "(" {
				k.i = k.pair(k.i)
			}
			k.i++
		}
	case "init":
		k.i++
		k.block(k.i, nil)
	case "constructor":
		k.constructor(end)
	}
	return kotlinValue{}
}

// kotlinPlain are annotations that change nothing about a value.
var kotlinPlain = wordSet("JvmStatic JvmField JvmName JvmOverloads JvmSynthetic Throws Suppress SuppressLint SuppressWarnings RequiresApi TargetApi Volatile Synchronized OptIn Deprecated VisibleForTesting Test")

// annotation reads @Name(...), and writes one that can matter.
func (k *kotlinReader) annotation(writes bool) {
	k.i++
	if k.word(k.i) && k.is(k.i+1, ":") && !k.token(k.i+1).breaks { // @get:Name
		k.i += 2
	}
	if k.is(k.i, "[") { // @[One Two]
		k.i = min(len(k.tokens), k.pair(k.i)+1)
		return
	}
	if !k.word(k.i) {
		return
	}
	name := k.i
	k.i++
	for k.is(k.i, ".") && k.word(k.i+1) {
		k.i += 2
	}
	if k.is(k.i, "<") {
		k.i = k.generic(k.i)
	}
	arguments := k.i
	if k.is(k.i, "(") && !k.token(k.i).breaks {
		k.i = min(len(k.tokens), k.pair(k.i)+1)
	}
	if !writes || kotlinPlain[k.token(name).text] {
		return
	}
	k.at(name)
	k.put("@" + k.token(name).text)
	if end := k.i - 1; arguments < k.i {
		k.i = arguments
		k.write("(")
		for k.more(end) {
			k.write(k.sign(k.i))
		}
		k.i = end
		k.write(")")
	}
}

// generic gives the place after <...>, or the same place when it is none.
func (k *kotlinReader) generic(i int) int {
	depth := 0
	for at := i; at < len(k.tokens) && at-i < kotlinTypes && k.work.more(); at++ {
		token := k.tokens[at]
		if token.kind == wordToken {
			continue
		}
		switch token.text {
		case "<":
			depth++
		case ">":
			if depth--; depth == 0 {
				return at + 1
			}
		case "(":
			at = k.pair(at)
		case ".", ",", "?", "*", ":", "->", "@", "&", "?.":
		default:
			return i
		}
	}
	return i
}

// typeAt reads a type and gives it the way Java writes it.
func (k *kotlinReader) typeAt(i int) (string, int) {
	for k.is(i, "@") && k.word(i+1) || (k.is(i, "suspend") || k.is(i, "out") || k.is(i, "in")) && (k.word(i+1) || k.is(i+1, "(")) {
		if k.is(i, "@") {
			i++
			if k.is(i+1, "(") {
				i = k.pair(i + 1)
			}
		}
		i++
	}
	text := "Object"
	if k.is(i, "(") {
		i = min(len(k.tokens), k.pair(i)+1)
	} else if k.word(i) {
		text = k.named(i)
		i++
		for k.work.more() {
			if k.is(i, "<") {
				i = k.generic(i)
			}
			if !k.is(i, ".") || !k.word(i+1) {
				break
			}
			if len(text) < longestName {
				text += "." + k.tokens[i+1].text
			}
			i += 2
		}
		if k.is(i, ".") && k.is(i+1, "(") { // Cipher.(ByteArray) -> Unit
			i = min(len(k.tokens), k.pair(i+1)+1)
		}
	}
	for k.is(i, "?") || k.is(i, "!!") {
		i++
	}
	switch {
	case k.is(i, "->"):
		if k.depth < kotlinDepth {
			k.depth++
			_, i = k.typeAt(i + 1)
			k.depth--
		}
		return "Object", i
	case k.is(i, "&") && k.word(i+1):
		return text, i + 2
	}
	return text, i
}

// named is what a word at the start of a name stands for.
func (k *kotlinReader) named(i int) string {
	text := k.token(i).text
	if other := k.names[text]; other != "" && !k.grown() {
		return other
	}
	if text == "this" {
		return k.this(i)
	}
	return text
}

// hide is for a function, which does not see the parameters of its class.
func (k *kotlinReader) hide() {
	for _, name := range k.given {
		if k.names[name] == name+kotlinOnly {
			k.call(name, "")
		}
	}
}

// this is the object that the word stands for, as in this@apply.
func (k *kotlinReader) this(i int) string {
	label := k.token(i).label
	for j := len(k.owners) - 1; j >= max(0, len(k.owners)-kotlinDepth); j-- {
		if label == "" || k.owners[j].label == label {
			return k.owners[j].name
		}
	}
	if label != "" && label != k.class && k.classes[label] != nil {
		return label + ".this"
	}
	return "this"
}

// owner is the object that a method belongs to when no name is before it. The
// one of the block further in comes first, if it has such a method.
func (k *kotlinReader) owner(method string) string {
	for j := len(k.owners) - 1; j >= max(0, len(k.owners)-kotlinDepth) && !k.grown(); j-- {
		class := k.owners[j].class
		class = class[strings.LastIndexByte(class, '.')+1:]
		list := kotlinMethods[class]
		if list == nil {
			list = k.classes[class]
		}
		switch {
		case list[method]:
		case list != nil && !k.above[class]:
			continue
		case k.methods[method]:
			return "" // It can be the one of this file.
		}
		return k.owners[j].name
	}
	return ""
}

// kotlinMethods are the methods of the classes that a block is often for.
var kotlinMethods = map[string]map[string]bool{
	"Signature":        wordSet("initSign initVerify sign verify update setParameter getParameters"),
	"KeyPairGenerator": wordSet("initialize generateKeyPair genKeyPair"),
	"Cipher":           wordSet("init doFinal update updateAAD wrap unwrap getIV getParameters"),
	"MessageDigest":    wordSet("digest update reset"),
	"Mac":              wordSet("init doFinal update reset"),
	"KeyAgreement":     wordSet("init doPhase generateSecret"),
	"KeyGenerator":     wordSet("init generateKey"),
}

// property reads val name: Type = value with what follows it.
func (k *kotlinReader) property(end, start int, class bool, shown string, change bool) {
	fixed := k.is(k.i, "val") && !change
	k.i++
	if k.is(k.i, "<") {
		k.i = k.generic(k.i)
	}
	header := ""
	if class {
		if header = shown; !fixed && (shown == "" || change) {
			header = "public "
		}
		if k.static {
			header += "static "
		}
	}
	if fixed {
		header += "final "
	}
	if k.is(k.i, "(") { // val (one, two) = pair
		to := k.pair(k.i)
		for k.i++; k.more(to); k.i++ {
			if k.word(k.i) && !k.is(k.i, "_") {
				k.at(k.i)
				k.put("Object " + k.token(k.i).text + ";")
			}
			if k.is(k.i+1, ":") {
				_, next := k.typeAt(k.i + 2)
				k.i = max(k.i, next-1)
			}
		}
		if k.i = to + 1; k.is(k.i, "=") {
			k.i++
			k.expression(end, "", false)
			k.closed()
		}
		return
	}
	for k.word(k.i) && (k.is(k.i+1, ".") || k.is(k.i+1, "?.") || k.is(k.i+1, "<")) { // val String.digest: ByteArray get() = ...
		if k.i++; k.is(k.i, "<") {
			to := k.generic(k.i)
			if k.i = to; !k.is(to, ".") && !k.is(to, "?.") {
				break
			}
		}
		k.i++
	}
	if !k.word(k.i) {
		return
	}
	name := k.token(k.i).text
	place := k.i
	if (k.names[name] != k.whole+"."+name || k.class != k.whole) && k.names[name] != name+kotlinOnly {
		k.call(name, "")
	}
	k.i++
	kind := ""
	if k.is(k.i, ":") {
		kind, k.i = k.typeAt(k.i + 1)
	}
	getter := -1
	if class {
		getter = k.accessor(end)
	}
	if !k.is(k.i, "=") && k.is(getter, "get") && k.is(getter+1, "(") { // val signer: Signature get() = make()
		if after := k.pair(getter+1) + 1; k.is(after, "=") {
			k.i = after
		} else if k.is(after, ":") {
			if _, after = k.typeAt(after + 1); k.is(after, "=") {
				k.i = after
			}
		}
	}
	lazy := false
	if k.is(k.i, "by") && !k.is(k.i, "=") {
		if lazy = k.is(k.i+1, "lazy"); lazy {
			k.i++
			if k.is(k.i+1, "(") {
				k.i = k.pair(k.i + 1)
			}
			lazy = k.is(k.i+1, "{")
		}
	} else if !k.is(k.i, "=") {
		if kind == "" {
			kind = "Object"
		}
		k.at(place)
		k.put(header + kind + " " + name + ";")
		k.accessors(end, class)
		return
	}
	k.i++
	if only := k.token(k.i).text; class && !change && k.word(k.i) && k.names[only] == only+kotlinOnly && (k.i+1 >= end || k.token(k.i+1).breaks || k.is(k.i+1, ";") || k.is(k.i+1, "}")) {
		k.fills = append(k.fills, [2]string{name, only}) // class Hash(name: String) { private val algorithm = name }
		kind = "var"
	}
	if kind == "" {
		kind = "var"
		if token := k.token(k.i); k.i+1 >= end || k.token(k.i+1).breaks || k.is(k.i+1, ";") || k.is(k.i+1, "}") {
			switch {
			case token.kind == stringToken && token.text[0] == '"':
				kind = "String"
			case token.kind == wordToken && token.text[0] >= '0' && token.text[0] <= '9':
				kind = "int"
			}
		}
	}
	k.at(place)
	from := k.out.Len()
	var value kotlinValue
	if change && kind != "var" { // Another class can give another value, so this one is not sure.
		name += " = open("
		k.expression(end, "", false)
		k.insert(from, header+kind+" "+name)
		k.put(");")
		k.accessors(end, class)
		return
	}
	if lazy {
		to := k.pair(k.i)
		opened := k.i
		k.i++
		if !k.single(k.i, to) {
			k.insert(from, header+kind+" "+name+"; ")
			k.put("{")
			value, _ = k.within(to, nil)
			for _, at := range value.places {
				k.insert(at, name+" = ")
			}
			k.closed()
			k.put("}")
			k.i = min(len(k.tokens), k.pair(opened)+1)
			k.accessors(end, class)
			return
		}
		value = k.expression(to, name, false)
		k.i = min(len(k.tokens), to+1)
	} else {
		value = k.expression(end, name, false)
	}
	k.give(value, from, header+kind+" ", name+" = ")
	if so := k.out.Bytes(); so[len(so)-1] != ';' {
		k.put(";")
	}
	k.accessors(end, class)
}

// single says if a block has one expression and nothing else.
func (k *kotlinReader) single(from, end int) bool {
	if k.is(from, "val") || k.is(from, "var") || k.is(from, "return") || k.is(from, "for") || k.is(from, "while") || from >= end {
		return false
	}
	for i := from; i < end && k.work.more(); i++ {
		if k.is(i, ";") || i != from && k.newLine(i) || k.is(i, "->") || k.is(i, "=") {
			return false
		}
		if token := k.tokens[i]; token.kind == 0 && token.pair > i {
			i = token.pair
		}
	}
	return true
}

// accessor gives the place of the word get or set that belongs to the property
// before, or -1.
func (k *kotlinReader) accessor(end int) int {
	i := k.i
	for k.is(i, ";") {
		i++
	}
	for i < end && k.work.more() {
		switch {
		case k.is(i, "@") && k.word(i+1):
			if i += 2; k.is(i, "(") {
				i = k.pair(i) + 1
			}
			continue
		case (k.is(i, "private") || k.is(i, "internal") || k.is(i, "protected") || k.is(i, "inline")) && k.word(i+1):
			i++
			continue
		case (k.is(i, "get") || k.is(i, "set")) && k.word(i) && (k.is(i+1, "(") || k.token(i+1).breaks || i+1 >= end || k.is(i+1, "}") || k.is(i+1, ";")):
			return i
		}
		break
	}
	return -1
}

// accessors reads get() = ... and set(value) { ... }.
func (k *kotlinReader) accessors(end int, class bool) {
	for range 2 {
		if !class {
			return
		}
		i := k.accessor(end)
		if i < 0 {
			return
		}
		k.i = i + 1
		if !k.is(k.i, "(") {
			continue // private set
		}
		k.at(i)
		k.put("void " + k.token(i).text)
		mark := len(k.before)
		k.hide()
		k.parameters(k.i, ",")
		k.body(end)
		k.back(mark)
	}
}

// parameters writes (Type name, Type other) for (name: Type, other: Type). In
// a class they are its fields, with a sign at the end of each.
func (k *kotlinReader) parameters(open int, sign string) {
	end := k.pair(open)
	k.i = open
	fields := sign == ";"
	k.takes = nil
	if k.i++; !fields {
		k.at(open)
		k.put("(")
	}
	first, held, changes := true, false, false
	for k.more(end) {
		if k.is(k.i, ",") {
			k.i++
			held, changes = false, false
			continue
		}
		if k.is(k.i, "@") {
			from := k.i
			if k.annotation(fields); k.i > from {
				continue
			}
		}
		if k.word(k.i) && k.word(k.i+1) {
			held, changes = held || k.is(k.i, "val") || k.is(k.i, "var"), changes || k.is(k.i, "var")
			k.i++ // private val, vararg
			continue
		}
		if !k.word(k.i) {
			k.i++
			continue
		}
		name, kind := k.i, "var"
		k.call(k.token(name).text, "")
		if k.i++; k.is(k.i, ":") {
			kind, k.i = k.typeAt(k.i + 1)
		}
		if !first && !fields {
			k.put(sign)
		}
		first = false
		k.at(name)
		spare, word := k.is(k.i, "="), k.token(name).text
		if fields {
			if k.takes = append(k.takes, kotlinTakes{kind, word, spare, held, changes}); !held && !k.grown() {
				k.call(word, word+kotlinOnly)
				word += kotlinOnly
			}
			k.put(kind + " " + word + sign)
		} else if spare {
			k.put("@" + kotlinSpare)
		}
		if spare {
			k.i++
			if token := k.token(k.i); fields && token.kind != 0 && (k.is(k.i+1, ",") || k.i+1 >= end) {
				k.i++ // The caller can give another one, so it is no constant.
			} else if fields {
				from := k.out.Len()
				k.give(k.expression(end, "", true), from, "var ", k.other()+" = ")
				k.put(sign)
			} else { // In an annotation it is no parameter of its own.
				k.put("(")
				k.expression(end, "", true)
				k.put(")")
			}
		}
		if !fields {
			k.put(" " + kind + " " + word)
		}
		for k.i < end && !k.is(k.i, ",") {
			k.i++
		}
	}
	if k.i = min(end+1, len(k.tokens)); !fields {
		k.at(end)
		k.put(")")
	}
}

// function reads fun Type.name(...): Type = value or { ... }.
func (k *kotlinReader) function(end int, class bool, shown string) {
	place := k.i
	k.i++
	if k.is(k.i, "<") {
		k.i = k.generic(k.i)
	}
	of, name := "", ""
	if k.is(k.i, "(") {
		_, k.i = k.typeAt(k.i)
		k.i++
	}
	from, receiver := k.i, false
	for k.word(k.i) && k.work.more() {
		name = k.token(k.i).text
		if k.i++; k.is(k.i, "<") {
			k.i = k.generic(k.i)
		}
		for k.is(k.i, "?") {
			k.i++
		}
		if !k.is(k.i, ".") && !k.is(k.i, "?.") {
			break
		}
		receiver = true
		k.i++
	}
	if !k.is(k.i, "(") {
		return
	}
	if receiver {
		of, _ = k.typeAt(from)
	}
	of = strings.TrimSuffix(of, "."+name)
	open := k.i
	after := k.pair(open) + 1
	kind := "void"
	if k.is(after, ":") {
		if kind, after = k.typeAt(after + 1); kind == "Unit" || kind == "Nothing" {
			kind = "void"
		}
	} else if k.is(after, "=") {
		kind = "var"
	}
	k.at(place)
	if class && k.static {
		shown += "static "
	}
	k.put(shown + kind + " " + name)
	mark, owners := len(k.before), k.owners
	k.owners = nil
	k.hide()
	object := ""
	if of != "" {
		object = k.other()
		k.owners = []kotlinOwner{{object, name, of}}
	}
	written := k.out.Len()
	k.parameters(open, ",")
	if of != "" { // The object it is called on comes first.
		if k.is(open+1, ")") {
			k.insert(written+1, of+" "+object)
		} else {
			k.insert(written+1, of+" "+object+", ")
		}
	}
	k.i = max(k.i, after)
	k.body(end)
	k.owners = owners
	k.back(mark)
}

// kotlinObject starts the names for objects that have none.
const kotlinObject = "scope$"

// other gives a name that no file has.
func (k *kotlinReader) other() string {
	k.made++
	return kotlinObject + strconv.Itoa(k.made)
}

// body reads what a function does.
func (k *kotlinReader) body(end int) {
	if k.is(k.i, ":") {
		_, k.i = k.typeAt(k.i + 1)
	}
	if k.is(k.i, "where") {
		for k.more(end) && !k.is(k.i, "{") && !k.is(k.i, "=") {
			k.i++
		}
	}
	static := k.static
	defer func() { k.static = static }()
	switch {
	case k.is(k.i, "="):
		k.i++
		k.at(k.i)
		k.put("{")
		from := k.out.Len()
		k.give(k.expression(end, "", false), from, "", "return ")
		k.closed()
		k.put("}")
	case k.is(k.i, "{"):
		k.block(k.i, nil)
	default:
		k.put(";")
	}
}

// constructor reads constructor(...) : this(...) { ... }.
func (k *kotlinReader) constructor(end int) {
	k.at(k.i)
	k.put(k.class)
	defer k.back(len(k.before))
	k.hide()
	k.parameters(k.i+1, ",")
	if k.is(k.i, ":") && k.word(k.i+1) && k.is(k.i+2, "(") {
		k.i++
		k.put("{")
		k.write(k.token(k.i).text)
		k.arguments(k.i)
		k.put(";")
		if k.is(k.i, "{") {
			to := k.pair(k.i)
			k.i++
			k.members(to, false)
			k.closed()
			k.i = min(len(k.tokens), to+1)
		}
		k.put("}")
	} else {
		k.body(end)
	}
}

// companion reads the companion object of a class. Its members are the static
// ones of the class.
func (k *kotlinReader) companion(end int) {
	k.i++
	for k.more(end) && !k.is(k.i, "{") {
		if k.newLine(k.i) {
			return // It has no body.
		}
		if k.is(k.i, "(") {
			k.i = k.pair(k.i)
		}
		k.i++
	}
	if !k.is(k.i, "{") {
		return
	}
	to, static, mark := k.pair(k.i), k.static, len(k.before)
	k.i++
	k.static = true
	k.hide()
	k.members(to, true)
	k.back(mark)
	k.static = static
	k.i = min(len(k.tokens), to+1)
}

// classBody reads a class, an interface or an object.
func (k *kotlinReader) classBody(end int, enum bool) {
	word := k.token(k.i).text
	object := word == "object"
	if enum {
		word = "enum"
	} else if object {
		word = "class"
	}
	k.write(word)
	name := k.token(k.i).text
	k.write(name)
	if k.is(k.i, "<") {
		k.i = k.generic(k.i)
	}
	outer, static, owners, before, fills := k.class, k.static, k.owners, k.given, k.fills
	defer k.back(len(k.before))
	k.hide()
	k.class, k.static, k.owners, k.given, k.fills = name, object, nil, nil, nil
	defer func() { k.class, k.static, k.owners, k.given, k.fills = outer, static, owners, before, fills }()
	k.call(name, "")
	for k.is(k.i, "@") && k.word(k.i+1) || k.word(k.i) && (k.is(k.i+1, "constructor") || k.is(k.i+1, "@")) && kotlinModifiers[k.token(k.i).text] {
		if k.is(k.i, "@") {
			k.annotation(false)
		} else {
			k.i++
		}
	}
	if k.is(k.i, "constructor") {
		k.i++
	}
	open := -1
	if k.is(k.i, "(") {
		open = k.i
		k.i = min(len(k.tokens), k.pair(k.i)+1)
	}
	var given []int // The arguments of the class above.
	if k.is(k.i, ":") {
		for sign := " extends "; k.i < end && (k.is(k.i, ":") || k.is(k.i, ",")); sign = ", " {
			var above string
			above, k.i = k.typeAt(k.i + 1)
			k.put(sign + above)
			if k.is(k.i, "(") {
				given = append(given, k.i)
				k.i = min(len(k.tokens), k.pair(k.i)+1)
			}
			if k.is(k.i, "by") {
				for k.i++; k.more(end) && !k.is(k.i, "{") && !k.is(k.i, ",") && !k.newLine(k.i); k.i++ {
					if k.is(k.i, "(") {
						k.i = k.pair(k.i)
					}
				}
			}
		}
	}
	if k.is(k.i, "where") {
		for k.more(end) && !k.is(k.i, "{") && !k.is(k.i, "}") {
			k.i++
		}
	}
	after := k.i
	k.put("{")
	var takes []kotlinTakes
	if open >= 0 {
		k.parameters(open, ";")
		takes = k.takes
		for _, one := range takes {
			if !one.held {
				k.given = append(k.given, one.name)
			}
		}
	}
	for _, from := range given {
		if !k.is(from+1, ")") {
			k.put("{ super")
			k.arguments(from)
			k.put("; }")
		}
	}
	if k.i = max(k.i, after); !k.is(k.i, "{") {
		k.builds(name, takes)
		k.put("}")
		return
	}
	to := k.pair(k.i)
	k.at(k.i)
	if k.i++; enum {
		k.entries(to)
	}
	k.members(to, true)
	k.builds(name, takes)
	k.i = to
	k.write("}")
}

// builds writes the constructor for class Name(val algorithm: String), when it
// takes a text that can name a method.
func (k *kotlinReader) builds(name string, takes []kotlinTakes) {
	if k.grown() || !slices.ContainsFunc(takes, func(one kotlinTakes) bool { return one.kind == "String" }) {
		return
	}
	k.put(name + "(")
	for i, one := range takes {
		if i != 0 {
			k.put(", ")
		}
		if one.spare {
			k.put("@" + kotlinSpare + " ")
		}
		k.put(one.kind + " " + one.name)
	}
	k.put(") {")
	for _, one := range takes {
		if field := one.name; one.kind == "String" && !one.changes {
			if !one.held {
				field += kotlinOnly
			}
			k.put("this." + field + " = " + one.name + ";")
		}
	}
	for _, fill := range k.fills {
		if k.grown() {
			break
		}
		k.put("this." + fill[0] + " = " + fill[1] + ";")
	}
	k.put("}")
}

// entries reads those of an enum, up to its ; sign.
func (k *kotlinReader) entries(end int) {
	for k.more(end) && !k.is(k.i, ";") {
		switch {
		case k.is(k.i, "@"):
			from := k.i
			if k.annotation(false); k.i == from {
				k.i++
			}
		case k.word(k.i):
			if k.write(k.token(k.i).text); k.is(k.i, "(") {
				k.arguments(k.i)
			}
			if k.is(k.i, "{") {
				to := k.pair(k.i)
				k.write("{")
				k.members(to, true)
				k.i = to
				k.write("}")
			}
			if k.is(k.i, ",") {
				k.put(",")
			}
		default:
			k.i++
		}
	}
	k.put(";")
}
