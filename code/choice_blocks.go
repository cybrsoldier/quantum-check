// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"slices"
	"strings"
)

// Code often picks a method from several, as in
//
//	curve = ec.SECP384R1() if strong else ec.SECP256R1()
//	key = ec.generate_private_key(curve)
//
// To know what a name can hold at a place, it has to be clear which branches,
// loops and functions are around it. This part reads that from the tokens of a
// file, for all languages but Ruby and Swift, which have a reader of their own.
// See choices.go for the values.

// A codeBlock is a part of a file that has a start and an end.
type codeBlock struct {
	kind     blockKind
	name     string // Of a function or a class.
	from, to int    // Its tokens.
	parent   int
	chain    int    // The branches of one if or switch have the same one.
	leaves   bool   // It ends with return or throw, so what it sets is not seen after it.
	skips    int    // It ends with break or continue, which leave this block.
	again    bool   // That was continue.
	label    int    // It ends with goto, and this is the token of the label there.
	one      bool   // A case of a switch, which break leaves.
	turns    bool   // The body of do, which runs once or more.
	params   [2]int // The bracket with the parameters of a function.
	returns  [][2]int
}

type blockKind byte

const (
	fileBlock blockKind = iota
	branchBlock
	loopBlock
	functionBlock
	classBlock
)

// A codeChain has the branches of one if or switch.
type codeChain struct {
	branches int
	whole    bool // One of them runs in every case, as with else.
}

// A codeGive is a place where a name gets a value.
type codeGive struct {
	how      giveKind
	at       int // The token of the name.
	from, to int // The tokens of the value, or of the list that it is one of.
	column   int // Which parameter it is, or which part of a row. Below zero is the row itself.
	block    int
	declares bool // The name is a new one here.
	guarded  bool // It is between #if and #endif.
	closed   bool // No other file can change it.
	outer    bool // The name is one from around the function: global size
	typed    int  // Where the type of a parameter stands, when it is a name.
}

type giveKind byte

const (
	givesValue   giveKind = iota
	givesNothing          // The name is only declared.
	givesUnknown
	givesParameter
	givesEach   // One of a list, as in a loop.
	givesImport // The one of another file.
)

const (
	deepestBlock = 100     // Blocks and brackets in each other. Deeper ones are not looked into.
	mostTokens   = 1 << 21 // Of a file. Larger ones are generated or packed code.
	mostLooks    = 1 << 24 // Steps for the values of one file. Very few files need so many.
	mostLinks    = 64      // Names and calls after each other, as in a.b().c().
)

// choiceReader knows the blocks of a file, and where each name gets a value.
type choiceReader struct {
	values    *valueReader // For what says something about a method.
	work      *parseWork
	language  string
	text      []byte
	tokens    []sourceToken
	pair      []int32      // For a bracket, where the other end is.
	in        []int32      // The block that each token is in.
	outer     []int32      // For a bracket, the one around it. See bracketAround.
	bodies    map[int]bool // Brackets that hold statements or parameters.
	blocks    []codeBlock
	chains    []codeChain
	gives     map[string][]codeGive
	changed   map[string]bool // Lists that get other values later.
	touched   map[string]bool // Names that get another value in a way that is not followed, as with i++ and &size.
	later     map[string][]laterEntry
	functions map[string][]int
	imported  map[string]bool
	brings    []codeGive // The names that imports of Python give.
	assigned  [][2]int   // Values that a part of an object gets: config.MinVersion = version.
	branched  [][2]int   // Between #if and #endif in C.
	looks     int
	members   map[int][]int         // The branches of a chain.
	fields    map[string][][]string // What a class takes when it is made, with the names of its fields.
	ownNames  []string              // The fields that a class gives a value, as .bits.
	records   map[string]int        // Where the file says what a record or a namedtuple has.
	structs   [][]string            // The fields of each struct in C and Go.
	calls     map[string][][2]int   // Where each function of the file is called: its name and the bracket.
	handed    map[string]bool       // Functions that the file also uses without calling them.
	options   map[string][]pieces   // What a program takes for an option of its command line.
	open      map[int]bool          // Classes that fill their fields in a way that is not followed.
	pending   map[int]bool          // Parameters whose calls are looked at now.
	known     map[[3]int]pieces     // The values of the places that were looked at, with these pending.
	outside   *outsideNames         // What the other files have, when they are all read.
}

var (
	classLike   = wordSet("class interface struct enum trait impl namespace module mod object record union")
	noFunction  = wordSet("if for foreach while switch match catch using lock synchronized fixed with select elseif return new throw in and or not when")
	declaring   = wordSet("const let var static final auto readonly")
	leavingCall = wordSet("exit die abort panic _exit _Exit quick_exit unreachable todo unimplemented process.exit process.abort sys.exit os.Exit os._exit os.abort System.exit Environment.Exit " +
		"Environment.FailFast exitProcess std.process.exit std.exit std.abort log.Fatal log.Fatalf log.Fatalln log.Panic log.Panicf log.Panicln")
	eachCalls   = wordSet("map forEach filter some every flatMap find Select ForEach Any All for_each filter_map flat_map any all")
	noValueName = wordSet("null None nil undefined NULL nullptr false true False True throw raise panic unreachable unimplemented todo die exit abort Err default Nothing")
)

// typeOf gives Keys for impl<T> Maker<T> for Keys<T> in Rust.
func (r *choiceReader) typeOf(from, to int) (name string) {
	deep := 0
	for i := from; i < to && r.word(i) != "where"; i++ {
		switch word := r.word(i); {
		case r.kind(i) == '<':
			deep++
		case r.kind(i) == '>' && r.kind(i-1) != '-':
			deep--
		case deep == 0 && word != "":
			name = word
		}
	}
	return name
}

func newChoiceReader(values *valueReader, language string) *choiceReader {
	r := &choiceReader{values: values, work: values.work, language: language, text: values.text, bodies: map[int]bool{}, gives: map[string][]codeGive{},
		changed: map[string]bool{}, touched: map[string]bool{}, later: map[string][]laterEntry{}, functions: map[string][]int{}, imported: map[string]bool{}, blocks: []codeBlock{{}}, chains: []codeChain{{}}}
	r.outside, r.known = outsideOf(values.work.ctx), map[[3]int]pieces{}
	if !r.readTokens(values.sourceCursor) {
		return nil
	}
	for i := range r.tokens {
		if word := r.word(i); word != "" && r.touches(i) {
			r.touched[strings.TrimPrefix(word, "$")] = true
		}
	}
	r.in = make([]int32, len(r.tokens)+1)
	for i := range r.in {
		r.in[i] = -1
	}
	r.blocks[0].to = len(r.tokens)
	if language == "python" {
		r.pythonLines()
	} else {
		r.statements(0, len(r.tokens), 0, 0)
	}
	r.fill(0, len(r.in), 0)
	r.otherForms()
	return r
}

// touches says if a name gets another value here without a = sign.
func (r *choiceReader) touches(i int) bool {
	sign := func(at int) bool { return at >= 0 && (r.joined(at, '+', '+') || r.joined(at, '-', '-')) }
	if sign(i+1) || sign(i-2) {
		return r.language != "python" && r.language != "rust"
	}
	switch before := r.word(i - 1); r.language {
	case "rust":
		return before == "mut" && r.kind(i-2) == '&'
	case "csharp":
		return before == "ref"
	case "c", "go":
		return r.kind(i-1) == '&' && (r.kind(i-2) == '(' || r.kind(i-2) == ',') && (r.kind(i+1) == ',' || r.kind(i+1) == ')')
	}
	return false
}

// readTokens keeps all tokens of the file, and which brackets belong together.
func (r *choiceReader) readTokens(c sourceCursor) bool {
	var open []int
	from := -1 // Where the part between #if and #endif starts.
	level := 0
	for {
		token := c.next()
		if token.kind == 0 {
			break
		}
		if len(r.tokens) == mostTokens {
			return false
		}
		if token.kind == '#' && r.language == "c" && lineStart(r.text, token.start) {
			switch word := c.word(c.peek()); {
			case strings.HasPrefix(word, "if"):
				if level++; level == 1 {
					from = len(r.tokens)
				}
			case word == "endif":
				if level = max(0, level-1); level == 0 && from >= 0 {
					r.branched, from = append(r.branched, [2]int{from, len(r.tokens)}), -1
				}
			}
			end := bytes.IndexByte(r.text[token.start:], '\n')
			if end < 0 {
				break
			}
			c.pos, c.peeked = token.start+end, false
			continue
		}
		at, other := len(r.tokens), -1
		switch next := token.end; {
		case token.kind == '?' && next < len(r.text) && (r.text[next] == '.' && r.language != "python" || r.text[next] == '-' && r.language == "php"):
			continue // a?.b reads as a.b here.
		case token.kind == '-' && next < len(r.text) && r.text[next] == '>' && (r.language == "c" || r.language == "php"):
			c.next()
			token.kind, token.end = '.', next+1 // So does a->b.
		}
		switch token.kind {
		case '(', '[', '{':
			open = append(open, at)
		case ')', ']', '}':
			if last := len(open) - 1; last >= 0 {
				other, open = open[last], open[:last]
				r.pair[other] = int32(at)
			}
		}
		r.tokens, r.pair = append(r.tokens, token), append(r.pair, int32(other))
	}
	for _, at := range open {
		r.pair[at] = int32(len(r.tokens)) // Nothing closes it.
	}
	return !r.work.stopped && len(r.tokens) != 0
}

func (r *choiceReader) kind(i int) byte {
	if i < 0 || i >= len(r.tokens) {
		return 0
	}
	return r.tokens[i].kind
}

func (r *choiceReader) word(i int) string {
	if r.kind(i) != wordToken {
		return ""
	}
	return string(r.text[r.tokens[i].start:r.tokens[i].end])
}

// other is the other end of a bracket, or below zero.
func (r *choiceReader) other(i int) int {
	if i < 0 || i >= len(r.pair) {
		return -1
	}
	return int(r.pair[i])
}

// closing is where a bracket ends.
func (r *choiceReader) closing(i, end int) int {
	if other := r.other(i); other > i {
		return min(other, end)
	}
	return i
}

// joined says if two signs stand together, as in =>.
func (r *choiceReader) joined(i int, first, second byte) bool {
	return r.kind(i) == first && r.kind(i+1) == second && r.tokens[i].end == r.tokens[i+1].start
}

func (r *choiceReader) arrow(i int) bool { return r.joined(i, '=', '>') || r.joined(i, '-', '>') }

// arrowed says if a token comes right after an arrow that starts a function or
// a branch.
func (r *choiceReader) arrowed(i int) bool {
	if r.language == "c" || r.language == "rust" || !r.arrow(i-2) {
		return false
	}
	if r.language == "php" { // 'a' => $b is an entry of a list, and fn ($a) => $b a function.
		return r.kind(i-3) == ')' && r.other(i-3) > 0 && (r.word(r.other(i-3)-1) == "fn" || r.kind(r.other(i-3)-1) == '&')
	}
	return true
}

// assigns says if a token is a = that gives a name its value.
func (r *choiceReader) assigns(i int) bool {
	token := r.tokens[i]
	if token.kind != '=' || r.kind(i+1) == '=' && r.joined(i, '=', '=') || r.arrow(i) || token.start == 0 {
		return false
	}
	before := r.text[token.start-1]
	if before == '.' && r.language == "php" {
		return false // $name .= '256'
	}
	return strings.IndexByte("=!<>+-*/%&|^@~?", before) < 0 && (before != ':' || r.language == "go" || r.language == "python")
}

// breaks says if a new statement starts at this token without a sign before it.
func (r *choiceReader) breaks(i int) bool {
	if r.language != "go" && r.language != "typescript" || i == 0 {
		return false
	}
	before, token := r.tokens[i-1], r.tokens[i]
	if strings.IndexByte("ws)]}", before.kind) < 0 || bytes.IndexByte(r.text[before.end:token.start], '\n') < 0 {
		return false
	}
	return r.language == "go" && token.kind != '.' || token.kind == wordToken && !usedAfter[r.word(i-1)] && !wordsBetween[r.word(i)]
}

var wordsBetween = wordSet("in of instanceof as satisfies extends implements")

func (r *choiceReader) newBlock(block codeBlock) int {
	r.blocks = append(r.blocks, block)
	return len(r.blocks) - 1
}

// fill says which block the tokens are in, once the blocks inside of it are
// read.
func (r *choiceReader) fill(from, to, block int) {
	for i := from; i < min(to, len(r.in)); i++ {
		if r.in[i] < 0 {
			r.in[i] = int32(block)
		}
	}
}

func (r *choiceReader) newChain() int {
	r.chains = append(r.chains, codeChain{})
	return len(r.chains) - 1
}

// child reads a part of the file as a block of its own.
func (r *choiceReader) child(block codeBlock, level int) int {
	made := r.newBlock(block)
	if block.chain != 0 {
		r.chains[block.chain].branches++
	}
	if block.kind == functionBlock && block.name != "" {
		r.functions[block.name] = append(r.functions[block.name], made)
	}
	if level < deepestBlock {
		r.statements(block.from, block.to, made, level+1)
	}
	r.fill(block.from, block.to, made)
	return made
}

func (r *choiceReader) statements(i, end, block, level int) {
	for i < end && r.work.more() {
		i = max(i+1, r.statement(i, end, block, level))
	}
}

// statement reads one statement and gives where the next one starts.
func (r *choiceReader) statement(i, end, block, level int) int {
	switch r.kind(i) {
	case ';', ',', ')', ']', '}':
		return i + 1
	case '{':
		r.bodies[i] = true
		if level < deepestBlock {
			r.statements(i+1, r.closing(i, end), block, level+1)
		}
		return r.closing(i, end) + 1
	case wordToken:
	default:
		return r.plain(i, end, block, level)
	}
	switch word := r.word(i); word {
	case "if":
		return r.branches(i, end, block, level)
	case "for", "foreach", "while", "loop":
		return r.loop(i, end, block, level)
	case "do", "try", "finally", "unsafe", "else":
		if word == "do" && r.kind(i+1) == '{' {
			return r.body(i+1, end, codeBlock{kind: fileBlock, parent: block, turns: true}, level)
		}
		return i + 1 // What follows runs here.
	case "catch":
		return r.body(r.header(i+1, end, block, level), end, codeBlock{kind: branchBlock, parent: block, chain: r.newChain()}, level)
	case "switch", "select", "match":
		if r.language == "php" && word == "match" || (word == "match" || word == "select") && r.language != "rust" && r.language != "go" {
			break
		}
		if at := r.header(i+1, end, block, level); r.kind(at) == '{' {
			return r.cases(at, end, block, level)
		}
	case "using", "lock", "synchronized", "fixed", "with":
		if r.kind(i+1) == '(' {
			r.finish(i+2, r.closing(i+1, end), block)
			return r.header(i+1, end, block, level)
		}
		if word == "using" && r.language == "csharp" {
			if r.kind(i+2) == '=' || r.kind(i+2) == ';' || r.kind(i+2) == '.' {
				return r.stop(i, end) + 1
			}
			return i + 1 // using var rsa = RSA.Create();
		}
	case "return", "yield":
		stop := r.stop(i+1, end)
		if stop > i+1 {
			if function := r.functionOf(block); function >= 0 {
				r.blocks[function].returns = append(r.blocks[function].returns, [2]int{i + 1, stop})
			}
			r.inside(i+1, stop, block, level+1)
		}
		if word == "return" {
			r.blocks[block].leaves = true
		}
		return stop
	case "throw", "raise":
		r.blocks[block].leaves = true
	case "break", "continue":
		if r.kind(i+1) != wordToken || r.breaks(i+1) { // And not break outer;
			r.skip(block, word == "continue")
		}
	case "goto":
		r.blocks[block].label = i + 1
	case "import", "use", "package", "from":
		if level == 0 || r.blocks[block].kind != functionBlock {
			stop := r.stop(i, end)
			for ; i < stop; i++ {
				r.imported[r.word(i)] = true
			}
			return stop
		}
	case "case", "default":
		for at := i + 1; at < end && r.kind(at) != ';'; at++ {
			if r.kind(at) == ':' {
				return at + 1
			}
		}
	}
	if r.leavingAt(i) {
		r.blocks[block].leaves = true
	}
	return r.plain(i, end, block, level)
}

// leavingAt says if a statement ends the program, as os.Exit(1) does.
func (r *choiceReader) leavingAt(i int) bool {
	name := r.word(i)
	for i++; r.kind(i) == '.' && r.kind(i+1) == wordToken && len(name) < longestName; i += 2 {
		name += "." + r.word(i+1)
	}
	if r.language == "php" && r.kind(i) == ';' && (name == "exit" || name == "die") {
		return true
	}
	if r.language == "rust" && r.kind(i) == '!' { // panic!("no")
		i++
	}
	if r.kind(i) != '(' {
		return false
	}
	return leavingCall[name] || r.language == "go" && (strings.HasSuffix(name, ".Fatal") || strings.HasSuffix(name, ".Fatalf") || strings.HasSuffix(name, ".Fatalln"))
}

// skip notes that a block ends with break or continue.
func (r *choiceReader) skip(block int, again bool) {
	for at := block; at > 0; at = r.blocks[at].parent {
		switch one := r.blocks[at]; {
		case one.kind == functionBlock || one.kind == classBlock:
			return
		case one.kind == loopBlock || one.turns || one.one && !again:
			if at != block { // Else it is the end of the loop or the case itself.
				r.blocks[block].skips, r.blocks[block].again = at, again
			}
			return
		}
	}
}

// functionOf finds the function that a block is in.
func (r *choiceReader) functionOf(block int) int {
	for ; block > 0; block = r.blocks[block].parent {
		if kind := r.blocks[block].kind; kind == functionBlock {
			return block
		} else if kind == classBlock {
			break
		}
	}
	return -1
}

// stop is where a statement or a value ends. It goes past brackets.
func (r *choiceReader) stop(i, end int) int {
	for start := i; i < end && r.work.more(); i++ {
		switch r.kind(i) {
		case ';', ')', ']', '}':
			return i
		case lineToken:
			if r.language == "python" {
				return i
			}
		case '(', '[', '{':
			i = r.closing(i, end)
			continue
		}
		if i > start && r.breaks(i) {
			return i
		}
	}
	return min(i, end)
}

// header reads what is between a word such as if and its body.
func (r *choiceReader) header(i, end, block, level int) int {
	if r.language != "go" && r.language != "rust" {
		for r.kind(i) == wordToken && r.kind(i+1) == '(' { // if constexpr (...)
			i++
		}
		if r.kind(i) != '(' {
			return i
		}
		r.bodies[i] = true
		r.inside(i+1, r.closing(i, end), block, level+1)
		return r.closing(i, end) + 1
	}
	from := i
	for ; i < end && r.kind(i) != '{'; i++ {
		switch r.kind(i) {
		case ';':
			r.finish(from, i, block) // if err := f(); err != nil {
			from = i + 1
		case '(', '[':
			r.inside(i+1, r.closing(i, end), block, level+1)
			i = r.closing(i, end)
		}
	}
	if r.language == "go" && r.holdsAssign(from, i) { // switch size := value.(type) {
		r.finish(from, i, block)
	}
	return i
}

// body reads what belongs to an if, a loop and so on: a block or one statement.
func (r *choiceReader) body(i, end int, block codeBlock, level int) int {
	if r.kind(i) == '{' {
		r.bodies[i] = true
		block.from, block.to = i+1, r.closing(i, end)
		r.child(block, level)
		return block.to + 1
	}
	if r.kind(i) == ':' && r.language == "php" { // if (...): ... endif;
		stop, depth := i+1, 0
		for ; stop < end; stop++ {
			if word := r.word(stop); strings.HasPrefix(word, "end") && depth > 0 {
				depth--
			} else if strings.HasPrefix(word, "end") || depth == 0 && strings.HasPrefix(word, "else") {
				break
			} else if (word == "if" || strings.HasPrefix(word, "for") || word == "while" || word == "switch") && r.kind(stop+1) == '(' && r.kind(r.closing(stop+1, end)+1) == ':' {
				depth++
			}
		}
		block.from, block.to = i+1, stop
		r.child(block, level)
		return stop
	}
	made := r.newBlock(block)
	if block.chain != 0 {
		r.chains[block.chain].branches++
	}
	next := i + 1
	if level < deepestBlock && i < end {
		next = r.statement(i, end, made, level+1)
	}
	r.blocks[made].from, r.blocks[made].to = i, next
	r.fill(i, next, made)
	return next
}

// branches reads if, else if and else.
func (r *choiceReader) branches(i, end, block, level int) int {
	chain := r.newChain()
	for {
		at := r.body(r.header(i+1, end, block, level), end, codeBlock{kind: branchBlock, parent: block, chain: chain}, level)
		for r.kind(at) == ';' && r.word(at+1) == "else" {
			at++
		}
		switch word := r.word(at); {
		case at >= end:
			return at
		case word == "elseif":
			i = at
		case word != "else":
			return at
		case r.word(at+1) == "if":
			i = at + 1
		default:
			r.chains[chain].whole = true
			return r.body(at+1, end, codeBlock{kind: branchBlock, parent: block, chain: chain}, level)
		}
	}
}

// loop reads a loop, and the name that gets each value of a list.
func (r *choiceReader) loop(i, end, block, level int) int {
	at := r.header(i+1, end, block, level)
	from, to := i+1, at
	if r.kind(from) == '(' {
		from, to = from+1, r.closing(from, end)
	}
	made := codeBlock{kind: loopBlock, parent: block}
	next := len(r.blocks) // The number that the block of the body gets.
	r.eachIn(from, to, next)
	r.finish(from, min(r.stop(from, to), to), block)
	return r.body(at, end, made, level)
}

// eachIn reads for name in list, in all its forms.
func (r *choiceReader) eachIn(from, to, block int) {
	add := func(names [2]int, list [2]int, pairs bool) {
		column := -1
		if pairs {
			column = 0
		}
		for i := names[0]; i < names[1]; i++ {
			switch r.kind(i) {
			case ',':
				column = max(column, 0) + 1
			case '>':
				if r.language == "php" {
					column = 1 // $name => $size
				}
			case wordToken:
				if word := r.word(i); !declaring[word] && (r.kind(i+1) != wordToken || i+1 == names[1]) {
					if i+1 < names[1] && (r.kind(i+1) == ',' || r.kind(i+1) == '=') && column < 0 {
						column = 0
					}
					r.give(word, codeGive{how: givesEach, at: i, from: list[0], to: list[1], column: column, block: block, declares: true})
				}
			}
		}
	}
	for i := from; i < to; i++ {
		word := r.word(i)
		switch {
		case r.language == "php" && word == "as":
			add([2]int{i + 1, to}, [2]int{from, i}, false)
			return
		case (word == "in" || word == "of" && r.language == "typescript") && r.language != "php" && r.language != "java" && r.language != "c":
			add([2]int{from, i}, [2]int{i + 1, to}, false)
			return
		case word == "range" && r.language == "go":
			names := i - 1
			for names > from && (r.kind(names) == '=' || r.kind(names) == ':') {
				names--
			}
			add([2]int{from, names + 1}, [2]int{i + 1, to}, true)
			return
		case r.kind(i) == ':' && (r.language == "java" || r.language == "c") && r.kind(i+1) != ':' && r.kind(i-1) == wordToken:
			add([2]int{i - 1, i}, [2]int{i + 1, to}, false)
			return
		case r.kind(i) == ';' || r.kind(i) == '(':
			return
		}
	}
}

// cases reads the body of a switch.
func (r *choiceReader) cases(at, end, block, level int) int {
	r.bodies[at] = true
	to := r.closing(at, end)
	chain := r.newChain()
	if level >= deepestBlock {
		return to + 1
	}
	if r.language == "rust" {
		for i := at + 1; i < to; {
			arrow := i
			for arrow < to && !r.joined(arrow, '=', '>') {
				if kind := r.kind(arrow); kind == '(' || kind == '[' || kind == '{' {
					arrow = r.closing(arrow, to)
				}
				arrow++
			}
			if arrow >= to {
				break
			}
			if arrow == i+1 && (r.word(i) == "_" || strings.ToLower(r.word(i)) == r.word(i)) {
				r.chains[chain].whole = true
			}
			next := r.body(arrow+2, to, codeBlock{kind: branchBlock, parent: block, chain: chain}, level)
			for r.kind(next) == ',' {
				next++
			}
			i = max(next, arrow+2)
		}
		return to + 1
	}
	starts := func(i int) bool {
		word := r.word(i)
		return (word == "case" || word == "default") && (i == at+1 || strings.IndexByte(";{}:", r.kind(i-1)) >= 0 || r.breaks(i))
	}
	for i := at + 1; i < to; {
		if !starts(i) {
			i++
			continue
		}
		other := r.word(i) == "default"
		from := i + 1
		for ; from < to && r.kind(from) != ':' && !r.arrow(from); from++ {
			if kind := r.kind(from); kind == '(' || kind == '[' || kind == '{' {
				from = r.closing(from, to)
			}
		}
		if r.arrow(from) {
			from++
		}
		from++
		next := from
		for next < to && !starts(next) {
			if kind := r.kind(next); kind == '(' || kind == '[' || kind == '{' {
				next = r.closing(next, to)
			}
			next++
		}
		if next = min(next, to); next > from {
			if r.chains[chain].whole = r.chains[chain].whole || other; from < next {
				r.child(codeBlock{kind: branchBlock, parent: block, chain: chain, from: from, to: next, one: true}, level)
			}
		}
		i = max(next, i+1)
	}
	return to + 1
}

// plain reads any other statement: a value for a name, a call, a function or a
// class.
func (r *choiceReader) plain(start, end, block, level int) int {
	from, parts := start, 0 // Where the part starts that a { or an arrow belongs to.
	next := func(i int) int {
		if parts++; parts > 32 { // Hundreds of entries, or of statements that are not known as such.
			from = i + 1
		}
		return i
	}
	for i := start; i < end && r.work.more(); i++ {
		if i > start && r.breaks(i) {
			r.finish(start, i, block)
			return i
		}
		switch r.kind(i) {
		case ';':
			r.finish(start, i, block)
			return i + 1
		case '}':
			r.finish(start, i, block)
			return i + 1
		case '(', '[':
			if level < deepestBlock {
				r.inside(i+1, r.closing(i, end), block, level+1)
			}
			i = r.closing(i, end)
		case '=', '-':
			if r.arrow(i) && r.kind(i+2) != '{' && r.arrowed(i+2) {
				i = next(r.short(r.arrowParams(i), i, i+2, end, block, level, from))
			}
		case '|':
			if at := r.closure(i, end, block, level, from, -1); at > i {
				i = next(at)
			}
		case '{':
			to := r.closing(i, end)
			if r.language == "c" && (r.word(i-1) == "namespace" || r.kind(i-1) == stringToken && r.word(i-2) == "extern") {
				r.bodies[i] = true
				if level < deepestBlock { // What is in it stands in the file.
					r.statements(i+1, to, block, level+1)
				}
				return to + 1
			}
			switch params, name, kind := r.opens(from, i); {
			case kind == classBlock:
				r.bodies[i] = true
				r.child(codeBlock{kind: classBlock, name: name, parent: block, from: i + 1, to: to}, level)
				if r.language != "c" && r.language != "go" {
					return to + 1
				}
			case kind == functionBlock:
				r.function(name, params, i, to, block, level)
				if r.language != "typescript" && r.language != "go" && !r.arrowed(i) && r.kind(to+1) != ')' && r.kind(to+1) != ';' || r.kind(to+1) == wordToken {
					r.finish(start, params[0], block)
					return to + 1
				}
			case kind == fileBlock && i > start: // int Bits { get { ... } }
				if r.kind(i-1) == wordToken && (r.language == "csharp" || r.language == "java") && !r.holdsAssign(start, i) && r.word(start) != "new" {
					r.bodies[i] = true
					if level < deepestBlock {
						r.statements(i+1, to, block, level+1)
					}
					return to + 1
				}
				fallthrough
			default:
				if level < deepestBlock {
					r.inside(i+1, to, block, level+1)
				}
			}
			i = next(to)
		}
	}
	r.finish(start, end, block)
	return end
}

func (r *choiceReader) holdsAssign(from, to int) bool {
	for i := from; i < to; i++ {
		if r.assigns(i) {
			return true
		}
	}
	return false
}

// opens says what a { in a statement starts: a class, a function, or nothing
// of that kind, such as the entries of an object.
func (r *choiceReader) opens(start, at int) (params [2]int, name string, kind blockKind) {
	params = [2]int{-1, -1}
	if r.arrowed(at) {
		return r.arrowParams(at - 2), r.givenName(start, at), functionBlock
	}
	bracket := -1
	for i := start; i < at; i++ {
		word := r.word(i)
		if classLike[word] && r.kind(i-1) != '.' && strings.IndexByte("=(.:,", r.kind(i+1)) < 0 {
			if r.language == "go" || r.language == "c" && r.kind(i+1) == '{' {
				return params, "", fileBlock // The type of a list, or of a name.
			}
			if bracket < 0 {
				if word == "enum" && (r.word(i+1) == "class" || r.word(i+1) == "struct") {
					i++
				}
				if word == "impl" {
					return params, r.typeOf(i+1, at), classBlock
				}
				return params, r.word(i + 1), classBlock
			}
		}
		if (word == "function" || word == "func" || word == "fn") && r.kind(i+1) != '=' {
			name = ""
			for i++; i < at && r.kind(i) != '('; i++ {
				if word := r.word(i); word != "" && name == "" { // And not T in make<T>(...).
					name = word
				}
			}
			if r.language == "go" && name == "" && r.kind(i) == '(' && r.kind(r.closing(i, at)+1) == wordToken && r.kind(r.closing(i, at)+2) == '(' {
				i = r.closing(i, at) + 1 // func (s *Signer) sign(
				name = r.word(i)
				i++
			}
			if i >= at {
				return params, "", fileBlock
			}
			if name == "" && r.language != "php" { // There it is called as $make().
				name = r.givenName(start, i)
			}
			return [2]int{i, r.closing(i, at)}, name, functionBlock
		}
		if kind := r.kind(i); kind == '(' || kind == '[' || kind == '{' {
			if open := r.closing(i, at) + 1; kind == '[' && r.language == "c" && r.kind(open) == '(' && (i == start || r.kind(i-1) == '=' || r.word(i-1) == "return") {
				return [2]int{open, r.closing(open, at)}, r.givenName(start, i), functionBlock // [&](int bits) {
			}
			if kind == '(' && r.kind(i-1) == wordToken && !noFunction[r.word(i-1)] && r.word(i-2) != "new" {
				bracket = i
			}
			i = r.closing(i, at)
		} else if r.assigns(i) {
			if bracket = -1; r.language == "java" || r.language == "rust" {
				return params, "", fileBlock
			}
		}
	}
	if bracket < 0 || r.language == "go" || r.language == "rust" || r.language != "typescript" && r.holdsAssign(start, bracket) {
		return params, "", fileBlock
	}
	for i := r.closing(bracket, at) + 1; i < at; i++ { // : string, throws IOException, const and the like.
		if strings.IndexByte("w:.,<>?|&*[]!", r.kind(i)) < 0 || r.word(i) == "new" {
			return params, "", fileBlock
		}
	}
	return [2]int{bracket, r.closing(bracket, at)}, r.word(bracket - 1), functionBlock
}

// arrowParams finds the parameters before an arrow: (a, b) => or a =>.
func (r *choiceReader) arrowParams(arrow int) [2]int {
	at := arrow - 1
	if r.kind(at) == ')' && r.other(at) >= 0 {
		return [2]int{r.other(at), at}
	}
	for back := at; back > 0 && back > at-16 && r.language == "typescript"; back-- { // (a): string =>
		if r.kind(back) == ')' && r.kind(back+1) == ':' && r.other(back) >= 0 {
			return [2]int{r.other(back), back}
		}
	}
	if r.kind(at) == wordToken {
		return [2]int{at - 1, arrow}
	}
	return [2]int{-1, -1}
}

// givenName is the name that a function gets: const make = () => {}, or a
// method of C# with an arrow.
func (r *choiceReader) givenName(start, at int) string {
	for i := start; i < at; i++ {
		if r.assigns(i) {
			if name, _, plain := r.target(start, i); plain {
				return name
			}
			return ""
		}
		if r.kind(i) == '(' && r.language == "csharp" && r.kind(i-1) == wordToken {
			return r.word(i - 1)
		}
	}
	return ""
}

// function reads the body of a function.
func (r *choiceReader) function(name string, params [2]int, open, to, block, level int) {
	r.bodies[open] = true
	made := len(r.blocks)
	r.parameters(params, made)
	from := r.tail(open+1, to)
	r.child(codeBlock{kind: functionBlock, name: name, parent: block, from: open + 1, to: to, params: params}, level)
	if r.language == "rust" && from < to {
		r.blocks[made].returns = append(r.blocks[made].returns, [2]int{from, to})
	}
}

// tail is where the last value of a block in Rust starts, which is the one of
// the whole block.
func (r *choiceReader) tail(from, to int) int {
	if r.language != "rust" {
		return to
	}
	return r.lastStart(from, to)
}

// beforeEnd leaves out the ; signs at the end of a block.
func (r *choiceReader) beforeEnd(from, to int) int {
	for to > from && r.kind(to-1) == ';' {
		to--
	}
	return to
}

// has says if a word stands anywhere in a block.
func (r *choiceReader) has(from, to int, word string) bool {
	for i := from; i < to && r.work.more(); i++ {
		if r.word(i) == word {
			return true
		}
	}
	return false
}

// lastStart finds where the last statement of a block starts.
func (r *choiceReader) lastStart(from, to int) int {
	start := from
	for i := from; i < to; i++ {
		switch r.kind(i) {
		case ';':
			start = i + 1
		case '(', '[':
			i = r.closing(i, to)
		case '{':
			i = r.closing(i, to)
			if next := r.word(i + 1); i+1 < to && next != "else" && strings.IndexByte(".?", r.kind(i+1)) < 0 {
				start = i + 1
			}
		}
	}
	return start
}

// short reads a function that is only one value: name => createHash(name).
func (r *choiceReader) short(params [2]int, arrow, from, end, block, level, start int) int {
	to := r.valueEnd(from, end)
	made := len(r.blocks)
	r.parameters(params, made)
	name := r.givenName(start, arrow)
	r.newBlock(codeBlock{kind: functionBlock, name: name, parent: block, from: from, to: to, params: params, returns: [][2]int{{from, to}}})
	if name != "" {
		r.functions[name] = append(r.functions[name], made)
	}
	if level < deepestBlock {
		r.inside(from, to, made, level+1)
	}
	r.fill(from, to, made)
	return max(arrow+1, to-1)
}

// valueEnd is where a value ends, also before a comma.
func (r *choiceReader) valueEnd(i, end int) int {
	for start := i; i < end && r.work.more(); i++ {
		switch r.kind(i) {
		case ',', ';', ')', ']', '}':
			return i
		case '(', '[', '{':
			i = r.closing(i, end)
			continue
		}
		if i > start && r.breaks(i) {
			return i
		}
	}
	return min(i, end)
}

// inside looks for functions in the brackets of a call or a list.
func (r *choiceReader) inside(i, end, block, level int) {
	if level >= deepestBlock {
		return
	}
	first, from, braces := i, i, 0
	for ; i < end && r.work.more(); i++ {
		switch r.kind(i) {
		case ',':
			first, from = i+1, i+1
		case '=', '-':
			if r.arrow(i) && r.kind(i+2) != '{' && r.arrowed(i+2) && r.language != "csharp" && r.language != "java" || r.arrow(i) && r.arrowed(i+2) && r.kind(i+2) != '{' && r.kind(i-1) != stringToken && r.kind(i-1) != ']' && r.kind(first-1) == '(' {
				r.eachCall(r.arrowParams(i), first, len(r.blocks))
				i = r.short(r.arrowParams(i), i, i+2, end, block, level, i)
			}
		case '|':
			i = r.closure(i, end, block, level, i, first)
		case '(', '[':
			r.inside(i+1, r.closing(i, end), block, level+1)
			i = r.closing(i, end)
		case '{':
			to := r.closing(i, end)
			params, name, kind := r.opens(from, i)
			if braces++; braces > 32 {
				from = to + 1 // Many statements that are not known as such.
			}
			if kind == functionBlock {
				r.eachCall(params, first, len(r.blocks))
				r.function(name, params, i, to, block, level)
				from = to + 1
			} else if kind == classBlock {
				r.bodies[i] = true
				r.child(codeBlock{kind: classBlock, name: name, parent: block, from: i + 1, to: to}, level)
			} else {
				r.inside(i+1, to, block, level+1)
			}
			i = to
		}
	}
}

// closure reads |a, b| value or |a| { ... } in Rust, and gives its last place. In a
// call, first is where the value starts that it is a part of.
func (r *choiceReader) closure(bar, end, block, level, start, first int) int {
	if before := r.kind(bar - 1); r.language != "rust" || strings.IndexByte("(,=;{}[", before) < 0 && r.word(bar-1) != "move" && r.word(bar-1) != "return" {
		return bar
	}
	params := [2]int{bar, bar + 1}
	for ; r.kind(params[1]) != '|'; params[1]++ {
		switch r.kind(params[1]) {
		case '(', '[':
			params[1] = r.closing(params[1], end)
		case ';', '{', '}', ')', ']', 0:
			return bar
		}
		if params[1] >= end {
			return bar
		}
	}
	from := params[1] + 1
	if r.kind(from) == '-' && r.kind(from+1) == '>' { // |a| -> usize { ... }
		for from += 2; from < end && r.kind(from) != '{' && r.kind(from) != ';'; from++ {
		}
	}
	if from >= end {
		return bar
	}
	if first >= 0 {
		r.eachCall(params, first, len(r.blocks))
	}
	if r.kind(from) != '{' {
		return r.short(params, bar, from, end, block, level, start)
	}
	to := r.closing(from, end)
	r.function(r.givenName(start, bar), params, from, to, block, level)
	return to
}

// eachCall is for names.map(name => ...), where the parameter is each of the
// names.
func (r *choiceReader) eachCall(params [2]int, first, block int) {
	call := first - 1 // The bracket of map(.
	if params[0] < 0 || r.kind(call) != '(' || !eachCalls[r.word(call-1)] || r.kind(call-2) != '.' {
		return
	}
	at := params[0] + 1
	for r.kind(at) == '&' { // |&size| in Rust.
		at++
	}
	if r.kind(at) != wordToken {
		return
	}
	end := call - 2
	from := r.before(end)
	r.give(r.word(at), codeGive{how: givesEach, at: at, from: from, to: end, column: -1, block: block, declares: true})
}

// before is where a value starts that ends before this token, as a.b[c].
func (r *choiceReader) before(end int) int {
	i := end - 1
	for links := 0; i >= 0; links++ {
		if links == mostLinks {
			return end
		}
		switch r.kind(i) {
		case ')', ']', '}':
			if r.other(i) < 0 {
				return i
			}
			i = r.other(i)
			if kind := r.kind(i - 1); kind != wordToken && kind != ')' && kind != ']' || usedAfter[r.word(i-1)] && r.kind(i-2) != '.' || r.tokens[i-1].end != r.tokens[i].start {
				return i
			}
			i--
		case wordToken:
			if r.kind(i-1) != '.' || r.kind(i-2) == '.' {
				return i
			}
			i -= 2
		default:
			return i + 1
		}
	}
	return 0
}

// give keeps that a name gets a value.
func (r *choiceReader) give(name string, one codeGive) {
	name = strings.TrimPrefix(name, "$")
	if name == "" || name == "_" {
		return
	}
	one.guarded = slices.ContainsFunc(r.branched, func(part [2]int) bool { return one.at >= part[0] && one.at < part[1] })
	r.gives[name] = append(r.gives[name], one)
}

// parameters reads those of a function, with what they are when a call leaves
// them out.
func (r *choiceReader) parameters(params [2]int, block int) {
	if params[0] < 0 {
		return
	}
	r.bodies[params[0]] = true
	for i, column := params[0]+1, 0; i < params[1]; i, column = i+1, column+1 {
		from := i
		i = r.valueEnd(i, params[1])
		equals := from
		for equals < i && !r.assigns(equals) {
			if kind := r.kind(equals); kind == '(' || kind == '[' || kind == '{' {
				equals = r.closing(equals, i)
			}
			equals++
		}
		equals = min(equals, i)
		one := codeGive{how: givesParameter, from: min(equals+1, i), to: i, column: column, block: block, declares: true}
		if kind := r.kind(from); kind == '{' || kind == '[' { // ({ bits = 2048 }) => ...
			r.taken(from, block)
			continue
		}
		if one.at = r.parameterName(from, equals); one.at < 0 {
			continue
		}
		name := strings.TrimPrefix(r.word(one.at), "$")
		switch r.language {
		case "typescript", "python": // alg: Alg
			if r.kind(one.at+1) == ':' && r.kind(one.at+2) == wordToken && one.at+3 == equals {
				one.typed = one.at + 2
			}
		case "php", "java": // Alg $alg
			if one.at-1 >= from && r.kind(one.at-1) == wordToken {
				one.typed = one.at - 1
			}
		}
		if known := r.gives[name]; len(known) == 0 || known[len(known)-1].how != givesEach || known[len(known)-1].block != block { // names.map(name => ...)
			r.give(name, one)
		}
	}
}

// taken reads the names that a part of an object gets: { bits = 2048, hash:
// name }. What the object has is not known, but what they are without it is.
func (r *choiceReader) taken(open, block int) {
	for _, part := range r.split(open+1, r.closing(open, len(r.tokens))) {
		equals := r.top(part[0], part[1], r.assigns)
		if equals < 0 {
			equals = part[1]
		}
		if at := equals - 1; at >= part[0] && r.kind(at) == wordToken {
			r.give(r.word(at), codeGive{how: givesParameter, at: at, from: min(equals+1, part[1]), to: part[1], column: -1, block: block, declares: true})
		} else if at >= part[0] && opensBracket(r.kind(r.opening(at))) && r.opening(at) > open {
			r.taken(r.opening(at), block)
		}
	}
}

// opening is where the bracket starts that ends here.
func (r *choiceReader) opening(i int) int {
	if kind := r.kind(i); (kind == ')' || kind == ']' || kind == '}') && r.other(i) >= 0 {
		return r.other(i)
	}
	return i
}

// parameterName finds the name among the words of a parameter.
func (r *choiceReader) parameterName(from, to int) int {
	switch r.language {
	case "java", "csharp", "c", "php":
		for i := to - 1; i >= from; i-- {
			if r.kind(i) == wordToken {
				return i
			}
			if r.kind(i) == ']' && r.other(i) >= 0 {
				i = r.other(i)
			}
		}
	default:
		for i := from; i < to; i++ {
			if word := r.word(i); word != "" && !scriptFields[word] && word != "mut" && word != "ref" {
				return i
			}
			if r.kind(i) == ':' {
				break
			}
		}
	}
	return -1
}

// target reads the left side of a = sign. It gives the name, with a dot before
// it for a part of the object that the code belongs to.
func (r *choiceReader) target(from, to int) (name string, at int, plain bool) {
	depth := 0
	for i := from; i < to; i++ { // bits: usize = 2048
		switch r.kind(i) {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case ':':
			if depth == 0 && r.kind(i+1) != ':' && r.kind(i-1) != ':' && i > from {
				to = i
			}
		}
	}
	at = to - 1
	if r.kind(at) == ']' && (r.language == "c" || r.language == "java") && r.other(at) > from {
		if open := r.other(at); r.kind(open-1) == wordToken && open-1 > from { // const char *names[] = {
			at = open - 1
		}
	}
	if r.kind(at) != wordToken {
		return "", at, false
	}
	name = strings.TrimPrefix(r.word(at), "$")
	if r.kind(at-1) != '.' || at-1 < from {
		return name, at, true
	}
	owner := at - 2
	if word := strings.TrimPrefix(r.word(owner), "$"); (ownWords[word] || word == "static") && owner <= from+1 && r.kind(owner-1) != '.' {
		return "." + name, at, true
	}
	return "", at, false
}

// finish reads a whole statement for names that get a value.
func (r *choiceReader) finish(from, to, block int) {
	for from < to && r.work.more() {
		equals := -1
		for i := from; i < to && equals < 0; i++ {
			switch kind := r.kind(i); {
			case r.assigns(i):
				equals = i
			case kind == '(' || kind == '[' || kind == '{':
				i = r.closing(i, to)
			case kind == wordToken && r.kind(i+1) == '.' && listChanges[r.word(i+2)] && r.kind(i+3) == '(':
				r.changed[strings.TrimPrefix(r.word(i), "$")] = true
			}
		}
		if equals < 0 {
			r.withoutValue(from, to, block)
			return
		}
		value := equals + 1
		end := to
		many := r.language == "python" || r.language == "go"
		if !many {
			end = r.valueEnd(value, to)
		}
		r.assign(from, equals, value, end, block)
		if end >= to || r.kind(end) != ',' {
			return
		}
		from = end + 1 // int a = 1, b = 2;
	}
}

var listChanges = wordSet("append extend insert update setdefault pop push unshift splice set put add Add remove Remove clear Clear putAll addAll insert_adjacent_html")

// withoutValue reads String name; and let name, and signs such as += and ++.
func (r *choiceReader) withoutValue(from, to, block int) {
	for i := from; i < to; i++ {
		if r.kind(i) == '=' && r.kind(i+1) != '=' && !r.arrow(i) && i > from && r.kind(i-1) != wordToken { // bits += 1024
			for back := i - 1; back >= from; back-- {
				if r.kind(back) == wordToken {
					r.give(r.word(back), codeGive{how: givesUnknown, at: back, block: block})
					break
				}
			}
			return
		}
	}
	declares := false
	last := -1
	for i := from; i < to; i++ {
		switch kind := r.kind(i); {
		case kind == wordToken:
			word := r.word(i)
			if usedAfter[word] || word == "delete" || word == "goto" {
				return
			}
			declares = declares || declaring[word] && r.language != "java" && r.language != "csharp" || word == "global" || word == "nonlocal"
			last = i
			if r.language == "go" && i > from && r.word(from) == "var" || r.language == "typescript" && declares && !declaring[word] {
				r.give(word, codeGive{how: givesNothing, at: i, block: block, declares: true})
				return
			}
		case kind == '.' || kind == '*' || kind == '&' || kind == ',' || kind == '?' || kind == '<' || kind == '>':
		case kind == '[':
			i = r.closing(i, to)
		default:
			return
		}
	}
	if r.word(from) == "global" {
		for i := from; i < to; i++ {
			if r.kind(i) == wordToken && i > from {
				r.give(r.word(i), codeGive{how: givesUnknown, at: i, block: block, outer: true})
			}
		}
		return
	}
	if last > from && (r.kind(last-1) == wordToken || strings.IndexByte("*>&?]", r.kind(last-1)) >= 0) && (r.language == "java" || r.language == "csharp" || r.language == "c") {
		r.give(r.word(last), codeGive{how: givesNothing, at: last, block: block, declares: true, closed: r.onlyHere(from, last)})
	}
}

// onlyHere says if no other file can give a name of a class another value.
func (r *choiceReader) onlyHere(from, name int) bool {
	if word := r.word(name); strings.HasPrefix(strings.TrimPrefix(word, "$"), "_") {
		return true
	}
	for i := from; i < name; i++ {
		switch r.word(i) {
		case "private", "final", "const", "readonly":
			return true
		}
	}
	return r.language != "java" && r.language != "csharp" && r.language != "php" && r.blocks[r.blockAt(from)].kind != classBlock
}

// blockAt is the block of a token while the file is still read.
func (r *choiceReader) blockAt(i int) int {
	for at := len(r.blocks) - 1; at > 0; at-- {
		if one := r.blocks[at]; i >= one.from && i < one.to && one.kind == classBlock {
			return at
		}
		if len(r.blocks)-at > 64 {
			break
		}
	}
	return 0
}

// assign reads name = value.
func (r *choiceReader) assign(from, equals, value, end, block int) {
	for next := value; next < end; next++ { // a = b = value
		if kind := r.kind(next); kind == '(' || kind == '[' || kind == '{' {
			next = r.closing(next, end)
		} else if r.assigns(next) && r.language != "go" {
			r.assign(value, next, next+1, end, block)
			value = next + 1
			break
		}
	}
	left := equals
	if r.kind(left-1) == ':' && r.joined(left-1, ':', '=') {
		left--
	}
	var parts [][2]int
	if r.language == "python" || r.language == "go" {
		parts = r.split(from, left)
	}
	declares := left != equals
	for i := from; i < left && !declares; i++ {
		declares = declaring[r.word(i)] || r.kind(i) == wordToken && r.kind(i+1) == wordToken && i+1 < left && r.language != "python"
	}
	if len(parts) > 1 {
		values := r.split(value, end)
		for i, part := range parts {
			one := codeGive{how: givesUnknown, block: block, declares: declares}
			if len(values) == len(parts) {
				one.how, one.from, one.to = givesValue, values[i][0], values[i][1]
			}
			if name, at, plain := r.target(part[0], part[1]); plain {
				one.at = at
				r.give(name, one)
			} else if r.opening(at) == part[0] && at > part[0] { // (name, size), *others = pairs
				for i := part[0]; i < at; i++ {
					if r.kind(i) == wordToken && r.kind(i+1) != '.' && r.kind(i-1) != '.' {
						r.give(r.word(i), codeGive{how: givesUnknown, at: i, block: block, declares: declares})
					}
				}
			}
		}
		return
	}
	name, at, plain := r.target(from, left)
	if plain {
		r.give(name, codeGive{how: givesValue, at: at, from: value, to: end, column: -1, block: block, declares: declares, closed: r.onlyHere(from, at)})
		return
	}
	switch r.kind(at) {
	case ']': // names["a"] = value
		if open := r.other(at); open > from && r.kind(open-1) == wordToken {
			r.more(r.word(open-1), codeEntry{r.keyText(open+1, at), value, end}, r.kind(open-2) == '.' && open-1 > from, block, at)
			return
		}
		fallthrough
	case '}', ')':
		if open := r.opening(at); open >= from && r.kind(open) == '{' {
			r.taken(open, block) // const { bits = 2048 } = options
		}
		for i := max(from, r.other(at)); i < left; i++ {
			if r.kind(i) == wordToken && r.kind(at) != '}' {
				r.give(r.word(i), codeGive{how: givesUnknown, at: i, block: block, declares: true})
			}
			if word := r.word(value); word == "require" || word == "await" && r.word(value+1) == "import" {
				r.imported[r.word(i)] = true
			}
		}
	case wordToken:
		if at == from+2 && r.kind(from) == wordToken {
			r.more(r.word(from), codeEntry{r.word(at), value, end}, false, block, at)
		}
		r.assigned = append(r.assigned, [2]int{value, end}) // config.MinVersion = version
	}
}

// A laterEntry is one that a table gets after it is made.
type laterEntry struct {
	codeEntry
	block, at int
	same      bool // The key is a text or a name, and not a variable.
}

// more keeps names["a"] = value and config.method = value.
func (r *choiceReader) more(name string, entry codeEntry, field bool, block, at int) {
	name = strings.TrimPrefix(name, "$")
	if field || entry.key == "" {
		r.changed[name] = true
		return
	}
	same := r.kind(at) == wordToken || r.kind(at-1) == stringToken || r.kind(at-1) == wordToken && r.word(at - 1)[0] <= '9'
	r.later[name] = append(r.later[name], laterEntry{entry, block, at, same})
}

// split gives the parts between the commas.
func (r *choiceReader) split(from, to int) (parts [][2]int) {
	start := from
	for i := from; i < to && r.work.more(); i++ {
		switch r.kind(i) {
		case '(', '[', '{':
			i = r.closing(i, to)
		case ',':
			parts, start = append(parts, [2]int{start, i}), i+1
		}
	}
	if start < to {
		parts = append(parts, [2]int{start, to})
	}
	return parts
}
