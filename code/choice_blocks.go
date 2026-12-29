// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"slices"
	"strings"
	"time"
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
	chain    int // The branches of one if or switch have the same one.
	part     blockPart
	head     int    // Where the part of a loop starts that runs in each round, with its condition.
	step     [2]int // The last part of for (a; b; c).
	label    string // The name before a statement, for break and continue.
	one      bool   // A case of a switch, which break leaves.
	falls    bool   // The code goes on from its end in the next case.
	ever     bool   // Only break ends this loop.
	always   bool   // It runs once or more, as with do.
	once     bool   // It runs once, as with do { ... } while (0).
	never    bool   // It never runs, as with if (0) { ... }.
	params   [2]int // The bracket with the parameters of a function.
	returns  [][2]int
}

// A codeTable has the entries of a table that is written out.
type codeTable struct {
	list  []codeEntry
	whole bool
}

type blockKind byte

const (
	fileBlock blockKind = iota
	branchBlock
	loopBlock
	functionBlock
	classBlock
)

type blockPart byte

const (
	tryPart blockPart = iota
	catchPart
	elsePart
	finallyPart
)

// A codeChain has the blocks that belong together.
type codeChain struct {
	sort  groupKind
	whole bool // One of them runs in every case, as with else.
}

type groupKind byte

const (
	pickChain groupKind = iota // The branches of one if or switch.
	tryChain
	loopChain // A loop with else.
)

// A codeGive is a place where a name gets a value.
type codeGive struct {
	how      giveKind
	at       int // The token of the name.
	from, to int // The tokens of the value, or of the list that it is one of.
	column   int // Which parameter it is, or which part of a row. Below zero is the row itself.
	block    int
	done     int  // The token after the statement, when that is not the end of the value.
	declares bool // The name is a new one here.
	hoisted  bool // It is one for the whole function: var name in JavaScript.
	guarded  bool // The value from before can stay, as between #if and #endif.
	entry    bool // It is for a part of what the name holds.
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
	deepestBlock = 100 // Blocks and brackets in each other. Deeper ones are not looked into.
	mostLinks    = 64  // Names and calls after each other, as in a.b().c().
)

// choiceReader knows the blocks of a file, and where each name gets a value.
type choiceReader struct {
	values    *valueReader // For what says something about a method.
	work      *parseWork
	language  string
	bounds    choiceBounds
	text      []byte
	tokens    []sourceToken
	pair      []int32 // For a bracket, where the other end is.
	in        []int32 // The block that each token is in.
	outer     []int32 // For a bracket, the one around it. See bracketAround.
	bodies    []bool  // Brackets that hold statements or parameters.
	blocks    []codeBlock
	chains    []codeChain
	gives     map[string][]codeGive
	changed   map[string]bool         // Lists that get other values later.
	touched   map[string][]int        // Where names get another value in a way that is not followed, as with i++ and &size.
	setters   map[string][]laterOwner // Where a part of an object gets a value, by its name.
	shares    map[homeName]*codeShare
	replacing map[homeName]bool // The fields that the makers of a class give another value.
	later     map[string][]laterEntry
	functions map[string][]int
	imported  map[string]bool
	brings    []codeGive // The names that imports of Python give.
	assigned  [][2]int   // Values that a part of an object gets: config.MinVersion = version.
	branched  [][2]int   // Between #if and #endif, when that does not fit in the blocks, and what follows #[cfg(...)] in Rust.
	groups    []codeGroup
	jumps     []codeJump
	checks    []codeCheck
	checksOf  map[string][]int // The same by the name that they look at.
	loopLabel string           // The one before the statement that is read now.
	atOnce    map[int]bool     // Functions that a call such as map or forEach gets.
	ways      *codeWays
	tracked   map[[2]string]*codeName
	looks     int
	asked     int                        // How often over was asked.
	since     time.Time                  // Up to then, the time of the search is counted.
	late      bool                       // The choices had their part of the time.
	members   map[int][]int              // The branches of a chain.
	fields    map[string][][]string      // What a class takes when it is made, with the names of its fields.
	ownNames  []string                   // The fields that a class gives a value, as .bits.
	records   map[string]int             // Where the file says what a record or a namedtuple has.
	structs   [][]string                 // The fields of each struct in C and Go.
	calls     map[string][][2]int        // Where each function of the file is called: its name and the bracket.
	handed    map[string]bool            // Functions that the file also uses without calling them.
	tables    map[[2]int]codeTable       // The entries of the tables that were read, by where they stand.
	options   map[string][]pieces        // What a program takes for an option of its command line.
	open      map[int]bool               // Classes that fill their fields in a way that is not followed.
	pending   map[int]bool               // Parameters whose calls are looked at now.
	known     map[[3]int]pieces          // The values of the places that were looked at, with these pending.
	always    map[[3]int]pieces          // Those that do not depend on what is pending.
	settled   map[[3]int][]settledPieces // The others, for any that are pending. See choice_known.go.
	asks      []pendingAsk               // What the values that are read now depend on.
	outside   *outsideNames              // What the other files have, when they are all read.
}

var (
	classLike   = wordSet("class interface struct enum trait impl namespace module mod object record union")
	noFunction  = wordSet("if for foreach while switch match catch using lock synchronized fixed with select elseif return new throw in and or not when")
	declaring   = wordSet("const let var static final auto readonly")
	leavingCall = wordSet("exit die abort panic _exit _Exit quick_exit unreachable todo unimplemented process.exit process.abort sys.exit os.Exit os._exit os.abort System.exit Environment.Exit " +
		"Environment.FailFast exitProcess std.process.exit std.exit std.abort log.Fatal log.Fatalf log.Fatalln log.Panic log.Panicf log.Panicln")
	eachCalls   = wordSet("map forEach filter some every flatMap find Select ForEach Any All for_each filter_map flat_map any all")
	atOnceCalls = wordSet("run let also apply with use repeat withLock reduce sort sortBy sorted Where SelectMany OrderBy Aggregate and_then unwrap_or_else map_err or_else fold " +
		"array_map array_filter array_walk array_reduce usort uasort uksort reduceRight findIndex findLast flatMap forEachIndexed mapIndexed computeIfAbsent map filter max min any all")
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

func newChoiceReader(values *valueReader, language string, bounds choiceBounds) *choiceReader {
	r := &choiceReader{values: values, work: values.work, language: language, bounds: bounds, text: values.text, gives: map[string][]codeGive{},
		changed: map[string]bool{}, touched: map[string][]int{}, later: map[string][]laterEntry{}, functions: map[string][]int{}, imported: map[string]bool{}, blocks: []codeBlock{{}}, chains: []codeChain{{}}, atOnce: map[int]bool{}}
	r.outside, r.known, r.always, r.settled = outsideOf(values.work.ctx), map[[3]int]pieces{}, map[[3]int]pieces{}, map[[3]int][]settledPieces{}
	if !r.readTokens(values.sourceCursor) {
		return nil
	}
	r.bodies = make([]bool, len(r.tokens)+1)
	r.readGroups()
	for i := range r.tokens {
		if word := r.word(i); word != "" && r.touches(i) {
			word = strings.TrimPrefix(word, "$")
			r.touched[word] = append(r.touched[word], i)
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
	r.givenAway()
	return r
}

// isBody notes if a bracket holds statements or parameters.
func (r *choiceReader) isBody(at int, yes bool) {
	if at >= 0 && at < len(r.bodies) {
		r.bodies[at] = yes
	}
}

// touches says if a name gets another value here without a = sign.
func (r *choiceReader) touches(i int) bool {
	if r.language == "c" && (r.word(i-2) == "swap" && r.kind(i-1) == '(' && r.kind(i+1) == ',' || r.word(i-4) == "swap" && r.kind(i-1) == ',' && r.kind(i-3) == '(') {
		return true // std::swap(first, second)
	}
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
		if r.language == "c" && r.kind(i-1) == '=' && r.kind(i-2) == wordToken && r.kind(i-3) == '&' && (r.kind(i-4) == wordToken || r.kind(i-4) == '>') && strings.IndexByte(";,", r.kind(i+1)) >= 0 {
			return r.word(i-5) != "const" // int &other = size;
		}
		return r.kind(i-1) == '&' && (strings.IndexByte("(,={:", r.kind(i-2)) >= 0 || before == "return") && strings.IndexByte(",);}", r.kind(i+1)) >= 0 ||
			r.language == "go" && r.kind(i-1) == '&' && r.kind(i-2) == '=' && r.breaks(i+1)
	case "php": // &$name, also of a parameter.
		return r.kind(i-1) == '&' && strings.IndexByte("(,=>", r.kind(i-2)) >= 0
	}
	return false
}

// givenAway finds the names that a call of a function in this file can change,
// as in void grow(int &bits).
func (r *choiceReader) givenAway() {
	if r.language != "c" && r.language != "php" {
		return
	}
	columns := map[string][]int{}
	for _, one := range r.blocks {
		if one.kind != functionBlock || one.name == "" || one.params[0] <= 0 {
			continue
		}
		for i, part := range r.split(one.params[0]+1, one.params[1]) {
			at := r.parameterName(part[0], part[1])
			if at > part[0] && r.kind(at-1) == '&' && !r.has(part[0], at, "const") {
				columns[one.name] = append(columns[one.name], i)
			}
		}
	}
	if len(columns) == 0 {
		return
	}
	for i := range r.tokens {
		if known := columns[r.word(i)]; r.kind(i+1) == '(' && len(known) != 0 {
			parts := r.split(i+2, r.closing(i+1, len(r.tokens)))
			for _, column := range known {
				if column < len(parts) && parts[column][1]-parts[column][0] == 1 {
					name := strings.TrimPrefix(r.word(parts[column][0]), "$")
					r.touched[name] = append(r.touched[name], parts[column][0])
				}
			}
		}
	}
}

// readGroups finds the parts between #if and #endif. The mask leaves out these
// lines.
func (r *choiceReader) readGroups() {
	if r.language != "c" && r.language != "csharp" {
		return
	}
	content := r.values.content
	var open []codeGroup
	next := 0 // The token after the line.
	for at := 0; at < len(content) && r.work.more(); {
		end := len(content)
		if stop := bytes.IndexByte(content[at:], '\n'); stop >= 0 {
			end = at + stop
		}
		line := bytes.TrimLeft(content[at:end], " \t")
		at = end + 1
		if len(line) == 0 || line[0] != '#' {
			continue
		}
		for next < len(r.tokens) && r.tokens[next].start < end {
			next++
		}
		from, to := cWord(line, 1)
		word, last := string(line[from:to]), len(open)-1
		never := false
		if from, to = cWord(line, to); word == "if" || word == "elif" {
			never = string(line[from:to]) == "0" && len(bytes.TrimSpace(line[to:])) == 0
		}
		switch {
		case word == "if" || word == "ifdef" || word == "ifndef":
			open = append(open, codeGroup{bounds: []int{next}, never: []bool{never}})
		case last < 0:
		case word == "else" || strings.HasPrefix(word, "elif"):
			open[last].bounds, open[last].never = append(open[last].bounds, next), append(open[last].never, never)
			open[last].whole = open[last].whole || word == "else"
		case word == "endif":
			open[last].bounds = append(open[last].bounds, next)
			if one := open[last]; one.bounds[0] < next {
				r.groups = append(r.groups, one)
			}
			open = open[:last]
		}
	}
}

// readTokens keeps all tokens of the file, and which brackets belong together.
func (r *choiceReader) readTokens(c sourceCursor) bool {
	var open []int
	room := min(len(r.text)/3+16, r.bounds.tokens) // A packed file has the most words and signs for its size.
	r.tokens, r.pair = make([]sourceToken, 0, room), make([]int32, 0, room)
	for {
		token := c.next()
		if token.kind == 0 {
			break
		}
		if len(r.tokens) == r.bounds.tokens {
			return false
		}
		if token.kind == '#' && r.language == "c" && lineStart(r.text, token.start) {
			c.peek()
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
	if i < 0 || i >= len(r.tokens) {
		return false
	}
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

func (r *choiceReader) newChain(sort groupKind) int {
	r.chains = append(r.chains, codeChain{sort: sort})
	return len(r.chains) - 1
}

// child reads a part of the file as a block of its own.
func (r *choiceReader) child(block codeBlock, level int) int {
	made := r.newBlock(block)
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
	if label := r.loopLabel; label != "" && !takesLabel[r.word(i)] {
		if r.loopLabel = ""; r.language == "typescript" || r.language == "java" || r.language == "rust" { // break can leave any statement with a name.
			made := r.newBlock(codeBlock{kind: fileBlock, parent: block, label: label, from: i, to: end})
			next := i
			if level < deepestBlock {
				next = r.statement(i, end, made, level+1)
			}
			next = max(next, i+1)
			r.blocks[made].to = next
			r.fill(i, next, made)
			return next
		}
	}
	switch r.kind(i) {
	case ';', ',', ')', ']', '}':
		return i + 1
	case '{': // A name can be a new one in it.
		return r.body(i, end, codeBlock{kind: fileBlock, parent: block}, level)
	case wordToken:
	case '\'':
		if r.language == "rust" && r.kind(i+1) == wordToken && r.kind(i+2) == ':' {
			return r.labelled(i+1, block)
		}
		return r.plain(i, end, block, level)
	case '#':
		if next := r.attribute(i, end, block, level); next > i {
			return next
		}
		return r.plain(i, end, block, level)
	default:
		return r.plain(i, end, block, level)
	}
	if next := r.labelled(i, block); next > i {
		return next
	}
	defer func(label string) { r.loopLabel = label }(r.loopLabel)
	word := r.word(i)
	switch word {
	case "if":
		return r.branches(i, end, block, level)
	case "for", "foreach", "while", "loop":
		return r.loop(i, end, block, level)
	case "do":
		if r.language != "go" && r.language != "rust" {
			return r.loop(i, end, block, level)
		}
	case "try":
		if r.language != "go" && r.language != "rust" && (r.kind(i+1) == '{' || r.kind(i+1) == '(') {
			return r.attempt(i, end, block, level)
		}
		return i + 1
	case "finally", "unsafe", "else":
		return i + 1 // What follows runs here.
	case "catch":
		return r.body(r.header(i+1, end, block, level), end, codeBlock{kind: branchBlock, parent: block}, level)
	case "switch", "select", "match":
		if r.language == "php" && word == "match" || (word == "match" || word == "select") && r.language != "rust" && r.language != "go" {
			break
		}
		next := 0
		if r.scoped(i, end, block, func(block int) int {
			at := r.header(i+1, end, block, level)
			if next = at; r.kind(at) == '{' {
				next = r.cases(at, r.closing(at, end), block, level)
				return next
			} else if r.kind(at) == ':' && r.language == "php" { // switch (...): ... endswitch;
				next = r.cases(at, r.endOf(at+1, end), block, level)
				return next
			}
			next = 0
			return at
		}); next > 0 {
			return next
		}
	case "var", "const":
		if r.language == "go" && r.kind(i+1) == '(' { // var ( a = 1; b = 2 )
			to := r.closing(i+1, end)
			for from := i + 2; from < to && r.work.more(); {
				if r.kind(from) == ';' {
					from++
					continue
				}
				stop := r.stop(from, to)
				r.inside(from, stop, block, level+1)
				r.declare(from, stop, block, word == "const")
				from = max(stop, from+1)
			}
			return to + 1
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
			r.jumps = append(r.jumps, codeJump{kind: returnJump, at: stop, block: block, target: r.leftBy(block)})
		}
		return stop
	case "throw", "raise":
		next := r.plain(i, end, block, level)
		r.jumps = append(r.jumps, codeJump{kind: stopJump, at: next, block: block})
		return next
	case "break", "continue":
		return r.skip(i, end, block, word == "continue")
	case "goto":
		if r.kind(i+1) == wordToken && r.word(i+1) != "case" && r.word(i+1) != "default" {
			r.jumps = append(r.jumps, codeJump{kind: gotoJump, at: i + 2, block: block, label: r.word(i + 1)})
			return i + 2
		}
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
	leaves := r.leavingAt(i)
	next := r.plain(i, end, block, level)
	if leaves {
		r.jumps = append(r.jumps, codeJump{kind: stopJump, at: next, block: block})
	}
	return next
}

// takesLabel are the words of the statements that keep the name before them.
var takesLabel = wordSet("for foreach while loop do switch select")

// attribute goes past #[inline] in Rust and #[Pure] in PHP. What follows
// #[cfg(...)] is only there in some of the builds.
func (r *choiceReader) attribute(i, end, block, level int) int {
	open := i + 1
	if r.kind(open) == '!' {
		open++
	}
	if r.kind(open) != '[' || r.language != "rust" && r.language != "php" {
		return i
	}
	next := r.closing(open, end) + 1
	if r.language != "rust" || r.word(open+1) != "cfg" || next >= end || level >= deepestBlock {
		return next
	}
	if r.kind(next) == '{' {
		return r.body(next, end, codeBlock{kind: branchBlock, parent: block}, level)
	}
	if closed := next - 1; closed == open+5 && r.kind(open+2) == '(' && r.word(open+3) == "test" { // #[cfg(test)]
		made := r.newBlock(codeBlock{kind: classBlock, parent: block, from: next, to: end})
		to := r.statement(next, end, made, level+1)
		r.blocks[made].to = to
		r.fill(next, to, made)
		return to
	} else if closed == open+8 && r.word(open+3) == "not" && r.word(open+5) == "test" { // #[cfg(not(test))]
		return r.statement(next, end, block, level+1)
	}
	to := r.statement(next, end, block, level+1)
	r.branched = append(r.branched, [2]int{next, to})
	return to
}

// labelled reads the name before a statement: again: and 'outer: in Rust.
func (r *choiceReader) labelled(i, block int) (next int) {
	if r.kind(i+1) != ':' || r.kind(i+2) == ':' || r.joined(i+1, ':', '=') || r.word(i) == "case" || r.word(i) == "default" || r.blocks[block].kind == classBlock || block == 0 && r.language == "c" {
		return i
	}
	if r.language == "java" || r.language == "typescript" || r.language == "rust" || r.language == "go" || r.language == "csharp" {
		r.loopLabel = r.word(i)
	}
	r.jumps = append(r.jumps, codeJump{kind: labelPlace, at: i + 2, block: block, label: r.word(i)})
	return i + 2
}

// scoped reads a statement whose head can have names of its own, as in
// for (int i = 0; ...).
func (r *choiceReader) scoped(i, end, block int, read func(block int) int) int {
	from, to := i+1, end
	if r.kind(from) == '(' && r.language != "go" {
		from, to = from+1, r.closing(from, end)
	}
	own := false
	for at := from; at < to && r.kind(at) != '{' && !own && at < from+longestForm; at++ {
		if own = r.assigns(at); opensBracket(r.kind(at)) {
			at = r.closing(at, to)
		}
	}
	if !own || !blockScoped[r.language] {
		return read(block)
	}
	made := r.newBlock(codeBlock{kind: fileBlock, parent: block, from: i, to: end})
	next := read(made)
	r.blocks[made].to = next
	r.fill(i, next, made)
	return next
}

// attempt reads try, with all that belongs to it.
func (r *choiceReader) attempt(i, end, block, level int) int {
	if r.kind(i+1) == '(' { // try (Reader in = open()) { in Java
		made := r.newBlock(codeBlock{kind: fileBlock, parent: block, from: i, to: end})
		to := r.closing(i+1, end)
		for _, part := range r.semicolons(i+2, to) {
			r.inside(part[0], part[1], made, level+1)
			r.finish(part[0], part[1], made)
		}
		next := r.parts(to+1, end, made, level)
		r.blocks[made].to = next
		r.fill(i, next, made)
		return next
	}
	return r.parts(i+1, end, block, level)
}

// parts reads the body of try, and catch and finally after it.
func (r *choiceReader) parts(i, end, block, level int) int {
	if r.kind(i) != '{' {
		return i
	}
	chain := r.newChain(tryChain)
	i = r.body(i, end, codeBlock{kind: fileBlock, parent: block, chain: chain, part: tryPart}, level)
	for i < end {
		switch r.word(i) {
		case "catch":
			at := i + 1
			if r.kind(at) == '(' { // The name belongs to the block.
				at = r.closing(at, end) + 1
			}
			if r.word(at) == "when" && r.kind(at+1) == '(' {
				at = r.closing(at+1, end) + 1
			}
			if r.kind(at) != '{' {
				return i
			}
			r.caught(i+1, at, len(r.blocks))
			i = r.body(at, end, codeBlock{kind: fileBlock, parent: block, chain: chain, part: catchPart}, level)
		case "finally":
			if r.kind(i+1) != '{' {
				return i
			}
			i = r.body(i+1, end, codeBlock{kind: fileBlock, parent: block, chain: chain, part: finallyPart}, level)
		default:
			return i
		}
	}
	return i
}

// caught notes the name of what a catch gets.
func (r *choiceReader) caught(from, to, block int) {
	last := -1
	for i := from; i < to && r.kind(i) != ')'; i++ {
		if r.kind(i) == wordToken {
			last = i
		}
	}
	if last > from {
		r.give(r.word(last), codeGive{how: givesUnknown, at: last, block: block, declares: true})
	}
}

func (r *choiceReader) semicolons(from, to int) (parts [][2]int) {
	start := from
	for i := from; i < to; i++ {
		if r.kind(i) == ';' {
			parts, start = append(parts, [2]int{start, i}), i+1
		} else if opensBracket(r.kind(i)) {
			i = r.closing(i, to)
		}
	}
	if start < to {
		parts = append(parts, [2]int{start, to})
	}
	return parts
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
	if r.language == "java" && (name == "error" || name == "TODO") || r.language == "rust" && name == "bail" || r.language == "c" && (name == "errx" || name == "verrx") {
		return len(r.functions[name]) == 0
	}
	return leavingCall[name] || r.language == "go" && (strings.HasSuffix(name, ".Fatal") || strings.HasSuffix(name, ".Fatalf") || strings.HasSuffix(name, ".Fatalln"))
}

// skip reads break and continue, and finds the loop or the case that they are
// for.
func (r *choiceReader) skip(i, end, block int, again bool) int {
	next, label, levels := i+1, "", 1
	switch {
	case r.language == "java" && r.kind(next) == '@':
		next++
	case r.language == "rust" && r.kind(next) == '\'':
		next++
	}
	if r.kind(next) == wordToken && !r.breaks(next) {
		if word := r.word(next); word[0] >= '0' && word[0] <= '9' { // break 2; in PHP
			levels = max(1, int(word[0]-'0'))
			next++
		} else if r.language != "rust" || next > i+1 {
			label = word
			next++
		}
	}
	jump := codeJump{kind: breakJump, block: block, target: -1}
	if again {
		jump.kind = againJump
	}
	for at := block; at > 0 && jump.target < 0; at = r.blocks[at].parent {
		one := r.blocks[at]
		switch {
		case one.kind == functionBlock || one.kind == classBlock:
			at = 0
		case label != "":
			if one.label == label {
				jump.target = at
			}
		case one.kind != loopBlock && one.one && again && r.language == "php":
			if levels--; levels == 0 { // There continue leaves a switch as break does.
				jump.target, jump.kind = at, breakJump
			}
		case one.kind == loopBlock || one.one && !again:
			if levels--; levels == 0 {
				jump.target = at
			}
		}
	}
	next = max(next, r.stop(next, end)) // break value; in Rust.
	jump.at = next
	r.jumps = append(r.jumps, jump)
	return next
}

// leftBy gives the function that return leaves, or -1.
func (r *choiceReader) leftBy(block int) int {
	for ; block > 0; block = r.blocks[block].parent {
		if kind := r.blocks[block].kind; kind == functionBlock || kind == classBlock {
			return block
		}
	}
	return 0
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
		r.isBody(i, true)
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
		r.isBody(i, true)
		block.from, block.to = i+1, r.closing(i, end)
		r.child(block, level)
		return block.to + 1
	}
	if r.kind(i) == ':' && r.language == "php" { // if (...): ... endif;
		stop := r.endOf(i+1, end)
		block.from, block.to = i+1, stop
		r.child(block, level)
		return stop
	}
	made := r.newBlock(block)
	next := i + 1
	if level < deepestBlock && i < end {
		next = r.statement(i, end, made, level+1)
	}
	r.blocks[made].from, r.blocks[made].to = i, next
	r.fill(i, next, made)
	return next
}

// endOf finds the endif, endswitch and so on of PHP, or the else before it.
func (r *choiceReader) endOf(from, end int) int {
	depth := 0
	for ; from < end; from++ {
		word := r.word(from)
		switch {
		case phpEnds[word] && depth > 0:
			depth--
		case phpEnds[word], depth == 0 && (word == "else" || word == "elseif"):
			return from
		case (word == "if" || word == "for" || word == "foreach" || word == "while" || word == "switch") && r.kind(from+1) == '(' && r.kind(r.closing(from+1, end)+1) == ':':
			depth++
		}
	}
	return from
}

var phpEnds = wordSet("endif endfor endforeach endwhile endswitch enddeclare")

// branches reads if, else if and else.
func (r *choiceReader) branches(i, end, block, level int) int {
	return r.scoped(i, end, block, func(block int) int { return r.branchesIn(i, end, block, level) })
}

func (r *choiceReader) branchesIn(i, end, block, level int) int {
	chain, sure := r.newChain(pickChain), false
	for {
		head := r.header(i+1, end, block, level)
		from, to := i+1, head
		if r.kind(from) == '(' && r.closing(from, end) == to-1 {
			from, to = from+1, to-1
		}
		made, jumps := len(r.blocks), len(r.jumps)
		at := r.body(head, end, codeBlock{kind: branchBlock, parent: block, chain: chain, never: sure || r.isFalse(from, to)}, level)
		if slices.ContainsFunc(r.jumps[jumps:], func(jump codeJump) bool { return jump.kind == labelPlace }) {
			r.blocks[made].never = false // if (0) { failed: ... }
		}
		if name, least := r.leastIn(from, to); name >= 0 {
			r.checks = append(r.checks, codeCheck{name, least, made, at})
		}
		if sure = sure || r.isTrue(from, to); sure {
			r.chains[chain].whole = true
		}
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
			return r.body(at+1, end, codeBlock{kind: branchBlock, parent: block, chain: chain, never: sure}, level)
		}
	}
}

// loop reads a loop, and the name that gets each value of a list.
func (r *choiceReader) loop(i, end, block, level int) int {
	return r.scoped(i, end, block, func(block int) int { return r.loopIn(i, end, block, level) })
}

func (r *choiceReader) loopIn(i, end, block, level int) int {
	made := codeBlock{kind: loopBlock, parent: block, label: r.loopLabel}
	r.loopLabel = ""
	if r.word(i) == "do" {
		made.always = true
		next := len(r.blocks)
		at := r.body(i+1, end, made, level)
		if r.word(at) != "while" {
			return at
		}
		to := r.header(at+1, end, block, level)
		if from := at + 2; r.kind(at+1) == '(' && to-1 > from {
			r.blocks[next].once = to-1 == from+1 && (r.word(from) == "0" || r.word(from) == "false")
			r.blocks[next].ever = r.isTrue(from, to-1)
		}
		return to
	}
	from, to := i+1, 0
	if r.language == "go" || r.language == "rust" {
		for to = from; to < end && r.kind(to) != '{'; to++ {
			if kind := r.kind(to); kind == '(' || kind == '[' {
				r.inside(to+1, r.closing(to, end), block, level+1)
				to = r.closing(to, end)
			} else if r.word(to) == "range" && r.language == "go" && (r.kind(to+1) == '[' || r.word(to+1) == "map") { // range []int{1024, 2048}
				for to++; to < end && r.kind(to) != '{'; to++ {
				}
				to = r.closing(to, end)
			}
		}
		if to == end {
			return end
		}
	} else if to = r.header(from, end, block, level); r.kind(from) == '(' {
		from, to = from+1, to-1
	}
	next := len(r.blocks) // The number that the block of the body gets.
	each := r.eachIn(from, to, next)
	first := r.stop(from, to) // Of for (a; b; c), or the whole head.
	made.head = from
	switch {
	case each:
		made.head = 0
		made.always = r.holdsList(from, to)
	case r.kind(first) == ';' && first < to:
		r.finish(from, first, block)
		made.head = first + 1
		second := r.stop(first+1, to)
		made.ever = second == first+1 || r.isTrue(first+1, second)
		if second+1 < to {
			made.step = [2]int{second + 1, to}
			r.finish(second+1, to, next)
		}
	default:
		r.finish(from, to, block)
		made.ever = r.word(i) == "loop" || from == to && r.language == "go" || r.isTrue(from, to)
	}
	at := to
	if r.language != "go" && r.language != "rust" && r.kind(i+1) == '(' {
		at++
	}
	return r.body(at, end, made, level)
}

// isTrue says if a condition always holds.
func (r *choiceReader) isTrue(from, to int) bool {
	return to == from+1 && (r.word(from) == "true" || r.word(from) == "1" || r.word(from) == "True" || r.word(from) == "TRUE")
}

// isFalse says if a condition never holds.
func (r *choiceReader) isFalse(from, to int) bool {
	return to == from+1 && (r.word(from) == "false" || r.word(from) == "0" || r.word(from) == "False" || r.word(from) == "FALSE")
}

// holdsList says if the head of a loop has a list written in it, with something
// in it. Then the loop runs once or more.
func (r *choiceReader) holdsList(from, to int) bool {
	for i := from; i < to; i++ {
		switch word := r.word(i); {
		case word == "in" || word == "of" || word == "as" || word == "range" || r.kind(i) == ':' && r.kind(i+1) != '=' && r.kind(i+1) != ':':
			if word == "as" {
				return opensBracket(r.kind(from)) && r.closing(from, to) == i-1 && i-1 > from+1
			}
			open := i + 1
			if r.language == "go" {
				open = r.other(to - 1) // []int{1024, 2048}
			}
			return opensBracket(r.kind(open)) && r.closing(open, to) == to-1 && to-1 > open+1
		}
	}
	return false
}

// eachIn reads for name in list, in all its forms.
func (r *choiceReader) eachIn(from, to, block int) (found bool) {
	add := func(names [2]int, list [2]int, pairs bool) {
		found = true
		column := -1
		// Else the name keeps its last value after the loop.
		own, hoisted := r.language != "python" && r.language != "php", false
		if r.language == "typescript" {
			first := r.word(names[0])
			own, hoisted = first == "const" || first == "let" || first == "await" || first == "using" || first == "var", first == "var"
		} else if r.language == "go" {
			own = r.kind(names[1]) == ':'
		}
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
					r.give(word, codeGive{how: givesEach, at: i, from: list[0], to: list[1], column: column, block: block, declares: own, hoisted: hoisted})
				}
			}
		}
	}
	for i := from; i < to; i++ {
		word := r.word(i)
		switch {
		case r.language == "php" && word == "as":
			add([2]int{i + 1, to}, [2]int{from, i}, false)
			return found
		case (word == "in" || word == "of" && r.language == "typescript") && r.language != "php" && r.language != "java" && r.language != "c":
			add([2]int{from, i}, [2]int{i + 1, to}, false)
			return found
		case word == "range" && r.language == "go":
			names := i - 1
			for names > from && (r.kind(names) == '=' || r.kind(names) == ':') {
				names--
			}
			add([2]int{from, names + 1}, [2]int{i + 1, to}, true)
			return found
		case r.kind(i) == ':' && (r.language == "java" || r.language == "c") && r.kind(i+1) != ':' && r.kind(i-1) == wordToken:
			add([2]int{i - 1, i}, [2]int{i + 1, to}, false)
			return found
		case r.kind(i) == ';' || r.kind(i) == '(':
			return found
		}
	}
	return found
}

// cases reads the body of a switch.
func (r *choiceReader) cases(at, to, block, level int) int {
	r.isBody(at, r.kind(at) == '{')
	chain := r.newChain(pickChain)
	r.chains[chain].whole = r.language == "go" && r.word(at-1) == "select" // It waits for one of them.
	if level >= deepestBlock {
		return to + 1
	}
	label := r.loopLabel
	r.loopLabel = ""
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
			last := to
			if r.kind(arrow+2) != '{' && !longArm[r.word(arrow+2)] { // 1 => bits = 1024,
				last = r.valueEnd(arrow+2, to)
			}
			next := r.body(arrow+2, last, codeBlock{kind: branchBlock, parent: block, chain: chain}, level)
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
		for ; from < to && (r.kind(from) != ':' || r.joined(from, ':', '=')) && !r.arrow(from); from++ {
			if kind := r.kind(from); kind == '(' || kind == '[' || kind == '{' {
				from = r.closing(from, to)
			}
		}
		head := from
		falls := r.language == "c" || r.language == "typescript" || r.language == "php" || r.language == "java"
		if r.arrow(from) {
			from++
			falls = false
		}
		from++
		next := from
		for next < to && !starts(next) {
			if kind := r.kind(next); kind == '(' || kind == '[' || kind == '{' {
				next = r.closing(next, to)
			}
			next++
		}
		if next = min(next, to); next > from || r.language == "go" && next == from { // In Go a case without a body does nothing.
			if r.chains[chain].whole = r.chains[chain].whole || other; from <= next {
				if r.language == "go" {
					last := next - 1
					for last > from && r.kind(last) == ';' {
						last--
					}
					falls = r.word(last) == "fallthrough"
					r.finish(i+1, head, len(r.blocks)) // case size := <-sizes:
				}
				r.child(codeBlock{kind: branchBlock, parent: block, chain: chain, from: from, to: next, one: true, falls: falls, label: label}, level)
			}
		}
		i = max(next, i+1)
	}
	return to + 1
}

// longArm are the words that start an arm of a match without a comma after it.
var longArm = wordSet("if match loop while for unsafe")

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
			if r.language == "csharp" && r.arrow(i) && r.blocks[block].kind == classBlock && i-1 > start && r.kind(i-1) == wordToken { // int Bits => 2048;
				value := i + 2
				if i = r.valueEnd(value, end); value < i {
					r.inside(value, i, block, level+1)
					r.give(r.word(value-3), codeGive{how: givesValue, at: value - 3, from: value, to: i, column: -1, block: block, declares: true})
				}
				i--
				continue
			}
			if r.arrow(i) && r.kind(i+2) != '{' && r.arrowed(i+2) {
				i = next(r.short(r.arrowParams(i), i, i+2, end, block, level, from))
			}
		case '|':
			if at := r.closure(i, end, block, level, from, -1); at > i {
				i = next(at)
			}
		case '{':
			to := r.closing(i, end)
			if r.runsInside(i) {
				r.body(i, end, codeBlock{kind: branchBlock, parent: block}, level)
				i = next(to)
				continue
			}
			if r.language == "c" && (r.word(i-1) == "namespace" || r.kind(i-1) == stringToken && r.word(i-2) == "extern") {
				r.isBody(i, true)
				if level < deepestBlock { // What is in it stands in the file.
					r.statements(i+1, to, block, level+1)
				}
				return to + 1
			}
			colon := r.firstValues(from, i)
			if colon > 0 && r.kind(i-1) == wordToken && (r.kind(to+1) == ',' || r.kind(to+1) == '{') {
				i = to // Key() : bits{3072} {}
				continue
			}
			switch params, name, kind := r.opens(from, i); {
			case kind == classBlock:
				r.isBody(i, true)
				r.child(codeBlock{kind: classBlock, name: name, parent: block, from: i + 1, to: to}, level)
				if r.language != "c" && r.language != "go" {
					return to + 1
				}
			case kind == functionBlock:
				made := len(r.blocks)
				r.function(name, params, i, to, block, level)
				if colon > 0 {
					for _, part := range r.split(colon+1, i) {
						if open := part[0] + 1; opensBracket(r.kind(open)) && r.closing(open, i) == part[1]-1 {
							r.give(r.word(part[0]), codeGive{at: part[0], from: open + 1, to: part[1] - 1, column: -1, block: made})
						}
					}
				}
				if r.language != "typescript" && r.language != "go" && !r.arrowed(i) && r.kind(to+1) != ')' && r.kind(to+1) != ';' || r.kind(to+1) == wordToken {
					r.finish(start, params[0], block)
					return to + 1
				}
			case kind == fileBlock && i > start: // int Bits { get { ... } }
				if r.kind(i-1) == wordToken && (r.language == "csharp" || r.language == "java") && !r.holdsAssign(start, i) && r.word(start) != "new" {
					r.isBody(i, true)
					if level < deepestBlock {
						r.statements(i+1, to, block, level+1)
					}
					if first := r.word(i + 1); r.language == "csharp" && r.blocks[block].kind == classBlock && i-1 > start && (accessors[first] || accessors[r.word(i+2)]) {
						one := codeGive{how: givesUnknown, at: i - 1, column: -1, block: block, done: to + 1, declares: true}
						if value := to + 2; r.assigns(to + 1) { // int Bits { get; } = 2048;
							one.how, one.from, one.to = givesValue, value, r.valueEnd(value, end)
						}
						r.give(r.word(i-1), one)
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

// accessors start what a property of C# has in its brackets.
var accessors = wordSet("get set init")

func (r *choiceReader) holdsAssign(from, to int) bool {
	for i := from; i < to; i++ {
		if r.assigns(i) {
			return true
		}
	}
	return false
}

// runsInside says if brackets of Rust have statements that run here or later:
// async { ... }, select! { ... } and value => { ... } in it.
func (r *choiceReader) runsInside(open int) bool {
	if r.language != "rust" {
		return false
	}
	before := r.word(open - 1)
	return before == "async" || before == "move" && r.word(open-2) == "async" || r.kind(open-1) == '!' && r.kind(open-2) == wordToken || r.arrow(open-2)
}

// firstValues finds the colon before the values that the maker of a class in C++
// gives its fields, as in Key() : bits(3072) { }.
func (r *choiceReader) firstValues(start, open int) int {
	if r.language != "c" {
		return -1
	}
	for i := start; i < open; i++ {
		if opensBracket(r.kind(i)) {
			i = r.closing(i, open)
		} else if r.kind(i) == ':' && i > start && (r.kind(i-1) == ')' || r.word(i-1) == "noexcept") && r.kind(i+1) == wordToken && opensBracket(r.kind(i+2)) {
			if maker := r.other(i-1) - 1; r.kind(i-1) != ')' || r.kind(maker) == wordToken && maker >= start && r.word(maker-1) != "case" && r.kind(maker-1) != '?' {
				return i
			}
		}
	}
	return -1
}

// opens says what a { in a statement starts: a class, a function, or nothing
// of that kind, such as the entries of an object.
func (r *choiceReader) opens(start, at int) (params [2]int, name string, kind blockKind) {
	params = [2]int{-1, -1}
	if r.arrowed(at) {
		return r.arrowParams(at - 2), r.givenName(start, at), functionBlock
	}
	bracket := -1
	if colon := r.firstValues(start, at); colon > 0 {
		at = colon
	}
	for i := start; i < at; i++ {
		word := r.word(i)
		if classLike[word] && !(word == "object" && r.language == "csharp") && r.kind(i-1) != '.' && strings.IndexByte("=(.:,", r.kind(i+1)) < 0 {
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
			if open := r.closing(i, at) + 1; kind == '[' && r.language == "c" && open == at && (i == start || r.kind(i-1) == '=' || r.word(i-1) == "return") {
				return params, r.givenName(start, i), functionBlock // [&] {
			} else if kind == '[' && r.language == "c" && r.kind(open) == '(' && (i == start || r.kind(i-1) == '=' || r.word(i-1) == "return") {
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
	r.isBody(open, true)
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
	if r.kind(from) == wordToken && r.top(from, to, r.assigns) > from { // name => size = 4096
		r.finish(from, to, made)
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
			if r.runsInside(i) {
				r.body(i, end, codeBlock{kind: branchBlock, parent: block}, level)
				i, from = to, to+1
				continue
			}
			params, name, kind := r.opens(from, i)
			if braces++; braces > 32 {
				from = to + 1 // Many statements that are not known as such.
			}
			if kind == functionBlock {
				r.eachCall(params, first, len(r.blocks))
				r.function(name, params, i, to, block, level)
				from = to + 1
			} else if kind == classBlock {
				r.isBody(i, true)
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
	if name := r.word(call - 1); r.kind(call) == '(' && (atOnceCalls[name] || eachCalls[name] && r.kind(call-2) == '.') {
		r.atOnce[block] = true
	}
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
			if kind := r.kind(i - 1); kind != wordToken && kind != ')' && kind != ']' && (kind != '}' || r.kind(i) != '[') || usedAfter[r.word(i-1)] && r.kind(i-2) != '.' || r.tokens[i-1].end != r.tokens[i].start {
				return i
			}
			i--
		case wordToken:
			if r.kind(i-1) == ']' && r.kind(i+1) == '{' && r.language == "go" && r.other(i-1) >= 0 { // map[string]int{ ... }
				if i = r.other(i - 1); r.word(i-1) == "map" {
					i--
				}
				return i
			}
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
	r.gives[name] = append(r.gives[name], one)
}

// parameters reads those of a function, with what they are when a call leaves
// them out.
func (r *choiceReader) parameters(params [2]int, block int) {
	if params[0] < 0 {
		return
	}
	r.isBody(params[0], true)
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
		if r.language == "java" && r.kind(from) == '@' && r.word(from+1) == kotlinSpare && r.kind(from+2) == '(' { // bits: Int = 2048 in Kotlin
			one.from, one.to = from+3, r.closing(from+2, i)
		}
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
	if r.language == "go" && (r.word(from) == "var" || r.word(from) == "const") && r.kind(from+1) != '(' {
		r.declare(from+1, to, block, r.word(from) == "const")
		return
	}
	first := from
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
			if part := r.valueEnd(from, to); first != from && part < to && r.kind(part) == ',' { // int a = 1, b, c = 2;
				r.oneMore(from, part, first, block)
				from = part + 1
				continue
			}
			if first != from {
				r.oneMore(from, to, first, block)
				return
			}
			r.withoutValue(from, to, block)
			return
		}
		value := equals + 1
		end := to
		many := r.language == "python" || r.language == "go"
		if !many {
			end = r.valueEnd(value, to)
		}
		r.assign(first, from, equals, value, end, to, block)
		if end >= to || r.kind(end) != ',' {
			return
		}
		from = end + 1 // int a = 1, b = 2;
	}
}

// oneMore reads the other names of let size = 1, name. The first token is where
// the statement starts.
func (r *choiceReader) oneMore(from, to, first, block int) {
	for from < to && (r.kind(from) == '*' || r.kind(from) == '&') {
		from++
	}
	if to == from+1 && r.kind(from) == wordToken && (declaring[r.word(first)] || r.kind(first) == wordToken && r.kind(first+1) == wordToken) {
		r.give(r.word(from), codeGive{how: givesNothing, at: from, block: block, declares: true, hoisted: r.word(first) == "var" && r.language == "typescript", closed: r.onlyHere(first, from)})
		return
	}
	r.withoutValue(from, to, block)
}

// declare reads what is after var and const in Go: name, other Type = 1, 2.
func (r *choiceReader) declare(from, to, block int, fixed bool) {
	equals := r.top(from, to, r.assigns)
	left := to
	if equals >= 0 {
		left = equals
	}
	var names []int
	for i := from; i < left && r.kind(i) == wordToken; i += 2 {
		if names = append(names, i); r.kind(i+1) != ',' {
			break
		}
	}
	var values [][2]int
	if equals >= 0 {
		values = r.split(equals+1, to)
	}
	for i, at := range names {
		one := codeGive{how: givesUnknown, at: at, block: block, declares: true, closed: true, done: to, column: -1}
		if len(values) == len(names) {
			one.how, one.from, one.to = givesValue, values[i][0], values[i][1]
		} else if equals < 0 && !fixed {
			one.how = givesNothing
		}
		r.give(r.word(at), one)
	}
}

var listChanges = wordSet("append extend insert update setdefault pop push unshift splice set put add Add remove Remove clear Clear putAll addAll insert_adjacent_html")

// deletes reads delete sizes.old, delete(sizes, "old") and unset($sizes["old"]).
// It is not known then what the table has for that key.
func (r *choiceReader) deletes(from, to, block int) bool {
	word, at := r.word(from), from+1
	if (word != "delete" || r.language != "typescript" && r.language != "go") && (word != "unset" || r.language != "php") {
		return false
	}
	if r.kind(at) == '(' {
		at, to = at+1, r.closing(at, to)
	}
	name := strings.TrimPrefix(r.word(at), "$")
	key, last := "", to-1
	switch sign := r.kind(at + 1); {
	case name == "" || last < at+2:
		return true
	case (sign == '.' || sign == ',') && last == at+2:
		key = r.keyText(last, to)
		if sign == '.' {
			key = r.word(last)
		}
	case sign == '[' && r.other(at+1) == last:
		key = r.keyText(at+2, last)
	}
	if key == "" {
		r.changed[name] = true
		return true
	}
	same := r.kind(last) == stringToken || r.kind(last-1) == stringToken || r.kind(at+1) == '.' || r.kind(last-1) == wordToken && r.word(last - 1)[0] <= '9'
	r.later[name] = append(r.later[name], laterEntry{codeEntry: codeEntry{key: key}, how: givesUnknown, block: block, at: last, same: same})
	return true
}

// withoutValue reads String name; and let name, and signs such as += and ++.
func (r *choiceReader) withoutValue(from, to, block int) {
	if r.deletes(from, to, block) {
		return
	}
	for i := from; i < to; i++ {
		if r.kind(i) == '=' && r.kind(i+1) != '=' && !r.arrow(i) && i > from && r.kind(i-1) != wordToken { // bits += 1024
			back := i - 1
			for back > from && r.kind(back) != wordToken && r.kind(back) != ']' {
				back--
			}
			switch {
			case r.kind(back) == ']': // sizes[i] *= 2
				if open := r.other(back); open > from {
					r.changed[strings.TrimPrefix(r.word(open-1), "$")] = true
				}
			case r.kind(back-1) != '.' || back-1 <= from:
				r.give(r.word(back), codeGive{how: givesUnknown, at: back, done: to, block: block})
			case ownWords[strings.TrimPrefix(r.word(back-2), "$")]:
				r.give("."+r.word(back), codeGive{how: givesUnknown, at: back, done: to, block: block})
			case back == from+2:
				name := strings.TrimPrefix(r.word(from), "$")
				r.later[name] = append(r.later[name], laterEntry{codeEntry: codeEntry{key: r.word(back)}, how: givesUnknown, block: block, at: back, same: true})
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
			if (r.language == "typescript" || r.language == "rust") && declares && !declaring[word] && word != "mut" {
				r.give(word, codeGive{how: givesNothing, at: i, block: block, declares: true, hoisted: r.language == "typescript" && r.word(from) == "var"})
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

// assign reads name = value. The statement goes from the first token up to done,
// and can have more names in it.
func (r *choiceReader) assign(first, from, equals, value, end, done, block int) {
	for next := value; next < end; next++ { // a = b = value
		if kind := r.kind(next); kind == '(' || kind == '[' || kind == '{' {
			next = r.closing(next, end)
		} else if r.assigns(next) && r.language != "go" {
			r.assign(value, value, next, next+1, end, done, block)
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
	head := left
	if first != from {
		head = first + 2
	}
	for i := first; i < head && !declares; i++ {
		declares = declaring[r.word(i)] || r.kind(i) == wordToken && r.kind(i+1) == wordToken && i+1 < left && r.language != "python"
	}
	if r.language == "c" || r.language == "csharp" || r.language == "java" { // EVP_MD *md = 0; and List<int> sizes = ...
		declares = declares || r.kind(first) == wordToken && left-first > 2 && r.kind(left-1) == wordToken && strings.IndexByte("*&>?]", r.kind(left-2)) >= 0 &&
			!(r.kind(left-2) == '>' && r.kind(left-3) == '-')
	}
	hoisted := declares && r.language == "typescript" && r.word(first) == "var"
	if len(parts) > 1 {
		values := r.split(value, end)
		for i, part := range parts {
			one := codeGive{how: givesUnknown, block: block, declares: declares, done: done}
			if len(values) == len(parts) {
				one.how, one.from, one.to = givesValue, values[i][0], values[i][1]
			} else if r.language == "go" && i == 0 && len(values) == 1 && len(parts) == 2 && (r.kind(values[0][1]-1) == ']' || r.kind(values[0][1]-1) == ')') && r.word(value) != "range" {
				one.how, one.from, one.to = givesValue, values[0][0], values[0][1] // bits, ok := sizes[kind]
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
		r.give(name, codeGive{how: givesValue, at: at, from: value, to: end, column: -1, block: block, declares: declares, hoisted: hoisted, closed: r.onlyHere(first, at)})
		return
	}
	switch r.kind(at) {
	case ']': // names["a"] = value
		if open := r.other(at); open > from && r.kind(open-1) == wordToken {
			r.more(r.word(open-1), codeEntry{key: r.keyText(open+1, at), from: value, to: end}, r.kind(open-2) == '.' && open-1 > from, block, at)
			return
		}
		fallthrough
	case '}', ')':
		if open := r.opening(at); open >= from && r.kind(open) == '{' {
			r.taken(open, block) // const { bits = 2048 } = options
		}
		for i := max(from, r.other(at)); i < left; i++ {
			if r.kind(i) == wordToken && r.kind(at) != '}' {
				r.give(r.word(i), codeGive{how: givesUnknown, at: i, block: block, done: done, declares: declares, hoisted: hoisted})
			}
			if word := r.word(value); word == "require" || word == "await" && r.word(value+1) == "import" {
				r.imported[r.word(i)] = true
			}
		}
	case wordToken:
		if at == from+2 && r.kind(from) == wordToken {
			r.more(r.word(from), codeEntry{key: r.word(at), from: value, to: end}, false, block, at)
		}
		r.assigned = append(r.assigned, [2]int{value, end}) // config.MinVersion = version
	}
}

// A laterEntry is one that a table gets after it is made.
type laterEntry struct {
	codeEntry
	how       giveKind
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
	r.later[name] = append(r.later[name], laterEntry{codeEntry: entry, block: block, at: at, same: same})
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
