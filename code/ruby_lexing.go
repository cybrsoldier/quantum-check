// SPDX-License-Identifier: Apache-2.0

package code

import (
	"slices"
	"sort"
	"strings"
)

// rubyLexer splits a Ruby file into tokens. What a sign means depends on what
// comes before it: a / can divide or start a pattern, and << can add or start a
// text of several lines. Where the end of a text is missing, its first sign is
// a sign like any other, so that the rest of the file is read as code.
type rubyLexer struct {
	work     *parseWork
	text     string
	at, end  int
	tokens   []chainToken
	comments [][2]int
	spaced   bool
	breaks   bool
	level    int              // How many texts are around this code.
	open     map[byte]bool    // Kinds of texts that have no end from here on.
	noEnd    map[byte]int     // Up to here, a line has no end for such a text.
	waiting  []rubyWaiting    // Texts that start on the next line.
	lines    map[string][]int // Where short lines start, by what is in them.
	line     [2]int           // The line of a text without an end, and where it ends.
	methods  []rubyMethod     // The names that have got a value, in each method around this place. The first one is for the file.
	indent   int              // How far the code of this line stands to the right,
	first    int              // and where it starts.
	gets     string           // The sign after the names that a method or a block gets, when this place is in them.
	depth    int              // How many blocks are open that an end closes,
	loop     int              // and the line of a while, until or for, whose do opens nothing more.
	defined  int              // How many tokens there were after the name and the brackets of a method.
}

// rubyMethod has the names that got a value in a method. No other method sees
// them. The method goes from its def to its end.
type rubyMethod struct {
	indent int  // How far its line stands to the right,
	line   int  // and where that line starts.
	depth  int  // The blocks around it.
	inside bool // Its code stands further to the right than its def.
	values map[string]bool
}

type rubyWaiting struct {
	token int // Which one gets the text.
	level int
	name  string
	plain bool
}

// Signs of more than one letter. Longer ones come first.
var rubySigns = strings.Fields("**= <=> === ... <<= >>= &&= ||= ** == != >= <= && || =~ !~ .. :: -> => += -= *= /= %= |= &= ^= << >> &.")

// Words after which a value starts.
var rubyBefore = wordSet("if unless while until and or not return when in then else elsif do case yield begin rescue ensure next break defined?")

func newRubyLexer(work *parseWork, text string) *rubyLexer {
	l := &rubyLexer{work: work, text: text, end: len(text), open: map[byte]bool{}, noEnd: map[byte]int{}, methods: []rubyMethod{{indent: -1, values: map[string]bool{}}}}
	if strings.HasPrefix(text, "\xef\xbb\xbf") {
		l.at = 3
	}
	l.startsLine()
	return l
}

// startsLine notes where the code of a new line starts.
func (l *rubyLexer) startsLine() {
	l.first = l.at
	for l.first < l.end && (l.text[l.first] == ' ' || l.text[l.first] == '\t') {
		l.first++
	}
	l.indent = l.first - l.at
	if last := &l.methods[len(l.methods)-1]; l.indent > last.indent && l.first < l.end && l.text[l.first] != '\n' && l.text[l.first] != '\r' {
		last.inside = true
	}
}

// getsValue notes that a name holds a value from here on.
func (l *rubyLexer) getsValue(name string) { l.methods[len(l.methods)-1].values[name] = true }

func (l *rubyLexer) holdsValue(name string) bool { return l.methods[len(l.methods)-1].values[name] }

// inMethod follows where a method starts and ends, by the words that open a
// block. An end that stands under the def of a method closes it in any case,
// when its code stands further to the right. before says that the word comes
// after a value, as if in return 1 if ready.
func (l *rubyLexer) inMethod(word string, start int, before bool) {
	last := len(l.methods) - 1
	method := &l.methods[last]
	switch word {
	case "def":
		for ; l.methods[last].indent >= l.indent && l.methods[last].line != l.first; last-- {
			l.depth = l.methods[last].depth
		}
		l.methods = append(l.methods[:last+1], rubyMethod{indent: l.indent, line: l.first, depth: l.depth, values: map[string]bool{}})
		l.depth++
	case "if", "unless", "while", "until", "for", "case", "begin", "class", "module":
		if before {
			return
		}
		if word == "while" || word == "until" || word == "for" {
			l.loop = l.first
		}
		l.depth++
	case "do":
		if l.loop == l.first {
			l.loop = -1
			return
		}
		l.depth++
	case "end":
		l.depth = max(0, l.depth-1)
		for ; start == l.first && last > 0 && l.indent < l.methods[last].indent; last-- { // It closes what is around the method.
			l.depth = max(0, l.methods[last].depth-1)
			l.methods = l.methods[:last]
			method = &l.methods[last-1]
		}
		under := start == l.first && l.indent == method.indent
		if last > 0 && (under && method.inside || l.depth <= method.depth && (under || start != l.first)) {
			l.depth = method.depth
			l.methods = l.methods[:last]
		}
	}
}

// withoutEnd is for def size = 2048, which has no end.
func (l *rubyLexer) withoutEnd() {
	if last := len(l.methods) - 1; last > 0 {
		l.depth = l.methods[last].depth
		l.methods = l.methods[:last]
	}
}

// rubyTokens gives the tokens of a file, and where its comments are.
func rubyTokens(work *parseWork, text string) ([]chainToken, [][2]int) {
	l := newRubyLexer(work, text)
	l.read(false)
	rubyPairs(l.tokens)
	return l.tokens, l.comments
}

func rubyLetter(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_' || c >= 0x80
}

func rubyWord(c byte) bool { return rubyLetter(c) || c >= '0' && c <= '9' }

func (l *rubyLexer) sees(text string) bool { return strings.HasPrefix(l.text[l.at:l.end], text) }

// letter is a later letter, or zero after the end.
func (l *rubyLexer) letter(after int) byte {
	if at := l.at + after; at < l.end {
		return l.text[at]
	}
	return 0
}

func (l *rubyLexer) last() chainToken {
	if len(l.tokens) == 0 {
		return chainToken{}
	}
	return l.tokens[len(l.tokens)-1]
}

// add keeps a token. A new line ends a statement unless the line before it
// needs more, or the next one goes on with a dot.
func (l *rubyLexer) add(kind chainKind, text string, start int) *chainToken {
	breaks := l.breaks && !(kind == signChain && (text == "." || text == "&."))
	switch last := l.last(); last.kind {
	case endChain:
		breaks = true
	case signChain:
		switch last.text {
		case ")", "]", "}", "|", ";":
		default:
			breaks = false
		}
	case wordChain:
		if last.text == "and" || last.text == "or" || last.text == "not" {
			breaks = false
		}
	}
	l.tokens = append(l.tokens, chainToken{kind: kind, text: text, start: start, spaced: l.spaced || l.breaks, breaks: breaks})
	l.spaced, l.breaks = false, false
	return &l.tokens[len(l.tokens)-1]
}

// value says if the last token can end a value, so that a sign after it stands
// between two values.
func (l *rubyLexer) value() bool {
	last := l.last()
	if l.breaks {
		return false
	}
	switch last.kind {
	case endChain, labelChain:
		return false
	case signChain:
		return last.text == ")" || last.text == "]" || last.text == "}"
	case wordChain:
		return !rubyBefore[last.text] || len(l.tokens) > 1 && l.tokens[len(l.tokens)-2].sign(".")
	}
	return true
}

// starts says if a sign that can also stand between two values starts one, as
// in split /,/ and puts <<~TEXT.
func (l *rubyLexer) starts() bool {
	if !l.value() {
		return true
	}
	last, next := l.last(), l.letter(1)
	if last.kind != wordChain {
		return false
	}
	if last.text[0] == '@' || last.text[0] == '$' || l.holdsValue(last.text) && !(len(l.tokens) > 1 && l.tokens[len(l.tokens)-2].sign(".")) { // It holds a value and gets none.
		return false
	}
	return l.spaced && next != ' ' && next != '\t' && next != '=' && next != '\n' && next != '\r'
}

// read reads code, up to the } that ends the code in a text if there is one.
func (l *rubyLexer) read(inText bool) bool {
	braces := 0
	for l.at < l.end && l.work.more() {
		start, c := l.at, l.text[l.at]
		switch {
		case c == '\n' || c == '\r':
			l.newLine()
		case c == ' ' || c == '\t' || c == '\v' || c == '\f' || c == 0:
			l.at++
			l.spaced = true
		case c == '\\':
			l.at++
			for l.at < l.end && (l.text[l.at] == '\r' || l.text[l.at] == '\n') {
				l.at++
				if l.text[l.at-1] == '\n' {
					break
				}
			}
			l.spaced = true
		case c == '#':
			l.at += lineLength(l.text[l.at:l.end])
			l.comments = append(l.comments, [2]int{start, l.at})
		case c == '=' && l.lineStarts() && l.sees("=begin") && !rubyWord(l.letter(6)):
			l.longComment()
		case c == '_' && l.level == 0 && l.lineStarts() && l.sees("__END__") && strings.TrimRight(l.text[l.at:l.at+lineLength(l.text[l.at:l.end])], " \t\r") == "__END__":
			l.at = l.end // What follows is data.
			return !inText
		case l.last().kind == wordChain && l.definesName():
		case c == '"' || c == '`':
			l.quoted(c, c, true, 0)
		case c == '\'':
			l.quoted(c, c, false, 0)
		case rubyLetter(c) || c == '@' || c == '$':
			l.word()
		case c >= '0' && c <= '9':
			l.number()
		case c == ':':
			l.symbol()
		case c == '?' && !l.value() && l.oneLetter():
		case c == '%' && l.starts() && l.percent():
		case c == '/' && !l.last().sign(".") && l.starts() && (!l.value() || l.endsInLine()) && l.pattern():
		case c == '<' && l.starts() && l.longText():
		default:
			if inText && c == '}' && braces == 0 {
				l.at++
				return true
			}
			switch c {
			case '{':
				braces++
			case '}':
				braces--
			}
			l.sign()
		}
	}
	return !inText
}

func (l *rubyLexer) sign() {
	start := l.at
	if last := l.last(); l.text[start] == '=' && l.letter(1) != '=' && l.letter(1) != '~' && l.letter(1) != '>' {
		if !l.breaks && l.defined == len(l.tokens) {
			l.withoutEnd()
		} else if last.kind == wordChain {
			l.getsValue(last.text)
		}
	}
	for _, sign := range rubySigns {
		if l.sees(sign) {
			l.at += len(sign)
			l.add(signChain, sign, start)
			return
		}
	}
	l.at++
	sign := l.text[start:l.at]
	closes := l.gets == ")" && sign == ")" // The brackets after the name of a method.
	switch {
	case l.gets == sign || l.gets == "\n" && sign == ";":
		l.gets = ""
	case sign == "(" && l.last().kind == wordChain && l.definedAt(len(l.tokens)-2):
		l.gets = ")"
	case sign == "|" && (l.last().sign("{") || l.last().kind == wordChain && l.last().text == "do"):
		l.gets = "|"
	}
	l.add(signChain, sign, start)
	if closes {
		l.defined = len(l.tokens)
	}
}

func (l *rubyLexer) lineStarts() bool { return l.at == 0 || l.text[l.at-1] == '\n' }

func (l *rubyLexer) longComment() {
	start := l.at
	for l.at < l.end && l.work.more() {
		l.at += lineLength(l.text[l.at:l.end])
		for l.at < l.end && (l.text[l.at] == '\r' || l.text[l.at] == '\n') {
			l.at++
		}
		if l.sees("=end") && !rubyWord(l.letter(4)) {
			l.at += lineLength(l.text[l.at:l.end])
			break
		}
	}
	l.comments = append(l.comments, [2]int{start, l.at})
	l.breaks = true
}

func (l *rubyLexer) newLine() {
	if l.text[l.at] == '\r' && l.letter(1) == '\n' {
		l.at++
	}
	l.at++
	l.breaks = true
	if l.gets == "\n" {
		l.gets = ""
	}
	if len(l.waiting) != 0 {
		waiting := l.waiting
		l.waiting = nil
		for _, one := range waiting {
			l.textOfLines(one)
		}
	}
	l.startsLine()
}

// definesName reads the name after def, which can be a sign, as in def ==(other).
func (l *rubyLexer) definesName() bool {
	last := l.last()
	if last.text != "def" || l.breaks || len(l.tokens) > 1 && l.tokens[len(l.tokens)-2].sign(".") {
		return false
	}
	start := l.at
	for l.at < l.end && strings.IndexByte("+-*/%<>=!~^&|[]`", l.text[l.at]) >= 0 {
		l.at++
	}
	if l.at == start {
		return false
	}
	l.add(wordChain, l.text[start:l.at], start)
	l.afterName()
	return true
}

// afterName is for what comes after the name of a method, which can be names
// without brackets, as in def sign text, key.
func (l *rubyLexer) afterName() {
	l.defined = len(l.tokens)
	at := l.at
	for at < l.end && (l.text[at] == ' ' || l.text[at] == '\t') {
		at++
	}
	if at > l.at && at < l.end && (rubyLetter(l.text[at]) || l.text[at] == '*' || l.text[at] == '&') {
		l.gets = "\n"
	}
}

// afterDef says if the name of a method comes, as after def and def self.
func (l *rubyLexer) afterDef() bool { return l.definedAt(len(l.tokens) - 1) }

// definedAt says if a token is def, or the dot after def self.
func (l *rubyLexer) definedAt(at int) bool {
	if at > 1 && l.tokens[at].sign(".") {
		at -= 2
	}
	return at >= 0 && l.tokens[at].kind == wordChain && l.tokens[at].text == "def"
}

func (l *rubyLexer) word() {
	start := l.at
	for l.at < l.end && (l.text[l.at] == '@' || l.text[l.at] == '$') {
		l.at++
	}
	for l.at < l.end && rubyWord(l.text[l.at]) && l.work.more() {
		l.at++
	}
	if l.at == start+1 && l.text[start] == '$' && l.at < l.end && l.text[l.at] > ' ' { // $! and $-w
		if l.at++; l.text[l.at-1] == '-' && rubyWord(l.letter(0)) {
			l.at++
		}
	}
	if c, after := l.letter(0), l.letter(1); (c == '?' || c == '!') && (after != '=' || l.letter(2) == '=' || l.letter(2) == '~' || l.letter(2) == '>') &&
		rubyLetter(l.text[start]) && !(c == '?' && after == ':' && l.letter(2) == ':') {
		l.at++
	}
	name := l.text[start:l.at]
	if l.gets != "" {
		l.getsValue(name)
	}
	last := l.last()
	member := last.sign(".") || last.sign("&.")
	switch {
	case !member && l.letter(0) == ':' && l.letter(1) != ':' && !last.sign("?"):
		l.add(labelChain, name, start)
		l.at++
		return
	case l.afterDef() && l.letter(0) == '=' && strings.IndexByte("=~>", l.letter(1)) < 0: // def name=(value)
		l.at++
		name = l.text[start:l.at]
	}
	names := l.afterDef()
	before := !l.breaks && (l.value() || last.kind == wordChain && rubyLeaves[last.text])
	l.add(wordChain, name, start)
	switch {
	case names && l.letter(0) != '.': // Not the self in def self.sign.
		l.afterName()
	case !names && !member:
		l.inMethod(name, start, before)
	}
}

// rubyLeaves are words that need no value, so that an if after them opens no block.
var rubyLeaves = wordSet("return break next redo retry yield")

func (l *rubyLexer) number() {
	start := l.at
	for l.at < l.end && l.work.more() {
		c := l.text[l.at]
		if !rubyWord(c) && !(c == '.' && l.letter(1) >= '0' && l.letter(1) <= '9') || c >= 0x80 {
			break
		}
		l.at++
	}
	l.add(numberChain, l.text[start:l.at], start)
}

func (l *rubyLexer) symbol() {
	start, next := l.at, l.letter(1)
	switch {
	case next == ':':
		l.sign()
	case next == '"' || next == '\'':
		l.at++
		l.quoted(next, next, next == '"', 0)
		if last := &l.tokens[len(l.tokens)-1]; last.kind == textChain && last.start == start+1 {
			last.kind, last.start = symbolChain, start
		}
	case rubyLetter(next) || next == '@' || next == '$':
		l.at += 2
		if l.letter(0) == '@' {
			l.at++
		}
		for l.at < l.end && rubyWord(l.text[l.at]) && l.work.more() {
			l.at++
		}
		if c := l.letter(0); (c == '?' || c == '!' || c == '=') && strings.IndexByte("=~>", l.letter(1)) < 0 {
			l.at++
		}
		l.add(symbolChain, l.text[start+1:l.at], start).plain = true
	default:
		if l.at++; !l.value() {
			for _, name := range rubyOperators {
				if l.sees(name) {
					l.at += len(name)
					l.add(symbolChain, name, start).plain = true
					return
				}
			}
		}
		l.at = start
		l.sign()
	}
}

// Signs that are the name of a method, as in :<<. Longer ones come first.
var rubyOperators = strings.Fields("[]= <=> === [] ** == =~ != !~ << >> <= >= +@ -@ ! + - * / % < > ~ ^ & | `")

// oneLetter reads ?a, which is a text.
func (l *rubyLexer) oneLetter() bool {
	start, size := l.at, 2
	if l.letter(1) == '\\' {
		if size = 3; l.letter(3) == '-' { // ?\C-a
			size = 5
		}
	}
	if c := l.letter(1); c <= ' ' || l.at+size > l.end || rubyWord(l.letter(size)) {
		return false
	}
	l.at += size
	l.add(textChain, l.text[start+1:l.at], start).plain = size == 2
	return true
}

// quoted reads a text up to the sign that closes it. Letters before the first
// sign, as in %q(, are given by their number.
func (l *rubyLexer) quoted(open, close byte, code bool, before int) bool {
	start := l.at
	kept, comments := len(l.tokens), len(l.comments)
	spaced, breaks := l.spaced, l.breaks
	if !l.open[close] {
		l.at += before + 1
		if text, plain, inside, ok := l.textUntil(open, close, code, l.end); ok {
			l.spaced, l.breaks = spaced, breaks
			chosen := l.last().sign("?") // choice ? "one": "other"
			token := l.add(textChain, text, start)
			if token.plain, token.inside = plain, inside; before == 0 && l.letter(0) == ':' && l.letter(1) != ':' && close != '`' && !chosen { // "key": value
				l.at++
				token.kind = labelChain
			}
			return true
		}
		l.open[close] = true
		l.tokens, l.comments = l.tokens[:kept], l.comments[:comments]
	}
	// Up to the end of the line, when the whole file has no other end.
	l.at, l.spaced, l.breaks = start+before+1, spaced, breaks
	if start >= l.noEnd[close] {
		if l.at < l.line[0] || l.at > l.line[1] {
			l.line = [2]int{l.at, l.at + lineLength(l.text[l.at:])}
		}
		line := min(l.line[1], l.end)
		if text, plain, _, ok := l.textUntil(open, close, false, line); ok {
			l.spaced, l.breaks = spaced, breaks
			l.add(textChain, text, start).plain = plain && !code
			return true
		}
		l.noEnd[close] = line
	}
	l.at, l.spaced, l.breaks = start+1, spaced, breaks
	if before == 0 {
		l.add(signChain, l.text[start:l.at], start)
		return true
	}
	l.at = start
	return false
}

// textUntil reads a text whose first sign is behind it. Brackets can be in each
// other.
func (l *rubyLexer) textUntil(open, close byte, code bool, end int) (text string, plain bool, inside []chainToken, closed bool) {
	start, depth := l.at, 0
	plain = true
	for l.at < end && l.work.more() {
		switch c := l.text[l.at]; {
		case c == '\\':
			plain = false
			l.at += 2
			continue
		case c == '#' && code && l.letter(1) == '{' && l.level < textLevels:
			plain = false
			l.at += 2
			part, ok := l.codeUntil(end)
			if !ok {
				return "", false, nil, false
			}
			inside = append(inside, part...)
			continue
		case c == close && depth == 0:
			text = l.text[start:l.at]
			l.at++
			return text, plain, inside, true
		case c == close:
			depth--
		case c == open:
			depth++
		}
		l.at++
	}
	l.at = min(l.at, l.end)
	return "", false, nil, false
}

// codeUntil reads the code in #{ }.
func (l *rubyLexer) codeUntil(end int) ([]chainToken, bool) {
	tokens, waiting, last := l.tokens, l.waiting, l.end
	l.tokens, l.waiting, l.end = nil, nil, end
	l.level++
	closed := l.read(true)
	l.level--
	inside := l.tokens
	l.tokens, l.waiting, l.end = tokens, waiting, last
	rubyPairs(inside)
	return append(inside, chainToken{kind: signChain, text: ";", start: l.at}), closed
}

var rubyClosing = map[byte]byte{'(': ')', '[': ']', '{': '}', '<': '>'}

// percent reads %w[a b], %q(text), %(text) and the like.
func (l *rubyLexer) percent() bool {
	kind, before := l.letter(1), 2
	if kind == 0 || kind <= ' ' || kind >= 0x80 {
		return false
	}
	if !rubyWord(kind) {
		kind, before = 'Q', 1
	} else if strings.IndexByte("wWiIqQrxs", kind) < 0 {
		return false
	}
	open := l.letter(before)
	if open <= ' ' || rubyWord(open) || before == 1 && open == '=' {
		return false
	}
	close := open
	if other := rubyClosing[open]; other != 0 {
		close = other
	}
	start := l.at
	if !l.quoted(open, close, strings.IndexByte("WIQrx", kind) >= 0, before) {
		return false
	}
	last := &l.tokens[len(l.tokens)-1]
	switch kind {
	case 'r', 'x':
		l.flags(kind == 'r')
		last.plain = false
	case 's':
		last.kind = symbolChain
	case 'w', 'W', 'i', 'I':
		one := *last
		l.tokens = l.tokens[:len(l.tokens)-1]
		list, place := one.text, start+before+1
		l.spaced, l.breaks = one.spaced, one.breaks
		l.add(signChain, "[", start)
		for len(list) != 0 && l.work.more() {
			word := list
			if at := strings.IndexAny(list, " \t\r\n\v\f"); at >= 0 {
				word = list[:at]
			}
			if word != "" {
				if len(l.tokens) != 0 && !l.last().sign("[") {
					l.add(signChain, ",", place)
				}
				token := l.add(textChain, word, place)
				token.inside, one.inside = one.inside, nil
				if token.plain = !strings.ContainsAny(word, "\\#"); kind == 'i' || kind == 'I' {
					token.kind = symbolChain
				}
			}
			size := min(len(word)+1, len(list))
			list, place = list[size:], place+size
		}
		l.add(signChain, "]", place)
	}
	return true
}

func (l *rubyLexer) flags(are bool) {
	for are && l.at < l.end && l.text[l.at] >= 'a' && l.text[l.at] <= 'z' {
		l.at++
	}
}

// pattern reads /a.*b/x, which is a text that nothing is known of.
func (l *rubyLexer) pattern() bool {
	start := l.at
	if !l.quoted('/', '/', true, 0) {
		return false
	}
	if last := &l.tokens[len(l.tokens)-1]; last.kind != signChain && last.start == start {
		last.kind, last.plain = textChain, false
		l.flags(true)
	}
	return true
}

// endsInLine says if there is one more / in the line. After a name that is not
// known, as in size /2, a / starts a pattern only then. Else a / of a later
// line would be its end, and the code between them would be lost.
func (l *rubyLexer) endsInLine() bool {
	for at := l.at + 1; ; at++ {
		next := strings.IndexByte(l.text[at:l.end], '/')
		if next < 0 || strings.IndexByte(l.text[at:at+next], '\n') >= 0 {
			return false
		}
		if at += next; l.text[at-1] != '\\' {
			return true
		}
	}
}

// longText reads <<~NAME, whose text starts on the next line and ends with a
// line that has only the name.
func (l *rubyLexer) longText() bool {
	if !l.sees("<<") {
		return false
	}
	at := l.at + 2
	if at < l.end && (l.text[at] == '~' || l.text[at] == '-') {
		at++
	}
	quote := byte(0)
	if at < l.end && strings.IndexByte("'\"`", l.text[at]) >= 0 {
		quote = l.text[at]
		at++
	}
	first := at
	for at < l.end && at-first <= 64 && (quote == 0 && rubyWord(l.text[at]) || quote != 0 && l.text[at] != quote && l.text[at] != '\n') {
		at++
	}
	name := l.text[first:at]
	if name == "" || quote == 0 && !rubyLetter(name[0]) || quote == 0 && name[0] >= 'a' && name[0] <= 'z' && l.text[l.at+2] != '~' && l.text[l.at+2] != '-' {
		return false
	}
	if quote != 0 {
		if at >= l.end || l.text[at] != quote {
			return false
		}
		at++
	}
	if l.lineOf(name, at) < 0 {
		return false
	}
	start := l.at
	l.at = at
	l.add(textChain, "", start)
	l.waiting = append(l.waiting, rubyWaiting{len(l.tokens) - 1, l.level, name, quote == '\''})
	return true
}

// lineOf finds the next line that has only this name, or gives -1.
func (l *rubyLexer) lineOf(name string, from int) int {
	if l.lines == nil {
		l.lines = map[string][]int{}
		for at := 0; at < len(l.text) && l.work.more(); {
			size := lineLength(l.text[at:])
			if word := strings.TrimSpace(l.text[at : at+size]); word != "" && len(word) <= 64 {
				l.lines[word] = append(l.lines[word], at)
			}
			if at += size; at < len(l.text) && l.text[at] == '\r' {
				at++
			}
			if at < len(l.text) && l.text[at] == '\n' {
				at++
			}
		}
	}
	list := l.lines[name]
	i := sort.SearchInts(list, from)
	if i == len(list) || list[i] >= l.end {
		return -1
	}
	return list[i]
}

// textOfLines reads such a text, from the start of its first line.
func (l *rubyLexer) textOfLines(one rubyWaiting) {
	stop := l.lineOf(one.name, l.at)
	if stop < 0 {
		return
	}
	start, plain := l.at, true
	var inside []chainToken
	for !one.plain && l.at < stop && l.work.more() {
		at := strings.Index(l.text[l.at:stop], "#{")
		if at < 0 || l.level >= textLevels {
			break
		}
		plain = false
		before := l.text[l.at : l.at+at]
		if l.at += at + 2; (len(before)-len(strings.TrimRight(before, "\\")))%2 == 1 { // \#{a} is a text.
			continue
		}
		comments := len(l.comments)
		part, closed := l.codeUntil(stop)
		if !closed {
			l.comments = l.comments[:comments]
			break
		}
		inside = append(inside, part...)
	}
	if one.token < len(l.tokens) && one.level == l.level {
		token := &l.tokens[one.token]
		token.text, token.plain, token.inside = strings.TrimRight(l.text[start:stop], "\r\n"), plain, inside
	}
	l.at = stop + lineLength(l.text[stop:l.end])
	l.spaced, l.breaks = false, true
	if l.at < l.end {
		if l.text[l.at] == '\r' && l.letter(1) == '\n' {
			l.at++
		}
		l.at++
	}
}

// An opening is a bracket or a word that has an end.
type rubyOpening struct {
	at   int
	text string
	loop bool // while, until or for, whose do belongs to it.
}

var rubyBlocks = wordSet("class module def begin case for if unless while until do")

// Words that end no value, so that an if after them is no if at the end of a
// statement.
var rubyNoValue = wordSet("then else elsif do and or not when in if unless while until begin ensure rescue case")

// rubyPairs finds the end of each bracket and of each word that has one.
func rubyPairs(tokens []chainToken) {
	var open []rubyOpening
	count := map[string]int{}
	closing := map[string]string{")": "(", "]": "[", "}": "{", "end": "end"}
	kindOf := func(text string) string {
		if text == "(" || text == "[" || text == "{" {
			return text
		}
		return "end"
	}
	push := func(at int, text string, loop bool) {
		open = append(open, rubyOpening{at, text, loop})
		count[kindOf(text)]++
	}
	for i := range tokens {
		tokens[i].pair = 0
	}
	for i := range tokens {
		token := &tokens[i]
		var before chainToken
		if i > 0 {
			before = tokens[i-1]
		}
		if token.breaks || token.sign(";") {
			if len(open) != 0 {
				open[len(open)-1].loop = false
			}
		}
		member := before.sign(".") || before.sign("&.") || before.sign("::") && !token.spaced || before.kind == wordChain && before.text == "def"
		if token.kind == wordChain && !member && token.text != "end" {
			if !rubyBlocks[token.text] {
				continue
			}
			switch token.text {
			case "if", "unless", "while", "until":
				if !token.breaks && i > 0 && (before.kind != signChain && before.kind != labelChain && (before.kind != wordChain || !rubyNoValue[before.text] || i > 1 && tokens[i-2].sign(".")) ||
					before.sign(")") || before.sign("]") || before.sign("}")) {
					continue // It belongs to the statement before it.
				}
			case "do":
				if len(open) != 0 && open[len(open)-1].loop {
					open[len(open)-1].loop = false
					continue
				}
			case "def":
				if rubyShortMethod(tokens, i) {
					continue
				}
			}
			push(i, token.text, token.text == "while" || token.text == "until" || token.text == "for")
			continue
		}
		if token.kind != signChain && !(token.kind == wordChain && token.text == "end" && !member) {
			continue
		}
		switch token.text {
		case "(", "[", "{":
			push(i, token.text, false)
		case ")", "]", "}", "end":
			kind := closing[token.text]
			if count[kind] == 0 {
				continue
			}
			for {
				last := open[len(open)-1]
				open = open[:len(open)-1]
				is := kindOf(last.text)
				if count[is]--; is == kind {
					tokens[last.at].pair = i
					if at := last.at - 1; kind == "(" && i+1 < len(tokens) && tokens[i+1].sign("=") && !tokens[i+1].breaks {
						open = rubyShort(tokens, open, at, count) // def name(a) = value
					}
					break
				}
				tokens[last.at].pair = i // Its own end is missing.
			}
		}
	}
	for _, one := range open {
		tokens[one.at].pair = len(tokens)
	}
}

// rubyShortMethod says if a method is written as def name = value.
func rubyShortMethod(tokens []chainToken, at int) bool {
	at += 2
	if at < len(tokens) && tokens[at].sign(".") { // def self.name
		at += 2
	}
	return at < len(tokens) && tokens[at].sign("=") && !tokens[at].breaks
}

// rubyShort takes out the def whose arguments ended just before a =.
func rubyShort(tokens []chainToken, open []rubyOpening, name int, count map[string]int) []rubyOpening {
	if len(open) == 0 {
		return open
	}
	last := open[len(open)-1]
	if last.text == "def" && (last.at == name-1 || last.at == name-3 && tokens[name-1].sign(".")) {
		count["end"]--
		return slices.Delete(open, len(open)-1, len(open))
	}
	return open
}
