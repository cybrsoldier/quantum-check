// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"strconv"
	"strings"
)

// A token is a word, a string, the end of a line or one sign. A sign is its
// own kind, and zero is the end of the source.
const (
	wordToken   = 'w'
	stringToken = 's'
	lineToken   = 'n'
)

type sourceToken struct {
	kind       byte
	start, end int
}

// sourceCursor reads the tokens of a masked source, which has no comments.
// It is a value: a copy looks ahead without moving the original.
type sourceCursor struct {
	text     []byte
	code     []bool
	language string
	optional bool // The language has a?.b and it is read as a.b.
	pos      int
	depth    int
	limited  bool
	left     int // With a limit, what may still be read.
	work     *parseWork
	long     map[int]int // Where long strings, words and blanks end.
	ahead    sourceToken
	peeked   bool
}

// Longer runs are read once and remembered, however often a copy meets them.
const longRun = 256

func (c *sourceCursor) peek() sourceToken {
	if !c.peeked {
		c.ahead, c.peeked = c.read(), true
	}
	return c.ahead
}

func (c *sourceCursor) next() sourceToken {
	token := c.peek()
	c.peeked = false
	return token
}

// accept moves on only when the next token is of this kind.
func (c *sourceCursor) accept(kind byte) bool {
	if c.peek().kind != kind {
		return false
	}
	c.next()
	return true
}

func (c *sourceCursor) acceptWord(word string) bool {
	if token := c.peek(); token.kind != wordToken || string(c.text[token.start:token.end]) != word {
		return false
	}
	c.next()
	return true
}

func (c *sourceCursor) word(token sourceToken) string {
	return string(c.text[token.start:token.end])
}

// follows says if this sign comes right after the token, as in => or ==.
func (c *sourceCursor) follows(token sourceToken, sign byte) bool {
	return token.end < len(c.text) && c.text[token.end] == sign
}

// assigns says if the token is a single = that gives a value.
func (c *sourceCursor) assigns(token sourceToken) bool {
	return token.kind == '=' && !c.follows(token, '=') && !c.follows(token, '>') &&
		(token.start == 0 || strings.IndexByte("=!<>+-*/%&|^@:~?", c.text[token.start-1]) < 0)
}

// literal is the content of an ordinary string. A template, a string over
// several lines and one with escapes give false.
func (c *sourceCursor) literal(token sourceToken) (string, bool) {
	if token.kind != stringToken || token.end-token.start < 2 || c.text[token.start] == '`' ||
		c.text[token.end-1] != c.text[token.start] {
		return "", false
	}
	content := c.text[token.start+1 : token.end-1]
	if bytes.ContainsAny(content, "\\\"'\r\n") {
		return "", false
	}
	return string(content), true
}

func (c *sourceCursor) blank(position int, lines bool) bool {
	switch ch := c.text[position]; ch {
	case '\'', '"', '`':
		return false
	case ' ', '\t', '\f', '\v':
		return true
	case '\r', '\n':
		return lines || !c.code[position]
	default:
		return !c.code[position]
	}
}

// run moves to the end of what starts here and is of one kind.
func (c *sourceCursor) run(same func(int) bool) {
	start := c.pos
	if end := c.long[start]; end != 0 {
		c.pos = end
		return
	}
	for c.pos < len(c.text) && same(c.pos) && c.work.more() {
		c.pos++
	}
	if c.pos-start > longRun {
		c.long[start] = c.pos
	}
}

func (c *sourceCursor) read() sourceToken {
	for c.pos < len(c.text) && c.work.more() && !(c.limited && c.left <= 0) {
		start, ch := c.pos, c.text[c.pos]
		// Only Python ends a statement with the line, and not in brackets.
		lines := c.language != "python" || c.depth > 0
		switch {
		case c.blank(start, lines):
			if lines {
				c.run(func(i int) bool { return c.blank(i, true) })
			} else {
				c.pos++
			}
			continue
		case !c.code[start]:
			if end := c.long[start]; end != 0 {
				c.pos = end
			} else {
				c.pos = stringEnd(c.work, c.text, start, c.language)
				if c.pos-start > longRun {
					c.long[start] = c.pos
				}
			}
			c.left -= min(c.pos-start, longRun)
			return sourceToken{stringToken, start, c.pos}
		case sourceWord(ch):
			c.run(func(i int) bool { return c.code[i] && sourceWord(c.text[i]) })
			c.left -= min(c.pos-start, longRun)
			return sourceToken{wordToken, start, c.pos}
		}
		c.pos++
		c.left--
		switch ch {
		case '\r', '\n':
			return sourceToken{lineToken, start, c.pos}
		case ':':
			// A path in Rust: rsa::RsaPrivateKey reads as rsa.RsaPrivateKey.
			if (c.language == "rust" || c.language == "c" || c.language == "php") && c.pos < len(c.text) && c.text[c.pos] == ':' && c.code[c.pos] {
				c.pos++
				c.left--
				return sourceToken{'.', start, c.pos}
			}
		case '.':
			if c.language == "php" {
				ch = '~' // It joins two strings.
			}
		case '\\':
			if c.language == "php" {
				return sourceToken{'.', start, c.pos} // phpseclib3\Crypt\RSA reads as phpseclib3.Crypt.RSA.
			}
			for c.pos < len(c.text) && (c.text[c.pos] == '\r' || c.text[c.pos] == '\n') && c.work.more() {
				c.pos++
			}
			continue
		case '(', '[', '{':
			c.depth++
		case ')', ']', '}':
			c.depth = max(0, c.depth-1)
		}
		return sourceToken{ch, start, c.pos}
	}
	return sourceToken{start: c.pos, end: c.pos}
}

// dotted reads the rest of a name such as a.rsa.generate, whose first word
// was read. It gives the whole name, its last word, and where the word before
// the last one starts.
func (c *sourceCursor) dotted(first sourceToken) (string, string, int) {
	last, owner := c.word(first), first.start
	if kind := c.peek().kind; kind != '.' && kind != '?' {
		return last, last, owner
	}
	var name strings.Builder
	name.WriteString(last)
	end := first.start
	for {
		look := *c
		if look.accept('?') && !c.optional || !look.pathSeparator() || look.peek().kind != wordToken {
			return name.String(), last, owner
		}
		token := look.next()
		last, owner, end = look.word(token), end, token.start
		*c = look
		name.WriteByte('.')
		name.WriteString(last)
	}
}

// pathSeparator moves past the sign between the parts of a name. In Rust that
// is ::, and a single dot calls a method on a value. In PHP it is :: or a
// backslash right after a word.
func (c *sourceCursor) pathSeparator() bool {
	token := c.peek()
	if token.kind != '.' || c.language == "rust" && token.end-token.start != 2 {
		return false
	}
	if c.language == "php" && c.text[token.start] == '\\' && (token.start == 0 || !c.code[token.start-1] || !sourceWord(c.text[token.start-1])) {
		return false // return \md5($x) starts a new name.
	}
	c.next()
	return true
}

// A value passed to a call, when it is plain enough to read.
type sourceArgument struct {
	name   string // Its keyword in Python.
	label  string // Its name in C# and Kotlin, where the rules go by the place.
	text   string // A word, a number, or the last word of a name.
	dotted bool   // The word came after another name.
	quoted bool   // The text was an ordinary string.
	plain  bool   // Nothing else belongs to the value.
	typed  bool   // It has a type, so this is a declaration and not a call.
	inner  string // In C and PHP, the one name in its brackets, as in f(NAME).
	start  int    // In C and PHP, where it starts.
	keyed  bool   // In C, one of its flags makes a hash a MAC.

	variable bool // In C, it is a variable or a member of one, and no call.
}

// This much of the arguments is read, not counting comments and blanks, so
// calls inside calls cannot add up.
const argumentBytes = 1024

func (s *boundSource) lookahead(position int) sourceCursor {
	c := s.sourceCursor
	c.pos, c.depth, c.peeked = position, 1, false
	c.limited, c.left = true, argumentBytes
	return c
}

// callArguments reads what follows the opening bracket of a call, or only the
// first of it.
func (s *boundSource) callArguments(position int, all bool) []sourceArgument {
	c := s.lookahead(position)
	defer func() { s.read += uint(argumentBytes - c.left) }()
	var list []sourceArgument
	for c.peek().kind != 0 && c.peek().kind != ')' {
		var value sourceArgument
		if c.language == "rust" {
			for c.accept('&') {
			}
			c.acceptWord("mut") // &mut OsRng
		}
		token := c.next()
		if token.kind == wordToken && c.language == "python" {
			if look := c; look.accept('=') && look.peek().kind != '=' {
				value.name = c.word(token)
				c = look
				token = c.next()
			}
		}
		if look := c; token.kind == wordToken && (c.language == "csharp" || c.language == "java") && look.accept(':') && look.peek().kind != ':' {
			value.label = c.word(token) // RSA.Create(keySizeInBits: 4096), and Digest(name = "SHA-1") in Kotlin, which arrives here with the same sign.
			c = look
			token = c.next()
		}
		switch token.kind {
		case wordToken:
			var name string
			name, value.text, _ = c.dotted(token)
			value.dotted = name != value.text
		case stringToken:
			value.text, value.quoted = c.literal(token)
		}
		// SECP256R1() is the same curve as SECP256R1.
		if look := c; token.kind == wordToken && look.accept('(') && look.accept(')') {
			c = look
		}
		// A type in TypeScript changes nothing: 'rsa' as const.
		cast := c.language == "typescript" && value.quoted && c.acceptWord("as")
		ending := c.peek().kind
		value.plain = value.text != "" && (cast || ending == ',' || ending == ')')
		nested, choice := 0, false
		if strings.IndexByte("([{", token.kind) >= 0 {
			nested = 1
		}
		for c.peek().kind != 0 {
			kind := c.peek().kind
			if nested == 0 && strings.IndexByte(",)]}", kind) >= 0 {
				break
			}
			switch {
			case strings.IndexByte("([{", kind) >= 0:
				nested++
			case strings.IndexByte(")]}", kind) >= 0:
				nested--
			case kind == '?' && nested == 0:
				choice = choice || !c.follows(c.peek(), ':')
			case kind == ':' && nested == 0:
				value.typed = value.typed || !choice && c.language == "typescript"
			}
			c.next()
		}
		list = append(list, value)
		if !all || !c.accept(',') {
			break
		}
	}
	return list
}

type openBracket struct {
	end  int
	call bool // It opens the arguments of a call to judge.
}

// bracket keeps where each bracket in the arguments of a call ends, so values
// never reads the same calls inside calls again.
func (s *boundSource) bracket(token sourceToken) {
	switch token.kind {
	case '(', '[', '{':
		last := len(s.calls) - 1
		s.open = append(s.open, openBracket{token.end, last >= 0 && s.calls[last].arguments == token.end})
	case ')', ']', '}':
		last := len(s.open) - 1
		if last > 0 && s.open[last-1].call {
			s.closes[s.open[last].end] = token.end
		}
		s.open = s.open[:max(0, last)]
	}
}

// cast goes past the rest of a cast in C, as in (size_t)2048. It says if there
// was one right before a name, a number or a text.
func (c *sourceCursor) cast() bool {
	for words := 0; words < 8; words++ {
		switch token := c.next(); {
		case token.kind == wordToken:
		case token.kind == '*' && words != 0:
		case token.kind == ')' && words != 0:
			next := c.peek().kind
			if next == '(' { // (void *)(size_t)2048
				c.next()
				return c.cast()
			}
			return next == wordToken || next == stringToken
		default:
			return false
		}
	}
	return false
}

// values reads the arguments of a call in C or PHP up to the one at last. Of
// that one only the start is read, so calls inside calls stay cheap.
func (s *boundSource) values(position, last int) []sourceArgument {
	c := s.lookahead(position)
	defer func() { s.read += uint(argumentBytes - c.left) }()
	var list []sourceArgument
	for c.peek().kind != 0 && c.peek().kind != ')' {
		token := c.next()
		value := sourceArgument{start: token.start}
		if look := c; c.language == "php" && token.kind == wordToken && look.accept(':') {
			value.name = c.word(token) // padding: OPENSSL_PKCS1_OAEP_PADDING
			c = look
			token = c.next()
			value.start = token.start
		}
		if c.language == "php" && token.kind == '.' && c.peek().kind == wordToken {
			token = c.next() // \OPENSSL_ALGO_SHA1
		}
		if c.language == "c" && token.kind == '(' {
			if look := c; look.cast() {
				c = look
				token = c.next()
				value.start = token.start
			}
		}
		if next := c.peek(); c.language == "c" && token.kind == wordToken && next.kind == stringToken && next.start == token.end {
			token = c.next() // L"RSA"
		}
		switch token.kind {
		case wordToken:
			var name string
			name, value.text, _ = c.dotted(token)
			value.dotted = name != value.text
			if look := c; look.accept('(') {
				if look.accept(')') {
					c = look // EVP_sha1()
				} else if word := look.next(); word.kind == wordToken {
					_, inner, _ := look.dotted(word)
					if look.accept(')') && (look.peek().kind == ',' || look.peek().kind == ')') {
						value.inner = inner
					}
				}
			}
		case stringToken:
			value.text, value.quoted = c.literal(token)
		}
		ending := c.peek().kind
		value.plain = value.text != "" && (ending == ',' || ending == ')')
		if len(list) == last {
			return append(list, value)
		}
		for {
			value.keyed = value.keyed || token.kind == wordToken && c.language == "c" && c.word(token) == "BCRYPT_ALG_HANDLE_HMAC_FLAG"
			if strings.IndexByte("([{", token.kind) >= 0 {
				end, closed := s.closes[token.end]
				if !closed {
					end = len(c.text)
				}
				c.pos, c.peeked = end, false
			}
			if kind := c.peek().kind; kind == 0 || kind == ',' || kind == ')' {
				break
			}
			token = c.next()
		}
		list = append(list, value)
		if !c.accept(',') {
			break
		}
	}
	return list
}

// argument finds a value by its keyword or its place.
func argument(list []sourceArgument, name string, place int) (string, bool) {
	for i, value := range list {
		if value.name == name && name != "" || value.name == "" && i == place {
			return value.text, value.plain
		}
	}
	return "", false
}

// labelled finds a value in C# or Kotlin by its name or its place.
func labelled(list []sourceArgument, label string, place int) (sourceArgument, bool) {
	for i, value := range list {
		if value.label == label && label != "" || value.label == "" && i == place {
			return value, true
		}
	}
	return sourceArgument{}, false
}

func keySize(text string) int {
	size, err := strconv.Atoi(strings.ReplaceAll(text, "_", ""))
	if err != nil || size < 1 || size > 1<<20 {
		return 0
	}
	return size
}
