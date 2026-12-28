// SPDX-License-Identifier: Apache-2.0

package code

import "strings"

// swiftLexer splits a Swift file into tokens. The code in a text such as
// "a \(name)" is split as well.
type swiftLexer struct {
	work     *parseWork
	text     string
	at, end  int
	tokens   []chainToken
	comments [][2]int
	spaced   bool
	breaks   bool
	level    int             // How many texts are around this code.
	open     map[string]bool // Kinds of texts that have no end from here on.
	noEnd    map[int]bool    // Where a text starts that has no end.
	lost     int             // How much was read for such texts. No real file has many.
	single   map[string]int  // Up to where nothing ends a text on one line, by its # signs.
	line     int             // Where the line ends that was measured last.
}

// Signs of more than one letter. Longer ones come first. >> is two signs, since
// it can also close two lists of types.
var swiftSigns = strings.Fields("&<<= &>>= ... ..< === !== &+= &-= &*= <<= >>= -> == != <= && || ?? += -= *= /= %= |= &= ^= << &+ &- &*")

// swiftTokens gives the tokens of a file, and where its comments are.
func swiftTokens(work *parseWork, text string) ([]chainToken, [][2]int) {
	l := &swiftLexer{work: work, text: text, end: len(text), open: map[string]bool{}, noEnd: map[int]bool{}, single: map[string]int{}}
	if strings.HasPrefix(text, "\xef\xbb\xbf") {
		l.at = 3
	}
	if strings.HasPrefix(text[l.at:], "#!") {
		l.at += lineLength(text[l.at:])
		l.comments = append(l.comments, [2]int{0, l.at})
	}
	l.read(false)
	swiftPairs(l.tokens)
	return l.tokens, l.comments
}

func (l *swiftLexer) sees(text string) bool { return strings.HasPrefix(l.text[l.at:l.end], text) }

// letter is a later letter, or zero after the end.
func (l *swiftLexer) letter(after int) byte {
	if at := l.at + after; at < l.end {
		return l.text[at]
	}
	return 0
}

// add keeps a token. A new line ends a statement unless the line before it
// needs more, or the next one goes on with a sign such as a dot.
func (l *swiftLexer) add(kind chainKind, text string, start int) *chainToken {
	breaks := l.breaks
	if len(l.tokens) == 0 {
		breaks = true
	} else if last := l.tokens[len(l.tokens)-1]; last.kind == signChain {
		switch last.text {
		case ")", "]", "}", ";", "?", "!", ">":
			// a ? b and a > b have room before the sign, and an optional has none.
			breaks = breaks && !(last.spaced && (last.text == "?" || last.text == ">"))
		default:
			breaks = false
		}
	}
	if kind == signChain {
		switch text {
		case ".", "?", ":", ",", ")", "]", "&&", "||", "??", "==", "!=", "=", "|", "+", "->", "*", "/", "<", ">", "<=", "...", "..<", "+=":
			breaks = false
		}
	}
	l.tokens = append(l.tokens, chainToken{kind: kind, text: text, start: start, spaced: l.spaced || l.breaks, breaks: breaks, first: l.breaks})
	l.spaced, l.breaks = false, false
	return &l.tokens[len(l.tokens)-1]
}

// read reads code, up to the ) that ends the code in a text if there is one.
func (l *swiftLexer) read(inText bool) bool {
	depth := 0
	for l.at < l.end && l.work.more() {
		start, c := l.at, l.text[l.at]
		switch {
		case c == '\n' || c == '\r':
			l.at++
			l.breaks = true
		case c <= ' ':
			l.at++
			l.spaced = true
		case l.sees("//"):
			l.at += lineLength(l.text[l.at:l.end])
			l.comments = append(l.comments, [2]int{start, l.at})
			l.spaced = true
		case l.sees("/*"):
			l.longComment()
		case c == '"' || c == '#' && l.raw():
			l.quoted()
		case rubyLetter(c) || c == '$' || c == '#' && rubyLetter(l.letter(1)):
			for l.at++; l.at < l.end && rubyWord(l.text[l.at]) && l.work.more(); {
				l.at++
			}
			l.add(wordChain, l.text[start:l.at], start)
		case c == '`' && l.letter(1) > ' ' && l.letter(1) != '`': // A name such as `default`, or `==`.
			at := l.at + 1
			for at < l.end && at-start <= longestName && l.text[at] != '`' && l.text[at] != '\n' {
				at++
			}
			if at < l.end && l.text[at] == '`' {
				l.at = at + 1
				l.add(wordChain, l.text[start+1:at], start)
				continue
			}
			l.sign()
		case c >= '0' && c <= '9':
			for l.at++; l.at < l.end && l.work.more(); l.at++ {
				if c = l.text[l.at]; !(rubyWord(c) && c < 0x80) && !(c == '.' && l.letter(1) >= '0' && l.letter(1) <= '9' && !strings.HasPrefix(l.text[start:], "0x")) {
					break
				}
			}
			l.add(numberChain, l.text[start:l.at], start)
		case c == ':' && l.letter(1) == ':': // CryptoKit::P256, which is as CryptoKit.P256.
			l.at += 2
			l.add(signChain, ".", start)
		case c == '/' && l.pattern():
		default:
			switch {
			case c == '(':
				depth++
			case c == ')' && inText && depth == 0:
				l.at++
				return true
			case c == ')':
				depth--
			}
			l.sign()
		}
	}
	return !inText
}

// pattern reads /a(b)/, which can only be where a value starts.
func (l *swiftLexer) pattern() bool {
	if len(l.tokens) == 0 || l.letter(1) <= ' ' {
		return false
	}
	switch last := l.tokens[len(l.tokens)-1]; {
	case last.kind == wordChain && last.text == "return":
	case last.kind != signChain || !strings.Contains("( [ { , = : ? & | ! ;", last.text):
		return false
	}
	start := l.at
	for at, class := l.at+1, false; at < l.end && at-start < 4096; at++ {
		switch c := l.text[at]; {
		case c == '\n' || c == '\r':
			return false
		case c == '\\':
			at++
		case c == '[':
			class = true
		case c == ']':
			class = false
		case c == '/' && !class:
			if l.text[at-1] == ' ' {
				return false
			}
			l.at = at + 1
			l.add(textChain, l.text[start+1:at], start)
			return true
		}
	}
	return false
}

func (l *swiftLexer) sign() {
	start := l.at
	for _, sign := range swiftSigns {
		if l.sees(sign) {
			l.at += len(sign)
			l.add(signChain, sign, start)
			return
		}
	}
	l.at++
	l.add(signChain, l.text[start:l.at], start)
}

// longComment reads /* */, which can have others in it.
func (l *swiftLexer) longComment() {
	start, depth := l.at, 1
	l.at += 2
	for l.at < l.end && depth != 0 && l.work.more() {
		switch {
		case l.sees("*/"):
			depth--
			l.at++
		case l.sees("/*"):
			depth++
			l.at++
		case l.text[l.at] == '\n':
			l.breaks = true
		}
		l.at++
	}
	l.at = min(l.at, l.end)
	l.comments = append(l.comments, [2]int{start, l.at})
	l.spaced = true
}

// raw says if a text such as #"a\b"# starts here, or a pattern such as #/a/#.
func (l *swiftLexer) raw() bool {
	at := l.at
	for at < l.end && at-l.at < 16 && l.text[at] == '#' {
		at++
	}
	return at < l.end && (l.text[at] == '"' || l.text[at] == '/')
}

// quoted reads a text. One that starts with """ can have several lines.
func (l *swiftLexer) quoted() {
	start := l.at
	for l.text[l.at] == '#' {
		l.at++
	}
	signs, quote := l.text[start:l.at], l.text[l.at:l.at+1]
	long := strings.HasPrefix(l.text[l.at:l.end], `"""`) && !l.short(signs)
	if long {
		quote = `"""`
	}
	spaced, breaks, kept, comments := l.spaced, l.breaks, len(l.tokens), len(l.comments)
	l.at += len(quote)
	if end := quote + signs; !l.open[end] && !l.noEnd[start] && l.lost <= 8*len(l.text) {
		if text, plain, inside, closed := l.textUntil(end, `\`+signs, long || quote == "/"); closed {
			l.tokens, l.spaced, l.breaks = l.tokens[:kept], spaced, breaks
			token := l.add(textChain, text, start)
			token.plain, token.inside = plain && quote != "/", inside
			return
		}
		l.tokens, l.comments = l.tokens[:kept], l.comments[:comments]
		l.lost += l.at - start
		if l.noEnd[start] = true; long {
			l.open[end] = true // Nothing after this place ends it either.
		}
	}
	// Without its end, the first sign is a sign like any other.
	l.spaced, l.breaks = spaced, breaks
	l.at = start + 1
	l.add(signChain, l.text[start:l.at], start)
}

// short says if a text such as #"""# ends on its line, so that it has quotes in
// it and is no long one.
func (l *swiftLexer) short(signs string) bool {
	if signs == "" || l.at < l.single[signs] {
		return false
	}
	if l.at >= l.line {
		l.line = l.at + lineLength(l.text[l.at:l.end])
	}
	if strings.Contains(l.text[l.at+1:l.line], `"`+signs) {
		return true
	}
	l.single[signs] = l.line
	return false
}

// textUntil reads up to the end of a text. One that is not long ends on its line.
func (l *swiftLexer) textUntil(end, escape string, long bool) (text string, plain bool, inside []chainToken, closed bool) {
	start := l.at
	plain = true
	for l.at < l.end && l.work.more() {
		switch {
		case l.sees(end):
			text = l.text[start:l.at]
			l.at += len(end)
			return text, plain, inside, true
		case l.sees(escape):
			plain = false
			l.at += len(escape)
			if l.letter(0) != '(' || l.level >= textLevels {
				l.at++
				continue
			}
			l.at++
			part, ok := l.codeInText()
			if !ok {
				return "", false, nil, false
			}
			inside = append(inside, part...)
		case !long && (l.text[l.at] == '\n' || l.text[l.at] == '\r'):
			return "", false, nil, false
		default:
			l.at++
		}
	}
	l.at = min(l.at, l.end)
	return "", false, nil, false
}

// codeInText reads the code in \( ). It can only be on one line or in a long
// text, so that a missing end does not take the rest of the file.
func (l *swiftLexer) codeInText() ([]chainToken, bool) {
	tokens := l.tokens
	l.tokens = nil
	l.level++
	closed := l.read(true)
	l.level--
	inside := l.tokens
	l.tokens = tokens
	swiftPairs(inside)
	return append(inside, chainToken{kind: signChain, text: ";", start: l.at}), closed
}

// swiftPairs finds the end of each bracket.
func swiftPairs(tokens []chainToken) {
	var open []int
	count := map[string]int{}
	for i := range tokens {
		token := &tokens[i]
		if token.kind != signChain {
			continue
		}
		switch token.text {
		case "(", "[", "{":
			open = append(open, i)
			count[token.text]++
		case ")", "]", "}":
			opens := map[string]string{")": "(", "]": "[", "}": "{"}[token.text]
			if count[opens] == 0 {
				continue
			}
			for {
				last := open[len(open)-1]
				open = open[:len(open)-1]
				tokens[last].pair = i // Its own end can be missing.
				count[tokens[last].text]--
				if tokens[last].text == opens {
					break
				}
			}
		}
	}
	for _, at := range open {
		tokens[at].pair = len(tokens)
	}
}
