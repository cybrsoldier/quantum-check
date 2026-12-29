// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"context"
	"regexp"
	"strings"
	"unicode/utf8"
)

// Ordinary source strings cannot mask later physical lines. Keep their bytes
// available as rule arguments while marking their interiors as non-call sites.
func sourceMask(ctx context.Context, content []byte, language string) ([]byte, []bool) {
	if language == "javascript" {
		language = "typescript" // Both are read the same way here, so one mask serves both.
	}
	keep, _ := ctx.Value(lastMaskKey{}).(*lastMask)
	if keep == nil || len(content) == 0 {
		return sourceMaskComments(ctx, content, language, func(int, int) {})
	}
	if keep.content != &content[0] || keep.size != len(content) || keep.language != language || keep.starts == nil {
		masked, starts := sourceMaskComments(ctx, content, language, func(int, int) {})
		*keep = lastMask{&content[0], len(content), language, masked, starts}
	}
	return keep.masked, keep.starts
}

// lastMask keeps the mask of the file that is read now, so that two readers of
// one file need it only once. Nobody changes it.
type lastMask struct {
	content  *byte
	size     int
	language string
	masked   []byte
	starts   []bool
}

type lastMaskKey struct{}

// sourceMaskComments is sourceMask that also tells where each comment starts
// and ends.
func sourceMaskComments(ctx context.Context, content []byte, language string, comment func(start, end int)) ([]byte, []bool) {
	if ctx.Err() != nil {
		return nil, nil
	}
	work := parseWork{ctx: ctx}
	measured := sourceWork(ctx)
	if measured != nil {
		// Each byte is copied to the mask and has a zeroed call-site flag.
		measured.buffers += 2 * uint(len(content))
		defer func() { measured.lexer += work.steps }()
	}
	masked := bytes.Clone(content)
	starts := make([]bool, len(content))
	script := language == "typescript" || language == "javascript"
	closes := map[string]bool{}
	if script {
		for tail := content; len(tail) != 0 && work.more(); {
			match := jsxClose.FindSubmatchIndex(tail)
			measured.search(len(tail), match)
			if match == nil {
				break
			}
			name := ""
			if match[2] >= 0 {
				name = string(tail[match[2]:match[3]])
			}
			closes[name] = true
			tail = tail[match[1]:]
		}
	}
	var jsxWork int
	expression := true
	for i := 0; i < len(content) && work.more(); {
		start := i
		ch := content[i]
		tail := content[i:]
		heredoc := 0
		if language == "php" && ch == '<' {
			heredoc = phpHeredocEnd(&work, content, i)
		}
		switch {
		case language == "c" && ch == '#' && lineStart(masked, i):
			kept, end := cDirective(&work, content, i, comment)
			for ; i < kept && work.more(); i++ {
				starts[i] = true
			}
			start, i = kept, max(end, start+1)
		case language == "php" && (i == 0 || bytes.HasPrefix(tail, []byte("?>"))):
			i = phpOpens(&work, content, i)
		case language == "php" && ch == '#' && !bytes.HasPrefix(tail, []byte("#[")),
			language == "php" && bytes.HasPrefix(tail, []byte("//")):
			i = phpLineEnd(&work, content, i)
			comment(start, i)
		case language == "c" && bytes.HasPrefix(tail, []byte("//")):
			i = cLineEnd(&work, content, i)
			comment(start, i)
		case language != "python" && bytes.HasPrefix(tail, []byte("/*")):
			i = blockCommentEnd(&work, content, i+2, language == "rust")
			comment(start, i)
		case language == "python" && ch == '#' || language != "python" && bytes.HasPrefix(tail, []byte("//")),
			language == "csharp" && ch == '#' && lineStart(content, i): // #if, #region and #pragma

			i = sourceLineEnd(&work, content, i)
			if language != "csharp" || ch != '#' {
				comment(start, i)
			}
		case script && ch == '/' && expression:
			if measured != nil {
				measured.regexpLiterals++
			}
			i = regexpEnd(&work, content, i)
			expression = false
		case script && ch == '<' && expression && jsxWork < 2*len(content):
			if end, ok := jsxEnd(&work, content, i, closes, &jsxWork); ok {
				if measured != nil {
					measured.jsxElements++
				}
				i = end
				expression = false
			} else {
				starts[i] = true
				i++
				continue
			}
		case heredoc != 0:
			// It reads as an empty string, so the code after it stays in place.
			start, i = i+2, heredoc
			masked[start-2], masked[start-1] = '"', '"'
		case language == "c" && ch == '`':
			starts[i] = true
			i++
			continue
		case language == "rust" && (ch == '`' || ch == '\'' && !rustCharacter(content, i)):
			starts[i] = true // A lifetime or a label, as in 'a.
			i++
			continue
		case ch == '\'' || ch == '"' || ch == '`':
			if measured != nil && language == "java" && ch == '"' {
				measured.javaStrings++
			}
			width := literalWidth(&work, content, i, language)
			if measured != nil && language == "java" && width == 3 {
				measured.javaTextBlocks++
			}
			i = stringEnd(&work, content, i, language)
			expression = false
			continue
		case sourceWord(ch) || script && privateName(content, i):
			if ch == '#' {
				masked[i], starts[i] = '_', true // this.#key is a field like any other.
				i++
			}
			for i < len(content) && work.more() {
				if language == "c" && cSeparator(content, start, i) {
					masked[i] = '_' // 2'048 is one number.
				} else if !sourceWord(content[i]) {
					break
				}
				starts[i] = true
				i++
			}
			if i == start {
				return nil, nil
			}
			expression = valueAfterWord(content[start:i])
			continue
		default:
			starts[i] = true
			if !strings.ContainsRune(" \t\r\n", rune(ch)) {
				expression = valueAfterSign(content, i, expression)
			}
			i++
			continue
		}
		for j := start; j < i && work.more(); j++ {
			if masked[j] != '\r' && masked[j] != '\n' {
				masked[j] = ' '
			}
		}
		if language == "php" && ch == '?' && start < len(masked) {
			masked[start], starts[start] = ';', true // The end of the code also ends its statement.
		}
	}
	if ctx.Err() != nil {
		return nil, nil
	}
	return masked, starts
}

// valueAfterWord says if a value comes after this word of a script, where a / can
// start a regular expression.
func valueAfterWord(word []byte) bool {
	switch string(word) {
	case "return", "throw", "case", "yield", "await", "void", "typeof", "delete", "in", "of", "instanceof":
		return true
	}
	return false
}

// valueAfterSign says the same for a sign. before is what was true ahead of it:
// after a value, size! / 2 and done++ / 2 are divisions.
func valueAfterSign(s []byte, at int, before bool) bool {
	switch c := s[at]; {
	case c == '!' && !before && at > 0 && strings.IndexByte(" \t\r\n", s[at-1]) < 0:
		return false
	case (c == '+' || c == '-') && at > 0 && s[at-1] == c:
		return false
	default:
		return strings.IndexByte("=([{,:;!~?&|+-*%^<>/", c) >= 0
	}
}

// privateName says if the # at this place starts a name such as this.#key.
func privateName(content []byte, at int) bool {
	return content[at] == '#' && at+1 < len(content) && sourceWord(content[at+1]) && (content[at+1] < '0' || content[at+1] > '9') && (at == 0 || !sourceWord(content[at-1]))
}

func sourceWord(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '$' || c >= 0x80
}

// Poll by work rather than input position, since escaping can skip bytes.
type parseWork struct {
	ctx     context.Context
	steps   uint
	stopped bool
	p256    bool // List server settings that name P-256 too.

	// A text in ` that starts before this place had no clear end. Its ${ } and
	// those of later texts count for nothing. Zero is no such text.
	plain int
	// From where to where on a line a ', a " and a / stand that nothing ends, so
	// that a long line is not looked through again for each of them.
	open [3][2]int
}

func (w *parseWork) more() bool {
	if w.stopped {
		return false
	}
	w.steps++
	if w.steps%1024 == 0 {
		w.stopped = w.ctx.Err() != nil
	}
	return !w.stopped
}

// literalWidth is the number of quotes around a string.
func literalWidth(work *parseWork, content []byte, start int, language string) int {
	ch, tail := content[start], content[start:]
	if ch != '`' && len(tail) >= 3 && tail[1] == ch && tail[2] == ch &&
		(language == "python" || language == "java" && ch == '"' && javaTextBlock(work, tail[3:])) {
		return 3
	}
	return 1
}

// stringEnd is where the string that starts here ends.
func stringEnd(work *parseWork, s []byte, start int, language string) int {
	switch {
	case language == "csharp" && s[start] == '"':
		if dollars, _ := csharpPrefix(s, start); dollars != 0 {
			return csharpTextEnd(work, s, start)
		}
		return csharpStringEnd(work, s, start)
	case language == "rust":
		return rustStringEnd(work, s, start)
	case language == "c":
		return cStringEnd(work, s, start)
	case language == "php":
		return literalEnd(work, s, start, 1, true)
	case s[start] == '`' && (language == "typescript" || language == "javascript"):
		return templateEnd(work, s, start)
	case s[start] == '`' && language == "go": // A \ in it is a sign like others.
		if end := bytes.IndexByte(s[start+1:], '`'); end >= 0 {
			return start + end + 2
		}
		return len(s)
	}
	width := literalWidth(work, s, start, language)
	return literalEnd(work, s, start, width, s[start] == '`' || width == 3)
}

// textLevels is how deep texts with code in them are followed in each other.
const textLevels = 8

// templateEnd is where a text in ` ends. It can hold code in ${ }, and that
// code can hold such a text again: `${md5(`${name}:${realm}`)}:${nonce}`.
func templateEnd(work *parseWork, s []byte, start int) int {
	if work.plain == 0 || start+1 < work.plain {
		if end, closed := templateCloses(work, s, start, 0); closed {
			return end
		}
		work.plain = start + 1 // So a file is not looked through again from each later text.
	}
	return literalEnd(work, s, start, 1, true)
}

func templateCloses(work *parseWork, s []byte, start, level int) (int, bool) {
	for i := start + 1; i < len(s) && work.more(); i++ {
		switch {
		case s[i] == '\\':
			i++
		case s[i] == '`':
			return i + 1, true
		case s[i] == '$' && i+1 < len(s) && s[i+1] == '{':
			end, closed := placeCloses(work, s, i+2, level)
			if !closed {
				return 0, false
			}
			i = end
		}
	}
	return 0, false
}

// placeCloses finds the bracket that ends a ${ in such a text.
func placeCloses(work *parseWork, s []byte, from, level int) (int, bool) {
	if level == textLevels {
		return 0, false
	}
	depth, expression := 1, true
	for i := from; i < len(s) && work.more(); i++ {
		c := s[i]
		switch {
		case c == '\'' || c == '"':
			if end, closed := endsOnLine(work, s, i); closed { // Else it is text of JSX, as in <b>don't</b>.
				i = end - 1
			}
			expression = false
		case c == '`':
			end, closed := templateCloses(work, s, i, level+1)
			if !closed {
				return 0, false
			}
			i, expression = end-1, false
		case bytes.HasPrefix(s[i:], []byte("/*")):
			i = blockCommentEnd(work, s, i+2, false) - 1
		case bytes.HasPrefix(s[i:], []byte("//")) && s[i-1] != ':': // An address in JSX is text too.
			i = sourceLineEnd(work, s, i) - 1
		case c == '/' && expression && s[i-1] != '<': // </b> is the end of an element.
			end, closed := endsOnLine(work, s, i)
			if closed {
				i = end - 1
			}
			expression = !closed // Else it is a division.
		case c == '}':
			if depth--; depth == 0 {
				return i, true
			}
			expression = false
		case sourceWord(c):
			start := i
			for i+1 < len(s) && sourceWord(s[i+1]) && work.more() {
				i++
			}
			expression = valueAfterWord(s[start : i+1])
		case c != ' ' && c != '\t' && c != '\r' && c != '\n':
			if c == '{' {
				depth++
			}
			expression = valueAfterSign(s, i, expression)
		}
	}
	return 0, false
}

// endsOnLine is where a string in ' or " or a regular expression ends that
// starts here. It gives false when nothing ends it on this line.
func endsOnLine(work *parseWork, s []byte, start int) (int, bool) {
	sign := s[start]
	open := &work.open[strings.IndexByte(`'"/`, sign)]
	if open[0] <= start && start < open[1] {
		return 0, false
	}
	list := false // In [ ] of a regular expression, where a / ends nothing.
	i := start + 1
	for ; i < len(s) && s[i] != '\r' && s[i] != '\n' && work.more(); i++ {
		switch c := s[i]; {
		case c == '\\' && i+1 < len(s) && s[i+1] != '\r' && s[i+1] != '\n':
			i++
		case sign == '/' && (c == '[' || c == ']'):
			list = c == '['
		case c == sign && !list:
			i++
			for sign == '/' && i < len(s) && s[i] >= 'a' && s[i] <= 'z' && work.more() {
				i++
			}
			return i, true
		}
	}
	*open = [2]int{start, i}
	return 0, false
}

// csharpStringEnd reads "text", @"C:\path" with "" for a quote, and
// """raw""" with as many quotes at its end as at its start. Each may start
// with $ as well.
func csharpStringEnd(work *parseWork, s []byte, start int) int {
	verbatim := false
	for i := start - 1; i >= 0 && start-i <= 3 && (s[i] == '@' || s[i] == '$'); i-- {
		verbatim = verbatim || s[i] == '@'
	}
	if verbatim {
		for i := start + 1; i < len(s) && work.more(); i++ {
			if s[i] != '"' {
				continue
			}
			if i+1 < len(s) && s[i+1] == '"' {
				i++
				continue
			}
			return i + 1
		}
		return len(s)
	}
	quotes := 0
	for start+quotes < len(s) && s[start+quotes] == '"' {
		quotes++
	}
	if quotes < 3 {
		return literalEnd(work, s, start, 1, false)
	}
	run := 0
	for i := start + quotes; i < len(s) && work.more(); i++ {
		if s[i] != '"' {
			run = 0
			continue
		}
		if run++; run == quotes {
			return i + 1
		}
	}
	return len(s)
}

// lineStart says if only blanks come before this place on its line.
func lineStart(s []byte, at int) bool {
	for i := at - 1; i >= 0; i-- {
		switch s[i] {
		case '\n', '\r':
			return true
		case ' ', '\t':
		default:
			return i == 2 && bytes.HasPrefix(s, []byte("\xef\xbb\xbf")) // The mark that some editors put first.
		}
	}
	return true
}

// blockCommentEnd finds the end of a comment. In Rust, /* /* */ */ is one
// comment.
func blockCommentEnd(work *parseWork, content []byte, start int, nested bool) int {
	depth := 1
	for i := start; i+1 < len(content) && work.more(); i++ {
		switch {
		case content[i] == '*' && content[i+1] == '/':
			if depth--; depth == 0 {
				return i + 2
			}
			i++
		case nested && content[i] == '/' && content[i+1] == '*':
			depth++
			i++
		}
	}
	return len(content)
}

// Rust allows up to this many # around a raw string, as in r#"text"#.
const rustRawHashes = 255

// rustCharacter says if a quote starts a character, as in 'a' or '\n', and not
// a lifetime such as 'a.
func rustCharacter(s []byte, start int) bool {
	if start+1 >= len(s) || s[start+1] == '\r' || s[start+1] == '\n' {
		return false
	}
	if s[start+1] == '\\' {
		return rustCharacterEnd(s, start) > start+1
	}
	_, size := utf8.DecodeRune(s[start+1:])
	return start+1+size < len(s) && s[start+1+size] == '\''
}

// rustCharacterEnd is where a character ends, such as 'a', '\n' or '\u{1F512}'.
func rustCharacterEnd(s []byte, start int) int {
	if start+1 < len(s) && s[start+1] == '\\' {
		for i := start + 3; i < len(s) && i <= start+12; i++ {
			if s[i] == '\'' {
				return i + 1
			}
		}
		return start + 1
	}
	_, size := utf8.DecodeRune(s[start+1:])
	return min(len(s), start+2+size)
}

// rustStringEnd reads "text", which may run over lines, and the raw strings
// r"C:\path" and r#"say "hi""#, which have no escapes. A b or c before them
// changes nothing here.
func rustStringEnd(work *parseWork, s []byte, start int) int {
	if s[start] == '\'' {
		return rustCharacterEnd(s, start)
	}
	if s[start] != '"' {
		return start + 1
	}
	hashes := 0
	for i := start - 1; i >= 0 && s[i] == '#' && hashes <= rustRawHashes; i-- {
		hashes++
	}
	r := start - 1 - hashes
	raw := hashes <= rustRawHashes && r >= 0 && s[r] == 'r' &&
		(r == 0 || !sourceWord(s[r-1]) || (s[r-1] == 'b' || s[r-1] == 'c') && (r == 1 || !sourceWord(s[r-2])))
	if !raw {
		return literalEnd(work, s, start, 1, true)
	}
	for i := start + 1; i < len(s) && work.more(); i++ {
		if s[i] != '"' || i+hashes >= len(s) {
			continue
		}
		closed := true
		for j := i + 1; j <= i+hashes && closed; j++ {
			closed = s[j] == '#'
		}
		if closed {
			return i + 1 + hashes
		}
	}
	return len(s)
}

func sourceLineEnd(work *parseWork, s []byte, start int) int {
	i := start
	for i < len(s) && s[i] != '\n' && s[i] != '\r' && work.more() {
		i++
	}
	return i
}

func javaTextBlock(work *parseWork, tail []byte) bool {
	for _, ch := range tail {
		if !work.more() {
			return false
		}
		switch ch {
		case '\n', '\r':
			return true
		case ' ', '\t', '\f':
		default:
			return false
		}
	}
	return false
}

func literalEnd(work *parseWork, s []byte, start, width int, multiline bool) int {
	quote := s[start]
	for i := start + width; i < len(s) && work.more(); {
		if !multiline && (s[i] == '\r' || s[i] == '\n') {
			return i
		}
		if s[i] == '\\' && i+1 < len(s) && (multiline || s[i+1] != '\n' && s[i+1] != '\r') {
			i += 2
			continue
		}
		if s[i] == quote && (width == 1 || i+2 < len(s) && s[i+1] == quote && s[i+2] == quote) {
			return i + width
		}
		i++
	}
	return len(s)
}

func regexpEnd(work *parseWork, s []byte, start int) int {
	inClass := false
	i := start + 1
	for ; i < len(s) && work.more(); i++ {
		switch s[i] {
		case '\r', '\n':
			return i
		case '\\':
			if i+1 < len(s) && s[i+1] != '\r' && s[i+1] != '\n' {
				i++
			}
		case '[':
			inClass = true
		case ']':
			inClass = false
		case '/':
			if !inClass {
				i++
				for i < len(s) && s[i] >= 'a' && s[i] <= 'z' && work.more() {
					i++
				}
				return i
			}
		}
	}
	return i
}

var jsxClose = regexp.MustCompile(`</([A-Za-z][A-Za-z0-9:._-]*)?[ \t\r\n]*>`)

func jsxTagName(poll *parseWork, s []byte, pos int) (string, int) {
	i := pos
	for i < len(s) && poll.more() && (sourceWord(s[i]) || strings.ContainsRune(":.-", rune(s[i]))) {
		i++
	}
	return string(s[pos:i]), i
}

func jsxOpen(poll *parseWork, s []byte, pos int, work *int) (name string, end int, selfClosed bool) {
	name, i := jsxTagName(poll, s, pos+1)
	*work += i - pos
	if i == len(s) || (i == pos+1 && s[i] != '>') || (name != "" && (s[pos+1] < 'A' || s[pos+1] > 'z')) {
		return "", 0, false
	}
	for i < len(s) && *work < 2*len(s) && poll.more() {
		*work++
		switch s[i] {
		case '>':
			return name, i + 1, i > pos && s[i-1] == '/'
		case '"', '\'':
			next := literalEnd(poll, s, i, 1, true)
			*work += next - i
			i = next
			continue
		case '{':
			next := jsxBrace(poll, s, i, work)
			if next == 0 {
				return "", 0, false
			}
			i = next
			continue
		case '<':
			return "", 0, false
		}
		i++
	}
	return "", 0, false
}

func jsxBrace(poll *parseWork, s []byte, pos int, work *int) int {
	depth := 0
	for i := pos; i < len(s) && *work < 2*len(s) && poll.more(); {
		*work++
		switch s[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return i + 1
			}
		case '"', '\'', '`':
			next := stringEnd(poll, s, i, "typescript")
			*work += next - i
			i = next
			continue
		}
		i++
	}
	return 0
}

// Recognize tag-shaped subtrees, leaving an ambiguous type assertion alone.
// Text, attributes and nested expressions are opaque to conservative cues.
func jsxEnd(poll *parseWork, s []byte, pos int, closing map[string]bool, work *int) (int, bool) {
	name, i, selfClosed := jsxOpen(poll, s, pos, work)
	if i == 0 {
		return 0, false
	}
	if selfClosed {
		return i, true
	}
	if !closing[name] {
		return 0, false
	}
	stack := []string{name}
	for i < len(s) && *work < 2*len(s) && poll.more() {
		*work++
		switch s[i] {
		case '{':
			next := jsxBrace(poll, s, i, work)
			if next == 0 {
				return 0, false
			}
			i = next
			continue
		case '<':
			if i+1 < len(s) && s[i+1] == '/' {
				tag, next := jsxTagName(poll, s, i+2)
				*work += next - i
				for next < len(s) && poll.more() && strings.ContainsRune(" \t\r\n", rune(s[next])) {
					next++
					*work++
				}
				if next == len(s) || s[next] != '>' || tag != stack[len(stack)-1] {
					return 0, false
				}
				stack = stack[:len(stack)-1]
				i = next + 1
				if len(stack) == 0 {
					return i, true
				}
				continue
			}
			tag, next, self := jsxOpen(poll, s, i, work)
			if next != 0 {
				if !self {
					stack = append(stack, tag)
				}
				i = next
				continue
			}
		}
		i++
	}
	return 0, false
}
