// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"strings"
)

// cEscaped moves past a backslash and what it escapes. A line break after a
// backslash joins two lines, also when it has two bytes.
func cEscaped(s []byte, at int) int {
	if at+2 < len(s) && s[at+1] == '\r' && s[at+2] == '\n' {
		return at + 3
	}
	return min(len(s), at+2)
}

// cLineEnd is where a comment that starts with // ends. A backslash at the end
// of its line takes the next line with it.
func cLineEnd(work *parseWork, s []byte, start int) int {
	i := start
	for i < len(s) && s[i] != '\n' && s[i] != '\r' && work.more() {
		if s[i] == '\\' && i+1 < len(s) && (s[i+1] == '\n' || s[i+1] == '\r') {
			i = cEscaped(s, i)
			continue
		}
		i++
	}
	return i
}

// cLongestDelimiter is the most that C++ allows in R"delimiter(text)delimiter".
const cLongestDelimiter = 16

// cStringEnd reads "text" and 'c', and the raw strings of C++, which have no
// escapes and may run over lines.
func cStringEnd(work *parseWork, s []byte, start int) int {
	if delimiter, raw := cRawDelimiter(s, start); raw {
		ending := append(append([]byte{')'}, delimiter...), '"')
		for i := start + len(delimiter) + 2; i < len(s) && work.more(); i++ {
			if s[i] == ')' && bytes.HasPrefix(s[i:], ending) {
				return i + len(ending)
			}
		}
		return len(s)
	}
	for i := start + 1; i < len(s) && work.more(); {
		switch s[i] {
		case s[start]:
			return i + 1
		case '\r', '\n':
			return i
		case '\\':
			i = cEscaped(s, i)
		default:
			i++
		}
	}
	return len(s)
}

// cRawDelimiter says if a raw string starts here, as in R"(text)", u8R"x(text)x"
// and LR"(text)".
func cRawDelimiter(s []byte, start int) ([]byte, bool) {
	if s[start] != '"' || start == 0 || s[start-1] != 'R' {
		return nil, false
	}
	first := start - 1
	for first > 0 && start-first <= 4 && sourceWord(s[first-1]) {
		first--
	}
	switch string(s[first:start]) {
	case "R", "LR", "uR", "UR", "u8R":
	default:
		return nil, false
	}
	for i := start + 1; i < len(s) && i <= start+1+cLongestDelimiter; i++ {
		switch s[i] {
		case '(':
			return s[start+1 : i], true
		case ')', '\\', '"', ' ', '\t', '\r', '\n':
			return nil, false
		}
	}
	return nil, false
}

// cSeparator says if a quote is part of a number, as in 2'048.
func cSeparator(s []byte, start, at int) bool {
	return s[at] == '\'' && s[start] >= '0' && s[start] <= '9' && at+1 < len(s) && sourceWord(s[at+1])
}

// cWord gives the first word from here, on this line.
func cWord(s []byte, at int) (start, end int) {
	for at < len(s) && (s[at] == ' ' || s[at] == '\t') {
		at++
	}
	start = at
	for at < len(s) && sourceWord(s[at]) {
		at++
	}
	return start, at
}

// cDirective reads a line for the preprocessor. Up to kept it says which file
// is included or which name is defined, and that stays readable. The rest, up
// to end, is not followed: the value of a macro, and what #if 0 leaves out.
func cDirective(work *parseWork, s []byte, start int, comment func(start, end int)) (kept, end int) {
	from, to := cWord(s, start+1)
	i := to
	switch string(s[from:to]) {
	case "include", "import", "include_next":
		_, end := cIncluded(s, to)
		return end, end
	case "define":
		_, i = cWord(s, to)
		kept = i
	case "if":
		value, after := cWord(s, to)
		next, _ := cWord(s, after)
		if string(s[value:after]) == "0" && (next == len(s) || s[next] == '\r' || s[next] == '\n' ||
			bytes.HasPrefix(s[next:], []byte("//")) || bytes.HasPrefix(s[next:], []byte("/*"))) {
			return start, cInactiveEnd(work, s, next)
		}
	}
	kept = max(kept, start)
	for i < len(s) && s[i] != '\n' && s[i] != '\r' && work.more() {
		switch {
		case s[i] == '\\':
			i = cEscaped(s, i)
		case s[i] == '"' || s[i] == '\'':
			i = cStringEnd(work, s, i)
		case bytes.HasPrefix(s[i:], []byte("/*")):
			end := blockCommentEnd(work, s, i+2, false)
			comment(i, end)
			i = end
		case bytes.HasPrefix(s[i:], []byte("//")):
			end := cLineEnd(work, s, i)
			comment(i, end)
			i = end
		default:
			i++
		}
	}
	return kept, i
}

// cIncluded gives the file in <name> or "name" on this line.
func cIncluded(s []byte, at int) (string, int) {
	start, _ := cWord(s, at)
	if start == len(s) || s[start] != '<' && s[start] != '"' {
		return "", at
	}
	closing := byte('"')
	if s[start] == '<' {
		closing = '>'
	}
	for i := start + 1; i < len(s) && s[i] != '\r' && s[i] != '\n'; i++ {
		if s[i] == closing {
			return string(s[start+1 : min(i, start+1+longestName)]), i + 1
		}
	}
	return "", at
}

// cInactiveEnd is where the part after #if 0 ends: at its #else, #elif or
// #endif, or at the end of the file.
func cInactiveEnd(work *parseWork, s []byte, start int) int {
	depth, first := 0, false
	for i := start; i < len(s) && work.more(); {
		switch c := s[i]; {
		case c == '\n' || c == '\r':
			first = true
		case c == ' ' || c == '\t':
		case c == '"' || c == '\'':
			i, first = max(i+1, cStringEnd(work, s, i)), false
			continue
		case bytes.HasPrefix(s[i:], []byte("/*")):
			i = blockCommentEnd(work, s, i+2, false)
			continue
		case bytes.HasPrefix(s[i:], []byte("//")):
			i = cLineEnd(work, s, i)
			continue
		case c == '#' && first:
			from, to := cWord(s, i+1)
			switch string(s[from:min(to, from+8)]) {
			case "if", "ifdef", "ifndef":
				depth++
			case "endif":
				if depth == 0 {
					return i
				}
				depth--
			case "else", "elif", "elifdef", "elifndef":
				if depth == 0 {
					return i
				}
			}
			first = false
		default:
			first = false
		}
		i++
	}
	return len(s)
}

// phpOpens is where the code after a page starts, behind <?php or <?=.
func phpOpens(work *parseWork, s []byte, start int) int {
	for i := start; i < len(s) && work.more(); i++ {
		if s[i] != '<' || i+2 >= len(s) || s[i+1] != '?' {
			continue
		}
		if s[i+2] == '=' {
			return i + 3
		}
		if i+5 <= len(s) && bytes.EqualFold(s[i+2:i+5], []byte("php")) && (i+5 == len(s) || !sourceWord(s[i+5])) {
			return i + 5
		}
	}
	return len(s)
}

// phpLineEnd is where a comment ends: with its line, or with the code.
func phpLineEnd(work *parseWork, s []byte, start int) int {
	i := start
	for i < len(s) && s[i] != '\n' && s[i] != '\r' && work.more() {
		if s[i] == '?' && i+1 < len(s) && s[i+1] == '>' {
			return i
		}
		i++
	}
	return i
}

// phpHeredocEnd is where <<<TEXT ends, or zero when none starts here. Its last
// line has only the same word, with blanks before it and code after it.
func phpHeredocEnd(work *parseWork, s []byte, start int) int {
	if !bytes.HasPrefix(s[start:], []byte("<<<")) {
		return 0
	}
	i := start + 3
	for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
		i++
	}
	quote := byte(0)
	if i < len(s) && (s[i] == '\'' || s[i] == '"') {
		quote = s[i]
		i++
	}
	from, to := i, i
	for to < len(s) && sourceWord(s[to]) && s[to] != '$' {
		to++
	}
	i = to
	if quote != 0 && i < len(s) && s[i] == quote {
		i++
	} else if quote != 0 {
		return 0
	}
	if from == to || s[from] >= '0' && s[from] <= '9' || i >= len(s) || s[i] != '\r' && s[i] != '\n' {
		return 0
	}
	name := s[from:to]
	for i < len(s) && work.more() {
		if s[i] != '\r' && s[i] != '\n' {
			i++
			continue
		}
		for i++; i < len(s) && (s[i] == ' ' || s[i] == '\t') && work.more(); {
			i++
		}
		if end := i + len(name); bytes.HasPrefix(s[i:], name) && (end == len(s) || !sourceWord(s[end])) {
			return end
		}
	}
	return len(s)
}

// cNumber reads a size such as 2048, 2'048 or 2048UL.
func cNumber(text string) int {
	return keySize(strings.TrimRight(text, "uUlL"))
}
