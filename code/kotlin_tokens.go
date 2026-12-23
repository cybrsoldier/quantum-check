// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"slices"
	"strings"
)

// A kotlinToken is a word, a number, a text or a sign of a Kotlin file. A text
// is there as Java writes it.
type kotlinToken struct {
	text   string
	line   int
	kind   byte   // wordToken, stringToken or 0 for a sign.
	breaks bool   // A line ends before it.
	pair   int    // For a bracket, the place of the other one, or the end of the file.
	label  string // Of this@label, and of the word or bracket after label@.
}

// Longer signs come first.
var kotlinSigns = strings.Fields("..< === !== ?. ?: !! :: -> .. == != <= >= && || ++ -- += -= *= /= %=")

// kotlinTokens splits a file. A template such as "RSA/$MODE" becomes "RSA/" +
// MODE, so that the names in it are read as code. comment is told where each
// comment starts and ends.
func kotlinTokens(work *parseWork, content []byte, comment func(start, end int)) []kotlinToken {
	source := string(content)
	var list []kotlinToken
	line, breaks, label := 1, false, ""
	add := func(kind byte, text string) {
		list = append(list, kotlinToken{text: text, line: line, kind: kind, breaks: breaks, label: label})
		breaks, label = false, ""
	}
	// An open text, or the code in the ${ } of one. The code has its brackets
	// counted, so that its end is found.
	type part struct {
		text, raw bool
		braces    int
		dollars   int // Before a name in it, as in $$"costs $1 and $$name".
		parts     int // How many of the text are in the list.
		first     int // Where the first one is.
	}
	open := []part{{}}
	var groups []int             // Templates that need ( ) around them, as before .replace().
	newLine := func(i int) int { // Past the end of a line, counted as for Java.
		if source[i] == '\r' && i+1 < len(source) && source[i+1] == '\n' {
			i++
		}
		line++
		return i + 1
	}
	join := func(here *part) {
		if here.parts == 0 {
			here.first = len(list)
		} else {
			add(0, "+")
		}
		here.parts++
	}
	i := 0
	if strings.HasPrefix(source, "\xef\xbb\xbf") {
		i = 3
	}
	if strings.HasPrefix(source[i:], "#!") {
		i += lineLength(source[i:])
	}
	for i < len(source) && work.more() {
		here := &open[len(open)-1]
		if here.text {
			start, at, plain := i, line, true
			var ends, name bool
			for ; i < len(source) && work.more(); i++ {
				c := source[i]
				switch {
				case c == '\r' || c == '\n':
					if !here.raw {
						ends = true // The text has no end.
						break
					}
					plain = false
					i = newLine(i) - 1
					continue
				case c == '\\' && !here.raw:
					if i+1 < len(source) && source[i+1] != '\r' && source[i+1] != '\n' {
						i++
					}
					continue
				case c == '"' && !here.raw:
					ends = true
				case c == '"' && strings.HasPrefix(source[i:], `"""`) && !strings.HasPrefix(source[i+1:], `"""`):
					ends = true // The last three quotes, as in """a"""".
				case c == '$' && kotlinNames(source[i:], here.dollars):
					name = true
				default:
					continue
				}
				break
			}
			text := source[start:i]
			now := line
			line = at
			if text != "" || (ends || i >= len(source)) && here.parts == 0 {
				join(here)
				add(stringToken, kotlinText(text, here.raw, plain))
			}
			line = now
			if name {
				i += here.dollars - 1
			}
			switch {
			case name && source[i+1] == '{':
				join(here)
				add(0, "(")
				i += 2
				open = append(open, part{})
			case name:
				join(here)
				i++
				if source[i] == '`' {
					i = kotlinQuoted(source, i, add)
					continue
				}
				start = i
				for i < len(source) && sourceWord(source[i]) && source[i] != '$' && work.more() {
					i++
				}
				add(wordToken, source[start:i])
			default:
				if ends && source[i] == '"' {
					if i++; here.raw {
						i += 2
					}
				}
				if after := strings.TrimLeft(source[i:min(len(source), i+longestName)], " \t\r\n"); here.parts > 1 && (strings.HasPrefix(after, ".") || strings.HasPrefix(after, "?.")) {
					groups = append(groups, here.first)
					add(0, ")")
				}
				open = open[:len(open)-1]
			}
			continue
		}
		c := source[i]
		switch {
		case c == '\r' || c == '\n':
			i, breaks = newLine(i), true
		case c == ' ' || c == '\t' || c == '\f' || c == '\v':
			i++
		case strings.HasPrefix(source[i:], "//"):
			end := i + lineLength(source[i:])
			comment(i, end)
			i = end
		case strings.HasPrefix(source[i:], "/*"):
			end := blockCommentEnd(work, content, i+2, true)
			comment(i, end)
			for i < end {
				if source[i] == '\r' || source[i] == '\n' {
					i, breaks = newLine(i), true
				} else {
					i++
				}
			}
		case strings.HasPrefix(source[i:], `"""`):
			i += 3
			open = append(open, part{text: true, raw: true, dollars: 1})
		case c == '"':
			i++
			open = append(open, part{text: true, dollars: 1})
		case c == '$' && strings.HasPrefix(strings.TrimLeft(source[i:], "$"), `"`):
			dollars := strings.IndexByte(source[i:], '"')
			i += dollars + 1
			raw := strings.HasPrefix(source[i:], `""`)
			if raw {
				i += 2
			}
			open = append(open, part{text: true, raw: raw, dollars: dollars})
		case c == '\'':
			end := i + 1
			for end < len(source) && source[end] != '\'' && source[end] != '\r' && source[end] != '\n' && end-i < 12 {
				if source[end] == '\\' && end+1 < len(source) && source[end+1] != '\r' && source[end+1] != '\n' {
					end++
				}
				end++
			}
			if end < len(source) && source[end] == '\'' {
				add(stringToken, source[i:end+1])
				end++
			}
			i = max(i+1, end)
		case c == '`':
			i = kotlinQuoted(source, i, add)
		case sourceWord(c):
			start := i
			number := c >= '0' && c <= '9'
			for i < len(source) && (sourceWord(source[i]) || number && source[i] == '.' && i+1 < len(source) && source[i+1] >= '0' && source[i+1] <= '9') && work.more() {
				i++
			}
			word := source[start:i]
			if i < len(source) && source[i] == '@' && !number { // A label, as in return@use or outer@ for.
				i++
				if !kotlinJumps[word] {
					label = word
					continue
				}
				start = i
				for i < len(source) && sourceWord(source[i]) {
					i++
				}
				label = source[start:i]
			}
			if javaWords[word] {
				word += "_" // A name in Kotlin, and a word of the language in Java.
			}
			add(wordToken, word)
		default:
			text := source[i : i+1]
			for _, sign := range kotlinSigns {
				if strings.HasPrefix(source[i:], sign) {
					text = sign
					break
				}
			}
			i += len(text)
			switch text {
			case "{":
				here.braces++
			case "}":
				if here.braces == 0 && len(open) > 1 {
					open = open[:len(open)-1] // The end of ${ }.
					add(0, ")")
					continue
				}
				here.braces = max(0, here.braces-1)
			}
			add(0, text)
		}
	}
	if len(groups) != 0 {
		slices.Sort(groups)
		all := make([]kotlinToken, 0, len(list)+len(groups))
		for i, token := range list {
			for ; len(groups) != 0 && groups[0] == i; groups = groups[1:] {
				all = append(all, kotlinToken{text: "(", line: token.line, breaks: token.breaks})
				token.breaks = false
			}
			all = append(all, token)
		}
		list = all
	}
	kotlinPairs(list)
	return list
}

// kotlinNames says if a name or some code follows these signs in a text.
func kotlinNames(text string, dollars int) bool {
	for i := range dollars {
		if i >= len(text) || text[i] != '$' {
			return false
		}
	}
	if len(text) == dollars {
		return false
	}
	next := text[dollars]
	return next == '{' || next == '`' || sourceWord(next) && next != '$' && (next < '0' || next > '9')
}

var javaWords = wordSet("new case switch default static instanceof extends implements goto")

var kotlinJumps = wordSet("return break continue this super")

// kotlinPairs finds the other half of each bracket.
func kotlinPairs(list []kotlinToken) {
	var open []int
	for i := range list {
		if list[i].kind != 0 {
			continue
		}
		switch text := list[i].text; text {
		case "(", "[", "{":
			list[i].pair = len(list)
			open = append(open, i)
		case ")", "]", "}":
			list[i].pair = -1
			last := len(open) - 1
			if last >= 0 && list[open[last]].text[0] == map[byte]byte{')': '(', ']': '[', '}': '{'}[text[0]] {
				list[open[last]].pair, list[i].pair = i, open[last]
				open = open[:last]
			}
		}
	}
}

// lineLength is how far the end of the line is.
func lineLength(text string) int {
	if end := strings.IndexAny(text, "\r\n"); end >= 0 {
		return end
	}
	return len(text)
}

// kotlinQuoted reads a name in back quotes, as in `when`.
func kotlinQuoted(source string, i int, add func(byte, string)) int {
	end := strings.IndexAny(source[i+1:min(len(source), i+1+longestName)], "`\r\n")
	if end <= 0 || source[i+1+end] != '`' {
		return i + 1
	}
	name := []byte(source[i+1 : i+1+end])
	for j, c := range name {
		if !sourceWord(c) {
			name[j] = '_'
		}
	}
	add(wordToken, string(name))
	return i + end + 2
}

// kotlinText writes a text the way Java does. One over several lines names no
// method, so its place stays empty.
func kotlinText(text string, raw, plain bool) string {
	if !plain {
		return `""`
	}
	var out bytes.Buffer
	out.WriteByte('"')
	for i := 0; i < len(text); i++ {
		switch c := text[i]; {
		case c == '\\' && !raw && i+1 < len(text):
			if i++; text[i] != '$' {
				out.WriteByte('\\')
			}
			out.WriteByte(text[i])
		case c == '\\' || c == '"':
			out.WriteByte('\\')
			out.WriteByte(c)
		default:
			out.WriteByte(c)
		}
	}
	out.WriteByte('"')
	return out.String()
}
