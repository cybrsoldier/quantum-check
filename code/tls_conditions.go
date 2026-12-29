// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"cmp"
	"regexp"
)

// A setting that takes TLS 1.3 out can stand under a condition that asks for
// just that, as in
//
//	if (!(protocols & PROTOCOL_TLS_1_3)) SSL_CTX_set_options(ctx, SSL_OP_NO_TLSv1_3);
//
// Then the code can do both, and a setting somewhere else decides. The report
// lists it and does not call it a risk.

const dependsOnTLS13 = "a condition decides here if TLS 1.3 is used, and the post quantum key exchange needs it; look at what sets it"

// This much of the text before a setting is read, and this much for all of the
// settings in a file. This many blocks around it count.
const (
	conditionWindow = 1 << 13
	conditionTotal  = 1 << 26
	conditionBlocks = 4
)

var (
	conditionWord = regexp.MustCompile(`\b(?:if|elif|elseif|unless|switch|match|when)\b`)

	// asksVersion matches a condition about the version of TLS. Another one, such
	// as if (ctx != NULL), leaves the setting as it is.
	asksVersion = regexp.MustCompile(`(?i)proto|version|(?:tls|ssl)_?v?_?1|\b1[._][0-3]\b|(?:\b|_)(?:max|min)(?:\b|_)|legacy|compat|disable|enable|allow`)
)

// A conditionText is the source around a setting, without its comments.
type conditionText struct {
	text     []byte
	code     []bool // Not inside of strings and comments.
	language string
	read     int
}

// conditional says if a condition about the version of TLS decides about what
// stands at this place.
func (r *tlsReader) conditional(start int) bool {
	c := &r.around
	if c.text == nil {
		c.text, c.code, c.language = r.text, r.code, r.language
		if c.text == nil { // The readers for Swift and Ruby have a list of words and not this text.
			comments := map[string]string{"ruby": "python"}[r.language]
			c.text, c.code = sourceMask(r.work.ctx, r.content, cmp.Or(comments, r.language))
		}
	}
	low := max(0, start-conditionWindow)
	if c.read += start - low; start > len(c.text) || c.read > conditionTotal {
		return false // The setting stays as it is.
	}
	if measured := sourceWork(r.work.ctx); measured != nil {
		measured.searches += uint(start - low)
	}
	if c.language == "python" || c.language == "ruby" {
		return c.conditionalLine(start, low)
	}
	at := start
	for block := 0; block <= conditionBlocks; block++ {
		stop, sign := c.statementStart(at, low)
		if c.asks(stop, at, block != 0) {
			return true
		}
		// if (x) { ... } else { this }: the condition stands before the other block.
		for from, after := stop, sign; after == '}' && startsElse(c.text[from:at]); {
			open := c.blockStart(from-1, low)
			if open < 0 {
				return false
			}
			from, after = c.statementStart(open, low)
			if c.asks(from, open, true) {
				return true
			}
			at = open
		}
		for sign != '{' { // To the start of the block that this one is in.
			switch sign {
			case 0:
				return false
			case '}':
				if stop = c.blockStart(stop-1, low); stop < 0 {
					return false
				}
			default:
				stop--
			}
			stop, sign = c.statementStart(stop, low)
		}
		at = stop - 1
	}
	return false
}

// statementStart goes back to where the statement before a place starts. It
// gives the sign that ends the one before, or nothing at the start of the text.
func (c *conditionText) statementStart(at, low int) (int, byte) {
	depth := 0
	for i := at - 1; i >= low; i-- {
		if !c.code[i] {
			continue
		}
		switch sign := c.text[i]; sign {
		case ')', ']':
			depth++
		case '(', '[':
			depth = max(0, depth-1)
		case ';', '{', '}':
			if depth == 0 {
				return i + 1, sign
			}
		}
	}
	return low, 0
}

// blockStart is where the bracket opens that closes at a place, or -1.
func (c *conditionText) blockStart(closed, low int) int {
	depth := 0
	for i := closed; i >= low; i-- {
		if !c.code[i] {
			continue
		}
		switch c.text[i] {
		case '}':
			depth++
		case '{':
			if depth--; depth == 0 {
				return i
			}
		}
	}
	return -1
}

func startsElse(text []byte) bool {
	text = bytes.TrimSpace(text)
	return bytes.HasPrefix(text, []byte("else")) && (len(text) == 4 || !wordByte(text[4]))
}

// asks says if the text from one place to another ends with a condition about
// the version of TLS. header is for the text before a block.
func (c *conditionText) asks(from, to int, header bool) bool {
	text := c.text[from:to]
	for _, word := range conditionWord.FindAllIndex(text, -1) {
		if !c.code[from+word[0]] {
			continue
		}
		start := from + word[1]
		for start < to && (c.text[start] == ' ' || c.text[start] == '\t' || c.text[start] == '\n' || c.text[start] == '\r') {
			start++
		}
		end := to
		if start < to && c.text[start] == '(' {
			depth := 0
			for end = start; end < to; end++ {
				if !c.code[end] {
					continue
				}
				if c.text[end] == '(' {
					depth++
				} else if c.text[end] == ')' {
					if depth--; depth == 0 {
						break
					}
				}
			}
			if end == to {
				continue // The setting itself is in the condition.
			}
			if header {
				end = to // if (a) && b { in languages where the brackets are not needed.
			}
		} else if !header {
			continue
		}
		if asksVersion.Match(c.text[start:end]) {
			return true
		}
	}
	return c.language != "rust" && c.language != "go" && c.asksShort(from, to)
}

// asksShort is the same for x ? this : other.
func (c *conditionText) asksShort(from, to int) bool {
	for i := to - 1; i > from; i-- {
		if c.text[i] != '?' || !c.code[i] {
			continue
		}
		if next := c.text[i+1]; next == '.' || next == ':' || next == '?' || c.text[i-1] == '?' {
			continue
		}
		start := from + 1 + bytes.LastIndexAny(c.text[from:i], "=,")
		return asksVersion.Match(c.text[start:i])
	}
	return false
}

// conditionalLine reads the lines before a place in Python and Ruby, where
// a block has no brackets and the lines in it stand further to the right.
func (c *conditionText) conditionalLine(start, low int) bool {
	rest := c.text[start:min(len(c.text), start+longestTLSValue)]
	if end := bytes.IndexByte(rest, '\n'); end >= 0 {
		rest = rest[:end]
	}
	if at := shortCondition.FindIndex(rest); at != nil { // options = this if x else other
		condition, _, _ := bytes.Cut(rest[at[1]:], []byte(" else "))
		if asksVersion.Match(condition) {
			return true
		}
	}
	lines := bytes.Split(c.text[low:start], []byte("\n"))
	indent := func(line []byte) int { return len(line) - len(bytes.TrimLeft(line, " \t")) }
	level, wanted := indent(lines[len(lines)-1]), false
	for i, blocks := len(lines)-2, 0; i >= 0 && blocks < conditionBlocks; i-- {
		line, here := bytes.TrimSpace(lines[i]), indent(lines[i])
		if len(line) == 0 || here > level || here == level && !wanted {
			continue
		}
		word := string(lineWord.Find(line))
		switch word {
		case "if", "elif", "elsif", "unless", "match", "case", "when":
			if asksVersion.Match(line[len(word):]) {
				return true
			}
			wanted = word == "elif" || word == "elsif" || word == "when" || word == "case" && c.language == "python"
		case "else":
			wanted = true
		case "def", "class", "module", "async":
			return false
		default:
			if here == level {
				continue // A line between an else and its if.
			}
			wanted = false
		}
		if here < level {
			blocks++
		}
		level = here
	}
	return false
}

var (
	shortCondition = regexp.MustCompile(`\s(?:if|unless)\s`)
	lineWord       = regexp.MustCompile(`^[a-z]+`)
)
