// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"cmp"
	"regexp"
	"slices"
	"strings"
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
	conditionWord = regexp.MustCompile(`\b(?:if|elseif|switch|match|when)\b`)

	// versionTLS matches a version of TLS: TLSv1_3, tls12, 0x0304. A number needs
	// the name of a version before it: version < 13.
	versionTLS = regexp.MustCompile(`(?i)(?:tls|ssl)[ _]?v?_?1(?:[._]?[0-3])?(?:[^0-9]|$)|\b0x030[1-4]\b|\b1[._]3(?:[^0-9.]|$)|(?:ver|version|proto|protocol)s?["'\])]*\s*[!=<>]=?=?\s*["']?1[._]?[0-3](?:[^0-9.]|$)`)

	// otherSSL are names of libraries. Their version is no version of TLS.
	otherSSL = regexp.MustCompile(`(?i)(?:open|libre|boring)ssl\w*`)

	conditionName = regexp.MustCompile(`[A-Za-z_]\w*`)

	// isEmpty matches what stands after a setting that is only looked for: if
	// cfg.MaxVersion == 0. Then the code always takes its own value.
	isEmpty = regexp.MustCompile(`^["'\])]*\s*(?:={2,3}|\bis\b)\s*(?:0\b|nil\b|null\b|NULL\b|None\b|undefined\b|""|'')`)
	notSet  = regexp.MustCompile(`(?:!|\bnot\s)\s*(?:\w+(?:\.|->|::|\[["':]?))*$`)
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
		if c.asks(stop, at, block != 0 && !c.isValue(at)) {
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

// isValue says if a bracket starts a value and no block, as in
// tls.connect({ maxVersion: 'TLSv1.2' }).
func (c *conditionText) isValue(open int) bool {
	before := bytes.TrimRight(c.text[:open], " \t\r\n")
	return len(before) != 0 && c.text[open] == '{' && bytes.IndexByte([]byte("(,=:[?"), before[len(before)-1]) >= 0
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
		if !c.code[from+word[0]] || !c.startsCondition(from+word[0], from+word[1]) {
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
			} else if c.over(end+1, to) {
				continue
			}
		} else if !header {
			continue
		}
		if asksVersion(c.text[start:end]) {
			return true
		}
	}
	return c.language != "rust" && c.language != "go" && c.asksShort(from, to)
}

// startsCondition says if a word starts a condition and is not the name of a
// method, as in url.match(text), or of a field.
func (c *conditionText) startsCondition(from, to int) bool {
	switch string(c.text[from:to]) {
	case "match":
		if c.language != "rust" && c.language != "php" {
			return false
		}
	case "when":
		if c.language != "java" && c.language != "kotlin" && c.language != "csharp" {
			return false
		}
	}
	before := bytes.TrimRight(c.text[:from], " \t\r\n")
	return len(before) == 0 || !bytes.HasSuffix(before, []byte("->")) && before[len(before)-1] != '.' && before[len(before)-1] != '$' && before[len(before)-1] != '@'
}

// over says if the statement after a condition ends before a place, in a
// language where a line can end it.
func (c *conditionText) over(from, to int) bool {
	switch c.language {
	case "javascript", "typescript", "kotlin", "swift", "go":
	default:
		return false
	}
	last := byte(0)
	for i := from; i < to; i++ {
		switch sign := c.text[i]; {
		case sign == '\n' && (wordByte(last) || last != 0 && strings.IndexByte(")]}\"'`", last) >= 0):
			rest := bytes.TrimLeft(c.text[i:to], " \t\r\n")
			if len(rest) == 0 || wordByte(rest[0]) {
				return true
			}
		case sign != ' ' && sign != '\t' && sign != '\r' && sign != '\n':
			last = sign
		}
	}
	return false
}

// asksVersion says if a condition is about TLS 1.3 or a setting for the
// version. What is only looked for or set in it says nothing about that.
func asksVersion(condition []byte) bool {
	condition = otherSSL.ReplaceAllLiteral(withoutSetters(condition), []byte("x"))
	if versionTLS.Match(condition) {
		return true
	}
	for _, name := range conditionName.FindAllIndex(condition, -1) {
		rest := condition[name[1]:]
		if settingOfVersion(condition[name[0]:name[1]]) && !bytes.HasPrefix(bytes.TrimLeft(rest, " \t"), []byte("(")) && !isEmpty.Match(rest) && !notSet.Match(condition[:name[0]]) {
			return true
		}
	}
	return false
}

// withoutSetters leaves out calls that set something, as in
// if (!SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION)), and those that ask
// if a library has a name, as in hasattr(ssl, "OP_NO_TLSv1_3").
func withoutSetters(condition []byte) []byte {
	out := condition[:0:0]
	at := 0
	for _, name := range conditionName.FindAllIndex(condition, -1) {
		open := name[1]
		for open < len(condition) && (condition[open] == ' ' || condition[open] == '?') { // defined?(name)
			open++
		}
		if name[0] < at || open == len(condition) || condition[open] != '(' || !setsOrLooks(condition[name[0]:name[1]]) {
			continue
		}
		depth, end := 0, open
		for ; end < len(condition); end++ {
			if condition[end] == '(' {
				depth++
			} else if condition[end] == ')' {
				if depth--; depth == 0 {
					break
				}
			}
		}
		out = append(append(out, condition[at:name[0]]...), 'x')
		at = min(end+1, len(condition))
	}
	return append(out, condition[at:]...)
}

func setsOrLooks(name []byte) bool {
	switch string(name) {
	case "hasattr", "defined", "respond_to", "isset", "typeof", "property_exists", "function_exists", "const_defined":
		return true
	}
	words := nameWords(name)
	return slices.Contains(words, "set") || slices.Contains(words, "ctrl")
}

// settingOfVersion says if a name is a setting for the version of TLS: maxVersion,
// ssl_ver_min, minProto.
func settingOfVersion(name []byte) bool {
	limit, version, protocol, tls, more := false, false, false, false, false
	for _, word := range nameWords(name) {
		switch word {
		case "max", "min", "maximum", "minimum":
			limit = true
		case "ver", "version", "versions":
			version = true
		case "proto", "protos", "protocol", "protocols":
			protocol = true
		case "tls", "ssl":
			tls = true
		default:
			more = true
		}
	}
	return limit && (version || protocol) || tls && (version || protocol || limit && !more) || protocol && version || strings.EqualFold(string(name), "secureProtocol")
}

// nameWords gives the words of a name in small letters: maxTLSVersion is max,
// tls, version.
func nameWords(name []byte) (words []string) {
	from := 0
	add := func(to int) {
		if to > from {
			words = append(words, strings.ToLower(string(name[from:to])))
		}
		from = to
	}
	upper := func(i int) bool { return i < len(name) && name[i] >= 'A' && name[i] <= 'Z' }
	for i := range name {
		switch {
		case name[i] == '_' || name[i] >= '0' && name[i] <= '9':
			add(i)
			from = i + 1
		case upper(i) && i > 0 && (!upper(i-1) || i+1 < len(name) && !upper(i+1) && name[i+1] != '_'):
			add(i)
		}
	}
	add(len(name))
	return words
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
		return asksVersion(c.text[start:i])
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
		if asksVersion(condition) {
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
			if asksVersion(line[len(word):]) {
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
