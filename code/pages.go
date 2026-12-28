// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"context"
	"regexp"
	"strings"
)

// A page holds code between its text. Before it is read, a page of Vue or
// Svelte becomes its scripts alone, and one of Laravel's Blade becomes a page
// of PHP. Each line of code stays on its line. The file itself is never changed.

// pageCode gives the code of a page, or any other file as it is.
func pageCode(ctx context.Context, name string, content []byte) []byte {
	name = strings.ToLower(name)
	switch {
	case scriptPage(name):
		return scriptsOf(&parseWork{ctx: ctx}, content)
	case strings.HasSuffix(name, ".blade.php"):
		return bladeAsPHP(&parseWork{ctx: ctx}, content)
	}
	return content
}

// nextSigns finds signs in a page, one after the other. It keeps where the next
// one of each kind is, so that a page is not looked through again for a sign
// that is far away or that it does not have.
type nextSigns struct {
	page []byte
	next map[string]int
}

// after is where this sign stands next, counted from the start of the page, or
// -1. Later calls ask from a later place.
func (n *nextSigns) after(sign string, from int) int {
	at, known := n.next[sign]
	if !known || at >= 0 && at < from {
		if at = bytes.Index(n.page[from:], []byte(sign)); at >= 0 {
			at += from
		}
		if n.next == nil {
			n.next = map[string]int{}
		}
		n.next[sign] = at
	}
	return at
}

func scriptPage(name string) bool {
	return strings.HasSuffix(name, ".vue") || strings.HasSuffix(name, ".svelte")
}

var (
	scriptOpens = regexp.MustCompile(`(?i)<script(?:\s(?:[^>"']|"[^"]*"|'[^']*')*)?>`)
	scriptEnds  = regexp.MustCompile(`(?i)</script\s*>`)
)

// scriptsOf keeps what stands between <script> and </script>. Blanks take the
// place of the rest.
func scriptsOf(work *parseWork, content []byte) []byte {
	out := make([]byte, len(content))
	for i, c := range content {
		if out[i] = ' '; c == '\n' || c == '\r' {
			out[i] = c
		}
	}
	signs := nextSigns{page: content}
	opens, closes := -1, 0 // Where the next <script> starts and ends.
	for at := 0; work.more(); {
		if opens < at {
			next := scriptOpens.FindIndex(content[at:])
			if next == nil {
				return out
			}
			opens, closes = at+next[0], at+next[1]
		}
		if comment := signs.after("<!--", at); comment >= 0 && comment < opens {
			end := signs.after("-->", comment)
			if end < 0 {
				return out
			}
			at = end + len("-->")
			continue
		}
		if content[closes-2] == '/' { // <script src="./keys.ts" /> has its code in the other file.
			at = closes
			continue
		}
		from, to := closes, len(content)
		at = to
		if ends := scriptEnds.FindIndex(content[from:]); ends != nil {
			to, at = from+ends[0], from+ends[1]
		}
		copy(out[from:to], content[from:to])
		if to < len(out) {
			out[to] = ';' // Another script starts a statement of its own.
		}
		if at == len(content) {
			return out
		}
	}
	return out
}

// bladeAsPHP writes {{ md5($name) }}, {!! $html !!}, @php ... @endphp and the
// brackets of a directive such as @if (...) as code of PHP.
func bladeAsPHP(work *parseWork, content []byte) []byte {
	var out bytes.Buffer
	out.Grow(len(content) + len(content)/16)
	lines := func(text []byte) { // What is left out still takes its lines.
		for _, c := range text {
			if c == '\n' || c == '\r' {
				out.WriteByte(c)
			}
		}
	}
	code := func(text []byte) {
		out.WriteString("<?=")
		out.Write(bytes.ReplaceAll(text, []byte("?>"), []byte("  ")))
		out.WriteString("?>")
	}
	signs := nextSigns{page: content}
	raw := -1   // Where @verbatim ends, when at is in it. Only PHP itself runs there.
	inVain := 0 // Bytes that were read for a bracket that nothing closes.
	for at := 0; at < len(content) && work.more(); {
		rest := content[at:]
		if at == raw {
			at, raw = at+len("@endverbatim"), -1
			continue
		}
		switch {
		case bytes.HasPrefix(rest, []byte("<?php")) || bytes.HasPrefix(rest, []byte("<?=")):
			end := signs.after("?>", at)
			if end < 0 {
				out.Write(rest)
				return out.Bytes()
			}
			out.Write(content[at : end+2])
			if at = end + 2; at > raw {
				raw = -1
			}
			continue
		case raw >= 0:
			lines(rest[:1])
			at++
			continue
		case bytes.HasPrefix(rest, []byte("{{--")):
			end := signs.after("--}}", at)
			if end < 0 {
				end = len(content) - 4
			}
			if comment := content[at : end+4]; hasMarker(comment) { // quantum-check: ignore
				out.WriteString("<?php /*")
				out.Write(bytes.ReplaceAll(bytes.TrimSuffix(comment[4:], []byte("--}}")), []byte("*/"), []byte("  ")))
				out.WriteString("*/ ?>")
			} else {
				lines(comment)
			}
			at = end + 4
			continue
		case bytes.HasPrefix(rest, []byte("@{{")) || bytes.HasPrefix(rest, []byte("@{!!")): // They are for a script in the page.
			out.WriteString("   ")
			at += 3
			continue
		case bytes.HasPrefix(rest, []byte("{{")) || bytes.HasPrefix(rest, []byte("{!!")):
			opens, closes := 2, "}}"
			if rest[1] == '!' {
				opens, closes = 3, "!!}"
			} else if len(rest) > 2 && rest[2] == '{' { // {{{ $name }}}
				opens, closes = 3, "}}}"
			}
			if end := signs.after(closes, at+opens); end >= 0 {
				code(content[at+opens : end])
				at = end + len(closes)
				continue
			}
		case rest[0] == '@' && (at == 0 || !sourceWord(content[at-1]) && content[at-1] != '@'):
			_, end := cWord(rest, 1)
			name := string(rest[1:max(1, end)])
			open := end
			for open < len(rest) && (rest[open] == ' ' || rest[open] == '\t') {
				open++
			}
			called := name != "" && open < len(rest) && rest[open] == '('
			switch {
			case name == "verbatim":
				if raw = signs.after("@endverbatim", at); raw >= 0 {
					at += end
					continue
				}
			case name == "php" && !called:
				if ends := signs.after("@endphp", at); ends >= 0 {
					out.WriteString("<?php ")
					out.Write(bytes.ReplaceAll(content[at+end:ends], []byte("?>"), []byte("  ")))
					out.WriteString("?>")
					at = ends + len("@endphp")
					continue
				}
			case called:
				// After megabytes of brackets that nothing closes, less is read for each.
				most := max(bladeBrackets>>(inVain/(64*bladeBrackets)), 256)
				size := bracketSize(rest[open:min(len(rest), open+most)])
				if size != 0 {
					code(rest[open : open+size])
					at += open + size
					continue
				}
				inVain += min(len(rest)-open, most)
			}
		}
		out.WriteByte(content[at])
		at++
	}
	return out.Bytes()
}

const bladeBrackets = 1 << 16 // Bytes that are read for the end of one bracket.

// bracketSize gives how long the text up to the closing bracket is, or zero.
func bracketSize(text []byte) int {
	depth, quote := 0, byte(0)
	for i := 0; i < len(text); i++ {
		switch c := text[i]; {
		case quote != 0 && c == '\\':
			i++
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '\'' || c == '"':
			quote = c
		case c == '(':
			depth++
		case c == ')':
			if depth--; depth == 0 {
				return i + 1
			}
		}
	}
	return 0
}
