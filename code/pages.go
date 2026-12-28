// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"regexp"
	"strings"
)

// A page holds code between its text. Before it is read, a page of Vue or
// Svelte becomes its scripts alone, and one of Laravel's Blade becomes a page
// of PHP. Each line of code stays on its line. The file itself is never changed.

// pageCode gives the code of a page, or any other file as it is.
func pageCode(name string, content []byte) []byte {
	name = strings.ToLower(name)
	switch {
	case scriptPage(name):
		return scriptsOf(content)
	case strings.HasSuffix(name, ".blade.php"):
		return bladeAsPHP(content)
	}
	return content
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
func scriptsOf(content []byte) []byte {
	out := make([]byte, len(content))
	for i, c := range content {
		if out[i] = ' '; c == '\n' || c == '\r' {
			out[i] = c
		}
	}
	for at := 0; ; {
		comment := bytes.Index(content[at:], []byte("<!--"))
		opens := scriptOpens.FindIndex(content[at:])
		if opens == nil {
			return out
		}
		if comment >= 0 && comment < opens[0] {
			end := bytes.Index(content[at+comment:], []byte("-->"))
			if end < 0 {
				return out
			}
			at += comment + end + len("-->")
			continue
		}
		from, to := at+opens[1], len(content)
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
}

// bladeAsPHP writes {{ md5($name) }}, {!! $html !!}, @php ... @endphp and the
// brackets of a directive such as @if (...) as code of PHP.
func bladeAsPHP(content []byte) []byte {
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
	for at := 0; at < len(content); {
		rest := content[at:]
		switch {
		case bytes.HasPrefix(rest, []byte("<?php")) || bytes.HasPrefix(rest, []byte("<?=")):
			end := bytes.Index(rest, []byte("?>"))
			if end < 0 {
				out.Write(rest)
				return out.Bytes()
			}
			out.Write(rest[:end+2])
			at += end + 2
			continue
		case bytes.HasPrefix(rest, []byte("{{--")):
			end := bytes.Index(rest, []byte("--}}"))
			if end < 0 {
				end = len(rest) - 4
			}
			lines(rest[:end+4])
			at += end + 4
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
			if end := bytes.Index(rest[opens:], []byte(closes)); end >= 0 {
				code(rest[opens : opens+end])
				at += opens + end + len(closes)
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
				if ends := bytes.Index(rest, []byte("@endverbatim")); ends >= 0 {
					lines(rest[:ends])
					at += ends + len("@endverbatim")
					continue
				}
			case name == "php" && !called:
				if ends := bytes.Index(rest, []byte("@endphp")); ends >= 0 {
					out.WriteString("<?php ")
					out.Write(bytes.ReplaceAll(rest[end:ends], []byte("?>"), []byte("  ")))
					out.WriteString("?>")
					at += ends + len("@endphp")
					continue
				}
			case called:
				if size := bracketSize(rest[open:]); size != 0 {
					code(rest[open : open+size])
					at += open + size
					continue
				}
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
	for i := 0; i < min(len(text), bladeBrackets); i++ {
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
