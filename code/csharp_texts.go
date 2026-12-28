// SPDX-License-Identifier: Apache-2.0

package code

import "bytes"

// A text of C# that starts with $ can hold code, as in
// $"{Convert.ToHexString(SHA256.HashData(data)):x}". The code can hold texts
// again, so where such a text ends is found by reading it.

// csharpPrefix reads the signs before the quote of a text: how many $ there
// are, and if there is a @.
func csharpPrefix(s []byte, start int) (dollars int, verbatim bool) {
	for i := start - 1; i >= 0 && start-i <= textLevels; i-- {
		switch s[i] {
		case '$':
			dollars++
		case '@':
			verbatim = true
		default:
			return dollars, verbatim
		}
	}
	return dollars, verbatim
}

// csharpTextEnd is where a text with code in it ends.
func csharpTextEnd(work *parseWork, s []byte, start int) int {
	if work.plain == 0 || start+1 < work.plain {
		if end, closed := csharpCloses(work, s, start, 0, func(int, int) {}); closed {
			return end
		}
		work.plain = start + 1 // See templateEnd.
	}
	return csharpStringEnd(work, s, start)
}

// csharpCloses reads a text that starts with $, and gives each place with code
// in it. It says if the text has an end.
func csharpCloses(work *parseWork, s []byte, start, level int, each func(from, to int)) (int, bool) {
	dollars, verbatim := csharpPrefix(s, start)
	quotes := 0
	for start+quotes < len(s) && s[start+quotes] == '"' && work.more() {
		quotes++
	}
	raw := quotes >= 3 && !verbatim
	i, brackets := start+1, 1
	if raw {
		i, brackets = start+quotes, dollars // $$"""{ text } {{code}}"""
	}
	for i < len(s) && work.more() {
		switch c := s[i]; {
		case c == '"':
			run := 1
			for i+run < len(s) && s[i+run] == '"' && work.more() {
				run++
			}
			switch {
			case raw && run < quotes, verbatim && run%2 == 0:
				i += run
			case raw:
				return i + quotes, true
			case verbatim:
				return i + run, true
			default:
				return i + 1, true
			}
		case c == '\\' && !raw && !verbatim:
			i += 2
		case (c == '\r' || c == '\n') && !raw && !verbatim:
			return 0, false
		case c == '{':
			run := 1
			for i+run < len(s) && s[i+run] == '{' && work.more() {
				run++
			}
			if i += run; raw && run < brackets || !raw && run%2 == 0 {
				continue // {{ is a bracket in the text itself.
			}
			to, end, closed := csharpPlace(work, s, i, level, brackets)
			if !closed {
				return 0, false
			}
			each(i, to)
			i = end
		default:
			i++
		}
	}
	return 0, false
}

// csharpPlace finds where the code of a place ends, and where the place does:
// a : starts how the value is written, as in {size:x}.
func csharpPlace(work *parseWork, s []byte, from, level, brackets int) (to, end int, closed bool) {
	if level == textLevels {
		return 0, 0, false
	}
	depth := 0
	for i := from; i < len(s) && work.more(); i++ {
		switch c := s[i]; {
		case c == '"':
			if dollars, _ := csharpPrefix(s, i); dollars == 0 {
				i = csharpStringEnd(work, s, i) - 1
				continue
			}
			after, ends := csharpCloses(work, s, i, level+1, func(int, int) {})
			if !ends {
				return 0, 0, false
			}
			i = after - 1
		case c == '\'':
			i = literalEnd(work, s, i, 1, false) - 1
		case bytes.HasPrefix(s[i:], []byte("/*")):
			i = blockCommentEnd(work, s, i+2, false) - 1
		case bytes.HasPrefix(s[i:], []byte("//")):
			i = sourceLineEnd(work, s, i) - 1
		case c == '(' || c == '[' || c == '{':
			depth++
		case c == '}' && depth == 0:
			return i, i + brackets, true
		case c == ')' || c == ']' || c == '}':
			depth--
		case c == ':' && depth == 0:
			if i+1 < len(s) && s[i+1] == ':' {
				i++ // global::System
				continue
			}
			for to = i; i < len(s) && work.more(); i++ {
				switch s[i] {
				case '}':
					return to, i + brackets, true
				case '"', '\r', '\n':
					return 0, 0, false
				}
			}
			return 0, 0, false
		case c == ';':
			if depth == 0 {
				return 0, 0, false // No place has a whole statement.
			}
		}
	}
	return 0, 0, false
}

// csharpPlaces adds the calls in such a text to the calls to judge.
func (s *boundSource) csharpPlaces(token sourceToken) {
	type part struct{ from, to int }
	var parts []part
	csharpCloses(s.work, s.text[:token.end], token.start, 0, func(from, to int) {
		if bytes.IndexByte(s.text[from:to], '(') >= 0 {
			parts = append(parts, part{from, to})
		}
	})
	s.read += uint(token.end - token.start)
	for _, one := range parts {
		s.callsBetween(one.from, one.to)
	}
}
