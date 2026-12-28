// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"slices"
	"strings"
)

// Python, scripts and C# can call a function inside a text, as in
// f"{hashlib.md5(data).hexdigest()}", `${createHash('md5')}` or
// $"{MD5.HashData(data)}". The mask of a file hides what is in quotes, so these
// places are opened here, for the calls to imported libraries alone.

// callsInText adds the calls in a text to the calls to judge. previous is the
// token before the text, such as the f of Python.
func (s *boundSource) callsInText(token, previous sourceToken) {
	text := s.text[token.start:token.end]
	width := 1
	switch {
	case s.language == "csharp" && text[0] == '"':
		if dollars, _ := csharpPrefix(s.text, token.start); dollars != 0 && s.inTexts < textLevels && bytes.IndexByte(text, '(') >= 0 {
			s.csharpPlaces(token)
		}
		return
	case s.language == "typescript" && text[0] == '`':
	case s.language == "python" && previous.kind == wordToken && previous.end == token.start && formatPrefix(s.text[previous.start:previous.end]):
		if len(text) >= 6 && text[1] == text[0] && text[2] == text[0] {
			width = 3
		}
	default:
		return
	}
	if s.inTexts == textLevels || len(text) < 2*width || text[len(text)-1] != text[0] || bytes.IndexByte(text, '(') < 0 {
		return
	}
	s.read += uint(len(text))
	end := token.end - width
	escaped := -1
	for i := token.start + width; i < end; i++ {
		switch {
		case s.text[i] == '\\':
			i++
			escaped = i
		case s.text[i] != '{':
		case s.language == "typescript" && (s.text[i-1] != '$' || escaped == i-1):
		case s.language == "python" && s.text[i+1] == '{':
			i++ // {{ is a bracket in the text itself.
		default:
			// The end of a place is looked for once, so this stays in line with
			// the length of the text.
			from := i + 1
			if i = s.placeEnd(from, end); i < end && bytes.IndexByte(s.text[from:i], '(') >= 0 {
				s.callsBetween(from, i)
			}
		}
	}
}

// formatPrefix says if the word before a text makes it a format: f, rf or fr.
func formatPrefix(word []byte) bool {
	return len(word) <= 2 && bytes.ContainsAny(word, "fF") && len(bytes.Trim(word, "fFrR")) == 0
}

// placeEnd is where the bracket closes that opened right before from.
func (s *boundSource) placeEnd(from, end int) int {
	if s.language == "typescript" {
		if at, closed := placeCloses(s.work, s.text[:end], from, 0); closed {
			return at
		}
		return end
	}
	depth := 1
	for i := from; i < end && s.work.more(); i++ {
		switch s.text[i] {
		case '\'', '"':
			i = literalEnd(s.work, s.text[:end], i, 1, false) - 1
		case '{':
			depth++
		case '}':
			if depth--; depth == 0 {
				return i
			}
		}
	}
	return end
}

func (s *boundSource) callsBetween(from, to int) {
	masked, starts := sourceMaskComments(s.work.ctx, s.text[from:to], s.language, func(int, int) {})
	if starts == nil {
		return
	}
	if !s.opened {
		s.text, s.code, s.opened = bytes.Clone(s.text), slices.Clone(s.code), true // Other readers use the same mask.
	}
	// Without its comments and regular expressions, where a quote is no string.
	copy(s.text[from:to], masked)
	copy(s.code[from:to], starts)
	s.inTexts++
	work := parseWork{ctx: s.work.ctx, p256: s.work.p256} // What has no end in here says nothing about the file.
	defer func() {
		s.inTexts--
		s.work.steps += work.steps
	}()
	c := s.sourceCursor
	c.text, c.pos, c.depth, c.peeked, c.work, c.long = s.text[:to], from, 1, false, &work, map[int]int{}
	last, before := sourceToken{}, ""
	for {
		token := c.next()
		if token.kind == 0 {
			return
		}
		if token.kind == stringToken {
			s.callsInText(token, last) // A text in the code of a text.
		}
		word := ""
		if token.kind == wordToken {
			attribute := last.kind == '.'
			name, end, owner := c.dotted(token)
			if word = c.word(token); !attribute && c.peek().kind == '(' && s.judged(name, word, end, false, before) {
				s.calls = append(s.calls, sourceCall{start: owner, arguments: c.peek().end, name: name, begin: token.start, inText: true})
			}
			if first, verb, dotted := strings.Cut(name, "."); dotted && !attribute && c.peek().kind == '(' && s.usesObject(verb) {
				s.uses = append(s.uses, furtherUse{first, verb, token.start, c.peek().end})
			}
		}
		last, before = token, word
	}
}

// tokenInText reads a call for a login token that is in a text, as in
// f"Bearer {jwt.encode(body, key, algorithm='RS256')}". Elsewhere names.go
// finds the names of the methods where they stand. It gives all methods, and
// says if the call names one or has a value in its place. at is the argument that
// is a method without a name before it.
func (s *boundSource) tokenInText(call sourceCall, at int) (rules []sourceRule, given bool) {
	c := s.lookahead(call.arguments)
	defer func() { s.read += uint(argumentBytes - c.left) }()
	place, key, keyDepth, option := 0, "", 0, false // option is algorithm= in Python.
	start := true                                   // It is after a bracket or a comma, where { algorithm: ... } can have a name.
	for depth := 1; ; {
		token := c.next()
		name, plain, first := "", false, start
		start = token.kind == '(' || token.kind == '[' || token.kind == '{' || token.kind == ','
		switch token.kind {
		case 0: // It is longer than what is read, so the method can come later.
			return append(rules, chosen("signature")), true
		case ';':
			return rules, given
		case '(', '[', '{':
			depth++
			continue
		case ')', ']', '}':
			if depth--; depth < 0 || depth == 0 && c.peek().kind != '.' {
				return rules, given
			}
			if depth == 0 {
				place = -1 // new SignJWT(body).setProtectedHeader({ alg: 'ES256' }), where only a name with alg counts.
			}
			if depth < keyDepth {
				key = ""
			}
			continue
		case ',':
			if depth == 1 {
				place++
			}
			if depth <= keyDepth {
				key = ""
			}
			continue
		case wordToken:
			name = c.word(token)
		case stringToken:
			name, plain = c.literal(token)
		default:
			continue
		}
		if next := c.peek(); first && (next.kind == ':' || c.assigns(next) && depth == 1 && token.kind == wordToken) {
			c.next()
			key, keyDepth, option = name, depth, next.kind == '='
			given = given || tokenKey(key) && (option || place != 0)
			continue
		}
		if name == "as" && token.kind == wordToken {
			key, keyDepth = name, depth // 'RS256' as Algorithm
			continue
		}
		if tokenKey(key) && !option && place == 0 || !tokenKey(key) && (key != "" || place != at) {
			continue
		}
		given = true
		if size, mac := strings.CutPrefix(name, "HS"); plain && mac && keySize(size) != 0 {
			rules = append(rules, listed("HMAC-SHA-"+size, "mac"))
		} else if rule, known := jwtMethod(name); plain && known {
			rules = append(rules, rule)
		} else if name != "none" && !slices.Contains(rules, byKey("signature")) {
			rules = append(rules, byKey("signature")) // A variable, or a name that is not known.
		}
	}
}

func tokenKey(name string) bool {
	return name == "algorithm" || name == "algorithms" || name == "alg"
}

// tokenRules is what such a call shows. A call that makes a token takes HMAC
// with SHA-256 when it names nothing.
func (s *boundSource) tokenRules(call sourceCall, at int, makes bool) []sourceRule {
	rules, given := s.tokenInText(call, at)
	switch {
	case given:
		return rules
	case makes:
		return []sourceRule{listed("HMAC-SHA-256", "mac")}
	}
	return []sourceRule{byKey("signature")}
}
