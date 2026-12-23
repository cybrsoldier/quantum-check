// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"sort"
	"strings"
)

// This part finds out how the blocks and the short statements of a file run,
// for what names hold: an arrow, a try with its handlers, a function on one
// line and the second value of a condition.

// afterArrow says if what starts here comes right after -> or =>.
func (s *boundSource) afterArrow(at int) (end int, arrow bool) {
	end = s.codeBefore(at)
	return end, end > 1 && s.text[end-1] == '>' && strings.IndexByte("-=", s.text[end-2]) >= 0
}

// caseArrow says if the arrow that ends here is the one of case 1 -> in Java.
func (s *boundSource) caseArrow(end int) bool {
	i := sort.Search(len(s.cuts), func(i int) bool { return s.cuts[i].start >= end }) - 1
	return i >= 0 && s.cuts[i].arrow == end
}

// chained gives the choice of a branch after else if (...). The branch before
// it can have no block and name nothing, as in if (a) log(); else if (b) ...
func (s *boundSource) chained(at int) *heldChoice {
	if !s.elseIfs[at] {
		return nil
	}
	return &heldChoice{branches: 1}
}

// leaves are the words of a last statement that nothing comes after.
var leaves = wordSet("throw return continue raise")

// A triedBlocks tells how the try blocks of a file and their handlers run. Each
// block is known by the place of its {, or in Python by the one of its line.
type triedBlocks struct {
	partly map[int]bool // The try can stop halfway, with the code after it running all the same. Not for Python.
	leaves map[int]bool // The handler ends with throw or the like.
}

func (s *boundSource) tried() triedBlocks {
	tried := triedBlocks{map[int]bool{}, map[int]bool{}}
	if s.language == "python" {
		if bytes.Contains(s.text, []byte("except")) {
			s.triedLines(tried)
		}
		return tried
	}
	if !bytes.Contains(s.text, []byte("catch")) {
		return tried
	}
	type opened struct {
		start int
		try   int    // The try that it handles, or -1.
		last  string // The first word of its last statement.
	}
	var open []opened
	handles := map[int]int{} // The { of a handler, and of its try.
	before := 0
	for _, at := range s.braces {
		if top := len(open) - 1; top >= 0 && open[top].try >= 0 {
			if word := s.lastStatement(before, at); word != "" {
				open[top].last = word
			}
		}
		before = at + 1
		if s.text[at] == '{' {
			try, handler := handles[at]
			if !handler {
				try = -1
			}
			open = append(open, opened{start: at, try: try})
			continue
		}
		if len(open) == 0 {
			continue
		}
		over := open[len(open)-1]
		open = open[:len(open)-1]
		try := over.try
		switch {
		case s.straight[over.start]:
			try = over.start
		case try < 0:
			continue
		case leaves[over.last]:
			tried.leaves[over.start] = true
		default:
			tried.partly[try] = true
		}
		if start, more := s.handlerAfter(at + 1); more && start >= 0 {
			handles[start] = try
		} else if more {
			tried.partly[try] = true
		}
	}
	return tried
}

// lastStatement gives the word that the last statement here starts with.
func (s *boundSource) lastStatement(from, to int) (last string) {
	look := s.sourceCursor
	look.pos, look.peeked, look.depth = from, false, 0
	for starts := true; ; {
		token := look.next()
		if token.kind == 0 || token.start >= to {
			return last
		}
		if starts && token.kind == wordToken {
			last = look.word(token)
		}
		starts = token.kind == ';'
	}
}

// handlerAfter says if a catch comes here, and gives its {, or -1 when that is
// too far away.
func (s *boundSource) handlerAfter(at int) (start int, found bool) {
	look := s.sourceCursor
	look.pos, look.peeked, look.depth = at, false, 0
	if !look.acceptWord("catch") {
		return -1, false
	}
	return look.handler(), true
}

// handler goes to the { after catch (Exception e) when (old).
func (c *sourceCursor) handler() int {
	for depth, steps := 0, 0; steps < longestCondition; steps++ {
		switch token := c.next(); token.kind {
		case '(':
			depth++
		case ')':
			depth--
		case '{':
			if depth == 0 {
				return token.start
			}
		case ';', '}', 0:
			return -1
		}
	}
	return -1
}

// triedLines does this for Python.
func (s *boundSource) triedLines(tried triedBlocks) {
	type opened struct {
		start, width int
		word         string
		last         string // The first word of the last line in its block.
	}
	open := []opened{{width: -1}}
	see := func(at int) {
		width := s.indentation(at)
		if width < 0 {
			return
		}
		for len(open) > 1 && open[len(open)-1].width >= width {
			over := open[len(open)-1]
			open = open[:len(open)-1]
			if over.word == "except" && leaves[over.last] {
				tried.leaves[over.start] = true
			}
		}
		word := s.firstWord(at + width)
		open[len(open)-1].last = word
		open = append(open, opened{start: at, width: width, word: word})
	}
	see(0)
	for _, at := range s.lines {
		if !s.work.more() {
			return
		}
		see(at)
	}
	see(len(s.text))
}

// bodyOnLine gives where the body of def f(key): return key.sign(d) starts, or
// -1 when it has lines of its own.
func (s *boundSource) bodyOnLine(at int) int {
	look := s.sourceCursor
	look.pos, look.peeked, look.depth = at, false, 0
	for depth, steps := 0, 0; steps < longestCondition; steps++ {
		switch token := look.next(); token.kind {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case ':':
			if depth == 0 {
				if next := look.peek().kind; next == lineToken || next == 0 {
					return -1
				}
				return token.end
			}
		case 0:
			return -1
		}
	}
	return -1
}

// oneOfTwo says if the call that starts here is only one of two values, as in
// make(1024) if old else make(4096), and where the other one starts.
func (s *boundSource) oneOfTwo(start int) (other int, two bool) {
	if s.language != "python" {
		return 0, false
	}
	look := s.lookahead(start)
	look.depth = 0 // The end of the line counts.
	defer func() { s.read += uint(argumentBytes - look.left) }()
	for depth := 0; ; {
		switch token := look.next(); token.kind {
		case 0:
			return -1, two
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth--; depth < 0 {
				return -1, two
			}
		case lineToken, ';', ',':
			if depth == 0 {
				return -1, two
			}
		case wordToken:
			if depth != 0 {
				continue
			}
			switch look.word(token) {
			case "or", "and":
				return -1, true
			case "if":
				two = true
			case "else":
				return s.valueStart(token.end), two
			}
		}
	}
}

// suppresses says if with suppress(Error): stands on this line, which can stop
// halfway as a try does.
func (s *boundSource) suppresses(at int) bool {
	line := s.text[at:min(len(s.text), at+longestCondition)]
	if end := bytes.IndexByte(line, '\n'); end >= 0 {
		line = line[:end]
	}
	return bytes.Contains(line, []byte("suppress("))
}

// typedValue gives where the value starts in const key: Key = make();, in Rust
// with let, or in key: Key = make() in Python, when the token after the name is this colon.
func (s *boundSource) typedValue(colon, previous sourceToken) (end int, found bool) {
	switch {
	case colon.kind != ':':
		return 0, false
	case (s.language == "typescript" || s.language == "rust") && previous.kind == wordToken && declares[s.word(previous)]:
	case s.language == "python" && (previous.kind == lineToken || previous.kind == ';'):
	default:
		return 0, false
	}
	look := s.sourceCursor
	look.next()
	for steps := 0; steps < longestType; steps++ {
		switch token := look.next(); token.kind {
		case wordToken, stringToken, '.', '|', ',', '[', ']', '<', '>':
		case '=':
			return token.end, look.assigns(token)
		default:
			return 0, false
		}
	}
	return 0, false
}

var declares = wordSet("const let var mut")

// longestType is how many words and signs a written type has at most.
const longestType = 64

// anyCase says if case _: starts here, which takes every value.
func (s *boundSource) anyCase(at int) bool {
	look := s.sourceCursor
	look.pos, look.peeked, look.depth = at, false, 0
	return look.acceptWord("case") && look.acceptWord("_") && look.accept(':')
}
