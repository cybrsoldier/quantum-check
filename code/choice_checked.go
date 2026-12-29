// SPDX-License-Identifier: Apache-2.0

package code

import (
	"slices"
	"strconv"
	"strings"
)

// Much code does not take a small size:
//
//	if bits < 2048 {
//		return errors.New("too small")
//	}
//
// What comes after that has no value below 2048. The same is true when the
// branch gives the name another value.

// A codeCheck is an if that asks whether a name is below a number.
type codeCheck struct {
	name  int    // The token of the name.
	least [2]int // The tokens of the smallest number that is not below it, or of the one before that.
	block int    // The branch.
	to    int    // The token after it, or 0 for the end of the block.
}

// leastIn finds bits < 2048 in a condition, also with others after an or. The
// second number is 1 when the size itself is too small too: bits <= 1024.
func (r *choiceReader) leastIn(from, to int) (name int, least [2]int) {
	for r.kind(from) == '(' && r.closing(from, to) == to-1 {
		from, to = from+1, to-1
	}
	if to-from > longestForm {
		return -1, least
	}
	for i := from; i <= to; i++ {
		or := i < to && (r.kind(i) == '|' && r.kind(i+1) == '|' || r.word(i) == "or")
		if i < to && !or {
			if opensBracket(r.kind(i)) {
				i = r.closing(i, to)
			}
			continue
		}
		at, end := from, i
		for r.kind(at) == '(' && r.closing(at, end) == end-1 {
			at, end = at+1, end-1
		}
		sign, equal := r.kind(at+1), 0
		if r.kind(at+2) == '=' {
			equal = 1
		}
		if end-at == 3+equal && r.kind(at) == wordToken && r.kind(end-1) == wordToken {
			switch {
			case sign == '<' && r.isNumberOrName(end-1) && !r.isNumber(at):
				return at, [2]int{end - 1, equal}
			case sign == '>' && r.isNumberOrName(at) && !r.isNumber(end-1):
				return end - 1, [2]int{at, equal}
			}
		}
		if from = i + 1; or && r.kind(i) == '|' {
			i++
			from++
		}
	}
	return -1, least
}

func (r *choiceReader) isNumber(at int) bool {
	word := r.word(at)
	return word != "" && word[0] >= '0' && word[0] <= '9'
}

func (r *choiceReader) isNumberOrName(at int) bool {
	return r.word(at) != "" && !noValueName[r.word(at)]
}

// checked leaves out the sizes that a check before a place does not let through.
func (r *choiceReader) checked(at int, found pieces, depth int) pieces {
	if len(r.checks) == 0 || len(found.list) < 2 {
		return found
	}
	if r.checksOf == nil {
		r.checksOf = map[string][]int{}
		for i, check := range r.checks {
			name := r.word(check.name)
			r.checksOf[name] = append(r.checksOf[name], i)
		}
	}
	least := 0
	for _, i := range r.checksOf[r.word(at)] {
		check := r.checks[i]
		if r.looks++; check.name >= at {
			continue
		}
		block := r.blocks[check.block]
		to := max(check.to, block.to)
		if to > at || !r.around(block.parent, int(r.in[at])) || r.aroundToken(check.name) != r.aroundToken(at) || !r.holdsAfter(check, to, at) {
			continue
		}
		size := r.expand(check.least[0], check.least[0]+1, depth+1)
		if len(size.list) != 1 || !size.whole {
			continue
		}
		if number, known := r.sizeOf(size.list[0]); known {
			least = max(least, number+check.least[1])
		}
	}
	if least == 0 {
		return found
	}
	kept := slices.DeleteFunc(slices.Clone(found.list), func(one codePiece) bool {
		number, known := r.sizeOf(one)
		return known && number < least
	})
	if len(kept) != 0 {
		found.list = kept
	}
	return found
}

// holdsAfter says if a check still counts at a place: its branch ends, or gives
// the name another value, and nothing after it does.
func (r *choiceReader) holdsAfter(check codeCheck, to, at int) bool {
	one, around := r.codeName(strings.TrimPrefix(r.word(at), "$"), ""), r.aroundToken(at)
	home := r.homeOf(one, int(r.in[at]), at)
	if r.homeOf(one, int(r.in[check.name]), check.name) != home || home != around && int(r.codeWays().around[home]) != around {
		return false
	}
	block, sets := r.blocks[check.block], false
	for _, i := range one.inside(around) {
		give := one.give(i)
		if r.looks++; one.home(i) != home {
			continue
		}
		if give.at >= to {
			return false
		}
		sets = sets || give.block == check.block && give.at >= block.from && !give.guarded
	}
	return sets || r.codeWays().ends[check.block]
}

// sizeOf reads a value that is a number.
func (r *choiceReader) sizeOf(one codePiece) (int, bool) {
	text := one.text
	if from, to := r.trim(one.from, one.to); text == "" && to == from+1 {
		text = r.word(from)
	}
	number, err := strconv.Atoi(text)
	return number, err == nil
}
