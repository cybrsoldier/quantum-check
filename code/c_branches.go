// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"slices"
	"sort"
)

// Code can set a mechanism in one branch and not in the other one:
//
//	CK_MECHANISM m = { CKM_SHA256_RSA_PKCS, NULL, 0 };
//	if (pqc) m.mechanism = CKM_ML_DSA;
//	C_SignInit(session, &m, key);
//
// This part goes through a function from its start to a call and keeps each
// value that the variable can still have there.

// A cSetting is a place that sets the variable, and its new value.
type cSetting struct {
	at    int
	value string
}

// cState are the values that a variable can have at a place. over says that the
// code does not go on from here, as after a return.
type cState struct {
	values []string
	over   bool
}

func (s cState) or(other cState) cState {
	if s.over {
		return other
	}
	if other.over {
		return s
	}
	out := cState{values: s.values[:len(s.values):len(s.values)]}
	for _, value := range other.values {
		if !slices.Contains(out.values, value) {
			out.values = append(out.values, value)
		}
	}
	return out
}

// A cBranches reads the statements of a function. The text ends at the call, so
// what holds at its end is what the call gets.
type cBranches struct {
	text  []byte
	sets  []cSetting // In the order of the text.
	leave []cState   // Where a break goes to, by the loops and switches around.
}

func valuesAtEnd(text []byte, sets []cSetting) []string {
	r := &cBranches{text: text, sets: sets}
	state := cState{}
	for at := 0; at < len(text); {
		if at, state = r.block(at, state, nil); at < len(text) {
			at++ // The bracket of a block that starts before the text.
		}
	}
	return state.values
}

// block reads statements up to the bracket that ends them. start is what holds
// at the start of a switch, so at each of its cases.
func (r *cBranches) block(at int, state cState, start *cState) (int, cState) {
	for {
		if at = r.space(at); at >= len(r.text) || r.text[at] == '}' {
			return at, state
		}
		if start != nil {
			if word := r.word(at); word == "case" || word == "default" {
				state = state.or(*start)
				at += len(word)
				for at < len(r.text) && r.text[at] != ':' && r.text[at] != ';' && r.text[at] != '{' && r.text[at] != '}' {
					at++
				}
				if at < len(r.text) && r.text[at] == ':' {
					at++
				}
				continue
			}
		}
		at, state = r.statement(at, state)
	}
}

// statement reads one statement with the statements in it.
func (r *cBranches) statement(at int, state cState) (int, cState) {
	if at = r.space(at); at >= len(r.text) {
		return at, state
	}
	inner := func(at int, state cState) (int, cState) { // A block with its brackets.
		at, state = r.block(at+1, state, nil)
		return min(at+1, len(r.text)), state
	}
	if r.text[at] == '{' {
		return inner(at, state)
	}
	switch word := r.word(at); word {
	case "if":
		at = r.condition(at + len(word))
		if at >= len(r.text) {
			return at, state
		}
		at, yes := r.statement(at, state)
		if at >= len(r.text) {
			return at, yes
		}
		next := r.space(at)
		if r.word(next) != "else" {
			return at, yes.or(state)
		}
		at, no := r.statement(next+len("else"), state)
		if at >= len(r.text) {
			return at, no
		}
		return at, yes.or(no)
	case "for", "while", "switch":
		if at = r.condition(at + len(word)); at >= len(r.text) {
			return at, state
		}
		r.leave = append(r.leave, cState{over: true})
		var end cState
		if open := r.space(at); word == "switch" && open < len(r.text) && r.text[open] == '{' {
			at, end = r.block(open+1, cState{over: true}, &state)
			if at < len(r.text) {
				at++
				if r.hasDefault(open, at) {
					state = cState{over: true}
				}
			}
		} else {
			at, end = r.statement(at, state)
		}
		left := r.leave[len(r.leave)-1]
		if r.leave = r.leave[:len(r.leave)-1]; at >= len(r.text) {
			return at, end
		}
		return at, state.or(end).or(left)
	case "do", "try", "else":
		return r.statement(at+len(word), state)
	case "catch":
		if at = r.condition(at + len(word)); at >= len(r.text) {
			return at, state
		}
		at, end := r.statement(at, state)
		if at >= len(r.text) {
			return at, end
		}
		return at, state.or(end)
	case "break", "return", "goto", "throw", "continue", "exit", "abort":
		at, state = r.simple(at, state)
		if at >= len(r.text) {
			return at, state
		}
		if last := len(r.leave) - 1; word == "break" && last >= 0 {
			r.leave[last] = r.leave[last].or(state)
		}
		return at, cState{over: true}
	}
	return r.simple(at, state)
}

// simple reads up to the end of a statement without others in it.
func (r *cBranches) simple(at int, state cState) (int, cState) {
	from, depth, last := at, 0, byte(0)
	for ; at < len(r.text); at++ {
		switch sign := r.text[at]; sign {
		case ' ', '\t', '\r', '\n':
			continue
		case '(', '[':
			depth++
		case ')', ']':
			depth = max(0, depth-1)
		case '{':
			if depth == 0 && last == ')' { // EACH(key) { ... }, and the function itself.
				state = r.set(from, at, state)
				at, end := r.block(at+1, state, nil)
				if at >= len(r.text) {
					return at, end
				}
				return at + 1, state.or(end)
			}
			depth++
		case '}':
			if depth == 0 {
				return at, r.set(from, at, state)
			}
			depth--
		case ';':
			if depth == 0 {
				return at + 1, r.set(from, at, state)
			}
		case ':':
			if depth == 0 && at > from && len(r.word(from)) == at-from { // A goto can come to this place with any value.
				state.over = false
				for _, set := range r.sets {
					state = state.or(cState{values: []string{set.value}})
				}
				if next := at + 1; next >= len(r.text) || r.text[next] != ':' {
					return next, state
				}
			}
		}
		last = r.text[at]
	}
	return at, r.set(from, at, state)
}

// set gives the state after a part of the text.
func (r *cBranches) set(from, to int, state cState) cState {
	if last := sort.Search(len(r.sets), func(i int) bool { return r.sets[i].at >= to }) - 1; last >= 0 && r.sets[last].at >= from && !state.over {
		return cState{values: []string{r.sets[last].value}}
	}
	return state
}

// hasDefault says if a switch has a branch for all other values.
func (r *cBranches) hasDefault(from, to int) bool {
	for _, word := range [][]byte{[]byte("default:"), []byte("default :")} {
		if bytes.Contains(r.text[from:to], word) {
			return true
		}
	}
	return false
}

// condition goes past the brackets after a word such as if.
func (r *cBranches) condition(at int) int {
	at = r.space(at)
	if word := r.word(at); word == "constexpr" {
		at = r.space(at + len(word))
	}
	if at >= len(r.text) || r.text[at] != '(' {
		return at
	}
	for depth := 0; at < len(r.text); at++ {
		if r.text[at] == '(' {
			depth++
		} else if r.text[at] == ')' {
			if depth--; depth == 0 {
				return at + 1
			}
		}
	}
	return at
}

// space goes past what is no code, with the lines for the compiler.
func (r *cBranches) space(at int) int {
	for at < len(r.text) {
		switch c := r.text[at]; {
		case c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == ';':
			at++
		case c == '#':
			for at < len(r.text) && r.text[at] != '\n' {
				at++
			}
		default:
			return at
		}
	}
	return at
}

func (r *cBranches) word(at int) string {
	end := at
	for end < len(r.text) && wordByte(r.text[end]) {
		end++
	}
	if at > end {
		return ""
	}
	return string(r.text[at:end])
}
