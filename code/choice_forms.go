// SPDX-License-Identifier: Apache-2.0

package code

import (
	"slices"
	"strings"
)

// A name can get a value in more ways than name = value: in the pattern of a
// match, by out int size, or with (size := read()). Most of these values are not
// known, and then the one from before does not count any more. This part finds
// them. It also says which object a function belongs to, so that image.make(1024)
// is no call of the function make of another class.

// otherForms finds the names that get a value in another way.
func (r *choiceReader) otherForms() {
	added := map[string]bool{}
	give := func(at int, one codeGive) {
		name := strings.TrimPrefix(r.word(at), "$")
		if name == "" || noValueName[name] || declaring[name] || patternWords[name] || name[0] >= '0' && name[0] <= '9' {
			return
		}
		if one.at = at; one.block == 0 {
			one.block = int(r.in[at])
		}
		if !slices.ContainsFunc(r.gives[name], func(other codeGive) bool { return other.at == at }) {
			r.give(name, one)
			added[name] = true
		}
	}
	unknown := func(at int) { give(at, codeGive{how: givesUnknown, declares: true}) }
	for _, one := range r.brings {
		if name := r.word(one.at); len(r.gives[name]) != 0 || r.functionOf(one.block) >= 0 {
			give(one.at, one)
		}
	}
	if r.language == "go" { // func size() (bits int, err error)
		for i, one := range r.blocks {
			if end := one.params[0] - 2; one.kind == functionBlock && end > 2 && r.kind(end) == ')' && r.word(r.other(end)-1) == "func" { // func (c *Config) make()
				if at := r.other(end) + 1; r.kind(at) == wordToken && at+1 < end {
					give(at, codeGive{how: givesUnknown, declares: true, block: i})
				}
			}
			if open := one.params[1] + 1; one.kind == functionBlock && one.params[0] > 0 && r.kind(open) == '(' {
				for at := open + 1; at < r.closing(open, len(r.tokens)); at++ {
					if r.kind(at-1) == '(' || r.kind(at-1) == ',' {
						give(at, codeGive{how: givesUnknown, declares: true, block: i})
					}
				}
			}
		}
	}
	for i := 0; i < len(r.tokens) && r.work.more(); i++ {
		switch word := r.word(i); r.language {
		case "python":
			r.pythonForm(i, word, give, unknown)
		case "rust":
			r.rustForm(i, word, unknown)
		case "csharp":
			switch {
			case word == "out":
				end := i + 1
				for ; end < i+16 && r.kind(end) != ',' && r.kind(end) != ')' && r.kind(end) != 0; end++ {
				}
				give(end-1, codeGive{how: givesUnknown, declares: end > i+2})
			case word == "var" && r.kind(i+1) == wordToken && r.kind(i+2) != '=' && r.word(i+2) != "in":
				unknown(i + 1)
			case word == "is" || word == "case":
				r.typedPattern(i+1, unknown)
			case r.kind(i) == ':' && r.kind(i+1) == wordToken && r.kind(i+2) == wordToken && (r.kind(i+3) == '}' || r.kind(i+3) == ','):
				unknown(i + 2) // { Bits: int size }
			case r.arrow(i) && r.kind(i-1) == wordToken && r.kind(i-2) == wordToken && (r.kind(i-3) == '{' || r.kind(i-3) == ','):
				unknown(i - 1) // int size => RSA.Create(size)
			case word == "from" && r.word(i+2) == "in", word == "let" && r.kind(i+2) == '=':
				unknown(i + 1)
			case word == "from" && r.word(i+3) == "in":
				unknown(i + 2)
			}
		case "java":
			if word == "instanceof" || word == "case" {
				r.typedPattern(i+1, unknown)
			}
		}
		if r.language != "python" && r.language != "go" && r.language != "rust" && r.kind(i) == '=' && r.kind(i-1) == wordToken && r.kind(i-2) == '(' && r.assigns(i) {
			// while ((size = next()) > 0)
			before, end := r.word(i-3), r.closing(i-2, len(r.tokens))
			if (before == "if" || before == "while" || before == "return" || strings.IndexByte("(=&|!,", r.kind(i-3)) >= 0 && i > 2) && !r.arrow(end+1) && r.kind(end+1) != ':' {
				give(i-1, codeGive{how: givesValue, from: i + 1, to: r.valueEnd(i+1, end), column: -1})
			}
		}
	}
	for name := range added { // In the order of the file.
		slices.SortStableFunc(r.gives[name], func(a, b codeGive) int { return a.at - b.at })
	}
}

// patternWords stand in a pattern and are no names.
var patternWords = wordSet("ref mut box if as and or not when is in case var let _")

// typedPattern reads what is after instanceof and case: String name, and
// Pair(String name, int size).
func (r *choiceReader) typedPattern(at int, unknown func(int)) {
	for r.word(at) == "not" || r.word(at) == "final" {
		at++
	}
	if r.kind(at) != wordToken {
		return
	}
	for r.kind(at+1) == '.' && r.kind(at+2) == wordToken {
		at += 2
	}
	if r.kind(at+1) == '<' {
		for end := at + 2; end < at+longestTypes; end++ {
			if r.kind(end) == '>' && r.kind(end+1) != '>' {
				at = end
				break
			}
		}
	}
	switch r.kind(at + 1) {
	case wordToken:
		if !usedAfter[r.word(at+1)] {
			unknown(at + 1)
		}
	case '(':
		if r.language != "java" {
			return
		}
		for i := at + 2; i < r.closing(at+1, len(r.tokens)); i++ {
			if r.kind(i) == wordToken && (r.kind(i-1) == wordToken || r.kind(i-1) == '>' || r.kind(i-1) == ']') {
				unknown(i)
			}
		}
	}
}

func (r *choiceReader) pythonForm(i int, word string, give func(int, codeGive), unknown func(int)) {
	switch {
	case r.kind(i) == ':' && r.joined(i, ':', '=') && r.kind(i-1) == wordToken: // (size := read())
		end := len(r.tokens)
		give(i-1, codeGive{how: givesValue, from: i + 2, to: min(r.valueEnd(i+2, end), r.stop(i+2, end)), column: -1})
	case word == "as" && opensBracket(r.kind(i+1)): // with pair() as (name, size):
		for at := i + 2; at < r.closing(i+1, len(r.tokens)); at++ {
			unknown(at)
		}
	case word == "case" && (i == 0 || r.kind(i-1) == lineToken) && r.kind(i+1) != '=' && r.kind(i+1) != '.':
		end := r.stop(i, len(r.tokens))
		colon := r.colon(i+1, end)
		for at := i + 1; at < colon && r.word(at) != "if"; at++ {
			if r.kind(at-1) != '.' && strings.IndexByte("(.=", r.kind(at+1)) < 0 {
				unknown(at)
			}
		}
	}
}

// rustForm reads let Keys { bits, .. } = keys, if let Some(bits) = size, and
// Some(bits) => in a match.
func (r *choiceReader) rustForm(i int, word string, unknown func(int)) {
	names := func(from, to int) {
		for at := from; at < to; at++ {
			if one := r.word(at); one != "" && one == strings.ToLower(one) && r.kind(at-1) != '.' && strings.IndexByte("(.{!:", r.kind(at+1)) < 0 {
				unknown(at)
			}
		}
	}
	switch {
	case word == "let":
		equals := r.top(i+1, min(i+longestForm, len(r.tokens)), func(at int) bool { return r.kind(at) == ';' || r.assigns(at) })
		if equals < 0 || r.kind(equals) == ';' {
			return
		}
		end := r.top(i+1, equals, func(at int) bool { return r.kind(at) == ':' })
		if end < 0 {
			end = equals
		}
		if r.word(i+1) == "mut" {
			i++
		}
		if end > i+2 {
			names(i+1, end)
		}
	case r.joined(i, '=', '>'):
		from := i - 1
		if r.kind(from) == '}' && r.other(from) >= 0 {
			from = r.other(from)
		}
		for ; from > i-longestForm && strings.IndexByte(",;{", r.kind(from-1)) < 0 && r.kind(from-1) != 0; from-- {
			if kind := r.kind(from - 1); kind == ')' || kind == ']' || kind == '}' && r.kind(from) == '|' {
				from = max(r.other(from-1)+1, 1)
			} else if kind == '}' {
				break
			}
		}
		end := r.top(from, i, func(at int) bool { return r.word(at) == "if" })
		if end < 0 {
			end = i
		}
		names(from, end)
	}
}

const longestForm = 200

// setsNames says if the function around a place of PHP gives names a value that
// it does not write: extract($options), and $$name = 1.
func (r *choiceReader) setsNames(at int) bool {
	function := max(0, r.functionOf(int(r.in[at])))
	answer, known := r.open[-1-function]
	if !known {
		for i := r.blocks[function].from; i < r.blocks[function].to && !answer; i++ {
			word := r.word(i)
			answer = (word == "extract" || word == "parse_str") && r.kind(i+1) == '(' && r.kind(i-1) != '.' || r.kind(i) == '$' || strings.HasPrefix(word, "$$")
			answer = answer && max(0, r.functionOf(int(r.in[i]))) == function
		}
		if r.open == nil {
			r.open = map[int]bool{}
		}
		r.open[-1-function] = answer
	}
	return answer
}

// ownerOf gives the class that a function belongs to. For one of an object the
// class has no name.
func (r *choiceReader) ownerOf(function int) (class string, member bool) {
	one := r.blocks[function]
	name := one.params[0] - 1
	if r.language == "go" { // func (s *Signer) sign(
		if end := name - 1; name > 0 && r.kind(end) == ')' && r.word(r.other(end)-1) == "func" {
			for i := r.other(end) + 1; i < end && r.kind(i) != '['; i++ {
				if word := r.word(i); word != "" {
					class = word
				}
			}
			return class, true
		}
		return "", false
	}
	for parent := one.parent; parent > 0; parent = r.blocks[parent].parent {
		if kind := r.blocks[parent].kind; kind == classBlock && !r.isSpace(parent) {
			return r.blocks[parent].name, true
		} else if kind == functionBlock || kind == classBlock {
			break
		}
	}
	if name > 1 && r.kind(name) == wordToken && r.word(name) == one.name {
		switch before := r.kind(name - 1); {
		case r.language == "c" && before == '.': // void Keys::make(int bits) {
			return r.word(name - 2), true
		case r.language == "typescript" && r.word(name-1) != "function" && before != '*': // { make(bits) { ... } }
			return "", true
		}
	}
	return "", false
}

// isSpace says if a class block is a namespace or a module.
func (r *choiceReader) isSpace(class int) bool {
	from := r.blocks[class].from
	for i := from - 2; i >= 0 && i > from-24 && strings.IndexByte(";{}", r.kind(i)) < 0; i-- {
		if word := r.word(i); word == "namespace" || word == "mod" || word == "module" {
			return true
		}
	}
	return false
}

// inClass says if a block is in a class with this name, or in one that comes
// from it.
func (r *choiceReader) inClass(block int, name string) bool {
	if name == "" {
		return false
	}
	for ; block > 0; block = r.blocks[block].parent {
		switch one := r.blocks[block]; {
		case one.kind == classBlock && (one.name == name || r.comesFrom(block, name)):
			return true
		case one.kind == functionBlock && (r.language == "c" || r.language == "go"):
			if class, member := r.ownerOf(block); member && class == name {
				return true
			}
		}
	}
	return false
}

// callsIt says if the name of a call stands for this function of the file, and
// if that is sure.
func (r *choiceReader) callsIt(function, at int) (yes, sure bool) {
	class, member := r.ownerOf(function)
	here := int(r.in[at])
	if r.kind(at-1) != '.' { // make(bits)
		if one := r.codeName(strings.TrimPrefix(r.word(at), "$"), ""); r.language != "php" && len(one.gives) != 0 {
			if home := r.homeOf(one, here, at); home != 0 && !r.around(home, r.blocks[function].parent) {
				return false, true // Here it is another function, or a parameter.
			}
		}
		if !member {
			outer := r.functionOf(r.blocks[function].parent)
			return outer < 0 || r.around(outer, here), true
		}
		return (r.language == "java" || r.language == "csharp" || r.language == "c") && r.inClass(here, class), true
	}
	owner := strings.TrimPrefix(r.word(at-2), "$")
	if !member {
		if r.language != "rust" && r.language != "c" && r.language != "csharp" && r.language != "php" {
			return false, true
		}
		for parent := r.blocks[function].parent; parent > 0; parent = r.blocks[parent].parent {
			if r.blocks[parent].name == owner && owner != "" {
				return true, true
			}
		}
		if owner == "crate" || owner == "super" || owner == "self" {
			return r.language == "rust", true
		}
		return false, len(r.gives[owner]) != 0
	}
	switch {
	case ownWords[owner] && r.kind(at-3) != '.':
		return r.inClass(here, class), true
	case owner == "" || r.kind(at-3) == '.' || class == "":
		return false, false
	case owner == class && len(r.gives[owner]) == 0:
		return true, true
	case len(r.gives[owner]) == 0 && owner[0] >= 'A' && owner[0] <= 'Z':
		return false, true
	}
	of := r.typeAt(at - 2)
	return of == class, of != ""
}

// typeAt gives the class of an object at a place, or "" when it is not clear.
func (r *choiceReader) typeAt(at int) string {
	name := r.word(at)
	gives, _ := r.reach(strings.TrimPrefix(name, "$"), at, strings.HasPrefix(name, "$"))
	if len(gives) != 1 {
		return ""
	}
	return r.typeName(gives[0])
}

// typeName gives the class of a name: Signer signer, signer: Signer, and signer =
// Signer(). For settings = get_settings() it is the function.
func (r *choiceReader) typeName(one codeGive) string {
	if one.typed != 0 {
		return r.word(one.typed)
	}
	at := one.at
	switch r.language {
	case "typescript", "python", "rust":
		if one.declares && r.kind(at+1) == ':' && r.kind(at+2) != '=' && r.kind(at+2) != ':' {
			for at += 2; r.kind(at) == '&' || r.kind(at) == '*' || r.word(at) == "mut" || r.word(at) == "dyn" || r.word(at) == "readonly"; at++ {
			}
			for r.kind(at+1) == '.' && r.kind(at+2) == wordToken {
				at += 2
			}
			return r.word(at)
		}
	case "go":
		if one.how == givesParameter || one.how == givesNothing {
			for at++; r.kind(at) == '*'; at++ {
			}
			for r.kind(at+1) == '.' && r.kind(at+2) == wordToken {
				at += 2
			}
			return r.word(at)
		}
	default:
		for at--; r.kind(at) == '*' || r.kind(at) == '&' || r.kind(at) == '?'; at-- {
		}
		if word := r.word(at); word != "" && !declaring[word] && word != "let" && word != "ref" && word != "return" && !strings.HasPrefix(word, "$") {
			return word
		}
	}
	if one.how != givesValue || one.to <= one.from {
		return ""
	}
	from, end := one.from, one.to-1
	if r.kind(from) == '&' {
		from++
	}
	made := r.word(from) == "new"
	if made {
		from++
	}
	switch open := r.other(end); {
	case r.kind(end) == ')' && open == from+1:
		return r.word(from)
	case r.kind(end) == ')' && open == from+3 && r.kind(from+1) == '.' && (made || r.word(from+2) == "new" || r.word(from+2) == "default"): // Keys::new(rng)
		if made {
			return r.word(from + 2)
		}
		return r.word(from)
	case r.kind(end) == '}' && open == from+1 && (r.language == "go" || r.language == "rust"):
		return r.word(from)
	}
	return ""
}
