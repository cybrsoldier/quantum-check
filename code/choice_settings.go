// SPDX-License-Identifier: Apache-2.0

package code

import (
	"cmp"
	"slices"
	"strings"
)

// A method can come from a setting, an option of the command line, an enum or
// the calls of a function. This part finds what these can be.

// defaultCalls read a setting, and give another value when it is not there:
//
//	os.environ.get("ALGORITHM", "RS256")
//
// The number says which argument that is, with the first one as 1.
var defaultCalls = map[string]int{
	"getenv": 2, "getProperty": 2, "getString": 2, "getInt": 2, "getInteger": 2, "GetValue": 2, "env": 2, "config": 2, "get": 2, "get_option": 2, "pop": 2,
	"unwrap_or": 1, "orElse": 1, "GetValueOrDefault": 2, "getOrDefault": 2, "getOrElse": 1,
	"Int": 2, "String": 2, "Uint": 2, "Int64": 2, // The package flag of Go.
}

// defaultOf finds the value that such a call gives when nothing is set.
func (r *choiceReader) defaultOf(from, open int, args [][2]int) [2]int {
	at := defaultCalls[r.word(open-1)] - 1
	if at >= len(args) || at == 0 && len(args) != 1 {
		return [2]int{}
	}
	if strings.IndexByte("IUS", r.word(open - 1)[0]) >= 0 && (r.language != "go" || r.word(from) != "flag" && !strings.HasSuffix(strings.ToLower(r.word(from)), "flags")) {
		return [2]int{}
	}
	value := args[at]
	if r.language == "python" && r.kind(value[0]+1) == '=' && value[1] > value[0]+2 { // default="RS256"
		value[0] += 2
	}
	return value
}

// fromOutside reads args.bits for an option of the command line, and
// kind.title for an enum of Java and Kotlin.
func (r *choiceReader) fromOutside(at int, name string, depth int) pieces {
	owner := r.word(at)
	switch r.language {
	case "python":
		if r.options == nil {
			r.options = map[string][]pieces{}
			for i := range r.tokens {
				if r.word(i) == "add_argument" && r.kind(i+1) == '(' {
					r.option(r.split(i+2, r.closing(i+1, len(r.tokens))), depth)
				}
			}
		}
		if all := r.options[name]; len(all) == 1 && owner != "kwargs" && (strings.Contains(owner, "arg") || strings.HasPrefix(owner, "opt") || owner == "ns" || owner == "namespace") {
			return all[0]
		}
	case "java":
		return r.enumField(r.typeAt(at), name, depth)
	}
	return pieces{}
}

// option reads parser.add_argument("--bits", type=int, default=2048).
func (r *choiceReader) option(args [][2]int, depth int) {
	name, out := "", pieces{moved: true}
	for _, arg := range args {
		if arg[1]-arg[0] == 1 && r.kind(arg[0]) == stringToken {
			if text := r.keyText(arg[0], arg[1]); name == "" || strings.HasPrefix(text, "--") {
				name = strings.ReplaceAll(strings.TrimLeft(text, "-"), "-", "_")
			}
			continue
		}
		if arg[1]-arg[0] < 3 || r.kind(arg[0]+1) != '=' {
			continue
		}
		value := r.expand(arg[0]+2, arg[1], depth+1)
		switch r.word(arg[0]) {
		case "dest":
			name = r.keyText(arg[0]+2, arg[1])
		case "default":
			if one := arg[0] + 2; !(arg[1] == one+1 && noValueName[r.word(one)]) {
				out.add(value, "or\x00")
			}
		case "choices":
			if len(value.list) != 1 {
				continue
			}
			entries, whole, known := r.entries(value.list[0], depth+1)
			for _, entry := range entries {
				if entry.key == "" {
					r.addTo(&out, entry.from, entry.to, depth+1, "or\x00")
				}
			}
			out.whole = known && whole
		}
	}
	if len(out.list) == 0 {
		out = pieces{}
	}
	r.options[name] = append(r.options[name], out)
}

// enumField gives what the entries of an enum have in one of their fields:
//
//	enum Kind { SMALL("SHA-1"), LARGE("SHA-512"); final String title; }
func (r *choiceReader) enumField(owner, name string, depth int) pieces {
	out := pieces{}
	for i, class := range r.blocks {
		if class.kind != classBlock || class.name != owner || owner == "" || !r.isEnum(class) {
			continue
		}
		column := slices.IndexFunc(r.fieldsOf(class.name), func(names []string) bool { return slices.Contains(names, name) })
		if column < 0 {
			continue
		}
		if out.moved {
			return pieces{} // Two enums have such a field.
		}
		out.whole, out.moved = true, true
		for at := class.from; at < class.to; at++ {
			if int(r.in[at]) != i || r.kind(at) != wordToken || r.kind(at+1) != '(' || at > class.from && strings.IndexByte(",;)}", r.kind(at-1)) < 0 {
				continue
			}
			end := r.closing(at+1, class.to)
			if next := r.kind(end + 1); r.word(at) == class.name || next != ',' && next != ';' && next != '}' {
				continue
			}
			if args := r.split(at+2, end); column < len(args) {
				r.addTo(&out, args[column][0], args[column][1], depth+1, "enum\x00"+r.word(at)+"\x00")
			} else {
				out.whole = false
			}
		}
	}
	if len(out.list) == 0 {
		return pieces{}
	}
	return out
}

func (r *choiceReader) isEnum(class codeBlock) bool {
	for at := class.from - 2; at >= 0 && at > class.from-12; at-- {
		if r.word(at) == "enum" {
			return true
		}
		if strings.IndexByte(";{}", r.kind(at)) >= 0 {
			break
		}
	}
	return false
}

// enumValues gives the values of an enum that is the type of a parameter:
//
//	enum Hash { Old = 'sha1', New = 'sha256' }
//	const make = (hash: Hash) => createHash(hash)
func (r *choiceReader) enumValues(one codeGive, depth int) pieces {
	name := r.word(one.typed)
	if one.typed == 0 || r.language == "java" || one.from < one.to {
		return pieces{}
	}
	class := -1
	for i, block := range r.blocks {
		if block.kind == classBlock && block.name == name {
			if class >= 0 {
				return pieces{}
			}
			class = i
		}
	}
	if class < 0 {
		return pieces{}
	}
	if r.language == "python" { // class Hash(str, Enum):
		head := false
		for at := r.blocks[class].from; at >= 0 && r.word(at) != "class"; at-- {
			head = head || strings.HasSuffix(r.word(at), "Enum")
		}
		if !head {
			return pieces{}
		}
	} else if !r.isEnum(r.blocks[class]) {
		return pieces{}
	}
	out := pieces{whole: true, moved: true}
	var gives []codeGive
	for _, list := range r.gives {
		for _, give := range list {
			if give.block == class && give.how == givesValue {
				gives = append(gives, give)
			}
		}
	}
	slices.SortFunc(gives, func(a, b codeGive) int { return a.at - b.at })
	for _, give := range gives {
		r.addTo(&out, give.from, give.to, depth+1, "enum\x00"+r.word(give.at)+"\x00")
	}
	return out
}

// typed gives the bracket of a call after its types: make::<Key>(bits) in Rust,
// and Make<Key>(bits) in C#.
func (r *choiceReader) typed(at int) int {
	if r.language != "rust" && r.language != "csharp" {
		return 0
	}
	if r.kind(at) == '.' {
		at++
	}
	if r.kind(at) != '<' {
		return 0
	}
	for deep, i := 0, at; i < len(r.tokens) && i < at+longestTypes; i++ {
		switch r.kind(i) {
		case '<':
			deep++
		case '>':
			if deep--; deep == 0 {
				if r.kind(i+1) == '(' && !r.bodies[i+1] {
					return i + 1
				}
				return 0
			}
		case ';', '{', '}':
			return 0
		}
	}
	return 0
}

// longestTypes is how many words and signs the types of a call have at most.
const longestTypes = 48

// callers finds what the calls in the same file give a function. The calls of
// Go, JavaScript, Python, Java and Kotlin and many of C# are followed in all
// files, see project_calls.go and follow_java.go.
func (r *choiceReader) callers(one codeGive, depth int) pieces {
	function := r.blocks[one.block]
	if r.language != "c" && r.language != "php" && r.language != "rust" && r.language != "csharp" || one.column < 0 || function.name == "" || len(r.functions[function.name]) != 1 || depth > deepestChoice {
		return pieces{}
	}
	if r.pending[one.at] {
		r.asks = append(r.asks, pendingAsk{one.at, true})
		return pieces{}
	}
	if r.calls == nil {
		r.calls, r.handed, r.pending = map[string][][2]int{}, map[string]bool{}, map[int]bool{}
		for i := range r.tokens {
			name := r.word(i)
			if name == "" || r.functions[name] == nil {
				continue
			}
			switch before := r.word(i - 1); {
			case before == "function" || before == "fn":
			case r.kind(i+1) != '(' && r.typed(i+1) == 0:
				r.handed[name] = true
			case !r.bodies[i+1]:
				r.calls[name] = append(r.calls[name], [2]int{i, cmp.Or(r.typed(i+1), i+1)})
			}
		}
	}
	before, asked := r.known, len(r.asks)
	r.pending[one.at], r.known = true, map[[3]int]pieces{}
	defer func() {
		delete(r.pending, one.at)
		r.known = before
		r.asksFor(one.at, asked)
	}()
	out := pieces{whole: !r.handed[function.name] && r.hidden(function), moved: true}
	column := one.column
	if first := r.word(function.params[0] + 1); r.language == "rust" && (first == "self" || r.kind(function.params[0]+1) == '&' && r.word(function.params[0]+2) == "self" || first == "mut" && r.word(function.params[0]+2) == "self") {
		column--
	}
	for i, call := range r.calls[function.name] {
		open := call[1]
		if yes, sure := r.callsIt(one.block, call[0]); !yes {
			out.whole = out.whole && sure
			continue // UnboundKey::new(...), when the function is Nonces::new.
		}
		args := r.split(open+1, r.closing(open, len(r.tokens)))
		if column < 0 || column >= len(args) {
			out.whole = out.whole && one.from < one.to
			continue
		}
		r.addTo(&out, args[column][0], args[column][1], depth+1, "call\x00"+function.name+string(rune('0'+i%64))+"\x00")
	}
	return out
}

// hidden says if only this file can call a function.
func (r *choiceReader) hidden(function codeBlock) bool {
	for at := function.params[0] - 1; at >= 0 && at > function.params[0]-24; at-- {
		switch word := r.word(at); {
		case r.language == "c" && word == "static":
			return true
		case r.language == "rust" && word == "pub", r.language == "csharp" && (word == "public" || word == "internal" || word == "protected"):
			return false
		case strings.IndexByte(";{}", r.kind(at)) >= 0:
			return r.language == "rust" || r.language == "csharp"
		}
	}
	return r.language == "rust" && r.blocks[function.parent].kind != classBlock
}
