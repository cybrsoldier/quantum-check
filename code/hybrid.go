// SPDX-License-Identifier: Apache-2.0

package code

import (
	"context"
	"regexp"
	"slices"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

// A hybrid that a program makes by hand takes the secret of an older key
// exchange and the one of ML-KEM, and puts both into one key. This file looks
// for that in the text of a function. It follows the names that hold the
// secrets, in the same way for all languages. When something is not clear, the
// finding stays a possible hybrid, which is a question for a person.

const (
	hybridNamed  = engine.HybridMethodReason
	hybridJoined = engine.HybridJoinedReason

	mostHybridUses = 64 // In one statement.
)

// namesNew says if a reason belongs to a new method, alone or in a hybrid.
func namesNew(reason string) bool { return reason == newMethodNamed || reason == hybridNamed }

// together is the rule for a method that has an older one in it, such as
// X-Wing. A draft stays a draft.
func (r sourceRule) together() sourceRule {
	if r.reason == newMethodNamed {
		r.reason = hybridNamed
	}
	return r
}

var (
	// The calls that give the secret of an older key exchange, and of ML-KEM.
	oldSecretCall = regexp.MustCompile(`(?i)exchange|agree|secret|diffie|scalar_?mult|^(?:ecdh|dh|x25519|x448)$|derive|dh_compute|ecdh_|computekey`)
	newSecretCall = regexp.MustCompile(`(?i)encap|decap|kem\w*_enc|kem\w*_dec`)
	givesBoth     = regexp.MustCompile(`(?i)encap|kem\w*_enc`) // The text for the other side, too.

	cipherName = regexp.MustCompile(`(?i)^(?:c|ct|ctx?t|cph|enc|encd?|c[0-9])$|cipher|ciph|encap|encrypt|_ct$|^ct_|public|^pk|pk$|len$|size$`)
	secretName = regexp.MustCompile(`(?i)secret|shared|^ss|ss[0-9]?$|^k[0-9]?$|key`)
	noValue    = regexp.MustCompile(`^(?:_|err|error|ok|e|ret|rc|res)$`)

	makesKeyOnly = regexp.MustCompile(`(?i)generate|new_?(?:private|public)_?key|key_?pair|keygen|from_?(?:raw|bytes|pem|private|public)|load|import`)

	// Both secrets in one of these give one key.
	oneKey  = regexp.MustCompile(`(?i)kdf|^derive|extract|expand|sha_?(?:2|3|224|256|384|512)|shake|keccak|blake|hash|digest|hmac|^prf|final|^sum$|xof|^combine`)
	noKey   = regexp.MustCompile(`(?i)hash_?(?:map|set|table|code)`)
	gathers = regexp.MustCompile(`(?i)update|write|append|extend|push|absorb|^put|^add|concat|^input|^chain|^mix`)
	copies  = regexp.MustCompile(`(?i)^(?:copy|memcpy|memmove|.*_?update|.*absorb)$`)
	copies3 = regexp.MustCompile(`(?i)^(?:arraycopy|blockcopy)$`)

	ends = regexp.MustCompile(`(?i)^(?:digest|do_?final|final(?:ize)?|finish|reset|.*_(?:final|init|init_ex2?))$`)

	// What these give says something about a secret, and is not made of it. A
	// test compares two secrets, and a log shows them.
	noPart    = regexp.MustCompile(`(?i)^(?:len|size|length|sizeof|count|verif|check|compare|encrypt|seal|sign|is|has)`)
	comparing = regexp.MustCompile(`(?i)^(?:assert|expect|equal|print|println|printf|log|console|debug|info|test)`)

	notFunctions = map[string]bool{}
	functions    = map[string]bool{"func": true, "fn": true, "def": true, "function": true, "fun": true}
)

func init() {
	for _, word := range strings.Fields("if for while switch catch using lock synchronized foreach else do try match loop unsafe return case with when guard await new throw") {
		notFunctions[word] = true
	}
}

type hybridWord struct {
	text  string
	at    int
	open  int  // The word that opens the brackets around it, or -1.
	end   int  // Of a bracket: the word that closes it.
	begin int  // The other way round.
	parts bool // Of a brace: it has statements with a ; in it.
}

// held is what a name stands for.
type held struct {
	oldKey, newKey       bool // Something that a secret can come from.
	oldSecret, newSecret bool
	pair                 bool  // A result of ML-KEM that has the secret and the text for the other side.
	from                 []int // The findings of the older method behind it.
}

func (h held) with(other held) held {
	h.oldKey, h.newKey = h.oldKey || other.oldKey, h.newKey || other.newKey
	h.oldSecret, h.newSecret = h.oldSecret || other.oldSecret, h.newSecret || other.newSecret
	for _, one := range other.from {
		if !slices.Contains(h.from, one) {
			h.from = append(slices.Clip(h.from), one)
		}
	}
	return h
}

func (h held) empty() bool { return !h.oldKey && !h.newKey && !h.oldSecret && !h.newSecret }

// hybridUse is a place in a statement that gives a secret.
type hybridUse struct {
	at int // The word.
	held
}

type hybridReader struct {
	words    []hybridWord
	breaks   []int
	old, new map[int][]int // The findings on each line.
	alone    map[int]int   // How many statements begin or end on a line.
	names    map[string]held
	joined   map[int]bool
	agrees   map[int]bool // The findings where a secret is made, joined or not.
}

// joinHybrids marks the older half of the hybrids that a file makes by hand.
func joinHybrids(ctx context.Context, text []byte, language string, observations, inventory []engine.Observation) {
	reader := hybridReader{old: map[int][]int{}, new: map[int][]int{}, alone: map[int]int{}, names: map[string]held{}, joined: map[int]bool{}, agrees: map[int]bool{}}
	for i, item := range observations {
		if item.Reason == classicalWithNew {
			reader.old[item.Line] = append(reader.old[item.Line], i)
		}
	}
	if len(reader.old) == 0 {
		return
	}
	for _, item := range slices.Concat(observations, inventory) {
		if item.Algorithm == "ML-KEM" || item.Algorithm == "Kyber" {
			reader.new[item.Line] = append(reader.new[item.Line], 0)
		}
	}
	masked, starts := sourceMask(ctx, text, language)
	if masked == nil || len(reader.new) == 0 {
		return
	}
	reader.breaks = sourceLineBreaks(ctx, text)
	reader.split(masked, starts)
	reader.read(ctx, language)
	if ctx.Err() != nil || len(reader.joined) == 0 {
		return
	}
	// When each secret of the older method goes into a hybrid, its keys do too.
	all := true
	for i, item := range observations {
		if item.Reason != classicalWithNew || reader.joined[i] {
			continue
		}
		start, end := lineAt(reader.breaks, item.Line, len(text))
		only := item.Purpose == "key_generation" || item.Purpose == engine.KeyLoading || makesKeyOnly.Match(text[start:end])
		all = all && only && !reader.agrees[i]
	}
	for i := range observations {
		if observations[i].Reason == classicalWithNew && (all || reader.joined[i]) {
			observations[i].Reason = hybridJoined
		}
	}
}

// split reads the words and the signs. Texts and comments are left out.
func (r *hybridReader) split(masked []byte, starts []bool) {
	var open []int
	add := func(text string, at int) {
		around := -1
		if len(open) != 0 {
			around = open[len(open)-1]
		}
		if text == ";" && around >= 0 {
			r.words[around].parts = true
		}
		r.words = append(r.words, hybridWord{text, at, around, -1, -1, false})
	}
	for i := 0; i < len(masked); {
		c := masked[i]
		switch {
		case !starts[i] || c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '$' || c == '@':
			i++
		case sourceWord(c):
			start := i
			for i < len(masked) && starts[i] && sourceWord(masked[i]) && masked[i] != '$' {
				i++
			}
			if i == start {
				i++
				continue
			}
			add(string(masked[start:i]), start)
		case c == '(' || c == '[' || c == '{':
			add(string(c), i)
			open = append(open, len(r.words)-1)
			i++
		case c == ')' || c == ']' || c == '}':
			other, begin := map[byte]string{')': "(", ']': "[", '}': "{"}[c], -1
			for n := len(open) - 1; n >= 0; n-- {
				if r.words[open[n]].text == other { // What is open inside has no end.
					begin = open[n]
					r.words[begin].end, open = len(r.words), open[:n]
					break
				}
			}
			add(string(c), i)
			r.words[len(r.words)-1].begin = begin
			i++
		default:
			add(string(c), i)
			i++
		}
	}
}

func (r *hybridReader) line(word int) int {
	line, _ := slices.BinarySearch(r.breaks, r.words[word].at)
	return line + 1
}

func (r *hybridReader) text(i int) string {
	if i < 0 || i >= len(r.words) {
		return ""
	}
	return r.words[i].text
}

// touches says if two signs stand beside each other, as in := and ==.
func (r *hybridReader) touches(i int) bool {
	return i > 0 && i < len(r.words) && r.words[i-1].at+1 == r.words[i].at
}

// sign says if there is an = at this place that gives a value to a name.
func (r *hybridReader) sign(i int) bool {
	if r.text(i) != "=" {
		return false
	}
	if r.touches(i+1) && (r.text(i+1) == "=" || r.text(i+1) == ">" || r.text(i+1) == "~") {
		return false
	}
	return !r.touches(i) || !strings.Contains("=!<>~", r.text(i-1))
}

// A statement is a part of the words, from its first one to before its end.
type hybridStatement struct {
	start, end int
	opens      bool // A block follows.
	closes     bool // A block ends before it.
}

func (r *hybridReader) statements() []hybridStatement {
	var list []hybridStatement
	start := 0
	closes := false
	flush := func(end int, opens bool) {
		if end > start || opens || closes {
			list = append(list, hybridStatement{start, end, opens, closes})
		}
		start, closes = end+1, false
	}
	last := -1
	for i := range r.words {
		word := r.words[i]
		here := r.line(i)
		inside := word.open >= 0 && r.text(word.open) != "{" || word.open >= 0 && r.holds(word.open)
		if i > start && !inside && here != last && !r.goesOn(i) {
			flush(i, false)
			start = i
		}
		last = here
		switch word.text {
		case ";":
			if !inside {
				flush(i, false)
			}
		case "{":
			if !r.holds(i) {
				flush(i, true)
			}
		case "}":
			if opener := r.openerOf(i); opener < 0 || !r.holds(opener) {
				flush(i, false)
				closes = true
			}
		}
	}
	flush(len(r.words), false)
	return list
}

// openerOf gives the bracket that this one closes.
func (r *hybridReader) openerOf(i int) int { return r.words[i].begin }

// holds says if a brace has values in it and no statements, as in
// const { a, b } = c and in f({ name: b }).
func (r *hybridReader) holds(i int) bool {
	end := r.words[i].end
	if r.text(i) != "{" || end < 0 || r.words[i].parts {
		return false
	}
	switch r.text(i - 1) {
	case "(", ",", "[", ":", "=", "?", "return":
		return true
	}
	return end-i < 40 && r.sign(end+1)
}

// goesOn says if a new line still belongs to the statement before it.
func (r *hybridReader) goesOn(i int) bool {
	before, after := r.text(i-1), r.text(i)
	if before == "=" || before == "+" || before == "," || before == "|" || before == "&" || before == "." || before == "\\" {
		return true
	}
	return after == "." || after == "+" || after == "|" || after == "&" || after == "?" || after == "="
}

func (r *hybridReader) read(ctx context.Context, language string) {
	list := r.statements()
	for _, one := range list {
		if one.end > one.start {
			first, last := r.line(one.start), r.line(one.end-1)
			for line := first; line <= last && line < first+200; line++ {
				r.alone[line]++
			}
		}
	}
	var outer []map[string]held
	for i, one := range list {
		if i%256 == 0 && ctx.Err() != nil {
			return
		}
		if one.closes && len(outer) != 0 {
			if before := outer[len(outer)-1]; before != nil {
				r.names = before
			}
			outer = outer[:len(outer)-1]
		}
		header := r.header(one)
		if one.end > one.start && !header {
			r.statement(one, language)
		}
		switch {
		case one.opens && header:
			outer = append(outer, r.names)
			r.names = map[string]held{}
		case one.opens:
			outer = append(outer, nil)
		case header: // Python and Ruby have no brace.
			r.names = map[string]held{}
		}
	}
}

// header says if a function starts here.
func (r *hybridReader) header(one hybridStatement) bool {
	call := -1
	for i := one.start; i < one.end; i++ {
		word := r.words[i]
		if word.open >= 0 && word.open >= one.start {
			continue
		}
		switch {
		case functions[word.text]:
			return r.text(i+1) != "(" || word.text == "func" && i == one.start // Not func() { } in a call.
		case notFunctions[word.text] || r.sign(i):
			return false
		case word.text == "(" && i > one.start && sourceWord(r.text(i - 1)[0]):
			call = i
		}
	}
	if !one.opens || call < 0 || r.words[call].end < 0 || r.words[call].end >= one.end {
		return false
	}
	// agree(a, b) {, byte[] agree(Key a) throws Exception {, agree(a): Key {
	rest := r.words[call].end + 1
	return rest >= one.end || r.text(rest) == "throws" || r.text(rest) == ":" || r.text(rest) == "const" || r.text(rest) == "-" || r.text(rest) == "where"
}

// calleeOf gives the words of the call that a bracket belongs to, the last one
// first. HKDF(...).derive( has derive and HKDF. It also says which brackets are
// on the way.
func (r *hybridReader) calleeOf(bracket int) (names []string, through []int) {
	for i := bracket - 1; i >= 0 && len(names) < 24; {
		switch word := r.text(i); {
		case word == ")" || word == "]":
			opener := r.openerOf(i)
			if opener < 0 {
				return names, through
			}
			through = append(through, opener)
			i = opener - 1
		case word == ">": // Of a type, as in Hkdf::<Sha256>::new
			depth := 0
			for ; i >= 0; i-- {
				if r.text(i) == ">" {
					depth++
				} else if r.text(i) == "<" {
					if depth--; depth == 0 {
						break
					}
				} else if sourceWord(r.text(i)[0]) {
					names = append(names, r.text(i))
				} else if strings.Contains("(){};=", r.text(i)) {
					return names, through
				}
			}
			i--
		case word == "." || word == ":" || word == "!" || word == "?" || word == "-":
			i--
		case sourceWord(word[0]):
			names = append(names, word)
			if before := r.text(i - 1); before != "." && before != ":" && before != ">" && before != "?" && before != "!" {
				return names, through
			}
			if r.text(i-1) == ">" && r.text(i-2) != "-" && r.text(i-2) != "?" { // $a->b, and not a type.
				return names, through
			} else if r.text(i-1) == ">" {
				i--
			}
			i--
		default:
			return names, through
		}
	}
	return names, through
}

func givesOneKey(names []string) bool {
	return slices.ContainsFunc(names, func(name string) bool { return oneKey.MatchString(name) && !noKey.MatchString(name) })
}

// around gives the brackets around a word, the nearest first.
func (r *hybridReader) around(i int) []int {
	var list []int
	for at := r.words[i].open; at >= 0 && len(list) < 32; at = r.words[at].open {
		list = append(list, at)
	}
	return list
}

func (r *hybridReader) statement(one hybridStatement, language string) {
	first, last := r.line(one.start), r.line(one.end-1)
	base := -1
	if one.start < len(r.words) {
		base = r.words[one.start].open
	}
	equals, silent := -1, false
	for i := one.start; i < one.end; i++ {
		if r.sign(i) && r.words[i].open == base && equals < 0 {
			equals = i
		}
		if r.text(i) == "=" && r.touches(i+1) && r.text(i+1) == "=" || r.text(i) == "!" && r.touches(i+1) && r.text(i+1) == "=" || comparing.MatchString(r.text(i)) && (r.text(i+1) == "(" || r.text(i+1) == "." || r.text(i+1) == "!") {
			silent = true
		}
	}
	right := one.start
	if equals >= 0 {
		right = equals + 1
	}

	// What the statement speaks of.
	var about held
	for i := right; i < one.end; i++ {
		if name, known := r.name(i); known {
			about.oldKey, about.newKey = about.oldKey || name.oldKey || name.oldSecret, about.newKey || name.newKey || name.newSecret
			if name.oldKey {
				about = about.with(held{from: name.from})
			}
		}
	}
	for line := first; line <= last; line++ {
		single := r.alone[line] <= 1
		if len(r.old[line]) != 0 && (single || about.oldKey) {
			about = about.with(held{oldKey: true, from: r.old[line]})
		}
		if len(r.new[line]) != 0 && (single || about.newKey) {
			about.newKey = true
		}
	}

	uses := r.uses(right, one.end, about)
	var made held // The secret that this statement makes.
	for _, use := range uses {
		if use.at >= right && r.call(use.at) {
			made = made.with(use.held)
			made.pair = made.pair || use.pair
			for _, i := range use.from {
				if use.oldSecret {
					r.agrees[i] = true
				}
			}
		}
	}
	if !silent {
		r.join(uses)
	}
	r.keep(one, base, equals, right, language, about, made, uses, silent)
	r.restart(one)
}

// restart forgets what went into an object when its key is taken out. What
// comes after that is for another key.
func (r *hybridReader) restart(one hybridStatement) {
	for call := one.start; call < one.end; call++ {
		if !r.call(call) || !ends.MatchString(r.text(call)) {
			continue
		}
		what := r.text(call - 2) // md.digest()
		if r.text(call-1) != "." && r.text(call-1) != ">" {
			i := call + 2
			for r.text(i) == "&" || r.text(i) == "*" {
				i++
			}
			what = r.text(i) // SHA256_Final(out, &c), and in libsodium the object is first.
			if known := r.names[what]; !known.oldSecret && !known.newSecret {
				for ; i < r.words[call+1].end; i++ {
					if known := r.names[r.text(i)]; known.oldSecret || known.newSecret {
						what = r.text(i)
					}
				}
			}
		}
		if known, found := r.names[what]; found {
			known.oldSecret, known.newSecret = false, false
			r.names[what] = known
		}
	}
}

// name gives what is known of the name at this place.
func (r *hybridReader) name(i int) (held, bool) {
	if r.text(i-1) == "." && r.text(i-2) != "self" && r.text(i-2) != "this" && r.text(i-2) != "." || r.text(i-1) == ">" && r.text(i-2) == "-" && r.text(i-3) != "this" {
		return held{}, false
	}
	known, found := r.names[r.text(i)]
	return known, found
}

func (r *hybridReader) call(i int) bool { return r.text(i+1) == "(" && sourceWord(r.text(i)[0]) }

// uses finds the names that hold a secret, and the calls that give one.
func (r *hybridReader) uses(start, end int, about held) []hybridUse {
	var uses []hybridUse
	for i := start; i < end && len(uses) < mostHybridUses; i++ {
		if !sourceWord(r.text(i)[0]) {
			continue
		}
		if known, found := r.name(i); found && !r.call(i) {
			switch {
			case known.pair:
				if r.text(i+1) == "." && secretName.MatchString(r.text(i+2)) && !cipherName.MatchString(r.text(i+2)) {
					known.pair = false
					uses = append(uses, hybridUse{i, known})
				}
			case known.oldSecret || known.newSecret:
				if !r.onlyAbout(i) {
					uses = append(uses, hybridUse{i, known})
				}
			}
			continue
		}
		if !r.call(i) {
			continue
		}
		switch word := r.text(i); {
		case about.newKey && newSecretCall.MatchString(word):
			use := hybridUse{i, held{newSecret: true, pair: givesBoth.MatchString(word)}}
			if after := r.words[i+1].end; use.pair && after > 0 && r.text(after+1) == "." && secretName.MatchString(r.text(after+2)) {
				use.pair = false
			}
			uses = append(uses, use)
		case about.oldKey && oldSecretCall.MatchString(word) && !newSecretCall.MatchString(word):
			if !r.contained(i) {
				uses = append(uses, hybridUse{i, held{oldSecret: true, from: about.from}})
			}
		}
	}
	return uses
}

// contained says if a call such as derive( has the secrets as its input, so
// that it makes none itself.
func (r *hybridReader) contained(call int) bool {
	names, _ := r.calleeOf(call + 1)
	if slices.ContainsFunc(names, func(name string) bool { return strings.Contains(strings.ToLower(name), "kdf") }) {
		return true
	}
	for i := call + 2; i < r.words[call+1].end; i++ {
		if known, found := r.name(i); found && (known.oldSecret || known.newSecret) {
			return true
		}
	}
	return false
}

// onlyAbout says if a call around a name gives only something about it.
func (r *hybridReader) onlyAbout(i int) bool {
	open := r.words[i].open
	return open > 0 && r.text(open) == "(" && noPart.MatchString(r.text(open-1)) || r.text(i+1) == "." && noPart.MatchString(r.text(i+2))
}

// join looks for both secrets in one place that makes a key.
func (r *hybridReader) join(uses []hybridUse) {
	for _, old := range uses {
		if !old.oldSecret {
			continue
		}
		if old.newSecret && r.feeds(old.at) {
			r.mark(old.from)
			continue
		}
		for _, new := range uses {
			if new.newSecret && !new.pair && new.at != old.at && r.together(old.at, new.at) {
				r.mark(old.from)
			}
		}
	}
}

func (r *hybridReader) mark(from []int) {
	for _, i := range from {
		r.joined[i] = true
	}
}

// feeds says if a name that holds both secrets makes a key here: as the input
// of a call, or as the object that gives the result.
func (r *hybridReader) feeds(i int) bool {
	if r.text(i+1) == "." || r.text(i+1) == "-" && r.text(i+2) == ">" {
		after := i + 2
		if r.text(after) == ">" {
			after++
		}
		if r.call(after) && givesOneKey([]string{r.text(after)}) {
			return true
		}
	}
	for _, bracket := range r.around(i) {
		if r.text(bracket) == "(" {
			if names, _ := r.calleeOf(bracket); givesOneKey(names) {
				return true
			}
		}
	}
	return false
}

// together says if two secrets are in the brackets of one call that makes a
// key, or in calls that follow each other, as in h.update(a).update(b).
func (r *hybridReader) together(a, b int) bool {
	left, right := r.around(a), r.around(b)
	for _, bracket := range left {
		if slices.Contains(right, bracket) && r.text(bracket) == "(" {
			if names, _ := r.calleeOf(bracket); givesOneKey(names) {
				return true
			}
		}
	}
	chain := func(one, other []int) bool {
		for _, bracket := range one {
			names, through := r.calleeOf(bracket)
			if r.text(bracket) != "(" || len(names) == 0 || !gathers.MatchString(names[0]) || !givesOneKey(names) {
				continue
			}
			for _, before := range through {
				if slices.Contains(other, before) && gathers.MatchString(r.text(before-1)) {
					return true
				}
			}
		}
		return false
	}
	return chain(left, right) || chain(right, left)
}

// keep remembers what the names hold after a statement.
func (r *hybridReader) keep(one hybridStatement, base, equals, right int, language string, about, made held, uses []hybridUse, silent bool) {
	var all held
	apart := false // Two values with a comma between them.
	for i := right; i < one.end; i++ {
		apart = apart || r.text(i) == "," && r.words[i].open == base
	}
	for _, use := range uses {
		if !use.pair && !r.call(use.at) {
			all = all.with(use.held)
		}
	}
	keys := held{oldKey: about.oldKey, newKey: about.newKey, from: about.from}
	if equals < 0 {
		r.keepIn(one, language, keys, made, uses, silent)
		return
	}
	names := r.leftNames(one.start, equals)
	adds := r.touches(equals) && strings.Contains("+|.", r.text(equals-1))
	value := keys.with(made).with(all)
	value.pair = made.pair && !all.oldSecret && !all.newSecret
	if silent || apart && len(names) > 1 {
		value = held{}
	}
	for _, name := range names {
		if noValue.MatchString(name.text) && len(names) > 1 {
			continue
		}
		mine := value
		if value.pair && len(names) > 1 {
			mine.pair = false
			if cipherName.MatchString(name.judged) || !secretName.MatchString(name.judged) && !r.onlySecret(names) {
				mine = held{newKey: true}
			}
		}
		if adds {
			mine = mine.with(r.names[name.text])
		}
		if mine.empty() {
			delete(r.names, name.text)
		} else {
			r.names[name.text] = mine
		}
	}
	if language == "c" || language == "csharp" { // rc = EVP_PKEY_derive(ctx, secret, &len)
		r.keepIn(hybridStatement{start: right, end: one.end}, language, keys, made, uses, silent)
	}
}

type leftName struct{ text, judged string }

// onlySecret says if one name is left when the text for the other side and an
// error are taken away.
func (r *hybridReader) onlySecret(names []leftName) bool {
	count, taken := 0, false
	for _, name := range names {
		switch {
		case cipherName.MatchString(name.judged):
			taken = true
		case !noValue.MatchString(name.text):
			count++
		}
	}
	return taken && count == 1
}

// leftNames gives the names before an =. In const { sharedSecret: a } the name
// is a, and what it is called there says what it holds.
func (r *hybridReader) leftNames(start, end int) []leftName {
	var names []leftName
	var part []int
	finish := func() {
		colon, last, before := false, -1, -1
		for _, i := range part {
			switch text := r.text(i); {
			case text == ":":
				colon = true
			case sourceWord(text[0]) && (text[0] < '0' || text[0] > '9'):
				if !colon {
					before = i
				}
				last = i
			}
		}
		if part = part[:0]; last < 0 {
			return
		}
		brace := r.words[last].open >= start && r.text(r.words[last].open) == "{"
		switch {
		case colon && before >= 0 && brace:
			names = append(names, leftName{r.text(last), r.text(before)})
		case colon && before >= 0: // The rest is its type.
			names = append(names, leftName{r.text(before), r.text(before)})
		default:
			names = append(names, leftName{r.text(last), r.text(last)})
		}
	}
	for i := start; i < end; i++ {
		switch text := r.text(i); {
		case text == ",":
			finish()
		case text == "[" && i > start && !controlsName(r.text(i-1)) && r.words[i].end > 0 && r.words[i].end < end: // a[0], byte[] a
			i = r.words[i].end
		case text == ":" && r.touches(i+1) && r.text(i+1) == "=": // a := b
		default:
			part = append(part, i)
		}
	}
	finish()
	return names
}

func controlsName(word string) bool { return word == "const" || word == "let" || word == "var" }

// keepIn is for a statement without a name on the left: h.update(a),
// memcpy(buffer, a, 32) and OQS_KEM_encaps(kem, text, secret, key).
func (r *hybridReader) keepIn(one hybridStatement, language string, keys, made held, uses []hybridUse, silent bool) {
	give := func(i int, value held) {
		if name := r.text(i); i >= 0 && name != "" && sourceWord(name[0]) && !value.empty() {
			r.names[name] = r.names[name].with(value)
		}
	}
	for call := one.start; call < one.end; call++ {
		if !r.call(call) || r.words[call+1].end < 0 {
			continue
		}
		word, open, end := r.text(call), call+1, r.words[call+1].end
		receiver := -1
		if (r.text(call-1) == "." || r.text(call-1) == ">") && call-2 >= one.start {
			if receiver = call - 2; r.text(receiver) == "-" {
				receiver--
			}
			if r.text(receiver) == ")" {
				receiver = -1
			}
		}
		var inside held
		var arguments []int // The first name of each.
		waits := true
		for i := open + 1; i < end; i++ {
			if r.words[i].open == open {
				if r.text(i) == "," {
					waits = true
				} else if waits && sourceWord(r.text(i)[0]) {
					arguments, waits = append(arguments, i), false
				}
			}
		}
		for _, use := range uses {
			if use.at > open && use.at < end && !use.pair {
				inside = inside.with(use.held)
			}
		}
		inside.oldKey, inside.newKey = false, false
		if !silent && !inside.empty() {
			switch {
			case copies3.MatchString(word) && len(arguments) > 2:
				give(arguments[2], inside)
			case receiver >= 0 && gathers.MatchString(word):
				give(receiver, inside)
			case receiver < 0 && copies.MatchString(word) && len(arguments) > 1:
				give(arguments[0], inside)
			}
		}
		// The secret is one of the arguments.
		if made.oldSecret && oldSecretCall.MatchString(word) || made.newSecret && newSecretCall.MatchString(word) {
			for _, i := range arguments {
				if name := r.text(i); secretName.MatchString(name) && !cipherName.MatchString(name) {
					value := made
					value.pair = false
					if _, known := r.names[name]; !known || made.newSecret {
						give(i, value)
					}
				}
			}
		}
		if receiver >= 0 && (keys.oldKey || keys.newKey) {
			if known := r.names[r.text(receiver)]; !known.oldSecret && !known.newSecret {
				give(receiver, keys)
			}
		}
	}
}
