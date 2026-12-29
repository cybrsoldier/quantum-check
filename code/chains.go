// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"context"
	"maps"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

// Ruby and Swift have a reader of their own. A call in Ruby needs no brackets,
// and a value in Swift can leave out what it belongs to, as in .rsa. So this
// reader goes through a file from left to right and follows each chain of
// calls, such as OpenSSL::PKey::RSA.new(2048).sign(digest, data). It knows what
// each part of a chain gives, and keeps that for the variables, the constants
// and the methods of the file.
//
// Each file is read several times. All but the last time only collect what is
// kept, since a method can use what a later line sets, and what is kept can come
// from something else that is kept. The last time gives the findings.
//
// A value is only known while nothing else can be true. After a part that may
// not run, only that stays known which holds with it and without it. A part that
// can run at any time, such as a function in a function, counts for all places.

// A chainKind is a kind of token.
type chainKind byte

const (
	endChain    chainKind = iota // After the last one.
	wordChain                    // A name. In Ruby with its @ and with the ? or ! at its end.
	labelChain                   // key: in Ruby, without the colon.
	textChain                    // A text. In Ruby also a pattern.
	symbolChain                  // :name in Ruby.
	numberChain                  // A number.
	signChain                    // Anything else.
)

// A chainToken is one word, text, number or sign.
type chainToken struct {
	kind   chainKind
	text   string
	start  int
	spaced bool         // There is room before it.
	breaks bool         // A new statement can start here.
	first  bool         // It is the first one in its line. Only Swift needs this.
	plain  bool         // A text with nothing in it that has to be worked out.
	pair   int          // For a bracket, or a word such as def, where the other end is. Zero is none.
	inside []chainToken // The code in a text.
}

func (t chainToken) sign(text string) bool { return t.kind == signChain && t.text == text }

// closes says if nothing more of what is in a bracket, or of the file, comes.
func (t chainToken) closes() bool {
	return t.kind == endChain || t.kind == signChain && (t.text == ")" || t.text == "]" || t.text == "}")
}

// A chainSort says what is known of a value.
type chainSort byte

const (
	unknownValue chainSort = iota
	textValue              // A text or a symbol.
	numberValue
	pathValue   // A class, a constant of a library, or a function.
	memberValue // .name in Swift, without what it belongs to.
	objectValue // Something that a library made.
	listValue   // A list, or a list of pairs.
	boolValue
	nilValue
)

// A chainValue is what an expression gives, as far as the file shows it.
type chainValue struct {
	sort     chainSort
	text     string     // The text, the number, the path or the name of a variable.
	symbol   bool       // A text that is written as :name.
	rule     sourceRule // What an object works with.
	class    string     // What an object can do.
	items    []chainArgument
	types    []chainValue // In Swift, the types in <...>.
	size     int          // How many values are in it, with those of the lists in it.
	outside  bool         // A path with the name of its library, so it is none of the file.
	start    int
	variable *chainVariable // Where it is kept.
	partOf   *chainVariable // The list that it was read from, as in list[key].
	sides    []chainValue   // All that it can be, when that is one of several.
	grows    bool           // A loop sets it again, so what it gives in a sum is not known.
	many     bool           // It can be more than what is followed.
	given    *outsideValue  // Where it stands in another file.
}

// A chainArgument is a value in a call or in a list, with its name if it has
// one.
type chainArgument struct {
	name   string
	value  chainValue
	quoted bool // In Ruby, the name is a text and no symbol, as in { "a" => 1 }.
}

type chainVariable struct {
	value   chainValue
	kind    chainValue // What its type says. That stays true whatever its value is.
	typed   chainValue // In Swift, the path of that type.
	field   string     // Its name in the fields, if it is kept for the whole file too.
	kept    bool       // It is one of the fields, where the order of the places says nothing.
	empty   bool       // Nothing is in it yet.
	changes bool       // It had another value before.
	shared  bool       // A function in this one uses it, which can run at any time.
	name    variableName
	chainPlace
	seen     int    // The last look at the changes that came to it.
	logged   int    // The part that has noted a change of it,
	loggedAt int    // and where that is in the changes.
	called   int    // How many methods of the file were called when it got its value.
	list     int    // In Ruby, the number of the list in it. Others with the same one hold the same list,
	loose    bool   // or a part of it, or maybe another one.
	given    string // In Ruby, the method that gets it from its call.
	listPart int    // In Ruby, the part in which it got its list.
	left     int    // In Ruby, the number of the list that it had before its last value.
	joined   int    // The loop that has joined it with what the loop sets.
	lives    bool   // In Swift, a list that can change under another name too.
}

// A chainPlace says which part a place is in, by numbers.
type chainPlace struct {
	function int // One that can run at any time.
	block    int // One that a call gets. In Ruby it mostly runs at once.
	loop     int
}

// A variableName tells variables of the same name apart by their place.
type variableName struct {
	start int
	name  string
}

// A chainChange is a value that a variable had before.
type chainChange struct {
	variable *chainVariable
	before   chainValue
	had      bool
	between  *chainValue // What it had after that, before its last value, if there was more.
}

// A chainMark is a part that may not run, and where its changes start.
type chainMark struct {
	at, part int
	from     int          // Where those of all parts start, such as the ones of an if and its else.
	count    int          // How many parts have ended.
	covers   bool         // One of them runs in any case.
	stops    bool         // They can stop at any place, as with a rescue.
	begun    bool         // The first of the parts of a case has started.
	loops    bool         // It is all that a loop has in it.
	loop     int          // The loop that it is in.
	sure     bool         // This part runs in any case, as with ensure.
	gone     bool         // The end of this part is never there, as after return.
	falls    bool         // The next part goes on with what this one has, as with fallthrough.
	never    bool         // None of the parts before this one has an end.
	left     map[int]bool // The parts without an end.
	ends     map[*chainVariable][]chainEnd
	broken   []chainSaved // What the names can have in a rescue.
	after    []chainSaved // What they have after the last part, when that does not set them.
	out      *chainOut    // The ways out of a loop that runs at least once.
}

// A chainSaved is a value for a variable.
type chainSaved struct {
	known *chainVariable
	value chainValue
}

// A chainOut has what the names have at each place where a loop can end, for
// one that runs at least once, such as while true.
type chainOut struct {
	loop, from int
	turns      bool // It also ends after its last line and at a next.
	count      int
	cases      int // How many parts of a switch are around this place.
	values     map[*chainVariable][]chainEnd
	over       bool // Not all of them are known.
	outer      *chainOut
}

// A chainEnd is a value that a variable has at the end of a part.
type chainEnd struct {
	part  int
	value chainValue
}

// A chainSet is a value that a variable gets in a loop.
type chainSet struct {
	at    int
	name  variableName
	value chainValue
}

// keptValues are those that count for the whole file.
type keptValues struct {
	fields  map[string]*chainVariable // Constants, properties and variables of objects.
	methods map[string]*chainVariable // What a method of the file gives.
	types   map[string]*chainVariable // In Swift, what the type of a property or of a result says.
	outer   map[string]*chainVariable // What a property gets from outside of its class, by its whole name or by a dot and its name.
	fixed   map[string]bool           // Properties that nothing else can set.
	written map[string]bool           // Methods and functions that the file has itself.
	passed  map[string]*chainVariable // What the calls in the file give their parameters.
	bases   map[string][]string       // What a class or a type comes from. In Ruby each class has a place here.
	mixed   map[variableName]chainValue
	sets    []chainSet
	loops   map[int]int     // Parts that run again, as only their end says: where they start, and where they end.
	alters  map[string]bool // In Ruby, methods that change a list that they get.
	calls   []int           // Where methods of the file are called that can set a property.
}

func newKeptValues() keptValues {
	return keptValues{
		fields: map[string]*chainVariable{}, methods: map[string]*chainVariable{}, types: map[string]*chainVariable{}, outer: map[string]*chainVariable{}, passed: map[string]*chainVariable{},
		fixed: map[string]bool{}, written: map[string]bool{}, bases: map[string][]string{}, mixed: map[variableName]chainValue{}, loops: map[int]int{}, alters: map[string]bool{},
	}
}

// A valuePairs compares what two readings of a file know. It remembers the lists
// that are alike, since many names can have the same one.
type valuePairs struct {
	work  *parseWork
	alike map[[2]*chainArgument]bool
}

// settled says if both know the same.
func (r *chainReader) settled(one, other keptValues) bool {
	pairs := valuePairs{r.work, map[[2]*chainArgument]bool{}}
	names := func(k keptValues) []map[string]*chainVariable {
		return []map[string]*chainVariable{k.fields, k.methods, k.types, k.outer, k.passed}
	}
	others := names(other)
	for i, known := range names(one) {
		if len(known) != len(others[i]) {
			return false
		}
		for name, value := range known {
			if before := others[i][name]; before == nil || !pairs.same(value.value, before.value) {
				return false
			}
		}
	}
	if len(one.mixed) != len(other.mixed) || len(one.sets) != len(other.sets) || len(one.written) != len(other.written) || len(one.loops) != len(other.loops) || len(one.alters) != len(other.alters) || !slices.Equal(one.calls, other.calls) {
		return false
	}
	for name, value := range one.mixed {
		if before, found := other.mixed[name]; !found || !pairs.same(value, before) {
			return false
		}
	}
	return slices.EqualFunc(one.sets, other.sets, func(a, b chainSet) bool {
		return a.at == b.at && a.name == b.name && pairs.same(a.value, b.value)
	})
}

// same says if as much is known of one value as of the other.
func (p valuePairs) same(one, other chainValue) bool {
	if !p.work.more() || one.sort != other.sort || one.class != other.class || one.rule != other.rule || one.outside != other.outside ||
		one.sort != unknownValue && one.text != other.text || len(one.items) != len(other.items) || len(one.types) != len(other.types) || len(one.sides) != len(other.sides) {
		return false
	}
	if len(one.items) != 0 {
		both := [2]*chainArgument{&one.items[0], &other.items[0]}
		if both[0] == both[1] || p.alike[both] {
			return true
		}
		for i, item := range one.items {
			if item.name != other.items[i].name || !p.same(item.value, other.items[i].value) {
				return false
			}
		}
		p.alike[both] = true
	}
	return slices.EqualFunc(one.types, other.types, p.same)
}

// eitherOne is the class of a list with the two values of a ? b : c.
const eitherOne = "either"

// here comes before the name of a property in the scope of a function that sets
// it.
const here = "here "

// otherPairs is the name of the pairs in a list that the file does not show, as
// after options.merge(a: 1).
const otherPairs = "**"

// otherItems is the name of values in a list or in a call that the file does not
// show, not even how many there are.
const otherItems = "*"

const (
	deepestChain  = 100     // How deep expressions in each other are followed at once.
	longestValues = 256     // This many values of one list are kept.
	largestList   = 1000    // A list with more values, also in its lists, is not followed.
	mostCopies    = 1 << 18 // This many values of lists are copied in one file.
	mostReadings  = 8       // How often a file is read at most.
)

// A chainPart waits because it is too deep inside of others.
type chainPart struct {
	tokens   []chainToken
	from, to int
	scopes   []chainScope
	class    string
}

type chainScope struct {
	names  map[string]*chainVariable
	closed bool // Names of the scopes around it are not known in it.
}

// chainReader has what the readers of the two languages share.
type chainReader struct {
	work     *parseWork
	language string
	source   string
	tokens   []chainToken
	at, end  int
	depth    int
	quiet    bool // Not yet the last time.
	waiting  bool // In a part that runs when all others are over, as with defer.
	late     bool // In a part that has waited, when the names around it have their last value.
	scopes   []chainScope
	changed  []chainChange
	touched  []*chainVariable // Those that changed in the loops around this place,
	since    int              // and where the innermost loop starts in them. Below zero is no loop.
	setsOf   map[variableName][]chainSet
	marks    []chainMark
	out      *chainOut       // The loop around this place, when it runs at least once.
	whole    bool            // Statements are read one after the other, and not inside of another one.
	parts    int             // To number the parts, functions and loops.
	turnOf   int             // Which of its values a name with several has. Zero is none of them.
	most     int             // How many values one name has at most.
	valuesAt map[int]bool    // Where values stand that a name can have.
	used     []chainUse      // The values that are used, in the order in which they are.
	sidesAt  map[int]bool    // Where those of them are that count there,
	foundAt  map[int]bool    // and where the findings do.
	said     map[string]bool // If a text can say something, for all readings of the file.
	usually  bool            // A parameter gets values that can stay unused.
	outside  *outsideNames
	chainPlace
	called  int // How many methods of the file were called so far.
	copies  int
	later   []chainPart
	class   string          // The class that this place is in.
	defined map[string]bool // Names of classes that the file has itself.
	keptValues
	collected keptValues          // What this time collects, for the next one.
	above     map[string][]string // For each type, those that it comes from.

	limit    int
	breaks   []int
	found    []engine.Observation // Those that count.
	listed   []engine.Observation // The others.
	known    map[lineRule]bool
	names    []namedMethod
	tls      *tlsReader
	overflow bool
}

type lineRule struct {
	line int
	rule sourceRule
}

func newChainReader(ctx context.Context, content []byte, language string, limit int) chainReader {
	work := &parseWork{ctx: ctx}
	return chainReader{
		work: work, outside: outsideOf(ctx), language: language, source: string(content), limit: limit, known: map[lineRule]bool{},
		defined: map[string]bool{}, valuesAt: map[int]bool{}, sidesAt: map[int]bool{}, foundAt: map[int]bool{},
		tls: &tlsReader{method: language, content: content, limit: limit, known: map[tlsFinding]bool{}, at: map[tlsFinding]int{},
			added: map[[2]string]bool{}, sourceCursor: sourceCursor{language: language, work: work}},
	}
}

// readAll reads the tokens of a file, and calls ready before each time. The last
// time comes when two others in a row have found the same.
func (r *chainReader) readAll(tokens []chainToken, ready func(), read, deeper func()) {
	r.collected = newKeptValues()
	for number, last := 1, false; r.work.more(); number++ {
		r.keptValues, r.collected = r.collected, newKeptValues()
		r.quiet, r.late, r.class, r.depth, r.copies, r.called = !last, false, "", 0, 0, 0
		r.scopes, r.changed, r.marks, r.whole, r.chainPlace, r.above = nil, nil, nil, true, chainPlace{}, map[string][]string{}
		r.touched, r.since, r.setsOf = nil, -1, make(map[variableName][]chainSet, len(r.sets))
		for _, one := range r.sets {
			r.setsOf[one.name] = append(r.setsOf[one.name], one)
		}
		r.tokens, r.at, r.end = tokens, 0, len(tokens)
		ready()
		r.open(true)
		read()
		r.deeper(deeper)
		if last {
			return
		}
		r.fromOutside()
		r.fromHeirs()
		slices.SortStableFunc(r.collected.sets, func(a, b chainSet) int { return a.at - b.at })
		slices.Sort(r.collected.calls)
		r.collected.calls = slices.Compact(r.collected.calls)
		if number >= mostReadings/2 { // Something comes and goes, so all that was found counts.
			r.addBefore()
		}
		if last = number > 1 && r.settled(r.collected, r.keptValues); !last && number == mostReadings-1 {
			last = true
			r.collected.forget()
		}
	}
}

// addBefore adds what the time before has found to what this one has. A value
// that is not the same in both is not known.
func (r *chainReader) addBefore() {
	now, before := r.collected, r.keptValues
	for _, both := range [][2]map[string]*chainVariable{{now.fields, before.fields}, {now.methods, before.methods}, {now.types, before.types}, {now.outer, before.outer}, {now.passed, before.passed}} {
		for name, one := range both[1] {
			if known := both[0][name]; known != nil {
				known.value = r.joined(known.value, one.value)
			} else {
				both[0][name] = one
			}
		}
	}
	for name, value := range before.mixed {
		if known, found := now.mixed[name]; found {
			value = r.joined(known, value)
		}
		now.mixed[name] = value
	}
	pairs := valuePairs{r.work, map[[2]*chainArgument]bool{}}
	for _, one := range before.sets {
		first := sort.Search(len(now.sets), func(i int) bool { return now.sets[i].at >= one.at })
		found := false
		for ; first < len(now.sets) && now.sets[first].at == one.at && !found; first++ {
			found = now.sets[first].name == one.name && pairs.same(now.sets[first].value, one.value)
		}
		if !found {
			r.collected.sets = append(r.collected.sets, one)
		}
	}
	slices.SortStableFunc(r.collected.sets, func(a, b chainSet) int { return a.at - b.at })
	r.collected.calls = append(r.collected.calls, before.calls...)
	slices.Sort(r.collected.calls)
	r.collected.calls = slices.Compact(r.collected.calls)
}

// forget is for a file where each time finds something else. Then only that is
// known which the place itself says.
func (k keptValues) forget() {
	for _, names := range []map[string]*chainVariable{k.fields, k.methods, k.passed} {
		for _, one := range names {
			one.value = chainValue{start: one.value.start}
		}
	}
	for name, value := range k.mixed {
		k.mixed[name] = chainValue{start: value.start}
	}
	for i, one := range k.sets {
		k.sets[i].value = chainValue{start: one.value.start}
	}
}

// fromOutside adds what properties get from outside of their class.
func (r *chainReader) fromOutside() {
	if len(r.collected.outer) == 0 {
		return
	}
	for key, known := range r.collected.fields {
		if r.collected.fixed[key] {
			continue
		}
		for _, name := range []string{key, key[max(0, strings.LastIndexByte(key, '.')):]} { // Maker.bits and .bits
			if set := r.collected.outer[name]; set != nil {
				known.value = r.joined(known.value, set.value)
			}
		}
	}
}

// ancestors are the types that a type comes from, the nearest ones first.
func (k keptValues) ancestors(class string) []string {
	all := []string{class}
	for at := 0; at < len(all); at++ {
		for _, base := range k.bases[all[at]] {
			if len(all) <= mostAncestors && !slices.Contains(all, base) {
				all = append(all, base)
			}
		}
	}
	return all[1:]
}

// from are the types that a type comes from, as the time before found them.
func (r *chainReader) from(class string) []string {
	if len(r.bases[class]) == 0 {
		return nil
	}
	above, known := r.above[class]
	if !known {
		above = r.ancestors(class)
		r.above[class] = above
	}
	return above
}

// comesFrom keeps that a type comes from another one.
func (r *chainReader) comesFrom(class, base string) {
	if known := r.collected.bases[class]; r.quiet && base != class && len(known) < mostAncestors && !slices.Contains(known, base) {
		r.collected.bases[class] = append(known, base)
	}
}

// mostAncestors is how many types one can come from, as far as they are followed.
const mostAncestors = 32

// fromHeirs adds what a type has in place of the properties and the functions of
// those that it comes from. What they do can use the one or the other.
func (r *chainReader) fromHeirs() {
	k := r.collected
	if len(k.bases) == 0 {
		return
	}
	names := map[string]bool{}
	for _, known := range []map[string]*chainVariable{k.fields, k.methods, k.types} {
		for name := range known {
			names[strings.TrimSuffix(name, "()")] = true
		}
	}
	above := map[string][]string{}
	for _, name := range slices.Sorted(maps.Keys(names)) {
		dot := strings.IndexAny(name, "#@") // A#name and A@name in Ruby, where a constant is not replaced.
		if dot < 0 && r.language == "swift" {
			dot = strings.LastIndexByte(name, '.')
		}
		if dot <= 0 || len(k.bases[name[:dot]]) == 0 || !r.work.more() {
			continue
		}
		class := name[:dot]
		if above[class] == nil {
			above[class] = k.ancestors(class)
		}
		value := chainValue{}
		for _, one := range []*chainVariable{k.types[name], k.types[name+"()"], k.methods[name], k.fields[name]} {
			if one != nil && one.value.sort != unknownValue {
				value = one.value
			}
		}
		for _, one := range above[class] {
			for _, known := range []*chainVariable{k.fields[one+name[dot:]], k.methods[one+name[dot:]]} {
				if known == nil {
					continue
				}
				if known.value = r.joined(known.value, value); name[dot] == '@' { // It is the same variable of one object.
					k.fields[name].value = r.joined(k.fields[name].value, known.value)
				}
			}
		}
	}
}

func (r *chainReader) peek() chainToken {
	if r.at < r.end {
		return r.tokens[r.at]
	}
	return chainToken{breaks: true, start: len(r.source)}
}

// after is a later token: 0 is the next one.
func (r *chainReader) after(number int) chainToken {
	if at := r.at + number; at < r.end {
		return r.tokens[at]
	}
	return chainToken{breaks: true, start: len(r.source)}
}

func (r *chainReader) next() chainToken {
	token := r.peek()
	if token.kind != endChain {
		r.at++
	}
	return token
}

func (r *chainReader) accept(sign string) bool {
	if r.peek().sign(sign) {
		r.at++
		return true
	}
	return false
}

// within reads the tokens from one place to another with the given function.
func (r *chainReader) within(from, to int, read func()) {
	end := r.end
	r.at, r.end = from, max(from, min(to, end))
	read()
	r.at, r.end = r.end, end
}

// inside reads what is between a bracket, or a word such as do, and its end.
func (r *chainReader) inside(open chainToken, read func()) {
	r.within(r.at, open.pair, read)
	r.at = min(r.at+1, r.end)
}

// inText reads the code in a text.
func (r *chainReader) inText(token chainToken, read func()) {
	if len(token.inside) == 0 {
		return
	}
	tokens, at, end := r.tokens, r.at, r.end
	r.tokens, r.at, r.end = token.inside, 0, len(token.inside)
	read()
	r.tokens, r.at, r.end = tokens, at, end
}

// tooDeep keeps a part for later when it is too deep inside of others. It says
// if it did.
func (r *chainReader) tooDeep() bool {
	if r.depth <= deepestChain {
		return false
	}
	token := r.next()
	if token.pair >= r.at {
		scopes := r.scopes[max(0, len(r.scopes)-deepestChain):] // Names from further out are not known there.
		r.later = append(r.later, chainPart{r.tokens, r.at, min(token.pair, r.end), slices.Clone(scopes), r.class})
		r.at = min(token.pair+1, r.end)
	}
	return true
}

// deeper reads the parts that wait.
func (r *chainReader) deeper(read func()) {
	for len(r.later) != 0 && r.work.more() {
		part := r.later[len(r.later)-1]
		r.later = r.later[:len(r.later)-1]
		r.tokens, r.scopes, r.class, r.depth, r.marks, r.changed, r.whole = part.tokens, part.scopes, part.class, 0, nil, nil, true
		r.touched, r.since = nil, -1
		r.chainPlace, r.late, r.end = r.newFunction(), true, len(r.tokens)
		r.within(part.from, part.to, read)
	}
}

func (r *chainReader) newFunction() chainPlace {
	number := r.number()
	return chainPlace{function: number, block: number}
}

// apart reads a part that can run at any time, such as a function.
func (r *chainReader) apart(read func()) {
	marks, whole, place, changed, out := r.marks, r.whole, r.chainPlace, len(r.changed), r.out
	r.marks, r.whole, r.chainPlace, r.out = nil, true, r.newFunction(), nil
	read()
	r.marks, r.whole, r.chainPlace, r.changed, r.out = marks, whole, place, r.changed[:min(changed, len(r.changed))], out
}

// afterwards is apart for a part that runs when all others are over, as with
// defer. The names around it do not have its values yet.
func (r *chainReader) afterwards(read func()) {
	waiting, mark := r.waiting, len(r.changed)
	r.waiting = true
	r.apart(func() {
		r.marks = append(r.marks, chainMark{at: mark, from: mark, part: r.number(), loop: r.loop})
		read()
		r.back(mark)
	})
	r.waiting = waiting
}

// one reads one statement.
func (r *chainReader) one(read func() chainValue) chainValue {
	mark, whole := len(r.changed), r.whole
	r.whole = false
	value := read()
	r.whole = whole
	r.settle(mark)
	return value
}

func (r *chainReader) open(closed bool) {
	r.scopes = append(r.scopes, chainScope{names: map[string]*chainVariable{}, closed: closed})
}

func (r *chainReader) close() { r.scopes = r.scopes[:len(r.scopes)-1] }

// variable finds a name in the scopes around this place.
func (r *chainReader) variable(name string) *chainVariable {
	for i := len(r.scopes) - 1; i >= 0; i-- {
		if known := r.scopes[i].names[name]; known != nil {
			return known
		}
		if r.scopes[i].closed {
			return nil
		}
	}
	return nil
}

// number gives a new number for a part, a function or a loop.
func (r *chainReader) number() int {
	r.parts++
	return r.parts
}

// place is where the last word that was read starts.
func (r *chainReader) place() int {
	if r.at > 0 && r.at <= len(r.tokens) {
		return r.tokens[r.at-1].start
	}
	return 0
}

// declare makes a new name in the scope of this place.
func (r *chainReader) declare(name string, value chainValue) *chainVariable {
	value.variable, value.partOf = nil, nil
	made := &chainVariable{value: value, name: variableName{r.place(), name}, chainPlace: r.chainPlace, called: r.called}
	if mixed, found := r.mixed[made.name]; found && value.sort != unknownValue {
		made.value = r.joined(value, mixed)
	}
	r.scopes[len(r.scopes)-1].names[name] = made
	return made
}

// set gives a name a value. It is declared when no scope has it.
func (r *chainReader) set(name string, value chainValue) {
	known := r.variable(name)
	if known == nil {
		known = r.declare(name, chainValue{})
		known.empty = true
	}
	r.put(known, value)
}

// put gives a variable another value. When a function in this one sets it too,
// or uses it, only what all its values have in common is known.
func (r *chainReader) put(known *chainVariable, value chainValue) {
	value.variable, value.partOf = nil, nil
	if known.kept {
		r.setField(known.field, value)
		return
	}
	if known.function != r.function || known.shared {
		if known.empty {
			known.shared = true
		} else if r.quiet && !r.waiting {
			before, found := r.collected.mixed[known.name]
			if !found {
				before = known.value
			}
			r.collected.mixed[known.name] = r.joined(before, value)
		}
	}
	if r.quiet && known.loop != r.loop {
		r.collected.sets = append(r.collected.sets, chainSet{r.place(), known.name, value})
	}
	if mixed, found := r.mixed[known.name]; found {
		value = r.joined(value, mixed)
	}
	if known.field != "" {
		r.keep(r.collected.fields, known.field, value)
	}
	r.note(known, value)
}

// setField gives a property a value. Up to the end of this function, that is what it
// has, if no other method of the file can have changed it.
func (r *chainReader) setField(field string, value chainValue) {
	r.keep(r.collected.fields, field, value)
	name := here + field
	known := r.variable(name)
	switch before := r.fields[field]; {
	case known == nil:
		known = r.declare(name, r.holds(before))
		known.empty = before == nil
	case known.called != r.called:
		known.value = chainValue{}
	}
	r.put(known, value)
}

// fieldAt finds what a property has at this place.
func (r *chainReader) fieldAt(field string) *chainVariable {
	if known := r.variable(here + field); known != nil && known.called == r.called && known.value.sort != unknownValue {
		return known
	}
	known := r.fields[field]
	if known != nil {
		r.stand(known.value.sides)
	}
	return known
}

// note keeps the value before, and gives the new one.
func (r *chainReader) note(known *chainVariable, value chainValue) {
	r.changed = append(r.changed, chainChange{variable: known, before: known.value, had: !known.empty})
	if r.since >= 0 {
		r.touched = append(r.touched, known)
	}
	known.changes, known.empty, known.called = known.changes || !known.empty, false, r.called
	if known.value = value; value.sort == unknownValue {
		known.value = known.kind
	}
}

// holds is what a variable has at this place, as far as it is known.
func (r *chainReader) holds(known *chainVariable) chainValue {
	if known == nil {
		return chainValue{}
	}
	if known.block != r.block && !known.kept {
		if known.shared = true; r.late && known.changes {
			return known.kind
		}
	}
	r.stand(known.value.sides)
	r.uses(known.value)
	return known.value
}

// callsOwn is for the call of something in the file that can set a property.
func (r *chainReader) callsOwn() {
	r.called++
	if r.quiet {
		r.collected.calls = append(r.collected.calls, r.place())
	}
}

// again reads a part that can run several times, up to the given place. What it
// sets can be there when it starts.
func (r *chainReader) again(to int, read func()) {
	loop, since, out := r.loop, r.since, r.out
	r.loop = r.number()
	defer func() { r.out = out }()
	if first, _ := slices.BinarySearch(r.calls, r.peek().start); first < len(r.calls) && r.calls[first] < to {
		r.called++ // A method that it calls can have set a property the time before.
	}
	inside := setsBetween(r.sets, r.peek().start, to)
	r.since = -1
	changed := r.touched[max(since, 0):] // The loop around this one has seen the others already.
	if since < 0 {
		changed = r.visible(len(inside))
	}
	if len(changed) >= len(inside) {
		for i := range inside {
			r.getsAgain(r.variable(inside[i].name.name), inside[i:i+1])
		}
	} else {
		for _, known := range changed {
			if known.joined != r.loop {
				known.joined = r.loop
				r.getsAgain(known, setsBetween(r.setsOf[known.name], r.peek().start, to))
			}
		}
	}
	r.since = len(r.touched)
	read()
	if r.loop, r.since = loop, since; since < 0 {
		r.touched = r.touched[:0]
	}
}

// visible are the variables that this place knows, or some of them when there are
// more than enough.
func (r *chainReader) visible(enough int) (all []*chainVariable) {
	for i := len(r.scopes) - 1; i >= 0 && len(all) < enough; i-- {
		for _, known := range r.scopes[i].names {
			if all = append(all, known); len(all) == enough {
				break
			}
		}
		if r.scopes[i].closed {
			break
		}
	}
	return all
}

// setsBetween are the values that come between two places.
func setsBetween(sets []chainSet, from, to int) []chainSet {
	first := sort.Search(len(sets), func(i int) bool { return sets[i].at >= from })
	last := sort.Search(len(sets), func(i int) bool { return sets[i].at >= to })
	return sets[first:max(first, last)]
}

// getsAgain joins a variable with the values that a loop gives it.
func (r *chainReader) getsAgain(known *chainVariable, sets []chainSet) {
	if known == nil || known.empty || len(sets) == 0 || sets[0].name != known.name ||
		known.value.sort == unknownValue && known.value.class == "" && known.value.text != "self" { // Then nothing can get less known.
		return
	}
	value := known.value
	for i, one := range sets {
		if value = r.joined(value, one.value); value.sort == unknownValue || !r.work.more() {
			break
		}
		if i == mostInLoop {
			value = chainValue{}
			break
		}
	}
	value.grows = true
	r.note(known, value)
}

// mostInLoop is how many values one variable can get in a loop until nothing
// counts as known any more.
const mostInLoop = 256

// ends is where the part ends that a bracket or a word starts.
func (r *chainReader) ends(open chainToken) int {
	if open.pair > 0 && open.pair < len(r.tokens) {
		return r.tokens[open.pair].start
	}
	return len(r.source)
}

// keep gives a name for the whole file a value. When it gets several, only what
// they have in common is known, since the order of the places says nothing.
func (r *chainReader) keep(names map[string]*chainVariable, name string, value chainValue) {
	if !r.quiet {
		return
	}
	value.variable, value.partOf = nil, nil
	if known := names[name]; known != nil {
		known.value = r.joined(known.value, value)
		return
	}
	names[name] = &chainVariable{value: value, kept: true, field: name}
}

// same says if two values are known and are the same.
func (v chainValue) same(other chainValue) bool {
	if v.sort != other.sort || v.sort == unknownValue || v.text != other.text || v.class != other.class || v.rule != other.rule || v.size != other.size ||
		len(v.items) != len(other.items) || len(v.types) != len(other.types) {
		return false
	}
	if len(v.items) != 0 && &v.items[0] == &other.items[0] {
		return true
	}
	for i, one := range v.items {
		if one.name != other.items[i].name || !one.value.same(other.items[i].value) {
			return false
		}
	}
	for i, one := range v.types {
		if !one.same(other.types[i]) {
			return false
		}
	}
	return true
}

// common is what two values have in common. Nothing at all, as in key = nil, is
// no value that a call could use.
func (r *chainReader) common(one, other chainValue) chainValue {
	switch {
	case one.sort == nilValue:
		return other
	case other.sort == nilValue || one.same(other):
		return one
	case one.sort != other.sort || one.class != other.class:
	case one.sort == numberValue: // Still a number.
		return chainValue{sort: numberValue, start: one.start}
	case one.sort == objectValue:
		if one.rule.bits != other.rule.bits {
			one.rule.bits, other.rule.bits = 0, 0
		}
		if one.rule.parameter != other.rule.parameter {
			one.rule.parameter, other.rule.parameter = "", ""
		}
		if one.rule == other.rule && one.text == other.text {
			return one
		}
		if one.class == "key" { // Still a key.
			return madeObject("key", sourceRule{}, one.start)
		}
	case one.sort == listValue && one.class == "":
		return r.joinedLists(one, other)
	}
	return chainValue{}
}

// joinedLists gives the pairs that both lists have. The value of the others is
// not known.
func (r *chainReader) joinedLists(one, other chainValue) chainValue {
	alike := func(a, b chainArgument) bool { return a.name == b.name }
	if slices.EqualFunc(one.items, other.items, alike) {
		items := make([]chainArgument, len(one.items))
		for i, item := range one.items {
			items[i] = chainArgument{item.name, r.joined(item.value, other.items[i].value), item.quoted}
		}
		return r.copied(one.start, items)
	}
	values := make(map[string]chainValue, len(other.items))
	for _, item := range other.items {
		if item.name == "" {
			return chainValue{}
		}
		values[item.name] = item.value
	}
	items := make([]chainArgument, 0, len(one.items))
	for _, item := range one.items {
		if item.name == "" {
			return chainValue{}
		}
		value, found := values[item.name]
		if delete(values, item.name); found {
			value = r.joined(item.value, value)
		}
		items = append(items, chainArgument{item.name, value, item.quoted})
	}
	for _, item := range other.items {
		if _, found := values[item.name]; found {
			items = append(items, chainArgument{name: item.name})
		}
	}
	return r.copied(one.start, items)
}

// listOf makes a list. One that is very large is not followed.
func listOf(start int, items []chainArgument) chainValue {
	value := chainValue{sort: listValue, start: start, items: items, size: len(items)}
	for _, one := range items {
		value.size += one.value.size
	}
	if value.size > largestList {
		return chainValue{start: start}
	}
	return value
}

// copied is listOf for values that the file does not write out here, so there
// can be many more of them than the file is long.
func (r *chainReader) copied(start int, items []chainArgument) chainValue {
	if r.copies += len(items); r.copies > mostCopies {
		return chainValue{start: start}
	}
	return listOf(start, items)
}

// eachOf is what is known of each value in a list.
func (r *chainReader) eachOf(list chainValue) chainValue {
	if list.sort != listValue || list.class != "" || len(list.items) == 0 {
		return chainValue{}
	}
	value := list.items[0].value
	for _, one := range list.items {
		if value = r.joined(value, one.value); one.name != "" {
			return chainValue{}
		}
	}
	return value
}

// with is a list with some pairs, in place of those that have the same name.
func (r *chainReader) with(list chainValue, pairs ...chainArgument) chainValue {
	items := slices.Clone(list.items)
	places := map[string]int{}
	if len(pairs) > 1 {
		for i, one := range items {
			places[one.name] = i
		}
	}
	for _, one := range pairs {
		one.value.variable, one.value.partOf = nil, nil
		at, found := places[one.name]
		if len(pairs) == 1 {
			at = slices.IndexFunc(items, func(item chainArgument) bool { return item.name == one.name })
			found = at >= 0
		}
		switch {
		case one.name == otherPairs: // Any of those before it can be another one.
			for i := range items {
				items[i].value = chainValue{}
			}
			if !found {
				places[one.name] = len(items)
				items = append(items, one)
			}
		case found && one.name != "":
			items[at] = one
		case len(items) >= longestValues:
			return chainValue{start: list.start}
		default:
			places[one.name] = len(items)
			items = append(items, one)
		}
	}
	return r.copied(list.start, items)
}

// maybe reads a part that may not run. After it, only that is known which is
// true with it and without it.
func (r *chainReader) maybe(read func()) {
	depth, mark, whole := len(r.marks), len(r.changed), r.whole
	r.marks = append(r.marks, chainMark{at: mark, from: mark, part: r.number(), loop: r.loop})
	r.whole = true
	read()
	last := chainMark{at: mark, from: mark}
	if depth < len(r.marks) {
		last, r.marks = r.marks[depth], r.marks[:depth]
	}
	r.whole = whole
	if r.endOf(last); last.never || last.covers && last.gone && !last.stops && len(last.left) == last.count {
		r.leaves() // None of the parts has an end.
	}
	if depth == 0 {
		r.changed = r.changed[:min(mark, len(r.changed))]
	}
}

// maybeAgain is maybe for all that a loop has in it, where continue goes on
// after it.
func (r *chainReader) maybeAgain(read func()) {
	r.maybe(func() {
		r.marks[len(r.marks)-1].loops = true
		read()
	})
}

// leaves is for a statement such as return, after which nothing in this part
// runs. What the part has set by then is not there after the others.
func (r *chainReader) leaves() {
	if len(r.marks) != 0 {
		if top := &r.marks[len(r.marks)-1]; !top.loops && top.loop == r.loop {
			top.gone = true
		}
	}
}

// surely says that one of the parts from here on runs in any case.
func (r *chainReader) surely() {
	if len(r.marks) != 0 {
		r.marks[len(r.marks)-1].covers = true
	}
}

// Of more parts with a rescue, or ways out of a loop, all values are joined.
const (
	mostRescues = 32
	mostOuts    = 16
	mostAtOut   = 256 // Names that change in such a loop.
)

// rescues is for a rescue: the part before it can have stopped at any place.
func (r *chainReader) rescues() {
	if len(r.marks) == 0 {
		return
	}
	top := &r.marks[len(r.marks)-1]
	if top.stops || top.count >= mostRescues {
		r.stops(top.at)
		return
	}
	first := top.count == 0
	if first {
		r.firstChanges(top.at, func(change chainChange) {
			top.broken = append(top.broken, chainSaved{change.variable, change.variable.value})
		})
		r.stops(top.at)
		for i := range top.broken {
			one := &top.broken[i]
			one.value, one.known.value = one.known.value, one.value
		}
	}
	covers := top.covers || top.loop == r.loop
	r.turn(partTurn)
	top.covers = covers
	for _, one := range top.broken {
		r.note(one.known, one.value)
	}
}

// rescuedElse is for the else after a rescue, which goes on after the first part.
func (r *chainReader) rescuedElse() {
	if len(r.marks) == 0 {
		return
	}
	top := &r.marks[len(r.marks)-1]
	if top.stops || top.left[0] {
		return
	}
	covers := top.covers
	r.turn(partTurn)
	top.covers = covers
	for _, one := range top.broken {
		if ends := top.ends[one.known]; len(ends) != 0 && ends[0].part == 0 {
			top.ends[one.known] = ends[1:]
			r.note(one.known, ends[0].value)
		}
	}
	if top.left == nil {
		top.left = map[int]bool{}
	}
	top.left[0] = true
}

// ensures is for the last part, which runs in any case.
func (r *chainReader) ensures() {
	if len(r.marks) == 0 {
		return
	}
	top := &r.marks[len(r.marks)-1]
	if top.stops {
		r.stops(top.at)
		r.leave(top.at)
	} else {
		var broken []chainSaved
		if top.count == 0 {
			r.firstChanges(top.at, func(change chainChange) {
				broken = append(broken, chainSaved{change.variable, change.variable.value})
			})
			r.stops(top.at)
			for i := range broken {
				one := &broken[i]
				one.value, one.known.value = one.known.value, one.value
			}
		} else {
			broken = top.broken
		}
		top.covers = top.covers || top.loop == r.loop
		r.endOf(*top)
		top.never = top.covers && top.gone && len(top.left) == top.count
		top.after = make([]chainSaved, len(broken))
		for i, one := range broken {
			top.after[i] = chainSaved{one.known, one.known.value}
		}
		top.at = len(r.changed)
		for _, one := range broken { // It also runs when an error comes.
			r.note(one.known, r.joined(one.value, one.known.value))
		}
	}
	top.sure, top.gone, top.count, top.ends, top.left, top.part = true, false, 0, nil, nil, r.number()
	top.from = len(r.changed)
}

// once reads a loop that runs at least once. After it, only that is there which
// a name has at one of the places where the loop ends.
func (r *chainReader) once(to int, turns bool, read func()) {
	r.maybe(func() {
		out := &chainOut{from: len(r.changed), turns: turns}
		r.again(to, func() {
			out.loop, out.outer = r.loop, r.out
			r.out = out
			if read(); turns {
				r.out = out
				r.leavesLoop(false)
			}
		})
		if len(r.marks) != 0 {
			r.marks[len(r.marks)-1].out = out
		}
	})
}

// leavesLoop keeps what the names have where a loop ends, or where its next turn
// can come.
func (r *chainReader) leavesLoop(next bool) {
	out := r.out
	if out == nil || out.loop != r.loop || out.over || next && !out.turns {
		return
	}
	if out.count == mostOuts {
		out.over = true
		return
	}
	names := 0
	r.firstChanges(out.from, func(change chainChange) {
		if names++; names > mostAtOut {
			out.over = true
			return
		}
		if out.values == nil {
			out.values = map[*chainVariable][]chainEnd{}
		}
		out.values[change.variable] = append(out.values[change.variable], chainEnd{out.count, change.variable.value})
	})
	out.count++
}

// afterLoop gives each name what it has at the ends of the loop.
func (r *chainReader) afterLoop(top chainMark) {
	r.firstChanges(top.from, func(change chainChange) {
		known, ends := change.variable, top.out.values[change.variable]
		if known.value.sort == listValue || change.before.sort == listValue {
			r.joinBefore(change)
			return
		}
		var values []chainValue
		if len(ends) < top.out.count && change.had {
			values = append(values, change.before)
		}
		for _, end := range ends {
			values = append(values, end.value)
		}
		if len(values) == 0 {
			return
		}
		if known.value = r.parted(values...); known.value.sort == unknownValue && known.value.sides == nil {
			known.value = known.kind
		}
	})
}

// stops joins the values since then with all those that were there in between.
func (r *chainReader) stops(mark int) {
	for _, change := range r.changed[min(mark, len(r.changed)):] {
		known := change.variable
		if change.had {
			known.value = r.joined(change.before, known.value)
		}
		if change.between != nil {
			known.value = r.joined(*change.between, known.value)
		}
		if known.value.sort == unknownValue {
			known.value = known.kind
		}
	}
}

// always is for the end of the condition, which runs in any case.
func (r *chainReader) always() {
	if len(r.marks) != 0 {
		top := &r.marks[len(r.marks)-1]
		top.from, top.at, top.part, top.gone = len(r.changed), len(r.changed), r.number(), false
	}
}

// How another part starts.
type chainTurn byte

const (
	partTurn  chainTurn = iota // elsif, where it can be that none of them runs.
	caseTurn                   // The same with when, where nothing stands before the first one.
	elseTurn                   // One of the parts runs in any case.
	stopsTurn                  // An else that belongs to nothing: all values are joined.
)

// turn is for a word such as else, where another part starts in place of the one
// before it. There, each name has the value from before both.
func (r *chainReader) turn(kind chainTurn) {
	if len(r.marks) == 0 {
		return
	}
	type fall struct {
		known *chainVariable
		value chainValue
	}
	var fallen []fall
	top := &r.marks[len(r.marks)-1]
	if top.stops = top.stops || kind == stopsTurn; top.stops {
		r.leave(top.at)
	} else {
		if first := kind == caseTurn && !top.begun; !first {
			r.firstChanges(top.at, func(change chainChange) {
				known := change.variable
				if change.before.sort == listValue || known.value.sort == listValue { // Another name can have the same list.
					r.joinBefore(change)
					return
				}
				if top.falls {
					fallen = append(fallen, fall{known, known.value})
				} else if !top.gone {
					if top.ends == nil {
						top.ends = map[*chainVariable][]chainEnd{}
					}
					top.ends[known] = append(top.ends[known], chainEnd{top.count, known.value})
				}
				known.value, known.empty = change.before, !change.had
			})
			if top.gone || top.falls {
				if top.left == nil {
					top.left = map[int]bool{}
				}
				top.left[top.count] = true
			}
			top.count++
		}
		top.begun = top.begun || kind == caseTurn
		top.covers = kind == elseTurn
	}
	top.gone, top.falls = false, false
	top.at, top.part = len(r.changed), r.number()
	for _, one := range fallen {
		r.note(one.known, r.parted(one.known.value, one.value))
	}
}

// back gives all names the value from before a part that has no end.
func (r *chainReader) back(mark int) {
	r.firstChanges(mark, func(change chainChange) {
		if known := change.variable; change.before.sort == listValue || known.value.sort == listValue {
			r.joinBefore(change)
		} else {
			known.value, known.empty = change.before, !change.had
		}
	})
}

// endOf is what a name has after all parts: the value of one of them, or that
// from before.
func (r *chainReader) endOf(top chainMark) {
	if top.sure {
		number := r.number()
		for _, change := range r.changed[min(top.from, len(r.changed)):] {
			change.variable.seen = number
		}
		for _, one := range top.after {
			if one.known.seen != number {
				one.known.value = one.value
			}
		}
		return
	}
	if top.out != nil && !top.out.over && top.out.count != 0 {
		r.afterLoop(top)
		return
	}
	if top.covers && top.count == 0 && !top.stops && !top.gone {
		return
	}
	if top.stops || top.count == 0 {
		if top.gone && !top.stops {
			r.back(top.at)
		} else {
			r.leave(top.at)
		}
		return
	}
	r.firstChanges(top.from, func(change chainChange) {
		known := change.variable
		ends := top.ends[known]
		if len(ends) == 0 && known.value.sort == listValue || change.before.sort == listValue {
			r.joinBefore(change)
			return
		}
		var values []chainValue
		before := func() {
			if change.had && len(values) <= mostSides {
				values = append(values, change.before)
			}
		}
		for part := 0; part < top.count && len(ends) != 0 && part <= mostSides; part++ {
			if ends[0].part == part {
				values, ends = append(values, ends[0].value), ends[1:]
			} else if !top.left[part] {
				before()
			}
		}
		for _, end := range ends {
			values = append(values, end.value)
		}
		if len(top.ends[known])+len(top.left) < top.count {
			before()
		}
		if !known.empty && !top.gone {
			values = append(values, known.value)
		}
		if !top.covers {
			before()
		}
		if len(values) == 0 {
			return
		}
		known.empty = false
		if known.value = r.parted(values...); known.value.sort == unknownValue && known.value.sides == nil {
			known.value = known.kind
		}
	})
}

// firstChanges gives the first change of each variable since then.
func (r *chainReader) firstChanges(mark int, read func(change chainChange)) {
	number := r.number()
	for _, change := range r.changed[min(mark, len(r.changed)):] {
		if change.variable.seen != number {
			change.variable.seen = number
			read(change)
		}
	}
}

func (r *chainReader) joinBefore(change chainChange) {
	if known := change.variable; change.had {
		if known.value = r.joined(change.before, known.value); known.value.sort == unknownValue && known.value.sides == nil {
			known.value = known.kind
		}
	}
}

// leave joins the values that changed since then with those before.
func (r *chainReader) leave(mark int) {
	for _, change := range r.changed[min(mark, len(r.changed)):] {
		r.joinBefore(change)
	}
}

// settle is for the end of a statement. Of the changes since then, those are
// enough that a part around it has not noted yet.
func (r *chainReader) settle(mark int) {
	if !r.whole || mark >= len(r.changed) {
		return
	}
	kept := r.changed[:mark]
	if len(r.marks) != 0 {
		part := r.marks[len(r.marks)-1].part
		for _, change := range r.changed[mark:] {
			known := change.variable
			if known.logged != part {
				known.logged, known.loggedAt = part, len(kept)
				kept = append(kept, change)
				continue
			}
			first := &kept[known.loggedAt]
			for _, value := range []*chainValue{&change.before, change.between} {
				if value == nil || value == &change.before && !change.had {
					continue
				}
				if first.between != nil {
					joined := r.joined(*first.between, *value)
					value = &joined
				}
				first.between = value
			}
		}
	}
	clear(r.changed[len(kept):])
	r.changed = kept
}

// add keeps what a call shows. A line has each finding once.
func (r *chainReader) add(start int, rule sourceRule) {
	if r.quiet || rule.result == "" && rule.reason == "" || !r.work.more() {
		return
	}
	r.foundAt[start] = true
	line := 1 + sort.SearchInts(r.breaks, start)
	if key := (lineRule{line, rule}); r.known[key] {
		return
	} else {
		r.known[key] = true
	}
	item := rule.observation(r.language, line)
	if item.Kind == engine.Inventory || item.Kind == engine.Named {
		if len(r.listed) <= r.limit { // One more than there is room for shows that some are left out.
			r.listed = append(r.listed, item)
		}
		return
	}
	if len(r.found) == r.limit {
		r.overflow = true
		return
	}
	r.found = append(r.found, item)
}

// remove takes a finding out again that belongs to one that comes after it.
func (r *chainReader) remove(start int, rule sourceRule) {
	line := 1 + sort.SearchInts(r.breaks, start)
	if key := (lineRule{line, rule}); r.quiet || !r.known[key] {
		return
	} else {
		delete(r.known, key)
	}
	item := rule.observation(r.language, line)
	for _, list := range []*[]engine.Observation{&r.found, &r.listed} {
		for i := len(*list) - 1; i >= 0 && (*list)[i].Line >= line; i-- {
			if one := (*list)[i]; one.Line == line && one.Algorithm == item.Algorithm && one.Purpose == item.Purpose && one.Reason == item.Reason {
				*list = slices.Delete(*list, i, i+1)
				return
			}
		}
	}
}

// named keeps a text that is the name of a method.
func (r *chainReader) named(start int, text string) {
	if r.quiet || len(r.names) > r.limit {
		return
	}
	if rule, known := plainName(text); known {
		r.foundAt[start] = true
		r.names = append(r.names, namedMethod{start: start, text: text, rule: rule})
	}
}

// signLevels gives the signs in each text a number, the first ones the lowest.
func signLevels(lines ...string) map[string]int {
	levels := map[string]int{}
	for i, line := range lines {
		for _, sign := range strings.Fields(line) {
			levels[sign] = i + 1
		}
	}
	return levels
}

// calculated is what a sign gives between two numbers, or between two texts.
func calculated(one chainValue, sign string, other chainValue) chainValue {
	if one.sort == textValue && other.sort == textValue && sign == "+" && !one.grows && !other.grows && len(one.text)+len(other.text) <= longestName {
		return chainValue{sort: textValue, text: one.text + other.text, start: one.start}
	}
	if one.sort != numberValue && other.sort != numberValue || one.sort != numberValue && one.sort != unknownValue || other.sort != numberValue && other.sort != unknownValue {
		return chainValue{start: one.start}
	}
	made := chainValue{sort: numberValue, start: one.start}
	if one.grows || other.grows { // bits *= 2
		return made
	}
	a, failed := strconv.ParseInt(strings.ReplaceAll(one.text, "_", ""), 0, 32)
	b, wrong := strconv.ParseInt(strings.ReplaceAll(other.text, "_", ""), 0, 32)
	if one.sort != other.sort || failed != nil || wrong != nil {
		return made
	}
	result := int64(-1)
	switch {
	case sign == "+":
		result = a + b
	case sign == "-":
		result = a - b
	case sign == "*":
		result = a * b
	case sign == "/" && b > 0:
		result = a / b
	case sign == "<<" && a >= 0 && a < 1<<20 && b >= 0 && b < 32:
		result = a << b
	case sign == "**" && a == 2 && b >= 0 && b < 32:
		result = 1 << b
	}
	if result >= 0 {
		made.text = strconv.FormatInt(result, 10)
	}
	return made
}

// either is what is known of a value that can be one or the other, with its kind
// when only that is known.
func (r *chainReader) either(one, other chainValue) chainValue {
	both := r.joined(one, other)
	if both.sort != unknownValue || both.constant() {
		return both
	}
	for _, value := range []chainValue{one, other} {
		if value.sort == numberValue {
			return chainValue{sort: numberValue, start: one.start, sides: both.sides}
		}
	}
	return chainValue{text: one.text, start: one.start, sides: both.sides}
}

// setting judges a setting for TLS. adds says that it only adds to another.
func (r *chainReader) setting(place tlsPlace, key, owner string, value chainValue, adds bool) {
	if r.quiet || place == noPlace {
		return
	}
	r.tls.key, r.tls.owner = key, owner
	r.tls.judge(place, tlsValuesOf(value, 0), adds)
}

// tlsValuesOf gives a value as the reader of TLS settings knows it.
func tlsValuesOf(value chainValue, depth int) []tlsValue {
	one := tlsValue{text: value.text, quoted: value.sort == textValue && !value.symbol, start: value.start}
	switch value.sort {
	case textValue, memberValue:
	case numberValue:
		one.unclear = value.text == "" // It is a number, but not known which.
	case pathValue:
		parts := strings.Split(value.text, ".")
		if one.text = parts[len(parts)-1]; len(parts) > 1 {
			one.owner = parts[len(parts)-2]
		}
	case listValue:
		if value.class == eitherOne {
			one.unclear = true
			break
		}
		var all []tlsValue
		for _, item := range value.items {
			if depth < 4 {
				all = append(all, tlsValuesOf(item.value, depth+1)...)
			}
		}
		return all
	default:
		one.unclear = true
	}
	return []tlsValue{one}
}

// finish gives all findings of the file.
func (r *chainReader) finish(ctx context.Context) ([]engine.Observation, bool, string) {
	r.tls.settle()
	settings, listed, named := splitInventory(r.tls.found)
	found := append(settings, r.found...)
	if len(found) > r.limit {
		found, r.overflow = found[:r.limit], true
	}
	if usesNewAgreement(found) {
		besideNewMethod(found)
	}
	inventory := append(listed, r.listed...)
	uses, names := finishNames(ctx, []byte(r.source), r.language, r.names, false, slices.Concat(found, inventory, named))
	more, listedNames, _ := splitInventory(uses)
	if room := r.limit - len(found); len(more) > room {
		more, r.overflow = more[:room], true
	}
	found = append(found, more...)
	sort.SliceStable(found, func(i, j int) bool { return found[i].Line < found[j].Line })
	inventory = slices.Concat(withoutOpen(inventory, uses), listedNames, named, names)
	if ctx.Err() != nil {
		return append(found, inventory...), r.overflow, sourceDeadlineGap
	}
	return append(found, inventory...), r.overflow, ""
}

// argumentAt gives the value of an argument by its place or one of its names. One
// that can be among pairs that the file does not show counts as given.
func argumentAt(list []chainArgument, place int, names ...string) (chainValue, bool) {
	number := 0
	for _, one := range list {
		if one.name == otherItems && place >= number {
			return chainValue{}, true
		}
		if one.name == "" {
			if number == place {
				return one.value, true
			}
			number++
		} else if slices.Contains(names, one.name) {
			return one.value, true
		}
	}
	return chainValue{}, len(names) != 0 && slices.ContainsFunc(list, func(one chainArgument) bool { return one.name == otherPairs || one.name == otherItems })
}

// last is the last part of a path, or the text itself.
func (v chainValue) last() string {
	switch v.sort {
	case pathValue:
		return v.text[strings.LastIndexByte(v.text, '.')+1:]
	case textValue, memberValue, numberValue:
		return v.text
	}
	return ""
}

// number is the size that a value gives, or zero.
func (v chainValue) number() int {
	if v.sort != numberValue {
		return 0
	}
	return keySize(v.text)
}

func madeObject(class string, rule sourceRule, start int) chainValue {
	return chainValue{sort: objectValue, class: class, rule: rule, start: start}
}

// forUse is the rule of a key for one of its uses: "signature",
// "key_establishment", "unknown" for encryption, "key_generation" or
// engine.KeyLoading.
func (r sourceRule) forUse(purpose string) sourceRule {
	made := r
	made.purpose = purpose
	if engine.NewMethod(r.algorithm) || r.result != engine.AtRisk {
		return made
	}
	switch purpose {
	case "signature":
		if made.reason = classicalSignature; r.algorithm == "RSA" {
			made.reason = jsRSASignature
		}
	case "key_establishment":
		made.reason = classicalAgreement
	case "key_generation":
		if made.reason = jsKeyGeneration; r.algorithm == "DH" {
			made.purpose, made.reason = "key_establishment", classicalAgreement
		}
	case engine.KeyLoading:
		if made.reason = loadedKey; r.purpose == "signature" {
			made.reason = engine.SigningKeyReason
		}
	default:
		made.reason = classicalEncryption
	}
	return made
}

// The names of the methods that a key can have when the code does not say it.
var anyKey = map[string]sourceRule{
	"signature": cKeySigns, "key_establishment": cKeyAgrees, "unknown": cKeyEncrypts, engine.KeyLoading: cKeyReads, "key_generation": cKeyMadeAs,
}

// hashOf reads the name of a hash, as in SHA256, "sha1" or SHA3_256. old says
// that it is one that is broken.
func hashOf(name string) (rule sourceRule, old, known bool) {
	if len(name) < 2 || len(name) > 32 {
		return sourceRule{}, false, false
	}
	name = strings.ToUpper(strings.ReplaceAll(name, "_", "-"))
	if broken := oldHash(name); broken != "" {
		return hashRule(broken), true, true
	}
	if rules := hashNamed(strings.TrimPrefix(name, "SHA2-")); len(rules) == 1 {
		return rules[0], !rules[0].listed(), true
	}
	return sourceRule{}, false, false
}

// macOf is a MAC with such a hash.
func macOf(name string) (sourceRule, bool) {
	rule, old, known := hashOf(name)
	switch {
	case !known:
		return listed("HMAC", "mac"), false
	case old:
		return atRisk(rule.algorithm, "", "mac", jsLegacyHash), true
	}
	return listed("HMAC-"+rule.algorithm, "mac"), true
}

// tokenMethod reads the method of a JSON Web Token, those with a shared key
// too.
func tokenMethod(name string) (sourceRule, bool) {
	if size, found := strings.CutPrefix(name, "HS"); found && (size == "256" || size == "384" || size == "512") {
		return listed("HMAC-SHA-"+size, "mac"), true
	}
	return jwtMethod(name)
}

// hasAny is a quick test before a file is read.
func hasAny(content []byte, parts [][]byte) bool {
	return slices.ContainsFunc(parts, func(part []byte) bool { return bytes.Contains(content, part) })
}
