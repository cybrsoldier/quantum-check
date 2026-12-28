// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"context"
	"slices"
	"sort"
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
// Each file is read twice. The first time only collects what is kept, since a
// method can use what a later line sets. The second time gives the findings.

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
	start    int
	variable *chainVariable // Where it is kept.
}

// A chainArgument is a value in a call or in a list, with its name if it has
// one.
type chainArgument struct {
	name  string
	value chainValue
}

type chainVariable struct {
	value   chainValue
	several bool // Places that say nothing about each other give it more than one.
}

// A chainChange is a value that a variable had before.
type chainChange struct {
	variable *chainVariable
	before   chainValue
	had      bool
}

// eitherOne is the class of a list with the two values of a ? b : c.
const eitherOne = "either"

const (
	deepestChain  = 100 // How deep expressions in each other are followed at once.
	longestValues = 256 // This many values of one list are kept.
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
	quiet    bool // The first time.
	scopes   []chainScope
	changed  []chainChange
	marks    []int // Where the changes start of each part around this place that may not run.
	later    []chainPart
	class    string                    // The class that this place is in.
	fields   map[string]*chainVariable // Constants, properties and variables of objects.
	methods  map[string]*chainVariable // What a method of the file gives.
	defined  map[string]bool           // Names of classes that the file has itself.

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
		work: work, language: language, source: string(content), limit: limit, known: map[lineRule]bool{},
		fields: map[string]*chainVariable{}, methods: map[string]*chainVariable{}, defined: map[string]bool{},
		tls: &tlsReader{method: language, content: content, limit: limit, known: map[tlsFinding]bool{}, at: map[tlsFinding]int{},
			added: map[[2]string]bool{}, sourceCursor: sourceCursor{language: language, work: work}},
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
		r.later = append(r.later, chainPart{r.tokens, r.at, token.pair, slices.Clone(scopes), r.class})
		r.at = min(token.pair+1, r.end)
	}
	return true
}

// deeper reads the parts that wait.
func (r *chainReader) deeper(read func()) {
	for len(r.later) != 0 && r.work.more() {
		part := r.later[len(r.later)-1]
		r.later = r.later[:len(r.later)-1]
		r.tokens, r.scopes, r.class, r.depth, r.marks, r.changed = part.tokens, part.scopes, part.class, 0, nil, nil
		r.end = len(r.tokens)
		r.within(part.from, part.to, read)
	}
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

// declare makes a new name in the scope of this place.
func (r *chainReader) declare(name string, value chainValue) *chainVariable {
	value.variable = nil
	made := &chainVariable{value: value}
	r.scopes[len(r.scopes)-1].names[name] = made
	return made
}

// set gives a name a value. It is declared when no scope has it.
func (r *chainReader) set(name string, value chainValue) {
	known := r.variable(name)
	if known == nil {
		known = r.declare(name, chainValue{})
		r.changed = append(r.changed, chainChange{variable: known})
	} else {
		r.changed = append(r.changed, chainChange{known, known.value, true})
	}
	value.variable = nil
	known.value = value
}

// keep gives a name for the whole file a value. One that gets two different
// values has none, since the order of the places says nothing.
func (r *chainReader) keep(names map[string]*chainVariable, name string, value chainValue) {
	if !r.quiet {
		return
	}
	value.variable = nil
	known := names[name]
	switch {
	case known == nil:
		names[name] = &chainVariable{value: value}
	case value.sort == nilValue: // It is only made empty.
	case known.value.sort == nilValue:
		known.value = value
	case known.several || !known.value.same(value):
		known.value, known.several = chainValue{}, true
	}
}

// same says if two values are known and are the same.
func (v chainValue) same(other chainValue) bool {
	return v.sort == other.sort && v.sort != unknownValue && v.text == other.text && v.class == other.class && v.rule == other.rule &&
		len(v.items) == 0 && len(other.items) == 0
}

// maybe reads a part that may not run. What it changes is not known after it.
func (r *chainReader) maybe(read func()) {
	mark := len(r.changed)
	r.marks = append(r.marks, mark)
	read()
	r.marks = r.marks[:len(r.marks)-1]
	r.leave(mark)
}

// turn is for a word such as else: what the part before it changed is not
// known in the next one.
func (r *chainReader) turn() {
	if len(r.marks) != 0 {
		r.leave(r.marks[len(r.marks)-1])
	}
}

// leave forgets the values that changed since then, unless they were not there
// before or are the same.
func (r *chainReader) leave(mark int) {
	for _, change := range r.changed[min(mark, len(r.changed)):] {
		if change.had && !change.before.same(change.variable.value) {
			change.variable.value = chainValue{}
		}
	}
	if len(r.marks) == 0 {
		r.changed = r.changed[:min(mark, len(r.changed))]
	}
}

// add keeps what a call shows. A line has each finding once.
func (r *chainReader) add(start int, rule sourceRule) {
	if r.quiet || rule.result == "" && rule.reason == "" || !r.work.more() {
		return
	}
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
		r.names = append(r.names, namedMethod{start: start, text: text, rule: rule})
	}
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
	case textValue, numberValue, memberValue:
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

// argumentAt gives the value of an argument by its place or one of its names.
func argumentAt(list []chainArgument, place int, names ...string) (chainValue, bool) {
	number := 0
	for _, one := range list {
		if one.name == "" {
			if number == place {
				return one.value, true
			}
			number++
		} else if slices.Contains(names, one.name) {
			return one.value, true
		}
	}
	return chainValue{}, false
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
