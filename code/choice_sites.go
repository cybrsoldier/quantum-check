// SPDX-License-Identifier: Apache-2.0

package code

import (
	"cmp"
	"context"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// A choiceSite is a place in a call that can have several values.
type choiceSite struct {
	start, end int    // In the text of the file.
	key        string // In JavaScript, the name in { bits }, which stands for { bits: bits }.
	values     []siteValue
	whole      bool   // There are no other values, and each of them is known.
	labels     string // What has to be for each of the values. Places with the same get them together.
	function   int
	around     [2]int // In the text: the function that the place is in, or the whole file.
	idle, weak bool   // It has nothing to do with a method, see choice_idle.go, or only when there is a method in the file.
}

// A siteValue is one of the values of a place. Without a text it is one that is
// not known, and the place stays as it is written.
type siteValue struct {
	text string
	at   int         // Where it stands in the file, or -1 when that is another file.
	mark commentMark // Of its line, in that case.
	dull bool        // It names nothing that a call could take, see isDull.
	says bool        // It names a method or a version, and is no size alone.
}

// known gives the values that are known, each of them once.
func (s choiceSite) known() (texts []string) {
	for _, value := range s.values {
		if value.text != "" && !slices.Contains(texts, value.text) {
			texts = append(texts, value.text)
		}
	}
	return texts
}

// methodClass matches names of classes that say a method, which are more than
// valueOfInterest knows: paramiko.RSAKey.
var methodClass = regexp.MustCompile(`(?i)rsa|dsa|dss|ecdh|ed25519|ed448|x25519|sha[0-9]|md5|aes|triple_?des`)

var (
	nullWord  = regexp.MustCompile(`(?i)(^|[^a-z])null($|[^a-z])`)
	smallNull = regexp.MustCompile(`(^|[^A-Za-z])null($|[^A-Za-z])`)
	// sentence matches a text for people, as in a table of messages: at least
	// four words, or at least two with a full stop. Names such as "Triple DES"
	// and those of providers in Windows have spaces too.
	sentence = regexp.MustCompile(`^["'` + "`" + `]?[A-Z][a-z]+(?: [^ ]+){3}|^["'` + "`" + `]?Unexpected |^["'` + "`" + `]?[A-Z][a-z]+ [^"]*[a-zA-Z][.!]["'` + "`" + `]?$`)
	provider = regexp.MustCompile(`(?i)crypt|provider|triple|(?:sha-?[0-9]+|md5|rsa|dsa) with |with (?:sha|md5|rsa|dsa|ecdsa)`)
)

// fromBytes says if a place takes its value from a table of bytes, as inside a
// cipher that is written out: more than 32 numbers below 256. No program
// chooses from that many sizes.
func (s choiceSite) fromBytes() bool {
	var seen [256]bool
	count := 0
	for _, value := range s.values {
		if value.text == "" {
			continue
		}
		number, err := strconv.ParseUint(value.text, 0, 8)
		if err != nil {
			return false
		}
		if !seen[number] {
			seen[number] = true
			count++
		}
	}
	return count > 32
}

func isSentence(text string) bool { return sentence.MatchString(text) && !provider.MatchString(text) }

// saysMethod says if the name of a class or a function is one of a method. The
// letters of rsa are in conversation and universal too.
func saysMethod(name string) bool {
	return methodClass.MatchString(strings.ReplaceAll(strings.ReplaceAll(name, "versa", ""), "Versa", ""))
}

// withoutNull leaves out the word null, which is a cipher only as "NULL" in a
// text and in the name EVP_enc_null.
func withoutNull(text string) string {
	switch {
	case text == "EVP_enc_null" || !strings.Contains(strings.ToLower(text), "null"):
		return text
	case strings.IndexByte("\"'`", text[0]) >= 0:
		return smallNull.ReplaceAllString(text, "$1$2")
	}
	return strings.ReplaceAll(nullWord.ReplaceAllString(text, "$1$2"), "Null", "") // createNull
}

// sites finds the places that are worth a look.
func (r *choiceReader) sites(most int) (sites []choiceSite) {
	open := -1    // The bracket that is looked into.
	made := false // What is called there has values too.
	visit := func(from, to int, key string, callee bool) {
		if from >= to || len(sites) >= most || !r.work.more() || r.over() {
			return
		}
		if to-from == 1 && r.kind(from) != wordToken {
			return
		}
		r.asks = r.asks[:0]
		found := r.expand(from, to, 0)
		if !found.moved {
			return
		}
		from, to = r.inner(from, to)
		if site, wanted := r.site(from, to, found, callee); wanted && !site.fromBytes() {
			site.key = key
			if !callee {
				site.idle, site.weak = r.idle(open, site, made)
			}
			sites = append(sites, site)
		}
	}
	for i := range r.tokens {
		kind := r.kind(i)
		if !opensBracket(kind) || r.bodies[i] {
			continue
		}
		end := r.closing(i, len(r.tokens))
		if end >= len(r.tokens) || kind != '(' && r.names(i, end) {
			continue
		}
		after := i > 0 && (r.kind(i-1) == wordToken && (!usedAfter[r.word(i-1)] || r.kind(i-2) == '.') || r.kind(i-1) == ')' || r.kind(i-1) == ']') &&
			(r.tokens[i-1].end == r.tokens[i].start || kind == '(')
		switch {
		case kind == '[' && after:
			continue // An index, or a type.
		case kind == '(' && after:
			open = -1
			before := len(sites)
			r.calleeSites(i, visit)
			made = len(sites) != before
		case kind == '(' && !(i > 0 && r.kind(i-1) == '>'):
			continue // Brackets of an expression.
		}
		open = -1
		if kind == '(' && after {
			open = i
		}
		for _, part := range r.split(i+1, end) {
			from, to := part[0], part[1]
			sign := r.top(from, to, func(at int) bool {
				if at == from {
					return false
				}
				switch r.kind(at) {
				case ':':
					return r.kind(at+1) != '=' && (r.language != "php" || r.tokens[at-1].end == r.tokens[at].start)
				case '?':
					return true
				case '=':
					return r.assigns(at) || r.language == "php" && r.arrow(at)
				}
				return false
			})
			if sign > from && r.kind(sign) != '?' && !(r.kind(sign) == ':' && r.language == "python" && r.word(from) == "lambda") {
				if from = sign + 1; r.language == "php" && r.arrow(sign) {
					from++
				}
				around := open
				open = -1 // The name before the value can say that it is a setting.
				visit(from, to, "", false)
				open = around
				continue
			}
			key := ""
			if kind == '{' && r.language == "typescript" && to-from == 1 {
				key = r.word(from) + ": "
			}
			visit(from, to, key, false)
		}
	}
	open = -1
	for _, value := range r.assigned {
		visit(value[0], value[1], "", false)
	}
	return sites
}

// names says if brackets hold names that get a value, and no values:
// const { SIZE } = require('./sizes'), and use crate::sizes::{SIZE, LARGE}.
func (r *choiceReader) names(open, end int) bool {
	before := r.word(open - 1)
	return end+1 < len(r.tokens) && r.assigns(end+1) || r.kind(open) == '{' && (r.word(end+1) == "from" || before == "import" || before == "export" || r.language == "rust" && r.kind(open-1) == '.')
}

// inner leaves out the brackets around a value, but not the signs before it.
func (r *choiceReader) inner(from, to int) (int, int) {
	for from+1 < to && r.kind(from) == '(' && r.other(from) == to-1 {
		from, to = from+1, to-1
	}
	return from, to
}

// calleeSites looks at what is called: maker(data), MAKERS[name](data) and
// one.make(). For KEYS[name].load(path) it is the part before the last name.
func (r *choiceReader) calleeSites(open int, visit func(from, to int, key string, callee bool)) {
	from := r.before(open)
	if from >= open || r.kind(from) != wordToken || r.word(from-1) == "new" || r.kind(from-1) == wordToken && !usedAfter[r.word(from-1)] {
		return
	}
	name := r.word(open - 1)
	if open-from == 1 {
		if len(r.gives[strings.TrimPrefix(name, "$")]) != 0 && len(r.functions[name]) == 0 && !r.imported[name] {
			visit(from, open, "", true)
		}
		return
	}
	if r.kind(open-1) == ']' {
		visit(from, open, "", true)
		return
	}
	if r.kind(open-1) != wordToken || r.kind(open-2) != '.' {
		return
	}
	visit(from, open, "", true)
	if base := open - 2; base-from > 1 || len(r.gives[strings.TrimPrefix(r.word(from), "$")]) != 0 && !r.imported[r.word(from)] {
		visit(from, base, "", true)
	}
}

// site puts the values of a place together, when one of them can say something
// about a method. A value that is not known keeps its turn, and so does one that
// is there twice: another place can have a new one in the same turn.
func (r *choiceReader) site(from, to int, found pieces, callee bool) (choiceSite, bool) {
	site := choiceSite{start: r.tokens[from].start, end: r.tokens[to-1].end, whole: found.whole, around: [2]int{0, len(r.text)}}
	if function := r.functionOf(int(r.in[from])); function > 0 {
		block := r.blocks[function]
		site.function = function
		site.around = [2]int{r.tokens[block.from].start, r.tokens[min(block.to, len(r.tokens)-1)].end}
	}
	wanted, some := false, false
	var labels strings.Builder
	for _, one := range found.list {
		value := siteValue{at: -1, mark: one.mark}
		if near := one.near - 1; near >= 0 && (near < from || near >= to) { // The line of this file that takes it.
			value.at = r.tokens[near].start
		}
		if one.from > from || one.to < to || one.text != "" {
			text, known, of := r.valueText(one, callee)
			if known {
				value.text, wanted, some = text, wanted || of, true
				value.says = of && (text[0] < '0' || text[0] > '9')
				value.dull = (!of || !callee && strings.Count(text, " ") > 2 && !provider.MatchString(text)) && r.isDull(text, callee)
			}
			if one.from < len(r.tokens) {
				value.at = r.tokens[one.from].start
			}
		}
		site.whole = site.whole && value.text != ""
		labels.WriteString(one.label)
		labels.WriteByte(1)
		site.values = append(site.values, value)
	}
	site.labels = labels.String()
	return site, wanted && some
}

// valueText writes a value for the place that has it. It says if it is one,
// and if it can say something about a method.
func (r *choiceReader) valueText(one codePiece, callee bool) (text string, known, wanted bool) {
	interests := func(text string) bool {
		if text = withoutNull(text); text == "" || isSentence(text) {
			return false
		}
		if _, known := plainName(text); known {
			return true
		}
		return r.values.interests(text) || saysMethod(text[strings.LastIndexAny(text, ".:")+1:])
	}
	if one.text != "" {
		return one.text, !callee || !strings.HasPrefix(one.text, `"`), interests(strings.Trim(one.text, `"'`)) || one.text[0] >= '1' && one.text[0] <= '9'
	}
	from, to := r.trim(one.from, one.to)
	if from >= to {
		return "", false, false
	}
	first := r.tokens[from]
	if callee { // The name of a function or a class.
		if r.kind(from) != wordToken || r.before(to) != from || r.kind(to-1) != wordToken {
			return "", false, false
		}
		text = r.written(from, to)
		return text, first.start >= 0 && (text[0] < '0' || text[0] > '9'), interests(text)
	}
	cursor := r.values.sourceCursor
	cursor.pos, cursor.peeked, cursor.depth = first.start, false, 1
	if text, known = r.values.value(&cursor); known {
		next := cursor.peek()
		if next.kind == 0 || to < len(r.tokens) && next.start >= r.tokens[to].start {
			plain := withoutNull(text)
			return text, true, !isSentence(text) && (plain == text || interests(strings.Trim(plain, "\"'`")))
		}
	}
	if to-from == 1 {
		word := r.word(from)
		if r.kind(from) == stringToken {
			text = r.written(from, to)
			return text, len(text) <= longestValue, false
		}
		if word != "" && (word[0] >= '0' && word[0] <= '9' || word == "true" || word == "false" || word == "True" || word == "False") {
			return word, true, false
		}
		return "", false, false
	}
	if r.before(to) != from || r.kind(from) != wordToken {
		return "", false, false
	}
	if r.kind(to-1) == ')' && r.other(to-1) == to-2 {
		if to -= 2; !interests(r.word(to-1)) || to-from == 1 {
			return "", false, false
		}
	}
	for i := from; i < to; i++ {
		if r.kind(i) != wordToken && r.kind(i) != '.' {
			return "", false, false
		}
	}
	text = r.written(from, to)
	return text, to-from > 1, to-from > 1 && interests(r.word(to-1))
}

// readChoices finds the choices of a file, or gives nil.
func readChoices(ctx context.Context, content []byte, language string, bounds choiceBounds) *fileChoices {
	start := time.Now()
	r, gap := newChoices(ctx, content, language, bounds)
	var sites []choiceSite
	if r != nil {
		r.since = start
		if sites = r.sites(bounds.places); r.late {
			gap = choicesLate
		} else if len(sites) >= bounds.places || r.looks > bounds.steps {
			gap = choicesCut
		}
		start = r.since
	}
	bounds.took(start)
	if len(sites) == 0 && gap == noGap || ctx.Err() != nil {
		return nil
	}
	slices.SortStableFunc(sites, func(a, b choiceSite) int { return cmp.Or(a.start-b.start, b.end-a.end) })
	kept := sites[:0]
	end := 0
	for _, site := range sites { // One in another one is a part of its value.
		if site.start >= end {
			kept, end = append(kept, site), site.end
		}
	}
	return &fileChoices{content: content, sites: kept, room: bounds.bytes, late: bounds.late, took: bounds.took, gap: gap, marks: commentMarks(ctx, content, language)}
}
