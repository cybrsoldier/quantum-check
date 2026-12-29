// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"cmp"
	"context"
	"regexp"
	"slices"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

// A choiceSite is a place in a call that can have several values.
type choiceSite struct {
	start, end int    // In the text of the file.
	key        string // In JavaScript, the name in { bits }, which stands for { bits: bits }.
	values     []string
	origins    []int // Where they stand, when that is another place.
	written    []int // And when they stand in the place itself.
	whole      bool  // There are no other values.
	labels     string
	function   int
	track      int
	idle       bool // It has nothing to do with a method, see choice_idle.go.
}

const everyTrack = -1

// methodClass matches names of classes that say a method, which are more than
// valueOfInterest knows: paramiko.RSAKey.
var methodClass = regexp.MustCompile(`(?i)rsa|dsa|dss|ecdh|ed25519|ed448|x25519|sha[0-9]|md5|aes|triple_?des`)

// sites finds the places that are worth a look.
func (r *choiceReader) sites() (sites []choiceSite) {
	open := -1 // The bracket that is looked into.
	visit := func(from, to int, key string, callee bool) {
		if from >= to || len(sites) >= mostSites || !r.work.more() || r.looks > mostLooks {
			return
		}
		if to-from == 1 && r.kind(from) != wordToken {
			return
		}
		found := r.expand(from, to, 0)
		if !found.moved {
			return
		}
		from, to = r.inner(from, to)
		if site, wanted := r.site(from, to, found, callee); wanted {
			site.key = key
			site.idle = !callee && r.idle(open, site)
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
			r.calleeSites(i, visit)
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
// about a method.
func (r *choiceReader) site(from, to int, found pieces, callee bool) (choiceSite, bool) {
	site := choiceSite{start: r.tokens[from].start, end: r.tokens[to-1].end, whole: found.whole, function: max(0, r.functionOf(int(r.in[from])))}
	wanted := false
	var labels strings.Builder
	for _, one := range found.list {
		if one.from <= from && one.to >= to && one.text == "" {
			site.whole = false
			continue
		}
		text, known, of := r.valueText(one, callee)
		if !known {
			site.whole = false
			continue
		}
		wanted = wanted || of
		labels.WriteString(one.label)
		labels.WriteByte(1)
		if at := slices.Index(site.values, text); at >= 0 {
			continue
		}
		if one.from < len(r.tokens) {
			if at := r.tokens[one.from].start; at >= site.start && at < site.end {
				site.written = append(site.written, at)
			} else {
				site.origins = append(site.origins, at)
			}
		}
		site.values = append(site.values, text)
	}
	site.labels = labels.String()
	return site, wanted && len(site.values) != 0
}

// valueText writes a value for the place that has it. It says if it is one,
// and if it can say something about a method.
func (r *choiceReader) valueText(one codePiece, callee bool) (text string, known, wanted bool) {
	interests := func(text string) bool {
		if _, known := plainName(text); known {
			return true
		}
		return r.values.interests(text) || methodClass.MatchString(text[strings.LastIndexAny(text, ".:")+1:])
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
			return text, true, true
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

// fileChoices are the readings of a file with one of the values in each place
// that has several.
type fileChoices struct {
	content []byte
	sites   []choiceSite
	room    int
	tracks  []int // For each track, how many texts there are to read.
}

// readChoices finds the choices of a file, or gives nil. room is how many
// bytes all the readings may have together.
func readChoices(ctx context.Context, content []byte, language string, room int) *fileChoices {
	r := newChoices(ctx, content, language)
	if r == nil {
		return nil
	}
	sites := r.sites()
	if len(sites) == 0 || ctx.Err() != nil {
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
	return &fileChoices{content: content, sites: kept, room: room}
}

// only gives the choices in the lines that are near, and those outside of every
// function, which can be used anywhere. Without near, it gives all.
func (f *fileChoices) only(near func(line int) bool) *fileChoices {
	kept := &fileChoices{content: f.content, room: f.room}
	line, at := 1, 0
	for _, site := range f.sites {
		line += bytes.Count(f.content[at:site.start], []byte("\n"))
		at = site.start
		if near == nil || site.function == 0 || near(line) {
			kept.sites = append(kept.sites, site)
		}
	}
	return kept
}

// plan says how often the file has to be read for its choices.
func (f *fileChoices) plan() {
	seen := map[int][]string{} // The choices of each function so far.
	tracks := 0
	for i := range f.sites {
		site := &f.sites[i]
		if site.whole && len(site.values) == 1 { // It has no other value in any reading.
			site.track, tracks = everyTrack, max(tracks, 1)
			continue
		}
		if site.track = slices.Index(seen[site.function], site.labels); site.track < 0 {
			site.track = min(len(seen[site.function]), mostTracks-1)
			seen[site.function] = append(seen[site.function], site.labels)
		}
		tracks = max(tracks, site.track+1)
	}
	for track := range tracks {
		most := 1
		for _, site := range f.sites {
			if site.track == track {
				most = max(most, len(site.values)+oneMore(!site.whole))
			}
		}
		turns := 0
		for turn := range most {
			if f.room -= len(f.content); f.room < 0 && turn > 0 {
				for i := range f.sites { // Not all values are read, so none of them is the last word.
					f.sites[i].whole = f.sites[i].whole && f.sites[i].track != track
				}
				break
			}
			turns++
		}
		f.tracks = append(f.tracks, turns)
	}
}

func oneMore(yes bool) int {
	if yes {
		return 1
	}
	return 0
}

// text writes one of the values in each place of a track. The lines stay where
// they are.
func (f *fileChoices) text(track, turn int) []byte {
	var out bytes.Buffer
	out.Grow(len(f.content) + 1<<10)
	at := 0
	for _, site := range f.sites {
		if site.track != track && site.track != everyTrack {
			continue
		}
		which := turn % (len(site.values) + oneMore(!site.whole))
		if which == len(site.values) {
			continue // Its own text, for the values that are not known.
		}
		out.Write(f.content[at:site.start])
		if site.key == "" {
			for range bytes.Count(f.content[site.start:site.end], []byte("\n")) {
				out.WriteByte('\n')
			}
		}
		out.WriteString(site.key)
		out.WriteString(site.values[which])
		at = site.end
	}
	out.Write(f.content[at:])
	return out.Bytes()
}

func withoutLine(item engine.Observation) calledKey {
	key := keyOf(item)
	key.line = 0
	return key
}

func methodOnly(item engine.Observation) calledKey {
	return calledKey{algorithm: item.Algorithm, parameter: item.Parameter, bits: item.Bits}
}

// A chosenFindings is what the choices of a file show.
type chosenFindings struct {
	added   []engine.Observation
	removed map[calledKey]bool // Calls without a method, for which each value is known now.
	given   map[int]bool       // The lines where the values stand.
	moved   map[calledKey]bool // What counted there, without its line.
}

// read reads the file with each of the values, and compares that with what it
// shows without them.
func (f *fileChoices) read(first []engine.Observation, constants bool, again func([]byte) []engine.Observation) chosenFindings {
	c := newComparison(first, f.lines(func(site choiceSite) []int { return site.written }))
	f.withoutIdle(c.asks)
	if f.plan(); len(f.tracks) == 0 {
		return c.out
	}
	if constants { // Some methods count where the constant is, and not where it is used.
		c.knows(again(f.content))
	}
	for track, turns := range f.tracks {
		readings := make([][]engine.Observation, turns)
		for turn := range readings {
			readings[turn] = again(f.text(track, turn))
		}
		c.compare(readings)
	}
	if len(c.out.added) == 0 {
		return c.out
	}
	return c.finish(f.lines(func(site choiceSite) []int { return site.origins }))
}

// A comparison finds what the readings of a file with one value each show, and
// what the first one, without them, does not.
type comparison struct {
	first []engine.Observation
	known map[calledKey]bool
	stay  map[calledKey]bool // They count where they stand in the call: match k { a => RS256, b => ES256 }.
	seen  map[calledKey]int  // Where they are in what is added.
	asks  map[int]bool       // The lines with a call that does not say its method.
	out   chosenFindings
}

func newComparison(first []engine.Observation, own map[int]bool) *comparison {
	c := &comparison{first: first, known: map[calledKey]bool{}, stay: map[calledKey]bool{}, seen: map[calledKey]int{}, asks: map[int]bool{},
		out: chosenFindings{removed: map[calledKey]bool{}, given: map[int]bool{}, moved: map[calledKey]bool{}}}
	c.knows(first)
	for _, item := range first {
		c.asks[item.Line] = c.asks[item.Line] || item.Kind != engine.Named && item.Algorithm == ""
		if own[item.Line] {
			c.stay[withoutLine(item)] = true
		}
	}
	return c
}

func (c *comparison) knows(items []engine.Observation) {
	for _, item := range items {
		c.known[keyOf(item)] = true
	}
}

func (c *comparison) compare(readings [][]engine.Observation) {
	times := map[calledKey]int{}
	lines := map[int]bool{} // With something new.
	var fresh []engine.Observation
	for _, items := range readings {
		here := map[calledKey]bool{}
		for _, item := range items {
			key := keyOf(item)
			if here[key] {
				continue
			}
			here[key] = true
			if times[key]++; c.known[key] || item.Algorithm == "" || item.Kind == engine.Named && !c.asks[item.Line] {
				continue
			}
			lines[item.Line] = true
			if key.line = 0; times[keyOf(item)] == 1 && !c.stay[key] {
				fresh = append(fresh, item)
			}
		}
	}
	for _, item := range fresh {
		key := keyOf(item)
		item.OneOfSeveral = times[key] < len(readings)
		if at, before := c.seen[key]; before {
			c.out.added[at].OneOfSeveral = c.out.added[at].OneOfSeveral && item.OneOfSeveral
			continue
		}
		c.seen[key] = len(c.out.added)
		c.out.added = append(c.out.added, item)
	}
	for _, item := range c.first {
		if lines[item.Line] && times[keyOf(item)] == 0 && isOpen(item) {
			c.out.removed[keyOf(item)] = true
		}
	}
}

// finish gives the result. The values stand in these lines.
func (c *comparison) finish(given map[int]bool) chosenFindings {
	c.out.given = given
	for _, item := range c.out.added {
		c.out.moved[withoutLine(item)] = true
	}
	return c.out
}

// lines gives the lines of these places in the file.
func (f *fileChoices) lines(places func(choiceSite) []int) map[int]bool {
	var starts []int
	for _, site := range f.sites {
		starts = append(starts, places(site)...)
	}
	slices.Sort(starts)
	lines, line, at := map[int]bool{}, 1, 0
	for _, start := range starts {
		line += bytes.Count(f.content[at:start], []byte("\n"))
		at = start
		lines[line] = true
	}
	return lines
}

// isOpen says if a finding does not say which method or size it is.
func isOpen(item engine.Observation) bool {
	return item.Kind != engine.Named && (item.Algorithm == "" || item.Bits == 0 && item.Parameter == "")
}

// apply puts what the choices show into the lists of a file. What stood where a
// value is written, and stands in the call now, comes last.
func (c chosenFindings) apply(observations, inventory, named []engine.Observation) (_, _, _, moved []engine.Observation) {
	if len(c.added) == 0 {
		return observations, inventory, named, nil
	}
	gone := func(item engine.Observation) bool {
		key := keyOf(item)
		if c.removed[key] {
			return true
		}
		key.line = 0
		if c.given[item.Line] && c.moved[key] { // alg = "RS256" if old else "ES256", which counts in the call now.
			moved = append(moved, item)
			return true
		}
		return false
	}
	found, listed, names := splitInventory(c.added)
	observations = append(slices.DeleteFunc(observations, gone), found...)
	inventory = append(slices.DeleteFunc(inventory, gone), listed...)
	named = slices.DeleteFunc(named, func(item engine.Observation) bool { // It is used, and not only named.
		used := c.given[item.Line] && slices.ContainsFunc(c.added, func(one engine.Observation) bool {
			return one.Algorithm == item.Algorithm && one.Parameter == item.Parameter && (item.Purpose == "unknown" || item.Purpose == one.Purpose)
		})
		if used {
			moved = append(moved, item)
		}
		return used
	})
	named = append(named, names...) // jwt.encode(claims, key, METHODS[name]) with HS256, which does not count.
	byLine := func(a, b engine.Observation) int { return cmp.Compare(a.Line, b.Line) }
	slices.SortStableFunc(observations, byLine)
	slices.SortStableFunc(inventory, byLine)
	slices.SortStableFunc(named, byLine)
	return observations, inventory, named, moved
}
