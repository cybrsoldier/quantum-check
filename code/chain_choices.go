// SPDX-License-Identifier: Apache-2.0

package code

import (
	"context"
	"maps"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/cybrsoldier/quantum-check/engine"
)

// In Ruby and Swift, a name that can have one of several values keeps them all:
// the file is read once more for each of them, and each time every name has its
// next one. So the first value of a branch goes with the others of that branch.

const mostSides = 16 // More values of one name are not followed.

// says says if a value can say something about a method or a size.
func (v chainValue) says() bool {
	switch v.sort {
	case textValue, pathValue, memberValue:
		return len(v.text) <= longestValue && (v.sort == textValue && keySize(v.text) != 0 || methodClass.MatchString(v.last()) || valueOfInterest.MatchString(v.last()))
	case numberValue:
		size := v.number()
		return size >= 112 && size <= 1<<14
	case objectValue:
		return v.rule != sourceRule{}
	}
	return v.constant()
}

// constant says if a name is one of Apple's libraries, which the readers know
// by its text only: kSecAttrKeyTypeRSA.
func (v chainValue) constant() bool {
	return v.sort == unknownValue && v.class == "" && (strings.HasPrefix(v.text, "kSec") || strings.HasPrefix(v.text, "kCC") || strings.HasPrefix(v.text, "CC_"))
}

// open says if nothing is known of a value.
func (v chainValue) open() bool { return v.sort == unknownValue && !v.constant() }

// none says if a value stands for no method, as "none" for a token.
func (v chainValue) none() bool { return v.sort == textValue && isNone(v.text) }

// alike says if two of the values that a name can have are the same.
func (v chainValue) alike(other chainValue) bool {
	return v.open() && other.open() || v.constant() && other.constant() && v.text == other.text || v.same(other)
}

// sidesOf gives all values that a name can have when it has one of these. It
// gives none when they say nothing, and when they are all the same. With once,
// each is there one time.
func sidesOf(values []chainValue, once bool) (sides []chainValue, many bool) {
	says, lists := false, 0
	for _, value := range values {
		if value.many {
			return nil, true
		}
		if value.sort == listValue && value.class == "" && value.sides == nil {
			lists++
		}
		all := value.sides
		if all == nil {
			all = []chainValue{value}
		}
		for _, side := range all {
			side.sides, side.variable, side.partOf = nil, nil, nil
			if side.sort == nilValue || once && slices.ContainsFunc(sides, side.alike) {
				continue
			}
			if says = says || side.says(); once && side.open() {
				sides = slices.Insert(sides, 0, side)
			} else {
				sides = append(sides, side)
			}
			if len(sides) > mostSides {
				if once {
					return nil, true
				}
				return sidesOf(values, true)
			}
		}
	}
	if !says || lists == len(values) || !slices.ContainsFunc(sides, func(one chainValue) bool { return !one.alike(sides[0]) }) {
		return nil, false // The values of lists are joined one by one.
	}
	return sides, false
}

// joined is what stays known of a value that can be one or the other. When the
// file is read for one value each, it is one of them.
func (r *chainReader) joined(one, other chainValue) chainValue {
	return r.oneOf([]chainValue{one, other}, true)
}

// parted is joined for the values that the parts of an if or a case give. They
// stay in this order, also when two are the same, so that the values of two
// names go together.
func (r *chainReader) parted(values ...chainValue) chainValue { return r.oneOf(values, false) }

func (r *chainReader) oneOf(values []chainValue, once bool) chainValue {
	known := make([]chainValue, 0, 8)
	for _, value := range values {
		if value.sort != nilValue {
			known = append(known, value)
		}
	}
	switch {
	case len(known) == 0:
		return values[0]
	case len(known) == 1:
		return known[0]
	}
	sides, many := sidesOf(known, once)
	if sides != nil {
		r.most = max(r.most, len(sides))
	}
	if sides == nil || r.turnOf == 0 {
		both := known[0]
		both.sides = nil
		for _, value := range known[1:] {
			value.sides = nil
			both = r.common(both, value)
		}
		both.sides, both.many = sides, many
		return both
	}
	r.stand(sides)
	at := min(r.turnOf, len(sides)) - 1
	for r.turnOf > len(sides) && at > 0 && sides[at].open() {
		at--
	}
	if sides[at].none() { // The call has a method in the other cases.
		at = max(0, slices.IndexFunc(sides, func(side chainValue) bool { return !side.none() && !side.open() }))
	}
	picked := sides[at]
	picked.sides = sides
	r.uses(picked)
	return picked
}

// uses keeps where a line of code has its value from in this reading.
func (r *chainReader) uses(value chainValue) {
	if r.quiet || r.usually || r.turnOf == 0 || value.given == nil && (value.sides == nil || value.open() || value.start <= 0) {
		return
	}
	at := r.tokens[max(0, min(r.at, len(r.tokens))-1)].start
	if one := (chainUse{at, value.start, value.given}); len(r.used) == 0 || r.used[len(r.used)-1] != one {
		r.used = append(r.used, one)
	}
}

// A chainUse is a place that uses one of several values, and where that stands.
type chainUse struct {
	at, start int
	given     *outsideValue
}

// stand keeps where these values are written, since they count where they are used.
// A size has no finding there, and a line that makes a key keeps its own.
func (r *chainReader) stand(sides []chainValue) {
	if r.quiet || r.usually || r.turnOf == 0 {
		return
	}
	for _, side := range sides {
		if !side.open() && side.start > 0 {
			r.valuesAt[side.start] = true
		}
		if !side.open() && side.start > 0 && side.sort != numberValue && side.sort != objectValue {
			r.sidesAt[side.start] = true
		}
	}
}

// withSides reads a file, and then once more for each of the values that a name
// in it can have.
func withSides(ctx context.Context, content []byte, language string, limit int, once func(turn int) (r *chainReader, found []engine.Observation, overflow bool, reason string)) (found []engine.Observation, overflow bool, reason string) {
	r, first, overflow, reason := once(0)
	if r == nil || r.most == 0 || overflow || reason != "" {
		return first, overflow, reason
	}
	names, _ := ctx.Value(outsideKey{}).(*outsideNames)
	shared, file, bounds := &sharedConstants{}, "", Defaults().choiceBounds()
	if names != nil && names.shared.scan != nil {
		shared, file, bounds = names.shared, names.file, names.shared.scan.choiceBounds()
	}
	if !shared.guarded(file, func() {
		found = sidesRead(ctx, content, language, limit, r.most, first, once, bounds, func(why choiceGap) { shared.leaves(file, why) })
	}) {
		found = first
	}
	return found, false, ""
}

func sidesRead(ctx context.Context, content []byte, language string, limit, most int, first []engine.Observation, once func(turn int) (r *chainReader, found []engine.Observation, overflow bool, reason string), bounds choiceBounds, leaves func(choiceGap)) []engine.Observation {
	var readings [][]engine.Observation
	given, marked := map[int]bool{}, map[int]bool{} // The lines with values, and those that count.
	marks := commentMarks(ctx, content, language)
	var used []map[int][]standing // For each reading, the values that a line uses.
	for turn := 1; turn <= min(most, mostSides); turn++ {
		if late := bounds.late(); late || turn*len(content) > bounds.bytes/8 { // One reading is slower here.
			readings = append(readings, first) // The values that are left are not known.
			if late {
				leaves(choicesLate)
			} else {
				leaves(choicesCut)
			}
			break
		}
		start := time.Now()
		next, again, full, gap := once(turn)
		bounds.took(start)
		if ctx.Err() != nil || full || gap != "" {
			return first
		}
		for start := range next.valuesAt {
			marked[1+sort.SearchInts(next.breaks, start)] = true
		}
		for start := range next.sidesAt {
			if next.foundAt[start] {
				given[1+sort.SearchInts(next.breaks, start)] = true
			}
		}
		most, readings = max(most, next.most), append(readings, again)
		uses := map[int][]standing{}
		for _, one := range next.used {
			place := standing{}
			if one.given != nil {
				place.mark = one.given.mark
			} else {
				place.line = 1 + sort.SearchInts(next.breaks, one.start)
				place.mark = marks[place.line]
			}
			at := 1 + sort.SearchInts(next.breaks, one.at)
			uses[at], uses[0] = append(uses[at], place), append(uses[0], place) // 0 is for all lines.
		}
		used = append(used, uses)
	}
	mark := commentMark{}
	for i, line := range slices.Sorted(maps.Keys(marked)) { // It is not known which of them a call has.
		if i == 0 {
			mark = marks[line]
		}
		mark = bothMarks(mark, marks[line])
	}
	stand := []standing{{0, mark}}
	for _, line := range slices.Sorted(maps.Keys(given)) {
		stand = append(stand, standing{line, mark})
	}
	c := newComparison(first)
	c.compare(readings, func(turn, line int) []standing {
		if turn >= len(used) || len(used[turn][0]) == 0 {
			return stand
		}
		here := used[turn][line] // The values that this line has.
		if len(here) == 0 {
			here = used[turn][0]
		}
		mark, own := markOf(here), slices.Clone(stand)
		for i := range own {
			own[i].mark = mark
		}
		return own
	}, func(int) (open, others bool) { return false, false })
	counted, listed, named, _ := c.out.apply(splitInventory(first))
	if len(counted) > limit { // The other files need room too.
		leaves(choicesFull)
		return first
	}
	return slices.Concat(counted, listed, named)
}

// usual gives a parameter the value that it has when a call gives none.
func (r *chainReader) usual(known *chainVariable, value chainValue) {
	before := chainValue{text: known.value.text, start: value.start}
	if known.value.sides != nil {
		before = known.value
	}
	r.usually = true
	both := r.joined(before, value)
	if r.usually = false; both.sides != nil {
		if both.sort == unknownValue {
			both.text = known.value.text
			both.class, both.rule = known.value.class, known.value.rule
		}
		both.variable, both.partOf = nil, nil
		known.value = both
	}
}

// passes keeps what a call in the file gives a function of the file.
func (r *chainReader) passes(function string, list []chainArgument) {
	if !r.quiet || len(list) > mostSides {
		return
	}
	for i, one := range list {
		if one.value.sides == nil {
			says, known := r.said[one.value.text]
			if !known || one.value.sort != textValue { // A file of tests has thousands of texts, and is read many times.
				if says = one.value.says(); one.value.sort == textValue {
					r.said[one.value.text] = says
				}
			}
			if !says {
				continue
			}
		}
		if one.name == "" {
			one.name = strconv.Itoa(i)
		}
		r.keep(r.collected.passed, function+"\x00"+one.name, one.value)
	}
}

// getsPassed gives a parameter the values that the calls in the file have for it, by
// its place or its name. Others can still give it another one.
func (r *chainReader) getsPassed(known *chainVariable, function string, place int, name string) {
	for _, key := range []string{strconv.Itoa(place), name} {
		if passed := r.passed[function+"\x00"+key]; passed != nil && key != "" {
			r.usual(known, passed.value)
		}
	}
}

// classesAround gives the classes and modules that a place stands in. In
// class Shop::Keys, names of Shop do not count.
func (r *chainReader) classesAround() (around []string) {
	names := strings.Split(r.class, ".")
	for i := len(names) - 1; i >= 0 && names[i] != ""; i-- {
		around = append(around, names[i])
		for from := range i {
			if way := strings.Join(names[from:i+1], "::"); strings.Contains(r.source, "class "+way) || strings.Contains(r.source, "module "+way) {
				i = from
				break
			}
		}
	}
	return around
}

// elsewhere finds the constant of another file: Names::SIZE.
func (r *chainReader) elsewhere(path string, start int) (value chainValue, found bool) {
	if r.outside == nil || r.outside.inFile(path) {
		return value, false
	}
	if r.language == "ruby" && !strings.Contains(path, ".") {
		r.outside.around = r.classesAround()
		defer func() { r.outside.around = nil }()
	}
	texts, whole := r.outside.values(strings.Split(path, "."), usedByName)
	if r.turnOf == 0 && len(texts) != 0 { // The first reading knows this file only.
		if r.most = max(r.most, len(texts)); !whole {
			r.most = max(r.most, len(texts)+1)
		}
		return value, false
	}
	var values []chainValue
	if !whole {
		values = append(values, chainValue{text: path[strings.LastIndexByte(path, '.')+1:]})
	}
	for i, given := range texts {
		text := given.text
		one := chainValue{sort: pathValue, text: strings.ReplaceAll(text, "::", ".")}
		switch {
		case text[0] == '"' || text[0] == '\'':
			one = chainValue{sort: textValue, text: strings.Trim(text, `"'`)}
		case text[0] >= '0' && text[0] <= '9':
			one = chainValue{sort: numberValue, text: text}
		}
		one.given = &texts[i]
		values = append(values, one)
	}
	if len(texts) == 0 {
		return value, false
	}
	value = values[0]
	if len(values) == 1 {
		r.uses(value)
	} else {
		value = r.oneOf(values, true)
	}
	value.start = start
	return value, true
}
