// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"slices"
	"sort"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
)

// fileChoices are the readings of a file with one of the values in each place
// that has several.
type fileChoices struct {
	content []byte
	sites   []choiceSite
	room    int
	late    func() bool
	gap     choiceGap   // Not all places, or not all of their values, are looked at.
	sure    choiceTrack // The places with only one value, which they have in all readings.
	tracks  []choiceTrack
	breaks  []int // Where the lines of the file end.
	marks   map[int]commentMark
}

// A choiceTrack has the places that get their values in the same readings.
// Those of one function are there together only when the same branches give them
// their values.
type choiceTrack struct {
	groups []choiceGroup
	turns  int // How often the file is read for it.
}

// A choiceGroup has the places of one function whose values go together, as with
// a name and a size that are set in the same branch.
type choiceGroup struct {
	sites []int
	turns [][]int // For each reading, which of its values a place has.
	alike [][]int // For each reading, which turns of the places have these values.
	open  bool    // There are values that are not known.
	none  bool    // One of them is no method, as "none" for a token.
}

// only gives the choices in the lines that are near, and those outside of every
// function, which can be used anywhere. Without near, it gives all.
func (f *fileChoices) only(near func(line int) bool) *fileChoices {
	kept := &fileChoices{content: f.content, room: f.room, late: f.late, gap: f.gap, marks: f.marks}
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

// plan says how often the file has to be read for its choices, and which value
// each place has then.
func (f *fileChoices) plan() {
	type together struct {
		function int
		labels   string
	}
	groups := map[together]int{}
	var all []choiceGroup
	for i, site := range f.sites {
		if site.whole && len(site.known()) == 1 {
			all := make([]int, len(site.values))
			for turn := range all {
				all[turn] = turn
			}
			f.sure.groups, f.sure.turns = append(f.sure.groups, choiceGroup{sites: []int{i}, turns: [][]int{{0}}, alike: [][]int{all}}), 1
			continue
		}
		key := together{site.function, site.labels}
		at, found := groups[key]
		if !found {
			at = len(all)
			groups[key], all = at, append(all, choiceGroup{})
		}
		all[at].sites = append(all[at].sites, i)
	}
	f.room -= f.sure.turns * len(f.content)
	tracks := map[int]int{} // Of each function so far.
	for _, group := range all {
		f.turnsOf(&group)
		if len(group.turns) == 0 {
			continue
		}
		function := f.sites[group.sites[0]].function
		track := min(tracks[function], mostTracks-1)
		tracks[function]++
		for len(f.tracks) <= track {
			f.tracks = append(f.tracks, choiceTrack{})
		}
		f.tracks[track].groups = append(f.tracks[track].groups, group)
	}
	for i := range f.tracks {
		track := &f.tracks[i]
		most := 0
		for _, group := range track.groups {
			most = max(most, len(group.turns))
		}
		for track.turns < most {
			if f.room -= len(f.content); f.room < 0 {
				break
			}
			track.turns++
		}
		f.ends(track, choicesCut)
	}
	f.tracks = slices.DeleteFunc(f.tracks, func(track choiceTrack) bool { return track.turns == 0 })
}

// ends says that a track has no more readings. When not all values are read, none
// of them is the last word.
func (f *fileChoices) ends(track *choiceTrack, why choiceGap) {
	for i := range track.groups {
		if group := &track.groups[i]; len(group.turns) > track.turns {
			group.open, f.gap = true, why
		}
	}
}

// turnsOf puts the values of the places of a group together: the first ones, the
// second ones and so on. The same ones are read once.
func (f *fileChoices) turnsOf(group *choiceGroup) {
	seen := map[string]int{} // Which reading has these values, counted from one.
	for turn := range len(f.sites[group.sites[0]].values) {
		var texts strings.Builder
		which, known, none := make([]int, len(group.sites)), false, false
		for i, at := range group.sites {
			which[i] = turn
			text := f.sites[at].values[turn].text
			known, none = known || text != "", none || isNone(strings.Trim(text, `"'`))
			texts.WriteString(text)
			texts.WriteByte(0)
		}
		if none {
			group.none = true
		} else if !known {
			group.open = true
		} else if key := texts.String(); seen[key] == 0 {
			group.turns, group.alike = append(group.turns, which), append(group.alike, []int{turn})
			seen[key] = len(group.turns)
		} else {
			group.alike[seen[key]-1] = append(group.alike[seen[key]-1], turn)
		}
	}
	for _, at := range group.sites {
		group.open = group.open || !f.sites[at].whole
	}
}

// isNone says if a text stands for no method.
func isNone(text string) bool { return strings.EqualFold(text, "none") }

// turn gives the values that a group has in a reading.
func (g choiceGroup) turn(turn int) []int { return g.turns[turn%len(g.turns)] }

// A putValue is a value in a place.
type putValue struct{ site, value int }

// text writes values into the places of the file. The lines stay where they are.
func (f *fileChoices) text(values []putValue) []byte {
	slices.SortFunc(values, func(a, b putValue) int { return a.site - b.site })
	var out bytes.Buffer
	out.Grow(len(f.content) + 1<<10)
	at := 0
	for _, one := range values {
		site := f.sites[one.site]
		text := site.values[one.value].text
		if text == "" {
			continue // Its own text, for a value that is not known.
		}
		out.Write(f.content[at:site.start])
		if site.key == "" {
			for range bytes.Count(f.content[site.start:site.end], []byte("\n")) {
				out.WriteByte('\n')
			}
		}
		out.WriteString(site.key)
		out.WriteString(text)
		at = site.end
	}
	out.Write(f.content[at:])
	return out.Bytes()
}

// put gives the values of one reading.
func (f *fileChoices) put(track *choiceTrack, turn int) (values []putValue) {
	groups := f.sure.groups
	if track != &f.sure {
		groups = slices.Concat(groups, track.groups)
	}
	for _, group := range groups {
		for i, value := range group.turn(turn) {
			values = append(values, putValue{group.sites[i], value})
		}
	}
	return values
}

// line gives the line of a place in the text.
func (f *fileChoices) line(at int) int {
	if f.breaks == nil {
		f.breaks = []int{}
		for i, one := range f.content {
			if one == '\n' {
				f.breaks = append(f.breaks, i)
			}
		}
	}
	return 1 + sort.SearchInts(f.breaks, at)
}

// near gives the places of a track whose values a call in this line can have:
// those in the line itself, or else those of the function around it.
func (f *fileChoices) near(track *choiceTrack, line int) (found []nearPlace) {
	var all, around []nearPlace
	size := 0
	for i := range track.groups {
		for which, at := range track.groups[i].sites {
			site, place := f.sites[at], nearPlace{&track.groups[i], which}
			all = append(all, place)
			if f.line(site.start) <= line && line <= f.line(site.end-1) {
				found = append(found, place)
			}
			if line < f.line(site.around[0]) || line > f.line(site.around[1]-1) {
				continue
			}
			if wide := site.around[1] - site.around[0]; size == 0 || wide < size {
				around, size = []nearPlace{place}, wide
			} else if wide == size {
				around = append(around, place)
			}
		}
	}
	switch {
	case len(found) != 0:
		return found
	case len(around) != 0:
		return around
	}
	return all
}

// A nearPlace is one of the places of a group.
type nearPlace struct {
	group *choiceGroup
	which int
}

// read reads the file with each of the values, and compares that with what it
// shows without them.
func (f *fileChoices) read(first []engine.Observation, constants bool, again func([]byte) []engine.Observation) (out chosenFindings) {
	c := newComparison(first)
	f.withoutIdle(c.asks)
	f.plan()
	defer func() {
		if slices.ContainsFunc(first, isOpen) { // Else no call needs a value.
			out.gap = f.gap
		}
	}()
	if len(f.tracks) == 0 && f.sure.turns == 0 {
		return c.out
	}
	if constants { // Some methods count where the constant is, and not where it is used.
		c.knows(again(f.content))
	}
	if f.sure.turns != 0 {
		if with := f.compare(c, &f.sure, again); with != nil {
			c.knows(with)
		}
	}
	for i := range f.tracks {
		f.compare(c, &f.tracks[i], again)
	}
	return c.out
}

// compare does it for one track, and gives its last reading.
func (f *fileChoices) compare(c *comparison, track *choiceTrack, again func([]byte) []engine.Observation) []engine.Observation {
	places := map[int][]nearPlace{}
	near := func(line int) []nearPlace {
		found, looked := places[line]
		if !looked {
			found = f.near(track, line)
			places[line] = found
		}
		return found
	}
	readings := make([][]engine.Observation, 0, track.turns)
	for turn := range track.turns {
		if f.late != nil && f.late() {
			track.turns = turn
			f.ends(track, choicesLate)
			break
		}
		readings = append(readings, again(f.text(f.put(track, turn))))
	}
	if len(readings) == 0 {
		return nil
	}
	c.compare(readings, func(turn, line int) (stand []standing) { // Where the values of this reading are.
		for _, place := range near(line) {
			for _, at := range place.group.alike[turn%len(place.group.turns)] {
				value := f.sites[place.group.sites[place.which]].values[at]
				switch {
				case value.text == "":
				case value.at < 0:
					stand = append(stand, standing{0, value.mark})
				default:
					here := f.line(value.at)
					stand = append(stand, standing{here, f.marks[here]})
				}
			}
		}
		return stand
	}, func(line int) (open, others bool) {
		for _, place := range near(line) {
			open, others = open || place.group.open, others || place.group.none
		}
		return open, others
	})
	return readings[len(readings)-1]
}
