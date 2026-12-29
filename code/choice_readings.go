// SPDX-License-Identifier: Apache-2.0

package code

import (
	"bytes"
	"cmp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/cybrsoldier/quantum-check/engine"
)

// fileChoices are the readings of a file with one of the values in each place
// that has several.
type fileChoices struct {
	content []byte
	sites   []choiceSite
	room    int
	late    func() bool
	took    func(time.Time)
	gap     choiceGap   // Not all places, or not all of their values, are looked at.
	misses  bool        // One of those that are left out names a method.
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
	dull  int     // How many of the turns have only dull values. The first one is at the start, the others at the end.
}

// nearFunction is where the text of a function stands in a file.
type nearFunction struct {
	inside func(line int) bool // Without it, all of the file is near.
	curly  [][2]int            // How many curly brackets are before its parts start and end.
	all    int                 // How many are in the file.
}

func curlyIn(text []byte) int {
	return bytes.Count(text, []byte("{")) + bytes.Count(text, []byte("}"))
}

// only gives the choices that are near, and those outside of every function,
// which can be used anywhere. In a packed script everything is in one line, so
// the brackets count too: other values in the text do not change how many there
// are. When they do, the lines have to be enough.
func (f *fileChoices) only(near nearFunction) *fileChoices {
	counts := near.all != 0 && curlyIn(f.content) == near.all
	curly := 0
	kept := &fileChoices{content: f.content, room: f.room, late: f.late, took: f.took, gap: f.gap, marks: f.marks}
	line, at := 1, 0
	for _, site := range f.sites {
		line += bytes.Count(f.content[at:site.start], []byte("\n"))
		curly += curlyIn(f.content[at:site.start])
		at = site.start
		if near.inside == nil || site.function == 0 || near.inside(line) && (!counts || slices.ContainsFunc(near.curly, func(one [2]int) bool { return curly >= one[0] && curly <= one[1] })) {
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
		if track.turns == 0 {
			f.ends(track, choicesCut)
		}
	}
	f.tracks = slices.DeleteFunc(f.tracks, func(track choiceTrack) bool { return track.turns == 0 })
}

// ends says that a track has no more readings. When not all values are read, none
// of them is the last word.
func (f *fileChoices) ends(track *choiceTrack, why choiceGap) {
	for i := range track.groups {
		if group := &track.groups[i]; len(group.turns) > track.turns {
			group.open, f.gap = true, why
			for _, turn := range group.turns[track.turns:] {
				for which, value := range turn {
					f.misses = f.misses || f.sites[group.sites[which]].values[value].says
				}
			}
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
	f.dullLast(group)
}

// dullLast puts one of the turns with dull values first and the others last.
// When the first one shows nothing, the others need no reading.
func (f *fileChoices) dullLast(group *choiceGroup) {
	var dull, others []int
	for i, turn := range group.turns {
		plain := true
		for which, value := range turn {
			one := f.sites[group.sites[which]].values[value]
			plain = plain && one.dull
		}
		if plain {
			dull = append(dull, i)
		} else {
			others = append(others, i)
		}
	}
	if len(dull) < 2 {
		return
	}
	turns, alike := make([][]int, 0, len(group.turns)), make([][]int, 0, len(group.turns))
	for _, i := range slices.Concat(dull[:1], others, dull[1:]) {
		turns, alike = append(turns, group.turns[i]), append(alike, group.alike[i])
	}
	group.turns, group.alike, group.dull = turns, alike, len(dull)
}

// leaveDull takes out the turns with dull values after the first one, when that
// one shows the same as the file without values.
func (f *fileChoices) leaveDull(c *comparison, track *choiceTrack, near func(line int) []nearPlace, reading []engine.Observation) {
	shows := map[*choiceGroup]bool{}
	here := timesOf(reading)
	differs := func(key calledKey) {
		if here[key] != c.known[key] {
			for _, place := range near(key.line) {
				shows[place.group] = true
			}
		}
	}
	for key := range here {
		differs(key)
	}
	for key := range c.known {
		differs(key)
	}
	most := 0
	for i := range track.groups {
		if group := &track.groups[i]; group.dull > 1 && !shows[group] {
			end := len(group.turns) - group.dull + 1
			group.alike[0] = slices.Concat(append([][]int{group.alike[0]}, group.alike[end:]...)...)
			group.turns, group.alike, group.dull = group.turns[:end], group.alike[:end], 1
		}
		most = max(most, len(track.groups[i].turns))
	}
	track.turns = min(track.turns, most)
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

// A placeMap has the places of a track by their lines.
type placeMap struct {
	all    []nearPlace
	inLine map[int][]nearPlace // Those that stand in a line.
	parts  []placePart         // The functions with places. One comes before those in it.
}

// A placePart is a function with places.
type placePart struct {
	first, last int // Its lines.
	wide        int
	around      int // The one around it, or -1.
	places      []nearPlace
}

func (f *fileChoices) places(track *choiceTrack) *placeMap {
	m := &placeMap{inLine: map[int][]nearPlace{}}
	var bounds [][2]int
	of := map[[2]int][]nearPlace{}
	for i := range track.groups {
		for which, at := range track.groups[i].sites {
			site, place := f.sites[at], nearPlace{&track.groups[i], which}
			m.all = append(m.all, place)
			for line := f.line(site.start); line <= f.line(site.end-1); line++ {
				m.inLine[line] = append(m.inLine[line], place)
			}
			if of[site.around] == nil {
				bounds = append(bounds, site.around)
			}
			of[site.around] = append(of[site.around], place)
		}
	}
	slices.SortFunc(bounds, func(a, b [2]int) int { return cmp.Or(a[0]-b[0], b[1]-a[1]) })
	var open []int
	for i, one := range bounds {
		for len(open) != 0 && bounds[open[len(open)-1]][1] <= one[0] {
			open = open[:len(open)-1]
		}
		part := placePart{first: f.line(one[0]), last: f.line(one[1] - 1), wide: one[1] - one[0], around: -1, places: of[one]}
		if len(open) != 0 {
			part.around = open[len(open)-1]
		}
		m.parts, open = append(m.parts, part), append(open, i)
	}
	return m
}

// near gives the places whose values a call in this line can have: those in the
// line itself, or else those of the function around it.
func (m *placeMap) near(line int) []nearPlace {
	if found := m.inLine[line]; len(found) != 0 {
		return found
	}
	at, _ := slices.BinarySearchFunc(m.parts, line+1, func(part placePart, line int) int { return part.first - line })
	best := -1
	for at--; at >= 0; at = m.parts[at].around {
		if m.parts[at].last >= line && (best < 0 || m.parts[at].wide < m.parts[best].wide) {
			best = at
		}
	}
	if best < 0 {
		return m.all
	}
	return m.parts[best].places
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
	f.withoutIdle(c.asks, len(first) != 0)
	f.plan()
	defer func() {
		out.part = f.gap != noGap
		if f.misses || slices.ContainsFunc(first, isOpen) { // Else no call needs a value.
			out.gap = f.gap
		}
	}()
	if len(f.tracks) == 0 && f.sure.turns == 0 {
		return c.out
	} else if f.late != nil && f.late() {
		f.gap, f.sure.turns = choicesLate, 0
		f.ends(&f.sure, choicesLate)
		for i := range f.tracks {
			f.tracks[i].turns = 0
			f.ends(&f.tracks[i], choicesLate)
		}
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
	readings := make([][]engine.Observation, 0, track.turns)
	var near func(line int) []nearPlace
	why := choicesCut
	for turn := 0; turn < track.turns; turn++ {
		if f.late != nil && f.late() {
			track.turns, why = turn, choicesLate
			break
		}
		readings = append(readings, again(f.text(f.put(track, turn))))
		if turn == 0 {
			start := time.Now()
			near = f.places(track).near
			f.leaveDull(c, track, near, readings[0])
			if f.took != nil {
				f.took(start)
			}
		}
	}
	f.ends(track, why)
	if len(readings) == 0 {
		return nil
	}
	if f.took != nil {
		defer f.took(time.Now())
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
