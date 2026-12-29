// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"cmp"
	"encoding/json"
	"errors"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Gone is a finding at risk that the baseline has and this check has not.
type Gone struct {
	Locator   string `json:"locator"`
	Line      int    `json:"line,omitempty"`
	Algorithm string `json:"algorithm"`
	Parameter string `json:"parameter,omitempty"`
}

// A Baseline is what an earlier check found.
type Baseline struct {
	found   []Observation
	unread  unreadPlaces
	Partial bool // That check stopped before the end.
	older   bool // That check did not follow calls of functions, and it lists none.
	plain   bool // That check did not look for the values that the code chooses from.
}

// Why a file is no baseline.
var (
	ErrNoReport = errors.New("is not a JSON report of Quantum Check")
	ErrNoKeys   = errors.New("has no match keys; make it again with version 0.7.0 or later")
)

func ReadBaseline(data []byte) (*Baseline, error) {
	var earlier struct {
		Rules        string         `json:"rules"`
		Limitations  []string       `json:"limitations"`
		Coverage     Coverage       `json:"coverage"`
		Observations *[]Observation `json:"observations"`
	}
	if err := json.Unmarshal(UTF8(data), &earlier); err != nil || earlier.Observations == nil {
		return nil, ErrNoReport
	}
	out := BaselineOf(*earlier.Observations, earlier.Coverage)
	if out.Empty() && len(*earlier.Observations) != 0 {
		return nil, ErrNoKeys
	}
	out.older = (!followsCalls(earlier.Rules) || slices.Contains(earlier.Limitations, CallsFailed)) && !slices.ContainsFunc(out.found, func(item Observation) bool { return len(item.Callers) != 0 })
	out.plain = !KnowsChoices(earlier.Rules)
	return out, nil
}

// CallsFailed is a limitation of a check. Version 0.14.0 had it for a project
// with a very long name.
const CallsFailed = "The calls of functions of the project were not followed, because of an error in this program."

// followsCalls says if a check with these rules followed the calls of functions
// of the project.
func followsCalls(rules string) bool { return rulesFrom(rules, 20) }

// KnowsChoices says if a check with these rules looked for the values that the
// code chooses from.
func KnowsChoices(rules string) bool { return rulesFrom(rules, 27) }

func rulesFrom(rules string, first int) bool {
	number, found := strings.CutPrefix(rules, "version-three.")
	step, err := strconv.Atoi(number)
	return rules == RuleVersion || found && err == nil && step >= first
}

func BaselineOf(found []Observation, coverage Coverage) *Baseline {
	out := &Baseline{Partial: coverage.stopped(), unread: coverage.unread()}
	for _, item := range found {
		if item.MatchKey != "" {
			out.found = append(out.found, item)
		}
	}
	return out
}

// stopped says that a check of a folder ended before it saw every file.
func (c Coverage) stopped() bool {
	return slices.ContainsFunc(c.Skipped, func(gap Skip) bool { return gap.Locator == WholeTree && gap.Reason != NothingToCheck })
}

// unreadPlaces are the files and folders that a check did not read. One report
// can hide a name that another one shows, so both forms of it are here.
type unreadPlaces struct {
	names   map[string]bool
	folders bool // One of them is a folder, with files that have no entry of their own.
}

func (c Coverage) unread() unreadPlaces {
	out := unreadPlaces{names: map[string]bool{}}
	for _, gap := range c.Skipped {
		out.names[gap.Locator], out.names[Locator(gap.Locator, false)] = true, true
		out.folders = out.folders || gap.folder()
	}
	return out
}

// folder says if a gap is a whole folder, by the reasons that a scan gives.
func (s Skip) folder() bool {
	return strings.HasPrefix(s.Reason, "directory ") || strings.HasPrefix(s.Reason, "entry budget ")
}

// has says if a file was not read, by itself or with its folder. A hidden name
// does not show its folder, so it can be in any that was not read.
func (u unreadPlaces) has(locator string) bool {
	if u.names[locator] || u.folders && HiddenLocator(locator) {
		return true
	}
	if !PlainPath(locator) {
		return false
	}
	for place := locator; ; place = path.Dir(place) {
		if u.names[place] || u.names[Locator(place, false)] {
			return true
		}
		if place == "." || place == "/" {
			return false
		}
	}
}

// Scope says what a check did not read, so that a later comparison can tell a
// finding that is gone from one that nobody looked for.
type Scope struct {
	Files      []string // Not read.
	Folders    []string // Not read, with everything in them.
	Listed     []string // The only files that were looked at, when ListedOnly is true.
	ListedOnly bool
	Stopped    bool // The check ended early or cannot name what is missing, so it can be anything.
	CallsLeft  bool // Not every call of a function of the project was followed.
}

// partOfImage is a gap of a container image that names no file.
var partOfImage = regexp.MustCompile(`^(?:container image|layer \d+ of \d+|\d+ of \d+ layers|\d+ files)$`)

// Scope gives the scope of this check.
func (r *Run) Scope() Scope {
	out := Scope{Listed: r.Listed, ListedOnly: r.ListedOnly, CallsLeft: r.CallsLeft || slices.Contains(r.Limitations, CallsFailed)}
	for _, gap := range r.Coverage.Skipped {
		switch {
		case gap.Locator == WholeTree:
			out.Stopped = out.Stopped || gap.Reason != NothingToCheck
		case r.Mode != "code" && r.Mode != "program" && r.Mode != "image": // A server has no files. What it did not answer can have been anything.
			out.Stopped = true
		case r.Mode == "image" && partOfImage.MatchString(gap.Locator):
			out.Stopped = true
		case gap.folder():
			out.Folders = append(out.Folders, gap.Locator)
		default:
			out.Files = append(out.Files, gap.Locator)
		}
	}
	return out
}

// Covers gives a function that says if the check read a file.
func (s Scope) Covers() func(locator string) bool {
	if s.Stopped {
		return func(string) bool { return false }
	}
	unread := unreadPlaces{names: map[string]bool{}, folders: len(s.Folders) != 0}
	for _, name := range slices.Concat(s.Files, s.Folders) {
		unread.names[name], unread.names[Locator(name, false)] = true, true
	}
	looks := looksAt(s.ListedOnly, s.Listed)
	return func(locator string) bool { return looks(locator) && !unread.has(locator) }
}

// LooksAt gives a function that says if a file is in the scope of this check.
func (r *Run) LooksAt() func(locator string) bool { return looksAt(r.ListedOnly, r.Listed) }

func looksAt(listedOnly bool, listed []string) func(locator string) bool {
	if !listedOnly {
		return func(string) bool { return true }
	}
	names := make(map[string]bool, 2*len(listed))
	for _, name := range listed {
		names[name], names[Locator(name, false)] = true, true
	}
	return func(locator string) bool { return names[locator] || names[Locator(locator, false)] }
}

// Empty says that there is nothing to compare with.
func (b *Baseline) Empty() bool { return len(b.found) == 0 }

// The text of a baseline can come from anywhere, so only plain words of it are
// shown again.
var plainWords = regexp.MustCompile(`^[A-Za-z0-9 #.+/-]{1,60}$`)

func plainly(text string) string {
	if plainWords.MatchString(text) {
		return text
	}
	return "unknown"
}

// givenLines are the lines of a baseline where callers of a function give a
// value, by the match key that the line has without them.
type givenLines map[string]*givenLine

type givenLine struct {
	places map[placeInFile]bool // In the baseline.
	given  bool                 // A caller gives a value to one of them, or the code chooses it.
	called bool                 // It is a caller.
	sizes  map[givenSize]bool   // What it was, as another file or a table can give another one.
	taken  map[placeInFile]bool // In this check.
}

type givenSize struct {
	algorithm, parameter string
	bits                 int
}

func sizeIn(item Observation) givenSize {
	return givenSize{item.Algorithm, item.Parameter, item.Bits}
}

// had says if a line had this size, or if it is not known now.
func (g *givenLine) had(item Observation) bool {
	return g.called || item.Algorithm == "" || item.Bits == 0 && item.Parameter == "" || g.sizes[sizeIn(item)]
}

type placeInFile struct {
	locator string
	line    int
}

func (g givenLines) add(item Observation) {
	if item.LineKey == "" && item.Kind == Named {
		return
	}
	key := cmp.Or(item.LineKey, item.MatchKey)
	if g[key] == nil {
		g[key] = &givenLine{places: map[placeInFile]bool{}, taken: map[placeInFile]bool{}, sizes: map[givenSize]bool{}}
	}
	g[key].sizes[sizeIn(item)] = true
	g[key].places[placeInFile{item.Locator, item.Line}] = true
	g[key].given = g[key].given || item.LineKey != ""
	g[key].called = g[key].called || item.LineKey != "" && len(item.Callers) != 0
}

// has gives the line of a finding if it is one of these. There are as many as
// the baseline has, so one more line with the same text is something new.
func (g givenLines) has(item Observation) *givenLine {
	line, place := g[cmp.Or(item.LineKey, item.MatchKey)], placeInFile{item.Locator, item.Line}
	if line == nil || !line.taken[place] && len(line.taken) >= len(line.places) {
		return nil
	}
	line.taken[place] = true
	return line
}

// KnownCalls are the calls of a function that an older check lists with a line
// whose value it did not know, and those that this check lists there.
type KnownCalls struct {
	before, now map[Caller]bool
	more        bool // The older check had more than it lists.
}

// Before adds a finding of the older check, and Now one of this check.
func (k *KnownCalls) Before(callers []Caller, more int) {
	k.before, k.more = withCallers(k.before, callers), k.more || more != 0
}

func (k *KnownCalls) Now(callers []Caller) { k.now = withCallers(k.now, callers) }

func withCallers(all map[Caller]bool, callers []Caller) map[Caller]bool {
	if all == nil {
		all = map[Caller]bool{}
	}
	for _, caller := range callers {
		all[caller] = true
	}
	return all
}

// Have says if the older check saw a call that leads to a finding. Such a call
// can stand in another line now, when its file has no more of them than before.
func (k *KnownCalls) Have(callers []Caller, oneOfSeveral bool) bool {
	if len(callers) == 0 || k.more || len(k.before) == 0 && oneOfSeveral {
		return true
	}
	in := func(calls map[Caller]bool, file string) (count int) {
		for call := range calls {
			if call.Locator == file {
				count++
			}
		}
		return count
	}
	last := ""
	for _, caller := range callers {
		if k.before[caller] {
			return true
		}
		if caller.Locator != last {
			if last = caller.Locator; in(k.now, last) <= in(k.before, last) {
				return true
			}
		}
	}
	return false
}

// foundBefore counts the findings of a baseline by their match keys. Those in
// tests, examples and copied code are apart: a file of Rust can have the same
// line in a test and in the product, and there it is something new.
type foundBefore struct{ product, aside map[string]int }

func (f foundBefore) of(aside bool) map[string]int {
	if aside {
		return f.aside
	}
	return f.product
}

func (f foundBefore) has(key string, aside bool) bool {
	return f.product[key] > 0 || aside && f.aside[key] > 0
}

// take uses up one of them, if there is one for such a finding.
func (f foundBefore) take(key string, aside bool) bool {
	if !f.has(key, aside) {
		return false
	}
	if aside && f.aside[key] > 0 {
		f.aside[key]--
	} else {
		f.product[key]--
	}
	return true
}

// CompareWith marks each finding as new or as one that the baseline has. A
// key that is there twice matches two findings. What the baseline has at risk
// and this check does not is gone, unless this check did not get to its file.
// It returns how many findings the baseline has, and how many count as new
// although the check that made the baseline did not read their file.
func (r *Run) CompareWith(baseline *Baseline) (known, unsure int) {
	left, named := foundBefore{map[string]int{}, map[string]int{}}, foundBefore{map[string]int{}, map[string]int{}}
	aside := func(item Observation) bool { return item.Context != "" && !slices.Contains(r.Counted, item.Context) }
	methods, lines, calls := map[string]string{}, givenLines{}, map[string]*KnownCalls{}
	for _, item := range baseline.found {
		methods[item.MatchKey] = item.Algorithm
		if baseline.plain && item.LineKey == "" && item.Kind != Named {
			if calls[item.MatchKey] == nil {
				calls[item.MatchKey] = &KnownCalls{}
			}
			calls[item.MatchKey].Before(item.Callers, item.MoreCallers)
		}
		lines.add(item)
		if item.Kind == Named {
			named.of(aside(item))[item.MatchKey]++ // A name that gets a real use is something new.
		} else {
			left.of(aside(item))[item.MatchKey]++
		}
	}
	if len(calls) != 0 {
		for _, item := range r.Observations {
			if known := calls[item.LineKey]; known != nil {
				known.Now(item.Callers)
			}
		}
	}
	fresh := make([]bool, len(r.Observations))
	for _, tests := range []bool{false, true} { // The product first, so that a test never takes what is its own.
		for i, item := range r.Observations {
			if aside(item) != tests {
				continue
			}
			from := left
			if item.Kind == Named && named.has(item.MatchKey, tests) {
				from = named
			}
			fresh[i] = item.MatchKey == "" || !from.take(item.MatchKey, tests)
			if !fresh[i] || item.LineKey != "" {
				lines.has(item)
			}
		}
	}
	still := map[string]string{} // The methods that such lines have without a value.
	for i := range r.Observations {
		item := &r.Observations[i]
		if line := (*givenLine)(nil); fresh[i] {
			line = lines.has(*item)
			known := calls[item.LineKey]
			switch {
			case line == nil:
			case item.LineKey == "" && line.given && line.had(*item):
				fresh[i], still[item.MatchKey] = false, item.Algorithm // The line is known, and what its callers gave is not there or not seen.
			case item.LineKey != "" && line.called && len(item.Callers) == 0 && (r.ListedOnly || r.CallsLeft):
				fresh[i] = false // So is what they chose from, when they can be there.
			case item.LineKey != "" && methods[item.LineKey] == item.Algorithm && (baseline.older || known != nil && known.Have(item.Callers, item.OneOfSeveral)):
				fresh[i] = false // That check did not see what the callers give, or what the code chooses from.
				left.take(item.LineKey, aside(*item))
			}
		}
		if !fresh[i] && item.Kind != Inventory { // It is a list, and nothing to compare.
			known++
		}
		item.New = &fresh[i]
		if r.Gates(*item) && baseline.unread.has(item.Locator) {
			unsure++
		}
	}
	if r.Coverage.stopped() {
		return known, unsure
	}
	unread, listed, here := r.Coverage.unread(), r.LooksAt(), map[string]bool{}
	for _, item := range r.Observations {
		here[cmp.Or(item.LineKey, item.MatchKey)] = r.ListedOnly || r.CallsLeft
	}
	for i := len(baseline.found) - 1; i >= 0; i-- { // Of identical lines, the last ones are gone.
		item := baseline.found[i]
		from := left.of(aside(item))
		if item.Kind == Named {
			from = named.of(aside(item))
		}
		if from[item.MatchKey] == 0 {
			continue
		}
		from[item.MatchKey]--
		if item.LineKey != "" && (here[item.LineKey] || still[item.LineKey] == item.Algorithm) { // Its line is there, and what callers give is not known.
			continue
		}
		if item.Result != AtRisk || !r.Counts(item) || unread.has(item.Locator) || !listed(item.Locator) {
			continue
		}
		gone := Gone{Line: max(item.Line, 0), Locator: item.Locator, Algorithm: plainly(item.Algorithm)}
		if !PlainPath(gone.Locator) {
			gone.Locator, gone.Line = "unknown", 0
		}
		if item.Parameter != "" {
			gone.Parameter = plainly(item.Parameter)
		}
		r.Gone = append(r.Gone, gone)
	}
	slices.Reverse(r.Gone)
	return known, unsure
}
