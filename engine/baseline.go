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
	scope   Scope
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
		Mode         string         `json:"mode"`
		Rules        string         `json:"rules"`
		Limitations  []string       `json:"limitations"`
		Coverage     Coverage       `json:"coverage"`
		Observations *[]Observation `json:"observations"`
	}
	if err := json.Unmarshal(UTF8(data), &earlier); err != nil || earlier.Observations == nil {
		return nil, ErrNoReport
	}
	out := BaselineOf(*earlier.Observations, earlier.Coverage)
	out.scope = scopeOf(earlier.Mode, earlier.Coverage)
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
	out := &Baseline{Partial: coverage.stopped(), scope: scopeOf("code", coverage)}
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
	folders bool // One of them can have files with names of their own in it.
}

// bothForms gives names as they are, and as a report hides them.
func bothForms(lists ...[]string) map[string]bool {
	out := map[string]bool{}
	for _, list := range lists {
		for _, name := range list {
			out[name], out[Locator(name, false)] = true, true
		}
	}
	return out
}

// unread gives what this check did not read. A finding of the other check is in
// no folder that the other one did not open either.
func (s Scope) unread(other Scope) unreadPlaces {
	both := bothForms(other.Folders)
	return unreadPlaces{names: bothForms(s.Files, s.Folders, s.Parts), folders: len(s.Parts) != 0 || slices.ContainsFunc(s.Folders, func(name string) bool {
		return !both[name] && !both[Locator(name, false)]
	})}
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
	Folders    []string // Not read, with everything in them. So are links.
	Parts      []string // Read in part or not at all. A folder, a program or a packed file can hold many places.
	Listed     []string // The only files that were looked at, when ListedOnly is true.
	Rules      []string // The rule files of the user, which find more than the rules of Quantum Check.
	ListedOnly bool
	Stopped    bool // The check ended early, found nothing to read or cannot name what is missing, so it can be anything.
	CallsLeft  bool // Not every call of a function of the project was followed.
	ListsLeft  bool // Not every method that is only named or only for the inventory is in the report.
}

// linkSkipped is the reason of a gap for a symbolic link.
const linkSkipped = "symbolic link skipped"

// partOfImage is a gap of a container image that names no file.
var partOfImage = regexp.MustCompile(`^(?:container image|other images in the file|layer \d+ of \d+|\d+ of \d+ layers|\d+ (?:files|lists of the image|names in the layers|hard links in the layers))$`)

// Scope gives the scope of this check, for a reader who has only its report.
func (r *Run) Scope() Scope {
	out := r.scope()
	if !r.ListedOnly && r.FoundNothing() {
		out.Stopped = true // It can be the wrong folder. A list of files says which ones it means.
	}
	return out
}

func (r *Run) scope() Scope {
	out := scopeOf(r.Mode, r.Coverage)
	out.Listed, out.ListedOnly, out.Rules = r.Listed, r.ListedOnly, r.RuleFiles
	out.CallsLeft, out.ListsLeft = r.CallsLeft || slices.Contains(r.Limitations, CallsFailed), r.ListsLeft
	return out
}

// FoundNothing says that there was no file that the check can read.
func (r *Run) FoundNothing() bool {
	return slices.ContainsFunc(r.Coverage.Skipped, func(gap Skip) bool { return gap.Locator == WholeTree && gap.Reason == NothingToCheck })
}

func scopeOf(mode string, coverage Coverage) Scope {
	out := Scope{Files: slices.Clone(coverage.PartOnly)}
	for _, gap := range coverage.Skipped {
		switch {
		case gap.Locator == WholeTree:
			out.Stopped = out.Stopped || gap.Reason != NothingToCheck
		case mode != "code" && mode != "program" && mode != "image": // A server has no files. What it did not answer can have been anything.
			out.Stopped = true
		case mode == "image" && partOfImage.MatchString(gap.Locator):
			out.Stopped = true
		case gap.Reason == linkSkipped, gap.Reason == "directory depth budget exceeded", strings.HasPrefix(gap.Reason, "entry budget "):
			out.Folders = append(out.Folders, gap.Locator)
		case mode != "code", strings.HasPrefix(gap.Reason, "directory "):
			out.Parts = append(out.Parts, gap.Locator)
		default:
			out.Files = append(out.Files, gap.Locator)
		}
	}
	return out
}

// Covers gives a function that says if the check looked for a finding of
// another check once more.
func (s Scope) Covers(other Scope) func(locator string) bool {
	if s.Stopped {
		return func(string) bool { return false }
	}
	unread, looks := s.unread(other), looksAt(s.ListedOnly, s.Listed)
	return func(locator string) bool { return looks(locator) && !unread.has(locator) }
}

// LooksFor says if the check would list a finding of this kind, from this rule
// file of the user or from none.
func (s Scope) LooksFor(kind, ruleFile string) bool {
	return !(s.ListsLeft && (kind == Named || kind == Inventory)) && (ruleFile == "" || slices.Contains(s.Rules, ruleFile))
}

// LooksAt gives a function that says if a file is in the scope of this check.
func (r *Run) LooksAt() func(locator string) bool { return looksAt(r.ListedOnly, r.Listed) }

func looksAt(listedOnly bool, listed []string) func(locator string) bool {
	if !listedOnly {
		return func(string) bool { return true }
	}
	names := bothForms(listed)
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
	scope := r.scope()
	unread, covers := baseline.scope.unread(scope), scope.Covers(baseline.scope)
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
		if r.Gates(*item) && unread.has(item.Locator) {
			unsure++
		}
	}
	if scope.Stopped {
		return known, unsure
	}
	here := map[string]bool{}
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
		if item.Result != AtRisk || !r.Counts(item) || !covers(item.Locator) || !scope.LooksFor(item.Kind, item.RuleSource) {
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
