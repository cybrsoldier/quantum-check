// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"encoding/json"
	"errors"
	"path"
	"regexp"
	"slices"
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
}

// Why a file is no baseline.
var (
	ErrNoReport = errors.New("is not a JSON report of Quantum Check")
	ErrNoKeys   = errors.New("has no match keys; make it again with version 0.7.0 or later")
)

func ReadBaseline(data []byte) (*Baseline, error) {
	var earlier struct {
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
	return out, nil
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
		// The reasons that a scan gives for a whole folder.
		out.folders = out.folders || strings.HasPrefix(gap.Reason, "directory ") || strings.HasPrefix(gap.Reason, "entry budget ")
	}
	return out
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

// Unread gives a function that says if a check did not read a file.
func (c Coverage) Unread() func(locator string) bool { return c.unread().has }

// LooksAt gives a function that says if a file is in the scope of this check.
func (r *Run) LooksAt() func(locator string) bool {
	if !r.ListedOnly {
		return func(string) bool { return true }
	}
	names := make(map[string]bool, 2*len(r.Listed))
	for _, name := range r.Listed {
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

// CompareWith marks each finding as new or as one that the baseline has. A
// key that is there twice matches two findings. What the baseline has at risk
// and this check does not is gone, unless this check did not get to its file.
// It returns how many findings the baseline has, and how many count as new
// although the check that made the baseline did not read their file.
func (r *Run) CompareWith(baseline *Baseline) (known, unsure int) {
	left, named := make(map[string]int, len(baseline.found)), map[string]int{}
	for _, item := range baseline.found {
		if item.Kind == Named {
			named[item.MatchKey]++ // A name that gets a real use is something new.
		} else {
			left[item.MatchKey]++
		}
	}
	for i := range r.Observations {
		item := &r.Observations[i]
		fresh := true
		from := left
		if item.Kind == Named && named[item.MatchKey] > 0 {
			from = named
		}
		if key := item.MatchKey; key != "" && from[key] > 0 {
			from[key]--
			fresh = false
			if item.Kind != Inventory { // It is a list, and nothing to compare.
				known++
			}
		}
		item.New = &fresh
		if r.Gates(*item) && baseline.unread.has(item.Locator) {
			unsure++
		}
	}
	if r.Coverage.stopped() {
		return known, unsure
	}
	unread, listed := r.Coverage.unread(), r.LooksAt()
	for i := len(baseline.found) - 1; i >= 0; i-- { // Of identical lines, the last ones are gone.
		item, from := baseline.found[i], left
		if item.Kind == Named {
			from = named
		}
		if from[item.MatchKey] == 0 {
			continue
		}
		from[item.MatchKey]--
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
