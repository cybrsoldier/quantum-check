// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"encoding/json"
	"errors"
	"regexp"
	"slices"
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
	if err := json.Unmarshal(data, &earlier); err != nil || earlier.Observations == nil {
		return nil, ErrNoReport
	}
	out := BaselineOf(*earlier.Observations, earlier.Coverage)
	if out.Empty() && len(*earlier.Observations) != 0 {
		return nil, ErrNoKeys
	}
	return out, nil
}

func BaselineOf(found []Observation, coverage Coverage) *Baseline {
	out := &Baseline{Partial: coverage.stopped()}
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
func (r *Run) CompareWith(baseline *Baseline) (known int) {
	left := make(map[string]int, len(baseline.found))
	for _, item := range baseline.found {
		left[item.MatchKey]++
	}
	for i := range r.Observations {
		item := &r.Observations[i]
		fresh := true
		if key := item.MatchKey; key != "" && left[key] > 0 {
			left[key]--
			fresh = false
			known++
		}
		item.New = &fresh
	}
	if r.Coverage.stopped() {
		return known
	}
	unread := map[string]bool{}
	for _, gap := range r.Coverage.Skipped {
		unread[gap.Locator] = true
	}
	for i := len(baseline.found) - 1; i >= 0; i-- { // Of identical lines, the last ones are gone.
		item := baseline.found[i]
		if left[item.MatchKey] == 0 {
			continue
		}
		left[item.MatchKey]--
		if item.Result != AtRisk || !r.Counts(item) || unread[item.Locator] {
			continue
		}
		gone := Gone{Line: max(item.Line, 0), Locator: item.Locator, Algorithm: plainly(item.Algorithm)}
		if !safePath.MatchString(gone.Locator) || len(gone.Locator) > 240 {
			gone.Locator, gone.Line = "unknown", 0
		}
		if item.Parameter != "" {
			gone.Parameter = plainly(item.Parameter)
		}
		r.Gone = append(r.Gone, gone)
	}
	slices.Reverse(r.Gone)
	return known
}
