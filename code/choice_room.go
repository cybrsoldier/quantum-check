// SPDX-License-Identifier: Apache-2.0

package code

import (
	"fmt"
	"time"
)

// choiceBounds is how much a check does for the choices of a file. All of it
// comes from its settings.
type choiceBounds struct {
	bytes  int             // What all the readings of the file may have together.
	steps  int             // How many steps the search for the values may have.
	tokens int             // How many words and signs the file may have. Larger ones are generated or packed code.
	places int             // How many places with choices are looked at.
	late   func() bool     // There is no more time for choices.
	took   func(time.Time) // Counts the time since then.
}

// choiceShare is the part of the time of a check that the choices may take. What
// else is in the files comes first.
const choiceShare = 4

// leastSteps is what the search may take in a file when the largest size of a
// file is small, up to half of that size. The normal size gives as many.
const leastSteps = 4 << 20

func (o Options) choiceBounds() choiceBounds {
	size := int(min(o.MaxFileBytes, 1<<40))
	return choiceBounds{bytes: size, steps: min(size/2, max(size/8, leastSteps)), tokens: size / 16, places: o.MaxFindings, late: func() bool { return false }, took: func(time.Time) {}}
}

func (s *scanner) choiceBounds() choiceBounds {
	bounds := s.options.choiceBounds()
	bounds.late = func() bool { return s.choiceLimit != 0 && s.choiceTime > s.choiceLimit }
	bounds.took = func(start time.Time) { s.choiceTime += time.Since(start) }
	return bounds
}

// over says if the search for the values of a file has to end: it had all of its
// steps, or the choices had their part of the time.
func (r *choiceReader) over() bool {
	if r.asked++; r.asked%64 == 0 && !r.late {
		r.bounds.took(r.since)
		r.since, r.late = time.Now(), r.bounds.late()
	}
	return r.late || r.looks > r.bounds.steps
}

// A choiceGap is why some of the choices of a file are not in the report.
type choiceGap byte

const (
	noGap          choiceGap = iota
	choicesFull              // The findings had no room.
	choicesCut               // Too much to read.
	choicesLate              // No time.
	choicesFailed            // An error of this program.
	choicesOutside           // Too many files or names to look into the others.
)

// leaves notes that the values of a file are left out.
func (c *sharedConstants) leaves(file string, why choiceGap) {
	if c.left == nil {
		c.left = map[choiceGap]map[string]bool{}
	}
	if c.left[why] == nil {
		c.left[why] = map[string]bool{}
	}
	c.left[why][file] = true
}

// notes says what was left out, for the report.
func (c *sharedConstants) notes() (notes []string) {
	for _, gap := range []struct {
		why  choiceGap
		text string
	}{
		{choicesFull, "the methods that the code chooses from were left out, because the observations budget was reached. The calls are there without them. Set the budget with --max-findings."},
		{choicesCut, "not all of the values that the code chooses from were tried, because there are too many of them. The calls are there without the others. Set how much is tried with --max-file-bytes and --max-findings."},
		{choicesLate, "not all of the values that the code chooses from were tried, because this may take a quarter of the time. The calls are there without the others. Give the check more time with --timeout."},
		{choicesFailed, "the methods that the code chooses from were left out, because of an error in this program. The calls are there without them. Please report it with a small example."},
		{choicesOutside, "not all of the values that stand in other files were looked for, because there are too many files or names. The calls are there without them. Set how much is looked at with --max-total-bytes."},
	} {
		if count := len(c.left[gap.why]); count == 1 {
			notes = append(notes, "In 1 file, "+gap.text)
		} else if count > 1 {
			notes = append(notes, fmt.Sprintf("In %d files, %s", count, gap.text))
		}
	}
	return notes
}

// guarded runs a step for the choices of a file. A mistake in it costs only what
// they show, and the report says so.
func (c *sharedConstants) guarded(file string, step func()) (done bool) {
	if !panicsEndScan {
		defer func() {
			if recover() != nil {
				c.leaves(file, choicesFailed)
			}
		}()
	}
	step()
	return true
}
