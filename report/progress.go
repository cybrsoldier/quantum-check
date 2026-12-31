// SPDX-License-Identifier: Apache-2.0

package report

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/cybrsoldier/quantum-check/compare"
	"github.com/cybrsoldier/quantum-check/engine"
)

// A PlanProgress says what became of the tasks of an earlier plan.
type PlanProgress struct {
	Report PlanSource `json:"report"` // The earlier one.
	engine.Progress
	Outcomes []TaskOutcome `json:"outcomes"`
	Notes    []string      `json:"notes,omitempty"`
}

// ProgressSince makes the tasks of an earlier report again, and looks what
// became of them in this check. The file is the name of the earlier report.
func ProgressSince(earlier, run *engine.Run, file string) *PlanProgress {
	plan := MakePlan(earlier, file)
	result := compare.Compare(compare.Of(earlier), compare.Of(run))
	out := &PlanProgress{Report: plan.Report, Outcomes: plan.Outcomes(result), Notes: result.Notes}
	out.Since, out.Tasks, out.Questions = earlier.StartedAt, len(plan.Tasks), len(plan.Review)
	if earlier.StartedAt.After(run.StartedAt) {
		out.Notes = append(out.Notes, "The earlier report is newer than this one. Look if the two were mixed up.")
	}
	for i, one := range out.Outcomes {
		switch {
		case i >= out.Tasks:
			if one.Result == taskDone {
				out.Settled++
			}
		case one.Result == taskDone:
			out.Done++
		case one.Result == "partly_done":
			out.PartlyDone++
		case one.Result == compare.NotRechecked:
			out.NotRechecked++
		default:
			out.Open++
		}
	}
	return out
}

// Since adds to a plan what became of the tasks of an earlier report. The data
// are those of both reports.
func (p *Plan) Since(now, before []byte, file string) error {
	earlier, err := ReadRun(before)
	if err != nil {
		return err
	}
	run, err := ReadRun(now)
	if err != nil {
		return err
	}
	if earlier.Mode != run.Mode {
		return errors.New("is from another kind of check")
	}
	p.Progress = ProgressSince(earlier, run, file)
	return nil
}

// progressCount is the short form, also for a badge: 4 of 7 tasks done. It is
// empty when the earlier report had no task.
func progressCount(p *engine.Progress) string {
	if p == nil || p.Tasks == 0 {
		return ""
	}
	return fmt.Sprintf("%d of %s done", p.Done, many(p.Tasks, "task", "tasks"))
}

// progressRest says what became of the tasks that are not done.
func progressRest(p *engine.Progress) string {
	var words []string
	for _, part := range []struct {
		count int
		words string
	}{{p.PartlyDone, "partly done"}, {p.Open, "still open"}, {p.NotRechecked, "could not be checked again"}} {
		if part.count != 0 {
			words = append(words, fmt.Sprintf("%d %s", part.count, part.words))
		}
	}
	if p.Questions != 0 {
		words = append(words, fmt.Sprintf("%d of %s settled", p.Settled, many(p.Questions, "question", "questions")))
	}
	return strings.Join(words, " · ")
}

// progressSince is the whole line, in two parts.
func progressSince(p *engine.Progress) (count, rest string) {
	day := longDay(p.Since.UTC().Format(dayForm))
	if count = progressCount(p); count == "" {
		count = "no tasks in the report of " + day
	} else {
		count += " since " + day
	}
	return count, progressRest(p)
}

// markdown adds what became of each task of the earlier plan.
func (p *PlanProgress) markdown(say func(format string, values ...any), most int) {
	code := func(text string) string { return "`" + strings.ReplaceAll(text, "`", "'") + "`" }
	from := ""
	if p.Report.File != "" {
		from = ", " + code(p.Report.File)
	}
	say("\n## Progress\n\nThe tasks of the report of %s%s, and what became of them. A task that is done can be followed by a new one above, such as the move to a post quantum method after a small key was replaced.\n", longDay(p.Since.UTC().Format(dayForm)), from)
	for i, one := range p.Outcomes {
		box, result := " ", strings.ReplaceAll(one.Result, "_", " ")
		if one.Result == taskDone {
			box = "x"
		} else if one.Result == compare.NotRechecked {
			result = "could not be checked again"
		}
		if i >= p.Tasks {
			result = map[bool]string{true: "settled", false: "question, " + result}[one.Result == taskDone]
		}
		say("- [%s] **%s** · %s · %s · %s", box, result, planText.Replace(one.Title), one.Ref, one.outcomeCounts())
		if one.Result != "partly_done" && len(one.Moved) == 0 {
			continue // Every place has the same result.
		}
		left := slices.Concat(one.StillThere, one.Moved, one.Changed, one.NotRechecked)
		for i, place := range left {
			if most > 0 && i == most {
				say("  - and %d more", len(left)-i)
				break
			}
			say("  - left: %s", code(place))
		}
	}
	for _, note := range p.Notes {
		say("\n%s", planText.Replace(note))
	}
}

// outcomeCounts says how many places of a task are gone, repaired and so on.
func (o *TaskOutcome) outcomeCounts() string {
	var words []string
	for _, part := range []struct {
		name  string
		items []string
	}{{"gone", o.Gone}, {"repaired", o.Repaired}, {"no longer counted", o.NoLonger}, {"still there", o.StillThere}, {"moved", o.Moved}, {"changed", o.Changed}, {"could not recheck", o.NotRechecked}} {
		if len(part.items) != 0 {
			words = append(words, fmt.Sprintf("%d %s", len(part.items), part.name))
		}
	}
	return strings.Join(words, ", ")
}
