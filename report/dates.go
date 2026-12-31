// SPDX-License-Identifier: Apache-2.0

package report

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/cybrsoldier/quantum-check/engine"
)

// officialStep is one date of an official rule. The day is the last one before
// it holds. Without a day, it holds already and the text names no date. When a
// text names only a year, the day is the last one of that year. A goal is what
// should be done by then, and the state is then what is done.
type officialStep struct {
	After, State string
	Goal         bool
}

// officialLists are the names for --dates, with the publisher of each list.
var officialLists = []struct{ name, who string }{
	{"nist", "NIST"}, {"us", "White House, United States"}, {"ietf", "IETF"}, {"eu", "European Union"}, {"uk", "NCSC, United Kingdom"},
}

const dayForm = "2006-01-02"

// DateLists reads the value of --dates. Nothing means every list.
func DateLists(value string) ([]string, error) {
	var all, lists []string
	for _, list := range officialLists {
		all = append(all, list.name)
	}
	for _, name := range strings.Split(strings.ToLower(value), ",") {
		name = strings.TrimSpace(name)
		if name == "all" || value == "" {
			return all, nil
		}
		if !slices.Contains(all, name) {
			return nil, errors.New("choose --dates from " + strings.Join(all, ", ") + " or all, with a comma between them")
		}
		lists = addName(lists, name)
	}
	return lists, nil
}

// Day reads the value of --dates-on. Nothing means today.
func Day(value string) (time.Time, error) {
	if value == "" {
		return time.Now().UTC(), nil
	}
	day, err := time.Parse(dayForm, value)
	if err != nil {
		return day, errors.New("write the day for --dates-on as year, month and day, as in 2031-01-01")
	}
	return day, nil
}

// OfficialDates compares the findings that count with the dates of official
// rules, as they are on one day. It says nothing about whether a rule is met.
func OfficialDates(run *engine.Run, lists []string, day time.Time) *engine.OfficialDates {
	on := day.Format(dayForm)
	out := &engine.OfficialDates{On: on, Lists: lists, Rules: []engine.OfficialRule{}}
	var publishers []string
	for _, list := range officialLists {
		if slices.Contains(lists, list.name) {
			publishers = append(publishers, list.who)
		}
	}
	items, passed := auditItems(run), map[string]bool{}
	var used []officialRule
	for _, rule := range officialRules {
		if len(rule.steps) == 0 || !slices.Contains(publishers, rule.Who) {
			continue
		}
		used = append(used, rule)
		row := engine.OfficialRule{Code: rule.Code, Publisher: rule.Who, Name: rule.Name, Part: rule.Where, Link: rule.Link, Says: rule.Says, Findings: []string{}, Places: []string{}}
		for _, step := range rule.steps {
			if step.After < on {
				row.Passed, row.State, row.After, row.Goal = true, step.State, step.After, step.Goal
			} else {
				row.NextState, row.NextAfter, row.Goal = step.State, step.After, step.Goal
				break
			}
		}
		for _, item := range items {
			if auditCounts(run, item) && rule.about(item) {
				row.Findings = append(row.Findings, item.ID)
				row.Places = addName(row.Places, placeWords(item))
				if row.Passed && run.Gates(item) {
					passed[item.ID] = true
				}
			} else if openFor(run, rule, item) {
				row.Open++
			}
		}
		if len(row.Findings) != 0 || row.Open != 0 {
			out.Rules = append(out.Rules, row)
		}
	}
	out.Passed, out.TextsRead = len(passed), readOn(used)
	return out
}

func longDay(day string) string {
	date, err := time.Parse(dayForm, day)
	if err != nil {
		return day
	}
	return date.Format("2 January 2006")
}

// away says how far a day is.
func away(from, to string) string {
	start, _ := time.Parse(dayForm, from)
	end, _ := time.Parse(dayForm, to)
	days := int(end.Sub(start).Hours() / 24)
	switch years := days / 365; {
	case days == 0:
		return "today"
	case years >= 2:
		return fmt.Sprintf("in about %d years", years)
	case days > 60:
		return fmt.Sprintf("in about %d months", days/30)
	}
	return "in " + many(days, "day", "days")
}

// dateWords says what holds on a day, and what comes next.
func dateWords(on string, rule engine.OfficialRule) (words []string) {
	switch {
	case !rule.Passed:
	case rule.Goal:
		words = append(words, "the goal for "+longDay(rule.After)+" has passed: "+rule.State)
	case rule.After == "":
		words = append(words, rule.State)
	default:
		words = append(words, rule.State+" since "+longDay(nextDay(rule.After)))
	}
	switch {
	case rule.NextState == "":
	case rule.Goal:
		words = append(words, "goal for "+longDay(rule.NextAfter)+", "+away(on, rule.NextAfter)+": "+rule.NextState)
	default:
		from := nextDay(rule.NextAfter)
		words = append(words, rule.NextState+" from "+longDay(from)+", "+away(on, from))
	}
	return words
}

func nextDay(day string) string {
	date, err := time.Parse(dayForm, day)
	if err != nil {
		return day
	}
	return date.AddDate(0, 0, 1).Format(dayForm)
}

// shownPlaces is how many places the text report names for one rule. The JSON
// report has all of them.
const shownPlaces = 5

const datesNote = "This compares dates only. It does not say that you meet a rule."

func ruleWords(on string, rule engine.OfficialRule) string {
	var words []string
	if len(rule.Findings) != 0 {
		words = append(words, many(len(rule.Findings), "finding", "findings"))
	}
	if rule.Open != 0 {
		words = append(words, many(rule.Open, "open question that could belong here", "open questions that could belong here"))
	}
	return strings.Join(append(words, dateWords(on, rule)...), " · ")
}

func writeDates(output *bytes.Buffer, dates *engine.OfficialDates) {
	if dates == nil {
		return
	}
	fmt.Fprintf(output, "\nofficial dates, as they are on %s\n", longDay(dates.On))
	for _, rule := range dates.Rules {
		fmt.Fprintf(output, "  %s · %s, %s · %s\n", rule.Publisher, rule.Name, rule.Part, ruleWords(dates.On, rule))
		if places := rule.Places; len(places) != 0 {
			more := ""
			if len(places) > shownPlaces {
				places, more = places[:shownPlaces], fmt.Sprintf(" and %d more", len(places)-shownPlaces)
			}
			fmt.Fprintf(output, "    %s%s\n", strings.Join(places, ", "), more)
		}
	}
	if len(dates.Rules) == 0 {
		fmt.Fprintln(output, "  Nothing that was found belongs to these rules.")
	}
	fmt.Fprintf(output, "  Findings with a date that has passed: %d. %s We read the texts on %s.\n",
		dates.Passed, datesNote, cmp.Or(dates.TextsRead, "an unknown day"))
}
