// SPDX-License-Identifier: Apache-2.0

package report

import (
	"crypto/sha256"
	"fmt"
	"path"
	"slices"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
	"github.com/cybrsoldier/quantum-check/fixes"
)

// DefaultAnnotations is how many warnings GitHub shows for one step of a job.
const DefaultAnnotations = 10

// toChange gives the findings that can stop a job, the most urgent first: what
// is weak today, then key exchange, because it can be recorded today, then the
// rest. With a baseline these are only the new ones.
func toChange(run *engine.Run) []engine.Observation {
	var found []engine.Observation
	for _, item := range run.Observations {
		if item.Result == engine.AtRisk && run.Gates(item) {
			found = append(found, item)
		}
	}
	rank := func(item engine.Observation) int {
		switch {
		case slices.Contains(item.Risks, engine.WeakToday):
			return 0
		case stepFor(item) == "agreement":
			return 1
		}
		return 2
	}
	slices.SortStableFunc(found, func(a, b engine.Observation) int { return rank(a) - rank(b) })
	return found
}

func riskTitle(item engine.Observation) string {
	if slices.Contains(item.Risks, engine.WeakToday) {
		return "Weak today"
	}
	return "At risk from quantum"
}

// commandText and commandValue write text so that GitHub cannot take it for a
// workflow command: one for what follows the last ::, one for a property.
var (
	commandText  = strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A")
	commandValue = strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A", ":", "%3A", ",", "%2C")
)

// Annotations gives workflow commands that show each finding as a warning
// beside its line in a pull request. GitHub shows only the first ones of a
// step, so the last line says how many are left out. The folder is where the
// checked files are in the repository.
func Annotations(run *engine.Run, folder string, most int) []byte {
	var out strings.Builder
	found := toChange(run)
	for _, item := range found[:min(most, len(found))] {
		place := ""
		if !engine.HiddenLocator(item.Locator) { // A hidden name is no file that GitHub knows.
			place = fmt.Sprintf("file=%s,line=%d,", commandValue.Replace(path.Join(folder, item.Locator)), max(item.Line, 1))
		}
		message := strings.TrimSuffix(item.Reason, ".")
		if chosen := chosenSentence(item); chosen != "" {
			message += ". " + chosen
		}
		if item.ReplaceWith != "" {
			message += ". Suggested replacement: " + item.ReplaceWith
		}
		if called := calledFrom(item, callerPlace); called != "" {
			message += ". " + called
		}
		if item.RuleSource != "" {
			message += ". F" + ruleNote(item)[1:]
		}
		if ended := endedNote(item); ended != "" {
			message += ". " + strings.ToUpper(ended[:1]) + ended[1:]
		}
		fmt.Fprintf(&out, "::warning %stitle=%s::%s\n", place,
			commandValue.Replace(riskTitle(item)+": "+item.Algorithm), commandText.Replace(strings.TrimSuffix(message, ".")+"."))
	}
	if more := len(found) - most; more > 0 {
		fmt.Fprintf(&out, "::notice title=Quantum Check::%d more findings at risk are not shown here. The summary of this run has all of them.\n", more)
	}
	return []byte(out.String())
}

// GitHub takes a comment of up to 65,536 characters. The rest is for the end.
const commentBytes = 60_000

// markdownText keeps text inside one code span of a table.
func markdownText(text string) string {
	return "`" + strings.NewReplacer("`", "'", "|", "/", "\r", " ", "\n", " ").Replace(text) + "`"
}

// markdownCell keeps a sentence in its cell, as text.
func markdownCell(text string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", "`", "'", "|", "/", "[", "(", "]", ")", "\r", " ", "\n", " ").Replace(text)
}

// Comment gives what a pull request changes, for one comment that is updated.
// The first line tells this comment from the one for another folder.
func Comment(run *engine.Run, folder string) []byte {
	var out strings.Builder
	digest := sha256.Sum256([]byte(folder))
	fmt.Fprintf(&out, "<!-- quantum-check %x -->\n### Quantum Check\n\n", digest[:8])
	found, compared := toChange(run), slices.ContainsFunc(run.Observations, func(item engine.Observation) bool { return item.New != nil }) || len(run.Gone) != 0
	count := func(number int, word string) string {
		if number == 1 {
			return "1 " + word + "finding"
		}
		return fmt.Sprintf("%d %sfindings", number, word)
	}
	switch {
	case compared && len(found) == 0 && len(run.Gone) == 0:
		out.WriteString("This change adds nothing at risk.\n")
	case compared:
		fmt.Fprintf(&out, "This change adds %s at risk and removes %d.\n", count(len(found), ""), len(run.Gone))
	case len(found) == 0:
		out.WriteString("Nothing at risk was found.\n")
	default:
		fmt.Fprintf(&out, "%s at risk.\n", count(len(found), ""))
	}
	place := func(locator string, line int) string {
		if !engine.HiddenLocator(locator) {
			locator = path.Join(folder, locator)
		}
		if line > 0 {
			locator = fmt.Sprintf("%s:%d", locator, line)
		}
		return markdownText(locator)
	}
	table := func(head string, rows []string, rest string) {
		out.WriteString(head)
		for i, row := range rows {
			if out.Len()+len(row) > commentBytes {
				fmt.Fprintf(&out, "\n%d more are %s.\n", len(rows)-i, rest)
				return
			}
			out.WriteString(row)
		}
	}
	if len(found) != 0 {
		var rows []string
		for _, item := range found {
			where := place(item.Locator, item.Line)
			if called := calledFrom(item, func(_ int, caller engine.Caller) string { return place(caller.Locator, caller.Line) }); called != "" {
				where += "<br>" + called
			}
			if chosen := chosenSentence(item); chosen != "" {
				where += "<br>" + chosen
			}
			rows = append(rows, fmt.Sprintf("| %s | %s | %s | %s |\n", riskTitle(item), where, markdownText(item.Algorithm), markdownCell(item.ReplaceWith)))
		}
		table("\n| Risk | Where | Found | Suggested replacement |\n| --- | --- | --- | --- |\n", rows, "in the summary of the run")
	}
	var links []string
	for _, item := range found {
		if link := "[" + item.Fix + "](" + fixes.Page + item.Fix + ".md)"; item.Fix != "" && fixes.Guide(item.Fix) != "" && !slices.Contains(links, link) {
			links = append(links, link)
		}
	}
	if len(links) != 0 {
		slices.Sort(links)
		fmt.Fprintf(&out, "\nHow to change these, test it and undo it: %s\n", strings.Join(links, ", "))
	}
	if len(run.Gone) != 0 {
		var rows []string
		for _, item := range run.Gone {
			// This name comes from the baseline, and as code it cannot become a link.
			rows = append(rows, fmt.Sprintf("| %s | %s |\n", place(item.Locator, item.Line), markdownText(item.Algorithm)))
		}
		table("\nNo longer found, where it was before:\n\n| Where | Found |\n| --- | --- |\n", rows, "not shown here")
	}
	if compared {
		out.WriteString("\nA finding on a line that changed is in both lists.\n")
	}
	if gaps := len(run.Coverage.Skipped); gaps != 0 {
		fmt.Fprintf(&out, "\nParts that could not be checked: %d. The report names them.\n", gaps)
	}
	if words := run.Coverage.NotReadWords(); words != "" {
		fmt.Fprintf(&out, "\nSource code that this version does not read: %s.\n", words)
	}
	return []byte(out.String())
}
