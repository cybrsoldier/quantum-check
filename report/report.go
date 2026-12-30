// SPDX-License-Identifier: Apache-2.0

package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/cybrsoldier/quantum-check/engine"
)

func Write(w io.Writer, run *engine.Run, format string) error {
	if format == "json" {
		encoder := json.NewEncoder(w)
		encoder.SetIndent("", "  ")
		if !readsFiles(run.Mode) {
			return encoder.Encode(run)
		}
		return encoder.Encode(struct {
			*engine.Run
			Totals engine.Totals `json:"totals"`
		}{run, run.Totals()})
	}

	var output bytes.Buffer
	fmt.Fprintf(&output, "Quantum Check %s · %s\n", run.Build, run.Mode)
	fmt.Fprintf(&output, "Scope: %s · %s\n", run.Target, run.StartedAt.Format("2006-01-02 15:04:05 UTC"))
	if run.SourceRevision != "" {
		fmt.Fprintf(&output, "Revision: %s\n", run.SourceRevision)
	}
	unit := ""
	if run.Mode == computerMode { // Its headline counts the programs alone.
		unit = " " + computerUnit
	}
	fmt.Fprintf(&output, "Coverage: %d checked / %d selected%s · %d entries visited · %d excluded\n",
		run.Coverage.Checked, run.Coverage.Selected, unit, run.Coverage.Visited, run.Coverage.Excluded)

	if readsFiles(run.Mode) {
		fmt.Fprintf(&output, "Found: %s\n", totalWords(run.Totals()))
		if words := run.Coverage.NotReadWords(); words != "" {
			fmt.Fprintf(&output, "Not read: %s. This version does not read source code of this kind, so this report says nothing about it.\n", words)
		}
	}
	if run.Progress != nil {
		count, rest := progressSince(run.Progress)
		if rest != "" {
			rest = " · " + rest
		}
		fmt.Fprintf(&output, "Progress: %s%s\n", count, rest)
	}

	writeSSH(&output, run)
	writeLogin(&output, run)
	writeWatch(&output, run)
	writeComputer(&output, run)
	server, chains := "", map[string]bool{}
	for _, entry := range run.TLS {
		if entry.Server != server {
			server = entry.Server
			fmt.Fprintf(&output, "\nMail server: %s\n", server)
		}
		fmt.Fprintf(&output, "\nTLS profile: %s\n", entry.Profile)
		fmt.Fprintf(&output, "  Key establishment: %s · %s · %s\n", entry.Result, entry.Group, entry.Reason)
		fmt.Fprintf(&output, "  Peer authentication: %s", entry.PeerStatus)
		if entry.PublicKey != "" {
			fmt.Fprintf(&output, " · %s · %d bits · certificate signature %s", entry.PublicKey, entry.PublicKeyBits, entry.Signature)
		}
		if entry.PeerReason != "" {
			fmt.Fprintf(&output, " · %s", entry.PeerReason)
		}
		fmt.Fprintln(&output)
		if entry.Expiry != "" {
			fmt.Fprintf(&output, "  Certificate: %s\n", expiryNote(entry.Expiry, entry.NotAfter, run.StartedAt))
		}
		if entry.Version != "" {
			fmt.Fprintf(&output, "  Connection: %s · %s · %s\n", entry.Version, entry.Cipher, entry.AddressFamily)
		}
		writeChain(&output, run, entry, chains)
	}
	if run.Newer != nil {
		fmt.Fprintf(&output, "\nNewer browsers: %s\n", newerWords(run.Newer))
		if run.Newer.Fix != "" {
			fmt.Fprintf(&output, "  How to find the cause and change it: quantum-check fix %s\n", run.Newer.Fix)
		}
		fmt.Fprintln(&output)
	}

	if readsFiles(run.Mode) {
		// What is weak today comes before what a quantum computer could break.
		// A new method is unknown in the JSON report too, since code cannot show
		// that it is in use. Here it gets its own part, so it is not taken for a
		// risk. What could not be read follows the unknown part. What does not
		// count comes last.
		const weakToday, quantum, newMethod, named, inventory, open, notCounted = "weak today", "at risk from quantum", "new_method", "named, not seen in use", "also used, for a full inventory", "used, but the method is not clear from the code", "not counted"
		part := func(observation engine.Observation) string {
			switch {
			case observation.Kind == engine.Named && !observation.Ignored && observation.Context == "" && !run.CountNames:
				return named
			case engine.MethodNotNamed(observation) && !observation.Ignored && observation.Context == "":
				return open
			case observation.Kind == engine.Inventory && !observation.Ignored && observation.Context == "":
				return inventory
			case !run.Counts(observation):
				return notCounted
			case engine.NamesNewMethod(observation):
				return newMethod
			case slices.Contains(observation.Risks, engine.WeakToday):
				return weakToday
			case observation.Result == engine.AtRisk:
				return quantum
			}
			return observation.Result
		}
		used := map[string]bool{engine.Ready: true, quantum: true, engine.Unknown: true} // Shown when empty, too.
		for _, observation := range run.Observations {
			used[part(observation)] = true
		}
		for _, verdict := range []string{engine.Ready, weakToday, quantum, newMethod, engine.Unknown, named, inventory, open, notCounted} {
			if !used[verdict] {
				continue
			}
			fmt.Fprintf(&output, "\n%s\n", verdict)
			if verdict == notCounted {
				fmt.Fprintf(&output, "  These are listed but do not change the exit code. %s\n", countAgain(run))
			}
			if verdict == named {
				fmt.Fprintf(&output, "  A name in a list or a setting does not prove use, so these do not change the exit code. --count-names counts them.\n")
			}
			if verdict == inventory {
				fmt.Fprintf(&output, "  Methods such as AES and SHA-256. They do not change the exit code. This check does not judge their key size, mode or use.\n")
			}
			if verdict == open {
				fmt.Fprintf(&output, "  Each line says why. For a full list, a person has to look at these places. They do not change the exit code.\n")
			}
			for _, observation := range run.Observations {
				if part(observation) == verdict {
					writeFinding(&output, run, observation)
				}
			}
			if verdict == engine.Unknown {
				writeGaps(&output, run)
			}
		}
	} else if run.Watch == nil && run.Computer == nil { // These have their gaps in their own lists.
		writePlainMail(&output, run)
		writeGaps(&output, run)
	}
	if readsFiles(run.Mode) {
		if list := nextSteps(run); len(list) != 0 {
			fmt.Fprintf(&output, "\nnext steps\n")
			for i, step := range list {
				fmt.Fprintf(&output, "  %d. %s\n", i+1, step)
			}
			if names := guides(run); len(names) != 0 {
				fmt.Fprintf(&output, "  How to change these, test it and undo it: quantum-check fix %s\n", strings.Join(names, " "))
			}
			fmt.Fprintf(&output, "  As a list of tasks: save this report with --format json, then quantum-check plan <report>\n")
			fmt.Fprintln(&output)
		}
	}
	if run.OfficialDates != nil {
		writeDates(&output, run.OfficialDates)
		fmt.Fprintln(&output)
	}
	for _, limitation := range run.Limitations {
		fmt.Fprintf(&output, "  Scope note: %s\n", limitation)
	}
	output.WriteString(questionLine(run.Mode, run.Coverage.Checked < run.Coverage.Selected || len(run.Coverage.Skipped) > 0))
	_, err := output.WriteTo(w)
	return err
}

// totalWords says how much was found of each kind. What there is none of is
// left out.
func totalWords(totals engine.Totals) string {
	var words []string
	for _, kind := range []struct {
		count int
		name  string
	}{
		{totals.Calls, "used in code"}, {totals.Files, "in files and settings"}, {totals.Libraries, "libraries"},
		{totals.Named, "only named"}, {totals.Inventory, "for the inventory"}, {totals.Open, "with an unclear method"}, {totals.NotCounted, "not counted"},
	} {
		if kind.count != 0 {
			words = append(words, fmt.Sprintf("%d %s", kind.count, kind.name))
		}
	}
	if len(words) == 0 {
		return "nothing"
	}
	return strings.Join(words, " · ")
}

// readsFiles says if a kind of check reads files and lists findings.
func readsFiles(mode string) bool { return mode == "code" || mode == "image" || mode == "program" }

func writeGaps(output *bytes.Buffer, run *engine.Run) {
	for _, gap := range run.Coverage.Skipped {
		fmt.Fprintf(output, "  unknown · %s · %s\n", gap.Locator, gap.Reason)
	}
}

func writeFinding(output *bytes.Buffer, run *engine.Run, observation engine.Observation) {
	// "at_risk" or "ready" beside "unknown" reads as a contradiction.
	purpose := observation.Purpose
	if (observation.Result == engine.AtRisk || observation.Result == engine.Ready) && purpose == engine.Unknown &&
		!engine.NamesNewMethod(observation) {
		purpose = ""
	}
	line := ""
	if observation.Line > 0 {
		line = fmt.Sprintf(":%d", observation.Line)
	}
	note := ""
	switch {
	case observation.Ignored:
		note = " · " + observation.Result + ", ignored" + untilNote(observation) + ": " + observation.IgnoreReason
	case !run.Counts(observation):
		note = " · " + observation.Result + ", " + contextNote[observation.Context]
	case observation.New != nil && !*observation.New:
		note = " · already in the baseline"
	}
	if (observation.Kind == engine.Named || observation.Kind == engine.Inventory) && observation.Context == "" && !observation.Ignored {
		note = ""
		if observation.New != nil && !*observation.New {
			note = " · already in the baseline"
		}
	}
	switch {
	case !run.Counts(observation):
	case len(observation.Risks) > 1:
		note = " · also at risk from quantum" + note
	case observation.Result == engine.Unknown && (observation.Algorithm == "MD5" || observation.Algorithm == "SHA-1"):
		note = " · weak today if it protects something" + note
	}
	if observation.Through != "" {
		note += " · through the call in " + observation.Through
	}
	if chosen := chosenNote(observation); chosen != "" {
		note += " · " + chosen
	}
	if observation.RuleSource != "" {
		note += " · " + ruleNote(observation)
	}
	if ended := endedNote(observation); ended != "" {
		note += " · " + ended
	}
	reason := " · " + observation.Reason
	if observation.Kind == engine.Inventory {
		reason = "" // The part says it once for all of them.
		if engine.MethodNotNamed(observation) {
			reason = " · " + observation.Reason
		}
		if observation.Mode != "" {
			purpose += " · " + strings.ToUpper(observation.Mode)
		}
		if observation.ProtocolVersion != "" {
			purpose += " · " + observation.ProtocolVersion
		}
	}
	fmt.Fprintf(output, "  %s%s · %s %s %s %s%s%s\n", observation.Locator, line,
		observation.Algorithm, observation.Package, observation.Version, purpose, reason, note)
	if observation.Fingerprint != "" {
		fmt.Fprintf(output, "    SHA-256 %s · %d bits\n", observation.Fingerprint, observation.Bits)
	}
	if observation.NotBefore != "" {
		fmt.Fprintf(output, "    Valid from %s to %s\n", observation.NotBefore, observation.NotAfter)
	}
	if observation.Expiry != "" {
		fmt.Fprintf(output, "    %s\n", expiryNote(observation.Expiry, observation.NotAfter, run.StartedAt))
	}
	if observation.ReplaceWith != "" {
		fmt.Fprintf(output, "    Suggested replacement: %s\n", observation.ReplaceWith)
	}
	if called := calledFrom(observation, callerPlace); called != "" {
		fmt.Fprintf(output, "    %s\n", called)
	}
}

// shownCallers is how many calls a sentence names. The JSON report has them all.
const shownCallers = 5

func callerPlace(_ int, caller engine.Caller) string {
	return fmt.Sprintf("%s:%d", caller.Locator, caller.Line)
}

// calledFrom says which calls of a function of the project lead to a finding
// in it: "Called from a.py:3, b.py:9 and 4 more places". When these calls give
// the size, it names it: "With 1024 bits when called from a.py:3".
func calledFrom(item engine.Observation, place func(int, engine.Caller) string) string {
	if len(item.Callers) == 0 {
		return ""
	}
	shown := item.Callers[:min(shownCallers, len(item.Callers))]
	var words []string
	for i, caller := range shown {
		words = append(words, place(i, caller))
	}
	switch more := len(item.Callers) - len(shown) + item.MoreCallers; {
	case more == 1:
		words = append(words, "1 more place")
	case more > 1:
		words = append(words, fmt.Sprintf("%d more places", more))
	}
	begin := "Called from "
	if size := givenSize(item); size != "" {
		begin = "With " + size + " when called from "
	}
	last := len(words) - 1
	if last == 0 {
		return begin + words[0]
	}
	return begin + strings.Join(words[:last], ", ") + " and " + words[last]
}

// calledWords is the same for a list of places: " (called from a.py:3)".
func calledWords(item engine.Observation) string {
	words := calledFrom(item, callerPlace)
	if words == "" {
		return ""
	}
	return " (" + strings.ToLower(words[:1]) + words[1:] + ")"
}

// givenSize is the size, the curve or the version that the callers give. What
// the code chooses is no word about its callers.
func givenSize(item engine.Observation) string {
	if item.LineKey == "" || item.OneOfSeveral {
		return ""
	}
	return sizeWords(item)
}

// chosenSentence is chosenNote as a sentence of its own, without the dot.
func chosenSentence(item engine.Observation) string {
	note := chosenNote(item)
	if note == "" {
		return ""
	}
	return strings.ToUpper(note[:1]) + note[1:]
}

func sizeWords(item engine.Observation) string {
	switch {
	case item.Algorithm == "TLS" || item.Algorithm == "legacy TLS":
		if version := item.ProtocolVersion; version != "" && version[0] >= '0' && version[0] <= '9' {
			return "TLS " + version
		}
		return item.ProtocolVersion
	case item.Parameter != "":
		return item.Parameter
	case item.Bits != 0:
		return fmt.Sprintf("%d bits", item.Bits)
	}
	return ""
}

const oneOfSeveral = "one of several that the code can choose"

// chosenNote says that the code can choose this method, and others: "one of
// several that the code can choose, with 1024 bits".
func chosenNote(item engine.Observation) string {
	if !item.OneOfSeveral {
		return ""
	}
	note := oneOfSeveral
	if size := sizeWords(item); size != "" {
		note += ", with " + size
	}
	return note
}

// ruleNote says that a finding is from the rules of somebody else.
func ruleNote(item engine.Observation) string {
	return "found by the rule file " + item.RuleSource + ", not by a rule of Quantum Check"
}

func untilNote(item engine.Observation) string {
	if item.IgnoreUntil == "" {
		return ""
	}
	return " until " + item.IgnoreUntil
}

// endedNote says why a mark no longer holds, or does not hold at all.
func endedNote(item engine.Observation) string {
	switch {
	case item.Ignored:
		return ""
	case item.IgnoreProblem != "":
		return item.IgnoreProblem
	case item.IgnoreUntil != "":
		return "the ignore mark ended on " + item.IgnoreUntil
	}
	return ""
}

// contextNote says why a finding in a folder does not count.
var contextNote = map[string]string{
	"test":     "in test code",
	"example":  "in an example folder",
	"vendored": "in a copied library folder",
}

// countAgain says how to count what is not counted.
func countAgain(run *engine.Run) string {
	var options []string
	tests, vendored := false, false
	for _, item := range run.Observations {
		if run.Counts(item) || item.Ignored {
			continue
		}
		tests = tests || item.Context == "test" || item.Context == "example"
		vendored = vendored || item.Context == "vendored"
	}
	if tests {
		options = append(options, "--include-tests")
	}
	if vendored {
		options = append(options, "--include-vendored")
	}
	if len(options) == 0 {
		return "Remove the mark or the line in " + ignoreFile + " to count one again."
	}
	places := map[string]string{"--include-tests": "tests and examples", "--include-vendored": "copied libraries"}[options[0]]
	if len(options) == 2 {
		places = "tests, examples and copied libraries"
	}
	return strings.Join(options, " and ") + " count the ones in " + places + " again."
}

// ignoreFile is the name of the ignore file, as the code package reads it.
const ignoreFile = ".quantum-check-ignore"

// expiryNote says in words when a certificate ended or ends.
func expiryNote(expiry, notAfter string, now time.Time) string {
	date, _, _ := strings.Cut(notAfter, "T")
	if expiry == engine.Expired {
		return "Expired on " + date
	}
	switch days, _ := engine.DaysLeft(notAfter, now); days {
	case 0:
		return "Ends in less than a day, on " + date
	case 1:
		return "Ends in 1 day, on " + date
	default:
		return fmt.Sprintf("Ends in %d days, on %s", days, date)
	}
}
