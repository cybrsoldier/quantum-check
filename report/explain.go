// SPDX-License-Identifier: Apache-2.0

package report

import (
	"fmt"
	"slices"
	"strings"

	"github.com/cybrsoldier/quantum-check/engine"
	"github.com/cybrsoldier/quantum-check/fixes"
)

// Explanation says in plain words what one finding means and what to do.
type Explanation struct {
	Finding   string   `json:"finding"`
	Why       []string `json:"why"`
	NextSteps []string `json:"next_steps,omitempty"`
	Guide     string   `json:"guide,omitempty"`
	GuideName string   `json:"guide_title,omitempty"`
}

// Explain gives the explanation of a finding from a JSON report.
func Explain(item engine.Observation) Explanation {
	var place strings.Builder
	place.WriteString(item.Locator)
	if item.Line > 0 {
		fmt.Fprintf(&place, ":%d", item.Line)
	}
	words := strings.Join(strings.Fields(strings.Join([]string{item.Algorithm, item.Package, item.Version}, " ")), " ")
	if item.Bits > 0 {
		words += fmt.Sprintf(", %d bits", item.Bits)
	}
	if item.Purpose != "" && item.Purpose != engine.Unknown {
		words += ", " + strings.ReplaceAll(item.Purpose, "_", " ")
	}
	result := item.Result
	if result == "" {
		result = "no result"
	}
	if item.Source == loginSource {
		return explainLogin(item, place.String(), words)
	}
	explained := Explanation{Finding: strings.TrimLeft(words+", ", ", ") + strings.ReplaceAll(result, "_", " ")}
	if place.Len() != 0 {
		explained.Finding = place.String() + ": " + explained.Finding
	}

	risks := item.Risks
	if len(risks) == 0 {
		risks = engine.Risks(item)
	}
	if slices.Contains(risks, engine.WeakToday) {
		explained.Why = append(explained.Why, "It is weak already today, without a quantum computer.")
	}
	if slices.Contains(risks, engine.Quantum) {
		explained.Why = append(explained.Why, "A large quantum computer could break it. Data that is recorded today could be read later.")
	}
	switch {
	case engine.MethodNotNamed(item):
		explained.Why = append(explained.Why, "The code uses a method here, and it is not clear which one. It does not count. For a full list, find out which keys or names this place is given.")
	case item.Kind == engine.Inventory:
		explained.Why = append(explained.Why, "It is there so that the list of what the code uses is full. It does not count, and there is nothing to do.")
	case item.Kind == engine.Named:
		explained.Why = append(explained.Why, "The code only names it. Nothing shows that it is used, so it does not count unless you ask for that with --count-names.")
	case item.Result == engine.Unknown:
		explained.Why = append(explained.Why, "Quantum Check could not tell from the code alone what it is or what it protects. A person who knows the code should decide.")
	case item.Result == engine.Ready:
		explained.Why = append(explained.Why, "A server used or offered a method made to resist quantum computers. Nothing to do today, but check again after changes.")
	}
	if item.Reason != "" {
		explained.Why = append(explained.Why, "How it was found: "+period(item.Reason))
	}
	if item.OneOfSeveral {
		explained.Why = append(explained.Why, "The code chooses the method or its size while it runs, for example from a branch, a table or a setting. This is one of several that it can choose.")
	}
	if called := calledFrom(item, callerPlace); called != "" {
		explained.Why = append(explained.Why, "It is in a function of your own project. "+called+".")
	}
	if item.RuleSource != "" {
		explained.Why = append(explained.Why, "It was "+ruleNote(item)+".")
	}
	if item.Ignored {
		explained.Why = append(explained.Why, "It is marked as checked: "+period(item.IgnoreReason))
	}
	if ended := endedNote(item); ended != "" {
		explained.Why = append(explained.Why, "It counts, because "+period(ended))
	}
	for _, kind := range stepsFor(item) {
		if text := stepText(kind); text != "" && item.Kind != engine.Inventory && item.Kind != engine.Named {
			explained.NextSteps = append(explained.NextSteps, text)
		}
	}
	if item.ReplaceWith != "" {
		explained.NextSteps = append(explained.NextSteps, "Suggested replacement: "+period(item.ReplaceWith))
	}
	if title := fixes.Title(item.Fix); item.Fix != "" && title != "" {
		explained.Guide, explained.GuideName = item.Fix, title
	}
	return explained
}

// period ends a text with one full stop.
func period(text string) string {
	return strings.TrimRight(text, ". ") + "."
}
